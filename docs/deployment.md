# Project ARGON: Production Edge Deployment & Hardening Guide

## 1. Edge Architecture Overview

Project ARGON enforces defense-in-depth at the network edge to isolate untrusted clients, sanitize incoming headers, and protect the investigative application and sandbox infrastructure:

```
                              INTERNET (Analysts & Admins)
                                           |
                                           | HTTPS (TLS 1.3 ONLY)
                                           v
    +-------------------------------------------------------------------------------+
    | REVERSE PROXY (Caddy / Nginx)                                                 |
    | - Enforces TLS 1.3 exclusively (no TLS 1.0, 1.1, 1.2)                         |
    | - HSTS (max-age=31536000; includeSubDomains; preload)                         |
    | - Strips untrusted client-supplied X-Forwarded-For headers                    |
    | - Sets real remote IP in X-Forwarded-For and X-Real-IP                        |
    | - Limits request payload sizes (10MB max body)                                |
    | - Strict connection & read/write timeouts                                     |
    +-----------------------+-------------------------------+-----------------------+
                            |                               |
                   /v1/* (API calls)             All other paths (SSR / Assets)
                            |                               |
    [argon-public]          v                               v
    +-----------------------+----------+    +---------------+-----------------------+
    | ARGON API Backend                |    | ARGON Workstation Frontend (Next.js)  |
    | - ARGON_TRUSTED_PROXY=1          |    | - Strict CSP (no 'unsafe-inline'      |
    | - Fail-closed CORS & Redis check |    |   for scripts; frame-ancestors 'none')|
    +-------------------+--------------+    +---------------------------------------+
                        |
    [argon-internal]    +-----------------------+-----------------------+
                        |                       |                       |
                        v                       v                       v
               +--------+-------+      +--------+-------+      +--------+-------+
               | PostgreSQL 16  |      | Redis 7        |      | Tor SOCKS5     |
               | (Database)     |      | (Rate Limiter) |      | Proxy          |
               +----------------+      +----------------+      +--------+-------+
                                                                        |
    [argon-egress]                                                      v
                                                                   TOR NETWORK
```

---

## 2. Reverse Proxy Configurations (`deploy/`)

Configuration files are located in `deploy/`:
- **`deploy/Caddyfile`** (Default orchestrator reverse proxy):
  - Automatically provisions TLS or mounts custom certificates.
  - Limits protocols to `tls1.3`.
  - Injects HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and strips `-Server` header.
  - Strips incoming `X-Forwarded-For` with `header_up -X-Forwarded-For` before setting `{remote_host}`.
- **`deploy/nginx.conf`** (Alternative Nginx configuration):
  - Provides identical header sanitization, 10MB `client_max_body_size`, and timeouts.

### Trusted Proxy Semantics (`ARGON_TRUSTED_PROXY=1`)
The FastAPI backend only trusts `X-Forwarded-For` when `ARGON_TRUSTED_PROXY=1` is set in its environment. When unset, it derives the client IP strictly from the socket peer IP, preventing IP spoofing and rate-limit evasion.

---

## 3. Distributed Sliding-Window Rate Limiting (Redis)

In production (`ARGON_ENV=production`), rate limiting is distributed across all API worker instances via Redis (backed by Redis Sorted Sets `ZSET`):

1. **Global Per-IP Limiter**:
   - Key: `argon:ratelimit:ip:{ip}`
   - Sliding window: 240 requests / 60 seconds (configurable via `RATE_LIMIT_RPM`).
2. **Login Failure Throttling**:
   - Key: `argon:throttle:login:{sha256(email|ip)}`
   - Sliding window: 5 failed attempts in 15 minutes locks out authentication.
   - Cleared upon successful TOTP verification.
3. **Sandbox Launch Quotas**:
   - Evaluated atomically before launching any disposable sandbox task:
     - **Per-User**: `argon:ratelimit:sandbox:user:{user_id}` (10 launches/min).
     - **Per-Tenant**: `argon:ratelimit:sandbox:tenant:{tenant_id}` (30 launches/min).
4. **Fail-Closed Guarantee**:
   - In production, missing or unreachable Redis raises `RedisConnectionError` and refuses actions.
   - In-process in-memory limiters are strictly confined as fallbacks for development/test (`config.IS_DEV`).

---

## 4. Frontend Security Headers & CSP (`frontend/next.config.js`)

The Next.js workstation enforces strict response headers configured in `next.config.js`:

- **Content-Security-Policy (CSP)**:
  - `default-src 'self'`
  - `script-src 'self'` (**no `'unsafe-inline'`** permitted for scripts)
  - `style-src 'self' 'unsafe-inline'` (required for UI styling)
  - `img-src 'self' data: blob:`
  - `font-src 'self' data:`
  - `connect-src 'self'`
  - `frame-ancestors 'none'` (prevents clickjacking framing across all domains)
  - `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`
- **Permissions-Policy**:
  - `camera=(), microphone=(), geolocation=(), browsing-topics=(), payment=()`
- **Transport & Framing**:
  - `X-Frame-Options: DENY`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: strict-origin-when-cross-origin`
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`

---

## 5. Production Startup Guard (`backend/config.py`)

When `ARGON_ENV=production`, `validate_startup_config()` runs at process startup and aborts if:

1. **CORS Origins**:
   - Any origin contains wildcard `*`.
   - Any origin uses the unencrypted `http://` scheme (only `https://` origins allowed).
2. **Mandatory Secrets Missing**:
   - `ARGON_JWT_SECRET` (<32 chars or unset).
   - `ARGON_DATA_KEY` (Fernet field encryption key unset).
   - `ARGON_AUDIT_KEY` (<32 chars or unset).
   - `REDIS_URL` (unset).
3. **Insecure Lab Flags Enabled**:
   - `ARGON_SEED_DEMO=1`, `ARGON_ALLOW_FIXTURES=1`, or `ARGON_LAB_SIMULATION=1`.

---

## 6. Production Deployment Runbook

### Step 1: Prepare Environment Secrets (`.env`)

Generate cryptographically secure keys (never reuse development keys):

```bash
# Generate 48-byte secrets
export ARGON_JWT_SECRET=$(openssl rand -hex 32)
export ARGON_AUDIT_KEY=$(openssl rand -hex 32)
export ARGON_DATA_KEY=$(python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
export TOR_CONTROL_PASSWORD=$(openssl rand -hex 16)
export POSTGRES_PASSWORD=$(openssl rand -hex 24)
export ARGON_CORS_ORIGINS="https://workstation.example.org"
export ARGON_DOMAIN="workstation.example.org"
```

Save these variables to your production `.env` file (mode `0600`).

### Step 2: Apply Database Migrations

Run Alembic migrations to apply the schema and least-privilege audit triggers:

```bash
docker compose -f docker-compose.prod.yml run --rm argon-api alembic upgrade head
```

### Step 3: Launch the Production Stack

```bash
docker compose -f docker-compose.prod.yml up -d
```

### Step 4: Verify Service Health

Check that all containers report `healthy`:

```bash
docker compose -f docker-compose.prod.yml ps
```

Verify the health endpoint:

```bash
curl -k https://localhost/v1/health
```

Expected JSON response:
```json
{
  "status": "HEALTHY",
  "checks": {
    "database": "CONNECTED",
    "sandbox_backend": "DockerBackend",
    "isolation_level": "CONTAINER"
  }
}
```
