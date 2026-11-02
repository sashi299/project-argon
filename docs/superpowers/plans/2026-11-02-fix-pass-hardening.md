# Fix Pass and Architecture Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close all technical debt, cryptographic gaps, vacuous tests, and operational defects identified in the review pass before introducing any new features.

**Architecture:**
- Cryptographic isolation: Strict tenant scoping in `decrypt_field` (failing loudly on decryption failure), consistent `SYSTEM_TENANT_ID` for crawler/catalogue records, MultiFernet error propagation in `rotate_field`, and active `KeyProvider` integration in `crypto.py`.
- RFC 3161 TSA: Non-blocking async HTTP client, honest reporting of `timestamp_valid` as `"IMPRINT_ONLY_UNVERIFIED_SIGNATURE"` until full CMS signature verification is wired.
- Network & Sandbox Isolation: Tor ControlPort placed on dedicated backend network with loopback publication, non-blocking Docker info checks, atomic Redis Lua rate-limiting returning 503 on failure, and secure compose network segmentation without mounting docker.sock.
- Frontend & Edge Hardening: Frontend Dockerfile, clean API path resolution (fixing double `/v1`), Next.js CSP nonce middleware, and Playwright CSP hydration verification.
- Empirical Documentation: Honest status downgrades to `PARTIAL` for unverified production controls, and a dedicated "Known Issues" section.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy, Cryptography (MultiFernet, HKDF), Redis (Lua scripts), ASN.1 TSP (`asn1crypto`), Next.js 14, Docker Compose, Pytest, Playwright.

**Spec:** User Review Fix Requirements (Items 1-10) and `docs/IMPLEMENTATION_STATUS.md`.

## Global Constraints
- Every cryptographic failure must fail closed and raise loudly (no silent fallback strings).
- Secrets must never be committed to repository files.
- `ARGON_ALLOW_LOCAL_SANDBOX` must strictly equal `"1"`.
- All tests must pass cleanly (`pytest -q` maintains $\ge 126$ passing tests).
- All changes must be backed by behavioral unit or integration tests.

## Review Focus
- Tenant data cross-talk: Decrypting tenant A's field with tenant B's context must raise `InvalidToken`.
- STIX export payload: Exported patterns must contain plaintext decrypted indicators, never `[ENCRYPTED...]`.
- Redis atomic failure: Redis connection drop under rate limiting must return HTTP 503 Service Unavailable.
- Sandbox isolation: Unknown `SANDBOX_BACKEND` must raise `ValueError`.
- Next.js CSP: Script nonce must allow full client-side React hydration with zero console CSP violations.

---

### Task 1: Fix STIX Export & Loud Cryptographic Decryption
**Files:**
- Modify: `backend/crypto.py:98-130`
- Modify: `backend/main.py:381-409`
- Modify: `tests/test_crypto_hardening.py`
- Modify: `tests/test_api_and_isolation.py`

**Steps:**
- [ ] In `backend/crypto.py`: update `decrypt_field` so that missing keys or `InvalidToken` raises loudly (`RuntimeError` / `InvalidToken`) instead of returning `"[ENCRYPTED...]"` strings.
- [ ] In `backend/main.py` line 392: update `export_case_report` to pass `tenant_id=case.tenant_id` to `decrypt_field(ent.value_enc, tenant_id=case.tenant_id)`.
- [ ] In `tests/test_api_and_isolation.py`: add `test_stix_export_contains_real_ioc_values_no_encrypted_strings` asserting exported STIX patterns contain the real plaintext decrypted value and never `ENCRYPTED`.
- [ ] Run `pytest tests/test_api_and_isolation.py tests/test_crypto_hardening.py` and verify all tests pass.

---

### Task 2: Consistent Catalogue Key Domain & Key Rotation Reporting
**Files:**
- Modify: `backend/crawler_service.py:95-108`
- Modify: `backend/crypto.py:115-130`
- Modify: `backend/manage.py:40-125`
- Test: `tests/test_crypto_hardening.py`

**Steps:**
- [ ] In `backend/crawler_service.py`: ensure catalogue snapshots and entities are encrypted using `SYSTEM_TENANT_ID`: `encrypt_field(md, tenant_id=SYSTEM_TENANT_ID)` and `encrypt_field(ent["value"], tenant_id=SYSTEM_TENANT_ID)`.
- [ ] In `backend/crypto.py`: update `rotate_field` so that `InvalidToken` is raised instead of silently returning the unrotated value.
- [ ] In `backend/manage.py`: wrap `rotate_field` calls in try/except `InvalidToken`, track `total_failed`, and print failure count alongside success count.
- [ ] In `tests/test_crypto_hardening.py`: verify that catalogue records encrypted with `SYSTEM_TENANT_ID` rotate properly and corrupt tokens increment the failure count.
- [ ] Run `pytest tests/test_crypto_hardening.py` to confirm.

---

### Task 3: TSA Async HTTP & Honest Imprint-Only Verification Reporting
**Files:**
- Modify: `backend/tsa.py`
- Modify: `backend/main.py:330-338`
- Test: `tests/test_crypto_hardening.py`

**Steps:**
- [ ] In `backend/tsa.py`: replace blocking `httpx.post` with non-blocking async `httpx.AsyncClient` in `request_timestamp_async()`, providing synchronous fallback via event loop runner.
- [ ] In `backend/tsa.py` and `backend/main.py`: report `timestamp_valid` as `"IMPRINT_ONLY_UNVERIFIED_SIGNATURE"` when an RFC 3161 token matches the digest but CMS signature/certificate chain has not been verified against a TSA CA bundle.
- [ ] Update docstrings in `backend/tsa.py` and tests in `tests/test_crypto_hardening.py` to assert `"IMPRINT_ONLY_UNVERIFIED_SIGNATURE"` is honestly reported.
- [ ] Run `pytest tests/test_crypto_hardening.py` to verify.

---

### Task 4: Connect `crypto.py` to `KeyProvider` & Config Audit Key
**Files:**
- Modify: `backend/crypto.py:24-33`
- Modify: `backend/config.py:40-47`
- Test: `tests/test_crypto_hardening.py`

**Steps:**
- [ ] In `backend/crypto.py`: modify `_get_raw_keys()` to obtain data keys via `kms.get_key_provider().get_data_keys()`.
- [ ] In `backend/config.py`: ensure `audit_hmac_key()` obtains the audit key via `kms.get_key_provider().get_audit_key()`.
- [ ] Verify active KeyProvider is used seamlessly across `encrypt_field`, `decrypt_field`, and compliance report generation.
- [ ] Run `pytest tests/test_crypto_hardening.py` to verify.

---

### Task 5: Tor ControlPort Network Isolation & Real Authenticate/Newnym Integration Test
**Files:**
- Modify: `tor-proxy/torrc.template`
- Modify: `docker-compose.prod.yml`
- Modify: `backend/sandbox_bridge.py`
- Modify: `tests/test_tor_hardening.py`

**Steps:**
- [ ] In `tor-proxy/torrc.template`: bind `ControlPort 0.0.0.0:9051` inside container, but route strictly via internal backend network.
- [ ] In `docker-compose.prod.yml`: attach Tor ControlPort only to `argon-backend-net`, publish strictly to `127.0.0.1:9051:9051` on host, and keep sandbox containers isolated on `argon-sandbox-net`.
- [ ] In `tests/test_tor_hardening.py`: replace text-only file assertion with a real behavioral test that sends `AUTHENTICATE` + `SIGNAL NEWNYM` to the mock/real control port server, and a docker-gated test (`@pytest.mark.docker`) for live Tor container validation.
- [ ] Run `pytest tests/test_tor_hardening.py` to verify.

---

### Task 6: Docker Compose Production Hardening, Frontend Dockerfile, CSP Nonces & Clean API Paths
**Files:**
- Modify: `docker-compose.prod.yml`
- Create: `frontend/Dockerfile`
- Modify: `frontend/next.config.js`
- Create: `frontend/src/middleware.ts`
- Modify: `frontend/src/app/page.tsx`
- Create: `docs/sandbox_runner.md`
- Test: `tests/test_production_edge.py`

**Steps:**
- [ ] In `docker-compose.prod.yml`: separate networks into `argon-sandbox-net` (tor-proxy + sandbox only) and `argon-backend-net` (api, db, redis, tor control port); add Redis `--requirepass` and configure `REDIS_URL` with password.
- [ ] Author `docs/sandbox_runner.md` specifying the unprivileged sandbox-runner architecture (gRPC/HTTP worker daemon that does NOT mount `docker.sock` into the API container).
- [ ] Create multi-stage production `frontend/Dockerfile` (`node:20-alpine`, `npm run build`, `npm start`).
- [ ] Fix double `/v1` prefix: ensure `NEXT_PUBLIC_API_URL` does not duplicate `/v1` across frontend code and environment configs.
- [ ] Implement CSP nonce middleware in `frontend/src/middleware.ts` generating unique cryptographically secure nonces per request, injecting them into Next.js headers.
- [ ] Add Playwright verification in `tests/test_production_edge.py` asserting Next.js hydrates cleanly without CSP violation errors.

---

### Task 7: Atomic Redis Rate Limiting & 503 Fail-Closed Handling
**Files:**
- Modify: `backend/rate_limiting.py`
- Modify: `backend/main.py:155-180,215-225`
- Test: `tests/test_production_edge.py`

**Steps:**
- [ ] In `backend/rate_limiting.py`: delete the unreachable duplicate code block in `InProcessSandboxLaunchLimiter`.
- [ ] In `backend/rate_limiting.py`: rewrite Redis sliding-window check and sandbox quota check using atomic Lua scripts to eliminate race conditions between count check and record insertion.
- [ ] In `backend/main.py`: catch `RedisConnectionError` in rate-limit middleware / endpoints and return HTTP 503 (`Service Unavailable: Rate limiting service unavailable (fail closed)`).
- [ ] In `tests/test_production_edge.py`: add tests verifying atomic Lua execution and HTTP 503 response when Redis fails in production mode.

---

### Task 8: Sandbox Backend Hardening (Strict Allow Flags & Non-Blocking Docker Info)
**Files:**
- Modify: `backend/sandbox_backends.py`
- Test: `tests/test_sandbox_backends.py`

**Steps:**
- [ ] In `backend/sandbox_backends.py`: raise `ValueError(f"UNKNOWN_SANDBOX_BACKEND: '{backend_type}' is not recognized")` when an invalid backend is requested (no silent fallback).
- [ ] Enforce strict equality: `os.getenv("ARGON_ALLOW_LOCAL_SANDBOX") == "1"`.
- [ ] Convert `is_gvisor_runtime_registered` to execute without blocking the asyncio event loop using `asyncio.to_thread` or non-blocking subprocess runner.
- [ ] Update `tests/test_sandbox_backends.py` to verify unknown backend rejection and strict `"1"` flag enforcement.

---

### Task 9: Replace Vacuous Tests with Behavioral Tests
**Files:**
- Modify: `tests/test_tor_hardening.py`
- Test: `tests/test_tor_hardening.py`

**Steps:**
- [ ] Replace text-only file assertion in `test_remote_dns_enforcement_and_canary` with a behavioral test intercepting network socket lookups during sandbox worker execution, verifying zero `.onion` queries resolve via host DNS.
- [ ] Replace text-only assertion in `test_control_port_isolation_and_lockdown` with network topology validation and live protocol interaction.
- [ ] Run `pytest tests/test_tor_hardening.py` to confirm.

---

### Task 10: Honest Status Downgrades & Known Issues Documentation
**Files:**
- Modify: `docs/IMPLEMENTATION_STATUS.md`
- Modify: `docs/REVIEW_FIXES.md`

**Steps:**
- [ ] Downgrade the following items in `docs/IMPLEMENTATION_STATUS.md` from `REAL` to `PARTIAL`:
  - `Rate limiting`: PARTIAL (Redis sliding-window with Lua scripts; unverified on multi-node Redis cluster).
  - `Edge Reverse Proxy`: PARTIAL (Caddy/Nginx configs tested with mock/dev TLS; unverified on live public IP with real CA certs).
  - `Evidence timestamp`: PARTIAL (RFC 3161 message imprint matched; CMS signature and cert chain verification against trusted CA bundle not yet implemented, reported as `IMPRINT_ONLY_UNVERIFIED_SIGNATURE`).
  - `Field encryption at rest`: PARTIAL (MultiFernet rotation and per-tenant HKDF tested; live AWS KMS / Vault unexercised).
  - `Audit anchoring`: PARTIAL (Local directory store tested; live S3 Object Lock bucket unexercised).
- [ ] Add a comprehensive `## Known Issues & Roadmap Gaps` section explicitly detailing each limitation.
- [ ] Update `docs/REVIEW_FIXES.md` with fix summaries for all 10 items.
- [ ] Run full `pytest -q` to verify green test suite ($\ge 126$ passed, 5 skipped).
