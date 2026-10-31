# v3.0 -> v3.1 review fixes (finding -> fix -> test)

## Critical
| # | v3.0 problem | v3.1 fix | Test |
|---|---|---|---|
| 1 | No token => implicit admin (`ARGON_STRICT_AUTH` default 0) | `get_current_user` always requires a token; user re-validated in DB | `test_no_token_is_rejected_everywhere` |
| 2 | Hardcoded JWT secret | env only; production refuses to start; dev uses random ephemeral key | `test_jwt_forged_*`, `test_production_refuses_unsafe_config` |
| 3 | Most endpoints unauthenticated | every data/admin route has a role dependency | same as #1 + `test_roles` |
| 4 | SSRF + direct non-Tor fetch from server | `url_guard` in backend AND sandbox; httpx path only with `ARGON_LAB_SIMULATION=1`; default = refuse (`TOR_GATEWAY_OFFLINE`) | `test_ssrf_*`, `test_worker_rejects_without_tor_*` |
| 5 | Hardcoded tenant/actor in audit | identity taken from token everywhere | `test_tenant_isolation`, `test_admin_endpoints` |
| 6 | Default creds, shared well-known TOTP secret, hashes overwritten each start | removed; demo seeding opt-in, random secrets, never overwrites; `manage.py` CLI | `test_no_hardcoded_credentials_in_source` |

## High
| Finding | Fix |
|---|---|
| Vacuous egress test | static compose topology tests + Docker integration test (skipped without Docker) + command hardening test |
| Vacuous prompt-injection test | tool-call schema tests + adversarial LLM-output validator tests (stubbed hostile LLM) |
| Allowlist substring bypass, keyword false positives, `fixture://` bypass | exact-host match, word-boundary patterns, Unicode normalisation, fixtures gated by env |
| Docker silent fallback, wrong env var, undefined network | fail-closed Docker backend, `SANDBOX_BACKEND`, compose defines `argon-internal` (internal) + `argon-egress`, separate tor-proxy |
| Backend secrets leaked into worker env | whitelisted worker environment |
| Simulated data presented as real | `data_origin`/`simulated` fields, `[SIMULATED]` titles, UI banner; invented real-looking onion names removed |
| Fake known-bad hashes | list loaded from operator file; empty by default |
| media CDR not wired; synthetic-only screenshot | all screenshots re-encoded via media CDR; non-HTML bodies handled as metadata |
| "100% purged" denylist CDR | allowlist sanitiser (nh3); markup escaped; underscore-escaping bug fixed (it corrupted IOCs) |
| IOC extraction on raw hostile HTML | sanitised text only |

## Medium
Audit race/fork (lock + UNIQUE prev-hash + retry), append-only triggers, signed checkpoints, `text_enc`/`value_enc` now really encrypted,
compliance report derived instead of asserted, CORS/CSP/rate-limit hardening, real timestamp token, Session Burn kills processes and reports Tor truthfully,
frontend env-based API URL + auth on all calls, crawler admin-only, tenant-scoped alerts, retention purge, STIX bundle made structurally valid,
`/v1/health` made cheap (deep chain check moved to `/v1/admin/health`), browser mode no longer silently widened CURATED -> INVESTIGATOR,
search no longer pads unrelated results, case-id mismatch in STIX export button fixed.

## Hygiene
`.gitignore`, no DB files or `node_modules` in the archive, `requirements*.txt` completed (PyJWT, pyotp, cryptography, nh3, httpx ...), backend `Dockerfile` non-root,
Postgres driver fixed (`psycopg2`), stale handoff/plan docs replaced by `IMPLEMENTATION_STATUS.md`.

## PostgreSQL First-Class Backend Integration
- **Dialect fixes**: Converted all `DateTime` columns to `DateTime(timezone=True)` for PostgreSQL `TIMESTAMPTZ` compatibility; expanded URL and token string bounds (`AlertModel.source_url` to `String(2048)`, `timestamp_token` to `String(256)`).
- **Alembic migrations**: Introduced Alembic schema migrations in `backend/alembic/` (`0cc815308be1_initial_schema.py` and `0002_postgres_audit_hardening.py`); production relies on `alembic upgrade head` rather than `create_all()`.
- **Audit Hardening & Least-Privilege Role**: Hardening migration applies `argon_audit_append_only()` triggers to reject `UPDATE` and `DELETE` on audit tables; configures least-privilege role `argon_app` with restricted permissions.
- **Multiprocessing Concurrency**: Added 8-worker x 50-append test to verify unbroken audit chain under high process contention with `pg_advisory_xact_lock` and jittered backoff.
- **Removed Unused Infrastructure**: Replaced `pgvector` with standard `postgres:16-alpine` in `docker-compose.yml` since vector search is not used by the in-memory inverted index.
- **Pytest Switch**: Added `--postgres` CLI option / `ARGON_TEST_POSTGRES` switch in `tests/conftest.py` with SQLite default.

## Tor Path Hardening & Egress Isolation
- **Per-Task Circuit Isolation**: Added `IsolateSOCKSAuth` in `torrc.template` and injected per-task authentication credentials in `sandbox/cdr_worker.py` so concurrent research tasks never share circuits or streams.
- **Remote DNS Enforcement**: Configured Firefox user preferences with `network.proxy.socks_remote_dns=True` and `torrc.template` with `SafeSocks 1`; added DNS canary test verifying `.onion` queries never resolve locally.
- **ControlPort Lockdown**: Bound Tor `ControlPort` to `127.0.0.1:9051` in `torrc.template`, published strictly to host localhost so internal sandbox containers cannot reach or tamper with circuit governance.
- **Error Taxonomy & Retries**: Structured clear error categorization (`TOR_GATEWAY_OFFLINE`, `ONION_UNREACHABLE`, `TIMEOUT`, `REJECTED_TARGET`, `QUARANTINED_ABUSE_HIT`) with exponential backoff on transient errors and friendly UI error formatting in `frontend/src/app/page.tsx`.
- **Benign Test Onion Profile**: Added `test-onion` compose profile running a static Nginx service with its own ephemeral hidden service for safe synthetic end-to-end testing without third-party dark web access.
- **Documentation**: Authored `docs/tor.md` covering architecture, circuit isolation, remote DNS, and error handling.

## Multi-Tier Sandbox Isolation Hardening (gVisor & Firecracker)
- **GVisorBackend**: Implemented `GVisorBackend(DockerBackend)` with isolation level `CONTAINER_GVISOR` adding `--runtime=runsc` alongside all existing container hardening flags (`--read-only`, `--cap-drop=ALL`, `no-new-privileges:true`, pids/memory/cpu caps, internal network, and restricted tmpfs mounts).
- **Fail-Closed Runtime Detection**: Detects gVisor via the Docker daemon (`docker info --format '{{json .Runtimes}}'` contains `runsc`), cached with a 30s TTL. Fails closed with `GVISOR_UNAVAILABLE` (or `DOCKER_UNAVAILABLE`) if absent; never silently falls back to unhardened runtimes.
- **Production Backend Policy**: `get_sandbox_backend()` defaults to `gvisor` if `runsc` is registered in Docker, else `docker`. Refuses `SANDBOX_BACKEND=local` in production with `LOCAL_SANDBOX_DISABLED` (unless overridden with explicit dev flag `ARGON_ALLOW_LOCAL_SANDBOX=1`).
- **Standardized Isolation Levels**: Strictly standardized `isolation_level` strings across all backends: `NONE_PROCESS_ONLY_DEV`, `CONTAINER`, `CONTAINER_GVISOR`, and `MICROVM_NOT_IMPLEMENTED`, surfaced in `/v1/health` and `/v1/admin/compliance`.
- **Firecracker microVM Architecture**: Designed hardware-isolated microVM architecture in `docs/firecracker_design.md` detailing jailer boundaries (cgroups v2, chroot, UID/GID drop, seccomp), copy-on-write snapshot restore, one-way `AF_VSOCK` data channel without guest NICs, and dm-verity rootfs verification. Retained honest `NotImplementedError` as host lacks Linux KVM (`/dev/kvm`).
- **Empirical Benchmarks**: Measured real local execution performance on this host in `docs/benchmarks.md` (cold start: 531.66 ms, p95: 533.53 ms, memory: 25.87 MB). Recorded `NOT MEASURED` with technical reasons for Docker, gVisor, and Firecracker.
- **Documentation**: Authored `docs/gvisor.md` (installation, verification, and fail-closed rules), `docs/firecracker_design.md` (microVM architecture), and `docs/benchmarks.md` (measured and unmeasured isolation metrics).

## Production Edge, Redis Rate Limiting & Frontend CSP
- **Reverse Proxy Edge Configurations**: Created `deploy/Caddyfile` and `deploy/nginx.conf` enforcing TLS 1.3 only, HSTS (`max-age=31536000; includeSubDomains; preload`), 10MB body limits, 5s-60s timeouts, and stripping client-provided `X-Forwarded-For` before setting the real client IP.
- **Trusted Proxy Semantics**: Configured backend `_client_ip` to trust `X-Forwarded-For` only when `ARGON_TRUSTED_PROXY=1` is explicitly set behind the trusted reverse proxy, preventing client IP spoofing and rate-limit evasion.
- **Production Compose Stack**: Created `docker-compose.prod.yml` orchestrating `reverse-proxy`, `argon-api`, `argon-frontend`, `argon-db`, `argon-redis`, and `tor-proxy` with isolated networks (`argon-public`, `argon-internal`, `argon-egress`) and explicit container healthchecks.
- **Redis-Backed Sliding-Window Limiter**: Replaced in-process limits with Redis ZSET sliding-window rate limiters in `backend/rate_limiting.py` for global per-IP requests (240 RPM), login failures per (email, IP) with 5-failure lockout, and dual-layer sandbox launch quotas per user (10/min) and per tenant (30/min).
- **Fail-Closed Redis Policy**: Required `REDIS_URL` in production; missing Redis or connection drop fails closed (`RedisConnectionError`) rather than falling back. In-process memory limiters are retained strictly as a fallback in dev/test (`config.IS_DEV`).
- **Frontend Security Headers & CSP**: Added `frontend/next.config.js` enforcing strict CSP with zero `'unsafe-inline'` for scripts, `frame-ancestors 'none'`, and restricted `Permissions-Policy`.
- **CORS Production Guard**: Added startup validation in `backend/config.py` refusing to boot in production if `ARGON_CORS_ORIGINS` contains `*` or unencrypted `http://` schemes.
- **Documentation**: Authored `docs/deployment.md` covering edge architecture, proxy configuration, Redis rate limiting, CSP, startup checks, and production deployment runbook.

## Cryptographic Hardening & Audit Anchoring
- **MultiFernet Key Rotation**: Replaced single-Fernet key with `MultiFernet` supporting comma-separated `ARGON_DATA_KEYS`. The primary key encrypts new values while all configured keys attempt decryption, enabling zero-downtime key rotation.
- **Per-Tenant Key Isolation via HKDF**: Derived tenant-specific encryption keys using HKDF-SHA256 from master keys salted with `tenant_id`. Cryptographic isolation tests prove Tenant A cannot decrypt Tenant B's data even with same master key.
- **KMS Abstraction Layer**: Built `KeyProvider` interface in `backend/kms.py` with `EnvKeyProvider` (default), `MockKeyProvider` (testing), `AwsKmsKeyProvider`, and `HashiCorpVaultKeyProvider` (optional cloud integrations). Fails closed in production if keys cannot be retrieved.
- **RFC 3161 Timestamp Authority (TSA)**: Implemented ASN.1 DER `TimeStampReq` generation and `TimeStampResp` verification in `backend/tsa.py` via `asn1crypto.tsp`. Persists DER tokens and reports `timestamp_type` (`RFC3161_TSA` or fallback `LOCAL_HMAC`) on snapshot evidence.
- **External Audit Anchoring**: Created append-only checkpoint anchoring interface (`AuditAnchorStore`) with `LocalDirectoryAnchorStore` and `S3ObjectLockAnchorStore` in `backend/audit_anchoring.py`. Added scheduled publishing task and verified tampering detection in `PersistentAuditLedger.verify_integrity(external=True)`.
- **Key Rotation CLI**: Added `python -m backend.manage rotate-data-key` supporting `--batch-size` and `--dry-run` to systematically re-encrypt legacy database fields (`QueryModel.text_enc`, `SnapshotModel.sanitised_text`, `EntityModel.value_enc`, `SummaryModel.text`) under new primary keys.
- **Active Crypto Compliance Telemetry**: Updated `/v1/admin/compliance` to report active `KeyProvider`, MultiFernet status, active TSA client, and audit anchor status derived directly from system state.
- **Documentation & Threat Table**: Authored `docs/crypto.md` with complete architecture, runbook commands, and a comprehensive Threat Table documenting what each cryptographic control protects against and what it does NOT protect against.



