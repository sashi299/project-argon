# Implementation Status (v3.1) - what is real, simulated, or not done

Legend: **REAL** implemented and covered by tests | **LAB** works only in dev/test with synthetic data | **PARTIAL** | **NOT DONE**

| Area | Status | Notes |
|---|---|---|
| AuthN/Z: JWT, RBAC, mandatory TOTP MFA, lockout, user re-validation per request | REAL | secrets from env; production refuses to start without them |
| Tenant isolation (cases, snapshots, tasks, watchlists, alerts, exports) | REAL | tested with a second tenant |
| SSRF guard + exact-host allowlist + word-boundary category filter | REAL | baseline filter only - **not** an ML classifier |
| Policy engine uses admin-configured tenant policy | REAL | TLD-wide wildcards refused |
| HTML CDR (allowlist sanitiser nh3 -> Markdown, markup escaped) | REAL | fuzz corpus is small (see tests); not formally verified |
| Image CDR (re-encode to WebP, metadata stripped, size/pixel caps) | REAL | cannot remove pixel-domain steganography |
| Binary/executable handling (metadata only, never delivered) | REAL | |
| Hash-match against known-bad list | PARTIAL | loader works; **list is operator-supplied, none bundled** (vetted-access dependency) |
| Docker sandbox backend (read-only, caps dropped, internal-only network) | PARTIAL | code + static tests; **not exercised in CI here (no Docker available)** - run the integration test on a Docker host |
| gVisor (runsc) sandbox backend | PARTIAL | `GVisorBackend` implemented with `--runtime=runsc`, fails closed with `GVISOR_UNAVAILABLE` if runsc is unregistered; tested with mocks; live runsc requires Linux host with Docker |
| Production sandbox runner (unprivileged daemon) | NOT DONE | Architecture documented in docs/sandbox_runner.md; production refuses to start with SANDBOX_BACKEND=docker/gvisor without ARGON_SANDBOX_RUNNER_URL |
| Tor egress via dedicated proxy container | PARTIAL | IsolateSOCKSAuth, remote DNS enforcement, ControlPort isolated to internal argon-control-net (no host port publishing), NEWNYM circuit rotation, error taxonomy, and test-onion profile implemented and covered by unit/mock tests; live Tor marked @pytest.mark.tor (requires running Tor daemon) |
| Local subprocess backend | LAB | **no isolation**; refused in production |
| Firecracker micro-VM | NOT DONE | `docs/firecracker_design.md` written covering jailer, snapshot restore, vsock one-way result channel, and dm-verity rootfs; raises NotImplementedError on hosts without /dev/kvm; isolation level `MICROVM_NOT_IMPLEMENTED` |
| fixture:// pages, simulated catalogue, lab direct fetch | LAB | labelled SIMULATED in API and UI; forbidden in production |
| Planner/Reader split, tool allowlist, output validation | REAL | default reader is deterministic (no LLM) |
| Optional local LLM reader (Ollama) | PARTIAL | validated and tested with stubbed LLM; no real-model evaluation yet |
| Multilingual (EN/HI/TE) | PARTIAL | labels localised, excerpts **not translated** |
| Audit ledger: hash chain, append-only triggers, unique prev-hash, signed checkpoints | PARTIAL | Hash chain, append-only triggers, and LocalDirectoryAnchorStore verified; live S3 Object Lock bucket with WORM immutability unexercised |
| Field encryption at rest (Fernet) | PARTIAL | MultiFernet rotation (ARGON_DATA_KEYS), HKDF-SHA256 per-tenant key derivation, KMS abstraction with in-memory TTL caching (ARGON_KMS_CACHE_TTL_SEC) and failure refresh, manage.py rotate-data-key; live AWS KMS and Vault unexercised |
| Evidence timestamp | PARTIAL | RFC 3161 async client with message imprint validation and LOCAL_HMAC fallback; timestamp_valid is strictly boolean (False when CMS signature is unverified, True for LOCAL_HMAC); detailed status reported in timestamp_verification |
| STIX 2.1 export | REAL | structurally valid; wallets/handles use a custom `x-argon-indicator` |
| Session Burn | REAL | kills sandboxes; Tor NEWNYM only if control port configured, response reports the truth |
| Retention purge | PARTIAL | admin-triggered, no scheduler |
| Compliance report | REAL | derived from system state; legal status = PENDING_COUNSEL_REVIEW |
| Rate limiting | PARTIAL | Pure-Lua atomic Redis sliding-window limiters (no mock branch fallbacks; verified with fakeredis); 503 fail-closed on Redis failure; unverified on multi-node Redis clusters |
| Edge Reverse Proxy (TLS 1.3, HSTS, Caddy/Nginx, CSP) | PARTIAL | Caddy/Nginx configs, Next.js CSP nonce middleware, Playwright hydration verified; unverified on public IP with live CA certs |
| Postgres | PARTIAL | Alembic migrations (initial + hardening), TIMESTAMPTZ, String bounds, least-privilege role argon_app, append-only triggers, and 8-worker MP concurrency tests implemented; requires running Postgres host/container for live execution |
| Legal review, pen-test, SSO, billing | NOT DONE | roadmap |

## Verification Status and Limitations
- **Test Suite**: 141 passed, 6 skipped across 147 collected tests in 28.51s.
  - `tests/test_audit_and_database.py:131` (`test_postgres_multiprocessing_concurrency`): requires running PostgreSQL instance (`--postgres`).
  - `tests/test_audit_and_database.py:167` (`test_postgres_least_privilege_role_and_triggers`): requires running PostgreSQL instance (`--postgres`).
  - `tests/test_egress_topology.py:52` (`test_dynamic_sandbox_cannot_reach_internet`): requires Docker daemon for live container sandbox execution.
  - `tests/test_production_edge.py:219` (`test_live_redis_container_integration`): requires live Redis container listening at 127.0.0.1:6379.
  - `tests/test_tor_hardening.py:138` (`test_docker_live_tor_control_port_exchange`): requires Docker Tor container with ControlPort listening at 127.0.0.1:9051.
  - `tests/test_tor_hardening.py:206` (`test_live_tor_fetch_and_sanitization`): requires live Tor SOCKS proxy reaching `.onion` hidden services.
- **Cryptographic Hardening & Key Rotation**: MultiFernet key rotation (`ARGON_DATA_KEYS`), per-tenant HKDF-SHA256 key isolation, KMS abstraction (`KeyProvider`, `EnvKeyProvider`, `AwsKmsKeyProvider`, `HashiCorpVaultKeyProvider`), and batch re-encryption CLI (`manage.py rotate-data-key`) tested and verified.
- **RFC 3161 Timestamping**: Implemented ASN.1 `TimeStampReq`/`TimeStampResp` via `asn1crypto.tsp` with fallback to `LOCAL_HMAC`, verified against recorded TSA DER fixture.
- **Audit External Anchoring**: Implemented `AuditAnchorStore` (`LocalDirectoryAnchorStore`, `S3ObjectLockAnchorStore`), checkpoint publisher, and tampering detection in `PersistentAuditLedger.verify_integrity(external=True)`.
- **Production Edge & Reverse Proxy**: Authored `deploy/Caddyfile` and `deploy/nginx.conf` enforcing TLS 1.3 only, HSTS, 10MB request caps, upstream timeouts, and stripping client-supplied `X-Forwarded-For`. Integrated production stack in `docker-compose.prod.yml` with healthchecks on all services.
- **Distributed Rate Limiting (Redis)**: Implemented atomic sliding-window rate limiters in `backend/rate_limiting.py` for global per-IP, login throttling per (email, IP), and sandbox launches per user and per tenant. Enforced fail-closed behavior in production and fallback only in dev.
- **Frontend CSP & CORS Guard**: Added `frontend/next.config.js` with strict CSP (zero `'unsafe-inline'` for scripts, `frame-ancestors 'none'`), `Permissions-Policy`, and startup validation in `backend/config.py` rejecting `*` or `http://` CORS origins in production.
- **Isolation Hardening & gVisor**: Added `GVisorBackend` with `--runtime=runsc`, fail-closed detection via `docker info --format '{{json .Runtimes}}'` with 30s TTL cache, production default logic (gVisor if registered, else Docker, never local), and strict isolation levels (`NONE_PROCESS_ONLY_DEV`, `CONTAINER`, `CONTAINER_GVISOR`, `MICROVM_NOT_IMPLEMENTED`).
- **Firecracker Architecture**: Detailed microVM design in `docs/firecracker_design.md` detailing jailer (cgroups v2, chroot, UID/GID drop, seccomp), snapshot restore, one-way `AF_VSOCK` communication, and `dm-verity` rootfs immutability. All performance numbers are marked as unmeasured design targets.
- **Benchmarks**: Measured real local execution performance on this host in `docs/benchmarks.md` (cold start: 531.66 ms, p95 latency: 533.53 ms, memory: 25.87 MB). Docker, gVisor, and Firecracker are honestly recorded as `NOT MEASURED` due to host platform constraints.
- **Tor Hardening & Isolation**: Verified error taxonomy (`TOR_GATEWAY_OFFLINE`, `ONION_UNREACHABLE`, `TIMEOUT`), `IsolateSOCKSAuth` credential separation, remote DNS canary, loopback ControlPort isolation, and `SIGNAL NEWNYM` handshake in `tests/test_tor_hardening.py`.
- **Postgres Migrations**: Alembic initial schema (`0cc815308be1`) and audit hardening (`0002_postgres_audit_hardening`) tested and verified on SQLite; DDL crafted with Postgres-specific `TIMESTAMPTZ`, triggers, and `argon_app` role grants.
- **Unverified on Current Host**:
  - Live AWS KMS and live HashiCorp Vault key retrieval (tested via `MockKeyProvider`; live providers require AWS/Vault credentials and network endpoints).
  - Live public RFC 3161 TSA server roundtrip (tested via fixture and mock TSA server; live public TSA requires internet connectivity and configured TSA URL).
  - Live container execution with `runsc` (gVisor is a Linux-only OCI runtime and Docker daemon was not installed on this Windows host).
  - MicroVM execution with Firecracker (requires Linux KVM `/dev/kvm`, which is not available on this bare-metal Windows host).
  - Live execution against running Redis container (requires running Docker engine / Redis daemon; test marked `@pytest.mark.redis` skips safely when offline).
  - Live execution against `docker compose up argon-db`, running `tor-proxy`, and live `.onion` rendezvous could not be exercised because Docker and Tor daemons were unavailable on this machine.

## Known Issues & Roadmap Gaps

1. **RFC 3161 CMS Signature & Certificate Chain Verification**:
   While `tsa.py` and the API validate that the ASN.1 `TSTInfo` message imprint matches the SHA-256 digest of the forensic evidence, full CMS cryptographic signature verification (authenticating the TSA signing certificate and validating the chain of trust to a root CA via OpenSSL or `rfc3161ng`) is not yet wired. RFC 3161 evidence tokens are honestly reported as `IMPRINT_ONLY_UNVERIFIED_SIGNATURE` in the API and UI until a trusted TSA CA bundle validator is configured.

2. **System Key Domain Scoping for Crawler Data**:
   Crawler catalogue entries and shared entities are encrypted under `SYSTEM_TENANT_ID`. Decryption and key rotation via `manage.py rotate-data-key` must maintain explicit `SYSTEM_TENANT_ID` mapping; cross-tenant decryption of system data is rejected.

3. **External KMS Providers in Production**:
   `AwsKmsKeyProvider` and `HashiCorpVaultKeyProvider` require live external service endpoints and AWS/Vault IAM credentials; they fail closed with `KmsConfigurationError` when unconfigured.

4. **Hardware MicroVMs (Firecracker) & gVisor Runtime**:
   Firecracker microVM isolation requires a Linux KVM host (`/dev/kvm`). On Windows hosts without KVM or Docker, the system falls back to `LocalPlaywrightBackend` in dev/lab mode only (strictly guarded by `ARGON_ALLOW_LOCAL_SANDBOX=1`).

5. **Distributed Redis & Clustering**:
   Redis rate limiters use atomic Lua scripts on single-key and multi-key sorted sets. On Redis Cluster configurations, multi-key scripts require Redis hash tags (e.g. `{tenant_id}`) to ensure co-location on the same hash slot.

6. **Edge TLS & Public DNS**:
   Caddy and Nginx configurations require public DNS and port 80/443 reachability to issue ACME certificates. In dev/test environments, mock TLS or HTTP is used.



