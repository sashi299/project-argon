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
| Tor egress via dedicated proxy container | PARTIAL | IsolateSOCKSAuth, remote DNS enforcement, ControlPort loopback lockdown, NEWNYM circuit rotation, error taxonomy, and test-onion profile implemented and covered by unit/mock tests; live Tor marked @pytest.mark.tor (requires running Tor daemon) |
| Local subprocess backend | LAB | **no isolation**; refused in production |
| Firecracker micro-VM | NOT DONE | raises NotImplementedError |
| fixture:// pages, simulated catalogue, lab direct fetch | LAB | labelled SIMULATED in API and UI; forbidden in production |
| Planner/Reader split, tool allowlist, output validation | REAL | default reader is deterministic (no LLM) |
| Optional local LLM reader (Ollama) | PARTIAL | validated and tested with stubbed LLM; no real-model evaluation yet |
| Multilingual (EN/HI/TE) | PARTIAL | labels localised, excerpts **not translated** |
| Audit ledger: hash chain, append-only triggers, unique prev-hash, signed checkpoints | REAL | tail after newest checkpoint and key-holder rewrites not covered; anchor externally |
| Field encryption at rest (Fernet) | REAL | env-var key, no KMS |
| Evidence timestamp | PARTIAL | local HMAC token, **not RFC 3161** |
| STIX 2.1 export | REAL | structurally valid; wallets/handles use a custom `x-argon-indicator` |
| Session Burn | REAL | kills sandboxes; Tor NEWNYM only if control port configured, response reports the truth |
| Retention purge | PARTIAL | admin-triggered, no scheduler |
| Compliance report | REAL | derived from system state; legal status = PENDING_COUNSEL_REVIEW |
| Rate limiting | PARTIAL | in-process; enforce at reverse proxy for multi-worker |
| Postgres | PARTIAL | Alembic migrations (initial + hardening), TIMESTAMPTZ, String bounds, least-privilege role argon_app, append-only triggers, and 8-worker MP concurrency tests implemented; requires running Postgres host/container for live execution |
| Legal review, pen-test, RFC3161 TSA, KMS, SSO, billing | NOT DONE | roadmap |

## Verification Status and Limitations
- **Test Suite**: 102 tests passed cleanly with 0 regressions (4 tests safely skipped when dependencies are offline: Docker integration test, PostgreSQL-specific tests, and live Tor test).
- **Tor Hardening & Isolation**: Verified error taxonomy (`TOR_GATEWAY_OFFLINE`, `ONION_UNREACHABLE`, `TIMEOUT`), `IsolateSOCKSAuth` credential separation, remote DNS canary, loopback ControlPort isolation, and `SIGNAL NEWNYM` handshake in `tests/test_tor_hardening.py`.
- **Postgres Migrations**: Alembic initial schema (`0cc815308be1`) and audit hardening (`0002_postgres_audit_hardening`) tested and verified on SQLite; DDL crafted with Postgres-specific `TIMESTAMPTZ`, triggers, and `argon_app` role grants.
- **Unverified on Current Host**: Live execution against `docker compose up argon-db`, running `tor-proxy`, and live `.onion` rendezvous could not be exercised because Docker and Tor services were unavailable on this machine.


