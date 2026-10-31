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
