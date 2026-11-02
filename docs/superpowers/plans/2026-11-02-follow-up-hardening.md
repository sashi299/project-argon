# Architecture Hardening Follow-Up Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement rigorous follow-up fixes across sandbox runner validation, pure-Lua rate limiting (with fakeredis), honest boolean timestamp reporting, in-memory KMS key caching with TTL, safe decryption error handling in API handlers, and isolated Tor control networking.

**Architecture:**
- Startup Validation: `config.validate_startup_config` verifies that production deployments with `SANDBOX_BACKEND=docker/gvisor` explicitly configure an external `ARGON_SANDBOX_RUNNER_URL` rather than mounting `docker.sock`, failing closed at boot.
- Pure-Lua Rate Limiting: Remove all mock detection logic (`_should_use_lua`, `MagicMock` introspection) in `rate_limiting.py`. All tests use `fakeredis[lua]` or live Redis.
- Honest Timestamp Verification: Report `timestamp_valid: False` whenever RFC 3161 CMS signature is unverified, alongside detailed `timestamp_verification` string (`IMPRINT_ONLY_UNVERIFIED_SIGNATURE`, `LOCAL_HMAC_VERIFIED`, `INVALID`).
- Cached KMS: Implement memory caching for KMS keys with 300s configurable TTL (`ARGON_KMS_CACHE_TTL_SEC`) and failure invalidation/refresh, avoiding per-field KMS roundtrips.
- Safe Decryption Error Handling: Intercept decryption failures in API handlers, log request ID, record an audit entry, and return HTTP 500 `{"error": "DECRYPTION_FAILED", "request_id": req_id}` without exposing stack traces.
- Network Isolation: Place Tor ControlPort on dedicated internal network `argon-control-net` shared only by `tor-proxy` and `argon-api`.

**Tech Stack:** Python 3.12, FastAPI, Cryptography (MultiFernet, HKDF), Fakeredis (Lua via lupa), Docker Compose, Pytest.

**Spec:** User Follow-up Requirements (Items 1-8).

## Global Constraints
- Cryptographic decryption failures must never emit stack traces to API clients; all failures return HTTP 500 with a unique `request_id` and audit record.
- In production, `SANDBOX_BACKEND=docker/gvisor` requires `ARGON_SANDBOX_RUNNER_URL` or boots fail closed.
- `rate_limiting.py` must contain zero mock-detection or mock-special-casing code.
- `timestamp_valid` must be strictly boolean; RFC 3161 with unverified CMS signature must report `timestamp_valid: False`.
- `get_sandbox_backend()` must never invoke blocking `docker info` on the request path.
- All tests must pass cleanly (`pytest -q` maintains green test suite).

## Review Focus
- Startup fail-closed: Booting production with `SANDBOX_BACKEND=docker` without `ARGON_SANDBOX_RUNNER_URL` must raise `RuntimeError`.
- Redis purity: `rate_limiting.py` contains zero occurrences of `MagicMock` or `_mock_children`.
- Decryption audit: Calling an endpoint on corrupted ciphertext logs an audit event `AUDIT_DECRYPTION_FAILURE` and returns 500 without stack trace.
- KMS cache efficiency: 100 consecutive calls to `encrypt_field` invoke the underlying key provider once.
- Timestamp fidelity: Snapshot with RFC 3161 token returns `timestamp_valid: False` and `timestamp_verification: "IMPRINT_ONLY_UNVERIFIED_SIGNATURE"`.

---

### Task 1: Mark Sandbox Runner NOT DONE & Enforce Startup Guard
**Files:**
- Modify: `docs/IMPLEMENTATION_STATUS.md`
- Modify: `backend/config.py:52-72`
- Modify: `docker-compose.prod.yml:48-70`
- Test: `tests/test_production_edge.py`

**Steps:**
- [ ] In `docs/IMPLEMENTATION_STATUS.md`: mark "Production sandbox runner" as `NOT DONE` (design doc only in `docs/sandbox_runner.md`).
- [ ] In `backend/config.py`: in `validate_startup_config()`, when `not IS_DEV` and `os.getenv("SANDBOX_BACKEND") in ("docker", "gvisor")`, assert `bool(os.getenv("ARGON_SANDBOX_RUNNER_URL"))`, raising `RuntimeError("SANDBOX_RUNNER_UNCONFIGURED: SANDBOX_BACKEND=docker/gvisor in production requires an external sandbox runner endpoint (set ARGON_SANDBOX_RUNNER_URL); mounting docker.sock into argon-api is forbidden.")`.
- [ ] In `docker-compose.prod.yml`: document runner requirement on `argon-api` environment.
- [ ] In `tests/test_production_edge.py`: add test asserting production startup without `ARGON_SANDBOX_RUNNER_URL` raises `RuntimeError`.
- [ ] Run `pytest tests/test_production_edge.py` to confirm.

---

### Task 2: Pure-Lua `rate_limiting.py` & Fakeredis Test Suite
**Files:**
- Modify: `backend/rate_limiting.py`
- Modify: `backend/requirements-dev.txt`
- Modify: `tests/test_production_edge.py`

**Steps:**
- [ ] In `backend/rate_limiting.py`: remove `_should_use_lua`, any mock detection, and pipeline fallbacks for rate limiting. The classes `RedisSlidingWindowLimiter` and `RedisSandboxLaunchLimiter` must execute `self.redis.eval(...)` directly without mock branches.
- [ ] In `backend/requirements-dev.txt`: add `fakeredis[lua]>=2.20.0`.
- [ ] In `tests/test_production_edge.py`: refactor unit tests (`test_redis_sliding_window_limiter`, `test_redis_sandbox_limiter_user_and_tenant`, `test_atomic_lua_sliding_window_and_sandbox_limiter`) to use `fakeredis.FakeRedis()`.
- [ ] Keep `@pytest.mark.redis` for live container test skipped when offline.
- [ ] Extract and display `git diff backend/rate_limiting.py`.
- [ ] Run `pytest tests/test_production_edge.py` to verify all tests pass.

---

### Task 3: Honest Boolean `timestamp_valid` & `timestamp_verification` Status
**Files:**
- Modify: `backend/tsa.py`
- Modify: `backend/main.py:325-340`
- Test: `tests/test_crypto_hardening.py`
- Test: `tests/test_audit_and_database.py`

**Steps:**
- [ ] In `backend/tsa.py`: implement `verify_timestamp_detailed(sha256, token, timestamp_type) -> Tuple[bool, str]`:
  - `LOCAL_HMAC`: if verified, returns `(True, "LOCAL_HMAC_VERIFIED")`; else `(False, "INVALID")`.
  - `RFC_3161`: if imprint matches but CA unverified, returns `(False, "IMPRINT_ONLY_UNVERIFIED_SIGNATURE")`; else `(False, "INVALID")`.
- [ ] In `backend/tsa.py`: keep `verify_timestamp` returning boolean `is_valid` for compatibility.
- [ ] In `backend/main.py`: in `get_snapshot_evidence`, compute `is_valid, verification_status = verify_timestamp_detailed(...)` and return `timestamp_valid: is_valid` (strictly boolean) and `timestamp_verification: verification_status`.
- [ ] In `tests/test_crypto_hardening.py`: verify that RFC 3161 snapshots yield `timestamp_valid is False` and `timestamp_verification == "IMPRINT_ONLY_UNVERIFIED_SIGNATURE"`.
- [ ] Run `pytest tests/test_crypto_hardening.py tests/test_audit_and_database.py` to confirm.

---

### Task 4: In-Memory Key Caching with TTL & Failure Refresh in `kms.py`
**Files:**
- Modify: `backend/kms.py`
- Test: `tests/test_crypto_hardening.py`

**Steps:**
- [ ] In `backend/kms.py`: introduce `CachedKeyProvider` wrapping any `KeyProvider` (or built directly into base/factory), caching data keys and audit key in memory with TTL (default 300s, configurable via `ARGON_KMS_CACHE_TTL_SEC`).
- [ ] Implement `refresh(force: bool = False)` and auto-refresh on decryption failure or cache expiry.
- [ ] In `tests/test_crypto_hardening.py`: add `test_kms_key_caching_and_call_count` counting underlying provider calls across 100 consecutive `encrypt_field` calls (asserting call count == 1).
- [ ] Run `pytest tests/test_crypto_hardening.py` to confirm.

---

### Task 5: Safe Decryption Failure Handling & Audit Logging in API
**Files:**
- Modify: `backend/main.py`
- Test: `tests/test_api_and_isolation.py`

**Steps:**
- [ ] In `backend/main.py`: register global exception handler for `InvalidToken` (and `cryptography.fernet.InvalidToken`):
  - Generate or extract `req_id = request.headers.get("x-request-id") or str(uuid.uuid4())`.
  - Record audit event: `audit_ledger.append(tenant_id, user_id, "AUDIT_DECRYPTION_FAILURE", f"Decryption failure on request {req_id}")`.
  - Return `JSONResponse(status_code=500, content={"error": "DECRYPTION_FAILED", "request_id": req_id})`.
- [ ] In handlers like `get_snapshot_evidence` and `export_case_report`: catch decryption errors or allow exception handler to return clean 500 response without stack trace.
- [ ] In `tests/test_api_and_isolation.py`: add test fetching snapshot with corrupt encrypted ciphertext, asserting HTTP 500, `{"error": "DECRYPTION_FAILED", "request_id": ...}`, and verifying audit event exists in ledger.
- [ ] Run `pytest tests/test_api_and_isolation.py` to confirm.

---

### Task 6: Dedicated Tor `argon-control-net` & Host Port Explanation
**Files:**
- Modify: `docker-compose.prod.yml`
- Modify: `docs/tor.md`

**Steps:**
- [ ] In `docker-compose.prod.yml`: create `argon-control-net` network shared strictly between `tor-proxy` and `argon-api`.
- [ ] Remove `ports: - "127.0.0.1:9051:9051"` from `tor-proxy` on internal network (since Docker ignores port forwarding on `internal: true` networks without an external gateway).
- [ ] Document in `docs/tor.md` and compose why host port publishing cannot work with internal networks, and provide the sanctioned operator pattern (`docker exec` or ephemeral inspection sidecar).

---

### Task 7: Non-Blocking `get_sandbox_backend()` on Request Path
**Files:**
- Modify: `backend/sandbox_backends.py`
- Modify: `backend/main.py`
- Test: `tests/test_sandbox_backends.py`

**Steps:**
- [ ] In `backend/sandbox_backends.py`: pre-cache `_GVISOR_CACHE` at startup; ensure `get_sandbox_backend()` only checks the in-memory cache and never calls `subprocess.run` synchronously on the request path.
- [ ] Ensure `GVisorBackend.execute` uses `is_gvisor_runtime_registered_async`.
- [ ] In `tests/test_sandbox_backends.py`: add test mocking `subprocess.run` with a failure assertion to verify `get_sandbox_backend()` never invokes it on the request path when cache is populated.
- [ ] Run `pytest tests/test_sandbox_backends.py` to confirm.

---

### Task 8: Full Verification, Skipped Test Audit & Commit Diffs
**Files:**
- Modify: `docs/IMPLEMENTATION_STATUS.md`
- Modify: `docs/REVIEW_FIXES.md`

**Steps:**
- [ ] Run full `pytest -q` and capture final line.
- [ ] Audit every skipped test and list reasons.
- [ ] Run `git diff --stat` per commit.
