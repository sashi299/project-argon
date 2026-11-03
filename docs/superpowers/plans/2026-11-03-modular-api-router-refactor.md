# Modular API Router Architecture Refactoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Refactor monolithic `backend/main.py` (639 lines) into modular FastAPI APIRouters (`health`, `auth`, `search`, `investigations`, `admin`) with zero regression across all 147 tests.

**Architecture:** Extract shared database, audit, rate limiter, and role dependencies into `backend/dependencies.py`. Decompose all 26 endpoints into dedicated router modules under `backend/routers/`. Wire routers and application lifecycle in a slim `backend/main.py` (<100 lines) that preserves identical route paths and client contracts.

**Tech Stack:** FastAPI 0.115+, Pydantic 2.9+, SQLAlchemy 2.0+, Pytest, Ruff, Mypy, Bandit

**Spec:** `docs/superpowers/specs/2026-11-03-modular-api-router-refactor.md`

## Global Constraints
- Every URL path, method, status code, query param, and response model must remain 100% byte-identical.
- `from main import app` must continue to export the fully configured FastAPI application.
- All 147 existing pytest tests must pass without modification.
- Ruff linter checks must pass with 0 errors (`ruff check backend tests`).
- Mypy static typing must pass across all backend files with 0 errors (`mypy backend`).
- Bandit AST security scanning must pass with 0 High and 0 Medium issues (`bandit -r backend/ sandbox/ -ll`).

## Review Focus
- Circular import loops between `main.py`, routers, and `dependencies.py`.
- Missing dependency injections in route handlers (`db=Depends(get_db)`, `user=Depends(get_current_user)`).
- Path prefix duplication (e.g. `/v1/auth/login` becoming `/v1/auth/v1/auth/login`).
- Global exception handler registration (`RedisConnectionError`, `InvalidToken`) remaining active on the root `FastAPI` instance.
- Lifespan background task execution (`retention_scheduler_loop`) persisting on root app startup.

---

### Task 1: Extract Shared Dependencies into `backend/dependencies.py`

**Files:**
- Create: `backend/dependencies.py`
- Modify: `backend/main.py:30-190`
- Test: `tests/test_api_and_isolation.py`

**Interfaces:**
- Produces:
  - `get_db() -> Generator[Session, None, None]`
  - `audit_ledger: PersistentAuditLedger`
  - `audit(user: Dict[str, Any], action: str, object_ref: str, tenant_id: Optional[str] = None) -> Dict[str, Any]`
  - `get_case_for(db: Session, user: Dict[str, Any], case_id: Optional[str] = None, create: bool = False, title: Optional[str] = None) -> CaseModel`
  - `orchestrator: PlannerReaderOrchestrator`
  - `login_throttle: LoginThrottle`
  - `search_limiter: ActionLimiter`
  - `investigation_limiter: ActionLimiter`
  - `export_limiter: ActionLimiter`
  - `admin_user: Callable`
  - `analyst_user: Callable`
  - `get_current_user: Callable`
  - `SYSTEM_TENANT_ID: str`

- [ ] **Step 1: Create `backend/dependencies.py` with shared singletons and dependency helpers**
- [ ] **Step 2: Update `backend/main.py` to import and re-export dependencies**
- [ ] **Step 3: Run pytest on test_api_and_isolation to verify dependencies resolve without errors**
  Run: `python -m pytest tests/test_api_and_isolation.py -k test_root_and_health -v`
  Expected: PASS
- [ ] **Step 4: Commit**
  ```bash
  git add backend/dependencies.py backend/main.py
  git commit -m "refactor(api): extract shared dependencies, singletons, and rate limiters"
  ```

---

### Task 2: Create Health & Auth Routers (`routers/health.py`, `routers/auth.py`)

**Files:**
- Create: `backend/routers/__init__.py`
- Create: `backend/routers/health.py`
- Create: `backend/routers/auth.py`
- Modify: `backend/main.py`
- Test: `tests/test_auth_and_rbac.py`, `tests/test_api_and_isolation.py`

**Interfaces:**
- Consumes: `dependencies.py` (`get_db`, `audit`, `login_throttle`, `get_current_user`, `audit_ledger`)
- Produces:
  - `routers.health.router`: handles `GET /` and `GET /v1/health`
  - `routers.auth.router`: handles `POST /v1/auth/login` and `GET /v1/auth/me`

- [ ] **Step 1: Create `backend/routers/__init__.py`**
- [ ] **Step 2: Implement `routers/health.py` with `GET /` and `GET /v1/health`**
- [ ] **Step 3: Implement `routers/auth.py` with `POST /v1/auth/login` and `GET /v1/auth/me`**
- [ ] **Step 4: Mount `health.router` and `auth.router` in `backend/main.py`**
- [ ] **Step 5: Run auth and health tests**
  Run: `python -m pytest tests/test_auth_and_rbac.py tests/test_api_and_isolation.py -k "test_login or test_root_and_health" -v`
  Expected: PASS
- [ ] **Step 6: Commit**
  ```bash
  git add backend/routers/ backend/main.py
  git commit -m "refactor(api): move health and auth endpoints into dedicated APIRouters"
  ```

---

### Task 3: Create Search & Intelligence Router (`routers/search.py`)

**Files:**
- Create: `backend/routers/search.py`
- Modify: `backend/main.py`
- Test: `tests/test_api_and_isolation.py`, `tests/test_production_edge.py`

**Interfaces:**
- Consumes: `dependencies.py` (`get_db`, `audit`, `search_limiter`, `analyst_user`, `admin_user`)
- Produces:
  - `routers.search.router`: handles `GET /v1/search`, `POST /v1/crawler/run`, `GET /v1/crawler/status`, `POST /v1/watchlists`, `GET /v1/watchlists`, `DELETE /v1/watchlists/{id}`, `GET /v1/alerts`

- [ ] **Step 1: Implement `routers/search.py` with search, crawler, watchlist, and alert endpoints**
- [ ] **Step 2: Mount `search.router` in `backend/main.py`**
- [ ] **Step 3: Run search and crawler tests**
  Run: `python -m pytest tests/test_api_and_isolation.py -k "test_search or test_crawler" -v`
  Expected: PASS
- [ ] **Step 4: Commit**
  ```bash
  git add backend/routers/search.py backend/main.py
  git commit -m "refactor(api): move search, crawler, watchlist, and alert endpoints to search router"
  ```

---

### Task 4: Create Investigations & Sandboxing Router (`routers/investigations.py`)

**Files:**
- Create: `backend/routers/investigations.py`
- Modify: `backend/main.py`
- Test: `tests/test_api_and_isolation.py`, `tests/test_cdr_robustness.py`

**Interfaces:**
- Consumes: `dependencies.py` (`get_db`, `audit`, `investigation_limiter`, `export_limiter`, `analyst_user`, `orchestrator`, `get_case_for`)
- Produces:
  - `routers.investigations.router`: handles `POST /v1/queries`, `POST /v1/browser/render`, `GET /v1/tasks/{id}`, `GET /v1/snapshots/{id}`, `POST /v1/cases`, `GET /v1/cases`, `POST /v1/cases/{id}/export`, `POST /v1/sessions/burn`

- [ ] **Step 1: Implement `routers/investigations.py` with query, case, task, snapshot, render, and burn endpoints**
- [ ] **Step 2: Mount `investigations.router` in `backend/main.py`**
- [ ] **Step 3: Run investigation and session tests**
  Run: `python -m pytest tests/test_api_and_isolation.py -k "test_query or test_case or test_session_burn" -v`
  Expected: PASS
- [ ] **Step 4: Commit**
  ```bash
  git add backend/routers/investigations.py backend/main.py
  git commit -m "refactor(api): move query, case, snapshot, and session burn endpoints to investigations router"
  ```

---

### Task 5: Create Admin & Compliance Router (`routers/admin.py`) & Slim Down `main.py`

**Files:**
- Create: `backend/routers/admin.py`
- Modify: `backend/main.py`
- Test: `tests/test_audit_and_database.py`, `tests/test_api_and_isolation.py`

**Interfaces:**
- Consumes: `dependencies.py` (`get_db`, `audit`, `admin_user`, `audit_ledger`)
- Produces:
  - `routers.admin.router`: handles `GET /v1/admin/health`, `GET /v1/admin/metrics`, `GET /v1/admin/compliance`, `GET /v1/admin/audit`, `POST /v1/admin/audit/checkpoint`, `POST /v1/admin/retention/purge`, `PUT /v1/admin/policy`
  - `backend/main.py`: cleanly orchestrates CORS, security middleware, exception handlers, lifespan, and router mounting

- [ ] **Step 1: Implement `routers/admin.py` with administrative and policy endpoints**
- [ ] **Step 2: Mount `admin.router` in `backend/main.py` and strip all relocated endpoint definitions from `main.py`**
- [ ] **Step 3: Run admin and compliance tests**
  Run: `python -m pytest tests/test_audit_and_database.py tests/test_api_and_isolation.py -k "test_admin or test_policy" -v`
  Expected: PASS
- [ ] **Step 4: Commit**
  ```bash
  git add backend/routers/admin.py backend/main.py
  git commit -m "refactor(api): move admin and compliance endpoints to admin router and slim main.py"
  ```

---

### Task 6: Full Verification & Local Review Suite

**Files:**
- Test: Entire test suite and static analysis tools

- [ ] **Step 1: Run Ruff linter**
  Run: `ruff check backend tests`
  Expected: All checks passed!
- [ ] **Step 2: Run Mypy static type verification**
  Run: `mypy backend`
  Expected: Success: no issues found
- [ ] **Step 3: Run Bandit security scan**
  Run: `python -m bandit -r backend/ sandbox/ -ll`
  Expected: 0 High, 0 Medium issues
- [ ] **Step 4: Run full Pytest suite**
  Run: `python -m pytest -q`
  Expected: 147 passed, 6 skipped
- [ ] **Step 5: Run one-command local reviewer**
  Run: `python scripts/local_review.py`
  Expected: All checks pass cleanly
- [ ] **Step 6: Update `scripts/package_zip.py` clean distribution archive**
  Run: `python scripts/package_zip.py`
  Expected: Clean zip generated (<300 KB)
