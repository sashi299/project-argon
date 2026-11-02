# Project ARGON Modular API Router Architecture Design Spec

## 1. Overview
This specification details the structural refactoring of Project ARGON's monolithic backend entrypoint ([`backend/main.py`](file:///c:/Users/hp/Downloads/project_argon_v3.1/project-argon-v3.1/backend/main.py), 639 lines) into modular FastAPI APIRouters.

### 1.1 Goals & Non-Goals
- **Goal**: Decompose all 26 endpoints into cohesive, single-responsibility router modules (`health`, `auth`, `search`, `investigations`, `admin`).
- **Goal**: Consolidate shared FastAPI dependencies (database sessions, audit ledger helpers, rate limiters, orchestrator instances) in a dedicated `dependencies.py` module to eliminate circular imports.
- **Goal**: Maintain 100% backward compatibility for all HTTP paths, parameters, schemas, and security middleware.
- **Goal**: Preserve `from main import app` as the primary application interface so all existing unit and integration tests (147 tests) run with zero changes.
- **Non-Goal**: Altering database models, crypto engines, or frontend contracts in this sub-project (reserved for subsequent milestone steps).

---

## 2. Directory Structure & Architecture

```
backend/
├── dependencies.py              # Shared dependencies & singletons
├── main.py                      # App factory, middleware, lifespan, router inclusion
└── routers/
    ├── __init__.py              # Router package re-exports
    ├── health.py                # System & root health endpoints
    ├── auth.py                  # User authentication & profile
    ├── search.py                # Search index, crawler, watchlists, alerts
    ├── investigations.py        # Queries, cases, tasks, snapshots, browser render, session burn
    └── admin.py                 # Admin metrics, audit checkpoints, retention, policy
```

---

## 3. Module Breakdown & Interfaces

### 3.1 `backend/dependencies.py`
Contains shared state and FastAPI dependency functions:
- **Database Session**: `get_db()` yielding SQLAlchemy `SessionLocal`.
- **Audit Logging**: `audit_ledger = PersistentAuditLedger()` and `audit(user, action, object_ref, tenant_id=None)`.
- **Rate Limiters**:
  - `login_throttle = LoginThrottle()`
  - `search_limiter = ActionLimiter(rate=20, per=60)`
  - `investigation_limiter = ActionLimiter(rate=5, per=60)`
  - `export_limiter = ActionLimiter(rate=2, per=60)`
- **Core Orchestrator**: `orchestrator = PlannerReaderOrchestrator(kms_master_key=config.kms_master_key())`.
- **Case Helpers**: `get_case_for(db, user, case_id=None, create=False, title=None)`.
- **Role Helpers**: `admin_user`, `analyst_user`, `require_role(...)`.

### 3.2 `backend/routers/health.py`
- Prefix: None
- Tags: `["Health"]`
- Endpoints:
  - `GET /`: Platform status, version, and documentation link (dev mode only).
  - `GET /v1/health`: Detailed health check verifying database connectivity, audit chain tail integrity, and Tor proxy reachability.

### 3.3 `backend/routers/auth.py`
- Prefix: `/v1/auth`
- Tags: `["Authentication"]`
- Endpoints:
  - `POST /v1/auth/login`: Email/password + TOTP validation, login throttle tracking, and JWT issuance.
  - `GET /v1/auth/me`: Authenticated user profile retrieval.

### 3.4 `backend/routers/search.py`
- Prefix: `/v1`
- Tags: `["Search & Intelligence"]`
- Endpoints:
  - `GET /v1/search`: Query search index with tenant allowlist scoping and rate limiting.
  - `POST /v1/crawler/run`: Trigger crawl cycle over seed list.
  - `GET /v1/crawler/status`: Retrieve crawler queue and crawl cycle state.
  - `POST /v1/watchlists`: Create keyword watchlist for IOC alerting.
  - `GET /v1/watchlists`: List tenant watchlists.
  - `DELETE /v1/watchlists/{watchlist_id}`: Remove watchlist.
  - `GET /v1/alerts`: List active watchlist threat alerts.

### 3.5 `backend/routers/investigations.py`
- Prefix: `/v1`
- Tags: `["Investigations & Sandboxing"]`
- Endpoints:
  - `POST /v1/queries`: Full OSINT investigation pipeline (policy validation -> sandbox execution -> CDR sanitization -> LLM summary).
  - `POST /v1/browser/render`: Ephemeral isolated screenshot rendering.
  - `GET /v1/tasks/{task_id}`: Query background task execution state.
  - `GET /v1/snapshots/{snapshot_id}`: Retrieve sanitized snapshot forensic record with encrypted payload verification.
  - `POST /v1/cases`: Create forensic investigation case.
  - `GET /v1/cases`: List active cases.
  - `POST /v1/cases/{case_id}/export`: Cryptographically signed court-admissible forensic export bundle.
  - `POST /v1/sessions/burn`: Immediate task termination, container kill, and Tor circuit rotation.

### 3.6 `backend/routers/admin.py`
- Prefix: `/v1/admin`
- Tags: `["Admin & Compliance"]`
- Endpoints:
  - `GET /v1/admin/health`: Deep administrative subsystem health.
  - `GET /v1/admin/metrics`: Tenant and global platform metrics.
  - `GET /v1/admin/compliance`: ISO/SOC2 forensic compliance report generation.
  - `GET /v1/admin/audit`: Authenticated audit chain log inspection.
  - `POST /v1/admin/audit/checkpoint`: Force cryptographic audit chain checkpoint and timestamp token creation.
  - `POST /v1/admin/retention/purge`: Trigger manual retention purge sweep.
  - `PUT /v1/admin/policy`: Update tenant domain allowlists, blocked categories, and media controls.

### 3.7 `backend/main.py` (Refactored)
Slim orchestrating module (<100 lines):
- Validates startup configuration (`config.validate_startup_config()`).
- Configures CORS middleware.
- Applies security headers middleware (`apply_security_stack(app)`).
- Registers global exception handlers (`RedisConnectionError`, `InvalidToken`).
- Manages FastAPI `lifespan` for background tasks.
- Mounts all routers:
  ```python
  app.include_router(health.router)
  app.include_router(auth.router)
  app.include_router(search.router)
  app.include_router(investigations.router)
  app.include_router(admin.router)
  ```

---

## 4. Verification & Testing Strategy

1. **Static Analysis & Linting**:
   - `ruff check backend tests` must report 0 errors.
   - `mypy backend` must pass across all modules with 0 errors.
   - `python -m bandit -r backend/ sandbox/ -ll` must report 0 High and 0 Medium security vulnerabilities.
2. **Full Regression Test Suite**:
   - `python -m pytest -q` must run and pass all **147 existing test cases**.
   - Ensure zero test failures across `test_api_and_isolation.py`, `test_auth_and_rbac.py`, `test_audit_and_database.py`, and `test_production_edge.py`.
