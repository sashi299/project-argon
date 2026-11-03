import os
import uuid
import json
import logging
import hashlib
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Literal

log = logging.getLogger("argon.api")

from fastapi import FastAPI, HTTPException, Depends, Query, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

import config
config.validate_startup_config()          # fail closed on unsafe production configuration

from models import (
    QueryRequest, InvestigationResponse, IOCEntity, CaseCreateRequest, PolicyUpdateRequest,
    SearchResultItem, BrowserRenderRequest, WatchlistCreateRequest, WatchlistResponse, AlertResponse,
)
from security_policy import evaluate_query_policy, policy_row_to_dict, validate_allowlist_entry
from agent_orchestrator import PlannerReaderOrchestrator, ToolCallRejected
from sandbox_bridge import execute_cdr_worker, terminate_task, rotate_tor_circuits
from sandbox_backends import get_sandbox_backend, init_sandbox_backends
from crawler_service import DarkWebCrawlerService
from search_index import get_search_index
from security_middleware import apply_security_stack, ActionLimiter
from rate_limiting import RedisConnectionError
from compliance import generate_compliance_report
from crypto import encrypt_field, decrypt_field, InvalidToken
from url_guard import validate_target_url
from auth_models import LoginRequest, LoginResponse, UserProfileResponse
from auth import (verify_password, create_access_token, verify_totp, get_current_user, require_role,
                  login_throttle, client_ip, _DUMMY_HASH)
from tsa import create_timestamp_token, verify_timestamp_token_detailed
from database import (
    init_db, SessionLocal, PersistentAuditLedger, UserModel, PolicyModel, CaseModel, QueryModel, TaskModel,
    SnapshotModel, EntityModel, SummaryModel, IncidentModel, AuditLogModel, WatchlistModel, AlertModel,
    SYSTEM_TENANT_ID, purge_expired_cases,
)

from contextlib import asynccontextmanager

IS_DEV = config.IS_DEV


@asynccontextmanager
async def lifespan(app: FastAPI):
    if os.getenv("ARGON_RETENTION_SCHEDULER_ENABLED") == "1":
        import asyncio
        from retention_scheduler import retention_scheduler_loop
        interval = int(os.getenv("ARGON_RETENTION_INTERVAL_SEC", "3600"))
        asyncio.create_task(retention_scheduler_loop(interval_seconds=interval))
    yield


app = FastAPI(
    title="ARGON Isolated Threat-Intelligence Platform API", version="3.1.0",
    description="Isolated hidden-service OSINT research platform (see docs/IMPLEMENTATION_STATUS.md for what is real vs simulated)",
    docs_url="/docs" if IS_DEV else None, redoc_url=None, openapi_url="/openapi.json" if IS_DEV else None,
    lifespan=lifespan,
)
_origins = [o.strip() for o in os.getenv("ARGON_CORS_ORIGINS", "http://localhost:3000").split(",") if o.strip() and o.strip() != "*"]
app.add_middleware(CORSMiddleware, allow_origins=_origins, allow_credentials=False,
                   allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"], allow_headers=["Authorization", "Content-Type"])
apply_security_stack(app)


@app.exception_handler(RedisConnectionError)
async def redis_connection_error_handler(request: Request, exc: RedisConnectionError):
    return JSONResponse(
        status_code=503,
        content={"error": "SERVICE_UNAVAILABLE", "detail": "Rate limiting service unavailable (fail closed)"},
        headers={"Retry-After": "30"},
    )


@app.exception_handler(InvalidToken)
async def decryption_failure_handler(request: Request, exc: InvalidToken):
    req_id = request.headers.get("x-request-id") or str(uuid.uuid4())
    tenant_id = SYSTEM_TENANT_ID
    actor = "anonymous"
    auth_header = request.headers.get("authorization", "")
    if auth_header.startswith("Bearer "):
        try:
            from auth import verify_token
            token = auth_header.split(" ", 1)[1].strip()
            payload = verify_token(token)
            tenant_id = payload.get("tenant_id") or SYSTEM_TENANT_ID
            actor = payload.get("email") or payload.get("user_id") or "authenticated_user"
        except Exception:  # nosec B110
            pass

    audit_ledger.append(tenant_id, actor, "AUDIT_DECRYPTION_FAILURE", f"Decryption failed for {request.url.path} (request_id={req_id})")
    log.error("Decryption failed on %s (req_id=%s, tenant=%s, actor=%s): %s", request.url.path, req_id, tenant_id, actor, exc)
    return JSONResponse(
        status_code=500,
        content={"error": "DECRYPTION_FAILED", "request_id": req_id},
    )

init_db()
init_sandbox_backends()

from dependencies import (
    audit_ledger, orchestrator, crawler_service, sandbox_limiter, SERVER_START_TIME,
    ACTIVE_SANDBOXES, analyst_user, admin_user, audit_reader, INDEXED_DARKWEB_CORPUS,
    get_db, audit, tenant_policy, get_case_for, persist_snapshot, task_for_tenant,
)

from routers import health, auth, search, investigations
app.include_router(health.router)
app.include_router(auth.router)
app.include_router(search.router)
app.include_router(investigations.router)


# =============================================================================================== admin
@app.get("/v1/admin/health")
def deep_health(user=Depends(admin_user), db=Depends(get_db)):
    valid, msg = audit_ledger.verify_integrity()
    base = get_system_health(db)
    base["checks"]["audit_chain"] = "VERIFIED_VALID" if valid else f"TAMPERED:{msg}"
    base["status"] = "HEALTHY" if valid and base["checks"]["database"] == "CONNECTED" else "DEGRADED"
    return base


@app.get("/v1/admin/metrics")
def get_admin_metrics(user=Depends(admin_user), db=Depends(get_db)):
    tid = user["tenant_id"]
    case_ids = [c.id for c in db.query(CaseModel).filter_by(tenant_id=tid).all()]
    snaps = db.query(SnapshotModel).filter(SnapshotModel.case_id.in_(case_ids)) if case_ids else None
    return {"total_queries": db.query(QueryModel).filter_by(tenant_id=tid).count(),
            "total_snapshots": snaps.count() if snaps is not None else 0,
            "total_iocs": db.query(EntityModel).join(SnapshotModel, EntityModel.snapshot_id == SnapshotModel.id).filter(SnapshotModel.case_id.in_(case_ids)).count() if case_ids else 0,
            "total_alerts": db.query(AlertModel).filter_by(tenant_id=tid).count(), "active_cases": len(case_ids),
            "active_sandboxes": sum(1 for m in ACTIVE_SANDBOXES.values() if m["tenant_id"] == tid),
            "uptime_seconds": int((datetime.now(timezone.utc) - SERVER_START_TIME).total_seconds()),
            "search_index_stats": get_search_index().get_stats()}


@app.get("/v1/admin/compliance")
def get_compliance_audit(user=Depends(admin_user), db=Depends(get_db)):
    return generate_compliance_report(user["tenant_id"], db)


@app.get("/v1/admin/audit")
async def get_audit_trail(limit: int = Query(500, ge=1, le=5000), user=Depends(audit_reader), db=Depends(get_db)):
    valid, message = audit_ledger.verify_integrity()
    q = db.query(AuditLogModel).filter_by(tenant_id=user["tenant_id"]).order_by(AuditLogModel.id.desc()).limit(limit).all()
    records = list(reversed(q))
    return {"total_entries": len(records), "chain_integrity_verified": valid, "integrity_status": message,
            "scope": "this tenant's entries (hash chain is global across tenants)",
            "ledger": [{"id": r.id, "tenant_id": r.tenant_id, "actor": r.actor, "action": r.action, "object": r.object,
                        "hash_prev": r.hash_prev, "hash_this": r.hash_this, "ts": r.ts} for r in records]}


@app.post("/v1/admin/audit/checkpoint")
async def audit_checkpoint(user=Depends(admin_user)):
    cp = audit_ledger.create_checkpoint()
    audit(user, "AUDIT_CHECKPOINT_CREATED", f"count={cp['record_count']}")
    return cp


@app.post("/v1/admin/retention/purge")
async def retention_purge(user=Depends(admin_user)):
    purged = purge_expired_cases(user["tenant_id"])
    audit(user, "RETENTION_PURGE", f"cases={purged}")
    return {"purged_cases": purged}


@app.put("/v1/admin/policy")
async def update_tenant_policy(req: PolicyUpdateRequest, user=Depends(admin_user), db=Depends(get_db)):
    bad = [e for e in req.domain_allowlist if not validate_allowlist_entry(e)]
    if bad:
        raise HTTPException(status_code=422, detail={"error": "INVALID_ALLOWLIST_ENTRY", "entries": bad,
                                                     "hint": "exact hostnames or '*.example.com'; TLD-wide wildcards such as '*.onion' are refused"})
    policy = db.query(PolicyModel).filter_by(tenant_id=user["tenant_id"]).first()
    if not policy:
        policy = PolicyModel(id=f"pol-{user['tenant_id']}", tenant_id=user["tenant_id"])
        db.add(policy)
    policy.allowed_categories = json.dumps(req.allowed_categories)
    policy.blocked_categories = json.dumps([c.upper() for c in req.blocked_categories])
    policy.domain_allowlist = json.dumps([e.strip().lower() for e in req.domain_allowlist])
    policy.max_pages = req.max_pages
    policy.media_allowed = req.media_allowed
    policy.version = (policy.version or 0) + 1
    db.commit()
    rec = audit(user, "POLICY_UPDATED", f"v={policy.version}")
    return {"status": "POLICY_UPDATED", "version": policy.version, "audit_chain_hash": rec["hash_this"]}
