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
audit_ledger = PersistentAuditLedger()
orchestrator = PlannerReaderOrchestrator()
crawler_service = DarkWebCrawlerService()
sandbox_limiter = ActionLimiter(max_calls=int(os.getenv("ARGON_SANDBOX_LAUNCHES_PER_MIN", "10")))
SERVER_START_TIME = datetime.now(timezone.utc)

# task_id -> {"tenant_id","user_id"}  (used by Session Burn)
ACTIVE_SANDBOXES: Dict[str, Dict[str, str]] = {}

analyst_user = require_role("analyst", "admin")
admin_user = require_role("admin")
audit_reader = require_role("admin", "auditor")

# ---- SIMULATED demo catalogue (clearly labelled; none of these are real hidden services) ----------------------------
INDEXED_DARKWEB_CORPUS = [
    {"id": "sim-res-01", "title": "[SIMULATED] Ransomware leak directory (LockBit-style)", "onion_url": "fixture://simulated_ransomware_leak_directory",
     "category": "RANSOMWARE_LEAKS", "snippet": "Synthetic page modelling an extortion blog: victim listings, deadline countdowns and wallet addresses.",
     "iocs_detected": ["bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"],
     "captured_at": "2026-10-30T16:00:00Z", "reliability_score": 0.5,
     "keywords": ["lockbit", "ransomware", "leak", "bitcoin", "monero", "extortion", "crypto", "database", "dump"]},
    {"id": "sim-res-02", "title": "[SIMULATED] Breach market and stealer-log listing", "onion_url": "fixture://simulated_breach_market",
     "category": "BREACH_MARKET", "snippet": "Synthetic page modelling a credential-market listing (stealer logs, combo lists).",
     "iocs_detected": ["shadowleak@proton.me", "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"],
     "captured_at": "2026-10-30T14:30:00Z", "reliability_score": 0.5,
     "keywords": ["breach", "stealer", "logs", "credentials", "password", "vpn", "market", "combo", "database", "telegram"]},
    {"id": "sim-res-03", "title": "[SIMULATED] Whistleblowing submission portal", "onion_url": "fixture://simulated_whistleblower_portal",
     "category": "WHISTLEBLOWING", "snippet": "Synthetic page modelling a journalist submission portal.",
     "iocs_detected": ["tips@example.org"], "captured_at": "2026-10-29T10:00:00Z", "reliability_score": 0.5,
     "keywords": ["securedrop", "whistleblower", "press", "journalism", "leaks", "documents", "evidence", "news"]},
    {"id": "sim-res-04", "title": "[SIMULATED] Tor egress diagnostics reference", "onion_url": "https://check.torproject.org/",
     "category": "NETWORK_DIAGNOSTICS", "snippet": "Public Tor Project status page (real clearnet site) used to verify circuit routing.",
     "iocs_detected": ["torproject.org"], "captured_at": "2026-10-30T18:00:00Z", "reliability_score": 0.99,
     "keywords": ["tor", "check", "ip", "egress", "network", "isolation", "proxy", "circuit", "dns"]},
]


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def audit(user: Dict[str, Any], action: str, obj: str) -> dict:
    return audit_ledger.append(user["tenant_id"], user["email"], action, obj)


def tenant_policy(db, tenant_id: str) -> Dict[str, Any]:
    return policy_row_to_dict(db.query(PolicyModel).filter_by(tenant_id=tenant_id).first())


def get_case_for(db, user, case_id: Optional[str] = None, create: bool = False, title: str | None = None) -> CaseModel:
    if not case_id:
        if not create:
            raise HTTPException(status_code=404, detail="Case not found")
        case_id = f"case-{uuid.uuid4().hex[:8]}"
    case = db.query(CaseModel).filter_by(id=case_id).first()
    if case and case.tenant_id != user["tenant_id"]:
        raise HTTPException(status_code=409, detail="CASE_ID_UNAVAILABLE")
    if not case:
        if not create:
            raise HTTPException(status_code=404, detail="Case not found")
        case = CaseModel(id=case_id, tenant_id=user["tenant_id"], title=title or f"Investigation {case_id}", owner_id=user["user_id"])
        db.add(case)
        db.commit()
    return case


def persist_snapshot(db, case_id: str, snapshot_id: str, out: Dict[str, Any], tenant_id: Optional[str] = None) -> SnapshotModel:
    captured = datetime.now(timezone.utc)
    sha = out.get("sha256") or hashlib.sha256(b"empty").hexdigest()
    ts_token, ts_type = create_timestamp_token(sha)
    snap = SnapshotModel(id=snapshot_id, source_id=out.get("url_hash"), case_id=case_id, sha256=sha, captured_at=captured,
                         timestamp_token=ts_token, timestamp_type=ts_type,
                         sanitised_text=encrypt_field(out.get("sanitized_markdown", ""), tenant_id=tenant_id))
    db.add(snap)
    for ent in out.get("entities", []):
        db.add(EntityModel(snapshot_id=snapshot_id, type=ent["type"], value_enc=encrypt_field(ent["value"], tenant_id=tenant_id), confidence=ent["confidence"]))
    return snap


def task_for_tenant(db, task_id: str, tenant_id: str) -> TaskModel:
    row = (db.query(TaskModel).join(QueryModel, TaskModel.query_id == QueryModel.id)
           .filter(TaskModel.id == task_id, QueryModel.tenant_id == tenant_id).first())
    if not row:
        raise HTTPException(status_code=404, detail="Task not found")
    return row


# =============================================================================================== public
@app.get("/")
def read_root():
    return {"platform": "PROJECT ARGON v3.1", "status": "OPERATIONAL", "time_utc": datetime.now(timezone.utc).isoformat()}


@app.get("/v1/health")
def get_system_health(db=Depends(get_db)):
    """Cheap, unauthenticated liveness/readiness. The expensive audit-chain verification is in /v1/admin/health."""
    from sqlalchemy import text
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    backend = get_sandbox_backend()
    return {"status": "HEALTHY" if db_ok else "DEGRADED", "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "checks": {"database": "CONNECTED" if db_ok else "DISCONNECTED", "sandbox_backend": backend.__class__.__name__,
                       "isolation_level": backend.isolation_level}}


@app.post("/v1/auth/login", response_model=LoginResponse)
async def login_user(req: LoginRequest, request: Request, db=Depends(get_db)):
    email = req.email.strip().lower()
    key = f"{email}|{client_ip(request)}"
    if login_throttle.is_locked(key):
        audit_ledger.append(SYSTEM_TENANT_ID, email[:100], "AUTH_LOGIN_LOCKED", client_ip(request))
        raise HTTPException(status_code=429, detail="Too many failed attempts; try again later")
    user = db.query(UserModel).filter_by(email=email).first()
    pw_ok = verify_password(req.password, user.password_hash if user and user.password_hash else _DUMMY_HASH)   # constant-ish time
    if not (user and pw_ok and user.status == "ACTIVE"):
        login_throttle.record_failure(key)
        audit_ledger.append(user.tenant_id if user else SYSTEM_TENANT_ID, email[:100], "AUTH_LOGIN_FAILED", "BAD_CREDENTIALS")
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if user.mfa_status:
        if not req.totp_code:
            raise HTTPException(status_code=401, detail="MFA_REQUIRED")
        if not (user.totp_secret and verify_totp(user.totp_secret, req.totp_code)):
            login_throttle.record_failure(key)
            audit_ledger.append(user.tenant_id, email, "AUTH_MFA_FAILED", "BAD_TOTP")
            raise HTTPException(status_code=401, detail="Invalid credentials")
    login_throttle.reset(key)
    token = create_access_token(user.id, user.role, user.tenant_id)
    audit_ledger.append(user.tenant_id, email, "AUTH_LOGIN_SUCCESS", f"role={user.role}")
    return LoginResponse(access_token=token, token_type="bearer", role=user.role, tenant_id=user.tenant_id, email=user.email, mfa_enforced=bool(user.mfa_status))  # nosec B106


@app.get("/v1/auth/me", response_model=UserProfileResponse)
async def get_my_profile(user=Depends(get_current_user), db=Depends(get_db)):
    row = db.query(UserModel).filter_by(id=user["user_id"]).first()
    return UserProfileResponse(id=row.id, email=row.email, role=row.role, tenant_id=row.tenant_id, mfa_status=bool(row.mfa_status), status=row.status)


# =============================================================================================== search / browse
@app.get("/v1/search", response_model=List[SearchResultItem])
async def search_catalogue(q: str = Query(..., min_length=1, max_length=200), user=Depends(analyst_user)):
    """Catalogue search over crawled snapshots + the SIMULATED demo catalogue. Returns [] when nothing matches (no padding)."""
    terms = q.lower().split()[:10]
    scored: list[tuple[int, SearchResultItem]] = []
    seen = set()
    for m in get_search_index().search(q):
        if m["onion_url"] not in seen:
            seen.add(m["onion_url"])
            scored.append((m.get("score", 1), SearchResultItem(**{k: m[k] for k in (
                "id", "title", "onion_url", "category", "snippet", "iocs_detected", "captured_at", "reliability_score")}, data_origin=m.get("data_origin", "CRAWLED"))))
    for item in INDEXED_DARKWEB_CORPUS:
        if item["onion_url"] in seen:
            continue
        kw = " ".join(str(k) for k in item.get("keywords", []))
        haystack = f"{item['title']} {item['snippet']} {item['category']} {kw}".lower()
        score = sum(1 for t in terms if t in haystack)
        if score:
            seen.add(item["onion_url"])
            scored.append((score, SearchResultItem(
                id=str(item["id"]),
                title=str(item["title"]),
                onion_url=str(item["onion_url"]),
                category=str(item["category"]),
                snippet=str(item["snippet"]),
                iocs_detected=list(item.get("iocs_detected", [])),
                captured_at=str(item.get("captured_at", "")),
                reliability_score=float(item.get("reliability_score", 0.5)),
                data_origin="SIMULATED_CATALOG",
            )))
    scored.sort(key=lambda x: x[0], reverse=True)
    audit(user, "SEARCH_CATALOG_QUERY", f"q={q[:64]}")
    return [s[1] for s in scored]


@app.post("/v1/browser/render")
async def browser_render_endpoint(req: BrowserRenderRequest, user=Depends(analyst_user), db=Depends(get_db)):
    if not sandbox_limiter.allow(user["user_id"], user["tenant_id"]):
        raise HTTPException(status_code=429, detail="Sandbox launch rate limit exceeded")
    policy = tenant_policy(db, user["tenant_id"])
    allowed, code = evaluate_query_policy(req.url, req.purpose or "", req.mode, req.url, policy)   # no silent mode widening
    rec = audit(user, f"BROWSER_NAVIGATE_{code}"[:150], req.url[:200])
    if not allowed:
        raise HTTPException(status_code=403, detail={"error": code, "audit_hash": rec["hash_this"]})
    target, _ = validate_target_url(req.url, allow_fixtures=config.allow_fixtures())
    case = get_case_for(db, user, req.case_id, create=True, title="Interactive browsing")
    task_id, snapshot_id = f"tsk-brw-{uuid.uuid4().hex[:8]}", f"snp-{uuid.uuid4().hex[:8]}"

    ACTIVE_SANDBOXES[task_id] = {"tenant_id": user["tenant_id"], "user_id": user["user_id"]}
    try:
        out = await execute_cdr_worker(target, task_id)
    finally:
        ACTIVE_SANDBOXES.pop(task_id, None)
    if out.get("status") == "QUARANTINED_ABUSE_HIT":
        audit(user, "QUARANTINE_HIT", task_id)
        raise HTTPException(status_code=451, detail="Content quarantined by gateway abuse policy.")
    if out.get("status") not in ("SANITIZED_OK", "NON_HTML_CONTENT_RECORDED"):
        raise HTTPException(status_code=502, detail={"error": out.get("status", "FAILED"), "message": out.get("error", "")})

    _, _, _, translations = orchestrator.reader_synthesize("Interactive Browser Navigation", snapshot_id, out, "EN")
    if out["status"] == "SANITIZED_OK":
        persist_snapshot(db, case.id, snapshot_id, out, tenant_id=user["tenant_id"])
        db.commit()
    return {
        "status": "OK", "url": target, "title": f"Navigated: {target}", "snapshot_id": snapshot_id if out["status"] == "SANITIZED_OK" else None,
        "screenshot_base64": out.get("screenshot_base64"), "screenshot_mime": out.get("screenshot_mime"),
        "sanitized_markdown": out.get("sanitized_markdown", ""), "extracted_iocs": out.get("entities", []),
        "sha256": out.get("sha256", "N/A"), "audit_chain_hash": rec["hash_this"], "multilingual_summary": translations,
        "simulated": bool(out.get("simulated")), "fetch_method": out.get("fetch_method"), "binary_metadata": out.get("binary_metadata"),
    }


# =============================================================================================== investigations
@app.post("/v1/queries", response_model=InvestigationResponse)
async def submit_investigation_query(req: QueryRequest, user=Depends(analyst_user), db=Depends(get_db)):
    if not req.target_onion_url:
        raise HTTPException(status_code=400, detail="TARGET_REQUIRED: supply target_onion_url (use /v1/search to discover catalogue entries)")
    if not sandbox_limiter.allow(user["user_id"], user["tenant_id"]):
        raise HTTPException(status_code=429, detail="Sandbox launch rate limit exceeded")
    task_id, query_id, snapshot_id = f"tsk-{uuid.uuid4().hex[:8]}", f"qry-{uuid.uuid4().hex[:8]}", f"snp-{uuid.uuid4().hex[:8]}"
    case = get_case_for(db, user, req.case_id, create=True)
    policy = tenant_policy(db, user["tenant_id"])
    allowed, code = evaluate_query_policy(req.query_text, req.purpose, req.mode, req.target_onion_url, policy)
    rec = audit(user, f"QUERY_{code}"[:150], task_id)

    db.add(QueryModel(id=query_id, tenant_id=user["tenant_id"], user_id=user["user_id"], case_id=case.id,
                      text_enc=encrypt_field(req.query_text, tenant_id=user["tenant_id"]), purpose=req.purpose, policy_decision=code[:64]))
    task = TaskModel(id=task_id, query_id=query_id, state="RUNNING" if allowed else "BLOCKED", sandbox_id=f"box-{task_id}",
                     budget_json=json.dumps({"max_pages": min(policy["max_pages"], 1), "timeout_sec": 45}))
    db.add(task)
    db.commit()
    if not allowed:
        raise HTTPException(status_code=403, detail={"error": code, "audit_hash": rec["hash_this"]})

    try:
        spec = orchestrator.plan_investigation(req.query_text, req.target_onion_url, policy["max_pages"])
    except ToolCallRejected as exc:
        task.state = "BLOCKED"
        db.commit()
        raise HTTPException(status_code=403, detail={"error": "PLANNER_REJECTED", "message": str(exc), "audit_hash": rec["hash_this"]})

    ACTIVE_SANDBOXES[task_id] = {"tenant_id": user["tenant_id"], "user_id": user["user_id"]}
    try:
        out = await execute_cdr_worker(spec["target_url"], task_id)
    finally:
        ACTIVE_SANDBOXES.pop(task_id, None)

    if out.get("status") == "QUARANTINED_ABUSE_HIT":
        db.add(IncidentModel(id=f"inc-{uuid.uuid4().hex[:8]}", tenant_id=user["tenant_id"], task_id=task_id,
                             type="KNOWN_BAD_HASH_QUARANTINE", status="SEALED"))
        task.state = "BLOCKED"
        db.commit()
        audit(user, "QUARANTINE_SEALED", task_id)
        raise HTTPException(status_code=451, detail="Content quarantined by gateway hash-match policy.")

    findings, flags, citations, translations, reader_mode = await orchestrator.analyse(req.query_text, snapshot_id, out, (req.language or "EN"))
    ok_status = out.get("status") in ("SANITIZED_OK", "NON_HTML_CONTENT_RECORDED")
    if out.get("status") == "SANITIZED_OK":
        persist_snapshot(db, case.id, snapshot_id, out, tenant_id=user["tenant_id"])
    db.add(SummaryModel(id=f"sum-{uuid.uuid4().hex[:8]}", task_id=task_id, text=encrypt_field(findings, tenant_id=user["tenant_id"]),
                        citations_json=json.dumps([c.model_dump() for c in citations]), unsupported_flags=json.dumps(flags)))
    task.state = "DONE" if ok_status else "FAILED"
    task.ended_at = datetime.now(timezone.utc)
    db.commit()
    audit(user, "INVESTIGATION_COMPLETED" if ok_status else "INVESTIGATION_FAILED", task_id)

    return InvestigationResponse(
        task_id=task_id, state=task.state, policy_decision=code, executive_findings=findings, unsupported_flags=flags,
        citations=citations, extracted_iocs=[IOCEntity(**e) for e in out.get("entities", [])],
        sanitized_markdown=out.get("sanitized_markdown", ""), audit_chain_hash=rec["hash_this"], multilingual_synthesis=translations,
        media_cdr_status="ALLOWLIST_HTML_TO_MARKDOWN" if out.get("status") == "SANITIZED_OK" else out.get("status", "FAILED"),
        screenshot_base64=out.get("screenshot_base64"), screenshot_mime=out.get("screenshot_mime"), reader_mode=reader_mode,
        simulated=bool(out.get("simulated")), snapshot_id=snapshot_id if out.get("status") == "SANITIZED_OK" else None,
    )


@app.get("/v1/tasks/{task_id}")
async def get_task_status(task_id: str, user=Depends(analyst_user), db=Depends(get_db)):
    task = task_for_tenant(db, task_id, user["tenant_id"])
    return {"task_id": task.id, "state": task.state, "query_id": task.query_id,
            "started_at": task.started_at.isoformat() if task.started_at else None,
            "ended_at": task.ended_at.isoformat() if task.ended_at else None, "budget": json.loads(task.budget_json or "{}")}


@app.get("/v1/snapshots/{snapshot_id}")
async def get_snapshot_evidence(snapshot_id: str, request: Request, user=Depends(analyst_user), db=Depends(get_db)):
    snap = (db.query(SnapshotModel).join(CaseModel, SnapshotModel.case_id == CaseModel.id)
            .filter(SnapshotModel.id == snapshot_id, CaseModel.tenant_id == user["tenant_id"]).first())
    if not snap:
        raise HTTPException(status_code=404, detail="Forensic snapshot not found")
    ents = db.query(EntityModel).filter_by(snapshot_id=snapshot_id).all()
    audit(user, "AUDIT_EVIDENCE_ACCESS", snapshot_id)
    is_valid, verification_status = verify_timestamp_token_detailed(snap.sha256, snap.timestamp_token, snap.timestamp_type)
    try:
        sanitized_md = decrypt_field(snap.sanitised_text, tenant_id=user["tenant_id"])
        entities = [{"type": e.type, "value": decrypt_field(e.value_enc, tenant_id=user["tenant_id"]), "confidence": e.confidence} for e in ents]
    except InvalidToken:
        req_id = request.headers.get("x-request-id") or str(uuid.uuid4())
        audit(user, "AUDIT_DECRYPTION_FAILURE", f"Snapshot {snapshot_id} decryption failed (request_id={req_id})")
        return JSONResponse(
            status_code=500,
            content={"error": "DECRYPTION_FAILED", "request_id": req_id},
        )

    return {"snapshot_id": snap.id, "case_id": snap.case_id, "sha256": snap.sha256,
            "captured_at": snap.captured_at.isoformat() if snap.captured_at else None,
            "timestamp_token": snap.timestamp_token,
            "timestamp_valid": is_valid,
            "timestamp_verification": verification_status,
            "timestamp_type": snap.timestamp_type or "LOCAL_HMAC",
            "sanitized_markdown": sanitized_md,
            "entities": entities}


# =============================================================================================== cases / export
@app.post("/v1/cases")
async def create_case(req: CaseCreateRequest, user=Depends(analyst_user), db=Depends(get_db)):
    existing = db.query(CaseModel).filter_by(id=req.case_id).first()
    if existing:
        if existing.tenant_id != user["tenant_id"]:
            raise HTTPException(status_code=409, detail="CASE_ID_UNAVAILABLE")
        return {"status": "EXISTS", "case_id": existing.id}
    db.add(CaseModel(id=req.case_id, tenant_id=user["tenant_id"], title=req.title, owner_id=user["user_id"], retention_days=req.retention_days))
    db.commit()
    audit(user, "CASE_CREATED", req.case_id)
    return {"status": "CREATED", "case_id": req.case_id}


@app.get("/v1/cases")
async def list_cases(user=Depends(analyst_user), db=Depends(get_db)):
    return [{"id": c.id, "title": c.title, "owner_id": c.owner_id, "created_at": c.created_at.isoformat() if c.created_at else None,
             "retention_days": c.retention_days, "snapshot_count": len(c.snapshots)}
            for c in db.query(CaseModel).filter_by(tenant_id=user["tenant_id"]).all()]


def _stix_ts(dt: datetime | None) -> str:
    dt = (dt or datetime.now(timezone.utc))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _stix_escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace("'", "\\'")


def _stix_pattern(ioc_type: str, value: str) -> str:
    v = _stix_escape(value)
    return {
        "email": f"[email-addr:value = '{v}']", "domain_onion": f"[domain-name:value = '{v}']", "ipv4": f"[ipv4-addr:value = '{v}']",
        "sha256": f"[file:hashes.'SHA-256' = '{v}']",
    }.get(ioc_type, f"[x-argon-indicator:value = '{v}']")    # wallets / handles have no standard SCO


@app.post("/v1/cases/{case_id}/export")
async def export_case_report(case_id: str, request: Request, format: Literal["stix"] = "stix", user=Depends(analyst_user), db=Depends(get_db)):
    case = get_case_for(db, user, case_id)
    rec = audit(user, f"CASE_EXPORT_{format.upper()}", case_id)
    now = _stix_ts(None)
    identity_id = f"identity--{uuid.uuid4()}"
    objects: list[dict] = [{"type": "identity", "spec_version": "2.1", "id": identity_id, "created": now, "modified": now,
                            "name": "ARGON OSINT Research System", "identity_class": "system"}]
    refs: list[str] = []
    try:
        for snap in case.snapshots:
            for ent in snap.entities:
                value = decrypt_field(ent.value_enc, tenant_id=case.tenant_id) or ""
                if ent.type == "cve":
                    obj = {"type": "vulnerability", "spec_version": "2.1", "id": f"vulnerability--{uuid.uuid4()}", "created": now, "modified": now,
                           "created_by_ref": identity_id, "name": value, "external_references": [{"source_name": "cve", "external_id": value}]}
                else:
                    obj = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": now, "modified": now,
                           "created_by_ref": identity_id, "name": f"{ent.type}: {value}"[:200], "indicator_types": ["unknown"],
                           "pattern": _stix_pattern(ent.type, value), "pattern_type": "stix", "valid_from": _stix_ts(snap.captured_at),
                           "confidence": int(round((ent.confidence or 0) * 100)),
                           "x_argon_snapshot_sha256": snap.sha256, "x_argon_snapshot_id": snap.id}
                objects.append(obj)
                refs.append(str(obj["id"]))
    except InvalidToken:
        req_id = request.headers.get("x-request-id") or str(uuid.uuid4())
        audit(user, "AUDIT_DECRYPTION_FAILURE", f"Case {case_id} export decryption failed (request_id={req_id})")
        return JSONResponse(
            status_code=500,
            content={"error": "DECRYPTION_FAILED", "request_id": req_id},
        )
    objects.append({"type": "report", "spec_version": "2.1", "id": f"report--{uuid.uuid4()}", "created": now, "modified": now,
                    "created_by_ref": identity_id, "name": f"OSINT Investigation - {case.title}"[:200], "published": now,
                    "report_types": ["threat-report"], "description": f"ARGON case {case.id}. Simulated fixtures are marked in x_argon fields only if present.",
                    "object_refs": refs or [identity_id]})
    return {"case_id": case.id, "export_format": "STIX_2.1_BUNDLE", "chain_of_custody_hash": rec["hash_this"],
            "bundle": {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}}


# =============================================================================================== session burn
@app.post("/v1/sessions/burn")
async def session_burn(scope: Literal["mine", "tenant"] = "mine", user=Depends(analyst_user)):
    """FR-12: kill this user's running sandboxes (admins may burn the whole tenant) and ask Tor for new circuits.
    Reports only what actually happened."""
    if scope == "tenant" and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="scope=tenant requires admin")
    targets = [tid for tid, meta in list(ACTIVE_SANDBOXES.items())
               if meta["tenant_id"] == user["tenant_id"] and (scope == "tenant" or meta["user_id"] == user["user_id"])]
    killed = 0
    for tid in targets:
        if await terminate_task(tid):
            killed += 1
        ACTIVE_SANDBOXES.pop(tid, None)
    rotated, reason = await rotate_tor_circuits()
    rec = audit(user, "EMERGENCY_SESSION_BURN", f"scope={scope};targets={len(targets)};killed={killed};tor={reason}")
    return {"status": "BURNED", "sandboxes_found": len(targets), "sandboxes_terminated": killed,
            "tor_circuits_rotated": rotated, "tor_rotation_detail": reason,
            "server_side_session_cache": "NONE_HELD (results exist only if saved to a case)",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(), "audit_chain_hash": rec["hash_this"]}


# =============================================================================================== crawler / watchlists / alerts
@app.post("/v1/crawler/run")
async def trigger_crawler_run(user=Depends(admin_user)):
    audit(user, "CRAWLER_MANUAL_TRIGGER", "ALL_SEEDS")
    return await crawler_service.run_crawl_cycle(actor=user["email"])


@app.get("/v1/crawler/status")
async def get_crawler_status(user=Depends(analyst_user)):
    return crawler_service.get_status(user["tenant_id"])


def _wl(r: WatchlistModel) -> WatchlistResponse:
    return WatchlistResponse(id=r.id, term=r.term, match_type=r.match_type, severity=r.severity, is_active=r.is_active, created_at=r.created_at.isoformat())


@app.post("/v1/watchlists", response_model=WatchlistResponse)
async def create_watchlist_entry(req: WatchlistCreateRequest, user=Depends(analyst_user), db=Depends(get_db)):
    entry = WatchlistModel(id=f"wtch-{uuid.uuid4().hex[:6]}", tenant_id=user["tenant_id"], term=req.term.strip(), match_type=req.match_type,
                           severity=req.severity, alert_channel=req.alert_channel, is_active=True)
    db.add(entry)
    db.commit()
    audit(user, "WATCHLIST_RULE_ADDED", entry.id)
    return _wl(entry)


@app.get("/v1/watchlists", response_model=List[WatchlistResponse])
async def list_watchlists(user=Depends(analyst_user), db=Depends(get_db)):
    return [_wl(r) for r in db.query(WatchlistModel).filter_by(tenant_id=user["tenant_id"]).all()]


@app.delete("/v1/watchlists/{watchlist_id}")
async def delete_watchlist_entry(watchlist_id: str, user=Depends(analyst_user), db=Depends(get_db)):
    entry = db.query(WatchlistModel).filter_by(id=watchlist_id, tenant_id=user["tenant_id"]).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Watchlist rule not found")
    db.query(AlertModel).filter_by(watchlist_id=watchlist_id).delete()
    db.delete(entry)
    db.commit()
    audit(user, "WATCHLIST_RULE_DELETED", watchlist_id)
    return {"status": "DELETED", "watchlist_id": watchlist_id}


@app.get("/v1/alerts", response_model=List[AlertResponse])
async def list_threat_alerts(user=Depends(analyst_user), db=Depends(get_db)):
    rows = db.query(AlertModel).filter_by(tenant_id=user["tenant_id"]).order_by(AlertModel.created_at.desc()).all()
    return [AlertResponse(id=a.id, watchlist_id=a.watchlist_id, matched_term=a.matched_term, source_url=a.source_url, snapshot_id=a.snapshot_id,
                          severity=a.severity, excerpt=a.excerpt, status=a.status, created_at=a.created_at.isoformat()) for a in rows]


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
