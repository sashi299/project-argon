"""backend/routers/investigations.py - Queries, cases, tasks, snapshots, browser render, and session burn."""

import json
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, Optional, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

import config
from agent_orchestrator import ToolCallRejected
from crypto import encrypt_field, decrypt_field, InvalidToken
from database import (
    CaseModel, QueryModel, TaskModel, SnapshotModel, EntityModel,
    SummaryModel, IncidentModel,
)
from dependencies import (
    get_db, audit, analyst_user, sandbox_limiter, orchestrator,
    ACTIVE_SANDBOXES, get_case_for, persist_snapshot, task_for_tenant, tenant_policy,
)
from models import (
    QueryRequest, InvestigationResponse, IOCEntity, CaseCreateRequest,
    BrowserRenderRequest,
)
from sandbox_bridge import execute_cdr_worker, terminate_task, rotate_tor_circuits
from security_policy import evaluate_query_policy
from tsa import verify_timestamp_token_detailed
from url_guard import validate_target_url

router = APIRouter(prefix="/v1", tags=["Investigations & Sandboxing"])


@router.post("/browser/render")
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
        "status": "OK",
        "url": target,
        "title": f"Navigated: {target}",
        "snapshot_id": snapshot_id if out["status"] == "SANITIZED_OK" else None,
        "screenshot_base64": out.get("screenshot_base64"),
        "screenshot_mime": out.get("screenshot_mime"),
        "sanitized_markdown": out.get("sanitized_markdown", ""),
        "extracted_iocs": out.get("entities", []),
        "sha256": out.get("sha256", "N/A"),
        "audit_chain_hash": rec["hash_this"],
        "multilingual_summary": translations,
        "simulated": bool(out.get("simulated")),
        "fetch_method": out.get("fetch_method"),
        "binary_metadata": out.get("binary_metadata"),
    }


@router.post("/queries", response_model=InvestigationResponse)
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

    db.add(QueryModel(
        id=query_id,
        tenant_id=user["tenant_id"],
        user_id=user["user_id"],
        case_id=case.id,
        text_enc=encrypt_field(req.query_text, tenant_id=user["tenant_id"]),
        purpose=req.purpose,
        policy_decision=code[:64],
    ))
    task = TaskModel(
        id=task_id,
        query_id=query_id,
        state="RUNNING" if allowed else "BLOCKED",
        sandbox_id=f"box-{task_id}",
        budget_json=json.dumps({"max_pages": min(policy["max_pages"], 1), "timeout_sec": 45}),
    )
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
        db.add(IncidentModel(
            id=f"inc-{uuid.uuid4().hex[:8]}",
            tenant_id=user["tenant_id"],
            task_id=task_id,
            type="KNOWN_BAD_HASH_QUARANTINE",
            status="SEALED",
        ))
        task.state = "BLOCKED"
        db.commit()
        audit(user, "QUARANTINE_SEALED", task_id)
        raise HTTPException(status_code=451, detail="Content quarantined by gateway hash-match policy.")

    findings, flags, citations, translations, reader_mode = await orchestrator.analyse(req.query_text, snapshot_id, out, (req.language or "EN"))
    ok_status = out.get("status") in ("SANITIZED_OK", "NON_HTML_CONTENT_RECORDED")
    if out.get("status") == "SANITIZED_OK":
        persist_snapshot(db, case.id, snapshot_id, out, tenant_id=user["tenant_id"])
    db.add(SummaryModel(
        id=f"sum-{uuid.uuid4().hex[:8]}",
        task_id=task_id,
        text=encrypt_field(findings, tenant_id=user["tenant_id"]),
        citations_json=json.dumps([c.model_dump() for c in citations]),
        unsupported_flags=json.dumps(flags),
    ))
    task.state = "DONE" if ok_status else "FAILED"
    task.ended_at = datetime.now(timezone.utc)
    db.commit()
    audit(user, "INVESTIGATION_COMPLETED" if ok_status else "INVESTIGATION_FAILED", task_id)

    return InvestigationResponse(
        task_id=task_id,
        state=task.state,
        policy_decision=code,
        executive_findings=findings,
        unsupported_flags=flags,
        citations=citations,
        extracted_iocs=[IOCEntity(**e) for e in out.get("entities", [])],
        sanitized_markdown=out.get("sanitized_markdown", ""),
        audit_chain_hash=rec["hash_this"],
        multilingual_synthesis=translations,
        media_cdr_status="ALLOWLIST_HTML_TO_MARKDOWN" if out.get("status") == "SANITIZED_OK" else out.get("status", "FAILED"),
        screenshot_base64=out.get("screenshot_base64"),
        screenshot_mime=out.get("screenshot_mime"),
        reader_mode=reader_mode,
        simulated=bool(out.get("simulated")),
        snapshot_id=snapshot_id if out.get("status") == "SANITIZED_OK" else None,
    )


@router.get("/tasks/{task_id}")
async def get_task_status(task_id: str, user=Depends(analyst_user), db=Depends(get_db)):
    task = task_for_tenant(db, task_id, user["tenant_id"])
    return {
        "task_id": task.id,
        "state": task.state,
        "query_id": task.query_id,
        "started_at": task.started_at.isoformat() if task.started_at else None,
        "ended_at": task.ended_at.isoformat() if task.ended_at else None,
        "budget": json.loads(task.budget_json or "{}"),
    }


@router.get("/snapshots/{snapshot_id}")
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

    return {
        "snapshot_id": snap.id,
        "case_id": snap.case_id,
        "sha256": snap.sha256,
        "captured_at": snap.captured_at.isoformat() if snap.captured_at else None,
        "timestamp_token": snap.timestamp_token,
        "timestamp_valid": is_valid,
        "timestamp_verification": verification_status,
        "timestamp_type": snap.timestamp_type or "LOCAL_HMAC",
        "sanitized_markdown": sanitized_md,
        "entities": entities,
    }


@router.post("/cases")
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


@router.get("/cases")
async def list_cases(user=Depends(analyst_user), db=Depends(get_db)):
    return [
        {
            "id": c.id,
            "title": c.title,
            "owner_id": c.owner_id,
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "retention_days": c.retention_days,
            "snapshot_count": len(c.snapshots),
        }
        for c in db.query(CaseModel).filter_by(tenant_id=user["tenant_id"]).all()
    ]


def _stix_ts(dt: Optional[datetime]) -> str:
    dt = (dt or datetime.now(timezone.utc))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _stix_escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace("'", "\\'")


def _stix_pattern(ioc_type: str, value: str) -> str:
    v = _stix_escape(value)
    return {
        "email": f"[email-addr:value = '{v}']",
        "domain_onion": f"[domain-name:value = '{v}']",
        "ipv4": f"[ipv4-addr:value = '{v}']",
        "sha256": f"[file:hashes.'SHA-256' = '{v}']",
    }.get(ioc_type, f"[x-argon-indicator:value = '{v}']")


@router.post("/cases/{case_id}/export")
async def export_case_report(case_id: str, request: Request, format: Literal["stix"] = "stix", user=Depends(analyst_user), db=Depends(get_db)):
    case = get_case_for(db, user, case_id)
    rec = audit(user, f"CASE_EXPORT_{format.upper()}", case_id)
    now = _stix_ts(None)
    identity_id = f"identity--{uuid.uuid4()}"
    objects: list[dict] = [{
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": "ARGON OSINT Research System",
        "identity_class": "system",
    }]
    refs: list[str] = []
    try:
        for snap in case.snapshots:
            for ent in snap.entities:
                value = decrypt_field(ent.value_enc, tenant_id=case.tenant_id) or ""
                if ent.type == "cve":
                    obj = {
                        "type": "vulnerability",
                        "spec_version": "2.1",
                        "id": f"vulnerability--{uuid.uuid4()}",
                        "created": now,
                        "modified": now,
                        "created_by_ref": identity_id,
                        "name": value,
                        "external_references": [{"source_name": "cve", "external_id": value}],
                    }
                else:
                    obj = {
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": f"indicator--{uuid.uuid4()}",
                        "created": now,
                        "modified": now,
                        "created_by_ref": identity_id,
                        "name": f"{ent.type}: {value}"[:200],
                        "indicator_types": ["unknown"],
                        "pattern": _stix_pattern(ent.type, value),
                        "pattern_type": "stix",
                        "valid_from": _stix_ts(snap.captured_at),
                        "confidence": int(round((ent.confidence or 0) * 100)),
                        "x_argon_snapshot_sha256": snap.sha256,
                        "x_argon_snapshot_id": snap.id,
                    }
                objects.append(obj)
                refs.append(str(obj["id"]))
    except InvalidToken:
        req_id = request.headers.get("x-request-id") or str(uuid.uuid4())
        audit(user, "AUDIT_DECRYPTION_FAILURE", f"Case {case_id} export decryption failed (request_id={req_id})")
        return JSONResponse(
            status_code=500,
            content={"error": "DECRYPTION_FAILED", "request_id": req_id},
        )
    objects.append({
        "type": "report",
        "spec_version": "2.1",
        "id": f"report--{uuid.uuid4()}",
        "created": now,
        "modified": now,
        "created_by_ref": identity_id,
        "name": f"OSINT Investigation - {case.title}"[:200],
        "published": now,
        "report_types": ["threat-report"],
        "description": f"ARGON case {case.id}. Simulated fixtures are marked in x_argon fields only if present.",
        "object_refs": refs or [identity_id],
    })
    return {
        "case_id": case.id,
        "export_format": "STIX_2.1_BUNDLE",
        "chain_of_custody_hash": rec["hash_this"],
        "bundle": {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects},
    }


@router.post("/sessions/burn")
async def session_burn(scope: Literal["mine", "tenant"] = "mine", user=Depends(analyst_user)):
    """FR-12: kill this user's running sandboxes (admins may burn the whole tenant) and ask Tor for new circuits.
    Reports only what actually happened."""
    if scope == "tenant" and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="scope=tenant requires admin")
    targets = [
        tid for tid, meta in list(ACTIVE_SANDBOXES.items())
        if meta["tenant_id"] == user["tenant_id"] and (scope == "tenant" or meta["user_id"] == user["user_id"])
    ]
    import sys
    _main = sys.modules.get("main")
    _terminate = getattr(_main, "terminate_task", terminate_task) if _main else terminate_task
    killed = 0
    for tid in targets:
        if await _terminate(tid):
            killed += 1
        ACTIVE_SANDBOXES.pop(tid, None)
    rotated, reason = await rotate_tor_circuits()
    rec = audit(user, "EMERGENCY_SESSION_BURN", f"scope={scope};targets={len(targets)};killed={killed};tor={reason}")
    return {
        "status": "BURNED",
        "sandboxes_found": len(targets),
        "sandboxes_terminated": killed,
        "tor_circuits_rotated": rotated,
        "tor_rotation_detail": reason,
        "server_side_session_cache": "NONE_HELD (results exist only if saved to a case)",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "audit_chain_hash": rec["hash_this"],
    }
