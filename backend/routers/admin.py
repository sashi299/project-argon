"""backend/routers/admin.py - Admin, compliance, audit, and policy endpoints."""

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query

from compliance import generate_compliance_report
from database import (
    CaseModel, SnapshotModel, EntityModel, AlertModel, QueryModel,
    AuditLogModel, PolicyModel, purge_expired_cases,
)
from dependencies import (
    get_db, audit, audit_ledger, admin_user, audit_reader,
    ACTIVE_SANDBOXES, SERVER_START_TIME,
)
from models import PolicyUpdateRequest
from routers.health import get_system_health
from search_index import get_search_index
from security_policy import validate_allowlist_entry

router = APIRouter(prefix="/v1/admin", tags=["Admin & Compliance"])


@router.get("/health")
def deep_health(user=Depends(admin_user), db=Depends(get_db)):
    valid, msg = audit_ledger.verify_integrity()
    base = get_system_health(db)
    base["checks"]["audit_chain"] = "VERIFIED_VALID" if valid else f"TAMPERED:{msg}"
    base["status"] = "HEALTHY" if valid and base["checks"]["database"] == "CONNECTED" else "DEGRADED"
    return base


@router.get("/metrics")
def get_admin_metrics(user=Depends(admin_user), db=Depends(get_db)):
    tid = user["tenant_id"]
    case_ids = [c.id for c in db.query(CaseModel).filter_by(tenant_id=tid).all()]
    snaps = db.query(SnapshotModel).filter(SnapshotModel.case_id.in_(case_ids)) if case_ids else None
    return {
        "total_queries": db.query(QueryModel).filter_by(tenant_id=tid).count(),
        "total_snapshots": snaps.count() if snaps is not None else 0,
        "total_iocs": db.query(EntityModel).join(SnapshotModel, EntityModel.snapshot_id == SnapshotModel.id).filter(SnapshotModel.case_id.in_(case_ids)).count() if case_ids else 0,
        "total_alerts": db.query(AlertModel).filter_by(tenant_id=tid).count(),
        "active_cases": len(case_ids),
        "active_sandboxes": sum(1 for m in ACTIVE_SANDBOXES.values() if m["tenant_id"] == tid),
        "uptime_seconds": int((datetime.now(timezone.utc) - SERVER_START_TIME).total_seconds()),
        "search_index_stats": get_search_index().get_stats(),
    }


@router.get("/compliance")
def get_compliance_audit(user=Depends(admin_user), db=Depends(get_db)):
    return generate_compliance_report(user["tenant_id"], db)


@router.get("/audit")
async def get_audit_trail(limit: int = Query(500, ge=1, le=5000), user=Depends(audit_reader), db=Depends(get_db)):
    valid, message = audit_ledger.verify_integrity()
    q = db.query(AuditLogModel).filter_by(tenant_id=user["tenant_id"]).order_by(AuditLogModel.id.desc()).limit(limit).all()
    records = list(reversed(q))
    return {
        "total_entries": len(records),
        "chain_integrity_verified": valid,
        "integrity_status": message,
        "scope": "this tenant's entries (hash chain is global across tenants)",
        "ledger": [
            {
                "id": r.id,
                "tenant_id": r.tenant_id,
                "actor": r.actor,
                "action": r.action,
                "object": r.object,
                "hash_prev": r.hash_prev,
                "hash_this": r.hash_this,
                "ts": r.ts,
            }
            for r in records
        ],
    }


@router.post("/audit/checkpoint")
async def audit_checkpoint(user=Depends(admin_user)):
    cp = audit_ledger.create_checkpoint()
    audit(user, "AUDIT_CHECKPOINT_CREATED", f"count={cp['record_count']}")
    return cp


@router.post("/retention/purge")
async def retention_purge(user=Depends(admin_user)):
    purged = purge_expired_cases(user["tenant_id"])
    audit(user, "RETENTION_PURGE", f"cases={purged}")
    return {"purged_cases": purged}


@router.put("/policy")
async def update_tenant_policy(req: PolicyUpdateRequest, user=Depends(admin_user), db=Depends(get_db)):
    bad = [e for e in req.domain_allowlist if not validate_allowlist_entry(e)]
    if bad:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "INVALID_ALLOWLIST_ENTRY",
                "entries": bad,
                "hint": "exact hostnames or '*.example.com'; TLD-wide wildcards such as '*.onion' are refused",
            },
        )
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
