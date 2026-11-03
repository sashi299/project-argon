"""backend/dependencies.py - Shared singletons, rate limiters, database, and auth dependencies."""

import hashlib
import os
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, Optional

from fastapi import HTTPException

from agent_orchestrator import PlannerReaderOrchestrator
from crawler_service import DarkWebCrawlerService
from crypto import encrypt_field
from database import (
    SessionLocal, PersistentAuditLedger, CaseModel, SnapshotModel, EntityModel,
    TaskModel, QueryModel, PolicyModel, SYSTEM_TENANT_ID,
)
from security_middleware import ActionLimiter
from security_policy import policy_row_to_dict
from tsa import create_timestamp_token
from auth import require_role, get_current_user, login_throttle, client_ip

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

# Simulated demo catalogue (clearly labelled; none of these are real hidden services)
INDEXED_DARKWEB_CORPUS = [
    {
        "id": "sim-res-01",
        "title": "[SIMULATED] Ransomware leak directory (LockBit-style)",
        "onion_url": "fixture://simulated_ransomware_leak_directory",
        "category": "RANSOMWARE_LEAKS",
        "snippet": "Synthetic page modelling an extortion blog: victim listings, deadline countdowns and wallet addresses.",
        "iocs_detected": [
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
        ],
        "captured_at": "2026-10-30T16:00:00Z",
        "reliability_score": 0.5,
        "keywords": ["lockbit", "ransomware", "leak", "bitcoin", "monero", "extortion", "crypto", "database", "dump"],
    },
    {
        "id": "sim-res-02",
        "title": "[SIMULATED] Breach market and stealer-log listing",
        "onion_url": "fixture://simulated_breach_market",
        "category": "BREACH_MARKET",
        "snippet": "Synthetic page modelling a credential-market listing (stealer logs, combo lists).",
        "iocs_detected": ["shadowleak@proton.me", "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"],
        "captured_at": "2026-10-30T14:30:00Z",
        "reliability_score": 0.5,
        "keywords": ["breach", "stealer", "logs", "credentials", "password", "vpn", "market", "combo", "database", "telegram"],
    },
    {
        "id": "sim-res-03",
        "title": "[SIMULATED] Whistleblowing submission portal",
        "onion_url": "fixture://simulated_whistleblower_portal",
        "category": "WHISTLEBLOWING",
        "snippet": "Synthetic page modelling a journalist submission portal.",
        "iocs_detected": ["tips@example.org"],
        "captured_at": "2026-10-29T10:00:00Z",
        "reliability_score": 0.5,
        "keywords": ["securedrop", "whistleblower", "press", "journalism", "leaks", "documents", "evidence", "news"],
    },
    {
        "id": "sim-res-04",
        "title": "[SIMULATED] Tor egress diagnostics reference",
        "onion_url": "https://check.torproject.org/",
        "category": "NETWORK_DIAGNOSTICS",
        "snippet": "Public Tor Project status page (real clearnet site) used to verify circuit routing.",
        "iocs_detected": ["torproject.org"],
        "captured_at": "2026-10-30T18:00:00Z",
        "reliability_score": 0.99,
        "keywords": ["tor", "check", "ip", "egress", "network", "isolation", "proxy", "circuit", "dns"],
    },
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
    snap = SnapshotModel(
        id=snapshot_id,
        source_id=out.get("url_hash"),
        case_id=case_id,
        sha256=sha,
        captured_at=captured,
        timestamp_token=ts_token,
        timestamp_type=ts_type,
        sanitised_text=encrypt_field(out.get("sanitized_markdown", ""), tenant_id=tenant_id),
    )
    db.add(snap)
    for ent in out.get("entities", []):
        db.add(EntityModel(
            snapshot_id=snapshot_id,
            type=ent["type"],
            value_enc=encrypt_field(ent["value"], tenant_id=tenant_id),
            confidence=ent["confidence"],
        ))
    return snap


def task_for_tenant(db, task_id: str, tenant_id: str) -> TaskModel:
    row = (db.query(TaskModel).join(QueryModel, TaskModel.query_id == QueryModel.id)
           .filter(TaskModel.id == task_id, QueryModel.tenant_id == tenant_id).first())
    if not row:
        raise HTTPException(status_code=404, detail="Task not found")
    return row
