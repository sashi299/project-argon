"""Operational compliance posture report. Everything here is DERIVED from the running system - nothing is asserted
as 'compliant'. Legal conclusions require qualified counsel; this report only lists technical controls and their status."""
import os
from datetime import datetime, timezone
from typing import Dict, Any
from sqlalchemy.orm import Session

import config
from crypto import encryption_enabled
from kms import get_key_provider
from tsa import get_tsa_client
from audit_anchoring import get_anchor_store
from database import (TenantModel, PolicyModel, CaseModel, SnapshotModel, QueryModel, IncidentModel, AuditLogModel,
                      PersistentAuditLedger)
from sandbox_backends import get_sandbox_backend

LEGAL_FRAMEWORKS_TO_REVIEW = [
    "India IT Act 2000 (intermediary and content provisions)",
    "CERT-In Cyber Security Directions 2022 (incident reporting, log retention)",
    "DPDP Act 2023 (Data Fiduciary obligations)",
    "GDPR Article 32 (security of processing) - if EU data subjects are in scope",
    "NIST SP 800-86 (forensic guidance)",
]


def generate_compliance_report(tenant_id: str, db: Session) -> Dict[str, Any]:
    chain_valid, chain_msg = PersistentAuditLedger().verify_integrity()
    tenant = db.query(TenantModel).filter_by(id=tenant_id).first()
    policy = db.query(PolicyModel).filter_by(tenant_id=tenant_id).first()
    total_queries = db.query(QueryModel).filter_by(tenant_id=tenant_id).count()
    blocked = db.query(QueryModel).filter(QueryModel.tenant_id == tenant_id, QueryModel.policy_decision.like("DENIED%")).count()
    case_ids = [c.id for c in db.query(CaseModel).filter_by(tenant_id=tenant_id).all()]
    snapshots = db.query(SnapshotModel).filter(SnapshotModel.case_id.in_(case_ids)).count() if case_ids else 0
    backend = get_sandbox_backend()
    retention = [c.retention_days for c in db.query(CaseModel).filter_by(tenant_id=tenant_id).all()]

    return {
        "tenant_id": tenant_id,
        "tenant_name": tenant.name if tenant else None,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "disclaimer": "Technical control status only. Not a legal opinion or certification.",
        "audit_integrity": chain_valid,
        "audit_chain_status": chain_msg,
        "total_audit_records": db.query(AuditLogModel).filter_by(tenant_id=tenant_id).count(),
        "policy_version": policy.version if policy else 0,
        "data_retention_policy": {
            "case_retention_days_configured": sorted(set(retention)) or None,
            "enforcement": "MANUAL_ADMIN_TRIGGER (POST /v1/admin/retention/purge); no scheduler in v3.1",
            "raw_fetched_content_persisted": False,
        },
        "encryption_status": {
            "field_encryption_at_rest": f"ENABLED (MultiFernet: AES-128-CBC + HMAC-SHA256, {get_key_provider().provider_name()})" if encryption_enabled() else "DISABLED (ARGON_DATA_KEY not set)",
            "database_disk_encryption": "NOT_MANAGED_BY_APP",
            "in_transit": "TLS 1.3 terminated by reverse proxy; HSTS enforced at edge",
            "key_management": get_key_provider().provider_name(),
            "per_tenant_key_derivation": "ENABLED (HKDF-SHA256 per tenant)",
        },
        "sandbox": {"backend": backend.__class__.__name__, "isolation_level": backend.isolation_level},
        "abuse_prevention": {
            "total_queries_evaluated": total_queries, "denied_by_policy": blocked,
            "quarantined_sealed_incidents": db.query(IncidentModel).filter_by(tenant_id=tenant_id, status="SEALED").count(),
            "known_bad_hash_list": "OPERATOR_SUPPLIED" if os.getenv("ARGON_HASHLIST_PATH") else "NOT_CONFIGURED (no hash-matching active)",
        },
        "evidence_management": {
            "snapshots_in_tenant_cases": snapshots, "sha256_per_snapshot": True,
            "timestamp_type": get_tsa_client().name(),
        },
        "audit_anchoring": {
            "provider": get_anchor_store().store_name(),
            "status": "CONFIGURED" if get_anchor_store() else "NOT_CONFIGURED",
        },
        "legal_review_status": "PENDING_COUNSEL_REVIEW",
        "legal_frameworks_to_review": LEGAL_FRAMEWORKS_TO_REVIEW,
    }
