"""Background Retention Purge Scheduler (FR-14 / TRD s10.5).

Periodically purges expired forensic cases and cascades deletion to snapshots and IOC entities
according to each tenant's configured retention_days window.
"""
import asyncio
import logging
from datetime import datetime, timezone
from typing import Dict, Any

from database import SessionLocal, TenantModel, PersistentAuditLedger, purge_expired_cases

log = logging.getLogger("argon.retention")


async def run_retention_sweep() -> Dict[str, Any]:
    """Executes a single retention purge sweep across all active tenants."""
    total_purged = 0
    tenants_checked = 0
    ledger = PersistentAuditLedger()
    with SessionLocal() as db:
        tenant_ids = [t.id for t in db.query(TenantModel).all()]

    for tid in tenant_ids:
        tenants_checked += 1
        purged = purge_expired_cases(tid)
        if purged > 0:
            total_purged += purged
            ledger.append(tid, "RETENTION_SCHEDULER", "AUTO_RETENTION_PURGE", f"purged_cases={purged}")

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "tenants_checked": tenants_checked,
        "total_purged_cases": total_purged,
    }


async def retention_scheduler_loop(interval_seconds: int = 3600) -> None:
    """Background asyncio loop that runs retention sweeps every interval_seconds."""
    log.info("Starting ARGON background retention scheduler (interval=%ds)", interval_seconds)
    while True:
        try:
            await run_retention_sweep()
        except Exception as exc:  # pragma: no cover
            log.error("Retention sweep error: %s", exc)
        await asyncio.sleep(interval_seconds)
