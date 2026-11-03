"""backend/routers/health.py - System health and root endpoints."""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends

from dependencies import get_db
from sandbox_backends import get_sandbox_backend

router = APIRouter(tags=["Health"])


@router.get("/")
def read_root():
    return {"platform": "PROJECT ARGON v3.1", "status": "OPERATIONAL", "time_utc": datetime.now(timezone.utc).isoformat()}


@router.get("/v1/health")
def get_system_health(db=Depends(get_db)):
    """Cheap, unauthenticated liveness/readiness. The expensive audit-chain verification is in /v1/admin/health."""
    from sqlalchemy import text
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    backend = get_sandbox_backend()
    return {
        "status": "HEALTHY" if db_ok else "DEGRADED",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "checks": {
            "database": "CONNECTED" if db_ok else "DISCONNECTED",
            "sandbox_backend": backend.__class__.__name__,
            "isolation_level": backend.isolation_level,
        },
    }
