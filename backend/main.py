"""backend/main.py - ARGON Threat-Intelligence API entry point."""

import os
import uuid
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

import config
config.validate_startup_config()          # fail closed on unsafe production configuration

from sandbox_bridge import terminate_task
from sandbox_backends import init_sandbox_backends
from security_middleware import apply_security_stack
from rate_limiting import RedisConnectionError
from crypto import InvalidToken
from database import init_db, SYSTEM_TENANT_ID
from dependencies import audit_ledger, ACTIVE_SANDBOXES
from routers import health, auth, search, investigations, admin

log = logging.getLogger("argon.api")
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
    title="ARGON Isolated Threat-Intelligence Platform API",
    version="3.1.0",
    description="Isolated hidden-service OSINT research platform (see docs/IMPLEMENTATION_STATUS.md for what is real vs simulated)",
    docs_url="/docs" if IS_DEV else None,
    redoc_url=None,
    openapi_url="/openapi.json" if IS_DEV else None,
    lifespan=lifespan,
)

_origins = [o.strip() for o in os.getenv("ARGON_CORS_ORIGINS", "http://localhost:3000").split(",") if o.strip() and o.strip() != "*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)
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

# Mount modular routers
app.include_router(health.router)
app.include_router(auth.router)
app.include_router(search.router)
app.include_router(investigations.router)
app.include_router(admin.router)

__all__ = ["app", "terminate_task", "ACTIVE_SANDBOXES"]
