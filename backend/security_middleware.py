import os
import time
import threading
import collections
from typing import Dict, List, Optional
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response, JSONResponse

from rate_limiting import create_ip_limiter, create_sandbox_limiter


def _client_ip(request: Request) -> str:
    if os.getenv("ARGON_TRUSTED_PROXY") == "1":     # only behind a proxy you control
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding-window per-IP limiter: Redis-backed in production, in-process in dev."""

    def __init__(self, app, max_requests: int = 240, window_seconds: int = 60, limiter=None):
        super().__init__(app)
        self.max_requests = int(os.getenv("RATE_LIMIT_RPM", str(max_requests)))
        self.window_seconds = window_seconds
        self.limiter = limiter or create_ip_limiter()

    async def dispatch(self, request: Request, call_next):
        if request.method == "OPTIONS":
            return await call_next(request)
        ip = _client_ip(request)
        try:
            allowed, retry_after = self.limiter.check_and_record(ip)
        except Exception as exc:
            from rate_limiting import RedisConnectionError
            if isinstance(exc, RedisConnectionError):
                return JSONResponse(
                    status_code=503,
                    content={"error": "SERVICE_UNAVAILABLE", "detail": "Rate limiting service unavailable (fail closed)"},
                    headers={"Retry-After": "30"},
                )
            raise
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"error": "RATE_LIMIT_EXCEEDED", "detail": f"Limit {self.max_requests}/min"},
                headers={"Retry-After": str(max(1, retry_after))},
            )
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """API responses are JSON only: lock everything down (no inline script allowance)."""

    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


class ActionLimiter:
    """Sandbox launch limiter per user and per tenant."""

    def __init__(self, max_calls: Optional[int] = None, window: int = 60, limiter=None):
        self.limiter = limiter or create_sandbox_limiter()

    def allow(self, user_id: str, tenant_id: Optional[str] = None) -> bool:
        allowed, _ = self.limiter.allow(user_id, tenant_id)
        return allowed


def apply_security_stack(app):
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware, max_requests=240, window_seconds=60)
