import os
import time
import threading
import collections
from typing import Dict, List
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response, JSONResponse


def _client_ip(request: Request) -> str:
    if os.getenv("ARGON_TRUSTED_PROXY") == "1":     # only behind a proxy you control
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding-window per-IP limiter (in-process). For multi-worker deployments enforce limits at the reverse proxy / Redis."""

    def __init__(self, app, max_requests: int = 180, window_seconds: int = 60):
        super().__init__(app)
        self.max_requests = int(os.getenv("RATE_LIMIT_RPM", str(max_requests)))
        self.window_seconds = window_seconds
        self._hist: Dict[str, List[float]] = collections.defaultdict(list)
        self._lock = threading.Lock()
        self._last_sweep = time.time()

    async def dispatch(self, request: Request, call_next):
        if request.method == "OPTIONS":
            return await call_next(request)
        ip, now = _client_ip(request), time.time()
        with self._lock:
            if now - self._last_sweep > self.window_seconds:      # drop idle clients so the dict cannot grow forever
                for k in [k for k, v in self._hist.items() if not v or v[-1] < now - self.window_seconds]:
                    self._hist.pop(k, None)
                self._last_sweep = now
            hist = [t for t in self._hist[ip] if t > now - self.window_seconds]
            if len(hist) >= self.max_requests:
                self._hist[ip] = hist
                retry = int(self.window_seconds - (now - hist[0])) + 1
                return JSONResponse(status_code=429, content={"error": "RATE_LIMIT_EXCEEDED", "detail": f"Limit {self.max_requests}/min"},
                                    headers={"Retry-After": str(max(1, retry))})
            hist.append(now)
            self._hist[ip] = hist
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
    """Per-key fixed budget for expensive actions (sandbox launches). key is usually user_id."""

    def __init__(self, max_calls: int, window: int = 60):
        self.max_calls, self.window = max_calls, window
        self._calls: Dict[str, List[float]] = collections.defaultdict(list)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            calls = [t for t in self._calls[key] if t > now - self.window]
            if len(calls) >= self.max_calls:
                self._calls[key] = calls
                return False
            calls.append(now)
            self._calls[key] = calls
            return True


def apply_security_stack(app):
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware, max_requests=240, window_seconds=60)
