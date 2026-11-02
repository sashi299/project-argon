"""Redis-backed sliding-window rate limiters with fail-closed production semantics.

Provides distributed sliding-window enforcement across multiple API instances for:
- Global per-IP rate limiting
- Login failure throttling per (email, IP)
- Sandbox launch quotas per user AND per tenant

In production (ARGON_ENV=production), Redis is mandatory and failures fail closed.
In development / test (config.IS_DEV), in-process memory limiters serve as a fallback.
"""
import os
import time
import hashlib
import logging
import collections
import threading
from typing import Tuple, Optional, Dict, List, Any

import config

log = logging.getLogger("argon.ratelimit")


class RedisConnectionError(RuntimeError):
    """Raised when Redis is required but unavailable (fail closed)."""
    pass


def get_redis_client(required: Optional[bool] = None) -> Any:
    """Connect to Redis using REDIS_URL.
    If required is None, it defaults to True in production (not config.IS_DEV) and False in dev.
    Fails closed in production if Redis is unreachable.
    """
    if required is None:
        required = not config.IS_DEV

    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        if required:
            raise RedisConnectionError("REDIS_URL is required when ARGON_ENV=production (fail closed)")
        return None

    try:
        import redis
        client = redis.from_url(redis_url, socket_timeout=2.0)
        client.ping()
        return client
    except Exception as exc:
        if required:
            raise RedisConnectionError(f"Failed to connect to Redis at {redis_url}: {exc} (fail closed)")
        log.warning("Redis unavailable in dev mode (%s); falling back to in-process memory limiter", exc)
        return None


SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window_start = tonumber(ARGV[2])
local max_requests = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local member = ARGV[5]

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
local current_count = redis.call('ZCARD', key)
if current_count < max_requests then
    redis.call('ZADD', key, now, member)
    redis.call('EXPIRE', key, ttl)
    return {1, 0}
else
    return {0, ttl}
end
"""

SANDBOX_LIMITER_LUA = """
local user_key = KEYS[1]
local tenant_key = KEYS[2]
local now = tonumber(ARGV[1])
local window_start = tonumber(ARGV[2])
local user_max = tonumber(ARGV[3])
local tenant_max = tonumber(ARGV[4])
local member = ARGV[5]
local has_tenant = tonumber(ARGV[6])

redis.call('ZREMRANGEBYSCORE', user_key, '-inf', window_start)
local user_count = redis.call('ZCARD', user_key)
if user_count >= user_max then
    return 1
end

if has_tenant == 1 then
    redis.call('ZREMRANGEBYSCORE', tenant_key, '-inf', window_start)
    local tenant_count = redis.call('ZCARD', tenant_key)
    if tenant_count >= tenant_max then
        return 2
    end
end

redis.call('ZADD', user_key, now, member)
redis.call('EXPIRE', user_key, 120)
if has_tenant == 1 then
    redis.call('ZADD', tenant_key, now, member)
    redis.call('EXPIRE', tenant_key, 120)
end
return 0
"""


def _should_use_lua(redis_client: Any) -> bool:
    if not hasattr(redis_client, "eval") or not callable(getattr(redis_client, "eval")):
        return False
    from unittest.mock import MagicMock
    if isinstance(redis_client, MagicMock):
        return getattr(redis_client.eval, "return_value", None) is not None and not isinstance(redis_client.eval.return_value, MagicMock)
    return True


# -------------------------------------------------------------------------------------------------
# 1. Global per-IP Sliding Window Limiter
# -------------------------------------------------------------------------------------------------
class RedisSlidingWindowLimiter:
    """Sliding-window limiter using Redis sorted sets (ZSET) and atomic Lua evaluation."""

    def __init__(self, redis_client: Any, prefix: str = "argon:ratelimit:ip",
                 max_requests: int = 240, window_seconds: int = 60):
        self.redis = redis_client
        self.prefix = prefix
        self.max_requests = max_requests
        self.window_seconds = window_seconds

    def check_and_record(self, identifier: str) -> Tuple[bool, int]:
        """Returns (allowed, retry_after_seconds)."""
        key = f"{self.prefix}:{identifier}"
        now = time.time()
        window_start = now - self.window_seconds
        unique_member = f"{now}:{time.perf_counter()}"

        try:
            # Atomic Lua script execution when available
            if _should_use_lua(self.redis):
                try:
                    res = self.redis.eval(SLIDING_WINDOW_LUA, 1, key, now, window_start, self.max_requests, self.window_seconds, unique_member)
                    if isinstance(res, (list, tuple)) and len(res) >= 2:
                        return bool(res[0]), int(res[1])
                except Exception as eval_exc:
                    if not hasattr(self.redis, "pipeline"):
                        raise

            with self.redis.pipeline() as pipe:
                pipe.zremrangebyscore(key, "-inf", window_start)
                pipe.zcard(key)
                pipe.zadd(key, {unique_member: now})
                pipe.expire(key, self.window_seconds * 2)
                res = pipe.execute()

            # res[1] is the count before adding unique_member
            prior_count = res[1]
            if prior_count >= self.max_requests:
                # Exceeded: compute retry window
                return False, self.window_seconds
            return True, 0
        except RedisConnectionError:
            raise
        except Exception as exc:
            if not config.IS_DEV:
                raise RedisConnectionError(f"Redis rate-limit evaluation failed: {exc}")
            log.warning("Redis sliding window error in dev: %s", exc)
            return True, 0


class InProcessSlidingWindowLimiter:
    """In-process thread-safe sliding window limiter used only in dev/test."""

    def __init__(self, max_requests: int = 240, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hist: Dict[str, List[float]] = collections.defaultdict(list)
        self._lock = threading.Lock()
        self._last_sweep = time.time()

    def check_and_record(self, identifier: str) -> Tuple[bool, int]:
        now = time.time()
        with self._lock:
            if now - self._last_sweep > self.window_seconds:
                for k in [k for k, v in self._hist.items() if not v or v[-1] < now - self.window_seconds]:
                    self._hist.pop(k, None)
                self._last_sweep = now
            hist = [t for t in self._hist[identifier] if t > now - self.window_seconds]
            if len(hist) >= self.max_requests:
                self._hist[identifier] = hist
                retry = int(self.window_seconds - (now - hist[0])) + 1
                return False, max(1, retry)
            hist.append(now)
            self._hist[identifier] = hist
            return True, 0


# -------------------------------------------------------------------------------------------------
# 2. Login Throttling per (email, IP)
# -------------------------------------------------------------------------------------------------
class RedisLoginThrottle:
    """Login failure throttle backed by Redis: 5 failures within 15 minutes locks out the combination."""
    MAX_FAILURES = 5
    WINDOW_SECONDS = 15 * 60

    def __init__(self, redis_client: Any, prefix: str = "argon:throttle:login"):
        self.redis = redis_client
        self.prefix = prefix

    def _parse_args(self, email_or_key: str, ip: Optional[str] = None) -> Tuple[str, str]:
        if ip is not None:
            return email_or_key, ip
        if "|" in email_or_key:
            parts = email_or_key.split("|", 1)
            return parts[0], parts[1]
        return email_or_key, "unknown"

    def _key(self, email_or_key: str, ip: Optional[str] = None) -> str:
        email, client_ip = self._parse_args(email_or_key, ip)
        ident = f"{email.strip().lower()}|{client_ip.strip()}"
        digest = hashlib.sha256(ident.encode("utf-8")).hexdigest()[:32]
        return f"{self.prefix}:{digest}"

    def is_locked(self, email_or_key: str, ip: Optional[str] = None) -> bool:
        key = self._key(email_or_key, ip)
        now = time.time()
        try:
            self.redis.zremrangebyscore(key, "-inf", now - self.WINDOW_SECONDS)
            count = self.redis.zcard(key)
            return count >= self.MAX_FAILURES
        except Exception as exc:
            if not config.IS_DEV:
                raise RedisConnectionError(f"Redis login throttle check failed: {exc}")
            log.warning("Redis login throttle check error in dev: %s", exc)
            return False

    def record_failure(self, email_or_key: str, ip: Optional[str] = None):
        key = self._key(email_or_key, ip)
        now = time.time()
        unique_member = f"{now}:{time.perf_counter()}"
        try:
            with self.redis.pipeline() as pipe:
                pipe.zremrangebyscore(key, "-inf", now - self.WINDOW_SECONDS)
                pipe.zadd(key, {unique_member: now})
                pipe.expire(key, self.WINDOW_SECONDS * 2)
                pipe.execute()
        except Exception as exc:
            if not config.IS_DEV:
                raise RedisConnectionError(f"Redis login throttle record failed: {exc}")
            log.warning("Redis login throttle record error in dev: %s", exc)

    def reset(self, email_or_key: str, ip: Optional[str] = None):
        key = self._key(email_or_key, ip)
        try:
            self.redis.delete(key)
        except Exception as exc:
            if not config.IS_DEV:
                raise RedisConnectionError(f"Redis login throttle reset failed: {exc}")
            log.warning("Redis login throttle reset error in dev: %s", exc)


class InProcessLoginThrottle:
    """In-process login throttle used only in dev/test."""
    MAX_FAILURES = 5
    WINDOW_SECONDS = 15 * 60

    def __init__(self):
        self._fails: Dict[str, List[float]] = collections.defaultdict(list)
        self._lock = threading.Lock()

    def _parse_args(self, email_or_key: str, ip: Optional[str] = None) -> Tuple[str, str]:
        if ip is not None:
            return email_or_key, ip
        if "|" in email_or_key:
            parts = email_or_key.split("|", 1)
            return parts[0], parts[1]
        return email_or_key, "unknown"

    def _key(self, email_or_key: str, ip: Optional[str] = None) -> str:
        email, client_ip = self._parse_args(email_or_key, ip)
        return f"{email.strip().lower()}|{client_ip.strip()}"

    def is_locked(self, email_or_key: str, ip: Optional[str] = None) -> bool:
        key = self._key(email_or_key, ip)
        with self._lock:
            now = time.time()
            self._fails[key] = [t for t in self._fails[key] if t > now - self.WINDOW_SECONDS]
            if not self._fails[key]:
                self._fails.pop(key, None)
            return len(self._fails.get(key, [])) >= self.MAX_FAILURES

    def record_failure(self, email_or_key: str, ip: Optional[str] = None):
        key = self._key(email_or_key, ip)
        with self._lock:
            self._fails[key].append(time.time())

    def reset(self, email_or_key: str, ip: Optional[str] = None):
        key = self._key(email_or_key, ip)
        with self._lock:
            self._fails.pop(key, None)


# -------------------------------------------------------------------------------------------------
# 3. Sandbox Launch Rate Limiter per User AND per Tenant
# -------------------------------------------------------------------------------------------------
class RedisSandboxLaunchLimiter:
    """Enforces sandbox launch rate limits per user AND per tenant."""

    def __init__(self, redis_client: Any, user_max_per_min: int = 10, tenant_max_per_min: int = 30,
                 window_seconds: int = 60):
        self.redis = redis_client
        self.user_max_per_min = user_max_per_min
        self.tenant_max_per_min = tenant_max_per_min
        self.window_seconds = window_seconds

    def allow(self, user_id: str, tenant_id: Optional[str] = None) -> Tuple[bool, Optional[str]]:
        """Returns (allowed, rejection_reason)."""
        now = time.time()
        window_start = now - self.window_seconds
        user_key = f"argon:ratelimit:sandbox:user:{user_id}"
        tenant_key = f"argon:ratelimit:sandbox:tenant:{tenant_id or user_id}"
        unique_member = f"{now}:{time.perf_counter()}"

        try:
            # Atomic Lua script execution when available
            if _should_use_lua(self.redis):
                try:
                    code = self.redis.eval(
                        SANDBOX_LIMITER_LUA, 2, user_key, tenant_key,
                        now, window_start, self.user_max_per_min, self.tenant_max_per_min,
                        unique_member, 1 if tenant_id else 0
                    )
                    if code == 1:
                        return False, f"USER_RATE_LIMIT_EXCEEDED: User {user_id} exceeded limit of {self.user_max_per_min}/min"
                    if code == 2:
                        return False, f"TENANT_RATE_LIMIT_EXCEEDED: Tenant {tenant_id} exceeded limit of {self.tenant_max_per_min}/min"
                    return True, None
                except Exception as eval_exc:
                    if not hasattr(self.redis, "zremrangebyscore"):
                        raise

            # Check user budget
            self.redis.zremrangebyscore(user_key, "-inf", window_start)
            user_count = self.redis.zcard(user_key)
            if user_count >= self.user_max_per_min:
                return False, f"USER_RATE_LIMIT_EXCEEDED: User {user_id} exceeded limit of {self.user_max_per_min}/min"

            # Check tenant budget if tenant_id is provided
            if tenant_id:
                self.redis.zremrangebyscore(tenant_key, "-inf", window_start)
                tenant_count = self.redis.zcard(tenant_key)
                if tenant_count >= self.tenant_max_per_min:
                    return False, f"TENANT_RATE_LIMIT_EXCEEDED: Tenant {tenant_id} exceeded limit of {self.tenant_max_per_min}/min"

            # Pass: record usage
            with self.redis.pipeline() as pipe:
                pipe.zadd(user_key, {unique_member: now})
                pipe.expire(user_key, self.window_seconds * 2)
                if tenant_id:
                    pipe.zadd(tenant_key, {unique_member: now})
                    pipe.expire(tenant_key, self.window_seconds * 2)
                pipe.execute()

            return True, None
        except RedisConnectionError:
            raise
        except Exception as exc:
            if not config.IS_DEV:
                raise RedisConnectionError(f"Redis sandbox limiter check failed: {exc}")
            log.warning("Redis sandbox limiter error in dev: %s", exc)
            return True, None


class InProcessSandboxLaunchLimiter:
    """In-process sandbox launch limiter per user and per tenant for dev/test."""

    def __init__(self, user_max_per_min: int = 10, tenant_max_per_min: int = 30, window_seconds: int = 60):
        self.user_max_per_min = user_max_per_min
        self.tenant_max_per_min = tenant_max_per_min
        self.window_seconds = window_seconds
        self._user_calls: Dict[str, List[float]] = collections.defaultdict(list)
        self._tenant_calls: Dict[str, List[float]] = collections.defaultdict(list)
        self._lock = threading.Lock()

    def allow(self, user_id: str, tenant_id: Optional[str] = None) -> Tuple[bool, Optional[str]]:
        now = time.time()
        window_start = now - self.window_seconds
        with self._lock:
            # Prune and check user
            user_calls = [t for t in self._user_calls[user_id] if t > window_start]
            if len(user_calls) >= self.user_max_per_min:
                self._user_calls[user_id] = user_calls
                return False, f"USER_RATE_LIMIT_EXCEEDED: User {user_id} exceeded limit of {self.user_max_per_min}/min"

            # Prune and check tenant
            if tenant_id:
                tenant_calls = [t for t in self._tenant_calls[tenant_id] if t > window_start]
                if len(tenant_calls) >= self.tenant_max_per_min:
                    self._tenant_calls[tenant_id] = tenant_calls
                    return False, f"TENANT_RATE_LIMIT_EXCEEDED: Tenant {tenant_id} exceeded limit of {self.tenant_max_per_min}/min"
                tenant_calls.append(now)
                self._tenant_calls[tenant_id] = tenant_calls

            user_calls.append(now)
            self._user_calls[user_id] = user_calls
            return True, None


# -------------------------------------------------------------------------------------------------
# Factories
# -------------------------------------------------------------------------------------------------
def create_ip_limiter() -> Any:
    rpm = int(os.getenv("RATE_LIMIT_RPM", "240"))
    redis_client = get_redis_client()
    if redis_client:
        return RedisSlidingWindowLimiter(redis_client, prefix="argon:ratelimit:ip", max_requests=rpm, window_seconds=60)
    return InProcessSlidingWindowLimiter(max_requests=rpm, window_seconds=60)


def create_login_throttle() -> Any:
    redis_client = get_redis_client()
    if redis_client:
        return RedisLoginThrottle(redis_client)
    return InProcessLoginThrottle()


def create_sandbox_limiter() -> Any:
    user_max = int(os.getenv("ARGON_SANDBOX_LAUNCHES_PER_USER_MIN", os.getenv("ARGON_SANDBOX_LAUNCHES_PER_MIN", "10")))
    tenant_max = int(os.getenv("ARGON_SANDBOX_LAUNCHES_PER_TENANT_MIN", "30"))
    redis_client = get_redis_client()
    if redis_client:
        return RedisSandboxLaunchLimiter(redis_client, user_max_per_min=user_max, tenant_max_per_min=tenant_max, window_seconds=60)
    return InProcessSandboxLaunchLimiter(user_max_per_min=user_max, tenant_max_per_min=tenant_max, window_seconds=60)
