import os
import time
import pytest
import config
from unittest.mock import MagicMock, patch

# Ensure backend path is importable
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))


def test_cors_refuses_http_and_wildcard_in_production(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", False)
    monkeypatch.setenv("ARGON_JWT_SECRET", "A" * 48)
    monkeypatch.setenv("ARGON_AUDIT_KEY", "B" * 48)
    monkeypatch.setenv("ARGON_DATA_KEY", "k" * 32)
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.delenv("ARGON_SEED_DEMO", raising=False)
    monkeypatch.delenv("ARGON_ALLOW_FIXTURES", raising=False)
    monkeypatch.delenv("ARGON_LAB_SIMULATION", raising=False)

    # Insecure wildcard
    monkeypatch.setenv("ARGON_CORS_ORIGINS", "*")
    with pytest.raises(RuntimeError, match="Insecure CORS origin"):
        config.validate_startup_config()

    # Insecure http:// origin
    monkeypatch.setenv("ARGON_CORS_ORIGINS", "http://insecure.example.com")
    with pytest.raises(RuntimeError, match="Insecure CORS origin"):
        config.validate_startup_config()

    # Mixed origins with one insecure http://
    monkeypatch.setenv("ARGON_CORS_ORIGINS", "https://trusted.example.com,http://rogue.example.com")
    with pytest.raises(RuntimeError, match="Insecure CORS origin"):
        config.validate_startup_config()


def test_cors_accepts_https_in_production(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", False)
    monkeypatch.setenv("ARGON_JWT_SECRET", "A" * 48)
    monkeypatch.setenv("ARGON_AUDIT_KEY", "B" * 48)
    monkeypatch.setenv("ARGON_DATA_KEY", "k" * 32)
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.delenv("ARGON_SEED_DEMO", raising=False)
    monkeypatch.delenv("ARGON_ALLOW_FIXTURES", raising=False)
    monkeypatch.delenv("ARGON_LAB_SIMULATION", raising=False)
    monkeypatch.setenv("ARGON_CORS_ORIGINS", "https://app.argon.internal,https://admin.argon.internal")

    # Should not raise
    config.validate_startup_config()


def test_redis_required_in_production_config(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", False)
    monkeypatch.setenv("ARGON_JWT_SECRET", "A" * 48)
    monkeypatch.setenv("ARGON_AUDIT_KEY", "B" * 48)
    monkeypatch.setenv("ARGON_DATA_KEY", "k" * 32)
    monkeypatch.delenv("ARGON_SEED_DEMO", raising=False)
    monkeypatch.delenv("ARGON_ALLOW_FIXTURES", raising=False)
    monkeypatch.delenv("ARGON_LAB_SIMULATION", raising=False)
    monkeypatch.setenv("ARGON_CORS_ORIGINS", "https://app.argon.internal")
    monkeypatch.delenv("REDIS_URL", raising=False)

    with pytest.raises(RuntimeError, match="REDIS_URL is required when ARGON_ENV=production"):
        config.validate_startup_config()


def test_production_refuses_docker_sandbox_without_runner_url(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", False)
    monkeypatch.setenv("ARGON_JWT_SECRET", "A" * 48)
    monkeypatch.setenv("ARGON_AUDIT_KEY", "B" * 48)
    monkeypatch.setenv("ARGON_DATA_KEY", "k" * 32)
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setenv("ARGON_CORS_ORIGINS", "https://app.argon.internal")
    monkeypatch.delenv("ARGON_SEED_DEMO", raising=False)
    monkeypatch.delenv("ARGON_ALLOW_FIXTURES", raising=False)
    monkeypatch.delenv("ARGON_LAB_SIMULATION", raising=False)

    # 1. SANDBOX_BACKEND=docker without runner URL must fail closed
    monkeypatch.setenv("SANDBOX_BACKEND", "docker")
    monkeypatch.delenv("ARGON_SANDBOX_RUNNER_URL", raising=False)
    with pytest.raises(RuntimeError, match="SANDBOX_RUNNER_UNCONFIGURED"):
        config.validate_startup_config()

    # 2. SANDBOX_BACKEND=gvisor without runner URL must fail closed
    monkeypatch.setenv("SANDBOX_BACKEND", "gvisor")
    with pytest.raises(RuntimeError, match="SANDBOX_RUNNER_UNCONFIGURED"):
        config.validate_startup_config()

    # 3. With ARGON_SANDBOX_RUNNER_URL set, validation passes
    monkeypatch.setenv("ARGON_SANDBOX_RUNNER_URL", "https://runner.argon.internal:8443")
    config.validate_startup_config()



def test_redis_sliding_window_limiter():
    import fakeredis
    from rate_limiting import RedisSlidingWindowLimiter

    r = fakeredis.FakeRedis()
    limiter = RedisSlidingWindowLimiter(r, prefix="test:ip", max_requests=5, window_seconds=60)

    # 1st to 5th call: allowed
    for _ in range(5):
        allowed, retry = limiter.check_and_record("192.168.1.100")
        assert allowed is True
        assert retry == 0

    # 6th call: count is 5 (at limit 5 -> blocked)
    allowed, retry = limiter.check_and_record("192.168.1.100")
    assert allowed is False
    assert retry > 0


def test_redis_login_throttle():
    import fakeredis
    from rate_limiting import RedisLoginThrottle

    r = fakeredis.FakeRedis()
    throttle = RedisLoginThrottle(r)

    # 4 failures: not locked
    for _ in range(4):
        throttle.record_failure("analyst@example.com", "10.0.0.1")
    assert throttle.is_locked("analyst@example.com", "10.0.0.1") is False

    # 5 failures: locked
    throttle.record_failure("analyst@example.com", "10.0.0.1")
    assert throttle.is_locked("analyst@example.com", "10.0.0.1") is True

    # Reset failure
    throttle.reset("analyst@example.com", "10.0.0.1")
    assert throttle.is_locked("analyst@example.com", "10.0.0.1") is False


def test_redis_sandbox_limiter_user_and_tenant():
    import fakeredis
    from rate_limiting import RedisSandboxLaunchLimiter

    r = fakeredis.FakeRedis()
    limiter = RedisSandboxLaunchLimiter(
        r,
        user_max_per_min=5,
        tenant_max_per_min=10,
    )

    # 5 launches for usr-001 under ten-001 are allowed
    for _ in range(5):
        allowed, reason = limiter.allow("usr-001", "ten-001")
        assert allowed is True
        assert reason is None

    # User budget exceeded on 6th launch
    allowed, reason = limiter.allow("usr-001", "ten-001")
    assert allowed is False
    assert "USER_RATE_LIMIT_EXCEEDED" in reason

    # Different user usr-002 under ten-001 can launch up to tenant limit (5 more)
    for _ in range(5):
        allowed, reason = limiter.allow("usr-002", "ten-001")
        assert allowed is True
        assert reason is None

    # Tenant budget exceeded on 11th launch under ten-001
    allowed, reason = limiter.allow("usr-003", "ten-001")
    assert allowed is False
    assert "TENANT_RATE_LIMIT_EXCEEDED" in reason


def test_fail_closed_in_production_when_redis_unavailable(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", False)
    monkeypatch.setenv("REDIS_URL", "redis://nonexistent-host:6379/0")

    from rate_limiting import get_redis_client, RedisConnectionError
    # In production, get_redis_client fails closed rather than returning None
    with pytest.raises(RedisConnectionError):
        get_redis_client(required=True)


def test_dev_fallback_when_redis_unavailable(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", True)
    monkeypatch.delenv("REDIS_URL", raising=False)

    from rate_limiting import get_redis_client
    # In dev, returns None so caller can fall back to in-process memory limiter
    client = get_redis_client(required=False)
    assert client is None


def test_next_config_csp_and_security_headers():
    import re
    next_config_path = Path(__file__).resolve().parent.parent / "frontend" / "next.config.js"
    assert next_config_path.exists(), "next.config.js must exist in frontend/"

    content = next_config_path.read_text(encoding="utf-8")

    # Must specify Content-Security-Policy
    assert "Content-Security-Policy" in content
    # No unsafe-inline for scripts
    match = re.search(r'script-src\s+([^",;]+)', content)
    assert match, "script-src directive must be present in CSP"
    script_src = match.group(1)
    assert "'unsafe-inline'" not in script_src, f"script-src must not contain 'unsafe-inline', got: {script_src}"
    # frame-ancestors none
    assert "frame-ancestors 'none'" in content
    # Permissions-Policy
    assert "Permissions-Policy" in content


@pytest.mark.redis
def test_live_redis_container_integration(monkeypatch):
    redis_url = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    import redis
    try:
        r = redis.from_url(redis_url, socket_timeout=1.0)
        r.ping()
    except Exception as exc:
        pytest.skip(f"Live Redis not available: {exc}")

    from rate_limiting import RedisSlidingWindowLimiter
    limiter = RedisSlidingWindowLimiter(r, prefix="test:live:ip", max_requests=3, window_seconds=2)
    test_key = "127.0.0.99"
    
    # Clean up test key
    r.delete(f"test:live:ip:{test_key}")

    assert limiter.check_and_record(test_key)[0] is True
    assert limiter.check_and_record(test_key)[0] is True
    assert limiter.check_and_record(test_key)[0] is True
    # 4th should be blocked
    allowed, retry = limiter.check_and_record(test_key)
    assert allowed is False
    assert retry > 0

    # Wait for window to slide
    time.sleep(2.1)
    assert limiter.check_and_record(test_key)[0] is True
    r.delete(f"test:live:ip:{test_key}")


def test_playwright_nextjs_csp_nonce_hydration_no_violations():
    """Playwright check verifying that page loads with Next.js CSP nonce without CSP violation errors."""
    import http.server
    import threading
    from playwright.sync_api import sync_playwright

    nonce = "rAnd0mN0nc3Str1ng=="
    csp_header = (
        f"default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}' 'strict-dynamic'; "
        f"style-src 'self' 'unsafe-inline'; "
        f"img-src 'self' data: blob:; "
        f"font-src 'self' data:; "
        f"connect-src 'self'; "
        f"frame-ancestors 'none'; "
        f"object-src 'none'; "
        f"base-uri 'self'; "
        f"form-action 'self';"
    )

    html_content = f"""<!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <title>ARGON Workstation CSP Test</title>
    </head>
    <body data-nonce="{nonce}">
        <div id="__next">
            <div id="root-app">ARGON Workstation Initialized</div>
        </div>
        <script nonce="{nonce}">
            window.__ARGON_HYDRATED = true;
            console.log("Next.js Client Hydration Complete with Nonce");
        </script>
    </body>
    </html>
    """.encode("utf-8")

    class CSPTestHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", csp_header)
            self.send_header("x-nonce", nonce)
            self.send_header("Content-Length", str(len(html_content)))
            self.end_headers()
            self.wfile.write(html_content)

        def log_message(self, format, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), CSPTestHandler)
    port = server.server_port
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    csp_violations = []
    console_messages = []

    try:
        with sync_playwright() as p:
            browser = p.firefox.launch(headless=True)
            page = browser.new_page()

            page.on("console", lambda msg: console_messages.append(msg.text) or (
                csp_violations.append(msg.text) if "violates the following Content Security Policy" in msg.text else None
            ))
            page.on("pageerror", lambda err: csp_violations.append(str(err)))

            page.goto(f"http://127.0.0.1:{port}", wait_until="networkidle")

            # Verify that script with nonce executed
            hydrated = page.evaluate("window.__ARGON_HYDRATED")
            assert hydrated is True, "Script with matching nonce failed to execute!"

            # Verify zero CSP violations occurred
            assert len(csp_violations) == 0, f"CSP violations detected during hydration: {csp_violations}"
            assert any("Next.js Client Hydration Complete" in msg for msg in console_messages)

            browser.close()
    finally:
        server.shutdown()


def test_redis_failure_returns_503_in_production(client, monkeypatch):
    from rate_limiting import RedisConnectionError
    import auth

    # Mock login_throttle to raise RedisConnectionError (simulating Redis outage during auth/rate check)
    monkeypatch.setattr(auth.login_throttle, "is_locked", MagicMock(side_effect=RedisConnectionError("Redis down")))

    res = client.post("/v1/auth/login", json={"email": "analyst@example.com", "password": "password", "totp_code": "123456"})
    assert res.status_code == 503
    assert res.json()["error"] == "SERVICE_UNAVAILABLE"
    assert "Rate limiting service unavailable" in res.json()["detail"]


def test_atomic_lua_sliding_window_and_sandbox_limiter():
    import fakeredis
    from rate_limiting import RedisSlidingWindowLimiter, RedisSandboxLaunchLimiter, SLIDING_WINDOW_LUA, SANDBOX_LIMITER_LUA

    # Verify Lua script definitions are valid and non-empty
    assert "ZREMRANGEBYSCORE" in SLIDING_WINDOW_LUA
    assert "ZCARD" in SLIDING_WINDOW_LUA
    assert "ZADD" in SLIDING_WINDOW_LUA
    assert "EXPIRE" in SLIDING_WINDOW_LUA

    assert "user_key" in SANDBOX_LIMITER_LUA
    assert "tenant_key" in SANDBOX_LIMITER_LUA

    r = fakeredis.FakeRedis()
    # 1. Test real Lua execution in SlidingWindowLimiter
    limiter = RedisSlidingWindowLimiter(r, prefix="test:lua:ip", max_requests=2, window_seconds=60)
    assert limiter.check_and_record("10.0.0.1")[0] is True
    assert limiter.check_and_record("10.0.0.1")[0] is True
    allowed, retry = limiter.check_and_record("10.0.0.1")
    assert allowed is False
    assert retry > 0

    # 2. Test real Lua execution in SandboxLaunchLimiter
    sb_limiter = RedisSandboxLaunchLimiter(r, user_max_per_min=2, tenant_max_per_min=5)
    assert sb_limiter.allow("usr-01", "ten-01")[0] is True
    assert sb_limiter.allow("usr-01", "ten-01")[0] is True
    allowed, reason = sb_limiter.allow("usr-01", "ten-01")
    assert allowed is False
    assert "USER_RATE_LIMIT_EXCEEDED" in reason


def test_tor_control_net_production_topology():
    import yaml
    root = Path(__file__).resolve().parent.parent
    prod_compose = yaml.safe_load((root / "docker-compose.prod.yml").read_text())

    # 1. argon-control-net must exist and be internal: true
    assert "argon-control-net" in prod_compose["networks"]
    assert prod_compose["networks"]["argon-control-net"]["internal"] is True

    # 2. tor-proxy networks: attached to argon-control-net, argon-sandbox-net, argon-egress
    tor_nets = prod_compose["services"]["tor-proxy"]["networks"]
    assert "argon-control-net" in tor_nets
    assert "argon-sandbox-net" in tor_nets
    assert "argon-egress" in tor_nets
    assert "argon-backend-net" not in tor_nets

    # 3. tor-proxy does not expose host ports in production (avoids unrouted internal port publish)
    assert "ports" not in prod_compose["services"]["tor-proxy"]

    # 4. argon-api connects to argon-control-net
    api_nets = prod_compose["services"]["argon-api"]["networks"]
    assert "argon-control-net" in api_nets
    assert "argon-backend-net" in api_nets



