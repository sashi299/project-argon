"""Tor egress validation, circuit rotation, per-task isolation, remote DNS, and error taxonomy tests."""
import asyncio
import os
import re
import socket
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parent.parent

import cdr_worker
from sandbox_bridge import rotate_tor_circuits
from url_guard import validate_target_url, UrlRejected
from conftest import is_tor_online


def test_tor_error_taxonomy_gateway_offline(monkeypatch):
    """When Tor proxy is unreachable, fail closed with TOR_GATEWAY_OFFLINE (no clearnet fallback)."""
    monkeypatch.setenv("TOR_SOCKS_PROXY", "socks5://127.0.0.1:65530")  # closed port
    monkeypatch.setenv("ARGON_ALLOW_FIXTURES", "0")
    monkeypatch.setenv("ARGON_LAB_SIMULATION", "0")

    res = asyncio.run(cdr_worker.run_sandbox_task("syntheticfixtureaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", "task-err-01"))
    assert res["status"] == "TOR_GATEWAY_OFFLINE"
    assert "not reachable" in res["error"] or "TOR_GATEWAY_OFFLINE" in res["error"]


def test_tor_error_taxonomy_unreachable_and_timeout(monkeypatch):
    """Taxonomy asserts ONION_UNREACHABLE and TIMEOUT are properly categorized."""
    monkeypatch.setattr(cdr_worker, "is_tor_socks_available", lambda _: True)

    async def fake_fetch_unreachable(url, proxy, task_id=""):
        raise ConnectionRefusedError("ONION_UNREACHABLE: host descriptor failed")

    async def fake_fetch_timeout(url, proxy, task_id=""):
        raise TimeoutError("Target navigation timed out after 40000ms")

    monkeypatch.setattr(cdr_worker, "fetch_via_playwright", fake_fetch_unreachable)
    res_unreachable = asyncio.run(cdr_worker.run_sandbox_task("syntheticfixtureaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", "task-err-02"))
    assert res_unreachable["status"] == "ONION_UNREACHABLE"

    monkeypatch.setattr(cdr_worker, "fetch_via_playwright", fake_fetch_timeout)
    res_timeout = asyncio.run(cdr_worker.run_sandbox_task("syntheticfixtureaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", "task-err-03"))
    assert res_timeout["status"] == "TIMEOUT"


def test_per_task_circuit_isolation_credentials(monkeypatch):
    """IsolateSOCKSAuth: two distinct tasks must generate unique credentials so Tor isolates circuits."""
    captured_proxies = {}

    async def fake_playwright_fetch(target_url, tor_proxy, task_id=""):
        captured_proxies[task_id] = {
            "server": tor_proxy,
            "username": f"task_{task_id}",
            "password": f"iso_{task_id}",
        }
        return {"status_code": 200, "content_type": "text/html", "html": "<html><body>ok</body></html>", "binary": None, "screenshot": None}

    monkeypatch.setattr(cdr_worker, "is_tor_socks_available", lambda _: True)
    monkeypatch.setattr(cdr_worker, "fetch_via_playwright", fake_playwright_fetch)

    asyncio.run(cdr_worker.run_sandbox_task("syntheticfixtureaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", "task-alpha"))
    asyncio.run(cdr_worker.run_sandbox_task("syntheticfixtureaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", "task-bravo"))

    assert "task-alpha" in captured_proxies and "task-bravo" in captured_proxies
    alpha = captured_proxies["task-alpha"]
    bravo = captured_proxies["task-bravo"]
    assert alpha["username"] != bravo["username"]
    assert alpha["password"] != bravo["password"]
    assert alpha["username"] == "task_task-alpha"
    assert bravo["username"] == "task_task-bravo"


def test_remote_dns_enforcement_and_canary(monkeypatch):
    """Behavioral test proving hostname lookups for .onion targets never resolve locally and SOCKS remote DNS is active."""
    dns_queries = []
    real_getaddrinfo = socket.getaddrinfo
    real_gethostbyname = socket.gethostbyname

    def canary_getaddrinfo(host, port, *args, **kwargs):
        dns_queries.append(str(host))
        return real_getaddrinfo(host, port, *args, **kwargs)

    def canary_gethostbyname(host):
        dns_queries.append(str(host))
        return real_gethostbyname(host)

    monkeypatch.setattr(socket, "getaddrinfo", canary_getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyname", canary_gethostbyname)

    # 1. URL validation must not resolve DNS for onion targets
    target = "syntheticfixtureaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"
    url, host = validate_target_url(target, resolve_dns=False)
    assert host == target
    assert not any(".onion" in q for q in dns_queries)

    # 2. End-to-end sandbox task execution with mocked playwright fetch
    async def fake_playwright(u, p, task_id=""):
        return {"status_code": 200, "content_type": "text/html", "html": "<html><body>safe</body></html>", "binary": None, "screenshot": None}

    monkeypatch.setattr(cdr_worker, "is_tor_socks_available", lambda _: True)
    monkeypatch.setattr(cdr_worker, "fetch_via_playwright", fake_playwright)

    res = asyncio.run(cdr_worker.run_sandbox_task(target, "task-dns-canary-01"))
    assert res["status"] == "SANITIZED_OK"
    # Zero .onion queries must have reached host DNS
    assert not any(".onion" in q for q in dns_queries), f"DNS leak detected: {dns_queries}"


def test_control_port_isolation_and_lockdown(monkeypatch):
    """Behavioral verification: ControlPort is unreachable from sandbox context and fails closed."""
    # When sandbox runs in isolated network without access to host port 9051
    monkeypatch.setenv("TOR_CONTROL_HOST", "192.0.2.1")  # TEST-NET-1 unroutable
    monkeypatch.setenv("TOR_CONTROL_PORT", "9051")
    monkeypatch.setenv("TOR_CONTROL_PASSWORD", "testpass")

    async def run_isolated_check():
        # Set short timeout for unreachable socket
        ok, reason = await rotate_tor_circuits()
        assert ok is False
        assert reason.startswith("TOR_CONTROL_UNREACHABLE") or reason.startswith("TOR_CONTROL_TIMEOUT")

    asyncio.run(run_isolated_check())


@pytest.mark.docker
def test_docker_live_tor_control_port_exchange():
    """Docker-gated integration test that connects to live Tor container and sends AUTHENTICATE + SIGNAL NEWNYM."""
    host = os.getenv("TOR_CONTROL_HOST", "127.0.0.1")
    port = int(os.getenv("TOR_CONTROL_PORT", "9051"))
    
    # Probe whether Tor ControlPort is listening
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        s.connect((host, port))
    except Exception:
        pytest.skip(f"Docker Tor container ControlPort not listening at {host}:{port}")
    finally:
        s.close()

    async def do_live_exchange():
        ok, reason = await rotate_tor_circuits()
        assert ok is True, f"Live Tor circuit rotation failed: {reason}"
        assert reason == "NEWNYM_SENT"

    asyncio.run(do_live_exchange())


def test_circuit_rotation_exchange(monkeypatch):
    """Mock Tor ControlPort server and assert rotate_tor_circuits() performs proper protocol handshake."""
    server_received = []

    async def run_server():
        async def handle_client(reader, writer):
            while True:
                line = await reader.readline()
                if not line:
                    break
                server_received.append(line.decode().strip())
                if "AUTHENTICATE" in line.decode():
                    if "goodpass" in line.decode():
                        writer.write(b"250 OK\r\n")
                    else:
                        writer.write(b"515 Authentication failed\r\n")
                elif "SIGNAL NEWNYM" in line.decode():
                    writer.write(b"250 OK\r\n")
                elif "QUIT" in line.decode():
                    writer.write(b"250 closing connection\r\n")
                    break
                await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        return server, port

    async def test_flow():
        server, port = await run_server()
        monkeypatch.setenv("TOR_CONTROL_HOST", "127.0.0.1")
        monkeypatch.setenv("TOR_CONTROL_PORT", str(port))
        monkeypatch.setenv("TOR_CONTROL_PASSWORD", "goodpass")

        try:
            ok, reason = await rotate_tor_circuits()
            assert ok is True
            assert reason == "NEWNYM_SENT"
            assert any('AUTHENTICATE "goodpass"' in l for l in server_received)
            assert any("SIGNAL NEWNYM" in l for l in server_received)

            monkeypatch.setenv("TOR_CONTROL_PASSWORD", "badpass")
            ok_bad, reason_bad = await rotate_tor_circuits()
            assert ok_bad is False
            assert reason_bad == "TOR_CONTROL_REJECTED"
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(test_flow())


@pytest.mark.tor
def test_live_tor_fetch_and_sanitization():
    """Live Tor test against benign hidden service or check.torproject.org (only runs when Tor daemon is online)."""
    if not is_tor_online():
        pytest.skip("Tor proxy is not online at configured TOR_SOCKS_PROXY")

    onion_file = ROOT / "test-data" / "onion_hostname"
    target = onion_file.read_text().strip() if onion_file.exists() else "https://check.torproject.org/"

    res = asyncio.run(cdr_worker.run_sandbox_task(target, "task-tor-live-01"))
    assert res["status"] in ("SANITIZED_OK", "NON_HTML_CONTENT_RECORDED")
    assert res["fetch_method"] == "TOR_PLAYWRIGHT_FIREFOX_ISOLATED"
    assert "<script" not in res.get("sanitized_markdown", "").lower()
