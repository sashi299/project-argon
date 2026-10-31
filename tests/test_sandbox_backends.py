import asyncio
import os
import shutil
import pytest
import config
from sandbox_backends import (LocalPlaywrightBackend, DockerBackend, FirecrackerBackend, get_sandbox_backend, _sandbox_env)


def run(c):
    return asyncio.run(c)


def test_local_backend_runs_fixture():
    r = run(LocalPlaywrightBackend().execute("fixture://dark_leak_broker", "tsk-l1"))
    assert r["status"] == "SANITIZED_OK" and r["simulated"] is True and r["entities"]


def test_local_backend_refuses_in_production(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", False)
    monkeypatch.delenv("ARGON_ALLOW_LOCAL_SANDBOX", raising=False)
    assert "LOCAL_SANDBOX_DISABLED" in run(LocalPlaywrightBackend().execute("fixture://x", "tsk-l2"))["error"]


def test_docker_backend_fails_closed_without_docker(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: None)
    r = run(DockerBackend().execute("https://check.torproject.org/", "tsk-d1"))
    assert r["status"] == "FAILED" and "DOCKER_UNAVAILABLE" in r["error"]     # never FALLBACK_LOCAL


def test_worker_env_never_contains_backend_secrets():
    env = _sandbox_env()
    for secret in ("ARGON_JWT_SECRET", "ARGON_DATA_KEY", "ARGON_AUDIT_KEY", "DATABASE_URL", "TOR_CONTROL_PASSWORD"):
        assert secret not in env


def test_firecracker_not_implemented():
    with pytest.raises(NotImplementedError):
        run(FirecrackerBackend().execute("fixture://t", "t"))


def test_factory(monkeypatch):
    for name, cls in (("local", LocalPlaywrightBackend), ("docker", DockerBackend), ("firecracker", FirecrackerBackend)):
        monkeypatch.setenv("SANDBOX_BACKEND", name)
        assert isinstance(get_sandbox_backend(), cls)
    monkeypatch.delenv("SANDBOX_BACKEND")
    monkeypatch.setattr(config, "IS_DEV", False)
    assert isinstance(get_sandbox_backend(), DockerBackend)          # production default


def test_worker_rejects_without_tor_and_without_lab_flag(monkeypatch):
    """No Tor reachable + no explicit lab flag => refuse. (v3.0 silently fetched directly from the server.)"""
    import cdr_worker
    monkeypatch.setenv("TOR_SOCKS_PROXY", "socks5://127.0.0.1:1")
    monkeypatch.delenv("ARGON_LAB_SIMULATION", raising=False)
    out = asyncio.run(cdr_worker.run_sandbox_task("https://check.torproject.org/", "t"))
    assert out["status"] == "TOR_GATEWAY_OFFLINE"


def test_worker_revalidates_targets_itself():
    import cdr_worker
    assert asyncio.run(cdr_worker.run_sandbox_task("http://169.254.169.254/", "t"))["status"] == "REJECTED_TARGET"
