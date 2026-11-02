import asyncio
import shutil
import subprocess
import time
import pytest
import config
from sandbox_backends import (
    LocalPlaywrightBackend,
    DockerBackend,
    GVisorBackend,
    FirecrackerBackend,
    get_sandbox_backend,
    _sandbox_env,
    is_gvisor_runtime_registered,
)


def run(c):
    return asyncio.run(c)


def test_isolation_level_constants():
    assert LocalPlaywrightBackend.isolation_level == "NONE_PROCESS_ONLY_DEV"
    assert DockerBackend.isolation_level == "CONTAINER"
    assert GVisorBackend.isolation_level == "CONTAINER_GVISOR"
    assert FirecrackerBackend.isolation_level == "MICROVM_NOT_IMPLEMENTED"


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


def test_gvisor_backend_fails_closed_without_docker(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: None)
    r = run(GVisorBackend().execute("https://check.torproject.org/", "tsk-g1"))
    assert r["status"] == "FAILED" and "DOCKER_UNAVAILABLE" in r["error"]


def test_gvisor_backend_fails_closed_without_runsc(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda x: "/usr/bin/docker" if x == "docker" else None)
    monkeypatch.setattr("sandbox_backends.is_gvisor_runtime_registered", lambda *a, **kw: False)
    r = run(GVisorBackend().execute("https://check.torproject.org/", "tsk-g2"))
    assert r["status"] == "FAILED" and "GVISOR_UNAVAILABLE" in r["error"]


def test_gvisor_command_contains_runtime_runsc_and_hardening_flags(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda x: "/usr/bin/docker" if x == "docker" else None)
    monkeypatch.setattr("sandbox_backends.is_gvisor_runtime_registered", lambda *a, **kw: True)

    captured_cmd = []

    class FakeProc:
        returncode = 0
        async def communicate(self):
            payload = {"status": "SANITIZED_OK", "task_id": "tsk-g3", "sanitized_html": "<p>ok</p>", "entities": {}}
            import json
            return (json.dumps(payload).encode(), b"")

    async def fake_create_subprocess_exec(*cmd, **kwargs):
        captured_cmd.extend(cmd)
        return FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    r = run(GVisorBackend().execute("https://check.torproject.org/", "tsk-g3"))
    assert r["status"] == "SANITIZED_OK"

    assert "--runtime=runsc" in captured_cmd
    assert "--read-only" in captured_cmd
    assert "--cap-drop=ALL" in captured_cmd
    assert "--security-opt=no-new-privileges:true" in captured_cmd
    assert "--network" in captured_cmd and "argon-internal" in captured_cmd
    assert "--pids-limit" in captured_cmd and "256" in captured_cmd
    assert "--memory" in captured_cmd and "1g" in captured_cmd
    assert "--cpus" in captured_cmd and "1.0" in captured_cmd
    assert any("/tmp:size=128m,mode=1777" in arg for arg in captured_cmd)
    assert any("/home/argonuser:size=64m,uid=1001,gid=1001,mode=0700" in arg for arg in captured_cmd)


def test_production_backend_selection(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", False)
    monkeypatch.delenv("SANDBOX_BACKEND", raising=False)
    monkeypatch.delenv("ARGON_ALLOW_LOCAL_SANDBOX", raising=False)

    # When runsc is registered in Docker daemon:
    monkeypatch.setattr("sandbox_backends.is_gvisor_runtime_registered", lambda *a, **kw: True)
    backend_gvisor = get_sandbox_backend()
    assert isinstance(backend_gvisor, GVisorBackend)
    assert backend_gvisor.isolation_level == "CONTAINER_GVISOR"

    # When runsc is NOT registered:
    monkeypatch.setattr("sandbox_backends.is_gvisor_runtime_registered", lambda *a, **kw: False)
    backend_docker = get_sandbox_backend()
    assert isinstance(backend_docker, DockerBackend)
    assert backend_docker.isolation_level == "CONTAINER"

    # In production, default is NEVER local
    assert not isinstance(backend_gvisor, LocalPlaywrightBackend)
    assert not isinstance(backend_docker, LocalPlaywrightBackend)


def test_production_refuses_local_backend(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", False)
    monkeypatch.delenv("ARGON_ALLOW_LOCAL_SANDBOX", raising=False)
    monkeypatch.setenv("SANDBOX_BACKEND", "local")

    with pytest.raises(ValueError, match="LOCAL_SANDBOX_DISABLED"):
        get_sandbox_backend()

    # If ARGON_ALLOW_LOCAL_SANDBOX=1 is set (explicit lab override)
    monkeypatch.setenv("ARGON_ALLOW_LOCAL_SANDBOX", "1")
    assert isinstance(get_sandbox_backend(), LocalPlaywrightBackend)


def test_is_gvisor_runtime_registered_detection(monkeypatch):
    # Mock docker binary present
    monkeypatch.setattr(shutil, "which", lambda x: "/usr/bin/docker" if x == "docker" else None)

    # Case 1: docker info returns runsc
    def mock_subprocess_run_with_runsc(*args, **kwargs):
        class Res:
            returncode = 0
            stdout = '{"runc": {"path": "runc"}, "runsc": {"path": "/usr/local/bin/runsc"}}'
            stderr = ""
        return Res()

    monkeypatch.setattr(subprocess, "run", mock_subprocess_run_with_runsc)
    assert is_gvisor_runtime_registered(force_refresh=True) is True

    # Case 2: caching works within TTL
    called = [False]
    def fail_if_called(*args, **kwargs):
        called[0] = True
        raise RuntimeError("Should not be called if cached")

    monkeypatch.setattr(subprocess, "run", fail_if_called)
    assert is_gvisor_runtime_registered(force_refresh=False) is True
    assert called[0] is False

    # Case 3: docker info does not contain runsc
    def mock_subprocess_run_without_runsc(*args, **kwargs):
        class Res:
            returncode = 0
            stdout = '{"runc": {"path": "runc"}}'
            stderr = ""
        return Res()

    monkeypatch.setattr(subprocess, "run", mock_subprocess_run_without_runsc)
    assert is_gvisor_runtime_registered(force_refresh=True) is False

    # Case 4: docker info command errors
    def mock_subprocess_run_error(*args, **kwargs):
        raise subprocess.SubprocessError("daemon offline")

    monkeypatch.setattr(subprocess, "run", mock_subprocess_run_error)
    assert is_gvisor_runtime_registered(force_refresh=True) is False

    # Case 5: docker binary absent
    monkeypatch.setattr(shutil, "which", lambda _: None)
    assert is_gvisor_runtime_registered(docker_bin=None, force_refresh=True) is False


def test_worker_env_never_contains_backend_secrets():
    env = _sandbox_env()
    for secret in ("ARGON_JWT_SECRET", "ARGON_DATA_KEY", "ARGON_AUDIT_KEY", "DATABASE_URL", "TOR_CONTROL_PASSWORD"):
        assert secret not in env


def test_firecracker_not_implemented():
    with pytest.raises(NotImplementedError):
        run(FirecrackerBackend().execute("fixture://t", "t"))


def test_factory(monkeypatch):
    for name, cls in (
        ("local", LocalPlaywrightBackend),
        ("docker", DockerBackend),
        ("gvisor", GVisorBackend),
        ("firecracker", FirecrackerBackend),
    ):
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


def test_unknown_sandbox_backend_raises(monkeypatch):
    monkeypatch.setenv("SANDBOX_BACKEND", "nonexistent_backend_xyz")
    with pytest.raises(ValueError, match="UNKNOWN_SANDBOX_BACKEND"):
        get_sandbox_backend()


def test_production_local_sandbox_strictly_requires_flag_one(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", False)
    monkeypatch.setenv("SANDBOX_BACKEND", "local")

    # Flag is "true" or "0" or "yes" -> must refuse
    for invalid_val in ("0", "true", "yes", "True", "enabled"):
        monkeypatch.setenv("ARGON_ALLOW_LOCAL_SANDBOX", invalid_val)
        with pytest.raises(ValueError, match="LOCAL_SANDBOX_DISABLED"):
            get_sandbox_backend()

    # Strictly "1" allows
    monkeypatch.setenv("ARGON_ALLOW_LOCAL_SANDBOX", "1")
    assert isinstance(get_sandbox_backend(), LocalPlaywrightBackend)


def test_is_gvisor_runtime_registered_async_non_blocking():
    from sandbox_backends import is_gvisor_runtime_registered_async
    res = asyncio.run(is_gvisor_runtime_registered_async(docker_bin=None, force_refresh=True))
    assert res is False


def test_get_sandbox_backend_never_invokes_blocking_subprocess_on_request(monkeypatch):
    import sandbox_backends
    sandbox_backends._GVISOR_CACHE.update({"checked_at": time.time(), "available": False})

    def fail_on_subprocess_run(*args, **kwargs):
        raise AssertionError("Blocking subprocess.run must never be called on request path!")

    monkeypatch.setattr("subprocess.run", fail_on_subprocess_run)

    # 1. When SANDBOX_BACKEND is set (e.g. "docker")
    monkeypatch.setenv("SANDBOX_BACKEND", "docker")
    backend = sandbox_backends.get_sandbox_backend()
    assert isinstance(backend, sandbox_backends.DockerBackend)

    # 2. When in production and resolving default without explicit SANDBOX_BACKEND
    monkeypatch.delenv("SANDBOX_BACKEND", raising=False)
    monkeypatch.setattr(config, "IS_DEV", False)
    backend_default = sandbox_backends.get_sandbox_backend()
    assert isinstance(backend_default, sandbox_backends.DockerBackend)


def test_docker_backend_routes_to_runner_when_configured(monkeypatch):
    monkeypatch.setenv("ARGON_SANDBOX_RUNNER_URL", "http://127.0.0.1:8001")
    monkeypatch.setenv("ARGON_RUNNER_SHARED_SECRET", "test-secret" * 4)

    captured = {}

    class DummyResponse:
        status_code = 200

        def json(self):
            return {"task_id": "tsk-r1", "status": "SANITIZED_OK", "runner": True}

    class DummyClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def post(self, url, json=None, headers=None):
            captured["url"] = url
            captured["json"] = json
            captured["headers"] = headers
            return DummyResponse()

    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: DummyClient())

    r = run(DockerBackend().execute("https://check.torproject.org/", "tsk-r1"))
    assert r["status"] == "SANITIZED_OK"
    assert captured["url"] == "http://127.0.0.1:8001/v1/runner/launch"
    assert captured["json"]["runtime"] == "runc"
    assert captured["headers"]["Authorization"] == f"Bearer {'test-secret' * 4}"

    burned = run(DockerBackend().terminate("tsk-r1"))
    assert burned is True
    assert captured["url"] == "http://127.0.0.1:8001/v1/runner/burn/tsk-r1"


def test_gvisor_backend_routes_to_runner_with_runsc(monkeypatch):
    monkeypatch.setenv("ARGON_SANDBOX_RUNNER_URL", "http://127.0.0.1:8001")
    monkeypatch.setenv("ARGON_RUNNER_SHARED_SECRET", "test-secret" * 4)

    captured = {}

    class DummyResponse:
        status_code = 200

        def json(self):
            return {"task_id": "tsk-g1", "status": "SANITIZED_OK", "runtime": "runsc"}

    class DummyClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def post(self, url, json=None, headers=None):
            captured["url"] = url
            captured["json"] = json
            return DummyResponse()

    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: DummyClient())

    r = run(GVisorBackend().execute("https://check.torproject.org/", "tsk-g1"))
    assert r["status"] == "SANITIZED_OK"
    assert captured["json"]["runtime"] == "runsc"



