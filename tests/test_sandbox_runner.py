import asyncio
import shutil
import pytest
from sandbox_runner import (
    RunnerLaunchRequest,
    verify_runner_token,
    build_hardened_runner_cmd,
    execute_runner_task,
    burn_runner_task,
)
from retention_scheduler import run_retention_sweep


def test_verify_runner_token_enforces_secret(monkeypatch):
    monkeypatch.delenv("ARGON_RUNNER_SHARED_SECRET", raising=False)
    with pytest.raises(RuntimeError):
        verify_runner_token("Bearer some-token")

    secret = "r" * 40
    monkeypatch.setenv("ARGON_RUNNER_SHARED_SECRET", secret)
    with pytest.raises(PermissionError):
        verify_runner_token(None)
    with pytest.raises(PermissionError):
        verify_runner_token("Bearer wrong-token")

    verify_runner_token(f"Bearer {secret}")


def test_build_hardened_runner_cmd_locks_down_flags():
    cmd = build_hardened_runner_cmd("/usr/bin/docker", "tsk-run-01", "https://check.torproject.org/", "runsc")
    joined = " ".join(cmd)
    assert "--runtime=runsc" in joined
    assert "--read-only" in joined
    assert "--cap-drop=ALL" in joined
    assert "--security-opt=no-new-privileges:true" in joined
    assert "--network argon-sandbox-net" in joined
    assert "docker.sock" not in joined


def test_execute_runner_task_rejects_ssrf_and_handles_missing_docker(monkeypatch):
    monkeypatch.setenv("ARGON_ALLOW_FIXTURES", "0")
    req_ssrf = RunnerLaunchRequest(task_id="tsk-ssrf-1", target_url="http://169.254.169.254/latest/meta-data/")
    res_ssrf = asyncio.run(execute_runner_task(req_ssrf))
    assert res_ssrf["status"] == "REJECTED_TARGET"

    monkeypatch.setattr(shutil, "which", lambda _: None)
    req_valid = RunnerLaunchRequest(task_id="tsk-valid-1", target_url="https://check.torproject.org/")
    res_nodocker = asyncio.run(execute_runner_task(req_valid))
    assert res_nodocker["status"] == "FAILED" and res_nodocker["error"] == "RUNNER_DOCKER_UNAVAILABLE"

    burn_res = asyncio.run(burn_runner_task("tsk-valid-1"))
    assert burn_res["burned"] is False and burn_res["reason"] == "DOCKER_UNAVAILABLE"


def test_automated_retention_sweep_executes():
    res = asyncio.run(run_retention_sweep())
    assert "tenants_checked" in res and res["tenants_checked"] >= 1
    assert "total_purged_cases" in res
