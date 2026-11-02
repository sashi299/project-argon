"""Unprivileged Sandbox Runner Daemon (TRD s12 / TR-14 / docs/sandbox_runner.md).

Decouples container execution from `argon-api` so the web API container never mounts `/var/run/docker.sock`.
Exposes strictly three RPC operations over internal HTTP/mTLS with HMAC bearer authentication:
  - POST /v1/runner/launch        (LaunchWorker)
  - GET  /v1/runner/tasks/{id}    (GetTaskStatus)
  - POST /v1/runner/burn/{id}     (BurnSession)
  - GET  /v1/runner/health        (Health & Runtime Check)
"""
import asyncio
import hmac
import json
import os
import re
import shutil
from datetime import datetime, timezone
from typing import Dict, Any, Optional

from pydantic import BaseModel, Field
from fastapi import FastAPI, HTTPException, Header
from url_guard import UrlRejected, validate_target_url

MAX_OUTPUT_BYTES = 8 * 1024 * 1024
HARD_TIMEOUT_SEC = 60.0

HARDCODED_SANDBOX_IMAGE = os.getenv("ARGON_SANDBOX_IMAGE", "argon-sandbox:3.1")
HARDCODED_SANDBOX_NETWORK = os.getenv("ARGON_SANDBOX_NETWORK", "argon-sandbox-net")

_ACTIVE_CONTAINERS: Dict[str, str] = {}
_TASK_RESULTS: Dict[str, Dict[str, Any]] = {}


class RunnerLaunchRequest(BaseModel):
    task_id: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_\-]+$")
    target_url: str = Field(..., min_length=4, max_length=2048)
    runtime: str = Field("runsc", pattern=r"^(runc|runsc)$")
    timeout_sec: float = Field(45.0, ge=5.0, le=60.0)


def verify_runner_token(authorization: Optional[str]) -> None:
    expected_secret = os.getenv("ARGON_RUNNER_SHARED_SECRET", "")
    if not expected_secret or len(expected_secret) < 32:
        raise RuntimeError("ARGON_RUNNER_SHARED_SECRET (>=32 chars) must be configured on sandbox runner")
    if not authorization or not authorization.startswith("Bearer "):
        raise PermissionError("Missing or invalid runner Authorization header")
    token = authorization.split(" ", 1)[1].strip()
    if not hmac.compare_digest(token.encode("utf-8"), expected_secret.encode("utf-8")):
        raise PermissionError("Invalid runner bearer token")


def build_hardened_runner_cmd(
    docker_bin: str,
    task_id: str,
    target_url: str,
    runtime: str = "runsc",
) -> list[str]:
    """Constructs the strictly locked-down Docker command per docs/sandbox_runner.md."""
    safe_container_name = "argon-runner-" + re.sub(r"[^a-zA-Z0-9_.-]", "-", task_id)[:56]
    return [
        docker_bin, "run", "--rm", "--name", safe_container_name,
        f"--runtime={runtime}",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--network", HARDCODED_SANDBOX_NETWORK,
        "--pids-limit", "256",
        "--memory", "512m",
        "--cpus", "1.0",
        # Ephemeral container-internal tmpfs mounts (not host /tmp)
        "--tmpfs", "/tmp:size=128m,mode=1777",  # nosec B108
        "--tmpfs", "/home/argonuser:size=64m,uid=1001,gid=1001,mode=0700",
        "-e", f"TOR_SOCKS_PROXY={os.getenv('TOR_SOCKS_PROXY', 'socks5://tor-proxy:9050')}",
        HARDCODED_SANDBOX_IMAGE,
        target_url,
        task_id,
    ]


async def execute_runner_task(req: RunnerLaunchRequest) -> Dict[str, Any]:
    """Validates URL, spawns locked-down container, enforces TTL kill-switch, and returns CDR JSON."""
    allow_fixtures = os.getenv("ARGON_ALLOW_FIXTURES", "0") == "1"
    try:
        norm_url, _ = validate_target_url(req.target_url, allow_fixtures=allow_fixtures)
    except UrlRejected as exc:
        res = {"task_id": req.task_id, "status": "REJECTED_TARGET", "error": exc.code}
        _TASK_RESULTS[req.task_id] = res
        return res

    docker_bin = shutil.which("docker")
    if not docker_bin:
        res = {"task_id": req.task_id, "status": "FAILED", "error": "RUNNER_DOCKER_UNAVAILABLE"}
        _TASK_RESULTS[req.task_id] = res
        return res

    container_name = "argon-runner-" + re.sub(r"[^a-zA-Z0-9_.-]", "-", req.task_id)[:56]
    cmd = build_hardened_runner_cmd(docker_bin, req.task_id, norm_url, req.runtime)
    _ACTIVE_CONTAINERS[req.task_id] = container_name
    _TASK_RESULTS[req.task_id] = {"task_id": req.task_id, "status": "RUNNING", "started_at": datetime.now(timezone.utc).isoformat()}

    timeout = min(float(req.timeout_sec), HARD_TIMEOUT_SEC)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        raw_out = stdout[:MAX_OUTPUT_BYTES].decode("utf-8", errors="ignore").strip()
        parsed = None
        for line in reversed([ln.strip() for ln in raw_out.splitlines() if ln.strip()]):
            if line.startswith("{") and line.endswith("}"):
                try:
                    parsed = json.loads(line)
                    break
                except ValueError:
                    continue
        if not parsed:
            parsed = {
                "task_id": req.task_id,
                "status": "FAILED",
                "error": f"Runner worker non-JSON output: {stderr.decode('utf-8', errors='ignore')[:240]}",
            }
        _TASK_RESULTS[req.task_id] = parsed
        return parsed
    except asyncio.TimeoutError:
        await burn_runner_task(req.task_id)
        res = {"task_id": req.task_id, "status": "TIMEOUT", "error": f"Runner hard timeout ({int(timeout)}s)"}
        _TASK_RESULTS[req.task_id] = res
        return res
    finally:
        _ACTIVE_CONTAINERS.pop(req.task_id, None)


async def burn_runner_task(task_id: str) -> Dict[str, Any]:
    """Immediately kills and prunes the ephemeral worker container."""
    container_name = _ACTIVE_CONTAINERS.pop(task_id, None) or ("argon-runner-" + re.sub(r"[^a-zA-Z0-9_.-]", "-", task_id)[:56])
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {"task_id": task_id, "burned": False, "reason": "DOCKER_UNAVAILABLE"}
    proc = await asyncio.create_subprocess_exec(
        docker_bin, "rm", "-f", container_name,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    code = await proc.wait()
    _TASK_RESULTS[task_id] = {"task_id": task_id, "status": "BURNED"}
    return {"task_id": task_id, "burned": code == 0, "container": container_name}


runner_app = FastAPI(title="ARGON Unprivileged Sandbox Runner Daemon", version="3.1.0", docs_url=None, redoc_url=None)

@runner_app.get("/v1/runner/health")
async def runner_health():
    return {
        "service": "argon-sandbox-runner",
        "status": "ONLINE",
        "docker_available": bool(shutil.which("docker")),
        "active_tasks": len(_ACTIVE_CONTAINERS),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


@runner_app.post("/v1/runner/launch")
async def launch_worker_endpoint(req: RunnerLaunchRequest, authorization: Optional[str] = Header(default=None)):
    try:
        verify_runner_token(authorization)
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    return await execute_runner_task(req)


@runner_app.get("/v1/runner/tasks/{task_id}")
async def get_task_status_endpoint(task_id: str, authorization: Optional[str] = Header(default=None)):
    try:
        verify_runner_token(authorization)
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    if task_id not in _TASK_RESULTS:
        raise HTTPException(status_code=404, detail="Task not found on runner")
    return _TASK_RESULTS[task_id]


@runner_app.post("/v1/runner/burn/{task_id}")
async def burn_session_endpoint(task_id: str, authorization: Optional[str] = Header(default=None)):
    try:
        verify_runner_token(authorization)
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    return await burn_runner_task(task_id)
