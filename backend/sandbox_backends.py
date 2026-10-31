"""Pluggable sandbox backends (TRD s12).

ISOLATION LEVELS (reported by /v1/health so nobody mistakes dev mode for isolation):
  LocalPlaywrightBackend : NONE  - plain child process on the host. DEV/TEST ONLY.
  DockerBackend          : CONTAINER - read-only rootfs, caps dropped, internal-only network, egress via tor-proxy.
  FirecrackerBackend     : MICROVM  - not implemented.
Fail-closed: a missing/failed Docker never silently degrades to the local backend.
"""
import os
import re
import sys
import json
import asyncio
import shutil
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Dict, Any

import config

WORKER_PATH = Path(__file__).resolve().parent.parent / "sandbox" / "cdr_worker.py"
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
TIMEOUT_SEC = 55.0

# task_id -> running process / container name (module level: get_sandbox_backend() builds a new object per call)
_LOCAL_PROCS: Dict[str, asyncio.subprocess.Process] = {}
_DOCKER_CONTAINERS: Dict[str, str] = {}

_SAFE_ENV_KEYS = ("PATH", "SYSTEMROOT", "HOME", "TMP", "TEMP", "TOR_SOCKS_PROXY", "ARGON_ALLOW_FIXTURES",
                  "ARGON_LAB_SIMULATION", "ARGON_HASHLIST_PATH", "PLAYWRIGHT_BROWSERS_PATH", "LANG")


def _sandbox_env() -> Dict[str, str]:
    """Whitelisted environment: backend secrets (JWT secret, data key, DB URL ...) must never reach the hostile-content worker."""
    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _safe_name(task_id: str) -> str:
    return "argon-task-" + re.sub(r"[^a-zA-Z0-9_.-]", "-", task_id)[:60]


def _parse_worker_output(stdout: bytes, stderr: bytes, task_id: str) -> Dict[str, Any]:
    if len(stdout) > MAX_OUTPUT_BYTES:
        return {"task_id": task_id, "status": "FAILED", "error": "Sandbox output exceeded size limit"}
    raw_out = stdout.decode("utf-8", errors="ignore").strip()
    if not raw_out:
        return {"task_id": task_id, "status": "FAILED", "error": f"Empty sandbox output. Stderr: {stderr.decode('utf-8', errors='ignore')[:300]}"}
    for line in reversed([ln.strip() for ln in raw_out.splitlines() if ln.strip()]):
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except Exception:
                continue
    return {"task_id": task_id, "status": "FAILED", "error": "Sandbox returned non-JSON output"}


class SandboxBackend(ABC):
    isolation_level = "UNKNOWN"

    @abstractmethod
    async def execute(self, target_url: str, task_id: str) -> Dict[str, Any]: ...

    async def terminate(self, task_id: str) -> bool:
        return False


class LocalPlaywrightBackend(SandboxBackend):
    """Child process on the host. NOT an isolation boundary - development and automated tests only."""
    isolation_level = "NONE_PROCESS_ONLY_DEV"

    async def execute(self, target_url: str, task_id: str) -> Dict[str, Any]:
        if not (config.IS_DEV or os.getenv("ARGON_ALLOW_LOCAL_SANDBOX") == "1"):
            return {"task_id": task_id, "status": "FAILED", "error": "LOCAL_SANDBOX_DISABLED: set SANDBOX_BACKEND=docker (production)"}
        proc = await asyncio.create_subprocess_exec(
            sys.executable, str(WORKER_PATH), target_url, task_id,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=_sandbox_env(),
        )
        _LOCAL_PROCS[task_id] = proc
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=TIMEOUT_SEC)
            return _parse_worker_output(stdout, stderr, task_id)
        except asyncio.TimeoutError:
            await self.terminate(task_id)
            return {"task_id": task_id, "status": "FAILED", "error": f"Execution timed out ({int(TIMEOUT_SEC)}s limit)"}
        except Exception as exc:
            return {"task_id": task_id, "status": "FAILED", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            _LOCAL_PROCS.pop(task_id, None)

    async def terminate(self, task_id: str) -> bool:
        proc = _LOCAL_PROCS.pop(task_id, None)
        if proc and proc.returncode is None:
            try:
                proc.kill()
                return True
            except ProcessLookupError:
                return False
        return False


class DockerBackend(SandboxBackend):
    """One ephemeral container per task: read-only rootfs, all caps dropped, resource limits, attached ONLY to the
    internal network whose single reachable peer is the tor-proxy container. Fails closed if Docker is unavailable."""
    isolation_level = "CONTAINER"

    async def execute(self, target_url: str, task_id: str) -> Dict[str, Any]:
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return {"task_id": task_id, "status": "FAILED", "error": "DOCKER_UNAVAILABLE: docker binary not found (no fallback by design)"}
        name = _safe_name(task_id)
        network = os.getenv("ARGON_SANDBOX_NETWORK", "argon-internal")
        image = os.getenv("ARGON_SANDBOX_IMAGE", "argon-sandbox:3.1")
        cmd = [
            docker_bin, "run", "--rm", "--name", name,
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            "--network", network, "--pids-limit", "256", "--memory", "1g", "--cpus", "1.0",
            "--tmpfs", "/tmp:size=128m", "--tmpfs", "/home/argonuser:size=64m,uid=1001,gid=1001",
            "-e", f"TOR_SOCKS_PROXY={os.getenv('TOR_SOCKS_PROXY', 'socks5://tor-proxy:9050')}",
        ]
        for passthrough in ("ARGON_ALLOW_FIXTURES", "ARGON_LAB_SIMULATION"):
            if os.getenv(passthrough):
                cmd += ["-e", f"{passthrough}={os.environ[passthrough]}"]
        hashlist = os.getenv("ARGON_HASHLIST_PATH")
        if hashlist and os.path.isfile(hashlist):
            cmd += ["-v", f"{os.path.abspath(hashlist)}:/etc/argon/hashlist.txt:ro", "-e", "ARGON_HASHLIST_PATH=/etc/argon/hashlist.txt"]
        cmd += [image, target_url, task_id]
        _DOCKER_CONTAINERS[task_id] = name
        try:
            proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=TIMEOUT_SEC)
            return _parse_worker_output(stdout, stderr, task_id)
        except asyncio.TimeoutError:
            await self.terminate(task_id)
            return {"task_id": task_id, "status": "FAILED", "error": f"Execution timed out ({int(TIMEOUT_SEC)}s limit)"}
        except Exception as exc:
            return {"task_id": task_id, "status": "FAILED", "error": f"DOCKER_RUN_ERROR: {type(exc).__name__}: {exc}"}
        finally:
            _DOCKER_CONTAINERS.pop(task_id, None)

    async def terminate(self, task_id: str) -> bool:
        name = _DOCKER_CONTAINERS.get(task_id)
        docker_bin = shutil.which("docker")
        if not name or not docker_bin:
            return False
        proc = await asyncio.create_subprocess_exec(docker_bin, "kill", name, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        return (await proc.wait()) == 0


class FirecrackerBackend(SandboxBackend):
    isolation_level = "MICROVM_NOT_IMPLEMENTED"

    async def execute(self, target_url: str, task_id: str) -> Dict[str, Any]:
        raise NotImplementedError("Firecracker backend requires a Linux KVM host (/dev/kvm) and is not implemented in v3.1. Use SANDBOX_BACKEND=docker.")


def get_sandbox_backend() -> SandboxBackend:
    """SANDBOX_BACKEND = local | docker | firecracker. Default: local in dev/test, docker in production."""
    default = "local" if config.IS_DEV else "docker"
    backend_type = os.getenv("SANDBOX_BACKEND", default).lower().strip()
    if backend_type == "docker":
        return DockerBackend()
    if backend_type == "firecracker":
        return FirecrackerBackend()
    return LocalPlaywrightBackend()
