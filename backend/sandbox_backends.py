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
import subprocess
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Dict, Any, Optional

import config

WORKER_PATH = Path(__file__).resolve().parent.parent / "sandbox" / "cdr_worker.py"
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
TIMEOUT_SEC = 55.0

# task_id -> running process / container name (module level: get_sandbox_backend() builds a new object per call)
_LOCAL_PROCS: Dict[str, asyncio.subprocess.Process] = {}
_DOCKER_CONTAINERS: Dict[str, str] = {}

_GVISOR_CACHE: Dict[str, Any] = {"checked_at": 0.0, "available": False}
_GVISOR_CACHE_TTL = float(os.getenv("ARGON_GVISOR_CACHE_TTL_SEC", "3600.0"))  # Default 1 hr, cached at boot


def init_sandbox_backends() -> None:
    """Pre-probe Docker daemon and gVisor runtime at boot to warm cache and avoid blocking request paths."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        _GVISOR_CACHE.update({"checked_at": time.time(), "available": False})
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        asyncio.create_task(is_gvisor_runtime_registered_async(docker_bin))
    else:
        is_gvisor_runtime_registered(docker_bin)

_SAFE_ENV_KEYS = ("PATH", "SYSTEMROOT", "HOME", "TMP", "TEMP", "TOR_SOCKS_PROXY", "ARGON_ALLOW_FIXTURES",
                  "ARGON_LAB_SIMULATION", "ARGON_HASHLIST_PATH", "PLAYWRIGHT_BROWSERS_PATH", "LANG")


def _check_docker_info(docker_bin: str) -> bool:
    try:
        proc = subprocess.run(
            [docker_bin, "info", "--format", "{{json .Runtimes}}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5.0,
        )
        return proc.returncode == 0 and "runsc" in (proc.stdout or "").lower()
    except Exception:
        return False


async def is_gvisor_runtime_registered_async(docker_bin: Optional[str] = None, force_refresh: bool = False) -> bool:
    """Detect gVisor asynchronously without blocking the asyncio event loop."""
    return await asyncio.to_thread(is_gvisor_runtime_registered, docker_bin, force_refresh)


def is_gvisor_runtime_registered(docker_bin: Optional[str] = None, force_refresh: bool = False) -> bool:
    """Detect gVisor via the Docker daemon (`docker info --format '{{json .Runtimes}}'` contains runsc).
    Caches the result briefly (30s TTL). Fails closed if Docker is unavailable or runsc is not registered.
    """
    now = time.time()
    if not force_refresh and (now - _GVISOR_CACHE["checked_at"] < _GVISOR_CACHE_TTL):
        return _GVISOR_CACHE["available"]

    docker_bin = docker_bin or shutil.which("docker")
    if not docker_bin:
        _GVISOR_CACHE.update({"checked_at": now, "available": False})
        return False

    is_registered = _check_docker_info(docker_bin)
    _GVISOR_CACHE.update({"checked_at": now, "available": is_registered})
    return is_registered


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
            except (json.JSONDecodeError, ValueError):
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

    def _build_cmd(self, docker_bin: str, name: str, network: str, image: str, target_url: str, task_id: str,
                   extra_flags: Optional[list[str]] = None) -> list[str]:
        cmd = [docker_bin, "run", "--rm", "--name", name]
        if extra_flags:
            cmd.extend(extra_flags)
        cmd.extend([
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            "--network", network, "--pids-limit", "256", "--memory", "1g", "--cpus", "1.0",
            # Ephemeral container-internal tmpfs mounts (not host /tmp)
            "--tmpfs", "/tmp:size=128m,mode=1777",  # nosec B108
            "--tmpfs", "/home/argonuser:size=64m,uid=1001,gid=1001,mode=0700",
            "-e", f"TOR_SOCKS_PROXY={os.getenv('TOR_SOCKS_PROXY', 'socks5://tor-proxy:9050')}",
        ])
        for passthrough in ("ARGON_ALLOW_FIXTURES", "ARGON_LAB_SIMULATION"):
            if os.getenv(passthrough):
                cmd += ["-e", f"{passthrough}={os.environ[passthrough]}"]
        hashlist = os.getenv("ARGON_HASHLIST_PATH")
        if hashlist and os.path.isfile(hashlist):
            cmd += ["-v", f"{os.path.abspath(hashlist)}:/etc/argon/hashlist.txt:ro", "-e", "ARGON_HASHLIST_PATH=/etc/argon/hashlist.txt"]
        cmd += [image, target_url, task_id]
        return cmd

    async def _execute_via_runner(self, runner_url: str, target_url: str, task_id: str, runtime: str = "runc") -> Dict[str, Any]:
        import httpx
        secret = os.getenv("ARGON_RUNNER_SHARED_SECRET", "")
        headers = {"Authorization": f"Bearer {secret}"} if secret else {}
        payload = {
            "task_id": task_id,
            "target_url": target_url,
            "runtime": runtime,
            "timeout_sec": TIMEOUT_SEC,
        }
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT_SEC + 5.0) as client:
                resp = await client.post(f"{runner_url.rstrip('/')}/v1/runner/launch", json=payload, headers=headers)
                if resp.status_code != 200:
                    return {"task_id": task_id, "status": "FAILED", "error": f"RUNNER_ERROR_{resp.status_code}: {resp.text[:200]}"}
                return resp.json()
        except Exception as exc:
            return {"task_id": task_id, "status": "FAILED", "error": f"RUNNER_CONNECTION_ERROR: {type(exc).__name__}: {exc}"}

    async def _terminate_via_runner(self, runner_url: str, task_id: str) -> bool:
        import httpx
        secret = os.getenv("ARGON_RUNNER_SHARED_SECRET", "")
        headers = {"Authorization": f"Bearer {secret}"} if secret else {}
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(f"{runner_url.rstrip('/')}/v1/runner/burn/{task_id}", headers=headers)
                return resp.status_code == 200
        except Exception:
            return False

    async def execute(self, target_url: str, task_id: str) -> Dict[str, Any]:
        runner_url = os.getenv("ARGON_SANDBOX_RUNNER_URL")
        if runner_url:
            return await self._execute_via_runner(runner_url, target_url, task_id, runtime="runc")
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return {"task_id": task_id, "status": "FAILED", "error": "DOCKER_UNAVAILABLE: docker binary not found (no fallback by design)"}
        name = _safe_name(task_id)
        network = os.getenv("ARGON_SANDBOX_NETWORK", "argon-internal")
        image = os.getenv("ARGON_SANDBOX_IMAGE", "argon-sandbox:3.1")
        cmd = self._build_cmd(docker_bin, name, network, image, target_url, task_id)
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
        runner_url = os.getenv("ARGON_SANDBOX_RUNNER_URL")
        if runner_url:
            return await self._terminate_via_runner(runner_url, task_id)
        name = _DOCKER_CONTAINERS.get(task_id)
        docker_bin = shutil.which("docker")
        if not name or not docker_bin:
            return False
        proc = await asyncio.create_subprocess_exec(docker_bin, "kill", name, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        return (await proc.wait()) == 0


class GVisorBackend(DockerBackend):
    """Container sandbox hardened with gVisor (runsc) user-space kernel.
    Fails closed with GVISOR_UNAVAILABLE if runsc is not registered in the Docker daemon."""
    isolation_level = "CONTAINER_GVISOR"

    async def execute(self, target_url: str, task_id: str) -> Dict[str, Any]:
        runner_url = os.getenv("ARGON_SANDBOX_RUNNER_URL")
        if runner_url:
            return await self._execute_via_runner(runner_url, target_url, task_id, runtime="runsc")
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return {"task_id": task_id, "status": "FAILED", "error": "DOCKER_UNAVAILABLE: docker binary not found (no fallback by design)"}
        if not await is_gvisor_runtime_registered_async(docker_bin):
            return {"task_id": task_id, "status": "FAILED", "error": "GVISOR_UNAVAILABLE: runsc runtime not registered in Docker daemon (no fallback by design)"}
        name = _safe_name(task_id)
        network = os.getenv("ARGON_SANDBOX_NETWORK", "argon-internal")
        image = os.getenv("ARGON_SANDBOX_IMAGE", "argon-sandbox:3.1")
        cmd = self._build_cmd(docker_bin, name, network, image, target_url, task_id, extra_flags=["--runtime=runsc"])
        _DOCKER_CONTAINERS[task_id] = name
        try:
            proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=TIMEOUT_SEC)
            return _parse_worker_output(stdout, stderr, task_id)
        except asyncio.TimeoutError:
            await self.terminate(task_id)
            return {"task_id": task_id, "status": "FAILED", "error": f"Execution timed out ({int(TIMEOUT_SEC)}s limit)"}
        except Exception as exc:
            return {"task_id": task_id, "status": "FAILED", "error": f"GVISOR_RUN_ERROR: {type(exc).__name__}: {exc}"}
        finally:
            _DOCKER_CONTAINERS.pop(task_id, None)


class FirecrackerBackend(SandboxBackend):
    isolation_level = "MICROVM_NOT_IMPLEMENTED"

    async def execute(self, target_url: str, task_id: str) -> Dict[str, Any]:
        raise NotImplementedError("Firecracker backend requires a Linux KVM host (/dev/kvm) and is not implemented on this platform. See docs/firecracker_design.md.")


def get_sandbox_backend() -> SandboxBackend:
    """SANDBOX_BACKEND = local | docker | gvisor | firecracker.
    Production rules:
      - Explicit SANDBOX_BACKEND takes precedence without probing Docker.
      - Default is gvisor if runsc is registered in Docker daemon, else docker. Never local.
      - SANDBOX_BACKEND=local is refused in production unless ARGON_ALLOW_LOCAL_SANDBOX=1.
    Dev/test rules:
      - Default is local.
    """
    backend_env = os.getenv("SANDBOX_BACKEND", "").lower().strip()
    if backend_env:
        backend_type = backend_env
    else:
        if config.IS_DEV:
            backend_type = "local"
        else:
            backend_type = "gvisor" if is_gvisor_runtime_registered() else "docker"

    if backend_type == "gvisor":
        return GVisorBackend()
    if backend_type == "docker":
        return DockerBackend()
    if backend_type == "firecracker":
        return FirecrackerBackend()
    if backend_type == "local":
        if not config.IS_DEV and os.getenv("ARGON_ALLOW_LOCAL_SANDBOX") != "1":
            raise ValueError("LOCAL_SANDBOX_DISABLED: SANDBOX_BACKEND=local is prohibited in production without ARGON_ALLOW_LOCAL_SANDBOX=1")
        return LocalPlaywrightBackend()
    raise ValueError(f"UNKNOWN_SANDBOX_BACKEND: '{backend_type}' is not recognized")
