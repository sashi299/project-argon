"""Egress control tests.
Static: the compose topology must make the sandbox network internal-only and keep Tor as the only bridge.
Dynamic (needs Docker + built image + running tor-proxy): a sandbox container must be unable to reach the internet directly."""
import shutil
import subprocess
from pathlib import Path
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text())


def test_internal_network_has_no_internet_route():
    assert COMPOSE["networks"]["argon-internal"]["internal"] is True
    assert not COMPOSE["networks"]["argon-egress"].get("internal", False)


def test_only_tor_proxy_bridges_internal_and_egress():
    bridging = [n for n, s in COMPOSE["services"].items() if {"argon-internal", "argon-egress"} <= set(s.get("networks", []))]
    assert bridging == ["tor-proxy"]
    assert not any("docker.sock" in str(s.get("volumes", "")) for s in COMPOSE["services"].values())


def test_tor_proxy_hardening_and_socks_policy():
    s = COMPOSE["services"]["tor-proxy"]
    assert s["read_only"] is True and "ALL" in s["cap_drop"] and any("9051" in p and p.startswith("127.0.0.1") for p in s["ports"])
    torrc = (ROOT / "tor-proxy/torrc.template").read_text()
    assert "SocksPolicy reject *" in torrc
    assert "IsolateSOCKSAuth" in torrc
    assert "ControlPort 0.0.0.0:9051" in torrc


def test_docker_backend_command_is_locked_down(monkeypatch):
    import asyncio
    import sandbox_backends as sb
    captured = {}

    class P:
        returncode = 0
        async def communicate(self):
            return b'{"status":"SANITIZED_OK"}', b""
    async def fake_exec(*cmd, **kw):
        captured["cmd"] = list(cmd)
        return P()
    monkeypatch.setattr(sb.shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    asyncio.run(sb.DockerBackend().execute("fixture://t", "tsk-x"))
    c = " ".join(captured["cmd"])
    for flag in ("--read-only", "--cap-drop=ALL", "no-new-privileges", "--network argon-internal", "--pids-limit", "--memory"):
        assert flag in c
    assert "-v /var/run/docker.sock" not in c and "JWT" not in c


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker not available")
def test_integration_sandbox_cannot_reach_internet_directly():          # pragma: no cover (CI with Docker)
    r = subprocess.run(["docker", "run", "--rm", "--network", "argon-internal", "--entrypoint", "python", "argon-sandbox:3.1", "-c",
                        "import socket;socket.create_connection(('1.1.1.1',443),timeout=4)"], capture_output=True, timeout=60)
    assert r.returncode != 0
