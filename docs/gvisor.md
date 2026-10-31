# Project ARGON: gVisor (`runsc`) Sandbox Hardening

## Overview

In Project ARGON, the **`GVisorBackend`** provides application-kernel sandbox isolation by running disposable browser and CDR worker containers inside **gVisor** (`runsc`). 

Unlike standard container runtimes (`runc`) that share the host Linux kernel directly, gVisor provides a user-space kernel (the "Sentry") written in Go. The Sentry intercepts application system calls, handles file system and network operations internally, and only makes a minimal, heavily restricted subset of syscalls to the host kernel (via "Gofer" and seccomp filters).

---

## 1. Prerequisites

- **Host OS**: Linux (kernel 4.15+), x86_64 or aarch64.
- **Docker Engine**: Installed and running.
- **Root/Sudo Access**: Required to configure the Docker daemon runtime.

> [!NOTE]
> `runsc` is a Linux-only runtime. On non-Linux environments (such as Windows or macOS development hosts), `GVisorBackend` fails closed with:
> `GVISOR_UNAVAILABLE: runsc runtime not registered in Docker daemon (no fallback by design)`.

---

## 2. Installing `runsc` on Linux

### Method A: Official Debian / Ubuntu APT Repository

```bash
# 1. Install prerequisites and gVisor repository key
sudo apt-get update && sudo apt-get install -y apt-transport-https ca-certificates curl gnupg
curl -fsSL https://gvisor.dev/archive.key | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" | sudo tee /etc/apt/sources.list.d/gvisor.list > /dev/null

# 2. Install runsc
sudo apt-get update && sudo apt-get install -y runsc

# 3. Configure Docker daemon to register runsc
sudo runsc install

# 4. Restart Docker daemon
sudo systemctl restart docker
```

### Method B: Direct Binary Installation

```bash
ARCH=$(uname -m)
URL="https://storage.googleapis.com/gvisor/releases/release/latest/${ARCH}"
curl -sSL "${URL}/runsc" -o runsc
curl -sSL "${URL}/runsc.sha512" -o runsc.sha512
sha512sum -c runsc.sha512
sudo install -m 0755 runsc /usr/local/bin/runsc

# Configure Docker daemon
sudo /usr/local/bin/runsc install
sudo systemctl restart docker
```

---

## 3. Verifying Docker Daemon Registration

ARGON detects gVisor via the Docker daemon rather than relying on a loose binary in `$PATH`. Run the following command to verify that `runsc` is registered:

```bash
docker info --format '{{json .Runtimes}}'
```

**Expected output contains:**
```json
{"runsc":{"path":"/usr/local/bin/runsc"}, ...}
```

---

## 4. ARGON Runtime Enforcement & Fail-Closed Policy

In accordance with ARGON security rules:

1. **Production Default**:
   - In production (`ARGON_ENV=production`), `get_sandbox_backend()` checks if `runsc` is registered in the Docker daemon.
   - If registered, ARGON defaults to `GVisorBackend` (`CONTAINER_GVISOR`).
   - If not registered, ARGON defaults to `DockerBackend` (`CONTAINER`).
   - It **never** falls back to `LocalPlaywrightBackend`.

2. **Explicit Enforcement**:
   - If `SANDBOX_BACKEND=gvisor` is set and `runsc` is not registered in the Docker daemon, `GVisorBackend.execute()` immediately terminates and fails closed:
     ```json
     {
       "task_id": "...",
       "status": "FAILED",
       "error": "GVISOR_UNAVAILABLE: runsc runtime not registered in Docker daemon (no fallback by design)"
     }
     ```
   - No silent degradation to `runc` or local processes is ever permitted.

3. **Hardened Container Flags**:
   Every gVisor sandbox container is launched with identical hardening flags to `DockerBackend`, plus `--runtime=runsc`:
   - `--runtime=runsc`
   - `--read-only` (read-only root filesystem)
   - `--cap-drop=ALL` (drops all Linux capabilities)
   - `--security-opt=no-new-privileges:true` (prevents privilege escalation)
   - `--network=argon-internal` (isolated network reachable only by tor-proxy)
   - `--pids-limit=256` (restricts thread and fork count)
   - `--memory=1g` and `--cpus=1.0` (resource containment)
   - Ephemeral tmpfs mounts:
     - `/tmp:size=128m,mode=1777`
     - `/home/argonuser:size=64m,uid=1001,gid=1001,mode=0700`
