# ARGON Sandbox Runner Architecture Specification

## Security Threat Model & Problem Statement

In single-host containerised deployments, a common operational anti-pattern is mounting the host Docker daemon socket (`/var/run/docker.sock`) into the web API container (`argon-api`). This design decision introduces critical vulnerabilities:

1. **Root-Equivalent Host Takeover:** Any process with write access to `docker.sock` can spawn privileged containers mounting host root (`/`), effectively obtaining unrestricted root on the host system.
2. **Blast Radius Amplification:** An application-layer vulnerability in the web API (e.g. dependency RCE, SSRF, memory corruption) compromises the entire node.
3. **Container Escape & Lateral Movement:** The API container could inspect, modify, or terminate backend databases, secrets volumes, and audit ledgers.

To achieve strict forensic containment and prevent privilege escalation, Project ARGON implements an isolated Sandbox Runner architecture where the API container **never mounts `docker.sock`**.

---

## Architecture: Dedicated Daemon with Strict Interface Separation

```
[ Browser / Analyst ]
         │ (HTTPS)
         ▼
┌─────────────────┐       (Internal mTLS)       ┌──────────────────────┐
│    argon-api    │ ──────────────────────────> │ argon-sandbox-runner │
│ (No docker.sock)│                             │  (Unprivileged user) │
└─────────────────┘                             └──────────┬───────────┘
                                                           │ (Docker API via runsc)
                                                           ▼
                                                ┌──────────────────────┐
                                                │ Isolated CDR Worker  │
                                                │ (gVisor runsc /      │
                                                │  argon-sandbox-net)  │
                                                └──────────────────────┘
```

### 1. Network Segmentation
- **`argon-backend-net`**: Connects `argon-api`, `argon-db`, `argon-redis`, and `tor-proxy` (ControlPort 9051 only). Isolated from untrusted code.
- **`argon-sandbox-net`**: Connects ONLY `tor-proxy` (SOCKS 9050) and temporary CDR worker containers. Has NO route to `argon-backend-net` or the host loopback.
- **`argon-runner-socket` / `argon-runner-net`**: A dedicated private UNIX domain socket or internal mTLS link connecting `argon-api` to `argon-sandbox-runner`.

### 2. Sandbox Runner Protocol
The API communicates with the runner over a constrained RPC protocol. The runner accepts only three operations:
- `LaunchWorker(task_id, target_url, budget_limits)`
- `GetTaskStatus(task_id)`
- `BurnSession(task_id)`

The API cannot pass arbitrary Docker flags, volume mounts, image names, or capability grants. The Runner strictly enforces hardcoded container specifications:
- Runtime: `runsc` (gVisor kernel emulation).
- Security Profile: `cap-drop=ALL`, `no-new-privileges:true`.
- Filesystem: `read_only: true` with ephemeral tmpfs at `/tmp` and `/var/run`.
- Network: Attached exclusively to `argon-sandbox-net`.
- Memory & CPU limits: Enforced cgroups (512MB RAM, 1 CPU core max).
- Time-to-Live: Hard timeout kill-switch (60 seconds maximum per task).

### 3. Immediate Ephemeral Destruction
Upon task completion or session burn:
- The worker container is immediately killed via `SIGKILL`.
- The container and all ephemeral tmpfs layers are pruned (`docker rm -f`).
- The Tor circuit associated with the task's isolated credentials is dropped via `SIGNAL NEWNYM` or authentication credential expiration.
