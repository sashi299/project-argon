# Project ARGON Isolation & Sandbox Benchmarks

## Environment & Test Context

- **Host Operating System**: Windows 10 Home (build 19045, AMD64)
- **Host Hardware / Hypervisor**: Bare-metal Windows host; no `/dev/kvm` available.
- **Container Infrastructure**: Docker daemon is not installed on this host.
- **Sandboxed Runtime Support**: `runsc` (gVisor) is a Linux-only OCI runtime and is not available on Windows.
- **Benchmark Target**: Synthetic benign fixture `fixture://dark_leak_broker` via local CDR worker pipeline.

## Benchmark Summary

| Backend | Isolation Level | Cold Start (ms) | p95 Latency (ms) | Memory Footprint (MB) | Measurement Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **LocalPlaywrightBackend** | `NONE_PROCESS_ONLY_DEV` | 531.66 | 533.53 | 25.87 | Measured locally on host |
| **DockerBackend** | `CONTAINER` | NOT MEASURED: Docker daemon is not installed/running on this Windows host | NOT MEASURED: Docker daemon is not installed/running on this Windows host | NOT MEASURED: Docker daemon is not installed/running on this Windows host | Not measured |
| **GVisorBackend** | `CONTAINER_GVISOR` | NOT MEASURED: runsc is a Linux-only runtime and Docker daemon is not available on this Windows host | NOT MEASURED: runsc is a Linux-only runtime and Docker daemon is not available on this Windows host | NOT MEASURED: runsc is a Linux-only runtime and Docker daemon is not available on this Windows host | Not measured |
| **FirecrackerBackend** | `MICROVM_NOT_IMPLEMENTED` | NOT MEASURED: /dev/kvm is Linux-only and not available on this Windows host | NOT MEASURED: /dev/kvm is Linux-only and not available on this Windows host | NOT MEASURED: /dev/kvm is Linux-only and not available on this Windows host | Not measured |

## Detailed Observations

### 1. LocalPlaywrightBackend (Process-level Dev Sandbox)
- **Cold Start**: 531.66 ms (includes Python process spawn, module loading, and CDR initial pass).
- **Warm Iterations**:
  - Average latency: 526.98 ms
  - Median (p50): 526.95 ms
  - 95th percentile (p95): 533.53 ms
- **Memory Consumption**: 25.87 MB Working Set for the host orchestration process.
- **Scope Note**: This mode offers process-level isolation only (`NONE_PROCESS_ONLY_DEV`) and is strictly disabled in production configurations (`ARGON_ENV=production`).

### 2. DockerBackend (`runc`)
- **Status**: NOT MEASURED: Docker daemon is not installed/running on this Windows host.
- **Requirements to Measure**:
  - Linux host or VM with Docker engine running (`docker info`).
  - Built sandbox image: `docker compose --profile build build sandbox-image`.
  - Dedicated internal network `argon-internal`.

### 3. GVisorBackend (`runsc`)
- **Status**: NOT MEASURED: runsc is a Linux-only runtime and Docker daemon is not available on this Windows host.
- **Requirements to Measure**:
  - Linux host with Linux kernel 4.15+ (x86_64 or aarch64).
  - `runsc` installed and configured in Docker daemon (`/etc/docker/daemon.json` contains `"runtimes": {"runsc": {"path": "/usr/local/bin/runsc"}}`).
  - `docker info --format '{{json .Runtimes}}'` reporting `runsc`.

### 4. FirecrackerBackend (microVM)
- **Status**: NOT MEASURED: /dev/kvm is Linux-only and not available on this Windows host.
- **Design Target**: See `docs/firecracker_design.md` for the technical architecture and specifications. All performance targets remain unmeasured design targets until tested on a Linux KVM host.
