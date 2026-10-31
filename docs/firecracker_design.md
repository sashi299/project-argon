# Project ARGON: Firecracker MicroVM Isolation Design

## 1. System Context and Platform Preconditions

In Project ARGON, rendering and sanitizing untrusted, adversarial dark-web content requires defense-in-depth isolation boundaries. While container runtimes (`runc`) and user-space kernel emulators (`runsc` / gVisor) reduce attack surfaces, microVM isolation provides hardware-assisted virtualization boundaries backed by KVM.

> [!IMPORTANT]
> **Implementation Status**: `FirecrackerBackend` is currently a documented architecture design and raises `NotImplementedError` when executed on hosts lacking Linux KVM.
>
> On this host environment (Windows 10, AMD64 bare metal without `/dev/kvm`), microVM virtualization is unavailable. The system reports `isolation_level = "MICROVM_NOT_IMPLEMENTED"` in `/v1/health` and `/v1/admin/compliance`. No performance figures are claimed as measured facts; all benchmarks remain unmeasured design targets until evaluated on a Linux KVM host.

---

## 2. Architecture Overview

```
 +-------------------------------------------------------------------------+
 | HOST OS (Linux KVM)                                                     |
 |                                                                         |
 |  +-------------------------------------------------------------------+  |
 |  | Firecracker Jailer (cgroups v2, chroot, UID/GID drop, seccomp)    |  |
 |  |                                                                   |  |
 |  |  +-------------------------------------------------------------+  |  |
 |  |  | Firecracker VMM Process                                     |  |  |
 |  |  |                                                             |  |  |
 |  |  |  +-------------------------------------------------------+  |  |  |
 |  |  |  | Guest MicroVM (Minimal Kernel + dm-verity Rootfs)     |  |  |  |
 |  |  |  |                                                       |  |  |  |
 |  |  |  |  - No Network Interface (no tap/eth0)                 |  |  |  |
 |  |  |  |  - Ephemeral tmpfs (/tmp, /home/argonuser)           |  |  |  |
 |  |  |  |  - CDR Sanitizer / Headless Playwright                |  |  |  |
 |  |  |  +---------------------------+---------------------------+  |  |  |
 |  |  +------------------------------|------------------------------+  |  |
 |  +---------------------------------|---------------------------------+  |
 |                                    |                                    |
 |                   AF_VSOCK (One-Way Result Pipe)                        |
 |                                    |                                    |
 |  +---------------------------------v---------------------------------+  |
 |  | Backend Orchestrator (AF_VSOCK Host Listener: CID 2, Port 5005)   |  |
 |  | - Receives sanitized JSON output                                  |  |
 |  | - Destroys jailer and microVM instance on completion or timeout   |  |
 |  +-------------------------------------------------------------------+  |
 +-------------------------------------------------------------------------+
```

---

## 3. The Jailer Security Wrapper

Firecracker provides a dedicated companion binary called the `jailer` to enforce defense-in-depth before the virtual machine monitor (VMM) process starts:

1. **Dedicated Chroot**:
   - The jailer sets up an isolated directory tree under `/srv/jailer/firecracker/<task-id>/root`.
   - The chroot contains only the minimum required device nodes (`/dev/kvm`, `/dev/net/tun` if networking is configured, `/dev/urandom`), the guest kernel image, and the rootfs drive.
2. **Privilege Dropping**:
   - Drops all capabilities (`cap_drop=ALL`).
   - Switches to an unprivileged system UID and GID (e.g. `argon-vm: 10001:10001`).
3. **Cgroups v2 Resource Governance**:
   - Assigns the microVM process to a dedicated cgroup slice:
     - `cpu.max`: Strict quota ceiling.
     - `memory.max`: Strict RAM limit.
     - `pids.max`: Limits thread and task creation to mitigate fork bombs.
4. **Seccomp Syscall Filtering**:
   - Applies an allowlist-only seccomp filter to the VMM process, blocking dangerous or unnecessary host kernel system calls.

---

## 4. Snapshot Restore Mechanism

Rather than cold-booting a guest Linux kernel and initializing the Python runtime on every investigation query, ARGON's microVM architecture leverages Firecracker's snapshot capabilities:

1. **Pre-warmed Golden Snapshot**:
   - A base microVM is booted with the custom kernel and dm-verity rootfs during deployment.
   - The Playwright and Python CDR environment initializes into a ready state listening on the internal vsock descriptor.
   - The VMM state and guest physical memory are serialized into a snapshot file (`vm.snap` + `vm.mem`).
2. **On-Demand Resume**:
   - Upon receiving a sanitize request, the backend instructs Firecracker to restore from the golden snapshot using copy-on-write memory mapping (`userfaultfd` / UFFD).
   - Execution resumes immediately inside the guest.
3. **Performance Target**:
   - *Design target - unmeasured*: Sub-100 millisecond cold-resume target. Unverified on this platform; will be measured on KVM hardware.

---

## 5. One-Way Result Channel via `AF_VSOCK`

A primary defensive requirement is that the untrusted sandbox cannot make unmonitored external network connections:

1. **Zero Virtual NICs**:
   - The guest microVM is configured **without** any TAP or virtio-net interface. Guest software has no `eth0` device and cannot transmit packets to local or public networks.
2. **VSOCK Channel Specification**:
   - Communication between the host and guest occurs exclusively over VirtIO VSOCK (`AF_VSOCK`):
     - **Host**: CID 2, listening on a dedicated port.
     - **Guest**: Uses virtio-vsock to receive task metadata (target URL, task ID, policy constraints) and emit sanitization results.
3. **Controlled Tor Egress**:
   - For network fetching, rather than providing raw internet or SOCKS access, a local vsock-to-SOCKS bridge forwards only authenticated requests to the Tor proxy.
4. **Result Delivery & Session Burn**:
   - Once the CDR worker finishes sanitizing content, it serializes the structured JSON result to the vsock descriptor and terminates.
   - The host orchestrator reads the stream, closes the socket, and issues a SIGKILL to the jailer process, ensuring disposable microVM teardown.

---

## 6. Rootfs Build Pipeline

The guest root filesystem is engineered for minimal attack surface and verifiable immutability:

1. **Base Image**:
   - Built from minimal Alpine Linux or a distroless container base.
   - Stripped of package managers (`apk`, `apt`), shells (`/bin/sh`, `/bin/bash`), debuggers, compilers, and setuid/setgid binaries.
2. **Cryptographic Verification (`dm-verity`)**:
   - The rootfs is mounted read-only and backed by Linux `dm-verity`.
   - The kernel validates hash tree blocks against a signed root hash passed at boot time. Any unauthorized block modification causes immediate I/O errors.
3. **Ephemeral State**:
   - Any temporary storage needed by the browser engine (e.g. cookies, cache) is backed by ephemeral `tmpfs` mounts:
     - `/tmp`: `size=128m,mode=1777`
     - `/home/argonuser`: `size=64m,uid=1001,gid=1001,mode=0700`
   - All state is wiped upon microVM destruction.

---

## 7. Implementation Roadmap & Verification Gates

Before `FirecrackerBackend` can be changed from `MICROVM_NOT_IMPLEMENTED` to `MICROVM`:

1. **Host Gate**: Host system must verify `os.path.exists("/dev/kvm")` and read/write access to `/dev/kvm`.
2. **Jailer Verification**: Confirm cgroups v2, chroot, and seccomp profile enforcement via automated tests.
3. **VSOCK Integrity Tests**: Confirm that the guest cannot reach network sockets outside the designated VSOCK listener.
4. **Empirical Benchmarks**: Real measurements recorded in `docs/benchmarks.md` on Linux KVM hardware.
