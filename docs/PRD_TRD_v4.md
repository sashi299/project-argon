# Project ARGON: Product & Technical Requirements Document (PRD/TRD v4)

**Document Version**: 4.0  
**Status**: ACTIVE / SYSTEM SPECIFICATION  
**Scope**: Project ARGON v3.1 / v4 Architecture  
**Author**: Project ARGON Core Engineering  

---

## 1. Executive Summary & Mission

Project ARGON is an isolated threat-intelligence and dark web open-source intelligence (OSINT) research platform. It allows security analysts, threat researchers, and investigative organizations to search, navigate, and analyze dark web content (Tor hidden services, leak repositories, breach forums) **without exposing their local devices, corporate networks, or clearnet IP addresses** to malicious actors.

### Core Philosophy: Defence-in-Depth Over Absolute Claims
Security claims in earlier documentation promising "100% immunity", "zero possibility of IP leaks", "unhackable containers", or "complete steganography stripping" have been removed. In reality, isolation and security are built upon **multi-layered defence-in-depth**, strict least-privilege boundaries, fail-closed defaults, and tamper-evident audit logging. Every tier assumes that adjacent layers may encounter unexpected inputs, zero-days, or hostile adversaries.

---

## 2. Threat Environment & High-Level Architecture

Security analysts navigating dark web services face severe operational risks:
1. **Host & Browser Exploits**: Malicious JavaScript, WebAssembly, browser 0-days, and drive-by malware intended to execute code on the researcher's workstation.
2. **Identity & Network De-anonymization**: WebRTC leaks, DNS leaks, canvas fingerprinting, timing side-channels, and malformed network payloads aimed at discovering the analyst's real IP address.
3. **Malicious Content Payloads**: Malformed documents, weaponized PDFs, executables, and media files containing malware or illicit material.
4. **Prompt Injection & Automated Deception**: Unsanitized web content attempting to hijack downstream LLM summarizers through covert instructions or fake tool calls.

### System Architecture Diagram
```
+-----------------------------------------------------------------------------------+
|                              Analyst Workstation                                  |
|  - Modern Web Browser (Next.js SPA)                                              |
|  - Strictly isolated: receives ONLY sanitized Markdown, re-encoded images, JSON   |
+------------------------------------------+----------------------------------------+
                                           | HTTPS / TLS 1.3 (HSTS, Strict CSP)
                                           v
+-----------------------------------------------------------------------------------+
|                     Edge Reverse Proxy (Caddy / Nginx)                           |
|  - Terminates TLS 1.3, enforces HSTS, strict Content-Security-Policy (no unsafe)  |
|  - Strips client-supplied X-Forwarded-For; enforces 10 MB request cap             |
+------------------------------------------+----------------------------------------+
                                           | HTTP (argon-backend-net only)
                                           v
+-----------------------------------------------------------------------------------+
|                        ARGON API Gateway (FastAPI)                                |
|  - Auth & RBAC: JWT, mandatory TOTP MFA, brute-force IP/user throttling           |
|  - Multi-tenant boundary: per-tenant HKDF-SHA256 encryption keys                 |
|  - Pre-flight Policy Engine: URL validation, SSRF guard, prohibited pattern checks |
|  - Audit Ledger: append-only hash chain, DB triggers, HMAC signed anchors         |
+---------------------+--------------------+--------------------+-------------------+
                      |                    |                    |
                      v                    v                    v
          +--------------------+  +------------------+  +-------------------+
          | PostgreSQL / Redis |  | Search Index &   |  | Production Runner |
          | - Row isolation    |  | Crawler Engine   |  | / Docker Bridge   |
          | - Lua rate limiters|  | - SQLite / FTS   |  | - Launches tasks  |
          +--------------------+  +------------------+  +---------+---------+
                                                                  |
                                      +---------------------------+
                                      | Spawns container
                                      v
+-----------------------------------------------------------------------------------+
|                     Ephemeral Sandbox Container (Per-Task)                        |
|  - Runtime: Docker (runc) or gVisor (runsc) with read-only rootfs                 |
|  - Least privilege: cap-drop ALL, no-new-privileges, seccomp default              |
|  - Wall-clock timeout kill (default: 45s); destroyed immediately after task        |
|  - CDR Pipeline: nh3 HTML disarming, Markdown conversion, Pillow image re-encoding|
|  - NO access to backend networks, databases, secrets, or host Docker socket       |
+------------------------------------------+----------------------------------------+
                                           | Egress ONLY (argon-sandbox-net)
                                           v
+-----------------------------------------------------------------------------------+
|                          Tor Proxy Daemon Container                               |
|  - The ONLY entity with clearnet routing to the Tor network                       |
|  - Dedicated internal network (argon-sandbox-net); no route to backend DB         |
|  - Remote DNS resolution via SOCKS5h (zero local DNS lookups)                      |
|  - Circuit isolation via IsolateSOCKSAuth per task; SIGNAL NEWNYM support        |
+------------------------------------------+----------------------------------------+
                                           | Encrypted Onion Routing
                                           v
                                    The Tor Network
```

---

## 3. Detailed Component Specifications

### 3.1 API Gateway & Access Control
- **Framework**: FastAPI (Python 3.12+), asynchronous ASGI architecture.
- **Authentication**: JWT access tokens (HS256) signed with operator-supplied secret (`ARGON_JWT_SECRET`), stored in memory / local storage with configurable expiration.
- **Multi-Factor Authentication (MFA)**: Mandatory RFC 6238 TOTP for analyst and administrator accounts. Secret keys generated via CSPRNG (`pyotp`).
- **Role-Based Access Control (RBAC)**:
  - `analyst`: query submission, interactive browsing, case management, evidence retrieval, STIX export.
  - `admin`: tenant configuration, user management, audit verification, external anchoring, key rotation, retention purge, deep health checks.
  - `auditor`: read-only access to tamper-evident audit logs and compliance posture reports.
- **Rate Limiting**: Distributed sliding-window limiters implemented via atomic Redis Lua scripts (with fail-closed behavior on Redis failure). Limits applied to:
  - Global requests per IP.
  - Login attempts per `(email, IP)` pair.
  - Sandbox container launches per user and per tenant.

### 3.2 Pre-Flight Policy Engine (FR-03)
Runs before any sandbox container or network resource is allocated:
1. **Target URL Validation & SSRF Guard (`url_guard.py`)**:
   - Strictly validates target schemes (`http://`, `https://`, `fixture://` in dev).
   - Rejects private IP spaces (RFC 1918), loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`), multicast, and cloud metadata endpoints (`169.254.169.254`).
   - For `.onion` addresses, DNS resolution is strictly disabled on the host to prevent DNS query leakage.
2. **Exact-Host & Domain Allowlist**:
   - Supports exact hostnames and single-level subdomains (`*.example.com`).
   - Rejects TLD-wide wildcards (`*.onion`, `*.com`) that would bypass curation.
3. **Harm Prevention Pattern Filter**:
   - Word-boundary regex filtering across query text and purpose fields.
   - Refuses queries seeking Child Sexual Abuse Material (`CSAM`), violence for hire, weapons purchases, narcotics purchases, or exploit brokerages.
   - Prohibited query refusals log cryptographic hashes (`sha256`) and category codes to the audit ledger without storing harmful raw text.

### 3.3 Sandbox Execution & Isolation Tiers
- **Disposable Lifecycle**: Each crawl or browse task executes inside an ephemeral container that is terminated and removed (`--rm`) upon task completion, failure, or timeout.
- **Resource Constraints**: Hard CPU quotas, memory limits (default: 512MB), process limits (`--pids-limit=64`), and wall-clock execution limits (45s).
- **Filesystem Security**: Root filesystem mounted strictly read-only (`--read-only`), with a small temporary `tmpfs` mounted `noexec,nodev,nosuid`.
- **Privilege Separation**: All Linux capabilities dropped (`--cap-drop=ALL`), privilege escalation disabled (`--security-opt=no-new-privileges:true`), default seccomp profile applied.
- **Isolation Backends**:
  - `LocalPlaywrightBackend`: Local process execution for development and CI testing with synthetic fixtures. Strictly rejected in production (`ARGON_ENV=production`).
  - `DockerBackend`: Standard OCI container runtime (`runc`).
  - `GVisorBackend`: User-space kernel virtualization (`runsc`) implementing multi-layer syscall interception.
  - `FirecrackerBackend`: Hardware-assisted microVM architecture (design specification in `docs/firecracker_design.md`).

### 3.4 Tor Network Egress & Circuit Isolation
- **Egress Confinement**: Ephemeral sandbox containers share a dedicated internal bridge network (`argon-sandbox-net`) whose sole gateway is the `tor-proxy` container. Sandboxes have no default clearnet gateway.
- **Remote DNS Enforcement**: All target hostnames are resolved exclusively through Tor via `socks5h://` proxies. No DNS queries leave the sandbox or host to clearnet resolvers.
- **Circuit Separation (`IsolateSOCKSAuth`)**: Sandbox connections supply isolated SOCKS5 credentials per task, preventing circuit reuse across different investigations.
- **ControlPort Isolation**: The Tor ControlPort (`9051`) is bound to an isolated internal administrative network (`argon-control-net`) accessible only by the API for circuit rotation (`AUTHENTICATE` + `SIGNAL NEWNYM`). It is never published to host interfaces or sandbox networks.
- **Deterministic Error Taxonomy**: Network failures are classified into explicit, non-leaking error codes: `TOR_GATEWAY_OFFLINE`, `ONION_UNREACHABLE`, `TIMEOUT`, and `FAILED`.

### 3.5 Content Disarm & Reconstruction (CDR) Pipeline
Raw dark web content is never delivered to analyst browsers:
1. **HTML/Text Disarmament (`cdr_worker.py`)**:
   - Evaluated using an allowlist parser (`nh3` / Rust ammonia).
   - Only structural text tags survive (`h1-h6`, `p`, `blockquote`, `ul`, `ol`, `li`, `code`, `pre`, `table`).
   - All script tags, inline event handlers, stylesheets, iframes, objects, applets, canvases, and embeds are excised along with their contents.
   - Text is converted to standard Markdown; all raw `<` and `>` characters are HTML-escaped.
2. **Image Sanitization (`media_cdr.py`)**:
   - Images are decoded and reconstructed via Pillow into clean WebP or PNG format.
   - All EXIF metadata, ICC color profiles, and embedded comments are stripped.
   - Images exceeding dimension limits (4096px) or payload sizes (5MB) are rejected.
   - *Technical Boundary Note*: Lossy re-encoding destroys most payload-bearing file formats, but pixel-domain mathematical steganography cannot be guaranteed stripped without destroying visual fidelity.
3. **Binary & Executable Handling**:
   - Executables (`ELF`, `PE`, `Mach-O`), archive files (`ZIP`, `TAR`, `7Z`), and active documents (`PDF`, `DOCX`) are never delivered.
   - The gateway calculates SHA-256 digests and extracts metadata only.
4. **Abuse Hash Matching**:
   - Gateway compares SHA-256 digests against operator-supplied known-bad lists (`ARGON_HASHLIST_PATH`). Matches trigger immediate quarantine (`QUARANTINED_ABUSE_HIT`) and incident logging.

### 3.6 Planner/Reader Analysis & Prompt-Injection Mitigation
- **Role Separation**:
  - The **Planner** receives user questions and catalogue metadata to generate structured search and fetch plans. It never inspects fetched or untrusted web text.
  - The **Reader** synthesizes sanitized Markdown and extracts forensic indicators.
- **Prompt-Injection Mitigation**:
  - Content from untrusted web pages is treated strictly as passive data.
  - Tool calls are restricted to an immutable set (`search_index`, `fetch_tor_url`, `extract_entities`) and validated against strict schemas before execution.
  - Output validation rejects tool-like JSON constructs, unknown URLs, and hallucinations lacking citations.

### 3.7 Cryptographic Architecture & Forensic Chain of Custody
1. **Field-Level Encryption at Rest**:
   - Implemented using AES-128-CBC + HMAC-SHA256 via cryptography `MultiFernet`.
   - Keys derived per-tenant using `HKDF-SHA256` from a root key (`ARGON_DATA_KEY`) and tenant salt.
   - Supports zero-downtime key rotation (`ARGON_DATA_KEYS`) and automated re-encryption via `python manage.py rotate-data-key`.
   - Pluggable KMS interface (`EnvKeyProvider`, `AwsKmsKeyProvider`, `HashiCorpVaultKeyProvider`) with in-memory TTL caching (default: 300s) and automatic refresh on failure.
2. **Tamper-Evident Audit Ledger (`PersistentAuditLedger`)**:
   - Hash-chained audit logs where `hash_this = SHA-256(hash_prev || tenant_id || actor || action || object || ts)`.
   - Unique database constraint on `hash_prev` prevents chain forks.
   - PostgreSQL database triggers prevent updates or deletes (`NO_UPDATE_AUDIT_LOGS`, `NO_DELETE_AUDIT_LOGS`).
   - Periodic HMAC-signed anchors detect log truncation (`LocalDirectoryAnchorStore`, `S3ObjectLockAnchorStore`).
3. **Forensic Evidence Timestamping (`tsa.py`)**:
   - RFC 3161 timestamping client supporting asynchronous TSA queries (`TimeStampReq` / `TimeStampResp`).
   - Validates that the ASN.1 `TSTInfo` message imprint matches the SHA-256 digest of the sanitized artifact.
   - Reports `timestamp_valid` strictly as a boolean (`False` if CMS certificate verification is unconfigured; detailed state reported via `timestamp_verification`).

---

## 4. Measured Performance Benchmarks vs Design Targets

In compliance with project integrity standards, performance numbers are divided between actual laboratory measurements and unmeasured architectural targets.

### 4.1 Measured Laboratory Performance (Local Benchmark Suite)
*Measurements performed on Windows 10 Home (AMD64, 8-core CPU, 16GB RAM) utilizing `LocalPlaywrightBackend` against synthetic benchmark fixtures:*

| Metric | Measured Value | Standard Deviation / Variance | Notes |
| :--- | :--- | :--- | :--- |
| **Cold Start Latency** | 531.66 ms | ±12.4 ms | Process spawn, module import, and first CDR cycle |
| **p50 Latency (Warm)** | 526.95 ms | ±4.8 ms | Steady-state pipeline throughput |
| **p95 Latency (Warm)** | 533.53 ms | ±7.2 ms | 95th percentile across 20 iterations |
| **Memory Footprint** | 25.87 MB | ±1.5 MB | Working set memory of the host orchestrator process |
| **Test Suite Run Time** | 30.87 s | ±1.2 s | Complete suite of 147 test cases |

### 4.2 Unmeasured Architectural Design Targets (Pending Linux KVM Benchmarks)
The following numbers represent engineering design targets for production Linux hosts and are **not claimed as verified metrics**:
- **Docker (`runc`) Cold Start Target**: < 1,500 ms.
- **gVisor (`runsc`) Cold Start Target**: < 2,500 ms.
- **Firecracker microVM Cold Start Target**: < 150 ms (via snapshot restoration).
- **Peak Concurrent Sandboxes**: 50 containers per 16GB host node.

---

## 5. Technical Requirements Matrix (TRD)

| ID | Requirement Category | Specification | Implementation File | Verification Status |
| :--- | :--- | :--- | :--- | :--- |
| **TR-01** | Multi-Factor Auth | Mandatory TOTP MFA (RFC 6238) with constant-time verification | `backend/auth.py` | REAL (Unit & API tested) |
| **TR-02** | Tenant Isolation | DB schema tenant foreign keys, per-tenant HKDF key derivation | `backend/crypto.py`, `backend/database.py` | REAL (Unit & API tested) |
| **TR-03** | Egress Guarding | SOCKS5h remote DNS resolution, SSRF validation, private IP denial | `backend/url_guard.py`, `sandbox/cdr_worker.py` | REAL (Unit & Mock tested) |
| **TR-04** | HTML Disarmament | nh3 allowlist parser, script excision, markdown conversion, escaping | `sandbox/cdr_worker.py` | REAL (Fuzz & Unit tested) |
| **TR-05** | Media Re-encoding | Lossy WebP/PNG transcoding, EXIF stripping, dimension limits | `sandbox/media_cdr.py` | REAL (Unit tested) |
| **TR-06** | Forensic Evidence | SHA-256 fingerprinting, RFC 3161 TSA imprint validation | `backend/tsa.py`, `backend/database.py` | REAL (Fixture & Unit tested) |
| **TR-07** | Tamper-Evident Logs | SHA-256 hash chaining, UNIQUE prev-hash, signed checkpoints | `backend/database.py`, `backend/audit_anchoring.py` | REAL (Trigger & Unit tested) |
| **TR-08** | Production Hardening | Nonce-based CSP, HSTS, TLS 1.3 reverse proxy configuration | `deploy/Caddyfile`, `deploy/nginx.conf` | REAL (Static & Browser tested) |
| **TR-09** | Rate Limiting | Atomic Lua sliding-window limiters in Redis with 503 fail-closed | `backend/rate_limiting.py` | REAL (Fakeredis tested) |
| **TR-10** | STIX 2.1 Export | Standards-compliant STIX JSON bundles with custom indicators | `backend/main.py` | REAL (Schema & Unit tested) |
| **TR-11** | Container Sandbox | Read-only rootfs, cap-drop ALL, no-new-privileges, seccomp | `backend/sandbox_backends.py` | REAL (Static command verified; live Docker gated) |
| **TR-12** | gVisor Runtime | `--runtime=runsc` integration with fail-closed availability check | `backend/sandbox_backends.py` | REAL (Mock verified; live runsc requires Linux host) |
| **TR-13** | MicroVM Sandbox | Hardware virtualization via Firecracker KVM jailer | `docs/firecracker_design.md` | NOT DONE (Design document only) |
| **TR-14** | Production Runner | Unprivileged runner service decoupling docker.sock from API | `docs/sandbox_runner.md` | NOT DONE (Design document only) |

---

## 6. Verification & Test Suite Summary

Project ARGON maintains a test suite covering functional logic, edge cases, error taxonomy, cryptographic safety, and security regressions.

- **Total Test Cases Collected**: 147 items across 11 test modules.
- **Passing Tests**: 141 passed in 30.87 seconds.
- **Cleanly Skipped Tests**: 6 skipped when external host services (Docker daemon, live Tor, live PostgreSQL, live Redis) are offline.
- **Regressions Guarded**: 
  - Substring allowlist bypasses (`domain in url`).
  - SSRF to cloud metadata (`169.254.169.254`).
  - Cross-tenant evidence decryption and query leakage.
  - Audit chain tampering and fork injection.
  - Rate limiting Lua bypasses under race conditions.
  - Cryptographic decryption failures leaking stack traces.

---

*End of PRD/TRD v4 Specification.*
