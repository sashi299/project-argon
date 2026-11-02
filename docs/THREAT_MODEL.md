# Project ARGON: Threat Model & Security Posture

**Document Version**: 1.0  
**Status**: APPROVED REFERENCE  
**Target Architecture**: Project ARGON v3.1 / v4  

---

## 1. System Overview & Asset Inventory

Project ARGON is an isolated open-source threat intelligence (OSINT) and dark web research platform. It enables investigators to safely query, browse, and catalog Tor hidden services without exposing local workstations, organizational networks, or clearnet identities.

### 1.1 Assets to Protect
1. **Analyst Workstations & Host Endpoints**: Physical endpoints, local browsers, operating systems, and internal corporate LANs.
2. **Analyst & Organizational Identity**: Clearnet IP addresses, geolocation, DNS request logs, organizational domains, and researcher personas.
3. **Forensic Evidence & Case Materials**: Cryptographic integrity of captured snapshots, timestamps, IOC extractions, and case records.
4. **Platform Infrastructure & Credentials**: API secrets, database credentials, per-tenant encryption keys, and audit log chains.

---

## 2. Trust Boundaries & Attack Surfaces

```
[Analyst Browser] 
       | (Trust Boundary 1: TLS 1.3 / Reverse Proxy / Strict CSP)
       v
[ARGON Edge Proxy & API Gateway]
       | (Trust Boundary 2: Authenticated Internal Network / Docker Socket Separation)
       v
[Ephemeral Sandbox Container] 
       | (Trust Boundary 3: Internal Docker Network with Tor-Proxy as sole peer)
       v
[Tor Proxy Container] 
       | (Trust Boundary 4: SOCKS5h Remote DNS / Onion Encryption)
       v
[The Tor Network / Hidden Services]
```

### Trust Boundary Definitions
- **Boundary 1 (Analyst <-> Gateway)**: Public or corporate network crossing into the ARGON edge. Controlled by TLS 1.3, strict nonced Content-Security-Policy (CSP), and JWT/TOTP authentication.
- **Boundary 2 (Gateway <-> Sandbox)**: Internal orchestrator managing disposable containers. The gateway never runs arbitrary untrusted code; execution is delegated to ephemeral containers.
- **Boundary 3 (Sandbox <-> Tor Proxy)**: Ephemeral sandbox containers reside in an isolated bridge network (`argon-sandbox-net`). The only other member of this network is `tor-proxy`. There is zero routing to backend databases, Redis, or host interfaces.
- **Boundary 4 (Tor Proxy <-> External Dark Web)**: The Tor daemon is the sole egress point to the external Tor network, handling onion encryption and remote DNS resolution.

---

## 3. What Project ARGON Protects Against

### 3.1 Analyst Device & Local Browser Exploitation
- **Threat**: Malicious websites serving drive-by downloads, zero-day JavaScript rendering engine exploits, weaponized WebAssembly, malicious CSS, or browser font parsing bugs.
- **ARGON Protection**:
  - The analyst's browser never connects to the target website.
  - Remote websites are rendered solely inside disposable sandbox containers (Playwright/Firefox) running in an ephemeral environment.
  - Raw HTML, scripts, and stylesheets are completely destroyed by the Content Disarm & Reconstruction (CDR) gateway (`nh3` allowlist).
  - The analyst receives only sanitized Markdown, disarmed images, and JSON metadata.

### 3.2 Clearnet IP & Network De-Anonymization
- **Threat**: WebRTC IP discovery, DNS leak requests to attacker-controlled authoritative nameservers, canvas fingerprinting, or outbound socket connections bypassing proxies.
- **ARGON Protection**:
  - Sandboxes have no clearnet network interface. Their default gateway only routes through the Tor SOCKS proxy.
  - Host and sandbox DNS lookups for `.onion` domains are strictly prohibited (`url_guard.py`); all name resolution is performed remotely by Tor exit/rendezvous relays via SOCKS5h.
  - Cross-task circuit isolation (`IsolateSOCKSAuth`) ensures separate investigations do not reuse identical Tor circuits.

### 3.3 Direct Network Attacks on Backend Infrastructure
- **Threat**: Attackers using SSRF or network scanning to probe internal infrastructure, Redis caches, PostgreSQL databases, or cloud instance metadata (`169.254.169.254`).
- **ARGON Protection**:
  - Multi-tier SSRF guard (`url_guard.py`) validates target URLs before container allocation.
  - Private IP spaces (RFC 1918), link-local addresses, loopbacks, and cloud metadata endpoints are rejected.
  - Network segmentation (`argon-sandbox-net` vs `argon-backend-net`) prevents any physical routing between sandbox containers and database/cache infrastructure.

### 3.4 Cross-Investigation & Cross-Tenant Contamination
- **Threat**: One investigation leaving persistent cookies, cached credentials, local storage, or malware behind for the next task; or one tenant accessing another tenant's evidence.
- **ARGON Protection**:
  - Sandboxes are ephemeral: created per task and immediately destroyed (`--rm`) upon completion, failure, or timeout.
  - Root filesystem is mounted read-only (`--read-only`); temporary filesystems are memory-only (`tmpfs`) with `noexec,nodev,nosuid`.
  - Multi-tenant cryptographic isolation: database rows are encrypted under tenant-specific keys derived via `HKDF-SHA256`.

### 3.5 Evidence Tampering & Repudiation
- **Threat**: A rogue insider or compromised account altering forensic records, case notes, or audit trails.
- **ARGON Protection**:
  - Append-only cryptographic audit ledger with SHA-256 hash chaining (`hash_this = SHA-256(hash_prev || ...)`).
  - PostgreSQL database triggers prevent updates or deletes on audit tables.
  - Periodic HMAC-signed external anchor checkpoints detect any log truncation or tail-dropping.

---

## 4. What Project ARGON Does NOT Protect Against

Understanding the boundaries of protection is critical for operational security:

### 4.1 Pixel-Domain Steganography
- **Limitation**: While ARGON's media CDR pipeline transcodes images to lossy WebP/PNG, strips all EXIF/ICC metadata, and enforces strict dimension/pixel caps, it **cannot guarantee the elimination of pixel-domain steganography**.
- **Reason**: Alterations to the least-significant bits (LSB) of raw pixel RGB values or frequency-domain DCT coefficients can carry covert payloads without affecting visual appearance. Scrubbing pixel values to mathematically eliminate all potential covert channels would destroy visual fidelity.

### 4.2 Malicious Content Presented as Plain Text
- **Limitation**: ARGON protects against technical exploits, but **cannot prevent cognitive deception, social engineering, disinformation, or psychological harm**.
- **Reason**: Disarmed text delivered to the analyst will still contain the attacker's words: phishing URLs in plain text, fraudulent extortion claims, counterfeit cryptocurrency addresses, or disturbing narratives. Analysts must evaluate dark web content with professional skepticism.

### 4.3 Operator Infrastructure & Host Compromise
- **Limitation**: ARGON cannot protect the analyst if the **underlying host machine or server hypervisor is compromised**.
- **Reason**: If an attacker gains root or hypervisor access to the server hosting the ARGON API and Docker daemon, they can inspect memory, intercept encryption keys, mount container filesystems, or capture decrypted traffic. Physical and host-level OS hardening remain the operator's responsibility.

### 4.4 Global Tor Network Traffic Analysis & Sybil Attacks
- **Limitation**: ARGON relies on the Tor network for onion routing, but **cannot defeat global passive adversaries capable of end-to-end timing correlation**.
- **Reason**: If an advanced nation-state adversary monitors both the entry guard relay and the target hidden service rendezvous point simultaneously, statistical traffic analysis can correlate request timing to identify the originating IP.

### 4.5 Prompt Injection in Downstream LLM Consumers
- **Limitation**: While ARGON isolates the planner and validates tool calls with strict schemas, **adversarial page text can still influence LLM summarization content**.
- **Reason**: Untrusted text passed to an LLM for summarization can attempt to manipulate the tone, bias, or factual claims of the summary. ARGON mitigates this by enforcing citations and preventing tool execution, but semantic manipulation of summary text remains an open AI security challenge.

---

## 5. Known Residual Risks & Mitigations

| Residual Risk | Severity | Technical Context | Recommended Mitigation |
| :--- | :--- | :--- | :--- |
| **Linux Kernel 0-Day Container Escape** | HIGH | A kernel exploit allowing an unprivileged container process to break out to the host before container termination. | Deploy `GVisorBackend` (`runsc`) to virtualize the kernel interface, or migrate to hardware-assisted `FirecrackerBackend` microVMs. |
| **Malicious or Rogue Operator/Admin** | HIGH | An administrator with direct database/host access attempting to decrypt tenant records or delete databases. | Deploy external KMS with hardware security modules (HSM) and strict IAM policies; mirror audit checkpoints to immutable S3 Object Lock buckets. |
| **Tor ControlPort Hijacking** | MEDIUM | Unauthorized commands sent to Tor ControlPort to reconfigure routing or leak circuit information. | ControlPort is bound to `argon-control-net` (not sandbox-net), password-protected with salted SHA-1, and accepts only `AUTHENTICATE` and `SIGNAL NEWNYM`. |
| **Memory Pressure / DoS via Sandbox Flooding** | MEDIUM | Multiple concurrent complex page fetches exhausting host memory and CPU resources. | Strict Redis sliding-window launch limiters, container memory limits (512MB), process limits (64 pids), and 45s hard timeouts. |
| **Stale Known-Bad Abuse Hash Lists** | MEDIUM | Failure to detect known abusive material due to outdated or unconfigured hash lists. | Operator must regularly update `ARGON_HASHLIST_PATH` or integrate with a licensed automated hotline API; production reports DEGRADED if absent. |

---

*End of Project ARGON Threat Model.*
