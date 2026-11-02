# Tor Egress, Network Isolation, and Circuit Governance (v3.1)

Project ARGON routes all investigative hidden-service requests through an isolated Tor gateway (`tor-proxy`).
Analysts investigate hidden-service targets without exposing their local network or clearnet IP.

---

## 1. Reference Topology & Network Boundaries

```
[ argon-api ] ──(argon-control-net: internal)──> [ tor-proxy:9051 (ControlPort) ]
      │                                                     │
      │ (Task Dispatch via Runner)                          │
      ▼                                                     │
[ Sandbox Container ] ──(argon-sandbox-net: internal)───────┤ (SOCKS 9050)
                                                            ▼
                                                   [ argon-egress ]
                                                            │
                                                            ▼ (Tor Network)
                                             [ Relays / Hidden Services ]
```

### Production Network Segmentation
1. **`argon-control-net` (`internal: true`)**: Dedicated internal bridge shared strictly between `argon-api` and `tor-proxy`. Used exclusively for circuit rotation (`AUTHENTICATE` + `SIGNAL NEWNYM`). Untrusted sandbox containers are NEVER attached here.
2. **`argon-sandbox-net` (`internal: true`)**: Dedicated internal bridge connecting disposable sandbox workers to `tor-proxy:9050` (SOCKS proxy). Contains zero routes to the database, Redis, API, or ControlPort.
3. **`argon-egress`**: Attached strictly to `tor-proxy` for communicating with external Tor directory authorities and relays.
4. **`argon-backend-net` (`internal: true`)**: Connects `argon-api`, `argon-db`, and `argon-redis`. Completely separated from `tor-proxy` and sandboxes.

### Host Port Publishing Limitations on Internal Networks
In Docker, configuring a bridge network with `internal: true` inserts iptables `DROP` rules preventing all ingress and egress through non-internal interfaces. Consequently, publishing ports to the host (`ports: - "127.0.0.1:9051:9051"`) on containers attached to `internal: true` networks does not establish host routing and silently fails or drops packets.

**Architectural Choice**:
Production deliberately avoids attaching `tor-proxy` or `argon-control-net` to a non-internal host-bridge:
- Exposing `ControlPort` on host loopback violates least-privilege by allowing arbitrary unauthenticated host processes to manipulate circuits.
- Circuit rotation is conducted container-to-container across `argon-control-net`.
- For operator troubleshooting or out-of-band circuit debugging, operators use:
  1. `docker exec -it argon-api python -c "from sandbox_bridge import rotate_tor_circuits; print(rotate_tor_circuits())"`
  2. `docker exec -it argon-tor-proxy nc 127.0.0.1 9051`
  3. An ephemeral administrative sidecar container attached to `argon-control-net`.

---

## 2. Per-Task Circuit Isolation (`IsolateSOCKSAuth`)

To prevent cross-investigation correlation and ensure two research tasks never share a Tor circuit:
1. `tor-proxy/torrc.template` enables `SocksPort 0.0.0.0:9050 IsolateSOCKSAuth`.
2. In `sandbox/cdr_worker.py:fetch_via_playwright()`, Playwright configures proxy credentials using the current task identifier:
   ```python
   proxy_cfg = {
       "server": tor_proxy,
       "username": f"task_{task_id}",
       "password": f"iso_{task_id}",
   }
   ```
3. Tor treats distinct SOCKS credentials as separate client identities, allocating unshared Tor circuits and exit relays for each task.

---

## 3. Remote DNS & Leak Prevention

DNS leakage from an analyst sandbox to local or ISP resolvers can compromise operational security. ARGON prevents this across three layers:
1. **Firefox Profile Configuration**:
   ```python
   firefox_user_prefs = {
       "network.proxy.socks_remote_dns": True,
       "privacy.resistFingerprinting": True,
       "media.peerconnection.enabled": False,  # WebRTC leak protection
       "webgl.disabled": True,
   }
   ```
2. **Tor `SafeSocks 1`**: Instructs Tor to reject SOCKS connections where the client attempts to resolve DNS locally rather than passing hostnames to Tor.
3. **Backend `url_guard`**: In production and sandbox execution, `resolve_dns=False` is enforced for `.onion` hostnames. Hostname resolution occurs only through Tor's rendezvous directory and remote exit relays.

---

## 4. Circuit Rotation (`Session Burn`)

When an analyst initiates a Session Burn (`/v1/session/burn`), the system terminates running sandboxes and rotates the Tor circuit:
1. `rotate_tor_circuits()` in `backend/sandbox_bridge.py` opens an authenticated connection to `TOR_CONTROL_HOST:TOR_CONTROL_PORT` (default `127.0.0.1:9051`).
2. Protocol handshake:
   ```
   AUTHENTICATE "<TOR_CONTROL_PASSWORD>"
   SIGNAL NEWNYM
   QUIT
   ```
3. Returns `(True, "NEWNYM_SENT")` upon receiving `250 OK`. If the control port is not configured, down, or rejects authentication, it returns a descriptive error code (`TOR_CONTROL_NOT_CONFIGURED`, `TOR_CONTROL_REJECTED`, or `TOR_CONTROL_UNREACHABLE`).

---

## 5. Error Taxonomy & Retries

All sandbox and network errors map to structured status codes:

| Error Code | Trigger Condition | System Behavior |
|---|---|---|
| `TOR_GATEWAY_OFFLINE` | SOCKS proxy port unreachable or proxy connection refused | Fails closed; refuses to fetch; prompts operator to start tor-proxy |
| `ONION_UNREACHABLE` | Hidden service descriptor not found, connection reset, or 504 | Retries with exponential backoff; surfaces clear message to analyst |
| `TIMEOUT` | Navigation or render exceeded timeout limit (40s Playwright / 55s backend) | Kills sandbox process/container; reports timeout to analyst |
| `REJECTED_TARGET` | URL malformed, scheme not allowed, internal IP, or policy denial | Blocked before network dispatch; recorded in audit ledger |
| `QUARANTINED_ABUSE_HIT` | Content SHA-256 matches operator-supplied known-bad hash list | Content discarded immediately; incident row created and sealed |

---

## 6. Benign Self-Hosted Onion Test Profile

To test the real Tor path without connecting to untrusted third-party hidden services, `docker-compose.yml` defines a `test-onion` profile:
```bash
docker compose --profile test-onion up -d test-onion-service
```
This runs a private Tor daemon that generates an ephemeral hidden service backed by a static benign Nginx webpage. The generated `.onion` hostname is written to `test-onion-data/hostname`, allowing automated end-to-end tests to verify Tor routing, CDR disarm, and sanitization safely.

---

## 7. Verification Status & Known Limitations

- **Verified via Automated Tests**:
  - `tests/test_tor_hardening.py`: Error taxonomy, offline gateway fail-closed behavior, `IsolateSOCKSAuth` credential separation, remote DNS canary, ControlPort loopback isolation, and `rotate_tor_circuits()` handshake verified and passing.
  - `tests/test_egress_topology.py`: Compose network isolation and torrc policies verified.
- **Marked `@pytest.mark.tor`**: Live Tor fetch tests are guarded and skipped when Tor daemon is offline.
- **Unverified on Current Machine**: Live Tor circuit rotation against check.torproject.org and Docker container network isolation could not be run live on this host due to absence of Docker daemon and Tor service.
