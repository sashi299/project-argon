"""ARGON sandbox worker: fetch (via Tor) -> Content Disarm & Reconstruction -> inert JSON on stdout.

Runs inside the isolated sandbox (container with egress only to the tor-proxy). It never receives backend secrets.
Simulation flags (lab only, forbidden in production by backend config validation):
  ARGON_ALLOW_FIXTURES=1   -> fixture:// synthetic pages
  ARGON_LAB_SIMULATION=1   -> direct (non-Tor) httpx fetch of public clearnet URLs with SSRF guard
"""
import asyncio
import base64
import hashlib
import io
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone

import httpx
import nh3
from markdownify import markdownify as md
from PIL import Image, ImageDraw

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from media_cdr import MediaCDRProcessor            # noqa: E402
from url_guard import UrlRejected, validate_target_url   # noqa: E402

MAX_RAW_BYTES = 2_000_000
ALLOWED_TAGS = {
    "h1", "h2", "h3", "h4", "h5", "h6", "p", "br", "hr", "ul", "ol", "li", "strong", "em", "b", "i", "code", "pre",
    "blockquote", "table", "thead", "tbody", "tr", "th", "td", "div", "span", "a", "img",
}
DROP_WITH_CONTENT = {"script", "style", "iframe", "noscript", "template", "object", "embed", "svg", "math", "canvas", "applet", "frame", "frameset"}
TEXT_CONTENT_TYPES = ("text/html", "application/xhtml+xml", "text/plain")

# synthetic address used by fixtures (valid v3 onion syntax, obviously fake)
SYNTH_ONION = "syntheticfixtureaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"


def load_known_bad_hashes() -> set[str]:
    """Known-bad SHA-256 list from ARGON_HASHLIST_PATH (one 64-hex hash per line, '#' comments allowed).
    Empty by default: real lists (e.g. from a vetted hotline/industry programme) must be supplied by the operator."""
    path = os.getenv("ARGON_HASHLIST_PATH", "")
    hashes: set[str] = set()
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip().lower()
                if re.fullmatch(r"[0-9a-f]{64}", line):
                    hashes.add(line)
    return hashes


def is_tor_socks_available(proxy_str: str) -> bool:
    try:
        clean = proxy_str.replace("socks5h://", "").replace("socks5://", "").replace("http://", "")
        host, port_s = clean.rsplit(":", 1)
        with socket.create_connection((host, int(port_s)), timeout=1.5):
            return True
    except Exception:
        return False


def cdr_disarm_html(raw_html: str) -> str:
    """ALLOWLIST sanitiser (nh3/ammonia): only structural tags survive, ALL attributes are dropped, dangerous containers are
    removed together with their content; the result is converted to Markdown and angle brackets in text are escaped so even a
    naive Markdown->HTML renderer downstream cannot be handed live markup."""
    cleaned = nh3.clean(
        raw_html, tags=ALLOWED_TAGS - {"a", "img"}, attributes={}, strip_comments=True,
        clean_content_tags=DROP_WITH_CONTENT, link_rel=None,
    )
    text = md(cleaned, heading_style="ATX", strip=["a", "img"], escape_underscores=False, escape_asterisks=False)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text.replace("<", "&lt;").replace(">", "&gt;")


def extract_forensic_iocs(text: str) -> list[dict]:
    entities = []
    patterns = {
        "domain_onion": (r"\b[a-z2-7]{56}\.onion\b", 0.99),
        "wallet_btc": (r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b", 0.92),
        "wallet_xmr": (r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b", 0.94),
        "wallet_eth": (r"\b0x[a-fA-F0-9]{40}\b", 0.90),
        "sha256": (r"\b[a-fA-F0-9]{64}\b", 0.98),
        "email": (r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", 0.95),
        "ipv4": (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", 0.85),
        "cve": (r"\bCVE-\d{4}-\d{4,7}\b", 0.97),
        "handle_telegram": (r"(?:t\.me\/|@)([a-zA-Z0-9_]{5,32})\b", 0.88),
    }
    seen = set()
    for ioc_type, (regex, confidence) in patterns.items():
        for match in re.finditer(regex, text):
            val = match.group(0)
            if val not in seen:
                seen.add(val)
                entities.append({"type": ioc_type, "value": val, "confidence": confidence})
    return entities


def render_synthetic_browser_viewport(title: str, lines: list[str]) -> bytes:
    """Draws a 1280x720 'viewport' image (used for fixtures / lab fallback). Returns PNG bytes."""
    img = Image.new("RGB", (1280, 720), color=(15, 15, 18))
    draw = ImageDraw.Draw(img)
    draw.rectangle([(0, 0), (1280, 60)], fill=(24, 24, 27))
    draw.text((30, 20), f"ISOLATED VIEWPORT // {title.upper()[:70]}", fill=(244, 244, 245))
    draw.text((900, 20), "SIMULATED CONTENT - LAB MODE", fill=(250, 204, 21))
    draw.rectangle([(30, 80), (1250, 700)], fill=(20, 20, 24), outline=(39, 39, 42))
    draw.text((50, 105), title[:110], fill=(250, 204, 21))
    y = 150
    for line in lines[:18]:
        clean_line = line.strip()
        if clean_line:
            draw.text((50, y), clean_line[:120], fill=(212, 212, 216))
            y += 26
    draw.text((50, 665), "CONTENT DISARMED BY ARGON GATEWAY - NO REMOTE CODE DELIVERED TO CLIENT", fill=(113, 113, 122))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def disarm_screenshot(png_or_jpeg: bytes) -> tuple[str, str]:
    """Every screenshot (real or synthetic) passes through media CDR (re-encode to WebP). Returns (b64, mime) or ('','')."""
    res = MediaCDRProcessor.disarm_image(png_or_jpeg, output_format="WEBP")
    if res.get("status") != "DISARMED_OK":
        return "", ""
    return base64.b64encode(res["disarmed_bytes"]).decode("ascii"), "image/webp"


async def fetch_via_playwright(target_url: str, tor_proxy: str, task_id: str = "") -> dict:
    from playwright.async_api import async_playwright, TimeoutError as PlaywrightTimeoutError

    proxy_cfg = {"server": tor_proxy}
    # Per-task circuit isolation: distinct SOCKS credentials force Tor to assign separate circuits (FR-02)
    if task_id:
        proxy_cfg["username"] = f"task_{task_id}"
        proxy_cfg["password"] = f"iso_{task_id}"

    max_attempts = 2
    last_err = None

    for attempt in range(max_attempts):
        try:
            async with async_playwright() as p:
                browser = await p.firefox.launch(
                    headless=True,
                    proxy=proxy_cfg,
                    firefox_user_prefs={
                        "javascript.enabled": False,
                        "network.proxy.socks_remote_dns": True,
                        "media.peerconnection.enabled": False,
                        "webgl.disabled": True,
                        "privacy.resistFingerprinting": True,
                        "browser.cache.disk.enable": False,
                        "browser.cache.memory.enable": True,
                    },
                )
                context = await browser.new_context(
                    viewport={"width": 1280, "height": 800},
                    accept_downloads=False,
                    user_agent="Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
                )
                page = await context.new_page()
                try:
                    response = await page.goto(target_url, timeout=40000, wait_until="domcontentloaded")
                    status = response.status if response else 0
                    ctype = (response.headers.get("content-type", "") if response else "").split(";")[0].strip().lower()
                    if ctype and not ctype.startswith(TEXT_CONTENT_TYPES):
                        body = await response.body()
                        return {"status_code": status, "content_type": ctype, "html": None, "binary": body[:MAX_RAW_BYTES], "screenshot": None}
                    content = await page.content()
                    shot = await page.screenshot(type="png")
                    return {"status_code": status, "content_type": ctype or "text/html", "html": content[:MAX_RAW_BYTES], "binary": None, "screenshot": shot}
                finally:
                    await context.close()
                    await browser.close()
        except PlaywrightTimeoutError as exc:
            last_err = exc
            if attempt < max_attempts - 1:
                await asyncio.sleep(1.5 * (attempt + 1))
                continue
            raise TimeoutError(f"Navigation timed out after {max_attempts} attempts: {exc}")
        except Exception as exc:
            err_str = str(exc)
            last_err = exc
            if "PROXY_CONNECTION_REFUSED" in err_str:
                raise ConnectionError(f"TOR_GATEWAY_OFFLINE: {err_str}")
            if any(k in err_str for k in ("UNKNOWN_HOST", "CONNECTION_REFUSED", "NET_RESET", "504 Gateway")):
                if attempt < max_attempts - 1:
                    await asyncio.sleep(1.5 * (attempt + 1))
                    continue
                raise ConnectionRefusedError(f"ONION_UNREACHABLE: {err_str}")
            raise


def fixture_page(fixture_name: str) -> dict:
    html = f"""
    <html><head><title>ARGON SYNTHETIC FIXTURE - {fixture_name}</title></head><body>
      <h1>[SIMULATED] Dark Web Research Intel: {fixture_name}</h1>
      <p>This page is synthetic test data generated by ARGON. It is not a real hidden service.</p>
      <p>Contact broker at shadowleak@proton.me or via Telegram @dark_leak_sec.</p>
      <p>Escrow Monero address: 44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otRMVJM324nE4PguMohSu92ahnoMWdPtTE55A3s3PwbVsm31u36Lj</p>
      <p>Bitcoin backup wallet: bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq</p>
      <p>Mirror domain: {SYNTH_ONION}</p>
      <p>Database checksum: 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8</p>
      <p>Leak volume: 4.8 GB SQL dumps, company employee credentials.</p>
      <script>alert('SYNTHETIC_MALICIOUS_SCRIPT');</script>
    </body></html>"""
    lines = [
        f"Target: fixture://{fixture_name}", "[SIMULATED] Ransomware leak repository page",
        "Contact: shadowleak@proton.me | Telegram: @dark_leak_sec", f"Mirror: {SYNTH_ONION}",
        "SHA-256 digest: 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
    ]
    return {"status_code": 200, "content_type": "text/html", "html": html, "binary": None,
            "screenshot": render_synthetic_browser_viewport(f"Fixture: {fixture_name}", lines)}


async def fetch_lab_direct(target_url: str) -> dict:
    """LAB ONLY. Direct (non-Tor) fetch, SSRF-guarded, no redirects, size-capped."""
    url, _ = validate_target_url(target_url, allow_fixtures=False, resolve_dns=True)
    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        async with client.stream("GET", url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"}) as resp:
            ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
            data = b""
            async for chunk in resp.aiter_bytes():
                data += chunk
                if len(data) >= MAX_RAW_BYTES:
                    break
    if ctype and not ctype.startswith(TEXT_CONTENT_TYPES):
        return {"status_code": resp.status_code, "content_type": ctype, "html": None, "binary": data, "screenshot": None}
    text = data.decode("utf-8", errors="ignore")
    shot = render_synthetic_browser_viewport(f"Lab clearnet: {url}", text.splitlines()[:15])
    return {"status_code": resp.status_code, "content_type": ctype or "text/html", "html": text, "binary": None, "screenshot": shot}


def _err(task_id: str, status: str, error: str) -> dict:
    return {"task_id": task_id, "status": status, "error": error, "captured_at": datetime.now(timezone.utc).isoformat()}


async def run_sandbox_task(target_url: str, task_id: str) -> dict:
    tor_proxy = os.getenv("TOR_SOCKS_PROXY", "socks5://127.0.0.1:9050")
    allow_fixtures = os.getenv("ARGON_ALLOW_FIXTURES", "0") == "1"
    lab_sim = os.getenv("ARGON_LAB_SIMULATION", "0") == "1"

    try:   # defence in depth: the backend already validated, the sandbox re-validates
        norm_url, host = validate_target_url(target_url, allow_fixtures=allow_fixtures)
    except UrlRejected as exc:
        return _err(task_id, "REJECTED_TARGET", exc.code)

    try:
        simulated = False
        if host.startswith("fixture:"):
            fetched = fixture_page(host.split(":", 1)[1])
            fetch_method, simulated = "SYNTHETIC_LAB_FIXTURE", True
        elif is_tor_socks_available(tor_proxy):
            fetched = await fetch_via_playwright(norm_url, tor_proxy, task_id=task_id)
            fetch_method = "TOR_PLAYWRIGHT_FIREFOX_ISOLATED"
        elif lab_sim and not host.endswith(".onion"):
            fetched = await fetch_lab_direct(norm_url)
            fetch_method, simulated = "LAB_DIRECT_HTTPX_NO_TOR", True
        else:
            return _err(task_id, "TOR_GATEWAY_OFFLINE", f"Tor proxy {tor_proxy} is not reachable; refusing to fetch without Tor.")

        url_hash = hashlib.sha256(norm_url.encode("utf-8")).hexdigest()
        known_bad = load_known_bad_hashes()
        raw_bytes = fetched["binary"] if fetched["binary"] is not None else (fetched["html"] or "").encode("utf-8", errors="ignore")
        raw_hash = hashlib.sha256(raw_bytes).hexdigest()
        if raw_hash in known_bad:
            return {"task_id": task_id, "status": "QUARANTINED_ABUSE_HIT", "incident_triggered": True, "sha256": raw_hash,
                    "captured_at": datetime.now(timezone.utc).isoformat()}

        base = {"task_id": task_id, "fetch_method": fetch_method, "simulated": simulated, "http_status": fetched["status_code"],
                "url_hash": url_hash, "target_url": norm_url, "captured_at": datetime.now(timezone.utc).isoformat(),
                "cdr_mode": "ALLOWLIST_NH3_MARKDOWN", "content_type": fetched["content_type"]}

        if fetched["binary"] is not None:      # non-HTML payload: metadata only, nothing delivered
            meta = MediaCDRProcessor.inspect_and_filter_binary(fetched["binary"], os.path.basename(norm_url))
            if meta["sha256"] in known_bad:
                return {"task_id": task_id, "status": "QUARANTINED_ABUSE_HIT", "incident_triggered": True, "sha256": meta["sha256"],
                        "captured_at": base["captured_at"]}
            return {**base, "status": "NON_HTML_CONTENT_RECORDED", "sha256": meta["sha256"], "sanitized_markdown": "",
                    "entities": [], "screenshot_base64": None, "screenshot_mime": None, "binary_metadata": meta}

        sanitized_text = cdr_disarm_html(fetched["html"] or "")
        snapshot_hash = hashlib.sha256(sanitized_text.encode("utf-8")).hexdigest()
        entities = extract_forensic_iocs(sanitized_text)      # sanitised text ONLY - never raw hostile HTML
        shot_b64, shot_mime = disarm_screenshot(fetched["screenshot"]) if fetched["screenshot"] else ("", "")
        return {**base, "status": "SANITIZED_OK", "sha256": snapshot_hash, "raw_sha256": raw_hash,
                "sanitized_markdown": sanitized_text[:15000], "entities": entities,
                "screenshot_base64": shot_b64 or None, "screenshot_mime": shot_mime or None}
    except (TimeoutError, asyncio.TimeoutError) as exc:
        return _err(task_id, "TIMEOUT", f"Target fetch timed out: {str(exc)[:300]}")
    except ConnectionError as exc:
        if "TOR_GATEWAY_OFFLINE" in str(exc):
            return _err(task_id, "TOR_GATEWAY_OFFLINE", str(exc)[:300])
        return _err(task_id, "ONION_UNREACHABLE", str(exc)[:300])
    except ConnectionRefusedError as exc:
        return _err(task_id, "ONION_UNREACHABLE", f"Hidden service refused connection: {str(exc)[:300]}")
    except Exception as exc:
        err_msg = str(exc)
        if "TIMEOUT" in type(exc).__name__.upper() or "timed out" in err_msg.lower():
            return _err(task_id, "TIMEOUT", err_msg[:300])
        if "PROXY" in err_msg.upper():
            return _err(task_id, "TOR_GATEWAY_OFFLINE", err_msg[:300])
        if any(k in err_msg.upper() for k in ("UNREACHABLE", "UNKNOWN_HOST", "REFUSED")):
            return _err(task_id, "ONION_UNREACHABLE", err_msg[:300])
        return _err(task_id, "FAILED", f"{type(exc).__name__}: {str(exc)[:300]}")


if __name__ == "__main__":
    url_arg = sys.argv[1] if len(sys.argv) > 1 else "fixture://ransomware_leak_site"
    t_id = sys.argv[2] if len(sys.argv) > 2 else "task-local-001"
    print(json.dumps(asyncio.run(run_sandbox_task(url_arg, t_id))))
