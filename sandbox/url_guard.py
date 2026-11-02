"""Target URL validation / SSRF guard.  NOTE: identical copy lives in sandbox/url_guard.py
(a test asserts both files are byte-identical).  Defence-in-depth: backend policy AND sandbox worker both call it.
"""
import ipaddress
import re
import socket
from urllib.parse import urlsplit

ONION_V3 = re.compile(r"^[a-z2-7]{56}\.onion$")
FIXTURE_NAME = re.compile(r"^[a-z0-9_\-]{1,64}$")
ALLOWED_PORTS = {80, 443, 8080, 8443}
BLOCKED_SUFFIXES = (".local", ".internal", ".localdomain", ".lan", ".home", ".corp", ".intranet")
NUMERIC_HOST = re.compile(r"^[0-9a-fx.:]+$", re.I)  # decimal/hex/octal tricks like 2130706433, 0x7f.1


class UrlRejected(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _is_global_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return bool(ip.is_global and not ip.is_multicast)


def validate_target_url(url: str, allow_fixtures: bool = False, resolve_dns: bool = False) -> tuple[str, str]:
    """Return (normalised_url, hostname). Raises UrlRejected(code) on anything unsafe.

    resolve_dns=True is only for the *direct* lab path; in production DNS is resolved by Tor (remote DNS),
    resolving locally would both leak the query and be unnecessary.
    """
    if not isinstance(url, str) or not url.strip():
        raise UrlRejected("EMPTY_URL")
    url = url.strip()
    if len(url) > 2048 or re.search(r"[\s\x00-\x1f\x7f]", url):
        raise UrlRejected("MALFORMED_URL")

    if url.lower().startswith("fixture://"):
        if not allow_fixtures:
            raise UrlRejected("FIXTURES_DISABLED")
        name = url[len("fixture://"):].lower()
        if not FIXTURE_NAME.match(name):
            raise UrlRejected("INVALID_FIXTURE_NAME")
        return f"fixture://{name}", f"fixture:{name}"

    if "://" not in url:
        bare_host = url.split("/", 1)[0].split(":", 1)[0].lower()
        url = ("http://" if bare_host.endswith(".onion") else "https://") + url

    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise UrlRejected("MALFORMED_URL")
    if parts.scheme not in ("http", "https"):
        raise UrlRejected("SCHEME_NOT_ALLOWED")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise UrlRejected("USERINFO_NOT_ALLOWED")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise UrlRejected("MISSING_HOST")
    if port is not None and port not in ALLOWED_PORTS:
        raise UrlRejected("PORT_NOT_ALLOWED")

    if host.endswith(".onion"):
        if not ONION_V3.match(host):
            raise UrlRejected("INVALID_ONION_ADDRESS")
        return url, host

    if host == "localhost" or host.endswith(BLOCKED_SUFFIXES) or "." not in host and ":" not in host:
        raise UrlRejected("INTERNAL_HOST_BLOCKED")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
        if NUMERIC_HOST.match(host):
            raise UrlRejected("NUMERIC_HOST_BLOCKED")
    if ip is not None and not _is_global_ip(ip):
        raise UrlRejected("PRIVATE_ADDRESS_BLOCKED")

    if resolve_dns and ip is None:
        try:
            infos = socket.getaddrinfo(host, port or (443 if parts.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
        except socket.gaierror:
            raise UrlRejected("DNS_RESOLUTION_FAILED")
        for info in infos:
            if not _is_global_ip(ipaddress.ip_address(info[4][0])):
                raise UrlRejected("PRIVATE_ADDRESS_BLOCKED")
    return url, host
