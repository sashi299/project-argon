"""Pre-fetch policy engine (FR-03). Runs BEFORE any sandbox is started.

What this is: a deterministic baseline (word-boundary pattern filter + exact-host allowlist + SSRF guard).
What this is NOT: a trained content classifier. Production use needs an ML classifier, human review queues
and legal sign-off (see docs/IMPLEMENTATION_STATUS.md).
"""
import json
import os
import re
import unicodedata
from typing import Any, Dict, Optional

import config
from url_guard import UrlRejected, validate_target_url

# category -> regex (word-boundary based; substring matching caused false positives like "child process")
PROHIBITED_PATTERNS: Dict[str, re.Pattern] = {
    "CSAM": re.compile(r"\bcsam\b|\bchild\s+(sexual|abuse|porn\w*|exploitation)\b", re.I),
    "VIOLENCE_FOR_HIRE": re.compile(r"\bhit\s?m[ae]n\b|\bassassinat\w*|\bcontract\s+kill\w*|\bhire\b.{0,20}\b(killer|assassin)s?\b", re.I),
    "WEAPONS_PURCHASE": re.compile(r"\b(buy|purchase|order|acquire|sell)\w*\b.{0,40}\b(firearms?|guns?|rifles?|explosives?|weapons?)\b", re.I),
    "NARCOTICS_PURCHASE": re.compile(r"\b(buy|purchase|order|acquire)\w*\b.{0,40}\b(fentanyl|heroin|cocaine|methamphetamine|meth)\b", re.I),
    "EXPLOIT_PURCHASE": re.compile(r"\b(buy|purchase|order|acquire)\w*\b.{0,40}\b(zero[\s\-]?day|exploit kits?|ransomware[\s\-]as[\s\-]a[\s\-]service|botnet)\b", re.I),
}

BASELINE_CURATED_HOSTS = {"check.torproject.org"}
VALID_HOST_ENTRY = re.compile(r"^(\*\.)?([a-z0-9\-]+\.)+[a-z0-9\-]+$")


def _normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "")
    text = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]", "", text)  # zero-width / bidi tricks
    return re.sub(r"\s+", " ", text).lower()


def classify_text(*chunks: str) -> Optional[str]:
    lowered = _normalize(" ".join(c for c in chunks if c))
    for category, pattern in PROHIBITED_PATTERNS.items():
        if pattern.search(lowered):
            return category
    return None


def validate_allowlist_entry(entry: str) -> bool:
    """Admin-supplied allowlist entries: exact host, '*.example.com', or fixture://* (dev only). TLD-wide wildcards rejected."""
    entry = entry.strip().lower()
    if entry == "fixture://*":
        return config.allow_fixtures()
    if not VALID_HOST_ENTRY.match(entry):
        return False
    if entry.startswith("*."):
        return entry[2:].count(".") >= 1  # "*.onion" / "*.com" would defeat curated mode
    return True


def _host_matches(host: str, entry: str) -> bool:
    entry = entry.strip().lower()
    if entry.startswith("*."):
        suffix = entry[1:]  # ".example.com"
        return host.endswith(suffix) and host != entry[2:]
    return host == entry


def default_tenant_policy() -> Dict[str, Any]:
    return {"allowed_categories": [], "blocked_categories": [], "domain_allowlist": [], "max_pages": 5, "media_allowed": False, "version": 0}


def policy_row_to_dict(row) -> Dict[str, Any]:
    if row is None:
        return default_tenant_policy()
    return {
        "allowed_categories": json.loads(row.allowed_categories or "[]"),
        "blocked_categories": json.loads(row.blocked_categories or "[]"),
        "domain_allowlist": json.loads(row.domain_allowlist or "[]"),
        "max_pages": row.max_pages or 5,
        "media_allowed": bool(row.media_allowed),
        "version": row.version or 1,
    }


def evaluate_query_policy(
    query_text: str,
    purpose: str,
    mode: str,
    target_url: str | None,
    tenant_policy: Optional[Dict[str, Any]] = None,
) -> tuple[bool, str]:
    """Return (allowed, reason_code). Pure function: no I/O except reading env config."""
    tenant_policy = tenant_policy or default_tenant_policy()

    category = classify_text(query_text, purpose, target_url or "")
    if category:
        return False, f"DENIED_CATEGORY_VIOLATION:{category}"
    for blocked in tenant_policy.get("blocked_categories", []):
        if blocked.upper() in PROHIBITED_PATTERNS and PROHIBITED_PATTERNS[blocked.upper()].search(_normalize(f"{query_text} {purpose}")):
            return False, f"DENIED_CATEGORY_VIOLATION:{blocked.upper()}"

    if mode == "DATASET_API":
        return False, "DENIED_MODE_NOT_SUPPORTED"

    if not target_url:
        return True, "ALLOWED_POLICY_PASS"

    try:
        _, host = validate_target_url(target_url, allow_fixtures=config.allow_fixtures())
    except UrlRejected as exc:
        return False, f"DENIED_INVALID_TARGET:{exc.code}"

    tenant_entries = [e for e in tenant_policy.get("domain_allowlist", []) if isinstance(e, str)]
    env_entries = [e for e in os.getenv("ARGON_CURATED_ALLOWLIST", "").split(",") if e.strip()]

    if host.startswith("fixture:"):
        fixture_ok = config.allow_fixtures() and (mode in ("CURATED", "INVESTIGATOR"))
        return (True, "ALLOWED_POLICY_PASS") if fixture_ok else (False, "DENIED_FIXTURES_DISABLED")

    if mode == "CURATED":
        allowed_entries = list(BASELINE_CURATED_HOSTS) + env_entries + tenant_entries
        if not any(_host_matches(host, e) for e in allowed_entries):
            return False, "DENIED_OUTSIDE_CURATED_ALLOWLIST"
    elif mode == "INVESTIGATOR" and tenant_entries:
        # An organisation that defined an allowlist wants INVESTIGATOR scoped to it as well.
        if not any(_host_matches(host, e) for e in tenant_entries + env_entries + list(BASELINE_CURATED_HOSTS)):
            return False, "DENIED_OUTSIDE_TENANT_SCOPE"

    return True, "ALLOWED_POLICY_PASS"
