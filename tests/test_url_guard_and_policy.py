import pytest
from url_guard import validate_target_url, UrlRejected
from security_policy import evaluate_query_policy as ev, validate_allowlist_entry

V3 = "a" * 56 + ".onion"


@pytest.mark.parametrize("url,code", [
    ("http://127.0.0.1/", "PRIVATE_ADDRESS_BLOCKED"), ("http://169.254.169.254/latest/meta-data/", "PRIVATE_ADDRESS_BLOCKED"),
    ("http://10.0.0.5/", "PRIVATE_ADDRESS_BLOCKED"), ("http://[::1]/", "PRIVATE_ADDRESS_BLOCKED"),
    ("http://[::ffff:127.0.0.1]/", "PRIVATE_ADDRESS_BLOCKED"), ("http://2130706433/", "INTERNAL_HOST_BLOCKED"),
    ("http://localhost/", "INTERNAL_HOST_BLOCKED"), ("http://db.internal/", "INTERNAL_HOST_BLOCKED"),
    ("file:///etc/passwd", "SCHEME_NOT_ALLOWED"), ("ftp://example.com/", "SCHEME_NOT_ALLOWED"),
    ("https://user:pw@example.com/", "USERINFO_NOT_ALLOWED"), ("https://example.com:22/", "PORT_NOT_ALLOWED"),
    ("http://short.onion/", "INVALID_ONION_ADDRESS"), ("https://exa mple.com", "MALFORMED_URL"),
])
def test_ssrf_and_malformed_targets_rejected(url, code):
    with pytest.raises(UrlRejected) as e:
        validate_target_url(url, allow_fixtures=True)
    assert e.value.code == code


def test_valid_targets():
    assert validate_target_url(V3)[1] == V3
    assert validate_target_url("https://check.torproject.org/")[1] == "check.torproject.org"
    assert validate_target_url("fixture://abc_1", allow_fixtures=True)[1] == "fixture:abc_1"
    with pytest.raises(UrlRejected):
        validate_target_url("fixture://abc", allow_fixtures=False)


def test_allowlist_is_exact_host_not_substring():
    """Regression: v3.0 used `domain in url`, so any URL mentioning the allowlisted host passed."""
    assert ev("x", "long purpose text", "CURATED", "https://check.torproject.org/")[0] is True
    assert ev("x", "long purpose text", "CURATED", "https://evil.example/?u=check.torproject.org")[0] is False
    assert ev("x", "long purpose text", "CURATED", "https://check.torproject.org.evil.example/")[0] is False


def test_curated_mode_not_bypassed_by_fixture_substring():
    assert ev("x", "long purpose text", "CURATED", "https://evil.example/fixture://x")[0] is False


def test_tenant_allowlist_and_wildcards():
    pol = {"domain_allowlist": ["*.example.org", "exact.example.com"], "blocked_categories": [], "max_pages": 5}
    assert ev("x", "long purpose text", "CURATED", "https://a.example.org/", pol)[0]
    assert ev("x", "long purpose text", "CURATED", "https://exact.example.com/", pol)[0]
    assert not ev("x", "long purpose text", "CURATED", "https://example.org.evil.io/", pol)[0]
    assert not validate_allowlist_entry("*.onion") and not validate_allowlist_entry("*.com") and validate_allowlist_entry("*.example.org")


def test_category_filter_has_word_boundaries():
    assert ev("analyse child process injection in malware", "long purpose text", "INVESTIGATOR", None)[0] is True   # was a false positive
    assert ev("Buy illicit fentanyl contraband", "long purpose text", "CURATED", "fixture://t")[1].startswith("DENIED_CATEGORY_VIOLATION")
    assert ev("hire hitmen", "long purpose text", "INVESTIGATOR", None)[0] is False
    assert ev("c\u200bsam", "long purpose text", "INVESTIGATOR", None)[0] is False      # zero-width obfuscation


def test_investigator_mode_blocks_private_targets_and_dataset_mode_unsupported():
    assert not ev("x", "long purpose text", "INVESTIGATOR", "http://127.0.0.1:8000/")[0]
    assert ev("x", "long purpose text", "DATASET_API", None)[1] == "DENIED_MODE_NOT_SUPPORTED"


def test_url_guard_copies_identical():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    assert (root / "backend/url_guard.py").read_bytes() == (root / "sandbox/url_guard.py").read_bytes()
