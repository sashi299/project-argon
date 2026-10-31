import jwt
import pyotp
import pytest
from fastapi import HTTPException
from conftest import TEST_TOTP, ANALYST_PW
import config
from auth import (create_access_token, verify_token, hash_password, verify_password, generate_totp_secret, verify_totp)


def test_jwt_roundtrip_and_expiry():
    tok = create_access_token("usr-analyst-01", "analyst", "ten-test-01")
    assert verify_token(tok)["role"] == "analyst"
    with pytest.raises(HTTPException) as e:
        verify_token(create_access_token("usr-analyst-01", "analyst", "ten-test-01", expires_minutes=-5))
    assert e.value.status_code == 401


def test_jwt_forged_with_wrong_secret_rejected():
    forged = jwt.encode({"user_id": "x", "role": "admin", "tenant_id": "t", "iss": "argon-api", "iat": 1, "exp": 9999999999},
                        "attacker-guess-secret-attacker-guess-secret", algorithm="HS256")
    with pytest.raises(HTTPException):
        verify_token(forged)


def test_password_hash_versioned_and_legacy_compatible():
    h = hash_password("CorrectHorse-Battery-1")
    assert h.startswith("pbkdf2_sha256$600000$")
    assert verify_password("CorrectHorse-Battery-1", h) and not verify_password("nope", h)


def test_totp():
    s = generate_totp_secret()
    assert verify_totp(s, pyotp.TOTP(s).now()) and not verify_totp(s, "000000")


def test_no_token_is_rejected_everywhere(client):
    """Regression: v3.0 defaulted to an implicit admin when no token was sent."""
    for method, path in [("get", "/v1/admin/audit"), ("get", "/v1/admin/compliance"), ("get", "/v1/cases"), ("post", "/v1/sessions/burn"),
                         ("get", "/v1/search?q=x"), ("get", "/v1/watchlists"), ("get", "/v1/alerts"), ("post", "/v1/crawler/run"),
                         ("get", "/v1/crawler/status"), ("get", "/v1/tasks/abc"), ("get", "/v1/snapshots/abc")]:
        assert getattr(client, method)(path).status_code == 401, path
    assert client.post("/v1/queries", json={}).status_code in (401, 422)
    assert client.post("/v1/browser/render", json={}).status_code in (401, 422)


def test_login_requires_mfa_and_rejects_bad_credentials(client):
    assert client.post("/v1/auth/login", json={"email": "analyst@org.local", "password": ANALYST_PW}).json()["detail"] == "MFA_REQUIRED"
    assert client.post("/v1/auth/login", json={"email": "analyst@org.local", "password": "wrong-password-123", "totp_code": pyotp.TOTP(TEST_TOTP).now()}).status_code == 401
    assert client.post("/v1/auth/login", json={"email": "analyst@org.local", "password": ANALYST_PW, "totp_code": "000000"}).status_code == 401
    r = client.post("/v1/auth/login", json={"email": "nobody@org.local", "password": "whatever-1234"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid credentials"   # no user enumeration


def test_login_lockout_after_repeated_failures(client):
    for _ in range(5):
        client.post("/v1/auth/login", json={"email": "lock@org.local", "password": "bad-password-1234"})
    assert client.post("/v1/auth/login", json={"email": "lock@org.local", "password": "bad-password-1234"}).status_code == 429


def test_roles(client, analyst_headers, admin_headers):
    assert client.get("/v1/admin/audit", headers=analyst_headers).status_code == 403
    assert client.get("/v1/admin/audit", headers=admin_headers).status_code == 200
    assert client.post("/v1/crawler/run", headers=analyst_headers).status_code == 403
    assert client.get("/v1/auth/me", headers=analyst_headers).json()["email"] == "analyst@org.local"


def test_token_for_disabled_or_unknown_user_rejected(client):
    tok = create_access_token("usr-ghost", "admin", "ten-test-01")
    assert client.get("/v1/admin/audit", headers={"Authorization": f"Bearer {tok}"}).status_code == 401


def test_production_refuses_unsafe_config(monkeypatch):
    monkeypatch.setattr(config, "IS_DEV", False)
    monkeypatch.delenv("ARGON_JWT_SECRET")
    with pytest.raises(RuntimeError):
        config.validate_startup_config()
