"""Test environment. Runs BEFORE any backend module is imported (env vars are read at import time)."""
import os
import sys
import tempfile
from pathlib import Path

import pyotp
from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT / "backend", ROOT / "sandbox"):
    sys.path.insert(0, str(p))

_tmp = tempfile.mkdtemp(prefix="argon-test-")
TEST_TOTP = pyotp.random_base32()
ANALYST_PW, ADMIN_PW = "Analyst-Test-Pass-2026!", "Admin-Test-Pass-2026!"
HASHLIST = Path(_tmp) / "bad_hashes.txt"
HASHLIST.write_text("# test list\n")

_existing_db = os.environ.get("DATABASE_URL")
if not _existing_db:
    _default_db = f"sqlite:///{_tmp}/test.db"
else:
    _default_db = _existing_db

os.environ.update({
    "ARGON_ENV": "test", "DATABASE_URL": _default_db,
    "ARGON_JWT_SECRET": "x" * 48, "ARGON_AUDIT_KEY": "y" * 48, "ARGON_DATA_KEY": Fernet.generate_key().decode(),
    "ARGON_SEED_DEMO": "1", "ARGON_DEMO_TENANT": "ten-test-01", "ARGON_DEMO_ANALYST_PASSWORD": ANALYST_PW,
    "ARGON_DEMO_ADMIN_PASSWORD": ADMIN_PW, "ARGON_DEMO_TOTP_SECRET": TEST_TOTP,
    "ARGON_ALLOW_FIXTURES": "1", "SANDBOX_BACKEND": "local", "ARGON_HASHLIST_PATH": str(HASHLIST),
    "RATE_LIMIT_RPM": "100000", "ARGON_SANDBOX_LAUNCHES_PER_MIN": "1000",
})

import pytest                                  # noqa: E402
from fastapi.testclient import TestClient      # noqa: E402


def pytest_addoption(parser):
    parser.addoption(
        "--postgres",
        action="store",
        nargs="?",
        const=os.getenv("DATABASE_URL", "postgresql+psycopg2://argon:argon_dev_pass@localhost:5432/argon_osint"),
        default=None,
        help="Run tests against PostgreSQL. Optionally specify connection string.",
    )


def pytest_configure(config):
    config.addinivalue_line("markers", "tor: mark test as requiring a running Tor daemon/proxy")
    config.addinivalue_line("markers", "docker: mark test as requiring a running Docker daemon")
    config.addinivalue_line("markers", "redis: mark test as requiring a running Redis instance")
    pg_url = config.getoption("--postgres")
    if pg_url:
        os.environ["DATABASE_URL"] = pg_url


def is_postgres() -> bool:
    return os.environ.get("DATABASE_URL", "").startswith("postgresql")


def is_tor_online() -> bool:
    import socket
    proxy = os.getenv("TOR_SOCKS_PROXY", "127.0.0.1:9050").replace("socks5://", "").replace("socks5h://", "").replace("http://", "")
    try:
        host, port = proxy.rsplit(":", 1)
        with socket.create_connection((host, int(port)), timeout=1.0):
            return True
    except Exception:
        return False


@pytest.fixture(scope="session")
def client():
    from main import app
    return TestClient(app)


def _login(client, email, password):
    r = client.post("/v1/auth/login", json={"email": email, "password": password, "totp_code": pyotp.TOTP(TEST_TOTP).now()})
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture(scope="session")
def analyst_headers(client):
    return {"Authorization": f"Bearer {_login(client, 'analyst@org.local', ANALYST_PW)['access_token']}"}


@pytest.fixture(scope="session")
def admin_headers(client):
    return {"Authorization": f"Bearer {_login(client, 'admin@org.local', ADMIN_PW)['access_token']}"}


@pytest.fixture(scope="session")
def other_tenant_headers(client):
    """A second tenant's analyst, used for isolation tests."""
    from database import SessionLocal, create_tenant, create_user
    from auth import create_access_token
    with SessionLocal() as db:
        create_tenant(db, "ten-other-02", "Other Tenant")
        create_user(db, "usr-other-01", "ten-other-02", "other@org.local", "analyst", "Other-Test-Pass-2026!", TEST_TOTP)
    return {"Authorization": f"Bearer {create_access_token('usr-other-01', 'analyst', 'ten-other-02')}"}
