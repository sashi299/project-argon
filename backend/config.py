"""Central runtime configuration and fail-closed startup validation (ARGON v3.1).

ARGON_ENV = production (default) | dev | test
In production every secret MUST be supplied via environment; the process refuses to start otherwise.
"""
import os
import secrets
import logging
from pathlib import Path

log = logging.getLogger("argon.config")


def _load_dotenv() -> None:
    search_dirs = [Path.cwd(), Path.cwd().parent, Path(__file__).resolve().parent, Path(__file__).resolve().parent.parent]
    for d in search_dirs:
        env_file = d / ".env"
        if env_file.is_file():
            try:
                with open(env_file, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            k, v = line.split("=", 1)
                            k, v = k.strip(), v.strip()
                            if k and k not in os.environ:
                                os.environ[k] = v.strip("'\"")
                break
            except Exception:
                pass


_load_dotenv()

ENV = os.getenv("ARGON_ENV", "production").strip().lower()
IS_DEV = ENV in ("dev", "development", "test")

DEV_AUDIT_KEY = "argon-dev-audit-key-NOT-FOR-PRODUCTION"
_EPHEMERAL_JWT_SECRET: str | None = None


def jwt_secret() -> str:
    """JWT signing secret. Required (>=32 chars) in production; ephemeral random key in dev/test."""
    global _EPHEMERAL_JWT_SECRET
    val = os.getenv("ARGON_JWT_SECRET", "")
    if val:
        if len(val) < 32:
            raise RuntimeError("ARGON_JWT_SECRET must be at least 32 characters")
        return val
    if not IS_DEV:
        raise RuntimeError("ARGON_JWT_SECRET is required when ARGON_ENV=production")
    if _EPHEMERAL_JWT_SECRET is None:
        _EPHEMERAL_JWT_SECRET = secrets.token_urlsafe(48)
        log.warning("ARGON_JWT_SECRET not set: using an ephemeral dev secret (tokens die on restart)")
    return _EPHEMERAL_JWT_SECRET


def audit_hmac_key() -> bytes:
    """Key used to sign audit checkpoints and evidence timestamp tokens."""
    try:
        from kms import get_key_provider
        val = get_key_provider().get_audit_key()
    except Exception:
        val = os.getenv("ARGON_AUDIT_KEY", "")
    if val:
        if len(val) < 32:
            raise RuntimeError("ARGON_AUDIT_KEY must be at least 32 characters")
        return val.encode()
    if not IS_DEV:
        raise RuntimeError("ARGON_AUDIT_KEY is required when ARGON_ENV=production")
    return DEV_AUDIT_KEY.encode()


def allow_fixtures() -> bool:
    """fixture:// synthetic targets are for lab/demo use only."""
    return os.getenv("ARGON_ALLOW_FIXTURES", "1" if IS_DEV else "0") == "1"


def validate_startup_config() -> None:
    """Called once at import of main. Raises RuntimeError on unsafe production configuration."""
    jwt_secret()
    audit_hmac_key()
    if not IS_DEV:
        if not (os.getenv("ARGON_DATA_KEY") or os.getenv("ARGON_DATA_KEYS")):
            raise RuntimeError("ARGON_DATA_KEY (Fernet key) is required when ARGON_ENV=production")
        if os.getenv("ARGON_SEED_DEMO") == "1":
            raise RuntimeError("ARGON_SEED_DEMO=1 is not allowed when ARGON_ENV=production")
        if os.getenv("ARGON_ALLOW_FIXTURES") == "1":
            raise RuntimeError("ARGON_ALLOW_FIXTURES=1 is not allowed when ARGON_ENV=production")
        if os.getenv("ARGON_LAB_SIMULATION") == "1":
            raise RuntimeError("ARGON_LAB_SIMULATION=1 is not allowed when ARGON_ENV=production")
        if not os.getenv("REDIS_URL"):
            raise RuntimeError("REDIS_URL is required when ARGON_ENV=production (fail-closed rate limiting)")
        sandbox_backend = os.getenv("SANDBOX_BACKEND", "").lower().strip()
        if sandbox_backend in ("docker", "gvisor") and not os.getenv("ARGON_SANDBOX_RUNNER_URL"):
            raise RuntimeError(
                "SANDBOX_RUNNER_UNCONFIGURED: SANDBOX_BACKEND=docker/gvisor in production requires "
                "an external sandbox runner endpoint (set ARGON_SANDBOX_RUNNER_URL); mounting docker.sock into argon-api is forbidden."
            )
        cors_raw = os.getenv("ARGON_CORS_ORIGINS", "")
        if cors_raw:
            origins = [o.strip() for o in cors_raw.split(",") if o.strip()]
            for orig in origins:
                if orig == "*" or orig.startswith("http://"):
                    raise RuntimeError(f"Insecure CORS origin '{orig}' prohibited in production (only https:// origins allowed, no wildcard)")
