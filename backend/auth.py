"""Authentication & RBAC (ARGON v3.1). Secure by default: every protected route needs a valid bearer token,
MFA is mandatory, and tokens are re-validated against the user table on each request."""
import hmac
import hashlib
import secrets
import threading
import time
import collections
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any, Callable, List

import jwt
import pyotp
from fastapi import HTTPException, Security, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

import config

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "argon-api"
import os
JWT_EXPIRATION_MINUTES = int(os.getenv("ARGON_JWT_EXP_MINUTES", "60"))
PBKDF2_ITERATIONS = 600_000   # OWASP 2023 guidance for PBKDF2-HMAC-SHA256

security_bearer = HTTPBearer(auto_error=False)


# ---------------------------------------------------------------- passwords
def hash_password(password: str, salt: Optional[str] = None, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = salt or secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${key.hex()}"

def verify_password(password: str, hashed: str) -> bool:
    try:
        if hashed.startswith("pbkdf2_sha256$"):
            _, iters, salt, expected = hashed.split("$")
            iters = int(iters)
        else:  # legacy "salt:hex" format (100k iterations)
            salt, expected = hashed.split(":")
            iters = 100_000
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iters).hex()
        return hmac.compare_digest(calc, expected)
    except Exception:
        return False

_DUMMY_HASH = hash_password("dummy-password-for-constant-time-checks", salt="0" * 32)


# ---------------------------------------------------------------- TOTP
def generate_totp_secret() -> str:
    return pyotp.random_base32()

def verify_totp(secret: str, code: str) -> bool:
    try:
        return bool(pyotp.TOTP(secret).verify((code or "").strip(), valid_window=1))
    except Exception:
        return False


# ---------------------------------------------------------------- login throttling
class LoginThrottle:
    """Per (email, ip) failure counter: MAX_FAILURES within WINDOW seconds => locked until window passes."""
    MAX_FAILURES = 5
    WINDOW = 15 * 60

    def __init__(self):
        self._fails: Dict[str, List[float]] = collections.defaultdict(list)
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float):
        self._fails[key] = [t for t in self._fails[key] if t > now - self.WINDOW]
        if not self._fails[key]:
            self._fails.pop(key, None)

    def is_locked(self, key: str) -> bool:
        with self._lock:
            now = time.time()
            self._prune(key, now)
            return len(self._fails.get(key, [])) >= self.MAX_FAILURES

    def record_failure(self, key: str):
        with self._lock:
            self._fails[key].append(time.time())

    def reset(self, key: str):
        with self._lock:
            self._fails.pop(key, None)

login_throttle = LoginThrottle()


# ---------------------------------------------------------------- tokens
def create_access_token(user_id: str, role: str, tenant_id: str, expires_minutes: Optional[int] = None) -> str:
    exp_delta = expires_minutes if expires_minutes is not None else JWT_EXPIRATION_MINUTES
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id, "user_id": user_id, "role": role, "tenant_id": tenant_id,
        "iss": JWT_ISSUER, "jti": secrets.token_hex(8),
        "iat": int(now.timestamp()), "exp": int((now + timedelta(minutes=exp_delta)).timestamp()),
    }
    return jwt.encode(payload, config.jwt_secret(), algorithm=JWT_ALGORITHM)

def verify_token(token: str) -> Dict[str, Any]:
    try:
        return jwt.decode(token, config.jwt_secret(), algorithms=[JWT_ALGORITHM], issuer=JWT_ISSUER,
                          options={"require": ["exp", "iat", "iss", "user_id", "role", "tenant_id"]})
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token signature has expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid authentication token")


# ---------------------------------------------------------------- dependencies
def get_current_user(credentials: Optional[HTTPAuthorizationCredentials] = Security(security_bearer)) -> Dict[str, Any]:
    """Always requires a bearer token. The user must still exist, be ACTIVE, and match the token's role/tenant."""
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"})
    payload = verify_token(credentials.credentials)
    from database import SessionLocal, UserModel   # local import avoids circular import at module load
    with SessionLocal() as db:
        user = db.query(UserModel).filter_by(id=payload["user_id"]).first()
        if (not user or user.status != "ACTIVE" or user.role != payload["role"]
                or user.tenant_id != payload["tenant_id"]):
            raise HTTPException(status_code=401, detail="Token no longer valid")
        return {"user_id": user.id, "email": user.email, "role": user.role, "tenant_id": user.tenant_id}

def require_role(*allowed_roles: str) -> Callable:
    def role_checker(user: Dict[str, Any] = Depends(get_current_user)):
        if user["role"] not in allowed_roles:
            raise HTTPException(status_code=403, detail=f"Forbidden: role '{user['role']}' lacks permission")
        return user
    return role_checker

def client_ip(request: Request) -> str:
    if os.getenv("ARGON_TRUSTED_PROXY") == "1":
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
