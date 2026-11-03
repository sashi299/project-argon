"""backend/routers/auth.py - Authentication and profile endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Request

from auth import (
    verify_password, create_access_token, verify_totp, get_current_user,
    login_throttle, client_ip, _DUMMY_HASH,
)
from auth_models import LoginRequest, LoginResponse, UserProfileResponse
from database import UserModel, SYSTEM_TENANT_ID
from dependencies import get_db, audit_ledger

router = APIRouter(prefix="/v1/auth", tags=["Authentication"])


@router.post("/login", response_model=LoginResponse)
async def login_user(req: LoginRequest, request: Request, db=Depends(get_db)):
    email = req.email.strip().lower()
    key = f"{email}|{client_ip(request)}"
    if login_throttle.is_locked(key):
        audit_ledger.append(SYSTEM_TENANT_ID, email[:100], "AUTH_LOGIN_LOCKED", client_ip(request))
        raise HTTPException(status_code=429, detail="Too many failed attempts; try again later")
    user = db.query(UserModel).filter_by(email=email).first()
    pw_ok = verify_password(req.password, user.password_hash if user and user.password_hash else _DUMMY_HASH)   # constant-ish time
    if not (user and pw_ok and user.status == "ACTIVE"):
        login_throttle.record_failure(key)
        audit_ledger.append(user.tenant_id if user else SYSTEM_TENANT_ID, email[:100], "AUTH_LOGIN_FAILED", "BAD_CREDENTIALS")
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if user.mfa_status:
        if not req.totp_code:
            raise HTTPException(status_code=401, detail="MFA_REQUIRED")
        if not (user.totp_secret and verify_totp(user.totp_secret, req.totp_code)):
            login_throttle.record_failure(key)
            audit_ledger.append(user.tenant_id, email, "AUTH_MFA_FAILED", "BAD_TOTP")
            raise HTTPException(status_code=401, detail="Invalid credentials")
    login_throttle.reset(key)
    token = create_access_token(user.id, user.role, user.tenant_id)
    audit_ledger.append(user.tenant_id, email, "AUTH_LOGIN_SUCCESS", f"role={user.role}")
    return LoginResponse(access_token=token, token_type="bearer", role=user.role, tenant_id=user.tenant_id, email=user.email, mfa_enforced=bool(user.mfa_status))  # nosec B106


@router.get("/me", response_model=UserProfileResponse)
async def get_my_profile(user=Depends(get_current_user), db=Depends(get_db)):
    row = db.query(UserModel).filter_by(id=user["user_id"]).first()
    return UserProfileResponse(id=row.id, email=row.email, role=row.role, tenant_id=row.tenant_id, mfa_status=bool(row.mfa_status), status=row.status)
