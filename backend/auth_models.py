from pydantic import BaseModel, Field
from typing import Optional, Literal

class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=128)
    password: str = Field(..., min_length=4)
    totp_code: Optional[str] = None

class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    tenant_id: str
    email: str
    mfa_enforced: bool = True

class MFAVerifyRequest(BaseModel):
    email: str
    totp_code: str

class UserProfileResponse(BaseModel):
    id: str
    email: str
    role: str
    tenant_id: str
    mfa_status: bool
    status: str
