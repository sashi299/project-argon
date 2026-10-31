# Enterprise Identity & Access Management Design Spec (v3.1)

## 1. Overview
This specification defines the architecture for enterprise identity in Project Argon:
1. **OIDC Authentication (PKCE Flow)** via Authlib with IdP group-to-role mapping per tenant and local login fallback (`ARGON_LOCAL_LOGIN=0`).
2. **Short-Lived Access Tokens (10 min) + Rotating Refresh Tokens** with RFC 6819 family reuse detection, logout, and "revoke all sessions" with immediate revocation.
3. **Tenant-Scoped Admin User Management API** with last-admin protection, password policies (offline breach checking), and account lockout management.
4. **WebAuthn / Passkey Multi-Factor Authentication** alongside TOTP via `webauthn-py`.
5. **Security Test Suite** verifying token family reuse invalidation, instantaneous session revocation, role change propagation, and cross-tenant isolation.
6. **Documentation**: `docs/identity.md`.

---

## 2. Architecture & Data Models

### 2.1 Database Schema (`backend/database.py`)

#### `UserModel` Schema Updates
- `session_version` (`Integer`, default `1`, not null): Monotonically incremented upon password reset, role alteration, status change, or `/v1/auth/revoke-all`. Access tokens include `session_version`; mismatched tokens are rejected immediately.
- `failed_login_attempts` (`Integer`, default `0`, not null): Counter incremented on invalid credentials, reset to `0` on successful authentication.
- `locked_until` (`DateTime(timezone=True)`, nullable): Timestamp indicating temporary lockout expiration (e.g. 15-minute window after 5 failures).
- `auth_provider` (`String(32)`, default `"LOCAL"`, not null): `"LOCAL"` or `"OIDC"`.
- `webauthn_enabled` (`Boolean`, default `False`, not null): Indicates whether WebAuthn credentials exist for this account.

#### `RefreshTokenModel`
- `id` (`String(64)`, primary key): e.g. `rft-<uuid>`
- `user_id` (`String(64)`, foreign key to `users.id`, index, not null)
- `tenant_id` (`String(64)`, foreign key to `tenants.id`, index, not null)
- `family_id` (`String(64)`, index, not null): Shared identifier across an entire rotation sequence.
- `token_hash` (`String(64)`, unique index, not null): SHA-256 digest of the raw secret token.
- `revoked` (`Boolean`, default `False`, not null)
- `created_at` (`DateTime(timezone=True)`, default UTC now)
- `expires_at` (`DateTime(timezone=True)`, not null)
- `replaced_by_id` (`String(64)`, nullable): Points to the successor token ID.

#### `WebAuthnCredentialModel`
- `id` (`String(64)`, primary key): e.g. `wac-<uuid>`
- `user_id` (`String(64)`, foreign key to `users.id`, index, not null)
- `credential_id` (`Text`, unique index, not null): Base64URL-encoded credential identifier.
- `public_key` (`Text`, not null): Base64URL-encoded COSE credential public key.
- `sign_count` (`Integer`, default `0`, not null): Authenticator signature counter for clone detection.
- `transports` (`Text`, default `"[]"`): JSON array of supported transports (`usb`, `nfc`, `ble`, `internal`).
- `created_at` (`DateTime(timezone=True)`, default UTC now)

---

## 3. Session & Token Rotation Lifecycle

### 3.1 Access Tokens
- **Lifespan**: 10 minutes (`ARGON_ACCESS_TOKEN_MINUTES=10`).
- **Claims**:
  - `sub`: User ID
  - `user_id`: User ID
  - `role`: Role (`admin`, `analyst`, `auditor`)
  - `tenant_id`: Tenant ID
  - `session_version`: Matches `UserModel.session_version`
  - `jti`: Random token ID
  - `iss`: `argon-api`
  - `iat` / `exp`: Timestamps
- **Validation**:
  In `get_current_user()`:
  - Cryptographic verification via JWT secret.
  - User existence in database and `status == "ACTIVE"`.
  - Matching `tenant_id` and `role`.
  - **Immediate Revocation**: `user.session_version == payload["session_version"]`. If `session_version` in DB is higher, returns HTTP 401 (`Token revoked / session expired`).

### 3.2 Refresh Token Rotation & Family Reuse Detection
- **Raw Token**: 64-character hex string generated with `secrets.token_hex(32)`.
- **Database Representation**: Only `hashlib.sha256(raw_token.encode()).hexdigest()` is stored.
- **Rotation on `/v1/auth/refresh`**:
  - Input: raw `refresh_token`.
  - Computed hash lookup in `RefreshTokenModel`.
  - **Case A: Valid Unrevoked Token**:
    - If `expires_at < now`, return HTTP 401 (`Refresh token expired`).
    - Mark current token `revoked = True`.
    - Generate new raw token and create new `RefreshTokenModel` with same `family_id`.
    - Update current token `replaced_by_id = new_token.id`.
    - Issue new 10-minute access token and new raw refresh token.
  - **Case B: Reused / Already Revoked Token**:
    - Indicates potential token theft / replay attack.
    - Revoke **all** tokens sharing `family_id`.
    - Increment `user.session_version` in the database to kill all access tokens in the session.
    - Record security event in audit ledger: `REFRESH_TOKEN_REUSE_DETECTED`.
    - Return HTTP 401 (`Invalid or reused refresh token`).

### 3.3 Explicit Session Revocation
- **`POST /v1/auth/logout`**:
  - Accepts raw `refresh_token` or bearer token.
  - Revokes the corresponding refresh token family.
- **`POST /v1/auth/revoke-all`**:
  - Requires authenticated bearer token.
  - Marks all active refresh tokens for the calling user as revoked.
  - Increments `user.session_version` by 1.
  - All existing access tokens are rejected on their next API call.

---

## 4. OIDC & PKCE Authentication

### 4.1 Configuration
- `ARGON_OIDC_ENABLED`: `"1"` or `"0"`
- `ARGON_OIDC_ISSUER`: Base URL of IdP
- `ARGON_OIDC_CLIENT_ID`: Client ID
- `ARGON_OIDC_CLIENT_SECRET`: Client Secret (optional for public clients)
- `ARGON_OIDC_REDIRECT_URI`: Registered callback URL
- `ARGON_OIDC_TENANT_MAPPINGS`: JSON string mapping tenant IDs and groups to roles:
  ```json
  {
    "ten-corp": {
      "default_role": "analyst",
      "groups": {
        "Argon-Admins": "admin",
        "Argon-Analysts": "analyst",
        "Argon-Auditors": "auditor"
      }
    }
  }
  ```
- `ARGON_LOCAL_LOGIN`: `"1"` (default) or `"0"`. When `"0"`, `/v1/auth/login` fails closed with HTTP 403 `LOCAL_LOGIN_DISABLED`.

### 4.2 PKCE Authorization Code Flow
- **`GET /v1/auth/oidc/login?tenant_id=<tenant_id>`**:
  - Generates PKCE `code_verifier` (random 64-char string).
  - Computes `code_challenge = BASE64URL(SHA256(code_verifier))`.
  - Signs `state` JWT (containing `tenant_id`, `code_challenge`, `code_verifier_hash`, and expiry).
  - Returns redirect / authorization URL to IdP `/authorize` with `response_type=code`, `code_challenge`, `code_challenge_method=S256`, `scope=openid email profile groups`.
- **`GET /v1/auth/oidc/callback?code=...&state=...`**:
  - Validates `state` signature and unpacks `tenant_id` and verifier.
  - Uses Authlib client to exchange `code` + `code_verifier` for tokens at IdP token endpoint.
  - Parses ID token claims (`email`, `sub`, `groups`).
  - Resolves role from `ARGON_OIDC_TENANT_MAPPINGS[tenant_id]`.
  - Just-in-time user creation or update in DB with `auth_provider="OIDC"`.
  - Generates access token (10 min) + refresh token family.
  - Logs `OIDC_LOGIN_SUCCESS` in audit ledger.

---

## 5. WebAuthn / Passkey Multi-Factor Authentication

### 5.1 Endpoints (`backend/webauthn_auth.py`)
- **`POST /v1/auth/webauthn/register/options`**:
  - Generates registration options via `webauthn.generate_registration_options()` for authenticated user.
  - Stores ephemeral registration challenge in cache / session state.
- **`POST /v1/auth/webauthn/register/verify`**:
  - Validates client response via `webauthn.verify_registration_response()`.
  - Persists credential in `WebAuthnCredentialModel`.
  - Sets `user.webauthn_enabled = True`.
- **`POST /v1/auth/webauthn/login/options`**:
  - Generates authentication challenge with user's registered credential IDs.
- **`POST /v1/auth/webauthn/login/verify`**:
  - Validates assertion via `webauthn.verify_authentication_response()`.
  - Updates `sign_count` in DB (detecting cloned authenticators).
  - Completes 2FA and issues access token + refresh token.

---

## 6. Admin User Management & Password Policy

### 6.1 Endpoints (`backend/admin_users.py`)
- Requires `admin` role. All queries strictly scoped to caller's `tenant_id`.
- **`GET /v1/admin/users`**: Lists users in tenant with lockout status, MFA status, role, provider.
- **`POST /v1/admin/users`**: Creates user in tenant with password validation.
- **`PATCH /v1/admin/users/{user_id}`**:
  - Modifies `role`, `status` (`ACTIVE`/`DISABLED`), or unlocks account.
  - **Last-Admin Protection**: Rejects demoting or disabling the last active admin with HTTP 400 `CANNOT_DEMOTE_OR_DISABLE_LAST_ADMIN`.
  - Increments `session_version` and revokes tokens if role or status changes.
- **`POST /v1/admin/users/{user_id}/reset-mfa`**:
  - Clears TOTP secret and removes WebAuthn credentials.
  - Increments `session_version`.
- **`POST /v1/admin/users/{user_id}/unlock`**:
  - Clears `failed_login_attempts` and `locked_until`.

### 6.2 Password Policy (`backend/password_policy.py`)
- Minimum 12 characters, requiring uppercase, lowercase, numbers, and symbols.
- Offline breached password checking against high-risk list / dictionary.
- 5 failed attempts locks account for 15 minutes.

---

## 7. Security Verification & Testing
- `test_refresh_token_rotation_and_family_reuse_invalidation`: Reused token invalidates family.
- `test_revoke_all_sessions_invalidates_immediately`: `session_version` bump stops active access tokens.
- `test_role_change_effective_immediately`: Admin demotion takes effect on next request.
- `test_cross_tenant_admin_isolation`: Admin cannot touch other tenant users.
- `test_last_admin_protection`: Cannot disable last admin.
- `test_local_login_disabled_when_configured`: `ARGON_LOCAL_LOGIN=0` rejects password login.
- `test_webauthn_registration_and_authentication`: End-to-end passkey registration and verification.
