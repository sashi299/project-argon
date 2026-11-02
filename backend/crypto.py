"""Field-level encryption at rest using MultiFernet and per-tenant HKDF keys.

Features:
- MultiFernet support: ARGON_DATA_KEYS is a comma-separated list of Fernet keys.
  The first key is used for encryption; all keys in the list can decrypt.
- Per-tenant key derivation: HKDF-SHA256 derives isolated 256-bit keys per tenant
  from master keys, guaranteeing cross-tenant cryptographic separation.
- Key rotation: rotate_field() re-encrypts existing ciphertexts under the newest primary key.
"""
import os
import base64
import logging
from typing import Optional, List
from cryptography.fernet import Fernet, MultiFernet, InvalidToken
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

log = logging.getLogger("argon.crypto")

PREFIX = "enc:v1:"
TENANT_SALT = b"argon-tenant-data-key-v1"


def _get_raw_keys() -> List[str]:
    """Retrieve raw Fernet data keys from active KMS provider."""
    from kms import get_key_provider
    return get_key_provider().get_data_keys()


def derive_tenant_key(master_key_str: str, tenant_id: str) -> str:
    """Derive an isolated 32-byte Fernet key for a specific tenant via HKDF-SHA256."""
    try:
        raw_master = base64.urlsafe_b64decode(master_key_str.strip().encode("ascii"))
    except Exception as exc:
        raise ValueError(f"Invalid master Fernet key encoding: {exc}")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=TENANT_SALT,
        info=tenant_id.strip().encode("utf-8"),
    )
    derived_bytes = hkdf.derive(raw_master)
    return base64.urlsafe_b64encode(derived_bytes).decode("ascii")


def get_multifernet(keys: Optional[List[str]] = None) -> Optional[MultiFernet]:
    """Construct a MultiFernet instance from keys. First key encrypts; all decrypt."""
    raw_keys = keys if keys is not None else _get_raw_keys()
    if not raw_keys:
        return None
    try:
        fernets = [Fernet(k.encode("ascii")) for k in raw_keys]
        return MultiFernet(fernets)
    except Exception as exc:
        log.error("Failed to initialize MultiFernet: %s", exc)
        return None


def get_tenant_multifernet(tenant_id: str, keys: Optional[List[str]] = None) -> Optional[MultiFernet]:
    """Construct a MultiFernet instance whose keys are derived for the specified tenant."""
    raw_keys = keys if keys is not None else _get_raw_keys()
    if not raw_keys:
        return None
    try:
        tenant_keys = [derive_tenant_key(k, tenant_id) for k in raw_keys]
        fernets = [Fernet(k.encode("ascii")) for k in tenant_keys]
        return MultiFernet(fernets)
    except Exception as exc:
        log.error("Failed to initialize tenant MultiFernet for tenant '%s': %s", tenant_id, exc)
        return None


def encryption_enabled() -> bool:
    """Check if at least one data key is configured."""
    return len(_get_raw_keys()) > 0


def encrypt_field(value: Optional[str], tenant_id: Optional[str] = None) -> Optional[str]:
    """Encrypt plaintext string using MultiFernet (tenant-derived if tenant_id is provided)."""
    if value is None or value == "":
        return value
    if value.startswith(PREFIX):
        return value

    f = get_tenant_multifernet(tenant_id) if tenant_id else get_multifernet()
    if f is None:
        return value

    ciphertext = f.encrypt(value.encode("utf-8")).decode("ascii")
    return PREFIX + ciphertext


def decrypt_field(value: Optional[str], tenant_id: Optional[str] = None) -> Optional[str]:
    """Decrypt ciphertext string using MultiFernet (tenant-derived if tenant_id is provided).
    Fails loudly: raises RuntimeError if key is not configured, or InvalidToken on decryption failure.
    """
    if value is None or not value.startswith(PREFIX):
        return value

    f = get_tenant_multifernet(tenant_id) if tenant_id else get_multifernet()
    if f is None:
        raise RuntimeError("ARGON_DATA_KEY NOT CONFIGURED: cannot decrypt encrypted field")

    raw_token = value[len(PREFIX):].encode("ascii")
    try:
        decrypted = f.decrypt(raw_token).decode("utf-8")
        return decrypted
    except InvalidToken:
        # Key may have been rotated in KMS: refresh cache and retry once before raising
        from kms import refresh_key_cache
        if refresh_key_cache():
            f_refreshed = get_tenant_multifernet(tenant_id) if tenant_id else get_multifernet()
            if f_refreshed:
                try:
                    return f_refreshed.decrypt(raw_token).decode("utf-8")
                except InvalidToken:
                    pass
        raise InvalidToken("DECRYPTION FAILED: invalid token or wrong key/tenant_id")


def rotate_field(value: Optional[str], tenant_id: Optional[str] = None) -> Optional[str]:
    """Re-encrypt ciphertext under the primary (first) key in MultiFernet without exposing plaintext.
    Fails loudly: raises RuntimeError if key is unconfigured, or InvalidToken on rotation failure.
    """
    if value is None or not value.startswith(PREFIX):
        return value

    f = get_tenant_multifernet(tenant_id) if tenant_id else get_multifernet()
    if f is None:
        raise RuntimeError("ARGON_DATA_KEY NOT CONFIGURED: cannot rotate encrypted field")

    raw_token = value[len(PREFIX):].encode("ascii")
    try:
        rotated_token = f.rotate(raw_token).decode("ascii")
        return PREFIX + rotated_token
    except InvalidToken:
        raise InvalidToken("ROTATION FAILED: token cannot be decrypted by any configured key")
