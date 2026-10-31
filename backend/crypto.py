"""Field-level encryption at rest (Fernet = AES-128-CBC + HMAC-SHA256).

Sensitive columns (query text, IOC values, sanitised evidence text) are encrypted with ARGON_DATA_KEY.
If no key is configured (dev/test only) values are stored in plaintext and the compliance report says so.
Generate a key:  python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
"""
import os
from cryptography.fernet import Fernet, InvalidToken

PREFIX = "enc:v1:"


def _fernet() -> Fernet | None:
    key = os.getenv("ARGON_DATA_KEY", "")
    return Fernet(key.encode()) if key else None


def encryption_enabled() -> bool:
    return _fernet() is not None


def encrypt_field(value: str | None) -> str | None:
    if value is None or value == "":
        return value
    f = _fernet()
    if f is None or value.startswith(PREFIX):
        return value
    return PREFIX + f.encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_field(value: str | None) -> str | None:
    if value is None or not value.startswith(PREFIX):
        return value
    f = _fernet()
    if f is None:
        return "[ENCRYPTED: ARGON_DATA_KEY NOT CONFIGURED]"
    try:
        return f.decrypt(value[len(PREFIX):].encode("ascii")).decode("utf-8")
    except InvalidToken:
        return "[ENCRYPTED: DECRYPTION FAILED]"
