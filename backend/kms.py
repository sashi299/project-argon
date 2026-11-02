"""KMS abstraction layer for Project ARGON.

Provides an extensible KeyProvider interface for managing encryption keys across:
- EnvKeyProvider: environment-variable based keys (default)
- AwsKmsKeyProvider: AWS KMS envelope encryption / key management
- HashiCorpVaultKeyProvider: HashiCorp Vault Transit / KV secrets engine
- MockKeyProvider: test mock provider
"""
import os
import time
import logging
from abc import ABC, abstractmethod
from typing import List, Optional

import config

log = logging.getLogger("argon.kms")


class KmsConfigurationError(RuntimeError):
    """Raised when KMS provider dependencies, credentials, or configuration fail closed."""
    pass


class KeyProvider(ABC):
    """Abstract interface for cryptographic key management."""

    @abstractmethod
    def get_data_keys(self) -> List[str]:
        """Return list of Fernet data keys (first key encrypts, all decrypt)."""
        pass

    @abstractmethod
    def get_audit_key(self) -> str:
        """Return HMAC key for signing audit chain checkpoints."""
        pass

    @abstractmethod
    def provider_name(self) -> str:
        """Return human-readable identifier of the active provider."""
        pass


class EnvKeyProvider(KeyProvider):
    """Default provider: retrieves encryption keys from environment variables."""

    def get_data_keys(self) -> List[str]:
        val = os.getenv("ARGON_DATA_KEYS", "").strip() or os.getenv("ARGON_DATA_KEY", "").strip()
        if not val:
            if not config.IS_DEV:
                raise KmsConfigurationError("ARGON_DATA_KEYS is required in production (fail closed)")
            return []
        return [k.strip() for k in val.split(",") if k.strip()]

    def get_audit_key(self) -> str:
        val = os.getenv("ARGON_AUDIT_KEY", "").strip()
        if not val:
            if not config.IS_DEV:
                raise KmsConfigurationError("ARGON_AUDIT_KEY is required in production (fail closed)")
            return config.DEV_AUDIT_KEY
        return val

    def provider_name(self) -> str:
        return "EnvKeyProvider"


class MockKeyProvider(KeyProvider):
    """In-memory mock provider for testing KMS integration without cloud infrastructure."""

    def __init__(self, data_keys: Optional[List[str]] = None, audit_key: Optional[str] = None):
        self._data_keys = data_keys or []
        self._audit_key = audit_key or "mock-audit-key-32-chars-minimum-abcde"

    def get_data_keys(self) -> List[str]:
        return list(self._data_keys)

    def get_audit_key(self) -> str:
        return self._audit_key

    def provider_name(self) -> str:
        return "MockKeyProvider"


class AwsKmsKeyProvider(KeyProvider):
    """AWS KMS provider for envelope encryption of master data keys."""

    def __init__(self, key_id: Optional[str] = None, region: Optional[str] = None):
        self.key_id = key_id or os.getenv("AWS_KMS_KEY_ID")
        self.region = region or os.getenv("AWS_REGION")

    def _check_client(self):
        try:
            import boto3  # noqa: F401
        except ImportError:
            raise KmsConfigurationError("boto3 package required for AwsKmsKeyProvider (pip install boto3)")
        if not (self.key_id and self.region):
            raise KmsConfigurationError("AWS_KMS_KEY_ID and AWS_REGION must be configured for AwsKmsKeyProvider")

    def get_data_keys(self) -> List[str]:
        self._check_client()
        # In full cloud mode, decodes encrypted ciphertext blob via kms.decrypt()
        encrypted_blob = os.getenv("ARGON_KMS_ENCRYPTED_DATA_KEY")
        if not encrypted_blob:
            raise KmsConfigurationError("ARGON_KMS_ENCRYPTED_DATA_KEY not set")
        try:
            import boto3
            client = boto3.client("kms", region_name=self.region)
            res = client.decrypt(CiphertextBlob=bytes.fromhex(encrypted_blob), KeyId=self.key_id)
            return [res["Plaintext"].decode("ascii")]
        except Exception as exc:
            raise KmsConfigurationError(f"AWS KMS decryption failed: {exc}")

    def get_audit_key(self) -> str:
        self._check_client()
        encrypted_blob = os.getenv("ARGON_KMS_ENCRYPTED_AUDIT_KEY")
        if not encrypted_blob:
            raise KmsConfigurationError("ARGON_KMS_ENCRYPTED_AUDIT_KEY not set")
        try:
            import boto3
            client = boto3.client("kms", region_name=self.region)
            res = client.decrypt(CiphertextBlob=bytes.fromhex(encrypted_blob), KeyId=self.key_id)
            return res["Plaintext"].decode("ascii")
        except Exception as exc:
            raise KmsConfigurationError(f"AWS KMS audit key decryption failed: {exc}")

    def provider_name(self) -> str:
        return "AwsKmsKeyProvider"


class HashiCorpVaultKeyProvider(KeyProvider):
    """HashiCorp Vault provider for retrieving secrets via Transit or KV engine."""

    def __init__(self, vault_addr: Optional[str] = None, vault_token: Optional[str] = None):
        self.vault_addr = vault_addr or os.getenv("VAULT_ADDR")
        self.vault_token = vault_token or os.getenv("VAULT_TOKEN")

    def _check_client(self):
        try:
            import hvac  # noqa: F401
        except ImportError:
            raise KmsConfigurationError("hvac package required for HashiCorpVaultKeyProvider (pip install hvac)")
        if not (self.vault_addr and self.vault_token):
            raise KmsConfigurationError("VAULT_ADDR and VAULT_TOKEN must be configured for HashiCorpVaultKeyProvider")

    def get_data_keys(self) -> List[str]:
        self._check_client()
        try:
            import hvac
            client = hvac.Client(url=self.vault_addr, token=self.vault_token)
            secret = client.secrets.kv.v2.read_secret_version(path="argon/data-keys")
            keys = secret["data"]["data"]["keys"]
            return [k.strip() for k in keys.split(",") if k.strip()]
        except Exception as exc:
            raise KmsConfigurationError(f"Vault key retrieval failed: {exc}")

    def get_audit_key(self) -> str:
        self._check_client()
        try:
            import hvac
            client = hvac.Client(url=self.vault_addr, token=self.vault_token)
            secret = client.secrets.kv.v2.read_secret_version(path="argon/audit-key")
            return secret["data"]["data"]["key"]
        except Exception as exc:
            raise KmsConfigurationError(f"Vault audit key retrieval failed: {exc}")

    def provider_name(self) -> str:
        return "HashiCorpVaultKeyProvider"


class CachedKeyProvider(KeyProvider):
    """In-memory caching wrapper for KeyProvider with configurable TTL and failure refresh."""

    def __init__(self, inner: KeyProvider, ttl_seconds: Optional[int] = None):
        self.inner = inner
        self.ttl = ttl_seconds if ttl_seconds is not None else int(os.getenv("ARGON_KMS_CACHE_TTL_SEC", "300"))
        self._cached_data_keys: Optional[List[str]] = None
        self._data_keys_expiry: float = 0.0
        self._cached_audit_key: Optional[str] = None
        self._audit_key_expiry: float = 0.0
        self._last_env_data: Optional[str] = None
        self._last_env_audit: Optional[str] = None

    def get_data_keys(self, force_refresh: bool = False) -> List[str]:
        now = time.monotonic()
        if isinstance(self.inner, EnvKeyProvider):
            env_val = os.getenv("ARGON_DATA_KEYS", "").strip() or os.getenv("ARGON_DATA_KEY", "").strip()
            if self._last_env_data != env_val:
                self._last_env_data = env_val
                force_refresh = True

        if not force_refresh and self._cached_data_keys is not None and now < self._data_keys_expiry:
            return list(self._cached_data_keys)
        keys = self.inner.get_data_keys()
        self._cached_data_keys = list(keys)
        self._data_keys_expiry = now + self.ttl
        return list(self._cached_data_keys)

    def get_audit_key(self, force_refresh: bool = False) -> str:
        now = time.monotonic()
        if isinstance(self.inner, EnvKeyProvider):
            env_val = os.getenv("ARGON_AUDIT_KEY", "").strip()
            if self._last_env_audit != env_val:
                self._last_env_audit = env_val
                force_refresh = True

        if not force_refresh and self._cached_audit_key is not None and now < self._audit_key_expiry:
            return self._cached_audit_key
        key = self.inner.get_audit_key()
        self._cached_audit_key = key
        self._audit_key_expiry = now + self.ttl
        return self._cached_audit_key

    def refresh(self):
        """Invalidate in-memory cache forcing a fresh retrieval on next access."""
        self._cached_data_keys = None
        self._data_keys_expiry = 0.0
        self._cached_audit_key = None
        self._audit_key_expiry = 0.0

    def provider_name(self) -> str:
        return self.inner.provider_name()


_ACTIVE_PROVIDER: Optional[CachedKeyProvider] = None


def _build_raw_provider() -> KeyProvider:
    provider_type = os.getenv("ARGON_KMS_PROVIDER", "env").lower().strip()
    if provider_type == "aws-kms":
        return AwsKmsKeyProvider()
    if provider_type == "vault":
        return HashiCorpVaultKeyProvider()
    if provider_type == "mock":
        return MockKeyProvider()
    return EnvKeyProvider()


def get_key_provider() -> CachedKeyProvider:
    """Factory retrieving the configured active KeyProvider wrapped in CachedKeyProvider."""
    global _ACTIVE_PROVIDER
    if _ACTIVE_PROVIDER is not None:
        return _ACTIVE_PROVIDER
    _ACTIVE_PROVIDER = CachedKeyProvider(_build_raw_provider())
    return _ACTIVE_PROVIDER


def set_active_key_provider(provider: Optional[KeyProvider], ttl_seconds: Optional[int] = None):
    """Override the active key provider (wrapped in CachedKeyProvider)."""
    global _ACTIVE_PROVIDER
    if provider is None:
        _ACTIVE_PROVIDER = None
    elif isinstance(provider, CachedKeyProvider):
        _ACTIVE_PROVIDER = provider
    else:
        _ACTIVE_PROVIDER = CachedKeyProvider(provider, ttl_seconds=ttl_seconds)


def refresh_key_cache() -> bool:
    """Invalidate active provider key cache to re-fetch on failure or rotation."""
    provider = get_key_provider()
    if isinstance(provider, CachedKeyProvider):
        provider.refresh()
        return True
    return False
