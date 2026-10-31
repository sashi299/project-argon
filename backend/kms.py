"""KMS abstraction layer for Project ARGON.

Provides an extensible KeyProvider interface for managing encryption keys across:
- EnvKeyProvider: environment-variable based keys (default)
- AwsKmsKeyProvider: AWS KMS envelope encryption / key management
- HashiCorpVaultKeyProvider: HashiCorp Vault Transit / KV secrets engine
- MockKeyProvider: test mock provider
"""
import os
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
            import boto3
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
            import hvac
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


_ACTIVE_PROVIDER: Optional[KeyProvider] = None


def get_key_provider() -> KeyProvider:
    """Factory retrieving the configured active KeyProvider."""
    global _ACTIVE_PROVIDER
    if _ACTIVE_PROVIDER is not None:
        return _ACTIVE_PROVIDER

    provider_type = os.getenv("ARGON_KMS_PROVIDER", "env").lower().strip()
    if provider_type == "aws-kms":
        return AwsKmsKeyProvider()
    if provider_type == "vault":
        return HashiCorpVaultKeyProvider()
    if provider_type == "mock":
        return MockKeyProvider()
    return EnvKeyProvider()


def set_active_key_provider(provider: Optional[KeyProvider]):
    """Override the active key provider (useful for testing)."""
    global _ACTIVE_PROVIDER
    _ACTIVE_PROVIDER = provider
