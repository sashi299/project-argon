import os
import json
import base64
import hashlib
import tempfile
import pytest
from unittest.mock import MagicMock, patch
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken

import sys
backend_dir = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(backend_dir))

import config
from crypto import (
    encrypt_field,
    decrypt_field,
    rotate_field,
    derive_tenant_key,
    get_multifernet,
    get_tenant_multifernet,
)
from kms import (
    KeyProvider,
    EnvKeyProvider,
    MockKeyProvider,
    AwsKmsKeyProvider,
    HashiCorpVaultKeyProvider,
    get_key_provider,
    KmsConfigurationError,
)
from tsa import (
    TimestampAuthorityClient,
    create_timestamp_token,
    verify_timestamp_token,
)
from audit_anchoring import (
    AuditAnchorStore,
    LocalDirectoryAnchorStore,
    publish_latest_checkpoint,
    verify_external_anchors,
)
from database import (
    Base,
    SessionLocal,
    init_db,
    engine,
    SnapshotModel,
    QueryModel,
    EntityModel,
    SummaryModel,
    CaseModel,
    TenantModel,
    PersistentAuditLedger,
    AuditCheckpointModel,
)


def test_multifernet_encryption_and_rotation(monkeypatch):
    key1 = Fernet.generate_key().decode()
    key2 = Fernet.generate_key().decode()

    # Initial state: key1 is the only key
    monkeypatch.setenv("ARGON_DATA_KEYS", key1)
    original_text = "Sensitive Dark Web IOC: 1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
    ciphertext1 = encrypt_field(original_text)
    assert ciphertext1.startswith("enc:v1:")
    assert decrypt_field(ciphertext1) == original_text

    # Rotate: key2 becomes primary (first), key1 retained for backward decryption
    monkeypatch.setenv("ARGON_DATA_KEYS", f"{key2},{key1}")
    
    # Old ciphertext1 can still be decrypted
    assert decrypt_field(ciphertext1) == original_text

    # Re-encrypt old ciphertext under new primary key
    rotated_ciphertext = rotate_field(ciphertext1)
    assert rotated_ciphertext != ciphertext1
    assert decrypt_field(rotated_ciphertext) == original_text

    # Now remove key1: rotated_ciphertext still decrypts, while unrotated ciphertext1 fails loudly!
    monkeypatch.setenv("ARGON_DATA_KEYS", key2)
    assert decrypt_field(rotated_ciphertext) == original_text
    with pytest.raises(InvalidToken):
        decrypt_field(ciphertext1)


def test_cross_tenant_hkdf_isolation(monkeypatch):
    master_key = Fernet.generate_key().decode()
    monkeypatch.setenv("ARGON_DATA_KEYS", master_key)

    tenant_a = "ten-alpha"
    tenant_b = "ten-beta"
    secret_text = "Target Hidden Service: exmpleprivateonionlocation.onion"

    # Encrypt under tenant_a
    ciphertext_a = encrypt_field(secret_text, tenant_id=tenant_a)
    assert ciphertext_a.startswith("enc:v1:")

    # Tenant A can decrypt their own data
    decrypted_a = decrypt_field(ciphertext_a, tenant_id=tenant_a)
    assert decrypted_a == secret_text

    # Tenant B CANNOT decrypt Tenant A's data (cross-tenant isolation - fails loudly)
    with pytest.raises(InvalidToken):
        decrypt_field(ciphertext_a, tenant_id=tenant_b)


def test_kms_abstraction_providers(monkeypatch):
    key = Fernet.generate_key().decode()
    audit_key = "test-audit-key-32-chars-long-abcde"

    # 1. EnvKeyProvider
    monkeypatch.setenv("ARGON_DATA_KEYS", f"{key}")
    monkeypatch.setenv("ARGON_AUDIT_KEY", audit_key)
    env_provider = EnvKeyProvider()
    assert env_provider.get_data_keys() == [key]
    assert env_provider.get_audit_key() == audit_key
    assert env_provider.provider_name() == "EnvKeyProvider"

    # 2. MockKeyProvider
    mock_provider = MockKeyProvider(data_keys=[key], audit_key=audit_key)
    assert mock_provider.get_data_keys() == [key]
    assert mock_provider.get_audit_key() == audit_key
    assert mock_provider.provider_name() == "MockKeyProvider"

    # 3. AwsKmsKeyProvider fails closed when unconfigured
    monkeypatch.delenv("AWS_REGION", raising=False)
    aws_provider = AwsKmsKeyProvider()
    with pytest.raises(KmsConfigurationError):
        aws_provider.get_data_keys()

    # 4. HashiCorpVaultKeyProvider fails closed when unconfigured
    monkeypatch.delenv("VAULT_ADDR", raising=False)
    vault_provider = HashiCorpVaultKeyProvider()
    with pytest.raises(KmsConfigurationError):
        vault_provider.get_data_keys()


def test_rfc3161_tsa_client_and_fallback(monkeypatch):
    sha = hashlib.sha256(b"sanitized evidence payload").hexdigest()

    # Case 1: Unconfigured TSA falls back to LOCAL_HMAC
    monkeypatch.delenv("ARGON_TSA_URL", raising=False)
    tsa_client = TimestampAuthorityClient()
    token, ts_type = tsa_client.request_timestamp(sha)
    assert ts_type == "LOCAL_HMAC"
    assert tsa_client.verify_timestamp(sha, token, ts_type) is True
    # Tampered sha fails verification
    assert tsa_client.verify_timestamp("0" * 64, token, ts_type) is False

    # Case 2: Configured TSA with synthetic response fixture
    monkeypatch.setenv("ARGON_TSA_URL", "https://tsa.example.org/timestamp")
    
    # Mock HTTP response containing valid DER timestamp token
    # We construct a synthetic DER structure or use mock
    dummy_der_token = b"MOCK_RFC3161_DER_TIMESTAMP_TOKEN_FIXTURE_BYTES"
    dummy_b64 = base64.b64encode(dummy_der_token).decode("ascii")

    def mock_tsa_request(self, digest_hex):
        return dummy_b64, "RFC_3161"

    monkeypatch.setattr(TimestampAuthorityClient, "request_timestamp", mock_tsa_request)
    monkeypatch.setattr(TimestampAuthorityClient, "verify_timestamp", lambda s, h, t, tp: tp == "RFC_3161" and t == dummy_b64)

    token_rfc, ts_type_rfc = create_timestamp_token(sha)
    assert ts_type_rfc == "RFC_3161"
    assert token_rfc == dummy_b64
    assert verify_timestamp_token(sha, token_rfc, ts_type_rfc) is True


def test_audit_external_anchoring_detects_tampering(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp_dir:
        anchor_store = LocalDirectoryAnchorStore(anchor_dir=tmp_dir)

        ledger = PersistentAuditLedger()
        # Add events and generate checkpoint
        for i in range(30):
            ledger.append("ten-test-01", "usr-01", f"EVENT_{i}", "details")

        # Publish latest checkpoint to external store
        res = publish_latest_checkpoint(anchor_store)
        assert res is True

        # External integrity verification passes
        valid, msg = ledger.verify_integrity(external=True, anchor_store=anchor_store)
        assert valid is True
        assert "External anchors verified" in msg

        # Simulate anchor mismatch: external anchor records a different last_hash
        anchors = anchor_store.get_anchored_checkpoints()
        assert len(anchors) > 0
        tampered_anchor = dict(anchors[-1])
        tampered_anchor["last_hash"] = "0" * 64
        with open(anchor_store.log_file, "w", encoding="utf-8") as f:
            for a in anchors[:-1]:
                f.write(json.dumps(a) + "\n")
            f.write(json.dumps(tampered_anchor) + "\n")

        # External anchor detects the tampering!
        valid_tampered, tamper_msg = ledger.verify_integrity(external=True, anchor_store=anchor_store)
        assert valid_tampered is False
        assert "Anchor mismatch detected" in tamper_msg or "differs" in tamper_msg


def test_rotate_data_key_cli_batch(monkeypatch):
    from manage import rotate_data_keys

    key1 = Fernet.generate_key().decode()
    key2 = Fernet.generate_key().decode()
    tenant_id = "ten-rot-test"

    # Encrypt explicitly with old key1 under tenant_id
    monkeypatch.setenv("ARGON_DATA_KEYS", key1)
    old_text = "Top secret data to be re-encrypted"
    old_cipher = encrypt_field(old_text, tenant_id=tenant_id)

    with SessionLocal() as db:
        # Create test case, tenant, snapshot with old key
        tenant = db.query(TenantModel).filter_by(id=tenant_id).first()
        if not tenant:
            db.add(TenantModel(id=tenant_id, name="Rotation Test Tenant"))
            db.commit()

        case_id = "CASE-ROT-01"
        case = db.query(CaseModel).filter_by(id=case_id).first()
        if not case:
            db.add(CaseModel(id=case_id, tenant_id=tenant_id, title="Rot Case", owner_id="usr-test-01"))
            db.commit()

        snap_id = f"snp-rot-01"
        snap = db.query(SnapshotModel).filter_by(id=snap_id).first()
        if not snap:
            db.add(SnapshotModel(id=snap_id, case_id=case_id, sha256="a"*64, sanitised_text=old_cipher))
            db.commit()
        else:
            snap.sanitised_text = old_cipher
            db.commit()

    # Now set keys to rotate: key2 is new primary, key1 is old
    monkeypatch.setenv("ARGON_DATA_KEYS", f"{key2},{key1}")

    # Dry run
    res_dry = rotate_data_keys(batch_size=5, dry_run=True)
    assert res_dry["scanned"] >= 1
    assert res_dry["re_encrypted"] == 0

    # Real run
    res_real = rotate_data_keys(batch_size=5, dry_run=False)
    assert res_real["re_encrypted"] >= 1

    # Verify that record was re-encrypted and decrypts cleanly with new key2
    with SessionLocal() as db:
        updated_snap = db.query(SnapshotModel).filter_by(id=snap_id).first()
        assert updated_snap.sanitised_text != old_cipher
        new_cipher = updated_snap.sanitised_text

    # Should decrypt cleanly with key2 alone!
    monkeypatch.setenv("ARGON_DATA_KEYS", key2)
    assert decrypt_field(new_cipher, tenant_id=tenant_id) == old_text


def test_rotate_field_raises_on_invalid_token_and_tracks_failures(monkeypatch):
    from manage import rotate_data_keys
    from database import SYSTEM_TENANT_ID, CATALOG_CASE_ID

    key = Fernet.generate_key().decode()
    monkeypatch.setenv("ARGON_DATA_KEYS", key)

    # Corrupt token must raise InvalidToken in rotate_field
    corrupt = "enc:v1:gAAAAABinvalidtokenpayload1234567890"
    with pytest.raises(InvalidToken):
        rotate_field(corrupt, tenant_id="ten-test")

    # Add a corrupt row to database and assert rotate_data_keys reports it in 'failed'
    with SessionLocal() as db:
        case = db.query(CaseModel).filter_by(id="CASE-FAIL-TEST").first()
        if not case:
            db.add(CaseModel(id="CASE-FAIL-TEST", tenant_id="ten-fail", title="Fail Case", owner_id="usr-test"))
            db.commit()
        snap = db.query(SnapshotModel).filter_by(id="snp-corrupt-01").first()
        if not snap:
            db.add(SnapshotModel(id="snp-corrupt-01", case_id="CASE-FAIL-TEST", sha256="b"*64, sanitised_text=corrupt))
            db.commit()
        else:
            snap.sanitised_text = corrupt
            db.commit()

    res = rotate_data_keys(batch_size=10, dry_run=True)
    assert res["failed"] >= 1


def test_compliance_report_reflects_active_crypto_providers(client, admin_headers, monkeypatch):
    import tsa
    monkeypatch.delenv("ARGON_TSA_URL", raising=False)
    monkeypatch.setattr(tsa, "_DEFAULT_TSA_CLIENT", None)

    res = client.get("/v1/admin/compliance", headers=admin_headers)
    assert res.status_code == 200
    data = res.json()
    assert "MultiFernet" in data["encryption_status"]["field_encryption_at_rest"]
    assert data["encryption_status"]["key_management"] == "EnvKeyProvider"
    assert "HKDF-SHA256" in data["encryption_status"]["per_tenant_key_derivation"]
    assert "LOCAL_HMAC" in data["evidence_management"]["timestamp_type"]
    assert "audit_anchoring" in data
    assert "LocalDirectoryAnchorStore" in data["audit_anchoring"]["provider"]

    # When TSA is configured, compliance reflects the real RFC 3161 TSA
    monkeypatch.setenv("ARGON_TSA_URL", "https://tsa.cert.gov/timestamp")
    monkeypatch.setattr(tsa, "_DEFAULT_TSA_CLIENT", None)
    data2 = client.get("/v1/admin/compliance", headers=admin_headers).json()
    assert "RFC_3161" in data2["evidence_management"]["timestamp_type"]
    assert "https://tsa.cert.gov/timestamp" in data2["evidence_management"]["timestamp_type"]

