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
    from asn1crypto import tsp, algos, cms
    sha = hashlib.sha256(b"sanitized evidence payload").hexdigest()

    # Case 1: Unconfigured TSA falls back to LOCAL_HMAC
    monkeypatch.delenv("ARGON_TSA_URL", raising=False)
    tsa_client = TimestampAuthorityClient()
    token, ts_type = tsa_client.request_timestamp(sha)
    assert ts_type == "LOCAL_HMAC"
    ok, status = tsa_client.verify_timestamp_detailed(sha, token, ts_type)
    assert ok is True and status == "LOCAL_HMAC_VERIFIED"
    assert tsa_client.verify_timestamp(sha, token, ts_type) is True
    # Tampered sha fails verification
    ok, status = tsa_client.verify_timestamp_detailed("0" * 64, token, ts_type)
    assert ok is False and status == "INVALID"
    assert tsa_client.verify_timestamp("0" * 64, token, ts_type) is False

    # Case 2: Configured TSA with real ASN.1 DER token verification
    # Construct genuine TSTInfo ASN.1 structure
    tst_info = tsp.TSTInfo({
        "version": 1,
        "policy": "1.2.3.4.1",
        "message_imprint": tsp.MessageImprint({
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
            "hashed_message": bytes.fromhex(sha),
        }),
        "serial_number": 12345,
        "gen_time": "20261102120000Z",
    })
    token_rfc = base64.b64encode(tst_info.dump()).decode("ascii")

    # Honest reporting: imprint matches but CA bundle unverified -> timestamp_valid is False,
    # and timestamp_verification is IMPRINT_ONLY_UNVERIFIED_SIGNATURE
    ok, status = tsa_client.verify_timestamp_detailed(sha, token_rfc, "RFC_3161")
    assert ok is False and status == "IMPRINT_ONLY_UNVERIFIED_SIGNATURE"
    assert tsa_client.verify_timestamp(sha, token_rfc, "RFC_3161") is False
    # Tampered sha fails
    ok, status = tsa_client.verify_timestamp_detailed("0" * 64, token_rfc, "RFC_3161")
    assert ok is False and status == "INVALID"
    assert tsa_client.verify_timestamp("0" * 64, token_rfc, "RFC_3161") is False

    # Also test with signed_data ContentInfo wrapper
    signed_resp = tsp.TimeStampResp({
        "status": tsp.PKIStatusInfo({"status": 0}),
        "time_stamp_token": cms.ContentInfo({
            "content_type": "signed_data",
            "content": cms.SignedData({
                "version": 3,
                "digest_algorithms": [algos.DigestAlgorithm({"algorithm": "sha256"})],
                "encap_content_info": cms.EncapsulatedContentInfo({
                    "content_type": "1.2.840.113549.1.9.16.1.4",
                    "content": tst_info,
                }),
                "signer_infos": [],
            }),
        }),
    })
    b64_content_info = base64.b64encode(signed_resp["time_stamp_token"].dump()).decode("ascii")
    ok, status = tsa_client.verify_timestamp_detailed(sha, b64_content_info, "RFC_3161")
    assert ok is False and status == "IMPRINT_ONLY_UNVERIFIED_SIGNATURE"
    assert tsa_client.verify_timestamp(sha, b64_content_info, "RFC_3161") is False
    ok, status = tsa_client.verify_timestamp_detailed("0" * 64, b64_content_info, "RFC_3161")
    assert ok is False and status == "INVALID"
    assert tsa_client.verify_timestamp("0" * 64, b64_content_info, "RFC_3161") is False

    # Case 3: Async request execution with mocked TSA endpoint
    monkeypatch.setenv("ARGON_TSA_URL", "https://tsa.example.org/timestamp")
    client_with_tsa = TimestampAuthorityClient()

    class MockAsyncResponse:
        content = signed_resp.dump()
        status_code = 200
        def raise_for_status(self):
            pass

    async def mock_async_post(*args, **kwargs):
        return MockAsyncResponse()

    monkeypatch.setattr("httpx.AsyncClient.post", mock_async_post)
    token_out, type_out = client_with_tsa.request_timestamp(sha)
    assert type_out == "RFC_3161"
    ok, status = client_with_tsa.verify_timestamp_detailed(sha, token_out, type_out)
    assert ok is False and status == "IMPRINT_ONLY_UNVERIFIED_SIGNATURE"
    assert client_with_tsa.verify_timestamp(sha, token_out, type_out) is False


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


def test_crypto_uses_active_kms_key_provider(monkeypatch):
    from kms import MockKeyProvider, set_active_key_provider
    mock_data_key = Fernet.generate_key().decode()
    mock_audit_key = "x" * 32
    mock_p = MockKeyProvider(data_keys=[mock_data_key], audit_key=mock_audit_key)
    set_active_key_provider(mock_p)
    try:
        monkeypatch.delenv("ARGON_DATA_KEYS", raising=False)
        monkeypatch.delenv("ARGON_DATA_KEY", raising=False)
        ct = encrypt_field("classified_intel_via_kms")
        assert decrypt_field(ct) == "classified_intel_via_kms"
        assert config.audit_hmac_key() == mock_audit_key.encode("utf-8")
    finally:
        set_active_key_provider(None)


def test_snapshot_evidence_honest_timestamp_verification(client, analyst_headers):
    from asn1crypto import tsp, algos
    from tsa import make_local_hmac_token
    import hashlib

    sha_local = hashlib.sha256(b"local_payload").hexdigest()
    sha_rfc = hashlib.sha256(b"rfc_payload").hexdigest()

    local_token = make_local_hmac_token(sha_local, "2026-11-02T12:00:00Z")

    tst_info = tsp.TSTInfo({
        "version": 1,
        "policy": "1.2.3.4.1",
        "message_imprint": tsp.MessageImprint({
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
            "hashed_message": bytes.fromhex(sha_rfc),
        }),
        "serial_number": 9999,
        "gen_time": "20261102120000Z",
    })
    rfc_token = base64.b64encode(tst_info.dump()).decode("ascii")

    demo_tenant = os.getenv("ARGON_DEMO_TENANT", "ten-demo-01")
    with SessionLocal() as db:
        c = db.query(CaseModel).filter_by(id="CASE-TSA-01").first()
        if not c:
            db.add(CaseModel(id="CASE-TSA-01", tenant_id=demo_tenant, title="TSA Test Case", owner_id="usr-analyst-01"))
            db.commit()

        db.merge(SnapshotModel(
            id="snp-tsa-local",
            source_id="src-1",
            case_id="CASE-TSA-01",
            sha256=sha_local,
            timestamp_token=local_token,
            timestamp_type="LOCAL_HMAC",
            sanitised_text=encrypt_field("local sanitized markdown", tenant_id=demo_tenant),
        ))
        db.merge(SnapshotModel(
            id="snp-tsa-rfc",
            source_id="src-2",
            case_id="CASE-TSA-01",
            sha256=sha_rfc,
            timestamp_token=rfc_token,
            timestamp_type="RFC_3161",
            sanitised_text=encrypt_field("rfc sanitized markdown", tenant_id=demo_tenant),
        ))
        db.commit()

    # 1. Fetch local snapshot
    res_local = client.get("/v1/snapshots/snp-tsa-local", headers=analyst_headers)
    assert res_local.status_code == 200
    body_local = res_local.json()
    assert body_local["timestamp_valid"] is True
    assert body_local["timestamp_verification"] == "LOCAL_HMAC_VERIFIED"
    assert body_local["timestamp_type"] == "LOCAL_HMAC"

    # 2. Fetch RFC snapshot
    res_rfc = client.get("/v1/snapshots/snp-tsa-rfc", headers=analyst_headers)
    assert res_rfc.status_code == 200
    body_rfc = res_rfc.json()
    assert body_rfc["timestamp_valid"] is False  # Must be boolean False
    assert body_rfc["timestamp_verification"] == "IMPRINT_ONLY_UNVERIFIED_SIGNATURE"
    assert body_rfc["timestamp_type"] == "RFC_3161"


def test_kms_key_caching_and_call_count():
    from unittest.mock import MagicMock
    from kms import MockKeyProvider, set_active_key_provider, get_key_provider

    raw_key = Fernet.generate_key().decode()
    mock_p = MockKeyProvider(data_keys=[raw_key], audit_key="x" * 32)
    original_get_data_keys = mock_p.get_data_keys
    mock_p.get_data_keys = MagicMock(side_effect=original_get_data_keys)

    # Set active provider with 300s TTL
    set_active_key_provider(mock_p, ttl_seconds=300)

    try:
        # Perform 100 encrypt_field calls
        for i in range(100):
            ct = encrypt_field(f"payload_number_{i}")
            assert ct.startswith("enc:v1:")

        # The underlying KMS provider must be called exactly once across 100 calls
        assert mock_p.get_data_keys.call_count == 1

        # Audit key caching check
        mock_p.get_audit_key = MagicMock(side_effect=mock_p.get_audit_key)
        for _ in range(50):
            assert config.audit_hmac_key() == b"x" * 32
        assert mock_p.get_audit_key.call_count == 1
    finally:
        set_active_key_provider(None)


def test_kms_cache_refresh_on_decryption_failure():
    import time
    from kms import MockKeyProvider, set_active_key_provider, get_key_provider
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()

    # Create ciphertext under key_a
    mock_p = MockKeyProvider(data_keys=[key_a], audit_key="x" * 32)
    set_active_key_provider(mock_p)
    try:
        ct_a = encrypt_field("secret_rot_data")
        assert ct_a.startswith("enc:v1:")

        # Simulate key rotation in provider to [key_b, key_a]
        # But artificially prime the cache with ONLY key_b
        mock_p._data_keys = [key_b, key_a]
        cached_prov = get_key_provider()
        cached_prov._cached_data_keys = [key_b]
        cached_prov._data_keys_expiry = time.time() + 9999

        # Decrypting ct_a with [key_b] fails initially, which triggers failure refresh,
        # reloading [key_b, key_a] from mock_p, and decrypting successfully!
        plain = decrypt_field(ct_a)
        assert plain == "secret_rot_data"

        # Completely invalid token still raises InvalidToken even after refresh
        with pytest.raises(InvalidToken):
            decrypt_field("enc:v1:gAAAAABinvalidtokenfortestingcorruption12345==")
    finally:
        set_active_key_provider(None)




