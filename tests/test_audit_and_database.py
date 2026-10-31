import threading
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError
from database import (init_db, SessionLocal, engine, PersistentAuditLedger, AuditLogModel, AuditCheckpointModel, CaseModel,
                      SnapshotModel, EntityModel, make_timestamp_token, verify_timestamp_token, purge_expired_cases)
from datetime import datetime, timezone, timedelta


def test_chain_links_and_verifies():
    init_db(); led = PersistentAuditLedger()
    a, b = led.append("t", "u", "A", "o1"), led.append("t", "u", "B", "o2")
    assert b["hash_prev"] == a["hash_this"] and led.verify_integrity()[0] is True


def test_update_and_delete_blocked_by_triggers():
    PersistentAuditLedger().append("t", "u", "A", "o")
    with SessionLocal() as db:
        with pytest.raises(DatabaseError):
            db.execute(text("UPDATE audit_logs SET actor='evil'")); db.commit()
    with SessionLocal() as db:
        with pytest.raises(DatabaseError):
            db.execute(text("DELETE FROM audit_logs")); db.commit()


def test_tamper_detected_even_if_attacker_drops_triggers():
    led = PersistentAuditLedger(); led.append("t", "u", "TAMPER_TARGET", "o")
    with engine.begin() as c:
        c.execute(text("DROP TRIGGER audit_logs_no_update"))
        c.execute(text("UPDATE audit_logs SET actor='malicious' WHERE action='TAMPER_TARGET'"))
    ok, reason = led.verify_integrity()
    assert ok is False and "Tampered hash" in reason
    with engine.begin() as c:     # restore for following tests
        c.execute(text("UPDATE audit_logs SET actor='u' WHERE action='TAMPER_TARGET'"))
    init_db()
    assert led.verify_integrity()[0] is True


def test_truncation_detected_via_signed_checkpoint():
    led = PersistentAuditLedger()
    for i in range(3):
        led.append("t", "u", "PRE_CKPT", str(i))
    cp = led.create_checkpoint()
    with engine.begin() as c:
        c.execute(text("DROP TRIGGER audit_logs_no_delete"))
        c.execute(text("DELETE FROM audit_logs WHERE id = (SELECT MAX(id) FROM audit_logs)"))
    ok, reason = led.verify_integrity()
    assert ok is False and ("Truncation" in reason or "Checkpoint" in reason)
    # repair test DB so later tests run: drop the poisoned checkpoint, restore triggers
    with engine.begin() as c:
        c.execute(text("DROP TRIGGER audit_checkpoints_no_delete"))
        c.execute(text("DELETE FROM audit_checkpoints WHERE record_count >= :n"), {"n": cp["record_count"]})
    init_db()
    assert led.verify_integrity()[0] is True


def test_concurrent_appends_do_not_fork_chain():
    led = PersistentAuditLedger()
    errs = []

    def worker(n):
        try:
            for i in range(10):
                led.append("t", f"w{n}", "CONC", str(i))
        except Exception as e:      # pragma: no cover
            errs.append(e)
    ts = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert not errs and led.verify_integrity()[0] is True
    with SessionLocal() as db:
        prevs = [r.hash_prev for r in db.query(AuditLogModel).all()]
        assert len(prevs) == len(set(prevs))


def test_timestamp_token_roundtrip_and_tamper():
    tok = make_timestamp_token("ab" * 32, "2026-10-31T00:00:00+00:00")
    assert verify_timestamp_token("ab" * 32, tok) and not verify_timestamp_token("cd" * 32, tok) and not verify_timestamp_token("ab" * 32, tok + "0")


def test_retention_purge_cascades():
    with SessionLocal() as db:
        db.add(CaseModel(id="CASE-OLD-1", tenant_id="ten-test-01", title="old", owner_id="u", retention_days=30,
                         created_at=datetime.now(timezone.utc) - timedelta(days=90)))
        db.add(SnapshotModel(id="snp-old-1", case_id="CASE-OLD-1", sha256="0" * 64, sanitised_text="x"))
        db.add(EntityModel(snapshot_id="snp-old-1", type="email", value_enc="a@b.c", confidence=1.0))
        db.commit()
    assert purge_expired_cases("ten-test-01") >= 1
    with SessionLocal() as db:
        assert db.query(CaseModel).filter_by(id="CASE-OLD-1").first() is None
        assert db.query(SnapshotModel).filter_by(id="snp-old-1").first() is None


def test_no_hardcoded_credentials_in_source():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    banned = ["argon_secure_2026", "argon_admin_2026", "JBSWY3DPEHPK3PXP", "argon_super_secret_jwt_key", "argon_sec_password"]
    for f in list(root.rglob("*.py")) + list(root.rglob("*.ts*")) + list(root.rglob("*.yml")):
        if "node_modules" in f.parts or ".next" in f.parts or f.name == "test_audit_and_database.py":
            continue
        txt = f.read_text(errors="ignore")
        for b in banned:
            assert b not in txt, f"{b} found in {f}"
