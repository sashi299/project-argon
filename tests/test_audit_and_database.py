import threading
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError
from database import (init_db, SessionLocal, engine, PersistentAuditLedger, AuditLogModel, CaseModel,
                      SnapshotModel, EntityModel, make_timestamp_token, verify_timestamp_token, purge_expired_cases)
from datetime import datetime, timezone, timedelta


def test_chain_links_and_verifies():
    init_db()
    led = PersistentAuditLedger()
    a, b = led.append("t", "u", "A", "o1"), led.append("t", "u", "B", "o2")
    assert b["hash_prev"] == a["hash_this"] and led.verify_integrity()[0] is True


def test_update_and_delete_blocked_by_triggers():
    PersistentAuditLedger().append("t", "u", "A", "o")
    with SessionLocal() as db:
        with pytest.raises(DatabaseError):
            db.execute(text("UPDATE audit_logs SET actor='evil'"))
            db.commit()
    with SessionLocal() as db:
        with pytest.raises(DatabaseError):
            db.execute(text("DELETE FROM audit_logs"))
            db.commit()


def test_tamper_detected_even_if_attacker_drops_triggers():
    led = PersistentAuditLedger()
    led.append("t", "u", "TAMPER_TARGET", "o")
    with engine.begin() as c:
        if engine.dialect.name == "sqlite":
            c.execute(text("DROP TRIGGER audit_logs_no_update"))
        else:
            c.execute(text("DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs"))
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
        if engine.dialect.name == "sqlite":
            c.execute(text("DROP TRIGGER audit_logs_no_delete"))
        else:
            c.execute(text("DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs"))
        c.execute(text("DELETE FROM audit_logs WHERE id = (SELECT MAX(id) FROM audit_logs)"))
    ok, reason = led.verify_integrity()
    assert ok is False and ("Truncation" in reason or "Checkpoint" in reason)
    # repair test DB so later tests run: drop the poisoned checkpoint, restore triggers
    with engine.begin() as c:
        if engine.dialect.name == "sqlite":
            c.execute(text("DROP TRIGGER audit_checkpoints_no_delete"))
        else:
            c.execute(text("DROP TRIGGER IF EXISTS audit_ckpt_append_only ON audit_checkpoints"))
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
    for t in ts:
        t.start()
    for t in ts:
        t.join()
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


def _mp_audit_worker(worker_id: int, num_appends: int, return_queue, db_url: str):
    import os
    os.environ["DATABASE_URL"] = db_url
    from database import PersistentAuditLedger, engine
    engine.dispose()
    led = PersistentAuditLedger()
    try:
        for i in range(num_appends):
            led.append("ten-test-01", f"mp_worker_{worker_id}", "CONC_MP", f"item_{i}")
        return_queue.put((worker_id, True, None))
    except Exception as exc:
        return_queue.put((worker_id, False, str(exc)))


def test_postgres_multiprocessing_concurrency():
    from conftest import is_postgres
    if not is_postgres():
        pytest.skip("Test requires PostgreSQL backend (run with --postgres)")
    import os
    import multiprocessing
    db_url = os.environ.get("DATABASE_URL", "")
    queue = multiprocessing.Queue()
    num_processes = 8
    num_appends_per_worker = 50

    processes = [
        multiprocessing.Process(target=_mp_audit_worker, args=(i, num_appends_per_worker, queue, db_url))
        for i in range(num_processes)
    ]
    for p in processes:
        p.start()
    for p in processes:
        p.join(timeout=60)

    results = []
    while not queue.empty():
        results.append(queue.get())

    assert len(results) == num_processes, f"Expected {num_processes} results, got {len(results)}"
    for w_id, ok, err in results:
        assert ok is True, f"Worker {w_id} failed with error: {err}"

    led = PersistentAuditLedger()
    ok, reason = led.verify_integrity()
    assert ok is True, f"Ledger integrity verification failed: {reason}"
    with SessionLocal() as db:
        prevs = [r.hash_prev for r in db.query(AuditLogModel).filter_by(action="CONC_MP").all()]
        assert len(prevs) == num_processes * num_appends_per_worker
        assert len(prevs) == len(set(prevs)), "Duplicate hash_prev found in ledger chain!"


def test_postgres_least_privilege_role_and_triggers():
    from conftest import is_postgres
    if not is_postgres():
        pytest.skip("Test requires PostgreSQL backend (run with --postgres)")
    import os
    import re
    from sqlalchemy import create_engine

    # 1. Test append-only trigger directly with standard engine (owner/admin)
    PersistentAuditLedger().append("ten-test-01", "u", "PG_TRIGGER_TEST", "obj")
    with SessionLocal() as db:
        with pytest.raises(DatabaseError):
            db.execute(text("UPDATE audit_logs SET actor='attacker' WHERE action='PG_TRIGGER_TEST'"))
            db.commit()
    with SessionLocal() as db:
        with pytest.raises(DatabaseError):
            db.execute(text("DELETE FROM audit_logs WHERE action='PG_TRIGGER_TEST'"))
            db.commit()

    # 2. Test least-privilege role argon_app
    base_url = os.environ.get("DATABASE_URL", "")
    app_url = re.sub(r"://([^:]+):([^@]+)@", "://argon_app:argon_app_pass@", base_url)
    try:
        app_engine = create_engine(app_url)
        with app_engine.connect() as conn:
            # argon_app can select and insert
            res = conn.execute(text("SELECT count(*) FROM audit_logs"))
            assert res.scalar() >= 1
            # argon_app CANNOT update or delete
            with pytest.raises(DatabaseError):
                conn.execute(text("UPDATE audit_logs SET actor='malicious'"))
                conn.commit()
            with pytest.raises(DatabaseError):
                conn.execute(text("DELETE FROM audit_logs"))
                conn.commit()
    except Exception as exc:
        if "password authentication failed" in str(exc).lower() or "role \"argon_app\" does not exist" in str(exc).lower():
            pytest.skip(f"argon_app role not available in this test environment: {exc}")
        raise
