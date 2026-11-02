"""ARGON admin CLI (run from backend/):
    python manage.py create-tenant TENANT_ID "Display Name"
    python manage.py create-user  TENANT_ID EMAIL ROLE            # ROLE = analyst | admin | auditor ; prompts for password
    python manage.py rotate-data-key [--batch-size 100] [--dry-run]
Prints the TOTP provisioning URI (scan it in an authenticator app). Users are never overwritten.
"""
import getpass
import logging
import sys
import uuid
from typing import Dict, Any, Optional

import pyotp

log = logging.getLogger("argon.manage")

from database import (
    SessionLocal,
    init_db,
    create_tenant,
    create_user,
    QueryModel,
    SnapshotModel,
    EntityModel,
    SummaryModel,
    CaseModel,
    TaskModel,
    SYSTEM_TENANT_ID,
    CATALOG_CASE_ID,
)
from crypto import rotate_field, PREFIX


def rotate_data_keys(batch_size: int = 100, dry_run: bool = False) -> Dict[str, Any]:
    """Re-encrypt all encrypted fields in the database under the current primary key.
    Processes rows in batches with progress logging and dry-run support.
    """
    total_scanned = 0
    total_re_encrypted = 0
    total_failed = 0

    with SessionLocal() as db:
        # 1. Rotate QueryModel.text_enc
        queries = db.query(QueryModel).filter(QueryModel.text_enc.like(f"{PREFIX}%")).all()
        for i, q in enumerate(queries, 1):
            total_scanned += 1
            old_val = q.text_enc
            try:
                new_val = rotate_field(old_val, tenant_id=q.tenant_id)
                if new_val != old_val:
                    total_re_encrypted += 1
                    if not dry_run:
                        q.text_enc = new_val
            except Exception as exc:
                total_failed += 1
                log.warning("Failed to rotate QueryModel %s: %s", q.id, exc)
            if not dry_run and i % batch_size == 0:
                db.commit()
                print(f"[QueryModel] Processed {i}/{len(queries)} rows...")

        if not dry_run:
            db.commit()

        # 2. Rotate SnapshotModel.sanitised_text
        snapshots = db.query(SnapshotModel).filter(SnapshotModel.sanitised_text.like(f"{PREFIX}%")).all()
        for i, snap in enumerate(snapshots, 1):
            total_scanned += 1
            tenant_id = snap.case.tenant_id if snap.case else (SYSTEM_TENANT_ID if snap.case_id == CATALOG_CASE_ID else None)
            old_val = snap.sanitised_text
            try:
                new_val = rotate_field(old_val, tenant_id=tenant_id)
                if new_val != old_val:
                    total_re_encrypted += 1
                    if not dry_run:
                        snap.sanitised_text = new_val
            except Exception as exc:
                total_failed += 1
                log.warning("Failed to rotate SnapshotModel %s: %s", snap.id, exc)
            if not dry_run and i % batch_size == 0:
                db.commit()
                print(f"[SnapshotModel] Processed {i}/{len(snapshots)} rows...")

        if not dry_run:
            db.commit()

        # 3. Rotate EntityModel.value_enc
        entities = db.query(EntityModel).filter(EntityModel.value_enc.like(f"{PREFIX}%")).all()
        for i, ent in enumerate(entities, 1):
            total_scanned += 1
            tenant_id = ent.snapshot.case.tenant_id if (ent.snapshot and ent.snapshot.case) else (SYSTEM_TENANT_ID if (ent.snapshot and ent.snapshot.case_id == CATALOG_CASE_ID) else None)
            old_val = ent.value_enc
            try:
                new_val = rotate_field(old_val, tenant_id=tenant_id)
                if new_val != old_val:
                    total_re_encrypted += 1
                    if not dry_run:
                        ent.value_enc = new_val
            except Exception as exc:
                total_failed += 1
                log.warning("Failed to rotate EntityModel %s: %s", ent.id, exc)
            if not dry_run and i % batch_size == 0:
                db.commit()
                print(f"[EntityModel] Processed {i}/{len(entities)} rows...")

        if not dry_run:
            db.commit()

        # 4. Rotate SummaryModel.text
        summaries = db.query(SummaryModel).filter(SummaryModel.text.like(f"{PREFIX}%")).all()
        for i, sm in enumerate(summaries, 1):
            total_scanned += 1
            tenant_id = None
            if sm.task_id:
                task = db.query(TaskModel).filter_by(id=sm.task_id).first()
                if task and task.query_id:
                    q = db.query(QueryModel).filter_by(id=task.query_id).first()
                    if q:
                        tenant_id = q.tenant_id
            old_val = sm.text
            try:
                new_val = rotate_field(old_val, tenant_id=tenant_id)
                if new_val != old_val:
                    total_re_encrypted += 1
                    if not dry_run:
                        sm.text = new_val
            except Exception as exc:
                total_failed += 1
                log.warning("Failed to rotate SummaryModel %s: %s", sm.id, exc)
            if not dry_run and i % batch_size == 0:
                db.commit()
                print(f"[SummaryModel] Processed {i}/{len(summaries)} rows...")

        if not dry_run:
            db.commit()

    action = "DRY-RUN scanned" if dry_run else "Re-encrypted"
    print(f"Key rotation complete: {action} {total_scanned} records, {total_re_encrypted} identified for update, {total_failed} failures.")
    return {
        "scanned": total_scanned,
        "re_encrypted": 0 if dry_run else total_re_encrypted,
        "would_re_encrypt": total_re_encrypted,
        "failed": total_failed,
        "dry_run": dry_run,
    }


def main(argv):
    init_db()
    if len(argv) >= 4 and argv[1] == "create-tenant":
        with SessionLocal() as db:
            t = create_tenant(db, argv[2], argv[3])
            print(f"tenant ready: {t.id} ({t.name})")
    elif len(argv) >= 2 and argv[1] == "rotate-data-key":
        dry_run = "--dry-run" in argv
        batch_size = 100
        for i, arg in enumerate(argv):
            if arg == "--batch-size" and i + 1 < len(argv):
                try:
                    batch_size = int(argv[i + 1])
                except ValueError:
                    pass
        res = rotate_data_keys(batch_size=batch_size, dry_run=dry_run)
        print(f"Result: {res}")
    elif len(argv) == 5 and argv[1] == "create-user":
        _, _, tenant_id, email, role = argv
        password = getpass.getpass("Password (min 12 chars): ")
        with SessionLocal() as db:
            user, secret = create_user(db, f"usr-{uuid.uuid4().hex[:8]}", tenant_id, email, role, password)
            print("user created:", user.email, user.role)
            print("TOTP secret:", secret)
            print("Provisioning URI:", pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="ARGON"))
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
