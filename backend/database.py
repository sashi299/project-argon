import os
import hmac
import hashlib
import secrets
import threading
from datetime import datetime, timezone, timedelta
from typing import Optional, Any

import config

from sqlalchemy import (
    create_engine, Column, String, Integer, Float, Text, Boolean, DateTime, ForeignKey, text
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, sessionmaker, relationship

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///argon_forensics.db")
SYSTEM_TENANT_ID = "ten-system"          # owns the shared crawler catalog; no users log in here
CATALOG_CASE_ID = "CASE-INDEX-CATALOG"

# Use connect_args for SQLite threading
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, echo=False)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

class Base(DeclarativeBase):
    pass

class TenantModel(Base):
    __tablename__ = "tenants"
    id = Column(String(64), primary_key=True)
    name = Column(String(128), nullable=False)
    plan = Column(String(64), default="TEAM")
    policy_id = Column(String(64), nullable=True)
    kms_key_ref = Column(String(128), default="local-software-vault")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class UserModel(Base):
    __tablename__ = "users"
    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(64), ForeignKey("tenants.id"), nullable=False)
    email = Column(String(128), unique=True, nullable=False)
    role = Column(String(32), default="analyst")  # analyst, admin, auditor
    password_hash = Column(String(256), nullable=True)
    totp_secret = Column(String(64), nullable=True)
    mfa_status = Column(Boolean, default=True)
    status = Column(String(32), default="ACTIVE")

class PolicyModel(Base):
    __tablename__ = "policies"
    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(64), ForeignKey("tenants.id"), nullable=False)
    allowed_categories = Column(Text, default="[]")  # JSON list
    blocked_categories = Column(Text, default="[]")  # JSON list
    domain_allowlist = Column(Text, default="[]")    # JSON list
    max_pages = Column(Integer, default=5)
    media_allowed = Column(Boolean, default=False)
    version = Column(Integer, default=1)

class CaseModel(Base):
    __tablename__ = "cases"
    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(64), ForeignKey("tenants.id"), nullable=False)
    title = Column(String(256), nullable=False)
    owner_id = Column(String(64), nullable=False)
    retention_days = Column(Integer, default=90)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    snapshots = relationship("SnapshotModel", back_populates="case", cascade="all, delete-orphan")

class QueryModel(Base):
    __tablename__ = "queries"
    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(64), ForeignKey("tenants.id"), nullable=False)
    user_id = Column(String(64), nullable=False)
    case_id = Column(String(64), ForeignKey("cases.id"), nullable=False)
    text_enc = Column(Text, nullable=False)
    purpose = Column(Text, nullable=False)
    policy_decision = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class TaskModel(Base):
    __tablename__ = "tasks"
    id = Column(String(64), primary_key=True)
    query_id = Column(String(64), ForeignKey("queries.id"), nullable=False)
    state = Column(String(32), default="QUEUED")  # QUEUED, RUNNING, SANITISING, ANALYSING, DONE, FAILED, BLOCKED
    sandbox_id = Column(String(64), nullable=True)
    started_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    ended_at = Column(DateTime(timezone=True), nullable=True)
    budget_json = Column(Text, default="{}")

class SourceModel(Base):
    __tablename__ = "sources"
    id = Column(String(64), primary_key=True)
    onion_url_hash = Column(String(64), nullable=False, index=True)
    category = Column(String(64), default="THREAT_LEAK_SITE")
    first_seen = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    status = Column(String(32), default="ACTIVE")
    reliability_score = Column(Float, default=0.85)

class SnapshotModel(Base):
    __tablename__ = "snapshots"
    id = Column(String(64), primary_key=True)
    source_id = Column(String(64), nullable=True)
    case_id = Column(String(64), ForeignKey("cases.id"), nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    captured_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    timestamp_token = Column(Text, nullable=True)
    timestamp_type = Column(String(32), default="LOCAL_HMAC")
    sanitised_text = Column(Text, nullable=True)
    image_refs = Column(Text, default="[]")  # JSON list

    case = relationship("CaseModel", back_populates="snapshots")
    entities = relationship("EntityModel", back_populates="snapshot", cascade="all, delete-orphan")

class EntityModel(Base):
    __tablename__ = "entities"
    id = Column(Integer, primary_key=True, autoincrement=True)
    snapshot_id = Column(String(64), ForeignKey("snapshots.id"), nullable=False)
    type = Column(String(64), nullable=False)
    value_enc = Column(Text, nullable=False)
    confidence = Column(Float, default=1.0)

    snapshot = relationship("SnapshotModel", back_populates="entities")

class SummaryModel(Base):
    __tablename__ = "summaries"
    id = Column(String(64), primary_key=True)
    task_id = Column(String(64), ForeignKey("tasks.id"), nullable=False)
    text = Column(Text, nullable=False)
    citations_json = Column(Text, default="[]")
    unsupported_flags = Column(Text, default="[]")

class IncidentModel(Base):
    __tablename__ = "incidents"
    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(64), nullable=False)
    task_id = Column(String(64), nullable=False)
    type = Column(String(64), nullable=False)
    handled_by = Column(String(64), default="SECURITY_AUTOMATION")
    status = Column(String(32), default="SEALED")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class AuditLogModel(Base):
    __tablename__ = "audit_logs"
    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(64), nullable=False)
    actor = Column(String(128), nullable=False)
    action = Column(String(160), nullable=False)
    object = Column(String(256), nullable=False)
    hash_prev = Column(String(64), nullable=False, unique=True)   # unique => chain cannot fork
    hash_this = Column(String(64), nullable=False)
    ts = Column(String(64), nullable=False)

class AuditCheckpointModel(Base):
    """HMAC-signed anchor of (record_count, last_hash). Detects truncation of the ledger tail up to the checkpoint."""
    __tablename__ = "audit_checkpoints"
    id = Column(Integer, primary_key=True, autoincrement=True)
    record_count = Column(Integer, nullable=False)
    last_hash = Column(String(64), nullable=False)
    ts = Column(String(64), nullable=False)
    mac = Column(String(64), nullable=False)

class WatchlistModel(Base):
    __tablename__ = "watchlists"
    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(64), nullable=False, index=True)
    term = Column(String(256), nullable=False)
    match_type = Column(String(64), default="KEYWORD")  # KEYWORD, DOMAIN, CRYPTO_WALLET, EMAIL
    severity = Column(String(32), default="HIGH")       # CRITICAL, HIGH, MEDIUM, LOW
    alert_channel = Column(String(64), default="WEBHOOK")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class AlertModel(Base):
    __tablename__ = "alerts"
    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(64), nullable=False, index=True)
    watchlist_id = Column(String(64), ForeignKey("watchlists.id"), nullable=False)
    matched_term = Column(String(512), nullable=False)
    source_url = Column(String(2048), nullable=False)
    snapshot_id = Column(String(64), nullable=True)
    severity = Column(String(32), default="HIGH")
    excerpt = Column(Text, nullable=False)
    status = Column(String(32), default="NEW")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


# ----------------------------------------------------------------------------------------------
# Evidence timestamp token (LOCAL HMAC token - NOT an RFC 3161 trusted timestamp; see docs)
# ----------------------------------------------------------------------------------------------
from tsa import (
    make_local_hmac_token as make_timestamp_token,
    verify_timestamp_token,
    create_timestamp_token,
)

__all__ = [
    "TenantModel", "UserModel", "PolicyModel", "CaseModel", "QueryModel", "TaskModel",
    "SourceModel", "SnapshotModel", "EntityModel", "SummaryModel", "IncidentModel",
    "AuditLogModel", "AuditCheckpointModel", "WatchlistModel", "AlertModel",
    "PersistentAuditLedger", "SessionLocal", "engine", "init_db",
    "SYSTEM_TENANT_ID", "CATALOG_CASE_ID", "purge_expired_cases",
    "make_timestamp_token", "verify_timestamp_token", "create_timestamp_token",
]


# ----------------------------------------------------------------------------------------------
# Initialisation
# ----------------------------------------------------------------------------------------------
_AUDIT_TRIGGERS = [
    ("audit_logs_no_update", "BEFORE UPDATE ON audit_logs"),
    ("audit_logs_no_delete", "BEFORE DELETE ON audit_logs"),
    ("audit_checkpoints_no_update", "BEFORE UPDATE ON audit_checkpoints"),
    ("audit_checkpoints_no_delete", "BEFORE DELETE ON audit_checkpoints"),
]

def _install_sqlite_append_only_triggers(conn):
    for name, when in _AUDIT_TRIGGERS:
        conn.execute(text(
            f"CREATE TRIGGER IF NOT EXISTS {name} {when} BEGIN SELECT RAISE(ABORT, 'audit tables are append-only'); END;"
        ))

def init_db():
    if config.IS_DEV or os.getenv("ARGON_ENV") == "test":
        Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        if engine.dialect.name == "sqlite":
            _install_sqlite_append_only_triggers(conn)
        # Postgres: schema migrations and audit hardening triggers applied via Alembic / DBA scripts

    with SessionLocal() as db:
        if not db.query(TenantModel).filter_by(id=SYSTEM_TENANT_ID).first():
            db.add(TenantModel(id=SYSTEM_TENANT_ID, name="ARGON System Catalog", plan="SYSTEM"))
            db.commit()
        if not db.query(CaseModel).filter_by(id=CATALOG_CASE_ID).first():
            db.add(CaseModel(id=CATALOG_CASE_ID, tenant_id=SYSTEM_TENANT_ID, title="Shared crawler catalog", owner_id="system"))
            db.commit()

    if os.getenv("ARGON_SEED_DEMO") == "1":
        _seed_demo()

def create_tenant(db, tenant_id: str, name: str, plan: str = "TEAM") -> TenantModel:
    tenant = db.query(TenantModel).filter_by(id=tenant_id).first()
    if tenant:
        return tenant
    tenant = TenantModel(id=tenant_id, name=name, plan=plan, policy_id=f"pol-{tenant_id}")
    db.add(tenant)
    db.add(PolicyModel(id=f"pol-{tenant_id}", tenant_id=tenant_id))
    db.commit()
    return tenant

def create_user(db, user_id: str, tenant_id: str, email: str, role: str, password: str, totp_secret: str | None = None) -> tuple[UserModel, str]:
    """Create a user (never overwrites). Returns (user, totp_secret)."""
    from auth import hash_password, generate_totp_secret  # local import: auth imports this module
    if role not in ("analyst", "admin", "auditor"):
        raise ValueError("role must be analyst, admin or auditor")
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    existing = db.query(UserModel).filter_by(email=email.strip().lower()).first()
    if existing:
        raise ValueError(f"user {email} already exists")
    secret = totp_secret or generate_totp_secret()
    user = UserModel(id=user_id, tenant_id=tenant_id, email=email.strip().lower(), role=role,
                     password_hash=hash_password(password), totp_secret=secret, mfa_status=True)
    db.add(user)
    db.commit()
    return user, secret

def _seed_demo():
    """DEV/DEMO ONLY (ARGON_SEED_DEMO=1). Creates a demo tenant + users if absent. Never overwrites existing users.
    Passwords come from env (ARGON_DEMO_ANALYST_PASSWORD / ARGON_DEMO_ADMIN_PASSWORD) or are random and printed once."""
    tenant_id = os.getenv("ARGON_DEMO_TENANT", "ten-demo-01")
    with SessionLocal() as db:
        create_tenant(db, tenant_id, "ARGON Demo Tenant", plan="TEAM")
        shared_totp = os.getenv("ARGON_DEMO_TOTP_SECRET") or None
        for uid, email, role, env_name in (
            ("usr-analyst-01", "analyst@org.local", "analyst", "ARGON_DEMO_ANALYST_PASSWORD"),
            ("usr-admin-01", "admin@org.local", "admin", "ARGON_DEMO_ADMIN_PASSWORD"),
        ):
            if db.query(UserModel).filter_by(email=email).first():
                continue
            password = os.getenv(env_name) or secrets.token_urlsafe(18)
            user, secret = create_user(db, uid, tenant_id, email, role, password, shared_totp)
            if not os.getenv(env_name):
                print(f"[ARGON DEMO SEED] {email} password={password} totp_secret={secret}  (shown once; dev only)")
        if not db.query(CaseModel).filter_by(id="CASE-2026-DFIR-09").first():
            db.add(CaseModel(id="CASE-2026-DFIR-09", tenant_id=tenant_id, title="Ransomware Leak Triage (demo)", owner_id="usr-analyst-01"))
        if not db.query(WatchlistModel).filter_by(id=f"wtch-{tenant_id}-1").first():
            db.add_all([
                WatchlistModel(id=f"wtch-{tenant_id}-1", tenant_id=tenant_id, term="shadowleak@proton.me", match_type="EMAIL", severity="CRITICAL"),
                WatchlistModel(id=f"wtch-{tenant_id}-2", tenant_id=tenant_id, term="syntheticfixtureaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", match_type="DOMAIN", severity="HIGH"),
            ])
        db.commit()


# ----------------------------------------------------------------------------------------------
# Tamper-evident audit ledger
# ----------------------------------------------------------------------------------------------
GENESIS_HASH = "0" * 64
CHECKPOINT_EVERY = 25
_ledger_lock = threading.Lock()

class PersistentAuditLedger:
    """Hash-chained, append-only audit trail.

    Guarantees (and limits):
      * append is serialised (process lock + UNIQUE(hash_prev) so a forked chain is rejected by the DB; Postgres also takes an advisory lock)
      * SQLite triggers block UPDATE/DELETE; an attacker with raw file access can drop triggers, but verify_integrity() then detects edits
      * signed checkpoints detect truncation of records up to the latest checkpoint
      * NOT protected: truncation after the newest checkpoint, or full replacement by someone holding ARGON_AUDIT_KEY.
        Anchor checkpoints externally (WORM storage / transparency log) for stronger guarantees.
    """
    def __init__(self):
        init_db()

    @staticmethod
    def _last(db):
        return db.query(AuditLogModel).order_by(AuditLogModel.id.desc()).first()

    def get_last_hash(self) -> str:
        with SessionLocal() as db:
            last = self._last(db)
            return last.hash_this if last else GENESIS_HASH

    def append(self, tenant_id: str, actor: str, action: str, obj_ref: str) -> dict:
        import time
        import random
        last_exc = None
        for _ in range(16):
            with _ledger_lock:
                try:
                    with SessionLocal() as db:
                        if engine.dialect.name == "postgresql":
                            db.execute(text("SELECT pg_advisory_xact_lock(731400)"))
                        last = self._last(db)
                        prev_hash = last.hash_this if last else GENESIS_HASH
                        if last and last.id and last.id.startswith("aud-"):
                            try:
                                seq = int(last.id.split("-", 1)[1]) + 1
                            except ValueError:
                                seq = db.query(AuditLogModel).count() + 1
                        else:
                            seq = db.query(AuditLogModel).count() + 1
                        rec_id = f"aud-{seq:08d}"
                        ts = datetime.now(timezone.utc).isoformat()
                        payload = f"{prev_hash}|{tenant_id}|{actor}|{action}|{obj_ref}|{ts}"
                        hash_this = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                        db.add(AuditLogModel(id=rec_id, tenant_id=tenant_id, actor=actor, action=action[:160],
                                             object=str(obj_ref)[:256], hash_prev=prev_hash, hash_this=hash_this, ts=ts))
                        db.commit()
                        if seq % CHECKPOINT_EVERY == 0:
                            self._write_checkpoint(db, seq, hash_this)
                        return {"id": rec_id, "tenant_id": tenant_id, "actor": actor, "action": action[:160],
                                "object": str(obj_ref)[:256], "hash_prev": prev_hash, "hash_this": hash_this, "ts": ts}
                except IntegrityError as exc:   # another process appended concurrently -> retry on the new tail
                    last_exc = exc
            # Non-cryptographic jitter for database retry backoff
            time.sleep(random.uniform(0.01, 0.05))  # nosec B311
        raise RuntimeError(f"audit append failed after retries: {last_exc}")

    @staticmethod
    def _checkpoint_mac(count: int, last_hash: str, ts: str) -> str:
        return hmac.new(config.audit_hmac_key(), f"ckpt|{count}|{last_hash}|{ts}".encode(), hashlib.sha256).hexdigest()

    def _write_checkpoint(self, db, count: int, last_hash: str):
        ts = datetime.now(timezone.utc).isoformat()
        db.add(AuditCheckpointModel(record_count=count, last_hash=last_hash, ts=ts, mac=self._checkpoint_mac(count, last_hash, ts)))
        db.commit()

    def create_checkpoint(self) -> dict:
        with _ledger_lock, SessionLocal() as db:
            count = db.query(AuditLogModel).count()
            last = self._last(db)
            last_hash = last.hash_this if last else GENESIS_HASH
            self._write_checkpoint(db, count, last_hash)
            return {"record_count": count, "last_hash": last_hash}

    def verify_integrity(self, external: bool = False, anchor_store: Any = None) -> tuple[bool, Optional[str]]:
        with SessionLocal() as db:
            records = db.query(AuditLogModel).order_by(AuditLogModel.id.asc()).all()
            checkpoints = db.query(AuditCheckpointModel).order_by(AuditCheckpointModel.id.asc()).all()
            curr_prev = GENESIS_HASH
            for r in records:
                if r.hash_prev != curr_prev:
                    return False, f"Broken chain at record {r.id}: expected prev {curr_prev}, got {r.hash_prev}"
                payload = f"{r.hash_prev}|{r.tenant_id}|{r.actor}|{r.action}|{r.object}|{r.ts}"
                expected_this = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                if r.hash_this != expected_this:
                    return False, f"Tampered hash at record {r.id}: expected {expected_this}, got {r.hash_this}"
                curr_prev = r.hash_this
            for c in checkpoints:
                if not hmac.compare_digest(c.mac, self._checkpoint_mac(c.record_count, c.last_hash, c.ts)):
                    return False, f"Checkpoint {c.id} signature invalid"
                if len(records) < c.record_count:
                    return False, f"Truncation detected: checkpoint {c.id} anchors {c.record_count} records, ledger has {len(records)}"
                if records[c.record_count - 1].hash_this != c.last_hash if c.record_count else False:
                    return False, f"Checkpoint {c.id} does not match record {c.record_count}"

            if external:
                from audit_anchoring import verify_external_anchors
                ext_valid, ext_msg = verify_external_anchors(anchor_store)
                if not ext_valid:
                    return False, ext_msg
                return True, f"VERIFIED_VALID ({ext_msg})"

            if not records:
                return True, "EMPTY_LEDGER"
            return True, "VERIFIED_VALID"


# ----------------------------------------------------------------------------------------------
# Retention (FR-14 / privacy model): delete cases older than their retention_days
# ----------------------------------------------------------------------------------------------
def purge_expired_cases(tenant_id: str, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    purged = 0
    with SessionLocal() as db:
        for case in db.query(CaseModel).filter_by(tenant_id=tenant_id).all():
            created = case.created_at
            if created is not None and created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            if created and case.retention_days is not None and created + timedelta(days=int(case.retention_days)) < now:
                db.delete(case)   # cascades to snapshots and entities
                purged += 1
        db.commit()
    return purged
