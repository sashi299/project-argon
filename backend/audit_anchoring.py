"""External append-only audit anchoring for Project ARGON.

Publishes HMAC-signed checkpoints to an external store (WORM / S3 Object Lock / Git / Local Directory)
to detect offline tampering, database truncation, or ledger rewrite even by someone holding ARGON_AUDIT_KEY.
"""
import os
import json
import logging
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Tuple, Optional
from pathlib import Path

from database import SessionLocal, AuditCheckpointModel

log = logging.getLogger("argon.audit_anchor")


class AuditAnchorStore(ABC):
    """Abstract interface for immutable, append-only external checkpoint stores."""

    @abstractmethod
    def publish_checkpoint(self, checkpoint: Dict[str, Any]) -> bool:
        """Publish a signed checkpoint dict to the external append-only store."""
        pass

    @abstractmethod
    def get_anchored_checkpoints(self) -> List[Dict[str, Any]]:
        """Retrieve all historically anchored checkpoints from the store."""
        pass

    @abstractmethod
    def store_name(self) -> str:
        """Return identifier of the active anchor store."""
        pass


class LocalDirectoryAnchorStore(AuditAnchorStore):
    """File-based append-only anchor store for testing and local transparent logs."""

    def __init__(self, anchor_dir: Optional[str] = None):
        dir_path = anchor_dir or os.getenv("ARGON_AUDIT_ANCHOR_DIR") or "audit_anchors"
        self.anchor_dir = Path(dir_path)
        self.anchor_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.anchor_dir / "checkpoints.jsonl"

    def publish_checkpoint(self, checkpoint: Dict[str, Any]) -> bool:
        try:
            line = json.dumps(checkpoint, sort_keys=True) + "\n"
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(line)
            return True
        except Exception as exc:
            log.error("Failed to append checkpoint to local anchor log: %s", exc)
            return False

    def get_anchored_checkpoints(self) -> List[Dict[str, Any]]:
        if not self.log_file.exists():
            return []
        checkpoints = []
        with open(self.log_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        checkpoints.append(json.loads(line))
                    except (json.JSONDecodeError, ValueError):
                        continue
        return checkpoints

    def store_name(self) -> str:
        return f"LocalDirectoryAnchorStore({self.anchor_dir})"


class S3ObjectLockAnchorStore(AuditAnchorStore):
    """S3 Object Lock append-only store enforcing WORM compliance retention."""

    def __init__(self, bucket: Optional[str] = None, prefix: str = "checkpoints/"):
        self.bucket = bucket or os.getenv("ARGON_AUDIT_S3_BUCKET")
        self.prefix = prefix

    def _check_boto(self):
        try:
            import boto3  # noqa: F401
        except ImportError:
            raise RuntimeError("boto3 required for S3ObjectLockAnchorStore")
        if not self.bucket:
            raise RuntimeError("ARGON_AUDIT_S3_BUCKET is required for S3ObjectLockAnchorStore")

    def publish_checkpoint(self, checkpoint: Dict[str, Any]) -> bool:
        self._check_boto()
        import boto3
        key = f"{self.prefix}checkpoint_{checkpoint['id']}.json"
        body = json.dumps(checkpoint, sort_keys=True).encode("utf-8")
        client = boto3.client("s3")
        client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=body,
            ContentType="application/json",
            ObjectLockMode="COMPLIANCE",
        )
        return True

    def get_anchored_checkpoints(self) -> List[Dict[str, Any]]:
        self._check_boto()
        import boto3
        client = boto3.client("s3")
        paginator = client.get_paginator("list_objects_v2")
        checkpoints = []
        for page in paginator.paginate(Bucket=self.bucket, Prefix=self.prefix):
            for obj in page.get("Contents", []):
                res = client.get_object(Bucket=self.bucket, Key=obj["Key"])
                data = json.loads(res["Body"].read().decode("utf-8"))
                checkpoints.append(data)
        return sorted(checkpoints, key=lambda c: c["id"])

    def store_name(self) -> str:
        return f"S3ObjectLockAnchorStore(s3://{self.bucket}/{self.prefix})"


_DEFAULT_ANCHOR_STORE: Optional[AuditAnchorStore] = None


def get_anchor_store() -> AuditAnchorStore:
    global _DEFAULT_ANCHOR_STORE
    if _DEFAULT_ANCHOR_STORE is not None:
        return _DEFAULT_ANCHOR_STORE

    store_type = os.getenv("ARGON_AUDIT_ANCHOR_STORE", "local").lower().strip()
    if store_type == "s3":
        return S3ObjectLockAnchorStore()
    return LocalDirectoryAnchorStore()


def set_anchor_store(store: Optional[AuditAnchorStore]):
    global _DEFAULT_ANCHOR_STORE
    _DEFAULT_ANCHOR_STORE = store


def publish_latest_checkpoint(anchor_store: Optional[AuditAnchorStore] = None) -> bool:
    """Fetch the latest signed checkpoint from database and publish to the anchor store."""
    store = anchor_store or get_anchor_store()
    with SessionLocal() as db:
        cp = db.query(AuditCheckpointModel).order_by(AuditCheckpointModel.id.desc()).first()
        if not cp:
            log.info("No audit checkpoints found to publish")
            return False
        checkpoint_dict = {
            "id": cp.id,
            "record_count": cp.record_count,
            "last_hash": cp.last_hash,
            "ts": cp.ts,
            "mac": cp.mac,
        }
        return store.publish_checkpoint(checkpoint_dict)


def verify_external_anchors(anchor_store: Optional[AuditAnchorStore] = None) -> Tuple[bool, str]:
    """Verify that all externally anchored checkpoints match internal database records."""
    store = anchor_store or get_anchor_store()
    anchored_list = store.get_anchored_checkpoints()
    if not anchored_list:
        return True, "No external anchors configured or recorded"

    with SessionLocal() as db:
        for anchored in anchored_list:
            db_cp = db.query(AuditCheckpointModel).filter_by(id=anchored["id"]).first()
            if not db_cp:
                return False, f"Anchor mismatch detected: Checkpoint {anchored['id']} exists in external store but missing in database (truncation detected)"
            if db_cp.record_count != anchored["record_count"]:
                return False, f"Anchor mismatch detected: Checkpoint {anchored['id']} record_count differs (DB={db_cp.record_count}, Anchor={anchored['record_count']})"
            if db_cp.last_hash != anchored["last_hash"]:
                return False, f"Anchor mismatch detected: Checkpoint {anchored['id']} last_hash differs (DB={db_cp.last_hash}, Anchor={anchored['last_hash']})"
            if db_cp.mac != anchored["mac"]:
                return False, f"Anchor mismatch detected: Checkpoint {anchored['id']} mac signature differs"

    return True, f"External anchors verified ({len(anchored_list)} checkpoints match immutable store)"
