"""Background crawler + watchlist matching (TRD s16, FR-15).

Seeds: simulated fixtures + check.torproject.org by default. Real onion seeds are operator-supplied via
ARGON_SEED_SOURCES_FILE (JSON list of {"url","category","reliability"}) AFTER legal review - none are bundled.
Crawled data is a SHARED catalogue (system tenant); alerts are created per watchlist owner (tenant-scoped).
"""
import asyncio
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List

import config
from database import (SessionLocal, SourceModel, SnapshotModel, EntityModel, WatchlistModel, AlertModel,
                      PersistentAuditLedger, SYSTEM_TENANT_ID, CATALOG_CASE_ID, make_timestamp_token)
from crypto import encrypt_field
from sandbox_bridge import execute_cdr_worker
from search_index import get_search_index
from security_policy import evaluate_query_policy

DEFAULT_SEEDS = [
    {"url": "fixture://dark_leak_broker", "category": "RANSOMWARE_LEAKS", "reliability": 0.50},
    {"url": "fixture://breach_forum_sample", "category": "BREACH_MARKET", "reliability": 0.50},
    {"url": "https://check.torproject.org/", "category": "NETWORK_DIAGNOSTICS", "reliability": 0.99},
]


def load_seed_sources() -> List[Dict[str, Any]]:
    seeds = [s for s in DEFAULT_SEEDS if config.allow_fixtures() or not str(s["url"]).startswith("fixture://")]
    path = os.getenv("ARGON_SEED_SOURCES_FILE")
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            seeds += [s for s in json.load(fh) if isinstance(s, dict) and "url" in s]
    return seeds


class DarkWebCrawlerService:
    def __init__(self):
        self.is_running = False
        self._lock = asyncio.Lock()
        self.last_run_time: str | None = None
        self.pages_crawled_count = 0
        self.alerts_triggered_count = 0
        self.audit_ledger = PersistentAuditLedger()

    def get_status(self, tenant_id: str | None = None) -> Dict[str, Any]:
        with SessionLocal() as db:
            wl = db.query(WatchlistModel).filter_by(is_active=True)
            al = db.query(AlertModel)
            if tenant_id:
                wl, al = wl.filter_by(tenant_id=tenant_id), al.filter_by(tenant_id=tenant_id)
            return {
                "is_running": self.is_running, "last_run_time": self.last_run_time,
                "pages_crawled_count": self.pages_crawled_count,
                "total_indexed_snapshots": db.query(SnapshotModel).filter_by(case_id=CATALOG_CASE_ID).count(),
                "total_extracted_iocs": db.query(EntityModel).count(),
                "total_alerts_triggered": al.count(), "active_watchlists": wl.count(),
            }

    async def run_crawl_cycle(self, actor: str = "CRAWLER_DAEMON") -> Dict[str, Any]:
        if self._lock.locked():
            return {"status": "ALREADY_RUNNING", "message": "A crawl cycle is already active."}
        async with self._lock:
            self.is_running = True
            start_ts = datetime.now(timezone.utc).isoformat()
            cycle_alerts = cycle_crawled = 0
            try:
                with SessionLocal() as db:
                    rules = [(w.id, w.tenant_id, w.term.lower(), w.severity) for w in db.query(WatchlistModel).filter_by(is_active=True).all()]

                for seed in load_seed_sources():
                    target_url = seed["url"]
                    allowed, _ = evaluate_query_policy("scheduled crawl", "scheduled catalogue crawl", "INVESTIGATOR", target_url)
                    if not allowed:
                        continue
                    task_id = f"tsk-crawl-{uuid.uuid4().hex[:6]}"
                    snapshot_id = f"snp-crawl-{uuid.uuid4().hex[:6]}"
                    out = await execute_cdr_worker(target_url, task_id)
                    if out.get("status") != "SANITIZED_OK":
                        continue
                    cycle_crawled += 1
                    self.pages_crawled_count += 1
                    md = out.get("sanitized_markdown", "")
                    low = md.lower()
                    sha = out.get("sha256", "N/A")
                    origin = "SIMULATED_FIXTURE" if out.get("simulated") else "CRAWLED"

                    with SessionLocal() as db:
                        source_hash = out.get("url_hash", "")
                        source = db.query(SourceModel).filter_by(onion_url_hash=source_hash).first()
                        if not source:
                            source = SourceModel(id=f"src-{uuid.uuid4().hex[:8]}", onion_url_hash=source_hash,
                                                 category=seed["category"], reliability_score=seed.get("reliability", 0.5))
                            db.add(source)
                        else:
                            source.last_seen = datetime.now(timezone.utc)
                        captured = datetime.now(timezone.utc)
                        db.add(SnapshotModel(id=snapshot_id, source_id=source.id, case_id=CATALOG_CASE_ID, sha256=sha, captured_at=captured,
                                             timestamp_token=make_timestamp_token(sha, captured.isoformat()), sanitised_text=encrypt_field(md, tenant_id=SYSTEM_TENANT_ID)))
                        entities = out.get("entities", [])
                        for ent in entities:
                            db.add(EntityModel(snapshot_id=snapshot_id, type=ent["type"], value_enc=encrypt_field(ent["value"], tenant_id=SYSTEM_TENANT_ID), confidence=ent["confidence"]))

                        first_lines = [line.strip("# *") for line in md.splitlines() if line.strip()]
                        title = (first_lines[0][:80] if first_lines else f"{seed['category']} - {target_url}")
                        get_search_index().index_snapshot(snapshot_id=snapshot_id, text=md, entities=entities, source_url=target_url,
                                                          category=seed["category"], title=title, reliability_score=seed.get("reliability", 0.5),
                                                          data_origin=origin)

                        for w_id, tenant_id, term, severity in rules:
                            if term and term in low:
                                matched = [ln.strip() for ln in md.splitlines() if term in ln.lower()]
                                excerpt = matched[0][:240] if matched else f"Matched keyword {term} on {target_url}"
                                db.add(AlertModel(id=f"alt-{uuid.uuid4().hex[:8]}", tenant_id=tenant_id, watchlist_id=w_id, matched_term=term,
                                                  source_url=target_url, snapshot_id=snapshot_id, severity=severity, excerpt=excerpt, status="NEW"))
                                cycle_alerts += 1
                                self.alerts_triggered_count += 1
                                self.audit_ledger.append(tenant_id, actor, "WATCHLIST_HIT", f"term={term}|src={target_url[:48]}")
                        db.commit()

                self.last_run_time = datetime.now(timezone.utc).isoformat()
                return {"status": "COMPLETED", "started_at": start_ts, "finished_at": self.last_run_time,
                        "pages_crawled": cycle_crawled, "alerts_triggered": cycle_alerts}
            finally:
                self.is_running = False
