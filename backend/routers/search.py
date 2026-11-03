"""backend/routers/search.py - Search index, crawler, watchlists, and alerts endpoints."""

import uuid
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query

from database import WatchlistModel, AlertModel
from dependencies import (
    get_db, audit, analyst_user, admin_user,
    crawler_service, INDEXED_DARKWEB_CORPUS,
)
from models import (
    SearchResultItem, WatchlistCreateRequest, WatchlistResponse, AlertResponse,
)
from search_index import get_search_index

router = APIRouter(prefix="/v1", tags=["Search & Intelligence"])


@router.get("/search", response_model=List[SearchResultItem])
async def search_catalogue(q: str = Query(..., min_length=1, max_length=200), user=Depends(analyst_user)):
    """Catalogue search over crawled snapshots + the SIMULATED demo catalogue. Returns [] when nothing matches (no padding)."""
    terms = q.lower().split()[:10]
    scored: list[tuple[int, SearchResultItem]] = []
    seen = set()
    for m in get_search_index().search(q):
        if m["onion_url"] not in seen:
            seen.add(m["onion_url"])
            scored.append((m.get("score", 1), SearchResultItem(**{k: m[k] for k in (
                "id", "title", "onion_url", "category", "snippet", "iocs_detected", "captured_at", "reliability_score")}, data_origin=m.get("data_origin", "CRAWLED"))))
    for item in INDEXED_DARKWEB_CORPUS:
        if item["onion_url"] in seen:
            continue
        kw = " ".join(str(k) for k in item.get("keywords", []))
        haystack = f"{item['title']} {item['snippet']} {item['category']} {kw}".lower()
        score = sum(1 for t in terms if t in haystack)
        if score:
            seen.add(item["onion_url"])
            scored.append((score, SearchResultItem(
                id=str(item["id"]),
                title=str(item["title"]),
                onion_url=str(item["onion_url"]),
                category=str(item["category"]),
                snippet=str(item["snippet"]),
                iocs_detected=list(item.get("iocs_detected", [])),
                captured_at=str(item.get("captured_at", "")),
                reliability_score=float(item.get("reliability_score", 0.5)),
                data_origin="SIMULATED_CATALOG",
            )))
    scored.sort(key=lambda x: x[0], reverse=True)
    audit(user, "SEARCH_CATALOG_QUERY", f"q={q[:64]}")
    return [s[1] for s in scored]


@router.post("/crawler/run")
async def trigger_crawler_run(user=Depends(admin_user)):
    audit(user, "CRAWLER_MANUAL_TRIGGER", "ALL_SEEDS")
    return await crawler_service.run_crawl_cycle(actor=user["email"])


@router.get("/crawler/status")
async def get_crawler_status(user=Depends(analyst_user)):
    return crawler_service.get_status(user["tenant_id"])


def _wl(r: WatchlistModel) -> WatchlistResponse:
    return WatchlistResponse(
        id=r.id,
        term=r.term,
        match_type=r.match_type,
        severity=r.severity,
        is_active=r.is_active,
        created_at=r.created_at.isoformat(),
    )


@router.post("/watchlists", response_model=WatchlistResponse)
async def create_watchlist_entry(req: WatchlistCreateRequest, user=Depends(analyst_user), db=Depends(get_db)):
    entry = WatchlistModel(
        id=f"wtch-{uuid.uuid4().hex[:6]}",
        tenant_id=user["tenant_id"],
        term=req.term.strip(),
        match_type=req.match_type,
        severity=req.severity,
        alert_channel=req.alert_channel,
        is_active=True,
    )
    db.add(entry)
    db.commit()
    audit(user, "WATCHLIST_RULE_ADDED", entry.id)
    return _wl(entry)


@router.get("/watchlists", response_model=List[WatchlistResponse])
async def list_watchlists(user=Depends(analyst_user), db=Depends(get_db)):
    return [_wl(r) for r in db.query(WatchlistModel).filter_by(tenant_id=user["tenant_id"]).all()]


@router.delete("/watchlists/{watchlist_id}")
async def delete_watchlist_entry(watchlist_id: str, user=Depends(analyst_user), db=Depends(get_db)):
    entry = db.query(WatchlistModel).filter_by(id=watchlist_id, tenant_id=user["tenant_id"]).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Watchlist rule not found")
    db.query(AlertModel).filter_by(watchlist_id=watchlist_id).delete()
    db.delete(entry)
    db.commit()
    audit(user, "WATCHLIST_RULE_DELETED", watchlist_id)
    return {"status": "DELETED", "watchlist_id": watchlist_id}


@router.get("/alerts", response_model=List[AlertResponse])
async def list_threat_alerts(user=Depends(analyst_user), db=Depends(get_db)):
    rows = db.query(AlertModel).filter_by(tenant_id=user["tenant_id"]).order_by(AlertModel.created_at.desc()).all()
    return [
        AlertResponse(
            id=a.id,
            watchlist_id=a.watchlist_id,
            matched_term=a.matched_term,
            source_url=a.source_url,
            snapshot_id=a.snapshot_id,
            severity=a.severity,
            excerpt=a.excerpt,
            status=a.status,
            created_at=a.created_at.isoformat(),
        )
        for a in rows
    ]
