from pydantic import BaseModel, Field
from typing import Literal, Optional, List, Dict

OperatingMode = Literal["CURATED", "INVESTIGATOR", "DATASET_API"]
TaskState = Literal["QUEUED", "RUNNING", "SANITISING", "ANALYSING", "DONE", "FAILED", "BLOCKED"]

class QueryRequest(BaseModel):
    case_id: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$", description="Target forensic case container ID")
    query_text: str = Field(..., min_length=3, max_length=600)
    purpose: str = Field(..., min_length=10, description="Mandatory audit justification")
    mode: OperatingMode = "CURATED"
    target_onion_url: Optional[str] = None
    language: Optional[str] = Field("EN", description="Synthesis language: EN, HI, or TE")

class IOCEntity(BaseModel):
    type: str
    value: str
    confidence: float

class CitationRecord(BaseModel):
    snapshot_id: str
    source_url_hash: str
    sha256: str
    captured_at: str
    claim_excerpt: str

class CaseCreateRequest(BaseModel):
    case_id: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    title: str = Field(..., min_length=1, max_length=256)
    retention_days: int = Field(90, ge=1, le=3650)

class PolicyUpdateRequest(BaseModel):
    allowed_categories: list[str] = []
    blocked_categories: list[str] = []
    domain_allowlist: list[str] = []
    max_pages: int = Field(5, ge=1, le=50)
    media_allowed: bool = False

MatchType = Literal["KEYWORD", "DOMAIN", "CRYPTO_WALLET", "EMAIL", "EXACT"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]

class WatchlistCreateRequest(BaseModel):
    term: str = Field(..., min_length=2, max_length=256)
    match_type: MatchType = "KEYWORD"
    severity: Severity = "HIGH"
    alert_channel: str = Field("WEBHOOK", max_length=64)

class WatchlistResponse(BaseModel):
    id: str
    term: str
    match_type: str
    severity: str
    is_active: bool
    created_at: str

class AlertResponse(BaseModel):
    id: str
    watchlist_id: str
    matched_term: str
    source_url: str
    snapshot_id: Optional[str] = None
    severity: str
    excerpt: str
    status: str
    created_at: str

class SearchResultItem(BaseModel):
    id: str
    title: str
    onion_url: str
    category: str
    snippet: str
    iocs_detected: List[str]
    captured_at: str
    reliability_score: float
    data_origin: str = "UNKNOWN"   # SIMULATED_CATALOG | SIMULATED_FIXTURE | CRAWLED

class BrowserRenderRequest(BaseModel):
    url: str
    case_id: Optional[str] = Field("CASE-LIVE-BROWSER", min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    purpose: Optional[str] = Field("Interactive browser navigation", min_length=10, max_length=500)
    mode: OperatingMode = "CURATED"

class InvestigationResponse(BaseModel):
    task_id: str
    state: TaskState
    policy_decision: str
    executive_findings: str
    unsupported_flags: List[str]
    citations: List[CitationRecord]
    extracted_iocs: List[IOCEntity]
    sanitized_markdown: str
    audit_chain_hash: str
    multilingual_synthesis: Optional[Dict[str, str]] = None
    media_cdr_status: Optional[str] = "DISARMED_HTML_MARKDOWN"
    screenshot_base64: Optional[str] = None
    screenshot_mime: Optional[str] = None
    reader_mode: str = "EXTRACTIVE_DETERMINISTIC"
    language_note: str = "EN/HI/TE: labels are localised; extracted excerpts are NOT machine-translated."
    simulated: bool = False
    snapshot_id: Optional[str] = None
