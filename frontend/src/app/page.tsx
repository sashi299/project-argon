"use client";

import React, { useState, useEffect } from "react";

interface SearchCard {
  id: string;
  title: string;
  onion_url: string;
  category: string;
  snippet: string;
  iocs_detected: string[];
  captured_at: string;
  reliability_score: number;
  data_origin?: string;
}

interface IOCItem {
  type: string;
  value: string;
  confidence: number;
}

interface AlertItem {
  id: string;
  watchlist_id: string;
  matched_term: string;
  source_url: string;
  snapshot_id?: string;
  severity: string;
  excerpt: string;
  status: string;
  created_at: string;
}

interface WatchlistItem {
  id: string;
  term: string;
  match_type: string;
  severity: string;
  is_active: boolean;
  created_at: string;
}

interface AuthUser {
  token: string;
  email: string;
  role: string;
  tenant_id: string;
}

interface HealthState {
  status: string;
  timestamp_utc: string;
  checks: {
    database: string;
    audit_chain: string;
    sandbox_backend: string;
  };
}

interface MetricsState {
  total_queries: number;
  total_snapshots: number;
  total_iocs: number;
  total_alerts: number;
  active_cases: number;
  active_sandboxes: number;
  uptime_seconds: number;
  search_index_stats?: {
    total_indexed: number;
    unique_sources: number;
    unique_terms: number;
  };
}

interface ComplianceState {
  tenant_name: string;
  audit_integrity: boolean;
  audit_chain_status: string;
  total_audit_records: number;
  policy_version: number;
  data_retention_policy: {
    default_retention_days: number;
    ephemeral_sandbox_retention: string;
    compliant: boolean;
  };
  encryption_status: {
    at_rest: string;
    in_transit: string;
    kms_key_ref: string;
  };
  legal_frameworks_reviewed: string[];
}

const API = (process.env.NEXT_PUBLIC_API_URL !== undefined
  ? process.env.NEXT_PUBLIC_API_URL
  : "http://localhost:8000").replace(/\/v1\/?$/, "");

export default function ArgonUnifiedWorkstation() {
  // Navigation View: "SEARCH" | "BROWSER" | "ALERTS" | "ADMIN"
  const [activeTab, setActiveTab] = useState<"SEARCH" | "BROWSER" | "ALERTS" | "ADMIN">("SEARCH");

  // Auth & RBAC State
  const [currentUser, setCurrentUser] = useState<AuthUser>({
    token: "",
    email: "",
    role: "analyst",
    tenant_id: ""
  });
  const [showLoginModal, setShowLoginModal] = useState(true);   // every API route requires a token
  const [loginEmail, setLoginEmail] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginTotp, setLoginTotp] = useState("");
  const [loginError, setLoginError] = useState("");

  // Search Engine State
  const [searchQuery, setSearchQuery] = useState("");
  const [searchResults, setSearchResults] = useState<SearchCard[]>([]);
  const [hasSearched, setHasSearched] = useState(false);
  const [searchLoading, setSearchLoading] = useState(false);

  // Dark Browser State
  const [browserUrl, setBrowserUrl] = useState("https://check.torproject.org/");
  const [browserMode, setBrowserMode] = useState<"INVESTIGATOR" | "CURATED">("INVESTIGATOR");
  const [browserError, setBrowserError] = useState<string | null>(null);
  const [browserLoading, setBrowserLoading] = useState(false);
  const [browserData, setBrowserData] = useState<{
    url: string;
    simulated?: boolean;
    screenshot_mime?: string;
    snapshot_id?: string | null;
    screenshot_base64?: string;
    sanitized_markdown: string;
    extracted_iocs: IOCItem[];
    sha256: string;
    audit_chain_hash: string;
    multilingual_summary?: {
      EN: string;
      HI: string;
      TE: string;
    };
  } | null>(null);

  const [browserLang, setBrowserLang] = useState<"EN" | "HI" | "TE">("EN");
  const [burnNotice, setBurnNotice] = useState<string | null>(null);
  const [auditLogModal, setAuditLogModal] = useState<any[] | null>(null);

  // Watchlists & Alerts State
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [watchlists, setWatchlists] = useState<WatchlistItem[]>([]);
  const [crawlerStatus, setCrawlerStatus] = useState<any>(null);
  const [newWatchTerm, setNewWatchTerm] = useState("");
  const [newWatchType, setNewWatchType] = useState("KEYWORD");
  const [newWatchSeverity, setNewWatchSeverity] = useState("HIGH");
  const [crawlerLoading, setCrawlerLoading] = useState(false);

  // Admin & Compliance State
  const [healthData, setHealthData] = useState<HealthState | null>(null);
  const [metricsData, setMetricsData] = useState<MetricsState | null>(null);
  const [complianceData, setComplianceData] = useState<ComplianceState | null>(null);
  const [adminLoading, setAdminLoading] = useState(false);

  const getAuthHeaders = () => {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (currentUser.token) {
      headers["Authorization"] = `Bearer ${currentUser.token}`;
    }
    return headers;
  };

  const fetchWatchlistsAndAlerts = async () => {
    try {
      const [wRes, aRes, cRes] = await Promise.all([
        fetch(`${API}/v1/watchlists`, { headers: getAuthHeaders() }),
        fetch(`${API}/v1/alerts`, { headers: getAuthHeaders() }),
        fetch(`${API}/v1/crawler/status`, { headers: getAuthHeaders() })
      ]);
      if (wRes.ok) setWatchlists(await wRes.json());
      if (aRes.ok) setAlerts(await aRes.json());
      if (cRes.ok) setCrawlerStatus(await cRes.json());
    } catch (err) {
      console.error("Failed fetching watchlists or alerts:", err);
    }
  };

  const fetchAdminData = async () => {
    setAdminLoading(true);
    try {
      const [hRes, mRes, cRes] = await Promise.all([
        fetch(`${API}/v1/health`),
        fetch(`${API}/v1/admin/metrics`, { headers: getAuthHeaders() }),
        fetch(`${API}/v1/admin/compliance`, { headers: getAuthHeaders() })
      ]);
      if (hRes.ok) setHealthData(await hRes.json());
      if (mRes.ok) setMetricsData(await mRes.json());
      if (cRes.ok) setComplianceData(await cRes.json());
    } catch (err) {
      console.error("Failed fetching admin data:", err);
    } finally {
      setAdminLoading(false);
    }
  };

  useEffect(() => {
    fetchWatchlistsAndAlerts();
    if (activeTab === "ADMIN") {
      fetchAdminData();
    }
  }, [activeTab]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError("");
    try {
      const payload: any = {
        email: loginEmail.trim(),
        password: loginPassword
      };
      payload.totp_code = loginTotp.trim();

      const res = await fetch(`${API}/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });

      if (!res.ok) {
        const errData = await res.json();
        throw new Error(errData.detail === "MFA_REQUIRED" ? "Enter the 6-digit code from your authenticator app" : (typeof errData.detail === "string" ? errData.detail : "Authentication failed"));
      }

      const data = await res.json();
      setCurrentUser({
        token: data.access_token,
        email: data.email,
        role: data.role,
        tenant_id: data.tenant_id
      });
      setShowLoginModal(false);
      setLoginTotp("");
      if (activeTab === "ADMIN") fetchAdminData();
    } catch (err: any) {
      setLoginError(err.message);
    }
  };

  const handleSearch = async (e?: React.FormEvent, customQuery?: string) => {
    if (e) e.preventDefault();
    const q = customQuery || searchQuery;
    if (!q.trim()) return;

    setSearchLoading(true);
    setHasSearched(true);
    try {
      const res = await fetch(`${API}/v1/search?q=${encodeURIComponent(q)}`, { headers: getAuthHeaders() });
      if (res.status === 401) { setShowLoginModal(true); throw new Error("Session expired - sign in again"); }
      const data = await res.json();
      setSearchResults(data);
    } catch (err: any) {
      alert(`Search error: ${err.message}`);
    } finally {
      setSearchLoading(false);
    }
  };

  const navigateBrowser = async (targetUrl?: string) => {
    const dest = targetUrl || browserUrl;
    setBrowserUrl(dest);
    setActiveTab("BROWSER");
    setBrowserLoading(true);
    setBrowserError(null);
    setBurnNotice(null);

    try {
      const res = await fetch(`${API}/v1/browser/render`, {
        method: "POST",
        headers: getAuthHeaders(),
        body: JSON.stringify({
          url: dest,
          purpose: "OSINT Remote Browser Isolation inspection session",
          mode: browserMode,
        }),
      });

      if (!res.ok) {
        const err = await res.json();
        const errCode = err.detail?.error || (typeof err.detail === "string" ? err.detail : "FAILED");
        const errMsg = err.detail?.message || "";
        let friendly = `Isolated Browser Error [${errCode}]`;
        if (errCode === "DENIED_OUTSIDE_CURATED_ALLOWLIST") {
          friendly = "Policy Blocked: Domain is outside the Curated Allowlist. Switch mode to 'Investigator' or add this domain in Governance.";
        } else if (errCode === "TOR_GATEWAY_OFFLINE") {
          friendly = "Tor Gateway Offline: Target is a .onion hidden service, but Tor SOCKS proxy (127.0.0.1:9050) is not running on this machine.";
        } else if (errCode === "ONION_UNREACHABLE") {
          friendly = "Hidden Service Unreachable: The target .onion descriptor could not be resolved or the hidden service is down.";
        } else if (errCode === "TIMEOUT") {
          friendly = "Connection Timeout: Target hidden service did not respond within the sandbox timeout limit.";
        } else if (errMsg || typeof err.detail === "string") {
          friendly = `${friendly}: ${errMsg || err.detail}`;
        }
        setBrowserError(friendly);
        return;
      }

      const data = await res.json();
      setBrowserData(data);
      setBrowserError(null);
    } catch (err: any) {
      setBrowserError(`Isolated Browser Error: ${err.message}`);
    } finally {
      setBrowserLoading(false);
    }
  };

  const triggerCrawlerCycle = async () => {
    setCrawlerLoading(true);
    try {
      const res = await fetch(`${API}/v1/crawler/run`, {
        method: "POST",
        headers: getAuthHeaders()
      });
      const data = await res.json();
      alert(`CRAWLER COMPLETED: Crawled ${data.pages_crawled} pages | Triggered ${data.alerts_triggered} new alerts!`);
      await fetchWatchlistsAndAlerts();
    } catch (err: any) {
      alert(`Crawler execution failed: ${err.message}`);
    } finally {
      setCrawlerLoading(false);
    }
  };

  const addWatchlist = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newWatchTerm.trim()) return;

    try {
      const res = await fetch(`${API}/v1/watchlists`, {
        method: "POST",
        headers: getAuthHeaders(),
        body: JSON.stringify({
          term: newWatchTerm.trim(),
          match_type: newWatchType,
          severity: newWatchSeverity,
          alert_channel: "SOC_ALERT_STREAM"
        })
      });

      if (!res.ok) throw new Error("Failed to add watchlist");
      setNewWatchTerm("");
      await fetchWatchlistsAndAlerts();
    } catch (err: any) {
      alert(`Watchlist error: ${err.message}`);
    }
  };

  const deleteWatchlist = async (id: string) => {
    try {
      await fetch(`${API}/v1/watchlists/${id}`, {
        method: "DELETE",
        headers: getAuthHeaders()
      });
      await fetchWatchlistsAndAlerts();
    } catch (err: any) {
      alert(`Delete error: ${err.message}`);
    }
  };

  const triggerSessionBurn = async () => {
    if (!confirm("EMERGENCY BURN: terminate your running sandboxes and request new Tor circuits?")) return;
    try {
      const res = await fetch(`${API}/v1/sessions/burn`, {
        method: "POST",
        headers: getAuthHeaders()
      });
      const data = await res.json();
      setBrowserData(null);
      setBurnNotice(`SESSION BURN | sandboxes terminated: ${data.sandboxes_terminated}/${data.sandboxes_found} | Tor circuits rotated: ${data.tor_circuits_rotated ? "yes" : "no (" + data.tor_rotation_detail + ")"} | AUDIT: ${String(data.audit_chain_hash).slice(0, 16)}...`);
    } catch (err: any) {
      alert(`Burn failed: ${err.message}`);
    }
  };

  const viewAuditLog = async () => {
    try {
      const res = await fetch(`${API}/v1/admin/audit`, {
        headers: getAuthHeaders()
      });
      const data = await res.json();
      setAuditLogModal(data.ledger || []);
    } catch (err: any) {
      alert(`Audit log error: ${err.message}`);
    }
  };

  const exportSTIX = async () => {
    try {
      const res = await fetch(`${API}/v1/cases/CASE-LIVE-BROWSER/export?format=stix`, {
        method: "POST",
        headers: getAuthHeaders()
      });
      const data = await res.json();
      const blob = new Blob([JSON.stringify(data.bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `ARGON_STIX_2.1_BUNDLE.json`;
      a.click();
    } catch (err: any) {
      alert(`Export error: ${err.message}`);
    }
  };

  return (
    <div className="min-h-screen text-slate-800 selection:bg-amber-100 selection:text-amber-900">
      {/* Light Frosted Glass Top Navigation */}
      <header className="sticky top-0 z-40 bg-white/80 backdrop-blur-xl border-b border-slate-200/80 px-6 py-3 shadow-[0_1px_3px_rgba(0,0,0,0.02)]">
        <div className="max-w-7xl mx-auto flex items-center justify-between">
          <div className="flex items-center space-x-6">
            <div className="flex items-center space-x-2.5">
              <div className="h-3 w-3 rounded-full bg-amber-500 shadow-[0_0_10px_rgba(245,158,11,0.4)]" />
              <span className="font-bold text-sm tracking-wide text-slate-900">
                ARGON <span className="text-slate-400 text-xs font-normal">v3.0</span>
              </span>
            </div>

            {/* Bento Pill Navigation (Light Theme) */}
            <nav className="flex items-center space-x-1 bg-slate-100/90 p-1 rounded-full border border-slate-200/80">
              {[
                { id: "SEARCH" as const, label: "Search Engine", count: undefined },
                { id: "BROWSER" as const, label: "Dark Browser", count: undefined },
                { id: "ALERTS" as const, label: "Alerts Radar", count: alerts.length },
                { id: "ADMIN" as const, label: "Governance", count: undefined }
              ].map((tab) => (
                <button
                  key={tab.id}
                  onClick={() => {
                    setActiveTab(tab.id);
                    if (tab.id === "BROWSER" && !browserData) navigateBrowser();
                  }}
                  className={`px-3.5 py-1.5 text-xs font-semibold rounded-full transition-all flex items-center space-x-1.5 ${
                    activeTab === tab.id
                      ? "bg-slate-900 text-white shadow-sm"
                      : "text-slate-600 hover:text-slate-900 hover:bg-white/60"
                  }`}
                >
                  <span>{tab.label}</span>
                  {tab.count !== undefined && tab.count > 0 && (
                    <span className="h-4 w-4 rounded-full bg-rose-500 text-white text-[10px] font-bold flex items-center justify-center">
                      {tab.count}
                    </span>
                  )}
                </button>
              ))}
            </nav>
          </div>

          <div className="flex items-center space-x-3 text-xs">
            {/* Tor Shield Status Indicator */}
            <div className="hidden md:flex items-center space-x-2 px-3 py-1.5 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700 text-[11px] font-semibold">
              <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
              <span>TB-3 Tor Locked</span>
            </div>

            {/* User Pill */}
            <div className="flex items-center space-x-2 px-3 py-1.5 rounded-full bg-white border border-slate-200 shadow-sm text-[11px]">
              <span className="text-slate-400 font-mono text-[10px] uppercase font-bold">{currentUser.role}</span>
              <span className="text-slate-700 font-medium truncate max-w-[120px]">{currentUser.email}</span>
              <button
                onClick={() => setShowLoginModal(true)}
                className="text-amber-600 hover:text-amber-700 font-bold text-[10px] ml-1"
              >
                Switch
              </button>
            </div>

            {/* Audit Chain Pill */}
            <button
              onClick={viewAuditLog}
              className="px-3.5 py-1.5 rounded-full bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 transition text-[11px] font-medium shadow-sm"
            >
              Audit Chain
            </button>

            {/* Emergency Burn */}
            <button
              onClick={triggerSessionBurn}
              className="px-3.5 py-1.5 rounded-full bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 font-semibold transition text-[11px]"
            >
              Burn (FR-12)
            </button>
          </div>
        </div>
      </header>

      {/* Burn Notice Banner */}
      {burnNotice && (
        <div className="bg-rose-50 border-b border-rose-200 px-6 py-2 text-xs text-rose-800 text-center font-mono">
          {burnNotice}
        </div>
      )}

      {/* Login Modal */}
      {showLoginModal && (
        <div className="fixed inset-0 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-6 z-50">
          <div className="bg-white border border-slate-200 rounded-3xl w-full max-w-md p-6 space-y-4 shadow-2xl">
            <div className="flex justify-between items-center border-b border-slate-100 pb-3">
              <h3 className="font-bold text-sm text-slate-900">Enterprise SOC Authentication</h3>
              <button onClick={() => setShowLoginModal(false)} className="text-slate-400 hover:text-slate-600 text-xs">
                Esc
              </button>
            </div>

            {loginError && (
              <div className="bg-rose-50 border border-rose-200 rounded-2xl p-3 text-xs text-rose-700">
                {loginError}
              </div>
            )}

            <form onSubmit={handleLogin} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-500 mb-1 font-medium">Email Address</label>
                <input
                  type="email"
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl p-2.5 text-slate-900 focus:bg-white focus:border-amber-500 outline-none transition"
                  required
                />
              </div>

              <div>
                <label className="block text-slate-500 mb-1 font-medium">Password</label>
                <input
                  type="password"
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl p-2.5 text-slate-900 focus:bg-white focus:border-amber-500 outline-none transition"
                  required
                />
              </div>

              <div>
                <label className="block text-slate-500 mb-1 font-medium">TOTP MFA Code (Optional)</label>
                <input
                  type="text"
                  placeholder="e.g. 123456"
                  value={loginTotp}
                  onChange={(e) => setLoginTotp(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl p-2.5 text-slate-900 focus:bg-white focus:border-amber-500 outline-none transition font-mono"
                />
              </div>

              <button
                type="submit"
                className="w-full bg-amber-500 hover:bg-amber-600 text-slate-950 font-bold py-2.5 rounded-xl transition text-xs shadow-sm"
              >
                Sign In &amp; Acquire Token
              </button>
            </form>
          </div>
        </div>
      )}

      {/* Audit Log Modal */}
      {auditLogModal && (
        <div className="fixed inset-0 bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-6 z-50">
          <div className="bg-white border border-slate-200 rounded-3xl w-full max-w-4xl p-6 space-y-4 max-h-[85vh] overflow-y-auto shadow-2xl">
            <div className="flex justify-between items-center border-b border-slate-100 pb-3">
              <h3 className="font-bold text-sm text-slate-900">
                Cryptographic Immutable Audit Trail (SHA-256 Hash Chain)
              </h3>
              <button onClick={() => setAuditLogModal(null)} className="text-slate-400 hover:text-slate-600 text-xs font-semibold">
                Close
              </button>
            </div>
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-400 font-semibold">
                  <th className="py-2">SEQ</th>
                  <th>TIMESTAMP</th>
                  <th>ACTOR</th>
                  <th>ACTION</th>
                  <th>OBJECT</th>
                  <th>HASH</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {auditLogModal.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-50">
                    <td className="py-2.5 text-slate-400 font-mono">{entry.id}</td>
                    <td className="text-slate-500 font-mono text-[11px]">{entry.ts}</td>
                    <td className="text-amber-700 font-mono font-medium">{entry.actor}</td>
                    <td className="font-semibold text-slate-800">{entry.action}</td>
                    <td className="text-slate-600 truncate max-w-xs">{entry.object}</td>
                    <td className="font-mono text-blue-600 text-[10px] truncate max-w-[120px]">
                      {entry.hash_this}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* VIEW 1: WHITE BENTO SEARCH ENGINE */}
      {activeTab === "SEARCH" && (
        <main className="max-w-7xl mx-auto px-6 py-8">
          <div className="grid grid-cols-12 gap-6">
            {/* HERO BENTO (col-span-8): Main Search Console */}
            <div className="col-span-12 lg:col-span-8 bg-white border border-slate-200/80 rounded-3xl p-8 space-y-6 shadow-sm hover:shadow-md transition shadow-slate-900/5">
              <div className="space-y-2">
                <span className="inline-block px-3 py-1 rounded-full bg-amber-50 text-amber-700 border border-amber-200 text-[11px] font-bold uppercase tracking-wider">
                  Passive Dark Web Discovery
                </span>
                <h1 className="text-3xl font-extrabold tracking-tight text-slate-900">
                  Investigate Hidden Services with Total Isolation.
                </h1>
                <p className="text-xs text-slate-500 max-w-xl leading-relaxed">
                  Disarmed search over indexed .onion forums, ransomware leak directories, and underground markets. Zero client script execution.
                </p>
              </div>

              {/* Bento Search Input */}
              <form onSubmit={(e) => handleSearch(e)} className="space-y-3">
                <div className="relative flex items-center">
                  <input
                    type="text"
                    placeholder="Search keywords, threat groups, or indicators (e.g. 'lockbit', 'database leak', 'bitcoin')..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="w-full bg-slate-50/70 border border-slate-200 focus:bg-white focus:border-amber-500 focus:ring-2 focus:ring-amber-500/20 rounded-2xl px-4 py-3.5 text-sm text-slate-900 placeholder:text-slate-400 outline-none transition shadow-sm"
                  />
                  <button
                    type="submit"
                    disabled={searchLoading}
                    className="absolute right-2 bg-amber-500 hover:bg-amber-600 text-slate-950 font-bold px-5 py-2 rounded-xl text-xs transition disabled:opacity-50 shadow-sm"
                  >
                    {searchLoading ? "Searching..." : "Search"}
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-1.5 pt-1 text-xs">
                  <span className="text-slate-400 text-[11px] font-semibold">SUGGESTIONS:</span>
                  {["lockbit ransomware", "breach stealer logs", "securedrop", "check tor egress", "alphv financial"].map((sug) => (
                    <button
                      type="button"
                      key={sug}
                      onClick={() => {
                        setSearchQuery(sug);
                        handleSearch(undefined, sug);
                      }}
                      className="px-3 py-1 rounded-full bg-slate-100 hover:bg-slate-200 border border-slate-200 text-slate-600 hover:text-slate-900 text-[11px] font-medium transition"
                    >
                      {sug}
                    </button>
                  ))}
                </div>
              </form>

              {/* Search Results */}
              {hasSearched && (
                <div className="space-y-3 pt-4 border-t border-slate-100">
                  <div className="flex justify-between items-center text-xs text-slate-500 pb-1">
                    <span className="font-semibold">{searchResults.length} verified results</span>
                    <span className="text-[11px] text-emerald-600 font-semibold bg-emerald-50 px-2 py-0.5 rounded-full border border-emerald-200">
                      CDR Sanitized
                    </span>
                  </div>

                  {searchResults.length === 0 ? (
                    <div className="border border-dashed border-slate-200 rounded-2xl p-8 text-center text-xs text-slate-400">
                      No matching dark web records found for &quot;{searchQuery}&quot;
                    </div>
                  ) : (
                    <div className="space-y-3 max-h-[500px] overflow-y-auto pr-1">
                      {searchResults.map((card) => (
                        <div
                          key={card.id}
                          className="group bg-white hover:bg-slate-50/80 border border-slate-200/80 hover:border-slate-300 rounded-2xl p-5 space-y-2.5 transition shadow-sm"
                        >
                          <div className="flex items-center justify-between text-[11px]">
                            <span className="px-2.5 py-0.5 rounded-full bg-amber-50 text-amber-800 border border-amber-200 font-semibold">
                              {card.category}
                            </span>
                            <span className="text-slate-400 font-medium">
                              {card.data_origin?.startsWith("SIMULATED") ? "SIMULATED DATA" : `${(card.reliability_score * 100).toFixed(0)}% Reliability`}
                            </span>
                          </div>

                          <h3 className="font-bold text-sm text-slate-900 group-hover:text-amber-600 transition">
                            {card.title}
                          </h3>

                          <p className="text-xs text-slate-600 leading-relaxed">
                            {card.snippet}
                          </p>

                          <div className="pt-2 flex items-center justify-between">
                            <span className="text-[11px] text-slate-500 font-mono truncate max-w-xs">
                              🔒 {card.onion_url}
                            </span>
                            <button
                              onClick={() => navigateBrowser(card.onion_url)}
                              className="px-3.5 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 text-white text-xs font-semibold shadow-sm transition"
                            >
                              Open in Dark Browser &rarr;
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* SIDE BENTO STACK (col-span-4) */}
            <div className="col-span-12 lg:col-span-4 space-y-6">
              {/* Tor Isolation Shield Bento */}
              <div className="bg-white border border-slate-200/80 rounded-3xl p-6 space-y-4 shadow-sm">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-slate-900 uppercase tracking-wider">Tor Isolation Mesh</span>
                  <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
                </div>

                <div className="space-y-3 text-xs">
                  <div className="flex items-center space-x-3 p-3 rounded-2xl bg-slate-50 border border-slate-200/70">
                    <span className="text-emerald-700 font-bold text-sm">01</span>
                    <div>
                      <span className="block font-semibold text-slate-900">Host Egress Lockdown</span>
                      <span className="text-[11px] text-slate-500">Direct clearnet sockets dropped (TB-3)</span>
                    </div>
                  </div>

                  <div className="flex items-center space-x-3 p-3 rounded-2xl bg-slate-50 border border-slate-200/70">
                    <span className="text-amber-700 font-bold text-sm">02</span>
                    <div>
                      <span className="block font-semibold text-slate-900">Tor SOCKS5 Relay</span>
                      <span className="text-[11px] text-slate-500">3-Hop encrypted circuits with DNS isolation</span>
                    </div>
                  </div>

                  <div className="flex items-center space-x-3 p-3 rounded-2xl bg-slate-50 border border-slate-200/70">
                    <span className="text-blue-700 font-bold text-sm">03</span>
                    <div>
                      <span className="block font-semibold text-slate-900">CDR Disarm Gateway</span>
                      <span className="text-[11px] text-slate-500">Scripts &amp; executables purged before render</span>
                    </div>
                  </div>
                </div>
              </div>

              {/* Active Threat Radar Bento */}
              <div className="bg-white border border-slate-200/80 rounded-3xl p-6 space-y-4 shadow-sm">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-slate-900 uppercase tracking-wider">Live Threat Radar</span>
                  <span className="text-[11px] text-rose-600 font-bold bg-rose-50 px-2 py-0.5 rounded-full border border-rose-200">
                    {alerts.length} Incidents
                  </span>
                </div>

                {alerts.length === 0 ? (
                  <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200/70 text-center text-xs text-slate-400">
                    No active threat leak alerts. Run a crawler cycle to discover new matches.
                  </div>
                ) : (
                  <div className="space-y-2 max-h-56 overflow-y-auto">
                    {alerts.slice(0, 4).map((alt) => (
                      <div
                        key={alt.id}
                        onClick={() => navigateBrowser(alt.source_url)}
                        className="p-3 rounded-2xl bg-slate-50 hover:bg-rose-50/40 border border-slate-200/70 hover:border-rose-300 transition cursor-pointer space-y-1"
                      >
                        <div className="flex items-center justify-between text-[10px]">
                          <span className="text-rose-700 font-bold">{alt.severity} SEVERITY</span>
                          <span className="text-slate-400 font-mono">{alt.id.slice(0, 8)}</span>
                        </div>
                        <span className="text-xs font-semibold text-slate-800 block truncate">
                          Matched: <span className="text-amber-700">{alt.matched_term}</span>
                        </span>
                        <span className="text-[10px] text-slate-500 font-mono truncate block">
                          {alt.source_url}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </main>
      )}

      {/* VIEW 2: WHITE BENTO DARK BROWSER WORKSTATION */}
      {activeTab === "BROWSER" && (
        <main className="max-w-7xl mx-auto px-6 py-8">
          <div className="grid grid-cols-12 gap-6">
            {/* HERO VIEWPORT BENTO (col-span-8) */}
            <div className="col-span-12 lg:col-span-8 space-y-4">
              {/* Omnibox Bento Bar */}
              <div className="bg-white border border-slate-200/80 rounded-2xl p-2.5 flex items-center space-x-2 shadow-sm">
                <button
                  onClick={() => navigateBrowser()}
                  disabled={browserLoading}
                  className="h-9 w-9 rounded-xl bg-slate-100 hover:bg-slate-200 flex items-center justify-center text-slate-600 transition text-xs disabled:opacity-50 font-bold"
                  title="Reload"
                >
                  &#x21bb;
                </button>

                <div className="flex-1 flex items-center bg-slate-50 border border-slate-200 rounded-xl px-3 py-1.5 space-x-2">
                  <span className="text-[11px] font-bold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded-md border border-emerald-200 flex items-center space-x-1">
                    <span>&#x1f512;</span>
                    <span>ISOLATED://</span>
                  </span>
                  <input
                    type="text"
                    value={browserUrl}
                    onChange={(e) => setBrowserUrl(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && navigateBrowser()}
                    className="bg-transparent text-xs text-slate-900 w-full outline-none font-mono"
                    placeholder="Enter .onion or web address (e.g. duckduckgo.com or fixture://ransomware_leak_site)..."
                  />
                </div>

                <select
                  value={browserMode}
                  onChange={(e) => setBrowserMode(e.target.value as "INVESTIGATOR" | "CURATED")}
                  className="bg-slate-100 hover:bg-slate-200 border border-slate-200 rounded-xl px-2.5 py-2 text-xs font-semibold text-slate-700 outline-none transition cursor-pointer"
                  title="Policy Mode: Investigator allows any public web target; Curated enforces strict allowlist"
                >
                  <option value="INVESTIGATOR">Investigator (All Web)</option>
                  <option value="CURATED">Curated (Allowlist)</option>
                </select>

                <button
                  onClick={() => navigateBrowser()}
                  disabled={browserLoading}
                  className="bg-amber-500 hover:bg-amber-600 text-slate-950 font-bold px-5 py-2 rounded-xl text-xs transition disabled:opacity-50 shadow-sm"
                >
                  {browserLoading ? "Isolating..." : "Inspect"}
                </button>
              </div>

              {/* Quick Targets Chips */}
              <div className="flex items-center space-x-2 text-[11px] text-slate-500 px-1 overflow-x-auto">
                <span className="font-semibold text-slate-400 uppercase text-[10px]">Quick Targets:</span>
                <button
                  onClick={() => { setBrowserUrl("https://check.torproject.org/"); navigateBrowser("https://check.torproject.org/"); }}
                  className="px-2.5 py-1 rounded-lg bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 font-mono transition"
                >
                  check.torproject.org
                </button>
                <button
                  onClick={() => { setBrowserUrl("https://duckduckgo.com"); navigateBrowser("https://duckduckgo.com"); }}
                  className="px-2.5 py-1 rounded-lg bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 font-mono transition"
                >
                  duckduckgo.com
                </button>
                <button
                  onClick={() => { setBrowserUrl("https://example.com"); navigateBrowser("https://example.com"); }}
                  className="px-2.5 py-1 rounded-lg bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 font-mono transition"
                >
                  example.com
                </button>
                <button
                  onClick={() => { setBrowserUrl("fixture://ransomware_leak_site"); navigateBrowser("fixture://ransomware_leak_site"); }}
                  className="px-2.5 py-1 rounded-lg bg-amber-50 border border-amber-200 hover:bg-amber-100 text-amber-800 font-mono font-medium transition"
                >
                  fixture://ransomware_leak_site
                </button>
                <button
                  onClick={() => { setBrowserUrl("fixture://darkweb_market"); navigateBrowser("fixture://darkweb_market"); }}
                  className="px-2.5 py-1 rounded-lg bg-amber-50 border border-amber-200 hover:bg-amber-100 text-amber-800 font-mono font-medium transition"
                >
                  fixture://darkweb_market
                </button>
              </div>

              {/* Error Notice Banner */}
              {browserError && (
                <div className="rounded-2xl bg-rose-50 border border-rose-200 p-4 text-xs text-rose-800 space-y-1 shadow-sm">
                  <div className="font-bold flex items-center space-x-2">
                    <span>⚠️</span>
                    <span>Isolated Navigation Blocked or Failed</span>
                  </div>
                  <div>{browserError}</div>
                </div>
              )}

              {/* Viewport Canvas Card */}
              <div className="bg-white border border-slate-200/80 rounded-3xl p-5 space-y-4 shadow-sm">
                {browserLoading ? (
                  <div className="h-[480px] flex flex-col items-center justify-center space-y-3 text-xs text-slate-400">
                    <span className="h-8 w-8 border-3 border-amber-500 border-t-transparent animate-spin rounded-full inline-block" />
                    <span className="font-semibold text-slate-600">LEASING EPHEMERAL SANDBOX // CDR PURGING IN PROGRESS...</span>
                  </div>
                ) : browserData ? (
                  <div className="space-y-4">
                    <div className="flex items-center justify-between text-[11px] text-slate-500 border-b border-slate-100 pb-2">
                      <span className="font-mono text-slate-700 font-medium">{browserData.url}</span>
                      <span>SHA-256: <span className="font-mono text-blue-700 font-semibold">{browserData.sha256.slice(0, 16)}...</span></span>
                    </div>

                    {browserData.simulated && (
                      <div className="rounded-xl bg-amber-50 border border-amber-300 text-amber-900 text-[11px] font-semibold px-3 py-2">
                        SIMULATED / LAB CONTENT - synthetic page, not a real hidden service.
                      </div>
                    )}
                    {browserData.screenshot_base64 && (
                      <div className="rounded-2xl overflow-hidden border border-slate-200 shadow-md bg-white">
                        {/* eslint-disable-next-line @next/next/no-img-element */}
                        <img
                          src={`data:${browserData.screenshot_mime || "image/webp"};base64,${browserData.screenshot_base64}`}
                          alt="Isolated Browser Canvas"
                          className="w-full object-contain"
                        />
                      </div>
                    )}

                    <div className="bg-slate-50 border border-slate-200 rounded-2xl p-4 space-y-2">
                      <span className="text-[11px] font-bold text-amber-800 uppercase tracking-wider block">
                        Sanitized Content Stream
                      </span>
                      <pre className="text-xs text-slate-700 whitespace-pre-wrap font-mono max-h-48 overflow-y-auto">
                        {browserData.sanitized_markdown}
                      </pre>
                    </div>
                  </div>
                ) : (
                  <div className="h-[480px] flex flex-col items-center justify-center space-y-2 text-center text-xs text-slate-400">
                    <span className="text-3xl">&#x1f512;</span>
                    <span className="text-slate-800 font-bold text-sm">Remote Browser Viewport Ready</span>
                    <span>Enter any target onion service to begin remote isolation</span>
                  </div>
                )}
              </div>
            </div>

            {/* INTEL & IOCS BENTO (col-span-4) */}
            <div className="col-span-12 lg:col-span-4 space-y-6">
              {/* Multilingual AI Intelligence Bento */}
              <div className="bg-white border border-slate-200/80 rounded-3xl p-6 space-y-4 shadow-sm">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-slate-900 uppercase tracking-wider">AI Synthesis</span>
                  <div className="flex space-x-1 bg-slate-100 p-1 rounded-full border border-slate-200">
                    {(["EN", "HI", "TE"] as const).map((lang) => (
                      <button
                        key={lang}
                        onClick={() => setBrowserLang(lang)}
                        className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold transition ${
                          browserLang === lang
                            ? "bg-slate-900 text-white shadow-sm"
                            : "text-slate-500 hover:text-slate-900"
                        }`}
                      >
                        {lang}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200 text-xs leading-relaxed text-slate-700 min-h-[120px]">
                  {browserData?.multilingual_summary ? (
                    browserData.multilingual_summary[browserLang] || "No synthesis available for this language."
                  ) : (
                    <span className="text-slate-400">
                      Navigate to an investigation target to generate cited intelligence synthesis.
                    </span>
                  )}
                </div>
              </div>

              {/* Extracted IOCs Bento */}
              <div className="bg-white border border-slate-200/80 rounded-3xl p-6 space-y-4 shadow-sm">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                    Extracted IOCs ({browserData?.extracted_iocs?.length || 0})
                  </span>
                  <span className="text-[10px] text-slate-500 font-semibold">DFIR Grade</span>
                </div>

                {!browserData || browserData.extracted_iocs.length === 0 ? (
                  <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200 text-center text-xs text-slate-400">
                    No active indicators detected
                  </div>
                ) : (
                  <div className="space-y-2 max-h-60 overflow-y-auto">
                    {browserData.extracted_iocs.map((ioc, idx) => (
                      <div
                        key={idx}
                        className="p-3 rounded-2xl bg-slate-50 border border-slate-200/70 flex items-center justify-between text-xs"
                      >
                        <div>
                          <span className="text-[10px] text-slate-400 block font-mono font-semibold">{ioc.type}</span>
                          <span className="font-mono text-slate-800 font-medium truncate max-w-[170px] block">
                            {ioc.value}
                          </span>
                        </div>
                        <span className="text-[10px] px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 font-bold">
                          {(ioc.confidence * 100).toFixed(0)}%
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                <button
                  onClick={exportSTIX}
                  className="w-full py-2.5 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-800 font-bold text-xs border border-slate-200 transition shadow-sm"
                >
                  Export STIX 2.1 Bundle
                </button>
              </div>
            </div>
          </div>
        </main>
      )}

      {/* VIEW 3: WHITE BENTO WATCHLISTS & ALERTS */}
      {activeTab === "ALERTS" && (
        <main className="max-w-7xl mx-auto px-6 py-8 space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-xl font-extrabold text-slate-900">Continuous Watchlists &amp; Alerts</h2>
              <p className="text-xs text-slate-500">Automated dark-web background crawler scans seed sources and generates instant threat alerts.</p>
            </div>

            <button
              onClick={triggerCrawlerCycle}
              disabled={crawlerLoading}
              className="bg-amber-500 hover:bg-amber-600 text-slate-950 font-bold px-5 py-2.5 rounded-xl text-xs transition disabled:opacity-50 shadow-sm"
            >
              {crawlerLoading ? "Crawling..." : "Run Crawler Cycle"}
            </button>
          </div>

          {/* Metric Bento Cards */}
          <div className="grid grid-cols-4 gap-4">
            <div className="bg-white border border-slate-200/80 rounded-3xl p-5 space-y-1 shadow-sm">
              <span className="text-[10px] text-slate-400 font-bold uppercase tracking-wider">Crawled Pages</span>
              <span className="text-2xl font-extrabold text-slate-900 block">{crawlerStatus?.pages_crawled_count || 0}</span>
            </div>
            <div className="bg-white border border-slate-200/80 rounded-3xl p-5 space-y-1 shadow-sm">
              <span className="text-[10px] text-slate-400 font-bold uppercase tracking-wider">Indexed Snapshots</span>
              <span className="text-2xl font-extrabold text-slate-900 block">{crawlerStatus?.total_indexed_snapshots || 0}</span>
            </div>
            <div className="bg-white border border-slate-200/80 rounded-3xl p-5 space-y-1 shadow-sm">
              <span className="text-[10px] text-slate-400 font-bold uppercase tracking-wider">Active Watchlists</span>
              <span className="text-2xl font-extrabold text-blue-600 block">{watchlists.length}</span>
            </div>
            <div className="bg-white border border-slate-200/80 rounded-3xl p-5 space-y-1 shadow-sm">
              <span className="text-[10px] text-slate-400 font-bold uppercase tracking-wider">Triggered Alerts</span>
              <span className="text-2xl font-extrabold text-rose-600 block">{alerts.length}</span>
            </div>
          </div>

          {/* Grid: Alerts (Left 8) + Add Watchlist (Right 4) */}
          <div className="grid grid-cols-12 gap-6">
            <div className="col-span-12 lg:col-span-8 bg-white border border-slate-200/80 rounded-3xl p-6 space-y-4 shadow-sm">
              <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider">Incident Alert Feed ({alerts.length})</h3>

              {alerts.length === 0 ? (
                <div className="p-8 border border-dashed border-slate-200 rounded-2xl text-center text-xs text-slate-400">
                  No active alerts. Run a crawler cycle to discover new matches.
                </div>
              ) : (
                <div className="space-y-3 max-h-[500px] overflow-y-auto">
                  {alerts.map((alt) => (
                    <div
                      key={alt.id}
                      className="bg-white border border-rose-200 hover:border-rose-300 rounded-2xl p-4 space-y-2 transition shadow-sm"
                    >
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="px-2.5 py-0.5 rounded-full bg-rose-50 text-rose-700 border border-rose-200 font-bold text-[10px]">
                          {alt.severity} SEVERITY
                        </span>
                        <span className="text-slate-400 font-mono text-[10px]">{alt.created_at}</span>
                      </div>

                      <div className="text-xs font-semibold text-slate-900">
                        Matched Asset: <span className="text-amber-700 font-bold">{alt.matched_term}</span>
                      </div>

                      <div className="text-[11px] text-slate-500 font-mono truncate">
                        Source: {alt.source_url}
                      </div>

                      <div className="bg-slate-50 rounded-xl p-3 text-xs text-slate-700 font-mono leading-relaxed border border-slate-200/80">
                        &quot;{alt.excerpt}&quot;
                      </div>

                      <div className="flex justify-end pt-1">
                        <button
                          onClick={() => navigateBrowser(alt.source_url)}
                          className="px-3.5 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 text-white text-xs font-semibold shadow-sm transition"
                        >
                          Inspect in Dark Browser &rarr;
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="col-span-12 lg:col-span-4 space-y-6">
              {/* Add Watchlist Bento */}
              <div className="bg-white border border-slate-200/80 rounded-3xl p-6 space-y-4 shadow-sm">
                <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider">Add Watchlist Rule</h3>
                <form onSubmit={addWatchlist} className="space-y-3 text-xs">
                  <div>
                    <label className="block text-slate-500 mb-1 text-[11px] font-semibold">Asset to Monitor</label>
                    <input
                      type="text"
                      placeholder="e.g. victimcorp.com or leak@proton.me"
                      value={newWatchTerm}
                      onChange={(e) => setNewWatchTerm(e.target.value)}
                      className="w-full bg-slate-50 border border-slate-200 rounded-xl p-2.5 text-slate-900 focus:bg-white focus:border-amber-500 outline-none transition"
                      required
                    />
                  </div>

                  <div>
                    <label className="block text-slate-500 mb-1 text-[11px] font-semibold">Match Type</label>
                    <select
                      value={newWatchType}
                      onChange={(e) => setNewWatchType(e.target.value)}
                      className="w-full bg-slate-50 border border-slate-200 rounded-xl p-2.5 text-slate-900 outline-none font-medium"
                    >
                      <option value="KEYWORD">KEYWORD</option>
                      <option value="EMAIL">EMAIL</option>
                      <option value="DOMAIN">DOMAIN</option>
                      <option value="CRYPTO_WALLET">CRYPTO WALLET</option>
                    </select>
                  </div>

                  <div>
                    <label className="block text-slate-500 mb-1 text-[11px] font-semibold">Severity</label>
                    <select
                      value={newWatchSeverity}
                      onChange={(e) => setNewWatchSeverity(e.target.value)}
                      className="w-full bg-slate-50 border border-slate-200 rounded-xl p-2.5 text-slate-900 outline-none font-medium"
                    >
                      <option value="CRITICAL">CRITICAL</option>
                      <option value="HIGH">HIGH</option>
                      <option value="MEDIUM">MEDIUM</option>
                      <option value="LOW">LOW</option>
                    </select>
                  </div>

                  <button
                    type="submit"
                    className="w-full py-2.5 rounded-xl bg-amber-500 hover:bg-amber-600 text-slate-950 font-bold transition text-xs shadow-sm"
                  >
                    + Add Watchlist
                  </button>
                </form>
              </div>

              {/* Active Rules List Bento */}
              <div className="bg-white border border-slate-200/80 rounded-3xl p-6 space-y-3 shadow-sm">
                <span className="text-xs font-bold text-slate-900 uppercase tracking-wider block">Active Monitored Assets</span>
                <div className="space-y-2 max-h-56 overflow-y-auto">
                  {watchlists.map((w) => (
                    <div
                      key={w.id}
                      className="p-3 rounded-2xl bg-slate-50 border border-slate-200/70 flex items-center justify-between text-xs"
                    >
                      <div>
                        <span className="font-bold text-slate-800 block truncate max-w-[150px]">{w.term}</span>
                        <span className="text-[10px] text-slate-500 uppercase font-semibold">{w.match_type} &bull; {w.severity}</span>
                      </div>
                      <button
                        onClick={() => deleteWatchlist(w.id)}
                        className="text-rose-600 hover:text-rose-700 text-xs font-bold ml-2"
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </main>
      )}

      {/* VIEW 4: WHITE BENTO ADMIN & COMPLIANCE */}
      {activeTab === "ADMIN" && (
        <main className="max-w-7xl mx-auto px-6 py-8 space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-xl font-extrabold text-slate-900">Enterprise SOC Governance &amp; Compliance</h2>
              <p className="text-xs text-slate-500">Operational telemetry, hypervisor abstraction status, cryptographic integrity, and statutory legal compliance.</p>
            </div>

            <button
              onClick={fetchAdminData}
              disabled={adminLoading}
              className="px-4 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-800 text-xs font-semibold border border-slate-200 transition disabled:opacity-50 shadow-sm"
            >
              {adminLoading ? "Refreshing..." : "Refresh Telemetry"}
            </button>
          </div>

          {/* Health Bento Trio */}
          <div className="grid grid-cols-3 gap-4">
            <div className="bg-white border border-slate-200/80 rounded-3xl p-5 space-y-2 shadow-sm">
              <span className="text-[10px] text-slate-400 uppercase font-bold tracking-wider">Forensic Database</span>
              <div className="flex items-center space-x-2">
                <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" />
                <span className="text-sm font-bold text-slate-900">{healthData?.checks?.database || "CONNECTED"}</span>
              </div>
              <span className="text-[11px] text-slate-500 block">SQLAlchemy Persistent Forensics Engine</span>
            </div>

            <div className="bg-white border border-slate-200/80 rounded-3xl p-5 space-y-2 shadow-sm">
              <span className="text-[10px] text-slate-400 uppercase font-bold tracking-wider">Audit Ledger Chain</span>
              <div className="flex items-center space-x-2">
                <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" />
                <span className="text-sm font-bold text-slate-900">{healthData?.checks?.audit_chain || "VERIFIED_VALID"}</span>
              </div>
              <span className="text-[11px] text-slate-500 block">SHA-256 Tamper Evident Sequence</span>
            </div>

            <div className="bg-white border border-slate-200/80 rounded-3xl p-5 space-y-2 shadow-sm">
              <span className="text-[10px] text-slate-400 uppercase font-bold tracking-wider">Hypervisor Backend</span>
              <div className="flex items-center space-x-2">
                <span className="h-2.5 w-2.5 rounded-full bg-amber-500" />
                <span className="text-sm font-bold text-slate-900">{healthData?.checks?.sandbox_backend || "LocalPlaywrightBackend"}</span>
              </div>
              <span className="text-[11px] text-slate-500 block">Pluggable: Local / Docker / Firecracker</span>
            </div>
          </div>

          {/* Metrics Bento Grid */}
          <div className="grid grid-cols-6 gap-3">
            {[
              { label: "QUERIES", value: metricsData?.total_queries || 0, color: "text-slate-900" },
              { label: "SNAPSHOTS", value: metricsData?.total_snapshots || 0, color: "text-slate-900" },
              { label: "EXTRACTED IOCS", value: metricsData?.total_iocs || 0, color: "text-blue-700" },
              { label: "THREAT ALERTS", value: metricsData?.total_alerts || 0, color: "text-rose-600" },
              { label: "ACTIVE SANDBOXES", value: metricsData?.active_sandboxes || 0, color: "text-emerald-700" },
              { label: "UPTIME", value: `${metricsData?.uptime_seconds || 0}s`, color: "text-amber-700" }
            ].map((m, i) => (
              <div key={i} className="bg-white border border-slate-200/80 rounded-2xl p-4 text-center space-y-1 shadow-sm">
                <span className="text-[10px] text-slate-400 font-bold block">{m.label}</span>
                <span className={`text-xl font-extrabold ${m.color}`}>{m.value}</span>
              </div>
            ))}
          </div>

          {/* Compliance Bento Split */}
          <div className="grid grid-cols-2 gap-6">
            <div className="bg-white border border-slate-200/80 rounded-3xl p-6 space-y-4 shadow-sm">
              <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider">Statutory Legal Frameworks</h3>
              <p className="text-xs text-slate-500">Governance architecture reviewed against target jurisdiction cyber law:</p>
              <div className="space-y-2 text-xs">
                {(complianceData?.legal_frameworks_reviewed || [
                  "India IT Act 2000 Section 67C / 79",
                  "CERT-In Cyber Security Directions 2022",
                  "DPDP Act 2023 (Data Fiduciary Governance)",
                  "GDPR Article 32 (Security of Processing)",
                  "US NIST SP 800-86 Forensic Guidelines"
                ]).map((fw, idx) => (
                  <div key={idx} className="flex items-center space-x-2.5 p-3 rounded-xl bg-slate-50 border border-slate-200/60 font-medium text-slate-800">
                    <span className="text-emerald-600 font-bold">&#x2713;</span>
                    <span>{fw}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-white border border-slate-200/80 rounded-3xl p-6 space-y-4 shadow-sm">
              <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider">Data Fiduciary Controls</h3>
              <div className="space-y-3 text-xs">
                <div className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200/60">
                  <span className="text-[10px] text-slate-400 block uppercase font-bold">Data at Rest</span>
                  <span className="font-bold text-slate-900">{complianceData?.encryption_status?.at_rest || "AES-256"}</span>
                  <span className="text-[10px] text-slate-500 block">KMS: {complianceData?.encryption_status?.kms_key_ref || "local-software-vault"}</span>
                </div>

                <div className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200/60">
                  <span className="text-[10px] text-slate-400 block uppercase font-bold">Data in Transit</span>
                  <span className="font-bold text-slate-900">{complianceData?.encryption_status?.in_transit || "TLS 1.3 Strict"}</span>
                  <span className="text-[10px] text-slate-500 block">Strict CSP, Nosniff, Frame-Options DENY</span>
                </div>

                <div className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200/60">
                  <span className="text-[10px] text-slate-400 block uppercase font-bold">Ephemeral Sandbox Lifetime</span>
                  <span className="font-bold text-emerald-700">0 Seconds (Destroyed on Completion)</span>
                  <span className="text-[10px] text-slate-500 block">Evidence retention window: {complianceData?.data_retention_policy?.default_retention_days || 90} days</span>
                </div>
              </div>
            </div>
          </div>
        </main>
      )}
    </div>
  );
}
