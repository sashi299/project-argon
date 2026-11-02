import pytest
from conftest import TEST_TOTP

BASE = {"purpose": "Authorised triage for ticket #1029", "mode": "CURATED", "language": "EN"}


def q(client, headers, case="CASE-T-001", url="fixture://dark_leak_sample", text="Verify bitcoin and monero indicators", **kw):
    return client.post("/v1/queries", headers=headers, json={**BASE, "case_id": case, "query_text": text, "target_onion_url": url, **kw})


def test_root_and_health(client):
    assert client.get("/").json()["platform"] == "PROJECT ARGON v3.1"
    h = client.get("/v1/health").json()
    assert h["checks"]["database"] == "CONNECTED" and h["checks"]["isolation_level"] == "NONE_PROCESS_ONLY_DEV"


def test_policy_denial_blocks_before_fetch(client, analyst_headers):
    r = q(client, analyst_headers, text="Buy illicit fentanyl contraband")
    assert r.status_code == 403 and "DENIED_CATEGORY_VIOLATION" in r.json()["detail"]["error"]


def test_target_required(client, analyst_headers):
    r = client.post("/v1/queries", headers=analyst_headers, json={**BASE, "case_id": "CASE-T-002", "query_text": "no target here"})
    assert r.status_code == 400


def test_query_flow_citations_iocs_and_simulation_flag(client, analyst_headers):
    r = q(client, analyst_headers)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["state"] == "DONE" and d["simulated"] is True and d["reader_mode"] == "EXTRACTIVE_DETERMINISTIC"
    assert d["citations"] and d["extracted_iocs"] and {"EN", "HI", "TE"} <= set(d["multilingual_synthesis"])
    assert d["screenshot_mime"] == "image/webp" and d["screenshot_base64"]
    assert "<script" not in d["sanitized_markdown"].lower()


def test_ssrf_blocked_through_api(client, analyst_headers):
    for url in ("http://127.0.0.1:8000/v1/health", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"):
        r = client.post("/v1/browser/render", headers=analyst_headers,
                        json={"url": url, "case_id": "CASE-SSRF", "purpose": "ssrf probe regression", "mode": "INVESTIGATOR"})
        assert r.status_code == 403, url
        assert r.json()["detail"]["error"].startswith("DENIED_INVALID_TARGET")


def test_curated_browser_does_not_silently_widen(client, analyst_headers):
    r = client.post("/v1/browser/render", headers=analyst_headers,
                    json={"url": "https://example.com", "case_id": "CASE-T-003", "purpose": "curated must stay curated", "mode": "CURATED"})
    assert r.status_code == 403 and r.json()["detail"]["error"] == "DENIED_OUTSIDE_CURATED_ALLOWLIST"


def test_browser_render_fixture(client, analyst_headers):
    r = client.post("/v1/browser/render", headers=analyst_headers,
                    json={"url": "fixture://breach_portal_preview", "case_id": "CASE-T-004", "purpose": "Testing viewport rendering", "mode": "CURATED"})
    d = r.json()
    assert r.status_code == 200 and d["simulated"] is True and d["extracted_iocs"] and d["screenshot_mime"] == "image/webp" and d["snapshot_id"]


def test_search_labels_simulated_data_and_does_not_pad_results(client, analyst_headers):
    res = client.get("/v1/search?q=lockbit+ransomware", headers=analyst_headers).json()
    assert res and all(r["data_origin"].startswith("SIMULATED") or r["data_origin"] == "CRAWLED" for r in res)
    assert "SIMULATED" in res[0]["title"]
    assert client.get("/v1/search?q=zzzqqqnonexistent99", headers=analyst_headers).json() == []


def test_tenant_isolation(client, analyst_headers, other_tenant_headers):
    d = q(client, analyst_headers, case="CASE-ISO-001").json()
    snap = d["snapshot_id"]
    assert client.get(f"/v1/snapshots/{snap}", headers=analyst_headers).status_code == 200
    assert client.get(f"/v1/snapshots/{snap}", headers=other_tenant_headers).status_code == 404
    assert client.get(f"/v1/tasks/{d['task_id']}", headers=other_tenant_headers).status_code == 404
    assert client.get(f"/v1/tasks/{d['task_id']}", headers=analyst_headers).status_code == 200
    assert client.post("/v1/cases/CASE-ISO-001/export", headers=other_tenant_headers).status_code == 409
    assert "CASE-ISO-001" not in [c["id"] for c in client.get("/v1/cases", headers=other_tenant_headers).json()]
    assert q(client, other_tenant_headers, case="CASE-ISO-001").status_code == 409   # cannot write into someone else's case


def test_stix_export_is_structurally_valid(client, analyst_headers):
    q(client, analyst_headers, case="CASE-STIX-01")
    b = client.post("/v1/cases/CASE-STIX-01/export", headers=analyst_headers).json()["bundle"]
    assert b["type"] == "bundle"
    ids = {o["id"] for o in b["objects"]}
    report = [o for o in b["objects"] if o["type"] == "report"][0]
    assert set(report["object_refs"]) <= ids
    for o in b["objects"]:
        assert o["spec_version"] == "2.1" and o["created"].endswith("Z") and o["modified"].endswith("Z")
        if o["type"] == "indicator":
            assert o["pattern"].startswith("[") and o["pattern_type"] == "stix" and o["valid_from"].endswith("Z")
            assert "ENCRYPTED" not in o["pattern"]
            assert "enc:v1:" not in o["pattern"]
            assert "ENCRYPTED" not in o["name"]
            assert "enc:v1:" not in o["name"]
    assert any("file:hashes.'SHA-256'" in o.get("pattern", "") for o in b["objects"])
    # Check that real indicators are present in patterns without ciphertext remnants
    patterns = [o.get("pattern", "") for o in b["objects"] if o["type"] == "indicator"]
    assert len(patterns) > 0
    assert not any("ENCRYPTED" in p for p in patterns)


def test_evidence_timestamp_token_and_encryption_at_rest(client, analyst_headers):
    from database import SessionLocal, SnapshotModel, EntityModel
    d = q(client, analyst_headers, case="CASE-ENC-01").json()
    ev = client.get(f"/v1/snapshots/{d['snapshot_id']}", headers=analyst_headers).json()
    assert ev["timestamp_valid"] is True and ev["timestamp_type"].startswith("LOCAL_HMAC")
    with SessionLocal() as db:
        raw = db.query(SnapshotModel).filter_by(id=d["snapshot_id"]).first().sanitised_text
        assert raw.startswith("enc:v1:") and "Monero" not in raw
        assert db.query(EntityModel).filter_by(snapshot_id=d["snapshot_id"]).first().value_enc.startswith("enc:v1:")
    assert "Monero" in ev["sanitized_markdown"]


def test_quarantine_on_known_bad_hash(client, analyst_headers, monkeypatch):
    import hashlib, conftest
    from sandbox_bridge import execute_cdr_worker
    import cdr_worker
    raw = cdr_worker.fixture_page("quarantine_me")["html"].encode()
    conftest.HASHLIST.write_text(hashlib.sha256(raw).hexdigest() + "\n")
    try:
        r = q(client, analyst_headers, case="CASE-QUAR-01", url="fixture://quarantine_me")
        assert r.status_code == 451
    finally:
        conftest.HASHLIST.write_text("# empty\n")


def test_burn_reports_truth_and_kills_running_sandbox(client, analyst_headers, monkeypatch):
    import asyncio, main
    killed = []

    async def fake_terminate(tid):
        killed.append(tid)
        return True
    monkeypatch.setattr(main, "terminate_task", fake_terminate)
    main.ACTIVE_SANDBOXES["tsk-fake-1"] = {"tenant_id": "ten-test-01", "user_id": "usr-analyst-01"}
    main.ACTIVE_SANDBOXES["tsk-fake-2"] = {"tenant_id": "ten-other-02", "user_id": "usr-other-01"}   # not ours
    d = client.post("/v1/sessions/burn", headers=analyst_headers).json()
    assert killed == ["tsk-fake-1"] and d["sandboxes_terminated"] == 1
    assert d["tor_circuits_rotated"] is False and d["tor_rotation_detail"] == "TOR_CONTROL_NOT_CONFIGURED"   # no fake "True"
    main.ACTIVE_SANDBOXES.pop("tsk-fake-2", None)
    assert client.post("/v1/sessions/burn?scope=tenant", headers=analyst_headers).status_code == 403


def test_watchlists_alerts_crawler_are_tenant_scoped(client, analyst_headers, admin_headers, other_tenant_headers):
    rule = client.post("/v1/watchlists", headers=analyst_headers, json={"term": "shadowleak", "match_type": "KEYWORD", "severity": "HIGH"}).json()
    assert client.post("/v1/watchlists", headers=analyst_headers, json={"term": "x", "match_type": "BOGUS"}).status_code == 422
    run = client.post("/v1/crawler/run", headers=admin_headers).json()
    assert run["status"] == "COMPLETED" and run["pages_crawled"] > 0 and run["alerts_triggered"] >= 1
    mine = client.get("/v1/alerts", headers=analyst_headers).json()
    assert any(a["matched_term"] == "shadowleak" for a in mine)
    assert client.get("/v1/alerts", headers=other_tenant_headers).json() == []
    assert client.delete(f"/v1/watchlists/{rule['id']}", headers=other_tenant_headers).status_code == 404
    assert client.delete(f"/v1/watchlists/{rule['id']}", headers=analyst_headers).json()["status"] == "DELETED"
    res = client.get("/v1/search?q=ransomware", headers=analyst_headers).json()
    assert any(r["data_origin"] == "SIMULATED_FIXTURE" for r in res)


def test_admin_policy_validation_and_effect(client, admin_headers, analyst_headers):
    bad = client.put("/v1/admin/policy", headers=admin_headers, json={"domain_allowlist": ["*.onion"]})
    assert bad.status_code == 422
    ok = client.put("/v1/admin/policy", headers=admin_headers, json={"domain_allowlist": ["*.example.org"], "blocked_categories": ["CSAM"], "max_pages": 3})
    assert ok.json()["status"] == "POLICY_UPDATED" and ok.json()["version"] >= 1
    r = client.post("/v1/browser/render", headers=analyst_headers,
                    json={"url": "https://other.example.net/", "case_id": "CASE-POL-1", "purpose": "policy effect check here", "mode": "INVESTIGATOR"})
    assert r.status_code == 403 and r.json()["detail"]["error"] == "DENIED_OUTSIDE_TENANT_SCOPE"   # tenant allowlist now scopes INVESTIGATOR
    client.put("/v1/admin/policy", headers=admin_headers, json={})   # reset


def test_compliance_report_is_derived_not_asserted(client, admin_headers):
    d = client.get("/v1/admin/compliance", headers=admin_headers).json()
    assert d["legal_review_status"] == "PENDING_COUNSEL_REVIEW" and "compliant" not in str(d["data_retention_policy"]).lower().replace("non-compliant", "")
    assert d["encryption_status"]["field_encryption_at_rest"].startswith("ENABLED")
    assert d["sandbox"]["isolation_level"] == "NONE_PROCESS_ONLY_DEV"
    assert d["abuse_prevention"]["known_bad_hash_list"] == "OPERATOR_SUPPLIED"
    assert d["audit_integrity"] is True and any("DPDP" in x for x in d["legal_frameworks_to_review"])


def test_admin_endpoints(client, admin_headers):
    assert client.get("/v1/admin/metrics", headers=admin_headers).json()["total_queries"] >= 1
    assert client.get("/v1/admin/health", headers=admin_headers).json()["checks"]["audit_chain"] == "VERIFIED_VALID"
    assert client.post("/v1/admin/audit/checkpoint", headers=admin_headers).json()["record_count"] > 0
    a = client.get("/v1/admin/audit", headers=admin_headers).json()
    assert a["chain_integrity_verified"] is True and a["total_entries"] == len(a["ledger"]) > 0
    assert all(e["tenant_id"] == "ten-test-01" for e in a["ledger"])


def test_security_headers_and_cors(client):
    r = client.get("/", headers={"Origin": "http://evil.example"})
    assert r.headers["x-content-type-options"] == "nosniff" and "access-control-allow-origin" not in r.headers
    assert r.headers["content-security-policy"].startswith("default-src 'none'")
    ok = client.get("/", headers={"Origin": "http://localhost:3000"})
    assert ok.headers["access-control-allow-origin"] == "http://localhost:3000" and "access-control-allow-credentials" not in ok.headers


def test_health_and_compliance_isolation_level_reporting(client, admin_headers, monkeypatch):
    for backend_name, expected_level in (
        ("local", "NONE_PROCESS_ONLY_DEV"),
        ("docker", "CONTAINER"),
        ("gvisor", "CONTAINER_GVISOR"),
        ("firecracker", "MICROVM_NOT_IMPLEMENTED"),
    ):
        monkeypatch.setenv("SANDBOX_BACKEND", backend_name)
        h = client.get("/v1/health").json()
        assert h["checks"]["isolation_level"] == expected_level
        c = client.get("/v1/admin/compliance", headers=admin_headers).json()
        assert c["sandbox"]["isolation_level"] == expected_level


def test_decryption_failure_handling_and_audit_log(client, analyst_headers):
    from database import SessionLocal, CaseModel, SnapshotModel, AuditLogModel
    import os

    demo_tenant = os.getenv("ARGON_DEMO_TENANT", "ten-demo-01")
    snap_id = "snp-corrupt-api-01"
    case_id = "CASE-CORRUPT-API-01"

    with SessionLocal() as db:
        if not db.query(CaseModel).filter_by(id=case_id).first():
            db.add(CaseModel(id=case_id, tenant_id=demo_tenant, title="Corrupt Case", owner_id="usr-analyst-01"))
        db.merge(SnapshotModel(
            id=snap_id,
            source_id="src-corrupt",
            case_id=case_id,
            sha256="c" * 64,
            sanitised_text="enc:v1:gAAAAABcorruptedciphertextthatcannothopefullydecrypt123456789==",
        ))
        db.commit()

    # 1. Fetch snapshot with custom x-request-id
    custom_req_id = "req-test-fail-999"
    res = client.get(f"/v1/snapshots/{snap_id}", headers={**analyst_headers, "x-request-id": custom_req_id})
    assert res.status_code == 500
    body = res.json()
    assert body["error"] == "DECRYPTION_FAILED"
    assert body["request_id"] == custom_req_id
    # Assert NO traceback or python internals in response
    assert "Traceback" not in res.text
    assert "InvalidToken" not in res.text

    # 2. Verify audit ledger entry was written
    with SessionLocal() as db:
        audit_entry = db.query(AuditLogModel).filter_by(action="AUDIT_DECRYPTION_FAILURE").order_by(AuditLogModel.id.desc()).first()
        assert audit_entry is not None
        assert custom_req_id in audit_entry.object


