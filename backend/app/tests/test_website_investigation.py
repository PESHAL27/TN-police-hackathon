import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from app.agents.website_investigation.url_normalizer import parse_and_normalize_website
from app.core.config import get_settings
from app.database.base import Base
from app.database.seed import seed_initial_database
from app.database.session import create_db_engine, get_db
from app.main import create_application
from app.models.domain import (
    AIAgentExecutionLog,
    AuditLog,
    RiskAssessment,
    Website,
    WebsiteInvestigationAnalysis,
    WebsiteInvestigationFinding,
)


@pytest.fixture()
def wi_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_wi_agent.db"
    upload_dir = tmp_path / "uploads_wi"
    upload_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("UPLOAD_DIR", str(upload_dir))
    monkeypatch.setenv("OPENROUTER_API_KEY", "")
    monkeypatch.setenv("LLM_ENABLED", "false")
    get_settings.cache_clear()

    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    app = create_application()

    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as client:
        yield client, TestingSessionLocal

    get_settings.cache_clear()


@pytest.fixture()
def seeded_wi_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_wi_seeded.db"
    upload_dir = tmp_path / "uploads_wi_seeded"
    upload_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("UPLOAD_DIR", str(upload_dir))
    monkeypatch.setenv("OPENROUTER_API_KEY", "")
    monkeypatch.setenv("LLM_ENABLED", "false")
    get_settings.cache_clear()

    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    db = TestingSessionLocal()
    try:
        seed_initial_database(db)
    finally:
        db.close()

    app = create_application()

    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as client:
        yield client, TestingSessionLocal

    get_settings.cache_clear()


def _create_complaint(client: TestClient, payload: dict) -> dict:
    res = client.post("/api/v1/complaints", json=payload)
    assert res.status_code == 201, res.text
    return res.json()


def test_1_url_domain_normalization_paths_subdomains_and_masked():
    p1 = parse_and_normalize_website("hxxps://SBI-KYC.verify.lure-demo[.]xyz:8443/login?step=1")
    assert p1 is not None
    assert p1["scheme"] == "https"
    assert p1["hostname"] == "sbi-kyc.verify.lure-demo.xyz"
    assert p1["registered_domain"] == "lure-demo.xyz"
    assert p1["subdomain"] == "sbi-kyc.verify"
    assert p1["port"] == 8443
    assert p1["path"] == "/login"
    assert p1["query_keys"] == ["step"]
    assert p1["correlation_eligible"] is True
    assert "[.]" in p1["defanged_value"]

    # Same domain with different path produces IDENTICAL domain_hash
    p2 = parse_and_normalize_website("https://www.LURE-DEMO.xyz/apply/")
    p3 = parse_and_normalize_website("http://lure-demo.xyz/upload")
    assert p2 is not None and p3 is not None
    assert p2["domain_hash"] == p3["domain_hash"]
    assert p2["canonical_domain"] == "lure-demo.xyz"
    assert p2["path"] == "/apply"

    # Multi-part Indian .gov.in public suffix handled cleanly
    gov = parse_and_normalize_website("https://eservices.tn.gov.in/portal")
    assert gov is not None
    assert gov["registered_domain"] == "tn.gov.in"
    assert gov["subdomain"] == "eservices"

    # Masked & incomplete values never marked correlation_eligible
    masked = parse_and_normalize_website("hxxps://exa***[.]in/login")
    assert masked is not None
    assert masked["is_masked"] is True
    assert masked["correlation_eligible"] is False
    assert masked["matching_status"] == "insufficient_masked_value"

    incomplete = parse_and_normalize_website("http://localhost/admin")
    assert incomplete is not None
    assert incomplete["is_incomplete"] is True
    assert incomplete["correlation_eligible"] is False


def test_2_same_domain_different_paths_and_cross_complaint_correlation(wi_client):
    client, SessionMaker = wi_client

    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "WI-001",
            "district": "Chennai",
            "category": "Phishing & KYC Scam",
            "channel": "NCRP Portal",
            "loss_amount_inr": 85000.0,
            "summary": "Victim clicked hxxps://fast-kyc-demo[.]in/verify-otp and lost money.",
            "priority": "High",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "WI-002",
            "district": "Coimbatore",
            "category": "Phishing & KYC Scam",
            "channel": "1930 Helpline",
            "loss_amount_inr": 115000.0,
            "summary": "Victim visited https://www.fast-kyc-demo[.]in/loan/app.apk to install loan app.",
            "suspect_domain": "fast-kyc-demo[.]in",
            "priority": "High",
        },
    )

    # Link c1 via Complaint Intelligence so case + stored indicator provenance exist
    assert (
        client.post(f"/api/v1/agents/complaint-intelligence/analyze/{c1['complaint_code']}").status_code
        == 200
    )

    res = client.post(
        "/api/v1/agents/website-investigation/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"]]},
    )
    assert res.status_code == 200, res.text
    body = res.json()

    assert body["already_analyzed"] is False
    assert body["processing_mode"] == "deterministic_passive"
    assert body["unique_domains_count"] == 1  # Different paths consolidated onto ONE domain!
    assert body["correlation_count"] == 1

    dom = body["investigated_domains"][0]
    assert dom["canonical_domain"] == "fast-kyc-demo.in"
    assert set(dom["observed_paths"]) == {"/verify-otp", "/loan/app.apk"}
    assert set(dom["complaint_codes"]) == {c1["complaint_code"], c2["complaint_code"]}
    assert len(dom["case_codes"]) >= 1
    assert len(dom["indicator_codes"]) >= 1

    corr = body["correlations"][0]
    assert corr["canonical_domain"] == "fast-kyc-demo.in"
    assert corr["complaint_count"] == 2
    assert corr["cross_district"] is True
    assert len(corr["provenance"]) >= 2
    assert all("complaint_code" in p and "extraction_method" in p for p in corr["provenance"])

    # Findings + risk explanation separate observed evidence from heuristic patterns & unavailable feeds
    assert body["finding_count"] >= 2
    risk = body["risk_assessment"]
    assert risk["preliminary_risk_level"] in {"High", "Critical"}
    assert "unavailable" in risk["external_verification_status"].lower()
    assert dom["risk_assessment"]["observed_evidence_points"] > 0
    assert dom["risk_assessment"]["heuristic_signal_points"] > 0

    # Conditional passive workflow trace persisted (8 executed steps skipping active browser/external nodes)
    assert len(body["workflow_trace"]) == 8
    assert body["workflow_trace"][0]["node"] == "1_website_investigation_input_collection"
    assert body["workflow_trace"][-1]["node"] == "12_result_validation_and_persistence"
    assert all(s["outcome"] == "completed" for s in body["workflow_trace"])

    # Per-complaint results endpoint
    by_cmp = client.get(f"/api/v1/agents/website-investigation/results/{c1['complaint_code']}")
    assert by_cmp.status_code == 200
    assert by_cmp.json()["analysis_code"] == body["analysis_code"]

    # DB persistence check (Analysis, Findings, Website, RiskAssessment, AuditLog)
    with SessionMaker() as db:
        assert db.scalar(select(func.count(WebsiteInvestigationAnalysis.id))) == 1
        assert db.scalar(select(func.count(WebsiteInvestigationFinding.id))) == body["finding_count"]
        assert db.scalar(select(func.count(Website.id))) >= 1
        assert (
            db.scalar(
                select(func.count(RiskAssessment.id)).where(
                    RiskAssessment.assessed_by == "Website Investigation"
                )
            )
            == 1
        )
        assert (
            db.scalar(
                select(func.count(AuditLog.id)).where(
                    AuditLog.action == "ANALYZE_WEBSITE_INVESTIGATION"
                )
            )
            == 1
        )


def test_3_suspicious_patterns_ip_urls_subdomains_and_masked_exclusion(wi_client):
    client, _ = wi_client
    c_ip = _create_complaint(
        client,
        {
            "ncrp_ack_no": "WI-PAT-001",
            "district": "Madurai",
            "category": "Phishing & KYC Scam",
            "channel": "NCRP Portal",
            "loss_amount_inr": 50000.0,
            "summary": "Login page hosted at http://198.51.100.24:8080/rbi/kyc/verify.apk.",
            "priority": "High",
        },
    )
    c_sub = _create_complaint(
        client,
        {
            "ncrp_ack_no": "WI-PAT-002",
            "district": "Salem",
            "category": "Banking Phishing",
            "channel": "NCRP Portal",
            "loss_amount_inr": 75000.0,
            "summary": "Lure link https://sbi-alert.kyc.free-offer-demo[.]xyz/update-now sent via SMS.",
            "priority": "High",
        },
    )
    c_masked = _create_complaint(
        client,
        {
            "ncrp_ack_no": "WI-PAT-003",
            "district": "Erode",
            "category": "Other",
            "channel": "NCRP Portal",
            "loss_amount_inr": 5000.0,
            "summary": "Masked domain only.",
            "suspect_domain": "exa***[.]in",
            "priority": "Low",
        },
    )

    res = client.post(
        "/api/v1/agents/website-investigation/analyze",
        json={"complaint_ids": [c_ip["complaint_code"], c_sub["complaint_code"], c_masked["complaint_code"]]},
    )
    assert res.status_code == 200, res.text
    body = res.json()

    assert body["correlation_count"] == 0  # Distinct domains + masked domain excluded

    pat_codes = {p["pattern_code"] for p in body["patterns"]}
    assert "PAT-WEB-IP" in pat_codes
    assert "PAT-WEB-SUB" in pat_codes
    assert "PAT-WEB-KW" in pat_codes
    assert "PAT-WEB-IMP" in pat_codes
    assert "PAT-WEB-STR" in pat_codes
    assert "PAT-WEB-TLD" in pat_codes

    # Masked entry preserved cleanly with correlation_eligible=False
    masked_obs = [n for n in body["normalized_websites"] if n["is_masked"]]
    assert len(masked_obs) == 1
    assert masked_obs[0]["correlation_eligible"] is False
    assert masked_obs[0]["matching_status"] == "insufficient_masked_value"

    # Findings endpoint filtering
    f_res = client.get("/api/v1/agents/website-investigation/findings")
    assert f_res.status_code == 200
    assert f_res.json()["total"] == body["finding_count"]


def test_4_demo_record_isolation_and_seeded_baseline(seeded_wi_client):
    client, _ = seeded_wi_client

    # Add ONE live complaint sharing domain with seeded demo IND-101 ('instant-loan-tn[.]in')
    extra = _create_complaint(
        client,
        {
            "ncrp_ack_no": "WI-DEMO-ISO",
            "district": "Trichy",
            "category": "Loan App Scams",
            "channel": "NCRP Portal",
            "loss_amount_inr": 30000.0,
            "summary": "Referenced tneb-demo-unique[.]in only.",
            "priority": "Medium",
        },
    )

    res = client.post("/api/v1/agents/website-investigation/analyze", json={})
    assert res.status_code == 200, res.text
    body = res.json()

    # Demo IND-101 and CMP-90412 share case CPI-2026-1047 / instant-loan-tn.in,
    # MUST NOT produce a cross-complaint correlation from demo record
    for corr in body["correlations"]:
        assert all(p["record_origin"] == "complaint_reported" for p in corr["provenance"])
    assert body["correlation_count"] == 0

    # Passive Intel summary clearly reports unavailable external data without fabricating DNS/WHOIS
    pi = body["passive_intel_summary"]
    assert pi["external_sources_connected"] is False
    assert pi["active_probing_allowed"] is False
    assert pi["sources"]["whois_registration"]["status"] == "unavailable"
    assert pi["sources"]["passive_dns"]["status"] == "unavailable"
    assert "must not be interpreted" in pi["negative_finding_distinction"].lower()

    # Registry + Status endpoint
    st = client.get("/api/v1/agents/website-investigation/status")
    assert st.status_code == 200
    assert st.json()["agent_id"] == "agent-4"
    assert st.json()["execution_mode"] == "deterministic_passive"
    assert st.json()["status"] == "Completed"
    assert len(st.json()["workflow_nodes"]) == 12

    agents = {a["name"]: a["execution_mode"] for a in client.get("/api/v1/agents").json()}
    assert agents["Website Investigation"] == "deterministic_passive"
    assert extra["complaint_code"]


def test_5_caching_force_reanalyze_and_error_handling(wi_client, monkeypatch: pytest.MonkeyPatch):
    client, SessionMaker = wi_client

    # Empty corpus -> 422 + Failed AIAgentExecutionLog with workflow trace
    empty_res = client.post("/api/v1/agents/website-investigation/analyze", json={})
    assert empty_res.status_code == 422
    with SessionMaker() as db:
        fail_log = db.scalar(
            select(AIAgentExecutionLog)
            .where(AIAgentExecutionLog.agent_name == "Website Investigation")
            .order_by(AIAgentExecutionLog.id.desc())
        )
        assert fail_log is not None
        assert fail_log.status == "Failed"
        tr = json.loads(fail_log.workflow_trace_json)
        assert tr[0]["outcome"] == "failed"
        assert tr[-1]["outcome"] == "skipped"

    # Unknown complaint_id -> 404
    assert (
        client.post(
            "/api/v1/agents/website-investigation/analyze",
            json={"complaint_ids": ["CMP-UNKNOWN-404"]},
        ).status_code
        == 404
    )
    assert client.get("/api/v1/agents/website-investigation/results/CMP-UNKNOWN-404").status_code == 404

    # Caching & force_reanalyze via ad-hoc urls_or_domains
    first = client.post(
        "/api/v1/agents/website-investigation/analyze",
        json={"urls_or_domains": ["https://cache-test-demo[.]in/login"]},
    )
    assert first.status_code == 200
    assert first.json()["already_analyzed"] is False

    second = client.post(
        "/api/v1/agents/website-investigation/analyze",
        json={"urls_or_domains": ["https://cache-test-demo[.]in/login"]},
    )
    assert second.status_code == 200
    assert second.json()["already_analyzed"] is True
    assert second.json()["analysis_code"] == first.json()["analysis_code"]

    forced = client.post(
        "/api/v1/agents/website-investigation/analyze",
        json={
            "urls_or_domains": ["https://cache-test-demo[.]in/login"],
            "force_reanalyze": True,
        },
    )
    assert forced.status_code == 200
    assert forced.json()["already_analyzed"] is False
    assert forced.json()["analysis_code"] != first.json()["analysis_code"]

    # Paginated /results
    res_page = client.get("/api/v1/agents/website-investigation/results?limit=1&offset=0")
    assert res_page.status_code == 200
    assert res_page.json()["total"] == 2
    assert len(res_page.json()["items"]) == 1

    # Simulated runtime error -> 500 + Failed log
    from app.services import website_investigation_service as wsvc

    monkeypatch.setattr(
        wsvc.website_investigation_graph,
        "invoke",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("Simulated WI failure")),
    )
    err_res = client.post(
        "/api/v1/agents/website-investigation/analyze",
        json={"urls_or_domains": ["err-demo.in"], "force_reanalyze": True},
    )
    assert err_res.status_code == 500

    # 409 Conflict when Running log active
    with SessionMaker() as db:
        db.add(
            AIAgentExecutionLog(
                log_code="LOG-WI-LOCK",
                agent_id="agent-4",
                agent_name="Website Investigation",
                execution_mode="deterministic_passive",
                status="Running",
                current_task="Lock test",
                duration_ms=0,
                message="Running",
            )
        )
        db.commit()
    assert client.post("/api/v1/agents/website-investigation/analyze", json={}).status_code == 409


def test_6_audit_domain_idn_public_suffix_malformed_and_paths(wi_client):
    """Audit Section 2 & 4: domain/path grouping, public suffixes, bare suffixes, IDNs, malformed URLs."""
    client, _ = wi_client

    # Public suffixes: .co.in, .com, .gov.in, .nic.in + bare suffix exclusion
    assert parse_and_normalize_website("https://portal.co.in/pay")["registered_domain"] == "portal.co.in"
    assert parse_and_normalize_website("https://shop.portal.co.in/pay")["subdomain"] == "shop"
    assert parse_and_normalize_website("https://sub.example.com/a")["registered_domain"] == "example.com"
    assert parse_and_normalize_website("https://sub.example.com/a")["subdomain"] == "sub"
    assert parse_and_normalize_website("https://verify.tn.gov.in")["registered_domain"] == "tn.gov.in"
    assert parse_and_normalize_website("https://auth.tn.nic.in")["registered_domain"] == "tn.nic.in"

    bare_gov = parse_and_normalize_website("https://gov.in/login")
    bare_co = parse_and_normalize_website("co.in")
    assert bare_gov is not None and bare_gov["correlation_eligible"] is False and bare_gov["is_incomplete"] is True
    assert bare_co is not None and bare_co["correlation_eligible"] is False

    # Malformed URLs must return safe insufficient structure without raising ValueError
    for bad in ("https://bad:abc/test", "https://[::1/bad", "https://example..com", "https://bad host.in"):
        parsed_bad = parse_and_normalize_website(bad)
        assert parsed_bad is not None
        assert parsed_bad["correlation_eligible"] is False
        assert parsed_bad["matching_status"] == "insufficient_incomplete_value"

    # Cross-complaint normalization: example.com/login + example.com/payment group onto ONE domain,
    # sub.example.com remains distinct, and Unicode IDN aligns with xn-- Punycode form!
    puny_host = "münchen-demo.de".encode("idna").decode("ascii")
    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "AUD-DOM-001",
            "district": "Chennai",
            "category": "Phishing & KYC Scam",
            "channel": "NCRP Portal",
            "loss_amount_inr": 25000.0,
            "summary": "Visited https://example.com/login and Unicode https://münchen-demo.de/login.",
            "priority": "Medium",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "AUD-DOM-002",
            "district": "Coimbatore",
            "category": "Phishing & KYC Scam",
            "channel": "1930 Helpline",
            "loss_amount_inr": 35000.0,
            "summary": (
                f"Visited https://example.com/payment, https://sub.example.com/login, "
                f"and Punycode https://{puny_host}/verify."
            ),
            "priority": "High",
        },
    )
    c3_gov = _create_complaint(
        client,
        {
            "ncrp_ack_no": "AUD-DOM-003",
            "district": "Madurai",
            "category": "Other",
            "channel": "NCRP Portal",
            "loss_amount_inr": 10000.0,
            "summary": "Reported suspicious link https://instant-loan-kyc.gov.in/download.apk",
            "priority": "Medium",
        },
    )

    res = client.post(
        "/api/v1/agents/website-investigation/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"], c3_gov["complaint_code"]]},
    )
    assert res.status_code == 200, res.text
    body = res.json()

    dom_by_name = {d["canonical_domain"]: d for d in body["investigated_domains"]}
    assert "example.com" in dom_by_name
    assert set(dom_by_name["example.com"]["observed_paths"]) == {"/login", "/payment"}
    assert "sub.example.com" in dom_by_name
    assert dom_by_name["sub.example.com"]["subdomains"] == ["sub"]

    # Unicode & xn-- Punycode IDN collapsed into one canonical IDN domain & correlated across c1 and c2
    assert puny_host in dom_by_name
    assert set(dom_by_name[puny_host]["observed_paths"]) == {"/login", "/verify"}
    corr_domains = {c["canonical_domain"]: c for c in body["correlations"]}
    assert "example.com" in corr_domains
    assert set(corr_domains["example.com"]["complaint_codes"]) == {c1["complaint_code"], c2["complaint_code"]}
    assert puny_host in corr_domains

    # Suffix alone never establishes legitimacy (.gov.in test domain still gets keyword/APK signals + note)
    gov_dom = dom_by_name["instant-loan-kyc.gov.in"]
    assert gov_dom["risk_assessment"]["heuristic_signal_points"] > 0
    assert "suffix" in gov_dom["risk_assessment"]["suffix_legitimacy_note"].lower()
    assert "never establishes legitimacy" in gov_dom["risk_assessment"]["suffix_legitimacy_note"].lower()


def test_7_audit_passive_safety_no_network_or_demo_overwrite(
    seeded_wi_client, monkeypatch: pytest.MonkeyPatch
):
    """Audit Section 3 & 5: zero live network/DNS calls, demo Website untouched, rollback on failure."""
    import socket
    import urllib.request

    def _forbid_network(*args, **kwargs):
        raise AssertionError("Active network / DNS call attempted inside passive Website Investigation!")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    client, SessionMaker = seeded_wi_client

    with SessionMaker() as db:
        demo_web_before = db.scalar(
            select(Website).where(Website.reputation == "Flagged in Demo Schema")
        )
        assert demo_web_before is not None
        before_verdict = demo_web_before.verdict
        before_score = demo_web_before.risk_score

    res = client.post("/api/v1/agents/website-investigation/analyze", json={})
    assert res.status_code == 200, res.text

    # Demo Website record must remain completely untouched
    with SessionMaker() as db:
        demo_web_after = db.scalar(
            select(Website).where(Website.reputation == "Flagged in Demo Schema")
        )
        assert demo_web_after is not None
        assert demo_web_after.verdict == before_verdict
        assert demo_web_after.risk_score == before_score

    # Simulated failure inside DB commit must roll back all partial findings cleanly
    with SessionMaker() as db:
        analyses_before = db.scalar(select(func.count(WebsiteInvestigationAnalysis.id)))
        findings_before = db.scalar(select(func.count(WebsiteInvestigationFinding.id)))

    orig_flush = None

    def failing_commit_graph(state, config=None):
        # Invoke real graph without commit? Better: trigger an unhandled error right after persist_fn add
        persist_fn = (config or {}).get("configurable", {}).get("persist_fn")
        if callable(persist_fn):
            persist_fn(
                {
                    **state,
                    "is_valid": True,
                    "investigated_domains": [
                        {
                            "canonical_domain": "rollback-test.in",
                            "defanged_domain": "rollback-test[.]in",
                            "registered_domain": "rollback-test.in",
                            "subdomains": [],
                            "domain_hash": "0" * 64,
                            "is_ip_literal": False,
                            "is_demo_only": False,
                            "observed_paths": [],
                            "defanged_urls": [],
                            "complaint_codes": [],
                            "case_codes": [],
                            "indicator_codes": [],
                            "passive_intel": {},
                            "patterns": [],
                            "risk_assessment": {"risk_score": 15, "preliminary_risk_level": "Low"},
                        }
                    ],
                    "findings": [
                        {
                            "finding_id": "WEBF-ERR",
                            "finding_type": "Test",
                            "domain": "rollback-test[.]in",
                            "title": "Rollback test",
                            "description": "Should roll back",
                            "evidence_type": "heuristic_url_pattern",
                            "preliminary_risk_level": "Low",
                            "risk_score": 15,
                            "detection_method": "test",
                            "verification_status": "Unverified",
                        }
                    ],
                }
            )
        raise RuntimeError("Simulated mid-transaction failure after flush")

    from app.services import website_investigation_service as wsvc

    monkeypatch.setattr(wsvc.website_investigation_graph, "invoke", failing_commit_graph)
    fail_res = client.post(
        "/api/v1/agents/website-investigation/analyze",
        json={"urls_or_domains": ["rollback-test.in"], "force_reanalyze": True},
    )
    assert fail_res.status_code == 500

    with SessionMaker() as db:
        assert db.scalar(select(func.count(WebsiteInvestigationAnalysis.id))) == analyses_before
        assert db.scalar(select(func.count(WebsiteInvestigationFinding.id))) == findings_before


def test_8_audit_risk_consistency_multi_case_and_existing_api_compatibility(wi_client):
    """Audit Section 1 & 6: score math consistency, non-accusatory phrasing, multi-case update, API compatibility."""
    client, SessionMaker = wi_client

    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "AUD-RSK-001",
            "district": "Chennai",
            "category": "Phishing & KYC Scam",
            "channel": "NCRP Portal",
            "loss_amount_inr": 60000.0,
            "summary": "Link https://sbi-verify-demo[.]xyz/kyc used in first complaint.",
            "priority": "High",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "AUD-RSK-002",
            "district": "Salem",
            "category": "Phishing & KYC Scam",
            "channel": "1930 Helpline",
            "loss_amount_inr": 90000.0,
            "summary": "Same domain https://sbi-verify-demo[.]xyz/update.apk reported here.",
            "priority": "High",
        },
    )
    # Assign separate cases via Complaint Intelligence so 2 distinct cases link to same domain
    assert client.post(f"/api/v1/agents/complaint-intelligence/analyze/{c1['complaint_code']}").status_code == 200
    assert client.post(f"/api/v1/agents/complaint-intelligence/analyze/{c2['complaint_code']}").status_code == 200

    res = client.post(
        "/api/v1/agents/website-investigation/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"]]},
    )
    assert res.status_code == 200, res.text
    body = res.json()

    # Verify per-domain score math & overall max consistency
    for dom in body["investigated_domains"]:
        r = dom["risk_assessment"]
        assert r["risk_score"] == min(100, r["observed_evidence_points"] + r["heuristic_signal_points"])
        assert sum(f["points"] for f in r["observed_factors"]) == r["observed_evidence_points"]
        assert min(55, sum(f["points"] for f in r["heuristic_factors"])) == r["heuristic_signal_points"]

    expected_max = max(
        d["risk_assessment"]["risk_score"] for d in body["investigated_domains"] if not d["is_demo_only"]
    )
    assert body["risk_assessment"]["risk_score"] == expected_max

    # Heuristic findings never claim confirmed maliciousness
    for f in body["findings"]:
        assert "confirmed malicious" not in f["description"].lower()
        assert "unverified" in f["verification_status"].lower()

    # Both distinct linked cases received Website Investigation RiskAssessment
    with SessionMaker() as db:
        wi_risk_rows = db.scalars(
            select(RiskAssessment).where(RiskAssessment.assessed_by == "Website Investigation")
        ).all()
        assert len(wi_risk_rows) == 2

    # Existing core endpoints remain unaffected
    assert client.get("/api/v1/agents").status_code == 200
    assert client.get("/api/v1/complaints").status_code == 200
    assert client.get("/api/v1/investigations").status_code == 200
    assert client.get("/api/v1/intelligence/indicators").status_code == 200
    assert client.get("/api/v1/reports").status_code == 200


def _minimal_valid_png_bytes() -> bytes:
    import struct
    import zlib

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack("!IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x17\x65\xc5")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def test_9_safety_guard_blocks_ssrf_private_localhost_metadata_and_downloads():
    from app.agents.website_investigation.safety_guard import validate_url_safety

    blocked_cases = [
        ("http://localhost:8000/admin", "blocked_internal_host"),
        ("http://127.0.0.1/login", "blocked_ip"),
        ("http://10.0.0.5/internal", "blocked_ip"),
        ("http://192.168.1.10/router", "blocked_ip"),
        ("http://169.254.169.254/latest/meta-data/", "blocked_ip"),
        ("http://[::1]/admin", "blocked_ip"),
        ("http://[::ffff:127.0.0.1]/admin", "blocked_ip"),
        ("http://[64:ff9b::127.0.0.1]/admin", "blocked_ip"),
        ("http://[2002:7f00:0001::]/admin", "blocked_ip"),
        ("http://[2001::1]/admin", "blocked_ip"),
        ("ftp://fraud-drop.example/file", "blocked_scheme"),
        ("https://user:secret@fraud-drop.example/login", "blocked_credentials"),
        ("https://fraud-drop.example/app/loan-apk.apk", "blocked_download"),
    ]
    for raw_url, expected_code in blocked_cases:
        res = validate_url_safety(raw_url, resolve_dns=False)
        assert res["safe"] is False, f"Expected blocked for {raw_url}"
        assert res["reason_code"] == expected_code

    # Global public IPv6 literal passes
    ipv6_ok = validate_url_safety("https://[2606:2800:220:1:248:1893:25c8:1946]/", resolve_dns=False)
    assert ipv6_ok["safe"] is True

    # DNS rebinding check: public-looking domain resolving to loopback/private IP must be blocked
    rebinding = validate_url_safety(
        "https://public-looking-fraud.example/verify",
        resolve_dns=True,
        dns_resolver=lambda host, port: ["127.0.0.1"],
    )
    assert rebinding["safe"] is False
    assert rebinding["reason_code"] == "blocked_resolved_ip"

    # Public IP resolution passes
    ok = validate_url_safety(
        "https://suspect-portal.example/kyc",
        resolve_dns=True,
        dns_resolver=lambda host, port: ["93.184.216.34"],
    )
    assert ok["safe"] is True
    assert ok["resolved_ips"] == ["93.184.216.34"]


def test_10_controlled_browser_inspection_screenshot_persistence_and_serving(
    wi_client, monkeypatch
):
    from sqlalchemy import select
    from app.models.domain import Complaint, InvestigationCase, InvestigationEvidence, WebsiteInspection
    from app.services import website_investigation_service as wsvc

    client, SessionMaker = wi_client

    comp = _create_complaint(
        client,
        {
            "ncrp_ack_no": "TN-INS-9001",
            "district": "Chennai",
            "category": "Phishing Scam",
            "channel": "SMS / Web Link",
            "loss_amount_inr": 25000,
            "summary": "Victim directed to https://kyc-update-alert.example/login to enter OTP and pay via quickpay@ybl.",
            "suspect_domain": "kyc-update-alert.example",
            "suspect_upi": "quickpay@ybl",
        },
    )
    comp_id = comp["complaint_code"]
    case_code = "CASE-INS-01"
    with SessionMaker() as db:
        c_row = db.scalar(select(Complaint).where(Complaint.complaint_code == comp_id))
        case_row = InvestigationCase(
            case_code=case_code,
            ncrp_ref="TN-INS-9001",
            title="Controlled Website Inspection Test Case",
            category="Phishing Scam",
            district="Chennai",
            case_status="Active Investigation",
        )
        db.add(case_row)
        db.flush()
        c_row.case_id = case_row.id
        db.commit()

    class FakeRequest:
        method = "GET"
        url = "https://kyc-update-alert.example/login"

        @staticmethod
        def is_navigation_request():
            return True

    class FakeResponse:
        status = 200
        url = "https://kyc-update-alert.example/login"
        headers = {"content-length": "1200"}
        request = FakeRequest()

    class FakePage:
        def __init__(self):
            self.url = "https://kyc-update-alert.example/login"
            self._handlers = {}

        def on(self, event, fn):
            self._handlers[event] = fn

        def route(self, pattern, fn):
            pass

        def set_default_timeout(self, ms):
            pass

        def goto(self, url, wait_until=None, timeout=None):
            if "response" in self._handlers:
                self._handlers["response"](FakeResponse())
            return FakeResponse()

        def evaluate(self, script):
            return {
                "title": "Bank KYC Urgently Verify Account",
                "metaDescription": "Verify SBI KYC and OTP",
                "canonicalHref": "https://kyc-update-alert.example/login",
                "visibleText": "Urgent KYC verification suspended enter OTP and pay fee via upi quickpay@ybl https://razorpay.me/testpay",
                "formsCount": 1,
                "hasPasswordField": True,
                "hasOtpField": True,
                "inputCount": 4,
                "links": ["https://t.me/fake_support", "https://razorpay.me/testpay"],
            }

        def screenshot(self, full_page=True, type="png", timeout=8000):
            return _minimal_valid_png_bytes()

    class FakeContext:
        def new_page(self):
            return FakePage()

        def close(self):
            pass

    class FakeBrowser:
        def new_context(self, **kwargs):
            return FakeContext()

        def close(self):
            pass

    class FakePlaywrightCM:
        def __enter__(self):
            class P:
                class chromium:
                    @staticmethod
                    def launch(**kwargs):
                        return FakeBrowser()

            return P()

        def __exit__(self, *args):
            pass

    orig_invoke = wsvc.website_investigation_graph.invoke

    def wrapped_invoke(state, config=None):
        cfg = dict((config or {}).get("configurable") or {})
        cfg["dns_resolver"] = lambda h, p: ["93.184.216.34"]
        cfg["playwright_factory"] = lambda: FakePlaywrightCM()
        return orig_invoke(state, config={"configurable": cfg})

    monkeypatch.setattr(wsvc.website_investigation_graph, "invoke", wrapped_invoke)

    resp = client.post(
        "/api/v1/agents/website-investigation/inspect",
        json={
            "target_url": "https://kyc-update-alert.example/login",
            "complaint_id": comp_id,
            "case_id": case_code,
            "enable_browser_inspection": True,
            "enable_domain_lookups": False,
            "enable_blacklist_checks": True,
            "force_reanalyze": True,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["processing_mode"] == "controlled_inspection"
    # Full 12-node trace executed!
    assert len(body["workflow_trace"]) == 12
    assert body["workflow_trace"][-1]["node"] == "12_result_validation_and_persistence"
    assert len(body["inspections"]) == 1

    insp = body["inspections"][0]
    assert insp["inspection_status"] == "completed"
    assert insp["http_status_code"] == 200
    assert insp["screenshot_captured"] is True
    assert insp["screenshot_evidence_code"].startswith("EVD-")
    assert len(insp["screenshot_sha256"]) == 64
    assert insp["dom_signals"]["has_login_form"] is True
    assert insp["dom_signals"]["has_otp_input"] is True
    assert len(insp["payment_modes"]) >= 1
    assert insp["classification"]["website_type"] in {
        "Phishing or impersonation",
        "Payment collection fraud",
    }

    # DB persistence check
    with SessionMaker() as db:
        wi_row = db.scalar(select(WebsiteInspection).where(WebsiteInspection.inspection_code == insp["inspection_code"]))
        assert wi_row is not None
        assert wi_row.evidence_id is not None
        ev_row = db.get(InvestigationEvidence, wi_row.evidence_id)
        assert ev_row is not None
        assert ev_row.sha256_hash == insp["screenshot_sha256"]

    # GET /inspections endpoint
    list_res = client.get("/api/v1/agents/website-investigation/inspections")
    assert list_res.status_code == 200
    assert list_res.json()["total"] >= 1

    # GET /screenshots/{evidence_code} serves verified PNG bytes
    img_res = client.get(f"/api/v1/agents/website-investigation/screenshots/{insp['screenshot_evidence_code']}")
    assert img_res.status_code == 200
    assert img_res.headers["content-type"].startswith("image/png")
    assert img_res.content == _minimal_valid_png_bytes()

    # Path traversal rejected
    bad_shot = client.get("/api/v1/agents/website-investigation/screenshots/..%2Fsecrets.txt")
    assert bad_shot.status_code in {400, 404}


def test_11_browser_timeout_ssrf_block_and_no_fake_screenshot(wi_client):
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from app.agents.website_investigation.browser_inspector import inspect_url_controlled

    client, _ = wi_client

    # 1. Blocked SSRF via /inspect fails explicitly without launching Playwright
    resp = client.post(
        "/api/v1/agents/website-investigation/inspect",
        json={
            "target_url": "http://169.254.169.254/latest/meta-data/",
            "enable_browser_inspection": True,
            "enable_domain_lookups": False,
            "enable_blacklist_checks": False,
            "force_reanalyze": True,
        },
    )
    assert resp.status_code == 200
    insp = resp.json()["inspections"][0]
    assert insp["inspection_status"] == "blocked_ssrf"
    assert insp["screenshot_captured"] is False
    assert insp["screenshot_evidence_code"] is None

    # 2. Timeout handling returns explicit timeout state and zero fake PNG
    class TimeoutPage:
        url = "https://slow-fraud.example/"

        def on(self, *args):
            pass

        def route(self, *args):
            pass

        def set_default_timeout(self, ms):
            pass

        def goto(self, *args, **kwargs):
            raise PlaywrightTimeoutError("Page.goto: Timeout 15000ms exceeded.")

    class TimeoutContext:
        def new_page(self):
            return TimeoutPage()

        def close(self):
            pass

    class TimeoutBrowser:
        def new_context(self, **kwargs):
            return TimeoutContext()

        def close(self):
            pass

    class TimeoutPlaywrightCM:
        def __enter__(self):
            class P:
                class chromium:
                    @staticmethod
                    def launch(**kwargs):
                        return TimeoutBrowser()

            return P()

        def __exit__(self, *args):
            pass

    t_res = inspect_url_controlled(
        raw_url="https://slow-fraud.example/",
        canonical_domain="slow-fraud.example",
        dns_resolver=lambda h, p: ["93.184.216.34"],
        playwright_factory=lambda: TimeoutPlaywrightCM(),
    )
    assert t_res["inspection_status"] == "timeout"
    assert t_res["screenshot_evidence_code"] is None
    assert "timed out" in (t_res["error_detail"] or "").lower()


def test_12_domain_intel_blacklist_adapters_and_fraud_classification(wi_client):
    from app.agents.website_investigation.blacklist_adapters import (
        BlacklistProviderAdapter,
        LocalInternalBlacklistAdapter,
        run_blacklist_checks,
    )
    from app.agents.website_investigation.passive_intel import ConfigurableDomainIntelProvider
    from app.agents.website_investigation.pattern_analyzer import assess_domain_risk, classify_website

    client, _ = wi_client

    # Offline provider stays clean & explicitly reports Not configured
    provider = ConfigurableDomainIntelProvider(enable_lookups=False)
    dom_info = provider.lookup_domain("suspect-invest.example", [])
    assert dom_info["whois_status"] == "unavailable_not_connected"

    # Local blacklist + custom mock external blacklist match
    class FakeHitAdapter(BlacklistProviderAdapter):
        provider_name = "MockThreatFeed"

        def is_configured(self) -> bool:
            return True

        def check_domain(self, domain, local_context=None):
            return {
                "provider_name": self.provider_name,
                "configured": True,
                "status": "checked",
                "match_status": "Phishing",
                "is_confirmed_match": True,
                "detail": f"Listed phishing domain {domain}",
            }

    local_ctx = {
        "threat_records": [
            {
                "record_code": "THR-991",
                "indicator": "https://trade-profit-vip.example/login",
                "summary": "Confirmed operational complaint threat feed report",
                "blacklist_hits": "1 / 3",
            }
        ]
    }
    bl_results = run_blacklist_checks(
        "trade-profit-vip.example",
        enable_external=True,
        local_context=local_ctx,
        adapters=[LocalInternalBlacklistAdapter(), FakeHitAdapter()],
    )
    assert any(r["provider_name"] == "LocalInternalDatabase" and r["match_status"] == "Reported" for r in bl_results)
    assert any(r["provider_name"] == "MockThreatFeed" and r["is_confirmed_match"] is True for r in bl_results)

    # Classification categories
    cls_inv = classify_website(
        {"canonical_domain": "trade-profit-vip.example", "observed_paths": ["/vip"]},
        patterns=[],
        inspection={
            "inspection_status": "completed",
            "page_title": "Guaranteed Return Crypto Trading Profit",
            "extracted_metadata": {
                "visible_text_excerpt": "Double your returns invest in crypto forex trading profit group",
            },
        },
    )
    assert cls_inv["website_type"] == "Investment fraud"
    assert cls_inv["is_unverified_recommendation"] is True

    cls_loan = classify_website(
        {"canonical_domain": "instant-cash-loan.example", "observed_paths": ["/apply"]},
        patterns=[],
        inspection={
            "inspection_status": "completed",
            "page_title": "Instant Loan Credit EMI Approval",
            "extracted_metadata": {
                "visible_text_excerpt": "Get instant loan nbfc credit repayment online",
            },
        },
    )
    assert cls_loan["website_type"] == "Loan fraud"

    cls_unknown = classify_website(
        {"canonical_domain": "plain-example.org", "observed_paths": ["/"]},
        patterns=[],
        inspection=None,
    )
    assert cls_unknown["website_type"] == "Unknown or insufficient evidence"

    # Enhanced risk breakdown incorporates blacklist hit + domain age + inspection signals
    from datetime import datetime, timedelta, timezone

    recent_iso = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    risk = assess_domain_risk(
        domain_group={"canonical_domain": "trade-profit-vip.example", "is_demo_only": False},
        patterns=[],
        correlation=None,
        passive_intel={"rdap_whois": {"status": "checked", "value": {"creation_date": recent_iso}}},
        inspection={
            "inspection_status": "completed",
            "dom_signals": {"has_login_form": True, "has_otp_input": True},
            "payment_modes": [{"payment_mode": "UPI", "source": "controlled_dom_text", "verified": False}],
        },
        blacklist_results=bl_results,
    )
    assert risk["risk_score"] > 0
    assert risk["risk_percentage"] == float(risk["risk_score"])
    assert len(risk["red_flags"]) >= 3

    orch_comp = _create_complaint(
        client,
        {
            "ncrp_ack_no": "TN-ORCH-9002",
            "district": "Madurai",
            "category": "Parcel Fraud",
            "channel": "Website",
            "loss_amount_inr": 499,
            "summary": "Victim reported https://fake-courier-fee.example/track requesting Rs 499 fee.",
            "suspect_domain": "fake-courier-fee.example",
        },
    )
    orch_res = client.post(
        "/api/v1/agents/orchestrator/run",
        json={"complaint_ids": [orch_comp["complaint_code"]], "force_rerun": True},
    )
    assert orch_res.status_code == 200
    assert orch_res.json()["lifecycle_status"] in {"completed", "partial_failure"}


def test_13_subresource_redirect_dns_rebinding_and_blacklist_http_states(wi_client, monkeypatch):
    import httpx
    from app.agents.website_investigation.blacklist_adapters import (
        GoogleSafeBrowsingAdapter,
        URLhausBlacklistAdapter,
        VirusTotalBlacklistAdapter,
    )
    from app.agents.website_investigation.browser_inspector import inspect_url_controlled
    from app.core.config import get_settings

    # 1. Verify _route_guard blocks subresource SSRF, POST requests, downloads, and IP flips
    aborted_urls = []
    ws_closed = {"count": 0}
    dns_calls = {"count": 0}

    def flipping_dns(host, port):
        dns_calls["count"] += 1
        if host == "rebind-target.example":
            # First lookup (pre-flight) returns public IP; second lookup mid-session flips IP!
            return ["93.184.216.34"] if dns_calls["count"] == 1 else ["93.184.216.99"]
        if host == "subresource.example":
            return ["93.184.216.50"]
        return ["93.184.216.34"]

    class RouteGuardTestPage:
        url = "https://rebind-target.example/"

        def __init__(self):
            self._route_cb = None

        def on(self, *args):
            pass

        def route(self, pattern, fn):
            self._route_cb = fn

        def route_web_socket(self, pattern, fn):
            class FakeWS:
                @staticmethod
                def close():
                    ws_closed["count"] += 1

            fn(FakeWS())

        def set_default_timeout(self, ms):
            pass

        def goto(self, url, **kwargs):
            # Trigger subresource checks directly through captured _route_guard
            test_reqs = [
                ("GET", "http://127.0.0.1:8000/internal-api"),
                ("GET", "http://169.254.169.254/latest/meta-data/"),
                ("POST", "https://subresource.example/submit"),
                ("GET", "https://subresource.example/drop.exe"),
                ("GET", "https://rebind-target.example/subframe.js"),
            ]
            for meth, req_u in test_reqs:
                class Req:
                    method = meth
                    url = req_u

                class Route:
                    request = Req()
                    continued = False

                    @staticmethod
                    def abort(reason=None):
                        aborted_urls.append((meth, req_u, reason))

                    @staticmethod
                    def continue_():
                        Route.continued = True

                self._route_cb(Route())
            raise RuntimeError("Triggered route guard audit")

    class RouteGuardContext:
        def new_page(self):
            return RouteGuardTestPage()

        def close(self):
            pass

    class RouteGuardBrowser:
        def new_context(self, **kwargs):
            return RouteGuardContext()

        def close(self):
            pass

    class RouteGuardPlaywrightCM:
        def __enter__(self):
            class P:
                class chromium:
                    @staticmethod
                    def launch(**kwargs):
                        assert "--no-sandbox" not in (kwargs.get("args") or [])
                        return RouteGuardBrowser()

            return P()

        def __exit__(self, *args):
            pass

    res = inspect_url_controlled(
        raw_url="https://rebind-target.example/",
        canonical_domain="rebind-target.example",
        dns_resolver=flipping_dns,
        playwright_factory=lambda: RouteGuardPlaywrightCM(),
    )
    assert res["inspection_status"] == "blocked_ssrf"
    assert len(aborted_urls) == 5
    assert ws_closed["count"] == 1
    assert "rebinding" in (res["error_detail"] or "").lower()

    # 2. Blacklist adapter handling for 200 match, 404/no-match, 429 rate-limit, 503 error, and unconfigured
    uh = URLhausBlacklistAdapter()
    vt = VirusTotalBlacklistAdapter()
    gsb = GoogleSafeBrowsingAdapter()
    assert uh.check_domain("example.com")["status"] == "not_configured"
    assert vt.check_domain("example.com")["status"] == "not_configured"
    assert gsb.check_domain("example.com")["status"] == "not_configured"

    settings = get_settings()
    monkeypatch.setattr(settings, "virustotal_api_key", "dummy-vt")
    monkeypatch.setattr(settings, "urlhaus_auth_key", "dummy-uh")
    monkeypatch.setattr(settings, "google_safe_browsing_api_key", "dummy-gsb")

    class FakeHttpClient:
        def __init__(self, status_code, payload=None):
            self.status_code = status_code
            self.payload = payload or {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def _resp(self):
            req = httpx.Request("GET", "https://example.org")
            return httpx.Response(self.status_code, json=self.payload, request=req)

        def get(self, *args, **kwargs):
            return self._resp()

        def post(self, *args, **kwargs):
            return self._resp()

    # VT rate limit 429 -> unavailable (never fabricated!)
    monkeypatch.setattr(httpx, "Client", lambda **kw: FakeHttpClient(429))
    vt_429 = vt.check_domain("example.com")
    assert vt_429["status"] == "unavailable"
    assert vt_429["is_confirmed_match"] is False

    # VT 404 -> Not Found
    monkeypatch.setattr(httpx, "Client", lambda **kw: FakeHttpClient(404))
    assert vt.check_domain("example.com")["match_status"] == "Not Found"

    # VT 200 malicious >= 2 -> Confirmed Blacklisted
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kw: FakeHttpClient(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 1}}}}),
    )
    vt_hit = vt.check_domain("evil.example")
    assert vt_hit["is_confirmed_match"] is True
    assert vt_hit["match_status"] == "Confirmed Blacklisted"

    # URLhaus 503 error -> unavailable
    monkeypatch.setattr(httpx, "Client", lambda **kw: FakeHttpClient(503))
    assert uh.check_domain("evil.example")["status"] == "unavailable"

    # GSB 200 match -> Confirmed Blacklisted
    monkeypatch.setattr(httpx, "Client", lambda **kw: FakeHttpClient(200, {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}))
    gsb_hit = gsb.check_domain("evil.example")
    assert gsb_hit["is_confirmed_match"] is True
    assert gsb_hit["reference"] == "SOCIAL_ENGINEERING"
