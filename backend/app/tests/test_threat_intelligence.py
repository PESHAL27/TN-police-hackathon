import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from app.agents.threat_intelligence.normalizer import normalize_indicator
from app.core.config import get_settings
from app.database.base import Base
from app.database.seed import seed_initial_database
from app.database.session import create_db_engine, get_db
from app.main import create_application
from app.models.domain import (
    AIAgentExecutionLog,
    AuditLog,
    Complaint,
    ExtractedIndicator,
    InvestigationCase,
    RiskAssessment,
    ThreatIntelligenceAnalysis,
    ThreatIntelligenceFinding,
    ThreatIntelligenceRecord,
)


@pytest.fixture()
def ti_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_ti_agent.db"
    upload_dir = tmp_path / "uploads"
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
def seeded_ti_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_ti_seeded.db"
    upload_dir = tmp_path / "uploads_seeded"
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


def test_1_indicator_normalization_all_eight_types():
    phone_a = normalize_indicator("Phone Number", "+91 98400-12345")
    phone_b = normalize_indicator("mobile", "09840012345")
    assert phone_a is not None and phone_b is not None
    assert phone_a["normalized_hash"] == phone_b["normalized_hash"]
    assert "9840012345" not in phone_a["masked_value"]

    email_a = normalize_indicator("Email Address", "  HelpDesk@Demo-Phish.IN ")
    email_b = normalize_indicator("email", "helpdesk@demo-phish.in")
    assert email_a is not None and email_b is not None
    assert email_a["normalized_hash"] == email_b["normalized_hash"]
    assert "***" in email_a["masked_value"]

    dom_a = normalize_indicator("Domain", "HTTPS://Fake-Kyc[.]IN/")
    dom_b = normalize_indicator("domain", "fake-kyc.in")
    assert dom_a is not None and dom_b is not None
    assert dom_a["normalized_hash"] == dom_b["normalized_hash"]

    url_a = normalize_indicator("URL", "hxxps://fake-kyc[.]in/login/?a=1")
    url_b = normalize_indicator("url", "https://FAKE-KYC.IN/login?a=1")
    assert url_a is not None and url_b is not None
    assert url_a["normalized_hash"] == url_b["normalized_hash"]

    upi_a = normalize_indicator("UPI ID", "  ScamDemo@YBL ")
    upi_b = normalize_indicator("upi", "scamdemo@ybl")
    assert upi_a is not None and upi_b is not None
    assert upi_a["normalized_hash"] == upi_b["normalized_hash"]
    assert "scamdemo@ybl" not in upi_a["masked_value"].lower()

    bank_a = normalize_indicator("Bank Account", "1234-5678-9012")
    bank_b = normalize_indicator("bank", "123456789012")
    assert bank_a is not None and bank_b is not None
    assert bank_a["normalized_hash"] == bank_b["normalized_hash"]
    assert "123456789012" not in bank_a["masked_value"]

    tx_a = normalize_indicator("Transaction ID", "4123-9876-5432")
    tx_b = normalize_indicator("utr", "412398765432")
    assert tx_a is not None and tx_b is not None
    assert tx_a["normalized_hash"] == tx_b["normalized_hash"]

    soc_a = normalize_indicator("Social Media", "@DemoHandle_TN")
    soc_b = normalize_indicator("social", "demohandle_tn")
    assert soc_a is not None and soc_b is not None
    assert soc_a["normalized_hash"] == soc_b["normalized_hash"]


def test_2_masked_placeholders_never_false_correlate(ti_client):
    client, _ = ti_client
    assert normalize_indicator("Phone Number", "984***2345") is None
    assert normalize_indicator("UPI ID", "fra***@ybl") is None
    assert normalize_indicator("Email Address", "su***@demo.in") is None

    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "MASK-TEST-001",
            "district": "Chennai",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 10000.0,
            "summary": "Victim transferred funds using masked ref only.",
            "masked_contact": "+91 98***01",
            "suspect_upi": "fra***@ybl",
            "priority": "Medium",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "MASK-TEST-002",
            "district": "Madurai",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 12000.0,
            "summary": "Separate victim transferred funds with another masked handle.",
            "masked_contact": "+91 98***01",
            "suspect_upi": "fra***@ybl",
            "priority": "Medium",
        },
    )

    res = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"]]},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["correlation_count"] == 0
    assert data["correlations"] == []


def test_3_cross_complaint_multi_district_correlation_and_network(ti_client):
    client, SessionMaker = ti_client

    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "TI-CORR-101",
            "district": "Chennai",
            "category": "UPI Fraud",
            "channel": "1930 Helpline",
            "loss_amount_inr": 95000.0,
            "summary": (
                "Caller +91 98400 77889 sent link https://tn-kyc-demo[.]in/verify "
                "and asked payment to UPI frauddemo99@okicici (UTR 512345678901)."
            ),
            "suspect_domain": "tn-kyc-demo.in",
            "suspect_upi": "frauddemo99@okicici",
            "priority": "High",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "TI-CORR-102",
            "district": "Coimbatore",
            "category": "Phishing & KYC Scam",
            "channel": "NCRP Portal",
            "loss_amount_inr": 145000.0,
            "summary": (
                "Victim received SMS from 09840077889 leading to hxxps://tn-kyc-demo[.]in/login "
                "and transferred via UPI FRAUDDEMO99@okicici."
            ),
            "priority": "High",
        },
    )
    c3 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "TI-CORR-103",
            "district": "Madurai",
            "category": "UPI Fraud",
            "channel": "Cyber Police Desk",
            "loss_amount_inr": 65000.0,
            "summary": (
                "Another complainant paid to UPI frauddemo99@okicici from support@tn-kyc-demo.in "
                "after visiting tn-kyc-demo[.]in."
            ),
            "priority": "Critical",
        },
    )

    # Link c1 & c2 through Complaint Intelligence first so cases/stored indicators exist too
    assert (
        client.post(
            f"/api/v1/agents/complaint-intelligence/analyze/{c1['complaint_code']}"
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/agents/complaint-intelligence/analyze/{c2['complaint_code']}"
        ).status_code
        == 200
    )

    res = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={
            "complaint_ids": [
                c1["complaint_code"],
                c2["complaint_code"],
                c3["complaint_code"],
            ]
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()

    assert body["already_analyzed"] is False
    assert body["processing_mode"] == "deterministic_correlation"
    assert body["total_complaints_analyzed"] == 3
    assert body["correlation_count"] >= 3  # UPI, Domain, Phone Number (plus URL/Domain overlap)

    corr_types = {c["indicator_type"]: c for c in body["correlations"]}
    assert "UPI ID" in corr_types
    assert corr_types["UPI ID"]["complaint_count"] == 3
    assert corr_types["UPI ID"]["cross_district"] is True
    assert set(corr_types["UPI ID"]["districts"]) == {"Chennai", "Coimbatore", "Madurai"}
    assert "Domain" in corr_types
    assert corr_types["Domain"]["complaint_count"] == 3
    assert "Phone Number" in corr_types
    assert corr_types["Phone Number"]["complaint_count"] == 2

    # Sensitive values must be masked in API response
    serialized = json.dumps(body)
    assert "9840077889" not in serialized
    assert "frauddemo99@okicici" not in serialized.lower()

    # Exact vs similarity pattern separation
    bases = {p["detection_basis"] for p in body["fraud_patterns"]}
    assert "exact_indicator_match" in bases
    assert "text_or_category_similarity" in bases

    # Risk assessment & external feed disclosure
    risk = body["threat_risk_assessment"]
    assert risk["preliminary_threat_risk_level"] in {"High", "Critical"}
    assert risk["risk_score"] >= 60
    assert "not connected" in risk["external_reputation_status"].lower()

    # Findings structure & non-accusatory phrasing
    assert body["finding_count"] >= 3
    f0 = body["findings"][0]
    assert f0["finding_id"] == "THRF-001"
    assert "does not by itself prove" in f0["description"].lower() or "unverified" in f0["verification_status"].lower()

    # Relationship network nodes and edges backed by evidence
    assert len(body["network_nodes"]) >= 6
    assert len(body["network_edges"]) >= 6
    edge_types = {e["relationship_type"] for e in body["network_edges"]}
    assert "reported_in_complaint" in edge_types
    assert "shared_indicator" in edge_types
    assert all("match_strength" in e for e in body["network_edges"])

    # 8-node trace persisted
    assert len(body["workflow_trace"]) == 8
    assert body["workflow_trace"][0]["node"] == "1_threat_intelligence_input_collection"
    assert body["workflow_trace"][-1]["node"] == "8_result_validation_and_persistence"
    assert all(step["outcome"] == "completed" for step in body["workflow_trace"])

    # Verify DB persistence across ThreatIntelligenceAnalysis, Findings, ThreatIntelligenceRecord, RiskAssessment, AuditLog
    with SessionMaker() as db:
        analysis_db = db.scalar(
            select(ThreatIntelligenceAnalysis).where(
                ThreatIntelligenceAnalysis.analysis_code == body["analysis_code"]
            )
        )
        assert analysis_db is not None
        assert analysis_db.correlation_count == body["correlation_count"]
        assert len(json.loads(analysis_db.workflow_trace_json)) == 8

        findings_count = db.scalar(
            select(func.count(ThreatIntelligenceFinding.id)).where(
                ThreatIntelligenceFinding.analysis_id == analysis_db.id
            )
        )
        assert findings_count == body["finding_count"]

        threat_rec_count = db.scalar(select(func.count(ThreatIntelligenceRecord.id)))
        assert threat_rec_count >= 3

        ti_risk_count = db.scalar(
            select(func.count(RiskAssessment.id)).where(
                RiskAssessment.assessed_by == "Threat Intelligence"
            )
        )
        assert ti_risk_count >= 1

        audit_count = db.scalar(
            select(func.count(AuditLog.id)).where(
                AuditLog.action == "ANALYZE_THREAT_INTELLIGENCE"
            )
        )
        assert audit_count == 1


def test_4_unrelated_complaints_produce_zero_correlations(ti_client):
    client, _ = ti_client
    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "UNREL-001",
            "district": "Salem",
            "category": "Social Media Impersonation",
            "channel": "NCRP Portal",
            "loss_amount_inr": 5000.0,
            "summary": "Suspect used Instagram handle @alpha_fake_01 and mobile +91 98411 11111.",
            "priority": "Low",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "UNREL-002",
            "district": "Salem",
            "category": "OTP / Card Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 8000.0,
            "summary": "Suspect used email beta@unknown-test.org and mobile +91 98422 22222.",
            "priority": "Low",
        },
    )

    res = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"]]},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["correlation_count"] == 0
    assert body["threat_risk_assessment"]["preliminary_threat_risk_level"] == "Low"


def test_5_duplicate_protection_and_force_reanalyze(ti_client):
    client, SessionMaker = ti_client
    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "DUP-001",
            "district": "Trichy",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 25000.0,
            "summary": "Paid to dupdemo@ybl for fake voucher.",
            "priority": "Medium",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "DUP-002",
            "district": "Trichy",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 35000.0,
            "summary": "Paid to DUPDEMO@ybl for fake courier fee.",
            "priority": "Medium",
        },
    )

    first = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"]]},
    )
    assert first.status_code == 200
    assert first.json()["already_analyzed"] is False

    second = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"]]},
    )
    assert second.status_code == 200
    assert second.json()["already_analyzed"] is True
    assert second.json()["analysis_code"] == first.json()["analysis_code"]

    forced = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={
            "complaint_ids": [c1["complaint_code"], c2["complaint_code"]],
            "force_reanalyze": True,
        },
    )
    assert forced.status_code == 200
    assert forced.json()["already_analyzed"] is False
    assert forced.json()["analysis_code"] != first.json()["analysis_code"]

    with SessionMaker() as db:
        count = db.scalar(select(func.count(ThreatIntelligenceAnalysis.id)))
        assert count == 2


def test_6_empty_scope_fails_with_422_and_persists_failed_trace(ti_client):
    client, SessionMaker = ti_client
    res = client.post("/api/v1/agents/threat-intelligence/analyze", json={})
    assert res.status_code == 422

    with SessionMaker() as db:
        log = db.scalar(
            select(AIAgentExecutionLog)
            .where(AIAgentExecutionLog.agent_name == "Threat Intelligence")
            .order_by(AIAgentExecutionLog.id.desc())
        )
        assert log is not None
        assert log.status == "Failed"
        trace = json.loads(log.workflow_trace_json)
        assert len(trace) >= 2
        assert trace[0]["outcome"] == "failed"
        assert trace[-1]["outcome"] == "skipped"


def test_7_runtime_failure_logs_failed_execution(ti_client, monkeypatch: pytest.MonkeyPatch):
    client, SessionMaker = ti_client
    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "ERR-001",
            "district": "Vellore",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 10000.0,
            "summary": "Paid to errtest@ybl",
            "priority": "Low",
        },
    )

    from app.services import threat_intelligence_service as svc

    def broken_invoke(*args, **kwargs):
        raise RuntimeError("Simulated graph runtime failure")

    monkeypatch.setattr(svc.threat_intelligence_graph, "invoke", broken_invoke)
    res = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"]]},
    )
    assert res.status_code == 500

    with SessionMaker() as db:
        log = db.scalar(
            select(AIAgentExecutionLog)
            .where(AIAgentExecutionLog.agent_name == "Threat Intelligence")
            .order_by(AIAgentExecutionLog.id.desc())
        )
        assert log is not None
        assert log.status == "Failed"
        assert "Simulated graph runtime failure" in log.error_detail
        trace = json.loads(log.workflow_trace_json)
        assert trace[-1]["outcome"] == "failed"


def test_8_concurrent_running_conflict_and_missing_resources(ti_client):
    client, SessionMaker = ti_client
    # 404 on unknown complaint
    res_404_cmp = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"complaint_ids": ["CMP-DOES-NOT-EXIST"]},
    )
    assert res_404_cmp.status_code == 404

    # 404 on missing finding
    res_404_find = client.get("/api/v1/agents/threat-intelligence/findings/THRF-999")
    assert res_404_find.status_code == 404

    # 409 Conflict when an execution log is Running
    with SessionMaker() as db:
        db.add(
            AIAgentExecutionLog(
                log_code="LOG-LOCK-TI",
                agent_id="agent-3",
                agent_name="Threat Intelligence",
                execution_mode="deterministic_correlation",
                status="Running",
                current_task="Test lock",
                duration_ms=0,
                message="Running",
            )
        )
        db.commit()

    res_409 = client.post("/api/v1/agents/threat-intelligence/analyze", json={})
    assert res_409.status_code == 409


def test_9_query_endpoints_pagination_finding_lookup_and_status(seeded_ti_client):
    client, _ = seeded_ti_client

    # Status before run -> Idle
    status_before = client.get("/api/v1/agents/threat-intelligence/status")
    assert status_before.status_code == 200
    s_json = status_before.json()
    assert s_json["agent_id"] == "agent-3"
    assert s_json["agent_name"] == "Threat Intelligence"
    assert s_json["execution_mode"] == "deterministic_correlation"
    assert len(s_json["workflow_nodes"]) == 8

    # Run against seeded corpus (and test forced re-run for paginated results > 1)
    run1 = client.post("/api/v1/agents/threat-intelligence/analyze", json={})
    assert run1.status_code == 200
    run2 = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"force_reanalyze": True},
    )
    assert run2.status_code == 200

    # Paginated /results
    res_page = client.get("/api/v1/agents/threat-intelligence/results?limit=1&offset=0")
    assert res_page.status_code == 200
    rp = res_page.json()
    assert rp["total"] == 2
    assert len(rp["items"]) == 1
    assert rp["items"][0]["analysis_code"] == run2.json()["analysis_code"]

    # Paginated /correlations
    corr_page = client.get("/api/v1/agents/threat-intelligence/correlations?limit=1&offset=0")
    assert corr_page.status_code == 200
    cp = corr_page.json()
    assert cp["limit"] == 1
    assert cp["offset"] == 0

    # Paginated /network
    net_page = client.get("/api/v1/agents/threat-intelligence/network?limit=5&offset=0")
    assert net_page.status_code == 200
    np = net_page.json()
    assert np["total_nodes"] >= len(np["nodes"])
    assert len(np["nodes"]) <= 5

    # Finding detail lookup if any findings produced on seeded corpus
    if run2.json()["findings"]:
        fid = run2.json()["findings"][0]["finding_id"]
        f_res = client.get(f"/api/v1/agents/threat-intelligence/findings/{fid}")
        assert f_res.status_code == 200
        assert f_res.json()["finding_id"] == fid

    # Registry endpoint reflects agent-3 deterministic_correlation & Completed status
    status_after = client.get("/api/v1/agents/threat-intelligence/status")
    assert status_after.status_code == 200
    assert status_after.json()["status"] == "Completed"

    agents_res = client.get("/api/v1/agents")
    assert agents_res.status_code == 200
    modes = {a["name"]: a["execution_mode"] for a in agents_res.json()}
    assert modes["Threat Intelligence"] == "deterministic_correlation"


def test_10_seeded_demo_and_extracted_upi_domain_audit(seeded_ti_client):
    """
    Regression test for the exact reported issue:
    - Run Complaint Intelligence on CMP-90412 so ExtractedIndicator contains the 4 rows:
      IND-101 (Domain demo), IND-102 (UPI demo), extracted Domain (CMP-90412), extracted UPI (CMP-90412).
    - Verify Threat Intelligence collects BOTH Domain AND UPI IDs (plus masked contacts),
      distinguishes Demo Records from complaint evidence, preserves provenance, prevents false
      correlations from duplicate/demo/masked records, ignores demo Blacklisted label for verdicts,
      and records accurate counts in workflow_trace Node 2.
    """
    client, _ = seeded_ti_client

    ci_res = client.post("/api/v1/agents/complaint-intelligence/analyze/CMP-90412")
    assert ci_res.status_code == 200

    inds_res = client.get("/api/v1/intelligence/indicators")
    assert inds_res.status_code == 200
    assert len(inds_res.json()) == 4

    ti_res = client.post("/api/v1/agents/threat-intelligence/analyze", json={})
    assert ti_res.status_code == 200, ti_res.text
    body = ti_res.json()

    obs = body["normalized_indicators"]
    assert len(obs) == body["total_indicators_normalized"]
    assert body["total_indicators_normalized"] >= 8

    # 1. UPI indicators & Domains must both be collected
    upi_obs = [o for o in obs if o["indicator_type"] == "UPI ID"]
    domain_obs = [o for o in obs if o["indicator_type"] == "Domain"]
    phone_obs = [o for o in obs if o["indicator_type"] == "Phone Number"]
    assert len(upi_obs) >= 3  # CMP-90412, CMP-90411, and demo IND-102
    assert len(domain_obs) >= 3  # CMP-90412, CMP-90411, and demo IND-101
    assert len(phone_obs) >= 2  # CMP-90412 & CMP-90411 masked_contact

    # 2. Masked UPI IDs are marked insufficient and never eligible for exact matching
    for u in upi_obs:
        assert u["is_masked"] is True
        assert u["correlation_eligible"] is False
        assert u["matching_status"] == "insufficient_masked_value"
        assert u["normalized_hash"] == ""
        assert "masked" in u["sufficiency_note"].lower()

    # 3. Demo records (IND-101 & IND-102) are distinguished from complaint evidence & keep provenance
    demo_obs = [o for o in obs if o["is_demo_record"] is True]
    comp_obs = [o for o in obs if o["record_origin"] == "complaint_reported"]
    assert {d["indicator_code"] for d in demo_obs} == {"IND-101", "IND-102"}
    assert all(d["record_origin"] == "demo_record" for d in demo_obs)
    assert all(d["correlation_eligible"] is False for d in demo_obs)
    assert all(d["external_blacklist_verified"] is False for d in demo_obs)
    assert all(d["case_code"] == "CPI-2026-1047" for d in demo_obs)

    # Complaint CMP-90412 domain observation preserves originating complaint, case, indicator & methods
    cmp1_dom = [
        o for o in comp_obs if o["complaint_code"] == "CMP-90412" and o["indicator_type"] == "Domain"
    ]
    assert len(cmp1_dom) == 1
    assert cmp1_dom[0]["case_code"] == "CPI-2026-1047"
    assert cmp1_dom[0]["indicator_code"] is not None
    assert len(cmp1_dom[0]["provenance_sources"]) >= 2  # deduplicated summary + structured + stored row

    # 4. Neither duplicate CMP-90412 records, demo IND-101 ('Blacklisted'), nor masked fas***@ybl
    #    produce false cross-complaint correlations or malicious threat rating
    assert body["correlation_count"] == 0
    assert body["correlations"] == []
    assert body["threat_risk_assessment"]["preliminary_threat_risk_level"] == "Low"

    # 5. Workflow trace Node 2 accurately reports counts matching payload
    node2 = next(
        s for s in body["workflow_trace"] if s["node"] == "2_indicator_normalization"
    )
    assert f"Collected {body['total_indicators_normalized']} indicator observation(s)" in node2["detail"]
    assert f"{body['matchable_indicators_count']} canonical matchable" in node2["detail"]
    assert f"{body['masked_indicators_count']} masked/insufficient" in node2["detail"]
    assert f"{body['demo_indicators_count']} demo reference" in node2["detail"]


def test_11_all_eight_indicator_types_collected_with_provenance_and_safe_matching(ti_client):
    """Verify all 8 supported types are collected, provenance kept, and canonical matching stays strict."""
    client, _ = ti_client
    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "ALL8-001",
            "district": "Chennai",
            "category": "Loan App Scams",
            "channel": "NCRP Portal",
            "loss_amount_inr": 150000.0,
            "summary": (
                "Link https://loan-all8-demo[.]in/apply used mobile +91 98400 99887, "
                "email help@loan-all8-demo.in, UPI collectpay@ybl, A/C 998877665544 IFSC HDFC0001234, "
                "UTR TXN9988776655 and Telegram @all8_lender_help."
            ),
            "priority": "High",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "ALL8-002",
            "district": "Coimbatore",
            "category": "Loan App Scams",
            "channel": "1930 Helpline",
            "loss_amount_inr": 80000.0,
            "summary": (
                "Second victim paid UPI COLLECTPAY@YBL after SMS from 09840099887 to visit loan-all8-demo[.]in."
            ),
            "priority": "High",
        },
    )
    c3 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "ALL8-MASKED",
            "district": "Madurai",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 10000.0,
            "summary": "Only masked references stored for third complaint.",
            "suspect_upi": "col***@ybl",
            "masked_contact": "+9198400***87",
            "priority": "Low",
        },
    )

    res = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"], c3["complaint_code"]]},
    )
    assert res.status_code == 200, res.text
    body = res.json()

    observed_types = {o["indicator_type"] for o in body["normalized_indicators"]}
    assert observed_types == {
        "Phone Number",
        "Email Address",
        "Domain",
        "URL",
        "UPI ID",
        "Bank Account",
        "Transaction ID",
        "Social Media",
    }

    # Exact canonical cross-complaint matches only link c1 and c2 (never c3 with masked col***@ybl)
    corr_by_type = {c["indicator_type"]: c for c in body["correlations"]}
    assert set(corr_by_type["UPI ID"]["complaint_codes"]) == {c1["complaint_code"], c2["complaint_code"]}
    assert set(corr_by_type["Phone Number"]["complaint_codes"]) == {c1["complaint_code"], c2["complaint_code"]}
    assert set(corr_by_type["Domain"]["complaint_codes"]) == {c1["complaint_code"], c2["complaint_code"]}
    assert c3["complaint_code"] not in corr_by_type["UPI ID"]["complaint_codes"]
    assert c3["complaint_code"] not in corr_by_type["Phone Number"]["complaint_codes"]


def test_12_final_functional_validation_canonical_upi_and_guards(ti_client):
    """
    Isolated end-to-end validation of exact canonical UPI cross-complaint correlation:
    - Two fictional complaints in different districts share one artificial unmasked UPI ID.
    - Verifies collection, shared canonical normalization hash, exact correlation + provenance,
      relationship network linkage through shared indicator node, non-accusatory finding text,
      unmasked value masking across API output, and duplicate-free rerun behaviour.
    """
    client, SessionMaker = ti_client

    artificial_upi_a = "arttestdemo01@ybl"
    artificial_upi_b = "  ARTTESTDEMO01@ybl "

    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "FINAL-VAL-001",
            "district": "Chennai",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 45000.0,
            "summary": f"Fictional validation complaint 1 transferred funds via UPI {artificial_upi_a}.",
            "suspect_upi": artificial_upi_a,
            "priority": "High",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "FINAL-VAL-002",
            "district": "Madurai",
            "category": "UPI Fraud",
            "channel": "1930 Helpline",
            "loss_amount_inr": 62000.0,
            "summary": f"Fictional validation complaint 2 paid to UPI {artificial_upi_b.strip()}.",
            "suspect_upi": artificial_upi_b,
            "priority": "High",
        },
    )

    res = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"]]},
    )
    assert res.status_code == 200, res.text
    body = res.json()

    # Unmasked fictional identifier must never leak into API JSON output
    raw_json = json.dumps(body)
    assert "arttestdemo01@ybl" not in raw_json.lower()

    # Both complaint observations collected & normalized to the exact same canonical hash
    upi_obs = [o for o in body["normalized_indicators"] if o["indicator_type"] == "UPI ID"]
    assert len(upi_obs) == 2
    assert {o["complaint_code"] for o in upi_obs} == {c1["complaint_code"], c2["complaint_code"]}
    assert upi_obs[0]["normalized_hash"] == upi_obs[1]["normalized_hash"]
    assert upi_obs[0]["normalized_hash"] != ""
    assert all(o["matching_status"] == "exact_canonical_ready" for o in upi_obs)
    assert all(o["correlation_eligible"] is True for o in upi_obs)

    # Exact cross-complaint correlation with both complaint IDs and provenance
    assert body["correlation_count"] == 1
    corr = body["correlations"][0]
    assert corr["indicator_type"] == "UPI ID"
    assert corr["masked_indicator"] == "art***@ybl"
    assert corr["normalized_hash"] == upi_obs[0]["normalized_hash"]
    assert corr["complaint_count"] == 2
    assert set(corr["complaint_ids"]) == {c1["id"], c2["id"]}
    assert set(corr["complaint_codes"]) == {c1["complaint_code"], c2["complaint_code"]}
    assert corr["cross_district"] is True
    assert corr["match_method"] == "exact_normalized_hash_match"
    assert corr["match_strength"] == 1.0
    assert len(corr["provenance"]) == 2
    assert {p["complaint_id"] for p in corr["provenance"]} == {c1["id"], c2["id"]}
    assert {p["district"] for p in corr["provenance"]} == {"Chennai", "Madurai"}
    assert all(p["record_origin"] == "complaint_reported" for p in corr["provenance"])
    assert all(p["extraction_method"] for p in corr["provenance"])

    # Relationship network links both complaints via shared indicator node and shared_indicator edge
    upi_nodes = [n for n in body["network_nodes"] if n["node_type"] == "UPI ID"]
    assert len(upi_nodes) == 1
    shared_node_id = upi_nodes[0]["node_id"]
    reported_edges = [
        e
        for e in body["network_edges"]
        if e["relationship_type"] == "reported_in_complaint" and e["target"] == shared_node_id
    ]
    assert {e["source"] for e in reported_edges} == {
        f"complaint:{c1['complaint_code']}",
        f"complaint:{c2['complaint_code']}",
    }
    shared_edges = [
        e for e in body["network_edges"] if e["relationship_type"] == "shared_indicator"
    ]
    assert len(shared_edges) == 1
    assert set(shared_edges[0]["supporting_complaints"]) == {
        c1["complaint_code"],
        c2["complaint_code"],
    }

    # Finding states exact indicator match, not proof of criminal activity or identity
    corr_findings = [
        f for f in body["findings"] if f["detection_method"] == "deterministic_exact_correlation"
    ]
    assert len(corr_findings) == 1
    finding = corr_findings[0]
    assert "exact normalized upi id comparison" in " ".join(finding["supporting_evidence"]).lower()
    assert "does not by itself prove common attribution or criminal liability" in finding["description"].lower()

    # Rerun without force_reanalyze must not create duplicate findings or correlation records
    with SessionMaker() as db:
        analyses_before = db.scalar(select(func.count(ThreatIntelligenceAnalysis.id)))
        findings_before = db.scalar(select(func.count(ThreatIntelligenceFinding.id)))
        threat_recs_before = db.scalar(select(func.count(ThreatIntelligenceRecord.id)))

    rerun = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"]]},
    )
    assert rerun.status_code == 200
    assert rerun.json()["already_analyzed"] is True
    assert rerun.json()["analysis_code"] == body["analysis_code"]

    with SessionMaker() as db:
        assert db.scalar(select(func.count(ThreatIntelligenceAnalysis.id))) == analyses_before
        assert db.scalar(select(func.count(ThreatIntelligenceFinding.id))) == findings_before
        assert db.scalar(select(func.count(ThreatIntelligenceRecord.id))) == threat_recs_before


def test_13_two_distinct_masked_upis_and_demo_isolation_validation(seeded_ti_client):
    """
    Isolated validation proving:
    - Two different masked UPI values generate zero exact correlations.
    - Existing demo records never produce complaint-to-complaint correlations.
    """
    client, _ = seeded_ti_client

    m1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "MSK-DIFF-001",
            "district": "Salem",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 15000.0,
            "summary": "Masked UPI complaint one referencing sample domain instant-loan-tn[.]in.",
            "suspect_domain": "instant-loan-tn[.]in",
            "suspect_upi": "abc***@ybl",
            "priority": "Medium",
        },
    )
    m2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "MSK-DIFF-002",
            "district": "Erode",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 18000.0,
            "summary": "Masked UPI complaint two with a different masked handle.",
            "suspect_upi": "xyz***@okaxis",
            "priority": "Medium",
        },
    )

    res = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"complaint_ids": [m1["complaint_code"], m2["complaint_code"]]},
    )
    assert res.status_code == 200, res.text
    body = res.json()

    assert body["correlation_count"] == 0
    assert body["correlations"] == []

    upi_obs = [o for o in body["normalized_indicators"] if o["indicator_type"] == "UPI ID"]
    assert len(upi_obs) == 2
    assert all(o["is_masked"] is True and o["correlation_eligible"] is False for o in upi_obs)
    assert all(o["matching_status"] == "insufficient_masked_value" for o in upi_obs)

    # Even with demo IND-101 ('instant-loan-tn[.]in', case CPI-2026-1047) on same case as CMP-90412,
    # demo records never create complaint-to-complaint correlations
    full_res = client.post(
        "/api/v1/agents/threat-intelligence/analyze",
        json={"force_reanalyze": True},
    )
    assert full_res.status_code == 200, full_res.text
    full_body = full_res.json()
    for c in full_body["correlations"]:
        if c["indicator_type"] == "Domain" and "instant-loan-tn" in c["masked_indicator"]:
            # If CMP-90412 and m1 correlate on domain, provenance contains ONLY real complaints, never demo IND-101
            assert all(p["record_origin"] == "complaint_reported" for p in c["provenance"])
            assert "IND-101" not in {p.get("indicator_code") for p in c["provenance"]}
