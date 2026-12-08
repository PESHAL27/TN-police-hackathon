import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
from app.database.base import Base
from app.database.seed import seed_initial_database
from app.database.session import create_db_engine, get_db
from app.main import create_application
from app.models.domain import (
    AIAgentExecutionLog,
    AuditLog,
    ClassificationConsolidatedItem,
    ClassificationReportAnalysis,
    ComplaintAnalysisResult,
    InvestigationCase,
    InvestigationEvidence,
    InvestigationReport,
    RiskAssessment,
)


@pytest.fixture()
def cr_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_cr_agent.db"
    upload_dir = tmp_path / "uploads_cr"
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
def seeded_cr_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_cr_seeded.db"
    upload_dir = tmp_path / "uploads_cr_seeded"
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


def test_1_full_four_agent_consolidation_provenance_integrity_and_risk_synthesis(cr_client):
    client, SessionMaker = cr_client

    raw_upi = "ficreportupi01@ybl"
    raw_dom = "fic-loan-kyc-demo[.]in"
    raw_acct = "776655443322"

    # Intentionally file under "Other" so Complaint Intelligence triggers category mismatch contradiction!
    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "CR-FULL-001",
            "district": "Chennai",
            "category": "Other",
            "channel": "NCRP Portal",
            "loss_amount_inr": 150000.0,
            "summary": (
                f"Instant loan app APK scam via https://{raw_dom}/apply asked payment to "
                f"UPI {raw_upi} and A/C {raw_acct} IFSC HDFC0001234."
            ),
            "suspect_domain": raw_dom,
            "suspect_upi": raw_upi,
            "priority": "High",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "CR-FULL-002",
            "district": "Coimbatore",
            "category": "Loan App Scams",
            "channel": "1930 Helpline",
            "loss_amount_inr": 100000.0,
            "summary": (
                f"Second complainant lured to hxxps://{raw_dom}/verify and paid UPI {raw_upi.upper()}."
            ),
            "suspect_domain": raw_dom,
            "suspect_upi": raw_upi,
            "priority": "High",
        },
    )

    # Run all 4 upstream specialist agents
    ci1 = client.post(f"/api/v1/agents/complaint-intelligence/analyze/{c1['complaint_code']}")
    ci2 = client.post(f"/api/v1/agents/complaint-intelligence/analyze/{c2['complaint_code']}")
    assert ci1.status_code == 200 and ci2.status_code == 200
    case_id = ci1.json()["case_id"]

    # Attach an SHA-256 hashed InvestigationEvidence artifact to prove integrity != confirmed truth!
    with SessionMaker() as db:
        db.add(
            InvestigationEvidence(
                evidence_code="EVD-CR-TEST",
                case_id=case_id,
                artifact_name="chat_capture_test.txt",
                artifact_type="Chat Transcript",
                sha256_hash="a" * 64,
                collected_by="Officer Kumar",
            )
        )
        db.commit()

    assert client.post("/api/v1/agents/threat-intelligence/analyze", json={}).status_code == 200
    assert client.post("/api/v1/agents/website-investigation/analyze", json={}).status_code == 200
    assert client.post("/api/v1/agents/payment-intelligence/analyze", json={}).status_code == 200

    # Generate consolidated Classification & Reporting dossier
    cr_res = client.post("/api/v1/agents/classification-reporting/generate", json={})
    assert cr_res.status_code == 200, cr_res.text
    body = cr_res.json()

    # Unmasked sensitive values MUST NEVER leak into structured report, Markdown, findings, or logs
    raw_json = json.dumps(body)
    assert raw_upi not in raw_json.lower()
    assert raw_acct not in raw_json

    assert body["already_generated"] is False
    assert body["processing_mode"] == "deterministic_passive"
    assert body["report_code"].startswith("RPT-C-")
    assert body["overall_classification"] == ci1.json()["classification"]["predicted_category"]

    # 1. Integrity vs Confirmation rule: SHA-256 artifact NEVER promoted to confirmed_observation!
    assert body["tier_counts"]["confirmed_observation"] == 0
    assert body["tier_counts"]["exact_identifier_match"] >= 2
    evd_items = [
        i for i in body["consolidated_findings"] if "EVD-CR-TEST" in i["source_finding_ids"]
    ]
    assert len(evd_items) == 1
    assert evd_items[0]["evidence_tier"] == "unverified_or_demo_intelligence"
    assert evd_items[0]["factual_verification_status"] == "present_but_unverified_artifact"

    # 2. Cross-agent deduplication preserved provenance from ALL contributing specialists
    assert body["structured_report"]["executive_summary"]["duplicate_citations_merged"] >= 2
    upi_consolidated = [
        i
        for i in body["consolidated_findings"]
        if i["evidence_tier"] == "exact_identifier_match"
        and any("UPI ID" in k or "pay" in k.lower() or "***@ybl" in k for k in (i["masked_indicators"] or []))
    ]
    assert len(upi_consolidated) == 1
    upi_agents = {p["source_agent"] for p in upi_consolidated[0]["provenance_chain"]}
    assert upi_agents >= {"Threat Intelligence", "Payment Intelligence & Risk"}
    assert len(upi_consolidated[0]["provenance_chain"]) >= 2

    # 3. Risk synthesis shows original specialist scores separately & prevents blind sum/double-counting
    rs = body["risk_synthesis"]
    assert rs["double_counting_prevented"] is True
    assert rs["total_deduplicated_reported_loss_inr"] == 250000.0
    specs = rs["specialist_scores"]
    assert all(
        specs[k]["available"] is True
        for k in ("complaint_intelligence", "threat_intelligence", "website_investigation", "payment_intelligence")
    )
    raw_sum = sum(specs[k]["original_risk_score"] for k in specs)
    assert rs["risk_score"] < raw_sum

    # 4. Contradiction detected between filed category ('Other') vs AI classification ('Loan App Scams')
    contras = body["gaps_and_contradictions"]["contradictions"]
    assert any(c["type"] == "category_classification_mismatch" for c in contras)

    # 5. Legal safeguards + PDF unavailable + Markdown & Timeline present
    sr = body["structured_report"]
    assert sr["header"]["automated_legal_action"] is False
    assert all(chk["automated_legal_action"] is False for chk in sr["officer_review_checklist"])
    assert sr["export_capabilities"]["pdf"]["supported"] is False
    assert sr["export_capabilities"]["markdown"]["supported"] is True
    assert len(body["timeline"]) >= 5
    assert all("timestamp_source" in ev for ev in body["timeline"])
    assert "Officer Verification" in body["markdown_content"]

    # 6. 8-node workflow trace + DB persistence across InvestigationReport, Analysis, Items, RiskAssessment, AuditLog
    assert len(body["workflow_trace"]) == 8
    assert all(s["outcome"] == "completed" for s in body["workflow_trace"])

    reports_list = client.get("/api/v1/reports").json()
    assert any(r["report_code"] == body["report_code"] for r in reports_list)
    assert client.get(f"/api/v1/agents/classification-reporting/reports/{body['report_code']}").status_code == 200
    assert client.get(f"/api/v1/agents/classification-reporting/results/{c1['complaint_code']}").status_code == 200

    with SessionMaker() as db:
        assert db.scalar(select(func.count(ClassificationReportAnalysis.id))) == 1
        assert db.scalar(select(func.count(ClassificationConsolidatedItem.id))) == body["consolidated_findings_count"]
        assert (
            db.scalar(
                select(func.count(RiskAssessment.id)).where(
                    RiskAssessment.assessed_by == "Classification & Reporting"
                )
            )
            >= 1
        )
        audit = db.scalar(
            select(AuditLog).where(AuditLog.action == "GENERATE_CLASSIFICATION_REPORT")
        )
        assert audit is not None and raw_upi not in audit.detail.lower()


def test_2_five_state_availability_skipped_specialists_and_demo_compatibility(seeded_cr_client):
    """Verify skipped agents, unavailable feeds, missing info, present-but-unverified, and /api/v1/reports compat."""
    client, _ = seeded_cr_client

    # Run ONLY Complaint Intelligence on CMP-90412 (Threat, Website, Payment intentionally NOT run -> 'skipped')
    assert client.post("/api/v1/agents/complaint-intelligence/analyze/CMP-90412").status_code == 200

    res = client.post(
        "/api/v1/agents/classification-reporting/analyze",
        json={"complaint_ids": ["CMP-90412"]},
    )
    assert res.status_code == 200, res.text
    body = res.json()

    matrix = body["evidence_availability_matrix"]
    assert matrix["verified"] == []
    assert len(matrix["present_but_unverified"]) >= 1
    assert len(matrix["unavailable"]) >= 3
    skipped_names = {s["component"] for s in matrix["skipped"]}
    assert {"Threat Intelligence", "Website Investigation", "Payment Intelligence & Risk"}.issubset(
        skipped_names
    )

    # Demo PaymentIdentifier score 94 MUST NOT pollute report synthesis
    assert body["risk_synthesis"]["demo_scores_excluded"] is True
    assert body["risk_synthesis"]["risk_score"] < 50

    # Existing seeded reports RPT-2026-091 & RPT-2026-084 remain intact alongside generated report!
    reports = client.get("/api/v1/reports").json()
    codes = {r["report_code"] for r in reports}
    assert {"RPT-2026-091", "RPT-2026-084", body["report_code"]}.issubset(codes)
    assert client.get("/api/v1/reports/RPT-2026-091").status_code == 200
    assert client.get("/api/v1/reports/RPT-2026-084").status_code == 200

    # Registry: all 6 agents present & agent-6 deterministic_passive
    agents = client.get("/api/v1/agents").json()
    assert len(agents) == 6
    modes = {a["name"]: a["execution_mode"] for a in agents}
    assert modes["Classification & Reporting"] == "deterministic_passive"
    assert client.get("/api/v1/agents/classification-reporting/status").json()["status"] == "Completed"


def test_3_caching_force_reanalyze_and_failure_rollback(
    cr_client, monkeypatch: pytest.MonkeyPatch
):
    client, SessionMaker = cr_client

    # Empty DB -> 422 + Failed log
    assert client.post("/api/v1/agents/classification-reporting/generate", json={}).status_code == 422
    with SessionMaker() as db:
        fail_log = db.scalar(
            select(AIAgentExecutionLog)
            .where(AIAgentExecutionLog.agent_name == "Classification & Reporting")
            .order_by(AIAgentExecutionLog.id.desc())
        )
        assert fail_log is not None and fail_log.status == "Failed"

    # Unknown case/complaint -> 404
    assert (
        client.post(
            "/api/v1/agents/classification-reporting/generate",
            json={"case_ids": ["CPI-DOES-NOT-EXIST"]},
        ).status_code
        == 404
    )
    assert client.get("/api/v1/agents/classification-reporting/results/CPI-DOES-NOT-EXIST").status_code == 404
    assert client.get("/api/v1/agents/classification-reporting/reports/RPT-NOPE").status_code == 404

    # Caching & force_reanalyze
    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "CR-CACHE-001",
            "district": "Madurai",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 30000.0,
            "summary": "Cache test complaint",
            "priority": "Medium",
        },
    )
    r1 = client.post("/api/v1/agents/classification-reporting/generate", json={})
    assert r1.status_code == 200 and r1.json()["already_generated"] is False

    r2 = client.post("/api/v1/agents/classification-reporting/generate", json={})
    assert r2.status_code == 200 and r2.json()["already_generated"] is True
    assert r2.json()["report_code"] == r1.json()["report_code"]

    r3 = client.post(
        "/api/v1/agents/classification-reporting/generate",
        json={"force_reanalyze": True},
    )
    assert r3.status_code == 200 and r3.json()["already_generated"] is False
    assert r3.json()["report_code"] != r1.json()["report_code"]
    assert client.get("/api/v1/agents/classification-reporting/results?limit=1").json()["total"] == 2

    # Failure rollback test: simulate runtime exception and confirm no orphan InvestigationReport row created
    with SessionMaker() as db:
        reports_before = db.scalar(select(func.count(InvestigationReport.id)))

    from app.services import classification_reporting_service as crsvc

    monkeypatch.setattr(
        crsvc.classification_reporting_graph,
        "invoke",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("Simulated CR runtime failure")),
    )
    assert (
        client.post(
            "/api/v1/agents/classification-reporting/generate",
            json={"force_reanalyze": True},
        ).status_code
        == 500
    )
    with SessionMaker() as db:
        assert db.scalar(select(func.count(InvestigationReport.id))) == reports_before

    # 409 lock guard
    with SessionMaker() as db:
        db.add(
            AIAgentExecutionLog(
                log_code="LOG-CR-LOCK",
                agent_id="agent-6",
                agent_name="Classification & Reporting",
                execution_mode="deterministic_passive",
                status="Running",
                current_task="Lock test",
                duration_ms=0,
                message="Running",
            )
        )
        db.commit()
    assert client.post("/api/v1/agents/classification-reporting/generate", json={}).status_code == 409
    assert c1["complaint_code"]


def test_4_adversarial_quality_audit(seeded_cr_client, monkeypatch: pytest.MonkeyPatch):
    """
    Adversarial Quality Audit covering all 6 audit areas on isolated temporary SQLite DB:
    1. Cross-agent deduplication & provenance preservation with specialist differences.
    2. Anti-double-counting risk synthesis + demo/masked/artifact zero-inflation.
    3. Evidence tier safety (SHA-256 hash != factual confirmation; exact match unverified; heuristics separate).
    4. Chronological timeline source timestamps & 5-state availability matrix.
    5. Cache hit, upstream-change cache invalidation, mid-transaction rollback & seeded report immutability.
    6. Zero unmasked leakage across outputs/traces/audit logs & strict legal review safeguards.
    """
    client, SessionMaker = seeded_cr_client

    raw_upi = "advaudit01@ybl"
    raw_dom = "adv-audit-demo[.]in"
    raw_acct = "990088776655"
    raw_utr = "776655443322"

    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "ADV-AUD-001",
            "district": "Chennai",
            "category": "Other",
            "channel": "NCRP Portal",
            "loss_amount_inr": 150000.0,
            "summary": (
                f"Fake instant loan APK via https://{raw_dom}/apply asked payment to "
                f"UPI {raw_upi}, A/C {raw_acct} IFSC HDFC0001234, UTR {raw_utr}."
            ),
            "suspect_domain": raw_dom,
            "suspect_upi": raw_upi,
            "priority": "High",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "ADV-AUD-002",
            "district": "Madurai",
            "category": "Loan App Scams",
            "channel": "1930 Helpline",
            "loss_amount_inr": 100000.0,
            "summary": (
                f"Co-complainant clicked hxxps://{raw_dom}/verify and paid UPI {raw_upi.upper()}."
            ),
            "suspect_domain": raw_dom,
            "suspect_upi": raw_upi,
            "priority": "High",
        },
    )
    c3_masked = _create_complaint(
        client,
        {
            "ncrp_ack_no": "ADV-AUD-003",
            "district": "Salem",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 20000.0,
            "summary": "Masked handle only.",
            "suspect_upi": "adv***@okaxis",
            "priority": "Low",
        },
    )

    assert client.post(f"/api/v1/agents/complaint-intelligence/analyze/{c1['complaint_code']}").status_code == 200
    assert client.post(f"/api/v1/agents/complaint-intelligence/analyze/{c2['complaint_code']}").status_code == 200

    # Seeded reports baseline snapshot
    with SessionMaker() as db:
        seed_91 = db.scalar(select(InvestigationReport).where(InvestigationReport.report_code == "RPT-2026-091"))
        seed_84 = db.scalar(select(InvestigationReport).where(InvestigationReport.report_code == "RPT-2026-084"))
        assert seed_91 is not None and seed_84 is not None
        seed_91_summary = seed_91.summary_content
        seed_84_status = seed_84.status

    # Run Threat Intelligence, Website Investigation & Payment Intelligence on scope
    scope_payload = {"complaint_ids": [c1["complaint_code"], c2["complaint_code"], c3_masked["complaint_code"]]}
    assert client.post("/api/v1/agents/threat-intelligence/analyze", json=scope_payload).status_code == 200
    assert client.post("/api/v1/agents/website-investigation/analyze", json=scope_payload).status_code == 200
    assert client.post("/api/v1/agents/payment-intelligence/analyze", json=scope_payload).status_code == 200

    # Generate Report 1
    g1 = client.post("/api/v1/agents/classification-reporting/generate", json=scope_payload)
    assert g1.status_code == 200, g1.text
    b1 = g1.json()
    assert b1["already_generated"] is False

    # 1. Cross-agent deduplication & provenance (Threat + Payment -> UPI; Threat + Website -> Domain)
    exact_items = [i for i in b1["consolidated_findings"] if i["evidence_tier"] == "exact_identifier_match"]
    indicator_exact = [i for i in exact_items if i["masked_indicators"]]
    assert len(indicator_exact) == 2  # Exactly 2 logical shared identifiers (UPI ID and Domain), NEVER duplicated!
    upi_item = next(i for i in indicator_exact if any("***@ybl" in m for m in i["masked_indicators"]))
    dom_item = next(i for i in indicator_exact if any("adv-audit-demo" in m for m in i["masked_indicators"]))

    assert {p["source_agent"] for p in upi_item["provenance_chain"]} == {
        "Threat Intelligence",
        "Payment Intelligence & Risk",
    }
    assert {p["source_agent"] for p in dom_item["provenance_chain"]} == {
        "Threat Intelligence",
        "Website Investigation",
    }
    for p in upi_item["provenance_chain"] + dom_item["provenance_chain"]:
        assert p["source_finding_id"] and p["source_analysis_code"] and p["detection_method"]

    # Meaningful specialist differences preserved (diff risk levels / detection methods / finding types)
    assert dom_item["specialist_differences"] is not None
    assert "detection_methods_reported" in dom_item["specialist_differences"]

    # 2. Risk synthesis exact rubric arithmetic check & zero double counting
    rs = b1["risk_synthesis"]
    assert rs["double_counting_prevented"] is True
    # Total reported loss across c1 (150k) + c2 (100k) + c3 (20k) = 270k (>=100k -> 10 pts)
    # 2 unique exact items -> min(30, 15 + 8) = 23 pts; multi-district -> +10 pts => observed = 43 pts!
    assert rs["total_deduplicated_reported_loss_inr"] == 270000.0
    assert rs["observed_deduplicated_points"] == 43
    assert rs["risk_score"] == min(100, rs["observed_deduplicated_points"] + rs["heuristic_family_points"])
    for agent_key in ("complaint_intelligence", "threat_intelligence", "website_investigation", "payment_intelligence"):
        assert rs["specialist_scores"][agent_key]["available"] is True
        assert "original_risk_score" in rs["specialist_scores"][agent_key]

    # 3. Evidence tiers: confirmed == 0; exact matches unverified externally; heuristics never promoted
    assert b1["tier_counts"]["confirmed_observation"] == 0
    assert "unverified" in upi_item["verification_status"].lower()
    assert all(
        i["evidence_tier"] == "heuristic_signal"
        for i in b1["consolidated_findings"]
        if i["factual_verification_status"] == "heuristic_indicator_only"
    )

    # 4. Timeline & 5-state availability matrix
    assert len(b1["timeline"]) >= 5
    for ev in b1["timeline"]:
        assert ev["timestamp"] and ev["timestamp_source"]
    mat = b1["evidence_availability_matrix"]
    assert mat["verified"] == []
    assert len(mat["present_but_unverified"]) >= 2
    assert len(mat["unavailable"]) >= 3
    assert len(mat["missing"]) >= 1  # Masked handle gap on c3_masked captured!
    assert all("not a negative finding" in u["detail"].lower() for u in mat["unavailable"] if "Blacklists" in u["integration"])

    # 5a. Cache hit on identical repeated request
    g2 = client.post("/api/v1/agents/classification-reporting/generate", json=scope_payload)
    assert g2.status_code == 200
    assert g2.json()["already_generated"] is True
    assert g2.json()["report_code"] == b1["report_code"]

    # 5b. Mutate upstream specialist output in-place (keeping same analysis_code) -> MUST invalidate cache!
    with SessionMaker() as db:
        ci_row = db.scalar(
            select(ComplaintAnalysisResult).where(ComplaintAnalysisResult.complaint_id == c1["id"])
        )
        assert ci_row is not None
        ci_row.preliminary_risk_score = min(100, ci_row.preliminary_risk_score + 5)
        db.commit()

    g3 = client.post("/api/v1/agents/classification-reporting/generate", json=scope_payload)
    assert g3.status_code == 200
    assert g3.json()["already_generated"] is False
    assert g3.json()["report_code"] != b1["report_code"]

    # 5c. Simulate mid-transaction persistence failure & verify clean rollback
    with SessionMaker() as db:
        rpt_before = db.scalar(select(func.count(InvestigationReport.id)))
        cra_before = db.scalar(select(func.count(ClassificationReportAnalysis.id)))
        cci_before = db.scalar(select(func.count(ClassificationConsolidatedItem.id)))

    from app.services import classification_reporting_service as crsvc

    def boom_graph(state, config=None):
        persist_fn = (config or {}).get("configurable", {}).get("persist_fn")
        if callable(persist_fn):
            persist_fn(
                {
                    **state,
                    "is_valid": True,
                    "classified_findings": [],
                    "tier_counts": {},
                    "risk_synthesis": {"risk_score": 10, "preliminary_risk_level": "Low"},
                    "structured_report": {"header": {"district": "Chennai"}},
                }
            )
        raise RuntimeError("Adversarial mid-tx failure")

    monkeypatch.setattr(crsvc.classification_reporting_graph, "invoke", boom_graph)
    fail_res = client.post(
        "/api/v1/agents/classification-reporting/generate",
        json={**scope_payload, "force_reanalyze": True},
    )
    assert fail_res.status_code == 500
    with SessionMaker() as db:
        assert db.scalar(select(func.count(InvestigationReport.id))) == rpt_before
        assert db.scalar(select(func.count(ClassificationReportAnalysis.id))) == cra_before
        assert db.scalar(select(func.count(ClassificationConsolidatedItem.id))) == cci_before
        # Seeded reports remain untouched
        s91_after = db.scalar(select(InvestigationReport).where(InvestigationReport.report_code == "RPT-2026-091"))
        s84_after = db.scalar(select(InvestigationReport).where(InvestigationReport.report_code == "RPT-2026-084"))
        assert s91_after.summary_content == seed_91_summary
        assert s84_after.status == seed_84_status

    # 6. Zero leakage of raw payment values across reports, logs, and traces + legal safeguards
    combined_dump = json.dumps(b1) + json.dumps(g3.json())
    assert raw_upi not in combined_dump.lower()
    assert raw_acct not in combined_dump
    assert raw_utr not in combined_dump
    assert b1["structured_report"]["header"]["automated_legal_action"] is False
    assert all(
        chk["automated_legal_action"] is False
        for chk in b1["structured_report"]["officer_review_checklist"]
    )


def test_5_cmp_90412_audit_65_vs_24_category_norm_gaps_empty_evd_and_timelines(
    seeded_cr_client, tmp_path: Path
):
    """
    Focused regression tests for all 6 audit remediations verified against seeded CMP-90412
    and Orchestrator / Classification & Reporting integration:
    1. 65 (High) Complaint Intelligence alert preserved alongside 24 (Low) Cross-Agent Evidence Score.
    2. 'Loan App Scams' vs 'Loan App Fraud' classified as category normalization difference (0 false contradictions)
       while preserving original complaint.category; true conflicts still flagged as contradictions.
    3. Exact gap count parity across JSON, API, and Markdown (missing + unresolved questions = total).
    4. Empty artifact (EVD-4410 e3b0c442...), missing file, mismatch file, and verified non-empty file handling.
    5. Separated Investigation/Evidence vs System Processing timelines with Classification & Reporting completion.
    6. Cache invalidation when complaint/evidence updates & previous dossier version preserved.
    """
    import hashlib
    from app.models.domain import Complaint

    client, SessionMaker = seeded_cr_client

    # Run end-to-end orchestration on CMP-90412 (runs agent-2,3,4,5,6 sequentially)
    orch_res = client.post(
        "/api/v1/agents/orchestrator/run",
        json={"complaint_ids": ["CMP-90412"], "execution_strategy": "sequential"},
    )
    assert orch_res.status_code == 200, orch_res.text
    orch_body = orch_res.json()
    rpt_code_1 = orch_body["final_report_code"]
    assert rpt_code_1 is not None

    # Fetch generated dossier
    rep_res = client.get(f"/api/v1/agents/classification-reporting/reports/{rpt_code_1}")
    assert rep_res.status_code == 200, rep_res.text
    dossier = rep_res.json()
    rs = dossier["risk_synthesis"]

    # 1. Risk synthesis 65 vs 24 transparency & alert preservation
    assert rs["risk_score"] == 24
    assert rs["preliminary_risk_level"] == "Low"
    assert rs["score_metric_type"] == "cross_agent_evidence_correlation_score"
    assert rs["complaint_reported_severity"]["financial_severity_level"] == "High"
    assert rs["complaint_reported_severity"]["total_deduplicated_reported_loss_inr"] == 485000.0
    assert rs["highest_specialist_alert"]["available"] is True
    assert rs["highest_specialist_alert"]["agent"] == "Complaint Intelligence"
    assert rs["highest_specialist_alert"]["preliminary_risk_level"] == "High"
    assert rs["highest_specialist_alert"]["original_risk_score"] == 65
    assert "65/100" in rs["overall_alert_posture"]
    assert "24/100" in rs["overall_alert_posture"]
    assert "65" in rs["alert_divergence_explanation"] and "24" in rs["alert_divergence_explanation"]
    # Orchestrator executive summary preserves highest specialist alert too!
    assert orch_body["executive_summary"]["highest_specialist_alert"]["original_risk_score"] == 65
    assert "65/100" in orch_body["executive_summary"]["overall_alert_posture"]

    # 2. Equivalent category ('Loan App Scams' vs 'Loan App Fraud') is NOT a substantive contradiction
    gaps = dossier["gaps_and_contradictions"]
    assert dossier["contradictions_count"] == 0
    assert len(gaps["contradictions"]) == 0
    assert len(gaps["category_normalization_differences"]) == 1
    nd = gaps["category_normalization_differences"][0]
    assert nd["reported_value"] == "Loan App Scams"
    assert nd["specialist_value"] == "Loan App Fraud"
    # Original complaint category remains intact in DB
    with SessionMaker() as db:
        cmp90412 = db.scalar(select(Complaint).where(Complaint.complaint_code == "CMP-90412"))
        assert cmp90412.category == "Loan App Scams"

    # 3. Gap count parity across JSON, API & Markdown
    counts = gaps["counts"]
    assert counts["substantive_contradictions_count"] == 0
    assert counts["category_normalization_differences_count"] == 1
    assert counts["missing_evidence_items_count"] == len(gaps["missing_evidence"])
    assert counts["unresolved_questions_count"] == len(gaps["unresolved_questions"])
    assert counts["total_unresolved_items_count"] == (
        len(gaps["missing_evidence"]) + len(gaps["unresolved_questions"])
    )
    assert dossier["unresolved_gaps_count"] == counts["total_unresolved_items_count"]
    md = dossier["markdown_content"]
    assert f"Missing Evidence / Skipped Items**: {counts['missing_evidence_items_count']}" in md
    assert f"Unresolved Investigative Questions**: {counts['unresolved_questions_count']}" in md
    assert f"Total Unresolved Items (Missing Evidence + Open Questions)**: {counts['total_unresolved_items_count']}" in md
    assert "Highest Specialist Alert Preserved**: High (65/100)" in md
    assert "Cross-Agent Evidence & Correlation Score**: Low (24/100)" in md

    # 4a. Empty artifact EVD-4410 (SHA-256 e3b0c442...) flagged explicitly for re-upload
    evd_4410 = next(
        i for i in dossier["consolidated_findings"] if "EVD-4410" in i["source_finding_ids"]
    )
    assert evd_4410["evidence_tier"] == "unverified_or_demo_intelligence"
    assert evd_4410["factual_verification_status"] == "empty_artifact_no_content"
    assert "EMPTY ARTIFACT" in evd_4410["title"]
    assert any(g.get("gap_type") == "empty_evidence_artifact" for g in gaps["missing_evidence"])

    # 5. Timelines separated cleanly AND include Classification & Reporting Completed with exact DB timestamp
    timelines = dossier["structured_report"]["timelines"]
    inv_tl = timelines["investigation_evidence_timeline"]
    sys_tl = timelines["system_processing_timeline"]
    assert len(inv_tl) >= 3
    assert any(ev["event_type"] == "Classification & Reporting Completed" for ev in sys_tl)
    cr_event = next(ev for ev in sys_tl if ev["event_type"] == "Classification & Reporting Completed")
    assert cr_event["source"] == rpt_code_1
    assert cr_event["timestamp_source"] == "classification_report_analyses.created_at"
    assert len(dossier["timeline"]) == len(inv_tl) + len(sys_tl)

    # 4b & 6. Missing, non-empty verified, mismatched artifacts + genuinely conflicting category + cache invalidation
    valid_file = tmp_path / "valid_capture.html"
    valid_bytes = b"<html><body>Captured loan app screenshot evidence</body></html>"
    valid_file.write_bytes(valid_bytes)
    valid_sha = hashlib.sha256(valid_bytes).hexdigest()

    mismatch_file = tmp_path / "tampered_capture.html"
    mismatch_file.write_bytes(b"altered content bytes")

    with SessionMaker() as db:
        cmp_obj = db.scalar(select(Complaint).where(Complaint.complaint_code == "CMP-90412"))
        # Mutate intake category to genuinely conflicting 'Job Fraud' (contradicts 'Loan App Fraud')
        cmp_obj.category = "Job Fraud"
        db.add_all(
            [
                InvestigationEvidence(
                    evidence_code="EVD-VALID-01",
                    case_id=cmp_obj.case_id,
                    artifact_name="valid_capture.html",
                    artifact_type="Web Snapshot",
                    sha256_hash=valid_sha,
                    storage_path=str(valid_file),
                    collected_by="Officer Kumar",
                ),
                InvestigationEvidence(
                    evidence_code="EVD-MISS-01",
                    case_id=cmp_obj.case_id,
                    artifact_name="missing_capture.html",
                    artifact_type="Web Snapshot",
                    sha256_hash="b" * 64,
                    storage_path=str(tmp_path / "does_not_exist.html"),
                    collected_by="Officer Kumar",
                ),
                InvestigationEvidence(
                    evidence_code="EVD-BADHASH-01",
                    case_id=cmp_obj.case_id,
                    artifact_name="tampered_capture.html",
                    artifact_type="Web Snapshot",
                    sha256_hash="c" * 64,
                    storage_path=str(mismatch_file),
                    collected_by="Officer Kumar",
                ),
            ]
        )
        db.commit()

    # Cache must invalidate automatically (already_generated=False, new report code, rpt_code_1 preserved!)
    regen = client.post(
        "/api/v1/agents/classification-reporting/generate",
        json={"complaint_ids": ["CMP-90412"]},
    )
    assert regen.status_code == 200, regen.text
    d2 = regen.json()
    assert d2["already_generated"] is False
    assert d2["report_code"] != rpt_code_1
    # Previous dossier still intact!
    assert client.get(f"/api/v1/agents/classification-reporting/reports/{rpt_code_1}").status_code == 200

    # Verify non-empty artifact stays unverified content tier, missing & mismatched flagged properly, and genuine conflict caught!
    by_ev = {
        f["source_finding_ids"][0]: f
        for f in d2["consolidated_findings"]
        if f["source_finding_ids"] and f["source_finding_ids"][0].startswith("EVD-")
    }
    assert by_ev["EVD-VALID-01"]["evidence_tier"] == "unverified_or_demo_intelligence"
    assert by_ev["EVD-VALID-01"]["factual_verification_status"] == "present_but_unverified_artifact"
    assert by_ev["EVD-MISS-01"]["factual_verification_status"] == "artifact_file_missing"
    assert by_ev["EVD-BADHASH-01"]["factual_verification_status"] == "artifact_integrity_mismatch"
    assert d2["tier_counts"]["confirmed_observation"] == 0

    c_types = {c["type"] for c in d2["gaps_and_contradictions"]["contradictions"]}
    assert "category_classification_mismatch" in c_types
    assert "artifact_sha256_mismatch" in c_types
    m_types = {m["gap_type"] for m in d2["gaps_and_contradictions"]["missing_evidence"]}
    assert {"empty_evidence_artifact", "missing_evidence_file", "corrupted_evidence_artifact"}.issubset(
        m_types
    )


