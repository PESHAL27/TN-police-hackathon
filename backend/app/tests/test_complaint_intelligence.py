from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from app.agents.complaint_intelligence.classifier import classify_complaint
from app.agents.complaint_intelligence.extractors import extract_all_indicators
from app.core.config import get_settings
from app.database.base import Base
from app.database.seed import seed_initial_database
from app.database.session import create_db_engine, get_db
from app.main import create_application
from app.models.domain import (
    AIAgentExecutionLog,
    Complaint,
    ComplaintAnalysisResult,
    ExtractedIndicator,
    RiskAssessment,
)
from app.services.llm_provider import OpenRouterLLMProvider


@pytest.fixture()
def ci_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_ci_agent.db"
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


def test_1_valid_complaint_analysis_and_persistence(ci_client):
    client, SessionMaker = ci_client

    # Register a rich fictional complaint
    create_res = client.post(
        "/api/v1/complaints",
        json={
            "ncrp_ack_no": "FICTIONAL-ACK-9001",
            "district": "Chennai",
            "category": "Other",
            "channel": "NCRP Portal",
            "loss_amount_inr": 250000.0,
            "summary": (
                "Complainant received SMS link to https://instant-loan-demo[.]in/apply "
                "for instant loan approval and APK download. Suspect called from mobile +91 98400 12345 "
                "and instructed transfer to UPI fastdemo@ybl (UTR: 412398765432) settling to "
                "A/C 123456789012 IFSC YESB0000412. Email support@instant-loan-demo.in and "
                "Telegram handle @fastdemo_support were also used."
            ),
            "priority": "High",
        },
    )
    assert create_res.status_code == 201
    complaint_code = create_res.json()["complaint_code"]

    analyze_res = client.post(f"/api/v1/agents/complaint-intelligence/analyze/{complaint_code}")
    assert analyze_res.status_code == 200
    body = analyze_res.json()

    assert body["complaint_code"] == complaint_code
    assert body["already_analyzed"] is False
    assert body["processing_mode"] == "deterministic_baseline"
    assert body["llm_provider_status"]["api_key_configured"] is False
    assert body["llm_provider_status"]["active"] is False
    assert body["classification"]["predicted_category"] == "Loan App Fraud"
    assert body["classification"]["classification_method"] == "deterministic_keyword_and_indicator_rules"
    assert body["classification"]["confidence_score"] is None
    assert body["classification"]["is_calibrated_confidence"] is False
    assert body["classification"]["rule_match_strength"] is not None
    assert "deterministic" in body["classification"]["rule_strength_label"].lower()
    assert body["risk_assessment"]["risk_level"] in {"High", "Critical"}
    assert body["risk_assessment"]["risk_score"] >= 60
    assert "preliminary" in body["risk_assessment"]["assessment_disclaimer"].lower()
    assert len(body["workflow_trace"]) == 8
    assert [step["step_order"] for step in body["workflow_trace"]] == [1, 2, 3, 4, 5, 6, 7, 8]
    assert [step["node"] for step in body["workflow_trace"]] == [
        "1_complaint_input_validation",
        "2_complaint_understanding",
        "3_cybercrime_category_classification",
        "4_entity_and_indicator_extraction",
        "5_fraud_pattern_analysis",
        "6_preliminary_risk_assessment",
        "7_intelligence_summary_generation",
        "8_result_validation_and_persistence",
    ]
    assert all(step["outcome"] == "completed" and step["executed_at"] for step in body["workflow_trace"])
    assert body["execution_log"]["status"] == "Completed"
    assert body["execution_log"]["complaint_id"] == body["complaint_id"]

    # Verify extracted indicators and masking
    extracted_types = {i["indicator_type"] for i in body["extracted_indicators"]}
    assert {"URL", "Domain", "Phone Number", "UPI ID", "Bank Account", "Transaction ID", "Email Address", "Social Media"}.issubset(
        extracted_types
    )
    for ind in body["extracted_indicators"]:
        if ind["indicator_type"] == "Phone Number":
            assert "12345" not in ind["masked_value"]
        if ind["indicator_type"] == "Email Address":
            assert ind["masked_value"].startswith("su***@")

    # Verify GET results endpoint returns persisted record INCLUDING full 8-node workflow trace
    get_res = client.get(f"/api/v1/agents/complaint-intelligence/results/{complaint_code}")
    assert get_res.status_code == 200
    assert get_res.json()["analysis_code"] == body["analysis_code"]
    assert len(get_res.json()["workflow_trace"]) == 8

    # Verify DB rows persisted
    with SessionMaker() as db:
        assert db.scalar(select(func.count(ComplaintAnalysisResult.id))) == 1
        assert db.scalar(select(func.count(ExtractedIndicator.id))) >= 6
        assert db.scalar(select(func.count(RiskAssessment.id))) >= 2


def test_2_missing_complaint_id_and_not_analyzed_results(ci_client):
    client, _ = ci_client

    res_analyze = client.post("/api/v1/agents/complaint-intelligence/analyze/CMP-999999")
    assert res_analyze.status_code == 404
    assert res_analyze.json()["error"]["code"] == "HTTP_404"

    res_results = client.get("/api/v1/agents/complaint-intelligence/results/CMP-999999")
    assert res_results.status_code == 404

    # Existing seeded complaint that has not been analyzed yet
    res_un_analyzed = client.get("/api/v1/agents/complaint-intelligence/results/CMP-90412")
    assert res_un_analyzed.status_code == 404


def test_3_invalid_complaint_input_creates_failed_log(ci_client):
    client, SessionMaker = ci_client

    # Complaint with empty narrative and no suspect domain/UPI
    create_res = client.post(
        "/api/v1/complaints",
        json={
            "ncrp_ack_no": "FICTIONAL-INVALID-01",
            "district": "Salem",
            "category": "Other",
            "summary": "hi",
        },
    )
    assert create_res.status_code == 201
    code = create_res.json()["complaint_code"]

    res = client.post(f"/api/v1/agents/complaint-intelligence/analyze/{code}")
    assert res.status_code == 422
    assert "too short" in res.json()["error"]["message"].lower()

    with SessionMaker() as db:
        failed_log = db.scalar(
            select(AIAgentExecutionLog)
            .where(AIAgentExecutionLog.agent_name == "Complaint Intelligence")
            .order_by(AIAgentExecutionLog.id.desc())
        )
        assert failed_log is not None
        assert failed_log.status == "Failed"
        assert failed_log.error_detail is not None
        assert len(failed_log.workflow_trace) == 2
        assert failed_log.workflow_trace[0]["outcome"] == "failed"
        assert failed_log.workflow_trace[1]["outcome"] == "skipped"


def test_4_classification_and_5_indicator_false_positive_protection():
    # Ordinary numbers (money, year, pin code) must NOT be extracted as phone numbers
    text = (
        "Victim lost Rs 98400 in year 2026 near pincode 600001 after scanning QR code "
        "on OLX to receive money."
    )
    indicators = extract_all_indicators(text)
    phone_inds = [i for i in indicators if i["indicator_type"] == "Phone Number"]
    assert len(phone_inds) == 0

    cls_qr = classify_complaint(text)
    assert cls_qr["predicted_category"] == "QR Code Fraud"
    assert cls_qr["confidence_score"] is None
    assert cls_qr["is_calibrated_confidence"] is False
    assert cls_qr["rule_match_strength"] is not None
    assert cls_qr["rule_match_strength"] > 0

    cls_unclassified = classify_complaint("General inquiry without cybercrime keywords.")
    assert cls_unclassified["predicted_category"] == "Other / Unclassified"
    assert cls_unclassified["confidence_score"] is None
    assert cls_unclassified["rule_match_strength"] == 0.0


def test_6_duplicate_analysis_handling_and_missing_info(ci_client):
    client, SessionMaker = ci_client

    create_res = client.post(
        "/api/v1/complaints",
        json={
            "ncrp_ack_no": "FICTIONAL-DUP-777",
            "district": "Madurai",
            "category": "OTP Fraud",
            "loss_amount_inr": 15000.0,
            "summary": "Caller asked for OTP claiming electricity KYC disconnection.",
        },
    )
    code = create_res.json()["complaint_code"]

    first = client.post(f"/api/v1/agents/complaint-intelligence/analyze/{code}")
    assert first.status_code == 200
    first_data = first.json()
    assert first_data["already_analyzed"] is False
    assert len(first_data["risk_assessment"]["missing_information"]) >= 2

    with SessionMaker() as db:
        logs_before_cache = db.scalar(
            select(func.count(AIAgentExecutionLog.id)).where(
                AIAgentExecutionLog.complaint_id == first_data["complaint_id"]
            )
        )
        analyses_before_cache = db.scalar(
            select(func.count(ComplaintAnalysisResult.id)).where(
                ComplaintAnalysisResult.complaint_id == first_data["complaint_id"]
            )
        )

    # Second analysis without changes returns persisted result + 8-node trace without duplicating records or logs
    second = client.post(f"/api/v1/agents/complaint-intelligence/analyze/{code}")
    assert second.status_code == 200
    assert second.json()["already_analyzed"] is True
    assert second.json()["analysis_code"] == first_data["analysis_code"]
    assert len(second.json()["workflow_trace"]) == 8

    with SessionMaker() as db:
        assert (
            db.scalar(
                select(func.count(AIAgentExecutionLog.id)).where(
                    AIAgentExecutionLog.complaint_id == first_data["complaint_id"]
                )
            )
            == logs_before_cache
        )
        assert (
            db.scalar(
                select(func.count(ComplaintAnalysisResult.id)).where(
                    ComplaintAnalysisResult.complaint_id == first_data["complaint_id"]
                )
            )
            == analyses_before_cache
        )

    # Force re-analyze updates cleanly without duplicating indicators or analysis rows
    with SessionMaker() as db:
        before_count = db.scalar(
            select(func.count(ExtractedIndicator.id)).where(
                ExtractedIndicator.complaint_id == first_data["complaint_id"]
            )
        )

    third = client.post(
        f"/api/v1/agents/complaint-intelligence/analyze/{code}",
        json={"force_reanalyze": True},
    )
    assert third.status_code == 200
    assert third.json()["already_analyzed"] is False
    assert len(third.json()["workflow_trace"]) == 8

    with SessionMaker() as db:
        after_count = db.scalar(
            select(func.count(ExtractedIndicator.id)).where(
                ExtractedIndicator.complaint_id == first_data["complaint_id"]
            )
        )
        assert after_count == before_count
        assert (
            db.scalar(
                select(func.count(ComplaintAnalysisResult.id)).where(
                    ComplaintAnalysisResult.complaint_id == first_data["complaint_id"]
                )
            )
            == 1
        )
        # Updating complaint data changes the input fingerprint and triggers re-analysis automatically
        comp_row = db.scalar(select(Complaint).where(Complaint.complaint_code == code))
        comp_row.loss_amount_inr = 250000.0
        comp_row.summary = (
            "Caller asked for OTP claiming electricity KYC disconnection and transferred funds to fraud@ybl."
        )
        db.commit()

    fourth = client.post(f"/api/v1/agents/complaint-intelligence/analyze/{code}")
    assert fourth.status_code == 200
    assert fourth.json()["already_analyzed"] is False
    assert fourth.json()["risk_assessment"]["risk_score"] > first_data["risk_assessment"]["risk_score"]


def test_7_missing_api_key_llm_provider_and_status_endpoint(ci_client):
    client, _ = ci_client

    provider = OpenRouterLLMProvider(
        api_key="",
        base_url="https://openrouter.ai/api/v1",
        model="openai/gpt-4o-mini",
        enabled_flag=True,
    )
    assert provider.is_available() is False
    status_obj = provider.get_status()
    assert status_obj.api_key_configured is False
    assert status_obj.active is False
    assert status_obj.mode == "deterministic_baseline"

    completion = provider.generate_structured_text("sys", "usr")
    assert completion.used_llm is False
    assert completion.method == "deterministic_rules"

    status_res = client.get("/api/v1/agents/complaint-intelligence/status")
    assert status_res.status_code == 200
    s_data = status_res.json()
    assert s_data["agent_id"] == "agent-2"
    assert s_data["execution_mode"] == "deterministic_baseline"
    assert s_data["llm_provider"]["active"] is False
    assert len(s_data["workflow_nodes"]) == 8


def test_8_workflow_error_handling_marks_log_failed(ci_client, monkeypatch: pytest.MonkeyPatch):
    client, SessionMaker = ci_client

    create_res = client.post(
        "/api/v1/complaints",
        json={
            "ncrp_ack_no": "FICTIONAL-ERR-500",
            "district": "Coimbatore",
            "category": "UPI Fraud",
            "summary": "Victim transferred funds via UPI collect request fraud@ybl.",
        },
    )
    code = create_res.json()["complaint_code"]

    def boom(*_args, **_kwargs):
        raise RuntimeError("Simulated LangGraph node failure")

    monkeypatch.setattr(
        "app.services.complaint_intelligence_service.complaint_intelligence_graph.invoke",
        boom,
    )

    err_res = client.post(f"/api/v1/agents/complaint-intelligence/analyze/{code}")
    assert err_res.status_code == 500
    assert "failed" in err_res.json()["error"]["message"].lower()

    with SessionMaker() as db:
        failed_log = db.scalar(
            select(AIAgentExecutionLog)
            .where(AIAgentExecutionLog.agent_name == "Complaint Intelligence")
            .order_by(AIAgentExecutionLog.id.desc())
        )
        assert failed_log is not None
        assert failed_log.status == "Failed"
        assert "Simulated LangGraph node failure" in (failed_log.error_detail or "")
        assert len(failed_log.workflow_trace) >= 1
        assert failed_log.workflow_trace[-1]["outcome"] == "failed"
