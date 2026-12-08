import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from app.agents.payment_intelligence.payment_normalizer import (
    inspect_payment_identifier,
)
from app.core.config import get_settings
from app.database.base import Base
from app.database.seed import seed_initial_database
from app.database.session import create_db_engine, get_db
from app.main import create_application
from app.models.domain import (
    AIAgentExecutionLog,
    AuditLog,
    PaymentIdentifier,
    PaymentIntelligenceAnalysis,
    PaymentIntelligenceFinding,
    RiskAssessment,
)


@pytest.fixture()
def pi_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_pi_agent.db"
    upload_dir = tmp_path / "uploads_pi"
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
def seeded_pi_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_pi_seeded.db"
    upload_dir = tmp_path / "uploads_pi_seeded"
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


def test_1_payment_normalization_validation_and_ifsc_separation():
    # UPI ID normalization & masking
    u1 = inspect_payment_identifier("UPI ID", "  PayDemo99@YBL ")
    u2 = inspect_payment_identifier("upi", "paydemo99@ybl")
    assert u1 is not None and u2 is not None
    assert u1["normalized_hash"] == u2["normalized_hash"]
    assert u1["correlation_eligible"] is True
    assert u1["psp_handle"] == "ybl"
    assert "paydemo99@ybl" not in u1["masked_value"].lower()

    # Bank Account normalization & masking
    b1 = inspect_payment_identifier("Bank Account", "9988 7766 5544")
    b2 = inspect_payment_identifier("bank", "998877665544")
    assert b1 is not None and b2 is not None
    assert b1["normalized_hash"] == b2["normalized_hash"]
    assert b1["correlation_eligible"] is True
    assert b1["masked_value"] == "****5544"

    # IFSC Code MUST be treated strictly as branch identifier, NEVER account correlation eligible
    ifsc = inspect_payment_identifier("Bank Account", "hdfc0001234")
    assert ifsc is not None
    assert ifsc["identifier_type"] == "IFSC Code"
    assert ifsc["is_branch_only"] is True
    assert ifsc["correlation_eligible"] is False
    assert ifsc["matching_status"] == "branch_identifier_only"
    assert ifsc["bank_prefix"] == "HDFC"

    # Transaction ID / UTR strict validation
    tx_ok = inspect_payment_identifier("UTR", "HDFC2412345678")
    assert tx_ok is not None and tx_ok["correlation_eligible"] is True
    assert tx_ok["masked_value"] == "HDF***5678"

    # Arbitrary short numbers / low-digit tokens MUST be rejected
    assert inspect_payment_identifier("Transaction ID", "12345") is None
    assert inspect_payment_identifier("Transaction ID", "ABCDEF123") is None  # only 3 digits
    assert inspect_payment_identifier("Transaction ID", "45000") is None

    # Masked placeholders MUST be preserved as insufficient without normalized hash
    masked = inspect_payment_identifier("UPI ID", "fas***@ybl")
    assert masked is not None
    assert masked["is_masked"] is True
    assert masked["correlation_eligible"] is False
    assert masked["normalized_hash"] == ""
    assert masked["matching_status"] == "insufficient_masked_value"


def test_2_ifsc_only_overlap_never_creates_exact_account_correlation(pi_client):
    client, _ = pi_client

    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "PI-IFSC-001",
            "district": "Chennai",
            "category": "OTP Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 40000.0,
            "summary": "Victim transferred INR 40000 in year 2026 to branch IFSC HDFC0001234 reference no 12345.",
            "priority": "Medium",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "PI-IFSC-002",
            "district": "Coimbatore",
            "category": "OTP Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 60000.0,
            "summary": "Second victim reported branch IFSC HDFC0001234 and phone 9840011223.",
            "priority": "Medium",
        },
    )

    res = client.post(
        "/api/v1/agents/payment-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"]]},
    )
    assert res.status_code == 200, res.text
    body = res.json()

    # Zero exact payment correlations from IFSC-only overlap or arbitrary numbers!
    assert body["correlation_count"] == 0
    assert body["correlations"] == []
    assert body["branch_only_ifsc_count"] == 2
    # Phone / year / short ref 12345 were NOT misclassified as Transaction ID or Bank Account
    tx_obs = [p for p in body["normalized_payments"] if p["identifier_type"] == "Transaction ID"]
    acct_obs = [p for p in body["normalized_payments"] if p["identifier_type"] == "Bank Account"]
    assert tx_obs == []
    assert acct_obs == []

    # Branch IFSC similarity surfaced strictly as heuristic similarity, never shared account proof
    ifsc_pats = [
        p for p in body["fraud_patterns"]
        if p["detection_basis"] == "heuristic_payment_similarity" and p["identifier_type"] == "IFSC Code"
    ]
    assert len(ifsc_pats) == 1
    assert "does not establish a shared account" in ifsc_pats[0]["explanation"].lower()


def test_3_exact_upi_and_bank_correlation_loss_dedup_masking_and_non_accusatory(pi_client):
    client, SessionMaker = pi_client

    secret_upi = "ficcollect99@okicici"
    secret_acct = "887766554433"
    secret_utr = "412398765432"

    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "PI-CORR-001",
            "district": "Chennai",
            "category": "Loan App Scams",
            "channel": "1930 Helpline",
            "loss_amount_inr": 120000.0,
            "summary": (
                f"Transferred funds to UPI {secret_upi}, A/C {secret_acct}, IFSC SBIN0004321, "
                f"UTR: {secret_utr}."
            ),
            "suspect_upi": secret_upi,
            "priority": "High",
        },
    )
    c2 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "PI-CORR-002",
            "district": "Madurai",
            "category": "Loan App Scams",
            "channel": "NCRP Portal",
            "loss_amount_inr": 80000.0,
            "summary": f"Paid via GPay to {secret_upi.upper()} and bank account {secret_acct}.",
            "suspect_upi": secret_upi,
            "priority": "High",
        },
    )

    # Link via Complaint Intelligence so InvestigationCases & provenance exist
    assert client.post(f"/api/v1/agents/complaint-intelligence/analyze/{c1['complaint_code']}").status_code == 200
    assert client.post(f"/api/v1/agents/complaint-intelligence/analyze/{c2['complaint_code']}").status_code == 200

    res = client.post(
        "/api/v1/agents/payment-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"], c2["complaint_code"]]},
    )
    assert res.status_code == 200, res.text
    body = res.json()

    # Unmasked payment values must NEVER appear anywhere in API response
    serialized = json.dumps(body)
    assert secret_upi not in serialized.lower()
    assert secret_acct not in serialized
    assert secret_utr not in serialized

    assert body["correlation_count"] == 2  # UPI ID & Bank Account (IFSC excluded!)
    corr_by_type = {c["identifier_type"]: c for c in body["correlations"]}
    assert "UPI ID" in corr_by_type
    assert "Bank Account" in corr_by_type
    assert corr_by_type["UPI ID"]["cumulative_reported_loss_inr"] == 200000.0
    assert corr_by_type["Bank Account"]["cumulative_reported_loss_inr"] == 200000.0
    # Complaints deduplicated BEFORE corpus linked loss aggregation (120000 + 80000 = 200000, NOT 400000!)
    assert body["total_linked_loss_inr"] == 200000.0
    assert "does not represent verified bank transactions" in corr_by_type["UPI ID"]["loss_aggregation_disclaimer"].lower()
    assert len(corr_by_type["UPI ID"]["provenance"]) == 2

    # Non-accusatory language & pattern separation
    for forbidden in ("mule account", "criminal account", "fraudulent account", "guilty"):
        assert forbidden not in serialized.lower()

    pat_names = {p["pattern_name"] for p in body["fraud_patterns"]}
    assert "Potential Multi-Complaint Payment Collection Pattern" in pat_names

    # Separate observed vs heuristic factors in transparent risk assessment
    risk = body["risk_assessment"]
    assert risk["preliminary_risk_level"] in {"High", "Critical"}
    assert risk["observed_evidence_points"] > 0
    assert risk["heuristic_signal_points"] > 0
    assert "not connected" in risk["external_verification_status"].lower()
    assert "do not represent verified bank account inflows" in risk["loss_vs_inflow_disclaimer"].lower()

    # 8-node workflow trace persisted & DB checks
    assert len(body["workflow_trace"]) == 8
    assert all(s["outcome"] == "completed" for s in body["workflow_trace"])

    with SessionMaker() as db:
        assert db.scalar(select(func.count(PaymentIntelligenceAnalysis.id))) == 1
        assert db.scalar(select(func.count(PaymentIntelligenceFinding.id))) == body["finding_count"]
        assert (
            db.scalar(
                select(func.count(RiskAssessment.id)).where(
                    RiskAssessment.assessed_by == "Payment Intelligence & Risk"
                )
            )
            == 2
        )
        audit_row = db.scalar(
            select(AuditLog).where(AuditLog.action == "ANALYZE_PAYMENT_INTELLIGENCE")
        )
        assert audit_row is not None
        assert secret_upi not in audit_row.detail.lower()
        assert secret_acct not in audit_row.detail


def test_4_masked_values_and_seeded_demo_isolation_and_no_network(
    seeded_pi_client, monkeypatch: pytest.MonkeyPatch
):
    import socket
    import urllib.request

    def _forbid(*args, **kwargs):
        raise AssertionError("External network call forbidden in Payment Intelligence Agent!")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)

    client, SessionMaker = seeded_pi_client

    # Verify seeded demo PaymentIdentifier (score 94, 'Lien Marked (Sample)') before run
    with SessionMaker() as db:
        demo_pay_before = db.scalar(
            select(PaymentIdentifier).where(PaymentIdentifier.freeze_status.ilike("%Sample%"))
        )
        assert demo_pay_before is not None
        assert demo_pay_before.risk_score == 94

    # Add two complaints with masked UPIs only ('fas***@ybl')
    m1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "PI-MSK-001",
            "district": "Salem",
            "category": "UPI Fraud",
            "channel": "NCRP Portal",
            "loss_amount_inr": 15000.0,
            "summary": "Masked payment ref only.",
            "suspect_upi": "fas***@ybl",
            "priority": "Low",
        },
    )

    res = client.post("/api/v1/agents/payment-intelligence/analyze", json={})
    assert res.status_code == 200, res.text
    body = res.json()

    # Demo score 94 and 'Lien Marked (Sample)' MUST NOT leak into live risk score or correlations!
    assert body["correlation_count"] == 0
    assert body["total_linked_loss_inr"] == 0.0
    assert body["risk_assessment"]["risk_score"] < 30
    assert body["risk_assessment"]["demo_scores_and_freeze_flags_ignored"] is True
    assert body["passive_intel_summary"]["external_payment_apis_connected"] is False
    assert body["passive_intel_summary"]["live_transactions_or_freezes_allowed"] is False

    # Seeded demo PaymentIdentifier must remain completely intact
    with SessionMaker() as db:
        demo_pay_after = db.scalar(
            select(PaymentIdentifier).where(PaymentIdentifier.freeze_status.ilike("%Sample%"))
        )
        assert demo_pay_after is not None
        assert demo_pay_after.risk_score == 94
        assert demo_pay_after.freeze_status == "Lien Marked (Sample)"

    # Registry check: all 6 agents present & agent-5 active in deterministic_passive
    agents = client.get("/api/v1/agents").json()
    assert len(agents) == 6
    modes = {a["name"]: a["execution_mode"] for a in agents}
    assert modes["Payment Intelligence & Risk"] == "deterministic_passive"
    assert m1["complaint_code"]


def test_5_caching_force_reanalyze_endpoints_and_error_rollback(
    pi_client, monkeypatch: pytest.MonkeyPatch
):
    client, SessionMaker = pi_client

    # Empty corpus -> 422 + Failed AIAgentExecutionLog
    assert client.post("/api/v1/agents/payment-intelligence/analyze", json={}).status_code == 422
    with SessionMaker() as db:
        log = db.scalar(
            select(AIAgentExecutionLog)
            .where(AIAgentExecutionLog.agent_name == "Payment Intelligence & Risk")
            .order_by(AIAgentExecutionLog.id.desc())
        )
        assert log is not None and log.status == "Failed"
        tr = json.loads(log.workflow_trace_json)
        assert tr[0]["outcome"] == "failed" and tr[-1]["outcome"] == "skipped"

    # Unknown complaint -> 404
    assert (
        client.post(
            "/api/v1/agents/payment-intelligence/analyze",
            json={"complaint_ids": ["CMP-UNKNOWN-404"]},
        ).status_code
        == 404
    )
    assert client.get("/api/v1/agents/payment-intelligence/results/CMP-UNKNOWN-404").status_code == 404

    # Caching & force_reanalyze via ad-hoc payment identifier input (masked in output!)
    payload = {
        "payment_identifiers": [{"identifier_type": "UPI ID", "value": "cachepaydemo@ybl"}]
    }
    r1 = client.post("/api/v1/agents/payment-intelligence/analyze", json=payload)
    assert r1.status_code == 200
    assert r1.json()["already_analyzed"] is False
    assert "cachepaydemo@ybl" not in json.dumps(r1.json()).lower()

    r2 = client.post("/api/v1/agents/payment-intelligence/analyze", json=payload)
    assert r2.status_code == 200
    assert r2.json()["already_analyzed"] is True
    assert r2.json()["analysis_code"] == r1.json()["analysis_code"]

    r3 = client.post(
        "/api/v1/agents/payment-intelligence/analyze",
        json={**payload, "force_reanalyze": True},
    )
    assert r3.status_code == 200
    assert r3.json()["already_analyzed"] is False
    assert r3.json()["analysis_code"] != r1.json()["analysis_code"]

    # Paginated /results, /correlations, /findings, and /status
    assert client.get("/api/v1/agents/payment-intelligence/results?limit=1").json()["total"] == 2
    assert client.get("/api/v1/agents/payment-intelligence/correlations").status_code == 200
    assert client.get("/api/v1/agents/payment-intelligence/findings").status_code == 200
    st = client.get("/api/v1/agents/payment-intelligence/status").json()
    assert st["agent_id"] == "agent-5"
    assert st["status"] == "Completed"
    assert len(st["workflow_nodes"]) == 8

    # Simulated runtime error -> 500 + Failed log + rollback (zero extra analyses)
    with SessionMaker() as db:
        count_before = db.scalar(select(func.count(PaymentIntelligenceAnalysis.id)))

    from app.services import payment_intelligence_service as psvc

    monkeypatch.setattr(
        psvc.payment_intelligence_graph,
        "invoke",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("Simulated PI failure")),
    )
    assert (
        client.post(
            "/api/v1/agents/payment-intelligence/analyze",
            json={**payload, "force_reanalyze": True},
        ).status_code
        == 500
    )
    with SessionMaker() as db:
        assert db.scalar(select(func.count(PaymentIntelligenceAnalysis.id))) == count_before

    # 409 Conflict when Running log active
    with SessionMaker() as db:
        db.add(
            AIAgentExecutionLog(
                log_code="LOG-PI-LOCK",
                agent_id="agent-5",
                agent_name="Payment Intelligence & Risk",
                execution_mode="deterministic_passive",
                status="Running",
                current_task="Lock test",
                duration_ms=0,
                message="Running",
            )
        )
        db.commit()
    assert client.post("/api/v1/agents/payment-intelligence/analyze", json={}).status_code == 409


def test_6_website_payment_extraction_links_qr_crypto_wallet_and_masking():
    # Payment Link normalization & defanging
    pl = inspect_payment_identifier("Payment Link", "https://razorpay.me/fraudcollect?amt=999")
    assert pl is not None
    assert pl["identifier_type"] == "Payment Link"
    assert pl["correlation_eligible"] is True
    assert "razorpay[.]me" in pl["masked_value"]
    assert "amt=999" not in pl["masked_value"]

    # UPI QR URI extraction & masking
    qr = inspect_payment_identifier("QR Payment Reference", "upi://pay?pa=merchantqr@ybl&pn=DemoMerchant")
    assert qr is not None
    assert qr["identifier_type"] == "QR Payment Reference"
    assert qr["correlation_eligible"] is True
    assert "merchantqr@ybl" not in qr["masked_value"].lower()
    assert qr["masked_value"].startswith("QR:")

    # Text-only QR mention remains non-correlating context
    qr_text = inspect_payment_identifier("QR Payment Reference", "Scan QR code on page")
    assert qr_text is not None and qr_text["correlation_eligible"] is False

    # Crypto Wallet (ETH & BTC) masking + canonical hash
    eth = inspect_payment_identifier("Crypto Wallet", "0x742d35Cc6634C0532925a3b844Bc454e4438f44e")
    assert eth is not None and eth["correlation_eligible"] is True
    assert "44Bc454e" not in eth["masked_value"]
    assert eth["masked_value"] == "0x74***f44e"

    # Wallet Reference keyword mention vs numeric wallet ID
    wal_kw = inspect_payment_identifier("Wallet Reference", "Paytm Wallet")
    assert wal_kw is not None and wal_kw["correlation_eligible"] is False
    wal_id = inspect_payment_identifier("Wallet Reference", "WALLET-9988776655")
    assert wal_id is not None and wal_id["correlation_eligible"] is True
    assert "99887766" not in wal_id["masked_value"]


def test_7_website_inspection_correlation_provenance_red_flags_and_scoring(pi_client, monkeypatch):
    from sqlalchemy import select
    from app.core.config import get_settings
    from app.models.domain import PaymentEvidenceRecord, WebsiteInspection

    client, SessionMaker = pi_client

    # Complaint 1 references UPI VPA without mentioning the phishing domain's gateway/crypto
    c1 = _create_complaint(
        client,
        {
            "ncrp_ack_no": "PI-WEB-001",
            "district": "Chennai",
            "category": "Investment Scam",
            "channel": "Website",
            "loss_amount_inr": 75000.0,
            "summary": "Victim transferred INR 75000 via UPI scampayweb@okaxis shown on portal.",
            "suspect_upi": "scampayweb@okaxis",
        },
    )

    # Seed Agent 4 completed WebsiteInspection containing matching UPI, gateway mismatch link, crypto wallet, QR URI & OTP form
    with SessionMaker() as db:
        wi = WebsiteInspection(
            inspection_code="WINS-PAY-001",
            canonical_domain="fake-invest-portal.example",
            original_url_defanged="hxxps://fake-invest-portal[.]example/pay",
            final_url_defanged="hxxps://fake-invest-portal[.]example/pay",
            inspection_status="completed",
            http_status_code=200,
            page_title="VIP Investment Checkout",
            extracted_metadata_json=json.dumps(
                {
                    "visible_text_excerpt": (
                        "Pay quickly via UPI scampayweb@okaxis or upi://pay?pa=qrdesk@ybl "
                        "or USDT TRC20 T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb "
                        "Also accept Paytm Wallet and a/c no 445566778899 IFSC SBIN0004321."
                    ),
                    "defanged_sample_links": ["hxxps://razorpay[.]me/fastinvestcollect"],
                }
            ),
            dom_signals_json=json.dumps(
                {"forms_count": 1, "has_login_form": True, "has_otp_input": True, "input_count": 3}
            ),
            payment_modes_json=json.dumps([{"payment_mode": "UPI", "source": "controlled_dom_text"}]),
            screenshot_evidence_code="EVD-WPAY01",
            screenshot_sha256="a" * 64,
            screenshot_status="captured",
        )
        db.add(wi)
        db.commit()

    # Run Agent 5 across complaint + website inspection
    res = client.post(
        "/api/v1/agents/payment-intelligence/analyze",
        json={"complaint_ids": [c1["complaint_code"]], "website_inspection_codes": ["WINS-PAY-001"]},
    )
    # Wait: passing BOTH complaint_ids AND website_inspection_codes triggers complaint + website correlation!
    assert res.status_code == 200, res.text
    body = res.json()

    # Cross-source correlation between complaint PI-WEB-001 & WINS-PAY-001 MUST be discovered!
    assert body["correlation_count"] >= 1
    assert any("WINS-PAY-001" in (c.get("website_inspection_codes") or []) for c in body["correlations"])

    # Structured website payment profile generated with screenshot ref and functionality disclaimer
    assert len(body["website_payment_profiles"]) == 1
    prof = body["website_payment_profiles"][0]
    assert prof["defanged_domain"] == "fake-invest-portal[.]example"
    assert prof["gateway_domain_mismatch"] is True
    assert prof["anonymous_payment_indicator"] is True
    assert prof["screenshot_evidence_code"] == "EVD-WPAY01"
    assert "does not confirm" in prof["functionality_disclaimer"].lower()

    # Sensitive payment identifiers are strictly masked everywhere
    raw_dump = json.dumps(body).lower()
    assert "scampayweb@okaxis" not in raw_dump
    assert "qrdesk@ybl" not in raw_dump
    assert "445566778899" not in raw_dump
    assert "t9yd14nj9j7xab4dbgeix9h8unkkhxuwwb" not in raw_dump

    # Evidence provenance records persisted in DB and exposed cleanly
    assert len(body["evidence_records"]) >= 4
    with SessionMaker() as db:
        ev_rows = db.scalars(select(PaymentEvidenceRecord)).all()
        assert any(r.screenshot_evidence_code == "EVD-WPAY01" for r in ev_rows)

    # Single UPI presence alone MUST NOT flag High/Critical or claim fraud!
    lone_res = client.post(
        "/api/v1/agents/payment-intelligence/analyze",
        json={"payment_identifiers": [{"identifier_type": "UPI ID", "value": "benignshop@oksbi"}]},
    )
    assert lone_res.status_code == 200
    assert lone_res.json()["risk_assessment"]["preliminary_risk_level"] == "Low"
    assert lone_res.json()["risk_assessment"]["risk_score"] < 25

    # Insufficient evidence (masked placeholder only) sets insufficient_evidence=True and risk_percentage=None
    insuff_res = client.post(
        "/api/v1/agents/payment-intelligence/analyze",
        json={"payment_identifiers": [{"identifier_type": "UPI ID", "value": "xxx***@ybl"}]},
    )
    assert insuff_res.status_code == 200
    assert insuff_res.json()["risk_assessment"]["insufficient_evidence"] is True
    assert insuff_res.json()["risk_assessment"]["risk_percentage"] is None

    # Configurable risk weights from PAYMENT_RISK_WEIGHTS_JSON affect calculation deterministically
    c_cfg = _create_complaint(
        client,
        {
            "ncrp_ack_no": "PI-CFG-001",
            "district": "Salem",
            "category": "UPI Fraud",
            "channel": "Website",
            "loss_amount_inr": 5000.0,
            "summary": "Victim transferred INR 5000 to configweight99@okicici.",
            "suspect_upi": "configweight99@okicici",
        },
    )
    monkeypatch.setenv("PAYMENT_RISK_WEIGHTS_JSON", json.dumps({"single_canonical_payment": 19}))
    get_settings.cache_clear()
    cfg_res = client.post(
        "/api/v1/agents/payment-intelligence/analyze",
        json={
            "complaint_ids": [c_cfg["complaint_code"]],
            "force_reanalyze": True,
        },
    )
    assert cfg_res.status_code == 200
    assert cfg_res.json()["risk_assessment"]["risk_score"] == 19
    assert cfg_res.json()["risk_assessment"]["risk_percentage"] == 19.0
    assert cfg_res.json()["risk_assessment"]["insufficient_evidence"] is False
    get_settings.cache_clear()


def test_8_officer_verification_workflow_rbac_security_and_audit(pi_client):
    client, _ = pi_client

    # Seed two complaints sharing a UPI ID so a verifiable correlation finding PAYF-001 is generated
    for idx in (1, 2):
        _create_complaint(
            client,
            {
                "ncrp_ack_no": f"PI-REV-{idx}",
                "district": "Chennai" if idx == 1 else "Madurai",
                "category": "UPI Fraud",
                "channel": "NCRP Portal",
                "loss_amount_inr": 15000.0 * idx,
                "summary": f"Victim paid INR {15000 * idx} to reviewverify@ybl.",
                "suspect_upi": "reviewverify@ybl",
            },
        )

    analyze_res = client.post("/api/v1/agents/payment-intelligence/analyze", json={})
    assert analyze_res.status_code == 200
    body = analyze_res.json()
    finding = body["findings"][0]
    assert finding["human_verification_status"] == "Pending Officer Verification"

    # Unauthorized access to payment evidence MUST be blocked with 403!
    unauth_ev = client.get(
        "/api/v1/agents/payment-intelligence/evidence",
        headers={"X-Officer-Badge": "", "X-Officer-Role": "External Guest"},
    )
    assert unauth_ev.status_code == 403

    # Authorized officer can read payment evidence
    auth_ev = client.get("/api/v1/agents/payment-intelligence/evidence")
    assert auth_ev.status_code == 200
    assert auth_ev.json()["total"] >= 1

    # Unauthorized role attempting verification MUST be blocked with 403!
    unauth_ver = client.post(
        f"/api/v1/agents/payment-intelligence/findings/{finding['finding_id']}/verify",
        json={"decision": "accept", "remarks": "Unauthorized attempt"},
        headers={"X-Officer-Badge": "EXT-00", "X-Officer-Role": "Threat & OSINT Analyst"},
    )
    assert unauth_ver.status_code == 403

    # Invalid decision fails 422
    bad_dec = client.post(
        f"/api/v1/agents/payment-intelligence/findings/{finding['finding_id']}/verify",
        json={"decision": "auto_freeze", "remarks": "invalid"},
    )
    assert bad_dec.status_code == 422

    # Valid officer verification preserves original AI finding separately & records audit/timestamps
    ok_ver = client.post(
        f"/api/v1/agents/payment-intelligence/findings/{finding['finding_id']}/verify?analysis_code={body['analysis_code']}",
        json={
            "decision": "modify",
            "modified_risk_level": "High",
            "modified_classification": "Confirmed Mule VPA Collection (Sec 91 Pending)",
            "remarks": "Cross-checked with inspector complaint annexures.",
        },
        headers={"X-Officer-Badge": "TN-INSP-771", "X-Officer-Role": "Supervisory Nodal Officer"},
    )
    assert ok_ver.status_code == 200, ok_ver.text
    rev = ok_ver.json()
    assert rev["verification_status"] == "Modified"
    assert rev["reviewer_badge"] == "TN-INSP-771"
    assert rev["original_finding"]["preliminary_risk_level"] == finding["preliminary_risk_level"]
    assert rev["original_finding"]["risk_score"] == finding["risk_score"]
    assert rev["modified_risk_level"] == "High"

    # Finding GET reflects updated human_verification_status while preserving original AI score
    f_after = client.get("/api/v1/agents/payment-intelligence/findings").json()["items"][0]
    assert f_after["human_verification_status"] == "Modified"
    assert f_after["risk_score"] == finding["risk_score"]
    assert len(f_after["review_history"]) == 1

    # AuditLog recorded
    reviews_list = client.get(
        f"/api/v1/agents/payment-intelligence/findings/{finding['finding_id']}/reviews"
    )
    assert reviews_list.status_code == 200 and len(reviews_list.json()) == 1


def test_9_llm_prompt_redaction_and_fallback_parity(pi_client, monkeypatch):
    import httpx
    from app.core.config import get_settings

    client, _ = pi_client
    captured_prompts = []

    monkeypatch.setenv("LLM_ENABLED", "true")
    monkeypatch.setenv("LLM_ENABLED_AGENTS", "payment_intelligence")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-v1-test-dummy-key-never-logged")
    get_settings.cache_clear()

    class CapturingHttpClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, json=None, headers=None):
            captured_prompts.append(json)
            req = httpx.Request("POST", url)
            return httpx.Response(503, json={"error": "Service Unavailable"}, request=req)

    monkeypatch.setattr(httpx, "Client", CapturingHttpClient)

    res = client.post(
        "/api/v1/agents/payment-intelligence/analyze",
        json={
            "payment_identifiers": [
                {"identifier_type": "UPI ID", "value": "secretvictim999@okicici"},
                {"identifier_type": "Bank Account", "value": "12345678901234"},
            ]
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()

    # Provider failed 503 -> fell back cleanly to deterministic output without failing request
    assist = body["orchestrator_handoff"]["llm_assist"]
    assert assist["used_llm"] is False
    assert assist["method"] == "deterministic_rules"
    assert "503" in (assist.get("fallback_reason") or "")
    assert body["risk_assessment"]["risk_score"] >= 0

    # Raw UPI ID and raw Bank Account number were NEVER sent to LLM!
    prompt_text = json.dumps(captured_prompts).lower()
    assert "secretvictim999@okicici" not in prompt_text
    assert "12345678901234" not in prompt_text
    get_settings.cache_clear()
