import json
import socket
import urllib.request
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from app.agents.orchestrator import executor as orch_executor
from app.core.config import get_settings
from app.database.base import Base, utc_now
from app.database.seed import seed_initial_database
from app.database.session import create_db_engine, get_db
from app.main import create_application
from app.models.domain import (
    AIAgentExecutionLog,
    AuditLog,
    Complaint,
    ComplaintAnalysisResult,
    InvestigationCase,
    InvestigationReport,
    OrchestrationRun,
    OrchestrationStepLog,
    ThreatIntelligenceAnalysis,
)


@pytest.fixture()
def orch_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_orchestrator.db"
    upload_dir = tmp_path / "uploads_orch"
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
        yield client, TestingSessionLocal, engine

    get_settings.cache_clear()


@pytest.fixture()
def seeded_orch_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_orchestrator_seeded.db"
    upload_dir = tmp_path / "uploads_orch_seeded"
    upload_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("UPLOAD_DIR", str(upload_dir))
    monkeypatch.setenv("OPENROUTER_API_KEY", "")
    monkeypatch.setenv("LLM_ENABLED", "false")
    get_settings.cache_clear()

    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestingSessionLocal() as s:
        seed_initial_database(s)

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


def _insert_fictional_complaint(
    SessionLocal,
    code: str,
    ack: str,
    district: str = "Chennai South",
    category: str = "UPI Phishing",
    loss: float = 25000.0,
    summary: str = "Test complaint narrative.",
    domain: str | None = None,
    upi: str | None = None,
    case_code: str | None = None,
):
    with SessionLocal() as s:
        case_id = None
        if case_code:
            k = s.scalar(
                select(InvestigationCase).where(InvestigationCase.case_code == case_code)
            )
            if k is None:
                k = InvestigationCase(
                    case_code=case_code,
                    ncrp_ref=f"NCRP-{case_code}",
                    title=f"Test Case {case_code}",
                    category=category,
                    district=district,
                    risk_score=65,
                    risk_level="High",
                    summary="Synthetic test investigation case.",
                )
                s.add(k)
                s.flush()
            case_id = k.id

        c = Complaint(
            complaint_code=code,
            ncrp_ack_no=ack,
            district=district,
            category=category,
            loss_amount_inr=loss,
            summary=summary,
            victim_reference="Masked Citizen #T1",
            masked_contact="+91-98XXXXXX10",
            suspect_domain=domain,
            suspect_upi=upi,
            case_id=case_id,
        )
        s.add(c)
        s.commit()
        return code


def test_1_payment_only_plan_skips_website(orch_env):
    client, SessionLocal, _ = orch_env
    _insert_fictional_complaint(
        SessionLocal,
        code="RPT-PAY-001",
        ack="ACK-PAY-001",
        loss=18500.0,
        summary="Victim transferred INR 18500 via UPI test.payonly1@okaxis for electricity fee.",
        upi="test.payonly1@okaxis",
        domain=None,
    )

    res = client.post(
        "/api/v1/agents/orchestrator/plan",
        json={"complaint_ids": ["RPT-PAY-001"]},
    )
    assert res.status_code == 200, res.text
    plan = res.json()
    planned_ids = [s["agent_id"] for s in plan["planned_steps"]]
    skipped_ids = [s["agent_id"] for s in plan["skipped_agents"]]

    assert "agent-2" in planned_ids
    assert "agent-3" in planned_ids
    assert "agent-5" in planned_ids
    assert "agent-6" in planned_ids
    assert "agent-4" in skipped_ids
    wi_skip = next(s for s in plan["skipped_agents"] if s["agent_id"] == "agent-4")
    assert "domain" in wi_skip["reason"].lower() or "url" in wi_skip["reason"].lower()


def test_2_domain_only_plan_skips_payment_and_whitelist_respected(orch_env):
    client, SessionLocal, _ = orch_env
    _insert_fictional_complaint(
        SessionLocal,
        code="RPT-DOM-001",
        ack="ACK-DOM-001",
        loss=0.0,
        summary="Suspicious login link https://portal-verify-demo.invalid/login received over SMS.",
        domain="portal-verify-demo.invalid",
        upi=None,
    )

    res = client.post(
        "/api/v1/agents/orchestrator/plan",
        json={"complaint_ids": ["RPT-DOM-001"]},
    )
    assert res.status_code == 200
    plan = res.json()
    planned_ids = [s["agent_id"] for s in plan["planned_steps"]]
    skipped_ids = [s["agent_id"] for s in plan["skipped_agents"]]

    assert "agent-4" in planned_ids
    assert "agent-5" in skipped_ids

    # Requested whitelist passes explicitly requested agents even if normally irrelevant
    wl_res = client.post(
        "/api/v1/agents/orchestrator/plan",
        json={
            "complaint_ids": ["RPT-DOM-001"],
            "requested_agents": ["agent-5"],
            "include_report": False,
        },
    )
    assert wl_res.status_code == 200
    wl_plan = wl_res.json()
    assert [s["agent_id"] for s in wl_plan["planned_steps"]] == ["agent-5"]


def test_3_end_to_end_sequential_six_agent_execution(orch_env):
    client, SessionLocal, _ = orch_env
    _insert_fictional_complaint(
        SessionLocal,
        code="RPT-E2E-001",
        ack="ACK-E2E-001",
        district="Madurai",
        loss=32000.0,
        summary=(
            "Victim visited https://demo-kyc-portal.invalid/pay and paid INR 32000 "
            "to fictional.collect@okicici (UTR 412345678901)."
        ),
        domain="demo-kyc-portal.invalid",
        upi="fictional.collect@okicici",
        case_code="CASE-ORCH-01",
    )
    _insert_fictional_complaint(
        SessionLocal,
        code="RPT-E2E-002",
        ack="ACK-E2E-002",
        district="Coimbatore",
        loss=45000.0,
        summary=(
            "Victim clicked https://demo-kyc-portal.invalid/verify and transferred "
            "INR 45000 to fictional.collect@okicici."
        ),
        domain="demo-kyc-portal.invalid",
        upi="fictional.collect@okicici",
        case_code="CASE-ORCH-01",
    )

    res = client.post(
        "/api/v1/agents/orchestrator/run",
        json={
            "complaint_ids": ["RPT-E2E-001", "RPT-E2E-002"],
            "execution_strategy": "sequential",
            "include_report": True,
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()

    assert body["already_executed"] is False
    assert body["lifecycle_status"] == "completed"
    assert body["processing_mode"] == "deterministic_orchestrator"
    assert body["requested_strategy"] == "sequential"
    assert body["effective_strategy"] == "sequential"
    assert body["final_report_code"] is not None
    assert len(body["workflow_trace"]) == 8

    executed_agents = [s["agent_id"] for s in body["steps"] if s["status"] == "completed"]
    assert set(["agent-2", "agent-3", "agent-4", "agent-5", "agent-6"]).issubset(
        set(executed_agents)
    )
    assert body["execution_log"]["agent_id"] == "agent-1"
    assert body["execution_log"]["status"] == "Completed"
    assert body["officer_handoff"]["requires_officer_verification"] is True
    assert body["officer_handoff"]["automated_legal_action"] is False

    # Verify persistence endpoints (/runs and /runs/{run_code})
    runs_list = client.get("/api/v1/agents/orchestrator/runs").json()
    assert runs_list["total"] == 1
    assert runs_list["items"][0]["run_code"] == body["run_code"]

    single = client.get(f"/api/v1/agents/orchestrator/runs/{body['run_code']}").json()
    assert single["run_code"] == body["run_code"]
    assert single["final_report_code"] == body["final_report_code"]

    with SessionLocal() as s:
        audit = s.scalar(
            select(AuditLog).where(AuditLog.action == "ORCHESTRATE_INVESTIGATION")
        )
        assert audit is not None
        assert body["run_code"] in audit.detail


def test_4_sqlite_parallel_specialists_safe_fallback(orch_env):
    client, SessionLocal, _ = orch_env
    _insert_fictional_complaint(
        SessionLocal,
        code="RPT-PAR-001",
        ack="ACK-PAR-001",
        loss=12000.0,
        summary="Paid 12000 via fake.upi@oksbi after clicking https://fake-bank-check.invalid.",
        domain="fake-bank-check.invalid",
        upi="fake.upi@oksbi",
    )

    res = client.post(
        "/api/v1/agents/orchestrator/run",
        json={
            "complaint_ids": ["RPT-PAR-001"],
            "execution_strategy": "parallel_specialists",
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["requested_strategy"] == "parallel_specialists"
    assert body["effective_strategy"] == "sequential"
    assert body["strategy_fallback_reason"] is not None
    assert "sqlite" in body["strategy_fallback_reason"].lower()
    assert body["lifecycle_status"] == "completed"


def test_5_non_sqlite_parallel_specialists_session_isolation(orch_env, monkeypatch):
    _, SessionLocal, _ = orch_env
    observed_session_ids = []

    def make_fake_runner(tag: str):
        def _fake(db, **kwargs):
            observed_session_ids.append((tag, id(db)))

            class FakeLog:
                log_code = f"LOG-{tag}"

            class FakeRes:
                analysis_code = f"RES-{tag}"
                correlation_count = 1
                finding_count = 2
                execution_log = FakeLog()

            return FakeRes()

        return _fake

    monkeypatch.setattr(
        orch_executor, "run_threat_intelligence_analysis", make_fake_runner("TI")
    )
    monkeypatch.setattr(
        orch_executor, "run_website_investigation_analysis", make_fake_runner("WI")
    )
    monkeypatch.setattr(
        orch_executor, "run_payment_intelligence_analysis", make_fake_runner("PI")
    )

    planned = [
        {"agent_id": "agent-3", "reason": "TI selected"},
        {"agent_id": "agent-4", "reason": "WI selected"},
        {"agent_id": "agent-5", "reason": "PI selected"},
    ]
    results = orch_executor.execute_stage2_specialists(
        session_factory=SessionLocal,
        planned_stage2=planned,
        effective_strategy="parallel_specialists",
        complaint_codes=["RPT-SIM-1"],
        force_reanalyze=False,
        max_retries=0,
        starting_step_order=2,
        actor_context=None,
        ip_address=None,
    )
    assert [r["step_order"] for r in results] == [2, 3, 4]
    assert all(r["status"] == "completed" for r in results)
    # Every worker thread got an independent SQLAlchemy Session object (never shared)
    assert len({sid for _, sid in observed_session_ids}) == 3


def test_6_partial_failure_containment_and_stage3_still_consolidates(
    orch_env, monkeypatch
):
    client, SessionLocal, _ = orch_env
    _insert_fictional_complaint(
        SessionLocal,
        code="RPT-PARTIAL-1",
        ack="ACK-PARTIAL-1",
        loss=19000.0,
        summary="Sent 19000 to partial.test@okaxis on https://partial-fail-site.invalid/pay.",
        domain="partial-fail-site.invalid",
        upi="partial.test@okaxis",
        case_code="CASE-PARTIAL-1",
    )

    def _boom(**kwargs):
        raise RuntimeError("Simulated specialist crash")

    monkeypatch.setattr(orch_executor, "run_website_investigation_analysis", _boom)

    res = client.post(
        "/api/v1/agents/orchestrator/run",
        json={
            "complaint_ids": ["RPT-PARTIAL-1"],
            "max_retries": 0,
            "include_report": True,
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["lifecycle_status"] == "partially_completed"
    steps_by_agent = {s["agent_id"]: s for s in body["steps"]}
    assert steps_by_agent["agent-4"]["status"] == "failed"
    assert "Simulated specialist crash" in (steps_by_agent["agent-4"]["error_detail"] or "")
    assert steps_by_agent["agent-3"]["status"] == "completed"
    assert steps_by_agent["agent-5"]["status"] == "completed"
    assert steps_by_agent["agent-6"]["status"] == "completed"
    assert body["final_report_code"] is not None


def test_7_bounded_retries_transient_vs_no_retry_on_4xx(orch_env, monkeypatch):
    _, SessionLocal, _ = orch_env

    # Transient OperationalError retried once and succeeds
    transient_attempts = {"count": 0}

    def transient_fn(sess):
        transient_attempts["count"] += 1
        if transient_attempts["count"] == 1:
            raise OperationalError("SELECT 1", {}, Exception("database locked"))
        return "ok-after-retry"

    transient_out = orch_executor._run_with_isolated_session(
        SessionLocal, transient_fn, max_retries=1
    )
    assert transient_out["ok"] is True
    assert transient_out["retry_count"] == 1
    assert transient_attempts["count"] == 2

    # 422 HTTPException must NOT be retried
    non_retry_attempts = {"count": 0}

    def validation_fn(sess):
        non_retry_attempts["count"] += 1
        raise HTTPException(status_code=422, detail="No valid targets")

    non_retry_out = orch_executor._run_with_isolated_session(
        SessionLocal, validation_fn, max_retries=2
    )
    assert non_retry_out["ok"] is False
    assert non_retry_out["retry_count"] == 0
    assert non_retry_attempts["count"] == 1


def test_8_idempotency_fingerprint_invalidation_and_force_reanalyze(orch_env):
    client, SessionLocal, _ = orch_env
    _insert_fictional_complaint(
        SessionLocal,
        code="RPT-IDEM-1",
        ack="ACK-IDEM-1",
        loss=10000.0,
        summary="Paid 10000 to idem.user@okaxis.",
        upi="idem.user@okaxis",
    )

    first = client.post(
        "/api/v1/agents/orchestrator/analyze",
        json={"complaint_ids": ["RPT-IDEM-1"], "idempotency_key": "KEY-101"},
    )
    assert first.status_code == 200
    r1 = first.json()
    assert r1["already_executed"] is False

    # Same idempotency key & unmodified input -> cached run
    second = client.post(
        "/api/v1/agents/orchestrator/run",
        json={"complaint_ids": ["RPT-IDEM-1"], "idempotency_key": "KEY-101"},
    )
    assert second.status_code == 200
    r2 = second.json()
    assert r2["already_executed"] is True
    assert r2["run_code"] == r1["run_code"]

    # Mutate complaint loss -> fingerprint changes -> reusing KEY-101 without force_reanalyze fails 409
    with SessionLocal() as s:
        comp = s.scalar(
            select(Complaint).where(Complaint.complaint_code == "RPT-IDEM-1")
        )
        comp.loss_amount_inr = 55000.0
        comp.summary = "Updated: paid 55000 to idem.user@okaxis and new site https://new-link.invalid."
        comp.suspect_domain = "new-link.invalid"
        s.commit()

    conflict = client.post(
        "/api/v1/agents/orchestrator/run",
        json={"complaint_ids": ["RPT-IDEM-1"], "idempotency_key": "KEY-101"},
    )
    assert conflict.status_code == 409

    # force_reanalyze bypasses idempotency & fingerprint cache
    forced = client.post(
        "/api/v1/agents/orchestrator/run",
        json={
            "complaint_ids": ["RPT-IDEM-1"],
            "idempotency_key": "KEY-101",
            "force_reanalyze": True,
        },
    )
    assert forced.status_code == 200
    r4 = forced.json()
    assert r4["already_executed"] is False
    assert r4["run_code"] != r1["run_code"]


def test_9_concurrent_running_guard_409(orch_env):
    client, SessionLocal, _ = orch_env
    _insert_fictional_complaint(
        SessionLocal, code="RPT-CONC-1", ack="ACK-CONC-1", upi="conc@oksbi"
    )
    with SessionLocal() as s:
        s.add(
            AIAgentExecutionLog(
                log_code="LOG-ACTIVE-ORCH",
                agent_id="agent-1",
                agent_name="Chief Intelligence Orchestrator",
                execution_mode="deterministic_orchestrator",
                status="Running",
                current_task="In progress",
                started_at=utc_now(),
                executed_at=utc_now(),
            )
        )
        s.commit()

    res = client.post(
        "/api/v1/agents/orchestrator/run", json={"complaint_ids": ["RPT-CONC-1"]}
    )
    assert res.status_code == 409


def test_10_invalid_scope_and_unknown_agents(orch_env):
    client, SessionLocal, _ = orch_env
    _insert_fictional_complaint(
        SessionLocal, code="RPT-VAL-1", ack="ACK-VAL-1", upi="val@okaxis"
    )

    missing_res = client.post(
        "/api/v1/agents/orchestrator/run", json={"complaint_ids": ["RPT-DOES-NOT-EXIST"]}
    )
    assert missing_res.status_code == 404

    empty_res = client.post(
        "/api/v1/agents/orchestrator/run", json={"complaint_ids": []}
    )
    assert empty_res.status_code == 422

    bad_agent_res = client.post(
        "/api/v1/agents/orchestrator/run",
        json={"complaint_ids": ["RPT-VAL-1"], "requested_agents": ["rogue-agent"]},
    )
    assert bad_agent_res.status_code == 422

    # Ensure no dangling "Running" log remains after 422 rejections
    with SessionLocal() as s:
        running_cnt = s.scalar(
            select(func.count(AIAgentExecutionLog.id)).where(
                AIAgentExecutionLog.agent_id == "agent-1",
                AIAgentExecutionLog.status == "Running",
            )
        )
        assert running_cnt == 0


def test_11_strict_pii_masking_in_orchestration_outputs(orch_env):
    client, SessionLocal, _ = orch_env
    raw_upi = "fictional.mule99@okicici"
    raw_acct = "99887766554433"
    raw_utr = "UTR887766554433"
    _insert_fictional_complaint(
        SessionLocal,
        code="RPT-PII-1",
        ack="ACK-PII-1",
        loss=75000.0,
        summary=(
            f"Sent money to {raw_upi}, bank account {raw_acct}, "
            f"reference {raw_utr} via https://pii-check-demo.invalid."
        ),
        upi=raw_upi,
        domain="pii-check-demo.invalid",
    )

    res = client.post(
        "/api/v1/agents/orchestrator/run", json={"complaint_ids": ["RPT-PII-1"]}
    )
    assert res.status_code == 200, res.text
    serialized = json.dumps(res.json())

    assert raw_upi not in serialized
    assert raw_acct not in serialized
    assert raw_utr not in serialized

    with SessionLocal() as s:
        audit_rows = list(
            s.scalars(select(AuditLog).where(AuditLog.action == "ORCHESTRATE_INVESTIGATION")).all()
        )
        assert audit_rows
        for a in audit_rows:
            assert raw_upi not in a.detail
            assert raw_acct not in a.detail
            assert raw_utr not in a.detail


def test_12_orchestrator_rollback_preserves_committed_specialists(orch_env, monkeypatch):
    client, SessionLocal, _ = orch_env
    _insert_fictional_complaint(
        SessionLocal,
        code="RPT-RB-1",
        ack="ACK-RB-1",
        loss=14000.0,
        summary="Transferred 14000 to rollback.test@okaxis.",
        upi="rollback.test@okaxis",
    )

    from app.services import orchestrator_service as orch_srv

    def _fail_audit(**kwargs):
        raise RuntimeError("Simulated audit DB outage")

    monkeypatch.setattr(orch_srv, "record_audit_event", _fail_audit)

    res = client.post(
        "/api/v1/agents/orchestrator/run", json={"complaint_ids": ["RPT-RB-1"]}
    )
    assert res.status_code == 500

    with SessionLocal() as s:
        # Orchestrator tables rolled back cleanly
        assert s.scalar(select(func.count(OrchestrationRun.id))) == 0
        assert s.scalar(select(func.count(OrchestrationStepLog.id))) == 0
        orch_log = s.scalar(
            select(AIAgentExecutionLog).where(AIAgentExecutionLog.agent_id == "agent-1")
        )
        assert orch_log is not None
        assert orch_log.status == "Failed"

        # Already-committed specialist analyses are preserved intact
        assert s.scalar(select(func.count(ComplaintAnalysisResult.id))) >= 1
        assert s.scalar(select(func.count(ThreatIntelligenceAnalysis.id))) >= 1


def test_13_seeded_corpus_preserved_and_orchestrated(seeded_orch_env):
    client, SessionLocal = seeded_orch_env
    with SessionLocal() as s:
        rpt_91 = s.scalar(
            select(InvestigationReport).where(
                InvestigationReport.report_code == "RPT-2026-091"
            )
        )
        rpt_84 = s.scalar(
            select(InvestigationReport).where(
                InvestigationReport.report_code == "RPT-2026-084"
            )
        )
        cmp_1 = s.scalar(
            select(Complaint).where(Complaint.complaint_code == "CMP-90412")
        )
        cmp_2 = s.scalar(
            select(Complaint).where(Complaint.complaint_code == "CMP-90411")
        )
        assert rpt_91 is not None and rpt_84 is not None
        assert cmp_1 is not None and cmp_2 is not None
        orig_rpt_91_summary = rpt_91.summary_content
        orig_cmp_summary = cmp_1.summary

    res = client.post(
        "/api/v1/agents/orchestrator/run",
        json={"complaint_ids": ["CMP-90412", "CMP-90411"]},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["lifecycle_status"] == "completed"
    assert body["final_report_code"] is not None

    with SessionLocal() as s:
        rpt_91_after = s.scalar(
            select(InvestigationReport).where(
                InvestigationReport.report_code == "RPT-2026-091"
            )
        )
        rpt_84_after = s.scalar(
            select(InvestigationReport).where(
                InvestigationReport.report_code == "RPT-2026-084"
            )
        )
        cmp_1_after = s.scalar(
            select(Complaint).where(Complaint.complaint_code == "CMP-90412")
        )
        assert rpt_91_after is not None and rpt_84_after is not None
        assert rpt_91_after.summary_content == orig_rpt_91_summary
        assert cmp_1_after.summary == orig_cmp_summary


def test_14_registry_and_orchestrator_status_endpoints(orch_env):
    client, _, _ = orch_env
    agents_res = client.get("/api/v1/agents")
    assert agents_res.status_code == 200
    agents_data = agents_res.json()
    assert len(agents_data) == 6
    by_id = {a["agent_id"]: a for a in agents_data}
    assert by_id["agent-1"]["name"] == "Chief Intelligence Orchestrator"
    assert by_id["agent-1"]["execution_mode"] == "deterministic_orchestrator"

    status_res = client.get("/api/v1/agents/orchestrator/status")
    assert status_res.status_code == 200
    st = status_res.json()
    assert st["agent_id"] == "agent-1"
    assert st["execution_mode"] == "deterministic_orchestrator"
    assert st["llm_provider"]["llm_enabled_flag"] is False
    assert st["llm_provider"]["active"] is False
    assert len(st["workflow_nodes"]) == 8
    assert len(st["registered_specialists"]) == 5


def test_15_zero_outbound_network_during_orchestration(orch_env, monkeypatch):
    client, SessionLocal, _ = orch_env
    _insert_fictional_complaint(
        SessionLocal,
        code="RPT-NET-1",
        ack="ACK-NET-1",
        loss=21000.0,
        summary="Clicked https://offline-check-demo.invalid and paid offline.test@okaxis.",
        domain="offline-check-demo.invalid",
        upi="offline.test@okaxis",
    )

    def _blocked_connect(*args, **kwargs):
        raise AssertionError("Outbound socket network call attempted during orchestration!")

    def _blocked_urlopen(*args, **kwargs):
        raise AssertionError("Outbound HTTP network call attempted during orchestration!")

    monkeypatch.setattr(socket.socket, "connect", _blocked_connect)
    monkeypatch.setattr(urllib.request, "urlopen", _blocked_urlopen)

    res = client.post(
        "/api/v1/agents/orchestrator/run", json={"complaint_ids": ["RPT-NET-1"]}
    )
    assert res.status_code == 200
    assert res.json()["lifecycle_status"] == "completed"
