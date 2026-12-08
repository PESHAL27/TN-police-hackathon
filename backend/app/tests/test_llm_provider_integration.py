import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
from app.database.base import Base
from app.database.session import create_db_engine, get_db
from app.main import create_application
from app.models.domain import Complaint
from app.services import llm_provider


def _make_httpx_status_error(status_code: int) -> httpx.HTTPStatusError:
    req = httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions")
    resp = httpx.Response(status_code=status_code, request=req)
    return httpx.HTTPStatusError(f"HTTP {status_code}", request=req, response=resp)


def test_openrouter_provider_fallback_and_secret_safety(monkeypatch: pytest.MonkeyPatch):
    secret = "sk-or-v1-testsecret999999999999999999"
    provider = llm_provider.OpenRouterLLMProvider(
        api_key=secret,
        base_url="https://openrouter.ai/api/v1",
        model="openai/gpt-4o-mini",
        enabled_flag=False,
    )
    st = provider.get_status()
    assert st.api_key_configured is True
    assert st.active is False
    assert secret not in json.dumps(st.model_dump())

    disabled_res = provider.generate_structured_text("sys", "user")
    assert disabled_res.used_llm is False
    assert disabled_res.method == "deterministic_rules"

    # Enabled provider error scenarios (401, 402, 429, timeout, empty choices)
    active_provider = llm_provider.OpenRouterLLMProvider(
        api_key=secret,
        base_url="https://openrouter.ai/api/v1",
        model="openai/gpt-4o-mini",
        enabled_flag=True,
        timeout_seconds=5,
    )

    for code, expected_frag in [
        (401, "authentication error (HTTP 401)"),
        (402, "credits/billing required (HTTP 402)"),
        (429, "rate limit exceeded (HTTP 429)"),
        (503, "HTTP 503"),
    ]:
        class FakeClientError:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def post(self, *a, **k):
                raise _make_httpx_status_error(code)

        monkeypatch.setattr(llm_provider.httpx, "Client", FakeClientError)
        res = active_provider.generate_structured_text("sys", "usr")
        assert res.used_llm is False
        assert expected_frag in (res.error or "")
        assert secret not in (res.error or "")

    class FakeTimeoutClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, *a, **k):
            raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(llm_provider.httpx, "Client", FakeTimeoutClient)
    t_res = active_provider.generate_structured_text("sys", "usr")
    assert t_res.used_llm is False
    assert "timed out" in (t_res.error or "").lower()


def test_all_six_agents_invoke_openrouter_when_enabled_and_fallback_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    db_file = tmp_path / "test_llm_agents.db"
    upload_dir = tmp_path / "uploads_llm"
    upload_dir.mkdir(parents=True, exist_ok=True)
    fake_key = "sk-or-v1-fake-live-check-1234567890"

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("UPLOAD_DIR", str(upload_dir))
    monkeypatch.setenv("OPENROUTER_API_KEY", fake_key)
    monkeypatch.setenv("OPENROUTER_MODEL", "openai/gpt-4o-mini")
    monkeypatch.setenv("LLM_ENABLED", "true")
    monkeypatch.setenv("LLM_ENABLED_AGENTS", "*")
    get_settings.cache_clear()

    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestingSessionLocal() as s:
        s.add(
            Complaint(
                complaint_code="CMP-LLM-01",
                ncrp_ack_no="ACK-LLM-01",
                district="Chennai",
                category="Loan App Scams",
                loss_amount_inr=75000.0,
                summary="Fake loan app https://llm-check-demo.invalid asked INR 75000 to llm.test@okaxis.",
                victim_reference="Masked #L1",
                suspect_domain="llm-check-demo.invalid",
                suspect_upi="llm.test@okaxis",
                priority="High",
            )
        )
        s.commit()

    captured_calls = []

    class FakeSuccessClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, headers=None, json=None):
            captured_calls.append(
                {
                    "url": url,
                    "has_bearer": (headers or {}).get("Authorization") == f"Bearer {fake_key}",
                    "model": (json or {}).get("model"),
                }
            )
            req = httpx.Request("POST", url)
            return httpx.Response(
                200,
                request=req,
                json={"choices": [{"message": {"content": "Preliminary unverified narrative note."}}]},
            )

    monkeypatch.setattr(llm_provider.httpx, "Client", FakeSuccessClient)

    app = create_application()

    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as client:
            orch_res = client.post(
                "/api/v1/agents/orchestrator/run",
                json={"complaint_ids": ["CMP-LLM-01"]},
            )
            assert orch_res.status_code == 200, orch_res.text
            body = orch_res.json()

            # Orchestrator & all 5 specialists ran and called OpenRouter (6 calls total!)
            assert len(captured_calls) == 6
            assert all(c["url"] == "https://openrouter.ai/api/v1/chat/completions" for c in captured_calls)
            assert all(c["has_bearer"] is True for c in captured_calls)
            assert all(c["model"] == "openai/gpt-4o-mini" for c in captured_calls)

            assert body["executive_summary"]["llm_assist"]["used_llm"] is True
            assert body["executive_summary"]["llm_assist"]["unverified_analytical_assistance"] is True
            # Planner fix: LLM capability is NOT marked unavailable when active=True
            assert not any(
                u.get("capability") == "External LLM & Live Feed Enrichment"
                for u in (body["execution_plan"].get("unavailable_agents") or [])
            )
            assert fake_key not in json.dumps(body)

            # Verify fallback works seamlessly across full orchestration on HTTP 429
            class FakeRateLimitClient:
                def __init__(self, *a, **k):
                    pass

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def post(self, *a, **k):
                    raise _make_httpx_status_error(429)

            monkeypatch.setattr(llm_provider.httpx, "Client", FakeRateLimitClient)
            fallback_res = client.post(
                "/api/v1/agents/orchestrator/run",
                json={"complaint_ids": ["CMP-LLM-01"], "force_reanalyze": True},
            )
            assert fallback_res.status_code == 200, fallback_res.text
            fb = fallback_res.json()
            assert fb["lifecycle_status"] == "completed"
            assert fb["executive_summary"]["llm_assist"]["used_llm"] is False
            assert "429" in (fb["executive_summary"]["llm_assist"]["fallback_reason"] or "")
    finally:
        get_settings.cache_clear()


def test_complaint_intelligence_pilot_gating_pii_redaction_and_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from app.agents.complaint_intelligence.graph import _sanitize_narrative_for_llm

    raw_text = (
        "Victim sent INR 75000 to scammer.pay@okaxis account 12345678901234 "
        "IFSC HDFC0001234 PAN ABCDE1234F via +919840012345 and mail help@fraud.example."
    )
    sanitized = _sanitize_narrative_for_llm(raw_text)
    assert "scammer.pay@okaxis" not in sanitized
    assert "***@okaxis" in sanitized
    assert "12345678901234" not in sanitized
    assert "HDFC0001234" not in sanitized
    assert "ABCDE1234F" not in sanitized
    assert "9840012345" not in sanitized
    assert "help@fraud.example" not in sanitized

    db_file = tmp_path / "test_pilot_gating.db"
    upload_dir = tmp_path / "uploads_pilot"
    upload_dir.mkdir(parents=True, exist_ok=True)
    fake_key = "sk-or-v1-fake-pilot-key-9876543210"

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("UPLOAD_DIR", str(upload_dir))
    monkeypatch.setenv("OPENROUTER_API_KEY", fake_key)
    monkeypatch.setenv("OPENROUTER_MODEL", "openai/gpt-4o-mini")
    monkeypatch.setenv("LLM_ENABLED", "true")
    monkeypatch.setenv("LLM_ENABLED_AGENTS", "complaint_intelligence")
    get_settings.cache_clear()

    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestingSessionLocal() as s:
        s.add(
            Complaint(
                complaint_code="CMP-PILOT-01",
                ncrp_ack_no="ACK-PILOT-01",
                district="Chennai",
                category="Loan App Scams",
                loss_amount_inr=75000.0,
                summary=raw_text,
                victim_reference="Masked #P1",
                suspect_domain="instant-loan-pilot.invalid",
                suspect_upi="scammer.pay@okaxis",
                priority="High",
            )
        )
        s.commit()

    try:
        # Only complaint_intelligence is available; all other 5 remain deterministically gated
        assert llm_provider.get_llm_provider("complaint_intelligence").is_available() is True
        for gated_agent in (
            "orchestrator",
            "threat_intelligence",
            "website_investigation",
            "payment_intelligence",
            "classification_reporting",
        ):
            p = llm_provider.get_llm_provider(gated_agent)
            assert p.is_available() is False
            assert p.get_status().active is False

        sent_payloads = []

        class FakePilotClient:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def post(self, url, headers=None, json=None):
                sent_payloads.append(json)
                req = httpx.Request("POST", url)
                return httpx.Response(
                    200,
                    request=req,
                    json={
                        "model": "openai/gpt-4o-mini",
                        "choices": [
                            {"message": {"content": "Unverified mock summary of alleged loan fraud."}}
                        ],
                        "usage": {"prompt_tokens": 42, "completion_tokens": 18, "total_tokens": 60},
                    },
                )

        monkeypatch.setattr(llm_provider.httpx, "Client", FakePilotClient)

        app = create_application()

        def override_get_db():
            session = TestingSessionLocal()
            try:
                yield session
            finally:
                session.close()

        app.dependency_overrides[get_db] = override_get_db

        with TestClient(app) as client:
            res = client.post("/api/v1/agents/complaint-intelligence/analyze/CMP-PILOT-01")
            assert res.status_code == 200, res.text
            body = res.json()
            assert body["processing_mode"] == "llm_assisted"
            assert "Unverified LLM Analytical Assistance" in body["intelligence_summary"]
            assert body["orchestrator_handoff"]["llm_assist"]["unverified_analytical_assistance"] is True
            assert body["orchestrator_handoff"]["llm_assist"]["usage"]["total_tokens"] == 60
            assert len(sent_payloads) == 1
            prompt_blob = json.dumps(sent_payloads[0])
            assert "scammer.pay@okaxis" not in prompt_blob
            assert "9840012345" not in prompt_blob
            assert "12345678901234" not in prompt_blob

            # Verify fallback yields identical deterministic classification & risk score
            class FakeFailClient:
                def __init__(self, *a, **k):
                    pass

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def post(self, *a, **k):
                    raise _make_httpx_status_error(503)

            monkeypatch.setattr(llm_provider.httpx, "Client", FakeFailClient)
            fb_res = client.post(
                "/api/v1/agents/complaint-intelligence/analyze/CMP-PILOT-01",
                json={"force_reanalyze": True},
            )
            assert fb_res.status_code == 200, fb_res.text
            fb = fb_res.json()
            assert fb["processing_mode"] == "deterministic_baseline"
            assert "HTTP 503" in (fb["orchestrator_handoff"]["llm_assist"]["fallback_reason"] or "")
            assert fb["classification"] == body["classification"]
            assert fb["risk_assessment"] == body["risk_assessment"]
            assert fb["extracted_indicators"] == body["extracted_indicators"]
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("error_code", [402, 429, 503])
def test_all_six_agents_fallback_402_429_503_and_deterministic_parity(
    error_code: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    db_file = tmp_path / f"test_fb_{error_code}.db"
    upload_dir = tmp_path / f"uploads_fb_{error_code}"
    upload_dir.mkdir(parents=True, exist_ok=True)
    fake_key = f"sk-or-v1-fake-fb-{error_code}-99887766"

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("UPLOAD_DIR", str(upload_dir))
    monkeypatch.setenv("OPENROUTER_API_KEY", fake_key)
    monkeypatch.setenv("OPENROUTER_MODEL", "openai/gpt-4o-mini")
    monkeypatch.setenv("LLM_ENABLED", "true")
    monkeypatch.setenv(
        "LLM_ENABLED_AGENTS",
        "orchestrator,complaint_intelligence,threat_intelligence,website_investigation,payment_intelligence,classification_reporting",
    )
    get_settings.cache_clear()

    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestingSessionLocal() as s:
        s.add(
            Complaint(
                complaint_code=f"CMP-FB-{error_code}-A",
                ncrp_ack_no=f"ACK-FB-{error_code}-A",
                district="Chennai",
                category="Loan App Scams",
                loss_amount_inr=85000.0,
                summary="Fake loan portal https://fb-loan-test[.]in demanded INR 85000 via fb.mule@okaxis and +919840055667.",
                victim_reference="Masked #F1",
                suspect_domain="fb-loan-test.in",
                suspect_upi="fb.mule@okaxis",
                priority="High",
            )
        )
        s.commit()

    class FakeOkClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, headers=None, json=None):
            req = httpx.Request("POST", url)
            return httpx.Response(
                200,
                request=req,
                json={
                    "model": "openai/gpt-4o-mini",
                    "choices": [{"message": {"content": "Unverified mock analytical narrative."}}],
                    "usage": {"prompt_tokens": 30, "completion_tokens": 12, "total_tokens": 42},
                },
            )

    class FakeErrClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, *a, **k):
            raise _make_httpx_status_error(error_code)

    app = create_application()

    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as client:
            monkeypatch.setattr(llm_provider.httpx, "Client", FakeOkClient)
            ok_run = client.post(
                "/api/v1/agents/orchestrator/run",
                json={"complaint_ids": [f"CMP-FB-{error_code}-A"]},
            )
            assert ok_run.status_code == 200, ok_run.text
            ok_body = ok_run.json()
            assert ok_body["executive_summary"]["llm_assist"]["used_llm"] is True
            assert ok_body["executive_summary"]["llm_assist"]["unverified_analytical_assistance"] is True
            assert fake_key not in json.dumps(ok_body)

            ok_report_code = ok_body["final_report_code"]
            ok_cls = client.get(f"/api/v1/agents/classification-reporting/reports/{ok_report_code}").json()

            monkeypatch.setattr(llm_provider.httpx, "Client", FakeErrClient)
            fb_run = client.post(
                "/api/v1/agents/orchestrator/run",
                json={"complaint_ids": [f"CMP-FB-{error_code}-A"], "force_reanalyze": True},
            )
            assert fb_run.status_code == 200, fb_run.text
            fb_body = fb_run.json()
            assert fb_body["lifecycle_status"] == "completed"
            assert fb_body["executive_summary"]["llm_assist"]["used_llm"] is False
            assert f"HTTP {error_code}" in (fb_body["executive_summary"]["llm_assist"]["fallback_reason"] or "")
            assert fake_key not in json.dumps(fb_body)

            fb_report_code = fb_body["final_report_code"]
            fb_cls = client.get(f"/api/v1/agents/classification-reporting/reports/{fb_report_code}").json()

            # Deterministic risk score, tiers, and synthesis remain completely unchanged
            assert fb_cls["overall_risk_score"] == ok_cls["overall_risk_score"]
            assert fb_cls["preliminary_risk_level"] == ok_cls["preliminary_risk_level"]
            assert fb_cls["tier_counts"] == ok_cls["tier_counts"]
    finally:
        engine.dispose()
        get_settings.cache_clear()
