import io
from pathlib import Path

import openpyxl
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from app.core.config import get_settings
from app.database.base import Base
from app.database.seed import seed_initial_database
from app.database.session import create_db_engine, get_db
from app.main import create_application
from sqlalchemy.orm import sessionmaker


@pytest.fixture()
def test_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_cyber_patrol.db"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("UPLOAD_DIR", str(upload_dir))
    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "1")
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
        yield client, engine, upload_dir

    get_settings.cache_clear()


def test_health_and_system_status(test_client):
    client, engine, _ = test_client
    health_res = client.get("/api/v1/health")
    assert health_res.status_code == 200
    health_data = health_res.json()
    assert health_data["status"] == "ok"
    assert health_data["database_connected"] is True

    status_res = client.get("/api/v1/system/status")
    assert status_res.status_code == 200
    status_data = status_res.json()
    assert status_data["database_backend"] == "sqlite"
    assert status_data["agents_execution_mode"] == "standby"
    assert status_data["counts"]["complaints"] >= 2

    # Verify all 12 domain tables + import batch metadata exist
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    expected_tables = {
        "complaints",
        "investigation_cases",
        "extracted_indicators",
        "websites",
        "payment_identifiers",
        "threat_intelligence_records",
        "investigation_evidence",
        "risk_assessments",
        "ai_agent_execution_logs",
        "investigation_reports",
        "officer_accounts",
        "audit_logs",
        "complaint_import_batches",
    }
    assert expected_tables.issubset(tables)


def test_complaint_crud_and_masking(test_client):
    client, _, _ = test_client

    create_res = client.post(
        "/api/v1/complaints",
        json={
            "ncrp_ack_no": "32904269990001",
            "district": "Madurai",
            "category": "UPI Fraud",
            "channel": "1930 Helpline",
            "loss_amount_inr": 65000.0,
            "summary": "Unauthorized UPI collect request.",
            "contact_info": "+919840012345",
            "suspect_upi": "scammer123@okaxis",
            "priority": "High",
        },
    )
    assert create_res.status_code == 201
    created = create_res.json()
    assert created["district"] == "Madurai"
    assert "***" in created["masked_contact"]
    assert "***" in created["suspect_upi"]

    # Fetch by complaint_code
    get_res = client.get(f"/api/v1/complaints/{created['complaint_code']}")
    assert get_res.status_code == 200
    assert get_res.json()["ncrp_ack_no"] == "32904269990001"

    # Duplicate NCRP ack should return 409 conflict
    dup_res = client.post(
        "/api/v1/complaints",
        json={
            "ncrp_ack_no": "32904269990001",
            "district": "Madurai",
            "category": "UPI Fraud",
        },
    )
    assert dup_res.status_code == 409
    assert dup_res.json()["error"]["code"] == "HTTP_409"


def test_investigations_intelligence_agents_reports(test_client):
    client, _, _ = test_client

    # Investigations
    inv_list = client.get("/api/v1/investigations")
    assert inv_list.status_code == 200
    assert len(inv_list.json()) >= 2

    inv_create = client.post(
        "/api/v1/investigations",
        json={
            "ncrp_ref": "NCRP-TN-2026-99001",
            "title": "Fake Job Portal — Salem",
            "category": "Job Fraud",
            "district": "Salem",
            "risk_score": 72,
            "risk_level": "Medium",
        },
    )
    assert inv_create.status_code == 201
    case_code = inv_create.json()["case_code"]

    inv_detail = client.get(f"/api/v1/investigations/{case_code}")
    assert inv_detail.status_code == 200
    assert inv_detail.json()["case_code"] == case_code

    # Intelligence
    assert client.get("/api/v1/intelligence/indicators").status_code == 200
    assert client.get("/api/v1/intelligence/threats").status_code == 200
    assert client.get("/api/v1/intelligence/findings").status_code == 200

    # Agents (must return all 6 agents; Complaint Intelligence active in deterministic_baseline, others standby)
    agents_res = client.get("/api/v1/agents")
    assert agents_res.status_code == 200
    assert len(agents_res.json()) == 6
    modes = {a["name"]: a["execution_mode"] for a in agents_res.json()}
    assert modes["Complaint Intelligence"] == "deterministic_baseline"
    assert modes["Chief Intelligence Orchestrator"] == "deterministic_orchestrator"
    assert client.get("/api/v1/agents/status").status_code == 200
    assert client.get("/api/v1/agents/logs").status_code == 200

    # Reports
    reports_res = client.get("/api/v1/reports")
    assert reports_res.status_code == 200
    first_code = reports_res.json()[0]["report_code"]
    assert client.get(f"/api/v1/reports/{first_code}").status_code == 200


def test_csv_upload_flexible_columns_duplicates_and_invalid_rows(test_client):
    client, _, upload_dir = test_client

    csv_content = (
        "Ack No,Unit District,Scam Type,Loss INR,Suspect UPI\n"
        "ACK-CSV-1001,Chennai,Loan App Scams,125000,fraud1@ybl\n"
        "ACK-CSV-1001,Chennai,Loan App Scams,125000,fraud1@ybl\n"
        ",Salem,UPI Fraud,5000,missingack@okicici\n"
        "ACK-CSV-1002,Erode,OTP Fraud,-100,neg@ybl\n"
    ).encode("utf-8")

    res = client.post(
        "/api/v1/complaints/upload",
        files={"file": ("ncrp_batch.csv", csv_content, "text/csv")},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["total_rows"] == 4
    assert data["imported_rows"] == 1
    assert data["duplicate_rows"] == 1
    assert data["invalid_rows"] == 2
    assert len(data["invalid_row_details"]) == 2
    assert (upload_dir / data["stored_filename"]).exists()


def test_xlsx_upload_and_validation_errors(test_client):
    client, _, upload_dir = test_client

    # Build a valid XLSX workbook in memory
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Acknowledgement Number", "District", "Fraud Type", "Amount Lost"])
    ws.append(["ACK-XLSX-2001", "Vellore", "QR Code Fraud", "42000"])
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)

    res = client.post(
        "/api/v1/complaints/upload",
        files={
            "file": (
                "vellore_cases.xlsx",
                buf.read(),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert res.status_code == 201
    assert res.json()["imported_rows"] == 1
    assert (upload_dir / res.json()["stored_filename"]).exists()

    # Unsupported extension
    bad_ext = client.post(
        "/api/v1/complaints/upload",
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
    )
    assert bad_ext.status_code == 400

    # Fake XLSX signature
    bad_sig = client.post(
        "/api/v1/complaints/upload",
        files={
            "file": (
                "fake.xlsx",
                b"not-a-zip",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert bad_sig.status_code == 400

    # Missing required columns
    missing_cols = client.post(
        "/api/v1/complaints/upload",
        files={"file": ("bad_headers.csv", b"ColA,ColB\n1,2\n", "text/csv")},
    )
    assert missing_cols.status_code == 422

    # Error handling 404
    not_found = client.get("/api/v1/complaints/CMP-DOES-NOT-EXIST")
    assert not_found.status_code == 404
    assert not_found.json()["error"]["code"] == "HTTP_404"
