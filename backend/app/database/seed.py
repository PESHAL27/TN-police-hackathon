from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.domain import (
    AIAgentExecutionLog,
    Complaint,
    ExtractedIndicator,
    InvestigationCase,
    InvestigationEvidence,
    InvestigationReport,
    OfficerAccount,
    PaymentIdentifier,
    RiskAssessment,
    ThreatIntelligenceRecord,
    Website,
)


def seed_initial_database(db: Session) -> None:
    """
    Populate initial masked sample records only if the database is empty.
    Agents are logged strictly as Standby/Idle — no fake AI execution is simulated.
    """
    existing_officers = db.scalar(select(OfficerAccount.id).limit(1))
    if existing_officers is not None:
        return

    officer_kumar = OfficerAccount(
        officer_code="USR-01",
        full_name="Inspector Kumar",
        badge_number="TN-CCW-4092",
        role="Senior Investigating Officer",
        unit="State Cyber Cell, Chennai",
        masked_email="in***@tnpolice.demo.gov.in",
        is_active=True,
    )
    officer_priya = OfficerAccount(
        officer_code="USR-02",
        full_name="SI Priya Nair",
        badge_number="TN-CCW-4188",
        role="Case Investigator",
        unit="Coimbatore Cyber Crime",
        masked_email="si***@tnpolice.demo.gov.in",
        is_active=True,
    )
    db.add_all([officer_kumar, officer_priya])
    db.flush()

    case_1 = InvestigationCase(
        case_code="CPI-2026-1047",
        ncrp_ref="NCRP-TN-2026-88421",
        title="Loan App Scam — Chennai Cluster",
        category="Loan App Scams",
        district="Chennai",
        risk_score=92,
        risk_level="High",
        case_status="Active Investigation",
        summary="Sample masked record: SMS lending lure leading to fake NBFC portal and UPI transfers.",
        assigned_officer_id=officer_kumar.id,
    )
    case_2 = InvestigationCase(
        case_code="CPI-2026-1046",
        ncrp_ref="NCRP-TN-2026-88390",
        title="Utility KYC Phishing — Coimbatore",
        category="OTP Fraud",
        district="Coimbatore",
        risk_score=78,
        risk_level="Medium",
        case_status="Awaiting Review",
        summary="Sample masked record: Electricity board KYC suspension phishing portal.",
        assigned_officer_id=officer_priya.id,
    )
    db.add_all([case_1, case_2])
    db.flush()

    db.add_all(
        [
            Complaint(
                complaint_code="CMP-90412",
                ncrp_ack_no="32904260011842",
                district="Chennai",
                category="Loan App Scams",
                channel="NCRP Portal",
                loss_amount_inr=485000.0,
                summary="Sample masked complaint linked to instant-loan-tn[.]in.",
                victim_reference="V-8842 (Masked)",
                masked_contact="+9198400***12",
                suspect_domain="instant-loan-tn[.]in",
                suspect_upi="fas***@ybl",
                priority="High",
                triage_status="Linked to CPI-2026-1047",
                case_id=case_1.id,
            ),
            Complaint(
                complaint_code="CMP-90411",
                ncrp_ack_no="32904260011819",
                district="Coimbatore",
                category="OTP Fraud",
                channel="1930 Helpline",
                loss_amount_inr=142000.0,
                summary="Sample masked complaint linked to tneb-kyc-update[.]com.",
                victim_reference="V-8839 (Masked)",
                masked_contact="+9197890***44",
                suspect_domain="tneb-kyc-update[.]com",
                suspect_upi="bil***@okaxis",
                priority="Medium",
                triage_status="Linked to CPI-2026-1046",
                case_id=case_2.id,
            ),
        ]
    )

    db.add_all(
        [
            ExtractedIndicator(
                indicator_code="IND-101",
                case_id=case_1.id,
                indicator_type="Domain",
                indicator_value="instant-loan-tn[.]in",
                relationship_note="Linked to Chennai cluster",
                confidence_label="Demo Record",
                status="Blacklisted",
            ),
            ExtractedIndicator(
                indicator_code="IND-102",
                case_id=case_1.id,
                indicator_type="UPI ID",
                indicator_value="fas***@ybl",
                relationship_note="Repeated payment identifier",
                confidence_label="Demo Record",
                status="Flagged",
            ),
        ]
    )

    db.add(
        Website(
            case_id=case_1.id,
            domain="instant-loan-tn[.]in",
            url_defanged="https://instant-loan-tn[.]in/apply",
            hosting_ip="104.21.48.192",
            asn="AS13335",
            registrar="Namecheap, Inc.",
            nameservers="ns1.cloudflare.com",
            ssl_issuer="Let's Encrypt E5",
            http_status="200 OK (Sample)",
            reputation="Flagged in Demo Schema",
            verdict="Malicious",
            risk_score=92,
        )
    )

    db.add(
        PaymentIdentifier(
            case_id=case_1.id,
            identifier_type="UPI ID",
            masked_identifier="fas***@ybl",
            bank_ifsc="YESB0000412 / ****8914",
            psp_provider="Yes Bank / PhonePe",
            linked_complaints_count=14,
            estimated_inflow_inr=1845000.0,
            freeze_status="Lien Marked (Sample)",
            risk_score=94,
        )
    )

    db.add(
        ThreatIntelligenceRecord(
            record_code="THR-401",
            case_id=case_1.id,
            threat_category="Fake Loan Applications",
            severity="Critical",
            indicator="instant-loan-tn[.]in",
            blacklist_hits="4 / 6 Feeds (Sample)",
            source_feed="NCRP / CERT-In Schema",
            summary="Sample threat intelligence record awaiting live feed integration.",
        )
    )

    db.add(
        InvestigationEvidence(
            evidence_code="EVD-4410",
            case_id=case_1.id,
            artifact_name="instant-loan-tn_capture_sample.html",
            artifact_type="Web Snapshot",
            sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            collected_by="Officer Upload (Sample)",
        )
    )

    db.add(
        RiskAssessment(
            case_id=case_1.id,
            overall_score=92,
            risk_level="High",
            domain_signal_score=90,
            payment_signal_score=94,
            threat_feed_score=92,
            rationale="Sample baseline risk assessment record.",
            assessed_by="Risk Scoring Schema v1",
        )
    )

    db.add_all(
        [
            AIAgentExecutionLog(
                log_code="LOG-001",
                agent_id="agent-1",
                agent_name="Chief Intelligence Orchestrator",
                case_id=case_1.id,
                execution_mode="standby",
                status="Idle",
                current_task="Awaiting LangGraph workflow activation",
                duration_ms=0,
                message="Agent interface registered in standby mode.",
            ),
            AIAgentExecutionLog(
                log_code="LOG-002",
                agent_id="agent-2",
                agent_name="Complaint Intelligence",
                case_id=case_1.id,
                execution_mode="deterministic_baseline",
                status="Idle",
                current_task="Ready to analyze complaints (deterministic baseline mode)",
                duration_ms=0,
                message="Complaint Intelligence Agent initialized in deterministic baseline mode.",
            ),
        ]
    )

    db.add_all(
        [
            InvestigationReport(
                report_code="RPT-2026-091",
                case_id=case_1.id,
                title="Investigation Dossier — Loan App Scam Cluster (CPI-2026-1047)",
                report_category="Investigation Report",
                district="Chennai",
                generated_by="System Template (Sample)",
                status="Ready",
                summary_content="Initial database-backed sample dossier.",
            ),
            InvestigationReport(
                report_code="RPT-2026-084",
                case_id=case_2.id,
                title="DRAFT Section 79(3)(b) IT Act Notice — tneb-kyc-update[.]com",
                report_category="Draft Legal Notice",
                district="Coimbatore",
                generated_by="Inspector Kumar (Draft)",
                status="Requires Officer Verification",
                summary_content="Draft intermediary notice requiring authorised human review.",
            ),
        ]
    )

    db.commit()
