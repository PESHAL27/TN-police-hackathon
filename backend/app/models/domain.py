import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, utc_now


class OfficerAccount(Base, TimestampMixin):
    """11. Officer Accounts (RBAC-ready personnel records)."""

    __tablename__ = "officer_accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    officer_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    badge_number: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(80), nullable=False)
    unit: Mapped[str] = mapped_column(String(160), nullable=False)
    masked_email: Mapped[str] = mapped_column(String(160), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    assigned_cases: Mapped[List["InvestigationCase"]] = relationship(
        back_populates="assigned_officer"
    )
    audit_logs: Mapped[List["AuditLog"]] = relationship(back_populates="actor")


class ComplaintImportBatch(Base, TimestampMixin):
    """Import metadata & preserved file reference for CSV/XLSX dataset uploads."""

    __tablename__ = "complaint_import_batches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    batch_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_extension: Mapped[str] = mapped_column(String(16), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    total_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    imported_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicate_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    invalid_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    uploaded_by_badge: Mapped[str] = mapped_column(String(40), nullable=False)

    complaints: Mapped[List["Complaint"]] = relationship(back_populates="source_batch")


class InvestigationCase(Base, TimestampMixin):
    """2. Investigation Cases."""

    __tablename__ = "investigation_cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    ncrp_ref: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    district: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), default="Low", nullable=False)
    case_status: Mapped[str] = mapped_column(String(48), default="Active Investigation", nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    assigned_officer_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("officer_accounts.id", ondelete="SET NULL"), nullable=True
    )
    sla_due_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    assigned_officer: Mapped[Optional["OfficerAccount"]] = relationship(
        back_populates="assigned_cases"
    )
    complaints: Mapped[List["Complaint"]] = relationship(back_populates="case")
    indicators: Mapped[List["ExtractedIndicator"]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )
    websites: Mapped[List["Website"]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )
    payment_identifiers: Mapped[List["PaymentIdentifier"]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )
    threat_records: Mapped[List["ThreatIntelligenceRecord"]] = relationship(back_populates="case")
    evidence_records: Mapped[List["InvestigationEvidence"]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )
    risk_assessments: Mapped[List["RiskAssessment"]] = relationship(
        back_populates="case", cascade="all, delete-orphan"
    )
    agent_logs: Mapped[List["AIAgentExecutionLog"]] = relationship(back_populates="case")
    reports: Mapped[List["InvestigationReport"]] = relationship(back_populates="case")


class Complaint(Base, TimestampMixin):
    """1. Complaints (no unnecessary PII stored; masked references only)."""

    __tablename__ = "complaints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    complaint_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    ncrp_ack_no: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    district: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(64), default="NCRP Portal", nullable=False)
    loss_amount_inr: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    victim_reference: Mapped[str] = mapped_column(String(80), default="Masked Reference", nullable=False)
    masked_contact: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    suspect_domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    suspect_upi: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    priority: Mapped[str] = mapped_column(String(24), default="Medium", nullable=False)
    triage_status: Mapped[str] = mapped_column(String(80), default="Queued for Review", nullable=False)

    source_batch_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("complaint_import_batches.id", ondelete="SET NULL"), nullable=True
    )
    case_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="SET NULL"), nullable=True
    )

    source_batch: Mapped[Optional["ComplaintImportBatch"]] = relationship(back_populates="complaints")
    case: Mapped[Optional["InvestigationCase"]] = relationship(back_populates="complaints")
    indicators: Mapped[List["ExtractedIndicator"]] = relationship(back_populates="complaint")


class ExtractedIndicator(Base, TimestampMixin):
    """3. Extracted Indicators (IOCs)."""

    __tablename__ = "extracted_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    indicator_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="CASCADE"), nullable=False
    )
    complaint_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("complaints.id", ondelete="SET NULL"), nullable=True
    )
    indicator_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    indicator_value: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    relationship_note: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    confidence_label: Mapped[str] = mapped_column(String(32), default="Pending Verification", nullable=False)
    extraction_method: Mapped[str] = mapped_column(String(64), default="manual_or_seed", nullable=False)
    source_context: Mapped[str] = mapped_column(String(300), default="", nullable=False)
    normalized_hash: Mapped[str] = mapped_column(String(64), default="", nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(40), default="Flagged", nullable=False)

    case: Mapped["InvestigationCase"] = relationship(back_populates="indicators")
    complaint: Mapped[Optional["Complaint"]] = relationship(back_populates="indicators")


class Website(Base, TimestampMixin):
    """4. Websites."""

    __tablename__ = "websites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="CASCADE"), nullable=False
    )
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    url_defanged: Mapped[str] = mapped_column(String(512), nullable=False)
    hosting_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    asn: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    registrar: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    nameservers: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    ssl_issuer: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    http_status: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    reputation: Mapped[str] = mapped_column(String(120), default="Unverified", nullable=False)
    verdict: Mapped[str] = mapped_column(String(40), default="Under Review", nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    case: Mapped["InvestigationCase"] = relationship(back_populates="websites")


class PaymentIdentifier(Base, TimestampMixin):
    """5. Payment Identifiers."""

    __tablename__ = "payment_identifiers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="CASCADE"), nullable=False
    )
    identifier_type: Mapped[str] = mapped_column(String(48), nullable=False)
    masked_identifier: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    bank_ifsc: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    psp_provider: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    linked_complaints_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    estimated_inflow_inr: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    freeze_status: Mapped[str] = mapped_column(String(64), default="Pending Review", nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    case: Mapped["InvestigationCase"] = relationship(back_populates="payment_identifiers")


class ThreatIntelligenceRecord(Base, TimestampMixin):
    """6. Threat Intelligence Records."""

    __tablename__ = "threat_intelligence_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    record_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    case_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="SET NULL"), nullable=True
    )
    threat_category: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    indicator: Mapped[str] = mapped_column(String(255), nullable=False)
    blacklist_hits: Mapped[str] = mapped_column(String(120), default="0 / 0", nullable=False)
    source_feed: Mapped[str] = mapped_column(String(120), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    case: Mapped[Optional["InvestigationCase"]] = relationship(back_populates="threat_records")


class InvestigationEvidence(Base, TimestampMixin):
    """7. Investigation Evidence."""

    __tablename__ = "investigation_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    evidence_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="CASCADE"), nullable=False
    )
    artifact_name: Mapped[str] = mapped_column(String(255), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(80), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_path: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    collected_by: Mapped[str] = mapped_column(String(120), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    case: Mapped["InvestigationCase"] = relationship(back_populates="evidence_records")


class RiskAssessment(Base, TimestampMixin):
    """8. Risk Assessments."""

    __tablename__ = "risk_assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="CASCADE"), nullable=False
    )
    overall_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False)
    domain_signal_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    payment_signal_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    threat_feed_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)
    assessed_by: Mapped[str] = mapped_column(String(120), nullable=False)

    case: Mapped["InvestigationCase"] = relationship(back_populates="risk_assessments")


class AIAgentExecutionLog(Base, TimestampMixin):
    """9. AI Agent Execution Logs (records standby/stored execution telemetry; no simulated execution)."""

    __tablename__ = "ai_agent_execution_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    log_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(32), default="agent-unknown", nullable=False)
    agent_name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    complaint_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("complaints.id", ondelete="SET NULL"), nullable=True
    )
    case_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="SET NULL"), nullable=True
    )
    execution_mode: Mapped[str] = mapped_column(String(48), default="standby", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="Idle", nullable=False)
    current_task: Mapped[str] = mapped_column(String(255), nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    error_detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    workflow_trace_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    case: Mapped[Optional["InvestigationCase"]] = relationship(back_populates="agent_logs")

    @property
    def workflow_trace(self) -> List[Dict[str, Any]]:
        try:
            return json.loads(self.workflow_trace_json or "[]")
        except Exception:
            return []


class InvestigationReport(Base, TimestampMixin):
    """10. Investigation Reports."""

    __tablename__ = "investigation_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    report_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    case_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    report_category: Mapped[str] = mapped_column(String(80), nullable=False)
    district: Mapped[str] = mapped_column(String(80), nullable=False)
    generated_by: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(64), default="Ready", nullable=False)
    summary_content: Mapped[str] = mapped_column(Text, default="", nullable=False)

    case: Mapped[Optional["InvestigationCase"]] = relationship(back_populates="reports")


class AuditLog(Base, TimestampMixin):
    """12. Audit Logs (immutable operational audit trail)."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    actor_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("officer_accounts.id", ondelete="SET NULL"), nullable=True
    )
    actor_badge: Mapped[str] = mapped_column(String(40), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(80), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(80), nullable=False)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    detail: Mapped[str] = mapped_column(Text, default="", nullable=False)

    actor: Mapped[Optional["OfficerAccount"]] = relationship(back_populates="audit_logs")


class ComplaintAnalysisResult(Base, TimestampMixin):
    """Structured intelligence output persisted by the Complaint Intelligence Agent."""

    __tablename__ = "complaint_analysis_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    analysis_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    complaint_id: Mapped[int] = mapped_column(
        ForeignKey("complaints.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    case_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="SET NULL"), nullable=True
    )
    risk_assessment_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("risk_assessments.id", ondelete="SET NULL"), nullable=True
    )
    input_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    processing_mode: Mapped[str] = mapped_column(String(48), nullable=False)
    predicted_category: Mapped[str] = mapped_column(String(80), nullable=False)
    classification_confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    rule_match_strength: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    rule_strength_label: Mapped[str] = mapped_column(String(80), default="Unmatched", nullable=False)
    is_calibrated_confidence: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    classification_method: Mapped[str] = mapped_column(String(80), nullable=False)
    classification_explanation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    classification_evidence_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    fraud_patterns_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    missing_information_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    risk_factors_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    preliminary_risk_level: Mapped[str] = mapped_column(String(24), nullable=False)
    preliminary_risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    intelligence_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    orchestrator_handoff_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    workflow_trace_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    last_execution_log_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("ai_agent_execution_logs.id", ondelete="SET NULL"), nullable=True
    )


class ThreatIntelligenceAnalysis(Base, TimestampMixin):
    """Persisted run snapshot of the Threat Intelligence Agent (correlations, network, trace)."""

    __tablename__ = "threat_intelligence_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    analysis_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    input_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    processing_mode: Mapped[str] = mapped_column(String(48), nullable=False)
    total_complaints_analyzed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_indicators_normalized: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    normalized_indicators_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    correlation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    preliminary_threat_level: Mapped[str] = mapped_column(String(24), default="Low", nullable=False)
    overall_risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    correlations_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    network_nodes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    network_edges_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    fraud_patterns_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    risk_assessment_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    orchestrator_handoff_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    workflow_trace_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    execution_log_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("ai_agent_execution_logs.id", ondelete="SET NULL"), nullable=True
    )

    findings: Mapped[List["ThreatIntelligenceFinding"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )


class ThreatIntelligenceFinding(Base, TimestampMixin):
    """Individual explainable findings produced by Threat Intelligence Agent."""

    __tablename__ = "threat_intelligence_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    finding_id: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("threat_intelligence_analyses.id", ondelete="CASCADE"), nullable=False
    )
    threat_record_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("threat_intelligence_records.id", ondelete="SET NULL"), nullable=True
    )
    finding_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    related_complaints_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_cases_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_indicators_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    supporting_evidence_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    preliminary_risk_level: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    detection_method: Mapped[str] = mapped_column(String(80), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(120), nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, default="", nullable=False)

    analysis: Mapped["ThreatIntelligenceAnalysis"] = relationship(back_populates="findings")


class WebsiteInvestigationAnalysis(Base, TimestampMixin):
    """Persisted run snapshot of the Website Investigation Agent."""

    __tablename__ = "website_investigation_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    analysis_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    input_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    processing_mode: Mapped[str] = mapped_column(String(48), nullable=False)
    total_complaints_analyzed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_websites_normalized: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unique_domains_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    correlation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    preliminary_risk_level: Mapped[str] = mapped_column(String(24), default="Low", nullable=False)
    overall_risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    normalized_websites_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    investigated_domains_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    passive_intel_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    patterns_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    correlations_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    risk_assessment_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    orchestrator_handoff_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    workflow_trace_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    execution_log_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("ai_agent_execution_logs.id", ondelete="SET NULL"), nullable=True
    )

    findings: Mapped[List["WebsiteInvestigationFinding"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )


class WebsiteInvestigationFinding(Base, TimestampMixin):
    """Structured explainable findings produced by the Website Investigation Agent."""

    __tablename__ = "website_investigation_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    finding_id: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("website_investigation_analyses.id", ondelete="CASCADE"), nullable=False
    )
    website_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("websites.id", ondelete="SET NULL"), nullable=True
    )
    finding_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(48), nullable=False)
    related_complaints_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_cases_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_indicators_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    supporting_evidence_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    preliminary_risk_level: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_explanation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    detection_method: Mapped[str] = mapped_column(String(80), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(120), nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, default="", nullable=False)

    analysis: Mapped["WebsiteInvestigationAnalysis"] = relationship(back_populates="findings")


class PaymentIntelligenceAnalysis(Base, TimestampMixin):
    """Persisted run snapshot of the Payment Intelligence & Risk Agent."""

    __tablename__ = "payment_intelligence_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    analysis_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    input_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    processing_mode: Mapped[str] = mapped_column(String(48), nullable=False)
    total_complaints_analyzed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_identifiers_normalized: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    correlation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_linked_loss_inr: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    preliminary_risk_level: Mapped[str] = mapped_column(String(24), default="Low", nullable=False)
    overall_risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    normalized_payments_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    passive_intel_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    correlations_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    fraud_patterns_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    risk_assessment_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    orchestrator_handoff_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    workflow_trace_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    execution_log_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("ai_agent_execution_logs.id", ondelete="SET NULL"), nullable=True
    )

    findings: Mapped[List["PaymentIntelligenceFinding"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )


class PaymentIntelligenceFinding(Base, TimestampMixin):
    """Structured explainable findings produced by Payment Intelligence & Risk Agent."""

    __tablename__ = "payment_intelligence_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    finding_id: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("payment_intelligence_analyses.id", ondelete="CASCADE"), nullable=False
    )
    payment_identifier_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("payment_identifiers.id", ondelete="SET NULL"), nullable=True
    )
    finding_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    evidence_type: Mapped[str] = mapped_column(String(48), nullable=False)
    identifier_type: Mapped[str] = mapped_column(String(48), nullable=False)
    masked_identifier: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    related_complaints_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_cases_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_indicators_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    supporting_evidence_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    total_reported_loss_inr: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    preliminary_risk_level: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_explanation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    detection_method: Mapped[str] = mapped_column(String(80), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(120), nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, default="", nullable=False)

    analysis: Mapped["PaymentIntelligenceAnalysis"] = relationship(back_populates="findings")


class ClassificationReportAnalysis(Base, TimestampMixin):
    """Persisted dossier analysis snapshot produced by the Classification & Reporting Agent."""

    __tablename__ = "classification_report_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    analysis_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    report_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    case_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="SET NULL"), nullable=True
    )
    input_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    processing_mode: Mapped[str] = mapped_column(String(48), nullable=False)
    report_category: Mapped[str] = mapped_column(String(80), nullable=False)
    overall_classification: Mapped[str] = mapped_column(String(120), nullable=False)
    preliminary_risk_level: Mapped[str] = mapped_column(String(24), default="Low", nullable=False)
    overall_risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    consolidated_findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    confirmed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    exact_match_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    heuristic_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unverified_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    contradictions_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unresolved_gaps_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source_analyses_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    evidence_availability_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    gaps_and_contradictions_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    timeline_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    risk_synthesis_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    structured_report_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    markdown_content: Mapped[str] = mapped_column(Text, default="", nullable=False)
    orchestrator_handoff_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    workflow_trace_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    execution_log_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("ai_agent_execution_logs.id", ondelete="SET NULL"), nullable=True
    )

    items: Mapped[List["ClassificationConsolidatedItem"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan"
    )


class ClassificationConsolidatedItem(Base, TimestampMixin):
    """Normalized queryable consolidated finding with full cross-agent provenance."""

    __tablename__ = "classification_consolidated_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    item_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("classification_report_analyses.id", ondelete="CASCADE"), nullable=False
    )
    source_agent: Mapped[str] = mapped_column(String(120), nullable=False)
    source_finding_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    evidence_tier: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    confidence_label: Mapped[str] = mapped_column(String(80), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(120), nullable=False)
    factual_verification_status: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    related_complaints_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_cases_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    masked_indicators_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    provenance_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    specialist_differences_json: Mapped[str] = mapped_column(Text, default="null", nullable=False)

    analysis: Mapped["ClassificationReportAnalysis"] = relationship(back_populates="items")


class OrchestrationRun(Base, TimestampMixin):
    """Persisted multi-agent orchestration run controlled by Chief Intelligence Orchestrator."""

    __tablename__ = "orchestration_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    run_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    idempotency_key: Mapped[Optional[str]] = mapped_column(String(120), nullable=True, index=True)
    input_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    lifecycle_status: Mapped[str] = mapped_column(String(32), default="received", nullable=False, index=True)
    processing_mode: Mapped[str] = mapped_column(String(48), nullable=False)
    requested_strategy: Mapped[str] = mapped_column(String(32), default="sequential", nullable=False)
    effective_strategy: Mapped[str] = mapped_column(String(32), default="sequential", nullable=False)
    strategy_fallback_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    scope_type: Mapped[str] = mapped_column(String(32), default="full_corpus", nullable=False)
    case_codes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    complaint_codes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    execution_plan_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    specialist_outcomes_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    final_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    officer_handoff_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    workflow_trace_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    final_report_code: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    final_classification: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    preliminary_risk_level: Mapped[Optional[str]] = mapped_column(String(24), nullable=True)
    overall_risk_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    execution_log_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("ai_agent_execution_logs.id", ondelete="SET NULL"), nullable=True
    )
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    steps: Mapped[List["OrchestrationStepLog"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class OrchestrationStepLog(Base, TimestampMixin):
    """Per-specialist execution telemetry and provenance recorded during an orchestration run."""

    __tablename__ = "orchestration_step_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    run_id: Mapped[int] = mapped_column(
        ForeignKey("orchestration_runs.id", ondelete="CASCADE"), nullable=False
    )
    step_order: Mapped[int] = mapped_column(Integer, nullable=False)
    stage_name: Mapped[str] = mapped_column(String(48), nullable=False)
    agent_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    selection_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    input_scope_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    output_reference: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    specialist_log_code: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_retries: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    error_detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    run: Mapped["OrchestrationRun"] = relationship(back_populates="steps")


class WebsiteInspection(Base, TimestampMixin):
    """Controlled webpage inspection, screenshot capture, domain intel, and classification record."""

    __tablename__ = "website_inspections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    inspection_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    analysis_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("website_investigation_analyses.id", ondelete="SET NULL"), nullable=True, index=True
    )
    website_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("websites.id", ondelete="SET NULL"), nullable=True, index=True
    )
    complaint_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("complaints.id", ondelete="SET NULL"), nullable=True, index=True
    )
    case_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="SET NULL"), nullable=True, index=True
    )
    evidence_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("investigation_evidence.id", ondelete="SET NULL"), nullable=True
    )
    canonical_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    original_url_defanged: Mapped[str] = mapped_column(String(512), nullable=False)
    final_url_defanged: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    inspection_status: Mapped[str] = mapped_column(String(48), default="pending", nullable=False, index=True)
    http_status_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    page_title: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    redirect_chain_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    extracted_metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    dom_signals_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    domain_intel_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    blacklist_results_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    payment_modes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    classification_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    risk_breakdown_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    screenshot_evidence_code: Mapped[Optional[str]] = mapped_column(String(40), nullable=True, index=True)
    screenshot_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    screenshot_status: Mapped[str] = mapped_column(String(48), default="not_attempted", nullable=False)
    error_detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    inspected_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class PaymentEvidenceRecord(Base, TimestampMixin):
    """Traceable provenance record linking Agent 5 payment observations to complaints & Agent 4 inspections."""

    __tablename__ = "payment_evidence_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    evidence_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("payment_intelligence_analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    payment_identifier_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("payment_identifiers.id", ondelete="SET NULL"), nullable=True
    )
    complaint_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("complaints.id", ondelete="SET NULL"), nullable=True, index=True
    )
    case_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="SET NULL"), nullable=True, index=True
    )
    website_inspection_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("website_inspections.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    evidence_tier: Mapped[str] = mapped_column(String(32), default="Observed", nullable=False)
    payment_mode: Mapped[str] = mapped_column(String(80), nullable=False)
    identifier_type: Mapped[str] = mapped_column(String(48), nullable=False)
    masked_identifier: Mapped[str] = mapped_column(String(255), nullable=False)
    normalized_hash: Mapped[str] = mapped_column(String(64), default="", nullable=False, index=True)
    gateway_domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    source_url_defanged: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    screenshot_evidence_code: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    extracted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)


class PaymentOfficerReview(Base, TimestampMixin):
    """Officer verification decision preserving original AI payment finding separately."""

    __tablename__ = "payment_officer_reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    review_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    finding_db_id: Mapped[int] = mapped_column(
        ForeignKey("payment_intelligence_findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    analysis_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    finding_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    decision: Mapped[str] = mapped_column(String(48), nullable=False)  # accept, reject, modify, requires_further_examination, benign_false_positive
    verification_status: Mapped[str] = mapped_column(String(64), nullable=False)
    original_finding_snapshot_json: Mapped[str] = mapped_column(Text, nullable=False)
    modified_risk_level: Mapped[Optional[str]] = mapped_column(String(24), nullable=True)
    modified_classification: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    officer_remarks: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reviewer_badge: Mapped[str] = mapped_column(String(64), nullable=False)
    reviewer_role: Mapped[str] = mapped_column(String(80), nullable=False)
    reviewed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)




