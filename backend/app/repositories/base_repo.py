from typing import List, Optional
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.domain import (
    AIAgentExecutionLog,
    AuditLog,
    Complaint,
    ComplaintImportBatch,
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


class CyberPatrolRepository:
    """Parameterised SQLAlchemy queries keeping route handlers clean."""

    def __init__(self, db: Session):
        self.db = db

    def get_system_counts(self) -> dict:
        return {
            "complaints": self.db.scalar(select(func.count(Complaint.id))) or 0,
            "investigation_cases": self.db.scalar(select(func.count(InvestigationCase.id))) or 0,
            "extracted_indicators": self.db.scalar(select(func.count(ExtractedIndicator.id))) or 0,
            "websites": self.db.scalar(select(func.count(Website.id))) or 0,
            "payment_identifiers": self.db.scalar(select(func.count(PaymentIdentifier.id))) or 0,
            "threat_records": self.db.scalar(select(func.count(ThreatIntelligenceRecord.id))) or 0,
            "evidence_records": self.db.scalar(select(func.count(InvestigationEvidence.id))) or 0,
            "risk_assessments": self.db.scalar(select(func.count(RiskAssessment.id))) or 0,
            "agent_logs": self.db.scalar(select(func.count(AIAgentExecutionLog.id))) or 0,
            "reports": self.db.scalar(select(func.count(InvestigationReport.id))) or 0,
            "officers": self.db.scalar(select(func.count(OfficerAccount.id))) or 0,
            "audit_logs": self.db.scalar(select(func.count(AuditLog.id))) or 0,
        }

    # --- Complaints ---
    def list_complaints(
        self,
        district: Optional[str] = None,
        priority: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Complaint]:
        stmt = select(Complaint).order_by(Complaint.id.desc())
        if district:
            stmt = stmt.where(Complaint.district == district)
        if priority:
            stmt = stmt.where(Complaint.priority == priority)
        if search:
            pattern = f"%{search.strip()}%"
            stmt = stmt.where(
                (Complaint.complaint_code.ilike(pattern))
                | (Complaint.ncrp_ack_no.ilike(pattern))
                | (Complaint.category.ilike(pattern))
                | (Complaint.district.ilike(pattern))
            )
        return list(self.db.scalars(stmt.offset(offset).limit(limit)).all())

    def get_complaint(self, complaint_identifier: str) -> Optional[Complaint]:
        if complaint_identifier.isdigit():
            found = self.db.get(Complaint, int(complaint_identifier))
            if found:
                return found
        stmt = select(Complaint).where(
            (Complaint.complaint_code == complaint_identifier)
            | (Complaint.ncrp_ack_no == complaint_identifier)
        )
        return self.db.scalar(stmt)

    def get_complaint_by_ack(self, ncrp_ack_no: str) -> Optional[Complaint]:
        return self.db.scalar(
            select(Complaint).where(Complaint.ncrp_ack_no == ncrp_ack_no)
        )

    def next_complaint_code(self) -> str:
        count = self.db.scalar(select(func.count(Complaint.id))) or 0
        return f"CMP-{90500 + count + 1}"

    def create_complaint(self, complaint: Complaint) -> Complaint:
        self.db.add(complaint)
        self.db.flush()
        return complaint

    def create_import_batch(self, batch: ComplaintImportBatch) -> ComplaintImportBatch:
        self.db.add(batch)
        self.db.flush()
        return batch

    # --- Investigations ---
    def list_investigations(
        self,
        district: Optional[str] = None,
        risk_level: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[InvestigationCase]:
        stmt = select(InvestigationCase).order_by(InvestigationCase.id.desc())
        if district:
            stmt = stmt.where(InvestigationCase.district == district)
        if risk_level:
            stmt = stmt.where(InvestigationCase.risk_level == risk_level)
        if search:
            pattern = f"%{search.strip()}%"
            stmt = stmt.where(
                (InvestigationCase.case_code.ilike(pattern))
                | (InvestigationCase.ncrp_ref.ilike(pattern))
                | (InvestigationCase.category.ilike(pattern))
                | (InvestigationCase.district.ilike(pattern))
                | (InvestigationCase.title.ilike(pattern))
            )
        return list(self.db.scalars(stmt.offset(offset).limit(limit)).all())

    def get_investigation(self, case_identifier: str) -> Optional[InvestigationCase]:
        if case_identifier.isdigit():
            found = self.db.get(InvestigationCase, int(case_identifier))
            if found:
                return found
        return self.db.scalar(
            select(InvestigationCase).where(InvestigationCase.case_code == case_identifier)
        )

    def next_case_code(self) -> str:
        count = self.db.scalar(select(func.count(InvestigationCase.id))) or 0
        return f"CPI-2026-{1100 + count + 1}"

    def create_investigation(self, case_obj: InvestigationCase) -> InvestigationCase:
        self.db.add(case_obj)
        self.db.flush()
        return case_obj

    # --- Intelligence ---
    def list_indicators(
        self, indicator_type: Optional[str] = None, search: Optional[str] = None
    ) -> List[ExtractedIndicator]:
        stmt = select(ExtractedIndicator).order_by(ExtractedIndicator.id.desc())
        if indicator_type:
            stmt = stmt.where(ExtractedIndicator.indicator_type == indicator_type)
        if search:
            pattern = f"%{search.strip()}%"
            stmt = stmt.where(
                (ExtractedIndicator.indicator_value.ilike(pattern))
                | (ExtractedIndicator.indicator_code.ilike(pattern))
            )
        return list(self.db.scalars(stmt).all())

    def list_threats(self, severity: Optional[str] = None) -> List[ThreatIntelligenceRecord]:
        stmt = select(ThreatIntelligenceRecord).order_by(ThreatIntelligenceRecord.id.desc())
        if severity:
            stmt = stmt.where(ThreatIntelligenceRecord.severity == severity)
        return list(self.db.scalars(stmt).all())

    # --- Agent Logs ---
    def list_agent_logs(self, agent_name: Optional[str] = None) -> List[AIAgentExecutionLog]:
        stmt = select(AIAgentExecutionLog).order_by(AIAgentExecutionLog.id.desc())
        if agent_name:
            stmt = stmt.where(AIAgentExecutionLog.agent_name == agent_name)
        return list(self.db.scalars(stmt).all())

    # --- Reports ---
    def list_reports(self, category: Optional[str] = None) -> List[InvestigationReport]:
        stmt = select(InvestigationReport).order_by(InvestigationReport.id.desc())
        if category:
            stmt = stmt.where(InvestigationReport.report_category == category)
        return list(self.db.scalars(stmt).all())

    def get_report(self, report_identifier: str) -> Optional[InvestigationReport]:
        if report_identifier.isdigit():
            found = self.db.get(InvestigationReport, int(report_identifier))
            if found:
                return found
        return self.db.scalar(
            select(InvestigationReport).where(InvestigationReport.report_code == report_identifier)
        )

    # --- Audit ---
    def add_audit_log(self, log: AuditLog) -> AuditLog:
        self.db.add(log)
        self.db.flush()
        return log
