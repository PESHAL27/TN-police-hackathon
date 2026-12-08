from typing import Optional
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.domain import Complaint, InvestigationCase
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import ComplaintCreate, InvestigationCaseCreate
from app.services.audit_service import record_audit_event
from app.utils.masking import mask_phone, mask_upi


def create_single_complaint(
    db: Session, payload: ComplaintCreate, actor_context: dict, ip_address: Optional[str] = None
) -> Complaint:
    repo = CyberPatrolRepository(db)
    existing = repo.get_complaint_by_ack(payload.ncrp_ack_no.strip())
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Complaint with NCRP acknowledgement '{payload.ncrp_ack_no}' already exists ({existing.complaint_code}).",
        )

    complaint = Complaint(
        complaint_code=repo.next_complaint_code(),
        ncrp_ack_no=payload.ncrp_ack_no.strip(),
        district=payload.district.strip(),
        category=payload.category.strip(),
        channel=payload.channel.strip(),
        loss_amount_inr=payload.loss_amount_inr,
        summary=payload.summary.strip(),
        victim_reference=payload.victim_reference.strip(),
        masked_contact=mask_phone(payload.contact_info),
        suspect_domain=payload.suspect_domain.strip() if payload.suspect_domain else None,
        suspect_upi=mask_upi(payload.suspect_upi) if payload.suspect_upi else None,
        priority=payload.priority.strip(),
        triage_status="Stored in Database (Awaiting Triage)",
    )
    repo.create_complaint(complaint)
    record_audit_event(
        db=db,
        actor_context=actor_context,
        action="CREATE_COMPLAINT",
        resource_type="complaint",
        resource_id=complaint.complaint_code,
        detail=f"Registered complaint {complaint.ncrp_ack_no} ({complaint.district})",
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(complaint)
    return complaint


def create_investigation_case(
    db: Session,
    payload: InvestigationCaseCreate,
    actor_context: dict,
    ip_address: Optional[str] = None,
) -> InvestigationCase:
    repo = CyberPatrolRepository(db)
    case_obj = InvestigationCase(
        case_code=repo.next_case_code(),
        ncrp_ref=payload.ncrp_ref.strip(),
        title=payload.title.strip(),
        category=payload.category.strip(),
        district=payload.district.strip(),
        risk_score=payload.risk_score,
        risk_level=payload.risk_level.strip(),
        case_status=payload.case_status.strip(),
        summary=payload.summary.strip(),
    )
    repo.create_investigation(case_obj)
    record_audit_event(
        db=db,
        actor_context=actor_context,
        action="CREATE_INVESTIGATION",
        resource_type="investigation_case",
        resource_id=case_obj.case_code,
        detail=f"Created case {case_obj.case_code} ({case_obj.district})",
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(case_obj)
    return case_obj
