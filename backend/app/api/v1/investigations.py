from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.security import get_actor_context
from app.database.session import get_db
from app.repositories.base_repo import CyberPatrolRepository
from app.schemas.api_schemas import (
    InvestigationCaseCreate,
    InvestigationCaseDetailResponse,
    InvestigationCaseResponse,
)
from app.services.complaint_service import create_investigation_case

router = APIRouter(prefix="/investigations", tags=["Investigations"])


@router.get("", response_model=List[InvestigationCaseResponse])
def list_investigations(
    district: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> List[InvestigationCaseResponse]:
    repo = CyberPatrolRepository(db)
    return repo.list_investigations(
        district=district,
        risk_level=risk_level,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/{case_id}", response_model=InvestigationCaseDetailResponse)
def get_investigation(case_id: str, db: Session = Depends(get_db)) -> InvestigationCaseDetailResponse:
    repo = CyberPatrolRepository(db)
    case_obj = repo.get_investigation(case_id)
    if not case_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation case '{case_id}' not found.",
        )
    return InvestigationCaseDetailResponse(
        id=case_obj.id,
        case_code=case_obj.case_code,
        ncrp_ref=case_obj.ncrp_ref,
        title=case_obj.title,
        category=case_obj.category,
        district=case_obj.district,
        risk_score=case_obj.risk_score,
        risk_level=case_obj.risk_level,
        case_status=case_obj.case_status,
        summary=case_obj.summary,
        created_at=case_obj.created_at,
        updated_at=case_obj.updated_at,
        complaints=case_obj.complaints,
        indicators=case_obj.indicators,
        extra={
            "websites_count": len(case_obj.websites),
            "payment_identifiers_count": len(case_obj.payment_identifiers),
            "evidence_count": len(case_obj.evidence_records),
        },
    )


@router.post("", response_model=InvestigationCaseResponse, status_code=status.HTTP_201_CREATED)
def create_investigation(
    request: Request,
    payload: InvestigationCaseCreate,
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> InvestigationCaseResponse:
    client_ip = request.client.host if request.client else None
    return create_investigation_case(db=db, payload=payload, actor_context=actor, ip_address=client_ip)
