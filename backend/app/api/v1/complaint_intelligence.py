from typing import Optional
from fastapi import APIRouter, Body, Depends, Request
from sqlalchemy.orm import Session

from app.core.security import get_actor_context
from app.database.session import get_db
from app.schemas.api_schemas import (
    ComplaintAnalyzeRequest,
    ComplaintIntelligenceResultResponse,
    ComplaintIntelligenceStatusResponse,
)
from app.services.complaint_intelligence_service import (
    analyze_complaint_by_id,
    get_complaint_intelligence_result,
    get_complaint_intelligence_status,
)

router = APIRouter(prefix="/agents/complaint-intelligence", tags=["Complaint Intelligence Agent"])


@router.post("/analyze/{complaint_id}", response_model=ComplaintIntelligenceResultResponse)
def analyze_complaint(
    complaint_id: str,
    request: Request,
    payload: Optional[ComplaintAnalyzeRequest] = Body(default=None),
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> ComplaintIntelligenceResultResponse:
    force = bool(payload.force_reanalyze) if payload else False
    client_ip = request.client.host if request.client else None
    return analyze_complaint_by_id(
        db=db,
        complaint_identifier=complaint_id,
        force_reanalyze=force,
        actor_context=actor,
        ip_address=client_ip,
    )


@router.get("/results/{complaint_id}", response_model=ComplaintIntelligenceResultResponse)
def get_analysis_results(
    complaint_id: str, db: Session = Depends(get_db)
) -> ComplaintIntelligenceResultResponse:
    return get_complaint_intelligence_result(db=db, complaint_identifier=complaint_id)


@router.get("/status", response_model=ComplaintIntelligenceStatusResponse)
def get_agent_status(db: Session = Depends(get_db)) -> ComplaintIntelligenceStatusResponse:
    return get_complaint_intelligence_status(db=db)
