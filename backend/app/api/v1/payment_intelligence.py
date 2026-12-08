from typing import List, Optional

from fastapi import APIRouter, Body, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.security import (
    get_actor_context,
    require_payment_evidence_access,
    require_payment_officer_review_access,
)
from app.database.session import get_db
from app.schemas.api_schemas import (
    PaginatedPaymentCorrelationsResponse,
    PaginatedPaymentEvidenceResponse,
    PaginatedPaymentFindingsResponse,
    PaginatedPaymentResultsResponse,
    PaymentAnalyzeRequest,
    PaymentIntelligenceResultResponse,
    PaymentIntelligenceStatusResponse,
    PaymentOfficerReviewRequest,
    PaymentOfficerReviewResponse,
)
from app.services.payment_intelligence_service import (
    get_payment_correlations,
    get_payment_finding_reviews,
    get_payment_findings,
    get_payment_intelligence_status,
    get_payment_results,
    get_payment_results_for_complaint,
    list_payment_evidence,
    review_payment_finding,
    run_payment_intelligence_analysis,
)

router = APIRouter(prefix="/agents/payment-intelligence", tags=["Payment Intelligence & Risk Agent"])


@router.post("/analyze", response_model=PaymentIntelligenceResultResponse)
def analyze_payment_intelligence(
    request: Request,
    payload: Optional[PaymentAnalyzeRequest] = Body(default=None),
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> PaymentIntelligenceResultResponse:
    client_ip = request.client.host if request.client else None
    direct_items = (
        [{"identifier_type": p.identifier_type, "value": p.value} for p in payload.payment_identifiers]
        if payload and payload.payment_identifiers
        else None
    )
    return run_payment_intelligence_analysis(
        db=db,
        complaint_ids=payload.complaint_ids if payload else None,
        case_ids=payload.case_ids if payload else None,
        website_inspection_codes=payload.website_inspection_codes if payload else None,
        payment_identifiers=direct_items,
        force_reanalyze=bool(payload.force_reanalyze) if payload else False,
        actor_context=actor,
        ip_address=client_ip,
    )


@router.get("/results", response_model=PaginatedPaymentResultsResponse)
def list_payment_results(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedPaymentResultsResponse:
    return get_payment_results(db=db, limit=limit, offset=offset)


@router.get("/results/{complaint_id}", response_model=PaymentIntelligenceResultResponse)
def get_payment_result_by_complaint(
    complaint_id: str, db: Session = Depends(get_db)
) -> PaymentIntelligenceResultResponse:
    return get_payment_results_for_complaint(db=db, complaint_identifier=complaint_id)


@router.get("/correlations", response_model=PaginatedPaymentCorrelationsResponse)
def list_payment_correlations(
    analysis_code: Optional[str] = Query(default=None),
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedPaymentCorrelationsResponse:
    return get_payment_correlations(
        db=db, analysis_code=analysis_code, limit=limit, offset=offset
    )


@router.get("/findings", response_model=PaginatedPaymentFindingsResponse)
def list_payment_findings(
    analysis_code: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    finding_type: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedPaymentFindingsResponse:
    return get_payment_findings(
        db=db,
        analysis_code=analysis_code,
        risk_level=risk_level,
        finding_type=finding_type,
        limit=limit,
        offset=offset,
    )


@router.get("/status", response_model=PaymentIntelligenceStatusResponse)
def get_agent_status(db: Session = Depends(get_db)) -> PaymentIntelligenceStatusResponse:
    return get_payment_intelligence_status(db=db)


@router.get("/evidence", response_model=PaginatedPaymentEvidenceResponse)
def get_payment_evidence_records(
    analysis_code: Optional[str] = Query(default=None),
    identifier_type: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    actor: dict = Depends(require_payment_evidence_access),
) -> PaginatedPaymentEvidenceResponse:
    return list_payment_evidence(
        db=db,
        analysis_code=analysis_code,
        identifier_type=identifier_type,
        limit=limit,
        offset=offset,
    )


@router.post("/findings/{finding_code}/verify", response_model=PaymentOfficerReviewResponse)
def verify_payment_finding(
    finding_code: str,
    request: Request,
    payload: PaymentOfficerReviewRequest,
    analysis_code: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    actor: dict = Depends(require_payment_officer_review_access),
) -> PaymentOfficerReviewResponse:
    """Record investigating officer verification decision without overwriting original AI finding."""
    client_ip = request.client.host if request.client else None
    return review_payment_finding(
        db=db,
        finding_code=finding_code,
        payload=payload,
        analysis_code=analysis_code,
        actor_context=actor,
        ip_address=client_ip,
    )


@router.get("/findings/{finding_code}/reviews", response_model=List[PaymentOfficerReviewResponse])
def list_payment_finding_reviews(
    finding_code: str,
    analysis_code: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> List[PaymentOfficerReviewResponse]:
    return get_payment_finding_reviews(
        db=db, finding_code=finding_code, analysis_code=analysis_code
    )
