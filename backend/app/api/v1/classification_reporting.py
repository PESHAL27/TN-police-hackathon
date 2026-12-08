from typing import Optional

from fastapi import APIRouter, Body, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.security import get_actor_context
from app.database.session import get_db
from app.schemas.api_schemas import (
    ClassificationReportRequest,
    ClassificationReportResultResponse,
    ClassificationReportingStatusResponse,
    PaginatedClassificationResultsResponse,
)
from app.services.classification_reporting_service import (
    generate_classification_report,
    get_classification_report_by_code,
    get_classification_reporting_status,
    get_classification_result_for_target,
    get_classification_results,
)

router = APIRouter(
    prefix="/agents/classification-reporting",
    tags=["Classification & Reporting Agent"],
)


def _run_generate(
    request: Request,
    payload: Optional[ClassificationReportRequest],
    db: Session,
    actor: dict,
) -> ClassificationReportResultResponse:
    client_ip = request.client.host if request.client else None
    return generate_classification_report(
        db=db,
        case_ids=payload.case_ids if payload else None,
        complaint_ids=payload.complaint_ids if payload else None,
        report_category=payload.report_category if payload else "Investigation Dossier",
        include_markdown=payload.include_markdown if payload else True,
        force_reanalyze=bool(payload.force_reanalyze) if payload else False,
        actor_context=actor,
        ip_address=client_ip,
    )


@router.post("/generate", response_model=ClassificationReportResultResponse)
def generate_report_endpoint(
    request: Request,
    payload: Optional[ClassificationReportRequest] = Body(default=None),
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> ClassificationReportResultResponse:
    return _run_generate(request, payload, db, actor)


@router.post("/analyze", response_model=ClassificationReportResultResponse)
def analyze_report_alias(
    request: Request,
    payload: Optional[ClassificationReportRequest] = Body(default=None),
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> ClassificationReportResultResponse:
    return _run_generate(request, payload, db, actor)


@router.get("/results", response_model=PaginatedClassificationResultsResponse)
def list_report_results(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedClassificationResultsResponse:
    return get_classification_results(db=db, limit=limit, offset=offset)


@router.get("/results/{case_or_complaint_id}", response_model=ClassificationReportResultResponse)
def get_report_result_by_target(
    case_or_complaint_id: str, db: Session = Depends(get_db)
) -> ClassificationReportResultResponse:
    return get_classification_result_for_target(
        db=db, target_identifier=case_or_complaint_id
    )


@router.get("/reports/{report_code}", response_model=ClassificationReportResultResponse)
def get_report_dossier_by_code(
    report_code: str, db: Session = Depends(get_db)
) -> ClassificationReportResultResponse:
    return get_classification_report_by_code(db=db, report_code=report_code)


@router.get("/status", response_model=ClassificationReportingStatusResponse)
def get_agent_status(db: Session = Depends(get_db)) -> ClassificationReportingStatusResponse:
    return get_classification_reporting_status(db=db)
