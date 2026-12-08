from typing import Optional

from fastapi import APIRouter, Body, Depends, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.security import get_actor_context
from app.database.session import get_db
from app.schemas.api_schemas import (
    PaginatedWebsiteFindingsResponse,
    PaginatedWebsiteInspectionsResponse,
    PaginatedWebsiteResultsResponse,
    WebsiteAnalyzeRequest,
    WebsiteInspectRequest,
    WebsiteInvestigationResultResponse,
    WebsiteInvestigationStatusResponse,
)
from app.services.website_investigation_service import (
    get_screenshot_file_path,
    get_website_findings,
    get_website_investigation_status,
    get_website_results,
    get_website_results_for_complaint,
    list_website_inspections,
    run_controlled_website_inspection,
    run_website_investigation_analysis,
)

router = APIRouter(prefix="/agents/website-investigation", tags=["Website Investigation Agent"])


@router.post("/analyze", response_model=WebsiteInvestigationResultResponse)
def analyze_websites(
    request: Request,
    payload: Optional[WebsiteAnalyzeRequest] = Body(default=None),
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> WebsiteInvestigationResultResponse:
    client_ip = request.client.host if request.client else None
    return run_website_investigation_analysis(
        db=db,
        complaint_ids=payload.complaint_ids if payload else None,
        case_ids=payload.case_ids if payload else None,
        urls_or_domains=payload.urls_or_domains if payload else None,
        force_reanalyze=bool(payload.force_reanalyze) if payload else False,
        enable_browser_inspection=payload.enable_browser_inspection if payload else None,
        enable_domain_lookups=payload.enable_domain_lookups if payload else None,
        enable_blacklist_checks=payload.enable_blacklist_checks if payload else None,
        actor_context=actor,
        ip_address=client_ip,
    )


@router.post("/inspect", response_model=WebsiteInvestigationResultResponse)
def inspect_website_target(
    request: Request,
    payload: WebsiteInspectRequest,
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> WebsiteInvestigationResultResponse:
    """Explicit controlled headless browser inspection, domain lookup, blacklist check & screenshot capture."""
    client_ip = request.client.host if request.client else None
    return run_controlled_website_inspection(
        db=db,
        target_url=payload.target_url,
        complaint_id=payload.complaint_id,
        case_id=payload.case_id,
        enable_browser_inspection=payload.enable_browser_inspection,
        enable_domain_lookups=payload.enable_domain_lookups,
        enable_blacklist_checks=payload.enable_blacklist_checks,
        force_reanalyze=payload.force_reanalyze,
        actor_context=actor,
        ip_address=client_ip,
    )


@router.get("/inspections", response_model=PaginatedWebsiteInspectionsResponse)
def get_website_inspections(
    canonical_domain: Optional[str] = Query(default=None),
    inspection_status: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedWebsiteInspectionsResponse:
    return list_website_inspections(
        db=db,
        canonical_domain=canonical_domain,
        inspection_status=inspection_status,
        limit=limit,
        offset=offset,
    )


@router.get("/screenshots/{evidence_code}")
def get_website_screenshot(
    evidence_code: str,
    db: Session = Depends(get_db),
) -> FileResponse:
    file_path = get_screenshot_file_path(db=db, evidence_code=evidence_code)
    return FileResponse(
        path=str(file_path),
        media_type="image/png",
        filename=f"{evidence_code}.png",
    )


@router.get("/results", response_model=PaginatedWebsiteResultsResponse)
def list_website_results(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedWebsiteResultsResponse:
    return get_website_results(db=db, limit=limit, offset=offset)


@router.get("/results/{complaint_id}", response_model=WebsiteInvestigationResultResponse)
def get_website_result_by_complaint(
    complaint_id: str, db: Session = Depends(get_db)
) -> WebsiteInvestigationResultResponse:
    return get_website_results_for_complaint(db=db, complaint_identifier=complaint_id)


@router.get("/status", response_model=WebsiteInvestigationStatusResponse)
def get_agent_status(db: Session = Depends(get_db)) -> WebsiteInvestigationStatusResponse:
    return get_website_investigation_status(db=db)


@router.get("/findings", response_model=PaginatedWebsiteFindingsResponse)
def list_website_findings(
    analysis_code: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    finding_type: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedWebsiteFindingsResponse:
    return get_website_findings(
        db=db,
        analysis_code=analysis_code,
        risk_level=risk_level,
        finding_type=finding_type,
        limit=limit,
        offset=offset,
    )
