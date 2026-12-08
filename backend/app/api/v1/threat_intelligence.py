from typing import Optional

from fastapi import APIRouter, Body, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.security import get_actor_context
from app.database.session import get_db
from app.schemas.api_schemas import (
    PaginatedCorrelationsResponse,
    PaginatedThreatResultsResponse,
    ThreatAnalysisResultResponse,
    ThreatAnalyzeRequest,
    ThreatFindingItem,
    ThreatIntelligenceStatusResponse,
    ThreatNetworkResponse,
)
from app.services.threat_intelligence_service import (
    get_threat_correlations,
    get_threat_finding_by_id,
    get_threat_intelligence_status,
    get_threat_network,
    get_threat_results,
    run_threat_intelligence_analysis,
)

router = APIRouter(prefix="/agents/threat-intelligence", tags=["Threat Intelligence Agent"])


@router.post("/analyze", response_model=ThreatAnalysisResultResponse)
def analyze_threat_intelligence(
    request: Request,
    payload: Optional[ThreatAnalyzeRequest] = Body(default=None),
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> ThreatAnalysisResultResponse:
    client_ip = request.client.host if request.client else None
    return run_threat_intelligence_analysis(
        db=db,
        complaint_ids=payload.complaint_ids if payload else None,
        case_ids=payload.case_ids if payload else None,
        force_reanalyze=bool(payload.force_reanalyze) if payload else False,
        actor_context=actor,
        ip_address=client_ip,
    )


@router.get("/results", response_model=PaginatedThreatResultsResponse)
def list_threat_results(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedThreatResultsResponse:
    return get_threat_results(db=db, limit=limit, offset=offset)


@router.get("/correlations", response_model=PaginatedCorrelationsResponse)
def list_threat_correlations(
    analysis_code: Optional[str] = Query(default=None),
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedCorrelationsResponse:
    return get_threat_correlations(
        db=db, analysis_code=analysis_code, limit=limit, offset=offset
    )


@router.get("/network", response_model=ThreatNetworkResponse)
def get_relationship_network(
    analysis_code: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> ThreatNetworkResponse:
    return get_threat_network(
        db=db, analysis_code=analysis_code, limit=limit, offset=offset
    )


@router.get("/status", response_model=ThreatIntelligenceStatusResponse)
def get_agent_status(db: Session = Depends(get_db)) -> ThreatIntelligenceStatusResponse:
    return get_threat_intelligence_status(db=db)


@router.get("/findings/{finding_id}", response_model=ThreatFindingItem)
def get_finding_detail(
    finding_id: str,
    analysis_code: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> ThreatFindingItem:
    return get_threat_finding_by_id(
        db=db, finding_id=finding_id, analysis_code=analysis_code
    )
