from typing import Optional

from fastapi import APIRouter, Body, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.security import get_actor_context
from app.database.session import get_db
from app.schemas.api_schemas import (
    OrchestrationRunResponse,
    OrchestratorPlanResponse,
    OrchestratorRunRequest,
    OrchestratorStatusResponse,
    PaginatedOrchestrationRunsResponse,
)
from app.services.orchestrator_service import (
    get_orchestration_run_by_code,
    get_orchestration_runs,
    get_orchestrator_status,
    preview_orchestration_plan,
    run_orchestration,
)

router = APIRouter(
    prefix="/agents/orchestrator",
    tags=["Chief Intelligence Orchestrator"],
)


def _execute_run(
    request: Request,
    payload: Optional[OrchestratorRunRequest],
    db: Session,
    actor: dict,
) -> OrchestrationRunResponse:
    client_ip = request.client.host if request.client else None
    req = payload or OrchestratorRunRequest()
    return run_orchestration(
        db=db,
        complaint_ids=req.complaint_ids,
        case_ids=req.case_ids,
        execution_strategy=req.execution_strategy,
        requested_agents=req.requested_agents,
        include_report=req.include_report,
        report_category=req.report_category,
        max_retries=req.max_retries,
        idempotency_key=req.idempotency_key,
        force_reanalyze=req.force_reanalyze,
        actor_context=actor,
        ip_address=client_ip,
    )


@router.post("/run", response_model=OrchestrationRunResponse)
def run_orchestrator_endpoint(
    request: Request,
    payload: Optional[OrchestratorRunRequest] = Body(default=None),
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> OrchestrationRunResponse:
    return _execute_run(request, payload, db, actor)


@router.post("/analyze", response_model=OrchestrationRunResponse)
def analyze_orchestrator_alias(
    request: Request,
    payload: Optional[OrchestratorRunRequest] = Body(default=None),
    db: Session = Depends(get_db),
    actor: dict = Depends(get_actor_context),
) -> OrchestrationRunResponse:
    return _execute_run(request, payload, db, actor)


@router.post("/plan", response_model=OrchestratorPlanResponse)
def preview_plan_endpoint(
    payload: Optional[OrchestratorRunRequest] = Body(default=None),
    db: Session = Depends(get_db),
) -> OrchestratorPlanResponse:
    req = payload or OrchestratorRunRequest()
    return preview_orchestration_plan(
        db=db,
        complaint_ids=req.complaint_ids,
        case_ids=req.case_ids,
        execution_strategy=req.execution_strategy,
        requested_agents=req.requested_agents,
        include_report=req.include_report,
        report_category=req.report_category,
    )


@router.get("/runs", response_model=PaginatedOrchestrationRunsResponse)
def list_orchestration_runs(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedOrchestrationRunsResponse:
    return get_orchestration_runs(db=db, limit=limit, offset=offset)


@router.get("/runs/{run_code}", response_model=OrchestrationRunResponse)
def get_orchestration_run_detail(
    run_code: str,
    db: Session = Depends(get_db),
) -> OrchestrationRunResponse:
    return get_orchestration_run_by_code(db=db, run_code=run_code)


@router.get("/status", response_model=OrchestratorStatusResponse)
def get_agent_status(db: Session = Depends(get_db)) -> OrchestratorStatusResponse:
    return get_orchestrator_status(db=db)
