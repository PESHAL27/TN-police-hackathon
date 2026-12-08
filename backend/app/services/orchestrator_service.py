import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session, sessionmaker

from app.agents.orchestrator.graph import (
    ORCHESTRATOR_WORKFLOW_NODES,
    orchestrator_graph,
)
from app.agents.registry import SIX_AGENT_DEFINITIONS
from app.core.logging import logger
from app.database.base import utc_now
from app.models.domain import (
    AIAgentExecutionLog,
    Complaint,
    ExtractedIndicator,
    InvestigationCase,
    InvestigationEvidence,
    OrchestrationRun,
    OrchestrationStepLog,
    PaymentIdentifier,
    Website,
)
from app.schemas.api_schemas import (
    OrchestrationRunResponse,
    OrchestrationStepItem,
    OrchestratorPlanResponse,
    OrchestratorStatusResponse,
    PaginatedOrchestrationRunsResponse,
)
from app.services.audit_service import record_audit_event
from app.services.llm_provider import get_llm_provider

AGENT_ID = "agent-1"
AGENT_NAME = "Chief Intelligence Orchestrator"
PROCESSING_MODE = "deterministic_orchestrator"


def _resolve_scope(
    db: Session,
    complaint_ids: Optional[List[str]],
    case_ids: Optional[List[str]],
) -> Tuple[str, List[Complaint], List[InvestigationCase]]:
    """
    Resolve explicit complaint_ids / case_ids or full active corpus.
    Raises 404 when an explicitly named complaint or case does not exist.
    Empty lists remain empty so LangGraph Node 1 handles 422 scope validation.
    """
    is_filtered = bool(complaint_ids is not None or case_ids is not None)
    if complaint_ids is not None and len(complaint_ids) == 0 and case_ids is None:
        return "explicit_empty", [], []
    if case_ids is not None and len(case_ids) == 0 and complaint_ids is None:
        return "explicit_empty", [], []

    comp_map: Dict[int, Complaint] = {}
    case_map: Dict[int, InvestigationCase] = {}

    if case_ids is not None:
        for ident in case_ids:
            clean = str(ident).strip()
            k = db.get(InvestigationCase, int(clean)) if clean.isdigit() else None
            if k is None:
                k = db.scalar(
                    select(InvestigationCase).where(InvestigationCase.case_code == clean)
                )
            if k is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Investigation case '{ident}' not found.",
                )
            case_map[k.id] = k
            for comp in db.scalars(
                select(Complaint)
                .where(Complaint.case_id == k.id)
                .order_by(Complaint.id.asc())
            ).all():
                comp_map[comp.id] = comp

    if complaint_ids is not None:
        for ident in complaint_ids:
            clean = str(ident).strip()
            c = db.get(Complaint, int(clean)) if clean.isdigit() else None
            if c is None:
                c = db.scalar(
                    select(Complaint).where(Complaint.complaint_code == clean)
                )
            if c is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Complaint '{ident}' not found.",
                )
            comp_map[c.id] = c
            if c.case_id and c.case_id not in case_map:
                parent_case = db.get(InvestigationCase, c.case_id)
                if parent_case is not None:
                    case_map[parent_case.id] = parent_case

    if not is_filtered:
        for comp in db.scalars(select(Complaint).order_by(Complaint.id.asc())).all():
            comp_map[comp.id] = comp
        for k in db.scalars(
            select(InvestigationCase).order_by(InvestigationCase.id.asc())
        ).all():
            case_map[k.id] = k
        scope_type = "full_corpus"
    elif case_ids is not None and complaint_ids is not None:
        scope_type = "mixed_scope"
    elif case_ids is not None:
        scope_type = "case_scope"
    else:
        scope_type = "complaint_scope"

    complaints = sorted(comp_map.values(), key=lambda c: c.id)
    cases = sorted(case_map.values(), key=lambda k: k.id)
    return scope_type, complaints, cases


def _load_scope_snapshots(
    db: Session,
    complaints: List[Complaint],
    cases: List[InvestigationCase],
) -> Tuple[
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[InvestigationEvidence],
]:
    comp_ids = [c.id for c in complaints]
    case_ids = [k.id for k in cases]

    complaints_snapshot = [
        {
            "id": c.id,
            "complaint_code": c.complaint_code,
            "ncrp_ack_no": c.ncrp_ack_no,
            "category": c.category,
            "district": c.district,
            "channel": c.channel,
            "loss_amount_inr": float(c.loss_amount_inr or 0.0),
            "summary": c.summary,
            "victim_reference": c.victim_reference,
            "masked_contact": c.masked_contact,
            "suspect_domain": c.suspect_domain,
            "suspect_upi": c.suspect_upi,
            "priority": c.priority,
            "triage_status": c.triage_status,
            "case_id": c.case_id,
        }
        for c in complaints
    ]
    cases_snapshot = [
        {
            "id": k.id,
            "case_code": k.case_code,
            "ncrp_ref": k.ncrp_ref,
            "title": k.title,
            "category": k.category,
            "district": k.district,
            "case_status": k.case_status,
            "risk_score": k.risk_score,
            "risk_level": k.risk_level,
            "summary": k.summary,
        }
        for k in cases
    ]

    indicators: List[ExtractedIndicator] = []
    if comp_ids or case_ids:
        clauses = []
        if comp_ids:
            clauses.append(ExtractedIndicator.complaint_id.in_(comp_ids))
        if case_ids:
            clauses.append(ExtractedIndicator.case_id.in_(case_ids))
        indicators = list(
            db.scalars(
                select(ExtractedIndicator)
                .where(or_(*clauses))
                .order_by(ExtractedIndicator.id.asc())
            ).all()
        )
    stored_indicators_snapshot = [
        {
            "id": i.id,
            "indicator_code": i.indicator_code,
            "indicator_type": i.indicator_type,
            "extraction_method": i.extraction_method,
            "case_id": i.case_id,
            "complaint_id": i.complaint_id,
        }
        for i in indicators
    ]

    websites: List[Website] = []
    payments: List[PaymentIdentifier] = []
    evidence_rows: List[InvestigationEvidence] = []
    if case_ids:
        websites = list(
            db.scalars(
                select(Website)
                .where(Website.case_id.in_(case_ids))
                .order_by(Website.id.asc())
            ).all()
        )
        payments = list(
            db.scalars(
                select(PaymentIdentifier)
                .where(PaymentIdentifier.case_id.in_(case_ids))
                .order_by(PaymentIdentifier.id.asc())
            ).all()
        )
        evidence_rows = list(
            db.scalars(
                select(InvestigationEvidence)
                .where(InvestigationEvidence.case_id.in_(case_ids))
                .order_by(InvestigationEvidence.id.asc())
            ).all()
        )

    stored_websites_snapshot = [
        {"id": w.id, "domain": w.domain, "case_id": w.case_id} for w in websites
    ]
    stored_payments_snapshot = [
        {
            "id": p.id,
            "identifier_type": p.identifier_type,
            "masked_identifier": p.masked_identifier,
            "case_id": p.case_id,
        }
        for p in payments
    ]

    return (
        complaints_snapshot,
        cases_snapshot,
        stored_indicators_snapshot,
        stored_websites_snapshot,
        stored_payments_snapshot,
        evidence_rows,
    )


def _compute_orchestration_fingerprint(
    complaints_snapshot: List[Dict[str, Any]],
    stored_indicators_snapshot: List[Dict[str, Any]],
    stored_websites_snapshot: List[Dict[str, Any]],
    stored_payments_snapshot: List[Dict[str, Any]],
    evidence_rows: List[InvestigationEvidence],
    execution_strategy: str,
    requested_agents: Optional[List[str]],
    include_report: bool,
    report_category: str,
    requested_case_ids: Optional[List[str]] = None,
) -> str:
    """
    Deterministic SHA-256 fingerprint over mutable complaint inputs,
    manual/seed corpus evidence, and orchestration configuration.
    Excludes agent-generated deterministic_rule indicators and auto-created
    case linkages so immediate idempotent retries do not self-invalidate.
    """
    normalized_agents = (
        sorted({(a or "").strip().lower() for a in requested_agents})
        if requested_agents is not None
        else None
    )
    payload = json.dumps(
        {
            "processing_mode": PROCESSING_MODE,
            "execution_strategy": execution_strategy,
            "requested_agents": normalized_agents,
            "requested_case_ids": sorted(str(x).strip() for x in (requested_case_ids or [])),
            "include_report": include_report,
            "report_category": report_category,
            "complaints": [
                {
                    "code": c["complaint_code"],
                    "ncrp": c["ncrp_ack_no"],
                    "category": c["category"],
                    "district": c["district"],
                    "channel": c["channel"],
                    "loss_amount_inr": round(float(c["loss_amount_inr"] or 0.0), 2),
                    "summary": c["summary"],
                    "victim_reference": c["victim_reference"],
                    "masked_contact": c["masked_contact"],
                    "suspect_domain": c["suspect_domain"],
                    "suspect_upi": c["suspect_upi"],
                    "priority": c["priority"],
                }
                for c in sorted(complaints_snapshot, key=lambda r: r["id"])
            ],
            "seed_indicators": [
                {
                    "code": i["indicator_code"],
                    "type": i["indicator_type"],
                    "complaint_id": i["complaint_id"],
                }
                for i in sorted(stored_indicators_snapshot, key=lambda r: r["id"])
                if i.get("extraction_method") == "manual_or_seed"
            ],
            "websites": sorted(stored_websites_snapshot, key=lambda r: r["id"]),
            "payments": sorted(stored_payments_snapshot, key=lambda r: r["id"]),
            "evidence": [
                {
                    "code": e.evidence_code,
                    "artifact_name": e.artifact_name,
                    "sha256": e.sha256_hash,
                    "storage_path": e.storage_path,
                }
                for e in sorted(evidence_rows, key=lambda r: r.id)
            ],
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _serialize_step(step: OrchestrationStepLog) -> OrchestrationStepItem:
    return OrchestrationStepItem(
        step_order=step.step_order,
        stage_name=step.stage_name,
        agent_id=step.agent_id,
        agent_name=step.agent_name,
        status=step.status,
        selection_reason=step.selection_reason,
        input_scope=json.loads(step.input_scope_json or "{}"),
        output_reference=step.output_reference,
        specialist_log_code=step.specialist_log_code,
        retry_count=step.retry_count,
        max_retries=step.max_retries,
        error_detail=step.error_detail,
        started_at=step.started_at,
        completed_at=step.completed_at,
    )


def _serialize_run(
    db: Session,
    run_row: OrchestrationRun,
    already_executed: bool = False,
) -> OrchestrationRunResponse:
    exec_log = (
        db.get(AIAgentExecutionLog, run_row.execution_log_id)
        if run_row.execution_log_id
        else None
    )
    step_rows = list(
        db.scalars(
            select(OrchestrationStepLog)
            .where(OrchestrationStepLog.run_id == run_row.id)
            .order_by(OrchestrationStepLog.step_order.asc(), OrchestrationStepLog.id.asc())
        ).all()
    )
    llm_status = get_llm_provider("orchestrator").get_status().model_dump()

    return OrchestrationRunResponse(
        run_code=run_row.run_code,
        already_executed=already_executed,
        idempotency_key=run_row.idempotency_key,
        lifecycle_status=run_row.lifecycle_status,
        processing_mode=run_row.processing_mode,
        requested_strategy=run_row.requested_strategy,
        effective_strategy=run_row.effective_strategy,
        strategy_fallback_reason=run_row.strategy_fallback_reason,
        llm_provider_status=llm_status,
        scope_type=run_row.scope_type,
        complaint_codes=json.loads(run_row.complaint_codes_json or "[]"),
        case_codes=json.loads(run_row.case_codes_json or "[]"),
        execution_plan=json.loads(run_row.execution_plan_json or "{}"),
        steps=[_serialize_step(s) for s in step_rows],
        specialist_outcomes=json.loads(run_row.specialist_outcomes_json or "{}"),
        final_report_code=run_row.final_report_code,
        final_classification=run_row.final_classification,
        preliminary_risk_level=run_row.preliminary_risk_level,
        overall_risk_score=run_row.overall_risk_score,
        executive_summary=json.loads(run_row.final_summary_json or "{}"),
        officer_handoff=json.loads(run_row.officer_handoff_json or "{}"),
        workflow_trace=json.loads(run_row.workflow_trace_json or "[]"),
        execution_log=exec_log,
        started_at=run_row.started_at,
        completed_at=run_row.completed_at,
        created_at=run_row.created_at,
        updated_at=run_row.updated_at,
    )


def _get_dialect_name(db: Session) -> str:
    bind = db.get_bind()
    return str(getattr(getattr(bind, "dialect", None), "name", "sqlite") or "sqlite")


def preview_orchestration_plan(
    db: Session,
    complaint_ids: Optional[List[str]] = None,
    case_ids: Optional[List[str]] = None,
    execution_strategy: str = "sequential",
    requested_agents: Optional[List[str]] = None,
    include_report: bool = True,
    report_category: str = "Investigation Dossier",
) -> OrchestratorPlanResponse:
    """Dry-run Node 1 + Node 2 of the orchestrator LangGraph without mutating DB or running specialists."""
    scope_type, complaints, cases = _resolve_scope(db, complaint_ids, case_ids)
    (
        complaints_snapshot,
        cases_snapshot,
        indicators_snap,
        websites_snap,
        payments_snap,
        _,
    ) = _load_scope_snapshots(db, complaints, cases)

    trace_collector: List[Dict[str, Any]] = []
    initial_state = {
        "run_code": "PLAN-PREVIEW",
        "requested_strategy": execution_strategy,
        "db_dialect": _get_dialect_name(db),
        "requested_agents": requested_agents,
        "include_report": include_report,
        "report_category": report_category,
        "plan_only": True,
        "scope_type": scope_type,
        "complaints_snapshot": complaints_snapshot,
        "cases_snapshot": cases_snapshot,
        "stored_indicators_snapshot": indicators_snap,
        "stored_websites_snapshot": websites_snap,
        "stored_payments_snapshot": payments_snap,
    }
    result = orchestrator_graph.invoke(
        initial_state,
        config={"configurable": {"trace_collector": trace_collector}},
    )
    if not result.get("is_valid"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="; ".join(result.get("validation_errors") or ["Invalid orchestration scope."]),
        )

    plan = result.get("execution_plan") or {}
    return OrchestratorPlanResponse(
        scope_type=scope_type,
        complaints_in_scope=[c["complaint_code"] for c in complaints_snapshot],
        cases_in_scope=[k["case_code"] for k in cases_snapshot],
        requested_strategy=execution_strategy,
        effective_strategy=result.get("effective_strategy") or "sequential",
        strategy_fallback_reason=result.get("strategy_fallback_reason"),
        planned_steps=plan.get("planned_steps") or [],
        skipped_agents=result.get("skipped_agents") or [],
        unavailable_agents=result.get("unavailable_agents") or [],
        dependency_stages=plan.get("dependency_stages") or {},
        planning_notes=plan.get("planning_notes") or [],
    )


def run_orchestration(
    db: Session,
    complaint_ids: Optional[List[str]] = None,
    case_ids: Optional[List[str]] = None,
    execution_strategy: str = "sequential",
    requested_agents: Optional[List[str]] = None,
    include_report: bool = True,
    report_category: str = "Investigation Dossier",
    max_retries: int = 1,
    idempotency_key: Optional[str] = None,
    force_reanalyze: bool = False,
    actor_context: Optional[dict] = None,
    ip_address: Optional[str] = None,
) -> OrchestrationRunResponse:
    """Execute Chief Intelligence Orchestrator (agent-1) 8-node LangGraph workflow."""
    running_log = db.scalar(
        select(AIAgentExecutionLog).where(
            or_(
                AIAgentExecutionLog.agent_id == AGENT_ID,
                AIAgentExecutionLog.agent_name == AGENT_NAME,
            ),
            AIAgentExecutionLog.status == "Running",
        )
    )
    if running_log:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Chief Intelligence Orchestrator is already running ({running_log.log_code}).",
        )

    scope_type, complaints, cases = _resolve_scope(db, complaint_ids, case_ids)
    (
        complaints_snapshot,
        cases_snapshot,
        indicators_snap,
        websites_snap,
        payments_snap,
        evidence_rows,
    ) = _load_scope_snapshots(db, complaints, cases)

    fingerprint = _compute_orchestration_fingerprint(
        complaints_snapshot=complaints_snapshot,
        stored_indicators_snapshot=indicators_snap,
        stored_websites_snapshot=websites_snap,
        stored_payments_snapshot=payments_snap,
        evidence_rows=evidence_rows,
        execution_strategy=execution_strategy,
        requested_agents=requested_agents,
        include_report=include_report,
        report_category=report_category,
        requested_case_ids=case_ids,
    )

    if idempotency_key:
        existing_idem = db.scalar(
            select(OrchestrationRun)
            .where(OrchestrationRun.idempotency_key == idempotency_key)
            .order_by(OrchestrationRun.id.desc())
        )
        if existing_idem and not force_reanalyze:
            if existing_idem.input_fingerprint != fingerprint:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"Idempotency key '{idempotency_key}' was already bound to a different "
                        "investigation scope or modified input state."
                    ),
                )
            if existing_idem.lifecycle_status in {"completed", "partially_completed"}:
                return _serialize_run(db, existing_idem, already_executed=True)

    if not force_reanalyze:
        cached_run = db.scalar(
            select(OrchestrationRun)
            .where(
                OrchestrationRun.input_fingerprint == fingerprint,
                OrchestrationRun.lifecycle_status.in_(["completed", "partially_completed"]),
            )
            .order_by(OrchestrationRun.id.desc())
        )
        if cached_run:
            return _serialize_run(db, cached_run, already_executed=True)

    run_code = f"ORCH-{uuid.uuid4().hex[:8].upper()}"
    log_code = f"LOG-{uuid.uuid4().hex[:8].upper()}"
    started_at = utc_now()
    t0 = time.perf_counter()
    primary_case_id = cases[0].id if cases else None
    primary_complaint_id = complaints[0].id if complaints else None

    exec_log = AIAgentExecutionLog(
        log_code=log_code,
        agent_id=AGENT_ID,
        agent_name=AGENT_NAME,
        complaint_id=primary_complaint_id,
        case_id=primary_case_id,
        execution_mode=PROCESSING_MODE,
        status="Running",
        current_task=f"Orchestrating specialist workflow ({run_code})",
        started_at=started_at,
        executed_at=started_at,
    )
    db.add(exec_log)
    db.commit()
    db.refresh(exec_log)

    bind = db.get_bind()
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    trace_collector: List[Dict[str, Any]] = []
    persisted_run: Optional[OrchestrationRun] = None

    def _persist_in_tx(final_state: Dict[str, Any]) -> Dict[str, Any]:
        nonlocal persisted_run
        completed_at = utc_now()
        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        lifecycle = final_state.get("lifecycle_status") or "failed"
        steps_data = final_state.get("step_logs") or []
        completed_cnt = sum(1 for s in steps_data if s["status"] == "completed")
        failed_cnt = sum(1 for s in steps_data if s["status"] == "failed")
        skipped_cnt = sum(1 for s in steps_data if s["status"] == "skipped")

        try:
            exec_log.status = (
                "Completed"
                if lifecycle in {"completed", "partially_completed"}
                else "Failed"
            )
            exec_log.current_task = f"Orchestration {lifecycle} ({run_code})"
            exec_log.duration_ms = duration_ms
            exec_log.completed_at = completed_at
            exec_log.message = (
                f"Orchestrated {len(complaints_snapshot)} complaint(s): {completed_cnt} completed, "
                f"{failed_cnt} failed, {skipped_cnt} skipped."
            )
            exec_log.error_detail = (
                "; ".join(
                    f"{s['agent_name']}: {s.get('error_detail')}"
                    for s in steps_data
                    if s["status"] == "failed" and s.get("error_detail")
                )
                or None
            )
            exec_log.workflow_trace_json = json.dumps(final_state.get("node_trace") or [])

            run_row = OrchestrationRun(
                run_code=run_code,
                idempotency_key=idempotency_key,
                input_fingerprint=fingerprint,
                lifecycle_status=lifecycle,
                processing_mode=PROCESSING_MODE,
                requested_strategy=execution_strategy,
                effective_strategy=final_state.get("effective_strategy") or "sequential",
                strategy_fallback_reason=final_state.get("strategy_fallback_reason"),
                scope_type=scope_type,
                case_codes_json=json.dumps([k["case_code"] for k in cases_snapshot]),
                complaint_codes_json=json.dumps(
                    [c["complaint_code"] for c in complaints_snapshot]
                ),
                execution_plan_json=json.dumps(final_state.get("execution_plan") or {}),
                specialist_outcomes_json=json.dumps(
                    final_state.get("specialist_outcomes") or {}
                ),
                final_summary_json=json.dumps(
                    final_state.get("executive_summary") or {}
                ),
                officer_handoff_json=json.dumps(
                    final_state.get("officer_handoff") or {}
                ),
                workflow_trace_json=json.dumps(final_state.get("node_trace") or []),
                final_report_code=final_state.get("final_report_code"),
                final_classification=final_state.get("final_classification"),
                preliminary_risk_level=final_state.get("preliminary_risk_level"),
                overall_risk_score=final_state.get("overall_risk_score"),
                execution_log_id=exec_log.id,
                started_at=started_at,
                completed_at=completed_at,
            )
            db.add(run_row)
            db.flush()

            for step in steps_data:
                db.add(
                    OrchestrationStepLog(
                        run_id=run_row.id,
                        step_order=int(step["step_order"]),
                        stage_name=step["stage_name"],
                        agent_id=step["agent_id"],
                        agent_name=step["agent_name"],
                        status=step["status"],
                        selection_reason=step.get("selection_reason") or "",
                        input_scope_json=json.dumps(step.get("input_scope") or {}),
                        output_reference=step.get("output_reference"),
                        specialist_log_code=step.get("specialist_log_code"),
                        retry_count=int(step.get("retry_count", 0)),
                        max_retries=int(step.get("max_retries", max_retries)),
                        error_detail=step.get("error_detail"),
                        started_at=step.get("started_at"),
                        completed_at=step.get("completed_at"),
                    )
                )

            record_audit_event(
                db=db,
                actor_context=actor_context,
                action="ORCHESTRATE_INVESTIGATION",
                resource_type="orchestration_run",
                resource_id=run_code,
                detail=(
                    f"Chief Intelligence Orchestrator finished run {run_code} ({lifecycle}) "
                    f"across {len(complaints_snapshot)} complaint(s); completed={completed_cnt}, "
                    f"failed={failed_cnt}, skipped={skipped_cnt}."
                ),
                ip_address=ip_address,
            )
            db.commit()
            db.refresh(run_row)
            persisted_run = run_row
            return {"persisted": True, "run_code": run_code}
        except Exception as exc:
            db.rollback()
            raise exc

    initial_state = {
        "run_code": run_code,
        "idempotency_key": idempotency_key,
        "requested_strategy": execution_strategy,
        "db_dialect": _get_dialect_name(db),
        "requested_agents": requested_agents,
        "include_report": include_report,
        "report_category": report_category,
        "max_retries": max_retries,
        "force_reanalyze": force_reanalyze,
        "plan_only": False,
        "actor_context": actor_context,
        "ip_address": ip_address,
        "scope_type": scope_type,
        "complaints_snapshot": complaints_snapshot,
        "cases_snapshot": cases_snapshot,
        "stored_indicators_snapshot": indicators_snap,
        "stored_websites_snapshot": websites_snap,
        "stored_payments_snapshot": payments_snap,
    }

    try:
        result = orchestrator_graph.invoke(
            initial_state,
            config={
                "configurable": {
                    "session_factory": session_factory,
                    "persist_fn": _persist_in_tx,
                    "trace_collector": trace_collector,
                }
            },
        )
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Orchestrator workflow failed (%s): %s", run_code, exc)
        db.rollback()
        exec_log.status = "Failed"
        exec_log.current_task = f"Orchestration aborted ({run_code})"
        exec_log.completed_at = utc_now()
        exec_log.duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        exec_log.error_detail = str(exc)
        exec_log.workflow_trace_json = json.dumps(trace_collector)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Orchestration failed during persistence or workflow dispatch: {exc}",
        ) from exc

    if not result.get("is_valid"):
        validation_msg = "; ".join(
            result.get("validation_errors") or ["Invalid orchestration input scope."]
        )
        exec_log.status = "Failed"
        exec_log.current_task = f"Scope validation failed ({run_code})"
        exec_log.completed_at = utc_now()
        exec_log.duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        exec_log.error_detail = validation_msg
        exec_log.workflow_trace_json = json.dumps(result.get("node_trace") or trace_collector)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=validation_msg,
        )

    if persisted_run is None:
        exec_log.status = "Failed"
        exec_log.completed_at = utc_now()
        exec_log.error_detail = "Orchestration completed without persisted run record."
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Orchestration did not produce a persisted run record.",
        )

    # Sync complete 8-node trace including Node 8 completion entry
    final_trace = result.get("node_trace") or trace_collector
    trace_json = json.dumps(final_trace)
    if persisted_run.workflow_trace_json != trace_json:
        persisted_run.workflow_trace_json = trace_json
        exec_log.workflow_trace_json = trace_json
        db.commit()
        db.refresh(persisted_run)

    return _serialize_run(db, persisted_run, already_executed=False)


def get_orchestration_runs(
    db: Session,
    limit: int = 20,
    offset: int = 0,
) -> PaginatedOrchestrationRunsResponse:
    rows = list(
        db.scalars(
            select(OrchestrationRun).order_by(OrchestrationRun.id.desc())
        ).all()
    )
    total = len(rows)
    sliced = rows[offset : offset + limit]
    return PaginatedOrchestrationRunsResponse(
        items=[_serialize_run(db, r) for r in sliced],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_orchestration_run_by_code(
    db: Session,
    run_code: str,
) -> OrchestrationRunResponse:
    row = db.scalar(
        select(OrchestrationRun).where(OrchestrationRun.run_code == run_code)
    )
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Orchestration run '{run_code}' not found.",
        )
    return _serialize_run(db, row)


def get_orchestrator_status(db: Session) -> OrchestratorStatusResponse:
    agent_def = next(
        (a for a in SIX_AGENT_DEFINITIONS if a["agent_id"] == AGENT_ID),
        {
            "agent_id": AGENT_ID,
            "name": AGENT_NAME,
            "role": "Coordinates investigation workflows across all specialist agents",
            "status": "Active",
            "execution_mode": PROCESSING_MODE,
        },
    )
    latest_log = db.scalar(
        select(AIAgentExecutionLog)
        .where(
            or_(
                AIAgentExecutionLog.agent_id == AGENT_ID,
                AIAgentExecutionLog.agent_name == AGENT_NAME,
            )
        )
        .order_by(AIAgentExecutionLog.id.desc())
    )
    specialists = [
        {
            "agent_id": a["agent_id"],
            "name": a["name"],
            "status": a.get("status", "Active"),
            "execution_mode": a["execution_mode"],
        }
        for a in SIX_AGENT_DEFINITIONS
        if a["agent_id"] != AGENT_ID
    ]
    return OrchestratorStatusResponse(
        agent_id=agent_def["agent_id"],
        agent_name=agent_def["name"],
        role=agent_def["role"],
        status=agent_def.get("status", "Active"),
        execution_mode=agent_def["execution_mode"],
        llm_provider=get_llm_provider("orchestrator").get_status().model_dump(),
        workflow_nodes=ORCHESTRATOR_WORKFLOW_NODES,
        registered_specialists=specialists,
        latest_execution=latest_log,
    )
