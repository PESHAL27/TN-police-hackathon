from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph

from app.agents.orchestrator.executor import (
    execute_stage1_complaint_intelligence,
    execute_stage2_specialists,
    execute_stage3_reporting,
)
from app.agents.orchestrator.planner import (
    build_execution_plan,
    normalize_requested_agents,
)
from app.agents.orchestrator.state import OrchestratorState
from app.services.llm_provider import get_llm_provider, safe_generate_unverified_assist


def _trace(
    state: OrchestratorState,
    node_name: str,
    detail: str,
    outcome: str = "completed",
    config: Optional[RunnableConfig] = None,
) -> List[Dict[str, Any]]:
    history = list(state.get("node_trace") or [])
    entry = {
        "step_order": len(history) + 1,
        "node": node_name,
        "outcome": outcome,
        "status": outcome,
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "detail": detail,
    }
    history.append(entry)
    configurable = (config or {}).get("configurable") or {}
    collector = configurable.get("trace_collector")
    if isinstance(collector, list):
        collector.append(entry)
    return history


def node_intake_and_scope(state: OrchestratorState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 1: Intake & Scope Validation (lifecycle: received)."""
    complaints = state.get("complaints_snapshot") or []
    cases = state.get("cases_snapshot") or []
    whitelist, invalid_agents = normalize_requested_agents(state.get("requested_agents"))

    errors: List[str] = []
    if invalid_agents:
        errors.append(f"Unknown requested_agents identifier(s): {', '.join(invalid_agents)}")
    if not complaints and not cases:
        errors.append("No eligible complaints or investigation cases available in orchestration scope.")

    llm_status = get_llm_provider("orchestrator").get_status().model_dump()
    is_valid = len(errors) == 0
    return {
        "lifecycle_status": "received" if is_valid else "failed",
        "processing_mode": "deterministic_orchestrator",
        "llm_status": llm_status,
        "normalized_whitelist": whitelist,
        "is_valid": is_valid,
        "validation_errors": errors,
        "node_trace": _trace(
            state,
            "1_request_intake_and_scope",
            (
                f"Received investigation scope with {len(complaints)} complaint(s) and {len(cases)} case(s)"
                if is_valid
                else f"Scope validation failed: {'; '.join(errors)}"
            ),
            outcome="completed" if is_valid else "failed",
            config=config,
        ),
    }


def _route_after_intake(state: OrchestratorState) -> str:
    return "plan" if state.get("is_valid") else "invalid"


def node_plan_execution(state: OrchestratorState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 2: Deterministic Agent Selection & Dependency Planning (lifecycle: planning)."""
    plan, skipped, unavailable, eff_strategy, fallback_reason = build_execution_plan(
        state=state, whitelist=state.get("normalized_whitelist")
    )
    planned_count = len(plan.get("planned_steps") or [])
    return {
        "lifecycle_status": "planning",
        "execution_plan": plan,
        "skipped_agents": skipped,
        "unavailable_agents": unavailable,
        "effective_strategy": eff_strategy,
        "strategy_fallback_reason": fallback_reason,
        "node_trace": _trace(
            state,
            "2_intelligent_execution_planning",
            (
                f"Planned {planned_count} specialist step(s), skipped {len(skipped)} irrelevant/excluded agent(s), "
                f"effective_strategy='{eff_strategy}'"
            ),
            config=config,
        ),
    }


def _route_after_planning(state: OrchestratorState) -> str:
    return "dry_run" if state.get("plan_only") else "execute"


def node_execute_stage1(state: OrchestratorState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 3: Stage 1 Sequential Foundation — Complaint Intelligence (lifecycle: executing)."""
    configurable = (config or {}).get("configurable") or {}
    session_factory = configurable.get("session_factory")
    plan = state.get("execution_plan") or {}
    stage1_steps = [s for s in (plan.get("planned_steps") or []) if s["stage"] == "stage_1_intake"]
    complaint_codes = [c["complaint_code"] for c in (state.get("complaints_snapshot") or [])]

    step_logs: List[Dict[str, Any]] = []
    stage1_codes: List[str] = []

    if stage1_steps and session_factory is not None:
        outcome = execute_stage1_complaint_intelligence(
            session_factory=session_factory,
            complaint_codes=complaint_codes,
            force_reanalyze=bool(state.get("force_reanalyze")),
            max_retries=int(state.get("max_retries", 1)),
            selection_reason=stage1_steps[0]["reason"],
            actor_context=state.get("actor_context"),
            ip_address=state.get("ip_address"),
        )
        stage1_codes = outcome.pop("analysis_codes", [])
        step_logs.append(outcome)
        trace_detail = f"Stage 1 Complaint Intelligence finished with status='{outcome['status']}' across {len(complaint_codes)} complaint(s)"
    else:
        trace_detail = "Stage 1 Complaint Intelligence skipped per execution plan"

    return {
        "lifecycle_status": "executing",
        "step_logs": step_logs,
        "stage1_codes": stage1_codes,
        "node_trace": _trace(state, "3_stage1_complaint_intelligence", trace_detail, config=config),
    }


def node_execute_stage2(state: OrchestratorState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 4: Stage 2 Specialist Dispatch (Threat, Website, Payment)."""
    configurable = (config or {}).get("configurable") or {}
    session_factory = configurable.get("session_factory")
    plan = state.get("execution_plan") or {}
    stage2_steps = [s for s in (plan.get("planned_steps") or []) if s["stage"] == "stage_2_specialists"]
    complaint_codes = [c["complaint_code"] for c in (state.get("complaints_snapshot") or [])]
    existing_logs = list(state.get("step_logs") or [])

    if stage2_steps and session_factory is not None:
        s2_logs = execute_stage2_specialists(
            session_factory=session_factory,
            planned_stage2=stage2_steps,
            effective_strategy=state.get("effective_strategy") or "sequential",
            complaint_codes=complaint_codes,
            force_reanalyze=bool(state.get("force_reanalyze")),
            max_retries=int(state.get("max_retries", 1)),
            starting_step_order=len(existing_logs) + 1,
            actor_context=state.get("actor_context"),
            ip_address=state.get("ip_address"),
        )
        existing_logs.extend(s2_logs)
        s2_outcomes = {r["agent_id"]: r.pop("summary", {}) for r in s2_logs}
        detail = f"Stage 2 dispatched {len(s2_logs)} specialist(s) via strategy='{state.get('effective_strategy')}'"
    else:
        s2_outcomes = {}
        detail = "Stage 2 specialist execution had no selected agents"

    return {
        "step_logs": existing_logs,
        "stage2_outcomes": s2_outcomes,
        "node_trace": _trace(state, "4_stage2_specialist_dispatch", detail, config=config),
    }


def node_evaluate_specialist_outcomes(
    state: OrchestratorState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 5: Verify specialist outcomes & separate skipped/unavailable from executed/failed."""
    step_logs = list(state.get("step_logs") or [])
    executed_ok = [s for s in step_logs if s["status"] == "completed"]
    executed_fail = [s for s in step_logs if s["status"] == "failed"]

    outcomes_summary = {
        "executed_completed_count": len(executed_ok),
        "executed_failed_count": len(executed_fail),
        "skipped_count": len(state.get("skipped_agents") or []),
        "unavailable_count": len(state.get("unavailable_agents") or []),
        "note": "Only verified completed specialist invocations are counted; missing/skipped/failed results never imply safety.",
    }
    return {
        "specialist_outcomes": outcomes_summary,
        "node_trace": _trace(
            state,
            "5_result_verification_and_status",
            f"Verified specialist outcomes: {len(executed_ok)} completed, {len(executed_fail)} failed, {len(state.get('skipped_agents') or [])} skipped",
            config=config,
        ),
    }


def node_execute_stage3(state: OrchestratorState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 6: Stage 3 Dependent Consolidation — Classification & Reporting (agent-6)."""
    configurable = (config or {}).get("configurable") or {}
    session_factory = configurable.get("session_factory")
    plan = state.get("execution_plan") or {}
    stage3_steps = [s for s in (plan.get("planned_steps") or []) if s["stage"] == "stage_3_reporting"]
    complaint_codes = [c["complaint_code"] for c in (state.get("complaints_snapshot") or [])]
    existing_logs = list(state.get("step_logs") or [])

    if stage3_steps and session_factory is not None:
        outcome = execute_stage3_reporting(
            session_factory=session_factory,
            complaint_codes=complaint_codes,
            report_category=state.get("report_category") or "Investigation Dossier",
            force_reanalyze=bool(state.get("force_reanalyze")),
            max_retries=int(state.get("max_retries", 1)),
            step_order=len(existing_logs) + 1,
            selection_reason=stage3_steps[0]["reason"],
            actor_context=state.get("actor_context"),
            ip_address=state.get("ip_address"),
        )
        report_data = outcome.pop("report_data", {})
        existing_logs.append(outcome)
        detail = (
            f"Stage 3 Classification & Reporting completed ({report_data.get('report_code')})"
            if outcome["status"] == "completed"
            else f"Stage 3 Classification & Reporting failed: {outcome.get('error_detail')}"
        )
    else:
        report_data = {}
        detail = "Stage 3 Classification & Reporting skipped per execution plan"

    return {
        "step_logs": existing_logs,
        "stage3_outcome": report_data,
        "node_trace": _trace(state, "6_stage3_classification_reporting", detail, config=config),
    }


def node_compile_handoff(state: OrchestratorState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 7: Compute final lifecycle status & compile executive summary and officer handoff."""
    # Add explicit non-executed records for skipped/unavailable specialists so timeline/steps remain explicit
    executed_logs = list(state.get("step_logs") or [])
    skipped = list(state.get("skipped_agents") or [])
    completed_steps = [s for s in executed_logs if s["status"] == "completed"]
    failed_steps = [s for s in executed_logs if s["status"] == "failed"]

    # Append skipped steps after executed steps for complete trace transparency
    full_step_records = list(executed_logs)
    for sk in skipped:
        full_step_records.append(
            {
                "step_order": len(full_step_records) + 1,
                "stage_name": sk["stage"],
                "agent_id": sk["agent_id"],
                "agent_name": sk["agent_name"],
                "status": "skipped",
                "selection_reason": sk["reason"],
                "input_scope": {},
                "output_reference": None,
                "specialist_log_code": None,
                "retry_count": 0,
                "max_retries": 0,
                "error_detail": None,
                "started_at": None,
                "completed_at": None,
            }
        )

    if failed_steps and completed_steps:
        lifecycle = "partially_completed"
    elif failed_steps and not completed_steps:
        lifecycle = "failed"
    elif completed_steps or skipped:
        lifecycle = "completed"
    else:
        lifecycle = "failed"

    r_data = state.get("stage3_outcome") or {}
    final_report_code = r_data.get("report_code")
    final_class = r_data.get("overall_classification")
    risk_lvl = r_data.get("preliminary_risk_level")
    risk_score = r_data.get("overall_risk_score")

    summary = {
        "lifecycle_status": lifecycle,
        "completed_specialists": [s["agent_name"] for s in completed_steps],
        "failed_specialists": [{"agent": s["agent_name"], "error": s.get("error_detail")} for s in failed_steps],
        "skipped_specialists": [s["agent_name"] for s in skipped],
        "unavailable_capabilities": state.get("unavailable_agents") or [],
        "final_report_code": final_report_code,
        "final_classification": final_class,
        "preliminary_risk_level": risk_lvl,
        "overall_risk_score": risk_score,
        "overall_alert_posture": r_data.get("overall_alert_posture"),
        "highest_specialist_alert": r_data.get("highest_specialist_alert"),
        "alert_divergence_explanation": r_data.get("alert_divergence_explanation"),
        "score_metric_type": r_data.get("score_metric_type"),
        "gap_counts": r_data.get("gap_counts"),
        "execution_atomicity_note": (
            "Each specialist agent commits its own results independently; already-committed specialist "
            "analyses remain preserved if orchestration or a sibling agent fails."
        ),
        "external_integration_note": (
            "Executed in deterministic baseline mode (LLM_ENABLED=false). External WHOIS/DNS, threat feeds, "
            "and NPCI/bank KYC APIs remain unavailable."
            if not (state.get("llm_status") or {}).get("active")
            else "Executed with bounded unverified LLM narrative assistance; external WHOIS/DNS, threat feeds, and NPCI/bank KYC APIs remain unavailable."
        ),
        "llm_assist": safe_generate_unverified_assist(
            system_prompt=(
                "You assist cybercrime supervisors. Write a 2-sentence non-accusatory executive summary "
                "of the multi-agent run outcome without inventing identifiers or authorizing enforcement."
            ),
            user_prompt=(
                f"Lifecycle: {lifecycle}, Completed: {[s['agent_name'] for s in completed_steps]}, "
                f"Failed: {[s['agent_name'] for s in failed_steps]}, Skipped: {[s['agent_name'] for s in skipped]}, "
                f"Alert Posture: {r_data.get('overall_alert_posture')}."
            ),
            agent_key="orchestrator",
        ),
    }

    handoff = {
        "target_audience": "Authorised Investigating Officer",
        "orchestrator_agent": "Chief Intelligence Orchestrator (agent-1)",
        "lifecycle_status": lifecycle,
        "requires_officer_verification": True,
        "automated_legal_action": False,
        "recommended_report_code": final_report_code,
        "review_items": r_data.get("officer_review_checklist") or [
            {
                "check_id": "ORCH-CHK-01",
                "area": "Officer Evidence Verification",
                "review_item": "Review specialist results and perform formal bank/telecom/WHOIS verification before enforcement.",
                "automated_legal_action": False,
            }
        ],
    }

    return {
        "lifecycle_status": lifecycle,
        "step_logs": full_step_records,
        "final_report_code": final_report_code,
        "final_classification": final_class,
        "preliminary_risk_level": risk_lvl,
        "overall_risk_score": risk_score,
        "executive_summary": summary,
        "officer_handoff": handoff,
        "node_trace": _trace(
            state,
            "7_summary_and_officer_handoff",
            f"Compiled final summary: lifecycle='{lifecycle}', completed={len(completed_steps)}, failed={len(failed_steps)}, skipped={len(skipped)}",
            config=config,
        ),
    }


def node_persist_orchestration(state: OrchestratorState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 8: Validate & Persist OrchestrationRun and OrchestrationStepLog records."""
    if not state.get("is_valid"):
        return {
            "persistence_ready": False,
            "persistence_summary": {"persisted": False, "reason": "Invalid orchestration scope"},
            "node_trace": _trace(
                state,
                "8_validation_and_persistence",
                "Skipped orchestration persistence due to invalid input scope",
                outcome="skipped",
                config=config,
            ),
        }

    if state.get("plan_only"):
        return {
            "persistence_ready": False,
            "persistence_summary": {"persisted": False, "reason": "Dry-run plan only"},
            "node_trace": _trace(
                state,
                "8_validation_and_persistence",
                "Completed dry-run execution plan without persisting run",
                outcome="skipped",
                config=config,
            ),
        }

    configurable = (config or {}).get("configurable") or {}
    persist_fn = configurable.get("persist_fn")
    summary: Dict[str, Any] = {"persisted": False, "mode": "dry_run"}
    if callable(persist_fn):
        summary = persist_fn(state)

    return {
        "persistence_ready": True,
        "persistence_summary": summary,
        "node_trace": _trace(
            state,
            "8_validation_and_persistence",
            "Validated and persisted orchestration run & step telemetry" if summary.get("persisted") else "Validated orchestration run",
            outcome="completed",
            config=config,
        ),
    }


def build_orchestrator_graph():
    builder = StateGraph(OrchestratorState)

    builder.add_node("intake_scope", node_intake_and_scope)
    builder.add_node("plan_execution", node_plan_execution)
    builder.add_node("execute_stage1", node_execute_stage1)
    builder.add_node("execute_stage2", node_execute_stage2)
    builder.add_node("evaluate_outcomes", node_evaluate_specialist_outcomes)
    builder.add_node("execute_stage3", node_execute_stage3)
    builder.add_node("compile_handoff", node_compile_handoff)
    builder.add_node("persist_orchestration", node_persist_orchestration)

    builder.add_edge(START, "intake_scope")
    builder.add_conditional_edges(
        "intake_scope",
        _route_after_intake,
        {
            "plan": "plan_execution",
            "invalid": "persist_orchestration",
        },
    )
    builder.add_conditional_edges(
        "plan_execution",
        _route_after_planning,
        {
            "execute": "execute_stage1",
            "dry_run": "persist_orchestration",
        },
    )
    builder.add_edge("execute_stage1", "execute_stage2")
    builder.add_edge("execute_stage2", "evaluate_outcomes")
    builder.add_edge("evaluate_outcomes", "execute_stage3")
    builder.add_edge("execute_stage3", "compile_handoff")
    builder.add_edge("compile_handoff", "persist_orchestration")
    builder.add_edge("persist_orchestration", END)

    return builder.compile()


ORCHESTRATOR_WORKFLOW_NODES = [
    "1. Request Intake and Scope Resolution",
    "2. Intelligent Execution Planning",
    "3. Stage 1: Complaint Intelligence Execution",
    "4. Stage 2: Specialist Execution Dispatch",
    "5. Specialist Result Verification",
    "6. Stage 3: Classification & Reporting Execution",
    "7. Executive Summary and Officer Handoff",
    "8. Validation and Orchestration Persistence",
]

orchestrator_graph = build_orchestrator_graph()
