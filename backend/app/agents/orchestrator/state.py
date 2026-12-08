from typing import Any, Dict, List, Optional, TypedDict


class OrchestratorState(TypedDict, total=False):
    """Typed LangGraph state flowing through all 8 nodes of Chief Intelligence Orchestrator (agent-1)."""

    # Intake & Configuration
    run_code: str
    idempotency_key: Optional[str]
    lifecycle_status: str  # received | planning | executing | partially_completed | completed | failed
    processing_mode: str  # "deterministic_orchestrator"
    requested_strategy: str  # "sequential" | "parallel_specialists"
    effective_strategy: str
    strategy_fallback_reason: Optional[str]
    db_dialect: str
    requested_agents: Optional[List[str]]
    include_report: bool
    report_category: str
    max_retries: int
    force_reanalyze: bool
    plan_only: bool
    actor_context: Optional[Dict[str, Any]]
    ip_address: Optional[str]
    llm_status: Dict[str, Any]

    # Resolved Investigation Scope
    scope_type: str
    complaints_snapshot: List[Dict[str, Any]]
    cases_snapshot: List[Dict[str, Any]]
    stored_indicators_snapshot: List[Dict[str, Any]]
    stored_websites_snapshot: List[Dict[str, Any]]
    stored_payments_snapshot: List[Dict[str, Any]]
    is_valid: bool
    validation_errors: List[str]

    # Node 2: Planner Outputs
    execution_plan: Dict[str, Any]
    skipped_agents: List[Dict[str, Any]]
    unavailable_agents: List[Dict[str, Any]]
    normalized_whitelist: Optional[List[str]]

    # Nodes 3-6: Specialist Execution Steps
    step_logs: List[Dict[str, Any]]
    stage1_codes: List[str]
    stage2_outcomes: Dict[str, Dict[str, Any]]
    stage3_outcome: Dict[str, Any]
    specialist_outcomes: Dict[str, Any]

    # Node 7: Final Summary & Officer Handoff
    final_report_code: Optional[str]
    final_classification: Optional[str]
    preliminary_risk_level: Optional[str]
    overall_risk_score: Optional[int]
    executive_summary: Dict[str, Any]
    officer_handoff: Dict[str, Any]

    # Node 8: Persistence & Trace
    persistence_ready: bool
    persistence_summary: Dict[str, Any]
    node_trace: List[Dict[str, Any]]
