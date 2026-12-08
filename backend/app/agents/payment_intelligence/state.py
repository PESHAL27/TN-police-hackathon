from typing import Any, Dict, List, TypedDict


class PaymentIntelligenceState(TypedDict, total=False):
    """Typed LangGraph state flowing through all 8 nodes of the Payment Intelligence & Risk Agent."""

    # Node 1: Inputs & Validation
    complaints_snapshot: List[Dict[str, Any]]
    cases_snapshot: List[Dict[str, Any]]
    stored_indicators_snapshot: List[Dict[str, Any]]
    stored_payments_snapshot: List[Dict[str, Any]]
    website_inspections_snapshot: List[Dict[str, Any]]
    raw_payment_inputs: List[Dict[str, Any]]
    website_payment_profiles: List[Dict[str, Any]]
    processing_mode: str  # "deterministic_passive"
    llm_status: Dict[str, Any]
    is_valid: bool
    validation_errors: List[str]

    # Node 2: Normalization & Masked Protection
    normalized_payments: List[Dict[str, Any]]
    duplicate_payments_collapsed: int

    # Node 3: Passive Context Enrichment
    passive_intel_summary: Dict[str, Any]
    passive_context_by_key: Dict[str, Dict[str, Any]]

    # Node 4: Cross-Complaint Payment Correlation
    payment_correlations: List[Dict[str, Any]]

    # Node 5: Payment Fraud Patterns
    fraud_patterns: List[Dict[str, Any]]

    # Node 6: Payment Risk Assessment
    overall_risk_assessment: Dict[str, Any]

    # Node 7: Findings & Orchestrator Handoff
    findings: List[Dict[str, Any]]
    orchestrator_handoff: Dict[str, Any]

    # Node 8: Persistence & Trace
    persistence_ready: bool
    persistence_summary: Dict[str, Any]
    node_trace: List[Dict[str, Any]]
