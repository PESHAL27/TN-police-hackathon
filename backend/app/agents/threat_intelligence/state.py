from typing import Any, Dict, List, Optional, TypedDict


class ThreatIntelligenceState(TypedDict, total=False):
    """Typed LangGraph state flowing through all 8 nodes of the Threat Intelligence Agent."""

    # Input collection
    complaints_snapshot: List[Dict[str, Any]]
    cases_snapshot: List[Dict[str, Any]]
    stored_indicators_snapshot: List[Dict[str, Any]]
    analysis_results_snapshot: List[Dict[str, Any]]
    existing_threats_snapshot: List[Dict[str, Any]]
    processing_mode: str  # "deterministic_correlation"
    llm_status: Dict[str, Any]

    # Validation
    is_valid: bool
    validation_errors: List[str]

    # Node 2: Normalized indicators
    normalized_indicators: List[Dict[str, Any]]
    duplicate_indicators_collapsed: int

    # Node 3: Cross-complaint correlations
    correlations: List[Dict[str, Any]]

    # Node 4: Relationship network
    network_nodes: List[Dict[str, Any]]
    network_edges: List[Dict[str, Any]]

    # Node 5: Fraud patterns
    fraud_patterns: List[Dict[str, Any]]

    # Node 6: Threat risk assessment
    threat_risk_assessment: Dict[str, Any]

    # Node 7: Findings & Orchestrator handoff
    findings: List[Dict[str, Any]]
    orchestrator_handoff: Dict[str, Any]

    # Node 8: Persistence & Trace
    persistence_ready: bool
    persistence_summary: Dict[str, Any]
    node_trace: List[Dict[str, Any]]
