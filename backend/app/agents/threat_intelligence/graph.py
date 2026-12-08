from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph

from app.agents.threat_intelligence.correlator import (
    build_relationship_network,
    collect_and_normalize_indicators,
    correlate_normalized_indicators,
)
from app.agents.threat_intelligence.risk_and_findings import (
    assess_overall_threat_risk,
    detect_recurring_fraud_patterns,
    generate_threat_findings,
)
from app.agents.threat_intelligence.state import ThreatIntelligenceState
from app.services.llm_provider import get_llm_provider, safe_generate_unverified_assist


def _trace(
    state: ThreatIntelligenceState,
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


def node_collect_inputs(state: ThreatIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 1: Threat Intelligence Input Collection & Validation."""
    complaints = state.get("complaints_snapshot") or []
    indicators = state.get("stored_indicators_snapshot") or []
    errors: List[str] = []

    if not complaints and not indicators:
        errors.append("No eligible complaints or extracted indicators available for threat correlation.")

    provider = get_llm_provider("threat_intelligence")
    llm_status = provider.get_status().model_dump()
    # Threat intelligence uses deterministic correlation while API key is not configured
    processing_mode = "deterministic_correlation"

    is_valid = len(errors) == 0
    return {
        "is_valid": is_valid,
        "validation_errors": errors,
        "processing_mode": processing_mode,
        "llm_status": llm_status,
        "node_trace": _trace(
            state,
            "1_threat_intelligence_input_collection",
            (
                f"Collected {len(complaints)} complaint(s) and {len(indicators)} stored indicator(s)"
                if is_valid
                else f"Collection validation failed: {'; '.join(errors)}"
            ),
            outcome="completed" if is_valid else "failed",
            config=config,
        ),
    }


def _route_after_collection(state: ThreatIntelligenceState) -> str:
    return "normalize" if state.get("is_valid") else "invalid"


def node_normalize_indicators(state: ThreatIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 2: Indicator Normalization & Intra-Complaint Deduplication."""
    normalized, collapsed = collect_and_normalize_indicators(
        complaints=state.get("complaints_snapshot") or [],
        stored_indicators=state.get("stored_indicators_snapshot") or [],
        cases=state.get("cases_snapshot") or [],
    )
    matchable_count = sum(1 for item in normalized if item.get("correlation_eligible"))
    masked_count = sum(1 for item in normalized if item.get("is_masked"))
    demo_count = sum(1 for item in normalized if item.get("is_demo_record"))
    return {
        "normalized_indicators": normalized,
        "duplicate_indicators_collapsed": collapsed,
        "node_trace": _trace(
            state,
            "2_indicator_normalization",
            (
                f"Collected {len(normalized)} indicator observation(s) "
                f"({matchable_count} canonical matchable, {masked_count} masked/insufficient, "
                f"{demo_count} demo reference); collapsed {collapsed} duplicate(s)"
            ),
            config=config,
        ),
    }


def node_correlate_cross_complaints(state: ThreatIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 3: Cross-Complaint Correlation."""
    correlations = correlate_normalized_indicators(state.get("normalized_indicators") or [])
    return {
        "correlations": correlations,
        "node_trace": _trace(
            state,
            "3_cross_complaint_correlation",
            f"Discovered {len(correlations)} exact cross-complaint indicator correlation(s)",
            config=config,
        ),
    }


def node_discover_relationships(state: ThreatIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 4: Relationship Discovery (Graph Nodes & Edges)."""
    nodes, edges = build_relationship_network(
        complaints=state.get("complaints_snapshot") or [],
        normalized_items=state.get("normalized_indicators") or [],
        correlations=state.get("correlations") or [],
    )
    return {
        "network_nodes": nodes,
        "network_edges": edges,
        "node_trace": _trace(
            state,
            "4_relationship_discovery",
            f"Constructed relationship network with {len(nodes)} node(s) and {len(edges)} edge(s)",
            config=config,
        ),
    }


def node_detect_fraud_patterns(state: ThreatIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 5: Fraud Pattern Detection."""
    patterns = detect_recurring_fraud_patterns(
        complaints=state.get("complaints_snapshot") or [],
        correlations=state.get("correlations") or [],
        analysis_results=state.get("analysis_results_snapshot") or [],
    )
    return {
        "fraud_patterns": patterns,
        "node_trace": _trace(
            state,
            "5_fraud_pattern_detection",
            f"Detected {len(patterns)} recurring pattern observation(s)",
            config=config,
        ),
    }


def node_assess_threat_risk(state: ThreatIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 6: Threat Risk Assessment."""
    correlations = state.get("correlations") or []
    patterns = state.get("fraud_patterns") or []
    findings, finding_risks = generate_threat_findings(correlations, patterns)
    overall = assess_overall_threat_risk(
        complaints=state.get("complaints_snapshot") or [],
        normalized_items=state.get("normalized_indicators") or [],
        correlations=correlations,
        patterns=patterns,
        finding_risks=finding_risks,
    )
    return {
        "findings": findings,
        "threat_risk_assessment": overall,
        "node_trace": _trace(
            state,
            "6_threat_risk_assessment",
            f"Overall preliminary threat risk: {overall['preliminary_threat_risk_level']} ({overall['risk_score']}/100)",
            config=config,
        ),
    }


def node_generate_findings(state: ThreatIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 7: Intelligence Finding Generation & Chief Orchestrator Handoff."""
    findings = state.get("findings") or []
    correlations = state.get("correlations") or []
    overall = state.get("threat_risk_assessment") or {}

    has_domain_cluster = any(c["indicator_type"] in {"Domain", "URL"} for c in correlations)
    has_payment_cluster = any(c["indicator_type"] in {"UPI ID", "Bank Account", "Transaction ID"} for c in correlations)

    recommended_agents = []
    if has_domain_cluster:
        recommended_agents.append("Website Investigation")
    if has_payment_cluster:
        recommended_agents.append("Payment Intelligence & Risk")
    if findings:
        recommended_agents.append("Classification & Reporting")

    handoff = {
        "target_orchestrator": "Chief Intelligence Orchestrator",
        "source_agent": "Threat Intelligence",
        "processing_mode": state.get("processing_mode", "deterministic_correlation"),
        "preliminary_threat_level": overall.get("preliminary_threat_risk_level"),
        "risk_score": overall.get("risk_score"),
        "correlation_count": len(correlations),
        "finding_count": len(findings),
        "recommended_next_agents": recommended_agents,
        "requires_officer_verification": True,
        "llm_assist": safe_generate_unverified_assist(
            system_prompt=(
                "You assist cybercrime investigators. Explain masked indicator correlation patterns conservatively "
                "without claiming matching identifiers prove a common criminal, inventing indicators, or asserting account ownership."
            ),
            user_prompt=(
                f"Correlations: {len(correlations)}, Findings: {len(findings)}, "
                f"Types: {[c.get('indicator_type') for c in correlations[:6]]}, "
                f"Preliminary Level: {overall.get('preliminary_threat_risk_level')} ({overall.get('risk_score')}/100)."
            ),
            agent_key="threat_intelligence",
        ),
    }
    return {
        "orchestrator_handoff": handoff,
        "node_trace": _trace(
            state,
            "7_intelligence_finding_generation",
            f"Finalized {len(findings)} structured intelligence finding(s) and orchestrator handoff",
            config=config,
        ),
    }


def node_persist_threat_results(state: ThreatIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 8: Result Validation and Persistence."""
    if not state.get("is_valid"):
        return {
            "persistence_ready": False,
            "persistence_summary": {"persisted": False, "reason": "No valid inputs to correlate"},
            "node_trace": _trace(
                state,
                "8_result_validation_and_persistence",
                "Skipped persistence due to empty or invalid input",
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
            "8_result_validation_and_persistence",
            "Validated and persisted threat intelligence results" if summary.get("persisted") else "Validated results",
            outcome="completed",
            config=config,
        ),
    }


def build_threat_intelligence_graph():
    builder = StateGraph(ThreatIntelligenceState)

    builder.add_node("collect_inputs", node_collect_inputs)
    builder.add_node("normalize_indicators", node_normalize_indicators)
    builder.add_node("correlate_cross_complaints", node_correlate_cross_complaints)
    builder.add_node("discover_relationships", node_discover_relationships)
    builder.add_node("detect_fraud_patterns", node_detect_fraud_patterns)
    builder.add_node("assess_threat_risk", node_assess_threat_risk)
    builder.add_node("generate_findings", node_generate_findings)
    builder.add_node("persist_results", node_persist_threat_results)

    builder.add_edge(START, "collect_inputs")
    builder.add_conditional_edges(
        "collect_inputs",
        _route_after_collection,
        {
            "normalize": "normalize_indicators",
            "invalid": "persist_results",
        },
    )
    builder.add_edge("normalize_indicators", "correlate_cross_complaints")
    builder.add_edge("correlate_cross_complaints", "discover_relationships")
    builder.add_edge("discover_relationships", "detect_fraud_patterns")
    builder.add_edge("detect_fraud_patterns", "assess_threat_risk")
    builder.add_edge("assess_threat_risk", "generate_findings")
    builder.add_edge("generate_findings", "persist_results")
    builder.add_edge("persist_results", END)

    return builder.compile()


THREAT_INTELLIGENCE_WORKFLOW_NODES = [
    "1. Threat Intelligence Input Collection",
    "2. Indicator Normalization",
    "3. Cross-Complaint Correlation",
    "4. Relationship Discovery",
    "5. Fraud Pattern Detection",
    "6. Threat Risk Assessment",
    "7. Intelligence Finding Generation",
    "8. Result Validation and Persistence",
]

threat_intelligence_graph = build_threat_intelligence_graph()
