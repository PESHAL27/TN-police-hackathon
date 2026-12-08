from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph

from app.agents.classification_reporting.classifier_and_timeline import (
    build_unified_timeline,
    classify_evidence_tiers,
    detect_contradictions_and_gaps,
)
from app.agents.classification_reporting.consolidator import (
    consolidate_specialist_findings,
    gather_raw_specialist_findings,
)
from app.agents.classification_reporting.report_builder import (
    build_structured_report_and_markdown,
    synthesize_transparent_risk,
)
from app.agents.classification_reporting.state import ClassificationReportingState
from app.services.llm_provider import get_llm_provider, safe_generate_unverified_assist


def _trace(
    state: ClassificationReportingState,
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


def node_collect_agent_evidence(
    state: ClassificationReportingState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 1: Collect investigation, complaint, and specialist agent evidence."""
    complaints = state.get("complaints_snapshot") or []
    cases = state.get("cases_snapshot") or []
    raw_items = gather_raw_specialist_findings(state)

    errors: List[str] = []
    if not complaints and not cases and not raw_items:
        errors.append("No complaints, investigation cases, or specialist findings available for reporting.")

    llm_status = get_llm_provider("classification_reporting").get_status().model_dump()
    is_valid = len(errors) == 0
    return {
        "raw_specialist_findings": raw_items,
        "processing_mode": "deterministic_passive",
        "llm_status": llm_status,
        "is_valid": is_valid,
        "validation_errors": errors,
        "node_trace": _trace(
            state,
            "1_evidence_and_agent_collection",
            (
                f"Collected {len(raw_items)} specialist/artifact observation(s) across "
                f"{len(complaints)} complaint(s) and {len(cases)} case(s)"
                if is_valid
                else f"Collection failed: {'; '.join(errors)}"
            ),
            outcome="completed" if is_valid else "failed",
            config=config,
        ),
    }


def _route_after_collection(state: ClassificationReportingState) -> str:
    return "consolidate" if state.get("is_valid") else "invalid"


def node_consolidate_findings(
    state: ClassificationReportingState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 2: Consolidate specialist findings without losing provenance or differences."""
    raw_items = state.get("raw_specialist_findings") or []
    consolidated, merged = consolidate_specialist_findings(raw_items)
    return {
        "consolidated_findings": consolidated,
        "duplicate_citations_merged": merged,
        "node_trace": _trace(
            state,
            "2_finding_consolidation_and_dedup",
            f"Consolidated {len(raw_items)} observation(s) into {len(consolidated)} unique item(s); merged {merged} cross-agent citation(s)",
            config=config,
        ),
    }


def node_classify_evidence_tiers(
    state: ClassificationReportingState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 3: Classify findings into non-escalating verification tiers & 5-state availability matrix."""
    consolidated = state.get("consolidated_findings") or []
    classified, tier_counts, matrix = classify_evidence_tiers(consolidated, state)
    return {
        "classified_findings": classified,
        "tier_counts": tier_counts,
        "evidence_availability_matrix": matrix,
        "node_trace": _trace(
            state,
            "3_evidence_tier_classification",
            (
                f"Classified {len(classified)} item(s) — confirmed={tier_counts['confirmed_observation']}, "
                f"exact_match={tier_counts['exact_identifier_match']}, "
                f"heuristic={tier_counts['heuristic_signal']}, "
                f"unverified_or_demo={tier_counts['unverified_or_demo_intelligence']}"
            ),
            config=config,
        ),
    }


def node_analyze_gaps_and_contradictions(
    state: ClassificationReportingState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 4: Detect cross-agent contradictions, normalization diffs, missing info, and questions."""
    classified = state.get("classified_findings") or []
    contradictions, norm_diffs, missing, questions = detect_contradictions_and_gaps(state, classified)
    return {
        "contradictions": contradictions,
        "category_normalization_differences": norm_diffs,
        "missing_evidence_items": missing,
        "unresolved_questions": questions,
        "node_trace": _trace(
            state,
            "4_contradiction_and_gap_analysis",
            (
                f"Detected {len(contradictions)} contradiction(s), {len(norm_diffs)} normalization note(s), "
                f"{len(missing)} missing/skipped gap(s), {len(questions)} unresolved question(s)"
            ),
            config=config,
        ),
    }


def node_build_unified_timeline(
    state: ClassificationReportingState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 5: Build unified chronological timeline and separated evidence/processing timelines."""
    timeline, timelines = build_unified_timeline(state)
    return {
        "timeline": timeline,
        "timelines": timelines,
        "node_trace": _trace(
            state,
            "5_unified_timeline_construction",
            (
                f"Constructed chronological timeline with {len(timeline)} event(s) "
                f"({len(timelines.get('investigation_evidence_timeline') or [])} case/evidence, "
                f"{len(timelines.get('system_processing_timeline') or [])} processing)"
            ),
            config=config,
        ),
    }


def node_synthesize_risk_summary(
    state: ClassificationReportingState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 6: Transparent risk synthesis deduplicating shared evidence across specialists."""
    classified = state.get("classified_findings") or []
    contradictions = state.get("contradictions") or []
    risk_synthesis = synthesize_transparent_risk(state, classified, contradictions)
    return {
        "risk_synthesis": risk_synthesis,
        "node_trace": _trace(
            state,
            "6_transparent_risk_synthesis",
            f"Synthesized preliminary investigation risk: {risk_synthesis['preliminary_risk_level']} ({risk_synthesis['risk_score']}/100)",
            config=config,
        ),
    }


def node_generate_investigation_report(
    state: ClassificationReportingState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 7: Generate officer-ready structured JSON & Markdown report plus review checklist."""
    overall_class, report_title, structured, md_text = build_structured_report_and_markdown(state)
    risk = state.get("risk_synthesis") or {}
    classified = state.get("classified_findings") or []

    llm_assist = safe_generate_unverified_assist(
        system_prompt=(
            "You assist cybercrime investigators. Provide a brief neutral contextual synthesis "
            "explaining evidence tiers, contradictions, and alert posture without altering risk scores, "
            "inventing facts, or issuing legal determinations."
        ),
        user_prompt=(
            f"Classification: {overall_class}; Alert Posture: {risk.get('overall_alert_posture')}; "
            f"Findings: {len(classified)}; Contradictions: {len(state.get('contradictions') or [])}; "
            f"Gap Counts: {(structured.get('executive_summary') or {}).get('gap_counts')}."
        ),
        agent_key="classification_reporting",
    )
    structured["llm_contextual_synthesis"] = llm_assist

    handoff = {
        "target_orchestrator": "Chief Intelligence Orchestrator",
        "source_agent": "Classification & Reporting",
        "processing_mode": state.get("processing_mode", "deterministic_passive"),
        "overall_classification": overall_class,
        "preliminary_risk_level": risk.get("preliminary_risk_level"),
        "risk_score": risk.get("risk_score"),
        "score_metric_type": risk.get("score_metric_type"),
        "overall_alert_posture": risk.get("overall_alert_posture"),
        "highest_specialist_alert": risk.get("highest_specialist_alert"),
        "gap_counts": (structured.get("executive_summary") or {}).get("gap_counts"),
        "consolidated_findings_count": len(classified),
        "requires_officer_verification": True,
        "automated_legal_action": False,
        "llm_assist": llm_assist,
    }
    return {
        "overall_classification": overall_class,
        "report_title": report_title,
        "structured_report": structured,
        "markdown_content": md_text,
        "orchestrator_handoff": handoff,
        "node_trace": _trace(
            state,
            "7_structured_report_generation",
            f"Compiled officer-ready dossier '{report_title}' (Requires Officer Verification)",
            config=config,
        ),
    }


def node_persist_report_results(
    state: ClassificationReportingState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 8: Validate and persist report dossier, consolidated items, and traces."""
    if not state.get("is_valid"):
        return {
            "persistence_ready": False,
            "persistence_summary": {"persisted": False, "reason": "No valid report scope"},
            "node_trace": _trace(
                state,
                "8_validation_and_persistence",
                "Skipped persistence due to empty or invalid reporting scope",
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
            "Validated and persisted classification report dossier" if summary.get("persisted") else "Validated report",
            outcome="completed",
            config=config,
        ),
    }


def build_classification_reporting_graph():
    builder = StateGraph(ClassificationReportingState)

    builder.add_node("collect_evidence", node_collect_agent_evidence)
    builder.add_node("consolidate_findings", node_consolidate_findings)
    builder.add_node("classify_tiers", node_classify_evidence_tiers)
    builder.add_node("analyze_gaps", node_analyze_gaps_and_contradictions)
    builder.add_node("build_timeline", node_build_unified_timeline)
    builder.add_node("synthesize_risk", node_synthesize_risk_summary)
    builder.add_node("generate_report", node_generate_investigation_report)
    builder.add_node("persist_results", node_persist_report_results)

    builder.add_edge(START, "collect_evidence")
    builder.add_conditional_edges(
        "collect_evidence",
        _route_after_collection,
        {
            "consolidate": "consolidate_findings",
            "invalid": "persist_results",
        },
    )
    builder.add_edge("consolidate_findings", "classify_tiers")
    builder.add_edge("classify_tiers", "analyze_gaps")
    builder.add_edge("analyze_gaps", "build_timeline")
    builder.add_edge("build_timeline", "synthesize_risk")
    builder.add_edge("synthesize_risk", "generate_report")
    builder.add_edge("generate_report", "persist_results")
    builder.add_edge("persist_results", END)

    return builder.compile()


CLASSIFICATION_REPORTING_WORKFLOW_NODES = [
    "1. Evidence and Specialist Collection",
    "2. Finding Consolidation and Deduplication",
    "3. Evidence Tier Classification",
    "4. Contradiction and Gap Analysis",
    "5. Unified Timeline Construction",
    "6. Transparent Risk Synthesis",
    "7. Structured Report Generation",
    "8. Validation and Persistence",
]

classification_reporting_graph = build_classification_reporting_graph()
