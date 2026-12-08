from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph

from app.agents.complaint_intelligence.classifier import (
    analyze_fraud_patterns,
    classify_complaint,
)
from app.agents.complaint_intelligence.extractors import extract_all_indicators
from app.agents.complaint_intelligence.risk_assessor import (
    assess_preliminary_risk,
    detect_missing_information,
)
from app.agents.complaint_intelligence.state import ComplaintIntelligenceState
from app.services.llm_provider import get_llm_provider


def _trace(
    state: ComplaintIntelligenceState,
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


def node_validate_input(state: ComplaintIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 1: Complaint Input Validation."""
    errors: List[str] = []
    summary = (state.get("summary_text") or "").strip()
    district = (state.get("district") or "").strip()
    category = (state.get("reported_category") or "").strip()
    domain = (state.get("existing_suspect_domain") or "").strip()
    upi = (state.get("existing_suspect_upi") or "").strip()

    if not district:
        errors.append("Complaint district is missing.")
    if not summary and not domain and not upi and not category:
        errors.append("Complaint contains no narrative text, suspect indicators, or category.")
    if summary and len(summary) < 5 and not domain and not upi:
        errors.append("Complaint description is too short for meaningful analysis without indicators.")
    if (state.get("loss_amount_inr") or 0.0) < 0:
        errors.append("Reported loss amount cannot be negative.")

    is_valid = len(errors) == 0
    return {
        "is_valid": is_valid,
        "validation_errors": errors,
        "node_trace": _trace(
            state,
            "1_complaint_input_validation",
            "Validated complaint input" if is_valid else f"Validation failed: {'; '.join(errors)}",
            outcome="completed" if is_valid else "failed",
            config=config,
        ),
    }


def _route_after_validation(state: ComplaintIntelligenceState) -> str:
    return "understand" if state.get("is_valid") else "invalid"


def _sanitize_narrative_for_llm(text: str) -> str:
    """
    Strip unnecessary raw payment identifiers and sensitive personal data
    before sending complaint narrative context to an external LLM.
    """
    redacted = str(text or "")
    # Mask email addresses and UPI handles (localpart@domain/handle -> ***@domain/handle)
    redacted = re.sub(
        r"\b([A-Za-z0-9._-]{1,64})@([A-Za-z0-9.-]{2,64})\b",
        r"***@\2",
        redacted,
    )
    # Mask Indian / international phone numbers
    redacted = re.sub(
        r"(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b",
        "[PHONE_REDACTED]",
        redacted,
    )
    # Mask IFSC codes (11 chars: 4 letters + 0 + 6 alphanumeric)
    redacted = re.sub(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", "[IFSC_REDACTED]", redacted, flags=re.IGNORECASE)
    # Mask PAN numbers
    redacted = re.sub(r"\b[A-Z]{5}\d{4}[A-Z]\b", "[PAN_REDACTED]", redacted)
    # Mask long numeric bank account / Aadhaar / card / UTR numbers (9-20 digits)
    redacted = re.sub(r"\b\d{9,20}\b", "[ID_OR_ACCOUNT_REDACTED]", redacted)
    return redacted


def node_understand_complaint(state: ComplaintIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 2: Complaint Understanding (deterministic baseline + optional bounded LLM hook)."""
    summary = (state.get("summary_text") or "").strip()
    normalized = re.sub(r"\s+", " ", summary)

    tokens = re.findall(r"[a-zA-Z0-9._@-]{4,}", normalized.lower())
    stopwords = {"this", "that", "with", "from", "have", "were", "they", "been", "into", "victim", "complaint", "reported"}
    keywords = list(dict.fromkeys([t for t in tokens if t not in stopwords]))[:12]

    provider = get_llm_provider("complaint_intelligence")
    llm_status = provider.get_status().model_dump()
    llm_notes = None
    llm_usage = None
    processing_mode = "deterministic_baseline"

    if provider.is_available() and normalized:
        sanitized_narrative = _sanitize_narrative_for_llm(normalized)
        completion = provider.generate_structured_text(
            system_prompt=(
                "You assist Tamil Nadu Police cybercrime analysts. "
                "Provide a concise 2-sentence unverified analytical note summarizing the alleged modus operandi. "
                "Do not assert criminal guilt, invent identifiers, or assign risk scores."
            ),
            user_prompt=(
                f"District: {state.get('district')}\n"
                f"Reported Category: {state.get('reported_category')}\n"
                f"Sanitized Narrative: {sanitized_narrative}"
            ),
        )
        if completion.used_llm and completion.content:
            llm_notes = completion.content
            llm_usage = completion.usage
            processing_mode = "llm_assisted"
            llm_status["usage"] = completion.usage
            llm_status["unverified_analytical_assistance"] = True
            llm_status["assist_label"] = "Unverified Analytical Assistance — Not Verified Evidence"
        else:
            llm_status["fallback_reason"] = completion.error
            llm_status["unverified_analytical_assistance"] = True

    return {
        "normalized_text": normalized,
        "extracted_keywords": keywords,
        "llm_status": llm_status,
        "llm_notes": llm_notes,
        "llm_usage": llm_usage,
        "processing_mode": processing_mode,
        "node_trace": _trace(
            state,
            "2_complaint_understanding",
            f"Prepared complaint understanding in {processing_mode} mode",
            config=config,
        ),
    }


def node_extract_indicators(state: ComplaintIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 4: Entity and Indicator Extraction."""
    indicators = extract_all_indicators(
        text=state.get("normalized_text") or "",
        existing_domain=state.get("existing_suspect_domain"),
        existing_upi=state.get("existing_suspect_upi"),
    )
    return {
        "extracted_indicators": indicators,
        "node_trace": _trace(
            state,
            "4_entity_and_indicator_extraction",
            f"Extracted {len(indicators)} validated indicator(s)",
            config=config,
        ),
    }


def node_classify_category(state: ComplaintIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 3: Cybercrime Category Classification."""
    pre_indicators = list(state.get("extracted_indicators") or [])
    if not pre_indicators and state.get("existing_suspect_upi"):
        pre_indicators.append({"indicator_type": "UPI ID"})

    classification = classify_complaint(
        text=state.get("normalized_text") or "",
        reported_category=state.get("reported_category"),
        indicators=pre_indicators,
    )
    return {
        "classification": classification,
        "node_trace": _trace(
            state,
            "3_cybercrime_category_classification",
            f"Predicted category: {classification['predicted_category']} ({classification['classification_method']})",
            config=config,
        ),
    }


def node_analyze_fraud_patterns(state: ComplaintIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 5: Fraud Pattern Analysis."""
    patterns = analyze_fraud_patterns(state.get("normalized_text") or "")
    return {
        "fraud_patterns": patterns,
        "node_trace": _trace(
            state,
            "5_fraud_pattern_analysis",
            f"Identified {len(patterns)} fraud pattern(s)",
            config=config,
        ),
    }


def node_assess_preliminary_risk(state: ComplaintIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 6: Preliminary Risk Assessment & Missing Information Detection."""
    indicators = state.get("extracted_indicators") or []
    patterns = state.get("fraud_patterns") or []
    classification = state.get("classification") or {}
    predicted_cat = classification.get("predicted_category", "Other / Unclassified")
    loss = float(state.get("loss_amount_inr") or 0.0)

    missing_info = detect_missing_information(
        summary_text=state.get("normalized_text") or "",
        loss_amount_inr=loss,
        channel=state.get("channel") or "",
        indicators=indicators,
    )
    risk = assess_preliminary_risk(
        loss_amount_inr=loss,
        predicted_category=predicted_cat,
        indicators=indicators,
        fraud_patterns=patterns,
        missing_information=missing_info,
    )
    return {
        "missing_information": missing_info,
        "risk_assessment": risk,
        "node_trace": _trace(
            state,
            "6_preliminary_risk_assessment",
            f"Preliminary risk: {risk['risk_level']} ({risk['risk_score']}/100)",
            config=config,
        ),
    }


def node_generate_intelligence_summary(state: ComplaintIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 7: Intelligence Summary Generation & Orchestrator Handoff."""
    classification = state.get("classification") or {}
    risk = state.get("risk_assessment") or {}
    indicators = state.get("extracted_indicators") or []
    patterns = state.get("fraud_patterns") or []
    missing = state.get("missing_information") or []
    loss = float(state.get("loss_amount_inr") or 0.0)

    cat = classification.get("predicted_category", "Other / Unclassified")
    masked_list = [f"{i['indicator_type']}: {i['masked_value']}" for i in indicators]
    pattern_names = [p["pattern_name"] for p in patterns]

    summary_lines = [
        f"Alleged {cat} complaint ({state.get('complaint_code')}) reported in {state.get('district')} district with reported loss ₹{loss:,.0f}.",
        f"Preliminary risk assessment: {risk.get('risk_level')} ({risk.get('risk_score')}/100) via {state.get('processing_mode')}.",
        f"Extracted indicators ({len(indicators)}): {', '.join(masked_list) if masked_list else 'None extracted from narrative'}.",
        f"Observed MO patterns: {', '.join(pattern_names) if pattern_names else 'None matched'}.",
        f"Missing information ({len(missing)}): {', '.join(missing) if missing else 'None flagged'}.",
        "Note: Summary reflects unverified complainant allegations prepared for investigating officer review.",
    ]
    intelligence_summary = " ".join(summary_lines)

    if state.get("llm_notes"):
        intelligence_summary = (
            f"{intelligence_summary} "
            f"[Unverified LLM Analytical Assistance (Not Verified Evidence): {state['llm_notes']}]"
        )

    # Structured handoff payload for Chief Intelligence Orchestrator & specialist agents
    has_domains = any(i["indicator_type"] in {"Domain", "URL"} for i in indicators)
    has_payments = any(i["indicator_type"] in {"UPI ID", "Bank Account", "Transaction ID"} for i in indicators)
    recommended_specialists = ["Threat Intelligence"] if indicators else []
    if has_domains:
        recommended_specialists.append("Website Investigation")
    if has_payments:
        recommended_specialists.append("Payment Intelligence & Risk")
    recommended_specialists.append("Classification & Reporting")

    llm_st = state.get("llm_status") or {}
    handoff = {
        "target_orchestrator": "Chief Intelligence Orchestrator",
        "recommended_next_agents": recommended_specialists,
        "case_id": state.get("case_id"),
        "complaint_code": state.get("complaint_code"),
        "predicted_category": cat,
        "preliminary_risk_level": risk.get("risk_level"),
        "preliminary_risk_score": risk.get("risk_score"),
        "indicator_count": len(indicators),
        "requires_officer_review": True,
        "llm_assist": {
            "used_llm": bool(state.get("llm_notes")),
            "unverified_analytical_assistance": True,
            "label": "Unverified Analytical Assistance — Not Verified Evidence",
            "provider": llm_st.get("provider", "openrouter"),
            "model": llm_st.get("model"),
            "content": state.get("llm_notes"),
            "usage": state.get("llm_usage"),
            "fallback_reason": llm_st.get("fallback_reason"),
        },
    }

    return {
        "intelligence_summary": intelligence_summary,
        "orchestrator_handoff": handoff,
        "node_trace": _trace(
            state,
            "7_intelligence_summary_generation",
            "Generated non-accusatory summary and orchestrator handoff payload",
            config=config,
        ),
    }


def node_persist_results(state: ComplaintIntelligenceState, config: RunnableConfig) -> Dict[str, Any]:
    """Node 8: Result Validation and Persistence."""
    if not state.get("is_valid"):
        return {
            "persistence_ready": False,
            "persistence_summary": {"persisted": False, "reason": "Validation failed"},
            "node_trace": _trace(
                state,
                "8_result_validation_and_persistence",
                "Skipped persistence due to invalid input",
                outcome="skipped",
                config=config,
            ),
        }

    configurable = (config or {}).get("configurable") or {}
    persist_fn = configurable.get("persist_fn")
    persistence_summary: Dict[str, Any] = {"persisted": False, "mode": "dry_run"}

    if callable(persist_fn):
        persistence_summary = persist_fn(state)

    return {
        "persistence_ready": True,
        "persistence_summary": persistence_summary,
        "node_trace": _trace(
            state,
            "8_result_validation_and_persistence",
            "Validated and persisted intelligence results" if persistence_summary.get("persisted") else "Validated results",
            outcome="completed",
            config=config,
        ),
    }


def build_complaint_intelligence_graph():
    """
    Construct the 8-node LangGraph workflow for Complaint Intelligence Agent:
      1. Complaint Input Validation
      2. Complaint Understanding
      3. Cybercrime Category Classification
      4. Entity and Indicator Extraction
      5. Fraud Pattern Analysis
      6. Preliminary Risk Assessment
      7. Intelligence Summary Generation
      8. Result Validation and Persistence
    """
    builder = StateGraph(ComplaintIntelligenceState)

    builder.add_node("validate_input", node_validate_input)
    builder.add_node("understand_complaint", node_understand_complaint)
    builder.add_node("classify_category", node_classify_category)
    builder.add_node("extract_indicators", node_extract_indicators)
    builder.add_node("analyze_fraud_patterns", node_analyze_fraud_patterns)
    builder.add_node("assess_preliminary_risk", node_assess_preliminary_risk)
    builder.add_node("generate_intelligence_summary", node_generate_intelligence_summary)
    builder.add_node("persist_results", node_persist_results)

    builder.add_edge(START, "validate_input")
    builder.add_conditional_edges(
        "validate_input",
        _route_after_validation,
        {
            "understand": "understand_complaint",
            "invalid": "persist_results",
        },
    )
    # Extract indicators right after understanding or classification? Let's follow logical order:
    # understand -> classify -> extract -> patterns -> risk -> summary -> persist
    # (and classify uses text + structured fields cleanly; extract enriches indicators; patterns + risk combine both!)
    builder.add_edge("understand_complaint", "classify_category")
    builder.add_edge("classify_category", "extract_indicators")
    builder.add_edge("extract_indicators", "analyze_fraud_patterns")
    builder.add_edge("analyze_fraud_patterns", "assess_preliminary_risk")
    builder.add_edge("assess_preliminary_risk", "generate_intelligence_summary")
    builder.add_edge("generate_intelligence_summary", "persist_results")
    builder.add_edge("persist_results", END)

    return builder.compile()


COMPLAINT_INTELLIGENCE_WORKFLOW_NODES = [
    "1. Complaint Input Validation",
    "2. Complaint Understanding",
    "3. Cybercrime Category Classification",
    "4. Entity and Indicator Extraction",
    "5. Fraud Pattern Analysis",
    "6. Preliminary Risk Assessment",
    "7. Intelligence Summary Generation",
    "8. Result Validation and Persistence",
]

complaint_intelligence_graph = build_complaint_intelligence_graph()
