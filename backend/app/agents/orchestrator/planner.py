import re
from typing import Any, Dict, List, Optional, Tuple

from app.agents.complaint_intelligence.extractors import extract_all_indicators

AGENT_ALIAS_MAP: Dict[str, Tuple[str, str]] = {
    "agent-2": ("agent-2", "Complaint Intelligence"),
    "complaint intelligence": ("agent-2", "Complaint Intelligence"),
    "complaint_intelligence": ("agent-2", "Complaint Intelligence"),
    "agent-3": ("agent-3", "Threat Intelligence"),
    "threat intelligence": ("agent-3", "Threat Intelligence"),
    "threat_intelligence": ("agent-3", "Threat Intelligence"),
    "agent-4": ("agent-4", "Website Investigation"),
    "website investigation": ("agent-4", "Website Investigation"),
    "website_investigation": ("agent-4", "Website Investigation"),
    "agent-5": ("agent-5", "Payment Intelligence & Risk"),
    "payment intelligence": ("agent-5", "Payment Intelligence & Risk"),
    "payment intelligence & risk": ("agent-5", "Payment Intelligence & Risk"),
    "payment_intelligence": ("agent-5", "Payment Intelligence & Risk"),
    "agent-6": ("agent-6", "Classification & Reporting"),
    "classification & reporting": ("agent-6", "Classification & Reporting"),
    "classification and reporting": ("agent-6", "Classification & Reporting"),
    "classification_reporting": ("agent-6", "Classification & Reporting"),
}

URL_CANDIDATE_RE = re.compile(
    r"(?:https?|hxxps?)://[^\s/:,;)\"']+|[a-zA-Z0-9-]+(?:\[\.\]|\.)(?:in|com|org|net|xyz|shop|online|site|co\.in|gov\.in|nic\.in)\b",
    re.IGNORECASE,
)


def normalize_requested_agents(
    requested_agents: Optional[List[str]],
) -> Tuple[Optional[List[str]], List[str]]:
    """Validate and resolve requested_agents aliases into canonical agent_ids."""
    if requested_agents is None:
        return None, []

    resolved: List[str] = []
    invalid: List[str] = []
    for raw in requested_agents:
        key = (raw or "").strip().lower()
        mapped = AGENT_ALIAS_MAP.get(key)
        if not mapped:
            invalid.append(raw)
        elif mapped[0] not in resolved:
            resolved.append(mapped[0])
    return resolved, invalid


def inspect_scope_evidence_signals(state: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministically inspect complaint text & stored records for domain/payment/IOC relevance."""
    complaints = state.get("complaints_snapshot") or []
    indicators = state.get("stored_indicators_snapshot") or []
    websites = state.get("stored_websites_snapshot") or []
    payments = state.get("stored_payments_snapshot") or []

    has_website_signal = bool(websites) or any(
        i.get("indicator_type") in {"URL", "Domain"} for i in indicators
    )
    has_payment_signal = bool(payments) or any(
        i.get("indicator_type") in {"UPI ID", "Bank Account", "IFSC Code", "Transaction ID"}
        for i in indicators
    )
    has_any_ioc = bool(indicators)
    total_reported_loss = 0.0

    for c in complaints:
        loss = float(c.get("loss_amount_inr") or 0.0)
        total_reported_loss += loss
        if loss > 0 or (c.get("suspect_upi") or "").strip():
            has_payment_signal = True
        if (c.get("suspect_domain") or "").strip():
            has_website_signal = True

        text = c.get("summary") or ""
        if URL_CANDIDATE_RE.search(text):
            has_website_signal = True
        for ind in extract_all_indicators(
            text=text,
            existing_domain=c.get("suspect_domain"),
            existing_upi=c.get("suspect_upi"),
        ):
            has_any_ioc = True
            if ind["indicator_type"] in {"URL", "Domain"}:
                has_website_signal = True
            if ind["indicator_type"] in {"UPI ID", "Bank Account", "Transaction ID"}:
                has_payment_signal = True

    return {
        "complaint_count": len(complaints),
        "has_website_signal": has_website_signal,
        "has_payment_signal": has_payment_signal,
        "has_any_ioc": has_any_ioc,
        "total_reported_loss_inr": round(total_reported_loss, 2),
    }


def build_execution_plan(
    state: Dict[str, Any],
    whitelist: Optional[List[str]],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]], str, Optional[str]]:
    """
    Build deterministic 3-stage DAG plan, explicit selection/skip reasons,
    and SQLite-safe execution strategy fallback where applicable.
    """
    signals = inspect_scope_evidence_signals(state)
    req_strategy = state.get("requested_strategy") or "sequential"
    db_dialect = (state.get("db_dialect") or "sqlite").lower()

    fallback_reason: Optional[str] = None
    if req_strategy == "parallel_specialists" and db_dialect == "sqlite":
        effective_strategy = "sequential"
        fallback_reason = (
            "SQLite single-writer engine with unmodified specialist internal commits cannot guarantee "
            "lock-free parallel DB writes; safely falling back to sequential execution."
        )
    else:
        effective_strategy = req_strategy

    planned_steps: List[Dict[str, Any]] = []
    skipped_agents: List[Dict[str, Any]] = []
    unavailable_agents: List[Dict[str, Any]] = []
    include_report = bool(state.get("include_report", True))

    def _is_whitelisted(agent_id: str) -> bool:
        return whitelist is None or agent_id in whitelist

    def _explicitly_requested(agent_id: str) -> bool:
        return whitelist is not None and agent_id in whitelist

    # Stage 1: Complaint Intelligence (agent-2)
    if not _is_whitelisted("agent-2"):
        skipped_agents.append(
            {
                "agent_id": "agent-2",
                "agent_name": "Complaint Intelligence",
                "stage": "stage_1_intake",
                "status": "skipped",
                "reason": "Excluded by explicit requested_agents whitelist.",
            }
        )
    elif signals["complaint_count"] == 0:
        skipped_agents.append(
            {
                "agent_id": "agent-2",
                "agent_name": "Complaint Intelligence",
                "stage": "stage_1_intake",
                "status": "skipped",
                "reason": "No complaints present in investigation scope.",
            }
        )
    else:
        planned_steps.append(
            {
                "stage": "stage_1_intake",
                "agent_id": "agent-2",
                "agent_name": "Complaint Intelligence",
                "reason": (
                    f"Selected to structure narratives, classify fraud types, and ensure case/indicator "
                    f"linkages across {signals['complaint_count']} complaint(s) prior to downstream correlation."
                ),
            }
        )

    # Stage 2A: Threat Intelligence (agent-3)
    if not _is_whitelisted("agent-3"):
        skipped_agents.append(
            {
                "agent_id": "agent-3",
                "agent_name": "Threat Intelligence",
                "stage": "stage_2_specialists",
                "status": "skipped",
                "reason": "Excluded by explicit requested_agents whitelist.",
            }
        )
    elif signals["complaint_count"] >= 2 or signals["has_any_ioc"] or _explicitly_requested("agent-3"):
        planned_steps.append(
            {
                "stage": "stage_2_specialists",
                "agent_id": "agent-3",
                "agent_name": "Threat Intelligence",
                "reason": (
                    "Explicitly requested via whitelist (subject to standard input validation)."
                    if _explicitly_requested("agent-3") and not (signals["complaint_count"] >= 2 or signals["has_any_ioc"])
                    else (
                        f"Selected for cross-complaint IOC normalization and cluster correlation across "
                        f"{signals['complaint_count']} complaint(s)."
                    )
                ),
            }
        )
    else:
        skipped_agents.append(
            {
                "agent_id": "agent-3",
                "agent_name": "Threat Intelligence",
                "stage": "stage_2_specialists",
                "status": "skipped",
                "reason": (
                    "Insufficient multi-complaint or IOC signals for cross-complaint correlation; "
                    "skipping does not imply absence of threat."
                ),
            }
        )

    # Stage 2B: Website Investigation (agent-4)
    if not _is_whitelisted("agent-4"):
        skipped_agents.append(
            {
                "agent_id": "agent-4",
                "agent_name": "Website Investigation",
                "stage": "stage_2_specialists",
                "status": "skipped",
                "reason": "Excluded by explicit requested_agents whitelist.",
            }
        )
    elif signals["has_website_signal"] or _explicitly_requested("agent-4"):
        planned_steps.append(
            {
                "stage": "stage_2_specialists",
                "agent_id": "agent-4",
                "agent_name": "Website Investigation",
                "reason": (
                    "URL/domain or stored website signals detected in scope; selected for passive inspection."
                    if signals["has_website_signal"]
                    else "Explicitly requested via whitelist; will validate input scope cleanly."
                ),
            }
        )
    else:
        skipped_agents.append(
            {
                "agent_id": "agent-4",
                "agent_name": "Website Investigation",
                "stage": "stage_2_specialists",
                "status": "skipped",
                "reason": (
                    "No domain, URL, or stored website records detected in complaint scope; "
                    "skipped cleanly without assuming domain safety."
                ),
            }
        )

    # Stage 2C: Payment Intelligence & Risk (agent-5)
    if not _is_whitelisted("agent-5"):
        skipped_agents.append(
            {
                "agent_id": "agent-5",
                "agent_name": "Payment Intelligence & Risk",
                "stage": "stage_2_specialists",
                "status": "skipped",
                "reason": "Excluded by explicit requested_agents whitelist.",
            }
        )
    elif signals["has_payment_signal"] or _explicitly_requested("agent-5"):
        planned_steps.append(
            {
                "stage": "stage_2_specialists",
                "agent_id": "agent-5",
                "agent_name": "Payment Intelligence & Risk",
                "reason": (
                    "Payment identifiers or reported financial loss detected in scope; selected for payment analysis."
                    if signals["has_payment_signal"]
                    else "Explicitly requested via whitelist; will validate input scope cleanly."
                ),
            }
        )
    else:
        skipped_agents.append(
            {
                "agent_id": "agent-5",
                "agent_name": "Payment Intelligence & Risk",
                "stage": "stage_2_specialists",
                "status": "skipped",
                "reason": (
                    "No payment identifiers, UPI handles, or financial loss values detected in scope; "
                    "skipped without assuming absence of financial fraud."
                ),
            }
        )

    # Stage 3: Classification & Reporting (agent-6)
    if not include_report or (whitelist is not None and "agent-6" not in whitelist):
        skipped_agents.append(
            {
                "agent_id": "agent-6",
                "agent_name": "Classification & Reporting",
                "stage": "stage_3_reporting",
                "status": "skipped",
                "reason": (
                    "Excluded by include_report=False."
                    if not include_report
                    else "Excluded by explicit requested_agents whitelist."
                ),
            }
        )
    else:
        planned_steps.append(
            {
                "stage": "stage_3_reporting",
                "agent_id": "agent-6",
                "agent_name": "Classification & Reporting",
                "reason": (
                    "Depends on Stage 1 & Stage 2 settlement; consolidates persisted specialist outputs "
                    "into an officer-ready investigation dossier."
                ),
            }
        )

    # Record unavailable external LLM / enrichment explicitly
    llm_cfg = state.get("llm_status") or {}
    if not llm_cfg.get("active"):
        unavailable_agents.append(
            {
                "capability": "External LLM & Live Feed Enrichment",
                "status": "unavailable",
                "reason": (
                    f"{llm_cfg.get('status_message') or 'LLM disabled'} External threat/WHOIS/NPCI APIs remain disconnected; "
                    "running in deterministic baseline mode."
                ),
            }
        )

    dependency_stages = {
        "stage_1_intake": [s["agent_id"] for s in planned_steps if s["stage"] == "stage_1_intake"],
        "stage_2_specialists": [s["agent_id"] for s in planned_steps if s["stage"] == "stage_2_specialists"],
        "stage_3_reporting": [s["agent_id"] for s in planned_steps if s["stage"] == "stage_3_reporting"],
    }

    plan = {
        "evidence_signals": signals,
        "requested_strategy": req_strategy,
        "effective_strategy": effective_strategy,
        "strategy_fallback_reason": fallback_reason,
        "planned_steps": planned_steps,
        "skipped_agents": skipped_agents,
        "unavailable_agents": unavailable_agents,
        "dependency_stages": dependency_stages,
        "planning_notes": [
            "Stage 1 (Complaint Intelligence) establishes case links and normalized indicators before Stage 2.",
            "Stage 3 (Classification & Reporting) consolidates persisted outputs even if one specialist fails.",
            "Skipped, unavailable, or missing results never imply absence of cybercrime threat.",
        ],
    }
    return plan, skipped_agents, unavailable_agents, effective_strategy, fallback_reason
