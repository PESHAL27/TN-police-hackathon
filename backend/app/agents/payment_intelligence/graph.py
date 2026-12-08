import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph

from app.agents.complaint_intelligence.extractors import KNOWN_UPI_PSPS
from app.agents.payment_intelligence.passive_payment_intel import (
    LocalBaselinePaymentProvider,
)
from app.agents.payment_intelligence.payment_correlator import (
    correlate_payment_identifiers,
)
from app.agents.payment_intelligence.payment_normalizer import (
    KNOWN_PAYMENT_GATEWAY_DOMAINS,
    extract_website_payment_intelligence,
    inspect_payment_identifier,
)
from app.agents.payment_intelligence.pattern_and_risk import (
    assess_payment_risk,
    detect_payment_patterns,
    generate_payment_findings,
)
from app.agents.payment_intelligence.state import PaymentIntelligenceState
from app.services.llm_provider import get_llm_provider, safe_generate_unverified_assist


def _trace(
    state: PaymentIntelligenceState,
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


def _extract_payment_candidates_from_complaint(comp: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Deterministically extract payment candidates from complaint narrative and suspect_upi.
    Distinguishes UPI ID, Bank Account, IFSC Code, and Transaction ID strictly by context
    so ordinary amounts, phone numbers, or arbitrary numbers are never captured.
    """
    candidates: List[Dict[str, Any]] = []
    source = comp.get("summary") or ""

    # 1. UPI handles (exclude emails containing '.')
    at_re = re.compile(r"\b([a-zA-Z0-9._+-]{2,64})@([a-zA-Z0-9]{2,32})\b")
    for m in at_re.finditer(source):
        full_val = m.group(0)
        psp = m.group(2).lower()
        left = max(0, m.start() - 40)
        right = min(len(source), m.end() + 40)
        ctx = source[left:right]
        if "." in psp:
            continue
        if psp in KNOWN_UPI_PSPS or re.search(
            r"\b(upi|vpa|gpay|phonepe|paytm|bhim|payment|paid|transfer|handle|collect)\b",
            ctx,
            re.IGNORECASE,
        ):
            candidates.append(
                {
                    "hint_type": "UPI ID",
                    "raw_value": full_val,
                    "extraction_method": "deterministic_payment_regex",
                }
            )

    # 2. IFSC Codes (11-character bank-branch identifier)
    ifsc_re = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b", re.IGNORECASE)
    for m in ifsc_re.finditer(source):
        candidates.append(
            {
                "hint_type": "IFSC Code",
                "raw_value": m.group(1),
                "extraction_method": "deterministic_payment_regex",
            }
        )

    # 3. Bank Account numbers (require explicit account keywords + 9-18 digits)
    acct_re = re.compile(
        r"(?:a/c|acct|account(?:\s*no\.?|\s*number)?|bank\s*a/c)[:\s#-]*([0-9][0-9\s-]{7,20}[0-9])\b",
        re.IGNORECASE,
    )
    for m in acct_re.finditer(source):
        candidates.append(
            {
                "hint_type": "Bank Account",
                "raw_value": m.group(1),
                "extraction_method": "deterministic_payment_regex",
            }
        )

    # 4. Transaction References / UTR / RRN (require explicit transaction context!)
    txn_re = re.compile(
        r"\b(?:utr|rrn|upi\s*ref(?:\s*no\.?)?|txn(?:\s*id|\s*ref)?|transaction\s*(?:id|ref(?:erence)?(?:\s*no\.?)?)|imps\s*ref|neft\s*ref|rtgs\s*ref)[:\s#-]*([A-Z0-9-]{8,24})\b",
        re.IGNORECASE,
    )
    for m in txn_re.finditer(source):
        candidates.append(
            {
                "hint_type": "Transaction ID",
                "raw_value": m.group(1),
                "extraction_method": "deterministic_payment_regex",
            }
        )

    # 5. Payment / Gateway Links & Crypto / UPI QR inside complaint narratives
    for m in re.finditer(r"upi://pay\?[^\s\"'<>]+", source, re.IGNORECASE):
        candidates.append(
            {
                "hint_type": "QR Payment Reference",
                "raw_value": m.group(0),
                "payment_mode": "UPI QR",
                "evidence_tier": "Observed",
                "extraction_method": "deterministic_qr_uri_regex",
            }
        )
    for m in re.finditer(r"(?:https?|hxxps?)://[^\s,;)\"']+", source, re.IGNORECASE):
        url_token = m.group(0).strip().rstrip(".,;)\"'")
        lower_u = url_token.replace("[.]", ".").lower()
        if any(gw in lower_u for gw in KNOWN_PAYMENT_GATEWAY_DOMAINS) or re.search(
            r"/(?:pay|payment|checkout|upi|qr)\b", lower_u
        ):
            candidates.append(
                {
                    "hint_type": "Payment Link",
                    "raw_value": url_token,
                    "payment_mode": "Payment Links",
                    "evidence_tier": "Observed",
                    "extraction_method": "deterministic_paylink_regex",
                }
            )
    for rx in (
        r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b",
        r"\b0x[a-fA-F0-9]{40}\b",
        r"\bT[1-9A-HJ-NP-Z]{33}\b",
    ):
        for m in re.finditer(rx, source):
            candidates.append(
                {
                    "hint_type": "Crypto Wallet",
                    "raw_value": m.group(0),
                    "payment_mode": "Cryptocurrency/VDA",
                    "evidence_tier": "Observed",
                    "extraction_method": "deterministic_crypto_regex",
                }
            )

    # 6. Structured complaint field suspect_upi
    suspect_upi = (comp.get("suspect_upi") or "").strip()
    if suspect_upi:
        candidates.append(
            {
                "hint_type": "UPI ID",
                "raw_value": suspect_upi,
                "payment_mode": "UPI",
                "evidence_tier": "Observed",
                "extraction_method": "structured_complaint_field",
            }
        )

    return candidates


def node_collect_payment_inputs(
    state: PaymentIntelligenceState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 1: Payment Input Collection from complaints, indicators, and stored payment rows."""
    complaints = state.get("complaints_snapshot") or []
    stored_indicators = state.get("stored_indicators_snapshot") or []
    stored_payments = state.get("stored_payments_snapshot") or []
    direct_inputs = state.get("raw_payment_inputs") or []

    comp_by_id = {c["id"]: c for c in complaints}
    case_by_id = {k["id"]: k["case_code"] for k in (state.get("cases_snapshot") or [])}
    collected: List[Dict[str, Any]] = []

    # 1. Extract from complaints
    for comp in complaints:
        for cand in _extract_payment_candidates_from_complaint(comp):
            collected.append(
                {
                    **cand,
                    "complaint_id": comp["id"],
                    "complaint_code": comp["complaint_code"],
                    "case_id": comp.get("case_id"),
                    "case_code": comp.get("case_code"),
                    "district": comp["district"],
                    "category": comp["category"],
                    "indicator_id": None,
                    "indicator_code": None,
                    "payment_identifier_id": None,
                    "source_origin": f"complaint_extract:{cand['extraction_method']}",
                    "is_demo_record": False,
                }
            )

    # 2. Stored ExtractedIndicator rows (UPI ID, Bank Account, Transaction ID)
    for ind in stored_indicators:
        if ind.get("indicator_type") not in {"UPI ID", "Bank Account", "IFSC Code", "Transaction ID"}:
            continue
        comp_id = ind.get("complaint_id")
        comp_obj = comp_by_id.get(comp_id) if comp_id else None
        conf_label = (ind.get("confidence_label") or "").strip().lower()
        method = (ind.get("extraction_method") or "manual_or_seed").strip()
        is_demo = conf_label == "demo record" or (
            method == "manual_or_seed" and comp_id is None
        )
        eff_case_id = (comp_obj.get("case_id") if comp_obj else None) or ind.get("case_id")
        eff_case_code = (
            comp_obj.get("case_code") if comp_obj else None
        ) or case_by_id.get(eff_case_id)

        collected.append(
            {
                "hint_type": ind["indicator_type"],
                "raw_value": ind["indicator_value"],
                "existing_hash": ind.get("normalized_hash") or "",
                "complaint_id": comp_obj["id"] if comp_obj else None,
                "complaint_code": comp_obj["complaint_code"] if comp_obj else None,
                "case_id": eff_case_id,
                "case_code": eff_case_code,
                "district": comp_obj["district"] if comp_obj else "Case-Level / Demo",
                "category": comp_obj["category"] if comp_obj else "Reference Payment",
                "indicator_id": ind.get("id"),
                "indicator_code": ind.get("indicator_code"),
                "payment_identifier_id": None,
                "extraction_method": method,
                "source_origin": "stored_demo_indicator" if is_demo else "stored_extracted_indicator",
                "is_demo_record": is_demo,
            }
        )

    # 3. Stored PaymentIdentifier rows (explicitly marking demo/sample rows)
    for pay in stored_payments:
        if pay.get("is_demo_record"):
            collected.append(
                {
                    "hint_type": pay.get("identifier_type") or "UPI ID",
                    "raw_value": pay.get("masked_identifier") or "",
                    "complaint_id": None,
                    "complaint_code": None,
                    "case_id": pay.get("case_id"),
                    "case_code": pay.get("case_code") or case_by_id.get(pay.get("case_id")),
                    "district": "Demo Record",
                    "category": "Demo Payment Schema",
                    "indicator_id": None,
                    "indicator_code": None,
                    "payment_identifier_id": pay.get("id"),
                    "extraction_method": "seeded_demo_payment_row",
                    "source_origin": "stored_demo_payment",
                    "is_demo_record": True,
                }
            )

    # 4. Website Inspection Payment Intelligence (from Agent 4 WebsiteInspection snapshots)
    website_inspections = state.get("website_inspections_snapshot") or []
    web_candidates, web_profiles = extract_website_payment_intelligence(website_inspections)
    collected.extend(web_candidates)

    # 5. Direct API request inputs (e.g., {"identifier_type": "UPI ID", "value": "..."})
    for d in direct_inputs:
        val = (d.get("value") or "").strip() if isinstance(d, dict) else str(d).strip()
        hint = (d.get("identifier_type") or "UPI ID") if isinstance(d, dict) else "UPI ID"
        if val:
            collected.append(
                {
                    "hint_type": hint,
                    "raw_value": val,
                    "complaint_id": d.get("complaint_id") if isinstance(d, dict) else None,
                    "complaint_code": d.get("complaint_code") if isinstance(d, dict) else None,
                    "case_id": None,
                    "case_code": None,
                    "district": "Ad-hoc Request",
                    "category": "Ad-hoc Payment Review",
                    "indicator_id": None,
                    "indicator_code": None,
                    "payment_identifier_id": None,
                    "extraction_method": "api_request_input",
                    "source_origin": "api_request_input",
                    "is_demo_record": False,
                }
            )

    errors: List[str] = []
    if not collected and not complaints and not web_profiles:
        errors.append("No eligible complaints, website inspections, or payment identifiers found for payment analysis.")

    llm_status = get_llm_provider("payment_intelligence").get_status().model_dump()
    is_valid = len(errors) == 0
    return {
        "raw_payment_inputs": collected,
        "website_payment_profiles": web_profiles,
        "processing_mode": "deterministic_passive",
        "llm_status": llm_status,
        "is_valid": is_valid,
        "validation_errors": errors,
        "node_trace": _trace(
            state,
            "1_payment_input_collection",
            (
                f"Collected {len(collected)} raw payment candidate(s) across {len(complaints)} complaint(s) "
                f"and {len(web_profiles)} website inspection profile(s)"
                if is_valid
                else f"Collection failed: {'; '.join(errors)}"
            ),
            outcome="completed" if is_valid else "failed",
            config=config,
        ),
    }


def _route_after_collection(state: PaymentIntelligenceState) -> str:
    return "normalize" if state.get("is_valid") else "invalid"


def node_normalize_payment_identifiers(
    state: PaymentIntelligenceState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 2: Normalize payment identifiers, reject false numbers, preserve masked boundaries."""
    raw_items = state.get("raw_payment_inputs") or []
    normalized_list: List[Dict[str, Any]] = []
    seen_buckets: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    seen_canonical_by_masked: Dict[Tuple[Any, str, str], Dict[str, Any]] = {}
    duplicates_collapsed = 0

    for item in raw_items:
        inspected = inspect_payment_identifier(item.get("hint_type") or "", item.get("raw_value") or "")
        if inspected is None:
            continue

        ptype = inspected["identifier_type"]
        masked_val = inspected["masked_value"]
        norm_hash = inspected["normalized_hash"]
        is_masked = bool(inspected["is_masked"])
        is_branch_only = bool(inspected["is_branch_only"])
        is_demo = bool(item.get("is_demo_record"))
        comp_id = item.get("complaint_id")
        case_id = item.get("case_id")

        matching_status = inspected["matching_status"]
        sufficiency_note = inspected["sufficiency_note"]
        correlation_eligible = bool(inspected["correlation_eligible"])

        # Reuse precomputed complaint-intelligence hash only if real non-demo complaint row
        existing_hash = item.get("existing_hash") or ""
        if is_masked and existing_hash and not is_demo and comp_id is not None and not is_branch_only:
            norm_hash = existing_hash
            correlation_eligible = True
            matching_status = "exact_canonical_ready_from_hash"
            sufficiency_note = "Masked display value paired with precomputed canonical hash from ingestion."

        has_website_source = item.get("website_inspection_id") is not None
        if is_demo or (comp_id is None and not has_website_source):
            correlation_eligible = False
            if is_demo:
                record_origin = "demo_record"
                if not is_masked and not is_branch_only:
                    matching_status = "demo_reference_only"
                    sufficiency_note = (
                        "Seeded demo payment record; excluded from live correlation and risk scoring."
                    )
            else:
                record_origin = item.get("source_origin") or "request_or_case"
        elif has_website_source and comp_id is None:
            record_origin = item.get("source_origin") or "website_inspection_dom"
        else:
            record_origin = "complaint_reported"

        entity_scope = (
            ("demo", case_id or 0)
            if is_demo
            else (
                ("complaint", comp_id)
                if comp_id is not None
                else (
                    ("website", item["website_inspection_id"])
                    if has_website_source
                    else ("other", case_id or 0)
                )
            )
        )
        identity_key = (
            f"HASH:{norm_hash}" if norm_hash else f"MASKED:{masked_val.strip().lower()}"
        )
        dedup_key = (entity_scope, ptype, identity_key)

        prov_entry = {
            "source_origin": item.get("source_origin"),
            "extraction_method": item.get("extraction_method"),
            "evidence_tier": item.get("evidence_tier", "Observed"),
            "complaint_id": comp_id,
            "complaint_code": item.get("complaint_code"),
            "case_id": case_id,
            "case_code": item.get("case_code"),
            "indicator_id": item.get("indicator_id"),
            "indicator_code": item.get("indicator_code"),
            "payment_identifier_id": item.get("payment_identifier_id"),
            "website_inspection_id": item.get("website_inspection_id"),
            "website_inspection_code": item.get("website_inspection_code"),
            "source_url_defanged": item.get("source_url_defanged"),
            "screenshot_evidence_code": item.get("screenshot_evidence_code"),
        }

        if dedup_key in seen_buckets:
            duplicates_collapsed += 1
            existing = seen_buckets[dedup_key]
            existing["provenance_sources"].append(prov_entry)
            if item.get("indicator_id") and not existing.get("indicator_id"):
                existing["indicator_id"] = item["indicator_id"]
                existing["indicator_code"] = item.get("indicator_code")
            continue

        masked_lookup_key = (entity_scope, ptype, masked_val.strip().lower())
        if is_masked and not norm_hash and masked_lookup_key in seen_canonical_by_masked:
            duplicates_collapsed += 1
            existing = seen_canonical_by_masked[masked_lookup_key]
            existing["provenance_sources"].append(prov_entry)
            if item.get("indicator_id") and not existing.get("indicator_id"):
                existing["indicator_id"] = item["indicator_id"]
                existing["indicator_code"] = item.get("indicator_code")
            continue

        obs = {
            **inspected,
            "normalized_hash": norm_hash,
            "correlation_eligible": correlation_eligible,
            "matching_status": matching_status,
            "sufficiency_note": sufficiency_note,
            "record_origin": record_origin,
            "evidence_tier": item.get("evidence_tier", "Observed"),
            "payment_mode": item.get("payment_mode"),
            "is_demo_record": is_demo,
            "complaint_id": comp_id,
            "complaint_code": item.get("complaint_code"),
            "case_id": case_id,
            "case_code": item.get("case_code"),
            "district": item.get("district"),
            "category": item.get("category"),
            "indicator_id": item.get("indicator_id"),
            "indicator_code": item.get("indicator_code"),
            "payment_identifier_id": item.get("payment_identifier_id"),
            "website_inspection_id": item.get("website_inspection_id"),
            "website_inspection_code": item.get("website_inspection_code"),
            "source_url_defanged": item.get("source_url_defanged"),
            "screenshot_evidence_code": item.get("screenshot_evidence_code"),
            "extraction_method": item.get("extraction_method"),
            "provenance_sources": [prov_entry],
        }
        seen_buckets[dedup_key] = obs
        if norm_hash and not is_branch_only:
            seen_canonical_by_masked[masked_lookup_key] = obs
        normalized_list.append(obs)

    matchable_cnt = sum(1 for p in normalized_list if p.get("correlation_eligible"))
    masked_cnt = sum(1 for p in normalized_list if p.get("is_masked"))
    branch_cnt = sum(1 for p in normalized_list if p.get("is_branch_only"))
    demo_cnt = sum(1 for p in normalized_list if p.get("is_demo_record"))

    return {
        "normalized_payments": normalized_list,
        "duplicate_payments_collapsed": duplicates_collapsed,
        "node_trace": _trace(
            state,
            "2_payment_identifier_normalization",
            (
                f"Normalized {len(normalized_list)} payment observation(s) "
                f"({matchable_cnt} canonical matchable, {masked_cnt} masked/insufficient, "
                f"{branch_cnt} branch IFSC only, {demo_cnt} demo reference); "
                f"collapsed {duplicates_collapsed} duplicate(s)"
            ),
            config=config,
        ),
    }


def node_enrich_passive_payment_context(
    state: PaymentIntelligenceState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 3: Strictly offline passive payment context enrichment."""
    provider = LocalBaselinePaymentProvider()
    provider_summary = provider.provider_status()
    stored_payments = state.get("stored_payments_snapshot") or []
    normalized = state.get("normalized_payments") or []

    context_map: Dict[str, Dict[str, Any]] = {}
    for item in normalized:
        key = f"{item['identifier_type']}:{item['masked_value']}"
        ctx = provider.lookup_payment_context(item, stored_payments)
        item["passive_context"] = ctx
        context_map[key] = ctx

    return {
        "normalized_payments": normalized,
        "passive_intel_summary": provider_summary,
        "passive_context_by_key": context_map,
        "node_trace": _trace(
            state,
            "3_passive_payment_context_enrichment",
            f"Applied offline PSP/IFSC reference context across {len(normalized)} observation(s); live bank/NPCI APIs unavailable",
            config=config,
        ),
    }


def node_correlate_payment_identifiers(
    state: PaymentIntelligenceState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 4: Exact cross-complaint payment identifier correlation."""
    correlations = correlate_payment_identifiers(
        normalized_payments=state.get("normalized_payments") or [],
        complaints_snapshot=state.get("complaints_snapshot") or [],
    )
    return {
        "payment_correlations": correlations,
        "node_trace": _trace(
            state,
            "4_cross_complaint_payment_correlation",
            f"Discovered {len(correlations)} exact cross-complaint payment correlation(s)",
            config=config,
        ),
    }


def node_detect_payment_patterns(
    state: PaymentIntelligenceState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 5: Payment-related fraud pattern detection (separating exact vs website red flags vs similarity)."""
    patterns = detect_payment_patterns(
        normalized_payments=state.get("normalized_payments") or [],
        correlations=state.get("payment_correlations") or [],
        complaints_snapshot=state.get("complaints_snapshot") or [],
        website_payment_profiles=state.get("website_payment_profiles") or [],
    )
    return {
        "fraud_patterns": patterns,
        "node_trace": _trace(
            state,
            "5_payment_fraud_pattern_detection",
            f"Identified {len(patterns)} payment review pattern(s)",
            config=config,
        ),
    }


def node_assess_payment_risk(
    state: PaymentIntelligenceState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 6: Configurable transparent preliminary payment risk assessment."""
    risk = assess_payment_risk(
        normalized_payments=state.get("normalized_payments") or [],
        correlations=state.get("payment_correlations") or [],
        fraud_patterns=state.get("fraud_patterns") or [],
        complaints_snapshot=state.get("complaints_snapshot") or [],
        website_payment_profiles=state.get("website_payment_profiles") or [],
    )
    return {
        "overall_risk_assessment": risk,
        "node_trace": _trace(
            state,
            "6_payment_risk_assessment",
            f"Overall preliminary payment risk: {risk['preliminary_risk_level']} ({risk['risk_score']}/100)",
            config=config,
        ),
    }


def node_generate_payment_findings(
    state: PaymentIntelligenceState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 7: Structured findings generation & Chief Intelligence Orchestrator handoff."""
    correlations = state.get("payment_correlations") or []
    patterns = state.get("fraud_patterns") or []
    risk = state.get("overall_risk_assessment") or {}
    normalized = state.get("normalized_payments") or []
    web_profiles = state.get("website_payment_profiles") or []

    findings = generate_payment_findings(
        correlations, patterns, risk, normalized, website_payment_profiles=web_profiles
    )
    handoff = {
        "target_orchestrator": "Chief Intelligence Orchestrator",
        "source_agent": "Payment Intelligence & Risk",
        "processing_mode": state.get("processing_mode", "deterministic_passive"),
        "preliminary_risk_level": risk.get("preliminary_risk_level"),
        "risk_score": risk.get("risk_score"),
        "correlation_count": len(correlations),
        "finding_count": len(findings),
        "website_payment_profiles_count": len(web_profiles),
        "total_corpus_reported_loss_inr": risk.get("total_corpus_reported_loss_inr", 0.0),
        "recommended_next_agents": ["Classification & Reporting"],
        "requires_officer_verification": True,
        "llm_assist": safe_generate_unverified_assist(
            system_prompt=(
                "You assist cybercrime investigators. Summarize ONLY already-masked payment-risk patterns neutrally. "
                "Never assert bank account ownership, confirmed mule status, payment rail functionality, KYC, or account freeze."
            ),
            user_prompt=(
                f"Payment Correlations: {len(correlations)}, Website Payment Profiles: {len(web_profiles)}, "
                f"Findings: {len(findings)}, Patterns: {[p.get('pattern_name') for p in patterns[:5]]}, "
                f"Masked Sample: {[p.get('masked_value') for p in normalized[:4] if p.get('masked_value')]}, "
                f"Preliminary Payment Risk: {risk.get('preliminary_risk_level')} ({risk.get('risk_score')}/100)."
            ),
            agent_key="payment_intelligence",
        ),
    }
    return {
        "findings": findings,
        "orchestrator_handoff": handoff,
        "node_trace": _trace(
            state,
            "7_payment_finding_generation",
            f"Generated {len(findings)} non-accusatory payment finding(s) and orchestrator handoff",
            config=config,
        ),
    }


def node_persist_payment_results(
    state: PaymentIntelligenceState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 8: Validation and persistence."""
    if not state.get("is_valid"):
        return {
            "persistence_ready": False,
            "persistence_summary": {"persisted": False, "reason": "No valid payment analysis scope"},
            "node_trace": _trace(
                state,
                "8_result_validation_and_persistence",
                "Skipped persistence due to empty or invalid input scope",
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
            "Validated and persisted payment intelligence results" if summary.get("persisted") else "Validated results",
            outcome="completed",
            config=config,
        ),
    }


def build_payment_intelligence_graph():
    builder = StateGraph(PaymentIntelligenceState)

    builder.add_node("collect_inputs", node_collect_payment_inputs)
    builder.add_node("normalize_payments", node_normalize_payment_identifiers)
    builder.add_node("enrich_context", node_enrich_passive_payment_context)
    builder.add_node("correlate_payments", node_correlate_payment_identifiers)
    builder.add_node("detect_patterns", node_detect_payment_patterns)
    builder.add_node("assess_risk", node_assess_payment_risk)
    builder.add_node("generate_findings", node_generate_payment_findings)
    builder.add_node("persist_results", node_persist_payment_results)

    builder.add_edge(START, "collect_inputs")
    builder.add_conditional_edges(
        "collect_inputs",
        _route_after_collection,
        {
            "normalize": "normalize_payments",
            "invalid": "persist_results",
        },
    )
    builder.add_edge("normalize_payments", "enrich_context")
    builder.add_edge("enrich_context", "correlate_payments")
    builder.add_edge("correlate_payments", "detect_patterns")
    builder.add_edge("detect_patterns", "assess_risk")
    builder.add_edge("assess_risk", "generate_findings")
    builder.add_edge("generate_findings", "persist_results")
    builder.add_edge("persist_results", END)

    return builder.compile()


PAYMENT_INTELLIGENCE_WORKFLOW_NODES = [
    "1. Payment Input Collection",
    "2. Payment Identifier Normalization",
    "3. Passive Payment Context Enrichment",
    "4. Cross-Complaint Payment Correlation",
    "5. Payment Fraud Pattern Detection",
    "6. Payment Risk Assessment",
    "7. Payment Finding Generation",
    "8. Result Validation and Persistence",
]

payment_intelligence_graph = build_payment_intelligence_graph()
