import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph

from app.agents.complaint_intelligence.extractors import extract_all_indicators
from app.agents.website_investigation.blacklist_adapters import run_blacklist_checks
from app.agents.website_investigation.browser_inspector import inspect_url_controlled
from app.agents.website_investigation.correlator_and_findings import (
    correlate_websites_using_threat_intel,
    generate_website_findings,
)
from app.agents.website_investigation.passive_intel import (
    ConfigurableDomainIntelProvider,
    LocalBaselinePassiveProvider,
)
from app.agents.website_investigation.pattern_analyzer import (
    analyze_domain_patterns,
    assess_domain_risk,
    assess_overall_website_risk,
    classify_website,
)
from app.agents.website_investigation.safety_guard import validate_url_safety
from app.agents.website_investigation.state import WebsiteInvestigationState
from app.agents.website_investigation.url_normalizer import (
    defang_text,
    parse_and_normalize_website,
)
from app.core.config import get_settings
from app.services.llm_provider import get_llm_provider, safe_generate_unverified_assist

MAX_AUTO_INSPECT_URLS = 5


def _trace(
    state: WebsiteInvestigationState,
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


def _restore_defanged_scheme(val: str) -> str:
    text = (val or "").strip()
    if text.lower().startswith("hxxps://"):
        text = "https://" + text[8:]
    elif text.lower().startswith("hxxp://"):
        text = "http://" + text[7:]
    return text.replace("[.]", ".")


def node_collect_website_inputs(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 1: Website Investigation Input Collection from complaints, stored indicators & direct targets."""
    complaints = state.get("complaints_snapshot") or []
    stored_indicators = state.get("stored_indicators_snapshot") or []
    stored_websites = state.get("stored_websites_snapshot") or []
    direct_urls = list(state.get("raw_website_inputs") or [])
    target_url = (state.get("target_url") or "").strip()
    if target_url:
        direct_urls.insert(0, {"value": target_url, "source_origin": "inspect_endpoint"})

    complaints_by_id = {c["id"]: c for c in complaints}
    cases_by_id = {k["id"]: k["case_code"] for k in (state.get("cases_snapshot") or [])}
    raw_items: List[Dict[str, Any]] = []

    full_url_re = re.compile(
        r"((?:https?|hxxps?)://[^\s/:,;)\"']+(?::[a-zA-Z0-9]+)?(?:/[^\s,;)\"']*)?)",
        re.IGNORECASE,
    )
    for comp in complaints:
        summary_text = comp.get("summary") or ""
        extracted = extract_all_indicators(
            text=summary_text,
            existing_domain=comp.get("suspect_domain"),
            existing_upi=None,
        )
        for m in full_url_re.finditer(summary_text):
            url_raw = m.group(1).strip().rstrip(".,;)\"'")
            if url_raw:
                raw_items.append(
                    {
                        "raw_value": url_raw,
                        "hint_type": "URL",
                        "complaint_id": comp["id"],
                        "complaint_code": comp["complaint_code"],
                        "case_id": comp.get("case_id"),
                        "case_code": comp.get("case_code"),
                        "district": comp["district"],
                        "category": comp["category"],
                        "indicator_id": None,
                        "indicator_code": None,
                        "extraction_method": "website_url_regex",
                        "source_origin": "complaint_extract:website_url_regex",
                        "is_demo_record": False,
                    }
                )
        for item in extracted:
            if item["indicator_type"] in {"URL", "Domain"}:
                raw_items.append(
                    {
                        "raw_value": item["raw_value"],
                        "hint_type": item["indicator_type"],
                        "complaint_id": comp["id"],
                        "complaint_code": comp["complaint_code"],
                        "case_id": comp.get("case_id"),
                        "case_code": comp.get("case_code"),
                        "district": comp["district"],
                        "category": comp["category"],
                        "indicator_id": None,
                        "indicator_code": None,
                        "extraction_method": item["extraction_method"],
                        "source_origin": f"complaint_extract:{item['extraction_method']}",
                        "is_demo_record": False,
                    }
                )

    for ind in stored_indicators:
        if ind.get("indicator_type") not in {"URL", "Domain"}:
            continue
        comp_id = ind.get("complaint_id")
        comp_obj = complaints_by_id.get(comp_id) if comp_id else None
        conf_label = (ind.get("confidence_label") or "").strip().lower()
        method = (ind.get("extraction_method") or "manual_or_seed").strip()
        is_demo = conf_label == "demo record" or (method == "manual_or_seed" and comp_id is None)
        eff_case_id = (comp_obj.get("case_id") if comp_obj else None) or ind.get("case_id")
        eff_case_code = (comp_obj.get("case_code") if comp_obj else None) or cases_by_id.get(eff_case_id)

        raw_items.append(
            {
                "raw_value": ind["indicator_value"],
                "hint_type": ind["indicator_type"],
                "complaint_id": comp_obj["id"] if comp_obj else None,
                "complaint_code": comp_obj["complaint_code"] if comp_obj else None,
                "case_id": eff_case_id,
                "case_code": eff_case_code,
                "district": comp_obj["district"] if comp_obj else "Case-Level / Demo",
                "category": comp_obj["category"] if comp_obj else "Reference Domain",
                "indicator_id": ind.get("id"),
                "indicator_code": ind.get("indicator_code"),
                "extraction_method": method,
                "source_origin": "stored_demo_indicator" if is_demo else "stored_extracted_indicator",
                "is_demo_record": is_demo,
            }
        )

    for direct in direct_urls:
        val = (direct.get("value") or "").strip() if isinstance(direct, dict) else str(direct).strip()
        if val:
            raw_items.append(
                {
                    "raw_value": val,
                    "hint_type": "URL" if "://" in val or "/" in val else "Domain",
                    "complaint_id": direct.get("complaint_id") if isinstance(direct, dict) else None,
                    "complaint_code": direct.get("complaint_code") if isinstance(direct, dict) else None,
                    "case_id": direct.get("case_id") if isinstance(direct, dict) else None,
                    "case_code": direct.get("case_code") if isinstance(direct, dict) else None,
                    "district": "Ad-hoc Request",
                    "category": "Controlled Website Inspection",
                    "indicator_id": None,
                    "indicator_code": None,
                    "extraction_method": "api_request_input",
                    "source_origin": (
                        direct.get("source_origin") if isinstance(direct, dict) else None
                    )
                    or "api_request_input",
                    "is_demo_record": False,
                }
            )

    errors: List[str] = []
    if not raw_items and not stored_websites:
        errors.append("No website URLs or domains found in complaints, stored indicators, or request payload.")

    llm_status = get_llm_provider("website_investigation").get_status().model_dump()
    is_valid = len(errors) == 0
    active_flags = any(
        [
            bool(state.get("enable_browser_inspection")),
            bool(state.get("enable_domain_lookups")),
            bool(state.get("enable_blacklist_checks")),
        ]
    )
    processing_mode = "controlled_inspection" if active_flags else "deterministic_passive"
    return {
        "raw_website_inputs": raw_items,
        "processing_mode": processing_mode,
        "llm_status": llm_status,
        "is_valid": is_valid,
        "validation_errors": errors,
        "node_trace": _trace(
            state,
            "1_website_investigation_input_collection",
            (
                f"Collected {len(raw_items)} website/domain input(s) across {len(complaints)} complaint(s)"
                if is_valid
                else f"Input collection failed: {'; '.join(errors)}"
            ),
            outcome="completed" if is_valid else "failed",
            config=config,
        ),
    }


def _route_after_collection(state: WebsiteInvestigationState) -> str:
    return "normalize" if state.get("is_valid") else "invalid"


def node_normalize_and_safety_checks(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 2: URL/Domain Normalization & SSRF/Private-IP Safety Validation."""
    raw_items = state.get("raw_website_inputs") or []
    normalized_list: List[Dict[str, Any]] = []
    seen_buckets: Dict[Any, Dict[str, Any]] = {}
    duplicates_collapsed = 0

    for item in raw_items:
        parsed = parse_and_normalize_website(
            item["raw_value"], hint_type=item.get("hint_type") or "URL"
        )
        if parsed is None:
            continue

        is_demo = bool(item.get("is_demo_record"))
        comp_id = item.get("complaint_id")
        case_id = item.get("case_id")

        if is_demo:
            record_origin = "demo_record"
            correlation_eligible = False
            matching_status = (
                "insufficient_masked_value"
                if parsed["is_masked"]
                else ("demo_reference_only" if parsed["correlation_eligible"] else parsed["matching_status"])
            )
            entity_scope = ("demo", case_id or 0)
        elif comp_id is not None:
            record_origin = "complaint_reported"
            correlation_eligible = bool(parsed["correlation_eligible"])
            matching_status = parsed["matching_status"]
            entity_scope = ("complaint", comp_id)
        else:
            record_origin = item.get("source_origin") or "request_or_case"
            correlation_eligible = False
            matching_status = parsed["matching_status"]
            entity_scope = ("other", case_id or 0)

        prov_entry = {
            "source_origin": item.get("source_origin"),
            "extraction_method": item.get("extraction_method"),
            "complaint_id": comp_id,
            "complaint_code": item.get("complaint_code"),
            "case_id": case_id,
            "case_code": item.get("case_code"),
            "indicator_id": item.get("indicator_id"),
            "indicator_code": item.get("indicator_code"),
            "original_value": defang_text(parsed["original_value"]),
        }

        identity_key = (
            f"HOST:{parsed['domain_hash']}:PATH:{parsed['path']}"
            if parsed.get("domain_hash")
            else f"INSUFF:{parsed['defanged_value'].lower()}"
        )
        dedup_key = (entity_scope, identity_key)

        if dedup_key in seen_buckets:
            duplicates_collapsed += 1
            existing = seen_buckets[dedup_key]
            existing["provenance_sources"].append(prov_entry)
            if item.get("indicator_id") and not existing.get("indicator_id"):
                existing["indicator_id"] = item["indicator_id"]
                existing["indicator_code"] = item.get("indicator_code")
            continue

        obs = {
            **parsed,
            "complaint_id": comp_id,
            "complaint_code": item.get("complaint_code"),
            "case_id": case_id,
            "case_code": item.get("case_code"),
            "district": item.get("district"),
            "category": item.get("category"),
            "indicator_id": item.get("indicator_id"),
            "indicator_code": item.get("indicator_code"),
            "extraction_method": item.get("extraction_method"),
            "record_origin": record_origin,
            "is_demo_record": is_demo,
            "correlation_eligible": correlation_eligible,
            "matching_status": matching_status,
            "provenance_sources": [prov_entry],
        }
        seen_buckets[dedup_key] = obs
        normalized_list.append(obs)

    # Candidate target URLs for safety validation
    configurable = (config or {}).get("configurable") or {}
    dns_resolver = configurable.get("dns_resolver")
    enable_browser = bool(state.get("enable_browser_inspection"))
    target_url = (state.get("target_url") or "").strip()

    candidate_targets: List[Dict[str, str]] = []
    if target_url:
        restored = _restore_defanged_scheme(target_url)
        if "://" not in restored:
            restored = f"https://{restored}"
        parsed_target = parse_and_normalize_website(restored, hint_type="URL")
        dom = (parsed_target or {}).get("canonical_domain") or restored
        candidate_targets.append({"url": restored, "canonical_domain": dom})
    else:
        seen_doms = set()
        for obs in normalized_list:
            if obs.get("is_demo_record") or obs.get("is_masked") or obs.get("is_incomplete"):
                continue
            dom = obs.get("canonical_domain")
            if not dom or dom in seen_doms:
                continue
            seen_doms.add(dom)
            orig = _restore_defanged_scheme(obs.get("original_value") or "")
            if "://" not in orig:
                path = obs.get("path") or ""
                port_part = f":{obs['port']}" if obs.get("port") else ""
                orig = f"https://{dom}{port_part}{path}"
            candidate_targets.append({"url": orig, "canonical_domain": dom})
            if len(candidate_targets) >= MAX_AUTO_INSPECT_URLS:
                break

    # IMPORTANT: Only call resolve_dns when active browser inspection is explicitly requested
    # so default passive mode performs zero socket/DNS operations.
    safety_results: List[Dict[str, Any]] = []
    safe_targets: List[Dict[str, str]] = []
    blocked_urls: List[Dict[str, Any]] = []
    inspections: List[Dict[str, Any]] = []
    inspections_by_domain: Dict[str, Dict[str, Any]] = {}

    for cand in candidate_targets:
        verdict = validate_url_safety(
            cand["url"],
            resolve_dns=enable_browser,
            dns_resolver=dns_resolver,
            block_download_extensions=True,
        )
        safety_results.append({**verdict, "canonical_domain": cand["canonical_domain"]})
        if verdict["safe"]:
            safe_targets.append({"url": verdict["normalized_url"], "canonical_domain": cand["canonical_domain"]})
        else:
            blocked_urls.append({**verdict, "canonical_domain": cand["canonical_domain"]})
            if enable_browser:
                blocked_rec = {
                    "inspection_code": f"WINS-BLK-{len(inspections) + 1:03d}",
                    "canonical_domain": cand["canonical_domain"],
                    "defanged_domain": defang_text(cand["canonical_domain"]),
                    "original_url_defanged": defang_text(verdict.get("normalized_url") or cand["url"]),
                    "final_url_defanged": None,
                    "inspection_status": "blocked_ssrf",
                    "safety_verdict": verdict["reason"],
                    "safety_category": verdict.get("reason_code", "blocked"),
                    "http_status_code": None,
                    "page_title": None,
                    "redirect_chain": [],
                    "extracted_metadata": {},
                    "dom_signals": {},
                    "payment_modes": [],
                    "screenshot_captured": False,
                    "screenshot_status": "blocked_safety_check",
                    "screenshot_evidence_code": None,
                    "screenshot_sha256": None,
                    "screenshot_url": None,
                    "storage_path": None,
                    "error_detail": verdict["reason"],
                    "inspected_at": datetime.now(timezone.utc).isoformat(),
                }
                inspections.append(blocked_rec)
                inspections_by_domain[cand["canonical_domain"]] = blocked_rec

    matchable_cnt = sum(1 for n in normalized_list if n.get("correlation_eligible"))
    masked_inc_cnt = sum(1 for n in normalized_list if n.get("is_masked") or n.get("is_incomplete"))
    demo_cnt = sum(1 for n in normalized_list if n.get("is_demo_record"))

    return {
        "normalized_websites": normalized_list,
        "duplicate_urls_collapsed": duplicates_collapsed,
        "url_safety_results": safety_results,
        "safe_inspection_targets": safe_targets,
        "blocked_urls": blocked_urls,
        "inspections": inspections,
        "inspections_by_domain": inspections_by_domain,
        "node_trace": _trace(
            state,
            "2_url_normalization_and_safety_checks",
            (
                f"Normalized {len(normalized_list)} observation(s) ({matchable_cnt} matchable, "
                f"{masked_inc_cnt} masked/incomplete, {demo_cnt} demo); safety check: "
                f"{len(safe_targets)} safe, {len(blocked_urls)} blocked"
            ),
            config=config,
        ),
    }


def _route_after_safety(state: WebsiteInvestigationState) -> str:
    if state.get("enable_browser_inspection") and (state.get("safe_inspection_targets") or []):
        return "inspect_browser"
    return "passive_intel"


def node_controlled_website_inspection(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 3: Controlled Headless Browser Inspection (sandboxed Playwright + SSRF/size/timeout guards)."""
    safe_targets = state.get("safe_inspection_targets") or []
    configurable = (config or {}).get("configurable") or {}
    dns_resolver = configurable.get("dns_resolver")
    playwright_factory = configurable.get("playwright_factory")

    inspections = list(state.get("inspections") or [])
    inspections_by_domain = dict(state.get("inspections_by_domain") or {})

    completed_cnt = 0
    failed_cnt = 0
    for target in safe_targets[:MAX_AUTO_INSPECT_URLS]:
        res = inspect_url_controlled(
            raw_url=target["url"],
            canonical_domain=target["canonical_domain"],
            dns_resolver=dns_resolver,
            playwright_factory=playwright_factory,
        )
        inspections.append(res)
        inspections_by_domain[target["canonical_domain"]] = res
        if res.get("inspection_status") == "completed":
            completed_cnt += 1
        else:
            failed_cnt += 1

    return {
        "inspections": inspections,
        "inspections_by_domain": inspections_by_domain,
        "node_trace": _trace(
            state,
            "3_controlled_website_inspection",
            (
                f"Executed controlled browser inspection on {len(safe_targets[:MAX_AUTO_INSPECT_URLS])} target(s): "
                f"{completed_cnt} completed, {failed_cnt} blocked/failed/timeout"
            ),
            outcome="completed" if (completed_cnt > 0 or len(inspections) > 0) else "failed",
            config=config,
        ),
    }


def _route_after_browser_inspection(state: WebsiteInvestigationState) -> str:
    inspections = state.get("inspections") or []
    if any(i.get("inspection_status") == "completed" for i in inspections):
        return "extract_content"
    return "passive_intel"


def node_webpage_content_and_metadata(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 4: Webpage Content & Metadata Extraction (title, snippet, forms, OTP/login/payment markers)."""
    inspections = state.get("inspections") or []
    contents: Dict[str, Dict[str, Any]] = {}
    for insp in inspections:
        if insp.get("inspection_status") != "completed":
            continue
        dom = insp["canonical_domain"]
        meta = insp.get("extracted_metadata") or {}
        dom_sig = insp.get("dom_signals") or {}
        contents[dom] = {
            "final_url_defanged": insp.get("final_url_defanged"),
            "http_status_code": insp.get("http_status_code"),
            "page_title": insp.get("page_title"),
            "visible_text_excerpt": meta.get("visible_text_excerpt"),
            "forms_count": dom_sig.get("forms_count", 0),
            "has_login_form": bool(dom_sig.get("has_login_form")),
            "has_otp_input": bool(dom_sig.get("has_otp_input")),
            "payment_modes": insp.get("payment_modes") or [],
            "masked_contacts": meta.get("masked_contacts") or [],
        }

    return {
        "extracted_contents_by_domain": contents,
        "node_trace": _trace(
            state,
            "4_webpage_content_and_metadata",
            f"Extracted DOM content, forms, and metadata from {len(contents)} inspected website(s)",
            config=config,
        ),
    }


def node_screenshot_evidence_capture(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 5: Screenshot Evidence Validation & Hash Manifest (no fabricated placeholders)."""
    inspections = state.get("inspections") or []
    screenshots: List[Dict[str, Any]] = []
    captured = 0
    for insp in inspections:
        if insp.get("inspection_status") != "completed":
            continue
        has_png = bool(insp.get("screenshot_captured") and insp.get("screenshot_evidence_code") and insp.get("screenshot_sha256"))
        if has_png:
            captured += 1
        screenshots.append(
            {
                "canonical_domain": insp.get("canonical_domain"),
                "evidence_code": insp.get("screenshot_evidence_code"),
                "storage_path": insp.get("storage_path"),
                "sha256_hash": insp.get("screenshot_sha256"),
                "original_url_defanged": insp.get("original_url_defanged"),
                "final_url_defanged": insp.get("final_url_defanged"),
                "http_status_code": insp.get("http_status_code"),
                "page_title": insp.get("page_title"),
                "captured_at": insp.get("inspected_at"),
                "captured": has_png,
                "failure_reason": None if has_png else (insp.get("error_detail") or "Screenshot unavailable"),
            }
        )

    return {
        "screenshots": screenshots,
        "node_trace": _trace(
            state,
            "5_screenshot_evidence_capture",
            f"Prepared {captured} verified PNG screenshot evidence record(s) with SHA-256 hashes",
            config=config,
        ),
    }


def node_passive_domain_intel(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 6: Configurable Domain Intelligence (Local baseline + optional DNS/RDAP/ASN/TLS lookups)."""
    stored_websites = state.get("stored_websites_snapshot") or []
    normalized = state.get("normalized_websites") or []
    enable_lookups = bool(state.get("enable_domain_lookups"))

    configurable = (config or {}).get("configurable") or {}
    baseline_provider = LocalBaselinePassiveProvider()
    provider_summary = baseline_provider.provider_status()
    domain_provider = configurable.get("domain_intel_provider") or ConfigurableDomainIntelProvider(
        enable_lookups=enable_lookups
    )
    if enable_lookups:
        provider_summary = {
            **provider_summary,
            **domain_provider.provider_status(),
        }

    unique_domains = sorted(
        {n["canonical_domain"] for n in normalized if n.get("canonical_domain")}
    )
    demo_domains = {
        n["canonical_domain"]
        for n in normalized
        if n.get("canonical_domain") and n.get("is_demo_record")
    }
    non_demo_domains = {
        n["canonical_domain"]
        for n in normalized
        if n.get("canonical_domain") and not n.get("is_demo_record")
    }

    intel_by_domain: Dict[str, Dict[str, Any]] = {}
    for dom in unique_domains:
        base_info = baseline_provider.lookup_domain(dom, stored_websites)
        is_demo_only = dom in demo_domains and dom not in non_demo_domains
        if enable_lookups and not is_demo_only:
            ext_info = domain_provider.lookup_domain(dom, stored_websites)
            intel_by_domain[dom] = {**base_info, **ext_info}
        else:
            intel_by_domain[dom] = {
                **base_info,
                "dns_status": "Not configured",
                "rdap_status": "Not configured",
                "asn_status": "Not configured",
                "tls_status": "Not configured",
            }

    return {
        "passive_intel_summary": provider_summary,
        "passive_intel_by_domain": intel_by_domain,
        "node_trace": _trace(
            state,
            "6_passive_domain_intelligence",
            (
                f"Evaluated domain intelligence for {len(unique_domains)} domain(s) "
                f"(active DNS/RDAP/TLS lookups={'enabled' if enable_lookups else 'disabled/offline'})"
            ),
            config=config,
        ),
    }


def _route_after_passive_intel(state: WebsiteInvestigationState) -> str:
    if state.get("enable_blacklist_checks"):
        return "blacklist_checks"
    return "payment_indicators"


def node_blacklist_provider_checks(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 7: Authorised Blacklist Provider Checks (local feed + optional VT/GSB/URLhaus adapters)."""
    normalized = state.get("normalized_websites") or []
    threat_records = state.get("threat_records_snapshot") or []
    configurable = (config or {}).get("configurable") or {}
    adapters = configurable.get("blacklist_adapters")
    settings = get_settings()

    non_demo_domains = sorted(
        {n["canonical_domain"] for n in normalized if n.get("canonical_domain") and not n.get("is_demo_record")}
    )

    blacklist_by_domain: Dict[str, List[Dict[str, Any]]] = {}
    hit_count = 0
    unavailable_count = 0

    for dom in non_demo_domains:
        results = run_blacklist_checks(
            canonical_domain=dom,
            enable_external=bool(
                state.get("enable_blacklist_checks")
                or settings.website_blacklist_feeds_enabled
                or adapters is not None
            ),
            local_context={"threat_records": threat_records},
            adapters=adapters,
        )
        blacklist_by_domain[dom] = results
        hit_count += sum(
            1
            for r in results
            if r.get("is_confirmed_match") or r.get("match_status") in {"Malicious", "Phishing", "Reported"}
        )
        unavailable_count += sum(1 for r in results if r.get("status") in {"unavailable", "error"})

    summary = {
        "domains_checked": len(non_demo_domains),
        "total_matches": hit_count,
        "unavailable_or_error_checks": unavailable_count,
        "external_feeds_enabled": bool(settings.website_blacklist_feeds_enabled),
    }
    return {
        "blacklist_results_by_domain": blacklist_by_domain,
        "blacklist_summary": summary,
        "node_trace": _trace(
            state,
            "7_blacklist_provider_checks",
            f"Checked {len(non_demo_domains)} domain(s) against blacklist providers ({hit_count} match(es))",
            config=config,
        ),
    }


def node_payment_indicator_extraction(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 8: Payment & Credential Collection Indicator Extraction from DOM and linked complaints."""
    normalized = state.get("normalized_websites") or []
    inspections_by_domain = state.get("inspections_by_domain") or {}
    complaints = {c["id"]: c for c in (state.get("complaints_snapshot") or [])}

    by_domain: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for n in normalized:
        if n.get("canonical_domain") and not n.get("is_demo_record"):
            by_domain[n["canonical_domain"]].append(n)

    payment_extractions: Dict[str, Dict[str, Any]] = {}
    for dom, items in by_domain.items():
        insp = inspections_by_domain.get(dom) or {}
        dom_sig = insp.get("dom_signals") or {}
        p_modes_list = list(insp.get("payment_modes") or [])
        upi_ids = [
            pm["masked_value"]
            for pm in p_modes_list
            if isinstance(pm, dict) and pm.get("masked_value")
        ]
        payment_modes = list(p_modes_list)
        if dom_sig.get("has_login_form"):
            payment_modes.append({"payment_mode": "Credential Login Form", "source": "controlled_dom_text", "verified": False})
        if dom_sig.get("has_otp_input"):
            payment_modes.append({"payment_mode": "OTP / PIN Input Form", "source": "controlled_dom_text", "verified": False})

        for item in items:
            comp = complaints.get(item.get("complaint_id"))
            if not comp:
                continue
            if comp.get("suspect_upi") and comp["suspect_upi"] not in upi_ids:
                upi_ids.append(comp["suspect_upi"])
            for ext in extract_all_indicators(comp.get("summary") or "", existing_upi=comp.get("suspect_upi")):
                if ext["indicator_type"] == "UPI ID" and ext["raw_value"] not in upi_ids:
                    upi_ids.append(ext["raw_value"])

        payment_extractions[dom] = {
            "upi_ids": sorted(set(upi_ids)),
            "payment_modes": payment_modes,
            "has_login_form": bool(dom_sig.get("has_login_form")),
            "has_otp_input": bool(dom_sig.get("has_otp_input")),
        }

    return {
        "payment_extractions_by_domain": payment_extractions,
        "node_trace": _trace(
            state,
            "8_payment_indicator_extraction",
            f"Extracted payment/credential collection indicators across {len(payment_extractions)} domain(s)",
            config=config,
        ),
    }


def node_correlate_websites(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 9: Structural Pattern Analysis & Cross-Complaint Website Correlation."""
    normalized = state.get("normalized_websites") or []
    passive_map = state.get("passive_intel_by_domain") or {}
    inspections_by_domain = state.get("inspections_by_domain") or {}
    blacklist_by_domain = state.get("blacklist_results_by_domain") or {}
    payment_by_domain = state.get("payment_extractions_by_domain") or {}

    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for item in normalized:
        if item.get("canonical_domain"):
            grouped[item["canonical_domain"]].append(item)

    domain_patterns_map: Dict[str, List[Dict[str, Any]]] = {}
    all_patterns: List[Dict[str, Any]] = []
    for dom, items in grouped.items():
        group_input = {
            "hostname": dom,
            "registered_domain": items[0].get("registered_domain") or dom,
            "subdomains": sorted({i["subdomain"] for i in items if i.get("subdomain")}),
            "observed_paths": sorted({i["path"] for i in items if i.get("path")}),
            "original_reported_values": sorted({i["original_value"] for i in items if i.get("original_value")}),
            "ports": sorted({i["port"] for i in items if i.get("port") is not None}),
            "is_ip_literal": any(i.get("is_ip_literal") for i in items),
        }
        pats = analyze_domain_patterns(group_input)
        domain_patterns_map[dom] = pats
        for p in pats:
            all_patterns.append({**p, "canonical_domain": dom, "defanged_domain": defang_text(dom)})

    correlations = correlate_websites_using_threat_intel(normalized)

    investigated_domains: List[Dict[str, Any]] = []
    for dom in sorted(grouped.keys()):
        items = grouped[dom]
        complaint_items = [i for i in items if not i.get("is_demo_record")]
        demo_items = [i for i in items if i.get("is_demo_record")]
        is_demo_only = len(complaint_items) == 0 and len(demo_items) > 0
        bl_results = blacklist_by_domain.get(dom) or []
        bl_hits = [
            r
            for r in bl_results
            if r.get("is_confirmed_match") or r.get("match_status") in {"Malicious", "Phishing", "Reported"}
        ]

        investigated_domains.append(
            {
                "canonical_domain": dom,
                "defanged_domain": defang_text(dom),
                "registered_domain": items[0].get("registered_domain") or dom,
                "subdomains": sorted({i["subdomain"] for i in items if i.get("subdomain")}),
                "domain_hash": items[0]["domain_hash"],
                "is_ip_literal": any(i.get("is_ip_literal") for i in items),
                "is_demo_only": is_demo_only,
                "has_demo_reference": len(demo_items) > 0,
                "observed_paths": sorted({i["path"] for i in items if i.get("path")}),
                "defanged_urls": sorted({i["defanged_value"] for i in items if i.get("defanged_value")}),
                "original_reported_values": sorted({i["original_value"] for i in items if i.get("original_value")}),
                "ports": sorted({i["port"] for i in items if i.get("port") is not None}),
                "complaint_codes": sorted({i["complaint_code"] for i in complaint_items if i.get("complaint_code")}),
                "case_codes": sorted({i["case_code"] for i in items if i.get("case_code")}),
                "indicator_codes": sorted(
                    {
                        src["indicator_code"]
                        for i in items
                        for src in (i.get("provenance_sources") or [])
                        if src.get("indicator_code")
                    }
                    | {i["indicator_code"] for i in items if i.get("indicator_code")}
                ),
                "passive_intel": passive_map.get(dom) or {},
                "patterns": domain_patterns_map.get(dom) or [],
                "inspection": inspections_by_domain.get(dom),
                "blacklist_results": bl_results,
                "blacklist_hits": bl_hits,
                "payment_indicators": payment_by_domain.get(dom) or {},
            }
        )

    return {
        "domain_patterns_map": domain_patterns_map,
        "detected_patterns": all_patterns,
        "website_correlations": correlations,
        "investigated_domains": investigated_domains,
        "node_trace": _trace(
            state,
            "9_cross_complaint_correlation",
            (
                f"Consolidated {len(investigated_domains)} domain(s), flagged {len(all_patterns)} pattern(s), "
                f"and found {len(correlations)} cross-complaint correlation(s)"
            ),
            config=config,
        ),
    }


def node_assess_website_risk(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 10: Configurable Transparent Preliminary Website Risk Assessment."""
    domains = state.get("investigated_domains") or []
    correlations = state.get("website_correlations") or []
    normalized = state.get("normalized_websites") or []
    masked_count = sum(1 for n in normalized if n.get("is_masked") or n.get("is_incomplete"))

    corr_by_hash = {c["normalized_hash"]: c for c in correlations}
    domain_risk_map: Dict[str, Dict[str, Any]] = {}

    for dom in domains:
        risk = assess_domain_risk(
            domain_group=dom,
            patterns=dom.get("patterns") or [],
            correlation=corr_by_hash.get(dom["domain_hash"]),
            passive_intel=dom.get("passive_intel") or {},
            inspection=dom.get("inspection"),
            blacklist_results=dom.get("blacklist_results"),
        )
        dom["risk_assessment"] = risk
        domain_risk_map[dom["canonical_domain"]] = risk

    overall = assess_overall_website_risk(domains, correlations, masked_count)
    return {
        "investigated_domains": domains,
        "domain_risk_map": domain_risk_map,
        "overall_risk_assessment": overall,
        "node_trace": _trace(
            state,
            "10_website_risk_assessment",
            f"Overall preliminary website risk: {overall['preliminary_risk_level']} ({overall['risk_score']}/100)",
            config=config,
        ),
    }


def node_classify_and_generate_findings(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 11: Website Fraud Classification & Structured Investigation Findings."""
    domains = state.get("investigated_domains") or []
    correlations = state.get("website_correlations") or []
    overall = state.get("overall_risk_assessment") or {}
    complaints_by_code = {c["complaint_code"]: c.get("summary") or "" for c in (state.get("complaints_snapshot") or [])}

    classifications: List[Dict[str, Any]] = []
    classifications_by_domain: Dict[str, Dict[str, Any]] = {}
    for dom in domains:
        narratives = [complaints_by_code[c] for c in (dom.get("complaint_codes") or []) if c in complaints_by_code]
        cls = classify_website(
            domain_group=dom,
            patterns=dom.get("patterns") or [],
            inspection=dom.get("inspection"),
            complaint_narratives=narratives,
        )
        dom["classification"] = cls
        classifications.append({"canonical_domain": dom["canonical_domain"], **cls})
        classifications_by_domain[dom["canonical_domain"]] = cls

    findings = generate_website_findings(domains, correlations)
    handoff = {
        "target_orchestrator": "Chief Intelligence Orchestrator",
        "source_agent": "Website Investigation",
        "processing_mode": state.get("processing_mode", "deterministic_passive"),
        "preliminary_risk_level": overall.get("preliminary_risk_level"),
        "risk_score": overall.get("risk_score"),
        "domains_investigated": len(domains),
        "cross_complaint_correlations": len(correlations),
        "inspections_executed": len(state.get("inspections") or []),
        "screenshots_captured": sum(1 for s in (state.get("screenshots") or []) if s.get("captured")),
        "finding_count": len(findings),
        "recommended_next_agents": (
            ["Payment Intelligence & Risk", "Classification & Reporting"]
            if findings
            else ["Classification & Reporting"]
        ),
        "requires_officer_verification": True,
        "llm_assist": safe_generate_unverified_assist(
            system_prompt=(
                "You assist cybercrime investigators. Summarize website investigation signals, "
                "inspection observations, and fraud category hypotheses factually. Never assert DNS/WHOIS/SSL "
                "unless verified in tool outputs, and never declare final criminal guilt."
            ),
            user_prompt=(
                f"Domains investigated: {[d.get('defanged_domain') or d.get('canonical_domain') for d in domains[:6]]}, "
                f"Correlations: {len(correlations)}, Preliminary Website Risk: "
                f"{overall.get('preliminary_risk_level')} ({overall.get('risk_score')}/100)."
            ),
            agent_key="website_investigation",
        ),
    }

    return {
        "investigated_domains": domains,
        "classifications": classifications,
        "classifications_by_domain": classifications_by_domain,
        "findings": findings,
        "orchestrator_handoff": handoff,
        "node_trace": _trace(
            state,
            "11_website_classification_and_findings",
            f"Classified {len(classifications)} domain(s) and generated {len(findings)} finding(s)",
            config=config,
        ),
    }


def node_persist_website_results(
    state: WebsiteInvestigationState, config: RunnableConfig
) -> Dict[str, Any]:
    """Node 12: Result Validation and Persistence."""
    if not state.get("is_valid"):
        return {
            "persistence_ready": False,
            "persistence_summary": {"persisted": False, "reason": "No valid website inputs"},
            "node_trace": _trace(
                state,
                "12_result_validation_and_persistence",
                "Skipped persistence due to empty/invalid website input scope",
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
            "12_result_validation_and_persistence",
            "Validated and persisted website investigation results" if summary.get("persisted") else "Validated results",
            outcome="completed",
            config=config,
        ),
    }


def build_website_investigation_graph():
    builder = StateGraph(WebsiteInvestigationState)

    builder.add_node("collect_inputs", node_collect_website_inputs)
    builder.add_node("normalize_urls", node_normalize_and_safety_checks)
    builder.add_node("controlled_inspection", node_controlled_website_inspection)
    builder.add_node("extract_content", node_webpage_content_and_metadata)
    builder.add_node("capture_screenshots", node_screenshot_evidence_capture)
    builder.add_node("passive_intel", node_passive_domain_intel)
    builder.add_node("blacklist_checks", node_blacklist_provider_checks)
    builder.add_node("payment_indicators", node_payment_indicator_extraction)
    builder.add_node("correlate_websites", node_correlate_websites)
    builder.add_node("assess_risk", node_assess_website_risk)
    builder.add_node("classify_and_findings", node_classify_and_generate_findings)
    builder.add_node("persist_results", node_persist_website_results)

    builder.add_edge(START, "collect_inputs")
    builder.add_conditional_edges(
        "collect_inputs",
        _route_after_collection,
        {
            "normalize": "normalize_urls",
            "invalid": "persist_results",
        },
    )
    builder.add_conditional_edges(
        "normalize_urls",
        _route_after_safety,
        {
            "inspect_browser": "controlled_inspection",
            "passive_intel": "passive_intel",
        },
    )
    builder.add_conditional_edges(
        "controlled_inspection",
        _route_after_browser_inspection,
        {
            "extract_content": "extract_content",
            "passive_intel": "passive_intel",
        },
    )
    builder.add_edge("extract_content", "capture_screenshots")
    builder.add_edge("capture_screenshots", "passive_intel")
    builder.add_conditional_edges(
        "passive_intel",
        _route_after_passive_intel,
        {
            "blacklist_checks": "blacklist_checks",
            "payment_indicators": "payment_indicators",
        },
    )
    builder.add_edge("blacklist_checks", "payment_indicators")
    builder.add_edge("payment_indicators", "correlate_websites")
    builder.add_edge("correlate_websites", "assess_risk")
    builder.add_edge("assess_risk", "classify_and_findings")
    builder.add_edge("classify_and_findings", "persist_results")
    builder.add_edge("persist_results", END)

    return builder.compile()


WEBSITE_INVESTIGATION_WORKFLOW_NODES = [
    "1. Website Investigation Input Collection",
    "2. URL Normalization and Safety Checks",
    "3. Controlled Website Inspection",
    "4. Webpage Content and Metadata Extraction",
    "5. Screenshot Evidence Capture",
    "6. Passive and Configurable Domain Intelligence",
    "7. Authorised Blacklist Provider Checks",
    "8. Payment and Credential Indicator Extraction",
    "9. Pattern Analysis and Cross-Complaint Correlation",
    "10. Website Risk Assessment",
    "11. Fraud Classification and Investigation Findings",
    "12. Result Validation and Persistence",
]

website_investigation_graph = build_website_investigation_graph()
