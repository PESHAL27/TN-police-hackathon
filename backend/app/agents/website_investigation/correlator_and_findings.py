from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from app.agents.threat_intelligence.correlator import correlate_normalized_indicators
from app.agents.website_investigation.url_normalizer import defang_text


def correlate_websites_using_threat_intel(
    normalized_websites: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Reuse Threat Intelligence Agent's exact cross-complaint correlation engine for canonical domains
    reported across 2+ distinct complaints, enriching each correlation with website-level provenance.
    Masked, incomplete, and demo records are strictly excluded.
    """
    eligible = [
        item
        for item in normalized_websites
        if item.get("correlation_eligible")
        and not item.get("is_demo_record")
        and item.get("complaint_id") is not None
        and item.get("domain_hash")
    ]
    if not eligible:
        return []

    ti_compatible_items: List[Dict[str, Any]] = []
    entries_by_hash: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for item in eligible:
        dhash = item["domain_hash"]
        entries_by_hash[dhash].append(item)
        ti_compatible_items.append(
            {
                "complaint_id": item["complaint_id"],
                "complaint_code": item["complaint_code"],
                "case_id": item.get("case_id"),
                "case_code": item.get("case_code"),
                "district": item.get("district") or "",
                "category": item.get("category") or "",
                "indicator_type": "Domain",
                "normalized_hash": dhash,
                "masked_value": defang_text(item["canonical_domain"]),
                "correlation_eligible": True,
                "is_demo_record": False,
                "indicator_id": item.get("indicator_id"),
                "indicator_code": item.get("indicator_code"),
                "record_origin": item.get("record_origin"),
                "extraction_method": item.get("extraction_method"),
                "provenance_sources": item.get("provenance_sources") or [],
            }
        )

    base_correlations = correlate_normalized_indicators(ti_compatible_items)
    website_correlations: List[Dict[str, Any]] = []

    for corr in base_correlations:
        dhash = corr["normalized_hash"]
        matched_items = entries_by_hash.get(dhash, [])
        paths = sorted({m["path"] for m in matched_items if m.get("path")})
        defanged_urls = sorted({m["defanged_value"] for m in matched_items if m.get("defanged_value")})
        reg_domain = matched_items[0]["registered_domain"] if matched_items else ""

        website_correlations.append(
            {
                "correlation_id": corr["correlation_id"],
                "canonical_domain": matched_items[0]["canonical_domain"] if matched_items else "",
                "defanged_domain": corr["masked_indicator"],
                "registered_domain": reg_domain,
                "normalized_hash": dhash,
                "complaint_count": corr["complaint_count"],
                "complaint_ids": corr["complaint_ids"],
                "complaint_codes": corr["complaint_codes"],
                "case_codes": corr["case_codes"],
                "districts": corr["districts"],
                "cross_district": corr["cross_district"],
                "observed_paths": paths,
                "defanged_urls": defanged_urls,
                "match_method": corr["match_method"],
                "match_strength": corr["match_strength"],
                "verification_status": corr["verification_status"],
                "provenance": corr.get("provenance") or [],
                "evidence_summary": corr["evidence_summary"],
            }
        )

    return website_correlations


def generate_website_findings(
    investigated_domains: List[Dict[str, Any]],
    correlations: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Generate structured, non-accusatory Website Investigation findings separating
    cross-complaint domain correlations, heuristic URL patterns, and demo reference items.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    findings: List[Dict[str, Any]] = []
    seq = 1

    corr_by_hash = {c["normalized_hash"]: c for c in correlations}

    for dom in investigated_domains:
        dhash = dom["domain_hash"]
        corr = corr_by_hash.get(dhash)
        patterns = dom.get("patterns") or []
        risk = dom["risk_assessment"]
        defanged_dom = dom["defanged_domain"]

        if dom.get("is_demo_only"):
            findings.append(
                {
                    "finding_id": f"WEBF-{seq:03d}",
                    "finding_type": "Demo Website Reference Record",
                    "domain": defanged_dom,
                    "title": f"Demo Schema Record: {defanged_dom} (Reference Only)",
                    "description": (
                        f"Domain {defanged_dom} appears only in a pre-seeded demo schema record "
                        f"for case {', '.join(dom['case_codes']) or 'N/A'}. Demo labels are excluded from "
                        "malicious verdicts and cross-complaint correlation."
                    ),
                    "evidence_type": "demo_reference",
                    "related_complaints": [],
                    "related_cases": dom["case_codes"],
                    "related_indicators": dom["indicator_codes"],
                    "supporting_evidence": [
                        f"Recorded paths: {', '.join(dom['observed_paths']) or '/'}",
                        "External passive DNS / WHOIS / CT / reputation verification unavailable.",
                    ],
                    "preliminary_risk_level": "Low",
                    "risk_score": risk["risk_score"],
                    "risk_explanation": risk["verdict_disclaimer"],
                    "detection_method": "local_demo_schema_inspection",
                    "verification_status": "Demo Reference Only — External Verification Unavailable",
                    "recommended_action": "Replace demo reference with real complaint or authorized passive DNS records before enforcement.",
                    "created_at": now_iso,
                }
            )
            seq += 1
            continue

        if corr:
            findings.append(
                {
                    "finding_id": f"WEBF-{seq:03d}",
                    "finding_type": "Cross-Complaint Shared Domain",
                    "domain": defanged_dom,
                    "title": f"Shared Canonical Domain {defanged_dom} Across {corr['complaint_count']} Complaints",
                    "description": (
                        f"Canonical hostname {defanged_dom} was reported across {corr['complaint_count']} distinct "
                        f"complaints ({', '.join(corr['complaint_codes'])}). Exact domain match indicates a shared "
                        "referenced web host requiring passive registrar/WHOIS verification; does not prove criminal attribution alone."
                    ),
                    "evidence_type": "observed_correlation",
                    "related_complaints": corr["complaint_codes"],
                    "related_cases": corr["case_codes"],
                    "related_indicators": dom["indicator_codes"],
                    "supporting_evidence": [
                        corr["evidence_summary"],
                        f"Observed paths on same host: {', '.join(dom['observed_paths']) or '(root/domain only)'}",
                        f"Pattern signals detected: {len(patterns)}",
                    ],
                    "preliminary_risk_level": risk["preliminary_risk_level"],
                    "risk_score": risk["risk_score"],
                    "risk_explanation": (
                        f"Observed correlation points: {risk['observed_evidence_points']}; "
                        f"Heuristic pattern points: {risk['heuristic_signal_points']}. {risk['verdict_disclaimer']}"
                    ),
                    "detection_method": "deterministic_canonical_domain_correlation",
                    "verification_status": "Unverified — External WHOIS/DNS/Reputation Unavailable; Officer Review Required",
                    "recommended_action": (
                        f"Perform authorized out-of-band WHOIS/registrar lookup on {defanged_dom} and "
                        "review consolidated complaints before drafting Section 79(3)(b) intermediary notice."
                    ),
                    "created_at": now_iso,
                }
            )
            seq += 1

        if patterns:
            pattern_names = [p["pattern_name"] for p in patterns]
            findings.append(
                {
                    "finding_id": f"WEBF-{seq:03d}",
                    "finding_type": "Suspicious Website Structure Indicators",
                    "domain": defanged_dom,
                    "title": f"Heuristic URL/Domain Signals on {defanged_dom} ({len(patterns)} pattern(s))",
                    "description": (
                        f"Passive structural inspection of {defanged_dom} detected {len(patterns)} review indicator(s): "
                        f"{', '.join(pattern_names)}. Heuristic indicators do not prove maliciousness without external verification."
                    ),
                    "evidence_type": "heuristic_url_pattern",
                    "related_complaints": dom["complaint_codes"],
                    "related_cases": dom["case_codes"],
                    "related_indicators": dom["indicator_codes"],
                    "supporting_evidence": [p["detail"] for p in patterns],
                    "preliminary_risk_level": risk["preliminary_risk_level"],
                    "risk_score": risk["risk_score"],
                    "risk_explanation": (
                        f"Observed evidence points: {risk['observed_evidence_points']}; "
                        f"Heuristic pattern points: {risk['heuristic_signal_points']}. {risk['verdict_disclaimer']}"
                    ),
                    "detection_method": "deterministic_url_pattern_analysis",
                    "verification_status": "Unverified — Heuristic Structural Signals Only",
                    "recommended_action": (
                        f"Verify registration age, hosting ASN, and complainant screenshots for {defanged_dom} "
                        "through authorized passive channels without directly probing the site."
                    ),
                    "created_at": now_iso,
                }
            )
            seq += 1

        inspection = dom.get("inspection")
        if inspection:
            insp_status = inspection.get("inspection_status", "not_run")
            if insp_status == "completed":
                dom_sig = inspection.get("dom_signals") or {}
                p_modes = inspection.get("payment_modes") or []
                evidence_items = [
                    f"Inspected URL: {inspection.get('final_url_defanged') or inspection.get('original_url_defanged')}",
                    f"HTTP status: {inspection.get('http_status_code')} | Title: {inspection.get('page_title') or '(no title)'}",
                ]
                if inspection.get("screenshot_evidence_code"):
                    evidence_items.append(
                        f"Screenshot evidence {inspection.get('screenshot_evidence_code')} "
                        f"(SHA-256: {str(inspection.get('screenshot_sha256') or '')[:16]}...)"
                    )
                if inspection.get("error_detail"):
                    evidence_items.append(f"Screenshot note: {inspection.get('error_detail')}")
                if dom_sig.get("has_login_form") or dom_sig.get("has_otp_input") or p_modes:
                    evidence_items.append(
                        f"DOM/payment indicators: login_form={bool(dom_sig.get('has_login_form'))}, "
                        f"otp_input={bool(dom_sig.get('has_otp_input'))}, payment_modes={len(p_modes)}"
                    )
                findings.append(
                    {
                        "finding_id": f"WEBF-{seq:03d}",
                        "finding_type": "Controlled Browser Inspection Evidence",
                        "domain": defanged_dom,
                        "title": f"Controlled Inspection Completed for {defanged_dom}",
                        "description": (
                            f"Playwright sandboxed inspection completed on {defanged_dom} "
                            f"(HTTP {inspection.get('http_status_code')}, category estimate: "
                            f"{(dom.get('classification') or {}).get('website_type', 'Unknown or insufficient evidence')}). "
                            "Browser artifacts require investigator verification."
                        ),
                        "evidence_type": "observed_inspection",
                        "related_complaints": dom["complaint_codes"],
                        "related_cases": dom["case_codes"],
                        "related_indicators": dom["indicator_codes"],
                        "supporting_evidence": evidence_items,
                        "preliminary_risk_level": risk["preliminary_risk_level"],
                        "risk_score": risk["risk_score"],
                        "risk_explanation": risk["verdict_disclaimer"],
                        "detection_method": "controlled_playwright_sandbox_inspection",
                        "verification_status": "Observed Browser Artifact — Human Verification Required",
                        "recommended_action": "Review captured screenshot, DOM forms, and payment indicators in Evidence tab.",
                        "created_at": now_iso,
                    }
                )
                seq += 1
            elif insp_status in {"blocked", "blocked_ssrf", "failed", "timeout", "inaccessible", "unavailable"}:
                findings.append(
                    {
                        "finding_id": f"WEBF-{seq:03d}",
                        "finding_type": "Controlled Inspection Blocked or Incomplete",
                        "domain": defanged_dom,
                        "title": f"Controlled Inspection {insp_status.title()} for {defanged_dom}",
                        "description": (
                            f"Controlled browser inspection did not capture page contents for {defanged_dom} "
                            f"({insp_status}): {inspection.get('error_detail') or 'Blocked by safety guardrails or target unreachable.'}"
                        ),
                        "evidence_type": "inspection_blocked_or_failed",
                        "related_complaints": dom["complaint_codes"],
                        "related_cases": dom["case_codes"],
                        "related_indicators": dom["indicator_codes"],
                        "supporting_evidence": [
                            f"Original URL: {inspection.get('original_url_defanged')}",
                            f"Reason: {inspection.get('error_detail') or insp_status}",
                        ],
                        "preliminary_risk_level": risk["preliminary_risk_level"],
                        "risk_score": risk["risk_score"],
                        "risk_explanation": risk["verdict_disclaimer"],
                        "detection_method": "controlled_playwright_safety_guard",
                        "verification_status": "No Screenshot Captured — Explicit Guard/Failure Recorded",
                        "recommended_action": "Verify URL reachability or safety restriction before attempting re-inspection.",
                        "created_at": now_iso,
                    }
                )
                seq += 1

        bl_hits = dom.get("blacklist_hits") or []
        if bl_hits:
            findings.append(
                {
                    "finding_id": f"WEBF-{seq:03d}",
                    "finding_type": "Blacklist Provider Match",
                    "domain": defanged_dom,
                    "title": f"Blacklist Match on {defanged_dom} ({len(bl_hits)} provider hit(s))",
                    "description": (
                        f"Configured blacklist adapter(s) returned {len(bl_hits)} match(es) for {defanged_dom}: "
                        f"{', '.join(h.get('provider_name', 'provider') for h in bl_hits)}. Requires officer confirmation."
                    ),
                    "evidence_type": "observed_blacklist_match",
                    "related_complaints": dom["complaint_codes"],
                    "related_cases": dom["case_codes"],
                    "related_indicators": dom["indicator_codes"],
                    "supporting_evidence": [
                        f"{h.get('provider_name', 'provider')}: {h.get('detail') or h.get('match_status') or h.get('status')}"
                        for h in bl_hits
                    ],
                    "preliminary_risk_level": risk["preliminary_risk_level"],
                    "risk_score": risk["risk_score"],
                    "risk_explanation": risk["verdict_disclaimer"],
                    "detection_method": "authorized_blacklist_provider_adapter",
                    "verification_status": "Provider Match Recorded — Officer Verification Required",
                    "recommended_action": "Cross-check provider match details with complainant evidence and registrar records.",
                    "created_at": now_iso,
                }
            )
            seq += 1

    return findings
