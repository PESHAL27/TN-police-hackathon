from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List


def detect_payment_patterns(
    normalized_payments: List[Dict[str, Any]],
    correlations: List[Dict[str, Any]],
    complaints_snapshot: List[Dict[str, Any]],
    website_payment_profiles: List[Dict[str, Any]] | None = None,
) -> List[Dict[str, Any]]:
    """
    Identify payment fraud review patterns, strictly separating exact identifier matches
    from website payment red flags and non-identifying similarity heuristics.
    Uses strictly non-accusatory language throughout.
    """
    patterns: List[Dict[str, Any]] = []
    profiles = website_payment_profiles or []

    # 1. Exact Identifier Match Patterns
    for corr in correlations:
        itype = corr["identifier_type"]
        ccodes = corr["complaint_codes"]
        loss_val = corr["cumulative_reported_loss_inr"]

        if corr["cross_district"] or corr["complaint_count"] >= 3:
            pname = "Potential Multi-Complaint Payment Collection Pattern"
        elif itype == "UPI ID":
            pname = "Repeated Reported UPI Identifier"
        elif itype == "Bank Account":
            pname = "Repeated Reported Bank Account Identifier"
        else:
            pname = f"Repeated Reported {itype}"

        patterns.append(
            {
                "pattern_id": f"PPAT-{corr['correlation_id']}",
                "pattern_name": pname,
                "detection_basis": "exact_identifier_match",
                "identifier_type": itype,
                "masked_identifier": corr["masked_identifier"],
                "related_complaints": ccodes,
                "districts": corr["districts"],
                "cumulative_reported_loss_inr": loss_val,
                "supporting_evidence": corr["evidence_summary"],
                "explanation": (
                    f"Exact normalized {itype} ({corr['masked_identifier']}) appears across {corr['complaint_count']} "
                    f"distinct complaint(s). Indicates a potential shared collection resource requiring Section 91 / bank "
                    "verification; does not confirm culpable account ownership."
                ),
            }
        )

        if loss_val >= 100000.0:
            patterns.append(
                {
                    "pattern_id": f"PPAT-LOSS-{corr['correlation_id']}",
                    "pattern_name": "High-Value Cumulative Reported Loss Across Linked Complaints",
                    "detection_basis": "exact_identifier_match",
                    "identifier_type": itype,
                    "masked_identifier": corr["masked_identifier"],
                    "related_complaints": ccodes,
                    "districts": corr["districts"],
                    "cumulative_reported_loss_inr": loss_val,
                    "supporting_evidence": (
                        f"Deduplicated complaint losses referencing {corr['masked_identifier']} total "
                        f"INR {loss_val:,.2f} across {', '.join(ccodes)}."
                    ),
                    "explanation": (
                        "Total reflects victim-reported complaint losses only (not verified bank credits). "
                        "Prioritizes bank statement reconciliation."
                    ),
                }
            )

    # 2. Branch-Only IFSC Overlap (HEURISTIC SIMILARITY ONLY — NOT Shared Account Proof)
    ifsc_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for item in normalized_payments:
        if (
            item.get("identifier_type") == "IFSC Code"
            and not item.get("is_demo_record")
            and item.get("complaint_id") is not None
        ):
            ifsc_groups[item["masked_value"]].append(item)

    for ifsc_code, entries in ifsc_groups.items():
        distinct_comps = sorted({e["complaint_code"] for e in entries if e.get("complaint_code")})
        if len(distinct_comps) >= 2:
            patterns.append(
                {
                    "pattern_id": f"PPAT-IFSC-{ifsc_code}",
                    "pattern_name": "Same Bank Branch IFSC Referenced Across Multiple Complaints",
                    "detection_basis": "heuristic_payment_similarity",
                    "identifier_type": "IFSC Code",
                    "masked_identifier": ifsc_code,
                    "related_complaints": distinct_comps,
                    "districts": sorted({e["district"] for e in entries if e.get("district")}),
                    "cumulative_reported_loss_inr": 0.0,
                    "supporting_evidence": (
                        f"Branch IFSC {ifsc_code} referenced in {len(distinct_comps)} complaint(s): "
                        f"{', '.join(distinct_comps)}."
                    ),
                    "explanation": (
                        "An IFSC identifies a bank branch serving many customers, NOT a unique account. "
                        "Shared IFSC alone does not establish a shared account or perpetrator link."
                    ),
                }
            )

    # 3. Same Fraud Category & Similar Reported Loss Bracket (HEURISTIC SIMILARITY ONLY)
    by_category: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for c in complaints_snapshot:
        by_category[c.get("category") or "Unknown"].append(c)

    for cat, comps in by_category.items():
        if len(comps) >= 2:
            distinct_districts = sorted({c["district"] for c in comps if c.get("district")})
            if len(distinct_districts) >= 2:
                comp_codes = sorted({c["complaint_code"] for c in comps})
                dedup_loss = round(
                    sum(float(c.get("loss_amount_inr") or 0.0) for c in comps), 2
                )
                patterns.append(
                    {
                        "pattern_id": f"PPAT-SIM-{abs(hash(cat)) % 10000:04d}",
                        "pattern_name": "Shared Fraud Category Across Multiple Districts (No Proof of Linked Account)",
                        "detection_basis": "heuristic_payment_similarity",
                        "identifier_type": "Category / Loss Context",
                        "masked_identifier": cat,
                        "related_complaints": comp_codes,
                        "districts": distinct_districts,
                        "cumulative_reported_loss_inr": dedup_loss,
                        "supporting_evidence": (
                            f"{len(comp_codes)} complaints share category '{cat}' across "
                            f"{', '.join(distinct_districts)}."
                        ),
                        "explanation": (
                            "Category or reported-amount similarity alone does not link payment accounts."
                        ),
                    }
                )

    # 4. Website Payment Inspection Red-Flag Rules (PDF Pages 5-7)
    for prof in profiles:
        insp_code = prof.get("inspection_code") or "WINS"
        def_dom = prof.get("defanged_domain") or prof.get("canonical_domain") or "website"
        modes = prof.get("payment_modes") or []

        if prof.get("anonymous_payment_indicator"):
            patterns.append(
                {
                    "pattern_id": f"PPAT-WEB-ANON-{insp_code}",
                    "pattern_name": "Anonymous or Difficult-to-Trace Website Payment Mechanism",
                    "detection_basis": "website_payment_red_flag",
                    "identifier_type": "Payment Mode",
                    "masked_identifier": f"{def_dom} ({', '.join(m for m in modes if m in {'Cryptocurrency/VDA', 'Gift Cards/Vouchers'})})",
                    "related_complaints": [],
                    "districts": [],
                    "cumulative_reported_loss_inr": 0.0,
                    "supporting_evidence": (
                        f"Inspected page {prof.get('final_url_defanged')} displays anonymous transfer method(s): "
                        f"{', '.join(m for m in modes if m in {'Cryptocurrency/VDA', 'Gift Cards/Vouchers'})}."
                    ),
                    "explanation": (
                        "Cryptocurrency-only or gift-card voucher instructions reduce traceability and require investigator review; "
                        "not proof of fraud without corroborating complaint evidence."
                    ),
                }
            )

        if prof.get("gateway_domain_mismatch"):
            patterns.append(
                {
                    "pattern_id": f"PPAT-WEB-GWM-{insp_code}",
                    "pattern_name": "Payment Link or Gateway Domain Mismatch with Inspected Site",
                    "detection_basis": "website_payment_red_flag",
                    "identifier_type": "Payment Link",
                    "masked_identifier": f"{def_dom} -> {prof.get('gateway_domain')}",
                    "related_complaints": [],
                    "districts": [],
                    "cumulative_reported_loss_inr": 0.0,
                    "supporting_evidence": (
                        f"Site {def_dom} directs payment links to external domain(s) ({prof.get('gateway_domain')})."
                    ),
                    "explanation": (
                        "External payment links may indicate either legitimate third-party checkout or suspicious redirection; "
                        "requires officer verification of merchant identity."
                    ),
                }
            )

        if prof.get("has_login_or_otp_form") and modes:
            patterns.append(
                {
                    "pattern_id": f"PPAT-WEB-AUTH-{insp_code}",
                    "pattern_name": "Payment Collection Combined with Login/OTP Credential Prompt",
                    "detection_basis": "website_payment_red_flag",
                    "identifier_type": "Website Payment Context",
                    "masked_identifier": def_dom,
                    "related_complaints": [],
                    "districts": [],
                    "cumulative_reported_loss_inr": 0.0,
                    "supporting_evidence": (
                        f"Controlled inspection {insp_code} detected login/OTP input alongside payment modes ({', '.join(modes[:4])})."
                    ),
                    "explanation": (
                        "Credential capture paired with payment collection requests requires verification against phishing complaints."
                    ),
                }
            )

        if "UPI QR" in modes and prof.get("beneficiary_information") == "Not Visible":
            patterns.append(
                {
                    "pattern_id": f"PPAT-WEB-QR-{insp_code}",
                    "pattern_name": "QR Payment Reference Without Visible Verified Beneficiary Details",
                    "detection_basis": "website_payment_red_flag",
                    "identifier_type": "QR Payment Reference",
                    "masked_identifier": def_dom,
                    "related_complaints": [],
                    "districts": [],
                    "cumulative_reported_loss_inr": 0.0,
                    "supporting_evidence": (
                        f"Inspected page {def_dom} references UPI QR payment without visible legal entity/beneficiary information."
                    ),
                    "explanation": (
                        "QR payment mentions without clear merchant disclosure warrant beneficiary verification."
                    ),
                }
            )

        site_canonical_hashes = {
            p["normalized_hash"]
            for p in normalized_payments
            if p.get("website_inspection_code") == insp_code
            and p.get("correlation_eligible")
            and p.get("normalized_hash")
        }
        if len(site_canonical_hashes) >= 3:
            patterns.append(
                {
                    "pattern_id": f"PPAT-WEB-MULTI-{insp_code}",
                    "pattern_name": "Multiple Unrelated Payment Identifiers Associated with Inspected Website",
                    "detection_basis": "website_payment_red_flag",
                    "identifier_type": "Multi-Identifier Site",
                    "masked_identifier": f"{def_dom} ({len(site_canonical_hashes)} IDs)",
                    "related_complaints": [],
                    "districts": [],
                    "cumulative_reported_loss_inr": 0.0,
                    "supporting_evidence": (
                        f"{len(site_canonical_hashes)} distinct canonical payment identifiers extracted on {def_dom}."
                    ),
                    "explanation": (
                        "Multiple distinct VPAs/accounts/wallets on one host may indicate rotating collection accounts."
                    ),
                }
            )

    return patterns


def assess_payment_risk(
    normalized_payments: List[Dict[str, Any]],
    correlations: List[Dict[str, Any]],
    fraud_patterns: List[Dict[str, Any]],
    complaints_snapshot: List[Dict[str, Any]],
    website_payment_profiles: List[Dict[str, Any]] | None = None,
) -> Dict[str, Any]:
    """
    Configurable transparent deterministic payment risk rubric (0-100) separating observed evidence
    from heuristic/unverified signals, preventing double-counting, and flagging insufficient evidence.
    """
    from app.core.config import get_settings

    weights = get_settings().get_payment_risk_weights()
    profiles = website_payment_profiles or []
    non_demo_items = [p for p in normalized_payments if not p.get("is_demo_record")]
    eligible_items = [p for p in non_demo_items if p.get("correlation_eligible")]
    masked_items = [p for p in non_demo_items if p.get("is_masked")]
    demo_items = [p for p in normalized_payments if p.get("is_demo_record")]

    comp_by_id = {c["id"]: float(c.get("loss_amount_inr") or 0.0) for c in complaints_snapshot}
    total_corpus_reported_loss = round(sum(comp_by_id.values()), 2)

    observed_factors: List[Dict[str, Any]] = []
    heuristic_factors: List[Dict[str, Any]] = []
    observed_pts = 0
    heuristic_pts = 0
    seen_evidence_keys = set()

    if correlations:
        max_cnt = max(c["complaint_count"] for c in correlations)
        # Count cross-source links cleanly if complaints == 1 and inspected site >= 1
        effective_cnt = max(
            c["complaint_count"] + len(c.get("website_inspection_codes") or [])
            if c.get("complaint_count", 0) < 2
            else c["complaint_count"]
            for c in correlations
        )
        corr_pts = min(
            weights["correlation_max"],
            effective_cnt * weights["correlation_per_complaint"]
            + (len(correlations) - 1) * weights["extra_correlation_bonus"],
        )
        for c in correlations:
            seen_evidence_keys.add(c.get("normalized_hash"))
        observed_pts += corr_pts
        observed_factors.append(
            {
                "factor": "Exact Cross-Complaint / Cross-Source Payment Correlations",
                "evidence_type": "observed_payment_evidence",
                "points": corr_pts,
                "detail": f"{len(correlations)} exact payment correlation(s); max linked complaints={max_cnt}.",
            }
        )

        if any(c.get("cross_district") for c in correlations):
            observed_pts += weights["cross_district"]
            observed_factors.append(
                {
                    "factor": "Cross-District Payment Overlap",
                    "evidence_type": "observed_payment_evidence",
                    "points": weights["cross_district"],
                    "detail": "At least one identical payment identifier reported across multiple districts.",
                }
            )

        max_corr_loss = max(c["cumulative_reported_loss_inr"] for c in correlations)
        loss_pts = (
            weights["loss_tier_critical"]
            if max_corr_loss >= 200000
            else (
                weights["loss_tier_high"]
                if max_corr_loss >= 100000
                else (weights["loss_tier_medium"] if max_corr_loss >= 25000 else weights["loss_tier_low"])
            )
        )
        observed_pts += loss_pts
        observed_factors.append(
            {
                "factor": "Cumulative Complaint-Reported Loss on Shared Identifier",
                "evidence_type": "observed_payment_evidence",
                "points": loss_pts,
                "detail": (
                    f"Max deduplicated reported loss on a correlated identifier: INR {max_corr_loss:,.2f} "
                    "(victim-reported, not verified bank credit)."
                ),
            }
        )
    elif eligible_items:
        # Score single unmasked canonical payment identifier(s) once — presence of UPI/link alone remains Low!
        observed_pts += weights["single_canonical_payment"]
        for it in eligible_items:
            seen_evidence_keys.add(it.get("normalized_hash"))
        observed_factors.append(
            {
                "factor": "Canonical Unmasked Payment Identifiers Observed (Single Scope)",
                "evidence_type": "observed_payment_evidence",
                "points": weights["single_canonical_payment"],
                "detail": (
                    f"{len(eligible_items)} canonical payment identifier(s) observed without cross-complaint reuse. "
                    "Presence of a UPI ID or payment link alone does not indicate fraud."
                ),
            }
        )

    exact_patterns = [p for p in fraud_patterns if p["detection_basis"] == "exact_identifier_match"]
    sim_patterns = [p for p in fraud_patterns if p["detection_basis"] == "heuristic_payment_similarity"]
    web_red_flags = [p for p in fraud_patterns if p["detection_basis"] == "website_payment_red_flag"]

    if exact_patterns:
        ep_pts = min(weights["exact_pattern_max"], len(exact_patterns) * weights["exact_pattern_bonus"])
        heuristic_pts += ep_pts
        heuristic_factors.append(
            {
                "factor": "Multi-Complaint Collection / High-Value Pattern Signals",
                "evidence_type": "heuristic_payment_signal",
                "points": ep_pts,
                "detail": f"{len(exact_patterns)} pattern signal(s) derived from exact identifier reuse.",
            }
        )

    distinct_types = len({i["identifier_type"] for i in eligible_items})
    if distinct_types >= 2:
        div_pts = min(weights["multi_rail_max"], distinct_types * weights["multi_rail_bonus"])
        heuristic_pts += div_pts
        heuristic_factors.append(
            {
                "factor": "Multiple Payment Rail / Identifier Types",
                "evidence_type": "heuristic_payment_signal",
                "points": div_pts,
                "detail": f"{distinct_types} distinct canonical payment identifier type(s) observed.",
            }
        )

    if sim_patterns:
        sp_pts = min(weights["similarity_max"], len(sim_patterns) * weights["similarity_bonus"])
        heuristic_pts += sp_pts
        heuristic_factors.append(
            {
                "factor": "Non-Identifying Branch IFSC / Category Similarity",
                "evidence_type": "heuristic_payment_signal",
                "points": sp_pts,
                "detail": f"{len(sim_patterns)} similarity indicator(s); insufficient alone for account linkage.",
            }
        )

    # Deduplicated Website Inspection Red Flags
    seen_web_rules = set()
    for wf in web_red_flags:
        pid = wf["pattern_id"]
        if pid in seen_web_rules:
            continue
        seen_web_rules.add(pid)
        if "-ANON-" in pid:
            pts = weights["anonymous_or_crypto_method"]
        elif "-GWM-" in pid:
            pts = weights["gateway_domain_mismatch"]
        elif "-MULTI-" in pid:
            pts = weights["multiple_unrelated_payment_ids"]
        elif "-AUTH-" in pid:
            pts = weights["web_auth_with_payment"]
        else:
            pts = weights["unidentified_qr_or_plain_text"]
        heuristic_pts += pts
        heuristic_factors.append(
            {
                "factor": wf["pattern_name"],
                "evidence_type": "unverified_website_payment_signal",
                "points": pts,
                "detail": wf["supporting_evidence"],
            }
        )

    has_supported_evidence = bool(eligible_items or profiles or correlations)
    insufficient_evidence = not has_supported_evidence

    capped_observed = min(55, observed_pts)
    capped_heuristic = min(45, heuristic_pts)
    total_score = max(0, min(100, capped_observed + capped_heuristic))

    if total_score >= weights["threshold_critical"]:
        level = "Critical"
    elif total_score >= weights["threshold_high"]:
        level = "High"
    elif total_score >= weights["threshold_medium"]:
        level = "Medium"
    else:
        level = "Low"

    return {
        "preliminary_risk_level": level,
        "risk_score": total_score,
        "risk_percentage": float(total_score) if not insufficient_evidence else None,
        "insufficient_evidence": insufficient_evidence,
        "observed_evidence_points": capped_observed,
        "heuristic_signal_points": capped_heuristic,
        "scoring_method": "documented_configurable_payment_rubric_v2",
        "configurable_weights_applied": weights,
        "thresholds": {
            "Critical": weights["threshold_critical"],
            "High": weights["threshold_high"],
            "Medium": weights["threshold_medium"],
            "Low": 0,
        },
        "observed_factors": observed_factors,
        "heuristic_factors": heuristic_factors,
        "total_complaints_evaluated": len(complaints_snapshot),
        "website_inspections_evaluated": len(profiles),
        "total_corpus_reported_loss_inr": total_corpus_reported_loss,
        "masked_identifiers_excluded_count": len(masked_items),
        "demo_records_ignored_count": len(demo_items),
        "demo_scores_and_freeze_flags_ignored": True,
        "external_verification_status": (
            "Unavailable — Live Bank, NPCI, UPI, RBI IFSC, and Payment Gateway APIs are not connected."
        ),
        "loss_vs_inflow_disclaimer": (
            "Cumulative reported complaint losses reflect victim allegations only and do not represent "
            "verified bank account inflows, balances, or confirmed transactions."
        ),
        "verdict_disclaimer": (
            "Insufficient observable canonical/website payment evidence for reliable scoring; preliminary assessment only."
            if insufficient_evidence
            else "Preliminary deterministic assessment only. Appearance of a payment identifier in complaints or webpages "
            "does not prove functionality, account ownership, or legal culpability without officer verification."
        ),
    }


def generate_payment_findings(
    correlations: List[Dict[str, Any]],
    fraud_patterns: List[Dict[str, Any]],
    overall_risk: Dict[str, Any],
    normalized_payments: List[Dict[str, Any]],
    website_payment_profiles: List[Dict[str, Any]] | None = None,
) -> List[Dict[str, Any]]:
    """
    Generate structured, non-accusatory Payment Intelligence findings with full provenance
    (complaints + Agent 4 website inspections) and masked identifiers.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    findings: List[Dict[str, Any]] = []
    profiles = website_payment_profiles or []
    seq = 1

    for corr in correlations:
        itype = corr["identifier_type"]
        masked = corr["masked_identifier"]
        loss_val = corr["cumulative_reported_loss_inr"]
        insp_codes = corr.get("website_inspection_codes") or []
        title_prefix = (
            "Potential Multi-Complaint Payment Collection Pattern"
            if corr["cross_district"] or corr["complaint_count"] >= 3
            else (
                f"Cross-Source Payment Overlap (Complaint & Website): {itype}"
                if insp_codes
                else f"Repeated Reported {itype}"
            )
        )
        findings.append(
            {
                "finding_id": f"PAYF-{seq:03d}",
                "finding_type": title_prefix,
                "evidence_type": "exact_payment_correlation",
                "identifier_type": itype,
                "masked_identifier": masked,
                "title": f"{title_prefix}: {masked} ({corr['complaint_count']} complaint(s)" + (f", {len(insp_codes)} inspection(s))" if insp_codes else ")"),
                "description": (
                    f"An identical normalized {itype} ({masked}) appears across {corr['complaint_count']} distinct "
                    f"complaint(s) ({', '.join(corr['complaint_codes']) or 'none'})"
                    + (f" and website inspection(s) ({', '.join(insp_codes)})" if insp_codes else "")
                    + f". Associated complaint-reported losses total INR {loss_val:,.2f}. Matching references do not "
                    "prove common ownership, confirmed bank inflows, or account-holder culpability without formal bank KYC."
                ),
                "related_complaints": corr["complaint_codes"],
                "related_cases": corr["case_codes"],
                "related_indicators": [
                    {
                        "identifier_type": itype,
                        "masked_identifier": masked,
                        "normalized_hash": corr["normalized_hash"],
                        "website_inspection_codes": insp_codes,
                        "provenance": corr["provenance"],
                    }
                ],
                "supporting_evidence": [
                    corr["evidence_summary"],
                    corr["loss_aggregation_disclaimer"],
                    f"Detection method: {corr['match_method']}.",
                ],
                "total_reported_loss_inr": loss_val,
                "preliminary_risk_level": overall_risk["preliminary_risk_level"],
                "risk_score": overall_risk["risk_score"],
                "risk_explanation": (
                    f"Observed evidence points: {overall_risk['observed_evidence_points']}; "
                    f"Heuristic signal points: {overall_risk['heuristic_signal_points']}. "
                    "External bank/NPCI APIs unavailable."
                ),
                "detection_method": "deterministic_exact_payment_correlation",
                "verification_status": "Pending Officer Verification — Bank / NPCI Verification Unavailable",
                "human_verification_status": "Pending Officer Verification",
                "recommended_action": (
                    f"Issue authorized CrPC Section 91 / bank nodal request for verified KYC and ledger logs "
                    f"covering {masked} before taking any lien or enforcement action."
                ),
                "created_at": now_iso,
            }
        )
        seq += 1

    # Website Payment Red-Flag Findings (with traceable inspection + screenshot evidence references)
    for prof in profiles:
        insp_code = prof.get("inspection_code")
        def_dom = prof.get("defanged_domain")
        site_flags = [p for p in fraud_patterns if p.get("detection_basis") == "website_payment_red_flag" and str(insp_code) in p.get("pattern_id", "")]
        modes = prof.get("payment_modes") or []
        shot_code = prof.get("screenshot_evidence_code")
        if not modes and not site_flags:
            continue
        findings.append(
            {
                "finding_id": f"PAYF-{seq:03d}",
                "finding_type": "Website Payment Mechanism Intelligence",
                "evidence_type": "observed_website_payment" if prof.get("observed_indicators_count", 0) > 0 else "inferred_website_payment",
                "identifier_type": "Website Payment Profile",
                "masked_identifier": def_dom,
                "title": f"Website Payment Methods Observed on {def_dom} ({len(modes)} mode(s), {len(site_flags)} red flag(s))",
                "description": (
                    f"Controlled website inspection {insp_code} on {def_dom} identified payment mode(s): "
                    f"{', '.join(modes)}. Gateway: {prof.get('payment_gateway')}; Beneficiary Info: {prof.get('beneficiary_information')}. "
                    f"{prof.get('functionality_disclaimer')}"
                ),
                "related_complaints": sorted(
                    {
                        p["complaint_code"]
                        for p in normalized_payments
                        if p.get("website_inspection_code") == insp_code and p.get("complaint_code")
                    }
                ),
                "related_cases": sorted(
                    {
                        p["case_code"]
                        for p in normalized_payments
                        if p.get("website_inspection_code") == insp_code and p.get("case_code")
                    }
                ),
                "related_indicators": [
                    {
                        "website_inspection_code": insp_code,
                        "source_url_defanged": prof.get("final_url_defanged"),
                        "screenshot_evidence_code": shot_code,
                        "payment_modes": modes,
                        "red_flags": [f["pattern_name"] for f in site_flags],
                    }
                ],
                "supporting_evidence": [
                    f"Inspection: {insp_code} | URL: {prof.get('final_url_defanged')}",
                    f"Screenshot Evidence: {shot_code or 'Not Captured'}",
                    *[f["supporting_evidence"] for f in site_flags],
                ],
                "total_reported_loss_inr": 0.0,
                "preliminary_risk_level": overall_risk["preliminary_risk_level"] if site_flags else "Low",
                "risk_score": overall_risk["risk_score"] if site_flags else min(15, overall_risk["risk_score"]),
                "risk_explanation": "Derived from controlled webpage inspection artifacts; officer verification required.",
                "detection_method": "website_inspection_payment_analysis",
                "verification_status": "Pending Officer Verification — Webpage Artifact Only",
                "human_verification_status": "Pending Officer Verification",
                "recommended_action": "Review captured screenshot and extracted DOM payment references before enforcement.",
                "created_at": now_iso,
            }
        )
        seq += 1

    # Heuristic-only findings (IFSC branch overlap / category similarity)
    for pat in fraud_patterns:
        if pat["detection_basis"] != "heuristic_payment_similarity":
            continue
        findings.append(
            {
                "finding_id": f"PAYF-{seq:03d}",
                "finding_type": pat["pattern_name"],
                "evidence_type": "heuristic_payment_pattern",
                "identifier_type": pat["identifier_type"],
                "masked_identifier": pat["masked_identifier"],
                "title": pat["pattern_name"],
                "description": pat["explanation"],
                "related_complaints": pat["related_complaints"],
                "related_cases": [],
                "related_indicators": [],
                "supporting_evidence": [pat["supporting_evidence"]],
                "total_reported_loss_inr": pat["cumulative_reported_loss_inr"],
                "preliminary_risk_level": "Low",
                "risk_score": min(24, overall_risk["risk_score"]),
                "risk_explanation": "Heuristic non-identifying payment similarity only; not exact account correlation.",
                "detection_method": "deterministic_heuristic_payment_similarity",
                "verification_status": "Unverified — Non-Identifying Similarity Only",
                "recommended_action": (
                    "Treat branch IFSC or category similarity strictly as background context pending exact account/UTR records."
                ),
                "created_at": now_iso,
            }
        )
        seq += 1

    # Demo / Masked-Only Reference notice if present without exact correlations
    demo_only = [p for p in normalized_payments if p.get("is_demo_record")]
    if demo_only and not correlations:
        demo_cases = sorted({p["case_code"] for p in demo_only if p.get("case_code")})
        findings.append(
            {
                "finding_id": f"PAYF-{seq:03d}",
                "finding_type": "Demo Payment Reference Excluded",
                "evidence_type": "demo_reference",
                "identifier_type": "Payment Identifier",
                "masked_identifier": ", ".join(sorted({p["masked_value"] for p in demo_only})[:3]),
                "title": f"{len(demo_only)} Seeded Demo Payment Record(s) Excluded from Correlation & Risk",
                "description": (
                    "Seeded demonstration payment identifier rows (including sample lien status and sample scores) "
                    "were detected and explicitly excluded from complaint correlation, inflow estimates, and risk verdicts."
                ),
                "related_complaints": [],
                "related_cases": demo_cases,
                "related_indicators": [],
                "supporting_evidence": [
                    f"Demo record identifier(s) masked: {', '.join(sorted({p['masked_value'] for p in demo_only}))}"
                ],
                "total_reported_loss_inr": 0.0,
                "preliminary_risk_level": "Low",
                "risk_score": 0,
                "risk_explanation": "Demo schema sample flags and scores are ignored during live baseline evaluation.",
                "detection_method": "demo_record_isolation_guard",
                "verification_status": "Demo Reference Only — Excluded from Investigative Findings",
                "recommended_action": "Collect unmasked authorized complaint/UTR evidence for live payment correlation.",
                "created_at": now_iso,
            }
        )

    return findings
