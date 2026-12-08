from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple


INDICATOR_TYPE_WEIGHTS: Dict[str, int] = {
    "UPI ID": 18,
    "Bank Account": 18,
    "Domain": 16,
    "URL": 16,
    "Transaction ID": 15,
    "Phone Number": 12,
    "Email Address": 12,
    "Social Media": 10,
}


def detect_recurring_fraud_patterns(
    complaints: List[Dict[str, Any]],
    correlations: List[Dict[str, Any]],
    analysis_results: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Detect recurring fraud patterns across stored complaints and correlations.
    Explicitly separates exact indicator matches from category/text similarity.
    """
    patterns: List[Dict[str, Any]] = []

    # 1. Exact Indicator Match Patterns
    for corr in correlations:
        ind_type = corr["indicator_type"]
        if ind_type == "UPI ID":
            pname = "Repeated Reported UPI Identifier"
        elif ind_type in {"Domain", "URL"}:
            pname = "Repeated Reported Suspicious Domain / URL"
        elif ind_type == "Phone Number":
            pname = "Repeated Reported Phone Number"
        elif ind_type == "Email Address":
            pname = "Repeated Reported Email Address"
        else:
            pname = f"Repeated Reported {ind_type}"

        patterns.append(
            {
                "pattern_id": f"PAT-IND-{corr['correlation_id']}",
                "pattern_name": pname,
                "detection_basis": "exact_indicator_match",
                "related_complaints": corr["complaint_codes"],
                "districts": corr["districts"],
                "supporting_evidence": corr["evidence_summary"],
                "explanation": (
                    f"Exact normalized {ind_type} ({corr['masked_indicator']}) appears across "
                    f"{corr['complaint_count']} distinct complaint(s). This may indicate a shared payment or outreach resource requiring verification."
                ),
            }
        )

    # 2. Multi-Indicator Pairwise Overlap (complaints sharing >= 2 distinct exact indicators)
    pair_shared: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for corr in correlations:
        codes = corr["complaint_codes"]
        for i in range(len(codes)):
            for j in range(i + 1, len(codes)):
                pair_shared[(codes[i], codes[j])].append(f"{corr['indicator_type']} ({corr['masked_indicator']})")

    for (c1, c2), shared_list in pair_shared.items():
        if len(shared_list) >= 2:
            patterns.append(
                {
                    "pattern_id": f"PAT-MULTI-{c1}-{c2}",
                    "pattern_name": "Multiple Complaints Sharing Multiple Indicators",
                    "detection_basis": "exact_indicator_match",
                    "related_complaints": [c1, c2],
                    "districts": [],
                    "supporting_evidence": f"Complaints {c1} and {c2} share {len(shared_list)} indicators: {', '.join(shared_list)}.",
                    "explanation": (
                        f"Complaints {c1} and {c2} share multiple independent normalized indicators. "
                        "Stronger investigative linkage candidate, though still requires verification."
                    ),
                }
            )

    # 3. Category / Multi-District Similarity (Text/Category Similarity ONLY — not proof of connection)
    by_category: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for comp in complaints:
        by_category[comp["category"]].append(comp)

    for cat, comps in by_category.items():
        districts = sorted({c["district"] for c in comps})
        if len(comps) >= 2 and len(districts) >= 2:
            patterns.append(
                {
                    "pattern_id": f"PAT-CAT-{abs(hash(cat)) % 10000:04d}",
                    "pattern_name": "Similar Fraud Category Across Multiple Districts",
                    "detection_basis": "text_or_category_similarity",
                    "related_complaints": [c["complaint_code"] for c in comps],
                    "districts": districts,
                    "supporting_evidence": f"{len(comps)} complaints report '{cat}' across {', '.join(districts)}.",
                    "explanation": (
                        f"Category similarity observed across {len(districts)} districts for '{cat}'. "
                        "Text or category similarity alone does not prove these complaints share the same perpetrator."
                    ),
                }
            )

    # 4. Recurring Modus Operandi from Complaint Intelligence results
    mo_map: Dict[str, List[str]] = defaultdict(list)
    comp_code_by_id = {c["id"]: c["complaint_code"] for c in complaints}
    for ar in analysis_results:
        ccode = comp_code_by_id.get(ar["complaint_id"])
        if not ccode:
            continue
        for pat in ar.get("fraud_patterns") or []:
            pname = pat.get("pattern_name")
            if pname:
                mo_map[pname].append(ccode)

    for mo_name, ccodes in mo_map.items():
        unique_codes = sorted(set(ccodes))
        if len(unique_codes) >= 2:
            patterns.append(
                {
                    "pattern_id": f"PAT-MO-{abs(hash(mo_name)) % 10000:04d}",
                    "pattern_name": f"Recurring Modus Operandi: {mo_name}",
                    "detection_basis": "text_or_category_similarity",
                    "related_complaints": unique_codes,
                    "districts": [],
                    "supporting_evidence": f"Modus operandi '{mo_name}' matched in narratives of: {', '.join(unique_codes)}.",
                    "explanation": (
                        "Similar descriptive modus operandi keywords detected across complaints. "
                        "Textual similarity alone is insufficient to establish common attribution."
                    ),
                }
            )

    return patterns


def assess_correlation_risk(
    corr: Dict[str, Any],
    all_correlations: List[Dict[str, Any]],
    patterns: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Explainable preliminary threat risk rubric for a single cross-complaint correlation."""
    factors: List[Dict[str, Any]] = []
    score = 0

    # 1. Shared complaint count (max 30)
    count = corr["complaint_count"]
    count_pts = min(30, count * 10)
    score += count_pts
    factors.append(
        {
            "factor": "Sharing Complaint Count",
            "points": count_pts,
            "detail": f"Indicator reported in {count} distinct complaint(s)",
        }
    )

    # 2. Indicator type weight (max 18)
    type_pts = INDICATOR_TYPE_WEIGHTS.get(corr["indicator_type"], 10)
    score += type_pts
    factors.append(
        {
            "factor": "Indicator Type Weight",
            "points": type_pts,
            "detail": f"Category weight for '{corr['indicator_type']}'",
        }
    )

    # 3. Geographic spread (max 18)
    dist_count = len(corr["districts"])
    geo_pts = 18 if dist_count >= 3 else (12 if dist_count == 2 else 4)
    score += geo_pts
    factors.append(
        {
            "factor": "Geographic Spread",
            "points": geo_pts,
            "detail": f"Observed across {dist_count} district(s): {', '.join(corr['districts'])}",
        }
    )

    # 4. Co-occurring indicator type diversity across overlapping complaints (max 18)
    related_set = set(corr["complaint_codes"])
    co_types = {
        other["indicator_type"]
        for other in all_correlations
        if related_set.intersection(other["complaint_codes"])
    }
    div_pts = min(18, len(co_types) * 6)
    score += div_pts
    factors.append(
        {
            "factor": "Correlated Indicator Diversity",
            "points": div_pts,
            "detail": f"{len(co_types)} distinct indicator type(s) correlated across overlapping complaints",
        }
    )

    # 5. Recurring fraud patterns (max 16)
    matching_patterns = [
        p for p in patterns if related_set.intersection(p.get("related_complaints") or [])
    ]
    pat_pts = min(16, len(matching_patterns) * 4)
    score += pat_pts
    factors.append(
        {
            "factor": "Recurring Pattern Support",
            "points": pat_pts,
            "detail": f"{len(matching_patterns)} supporting pattern observation(s)",
        }
    )

    capped = max(0, min(100, score))
    if capped >= 80:
        level = "Critical"
    elif capped >= 60:
        level = "High"
    elif capped >= 38:
        level = "Medium"
    else:
        level = "Low"

    return {
        "risk_level": level,
        "risk_score": capped,
        "contributing_factors": factors,
        "explanation": (
            f"Preliminary threat correlation score {capped}/100 ({level}) from internal cross-complaint correlation. "
            "External threat intelligence feeds are not connected; external reputation verification is unavailable."
        ),
    }


def assess_overall_threat_risk(
    complaints: List[Dict[str, Any]],
    normalized_items: List[Dict[str, Any]],
    correlations: List[Dict[str, Any]],
    patterns: List[Dict[str, Any]],
    finding_risks: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Explainable overall preliminary threat assessment across the analysed corpus."""
    max_corr_score = max((r["risk_score"] for r in finding_risks), default=0)
    unique_types = len({c["indicator_type"] for c in correlations})
    all_districts = sorted({d for c in correlations for d in c["districts"]})
    exact_patterns = [p for p in patterns if p["detection_basis"] == "exact_indicator_match"]
    sim_patterns = [p for p in patterns if p["detection_basis"] == "text_or_category_similarity"]

    matchable_count = sum(1 for i in normalized_items if i.get("correlation_eligible"))
    masked_count = sum(1 for i in normalized_items if i.get("is_masked"))
    demo_count = sum(1 for i in normalized_items if i.get("is_demo_record"))
    completeness = (
        f"Collected {len(normalized_items)} observation(s) "
        f"({matchable_count} matchable canonical, {masked_count} masked/insufficient, {demo_count} demo reference)"
        if normalized_items
        else "Limited (no indicators extracted)"
    )

    if not correlations and not sim_patterns:
        overall_score = 10
        overall_level = "Low"
    elif not correlations:
        overall_score = min(35, 15 + len(sim_patterns) * 8)
        overall_level = "Low"
    else:
        overall_score = max_corr_score
        if overall_score >= 80:
            overall_level = "Critical"
        elif overall_score >= 60:
            overall_level = "High"
        elif overall_score >= 38:
            overall_level = "Medium"
        else:
            overall_level = "Low"

    factors = [
        {
            "factor": "Cross-Complaint Correlations",
            "points": len(correlations),
            "detail": f"{len(correlations)} exact indicator correlation(s) across {len(all_districts)} district(s)",
        },
        {
            "factor": "Correlated Indicator Types",
            "points": unique_types,
            "detail": f"{unique_types} distinct indicator type(s) shared across complaints",
        },
        {
            "factor": "Exact vs Similarity Patterns",
            "points": len(exact_patterns),
            "detail": f"{len(exact_patterns)} exact-match pattern(s), {len(sim_patterns)} text/category similarity pattern(s)",
        },
        {
            "factor": "Evidence Completeness",
            "points": len(normalized_items),
            "detail": f"{completeness} ({len(normalized_items)} normalized indicator observation(s))",
        },
    ]

    return {
        "preliminary_threat_risk_level": overall_level,
        "risk_score": overall_score,
        "scoring_method": "documented_correlation_rubric_v1",
        "contributing_factors": factors,
        "supporting_evidence": [c["evidence_summary"] for c in correlations[:5]],
        "explanation": (
            f"Overall preliminary threat level is {overall_level} ({overall_score}/100) based strictly on internal "
            f"deterministic correlation across {len(complaints)} complaint(s). "
            "No external threat feed or blacklist API is connected."
        ),
        "external_reputation_status": "External threat intelligence sources not connected; external reputation verification unavailable.",
        "verification_status": "Unverified — Preliminary Internal Correlation Only",
    }


def generate_threat_findings(
    correlations: List[Dict[str, Any]],
    patterns: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Generate structured, non-accusatory Threat Intelligence Findings."""
    now_iso = datetime.now(timezone.utc).isoformat()
    findings: List[Dict[str, Any]] = []
    finding_risks: List[Dict[str, Any]] = []

    for idx, corr in enumerate(correlations, start=1):
        risk = assess_correlation_risk(corr, correlations, patterns)
        finding_risks.append(risk)

        ind_type = corr["indicator_type"]
        if ind_type == "UPI ID":
            ftype = "Repeated UPI Identifier"
        elif ind_type in {"Domain", "URL"}:
            ftype = "Suspicious Domain Cluster"
        elif corr["cross_district"]:
            ftype = "Cross-District Correlation"
        elif corr["complaint_count"] >= 3:
            ftype = "Multi-Complaint Relationship"
        else:
            ftype = "Repeated Indicator"

        district_clause = (
            f"from {len(corr['districts'])} different districts ({', '.join(corr['districts'])})"
            if corr["cross_district"]
            else f"within {', '.join(corr['districts'])}"
        )

        findings.append(
            {
                "finding_id": f"THRF-{idx:03d}",
                "finding_type": ftype,
                "title": f"{ftype}: {corr['masked_indicator']} across {corr['complaint_count']} complaints",
                "description": (
                    f"An identical {ind_type} ({corr['masked_indicator']}) was reported in {corr['complaint_count']} "
                    f"separate complaints ({', '.join(corr['complaint_codes'])}) {district_clause}. "
                    "This may indicate a relationship requiring further investigation, and does not by itself prove common attribution or criminal liability."
                ),
                "related_complaints": corr["complaint_codes"],
                "related_cases": corr["case_codes"],
                "related_indicators": [
                    {
                        "indicator_type": ind_type,
                        "masked_value": corr["masked_indicator"],
                        "normalized_hash": corr["normalized_hash"],
                    }
                ],
                "supporting_evidence": [
                    corr["evidence_summary"],
                    f"Detection basis: exact normalized {ind_type} comparison ({corr['match_method']}).",
                ],
                "preliminary_risk_level": risk["risk_level"],
                "risk_score": risk["risk_score"],
                "detection_method": "deterministic_exact_correlation",
                "verification_status": "Unverified — External Reputation Unavailable; Investigator Review Required",
                "recommended_action": (
                    f"Review linked complaints ({', '.join(corr['complaint_codes'])}) to verify whether the shared {ind_type} "
                    "represents a common suspect resource or an unrelated merchant/intermediary."
                ),
                "created_at": now_iso,
            }
        )

    # Add Campaign / Recurring MO findings for multi-indicator overlaps or multi-district pattern similarities
    seq = len(findings) + 1
    for pat in patterns:
        if pat["pattern_name"] == "Multiple Complaints Sharing Multiple Indicators":
            findings.append(
                {
                    "finding_id": f"THRF-{seq:03d}",
                    "finding_type": "Possible Fraud Campaign",
                    "title": f"Multi-Indicator Overlap: {' & '.join(pat['related_complaints'])}",
                    "description": (
                        f"{pat['explanation']} Further corroboration of bank/telecom records is recommended."
                    ),
                    "related_complaints": pat["related_complaints"],
                    "related_cases": [],
                    "related_indicators": [],
                    "supporting_evidence": [pat["supporting_evidence"]],
                    "preliminary_risk_level": "High",
                    "risk_score": 72,
                    "detection_method": "deterministic_multi_indicator_correlation",
                    "verification_status": "Unverified — Investigator Review Required",
                    "recommended_action": "Evaluate consolidating linked case files for coordinated investigation if verified.",
                    "created_at": now_iso,
                }
            )
            seq += 1
        elif pat["detection_basis"] == "text_or_category_similarity":
            findings.append(
                {
                    "finding_id": f"THRF-{seq:03d}",
                    "finding_type": "Recurring Modus Operandi",
                    "title": pat["pattern_name"],
                    "description": pat["explanation"],
                    "related_complaints": pat["related_complaints"],
                    "related_cases": [],
                    "related_indicators": [],
                    "supporting_evidence": [pat["supporting_evidence"]],
                    "preliminary_risk_level": "Low",
                    "risk_score": 25,
                    "detection_method": "deterministic_pattern_similarity",
                    "verification_status": "Unverified — Text/Category Similarity Only",
                    "recommended_action": "Monitor for shared payment or domain indicators before linking investigations.",
                    "created_at": now_iso,
                }
            )
            seq += 1

    return findings, finding_risks
