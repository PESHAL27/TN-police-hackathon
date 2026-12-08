from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple


class ReportExportAdapter(ABC):
    """Export interface for future PDF rendering once an authorised PDF engine is installed."""

    @abstractmethod
    def get_export_status(self) -> Dict[str, Any]:
        """Report supported export formats cleanly without fabricating PDF binaries."""


class DeterministicBaselineExportAdapter(ReportExportAdapter):
    def get_export_status(self) -> Dict[str, Any]:
        return {
            "json": {"supported": True, "status": "available"},
            "markdown": {"supported": True, "status": "available"},
            "pdf": {
                "supported": False,
                "status": "unavailable",
                "detail": (
                    "No PDF rendering dependency installed (e.g., reportlab/weasyprint). "
                    "Use structured JSON or Markdown export until a verified PDF renderer is added."
                ),
            },
        }


def synthesize_transparent_risk(
    state: Dict[str, Any],
    classified_findings: List[Dict[str, Any]],
    contradictions: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Documented, explainable cross-agent risk synthesis rubric:
    - Never blindly averages or adds scores from specialists with different rubrics.
    - Deduplicates shared evidence (exact indicators, complaint losses) across specialists
      so shared UPIs/domains are NEVER double-counted.
    - Displays each specialist agent's original score alongside the deduplicated synthesis.
    - Never includes seeded demo scores or SHA-256 artifact integrity records as positive risk.
    """
    complaints = state.get("complaints_snapshot") or []
    total_reported_loss = round(
        sum(float(c.get("loss_amount_inr") or 0.0) for c in complaints), 2
    )

    # 1. Verbatim original specialist scores (separate from synthesis!)
    ci_list = state.get("complaint_analyses_snapshot") or []
    ti_list = state.get("threat_analyses_snapshot") or []
    wi_list = state.get("website_analyses_snapshot") or []
    pi_list = state.get("payment_analyses_snapshot") or []

    specialist_scores: Dict[str, Dict[str, Any]] = {
        "complaint_intelligence": (
            {
                "available": True,
                "analysis_code": ci_list[-1]["analysis_code"],
                "preliminary_risk_level": ci_list[-1]["preliminary_risk_level"],
                "original_risk_score": int(ci_list[-1]["preliminary_risk_score"]),
                "analyses_count": len(ci_list),
                "max_complaint_score": max(int(c["preliminary_risk_score"]) for c in ci_list),
                "rubric": "Complaint Intelligence single-complaint loss/indicator/MO additive rubric",
            }
            if ci_list
            else {"available": False, "detail": "Not executed for scope"}
        ),
        "threat_intelligence": (
            {
                "available": True,
                "analysis_code": ti_list[0]["analysis_code"],
                "preliminary_risk_level": ti_list[0]["preliminary_risk_level"],
                "original_risk_score": int(ti_list[0]["overall_risk_score"]),
                "rubric": "Threat Intelligence normalized IOC correlation rubric",
            }
            if ti_list
            else {"available": False, "detail": "Not executed for scope"}
        ),
        "website_investigation": (
            {
                "available": True,
                "analysis_code": wi_list[0]["analysis_code"],
                "preliminary_risk_level": wi_list[0]["preliminary_risk_level"],
                "original_risk_score": int(wi_list[0]["overall_risk_score"]),
                "rubric": "Website Investigation passive domain correlation & URL pattern rubric",
            }
            if wi_list
            else {"available": False, "detail": "Not executed for scope"}
        ),
        "payment_intelligence": (
            {
                "available": True,
                "analysis_code": pi_list[0]["analysis_code"],
                "preliminary_risk_level": pi_list[0]["preliminary_risk_level"],
                "original_risk_score": int(pi_list[0]["overall_risk_score"]),
                "rubric": "Payment Intelligence canonical correlation & collection pattern rubric",
            }
            if pi_list
            else {"available": False, "detail": "Not executed for scope"}
        ),
    }

    # 2. Deduplicated cross-agent evidence scoring (zero double-counting!)
    non_demo_items = [i for i in classified_findings if not i.get("is_demo_record")]
    exact_items = [i for i in non_demo_items if i["evidence_tier"] == "exact_identifier_match"]
    heuristic_items = [i for i in non_demo_items if i["evidence_tier"] == "heuristic_signal"]

    observed_factors: List[Dict[str, Any]] = []
    heuristic_factors: List[Dict[str, Any]] = []
    observed_pts = 0
    heuristic_pts = 0

    if exact_items:
        # Count unique physical canonical identifiers (exclude compound multi-indicator summaries from double-counting!)
        unique_exact_indicators = [
            i for i in exact_items if (i.get("dedup_key") or "").startswith("exact_ind:")
        ]
        ex_count = len(unique_exact_indicators) if unique_exact_indicators else len(exact_items)
        ex_pts = min(30, 15 + (ex_count - 1) * 8)
        observed_pts += ex_pts
        observed_factors.append(
            {
                "factor": "Unique Exact Cross-Complaint Identifier Matches (Deduplicated)",
                "points": ex_pts,
                "detail": (
                    f"{ex_count} distinct canonical identifier match(es) consolidated across specialists "
                    "(double-counting prevented)."
                ),
            }
        )

        # Multi-district spread check across linked complaints of exact matches
        comp_districts = {c["complaint_code"]: c["district"] for c in complaints if c.get("district")}
        exact_districts = {
            comp_districts[cc]
            for item in exact_items
            for cc in (item.get("related_complaints") or [])
            if cc in comp_districts
        }
        if len(exact_districts) >= 2:
            observed_pts += 10
            observed_factors.append(
                {
                    "factor": "Multi-District Exact Correlation Spread",
                    "points": 10,
                    "detail": f"Exact matches span {len(exact_districts)} districts: {', '.join(sorted(exact_districts))}.",
                }
            )

    if total_reported_loss > 0:
        loss_pts = (
            15 if total_reported_loss >= 500000
            else (10 if total_reported_loss >= 100000 else (6 if total_reported_loss >= 25000 else 3))
        )
        observed_pts += loss_pts
        observed_factors.append(
            {
                "factor": "Deduplicated Complaint-Reported Financial Loss",
                "points": loss_pts,
                "detail": (
                    f"INR {total_reported_loss:,.2f} summed once per complaint (alleged loss, not verified bank credit)."
                ),
            }
        )

    # Heuristic families deduplicated cleanly
    heuristic_families = set()
    for item in heuristic_items:
        methods = set(item.get("detection_methods") or [])
        if "deterministic_url_pattern_analysis" in methods:
            heuristic_families.add("url_structure")
        if "deterministic_heuristic_payment_similarity" in methods or "payment" in (item.get("dedup_key") or ""):
            heuristic_families.add("payment_similarity")
        if "deterministic_rule_based" in methods:
            heuristic_families.add("complaint_classification")
        if "deterministic_pattern_similarity" in methods:
            heuristic_families.add("cross_case_mo_similarity")

    if heuristic_families:
        fam_pts = min(24, len(heuristic_families) * 8)
        heuristic_pts += fam_pts
        heuristic_factors.append(
            {
                "factor": "Corroborated Heuristic Signal Families (Deduplicated)",
                "points": fam_pts,
                "detail": f"{len(heuristic_families)} distinct heuristic family(ies): {', '.join(sorted(heuristic_families))}.",
            }
        )

    active_specialists = sum(1 for v in specialist_scores.values() if v.get("available"))
    if active_specialists >= 3 and non_demo_items:
        heuristic_pts += 6
        heuristic_factors.append(
            {
                "factor": "Multi-Specialist Analytical Coverage",
                "points": 6,
                "detail": f"{active_specialists} of 4 specialist agents contributed non-demo findings.",
            }
        )

    capped_observed = min(55, observed_pts)
    capped_heuristic = min(30, heuristic_pts)
    total_score = max(0, min(100, capped_observed + capped_heuristic))

    if total_score >= 75:
        level = "Critical"
    elif total_score >= 50:
        level = "High"
    elif total_score >= 25:
        level = "Medium"
    else:
        level = "Low"

    # Separate dimension (a): Complaint-reported financial severity
    max_priority = "Low"
    rank_prio = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    for comp in complaints:
        p = comp.get("priority") or "Medium"
        if rank_prio.get(p, 0) > rank_prio.get(max_priority, 0):
            max_priority = p
    if total_reported_loss >= 250000:
        fin_severity = "High"
    elif total_reported_loss >= 50000:
        fin_severity = "Medium"
    elif total_reported_loss > 0:
        fin_severity = "Low"
    else:
        fin_severity = "None Reported"

    complaint_reported_severity = {
        "financial_severity_level": fin_severity,
        "total_deduplicated_reported_loss_inr": total_reported_loss,
        "max_intake_priority": max_priority,
        "basis": (
            f"Victim-reported financial loss INR {total_reported_loss:,.2f} summed once per complaint "
            "(alleged loss only; not verified bank credit or cross-agent correlation)."
        ),
    }

    # Separate dimension (b): Highest preserved specialist alert
    agent_labels = {
        "complaint_intelligence": "Complaint Intelligence",
        "threat_intelligence": "Threat Intelligence",
        "website_investigation": "Website Investigation",
        "payment_intelligence": "Payment Intelligence & Risk",
    }
    highest_specialist_alert: Dict[str, Any] = {"available": False, "alert_preserved": False}
    best_spec_score = -1
    for key, sdata in specialist_scores.items():
        if not sdata.get("available"):
            continue
        sc = int(
            sdata.get("max_complaint_score")
            if key == "complaint_intelligence"
            else sdata.get("original_risk_score", 0)
        )
        if sc > best_spec_score:
            best_spec_score = sc
            highest_specialist_alert = {
                "available": True,
                "agent_key": key,
                "agent": agent_labels.get(key, key),
                "analysis_code": sdata.get("analysis_code"),
                "preliminary_risk_level": sdata.get("preliminary_risk_level"),
                "original_risk_score": sc,
                "rubric": sdata.get("rubric"),
                "alert_preserved": True,
            }

    cross_agent_corroboration_strength = {
        "score": total_score,
        "level": level,
        "observed_deduplicated_points": capped_observed,
        "heuristic_family_points": capped_heuristic,
        "scoring_method": "documented_cross_agent_synthesis_rubric_v1",
        "meaning": (
            "Measures deduplicated cross-agent evidence & corroboration strength only. "
            "A low score reflects absent external verification or masked/single-complaint inputs — "
            "it never implies low reported harm or exonerates a high-loss complaint."
        ),
    }

    if highest_specialist_alert.get("available") and (
        highest_specialist_alert["original_risk_score"] > total_score
        or highest_specialist_alert["preliminary_risk_level"] != level
    ):
        h_agent = highest_specialist_alert["agent"]
        h_lvl = highest_specialist_alert["preliminary_risk_level"]
        h_score = highest_specialist_alert["original_risk_score"]
        overall_alert_posture = (
            f"{h_lvl} Alert Preserved ({h_agent} {h_score}/100); "
            f"Evidence Correlation Strength: {level} ({total_score}/100)"
        )
        alert_divergence_explanation = (
            f"Highest specialist alert is {h_lvl} ({h_score}/100 from {h_agent}), driven by "
            f"complaint-reported financial severity (INR {total_reported_loss:,.2f}) and deterministic MO indicators. "
            f"The Cross-Agent Evidence & Correlation Score is {level} ({total_score}/100: {capped_observed} observed pts + "
            f"{capped_heuristic} heuristic pts) because external threat/WHOIS/bank feeds are offline and no complete "
            "cross-complaint canonical matches exist yet. The specialist alert is preserved verbatim and NOT suppressed."
        )
    else:
        overall_alert_posture = (
            f"{level} ({total_score}/100 — Cross-Agent Evidence & Correlation Score)"
        )
        alert_divergence_explanation = (
            "Highest specialist preliminary risk does not exceed the cross-agent evidence & correlation synthesis score."
        )

    overall_synthesized_assessment = {
        "a_complaint_financial_severity": complaint_reported_severity,
        "b_specialist_preliminary_assessments": specialist_scores,
        "c_cross_agent_corroboration_strength": cross_agent_corroboration_strength,
        "d_synthesized_officer_posture": overall_alert_posture,
        "highest_specialist_alert": highest_specialist_alert,
        "divergence_rationale": alert_divergence_explanation,
    }

    return {
        "preliminary_risk_level": level,
        "risk_score": total_score,
        "score_metric_type": "cross_agent_evidence_correlation_score",
        "score_label": f"Cross-Agent Evidence & Correlation Score ({total_score}/100)",
        "observed_deduplicated_points": capped_observed,
        "heuristic_family_points": capped_heuristic,
        "double_counting_prevented": True,
        "scoring_method": "documented_cross_agent_synthesis_rubric_v1",
        "specialist_scores": specialist_scores,
        "complaint_reported_severity": complaint_reported_severity,
        "specialist_preliminary_risks": specialist_scores,
        "cross_agent_corroboration_strength": cross_agent_corroboration_strength,
        "highest_specialist_alert": highest_specialist_alert,
        "overall_alert_posture": overall_alert_posture,
        "alert_divergence_explanation": alert_divergence_explanation,
        "overall_synthesized_assessment": overall_synthesized_assessment,
        "observed_factors": observed_factors,
        "heuristic_factors": heuristic_factors,
        "contradictions_detected": len(contradictions),
        "total_deduplicated_reported_loss_inr": total_reported_loss,
        "demo_scores_excluded": True,
        "external_verification_status": (
            "Unavailable — External Threat Feeds, WHOIS, Passive DNS, NPCI, and Bank Nodal KYC APIs are not connected."
        ),
        "synthesis_disclaimer": (
            "Overall score (risk_score) quantifies deduplicated Cross-Agent Evidence & Correlation Strength only; "
            "highest specialist alert is preserved separately above and must be reviewed alongside financial severity."
        ),
    }


def _determine_overall_classification(state: Dict[str, Any]) -> str:
    ci_list = state.get("complaint_analyses_snapshot") or []
    cases = state.get("cases_snapshot") or []
    complaints = state.get("complaints_snapshot") or []

    cats: Dict[str, int] = {}
    for ci in ci_list:
        pred = ci.get("predicted_category")
        if pred and pred != "Unclassified / Other":
            cats[pred] = cats.get(pred, 0) + 1
    if cats:
        return max(cats.items(), key=lambda kv: kv[1])[0]
    if cases and cases[0].get("category"):
        return cases[0]["category"]
    if complaints and complaints[0].get("category"):
        return complaints[0]["category"]
    return "Cybercrime Investigation (Unclassified)"


def build_officer_review_checklist(
    classified_findings: List[Dict[str, Any]],
    contradictions: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Legal Safeguard: Generates a human verification checklist with statutory review items
    explicitly flagged for authorised officer and legal counsel review. Never auto-generates
    executable legal notices or claims any legal provision necessarily applies.
    """
    checklist: List[Dict[str, Any]] = [
        {
            "check_id": "CHK-01",
            "area": "Identity & Ownership Verification",
            "review_item": "Verify actual KYC / subscriber ownership of masked or correlated UPI handles, bank accounts, or telecom numbers via formal CrPC Section 91 / BNSS Section 94 requisition if applicable.",
            "legal_applicability": "Requires Authorised Officer & Legal Counsel Verification — No Automated Legal Determination",
            "automated_legal_action": False,
        }
    ]

    has_domain = any("exact_domain:" in (i.get("dedup_key") or "") or "web:" in (i.get("dedup_key") or "") for i in classified_findings if not i.get("is_demo_record"))
    if has_domain:
        checklist.append(
            {
                "check_id": "CHK-02",
                "area": "Website / Intermediary Review",
                "review_item": "Verify registrar WHOIS, hosting ASN, and evidentiary screenshots before assessing whether any intermediary notice under applicable IT Act provisions (e.g., Section 79(3)(b)) is legally appropriate.",
                "legal_applicability": "Requires Authorised Officer & Legal Counsel Verification — No Automated Legal Determination",
                "automated_legal_action": False,
            }
        )

    if any(i.get("artifact_integrity_status") for i in classified_findings):
        checklist.append(
            {
                "check_id": "CHK-03",
                "area": "Artifact Authenticity & Section 65B / BSA Review",
                "review_item": "Confirm provenance and source authenticity of SHA-256 hashed artifacts; hash establishes storage integrity only, not origin or truth.",
                "legal_applicability": "Requires Authorised Officer Verification — No Automated Admissibility Determination",
                "automated_legal_action": False,
            }
        )

    if contradictions:
        checklist.append(
            {
                "check_id": "CHK-04",
                "area": "Intake vs Specialist Reconcilation",
                "review_item": f"Resolve {len(contradictions)} detected contradiction(s) between intake classification or diverging specialist ratings prior to final case filing.",
                "legal_applicability": "Requires Investigating Officer Review",
                "automated_legal_action": False,
            }
        )

    return checklist


def build_structured_report_and_markdown(
    state: Dict[str, Any],
) -> Tuple[str, str, Dict[str, Any], str]:
    """Compile officer-ready structured JSON report and readable Markdown dossier."""
    cases = state.get("cases_snapshot") or []
    complaints = state.get("complaints_snapshot") or []
    classified = state.get("classified_findings") or []
    tier_counts = state.get("tier_counts") or {}
    availability = state.get("evidence_availability_matrix") or {}
    contradictions = state.get("contradictions") or []
    norm_diffs = state.get("category_normalization_differences") or []
    missing = state.get("missing_evidence_items") or []
    questions = state.get("unresolved_questions") or []
    timeline = state.get("timeline") or []
    timelines = state.get("timelines") or {
        "investigation_evidence_timeline": [e for e in timeline if e.get("timeline_category") == "case_evidence"],
        "system_processing_timeline": [e for e in timeline if e.get("timeline_category") == "system_processing"],
    }
    risk_synthesis = state.get("risk_synthesis") or {}
    total_unresolved = len(missing) + len(questions)
    gap_counts = {
        "substantive_contradictions_count": len(contradictions),
        "category_normalization_differences_count": len(norm_diffs),
        "missing_evidence_items_count": len(missing),
        "unresolved_questions_count": len(questions),
        "total_unresolved_items_count": total_unresolved,
    }

    overall_class = _determine_overall_classification(state)
    primary_case = cases[0]["case_code"] if cases else "Multi-Complaint Scope"
    districts = sorted({c["district"] for c in complaints if c.get("district")})
    primary_district = districts[0] if len(districts) == 1 else (f"Multi-District ({len(districts)})" if districts else "Unspecified")
    rep_category = state.get("report_category") or "Investigation Dossier"

    report_title = f"{rep_category} — {overall_class} ({primary_case})"
    checklist = build_officer_review_checklist(classified, contradictions)
    export_status = DeterministicBaselineExportAdapter().get_export_status()

    source_agents_consulted = [
        name
        for name, detail in (risk_synthesis.get("specialist_scores") or {}).items()
        if detail.get("available")
    ]

    structured = {
        "header": {
            "title": report_title,
            "report_category": rep_category,
            "primary_case_code": cases[0]["case_code"] if cases else None,
            "district": primary_district,
            "overall_classification": overall_class,
            "classification_basis": "deterministic_cross_agent_consolidation",
            "status": "Requires Officer Verification",
            "automated_legal_action": False,
            "processing_mode": state.get("processing_mode", "deterministic_passive"),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source_agents_consulted": source_agents_consulted,
            "verification_banner": (
                "PRELIMINARY AI-ASSISTED INVESTIGATION DOSSIER — Unverified indicators remain unconfirmed facts. "
                "Requires authorised investigating officer review before any legal or enforcement step."
            ),
        },
        "executive_summary": {
            "complaints_in_scope": len(complaints),
            "complaint_codes": [c["complaint_code"] for c in complaints],
            "cases_in_scope": [k["case_code"] for k in cases],
            "districts": districts,
            "total_deduplicated_reported_loss_inr": risk_synthesis.get("total_deduplicated_reported_loss_inr", 0.0),
            "loss_disclaimer": "Sum of victim-reported complaint losses only; not verified bank inflows.",
            "evidence_tier_counts": tier_counts,
            "duplicate_citations_merged": state.get("duplicate_citations_merged", 0),
            "gap_counts": gap_counts,
            "overall_alert_posture": risk_synthesis.get("overall_alert_posture"),
            "highest_specialist_alert": risk_synthesis.get("highest_specialist_alert"),
        },
        "tiered_evidence_inventory": {
            "confirmed_observation": [i for i in classified if i["evidence_tier"] == "confirmed_observation"],
            "exact_identifier_match": [i for i in classified if i["evidence_tier"] == "exact_identifier_match"],
            "heuristic_signal": [i for i in classified if i["evidence_tier"] == "heuristic_signal"],
            "unverified_or_demo_intelligence": [i for i in classified if i["evidence_tier"] == "unverified_or_demo_intelligence"],
        },
        "evidence_availability_matrix": availability,
        "gaps_and_contradictions": {
            "counts": gap_counts,
            "contradictions": contradictions,
            "category_normalization_differences": norm_diffs,
            "missing_evidence": missing,
            "unresolved_questions": questions,
        },
        "timeline": timeline,
        "timelines": timelines,
        "risk_synthesis": risk_synthesis,
        "officer_review_checklist": checklist,
        "export_capabilities": export_status,
    }

    h_alert = risk_synthesis.get("highest_specialist_alert") or {}
    c_sev = risk_synthesis.get("complaint_reported_severity") or {}
    spec_map = risk_synthesis.get("specialist_scores") or {}

    lines = [
        f"# {report_title}",
        "",
        "> **Verification Notice**: Preliminary deterministic intelligence dossier. Unverified correlations, heuristic patterns, and SHA-256 artifacts do not constitute proven facts or legal determinations.",
        "",
        "## 1. Case Scope & Classification",
        f"- **Overall Classification**: {overall_class} (Deterministic Basis)",
        f"- **Overall Alert Posture**: {risk_synthesis.get('overall_alert_posture')}",
        f"- **District(s)**: {', '.join(districts) or 'Unspecified'}",
        f"- **Complaints Included**: {', '.join(c['complaint_code'] for c in complaints) or 'None'}",
        f"- **Cases Included**: {', '.join(k['case_code'] for k in cases) or 'None'}",
        f"- **Deduplicated Reported Loss**: INR {risk_synthesis.get('total_deduplicated_reported_loss_inr', 0.0):,.2f} *(alleged loss only; not verified inflows)*",
        "",
        "## 2. Evidence Tiers & Deduplicated Findings",
        f"- **Confirmed Observations**: {tier_counts.get('confirmed_observation', 0)}",
        f"- **Exact Identifier Matches (Uncorroborated Externally)**: {tier_counts.get('exact_identifier_match', 0)}",
        f"- **Heuristic Signals (Uncalibrated)**: {tier_counts.get('heuristic_signal', 0)}",
        f"- **Unverified / Integrity-Only / Empty Artifacts / Demo References**: {tier_counts.get('unverified_or_demo_intelligence', 0)}",
        "",
    ]
    for item in classified:
        extra_note = ""
        if item.get("artifact_integrity_status") == "empty_artifact_reupload_required":
            extra_note = " *(Empty Artifact / 0-Byte Digest — Re-upload Required)*"
        elif item.get("artifact_integrity_status") == "sha256_recorded_file_missing":
            extra_note = " *(Stored File Missing on Disk — Re-upload Required)*"
        elif item.get("artifact_integrity_status") == "sha256_integrity_mismatch":
            extra_note = " *(SHA-256 Mismatch — Review Required)*"
        lines.append(
            f"- **[{item['item_code']}]** ({item['evidence_tier']}) **{item['title']}**{extra_note} — Sources: `{item['source_agent']}` | Findings: `{', '.join(item['source_finding_ids'])}`"
        )

    lines.extend(
        [
            "",
            "## 3. Transparent Risk Synthesis & Alert Preservation",
            f"- **Complaint Financial Severity**: {c_sev.get('financial_severity_level', 'Unspecified')} (INR {risk_synthesis.get('total_deduplicated_reported_loss_inr', 0.0):,.2f}; Intake Priority: {c_sev.get('max_intake_priority', 'Medium')})",
            (
                f"- **Highest Specialist Alert Preserved**: {h_alert.get('preliminary_risk_level')} ({h_alert.get('original_risk_score')}/100) from `{h_alert.get('agent')}` ({h_alert.get('analysis_code')})"
                if h_alert.get("available")
                else "- **Highest Specialist Alert Preserved**: None available"
            ),
            f"- **Cross-Agent Evidence & Correlation Score**: {risk_synthesis.get('preliminary_risk_level')} ({risk_synthesis.get('risk_score')}/100) [Observed Deduplicated: {risk_synthesis.get('observed_deduplicated_points')} pts, Heuristic Families: {risk_synthesis.get('heuristic_family_points')} pts]",
            f"- **Why Scores Differ**: {risk_synthesis.get('alert_divergence_explanation')}",
            f"- **Specialist Preliminary Scores**: Complaint={spec_map.get('complaint_intelligence', {}).get('original_risk_score', 'N/A')}, Threat={spec_map.get('threat_intelligence', {}).get('original_risk_score', 'N/A')}, Website={spec_map.get('website_investigation', {}).get('original_risk_score', 'N/A')}, Payment={spec_map.get('payment_intelligence', {}).get('original_risk_score', 'N/A')}",
            f"- **External Verification**: {risk_synthesis.get('external_verification_status')}",
            "",
            "## 4. Contradictions, Category Normalization & Unresolved Gaps",
            f"- **Substantive Contradictions**: {len(contradictions)}",
            f"- **Category Normalization Differences (Non-Conflicting)**: {len(norm_diffs)}",
            f"- **Missing Evidence / Skipped Items**: {len(missing)}",
            f"- **Unresolved Investigative Questions**: {len(questions)}",
            f"- **Total Unresolved Items (Missing Evidence + Open Questions)**: {total_unresolved}",
        ]
    )
    for nd in norm_diffs:
        lines.append(
            f"- *Normalization Note ({nd['complaint_code']})*: `{nd['reported_value']}` <-> `{nd['specialist_value']}` treated as equivalent taxonomy label (original preserved)."
        )
    for m_item in missing:
        lines.append(
            f"- *Missing / Gap ({m_item.get('source_agent', 'System')})*: {m_item.get('detail')}"
        )
    for q in questions:
        lines.append(f"- [ ] {q}")

    inv_tl = timelines.get("investigation_evidence_timeline") or []
    sys_tl = timelines.get("system_processing_timeline") or []
    lines.extend(
        [
            "",
            "## 5. Investigation & System Processing Timelines",
            f"- **Case & Evidence Events**: {len(inv_tl)} | **System Processing Events**: {len(sys_tl)} *(Persisted DB timestamps only)*",
        ]
    )
    for ev in inv_tl:
        lines.append(f"- `[Case/Evidence]` {ev['timestamp']} — **{ev['event_type']}** ({ev['source']}): {ev['description']}")
    for ev in sys_tl:
        lines.append(f"- `[Processing]` {ev['timestamp']} — **{ev['event_type']}** ({ev['source']}): {ev['description']}")

    lines.extend(
        [
            "",
            "## 6. Officer & Legal Counsel Verification Checklist (No Automated Legal Action)",
        ]
    )
    for chk in checklist:
        lines.append(f"- **[ ] {chk['check_id']} ({chk['area']})**: {chk['review_item']} *({chk['legal_applicability']})*")

    markdown_text = "\n".join(lines) if state.get("include_markdown", True) else ""
    return overall_class, report_title, structured, markdown_text
