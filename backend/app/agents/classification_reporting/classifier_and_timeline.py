import re
from collections import defaultdict
from typing import Any, Dict, List, Tuple


def _normalize_category_token(cat: str) -> str:
    """
    Canonical category normalization mapping intake synonym labels (e.g. 'Loan App Scams',
    'Crypto Scam') to specialist category nomenclature ('Loan App Fraud', 'Cryptocurrency Fraud')
    without altering or overwriting persisted complaint records.
    """
    tokens = re.sub(r"[^a-z0-9]+", " ", (cat or "").strip().lower()).split()
    mapped: List[str] = []
    for tok in tokens:
        if tok in {"scam", "scams", "frauds"}:
            tok = "fraud"
        elif tok == "crypto":
            tok = "cryptocurrency"
        mapped.append(tok)
    return " ".join(mapped)


def _are_categories_semantically_equivalent(rep_cat: str, pred_cat: str) -> bool:
    norm_rep = _normalize_category_token(rep_cat)
    norm_pred = _normalize_category_token(pred_cat)
    if not norm_rep or not norm_pred:
        return False
    if norm_rep == norm_pred:
        return True
    equivalent_pairs = {
        frozenset({"other", "other unclassified"}),
        frozenset({"online fraud", "online shopping fraud"}),
        frozenset({"cyber bullying", "cyberbullying harassment"}),
    }
    return frozenset({norm_rep, norm_pred}) in equivalent_pairs


def classify_evidence_tiers(
    consolidated_items: List[Dict[str, Any]],
    state: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], Dict[str, int], Dict[str, List[Dict[str, Any]]]]:
    """
    Classify consolidated items into transparent non-escalating verification tiers and produce
    a 5-state availability matrix: verified, present_but_unverified, unavailable, missing, skipped.

    Safety rules:
    - Never promotes an unverified finding or exact normalized hash match to 'confirmed_observation'.
    - SHA-256 hashes establish stored byte integrity only, NEVER factual accuracy or confirmation.
    - Deterministic rule strengths remain labeled as uncalibrated heuristics, not calibrated confidence.
    """
    tier_counts = {
        "confirmed_observation": 0,
        "exact_identifier_match": 0,
        "heuristic_signal": 0,
        "unverified_or_demo_intelligence": 0,
    }

    present_unverified: List[Dict[str, Any]] = []
    classified: List[Dict[str, Any]] = []

    for item in consolidated_items:
        methods = set(item.get("detection_methods") or [])
        is_demo = bool(item.get("is_demo_record"))
        integrity = item.get("artifact_integrity_status")

        if integrity:
            # SHA-256 verifies artifact bytes, NOT factual accuracy -> stays in unverified content tier!
            tier = "unverified_or_demo_intelligence"
            if integrity == "empty_artifact_reupload_required":
                conf_label = "Empty Artifact (0-Byte Digest — Re-upload Required)"
                factual_status = "empty_artifact_no_content"
            elif integrity == "sha256_integrity_mismatch":
                conf_label = "SHA-256 Integrity Mismatch — Custodial Review Required"
                factual_status = "artifact_integrity_mismatch"
            elif integrity == "sha256_recorded_file_missing":
                conf_label = "Artifact File Missing on Disk — Re-upload Required"
                factual_status = "artifact_file_missing"
            elif integrity == "sha256_non_empty_bytes_verified":
                conf_label = "Byte Integrity Verified (SHA-256 Non-Empty); Content Unverified"
                factual_status = "present_but_unverified_artifact"
            else:
                conf_label = "Metadata Digest Recorded (File Unlinked); Content Unverified"
                factual_status = "present_but_unverified_artifact"
        elif is_demo:
            tier = "unverified_or_demo_intelligence"
            conf_label = "Demo Reference Only (Excluded)"
            factual_status = "demo_reference_only"
        elif any(
            m in methods
            for m in {
                "deterministic_exact_correlation",
                "deterministic_multi_indicator_correlation",
                "deterministic_canonical_domain_correlation",
                "deterministic_exact_payment_correlation",
            }
        ):
            tier = "exact_identifier_match"
            conf_label = "Exact Canonical Hash Match (Uncorroborated Externally)"
            factual_status = "present_but_unverified_external"
        elif any(
            m in methods
            for m in {
                "deterministic_rule_based",
                "deterministic_url_pattern_analysis",
                "deterministic_pattern_similarity",
                "deterministic_heuristic_payment_similarity",
            }
        ):
            tier = "heuristic_signal"
            conf_label = "Uncalibrated Deterministic Heuristic"
            factual_status = "heuristic_indicator_only"
        else:
            tier = "unverified_or_demo_intelligence"
            conf_label = "Unverified Preliminary Observation"
            factual_status = "present_but_unverified"

        tier_counts[tier] += 1
        enriched = {
            **item,
            "evidence_tier": tier,
            "confidence_label": conf_label,
            "factual_verification_status": factual_status,
            "integrity_vs_authenticity_note": (
                (
                    "Artifact has 0-byte digest / empty content and requires re-upload; no factual payload exists."
                    if integrity == "empty_artifact_reupload_required"
                    else (
                        "Stored bytes failed SHA-256 match; artifact requires integrity review/re-upload."
                        if integrity == "sha256_integrity_mismatch"
                        else "SHA-256 hash confirms artifact storage integrity only; factual authenticity remains unverified."
                    )
                )
                if integrity
                else None
            ),
        }
        classified.append(enriched)
        present_unverified.append(
            {
                "item_code": enriched["item_code"],
                "title": enriched["title"],
                "tier": tier,
                "factual_status": factual_status,
                "source_agents": enriched["source_agents"],
            }
        )

    # Build 5-state availability matrix distinguishing unavailable external feeds vs skipped agents vs missing info
    ran_ci = len(state.get("complaint_analyses_snapshot") or []) > 0
    ran_ti = len(state.get("threat_analyses_snapshot") or []) > 0
    ran_wi = len(state.get("website_analyses_snapshot") or []) > 0
    ran_pi = len(state.get("payment_analyses_snapshot") or []) > 0

    skipped_list: List[Dict[str, Any]] = []
    for name, ran in [
        ("Complaint Intelligence", ran_ci),
        ("Threat Intelligence", ran_ti),
        ("Website Investigation", ran_wi),
        ("Payment Intelligence & Risk", ran_pi),
    ]:
        if not ran:
            skipped_list.append(
                {
                    "component": name,
                    "status": "skipped_or_not_run",
                    "detail": f"No persisted {name} analysis found for this scope.",
                }
            )

    unavailable_external = [
        {"integration": "External Threat Feeds / Blacklists", "status": "unavailable", "detail": "Not connected; not a negative finding."},
        {"integration": "Passive DNS / WHOIS / Certificate Transparency", "status": "unavailable", "detail": "Not connected; domain ownership unverified."},
        {"integration": "NPCI UPI / Bank Nodal KYC / Payment Gateway Logs", "status": "unavailable", "detail": "Not connected; account ownership and inflows unverified."},
        {"integration": "LLM Narrative Synthesis (OpenRouter)", "status": "unavailable", "detail": "LLM_ENABLED=false; deterministic reporting active."},
    ]

    missing_items_summary = []
    for ci in state.get("complaint_analyses_snapshot") or []:
        for miss in ci.get("missing_information") or []:
            missing_items_summary.append({"complaint_id": ci.get("complaint_id"), "detail": miss})

    availability_matrix = {
        "verified": [],  # Explicitly empty while authoritative external/forensic verification is unavailable
        "present_but_unverified": present_unverified,
        "unavailable": unavailable_external,
        "missing": missing_items_summary,
        "skipped": skipped_list,
    }
    return classified, tier_counts, availability_matrix


def detect_contradictions_and_gaps(
    state: Dict[str, Any],
    classified_findings: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    """
    Identify substantive contradictions vs non-conflicting category normalization differences,
    missing/empty artifact gaps, masked-value gaps, and unresolved investigative questions.
    """
    contradictions: List[Dict[str, Any]] = []
    category_normalization_differences: List[Dict[str, Any]] = []
    missing_evidence: List[Dict[str, Any]] = []
    unresolved_questions: List[str] = []

    complaints = state.get("complaints_snapshot") or []
    comp_by_id = {c["id"]: c for c in complaints}
    ci_list = state.get("complaint_analyses_snapshot") or []

    # 1. Check Complaint intake category vs Complaint Intelligence predicted_category
    for ci in ci_list:
        comp = comp_by_id.get(ci.get("complaint_id"))
        if comp:
            rep_cat = (comp.get("category") or "").strip()
            pred_cat = (ci.get("predicted_category") or "").strip()
            if rep_cat and pred_cat and rep_cat.lower() != pred_cat.lower() and pred_cat != "Unclassified / Other":
                if _are_categories_semantically_equivalent(rep_cat, pred_cat):
                    category_normalization_differences.append(
                        {
                            "normalization_id": f"NORM-CAT-{comp['complaint_code']}",
                            "type": "category_normalization_difference",
                            "complaint_code": comp["complaint_code"],
                            "reported_value": rep_cat,
                            "specialist_value": pred_cat,
                            "canonical_group": _normalize_category_token(pred_cat),
                            "detail": (
                                f"Complaint {comp['complaint_code']} intake label '{rep_cat}' and specialist "
                                f"taxonomy label '{pred_cat}' are semantically equivalent; recorded as a "
                                "normalization difference while preserving the original complaint category."
                            ),
                        }
                    )
                else:
                    contradictions.append(
                        {
                            "contradiction_id": f"CTR-CAT-{comp['complaint_code']}",
                            "type": "category_classification_mismatch",
                            "complaint_code": comp["complaint_code"],
                            "reported_value": rep_cat,
                            "specialist_value": pred_cat,
                            "detail": (
                                f"Complaint {comp['complaint_code']} was filed under '{rep_cat}', whereas "
                                f"Complaint Intelligence rules matched distinct category '{pred_cat}' ({ci.get('rule_strength_label')})."
                            ),
                        }
                    )
        for m in ci.get("missing_information") or []:
            missing_evidence.append(
                {
                    "gap_type": "complaint_missing_field",
                    "source_agent": "Complaint Intelligence",
                    "complaint_code": comp["complaint_code"] if comp else None,
                    "detail": m,
                }
            )

    # 2. Check cross-specialist severity divergence inside consolidated items
    for item in classified_findings:
        diff = item.get("specialist_differences")
        if diff and diff.get("has_divergence"):
            lvls = set((diff.get("risk_levels_reported") or {}).values())
            if len(lvls) > 1:
                contradictions.append(
                    {
                        "contradiction_id": f"CTR-RISK-{item['item_code']}",
                        "type": "specialist_risk_level_divergence",
                        "item_code": item["item_code"],
                        "detail": (
                            f"Specialists assigned differing preliminary risk levels for '{item['title']}': "
                            f"{diff['risk_levels_reported']}."
                        ),
                    }
                )

    # 2b. Stored artifact integrity / empty artifact / missing file / hash mismatch inspection
    has_empty_or_missing_artifact = False
    has_verified_or_metadata_artifact = False
    for item in classified_findings:
        astatus = item.get("artifact_integrity_status")
        if not astatus:
            continue
        ev_id = (item.get("source_finding_ids") or ["ARTIFACT"])[0]
        if astatus == "empty_artifact_reupload_required":
            has_empty_or_missing_artifact = True
            missing_evidence.append(
                {
                    "gap_type": "empty_evidence_artifact",
                    "source_agent": "Stored Evidence Repository",
                    "complaint_code": None,
                    "evidence_code": ev_id,
                    "detail": (
                        f"Artifact {ev_id} has a 0-byte SHA-256 digest (e3b0c442...) / 0-byte content and contains "
                        "no usable evidentiary payload; re-upload is required."
                    ),
                }
            )
        elif astatus == "sha256_recorded_file_missing":
            has_empty_or_missing_artifact = True
            missing_evidence.append(
                {
                    "gap_type": "missing_evidence_file",
                    "source_agent": "Stored Evidence Repository",
                    "complaint_code": None,
                    "evidence_code": ev_id,
                    "detail": (
                        f"Artifact {ev_id} references a storage path that does not exist on disk; "
                        "re-upload or restore stored file before evidentiary review."
                    ),
                }
            )
        elif astatus == "sha256_integrity_mismatch":
            has_empty_or_missing_artifact = True
            contradictions.append(
                {
                    "contradiction_id": f"CTR-EVD-{ev_id}",
                    "type": "artifact_sha256_mismatch",
                    "evidence_code": ev_id,
                    "detail": f"Stored file bytes for {ev_id} do not match the recorded SHA-256 digest.",
                }
            )
            missing_evidence.append(
                {
                    "gap_type": "corrupted_evidence_artifact",
                    "source_agent": "Stored Evidence Repository",
                    "complaint_code": None,
                    "evidence_code": ev_id,
                    "detail": f"Artifact {ev_id} failed SHA-256 verification against stored bytes; re-acquire original artifact.",
                }
            )
        else:
            has_verified_or_metadata_artifact = True

    # 3. Masked-only payment / threat indicators blocking exact matching
    for pa in state.get("payment_analyses_snapshot") or []:
        for norm in pa.get("normalized_payments") or []:
            if norm.get("is_masked") and not norm.get("correlation_eligible"):
                missing_evidence.append(
                    {
                        "gap_type": "masked_payment_identifier",
                        "source_agent": "Payment Intelligence & Risk",
                        "complaint_code": norm.get("complaint_code"),
                        "detail": (
                            f"Masked {norm['identifier_type']} ({norm['masked_value']}) lacks complete canonical "
                            "value or ingestion hash; cannot confirm cross-complaint payment linkage."
                        ),
                    }
                )

    for ta in state.get("threat_analyses_snapshot") or []:
        for norm in ta.get("normalized_indicators") or []:
            if norm.get("is_masked") and not norm.get("correlation_eligible"):
                missing_evidence.append(
                    {
                        "gap_type": "masked_threat_indicator",
                        "source_agent": "Threat Intelligence",
                        "complaint_code": norm.get("complaint_code"),
                        "detail": (
                            f"Masked {norm['indicator_type']} ({norm['masked_value']}) is insufficient for exact matching."
                        ),
                    }
                )

    # 4. Specialist coverage gaps
    if not (state.get("website_analyses_snapshot") or []):
        missing_evidence.append(
            {
                "gap_type": "specialist_not_executed",
                "source_agent": "Website Investigation",
                "complaint_code": None,
                "detail": "Website Investigation Agent analysis has not been run yet for this scope.",
            }
        )
    if not (state.get("payment_analyses_snapshot") or []):
        missing_evidence.append(
            {
                "gap_type": "specialist_not_executed",
                "source_agent": "Payment Intelligence & Risk",
                "complaint_code": None,
                "detail": "Payment Intelligence & Risk Agent analysis has not been run yet for this scope.",
            }
        )

    # 5. Unresolved investigative questions
    if any(i["evidence_tier"] == "exact_identifier_match" for i in classified_findings):
        unresolved_questions.append(
            "Have correlated payment handles, accounts, or domains been verified via authorized bank/NPCI CrPC 91 or registrar WHOIS?"
        )
    if has_empty_or_missing_artifact:
        unresolved_questions.append(
            "Re-upload empty/missing evidence artifact(s) with complete non-empty file bytes and verify SHA-256 chain-of-custody."
        )
    if has_verified_or_metadata_artifact:
        unresolved_questions.append(
            "Have stored artifacts (SHA-256 integrity recorded/verified) been authenticated for origin and factual content?"
        )
    if contradictions:
        unresolved_questions.append(
            "Reconcile category or preliminary risk-level contradictions noted between intake filing and specialist outputs."
        )
    unresolved_questions.append(
        "External reputation, DNS/WHOIS, and bank ledger feeds remain offline; complete manual/out-of-band verification prior to legal action."
    )

    return contradictions, category_normalization_differences, missing_evidence, unresolved_questions


def build_unified_timeline(
    state: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], Dict[str, List[Dict[str, Any]]]]:
    """
    Construct chronological timelines strictly from persisted DB timestamps:
    - investigation_evidence_timeline: complaints, cases, evidence collection timestamps.
    - system_processing_timeline: specialist & Classification & Reporting completion timestamps.
    Never invents missing incident dates, phishing deployment times, or bank transfer times.
    """
    events: List[Dict[str, Any]] = []

    for c in state.get("complaints_snapshot") or []:
        if c.get("created_at"):
            events.append(
                {
                    "timestamp": c["created_at"],
                    "timestamp_source": "complaints.created_at",
                    "timeline_category": "case_evidence",
                    "event_type": "Complaint Recorded",
                    "source": c["complaint_code"],
                    "description": (
                        f"Complaint {c['complaint_code']} ({c['category']}, {c['district']}) recorded "
                        f"with reported loss INR {float(c.get('loss_amount_inr') or 0.0):,.2f}."
                    ),
                }
            )

    for k in state.get("cases_snapshot") or []:
        if k.get("created_at"):
            events.append(
                {
                    "timestamp": k["created_at"],
                    "timestamp_source": "investigation_cases.created_at",
                    "timeline_category": "case_evidence",
                    "event_type": "Investigation Case Opened",
                    "source": k["case_code"],
                    "description": f"Case {k['case_code']} created for {k['district']} ({k['category']}).",
                }
            )

    for ev in state.get("evidence_records_snapshot") or []:
        if ev.get("collected_at"):
            events.append(
                {
                    "timestamp": ev["collected_at"],
                    "timestamp_source": "investigation_evidence.collected_at",
                    "timeline_category": "case_evidence",
                    "event_type": "Evidence Artifact Logged",
                    "source": ev["evidence_code"],
                    "description": (
                        f"Artifact '{ev['artifact_name']}' logged (SHA-256 recorded; factual content unverified)."
                    ),
                }
            )

    for ci in state.get("complaint_analyses_snapshot") or []:
        if ci.get("created_at"):
            events.append(
                {
                    "timestamp": ci["created_at"],
                    "timestamp_source": "complaint_analysis_results.created_at",
                    "timeline_category": "system_processing",
                    "event_type": "Complaint Intelligence Completed",
                    "source": ci["analysis_code"],
                    "description": (
                        f"Classification: {ci['predicted_category']} "
                        f"({ci.get('rule_strength_label', 'Unmatched')})."
                    ),
                }
            )

    for label, key, tbl in [
        ("Threat Intelligence Completed", "threat_analyses_snapshot", "threat_intelligence_analyses.created_at"),
        ("Website Investigation Completed", "website_analyses_snapshot", "website_investigation_analyses.created_at"),
        ("Payment Intelligence Completed", "payment_analyses_snapshot", "payment_intelligence_analyses.created_at"),
    ]:
        for row in state.get(key) or []:
            if row.get("created_at"):
                events.append(
                    {
                        "timestamp": row["created_at"],
                        "timestamp_source": tbl,
                        "timeline_category": "system_processing",
                        "event_type": label,
                        "source": row["analysis_code"],
                        "description": (
                            f"{label} ({row['analysis_code']}) — Preliminary level: "
                            f"{row.get('preliminary_risk_level', 'Low')}."
                        ),
                    }
                )

    if state.get("report_generated_at"):
        rep_source = state.get("pending_report_code") or "Classification & Reporting"
        events.append(
            {
                "timestamp": state["report_generated_at"],
                "timestamp_source": "classification_report_analyses.created_at",
                "timeline_category": "system_processing",
                "event_type": "Classification & Reporting Completed",
                "source": rep_source,
                "description": (
                    f"Consolidated dossier {rep_source} compiled deterministically across available specialist outputs."
                ),
            }
        )

    events.sort(key=lambda e: str(e.get("timestamp") or ""))
    separated = {
        "investigation_evidence_timeline": [e for e in events if e["timeline_category"] == "case_evidence"],
        "system_processing_timeline": [e for e in events if e["timeline_category"] == "system_processing"],
    }
    return events, separated
