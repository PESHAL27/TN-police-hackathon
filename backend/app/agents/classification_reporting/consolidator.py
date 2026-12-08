import hashlib
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def _resolve_artifact_path(storage_path: Optional[str]) -> Optional[Path]:
    if not storage_path or not str(storage_path).strip():
        return None
    p = Path(str(storage_path).strip())
    if p.is_file():
        return p
    if not p.is_absolute():
        backend_rel = Path(__file__).resolve().parents[3] / p
        if backend_rel.is_file():
            return backend_rel
    return p


def _inspect_evidence_artifact(ev: Dict[str, Any]) -> Dict[str, Any]:
    """
    Inspect persisted InvestigationEvidence bytes and SHA-256 without fabricating
    or overwriting evidence. Never treats a SHA-256 digest as proof of authenticity.
    """
    recorded_hash = (ev.get("sha256_hash") or "").strip().lower()
    raw_storage_path = ev.get("storage_path")
    resolved_path = _resolve_artifact_path(raw_storage_path)
    file_exists = bool(resolved_path and resolved_path.is_file())
    actual_size_bytes: Optional[int] = None
    actual_sha256: Optional[str] = None

    if file_exists and resolved_path is not None:
        raw_bytes = resolved_path.read_bytes()
        actual_size_bytes = len(raw_bytes)
        actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    is_empty_digest = recorded_hash == EMPTY_SHA256
    is_zero_bytes = actual_size_bytes == 0

    if is_empty_digest or is_zero_bytes:
        storage_status = (
            "empty_file_on_disk"
            if file_exists
            else ("missing_storage_path" if not raw_storage_path else "file_missing_on_disk")
        )
        return {
            "is_empty_artifact": True,
            "requires_reupload": True,
            "artifact_integrity_status": "empty_artifact_reupload_required",
            "storage_file_status": storage_status,
            "recorded_sha256": recorded_hash,
            "actual_sha256": actual_sha256,
            "actual_size_bytes": actual_size_bytes if actual_size_bytes is not None else 0,
            "verification_label": "Empty Artifact (0-Byte SHA-256 / No Content — Re-upload Required)",
            "description_note": (
                f"Recorded SHA-256 ({recorded_hash[:16]}...) matches the SHA-256 digest of 0 bytes "
                f"(or stored file is 0 bytes); storage status is '{storage_status}'. "
                "Artifact contains no evidentiary content and requires re-upload."
            ),
        }

    if file_exists and actual_sha256 is not None:
        if recorded_hash and actual_sha256 != recorded_hash:
            return {
                "is_empty_artifact": False,
                "requires_reupload": True,
                "artifact_integrity_status": "sha256_integrity_mismatch",
                "storage_file_status": "hash_mismatch_on_disk",
                "recorded_sha256": recorded_hash,
                "actual_sha256": actual_sha256,
                "actual_size_bytes": actual_size_bytes,
                "verification_label": "Integrity Mismatch (Stored Bytes Differ From Recorded SHA-256)",
                "description_note": (
                    f"Stored file ({actual_size_bytes} bytes) computed SHA-256 {actual_sha256[:16]}... "
                    f"does not match recorded digest {recorded_hash[:16]}.... Re-upload or custody review required."
                ),
            }
        return {
            "is_empty_artifact": False,
            "requires_reupload": False,
            "artifact_integrity_status": "sha256_non_empty_bytes_verified",
            "storage_file_status": "stored_file_verified",
            "recorded_sha256": recorded_hash,
            "actual_sha256": actual_sha256,
            "actual_size_bytes": actual_size_bytes,
            "verification_label": f"Non-Empty Artifact Byte Integrity Verified ({actual_size_bytes} bytes; Content Unverified)",
            "description_note": (
                f"Stored file verified at {actual_size_bytes} bytes matching SHA-256 {actual_sha256[:16]}.... "
                "Digest establishes storage integrity only; factual authenticity remains unverified."
            ),
        }

    if raw_storage_path:
        return {
            "is_empty_artifact": False,
            "requires_reupload": True,
            "artifact_integrity_status": "sha256_recorded_file_missing",
            "storage_file_status": "file_missing_on_disk",
            "recorded_sha256": recorded_hash,
            "actual_sha256": None,
            "actual_size_bytes": None,
            "verification_label": "Recorded Hash Present, Stored File Missing on Disk (Re-upload Required)",
            "description_note": (
                f"Recorded SHA-256 {recorded_hash[:16]}... references missing file path '{raw_storage_path}'. "
                "Stored bytes could not be verified; artifact requires re-upload or storage restoration."
            ),
        }

    return {
        "is_empty_artifact": False,
        "requires_reupload": False,
        "artifact_integrity_status": "sha256_hash_recorded_file_not_present",
        "storage_file_status": "metadata_only_no_storage_path",
        "recorded_sha256": recorded_hash,
        "actual_sha256": None,
        "actual_size_bytes": None,
        "verification_label": "Metadata Hash Recorded Without Linked File Path (Content & File Presence Unverified)",
        "description_note": (
            f"SHA-256 digest {recorded_hash[:16]}... is recorded without a linked storage_path on disk. "
            "Digest establishes integrity claim only; stored bytes and factual authenticity remain unverified."
        ),
    }


def gather_raw_specialist_findings(state: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Collect structured observations/findings across all four specialist agents and local
    InvestigationEvidence artifacts without altering or re-interpreting their original fields.
    """
    items: List[Dict[str, Any]] = []

    # 1. Complaint Intelligence Agent outputs (Agent 1 / agent-2)
    comp_by_id = {c["id"]: c for c in (state.get("complaints_snapshot") or [])}
    for ci in state.get("complaint_analyses_snapshot") or []:
        comp = comp_by_id.get(ci.get("complaint_id"))
        ccode = comp["complaint_code"] if comp else None
        case_code = comp.get("case_code") if comp else None
        items.append(
            {
                "source_agent": "Complaint Intelligence",
                "source_finding_id": ci["analysis_code"],
                "source_analysis_code": ci["analysis_code"],
                "finding_type": f"Complaint Classification ({ci['predicted_category']})",
                "title": f"{ccode or 'Complaint'}: Preliminary Category '{ci['predicted_category']}' ({ci.get('rule_strength_label', 'Unmatched')})",
                "description": ci.get("classification_explanation") or ci.get("intelligence_summary") or "",
                "detection_method": ci.get("classification_method") or "deterministic_rule_based",
                "rule_match_strength": ci.get("rule_match_strength"),
                "is_calibrated_confidence": bool(ci.get("is_calibrated_confidence", False)),
                "verification_status": "Unverified — Deterministic Rule Match (Uncalibrated)",
                "preliminary_risk_level": ci.get("preliminary_risk_level") or "Low",
                "risk_score": int(ci.get("preliminary_risk_score") or 0),
                "related_complaints": [ccode] if ccode else [],
                "related_cases": [case_code] if case_code else [],
                "dedup_key": f"ci_class:{ccode or ci['analysis_code']}:{ci['predicted_category'].lower()}",
                "masked_indicators": [],
                "supporting_evidence": list(ci.get("classification_evidence") or []),
                "recommended_action": "Review complaint narrative against deterministic category classification.",
                "is_demo_record": False,
                "artifact_integrity_status": None,
                "created_at": ci.get("created_at"),
            }
        )

    # 2. Threat Intelligence Findings (Agent 2 / agent-3)
    for tf in state.get("threat_findings_snapshot") or []:
        rel_inds = tf.get("related_indicators") or []
        norm_hash = rel_inds[0].get("normalized_hash") if rel_inds else ""
        masked_vals = sorted(
            {str(r.get("masked_value") or "") for r in rel_inds if r.get("masked_value")}
        )
        dedup_key = (
            f"exact_ind:{rel_inds[0].get('indicator_type')}:{norm_hash}"
            if norm_hash
            else f"threat_find:{tf.get('finding_id')}:{tf.get('title', '').lower()}"
        )
        items.append(
            {
                "source_agent": "Threat Intelligence",
                "source_finding_id": tf["finding_id"],
                "source_analysis_code": tf.get("analysis_code") or "",
                "finding_type": tf["finding_type"],
                "title": tf["title"],
                "description": tf["description"],
                "detection_method": tf["detection_method"],
                "rule_match_strength": None,
                "is_calibrated_confidence": False,
                "verification_status": tf["verification_status"],
                "preliminary_risk_level": tf["preliminary_risk_level"],
                "risk_score": int(tf.get("risk_score") or 0),
                "related_complaints": list(tf.get("related_complaints") or []),
                "related_cases": list(tf.get("related_cases") or []),
                "dedup_key": dedup_key,
                "masked_indicators": masked_vals,
                "supporting_evidence": list(tf.get("supporting_evidence") or []),
                "recommended_action": tf.get("recommended_action") or "",
                "is_demo_record": "demo" in (tf.get("verification_status") or "").lower(),
                "artifact_integrity_status": None,
                "created_at": tf.get("created_at"),
            }
        )

    # 3. Website Investigation Findings (Agent 3 / agent-4)
    for wf in state.get("website_findings_snapshot") or []:
        etype = wf.get("evidence_type") or ""
        dom = wf.get("domain") or ""
        clean_dom = dom.replace("[.]", ".").strip().lower()
        dom_hash = hashlib.sha256(f"Domain::{clean_dom}".encode("utf-8")).hexdigest() if clean_dom else ""
        dedup_key = (
            f"exact_ind:Domain:{dom_hash}"
            if (etype == "observed_correlation" and dom_hash)
            else f"web:{etype}:{dom.lower()}:{wf.get('finding_id')}"
        )
        items.append(
            {
                "source_agent": "Website Investigation",
                "source_finding_id": wf["finding_id"],
                "source_analysis_code": wf.get("analysis_code") or "",
                "finding_type": wf["finding_type"],
                "title": wf["title"],
                "description": wf["description"],
                "detection_method": wf["detection_method"],
                "rule_match_strength": None,
                "is_calibrated_confidence": False,
                "verification_status": wf["verification_status"],
                "preliminary_risk_level": wf["preliminary_risk_level"],
                "risk_score": int(wf.get("risk_score") or 0),
                "related_complaints": list(wf.get("related_complaints") or []),
                "related_cases": list(wf.get("related_cases") or []),
                "dedup_key": dedup_key,
                "masked_indicators": [dom] if dom else [],
                "supporting_evidence": list(wf.get("supporting_evidence") or []),
                "recommended_action": wf.get("recommended_action") or "",
                "is_demo_record": etype == "demo_reference" or "demo" in (wf.get("verification_status") or "").lower(),
                "artifact_integrity_status": None,
                "created_at": wf.get("created_at"),
            }
        )

    # 4. Payment Intelligence Findings (Agent 4 / agent-5)
    for pf in state.get("payment_findings_snapshot") or []:
        etype = pf.get("evidence_type") or ""
        rel_inds = pf.get("related_indicators") or []
        norm_hash = rel_inds[0].get("normalized_hash") if rel_inds else ""
        masked = pf.get("masked_identifier") or ""
        dedup_key = (
            f"exact_ind:{pf.get('identifier_type')}:{norm_hash}"
            if (etype == "exact_payment_correlation" and norm_hash)
            else f"pay:{etype}:{masked.lower()}:{pf.get('finding_id')}"
        )
        items.append(
            {
                "source_agent": "Payment Intelligence & Risk",
                "source_finding_id": pf["finding_id"],
                "source_analysis_code": pf.get("analysis_code") or "",
                "finding_type": pf["finding_type"],
                "title": pf["title"],
                "description": pf["description"],
                "detection_method": pf["detection_method"],
                "rule_match_strength": None,
                "is_calibrated_confidence": False,
                "verification_status": pf["verification_status"],
                "preliminary_risk_level": pf["preliminary_risk_level"],
                "risk_score": int(pf.get("risk_score") or 0),
                "related_complaints": list(pf.get("related_complaints") or []),
                "related_cases": list(pf.get("related_cases") or []),
                "dedup_key": dedup_key,
                "masked_indicators": [masked] if masked else [],
                "supporting_evidence": list(pf.get("supporting_evidence") or []),
                "recommended_action": pf.get("recommended_action") or "",
                "is_demo_record": etype == "demo_reference" or "demo" in (pf.get("verification_status") or "").lower(),
                "artifact_integrity_status": None,
                "created_at": pf.get("created_at"),
            }
        )

    # 5. Stored InvestigationEvidence artifacts (Integrity via SHA-256 ONLY — NEVER factual confirmation!)
    for ev in state.get("evidence_records_snapshot") or []:
        is_demo = "sample" in (ev.get("collected_by") or "").lower() or "sample" in (ev.get("artifact_name") or "").lower()
        inspect_meta = _inspect_evidence_artifact(ev)
        items.append(
            {
                "source_agent": "Stored Evidence Repository",
                "source_finding_id": ev["evidence_code"],
                "source_analysis_code": ev.get("case_code") or "",
                "finding_type": f"Stored Artifact ({ev.get('artifact_type', 'Artifact')})",
                "title": (
                    f"Artifact {ev['evidence_code']}: {ev['artifact_name']}"
                    + (" [EMPTY ARTIFACT — RE-UPLOAD REQUIRED]" if inspect_meta["is_empty_artifact"] else "")
                ),
                "description": f"Artifact '{ev['artifact_name']}' — {inspect_meta['description_note']}",
                "detection_method": "sha256_artifact_integrity_check",
                "rule_match_strength": None,
                "is_calibrated_confidence": False,
                "verification_status": inspect_meta["verification_label"],
                "preliminary_risk_level": "Low",
                "risk_score": 0,
                "related_complaints": [],
                "related_cases": [ev["case_code"]] if ev.get("case_code") else [],
                "dedup_key": f"artifact:{ev['evidence_code']}",
                "masked_indicators": [f"sha256:{ev['sha256_hash'][:16]}..."],
                "supporting_evidence": [
                    f"Collected by: {ev.get('collected_by')}",
                    f"Recorded SHA-256 Hash: {ev['sha256_hash']}",
                    f"Storage Status: {inspect_meta['storage_file_status']}",
                    f"Observed Size (bytes): {inspect_meta['actual_size_bytes'] if inspect_meta['actual_size_bytes'] is not None else 'Unavailable (no file)'}",
                    f"Re-upload Required: {inspect_meta['requires_reupload']}",
                ],
                "recommended_action": (
                    "Re-upload complete non-empty artifact file and record updated SHA-256 chain-of-custody."
                    if inspect_meta["requires_reupload"]
                    else "Verify artifact chain-of-custody and factual contents before evidentiary reliance."
                ),
                "is_demo_record": is_demo,
                "artifact_integrity_status": inspect_meta["artifact_integrity_status"],
                "artifact_metadata": inspect_meta,
                "created_at": ev.get("collected_at"),
            }
        )

    return items


def consolidate_specialist_findings(
    raw_items: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Consolidate duplicate evidence citations (e.g. Threat Intelligence & Payment Intelligence
    both correlating the exact same UPI hash) while preserving EVERY specialist's provenance,
    finding ID, analysis code, detection method, and any differing risk ratings/labels.
    """
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for item in raw_items:
        groups[item["dedup_key"]].append(item)

    consolidated: List[Dict[str, Any]] = []
    merged_count = 0

    for seq, (dedup_key, entries) in enumerate(groups.items(), start=1):
        if len(entries) > 1:
            merged_count += len(entries) - 1

        primary = entries[0]
        provenance_chain = [
            {
                "source_agent": e["source_agent"],
                "source_finding_id": e["source_finding_id"],
                "source_analysis_code": e["source_analysis_code"],
                "finding_type": e["finding_type"],
                "detection_method": e["detection_method"],
                "preliminary_risk_level": e["preliminary_risk_level"],
                "risk_score": e["risk_score"],
                "verification_status": e["verification_status"],
                "rule_match_strength": e.get("rule_match_strength"),
                "is_calibrated_confidence": bool(e.get("is_calibrated_confidence", False)),
            }
            for e in entries
        ]

        distinct_agents = []
        for e in entries:
            if e["source_agent"] not in distinct_agents:
                distinct_agents.append(e["source_agent"])

        # Preserve specialist differences instead of discarding them when risk levels, types,
        # detection methods, or verification statuses diverge
        risk_levels = sorted({e["preliminary_risk_level"] for e in entries})
        finding_types = []
        for e in entries:
            if e["finding_type"] not in finding_types:
                finding_types.append(e["finding_type"])
        det_methods = sorted({e["detection_method"] for e in entries})
        ver_statuses = sorted({e["verification_status"] for e in entries})

        specialist_differences = None
        if (
            len(risk_levels) > 1
            or len(finding_types) > 1
            or len(det_methods) > 1
            or len(ver_statuses) > 1
        ):
            specialist_differences = {
                "has_divergence": True,
                "risk_levels_reported": {e["source_agent"]: e["preliminary_risk_level"] for e in entries},
                "finding_types_reported": {e["source_agent"]: e["finding_type"] for e in entries},
                "scores_reported": {e["source_agent"]: e["risk_score"] for e in entries},
                "detection_methods_reported": {e["source_agent"]: e["detection_method"] for e in entries},
                "verification_statuses_reported": {e["source_agent"]: e["verification_status"] for e in entries},
                "note": "Distinct specialist assessments preserved without overwriting differing conclusions.",
            }

        rel_complaints = sorted({c for e in entries for c in (e.get("related_complaints") or [])})
        rel_cases = sorted({k for e in entries for k in (e.get("related_cases") or [])})
        masked_inds = []
        for e in entries:
            for m in e.get("masked_indicators") or []:
                if m not in masked_inds:
                    masked_inds.append(m)

        support_ev = []
        for e in entries:
            for s in e.get("supporting_evidence") or []:
                if s not in support_ev:
                    support_ev.append(s)

        actions = []
        for e in entries:
            act = e.get("recommended_action")
            if act and act not in actions:
                actions.append(act)

        consolidated.append(
            {
                "item_code": f"CCF-{seq:03d}",
                "dedup_key": dedup_key,
                "source_agent": ", ".join(distinct_agents),
                "source_agents": distinct_agents,
                "source_finding_ids": [e["source_finding_id"] for e in entries],
                "source_analysis_codes": sorted({e["source_analysis_code"] for e in entries if e.get("source_analysis_code")}),
                "finding_types": finding_types,
                "primary_finding_type": finding_types[0],
                "title": primary["title"],
                "description": primary["description"],
                "detection_methods": sorted({e["detection_method"] for e in entries}),
                "verification_status": primary["verification_status"],
                "preliminary_risk_level": primary["preliminary_risk_level"],
                "max_specialist_risk_score": max(e["risk_score"] for e in entries),
                "related_complaints": rel_complaints,
                "related_cases": rel_cases,
                "masked_indicators": masked_inds,
                "supporting_evidence": support_ev,
                "recommended_actions": actions,
                "is_demo_record": all(bool(e.get("is_demo_record")) for e in entries),
                "artifact_integrity_status": primary.get("artifact_integrity_status"),
                "artifact_metadata": primary.get("artifact_metadata"),
                "specialist_differences": specialist_differences,
                "provenance_chain": provenance_chain,
            }
        )

    return consolidated, merged_count
