from collections import defaultdict
from typing import Any, Dict, List

from app.agents.threat_intelligence.correlator import correlate_normalized_indicators


def correlate_payment_identifiers(
    normalized_payments: List[Dict[str, Any]],
    complaints_snapshot: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Correlate eligible canonical payment identifiers (UPI ID, Bank Account, Transaction ID,
    Payment Link, Crypto Wallet, decoded QR VPA) across 2+ distinct complaints OR across
    complaint(s) and inspected website(s) OR 2+ distinct inspected websites.

    Enforces:
    - Masked values (correlation_eligible=False), demo records (is_demo_record=True), and
      bank-branch/gateway-context-only tokens (is_branch_only=True) are strictly excluded.
    - Cumulative reported losses are summed strictly across deduplicated distinct complaints.
    - Shared indicators never prove common ownership or a common perpetrator.
    """
    eligible = [
        item
        for item in normalized_payments
        if item.get("correlation_eligible")
        and not item.get("is_masked")
        and not item.get("is_branch_only")
        and not item.get("is_demo_record")
        and item.get("normalized_hash")
        and (item.get("complaint_id") is not None or item.get("website_inspection_id") is not None)
    ]
    if not eligible:
        return []

    comp_loss_by_id = {
        c["id"]: float(c.get("loss_amount_inr") or 0.0) for c in complaints_snapshot
    }
    entries_by_key: Dict[tuple, List[Dict[str, Any]]] = defaultdict(list)
    for item in eligible:
        entries_by_key[(item["identifier_type"], item["normalized_hash"])].append(item)

    results: List[Dict[str, Any]] = []
    seen_hashes = set()

    # Reuse Threat Intelligence hash-matching directly for multi-complaint entries
    complaint_only = [i for i in eligible if i.get("complaint_id") is not None]
    ti_adapted = [
        {
            "complaint_id": item["complaint_id"],
            "complaint_code": item["complaint_code"],
            "case_id": item.get("case_id"),
            "case_code": item.get("case_code"),
            "district": item.get("district") or "",
            "category": item.get("category") or "",
            "indicator_type": item["identifier_type"],
            "normalized_hash": item["normalized_hash"],
            "masked_value": item["masked_value"],
            "correlation_eligible": True,
            "is_demo_record": False,
            "indicator_id": item.get("indicator_id"),
            "indicator_code": item.get("indicator_code"),
            "record_origin": item.get("record_origin"),
            "extraction_method": item.get("extraction_method"),
            "provenance_sources": item.get("provenance_sources") or [],
        }
        for item in complaint_only
    ]
    base_corrs = correlate_normalized_indicators(ti_adapted) if ti_adapted else []

    for corr in base_corrs:
        key = (corr["indicator_type"], corr["normalized_hash"])
        seen_hashes.add(key)
        entries = entries_by_key.get(key, [])
        distinct_cids = sorted({e["complaint_id"] for e in entries if e.get("complaint_id")})
        cumulative_loss = round(sum(comp_loss_by_id.get(cid, 0.0) for cid in distinct_cids), 2)
        psp_handles = sorted({e["psp_handle"] for e in entries if e.get("psp_handle")})
        insp_codes = sorted({e["website_inspection_code"] for e in entries if e.get("website_inspection_code")})
        web_domains = sorted(
            {
                (e.get("source_url_defanged") or "").split("/")[2]
                for e in entries
                if e.get("website_inspection_code") and "/" in (e.get("source_url_defanged") or "")
            }
        )

        enriched_prov = []
        for e in entries:
            cid = e.get("complaint_id")
            enriched_prov.append(
                {
                    "complaint_id": cid,
                    "complaint_code": e.get("complaint_code"),
                    "case_code": e.get("case_code"),
                    "website_inspection_code": e.get("website_inspection_code"),
                    "source_url_defanged": e.get("source_url_defanged"),
                    "screenshot_evidence_code": e.get("screenshot_evidence_code"),
                    "evidence_tier": e.get("evidence_tier", "Observed"),
                    "extraction_method": e.get("extraction_method"),
                    "reported_loss_inr": comp_loss_by_id.get(cid, 0.0) if cid else 0.0,
                }
            )

        results.append(
            {
                "correlation_id": f"PCOR-{corr['normalized_hash'][:8].upper()}",
                "identifier_type": corr["indicator_type"],
                "masked_identifier": corr["masked_indicator"],
                "normalized_hash": corr["normalized_hash"],
                "psp_handles": psp_handles,
                "complaint_count": corr["complaint_count"],
                "complaint_ids": corr["complaint_ids"],
                "complaint_codes": corr["complaint_codes"],
                "case_codes": corr["case_codes"],
                "website_inspection_codes": insp_codes,
                "website_domains": web_domains,
                "districts": corr["districts"],
                "cross_district": corr["cross_district"],
                "categories": corr["categories"],
                "cumulative_reported_loss_inr": cumulative_loss,
                "loss_aggregation_disclaimer": (
                    "Cumulative sum of distinct complaint-reported losses only; does not represent "
                    "verified bank transactions, confirmed inflows, or proof of common ownership."
                ),
                "match_method": corr["match_method"],
                "match_strength": corr["match_strength"],
                "verification_status": "Pending Officer Verification — External Bank/NPCI Verification Unavailable",
                "provenance": enriched_prov,
                "evidence_summary": (
                    f"Identical normalized {corr['indicator_type']} ({corr['masked_indicator']}) reported across "
                    f"{corr['complaint_count']} complaint(s) ({', '.join(corr['complaint_codes'])})"
                    + (f" and website inspection(s) ({', '.join(insp_codes)})" if insp_codes else "")
                    + f"; cumulative complaint-reported loss: INR {cumulative_loss:,.2f} (unverified)."
                ),
            }
        )

    # Also detect complaint <-> website OR multi-website correlations not already emitted
    for key, entries in entries_by_key.items():
        if key in seen_hashes:
            continue
        itype, norm_hash = key
        distinct_cids = sorted({e["complaint_id"] for e in entries if e.get("complaint_id")})
        distinct_comp_codes = sorted({e["complaint_code"] for e in entries if e.get("complaint_code")})
        distinct_insp_codes = sorted({e["website_inspection_code"] for e in entries if e.get("website_inspection_code")})
        distinct_web_sources = sorted({e.get("source_url_defanged") for e in entries if e.get("source_url_defanged")})

        # Require overlap across >= 1 complaint AND >= 1 website inspection, OR >= 2 distinct websites
        has_cross_source = (len(distinct_cids) >= 1 and len(distinct_insp_codes) >= 1) or (len(distinct_web_sources) >= 2)
        if not has_cross_source:
            continue

        cumulative_loss = round(sum(comp_loss_by_id.get(cid, 0.0) for cid in distinct_cids), 2)
        case_codes = sorted({e["case_code"] for e in entries if e.get("case_code")})
        districts = sorted({e["district"] for e in entries if e.get("district") and e["district"] != "Website Inspection"})
        psp_handles = sorted({e["psp_handle"] for e in entries if e.get("psp_handle")})
        masked_disp = entries[0]["masked_value"]

        enriched_prov = [
            {
                "complaint_id": e.get("complaint_id"),
                "complaint_code": e.get("complaint_code"),
                "case_code": e.get("case_code"),
                "website_inspection_code": e.get("website_inspection_code"),
                "source_url_defanged": e.get("source_url_defanged"),
                "screenshot_evidence_code": e.get("screenshot_evidence_code"),
                "evidence_tier": e.get("evidence_tier", "Observed"),
                "extraction_method": e.get("extraction_method"),
                "reported_loss_inr": comp_loss_by_id.get(e["complaint_id"], 0.0) if e.get("complaint_id") else 0.0,
            }
            for e in entries
        ]

        results.append(
            {
                "correlation_id": f"PCOR-{norm_hash[:8].upper()}",
                "identifier_type": itype,
                "masked_identifier": masked_disp,
                "normalized_hash": norm_hash,
                "psp_handles": psp_handles,
                "complaint_count": len(distinct_cids),
                "complaint_ids": distinct_cids,
                "complaint_codes": distinct_comp_codes,
                "case_codes": case_codes,
                "website_inspection_codes": distinct_insp_codes,
                "website_domains": distinct_web_sources,
                "districts": districts,
                "cross_district": len(districts) >= 2,
                "categories": sorted({e["category"] for e in entries if e.get("category")}),
                "cumulative_reported_loss_inr": cumulative_loss,
                "loss_aggregation_disclaimer": (
                    "Matching payment indicator across complaints/websites indicates repeated observation only; "
                    "does not establish common ownership or a common perpetrator."
                ),
                "match_method": "exact_sha256_canonical_cross_source",
                "match_strength": 1.0,
                "verification_status": "Pending Officer Verification — External Bank/NPCI Verification Unavailable",
                "provenance": enriched_prov,
                "evidence_summary": (
                    f"Normalized {itype} ({masked_disp}) observed across "
                    f"{len(distinct_comp_codes)} complaint(s) and {len(distinct_insp_codes)} website inspection(s)."
                ),
            }
        )

    results.sort(
        key=lambda c: (c["complaint_count"] + len(c.get("website_inspection_codes") or []), c["cumulative_reported_loss_inr"]),
        reverse=True,
    )
    return results
