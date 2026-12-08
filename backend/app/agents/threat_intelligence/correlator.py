import hashlib
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

from app.agents.complaint_intelligence.extractors import extract_all_indicators
from app.agents.threat_intelligence.normalizer import (
    extract_host_from_url,
    inspect_indicator,
)


def _is_demo_stored_indicator(ind: Dict[str, Any]) -> bool:
    conf = (ind.get("confidence_label") or "").strip().lower()
    method = (ind.get("extraction_method") or "").strip().lower()
    return conf == "demo record" or (method == "manual_or_seed" and ind.get("complaint_id") is None)


def collect_and_normalize_indicators(
    complaints: List[Dict[str, Any]],
    stored_indicators: List[Dict[str, Any]],
    cases: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Collect and normalize indicators across complaint narratives, structured complaint fields,
    and stored ExtractedIndicator rows (including demo/case-level rows).

    Guarantees:
    - All 8 indicator types are inspected (never silently excludes UPI IDs or masked contacts).
    - Masked-only values are preserved with matching_status='insufficient_masked_value' and
      correlation_eligible=False so identical masked strings never cause false correlations.
    - Demo records are explicitly distinguished from complaint-reported evidence and never
      participate in cross-complaint correlations or force malicious verdicts.
    - Duplicate sightings within the same complaint or demo/case entity collapse while
      preserving full provenance (complaint, case, indicator record, extraction method).
    """
    normalized_items: List[Dict[str, Any]] = []
    seen_buckets: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    seen_canonical_by_masked: Dict[Tuple[Any, str, str], Dict[str, Any]] = {}
    duplicates_collapsed = 0

    complaint_by_id = {c["id"]: c for c in complaints}
    case_code_by_id: Dict[int, str] = {}
    for k in cases or []:
        if k.get("id") and k.get("case_code"):
            case_code_by_id[k["id"]] = k["case_code"]
    for c in complaints:
        if c.get("case_id") and c.get("case_code"):
            case_code_by_id[c["case_id"]] = c["case_code"]

    def _register(
        ind_type: str,
        raw_val: str,
        source_origin: str,
        extraction_method: str,
        complaint_obj: Optional[Dict[str, Any]] = None,
        case_id: Optional[int] = None,
        case_code: Optional[str] = None,
        indicator_id: Optional[int] = None,
        indicator_code: Optional[str] = None,
        is_demo: bool = False,
        stored_status: str = "",
        existing_hash: str = "",
    ) -> None:
        nonlocal duplicates_collapsed

        inspected = inspect_indicator(ind_type, raw_val)
        if inspected is None:
            return

        ctype = inspected["indicator_type"]
        masked_val = inspected["masked_value"]
        is_masked = bool(inspected["is_masked"])
        norm_hash = inspected["normalized_hash"]
        matching_status = inspected["matching_status"]
        sufficiency_note = inspected["sufficiency_note"]
        correlation_eligible = bool(inspected["correlation_eligible"])

        # Precomputed hash from Complaint Intelligence allows matching complaint-reported
        # indicators safely even when the DB display column stores the masked value.
        if is_masked and existing_hash and not is_demo and complaint_obj is not None:
            norm_hash = existing_hash
            correlation_eligible = True
            matching_status = "exact_canonical_ready_from_hash"
            sufficiency_note = (
                "Display value is masked, paired with precomputed canonical hash from extraction."
            )

        if is_demo or complaint_obj is None:
            correlation_eligible = False
            if is_demo:
                record_origin = "demo_record"
                if not is_masked:
                    matching_status = "demo_reference_only"
                    sufficiency_note = (
                        "Existing demo/seed record; distinguished from live complaint evidence and "
                        "excluded from automated cross-complaint correlation or blacklist attribution."
                    )
            else:
                record_origin = "case_manual_record"
                if not is_masked:
                    matching_status = "case_reference_only"
        else:
            record_origin = "complaint_reported"

        eff_comp_id = complaint_obj["id"] if complaint_obj else None
        eff_comp_code = complaint_obj["complaint_code"] if complaint_obj else None
        eff_case_id = (complaint_obj.get("case_id") if complaint_obj else None) or case_id
        eff_case_code = (
            (complaint_obj.get("case_code") if complaint_obj else None)
            or case_code
            or (case_code_by_id.get(eff_case_id) if eff_case_id else None)
        )

        # Deduplicate separately per record origin so demo records never merge away complaint
        # evidence, while intra-complaint or duplicate demo entries collapse cleanly.
        entity_scope = ("demo", eff_case_id or 0) if is_demo else (
            ("complaint", eff_comp_id) if eff_comp_id is not None else ("case", eff_case_id or 0)
        )
        identity_key = (
            f"HASH:{norm_hash}"
            if norm_hash
            else f"MASKED:{masked_val.strip().lower()}"
        )
        dedup_key = (entity_scope, ctype, identity_key)

        prov_entry = {
            "source_origin": source_origin,
            "extraction_method": extraction_method,
            "indicator_id": indicator_id,
            "indicator_code": indicator_code,
            "complaint_code": eff_comp_code,
            "case_code": eff_case_code,
            "stored_status": stored_status or None,
        }

        if dedup_key in seen_buckets:
            duplicates_collapsed += 1
            existing_obs = seen_buckets[dedup_key]
            existing_obs["provenance_sources"].append(prov_entry)
            if indicator_id is not None and existing_obs.get("indicator_id") is None:
                existing_obs["indicator_id"] = indicator_id
                existing_obs["indicator_code"] = indicator_code
            if existing_obs.get("case_id") is None and eff_case_id is not None:
                existing_obs["case_id"] = eff_case_id
                existing_obs["case_code"] = eff_case_code
            return

        masked_lookup_key = (entity_scope, ctype, masked_val.strip().lower())
        if is_masked and not norm_hash and masked_lookup_key in seen_canonical_by_masked:
            # Structured/stored masked copy of an indicator already normalized cleanly within the SAME complaint/entity
            duplicates_collapsed += 1
            existing_obs = seen_canonical_by_masked[masked_lookup_key]
            existing_obs["provenance_sources"].append(prov_entry)
            if indicator_id is not None and existing_obs.get("indicator_id") is None:
                existing_obs["indicator_id"] = indicator_id
                existing_obs["indicator_code"] = indicator_code
            return

        obs = {
            "complaint_id": eff_comp_id,
            "complaint_code": eff_comp_code,
            "case_id": eff_case_id,
            "case_code": eff_case_code,
            "district": complaint_obj["district"] if complaint_obj else "Case-Level / Demo",
            "category": complaint_obj["category"] if complaint_obj else "Reference Indicator",
            "indicator_type": ctype,
            "normalized_hash": norm_hash,
            "masked_value": masked_val,
            "is_masked": is_masked,
            "correlation_eligible": correlation_eligible,
            "matching_status": matching_status,
            "sufficiency_note": sufficiency_note,
            "record_origin": record_origin,
            "is_demo_record": is_demo,
            "external_blacklist_verified": False,
            "indicator_id": indicator_id,
            "indicator_code": indicator_code,
            "extraction_method": extraction_method,
            "source_origin": source_origin,
            "provenance_sources": [prov_entry],
        }
        seen_buckets[dedup_key] = obs
        if norm_hash:
            seen_canonical_by_masked[masked_lookup_key] = obs
        normalized_items.append(obs)

        # Extract host domain from unmasked normalized URLs so URL + Domain correlate cleanly
        if ctype == "URL" and inspected.get("canonical_value"):
            host = extract_host_from_url(inspected["canonical_value"])
            if host:
                _register(
                    ind_type="Domain",
                    raw_val=host,
                    source_origin=f"{source_origin}:url_host",
                    extraction_method=f"{extraction_method}:url_host",
                    complaint_obj=complaint_obj,
                    case_id=eff_case_id,
                    case_code=eff_case_code,
                    is_demo=is_demo,
                )

    # 1. Extract & inspect from each complaint narrative + structured fields (including masked fields)
    for comp in complaints:
        extracted = extract_all_indicators(
            text=comp.get("summary") or "",
            existing_domain=comp.get("suspect_domain"),
            existing_upi=comp.get("suspect_upi"),
        )
        for item in extracted:
            _register(
                ind_type=item["indicator_type"],
                raw_val=item["raw_value"],
                source_origin=f"complaint_extract:{item['extraction_method']}",
                extraction_method=item["extraction_method"],
                complaint_obj=comp,
            )

        masked_contact = (comp.get("masked_contact") or "").strip()
        if masked_contact:
            _register(
                ind_type="Phone Number",
                raw_val=masked_contact,
                source_origin="complaint_structured_field:masked_contact",
                extraction_method="structured_complaint_field",
                complaint_obj=comp,
            )

    # 2. Include ALL stored ExtractedIndicator rows (both complaint-linked and demo/case-level)
    for ind in stored_indicators:
        comp_id = ind.get("complaint_id")
        comp_obj = complaint_by_id.get(comp_id) if comp_id else None
        is_demo = _is_demo_stored_indicator(ind)
        _register(
            ind_type=ind["indicator_type"],
            raw_val=ind["indicator_value"],
            source_origin="stored_demo_indicator" if is_demo else "stored_extracted_indicator",
            extraction_method=ind.get("extraction_method") or ("manual_or_seed" if is_demo else "stored_indicator"),
            complaint_obj=comp_obj,
            case_id=ind.get("case_id"),
            case_code=case_code_by_id.get(ind.get("case_id")) if ind.get("case_id") else None,
            indicator_id=ind.get("id"),
            indicator_code=ind.get("indicator_code"),
            is_demo=is_demo,
            stored_status=ind.get("status") or "",
            existing_hash=ind.get("normalized_hash") or "",
        )

    return normalized_items, duplicates_collapsed


def correlate_normalized_indicators(
    normalized_items: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Correlate indicators strictly across 2+ distinct actual complaint records using valid canonical hashes.
    Excludes masked-only values and demo/seed records to prevent false correlations.
    """
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for item in normalized_items:
        if (
            not item.get("correlation_eligible")
            or item.get("is_demo_record")
            or item.get("complaint_id") is None
            or not item.get("normalized_hash")
        ):
            continue
        groups[(item["indicator_type"], item["normalized_hash"])].append(item)

    correlations: List[Dict[str, Any]] = []
    for (ind_type, norm_hash), entries in groups.items():
        distinct_complaint_ids = sorted({e["complaint_id"] for e in entries if e.get("complaint_id")})
        if len(distinct_complaint_ids) < 2:
            continue

        complaint_codes = sorted({e["complaint_code"] for e in entries if e.get("complaint_code")})
        case_codes = sorted({e["case_code"] for e in entries if e.get("case_code")})
        districts = sorted({e["district"] for e in entries if e.get("district")})
        categories = sorted({e["category"] for e in entries if e.get("category")})
        masked_value = entries[0]["masked_value"]
        provenance_list = [
            {
                "complaint_id": e.get("complaint_id"),
                "complaint_code": e.get("complaint_code"),
                "case_id": e.get("case_id"),
                "case_code": e.get("case_code"),
                "district": e.get("district"),
                "indicator_id": e.get("indicator_id"),
                "indicator_code": e.get("indicator_code"),
                "record_origin": e.get("record_origin"),
                "extraction_method": e.get("extraction_method"),
                "provenance_sources": e.get("provenance_sources") or [],
            }
            for e in sorted(entries, key=lambda x: x.get("complaint_id") or 0)
        ]

        correlations.append(
            {
                "correlation_id": f"COR-{norm_hash[:8].upper()}",
                "indicator_type": ind_type,
                "masked_indicator": masked_value,
                "normalized_hash": norm_hash,
                "complaint_count": len(distinct_complaint_ids),
                "complaint_ids": distinct_complaint_ids,
                "complaint_codes": complaint_codes,
                "case_codes": case_codes,
                "districts": districts,
                "cross_district": len(districts) > 1,
                "categories": categories,
                "match_method": "exact_normalized_hash_match",
                "match_strength": 1.0,
                "verification_status": "Unverified Allegation Correlation",
                "provenance": provenance_list,
                "evidence_summary": (
                    f"Identical normalized {ind_type} ({masked_value}) reported across "
                    f"{len(complaint_codes)} complaint(s): {', '.join(complaint_codes)} "
                    f"across district(s): {', '.join(districts)}."
                ),
            }
        )

    correlations.sort(key=lambda c: (c["complaint_count"], len(c["districts"])), reverse=True)
    return correlations


def _indicator_node_id(item: Dict[str, Any]) -> str:
    ind_type = item["indicator_type"]
    if item.get("normalized_hash"):
        return f"indicator:{ind_type}:{item['normalized_hash'][:12]}"
    masked_digest = hashlib.sha256(
        f"{ind_type}::MASKED::{item['masked_value'].lower()}".encode("utf-8")
    ).hexdigest()[:12]
    return f"indicator:{ind_type}:masked:{masked_digest}"


def build_relationship_network(
    complaints: List[Dict[str, Any]],
    normalized_items: List[Dict[str, Any]],
    correlations: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Construct structured relationship network nodes and edges backed strictly by stored evidence.
    All sensitive node labels are masked, and demo records are explicitly tagged as reference-only.
    """
    nodes_by_id: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []
    seen_edges: set[Tuple[str, str, str]] = set()

    correlated_hashes = {(c["indicator_type"], c["normalized_hash"]) for c in correlations}

    def add_node(node_id: str, node_type: str, label: str, meta: Dict[str, Any]) -> None:
        if node_id not in nodes_by_id:
            nodes_by_id[node_id] = {
                "node_id": node_id,
                "node_type": node_type,
                "label": label,
                "metadata": meta,
            }

    def add_edge(
        source: str,
        target: str,
        rel_type: str,
        supporting_complaints: List[str],
        evidence_description: str,
        match_strength: float,
        verification_status: str = "Unverified — Stored Complaint Evidence",
    ) -> None:
        edge_key = (source, target, rel_type)
        if edge_key in seen_edges:
            return
        seen_edges.add(edge_key)
        edges.append(
            {
                "edge_id": f"EDG-{len(edges) + 1:03d}",
                "source": source,
                "target": target,
                "relationship_type": rel_type,
                "supporting_complaints": sorted(set(supporting_complaints)),
                "evidence_description": evidence_description,
                "match_strength": match_strength,
                "verification_status": verification_status,
            }
        )

    for comp in complaints:
        cmp_node_id = f"complaint:{comp['complaint_code']}"
        add_node(
            cmp_node_id,
            "Complaint",
            comp["complaint_code"],
            {"district": comp["district"], "category": comp["category"], "priority": comp["priority"]},
        )
        if comp.get("case_code"):
            case_node_id = f"case:{comp['case_code']}"
            add_node(
                case_node_id,
                "InvestigationCase",
                comp["case_code"],
                {"district": comp["district"], "category": comp["category"]},
            )
            add_edge(
                cmp_node_id,
                case_node_id,
                "associated_with_investigation",
                [comp["complaint_code"]],
                f"Complaint {comp['complaint_code']} linked to investigation {comp['case_code']}.",
                1.0,
            )

    for item in normalized_items:
        ind_node_id = _indicator_node_id(item)
        is_shared = (
            bool(item.get("normalized_hash"))
            and (item["indicator_type"], item["normalized_hash"]) in correlated_hashes
        )
        add_node(
            ind_node_id,
            item["indicator_type"],
            item["masked_value"],
            {
                "shared_across_complaints": is_shared,
                "matching_status": item.get("matching_status"),
                "correlation_eligible": bool(item.get("correlation_eligible")),
                "is_masked": bool(item.get("is_masked")),
                "is_demo_record": bool(item.get("is_demo_record")),
                "record_origin": item.get("record_origin"),
                "normalized_hash": item["normalized_hash"][:16] if item.get("normalized_hash") else "",
            },
        )
        if item.get("complaint_code"):
            cmp_node_id = f"complaint:{item['complaint_code']}"
            add_edge(
                cmp_node_id,
                ind_node_id,
                "reported_in_complaint",
                [item["complaint_code"]],
                (
                    f"{item['indicator_type']} ({item['masked_value']}) extracted from "
                    f"{item['complaint_code']} [{item.get('matching_status')}]."
                ),
                1.0 if item.get("correlation_eligible") else 0.0,
                verification_status=(
                    "Unverified — Stored Complaint Evidence"
                    if item.get("correlation_eligible")
                    else "Masked Value — Insufficient for Exact Matching"
                ),
            )
        if item.get("case_code"):
            case_node_id = f"case:{item['case_code']}"
            add_node(
                case_node_id,
                "InvestigationCase",
                item["case_code"],
                {"district": item.get("district", ""), "category": item.get("category", "")},
            )
            rel_label = (
                "demo_reference_in_case"
                if item.get("is_demo_record")
                else "associated_with_investigation"
            )
            support = [item["complaint_code"]] if item.get("complaint_code") else []
            desc = (
                f"Demo indicator {item.get('indicator_code') or item['masked_value']} ({item['indicator_type']}) "
                f"linked to case {item['case_code']}; demo data only, not complaint correlation proof."
                if item.get("is_demo_record")
                else f"Indicator {item['masked_value']} associated with investigation {item['case_code']}."
            )
            ver_status = (
                "Demo Reference Only — External Blacklist Verification Unavailable"
                if item.get("is_demo_record")
                else "Unverified — Stored Complaint Evidence"
            )
            add_edge(
                ind_node_id,
                case_node_id,
                rel_label,
                support,
                desc,
                0.0 if item.get("is_demo_record") or not item.get("correlation_eligible") else 1.0,
                verification_status=ver_status,
            )

    # Add explicit shared_indicator edges ONLY for valid cross-complaint correlations
    for corr in correlations:
        codes = corr["complaint_codes"]
        for i in range(len(codes)):
            for j in range(i + 1, len(codes)):
                add_edge(
                    f"complaint:{codes[i]}",
                    f"complaint:{codes[j]}",
                    "shared_indicator",
                    [codes[i], codes[j]],
                    corr["evidence_summary"],
                    1.0,
                )

    # Category similarity across districts (explicitly lower heuristic weight, not exact indicator proof)
    by_category: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for c in complaints:
        by_category[c["category"]].append(c)

    for cat, items in by_category.items():
        if len(items) >= 2:
            for i in range(len(items)):
                for j in range(i + 1, min(len(items), i + 4)):
                    c1, c2 = items[i], items[j]
                    if c1["district"] != c2["district"]:
                        add_edge(
                            f"complaint:{c1['complaint_code']}",
                            f"complaint:{c2['complaint_code']}",
                            "similar_reported_fraud_pattern",
                            [c1["complaint_code"], c2["complaint_code"]],
                            f"Both complaints report '{cat}' across districts ({c1['district']}, {c2['district']}); category similarity only.",
                            0.4,
                        )

    return list(nodes_by_id.values()), edges
