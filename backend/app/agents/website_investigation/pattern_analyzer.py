import re
from typing import Any, Dict, List

SUSPICIOUS_LURE_KEYWORDS = {
    "kyc",
    "verify",
    "update",
    "loan",
    "instant",
    "apk",
    "claim",
    "refund",
    "bonus",
    "reward",
    "otp",
    "login",
    "signin",
    "blocked",
    "suspend",
    "emi",
    "credit",
    "unlock",
    "alert",
    "support",
    "helpdesk",
}

IMPERSONATED_ENTITY_TERMS = {
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "paytm",
    "phonepe",
    "gpay",
    "npci",
    "tneb",
    "tangedco",
    "uidai",
    "aadhaar",
    "pan",
    "rbi",
    "parivahan",
    "epfo",
    "irctc",
    "police",
    "tnpolice",
}

ABUSE_PRONE_TLDS = {"xyz", "top", "click", "shop", "online", "site", "tk", "ml", "ga", "cf"}


def analyze_domain_patterns(domain_group: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Detect explainable suspicious URL & domain patterns passively from normalized attributes.
    Every pattern is strictly a heuristic review indicator — never proof of maliciousness.
    """
    hostname = (domain_group.get("hostname") or "").lower()
    reg_domain = (domain_group.get("registered_domain") or hostname).lower()
    subdomains = [s.lower() for s in (domain_group.get("subdomains") or []) if s]
    paths = [p.lower() for p in (domain_group.get("observed_paths") or []) if p]
    originals = [o.lower() for o in (domain_group.get("original_reported_values") or []) if o]
    ports = [p for p in (domain_group.get("ports") or []) if p is not None]
    is_ip_literal = bool(domain_group.get("is_ip_literal"))

    patterns: List[Dict[str, Any]] = []

    if is_ip_literal:
        patterns.append(
            {
                "pattern_code": "PAT-WEB-IP",
                "pattern_name": "IP-Address-Based URL / Host",
                "evidence_type": "heuristic_url_pattern",
                "severity_weight": 24,
                "matched_tokens": [hostname],
                "detail": f"URL directly uses IP address literal '{hostname}' instead of a registered domain.",
                "review_note": "Structural review indicator only — not proof of maliciousness.",
            }
        )

    # Misleading or multi-level subdomain inspection
    if subdomains:
        sub_tokens = set(re.findall(r"[a-z0-9]+", ".".join(subdomains)))
        misleading_hits = sorted(
            sub_tokens.intersection(IMPERSONATED_ENTITY_TERMS | SUSPICIOUS_LURE_KEYWORDS)
        )
        max_depth = max(len([p for p in s.split(".") if p]) for s in subdomains)
        if misleading_hits or max_depth >= 2:
            patterns.append(
                {
                    "pattern_code": "PAT-WEB-SUB",
                    "pattern_name": "Misleading or Deep Subdomain Structure",
                    "evidence_type": "heuristic_url_pattern",
                    "severity_weight": 18,
                    "matched_tokens": misleading_hits or subdomains,
                    "detail": (
                        f"Subdomain(s) {subdomains} placed under registered domain '{reg_domain}'"
                        + (f" containing lure/entity terms: {', '.join(misleading_hits)}." if misleading_hits else ".")
                    ),
                    "review_note": "Structural review indicator only — not proof of maliciousness.",
                }
            )

    # Suspicious lure keywords across hostname + observed paths
    combined_text = " ".join([hostname] + paths)
    tokens = set(re.findall(r"[a-z0-9]+", combined_text))
    kw_hits = sorted(tokens.intersection(SUSPICIOUS_LURE_KEYWORDS))
    if kw_hits:
        patterns.append(
            {
                "pattern_code": "PAT-WEB-KW",
                "pattern_name": "Suspicious Phishing / Fraud Lure Keywords",
                "evidence_type": "heuristic_url_pattern",
                "severity_weight": 14,
                "matched_tokens": kw_hits,
                "detail": f"Hostname/path contains high-scrutiny lure keyword(s): {', '.join(kw_hits)}.",
                "review_note": "Keyword match is a heuristic indicator only — requires human content verification.",
            }
        )

    # Potential banking / government brand impersonation outside official .gov.in / .nic.in domains
    host_tokens = set(re.findall(r"[a-z0-9]+", hostname))
    brand_hits = sorted(host_tokens.intersection(IMPERSONATED_ENTITY_TERMS))
    is_official_gov = reg_domain.endswith((".gov.in", ".nic.in"))
    if brand_hits and not is_official_gov:
        patterns.append(
            {
                "pattern_code": "PAT-WEB-IMP",
                "pattern_name": "Possible Brand or Government Impersonation Term",
                "evidence_type": "heuristic_url_pattern",
                "severity_weight": 16,
                "matched_tokens": brand_hits,
                "detail": (
                    f"Hostname '{hostname}' references regulated/public entity term(s) "
                    f"({', '.join(brand_hits)}) outside official .gov.in/.nic.in space."
                ),
                "review_note": "Heuristic nomenclature check — official affiliation cannot be confirmed without external registry lookup.",
            }
        )

    # Unusual URL structure checks (authority @, non-standard port, .apk download, punycode, multi-hyphen, deep path, long host)
    unusual_reasons: List[str] = []
    if any("@" in orig for orig in originals):
        unusual_reasons.append("'@' userinfo delimiter in URL authority")
    non_std_ports = [p for p in ports if p not in {80, 443}]
    if non_std_ports:
        unusual_reasons.append(f"non-standard port(s) {non_std_ports}")
    if any(p.endswith((".apk", ".exe", ".bat", ".scr")) for p in paths):
        unusual_reasons.append("executable/APK download path observed")
    if "xn--" in hostname:
        unusual_reasons.append("IDNA punycode label ('xn--')")
    reg_label = reg_domain.split(".", 1)[0]
    if reg_label.count("-") >= 2:
        unusual_reasons.append(f"multiple hyphens ({reg_label.count('-')}) in domain label")
    if any(len([seg for seg in p.split("/") if seg]) >= 4 for p in paths):
        unusual_reasons.append("deeply nested URL path (>= 4 segments)")
    if len(hostname) > 48:
        unusual_reasons.append(f"unusually long hostname ({len(hostname)} chars)")

    if unusual_reasons:
        patterns.append(
            {
                "pattern_code": "PAT-WEB-STR",
                "pattern_name": "Unusual URL or Hostname Structure",
                "evidence_type": "heuristic_url_pattern",
                "severity_weight": 12,
                "matched_tokens": unusual_reasons,
                "detail": f"Detected structural anomaly: {'; '.join(unusual_reasons)}.",
                "review_note": "Structural anomaly for investigator review — not proof of maliciousness.",
            }
        )

    tld = reg_domain.rsplit(".", 1)[-1] if "." in reg_domain and not is_ip_literal else ""
    if tld in ABUSE_PRONE_TLDS:
        patterns.append(
            {
                "pattern_code": "PAT-WEB-TLD",
                "pattern_name": "High-Scrutiny Low-Cost TLD Heuristic",
                "evidence_type": "heuristic_url_pattern",
                "severity_weight": 8,
                "matched_tokens": [f".{tld}"],
                "detail": f"Registered domain uses '.{tld}' TLD frequently observed in short-lived campaigns.",
                "review_note": "Weak heuristic signal only; many legitimate domains use this TLD.",
            }
        )

    return patterns


def assess_domain_risk(
    domain_group: Dict[str, Any],
    patterns: List[Dict[str, Any]],
    correlation: Dict[str, Any] | None,
    passive_intel: Dict[str, Any],
    inspection: Dict[str, Any] | None = None,
    blacklist_results: List[Dict[str, Any]] | None = None,
) -> Dict[str, Any]:
    """
    Transparently compute preliminary website risk using configurable scoring rules,
    separating observed complaint/inspection/blacklist evidence from heuristic indicators.
    """
    from app.core.config import get_settings

    weights = get_settings().get_website_risk_weights()
    observed_factors: List[Dict[str, Any]] = []
    heuristic_factors: List[Dict[str, Any]] = []

    observed_score = 0
    if correlation and correlation.get("complaint_count", 0) >= 2:
        cnt = correlation["complaint_count"]
        corr_pts = min(
            weights["correlation_max"],
            weights["correlation_base"] + cnt * weights["correlation_per_complaint"],
        )
        observed_score += corr_pts
        observed_factors.append(
            {
                "factor": "Exact Cross-Complaint Domain Correlation",
                "source": "complaint_corpus",
                "evidence_type": "observed_complaint_evidence",
                "points": corr_pts,
                "detail": f"Same canonical hostname reported in {cnt} distinct complaint(s).",
            }
        )
        if correlation.get("cross_district"):
            cd_pts = weights["cross_district"]
            observed_score += cd_pts
            observed_factors.append(
                {
                    "factor": "Cross-District Complaint Spread",
                    "source": "complaint_corpus",
                    "evidence_type": "observed_complaint_evidence",
                    "points": cd_pts,
                    "detail": f"Reported across {len(correlation['districts'])} districts.",
                }
            )
    elif domain_group.get("complaint_codes"):
        sc_pts = weights["single_complaint"]
        observed_score += sc_pts
        observed_factors.append(
            {
                "factor": "Single-Complaint Website Report",
                "source": "complaint_corpus",
                "evidence_type": "observed_complaint_evidence",
                "points": sc_pts,
                "detail": f"Reported in complaint(s): {', '.join(domain_group['complaint_codes'])}.",
            }
        )

    if len(domain_group.get("observed_paths") or []) >= 2:
        mp_pts = weights["multiple_paths"]
        observed_score += mp_pts
        observed_factors.append(
            {
                "factor": "Multiple Distinct URL Paths Reported",
                "source": "complaint_corpus",
                "evidence_type": "observed_complaint_evidence",
                "points": mp_pts,
                "detail": f"{len(domain_group['observed_paths'])} distinct path(s) observed on same domain.",
            }
        )

    # Verified Blacklist Adapter Matches (ONLY confirmed matches score here; never URL guesses!)
    confirmed_bl = [b for b in (blacklist_results or []) if b.get("is_confirmed_match")]
    if confirmed_bl:
        bl_pts = weights["verified_blacklist_match"]
        observed_score += bl_pts
        observed_factors.append(
            {
                "factor": "Authorised Blacklist Match",
                "source": ", ".join(b.get("provider_name", "Blacklist") for b in confirmed_bl),
                "evidence_type": "confirmed_blacklist_match",
                "points": bl_pts,
                "detail": f"Confirmed match from {', '.join(b.get('provider_name', '') for b in confirmed_bl)}.",
            }
        )

    # Controlled Headless Inspection Observations
    if inspection and inspection.get("inspection_status") == "completed":
        dom_sig = inspection.get("dom_signals") or {}
        if dom_sig.get("has_login_form") or dom_sig.get("has_otp_input"):
            login_pts = weights["login_or_credential_form"]
            observed_score += login_pts
            observed_factors.append(
                {
                    "factor": "Credential / Login / OTP Form Detected",
                    "source": "controlled_browser_inspection",
                    "evidence_type": "observed_webpage_content",
                    "points": login_pts,
                    "detail": "Controlled inspection observed password/OTP input form(s) on rendered page.",
                }
            )
        if inspection.get("payment_modes"):
            pay_pts = weights["payment_collection_detected"]
            observed_score += pay_pts
            modes = ", ".join(p.get("payment_mode", "") for p in (inspection.get("payment_modes") or [])[:4])
            observed_factors.append(
                {
                    "factor": "Payment Collection Elements Observed",
                    "source": "controlled_browser_inspection",
                    "evidence_type": "observed_webpage_content",
                    "points": pay_pts,
                    "detail": f"Payment mechanisms detected in DOM: {modes}.",
                }
            )
        r_chain = inspection.get("redirect_chain") or []
        final_u = (inspection.get("final_url_defanged") or "").replace("[.]", ".").lower()
        dom_clean = (domain_group.get("canonical_domain") or "").lower()
        if len(r_chain) > 1 or (final_u and dom_clean and dom_clean not in final_u):
            redir_pts = weights["suspicious_redirect"]
            observed_score += redir_pts
            observed_factors.append(
                {
                    "factor": "Cross-Domain or Multi-Hop Redirect",
                    "source": "controlled_browser_inspection",
                    "evidence_type": "observed_webpage_content",
                    "points": redir_pts,
                    "detail": f"Observed {len(r_chain)} navigation hop(s) ending at {inspection.get('final_url_defanged')}.",
                }
            )

    # Verified RDAP Registration Age & TLS Certificate Expiry (only if lookup actually succeeded)
    rdap_val = (passive_intel.get("rdap_whois") or {}).get("value") or {}
    creation_iso = rdap_val.get("creation_date")
    if creation_iso and isinstance(creation_iso, str):
        try:
            from datetime import datetime, timezone

            dt = datetime.fromisoformat(creation_iso.replace("Z", "+00:00"))
            age_days = (datetime.now(timezone.utc) - dt).days
            if 0 <= age_days <= 30:
                age_pts = weights["newly_registered_domain"]
                observed_score += age_pts
                observed_factors.append(
                    {
                        "factor": "Recently Registered Domain (<30 Days)",
                        "source": "rdap.org",
                        "evidence_type": "observed_domain_intel",
                        "points": age_pts,
                        "detail": f"RDAP creation date {creation_iso} ({age_days} days old).",
                    }
                )
        except ValueError:
            pass

    tls_val = (passive_intel.get("tls_ssl") or {}).get("value") or {}
    if tls_val.get("expired") is True:
        ssl_pts = weights["ssl_invalid_or_expired"]
        observed_score += ssl_pts
        observed_factors.append(
            {
                "factor": "Expired TLS/SSL Certificate",
                "source": "python_ssl",
                "evidence_type": "observed_domain_intel",
                "points": ssl_pts,
                "detail": f"TLS certificate expired (notAfter={tls_val.get('not_after')}).",
            }
        )

    heuristic_score = 0
    for p in patterns:
        w = int(p.get("severity_weight", 0))
        heuristic_score += w
        heuristic_factors.append(
            {
                "factor": p["pattern_name"],
                "source": "url_structure_heuristics",
                "evidence_type": "heuristic_url_pattern",
                "points": w,
                "detail": p["detail"],
            }
        )
    capped_heuristic = min(55, heuristic_score)
    total_score = max(0, min(100, observed_score + capped_heuristic))
    risk_pct = round(float(total_score), 1)

    if total_score >= 80:
        level = "Critical"
    elif total_score >= 60:
        level = "High"
    elif total_score >= 30:
        level = "Medium"
    else:
        level = "Low"

    red_flags = [
        {
            "flag_code": f"RF-{idx:02d}",
            "name": f["factor"],
            "source": f.get("source", "website_investigation"),
            "evidence_type": f["evidence_type"],
            "points": f["points"],
            "detail": f["detail"],
        }
        for idx, f in enumerate(observed_factors + heuristic_factors, start=1)
    ]

    ext_checked = bool(passive_intel.get("external_sources_available")) or bool(
        any(b.get("status") == "checked" and b.get("provider_name") != "LocalInternalDatabase" for b in (blacklist_results or []))
    )
    ext_status = (
        "Configured domain/blacklist lookups executed; unconfigured feeds remain unavailable."
        if ext_checked
        else "Unavailable — External Passive DNS, WHOIS, Certificate Transparency, and Reputation feeds are not connected."
    )

    is_demo_only = bool(domain_group.get("is_demo_only"))
    return {
        "preliminary_risk_level": level,
        "risk_score": total_score,
        "risk_percentage": risk_pct,
        "observed_evidence_points": observed_score,
        "heuristic_signal_points": capped_heuristic,
        "scoring_method": "documented_passive_website_rubric_v1",
        "configurable_weights_applied": weights,
        "observed_factors": observed_factors,
        "heuristic_factors": heuristic_factors,
        "red_flags": red_flags,
        "external_verification_status": ext_status,
        "demo_label_ignored": bool(passive_intel.get("demo_website_records_count")),
        "suffix_legitimacy_note": (
            "Domain suffix (.gov.in, .nic.in, .co.in, .com, etc.) alone never establishes legitimacy "
            "or official authorization without external registry and WHOIS verification."
        ),
        "verdict_disclaimer": (
            "Demo schema labels (if present) are ignored for risk calculation. "
            "Preliminary score only; does not claim verified maliciousness."
            if is_demo_only
            else "Preliminary assessment only; AI/heuristic indicators never prove guilt without officer verification."
        ),
    }


WEBSITE_CLASSIFICATION_RULES = [
    ("Loan fraud", ("loan", "emi", "instant loan", "credit", "nbfc", "repayment", "fastcash"), "Fake or predatory loan / fee-extraction website"),
    ("Investment fraud", ("invest", "trading", "forex", "crypto", "profit", "stock", "returns", "guaranteed return"), "Potential fraudulent investment or trading platform"),
    ("Shopping fraud", ("shop", "cart", "discount", "delivery", "order", "ecommerce", "store", "deal"), "Potential fake shopping / e-commerce portal"),
    ("Job fraud", ("job", "recruit", "hiring", "career", "vacancy", "offer letter", "registration fee"), "Potential fake recruitment / job fee portal"),
    ("Fake customer support", ("support", "helpdesk", "customer care", "helpline", "tollfree", "refund"), "Potential fake customer support impersonation"),
    ("Phishing or impersonation", ("kyc", "verify", "otp", "signin", "login", "sbi", "hdfc", "tneb", "parivahan", "uidai", "rbi", "police", "blocked", "suspend"), "Potential credential phishing or institutional impersonation"),
    ("Payment collection fraud", ("upi", "qr", "payment", "pay", "wallet", "gateway", "razorpay", "cashfree"), "Suspicious payment collection mechanism"),
    ("Social media-related fraud", ("instagram", "facebook", "telegram", "whatsapp", "t.me", "wa.me", "social"), "Social-media linked fraud lure or redirect"),
]


def classify_website(
    domain_group: Dict[str, Any],
    patterns: List[Dict[str, Any]],
    inspection: Dict[str, Any] | None = None,
    complaint_narratives: List[str] | None = None,
) -> Dict[str, Any]:
    """
    Classify website fraud category using URL tokens, controlled DOM content/forms/payment signals,
    and linked complaint narratives. Strictly advisory pending officer verification.
    """
    text_parts = [
        domain_group.get("canonical_domain") or "",
        " ".join(domain_group.get("observed_paths") or []),
        " ".join(complaint_narratives or []),
    ]
    if inspection and inspection.get("inspection_status") == "completed":
        meta = inspection.get("extracted_metadata") or {}
        text_parts.append(inspection.get("page_title") or "")
        text_parts.append(meta.get("meta_description") or "")
        text_parts.append(meta.get("visible_text_excerpt") or "")

    corpus = " ".join(text_parts).lower()
    best_label = "Unknown or insufficient evidence"
    best_hits: List[str] = []
    best_reason = "Insufficient observable URL, complaint, or DOM signals to assign a specific fraud type."

    for label, terms, reason in WEBSITE_CLASSIFICATION_RULES:
        hits = sorted({t for t in terms if re.search(rf"\b{re.escape(t)}\b", corpus)})
        if len(hits) > len(best_hits):
            best_hits = hits
            best_label = label
            best_reason = reason

    supporting_evidence = []
    if best_hits:
        supporting_evidence.append(f"Matched domain/content/complaint tokens: {', '.join(best_hits)}")
    if inspection and inspection.get("inspection_status") == "completed":
        dom_sig = inspection.get("dom_signals") or {}
        if dom_sig.get("has_login_form") or dom_sig.get("has_otp_input"):
            supporting_evidence.append("Controlled DOM inspection observed login/OTP form elements.")
        if inspection.get("payment_modes"):
            supporting_evidence.append(
                f"Payment mechanism references observed: {', '.join(p.get('payment_mode', '') for p in inspection['payment_modes'][:3])}."
            )
    for p in patterns[:4]:
        supporting_evidence.append(p["pattern_name"])

    if not best_hits:
        confidence_score = 0.25 if patterns else 0.1
        limitations = "No strong domain/DOM fraud keywords matched; classification defaults to Unknown/Insufficient Evidence."
    else:
        confidence_score = round(min(0.88, 0.45 + 0.08 * len(best_hits) + (0.12 if inspection and inspection.get("inspection_status") == "completed" else 0.0)), 2)
        limitations = (
            "Heuristic/DOM-assisted classification recommendation only. External registrar, KYC, and business "
            "authorization remain unverified unless human verification is completed."
        )

    return {
        "canonical_domain": domain_group.get("canonical_domain"),
        "defanged_domain": domain_group.get("defanged_domain"),
        "website_type": best_label,
        "confidence_score": confidence_score,
        "matched_terms": best_hits,
        "rationale": best_reason,
        "supporting_evidence": supporting_evidence,
        "confidence_limitations": limitations,
        "is_unverified_recommendation": True,
        "human_verification_status": "Pending Officer Verification",
    }


def assess_overall_website_risk(
    domain_summaries: List[Dict[str, Any]],
    correlations: List[Dict[str, Any]],
    masked_count: int,
) -> Dict[str, Any]:
    """Summarize preliminary website investigation risk across all investigated domains."""
    complaint_domains = [d for d in domain_summaries if not d.get("is_demo_only")]
    if not complaint_domains:
        max_score = 10 if masked_count == 0 else 12
        level = "Low"
    else:
        max_score = max((d["risk_assessment"]["risk_score"] for d in complaint_domains), default=0)
        if max_score >= 80:
            level = "Critical"
        elif max_score >= 60:
            level = "High"
        elif max_score >= 30:
            level = "Medium"
        else:
            level = "Low"

    total_patterns = sum(len(d.get("patterns") or []) for d in complaint_domains)
    ext_any = any(
        "configured" in (d.get("risk_assessment", {}).get("external_verification_status") or "").lower()
        for d in complaint_domains
    )
    return {
        "preliminary_risk_level": level,
        "risk_score": max_score,
        "risk_percentage": round(float(max_score), 1),
        "scoring_method": "documented_passive_website_rubric_v1",
        "domains_investigated": len(domain_summaries),
        "complaint_domains_count": len(complaint_domains),
        "demo_only_domains_count": len(domain_summaries) - len(complaint_domains),
        "cross_complaint_domain_correlations": len(correlations),
        "heuristic_patterns_detected": total_patterns,
        "masked_or_incomplete_skipped": masked_count,
        "external_verification_status": (
            "Configured domain/blacklist checks executed; unconfigured feeds unavailable."
            if ext_any
            else "Unavailable — Passive DNS, WHOIS, Certificate Transparency, and external reputation providers are not connected."
        ),
        "explanation": (
            f"Overall preliminary website risk is {level} ({max_score}/100) across "
            f"{len(complaint_domains)} complaint-linked domain(s) and {len(correlations)} cross-complaint domain correlation(s)."
        ),
    }
