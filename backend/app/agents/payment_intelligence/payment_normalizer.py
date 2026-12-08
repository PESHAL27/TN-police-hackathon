import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from app.agents.threat_intelligence.normalizer import is_masked_placeholder
from app.agents.website_investigation.url_normalizer import defang_text
from app.utils.masking import mask_bank_account, mask_upi

SUPPORTED_PAYMENT_TYPES = {
    "UPI ID",
    "Bank Account",
    "IFSC Code",
    "Transaction ID",
    "Payment Link",
    "QR Payment Reference",
    "Payment Gateway",
    "Wallet Reference",
    "Crypto Wallet",
    "Gift Card Reference",
}

PAYMENT_TYPE_ALIASES = {
    "upi": "UPI ID",
    "upi id": "UPI ID",
    "vpa": "UPI ID",
    "payment handle": "UPI ID",
    "bank account": "Bank Account",
    "account": "Bank Account",
    "bank": "Bank Account",
    "ifsc": "IFSC Code",
    "ifsc code": "IFSC Code",
    "transaction id": "Transaction ID",
    "utr": "Transaction ID",
    "rrn": "Transaction ID",
    "txn": "Transaction ID",
    "transaction reference": "Transaction ID",
    "payment link": "Payment Link",
    "pay link": "Payment Link",
    "gateway link": "Payment Link",
    "qr": "QR Payment Reference",
    "upi qr": "QR Payment Reference",
    "qr payment": "QR Payment Reference",
    "qr payment reference": "QR Payment Reference",
    "payment gateway": "Payment Gateway",
    "gateway": "Payment Gateway",
    "wallet": "Wallet Reference",
    "wallet reference": "Wallet Reference",
    "crypto": "Crypto Wallet",
    "crypto wallet": "Crypto Wallet",
    "vda": "Crypto Wallet",
    "gift card": "Gift Card Reference",
    "gift card reference": "Gift Card Reference",
    "voucher": "Gift Card Reference",
}

KNOWN_PAYMENT_GATEWAY_DOMAINS = {
    "razorpay.com": "Razorpay",
    "razorpay.me": "Razorpay",
    "rzp.io": "Razorpay",
    "cashfree.com": "Cashfree",
    "cfree.in": "Cashfree",
    "payu.in": "PayU",
    "payumoney.com": "PayU",
    "ccavenue.com": "CCAvenue",
    "instamojo.com": "Instamojo",
    "stripe.com": "Stripe",
    "checkout.stripe.com": "Stripe",
    "pay.google.com": "Google Pay",
    "phon.pe": "PhonePe",
    "paytm.me": "Paytm",
    "securegw.paytm.in": "Paytm",
    "paypal.me": "PayPal",
    "paypal.com": "PayPal",
}

WALLET_PROVIDER_PATTERNS = {
    "Paytm Wallet": re.compile(r"\bpaytm\s*wallet\b", re.IGNORECASE),
    "PhonePe Wallet": re.compile(r"\bphonepe\s*wallet\b", re.IGNORECASE),
    "Mobikwik": re.compile(r"\bmobikwik\b", re.IGNORECASE),
    "Freecharge": re.compile(r"\bfreecharge\b", re.IGNORECASE),
    "Amazon Pay": re.compile(r"\bamazon\s*pay\b", re.IGNORECASE),
}

WEBSITE_PAYMENT_MODE_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("UPI", re.compile(r"\b(upi|bhim|gpay|google\s*pay|phonepe|paytm|vpa)\b", re.IGNORECASE)),
    ("UPI QR", re.compile(r"\b(upi\s*qr|scan\s*(?:&|and)?\s*pay|qr\s*code|qr\s*payment|upi://pay)\b", re.IGNORECASE)),
    ("Bank Account Transfer", re.compile(r"\b(bank\s*transfer|bank\s*account|a/c\s*number|ifsc)\b", re.IGNORECASE)),
    ("IMPS/NEFT/RTGS", re.compile(r"\b(imps|neft|rtgs)\b", re.IGNORECASE)),
    ("Debit/Credit Card", re.compile(r"\b(debit\s*card|credit\s*card|visa|mastercard|rupay|cvv|card\s*number)\b", re.IGNORECASE)),
    ("Net Banking", re.compile(r"\b(net\s*banking|internet\s*banking|netbanking)\b", re.IGNORECASE)),
    ("Payment Gateway", re.compile(r"\b(razorpay|cashfree|payu|ccavenue|stripe|instamojo|payment\s*gateway|checkout)\b", re.IGNORECASE)),
    ("Wallets", re.compile(r"\b(wallet|mobikwik|freecharge|amazon\s*pay|paytm\s*wallet)\b", re.IGNORECASE)),
    ("Cryptocurrency/VDA", re.compile(r"\b(usdt|bitcoin|btc|eth|ethereum|trc20|erc20|crypto|binance|wallet\s*address)\b", re.IGNORECASE)),
    ("Gift Cards/Vouchers", re.compile(r"\b(gift\s*card|voucher\s*code|redeem\s*code|itunes\s*card|google\s*play\s*card)\b", re.IGNORECASE)),
    ("Payment Links", re.compile(r"\b(pay\s*link|payment\s*link|rzp\.io|razorpay\.me|paytm\.me|paypal\.me)\b", re.IGNORECASE)),
    ("International Payment", re.compile(r"\b(swift|wire\s*transfer|iban|paypal|western\s*union|remittance)\b", re.IGNORECASE)),
]

LOCAL_PSP_REFERENCE: Dict[str, str] = {
    "ybl": "Yes Bank / PhonePe Handle (Local Reference)",
    "ibl": "ICICI / PhonePe Handle (Local Reference)",
    "axl": "Axis / PhonePe Handle (Local Reference)",
    "okaxis": "Axis Bank / Google Pay Handle (Local Reference)",
    "okicici": "ICICI Bank / Google Pay Handle (Local Reference)",
    "oksbi": "SBI / Google Pay Handle (Local Reference)",
    "okhdfcbank": "HDFC Bank / Google Pay Handle (Local Reference)",
    "paytm": "Paytm Payments Handle (Local Reference)",
    "upi": "BHIM / NPCI Handle (Local Reference)",
    "sbi": "State Bank Handle (Local Reference)",
    "icici": "ICICI Bank Handle (Local Reference)",
    "hdfcbank": "HDFC Bank Handle (Local Reference)",
}

LOCAL_BANK_PREFIX_REFERENCE: Dict[str, str] = {
    "SBIN": "State Bank of India (IFSC Prefix Reference)",
    "HDFC": "HDFC Bank (IFSC Prefix Reference)",
    "ICIC": "ICICI Bank (IFSC Prefix Reference)",
    "UTIB": "Axis Bank (IFSC Prefix Reference)",
    "YESB": "Yes Bank (IFSC Prefix Reference)",
    "KKBK": "Kotak Mahindra Bank (IFSC Prefix Reference)",
    "BARB": "Bank of Baroda (IFSC Prefix Reference)",
    "CNRB": "Canara Bank (IFSC Prefix Reference)",
    "PUNB": "Punjab National Bank (IFSC Prefix Reference)",
    "UBIN": "Union Bank of India (IFSC Prefix Reference)",
    "BKID": "Bank of India (IFSC Prefix Reference)",
    "FDRL": "Federal Bank (IFSC Prefix Reference)",
    "INDB": "IndusInd Bank (IFSC Prefix Reference)",
    "IDIB": "Indian Bank (IFSC Prefix Reference)",
    "IOBA": "Indian Overseas Bank (IFSC Prefix Reference)",
}


def canonicalize_payment_type(raw_type: str, raw_value: str = "") -> Optional[str]:
    key = (raw_type or "").strip().lower()
    mapped = PAYMENT_TYPE_ALIASES.get(key)
    if mapped == "Bank Account" and re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", (raw_value or "").strip(), re.IGNORECASE):
        return "IFSC Code"
    if mapped:
        return mapped
    if raw_value and re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", raw_value.strip(), re.IGNORECASE):
        return "IFSC Code"
    return None


def mask_payment_value(pay_type: str, value: str) -> str:
    cleaned = (value or "").strip()
    if is_masked_placeholder(cleaned):
        return cleaned
    if pay_type == "UPI ID":
        return mask_upi(cleaned) or "****"
    if pay_type == "Bank Account":
        digits = re.sub(r"\D", "", cleaned)
        return mask_bank_account(digits or cleaned) or "****"
    if pay_type == "IFSC Code":
        return cleaned.upper()
    if pay_type == "Transaction ID":
        tx = re.sub(r"[^A-Za-z0-9]", "", cleaned).upper()
        return f"{tx[:3]}***{tx[-4:]}" if len(tx) > 7 else "****"
    if pay_type == "Payment Link":
        return defang_text(cleaned)[:255]
    if pay_type in {"Crypto Wallet", "Wallet Reference", "Gift Card Reference"}:
        if len(cleaned) > 8:
            return f"{cleaned[:4]}***{cleaned[-4:]}"
        return "****"
    if pay_type in {"QR Payment Reference", "Payment Gateway"}:
        return defang_text(cleaned)[:160]
    return "****"


def inspect_payment_identifier(raw_type: str, raw_value: str) -> Optional[Dict[str, Any]]:
    """
    Validate, normalize, and classify payment identifiers while guaranteeing:
    - No hashes or exact correlations are ever generated from masked values.
    - IFSC codes are normalized strictly as bank-branch identifiers (correlation_eligible=False
      for exact account matching) and never treated as unique bank accounts.
    - Transaction IDs / UTRs require >= 8 alphanumeric characters and >= 6 digits so arbitrary
      numbers in prose are never misclassified.
    - Masked display values are returned for every sensitive identifier.
    """
    val = (raw_value or "").strip()
    if not val:
        return None

    ptype = canonicalize_payment_type(raw_type, val)
    if not ptype:
        return None

    if is_masked_placeholder(val):
        if ptype == "UPI ID" and "@" not in val:
            return None
        psp_hint = val.split("@", 1)[1].lower() if (ptype == "UPI ID" and "@" in val) else None
        return {
            "identifier_type": ptype,
            "masked_value": val,
            "normalized_hash": "",
            "psp_handle": psp_hint,
            "bank_prefix": None,
            "is_masked": True,
            "is_branch_only": False,
            "correlation_eligible": False,
            "matching_status": "insufficient_masked_value",
            "sufficiency_note": (
                "Masked payment identifier only; insufficient for exact cross-complaint matching "
                "and must not be treated as identical to any other masked record."
            ),
        }

    normalized: Optional[str] = None
    psp_handle: Optional[str] = None
    bank_prefix: Optional[str] = None

    if ptype == "UPI ID":
        lowered = val.lower()
        if not re.fullmatch(r"[a-z0-9._+-]{2,64}@[a-z0-9]{2,32}", lowered):
            return None
        normalized = lowered
        psp_handle = lowered.split("@", 1)[1]

    elif ptype == "IFSC Code":
        cleaned = re.sub(r"\s+", "", val).upper()
        if not re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", cleaned):
            return None
        bank_prefix = cleaned[:4]
        branch_digest = hashlib.sha256(f"IFSC Code::{cleaned}".encode("utf-8")).hexdigest()
        return {
            "identifier_type": "IFSC Code",
            "masked_value": cleaned,
            "normalized_hash": branch_digest,
            "psp_handle": None,
            "bank_prefix": bank_prefix,
            "is_masked": False,
            "is_branch_only": True,
            "correlation_eligible": False,  # Branch identifier ONLY — never correlates as unique account!
            "matching_status": "branch_identifier_only",
            "sufficiency_note": (
                "IFSC code identifies a bank branch, not a unique bank account; "
                "excluded from exact account-identity correlation."
            ),
        }

    elif ptype == "Bank Account":
        digits = re.sub(r"\D", "", val)
        if not (9 <= len(digits) <= 18):
            return None
        normalized = f"ACCT:{digits}"

    elif ptype == "Transaction ID":
        cleaned = re.sub(r"[^A-Za-z0-9]", "", val).upper()
        digit_count = sum(1 for c in cleaned if c.isdigit())
        # Reject short tokens or arbitrary low-digit numbers
        if not (8 <= len(cleaned) <= 24) or digit_count < 6:
            return None
        normalized = cleaned

    elif ptype == "Payment Link":
        refanged = val.replace("[.]", ".").replace("(.)", ".")
        if refanged.lower().startswith("hxxps://"):
            refanged = "https://" + refanged[8:]
        elif refanged.lower().startswith("hxxp://"):
            refanged = "http://" + refanged[7:]
        try:
            parts = urlsplit(refanged)
        except ValueError:
            return None
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower().rstrip(".")
        if scheme not in {"http", "https"} or not host or "." not in host:
            return None
        path = parts.path or "/"
        normalized = f"{scheme}://{host}{path}"
        digest = hashlib.sha256(f"Payment Link::{normalized}".encode("utf-8")).hexdigest()
        return {
            "identifier_type": "Payment Link",
            "masked_value": defang_text(normalized),
            "normalized_hash": digest,
            "psp_handle": None,
            "bank_prefix": host,
            "is_masked": False,
            "is_branch_only": False,
            "correlation_eligible": True,
            "matching_status": "exact_canonical_ready",
            "sufficiency_note": "Canonical payment link normalized safely (defanged for display).",
        }

    elif ptype == "Crypto Wallet":
        cleaned = re.sub(r"\s+", "", val)
        is_btc = bool(re.fullmatch(r"(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{25,59})", cleaned))
        is_eth = bool(re.fullmatch(r"0x[a-fA-F0-9]{40}", cleaned))
        is_tron = bool(re.fullmatch(r"T[1-9A-HJ-NP-Z]{33}", cleaned))
        if not (is_btc or is_eth or is_tron):
            return None
        normalized = cleaned if (is_btc or is_tron) else cleaned.lower()

    elif ptype == "QR Payment Reference":
        if val.lower().startswith("upi://pay"):
            qs = parse_qs(urlsplit(val).query)
            pa_list = qs.get("pa") or []
            if pa_list and re.fullmatch(r"[a-z0-9._+-]{2,64}@[a-z0-9]{2,32}", pa_list[0].strip().lower()):
                vpa = pa_list[0].strip().lower()
                digest = hashlib.sha256(f"QR Payment Reference::{vpa}".encode("utf-8")).hexdigest()
                return {
                    "identifier_type": "QR Payment Reference",
                    "masked_value": f"QR:{mask_upi(vpa)}",
                    "normalized_hash": digest,
                    "psp_handle": vpa.split("@", 1)[1],
                    "bank_prefix": None,
                    "is_masked": False,
                    "is_branch_only": False,
                    "correlation_eligible": True,
                    "matching_status": "exact_canonical_ready",
                    "sufficiency_note": "UPI QR payee identifier extracted and masked.",
                }
        return {
            "identifier_type": "QR Payment Reference",
            "masked_value": defang_text(val)[:120],
            "normalized_hash": "",
            "psp_handle": None,
            "bank_prefix": None,
            "is_masked": False,
            "is_branch_only": True,
            "correlation_eligible": False,
            "matching_status": "heuristic_qr_reference_only",
            "sufficiency_note": "QR payment visual/text mention only without decoded merchant VPA.",
        }

    elif ptype == "Payment Gateway":
        clean_gw = defang_text(val.strip().lower())
        return {
            "identifier_type": "Payment Gateway",
            "masked_value": clean_gw[:120],
            "normalized_hash": "",
            "psp_handle": None,
            "bank_prefix": clean_gw,
            "is_masked": False,
            "is_branch_only": True,
            "correlation_eligible": False,
            "matching_status": "gateway_context_only",
            "sufficiency_note": "Gateway name/domain indicates intermediary rail, not unique merchant account.",
        }

    elif ptype in {"Wallet Reference", "Gift Card Reference"}:
        cleaned = re.sub(r"\s+", " ", val).strip()
        if len(cleaned) < 4:
            return None
        if any(ch.isdigit() for ch in cleaned) and len(cleaned) >= 8:
            normalized = cleaned.upper()
        else:
            return {
                "identifier_type": ptype,
                "masked_value": cleaned[:80],
                "normalized_hash": "",
                "psp_handle": None,
                "bank_prefix": None,
                "is_masked": False,
                "is_branch_only": True,
                "correlation_eligible": False,
                "matching_status": "context_reference_only",
                "sufficiency_note": f"{ptype} mention only without unique account/voucher number.",
            }

    if not normalized:
        return None

    digest = hashlib.sha256(f"{ptype}::{normalized}".encode("utf-8")).hexdigest()
    return {
        "identifier_type": ptype,
        "masked_value": mask_payment_value(ptype, val),
        "normalized_hash": digest,
        "psp_handle": psp_handle,
        "bank_prefix": bank_prefix,
        "is_masked": False,
        "is_branch_only": False,
        "correlation_eligible": True,
        "matching_status": "exact_canonical_ready",
        "sufficiency_note": "Valid canonical payment identifier available for exact normalized comparison.",
    }


def extract_website_payment_intelligence(
    website_inspections_snapshot: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Extract payment methods, links, QR/UPI/bank/wallet/crypto indicators and structured
    Website Payment Profiles from completed Agent 4 WebsiteInspection records.
    Strictly distinguishes Observed indicators from Inferred/Heuristic mode signals.
    """
    candidates: List[Dict[str, Any]] = []
    profiles: List[Dict[str, Any]] = []

    for insp in website_inspections_snapshot:
        if insp.get("inspection_status") not in {"completed"}:
            continue

        insp_id = insp.get("id")
        insp_code = insp.get("inspection_code")
        dom = (insp.get("canonical_domain") or "").strip().lower()
        def_dom = defang_text(dom)
        final_url = insp.get("final_url_defanged") or insp.get("original_url_defanged") or def_dom
        shot_code = insp.get("screenshot_evidence_code")
        comp_id = insp.get("complaint_id")
        comp_code = insp.get("complaint_code")
        case_id = insp.get("case_id")
        case_code = insp.get("case_code")
        inspected_at = insp.get("inspected_at")

        meta = insp.get("extracted_metadata") or {}
        dom_sig = insp.get("dom_signals") or {}
        stored_modes = insp.get("payment_modes") or []
        visible_text = (meta.get("visible_text_excerpt") or "").strip()
        page_title = (insp.get("page_title") or "").strip()
        sample_links = meta.get("defanged_sample_links") or []
        corpus = f"{page_title} {visible_text}"

        observed_modes: List[str] = []
        inferred_modes: List[str] = []
        local_candidates: List[Dict[str, Any]] = []
        gateway_domains: List[str] = []
        gateway_names: List[str] = []
        has_beneficiary_hint = bool(re.search(r"\b(beneficiary|merchant\s*name|account\s*holder|a/c\s*name)\b", corpus, re.IGNORECASE))

        for pm in stored_modes:
            if isinstance(pm, dict):
                m_name = pm.get("payment_mode") or pm.get("mode")
                if m_name and m_name not in observed_modes:
                    observed_modes.append(m_name)
                if pm.get("masked_value") and "@" in str(pm["masked_value"]):
                    # Masked VPA already recorded by Agent 4 DOM pass; also scan full text below for exact VPA
                    pass

        for mode_label, pat in WEBSITE_PAYMENT_MODE_PATTERNS:
            if pat.search(corpus):
                if mode_label not in inferred_modes and mode_label not in observed_modes:
                    inferred_modes.append(mode_label)

        base_meta = {
            "complaint_id": comp_id,
            "complaint_code": comp_code,
            "case_id": case_id,
            "case_code": case_code,
            "district": "Website Inspection",
            "category": "Website Payment Collection",
            "indicator_id": None,
            "indicator_code": None,
            "payment_identifier_id": None,
            "website_inspection_id": insp_id,
            "website_inspection_code": insp_code,
            "source_url_defanged": final_url,
            "screenshot_evidence_code": shot_code,
            "extracted_at": inspected_at,
            "is_demo_record": False,
        }

        # 1. UPI handles in DOM text (Observed)
        for m in re.finditer(r"\b([a-zA-Z0-9._+-]{2,64})@([a-zA-Z0-9]{2,32})\b", visible_text):
            vpa = m.group(0)
            psp = m.group(2).lower()
            if "." in psp:
                continue
            local_candidates.append(
                {
                    **base_meta,
                    "hint_type": "UPI ID",
                    "raw_value": vpa,
                    "payment_mode": "UPI",
                    "evidence_tier": "Observed",
                    "extraction_method": "website_dom_upi_extract",
                    "source_origin": "website_inspection_dom",
                }
            )
            if "UPI" not in observed_modes:
                observed_modes.append("UPI")

        # 2. UPI QR URIs (upi://pay?pa=...) or QR links
        for m in re.finditer(r"upi://pay\?[^\s\"'<>]+", f"{visible_text} {' '.join(str(x) for x in sample_links)}", re.IGNORECASE):
            qr_uri = m.group(0)
            local_candidates.append(
                {
                    **base_meta,
                    "hint_type": "QR Payment Reference",
                    "raw_value": qr_uri,
                    "payment_mode": "UPI QR",
                    "evidence_tier": "Observed",
                    "extraction_method": "website_qr_uri_extract",
                    "source_origin": "website_inspection_dom",
                }
            )
            if "UPI QR" not in observed_modes:
                observed_modes.append("UPI QR")

        # 3. Payment Gateway / Payment Links from inspected DOM links & text
        for raw_lk in sample_links:
            lk_clean = str(raw_lk).replace("[.]", ".").replace("hxxps://", "https://").replace("hxxp://", "http://")
            try:
                host = (urlsplit(lk_clean).hostname or "").lower().rstrip(".")
            except ValueError:
                host = ""
            matched_gw = next(
                (gw_name for gw_dom, gw_name in KNOWN_PAYMENT_GATEWAY_DOMAINS.items() if host == gw_dom or host.endswith("." + gw_dom)),
                None,
            )
            is_pay_path = bool(re.search(r"/(?:pay|checkout|payment|order-pay|upi|qr)\b", lk_clean, re.IGNORECASE))
            if matched_gw or is_pay_path:
                local_candidates.append(
                    {
                        **base_meta,
                        "hint_type": "Payment Link",
                        "raw_value": lk_clean,
                        "payment_mode": "Payment Gateway" if matched_gw else "Payment Links",
                        "evidence_tier": "Observed",
                        "extraction_method": "website_dom_payment_link",
                        "source_origin": "website_inspection_link",
                    }
                )
                if matched_gw:
                    gateway_names.append(matched_gw)
                    gateway_domains.append(defang_text(host))
                    if "Payment Gateway" not in observed_modes:
                        observed_modes.append("Payment Gateway")
                elif "Payment Links" not in observed_modes:
                    observed_modes.append("Payment Links")

        # 4. Cryptocurrency / Virtual Digital Asset Addresses
        for rx, c_mode in (
            (r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", "Cryptocurrency/VDA"),
            (r"\b0x[a-fA-F0-9]{40}\b", "Cryptocurrency/VDA"),
            (r"\bT[1-9A-HJ-NP-Z]{33}\b", "Cryptocurrency/VDA"),
        ):
            for m in re.finditer(rx, visible_text):
                local_candidates.append(
                    {
                        **base_meta,
                        "hint_type": "Crypto Wallet",
                        "raw_value": m.group(0),
                        "payment_mode": c_mode,
                        "evidence_tier": "Observed",
                        "extraction_method": "website_dom_crypto_extract",
                        "source_origin": "website_inspection_dom",
                    }
                )
                if c_mode not in observed_modes:
                    observed_modes.append(c_mode)

        # 5. Bank Accounts & IFSC Codes in webpage text
        for m in re.finditer(r"\b([A-Z]{4}0[A-Z0-9]{6})\b", visible_text, re.IGNORECASE):
            local_candidates.append(
                {
                    **base_meta,
                    "hint_type": "IFSC Code",
                    "raw_value": m.group(1),
                    "payment_mode": "Bank Account Transfer",
                    "evidence_tier": "Observed",
                    "extraction_method": "website_dom_ifsc_extract",
                    "source_origin": "website_inspection_dom",
                }
            )
            if "Bank Account Transfer" not in observed_modes:
                observed_modes.append("Bank Account Transfer")
        for m in re.finditer(
            r"(?:a/c|acct|account(?:\s*no\.?|\s*number)?|bank\s*a/c)[:\s#-]*([0-9][0-9\s-]{7,20}[0-9])\b",
            visible_text,
            re.IGNORECASE,
        ):
            local_candidates.append(
                {
                    **base_meta,
                    "hint_type": "Bank Account",
                    "raw_value": m.group(1),
                    "payment_mode": "Bank Account Transfer",
                    "evidence_tier": "Observed",
                    "extraction_method": "website_dom_bank_extract",
                    "source_origin": "website_inspection_dom",
                }
            )

        # 6. Wallet / Gateway name context (Inferred if no explicit link/ID)
        for w_name, w_pat in WALLET_PROVIDER_PATTERNS.items():
            if w_pat.search(corpus):
                local_candidates.append(
                    {
                        **base_meta,
                        "hint_type": "Wallet Reference",
                        "raw_value": w_name,
                        "payment_mode": "Wallets",
                        "evidence_tier": "Inferred",
                        "extraction_method": "website_dom_wallet_keyword",
                        "source_origin": "website_inspection_dom",
                    }
                )

        all_modes = sorted(set(observed_modes) | set(inferred_modes))
        if not all_modes and not local_candidates:
            continue

        is_anonymous = any(m in all_modes for m in {"Cryptocurrency/VDA", "Gift Cards/Vouchers"})
        has_domain_mismatch = any(gd.replace("[.]", ".") != dom for gd in gateway_domains if dom)
        suspicious_ind = bool(
            is_anonymous
            or has_domain_mismatch
            or (bool(dom_sig.get("has_login_form") or dom_sig.get("has_otp_input")) and bool(all_modes))
            or len({c["raw_value"] for c in local_candidates if c["hint_type"] in {"UPI ID", "Bank Account", "Crypto Wallet"}}) >= 3
        )

        candidates.extend(local_candidates)
        profiles.append(
            {
                "inspection_code": insp_code,
                "canonical_domain": dom,
                "defanged_domain": def_dom,
                "final_url_defanged": final_url,
                "screenshot_evidence_code": shot_code,
                "inspected_at": inspected_at,
                "payment_modes": all_modes,
                "observed_modes": sorted(set(observed_modes)),
                "inferred_modes": sorted(set(inferred_modes)),
                "payment_gateway": (
                    f"Identified ({', '.join(sorted(set(gateway_names)))})"
                    if gateway_names
                    else ("Identified (Text Reference)" if "Payment Gateway" in all_modes else "Not Identified")
                ),
                "gateway_domain": ", ".join(sorted(set(gateway_domains))) or None,
                "gateway_domain_mismatch": has_domain_mismatch,
                "beneficiary_information": "Visible" if has_beneficiary_hint else "Not Visible",
                "anonymous_payment_indicator": is_anonymous,
                "suspicious_payment_indicator": suspicious_ind,
                "unauthorised_gateway_indicator": "Requires Verification" if gateway_names or "Payment Gateway" in all_modes else "No",
                "has_login_or_otp_form": bool(dom_sig.get("has_login_form") or dom_sig.get("has_otp_input")),
                "observed_indicators_count": sum(1 for c in local_candidates if c["evidence_tier"] == "Observed"),
                "inferred_signals_count": len(inferred_modes),
                "functionality_disclaimer": (
                    "Extracted from webpage inspection text/links only; appearance of a payment mode does not confirm "
                    "live payment processing functionality, beneficiary KYC, or authorization."
                ),
            }
        )

    return candidates, profiles
