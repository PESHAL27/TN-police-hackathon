import re
from typing import Dict, List, Optional, Tuple

from app.utils.masking import mask_bank_account, mask_email, mask_phone, mask_upi

KNOWN_UPI_PSPS = {
    "ybl",
    "okaxis",
    "okicici",
    "oksbi",
    "okhdfcbank",
    "ibl",
    "axl",
    "paytm",
    "upi",
    "sbi",
    "icici",
    "hdfcbank",
    "indus",
    "apl",
    "fbl",
    "barodampay",
    "kotak",
    "waaxis",
    "wahdfcbank",
    "waicici",
    "wasbi",
    "pingpay",
    "airtel",
    "jio",
    "postbank",
    "cnrb",
    "boi",
    "pnb",
    "unionbank",
}

SOCIAL_DOMAINS = {
    "t.me",
    "telegram.me",
    "wa.me",
    "instagram.com",
    "facebook.com",
    "fb.com",
    "x.com",
    "twitter.com",
    "youtube.com",
}


def _snippet(text: str, start: int, end: int, radius: int = 45) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    frag = text[left:right].strip().replace("\n", " ")
    return f"...{frag}..." if left > 0 or right < len(text) else frag


def _mask_indicator(ind_type: str, value: str) -> str:
    if ind_type == "Phone Number":
        return mask_phone(value) or "****"
    if ind_type == "Email Address":
        return mask_email(value) or "****"
    if ind_type == "UPI ID":
        return mask_upi(value) or "****"
    if ind_type == "Bank Account":
        if "/" in value:
            ifsc, acct = value.split("/", 1)
            return f"{ifsc.strip()} / {mask_bank_account(acct.strip())}"
        if re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", value.strip(), re.IGNORECASE):
            return value.strip().upper()
        return mask_bank_account(value) or "****"
    if ind_type == "Transaction ID":
        cleaned = value.strip()
        return f"{cleaned[:3]}***{cleaned[-4:]}" if len(cleaned) > 7 else "****"
    return value


def extract_all_indicators(
    text: str,
    existing_domain: Optional[str] = None,
    existing_upi: Optional[str] = None,
) -> List[Dict]:
    """
    Deterministically extract and validate cybercrime indicators from complaint text.
    Never treats ordinary numbers as phone numbers without phone context or valid Indian mobile format.
    Never claims an extracted indicator is verified malicious merely by appearance.
    """
    results: List[Dict] = []
    seen_keys: set[Tuple[str, str]] = set()

    def add_indicator(
        ind_type: str,
        raw_value: str,
        confidence: float,
        context: str,
        method: str = "deterministic_regex_context",
    ) -> None:
        cleaned = raw_value.strip().rstrip(".,;)")
        if not cleaned:
            return
        masked = _mask_indicator(ind_type, cleaned)
        key = (ind_type, masked.lower())
        if key in seen_keys:
            return
        seen_keys.add(key)
        results.append(
            {
                "indicator_type": ind_type,
                "raw_value": cleaned,
                "masked_value": masked,
                "confidence": confidence,
                "extraction_method": method,
                "source_context": context,
                "verification_status": "Reported in Complaint (Unverified)",
            }
        )

    source = text or ""

    # 1. URLs (including defanged [.] syntax)
    url_pattern = re.compile(
        r"(https?://[a-zA-Z0-9.-]+(?:\[\.\][a-zA-Z0-9-]+)*(?:/[^\s,;)\"']*)?)",
        re.IGNORECASE,
    )
    extracted_url_hosts = set()
    for m in url_pattern.finditer(source):
        url_val = m.group(1)
        host = url_val.split("://", 1)[1].split("/", 1)[0].lower()
        extracted_url_hosts.add(host)
        if any(sd in host for sd in SOCIAL_DOMAINS):
            add_indicator("Social Media", url_val, 0.88, _snippet(source, m.start(), m.end()))
        else:
            add_indicator("URL", url_val, 0.92, _snippet(source, m.start(), m.end()))
            add_indicator("Domain", host, 0.9, _snippet(source, m.start(), m.end()))

    # 2. Email addresses vs UPI IDs (handle@domain vs handle@psp)
    at_pattern = re.compile(r"\b([a-zA-Z0-9._-]{2,64})@([a-zA-Z0-9.-]{2,64})\b")
    for m in at_pattern.finditer(source):
        full_val = m.group(0)
        domain_part = m.group(2).lower()
        ctx = _snippet(source, m.start(), m.end())
        if "." in domain_part:
            add_indicator("Email Address", full_val, 0.9, ctx)
        elif domain_part in KNOWN_UPI_PSPS or re.search(
            r"\b(upi|vpa|gpay|phonepe|paytm|bhim|payment|paid|transfer)\b",
            ctx,
            re.IGNORECASE,
        ):
            add_indicator("UPI ID", full_val.lower(), 0.92, ctx)

    # 3. Standalone domains (including defanged [.] domains)
    domain_pattern = re.compile(
        r"\b([a-zA-Z0-9-]+(?:\[\.\]|\.)(?:in|com|org|net|xyz|shop|info|co\.in|gov\.in|app|online|site))\b",
        re.IGNORECASE,
    )
    for m in domain_pattern.finditer(source):
        dom = m.group(1).lower()
        # Skip email domains already captured unless domain stands alone
        before_char = source[m.start() - 1] if m.start() > 0 else " "
        if before_char == "@":
            continue
        if dom not in extracted_url_hosts:
            add_indicator("Domain", dom, 0.85, _snippet(source, m.start(), m.end()))

    # 4. Phone numbers (require +91/0 prefix OR explicit phone/contact context to avoid ordinary numbers)
    explicit_phone_pattern = re.compile(
        r"(?:(?:\+?91[\s-]?)|(?:0))([6-9]\d{4}[\s-]?\d{5})\b"
    )
    for m in explicit_phone_pattern.finditer(source):
        add_indicator("Phone Number", m.group(0), 0.92, _snippet(source, m.start(), m.end()))

    contextual_phone_pattern = re.compile(
        r"(?:phone|mobile|mob|call|called|whatsapp|sms|contact|number|no\.?)[:\s-]*([6-9]\d{9})\b",
        re.IGNORECASE,
    )
    for m in contextual_phone_pattern.finditer(source):
        add_indicator("Phone Number", m.group(1), 0.86, _snippet(source, m.start(), m.end()))

    # 5. Bank Account & IFSC references
    ifsc_pattern = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
    for m in ifsc_pattern.finditer(source):
        add_indicator("Bank Account", m.group(1), 0.9, _snippet(source, m.start(), m.end()))

    acct_pattern = re.compile(
        r"(?:a/c|acct|account(?:\s*no\.?|\s*number)?)[:\s#-]*([0-9]{9,18})\b",
        re.IGNORECASE,
    )
    for m in acct_pattern.finditer(source):
        add_indicator("Bank Account", m.group(1), 0.88, _snippet(source, m.start(), m.end()))

    # 6. Transaction IDs / UTR / RRN (require explicit transaction context)
    txn_pattern = re.compile(
        r"(?:utr|rrn|txn|transaction(?:\s*id|\s*ref)?|ref(?:\s*no\.?)?|order(?:\s*id)?)[:\s#-]*([A-Z0-9]{8,24})\b",
        re.IGNORECASE,
    )
    for m in txn_pattern.finditer(source):
        val = m.group(1)
        # Ensure at least 4 digits so English words aren't captured
        if sum(c.isdigit() for c in val) >= 4:
            add_indicator("Transaction ID", val, 0.88, _snippet(source, m.start(), m.end()))

    # 7. Social media handles (@handle with platform context)
    social_pattern = re.compile(
        r"(?:telegram|instagram|insta|whatsapp|facebook|twitter|x\.com|channel|handle|group)[^@\n]{0,30}(@[a-zA-Z0-9_]{4,32})\b",
        re.IGNORECASE,
    )
    for m in social_pattern.finditer(source):
        add_indicator("Social Media", m.group(1), 0.82, _snippet(source, m.start(), m.end()))

    # Merge explicit structured fields stored on the complaint row without inventing data
    if existing_domain and existing_domain.strip():
        add_indicator(
            "Domain",
            existing_domain.strip(),
            0.95,
            "Structured complaint record field: suspect_domain",
            method="structured_complaint_field",
        )
    if existing_upi and existing_upi.strip():
        add_indicator(
            "UPI ID",
            existing_upi.strip(),
            0.95,
            "Structured complaint record field: suspect_upi",
            method="structured_complaint_field",
        )

    return results
