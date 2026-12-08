import hashlib
import re
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from app.utils.masking import mask_bank_account, mask_email, mask_phone, mask_upi

SUPPORTED_INDICATOR_TYPES = {
    "Phone Number",
    "Email Address",
    "Domain",
    "URL",
    "UPI ID",
    "Bank Account",
    "Transaction ID",
    "Social Media",
}

TYPE_ALIASES = {
    "phone": "Phone Number",
    "phone number": "Phone Number",
    "mobile": "Phone Number",
    "email": "Email Address",
    "email address": "Email Address",
    "domain": "Domain",
    "url": "URL",
    "upi": "UPI ID",
    "upi id": "UPI ID",
    "bank account": "Bank Account",
    "bank": "Bank Account",
    "ifsc": "Bank Account",
    "transaction id": "Transaction ID",
    "utr": "Transaction ID",
    "rrn": "Transaction ID",
    "social media": "Social Media",
    "social": "Social Media",
}


def canonicalize_type(raw_type: str) -> Optional[str]:
    key = (raw_type or "").strip().lower()
    if key in TYPE_ALIASES:
        return TYPE_ALIASES[key]
    for supported in SUPPORTED_INDICATOR_TYPES:
        if supported.lower() == key:
            return supported
    return None


def is_masked_placeholder(value: str) -> bool:
    """Detect masked strings so partial masked values are never mistakenly exact-matched."""
    return "***" in value or "****" in value


def mask_value_for_type(ind_type: str, value: str) -> str:
    if is_masked_placeholder(value):
        return value
    if ind_type == "Phone Number":
        return mask_phone(value) or "****"
    if ind_type == "Email Address":
        return mask_email(value) or "****"
    if ind_type == "UPI ID":
        return mask_upi(value) or "****"
    if ind_type == "Bank Account":
        if "/" in value:
            ifsc, acct = value.split("/", 1)
            return f"{ifsc.strip().upper()} / {mask_bank_account(acct.strip())}"
        if re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", value.strip(), re.IGNORECASE):
            return value.strip().upper()
        return mask_bank_account(value) or "****"
    if ind_type == "Transaction ID":
        cleaned = value.strip().upper()
        return f"{cleaned[:3]}***{cleaned[-4:]}" if len(cleaned) > 7 else "****"
    return value


def normalize_indicator(raw_type: str, raw_value: str) -> Optional[Dict[str, str]]:
    """
    Type-aware normalization returning canonical type, normalized internal value (for exact comparison),
    SHA-256 normalized_hash (safe for indexing/matching), and masked_value (safe for APIs/logs).
    Returns None if value is invalid, empty, or an unmatchable masked placeholder.
    """
    ctype = canonicalize_type(raw_type)
    if not ctype or not raw_value:
        return None

    val = raw_value.strip()
    if not val or is_masked_placeholder(val):
        return None

    normalized: Optional[str] = None

    if ctype == "Phone Number":
        digits = re.sub(r"\D", "", val)
        if len(digits) == 10 and digits[0] in "6789":
            normalized = f"+91{digits}"
        elif len(digits) == 11 and digits.startswith("0") and digits[1] in "6789":
            normalized = f"+91{digits[1:]}"
        elif len(digits) == 12 and digits.startswith("91") and digits[2] in "6789":
            normalized = f"+{digits}"
        elif 10 <= len(digits) <= 15 and val.startswith("+"):
            normalized = f"+{digits}"
        else:
            return None

    elif ctype == "Email Address":
        lowered = val.lower()
        if not re.fullmatch(r"[a-z0-9._%+-]{2,64}@[a-z0-9.-]+\.[a-z]{2,24}", lowered):
            return None
        normalized = lowered

    elif ctype == "UPI ID":
        lowered = val.lower()
        if not re.fullmatch(r"[a-z0-9._+-]{2,64}@[a-z0-9]{2,32}", lowered):
            return None
        normalized = lowered

    elif ctype == "Domain":
        refanged = val.replace("[.]", ".").strip(".").lower()
        refanged = re.sub(r"^(?:https?|hxxps?)://", "", refanged).split("/", 1)[0].split(":", 1)[0]
        if refanged.startswith("www."):
            refanged = refanged[4:]
        if "." not in refanged or not re.fullmatch(r"[a-z0-9.-]{3,253}", refanged):
            return None
        normalized = refanged

    elif ctype == "URL":
        refanged = val.replace("[.]", ".").strip()
        refanged = re.sub(r"^hxxps://", "https://", refanged, flags=re.IGNORECASE)
        refanged = re.sub(r"^hxxp://", "http://", refanged, flags=re.IGNORECASE)
        if not re.match(r"^https?://", refanged, re.IGNORECASE):
            return None
        parsed = urlparse(refanged)
        host = (parsed.hostname or "").lower()
        if not host or "." not in host:
            return None
        if host.startswith("www."):
            host = host[4:]
        path = parsed.path.rstrip("/") or ""
        query = f"?{parsed.query}" if parsed.query else ""
        normalized = f"{parsed.scheme.lower()}://{host}{path}{query}"

    elif ctype == "Bank Account":
        cleaned = re.sub(r"\s+", "", val).upper()
        if re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", cleaned):
            normalized = f"IFSC:{cleaned}"
        else:
            digits = re.sub(r"\D", "", cleaned)
            if not (9 <= len(digits) <= 18):
                return None
            normalized = f"ACCT:{digits}"

    elif ctype == "Transaction ID":
        cleaned = re.sub(r"[^A-Za-z0-9]", "", val).upper()
        if len(cleaned) < 8 or sum(c.isdigit() for c in cleaned) < 4:
            return None
        normalized = cleaned

    elif ctype == "Social Media":
        lowered = val.lower().replace("[.]", ".")
        if lowered.startswith(("http", "hxxp")):
            lowered = re.sub(r"^hxxps://", "https://", lowered)
            lowered = re.sub(r"^hxxp://", "http://", lowered)
            parsed = urlparse(lowered)
            host = (parsed.hostname or "").lower()
            if host.startswith("www."):
                host = host[4:]
            path = parsed.path.strip("/")
            if not host or not path:
                return None
            normalized = f"{host}/{path}"
        else:
            handle = lowered if lowered.startswith("@") else f"@{lowered}"
            if not re.fullmatch(r"@[a-z0-9._]{3,64}", handle):
                return None
            normalized = handle

    if not normalized:
        return None

    digest = hashlib.sha256(f"{ctype}::{normalized}".encode("utf-8")).hexdigest()
    masked = mask_value_for_type(ctype, val)

    return {
        "indicator_type": ctype,
        "normalized_value": normalized,
        "normalized_hash": digest,
        "masked_value": masked,
    }


def inspect_indicator(raw_type: str, raw_value: str) -> Optional[Dict[str, Any]]:
    """
    Collect and classify an indicator for Threat Intelligence without ever dropping masked values silently
    or fabricating unmasked values.
    - Unmasked valid indicators -> correlation_eligible=True, exact SHA-256 normalized_hash.
    - Masked placeholders (e.g., fas***@ybl, +9198400***12) -> correlation_eligible=False,
      matching_status='insufficient_masked_value', normalized_hash=''.
    """
    ctype = canonicalize_type(raw_type)
    if not ctype or not raw_value:
        return None

    val = raw_value.strip()
    if not val:
        return None

    if is_masked_placeholder(val):
        # Basic structural check so non-indicator noise with asterisks isn't kept accidentally
        if ctype in {"Email Address", "UPI ID"} and "@" not in val:
            return None
        return {
            "indicator_type": ctype,
            "canonical_value": None,
            "normalized_hash": "",
            "masked_value": val,
            "is_masked": True,
            "correlation_eligible": False,
            "matching_status": "insufficient_masked_value",
            "sufficiency_note": (
                "Masked indicator value only; insufficient for reliable exact correlation and must not be "
                "treated as proof of an identical underlying indicator."
            ),
        }

    norm = normalize_indicator(ctype, val)
    if norm is None:
        return None

    return {
        "indicator_type": norm["indicator_type"],
        "canonical_value": norm["normalized_value"],
        "normalized_hash": norm["normalized_hash"],
        "masked_value": norm["masked_value"],
        "is_masked": False,
        "correlation_eligible": True,
        "matching_status": "exact_canonical_ready",
        "sufficiency_note": "Valid canonical value available for exact normalized comparison.",
    }


def extract_host_from_url(normalized_url: str) -> Optional[str]:
    try:
        parsed = urlparse(normalized_url)
        return (parsed.hostname or "").lower() or None
    except Exception:
        return None
