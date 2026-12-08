import hashlib
import ipaddress
import re
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from app.agents.threat_intelligence.normalizer import is_masked_placeholder

MULTI_PART_PUBLIC_SUFFIXES = {
    "co.in",
    "gov.in",
    "nic.in",
    "org.in",
    "net.in",
    "ac.in",
    "edu.in",
    "res.in",
    "co.uk",
    "org.uk",
    "gov.uk",
    "com.au",
    "co.nz",
    "com.sg",
}


def refang_url_or_domain(value: str) -> str:
    """Refang bracketed dots and hxxp schemes strictly for local parsing (never fetched)."""
    cleaned = (value or "").strip().rstrip(".,;)\"'")
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    return cleaned


def defang_text(value: str) -> str:
    """Return a non-clickable defanged representation so analysts cannot click live URLs."""
    text = (value or "").strip()
    if "[.]" in text:
        return text
    # Replace dots inside authority/host while preserving protocol visually safe
    text = re.sub(r"^https://", "hxxps://", text, flags=re.IGNORECASE)
    text = re.sub(r"^http://", "hxxp://", text, flags=re.IGNORECASE)
    return text.replace(".", "[.]")


def split_registered_and_subdomain(hostname: str) -> Tuple[str, str]:
    """
    Split a canonical lowercase hostname into (registered_domain, subdomain).
    Handles IPv4/IPv6 literals and multi-part public suffixes such as .co.in / .gov.in.
    """
    try:
        ipaddress.ip_address(hostname)
        return hostname, ""
    except ValueError:
        pass

    labels = [lbl for lbl in hostname.split(".") if lbl]
    if len(labels) <= 1:
        return hostname, ""
    if len(labels) == 2:
        return hostname, ""

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        reg_dom = ".".join(labels[-3:])
        sub = ".".join(labels[:-3])
        return reg_dom, sub

    reg_dom = last_two
    sub = ".".join(labels[:-2])
    return reg_dom, sub


def _insufficient_result(
    original: str,
    indicator_type: str,
    status: str,
    note: str,
    scheme: Optional[str] = None,
    hostname: Optional[str] = None,
    port: Optional[int] = None,
    path: str = "",
    query_keys: Optional[list] = None,
    is_ip_literal: bool = False,
    is_masked: bool = False,
    is_incomplete: bool = False,
) -> Dict[str, Any]:
    return {
        "original_value": original,
        "defanged_value": defang_text(original),
        "indicator_type": indicator_type,
        "scheme": scheme,
        "hostname": hostname,
        "registered_domain": None,
        "subdomain": None,
        "port": port,
        "path": path,
        "query_keys": query_keys or [],
        "canonical_domain": None,
        "canonical_url": None,
        "domain_hash": "",
        "is_ip_literal": is_ip_literal,
        "is_idn": False,
        "is_masked": is_masked,
        "is_incomplete": is_incomplete,
        "correlation_eligible": False,
        "matching_status": status,
        "sufficiency_note": note,
    }


def parse_and_normalize_website(raw_value: str, hint_type: str = "URL") -> Optional[Dict[str, Any]]:
    """
    Safely normalize a URL, IDN, IPv4, or domain string without performing any network or DNS resolution.
    - Preserves original reported value and defanged presentation.
    - Extracts hostname, registered_domain, subdomain, scheme, port, path, and query keys.
    - Handles Unicode IDNs via local Punycode (IDNA) conversion so Unicode and xn-- forms align.
    - Marks masked, malformed, bare-suffix, or incomplete domains with correlation_eligible=False.
    """
    original = (raw_value or "").strip()
    if not original:
        return None

    inferred_type = hint_type if hint_type in {"URL", "Domain"} else "Domain"

    # Handle masked placeholders explicitly
    if is_masked_placeholder(original):
        return _insufficient_result(
            original=original,
            indicator_type=inferred_type,
            status="insufficient_masked_value",
            note="Masked URL/domain value only; insufficient for exact domain correlation.",
            is_masked=True,
        )

    refanged = refang_url_or_domain(original)
    if any(ch.isspace() for ch in refanged):
        return _insufficient_result(
            original=original,
            indicator_type=inferred_type,
            status="insufficient_incomplete_value",
            note="Malformed URL/domain containing whitespace; excluded from exact correlation.",
            is_incomplete=True,
        )

    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", refanged))
    try:
        parsed = urlparse(refanged if has_scheme else f"http://{refanged}")
        scheme = parsed.scheme.lower() if has_scheme else None
        raw_host = (parsed.hostname or "").strip(".").lower()
        raw_port = parsed.port if has_scheme else None
    except ValueError:
        return _insufficient_result(
            original=original,
            indicator_type=inferred_type,
            status="insufficient_incomplete_value",
            note="Malformed URL authority or invalid port; excluded from exact correlation.",
            is_incomplete=True,
        )

    path = parsed.path or ""
    if path == "/":
        path = ""
    elif len(path) > 1:
        path = path.rstrip("/")

    query_keys = []
    if parsed.query:
        for pair in parsed.query.split("&"):
            k = pair.split("=", 1)[0].strip()
            if k:
                query_keys.append(k)

    # Reject email/UPI style addresses mistakenly routed without scheme
    if not raw_host or ("@" in (parsed.netloc or "") and not has_scheme):
        return _insufficient_result(
            original=original,
            indicator_type=inferred_type,
            status="insufficient_incomplete_value",
            note="Incomplete or malformed domain/URL; excluded from exact correlation.",
            scheme=scheme,
            port=raw_port,
            path=path,
            query_keys=query_keys,
            is_incomplete=True,
        )

    is_ip_literal = False
    try:
        ipaddress.ip_address(raw_host)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    # Local pure-algorithmic IDNA conversion (zero network/DNS lookup)
    is_unicode_idn = any(ord(ch) > 127 for ch in raw_host)
    if not is_ip_literal and is_unicode_idn:
        try:
            raw_host = raw_host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return _insufficient_result(
                original=original,
                indicator_type="URL" if has_scheme or path else "Domain",
                status="insufficient_incomplete_value",
                note="Invalid internationalized domain encoding; excluded from exact correlation.",
                scheme=scheme,
                port=raw_port,
                path=path,
                query_keys=query_keys,
                is_incomplete=True,
            )

    canonical_host = raw_host[4:] if raw_host.startswith("www.") and not is_ip_literal else raw_host

    valid_host = is_ip_literal
    if not valid_host:
        labels = canonical_host.split(".")
        valid_host = (
            len(labels) >= 2
            and len(canonical_host) <= 253
            and canonical_host not in MULTI_PART_PUBLIC_SUFFIXES
            and all(
                bool(lbl)
                and 1 <= len(lbl) <= 63
                and bool(re.fullmatch(r"[a-z0-9-]+", lbl))
                and not lbl.startswith("-")
                and not lbl.endswith("-")
                for lbl in labels
            )
            and len(labels[-1]) >= 2
            and not labels[-1].isdigit()
        )

    if not valid_host:
        return _insufficient_result(
            original=original,
            indicator_type="URL" if has_scheme or path else "Domain",
            status="insufficient_incomplete_value",
            note="Incomplete, bare-suffix, or malformed hostname; excluded from exact correlation.",
            scheme=scheme,
            hostname=canonical_host or None,
            port=raw_port,
            path=path,
            query_keys=query_keys,
            is_ip_literal=is_ip_literal,
            is_incomplete=True,
        )

    registered_domain, subdomain = split_registered_and_subdomain(canonical_host)
    # Match Threat Intelligence canonical Domain digest: sha256(f"Domain::{canonical_host}")
    domain_hash = hashlib.sha256(f"Domain::{canonical_host}".encode("utf-8")).hexdigest()

    effective_scheme = scheme or "https"
    port_suffix = f":{raw_port}" if raw_port else ""
    query_str = f"?{parsed.query}" if parsed.query else ""
    canonical_url = (
        f"{effective_scheme}://{canonical_host}{port_suffix}{path}{query_str}"
        if (has_scheme or path or parsed.query)
        else None
    )

    return {
        "original_value": original,
        "defanged_value": defang_text(refanged if has_scheme else canonical_host),
        "indicator_type": "URL" if (has_scheme or path or parsed.query) else "Domain",
        "scheme": scheme,
        "hostname": canonical_host,
        "registered_domain": registered_domain,
        "subdomain": subdomain,
        "port": raw_port,
        "path": path,
        "query_keys": query_keys,
        "canonical_domain": canonical_host,
        "canonical_url": canonical_url,
        "domain_hash": domain_hash,
        "is_ip_literal": is_ip_literal,
        "is_idn": is_unicode_idn or ("xn--" in canonical_host),
        "is_masked": False,
        "is_incomplete": False,
        "correlation_eligible": True,
        "matching_status": "exact_canonical_ready",
        "sufficiency_note": "Valid canonical hostname available for passive pattern analysis and exact correlation.",
    }
