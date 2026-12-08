import ipaddress
import socket
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "instance-data",
}

BLOCKED_HOSTNAME_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)

ALLOWED_PORTS = {80, 443, 8080, 8443}

DANGEROUS_DOWNLOAD_EXTENSIONS = (
    ".apk",
    ".exe",
    ".msi",
    ".dmg",
    ".bat",
    ".cmd",
    ".ps1",
    ".sh",
    ".scr",
    ".dll",
    ".iso",
)

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
NAT64_LOCAL_USE = ipaddress.ip_network("64:ff9b:1::/48")
AWS_METADATA_IPS = {"169.254.169.254", "169.254.170.2", "fd00:ec2::254"}


def _refang_url(raw: str) -> str:
    val = (raw or "").strip()
    val = val.replace("[.]", ".").replace("(.)", ".")
    if val.lower().startswith("hxxps://"):
        val = "https://" + val[8:]
    elif val.lower().startswith("hxxp://"):
        val = "http://" + val[7:]
    if "://" not in val and "." in val:
        val = "https://" + val
    return val


def _is_ip_blocked(ip_str: str) -> Tuple[bool, str]:
    try:
        ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True, "Invalid IP literal."

    if str(ip_obj) in AWS_METADATA_IPS:
        return True, f"Cloud metadata IP blocked ({ip_obj})."
    if ip_obj.is_loopback:
        return True, f"Loopback IP blocked ({ip_obj})."
    if ip_obj.is_private:
        return True, f"Private network IP blocked ({ip_obj})."
    if ip_obj.is_link_local:
        return True, f"Link-local IP blocked ({ip_obj})."
    if ip_obj.is_multicast:
        return True, f"Multicast IP blocked ({ip_obj})."
    if ip_obj.is_reserved:
        return True, f"Reserved IP blocked ({ip_obj})."
    if ip_obj.is_unspecified:
        return True, f"Unspecified IP blocked ({ip_obj})."
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return True, f"CGNAT IP range blocked ({ip_obj})."
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped:
            return _is_ip_blocked(str(ip_obj.ipv4_mapped))
        if ip_obj.sixtofour:
            return _is_ip_blocked(str(ip_obj.sixtofour))
        if ip_obj.teredo:
            return True, f"Teredo tunneled IPv6 address blocked ({ip_obj})."
        if ip_obj in NAT64_WELL_KNOWN or ip_obj in NAT64_LOCAL_USE:
            return True, f"NAT64 transition IPv6 prefix blocked ({ip_obj})."
    if not ip_obj.is_global:
        return True, f"Non-public/non-global IP blocked ({ip_obj})."
    return False, ""


def _default_dns_resolver(hostname: str, port: int) -> List[str]:
    infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0]:
            ip_val = str(sockaddr[0])
            if ip_val not in ips:
                ips.append(ip_val)
    return ips


def validate_url_safety(
    raw_url: str,
    resolve_dns: bool = True,
    dns_resolver: Optional[Callable[[str, int], List[str]]] = None,
    block_download_extensions: bool = True,
) -> Dict[str, Any]:
    """
    Validate a target URL against SSRF, private/loopback/metadata IPs, DNS rebinding,
    unsafe schemes, embedded credentials, non-allowlisted ports, and binary downloads.
    """
    candidate = _refang_url(raw_url)
    if not candidate:
        return {"safe": False, "reason": "Empty URL.", "reason_code": "invalid_url"}

    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return {"safe": False, "reason": "Malformed URL syntax.", "reason_code": "invalid_url"}

    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return {
            "safe": False,
            "reason": f"Disallowed scheme '{scheme}'; only http/https allowed.",
            "reason_code": "blocked_scheme",
        }

    if parsed.username or parsed.password:
        return {
            "safe": False,
            "reason": "Embedded credentials in URL are prohibited.",
            "reason_code": "blocked_credentials",
        }

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname or "*" in hostname or len(hostname) > 253:
        return {
            "safe": False,
            "reason": "Invalid, empty, or masked hostname.",
            "reason_code": "invalid_hostname",
        }

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_HOSTNAME_SUFFIXES):
        return {
            "safe": False,
            "reason": f"Local or internal hostname '{hostname}' is blocked.",
            "reason_code": "blocked_internal_host",
        }

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return {"safe": False, "reason": "Invalid port.", "reason_code": "invalid_port"}

    if port not in ALLOWED_PORTS:
        return {
            "safe": False,
            "reason": f"Port {port} is outside allowlist {sorted(ALLOWED_PORTS)}.",
            "reason_code": "blocked_port",
        }

    path_lower = (parsed.path or "").lower()
    if block_download_extensions and path_lower.endswith(DANGEROUS_DOWNLOAD_EXTENSIONS):
        return {
            "safe": False,
            "reason": "Direct binary/executable download URL blocked from headless navigation.",
            "reason_code": "blocked_download",
        }

    # Check literal IP hostname (reject numeric/octal tricks as well)
    is_literal_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_literal_ip = True
    except ValueError:
        if "." not in hostname:
            return {
                "safe": False,
                "reason": f"Single-label hostname '{hostname}' is not a public domain.",
                "reason_code": "blocked_internal_host",
            }
        # Block pure decimal / hex single-token or obfuscated numeric host representations
        labels = hostname.split(".")
        if all(lbl.isdigit() or lbl.startswith("0x") for lbl in labels):
            return {
                "safe": False,
                "reason": "Obfuscated numeric IP hostname blocked.",
                "reason_code": "blocked_obfuscated_ip",
            }

    if is_literal_ip:
        blocked, msg = _is_ip_blocked(hostname)
        if blocked:
            return {"safe": False, "reason": msg, "reason_code": "blocked_ip"}
        return {
            "safe": True,
            "normalized_url": candidate,
            "scheme": scheme,
            "hostname": hostname,
            "port": port,
            "resolved_ips": [hostname],
        }

    resolved_ips: List[str] = []
    if resolve_dns:
        resolver = dns_resolver or _default_dns_resolver
        try:
            resolved_ips = resolver(hostname, port)
        except socket.gaierror as exc:
            return {
                "safe": False,
                "reason": f"DNS resolution failed for '{hostname}': {exc}",
                "reason_code": "dns_resolution_failed",
                "hostname": hostname,
            }
        except Exception as exc:
            return {
                "safe": False,
                "reason": f"DNS validation error for '{hostname}': {type(exc).__name__}",
                "reason_code": "dns_validation_error",
                "hostname": hostname,
            }

        if not resolved_ips:
            return {
                "safe": False,
                "reason": f"No DNS A/AAAA records resolved for '{hostname}'.",
                "reason_code": "dns_no_records",
                "hostname": hostname,
            }

        for ip_val in resolved_ips:
            blocked, msg = _is_ip_blocked(ip_val)
            if blocked:
                return {
                    "safe": False,
                    "reason": f"DNS rebinding / SSRF protection triggered: {msg}",
                    "reason_code": "blocked_resolved_ip",
                    "hostname": hostname,
                    "resolved_ips": resolved_ips,
                }

    return {
        "safe": True,
        "normalized_url": candidate,
        "scheme": scheme,
        "hostname": hostname,
        "port": port,
        "resolved_ips": resolved_ips,
    }
