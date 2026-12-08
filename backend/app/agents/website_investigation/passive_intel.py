from abc import ABC, abstractmethod
from datetime import datetime, timezone
import socket
import ssl
from typing import Any, Dict, List, Optional

import certifi
import dns.resolver
import httpx

from app.agents.website_investigation.safety_guard import validate_url_safety
from app.core.config import get_settings


def _safe_http_client(timeout: float = 5.0) -> httpx.Client:
    """Create httpx Client permitting max 3 SSRF-validated redirects."""

    def _guard_request(request: httpx.Request) -> None:
        verdict = validate_url_safety(str(request.url), resolve_dns=True, block_download_extensions=False)
        if not verdict.get("safe"):
            raise ValueError(verdict.get("reason") or "Unsafe HTTP redirect blocked.")

    return httpx.Client(
        timeout=timeout,
        follow_redirects=True,
        max_redirects=3,
        event_hooks={"request": [_guard_request]},
    )


class PassiveDomainIntelProvider(ABC):
    """
    Abstraction for passive domain intelligence lookups (WHOIS/RDAP, DNS,
    SSL/TLS certificates, IP/ASN, and local baseline records).
    """

    @abstractmethod
    def lookup_domain(
        self, domain: str, stored_websites: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Return structured passive intelligence and explicit source availability."""


class LocalBaselinePassiveProvider(PassiveDomainIntelProvider):
    """
    Deterministic passive baseline provider using locally stored database records only.
    Explicitly separates unavailable external sources from negative findings and
    marks seeded demo records as reference-only rather than verified threat verdicts.
    """

    EXTERNAL_SOURCE_KEYS = (
        "passive_dns",
        "whois_registration",
        "certificate_transparency",
        "external_reputation_feeds",
    )

    def provider_status(self) -> Dict[str, Any]:
        return {
            "provider_name": "LocalBaselinePassiveProvider",
            "mode": "deterministic_passive_baseline",
            "active_probing_allowed": False,
            "external_sources_connected": False,
            "sources": {
                "passive_dns": {
                    "status": "unavailable",
                    "detail": "External passive DNS feed not connected; DNS resolution skipped.",
                },
                "whois_registration": {
                    "status": "unavailable",
                    "detail": "External WHOIS/RDAP provider not connected.",
                },
                "certificate_transparency": {
                    "status": "unavailable",
                    "detail": "External TLS Certificate Transparency log lookup not connected.",
                },
                "external_reputation_feeds": {
                    "status": "unavailable",
                    "detail": "External URL/domain blocklist and CERT-In reputation feeds not connected.",
                },
            },
            "negative_finding_distinction": (
                "Unavailable external data means external verification has not been performed and "
                "must NOT be interpreted as proof that a domain is benign or safe."
            ),
        }

    def lookup_domain(
        self, domain: str, stored_websites: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        clean_domain = (domain or "").strip().lower()
        matching_rows = [
            w
            for w in stored_websites
            if (w.get("canonical_domain") or "").lower() == clean_domain
        ]

        demo_rows = [w for w in matching_rows if w.get("is_demo_record")]
        non_demo_rows = [w for w in matching_rows if not w.get("is_demo_record")]

        return {
            "domain": clean_domain,
            "external_sources_available": False,
            "passive_dns_status": "unavailable_not_connected",
            "whois_status": "unavailable_not_connected",
            "certificate_transparency_status": "unavailable_not_connected",
            "reputation_feed_status": "unavailable_not_connected",
            "is_negative_finding": False,
            "local_stored_website_matches": len(matching_rows),
            "demo_website_records_count": len(demo_rows),
            "investigation_website_records_count": len(non_demo_rows),
            "local_reference_records": [
                {
                    "website_id": w.get("id"),
                    "case_id": w.get("case_id"),
                    "case_code": w.get("case_code"),
                    "defanged_url": w.get("url_defanged"),
                    "recorded_reputation": w.get("reputation"),
                    "recorded_verdict": w.get("verdict"),
                    "is_demo_record": bool(w.get("is_demo_record")),
                    "authority_note": (
                        "Seeded demo schema label only — NOT authoritative external verification."
                        if w.get("is_demo_record")
                        else "Locally recorded passive analysis snapshot; unverified externally."
                    ),
                }
                for w in matching_rows
            ],
            "note": (
                "No live DNS, WHOIS, TLS, or HTTP scan was executed. External passive intelligence "
                "sources are unavailable; this does not constitute a clean/negative security finding."
            ),
        }


class ConfigurableDomainIntelProvider(LocalBaselinePassiveProvider):
    """
    Configurable passive domain intelligence collector using dnspython, RDAP,
    public-IP TLS handshake, and optional IPinfo when explicitly enabled.
    When disabled or unreachable, returns explicit 'Unavailable' / 'Not configured' states.
    """

    def __init__(self, enable_lookups: bool = False):
        self.enable_lookups = bool(enable_lookups)

    def provider_status(self) -> Dict[str, Any]:
        if not self.enable_lookups:
            return super().provider_status()
        settings = get_settings()
        return {
            "provider_name": "ConfigurableDomainIntelProvider",
            "mode": "passive_dns_rdap_tls",
            "active_probing_allowed": False,
            "external_sources_connected": True,
            "sources": {
                "dns_records": {"status": "configured", "provider": "dnspython"},
                "whois_rdap": {"status": "configured", "provider": "rdap.org"},
                "tls_certificate": {"status": "configured", "provider": "python_ssl"},
                "asn_ip_info": {
                    "status": "configured" if settings.ipinfo_token else "configured_rdap_fallback",
                    "provider": "ipinfo.io" if settings.ipinfo_token else "rdap.org/ip",
                },
            },
            "negative_finding_distinction": (
                "Failed or unavailable lookups do NOT imply a domain is benign."
            ),
        }

    def _query_dns(self, domain: str) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        records: Dict[str, List[str]] = {"A": [], "AAAA": [], "MX": [], "NS": []}
        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = 3.0
        resolver.timeout = 2.0
        had_success = False
        errors: List[str] = []

        for rtype in ("A", "AAAA", "MX", "NS"):
            try:
                ans = resolver.resolve(domain, rtype)
                had_success = True
                records[rtype] = sorted({str(rdata).rstrip(".") for rdata in ans})
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                continue
            except Exception as exc:
                errors.append(f"{rtype}:{type(exc).__name__}")

        status = "ok" if had_success else ("unavailable" if errors else "not_found")
        return {
            "provider": "dnspython",
            "lookup_timestamp": ts,
            "status": status,
            "records": records,
            "detail": "; ".join(errors) if errors else "DNS query completed.",
        }

    def _query_rdap(self, registered_domain: str) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        try:
            with _safe_http_client(timeout=6.0) as client:
                r = client.get(f"https://rdap.org/domain/{registered_domain}")
                if r.status_code == 404:
                    return {
                        "provider": "rdap.org",
                        "lookup_timestamp": ts,
                        "status": "not_found",
                        "value": {},
                        "detail": "RDAP record not found.",
                    }
                r.raise_for_status()
                data = r.json()
                creation_date = None
                expiry_date = None
                for ev in data.get("events") or []:
                    act = (ev.get("eventAction") or "").lower()
                    if act == "registration":
                        creation_date = ev.get("eventDate")
                    elif act == "expiration":
                        expiry_date = ev.get("eventDate")
                registrar = None
                for ent in data.get("entities") or []:
                    if "registrar" in (ent.get("roles") or []):
                        vcard = ent.get("vcardArray") or []
                        if len(vcard) >= 2 and isinstance(vcard[1], list):
                            for item in vcard[1]:
                                if isinstance(item, list) and item[0] == "fn" and len(item) >= 4:
                                    registrar = item[3]
                return {
                    "provider": "rdap.org",
                    "lookup_timestamp": ts,
                    "status": "ok",
                    "value": {
                        "registrar": registrar or "Unavailable",
                        "creation_date": creation_date,
                        "expiry_date": expiry_date,
                        "domain_status": data.get("status") or [],
                        "nameservers": [ns.get("ldhName") for ns in (data.get("nameservers") or []) if ns.get("ldhName")],
                    },
                    "detail": "RDAP lookup succeeded.",
                }
        except Exception as exc:
            return {
                "provider": "rdap.org",
                "lookup_timestamp": ts,
                "status": "unavailable",
                "value": {},
                "detail": f"RDAP lookup failed ({type(exc).__name__}).",
            }

    def _query_asn_ip(self, ip_addr: Optional[str]) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        if not ip_addr:
            return {
                "provider": "ip_lookup",
                "lookup_timestamp": ts,
                "status": "unavailable",
                "value": {},
                "detail": "No public A record available for ASN lookup.",
            }
        settings = get_settings()
        try:
            with _safe_http_client(timeout=6.0) as client:
                if settings.ipinfo_token:
                    r = client.get(
                        f"https://ipinfo.io/{ip_addr}/json",
                        headers={"Authorization": f"Bearer {settings.ipinfo_token.strip()}"},
                    )
                    r.raise_for_status()
                    d = r.json()
                    return {
                        "provider": "ipinfo.io",
                        "lookup_timestamp": ts,
                        "status": "ok",
                        "value": {"ip": ip_addr, "asn_org": d.get("org"), "country": d.get("country")},
                        "detail": "IPinfo lookup succeeded.",
                    }
                r = client.get(f"https://rdap.org/ip/{ip_addr}")
                r.raise_for_status()
                d = r.json()
                return {
                    "provider": "rdap.org/ip",
                    "lookup_timestamp": ts,
                    "status": "ok",
                    "value": {"ip": ip_addr, "network_name": d.get("name"), "country": d.get("country")},
                    "detail": "RDAP IP lookup succeeded.",
                }
        except Exception as exc:
            return {
                "provider": "ip_lookup",
                "lookup_timestamp": ts,
                "status": "unavailable",
                "value": {"ip": ip_addr},
                "detail": f"IP/ASN lookup failed ({type(exc).__name__}).",
            }

    def _query_tls(self, domain: str) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        safety = validate_url_safety(f"https://{domain}/", resolve_dns=True)
        if not safety.get("safe"):
            return {
                "provider": "python_ssl",
                "lookup_timestamp": ts,
                "status": "blocked",
                "value": {},
                "detail": safety.get("reason") or "Blocked by SSRF guard.",
            }
        resolved_ips = safety.get("resolved_ips") or []
        connect_target = resolved_ips[0] if resolved_ips else domain
        try:
            ctx = ssl.create_default_context(cafile=certifi.where())
            with socket.create_connection((connect_target, 443), timeout=4.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert() or {}
                    issuer = dict(x[0] for x in (cert.get("issuer") or []))
                    subject = dict(x[0] for x in (cert.get("subject") or []))
                    not_after = cert.get("notAfter")
                    expired = False
                    if not_after:
                        try:
                            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            expired = exp_dt < datetime.now(timezone.utc)
                        except ValueError:
                            pass
                    return {
                        "provider": "python_ssl",
                        "lookup_timestamp": ts,
                        "status": "ok",
                        "value": {
                            "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                            "subject_cn": subject.get("commonName"),
                            "not_before": cert.get("notBefore"),
                            "not_after": not_after,
                            "expired": expired,
                        },
                        "detail": "TLS certificate retrieved.",
                    }
        except Exception as exc:
            return {
                "provider": "python_ssl",
                "lookup_timestamp": ts,
                "status": "unavailable",
                "value": {},
                "detail": f"TLS handshake unavailable ({type(exc).__name__}).",
            }

    def lookup_domain(
        self,
        domain: str,
        stored_websites: List[Dict[str, Any]],
        registered_domain: Optional[str] = None,
    ) -> Dict[str, Any]:
        base = super().lookup_domain(domain, stored_websites)
        if not self.enable_lookups:
            return base

        clean_domain = (domain or "").strip().lower()
        reg_dom = (registered_domain or clean_domain).strip().lower()
        safety = validate_url_safety(f"https://{clean_domain}/", resolve_dns=False)
        if not safety.get("safe"):
            base["dns"] = {"status": "blocked", "detail": safety.get("reason")}
            base["rdap_whois"] = {"status": "blocked", "detail": safety.get("reason")}
            base["asn_ip"] = {"status": "blocked", "detail": safety.get("reason")}
            base["tls_ssl"] = {"status": "blocked", "detail": safety.get("reason")}
            return base

        dns_res = self._query_dns(clean_domain)
        a_recs = (dns_res.get("records") or {}).get("A") or []
        primary_ip = a_recs[0] if a_recs else None
        rdap_res = self._query_rdap(reg_dom)
        asn_res = self._query_asn_ip(primary_ip)
        tls_res = self._query_tls(clean_domain)

        base["external_sources_available"] = True
        base["passive_dns_status"] = dns_res["status"]
        base["whois_status"] = rdap_res["status"]
        base["certificate_transparency_status"] = tls_res["status"]
        base["dns"] = dns_res
        base["rdap_whois"] = rdap_res
        base["asn_ip"] = asn_res
        base["tls_ssl"] = tls_res
        base["note"] = "Domain intelligence lookups executed via configured providers."
        return base
