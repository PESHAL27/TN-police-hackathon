from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from app.core.config import get_settings


class BlacklistProviderAdapter(ABC):
    """Authorised blacklist / threat-intelligence adapter interface."""

    provider_name: str = "BaseAdapter"

    @abstractmethod
    def is_configured(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def check_domain(
        self, canonical_domain: str, local_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        raise NotImplementedError


class LocalInternalBlacklistAdapter(BlacklistProviderAdapter):
    """Checks internal local SQLite ThreatIntelligenceRecord rows (excluding seeded demo samples)."""

    provider_name = "LocalInternalDatabase"

    def is_configured(self) -> bool:
        return True

    def check_domain(
        self, canonical_domain: str, local_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        clean_dom = (canonical_domain or "").strip().lower()
        ctx = local_context or {}
        threats = ctx.get("threat_records") or []
        matched = []
        for tr in threats:
            ind_norm = str(tr.get("indicator") or "").replace("[.]", ".").lower()
            summary_l = str(tr.get("summary") or "").lower()
            is_sample = "sample" in summary_l or "sample" in str(tr.get("blacklist_hits") or "").lower()
            if not is_sample and clean_dom and clean_dom in ind_norm:
                matched.append(tr)

        if matched:
            return {
                "provider_name": self.provider_name,
                "configured": True,
                "status": "checked",
                "match_status": "Reported",
                "is_confirmed_match": False,
                "lookup_timestamp": ts,
                "reference": ", ".join(m.get("record_code") or "THR" for m in matched[:3]),
                "detail": f"Matched {len(matched)} internal non-demo threat record(s); requires officer verification.",
            }
        return {
            "provider_name": self.provider_name,
            "configured": True,
            "status": "checked",
            "match_status": "Not Found",
            "is_confirmed_match": False,
            "lookup_timestamp": ts,
            "reference": None,
            "detail": "No operational internal blacklist matches recorded.",
        }


class URLhausBlacklistAdapter(BlacklistProviderAdapter):
    """Adapter for abuse.ch URLhaus API (requires URLHAUS_AUTH_KEY)."""

    provider_name = "abuse.ch URLhaus"

    def is_configured(self) -> bool:
        settings = get_settings()
        return bool(settings.urlhaus_auth_key and settings.urlhaus_auth_key.strip())

    def check_domain(
        self, canonical_domain: str, local_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        if not self.is_configured():
            return {
                "provider_name": self.provider_name,
                "configured": False,
                "status": "not_configured",
                "match_status": "Unknown",
                "is_confirmed_match": False,
                "lookup_timestamp": ts,
                "reference": None,
                "detail": "Not configured (URLHAUS_AUTH_KEY missing).",
            }
        key = get_settings().urlhaus_auth_key.strip()
        try:
            with httpx.Client(timeout=6.0) as client:
                r = client.post(
                    "https://urlhaus-api.abuse.ch/v1/host/",
                    headers={"Auth-Key": key},
                    data={"host": canonical_domain},
                )
                r.raise_for_status()
                data = r.json()
                q_status = data.get("query_status")
                if q_status == "ok" and data.get("urls"):
                    return {
                        "provider_name": self.provider_name,
                        "configured": True,
                        "status": "checked",
                        "match_status": "Confirmed Blacklisted",
                        "is_confirmed_match": True,
                        "lookup_timestamp": ts,
                        "reference": data.get("urlhaus_reference"),
                        "detail": f"URLhaus listed {len(data.get('urls') or [])} URL(s) on host.",
                    }
                return {
                    "provider_name": self.provider_name,
                    "configured": True,
                    "status": "checked",
                    "match_status": "Not Found",
                    "is_confirmed_match": False,
                    "lookup_timestamp": ts,
                    "reference": None,
                    "detail": f"URLhaus query_status={q_status}.",
                }
        except Exception as exc:
            return {
                "provider_name": self.provider_name,
                "configured": True,
                "status": "unavailable",
                "match_status": "Unknown",
                "is_confirmed_match": False,
                "lookup_timestamp": ts,
                "reference": None,
                "detail": f"URLhaus lookup error ({type(exc).__name__}).",
            }


class VirusTotalBlacklistAdapter(BlacklistProviderAdapter):
    """Adapter for VirusTotal v3 Domain Intelligence API (requires VIRUSTOTAL_API_KEY)."""

    provider_name = "VirusTotal"

    def is_configured(self) -> bool:
        settings = get_settings()
        return bool(settings.virustotal_api_key and settings.virustotal_api_key.strip())

    def check_domain(
        self, canonical_domain: str, local_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        if not self.is_configured():
            return {
                "provider_name": self.provider_name,
                "configured": False,
                "status": "not_configured",
                "match_status": "Unknown",
                "is_confirmed_match": False,
                "lookup_timestamp": ts,
                "reference": None,
                "detail": "Not configured (VIRUSTOTAL_API_KEY missing).",
            }
        key = get_settings().virustotal_api_key.strip()
        try:
            with httpx.Client(timeout=6.0) as client:
                r = client.get(
                    f"https://www.virustotal.com/api/v3/domains/{canonical_domain}",
                    headers={"x-apikey": key},
                )
                if r.status_code == 404:
                    return {
                        "provider_name": self.provider_name,
                        "configured": True,
                        "status": "checked",
                        "match_status": "Not Found",
                        "is_confirmed_match": False,
                        "lookup_timestamp": ts,
                        "reference": None,
                        "detail": "Domain not present in VirusTotal database.",
                    }
                r.raise_for_status()
                attrs = (r.json().get("data") or {}).get("attributes") or {}
                stats = attrs.get("last_analysis_stats") or {}
                mal = int(stats.get("malicious") or 0)
                susp = int(stats.get("suspicious") or 0)
                if mal >= 2:
                    m_status, confirmed = "Confirmed Blacklisted", True
                elif mal == 1 or susp >= 2:
                    m_status, confirmed = "Suspected", False
                else:
                    m_status, confirmed = "Not Found", False
                return {
                    "provider_name": self.provider_name,
                    "configured": True,
                    "status": "checked",
                    "match_status": m_status,
                    "is_confirmed_match": confirmed,
                    "lookup_timestamp": ts,
                    "reference": f"vt://domain/{canonical_domain}",
                    "detail": f"malicious={mal}, suspicious={susp}.",
                }
        except Exception as exc:
            return {
                "provider_name": self.provider_name,
                "configured": True,
                "status": "unavailable",
                "match_status": "Unknown",
                "is_confirmed_match": False,
                "lookup_timestamp": ts,
                "reference": None,
                "detail": f"VirusTotal lookup error ({type(exc).__name__}).",
            }


class GoogleSafeBrowsingAdapter(BlacklistProviderAdapter):
    """Adapter for Google Safe Browsing v4 Lookup API (requires GOOGLE_SAFE_BROWSING_API_KEY)."""

    provider_name = "Google Safe Browsing"

    def is_configured(self) -> bool:
        settings = get_settings()
        return bool(settings.google_safe_browsing_api_key and settings.google_safe_browsing_api_key.strip())

    def check_domain(
        self, canonical_domain: str, local_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        if not self.is_configured():
            return {
                "provider_name": self.provider_name,
                "configured": False,
                "status": "not_configured",
                "match_status": "Unknown",
                "is_confirmed_match": False,
                "lookup_timestamp": ts,
                "reference": None,
                "detail": "Not configured (GOOGLE_SAFE_BROWSING_API_KEY missing).",
            }
        key = get_settings().google_safe_browsing_api_key.strip()
        try:
            with httpx.Client(timeout=6.0) as client:
                r = client.post(
                    f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
                    json={
                        "client": {"clientId": "cyber-patrol-ai", "clientVersion": "1.0.0"},
                        "threatInfo": {
                            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                            "platformTypes": ["ANY_PLATFORM"],
                            "threatEntryTypes": ["URL"],
                            "threatEntries": [{"url": f"https://{canonical_domain}/"}],
                        },
                    },
                )
                r.raise_for_status()
                matches = r.json().get("matches") or []
                if matches:
                    return {
                        "provider_name": self.provider_name,
                        "configured": True,
                        "status": "checked",
                        "match_status": "Confirmed Blacklisted",
                        "is_confirmed_match": True,
                        "lookup_timestamp": ts,
                        "reference": matches[0].get("threatType"),
                        "detail": f"Matched {len(matches)} Safe Browsing threat entry(s).",
                    }
                return {
                    "provider_name": self.provider_name,
                    "configured": True,
                    "status": "checked",
                    "match_status": "Not Found",
                    "is_confirmed_match": False,
                    "lookup_timestamp": ts,
                    "reference": None,
                    "detail": "No Safe Browsing threat matches.",
                }
        except Exception as exc:
            return {
                "provider_name": self.provider_name,
                "configured": True,
                "status": "unavailable",
                "match_status": "Unknown",
                "is_confirmed_match": False,
                "lookup_timestamp": ts,
                "reference": None,
                "detail": f"Safe Browsing lookup error ({type(exc).__name__}).",
            }


def run_blacklist_checks(
    canonical_domain: str,
    enable_external: bool = False,
    local_context: Optional[Dict[str, Any]] = None,
    adapters: Optional[List[BlacklistProviderAdapter]] = None,
) -> List[Dict[str, Any]]:
    """
    Execute internal and (if enabled + configured) external blacklist adapters.
    Unconfigured providers explicitly return 'not_configured' / 'Unknown'.
    """
    active_adapters: List[BlacklistProviderAdapter] = list(
        adapters
        or [
            LocalInternalBlacklistAdapter(),
            URLhausBlacklistAdapter(),
            VirusTotalBlacklistAdapter(),
            GoogleSafeBrowsingAdapter(),
        ]
    )
    results: List[Dict[str, Any]] = []
    for adapter in active_adapters:
        if not enable_external and adapter.provider_name != "LocalInternalDatabase":
            results.append(
                {
                    "provider_name": adapter.provider_name,
                    "configured": adapter.is_configured(),
                    "status": "not_checked_disabled",
                    "match_status": "Unknown",
                    "is_confirmed_match": False,
                    "lookup_timestamp": datetime.now(timezone.utc).isoformat(),
                    "reference": None,
                    "detail": "External blacklist check disabled for passive baseline run.",
                }
            )
            continue
        results.append(adapter.check_domain(canonical_domain, local_context=local_context))
    return results
