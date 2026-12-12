"""VirusTotal provider implementation."""

from __future__ import annotations

import logging
import os
from typing import Any
from urllib.parse import quote


from .base import ThreatIntelProvider, ThreatIntelResult, has_usable_api_key

try:
    import requests
except ImportError:
    requests = None


logger = logging.getLogger(__name__)


class VirusTotalProvider(ThreatIntelProvider):
    """Real VirusTotal provider. Requires VT_API_KEY in .env."""

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("VT_API_KEY")

    def is_configured(self) -> bool:
        return has_usable_api_key(self.api_key) and requests is not None

    def _query(self, endpoint: str) -> dict[str, Any] | None:
        if not self.is_configured():
            return None
        url = f"https://www.virustotal.com/api/v3/{endpoint}"
        headers = {"x-apikey": str(self.api_key)}
        try:
            response = requests.get(url, headers=headers, timeout=10)
            if response.status_code == 200:
                return response.json()
        except Exception as exc:
            logger.warning("VirusTotal API request failed: %s", exc)
        return None

    def lookup_ip(self, ip: str) -> ThreatIntelResult | None:
        data = self._query(f"ip_addresses/{quote(str(ip).strip(), safe='')}")
        return self._parse_result(data, ip, "ip") if data else None

    def lookup_domain(self, domain: str) -> ThreatIntelResult | None:
        data = self._query(f"domains/{quote(str(domain).strip(), safe='')}")
        return self._parse_result(data, domain, "domain") if data else None

    def lookup_hash(self, file_hash: str) -> ThreatIntelResult | None:
        data = self._query(f"files/{quote(str(file_hash).strip(), safe='')}")
        return self._parse_result(data, file_hash, "hash") if data else None

    def _parse_result(self, payload: dict[str, Any], indicator: str, indicator_type: str) -> ThreatIntelResult | None:
        try:
            attributes = payload.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats")
            if not isinstance(stats, dict):
                stats = {}
            malicious_value = stats.get("malicious")
            malicious = (
                malicious_value > 0
                if isinstance(malicious_value, (int, float))
                else None
            )
            tags = attributes.get("tags") or []
            network_signature = {
                key: attributes[key]
                for key in (
                    "network",
                    "asn",
                    "as_owner",
                    "country",
                    "continent",
                    "regional_internet_registry",
                )
                if attributes.get(key) not in (None, "", [], {})
            }
            raw: dict[str, Any] = {}
            if stats:
                raw["stats"] = stats
            if attributes.get("reputation") is not None:
                raw["reputation"] = attributes["reputation"]
            if network_signature:
                raw["network_signature"] = network_signature
            for key in ("popular_threat_classification", "whois"):
                if attributes.get(key) not in (None, "", [], {}):
                    raw[key] = attributes[key]
            return ThreatIntelResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=indicator_type,
                malicious=malicious,
                confidence=None,  # VT uses count rather than percentage confidence
                tags=tags,
                raw=raw,
            )
        except Exception:
            return None


