"""AlienVault OTX provider implementation."""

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


class OTXProvider(ThreatIntelProvider):
    """Real AlienVault OTX provider. Requires OTX_API_KEY in .env."""

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("OTX_API_KEY")

    def is_configured(self) -> bool:
        return has_usable_api_key(self.api_key) and requests is not None

    def _query(self, endpoint: str) -> dict[str, Any] | None:
        if not self.is_configured():
            return None
        url = f"https://otx.alienvault.com/api/v1/indicators/{endpoint}/general"
        headers = {"X-OTX-API-KEY": str(self.api_key)}
        try:
            response = requests.get(url, headers=headers, timeout=10)
            if response.status_code == 200:
                return response.json()
        except Exception as exc:
            logger.warning("OTX API request failed: %s", exc)
        return None

    def lookup_ip(self, ip: str) -> ThreatIntelResult | None:
        return self._parse_result(self._query(f"IPv4/{quote(str(ip).strip(), safe='')}"), ip, "ip")

    def lookup_domain(self, domain: str) -> ThreatIntelResult | None:
        return self._parse_result(self._query(f"domain/{quote(str(domain).strip(), safe='')}"), domain, "domain")

    def lookup_hash(self, file_hash: str) -> ThreatIntelResult | None:
        return self._parse_result(self._query(f"file/{quote(str(file_hash).strip(), safe='')}"), file_hash, "hash")

    def _parse_result(self, data: dict[str, Any] | None, indicator: str, indicator_type: str) -> ThreatIntelResult | None:
        if not data:
            return None
        pulse_info = data.get("pulse_info") or {}
        count_value = pulse_info.get("count") if isinstance(pulse_info, dict) else None
        count = count_value if isinstance(count_value, (int, float)) and not isinstance(count_value, bool) else None
        malicious = count > 0 if count is not None else None
        network_signature = {
            key: data[key]
            for key in ("asn", "country", "region", "city", "latitude", "longitude")
            if data.get(key) not in (None, "", [], {})
        }
        raw: dict[str, Any] = {}
        if count is not None:
            raw["pulse_count"] = count
        if network_signature:
            raw["network_signature"] = network_signature
        for key in ("validation", "whois"):
            if data.get(key) not in (None, "", [], {}):
                raw[key] = data[key]
        return ThreatIntelResult(
            provider=self.name,
            indicator=indicator,
            indicator_type=indicator_type,
            malicious=malicious,
            confidence=None,  # pulses rather than percentage
            tags=data.get("tags") or [],
            raw=raw,
        )

