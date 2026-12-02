"""AbuseIPDB provider implementation."""

from __future__ import annotations

import logging
import os
from typing import Any


from .base import ThreatIntelProvider, ThreatIntelResult, has_usable_api_key

try:
    import requests
except ImportError:
    requests = None


logger = logging.getLogger(__name__)


class AbuseIPDBProvider(ThreatIntelProvider):
    """Real AbuseIPDB provider. Requires ABUSEIPDB_API_KEY in .env.

    AbuseIPDB is specialized for IPs; domain and hash lookups are intentionally ignored.
    """

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("ABUSEIPDB_API_KEY")

    def is_configured(self) -> bool:
        return has_usable_api_key(self.api_key) and requests is not None

    def lookup_ip(self, ip: str) -> ThreatIntelResult | None:
        if not self.is_configured():
            return None
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": str(self.api_key), "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": "90"}
        try:
            response = requests.get(url, headers=headers, params=params, timeout=10)
            if response.status_code == 200:
                data = response.json().get("data", {})
                return self._parse_result(data, ip)
        except Exception as exc:
            logger.warning("AbuseIPDB API request failed: %s", exc)
        return None

    def _parse_result(self, data: dict[str, Any], ip: str) -> ThreatIntelResult:
        confidence_value = data.get("abuseConfidenceScore")
        confidence = (
            confidence_value
            if isinstance(confidence_value, (int, float)) and not isinstance(confidence_value, bool)
            else None
        )
        malicious = confidence > 0 if confidence is not None else None
        network_signature = {
            key: data[key]
            for key in ("isp", "domain", "usageType", "hostnames", "countryCode", "countryName")
            if data.get(key) not in (None, "", [], {})
        }
        raw: dict[str, Any] = {}
        if data.get("totalReports") is not None:
            raw["totalReports"] = data["totalReports"]
        if data.get("countryCode") not in (None, ""):
            raw["countryCode"] = data["countryCode"]
        if network_signature:
            raw["network_signature"] = network_signature
        for key in ("numDistinctUsers", "lastReportedAt", "isWhitelisted"):
            if data.get(key) not in (None, "", [], {}):
                raw[key] = data[key]
        return ThreatIntelResult(
            provider=self.name,
            indicator=ip,
            indicator_type="ip",
            malicious=malicious,
            confidence=confidence,
            tags=[],
            raw=raw,
        )

