"""Dispatcher to query multiple Threat Intelligence providers."""

from __future__ import annotations

from typing import Iterable

from .abuseipdb import AbuseIPDBProvider
from backend.utils.ioc_extractor import is_looped_back, is_public_routable_ip
from .base import ThreatIntelProvider, ThreatIntelResult
from .otx import OTXProvider
from .virustotal import VirusTotalProvider
from .watchlist import SuspiciousIPStore

AVAILABLE_PROVIDERS: tuple[type[ThreatIntelProvider], ...] = (
    VirusTotalProvider,
    AbuseIPDBProvider,
    OTXProvider,
)


class ThreatIntelDispatcher:
    """Manages queries across configured providers."""

    def __init__(self, providers: Iterable[ThreatIntelProvider] | None = None) -> None:
        if providers is not None:
            self.providers = list(providers)
        else:
            self.providers = [cls() for cls in AVAILABLE_PROVIDERS if cls().is_configured()]

    def enrich_iocs(self, iocs: dict[str, list[str]]) -> list[ThreatIntelResult]:
        """Query providers for the extracted IOCs.

        Args:
            iocs: Dictionary from extract_iocs containing ips, domains, hashes.

        Returns:
            List of threat intelligence results for malicious/found indicators.
        """
        return self._query_providers(self.providers, iocs)

    def _query_providers(self, providers, iocs: dict[str, list[str]]) -> list[ThreatIntelResult]:
        results: list[ThreatIntelResult] = []

        for ip in iocs.get("ip_addresses") or []:
            if is_looped_back(ip):
                continue
            for provider in providers:
                if not provider.name.lower().startswith("mock") and not is_public_routable_ip(ip):
                    continue
                res = provider.lookup_ip(ip)
                if res:
                    results.append(res)

        for domain in iocs.get("domains") or []:
            for provider in providers:
                res = provider.lookup_domain(domain)
                if res:
                    results.append(res)

        for hash_val in iocs.get("file_hashes") or []:
            for provider in providers:
                res = provider.lookup_hash(hash_val)
                if res:
                    results.append(res)

        return results


