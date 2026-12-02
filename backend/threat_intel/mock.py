"""Mock logic for safe local demonstrations."""

from __future__ import annotations

from .base import ThreatIntelProvider, ThreatIntelResult


class MockProvider(ThreatIntelProvider):
    """Provides fake, deterministic threat-intel responses strictly for testing."""

    @property
    def name(self) -> str:
        return "MockThreatIntel"

    def lookup_ip(self, ip: str) -> ThreatIntelResult | None:
        # Match both test ranges: 198.51.100.x (legacy) and 185.220.101.x (real Tor exit nodes)
        malicious = ip.startswith("198.51.100") or ip.startswith("185.220.101") or ip == "203.0.113.10"
        return ThreatIntelResult(
            provider=self.name,
            indicator=ip,
            indicator_type="ip",
            malicious=malicious,
            confidence=90 if malicious else 10,
            tags=["mock-ip", "malicious"] if malicious else ["mock-ip", "benign"],
            raw={"reason": "mock logic applied"},
        )

    def lookup_domain(self, domain: str) -> ThreatIntelResult | None:
        malicious = "malicious" in domain.lower()
        return ThreatIntelResult(
            provider=self.name,
            indicator=domain,
            indicator_type="domain",
            malicious=malicious,
            confidence=95 if malicious else 5,
            tags=["mock-domain", "malicious"] if malicious else ["mock-domain", "benign"],
            raw={"reason": "mock logic applied"},
        )

    def lookup_hash(self, file_hash: str) -> ThreatIntelResult | None:
        malicious = True
        return ThreatIntelResult(
            provider=self.name,
            indicator=file_hash,
            indicator_type="hash",
            malicious=True,
            confidence=100,
            tags=["mock-hash", "malware"],
            raw={"reason": "mock logic applied"},
        )
