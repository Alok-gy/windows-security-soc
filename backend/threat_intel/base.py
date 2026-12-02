"""Base provider interfaces and shared configuration helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


def has_usable_api_key(value: str | None) -> bool:
    """Return False for empty/template API-key values."""
    if not value:
        return False
    normalized = str(value).strip().lower()
    if not normalized:
        return False
    template_markers = (
        "your_",
        "replace_",
        "changeme",
        "api_key_here",
        "apikey_here",
        "<your",
    )
    return not normalized.startswith(template_markers) and normalized not in {"none", "null"}


@dataclass
class ThreatIntelResult:
    """Standardized response from a threat intelligence provider."""
    provider: str
    indicator: str
    indicator_type: str
    malicious: bool | None
    confidence: int | None = None
    tags: list[str] | None = None
    raw: dict[str, Any] | None = None


class ThreatIntelProvider:
    """Base interface for threat-intelligence inquiries.

    Each backend must tolerate network failures and API limits gracefully.
    """

    @property
    def name(self) -> str:
        return self.__class__.__name__.replace("Provider", "")

    def is_configured(self) -> bool:
        """Return True if the provider has necessary API keys/configuration."""
        return True

    def lookup_ip(self, ip: str) -> ThreatIntelResult | None:
        """Lookup an IP address. Return None if the provider is unconfigured/fails."""
        return None

    def lookup_domain(self, domain: str) -> ThreatIntelResult | None:
        """Lookup a domain name. Return None if the provider is unconfigured/fails."""
        return None

    def lookup_hash(self, file_hash: str) -> ThreatIntelResult | None:
        """Lookup a file hash. Return None if the provider is unconfigured/fails."""
        return None
