"""Indicator-of-compromise (IOC) extraction from incident evidence.

The extractor is intentionally conservative: it only pulls values that are
clearly indicators (IPs, domains, hashes, URLs). Personal data such as
usernames and hostnames are included because they are useful for the LLM
investigation context but are not sent to threat-intel providers.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable

_DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}){1,}$"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_HASH_RE = re.compile(r"^[A-Fa-f0-9]{32,64}$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def extract_iocs(events: Iterable[dict[str, Any]]) -> dict[str, list[str]]:
    """Return distinct IOCs found in a list of normalized events.

    The returned dict has keys: ``ip_addresses``, ``domains``, ``urls``,
    ``file_hashes``, ``usernames``, ``hostnames``.
    """
    ip_addresses: list[str] = []
    domains: list[str] = []
    urls: list[str] = []
    file_hashes: list[str] = []
    usernames: list[str] = []
    hostnames: list[str] = []

    for event in events:
        meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
        for value in (
            event.get("source_ip"),
            event.get("destination_ip"),
            event.get("ip"),
            meta.get("destination_ip"),
        ):
            cleaned = _clean(value)
            if cleaned and _is_ip(cleaned) and cleaned not in ip_addresses:
                ip_addresses.append(cleaned)
        url_value = _clean(event.get("url"))
        if url_value:
            for match in _URL_RE.findall(url_value):
                if match not in urls:
                    urls.append(match)
        domain_value = _clean(event.get("domain"))
        if domain_value and _is_domain(domain_value) and domain_value not in domains:
            domains.append(domain_value)
        for field in ("file_hash", "hash", "sha256", "md5", "sha1"):
            value = _clean(event.get(field))
            if value and _is_hash(value) and value not in file_hashes:
                file_hashes.append(value)
        username_value = _clean(event.get("username"))
        if username_value and username_value not in usernames:
            usernames.append(username_value)
        hostname_value = _clean(event.get("hostname"))
        if hostname_value and hostname_value not in hostnames:
            hostnames.append(hostname_value)

    return {
        "ip_addresses": ip_addresses,
        "domains": domains,
        "urls": urls,
        "file_hashes": file_hashes,
        "usernames": usernames,
        "hostnames": hostnames,
    }


def is_looped_back(value: str) -> bool:
    """Return True for loopback/link-local/unspecified addresses that are never TI indicators."""
    try:
        addr = ipaddress.ip_address(value)
        return addr.is_loopback or addr.is_link_local or addr.is_unspecified
    except ValueError:
        return False


def is_public_routable_ip(value: str) -> bool:
    """Return True only for globally routable public IP addresses."""
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_domain(value: str) -> bool:
    return bool(_DOMAIN_RE.match(value)) and "." in value


def _is_hash(value: str) -> bool:
    return bool(_HASH_RE.match(value))
