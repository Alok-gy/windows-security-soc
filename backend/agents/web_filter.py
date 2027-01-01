"""Domain normalization and protected allowlist validation for Remote Website Blocking."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Critical local and OS connectivity domains that must never be sinkholed
DEFAULT_PROTECTED_DOMAINS: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "local",
        "ip6-localhost",
        "ip6-loopback",
        "msftconnecttest.com",
        "www.msftconnecttest.com",
        "msftncsi.com",
        "www.msftncsi.com",
        "windowsupdate.com",
        "update.microsoft.com",
        "ctldl.windowsupdate.com",
        "ocsp.digicert.com",
        "ocsp.sectigo.com",
    }
)


def normalize_domain(raw: str) -> str:
    """Normalize a URL or domain string into a lowercase hostname/domain without scheme, port, or path."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("Domain or URL is required")

    candidate = text if "://" in text else f"http://{text}"
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"Could not extract a valid domain from: {raw}")

    # Strip leading www. for canonical root domain storage (subdomains toggle re-adds www.)
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]

    # Reject raw IP addresses? Allow checking protected IPs explicitly, reject bare IPs for hosts-file blocking
    try:
        ipaddress.ip_address(host)
        raise ValueError(f"Enter a domain name rather than an IP address: {host}")
    except ValueError as exc:
        if "Enter a domain name" in str(exc):
            raise

    if len(host) > 253 or "." not in host:
        raise ValueError(f"Invalid domain name: {host}")

    labels = host.split(".")
    if any(not _LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError(f"Invalid characters in domain name: {host}")

    return host


def get_siem_protected_hosts(extra_hosts: list[str] | None = None) -> set[str]:
    """Build protected domain/hostname set so agents never block their connection to the SIEM."""
    protected = set(DEFAULT_PROTECTED_DOMAINS)
    local_host = socket.gethostname().strip().lower().rstrip(".")
    if local_host:
        protected.add(local_host)
        protected.add(f"{local_host}.local")
    try:
        fqdn = socket.getfqdn().strip().lower().rstrip(".")
        if fqdn:
            protected.add(fqdn)
    except OSError:
        pass
    for item in extra_hosts or []:
        cleaned = str(item or "").strip().lower().rstrip(".")
        if cleaned:
            protected.add(cleaned)
    return protected


def validate_blockable_domain(raw: str, extra_protected: list[str] | None = None) -> str:
    """Normalize and validate that a domain is safe to block on endpoints."""
    cleaned_raw = (raw or "").strip().lower().rstrip(".")
    # Catch raw loopback/unspecified/SIEM literals immediately with clear error messages
    if cleaned_raw in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "::"}:
        raise ValueError(f"Refusing to block protected host: {cleaned_raw}")
    if "://" in cleaned_raw:
        parsed_host = (urlparse(cleaned_raw).hostname or "").strip().lower().rstrip(".")
        if parsed_host in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "::"}:
            raise ValueError(f"Refusing to block protected host: {parsed_host}")
    protected_exact = get_siem_protected_hosts(extra_protected)
    if cleaned_raw in protected_exact:
        raise ValueError(f"Refusing to block protected SIEM/OS host: {cleaned_raw}")

    domain = normalize_domain(raw)
    if domain in protected_exact or f"www.{domain}" in protected_exact:
        raise ValueError(f"Refusing to block protected domain: {domain}")
    # Prevent blocking parent domains of protected connectivity hosts
    if any(p == domain or p.endswith(f".{domain}") for p in DEFAULT_PROTECTED_DOMAINS if "." in p):
        raise ValueError(f"Refusing to block critical OS connectivity domain: {domain}")
    if domain.endswith(".local"):
        raise ValueError(f"Refusing to block local mDNS domain: {domain}")
    return domain
