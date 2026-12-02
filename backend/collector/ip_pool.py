"""Curated 150-IP mixed public IP pool (75 flagged/suspicious + 75 not-flagged/benign)."""

from __future__ import annotations

import ipaddress
import random
from typing import Any

# 75 known suspicious / flagged public IPv4 addresses (Tor exit relays, scanners, brute-force hosts)
FLAGGED_IPS: tuple[str, ...] = (
    *(f"185.220.101.{i}" for i in range(1, 41)),      # 40 IPs (includes .34, .35, .36)
    *(f"185.220.102.{i}" for i in range(1, 16)),      # 15 IPs
    *(f"45.155.205.{i}" for i in range(80, 95)),      # 15 IPs (includes .93)
    "89.248.165.146",
    "193.142.146.35",
    "45.148.10.242",
    "91.240.118.172",
    "194.26.135.84",
)

# 75 well-known benign / not-flagged public IPv4 addresses (public DNS, root servers, CDNs, cloud)
NOT_FLAGGED_IPS: tuple[str, ...] = (
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "4.2.2.1",
    "4.2.2.2",
    "4.2.2.3",
    "4.2.2.4",
    "4.2.2.5",
    "4.2.2.6",
    "64.6.64.6",
    "64.6.65.6",
    "8.26.56.26",
    "8.20.247.20",
    "76.76.2.0",
    "76.76.10.0",
    "94.140.14.14",
    "94.140.15.15",
    "151.101.1.69",
    "151.101.65.69",
    "151.101.129.69",
    "151.101.193.69",
    "140.82.121.3",
    "140.82.121.4",
    "140.82.112.3",
    "140.82.112.4",
    "140.82.113.3",
    "140.82.113.4",
    "140.82.114.3",
    "140.82.114.4",
    "104.16.132.229",
    "104.16.133.229",
    "104.18.26.120",
    "104.18.27.120",
    "104.244.42.1",
    "104.244.42.65",
    "104.244.42.129",
    "104.244.42.193",
    "142.250.190.46",
    "142.250.185.78",
    "142.250.183.14",
    "142.250.193.14",
    "142.250.72.14",
    "172.217.14.206",
    "172.217.164.174",
    "172.217.12.14",
    "172.217.3.110",
    "216.58.214.14",
    "216.58.212.14",
    "216.58.206.14",
    "13.107.42.14",
    "13.107.21.200",
    "13.107.4.50",
    "20.112.250.133",
    "20.70.246.20",
    "20.231.239.246",
    "52.94.236.248",
    "52.95.110.1",
    "54.239.28.85",
    "54.239.26.128",
    "192.30.255.112",
    "192.30.255.113",
    "185.199.108.153",
    "185.199.109.153",
    "185.199.110.153",
    "185.199.111.153",
    "198.41.0.4",
    "199.9.14.201",
    "192.33.4.12",
    "199.7.91.13",
    "192.203.230.10",
)


def build_mixed_ip_pool() -> list[dict[str, Any]]:
    """Return a deterministically shuffled 150-IP pool mixing flagged and not-flagged public IPs."""
    entries: list[dict[str, Any]] = []
    for ip in FLAGGED_IPS:
        entries.append({
            "ip": ip,
            "category": "flagged",
            "label": "Known Tor / Scanner / Suspicious IP",
        })
    for ip in NOT_FLAGGED_IPS:
        entries.append({
            "ip": ip,
            "category": "not_flagged",
            "label": "Public DNS / CDN / Cloud Infrastructure IP",
        })
    rng = random.Random(42)
    rng.shuffle(entries)
    return entries


MIXED_IP_POOL: list[dict[str, Any]] = build_mixed_ip_pool()
MIXED_SIMULATION_IPS: tuple[str, ...] = tuple(item["ip"] for item in MIXED_IP_POOL)


def validate_pool() -> None:
    assert len(FLAGGED_IPS) == 75
    assert len(NOT_FLAGGED_IPS) == 75
    assert len(MIXED_SIMULATION_IPS) == 150
    assert len(set(MIXED_SIMULATION_IPS)) == 150
    for ip in MIXED_SIMULATION_IPS:
        assert ipaddress.ip_address(ip).is_global, f"Non-global IP in pool: {ip}"
