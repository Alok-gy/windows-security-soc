"""Safe synthetic events for demonstrations and local development."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4
import random

from .ip_pool import FLAGGED_IPS, MIXED_IP_POOL, MIXED_SIMULATION_IPS, NOT_FLAGGED_IPS

try:
    import win32evtlog
except ImportError:
    win32evtlog = None


def collect_real_events(channels: tuple[str, ...] = ("Security", "System", "Application"), records_per_channel: int = 10) -> list[dict[str, Any]]:
    return []


def _format_timestamp(value: Any) -> str:
    if value is None:
        return datetime.now(timezone.utc).isoformat()
    if hasattr(value, "astimezone"):
        return value.astimezone(timezone.utc).isoformat()
    return str(value)



# Use fixed IPs for consistency in scenarios (but vary across runs)
_RANDOM_SEED_IPS = {}

def reset_simulation_ips():
    """Reset the cached random IPs so each simulation run gets different IPs."""
    global _RANDOM_SEED_IPS
    _RANDOM_SEED_IPS = {}

def _get_random_ip(prefix: str, seed_key: str = None) -> str:
    """Get a random IP, using the same one for a given seed_key within a run."""
    if seed_key and seed_key in _RANDOM_SEED_IPS:
        return _RANDOM_SEED_IPS[seed_key]
    
    # Generate a new random IP
    ip = f"{prefix}.{random.randint(1, 254)}"
    if seed_key:
        _RANDOM_SEED_IPS[seed_key] = ip
    return ip

SIM_IP_LOGIN = "203.0.113"
SIM_IP_SCAN = "203.0.113"
# Real malicious IPs from threat intelligence databases

def _infer_action(event_id: Any, channel: str) -> str:
    return "event"


def generate_scenario(
    name: str = "failed_logins",
    *,
    username: str = "student",
    source_ip: str | None = None,
) -> list[dict[str, Any]]:
    """Generate synthetic records without changing the host system."""
    scenarios = {
        "failed_logins", "network_scan", "suspicious_process", "file_access",
        "login_then_success", "privilege_escalation", "malicious_ip", 
        "data_exfiltration", "ransomware"
    }
    if name not in scenarios:
        raise ValueError(f"Unknown scenario: {name}")

    reset_simulation_ips()
    now = datetime.now(timezone.utc)
    
    # Handle malicious_ip FIRST with its own dedicated block using real TI IPs
    if name == "malicious_ip":
        malicious_ip = source_ip or _get_real_malicious_ip()
        events = [
            _event(now - timedelta(minutes=index), "login_failed", username=username, source_ip=malicious_ip)
            for index in range(5, 0, -1)
        ]
        events.append(_event(now, "login_success", username=username, source_ip=malicious_ip, status="success"))
        events.append(_event(now, "process_created", username=username, process_name="powershell.exe", source_ip=malicious_ip))
        events.append(_event(now, "network_connection", username=username, source_ip=malicious_ip))
        return events

    if name in {"failed_logins", "login_then_success"}:
        login_ip = source_ip or _get_random_clean_public_ip("login")
        events = [
            _event(now - timedelta(minutes=index), "login_failed", username=username, source_ip=login_ip)
            for index in range(5, 0, -1)
        ]
        if name == "login_then_success":
            events.append(_event(now, "login_success", username=username, source_ip=login_ip, status="success"))
        return events

    if name == "suspicious_process":
        proc_ip = source_ip or _get_random_clean_public_ip("suspicious_process")
        events = [
            _event(now - timedelta(minutes=index), "login_failed", username=username, source_ip=proc_ip)
            for index in range(4, 0, -1)
        ]
        events.extend([
            _event(now - timedelta(minutes=1), "network_connection", username=username, source_ip=proc_ip, status="success"),
            _event(now, "login_success", username=username, source_ip=proc_ip, status="success"),
            _event(now, "process_created", username=username, process_name="powershell.exe", source_ip=proc_ip),
        ])
        return events

    events = []
    if name == "network_scan":
        scan_ip = source_ip or _get_random_clean_public_ip("scan")
        events.append(_event(now, "network_scan", username=username, source_ip=scan_ip, process_name="nmap.exe"))
    elif name == "file_access":
        file_ip = source_ip or _get_random_clean_public_ip("file_access")
        events.append(_event(now, "sensitive_file_access", username=username, source_ip=file_ip, process_name="explorer.exe", file_name="C:\\Windows\\System32\\secrets.docx"))
    elif name == "privilege_escalation":
        priv_ip = source_ip or _get_random_clean_public_ip("priv_esc")
        events.append(_event(now, "privilege_escalation", username="normaluser", process_name="whoami.exe", source_ip=priv_ip))
    elif name == "data_exfiltration":
        exfil_ip = source_ip or _get_random_flagged_ip("exfil")
        events.append(_event(now, "data_exfiltration", username=username, source_ip=exfil_ip, process_name="curl.exe", file_name="C:\\Users\\student\\Documents\\database.sql"))
    elif name == "ransomware":
        ransom_ip = source_ip or _get_random_flagged_ip("ransomware")
        events.append(_event(now, "mass_file_encryption", username=username, source_ip=ransom_ip, process_name="cipher.exe", file_name="C:\\Users\\student\\Documents\\encrypted.txt"))

    return events

def _event(timestamp: datetime, action: str, *, username: str, source_ip: str | None = None,
           process_name: str | None = None, file_name: str | None = None, status: str = "failed") -> dict[str, Any]:
    return {
        "record_number": None,
        "timestamp": timestamp.isoformat(),
        "channel": "Synthetic",
        "source_name": "SecurityMonitoringSimulator",
        "event_id": str(uuid4()),
        "event_type": "synthetic",
        "event_category": 0,
        "computer_name": "SIMULATED-PC",
        "user_sid": None,
        "strings": [],
        "data": None,
        "action": action,
        "status": status,
        "username": username,
        "source_ip": source_ip,
        "process_name": process_name,
        "file_name": file_name,
    }

# Known malicious IPs from real threat intelligence databases
REAL_MALICIOUS_IPS = [
    "185.220.101.34",
    "185.220.101.35",
    "185.220.101.36",
]

# Known public scanner / suspicious + benign mixed IPs (150 total)
PUBLIC_SCANNER_IPS = list(MIXED_SIMULATION_IPS)

def _get_random_public_ip(seed_key: str | None = None) -> str:
    """Pick a random IP from the 150-IP mixed pool, consistent within a single scenario run."""
    if seed_key and seed_key in _RANDOM_SEED_IPS:
        return _RANDOM_SEED_IPS[seed_key]
    ip = random.choice(MIXED_SIMULATION_IPS)
    if seed_key:
        _RANDOM_SEED_IPS[seed_key] = ip
    return ip


def _get_random_clean_public_ip(seed_key: str | None = None) -> str:
    """Pick a random non-flagged public IP so low/medium scenarios do not escalate to watchlist critical."""
    if seed_key and seed_key in _RANDOM_SEED_IPS:
        return _RANDOM_SEED_IPS[seed_key]
    ip = random.choice(NOT_FLAGGED_IPS)
    if seed_key:
        _RANDOM_SEED_IPS[seed_key] = ip
    return ip


def _get_random_flagged_ip(seed_key: str | None = None) -> str:
    """Pick a random flagged public IP for critical scenarios."""
    if seed_key and seed_key in _RANDOM_SEED_IPS:
        return _RANDOM_SEED_IPS[seed_key]
    ip = random.choice(FLAGGED_IPS)
    if seed_key:
        _RANDOM_SEED_IPS[seed_key] = ip
    return ip


def generate_mixed_ip_batch(count: int = 6, *, username: str = "student") -> list[dict[str, Any]]:
    """Generate a mixed batch containing random flagged and not-flagged IPs from the 150-IP pool."""
    reset_simulation_ips()
    total = max(2, min(int(count), 20))
    flagged_count = total // 2
    clean_count = total - flagged_count
    chosen_flagged = random.sample(FLAGGED_IPS, min(flagged_count, len(FLAGGED_IPS)))
    chosen_clean = random.sample(NOT_FLAGGED_IPS, min(clean_count, len(NOT_FLAGGED_IPS)))

    now = datetime.now(timezone.utc)
    events: list[dict[str, Any]] = []
    offset = 0
    for ip in chosen_flagged:
        events.append(_event(now - timedelta(minutes=offset), "login_failed", username=username, source_ip=ip))
        events.append(_event(now - timedelta(minutes=offset), "network_connection", username=username, source_ip=ip))
        offset += 1
    for ip in chosen_clean:
        events.append(_event(now - timedelta(minutes=offset), "login_success", username=username, source_ip=ip, status="success"))
        offset += 1
    events.append(_event(now, "process_created", username=username, process_name="powershell.exe", source_ip=chosen_flagged[0]))
    random.shuffle(events)
    return events

def _get_real_malicious_ip():
    """Get a random malicious IP from verified threat data."""
    return random.choice(REAL_MALICIOUS_IPS)