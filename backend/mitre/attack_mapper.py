from typing import Any

TECHNIQUES: list[dict[str, Any]] = [
    {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "keywords": ("failed login", "brute force", "login_failed", "logon failure"),
    },
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "keywords": ("login_then_success", "login_success", "valid account", "unusual login"),
    },
    {
        "id": "T1059.001",
        "name": "PowerShell",
        "tactic": "Execution",
        "keywords": ("powershell", "encodedcommand", "suspicious process", "cmd.exe"),
    },
    {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "keywords": ("network scan", "port scan", "discovery"),
    },
    {
        "id": "T1068",
        "name": "Privilege Escalation",
        "tactic": "Privilege Escalation",
        "keywords": ("privilege", "admin", "escalation", "sudo"),
    },
    {
        "id": "T1071",
        "name": "Malicious C2 / IP",
        "tactic": "Command and Control",
        "keywords": ("malicious ip", "watchlist", "threat intel", "c2"),
    },
    {
        "id": "T1041",
        "name": "Exfiltration Over C2",
        "tactic": "Exfiltration",
        "keywords": ("exfiltration", "data_exfiltration", "upload"),
    },
    {
        "id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "keywords": ("ransomware", "encrypt", "vssadmin"),
    },
    {
        "id": "T1005",
        "name": "Data from Local System",
        "tactic": "Collection",
        "keywords": ("file access", "sensitive file", "secrets", "kdbx"),
    },
    {
        "id": "T1036",
        "name": "Behavioral Anomaly (ML)",
        "tactic": "Defense Evasion",
        "keywords": ("ml_anomaly", "isolation forest", "anomaly"),
    },
]


def map_incident_to_mitre(incident: dict[str, Any]) -> list[dict[str, str]]:
    """Map an incident's title, signals, and timeline to MITRE ATT&CK techniques."""
    parts: list[str] = [str(incident.get("title") or "")]
    for sig in incident.get("signals") or []:
        if isinstance(sig, dict):
            parts.append(str(sig.get("signal_type") or ""))
            parts.append(str(sig.get("title") or ""))
    for ev in incident.get("timeline") or []:
        if isinstance(ev, dict):
            parts.append(str(ev.get("action") or ""))
            parts.append(str(ev.get("process_name") or ""))
            parts.append(str(ev.get("file_name") or ""))
    corpus = " ".join(parts).lower()

    matched: list[dict[str, str]] = []
    for tech in TECHNIQUES:
        if any(kw in corpus for kw in tech["keywords"]):
            matched.append(
                {
                    "id": tech["id"],
                    "name": tech["name"],
                    "tactic": tech["tactic"],
                }
            )
    return matched


def build_mitre_matrix(incidents: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate MITRE ATT&CK technique hit counts across incidents."""
    counts: dict[str, int] = {tech["id"]: 0 for tech in TECHNIQUES}
    for inc in incidents:
        for tech in inc.get("mitre_techniques") or map_incident_to_mitre(inc):
            tid = tech.get("id")
            if tid in counts:
                counts[tid] += 1

    matrix = [
        {
            "id": tech["id"],
            "name": tech["name"],
            "tactic": tech["tactic"],
            "hits": counts[tech["id"]],
        }
        for tech in TECHNIQUES
    ]
    return {
        "techniques": matrix,
        "total_hits": sum(counts.values()),
        "covered_count": sum(1 for v in counts.values() if v > 0),
        "total_techniques": len(TECHNIQUES),
    }
