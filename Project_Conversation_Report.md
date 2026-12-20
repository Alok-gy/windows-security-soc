# Windows Security Monitoring & AI Threat Analysis SOC — Project Q&A Report

**Project Title:** Windows-Based Configurable Security Monitoring and AI-Assisted Threat Analysis System  
**Category:** 3rd-Year College Cybersecurity Demonstration Project (Python FastAPI Software + Web Dashboard)

---

## 1. What Is the Use of This Project?
This project is an end-to-end **Security Operations Center (SOC) prototype for Windows endpoints**. It automates the security monitoring lifecycle:
1. **Collects** live Windows `Security`, `System`, and `Application` Event Logs (`pywin32` / `win32evtlog`) or runs 9 safe synthetic attack scenarios for demonstrations.
2. **Normalizes** raw logs into a uniform schema and stores them in SQLite (`events.db`).
3. **Detects threats** using three layers: GUI-configurable `AND`/`OR` Detection Rules, Behavioral Baselines, and `scikit-learn` `IsolationForest` ML anomaly scoring.
4. **Correlates & Scores** related signals into unified Incidents with a deterministic `0–100` Risk Score (`Low`, `Medium`, `High`, `Critical`).
5. **Enriches Indicators** (IPs, domains, URLs, hashes) via VirusTotal, AbuseIPDB, and AlienVault OTX.
6. **Explains Findings** with a 5-step AI-assisted investigation report (with an offline deterministic fallback).
7. **Supports Human-in-the-Loop SOAR** so analysts can review evidence, label True/False Positives, export HTML/JSON forensic reports, and approve or reject containment actions (IP blocklist / host or account quarantine).

---

## 2. What Is the Purpose of This Project?
The purpose of this project is to turn **noisy, cryptic Windows Event Logs** into **clear security alerts, plain-English investigation reports, and analyst-approved response actions** in a single lightweight tool.

* **Core Problem:** Built-in Windows Event Viewer generates thousands of technical Event IDs (`4624`, `4625`, `4688`), SIDs, hex flags, and unlabeled string arrays that are too slow and complex for students, junior analysts, or small IT teams to interpret manually.
* **Why Combine Rules + Baselines + ML:** Static rules catch known attacks, baselines catch unusual spikes in counts/working hours, and `IsolationForest` ML catches unusual feature combinations without needing fixed signatures.
* **Why Lightweight:** Enterprise SIEMs require heavy multi-server clusters and steep licensing costs; this prototype demonstrates the complete SIEM + SOAR workflow in one self-contained Python + SQLite application.

---

## 3. Example: How Raw and Hard-to-Read Data Looks Like

### A. Raw Windows Event JSON (Event ID `4624` — Logon, from `data/empire_launcher_vbs_2020-09-04160940.json`)
Raw logs mix useful fields with numeric codes (`%%1842`), SIDs (`S-1-5-18`), hex IDs (`0x51c3b8`), bitmasks (`Keywords: -9214364837600034816`), and 25+ lines of boilerplate text:
```json
{
  "EventID": 4624,
  "RecordNumber": 223945,
  "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
  "SourceName": "Microsoft-Windows-Security-Auditing",
  "EventTime": "2020-09-04 16:09:39",
  "Channel": "Security",
  "TargetUserName": "MORDORDC$",
  "TargetUserSid": "S-1-5-18",
  "TargetLogonId": "0x51c3b8",
  "LogonType": "3",
  "IpAddress": "::1",
  "IpPort": "63704",
  "ElevatedToken": "%%1842",
  "Keywords": -9214364837600034816,
  "Hostname": "MORDORDC.theshire.local",
  "Message": "An account was successfully logged on.\r\n\r\nSubject:\r\n\tSecurity ID:\tS-1-0-0 ... (25+ lines)"
}
```

### B. Raw Event from Windows Event Log API (`win32evtlog`, Event ID `4625` — Failed Logon)
When collected directly from Windows (`windows_event_collector.py`), Windows puts the username and attacker IP inside an unlabeled positional `strings` array:
```json
{
  "record_number": 10421,
  "timestamp": "2026-12-12T14:10:05+00:00",
  "channel": "Security",
  "event_id": 4625,
  "computer_name": "DESKTOP-LAB01",
  "strings": [
    "S-1-0-0", "-", "-", "0x0", "S-1-0-0", "BADUSER", "WORKGROUP",
    "0xc000006d", "%%2313", "0xc000006a", "3", "NtLmSsp ", "NTLM",
    "-", "{00000000-...}", "0", "0x0", "-", "203.0.113.150", "51244"
  ]
}
```
Without knowing that index `5` is `username` (`BADUSER`), index `19` is `source_ip` (`203.0.113.150`), and `4625` means a failed logon, a human cannot read this at a glance.

### C. Normalized Output Produced by This Project (`normalize_event()`)
```json
{
  "event_id": "4625:10421",
  "timestamp": "2026-12-12T14:10:05+00:00",
  "event_type": "Authentication",
  "username": "BADUSER",
  "source_ip": "203.0.113.150",
  "action": "login_failed",
  "status": "failed",
  "hostname": "DESKTOP-LAB01",
  "process_name": null
}
```

---

## 4. Why We Need a Security Operations Center (SOC) for Windows Machines
1. **High Noise Volume:** Windows Event Viewer generates thousands of cryptic events across separate channels (`Security`, `System`, `Application`).
2. **Living-off-the-Land Attacks:** Attackers abuse legitimate signed Windows tools (`powershell.exe`, `cmd.exe`, Scheduled Tasks `4698`, Services `4697`/`7045`) that basic antivirus often allows. A SOC monitors behavior and context.
3. **Multi-Step Attack Correlation:** One failed login (`4625`) is normal; 5 failed logins followed by a successful login (`4624`) and PowerShell execution (`4688`) is an account compromise. Event Viewer cannot correlate events across time.
4. **External Threat Context:** Windows logs do not tell you if an IP is a known Tor exit node or scanner—a SOC enriches indicators with VirusTotal, AbuseIPDB, and OTX.
5. **Guided Incident Response:** Combines plain-English 5-step investigation reports with human-approved containment and audit trails.

---

## 5. Which Type of People or Organizations Need This Software?
* **Colleges, Universities & Cybersecurity Students:** To learn, teach, and demonstrate the complete SIEM/SOAR lifecycle safely using both live logs and built-in attack simulations.
* **College Computer Labs & Small IT Teams:** To monitor shared Windows endpoints for brute-force attempts, unauthorized scripts, or suspicious file activity.
* **Small & Medium-Sized Businesses (SMBs) & Startups:** Organizations with 10–200 Windows machines that cannot afford heavy enterprise SIEM licensing or a 24/7 SOC team.
* **Junior SOC Analysts & System Administrators:** Staff who need plain-English explanations and guided triage instead of complex query languages.
* **Small Offices Handling Sensitive Data (Schools, Clinics, Accounting Firms):** Environments needing visibility into unauthorized logins or ransomware-like activity without complex setup.

---

## 6. How Heavy Enterprise SIEM Works (vs. Our Prototype)
Enterprise SIEMs (**Splunk**, **Microsoft Sentinel**, **IBM QRadar**, **Elastic Security**) follow the same conceptual stages, but at massive distributed scale:
1. **Distributed Agents:** Forwarders installed on thousands of laptops, servers, firewalls, routers, and cloud apps stream events into message queues (e.g., Kafka).
2. **Indexing Clusters:** Multi-server search clusters parse and index gigabytes to terabytes of logs per day across hundreds of log formats.
3. **Scheduled Analytics & TIP:** Hundreds of correlation rules written in specialized query languages (SPL, KQL, AQL) run continuously alongside separate Threat Intelligence Platforms.
4. **Separate SOAR & Ticketing:** Alerts flow to external SOAR/ticketing tools (Jira, ServiceNow) operated by 24/7 Tier-1/2/3 SOC analysts.

| Dimension | Heavy Enterprise SIEM | Our Lightweight Windows SOC |
| :--- | :--- | :--- |
| **Scale** | Thousands of endpoints + network/cloud | Single Windows endpoint / lab demo |
| **Infrastructure** | Multi-server distributed clusters | Single Python FastAPI app + SQLite |
| **Setup & Cost** | Weeks to deploy; \$10k–\$100k+/year | Minutes to run; free / open-source |
| **Usability** | Requires SPL / KQL query skills | GUI rules + 5-step plain-English AI report |

---

## 7. How Our Project Solves Real-World Problems
1. **Eliminates Raw Log Confusion:** Automatically collects Windows logs (with cursor tracking) and normalizes cryptic fields into a readable timeline.
2. **Catches Known & Unknown Threats:** Evaluates every event through 3 layers (GUI `AND`/`OR` rules + behavioral baselines + `IsolationForest` ML on 7 security features).
3. **Reduces Alert Fatigue:** Correlates overlapping signals within a 30-minute window into single Incidents and prioritizes them with a deterministic `0–100` Risk Score.
4. **Prevents False/Hallucinated Threat Intel:** Only queries public routable IPs against VirusTotal/AbuseIPDB/OTX, never treats missing verdicts as clean, and keeps non-flagged IPs from falsely escalating to Critical risk.
5. **Saves Investigation Time:** Produces a structured 5-step investigation report (with offline evidence fallback) and exportable HTML/JSON forensic reports.
6. **Prevents Unsafe Automated Lockouts:** Requires explicit **human analyst approval** before executing SOAR playbooks (simulated IP blocklist / host or account quarantine), and provides a safe 9-scenario simulator for training and demos.
