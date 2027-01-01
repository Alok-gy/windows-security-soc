"""Harmless SOC Attack Simulator for Live Classroom / Teacher Demonstrations.

Safety guarantees:
  - Uses ONLY Python standard library (no third-party malware or exploit libs).
  - Does NOT modify system files, registry, firewall rules, or user accounts.
  - Sends synthetic scenarios solely to the local SOC dashboard (127.0.0.1:8000).
  - Optional Windows Event Log trigger uses built-in `eventcreate` ONLY if you press 'y'.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime


DEFAULT_BASE_URL = "http://127.0.0.1:8000"

SIEM_SCENARIOS = [
    ("failed_logins", "Brute-Force Failed Logins", "Multiple failed login attempts against a user account"),
    ("suspicious_process", "Suspicious PowerShell Execution", "Failed logins followed by login + powershell.exe launch"),
    ("malicious_ip", "Malicious IP & Threat Intel Check", "Attack chain from a threat-intel watchlist IP"),
]


def http_json(base_url: str, path: str, method: str = "GET", timeout: int = 30) -> dict:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url=url, method=method, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}


def banner() -> None:
    print()
    print("=" * 68)
    print("  WINDOWS SECURITY SOC - HARMLESS LIVE DEMO SIMULATOR")
    print("=" * 68)
    print("  Mode       : 100% SAFE SYNTHETIC SIMULATION (localhost only)")
    print("  Side-effects: NO malware, NO file/registry/firewall changes")
    print(f"  Time       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 68)
    print()


def pause_if_interactive(seconds: float, interactive: bool) -> None:
    if interactive:
        time.sleep(seconds)


def check_server(base_url: str) -> dict | None:
    try:
        auth = http_json(base_url, "/api/auth/status", method="GET", timeout=5)
        return auth
    except urllib.error.URLError:
        return None
    except Exception:
        return None


def print_overview(label: str, data: dict) -> None:
    events = data.get("total_events", 0)
    incidents = data.get("total_incidents", 0)
    sev = data.get("severity_counts") or {}
    sev_text = ", ".join(f"{k}={v}" for k, v in sev.items() if v) or "none"
    print(f"  {label}: {events} events | {incidents} active incidents ({sev_text})")


def print_incidents(result: dict) -> None:
    incidents = result.get("incidents") or []
    if not incidents:
        print("      -> Processed cleanly (no new incident raised).")
        return
    for inc in incidents:
        inc_id = inc.get("incident_id", inc.get("id", "?"))
        title = inc.get("title", "Untitled Incident")
        severity = str(inc.get("severity", "unknown")).upper()
        risk = inc.get("risk") or {}
        score = risk.get("score", "n/a")
        level = risk.get("level", "")
        flagged = inc.get("confirmed_malicious_ip_addresses") or []
        flagged_str = ", ".join(flagged) if flagged else "none confirmed by live TI"
        print(f"      -> Incident #{inc_id}: {title}")
        print(f"         Severity: {severity} | Risk Score: {score} ({level})")
        print(f"         Confirmed Malicious IPs: {flagged_str}")


def run_optional_windows_events() -> None:
    print("\n[Optional] Write 3 harmless demo events to the Windows Application Log?")
    print("           (Use this only if 'Live Collector' is ON in the dashboard.)")
    try:
        choice = input("           Type 'y' to run, or press Enter to skip: ").strip().lower()
    except EOFError:
        return
    if choice != "y":
        print("           Skipped Windows Event Log step.")
        return

    triggers = [
        ("WARNING", "901", "SOC Demo: Simulated suspicious PowerShell script activity (user=demo_user ip=185.220.101.40)"),
        ("ERROR", "902", "SOC Demo: Simulated multiple failed login attempts from 185.220.101.40 (user=demo_user)"),
        ("WARNING", "903", "SOC Demo: Simulated unusual access to C:\\Users\\Public\\secrets_backup.kdbx (user=demo_user)"),
    ]
    for level, event_id, message in triggers:
        cmd = ["eventcreate", "/T", level, "/ID", event_id, "/L", "APPLICATION", "/D", message]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            print(f"           [OK] Wrote Application Event ID {event_id} ({level})")
        else:
            err = (proc.stderr or proc.stdout or "requires elevated prompt").strip()
            print(f"           [SKIP] Event ID {event_id}: {err}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Harmless SOC demo simulator for presentations.")
    parser.add_argument("--url", default=DEFAULT_BASE_URL, help=f"SOC dashboard URL (default: {DEFAULT_BASE_URL})")
    parser.add_argument("--check", action="store_true", help="Only verify server connectivity and overview (no events created).")
    parser.add_argument("--no-pause", action="store_true", help="Skip dramatic pauses and exit immediately without waiting for Enter.")
    parser.add_argument("--skip-eventlog", action="store_true", help="Skip the optional Windows Event Log prompt.")
    args = parser.parse_args()

    interactive = not args.no_pause
    banner()

    print(f"[Step 0] Connecting to SOC Dashboard at {args.url} ...")
    auth = check_server(args.url)
    if auth is None:
        print("\n  [!] Could not reach the SOC Dashboard server.")
        print("      Start it first in another terminal:")
        print("          python -m backend.main")
        print(f"      Then open {args.url} and run this demo again.")
        if interactive:
            try:
                input("\nPress Enter to exit...")
            except EOFError:
                pass
        return 1

    if auth.get("auth_enabled") and not auth.get("authenticated"):
        print("\n  [!] Authentication is enabled on the server.")
        print("      For a local demo, set SOC_AUTH_ENABLED=0 or sign in first.")
        if interactive:
            try:
                input("\nPress Enter to exit...")
            except EOFError:
                pass
        return 1

    print("  [OK] Server is online and ready.\n")

    before = http_json(args.url, "/api/overview")
    print("[Step 1] Baseline Snapshot")
    print_overview("Before", before)

    if args.check:
        print("\n[Check Mode] Connectivity verified. No simulation events were created.")
        return 0

    if interactive:
        print("\nPress Enter to start the harmless attack simulation...")
        try:
            input()
        except EOFError:
            pass

    print("\n[Step 2] Running Synthetic SIEM Attack Scenarios")
    for idx, (scenario, title, desc) in enumerate(SIEM_SCENARIOS, start=1):
        print(f"\n  ({idx}/{len(SIEM_SCENARIOS)}) {title}")
        print(f"      What it simulates: {desc}")
        query = urllib.parse.urlencode({"scenario": scenario})
        result = http_json(args.url, f"/api/pipeline/simulate?{query}", method="POST", timeout=60)
        print_incidents(result)
        pause_if_interactive(1.0, interactive)

    print("\n[Step 3] Running Synthetic NIDS Port-Scan Scenario (no real packets sent)")
    nids = http_json(args.url, "/api/nids/simulate?scenario=port_scan&escalate=true", method="POST", timeout=30)
    print(
        f"      -> Flows processed: {nids.get('flows_processed', 0)} | "
        f"Alerts: {nids.get('alerts_count', 0)} | "
        f"SIEM escalations: {nids.get('siem_escalations', 0)} | "
        f"Incidents created: {nids.get('incidents_created', 0)}"
    )
    pause_if_interactive(1.0, interactive)

    if interactive and not args.skip_eventlog:
        run_optional_windows_events()

    after = http_json(args.url, "/api/overview")
    ev_delta = after.get("total_events", 0) - before.get("total_events", 0)
    inc_delta = after.get("total_incidents", 0) - before.get("total_incidents", 0)

    print("\n[Step 4] Updated Dashboard Totals")
    print_overview("After ", after)
    print(f"  Added during this demo: +{ev_delta} events, +{inc_delta} active incidents")

    print("\n" + "=" * 68)
    print("  DEMO COMPLETE - SHOW THESE IN THE BROWSER")
    print("=" * 68)
    print(f"  1. Open {args.url} and click 'Refresh'.")
    print("  2. Overview Tab   : Point out the updated totals & severity counts.")
    print("  3. Incidents Tab  : Open the Malicious IP incident for the 5-step")
    print("                      AI Investigation report, IOCs & Threat Intel.")
    print("  4. SOAR Approval  : Approve/reject a recommended action (audited).")
    print("  5. NIDS / Logs    : Show the escalated port-scan alert.")
    print("=" * 68)

    if interactive:
        try:
            input("\nPress Enter to close...")
        except EOFError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
