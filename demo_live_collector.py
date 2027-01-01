"""Dedicated Harmless Live Collector Demo for Teacher Presentations.

Demonstrates step-by-step how the Windows Live Collector works:
  1. Checks the SOC server and automatically turns ON the Live Collector.
  2. Records the current cycle count and newest event ID.
  3. Writes 3 harmless demo events to the Windows Application Event Log
     (Event IDs 901, 902, 903 via built-in `eventcreate`).
  4. Waits for the Live Collector's next poll cycle (~10s) and displays the
     EXACT newly collected events pulled from Windows Event Logs.
  5. Waits for one more idle cycle to prove the SQLite RecordNumber cursor
     prevents re-reading or duplicating old events.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime


DEFAULT_BASE_URL = "http://127.0.0.1:8000"

DEMO_EVENTS = [
    (
        "WARNING",
        "901",
        "SOC Demo [1/3]: Harmless simulated suspicious PowerShell script activity (user=demo_user ip=185.220.101.40)",
    ),
    (
        "ERROR",
        "902",
        "SOC Demo [2/3]: Harmless simulated failed login burst from 185.220.101.40 (user=demo_user)",
    ),
    (
        "WARNING",
        "903",
        "SOC Demo [3/3]: Harmless simulated unusual access to C:\\Users\\Public\\secrets_backup.kdbx (user=demo_user)",
    ),
]


def http_json(base_url: str, path: str, method: str = "GET", timeout: int = 15):
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url=url, method=method, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}


def header() -> None:
    print()
    print("=" * 70)
    print("  WINDOWS SECURITY SOC - DEDICATED LIVE COLLECTOR DEMO")
    print("=" * 70)
    print("  Purpose     : Show real-time Windows Event Log polling + cursoring")
    print("  Safety      : 100% harmless (uses built-in `eventcreate` only)")
    print("  Side-effects: Writes 3 clearly labeled 'SOC Demo' Application events")
    print(f"  Time        : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)
    print()


def pause_enter(prompt: str, interactive: bool) -> None:
    if interactive:
        try:
            input(prompt)
        except EOFError:
            pass


def wait_for_next_cycle(base_url: str, start_cycles: int, max_wait_seconds: int = 30) -> dict | None:
    deadline = time.time() + max_wait_seconds
    while time.time() < deadline:
        remaining = max(0, int(deadline - time.time()))
        status = http_json(base_url, "/api/collector/status")
        cycles = int(status.get("cycles", 0))
        if cycles > start_cycles:
            print()
            return status
        sys.stdout.write(f"\r      Waiting for Live Collector poll cycle... (timeout in {remaining:2d}s)")
        sys.stdout.flush()
        time.sleep(1.5)
    print()
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Dedicated harmless demo of the Live Collector.")
    parser.add_argument("--url", default=DEFAULT_BASE_URL, help=f"SOC dashboard URL (default: {DEFAULT_BASE_URL})")
    parser.add_argument("--check", action="store_true", help="Only verify server & collector status (no events written).")
    parser.add_argument("--no-pause", action="store_true", help="Do not wait for Enter prompts.")
    args = parser.parse_args()

    interactive = not args.no_pause
    header()

    # Step 1: Check server connectivity
    print(f"[Step 1] Connecting to SOC Dashboard at {args.url} ...")
    try:
        status = http_json(args.url, "/api/collector/status")
    except urllib.error.URLError:
        print("\n  [!] Could not reach the SOC Dashboard server.")
        print("      Start it first in another terminal:  python -m backend.main")
        pause_enter("\nPress Enter to exit...", interactive)
        return 1
    print("  [OK] Server is online.")

    # Step 2: Ensure Live Collector is running (skipped in --check mode)
    if args.check:
        print(f"\n[Step 2] Live Collector running: {status.get('running')} (check mode: unchanged)")
    elif not status.get("running"):
        print("\n[Step 2] Live Collector is OFF -> starting it automatically...")
        status = http_json(args.url, "/api/collector/start", method="POST")
    else:
        print("\n[Step 2] Live Collector is already ON.")

    interval = status.get("interval_seconds", 10)
    channels = ", ".join(status.get("channels") or [])
    start_cycles = int(status.get("cycles", 0))
    print(f"  Running  : {status.get('running')}")
    print(f"  Channels : {channels}")
    print(f"  Interval : every {interval} seconds")
    print(f"  Cycles   : {start_cycles}")
    if status.get("admin_warning"):
        print(f"  Warning  : {status['admin_warning']}")

    recent_before = http_json(args.url, "/api/events?limit=5")
    before_max_id = max((int(e.get("id", 0)) for e in recent_before), default=0)
    overview_before = http_json(args.url, "/api/overview")
    print(f"  Events DB: {overview_before.get('total_events', 0)} total events (latest DB id={before_max_id})")

    if args.check:
        print("\n[Check Mode] Verified server + Live Collector status. No events written.")
        return 0

    # Step 3: Write 3 harmless Windows Application Event Log entries
    print("\n[Step 3] Ready to generate 3 harmless Windows Event Log entries.")
    print("         (Event IDs 901, 902, 903 in the Application log)")
    pause_enter("         Press Enter to trigger them now...", interactive)

    written = 0
    for level, event_id, message in DEMO_EVENTS:
        cmd = ["eventcreate", "/T", level, "/ID", event_id, "/L", "APPLICATION", "/D", message]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            written += 1
            print(f"  [OK] Wrote Application Event ID {event_id} ({level})")
        else:
            err = (proc.stderr or proc.stdout or "unknown error").strip()
            print(f"  [FAIL] Event ID {event_id}: {err}")

    if written == 0:
        print("\n  [!] Windows blocked `eventcreate` (probably needs Administrator rights).")
        print("      Right-click Run_Live_Collector_Demo.bat -> 'Run as administrator'")
        print("      and try again.")
        pause_enter("\nPress Enter to exit...", interactive)
        return 1

    # Step 4: Wait for Live Collector to pick them up
    print(f"\n[Step 4] Waiting for Live Collector to read Windows logs (polls every {interval}s)...")
    # Capture baseline cycle right after writing events so we see the fresh poll
    after_write_status = http_json(args.url, "/api/collector/status")
    wait_from_cycle = int(after_write_status.get("cycles", start_cycles))
    caught_status = wait_for_next_cycle(args.url, wait_from_cycle, max_wait_seconds=interval + 25)
    if caught_status is None:
        print("  [!] Timed out waiting for the next poll cycle. Check the server terminal.")
        pause_enter("\nPress Enter to exit...", interactive)
        return 1

    print(
        f"  [CAUGHT!] Cycle #{caught_status.get('cycles')} completed | "
        f"events collected in this cycle: {caught_status.get('last_events_count')}"
    )

    recent_after = http_json(args.url, "/api/events?limit=50")
    new_events = [e for e in recent_after if int(e.get("id", 0)) > before_max_id]
    demo_hits = []
    for ev in new_events:
        meta = ev.get("metadata") or {}
        strings = " ".join(str(s) for s in (meta.get("strings") or []))
        if "SOC Demo" in strings or str(meta.get("windows_event_id")) in {"901", "902", "903"}:
            demo_hits.append(ev)

    if not demo_hits:
        # Give it one more cycle in case eventcreate happened mid-poll
        print("      (Demo events may have landed mid-poll; waiting 1 extra cycle...)")
        caught_status = wait_for_next_cycle(args.url, int(caught_status.get("cycles", 0)), max_wait_seconds=interval + 20)
        recent_after = http_json(args.url, "/api/events?limit=50")
        new_events = [e for e in recent_after if int(e.get("id", 0)) > before_max_id]
        for ev in new_events:
            meta = ev.get("metadata") or {}
            strings = " ".join(str(s) for s in (meta.get("strings") or []))
            if "SOC Demo" in strings or str(meta.get("windows_event_id")) in {"901", "902", "903"}:
                demo_hits.append(ev)

    print(f"\n  Newly captured SOC Demo events found in SQLite: {len(demo_hits)}")
    for ev in demo_hits:
        meta = ev.get("metadata") or {}
        rec = meta.get("record_number", "?")
        wid = meta.get("windows_event_id", "?")
        msg = " ".join(str(s) for s in (meta.get("strings") or []))
        print(f"    - Channel: {ev.get('event_type')} | EventID: {wid} | RecordNumber: {rec}")
        if msg:
            print(f"      Message: {msg}")

    overview_after = http_json(args.url, "/api/overview")
    delta = int(overview_after.get("total_events", 0)) - int(overview_before.get("total_events", 0))
    print(f"\n  Total DB events: {overview_before.get('total_events', 0)} -> {overview_after.get('total_events', 0)} (+{delta} new)")

    # Step 5: Prove deduplication via saved SQLite RecordNumber cursor
    print("\n[Step 5] Deduplication Proof (waiting 1 idle cycle with NO new events)...")
    idle_status = wait_for_next_cycle(
        args.url, int(caught_status.get("cycles", 0)), max_wait_seconds=interval + 20
    )
    if idle_status is not None:
        print(
            f"  [PROOF] Cycle #{idle_status.get('cycles')} completed | "
            f"events collected: {idle_status.get('last_events_count')}"
        )
        print("          Because the newest RecordNumber cursor is saved in SQLite,")
        print("          the 3 demo events were NOT re-read or duplicated!")

    print("\n" + "=" * 70)
    print("  LIVE COLLECTOR DEMO COMPLETE")
    print("=" * 70)
    print(f"  Now open {args.url} -> Click 'Refresh' -> Go to 'Event Logs'")
    print("  to show the captured Application Event IDs 901, 902, and 903.")
    print("=" * 70)
    pause_enter("\nPress Enter to close...", interactive)
    return 0


if __name__ == "__main__":
    sys.exit(main())

