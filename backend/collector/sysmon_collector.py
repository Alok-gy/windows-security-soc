"""Sysmon Operational XML Event Log collector (no custom kernel driver required).

Reads ``Microsoft-Windows-Sysmon/Operational`` via the modern Windows Event Log
API (``EvtQuery`` / ``EvtRender``) and parses key Sysmon Event IDs (1, 3, 11, 13, 22)
into raw dicts compatible with ``backend.normalization.normalizer.normalize_event()``.
"""

from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

try:
    import win32evtlog
except ImportError:  # pragma: no cover
    win32evtlog = None

logger = logging.getLogger(__name__)

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SYSMON_EVENT_ACTIONS: dict[int, tuple[str, str]] = {
    1: ("Process", "process_created"),
    3: ("Network", "network_connection"),
    11: ("File", "file_created"),
    13: ("Registry", "registry_value_set"),
    22: ("DNS", "dns_query"),
}

_SHA256_RX = re.compile(r"SHA256=([A-Fa-f0-9]{64})")
_MD5_RX = re.compile(r"MD5=([A-Fa-f0-9]{32})")


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def extract_primary_hash(hashes_field: str | None) -> str | None:
    """Extract SHA-256 (preferred) or MD5 from a Sysmon Hashes string."""
    text = str(hashes_field or "")
    m256 = _SHA256_RX.search(text)
    if m256:
        return m256.group(1).lower()
    mmd5 = _MD5_RX.search(text)
    if mmd5:
        return mmd5.group(1).lower()
    return None


def parse_sysmon_xml(xml_text: str) -> dict[str, Any] | None:
    """Parse one rendered Sysmon Windows Event XML record into a normalized-friendly raw dict."""
    if not xml_text or not xml_text.strip():
        return None
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        logger.warning("Skipping malformed Sysmon XML event: %s", exc)
        return None

    system_fields: dict[str, str] = {}
    timestamp: str | None = None
    event_data: dict[str, str] = {}

    for child in root:
        cname = _strip_ns(child.tag)
        if cname == "System":
            for snode in child:
                sname = _strip_ns(snode.tag)
                if sname == "TimeCreated":
                    timestamp = snode.attrib.get("SystemTime")
                elif snode.text:
                    system_fields[sname] = snode.text.strip()
        elif cname == "EventData":
            for dnode in child:
                if _strip_ns(dnode.tag) == "Data":
                    key = dnode.attrib.get("Name", "")
                    if key:
                        event_data[key] = (dnode.text or "").strip()

    try:
        event_id = int(system_fields.get("EventID", "0"))
    except ValueError:
        event_id = 0
    try:
        record_number = int(system_fields["EventRecordID"]) if "EventRecordID" in system_fields else None
    except ValueError:
        record_number = None

    computer = system_fields.get("Computer") or "localhost"
    ev_type, action = SYSMON_EVENT_ACTIONS.get(event_id, ("Sysmon", f"sysmon_event_{event_id}"))

    image = event_data.get("Image") or ""
    process_name = image.replace("/", "\\").rsplit("\\", 1)[-1] if image else None
    file_hash = extract_primary_hash(event_data.get("Hashes"))

    record: dict[str, Any] = {
        "record_number": record_number,
        "event_instance_id": f"{computer}:Sysmon:{record_number}" if record_number is not None else None,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "channel": "Sysmon",
        "source_name": "Microsoft-Windows-Sysmon",
        "event_id": event_id,
        "event_type": ev_type,
        "action": action,
        "status": "success",
        "computer_name": computer,
        "username": event_data.get("User") or None,
        "process_name": process_name,
        "file_name": event_data.get("TargetFilename") or event_data.get("TargetObject") or None,
        "file_hash": file_hash,
        "source_ip": event_data.get("SourceIp") or None,
        "destination_ip": event_data.get("DestinationIp") or None,
        "domain": event_data.get("QueryName") or None,
        "strings": [v for v in (event_data.get("CommandLine"), event_data.get("ParentImage"), event_data.get("QueryResults")) if v],
        "sysmon_data": {
            k: v
            for k, v in {
                "image": image or None,
                "command_line": event_data.get("CommandLine") or None,
                "parent_image": event_data.get("ParentImage") or None,
                "pid": event_data.get("ProcessId") or None,
                "destination_port": event_data.get("DestinationPort") or None,
                "protocol": event_data.get("Protocol") or None,
                "target_object": event_data.get("TargetObject") or None,
                "registry_details": event_data.get("Details") or None,
                "query_results": event_data.get("QueryResults") or None,
            }.items()
            if v is not None
        },
    }
    return record


class SysmonCollector:
    """Collect new events from ``Microsoft-Windows-Sysmon/Operational`` via EvtQuery XML API."""

    def __init__(self, channel: str = SYSMON_CHANNEL, max_records: int = 100) -> None:
        self.channel = channel
        self.max_records = max(1, min(int(max_records), 1000))

    @staticmethod
    def is_available() -> dict[str, Any]:
        """Check whether Sysmon Operational channel exists and is readable."""
        if win32evtlog is None or not hasattr(win32evtlog, "EvtQuery"):
            return {"accessible": False, "requires_admin": False, "error": "pywin32 EvtQuery API unavailable"}
        try:
            handle = win32evtlog.EvtQuery(
                SYSMON_CHANNEL,
                win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
                "*",
            )
            try:
                handle.Close()
            except Exception:
                pass
            return {"accessible": True, "requires_admin": False, "error": None}
        except Exception as exc:
            msg = str(exc)
            lower = msg.lower()
            is_denied = "access is denied" in lower or getattr(exc, "winerror", None) == 5
            is_missing = "could not be found" in lower or getattr(exc, "winerror", None) == 15007
            return {
                "accessible": False,
                "requires_admin": is_denied,
                "error": (
                    "Sysmon is not installed (Microsoft-Windows-Sysmon/Operational channel not found)"
                    if is_missing
                    else ("Requires Administrator privileges" if is_denied else msg)
                ),
            }

    def collect_since(self, last_record_id: int = 0) -> tuple[list[dict[str, Any]], int]:
        """Return parsed Sysmon events newer than ``last_record_id`` plus the new cursor."""
        if win32evtlog is None or not hasattr(win32evtlog, "EvtQuery"):
            raise RuntimeError("pywin32 EvtQuery API is required to collect Sysmon events")

        query = (
            f"*[System[(EventRecordID>{int(last_record_id)})]]"
            if int(last_record_id) > 0
            else "*"
        )
        flags = win32evtlog.EvtQueryChannelPath | (
            win32evtlog.EvtQueryForwardDirection
            if int(last_record_id) > 0
            else win32evtlog.EvtQueryReverseDirection
        )
        handle = win32evtlog.EvtQuery(self.channel, flags, query)
        parsed: list[dict[str, Any]] = []
        newest = int(last_record_id)
        try:
            while len(parsed) < self.max_records:
                batch_size = min(25, self.max_records - len(parsed))
                events = win32evtlog.EvtNext(handle, batch_size)
                if not events:
                    break
                for ev in events:
                    xml_text = win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml)
                    rec = parse_sysmon_xml(xml_text)
                    if rec is None:
                        continue
                    parsed.append(rec)
                    rec_num = rec.get("record_number")
                    if rec_num is not None and int(rec_num) > newest:
                        newest = int(rec_num)
        finally:
            try:
                handle.Close()
            except Exception:
                pass
        if int(last_record_id) == 0:
            parsed.reverse()
        elif not parsed:
            check_handle = None
            try:
                check_handle = win32evtlog.EvtQuery(
                    self.channel,
                    win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
                    "*",
                )
                latest = win32evtlog.EvtNext(check_handle, 1)
                if latest:
                    latest_xml = win32evtlog.EvtRender(latest[0], win32evtlog.EvtRenderEventXml)
                    latest_rec = parse_sysmon_xml(latest_xml)
                    latest_num = int(latest_rec["record_number"]) if latest_rec and latest_rec.get("record_number") is not None else 0
                    if 0 < latest_num < int(last_record_id):
                        logger.warning(
                            "Sysmon cursor reset detected (previous=%d -> current=%d); possible log clear.",
                            int(last_record_id),
                            latest_num,
                        )
                        parsed.append(
                            {
                                "record_number": None,
                                "event_instance_id": f"Sysmon:cursor-reset:{int(last_record_id)}-to-{latest_num}",
                                "timestamp": datetime.now(timezone.utc).isoformat(),
                                "channel": "Sysmon",
                                "source_name": "SOC-Collector",
                                "event_id": None,
                                "event_type": "Sysmon",
                                "action": "log_cursor_reset",
                                "status": "warning",
                                "strings": [
                                    f"Sysmon Operational log cursor reset detected ({int(last_record_id)} -> {latest_num})."
                                ],
                            }
                        )
                        newest = 0
            except Exception as exc:
                logger.warning("Sysmon rollover check failed: %s", exc)
            finally:
                if check_handle is not None:
                    try:
                        check_handle.Close()
                    except Exception:
                        pass
        return parsed, newest
