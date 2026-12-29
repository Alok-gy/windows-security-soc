"""Event normalization utilities."""

from __future__ import annotations

import re
from typing import Any, Dict


WINDOWS_EVENT_MAPPINGS: dict[int, dict[str, Any]] = {
    4624: {
        "event_type": "Authentication",
        "action": "login_success",
        "status": "success",
        "username_index": 5,
        "source_ip_index": 18,
    },
    4625: {
        "event_type": "Authentication",
        "action": "login_failed",
        "status": "failed",
        "username_index": 5,
        "source_ip_index": 19,
    },
    4688: {
        "event_type": "Process",
        "action": "process_created",
        "status": "success",
        "username_index": 1,
        "process_name_index": 5,
    },
    4698: {
        "event_type": "Process",
        "action": "scheduled_task_created",
        "status": "success",
        "username_index": 1,
    },
    1102: {
        "event_type": "Security",
        "action": "audit_log_cleared",
        "status": "success",
        "username_index": 1,
    },
    104: {
        "event_type": "System",
        "action": "log_cleared",
        "status": "success",
        "username_index": 0,
    },
    4719: {
        "event_type": "Security",
        "action": "audit_policy_changed",
        "status": "success",
        "username_index": 1,
    },
    4697: {
        "event_type": "System",
        "action": "service_installed",
        "status": "success",
        "username_index": 1,
    },
    7045: {
        "event_type": "System",
        "action": "service_installed",
        "status": "success",
    },
    4720: {
        "event_type": "Authentication",
        "action": "account_created",
        "status": "success",
        "username_index": 1,
    },
    4740: {
        "event_type": "Authentication",
        "action": "account_locked",
        "status": "failed",
        "username_index": 1,
    },
}


def normalize_event(raw_event: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a raw Windows or synthetic event into the common schema."""
    normalized: Dict[str, Any] = {
        "event_id": None,
        "timestamp": None,
        "event_type": None,
        "username": None,
        "source_ip": None,
        "action": None,
        "status": None,
        "hostname": None,
        "process_name": None,
        "file_name": None,
        "file_hash": None,
        "url": None,
        "domain": None,
        "metadata": {},
    }

    event_code = _as_int(raw_event.get("event_id"))
    mapping = WINDOWS_EVENT_MAPPINGS.get(event_code or -1, {})
    strings = raw_event.get("strings") or []
    source_name = _clean_string(raw_event.get("source_name"))

    normalized["event_id"] = _event_instance_id(raw_event)
    normalized["timestamp"] = raw_event.get("timestamp")
    normalized["hostname"] = raw_event.get("computer_name")
    normalized["event_type"] = mapping.get("event_type") or raw_event.get("channel")
    normalized["action"] = raw_event.get("action") or mapping.get("action")
    normalized["status"] = raw_event.get("status") or mapping.get("status")
    normalized["username"] = raw_event.get("username") or _string_at(
        strings, mapping.get("username_index")
    )
    normalized["source_ip"] = raw_event.get("source_ip") or _string_at(
        strings, mapping.get("source_ip_index")
    )
    normalized["process_name"] = raw_event.get("process_name") or _string_at(
        strings, mapping.get("process_name_index")
    )
    normalized["file_name"] = _clean_string(raw_event.get("file_name"))

    if not mapping and source_name == "EventCreate" and event_code in {901, 902, 903}:
        joined = " ".join(str(s) for s in strings)
        if event_code == 901:
            normalized["event_type"] = "Process"
            normalized["action"] = normalized["action"] or "process_created"
            normalized["status"] = normalized["status"] or "failed"
            normalized["process_name"] = normalized["process_name"] or "powershell.exe"
        elif event_code == 902:
            normalized["event_type"] = "Authentication"
            normalized["action"] = normalized["action"] or "login_failed"
            normalized["status"] = normalized["status"] or "failed"
        elif event_code == 903:
            normalized["event_type"] = "System"
            normalized["action"] = normalized["action"] or "sensitive_file_access"
            normalized["status"] = normalized["status"] or "failed"
        if not normalized["source_ip"]:
            ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", joined)
            if ip_match:
                normalized["source_ip"] = ip_match.group(0)
        if not normalized["username"]:
            user_match = re.search(r"user=([A-Za-z0-9_.-]+)", joined)
            if user_match:
                normalized["username"] = user_match.group(1)
        if not normalized["file_name"]:
            file_match = re.search(r"[A-Za-z]:\\[^\s\"']+", joined)
            if file_match:
                normalized["file_name"] = file_match.group(0)

    if normalized["action"] is None and (source_name or event_code is not None):
        if source_name and event_code is not None:
            normalized["action"] = f"{source_name} (#{event_code})"
        elif source_name:
            normalized["action"] = source_name
        else:
            normalized["action"] = f"windows_event_{event_code}"

    if normalized["status"] is None and isinstance(raw_event.get("event_type"), int):
        win_type = raw_event.get("event_type")
        normalized["status"] = {1: "failed", 2: "warning", 4: "info", 8: "success", 16: "failed"}.get(
            win_type, "info"
        )
    normalized["file_hash"] = _clean_string(
        raw_event.get("file_hash") or raw_event.get("sha256") or raw_event.get("md5") or raw_event.get("sha1")
    )
    normalized["url"] = _clean_string(raw_event.get("url"))
    normalized["domain"] = _clean_string(raw_event.get("domain"))

    metadata: Dict[str, Any] = {}
    if raw_event.get("destination_ip"):
        metadata["destination_ip"] = _clean_string(raw_event.get("destination_ip"))
    if strings:
        metadata["strings"] = strings
    if raw_event.get("data") is not None:
        metadata["data"] = raw_event["data"]
    if raw_event.get("source_name"):
        metadata["source_name"] = raw_event["source_name"]
    if raw_event.get("record_number") is not None:
        metadata["record_number"] = raw_event["record_number"]
    if raw_event.get("event_category") is not None:
        metadata["event_category"] = raw_event["event_category"]
    if event_code is not None:
        metadata["windows_event_id"] = event_code
    if isinstance(raw_event.get("sysmon_data"), dict):
        for k, v in raw_event["sysmon_data"].items():
            if v is not None:
                metadata[k] = v
    normalized["metadata"] = metadata

    return normalized


def _as_int(value: Any) -> int | None:
    try:
        return int(value) & 0xFFFF
    except (TypeError, ValueError):
        return None


def _event_instance_id(raw_event: Dict[str, Any]) -> str | None:
    explicit_id = raw_event.get("event_instance_id")
    if explicit_id is not None:
        return str(explicit_id)
    record_number = raw_event.get("record_number")
    if record_number is not None:
        host = raw_event.get("computer_name") or "unknown-host"
        channel = raw_event.get("channel") or "unknown-channel"
        return f"{host}:{channel}:{record_number}"
    event_id = raw_event.get("event_id")
    if event_id is None:
        return None
    # Preserve unique string/UUID event IDs (e.g. simulator events), but never
    # collapse unrelated Windows events onto a bare numeric Event ID like 4625.
    if isinstance(event_id, int):
        return None
    text = str(event_id).strip()
    if not text or text.isdigit():
        return None
    return text


def _string_at(strings: Any, index: Any) -> str | None:
    if index is None or not isinstance(strings, (list, tuple)):
        return None
    try:
        return _clean_string(strings[int(index)])
    except (IndexError, TypeError, ValueError):
        return None


def _clean_string(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text and text != "-" else None
