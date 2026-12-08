"""Small Windows Event Log collector.

This module deliberately returns raw, JSON-friendly records. Event normalization
and database persistence are implemented in later project phases.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timezone
from typing import Any

try:
    import win32evtlog
except ImportError:  # pragma: no cover - exercised on non-Windows development hosts
    win32evtlog = None


@dataclass(frozen=True)
class CollectorConfig:
    """Runtime settings for the collector."""

    channels: tuple[str, ...] = ("Security", "System", "Application")
    records_per_channel: int = 100
    computer: str = "localhost"
    include_event_data: bool = True

    def __post_init__(self) -> None:
        if not self.channels:
            raise ValueError("At least one event channel is required")
        if self.records_per_channel < 1:
            raise ValueError("records_per_channel must be greater than zero")


@dataclass
class WindowsEventCollector:
    """Collect a bounded batch of events from configured Windows channels."""

    config: CollectorConfig = field(default_factory=CollectorConfig)

    def collect_once(self) -> list[dict[str, Any]]:
        """Return up to ``records_per_channel`` raw records per channel."""
        self._ensure_windows_api()
        collected: list[dict[str, Any]] = []
        for channel in self.config.channels:
            collected.extend(self._read_channel(channel))
        return collected

    def _read_channel(self, channel: str) -> list[dict[str, Any]]:
        handle = win32evtlog.OpenEventLog(self.config.computer, channel)
        flags = win32evtlog.EVENTLOG_SEQUENTIAL_READ | win32evtlog.EVENTLOG_FORWARDS_READ
        records: list[dict[str, Any]] = []
        try:
            while len(records) < self.config.records_per_channel:
                batch = win32evtlog.ReadEventLog(
                    handle,
                    flags,
                    0,
                    max(4096, self.config.records_per_channel * 512),
                )
                if not batch:
                    break
                records.extend(self._record_to_dict(event, channel) for event in batch)
        finally:
            win32evtlog.CloseEventLog(handle)
        return records[: self.config.records_per_channel]

    def _record_to_dict(self, event: Any, channel: str) -> dict[str, Any]:
        record: dict[str, Any] = {
            "record_number": getattr(event, "RecordNumber", None),
            "timestamp": _to_iso_timestamp(getattr(event, "TimeGenerated", None)),
            "channel": channel,
            "source_name": getattr(event, "SourceName", None),
            "event_id": _event_id(getattr(event, "EventID", None)),
            "event_type": getattr(event, "EventType", None),
            "event_category": getattr(event, "EventCategory", None),
            "computer_name": getattr(event, "ComputerName", self.config.computer),
            "user_sid": _sid_to_string(getattr(event, "Sid", None)),
            "strings": list(getattr(event, "StringInserts", None) or []),
        }
        if self.config.include_event_data:
            record["data"] = _bytes_to_jsonable(getattr(event, "Data", b""))
        return record


    def collect_since(
        self, last_record_numbers: dict[str, int] | None = None
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        """Return only records newer than the last seen record number per channel.

        Reads newest-first when the Windows API supports it, so a continuous
        collector does not keep reprocessing the oldest events in the log.
        Channels that cannot be opened are skipped.
        """
        self._ensure_windows_api()
        cursors = dict(last_record_numbers or {})
        collected: list[dict[str, Any]] = []
        for channel in self.config.channels:
            try:
                records, newest = self._read_new_from_channel(channel, int(cursors.get(channel, 0) or 0))
            except Exception:
                continue
            collected.extend(records)
            if newest:
                cursors[channel] = newest
        return collected, cursors

    def _read_new_from_channel(self, channel: str, last_seen: int) -> tuple[list[dict[str, Any]], int]:
        handle = win32evtlog.OpenEventLog(self.config.computer, channel)
        backwards = getattr(win32evtlog, "EVENTLOG_BACKWARDS_READ", 0)
        direction = backwards or win32evtlog.EVENTLOG_FORWARDS_READ
        flags = win32evtlog.EVENTLOG_SEQUENTIAL_READ | direction
        newest_first = bool(backwards)
        records: list[dict[str, Any]] = []
        newest = last_seen
        try:
            while len(records) < self.config.records_per_channel:
                batch = win32evtlog.ReadEventLog(
                    handle,
                    flags,
                    0,
                    max(4096, self.config.records_per_channel * 512),
                )
                if not batch:
                    break
                reached_known = False
                for event in batch:
                    record_number = int(getattr(event, "RecordNumber", 0) or 0)
                    if record_number and record_number <= last_seen:
                        reached_known = True
                        if newest_first:
                            break
                        continue
                    records.append(self._record_to_dict(event, channel))
                    if record_number > newest:
                        newest = record_number
                    if len(records) >= self.config.records_per_channel:
                        break
                if reached_known and newest_first:
                    break
        finally:
            win32evtlog.CloseEventLog(handle)
        if newest_first:
            records.reverse()
        return records[: self.config.records_per_channel], newest

    @staticmethod
    def _ensure_windows_api() -> None:
        if win32evtlog is None:
            raise RuntimeError(
                "pywin32 is required to collect Windows Event Logs. "
                "Install dependencies with: pip install -r requirements.txt"
            )

    def check_channel_access(self, channels: tuple[str, ...] | list[str]) -> dict[str, dict[str, Any]]:
        """Check whether each Windows event channel can be opened without admin errors."""
        results: dict[str, dict[str, Any]] = {}
        if win32evtlog is None:
            for ch in channels:
                results[ch] = {"accessible": False, "requires_admin": False, "error": "pywin32 not installed"}
            return results
        for ch in channels:
            try:
                handle = win32evtlog.OpenEventLog(self.config.computer, ch)
                try:
                    win32evtlog.CloseEventLog(handle)
                except Exception:
                    pass
                results[ch] = {"accessible": True, "requires_admin": False, "error": None}
            except Exception as exc:
                msg = str(exc)
                winerr = getattr(exc, "winerror", None)
                is_denied = isinstance(exc, PermissionError) or winerr == 5 or "access is denied" in msg.lower()
                results[ch] = {
                    "accessible": False,
                    "requires_admin": is_denied,
                    "error": "Requires Administrator privileges" if is_denied else msg,
                }
        return results


def _event_id(value: Any) -> int | None:
    if value is None:
        return None
    return int(value) & 0xFFFF


def _to_iso_timestamp(value: Any) -> str | None:
    if value is None:
        return None
    if hasattr(value, "astimezone"):
        return value.astimezone(timezone.utc).isoformat()
    return str(value)


def _sid_to_string(value: Any) -> str | None:
    if value is None:
        return None
    try:
        import win32security

        return win32security.ConvertSidToStringSid(value)
    except (ImportError, OSError, TypeError):
        return str(value)


def _bytes_to_jsonable(value: Any) -> str | None:
    if value in (None, b""):
        return None
    if isinstance(value, bytes):
        return value.hex()
    return str(value)
