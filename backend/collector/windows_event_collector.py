"""Windows Event Log collector with rotation safety and catch-up pagination.

Returns raw, JSON-friendly records. Event normalization and database persistence
are handled downstream.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

try:
    import win32evtlog
except ImportError:  # pragma: no cover - exercised on non-Windows development hosts
    win32evtlog = None

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CollectorConfig:
    """Runtime settings for the collector."""

    channels: tuple[str, ...] = ("Security", "System", "Application")
    records_per_channel: int = 100
    max_catchup_records: int = 1000
    computer: str = "localhost"
    include_event_data: bool = True

    def __post_init__(self) -> None:
        if not self.channels:
            raise ValueError("At least one event channel is required")
        if self.records_per_channel < 1:
            raise ValueError("records_per_channel must be greater than zero")
        if self.max_catchup_records < 1:
            raise ValueError("max_catchup_records must be greater than zero")


@dataclass
class WindowsEventCollector:
    """Collect bounded batches of events from configured Windows channels."""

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

        Paginates newest-first up to ``max_catchup_records`` so traffic bursts
        larger than ``records_per_channel`` are caught up without silently
        skipping events. Channels that cannot be opened emit an explicit error
        event and keep their previous cursor.
        """
        self._ensure_windows_api()
        cursors = dict(last_record_numbers or {})
        collected: list[dict[str, Any]] = []
        for channel in self.config.channels:
            last_seen = int(cursors.get(channel, 0) or 0)
            try:
                records, newest = self._read_new_from_channel(channel, last_seen)
            except Exception as exc:
                collected.append(self._channel_error_event(channel, exc))
                continue
            collected.extend(records)
            if newest is not None:
                cursors[channel] = newest
        return collected, cursors

    def _channel_error_event(self, channel: str, exc: Exception) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        message = f"Failed to read Windows Event Log channel '{channel}': {exc}"
        return {
            "record_number": None,
            "event_instance_id": f"{self.config.computer}:{channel}:channel-error:{int(now.timestamp())}",
            "timestamp": now.isoformat(),
            "channel": channel,
            "source_name": "SOC-Collector",
            "event_id": None,
            "event_type": 1,
            "computer_name": self.config.computer,
            "action": "channel_access_error",
            "status": "failed",
            "strings": [message],
        }

    def _cursor_reset_event(self, channel: str, previous: int, current: int) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        message = (
            f"Event log cursor reset detected on channel '{channel}' "
            f"(previous record {previous} -> current {current}); possible log rollover or clearing. "
            f"Verify genuine Windows Event ID 1102/104 before assuming tampering."
        )
        logger.warning(message)
        return {
            "record_number": None,
            "event_instance_id": f"{self.config.computer}:{channel}:cursor-reset:{previous}-to-{current}",
            "timestamp": now.isoformat(),
            "channel": channel,
            "source_name": "SOC-Collector",
            "event_id": None,
            "event_type": 2,
            "computer_name": self.config.computer,
            "action": "log_cursor_reset",
            "status": "warning",
            "strings": [message],
        }

    def _event_gap_event(
        self,
        channel: str,
        expected_from_record: int,
        oldest_read_record: int,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        missing_estimate = max(0, oldest_read_record - expected_from_record)
        message = (
            f"Event gap detected on channel '{channel}': catch-up limit "
            f"({self.config.max_catchup_records}) reached before cursor. "
            f"expected_from_record={expected_from_record}, oldest_read_record={oldest_read_record}, "
            f"estimated_skipped={missing_estimate}."
        )
        logger.warning(message)
        return {
            "record_number": None,
            "event_instance_id": (
                f"{self.config.computer}:{channel}:event-gap:{expected_from_record}-to-{oldest_read_record}"
            ),
            "timestamp": now.isoformat(),
            "channel": channel,
            "source_name": "SOC-Collector",
            "event_id": None,
            "event_type": 2,
            "computer_name": self.config.computer,
            "action": "event_gap_detected",
            "status": "warning",
            "expected_from_record": expected_from_record,
            "oldest_read_record": oldest_read_record,
            "strings": [message],
        }

    def _read_new_from_channel(self, channel: str, last_seen: int) -> tuple[list[dict[str, Any]], int | None]:
        handle = win32evtlog.OpenEventLog(self.config.computer, channel)
        backwards = getattr(win32evtlog, "EVENTLOG_BACKWARDS_READ", 0)
        direction = backwards or win32evtlog.EVENTLOG_FORWARDS_READ
        flags = win32evtlog.EVENTLOG_SEQUENTIAL_READ | direction
        newest_first = bool(backwards)

        # Allow catch-up pagination beyond records_per_channel so bursts are not silently skipped.
        # For initial collection (last_seen == 0), stay bounded by records_per_channel.
        read_limit = (
            max(self.config.records_per_channel, self.config.max_catchup_records)
            if last_seen > 0
            else self.config.records_per_channel
        )
        batch_buffer_size = max(4096, min(self.config.records_per_channel, 256) * 512)

        records: list[dict[str, Any]] = []
        alerts: list[dict[str, Any]] = []
        effective_last_seen = last_seen
        newest = last_seen
        oldest_read: int | None = None
        reset_emitted = False
        reached_known = False
        hit_catchup_limit = False
        seen_any = False

        try:
            while len(records) < read_limit:
                batch = win32evtlog.ReadEventLog(handle, flags, 0, batch_buffer_size)
                if not batch:
                    break
                for event in batch:
                    seen_any = True
                    record_number = int(getattr(event, "RecordNumber", 0) or 0)
                    if record_number > 0:
                        if oldest_read is None or record_number < oldest_read:
                            oldest_read = record_number

                    # Inspect all read records for cursor reset/rollover (not only the first record).
                    if (
                        not reset_emitted
                        and last_seen > 0
                        and record_number > 0
                        and record_number < effective_last_seen
                    ):
                        # In newest-first mode, seeing record_number < last_seen BEFORE reaching last_seen
                        # means the channel rolled over or was cleared.
                        if newest_first and newest <= last_seen and not records:
                            alerts.append(self._cursor_reset_event(channel, last_seen, record_number))
                            effective_last_seen = 0
                            newest = 0
                            reset_emitted = True
                        elif newest_first and records and record_number < effective_last_seen:
                            # Already collected records above last_seen; hitting <= last_seen means we caught up.
                            reached_known = True
                            break

                    if record_number and record_number <= effective_last_seen:
                        reached_known = True
                        if newest_first:
                            break
                        continue

                    records.append(self._record_to_dict(event, channel))
                    if record_number > newest:
                        newest = record_number
                    if len(records) >= read_limit:
                        hit_catchup_limit = True
                        break
                if reached_known and newest_first:
                    break
        finally:
            win32evtlog.CloseEventLog(handle)

        # Forward-read fallback rollover check after scanning all available records.
        if not newest_first and not reset_emitted and last_seen > 0 and seen_any and newest == last_seen and not records:
            if oldest_read is not None and oldest_read < last_seen:
                alerts.append(self._cursor_reset_event(channel, last_seen, oldest_read))
                newest = oldest_read

        if not seen_any and last_seen > 0:
            alerts.append(self._cursor_reset_event(channel, last_seen, 0))
            newest = 0

        if (
            hit_catchup_limit
            and not reached_known
            and not reset_emitted
            and last_seen > 0
            and oldest_read is not None
            and oldest_read > last_seen + 1
        ):
            alerts.append(
                self._event_gap_event(
                    channel=channel,
                    expected_from_record=last_seen + 1,
                    oldest_read_record=oldest_read,
                )
            )

        if newest_first:
            records.reverse()
        combined = alerts + records
        return combined, newest if (newest != last_seen or alerts) else None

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
