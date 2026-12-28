"""Segmented SHA-256 hash-chained evidence ledger with signed checkpoints."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
SCHEMA_VERSION = "1.0"

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover
    HAS_CRYPTOGRAPHY = False
    Ed25519PrivateKey = None  # type: ignore[assignment]
    Ed25519PublicKey = None  # type: ignore[assignment]


class ReplayError(ValueError):
    """Raised when a device replays a duplicate or non-monotonic sequence number."""


def canonical_json(obj: Any) -> str:
    """Serialize deterministically for hashing and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _compute_record_hash(record_without_hash: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(record_without_hash))


def _compute_checkpoint_hash(checkpoint_body: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(checkpoint_body))


def _sign_checkpoint(
    checkpoint_hash: str,
    *,
    hmac_key: str | None = None,
    ed25519_private_key: Any = None,
) -> tuple[str, str]:
    msg = checkpoint_hash.encode("utf-8")
    if ed25519_private_key is not None:
        sig = ed25519_private_key.sign(msg)
        return "ed25519", base64.b64encode(sig).decode("ascii")
    if not hmac_key:
        raise ValueError("A signing key (EVIDENCE_SIGNING_KEY) or Ed25519 private key is required")
    sig_hex = hmac.new(hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return "hmac-sha256", sig_hex


def _verify_checkpoint_signature(
    checkpoint_hash: str,
    algorithm: str,
    signature: str,
    *,
    hmac_key: str | None = None,
    ed25519_public_key: Any = None,
) -> tuple[bool, str | None]:
    msg = checkpoint_hash.encode("utf-8")
    if algorithm == "ed25519":
        if ed25519_public_key is None:
            return False, "Missing Ed25519 public key for checkpoint signature verification"
        try:
            sig_bytes = base64.b64decode(signature.encode("ascii"))
            ed25519_public_key.verify(sig_bytes, msg)
            return True, None
        except Exception as exc:
            return False, f"Ed25519 signature verification failed: {exc}"
    if algorithm == "hmac-sha256":
        if not hmac_key:
            return False, "Missing EVIDENCE_SIGNING_KEY for HMAC-SHA256 checkpoint verification"
        expected = hmac.new(hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, str(signature)):
            return False, "HMAC-SHA256 checkpoint signature mismatch"
        return True, None
    return False, f"Unsupported signing algorithm: {algorithm}"


@dataclass
class VerificationReport:
    """Result of full segmented ledger integrity verification."""

    valid: bool
    segments_checked: int = 0
    checkpoints_checked: int = 0
    records_checked: int = 0
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "segments_checked": self.segments_checked,
            "checkpoints_checked": self.checkpoints_checked,
            "records_checked": self.records_checked,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


class SegmentedEvidenceLedger:
    """Append-only segmented SHA-256 hash-chained evidence store with signed checkpoints."""

    def __init__(
        self,
        ledger_dir: str | Path,
        *,
        signing_key: str | None = None,
        ed25519_private_key: Any = None,
        max_records_per_segment: int = 1000,
        max_bytes_per_segment: int = 5 * 1024 * 1024,
    ) -> None:
        self.ledger_dir = Path(ledger_dir)
        self.segments_dir = self.ledger_dir / "segments"
        self.checkpoints_path = self.ledger_dir / "checkpoints.jsonl"
        self.state_path = self.ledger_dir / "state.json"
        self.signing_key = signing_key if signing_key is not None else os.environ.get("EVIDENCE_SIGNING_KEY")
        self.ed25519_private_key = ed25519_private_key
        if self.ed25519_private_key is None and not self.signing_key:
            raise ValueError("Configure EVIDENCE_SIGNING_KEY or pass ed25519_private_key")
        self.max_records_per_segment = max(1, int(max_records_per_segment))
        self.max_bytes_per_segment = max(256, int(max_bytes_per_segment))
        self._lock = threading.Lock()

        self.segments_dir.mkdir(parents=True, exist_ok=True)
        self._state = self._load_or_init_state()

    def _load_or_init_state(self) -> dict[str, Any]:
        if self.state_path.exists():
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        return {
            "active_segment_num": 1,
            "active_segment_id": "seg-000001",
            "active_segment_day": _utc_now().strftime("%Y-%m-%d"),
            "active_record_count": 0,
            "active_bytes": 0,
            "active_start_seq": None,
            "active_end_seq": None,
            "last_hash": GENESIS_HASH,
            "last_checkpoint_hash": GENESIS_HASH,
            "device_last_seq": {},
        }

    def _persist_state(self) -> None:
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._state, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self.state_path)

    def _active_segment_path(self) -> Path:
        return self.segments_dir / f"{self._state['active_segment_id']}.jsonl"

    def append(
        self,
        *,
        device_id: str,
        event_id: str,
        source: str,
        event_time: str,
        sequence_number: int,
        payload: dict[str, Any],
        schema_version: str = SCHEMA_VERSION,
        receive_time: str | None = None,
    ) -> dict[str, Any]:
        """Validate monotonic sequence, hash-chain, append, and rotate segment if full."""
        clean_device = str(device_id or "").strip()
        if not clean_device:
            raise ValueError("device_id is required")
        seq = int(sequence_number)
        if seq < 1:
            raise ValueError("sequence_number must be >= 1")

        with self._lock:
            last_seq = int(self._state["device_last_seq"].get(clean_device, 0))
            if seq <= last_seq:
                raise ReplayError(
                    f"Replay/non-monotonic sequence for device '{clean_device}': "
                    f"received {seq}, last accepted {last_seq}"
                )

            today = _utc_now().strftime("%Y-%m-%d")
            if (
                self._state["active_record_count"] > 0
                and self._state["active_segment_day"] != today
            ):
                self._seal_active_segment_locked()

            rx_time = receive_time or _utc_now().isoformat()
            body: dict[str, Any] = {
                "device_id": clean_device,
                "event_id": str(event_id),
                "source": str(source),
                "event_time": str(event_time),
                "receive_time": rx_time,
                "sequence_number": seq,
                "schema_version": str(schema_version),
                "payload": payload if isinstance(payload, dict) else {"value": payload},
                "prev_hash": self._state["last_hash"],
            }
            record_hash = _compute_record_hash(body)
            full_record = {**body, "record_hash": record_hash}
            line = canonical_json(full_record) + "\n"
            line_bytes = len(line.encode("utf-8"))

            seg_path = self._active_segment_path()
            with seg_path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())

            self._state["last_hash"] = record_hash
            self._state["active_record_count"] += 1
            self._state["active_bytes"] += line_bytes
            if self._state["active_start_seq"] is None:
                self._state["active_start_seq"] = seq
            self._state["active_end_seq"] = seq
            self._state["device_last_seq"][clean_device] = seq

            checkpoint = None
            if (
                self._state["active_record_count"] >= self.max_records_per_segment
                or self._state["active_bytes"] >= self.max_bytes_per_segment
            ):
                checkpoint = self._seal_active_segment_locked()
            else:
                self._persist_state()

            return {
                "record": full_record,
                "segment_id": self._state["active_segment_id"] if checkpoint is None else checkpoint["segment_id"],
                "checkpoint": checkpoint,
            }

    def seal_current_segment(self) -> dict[str, Any] | None:
        """Explicitly rotate and seal the active segment with a signed checkpoint."""
        with self._lock:
            if self._state["active_record_count"] == 0:
                return None
            return self._seal_active_segment_locked()

    def _seal_active_segment_locked(self) -> dict[str, Any]:
        seg_id = self._state["active_segment_id"]
        ckpt_body = {
            "segment_id": seg_id,
            "start_seq": self._state["active_start_seq"],
            "end_seq": self._state["active_end_seq"],
            "record_count": self._state["active_record_count"],
            "final_hash": self._state["last_hash"],
            "prev_checkpoint_hash": self._state["last_checkpoint_hash"],
            "created_at": _utc_now().isoformat(),
        }
        ckpt_hash = _compute_checkpoint_hash(ckpt_body)
        alg, signature = _sign_checkpoint(
            ckpt_hash,
            hmac_key=self.signing_key,
            ed25519_private_key=self.ed25519_private_key,
        )
        checkpoint = {
            **ckpt_body,
            "checkpoint_hash": ckpt_hash,
            "signing_algorithm": alg,
            "signature": signature,
        }
        with self.checkpoints_path.open("a", encoding="utf-8") as handle:
            handle.write(canonical_json(checkpoint) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

        next_num = int(self._state["active_segment_num"]) + 1
        self._state["active_segment_num"] = next_num
        self._state["active_segment_id"] = f"seg-{next_num:06d}"
        self._state["active_segment_day"] = _utc_now().strftime("%Y-%m-%d")
        self._state["active_record_count"] = 0
        self._state["active_bytes"] = 0
        # Chain next segment's genesis prev_hash directly to the sealed checkpoint hash.
        self._state["last_hash"] = ckpt_hash
        self._state["last_checkpoint_hash"] = ckpt_hash
        self._state["active_start_seq"] = None
        self._state["active_end_seq"] = None
        self._persist_state()
        return checkpoint

    def list_checkpoints(self) -> list[dict[str, Any]]:
        if not self.checkpoints_path.exists():
            return []
        out: list[dict[str, Any]] = []
        for line in self.checkpoints_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out


def verify_ledger(
    ledger_dir: str | Path,
    *,
    signing_key: str | None = None,
    ed25519_public_key: Any = None,
) -> VerificationReport:
    """Verify every segment's hash chain, sequence continuity, and signed checkpoints."""
    base = Path(ledger_dir)
    segments_dir = base / "segments"
    checkpoints_path = base / "checkpoints.jsonl"
    state_path = base / "state.json"

    report = VerificationReport(valid=True)
    if not segments_dir.exists():
        report.valid = False
        report.errors.append(f"Segments directory not found: {segments_dir}")
        return report

    hmac_key = signing_key if signing_key is not None else os.environ.get("EVIDENCE_SIGNING_KEY")

    checkpoints: list[dict[str, Any]] = []
    if checkpoints_path.exists():
        for idx, line in enumerate(checkpoints_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                checkpoints.append(json.loads(line))
            except json.JSONDecodeError as exc:
                report.valid = False
                report.errors.append(f"Corrupt checkpoint line {idx}: {exc}")
                return report

    ckpt_by_seg = {c.get("segment_id"): c for c in checkpoints}
    segment_files = sorted(segments_dir.glob("seg-*.jsonl"))

    # Detect deleted sealed segments referenced by checkpoints.
    existing_seg_ids = {p.stem for p in segment_files}
    for ckpt in checkpoints:
        sid = ckpt.get("segment_id")
        if sid not in existing_seg_ids:
            report.valid = False
            report.errors.append(f"Missing sealed segment file: {sid}.jsonl")

    expected_prev_hash = GENESIS_HASH
    expected_prev_ckpt_hash = GENESIS_HASH
    device_last_seq: dict[str, int] = {}

    for seg_path in segment_files:
        seg_id = seg_path.stem
        report.segments_checked += 1
        lines = [ln for ln in seg_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        seg_record_count = 0
        seg_last_hash = expected_prev_hash

        for line_no, raw_line in enumerate(lines, start=1):
            try:
                rec = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                report.valid = False
                report.errors.append(f"{seg_id}.jsonl line {line_no}: invalid JSON ({exc})")
                continue

            recorded_hash = rec.get("record_hash")
            body = {k: v for k, v in rec.items() if k != "record_hash"}
            recomputed_hash = _compute_record_hash(body)
            if recorded_hash != recomputed_hash:
                report.valid = False
                report.errors.append(f"{seg_id}.jsonl line {line_no}: record_hash tampered or corrupted")
            if rec.get("prev_hash") != expected_prev_hash:
                report.valid = False
                report.errors.append(
                    f"{seg_id}.jsonl line {line_no}: prev_hash broken (expected {expected_prev_hash[:12]}..., got {str(rec.get('prev_hash'))[:12]}...)"
                )

            dev = str(rec.get("device_id") or "")
            seq = int(rec.get("sequence_number") or 0)
            prev_seq = device_last_seq.get(dev, 0)
            if seq <= prev_seq:
                report.valid = False
                report.errors.append(
                    f"{seg_id}.jsonl line {line_no}: non-monotonic/replayed sequence for {dev} ({seq} <= {prev_seq})"
                )
            elif prev_seq > 0 and seq > prev_seq + 1:
                report.valid = False
                report.errors.append(
                    f"{seg_id}.jsonl line {line_no}: missing sequence gap for {dev} (expected {prev_seq + 1}, got {seq})"
                )
            device_last_seq[dev] = max(prev_seq, seq)

            expected_prev_hash = str(recorded_hash)
            seg_last_hash = str(recorded_hash)
            seg_record_count += 1
            report.records_checked += 1

        if seg_id in ckpt_by_seg:
            ckpt = ckpt_by_seg[seg_id]
            report.checkpoints_checked += 1
            ckpt_body = {
                "segment_id": ckpt.get("segment_id"),
                "start_seq": ckpt.get("start_seq"),
                "end_seq": ckpt.get("end_seq"),
                "record_count": ckpt.get("record_count"),
                "final_hash": ckpt.get("final_hash"),
                "prev_checkpoint_hash": ckpt.get("prev_checkpoint_hash"),
                "created_at": ckpt.get("created_at"),
            }
            expected_ckpt_hash = _compute_checkpoint_hash(ckpt_body)
            if ckpt.get("checkpoint_hash") != expected_ckpt_hash:
                report.valid = False
                report.errors.append(f"Checkpoint for {seg_id}: checkpoint_hash mismatch")
            if ckpt.get("prev_checkpoint_hash") != expected_prev_ckpt_hash:
                report.valid = False
                report.errors.append(f"Checkpoint for {seg_id}: prev_checkpoint_hash chain broken")
            if int(ckpt.get("record_count") or 0) != seg_record_count:
                report.valid = False
                report.errors.append(
                    f"Checkpoint for {seg_id}: record_count mismatch (checkpoint={ckpt.get('record_count')}, file={seg_record_count})"
                )
            if ckpt.get("final_hash") != seg_last_hash:
                report.valid = False
                report.errors.append(f"Checkpoint for {seg_id}: final_hash does not match last segment record")

            ok, err = _verify_checkpoint_signature(
                str(ckpt.get("checkpoint_hash") or ""),
                str(ckpt.get("signing_algorithm") or ""),
                str(ckpt.get("signature") or ""),
                hmac_key=hmac_key,
                ed25519_public_key=ed25519_public_key,
            )
            if not ok:
                report.valid = False
                report.errors.append(f"Checkpoint for {seg_id}: {err}")

            expected_prev_ckpt_hash = str(ckpt.get("checkpoint_hash") or "")
            expected_prev_hash = expected_prev_ckpt_hash

    # Verify trailing state against observed records/checkpoints to catch tail truncation.
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            if state.get("last_hash") and state.get("last_hash") != expected_prev_hash:
                report.valid = False
                report.errors.append(
                    "Tail truncation or state mismatch: ledger tail hash does not match state.json"
                )
        except json.JSONDecodeError as exc:
            report.valid = False
            report.errors.append(f"Corrupt state.json: {exc}")

    return report
