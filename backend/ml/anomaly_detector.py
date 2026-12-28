"""Machine Learning Anomaly Detection using scikit-learn Isolation Forest."""

from __future__ import annotations

import csv
import ipaddress
import json
import math
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import numpy as np
from sklearn.ensemble import IsolationForest

FEATURE_NAMES: tuple[str, ...] = (
    "hour_of_day",
    "is_failed",
    "is_sensitive_process",
    "is_sensitive_action",
    "is_external_ip",
    "has_sensitive_file",
    "batch_burst_count",
)

SENSITIVE_PROCESSES = {
    "powershell",
    "powershell.exe",
    "cmd",
    "cmd.exe",
    "wmic",
    "wmic.exe",
    "certutil",
    "certutil.exe",
    "nmap",
    "nmap.exe",
    "curl",
    "curl.exe",
    "cipher",
    "cipher.exe",
    "whoami",
    "whoami.exe",
    "rundll32",
    "rundll32.exe",
    "mshta",
    "mshta.exe",
    "bitsadmin",
    "bitsadmin.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
    "sharpview",
    "sharpview.exe",
}

SENSITIVE_ACTIONS = {
    "privilege_escalation",
    "data_exfiltration",
    "mass_file_encryption",
    "network_scan",
    "sensitive_file_access",
    "audit_log_cleared",
    "scheduled_task_created",
    "service_installed",
}

SENSITIVE_FILE_TOKENS = (
    ".exe",
    ".ps1",
    ".bat",
    ".cmd",
    ".sql",
    "secret",
    "password",
    "system32",
    "encrypted",
)


@dataclass(frozen=True)
class MLAnomalyResult:
    """Result of Isolation Forest scoring for a single normalized event."""

    event_id: str
    timestamp: str | None
    action: str | None
    username: str | None
    source_ip: str | None
    process_name: str | None
    is_anomaly: bool
    anomaly_score: float  # 0..100 (higher = more anomalous)
    raw_decision_score: float
    severity: str
    reasons: list[str]
    features: dict[str, float]
    raw_is_anomaly: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "action": self.action,
            "username": self.username,
            "source_ip": self.source_ip,
            "process_name": self.process_name,
            "is_anomaly": self.is_anomaly,
            "raw_is_anomaly": self.raw_is_anomaly,
            "anomaly_score": self.anomaly_score,
            "raw_decision_score": self.raw_decision_score,
            "severity": self.severity,
            "reasons": self.reasons,
            "features": self.features,
        }


def _parse_hour(timestamp_value: Any) -> float:
    if not timestamp_value:
        return 12.0
    try:
        dt = datetime.fromisoformat(str(timestamp_value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return float(dt.astimezone(timezone.utc).hour)
    except ValueError:
        return 12.0


def _is_external_ip(ip_value: Any) -> bool:
    if not ip_value:
        return False
    try:
        addr = ipaddress.ip_address(str(ip_value).strip())
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return False
    # Treat RFC 1918 LAN addresses as internal; public and external-test IPs as external.
    for net_str in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
        if addr in ipaddress.ip_network(net_str):
            return False
    return True


def _is_sensitive_process(process_name: Any) -> bool:
    text = str(process_name or "").strip().lower()
    if not text:
        return False
    base = text.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    return base in SENSITIVE_PROCESSES or any(tok in text for tok in ("powershell", "nmap", "mimikatz", "cipher"))


def _has_sensitive_file(event: dict[str, Any]) -> bool:
    file_name = str(event.get("file_name") or "").lower()
    file_hash = str(event.get("file_hash") or "").strip()
    if file_hash:
        return True
    if not file_name:
        return False
    return any(token in file_name for token in SENSITIVE_FILE_TOKENS)


def _compute_burst_counts(events: list[dict[str, Any]]) -> list[float]:
    counts: dict[tuple[str, str], int] = {}
    keys: list[tuple[str, str]] = []
    for event in events:
        actor = str(event.get("source_ip") or event.get("username") or "local")
        action = str(event.get("action") or "event")
        key = (actor, action)
        keys.append(key)
        counts[key] = counts.get(key, 0) + 1
    return [float(counts[k]) for k in keys]


def extract_event_features(event: dict[str, Any], burst_count: float = 1.0) -> dict[str, float]:
    """Extract an interpretable numeric feature vector from a normalized event."""
    action = str(event.get("action") or "").strip().lower()
    status = str(event.get("status") or "").strip().lower()
    return {
        "hour_of_day": _parse_hour(event.get("timestamp")),
        "is_failed": 1.0 if (action == "login_failed" or status == "failed") else 0.0,
        "is_sensitive_process": 1.0 if _is_sensitive_process(event.get("process_name")) else 0.0,
        "is_sensitive_action": 1.0 if action in SENSITIVE_ACTIONS else 0.0,
        "is_external_ip": 1.0 if _is_external_ip(event.get("source_ip")) else 0.0,
        "has_sensitive_file": 1.0 if _has_sensitive_file(event) else 0.0,
        "batch_burst_count": float(max(1.0, burst_count)),
    }


def _default_normal_training_matrix() -> np.ndarray:
    """Generate a deterministic 2,000-sample baseline matrix of normal Windows endpoint activity."""
    rng = np.random.default_rng(42)
    rows: list[list[float]] = []
    # 1,800 normal business-hour logins, background system processes, internal LAN traffic
    for _ in range(1800):
        hour = float(rng.integers(8, 19))
        is_failed = 1.0 if rng.random() < 0.04 else 0.0
        burst = float(rng.choice([1.0, 1.0, 1.0, 2.0]))
        rows.append([hour, is_failed, 0.0, 0.0, 0.0, 0.0, burst])
    # 200 occasional normal off-hours scheduled/background activity
    for _ in range(200):
        hour = float(rng.choice([6, 7, 19, 20, 21]))
        rows.append([hour, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0])
    # Rare (~1%) single-indicator background variance so every IsolationForest tree observes [0, 1] bounds
    for col in (2, 3, 4, 5):
        for _ in range(20):
            row = [float(rng.integers(8, 19)), 0.0, 0.0, 0.0, 0.0, 0.0, 1.0]
            row[col] = 1.0
            rows.append(row)
    return np.array(rows, dtype=float)


def _explain_features(event: dict[str, Any], features: dict[str, float]) -> list[str]:
    reasons: list[str] = []
    if features["is_sensitive_action"] > 0:
        reasons.append(f"High-risk action observed ({event.get('action')})")
    if features["is_sensitive_process"] > 0:
        reasons.append(f"Suspicious process executed ({event.get('process_name')})")
    if features["is_external_ip"] > 0:
        reasons.append(f"External source IP ({event.get('source_ip')})")
    if features["has_sensitive_file"] > 0:
        reasons.append(f"Sensitive file indicator ({event.get('file_name') or event.get('file_hash')})")
    if features["batch_burst_count"] >= 3.0:
        reasons.append(f"Burst activity ({int(features['batch_burst_count'])} repeated events)")
    if features["is_failed"] > 0 and features["batch_burst_count"] >= 2.0:
        reasons.append("Repeated authentication/operation failures")
    hour = int(features["hour_of_day"])
    if hour < 6 or hour > 21:
        reasons.append(f"Off-hours activity ({hour:02d}:00 UTC)")
    if not reasons:
        reasons.append("Multivariate feature deviation detected by Isolation Forest")
    return reasons


def _decision_to_score(decision_value: float) -> float:
    """Map IsolationForest decision_function (negative=anomaly, positive=normal) to 0..100."""
    # Sigmoid centered at 0: decision=-0.2 -> ~73, decision=0 -> 50, decision=+0.15 -> ~27
    scaled = -decision_value * 6.5
    prob = 1.0 / (1.0 + math.exp(-scaled))
    return round(max(0.0, min(100.0, prob * 100.0)), 2)


def _score_to_severity(score: float, features: dict[str, float] | None = None) -> str:
    if features is not None:
        has_proc = features.get("is_sensitive_process", 0.0) > 0
        has_act = features.get("is_sensitive_action", 0.0) > 0
        has_file = features.get("has_sensitive_file", 0.0) > 0
        burst = features.get("batch_burst_count", 1.0)

        # Keep single-event/low-context ML signals calibrated so they do not override rule severities
        if not has_act and not has_proc and not has_file:
            return "low"
        if not has_file and burst <= 1.0:
            return "low"
        if has_file and not has_proc and burst <= 1.0:
            return "medium"
        if not has_act and not has_file:
            return "medium" if score >= 73.5 else "low"
    if score >= 85.0:
        return "critical"
    if score >= 78.0:
        return "high"
    if score >= 73.5:
        return "medium"
    return "low"


_OTRF_EVENT_ID_ACTIONS: dict[int, str] = {
    1: "process_created",
    3: "network_connection",
    11: "file_created",
    1102: "audit_log_cleared",
    4624: "login_success",
    4625: "login_failed",
    4663: "file_accessed",
    4688: "process_created",
    4697: "service_installed",
    4698: "scheduled_task_created",
    4720: "account_created",
    4740: "account_locked",
    5156: "network_connection",
    5158: "network_bind",
    7045: "service_installed",
}


def parse_otrf_event(raw: dict[str, Any], event_id: str) -> dict[str, Any]:
    """Normalize a raw OTRF Windows Security/Sysmon JSON record into the SIEM event schema."""
    image = str(raw.get("Image") or raw.get("NewProcessName") or raw.get("ProcessName") or raw.get("Application") or "")
    process_name = image.replace("/", "\\").rsplit("\\", 1)[-1] if image else None
    target_file = str(raw.get("TargetFilename") or raw.get("ImageLoaded") or "")
    file_name = target_file or None

    raw_event_code = raw.get("EventID")
    try:
        event_code = int(raw_event_code) if raw_event_code is not None else None
    except (TypeError, ValueError):
        event_code = None

    event_type_str = str(raw.get("EventType") or "").strip().upper()
    keywords = str(raw.get("Keywords") or "").lower()
    is_failed = (
        event_type_str == "AUDIT_FAILURE"
        or event_code == 4625
        or "audit failure" in keywords
    )
    status = "failed" if is_failed else "success"
    action = _OTRF_EVENT_ID_ACTIONS.get(event_code) if event_code is not None else None
    if not action:
        action = str(raw.get("Channel") or f"event_{raw_event_code}" or "event")

    source_ip = raw.get("SourceIp") or raw.get("IpAddress") or raw.get("SourceAddress")
    if isinstance(source_ip, str) and source_ip.strip() in {"", "-", "::", "::1", "0.0.0.0"}:
        source_ip = None

    return {
        "event_id": event_id,
        "timestamp": raw.get("@timestamp") or raw.get("TimeCreated") or raw.get("EventTime"),
        "action": action,
        "status": status,
        "username": raw.get("SubjectUserName") or raw.get("TargetUserName") or raw.get("User") or raw.get("Hostname"),
        "source_ip": source_ip,
        "process_name": process_name,
        "file_name": file_name,
    }


def _compute_windowed_burst_counts(events: list[dict[str, Any]], window_size: int = 20) -> list[float]:
    """Compute burst counts in realistic small event windows so large datasets match live batch scale."""
    bursts: list[float] = []
    for start in range(0, len(events), max(1, window_size)):
        chunk = events[start : start + window_size]
        bursts.extend(_compute_burst_counts(chunk))
    return bursts


class IsolationForestAnomalyDetector:
    """Unsupervised ML anomaly detector powered by scikit-learn IsolationForest."""

    def __init__(self, contamination: float = 0.08, n_estimators: int = 100, random_state: int = 42) -> None:
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=0.25,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        self.training_samples = 0
        self.trained_at = datetime.now(timezone.utc).isoformat()
        self.training_source = "default_normal_baseline"
        self.fit_default()

    def _base_training_matrix(self) -> tuple[np.ndarray, str]:
        """Build a clean normal baseline matrix from benign OTRF Windows logs + normal anchor."""
        anchor = _default_normal_training_matrix()
        data_dir = Path(__file__).resolve().parent.parent.parent / "data"
        json_files = sorted(data_dir.glob("*.json")) if data_dir.exists() else []
        if json_files:
            benign_events: list[dict[str, Any]] = []
            for json_path in json_files:
                with json_path.open("r", encoding="utf-8") as handle:
                    for idx, line in enumerate(handle):
                        line = line.strip()
                        if not line:
                            continue
                        raw = json.loads(line)
                        ev = parse_otrf_event(raw, f"otrf-{json_path.stem}-{idx}")
                        # Exclude attack/suspicious telemetry from the normal baseline
                        feat = extract_event_features(ev, burst_count=1.0)
                        if (
                            feat["is_failed"] == 0.0
                            and feat["is_sensitive_process"] == 0.0
                            and feat["is_sensitive_action"] == 0.0
                            and feat["is_external_ip"] == 0.0
                            and feat["has_sensitive_file"] == 0.0
                        ):
                            benign_events.append(ev)
            if benign_events:
                # Cap per-window burst counts to realistic live batch scale (<= 3)
                bursts = [min(3.0, b) for b in _compute_windowed_burst_counts(benign_events, window_size=10)]
                otrf_matrix = np.array(
                    [[extract_event_features(ev, b)[name] for name in FEATURE_NAMES] for ev, b in zip(benign_events, bursts)],
                    dtype=float,
                )
                combined = np.vstack([anchor, otrf_matrix])
                return combined, f"normal_baseline + benign_otrf_logs ({len(benign_events)} events)"
        return anchor, "default_normal_baseline"

    def fit_default(self) -> dict[str, Any]:
        """Train IsolationForest on real OTRF Windows logs if available, else baseline."""
        x_train, source = self._base_training_matrix()
        self.model.fit(x_train)
        self.training_samples = int(x_train.shape[0])
        self.trained_at = datetime.now(timezone.utc).isoformat()
        self.training_source = source
        return self.get_status()

    def fit_from_events(
        self,
        events: Iterable[dict[str, Any]],
        include_default_baseline: bool = True,
        export_csv_path: Path | None = None,
    ) -> dict[str, Any]:
        """Retrain IsolationForest using stored events (optionally anchored by benign baseline)."""
        event_list = list(events)
        bursts = (
            [min(3.0, b) for b in _compute_windowed_burst_counts(event_list, window_size=10)]
            if event_list
            else []
        )
        extracted = [
            [extract_event_features(ev, burst)[name] for name in FEATURE_NAMES]
            for ev, burst in zip(event_list, bursts)
        ]
        matrices: list[np.ndarray] = []
        base_source = ""
        if include_default_baseline or len(extracted) < 20:
            base_matrix, base_source = self._base_training_matrix()
            matrices.append(base_matrix)
        if extracted:
            matrices.append(np.array(extracted, dtype=float))
        x_train = np.vstack(matrices)
        self.model.fit(x_train)
        self.training_samples = int(x_train.shape[0])
        self.trained_at = datetime.now(timezone.utc).isoformat()
        self.training_source = (
            f"{base_source} + {len(extracted)} stored events"
            if base_source
            else f"stored_events ({len(extracted)} events)"
        )
        if export_csv_path is not None:
            with export_csv_path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(FEATURE_NAMES)
                writer.writerows(x_train.tolist())
        return self.get_status()

    def score_batch(
        self,
        events: Iterable[dict[str, Any]],
        *,
        context_events: Iterable[dict[str, Any]] | None = None,
        use_indicator_gate: bool = True,
    ) -> list[MLAnomalyResult]:
        """Score a batch of normalized events and return ML anomaly results.

        When ``context_events`` is provided (e.g., the rolling evaluation window),
        ``batch_burst_count`` is computed over the deduplicated union of context
        and incoming events so bursts spanning consecutive polls are visible to
        Isolation Forest, while only incoming ``events`` are returned.

        Set ``use_indicator_gate=False`` to inspect raw unsupervised Isolation
        Forest flags without the ``has_security_indicator`` heuristic gate.
        """
        event_list = list(events)
        if not event_list:
            return []

        if context_events is not None:
            ctx_counts: dict[tuple[str, str], int] = {}
            seen_ids: set[str] = set()
            for ev in context_events:
                eid = ev.get("event_id")
                if eid is not None:
                    seen_ids.add(str(eid))
                actor = str(ev.get("source_ip") or ev.get("username") or "local")
                action = str(ev.get("action") or "event")
                ctx_counts[(actor, action)] = ctx_counts.get((actor, action), 0) + 1
            for ev in event_list:
                eid = ev.get("event_id")
                if eid is not None and str(eid) in seen_ids:
                    continue
                actor = str(ev.get("source_ip") or ev.get("username") or "local")
                action = str(ev.get("action") or "event")
                ctx_counts[(actor, action)] = ctx_counts.get((actor, action), 0) + 1
            bursts = [
                float(ctx_counts[(str(ev.get("source_ip") or ev.get("username") or "local"), str(ev.get("action") or "event"))])
                for ev in event_list
            ]
        else:
            bursts = _compute_burst_counts(event_list)

        feature_dicts = [
            extract_event_features(ev, burst)
            for ev, burst in zip(event_list, bursts)
        ]
        matrix = np.array(
            [[f[name] for name in FEATURE_NAMES] for f in feature_dicts],
            dtype=float,
        )
        predictions = self.model.predict(matrix)
        decision_scores = self.model.decision_function(matrix)

        results: list[MLAnomalyResult] = []
        for event, feat, pred, raw_score in zip(event_list, feature_dicts, predictions, decision_scores):
            score = _decision_to_score(float(raw_score))
            raw_is_anomaly = bool(int(pred) == -1)
            has_security_indicator = (
                feat["is_sensitive_process"] > 0
                or feat["is_sensitive_action"] > 0
                or feat["is_external_ip"] > 0
                or feat["has_sensitive_file"] > 0
                or feat["batch_burst_count"] >= 3.0
                or (feat["is_failed"] > 0 and feat["batch_burst_count"] >= 2.0)
            )
            is_anomaly = bool(raw_is_anomaly and has_security_indicator) if use_indicator_gate else raw_is_anomaly
            if use_indicator_gate and not is_anomaly and score >= 50.0:
                score = min(score, 49.0)
            reasons = _explain_features(event, feat) if is_anomaly else ["Consistent with normal endpoint baseline"]
            results.append(
                MLAnomalyResult(
                    event_id=str(event.get("event_id") or event.get("record_number") or "unknown"),
                    timestamp=event.get("timestamp"),
                    action=event.get("action"),
                    username=event.get("username"),
                    source_ip=event.get("source_ip"),
                    process_name=event.get("process_name"),
                    is_anomaly=is_anomaly,
                    anomaly_score=score,
                    raw_decision_score=round(float(raw_score), 4),
                    severity=_score_to_severity(score, feat) if is_anomaly else "low",
                    reasons=reasons,
                    features=feat,
                    raw_is_anomaly=raw_is_anomaly,
                )
            )
        return results

    def get_status(self) -> dict[str, Any]:
        return {
            "algorithm": "IsolationForest (scikit-learn)",
            "trained": self.training_samples > 0,
            "training_samples": self.training_samples,
            "training_source": self.training_source,
            "trained_at": self.trained_at,
            "contamination": self.contamination,
            "n_estimators": self.n_estimators,
            "features": list(FEATURE_NAMES),
        }
