"""Machine Learning Anomaly Detection using scikit-learn Isolation Forest."""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass
from datetime import datetime, timezone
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "action": self.action,
            "username": self.username,
            "source_ip": self.source_ip,
            "process_name": self.process_name,
            "is_anomaly": self.is_anomaly,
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


def _score_to_severity(score: float) -> str:
    if score >= 80.0:
        return "critical"
    if score >= 65.0:
        return "high"
    if score >= 50.0:
        return "medium"
    return "low"


class IsolationForestAnomalyDetector:
    """Unsupervised ML anomaly detector powered by scikit-learn IsolationForest."""

    def __init__(self, contamination: float = 0.08, n_estimators: int = 100, random_state: int = 42) -> None:
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        self.training_samples = 0
        self.trained_at = datetime.now(timezone.utc).isoformat()
        self.training_source = "default_normal_baseline"
        self.fit_default()

    def fit_default(self) -> dict[str, Any]:
        """Train IsolationForest on the baseline normal-activity distribution."""
        x_train = _default_normal_training_matrix()
        self.model.fit(x_train)
        self.training_samples = int(x_train.shape[0])
        self.trained_at = datetime.now(timezone.utc).isoformat()
        self.training_source = "default_normal_baseline"
        return self.get_status()

    def fit_from_events(self, events: Iterable[dict[str, Any]], include_default_baseline: bool = True) -> dict[str, Any]:
        """Retrain IsolationForest using stored events (optionally anchored by normal baseline)."""
        event_list = list(events)
        bursts = _compute_burst_counts(event_list) if event_list else []
        extracted = [
            [extract_event_features(ev, burst)[name] for name in FEATURE_NAMES]
            for ev, burst in zip(event_list, bursts)
        ]
        matrices: list[np.ndarray] = []
        if include_default_baseline or len(extracted) < 20:
            matrices.append(_default_normal_training_matrix())
        if extracted:
            matrices.append(np.array(extracted, dtype=float))
        x_train = np.vstack(matrices)
        self.model.fit(x_train)
        self.training_samples = int(x_train.shape[0])
        self.trained_at = datetime.now(timezone.utc).isoformat()
        self.training_source = (
            f"events_plus_baseline ({len(extracted)} stored events)"
            if include_default_baseline
            else f"stored_events ({len(extracted)} events)"
        )
        return self.get_status()

    def score_batch(self, events: Iterable[dict[str, Any]]) -> list[MLAnomalyResult]:
        """Score a batch of normalized events and return ML anomaly results."""
        event_list = list(events)
        if not event_list:
            return []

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
            is_anomaly = bool(int(pred) == -1)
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
                    severity=_score_to_severity(score) if is_anomaly else "low",
                    reasons=reasons,
                    features=feat,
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
