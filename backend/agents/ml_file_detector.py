"""Dedicated scikit-learn ML classifier for static file malware scoring & feedback retraining."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import RandomForestClassifier

EXEC_EXTS = {".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".elf"}
SCRIPT_EXTS = {".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".sh", ".wsf"}
LURE_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".zip", ".rar"}

FEATURE_NAMES: tuple[str, ...] = (
    "file_size_log",
    "entropy",
    "is_exec_ext",
    "is_script_ext",
    "has_double_ext",
    "filename_entropy",
    "matched_rules_count",
    "ti_malicious",
    "in_staging_dir",
)


def _shannon_entropy_text(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text.lower())
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values() if c > 0)


def extract_file_features(item: dict[str, Any]) -> tuple[list[float], dict[str, float]]:
    """Extract normalized static ML features from an agent file event / quarantine record."""
    file_name = str(item.get("file_name") or "").strip()
    orig_path = str(item.get("original_path") or item.get("file_path") or "").lower()
    size = max(0, int(item.get("file_size") or 0))
    entropy = max(0.0, min(8.0, float(item.get("entropy") or 0.0)))
    parts = [p.lower() for p in Path(file_name).name.split(".") if p]
    ext = f".{parts[-1]}" if len(parts) >= 2 else ""
    prev_ext = f".{parts[-2]}" if len(parts) >= 3 else ""

    is_exec = 1.0 if ext in EXEC_EXTS else 0.0
    is_script = 1.0 if ext in SCRIPT_EXTS else 0.0
    has_double = 1.0 if (prev_ext in LURE_EXTS and (ext in EXEC_EXTS or ext in SCRIPT_EXTS)) else 0.0
    fname_ent = _shannon_entropy_text(Path(file_name).stem)
    rules = item.get("matched_rules") if isinstance(item.get("matched_rules"), list) else []
    rules_count = float(min(10, len(rules)))
    ti_list = item.get("ti_summary") if isinstance(item.get("ti_summary"), list) else []
    ti_mal = 1.0 if any(isinstance(t, dict) and t.get("malicious") is True for t in ti_list) else 0.0
    in_staging = 1.0 if re.search(r"(\\downloads\\|\\desktop\\|\\temp\\|/tmp/|/downloads/)", orig_path) else 0.0

    vec = [
        round(math.log1p(size), 4),
        round(entropy, 4),
        is_exec,
        is_script,
        has_double,
        round(fname_ent, 4),
        rules_count,
        ti_mal,
        in_staging,
    ]
    return vec, dict(zip(FEATURE_NAMES, vec))


def _baseline_training_data() -> tuple[np.ndarray, np.ndarray]:
    """Synthetic baseline representing benign downloads vs malicious droppers/scripts."""
    rng = np.random.default_rng(42)
    benign: list[list[float]] = []
    malicious: list[list[float]] = []

    for _ in range(120):
        # Benign docs, installers, media, normal scripts
        size_log = float(rng.uniform(4.0, 17.5))
        entropy = float(rng.uniform(2.5, 6.8))
        is_exec = 1.0 if rng.random() < 0.15 else 0.0
        is_script = 1.0 if (not is_exec and rng.random() < 0.08) else 0.0
        has_double = 0.0
        fname_ent = float(rng.uniform(1.8, 3.6))
        rules_count = 0.0
        ti_mal = 0.0
        in_staging = 1.0 if rng.random() < 0.7 else 0.0
        benign.append([size_log, entropy, is_exec, is_script, has_double, fname_ent, rules_count, ti_mal, in_staging])

    for _ in range(120):
        kind = int(rng.integers(0, 4))
        size_log = float(rng.uniform(3.5, 16.0))
        if kind == 0:
            # Packed/high-entropy executable
            malicious.append([size_log, float(rng.uniform(7.15, 7.98)), 1.0, 0.0, 0.0, float(rng.uniform(2.8, 4.6)), float(rng.integers(1, 3)), 0.0, 1.0])
        elif kind == 1:
            # Double-extension lure
            malicious.append([size_log, float(rng.uniform(3.0, 7.8)), 1.0, 0.0, 1.0, float(rng.uniform(2.0, 4.0)), float(rng.integers(1, 3)), 0.0, 1.0])
        elif kind == 2:
            # Malicious script / encoded dropper
            malicious.append([size_log, float(rng.uniform(4.0, 6.5)), 0.0, 1.0, 0.0, float(rng.uniform(2.2, 4.3)), float(rng.integers(1, 4)), 0.0, 1.0])
        else:
            # TI / blocklist confirmed malware
            malicious.append([size_log, float(rng.uniform(3.5, 7.9)), 1.0 if rng.random() < 0.7 else 0.0, 0.0, 0.0, float(rng.uniform(2.0, 4.2)), float(rng.integers(1, 4)), 1.0, 1.0])

    X = np.array(benign + malicious, dtype=float)
    y = np.array([0] * len(benign) + [1] * len(malicious), dtype=int)
    return X, y


class FileMalwareMLClassifier:
    """RandomForest file risk classifier with live closed-loop retraining from analyst actions."""

    def __init__(self) -> None:
        self.model: RandomForestClassifier | None = None
        self.training_samples = 0
        self.feedback_samples = 0
        self.fit()

    def fit(self, feedback_items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        base_X, base_y = _baseline_training_data()
        fb_X: list[list[float]] = []
        fb_y: list[int] = []
        for item in feedback_items or []:
            st = str(item.get("status") or "").lower()
            if st in {"restored", "dismissed"}:
                label = 0
            elif st in {"quarantined", "deleted", "purged"}:
                label = 1
            else:
                continue
            vec, _ = extract_file_features(item)
            # Weight analyst feedback higher by repeating sample 3x
            for _ in range(3):
                fb_X.append(vec)
                fb_y.append(label)

        if fb_X:
            X = np.vstack([base_X, np.array(fb_X, dtype=float)])
            y = np.concatenate([base_y, np.array(fb_y, dtype=int)])
        else:
            X, y = base_X, base_y

        clf = RandomForestClassifier(
            n_estimators=80,
            max_depth=7,
            random_state=42,
            class_weight="balanced",
        )
        clf.fit(X, y)
        self.model = clf
        self.training_samples = int(len(X))
        self.feedback_samples = int(len(fb_X) // 3)
        return self.get_status()

    def get_status(self) -> dict[str, Any]:
        return {
            "algorithm": "RandomForestClassifier",
            "trained": self.model is not None,
            "training_samples": self.training_samples,
            "feedback_samples": self.feedback_samples,
            "features": list(FEATURE_NAMES),
        }

    def predict(self, item: dict[str, Any]) -> dict[str, Any]:
        vec, fmap = extract_file_features(item)
        if self.model is None:
            self.fit()
        assert self.model is not None
        proba = float(self.model.predict_proba(np.array([vec], dtype=float))[0][1])
        score = round(max(0.0, min(100.0, proba * 100.0)), 2)

        reasons: list[str] = []
        if fmap["ti_malicious"] > 0:
            reasons.append("Threat Intelligence provider flagged this file hash as malicious")
        if fmap["has_double_ext"] > 0:
            reasons.append("Suspicious double extension (lure document + executable)")
        if fmap["entropy"] >= 7.2:
            reasons.append(f"High entropy ({fmap['entropy']:.2f} bits/byte) suggests packing or encryption")
        if fmap["matched_rules_count"] > 0:
            reasons.append(f"{int(fmap['matched_rules_count'])} static/signature rule(s) matched")
        if fmap["is_script_ext"] > 0:
            reasons.append("Executable script file extension (.ps1/.bat/.vbs/.js/.hta)")
        elif fmap["is_exec_ext"] > 0:
            reasons.append("Binary executable file type")
        if fmap["filename_entropy"] >= 3.8:
            reasons.append(f"Randomized/obfuscated filename (entropy {fmap['filename_entropy']:.2f})")
        if not reasons:
            reasons.append("Low-risk static feature profile matching benign baseline")

        if score >= 80:
            verdict, severity = "MALICIOUS", "critical"
        elif score >= 60:
            verdict, severity = "HIGH_RISK", "high"
        elif score >= 35:
            verdict, severity = "SUSPICIOUS", "medium"
        else:
            verdict, severity = "LOW_RISK", "low"

        return {
            "algorithm": "RandomForestClassifier",
            "ml_score": score,
            "probability": round(proba, 4),
            "verdict": verdict,
            "severity": severity,
            "reasons": reasons,
            "features": fmap,
        }
