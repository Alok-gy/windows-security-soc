"""Train and evaluate IsolationForestAnomalyDetector on real OTRF Windows Event Logs.

Uses Leave-One-File-Out (LOFO) cross-validation across the 4 OTRF datasets to measure
honest generalization to completely unseen attack scenarios without temporal leakage,
then trains the final production baseline on benign OTRF + normal anchor events.
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.ml.anomaly_detector import (  # noqa: E402
    FEATURE_NAMES,
    IsolationForestAnomalyDetector,
    _compute_windowed_burst_counts,
    _default_normal_training_matrix,
    extract_event_features,
    parse_otrf_event,
)


def load_otrf_events(json_path: Path) -> list[dict]:
    """Load and normalize OTRF Windows Sysmon/Security JSON-lines into SIEM event dicts."""
    events: list[dict] = []
    with json_path.open("r", encoding="utf-8") as handle:
        for idx, line in enumerate(handle):
            line = line.strip()
            if not line:
                continue
            raw = json.loads(line)
            events.append(parse_otrf_event(raw, f"otrf-{json_path.stem}-{idx}"))
    return events


def is_ground_truth_suspicious(event: dict) -> bool:
    """Return True if an OTRF event contains explicit attack/failure indicators."""
    feat = extract_event_features(event, burst_count=1.0)
    return bool(
        feat["is_failed"] > 0
        or feat["is_sensitive_process"] > 0
        or feat["is_sensitive_action"] > 0
        or feat["is_external_ip"] > 0
        or feat["has_sensitive_file"] > 0
    )


def evaluate_lofo(per_file: dict[str, list[dict]]) -> tuple[int, int, int, int, list]:
    """Run Leave-One-File-Out CV so every test file is 100% unseen during training."""
    anchor = _default_normal_training_matrix()
    tot_tp = tot_fp = tot_tn = tot_fn = 0
    all_results = []

    print("=== Leave-One-File-Out Cross-Validation (Unseen OTRF Datasets) ===")
    for held_name, test_ev in per_file.items():
        train_benign = [
            ev
            for fname, evs in per_file.items()
            if fname != held_name
            for ev in evs
            if not is_ground_truth_suspicious(ev)
        ]
        det = IsolationForestAnomalyDetector(contamination=0.08, n_estimators=100, random_state=42)
        bursts_tr = [min(3.0, b) for b in _compute_windowed_burst_counts(train_benign, 10)]
        x_tr = np.vstack([
            anchor,
            np.array(
                [[extract_event_features(e, b)[n] for n in FEATURE_NAMES] for e, b in zip(train_benign, bursts_tr)],
                dtype=float,
            ),
        ])
        det.model.fit(x_tr)

        file_results = []
        for start in range(0, len(test_ev), 20):
            file_results.extend(det.score_batch(test_ev[start : start + 20]))
        all_results.extend(file_results)

        y_true = [is_ground_truth_suspicious(e) for e in test_ev]
        y_pred = [r.is_anomaly for r in file_results]
        tp = sum(1 for t, p in zip(y_true, y_pred) if t and p)
        fp = sum(1 for t, p in zip(y_true, y_pred) if not t and p)
        tn = sum(1 for t, p in zip(y_true, y_pred) if not t and not p)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t and not p)
        tot_tp += tp
        tot_fp += fp
        tot_tn += tn
        tot_fn += fn
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        print(f"  {held_name}: TP={tp} FP={fp} TN={tn} FN={fn} | Prec={prec:.3f} Rec={rec:.3f}")

    return tot_tp, tot_fp, tot_tn, tot_fn, all_results


def main() -> None:
    data_dir = PROJECT_ROOT / "data"
    json_files = sorted(data_dir.glob("*.json"))
    if not json_files:
        raise FileNotFoundError(f"No .json datasets found in: {data_dir}")

    per_file = {p.name: load_otrf_events(p) for p in json_files}
    tp, fp, tn, fn, lofo_results = evaluate_lofo(per_file)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    # Export final benign baseline matrix + unseen LOFO test predictions
    all_benign = [ev for evs in per_file.values() for ev in evs if not is_ground_truth_suspicious(ev)]
    train_csv = PROJECT_ROOT / "real_isolation_forest_training_data.csv"
    final_det = IsolationForestAnomalyDetector(contamination=0.08, n_estimators=100, random_state=42)
    status = final_det.fit_from_events(all_benign, include_default_baseline=False, export_csv_path=train_csv)
    # Also include anchor + benign via default baseline for full deployment count
    status = final_det.fit_from_events([], include_default_baseline=True, export_csv_path=train_csv)

    results_csv = PROJECT_ROOT / "real_isolation_forest_testing_results.csv"
    with results_csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["event_id", "process_name", "is_anomaly", "anomaly_score", "severity", *FEATURE_NAMES])
        for r in lofo_results:
            writer.writerow([
                r.event_id,
                r.process_name or "",
                int(r.is_anomaly),
                r.anomaly_score,
                r.severity,
                *(r.features[name] for name in FEATURE_NAMES),
            ])

    print("\n=== Overall Unseen Generalization (LOFO Summary) ===")
    print(f"Total Events Tested: {tp + fp + tn + fn} across {len(json_files)} OTRF datasets")
    print(f"TP={tp}, FP={fp}, TN={tn}, FN={fn}")
    print(f"Precision:           {precision:.3f} | Recall: {recall:.3f} | F1: {f1:.3f} | FPR: {fpr:.3f}")
    print(f"Baseline Samples:    {status['training_samples']} -> {train_csv.name}")
    print(f"Saved Results CSV:   {results_csv.name}")


if __name__ == "__main__":
    main()
