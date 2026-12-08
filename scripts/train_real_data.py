"""Train and evaluate IsolationForestAnomalyDetector on real OTRF Windows Event Logs."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.ml.anomaly_detector import IsolationForestAnomalyDetector  # noqa: E402


def load_otrf_events(json_path: Path) -> list[dict]:
    """Load and normalize OTRF Windows Sysmon/Security JSON-lines into SIEM event dicts."""
    events: list[dict] = []
    with json_path.open("r", encoding="utf-8") as handle:
        for idx, line in enumerate(handle):
            line = line.strip()
            if not line:
                continue
            raw = json.loads(line)
            image = raw.get("Image") or raw.get("NewProcessName") or raw.get("ProcessName") or ""
            process_name = os.path.basename(image) if image else None
            target_file = raw.get("TargetFilename") or raw.get("ImageLoaded") or ""
            file_name = os.path.basename(target_file) if target_file else None
            keywords = str(raw.get("Keywords") or "").lower()
            status = "failed" if "audit failure" in keywords else "success"

            events.append(
                {
                    "event_id": f"otrf-{idx}",
                    "timestamp": raw.get("@timestamp") or raw.get("TimeCreated"),
                    "action": raw.get("Task") or raw.get("Channel") or f"event_{raw.get('EventID')}",
                    "status": status,
                    "username": raw.get("SubjectUserName") or raw.get("User") or raw.get("Hostname"),
                    "source_ip": raw.get("SourceIp") or raw.get("IpAddress"),
                    "process_name": process_name,
                    "file_name": file_name,
                }
            )
    return events


def main() -> None:
    data_dir = PROJECT_ROOT / "data"
    json_files = sorted(data_dir.glob("*.json"))
    if not json_files:
        raise FileNotFoundError(f"No .json datasets found in: {data_dir}")

    events: list[dict] = []
    for json_path in json_files:
        events.extend(load_otrf_events(json_path))

    detector = IsolationForestAnomalyDetector(contamination=0.08, n_estimators=100, random_state=42)
    status = detector.fit_from_events(events, include_default_baseline=False)

    results = detector.score_batch(events)
    anomalies = [r for r in results if r.is_anomaly]

    print("=== Isolation Forest Real-Data Training & Evaluation ===")
    print(f"Dataset Files:    {len(json_files)} OTRF Security-Datasets JSON files")
    print(f"Training Source:  {status['training_source']}")
    print(f"Training Samples: {status['training_samples']}")
    print(f"Total Scored:     {len(results)}")
    print(f"Anomalies Found:  {len(anomalies)} ({len(anomalies) / len(results) * 100:.1f}%)")
    print("\nTop Detected Anomalies:")
    for item in sorted(anomalies, key=lambda r: r.anomaly_score, reverse=True)[:5]:
        print(
            f"  - {item.event_id} | score={item.anomaly_score}/100 ({item.severity}) | "
            f"process={item.process_name} | reasons={'; '.join(item.reasons)}"
        )


if __name__ == "__main__":
    main()
