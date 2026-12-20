import tempfile
import unittest
from datetime import datetime, timezone

from backend.correlation.models import CorrelationSignal, Incident
from backend.ml import IsolationForestAnomalyDetector, MLAnomalyStore, extract_event_features
from backend.scoring import RiskScoringEngine
from backend.storage.pipeline import PipelineOrchestrator


class TestMLAnomalyDetector(unittest.TestCase):
    def test_normal_working_hour_event_is_not_flagged(self):
        detector = IsolationForestAnomalyDetector()
        normal_event = {
            "event_id": "norm-1",
            "timestamp": "2026-12-02T11:00:00+00:00",
            "action": "login_success",
            "status": "success",
            "username": "student",
            "source_ip": "192.168.1.25",
            "process_name": "explorer.exe",
        }
        results = detector.score_batch([normal_event])
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].is_anomaly)
        self.assertLess(results[0].anomaly_score, 60.0)

    def test_suspicious_attack_events_are_flagged_with_reasons(self):
        detector = IsolationForestAnomalyDetector()
        attack_events = [
            {
                "event_id": f"atk-{i}",
                "timestamp": "2026-12-02T02:15:00+00:00",
                "action": "login_failed",
                "status": "failed",
                "username": "student",
                "source_ip": "185.220.101.34",
            }
            for i in range(5)
        ]
        attack_events.append(
            {
                "event_id": "atk-ps",
                "timestamp": "2026-12-02T02:16:00+00:00",
                "action": "process_created",
                "status": "success",
                "username": "student",
                "source_ip": "185.220.101.34",
                "process_name": "powershell.exe",
            }
        )
        results = detector.score_batch(attack_events)
        self.assertEqual(len(results), 6)
        self.assertTrue(all(item.is_anomaly for item in results))
        self.assertTrue(any("Suspicious process" in r for r in results[-1].reasons))
        self.assertTrue(any("External source IP" in r for r in results[0].reasons))

    def test_retrain_from_events_and_store_round_trip(self):
        detector = IsolationForestAnomalyDetector()
        custom_events = [
            {
                "event_id": f"ev-{i}",
                "timestamp": "2026-12-02T10:00:00+00:00",
                "action": "login_success",
                "status": "success",
                "username": "student",
                "source_ip": "10.0.0.12",
            }
            for i in range(25)
        ]
        initial_samples = detector.training_samples
        status = detector.fit_from_events(custom_events)
        self.assertEqual(status["training_samples"], initial_samples + 25)
        self.assertIn("25 stored events", status["training_source"])

        results = detector.score_batch(custom_events[:3])
        with tempfile.TemporaryDirectory() as tmp:
            store = MLAnomalyStore(f"{tmp}\\ml.db")
            saved = store.save_batch(results)
            self.assertEqual(saved, 3)
            recent = store.get_recent(limit=10)
            self.assertEqual(len(recent), 3)
            counts = store.get_summary_counts()
            self.assertEqual(counts["total_evaluated"], 3)
            self.assertEqual(sum(counts["score_buckets"]), 3)

    def test_extract_features_detects_sensitive_file_and_action(self):
        features = extract_event_features(
            {
                "timestamp": "2026-12-02T23:00:00+00:00",
                "action": "mass_file_encryption",
                "status": "failed",
                "process_name": "cipher.exe",
                "file_name": "C:\\Users\\student\\Documents\\encrypted.txt",
                "source_ip": "203.0.113.50",
            },
            burst_count=4.0,
        )
        self.assertEqual(features["is_sensitive_action"], 1.0)
        self.assertEqual(features["is_sensitive_process"], 1.0)
        self.assertEqual(features["has_sensitive_file"], 1.0)
        self.assertEqual(features["is_external_ip"], 1.0)
        self.assertEqual(features["batch_burst_count"], 4.0)

    def test_ml_anomaly_contributes_to_risk_score_and_pipeline(self):
        now = datetime.now(timezone.utc).isoformat()
        signal = CorrelationSignal(
            signal_type="ml_anomaly",
            severity="high",
            title="ML Anomaly: Isolation Forest Detection",
            evaluated_at=now,
            matched_event_ids=["e1"],
            raw={},
        )
        inc = Incident(
            title="ML Anomaly: Isolation Forest Detection",
            severity="high",
            created_at=now,
            updated_at=now,
            signals=[signal],
            evidence_event_ids=["e1"],
            timeline=[],
        )
        scored = RiskScoringEngine().score_incident(inc)
        self.assertTrue(any(f["type"] == "ml_anomaly_signals" for f in scored.risk.factors))

        with tempfile.TemporaryDirectory() as tmp:
            orch = PipelineOrchestrator(db_path=f"{tmp}\\ml_pipe.db")
            res = orch.run_simulation("ransomware")
            self.assertGreaterEqual(res["ml_anomalies_count"], 1)
            overview = orch.get_dashboard_summary()
            self.assertGreaterEqual(overview["ml_summary"]["anomalies_detected"], 1)
            self.assertEqual(overview["ml_summary"]["algorithm"], "IsolationForest (scikit-learn)")

    def test_benign_off_hours_and_single_windows_update_failure_are_not_anomalies(self):
        detector = IsolationForestAnomalyDetector()
        benign_off_hours = {
            "event_id": "win-off-1",
            "timestamp": "2026-12-06T02:00:00+00:00",
            "action": "SecurityCenter (#15)",
            "status": "info",
        }
        single_win_update_fail = {
            "event_id": "win-upd-1",
            "timestamp": "2026-12-06T12:42:57+00:00",
            "action": "Microsoft-Windows-WindowsUpdateClient (#20)",
            "status": "failed",
        }
        results = detector.score_batch([benign_off_hours, single_win_update_fail])
        self.assertEqual(len(results), 2)
        self.assertFalse(results[0].is_anomaly)
        self.assertFalse(results[1].is_anomaly)
        self.assertLess(results[0].anomaly_score, 50.0)
        self.assertLess(results[1].anomaly_score, 50.0)

    def test_otrf_dataset_excludes_attacks_and_normalizes_fields(self):
        from backend.ml.anomaly_detector import FEATURE_NAMES, parse_otrf_event

        parsed = parse_otrf_event(
            {
                "EventID": 4625,
                "EventType": "AUDIT_FAILURE",
                "@timestamp": "2020-09-04T20:09:40.845Z",
                "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "SourceAddress": "185.220.101.34",
            },
            "otrf-test-1",
        )
        self.assertEqual(parsed["action"], "login_failed")
        self.assertEqual(parsed["status"], "failed")
        self.assertEqual(parsed["process_name"], "powershell.exe")
        self.assertEqual(parsed["source_ip"], "185.220.101.34")

        detector = IsolationForestAnomalyDetector()
        matrix, source = detector._base_training_matrix()
        self.assertIn("benign_otrf_logs", source)
        burst_idx = FEATURE_NAMES.index("batch_burst_count")
        self.assertLessEqual(float(matrix[:, burst_idx].max()), 3.0)


if __name__ == "__main__":
    unittest.main()
