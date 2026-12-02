import tempfile
import unittest
from datetime import datetime, timezone

from backend.correlation.models import CorrelationSignal, Incident
from backend.scoring import RiskScoringConfig, RiskScoringEngine
from backend.scoring.score_store import ScoreStore


class TestRiskScoringEngine(unittest.TestCase):
    def test_scores_incident_deterministically(self):
        now = datetime(2026, 9, 28, 12, 0, tzinfo=timezone.utc)
        signal1 = CorrelationSignal(
            signal_type="detection",
            severity="high",
            title="Multiple Failed Logins",
            evaluated_at=now.isoformat(),
            matched_event_ids=["e1", "e2"],
            raw={},
        )
        signal2 = CorrelationSignal(
            signal_type="baseline",
            severity="medium",
            title="Baseline deviation",
            evaluated_at=now.isoformat(),
            matched_event_ids=["e2"],
            raw={},
        )
        incident = Incident(
            title="Incident",
            severity="high",
            created_at=now.isoformat(),
            updated_at=now.isoformat(),
            signals=[signal1, signal2],
            evidence_event_ids=["e1", "e2"],
            timeline=[],
        )
        engine = RiskScoringEngine(
            RiskScoringConfig(
                detection_weight=10,
                baseline_weight=5,
                evidence_weight_per_event=1,
                severity_weight_multiplier=2,
                medium_threshold=20,
                high_threshold=50,
            )
        )
        scored = engine.score_incident(incident)
        self.assertEqual(scored.risk.level, "medium")
        self.assertGreater(scored.risk.score, 0)
        self.assertEqual(len(scored.risk.factors), 4)


class TestScoreStore(unittest.TestCase):
    def test_store_and_get(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = f"{directory}\\scores.db"
            store = ScoreStore(db_path=db_path)

            now = datetime.now(timezone.utc)
            incident = Incident(
                title="X",
                severity="low",
                created_at=now.isoformat(),
                updated_at=now.isoformat(),
                signals=[],
                evidence_event_ids=["e1"],
                timeline=[],
            )
            engine = RiskScoringEngine()
            scored = engine.score_incident(incident)
            store.save(1, scored)

            row = store.get(1)
            self.assertIsNotNone(row)
            self.assertEqual(row["incident_id"], 1)
            self.assertIn("risk_level", row)


if __name__ == "__main__":
    unittest.main()
