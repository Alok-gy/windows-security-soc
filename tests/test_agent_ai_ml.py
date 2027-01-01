"""Unit and API tests for Endpoint Agent AI & ML (File ML, Domain Phishing/DGA ML, AI Copilot)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.agents.ml_domain_detector import analyze_domain_ml
from backend.agents.ml_file_detector import FileMalwareMLClassifier
from backend.main import create_app


class TestAgentAIML(unittest.TestCase):
    def test_file_ml_classifier_scores_and_retrains_from_feedback(self):
        clf = FileMalwareMLClassifier()
        benign = clf.predict({
            "file_name": "notes.txt",
            "original_path": r"C:\Users\alice\Documents\notes.txt",
            "file_size": 2048,
            "entropy": 3.5,
            "matched_rules": [],
            "ti_summary": [],
        })
        malicious = clf.predict({
            "file_name": "invoice.pdf.exe",
            "original_path": r"C:\Users\alice\Downloads\invoice.pdf.exe",
            "file_size": 45000,
            "entropy": 7.6,
            "matched_rules": ["double_extension:.pdf.exe"],
            "ti_summary": [{"provider": "VirusTotal", "malicious": True}],
        })
        self.assertLess(benign["ml_score"], 40.0)
        self.assertGreaterEqual(malicious["ml_score"], 80.0)
        self.assertEqual(malicious["verdict"], "MALICIOUS")

        st = clf.fit(feedback_items=[
            {"file_name": "custom_game.exe", "entropy": 6.4, "file_size": 3000000, "status": "restored"},
            {"file_name": "bad_drop.ps1", "entropy": 5.5, "matched_rules": ["sig"], "status": "quarantined"},
        ])
        self.assertEqual(st["feedback_samples"], 2)
        self.assertGreater(st["training_samples"], 240)

    def test_domain_ml_phishing_and_dga_detection(self):
        safe = analyze_domain_ml("https://example.com")
        self.assertEqual(safe["verdict"], "LOW_RISK")
        self.assertLess(safe["risk_score"], 25.0)

        phish = analyze_domain_ml("http://paypa1-secure-login-verify.xyz/auth")
        self.assertIn(phish["verdict"], {"HIGH_RISK", "CRITICAL"})
        self.assertGreaterEqual(phish["risk_score"], 50.0)

        dga = analyze_domain_ml("xk9q7z2m4p8w1v5r3t.top")
        self.assertGreaterEqual(dga["risk_score"], 50.0)

    def test_ai_ml_api_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "ai_ml.db")
            os.environ["AGENT_SHARED_KEY"] = "aiml-key"
            try:
                client = TestClient(create_app(db_path=db_path, require_auth=False))

                # ML status
                st = client.get("/api/agents/ml/status")
                self.assertEqual(st.status_code, 200)
                self.assertTrue(st.json()["trained"])
                self.assertEqual(st.json()["algorithm"], "RandomForestClassifier")

                # Retrain File ML
                rt = client.post("/api/agents/ml/retrain")
                self.assertEqual(rt.status_code, 200)
                self.assertEqual(rt.json()["status"], "retrained")

                # AI Posture Briefing
                posture = client.post("/api/agents/ai-posture")
                self.assertEqual(posture.status_code, 200)
                self.assertIn("summary", posture.json())
                self.assertIn("priorities", posture.json())

                # Web Filter AI/ML Domain Analysis
                wf = client.post("/api/web-filter/analyze", json={"domain": "paypa1-login-verify.xyz"})
                self.assertEqual(wf.status_code, 200)
                self.assertGreaterEqual(wf.json()["risk_score"], 50.0)
                self.assertIn("ai_explanation", wf.json())
            finally:
                os.environ.pop("AGENT_SHARED_KEY", None)


if __name__ == "__main__":
    unittest.main()
