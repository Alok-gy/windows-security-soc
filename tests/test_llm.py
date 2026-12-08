import unittest

from backend.llm.investigator import LLMInvestigator


class TestLLMInvestigator(unittest.TestCase):
    def test_mock_investigation(self):
        # By passing empty api_key, we ensure the client is None
        investigator = LLMInvestigator(api_key="")
        self.assertFalse(investigator.is_configured())

        ctx = {
            "title": "Multiple Failed Logins",
            "severity": "high",
            "risk_score": {"score": 85},
            "signals": [],
            "iocs": {},
            "threat_intel": [],
            "timeline": []
        }
        
        report = investigator.analyze_incident(ctx)
        self.assertTrue(report.get("is_mock"))
        self.assertIn("summary", report)
        self.assertIn("risk_assessment", report)
        self.assertIn("recommended_actions", report)
        self.assertIn("mitigation_plan", report)
        self.assertIsInstance(report["recommended_actions"], list)
        self.assertEqual(len(report["investigation_steps"]), 5)
        self.assertEqual([step["step"] for step in report["investigation_steps"]], [1, 2, 3, 4, 5])
        self.assertIn("No analyst reason", report["investigation_steps"][3]["details"])
        self.assertIn("summary_simple", report)
        self.assertIn("summary_detailed", report)
        self.assertIn("risk_assessment_simple", report)
        self.assertIn("risk_assessment_detailed", report)
        self.assertIn("analysis", report)
        self.assertEqual(len(report["analysis"]["steps"]), 5)
        required_step_fields = {
            "objective",
            "findings",
            "reasoning",
            "source_evidence",
            "limitations",
            "simple_explanation",
            "detailed_explanation",
        }
        self.assertTrue(all(required_step_fields.issubset(step) for step in report["investigation_steps"]))

    def test_llm_response_is_normalized_without_replacing_real_ti_values(self):
        class FakeCompletions:
            def create(self, **_kwargs):
                class Message:
                    content = '{"summary":"Model summary","risk_assessment":"Model risk","recommended_actions":["Review"],"mitigation_plan":"Plan","investigation_steps":[{"step":1,"title":"Alarm","findings":["Observed signal"],"reasoning":["Matches rule"],"source_evidence":["Made-up VT reputation: 99"],"limitations":[]}]}'

                class Choice:
                    message = Message()

                class Response:
                    choices = [Choice()]

                return Response()

        class FakeClient:
            chat = type("Chat", (), {"completions": FakeCompletions()})()

        investigator = LLMInvestigator(api_key="")
        investigator.client = FakeClient()
        context = {
            "title": "Network alarm",
            "severity": "high",
            "signals": ["Network Scan"],
            "iocs": {"ip_addresses": ["203.0.113.10"]},
            "threat_intel": [
                {
                    "provider": "VirusTotal",
                    "indicator": "203.0.113.10",
                    "malicious": None,
                    "confidence": None,
                    "raw": {"reputation": -7},
                }
            ],
            "threat_intel_analysis": {"summary": "No verdict was returned."},
            "timeline": [],
        }

        report = investigator.analyze_incident(context)
        self.assertFalse(report["is_mock"])
        self.assertEqual(report["threat_intel"], context["threat_intel"])
        self.assertEqual(report["threat_intel"][0]["raw"]["reputation"], -7)
        self.assertEqual(len(report["investigation_steps"]), 5)
        self.assertEqual(report["investigation_steps"][0]["findings"], ["Observed signal"])
        self.assertNotIn("Made-up VT reputation: 99", report["investigation_steps"][0]["source_evidence"])
        self.assertIn("objective", report["investigation_steps"][1])
        self.assertEqual(report["analysis"]["threat_intel"], context["threat_intel"])

    def test_malformed_ai_steps_are_repaired_without_losing_the_five_step_flow(self):
        investigator = LLMInvestigator(api_key="")
        report = investigator._ensure_report_shape(
            {
                "summary": "Summary",
                "risk_assessment": "Risk",
                "recommended_actions": ["Review evidence"],
                "mitigation_plan": "Plan",
                "investigation_steps": ["not an object", {"title": "IOC review"}],
            },
            {"title": "Test", "severity": "medium", "timeline": [], "iocs": {}},
        )

        self.assertEqual(len(report["investigation_steps"]), 5)
        self.assertEqual([step["step"] for step in report["investigation_steps"]], [1, 2, 3, 4, 5])
        self.assertTrue(all(isinstance(step["evidence"], list) for step in report["investigation_steps"]))

    def test_parses_noisy_json_and_handles_response_format_fallback_and_risk_score_key(self):
        captured_prompts = []

        class FakeCompletions:
            def create(self, **kwargs):
                captured_prompts.append(kwargs["messages"][1]["content"])
                if "response_format" in kwargs:
                    raise ValueError("Unsupported parameter: response_format")

                class Message:
                    content = 'Here is the JSON:\n```json\n{"summary":"Wrapped summary","risk_assessment":"High","recommended_actions":["Isolate"],"mitigation_plan":"Contain","investigation_steps":[]}\n```'

                class Choice:
                    message = Message()

                class Response:
                    choices = [Choice()]

                return Response()

        class FakeClient:
            chat = type("Chat", (), {"completions": FakeCompletions()})()

        investigator = LLMInvestigator(api_key="")
        investigator.client = FakeClient()
        investigator.source_name = "gemini"
        report = investigator.analyze_incident({
            "title": "Malicious IP Attack",
            "severity": "critical",
            "risk_score": {"risk_score": 239.0},
            "timeline": [],
            "iocs": {},
        })
        self.assertFalse(report["is_mock"])
        self.assertEqual(report["analysis_source"], "gemini")
        self.assertEqual(report["summary"], "Wrapped summary")
        self.assertIn("Risk Score: 239.0", captured_prompts[0])

    def test_retries_when_first_llm_reply_has_invalid_json(self):
        calls = {"count": 0}

        class FakeCompletions:
            def create(self, **_kwargs):
                calls["count"] += 1

                class Message:
                    content = (
                        '{"summary":"Broken", bad_key: 1}'
                        if calls["count"] == 1
                        else '{"summary":"Recovered summary","risk_assessment":"Critical","recommended_actions":["Block IP"],"mitigation_plan":"Block","investigation_steps":[{"step":4,"title":"Wrong Title","simple_explanation":"Wrong step 4"}]}'
                    )

                class Choice:
                    message = Message()

                class Response:
                    choices = [Choice()]

                return Response()

        class FakeClient:
            chat = type("Chat", (), {"completions": FakeCompletions()})()

        investigator = LLMInvestigator(api_key="")
        investigator.client = FakeClient()
        investigator.source_name = "gemini"
        report = investigator.analyze_incident({
            "title": "Malicious IP Attack",
            "severity": "critical",
            "risk_score": {"risk_score": 100.0},
            "timeline": [],
            "iocs": {},
        })
        self.assertEqual(calls["count"], 2)
        self.assertFalse(report["is_mock"])
        self.assertEqual(report["summary"], "Recovered summary")
        self.assertEqual(report["investigation_steps"][3]["title"], "Analyst classification")
        self.assertIn("Pending analyst review", report["investigation_steps"][3]["simple_explanation"])


if __name__ == "__main__":
    unittest.main()
