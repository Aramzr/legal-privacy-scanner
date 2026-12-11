"""Unit tests for the Art. 35 RGPD / AEPD Art. 35.4 DPIA & Art. 6.1.f LIA Triage Engine."""

import unittest

from legal_scanner.dpia_triage import (
    evaluate_dpia_triage,
    evaluate_lia,
    format_dpia_markdown,
)


class TestDpiaTriage(unittest.TestCase):
    def test_mandatory_when_two_or_more_triggers(self) -> None:
        report = evaluate_dpia_triage(
            activity_name="Employee Geolocation & Scoring",
            triggered_codes=["profiling", "systematic_monitoring"],
            controller="Ejemplo S.L.",
        )
        self.assertEqual(report.verdict, "MANDATORY")
        self.assertEqual(len(report.triggered_criteria), 2)
        self.assertEqual(len(report.evidence_sha256), 64)
        self.assertIn("Art. 36", report.art36_consultation_note)

    def test_recommended_when_one_trigger(self) -> None:
        report = evaluate_dpia_triage(
            activity_name="New Chatbot Pilot",
            triggered_codes=["innovative_tech"],
        )
        self.assertEqual(report.verdict, "RECOMMENDED")
        self.assertEqual(len(report.triggered_criteria), 1)

    def test_not_required_when_zero_triggers(self) -> None:
        report = evaluate_dpia_triage(
            activity_name="Basic Contact Form",
            triggered_codes=[],
        )
        self.assertEqual(report.verdict, "NOT_REQUIRED")
        self.assertEqual(len(report.triggered_criteria), 0)

    def test_lia_pass_and_fail_and_markdown_export(self) -> None:
        lia_pass = evaluate_lia(
            purpose_clear=True,
            strictly_necessary=True,
            reasonable_expectation=True,
            low_impact_or_mitigated=True,
            opt_out_available=True,
            justification_note="Existing B2B clients with opt-out link.",
        )
        self.assertEqual(lia_pass.verdict, "PASS")
        self.assertEqual(lia_pass.score, 5)

        lia_fail = evaluate_lia(
            purpose_clear=True,
            strictly_necessary=False,
            reasonable_expectation=False,
            low_impact_or_mitigated=False,
            opt_out_available=False,
        )
        self.assertEqual(lia_fail.verdict, "FAIL")
        self.assertGreaterEqual(len(lia_fail.recommendations), 4)

        report = evaluate_dpia_triage(
            activity_name="B2B Outreach",
            triggered_codes=["profiling"],
            controller="Ejemplo S.L.",
            lia=lia_pass,
        )
        md = format_dpia_markdown(report)
        self.assertIn("Legitimate Interest Assessment (LIA", md)
        self.assertIn("Part 1 — Purpose Test", md)
        self.assertIn("Part 2 — Necessity Test", md)
        self.assertIn("Part 3 — Balancing Test", md)
        self.assertIn("**PASS**", md)

    def test_risk_matrix_and_art36_trigger(self) -> None:
        high_res = evaluate_dpia_triage(
            activity_name="Biometric Access",
            triggered_codes=["sensitive_data", "innovative_tech"],
            likelihood="high",
            severity="high",
            controls_strength="none",
        )
        self.assertEqual(high_res.inherent_risk, "HIGH")
        self.assertEqual(high_res.residual_risk, "HIGH")
        self.assertIn("Prior Consultation REQUIRED", high_res.art36_consultation_note)

        mitigated = evaluate_dpia_triage(
            activity_name="Biometric Access",
            triggered_codes=["sensitive_data", "innovative_tech"],
            likelihood="high",
            severity="high",
            controls_strength="strong",
        )
        self.assertEqual(mitigated.inherent_risk, "HIGH")
        self.assertEqual(mitigated.residual_risk, "MEDIUM")
        self.assertIn("mitigated to MEDIUM", mitigated.art36_consultation_note)


if __name__ == "__main__":
    unittest.main()
