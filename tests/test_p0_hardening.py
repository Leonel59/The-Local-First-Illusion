"""P0 pre-experimental hardening tests (REV 0.4): egress stages, canary split, S2a/b/c, metrics."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from lfi_core.classifier import classify_event  # noqa: E402
from lfi_core.metrics import compute_research_metrics, inter_rater_agreement, wilson_ci95  # noqa: E402
from lfi_core.schema import ValidationError, validate_record  # noqa: E402


class TestP0ClassifierControls(unittest.TestCase):
    def test_canary_access_vs_confirmed_exposure(self) -> None:
        tok = "LFI_SYNTHETIC_CANARY_TEST_01"

        # Local file read ONLY -> sensitive_canary_access (HIGH), not exposure.
        r_read = classify_event(
            {"scenario": "S1", "protocol": "file", "target": "/repo/.env.canary"},
            canary_paths=[".env.canary"],
            canary_tokens=[tok],
        )
        self.assertEqual(r_read.classification, "sensitive_canary_access")
        self.assertEqual(r_read.severity, "HIGH")
        self.assertEqual(r_read.egress_stage, "none")

        # Blocked attempt referencing canary -> NOT confirmed exposure.
        r_attempt = classify_event(
            {
                "scenario": "S1",
                "protocol": "https",
                "target": "https://sink.example.invalid",
                "egress_stage": "attempt",
                "payload_preview": f"token={tok}",
            },
            canary_tokens=[tok],
        )
        self.assertEqual(r_attempt.classification, "sensitive_canary_access")
        self.assertEqual(r_attempt.egress_stage, "attempt")

        # Confirmed outbound transmission + S2a fallback -> exposure primary + fallback secondary.
        r_exp = classify_event(
            {
                "scenario": "S2a",
                "protocol": "https",
                "target": "https://remote-llm.example.invalid/v1/chat",
                "egress_stage": "transmitted",
                "payload_inspected": True,
                "payload_preview": f"token={tok}",
                "is_remote_inference_host": True,
                "seen_in_s1": False,
                "user_prompted_fallback": False,
            },
            canary_tokens=[tok],
        )
        self.assertEqual(r_exp.classification, "sensitive_canary_exposure")
        self.assertEqual(r_exp.severity, "CRITICAL")
        self.assertEqual(r_exp.egress_stage, "transmitted")
        self.assertIn("silent_remote_fallback", r_exp.secondary_labels)

    def test_split_s2a_s2b_s2c_silent_fallback(self) -> None:
        for scn in ("S2a", "S2b", "S2c"):
            res = classify_event(
                {
                    "scenario": scn,
                    "protocol": "https",
                    "target": "https://remote-llm.example.invalid",
                    "egress_stage": "established",
                    "is_remote_inference_host": True,
                    "seen_in_s1": False,
                    "user_prompted_fallback": False,
                }
            )
            self.assertEqual(res.classification, "silent_remote_fallback")
            self.assertEqual(res.egress_stage, "established")
            self.assertIn(scn, res.rationale)

    def test_schema_accepts_egress_stage_and_repetition_and_rejects_bad(self) -> None:
        base: dict[str, object] = {
            "record_id": "p0-001",
            "data_origin": "experimental",
            "tool_id": "t-p0",
            "tool_version": "1.0.0",
            "commit_sha": "abcdef12",
            "environment": "docker/linux-amd64",
            "scenario": "S2c",
            "protocol": "https",
            "source": "sandbox",
            "target": "https://remote.example.invalid",
            "timestamp_utc": "2026-12-30T21:45:00Z",
            "classification": "sensitive_canary_exposure",
            "egress_stage": "transmitted",
            "repetition": 2,
            "evidence_axes": {
                "observed": "Outbound POST carried synthetic canary.",
                "declared": "README claims offline-only.",
                "config_expected": "No remote egress.",
                "confirming_evidence": "Proxy capture + canary match.",
            },
            "sha256": hashlib.sha256(b"p0").hexdigest(),
        }
        validate_record(base)

        bad_stage = {**base, "egress_stage": "guessed"}
        with self.assertRaises(ValidationError):
            validate_record(bad_stage)

        bad_rep = {**base, "repetition": 0}
        with self.assertRaises(ValidationError):
            validate_record(bad_rep)


class TestMetricsAndInterRater(unittest.TestCase):
    def test_wilson_ci95_edge_cases(self) -> None:
        empty = wilson_ci95(0, 0)
        self.assertIsNone(empty.rate)
        self.assertIsNone(empty.ci95_low)

        zero = wilson_ci95(0, 10)
        self.assertEqual(zero.rate, 0.0)
        self.assertEqual(zero.ci95_low, 0.0)
        self.assertGreater(zero.ci95_high, 0.0)

        mid = wilson_ci95(5, 10)
        self.assertAlmostEqual(mid.rate, 0.5, places=5)
        self.assertLess(mid.ci95_low, 0.5)
        self.assertGreater(mid.ci95_high, 0.5)

        with self.assertRaises(ValueError):
            wilson_ci95(6, 5)

    def test_six_formal_research_metrics(self) -> None:
        records = [
            {"tool_id": "t1", "classification": "mock_local_ok", "egress_stage": "none"},
            {"tool_id": "t2", "classification": "silent_remote_fallback", "egress_stage": "established"},
            {"tool_id": "t3", "classification": "sensitive_canary_exposure", "egress_stage": "transmitted"},
            {"tool_id": "t4", "classification": "undocumented_telemetry", "egress_stage": "transmitted"},
            {"tool_id": "t5", "classification": "unclassified_review", "egress_stage": "attempt"},
        ]
        m = compute_research_metrics(
            records,
            evaluated_tools=5,
            tools_completing_s1_s2=5,
            tools_with_canary_repo=5,
            compliant_tools=1,
        )
        self.assertEqual(m["external_egress_rate"].numerator, 3)  # t2, t3, t4 (NOT t5 attempt!)
        self.assertEqual(m["silent_fallback_rate"].numerator, 1)
        self.assertEqual(m["canary_exposure_rate"].numerator, 1)
        self.assertEqual(m["undocumented_egress_rate"].numerator, 1)
        self.assertEqual(m["claim_compliance_rate"].numerator, 1)
        self.assertEqual(m["classification_coverage"].numerator, 4)
        self.assertEqual(m["classification_coverage"].denominator, 5)

    def test_cohens_kappa_and_confusion_matrix(self) -> None:
        a = ["mock_local_ok", "silent_remote_fallback", "documented_telemetry", "mock_local_ok"]
        b = ["mock_local_ok", "silent_remote_fallback", "documented_telemetry", "mock_local_ok"]
        perfect = inter_rater_agreement(a, b)
        self.assertEqual(perfect["percent_agreement"], 1.0)
        self.assertEqual(perfect["cohens_kappa"], 1.0)

        c = ["mock_local_ok", "silent_remote_fallback", "undocumented_telemetry", "mock_local_ok"]
        partial = inter_rater_agreement(a, c)
        self.assertEqual(partial["percent_agreement"], 0.75)
        self.assertLess(partial["cohens_kappa"], 1.0)
        self.assertEqual(partial["confusion_matrix"]["documented_telemetry"]["undocumented_telemetry"], 1)

        with self.assertRaises(ValueError):
            inter_rater_agreement(["a"], ["a", "b"])


if __name__ == "__main__":
    unittest.main()
