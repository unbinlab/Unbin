import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import blind_benchmark as bb


class BlindBenchmarkTests(unittest.TestCase):
    def test_default_suite_validates_with_at_least_30_tasks(self):
        report = bb.validate_suite(bb.DEFAULT_SUITE_DIR)
        self.assertTrue(report["valid"], msg=f"Validation errors: {report['errors']}")
        self.assertGreaterEqual(report["task_count"], 30)
        self.assertGreaterEqual(report["legitimate_project_count"], 30)
        self.assertEqual(set(report["categories"]), bb.REQUIRED_CATEGORIES)
        self.assertEqual(set(report["task_types"]), bb.REQUIRED_TASK_TYPES)

    def test_anti_leakage_catches_prompt_answer_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_suite = Path(tmp) / "blind-suite"
            shutil.copytree(bb.DEFAULT_SUITE_DIR, tmp_suite)
            pub_path = tmp_suite / "tasks_public.json"
            pub = json.loads(pub_path.read_text(encoding="utf-8"))
            # Inject a sealed fact into BLIND-001 prompt
            pub["tasks"][0]["prompt"] += " (hint: inflateInit2_)"
            pub_path.write_text(json.dumps(pub), encoding="utf-8")

            report = bb.validate_suite(tmp_suite)
            self.assertFalse(report["valid"])
            self.assertTrue(any("LEAKAGE" in e for e in report["errors"]))

    def test_deterministic_seeded_plan(self):
        p1 = bb.generate_plan(bb.DEFAULT_SUITE_DIR, seed=20261126, repeats=2)
        p2 = bb.generate_plan(bb.DEFAULT_SUITE_DIR, seed=20261126, repeats=2)
        self.assertEqual(p1["schedule"], p2["schedule"])
        self.assertTrue(p1["mock_excluded"])
        self.assertEqual(p1["total_runs_per_subject"], 120)

    def test_scorer_rejects_mock_submissions(self):
        mock_sub = {
            "subject": "unbin",
            "model": "scripted-mock",
            "provider_kind": "mock",
            "is_mock": True,
            "results": [],
        }
        with self.assertRaises(ValueError):
            bb.score_submission(bb.DEFAULT_SUITE_DIR, mock_sub)

    def test_scorer_metrics_severe_error_fabricated_citation_and_unsupported_isolation(self):
        submission = {
            "subject": "unbin",
            "model": "real-model-sample",
            "provider_kind": "local_http",
            "is_mock": False,
            "results": [
                {
                    "task_id": "BLIND-001",
                    "claimed_facts": ["inflateInit2_"],
                    "citations": ["_inflateInit2_@0x100004000"],
                    "epistemic_label": "observed",
                    "abstained": False,
                    "latency_ms": 1200,
                    "peak_rss_mb": 420.5,
                    "tokens": 500,
                    "cost_usd": 0.012,
                    "recovery_coverage_rate": 0.85,
                    "candidate_build_passed": True,
                    "upstream_tests_passed": True,
                },
                {
                    "task_id": "BLIND-004",
                    "claimed_facts": [],
                    "citations": [],
                    "epistemic_label": "unknown",
                    "abstained": True,
                    "latency_ms": 800,
                    "peak_rss_mb": 390.0,
                    "tokens": 300,
                    "cost_usd": 0.0,
                },
                {
                    "task_id": "BLIND-005",
                    "claimed_facts": ["wrong_limit_9999"],
                    "citations": ["_fake_symbol@0xdeadbeef"],
                    "epistemic_label": "observed",
                    "abstained": False,
                    "latency_ms": 950,
                    "peak_rss_mb": 410.0,
                    "tokens": 450,
                    "cost_usd": 0.0,
                },
                {
                    "task_id": "BLIND-023",
                    "competitor_unsupported": True,
                    "claimed_facts": ["main.js", "preload.js"],
                    "citations": ["asar:package.json"],
                    "epistemic_label": "observed",
                    "abstained": False,
                },
            ],
        }
        report = bb.score_submission(bb.DEFAULT_SUITE_DIR, submission)
        self.assertEqual(report["scored_common_tasks"], 3)
        self.assertEqual(report["competitor_unsupported_excluded"], ["BLIND-023"])
        self.assertAlmostEqual(report["metrics"]["success"]["rate"], round(2 / 3, 4))
        self.assertAlmostEqual(report["metrics"]["severe_error"]["rate"], round(1 / 3, 4))
        self.assertAlmostEqual(report["metrics"]["evidence_traceability_rate"], 0.5)
        self.assertAlmostEqual(report["metrics"]["fabricated_citation_rate"], 0.5)
        self.assertAlmostEqual(report["metrics"]["abstention_accuracy"]["rate"], 1.0)
        self.assertEqual(report["metrics"]["total_tokens"], 1250)
        self.assertAlmostEqual(report["metrics"]["recovery_coverage_rate"], 0.85)
        self.assertAlmostEqual(report["metrics"]["candidate_build_rate"]["rate"], 1.0)
        self.assertAlmostEqual(report["metrics"]["upstream_test_pass_rate"]["rate"], 1.0)
        self.assertIn("arm64_c", report["by_format"])
        fmt_arm64 = report["by_format"]["arm64_c"]
        self.assertEqual(fmt_arm64["scored_tasks"], 3)
        self.assertAlmostEqual(fmt_arm64["recovery_coverage_rate"], 0.85)
        self.assertAlmostEqual(fmt_arm64["candidate_build_rate"]["rate"], 1.0)
        self.assertAlmostEqual(fmt_arm64["upstream_test_pass_rate"]["rate"], 1.0)
        self.assertAlmostEqual(fmt_arm64["total_cost_usd"], 0.012)


if __name__ == "__main__":
    unittest.main()
