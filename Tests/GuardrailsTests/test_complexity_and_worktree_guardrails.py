#!/usr/bin/env python3
"""Isolated unit tests for progressive complexity ratchet and worktree guardrails."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import complexity_and_worktree_guardrails as guardrails  # noqa: E402


class ComplexityAndWorktreeGuardrailsTests(unittest.TestCase):
    def test_new_file_and_method_limits_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Sources").mkdir(parents=True)
            # Small valid file
            (root / "Sources" / "Clean.swift").write_text(
                "struct Clean {\n    func ok() -> Int { return 1 }\n}\n",
                encoding="utf-8",
            )
            baseline = guardrails.build_baseline(
                root,
                limits={
                    "max_new_file_loc": 20,
                    "max_new_method_loc": 10,
                    "hotspot_file_loc": 20,
                    "hotspot_method_loc": 10,
                },
            )
            # Add a new file with a method exceeding 10 LOC
            big_method = "func tooLong() {\n" + ("    let x = 1\n" * 12) + "}\n"
            (root / "Sources" / "NewBad.swift").write_text(big_method, encoding="utf-8")

            report = guardrails.evaluate_guardrails(root, baseline)
            self.assertFalse(report["ok"])
            kinds = {f["kind"] for f in report["failures"]}
            self.assertIn("new_method_exceeds_limit", kinds)
            paths = {f["path"] for f in report["failures"]}
            self.assertIn("Sources/NewBad.swift", paths)

    def test_hotspot_ratchet_warns_within_baseline_and_fails_on_growth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Sources").mkdir(parents=True)
            hotspot_file = root / "Sources" / "LegacyHotspot.swift"
            hotspot_body = "func legacy() {\n" + ("    let a = 1\n" * 15) + "}\n"
            hotspot_file.write_text(hotspot_body, encoding="utf-8")

            baseline = guardrails.build_baseline(
                root,
                limits={
                    "max_new_file_loc": 10,
                    "max_new_method_loc": 10,
                    "hotspot_file_loc": 10,
                    "hotspot_method_loc": 10,
                },
            )
            # Unchanged hotspot should PASS with warning
            report_same = guardrails.evaluate_guardrails(root, baseline)
            self.assertTrue(report_same["ok"])
            self.assertEqual(report_same["warning_count"], 1)
            self.assertEqual(report_same["warnings"][0]["kind"], "historical_hotspot")

            # Growing by 1 line must FAIL
            hotspot_file.write_text(
                "func legacy() {\n" + ("    let a = 1\n" * 16) + "}\n",
                encoding="utf-8",
            )
            report_grew = guardrails.evaluate_guardrails(root, baseline)
            self.assertFalse(report_grew["ok"])
            kinds = {f["kind"] for f in report_grew["failures"]}
            self.assertIn("hotspot_file_grew", kinds)
            self.assertIn("hotspot_method_grew", kinds)

    def test_worktree_separation_reports_exact_path_without_deleting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Sources").mkdir(parents=True)
            (root / "Tests" / "Fixtures").mkdir(parents=True)
            # Allowed fixture zip inside Tests/Fixtures
            allowed = root / "Tests" / "Fixtures" / "sample.zip"
            allowed.write_bytes(b"PK\x03\x04")
            # Disallowed log inside Sources/
            bad_log = root / "Sources" / "stray-debug.log"
            bad_log.write_text("temp output\n", encoding="utf-8")

            baseline = guardrails.build_baseline(root)
            report = guardrails.evaluate_guardrails(root, baseline)
            self.assertFalse(report["ok"])
            self.assertEqual(report["worktree"]["violation_count"], 1)
            self.assertEqual(report["worktree"]["violations"][0]["path"], "Sources/stray-debug.log")
            # Must never delete or modify the offending file
            self.assertTrue(bad_log.is_file())
            self.assertTrue(allowed.is_file())

    def test_real_repo_passes_against_recorded_baseline(self) -> None:
        baseline_path = REPO_ROOT / "docs" / "complexity_guardrails_baseline.json"
        self.assertTrue(baseline_path.is_file())
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        report = guardrails.evaluate_guardrails(REPO_ROOT, baseline)
        self.assertTrue(report["ok"], msg=f"Unexpected failures: {report['failures']}")
        self.assertGreater(report["scanned_files"], 100)


if __name__ == "__main__":
    unittest.main()
