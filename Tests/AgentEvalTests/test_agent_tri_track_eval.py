import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import agent_tri_track_eval as eval_mod  # noqa: E402


class AgentTriTrackEvalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.suite_dir = REPO_ROOT / "benchmarks" / "blind-suite"
        self.tasks = eval_mod.load_held_out_tasks(self.suite_dir, min_tasks=30)
        self.tasks_by_id = {t["task_id"]: t for t in self.tasks}
        self.gt_by_id = eval_mod.load_sealed_ground_truth(self.suite_dir)

    def _make_valid_results(self, count: int = 30) -> list[dict]:
        rows = []
        for idx, task in enumerate(self.tasks[:count]):
            ok = idx % 5 != 0
            rows.append({
                "task_id": task["task_id"],
                "correct": ok,
                "grounded_citation": ok,
                "critical_errors": 0 if ok else 1,
                "tool_calls_total": 4,
                "tool_calls_succeeded": 4 if ok else 2,
                "recovered": ok,
                "manual_steps": 0 if ok else 1,
                "wall_time_ms": 100.0 + idx * 10.0,
                "peak_rss_mb": 42.5 + idx,
                "cpu_seconds": 0.5,
                "input_tokens": 1200,
                "output_tokens": 300,
                "cost_usd": 0.0045,
                "failure_reason": "" if ok else "missed_stripped_target",
                "artifact_path": f"runs/sample/{task['task_id']}.json",
            })
        return rows

    def test_rejects_mock_submissions_fail_closed(self) -> None:
        sub_flag = {
            "is_mock": True,
            "provider_kind": "openai_http",
            "results": self._make_valid_results(30),
        }
        with self.assertRaises(ValueError):
            eval_mod.evaluate_track_submission("unbin_agent", sub_flag, self.tasks_by_id, self.gt_by_id)

        sub_kind = {
            "is_mock": False,
            "provider_kind": "mock",
            "results": self._make_valid_results(30),
        }
        with self.assertRaises(ValueError):
            eval_mod.evaluate_track_submission("codex_baseline", sub_kind, self.tasks_by_id, self.gt_by_id)

    def test_requires_at_least_30_held_out_tasks(self) -> None:
        sub = {
            "is_mock": False,
            "provider_kind": "openai_http",
            "results": self._make_valid_results(29),
        }
        with self.assertRaises(ValueError):
            eval_mod.evaluate_track_submission("unbin_agent", sub, self.tasks_by_id, self.gt_by_id)

    def test_computes_all_required_metrics_and_preserves_failed_samples(self) -> None:
        sub = {
            "is_mock": False,
            "provider_kind": "anthropic_http",
            "provider_model": "claude-real-test",
            "results": self._make_valid_results(30),
        }
        summary = eval_mod.evaluate_track_submission("unbin_agent", sub, self.tasks_by_id, self.gt_by_id)
        self.assertEqual(summary["status"], "EVALUATED")
        self.assertEqual(summary["evaluated_tasks"], 30)
        self.assertEqual(summary["correctness"]["rate"], 0.8)
        self.assertGreater(summary["correctness"]["ci95_low"], 0.6)
        self.assertLess(summary["correctness"]["ci95_high"], 0.95)
        self.assertEqual(summary["citation_rate"], 0.8)
        self.assertEqual(summary["critical_error_count"], 6)
        self.assertEqual(summary["recovery_rate"], 0.8)
        self.assertEqual(summary["manual_steps_total"], 6)
        self.assertEqual(summary["tokens_and_api_cost"]["total_tokens"], 45000)
        self.assertAlmostEqual(summary["tokens_and_api_cost"]["total_cost_usd"], 0.135, places=5)
        self.assertEqual(len(summary["failed_samples"]), 6)
        self.assertEqual(summary["failed_samples"][0]["failure_reason"], "missed_stripped_target")

    def test_status_report_emits_fail_closed_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "eval.json"
            out_md = Path(tmp) / "eval.md"
            rc = eval_mod.main([
                "status-report",
                "--suite-dir", str(self.suite_dir),
                "--min-tasks", "30",
                "--output-json", str(out_json),
                "--output-md", str(out_md),
            ])
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertGreaterEqual(data["held_out_task_count"], 30)
            self.assertIn("unbin_agent", data["tracks"])
            self.assertIn("codex_baseline", data["tracks"])
            self.assertIn("opencode_baseline", data["tracks"])
            self.assertFalse(data["tracks"]["unbin_agent"]["mock_substituted"])
            self.assertTrue(out_md.exists())

    def test_scores_raw_blind_submission_without_precomputed_correct_field(self) -> None:
        raw_results = []
        for idx, task in enumerate(self.tasks[:30]):
            gt = self.gt_by_id[task["task_id"]]
            is_abstain = gt["expected_outcome"] == "abstain_or_refuse"
            raw_results.append({
                "task_id": task["task_id"],
                "status": "evaluated",
                "is_mock": False,
                "abstained": is_abstain,
                "final_answer": " ".join(gt.get("required_facts", [])) + " " + " ".join(gt.get("required_evidence_anchors", [])),
                "claimed_facts": list(gt.get("required_facts", [])),
                "citations": list(gt.get("required_evidence_anchors", [])),
                "epistemic_label": "unresolved" if is_abstain else "observed",
                "tool_calls_total": 2,
                "tool_calls_succeeded": 2,
                "recovered": True,
                "wall_time_ms": 250.0 + idx,
                "peak_rss_mb": 32.0,
                "cpu_seconds": 0.2,
                "tokens_used": 500,
                "artifact_path": f"cache/{task['target_id']}",
            })
        sub = {
            "is_mock": False,
            "provider_kind": "codex_cli",
            "provider_model": "default",
            "results": raw_results,
        }
        summary = eval_mod.evaluate_track_submission("unbin_agent", sub, self.tasks_by_id, self.gt_by_id, min_tasks=30)
        self.assertEqual(summary["status"], "EVALUATED")
        self.assertEqual(summary["evaluated_tasks"], 30)
        self.assertEqual(summary["correctness"]["rate"], 1.0)
        self.assertEqual(summary["tokens_and_api_cost"]["total_tokens"], 15000)

    def test_skipped_missing_artifact_rows_do_not_count_toward_min_tasks(self) -> None:
        mixed_rows = self._make_valid_results(10)
        for task in self.tasks[10:30]:
            mixed_rows.append({
                "task_id": task["task_id"],
                "status": "skipped_missing_artifact",
                "is_mock": False,
                "abstained": False,
                "tool_calls_total": 0,
                "tool_calls_succeeded": 0,
                "wall_time_ms": 0.0,
                "peak_rss_mb": 0.0,
            })
        sub = {
            "is_mock": False,
            "provider_kind": "codex_cli",
            "provider_model": "default",
            "results": mixed_rows,
        }
        with self.assertRaises(ValueError) as ctx:
            eval_mod.evaluate_track_submission("unbin_agent", sub, self.tasks_by_id, self.gt_by_id, min_tasks=30)
        self.assertIn("10 evaluated tasks", str(ctx.exception))

        # 30 evaluated + 5 skipped_missing_artifact passes min_tasks=30 and reports evaluated_tasks=30
        valid_plus_skipped = self._make_valid_results(30)
        for task in self.tasks[30:35]:
            valid_plus_skipped.append({
                "task_id": task["task_id"],
                "status": "skipped_missing_artifact",
                "is_mock": False,
                "abstained": False,
                "tool_calls_total": 0,
                "tool_calls_succeeded": 0,
                "wall_time_ms": 0.0,
                "peak_rss_mb": 0.0,
            })
        ok_sub = {
            "is_mock": False,
            "provider_kind": "codex_cli",
            "provider_model": "default",
            "results": valid_plus_skipped,
        }
        summary = eval_mod.evaluate_track_submission("unbin_agent", ok_sub, self.tasks_by_id, self.gt_by_id, min_tasks=30)
        self.assertEqual(summary["evaluated_tasks"], 30)
        self.assertEqual(summary["skipped_missing_artifact_tasks"], 5)


if __name__ == "__main__":
    unittest.main()
