import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import evidence_run_layout as erl


class EvidenceRunLayoutTests(unittest.TestCase):
    def _init_temp_git_repo(self, root: Path) -> None:
        subprocess.run(["git", "init", "-q"], cwd=str(root), check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(root), check=True)
        subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(root), check=True)
        (root / "Sources").mkdir(parents=True)
        (root / "Sources" / "App.swift").write_text("let x = 1\n", encoding="utf-8")
        (root / "README.md").write_text("# Unbin\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(root), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(root), check=True)

    def test_classify_path_categories(self) -> None:
        self.assertEqual(erl.classify_path("Sources/RevoReverse/App.swift"), "source_code")
        self.assertEqual(erl.classify_path("benchmarks/blind-suite/tasks_public.json"), "input_fixtures")
        self.assertEqual(erl.classify_path("benchmarks/self-check-results/20261128-test.log"), "formal_evidence")
        self.assertEqual(erl.classify_path("docs/StableReleaseReadiness20.json"), "formal_evidence")
        self.assertEqual(erl.classify_path("benchmarks/gui-window-only-20261128/01.png"), "temporary_run_output")
        self.assertEqual(erl.classify_path("benchmarks/runs/run1/manifest.json"), "temporary_run_output")
        self.assertEqual(erl.classify_path("README.md"), "documentation_and_config")

    def test_inventory_is_read_only_and_preserves_dirty_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_temp_git_repo(root)
            # Modify tracked file
            (root / "Sources" / "App.swift").write_text("let x = 2\n", encoding="utf-8")
            # Add untracked files across categories
            (root / "benchmarks" / "blind-suite").mkdir(parents=True)
            (root / "benchmarks" / "blind-suite" / "t.json").write_text("{}\n", encoding="utf-8")
            (root / "benchmarks" / "self-check-results").mkdir(parents=True)
            (root / "benchmarks" / "self-check-results" / "gate.log").write_text("PASS\n", encoding="utf-8")
            (root / "benchmarks" / "gui-20261128").mkdir(parents=True)
            (root / "benchmarks" / "gui-20261128" / "shot.png").write_bytes(b"\x89PNG\r\n")

            inv = erl.collect_workspace_inventory(root)
            self.assertEqual(inv["schema_version"], erl.INVENTORY_SCHEMA_VERSION)
            self.assertTrue(inv["revo_build_dirty"])
            self.assertEqual(inv["summary"]["tracked_modified_count"], 1)
            self.assertEqual(inv["summary"]["untracked_count"], 3)
            self.assertEqual(inv["summary"]["combined_by_category"]["source_code"], 1)
            self.assertEqual(inv["summary"]["combined_by_category"]["input_fixtures"], 1)
            self.assertEqual(inv["summary"]["combined_by_category"]["formal_evidence"], 1)
            self.assertEqual(inv["summary"]["combined_by_category"]["temporary_run_output"], 1)
            # Non-destructive: all files still present
            self.assertTrue((root / "benchmarks" / "gui-20261128" / "shot.png").is_file())

    def test_init_run_indexes_without_copying_and_verify_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_temp_git_repo(root)
            log_file = root / "benchmarks" / "self-check-results" / "sample.log"
            log_file.parent.mkdir(parents=True)
            log_file.write_text("gate output line 1\n", encoding="utf-8")

            manifest_path, manifest = erl.create_run_manifest(
                repo_root=root,
                run_id="20261128-audit",
                evidence_paths=["benchmarks/self-check-results/sample.log"],
                description="Unit test run",
            )
            self.assertTrue(manifest_path.is_file())
            self.assertIn("20261128-audit--", manifest_path.parent.name)
            # Ensure original log was NOT copied into run_dir
            self.assertEqual(list(manifest_path.parent.iterdir()), [manifest_path])
            self.assertEqual(len(manifest["artifacts"]), 1)
            self.assertTrue(manifest["artifacts"][0]["indexed_only"])

            ok_res = erl.verify_run_manifest(root, manifest_path)
            self.assertTrue(ok_res["ok"], ok_res)
            self.assertEqual(ok_res["checked_artifacts"], 1)

            # Tamper with indexed file -> verify must fail closed
            log_file.write_text("tampered\n", encoding="utf-8")
            bad_res = erl.verify_run_manifest(root, manifest_path)
            self.assertFalse(bad_res["ok"])
            self.assertTrue(any("sha256 mismatch" in e for e in bad_res["errors"]))


if __name__ == "__main__":
    unittest.main()
