import importlib.util
import json
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts" / "self_check_gate.py"
SPEC = importlib.util.spec_from_file_location("self_check_gate", MODULE_PATH)
gate = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(gate)


class SelfCheckGateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="revo-self-check-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state_path = self.root / "gates.json"
        self.original_state_path = gate.STATE_PATH
        gate.STATE_PATH = self.state_path
        self.addCleanup(setattr, gate, "STATE_PATH", self.original_state_path)
        self._save_state({
            "schema_version": 1,
            "authorization_never_granted_by_gate": True,
            "safe_independent_actions": ["run-self-check", "read-only-inspection", "deterministic-no-target-tests"],
            "result_recording_required_actions": ["run-self-check", "deterministic-no-target-tests"],
            "recorded_checks": {},
            "gates": [],
        })

    def _save_state(self, state):
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def _state(self):
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def _register_check(self, gate_id, action, scope, blocks, commands):
        state = self._state()
        state["recorded_checks"][gate_id] = {
            "action": action,
            "scope": scope,
            "blocks": blocks,
            "commands": commands,
        }
        self._save_state(state)

    def test_failing_check_is_persisted_and_prevents_dependent_launch(self):
        marker = self.root / "must-not-run"
        output = self.root / "failed-check.log"
        code = "from pathlib import Path; Path(%r).write_text('launched'); raise SystemExit(17)" % str(marker)
        command = [sys.executable, "-c", code]
        self._register_check("fixture-regression", "run-self-check", "self-check failure propagation",
                             ["dangerous-fixture-run"], [command])
        result = gate.run_gated_command(
            "run-self-check",
            command,
            record_gate_id="fixture-regression",
            record_scope="self-check failure propagation",
            record_reason="Synthetic failing check",
            record_blocks=["dangerous-fixture-run"],
            evidence_output=str(output),
        )
        self.assertEqual(result, 17)
        saved = next(item for item in self._state()["gates"] if item["id"] == "fixture-regression")
        self.assertEqual(saved["status"], "CHECK_FAILED")
        self.assertTrue(saved["evidence"])
        self.assertEqual(gate.check_actions(["dangerous-fixture-run"]), gate.EXIT_FAILED)
        self.assertTrue(marker.exists(), "the synthetic check itself should have run")

        downstream_marker = self.root / "downstream-must-not-run"
        blocked_result = gate.run_gated_command(
            "dangerous-fixture-run",
            [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(downstream_marker)],
        )
        self.assertEqual(blocked_result, gate.EXIT_FAILED)
        self.assertFalse(downstream_marker.exists())

    def test_passing_check_records_hash_bound_output(self):
        output = self.root / "passed-check.log"
        command = [sys.executable, "-c", "print('all deterministic checks passed')"]
        self._register_check("fixture-regression", "run-self-check", "self-check success propagation",
                             ["dependent-local-action"], [command])
        result = gate.run_gated_command(
            "run-self-check",
            command,
            record_gate_id="fixture-regression",
            record_scope="self-check success propagation",
            record_reason="Synthetic passing check",
            record_blocks=["dependent-local-action"],
            evidence_output=str(output),
        )
        self.assertEqual(result, 0)
        saved = next(item for item in self._state()["gates"] if item["id"] == "fixture-regression")
        self.assertEqual(saved["status"], "CHECK_PASSED")
        self.assertEqual(len(saved["evidence"]), 1)
        self.assertEqual(gate.check_actions(["dependent-local-action"]), 0)

    def test_source_change_invalidates_passed_check_and_blocks_dependent_launch(self):
        with patch.object(gate, "ROOT", self.root):
            source = self.root / "Sources" / "Fixture.swift"
            source.parent.mkdir(parents=True)
            source.write_text("let answer = 42\n", encoding="utf-8")
            output = self.root / "source-bound-check.log"
            command = [sys.executable, "-c", "print('source snapshot passed')"]
            self._register_check("source-bound", "run-self-check", "source-bound fixture",
                                 ["dependent-local-action"], [command])
            result = gate.run_gated_command("run-self-check", command,
                record_gate_id="source-bound", record_scope="source-bound fixture",
                record_reason="Source-bound check passed", record_blocks=["dependent-local-action"],
                evidence_output=str(output))
            self.assertEqual(result, 0)

            source.write_text("let answer = 43\n", encoding="utf-8")
            marker = self.root / "must-not-run-after-source-change"
            launch = gate.run_gated_command("dependent-local-action", [sys.executable, "-c",
                "from pathlib import Path; Path(%r).touch()" % str(marker)])

        self.assertEqual(launch, gate.EXIT_BLOCKED)
        self.assertFalse(marker.exists())
        saved = next(item for item in self._state()["gates"] if item["id"] == "source-bound")
        self.assertEqual(saved["status"], "CHECK_BLOCKED")
        self.assertIn("源码快照已改变", saved["reason"])

    def test_source_changed_during_check_is_recorded_failed(self):
        with patch.object(gate, "ROOT", self.root):
            source = self.root / "Sources" / "Fixture.swift"
            source.parent.mkdir(parents=True)
            source.write_text("let answer = 42\n", encoding="utf-8")
            output = self.root / "changing-source-check.log"
            code = "from pathlib import Path; Path(%r).write_text('let answer = 99\\n')" % str(source)
            command = [sys.executable, "-c", code]
            self._register_check("changing-source", "run-self-check", "source mutation fixture",
                                 ["dependent-local-action"], [command])
            result = gate.run_gated_command("run-self-check", command,
                record_gate_id="changing-source", record_scope="source mutation fixture",
                record_reason="Check must not pass across a source mutation",
                record_blocks=["dependent-local-action"], evidence_output=str(output))

        self.assertEqual(result, gate.EXIT_FAILED)
        saved = next(item for item in self._state()["gates"] if item["id"] == "changing-source")
        self.assertEqual(saved["status"], "CHECK_FAILED")
        self.assertNotEqual(saved["source_fingerprint"], saved["source_fingerprint_after"])
        self.assertEqual(gate.check_actions(["dependent-local-action"]), gate.EXIT_FAILED)

    def test_failed_gate_revalidates_only_through_its_registered_exact_check(self):
        failure_evidence = self.root / "previous-failure.log"
        failure_evidence.write_text("prior check failed", encoding="utf-8")
        gate.record_gate(Namespace(
            status="CHECK_FAILED",
            evidence=[str(failure_evidence)],
            id="protected-gate",
            scope="owned fixture integration",
            reason="Previous integration check failed",
            block=["dangerous-fixture-run"],
        ))

        state = self._state()
        state["result_recording_required_actions"].append("fixture-revalidation")
        self._save_state(state)
        command = [sys.executable, "-c", "print('bounded corrective check passed')"]
        self._register_check("protected-gate", "fixture-revalidation", "owned fixture integration",
                             ["dangerous-fixture-run"], [command])

        unrecorded = gate.run_gated_command("fixture-revalidation", command)
        self.assertEqual(unrecorded, gate.EXIT_BLOCKED)
        wrong_command = [sys.executable, "-c", "print('unregistered command')"]
        rejected = gate.run_gated_command(
            "fixture-revalidation", wrong_command,
            record_gate_id="protected-gate",
            record_scope="owned fixture integration",
            record_reason="Attempt to replace the registered revalidation command",
            record_blocks=["dangerous-fixture-run"],
            evidence_output=str(self.root / "wrong-revalidation.log"),
        )
        self.assertEqual(rejected, gate.EXIT_BLOCKED)
        still_failed = next(item for item in self._state()["gates"] if item["id"] == "protected-gate")
        self.assertEqual(still_failed["status"], "CHECK_FAILED")
        self.assertEqual(gate.check_actions(["dangerous-fixture-run"]), gate.EXIT_FAILED)

        result = gate.run_gated_command(
            "fixture-revalidation", command,
            record_gate_id="protected-gate",
            record_scope="owned fixture integration",
            record_reason="Bounded corrective check completed",
            record_blocks=["dangerous-fixture-run"],
            evidence_output=str(self.root / "revalidation.log"),
        )
        self.assertEqual(result, 0)
        passed = next(item for item in self._state()["gates"] if item["id"] == "protected-gate")
        self.assertEqual(passed["status"], "CHECK_PASSED")
        self.assertEqual(gate.check_actions(["dangerous-fixture-run"]), 0)

    def test_test_action_cannot_start_without_result_recording(self):
        marker = self.root / "unrecorded-test-must-not-start"
        result = gate.run_gated_command(
            "deterministic-no-target-tests",
            [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(marker)],
        )
        self.assertEqual(result, gate.EXIT_BLOCKED)
        self.assertFalse(marker.exists())

    def test_manual_pass_cannot_clear_failed_gate(self):
        failure_evidence = self.root / "failure.log"
        failure_evidence.write_text("original failing check", encoding="utf-8")
        recorded = gate.record_gate(Namespace(
            status="CHECK_FAILED",
            evidence=[str(failure_evidence)],
            id="protected-gate",
            scope="manual pass must not override failure",
            reason="The check failed",
            block=["dangerous-fixture-run"],
        ))
        self.assertEqual(recorded, 0)

        claimed_pass = gate.record_gate(Namespace(
            status="CHECK_PASSED",
            evidence=[str(failure_evidence)],
            id="protected-gate",
            scope="unverified manual claim",
            reason="Pretend to pass",
            block=["dangerous-fixture-run"],
        ))
        self.assertEqual(claimed_pass, gate.EXIT_BLOCKED)
        narrowed_failure = gate.record_gate(Namespace(
            status="CHECK_BLOCKED",
            evidence=[],
            id="protected-gate",
            scope="narrowed scope",
            reason="Attempt to remove the dependent action",
            block=["unrelated-action"],
        ))
        self.assertEqual(narrowed_failure, gate.EXIT_BLOCKED)
        saved = next(item for item in self._state()["gates"] if item["id"] == "protected-gate")
        self.assertEqual(saved["status"], "CHECK_FAILED")
        self.assertEqual(gate.check_actions(["dangerous-fixture-run"]), gate.EXIT_FAILED)

    def test_recorded_gate_requires_bound_action_scope_blocks_and_command(self):
        marker = self.root / "wrong-command-must-not-run"
        command = [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(marker)]
        self._register_check("bound-gate", "deterministic-no-target-tests", "exact fixture scope",
                             ["dangerous-fixture-run"], [[sys.executable, "-c", "print('registered check')"]])

        result = gate.run_gated_command(
            "deterministic-no-target-tests",
            command,
            record_gate_id="bound-gate",
            record_scope="exact fixture scope",
            record_reason="Attempt to pass with an unrelated command",
            record_blocks=["dangerous-fixture-run"],
            evidence_output=str(self.root / "wrong-command.log"),
        )
        self.assertEqual(result, gate.EXIT_BLOCKED)
        self.assertFalse(marker.exists())
        self.assertEqual(self._state()["gates"], [])

    def test_unregistered_action_cannot_write_passing_result(self):
        marker = self.root / "unregistered-action-must-not-run"
        result = gate.run_gated_command(
            "read-only-inspection",
            [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(marker)],
            record_gate_id="protected-gate",
            record_scope="unauthorized gate writer",
            record_reason="Attempt to clear a gate from an inspection command",
            record_blocks=["dangerous-fixture-run"],
            evidence_output=str(self.root / "fake-pass.log"),
        )
        self.assertEqual(result, gate.EXIT_BLOCKED)
        self.assertFalse(marker.exists())

    def test_interrupted_check_keeps_previous_pass_blocked(self):
        old_evidence = self.root / "old-pass.log"
        old_evidence.write_text("previous pass", encoding="utf-8")
        initial_command = [sys.executable, "-c", "print('initial check passed')"]
        marker = self.root / "interrupted-command-must-not-run"
        interrupted_command = [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(marker)]
        self._register_check("interrupted-regression", "run-self-check", "prior check",
                             ["dangerous-fixture-run"], [initial_command, interrupted_command])
        recorded = gate.run_gated_command(
            "run-self-check",
            initial_command,
            record_gate_id="interrupted-regression",
            record_scope="prior check",
            record_reason="Previous check passed",
            record_blocks=["dangerous-fixture-run"],
            evidence_output=str(self.root / "initial-pass.log"),
        )
        self.assertEqual(recorded, 0)
        with patch.object(gate, "_write_streaming_check", side_effect=OSError("simulated interruption")):
            result = gate.run_gated_command(
                "run-self-check",
                interrupted_command,
                record_gate_id="interrupted-regression",
                record_scope="prior check",
                record_reason="Verify pre-run block persistence",
                record_blocks=["dangerous-fixture-run"],
                evidence_output=str(self.root / "new-pass.log"),
            )
        self.assertEqual(result, gate.EXIT_BLOCKED)
        saved = next(item for item in self._state()["gates"] if item["id"] == "interrupted-regression")
        self.assertEqual(saved["status"], "CHECK_BLOCKED")
        self.assertEqual(gate.check_actions(["dangerous-fixture-run"]), gate.EXIT_BLOCKED)
        self.assertFalse(marker.exists())

    def test_blocked_authorization_anomaly_requires_an_affected_action(self):
        missing_action = gate.record_gate(Namespace(
            status="CHECK_BLOCKED",
            evidence=[],
            id="runtime-authorization-anomaly",
            scope="explicit runtime authorization state",
            reason="Authorization receipt is missing or inconsistent",
            block=[],
        ))
        self.assertEqual(missing_action, gate.EXIT_BLOCKED)
        self.assertEqual(self._state()["gates"], [])

        recorded = gate.record_gate(Namespace(
            status="CHECK_BLOCKED",
            evidence=[],
            id="runtime-authorization-anomaly",
            scope="explicit runtime authorization state",
            reason="Authorization receipt is missing or inconsistent",
            block=["frida-target-execution"],
        ))
        self.assertEqual(recorded, 0)
        self.assertEqual(gate.check_actions(["frida-target-execution"]), gate.EXIT_BLOCKED)

        marker = self.root / "must-not-launch-on-blocked-authorization"
        launch = gate.run_gated_command(
            "frida-target-execution",
            [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(marker)],
        )
        self.assertEqual(launch, gate.EXIT_BLOCKED)
        self.assertFalse(marker.exists(), "authorization anomaly must stop the dependent process")

    def test_invalid_global_authorization_boundary_prevents_command_launch(self):
        state = self._state()
        state["authorization_never_granted_by_gate"] = False
        self._save_state(state)

        marker = self.root / "must-not-launch-on-authorization-anomaly"
        command = [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(marker)]
        result = gate.run_gated_command("frida-target-execution", command)

        self.assertEqual(result, gate.EXIT_BLOCKED)
        self.assertFalse(marker.exists())

    def test_failed_gate_without_evidence_blocks_command_launch(self):
        state = self._state()
        state["gates"] = [{
            "id": "failed-check-without-evidence",
            "status": "CHECK_FAILED",
            "scope": "fixture failure evidence integrity",
            "reason": "A failed check must retain evidence",
            "blocks": ["dangerous-fixture-run"],
            "evidence": [],
        }]
        self._save_state(state)

        marker = self.root / "must-not-launch-on-missing-failure-evidence"
        result = gate.run_gated_command(
            "dangerous-fixture-run",
            [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(marker)],
        )

        self.assertEqual(result, gate.EXIT_BLOCKED)
        self.assertFalse(marker.exists())

    def test_evidence_hash_mismatch_freezes_its_dependent_action(self):
        evidence_path = self.root / "evidence.log"
        command = [sys.executable, "-c", "print('initial evidence check passed')"]
        self._register_check("evidence-integrity", "run-self-check", "fixture evidence",
                             ["dependent-action"], [command])
        record = gate.run_gated_command(
            "run-self-check",
            command,
            record_gate_id="evidence-integrity",
            record_scope="fixture evidence",
            record_reason="Initial evidence is consistent",
            record_blocks=["dependent-action"],
            evidence_output=str(evidence_path),
        )
        self.assertEqual(record, 0)
        evidence_path.write_text("tampered", encoding="utf-8")

        marker = self.root / "must-not-launch-on-evidence-mismatch"
        launch = gate.run_gated_command(
            "dependent-action",
            [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(marker)],
        )
        self.assertEqual(launch, gate.EXIT_FAILED)
        self.assertFalse(marker.exists(), "mismatched evidence must stop the dependent process")
        saved = next(item for item in self._state()["gates"] if item["id"] == "evidence-integrity")
        self.assertEqual(saved["status"], "CHECK_FAILED")

    def test_oss_behavioral_benchmark_strict_scope_and_fail_closed_gate(self):
        command = [sys.executable, "-c", "print('ok')"]
        self._register_check(
            "self-check-enforcement",
            "run-self-check",
            "self check enforcement",
            ["oss-behavioral-benchmark"],
            [command],
        )
        self._register_check(
            "local-compilation",
            "run-self-check",
            "local compilation",
            ["oss-behavioral-benchmark"],
            [command],
        )
        self._register_check(
            "owned-fixture-full-regression",
            "run-self-check",
            "owned regression",
            ["oss-behavioral-benchmark"],
            [command],
        )

        # Blocked before all 3 gates pass
        self.assertEqual(gate.check_actions(["oss-behavioral-benchmark"]), gate.EXIT_BLOCKED)
        for gate_id, scope in [
            ("self-check-enforcement", "self check enforcement"),
            ("local-compilation", "local compilation"),
            ("owned-fixture-full-regression", "owned regression"),
        ]:
            rc = gate.run_gated_command(
                "run-self-check",
                command,
                record_gate_id=gate_id,
                record_scope=scope,
                record_reason="test pass",
                record_blocks=["oss-behavioral-benchmark"],
                evidence_output=str(self.root / f"{gate_id}.log"),
            )
            self.assertEqual(rc, 0)

        self.assertEqual(gate.check_actions(["oss-behavioral-benchmark"]), 0)

        # Even when gates pass, arbitrary commands must be rejected fail-closed.
        marker = self.root / "arbitrary-must-not-run"
        rejected = gate.run_gated_command(
            "oss-behavioral-benchmark",
            [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(marker)],
        )
        self.assertEqual(rejected, gate.EXIT_BLOCKED)
        self.assertFalse(marker.exists())

        # Verify live repo docs/self-check-gates.json preserves Frida/remote gates untouched.
        live_state = json.loads((ROOT / "docs" / "self-check-gates.json").read_text(encoding="utf-8"))
        self.assertTrue(live_state.get("authorization_never_granted_by_gate"))
        by_id = {g["id"]: g for g in live_state["gates"]}
        for req_id in ("self-check-enforcement", "local-compilation", "owned-fixture-full-regression"):
            self.assertIn(req_id, by_id)
            self.assertIn("oss-behavioral-benchmark", by_id[req_id]["blocks"])
        for untouched in ("real-ghidra-frida-semantic-route", "macos-developer-tools-access"):
            self.assertNotIn("oss-behavioral-benchmark", by_id[untouched]["blocks"])

    def test_oss_behavioral_benchmark_rejects_untrusted_python_and_external_unbin_bin(self):
        with patch.object(gate, "ROOT", self.root):
            scripts_dir = self.root / "scripts"
            scripts_dir.mkdir(parents=True)
            stratified = scripts_dir / "oss_multi_opt_stratified_benchmark.py"
            upstream = scripts_dir / "oss_upstream_behavioral_benchmark.py"
            stratified.write_text("# stub\n", encoding="utf-8")
            upstream.write_text("# stub\n", encoding="utf-8")

            fake_bin = self.root / "fake_bin"
            fake_bin.mkdir()
            fake_py = fake_bin / "python3"
            fake_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_py.chmod(0o755)

            evil_unbin = self.root / "evil_unbin"
            evil_unbin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            evil_unbin.chmod(0o755)

            build_unbin = self.root / ".build" / "debug" / "RevoReverse"
            build_unbin.parent.mkdir(parents=True)
            build_unbin.write_text("", encoding="utf-8")
            app_unbin = self.root / "dist" / "unbin.app" / "Contents" / "MacOS" / "RevoReverse"
            app_unbin.parent.mkdir(parents=True)
            app_unbin.write_text("", encoding="utf-8")

            # Reject fake python3 by explicit path and via PATH override
            self.assertFalse(gate._is_allowed_oss_benchmark_command([str(fake_py), str(stratified)]))
            with patch.dict("os.environ", {"PATH": str(fake_bin)}):
                self.assertFalse(gate._is_allowed_oss_benchmark_command(["python3", str(stratified)]))

            # Reject external / malformed --unbin-bin and unknown flags
            self.assertFalse(gate._is_allowed_oss_benchmark_command(
                [sys.executable, str(stratified), "--unbin-bin", str(evil_unbin)]
            ))
            self.assertFalse(gate._is_allowed_oss_benchmark_command(
                [sys.executable, str(stratified), f"--unbin-bin={evil_unbin}"]
            ))
            self.assertFalse(gate._is_allowed_oss_benchmark_command(
                [sys.executable, str(stratified), "--unbin", str(build_unbin)]
            ))
            self.assertFalse(gate._is_allowed_oss_benchmark_command(
                [sys.executable, str(stratified), "--unbin-bin"]
            ))
            self.assertFalse(gate._is_allowed_oss_benchmark_command(
                [sys.executable, str(stratified), "--unbin-bin", str(self.root / ".build")]
            ))
            self.assertFalse(gate._is_allowed_oss_benchmark_command(
                [sys.executable, str(stratified), "--unbin-bin", str(self.root / ".build" / ".." / "evil_unbin")]
            ))
            self.assertFalse(gate._is_allowed_oss_benchmark_command(
                [sys.executable, str(stratified), "--unknown-flag", "1"]
            ))
            self.assertFalse(gate._is_allowed_oss_benchmark_command(
                [sys.executable, str(stratified), "stray-positional"]
            ))

            # Accept trusted interpreter + allowed scripts + bounded --unbin-bin
            self.assertTrue(gate._is_allowed_oss_benchmark_command(
                [sys.executable, str(stratified), "--unbin-bin", str(build_unbin)]
            ))
            self.assertTrue(gate._is_allowed_oss_benchmark_command(
                [
                    sys.executable,
                    str(upstream),
                    f"--unbin-bin={app_unbin}",
                    "--cache-dir",
                    str(self.root / "cache"),
                    "--json-out",
                    str(self.root / "out.json"),
                    "--md-out",
                    str(self.root / "out.md"),
                    "--max-repairs",
                    "8",
                ]
            ))

    def test_oss_cloud_blind_eval_strict_scope_and_fail_closed_gate(self):
        command = [sys.executable, "-c", "print('ok')"]
        for gate_id, scope in [
            ("self-check-enforcement", "self check enforcement"),
            ("local-compilation", "local compilation"),
            ("owned-fixture-full-regression", "owned regression"),
            ("codex-subscription-readiness", "codex subscription readiness"),
        ]:
            self._register_check(
                gate_id,
                "run-self-check",
                scope,
                ["oss-cloud-blind-eval"],
                [command],
            )

        # Blocked before all 4 gates pass
        self.assertEqual(gate.check_actions(["oss-cloud-blind-eval"]), gate.EXIT_BLOCKED)
        for gate_id, scope in [
            ("self-check-enforcement", "self check enforcement"),
            ("local-compilation", "local compilation"),
            ("owned-fixture-full-regression", "owned regression"),
            ("codex-subscription-readiness", "codex subscription readiness"),
        ]:
            rc = gate.run_gated_command(
                "run-self-check",
                command,
                record_gate_id=gate_id,
                record_scope=scope,
                record_reason="test pass",
                record_blocks=["oss-cloud-blind-eval"],
                evidence_output=str(self.root / f"cloud-{gate_id}.log"),
            )
            self.assertEqual(rc, 0)

        self.assertEqual(gate.check_actions(["oss-cloud-blind-eval"]), 0)

        # Arbitrary command must still fail closed
        marker = self.root / "arbitrary-cloud-must-not-run"
        rejected = gate.run_gated_command(
            "oss-cloud-blind-eval",
            [sys.executable, "-c", "from pathlib import Path; Path(%r).touch()" % str(marker)],
        )
        self.assertEqual(rejected, gate.EXIT_BLOCKED)
        self.assertFalse(marker.exists())

        # Verify live repo docs/self-check-gates.json keeps Frida/remote gates untouched & blocked.
        live_state = json.loads((ROOT / "docs" / "self-check-gates.json").read_text(encoding="utf-8"))
        self.assertTrue(live_state.get("authorization_never_granted_by_gate"))
        by_id = {g["id"]: g for g in live_state["gates"]}
        for req_id in (
            "self-check-enforcement",
            "local-compilation",
            "owned-fixture-full-regression",
            "codex-subscription-readiness",
        ):
            self.assertIn(req_id, by_id)
            self.assertIn("oss-cloud-blind-eval", by_id[req_id]["blocks"])
        for untouched in ("real-ghidra-frida-semantic-route", "macos-developer-tools-access"):
            self.assertEqual(by_id[untouched]["status"], "CHECK_BLOCKED")
            self.assertNotIn("oss-cloud-blind-eval", by_id[untouched]["blocks"])
        self.assertIn("remote-model-inference", by_id["real-ghidra-frida-semantic-route"]["blocks"])

    def test_oss_cloud_blind_eval_allowlist_validator(self):
        with patch.object(gate, "ROOT", self.root):
            scripts_dir = self.root / "scripts"
            scripts_dir.mkdir(parents=True)
            runner = scripts_dir / "blind_eval_runner.py"
            tri = scripts_dir / "agent_tri_track_eval.py"
            other = scripts_dir / "oss_multi_opt_stratified_benchmark.py"
            runner.write_text("# stub\n", encoding="utf-8")
            tri.write_text("# stub\n", encoding="utf-8")
            other.write_text("# stub\n", encoding="utf-8")

            suite_dir = self.root / "benchmarks" / "blind-suite"
            suite_dir.mkdir(parents=True)
            private_dir = self.root / "benchmarks" / "private-suite"
            private_dir.mkdir(parents=True)

            build_unbin = self.root / ".build" / "debug" / "RevoReverse"
            build_unbin.parent.mkdir(parents=True)
            build_unbin.write_text("", encoding="utf-8")
            evil_unbin = self.root / "evil_unbin"
            evil_unbin.write_text("", encoding="utf-8")

            fake_bin = self.root / "fake_bin"
            fake_bin.mkdir()
            fake_py = fake_bin / "python3"
            fake_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_py.chmod(0o755)

            # Reject untrusted python, wrong script, missing --authorize-remote-eval, wrong suite-dir, external bin
            self.assertFalse(gate._is_allowed_oss_cloud_eval_command(
                [str(fake_py), str(runner), "unbin-agent", "--suite-dir", str(suite_dir), "--authorize-remote-eval"]
            ))
            with patch.dict("os.environ", {"PATH": str(fake_bin)}):
                self.assertFalse(gate._is_allowed_oss_cloud_eval_command(
                    ["python3", str(runner), "unbin-agent", "--suite-dir", str(suite_dir), "--authorize-remote-eval"]
                ))
            self.assertFalse(gate._is_allowed_oss_cloud_eval_command(
                [sys.executable, str(other), "unbin-agent", "--suite-dir", str(suite_dir), "--authorize-remote-eval"]
            ))
            self.assertFalse(gate._is_allowed_oss_cloud_eval_command(
                [sys.executable, str(runner), "unbin-agent", "--suite-dir", str(suite_dir)]
            ))
            self.assertFalse(gate._is_allowed_oss_cloud_eval_command(
                [sys.executable, str(runner), "unbin-agent", "--suite-dir", str(private_dir), "--authorize-remote-eval"]
            ))
            self.assertFalse(gate._is_allowed_oss_cloud_eval_command(
                [sys.executable, str(runner), "unbin-agent", "--authorize-remote-eval"]
            ))
            self.assertFalse(gate._is_allowed_oss_cloud_eval_command(
                [sys.executable, str(runner), "unbin-agent", "--suite-dir", str(suite_dir), "--authorize-remote-eval", "--cli-bin", str(evil_unbin)]
            ))
            self.assertFalse(gate._is_allowed_oss_cloud_eval_command(
                [sys.executable, str(runner), "unbin-agent", "--suite-dir", str(suite_dir), "--authorize-remote-eval", "--gate-action", "remote-model-inference"]
            ))

            # Accept bounded invocations
            self.assertTrue(gate._is_allowed_oss_cloud_eval_command([
                sys.executable,
                str(runner),
                "unbin-agent",
                "--suite-dir",
                str(suite_dir),
                "--authorize-remote-eval",
                "--gate-action",
                "oss-cloud-blind-eval",
                "--cli-bin",
                str(build_unbin),
                "--task-id",
                "BLIND-005",
                "--output-json",
                str(self.root / "out.json"),
                "--output-md",
                str(self.root / "out.md"),
            ]))
            self.assertTrue(gate._is_allowed_oss_cloud_eval_command([
                sys.executable,
                str(tri),
                "score",
                "--suite-dir",
                str(suite_dir),
                "--authorize-remote-eval",
                "--submission",
                f"unbin_agent={self.root / 'sub.json'}",
                "--output-json",
                str(self.root / "score.json"),
            ]))



if __name__ == "__main__":
    unittest.main()
