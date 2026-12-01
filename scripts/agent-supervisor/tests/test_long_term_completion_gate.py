from __future__ import annotations

import datetime
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from supervisor.completion_gate import (
    CompletionGateStatus,
    DEFAULT_GOAL_SPEC_RELPATH,
    LongTermCompletionGate,
)
from supervisor.engine import UnbinSupervisor
from supervisor.models import FailureCategory, SupervisorStatus


class LongTermCompletionGateTests(unittest.TestCase):
    def _make_project(self, root: Path, goal_text: str = "# Unbin Goal v1\n") -> tuple[Path, Path]:
        project_dir = root / "project"
        state_dir = root / "state"
        goal_path = project_dir / DEFAULT_GOAL_SPEC_RELPATH
        goal_path.parent.mkdir(parents=True, exist_ok=True)
        goal_path.write_text(goal_text, encoding="utf-8")
        ralph_dir = project_dir / ".ralph"
        ralph_dir.mkdir(parents=True, exist_ok=True)
        (ralph_dir / "fix_plan.md").write_text("- [x] 1. done\n", encoding="utf-8")
        return project_dir, state_dir

    def test_blocks_when_score_missing_below_100_or_wrong_model(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project_dir, state_dir = self._make_project(Path(tmp))
            now = 1_800_000_000.0
            iso = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc).isoformat()
            gate = LongTermCompletionGate(
                project_dir=project_dir,
                state_dir=state_dir,
                source_fingerprint_fn=lambda: "fp_aaa111222333",
                clock=lambda: now,
            )

            ev_missing = gate.evaluate(now=now)
            self.assertFalse(ev_missing.allow_completion)
            self.assertEqual(ev_missing.status, CompletionGateStatus.SCORE_MISSING_OR_INVALID.value)

            # Reject Flash 100 substitute
            gate.record_score(percent=100, session_id="sess-flash", model="gemini-3-flash", checked_at=iso)
            ev_flash = gate.evaluate(now=now)
            self.assertFalse(ev_flash.allow_completion)
            self.assertEqual(ev_flash.status, CompletionGateStatus.SCORE_MISSING_OR_INVALID.value)

            # Score below 100
            gate.record_score(percent=48, session_id="sess-neon-1", checked_at=iso, blocker="missing real eval")
            ev_low = gate.evaluate(now=now)
            self.assertFalse(ev_low.allow_completion)
            self.assertEqual(ev_low.status, CompletionGateStatus.SCORE_BELOW_100.value)
            self.assertEqual(ev_low.score_percent, 48)

    def test_fail_closed_on_expiry_goal_change_or_source_fingerprint_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project_dir, state_dir = self._make_project(Path(tmp))
            now = 1_800_000_000.0
            iso = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc).isoformat()
            current_fp = ["fp_v1_111111111111"]
            gate = LongTermCompletionGate(
                project_dir=project_dir,
                state_dir=state_dir,
                max_age_seconds=3600.0,
                source_fingerprint_fn=lambda: current_fp[0],
                clock=lambda: now,
            )
            gate.record_score(percent=100, session_id="sess-score-1", checked_at=iso)

            # Expired
            ev_expired = gate.evaluate(now=now + 7200.0)
            self.assertFalse(ev_expired.allow_completion)
            self.assertEqual(ev_expired.status, CompletionGateStatus.SCORE_STALE_OR_MISMATCH.value)

            # Source fingerprint changed
            current_fp[0] = "fp_v2_222222222222"
            ev_fp_mismatch = gate.evaluate(now=now + 10.0)
            self.assertFalse(ev_fp_mismatch.allow_completion)
            self.assertEqual(ev_fp_mismatch.status, CompletionGateStatus.SCORE_STALE_OR_MISMATCH.value)

            # Restore fp, change goal spec
            current_fp[0] = "fp_v1_111111111111"
            (project_dir / DEFAULT_GOAL_SPEC_RELPATH).write_text("# Unbin Goal v2\n", encoding="utf-8")
            ev_goal_mismatch = gate.evaluate(now=now + 10.0)
            self.assertFalse(ev_goal_mismatch.allow_completion)
            self.assertEqual(ev_goal_mismatch.status, CompletionGateStatus.SCORE_STALE_OR_MISMATCH.value)

    def test_requires_three_distinct_audits_and_prevents_spin_and_legacy_substitutes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project_dir, state_dir = self._make_project(Path(tmp))
            now = 1_800_000_000.0
            iso = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc).isoformat()
            gate = LongTermCompletionGate(
                project_dir=project_dir,
                state_dir=state_dir,
                source_fingerprint_fn=lambda: "fp_abc123456789",
                clock=lambda: now,
            )
            gate.record_score(percent=100, session_id="sess-score", checked_at=iso)

            # 0/3 audits -> pending, trigger allowed
            ev0 = gate.evaluate(now=now)
            self.assertFalse(ev0.allow_completion)
            self.assertEqual(ev0.status, CompletionGateStatus.AUDITS_PENDING.value)
            self.assertTrue(ev0.should_trigger_audits)
            self.assertFalse(ev0.anti_spin_blocked)

            # Reject legacy substitute
            gate.record_audit(
                audit_index=1,
                session_id="sess-audit-1",
                verdict="PASS",
                source_kind="legacy_release_audit",
                checked_at=iso,
            )
            ev_legacy = gate.evaluate(now=now)
            self.assertFalse(ev_legacy.allow_completion)
            self.assertEqual(ev_legacy.status, CompletionGateStatus.AUDITS_FAILED_OR_PARTIAL.value)
            self.assertTrue(ev_legacy.anti_spin_blocked)
            self.assertFalse(ev_legacy.should_trigger_audits)

            # Replace with valid audit 1 + failed audit 2 -> anti-spin blocks re-trigger
            gate.record_audit(audit_index=1, session_id="sess-audit-1", verdict="PASS", checked_at=iso)
            gate.record_audit(audit_index=2, session_id="sess-audit-2", verdict="NOT_READY", reason="gap X", checked_at=iso)
            ev_fail = gate.evaluate(now=now)
            self.assertFalse(ev_fail.allow_completion)
            self.assertEqual(ev_fail.status, CompletionGateStatus.AUDITS_FAILED_OR_PARTIAL.value)
            self.assertTrue(ev_fail.anti_spin_blocked)
            self.assertEqual(ev_fail.audits_passed, 1)

            # Duplicate session_id only counts once (cannot pass with 2 distinct sessions)
            gate.record_audit(audit_index=2, session_id="sess-audit-1", verdict="PASS", checked_at=iso)
            gate.record_audit(audit_index=3, session_id="sess-audit-3", verdict="PASS", checked_at=iso)
            ev_dup = gate.evaluate(now=now)
            self.assertFalse(ev_dup.allow_completion)
            self.assertEqual(ev_dup.status, CompletionGateStatus.AUDITS_PENDING.value)
            self.assertEqual(ev_dup.audits_passed, 2)

            # 3 distinct valid PASS sessions -> allow completion
            gate.record_audit(audit_index=2, session_id="sess-audit-2", verdict="READY", checked_at=iso)
            ev_pass = gate.evaluate(now=now)
            self.assertTrue(ev_pass.allow_completion)
            self.assertEqual(ev_pass.status, CompletionGateStatus.PASSED.value)
            self.assertEqual(ev_pass.audits_passed, 3)

    def test_supervisor_engine_blocks_checklist_only_then_completes_when_gate_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project_dir, state_dir = self._make_project(Path(tmp))
            now = 1_800_000_000.0
            iso = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc).isoformat()
            gate = LongTermCompletionGate(
                project_dir=project_dir,
                state_dir=state_dir,
                source_fingerprint_fn=lambda: "fp_engine_test_1234",
                clock=lambda: now,
            )
            gate.record_score(percent=48, session_id="sess-score", checked_at=iso)

            calls = {"n": 0}

            def fake_runner(command, cwd, env, on_line, on_spawn, stop_check):
                calls["n"] += 1
                on_spawn(99999)
                on_line("All checklist items checked\n")
                return 0, "All checklist items checked\n"

            engine = UnbinSupervisor(
                project_dir=project_dir,
                state_dir=state_dir,
                ralph_command=["echo", "ok"],
                runner=fake_runner,
                clock=lambda: now,
                sleeper=lambda _: None,
                max_rounds=1,
                completion_gate=gate,
            )
            state1 = engine.run()
            self.assertNotEqual(state1.status, SupervisorStatus.COMPLETED.value)
            self.assertEqual(state1.completion_gate_status, CompletionGateStatus.SCORE_BELOW_100.value)
            self.assertEqual(state1.last_error_category, FailureCategory.RELEASE_BLOCKED.value)

            # Now record valid 100/100 + 3 distinct PASS audits -> should complete
            gate.record_score(percent=100, session_id="sess-score-100", checked_at=iso)
            gate.record_audit(audit_index=1, session_id="sess-a1", verdict="PASS", checked_at=iso)
            gate.record_audit(audit_index=2, session_id="sess-a2", verdict="PASS", checked_at=iso)
            gate.record_audit(audit_index=3, session_id="sess-a3", verdict="PASS", checked_at=iso)

            engine2 = UnbinSupervisor(
                project_dir=project_dir,
                state_dir=state_dir,
                ralph_command=["echo", "ok"],
                runner=fake_runner,
                clock=lambda: now,
                sleeper=lambda _: None,
                max_rounds=1,
                completion_gate=gate,
            )
            state2 = engine2.run()
            self.assertEqual(state2.status, SupervisorStatus.COMPLETED.value)
            self.assertEqual(state2.completion_gate_status, CompletionGateStatus.PASSED.value)
            self.assertEqual(state2.completion_audits_passed, 3)


if __name__ == "__main__":
    unittest.main()
