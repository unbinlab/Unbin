from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SUPERVISOR_ROOT = Path(__file__).resolve().parent.parent
if str(SUPERVISOR_ROOT) not in sys.path:
    sys.path.insert(0, str(SUPERVISOR_ROOT))

from supervisor import cli, watchdog
from supervisor.engine import UnbinSupervisor
from supervisor.models import SupervisorStatus
from supervisor.state_manager import StateManager


class SupervisorHandoffConsistencyTests(unittest.TestCase):
    def _setup_project(self, root: Path) -> tuple[Path, Path]:
        project = root / "project"
        (project / ".ralph").mkdir(parents=True)
        (project / ".ralph" / "state.env").write_text("ITERATION=1\n", encoding="utf-8")
        (project / ".ralph" / "fix_plan.md").write_text("- [ ] 1. Test task\n", encoding="utf-8")
        state_dir = root / "state"
        state_dir.mkdir(parents=True)
        return project, state_dir

    def test_handoff_flag_does_not_interrupt_active_round_and_exits_at_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project, state_dir = self._setup_project(Path(tmp))
            state_mgr = StateManager(state_dir)
            observed_mid_round: dict = {}
            rounds_run = 0

            def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
                nonlocal rounds_run
                rounds_run += 1
                on_spawn(os.getpid())
                on_line(json.dumps({
                    "event": "step_update",
                    "step_update": {
                        "step_type": "tool",
                        "step_index": 1,
                        "state": "ACTIVE",
                        "tool_name": "run_command",
                        "tool_info": {"parameters": {"CommandLine": "xcrun swift test --filter FooTests"}},
                    },
                }) + "\n")
                # Request round-boundary handoff while the round is actively running
                state_mgr.set_handoff(True)
                # Must NOT trigger stop_check mid-round
                self.assertFalse(stop_check())
                observed_mid_round.update(cli.build_status_payload(state_mgr))
                on_line(json.dumps({
                    "event": "step_update",
                    "step_update": {
                        "step_type": "tool",
                        "step_index": 1,
                        "state": "DONE",
                        "tool_name": "run_command",
                        "duration_seconds": 1.2,
                        "tool_info": {},
                    },
                }) + "\n")
                return 0, "ROUND_DONE"

            sup = UnbinSupervisor(
                project_dir=project,
                state_dir=state_dir,
                ralph_command=["/bin/echo", "ok"],
                runner=fake_runner,
                sleeper=lambda _s: None,
            )
            final_state = sup.run()

            self.assertEqual(rounds_run, 1)
            self.assertEqual(observed_mid_round.get("agent_pid"), os.getpid())
            self.assertTrue(bool(observed_mid_round.get("current_task")))
            self.assertIsNotNone(observed_mid_round.get("last_activity_at"))

            # After round-boundary handoff: flag consumed, status is RETRY_BACKOFF, active fields cleared
            self.assertFalse(state_mgr.is_handoff_requested())
            self.assertEqual(final_state.status, SupervisorStatus.RETRY_BACKOFF.value)
            self.assertIsNone(final_state.agent_pid)
            self.assertEqual(final_state.current_task, "")
            self.assertEqual(final_state.current_activity_category, "")
            self.assertIsNone(final_state.current_activity_started_at)
            self.assertEqual(final_state.heartbeat_state, "IDLE")

            post_payload = cli.build_status_payload(state_mgr)
            self.assertEqual(post_payload["status"], SupervisorStatus.RETRY_BACKOFF.value)
            self.assertEqual(post_payload["current_task"], "")
            self.assertIsNone(post_payload["agent_pid"])

    def test_watchdog_recovers_after_round_boundary_handoff_without_duplicate_writer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project, state_dir = self._setup_project(Path(tmp))
            state_mgr = StateManager(state_dir)
            state, _ = state_mgr.load_state()
            state.status = SupervisorStatus.RETRY_BACKOFF.value
            state.ralph_round = 330
            state.total_runtime_seconds = 1234.5
            state.agent_pid = None
            state.supervisor_pid = 999999  # dead previous supervisor
            state_mgr.save_state(state, now=1000.0)

            launched = []

            def fake_launch(binary, proj, sdir):
                launched.append((binary, proj, sdir))
                return 42424

            fake_bin = Path(tmp) / "unbin-supervisor"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_bin.chmod(0o755)

            with mock.patch.object(watchdog, "_is_supervisor_process", return_value=False), \
                 mock.patch.object(watchdog, "find_running_ralph_or_agent", return_value=[]):
                result = watchdog.maybe_recover(
                    project=project,
                    state_dir=state_dir,
                    binary=fake_bin,
                    clock=lambda: 2000.0,
                    start=fake_launch,
                )

            self.assertEqual(result, "WATCHDOG_LAUNCHED")
            self.assertEqual(len(launched), 1)
            reloaded, _ = state_mgr.load_state()
            self.assertEqual(reloaded.ralph_round, 330)
            self.assertEqual(reloaded.total_runtime_seconds, 1234.5)

    def test_cli_handoff_subcommand_sets_flag_without_killing_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project, state_dir = self._setup_project(Path(tmp))
            state_mgr = StateManager(state_dir)
            with mock.patch("os.kill") as mock_kill:
                rc = cli.main(["--project", str(project), "--state-dir", str(state_dir), "handoff"])
            self.assertEqual(rc, 0)
            self.assertTrue(state_mgr.is_handoff_requested())
            mock_kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()
