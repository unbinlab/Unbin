from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

SUPERVISOR_ROOT = Path(__file__).resolve().parent.parent
if str(SUPERVISOR_ROOT) not in sys.path:
    sys.path.insert(0, str(SUPERVISOR_ROOT))

from supervisor.cli import build_status_payload
from supervisor.engine import UnbinSupervisor, default_ralph_runner
from supervisor.models import SupervisorState, SupervisorStatus
from supervisor.monitor import ChineseTerminalMonitor, sanitize_activity_text
from supervisor.state_manager import StateManager


class SupervisorProgressVisibilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.project = self.root / "project"
        self.state_dir = self.root / "state"
        self.project.mkdir()
        (self.project / ".ralph").mkdir()
        (self.project / ".ralph" / "state.env").write_text("ITERATION=1\n", encoding="utf-8")
        (self.project / ".ralph" / "fix_plan.md").write_text("- [ ] 1. Test task\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_tool_start_end_fail_persists_activity_and_clears_on_finish(self) -> None:
        snapshots: list[dict] = []
        now = [1000.0]

        def clock() -> float:
            now[0] += 5.0
            return now[0]

        def fake_runner(_cmd, _cwd, _env, on_line, on_spawn, _stop):
            on_spawn(12345)
            # 1. Start a dev tool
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
            mgr = StateManager(self.state_dir)
            s1, _ = mgr.load_state()
            snapshots.append(s1.to_dict())

            # 2. Complete the dev tool
            on_line(json.dumps({
                "event": "step_update",
                "step_index": 1,
                "step_update": {
                    "step_type": "tool",
                    "step_index": 1,
                    "state": "DONE",
                    "tool_name": "run_command",
                    "duration_seconds": 4.2,
                    "tool_info": {},
                },
            }) + "\n")
            s2, _ = mgr.load_state()
            snapshots.append(s2.to_dict())

            # 3. Start and fail a review gate tool
            on_line(json.dumps({
                "event": "step_update",
                "step_update": {
                    "step_type": "tool",
                    "step_index": 2,
                    "state": "ACTIVE",
                    "tool_name": "run_command",
                    "tool_info": {"parameters": {"CommandLine": "python3 scripts/release_readiness.py report"}},
                },
            }) + "\n")
            s3, _ = mgr.load_state()
            snapshots.append(s3.to_dict())

            on_line(json.dumps({
                "event": "step_update",
                "step_update": {
                    "step_type": "tool",
                    "step_index": 2,
                    "state": "FAILED",
                    "tool_name": "run_command",
                    "duration_seconds": 1.5,
                    "tool_info": {"error": "exit 1"},
                },
            }) + "\n")
            s4, _ = mgr.load_state()
            snapshots.append(s4.to_dict())
            return 0, "done\n"

        sup = UnbinSupervisor(
            project_dir=self.project,
            state_dir=self.state_dir,
            ralph_command=["true"],
            runner=fake_runner,
            clock=clock,
            sleeper=lambda _: None,
            max_rounds=1,
        )
        final_state = sup.run()

        # Snapshot 1: active dev tool
        self.assertIn("xcrun swift test --filter FooTests", snapshots[0]["current_task"])
        self.assertEqual(snapshots[0]["current_activity_category"], "dev")
        self.assertIsNotNone(snapshots[0]["current_activity_started_at"])
        self.assertEqual(snapshots[0]["heartbeat_state"], "ACTIVE_OUTPUT")

        # Snapshot 2: cleared after DONE, recorded in last_completed_action
        self.assertEqual(snapshots[1]["current_task"], "")
        self.assertIn("FooTests", snapshots[1]["last_completed_action"])
        self.assertEqual(snapshots[1]["last_completed_status"], "DONE")

        # Snapshot 3: active review tool
        self.assertEqual(snapshots[2]["current_activity_category"], "review")
        self.assertIn("release_readiness.py", snapshots[2]["current_task"])

        # Snapshot 4: cleared after FAILED
        self.assertEqual(snapshots[3]["current_task"], "")
        self.assertEqual(snapshots[3]["last_completed_status"], "FAILED")
        self.assertIn("release_readiness.py", snapshots[3]["last_completed_action"])

        # Final state after round end
        self.assertEqual(final_state.current_task, "")
        self.assertEqual(final_state.heartbeat_state, "IDLE")

    def test_review_prefix_and_sanitization(self) -> None:
        mon = ChineseTerminalMonitor()
        review_line = json.dumps({
            "event": "step_update",
            "step_update": {
                "step_type": "tool",
                "step_index": 10,
                "state": "ACTIVE",
                "tool_name": "run_command",
                "tool_info": {
                    "parameters": {
                        "CommandLine": "python3 scripts/release_readiness.py report --api-key=sk-secret12345678901234567890"
                    }
                },
            },
        })
        lines, ev = mon.process_cli_stream_line(review_line)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("【审查】 "), f"Expected 【审查】 prefix, got: {lines[0]}")
        self.assertNotIn("sk-secret", lines[0])
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev.category, "review")
        self.assertNotIn("sk-secret", ev.summary)

        # Normal dev event keeps clear format without 【审查】
        dev_line = json.dumps({
            "event": "step_update",
            "step_update": {
                "step_type": "tool",
                "step_index": 11,
                "state": "ACTIVE",
                "tool_name": "read_file",
                "tool_info": {"parameters": {"Path": "/repo/Sources/RevoReverse/Models.swift"}},
            },
        })
        dev_lines, dev_ev = mon.process_cli_stream_line(dev_line)
        self.assertEqual(len(dev_lines), 1)
        self.assertFalse(dev_lines[0].startswith("【审查】"))
        self.assertIn("▶ 读取文件", dev_lines[0])
        assert dev_ev is not None
        self.assertEqual(dev_ev.category, "dev")

        # Thinking events are never persisted or displayed
        thinking_line = json.dumps({
            "event": "step_update",
            "step_update": {
                "step_type": "thinking",
                "state": "ACTIVE",
                "text_delta": "secret chain of thought",
            },
        })
        t_lines, t_ev = mon.process_cli_stream_line(thinking_line)
        self.assertEqual(t_lines, [])
        self.assertIsNone(t_ev)

        # Long hex/binary blobs are redacted
        blob = "a" * 80
        self.assertNotIn(blob, sanitize_activity_text(f"payload {blob}"))

    def test_stale_active_state_recovery_and_heartbeat_states(self) -> None:
        mgr = StateManager(self.state_dir)
        # Dead PID with stale RUNNING state
        stale = SupervisorState(
            status=SupervisorStatus.RUNNING.value,
            supervisor_pid=999999,
            current_task="执行命令 · xcrun swift test",
            current_activity_category="dev",
            current_activity_started_at=1000.0,
            last_output_at=1000.0,
            heartbeat_state="ACTIVE_OUTPUT",
        )
        mgr.save_state(stale, now=1000.0)
        payload = build_status_payload(mgr, now=1020.0)
        self.assertTrue(payload["stale_active_state_cleared"])
        self.assertEqual(payload["current_task"], "")
        self.assertEqual(payload["heartbeat_state"], "NO_HEARTBEAT")
        self.assertEqual(payload["heartbeat_label_cn"], "无心跳")

        # Live PID (current process) with silent output > threshold -> NO_HEARTBEAT
        import os
        live_silent = SupervisorState(
            status=SupervisorStatus.RUNNING.value,
            supervisor_pid=os.getpid(),
            current_task="执行命令 · long_job",
            current_activity_category="dev",
            current_activity_started_at=1000.0,
            last_output_at=1000.0,
            heartbeat_state="ACTIVE_OUTPUT",
        )
        mgr.save_state(live_silent, now=1000.0)
        p_silent = build_status_payload(mgr, now=1100.0, no_heartbeat_threshold=60.0)
        self.assertFalse(p_silent["stale_active_state_cleared"])
        self.assertEqual(p_silent["heartbeat_state"], "NO_HEARTBEAT")
        self.assertEqual(p_silent["heartbeat_label_cn"], "无心跳")
        self.assertEqual(p_silent["current_activity_elapsed_seconds"], 100.0)

        # Live PID waiting for external desktop/GUI audit -> WAITING_EXTERNAL
        live_wait = SupervisorState(
            status=SupervisorStatus.RUNNING.value,
            supervisor_pid=os.getpid(),
            current_task="执行命令 · item131_gui_three_paths_audit.py",
            current_activity_category="review",
            current_activity_started_at=1000.0,
            last_output_at=1000.0,
            heartbeat_state="WAITING_EXTERNAL",
        )
        mgr.save_state(live_wait, now=1000.0)
        p_wait = build_status_payload(mgr, now=1100.0, no_heartbeat_threshold=60.0)
        self.assertEqual(p_wait["heartbeat_state"], "WAITING_EXTERNAL")
        self.assertEqual(p_wait["heartbeat_label_cn"], "等待桌面/外部操作")

    def test_default_ralph_runner_emits_heartbeat_on_silent_child(self) -> None:
        heartbeats: list[tuple[float, float]] = []
        env = {
            "UNBIN_HEARTBEAT_INTERVAL_SECONDS": "1.0",
            "UNBIN_AGENT_IDLE_TIMEOUT_SECONDS": "10",
            "UNBIN_AGENT_WALL_TIMEOUT_SECONDS": "10",
        }
        code, _ = default_ralph_runner(
            [sys.executable, "-c", "import time; time.sleep(1.3)"],
            self.project,
            env,
            lambda _line: None,
            lambda _pid: None,
            lambda: False,
            on_heartbeat=lambda elapsed, silent: heartbeats.append((elapsed, silent)),
        )
        self.assertEqual(code, 0)
        self.assertGreaterEqual(len(heartbeats), 1)
        self.assertGreaterEqual(heartbeats[0][1], 0.9)


if __name__ == "__main__":
    unittest.main()
