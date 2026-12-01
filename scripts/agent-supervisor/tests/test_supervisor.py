from __future__ import annotations

import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from supervisor.classifier import FailureClassifier
from supervisor.engine import UnbinSupervisor
from supervisor.launchd_manager import LaunchdManager
from supervisor.lock import ProcessLock, ProcessLockError
from supervisor.log_manager import LogManager
from supervisor.models import FailureCategory, SupervisorStatus
from supervisor.monitor import ChineseTerminalMonitor
from supervisor.scheduler import RetryScheduler
from supervisor.stagnation import StagnationDetector
from supervisor.state_manager import StateManager


class VirtualClock:
    def __init__(self, start: float = 1_700_000_000.0):
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class UnbinSupervisorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.project_dir = self.root / "project"
        self.state_dir = self.root / "state"
        self.project_dir.mkdir(parents=True)
        (self.project_dir / ".ralph").mkdir(parents=True)
        (self.project_dir / ".ralph" / "state.env").write_text("ITERATION=1\nMAX_ITERATIONS=0\n", encoding="utf-8")
        (self.project_dir / ".ralph" / "fix_plan.md").write_text("- [ ] item 1\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_supervisor(self, runner, *, clock=None, scheduler=None, max_stalled=4, max_rounds=0, stream=None):
        vc = clock or VirtualClock()
        mon = ChineseTerminalMonitor(stream=stream or io.StringIO())
        return (
            UnbinSupervisor(
                project_dir=self.project_dir,
                state_dir=self.state_dir,
                ralph_command=["/bin/true"],
                scheduler=scheduler or RetryScheduler(jitter_ratio=0.0),
                stagnation_detector=StagnationDetector(self.project_dir, max_stalled_rounds=max_stalled),
                monitor=mon,
                runner=runner,
                clock=vc,
                sleeper=vc.sleep,
                max_rounds=max_rounds,
            ),
            vc,
        )

    # 1 & 2 & 14: 10 continuous rounds -> auto advance -> completes when all checked
    def test_01_02_14_ten_rounds_auto_advance_and_complete(self) -> None:
        vc = VirtualClock()
        calls = {"n": 0}

        def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            calls["n"] += 1
            on_spawn(99999)
            vc.now += 60.0
            on_line(f"=== [Iteration {calls['n']}] ===\n")
            if calls["n"] < 10:
                (self.project_dir / ".ralph" / "fix_plan.md").write_text(f"- [ ] item {calls['n']}\n", encoding="utf-8")
                return 0, "round finished"
            (self.project_dir / ".ralph" / "fix_plan.md").write_text("- [x] all done\n", encoding="utf-8")
            return 0, "Ralph loop finished successfully."

        sup, _ = self._make_supervisor(fake_runner, clock=vc)
        final = sup.run()
        self.assertEqual(calls["n"], 10)
        self.assertEqual(final.status, SupervisorStatus.COMPLETED.value)
        self.assertEqual(final.ralph_round, 10)
        self.assertGreaterEqual(final.total_runtime_seconds, 600.0)

    # 3: Network transient failure -> exponential backoff -> recovers
    def test_03_network_transient_backoff_and_recovery(self) -> None:
        vc = VirtualClock()
        calls = {"n": 0}

        def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            calls["n"] += 1
            if calls["n"] <= 2:
                return 1, "HTTP 503 Service Unavailable: connection timed out"
            (self.project_dir / ".ralph" / "fix_plan.md").write_text("- [x] done\n", encoding="utf-8")
            return 0, "Ralph loop finished successfully."

        sup, _ = self._make_supervisor(fake_runner, clock=vc)
        final = sup.run()
        self.assertEqual(final.status, SupervisorStatus.COMPLETED.value)
        self.assertEqual(final.total_restarts, 2)
        self.assertEqual(vc.sleeps[:2], [15.0, 30.0])

    # 4: Quota exhausted -> respects Retry-After / progressive cooldown
    def test_04_quota_exhausted_cooldown(self) -> None:
        vc = VirtualClock()
        calls = {"n": 0}

        def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            calls["n"] += 1
            if calls["n"] == 1:
                return 1, "HTTP 429 quota exhausted; Retry-After: 420s"
            (self.project_dir / ".ralph" / "fix_plan.md").write_text("- [x] done\n", encoding="utf-8")
            return 0, "Ralph loop finished successfully."

        sup, _ = self._make_supervisor(fake_runner, clock=vc)
        final = sup.run()
        self.assertEqual(final.status, SupervisorStatus.COMPLETED.value)
        self.assertEqual(vc.sleeps[0], 420.0)

    # 5: Auth failure -> ACTION_REQUIRED, stops retrying
    def test_05_auth_failure_stops_for_action_required(self) -> None:
        def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            return 1, "HTTP 401 Unauthorized: token expired, please login again"

        sup, vc = self._make_supervisor(fake_runner)
        final = sup.run()
        self.assertEqual(final.status, SupervisorStatus.ACTION_REQUIRED.value)
        self.assertEqual(final.last_error_category, FailureCategory.AUTH_FAILED.value)
        self.assertEqual(vc.sleeps, [])

    # 6: Unsupported flag / config error -> CONFIG_ERROR, no infinite loop
    def test_06_config_error_stops_immediately(self) -> None:
        def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            return 1, "Error: --mode auto is not available for this account"

        sup, vc = self._make_supervisor(fake_runner)
        final = sup.run()
        self.assertEqual(final.status, SupervisorStatus.CONFIG_ERROR.value)
        self.assertEqual(final.last_error_category, FailureCategory.CONFIG_ERROR.value)
        self.assertEqual(vc.sleeps, [])

    # 7: CLI crash -> bounded retries then FAILED
    def test_07_cli_crash_bounded_retries(self) -> None:
        sched = RetryScheduler(crash_base_seconds=10.0, max_consecutive_failures=3, jitter_ratio=0.0)

        def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            return 139, "Segmentation fault: CLI crashed unexpectedly"

        sup, vc = self._make_supervisor(fake_runner, scheduler=sched)
        final = sup.run()
        self.assertEqual(final.status, SupervisorStatus.FAILED.value)
        self.assertEqual(final.consecutive_failures, 4)
        self.assertEqual(vc.sleeps, [10.0, 20.0, 40.0])

    # 8 & 10: Supervisor restart / Mac reboot -> resumes persisted round & runtime without wiping plan
    def test_08_10_supervisor_restart_and_reboot_recovery(self) -> None:
        vc = VirtualClock()

        def first_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            vc.now += 120.0
            (self.project_dir / ".ralph" / "fix_plan.md").write_text("- [ ] step 2\n", encoding="utf-8")
            return 0, "round 1 done"

        sup1, _ = self._make_supervisor(first_runner, clock=vc, max_rounds=1)
        s1 = sup1.run()
        self.assertEqual(s1.ralph_round, 1)

        def second_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            vc.now += 60.0
            (self.project_dir / ".ralph" / "fix_plan.md").write_text("- [x] step 2\n", encoding="utf-8")
            return 0, "Ralph loop finished successfully."

        sup2, _ = self._make_supervisor(second_runner, clock=vc)
        s2 = sup2.run()
        self.assertEqual(s2.ralph_round, 2)
        self.assertGreaterEqual(s2.total_runtime_seconds, 180.0)
        self.assertEqual(s2.status, SupervisorStatus.COMPLETED.value)

    # 9 & 20: Existing Ralph running / lock held -> refuses second instance
    def test_09_20_prevents_dual_instance_and_existing_ralph(self) -> None:
        # Case A: ProcessLock held
        lock1 = ProcessLock(self.state_dir / "supervisor.lock")
        lock2 = ProcessLock(self.state_dir / "supervisor.lock")
        lock1.acquire()
        try:
            with self.assertRaises(ProcessLockError):
                lock2.acquire()
        finally:
            lock1.release()

        # Case B: Live PID in .ralph/cli.pid (use a live sleep subprocess)
        sleeper = subprocess.Popen(["/bin/sleep", "30"])
        try:
            (self.project_dir / ".ralph" / "cli.pid").write_text(str(sleeper.pid), encoding="utf-8")
            sup, _ = self._make_supervisor(lambda *a: (0, ""))
            with self.assertRaises(ProcessLockError):
                sup.run()
        finally:
            sleeper.terminate()
            sleeper.wait()

    # 11 & 12: User pause/resume and user stop
    def test_11_12_user_pause_resume_and_stop(self) -> None:
        vc = VirtualClock()
        mgr = StateManager(self.state_dir)
        mgr.set_pause(True)
        pause_ticks = {"n": 0}

        def custom_sleep(sec: float) -> None:
            vc.sleep(sec)
            pause_ticks["n"] += 1
            if pause_ticks["n"] == 2:
                mgr.set_pause(False)

        def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            mgr.set_stop(True)
            return 0, "round finished"

        sup = UnbinSupervisor(
            project_dir=self.project_dir,
            state_dir=self.state_dir,
            ralph_command=["/bin/true"],
            monitor=ChineseTerminalMonitor(stream=io.StringIO()),
            runner=fake_runner,
            clock=vc,
            sleeper=custom_sleep,
        )
        final = sup.run()
        self.assertGreaterEqual(pause_ticks["n"], 2)
        self.assertEqual(final.status, SupervisorStatus.STOPPED.value)
        self.assertEqual(final.last_error_category, FailureCategory.USER_STOPPED.value)

    # 13: Test failure hands off to next Ralph round to fix
    def test_13_test_failure_continues_to_next_round(self) -> None:
        calls = {"n": 0}

        def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            calls["n"] += 1
            if calls["n"] == 1:
                (self.project_dir / ".ralph" / "fix_plan.md").write_text("- [ ] fix test\n", encoding="utf-8")
                return 1, "Test Case failed: XCTAssertEqual failed (1 test failed)"
            (self.project_dir / ".ralph" / "fix_plan.md").write_text("- [x] fix test\n", encoding="utf-8")
            return 0, "Ralph loop finished successfully."

        sup, _ = self._make_supervisor(fake_runner)
        final = sup.run()
        self.assertEqual(calls["n"], 2)
        self.assertEqual(final.status, SupervisorStatus.COMPLETED.value)
        self.assertEqual(final.consecutive_failures, 0)

    # 15: Stagnation detection pauses as STALLED
    def test_15_stagnation_detection_triggers_stalled(self) -> None:
        def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            # Never changes plan, git, or test result
            return 0, "still working with no changes"

        sup, _ = self._make_supervisor(fake_runner, max_stalled=3)
        final = sup.run()
        self.assertEqual(final.status, SupervisorStatus.STALLED.value)
        self.assertEqual(final.stalled_rounds, 3)

    # 16: Log rotation & secret redaction
    def test_16_log_rotation_and_secret_redaction(self) -> None:
        lm = LogManager(self.state_dir / "logs", max_bytes=200, backup_count=3)
        for i in range(10):
            lm.write(f"round {i} api_key=supersecret123456 Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")
        self.assertTrue((self.state_dir / "logs" / "supervisor.log.1").exists())
        text = lm.tail(20)
        self.assertNotIn("supersecret123456", text)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", text)
        self.assertIn("api_key=***", text)
        self.assertIn("Bearer ***", text)

    # 17: Chinese terminal monitor stream-json parsing (and hides private thinking)
    def test_17_chinese_monitor_stream_parsing(self) -> None:
        buf = io.StringIO()
        mon = ChineseTerminalMonitor(stream=buf)
        self.assertIsNone(mon.parse_stream_line(json.dumps({"event": "thinking", "content": "secret chain of thought"})))
        mon.parse_stream_line(json.dumps({"event": "tool_use", "name": "read_file", "target": "SourceProjectGenerator.swift"}))
        mon.parse_stream_line(json.dumps({"event": "tool_result", "ok": True, "summary": "文件读取成功"}))
        out = buf.getvalue()
        self.assertNotIn("secret chain of thought", out)
        self.assertIn("[工具] 读取文件 SourceProjectGenerator.swift", out)
        self.assertIn("[完成] 文件读取成功", out)

    # 18: SIGTERM to ralph-safe-adapter.sh preserves .ralph/state.env & fix_plan.md
    def test_18_signal_safe_adapter_preserves_ralph_state(self) -> None:
        fake_agent = self.root / "fake_agent.sh"
        fake_agent.write_text("#!/usr/bin/env bash\nsleep 30\n", encoding="utf-8")
        fake_agent.chmod(0o755)
        adapter = ROOT / "ralph-safe-adapter.sh"
        env = os.environ.copy()
        env["RALPH_PROJECT_ROOT"] = str(self.project_dir)
        env["AGENT_BIN"] = str(fake_agent)
        with subprocess.Popen(
            [str(adapter)], cwd=str(self.project_dir), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        ) as proc:
            time.sleep(0.4)
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)
        self.assertTrue((self.project_dir / ".ralph" / "state.env").is_file(), ".ralph/state.env must be preserved on SIGTERM")
        self.assertTrue((self.project_dir / ".ralph" / "fix_plan.md").is_file(), ".ralph/fix_plan.md must be preserved on SIGTERM")

    # 19: Corrupt supervisor_state.json -> backed up & safe degradation
    def test_19_corrupt_state_file_recovery(self) -> None:
        mgr = StateManager(self.state_dir)
        mgr.state_file.write_text("{corrupt json!!!", encoding="utf-8")
        state, recovered = mgr.load_state()
        self.assertTrue(recovered)
        self.assertEqual(state.status, SupervisorStatus.IDLE.value)
        backups = list(self.state_dir.glob("supervisor_state.corrupt.*.json"))
        self.assertEqual(len(backups), 1)

    # 21: 72-hour accelerated simulation (259,200+ simulated seconds)
    def test_21_accelerated_72_hour_simulation(self) -> None:
        vc = VirtualClock()
        start_time = vc.now
        calls = {"n": 0}

        def fake_runner(cmd, cwd, env, on_line, on_spawn, stop_check):
            calls["n"] += 1
            # Simulate 30-minute development rounds with periodic network & quota events
            vc.now += 1800.0
            if calls["n"] % 15 == 0:
                return 1, "HTTP 429 quota exhausted; Retry-After: 1800s"
            if calls["n"] % 10 == 0:
                return 1, "HTTP 502 Bad Gateway"
            (self.project_dir / ".ralph" / "fix_plan.md").write_text(f"- [ ] milestone {calls['n']}\n", encoding="utf-8")
            if vc.now - start_time >= 72 * 3600:
                (self.project_dir / ".ralph" / "fix_plan.md").write_text("- [x] 72h target done\n", encoding="utf-8")
                return 0, "Ralph loop finished successfully."
            return 0, f"round {calls['n']} completed"

        sup, _ = self._make_supervisor(fake_runner, clock=vc)
        final = sup.run()
        self.assertEqual(final.status, SupervisorStatus.COMPLETED.value)
        self.assertGreaterEqual(vc.now - start_time, 72 * 3600)
        self.assertGreater(final.total_restarts, 5)
        self.assertGreater(final.ralph_round, 100)

    # 22: Optional launchd plist generation & isolated install/uninstall
    def test_22_launchd_isolated_install_and_uninstall(self) -> None:
        agents_dir = self.root / "LaunchAgents"
        mgr = LaunchdManager(
            supervisor_bin=ROOT / "unbin-supervisor",
            project_dir=self.project_dir,
            state_dir=self.state_dir,
            agents_dir=agents_dir,
        )
        plist_path = mgr.install(run_at_load=False)
        self.assertTrue(plist_path.is_file())
        self.assertTrue(mgr.uninstall())
        self.assertFalse(plist_path.exists())


if __name__ == "__main__":
    unittest.main()
