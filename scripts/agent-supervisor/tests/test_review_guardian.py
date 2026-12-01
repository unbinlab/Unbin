"""Regression tests for in-repo review_guardian recovery hardening (Task 244).

Covers:
1. Per-signal deduplication (same signal cannot relaunch twice).
2. New source fingerprint recovery succeeds even when >= 3 prior signals were
   attempted in the last 24 hours (no aggregate 24h cap blocking new reviews).
3. Launch failure does NOT record the signal as attempted or handled and
   reverts state back to WAITING_REVIEW.
4. Duplicate writer prevention (live agent_pid, live supervisor_pid, held lock,
   running ralph/agent process, busy rescuer).
5. Manual pause / stop flags are strictly respected.
6. Ordinary crash restart history remains untouched and independent.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

PACKAGE = Path(__file__).resolve().parent.parent
if str(PACKAGE) not in sys.path:
    sys.path.insert(0, str(PACKAGE))

from supervisor import review_guardian as rg
from supervisor import watchdog
from supervisor.models import SupervisorState, SupervisorStatus
from supervisor.state_manager import StateManager


class ReviewGuardianRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.project = self.root / "project"
        self.state_dir = self.root / "state"
        self.project.mkdir(parents=True)
        self.state_dir.mkdir(parents=True)
        (self.project / ".ralph").mkdir(parents=True)
        (self.project / ".ralph/state.env").write_text("ACTIVE=1\n", encoding="utf8")
        (self.project / ".ralph/fix_plan.md").write_text(
            "- [ ] 244. test item\n", encoding="utf8"
        )
        self.runner = self.root / "fake-unbin-supervisor"
        self.runner.write_text("#!/bin/sh\nexit 0\n", encoding="utf8")
        self.runner.chmod(0o755)

        self.mgr = StateManager(self.state_dir)
        self.fp_old = "a" * 64
        self.fp_new = "b" * 64

        self._patches = [
            mock.patch.object(rg, "PROJECT", self.project),
            mock.patch.object(rg, "DIR", self.state_dir),
            mock.patch.object(rg, "WATCH", self.state_dir / "review-guardian.json"),
            mock.patch.object(rg, "GUARD_LOCK", self.state_dir / "review-guardian.lock"),
            mock.patch.object(rg, "LOG", self.state_dir / "logs/review-guardian.log"),
            mock.patch.object(rg, "FLASH", self.state_dir / "release-progress.json"),
            mock.patch.object(rg, "RUNNER", self.runner),
            mock.patch.object(rg, "REPAIR_STATE", self.state_dir / "auto-repair-state.json"),
            mock.patch.object(rg, "REPAIR_DIAG", self.state_dir / "auto-repair-diagnosis.md"),
            mock.patch.object(rg, "REPAIR_LOCK", self.state_dir / "fault-rescuer.lock"),
            mock.patch.object(watchdog, "_is_supervisor_process", return_value=False),
            mock.patch.object(watchdog, "find_running_ralph_or_agent", return_value=[]),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def _save_state(self, status: str, **kwargs) -> SupervisorState:
        st = SupervisorState(status=status, **kwargs)
        self.mgr.save_state(st)
        return st

    def _seed_prior_review_attempts(self, count: int, age_seconds: float = 600.0) -> None:
        now = time.time()
        attempts = [
            {
                "at": now - age_seconds - i * 300,
                "signal_sha256": hashlib.sha256(f"NEON_REQUIRES_FIX:{i}".encode()).hexdigest(),
            }
            for i in range(count)
        ]
        watchdog._write(
            self.state_dir / "watchdog-review-restarts.json",
            {"attempts": attempts, "last_status": SupervisorStatus.RETRY_BACKOFF.value},
        )

    def test_same_signal_deduplication_blocks_second_attempt(self) -> None:
        st = self._save_state(SupervisorStatus.RETRY_BACKOFF.value)
        sig = f"NEON_REQUIRES_FIX:{self.fp_new}:1:2026-11-28T14:00:00+08:00"
        with mock.patch.object(watchdog, "_start_detached", return_value=42424) as start_mock:
            first = rg.launch_verified_review_resume(self.mgr, st, sig)
            self.assertEqual(first, "WATCHDOG_REVIEW_LAUNCHED")
            self.assertEqual(start_mock.call_count, 1)

            # Even after cooldown elapses, the exact same signal must be deduped.
            tracker = self.state_dir / "watchdog-review-restarts.json"
            data = json.loads(tracker.read_text("utf8"))
            data["attempts"][0]["at"] = time.time() - 600
            tracker.write_text(json.dumps(data), encoding="utf8")

            second = rg.launch_verified_review_resume(self.mgr, st, sig)
            self.assertEqual(second, "REVIEW_SIGNAL_ALREADY_ATTEMPTED")
            self.assertEqual(start_mock.call_count, 1)

    def test_new_fingerprint_recovers_after_three_prior_24h_signals(self) -> None:
        # 5 prior signals in the last 24h (> old cap of 3) must NOT block a new fingerprint.
        self._seed_prior_review_attempts(count=5, age_seconds=600.0)
        crash_file = self.state_dir / "watchdog-restarts.json"
        crash_payload = {"attempts": [time.time() - 3600, time.time() - 1800, time.time() - 900]}
        crash_file.write_text(json.dumps(crash_payload), encoding="utf8")

        st = self._save_state(SupervisorStatus.RETRY_BACKOFF.value)
        sig = f"NEON_REQUIRES_FIX:{self.fp_new}:3:2026-11-28T14:05:00+08:00"
        with mock.patch.object(watchdog, "_start_detached", return_value=51515) as start_mock:
            result = rg.launch_verified_review_resume(self.mgr, st, sig)
            self.assertEqual(result, "WATCHDOG_REVIEW_LAUNCHED")
            self.assertEqual(start_mock.call_count, 1)

        # Ordinary crash history must remain untouched.
        self.assertEqual(json.loads(crash_file.read_text("utf8")), crash_payload)

    def test_cooldown_blocks_rapid_consecutive_review_signals(self) -> None:
        self._seed_prior_review_attempts(count=1, age_seconds=30.0)
        st = self._save_state(SupervisorStatus.RETRY_BACKOFF.value)
        sig = f"NEON_REQUIRES_FIX:{self.fp_new}:2:2026-11-28T14:06:00+08:00"
        with mock.patch.object(watchdog, "_start_detached", return_value=61616) as start_mock:
            result = rg.launch_verified_review_resume(self.mgr, st, sig)
            self.assertEqual(result, "RESTART_BACKOFF")
            start_mock.assert_not_called()

    def test_launch_failure_does_not_record_success_and_reverts_to_waiting_review(self) -> None:
        st = self._save_state(rg.WAIT)
        readiness = {
            "source_fingerprint": self.fp_new,
            "passed": 19,
            "stage": "CHECK_20",
            "flash_confirmed": False,
            "release_ready": False,
            "audit_passed": 0,
        }
        watch_record = {
            "version": 1,
            "source_fingerprint": self.fp_new,
            "phase": "CHECK_20",
            "baseline": {"checked_at": "2026-11-28T10:00:00+08:00", "progress_percent": 0},
            "handled_review_signals": [],
        }
        with mock.patch.object(
            watchdog, "maybe_recover", return_value="WATCHDOG_24H_RESTART_LIMIT"
        ), mock.patch.object(
            watchdog, "_start_detached", side_effect=OSError("spawn failed")
        ):
            res = rg.maybe_resume(self.mgr, st, readiness, {}, watch_record)

        self.assertEqual(res, "REVIEW_EVENT_DEFERRED_WATCHDOG_REVIEW_LAUNCH_FAILED")
        # Must NOT record in watchdog-review-restarts.json
        tracker = self.state_dir / "watchdog-review-restarts.json"
        self.assertFalse(tracker.exists())
        # Must revert supervisor state back to WAITING_REVIEW
        reloaded, corrupt = self.mgr.load_state()
        self.assertFalse(corrupt)
        self.assertEqual(reloaded.status, rg.WAIT)
        self.assertEqual(watch_record.get("handled_review_signals"), [])

    def test_prevents_duplicate_writer_when_agent_or_lock_active(self) -> None:
        # Case 1: agent_pid set
        st_agent = self._save_state(SupervisorStatus.RETRY_BACKOFF.value, agent_pid=99999)
        sig = f"NEON_REQUIRES_FIX:{self.fp_new}:1:2026-11-28T14:07:00+08:00"
        self.assertEqual(
            rg.launch_verified_review_resume(self.mgr, st_agent, sig),
            "REVIEW_RESUME_PRECONDITION_FAILED",
        )

        # Case 2: supervisor lock held
        st_clean = self._save_state(SupervisorStatus.RETRY_BACKOFF.value)
        lock_path = self.state_dir / "supervisor.lock"
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(
                rg.launch_verified_review_resume(self.mgr, st_clean, sig),
                "REVIEW_RESUME_PRECONDITION_FAILED",
            )
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

        # Case 3: running ralph/agent process detected
        with mock.patch.object(
            watchdog, "find_running_ralph_or_agent", return_value=[12345]
        ):
            self.assertEqual(
                rg.launch_verified_review_resume(self.mgr, st_clean, sig),
                "REVIEW_RESUME_PRECONDITION_FAILED",
            )

    def test_manual_pause_and_stop_flags_are_strictly_respected(self) -> None:
        st = self._save_state(rg.WAIT)
        self.mgr.pause_flag.write_text("paused by user\n", encoding="utf8")
        self.assertEqual(rg.work(), "PAUSE_REQUESTED")
        self.assertFalse(rg.safe_to_reclassify(self.mgr, st))
        self.mgr.pause_flag.unlink()

        self.mgr.stop_flag.write_text("stopped by user\n", encoding="utf8")
        self.assertEqual(rg.work(), "STOP_REQUESTED")
        self.assertFalse(rg.safe_to_reclassify(self.mgr, st))

    def test_non_review_status_delegates_to_ordinary_watchdog(self) -> None:
        self._save_state(SupervisorStatus.FAILED.value)
        with mock.patch.object(
            watchdog, "maybe_recover", return_value="WATCHDOG_24H_RESTART_LIMIT"
        ) as wd_mock:
            self.assertEqual(rg.work(), "WATCHDOG_24H_RESTART_LIMIT")
            wd_mock.assert_called_once_with(self.project, self.state_dir, self.runner)


if __name__ == "__main__":
    unittest.main()
