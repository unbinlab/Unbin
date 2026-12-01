import os
import signal
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "adapters" / "frida"))
import frida_process_guard as guard


class FridaProcessGuardTests(unittest.TestCase):
    def setUp(self):
        self.identity = guard.SpawnedProcessIdentity(4242, "/tmp/owned-fixture", 1700000000, 123456)

    def snapshot(self, **changes):
        values = {
            "pid": self.identity.pid,
            "executable_path": self.identity.executable_path,
            "start_seconds": self.identity.start_seconds,
            "start_microseconds": self.identity.start_microseconds,
            "status": 2,
        }
        values.update(changes)
        return guard.ProcessSnapshot(**values)

    def test_real_libproc_snapshot_identifies_this_process(self):
        snapshot = guard.read_process_snapshot(os.getpid())
        self.assertIsNotNone(snapshot)
        self.assertEqual(snapshot.pid, os.getpid())
        self.assertTrue(os.path.isabs(snapshot.executable_path))
        self.assertGreater(snapshot.start_seconds, 0)

    def test_capture_rejects_a_pid_running_another_binary(self):
        with tempfile.NamedTemporaryFile() as executable:
            wrong = self.snapshot(executable_path="/usr/bin/other")
            with self.assertRaises(guard.ProcessGuardError):
                guard.capture_spawned_process(4242, executable.name, _reader=lambda _pid: wrong)

    def test_capture_records_path_and_kernel_start_time(self):
        with tempfile.NamedTemporaryFile() as executable:
            expected = os.path.realpath(executable.name)
            owned = self.snapshot(executable_path=expected)
            identity = guard.capture_spawned_process(4242, executable.name, _reader=lambda _pid: owned)
        self.assertEqual(identity.pid, 4242)
        self.assertEqual(identity.executable_path, expected)
        self.assertEqual(identity.start_seconds, self.identity.start_seconds)
        self.assertEqual(identity.start_microseconds, self.identity.start_microseconds)

    def test_recycled_pid_is_never_signaled(self):
        signals = []
        result = guard.terminate_spawned_process(
            self.identity,
            _reader=lambda _pid: self.snapshot(start_microseconds=654321),
            _send_signal=lambda pid, value: signals.append((pid, value)),
        )
        self.assertFalse(result)
        self.assertEqual(signals, [])

    def test_exact_spawned_process_is_force_terminated(self):
        current = [self.snapshot()]
        signals = []

        def send(pid, value):
            signals.append((pid, value))
            current[0] = None

        result = guard.terminate_spawned_process(
            self.identity,
            timeout=0.1,
            _reader=lambda _pid: current[0],
            _send_signal=send,
        )
        self.assertTrue(result)
        self.assertEqual(signals, [(4242, signal.SIGKILL)])

    def test_failed_kill_reports_bounded_cleanup_failure(self):
        current = self.snapshot()
        now = [0.0]
        signals = []

        def fake_sleep(duration):
            now[0] += duration

        with self.assertRaises(guard.ProcessTerminationError):
            guard.terminate_spawned_process(
                self.identity,
                timeout=0.1,
                poll_interval=0.05,
                _reader=lambda _pid: current,
                _send_signal=lambda pid, value: signals.append((pid, value)),
                _clock=lambda: now[0],
                _sleep=fake_sleep,
            )
        self.assertEqual(signals, [(4242, signal.SIGKILL)])


if __name__ == "__main__":
    unittest.main()
