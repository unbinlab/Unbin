"""Lifecycle fault injection; does not start or attach to any process."""
import importlib.util
import pathlib
import sys
import types
import unittest
from unittest.mock import Mock

fake_frida = types.ModuleType('frida')
fake_frida.InvalidOperationError = type('InvalidOperationError', (Exception,), {})
fake_frida.ProcessNotFoundError = type('ProcessNotFoundError', (Exception,), {})
sys.modules['frida'] = fake_frida
spec = importlib.util.spec_from_file_location('collect_blocks', pathlib.Path(__file__).with_name('collect_blocks.py'))
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


class CleanupTests(unittest.TestCase):
    def test_detach_failure_still_attempts_to_kill_target(self):
        device = Mock()
        session = Mock()
        session.detach.side_effect = RuntimeError('lost transport')
        with self.assertRaisesRegex(RuntimeError, 'lost transport'):
            worker.cleanup(device, session, 123)
        device.kill.assert_called_once_with(123)

    def test_already_exited_target_is_not_a_cleanup_failure(self):
        device = Mock()
        device.kill.side_effect = fake_frida.ProcessNotFoundError()
        worker.cleanup(device, None, 123)
        device.kill.assert_called_once_with(123)


if __name__ == '__main__':
    unittest.main()
