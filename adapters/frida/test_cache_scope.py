#!/usr/bin/env python3
"""Tests Frida cache isolation without importing Frida or executing a target."""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import uuid


HELPER_DIR = pathlib.Path(__file__).resolve().parent


class FridaCacheScopeTests(unittest.TestCase):
    def run_scope_probe(self, home, xdg):
        env = dict(os.environ, HOME=str(home), XDG_CACHE_HOME=str(xdg),
                   PYTHONPATH=str(HELPER_DIR))
        completed = subprocess.run(
            [sys.executable, "-c",
             "import json, os; from frida_cache_scope import prepare_frida_cache; "
             "p=prepare_frida_cache(); print(json.dumps({'path':str(p), 'mode':oct(p.stat().st_mode & 0o777), 'xdg':os.environ['XDG_CACHE_HOME']}))"],
            check=True, capture_output=True, text=True, env=env, timeout=10)
        return json.loads(completed.stdout)

    def test_arbitrary_user_cache_is_replaced_and_temporary_root_removed(self):
        with tempfile.TemporaryDirectory(prefix="unbin-cache-test-") as folder:
            home = pathlib.Path(folder) / "home"
            user_cache = home / ".cache"
            user_cache.mkdir(parents=True)
            sentinel = user_cache / "keep.txt"
            sentinel.write_text("existing user data")
            result = self.run_scope_probe(home, user_cache)
            cache_root = pathlib.Path(result["path"])
            self.assertNotEqual(cache_root, user_cache)
            self.assertTrue(cache_root.name.startswith("unbin-frida-cache-"))
            self.assertEqual(result["mode"], "0o700")
            self.assertEqual(result["xdg"], str(cache_root))
            self.assertFalse(cache_root.exists(), "owned cache should be removed at process exit")
            self.assertEqual(sentinel.read_text(), "existing user data",
                             "the user's shared cache must remain untouched")

    def test_app_owned_private_root_is_reused_without_being_removed(self):
        root = pathlib.Path(tempfile.gettempdir()) / f"unbin-frida-cache-{uuid.uuid4()}"
        try:
            root.mkdir(mode=0o700)
            os.chmod(root, 0o700)
            result = self.run_scope_probe(pathlib.Path(tempfile.gettempdir()) / "unused-home", root)
            self.assertEqual(pathlib.Path(result["path"]), root.resolve())
            self.assertTrue(root.is_dir(), "the Swift coordinator owns this cache lifetime")
        finally:
            root.rmdir()

    def test_all_frida_entrypoints_prepare_cache_before_import(self):
        repository = HELPER_DIR.parents[1]
        entrypoints = [
            repository / "adapters/frida/collect_blocks.py",
            repository / "adapters/frida/collect_native_dependencies.py",
            repository / "benchmarks/frida/benchmark_callout_overhead.py",
            repository / "benchmarks/frida/benchmark_event_queue_vs_cmodule.py",
            repository / "benchmarks/frida/benchmark_inline_coverage.py",
            repository / "benchmarks/frida/controlled_stalker.py",
        ]
        for path in entrypoints:
            source = path.read_text()
            self.assertLess(source.index("prepare_frida_cache()"), source.index("import frida"),
                            f"{path} must scope its cache before importing Frida")
        build_script = (repository / "scripts/build-app.sh").read_text()
        self.assertIn("frida_cache_scope.py", build_script,
                      "the packaged app must include the worker cache-scope helper")


if __name__ == "__main__":
    unittest.main()
