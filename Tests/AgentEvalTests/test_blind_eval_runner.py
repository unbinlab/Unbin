import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import blind_eval_runner as runner_mod  # noqa: E402


class BlindEvalRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.suite_dir = REPO_ROOT / "benchmarks" / "blind-suite"

    def test_runner_never_references_sealed_ground_truth(self) -> None:
        src = (REPO_ROOT / "scripts" / "blind_eval_runner.py").read_text(encoding="utf-8")
        self.assertNotIn("answers.sealed.json", src)

    def test_machine_only_marks_missing_artifacts_honestly_and_never_mocks(self) -> None:
        fake_cli = REPO_ROOT / "scripts" / "blind_eval_runner.py"  # only used via mocked _invoke_cli_json
        empty_cellar = Path(tempfile.mkdtemp(prefix="empty_cellar_"))
        empty_cache = Path(tempfile.mkdtemp(prefix="empty_cache_"))
        try:
            def fake_invoke(cli_bin, subcommand, extra_args, timeout_seconds=30):
                binary_arg = extra_args[1]
                if "truncated_macho" in binary_arg:
                    return {
                        "returncode": 1,
                        "wall_time_ms": 4.2,
                        "cpu_seconds": 0.01,
                        "peak_rss_mb": 12.0,
                        "parsed": {"error": "truncated"},
                        "stdout": "",
                        "stderr": "truncated Mach-O",
                    }
                return {
                    "returncode": 0,
                    "wall_time_ms": 6.5,
                    "cpu_seconds": 0.02,
                    "peak_rss_mb": 14.5,
                    "parsed": {
                        "sha256": "a" * 64,
                        "format": "Mach-O",
                        "architectures": ["arm64"],
                        "encrypted": "encrypted_cryptid1" in binary_arg,
                    },
                    "stdout": "{}",
                    "stderr": "",
                }

            with mock.patch.object(runner_mod, "_invoke_cli_json", side_effect=fake_invoke):
                report = runner_mod.run_machine_only(
                    suite_dir=self.suite_dir,
                    cli_bin=fake_cli,
                    cellar_root=empty_cellar,
                    cache_root=empty_cache,
                    include_negative_fixtures=True,
                )

            self.assertFalse(report["is_mock"])
            self.assertEqual(report["provider_kind"], "deterministic_local")
            self.assertEqual(report["total_tasks"], 60)
            self.assertEqual(report["evaluated_tasks"], 4)  # 4 negative tasks (2 corrupt + 2 cryptid1)
            self.assertEqual(report["skipped_missing_artifact_tasks"], 56)
            self.assertEqual(report["coverage_status"], "PARTIAL_LOCAL_ARTIFACT_COVERAGE")
            self.assertEqual(report["abstained_count"], 4)
            skipped_rows = [r for r in report["results"] if r["status"] == "skipped_missing_artifact"]
            self.assertEqual(len(skipped_rows), 56)
            self.assertTrue(all(r["is_mock"] is False for r in report["results"]))
        finally:
            empty_cellar.rmdir()
            empty_cache.rmdir()

    def test_real_shaped_truncated_macho_abstains_and_wrong_arch_homebrew_skips(self) -> None:
        fake_cli = REPO_ROOT / "scripts" / "blind_eval_runner.py"
        with tempfile.TemporaryDirectory(prefix="blind_eval_arch_") as tmp:
            tmp_path = Path(tmp)
            cellar = tmp_path / "Cellar"
            lua_bin = cellar / "lua" / "5.5.1" / "bin" / "lua"
            lua_bin.parent.mkdir(parents=True)
            # Minimal arm64 Mach-O header (cputype=0x0100000C) masquerading under x86_64 target oss-lua-5.4.7-x64
            lua_bin.write_bytes(b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01" + b"\x00" * 24)
            cache = tmp_path / "cache"
            cache.mkdir()

            def fake_invoke_real_shape(cli_bin, subcommand, extra_args, timeout_seconds=30):
                binary_arg = extra_args[1]
                if "truncated_macho" in binary_arg:
                    return {
                        "returncode": 0,
                        "wall_time_ms": 12.0,
                        "cpu_seconds": 0.01,
                        "peak_rss_mb": 14.0,
                        "parsed": {
                            "sha256": "b" * 64,
                            "format": "Mach-O",
                            "architectures": ["arm64"],
                            "loadCommands": ["?(0x00000000)"],
                            "symbols": [],
                            "dependencies": [],
                            "warnings": ["Mach-O load commands truncated or corrupt (ncmds=1, sizeofcmds=72, fileBytes=32)."],
                        },
                        "stdout": "{}",
                        "stderr": "",
                    }
                return {
                    "returncode": 0,
                    "wall_time_ms": 8.0,
                    "cpu_seconds": 0.01,
                    "peak_rss_mb": 14.0,
                    "parsed": {
                        "sha256": "c" * 64,
                        "format": "Mach-O",
                        "architectures": ["arm64"],
                        "encrypted": "encrypted_cryptid1" in binary_arg,
                    },
                    "stdout": "{}",
                    "stderr": "",
                }

            with mock.patch.object(runner_mod, "_invoke_cli_json", side_effect=fake_invoke_real_shape):
                report = runner_mod.run_machine_only(
                    suite_dir=self.suite_dir,
                    cli_bin=fake_cli,
                    cellar_root=cellar,
                    cache_root=cache,
                    include_negative_fixtures=True,
                )

            self.assertEqual(report["abstained_count"], 4)
            by_id = {r["task_id"]: r for r in report["results"]}
            self.assertTrue(by_id["BLIND-033"]["abstained"])
            self.assertTrue(by_id["BLIND-035"]["abstained"])
            self.assertEqual(by_id["BLIND-044"]["status"], "skipped_missing_artifact")

    def test_unbin_agent_blocks_when_remote_gate_blocked_or_unauthorized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "status.json"
            out_md = Path(tmp) / "status.md"
            rc, report = runner_mod.run_remote_track_gate_checked(
                suite_dir=self.suite_dir,
                authorize_remote_eval=False,
                output_json=out_json,
                output_md=out_md,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(report["runner_status"], "BLOCKED_REMOTE_MODEL_GATE")
            self.assertEqual(report["overall_verdict"], "BLOCKED_REMOTE_MODEL_GATE")
            self.assertFalse(report["tracks"]["unbin_agent"]["mock_substituted"])

            # Even with --authorize-remote-eval, if remote-model-inference is CHECK_BLOCKED, fail closed!
            rc_auth, report_auth = runner_mod.run_remote_track_gate_checked(
                suite_dir=self.suite_dir,
                authorize_remote_eval=True,
                output_json=out_json,
                output_md=out_md,
            )
            self.assertEqual(rc_auth, 3)
            self.assertEqual(report_auth["runner_status"], "BLOCKED_REMOTE_MODEL_GATE")

    def test_variant_and_multiformat_artifact_resolution_and_package_format_routing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="blind_multifmt_") as tmp:
            tmp_path = Path(tmp)
            blind_cache = tmp_path / "blind-suite-cache"
            # 1. Distinct build variants for cJSON
            v0 = blind_cache / "oss-cjson-1.7.18" / "arm64_O0_symbols" / "libcjson_O0.dylib"
            v2 = blind_cache / "oss-cjson-1.7.18" / "arm64_O2_stripped" / "libcjson_O2.dylib"
            v0.parent.mkdir(parents=True)
            v2.parent.mkdir(parents=True)
            arm64_hdr = b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01" + b"\x00" * 24
            v0.write_bytes(arm64_hdr)
            v2.write_bytes(arm64_hdr)

            # 2. PE, ELF, ASAR, APK, JAR, .NET artifacts
            pe_path = blind_cache / "oss-putty-0.81-pe" / "pe_x64_release" / "putty.exe"
            pe_path.parent.mkdir(parents=True)
            pe_bytes = bytearray(256)
            pe_bytes[0:2] = b"MZ"
            pe_bytes[60:64] = (128).to_bytes(4, "little")
            pe_bytes[128:132] = b"PE\x00\x00"
            pe_path.write_bytes(bytes(pe_bytes))

            elf_path = blind_cache / "oss-busybox-1.36.1-elf" / "elf_x86_64_stripped" / "busybox"
            elf_path.parent.mkdir(parents=True)
            elf_bytes = bytearray(64)
            elf_bytes[0:4] = b"\x7fELF"
            elf_bytes[5] = 1  # little-endian
            elf_bytes[18:20] = (0x3E).to_bytes(2, "little")  # x86_64
            elf_path.write_bytes(bytes(elf_bytes))

            asar_path = blind_cache / "oss-electron-quick-start-main" / "asar_packaged_minified" / "app.asar"
            asar_path.parent.mkdir(parents=True)
            asar_path.write_bytes(b"\x04\x00\x00\x00" + b"\x00" * 28)

            apk_path = blind_cache / "oss-newpipe-0.27.2" / "release_r8_minified_dex" / "NewPipe.apk"
            apk_path.parent.mkdir(parents=True)
            apk_path.write_bytes(b"PK\x03\x04")

            jar_path = blind_cache / "oss-gson-2.11.0-jar" / "jvm_bytecode_jar" / "gson.jar"
            jar_path.parent.mkdir(parents=True)
            jar_path.write_bytes(b"PK\x03\x04")

            dotnet_path = blind_cache / "oss-serilog-4.1.0" / "net8_cil_release" / "Serilog.dll"
            dotnet_path.parent.mkdir(parents=True)
            dotnet_path.write_bytes(bytes(pe_bytes))

            manifest = json.loads((self.suite_dir / "corpus_manifest.json").read_text(encoding="utf-8"))
            resolved = runner_mod.resolve_variant_artifacts(
                manifest,
                cellar_root=tmp_path / "empty_cellar",
                cache_root=tmp_path / "empty_cache",
                blind_cache_root=blind_cache,
                negative_dir=None,
            )
            self.assertEqual(resolved[("oss-cjson-1.7.18", "arm64_O0_symbols")], v0.resolve())
            self.assertEqual(resolved[("oss-cjson-1.7.18", "arm64_O2_stripped")], v2.resolve())
            self.assertEqual(resolved[("oss-putty-0.81-pe", "pe_x64_release")], pe_path.resolve())
            self.assertEqual(resolved[("oss-busybox-1.36.1-elf", "elf_x86_64_stripped")], elf_path.resolve())
            self.assertEqual(resolved[("oss-electron-quick-start-main", "asar_packaged_minified")], asar_path.resolve())
            self.assertEqual(resolved[("oss-newpipe-0.27.2", "release_r8_minified_dex")], apk_path.resolve())
            self.assertEqual(resolved[("oss-gson-2.11.0-jar", "jvm_bytecode_jar")], jar_path.resolve())
            self.assertEqual(resolved[("oss-serilog-4.1.0", "net8_cil_release")], dotnet_path.resolve())

            called_subcommands: list[str] = []

            def fake_invoke(cli_bin, subcommand, extra_args, timeout_seconds=30):
                called_subcommands.append(subcommand)
                if subcommand == "package-format":
                    return {
                        "returncode": 0,
                        "wall_time_ms": 5.0,
                        "cpu_seconds": 0.01,
                        "peak_rss_mb": 11.0,
                        "parsed": {"format": "PE/COFF", "machine": "x86_64", "subsystem": "WINDOWS_GUI", "hasASLR": True},
                        "stdout": "{}",
                        "stderr": "",
                    }
                return {
                    "returncode": 0,
                    "wall_time_ms": 3.0,
                    "cpu_seconds": 0.01,
                    "peak_rss_mb": 10.0,
                    "parsed": {"sha256": "d" * 64, "format": "PE/COFF"},
                    "stdout": "{}",
                    "stderr": "",
                }

            with mock.patch.object(runner_mod, "_invoke_cli_json", side_effect=fake_invoke):
                rep = runner_mod.run_machine_only(
                    suite_dir=self.suite_dir,
                    cli_bin=REPO_ROOT / "scripts" / "blind_eval_runner.py",
                    cellar_root=tmp_path / "empty_cellar",
                    cache_root=tmp_path / "empty_cache",
                    blind_cache_root=blind_cache,
                    include_negative_fixtures=False,
                    task_ids=["BLIND-046"],
                )
            self.assertEqual(called_subcommands, ["static-facts", "package-format"])
            self.assertEqual(rep["evaluated_tasks"], 1)
            row = rep["results"][0]
            self.assertIn("subsystem=WINDOWS_GUI", row["claimed_facts"])
            self.assertIn("package_format:putty.exe", row["citations"])

    def test_remote_track_execution_payload_shape_when_scoped_gate_passes(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import agent_tri_track_eval as tri  # noqa: E402

        with tempfile.TemporaryDirectory(prefix="blind_remote_exec_") as tmp:
            tmp_path = Path(tmp)
            out_json = tmp_path / "agent.json"
            out_md = tmp_path / "agent.md"
            fake_cli = tmp_path / "RevoReverse"
            fake_cli.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_cli.chmod(0o755)

            gate_ok = {"gate_action": "oss-cloud-blind-eval", "passed": True, "status": "CHECK_PASSED", "exit_code": 0, "output": "ok"}

            def fake_subproc(cmd, **kwargs):
                if "agent" in cmd and "run-task" in cmd:
                    payload = {
                        "schema_version": "unbin.agent-cli.v1",
                        "status": "completed",
                        "final_answer": "cJSON_ParseWithOpts enforces CJSON_NESTING_LIMIT",
                        "abstained": False,
                        "citations": ["cJSON_ParseWithOpts"],
                        "tool_calls_total": 2,
                        "tool_calls_succeeded": 2,
                        "recovered": True,
                        "tokens_used": 950,
                        "elapsed_seconds": 1.25,
                        "peak_rss_mb": 45.2,
                        "failure_reason": None,
                        "provenance_counts": {"real_external_cli": 2},
                    }
                    return mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(tri, "check_remote_model_gate", return_value=gate_ok), \
                 mock.patch.object(runner_mod.subprocess, "run", side_effect=fake_subproc):
                rc, sub = runner_mod.run_remote_track_gate_checked(
                    suite_dir=self.suite_dir,
                    authorize_remote_eval=True,
                    output_json=out_json,
                    output_md=out_md,
                    gate_action="oss-cloud-blind-eval",
                    track_mode="unbin_agent",
                    cli_bin=fake_cli,
                    cellar_root=tmp_path / "empty_cellar",
                    cache_root=tmp_path / "empty_cache",
                    blind_cache_root=None,
                    include_negative_fixtures=True,
                    task_ids=["BLIND-033"],
                    execute_when_ready=True,
                )
            self.assertEqual(rc, 0)
            self.assertFalse(sub["is_mock"])
            self.assertEqual(sub["provider_kind"], "codex_cli")
            self.assertEqual(sub["evaluated_tasks"], 1)
            self.assertEqual(sub["results"][0]["tokens_used"], 950)
            self.assertEqual(sub["results"][0]["tool_calls_succeeded"], 2)

    def test_ghidra_dir_variant_resolution_and_subprocess_timeout_resilience(self) -> None:
        with tempfile.TemporaryDirectory(prefix="blind_ghidra_timeout_") as tmp:
            tmp_path = Path(tmp)
            ghidra_dir = tmp_path / "ghidra"
            ghidra_dir.mkdir(parents=True)

            # Fallback <target_id>.json
            fallback = ghidra_dir / "oss-cjson-1.7.18.json"
            fallback.write_text("{}", encoding="utf-8")
            # Variant-specific __, ., and / paths
            under_var = ghidra_dir / "oss-cjson-1.7.18__arm64_O0_symbols.json"
            under_var.write_text("{}", encoding="utf-8")
            dot_var = ghidra_dir / "oss-cjson-1.7.18.arm64_O0_symbols.json"
            dot_var.write_text("{}", encoding="utf-8")
            subdir_var = ghidra_dir / "oss-cjson-1.7.18" / "arm64_O0_symbols.json"
            subdir_var.parent.mkdir(parents=True)
            subdir_var.write_text("{}", encoding="utf-8")

            self.assertEqual(
                runner_mod.resolve_ghidra_json(ghidra_dir, "oss-cjson-1.7.18", "arm64_O0_symbols"),
                subdir_var,
            )
            subdir_var.unlink()
            self.assertEqual(
                runner_mod.resolve_ghidra_json(ghidra_dir, "oss-cjson-1.7.18", "arm64_O0_symbols"),
                dot_var,
            )
            dot_var.unlink()
            self.assertEqual(
                runner_mod.resolve_ghidra_json(ghidra_dir, "oss-cjson-1.7.18", "arm64_O0_symbols"),
                under_var,
            )
            self.assertEqual(
                runner_mod.resolve_ghidra_json(ghidra_dir, "oss-cjson-1.7.18", "arm64_O2_stripped"),
                fallback,
            )

            art = tmp_path / "libcjson.dylib"
            art.write_bytes(b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01" + b"\x00" * 24)
            fake_cli = tmp_path / "RevoReverse"
            fake_cli.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_cli.chmod(0o755)
            sample_task = {
                "task_id": "BLIND-005",
                "target_id": "oss-cjson-1.7.18",
                "build_variant": "arm64_O0_symbols",
                "category": "arm64_c",
                "task_type": "behavior",
                "prompt": "Find depth limit.",
            }

            with mock.patch.object(
                runner_mod.subprocess,
                "run",
                side_effect=runner_mod.subprocess.TimeoutExpired(cmd=["codex"], timeout=10),
            ):
                agent_row = runner_mod._run_unbin_agent_single_task(
                    sample_task,
                    art,
                    cli_bin=fake_cli,
                    ghidra_dir=ghidra_dir,
                    model="default",
                    max_turns=4,
                    timeout_seconds=10,
                    checkpoint_dir=None,
                )
                self.assertEqual(agent_row["status"], "evaluated")
                self.assertTrue(agent_row["abstained"])
                self.assertEqual(agent_row["failure_reason"], "subprocess_timeout_expired")

                base_row = runner_mod._run_codex_baseline_single_task(
                    sample_task,
                    art,
                    codex_bin="codex",
                    model="default",
                    timeout_seconds=10,
                )
                self.assertEqual(base_row["status"], "evaluated")
                self.assertTrue(base_row["abstained"])
                self.assertEqual(base_row["failure_reason"], "subprocess_timeout_expired")


if __name__ == "__main__":
    unittest.main()
