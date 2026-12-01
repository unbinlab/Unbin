#!/usr/bin/env python3
"""Fail-closed, scoped preflight for Revo Reverse agent side effects.

This helper does not grant user authorization. It only checks whether the latest
recorded self-check allows an action. Unknown action names are CHECK_BLOCKED.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
STATE_PATH = ROOT / "docs" / "self-check-gates.json"
SOURCE_PATHS = (
    "Package.swift", "Package.resolved", "RevoReverse.xcodeproj",
    "Sources", "Tests", "adapters", "skills", "scripts", "apps", "Resources",
    # Release-facing docs must invalidate source-bound approval if they
    # change: users rely on install, scope, license and privacy claims.
    # Never include the *mutable* 20-item status matrix here: statuses
    # are updated after Flash 100%, otherwise the mandated gate order
    # would create a circular fingerprint dependency.
    "README.md", "LICENSE", "LICENSE.md", "NOTICE",
    "docs/ReleaseScopeAndBoundaries.md",
    "docs/AutomatedReleaseCandidateSpec.md",
    "docs/Install.md", "docs/AIProviders.md",
    "docs/DependencyLicenses.md", "docs/ThirdPartyNotices.md",
    "docs/ProjectLicenseOptions.md",
)
STATUSES = {"CHECK_PASSED", "CHECK_FAILED", "CHECK_BLOCKED"}
EXIT_FAILED = 2
EXIT_BLOCKED = 3
EXIT_INVALID = 4


class GateFileError(Exception):
    pass


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def source_fingerprint() -> str:
    """Hash the code, tests, adapters, skills, and build inputs covered by recorded checks."""
    digest = hashlib.sha256()
    files: dict[str, Path] = {}
    for relative in SOURCE_PATHS:
        path = ROOT / relative
        if not path.exists():
            continue
        if path.is_symlink():
            raise GateFileError(f"源码快照路径是符号链接：{relative}")
        if path.is_file():
            files[path.relative_to(ROOT).as_posix()] = path
            continue
        if not path.is_dir():
            raise GateFileError(f"源码快照路径不是普通文件或目录：{relative}")
        for current, directory_names, file_names in os.walk(path, topdown=True, followlinks=False):
            current_path = Path(current)
            directory_names[:] = [name for name in directory_names if name != "__pycache__"]
            for name in list(directory_names):
                child = current_path / name
                if child.is_symlink():
                    raise GateFileError(f"源码快照包含符号链接目录：{child.relative_to(ROOT)}")
            directory_names.sort()
            for name in sorted(file_names):
                if name.endswith(".pyc") or name == ".DS_Store":
                    continue
                child = current_path / name
                if child.is_symlink():
                    raise GateFileError(f"源码快照包含符号链接文件：{child.relative_to(ROOT)}")
                if not child.is_file():
                    raise GateFileError(f"源码快照包含非普通文件：{child.relative_to(ROOT)}")
                files[child.relative_to(ROOT).as_posix()] = child
    if not files:
        raise GateFileError("找不到可绑定自检结果的源码或构建输入。")
    for relative, path in sorted(files.items()):
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        try:
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
        except OSError as exc:
            raise GateFileError(f"无法读取源码快照文件 {relative}：{exc}") from exc
        digest.update(b"\0")
    return digest.hexdigest()


def load_state() -> dict[str, Any]:
    try:
        state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GateFileError(f"无法读取门禁状态；按 CHECK_BLOCKED 处理：{exc}") from exc
    if not isinstance(state, dict) or state.get("schema_version") != 1:
        raise GateFileError("门禁文件版本或结构无效；按 CHECK_BLOCKED 处理。")
    if state.get("authorization_never_granted_by_gate") is not True:
        raise GateFileError("授权边界标记缺失；按 CHECK_BLOCKED 处理。")
    if not isinstance(state.get("safe_independent_actions"), list) or not isinstance(state.get("gates"), list):
        raise GateFileError("门禁清单字段无效；按 CHECK_BLOCKED 处理。")
    result_actions = state.get("result_recording_required_actions", [])
    if not isinstance(result_actions, list) or not all(isinstance(item, str) and item for item in result_actions):
        raise GateFileError("必须记录结果的动作清单无效；按 CHECK_BLOCKED 处理。")
    recorded_checks = state.get("recorded_checks", {})
    if not isinstance(recorded_checks, dict):
        raise GateFileError("登记检查定义无效；按 CHECK_BLOCKED 处理。")
    for gate_id, definition in recorded_checks.items():
        if not isinstance(gate_id, str) or not gate_id or not isinstance(definition, dict):
            raise GateFileError("登记检查 ID 或定义无效；按 CHECK_BLOCKED 处理。")
        if definition.get("action") not in result_actions:
            raise GateFileError(f"登记检查 {gate_id} 的动作没有要求持久化结果；按 CHECK_BLOCKED 处理。")
        if not isinstance(definition.get("scope"), str) or not definition["scope"].strip():
            raise GateFileError(f"登记检查 {gate_id} 缺少固定作用范围；按 CHECK_BLOCKED 处理。")
        if not isinstance(definition.get("blocks"), list) or not definition["blocks"] or not all(
            isinstance(item, str) and item for item in definition["blocks"]
        ):
            raise GateFileError(f"登记检查 {gate_id} 缺少固定阻断动作；按 CHECK_BLOCKED 处理。")
        commands = definition.get("commands")
        if not isinstance(commands, list) or not commands or not all(
            isinstance(command, list) and command and all(isinstance(part, str) and part for part in command)
            for command in commands
        ):
            raise GateFileError(f"登记检查 {gate_id} 缺少精确命令；按 CHECK_BLOCKED 处理。")
    seen: set[str] = set()
    for gate in state["gates"]:
        if not isinstance(gate, dict):
            raise GateFileError("门禁记录结构无效；按 CHECK_BLOCKED 处理。")
        gate_id = gate.get("id")
        if not isinstance(gate_id, str) or not gate_id or gate_id in seen:
            raise GateFileError("门禁 ID 为空或重复；按 CHECK_BLOCKED 处理。")
        seen.add(gate_id)
        if gate.get("status") not in STATUSES:
            raise GateFileError(f"门禁 {gate_id} 状态无效；按 CHECK_BLOCKED 处理。")
        if not isinstance(gate.get("scope"), str) or not gate["scope"].strip():
            raise GateFileError(f"门禁 {gate_id} 缺少作用范围；按 CHECK_BLOCKED 处理。")
        if not isinstance(gate.get("reason"), str) or not gate["reason"].strip():
            raise GateFileError(f"门禁 {gate_id} 缺少原因；按 CHECK_BLOCKED 处理。")
        if not isinstance(gate.get("blocks"), list) or not all(isinstance(item, str) for item in gate["blocks"]):
            raise GateFileError(f"门禁 {gate_id} 的阻断动作无效；按 CHECK_BLOCKED 处理。")
        if gate["status"] in {"CHECK_FAILED", "CHECK_BLOCKED"} and not gate["blocks"]:
            raise GateFileError(f"门禁 {gate_id} 失败/阻断但没有关联被阻断动作；按 CHECK_BLOCKED 处理。")
        if not isinstance(gate.get("evidence", []), list):
            raise GateFileError(f"门禁 {gate_id} 的证据清单无效；按 CHECK_BLOCKED 处理。")
        for fingerprint_key in ("source_fingerprint", "source_fingerprint_after"):
            fingerprint = gate.get(fingerprint_key)
            if fingerprint is not None and (
                not isinstance(fingerprint, str) or len(fingerprint) != 64
                or any(character not in "0123456789abcdef" for character in fingerprint)
            ):
                raise GateFileError(f"门禁 {gate_id} 的源码指纹无效；按 CHECK_BLOCKED 处理。")
        if gate["status"] == "CHECK_PASSED" and not gate.get("evidence"):
            raise GateFileError(f"门禁 {gate_id} 没有通过证据；按 CHECK_BLOCKED 处理。")
        if gate["status"] == "CHECK_FAILED" and not gate.get("evidence"):
            raise GateFileError(f"门禁 {gate_id} 缺少失败证据；按 CHECK_BLOCKED 处理。")
    return state


def save_state(state: dict[str, Any]) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".self-check-gates.", suffix=".tmp", dir=STATE_PATH.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, STATE_PATH)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def verify_evidence(state: dict[str, Any]) -> list[tuple[dict[str, Any], str]]:
    mismatches: list[tuple[dict[str, Any], str]] = []
    for gate in state["gates"]:
        for item in gate.get("evidence", []):
            if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not isinstance(item.get("sha256"), str):
                mismatches.append((gate, "证据记录格式无效"))
                break
            evidence_path = Path(item["path"])
            if not evidence_path.is_absolute():
                evidence_path = ROOT / evidence_path
            try:
                hasher = hashlib.sha256()
                with evidence_path.open("rb") as handle:
                    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                        hasher.update(chunk)
                digest = hasher.hexdigest()
            except OSError as exc:
                mismatches.append((gate, f"证据不可读：{item['path']} ({exc})"))
                break
            if digest != item["sha256"]:
                mismatches.append((gate, f"证据哈希不一致：{item['path']}"))
                break
    return mismatches


def verify_source_fingerprints(state: dict[str, Any]) -> list[tuple[dict[str, Any], str]]:
    passed = [gate for gate in state["gates"] if gate["status"] == "CHECK_PASSED"]
    if not passed:
        return []
    try:
        current = source_fingerprint()
    except GateFileError as exc:
        return [(gate, f"无法核实当前源码快照：{exc}") for gate in passed]
    mismatches: list[tuple[dict[str, Any], str]] = []
    for gate in passed:
        before = gate.get("source_fingerprint")
        after = gate.get("source_fingerprint_after")
        if not before or not after:
            mismatches.append((gate, "历史通过记录没有源码指纹；必须用登记的检查命令重新验证"))
        elif before != after:
            mismatches.append((gate, "被测源码在检查期间发生变化；检查结果不能放行依赖操作"))
        elif before != current:
            mismatches.append((gate, "源码快照已改变；旧的 CHECK_PASSED 不再适用于当前代码"))
    return mismatches


def check_actions(actions: list[str]) -> int:
    try:
        state = load_state()
    except GateFileError as exc:
        print(f"CHECK_BLOCKED: {exc}")
        return EXIT_BLOCKED

    mismatches = verify_evidence(state)
    source_mismatches = verify_source_fingerprints(state)
    if mismatches or source_mismatches:
        for gate, reason in mismatches:
            gate["status"] = "CHECK_FAILED"
            gate["checked_at"] = now_iso()
            gate["reason"] = f"{gate['reason']} 自检纠偏：{reason}；相关操作已冻结。"
        for gate, reason in source_mismatches:
            if gate["status"] == "CHECK_PASSED":
                gate["status"] = "CHECK_BLOCKED"
                gate["checked_at"] = now_iso()
                gate["reason"] = f"{gate['reason']} 自检纠偏：{reason}；相关操作已冻结。"
        try:
            save_state(state)
        except OSError as exc:
            print(f"CHECK_FAILED: 证据不一致，且无法持久化冻结状态：{exc}")
            return EXIT_FAILED

    safe_actions = set(state["safe_independent_actions"])
    # A registered check action is checkable, but run_gated_command still refuses
    # to launch it without its exact --record-gate definition and argv. This lets
    # a narrowly scoped corrective check revalidate the gate that currently
    # blocks the risky operation, without granting that operation itself.
    registered_check_actions = {
        definition["action"] for definition in state.get("recorded_checks", {}).values()
    }
    result_status = "CHECK_PASSED"
    messages: list[str] = []
    for action in actions:
        matches = [gate for gate in state["gates"] if action in gate["blocks"]]
        if matches:
            statuses = {gate["status"] for gate in matches}
            if "CHECK_FAILED" in statuses:
                result_status = "CHECK_FAILED"
            elif "CHECK_BLOCKED" in statuses and result_status != "CHECK_FAILED":
                result_status = "CHECK_BLOCKED"
            for gate in matches:
                if gate["status"] != "CHECK_PASSED":
                    messages.append(f"{action} ← {gate['id']}={gate['status']}: {gate['reason']}")
        elif action not in safe_actions and action not in registered_check_actions:
            if result_status != "CHECK_FAILED":
                result_status = "CHECK_BLOCKED"
            messages.append(f"{action} 没有已验证的自检范围；未知动作默认 CHECK_BLOCKED。")

    if result_status == "CHECK_PASSED":
        print(f"CHECK_PASSED: {', '.join(actions)}；此状态不授予目标执行或数据发送授权。")
        return 0
    print(f"{result_status}: 禁止执行依赖操作。")
    for message in messages:
        print(f"- {message}")
    return EXIT_FAILED if result_status == "CHECK_FAILED" else EXIT_BLOCKED


def record_gate(args: argparse.Namespace) -> int:
    if args.status == "CHECK_PASSED":
        print("CHECK_BLOCKED: 不能手工登记 CHECK_PASSED；必须通过已登记的 run --record-gate 检查命令并保存其输出。")
        return EXIT_BLOCKED
    if args.status in {"CHECK_FAILED", "CHECK_BLOCKED"} and not args.block:
        print("CHECK_BLOCKED: CHECK_FAILED/CHECK_BLOCKED 必须列出受影响的阻断动作。")
        return EXIT_BLOCKED
    if args.status == "CHECK_FAILED" and not args.evidence:
        print("CHECK_BLOCKED: CHECK_FAILED 必须绑定失败测试或检查的证据文件。")
        return EXIT_BLOCKED
    try:
        state = load_state()
        if any(item["id"] == args.id for item in state["gates"]):
            raise GateFileError(f"门禁 {args.id} 已存在；手工 record 不得覆盖既有门禁。")
        evidence: list[dict[str, str]] = []
        for raw_path in args.evidence:
            path = Path(raw_path).expanduser().resolve(strict=True)
            if not path.is_file():
                raise GateFileError(f"证据必须是普通文件：{raw_path}")
            hasher = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    hasher.update(chunk)
            evidence.append({
                "path": str(path),
                "sha256": hasher.hexdigest(),
            })
        gate = {
            "id": args.id,
            "status": args.status,
            "checked_at": now_iso(),
            "scope": args.scope,
            "reason": args.reason,
            "blocks": sorted(set(args.block)),
            "evidence": evidence,
        }
        gates = state["gates"]
        prior = next((index for index, item in enumerate(gates) if item["id"] == args.id), None)
        if prior is None:
            gates.append(gate)
        else:
            gates[prior] = gate
        save_state(state)
    except (GateFileError, OSError) as exc:
        print(f"CHECK_BLOCKED: 无法可靠记录自检门禁：{exc}")
        return EXIT_BLOCKED
    print(f"{args.status}: 已记录门禁 {args.id}，范围={args.scope}，阻断动作={','.join(gate['blocks']) or '无'}。")
    return 0


def _write_streaming_check(
    command: list[str],
    evidence_output: Path,
    action: str,
    gate_id: str,
) -> tuple[int, str]:
    """Run a bounded self-check command while saving and streaming its output."""
    evidence_output = evidence_output.expanduser().resolve()
    evidence_output.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(evidence_output, flags, 0o600)
    console_open = True
    started = now_iso()
    with os.fdopen(descriptor, "wb") as evidence:
        evidence.write(f"self-check action={action} gate={gate_id} started={started}\n".encode())
        evidence.flush()
        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
        except OSError as exc:
            message = f"命令未启动：{exc}\n".encode("utf-8", errors="replace")
            evidence.write(message)
            evidence.flush()
            os.fsync(evidence.fileno())
            return 127, str(evidence_output)

        assert process.stdout is not None
        try:
            while True:
                chunk = process.stdout.read(64 * 1024)
                if not chunk:
                    break
                evidence.write(chunk)
                evidence.flush()
                if console_open:
                    try:
                        sys.stdout.buffer.write(chunk)
                        sys.stdout.buffer.flush()
                    except BrokenPipeError:
                        console_open = False
            return_code = process.wait()
        except KeyboardInterrupt:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            evidence.write(b"\nself-check interrupted; command terminated\n")
            return_code = 130
        finally:
            process.stdout.close()
        evidence.write(f"\nself-check exit_code={return_code} finished={now_iso()}\n".encode())
        evidence.flush()
        os.fsync(evidence.fileno())
    return return_code, str(evidence_output)


def _store_run_gate(
    gate_id: str,
    status: str,
    scope: str,
    reason: str,
    blocks: list[str],
    evidence_path: str,
    source_fingerprint_before: str,
    source_fingerprint_after: str | None,
) -> None:
    evidence_file = Path(evidence_path)
    hasher = hashlib.sha256()
    with evidence_file.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    state = load_state()
    gate = {
        "id": gate_id,
        "status": status,
        "checked_at": now_iso(),
        "scope": scope,
        "reason": reason,
        "blocks": sorted(set(blocks)),
        "evidence": [{"path": str(evidence_file.resolve()), "sha256": hasher.hexdigest()}],
        "source_fingerprint": source_fingerprint_before,
        "source_fingerprint_after": source_fingerprint_after,
    }
    gates = state["gates"]
    prior = next((index for index, item in enumerate(gates) if item["id"] == gate_id), None)
    if prior is None:
        gates.append(gate)
    else:
        gates[prior] = gate
    save_state(state)


def _store_pending_gate(
    gate_id: str,
    scope: str,
    reason: str,
    blocks: list[str],
) -> None:
    """Persist a fail-closed state before starting a recorded check command."""
    state = load_state()
    gate = {
        "id": gate_id,
        "status": "CHECK_BLOCKED",
        "checked_at": now_iso(),
        "scope": scope,
        "reason": f"自检正在运行或尚无完整结果；相关动作暂时冻结。{reason}",
        "blocks": sorted(set(blocks)),
        "evidence": [],
    }
    gates = state["gates"]
    prior = next((index for index, item in enumerate(gates) if item["id"] == gate_id), None)
    if prior is None:
        gates.append(gate)
    else:
        gates[prior] = gate
    save_state(state)


ALLOWED_OSS_BENCHMARK_FLAGS = {
    "--cache-dir",
    "--json-out",
    "--md-out",
    "--unbin-bin",
    "--max-repairs",
}


def _allowed_oss_benchmark_scripts() -> set[Path]:
    return {
        (ROOT / "scripts" / "oss_multi_opt_stratified_benchmark.py").resolve(),
        (ROOT / "scripts" / "oss_upstream_behavioral_benchmark.py").resolve(),
    }


def _is_allowed_oss_benchmark_command(command: list[str]) -> bool:
    if len(command) < 2:
        return False
    raw_exe = command[0]
    try:
        trusted_py = Path(sys.executable).resolve(strict=True)
        if os.sep not in raw_exe and (os.altsep is None or os.altsep not in raw_exe):
            if raw_exe not in {"python3", Path(sys.executable).name}:
                return False
            located = shutil.which(raw_exe)
            if not located:
                return False
            exe_candidate = located
        else:
            exe_candidate = raw_exe
        resolved_exe = Path(exe_candidate).expanduser().resolve(strict=True)
    except OSError:
        return False
    if resolved_exe != trusted_py:
        return False
    try:
        script_path = Path(command[1]).expanduser().resolve(strict=True)
    except OSError:
        return False
    if script_path not in _allowed_oss_benchmark_scripts():
        return False

    build_root = (ROOT / ".build").resolve(strict=False)
    app_root = (ROOT / "dist" / "unbin.app").resolve(strict=False)
    idx = 2
    while idx < len(command):
        arg = command[idx]
        if not arg.startswith("--"):
            return False
        if "=" in arg:
            flag, value = arg.split("=", 1)
            step = 1
        else:
            flag = arg
            if idx + 1 >= len(command):
                return False
            value = command[idx + 1]
            step = 2
        if flag not in ALLOWED_OSS_BENCHMARK_FLAGS or not value:
            return False
        if flag == "--unbin-bin":
            try:
                resolved_bin = Path(value).expanduser().resolve(strict=False)
            except OSError:
                return False
            in_build = resolved_bin.is_relative_to(build_root) and resolved_bin != build_root
            in_app = resolved_bin.is_relative_to(app_root) and resolved_bin != app_root
            if not (in_build or in_app):
                return False
        idx += step
    return True


ALLOWED_OSS_CLOUD_EVAL_SUBCOMMANDS = {
    "blind_eval_runner.py": {"unbin-agent", "codex-baseline", "tri-track", "machine-only"},
    "agent_tri_track_eval.py": {"score", "status-report"},
}
ALLOWED_OSS_CLOUD_EVAL_VALUE_FLAGS = {
    "--suite-dir",
    "--cli-bin",
    "--unbin-bin",
    "--cellar-root",
    "--cache-root",
    "--blind-cache-root",
    "--ghidra-dir",
    "--output-json",
    "--output-md",
    "--checkpoint-dir",
    "--gate-action",
    "--model",
    "--min-tasks",
    "--max-tasks",
    "--max-turns",
    "--timeout",
    "--task-id",
    "--tracks",
    "--submission",
}
ALLOWED_OSS_CLOUD_EVAL_BOOL_FLAGS = {
    "--authorize-remote-eval",
    "--no-negative-fixtures",
}


def _allowed_oss_cloud_eval_scripts() -> dict[Path, set[str]]:
    return {
        (ROOT / "scripts" / "blind_eval_runner.py").resolve(): ALLOWED_OSS_CLOUD_EVAL_SUBCOMMANDS["blind_eval_runner.py"],
        (ROOT / "scripts" / "agent_tri_track_eval.py").resolve(): ALLOWED_OSS_CLOUD_EVAL_SUBCOMMANDS["agent_tri_track_eval.py"],
    }


def _is_allowed_oss_cloud_eval_command(command: list[str]) -> bool:
    if len(command) < 3:
        return False
    raw_exe = command[0]
    try:
        trusted_py = Path(sys.executable).resolve(strict=True)
        if os.sep not in raw_exe and (os.altsep is None or os.altsep not in raw_exe):
            if raw_exe not in {"python3", Path(sys.executable).name}:
                return False
            located = shutil.which(raw_exe)
            if not located:
                return False
            exe_candidate = located
        else:
            exe_candidate = raw_exe
        resolved_exe = Path(exe_candidate).expanduser().resolve(strict=True)
    except OSError:
        return False
    if resolved_exe != trusted_py:
        return False
    try:
        script_path = Path(command[1]).expanduser().resolve(strict=True)
    except OSError:
        return False
    allowed_scripts = _allowed_oss_cloud_eval_scripts()
    if script_path not in allowed_scripts:
        return False

    subcommand = command[2]
    if subcommand not in allowed_scripts[script_path]:
        return False

    expected_suite = (ROOT / "benchmarks" / "blind-suite").resolve(strict=False)
    build_root = (ROOT / ".build").resolve(strict=False)
    app_root = (ROOT / "dist" / "unbin.app").resolve(strict=False)

    saw_authorize = False
    saw_expected_suite = False
    idx = 3
    while idx < len(command):
        arg = command[idx]
        if not arg.startswith("--"):
            return False
        if "=" in arg:
            flag, value = arg.split("=", 1)
            if flag in ALLOWED_OSS_CLOUD_EVAL_BOOL_FLAGS:
                return False
            step = 1
        elif arg in ALLOWED_OSS_CLOUD_EVAL_BOOL_FLAGS:
            flag = arg
            value = "true"
            step = 1
        else:
            flag = arg
            if idx + 1 >= len(command):
                return False
            value = command[idx + 1]
            step = 2

        if flag in ALLOWED_OSS_CLOUD_EVAL_BOOL_FLAGS:
            if flag == "--authorize-remote-eval":
                saw_authorize = True
            idx += step
            continue

        if flag not in ALLOWED_OSS_CLOUD_EVAL_VALUE_FLAGS or not value:
            return False

        if flag == "--suite-dir":
            try:
                resolved_suite = Path(value).expanduser().resolve(strict=False)
            except OSError:
                return False
            if resolved_suite != expected_suite:
                return False
            saw_expected_suite = True
        elif flag in {"--cli-bin", "--unbin-bin"}:
            try:
                resolved_bin = Path(value).expanduser().resolve(strict=False)
            except OSError:
                return False
            in_build = resolved_bin.is_relative_to(build_root) and resolved_bin != build_root
            in_app = resolved_bin.is_relative_to(app_root) and resolved_bin != app_root
            if not (in_build or in_app):
                return False
        elif flag == "--gate-action":
            if value != "oss-cloud-blind-eval":
                return False
        idx += step

    return saw_authorize and saw_expected_suite


def run_gated_command(
    action: str,
    command: list[str],
    record_gate_id: str | None = None,
    record_scope: str | None = None,
    record_reason: str | None = None,
    record_blocks: list[str] | None = None,
    evidence_output: str | None = None,
) -> int:
    gate_status = check_actions([action])
    if gate_status != 0:
        return gate_status
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("CHECK_BLOCKED: 门禁通过，但没有提供要执行的命令。")
        return EXIT_BLOCKED
    if action == "oss-behavioral-benchmark" and not _is_allowed_oss_benchmark_command(command):
        print(
            "CHECK_BLOCKED: oss-behavioral-benchmark 仅允许执行已授权的本地开源基准脚本 "
            "(scripts/oss_multi_opt_stratified_benchmark.py / scripts/oss_upstream_behavioral_benchmark.py)。"
        )
        return EXIT_BLOCKED
    if action == "oss-cloud-blind-eval" and not _is_allowed_oss_cloud_eval_command(command):
        print(
            "CHECK_BLOCKED: oss-cloud-blind-eval 仅允许执行已授权的非敏感开源盲测脚本 "
            "(scripts/blind_eval_runner.py / scripts/agent_tri_track_eval.py)，且必须显式指定 "
            "--suite-dir benchmarks/blind-suite 与 --authorize-remote-eval。"
        )
        return EXIT_BLOCKED
    try:
        state = load_state()
    except GateFileError as exc:
        print(f"CHECK_BLOCKED: {exc}")
        return EXIT_BLOCKED
    if action in set(state.get("result_recording_required_actions", [])) and not record_gate_id:
        print(f"CHECK_BLOCKED: {action} 必须使用 --record-gate 持久化测试结论与证据后才能启动。")
        return EXIT_BLOCKED
    record_blocks = record_blocks or []
    if record_gate_id:
        if action not in set(state.get("result_recording_required_actions", [])):
            print(f"CHECK_BLOCKED: {action} 未登记为可产生自检结论的检查动作，不能写入 {record_gate_id}。")
            return EXIT_BLOCKED
        definition = state.get("recorded_checks", {}).get(record_gate_id)
        if not isinstance(definition, dict):
            print(f"CHECK_BLOCKED: 门禁 {record_gate_id} 没有登记可复验的检查命令。")
            return EXIT_BLOCKED
        if (definition.get("action") != action
                or definition.get("scope") != record_scope
                or sorted(set(definition.get("blocks", []))) != sorted(set(record_blocks))
                or command not in definition.get("commands", [])):
            print(f"CHECK_BLOCKED: {record_gate_id} 的动作、范围、阻断列表或命令与登记的复验定义不一致。")
            return EXIT_BLOCKED
        if not record_scope or not record_reason or not record_blocks or not evidence_output:
            print("CHECK_BLOCKED: --record-gate 需要同时提供 --scope、--reason、至少一个 --block 和 --evidence-output。")
            return EXIT_BLOCKED
        try:
            source_before = source_fingerprint()
            _store_pending_gate(record_gate_id, record_scope, record_reason, record_blocks)
            return_code, evidence_path = _write_streaming_check(command, Path(evidence_output), action, record_gate_id)
            try:
                source_after = source_fingerprint()
            except GateFileError:
                source_after = None
            if source_after is None:
                status = "CHECK_BLOCKED"
                reason = f"{record_reason}；无法核实检查完成时的源码快照，相关动作已冻结。"
            elif source_before != source_after:
                status = "CHECK_FAILED"
                reason = f"{record_reason}；检查期间源码快照发生变化，相关动作已冻结。"
            else:
                status = "CHECK_PASSED" if return_code == 0 else "CHECK_FAILED"
                reason = record_reason if return_code == 0 else f"{record_reason}；检查命令退出码={return_code}，相关动作已冻结。"
            _store_run_gate(record_gate_id, status, record_scope, reason, record_blocks, evidence_path,
                            source_before, source_after)
            print(f"\n{status}: {record_gate_id}；证据={evidence_path}；阻断动作={','.join(sorted(set(record_blocks)))}")
            if status == "CHECK_BLOCKED":
                return EXIT_BLOCKED
            if status == "CHECK_FAILED" and return_code == 0:
                return EXIT_FAILED
            return return_code
        except (GateFileError, OSError) as exc:
            print(f"CHECK_BLOCKED: 检查结果或证据无法可靠持久化，禁止后续依赖动作：{exc}")
            return EXIT_BLOCKED
    try:
        completed = subprocess.run(command, check=False)
    except OSError as exc:
        print(f"命令未启动：{exc}", file=sys.stderr)
        return 127
    if completed.returncode < 0:
        return 128 + abs(completed.returncode)
    return completed.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check_parser = commands.add_parser("check", help="检查副作用操作是否被当前自检状态允许")
    check_parser.add_argument("actions", nargs="+", help="动作 ID；未知动作按 CHECK_BLOCKED")
    record_parser = commands.add_parser("record", help="记录一个有证据的作用域自检结果")
    record_parser.add_argument("--id", required=True)
    record_parser.add_argument("--status", required=True, choices=sorted(STATUSES))
    record_parser.add_argument("--scope", required=True)
    record_parser.add_argument("--reason", required=True)
    record_parser.add_argument("--block", action="append", default=[])
    record_parser.add_argument("--evidence", action="append", default=[])
    run_parser = commands.add_parser("run", help="通过门禁后，以不经 shell 的 argv 方式运行命令")
    run_parser.add_argument("--action", required=True, help="门禁动作 ID")
    run_parser.add_argument("--record-gate", help="将本次检查命令结果写入作用域门禁")
    run_parser.add_argument("--scope", help="本次自检覆盖范围；与 --record-gate 同用")
    run_parser.add_argument("--reason", help="检查结论说明；与 --record-gate 同用")
    run_parser.add_argument("--block", action="append", default=[], help="检查失败时冻结的依赖动作；可重复")
    run_parser.add_argument("--evidence-output", help="检查输出证据文件路径；以独占方式创建")
    run_parser.add_argument("argv", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command == "check":
        return check_actions(args.actions)
    if args.command == "record":
        return record_gate(args)
    return run_gated_command(
        args.action,
        args.argv,
        record_gate_id=args.record_gate,
        record_scope=args.scope,
        record_reason=args.reason,
        record_blocks=args.block,
        evidence_output=args.evidence_output,
    )


if __name__ == "__main__":
    raise SystemExit(main())
