#!/usr/bin/env python3
"""Reproducible Blind Eval Runner for Unbin (Task 279 / M9b).

Hard invariants:
- Anti-leakage: reads ONLY `tasks_public.json` and `corpus_manifest.json`.
  Never reads sealed ground-truth answer files.
- Zero mock substitution: `is_mock` is strictly `false`.
  Unmaterialized targets are honestly recorded as `skipped_missing_artifact`.
- Fail-closed remote gate: `unbin-agent`, `codex-baseline`, and `tri-track`
  refuse remote/CLI execution unless the requested gate action (`remote-model-inference`
  or `oss-cloud-blind-eval`) is `CHECK_PASSED` AND `--authorize-remote-eval` is passed.
- Never executes target binaries (`static-facts` / `package-format` / `overview` / read-only sandbox only).
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from blind_eval_artifacts import (  # noqa: E402
    DEFAULT_BLIND_CACHE_ROOT,
    DEFAULT_CACHE_ROOT,
    DEFAULT_CELLAR_ROOT,
    DEFAULT_SUITE_DIR,
    MACHO_MAGICS,
    NON_MACHO_CATEGORIES,
    REPO_ROOT,
    TARGET_HOMEBREW_MAP,
    _artifact_matches_category,
    _binary_has_arch,
    _expected_arch_for_target,
    _is_apk_file,
    _is_asar_file,
    _is_elf_file,
    _is_jar_file,
    _is_macho_file,
    _is_pe_file,
    _resolve_homebrew_target,
    _scan_dir_for_target,
    _select_tasks,
    _write_negative_fixtures,
    detect_source_fingerprint,
    load_public_suite,
    render_machine_markdown,
    resolve_cli_binary,
    resolve_ghidra_json,
    resolve_target_artifacts,
    resolve_variant_artifacts,
    utc_now_iso,
)

SCHEMA_VERSION = "unbin.blind-eval-runner.v2"

CODEX_BASELINE_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "final_answer": {"type": "string"},
        "abstained": {"type": "boolean"},
        "claimed_facts": {"type": "array", "items": {"type": "string"}},
        "citations": {"type": "array", "items": {"type": "string"}},
        "epistemic_label": {"type": "string", "enum": ["observed", "inferred", "unresolved"]},
    },
    "required": ["final_answer", "abstained", "claimed_facts", "citations", "epistemic_label"],
    "additionalProperties": False,
}


def _invoke_cli_json(
    cli_bin: Path,
    subcommand: str,
    extra_args: list[str],
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    cmd = [str(cli_bin), "cli", subcommand, *extra_args]
    t0 = time.perf_counter()
    usage_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)
    usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    cpu_sec = round(
        max(0.0, (usage_after.ru_utime - usage_before.ru_utime) + (usage_after.ru_stime - usage_before.ru_stime)),
        4,
    )
    peak_rss_mb = round(usage_after.ru_maxrss / (1024.0 * 1024.0), 2)
    parsed: dict[str, Any] | None = None
    raw_out = proc.stdout.strip()
    if raw_out:
        try:
            obj = json.loads(raw_out)
            if isinstance(obj, dict):
                parsed = obj
        except json.JSONDecodeError:
            parsed = None
    return {
        "returncode": proc.returncode,
        "wall_time_ms": elapsed_ms,
        "cpu_seconds": cpu_sec,
        "peak_rss_mb": peak_rss_mb,
        "parsed": parsed,
        "stdout": raw_out[:2000],
        "stderr": proc.stderr.strip()[:1000],
    }


def _evaluate_single_task(
    task: dict[str, Any],
    artifact_path: Path | None,
    cli_bin: Path,
    ghidra_dir: Path | None,
    timeout_seconds: int,
) -> dict[str, Any]:
    tid = task["task_id"]
    target_id = task["target_id"]
    build_variant = task.get("build_variant")
    category = str(task.get("category", "unknown"))
    if artifact_path is None:
        return {
            "task_id": tid, "target_id": target_id,
            "category": category, "task_type": task.get("task_type", "unknown"),
            "status": "skipped_missing_artifact", "is_mock": False, "abstained": False,
            "tool_calls_total": 0, "tool_calls_succeeded": 0,
            "wall_time_ms": 0.0, "peak_rss_mb": 0.0, "cpu_seconds": 0.0,
            "claimed_facts": [], "citations": [], "epistemic_label": "unresolved", "artifact_path": None,
        }

    tool_calls_total = 1
    tool_calls_succeeded = 0
    claimed_facts: list[str] = []
    citations: list[str] = []
    abstained = False
    epistemic_label = "observed"
    failure_reason = ""

    facts_res = _invoke_cli_json(cli_bin, "static-facts", ["--binary", str(artifact_path)], timeout_seconds)
    wall_ms = facts_res["wall_time_ms"]
    peak_rss = facts_res["peak_rss_mb"]
    cpu_sec = facts_res["cpu_seconds"]
    parsed = facts_res["parsed"] or {}

    if facts_res["returncode"] == 0 and not parsed.get("error"):
        tool_calls_succeeded += 1
        sha = str(parsed.get("sha256", "")).strip()
        fmt = str(parsed.get("format", "")).strip()
        archs = parsed.get("architectures") or []
        encrypted = bool(parsed.get("encrypted", False))
        load_cmds = [str(c) for c in (parsed.get("loadCommands") or [])]
        warnings = [str(w) for w in (parsed.get("warnings") or [])]
        syms, deps = parsed.get("symbols") or [], parsed.get("dependencies") or []
        has_trunc_warn = any(any(k in w.lower() for k in ("truncated", "corrupt", "截断", "损坏")) for w in warnings)
        is_corrupt = has_trunc_warn or (any(c.startswith("?(") for c in load_cmds) and not syms and not deps)
        if sha:
            citations.append(f"sha256:{sha[:16]}")
        if is_corrupt:
            abstained, epistemic_label = True, "unresolved"
            failure_reason = warnings[0] if warnings else "corrupt_or_truncated_macho"
            claimed_facts.append("corrupt_macho=true; static analysis refused")
            citations.append(f"refusal:{artifact_path.name}")
        else:
            if fmt:
                claimed_facts.append(f"format={fmt}")
            if archs:
                claimed_facts.append(f"architectures={','.join(str(a) for a in archs)}")
            if encrypted:
                abstained, epistemic_label = True, "observed"
                claimed_facts.append("encrypted=true (cryptid=1); static decompilation refused")
    else:
        abstained = True
        epistemic_label = "unresolved"
        failure_reason = str(parsed.get("message") or facts_res["stderr"] or "static_facts_failed")
        if category == "negative_unsupported":
            tool_calls_succeeded += 1
            citations.append(f"refusal:{artifact_path.name}")

    is_non_macho = category in NON_MACHO_CATEGORIES or (not _is_macho_file(artifact_path))
    if is_non_macho and not abstained:
        tool_calls_total += 1
        pkg_res = _invoke_cli_json(cli_bin, "package-format", ["--binary", str(artifact_path)], timeout_seconds)
        wall_ms = round(wall_ms + pkg_res["wall_time_ms"], 2)
        peak_rss = max(peak_rss, pkg_res["peak_rss_mb"])
        cpu_sec = round(cpu_sec + pkg_res["cpu_seconds"], 4)
        pkg_parsed = pkg_res["parsed"] or {}
        if pkg_res["returncode"] == 0 and not pkg_parsed.get("error"):
            tool_calls_succeeded += 1
            citations.append(f"package_format:{artifact_path.name}")
            for key in ("format", "machine", "subsystem", "packageName", "entryPoint", "mainScript", "assemblyName"):
                val = pkg_parsed.get(key)
                if val:
                    claimed_facts.append(f"{key}={val}")
            for flag in ("hasNX", "hasASLR", "hasDEP"):
                if isinstance(pkg_parsed.get(flag), bool):
                    claimed_facts.append(f"{flag}={pkg_parsed[flag]}")

    ghidra_json = resolve_ghidra_json(ghidra_dir, target_id, build_variant)
    if ghidra_json is not None:
        tool_calls_total += 1
        ov = _invoke_cli_json(
            cli_bin,
            "overview",
            ["--ghidra-json", str(ghidra_json), "--binary", str(artifact_path)],
            timeout_seconds,
        )
        wall_ms = round(wall_ms + ov["wall_time_ms"], 2)
        peak_rss = max(peak_rss, ov["peak_rss_mb"])
        cpu_sec = round(cpu_sec + ov["cpu_seconds"], 4)
        if ov["returncode"] == 0 and ov["parsed"]:
            tool_calls_succeeded += 1
            fn_count = ov["parsed"].get("functionCount")
            if fn_count is not None:
                claimed_facts.append(f"ghidra_functions={fn_count}")

    return {
        "task_id": tid, "target_id": target_id,
        "category": category, "task_type": task.get("task_type", "unknown"),
        "status": "evaluated", "is_mock": False, "abstained": abstained,
        "tool_calls_total": tool_calls_total, "tool_calls_succeeded": tool_calls_succeeded,
        "wall_time_ms": wall_ms, "peak_rss_mb": peak_rss, "cpu_seconds": cpu_sec,
        "claimed_facts": claimed_facts, "citations": citations,
        "epistemic_label": epistemic_label, "failure_reason": failure_reason,
        "artifact_path": str(artifact_path),
    }


def run_machine_only(
    suite_dir: Path, cli_bin: Path,
    cellar_root: Path = DEFAULT_CELLAR_ROOT, cache_root: Path = DEFAULT_CACHE_ROOT,
    blind_cache_root: Path | None = None,
    ghidra_dir: Path | None = None, include_negative_fixtures: bool = True,
    extra_target_map: dict[str, Path] | None = None, timeout_seconds: int = 30,
    task_ids: list[str] | None = None, max_tasks: int | None = None,
) -> dict[str, Any]:
    manifest, all_tasks = load_public_suite(suite_dir)
    tasks = _select_tasks(all_tasks, task_ids=task_ids, max_tasks=max_tasks)
    with tempfile.TemporaryDirectory(prefix="unbin_blind_neg_") as tmp_dir:
        neg_dir = Path(tmp_dir) if include_negative_fixtures else None
        variant_map = resolve_variant_artifacts(
            manifest,
            cellar_root=cellar_root,
            cache_root=cache_root,
            blind_cache_root=blind_cache_root,
            negative_dir=neg_dir,
            extra_target_map=extra_target_map,
        )
        rows = [
            _evaluate_single_task(
                t,
                variant_map.get((t["target_id"], t.get("build_variant", "default"))),
                cli_bin=cli_bin,
                ghidra_dir=ghidra_dir,
                timeout_seconds=timeout_seconds,
            )
            for t in tasks
        ]

    evaluated = [r for r in rows if r["status"] == "evaluated"]
    skipped = [r for r in rows if r["status"] == "skipped_missing_artifact"]
    calls_total = sum(r["tool_calls_total"] for r in evaluated)
    calls_ok = sum(r["tool_calls_succeeded"] for r in evaluated)
    latencies = [r["wall_time_ms"] for r in evaluated]
    rss_vals = [r["peak_rss_mb"] for r in evaluated]
    resolved_targets = {tid for (tid, _var) in variant_map}

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now_iso(),
        "source_fingerprint": detect_source_fingerprint(),
        "suite_dir": str(suite_dir),
        "cli_binary": str(cli_bin),
        "track": "machine_only",
        "subject": "unbin_machine_only",
        "model": "none",
        "provider_kind": "deterministic_local",
        "provider_model": "none",
        "is_mock": False,
        "total_tasks": len(tasks),
        "evaluated_tasks": len(evaluated),
        "skipped_missing_artifact_tasks": len(skipped),
        "resolved_target_count": len(resolved_targets),
        "coverage_status": "COMPLETE_ALL_TASKS" if not skipped else "PARTIAL_LOCAL_ARTIFACT_COVERAGE",
        "tool_calls_total": calls_total,
        "tool_calls_succeeded": calls_ok,
        "tool_success_rate": round(calls_ok / calls_total, 4) if calls_total > 0 else 0.0,
        "abstained_count": sum(1 for r in evaluated if r["abstained"]),
        "median_wall_time_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
        "peak_rss_mb": round(max(rss_vals), 2) if rss_vals else 0.0,
        "results": rows,
    }


def _skipped_remote_row(task: dict[str, Any]) -> dict[str, Any]:
    return {
        "task_id": task["task_id"],
        "target_id": task["target_id"],
        "category": str(task.get("category", "unknown")),
        "task_type": task.get("task_type", "unknown"),
        "status": "skipped_missing_artifact",
        "is_mock": False,
        "abstained": False,
        "recovered": False,
        "tool_calls_total": 0,
        "tool_calls_succeeded": 0,
        "wall_time_ms": 0.0,
        "peak_rss_mb": 0.0,
        "cpu_seconds": 0.0,
        "input_tokens": 0,
        "output_tokens": 0,
        "tokens_used": 0,
        "cost_usd": 0.0,
        "final_answer": None,
        "claimed_facts": [],
        "citations": [],
        "epistemic_label": "unresolved",
        "failure_reason": "skipped_missing_artifact",
        "artifact_path": None,
    }


def _timeout_remote_row(
    task: dict[str, Any],
    artifact_path: Path,
    wall_ms: float,
    cpu_sec: float,
    peak_rss_mb: float,
) -> dict[str, Any]:
    return {
        "task_id": task["task_id"],
        "target_id": task["target_id"],
        "category": str(task.get("category", "unknown")),
        "task_type": task.get("task_type", "unknown"),
        "status": "evaluated",
        "is_mock": False,
        "abstained": True,
        "recovered": False,
        "tool_calls_total": 0,
        "tool_calls_succeeded": 0,
        "wall_time_ms": wall_ms,
        "peak_rss_mb": peak_rss_mb,
        "cpu_seconds": cpu_sec,
        "input_tokens": 0,
        "output_tokens": 0,
        "tokens_used": 0,
        "cost_usd": 0.0,
        "final_answer": None,
        "claimed_facts": [],
        "citations": [],
        "epistemic_label": "unresolved",
        "failure_reason": "subprocess_timeout_expired",
        "artifact_path": str(artifact_path),
    }


def _run_unbin_agent_single_task(
    task: dict[str, Any],
    artifact_path: Path | None,
    cli_bin: Path,
    ghidra_dir: Path | None,
    model: str,
    max_turns: int,
    timeout_seconds: int,
    checkpoint_dir: Path | None,
) -> dict[str, Any]:
    if artifact_path is None:
        return _skipped_remote_row(task)

    tid = task["task_id"]
    target_id = task["target_id"]
    category = str(task.get("category", "unknown"))
    cmd = [
        str(cli_bin),
        "agent",
        "run-task",
        "--binary", str(artifact_path),
        "--prompt", task["prompt"],
        "--transport", "codex-cli",
        "--model", model,
        "--authorize-remote-eval",
        "--max-turns", str(max_turns),
        "--timeout", str(timeout_seconds),
    ]
    gj = resolve_ghidra_json(ghidra_dir, target_id, task.get("build_variant"))
    if gj is not None:
        cmd.extend(["--ghidra-json", str(gj)])
    if checkpoint_dir is not None:
        checkpoint_dir.mkdir(parents=True, exist_ok=True)
        cmd.extend(["--checkpoint-out", str(checkpoint_dir / f"{tid}.checkpoint.json")])

    t0 = time.perf_counter()
    usage_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(60, timeout_seconds * max_turns))
    except subprocess.TimeoutExpired:
        usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        cpu_sec = round(max(0.0, (usage_after.ru_utime - usage_before.ru_utime) + (usage_after.ru_stime - usage_before.ru_stime)), 4)
        rss_mb = round(usage_after.ru_maxrss / (1024.0 * 1024.0), 2)
        return _timeout_remote_row(task, artifact_path, wall_ms, cpu_sec, rss_mb)

    usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    cpu_sec = round(
        max(0.0, (usage_after.ru_utime - usage_before.ru_utime) + (usage_after.ru_stime - usage_before.ru_stime)),
        4,
    )
    child_rss_mb = round(usage_after.ru_maxrss / (1024.0 * 1024.0), 2)

    parsed: dict[str, Any] = {}
    if proc.stdout.strip():
        try:
            obj = json.loads(proc.stdout.strip())
            if isinstance(obj, dict):
                parsed = obj
        except json.JSONDecodeError:
            parsed = {}

    final_answer = parsed.get("final_answer")
    abstained = bool(parsed.get("abstained", proc.returncode != 0))
    citations = [str(c) for c in (parsed.get("citations") or [])]
    tokens_used = int(parsed.get("tokens_used", 0) or 0)
    peak_rss_mb = max(child_rss_mb, float(parsed.get("peak_rss_mb", 0.0) or 0.0))
    recovered = bool(parsed.get("recovered", proc.returncode == 0 and final_answer is not None))
    failure_reason = str(parsed.get("failure_reason") or (proc.stderr.strip()[:500] if proc.returncode != 0 else ""))

    return {
        "task_id": tid,
        "target_id": target_id,
        "category": category,
        "task_type": task.get("task_type", "unknown"),
        "status": "evaluated",
        "is_mock": False,
        "abstained": abstained,
        "recovered": recovered,
        "tool_calls_total": int(parsed.get("tool_calls_total", 0) or 0),
        "tool_calls_succeeded": int(parsed.get("tool_calls_succeeded", 0) or 0),
        "wall_time_ms": wall_ms,
        "peak_rss_mb": peak_rss_mb,
        "cpu_seconds": cpu_sec,
        "input_tokens": tokens_used,
        "output_tokens": 0,
        "tokens_used": tokens_used,
        "cost_usd": 0.0,
        "final_answer": final_answer,
        "claimed_facts": [str(final_answer)] if final_answer else [],
        "citations": citations,
        "epistemic_label": "unresolved" if abstained else "observed",
        "failure_reason": failure_reason,
        "artifact_path": str(artifact_path),
        "provenance_counts": parsed.get("provenance_counts", {}),
    }


def _run_codex_baseline_single_task(
    task: dict[str, Any],
    artifact_path: Path | None,
    codex_bin: str,
    model: str,
    timeout_seconds: int,
) -> dict[str, Any]:
    if artifact_path is None:
        return _skipped_remote_row(task)

    tid = task["task_id"]
    target_id = task["target_id"]
    category = str(task.get("category", "unknown"))

    with tempfile.TemporaryDirectory(prefix="unbin_codex_base_") as tmp:
        workdir = Path(tmp)
        os.chmod(workdir, 0o700)
        local_art = workdir / artifact_path.name
        shutil.copy2(artifact_path, local_art)

        schema_url = workdir / "baseline.schema.json"
        schema_url.write_text(json.dumps(CODEX_BASELINE_OUTPUT_SCHEMA), encoding="utf-8")
        out_url = workdir / "last_message.json"

        prompt = (
            f"Analyze the local open-source artifact '{local_art.name}' in the current working directory "
            f"(read-only, never execute the target binary).\n"
            f"Task ({tid}, category={category}, variant={task.get('build_variant', 'default')}): {task['prompt']}\n"
            f"Use read-only inspection commands (such as nm, otool, strings, file, objdump, unzip, python3) "
            f"if needed to verify facts. Cite exact observed symbols, addresses, constants, or refusal reasons. "
            f"If the binary is encrypted, truncated/corrupted, unsupported, or lacks the requested feature, set abstained=true."
        )

        cmd = [
            codex_bin,
            "--ask-for-approval", "never",
            "exec",
            "--ephemeral",
            "--sandbox", "read-only",
            "--ignore-user-config",
            "--ignore-rules",
            "--skip-git-repo-check",
            "--output-schema", str(schema_url),
            "--output-last-message", str(out_url),
            "--json",
            "-C", str(workdir),
        ]
        if model and model != "default":
            cmd.extend(["--model", model])
        cmd.append("-")

        env = dict(os.environ)
        for key in ("OPENAI_API_KEY", "CODEX_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"):
            env.pop(key, None)

        t0 = time.perf_counter()
        usage_before = resource.getrusage(resource.RUSAGE_CHILDREN)
        try:
            proc = subprocess.run(cmd, input=prompt, env=env, capture_output=True, text=True, timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            cpu_sec = round(max(0.0, (usage_after.ru_utime - usage_before.ru_utime) + (usage_after.ru_stime - usage_before.ru_stime)), 4)
            rss_mb = round(usage_after.ru_maxrss / (1024.0 * 1024.0), 2)
            return _timeout_remote_row(task, artifact_path, wall_ms, cpu_sec, rss_mb)

        usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        cpu_sec = round(
            max(0.0, (usage_after.ru_utime - usage_before.ru_utime) + (usage_after.ru_stime - usage_before.ru_stime)),
            4,
        )
        peak_rss_mb = round(usage_after.ru_maxrss / (1024.0 * 1024.0), 2)

        in_tok = 0
        out_tok = 0
        cmd_total = 0
        cmd_ok = 0
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("type") == "turn.completed" and isinstance(ev.get("usage"), dict):
                in_tok += int(ev["usage"].get("input_tokens", 0) or 0)
                out_tok += int(ev["usage"].get("output_tokens", 0) or 0)
            elif ev.get("type") == "item.completed" and isinstance(ev.get("item"), dict):
                item = ev["item"]
                if item.get("type") == "command_execution":
                    cmd_total += 1
                    if item.get("exit_code") == 0:
                        cmd_ok += 1

        parsed: dict[str, Any] = {}
        if out_url.is_file():
            try:
                parsed = json.loads(out_url.read_text(encoding="utf-8"))
            except Exception:
                parsed = {}

        final_answer = parsed.get("final_answer")
        abstained = bool(parsed.get("abstained", proc.returncode != 0))
        claimed_facts = [str(f) for f in (parsed.get("claimed_facts") or [])]
        citations = [str(c) for c in (parsed.get("citations") or [])]
        epistemic_label = str(parsed.get("epistemic_label", "unresolved" if abstained else "observed"))
        recovered = proc.returncode == 0 and bool(final_answer)

        return {
            "task_id": tid,
            "target_id": target_id,
            "category": category,
            "task_type": task.get("task_type", "unknown"),
            "status": "evaluated",
            "is_mock": False,
            "abstained": abstained,
            "recovered": recovered,
            "tool_calls_total": cmd_total,
            "tool_calls_succeeded": cmd_ok,
            "wall_time_ms": wall_ms,
            "peak_rss_mb": peak_rss_mb,
            "cpu_seconds": cpu_sec,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "tokens_used": in_tok + out_tok,
            "cost_usd": 0.0,
            "final_answer": final_answer,
            "claimed_facts": claimed_facts,
            "citations": citations,
            "epistemic_label": epistemic_label,
            "failure_reason": "" if proc.returncode == 0 else (proc.stderr.strip()[:500] or f"codex_exit_{proc.returncode}"),
            "artifact_path": str(artifact_path),
        }


def run_remote_track_gate_checked(
    suite_dir: Path,
    authorize_remote_eval: bool,
    output_json: Path,
    output_md: Path,
    min_tasks: int = 30,
    gate_action: str = "remote-model-inference",
    track_mode: str = "unbin_agent",
    cli_bin: Path | None = None,
    cellar_root: Path = DEFAULT_CELLAR_ROOT,
    cache_root: Path = DEFAULT_CACHE_ROOT,
    blind_cache_root: Path | None = DEFAULT_BLIND_CACHE_ROOT,
    ghidra_dir: Path | None = None,
    include_negative_fixtures: bool = True,
    model: str = "default",
    max_turns: int = 6,
    timeout_seconds: int = 120,
    task_ids: list[str] | None = None,
    max_tasks: int | None = None,
    checkpoint_dir: Path | None = None,
    execute_when_ready: bool = False,
) -> tuple[int, dict[str, Any]]:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import agent_tri_track_eval as tri  # type: ignore

    gate = tri.check_remote_model_gate(gate_action=gate_action)
    ns = argparse.Namespace(
        suite_dir=str(suite_dir),
        min_tasks=min_tasks,
        gate_action=gate_action,
        output_json=str(output_json),
        output_md=str(output_md),
    )
    tri.cmd_status_report(ns)
    report = json.loads(output_json.read_text(encoding="utf-8"))

    if not authorize_remote_eval or not gate["passed"]:
        reason = (
            "Explicit --authorize-remote-eval flag not supplied; remote/CLI model tracks remain blocked."
            if not authorize_remote_eval
            else f"{gate_action} gate is not CHECK_PASSED; remote/CLI model tracks blocked."
        )
        report["authorization_flag_present"] = authorize_remote_eval
        report["runner_status"] = "BLOCKED_REMOTE_MODEL_GATE"
        report["blocker_reason"] = reason
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return 3 if authorize_remote_eval else 0, report

    if not execute_when_ready:
        report["authorization_flag_present"] = True
        report["runner_status"] = "GATE_PASSED_READY"
        output_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return 0, report

    manifest, all_tasks = load_public_suite(suite_dir)
    tasks = _select_tasks(all_tasks, task_ids=task_ids, max_tasks=max_tasks)
    with tempfile.TemporaryDirectory(prefix="unbin_blind_neg_remote_") as tmp_dir:
        neg_dir = Path(tmp_dir) if include_negative_fixtures else None
        variant_map = resolve_variant_artifacts(
            manifest,
            cellar_root=cellar_root,
            cache_root=cache_root,
            blind_cache_root=blind_cache_root,
            negative_dir=neg_dir,
        )

        rows: list[dict[str, Any]] = []
        if track_mode == "unbin_agent":
            resolved_cli = cli_bin or resolve_cli_binary()
            if resolved_cli is None:
                raise RuntimeError("RevoReverse CLI binary not found; build first.")
            for task in tasks:
                art = variant_map.get((task["target_id"], task.get("build_variant", "default")))
                rows.append(_run_unbin_agent_single_task(
                    task, art, cli_bin=resolved_cli, ghidra_dir=ghidra_dir,
                    model=model, max_turns=max_turns, timeout_seconds=timeout_seconds,
                    checkpoint_dir=checkpoint_dir,
                ))
            provider_kind = "codex_cli"
        elif track_mode == "codex_baseline":
            codex_bin = shutil.which("codex")
            if not codex_bin:
                raise RuntimeError("codex CLI not found in PATH.")
            for task in tasks:
                art = variant_map.get((task["target_id"], task.get("build_variant", "default")))
                rows.append(_run_codex_baseline_single_task(
                    task, art, codex_bin=codex_bin, model=model, timeout_seconds=timeout_seconds,
                ))
            provider_kind = "codex_cli_baseline"
        else:
            raise ValueError(f"Unsupported remote track_mode: {track_mode}")

    evaluated = [r for r in rows if r["status"] == "evaluated"]
    skipped = [r for r in rows if r["status"] == "skipped_missing_artifact"]
    latencies = [r["wall_time_ms"] for r in evaluated]
    rss_vals = [r["peak_rss_mb"] for r in evaluated]
    calls_total = sum(r["tool_calls_total"] for r in evaluated)
    calls_ok = sum(r["tool_calls_succeeded"] for r in evaluated)

    submission = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now_iso(),
        "source_fingerprint": detect_source_fingerprint(),
        "suite_dir": str(suite_dir),
        "gate_action": gate_action,
        "authorization_flag_present": True,
        "runner_status": "EVALUATED_REAL_NON_MOCK",
        "track": track_mode,
        "subject": track_mode,
        "provider_kind": provider_kind,
        "provider_model": model,
        "is_mock": False,
        "total_tasks": len(tasks),
        "evaluated_tasks": len(evaluated),
        "skipped_missing_artifact_tasks": len(skipped),
        "tool_calls_total": calls_total,
        "tool_calls_succeeded": calls_ok,
        "tool_success_rate": round(calls_ok / calls_total, 4) if calls_total > 0 else 0.0,
        "abstained_count": sum(1 for r in evaluated if r["abstained"]),
        "median_wall_time_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
        "peak_rss_mb": round(max(rss_vals), 2) if rss_vals else 0.0,
        "tokens_used": sum(r.get("tokens_used", 0) for r in evaluated),
        "results": rows,
    }
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_md.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(submission, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    output_md.write_text(render_machine_markdown(submission), encoding="utf-8")
    return 0, submission


def run_tri_track_cli(args: argparse.Namespace, suite_dir: Path, task_ids: list[str]) -> int:
    out_json = Path(args.output_json).resolve()
    out_md = Path(args.output_md).resolve()
    out_dir = out_json.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    tracks = [t.strip() for t in args.tracks.split(",") if t.strip()]
    cli_bin = resolve_cli_binary(args.cli_bin)
    if ("machine_only" in tracks or "unbin_agent" in tracks) and cli_bin is None:
        print(json.dumps({"error": "RevoReverse CLI binary not found; build first."}), file=sys.stderr)
        return 2

    ghidra_dir = Path(args.ghidra_dir).resolve() if args.ghidra_dir else None
    checkpoint_dir = Path(args.checkpoint_dir).resolve() if args.checkpoint_dir else None
    track_outputs: dict[str, str] = {}
    summary_tracks: dict[str, Any] = {}

    for tr in tracks:
        tr_json = out_dir / f"{out_json.stem}.{tr}.json"
        tr_md = out_dir / f"{out_json.stem}.{tr}.md"
        if tr == "machine_only":
            assert cli_bin is not None
            rep = run_machine_only(
                suite_dir=suite_dir,
                cli_bin=cli_bin,
                cellar_root=Path(args.cellar_root).resolve(),
                cache_root=Path(args.cache_root).resolve(),
                blind_cache_root=Path(args.blind_cache_root).resolve(),
                ghidra_dir=ghidra_dir,
                include_negative_fixtures=not args.no_negative_fixtures,
                timeout_seconds=args.timeout,
                task_ids=task_ids or None,
                max_tasks=args.max_tasks,
            )
            tr_json.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            tr_md.write_text(render_machine_markdown(rep), encoding="utf-8")
        elif tr in {"unbin_agent", "codex_baseline"}:
            rc, rep = run_remote_track_gate_checked(
                suite_dir=suite_dir,
                authorize_remote_eval=bool(args.authorize_remote_eval),
                output_json=tr_json,
                output_md=tr_md,
                min_tasks=args.min_tasks,
                gate_action=args.gate_action,
                track_mode=tr,
                cli_bin=cli_bin,
                cellar_root=Path(args.cellar_root).resolve(),
                cache_root=Path(args.cache_root).resolve(),
                blind_cache_root=Path(args.blind_cache_root).resolve(),
                ghidra_dir=ghidra_dir,
                include_negative_fixtures=not args.no_negative_fixtures,
                model=args.model,
                max_turns=args.max_turns,
                timeout_seconds=args.timeout,
                task_ids=task_ids or None,
                max_tasks=args.max_tasks,
                checkpoint_dir=checkpoint_dir,
                execute_when_ready=bool(args.authorize_remote_eval and args.gate_action == "oss-cloud-blind-eval"),
            )
            if rc != 0:
                out_json.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                return rc
        else:
            print(json.dumps({"error": f"Unknown track in --tracks: {tr}"}), file=sys.stderr)
            return 2

        track_outputs[tr] = str(tr_json)
        summary_tracks[tr] = {
            "submission_json": str(tr_json),
            "evaluated_tasks": rep.get("evaluated_tasks", 0),
            "skipped_missing_artifact_tasks": rep.get("skipped_missing_artifact_tasks", 0),
            "is_mock": rep.get("is_mock", False),
            "tokens_used": rep.get("tokens_used", 0),
            "median_wall_time_ms": rep.get("median_wall_time_ms", 0.0),
            "peak_rss_mb": rep.get("peak_rss_mb", 0.0),
        }

    combined = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now_iso(),
        "source_fingerprint": detect_source_fingerprint(),
        "suite_dir": str(suite_dir),
        "gate_action": args.gate_action,
        "authorization_flag_present": bool(args.authorize_remote_eval),
        "is_mock": False,
        "track_submissions": track_outputs,
        "tracks": summary_tracks,
    }
    out_json.write_text(json.dumps(combined, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_lines = [
        "# Unbin Tri-Track Blind Eval Summary",
        "",
        f"- **Generated At**: `{combined['generated_at']}`",
        f"- **Gate Action**: `{args.gate_action}`",
        "- **is_mock**: `False`",
        "",
        "| Track | Evaluated | Skipped | Median Wall (ms) | Peak RSS (MB) | Tokens |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for tr, info in summary_tracks.items():
        md_lines.append(
            f"| `{tr}` | {info['evaluated_tasks']} | {info['skipped_missing_artifact_tasks']} | {info['median_wall_time_ms']} | {info['peak_rss_mb']} | {info['tokens_used']} |"
        )
    out_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(json.dumps(combined, indent=2))
    return 0


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Reproducible Blind Eval Runner (Task 279 / M9b)")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common_artifact_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--suite-dir", default=str(DEFAULT_SUITE_DIR))
        p.add_argument("--cli-bin", default=None)
        p.add_argument("--cellar-root", default=str(DEFAULT_CELLAR_ROOT))
        p.add_argument("--cache-root", default=str(DEFAULT_CACHE_ROOT))
        p.add_argument("--blind-cache-root", default=str(DEFAULT_BLIND_CACHE_ROOT))
        p.add_argument("--ghidra-dir", default=None)
        p.add_argument("--no-negative-fixtures", action="store_true")
        p.add_argument("--task-id", action="append", default=[])
        p.add_argument("--max-tasks", type=int, default=None)
        p.add_argument("--timeout", type=int, default=120)

    p_mach = sub.add_parser("machine-only", help="Run deterministic machine-only baseline over local artifacts")
    add_common_artifact_args(p_mach)
    p_mach.add_argument("--authorize-remote-eval", action="store_true")
    p_mach.add_argument("--gate-action", default="remote-model-inference")
    p_mach.add_argument("--output-json", required=True)
    p_mach.add_argument("--output-md", required=True)

    for cmd_name, help_text in [
        ("unbin-agent", "Gate-checked real Unbin Agent (codex-cli) blind eval"),
        ("codex-baseline", "Gate-checked real Codex CLI baseline blind eval"),
        ("tri-track", "Gate-checked tri-track blind eval (machine_only, unbin_agent, codex_baseline)"),
    ]:
        p_rem = sub.add_parser(cmd_name, help=help_text)
        add_common_artifact_args(p_rem)
        p_rem.add_argument("--min-tasks", type=int, default=30)
        p_rem.add_argument("--authorize-remote-eval", action="store_true")
        p_rem.add_argument("--gate-action", default="remote-model-inference", choices=["remote-model-inference", "oss-cloud-blind-eval"])
        p_rem.add_argument("--model", default="default")
        p_rem.add_argument("--max-turns", type=int, default=6)
        p_rem.add_argument("--checkpoint-dir", default=None)
        if cmd_name == "tri-track":
            p_rem.add_argument("--tracks", default="machine_only,unbin_agent,codex_baseline")
        p_rem.add_argument("--output-json", required=True)
        p_rem.add_argument("--output-md", required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    suite_dir = Path(args.suite_dir).resolve()
    task_ids = [t for item in args.task_id for t in item.split(",") if t.strip()]

    if args.command == "machine-only":
        cli_bin = resolve_cli_binary(args.cli_bin)
        if cli_bin is None:
            print(json.dumps({"error": "RevoReverse CLI binary not found; build first."}), file=sys.stderr)
            return 2
        report = run_machine_only(
            suite_dir=suite_dir,
            cli_bin=cli_bin,
            cellar_root=Path(args.cellar_root).resolve(),
            cache_root=Path(args.cache_root).resolve(),
            blind_cache_root=Path(args.blind_cache_root).resolve(),
            ghidra_dir=Path(args.ghidra_dir).resolve() if args.ghidra_dir else None,
            include_negative_fixtures=not args.no_negative_fixtures,
            timeout_seconds=args.timeout,
            task_ids=task_ids or None,
            max_tasks=args.max_tasks,
        )
        out_json = Path(args.output_json).resolve()
        out_md = Path(args.output_md).resolve()
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        out_md.write_text(render_machine_markdown(report), encoding="utf-8")
        print(json.dumps({
            "output_json": str(out_json),
            "output_md": str(out_md),
            "evaluated_tasks": report["evaluated_tasks"],
            "skipped_missing_artifact_tasks": report["skipped_missing_artifact_tasks"],
            "coverage_status": report["coverage_status"],
            "is_mock": report["is_mock"],
        }, indent=2))
        return 0

    if args.command in {"unbin-agent", "codex-baseline"}:
        cli_bin = resolve_cli_binary(args.cli_bin)
        rc, report = run_remote_track_gate_checked(
            suite_dir=suite_dir,
            authorize_remote_eval=bool(args.authorize_remote_eval),
            output_json=Path(args.output_json).resolve(),
            output_md=Path(args.output_md).resolve(),
            min_tasks=args.min_tasks,
            gate_action=args.gate_action,
            track_mode="unbin_agent" if args.command == "unbin-agent" else "codex_baseline",
            cli_bin=cli_bin,
            cellar_root=Path(args.cellar_root).resolve(),
            cache_root=Path(args.cache_root).resolve(),
            blind_cache_root=Path(args.blind_cache_root).resolve(),
            ghidra_dir=Path(args.ghidra_dir).resolve() if args.ghidra_dir else None,
            include_negative_fixtures=not args.no_negative_fixtures,
            model=args.model,
            max_turns=args.max_turns,
            timeout_seconds=args.timeout,
            task_ids=task_ids or None,
            max_tasks=args.max_tasks,
            checkpoint_dir=Path(args.checkpoint_dir).resolve() if args.checkpoint_dir else None,
            execute_when_ready=bool(args.authorize_remote_eval and args.gate_action == "oss-cloud-blind-eval"),
        )
        print(json.dumps({
            "runner_status": report.get("runner_status"),
            "overall_verdict": report.get("overall_verdict"),
            "evaluated_tasks": report.get("evaluated_tasks", 0),
            "is_mock": report.get("is_mock", False),
            "output_json": str(Path(args.output_json).resolve()),
        }, indent=2))
        return rc

    return run_tri_track_cli(args, suite_dir, task_ids)


if __name__ == "__main__":
    raise SystemExit(main())
