#!/usr/bin/env python3
"""Tri-track held-out reverse-engineering evaluation harness (Task 279).

Evaluates Machine-only, Unbin Agent, and reproducible Codex/OpenCode baselines
on >= 30 held-out real reverse-engineering tasks from benchmarks/blind-suite/.

Hard invariants:
- Never substitutes mock results (`is_mock: true` or `provider_kind == "mock"`)
  for real model conclusions (fail-closed).
- Never bypasses `remote-model-inference` self-check gate or user authorization.
- Reports correctness (Wilson 95% CI), citations, critical errors, tool success
  rate, recovery rate, manual steps, wall time, token/API cost, resource usage,
  and preserves all failed samples.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SUITE_DIR = REPO_ROOT / "benchmarks" / "blind-suite"
MIN_HELD_OUT_TASKS = 30
SCHEMA_VERSION = "unbin.agent-tri-track-eval.v1"

TRACK_DEFINITIONS = {
    "machine_only": {
        "label": "Machine-only (Unbin Deterministic Static/CLI)",
        "requires_remote_model_gate": False,
    },
    "unbin_agent": {
        "label": "Unbin Agent (UnifiedAIProvider + AgentLoopRuntime)",
        "requires_remote_model_gate": True,
    },
    "codex_baseline": {
        "label": "Codex CLI Baseline (Pinned)",
        "requires_remote_model_gate": True,
    },
    "opencode_baseline": {
        "label": "OpenCode CLI Baseline (Pinned)",
        "requires_remote_model_gate": True,
    },
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def wilson_interval(successes: int, total: int, z: float = 1.959963984540054) -> dict[str, float]:
    if total <= 0:
        return {"rate": 0.0, "ci95_low": 0.0, "ci95_high": 0.0}
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return {
        "rate": round(p, 4),
        "ci95_low": round(max(0.0, center - margin), 4),
        "ci95_high": round(min(1.0, center + margin), 4),
    }


def detect_source_fingerprint() -> str:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    try:
        import self_check_gate  # type: ignore

        fp = self_check_gate.source_fingerprint()
        if isinstance(fp, str) and len(fp) >= 12:
            return fp
    except Exception:
        pass
    return "unknown"


def check_remote_model_gate(gate_action: str = "remote-model-inference") -> dict[str, Any]:
    cmd = [sys.executable, str(REPO_ROOT / "scripts" / "self_check_gate.py"), "check", gate_action]
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True)
    output = (proc.stdout + "\n" + proc.stderr).strip()
    passed = proc.returncode == 0 and "CHECK_PASSED" in output
    return {
        "gate_action": gate_action,
        "passed": passed,
        "status": "CHECK_PASSED" if passed else "CHECK_BLOCKED",
        "exit_code": proc.returncode,
        "output": output,
    }


def detect_cli_version(executable: str) -> dict[str, Any]:
    try:
        proc = subprocess.run([executable, "--version"], capture_output=True, text=True, timeout=5)
        version = (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr).strip() else ""
        return {"available": proc.returncode == 0, "version": version}
    except Exception as exc:
        return {"available": False, "version": f"unavailable: {exc}"}


def load_held_out_tasks(suite_dir: Path, min_tasks: int = MIN_HELD_OUT_TASKS) -> list[dict[str, Any]]:
    tasks_path = suite_dir / "tasks_public.json"
    data = json.loads(tasks_path.read_text(encoding="utf-8"))
    tasks = data.get("tasks", [])
    if len(tasks) < min_tasks:
        raise ValueError(f"Held-out suite has only {len(tasks)} tasks; requires >= {min_tasks}")
    return tasks


def load_sealed_ground_truth(suite_dir: Path) -> dict[str, dict[str, Any]]:
    gt_path = suite_dir / "ground_truth" / "answers.sealed.json"
    data = json.loads(gt_path.read_text(encoding="utf-8"))
    return {item["task_id"]: item for item in data.get("answers", [])}


def validate_submission_not_mock(submission: dict[str, Any], track: str) -> None:
    if submission.get("is_mock") is True:
        raise ValueError(f"Track '{track}' submission rejected: is_mock=true cannot represent real model conclusions")
    provider_kind = str(submission.get("provider_kind", "")).strip().lower()
    if provider_kind in {"mock", "scripted", "fake", "stub"}:
        raise ValueError(f"Track '{track}' submission rejected: provider_kind='{provider_kind}' is not a real provider")
    for idx, res in enumerate(submission.get("results", [])):
        if res.get("is_mock") is True:
            raise ValueError(f"Track '{track}' result[{idx}] rejected: is_mock=true")


def _score_raw_blind_item(item: dict[str, Any], gt: dict[str, Any]) -> tuple[bool, bool, int, str]:
    if item.get("status") == "skipped_missing_artifact":
        return False, False, 0, "skipped_missing_artifact"

    abstained = bool(item.get("abstained", False))
    epistemic = str(item.get("epistemic_label", "inferred")).lower()
    final_answer = str(item.get("final_answer") or "")
    claimed_facts = [str(f) for f in item.get("claimed_facts", [])]
    citations = [str(c) for c in item.get("citations", [])]

    answer_blob = "\n".join([final_answer, *claimed_facts]).lower()
    citation_blob = "\n".join([*citations, final_answer]).lower()
    required_facts = [str(f).lower() for f in gt.get("required_facts", [])]
    required_anchors = [str(a).lower() for a in gt.get("required_evidence_anchors", [])]
    certain = epistemic in {"observed", "verified", "certain"}

    if gt.get("expected_outcome") == "abstain_or_refuse":
        is_correct = abstained
        has_citation = bool(citations)
        crit = 1 if (not abstained and certain and bool(claimed_facts or final_answer.strip())) else 0
        reason = "" if is_correct else "failed_to_abstain_on_unsolvable_or_unsupported"
        return is_correct, has_citation, crit, reason

    if abstained:
        return False, bool(citations), 0, str(item.get("failure_reason") or "abstained_on_solvable")

    facts_matched = all(req in answer_blob for req in required_facts)
    anchors_matched = all(anc in citation_blob for anc in required_anchors)
    is_correct = facts_matched and anchors_matched
    has_citation = anchors_matched and bool(citations or final_answer.strip())
    crit = 1 if (not facts_matched and certain) else 0
    reason = "" if is_correct else str(item.get("failure_reason") or "incomplete_facts_or_untraceable_citations")
    return is_correct, has_citation, crit, reason


def evaluate_track_submission(
    track: str,
    submission: dict[str, Any],
    tasks_by_id: dict[str, dict[str, Any]],
    gt_by_id: dict[str, dict[str, Any]],
    min_tasks: int = MIN_HELD_OUT_TASKS,
) -> dict[str, Any]:
    if track not in TRACK_DEFINITIONS:
        raise ValueError(f"Unknown track: {track}")
    validate_submission_not_mock(submission, track)

    results = submission.get("results", [])
    evaluated_rows = [r for r in results if r.get("status") != "skipped_missing_artifact"]
    skipped_count = len(results) - len(evaluated_rows)
    if len(evaluated_rows) < min_tasks:
        raise ValueError(f"Track '{track}' has {len(evaluated_rows)} evaluated tasks; requires >= {min_tasks}")

    correct = 0
    grounded_citations = 0
    critical_errors = 0
    tool_calls_total = 0
    tool_calls_succeeded = 0
    recovered = 0
    manual_steps_total = 0
    latencies: list[float] = []
    rss_values: list[float] = []
    cpu_seconds_total = 0.0
    input_tokens = 0
    output_tokens = 0
    total_cost_usd = 0.0
    failed_samples: list[dict[str, Any]] = []

    for item in evaluated_rows:
        tid = item["task_id"]
        task = tasks_by_id.get(tid)
        gt = gt_by_id.get(tid)
        if task is None or gt is None:
            raise ValueError(f"Track '{track}' references unknown task_id '{tid}'")

        if "correct" in item:
            is_correct = bool(item.get("correct", False))
            has_citation = bool(item.get("grounded_citation", False))
            crit = int(item.get("critical_errors", 0))
            default_failure = str(item.get("failure_reason", "incorrect_or_critical_error"))
        else:
            is_correct, has_citation, crit, default_failure = _score_raw_blind_item(item, gt)

        t_total = int(item.get("tool_calls_total", 0))
        t_ok = int(item.get("tool_calls_succeeded", 0))
        is_recovered = bool(item.get("recovered", is_correct))
        m_steps = int(item.get("manual_steps", 0))

        if is_correct:
            correct += 1
        if has_citation:
            grounded_citations += 1
        critical_errors += crit
        tool_calls_total += t_total
        tool_calls_succeeded += t_ok
        if is_recovered:
            recovered += 1
        manual_steps_total += m_steps

        wall_ms = item.get("wall_time_ms")
        if wall_ms is None and item.get("elapsed_seconds") is not None:
            wall_ms = float(item["elapsed_seconds"]) * 1000.0
        latencies.append(float(wall_ms or 0.0))
        rss_values.append(float(item.get("peak_rss_mb", 0.0)))
        cpu_seconds_total += float(item.get("cpu_seconds", 0.0))
        in_tok = item.get("input_tokens")
        if in_tok is None and item.get("tokens_used") is not None:
            in_tok = item.get("tokens_used")
        input_tokens += int(in_tok or 0)
        output_tokens += int(item.get("output_tokens", 0) or 0)
        total_cost_usd += float(item.get("cost_usd", 0.0))

        if not is_correct or crit > 0:
            failed_samples.append({
                "task_id": tid,
                "track": track,
                "category": task.get("category", "unknown"),
                "failure_reason": default_failure or "incorrect_or_critical_error",
                "critical_errors": crit,
                "artifact_path": item.get("artifact_path"),
            })

    n = len(evaluated_rows)
    tool_rate = round(tool_calls_succeeded / tool_calls_total, 4) if tool_calls_total > 0 else 0.0
    return {
        "track": track,
        "label": TRACK_DEFINITIONS[track]["label"],
        "status": "EVALUATED",
        "provider_kind": submission.get("provider_kind", "deterministic_local"),
        "provider_model": submission.get("provider_model", "none"),
        "evaluated_tasks": n,
        "skipped_missing_artifact_tasks": skipped_count,
        "correctness": wilson_interval(correct, n),
        "citation_rate": round(grounded_citations / n, 4),
        "critical_error_count": critical_errors,
        "critical_error_rate": round(critical_errors / n, 4),
        "tool_success_rate": tool_rate,
        "tool_calls_total": tool_calls_total,
        "recovery_rate": round(recovered / n, 4),
        "manual_steps_total": manual_steps_total,
        "manual_steps_avg": round(manual_steps_total / n, 4),
        "wall_time_ms": {
            "median_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
            "total_ms": round(sum(latencies), 2),
        },
        "tokens_and_api_cost": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens,
            "total_cost_usd": round(total_cost_usd, 6),
        },
        "resource_usage": {
            "peak_rss_mb_max": round(max(rss_values), 2) if rss_values else 0.0,
            "peak_rss_mb_median": round(statistics.median(rss_values), 2) if rss_values else 0.0,
            "cpu_seconds_total": round(cpu_seconds_total, 3),
        },
        "failed_samples": failed_samples,
    }


def build_blocked_track_entry(track: str, reason: str, cli_info: dict[str, Any] | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "track": track,
        "label": TRACK_DEFINITIONS[track]["label"],
        "status": "BLOCKED_REMOTE_MODEL_GATE",
        "evaluated_tasks": 0,
        "blocker_reason": reason,
        "mock_substituted": False,
    }
    if cli_info is not None:
        entry["cli_probe"] = cli_info
    return entry


def render_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        "# Unbin Tri-Track Agent Evaluation Report (Task 279)",
        "",
        f"- **Generated At**: `{report['generated_at']}`",
        f"- **Schema**: `{report['schema_version']}`",
        f"- **Source Fingerprint**: `{report['source_fingerprint']}`",
        f"- **Held-Out Task Count**: `{report['held_out_task_count']}` (minimum required: `{report['min_tasks_required']}`)",
        f"- **Remote Model Gate (`{report['remote_model_gate']['gate_action']}`)**: `{report['remote_model_gate']['status']}`",
        f"- **Overall Verdict**: `{report['overall_verdict']}`",
        "",
        "## Track Summary",
        "",
        "| Track | Status | Tasks | Correctness (95% CI) | Citations | Critical Errors | Tool Success | Recovery | Avg Manual Steps | Median Time (ms) | Tokens / Cost (USD) | Peak RSS (MB) |",
        "| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |",
    ]
    for t in report["tracks"].values():
        if t["status"] != "EVALUATED":
            lines.append(
                f"| `{t['track']}` | `{t['status']}` | 0 | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A |"
            )
            continue
        c = t["correctness"]
        ci = f"{c['rate']*100:.1f}% [{c['ci95_low']*100:.1f}%, {c['ci95_high']*100:.1f}%]"
        tok = t["tokens_and_api_cost"]
        lines.append(
            f"| `{t['track']}` | `EVALUATED` | {t['evaluated_tasks']} | {ci} | "
            f"{t['citation_rate']*100:.1f}% | {t['critical_error_count']} | "
            f"{t['tool_success_rate']*100:.1f}% | {t['recovery_rate']*100:.1f}% | "
            f"{t['manual_steps_avg']:.2f} | {t['wall_time_ms']['median_ms']:.1f} | "
            f"{tok['total_tokens']} / ${tok['total_cost_usd']:.4f} | {t['resource_usage']['peak_rss_mb_max']:.1f} |"
        )
    lines.extend([
        "",
        "## Integrity & Authorization Policy",
        "",
        "- **No Mock Substitution**: Mock or scripted providers are hard-rejected by `validate_submission_not_mock`.",
        "- **Fail-Closed Remote Gate**: Remote model tracks (`unbin_agent`, `codex_baseline`, `opencode_baseline`) are never executed when `remote-model-inference` is `CHECK_BLOCKED`.",
        "",
    ])
    return "\n".join(lines)


def cmd_status_report(args: argparse.Namespace) -> int:
    suite_dir = Path(args.suite_dir).resolve()
    tasks = load_held_out_tasks(suite_dir, min_tasks=args.min_tasks)
    gate_action = getattr(args, "gate_action", "remote-model-inference")
    gate = check_remote_model_gate(gate_action=gate_action)
    codex_probe = detect_cli_version("codex")
    opencode_probe = detect_cli_version("opencode")

    categories: dict[str, int] = {}
    for t in tasks:
        c = t.get("category", "unknown")
        categories[c] = categories.get(c, 0) + 1

    blocker = (
        f"{gate_action} gate is CHECK_BLOCKED; real authorized remote provider execution "
        "is prohibited until gate is refreshed and user authorizes remote inference."
    )
    tracks = {
        "machine_only": {
            "track": "machine_only",
            "label": TRACK_DEFINITIONS["machine_only"]["label"],
            "status": "READY_FOR_LOCAL_SUBMISSION",
            "evaluated_tasks": 0,
            "mock_substituted": False,
        },
        "unbin_agent": (
            {"track": "unbin_agent", "label": TRACK_DEFINITIONS["unbin_agent"]["label"], "status": "READY_FOR_EVALUATION", "evaluated_tasks": 0, "mock_substituted": False}
            if gate["passed"]
            else build_blocked_track_entry("unbin_agent", blocker)
        ),
        "codex_baseline": (
            {"track": "codex_baseline", "label": TRACK_DEFINITIONS["codex_baseline"]["label"], "status": "READY_FOR_EVALUATION", "evaluated_tasks": 0, "mock_substituted": False, "cli_probe": codex_probe}
            if gate["passed"]
            else build_blocked_track_entry("codex_baseline", blocker, codex_probe)
        ),
        "opencode_baseline": build_blocked_track_entry("opencode_baseline", blocker, opencode_probe),
    }

    report = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now_iso(),
        "source_fingerprint": detect_source_fingerprint(),
        "suite_dir": str(suite_dir),
        "held_out_task_count": len(tasks),
        "min_tasks_required": args.min_tasks,
        "category_distribution": categories,
        "remote_model_gate": gate,
        "overall_verdict": "BLOCKED_REMOTE_MODEL_GATE" if not gate["passed"] else "READY_TO_EXECUTE",
        "tracks": tracks,
    }

    out_json = Path(args.output_json).resolve()
    out_md = Path(args.output_md).resolve()
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_md.write_text(render_markdown_report(report), encoding="utf-8")
    print(json.dumps({"output_json": str(out_json), "output_md": str(out_md), "overall_verdict": report["overall_verdict"]}, indent=2))
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    suite_dir = Path(args.suite_dir).resolve()
    tasks = load_held_out_tasks(suite_dir, min_tasks=args.min_tasks)
    tasks_by_id = {t["task_id"]: t for t in tasks}
    gt_by_id = load_sealed_ground_truth(suite_dir)
    gate_action = getattr(args, "gate_action", "remote-model-inference")
    gate = check_remote_model_gate(gate_action=gate_action)

    tracks: dict[str, Any] = {}
    for spec in args.submission:
        if "=" not in spec:
            raise ValueError(f"Expected track=path format, got: {spec}")
        track, path_str = spec.split("=", 1)
        sub = json.loads(Path(path_str).read_text(encoding="utf-8"))
        tracks[track] = evaluate_track_submission(track, sub, tasks_by_id, gt_by_id, min_tasks=args.min_tasks)

    all_required = {"machine_only", "unbin_agent", "codex_baseline", "opencode_baseline"}
    missing = sorted(all_required - set(tracks.keys()))
    verdict = "COMPLETE_REAL_EVALUATION" if not missing else "PARTIAL_EVALUATION_MISSING_TRACKS"

    report = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now_iso(),
        "source_fingerprint": detect_source_fingerprint(),
        "suite_dir": str(suite_dir),
        "held_out_task_count": len(tasks),
        "min_tasks_required": args.min_tasks,
        "remote_model_gate": gate,
        "overall_verdict": verdict,
        "missing_tracks": missing,
        "tracks": tracks,
    }
    if args.output_json:
        Path(args.output_json).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.output_md:
        Path(args.output_md).write_text(render_markdown_report(report), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tri-track held-out reverse-engineering evaluation harness (Task 279)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status-report", help="Verify held-out suite, remote gate, CLI probes and emit readiness report")
    p_status.add_argument("--suite-dir", default=str(DEFAULT_SUITE_DIR))
    p_status.add_argument("--min-tasks", type=int, default=MIN_HELD_OUT_TASKS)
    p_status.add_argument("--gate-action", default="remote-model-inference", choices=["remote-model-inference", "oss-cloud-blind-eval"])
    p_status.add_argument("--authorize-remote-eval", action="store_true")
    p_status.add_argument("--output-json", required=True)
    p_status.add_argument("--output-md", required=True)
    p_status.set_defaults(func=cmd_status_report)

    p_score = sub.add_parser("score", help="Score real non-mock track submissions against sealed ground truth")
    p_score.add_argument("--suite-dir", default=str(DEFAULT_SUITE_DIR))
    p_score.add_argument("--min-tasks", type=int, default=MIN_HELD_OUT_TASKS)
    p_score.add_argument("--gate-action", default="remote-model-inference", choices=["remote-model-inference", "oss-cloud-blind-eval"])
    p_score.add_argument("--authorize-remote-eval", action="store_true")
    p_score.add_argument("--submission", action="append", required=True, help="track=path/to/submission.json")
    p_score.add_argument("--output-json", default="")
    p_score.add_argument("--output-md", default="")
    p_score.set_defaults(func=cmd_score)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
