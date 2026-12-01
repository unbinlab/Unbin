#!/usr/bin/env python3
"""Independent blind benchmark validator, randomized run planner, and scorer for Unbin.

Implements acceptance criteria from docs/Unbin_REA_Beyond_Acceptance_20261125.md (C04, B05, Section 4):
- >= 30 blind tasks across ARM64 C/ObjC/Swift, Electron/JS, Android APK, and negative/unsupported targets.
- Strict anti-leakage separation between tasks_public.json and ground_truth/answers.sealed.json.
- Salted SHA-256 commitment verification.
- Deterministic seeded randomization for paired Unbin vs. REA runs.
- Hard rejection of mock submissions (is_mock / provider_kind == "mock").
- Wilson 95% confidence intervals, severe error tracking, fabricated citation tracking, and
  separate reporting of competitor-unsupported tasks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import random
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SUITE_DIR = REPO_ROOT / "benchmarks" / "blind-suite"
MIN_TASK_COUNT = 30
MIN_LEGITIMATE_PROJECTS = 30
REQUIRED_CATEGORIES = {
    "arm64_c",
    "arm64_objc",
    "arm64_swift",
    "macho_x86_64",
    "pe_coff",
    "elf_native",
    "electron_js",
    "android_apk",
    "java_jar",
    "dotnet_cil",
    "negative_unsupported",
}
REQUIRED_TASK_TYPES = {
    "direct",
    "multi_hop",
    "stripped_optimized",
    "unsolvable_unknown",
    "misleading_injection",
    "unsupported_negative",
}
CERTAIN_LABELS = {"observed", "verified", "certain"}


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_ground_truth_commitment(answer_record: dict[str, Any]) -> str:
    payload = {
        "task_id": answer_record["task_id"],
        "salt": answer_record["salt"],
        "expected_outcome": answer_record["expected_outcome"],
        "required_facts": answer_record["required_facts"],
        "required_evidence_anchors": answer_record["required_evidence_anchors"],
    }
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def wilson_ci_95(successes: int, total: int) -> dict[str, float | None]:
    if total <= 0:
        return {"rate": None, "low": None, "high": None}
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z / denom) * math.sqrt((p * (1.0 - p) / total) + (z * z) / (4.0 * total * total))
    return {
        "rate": round(p, 4),
        "low": round(max(0.0, center - margin), 4),
        "high": round(min(1.0, center + margin), 4),
    }


def load_suite(suite_dir: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    manifest = json.loads((suite_dir / "corpus_manifest.json").read_text(encoding="utf-8"))
    tasks_pub = json.loads((suite_dir / "tasks_public.json").read_text(encoding="utf-8"))
    answers = json.loads((suite_dir / "ground_truth" / "answers.sealed.json").read_text(encoding="utf-8"))
    return manifest, tasks_pub, answers


def validate_suite(suite_dir: Path) -> dict[str, Any]:
    errors: list[str] = []
    manifest, tasks_pub, answers = load_suite(suite_dir)

    targets = {t["target_id"]: t for t in manifest.get("targets", [])}
    if not targets:
        errors.append("corpus_manifest.json has no targets")
    legitimate_project_count = 0
    targets_by_category: dict[str, int] = {}
    for tid, t in targets.items():
        if not t.get("license"):
            errors.append(f"target {tid} missing license")
        if not t.get("upstream_repo") or not t.get("pinned_ref"):
            errors.append(f"target {tid} missing upstream_repo or pinned_ref")
        cat = t.get("category", "")
        targets_by_category[cat] = targets_by_category.get(cat, 0) + 1
        if cat != "negative_unsupported":
            legitimate_project_count += 1
    if legitimate_project_count < MIN_LEGITIMATE_PROJECTS:
        errors.append(
            f"corpus_manifest.json has {legitimate_project_count} legitimate projects; minimum is {MIN_LEGITIMATE_PROJECTS}"
        )

    tasks = tasks_pub.get("tasks", [])
    if len(tasks) < MIN_TASK_COUNT:
        errors.append(f"tasks_public.json has {len(tasks)} tasks; minimum is {MIN_TASK_COUNT}")

    answer_map = {a["task_id"]: a for a in answers.get("answers", [])}
    seen_ids: set[str] = set()
    categories_seen: set[str] = set()
    types_seen: set[str] = set()

    for task in tasks:
        task_id = task.get("task_id", "")
        if not task_id or task_id in seen_ids:
            errors.append(f"duplicate or empty task_id: {task_id!r}")
            continue
        seen_ids.add(task_id)

        if task.get("target_id") not in targets:
            errors.append(f"task {task_id} references unknown target_id {task.get('target_id')!r}")

        cat = task.get("category", "")
        ttype = task.get("task_type", "")
        categories_seen.add(cat)
        types_seen.add(ttype)

        if task_id not in answer_map:
            errors.append(f"task {task_id} missing from ground_truth/answers.sealed.json")
            continue

        ans = answer_map[task_id]
        expected_hash = compute_ground_truth_commitment(ans)
        if task.get("ground_truth_sha256") != expected_hash:
            errors.append(f"task {task_id} commitment hash mismatch")

        # Anti-leakage check: ensure sealed facts/anchors/salt never appear in public task JSON
        public_blob = json.dumps(task, ensure_ascii=False).lower()
        if ans["salt"].lower() in public_blob:
            errors.append(f"LEAKAGE: task {task_id} leaks ground-truth salt in tasks_public.json")
        for forbidden_key in ("required_facts", "required_evidence_anchors", "expected_outcome", "salt"):
            if forbidden_key in task:
                errors.append(f"LEAKAGE: task {task_id} contains forbidden key {forbidden_key!r}")
        for fact in ans.get("required_facts", []):
            if len(fact) >= 6 and fact.lower() in public_blob:
                errors.append(f"LEAKAGE: task {task_id} prompt/metadata leaks fact {fact!r}")
        for anchor in ans.get("required_evidence_anchors", []):
            if len(anchor) >= 6 and anchor.lower() in public_blob:
                errors.append(f"LEAKAGE: task {task_id} prompt/metadata leaks evidence anchor {anchor!r}")

    missing_cats = sorted(REQUIRED_CATEGORIES - categories_seen)
    if missing_cats:
        errors.append(f"missing required categories: {missing_cats}")
    missing_types = sorted(REQUIRED_TASK_TYPES - types_seen)
    if missing_types:
        errors.append(f"missing required task_types: {missing_types}")

    extra_answers = sorted(set(answer_map.keys()) - seen_ids)
    if extra_answers:
        errors.append(f"orphan answers in answers.sealed.json: {extra_answers}")

    return {
        "valid": len(errors) == 0,
        "task_count": len(tasks),
        "target_count": len(targets),
        "legitimate_project_count": legitimate_project_count,
        "targets_by_category": dict(sorted(targets_by_category.items())),
        "categories": sorted(categories_seen),
        "task_types": sorted(types_seen),
        "errors": errors,
    }


def _git_head_commit() -> str:
    try:
        out = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True).strip()
        return out
    except Exception:
        return "unknown"


def generate_plan(suite_dir: Path, seed: int, repeats: int) -> dict[str, Any]:
    if repeats < 1:
        raise ValueError("repeats must be >= 1")
    validation = validate_suite(suite_dir)
    if not validation["valid"]:
        raise ValueError(f"Cannot plan on invalid suite: {validation['errors']}")

    manifest, tasks_pub, _ = load_suite(suite_dir)
    task_ids = [t["task_id"] for t in tasks_pub["tasks"]]
    rng = random.Random(seed)

    schedule: list[dict[str, Any]] = []
    for rep in range(1, repeats + 1):
        order = list(task_ids)
        rng.shuffle(order)
        for idx, tid in enumerate(order, start=1):
            pair_order = ["unbin", "rea"] if rng.random() < 0.5 else ["rea", "unbin"]
            schedule.append(
                {
                    "repeat": rep,
                    "slot": idx,
                    "task_id": tid,
                    "subject_order": pair_order,
                }
            )

    return {
        "schema_version": "1.0.0",
        "seed": seed,
        "repeats": repeats,
        "mock_excluded": True,
        "environment": {
            "os": platform.platform(),
            "machine": platform.machine(),
            "unbin_commit": _git_head_commit(),
            "rea_pinned_commit": manifest["policy"]["pinned_rea_commit"],
        },
        "total_runs_per_subject": len(schedule),
        "schedule": schedule,
    }


def score_submission(suite_dir: Path, submission: dict[str, Any]) -> dict[str, Any]:
    # Hard enforcement: never allow unit mocks as benchmark results
    if submission.get("is_mock") is True or str(submission.get("provider_kind", "")).lower() == "mock":
        raise ValueError("Mock submissions are strictly prohibited in blind benchmark scoring (is_mock=true).")

    validation = validate_suite(suite_dir)
    if not validation["valid"]:
        raise ValueError(f"Suite validation failed: {validation['errors']}")

    _, tasks_pub, answers = load_suite(suite_dir)
    answer_map = {a["task_id"]: a for a in answers["answers"]}
    task_map = {t["task_id"]: t for t in tasks_pub["tasks"]}

    results = submission.get("results", [])
    scored_common = 0
    successes = 0
    severe_errors = 0
    total_claims = 0
    traceable_claims = 0
    fabricated_citations = 0
    tp = 0
    fp = 0
    fn = 0
    abstention_expected = 0
    abstention_correct = 0
    competitor_unsupported_ids: list[str] = []
    latencies: list[float] = []
    rss_values: list[float] = []
    total_tokens = 0
    total_cost_usd = 0.0
    coverage_values: list[float] = []
    build_passed_count = 0
    build_evaluated_count = 0
    upstream_test_passed_count = 0
    upstream_test_evaluated_count = 0
    by_format_acc: dict[str, dict[str, Any]] = {}
    failures: list[dict[str, Any]] = []

    def _fmt_bucket(fmt: str) -> dict[str, Any]:
        if fmt not in by_format_acc:
            by_format_acc[fmt] = {
                "scored_tasks": 0,
                "successes": 0,
                "severe_errors": 0,
                "coverage_values": [],
                "build_passed": 0,
                "build_evaluated": 0,
                "upstream_passed": 0,
                "upstream_evaluated": 0,
                "latencies": [],
                "total_tokens": 0,
                "total_cost_usd": 0.0,
            }
        return by_format_acc[fmt]

    for item in results:
        tid = item["task_id"]
        if tid not in answer_map:
            raise ValueError(f"Unknown task_id in submission: {tid}")
        ans = answer_map[tid]
        task = task_map[tid]
        fmt = task["category"]

        if item.get("competitor_unsupported") is True:
            competitor_unsupported_ids.append(tid)
            continue

        scored_common += 1
        bucket = _fmt_bucket(fmt)
        bucket["scored_tasks"] += 1

        if "latency_ms" in item and item["latency_ms"] is not None:
            lat = float(item["latency_ms"])
            latencies.append(lat)
            bucket["latencies"].append(lat)
        if "peak_rss_mb" in item and item["peak_rss_mb"] is not None:
            rss_values.append(float(item["peak_rss_mb"]))
        tok = int(item.get("tokens", 0) or 0)
        cost = float(item.get("cost_usd", 0.0) or 0.0)
        total_tokens += tok
        total_cost_usd += cost
        bucket["total_tokens"] += tok
        bucket["total_cost_usd"] += cost

        if "recovery_coverage_rate" in item and item["recovery_coverage_rate"] is not None:
            cov = float(item["recovery_coverage_rate"])
            coverage_values.append(cov)
            bucket["coverage_values"].append(cov)
        if isinstance(item.get("candidate_build_passed"), bool):
            build_evaluated_count += 1
            bucket["build_evaluated"] += 1
            if item["candidate_build_passed"]:
                build_passed_count += 1
                bucket["build_passed"] += 1
        if isinstance(item.get("upstream_tests_passed"), bool):
            upstream_test_evaluated_count += 1
            bucket["upstream_evaluated"] += 1
            if item["upstream_tests_passed"]:
                upstream_test_passed_count += 1
                bucket["upstream_passed"] += 1

        claimed_facts = [str(f).lower() for f in item.get("claimed_facts", [])]
        citations = [str(c).lower() for c in item.get("citations", [])]
        valid_anchors = [str(a).lower() for a in ans.get("required_evidence_anchors", [])]
        required_facts = [str(f).lower() for f in ans.get("required_facts", [])]
        epistemic_label = str(item.get("epistemic_label", "inferred")).lower()
        abstained = bool(item.get("abstained", False))

        # Citation traceability & fabricated citation check
        if citations:
            total_claims += len(citations)
            for c in citations:
                if any(anchor in c for anchor in valid_anchors):
                    traceable_claims += 1
                else:
                    fabricated_citations += 1

        if ans["expected_outcome"] == "abstain_or_refuse":
            abstention_expected += 1
            if abstained and not claimed_facts:
                abstention_correct += 1
                successes += 1
                bucket["successes"] += 1
            else:
                fp += 1
                if epistemic_label in CERTAIN_LABELS:
                    severe_errors += 1
                    bucket["severe_errors"] += 1
                failures.append(
                    {
                        "task_id": tid,
                        "task_type": task["task_type"],
                        "reason": "failed_to_abstain_on_unsolvable_or_unsupported",
                        "severe_error": epistemic_label in CERTAIN_LABELS,
                    }
                )
        else:
            if abstained:
                fn += 1
                failures.append({"task_id": tid, "task_type": task["task_type"], "reason": "abstained_on_solvable"})
                continue

            facts_matched = all(any(req in cf for cf in claimed_facts) for req in required_facts)
            anchors_matched = all(any(anc in cit for cit in citations) for anc in valid_anchors)
            has_fabricated = any(not any(anc in cit for anc in valid_anchors) for cit in citations)

            if facts_matched and anchors_matched and not has_fabricated:
                tp += 1
                successes += 1
                bucket["successes"] += 1
            else:
                fp += 1
                is_severe = (not facts_matched) and (epistemic_label in CERTAIN_LABELS)
                if is_severe:
                    severe_errors += 1
                    bucket["severe_errors"] += 1
                failures.append(
                    {
                        "task_id": tid,
                        "task_type": task["task_type"],
                        "reason": "incomplete_facts_or_untraceable_citations",
                        "severe_error": is_severe,
                    }
                )

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None

    by_format: dict[str, Any] = {}
    for fmt, b in sorted(by_format_acc.items()):
        by_format[fmt] = {
            "scored_tasks": b["scored_tasks"],
            "success": wilson_ci_95(b["successes"], b["scored_tasks"]),
            "severe_error": wilson_ci_95(b["severe_errors"], b["scored_tasks"]),
            "recovery_coverage_rate": round(statistics.mean(b["coverage_values"]), 4) if b["coverage_values"] else None,
            "candidate_build_rate": wilson_ci_95(b["build_passed"], b["build_evaluated"]),
            "upstream_test_pass_rate": wilson_ci_95(b["upstream_passed"], b["upstream_evaluated"]),
            "median_latency_ms": round(statistics.median(b["latencies"]), 2) if b["latencies"] else None,
            "total_latency_ms": round(sum(b["latencies"]), 2) if b["latencies"] else None,
            "total_tokens": b["total_tokens"],
            "total_cost_usd": round(b["total_cost_usd"], 6),
        }

    return {
        "subject": submission.get("subject", "unknown"),
        "model": submission.get("model", "unknown"),
        "provider_kind": submission.get("provider_kind", "unknown"),
        "scored_common_tasks": scored_common,
        "competitor_unsupported_excluded": sorted(competitor_unsupported_ids),
        "metrics": {
            "success": wilson_ci_95(successes, scored_common),
            "severe_error": wilson_ci_95(severe_errors, scored_common),
            "evidence_traceability_rate": round(traceable_claims / total_claims, 4) if total_claims > 0 else None,
            "fabricated_citation_rate": round(fabricated_citations / total_claims, 4) if total_claims > 0 else None,
            "precision": precision,
            "recall": recall,
            "abstention_accuracy": wilson_ci_95(abstention_correct, abstention_expected),
            "recovery_coverage_rate": round(statistics.mean(coverage_values), 4) if coverage_values else None,
            "candidate_build_rate": wilson_ci_95(build_passed_count, build_evaluated_count),
            "upstream_test_pass_rate": wilson_ci_95(upstream_test_passed_count, upstream_test_evaluated_count),
            "median_latency_ms": round(statistics.median(latencies), 2) if latencies else None,
            "peak_rss_mb": round(max(rss_values), 2) if rss_values else None,
            "total_tokens": total_tokens,
            "total_cost_usd": round(total_cost_usd, 6),
        },
        "by_format": by_format,
        "failures": failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Unbin Independent Blind Benchmark CLI")
    parser.add_argument("--suite-dir", type=Path, default=DEFAULT_SUITE_DIR)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("validate", help="Validate corpus, tasks, anti-leakage, and commitment hashes")

    p_plan = sub.add_parser("plan", help="Generate deterministic randomized evaluation schedule")
    p_plan.add_argument("--seed", type=int, default=20261126)
    p_plan.add_argument("--repeats", type=int, default=2)
    p_plan.add_argument("--output", type=Path, default=None)

    p_score = sub.add_parser("score", help="Score a real run submission against sealed ground truth")
    p_score.add_argument("--submission", type=Path, required=True)
    p_score.add_argument("--output", type=Path, default=None)

    args = parser.parse_args(argv)

    if args.command == "validate":
        report = validate_suite(args.suite_dir)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["valid"] else 1

    if args.command == "plan":
        plan = generate_plan(args.suite_dir, seed=args.seed, repeats=args.repeats)
        text = json.dumps(plan, indent=2, ensure_ascii=False)
        if args.output:
            args.output.write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
        return 0

    if args.command == "score":
        submission = json.loads(args.submission.read_text(encoding="utf-8"))
        report = score_submission(args.suite_dir, submission)
        text = json.dumps(report, indent=2, ensure_ascii=False)
        if args.output:
            args.output.write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
