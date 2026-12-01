#!/usr/bin/env python3
"""Progressive complexity ratchet and non-destructive worktree/evidence guardrails.

Design invariants:
- Strictly read-only on repository content during `check`: never deletes, moves,
  renames, stages, commits, or runs `git clean` / `git reset`.
- Ratchets historical hotspots: existing large files/methods warn while within
  baseline ceilings, and FAIL if they grow beyond their recorded baseline.
- Enforces stricter limits on newly introduced files/methods so new code lands
  in cohesive modules.
- Enforces separation of temporary evidence, formal acceptance materials, and
  source/fixtures by reporting exact offending paths on failure.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = "unbin.complexity-worktree-guardrails.v1"
DEFAULT_BASELINE_REL = "docs/complexity_guardrails_baseline.json"

DEFAULT_LIMITS = {
    "max_new_file_loc": 1200,
    "max_new_method_loc": 200,
    "hotspot_file_loc": 1200,
    "hotspot_method_loc": 200,
}

SWIFT_FUNC_RE = re.compile(
    r"^\s*(?:(?:public|internal|private|fileprivate|open|static|class|final|override|mutating|nonmutating|nonisolated|convenience|required|@\w+(?:\([^)]*\))?)\s+)*"
    r"(?:func\s+([A-Za-z_][A-Za-z0-9_]*)|(init)\s*\()"
)
PY_DEF_RE = re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")

DISALLOWED_IN_SOURCE_EXTS = {".log", ".png", ".jpg", ".jpeg", ".zip", ".ipa", ".dmg", ".pcap"}
SCAN_ROOTS = ("Sources", "Tests", "scripts")
SKIP_DIR_NAMES = {".git", ".build", "__pycache__", ".swiftpm", "node_modules", ".venv"}


def _count_swift_methods(lines: list[str]) -> list[dict[str, Any]]:
    methods: list[dict[str, Any]] = []
    n = len(lines)
    i = 0
    while i < n:
        line = lines[i]
        m = SWIFT_FUNC_RE.match(line)
        if not m:
            i += 1
            continue
        name = m.group(1) or m.group(2) or "unknown"
        start_line = i + 1
        # Find opening brace of the function body (within next 12 lines for multi-line signatures)
        brace_depth = 0
        found_open = False
        j = i
        sig_limit = min(n, i + 15)
        while j < n:
            cur = lines[j]
            # Strip simple line comments to avoid stray braces in comments
            code_part = cur.split("//", 1)[0]
            for ch in code_part:
                if ch == "{":
                    brace_depth += 1
                    found_open = True
                elif ch == "}":
                    brace_depth -= 1
            if found_open and brace_depth <= 0:
                methods.append(
                    {
                        "name": name,
                        "start_line": start_line,
                        "end_line": j + 1,
                        "loc": (j - i) + 1,
                    }
                )
                break
            if not found_open and j >= sig_limit:
                # Protocol requirement or declaration without body
                break
            j += 1
        i += 1
    return methods


def _count_python_methods(lines: list[str]) -> list[dict[str, Any]]:
    methods: list[dict[str, Any]] = []
    n = len(lines)
    for i, line in enumerate(lines):
        m = PY_DEF_RE.match(line)
        if not m:
            continue
        indent = len(m.group(1).expandtabs(4))
        name = m.group(2)
        end_idx = i
        for j in range(i + 1, n):
            raw = lines[j]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            cur_indent = len(raw[: len(raw) - len(raw.lstrip(" \t"))].expandtabs(4))
            if cur_indent <= indent:
                break
            end_idx = j
        methods.append(
            {
                "name": name,
                "start_line": i + 1,
                "end_line": end_idx + 1,
                "loc": (end_idx - i) + 1,
            }
        )
    return methods


def analyze_source_file(path: Path, repo_root: Path) -> dict[str, Any]:
    rel = path.relative_to(repo_root).as_posix()
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    loc = len(lines)
    if path.suffix == ".swift":
        methods = _count_swift_methods(lines)
    elif path.suffix == ".py":
        methods = _count_python_methods(lines)
    else:
        methods = []
    max_method = max(methods, key=lambda item: item["loc"], default=None)
    return {
        "path": rel,
        "loc": loc,
        "max_method_loc": max_method["loc"] if max_method else 0,
        "max_method_name": max_method["name"] if max_method else "",
        "max_method_line": max_method["start_line"] if max_method else 0,
    }


def collect_code_metrics(repo_root: Path) -> dict[str, dict[str, Any]]:
    metrics: dict[str, dict[str, Any]] = {}
    for root_name in SCAN_ROOTS:
        root_dir = repo_root / root_name
        if not root_dir.is_dir():
            continue
        for p in sorted(root_dir.rglob("*")):
            if not p.is_file():
                continue
            if any(part in SKIP_DIR_NAMES for part in p.parts):
                continue
            if p.suffix not in {".swift", ".py"}:
                continue
            info = analyze_source_file(p, repo_root)
            metrics[info["path"]] = info
    return metrics


def build_baseline(repo_root: Path, limits: dict[str, int] | None = None) -> dict[str, Any]:
    eff_limits = dict(DEFAULT_LIMITS)
    if limits:
        eff_limits.update(limits)
    metrics = collect_code_metrics(repo_root)
    hotspots: dict[str, dict[str, Any]] = {}
    for rel, info in sorted(metrics.items()):
        if (
            info["loc"] > eff_limits["hotspot_file_loc"]
            or info["max_method_loc"] > eff_limits["hotspot_method_loc"]
        ):
            hotspots[rel] = {
                "max_loc": info["loc"],
                "max_method_loc": info["max_method_loc"],
                "max_method_name": info["max_method_name"],
                "max_method_line": info["max_method_line"],
            }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"),
        "limits": eff_limits,
        "tracked_file_count": len(metrics),
        "hotspot_count": len(hotspots),
        "hotspots": hotspots,
    }


def check_worktree_separation(repo_root: Path) -> dict[str, Any]:
    violations: list[dict[str, str]] = []
    # Check Sources/ and Tests/ for misplaced logs, screenshots, or archives outside Fixtures/
    for root_name in ("Sources", "Tests"):
        root_dir = repo_root / root_name
        if not root_dir.is_dir():
            continue
        for p in sorted(root_dir.rglob("*")):
            if not p.is_file():
                continue
            if any(part in SKIP_DIR_NAMES for part in p.parts):
                continue
            rel = p.relative_to(repo_root).as_posix()
            if "/Fixtures/" in f"/{rel}" or "/fixtures/" in f"/{rel}":
                continue
            if p.suffix.lower() in DISALLOWED_IN_SOURCE_EXTS:
                violations.append(
                    {
                        "kind": "misplaced_artifact_in_source_tree",
                        "path": rel,
                        "message": f"Temporary/formal artifact ({p.suffix}) must not be placed under {root_name}/ outside Fixtures/.",
                    }
                )

    # Check scripts/ for misplaced formal evidence or temporary logs/screenshots
    scripts_dir = repo_root / "scripts"
    if scripts_dir.is_dir():
        for p in sorted(scripts_dir.rglob("*")):
            if not p.is_file():
                continue
            if any(part in SKIP_DIR_NAMES for part in p.parts):
                continue
            rel = p.relative_to(repo_root).as_posix()
            if p.suffix.lower() in DISALLOWED_IN_SOURCE_EXTS:
                violations.append(
                    {
                        "kind": "misplaced_artifact_in_scripts",
                        "path": rel,
                        "message": f"Temporary/formal artifact ({p.suffix}) must not be placed under scripts/.",
                    }
                )

    # Check git dirty state truthfully (read-only)
    git_dirty_count = None
    try:
        out = subprocess.check_output(
            ["git", "status", "--porcelain"],
            cwd=str(repo_root),
            text=True,
            stderr=subprocess.DEVNULL,
        )
        git_dirty_count = len([ln for ln in out.splitlines() if ln.strip()])
    except Exception:
        git_dirty_count = None

    return {
        "ok": len(violations) == 0,
        "violation_count": len(violations),
        "violations": violations,
        "git_dirty_entries": git_dirty_count,
    }


def evaluate_guardrails(repo_root: Path, baseline: dict[str, Any]) -> dict[str, Any]:
    limits = dict(DEFAULT_LIMITS)
    limits.update(baseline.get("limits", {}))
    hotspots: dict[str, dict[str, Any]] = baseline.get("hotspots", {})

    metrics = collect_code_metrics(repo_root)
    failures: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    for rel, info in sorted(metrics.items()):
        loc = info["loc"]
        m_loc = info["max_method_loc"]
        m_name = info["max_method_name"]
        m_line = info["max_method_line"]

        if rel in hotspots:
            ceil_loc = int(hotspots[rel]["max_loc"])
            ceil_m_loc = int(hotspots[rel]["max_method_loc"])
            if loc > ceil_loc:
                failures.append(
                    {
                        "kind": "hotspot_file_grew",
                        "path": rel,
                        "current_loc": loc,
                        "baseline_max_loc": ceil_loc,
                        "message": f"Hotspot file grew: {rel} ({loc} LOC > baseline {ceil_loc} LOC).",
                    }
                )
            if m_loc > ceil_m_loc:
                failures.append(
                    {
                        "kind": "hotspot_method_grew",
                        "path": rel,
                        "method": m_name,
                        "line": m_line,
                        "current_method_loc": m_loc,
                        "baseline_max_method_loc": ceil_m_loc,
                        "message": (
                            f"Hotspot method grew: {rel}:{m_line} `{m_name}` "
                            f"({m_loc} LOC > baseline {ceil_m_loc} LOC)."
                        ),
                    }
                )
            if (
                loc <= ceil_loc
                and m_loc <= ceil_m_loc
                and (loc > limits["hotspot_file_loc"] or m_loc > limits["hotspot_method_loc"])
            ):
                warnings.append(
                    {
                        "kind": "historical_hotspot",
                        "path": rel,
                        "loc": loc,
                        "max_method_loc": m_loc,
                        "max_method_name": m_name,
                        "message": (
                            f"Historical hotspot within baseline: {rel} "
                            f"(loc={loc}/{ceil_loc}, max_method={m_loc}/{ceil_m_loc} `{m_name}`)."
                        ),
                    }
                )
        else:
            if loc > limits["max_new_file_loc"]:
                failures.append(
                    {
                        "kind": "new_file_exceeds_limit",
                        "path": rel,
                        "current_loc": loc,
                        "limit_loc": limits["max_new_file_loc"],
                        "message": f"File exceeds new-file limit: {rel} ({loc} LOC > {limits['max_new_file_loc']} LOC).",
                    }
                )
            if m_loc > limits["max_new_method_loc"]:
                failures.append(
                    {
                        "kind": "new_method_exceeds_limit",
                        "path": rel,
                        "method": m_name,
                        "line": m_line,
                        "current_method_loc": m_loc,
                        "limit_method_loc": limits["max_new_method_loc"],
                        "message": (
                            f"Method exceeds new-method limit: {rel}:{m_line} `{m_name}` "
                            f"({m_loc} LOC > {limits['max_new_method_loc']} LOC)."
                        ),
                    }
                )

    worktree = check_worktree_separation(repo_root)
    for v in worktree["violations"]:
        failures.append(v)

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": len(failures) == 0,
        "scanned_files": len(metrics),
        "failure_count": len(failures),
        "warning_count": len(warnings),
        "failures": failures,
        "warnings": warnings,
        "worktree": worktree,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Progressive complexity ratchet and non-destructive worktree/evidence guardrails."
    )
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    sub = parser.add_subparsers(dest="command", required=True)

    p_base = sub.add_parser("baseline", help="Generate or ratchet down the complexity baseline JSON.")
    p_base.add_argument("--output", type=Path, default=None)

    p_check = sub.add_parser("check", help="Run complexity ratchet and worktree separation checks.")
    p_check.add_argument("--baseline", type=Path, default=None)
    p_check.add_argument("--json", action="store_true", dest="as_json")

    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    if args.command == "baseline":
        out_path = (args.output or (repo_root / DEFAULT_BASELINE_REL)).resolve()
        data = build_baseline(repo_root)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    "ok": True,
                    "output": str(out_path),
                    "tracked_file_count": data["tracked_file_count"],
                    "hotspot_count": data["hotspot_count"],
                },
                ensure_ascii=False,
            )
        )
        return 0

    if args.command == "check":
        baseline_path = (args.baseline or (repo_root / DEFAULT_BASELINE_REL)).resolve()
        if not baseline_path.is_file():
            print(f"ERROR: baseline file not found: {baseline_path}", file=sys.stderr)
            return 2
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        report = evaluate_guardrails(repo_root, baseline)
        if args.as_json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            status = "PASS" if report["ok"] else "FAIL"
            print(
                f"GUARDRAILS_{status} | scanned_files={report['scanned_files']} "
                f"| failures={report['failure_count']} | warnings={report['warning_count']} "
                f"| git_dirty_entries={report['worktree']['git_dirty_entries']}"
            )
            for f in report["failures"]:
                print(f"  [FAIL] {f['message']}")
            for w in report["warnings"][:10]:
                print(f"  [WARN] {w['message']}")
            if len(report["warnings"]) > 10:
                print(f"  [WARN] ... and {len(report['warnings']) - 10} more historical hotspots")
        return 0 if report["ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
