#!/usr/bin/env python3
"""Read-only workspace output inventory and unified run-id + source-fingerprint manifest layout.

Non-destructive by design:
- Never deletes, moves, or renames any existing repository files.
- Indexes evidence by relative path + SHA-256 without copying large logs or screenshots.
- Preserves RevoBuildDirty truthfully.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
import plistlib
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = "unbin.evidence-run-manifest.v1"
INVENTORY_SCHEMA_VERSION = "unbin.workspace-output-inventory.v1"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def get_source_fingerprint(repo_root: Path) -> str:
    scripts_dir = str(repo_root / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    try:
        import self_check_gate  # type: ignore

        fp = self_check_gate.source_fingerprint()
        if isinstance(fp, str) and len(fp) == 64:
            return fp
    except Exception:
        pass
    # Fallback for isolated test repos without scripts/self_check_gate.py
    h = hashlib.sha256()
    for p in sorted(repo_root.rglob("*")):
        if p.is_file() and ".git" not in p.parts:
            rel = p.relative_to(repo_root).as_posix()
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            h.update(sha256_file(p).encode("ascii"))
            h.update(b"\n")
    return h.hexdigest()


def get_git_head(repo_root: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(repo_root), text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        return "unknown"


def read_app_build_metadata(repo_root: Path) -> dict[str, Any]:
    plist_path = repo_root / "dist" / "unbin.app" / "Contents" / "Info.plist"
    if not plist_path.is_file():
        return {"present": False}
    try:
        with plist_path.open("rb") as f:
            data = plistlib.load(f)
        return {
            "present": True,
            "path": "dist/unbin.app/Contents/Info.plist",
            "RevoBuildDirty": bool(data.get("RevoBuildDirty", False)),
            "RevoBuildCommit": str(data.get("RevoBuildCommit", "")),
            "CFBundleShortVersionString": str(data.get("CFBundleShortVersionString", "")),
        }
    except Exception as exc:
        return {"present": True, "error": str(exc)}


def classify_path(rel_path: str) -> str:
    p = rel_path.replace("\\", "/")
    name = Path(p).name

    # Input fixtures
    if (
        p.startswith("benchmarks/blind-suite/")
        or p.startswith("benchmarks/fixtures/")
        or "/Fixtures/" in p
        or "/fixtures/" in p
    ):
        return "input_fixtures"

    # Formal evidence
    if (
        p.startswith("benchmarks/self-check-results/")
        or p.startswith("benchmarks/release-item-")
        or p.startswith("benchmarks/release-full-regression-")
        or p.startswith("benchmarks/rea-comparison-")
        or p.startswith("benchmarks/perf-scale-baseline-")
        or p.startswith("benchmarks/task233-")
        or p in {
            "docs/StableReleaseReadiness20.json",
            "docs/StableReleaseReadiness20.md",
            "docs/AutomatedReleaseCandidate.json",
            "docs/self-check-gates.json",
        }
        or (p.startswith("docs/SBOM_") and p.endswith(".cdx.json"))
        or p.startswith("docs/REA_Support_Matrix_")
        or p.startswith("docs/REA_Comparison_")
        or p.startswith("docs/REA_Beyond_Gap_Audit_")
        or p.startswith("docs/Extended_Formats_And_Arch_Feasibility_Audit_")
        or p.startswith("docs/Cross_Platform_Core_Feasibility_")
        or p.startswith("docs/Workspace_Output_Inventory_")
    ):
        return "formal_evidence"

    # Temporary run output
    if (
        p.startswith("benchmarks/runs/")
        or p.startswith("benchmarks/gui-")
        or p.startswith("benchmarks/item142-raw-")
        or p.startswith("dist/")
    ):
        return "temporary_run_output"

    # Benchmark scripts are source code; other benchmark artifacts are temporary run outputs
    if p.startswith("benchmarks/"):
        if name.endswith((".py", ".sh", ".swift", ".c", ".h")):
            return "source_code"
        if name.endswith(".md"):
            return "documentation_and_config"
        return "temporary_run_output"

    # Source code
    if (
        p.startswith("Sources/")
        or p.startswith("Tests/")
        or p.startswith("scripts/")
        or p.startswith("sdk/")
        or p.startswith("adapters/")
        or p.startswith("Keylight/")
        or p in {"Package.swift", "Package.resolved"}
    ):
        return "source_code"

    return "documentation_and_config"


def collect_workspace_inventory(repo_root: Path) -> dict[str, Any]:
    raw = subprocess.check_output(
        ["git", "status", "--porcelain", "-uall"],
        cwd=str(repo_root),
        text=True,
    )
    tracked_modified: list[dict[str, str]] = []
    untracked: list[dict[str, str]] = []

    for line in raw.splitlines():
        if not line:
            continue
        code = line[:2]
        rel = line[3:]
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1]
        cat = classify_path(rel)
        entry = {"path": rel, "status": code.strip() or code, "category": cat}
        if code == "??":
            untracked.append(entry)
        else:
            tracked_modified.append(entry)

    tracked_by_cat = collections.Counter(e["category"] for e in tracked_modified)
    untracked_by_cat = collections.Counter(e["category"] for e in untracked)
    combined_by_cat = tracked_by_cat + untracked_by_cat

    benchmarks_subdirs: collections.Counter[str] = collections.Counter()
    for e in tracked_modified + untracked:
        if e["path"].startswith("benchmarks/"):
            parts = e["path"].split("/")
            sub = parts[1] if len(parts) > 2 else "<root-file>"
            benchmarks_subdirs[sub] += 1

    fp = get_source_fingerprint(repo_root)
    head = get_git_head(repo_root)
    app_meta = read_app_build_metadata(repo_root)
    worktree_dirty = bool(tracked_modified or untracked)

    return {
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"),
        "repo_root": str(repo_root),
        "git_head": head,
        "source_fingerprint": fp,
        "revo_build_dirty": worktree_dirty,
        "app_info_plist_metadata": app_meta,
        "non_destructive_guarantee": "Read-only inventory; no files deleted, moved, or renamed.",
        "summary": {
            "tracked_modified_count": len(tracked_modified),
            "untracked_count": len(untracked),
            "total_changed_or_untracked": len(tracked_modified) + len(untracked),
            "tracked_by_category": dict(sorted(tracked_by_cat.items())),
            "untracked_by_category": dict(sorted(untracked_by_cat.items())),
            "combined_by_category": dict(sorted(combined_by_cat.items())),
            "benchmarks_total": sum(benchmarks_subdirs.values()),
            "benchmarks_by_subdir": dict(benchmarks_subdirs.most_common(25)),
        },
        "tracked_modified": tracked_modified,
        "untracked_sample_by_category": {
            cat: [e["path"] for e in untracked if e["category"] == cat][:15]
            for cat in sorted(untracked_by_cat.keys())
        },
    }


def render_inventory_markdown(inv: dict[str, Any]) -> str:
    s = inv["summary"]
    lines = [
        "# Workspace Output & Evidence Inventory",
        "",
        f"- **Generated At**: `{inv['generated_at']}`",
        f"- **Git HEAD**: `{inv['git_head']}`",
        f"- **Source Fingerprint**: `{inv['source_fingerprint']}`",
        f"- **Worktree Dirty (`RevoBuildDirty`)**: `{inv['revo_build_dirty']}`",
        f"- **Non-Destructive Guarantee**: {inv['non_destructive_guarantee']}",
        "",
        "## Summary Counts",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Tracked modified files | {s['tracked_modified_count']} |",
        f"| Untracked files | {s['untracked_count']} |",
        f"| Total | {s['total_changed_or_untracked']} |",
        f"| Under `benchmarks/` | {s['benchmarks_total']} |",
        "",
        "## Category Breakdown",
        "",
        "| Category | Tracked Modified | Untracked | Combined |",
        "| --- | ---: | ---: | ---: |",
    ]
    cats = sorted(s["combined_by_category"].keys())
    for cat in cats:
        t = s["tracked_by_category"].get(cat, 0)
        u = s["untracked_by_category"].get(cat, 0)
        c = s["combined_by_category"].get(cat, 0)
        lines.append(f"| `{cat}` | {t} | {u} | {c} |")

    lines.extend(
        [
            "",
            "## `benchmarks/` Subdirectory Breakdown (Top 25)",
            "",
            "| Subdirectory / Entry | File Count |",
            "| --- | ---: |",
        ]
    )
    for sub, cnt in s["benchmarks_by_subdir"].items():
        lines.append(f"| `{sub}` | {cnt} |")

    lines.extend(
        [
            "",
            "## Unified Future Run Layout",
            "",
            "Future runs write a lightweight manifest under:",
            "",
            "```text",
            "benchmarks/runs/<run-id>--<source-fingerprint-12>/manifest.json",
            "```",
            "",
            "- Reports index existing evidence by relative path + SHA-256 + byte size (`indexed_only: true`).",
            "- Large logs and screenshots are **never** duplicated into the run directory.",
            "- Existing files are **never** deleted, moved, or renamed.",
            "",
        ]
    )
    return "\n".join(lines)


def create_run_manifest(
    repo_root: Path,
    run_id: str,
    evidence_paths: list[str],
    description: str = "",
    runs_root: Path | None = None,
) -> tuple[Path, dict[str, Any]]:
    if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id:
        raise ValueError(f"Invalid run_id: {run_id!r}")

    fp = get_source_fingerprint(repo_root)
    head = get_git_head(repo_root)
    raw = subprocess.check_output(
        ["git", "status", "--porcelain"],
        cwd=str(repo_root),
        text=True,
    )
    worktree_dirty = bool(raw.strip())

    base_runs = runs_root if runs_root is not None else (repo_root / "benchmarks" / "runs")
    run_dir = base_runs / f"{run_id}--{fp[:12]}"
    run_dir.mkdir(parents=True, exist_ok=True)

    artifacts: list[dict[str, Any]] = []
    for raw_p in evidence_paths:
        target = Path(raw_p)
        if not target.is_absolute():
            target = (repo_root / target).resolve()
        else:
            target = target.resolve()
        if not target.is_file():
            raise FileNotFoundError(f"Evidence file not found: {raw_p}")
        try:
            rel = target.relative_to(repo_root.resolve()).as_posix()
        except ValueError as exc:
            raise ValueError(f"Evidence path outside repo_root: {raw_p}") from exc

        artifacts.append(
            {
                "path": rel,
                "category": classify_path(rel),
                "sha256": sha256_file(target),
                "size_bytes": target.stat().st_size,
                "indexed_only": True,
            }
        )

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "created_at": dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"),
        "git_head": head,
        "source_fingerprint": fp,
        "source_fingerprint_short": fp[:12],
        "revo_build_dirty": worktree_dirty,
        "description": description,
        "artifacts": artifacts,
    }
    manifest_path = run_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest_path, manifest


def verify_run_manifest(repo_root: Path, manifest_path: Path) -> dict[str, Any]:
    errors: list[str] = []
    if not manifest_path.is_file():
        return {"ok": False, "errors": [f"Manifest not found: {manifest_path}"], "checked_artifacts": 0}

    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"ok": False, "errors": [f"Invalid JSON: {exc}"], "checked_artifacts": 0}

    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"Unexpected schema_version: {data.get('schema_version')!r}")

    fp = data.get("source_fingerprint", "")
    if not isinstance(fp, str) or len(fp) != 64:
        errors.append("Missing or invalid 64-char source_fingerprint")

    if not isinstance(data.get("revo_build_dirty"), bool):
        errors.append("Missing boolean revo_build_dirty")

    artifacts = data.get("artifacts", [])
    if not isinstance(artifacts, list):
        errors.append("artifacts must be a list")
        artifacts = []

    checked = 0
    for idx, item in enumerate(artifacts):
        rel = item.get("path")
        expected_sha = item.get("sha256")
        expected_size = item.get("size_bytes")
        if not isinstance(rel, str) or ".." in Path(rel).parts:
            errors.append(f"Artifact[{idx}] has invalid path: {rel!r}")
            continue
        if item.get("indexed_only") is not True:
            errors.append(f"Artifact[{idx}] must set indexed_only=true")
        full = (repo_root / rel).resolve()
        if not full.is_file():
            errors.append(f"Artifact[{idx}] missing on disk: {rel}")
            continue
        actual_sha = sha256_file(full)
        actual_size = full.stat().st_size
        if actual_sha != expected_sha:
            errors.append(f"Artifact[{idx}] sha256 mismatch for {rel}: expected {expected_sha}, got {actual_sha}")
        if actual_size != expected_size:
            errors.append(f"Artifact[{idx}] size mismatch for {rel}: expected {expected_size}, got {actual_size}")
        checked += 1

    return {
        "ok": len(errors) == 0,
        "manifest_path": str(manifest_path),
        "run_id": data.get("run_id"),
        "source_fingerprint": fp,
        "revo_build_dirty": data.get("revo_build_dirty"),
        "checked_artifacts": checked,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Workspace output inventory and unified evidence run layout.")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_inv = sub.add_parser("inventory", help="Read-only inventory of tracked modified and untracked files.")
    p_inv.add_argument("--json-out", type=Path, default=None)
    p_inv.add_argument("--md-out", type=Path, default=None)

    p_init = sub.add_parser("init-run", help="Create a unified run-id + source-fingerprint manifest indexing evidence.")
    p_init.add_argument("--run-id", required=True)
    p_init.add_argument("--description", default="")
    p_init.add_argument("--index", action="append", default=[], help="Evidence file path to index (repeatable).")
    p_init.add_argument("--runs-root", type=Path, default=None)

    p_ver = sub.add_parser("verify", help="Read-only verification of a run manifest.")
    p_ver.add_argument("--manifest", type=Path, required=True)

    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    if args.cmd == "inventory":
        inv = collect_workspace_inventory(repo_root)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(inv, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(render_inventory_markdown(inv), encoding="utf-8")
        print(json.dumps(inv["summary"], indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "init-run":
        manifest_path, manifest = create_run_manifest(
            repo_root=repo_root,
            run_id=args.run_id,
            evidence_paths=args.index,
            description=args.description,
            runs_root=args.runs_root,
        )
        print(json.dumps({"manifest_path": str(manifest_path), "artifacts": len(manifest["artifacts"])}, indent=2))
        return 0

    if args.cmd == "verify":
        res = verify_run_manifest(repo_root=repo_root, manifest_path=args.manifest)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
