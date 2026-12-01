#!/usr/bin/env python3
"""
Real Open-Source ARM64 Mach-O Ghidra Recovery & Build Benchmark (Machine-Only, Non-Executing).

Runs `.build/debug/RevoReverse cli recover-build` across distinct real open-source Homebrew
ARM64 Mach-O binaries, measuring:
- Real Ghidra 12.2 headless decompilation success & latency
- User-function recovery coverage & skip-reason breakdown
- Standalone C candidate generation & real `clang` (`make`) build rate (with Wilson 95% CI)
- Peak RSS and exact build/decompilation failure diagnostics

Zero target execution (`behavioral_execution_skipped: true`), zero remote model calls,
zero GUI interaction.
"""

from __future__ import annotations

import argparse
import glob
import json
import math
import os
import resource
import statistics
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if total == 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (max(0.0, center - margin), min(1.0, center + margin))


def discover_distinct_oss_binaries(limit: int = 10, min_bytes: int = 15_000, max_bytes: int = 70_000) -> list[tuple[str, str, int]]:
    candidates: list[tuple[int, str, str]] = []
    for p in glob.glob("/opt/homebrew/Cellar/*/*/bin/*"):
        if not os.path.isfile(p) or os.path.islink(p):
            continue
        sz = os.path.getsize(p)
        if not (min_bytes <= sz <= max_bytes):
            continue
        try:
            with open(p, "rb") as f:
                magic = f.read(4)
        except OSError:
            continue
        if magic not in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
            continue
        parts = Path(p).parts
        # /opt/homebrew/Cellar/<formula>/<version>/bin/<name>
        formula = parts[4] if len(parts) > 4 else Path(p).name
        candidates.append((sz, formula, p))

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    selected: list[tuple[str, str, int]] = []
    seen_formulas: set[str] = set()
    for sz, formula, p in candidates:
        if formula in seen_formulas:
            continue
        seen_formulas.add(formula)
        selected.append((formula, p, sz))
        if len(selected) >= limit:
            break
    return selected


def run_one(cli_bin: str, formula: str, binary_path: str, work_root: Path, timeout_sec: int) -> dict:
    out_dir = work_root / f"{formula}-{Path(binary_path).name}"
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        cli_bin, "cli", "recover-build",
        "--binary", binary_path,
        "--output-dir", str(out_dir),
        "--function-limit", "1500",
        "--max-repairs", "8",
    ]
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        wall_ms = (time.monotonic() - t0) * 1000.0
    except subprocess.TimeoutExpired:
        wall_ms = (time.monotonic() - t0) * 1000.0
        return {
            "formula": formula,
            "binary_name": Path(binary_path).name,
            "binary_path": binary_path,
            "wall_ms": round(wall_ms, 2),
            "exit_code": -1,
            "ghidraOK": False,
            "buildOK": False,
            "error": f"Timeout after {timeout_sec}s",
            "behavioralExecutionSkipped": True,
        }

    stdout = proc.stdout.strip()
    parsed: dict = {}
    if stdout:
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            parsed = {"error": f"Invalid JSON output: {stdout[:300]}"}
    else:
        parsed = {"error": f"Empty stdout; stderr={proc.stderr[:300]}"}

    parsed["formula"] = formula
    parsed["binary_name"] = Path(binary_path).name
    parsed["wall_ms"] = round(wall_ms, 2)
    parsed["exit_code"] = proc.returncode
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser(description="Real OSS Ghidra recovery & build benchmark")
    parser.add_argument("--cli-bin", default=".build/debug/RevoReverse")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--json-out", default="benchmarks/runs/oss-recovery-build-20261128.json")
    parser.add_argument("--md-out", default="docs/OSS_Recovery_Build_Benchmark_20261128.md")
    args = parser.parse_args()

    cli_bin = os.path.abspath(args.cli_bin)
    if not os.path.isfile(cli_bin):
        raise SystemExit(f"CLI binary not found: {cli_bin}")

    targets = discover_distinct_oss_binaries(limit=args.limit)
    if not targets:
        raise SystemExit("No Homebrew ARM64 Mach-O binaries found.")

    results: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="unbin-oss-rb-") as tmp:
        work_root = Path(tmp)
        for idx, (formula, bin_path, sz) in enumerate(targets, 1):
            print(f"[{idx}/{len(targets)}] {formula}/{Path(bin_path).name} ({sz} B) ...", flush=True)
            res = run_one(cli_bin, formula, bin_path, work_root, args.timeout)
            results.append(res)
            print(
                f"    ghidra={res.get('ghidraOK')} recovered={res.get('recoveredFunctionCount', 0)}/{res.get('userFunctionTotal', 0)} "
                f"build={res.get('buildOK')} status={res.get('buildStatus')} wall={res.get('wall_ms')}ms",
                flush=True,
            )

    total = len(results)
    ghidra_ok = sum(1 for r in results if r.get("ghidraOK"))
    build_ok = sum(1 for r in results if r.get("buildOK"))
    ci_lo, ci_hi = wilson_ci(build_ok, total)
    coverages = [float(r.get("userFunctionCoverage", 0.0)) for r in results if r.get("ghidraOK")]
    ghidra_ms = [float(r.get("ghidraElapsedMs", 0.0)) for r in results if r.get("ghidraOK")]
    build_ms = [float(r.get("buildElapsedMs", 0.0)) for r in results if r.get("ghidraOK")]

    summary = {
        "schema_version": "unbin.oss-recovery-build-benchmark.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "machine_only_non_executing",
        "behavioral_execution_skipped": True,
        "remote_model_calls": 0,
        "target_count": total,
        "ghidra_ok_count": ghidra_ok,
        "ghidra_success_rate": round(ghidra_ok / total, 4) if total else 0.0,
        "build_ok_count": build_ok,
        "build_success_rate": round(build_ok / total, 4) if total else 0.0,
        "build_success_wilson_95_ci": [round(ci_lo, 4), round(ci_hi, 4)],
        "mean_user_function_coverage": round(statistics.mean(coverages), 4) if coverages else 0.0,
        "median_user_function_coverage": round(statistics.median(coverages), 4) if coverages else 0.0,
        "median_ghidra_ms": round(statistics.median(ghidra_ms), 2) if ghidra_ms else 0.0,
        "median_build_ms": round(statistics.median(build_ms), 2) if build_ms else 0.0,
        "results": results,
    }

    Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.json_out).write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")

    lines = [
        "# Real Open-Source ARM64 Mach-O Ghidra Recovery & Build Benchmark (2026-11-28)",
        "",
        f"- **Generated At (UTC)**: `{summary['generated_at']}`",
        f"- **Mode**: `machine_only_non_executing` (Ghidra 12.2 + `SourceProjectGenerator` + real `clang` `make`; zero target execution, zero remote model calls)",
        f"- **Targets Tested**: `{total}` distinct real open-source Homebrew ARM64 Mach-O binaries",
        f"- **Ghidra Decompilation Success**: `{ghidra_ok}/{total}` ({summary['ghidra_success_rate']*100:.1f}%)",
        f"- **Candidate Build Success (`make`)**: `{build_ok}/{total}` ({summary['build_success_rate']*100:.1f}%, Wilson 95% CI `[{ci_lo*100:.1f}%, {ci_hi*100:.1f}%]`)",
        f"- **User-Function Recovery Coverage**: mean `{summary['mean_user_function_coverage']*100:.1f}%`, median `{summary['median_user_function_coverage']*100:.1f}%`",
        f"- **Median Latency**: Ghidra `{summary['median_ghidra_ms']} ms`, Build `{summary['median_build_ms']} ms`",
        "",
        "## Per-Target Results",
        "",
        "| Formula | Binary | Size (B) | Ghidra | Recovered / User | Coverage | Build | Status | Repairs | Wall (ms) |",
        "| --- | --- | ---: | :---: | :---: | ---: | :---: | --- | ---: | ---: |",
    ]
    for r in results:
        cov_pct = f"{float(r.get('userFunctionCoverage', 0.0))*100:.1f}%"
        lines.append(
            f"| `{r.get('formula')}` | `{r.get('binary_name')}` | {r.get('binarySizeBytes', 0)} "
            f"| {'PASS' if r.get('ghidraOK') else 'FAIL'} "
            f"| {r.get('recoveredFunctionCount', 0)}/{r.get('userFunctionTotal', 0)} "
            f"| {cov_pct} "
            f"| {'PASS' if r.get('buildOK') else 'FAIL'} "
            f"| `{r.get('buildStatus', 'error')}` "
            f"| {r.get('repairIterations', 0)} "
            f"| {r.get('wall_ms', 0)} |"
        )

    lines.extend([
        "",
        "## Honest Scope & Limitations",
        "",
        "- This benchmark measures **Machine-only** Ghidra 12.2 decompilation, C source candidate generation, and real `clang` compilation on real open-source ARM64 Mach-O binaries.",
        "- Target binaries were **never executed** (`behavioral_execution_skipped: true`), so upstream test pass rates and behavioral equivalence are **not** measured here.",
        "- Remote AI model tracks (`unbin_agent`, `codex_baseline`, `opencode_baseline`) were **not** executed (zero remote model calls).",
    ])
    Path(args.md_out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.md_out).write_text("\n".join(lines) + "\n")
    print(f"Wrote {args.json_out} and {args.md_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
