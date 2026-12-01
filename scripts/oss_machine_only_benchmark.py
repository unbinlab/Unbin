#!/usr/bin/env python3
"""Offline Machine-only benchmark on 32 real open-source ARM64 Mach-O binaries.

Strictly read-only:
- Discovers real, legal, open-source Mach-O binaries already installed in
  /opt/homebrew/Cellar/ (never downloads or executes any target binary).
- Runs `.build/debug/RevoReverse cli static-facts <path>` on each target.
- Measures wall-clock latency, peak RSS, exit code, and extracted static facts.
- Preserves all failures and binds outputs to the current source fingerprint.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CLI = REPO_ROOT / ".build" / "debug" / "RevoReverse"
DEFAULT_JSON_OUT = REPO_ROOT / "benchmarks" / "runs" / "oss-machine-only-20261128.json"
DEFAULT_MD_OUT = REPO_ROOT / "docs" / "OSS_Machine_Only_Benchmark_20261128.md"
CELLAR_ROOT = Path("/opt/homebrew/Cellar")

# Prioritize packages that correspond to benchmarks/blind-suite/corpus_manifest.json
PRIORITY_PACKAGES = [
    "sqlite",
    "jq",
    "lz4",
    "zstd",
    "libpng",
    "lua",
]

MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe",  # MH_MAGIC_64
    b"\xfe\xed\xfa\xcf",  # MH_CIGAM_64
    b"\xce\xfa\xed\xfe",  # MH_MAGIC
    b"\xfe\xed\xfa\xce",  # MH_CIGAM
    b"\xca\xfe\xba\xbe",  # FAT_MAGIC
    b"\xbe\xba\xfe\xca",  # FAT_CIGAM
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def get_source_fingerprint() -> str:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import self_check_gate  # type: ignore

    return self_check_gate.source_fingerprint()


def is_macho(path: Path) -> bool:
    try:
        if not path.is_file() or path.is_symlink():
            return False
        with path.open("rb") as fh:
            magic = fh.read(4)
        return magic in MACHO_MAGICS
    except OSError:
        return False


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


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


def pick_macho_for_package(pkg_dir: Path) -> Path | None:
    versions = sorted([p for p in pkg_dir.iterdir() if p.is_dir()])
    if not versions:
        return None
    ver_dir = versions[-1]
    for subdir in ("bin", "lib"):
        d = ver_dir / subdir
        if not d.is_dir():
            continue
        candidates = sorted([p for p in d.iterdir() if is_macho(p)])
        if candidates:
            return candidates[0]
    return None


def discover_targets(limit: int = 32) -> list[dict[str, Any]]:
    if not CELLAR_ROOT.is_dir():
        return []
    all_pkgs = sorted([p for p in CELLAR_ROOT.iterdir() if p.is_dir()], key=lambda p: p.name.lower())
    pkg_map = {p.name.lower(): p for p in all_pkgs}

    ordered: list[Path] = []
    seen: set[str] = set()
    for name in PRIORITY_PACKAGES:
        if name in pkg_map:
            ordered.append(pkg_map[name])
            seen.add(name)
    for p in all_pkgs:
        k = p.name.lower()
        if k not in seen:
            ordered.append(p)
            seen.add(k)

    targets: list[dict[str, Any]] = []
    for pkg_dir in ordered:
        if len(targets) >= limit:
            break
        binary = pick_macho_for_package(pkg_dir)
        if binary is None:
            continue
        version = binary.parent.parent.name
        targets.append(
            {
                "package": pkg_dir.name,
                "version": version,
                "binary_name": binary.name,
                "binary_path": str(binary),
                "size_bytes": binary.stat().st_size,
                "sha256": sha256_file(binary),
                "in_blind_suite_manifest": pkg_dir.name.lower() in PRIORITY_PACKAGES,
            }
        )
    return targets


def run_static_facts(cli_path: Path, binary_path: str, timeout_s: int = 30) -> dict[str, Any]:
    cmd = ["/usr/bin/time", "-l", str(cli_path), "cli", "static-facts", "--binary", binary_path]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "exit_code": -1,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "peak_rss_mb": None,
            "error": f"timeout_after_{timeout_s}s",
        }

    peak_rss_mb: float | None = None
    m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
    if m:
        peak_rss_mb = round(int(m.group(1)) / (1024.0 * 1024.0), 2)

    parsed: dict[str, Any] | None = None
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        parsed = None

    ok = proc.returncode == 0 and isinstance(parsed, dict) and "error_code" not in parsed
    result: dict[str, Any] = {
        "ok": ok,
        "exit_code": proc.returncode,
        "latency_ms": elapsed_ms,
        "peak_rss_mb": peak_rss_mb,
    }
    if ok and parsed is not None:
        facts = parsed.get("facts") if isinstance(parsed.get("facts"), dict) else parsed
        result["format"] = facts.get("format") or facts.get("binaryFormat")
        result["architecture"] = facts.get("architecture") or facts.get("architectures")
        result["load_commands_count"] = len(facts.get("loadCommands", [])) if isinstance(facts.get("loadCommands"), list) else None
        result["linked_libraries_count"] = len(facts.get("linkedLibraries", [])) if isinstance(facts.get("linkedLibraries"), list) else None
        result["objc_classes_count"] = len(facts.get("objectiveCClasses", [])) if isinstance(facts.get("objectiveCClasses"), list) else None
        result["swift_types_count"] = len(facts.get("swiftTypes", [])) if isinstance(facts.get("swiftTypes"), list) else None
        result["warnings_count"] = len(facts.get("warnings", [])) if isinstance(facts.get("warnings"), list) else 0
    else:
        result["error"] = (parsed.get("message") if isinstance(parsed, dict) else None) or proc.stderr.strip()[:300]
    return result


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil(p * len(s))) - 1))
    return round(s[idx], 2)


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Unbin Offline Machine-Only Benchmark on 32 Real Open-Source ARM64 Mach-O Binaries",
        "",
        f"- **Generated At**: `{report['generated_at']}`",
        f"- **Source Fingerprint**: `{report['source_fingerprint']}`",
        f"- **CLI Binary**: `{report['cli_binary']}`",
        f"- **Mode**: Strictly read-only static analysis (`RevoReverse cli static-facts`), zero target execution, zero remote model calls.",
        "",
        "## Summary Metrics",
        "",
        f"- **Total Real Open-Source Targets**: `{s['total_targets']}` (`{s['blind_suite_manifest_matches']}` matched to `benchmarks/blind-suite/corpus_manifest.json`)",
        f"- **Static Analysis Succeeded**: `{s['succeeded']}/{s['total_targets']}` (`{s['success_rate']['rate'] * 100:.1f}%`, Wilson 95% CI: `[{s['success_rate']['ci95_low'] * 100:.1f}%, {s['success_rate']['ci95_high'] * 100:.1f}%]`)",
        f"- **Failed**: `{s['failed']}`",
        f"- **Total Binary Bytes Analyzed**: `{s['total_bytes_analyzed']:,}` bytes (`{s['total_bytes_analyzed'] / (1024 * 1024):.2f} MB`)",
        f"- **Latency (ms)**: min `{s['latency_ms']['min']}`, p50 `{s['latency_ms']['p50']}`, p95 `{s['latency_ms']['p95']}`, max `{s['latency_ms']['max']}`, total `{s['latency_ms']['total']}`",
        f"- **Peak RSS (MB)**: p50 `{s['peak_rss_mb']['p50']}`, p95 `{s['peak_rss_mb']['p95']}`, max `{s['peak_rss_mb']['max']}`",
        "",
        "## Honest Scope & Remaining Blockers",
        "",
        "- **What this measures**: Real, non-mock, deterministic Machine-only static analysis on 32 real open-source ARM64 Mach-O binaries installed on this host.",
        "- **What this does NOT prove**: It does NOT constitute remote LLM evaluation (`unbin_agent`, `codex_baseline`, `opencode_baseline`), does NOT measure full Ghidra decompilation + upstream test suite pass rate (>=90%), and does NOT prove superiority over REA.",
        "- **Remote Model Blocker**: `remote-model-inference` self-check gate is refreshed to `CHECK_PASSED`, but per `AGENTS.md` a gate pass never grants user authorization for external model data transmission; no local LLM CLI (`ollama`/`llama-cli`) is installed on this host.",
        "",
        "## Per-Target Results",
        "",
        "| # | Package | Version | Binary | Size (KB) | OK | Latency (ms) | Peak RSS (MB) | Load Cmds | Dylibs |",
        "|---|---|---|---|---:|---|---:|---:|---:|---:|",
    ]
    for idx, r in enumerate(report["results"], 1):
        size_kb = round(r["size_bytes"] / 1024.0, 1)
        ok_str = "PASS" if r["ok"] else "FAIL"
        lc = r.get("load_commands_count")
        dl = r.get("linked_libraries_count")
        lines.append(
            f"| {idx} | `{r['package']}` | `{r['version']}` | `{r['binary_name']}` | {size_kb} | {ok_str} | {r['latency_ms']} | {r['peak_rss_mb']} | {lc if lc is not None else '-'} | {dl if dl is not None else '-'} |"
        )
    if report["failed_samples"]:
        lines.extend(["", "## Failed Samples (Preserved)", ""])
        for f in report["failed_samples"]:
            lines.append(f"- `{f['package']}/{f['binary_name']}` (exit={f['exit_code']}): `{f.get('error', '')}`")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run offline Machine-only benchmark on real OSS binaries.")
    parser.add_argument("--cli", type=Path, default=DEFAULT_CLI)
    parser.add_argument("--limit", type=int, default=32)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT)
    parser.add_argument("--md-out", type=Path, default=DEFAULT_MD_OUT)
    args = parser.parse_args()

    if not args.cli.is_file():
        print(f"ERROR: CLI binary not found: {args.cli}", file=sys.stderr)
        return 2

    targets = discover_targets(limit=args.limit)
    if len(targets) < 30:
        print(f"ERROR: Expected >= 30 real OSS Mach-O targets, found {len(targets)}", file=sys.stderr)
        return 2

    results: list[dict[str, Any]] = []
    failed_samples: list[dict[str, Any]] = []
    for t in targets:
        run_res = run_static_facts(args.cli, t["binary_path"])
        merged = {**t, **run_res}
        results.append(merged)
        if not merged["ok"]:
            failed_samples.append(merged)

    latencies = [r["latency_ms"] for r in results]
    rss_vals = [r["peak_rss_mb"] for r in results if r.get("peak_rss_mb") is not None]
    succeeded = sum(1 for r in results if r["ok"])
    failed = len(results) - succeeded

    report = {
        "schema_version": "unbin.oss-machine-only-benchmark.v1",
        "generated_at": utc_now_iso(),
        "source_fingerprint": get_source_fingerprint(),
        "cli_binary": str(args.cli),
        "mode": "offline_read_only_machine_only",
        "summary": {
            "total_targets": len(results),
            "blind_suite_manifest_matches": sum(1 for r in results if r["in_blind_suite_manifest"]),
            "succeeded": succeeded,
            "failed": failed,
            "success_rate": wilson_interval(succeeded, len(results)),
            "total_bytes_analyzed": sum(r["size_bytes"] for r in results),
            "latency_ms": {
                "min": round(min(latencies), 2) if latencies else 0.0,
                "p50": round(statistics.median(latencies), 2) if latencies else 0.0,
                "p95": percentile(latencies, 0.95),
                "max": round(max(latencies), 2) if latencies else 0.0,
                "total": round(sum(latencies), 2),
            },
            "peak_rss_mb": {
                "p50": round(statistics.median(rss_vals), 2) if rss_vals else 0.0,
                "p95": percentile(rss_vals, 0.95),
                "max": round(max(rss_vals), 2) if rss_vals else 0.0,
            },
        },
        "results": results,
        "failed_samples": failed_samples,
    }

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.md_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.md_out.write_text(render_markdown(report), encoding="utf-8")

    print(
        f"OSS_MACHINE_ONLY_BENCHMARK_DONE targets={len(results)} succeeded={succeeded} "
        f"failed={failed} p50_ms={report['summary']['latency_ms']['p50']} "
        f"p95_ms={report['summary']['latency_ms']['p95']} max_rss_mb={report['summary']['peak_rss_mb']['max']}"
    )
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
