#!/usr/bin/env python3
"""
Stratified Multi-Optimization & Stripped Real Open-Source C Libraries Benchmark
(-O0, -O3, -O2+strip) via Ghidra 12.2 + SourceProjectGenerator + Zero-Stub Build
+ Byte-for-Byte Upstream Test Equivalence.

Zero unauthorized third-party binary execution (all binaries are compiled locally
from legitimate MIT/BSD/Unlicense open-source C source code), zero remote model
calls, zero foreground GUI interaction.
"""

from __future__ import annotations

import argparse
import datetime
import json
import platform
import statistics
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

from oss_upstream_behavioral_benchmark import (  # noqa: E402
    DEFAULT_CACHE_DIR,
    OSS_PROJECTS,
    UNBIN_BIN,
    get_source_fingerprint,
    run_project,
    wilson_95,
)

DEFAULT_JSON_OUT = REPO_ROOT / "benchmarks" / "runs" / "oss-multi-opt-stratified-20261129.json"
DEFAULT_MD_OUT = REPO_ROOT / "docs" / "OSS_Multi_Opt_Stratified_Benchmark_20261129.md"

REPRESENTATIVE_PROJECTS = [
    "inih",
    "cJSON",
    "tiny-regex-c",
    "sds",
    "jsmn",
    "qoi",
    "tinf",
    "utf8proc",
    "btree.c",
    "tomlc99",
]

PROFILES: List[Tuple[str, str, bool]] = [
    ("O0", "-O0", False),
    ("O3", "-O3", False),
    ("O2_strip", "-O2", True),
]


def summarize_group(rows: List[Dict]) -> Dict:
    total = len(rows)
    ghidra_ok = sum(1 for r in rows if r.get("ghidra_ok"))
    build_ok = sum(1 for r in rows if r.get("build_ok"))
    zero_stub = sum(1 for r in rows if r.get("zero_stub_build"))
    upstream_ok = sum(1 for r in rows if r.get("upstream_test_pass"))
    rec_funcs = sum(int(r.get("recovered_functions", 0)) for r in rows)
    fail_funcs = sum(int(r.get("failed_functions", 0)) for r in rows)
    func_cov = (rec_funcs / (rec_funcs + fail_funcs)) if (rec_funcs + fail_funcs) > 0 else 0.0
    latencies = [float(r.get("elapsed_ms", 0.0)) for r in rows if r.get("elapsed_ms")]
    return {
        "total": total,
        "ghidra_passed": ghidra_ok,
        "build_passed": build_ok,
        "build_rate": round(build_ok / total, 4) if total else 0.0,
        "build_wilson_95": [round(x, 4) for x in wilson_95(build_ok, total)],
        "zero_stub_passed": zero_stub,
        "zero_stub_rate": round(zero_stub / total, 4) if total else 0.0,
        "zero_stub_wilson_95": [round(x, 4) for x in wilson_95(zero_stub, total)],
        "upstream_test_passed": upstream_ok,
        "upstream_test_pass_rate": round(upstream_ok / total, 4) if total else 0.0,
        "upstream_test_wilson_95": [round(x, 4) for x in wilson_95(upstream_ok, total)],
        "recovered_functions": rec_funcs,
        "failed_functions": fail_funcs,
        "function_recovery_coverage": round(func_cov, 4),
        "median_elapsed_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Stratified -O0/-O3/-O2+strip real OSS benchmark")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT)
    parser.add_argument("--md-out", type=Path, default=DEFAULT_MD_OUT)
    parser.add_argument("--unbin-bin", type=Path, default=UNBIN_BIN)
    parser.add_argument("--max-repairs", type=int, default=8)
    args = parser.parse_args()

    if not args.unbin_bin.exists():
        print(f"ERROR: Unbin binary not found at {args.unbin_bin}", file=sys.stderr)
        return 2

    spec_by_name = {s.name: s for s in OSS_PROJECTS}
    selected_specs = [spec_by_name[name] for name in REPRESENTATIVE_PROJECTS if name in spec_by_name]
    args.cache_dir.mkdir(parents=True, exist_ok=True)

    all_results: List[Dict] = []
    by_profile: Dict[str, List[Dict]] = {label: [] for label, _, _ in PROFILES}

    with tempfile.TemporaryDirectory(prefix="unbin-oss-multi-opt-") as tmp:
        work_dir = Path(tmp)
        for profile_label, opt_flag, do_strip in PROFILES:
            print(f"\n=== PROFILE {profile_label} ({opt_flag}, strip={do_strip}) ===", flush=True)
            for spec in selected_specs:
                print(f"[RUN] {spec.name} [{profile_label}] ...", flush=True)
                res = run_project(
                    spec,
                    args.cache_dir,
                    work_dir,
                    args.max_repairs,
                    opt_flag=opt_flag,
                    strip_binary=do_strip,
                    unbin_bin=args.unbin_bin,
                )
                res["profile"] = profile_label
                res["opt_flag"] = opt_flag
                res["stripped"] = do_strip
                all_results.append(res)
                by_profile[profile_label].append(res)
                print(
                    f"  -> ghidra={res.get('ghidra_ok')} build={res.get('build_ok')} "
                    f"stubs={res.get('external_stubs')} upstream_pass={res.get('upstream_test_pass')} "
                    f"reason={res.get('failure_reason') or res.get('status') or 'ok'} ({res.get('elapsed_ms', 0)} ms)",
                    flush=True,
                )

    overall = summarize_group(all_results)
    per_profile = {label: summarize_group(rows) for label, rows in by_profile.items()}

    source_fp = get_source_fingerprint()
    payload = {
        "benchmark": "real_oss_multi_opt_stratified_behavioral_equivalence",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source_fingerprint": source_fp,
        "unbin_bin": str(args.unbin_bin),
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
        "projects": [s.name for s in selected_specs],
        "profiles": [label for label, _, _ in PROFILES],
        "overall": overall,
        "by_profile": per_profile,
        "results": all_results,
    }

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")

    lines = [
        "# Real Open-Source C Libraries Stratified Multi-Optimization & Stripped Benchmark (2026-11-29)",
        "",
        f"- **Generated At**: `{payload['generated_at']}`",
        f"- **Source Fingerprint**: `{source_fp}`",
        f"- **Unbin Binary**: `{args.unbin_bin}`",
        f"- **Host**: `{payload['host']['platform']}` (`{payload['host']['machine']}`)",
        f"- **Scope**: {len(selected_specs)} legitimate MIT/BSD/Unlicense open-source C libraries × 3 stratified ARM64 Mach-O profiles (`-O0`, `-O3`, `-O2+strip`) = **{overall['total']} real OSS binary targets**, decompiled via Ghidra 12.2, recovered via `SourceProjectGenerator`, built standalone (`make`), and verified byte-for-byte against original upstream test suite output (zero unauthorized third-party binary execution, zero remote model calls, zero GUI).",
        "",
        "## Stratified Summary",
        "",
        "| Profile | Targets | Ghidra | Standalone Build | Zero-Stub Build | Upstream Test Pass (Wilson 95% CI) | Median (ms) |",
        "| --- | ---: | :---: | :---: | :---: | :---: | ---: |",
    ]
    for label, _, _ in PROFILES:
        s = per_profile[label]
        ci = s["upstream_test_wilson_95"]
        lines.append(
            f"| `{label}` | {s['total']} | `{s['ghidra_passed']}/{s['total']}` | "
            f"`{s['build_passed']}/{s['total']}` ({s['build_rate']*100:.1f}%) | "
            f"`{s['zero_stub_passed']}/{s['total']}` ({s['zero_stub_rate']*100:.1f}%) | "
            f"`{s['upstream_test_passed']}/{s['total']}` ({s['upstream_test_pass_rate']*100:.1f}%, `[{ci[0]*100:.1f}%, {ci[1]*100:.1f}%]`) | "
            f"{s['median_elapsed_ms']} |"
        )
    oci = overall["upstream_test_wilson_95"]
    lines.append(
        f"| **Overall** | **{overall['total']}** | **`{overall['ghidra_passed']}/{overall['total']}`** | "
        f"**`{overall['build_passed']}/{overall['total']}` ({overall['build_rate']*100:.1f}%)** | "
        f"**`{overall['zero_stub_passed']}/{overall['total']}` ({overall['zero_stub_rate']*100:.1f}%)** | "
        f"**`{overall['upstream_test_passed']}/{overall['total']}` ({overall['upstream_test_pass_rate']*100:.1f}%, `[{oci[0]*100:.1f}%, {oci[1]*100:.1f}%]`)** | "
        f"**{overall['median_elapsed_ms']}** |"
    )

    lines.extend([
        "",
        "## Per-Target Results",
        "",
        "| Project | Profile | License | Pinned Commit | Ghidra | Build | Stubs | Upstream Pass | Failure Reason | Elapsed (ms) |",
        "| --- | --- | --- | --- | :---: | :---: | ---: | :---: | --- | ---: |",
    ])
    for r in all_results:
        lines.append(
            f"| `{r['project']}` | `{r['profile']}` | `{r['license_spdx']}` | `{r.get('commit', '')[:12]}` | "
            f"{'PASS' if r.get('ghidra_ok') else 'FAIL'} | {'PASS' if r.get('build_ok') else 'FAIL'} | "
            f"{r.get('external_stubs', '-')} | {'PASS' if r.get('upstream_test_pass') else 'FAIL'} | "
            f"`{r.get('failure_reason') or r.get('status') or 'ok'}` | {r.get('elapsed_ms', 0)} |"
        )
    lines.append("")

    args.md_out.parent.mkdir(parents=True, exist_ok=True)
    args.md_out.write_text("\n".join(lines))

    print("\n=== OVERALL STRATIFIED SUMMARY ===")
    for label, _, _ in PROFILES:
        s = per_profile[label]
        print(
            f"  {label:8s}: ghidra={s['ghidra_passed']}/{s['total']} "
            f"build={s['build_passed']}/{s['total']} zero_stub={s['zero_stub_passed']}/{s['total']} "
            f"upstream_pass={s['upstream_test_passed']}/{s['total']} ({s['upstream_test_pass_rate']*100:.1f}%)"
        )
    print(
        f"  OVERALL : ghidra={overall['ghidra_passed']}/{overall['total']} "
        f"build={overall['build_passed']}/{overall['total']} zero_stub={overall['zero_stub_passed']}/{overall['total']} "
        f"upstream_pass={overall['upstream_test_passed']}/{overall['total']} ({overall['upstream_test_pass_rate']*100:.1f}%)"
    )
    print(f"JSON: {args.json_out}")
    print(f"MD:   {args.md_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
