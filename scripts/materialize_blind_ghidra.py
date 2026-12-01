#!/usr/bin/env python3
"""Pre-export Ghidra JSON caches for materialized Mach-O / PE / ELF blind-suite targets."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = REPO_ROOT / "benchmarks" / "runs" / "blind-suite-cache" / "materialization_manifest.json"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "benchmarks" / "runs" / "blind-suite-ghidra"
GHIDRA_FORMATS = {"Mach-O", "PE/COFF", "ELF"}


def resolve_cli_binary(explicit: str | None = None) -> Path:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"CLI binary not found: {explicit}")
        return p
    for cand in (
        REPO_ROOT / ".build" / "debug" / "RevoReverse",
        REPO_ROOT / ".build" / "out" / "Products" / "Debug" / "RevoReverse",
        REPO_ROOT / "dist" / "unbin.app" / "Contents" / "MacOS" / "RevoReverse",
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError("RevoReverse CLI binary not found; run swift build first.")


def export_ghidra_cache(
    manifest_path: Path,
    output_dir: Path,
    cli_bin: Path,
    function_limit: int = 3000,
    timeout_seconds: int = 300,
    force: bool = False,
    target_filter: set[str] | None = None,
) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    output_dir.mkdir(parents=True, exist_ok=True)
    exported_by_sha: dict[str, Path] = {}
    records: list[dict[str, Any]] = []

    for item in manifest.get("artifacts", []):
        tid = str(item["target_id"])
        variant = str(item["build_variant"])
        fmt = str(item.get("format", ""))
        art_path = Path(item["artifact_path"])
        sha = str(item.get("sha256", ""))
        if target_filter and tid not in target_filter:
            continue
        if tid.startswith("neg-") or fmt not in GHIDRA_FORMATS or not art_path.is_file():
            continue

        out_json = output_dir / tid / f"{variant}.json"
        out_json.parent.mkdir(parents=True, exist_ok=True)

        if not force and out_json.is_file() and out_json.stat().st_size > 0:
            try:
                parsed = json.loads(out_json.read_text(encoding="utf-8"))
                fn_count = len(parsed.get("functions", []))
                if fn_count > 0:
                    exported_by_sha[sha] = out_json
                    records.append({
                        "target_id": tid,
                        "build_variant": variant,
                        "status": "cached",
                        "function_count": fn_count,
                        "output_json": str(out_json),
                    })
                    continue
            except Exception:
                pass

        if not force and sha in exported_by_sha and exported_by_sha[sha].is_file():
            shutil.copy2(exported_by_sha[sha], out_json)
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            records.append({
                "target_id": tid,
                "build_variant": variant,
                "status": "copied_same_sha",
                "function_count": len(parsed.get("functions", [])),
                "output_json": str(out_json),
            })
            continue

        t0 = time.perf_counter()
        cmd = [
            str(cli_bin),
            "cli",
            "export-ghidra",
            "--binary", str(art_path),
            "--output-json", str(out_json),
            "--function-limit", str(function_limit),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if proc.returncode == 0 and out_json.is_file():
                meta = json.loads(proc.stdout.strip()) if proc.stdout.strip() else {}
                exported_by_sha[sha] = out_json
                records.append({
                    "target_id": tid,
                    "build_variant": variant,
                    "status": "exported",
                    "function_count": meta.get("function_count", 0),
                    "string_count": meta.get("string_count", 0),
                    "elapsed_ms": elapsed_ms,
                    "output_json": str(out_json),
                })
            else:
                records.append({
                    "target_id": tid,
                    "build_variant": variant,
                    "status": "failed",
                    "elapsed_ms": elapsed_ms,
                    "error": (proc.stderr or proc.stdout).strip()[:400],
                })
        except subprocess.TimeoutExpired:
            records.append({
                "target_id": tid,
                "build_variant": variant,
                "status": "timeout",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "error": f"export-ghidra timed out after {timeout_seconds}s",
            })

    summary = {
        "schema_version": "unbin.blind-suite-ghidra.v1",
        "output_dir": str(output_dir),
        "exported_count": sum(1 for r in records if r["status"] in {"exported", "cached", "copied_same_sha"}),
        "failed_count": sum(1 for r in records if r["status"] in {"failed", "timeout"}),
        "records": records,
    }
    (output_dir / "ghidra_manifest.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pre-export Ghidra JSONs for materialized blind-suite targets")
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--cli-bin", default=None)
    parser.add_argument("--function-limit", type=int, default=3000)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--target-id", action="append", default=[])
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)

    target_filter = {t.strip() for item in args.target_id for t in item.split(",") if t.strip()} or None
    summary = export_ghidra_cache(
        manifest_path=Path(args.manifest).resolve(),
        output_dir=Path(args.output_dir).resolve(),
        cli_bin=resolve_cli_binary(args.cli_bin),
        function_limit=args.function_limit,
        timeout_seconds=args.timeout,
        force=args.force,
        target_filter=target_filter,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
