#!/usr/bin/env python3
"""
Unbin Performance & Scale Baseline Benchmark (G03)
Generates frozen 1 MB, 10 MB, and 100 MB valid ARM64 Mach-O targets + a 2,500-function
Ghidra export JSON fixture, measures real wall-clock latency, search p50/p95, and peak RSS
via the RevoReverse CLI, and emits JSON + Markdown baseline evidence.

Lifecycle & concurrency guarantees:
- Unique `run_id` and independent per-run outputs (`benchmarks/runs/perf-scale-<run_id>.{json,md}`).
- Exclusive non-blocking `fcntl.flock` on a persistent lock file prevents concurrent runs
  from colliding on canonical output files.
- Every subprocess runs in its own POSIX session with an explicit timeout and full
  process-group termination on timeout, SIGINT, or SIGTERM.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import math
import os
import platform
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
CANONICAL_JSON = REPO_ROOT / "benchmarks" / "perf-scale-baseline-20261126.json"
CANONICAL_MD = REPO_ROOT / "benchmarks" / "perf-scale-baseline-20261126.md"
RUNS_DIR = REPO_ROOT / "benchmarks" / "runs"
LOCK_PATH = REPO_ROOT / "benchmarks" / ".perf-scale-baseline.lock"

_ACTIVE_PGIDS: set[int] = set()


class BenchmarkCancelled(BaseException):
    def __init__(self, signum: int):
        self.signum = signum
        super().__init__(f"Benchmark cancelled by signal {signum}")


class BenchmarkLockError(RuntimeError):
    pass


def _kill_process_group(pgid: int, grace_seconds: float = 1.5) -> None:
    if pgid <= 0:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return
    deadline = time.monotonic() + max(0.2, grace_seconds)
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            break
        time.sleep(0.05)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _reap_all_active_children() -> None:
    for pgid in list(_ACTIVE_PGIDS):
        _kill_process_group(pgid, grace_seconds=1.0)
        _ACTIVE_PGIDS.discard(pgid)


def _install_signal_handlers() -> None:
    def _handle(signum: int, _frame: object) -> None:
        _reap_all_active_children()
        raise BenchmarkCancelled(signum)

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _handle)


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


class ExclusiveFileLock:
    def __init__(self, path: Path):
        self.path = path
        self._fd: Optional[int] = None

    def acquire(self, run_id: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise BenchmarkLockError(f"Another perf_scale_baseline instance holds {self.path}")
        self._fd = fd
        meta = json.dumps({"pid": os.getpid(), "run_id": run_id})
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, meta.encode("utf-8"))
        os.fsync(fd)

    def release(self) -> None:
        if self._fd is not None:
            try:
                os.ftruncate(self._fd, 0)
                os.lseek(self._fd, 0, os.SEEK_SET)
                os.fsync(self._fd)
            except OSError:
                pass
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_timed(cmd: list[str], cwd: Path | None = None, timeout: float = 120.0) -> dict:
    """Runs command under /usr/bin/time -l in a dedicated session with timeout & pgid cleanup."""
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        ["/usr/bin/time", "-l", *cmd],
        cwd=str(cwd or REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    _ACTIVE_PGIDS.add(proc.pid)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _kill_process_group(proc.pid, grace_seconds=1.5)
        try:
            proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
        raise TimeoutError(f"Command timed out after {timeout:.1f}s: {cmd}") from exc
    except BaseException:
        _kill_process_group(proc.pid, grace_seconds=1.0)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        raise
    finally:
        _kill_process_group(proc.pid, grace_seconds=0.2)
        _ACTIVE_PGIDS.discard(proc.pid)

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    rss_bytes = None
    for line in stderr.splitlines():
        m = re.search(r"(\d+)\s+maximum resident set size", line)
        if m:
            rss_bytes = int(m.group(1))
            break
    return {
        "returncode": proc.returncode,
        "elapsed_ms": round(elapsed_ms, 2),
        "peak_rss_bytes": rss_bytes,
        "peak_rss_mb": round(rss_bytes / (1024 * 1024), 2) if rss_bytes is not None else None,
        "stdout_len": len(stdout),
        "stderr_tail": stderr[-300:] if proc.returncode != 0 else "",
    }


def build_scaled_macho(work_dir: Path, size_mb: int, timeout: float = 120.0) -> Path:
    c_src = work_dir / f"fixture_{size_mb}mb.c"
    out_bin = work_dir / f"fixture_{size_mb}mb"
    pad_file = work_dir / f"pad_{size_mb}mb.bin"
    chunk = (b"UNBIN_PERF_PAD_0123456789ABCDEF" * 33825)[: 1024 * 1024]
    with pad_file.open("wb") as f:
        for _ in range(size_mb):
            f.write(chunk)

    c_src.write_text(
        f"""#include <stdio.h>
int unbin_perf_marker_{size_mb}(int x) {{ return (x * 3) ^ 0x5A; }}
int main(void) {{ return unbin_perf_marker_{size_mb}(7) & 0x7f; }}
""",
        encoding="utf-8",
    )
    res = run_timed(
        [
            "clang",
            "-arch",
            "arm64",
            "-O2",
            str(c_src),
            "-Wl,-sectcreate,__DATA,__unbin_pad," + str(pad_file),
            "-o",
            str(out_bin),
        ],
        timeout=timeout,
    )
    pad_file.unlink(missing_ok=True)
    if res["returncode"] != 0:
        raise RuntimeError(f"clang failed for {size_mb}MB fixture: {res['stderr_tail']}")
    return out_bin


def build_large_function_export(work_dir: Path, count: int = 2500) -> Path:
    export_path = work_dir / f"export_{count}_funcs.json"
    functions = []
    strings = []
    for i in range(count):
        addr = f"0x1000{i:04x}"
        rel = f"0x{i:04x}"
        name = f"_unbin_handler_{i:04d}" if i % 7 != 0 else f"_crypto_verify_block_{i:04d}"
        next_addr = f"0x1000{(i + 1) % count:04x}"
        functions.append(
            {
                "name": name,
                "entryAddress": addr,
                "imageRelativeOffset": rel,
                "signature": f"int {name}(void *ctx, int len)",
                "bodyBytes": 64,
                "thunk": False,
                "decompilationStatus": "decompiled",
                "calledAddresses": [next_addr],
                "pseudocode": f"int {name}(void *ctx, int len) {{ return len + {i}; }}",
            }
        )
        if i % 10 == 0:
            strings.append(
                {
                    "address": f"0x1008{i:04x}",
                    "imageRelativeOffset": f"0x8{i:04x}",
                    "value": f"unbin_marker_string_{i:04d}",
                    "referencingFunctions": [addr],
                }
            )

    payload = {
        "schemaVersion": 1,
        "program": f"scale_fixture_{count}",
        "languageID": "AARCH64:LE:64:AppleSilicon",
        "compilerSpecID": "default",
        "truncated": False,
        "functions": functions,
        "sha256": "0" * 64,
        "strings": strings,
    }
    export_path.write_text(json.dumps(payload), encoding="utf-8")
    return export_path


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(s[int(k)], 2)
    return round(s[f] + (s[c] - s[f]) * (k - f), 2)


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Unbin Performance & Scale Baseline Benchmark (G03)")
    parser.add_argument("--run-id", default=None, help="Unique run identifier")
    parser.add_argument("--output-dir", type=Path, default=RUNS_DIR, help="Directory for independent per-run outputs")
    parser.add_argument("--lock-path", type=Path, default=LOCK_PATH, help="Exclusive flock path")
    parser.add_argument("--timeout", type=float, default=120.0, help="Per-command timeout in seconds")
    parser.add_argument("--update-canonical", action="store_true", help="Atomically update canonical JSON/MD after PASS")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    run_id = args.run_id or (
        f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-p{os.getpid()}-{secrets.token_hex(3)}"
    )
    out_json = args.output_dir / f"perf-scale-{run_id}.json"
    out_md = args.output_dir / f"perf-scale-{run_id}.md"
    started_at = datetime.now(timezone.utc).isoformat()
    lock = ExclusiveFileLock(args.lock_path)

    _install_signal_handlers()

    def write_failure(status: str, exit_code: int, error: str) -> None:
        payload = {
            "run_id": run_id,
            "pid": os.getpid(),
            "started_at": started_at,
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "status": status,
            "exit_code": exit_code,
            "error": error,
        }
        _atomic_write_text(out_json, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        print(f"STATUS={status} EXIT_CODE={exit_code} OUTPUT={out_json} ERROR={error}", file=sys.stderr)

    try:
        lock.acquire(run_id)
    except BenchmarkLockError as exc:
        write_failure("LOCKED", 3, str(exc))
        return 3

    try:
        bin_path = REPO_ROOT / ".build" / "debug" / "RevoReverse"
        if not bin_path.exists():
            print("Building RevoReverse...", file=sys.stderr)
            res = run_timed(["xcrun", "swift", "build"], cwd=REPO_ROOT, timeout=max(300.0, args.timeout))
            if res["returncode"] != 0:
                raise RuntimeError(f"swift build failed: {res['stderr_tail']}")

        cpu_brand = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True, timeout=10).strip()
        mem_bytes = int(subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=10).strip())
        os_ver = platform.mac_ver()[0]

        results = {
            "run_id": run_id,
            "pid": os.getpid(),
            "status": "PASS",
            "exit_code": 0,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "hardware": {
                "cpu": cpu_brand,
                "ram_gb": round(mem_bytes / (1024**3), 1),
                "macos": os_ver,
                "arch": platform.machine(),
            },
            "binary": str(bin_path.relative_to(REPO_ROOT)),
            "static_inspect_scale": [],
            "function_search_2500": {},
        }

        with tempfile.TemporaryDirectory(prefix=f"unbin-perf-{run_id}-") as tmp:
            work_dir = Path(tmp)

            for size_mb in (1, 10, 100):
                target = build_scaled_macho(work_dir, size_mb, timeout=args.timeout)
                actual_bytes = target.stat().st_size
                digest = sha256_file(target)
                run_res = run_timed(
                    [str(bin_path), "cli", "static-facts", "--binary", str(target)],
                    timeout=args.timeout,
                )
                if run_res["returncode"] != 0:
                    raise RuntimeError(f"inspect failed for {size_mb}MB: {run_res['stderr_tail']}")
                results["static_inspect_scale"].append(
                    {
                        "tier_mb": size_mb,
                        "actual_bytes": actual_bytes,
                        "sha256": digest,
                        "elapsed_ms": run_res["elapsed_ms"],
                        "peak_rss_mb": run_res["peak_rss_mb"],
                    }
                )

            export_path = build_large_function_export(work_dir, 2500)
            queries = [
                "crypto_verify",
                "unbin_handler_12",
                "handler_249",
                "0x10000400",
                "nonexistent_symbol_xyz",
            ] * 5
            latencies = []
            rss_samples = []
            for q in queries:
                r = run_timed(
                    [
                        str(bin_path),
                        "cli",
                        "search-functions",
                        "--ghidra-json",
                        str(export_path),
                        "--query",
                        q,
                        "--limit",
                        "20",
                    ],
                    timeout=args.timeout,
                )
                if r["returncode"] != 0:
                    raise RuntimeError(f"search-functions failed: {r['stderr_tail']}")
                latencies.append(r["elapsed_ms"])
                if r["peak_rss_mb"] is not None:
                    rss_samples.append(r["peak_rss_mb"])

            results["function_search_2500"] = {
                "function_count": 2500,
                "query_count": len(queries),
                "p50_ms": percentile(latencies, 50),
                "p95_ms": percentile(latencies, 95),
                "min_ms": round(min(latencies), 2),
                "max_ms": round(max(latencies), 2),
                "max_peak_rss_mb": round(max(rss_samples), 2) if rss_samples else None,
            }

        json_text = json.dumps(results, indent=2, ensure_ascii=False) + "\n"
        _atomic_write_text(out_json, json_text)

        md_lines = [
            "# Unbin Performance & Scale Baseline (G03)",
            "",
            f"- **Run ID**: `{run_id}`",
            f"- **Generated At**: `{results['generated_at']}`",
            f"- **Hardware**: `{cpu_brand}`, `{results['hardware']['ram_gb']} GB RAM`, macOS `{os_ver}` (`{platform.machine()}`)",
            f"- **Executable**: `{results['binary']}`",
            "",
            "## 1. Static Mach-O Inspection Scale (1 MB / 10 MB / 100 MB)",
            "",
            "| Tier | Actual Size | Elapsed (ms) | Peak RSS (MB) | SHA-256 (prefix) |",
            "|---:|---:|---:|---:|---|",
        ]
        for row in results["static_inspect_scale"]:
            md_lines.append(
                f"| {row['tier_mb']} MB | {row['actual_bytes']:,} B | {row['elapsed_ms']} ms | {row['peak_rss_mb']} MB | `{row['sha256'][:16]}` |"
            )

        fs = results["function_search_2500"]
        md_lines.extend(
            [
                "",
                "## 2. Large Function Table Search Latency (2,500 Functions, 25 CLI Queries)",
                "",
                f"- **p50**: `{fs['p50_ms']} ms`",
                f"- **p95**: `{fs['p95_ms']} ms`",
                f"- **Min / Max**: `{fs['min_ms']} ms` / `{fs['max_ms']} ms`",
                f"- **Max Peak RSS**: `{fs['max_peak_rss_mb']} MB`",
                "",
                "> **Boundary Note**: 8-hour continuous endurance testing and 5-user independent usability trials are not yet completed and are explicitly tracked as remaining work.",
            ]
        )
        md_text = "\n".join(md_lines) + "\n"
        _atomic_write_text(out_md, md_text)

        if args.update_canonical:
            _atomic_write_text(CANONICAL_JSON, json_text)
            _atomic_write_text(CANONICAL_MD, md_text)

        print(f"Wrote {out_json} and {out_md}")
        return 0
    except BenchmarkCancelled as exc:
        _reap_all_active_children()
        code = 128 + exc.signum
        write_failure("CANCELLED", code, str(exc))
        return code
    except TimeoutError as exc:
        _reap_all_active_children()
        write_failure("TIMEOUT", 124, str(exc))
        return 124
    except Exception as exc:
        _reap_all_active_children()
        write_failure("ERROR", 1, str(exc))
        return 1
    finally:
        _reap_all_active_children()
        lock.release()


if __name__ == "__main__":
    raise SystemExit(main())
