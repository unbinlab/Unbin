#!/usr/bin/env python3
"""Artifact, manifest, Ghidra JSON resolution, and Markdown rendering helpers for blind_eval_runner."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SUITE_DIR = REPO_ROOT / "benchmarks" / "blind-suite"
DEFAULT_CELLAR_ROOT = Path("/opt/homebrew/Cellar")
DEFAULT_CACHE_ROOT = REPO_ROOT / "benchmarks" / "runs" / "oss-upstream-cache"
DEFAULT_BLIND_CACHE_ROOT = REPO_ROOT / "benchmarks" / "runs" / "blind-suite-cache"

MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
}

NON_MACHO_CATEGORIES = {
    "pe_coff",
    "elf_native",
    "electron_js",
    "android_apk",
    "java_jar",
    "dotnet_cil",
}

TARGET_HOMEBREW_MAP: dict[str, tuple[str, list[str]]] = {
    "oss-zlib-1.3.1": ("zlib", ["lib/libz.dylib", "lib/libz.1.dylib"]),
    "oss-cjson-1.7.18": ("cjson", ["lib/libcjson.dylib", "lib/libcjson.1.dylib"]),
    "oss-sqlite-3.47.0": ("sqlite", ["bin/sqlite3", "lib/libsqlite3.dylib"]),
    "oss-jq-1.7.1": ("jq", ["bin/jq", "lib/libjq.dylib"]),
    "oss-lz4-1.10.0": ("lz4", ["bin/lz4", "lib/liblz4.dylib"]),
    "oss-zstd-1.5.6": ("zstd", ["bin/zstd", "lib/libzstd.dylib"]),
    "oss-libpng-1.6.44": ("libpng", ["lib/libpng16.dylib", "lib/libpng.dylib"]),
    "oss-mbedtls-3.6.2": ("mbedtls", ["lib/libmbedtls.dylib", "lib/libmbedcrypto.dylib"]),
    "oss-xxhash-0.8.2-x64": ("xxhash", ["bin/xxhsum", "lib/libxxhash.dylib"]),
    "oss-lua-5.4.7-x64": ("lua", ["bin/lua", "lib/liblua.dylib"]),
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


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


def resolve_cli_binary(explicit_path: str | None = None) -> Path | None:
    if explicit_path:
        p = Path(explicit_path).expanduser().resolve()
        return p if p.is_file() else None
    candidates = [
        REPO_ROOT / ".build" / "debug" / "RevoReverse",
        REPO_ROOT / ".build" / "out" / "Products" / "Debug" / "RevoReverse",
        REPO_ROOT / "dist" / "unbin.app" / "Contents" / "MacOS" / "RevoReverse",
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def resolve_ghidra_json(
    ghidra_dir: Path | None,
    target_id: str,
    build_variant: str | None = None,
) -> Path | None:
    if ghidra_dir is None:
        return None
    candidates: list[Path] = []
    if build_variant:
        candidates.extend([
            ghidra_dir / target_id / f"{build_variant}.json",
            ghidra_dir / f"{target_id}.{build_variant}.json",
            ghidra_dir / f"{target_id}__{build_variant}.json",
        ])
    candidates.append(ghidra_dir / f"{target_id}.json")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _is_macho_file(path: Path) -> bool:
    try:
        if not path.is_file() or path.is_symlink():
            return False
        with path.open("rb") as fh:
            return fh.read(4) in MACHO_MAGICS
    except OSError:
        return False


def _is_pe_file(path: Path) -> bool:
    try:
        if not path.is_file() or path.is_symlink():
            return False
        data = path.read_bytes()[:4096]
        if len(data) < 64 or data[:2] != b"MZ":
            return False
        pe_off = struct.unpack("<I", data[60:64])[0]
        return pe_off + 4 <= len(data) and data[pe_off : pe_off + 4] == b"PE\x00\x00"
    except OSError:
        return False


def _is_elf_file(path: Path) -> bool:
    try:
        if not path.is_file() or path.is_symlink():
            return False
        with path.open("rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def _is_asar_file(path: Path) -> bool:
    return path.is_file() and not path.is_symlink() and path.suffix.lower() == ".asar"


def _is_apk_file(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    if path.suffix.lower() == ".apk":
        return True
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            return "AndroidManifest.xml" in names or "classes.dex" in names
    except Exception:
        return False


def _is_jar_file(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    if path.suffix.lower() == ".jar":
        return True
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            return any(n.endswith(".class") for n in names) and "AndroidManifest.xml" not in names
    except Exception:
        return False


def _binary_has_arch(path: Path, expected_arch: str) -> bool:
    try:
        proc = subprocess.run(["/usr/bin/lipo", "-archs", str(path)], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            return expected_arch in proc.stdout.split()
    except OSError:
        pass
    try:
        hdr = path.read_bytes()[:8]
        if len(hdr) >= 8 and hdr[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
            fmt = "<I" if hdr[:4] == b"\xcf\xfa\xed\xfe" else ">I"
            cputype = struct.unpack(fmt, hdr[4:8])[0]
            return (cputype == 0x01000007 and expected_arch == "x86_64") or (cputype == 0x0100000C and expected_arch == "arm64")
    except OSError:
        pass
    return False


def _artifact_matches_category(path: Path, category: str, expected_arch: str | None = None) -> bool:
    if category in {"arm64_c", "arm64_objc", "arm64_swift", "macho_x86_64", "negative_unsupported"}:
        if not _is_macho_file(path):
            return False
        return expected_arch is None or _binary_has_arch(path, expected_arch)
    if category in {"pe_coff", "dotnet_cil"}:
        return _is_pe_file(path)
    if category == "elf_native":
        if not _is_elf_file(path):
            return False
        if expected_arch is None:
            return True
        try:
            hdr = path.read_bytes()[:20]
            if len(hdr) >= 20:
                endian = "<" if hdr[5] == 1 else ">"
                machine = struct.unpack(endian + "H", hdr[18:20])[0]
                if expected_arch == "x86_64":
                    return machine == 0x3E
                if expected_arch == "aarch64":
                    return machine == 0xB7
        except OSError:
            pass
        return True
    if category == "electron_js":
        return _is_asar_file(path)
    if category == "android_apk":
        return _is_apk_file(path)
    if category == "java_jar":
        return _is_jar_file(path)
    return path.is_file() and not path.is_symlink()


def _expected_arch_for_target(target: dict[str, Any], variant: str | None = None) -> str | None:
    cat = str(target.get("category", ""))
    variants = [variant] if variant else [str(v) for v in target.get("build_variants", [])]
    if cat == "macho_x86_64" or any(v.startswith("x86_64") for v in variants):
        return "x86_64"
    if cat.startswith("arm64_") or any(v.startswith("arm64") for v in variants):
        return "arm64"
    if cat == "elf_native":
        if any("x86_64" in v for v in variants):
            return "x86_64"
        if any("aarch64" in v for v in variants):
            return "aarch64"
    return None


def _resolve_homebrew_target(target_id: str, cellar_root: Path, expected_arch: str | None = None) -> Path | None:
    mapping = TARGET_HOMEBREW_MAP.get(target_id)
    if not mapping or not cellar_root.is_dir():
        return None
    pkg_name, rel_candidates = mapping
    pkg_dir = cellar_root / pkg_name
    if not pkg_dir.is_dir():
        return None
    versions = sorted([p for p in pkg_dir.iterdir() if p.is_dir()])
    if not versions:
        return None
    ver_dir = versions[-1]
    for v in versions:
        if v.name in target_id:
            ver_dir = v
            break
    for rel in rel_candidates:
        cand = ver_dir / rel
        if cand.is_file():
            resolved = cand.resolve()
            if expected_arch is None or _binary_has_arch(resolved, expected_arch):
                return resolved
    for subdir in ("bin", "lib"):
        sub = ver_dir / subdir
        if sub.is_dir():
            for child in sorted(sub.iterdir()):
                if _is_macho_file(child):
                    resolved = child.resolve()
                    if expected_arch is None or _binary_has_arch(resolved, expected_arch):
                        return resolved
    return None


def _write_negative_fixtures(scratch_dir: Path) -> dict[str, Path]:
    scratch_dir.mkdir(parents=True, exist_ok=True)
    corrupt_path = scratch_dir / "truncated_macho.bin"
    corrupt_header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 72, 0, 0)
    corrupt_path.write_bytes(corrupt_header)

    encrypted_path = scratch_dir / "encrypted_cryptid1.bin"
    macho_hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0, 0)
    lc_enc = struct.pack("<IIIIII", 0x2C, 24, 4096, 4096, 1, 0)
    payload = macho_hdr + lc_enc + b"\x00" * (8192 - len(macho_hdr) - len(lc_enc))
    encrypted_path.write_bytes(payload)

    return {"neg-corrupt-macho-v1": corrupt_path, "neg-encrypted-cryptid1-v1": encrypted_path}


def _scan_dir_for_target(
    search_dir: Path,
    category: str,
    expected_arch: str | None,
) -> Path | None:
    if not search_dir.is_dir():
        return None
    for p in sorted(search_dir.rglob("*")):
        if p.name == "materialization_manifest.json" or p.name.endswith(".json"):
            continue
        if _artifact_matches_category(p, category, expected_arch=expected_arch):
            return p.resolve()
    return None


def resolve_variant_artifacts(
    manifest: dict[str, Any],
    cellar_root: Path = DEFAULT_CELLAR_ROOT,
    cache_root: Path = DEFAULT_CACHE_ROOT,
    blind_cache_root: Path | None = None,
    negative_dir: Path | None = None,
    extra_target_map: dict[str, Path] | None = None,
) -> dict[tuple[str, str], Path]:
    """Resolve `(target_id, build_variant) -> artifact Path` across all corpus formats."""
    resolved: dict[tuple[str, str], Path] = {}
    neg_map = _write_negative_fixtures(negative_dir) if negative_dir is not None else {}

    manifest_index: dict[tuple[str, str], Path] = {}
    if blind_cache_root is not None and (blind_cache_root / "materialization_manifest.json").is_file():
        try:
            mat = json.loads((blind_cache_root / "materialization_manifest.json").read_text(encoding="utf-8"))
            for item in mat.get("artifacts", []):
                p = Path(item.get("artifact_path", ""))
                if p.is_file():
                    manifest_index[(item["target_id"], item["build_variant"])] = p.resolve()
        except Exception:
            pass

    for target in manifest.get("targets", []):
        tid = target["target_id"]
        cat = str(target.get("category", ""))
        variants = [str(v) for v in target.get("build_variants", ["default"])]
        for variant in variants:
            key = (tid, variant)
            if extra_target_map:
                if f"{tid}:{variant}" in extra_target_map and extra_target_map[f"{tid}:{variant}"].is_file():
                    resolved[key] = extra_target_map[f"{tid}:{variant}"]
                    continue
                if tid in extra_target_map and extra_target_map[tid].is_file():
                    resolved[key] = extra_target_map[tid]
                    continue

            if tid in neg_map and neg_map[tid].is_file():
                resolved[key] = neg_map[tid]
                continue

            expected_arch = _expected_arch_for_target(target, variant=variant)

            if key in manifest_index and _artifact_matches_category(manifest_index[key], cat, expected_arch):
                resolved[key] = manifest_index[key]
                continue
            if blind_cache_root is not None:
                cand = _scan_dir_for_target(blind_cache_root / tid / variant, cat, expected_arch)
                if cand is not None:
                    resolved[key] = cand
                    continue

            hb = _resolve_homebrew_target(tid, cellar_root, expected_arch=expected_arch)
            if hb is not None:
                resolved[key] = hb
                continue

            for search_dir in (
                cache_root / tid / variant,
                cache_root / tid,
                cache_root / str(target.get("name", tid)),
            ):
                cand = _scan_dir_for_target(search_dir, cat, expected_arch)
                if cand is not None:
                    resolved[key] = cand
                    break

    return resolved


def resolve_target_artifacts(
    manifest: dict[str, Any],
    cellar_root: Path = DEFAULT_CELLAR_ROOT,
    cache_root: Path = DEFAULT_CACHE_ROOT,
    negative_dir: Path | None = None,
    extra_target_map: dict[str, Path] | None = None,
    blind_cache_root: Path | None = None,
) -> dict[str, Path]:
    variant_map = resolve_variant_artifacts(
        manifest,
        cellar_root=cellar_root,
        cache_root=cache_root,
        blind_cache_root=blind_cache_root,
        negative_dir=negative_dir,
        extra_target_map=extra_target_map,
    )
    resolved: dict[str, Path] = {}
    for (tid, _variant), path in variant_map.items():
        resolved.setdefault(tid, path)
    return resolved


def load_public_suite(suite_dir: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    manifest = json.loads((suite_dir / "corpus_manifest.json").read_text(encoding="utf-8"))
    tasks_pub = json.loads((suite_dir / "tasks_public.json").read_text(encoding="utf-8"))
    return manifest, tasks_pub.get("tasks", [])


def _select_tasks(
    tasks: list[dict[str, Any]],
    task_ids: list[str] | None = None,
    max_tasks: int | None = None,
) -> list[dict[str, Any]]:
    selected = tasks
    if task_ids:
        wanted = {item.strip() for item in task_ids if item.strip()}
        selected = [t for t in selected if t["task_id"] in wanted]
    if max_tasks is not None and max_tasks > 0:
        selected = selected[:max_tasks]
    return selected


def render_machine_markdown(report: dict[str, Any]) -> str:
    track_label = report.get("track", "machine_only")
    lines = [
        f"# Unbin Blind Eval Report ({track_label})",
        "",
        f"- **Generated At**: `{report['generated_at']}`",
        f"- **Source Fingerprint**: `{report['source_fingerprint']}`",
        f"- **Provider**: `{report.get('provider_kind', 'unknown')}` (`is_mock={report['is_mock']}`)",
        f"- **Coverage**: `{report['evaluated_tasks']}/{report['total_tasks']}` evaluated, `{report['skipped_missing_artifact_tasks']}` `skipped_missing_artifact`",
        f"- **Tool Success Rate**: `{report['tool_success_rate']*100:.1f}%` ({report['tool_calls_succeeded']}/{report['tool_calls_total']})",
        f"- **Abstained**: `{report['abstained_count']}`",
        f"- **Median Wall Time**: `{report['median_wall_time_ms']} ms` | **Peak RSS**: `{report['peak_rss_mb']} MB`",
        "",
        "## Evaluated Tasks",
        "",
        "| Task ID | Target | Category | Type | Status | Abstained | Tool Calls | Wall (ms) |",
        "| --- | --- | --- | --- | --- | --- | ---: | ---: |",
    ]
    for r in report["results"]:
        if r["status"] != "evaluated":
            continue
        lines.append(
            f"| `{r['task_id']}` | `{r['target_id']}` | `{r['category']}` | `{r['task_type']}` | `{r['status']}` | `{r['abstained']}` | {r['tool_calls_succeeded']}/{r['tool_calls_total']} | {r['wall_time_ms']} |"
        )
    lines.append("")
    return "\n".join(lines)
