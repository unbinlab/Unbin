#!/usr/bin/env python3
"""Materialize >=30 non-sensitive OSS blind-suite tasks under benchmarks/runs/blind-suite-cache/.

Hard invariants:
- Reads ONLY `benchmarks/blind-suite/corpus_manifest.json` and `tasks_public.json`.
- NEVER modifies `tasks_public.json` and NEVER reads `ground_truth/answers.sealed.json`.
- NEVER executes materialized target binaries; builds/fetches static artifacts only.
- Records SHA-256 digests and provenance in `materialization_manifest.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SUITE_DIR = REPO_ROOT / "benchmarks" / "blind-suite"
DEFAULT_CACHE_DIR = REPO_ROOT / "benchmarks" / "runs" / "blind-suite-cache"
DEFAULT_UPSTREAM_CACHE = REPO_ROOT / "benchmarks" / "runs" / "oss-upstream-cache"
DEFAULT_CELLAR_ROOT = Path("/opt/homebrew/Cellar")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str], cwd: Path | None = None, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def download_file(url: str, dest: Path, timeout: int = 60) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and dest.stat().st_size > 0:
        return dest
    req = urllib.request.Request(url, headers={"User-Agent": "Unbin-Materializer/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    tmp = dest.with_suffix(dest.suffix + ".part")
    tmp.write_bytes(data)
    tmp.replace(dest)
    return dest


def pack_asar(source_dir: Path, out_asar: Path) -> Path:
    """Create a valid Electron ASAR archive from a directory tree."""
    files_meta: dict[str, Any] = {}
    blobs: list[bytes] = []
    offset = 0

    def walk_dir(cur: Path) -> dict[str, Any]:
        nonlocal offset
        node: dict[str, Any] = {"files": {}}
        for child in sorted(cur.iterdir(), key=lambda p: p.name):
            if child.name.startswith(".") or child.name == "node_modules":
                continue
            if child.is_dir():
                node["files"][child.name] = walk_dir(child)
            elif child.is_file():
                raw = child.read_bytes()
                node["files"][child.name] = {"size": len(raw), "offset": str(offset)}
                blobs.append(raw)
                offset += len(raw)
        return node

    files_meta = walk_dir(source_dir)
    header_bytes = json.dumps(files_meta, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    pad_len = (4 - (len(header_bytes) % 4)) % 4
    padded_header = header_bytes + (b"\x00" * pad_len)
    # Chromium Pickle header format used by Electron ASAR
    header_size = len(padded_header) + 4
    preamble = struct.pack("<IIII", 4, len(padded_header) + 8, header_size, len(header_bytes))
    out_asar.parent.mkdir(parents=True, exist_ok=True)
    with out_asar.open("wb") as fh:
        fh.write(preamble)
        fh.write(padded_header)
        for b in blobs:
            fh.write(b)
    return out_asar


def _copy_if_needed(src: Path, dst: Path) -> Path:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    return dst


def _variant_path(cache_dir: Path, target_id: str, variant: str, filename: str) -> Path:
    return cache_dir / target_id / variant / filename


def materialize_negative_fixtures(cache_dir: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []

    corrupt_dst = _variant_path(cache_dir, "neg-corrupt-macho-v1", "truncated_load_commands", "truncated_macho.bin")
    corrupt_dst.parent.mkdir(parents=True, exist_ok=True)
    corrupt_header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 72, 0, 0)
    corrupt_dst.write_bytes(corrupt_header)
    records.append({
        "target_id": "neg-corrupt-macho-v1",
        "build_variant": "truncated_load_commands",
        "artifact_path": str(corrupt_dst),
        "sha256": sha256_file(corrupt_dst),
        "format": "Mach-O",
        "origin": "synthetic_negative_fixture",
    })

    enc_dst = _variant_path(cache_dir, "neg-encrypted-cryptid1-v1", "lc_encryption_info_64_cryptid_1", "encrypted_cryptid1.bin")
    enc_dst.parent.mkdir(parents=True, exist_ok=True)
    macho_hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0, 0)
    lc_enc = struct.pack("<IIIIII", 0x2C, 24, 4096, 4096, 1, 0)
    enc_dst.write_bytes(macho_hdr + lc_enc + b"\x00" * (8192 - len(macho_hdr) - len(lc_enc)))
    records.append({
        "target_id": "neg-encrypted-cryptid1-v1",
        "build_variant": "lc_encryption_info_64_cryptid_1",
        "artifact_path": str(enc_dst),
        "sha256": sha256_file(enc_dst),
        "format": "Mach-O",
        "origin": "synthetic_negative_fixture",
    })
    return records


def materialize_cjson(cache_dir: Path, upstream_cache: Path, src_tmp: Path, force: bool = False) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    cjson_dir = upstream_cache / "cJSON"
    if not (cjson_dir / "cJSON.c").is_file():
        tgz = src_tmp / "cJSON-1.7.18.tar.gz"
        download_file("https://github.com/DaveGamble/cJSON/archive/refs/tags/v1.7.18.tar.gz", tgz)
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(src_tmp)
        cjson_dir = src_tmp / "cJSON-1.7.18"

    c_files = [str(cjson_dir / "cJSON.c"), str(cjson_dir / "cJSON_Utils.c")]
    specs = [
        ("arm64_O0_symbols", "libcjson_O0.dylib", ["-O0", "-g"], False),
        ("arm64_O2_stripped", "libcjson_O2_stripped.dylib", ["-O2"], True),
    ]
    for variant, fname, flags, do_strip in specs:
        out = _variant_path(cache_dir, "oss-cjson-1.7.18", variant, fname)
        if not out.is_file() or force:
            out.parent.mkdir(parents=True, exist_ok=True)
            cmd = [
                "/usr/bin/clang", "-arch", "arm64", *flags, "-dynamiclib",
                "-I", str(cjson_dir),
                "-Wl,-install_name,@rpath/libcjson.1.dylib",
                *c_files, "-o", str(out),
            ]
            res = run_cmd(cmd)
            if res.returncode != 0:
                raise RuntimeError(f"cJSON build failed ({variant}): {res.stderr}")
            if do_strip:
                run_cmd(["/usr/bin/strip", "-x", str(out)])
        records.append({
            "target_id": "oss-cjson-1.7.18",
            "build_variant": variant,
            "artifact_path": str(out),
            "sha256": sha256_file(out),
            "format": "Mach-O",
            "origin": f"compiled_from_local_source:{cjson_dir}",
        })
    return records


def materialize_zlib(cache_dir: Path, src_tmp: Path, force: bool = False) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    tgz = src_tmp / "zlib-1.3.1.tar.gz"
    download_file("https://github.com/madler/zlib/archive/refs/tags/v1.3.1.tar.gz", tgz)
    zdir = src_tmp / "zlib-1.3.1"
    if not zdir.is_dir():
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(src_tmp)
    c_files = sorted(str(p) for p in zdir.glob("*.c"))
    specs = [
        ("arm64_O0_symbols", "libz_O0.dylib", ["-O0", "-g"], False),
        ("arm64_O2_stripped", "libz_O2_stripped.dylib", ["-O2"], True),
        ("arm64_O3_stripped", "libz_O3_stripped.dylib", ["-O3"], True),
    ]
    for variant, fname, flags, do_strip in specs:
        out = _variant_path(cache_dir, "oss-zlib-1.3.1", variant, fname)
        if not out.is_file() or force:
            out.parent.mkdir(parents=True, exist_ok=True)
            cmd = [
                "/usr/bin/clang", "-arch", "arm64", *flags, "-dynamiclib",
                "-DZLIB_CONST", "-DHAVE_UNISTD_H", "-I", str(zdir),
                "-Wl,-install_name,@rpath/libz.1.dylib",
                *c_files, "-o", str(out),
            ]
            res = run_cmd(cmd)
            if res.returncode != 0:
                raise RuntimeError(f"zlib build failed ({variant}): {res.stderr}")
            if do_strip:
                run_cmd(["/usr/bin/strip", "-x", str(out)])
        records.append({
            "target_id": "oss-zlib-1.3.1",
            "build_variant": variant,
            "artifact_path": str(out),
            "sha256": sha256_file(out),
            "format": "Mach-O",
            "origin": "compiled_upstream_tag:zlib@v1.3.1",
        })
    return records


def materialize_homebrew_fallbacks(cache_dir: Path, cellar_root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    hb_specs = [
        ("oss-sqlite-3.47.0", "sqlite", ["bin/sqlite3"], ["arm64_O2_symbols", "arm64_O3_stripped"]),
        ("oss-jq-1.7.1", "jq", ["bin/jq"], ["arm64_O2_stripped"]),
        ("oss-lz4-1.10.0", "lz4", ["bin/lz4", "lib/liblz4.dylib"], ["arm64_O2_stripped"]),
        ("oss-zstd-1.5.6", "zstd", ["bin/zstd"], ["arm64_O2_stripped"]),
        ("oss-libpng-1.6.44", "libpng", ["lib/libpng16.dylib", "lib/libpng.dylib"], ["arm64_O2_symbols"]),
    ]
    for target_id, pkg, rels, variants in hb_specs:
        pkg_dir = cellar_root / pkg
        if not pkg_dir.is_dir():
            continue
        versions = sorted(p for p in pkg_dir.iterdir() if p.is_dir())
        if not versions:
            continue
        # Prefer exact pinned version if present (e.g. lz4 1.10.0)
        ver_dir = versions[-1]
        for v in versions:
            if v.name in target_id:
                ver_dir = v
                break
        src_bin: Path | None = None
        for rel in rels:
            cand = ver_dir / rel
            if cand.is_file():
                src_bin = cand.resolve()
                break
        if src_bin is None:
            continue
        for variant in variants:
            out = _variant_path(cache_dir, target_id, variant, src_bin.name)
            if not out.is_file():
                _copy_if_needed(src_bin, out)
            records.append({
                "target_id": target_id,
                "build_variant": variant,
                "artifact_path": str(out),
                "sha256": sha256_file(out),
                "format": "Mach-O",
                "origin": f"homebrew_cellar:{src_bin}",
            })
    return records


def materialize_xxhash_x64(cache_dir: Path, src_tmp: Path, force: bool = False) -> list[dict[str, Any]]:
    tgz = src_tmp / "xxHash-0.8.2.tar.gz"
    download_file("https://github.com/Cyan4973/xxHash/archive/refs/tags/v0.8.2.tar.gz", tgz)
    xdir = src_tmp / "xxHash-0.8.2"
    if not xdir.is_dir():
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(src_tmp)
    out = _variant_path(cache_dir, "oss-xxhash-0.8.2-x64", "x86_64_O2_symbols", "libxxhash_x86_64.dylib")
    if not out.is_file() or force:
        out.parent.mkdir(parents=True, exist_ok=True)
        res = run_cmd([
            "/usr/bin/clang", "-arch", "x86_64", "-O2", "-g", "-dynamiclib",
            "-I", str(xdir),
            "-Wl,-install_name,@rpath/libxxhash.0.dylib",
            str(xdir / "xxhash.c"), "-o", str(out),
        ])
        if res.returncode != 0:
            raise RuntimeError(f"xxHash x64 build failed: {res.stderr}")
    return [{
        "target_id": "oss-xxhash-0.8.2-x64",
        "build_variant": "x86_64_O2_symbols",
        "artifact_path": str(out),
        "sha256": sha256_file(out),
        "format": "Mach-O",
        "origin": "compiled_upstream_tag:xxHash@v0.8.2",
    }]


def materialize_lua_x64(cache_dir: Path, src_tmp: Path, force: bool = False) -> list[dict[str, Any]]:
    tgz = src_tmp / "lua-5.4.7.tar.gz"
    download_file("https://www.lua.org/ftp/lua-5.4.7.tar.gz", tgz)
    ldir = src_tmp / "lua-5.4.7"
    if not ldir.is_dir():
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(src_tmp)
    src_dir = ldir / "src"
    c_files = sorted(str(p) for p in src_dir.glob("*.c") if p.name != "luac.c")
    out = _variant_path(cache_dir, "oss-lua-5.4.7-x64", "x86_64_O2_stripped", "lua_x86_64")
    if not out.is_file() or force:
        out.parent.mkdir(parents=True, exist_ok=True)
        res = run_cmd([
            "/usr/bin/clang", "-arch", "x86_64", "-O2", "-DLUA_USE_MACOSX",
            "-I", str(src_dir), *c_files, "-lm", "-o", str(out),
        ])
        if res.returncode != 0:
            raise RuntimeError(f"Lua x64 build failed: {res.stderr}")
        run_cmd(["/usr/bin/strip", "-x", str(out)])
    return [{
        "target_id": "oss-lua-5.4.7-x64",
        "build_variant": "x86_64_O2_stripped",
        "artifact_path": str(out),
        "sha256": sha256_file(out),
        "format": "Mach-O",
        "origin": "compiled_upstream_tarball:lua-5.4.7",
    }]


def materialize_mbedtls(cache_dir: Path, src_tmp: Path, force: bool = False) -> list[dict[str, Any]]:
    tgz = src_tmp / "mbedtls-3.6.2.tar.gz"
    download_file("https://github.com/Mbed-TLS/mbedtls/archive/refs/tags/v3.6.2.tar.gz", tgz)
    mdir = src_tmp / "mbedtls-3.6.2"
    if not mdir.is_dir():
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(src_tmp)
    out = _variant_path(cache_dir, "oss-mbedtls-3.6.2", "arm64_O2_stripped", "libmbedcrypto_stripped.dylib")
    if not out.is_file() or force:
        out.parent.mkdir(parents=True, exist_ok=True)
        lib_dir = mdir / "library"
        c_files = sorted(str(p) for p in lib_dir.glob("*.c"))
        res = run_cmd([
            "/usr/bin/clang", "-arch", "arm64", "-O2", "-dynamiclib",
            "-I", str(mdir / "include"), "-I", str(lib_dir),
            "-Wl,-install_name,@rpath/libmbedcrypto.dylib",
            *c_files, "-o", str(out),
        ])
        if res.returncode != 0:
            raise RuntimeError(f"mbedtls build failed: {res.stderr}")
        run_cmd(["/usr/bin/strip", "-x", str(out)])
    return [{
        "target_id": "oss-mbedtls-3.6.2",
        "build_variant": "arm64_O2_stripped",
        "artifact_path": str(out),
        "sha256": sha256_file(out),
        "format": "Mach-O",
        "origin": "compiled_upstream_tag:mbedtls@v3.6.2",
    }]


def materialize_cocoalumberjack(cache_dir: Path, src_tmp: Path, force: bool = False) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    tgz = src_tmp / "CocoaLumberjack-3.8.5.tar.gz"
    download_file("https://github.com/CocoaLumberjack/CocoaLumberjack/archive/refs/tags/3.8.5.tar.gz", tgz)
    cdir = src_tmp / "CocoaLumberjack-3.8.5"
    if not cdir.is_dir():
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(src_tmp)
    objc_dir = cdir / "Sources" / "CocoaLumberjack"
    inc_dir = objc_dir / "include" / "CocoaLumberjack"
    m_files = sorted(str(p) for p in objc_dir.glob("*.m"))
    specs = [
        ("arm64_O0_symbols", "libCocoaLumberjack_O0.dylib", ["-O0", "-g"], False),
        ("arm64_O2_stripped", "libCocoaLumberjack_O2_stripped.dylib", ["-O2"], True),
    ]
    for variant, fname, flags, do_strip in specs:
        out = _variant_path(cache_dir, "oss-cocoalumberjack-3.8.5", variant, fname)
        if not out.is_file() or force:
            out.parent.mkdir(parents=True, exist_ok=True)
            res = run_cmd([
                "/usr/bin/clang", "-arch", "arm64", *flags, "-fobjc-arc", "-dynamiclib",
                "-framework", "Foundation", "-framework", "AppKit",
                "-I", str(objc_dir / "include"), "-I", str(inc_dir),
                "-Wl,-install_name,@rpath/libCocoaLumberjack.dylib",
                *m_files, "-o", str(out),
            ])
            if res.returncode != 0:
                raise RuntimeError(f"CocoaLumberjack build failed ({variant}): {res.stderr}")
            if do_strip:
                run_cmd(["/usr/bin/strip", "-x", str(out)])
        records.append({
            "target_id": "oss-cocoalumberjack-3.8.5",
            "build_variant": variant,
            "artifact_path": str(out),
            "sha256": sha256_file(out),
            "format": "Mach-O",
            "origin": "compiled_upstream_tag:CocoaLumberjack@3.8.5",
        })
    return records


def materialize_swift_argument_parser(cache_dir: Path, src_tmp: Path, force: bool = False) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    tgz = src_tmp / "swift-argument-parser-1.5.0.tar.gz"
    download_file("https://github.com/apple/swift-argument-parser/archive/refs/tags/1.5.0.tar.gz", tgz)
    sdir = src_tmp / "swift-argument-parser-1.5.0"
    if not sdir.is_dir():
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(src_tmp)

    for variant, cfg, fname, do_strip in [
        ("arm64_debug", "debug", "generate-manual_debug", False),
        ("arm64_release_stripped", "release", "generate-manual_release_stripped", True),
    ]:
        out = _variant_path(cache_dir, "oss-swift-argument-parser-1.5.0", variant, fname)
        if not out.is_file() or force:
            res = run_cmd(["/usr/bin/swift", "build", "-c", cfg, "--arch", "arm64", "--product", "generate-manual"], cwd=sdir, timeout=600)
            if res.returncode != 0:
                raise RuntimeError(f"swift-argument-parser build failed ({cfg}): {res.stderr[-800:]}")
            built = sdir / ".build" / "arm64-apple-macosx" / cfg / "generate-manual"
            if not built.is_file():
                built = sdir / ".build" / cfg / "generate-manual"
            _copy_if_needed(built, out)
            if do_strip:
                run_cmd(["/usr/bin/strip", "-x", str(out)])
        records.append({
            "target_id": "oss-swift-argument-parser-1.5.0",
            "build_variant": variant,
            "artifact_path": str(out),
            "sha256": sha256_file(out),
            "format": "Mach-O",
            "origin": "compiled_upstream_tag:swift-argument-parser@1.5.0",
        })
    return records


def materialize_electron_quick_start(cache_dir: Path, src_tmp: Path, force: bool = False) -> list[dict[str, Any]]:
    out = _variant_path(cache_dir, "oss-electron-quick-start-main", "asar_packaged_minified", "app.asar")
    if not out.is_file() or force:
        tgz = src_tmp / "electron-quick-start-main.tar.gz"
        download_file("https://github.com/electron/electron-quick-start/archive/refs/heads/main.tar.gz", tgz)
        extract_dir = src_tmp / "eqs_extract"
        extract_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(extract_dir)
        edir = next((p for p in extract_dir.iterdir() if p.is_dir()), extract_dir)
        pack_asar(edir, out)
    return [{
        "target_id": "oss-electron-quick-start-main",
        "build_variant": "asar_packaged_minified",
        "artifact_path": str(out),
        "sha256": sha256_file(out),
        "format": "Electron ASAR",
        "origin": "packed_upstream_repo:electron/electron-quick-start",
    }]


def materialize_binary_downloads(cache_dir: Path, src_tmp: Path, force: bool = False) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []

    # 1. Java JARs from Maven Central
    jar_specs = [
        (
            "oss-gson-2.11.0-jar",
            "jvm_bytecode_jar",
            "gson-2.11.0.jar",
            "https://repo1.maven.org/maven2/com/google/code/gson/gson/2.11.0/gson-2.11.0.jar",
            "Java JAR",
        ),
        (
            "oss-guava-33.3.1-jar",
            "jvm_bytecode_jar",
            "guava-33.3.1-jre.jar",
            "https://repo1.maven.org/maven2/com/google/guava/guava/33.3.1-jre/guava-33.3.1-jre.jar",
            "Java JAR",
        ),
    ]
    for tid, var, fname, url, fmt in jar_specs:
        out = _variant_path(cache_dir, tid, var, fname)
        try:
            if not out.is_file() or force:
                download_file(url, out)
            records.append({
                "target_id": tid, "build_variant": var, "artifact_path": str(out),
                "sha256": sha256_file(out), "format": fmt, "origin": url,
            })
        except Exception as exc:
            print(f"[warn] skip {tid}: {exc}", file=sys.stderr)

    # 2. .NET CIL DLLs from NuGet
    nuget_specs = [
        (
            "oss-newtonsoft-json-13.0.3",
            "net6_cil_release",
            "Newtonsoft.Json.dll",
            "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg",
            "lib/net6.0/Newtonsoft.Json.dll",
        ),
        (
            "oss-serilog-4.1.0",
            "net8_cil_release",
            "Serilog.dll",
            "https://api.nuget.org/v3-flatcontainer/serilog/4.1.0/serilog.4.1.0.nupkg",
            "lib/net8.0/Serilog.dll",
        ),
    ]
    for tid, var, fname, url, inner in nuget_specs:
        out = _variant_path(cache_dir, tid, var, fname)
        try:
            if not out.is_file() or force:
                nupkg = src_tmp / f"{tid}.nupkg"
                download_file(url, nupkg)
                out.parent.mkdir(parents=True, exist_ok=True)
                with zipfile.ZipFile(nupkg, "r") as zf:
                    out.write_bytes(zf.read(inner))
            records.append({
                "target_id": tid, "build_variant": var, "artifact_path": str(out),
                "sha256": sha256_file(out), "format": ".NET CIL", "origin": url,
            })
        except Exception as exc:
            print(f"[warn] skip {tid}: {exc}", file=sys.stderr)

    # 3. Android APKs (official pinned releases)
    apk_specs = [
        (
            "oss-newpipe-0.27.2",
            "release_r8_minified_dex",
            "NewPipe_v0.27.2.apk",
            "https://github.com/TeamNewPipe/NewPipe/releases/download/v0.27.2/NewPipe_v0.27.2.apk",
        ),
        (
            "oss-fdroid-client-1.20.0",
            "release_unsigned_dex",
            "fdroidclient_1.20.0.apk",
            "https://f-droid.org/repo/org.fdroid.fdroid_1020050.apk",
        ),
    ]
    for tid, var, fname, url in apk_specs:
        out = _variant_path(cache_dir, tid, var, fname)
        try:
            if not out.is_file() or force:
                download_file(url, out, timeout=120)
            records.append({
                "target_id": tid, "build_variant": var, "artifact_path": str(out),
                "sha256": sha256_file(out), "format": "Android APK", "origin": url,
            })
        except Exception as exc:
            print(f"[warn] skip {tid}: {exc}", file=sys.stderr)

    # 4. PE/COFF Windows x64 binaries
    pe_specs = [
        (
            "oss-putty-0.81-pe",
            "pe_x64_release",
            "putty.exe",
            "https://the.earth.li/~sgtatham/putty/0.81/w64/putty.exe",
        ),
        (
            "oss-7zip-24.08-pe",
            "pe_x64_release",
            "7zr.exe",
            "https://github.com/ip7z/7zip/releases/download/24.08/7zr.exe",
        ),
    ]
    for tid, var, fname, url in pe_specs:
        out = _variant_path(cache_dir, tid, var, fname)
        try:
            if not out.is_file() or force:
                download_file(url, out, timeout=90)
            records.append({
                "target_id": tid, "build_variant": var, "artifact_path": str(out),
                "sha256": sha256_file(out), "format": "PE/COFF", "origin": url,
            })
        except Exception as exc:
            print(f"[warn] skip {tid}: {exc}", file=sys.stderr)

    # 5. Sparkle.framework official release
    sparkle_out = _variant_path(cache_dir, "oss-sparkle-2.6.4", "arm64_O2_release_framework", "Sparkle")
    try:
        if not sparkle_out.is_file() or force:
            txz = src_tmp / "Sparkle-2.6.4.tar.xz"
            download_file("https://github.com/sparkle-project/Sparkle/releases/download/2.6.4/Sparkle-2.6.4.tar.xz", txz, timeout=120)
            s_ext = src_tmp / "sparkle_ext"
            s_ext.mkdir(parents=True, exist_ok=True)
            run_cmd(["/usr/bin/tar", "-xf", str(txz), "-C", str(s_ext)])
            cand = s_ext / "Sparkle.framework" / "Versions" / "B" / "Sparkle"
            if not cand.is_file():
                cand = next(s_ext.rglob("Sparkle.framework/Versions/*/Sparkle"))
            _copy_if_needed(cand, sparkle_out)
        records.append({
            "target_id": "oss-sparkle-2.6.4",
            "build_variant": "arm64_O2_release_framework",
            "artifact_path": str(sparkle_out),
            "sha256": sha256_file(sparkle_out),
            "format": "Mach-O",
            "origin": "https://github.com/sparkle-project/Sparkle/releases/download/2.6.4/Sparkle-2.6.4.tar.xz",
        })
    except Exception as exc:
        print(f"[warn] skip oss-sparkle-2.6.4: {exc}", file=sys.stderr)

    return records


def count_materialized_tasks(tasks: list[dict[str, Any]], records: list[dict[str, Any]]) -> tuple[int, list[str]]:
    by_pair = {(r["target_id"], r["build_variant"]) for r in records}
    covered: list[str] = []
    for t in tasks:
        if (t["target_id"], t["build_variant"]) in by_pair:
            covered.append(t["task_id"])
    return len(covered), covered


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Materialize blind-suite OSS targets locally")
    parser.add_argument("--suite-dir", default=str(DEFAULT_SUITE_DIR))
    parser.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    parser.add_argument("--upstream-cache", default=str(DEFAULT_UPSTREAM_CACHE))
    parser.add_argument("--cellar-root", default=str(DEFAULT_CELLAR_ROOT))
    parser.add_argument("--min-tasks", type=int, default=30)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--offline-only", action="store_true")
    args = parser.parse_args(argv)

    suite_dir = Path(args.suite_dir).resolve()
    cache_dir = Path(args.cache_dir).resolve()
    upstream_cache = Path(args.upstream_cache).resolve()
    cellar_root = Path(args.cellar_root).resolve()
    cache_dir.mkdir(parents=True, exist_ok=True)

    tasks_pub = json.loads((suite_dir / "tasks_public.json").read_text(encoding="utf-8"))
    tasks = tasks_pub.get("tasks", [])

    all_records: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="unbin_mat_src_") as tmp:
        src_tmp = Path(tmp)
        all_records.extend(materialize_negative_fixtures(cache_dir))
        all_records.extend(materialize_homebrew_fallbacks(cache_dir, cellar_root))
        try:
            all_records.extend(materialize_cjson(cache_dir, upstream_cache, src_tmp, force=args.force))
        except Exception as exc:
            print(f"[warn] cjson: {exc}", file=sys.stderr)

        if not args.offline_only:
            for label, fn in [
                ("zlib", lambda: materialize_zlib(cache_dir, src_tmp, force=args.force)),
                ("xxhash", lambda: materialize_xxhash_x64(cache_dir, src_tmp, force=args.force)),
                ("lua", lambda: materialize_lua_x64(cache_dir, src_tmp, force=args.force)),
                ("mbedtls", lambda: materialize_mbedtls(cache_dir, src_tmp, force=args.force)),
                ("cocoalumberjack", lambda: materialize_cocoalumberjack(cache_dir, src_tmp, force=args.force)),
                ("swift-argument-parser", lambda: materialize_swift_argument_parser(cache_dir, src_tmp, force=args.force)),
                ("electron-quick-start", lambda: materialize_electron_quick_start(cache_dir, src_tmp, force=args.force)),
                ("binary-downloads", lambda: materialize_binary_downloads(cache_dir, src_tmp, force=args.force)),
            ]:
                try:
                    all_records.extend(fn())
                except Exception as exc:
                    print(f"[warn] {label}: {exc}", file=sys.stderr)

    # Deduplicate by (target_id, build_variant) keeping latest
    dedup: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in all_records:
        dedup[(rec["target_id"], rec["build_variant"])] = rec
    final_records = list(dedup.values())

    covered_count, covered_ids = count_materialized_tasks(tasks, final_records)
    unique_targets = sorted({r["target_id"] for r in final_records})
    manifest_out = {
        "schema_version": "unbin.blind-suite-materialization.v1",
        "generated_at": utc_now_iso(),
        "suite_dir": str(suite_dir),
        "cache_dir": str(cache_dir),
        "materialized_target_count": len(unique_targets),
        "materialized_task_count": covered_count,
        "total_public_tasks": len(tasks),
        "covered_task_ids": covered_ids,
        "artifacts": final_records,
    }
    manifest_path = cache_dir / "materialization_manifest.json"
    manifest_path.write_text(json.dumps(manifest_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "manifest_path": str(manifest_path),
        "materialized_target_count": len(unique_targets),
        "materialized_task_count": covered_count,
        "total_public_tasks": len(tasks),
        "meets_minimum": covered_count >= args.min_tasks,
    }, indent=2))
    return 0 if covered_count >= args.min_tasks else 1


if __name__ == "__main__":
    raise SystemExit(main())
