#!/usr/bin/env python3
"""Build 6 deterministic local comparison fixtures and run Unbin CLI static inspection.

Used for Task 210 side-by-side comparison with REA MCP on the exact same files
and hardware (Apple M1 Max 32GB). Read-only static inspection only; no target
execution and no remote model calls.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any

OUT_DIR = Path("/tmp/unbin-rea-compare-20261126")
REPO_ROOT = Path(__file__).resolve().parent.parent
UNBIN_CLI = REPO_ROOT / ".build" / "debug" / "RevoReverse"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_arm64_c_stripped(out_dir: Path) -> Path:
    src = out_dir / "c_sample.c"
    bin_path = out_dir / "arm64_c_stripped"
    src.write_text(
        '#include <stdio.h>\n'
        '#include <stdint.h>\n'
        'static const char *kTag = "UNBIN_COMPARE_C_MARKER";\n'
        'uint32_t checksum_u32(const uint8_t *buf, size_t n) {\n'
        '  uint32_t acc = 0x811c9dc5u;\n'
        '  for (size_t i = 0; i < n; ++i) { acc ^= buf[i]; acc *= 0x01000193u; }\n'
        '  return acc;\n'
        '}\n'
        'int main(int argc, char **argv) {\n'
        '  printf("%s:%u\\n", kTag, checksum_u32((const uint8_t *)kTag, 22));\n'
        '  return argc > 1 ? 0 : 1;\n'
        '}\n',
        encoding="utf-8",
    )
    subprocess.run(
        ["clang", "-arch", "arm64", "-O2", str(src), "-o", str(bin_path)],
        check=True,
    )
    subprocess.run(["strip", "-x", str(bin_path)], check=True)
    return bin_path


def build_arm64_objc_stripped(out_dir: Path) -> Path:
    src = out_dir / "objc_sample.m"
    bin_path = out_dir / "arm64_objc_stripped"
    src.write_text(
        '#import <Foundation/Foundation.h>\n'
        '@protocol VaultPolicy <NSObject>\n'
        '- (BOOL)allowUnlockForUser:(NSString *)user;\n'
        '@end\n'
        '@interface VaultManager : NSObject <VaultPolicy>\n'
        '- (BOOL)allowUnlockForUser:(NSString *)user;\n'
        '- (NSString *)vaultDigest;\n'
        '@end\n'
        '@implementation VaultManager\n'
        '- (BOOL)allowUnlockForUser:(NSString *)user { return [user isEqualToString:@"admin"]; }\n'
        '- (NSString *)vaultDigest { return @"UNBIN_OBJC_DIGEST_V1"; }\n'
        '@end\n'
        'int main(void) {\n'
        '  @autoreleasepool {\n'
        '    VaultManager *m = [VaultManager new];\n'
        '    NSLog(@"%@ %d", [m vaultDigest], [m allowUnlockForUser:@"admin"]);\n'
        '  }\n'
        '  return 0;\n'
        '}\n',
        encoding="utf-8",
    )
    subprocess.run(
        [
            "clang",
            "-arch",
            "arm64",
            "-O2",
            "-fobjc-arc",
            "-framework",
            "Foundation",
            str(src),
            "-o",
            str(bin_path),
        ],
        check=True,
    )
    subprocess.run(["strip", "-x", str(bin_path)], check=True)
    return bin_path


def build_arm64_swift(out_dir: Path) -> Path:
    src = out_dir / "swift_sample.swift"
    bin_path = out_dir / "arm64_swift"
    src.write_text(
        'import Foundation\n'
        'public struct TokenValidator {\n'
        '  public let prefix: String\n'
        '  public func validate(_ token: String) -> Bool {\n'
        '    return token.hasPrefix(prefix) && token.count >= 12\n'
        '  }\n'
        '}\n'
        'let v = TokenValidator(prefix: "UNBIN-")\n'
        'print(v.validate("UNBIN-123456"))\n',
        encoding="utf-8",
    )
    subprocess.run(
        ["swiftc", "-O", "-target", "arm64-apple-macos13.0", str(src), "-o", str(bin_path)],
        check=True,
    )
    return bin_path


def build_electron_asar(out_dir: Path) -> Path:
    asar_path = out_dir / "electron_sample.asar"
    pkg_json = json.dumps(
        {"name": "unbin-compare-electron", "version": "1.0.0", "main": "main.js"}
    ).encode("utf-8")
    main_js = (
        'const { app, BrowserWindow, ipcMain } = require("electron");\n'
        'ipcMain.handle("vault:unlock", async (_e, pin) => pin === "4242");\n'
        'function createWindow() {\n'
        '  new BrowserWindow({ webPreferences: { preload: "preload.js", nodeIntegration: false, contextIsolation: true } });\n'
        '}\n'
        'app.whenReady().then(createWindow);\n'
    ).encode("utf-8")
    preload_js = (
        'const { contextBridge, ipcRenderer } = require("electron");\n'
        'contextBridge.exposeInMainWorld("vault", { unlock: (p) => ipcRenderer.invoke("vault:unlock", p) });\n'
    ).encode("utf-8")

    files = [
        ("package.json", pkg_json),
        ("main.js", main_js),
        ("preload.js", preload_js),
    ]
    header_files: dict[str, Any] = {}
    offset = 0
    payload = bytearray()
    for name, content in files:
        header_files[name] = {"size": len(content), "offset": str(offset)}
        payload.extend(content)
        offset += len(content)

    header_json = json.dumps({"files": header_files}, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(header_json) % 4)) % 4
    header_padded = header_json + (b"\x00" * pad)
    string_pickle = struct.pack("<I", len(header_json)) + header_padded
    inner_pickle = struct.pack("<I", len(string_pickle)) + string_pickle
    outer_pickle = struct.pack("<II", 4, len(inner_pickle)) + inner_pickle
    asar_path.write_bytes(outer_pickle + bytes(payload))
    return asar_path


def _build_minimal_axml(strings: list[str]) -> bytes:
    """Build a minimal valid Android binary XML (AXML) with UTF-8 string pool."""
    # String pool entries (UTF-8: char_len, byte_len, bytes, 0x00)
    encoded_entries = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(len(encoded_entries))
        b = s.encode("utf-8")
        encoded_entries.append(len(s))
        encoded_entries.append(len(b))
        encoded_entries.extend(b)
        encoded_entries.append(0)
    while len(encoded_entries) % 4 != 0:
        encoded_entries.append(0)

    header_size = 28
    offsets_size = 4 * len(strings)
    strings_start = header_size + offsets_size
    chunk_size = strings_start + len(encoded_entries)
    UTF8_FLAG = 1 << 8
    pool_chunk = struct.pack(
        "<HHIIIII",
        0x0001,  # RES_STRING_POOL_TYPE
        header_size,
        chunk_size,
        len(strings),
        0,  # styleCount
        UTF8_FLAG,
        strings_start,
    ) + struct.pack("<I", 0)  # stylesStart
    for off in offsets:
        pool_chunk += struct.pack("<I", off)
    pool_chunk += bytes(encoded_entries)

    total_size = 8 + len(pool_chunk)
    return struct.pack("<HHI", 0x0003, 8, total_size) + pool_chunk


def _build_minimal_dex() -> bytes:
    """Build a minimal valid DEX 035 file with 2 strings."""
    header_size = 0x70
    str_data_0 = b"\x16Lcom/unbin/demo/Main;\x00"
    str_data_1 = b"\x04main\x00"
    string_ids_off = header_size
    str_0_off = string_ids_off + 8
    str_1_off = str_0_off + len(str_data_0)
    file_size = str_1_off + len(str_data_1)

    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, file_size)
    struct.pack_into("<I", header, 36, header_size)
    struct.pack_into("<I", header, 40, 0x12345678)
    struct.pack_into("<I", header, 56, 2)  # string_ids_size
    struct.pack_into("<I", header, 60, string_ids_off)  # string_ids_off
    body = struct.pack("<II", str_0_off, str_1_off) + str_data_0 + str_data_1
    return bytes(header) + body


def build_android_apk(out_dir: Path) -> Path:
    apk_path = out_dir / "android_sample.apk"
    axml = _build_minimal_axml(
        [
            "manifest",
            "package",
            "com.unbin.compare.demo",
            "uses-permission",
            "android.permission.INTERNET",
            "application",
            "activity",
            "com.unbin.compare.demo.MainActivity",
        ]
    )
    dex = _build_minimal_dex()
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("classes.dex", dex)
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF" + b"\x00" * 60)
        zf.writestr("META-INF/CERT.RSA", b"FAKE_CERT_BLOCK_FOR_STATIC_ENUM")
    return apk_path


def build_corrupt_macho(out_dir: Path) -> Path:
    path = out_dir / "corrupt_macho.bin"
    path.write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 2))
    return path


def run_unbin_cli(subcmd: str, target: Path) -> dict[str, Any]:
    cmd = ["/usr/bin/time", "-l", str(UNBIN_CLI), "cli", subcmd, "--binary", str(target)]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    rss_match = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
    peak_rss_mb = round(int(rss_match.group(1)) / (1024 * 1024), 2) if rss_match else None
    parsed: Any = None
    try:
        parsed = json.loads(proc.stdout)
    except Exception:
        parsed = proc.stdout[:400]
    return {
        "command": f"{UNBIN_CLI.name} cli {subcmd} --binary {target}",
        "exit_code": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "peak_rss_mb": peak_rss_mb,
        "output": parsed,
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    fixtures = {
        "arm64_c_stripped": (build_arm64_c_stripped(OUT_DIR), "static-facts"),
        "arm64_objc_stripped": (build_arm64_objc_stripped(OUT_DIR), "static-facts"),
        "arm64_swift": (build_arm64_swift(OUT_DIR), "static-facts"),
        "electron_sample.asar": (build_electron_asar(OUT_DIR), "static-facts"),
        "android_sample.apk": (build_android_apk(OUT_DIR), "static-facts"),
        "corrupt_macho.bin": (build_corrupt_macho(OUT_DIR), "static-facts"),
    }

    results: dict[str, Any] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "unbin_cli": str(UNBIN_CLI),
        "fixtures": {},
    }
    for name, (path, subcmd) in fixtures.items():
        res = run_unbin_cli(subcmd, path)
        results["fixtures"][name] = {
            "path": str(path),
            "size_bytes": path.stat().st_size,
            "sha256": sha256_file(path),
            "unbin": res,
        }
        print(
            f"[Unbin] {name}: exit={res['exit_code']} time={res['elapsed_ms']}ms "
            f"rss={res['peak_rss_mb']}MB"
        )

    out_json = OUT_DIR / "unbin_results.json"
    out_json.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Saved Unbin results to {out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
