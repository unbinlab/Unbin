#!/usr/bin/env python3
"""Build 10 deterministic local comparison fixtures and run Unbin CLI static inspection.

Used for Task 230 expanded side-by-side comparison with pinned REA MCP
(2bb554e8b05b945b1bf6cfe7d25b9b1ca0b60e5c / Skill v49) on the exact same files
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

OUT_DIR = Path("/tmp/unbin-rea-compare-20261128")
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


def build_pe_x64_sample(out_dir: Path) -> Path:
    """Build a minimal valid PE32+ (x86_64) executable with .text section."""
    pe_path = out_dir / "pe_x64_sample.exe"
    buf = bytearray(0x400)
    # DOS header
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    # PE signature
    buf[0x80:0x84] = b"PE\x00\x00"
    # COFF header: Machine=0x8664 (AMD64), NumberOfSections=1, SizeOfOptionalHeader=0xF0, Characteristics=0x0022
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    # Optional header (PE32+): Magic=0x20B, AddressOfEntryPoint=0x1000, ImageBase=0x140000000
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x020B)
    struct.pack_into("<I", buf, opt + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", buf, opt + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", buf, opt + 36, 0x200)   # FileAlignment
    struct.pack_into("<I", buf, opt + 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", buf, opt + 60, 0x200)   # SizeOfHeaders
    struct.pack_into("<H", buf, opt + 68, 3)       # Subsystem = WINDOWS_CUI
    struct.pack_into("<H", buf, opt + 70, 0x8160)  # DllCharacteristics (ASLR|DEP|HighEntropyVA)
    struct.pack_into("<I", buf, opt + 108, 16)     # NumberOfRvaAndSizes
    # Section header (.text)
    sec = opt + 0xF0
    buf[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x100, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    # Minimal x64 ret stub in .text
    buf[0x200:0x204] = b"\x31\xc0\xc3\x90"
    pe_path.write_bytes(bytes(buf))
    return pe_path


def build_elf_arm64_sample(out_dir: Path) -> Path:
    """Build a minimal valid ELF64 AArch64 executable."""
    elf_path = out_dir / "elf_arm64_sample.elf"
    buf = bytearray(0x200)
    # ELF64 header
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16,
                     3,       # ET_DYN (PIE)
                     183,     # EM_AARCH64
                     1,       # EV_CURRENT
                     0x1000,  # e_entry
                     64,      # e_phoff
                     0,       # e_shoff
                     0,       # e_flags
                     64,      # e_ehsize
                     56,      # e_phentsize
                     1,       # e_phnum
                     64,      # e_shentsize
                     0,       # e_shnum
                     0)       # e_shstrndx
    # One PT_LOAD program header at offset 64
    struct.pack_into("<IIQQQQQQ", buf, 64,
                     1,       # PT_LOAD
                     5,       # PF_R | PF_X
                     0,       # p_offset
                     0x1000,  # p_vaddr
                     0x1000,  # p_paddr
                     0x200,   # p_filesz
                     0x200,   # p_memsz
                     0x1000)  # p_align
    elf_path.write_bytes(bytes(buf))
    return elf_path


def build_electron_asar(out_dir: Path) -> Path:
    asar_path = out_dir / "electron_sample.asar"
    pkg = json.dumps({"name": "compare-electron", "version": "1.0.0", "main": "main.js"}).encode("utf-8")
    main_js = (
        'const { app, BrowserWindow, ipcMain } = require("electron");\n'
        'ipcMain.handle("vault:unlock", () => ({ ok: true }));\n'
        'function create() {\n'
        '  new BrowserWindow({ webPreferences: { preload: "preload.js", nodeIntegration: false, contextIsolation: true } });\n'
        '}\n'
        'module.exports = { create };\n'
    ).encode("utf-8")
    preload_js = (
        'const { contextBridge, ipcRenderer } = require("electron");\n'
        'contextBridge.exposeInMainWorld("vault", { unlock: () => ipcRenderer.invoke("vault:unlock") });\n'
    ).encode("utf-8")
    header_obj = {
        "files": {
            "package.json": {"size": len(pkg), "offset": "0"},
            "main.js": {"size": len(main_js), "offset": str(len(pkg))},
            "preload.js": {"size": len(preload_js), "offset": str(len(pkg) + len(main_js))},
        }
    }
    header_json = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
    pad_len = (4 - (len(header_json) % 4)) % 4
    header_padded = header_json + (b"\x00" * pad_len)
    string_pickle = struct.pack("<I", len(header_json)) + header_padded
    inner_pickle = struct.pack("<I", len(string_pickle)) + string_pickle
    outer_pickle = struct.pack("<II", 4, len(inner_pickle)) + inner_pickle
    asar_path.write_bytes(outer_pickle + pkg + main_js + preload_js)
    return asar_path


def build_java_jar(out_dir: Path) -> Path:
    """Compile a real Java class and package it into a JAR using javac/jar."""
    src_dir = out_dir / "java_src"
    src_dir.mkdir(parents=True, exist_ok=True)
    java_file = src_dir / "VaultCheck.java"
    java_file.write_text(
        'public class VaultCheck {\n'
        '  public static boolean isValid(String token) {\n'
        '    return token != null && token.startsWith("UNBIN-");\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    subprocess.run(["javac", str(java_file)], check=True)
    jar_path = out_dir / "java_sample.jar"
    subprocess.run(["jar", "cf", str(jar_path), "-C", str(src_dir), "VaultCheck.class"], check=True)
    return jar_path


def build_dotnet_dll(out_dir: Path) -> Path:
    """Build a minimal valid ECMA-335 PE32+ .NET/CIL assembly with BSJB metadata."""
    dll_path = out_dir / "dotnet_sample.dll"
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x014C, 1, 0, 0, 0, 0xE0, 0x2102)
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x010B)       # PE32
    struct.pack_into("<I", buf, opt + 28, 0x10000000)
    struct.pack_into("<I", buf, opt + 32, 0x1000)
    struct.pack_into("<I", buf, opt + 36, 0x200)
    struct.pack_into("<I", buf, opt + 56, 0x2000)
    struct.pack_into("<I", buf, opt + 60, 0x200)
    struct.pack_into("<H", buf, opt + 68, 3)
    struct.pack_into("<I", buf, opt + 92, 16)
    # DataDirectory[14] (CLR Runtime Header) at opt + 96 + 14*8 = opt + 208
    struct.pack_into("<II", buf, opt + 208, 0x1000, 72)
    # Section .text at file offset 0x200, RVA 0x1000
    sec = opt + 0xE0
    buf[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x300, 0x1000, 0x400, 0x200, 0, 0, 0, 0, 0x60000020)
    # IMAGE_COR20_HEADER at 0x200 (RVA 0x1000)
    struct.pack_into("<IHHII", buf, 0x200, 72, 2, 5, 0x1050, 0x100)  # MetaData RVA=0x1050, Size=0x100
    # BSJB metadata root at 0x250 (RVA 0x1050)
    bsjb = 0x250
    buf[bsjb : bsjb + 4] = b"BSJB"
    struct.pack_into("<HHI", buf, bsjb + 4, 1, 1, 0)
    ver = b"v4.0.30319\x00\x00"
    struct.pack_into("<I", buf, bsjb + 12, len(ver))
    buf[bsjb + 16 : bsjb + 16 + len(ver)] = ver
    hdr2 = bsjb + 16 + len(ver)
    struct.pack_into("<HH", buf, hdr2, 0, 1)  # flags=0, streams=1
    # Stream 0: #Strings
    s0 = hdr2 + 4
    struct.pack_into("<II", buf, s0, 0x40, 0x20)
    buf[s0 + 8 : s0 + 17] = b"#Strings\x00"
    buf[bsjb + 0x40 : bsjb + 0x56] = b"\x00UnbinCompare.dll\x00Demo\x00"
    dll_path.write_bytes(bytes(buf))
    return dll_path


def build_android_apk(out_dir: Path) -> Path:
    apk_path = out_dir / "android_sample.apk"
    dex = bytearray(0x120)
    dex[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", dex, 32, len(dex))
    struct.pack_into("<I", dex, 36, 0x70)
    struct.pack_into("<I", dex, 40, 0x12345678)
    manifest = (
        b"\x03\x00\x08\x00"
        + b"com.unbin.compare.demo\x00"
        + b"android.permission.INTERNET\x00"
    )
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", bytes(dex))
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF" + b"\x00" * 60)
        zf.writestr("META-INF/CERT.RSA", b"DUMMY-CERT")
    return apk_path


def build_corrupt_macho(out_dir: Path) -> Path:
    p = out_dir / "corrupt_macho.bin"
    p.write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 2))
    return p


def run_unbin_cli(subcmd: str, target_path: Path) -> dict[str, Any]:
    cmd = ["/usr/bin/time", "-l", str(UNBIN_CLI), "cli", subcmd, "--binary", str(target_path)]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    rss_bytes = None
    for line in proc.stderr.splitlines():
        m = re.search(r"(\d+)\s+maximum resident set size", line)
        if m:
            rss_bytes = int(m.group(1))
            break
    parsed = None
    try:
        parsed = json.loads(proc.stdout)
    except Exception:
        parsed = {"raw_stdout": proc.stdout[:500]}
    return {
        "command": f"RevoReverse cli {subcmd} {target_path.name}",
        "exit_code": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "peak_rss_mb": round(rss_bytes / (1024 * 1024), 2) if rss_bytes else None,
        "output": parsed,
        "stderr_tail": proc.stderr.strip().splitlines()[-3:] if proc.stderr.strip() else [],
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    fixtures = [
        ("arm64_c_stripped", "Mach-O ARM64 C (-O2, stripped)", "static-facts", build_arm64_c_stripped(OUT_DIR)),
        ("arm64_objc_stripped", "Mach-O ARM64 ObjC (-O2, stripped)", "static-facts", build_arm64_objc_stripped(OUT_DIR)),
        ("arm64_swift", "Mach-O ARM64 Swift (-O)", "static-facts", build_arm64_swift(OUT_DIR)),
        ("pe_x64_sample", "PE/COFF x86_64", "package-format", build_pe_x64_sample(OUT_DIR)),
        ("elf_arm64_sample", "ELF64 AArch64 PIE", "package-format", build_elf_arm64_sample(OUT_DIR)),
        ("electron_sample", "Electron ASAR", "package-format", build_electron_asar(OUT_DIR)),
        ("java_sample", "Java JAR (.class)", "package-format", build_java_jar(OUT_DIR)),
        ("dotnet_sample", ".NET/CIL PE32", "package-format", build_dotnet_dll(OUT_DIR)),
        ("android_sample", "Android APK", "package-format", build_android_apk(OUT_DIR)),
        ("corrupt_macho", "Negative Truncated Mach-O", "static-facts", build_corrupt_macho(OUT_DIR)),
    ]
    results = []
    for fid, category, subcmd, path in fixtures:
        res = run_unbin_cli(subcmd, path)
        results.append({
            "id": fid,
            "category": category,
            "path": str(path),
            "size_bytes": path.stat().st_size,
            "sha256": sha256_file(path),
            "unbin": res,
        })
        print(f"{fid:20s} | sha256={results[-1]['sha256'][:12]} | exit={res['exit_code']} | {res['elapsed_ms']:7.2f} ms | rss={res['peak_rss_mb']} MB")
    out_json = OUT_DIR / "unbin_results.json"
    out_json.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nWrote {out_json}")


if __name__ == "__main__":
    main()
