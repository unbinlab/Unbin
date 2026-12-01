#!/usr/bin/env python3
"""
Generate a CycloneDX 1.5 JSON SBOM for Unbin (H02).
Inspects Package.swift, built release artifacts (App, ZIP, Info.plist, bundled scripts),
and local external toolchains without network access.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT_SBOM = REPO_ROOT / "docs" / "SBOM_20261128.cdx.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_version(cmd: list[str]) -> str:
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=5)
        return out.strip().splitlines()[0] if out.strip() else "unknown"
    except Exception:
        return "not_installed"


def compute_source_fingerprint() -> str:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import self_check_gate  # type: ignore

    fp = str(self_check_gate.source_fingerprint()).strip()
    if not fp or fp == "unknown":
        raise RuntimeError("Failed to compute valid source fingerprint from self_check_gate.source_fingerprint()")
    return fp


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOM for Unbin")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUT_SBOM)
    parser.add_argument("--app-bundle", type=Path, default=REPO_ROOT / "dist" / "unbin.app")
    parser.add_argument("--release-zip", type=Path, default=REPO_ROOT / "dist" / "Unbin-0.1.0-arm64-adhoc.zip")
    args = parser.parse_args()

    pkg_path = REPO_ROOT / "Package.swift"
    pkg_sha = sha256_file(pkg_path)
    source_fp = compute_source_fingerprint()

    app_exec = args.app_bundle / "Contents" / "MacOS" / "RevoReverse"
    info_plist = args.app_bundle / "Contents" / "Info.plist"
    resources_dir = args.app_bundle / "Contents" / "Resources"

    release_version = "0.1.0"
    if info_plist.exists():
        try:
            with info_plist.open("rb") as f:
                plist_data = plistlib.load(f)
            release_version = str(plist_data.get("CFBundleShortVersionString") or "0.1.0")
        except Exception:
            pass

    components: list[dict] = [
        {
            "type": "file",
            "name": "Package.swift",
            "version": release_version,
            "hashes": [{"alg": "SHA-256", "content": pkg_sha}],
        },
        {
            "type": "library",
            "name": "CSQLite",
            "version": "system-macos",
            "description": "macOS system SQLite3 C library shim (zero third-party SwiftPM packages)",
            "licenses": [{"license": {"id": "blessing"}}],
        },
        {
            "type": "application",
            "name": "swift-toolchain",
            "version": cmd_version(["xcrun", "swift", "--version"]),
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
        {
            "type": "application",
            "name": "apple-clang",
            "version": cmd_version(["clang", "--version"]),
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
        {
            "type": "application",
            "name": "python3",
            "version": cmd_version(["python3", "--version"]),
            "licenses": [{"license": {"id": "PSF-2.0"}}],
        },
        {
            "type": "application",
            "name": "z3",
            "version": cmd_version(["z3", "--version"]),
            "licenses": [{"license": {"id": "MIT"}}],
        },
    ]

    for license_file in ("LICENSE", "NOTICE"):
        lf_path = REPO_ROOT / license_file
        if lf_path.is_file():
            components.append({
                "type": "file",
                "name": license_file,
                "version": release_version,
                "hashes": [{"alg": "SHA-256", "content": sha256_file(lf_path)}],
            })

    if app_exec.exists():
        components.append({
            "type": "application",
            "name": "dist/unbin.app/Contents/MacOS/RevoReverse",
            "version": release_version,
            "description": "Signed macOS ARM64 release executable",
            "hashes": [{"alg": "SHA-256", "content": sha256_file(app_exec)}],
        })

    if info_plist.exists():
        components.append({
            "type": "file",
            "name": "dist/unbin.app/Contents/Info.plist",
            "version": release_version,
            "description": "Release bundle Info.plist",
            "hashes": [{"alg": "SHA-256", "content": sha256_file(info_plist)}],
        })

    if args.release_zip.exists():
        components.append({
            "type": "file",
            "name": str(args.release_zip.relative_to(REPO_ROOT)),
            "version": release_version,
            "description": "Offline macOS ARM64 Ad Hoc release archive",
            "hashes": [{"alg": "SHA-256", "content": sha256_file(args.release_zip)}],
        })

    if resources_dir.exists():
        for res_file in sorted(resources_dir.rglob("*")):
            if res_file.is_file() and res_file.suffix in {".py", ".js", ".sh", ".java", ".plist"}:
                rel = str(res_file.relative_to(REPO_ROOT))
                components.append({
                    "type": "file",
                    "name": rel,
                    "version": release_version,
                    "description": "Bundled adapter/resource script",
                    "hashes": [{"alg": "SHA-256", "content": sha256_file(res_file)}],
                })

    meta_hashes = [{"alg": "SHA-256", "content": sha256_file(app_exec) if app_exec.exists() else pkg_sha}]
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "properties": [
                {"name": "unbin:source_fingerprint", "value": source_fp},
                {"name": "unbin:release_version", "value": release_version},
            ],
            "component": {
                "type": "application",
                "name": "Unbin (RevoReverse)",
                "version": release_version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "hashes": meta_hashes,
            },
        },
        "components": components,
    }

    args.output.write_text(json.dumps(sbom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {args.output} ({len(components)} components, version={release_version}, source_fingerprint={source_fp[:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
