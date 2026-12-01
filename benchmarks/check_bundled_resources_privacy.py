#!/usr/bin/env python3
"""Audit all resources bundled into dist/unbin.app and dist/Unbin-*-adhoc.zip.

Checks:
1. No developer machine paths (/Users/..., /tmp/..., /var/folders/..., 88vip)
2. No third-party sample names/offsets (Evernote, 印象笔记, FUN_003d8b14, 0x3D4B14, _UIApplicationMain)
3. No internal handoff/benchmark/dev-log references (CurrentHandoff, benchmarks/, wp3-item, flux3-prompt)
4. No broken relative Markdown links among bundled Documentation/*.md files
5. Optional --zip <path> mode to inspect every text/doc/script entry inside a built Ad Hoc ZIP
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

BUNDLED_DOCS = [
    "Install.md",
    "ReleaseScopeAndBoundaries.md",
    "DependencyLicenses.md",
    "ThirdPartyNotices.md",
    "AIProviders.md",
    "ProjectLicenseOptions.md",
]

BUNDLED_ADAPTERS = [
    "adapters/ghidra/DisableSwiftDemangler.java",
    "adapters/ghidra/ExportProgram.java",
    "adapters/ghidra/ImportAnnotations.java",
    "adapters/ghidra/TraceDynamicSlice.java",
    "adapters/frida/collect_blocks.py",
    "adapters/frida/collect_native_dependencies.py",
    "adapters/frida/frida_cache_scope.py",
    "adapters/frida/frida_process_guard.py",
]

FORBIDDEN_DOC_PATTERNS = [
    ("dev_user_path", re.compile(r"/Users/[^\s`'\"]+")),
    ("dev_username", re.compile(r"\b88vip\b")),
    ("tmp_path", re.compile(r"/tmp/[^\s`'\"]+")),
    ("var_folders_path", re.compile(r"/var/folders/[^\s`'\"]+")),
    ("third_party_sample", re.compile(r"Evernote|印象笔记|FUN_003d8b14|0x3D4B14|_UIApplicationMain")),
    ("internal_handoff", re.compile(r"CurrentHandoff|benchmarks/|wp3-item")),
    ("dev_machine_state", re.compile(r"当前 Mac|本机已安装|本机当前版本|flux3-prompt")),
]

FORBIDDEN_SCRIPT_PATTERNS = [
    ("dev_user_path", re.compile(r"/Users/[^\s`'\"]+")),
    ("dev_username", re.compile(r"\b88vip\b")),
    ("third_party_sample", re.compile(r"Evernote|印象笔记|FUN_003d8b14|0x3D4B14")),
]

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def scan_text(label: str, text: str, patterns: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    issues: list[str] = []
    for name, pat in patterns:
        for m in pat.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            issues.append(f"{label}:L{line_no} [{name}]: {m.group(0)}")
    return issues


def check_doc_links(doc_name: str, text: str, available_docs: set[str]) -> list[str]:
    issues: list[str] = []
    for m in MD_LINK_RE.finditer(text):
        target = m.group(1).strip()
        if not target or target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        target_path = target.split("#", 1)[0]
        if not target_path:
            continue
        # Resolve relative to Contents/Resources/Documentation/<doc_name>
        norm = Path(target_path).name if "/" not in target_path else target_path
        if target_path.startswith("../") or "/" in target_path:
            issues.append(f"Documentation/{doc_name}: broken/external relative link -> {target}")
        elif norm not in available_docs:
            issues.append(f"Documentation/{doc_name}: missing bundled link target -> {target}")
    return issues


def audit_source_tree() -> tuple[list[str], dict[str, int]]:
    issues: list[str] = []
    available_docs = set(BUNDLED_DOCS)
    checked = {"docs": 0, "adapters": 0, "skills": 0}

    for doc_name in BUNDLED_DOCS:
        p = ROOT / "docs" / doc_name
        if not p.is_file():
            issues.append(f"missing bundled doc: {p}")
            continue
        text = p.read_text(encoding="utf-8")
        checked["docs"] += 1
        issues.extend(scan_text(f"docs/{doc_name}", text, FORBIDDEN_DOC_PATTERNS))
        issues.extend(check_doc_links(doc_name, text, available_docs))

    for rel in BUNDLED_ADAPTERS:
        p = ROOT / rel
        if not p.is_file():
            issues.append(f"missing bundled adapter: {p}")
            continue
        text = p.read_text(encoding="utf-8")
        checked["adapters"] += 1
        issues.extend(scan_text(rel, text, FORBIDDEN_SCRIPT_PATTERNS))

    for p in sorted((ROOT / "skills").rglob("*")):
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8")
        checked["skills"] += 1
        issues.extend(scan_text(str(p.relative_to(ROOT)), text, FORBIDDEN_SCRIPT_PATTERNS))

    return issues, checked


def audit_zip(zip_path: Path) -> tuple[list[str], int]:
    issues: list[str] = []
    scanned = 0
    if not zip_path.is_file():
        return [f"ZIP not found: {zip_path}"], 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        doc_prefix = "unbin.app/Contents/Resources/Documentation/"
        available_docs = {
            n[len(doc_prefix):]
            for n in names
            if n.startswith(doc_prefix) and not n.endswith("/") and "/" not in n[len(doc_prefix):]
        }
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if name.startswith(doc_prefix) and name.endswith(".md"):
                text = zf.read(info).decode("utf-8")
                scanned += 1
                doc_name = name[len(doc_prefix):]
                issues.extend(scan_text(name, text, FORBIDDEN_DOC_PATTERNS))
                issues.extend(check_doc_links(doc_name, text, available_docs))
            elif name.endswith((".py", ".java", ".md", ".json", ".plist")) or name in {
                "unbin.app/Contents/Resources/LICENSE",
                "unbin.app/Contents/Resources/NOTICE",
            }:
                text = zf.read(info).decode("utf-8", errors="replace")
                scanned += 1
                issues.extend(scan_text(name, text, FORBIDDEN_SCRIPT_PATTERNS))
            elif name == "unbin.app/Contents/MacOS/RevoReverse":
                raw = zf.read(info)
                scanned += 1
                for bpat, label in (
                    (rb"/Users/88vip", "developer username path in Mach-O binary"),
                    (rb"/Users/[A-Za-z0-9._-]+/Documents/Revo-Reverse", "developer workspace path in Mach-O binary"),
                ):
                    hits = re.findall(bpat, raw)
                    if hits:
                        issues.append(f"{name}: {label} ({len(hits)} matches)")
    return issues, scanned


def audit_license_and_distribution(zip_path: Path | None, zip_sha: str | None) -> tuple[list[str], dict[str, object]]:
    issues: list[str] = []
    summary: dict[str, object] = {
        "third_party_swiftpm_packages": 0,
        "bundled_adapters_documented": 0,
        "sbom_verified": False,
    }

    pkg_swift = ROOT / "Package.swift"
    if not pkg_swift.is_file():
        issues.append("missing Package.swift")
    else:
        pkg_text = pkg_swift.read_text(encoding="utf-8")
        pkg_deps = re.findall(r"\.package\s*\(", pkg_text)
        summary["third_party_swiftpm_packages"] = len(pkg_deps)
        if pkg_deps:
            issues.append(f"Package.swift declares {len(pkg_deps)} third-party .package(...) dependencies; update license/SBOM audit")

    dep_licenses_path = ROOT / "docs" / "DependencyLicenses.md"
    if not dep_licenses_path.is_file():
        issues.append("missing docs/DependencyLicenses.md")
    else:
        dep_text = dep_licenses_path.read_text(encoding="utf-8")
        documented = 0
        for rel in BUNDLED_ADAPTERS:
            basename = Path(rel).name
            if basename in dep_text:
                documented += 1
            else:
                issues.append(f"docs/DependencyLicenses.md missing bundled adapter reference: {basename}")
        summary["bundled_adapters_documented"] = documented

    for required_doc in ("ThirdPartyNotices.md", "ProjectLicenseOptions.md"):
        p = ROOT / "docs" / required_doc
        if not p.is_file() or not p.read_text(encoding="utf-8").strip():
            issues.append(f"missing or empty required license/notice doc: docs/{required_doc}")

    root_license = ROOT / "LICENSE"
    if not root_license.is_file():
        issues.append("missing root LICENSE file")
    else:
        lic_text = root_license.read_text(encoding="utf-8")
        if "Apache License" not in lic_text or "Version 2.0" not in lic_text:
            issues.append("root LICENSE does not contain standard Apache License Version 2.0 header")
        issues.extend(scan_text("LICENSE", lic_text, FORBIDDEN_SCRIPT_PATTERNS))

    root_notice = ROOT / "NOTICE"
    if not root_notice.is_file() or not root_notice.read_text(encoding="utf-8").strip():
        issues.append("missing or empty root NOTICE file")
    else:
        issues.extend(scan_text("NOTICE", root_notice.read_text(encoding="utf-8"), FORBIDDEN_SCRIPT_PATTERNS))

    sbom_path = ROOT / "docs" / "SBOM_20261128.cdx.json"
    if not sbom_path.is_file():
        issues.append(f"missing SBOM: {sbom_path.relative_to(ROOT)}")
    else:
        try:
            sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
            props = {
                p.get("name"): p.get("value")
                for p in sbom.get("metadata", {}).get("properties", [])
                if isinstance(p, dict)
            }
            sbom_fp = str(props.get("unbin:source_fingerprint") or "")
            sys.path.insert(0, str(ROOT / "scripts"))
            import self_check_gate  # type: ignore

            cur_fp = str(self_check_gate.source_fingerprint())
            if not sbom_fp or sbom_fp == "unknown" or sbom_fp != cur_fp:
                issues.append(f"SBOM unbin:source_fingerprint mismatch: sbom={sbom_fp!r} expected={cur_fp!r}")
            if zip_path is not None and zip_sha:
                zip_rel = str(zip_path.resolve().relative_to(ROOT.resolve()))
                comp_hashes = {
                    c.get("name"): (c.get("hashes") or [{}])[0].get("content")
                    for c in sbom.get("components", [])
                    if isinstance(c, dict)
                }
                if comp_hashes.get(zip_rel) != zip_sha:
                    issues.append(
                        f"SBOM component hash mismatch for {zip_rel}: sbom={comp_hashes.get(zip_rel)!r} actual={zip_sha!r}"
                    )
            if not any(i.startswith("SBOM ") for i in issues):
                summary["sbom_verified"] = True
        except Exception as exc:
            issues.append(f"failed to validate SBOM {sbom_path.name}: {exc}")

    if zip_path is not None and zip_path.is_file():
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = set(zf.namelist())
            for doc_name in BUNDLED_DOCS:
                expected = f"unbin.app/Contents/Resources/Documentation/{doc_name}"
                if expected not in names:
                    issues.append(f"ZIP missing required bundled doc: {expected}")
            for required_res in (
                "unbin.app/Contents/Resources/LICENSE",
                "unbin.app/Contents/Resources/NOTICE",
                "unbin.app/Contents/Resources/GhidraScripts/ImportAnnotations.java",
            ):
                if required_res not in names:
                    issues.append(f"ZIP missing required bundled resource: {required_res}")
            for name in sorted(names):
                if name.startswith("unbin.app/Contents/Resources/") and name.endswith((".dylib", ".so")):
                    issues.append(f"ZIP contains unexpected native binary in Resources: {name}")

    return issues, summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--zip", type=Path, default=None, help="Optional Ad Hoc ZIP path to audit")
    args = parser.parse_args()

    issues, checked = audit_source_tree()
    print(f"source_tree_checked={checked}")

    zip_sha: str | None = None
    if args.zip is not None:
        zip_issues, zip_scanned = audit_zip(args.zip)
        zip_sha = hashlib.sha256(args.zip.read_bytes()).hexdigest() if args.zip.is_file() else "missing"
        print(f"zip_path={args.zip} zip_sha256={zip_sha} zip_text_entries_scanned={zip_scanned}")
        issues.extend(zip_issues)

    lic_issues, lic_summary = audit_license_and_distribution(args.zip, zip_sha)
    print(f"license_distribution_checked={lic_summary}")
    issues.extend(lic_issues)

    if issues:
        print(f"BUNDLED_RESOURCES_PRIVACY_ISSUES={len(issues)}")
        for item in issues:
            print(f"  ISSUE: {item}")
        print("ITEM_160_BUNDLED_PRIVACY_PASS=False")
        print("ITEM_160_LICENSE_DISTRIBUTION_PASS=False")
        return 1

    print("BUNDLED_RESOURCES_PRIVACY_ISSUES=0")
    print("ITEM_160_BUNDLED_PRIVACY_PASS=True")
    print("ITEM_160_LICENSE_DISTRIBUTION_PASS=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
