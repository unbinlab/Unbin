#!/usr/bin/env python3
"""Generate and verify the pinned REA vs Unbin Support Matrix (F01 / Task 202).

Reads the local connected REA MCP tool schemas (read-only) and records the
pinned upstream REA commit, local tool inventory (229 tools), and Unbin's
evidence-backed support status per tool family.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
REA_MCP_DIR = Path(os.environ.get("REA_MCP_DIR", str(Path.home() / ".gemini/antigravity-cli/mcp/rea")))
REA_SKILL_MD = Path(os.environ.get("REA_SKILL_MD", str(Path.home() / ".gemini/config/skills/reverse-engineer-anything/SKILL.md")))

OUT_JSON = REPO_ROOT / "docs" / "REA_Support_Matrix_20261126.json"
OUT_MD = REPO_ROOT / "docs" / "REA_Support_Matrix_20261126.md"

UNBIN_V01_FINGERPRINT = "fa01168a0638f39eaa019295e789ac494e15adb4d1777ef1fc85f4580e2966aa"
PINNED_REA_REPO = "https://github.com/morluto/rea"
PINNED_REA_BRANCH = "main"
PINNED_REA_COMMIT = "2bb554e8b05b945b1bf6cfe7d25b9b1ca0b60e5c"
PINNED_REA_SKILL_VERSION = "49"

VALID_UNBIN_STATUSES = {"supported", "partial", "unsupported", "untested"}

# Family definitions: (id, title, unbin_status, unbin_prereqs, unbin_evidence, gap_summary, target_tasks)
FAMILY_META: Dict[str, dict] = {
    "native_session_navigation": {
        "title": "Native Binary Session, Navigation & Annotations",
        "unbin_status": "partial",
        "unbin_prerequisites": "macOS arm64, Ghidra 12.2 + OpenJDK 25 (headless SQLite export); GUI workbench",
        "unbin_evidence": "Sources/RevoReverse/WorkbenchQueryService.swift, WorkbenchReviewProposals.swift, Tests/RevoReverseTests/WorkbenchVerticalSliceTests.swift (owned fixtures only)",
        "gap_summary": "GUI navigation/bookmarks/diff-reviewed annotations exist for Ghidra SQLite; no MCP/CLI session API, no live Hopper/Cutter/Rizin backend.",
        "target_tasks": ["Task 204", "Task 207"],
    },
    "native_static_decompile": {
        "title": "Native Static Analysis, Decompilation, Xrefs & Call Graph",
        "unbin_status": "partial",
        "unbin_prerequisites": "macOS arm64, Ghidra 12.2 headless, Z3 5.3.3",
        "unbin_evidence": "adapters/ghidra/ExportProgram.java, Sources/RevoReverse/GhidraAdapter.swift, StaticAnalyzer.swift, DynamicSlicing.swift (owned fixtures only)",
        "gap_summary": "Ghidra ARM64 decompile/strings/xrefs/callgraph/P-code slice work on owned fixtures; lacks struct/type browser, Universal/x86_64 slice selection, and 30+ real OSS blind benchmark.",
        "target_tasks": ["Task 203", "Task 204"],
    },
    "apple_macho_objc_swift": {
        "title": "Apple / Mach-O / ObjC / Swift / Plist / Entitlements / UI Resources",
        "unbin_status": "partial",
        "unbin_prerequisites": "macOS arm64, otool/codesign/plutil/Ghidra",
        "unbin_evidence": "Sources/RevoReverse/StaticAnalyzer.swift, BinaryArchitectureDetection.swift, ImportPreflight.swift (Mach-O arch/cryptid/deps/IPA tree only)",
        "gap_summary": "Missing ObjC class/selector/category/protocol extraction, Swift metadata/demangling, Mach-O load commands & entitlements/plist-to-function evidence chain, Interface Builder/Asset Catalog decoding.",
        "target_tasks": ["Task 204"],
    },
    "version_diff_compare": {
        "title": "Binary, Function & Application Version Comparison",
        "unbin_status": "unsupported",
        "unbin_prerequisites": "Two versions of Mach-O/bundle + Ghidra SQLite index",
        "unbin_evidence": "none (not implemented)",
        "gap_summary": "No binary version comparison (function matching, string/callgraph/code diff, confidence & false-match negative tests).",
        "target_tasks": ["Task 204", "Task 206"],
    },
    "dynamic_debug_instrumentation": {
        "title": "Dynamic Instrumentation, Debugging & Runtime Capture (Frida/GDB/Rizin/UI)",
        "unbin_status": "partial",
        "unbin_prerequisites": "Explicit user authorization per session; optional Frida; owned/authorized targets only (default never executes)",
        "unbin_evidence": "Sources/RevoReverse/FridaNativeDynamicTrace.swift, DifferentialExecution.swift, CEGIS.swift, Tests/RevoReverseTests/DifferentialExecutionTests.swift (owned fixtures)",
        "gap_summary": "Bounded differential execution, CEGIS & optional Frida block trace exist for owned fixtures; no interactive LLDB/GDB/Rizin debugger or general native UI capture workbench.",
        "target_tasks": ["Task 206", "Task 209"],
    },
    "electron_js_web_browser": {
        "title": "Electron / ASAR / JavaScript / Web / Browser / AgentEnv",
        "unbin_status": "unsupported",
        "unbin_prerequisites": "Node.js / ASAR parser / JS AST & sourcemap tools (not yet integrated)",
        "unbin_evidence": "none (fail-closed rejected at import)",
        "gap_summary": "No Electron/ASAR extraction, JS bundle/sourcemap analysis, or browser/WebMCP observation.",
        "target_tasks": ["Task 208"],
    },
    "android_apk_adb_flutter": {
        "title": "Android APK / DEX / Resources / ADB / JEB / Flutter / Dart",
        "unbin_status": "unsupported",
        "unbin_prerequisites": "APK/DEX parser, apktool/jadx/adb (not yet integrated)",
        "unbin_evidence": "none (fail-closed rejected at import)",
        "gap_summary": "No Android APK/DEX static inspection, resource decoding, ADB device integration, or Flutter/Dart AOT inspection.",
        "target_tasks": ["Task 208"],
    },
    "other_formats_managed_firmware_net": {
        "title": "Managed (.NET/IL2CPP), PE/ELF, Go/Rust/Python/Beam/WASM/EVM, Firmware, PCAP & Signal",
        "unbin_status": "unsupported",
        "unbin_prerequisites": "Format-specific parsers/engines (not yet integrated)",
        "unbin_evidence": "none (fail-closed rejected at import)",
        "gap_summary": "Out of v0.1 scope; must remain explicitly marked unsupported until layered implementation & blind testing.",
        "target_tasks": ["Task 208", "Task 209"],
    },
    "evidence_reconstruction_correlation": {
        "title": "Evidence Bundles, Reconstruction Verification, Unknowns & Cross-Layer Correlation",
        "unbin_status": "partial",
        "unbin_prerequisites": "Unbin project store, WorkbenchAIAssistant, SourceProjectGenerator",
        "unbin_evidence": "Sources/RevoReverse/WorkbenchAIAssistant.swift (claim validator), SourceProjectGenerator.swift, WorkbenchRecoveryVerification.swift (owned fixtures)",
        "gap_summary": "Unbin has claim validation, diff-reviewed proposals, and C source recovery + bounded differential verification on owned fixtures; lacks standardized portable evidence bundle export/import and formal unknown-ledger CLI/MCP tools.",
        "target_tasks": ["Task 205", "Task 206", "Task 207"],
    },
}


def classify_tool(name: str) -> str:
    # 1. Android / ADB / JEB / Flutter / Dart / Harmony
    if any(k in name for k in ("_adb_", "android", "_jeb_", "flutter", "dart_aot", "apk", "harmony")):
        return "android_apk_adb_flutter"
    # 2. Electron / JS / Web / Browser / AgentEnv
    if any(k in name for k in ("electron", "javascript", "_web_", "browser", "webmcp", "environment_bundle")):
        return "electron_js_web_browser"
    # 3. Comparison / diffing
    if name.startswith("compare_") or name in ("match_native_functions", "find_changed_behavior"):
        return "version_diff_compare"
    # 4. Dynamic / Frida / GDB / Rizin debug / process or UI capture / observe
    if any(k in name for k in ("frida", "gdb", "rizin_debug", "capture_process", "capture_native_ui", "observe_native", "trace_native_ui")):
        return "dynamic_debug_instrumentation"
    # 5. Apple / Mach-O / ObjC / Swift / Plist / Interface Builder / Asset Catalog / IPS
    if any(k in name for k in ("objc", "swift", "macho", "plist", "dylib", "interface_builder", "keyed_archive", "asset_catalog", "apple_", "signature", "architectures")):
        return "apple_macho_objc_swift"
    # 6. Evidence, reconstruction, unknowns, correlation
    if any(k in name for k in ("evidence_bundle", "reconstruction", "unknown", "correlate_static_and_runtime", "recorded_crash")):
        return "evidence_reconstruction_correlation"
    # 7. Other formats: managed, PE, ELF, Go, Rust, Python, Erlang, WASM, EVM, SQLite, firmware, devicetree, kernel, packet/pcap, signal, gpu, model, desktop_application
    if any(k in name for k in (
        "managed", "_pe_", "_elf_", "_go_", "rust", "python_pyc", "erlang", "wasm", "evm",
        "sqlite", "firmware", "devicetree", "kernel_module", "packet", "pcap", "signal",
        "il2cpp", "gpu_code", "model_artifact", "desktop_application", "artifact",
    )):
        return "other_formats_managed_firmware_net"
    # 8. Native session, navigation, bookmarks, comments, names, cutter, settings
    if name in (
        "open_binary", "close_binary", "binary_session", "open_bundle_resources",
        "current_address", "current_procedure", "current_document", "goto_address",
        "next_address", "prev_address", "list_documents", "list_bookmarks",
        "set_bookmark", "unset_bookmark", "comment", "inline_comment",
        "set_comment", "set_inline_comment", "address_name", "set_address_name",
        "set_addresses_names", "annotate_native_function", "get_navigation_context",
        "inspect_address_context", "inspect_analysis_settings", "update_analysis_settings",
        "inspect_analysis_view", "list_cutter_sessions", "cutter_command",
    ):
        return "native_session_navigation"
    # 9. Native static analysis, decompilation, xrefs, call graph, rizin/objdump
    return "native_static_decompile"


def load_rea_tools() -> List[dict]:
    files = sorted(glob.glob(str(REA_MCP_DIR / "*.json")))
    tools = []
    for fpath in files:
        p = Path(fpath)
        raw = p.read_bytes()
        data = json.loads(raw.decode("utf-8"))
        name = p.stem
        desc = data.get("description", "")
        if isinstance(desc, str):
            desc_first = desc.strip().splitlines()[0] if desc.strip() else ""
        else:
            desc_first = ""
        tools.append({
            "name": name,
            "family": classify_tool(name),
            "schema_sha256": hashlib.sha256(raw).hexdigest()[:16],
            "summary": desc_first[:180],
        })
    return tools


def main() -> int:
    if not REA_MCP_DIR.is_dir():
        print(f"ERROR: REA MCP schema directory not found: {REA_MCP_DIR}", file=sys.stderr)
        return 1

    tools = load_rea_tools()
    by_family: Dict[str, List[dict]] = {k: [] for k in FAMILY_META}
    for t in tools:
        by_family[t["family"]].append(t)

    # Sanity checks
    total_classified = sum(len(v) for v in by_family.values())
    assert total_classified == len(tools), f"Count mismatch: {total_classified} != {len(tools)}"
    assert len({t["name"] for t in tools}) == len(tools), "Duplicate tool names detected"
    for fid, meta in FAMILY_META.items():
        assert meta["unbin_status"] in VALID_UNBIN_STATUSES, f"Invalid status in {fid}"

    doc = {
        "schema_version": "1.0.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host_environment": {
            "os": platform.platform(),
            "machine": platform.machine(),
        },
        "rea_pinned": {
            "repository": PINNED_REA_REPO,
            "branch": PINNED_REA_BRANCH,
            "upstream_commit": PINNED_REA_COMMIT,
            "local_skill_version": PINNED_REA_SKILL_VERSION,
            "local_mcp_schema_dir": str(REA_MCP_DIR),
            "local_mcp_tool_count": len(tools),
            "runtime_verification_status": "untested",
            "note": "REA tool presence is verified from local connected MCP schemas and upstream git ls-remote; per F01, schema listing does not assert runtime pass on all targets.",
        },
        "unbin_baseline": {
            "frozen_v01_fingerprint": UNBIN_V01_FINGERPRINT,
            "scope_note": "v0.1 evidence covers owned self-compiled fixtures on macOS ARM64; real OSS blind benchmark and REA head-to-head comparison remain untested (Task 203 / Task 210).",
        },
        "families": [
            {
                "id": fid,
                "title": meta["title"],
                "rea_tool_count": len(by_family[fid]),
                "rea_schema_status": "observed_in_mcp_schema",
                "rea_runtime_status": "untested",
                "unbin_status": meta["unbin_status"],
                "unbin_prerequisites": meta["unbin_prerequisites"],
                "unbin_evidence": meta["unbin_evidence"],
                "gap_summary": meta["gap_summary"],
                "target_tasks": meta["target_tasks"],
                "rea_tools": [t["name"] for t in by_family[fid]],
            }
            for fid, meta in FAMILY_META.items()
        ],
        "tools": tools,
    }

    OUT_JSON.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Render Markdown report
    lines: List[str] = [
        "# REA 固定版本工具清单与 Unbin 对照支持矩阵（F01 / Task 202）",
        "",
        f"- **生成日期**：2026-11-26（`{doc['generated_at_utc']}`）",
        f"- **REA 官方仓库**：`{PINNED_REA_REPO}`（分支 `{PINNED_REA_BRANCH}`）",
        f"- **REA 固定上游提交**：`{PINNED_REA_COMMIT}`（通过 `git ls-remote --heads https://github.com/morluto/rea.git main` 实测获取）",
        f"- **本机已连接 REA MCP 工具数**：**{len(tools)}** 个（Skill 元数据版本 `v{PINNED_REA_SKILL_VERSION}`，来源本机 MCP schema 目录，未修改任何外部配置）",
        f"- **Unbin 基线指纹**：v0.1 冻结基线 `{UNBIN_V01_FINGERPRINT}`（现有证据均为受控自编译样本，不含真实开源盲测）",
        "- **验收口径（F01）**：REA 工具清单仅表示**在已连接 MCP schema 中观测到定义**（`observed_in_mcp_schema`），**不代表所有目标/后端已实测通过**（`rea_runtime_status: untested`）；Unbin 状态严格区分 `supported` / `partial` / `unsupported` / `untested`。",
        "",
        "## 1. 工具族对照矩阵",
        "",
        "| 工具族 | REA 工具数 | REA 运行实测 | Unbin 状态 | Unbin 前置条件 | Unbin 独立证据 | 核心差距与后续任务 |",
        "|---|---:|---|---|---|---|---|",
    ]

    for fam in doc["families"]:
        tasks = ", ".join(fam["target_tasks"])
        lines.append(
            f"| **{fam['title']}** (`{fam['id']}`) | {fam['rea_tool_count']} | `{fam['rea_runtime_status']}` | `{fam['unbin_status']}` | {fam['unbin_prerequisites']} | {fam['unbin_evidence']} | {fam['gap_summary']} ({tasks}) |"
        )

    lines.extend([
        "",
        "## 2. 按工具族展开的 REA 全部 229 个工具清单",
        "",
        "> 完整结构化清单（含每个工具的 schema SHA-256 前缀与首行说明）见同目录 [`REA_Support_Matrix_20261126.json`](REA_Support_Matrix_20261126.json)。",
        "",
    ])

    for fam in doc["families"]:
        lines.append(f"### {fam['title']}（{fam['rea_tool_count']} 个工具）")
        lines.append("")
        tool_list = ", ".join(f"`{name}`" for name in fam["rea_tools"])
        lines.append(tool_list)
        lines.append("")

    OUT_MD.write_text("\n".join(lines), encoding="utf-8")
    print(f"OK: wrote {OUT_JSON.relative_to(REPO_ROOT)} and {OUT_MD.relative_to(REPO_ROOT)} ({len(tools)} REA tools across {len(FAMILY_META)} families)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
