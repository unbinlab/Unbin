# unbin (Revo Reverse)

unbin is a native Apple Silicon macOS research workspace for local, evidence-backed binary inspection, static analysis, and bounded C source reconstruction.

> **Important Scope Notice (v0.1):** Static inspection is read-only and never executes imported binaries automatically. **Reconstructed C source projects — especially from third-party iOS IPAs — are research artifacts derived from static decompilation and do NOT guarantee original behavioral equivalence.** See [docs/ReleaseScopeAndBoundaries.md](docs/ReleaseScopeAndBoundaries.md) for the complete v0.1 capability boundaries, supported formats, and user safety notices.

## Requirements & Build

- **Platform:** Apple Silicon (ARM64) macOS 14+, Xcode Command Line Tools, Swift 6, system SQLite.
- **External local dependencies (not bundled, never silently installed):**
  - **Ghidra 12.2 + OpenJDK 25** for static decompilation, call graphs, and P-code emulation.
  - **Z3 5.3.3** for bounded signed/unsigned `QF_BV` constraint solving.
  - **Frida** (optional) for explicitly authorized local macOS ARM64 dynamic tracing.

```sh
swift test
./scripts/build-app.sh
./scripts/package-adhoc-zip.sh
open "dist/unbin.app"
```

`scripts/build-app.sh` builds a Release ARM64 `dist/unbin.app` with free local Ad Hoc signing (`codesign --sign -`, unnotarized), bundled Gatekeeper/third-party documentation (`Contents/Resources/Documentation/`, `Contents/Resources/LICENSE`, `Contents/Resources/NOTICE`), and source-fingerprint / git-dirty metadata (`RevoBuildCommit`, `RevoBuildDirty`, `RevoSourceFingerprint`) for offline macOS distribution, and `scripts/package-adhoc-zip.sh` produces `dist/Unbin-0.1.0-arm64-adhoc.zip` + `.sha256`. **Reproducibility notice:** a clean-commit reproducible release build requires a clean git working tree (`RevoBuildDirty=false`); builds produced from a dirty working tree record `<commit>-dirty` and `RevoBuildDirty=true` and remain blocked for clean-commit reproducibility until built from a committed clean tree (see `scripts/prepare_clean_release_branch.sh` for non-destructive orphan release export). Because it is not notarized by Apple, first-time users who download the archive may need to allow it in macOS **System Settings → Privacy & Security → Open Anyway**; see [docs/Install.md](docs/Install.md) for Gatekeeper instructions, offline external dependencies, and upgrade/rollback steps.

## License

Unbin / Revo Reverse is licensed under the **Apache License, Version 2.0** (`Apache-2.0`); see [LICENSE](LICENSE) and [NOTICE](NOTICE). External host tools (Ghidra, OpenJDK 25, ICU4C, Z3, CMake, Frida, Xcode CLT, Codex CLI) are **not** bundled and remain governed by their own upstream licenses (see [docs/DependencyLicenses.md](docs/DependencyLicenses.md) and [docs/ThirdPartyNotices.md](docs/ThirdPartyNotices.md)).

## Supported & Rejected Formats

- **Supported (Static Only — GUI + CLI/MCP):**
  - iOS `.ipa` archives (intake, metadata, resource discovery, FairPlay `LC_ENCRYPTION_INFO` inspection, dylib dependency inventory, Ghidra 12.2 static analysis, static call graph, standalone C source reconstruction, offline ZIP evidence export). **Imported IPAs are never executed.**
  - Valid **PE/COFF** (`.exe`/`.dll`/`.sys`, x86/x64/ARM64) and **ELF** (`.elf`/`.so`, x86/x86_64/ARM/AArch64/RISC-V/MIPS/PowerPC/LoongArch) binaries (read-only static header/section/entropy/import/export/mitigation analysis and cross-target C/C++ candidate feasibility; **never executed locally**).
- **Supported (Static Only — CLI/MCP):** Android `.apk`/`.dex`, Electron `.asar`, Java `.jar`/`.class`, `.NET/CIL` assemblies, WebAssembly (`.wasm`), Python bytecode (`.pyc`/PyInstaller), Unity IL2CPP (`global-metadata.dat`), raw firmware containers (`.dtb`/`.fdt`/`.uimage`/`.squashfs`), and Flutter/Dart AOT snapshots (`.snapshot`), plus specialized read-only MCP artifact inspectors (via `RevoReverse cli` / MCP; **never executed locally**; GUI `ImportPreflight` keeps CLI/MCP-only formats fail-closed).
- **Supported (Static + Explicitly Authorized Bounded Local Runtime):** macOS ARM64 Mach-O binaries and macOS `.app` bundles (safely resolving `Contents/MacOS/<CFBundleExecutable>` and `Contents/Resources` with symlink/path-traversal containment; all static capabilities plus fail-closed, user-authorized bounded differential verification, finite-domain CEGIS, Frida/LLVM differential & straight-line dynamic slicing, and bounded active automata learning).
- **Rejected (Fail-Closed):** CLI/MCP-only formats (such as `.apk`, `.asar`, `.jar`, `.wasm`, `.pyc`) in GUI `ImportPreflight`, malformed/fake `.exe`/`.elf`/`.ipa` files, malformed/ambiguous archives, `.app` bundles lacking a valid contained Mach-O executable, symlink-escaped or path-traversal archives, and encrypted (`cryptid=1`) binaries for local execution.

## Core Capabilities & Boundaries

- **Safe Intake & Persistence:** Imported binaries are copied into `~/Library/Application Support/unbin/Projects/` and persisted in SQLite with crash-recovery and orphan-artifact reconciliation.
- **20 Operational Skills:** Manifested, typed-executor Skills covering IPA/Mach-O/ObjC intake, resource discovery, encryption inspection, dylib dependency analysis, Ghidra function recovery, static call graph, deterministic function prioritization, Z3 constraint solving, differential experiment planning, CEGIS, dynamic slicing, active automata learning, AI semantic analysis, evidence management, and ZIP packaging.
- **Standalone C Source Reconstruction (`SourceProjectGenerator`):** Emits multi-module C99 projects (`Makefile`, `CMakeLists.txt`, `include/recovered.h`, `src/globals.c`, `src/*.c`) with Mach-O `LC_SYMTAB` initialized globals, ARM64 `-O2`/`-O3` recovery shims, bounded deterministic compiler auto-repair, and cryptographic provenance chains. Compilation success or finite-sample behavioral matches do **not** prove global equivalence.
- **Fail-Closed User Authorization & Privacy:**
  - Local target execution is **not OS-sandboxed** and requires explicit, non-reusable per-run user authorization (`BoundedBehaviorVerificationSheet`, `CEGISAuthorizationSheet`, `DifferentialAuthorizationSheet`, `DynamicSliceAuthorizationSheet`, `ActiveAutomataAuthorizationSheet`).
  - AI semantic analysis and bounded multi-turn Workbench AI Chat (`AgentLoopRuntime`) default to loopback/read-only; remote model uploads and privileged agent actions require explicit fail-closed consent, store credentials in Keychain, and persist outputs strictly as `Inferred` (never `Verified`).
- **Evidence-Bound Offline ZIP Export:** Produces HTML/Markdown reports, categorized `Observed`/`Derived`/`Verified`/`Inferred` evidence, provenance chains, and per-file SHA-256 manifests while excluding the original IPA/executable and verifying `unzip -t`.

## Documentation

- [Release Scope, Boundaries & User Notices](docs/ReleaseScopeAndBoundaries.md)
- [Architecture](docs/Architecture.md)
- [AI Providers & Privacy](docs/AIProviders.md)
- [Dependency Licenses](docs/DependencyLicenses.md)
- [Install Guide](docs/Install.md)
- [Technical Acceptance Matrix (25 items)](docs/Acceptance.md)
- [Stable Release Readiness Gates (20 items)](docs/StableReleaseReadiness20.md)
