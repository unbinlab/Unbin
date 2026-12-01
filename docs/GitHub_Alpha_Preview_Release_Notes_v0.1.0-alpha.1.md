# Unbin `v0.1.0-alpha.1` — GitHub Alpha/Preview Release Notes & Maintainer Review Pack

> **Preview & Honesty Notice**: This document is a reviewable local draft for a **GitHub Alpha/Preview (`v0.1.0-alpha.1`)** release. No `git push`, public repository creation, or GitHub Release publication has been performed. This preview does **not** claim long-term goal completion, does **not** claim superiority over REA (`UNPROVEN`), and is **not** Apple Developer ID signed or notarized.

---

## 1. Artifact Provenance, License & Verification

All artifacts below are built and verified on macOS Apple Silicon (`arm64`) under stabilized source fingerprint `1b325c061efdf1c1022642f6c8a1151a1009d5593f13bddf3a6181fdda99c46a` (M11-2 release packaging following M7/M8a/M8b/M9/M9b/M10/M11-1):
- **License**: **Apache License, Version 2.0 (`Apache-2.0`)** — root `LICENSE` and `NOTICE` added and bundled under `dist/unbin.app/Contents/Resources/` alongside `docs/ProjectLicenseOptions.md`, `docs/DependencyLicenses.md`, `docs/ThirdPartyNotices.md`, and `docs/ReleaseScopeAndBoundaries.md`. External host tools (Ghidra, OpenJDK 25, ICU4C, Z3, CMake, Frida, Xcode CLT, Codex CLI) are **not** bundled and remain governed by their own upstream licenses.
- **Headless Release-Packaging Gates**: `CHECK_PASSED` (`11/11` required gates in `docs/self-check-gates.json` via `self_check_gate.py run --record-gate` at `1b325c061efdf1c1022642f6c8a1151a1009d5593f13bddf3a6181fdda99c46a`; logs `benchmarks/self-check-results/20261202025404-*` and `20261202025704-owned-fixture-full-regression.log`). Additionally `oss-behavioral-benchmark`, `oss-cloud-blind-eval`, `local-compilation`, `codex-subscription-readiness`, and `11/11` `release-readiness-finalization` contract gates are `CHECK_PASSED`; `remote-model-inference` and `frida-target-execution` remain `CHECK_BLOCKED` (exit `3`).
- **`owned-fixture-full-regression`**: `CHECK_PASSED` (`benchmarks/self-check-results/20261202025704-owned-fixture-full-regression.log`, SHA-256 `c6d93ed50301d4e026c0d2050df1994663aa0802724dd5e779de2ffe5dcadc7c`; XCTest `Executed 747 tests, with 45 tests skipped and 0 failures (0 unexpected)` + Swift Testing `5 tests in 2 suites passed`, `0` failures; `[Q7_LARGE_ARM64_E2E] ghidra_sec=5.85 functions=37 worker_total=32`, `[Q7_SMALL_ARM64_E2E] ghidra_sec=6.02 functions=6 strings=20 diff_passed=true counterexamples=0`).
- **Privacy, License & SBOM Consistency (`check_bundled_resources_privacy.py --zip`)**: `exit 0` (`BUNDLED_RESOURCES_PRIVACY_ISSUES=0`, `sbom_verified=True`, `ITEM_160_BUNDLED_PRIVACY_PASS=True`, `ITEM_160_LICENSE_DISTRIBUTION_PASS=True`, `zip_text_entries_scanned=58`, `bundled_adapters_documented=8`).
- **Clean-Environment Install Verification (`verify_clean_install.py`)**: `exit 0` (`PASS` on both `dist/unbin.app/Contents/MacOS/RevoReverse` and extracted `dist/Unbin-0.1.0-arm64-adhoc.zip` in isolated `0700` `HOME` without `UNBIN_REPO_ROOT`: `core_ready=true`, `decompile_ready=true`, `z3_ready=true`, `missing_override_verified=true`, `recover_build_status="Build Verified"`, `recover_build_coverage=1`).

| Artifact | Size (bytes) | SHA-256 |
|---|---:|---|
| `dist/Unbin-0.1.0-arm64-adhoc.zip` | `6,242,695` | `cc9930e1f3dba7fa8e6ff5424131b1c0cd0379939fefdae0a817f9e17fcdbdb5` |
| `dist/Unbin-0.1.0-arm64-adhoc.zip.sha256` | `94` | `04f400fe4b8b6ea3a4f123112b6fc8b0a88f25ccfd186da3742849dfb565d2e6` |
| `dist/unbin.app/Contents/MacOS/RevoReverse` | `14,133,936` | `c94fa07d4e32075efbb4097260aee4f1df54666d7438c8ee5ad403089dd6df29` |
| `dist/unbin.app/Contents/Info.plist` | `1,344` | `670f3fb0668442ee8b404e880d7f5358e65ecac9ab98910c583ab4aeac12a5e1` |
| `dist/unbin.app/Contents/Resources/AppIcon.icns` | `162,460` | `395c1dd0b12668fa9d172df7a65869f18d278f5c4d158c2e8aa27be57a85d6ba` |
| `dist/unbin.app/Contents/Resources/LICENSE` (`Apache-2.0`) | `11,345` | `64720544fec2b0367306aaf3c3edd4af26f4f13c3bd386b773e313cfabb2ae02` |
| `dist/unbin.app/Contents/Resources/NOTICE` | `618` | `185263164f9bee40653f200ed25e4b033f5dfd27c58290185e337ac5b015aabe` |
| `dist/unbin.app/Contents/Resources/GhidraScripts/ImportAnnotations.java` | `18,355` | `ce6d3d11ebdfb3702293eda94dbf6e0908d6afe5343505b5c058816908c6e463` |
| `docs/SBOM_20261128.cdx.json` (CycloneDX 1.5, 19 components, 0 third-party SwiftPM deps) | `6,839` | `7ee9e7dfd33e3083d7535fa5d241abab421e8a61c1dea418879f8a0c6bcb6574` |

---

## 2. Capabilities Added Since M6 (`92499775220f` -> `1b325c061efd`)

- **Desktop App Branding & UI**: Added custom vector `AppIcon.icns` (`Resources/AppIcon.svg`, 10 icon sizes) and wired the right-pane Inspector / AI Chat workspace panel (`WorkbenchAIChatWiring.swift`, `WorkbenchAIChatViewModel.swift`, `AgentLoopRuntime.swift`, `ProjectAgentActionAPI.swift`) with context binding, citation jump to `.openRawFunctionSource`, pending approval controls, and fail-closed symlink/endpoint containment.
- **Swift Demangler & Format Vertical Loops (M8a / M8b)**: Added `DisableSwiftDemangler.java` + single-pass batched `swift-demangle` (`SwiftDemanglerSupport.swift`), `SwiftMetadataAnalyzer`, `SwiftCandidateProjectGenerator`, full format vertical loops (`PE/ELF`, `ObjC`, `Electron`, `Java`, `Android`, `.NET`, `Swift`), `source.export_zip` API/CLI/GUI menu, Ghidra non-dot staging, and isolated Swift `--scratch-path`.
- **AI Pipeline & Headless Agent Runtime (M9 / M9b)**: Hardened Machine->AI context/redaction, `CodexSubscriptionRunner` parameterized `--output-schema`, `AgentLoopRuntime` multi-turn tool loop, `RevoReverse agent` headless CLI (`run-task`, `tool-catalog`, `role-policies`, `list-sessions`, `inspect-session`, `verify-action-policy`), and `oss-cloud-blind-eval` gate.
- **Reliability & Deliverability (M11)**:
  - Failure-injection recovery tests (`ENOSPC`, `SQLITE_FULL`, `SQLITE_BUSY`, header/WAL corruption, child process-group `SIGKILL` reaping, cancel/pause/approval resume) and M1 Max baseline (`benchmarks/runs/perf-scale-20261201T180104Z-p68777-9d3107.md`: 1/10/100 MB Mach-O `129.68/134.01/189.38 ms`, 2,500-function search `p50=38.76 ms` / `p95=40.55 ms`).
  - Ghidra round-trip interchange (`unbin.ghidra-interop.v1`, `RevoReverse cli ghidra-interop`, `adapters/ghidra/ImportAnnotations.java` with recursive-descent JSON parser importing renames, `PLATE` comments, and `UnbinTag`/`UnbinNote` bookmarks, per-field fidelity report, fail-closed SHA-256 and conflict policies).
  - External plugin SemVer (`Major.Minor.Patch`), fail-closed permission & provenance verification (`PluginManifestValidator.swift`, `docs/PluginSDKGuide.md`, `docs/examples/sample_readonly_plugin.manifest.json`).
  - Clean-environment diagnostics (`RevoReverse cli check-environment` / `doctor`, `scripts/verify_clean_install.py`) and 3 reproducible public walkthroughs (`docs/WalkthroughCases.md`).

---

## 3. Honest Support Matrix

### Host Platform
- **Supported**: macOS 14+ on Apple Silicon (`arm64`).
- **Unsupported**: Intel macOS (`x86_64`), Linux, Windows (cross-platform core feasibility is design-audited only in `docs/Cross_Platform_Core_Feasibility_20261128.md`).

### Format & Capability Matrix (12 Built-In Pure-Swift Read-Only Plugins)

> **GUI vs. CLI/MCP Intake Scope (per `docs/ReleaseScopeAndBoundaries.md`)**: Desktop GUI `ImportPreflight` accepts **iOS `.ipa`**, **macOS Mach-O / `.app`**, and valid **PE/COFF** & **ELF** files (read-only static only for PE/ELF) and **fails closed** on the remaining 9 formats. All 12 built-in read-only backend plugins are inspectable via `RevoReverse cli` and JSON-RPC 2.0 MCP tools.

| Format / Target | Entry Surface | Static Analysis | Decompilation | Source Candidate | Independent Build | Bounded Behavioral Verification |
|---|---|---|---|---|---|---|
| **Mach-O (`arm64`) / `.app`** | GUI + CLI/MCP | Verified (Load Commands, ObjC relative tables, Swift, Entitlements, Info.plist) | Verified (via host Ghidra 12.2) | Verified (C/C++/Swift) | Verified (local `clang`/`make`/`swift`) | Verified on owned/authorized fixtures only |
| **iOS `.ipa`** | GUI + CLI/MCP | Verified (read-only unpack, FairPlay/cryptid check, Mach-O facts) | Verified (unencrypted Mach-O via host Ghidra 12.2) | Verified (C/C++ `Derived` candidate; non-equivalent to UIKit runtime) | Verified (local `clang`/`make`) | **Forbidden** (no local iOS execution) |
| **Mach-O (`x86_64`, `armv7`)** | GUI + CLI/MCP | Verified (including Fat/Universal) | Partial (Ghidra) | Verified (C/C++) | Partial (`x86_64` cross-build on arm64 host) | Unsupported |
| **PE/COFF (`x86`, `x64`, `arm64`)** | GUI (static-only) + CLI/MCP | Verified (headers, sections, entropy, imports/exports, resources, Load Config, Authenticode) | Unsupported | Partial (C/C++ candidate) | Partial (host syntax/object only without MinGW/Zig sysroot) | **Forbidden** (no local execution) |
| **ELF (`x86`, `x64`, `arm`, `aarch64`, `riscv`, `mips`, `ppc`, `loongarch`)** | GUI (static-only) + CLI/MCP | Verified (headers, segments, dynamic, symbols, mitigations, notes, `.ko`) | Unsupported | Partial (C/C++ candidate) | Partial (host syntax/object only without Linux cross-sysroot) | **Forbidden** (no local execution) |
| **Electron ASAR (`.asar`)** | CLI/MCP only (GUI Fail-Closed) | Verified (Pickle tree, IPC/preload/BrowserWindow security flags, Fuses) | N/A | Verified (JS/TS + Source Map safe recovery) | Partial (`node --check` non-executing syntax check) | **Forbidden** |
| **Android APK / DEX** | CLI/MCP only (GUI Fail-Closed) | Verified (AXML manifest, `classes*.dex`, native `.so` ABIs, v1/v2/v3/v3.1 signatures) | Unsupported (host `jadx`/`apktool` optional & not bundled) | Partial (Java candidate) | Partial (`javac` non-executing check) | **Forbidden** |
| **Java JAR / `.class`** | CLI/MCP only (GUI Fail-Closed) | Verified (constant pool, classes, methods, manifest) | Partial (authorized host `javap`) | Verified (Java candidate) | Partial (`javac` non-executing check) | **Forbidden** |
| **.NET / CIL & Unity Mono** | CLI/MCP only (GUI Fail-Closed) | Verified (ECMA-335 `BSJB` metadata, `#~` tables, `#US` strings) | Unsupported (`ilspycmd`/`dotnet` not bundled) | Verified (SDK-style C# candidate) | Partial (skipped if host `dotnet` missing) | **Forbidden** |
| **WebAssembly (`.wasm`)** | CLI/MCP only (GUI Fail-Closed) | Verified (sections, imports/exports, WASI, interface diff) | Unsupported | Unsupported | Unsupported | **Forbidden** |
| **Python `.pyc` & PyInstaller** | CLI/MCP only (GUI Fail-Closed) | Verified (PEP 552, bounded pure-Swift marshal decoder, MEI TOC) | Unsupported | Unsupported | Unsupported | **Forbidden** |
| **Unity IL2CPP (`global-metadata.dat`)** | CLI/MCP only (GUI Fail-Closed) | Verified (v24–v31 metadata + companion binary scan) | Unsupported | Unsupported | Unsupported | **Forbidden** |
| **Firmware / DTB / uImage** | CLI/MCP only (GUI Fail-Closed) | Verified (sliding entropy, container magic scan, FDT/DTB parser) | Unsupported | Unsupported | Unsupported | **Forbidden** |
| **Flutter / Dart AOT** | CLI/MCP only (GUI Fail-Closed) | Verified (snapshot header, Dart SDK hash, build mode triage) | Unsupported | Unsupported | Unsupported | **Forbidden** |

### Interoperability & Benchmarks
- **Read-Only Interop**: JSON-RPC 2.0 MCP stdio server (`RevoReverse mcp`), local CLI (`RevoReverse cli` / `RevoReverse agent`), Ghidra round-trip interop (`RevoReverse cli ghidra-interop` + `adapters/ghidra/ImportAnnotations.java`), and zero-dependency Python SDK (`sdk/python/unbin_sdk.py`).
- **M9b Task 279 Tri-Track Blind Evaluation (Real Non-Mock Codex Subscription, `benchmarks/runs/m9b2-tri-track-score-20261202.json` & `.md`, executed at `11ad23f17ee0...` under `oss-cloud-blind-eval`)**:
  - **Scope**: `43/60` materialized non-sensitive OSS `benchmarks/blind-suite/` tasks (`17/60` `skipped_missing_artifact`, `is_mock=false` across all `180` rows, `0` `ModelMemory` involvement). **`opencode_baseline` was not run**, so the scorer records `overall_verdict = "PARTIAL_EVALUATION_MISSING_TRACKS"`.
  - **`machine_only` (`deterministic_local`)**: Correctness **9.3%** (`[3.7%, 21.6%]`), citations **27.9%**, critical errors **39** (`90.7%`), tool success **100.0%** (`84/84`), recovery **9.3%**, median **187.4 ms**, `0` tokens, peak RSS **44.5 MB**.
  - **`unbin_agent` (`codex_cli`, ChatGPT sub)**: Correctness **34.9%** (`[22.4%, 49.8%]`), citations **65.1%**, critical errors **8** (`18.6%`), tool success **99.2%** (`128/129`), recovery **83.7%**, median **42,540.0 ms**, `325,352` tokens, peak RSS **199.0 MB**.
  - **`codex_baseline` (`codex_cli_baseline`, ChatGPT sub)**: Correctness **44.2%** (`[30.4%, 58.9%]`), citations **46.5%**, critical errors **4** (`9.3%`), tool success **90.4%** (`170/188`), recovery **83.7%**, median **37,133.3 ms**, `5,983,679` tokens, peak RSS **204.6 MB**.
  - **Required Reporting Caveats**:
    1. *Token Accounting Asymmetry*: `unbin_agent` tokens (`325,352`) are client-side `utf8.count / 4` surface estimates (`LocalCLIProviderAdapter` sets `reportedUsage: nil`), whereas `codex_baseline` tokens (`5,983,679`) are server-reported `codex exec --json` `turn.completed.usage` totals (including system prompts, tool schemas, and cached context).
    2. *Abstain / Timeout / Crash Fallbacks*: `unbin_agent` abstained `21/43` (`14/43` explicit abstains + `7/43` `max_turns_exceeded`, of which `6` failed and `BLIND-013` matched an abstain task); `codex_baseline` abstained `19/43` (`12/43` explicit abstains + `7/43` runtime failures: `1` `subprocess_timeout_expired` on `BLIND-039` and `6` `codex_exit_1` on `BLIND-054..059`, where `BLIND-058`/`059` defaulted `abstained=true` and added `+2/43 = +4.65%`).
- **M7 Stratified & `-O2` OSS C Behavioral Benchmarks** (`benchmarks/runs/oss-multi-opt-stratified-20261129.json`, `benchmarks/runs/oss-upstream-behavioral-20261128.json`, re-verified at `5b9a10b700d6` under `oss-behavioral-benchmark`): **30/30 (100.0%)** on the stratified (`-O0`/`-O3`/`-O2+strip`) suite and **27/30 (90.0%)** on `-O2` (`tiny-AES-c` upstream OOB read, `parson` `sig_10`, `lz4` `OUTLINED_FUNCTION_93` `sig_11` failed). Re-running the full third-party OSS behavioral suites on `1b325c061efd...` was not re-triggered in M11-2.

---

## 4. Signing, Notarization & Gatekeeper Installation Instructions

`Unbin-0.1.0-arm64-adhoc.zip` is **Ad-Hoc signed only (`codesign -s -`)**. It is **not** signed with an Apple Developer ID certificate and is **not** Apple Notarized.

### Install & Verify Steps
1. Verify the downloaded archive SHA-256:
   ```bash
   shasum -a 256 Unbin-0.1.0-arm64-adhoc.zip
   # Expected: cc9930e1f3dba7fa8e6ff5424131b1c0cd0379939fefdae0a817f9e17fcdbdb5
   ```
2. Extract and move `unbin.app` to `/Applications` (archive permissions are normalized to `0755`/`0644` for multi-user `/Applications` installs):
   ```bash
   ditto -x -k Unbin-0.1.0-arm64-adhoc.zip /tmp/unbin-install
   cp -R /tmp/unbin-install/unbin.app /Applications/unbin.app
   ```
3. Verify the local Ad-Hoc signature:
   ```bash
   codesign --verify --deep --strict --verbose=2 /Applications/unbin.app
   ```
4. If downloaded via a browser, macOS Gatekeeper will quarantine an Ad-Hoc signed app. Either clear the quarantine attribute explicitly after verifying the SHA-256 above:
   ```bash
   xattr -dr com.apple.quarantine /Applications/unbin.app
   ```
   or open **System Settings -> Privacy & Security** and click **Open Anyway**.
5. Optional host prerequisites for full decompilation and C candidate builds (run `RevoReverse cli check-environment` to diagnose):
   - Xcode Command Line Tools (`clang`, `make`, `otool`, `nm`, `strip`)
   - Ghidra 12.2 + OpenJDK 25 + Z3 5.3.3 (host-installed; not bundled inside `unbin.app`)

---

## 5. Explicit Known Limitations

1. **Ad-Hoc Signing Only**: No Developer ID signature or Apple Notarization yet; Gatekeeper requires explicit user approval.
2. **Dirty Build Metadata (`RevoBuildDirty=true`)**: Confirmed in `dist/unbin.app/Contents/Info.plist` (`RevoBuildCommit=a9e14af6ad252611841154cd29b2228028730faa-dirty`, `RevoBuildDirty=true`, `RevoBuildTimestamp=2026-12-01T19:09:52Z`, `RevoSourceFingerprint=1b325c061efdf1c1022642f6c8a1151a1009d5593f13bddf3a6181fdda99c46a`; clean-commit reproducibility requires building from a clean orphan commit via `scripts/prepare_clean_release_branch.sh` prior to public tagging).
3. **Live GUI Window Verification (`待验证`)**: Automated foreground GUI audits (`item131`/`item141`/Items 15–17) remain paused per user desktop-focus protection policy; M5/M6/M8b/M10 UI flows and interactive window states are verified via headless Swift tests rather than live foreground GUI audits on `1b325c061efd...`.
4. **8-Hour Soak, 5-User Usability & REA Superiority Remain Unproven**: 8-hour continuous endurance testing and 5-user independent usability trials have not yet been executed; Task 279 (`opencode_baseline` missing, `17/60` unmaterialized) is `PARTIAL_EVALUATION_MISSING_TRACKS`; overall superiority vs. REA remains **`UNPROVEN`**.
5. **macOS ARM64 Only**: No Linux or Windows release binaries in `v0.1.0-alpha.1`.

---

## 6. Reproducible Public Walkthroughs

See [`docs/WalkthroughCases.md`](WalkthroughCases.md) for 3 empirically executed, zero-execution public walkthroughs:
1. **Beginner**: `checksum_demo.c` ARM64 Mach-O (`cli static-facts` + `cli recover-build` -> `Build Verified`, `1/1` coverage).
2. **Intermediate**: `cli check-environment` + `x86_64` `libxxhash_x86_64.dylib` + Electron `app.asar` + `gson-2.11.0.jar`.
3. **Advanced**: `oss-cjson-1.7.18` `libcjson_O0.dylib` (`export-ghidra`, `search-functions`, `function-detail` `parse_array @ 00004d98`, `ghidra-interop` + `adapters/ghidra/ImportAnnotations.java`, and `agent run-task`).

---

## 7. Maintainer Pre-Publish Checklist (Required Before Public GitHub Push)

- [x] **1. Select & Add Root `LICENSE` + `NOTICE`**: **Apache License 2.0 (`Apache-2.0`)** selected and added at root `LICENSE` & `NOTICE`, bundled in `unbin.app/Contents/Resources/`, and aligned across all release/license docs and CycloneDX SBOM.
- [ ] **2. Clean-History Export**:
  - Current local history contains pre-release commits referencing local paths/authors.
  - Run `./scripts/prepare_clean_release_branch.sh --execute /path/to/clean-unbin-export` (non-destructive; preserves the live dirty worktree) with a public-safe Git author identity (`UNBIN_RELEASE_AUTHOR_NAME` / `UNBIN_RELEASE_AUTHOR_EMAIL`).
- [ ] **3. Clean-Commit Rebuild**: Inside the clean export directory, refresh gates via `self_check_gate.py run --record-gate` and run `./scripts/build-app.sh && ./scripts/package-adhoc-zip.sh && python3 scripts/generate_sbom.py` so `Info.plist` records `RevoBuildDirty=false` and a clean commit SHA.
- [ ] **4. Configure Remote & Publish Preview Tag**: Configure `git remote add origin <repo-url>`, push the clean branch/tag `v0.1.0-alpha.1`, and attach the rebuilt ZIP + SBOM + SHA-256 checksums as a GitHub **Pre-release**.
