# Dependency and License Inventory

## 1. Bundled & Linked Components Audit

- **SwiftPM dependencies (`Package.swift`)**: None (0 external Swift packages; only `.systemLibrary(name: "CSQLite")` wrapping macOS system `sqlite3`).
- **Dynamic libraries (`otool -L dist/unbin.app/Contents/MacOS/RevoReverse`)**: Links exclusively to Apple macOS system frameworks (`/System/Library/Frameworks/*`), `/usr/lib/libsqlite3.dylib`, `/usr/lib/libobjc.A.dylib`, `/usr/lib/libSystem.B.dylib`, and `/usr/lib/swift/libswift*.dylib`.
- **Bundled app resources**: Only project-authored adapter scripts (`adapters/ghidra/ExportProgram.java`, `adapters/ghidra/ImportAnnotations.java`, `adapters/ghidra/TraceDynamicSlice.java`, `adapters/ghidra/DisableSwiftDemangler.java`, `adapters/frida/collect_blocks.py`, `adapters/frida/collect_native_dependencies.py`, `adapters/frida/frida_cache_scope.py`, `adapters/frida/frida_process_guard.py`), `skills/` manifests, documentation, and root `LICENSE` (`Apache-2.0`) + `NOTICE` files. No third-party binaries, libraries, or source repositories are copied into `unbin.app` or the distribution ZIP.

## 2. External & Host-Installed Dependencies

| Component | Source / Official Download | License / Terms | Distribution Status |
|---|---|---|---|
| Swift / SwiftUI / AppKit | Apple Xcode & macOS SDK (`https://developer.apple.com/xcode/`) | Apple platform/toolchain terms | Linked from macOS host; not redistributed |
| `unzip`, `lipo`, `otool`, `nm`, `dwarfdump`, `ditto` | Installed macOS command-line tools | Apple platform/toolchain terms | Invoked from host; not bundled |
| `clang`, `make`, `llvm-profdata`, `llvm-cov`, `xcrun` | Apple Xcode Command Line Tools (`xcode-select --install`) | Apple Xcode & toolchain terms | Optional clean-room build & fixture instrumentation; invoked from host, not bundled |
| SQLite library | macOS system `/usr/lib/libsqlite3.dylib` | Public Domain (system-provided SQLite) | Linked from system; not bundled |
| Ghidra Headless | NSA Ghidra 12.2 (`https://github.com/NationalSecurityAgency/ghidra/releases`, Homebrew `ghidra`) | Apache-2.0 | Installed locally at `/opt/homebrew/opt/ghidra`; not bundled; invoked by explicit local path |
| OpenJDK | OpenJDK 25.0.5.0.3 (`https://jdk.java.net/25/`, Homebrew `openjdk@25`) | GPL-2.0-only with Classpath Exception 2.0 | Installed locally; not bundled; selected via `JAVA_HOME` for Ghidra only |
| ICU4C | ICU4C 79.1 (`https://icu.unicode.org/`, Homebrew `icu4c@79`) | Unicode-3.0 | Installed locally as a Ghidra runtime dependency; not bundled |
| Z3 | Z3 5.3.3 (`https://github.com/Z3Prover/z3/releases`, Homebrew `z3`) | MIT | Installed locally at `/opt/homebrew/opt/z3`; invoked via local CLI for bounded `QF_BV` queries; not bundled |
| CMake | CMake 4.4.3 (`https://cmake.org/download/`, Homebrew `cmake`) | BSD-3-Clause | Optional host tool for clean-room CMake builds of recovered C projects; not bundled |
| Frida Python binding (optional) | PyPI `frida` 17.26.2 (`https://pypi.org/project/frida/`) | wxWindows Library Licence 3.1 | Optional, user-authorized local virtual environment; not bundled; not required for v0.1 release |
| Ropes test IPA | Local test fixture built from `mraty/spritekit-ropes` | Upstream MIT source | Used locally for static testing only; original IPA is not included in repository or ZIP |

## 3. Upstream License References & Project License Status

- **Ghidra 12.2**: [upstream LICENSE](https://github.com/NationalSecurityAgency/ghidra/blob/master/LICENSE), [upstream NOTICE](https://github.com/NationalSecurityAgency/ghidra/blob/master/NOTICE), and [Homebrew formula](https://github.com/Homebrew/homebrew-core/blob/main/Formula/g/ghidra.rb). Ghidra's notice lists module-specific third-party licenses and separate GPL support programs; `unbin` does not bundle Ghidra.
- **OpenJDK 25.0.5.0.3**: [upstream LICENSE](https://github.com/openjdk/jdk25u/blob/master/LICENSE) and [Homebrew formula](https://github.com/Homebrew/homebrew-core/blob/main/Formula/o/openjdk%4025.rb) (`GPL-2.0-only` with Classpath Exception 2.0). Not bundled.
- **Z3 5.3.3**: [upstream LICENSE](https://github.com/Z3Prover/z3/blob/master/LICENSE.txt) (`MIT`). Not bundled.
- **CMake 4.4.3**: [upstream LICENSE](https://gitlab.kitware.com/cmake/cmake/-/blob/master/LICENSE.rst) (`BSD-3-Clause`). Not bundled.
- **Project License Status (`Apache-2.0`)**: Unbin / Revo Reverse is licensed under the **Apache License, Version 2.0** (see root `LICENSE` and `NOTICE`, also bundled under `Contents/Resources/`); see [ProjectLicenseOptions.md](ProjectLicenseOptions.md). External host tools (Ghidra, OpenJDK, ICU4C, Z3, CMake, Frida, Xcode CLT, Codex CLI) are **not** bundled and remain governed by their respective upstream licenses.

This document is a factual dependency and license inventory, not legal advice. If any external tool is ever bundled in a future release, inspect the exact shipped tree and include all required upstream notices before distribution.
