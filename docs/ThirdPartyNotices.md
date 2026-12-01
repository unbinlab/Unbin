# Third-Party Notices

`unbin` (Revo Reverse v0.1) does **not** bundle any third-party binaries, libraries, or external SwiftPM packages inside `unbin.app`. The compiled executable links exclusively against Apple macOS system frameworks and `/usr/lib/libsqlite3.dylib`.

When invoked on the user's machine, `unbin` interacts with optional host-installed external tools governed by their respective upstream licenses:

- **Ghidra** (National Security Agency) — Apache License 2.0 (`Apache-2.0`)
- **OpenJDK** (Oracle and OpenJDK contributors) — GNU General Public License v2.0 with Classpath Exception (`GPL-2.0-only WITH Classpath-exception-2.0`)
- **ICU4C** (Unicode, Inc.) — Unicode License v3 (`Unicode-3.0`)
- **Z3 Theorem Prover** (Microsoft Research) — MIT License (`MIT`)
- **CMake** (Kitware, Inc. and contributors) — BSD 3-Clause License (`BSD-3-Clause`)
- **Frida** (optional, not required for v0.1) — wxWindows Library Licence 3.1

For exact versions, official download URLs, upstream license links, and Unbin's own **Apache License 2.0** (`Apache-2.0`, root `LICENSE` and `NOTICE`, also bundled in `Contents/Resources/`) alignment, see [DependencyLicenses.md](DependencyLicenses.md) and [ProjectLicenseOptions.md](ProjectLicenseOptions.md). External host tools (including Ghidra, OpenJDK, ICU4C, Z3, CMake, Frida, Xcode Command Line Tools, and Codex CLI) are not bundled inside `unbin.app`.
