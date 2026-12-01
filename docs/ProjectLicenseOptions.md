# unbin Project License Decision

Status: **Adopted — Apache License 2.0 (`Apache-2.0`)**. The project owner selected Apache License 2.0; root `LICENSE` and `NOTICE` files have been added to the repository and bundled into `unbin.app/Contents/Resources/`.

## Choices Evaluated

| Direction | Suitable when | Main effect | Work completed / required |
|---|---|---|---|
| Proprietary / all rights reserved | unbin will be distributed only as a closed app and source access is restricted | Does not grant the public rights to copy, modify, or redistribute the source. | Not selected. |
| MIT (`MIT`) | The goal is broad reuse with a short, permissive license | Allows commercial use, modification, and redistribution subject to preserving copyright and license notices. It has no explicit patent grant. | Not selected. |
| **Apache License 2.0 (`Apache-2.0`) (Selected)** | Broad reuse is desired and an express patent license is useful | Permissive distribution with notice and change-marking conditions, plus an express contributor patent grant and termination terms. | **Completed**: root `LICENSE` and `NOTICE` added, bundled into `unbin.app`, and aligned across [DependencyLicenses.md](DependencyLicenses.md), [ThirdPartyNotices.md](ThirdPartyNotices.md), and [ReleaseScopeAndBoundaries.md](ReleaseScopeAndBoundaries.md). |
| GNU GPL v3.0 only (`GPL-3.0-only`) | Recipients of distributed modified versions should receive corresponding source under GPL terms | Copyleft conditions apply to conveying covered software and derivative works. | Not selected. |

GitHub's license guide summarizes the permissions and conditions for [MIT](https://choosealicense.com/licenses/mit/), [Apache-2.0](https://choosealicense.com/licenses/apache-2.0/), and [GPL-3.0](https://choosealicense.com/licenses/gpl-3.0/); SPDX identifiers are listed by the [SPDX License List](https://spdx.org/licenses/).

## Current unbin v0.1 scope

- Unbin's own source code, bundled `skills/` manifests, and project-authored adapter scripts (`adapters/ghidra/ExportProgram.java`, `adapters/ghidra/ImportAnnotations.java`, `adapters/ghidra/TraceDynamicSlice.java`, `adapters/ghidra/DisableSwiftDemangler.java`, and `adapters/frida/*.py`) are distributed under the **Apache License 2.0** (`LICENSE` and `NOTICE`).
- The v0.1 offline ZIP (`Unbin-0.1.0-arm64-adhoc.zip`) is a free local Ad Hoc signed ARM64 macOS build intended for manual offline/GitHub distribution by the maintainer. It is not Apple Developer ID signed or Apple notarized; see [Install.md](Install.md) and [ReleaseScopeAndBoundaries.md](ReleaseScopeAndBoundaries.md).
- Ghidra, OpenJDK 25, ICU4C, Z3, CMake, Frida, Xcode Command Line Tools, and Codex CLI are host-installed external tools and are **not** bundled into the repository or the app archive. Each remains governed by its own upstream license; see [DependencyLicenses.md](DependencyLicenses.md) and [ThirdPartyNotices.md](ThirdPartyNotices.md).
- Any locally tested third-party IPA or open-source benchmark sample remains external and is not included in the source repository or ZIP archive.

## Recorded License Decision

The Apache License 2.0 (`Apache-2.0`) decision is recorded in root `LICENSE` and `NOTICE`, bundled in `Contents/Resources/`, and reflected in the release documentation and CycloneDX SBOM.
