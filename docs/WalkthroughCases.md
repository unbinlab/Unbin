# Reproducible Public Walkthrough Cases

All three walkthroughs below use self-authored or permissive open-source targets, read-only static inspection, and zero-execution clean-room compilation. Every output field, address, and metric was directly observed on macOS `27.0.1` (`arm64`, Apple M1 Max, `32.0 GB RAM`) against `RevoReverse` (Unbin `v0.1.0-alpha.1`) with Ghidra `12.2`, OpenJDK `25`, and Xcode Command Line Tools (`clang`).

> **Attribution & License Note**: Unbin / Revo Reverse is distributed under the **Apache License 2.0** (`Apache-2.0`). Case 2 and Case 3 reference permissive open-source upstream projects (`xxHash` BSD-2-Clause, `electron-quick-start` CC0-1.0, `Gson` Apache-2.0, `cJSON` MIT) compiled or packaged locally by the user; Unbin does not bundle third-party binaries or execute imported targets.

---

## Case 1 (Beginner): Self-Contained ARM64 Mach-O Static Inspection & Clean-Room Recovery

- **Target**: `checksum_demo` (self-contained C FNV-1a 32-bit hash utility, stripped ARM64 Mach-O)
- **License**: Public/Apache-2.0 example snippet
- **Runtime Requirements**: macOS ARM64, Xcode CLT (`clang`, `strip`), Ghidra `12.2` + OpenJDK `25`

### 1.1 Compile & Strip the Sample

```bash
WORK=$(mktemp -d)
cat > "$WORK/checksum_demo.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t fnv1a_32(const uint8_t *data, size_t len) {
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint32_t)data[i];
        h *= 0x01000193u;
    }
    return h;
}

int main(int argc, char **argv) {
    const char *msg = (argc > 1) ? argv[1] : "unbin-alpha";
    uint32_t digest = fnv1a_32((const uint8_t *)msg, strlen(msg));
    printf("fnv1a(%s)=0x%08x\n", msg, digest);
    return 0;
}
EOF
clang -O2 -arch arm64 "$WORK/checksum_demo.c" -o "$WORK/checksum_demo"
strip -x "$WORK/checksum_demo"
```

### 1.2 Read-Only Static Inspection & Build Recovery

```bash
RevoReverse cli static-facts --binary "$WORK/checksum_demo"
RevoReverse cli recover-build --binary "$WORK/checksum_demo" --output-dir "$WORK/recovered"
```

### 1.3 Observed Evidence & Result

- **`cli static-facts`**:
  - `format`: `"Mach-O"`, `platform`: `"macOS"`, `architectures`: `["arm64"]`, `bytes`: `33520`
  - `sha256`: `5f593799f5a34756f5be5a6441575ed2e4c2e652236a2fe42bd5c54ef87ea42a`
  - `dependencies`: `["/usr/lib/libSystem.B.dylib"]`
  - `symbols`: `["__mh_execute_header", "_main", "_printf", "_strlen"]`
- **`cli recover-build`**:
  - `ghidraOK`: `true` (`ghidraElapsedMs`: `5383.03`)
  - `buildOK`: `true` (`buildElapsedMs`: `201.28`, `buildStatus`: `"Build Verified"`, `buildMode`: `"darwin_clang"`)
  - `userFunctionCoverage`: `1/1` (`totalFunctions`: `3`, `skippedByReason`: `{"system_thunk_or_stub": 2}`)
  - `artifactCompleteness`: `"full_project"`, `generatedFilesCount`: `6`, `repairIterations`: `1`
  - `behavioralExecutionSkipped`: `true` (default non-executing guarantee)

### 1.4 Optional User-Side Differential Check & Boundaries

After reviewing `$WORK/recovered/RecoveredProject/src/`, a user who wants to verify behavioral parity locally on their own compiled fixture can run:

```bash
for input in "unbin-alpha" "" "hello world" "arm64-macho-v0.1.0-alpha.1"; do
  diff -u <("$WORK/checksum_demo" "$input") <("$WORK/recovered/RecoveredProject/build/checksum_demo" "$input")
done
```

**Boundaries**: Clean-room C recovery targets unencrypted, single-unit macOS ARM64 Mach-O executables; build verification (`Build Verified`) confirms clean compilation (`clang`/`make`) and does not claim behavioral equivalence without user-authorized differential testing.

---

## Case 2 (Intermediate): Environment Diagnostics & Multi-Format Cross-Architecture Static Audit

- **Targets**:
  1. `libxxhash_x86_64.dylib` — `xxHash` `v0.8.2` cross-compiled to `x86_64` Mach-O (`BSD-2-Clause`, https://github.com/Cyan4973/xxHash)
  2. `app.asar` — Electron Quick Start (`CC0-1.0`, packaged ASAR archive)
  3. `gson-2.11.0.jar` — Google Gson `2.11.0` (`Apache-2.0`, https://github.com/google/gson)
- **Runtime Requirements**: Pure-Swift `RevoReverse` binary only (zero external runtime required for static package inspection; zero Java/Node/x86_64 execution)

### 2.1 Commands

```bash
# 1. Check host environment and missing optional dependencies
RevoReverse cli check-environment

# 2. Cross-architecture x86_64 Mach-O inspection on Apple Silicon host
RevoReverse cli static-facts --binary /path/to/libxxhash_x86_64.dylib

# 3. Electron ASAR read-only package audit
RevoReverse cli package-format --binary /path/to/app.asar

# 4. Java JAR read-only metadata, constant-pool, and dependency audit
RevoReverse cli package-format --binary /path/to/gson-2.11.0.jar
```

### 2.2 Observed Evidence & Result

- **`cli check-environment`** (`unbin.environment-diagnostics.v1`):
  - `host_os`: `"macOS"`, `host_arch`: `"arm64"`, `core_ready`: `true`, `decompile_ready`: `true`, `z3_ready`: `true`
  - `missing_required`: `[]`
  - `missing_optional`: `["jadx", "dotnet", "wabt"]` (with actionable `brew install ...` remediation while pure-Swift parsers stay operational)
- **`cli static-facts` (`libxxhash_x86_64.dylib`)**:
  - `format`: `"Mach-O"`, `architectures`: `["x86_64"]`, `bytes`: `48552`, `sha256`: `50b6760d93c0f82e964a291338a99eb53a8bf0c3a8d24aeb34c3d0195da55c22`
  - Extracts `LC_SEGMENT_64 (3)`, `LC_ID_DYLIB`, `LC_DYLD_CHAINED_FIXUPS`, and exported `XXH32`/`XXH64`/`XXH3_*`/`XXH128` symbols on an `arm64` host without Rosetta execution.
- **`cli package-format` (`app.asar`)**:
  - `format`: `"Electron ASAR"`, `bytes`: `18565`, `totalFileCount`: `9`, `mainEntry`: `"main.js"`, `preloadScripts`: `["preload.js"]`, `packageName`: `"minimal-repro"`, `fuseSentinelFound`: `false`
  - `sha256`: `5c674a7387013492614edcb61b31f20d6cbef65871b1798498d98cec7d87e0d3`
- **`cli package-format` (`gson-2.11.0.jar`)**:
  - `format`: `"Java Archive (JAR)"`, `bytes`: `298435`, `totalEntryCount`: `244`, `sourceBackendID`: `"unbin.builtin.java-jar-static/1.0"`, `sha256`: `57928d6e5a6edeb2abd3770a8f95ba44dce45f3b23b7a9dc2b309c581552a78b`
  - Enumerates Java classes (`com.google.gson.*`, `Java 7` / `majorVersion: 51`), OSGi manifest attributes (`Bundle-License: "Apache-2.0"`), and reports optional missing tools (`jadx`, `apktool`, `aapt2`, `d8`, `dx`) cleanly.

**Boundaries**: `package-format` for ASAR/JAR provides read-only structural/metadata/symbol extraction; it does not execute JS/JVM bytecode, decompile V8 `.jsc` snapshots, or perform full Java source recovery when `jadx` is absent.

---

## Case 3 (Advanced): `cJSON v1.7.18` Nesting-Depth Guard Investigation, Ghidra Round-Trip Interop & Agent Trace

- **Target**: `libcjson_O0.dylib` built from `DaveGamble/cJSON` `v1.7.18` (`MIT`, https://github.com/DaveGamble/cJSON) with `-arch arm64 -O0`
- **Investigation Goal**: Locate the maximum JSON nesting depth guard enforced by the parser, verify the exact pseudocode branch, exchange annotations via `unbin.ghidra-interop.v1`, and inspect the multi-turn agent trace.
- **Runtime Requirements**: `RevoReverse`, Xcode CLT (`clang`), Ghidra `12.2` + OpenJDK `25`; optional user-authorized `codex` CLI (`Logged in using ChatGPT`) for `agent run-task`.

### 3.1 Ghidra Export, Function Query & Pseudocode Inspection

```bash
WORK=$(mktemp -d)
# Build cJSON v1.7.18 locally:
# clang -arch arm64 -O0 -dynamiclib -g cJSON.c -o "$WORK/libcjson_O0.dylib"

RevoReverse cli export-ghidra \
  --binary "$WORK/libcjson_O0.dylib" \
  --output-json "$WORK/cjson.ghidra.json" \
  --function-limit 3000

RevoReverse cli search-functions \
  --ghidra-json "$WORK/cjson.ghidra.json" \
  --query parse \
  --limit 10

RevoReverse cli function-detail \
  --ghidra-json "$WORK/cjson.ghidra.json" \
  --address 00004d98
```

Observed results:
- `cli export-ghidra`: `program="libcjson_O0.dylib"`, `sha256="f8c585fa2e96c5a84192d6726c3fa38045a802a56aaa40cf8739552ab2d91c44"`, `function_count=168`, `string_count=354`, `truncated=false`.
- `cli search-functions --query parse`: returned `12` matches (`total: 12`), including `parse_value` (`00000ecc`), `parse_string` (`000045e4`), `parse_number` (`00004a54`), `parse_array` (`00004d98`, `bodyBytes: 788`), and `parse_object` (`000050ac`).
- `cli function-detail --address 00004d98`: returned `parse_array` decompiled pseudocode showing the exact nesting guard (`999 < input_buffer->depth`, i.e. `0x3e8` / `1000` maximum depth):
  ```c
  if (999 < input_buffer->depth) {
    return 0;
  }
  input_buffer->depth = input_buffer->depth + 1;
  ```

### 3.2 Ghidra Round-Trip Interop Exchange (`unbin.ghidra-interop.v1`)

```bash
RevoReverse cli ghidra-interop \
  --mode export \
  --ghidra-json "$WORK/cjson.ghidra.json" \
  --output-json "$WORK/cjson.interop.json"

RevoReverse cli ghidra-interop \
  --mode import \
  --ghidra-json "$WORK/cjson.ghidra.json" \
  --exchange-json "$WORK/cjson.interop.json" \
  --conflict-policy prefer_newer
```

Observed per-field fidelity & conflict status:
- `function_rename`: `exact`
- `comments`: `exact` (or `lossy` when Unbin tags are flattened into `UnbinTag` bookmarks)
- `parameter_types`: `exact` (preserves parameter names, C types, bit widths, signedness)
- `return_type`: `lossy` (prototype string extraction without Ghidra `DataTypeManager` UUID)
- `bookmarks`: `exact`
- `evidence_links`: `lossy`
- `polished_pseudocode`: `unsupported` (Ghidra regenerates pseudocode from P-code)
- Round-trip import reported `conflict_count: 0`. (For importing edits back into a Ghidra `.gpr` database, see `adapters/ghidra/ImportAnnotations.java`.)

### 3.3 Headless Multi-Turn Agent Investigation (`agent run-task`)

When a user explicitly authorizes a provider (e.g., Codex CLI subscription with `--authorize-remote-eval`), `agent run-task` executes a read-only, checkpointed investigation:

```bash
RevoReverse agent run-task \
  --binary "$WORK/libcjson_O0.dylib" \
  --ghidra-json "$WORK/cjson.ghidra.json" \
  --transport codex-cli \
  --authorize-remote-eval \
  --max-turns 8 \
  --checkpoint-out "$WORK/cjson.checkpoint.json" \
  --prompt "Find the maximum nesting depth guard applied during JSON parsing and cite the enforcing function."
```

Observed real non-mock trace summary (`provenance: "real_external_cli"`, `state: "completed"`, `completed_turns: 4`, `tokensUsed: 5003`, `toolCallsUsed: 3`, `elapsedSeconds: 32.27`):
1. **Turn 1**: `evidence.search_functions` (`query="parse"`) -> returned 10 parser addresses (`00000c04`..`000057b8`).
2. **Turn 2**: `evidence.get_function_detail` (`00004d98`) -> loaded `parse_array`, observed `if (999 < input_buffer->depth) { return 0; }`.
3. **Turn 3**: `evidence.get_function_detail` (`000050ac`) -> loaded `parse_object`, observed identical `if (999 < input_buffer->depth) { return 0; }` guard.
4. **Turn 4**: `final_answer` (`explicit_abstained: false`) -> concluded maximum nesting depth is `1,000` (`0x3e8`) levels shared across arrays and objects, citing both `parse_array @ 00004d98` and `parse_object @ 000050ac`, with SHA-256 checkpoint integrity (`checkpoint_digest_sha256`) persisted and verifiable via `RevoReverse agent inspect-session`.

**Boundaries**: Remote or CLI AI calls are fail-closed by default and require explicit `--authorize-remote-eval` (or UI per-target consent). Model outputs are tagged `Inferred` until verified against `Observed` Ghidra/static facts; `agent run-task` remains read-only unless workspace/build actions are separately authorized.
