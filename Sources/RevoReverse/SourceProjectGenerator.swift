import Foundation
import CryptoKit

/// Stage D & E Engine: Converts Ghidra decompilation output into a standalone, compilable
/// C project (`RecoveredProject/`), runs real `clang` compilation with bounded automatic
/// error repair, and verifies bounded behavioral equivalence against the original binary.
enum SourceProjectGenerator {

    /// Generates a standalone, modular, compilable C project in `outputDirectory`.
    /// Produces `include/recovered.h`, optional `include/objc_classes.h`, `src/core.c`,
    /// `src/main.c`, `Makefile`, `CMakeLists.txt`, and `README.md`.
    static func generate(projectName: String,
                         facts: FileFacts,
                         analysis: GhidraResult,
                         outputDirectory: URL,
                         artifacts: AnalysisArtifacts? = nil,
                         evidence: [Evidence] = [],
                         sourceBinaryURL: URL? = nil,
                         proposals: [WorkbenchReviewProposal] = [],
                         annotations: [String: WorkbenchAnnotation] = [:]) throws -> GeneratedSourceProject {
        let fm = FileManager.default
        let includeDir = outputDirectory.appendingPathComponent("include", isDirectory: true)
        let srcDir = outputDirectory.appendingPathComponent("src", isDirectory: true)
        try fm.createDirectory(at: includeDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: srcDir, withIntermediateDirectories: true)

        let isEncrypted = facts.encrypted == true
        let classified = classifyFunctions(from: analysis, encrypted: isEncrypted)
        let recoverable = classified.recoverable
        let skipped = classified.skipped
        let skippedRecords = classified.skippedRecords
        let coverageSummary = classified.summary

        // Build symbol normalization map: strip Mach-O leading "_" for user functions,
        // and rename the recovered entry/main function to `unbin_recovered_main` so a
        // standard C11 `int main(int argc, char **argv)` wrapper in `src/main.c` can safely invoke it.
        let hasExplicitMain = recoverable.contains { $0.name == "main" || $0.name == "_main" }
        var hasRecoveredMain = false
        var symbolMap: [String: String] = [:]
        for fn in recoverable {
            let key = SwiftDemanglerSupport.cSymbolKey(for: fn)
            if (key == "main" || key == "_main") || (key == "entry" && !hasExplicitMain) {
                symbolMap[key] = "unbin_recovered_main"
                hasRecoveredMain = true
            } else {
                symbolMap[key] = SwiftDemanglerSupport.cSafeIdentifier(for: key)
            }
        }

        // Map common libc & file-I/O calls that Ghidra emits with leading underscore on Mach-O
        let commonLibc = ["_printf", "_puts", "_putchar", "_getchar", "_atoi", "_atol", "_atof",
                          "_strtol", "_strtoll", "_strtoul", "_strtoull", "_strtod", "_strtof",
                          "_malloc", "_calloc", "_realloc", "_free",
                          "_memcpy", "_memmove", "_memset", "_memcmp", "_memchr", "_bzero",
                          "_strlen", "_strcmp", "_strncmp", "_strcpy", "_strncpy", "_strcat", "_strncat",
                          "_strchr", "_strrchr", "_strstr", "_strdup", "_strlcpy", "_strlcat",
                          "_strtok", "_strcspn", "_strspn", "_strpbrk",
                          "_snprintf", "_sprintf", "_sscanf", "_fprintf",
                          "_fopen", "_fclose", "_fgets", "_fputs", "_fputc", "_fgetc",
                          "_fread", "_fwrite", "_fseek", "_ftell", "_fflush", "_rewind",
                          "_ferror", "_feof", "_clearerr", "_perror", "_strerror", "_getenv",
                          "_remove", "_rename",
                          "_qsort", "_bsearch", "_exit", "_abort", "_abs", "_labs",
                          "___error", "___assert_rtn",
                          "_sin", "_cos", "_sqrt", "_pow", "_round", "_floor", "_ceil", "_fabs", "_fmod", "_log", "_exp",
                          "___snprintf_chk", "___sprintf_chk", "___vsnprintf_chk", "___vsprintf_chk",
                          "___memcpy_chk", "___memmove_chk", "___memset_chk",
                          "___strcpy_chk", "___strncpy_chk", "___strcat_chk", "___strncat_chk",
                          "___strlcpy_chk", "___strlcat_chk"]
        for sym in commonLibc {
            symbolMap[sym] = String(sym.dropFirst())
        }

        let verifiedEvidenceIDs = Set(evidence.filter { $0.kind == .verified }.map(\.id))
        let inferredByOffset: [String: Evidence] = Dictionary(
            evidence.compactMap { ev -> (String, Evidence)? in
                guard ev.kind == .inferred, let offset = ev.provenance?.imageRelativeOffset else { return nil }
                return (offset, ev)
            },
            uniquingKeysWith: { _, latest in latest }
        )
        let aiProposalsByAddress: [String: [WorkbenchReviewProposal]] = Dictionary(
            grouping: proposals.filter { $0.origin == .aiSuggested },
            by: { SemanticContextBuilder.normalizeHex($0.targetAddress) }
        )

        var declarations: [String] = []
        var recoveredMainDeclaration: String?

        // Determine multi-module partitioning: group functions sharing a meaningful `<prefix>_`
        // (with at least 2 functions in that prefix) into dedicated `src/<prefix>.c` translation units.
        let excludedModulePrefixes: Set<String> = [
            "core", "main", "globals", "fun", "sub", "entry", "unbin", "thunk", "lab", "ext"
        ]
        func candidateModulePrefix(for normalizedName: String) -> String? {
            guard normalizedName != "unbin_recovered_main",
                  let underscoreIdx = normalizedName.firstIndex(of: "_") else {
                return nil
            }
            let rawPrefix = String(normalizedName[..<underscoreIdx]).lowercased()
            guard rawPrefix.count >= 2,
                  !excludedModulePrefixes.contains(rawPrefix),
                  rawPrefix.unicodeScalars.allSatisfy({ ($0 >= "a" && $0 <= "z") || ($0 >= "0" && $0 <= "9") }),
                  rawPrefix.first?.isLetter == true else {
                return nil
            }
            return rawPrefix
        }
        var prefixCounts: [String: Int] = [:]
        for fn in recoverable {
            let key = SwiftDemanglerSupport.cSymbolKey(for: fn)
            if let prefix = candidateModulePrefix(for: symbolMap[key] ?? key) {
                prefixCounts[prefix, default: 0] += 1
            }
        }
        let promotedModules = Set(prefixCounts.filter { $0.value >= 2 }.keys)

        var implementationsByModule: [String: [String]] = ["core": []]
        var allImplementations: [String] = []
        var emittedFunctionNames = Set<String>()
        for fn in recoverable {
            let key = SwiftDemanglerSupport.cSymbolKey(for: fn)
            let emittedName = symbolMap[key] ?? SwiftDemanglerSupport.cSafeIdentifier(for: key)
            if !emittedFunctionNames.insert(emittedName).inserted {
                continue
            }
            let normalized = normalizePseudocode(fn.pseudocode, symbolMap: symbolMap)
            if let decl = extractForwardDeclaration(from: normalized),
               !decl.contains(" main(") && !decl.hasPrefix("main(") {
                declarations.append(decl)
                if symbolMap[key] == "unbin_recovered_main" {
                    recoveredMainDeclaration = decl
                }
            }
            var aiDocLines: [String] = []
            let fnProposals = aiProposalsByAddress[SemanticContextBuilder.normalizeHex(fn.entryAddress)] ?? []
            for proposal in fnProposals where proposal.status != .rejected && proposal.status != .reverted {
                let sanitizedValue = proposal.proposedValue
                    .replacingOccurrences(of: "*/", with: "* /")
                    .replacingOccurrences(of: "\n", with: " | ")
                let modelTag = proposal.modelName.map { " model=\($0)" } ?? ""
                let evTag = proposal.citedEvidenceIDs.isEmpty ? "" : " evidence=\(proposal.citedEvidenceIDs.joined(separator: ","))"
                aiDocLines.append("/* [AI Inferred — \(proposal.status.rawValue)] \(proposal.kind.rawValue)\(modelTag)\(evTag): \(sanitizedValue) */")
            }
            if aiDocLines.isEmpty, fnProposals.isEmpty, let inferred = inferredByOffset[fn.imageRelativeOffset] {
                let sanitized = inferred.title.replacingOccurrences(of: "*/", with: "* /")
                aiDocLines.append("/* [AI Inferred — unverified]: \(sanitized) */")
            }
            if let annotation = annotations[fn.entryAddress],
               let customName = annotation.customName, !customName.isEmpty {
                let safeName = customName.replacingOccurrences(of: "*/", with: "* /")
                aiDocLines.append("/* [Workbench Overlay Name]: \(safeName) (machine symbol preserved: \(fn.name)) */")
            }
            let aiDocComment = aiDocLines.isEmpty ? "" : aiDocLines.joined(separator: "\n") + "\n"
            var implementationBlock: String
            if let cegis = artifacts?.cegis(for: fn).first,
               cegis.binarySHA256 == facts.sha256,
               verifiedEvidenceIDs.contains(cegis.evidenceID) {
                implementationBlock = """
                /* Recovered from \(fn.name) @ \(fn.imageRelativeOffset) (\(fn.bodyBytes) bytes)
                 * [Engine 5 CEGIS CLI-level observation over finite domain [\(cegis.domain.lowerBound)..\(cegis.domain.upperBound)]]: synthesized expression `\(cegis.result.expression.description)` (not injected into function body because CLI-to-function mapping and global equivalence are unverified) */
                \(aiDocComment)\(normalized)
                """
            } else {
                implementationBlock = "/* Recovered from \(fn.name) @ \(fn.imageRelativeOffset) (\(fn.bodyBytes) bytes) */\n\(aiDocComment)\(normalized)"
            }
            allImplementations.append(implementationBlock)
            let normName = symbolMap[key] ?? key
            let moduleName: String
            if let prefix = candidateModulePrefix(for: normName), promotedModules.contains(prefix) {
                moduleName = prefix
            } else {
                moduleName = "core"
            }
            implementationsByModule[moduleName, default: []].append(implementationBlock)
        }

        // Rewrite 64-bit IEEE-754 hex bit patterns passed as the first argument to functions
        // declared with `double` as their first parameter. Also propagate `double param_1`
        // across thin `-O0` wrapper functions whose `undefined8`/`long`/`ulong param_1` is
        // directly forwarded to a `double`-first-param callee (e.g., `cJSON_AddNumberToObject`
        // -> `cJSON_CreateNumber(param_1)`).
        var doubleFirstArgFunctions: Set<String> = []
        if let dblDeclRegex = try? NSRegularExpression(pattern: #"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*double\b"#) {
            for decl in declarations {
                let r = NSRange(decl.startIndex..<decl.endIndex, in: decl)
                if let m = dblDeclRegex.firstMatch(in: decl, range: r),
                   let nr = Range(m.range(at: 1), in: decl) {
                    doubleFirstArgFunctions.insert(String(decl[nr]))
                }
            }
        }
        if !doubleFirstArgFunctions.isEmpty {
            if let wrapperDeclRegex = try? NSRegularExpression(
                pattern: #"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(?:undefined8|ulong|long)\s+param_1\b"#
            ) {
                var promoted: Set<String> = []
                for decl in declarations {
                    let r = NSRange(decl.startIndex..<decl.endIndex, in: decl)
                    guard let m = wrapperDeclRegex.firstMatch(in: decl, range: r),
                          let nr = Range(m.range(at: 1), in: decl) else { continue }
                    let fnName = String(decl[nr])
                    if doubleFirstArgFunctions.contains(fnName) { continue }
                    // Check if fnName's implementation directly forwards `param_1` as arg 1 to a double-first-param callee.
                    var forwardsToDouble = false
                    for blocks in implementationsByModule.values where !forwardsToDouble {
                        for block in blocks where block.contains("\(fnName)(") {
                            for callee in doubleFirstArgFunctions {
                                if block.contains("\(callee)(param_1)") || block.contains("\(callee)(param_1,") {
                                    forwardsToDouble = true
                                    break
                                }
                            }
                            if forwardsToDouble { break }
                        }
                    }
                    if forwardsToDouble {
                        promoted.insert(fnName)
                        doubleFirstArgFunctions.insert(fnName)
                    }
                }
                if !promoted.isEmpty {
                    for fnName in promoted {
                        let escaped = NSRegularExpression.escapedPattern(for: fnName)
                        if let sigRx = try? NSRegularExpression(
                            pattern: #"\b("# + escaped + #"\s*\(\s*)(?:undefined8|ulong|long)(\s+param_1\b)"#
                        ) {
                            declarations = declarations.map { decl in
                                let r = NSRange(decl.startIndex..<decl.endIndex, in: decl)
                                return sigRx.stringByReplacingMatches(in: decl, range: r, withTemplate: "$1double$2")
                            }
                            for (modKey, blocks) in implementationsByModule {
                                implementationsByModule[modKey] = blocks.map { block in
                                    let r = NSRange(block.startIndex..<block.endIndex, in: block)
                                    return sigRx.stringByReplacingMatches(in: block, range: r, withTemplate: "$1double$2")
                                }
                            }
                        }
                    }
                }
            }
            for (modKey, blocks) in implementationsByModule {
                implementationsByModule[modKey] = blocks.map {
                    rewriteDoubleHexBitLiterals(in: $0, doubleFirstArgFunctions: doubleFirstArgFunctions)
                }
            }
        }

        widenTruncatedPointerParameters(
            declarations: &declarations,
            implementationsByModule: &implementationsByModule
        )

        var variadicFunctions = Set<String>()
        if let vaDeclRegex = try? NSRegularExpression(pattern: #"\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*,\s*\.\.\.\s*\)\s*;"#) {
            for decl in declarations {
                let r = NSRange(decl.startIndex..<decl.endIndex, in: decl)
                if let m = vaDeclRegex.firstMatch(in: decl, range: r),
                   let nr = Range(m.range(at: 1), in: decl) {
                    variadicFunctions.insert(String(decl[nr]))
                }
            }
        }
        if !variadicFunctions.isEmpty, let sourceBinaryURL {
            recoverVariadicCallSiteImmediateArguments(
                implementationsByModule: &implementationsByModule,
                variadicFunctions: variadicFunctions,
                binaryURL: sourceBinaryURL
            )
        }
        if let sourceBinaryURL {
            recoverSprintfChkStackVariadicArguments(
                implementationsByModule: &implementationsByModule,
                binaryURL: sourceBinaryURL
            )
            recoverLiteralPrintfVariadicArguments(
                implementationsByModule: &implementationsByModule,
                binaryURL: sourceBinaryURL
            )
            if hasRecoveredMain,
               let mainDecl = recoveredMainDeclaration,
               parseDeclarationSignature(mainDecl).returnsVoid {
                recoverMainVoidReturnFromDisassembly(
                    declarations: &declarations,
                    implementationsByModule: &implementationsByModule,
                    recoveredMainDeclaration: &recoveredMainDeclaration,
                    binaryURL: sourceBinaryURL
                )
            }
        }

        let objcHeaderURL = try writeObjectiveCHeaderIfPresent(facts: facts, includeDir: includeDir)

        var functionAddressToName: [UInt64: String] = [:]
        for fn in recoverable {
            let trimmed = fn.entryAddress.trimmingCharacters(in: .whitespacesAndNewlines)
            let hexStr = trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") ? String(trimmed.dropFirst(2)) : trimmed
            if let addr = UInt64(hexStr, radix: 16), let cName = symbolMap[SwiftDemanglerSupport.cSymbolKey(for: fn)] {
                functionAddressToName[addr] = cName
            }
        }

        let addressMappedGlobals = buildAddressMappedGlobals(
            from: allImplementations.joined(separator: "\n"),
            sourceBinaryURL: sourceBinaryURL,
            excludedIdentifiers: Set(symbolMap.keys).union(symbolMap.values),
            functionAddressToName: functionAddressToName
        )

        let headerContent = ghidraTypeShims
            + (addressMappedGlobals.headerDeclarations.isEmpty ? "" : "\n/* Address-mapped contiguous global memory regions (struct/array/const recovery) */\n" + addressMappedGlobals.headerDeclarations + "\n")
            + "\n/* Forward declarations for recovered functions */\n"
            + declarations.joined(separator: "\n")
            + "\n\n#endif /* UNBIN_RECOVERED_H */\n"

        let globalsContent = """
        /*
         * Unbin Autonomous Source Reconstruction — Shared Global Storage
         * Target Binary : \(facts.name)
         * Architecture  : \(facts.architectures.joined(separator: ", "))
         * Binary SHA-256: \(facts.sha256)
         */

        #include "recovered.h"

        \(addressMappedGlobals.storageDefinitions.isEmpty ? "/* Non-empty translation unit anchor when no address-mapped globals are required */\nint unbin_globals_unit_anchor = 0;" : "/* Backing storage for address-mapped global memory regions */\n" + addressMappedGlobals.storageDefinitions)
        """

        let machOForVA = sourceBinaryURL.flatMap(readMachOImageMetadata(from:))
        let coreBlocks = (implementationsByModule["core"] ?? []).map {
            rewriteMappedVirtualAddresses(in: $0, clusters: addressMappedGlobals.emittedClusters, machO: machOForVA)
        }
        let coreContent = """
        /*
         * Unbin Autonomous Source Reconstruction — Core Module
         * Target Binary : \(facts.name)
         * Architecture  : \(facts.architectures.joined(separator: ", "))
         * Binary SHA-256: \(facts.sha256)
         * Notice        : Reconstructed C source generated from Ghidra decompilation (static approximation; behavioral equivalence is not guaranteed without bounded verification).
         */

        #include "recovered.h"

        \(coreBlocks.isEmpty ? "int unbin_core_unit_anchor = 0;" : coreBlocks.joined(separator: "\n\n"))
        """

        let extraModuleNames = promotedModules.sorted()
        var extraModuleContents: [(name: String, relPath: String, url: URL, content: String)] = []
        for modName in extraModuleNames {
            let blocks = (implementationsByModule[modName] ?? []).map {
                rewriteMappedVirtualAddresses(in: $0, clusters: addressMappedGlobals.emittedClusters, machO: machOForVA)
            }
            guard !blocks.isEmpty else { continue }
            let relPath = "src/\(modName).c"
            let url = srcDir.appendingPathComponent("\(modName).c")
            let content = """
            /*
             * Unbin Autonomous Source Reconstruction — Module `\(modName)`
             * Target Binary : \(facts.name)
             * Architecture  : \(facts.architectures.joined(separator: ", "))
             * Binary SHA-256: \(facts.sha256)
             */

            #include "recovered.h"

            \(blocks.joined(separator: "\n\n"))
            """
            extraModuleContents.append((name: modName, relPath: relPath, url: url, content: content))
        }

        let mainContent: String
        if hasRecoveredMain {
            let sig = recoveredMainDeclaration.map(parseDeclarationSignature) ?? (arity: 2, returnsVoid: false)
            let callArgs: String
            switch sig.arity {
            case 0:
                callArgs = ""
            case 1:
                callArgs = "argc"
            case 2:
                callArgs = "argc, (long)argv"
            default:
                let extraZeros = Array(repeating: "(long)0", count: sig.arity - 2).joined(separator: ", ")
                callArgs = "argc, (long)argv, \(extraZeros)"
            }
            let mainBody: String
            if sig.returnsVoid {
                mainBody = """
                    (void)argc;
                    (void)argv;
                    unbin_recovered_main(\(callArgs));
                    return 0;
                """
            } else {
                mainBody = """
                    (void)argc;
                    (void)argv;
                    return (int)unbin_recovered_main(\(callArgs));
                """
            }
            mainContent = """
            /*
             * Unbin Autonomous Source Reconstruction — Entry Point
             */
            #include "recovered.h"

            int main(int argc, char **argv) {
            \(mainBody)
            }
            """
        } else {
            mainContent = """
            /*
             * Unbin Autonomous Source Reconstruction — Library / No-Main Stub
             */
            #include "recovered.h"
            """
        }

        let safeTargetName = projectName
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
            .joined(separator: "_")
        let rawBinaryName = safeTargetName.isEmpty ? "recovered_app" : safeTargetName
        let binaryName = rawBinaryName.first?.isNumber == true ? "unbin_\(rawBinaryName)" : rawBinaryName

        let sourceFiles = ["src/globals.c", "src/core.c"]
            + extraModuleContents.map(\.relPath)
            + (hasRecoveredMain ? ["src/main.c"] : [])
        let sourcesList = sourceFiles.joined(separator: " ")
        let objectFiles = sourceFiles.map { "build/" + URL(fileURLWithPath: $0).deletingPathExtension().lastPathComponent + ".o" }
        let objectsList = objectFiles.joined(separator: " ")

        let makefileContent: String
        let cmakeContent: String
        let runInstruction: String
        if hasRecoveredMain {
            makefileContent = """
            CC ?= clang
            CFLAGS ?= -O0 -std=c11 -Iinclude -ferror-limit=0 -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-implicit-function-declaration -Wno-return-type
            LDFLAGS ?= -lm
            TARGET = build/\(binaryName)
            OBJS = \(objectsList)

            all: $(TARGET)

            build/%.o: src/%.c include/recovered.h
            \t@mkdir -p build
            \t$(CC) $(CFLAGS) -c $< -o $@

            $(TARGET): $(OBJS)
            \t@mkdir -p build
            \t$(CC) $(OBJS) $(LDFLAGS) -o $(TARGET)

            clean:
            \trm -rf build

            .PHONY: all clean
            """

            cmakeContent = """
            cmake_minimum_required(VERSION 3.16)
            project(\(binaryName) C)
            set(CMAKE_C_STANDARD 11)
            set(CMAKE_C_STANDARD_REQUIRED ON)
            include_directories(include)
            add_executable(\(binaryName) \(sourcesList))
            target_compile_options(\(binaryName) PRIVATE -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-implicit-function-declaration -Wno-return-type)
            target_link_libraries(\(binaryName) m)
            """

            runInstruction = "./build/\(binaryName)"
        } else {
            makefileContent = """
            CC ?= clang
            AR ?= ar
            CFLAGS ?= -O0 -std=c11 -Iinclude -ferror-limit=0 -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-implicit-function-declaration -Wno-return-type
            TARGET = build/lib\(binaryName).a
            OBJS = \(objectsList)

            all: $(TARGET)

            build/%.o: src/%.c include/recovered.h
            \t@mkdir -p build
            \t$(CC) $(CFLAGS) -c $< -o $@

            $(TARGET): $(OBJS)
            \t@mkdir -p build
            \t$(AR) rcs $(TARGET) $(OBJS)

            clean:
            \trm -rf build

            .PHONY: all clean
            """

            cmakeContent = """
            cmake_minimum_required(VERSION 3.16)
            project(\(binaryName) C)
            set(CMAKE_C_STANDARD 11)
            set(CMAKE_C_STANDARD_REQUIRED ON)
            include_directories(include)
            add_library(\(binaryName) STATIC \(sourcesList))
            target_compile_options(\(binaryName) PRIVATE -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-implicit-function-declaration -Wno-return-type)
            target_link_libraries(\(binaryName) m)
            """

            runInstruction = "# Link against static library: build/lib\(binaryName).a"
        }

        let aiSuggestedProposals = proposals.filter { $0.origin == .aiSuggested }
        let aiSummaryNote: String
        if !aiSuggestedProposals.isEmpty {
            let acceptedCount = aiSuggestedProposals.filter { $0.status == .accepted }.count
            aiSummaryNote = "- AI Semantic Suggestions (`Inferred`): \(aiSuggestedProposals.count) proposals (\(acceptedCount) accepted) — see `AI_MODIFICATIONS.md` and `ai_modifications.json` for machine-baseline diffs and provenance\n"
        } else {
            aiSummaryNote = "- AI Semantic Suggestions: None (pure machine-mode reconstruction)\n"
        }
        let objcNote = objcHeaderURL != nil ? "- Objective-C Headers: `include/objc_classes.h` (\(facts.objectiveCClasses.count) classes, \(facts.objectiveCMethods.count) methods)\n" : ""
        let readmeContent = """
        # \(projectName) — Reconstructed C Project

        Generated by **Unbin** (Universal Autonomous Software Reconstruction).

        ## Source Provenance
        - Original Binary: `\(facts.name)`
        - Architecture: `\(facts.architectures.joined(separator: ", "))`
        - Original Binary SHA-256: `\(facts.sha256)`
        - Encryption Status: `\(isEncrypted ? "ENCRYPTED (cryptid=1 — static decompilation unreliable, recovery suppressed)" : "Unencrypted")`
        - Artifact Completeness: `\(coverageSummary.artifactCompleteness.rawValue)`
        - Discovered Functions: \(coverageSummary.totalDiscoveredFunctions) (Recovered: \(coverageSummary.recoveredFunctionCount) / User Total: \(coverageSummary.userFunctionTotal), Coverage: \(Int((coverageSummary.userFunctionCoverage * 100).rounded()))%)
        - Skipped Breakdown: system stubs/thunks=\(coverageSummary.systemThunkOrStubCount), encrypted/unreadable=\(coverageSummary.encryptedUnreadableCount), decompilation failed=\(coverageSummary.decompilationFailedCount), fatal warnings=\(coverageSummary.fatalDecompilerWarningCount), filtered=\(coverageSummary.filteredOutCount)
        \(aiSummaryNote)\(objcNote)
        ## Build Instructions
        This project is standalone and does **not** depend on Unbin.

        ```bash
        make
        \(runInstruction)
        ```

        Or with CMake:
        ```bash
        cmake -B build && cmake --build build
        ```

        ## Verification & Scope
        See `reconstruction.json` for exact build status (`Build Verified` / `Behavior Verified (Bounded)` / `Partially Reconstructed`), compiler logs, and bounded behavioral test results.

        > **Scope & Equivalence Notice:** This reconstructed C project is a static decompilation research artifact (`Derived`), **not** original source code. Third-party iOS IPA source reconstruction does **not** guarantee original behavioral equivalence. Bounded differential tests, when explicitly authorized on local macOS ARM64 binaries, only verify the declared finite input cases and do not prove global equivalence.
        """

        let headerURL = includeDir.appendingPathComponent("recovered.h")
        let globalsURL = srcDir.appendingPathComponent("globals.c")
        let implURL = srcDir.appendingPathComponent("core.c")
        let mainURL = srcDir.appendingPathComponent("main.c")
        let makefileURL = outputDirectory.appendingPathComponent("Makefile")
        let cmakeURL = outputDirectory.appendingPathComponent("CMakeLists.txt")
        let readmeURL = outputDirectory.appendingPathComponent("README.md")
        let reportURL = outputDirectory.appendingPathComponent("reconstruction.json")

        try headerContent.write(to: headerURL, atomically: true, encoding: .utf8)
        try globalsContent.write(to: globalsURL, atomically: true, encoding: .utf8)
        try coreContent.write(to: implURL, atomically: true, encoding: .utf8)
        for mod in extraModuleContents {
            try mod.content.write(to: mod.url, atomically: true, encoding: .utf8)
        }
        try mainContent.write(to: mainURL, atomically: true, encoding: .utf8)
        try makefileContent.write(to: makefileURL, atomically: true, encoding: .utf8)
        try cmakeContent.write(to: cmakeURL, atomically: true, encoding: .utf8)
        try readmeContent.write(to: readmeURL, atomically: true, encoding: .utf8)

        try writeAIModificationsManifestIfPresent(
            aiSuggestedProposals: aiSuggestedProposals,
            analysis: analysis,
            outputDirectory: outputDirectory
        )

        return GeneratedSourceProject(
            rootDirectory: outputDirectory,
            makefileURL: makefileURL,
            cmakeURL: cmakeURL,
            headerURL: headerURL,
            implementationURL: implURL,
            globalsURL: globalsURL,
            moduleURLs: extraModuleContents.map(\.url),
            mainURL: mainURL,
            objcHeaderURL: objcHeaderURL,
            reportURL: reportURL,
            recoveredFunctions: recoverable.map(\.name),
            skippedFunctions: skipped.map(\.name),
            skippedFunctionRecords: skippedRecords,
            coverageSummary: coverageSummary
        )
    }


    private static func writeObjectiveCHeaderIfPresent(
        facts: FileFacts,
        includeDir: URL
    ) throws -> URL? {
        // Round 1: Reconstruct Objective-C class & method header if metadata is present
        var objcHeaderURL: URL?
        if !facts.objectiveCClasses.isEmpty || !facts.objectiveCMethods.isEmpty {
            var objcLines: [String] = [
                "#ifndef UNBIN_OBJC_CLASSES_H",
                "#define UNBIN_OBJC_CLASSES_H",
                "",
                "/* Reconstructed Objective-C class & method inventory from Mach-O metadata.",
                " * Target Binary: \(facts.name) (SHA-256: \(facts.sha256)) */",
                "",
                "#import <Foundation/Foundation.h>",
                ""
            ]
            let methodsByClass = Dictionary(grouping: facts.objectiveCMethods, by: \.className)
            let allClasses = Array(Set(facts.objectiveCClasses + facts.objectiveCMethods.map(\.className))).sorted()
            for cls in allClasses {
                objcLines.append("@interface \(cls) : NSObject")
                for method in (methodsByClass[cls] ?? []).sorted(by: { $0.selector < $1.selector }) {
                    let decl = Self.formatObjectiveCMethodDeclaration(selector: method.selector)
                    objcLines.append("\(decl) /* @ \(method.preferredAddress) */")
                }
                objcLines.append("@end\n")
            }
            objcLines.append("#endif /* UNBIN_OBJC_CLASSES_H */\n")
            let url = includeDir.appendingPathComponent("objc_classes.h")
            try objcLines.joined(separator: "\n").write(to: url, atomically: true, encoding: .utf8)
            objcHeaderURL = url
        }

        return objcHeaderURL
    }

    private static func writeAIModificationsManifestIfPresent(
        aiSuggestedProposals: [WorkbenchReviewProposal],
        analysis: GhidraResult,
        outputDirectory: URL
    ) throws {
        // Preserve machine baseline vs AI Inferred modifications manifest with diffs & review state
        if !aiSuggestedProposals.isEmpty {
            let fnNameByAddress = Dictionary(
                analysis.functions.map { ($0.entryAddress.lowercased(), $0.name) },
                uniquingKeysWith: { first, _ in first }
            )
            var mdLines: [String] = [
                "# AI Semantic Modifications (Inferred — Unverified)",
                "",
                "All machine-recovered C symbols and bodies remain preserved as the compilable baseline.",
                "Each AI suggestion below is marked `Inferred` with provenance, diff against the machine baseline, and reversible review state.",
                ""
            ]
            for (idx, p) in aiSuggestedProposals.enumerated() {
                let fnName = fnNameByAddress[p.targetAddress.lowercased()] ?? p.targetAddress
                mdLines.append("## \(idx + 1). `\(fnName)` @ `0x\(p.targetAddress)` — \(p.kind.displayLabel) [\(p.status.displayLabel)]")
                mdLines.append("- **Epistemic Level**: `Inferred`")
                if let model = p.modelName, !model.isEmpty {
                    mdLines.append("- **Model**: `\(model)`")
                }
                if !p.citedEvidenceIDs.isEmpty {
                    mdLines.append("- **Cited Evidence IDs**: \(p.citedEvidenceIDs.map { "`\($0)`" }.joined(separator: ", "))")
                }
                if !p.rationale.isEmpty {
                    mdLines.append("- **Rationale**: \(p.rationale)")
                }
                mdLines.append("")
                mdLines.append("```diff")
                for line in p.diffLines where line.kind != .unchanged {
                    mdLines.append("\(line.prefix) \(line.text)")
                }
                mdLines.append("```")
                mdLines.append("")
            }
            let aiMDURL = outputDirectory.appendingPathComponent("AI_MODIFICATIONS.md")
            try mdLines.joined(separator: "\n").write(to: aiMDURL, atomically: true, encoding: .utf8)
            let aiJSONURL = outputDirectory.appendingPathComponent("ai_modifications.json")
            let aiJSONData = try JSONEncoder.revo.encode(aiSuggestedProposals)
            try aiJSONData.write(to: aiJSONURL, options: .atomic)
        }

    }

    struct MachOSegmentMapping {
        let vmaddr: UInt64
        let vmsize: UInt64
        let fileoff: UInt64
        let filesize: UInt64
    }

    struct MachOSectionInfo {
        let sectname: String
        let segname: String
        let addr: UInt64
        let size: UInt64
        let flags: UInt32

        var isExecutableCode: Bool {
            (flags & 0x8000_0000) != 0 // S_ATTR_PURE_INSTRUCTIONS
                || (flags & 0x0000_0400) != 0 // S_ATTR_SOME_INSTRUCTIONS
                || sectname == "__text"
                || sectname == "__stubs"
                || sectname == "__stub_helper"
        }
    }

    struct MachODataSymbol {
        let name: String
        let address: UInt64
        let sectionIndex: Int
        let sectionEnd: UInt64
    }

    struct MachOImageMetadata {
        let data: Data
        let sliceOffset: Int
        let segments: [MachOSegmentMapping]
        let sections: [MachOSectionInfo]
        let dataSymbols: [MachODataSymbol]
        let chainedFixups: [UInt64: MachOChainedFixup]
    }

    private struct AddressMappedGlobals {
        let headerDeclarations: String
        let storageDefinitions: String
        let emittedClusters: [(baseAddr: UInt64, span: Int, bufName: String)]
    }

    /// Reads 64-bit Mach-O `LC_SEGMENT_64` (including `section_64`) and `LC_SYMTAB` metadata
    /// (supporting thin and universal binaries) so both address-named (`DAT_*`/`UNK_*`) and
    /// unstripped named globals (`_g_ledger`, lookup tables, structs) can be seeded with exact bytes.
    static func readMachOImageMetadata(from binaryURL: URL) -> MachOImageMetadata? {
        guard let data = try? Data(contentsOf: binaryURL, options: [.mappedIfSafe]), data.count >= 32 else {
            return nil
        }
        func readU32LE(_ off: Int) -> UInt32 {
            data.withUnsafeBytes { buf in
                buf.loadUnaligned(fromByteOffset: off, as: UInt32.self).littleEndian
            }
        }
        func readU32BE(_ off: Int) -> UInt32 {
            data.withUnsafeBytes { buf in
                buf.loadUnaligned(fromByteOffset: off, as: UInt32.self).bigEndian
            }
        }
        func readU64LE(_ off: Int) -> UInt64 {
            data.withUnsafeBytes { buf in
                buf.loadUnaligned(fromByteOffset: off, as: UInt64.self).littleEndian
            }
        }
        func readFixedCString(_ off: Int, maxLen: Int) -> String {
            guard off >= 0, off + maxLen <= data.count else { return "" }
            var bytes: [UInt8] = []
            bytes.reserveCapacity(maxLen)
            for i in 0..<maxLen {
                let b = data[off + i]
                if b == 0 { break }
                bytes.append(b)
            }
            return String(decoding: bytes, as: UTF8.self)
        }
        func readNullTerminatedCString(_ off: Int, limit: Int) -> String {
            guard off >= 0, off < limit, limit <= data.count else { return "" }
            var bytes: [UInt8] = []
            var idx = off
            while idx < limit {
                let b = data[idx]
                if b == 0 { break }
                bytes.append(b)
                idx += 1
            }
            return String(decoding: bytes, as: UTF8.self)
        }
        func isValidCIdentifier(_ s: String) -> Bool {
            guard let first = s.unicodeScalars.first else { return false }
            let isFirstOK = (first >= "A" && first <= "Z") || (first >= "a" && first <= "z") || first == "_"
            guard isFirstOK else { return false }
            for sc in s.unicodeScalars.dropFirst() {
                let ok = (sc >= "A" && sc <= "Z") || (sc >= "a" && sc <= "z") || (sc >= "0" && sc <= "9") || sc == "_"
                if !ok { return false }
            }
            return true
        }

        var sliceOffset = 0
        let magicBE = readU32BE(0)
        if magicBE == 0xcafebabe {
            let nfat = Int(readU32BE(4))
            guard nfat > 0, data.count >= 8 + nfat * 20 else { return nil }
            var chosenOffset: Int?
            for i in 0..<nfat {
                let archOff = 8 + i * 20
                let cpuType = readU32BE(archOff)
                let offset = Int(readU32BE(archOff + 8))
                if cpuType == 0x0100000c { // CPU_TYPE_ARM64
                    chosenOffset = offset
                    break
                }
                if chosenOffset == nil { chosenOffset = offset }
            }
            guard let off = chosenOffset, off + 32 <= data.count else { return nil }
            sliceOffset = off
        }

        let magicLE = readU32LE(sliceOffset)
        guard magicLE == 0xfeedfacf else { return nil } // MH_MAGIC_64
        let ncmds = Int(readU32LE(sliceOffset + 16))
        var cmdOffset = sliceOffset + 32
        var segments: [MachOSegmentMapping] = []
        var sections: [MachOSectionInfo] = []
        var symtab: (symoff: Int, nsyms: Int, stroff: Int, strsize: Int)?

        for _ in 0..<ncmds {
            guard cmdOffset + 8 <= data.count else { break }
            let cmd = readU32LE(cmdOffset)
            let cmdsize = Int(readU32LE(cmdOffset + 4))
            guard cmdsize >= 8, cmdOffset + cmdsize <= data.count else { break }
            if cmd == 0x19 && cmdsize >= 72 { // LC_SEGMENT_64
                let vmaddr = readU64LE(cmdOffset + 24)
                let vmsize = readU64LE(cmdOffset + 32)
                let fileoff = readU64LE(cmdOffset + 40)
                let filesize = readU64LE(cmdOffset + 48)
                let nsects = Int(readU32LE(cmdOffset + 64))
                if vmsize > 0 {
                    segments.append(MachOSegmentMapping(vmaddr: vmaddr, vmsize: vmsize, fileoff: fileoff, filesize: filesize))
                }
                for s in 0..<nsects {
                    let secOff = cmdOffset + 72 + s * 80
                    guard secOff + 80 <= cmdOffset + cmdsize else { break }
                    let sectname = readFixedCString(secOff, maxLen: 16)
                    let segname = readFixedCString(secOff + 16, maxLen: 16)
                    let addr = readU64LE(secOff + 32)
                    let size = readU64LE(secOff + 40)
                    let flags = readU32LE(secOff + 64)
                    sections.append(MachOSectionInfo(sectname: sectname, segname: segname, addr: addr, size: size, flags: flags))
                }
            } else if cmd == 0x02 && cmdsize >= 24 { // LC_SYMTAB
                let symoff = Int(readU32LE(cmdOffset + 8))
                let nsyms = Int(readU32LE(cmdOffset + 12))
                let stroff = Int(readU32LE(cmdOffset + 16))
                let strsize = Int(readU32LE(cmdOffset + 20))
                symtab = (symoff, nsyms, stroff, strsize)
            }
            cmdOffset += cmdsize
        }

        let reservedSymbols: Set<String> = [
            "___stderrp", "___stdoutp", "___stdinp",
            "___stack_chk_guard", "___dso_handle", "__mh_execute_header"
        ]
        var dataSymbols: [MachODataSymbol] = []
        if let st = symtab,
           st.nsyms > 0,
           st.strsize > 0,
           sliceOffset + st.symoff + st.nsyms * 16 <= data.count,
           sliceOffset + st.stroff + st.strsize <= data.count {
            let strBase = sliceOffset + st.stroff
            let strLimit = strBase + st.strsize
            for i in 0..<st.nsyms {
                let entryOff = sliceOffset + st.symoff + i * 16
                let strx = Int(readU32LE(entryOff))
                let nType = data[entryOff + 4]
                let nSect = Int(data[entryOff + 5])
                let nValue = readU64LE(entryOff + 8)
                // Require non-STAB symbol defined in a valid non-executable section.
                guard (nType & 0xe0) == 0,
                      (nType & 0x0e) == 0x0e,
                      nSect >= 1, nSect <= sections.count,
                      strx > 0, strx < st.strsize else { continue }
                let section = sections[nSect - 1]
                guard !section.isExecutableCode else { continue }
                let rawName = readNullTerminatedCString(strBase + strx, limit: strLimit)
                let name = rawName.replacingOccurrences(of: ".", with: "_")
                guard !name.isEmpty,
                      isValidCIdentifier(name),
                      !reservedSymbols.contains(name),
                      !name.hasPrefix("OBJC_"),
                      !name.hasPrefix("l_OBJC_"),
                      !name.hasPrefix("__OBJC_"),
                      !name.hasPrefix("GCC_except_table"),
                      !name.hasPrefix("ltmp") else { continue }
                dataSymbols.append(MachODataSymbol(
                    name: name,
                    address: nValue,
                    sectionIndex: nSect,
                    sectionEnd: section.addr + section.size
                ))
            }
        }

        let chainedFixups = parseMachOChainedFixups(data: data, sliceOffset: sliceOffset, segments: segments)

        return MachOImageMetadata(
            data: data,
            sliceOffset: sliceOffset,
            segments: segments,
            sections: sections,
            dataSymbols: dataSymbols,
            chainedFixups: chainedFixups
        )
    }

    /// Infers the C element type for an address-mapped Mach-O data symbol used with
    /// subscript (`(&_sym)[idx]`) or uncast pointer arithmetic (`var = &_sym + expr`).
    /// Returns `nil` when standard 1-byte (`uint8_t`) stride should be used.
    private static func inferAddressMappedElementType(
        symName: String,
        escapedName: String,
        in source: String
    ) -> String? {
        // 1. Subscript with an explicit scalar cast, e.g. `(ushort)(&_utf8proc_stage1table)[idx]`
        if source.range(of: #"\(\s*(?:ushort|uint16_t|short|int16_t)\s*\)\s*\(&"# + escapedName + #"\)\s*\["#, options: .regularExpression) != nil {
            return "uint16_t"
        }
        if source.range(of: #"\(\s*(?:uint|uint32_t|int|int32_t)\s*\)\s*\(&"# + escapedName + #"\)\s*\["#, options: .regularExpression) != nil {
            return "uint32_t"
        }
        if source.range(of: #"\(\s*(?:ulong|uint64_t|long|int64_t)\s*\)\s*\(&"# + escapedName + #"\)\s*\["#, options: .regularExpression) != nil {
            return "uint64_t"
        }
        // 2. Direct uncast pointer-arithmetic or pointer assignment `ptrVar = &_sym [+/- ...]` where `ptrVar`
        //    is declared as a typed pointer in the SAME function (e.g. `ushort *puVar8;` or `undefined2 *puVar1;`).
        let assignPattern = #"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*&"# + escapedName + #"\b"#
        if let assignRegex = try? NSRegularExpression(pattern: assignPattern) {
            let ns = source as NSString
            let matches = assignRegex.matches(in: source, range: NSRange(location: 0, length: ns.length))
            for m in matches {
                let lhsVar = ns.substring(with: m.range(at: 1))
                let escapedVar = NSRegularExpression.escapedPattern(for: lhsVar)
                // Restrict variable-type lookup to the enclosing function body preceding the match.
                let prefixStart = max(0, m.range.location - 4000)
                let sliceEnd = min(ns.length, m.range.location + m.range.length)
                let prefixSlice = ns.substring(with: NSRange(location: prefixStart, length: sliceEnd - prefixStart))
                let fnScope: String
                if let braceRange = prefixSlice.range(of: "\n{\n", options: .backwards) {
                    fnScope = String(prefixSlice[braceRange.upperBound...])
                } else {
                    fnScope = prefixSlice
                }
                if fnScope.range(of: #"\b(?:ushort|uint16_t|short|int16_t|undefined2)\s*\*\s*"# + escapedVar + #"\s*[;=]"#, options: .regularExpression) != nil {
                    return "uint16_t"
                }
                if fnScope.range(of: #"\b(?:uint|uint32_t|int|int32_t|undefined4)\s*\*\s*"# + escapedVar + #"\s*[;=]"#, options: .regularExpression) != nil {
                    return "uint32_t"
                }
                if fnScope.range(of: #"\b(?:ulong|uint64_t|long|int64_t|undefined8)\s*\*\s*"# + escapedVar + #"\s*[;=]"#, options: .regularExpression) != nil {
                    return "uint64_t"
                }
            }
        }
        return nil
    }

    /// Scans normalized pseudocode for Ghidra address-based global symbols (`DAT_<hex>`, `_DAT_<hex>`,
    /// `UNK_<hex>`, `_UNK_<hex>`) as well as unstripped Mach-O `LC_SYMTAB` data symbols (e.g. `_g_ledger`,
    /// lookup tables, structs), clusters nearby addresses into contiguous byte buffers so struct/array
    /// pointer arithmetic and overlapping accesses alias faithfully, and initializes file-backed segments
    /// (e.g. `__TEXT,__const`, `__DATA,__data`) from the original Mach-O binary.
    private static func buildAddressMappedGlobals(
        from source: String,
        sourceBinaryURL: URL?,
        excludedIdentifiers: Set<String> = [],
        functionAddressToName: [UInt64: String] = [:]
    ) -> AddressMappedGlobals {
        struct GlobalRef: Hashable {
            let name: String
            let address: UInt64
            let cType: String
            let sectionStart: UInt64?
            let sectionEnd: UInt64?
        }

        var seen = Set<String>()
        var refs: [GlobalRef] = []
        let macho = sourceBinaryURL.flatMap(readMachOImageMetadata(from:))

        let pattern = #"\b(_?(?:DAT|UNK)_([0-9a-fA-F]{6,16}))\b"#
        if let regex = try? NSRegularExpression(pattern: pattern) {
            let range = NSRange(source.startIndex..<source.endIndex, in: source)
            for match in regex.matches(in: source, options: [], range: range) {
                guard match.numberOfRanges >= 3,
                      let fullRange = Range(match.range(at: 1), in: source),
                      let hexRange = Range(match.range(at: 2), in: source),
                      let addr = UInt64(source[hexRange], radix: 16) else { continue }
                let name = String(source[fullRange])
                if seen.insert(name).inserted {
                    let escaped = NSRegularExpression.escapedPattern(for: name)
                    let usesSubscript = source.range(of: #"\(&"# + escaped + #"\)\s*\["#, options: .regularExpression) != nil
                    let usesScaledByteOffset = source.range(of: "&" + escaped + #"\s*\+"#, options: .regularExpression) != nil
                    let usesCastByteOffset = source.range(of: #"\*\s*\)\s*\(\s*&"# + escaped + #"\s*[+-]"#, options: .regularExpression) != nil
                    let usesHigh32Shift = source.range(of: #"\b"# + escaped + #"\s*>>\s*(?:0x20|32)\b"#, options: .regularExpression) != nil
                    var assignedToWideVar = source.range(of: #"\b(?:uVar|lVar|uStack_|lStack_)[0-9a-fA-F]+\s*=\s*"# + escaped + #"\s*;"#, options: .regularExpression) != nil
                        || source.range(of: #"\*\s*\(\s*(?:undefined8|ulong|long|uint64_t|int64_t)\s*\*\s*\)\s*[^;=\n]+=\s*"# + escaped + #"\s*;"#, options: .regularExpression) != nil
                    if !assignedToWideVar,
                       let assignRegex = try? NSRegularExpression(pattern: #"\b(local_[0-9a-fA-F]+)\s*=\s*"# + escaped + #"\s*;"#),
                       let m = assignRegex.firstMatch(in: source, options: [], range: NSRange(source.startIndex..<source.endIndex, in: source)),
                       m.numberOfRanges >= 2,
                       let lhsRange = Range(m.range(at: 1), in: source) {
                        let lhs = NSRegularExpression.escapedPattern(for: String(source[lhsRange]))
                        if source.range(of: #"#define\s+"# + lhs + #"\s+\(\*\((?:undefined8|ulong|long|uint64_t|int64_t)\s*\*\)"#, options: .regularExpression) != nil
                            || source.range(of: #"\b(?:undefined8|ulong|long|uint64_t|int64_t)\s+"# + lhs + #"\s*;"#, options: .regularExpression) != nil {
                            assignedToWideVar = true
                        }
                    }
                    let isRelocatedPointer = macho?.chainedFixups[addr] != nil
                    let inferredElemType = inferAddressMappedElementType(symName: name, escapedName: escaped, in: source)
                    let cType: String
                    if isRelocatedPointer && (usesSubscript || usesScaledByteOffset) {
                        cType = "char *"
                    } else if usesScaledByteOffset {
                        let isUntypedUnknown = name.hasPrefix("UNK_") || name.hasPrefix("_UNK_")
                        cType = inferredElemType ?? ((isUntypedUnknown || usesCastByteOffset) ? "uint8_t" : "uint32_t")
                    } else if usesSubscript {
                        cType = inferredElemType ?? "uint8_t"
                    } else if let inferredElemType {
                        cType = inferredElemType
                    } else {
                        cType = (name.hasPrefix("_") || usesHigh32Shift || assignedToWideVar || isRelocatedPointer) ? "uint64_t" : "uint32_t"
                    }
                    // For stripped binaries where Ghidra emits `DAT_<hex>` for static lookup tables or BSS arrays,
                    // preserve the containing data/const/bss section end (up to 512 KB) so indexed reads stay in-bounds.
                    let secEnd: UInt64?
                    if let macho,
                       let sec = macho.sections.first(where: {
                           addr >= $0.addr && addr < $0.addr + $0.size &&
                           ($0.segname == "__DATA" || $0.segname == "__DATA_CONST" || ($0.segname == "__TEXT" && $0.sectname == "__const"))
                       }) {
                        secEnd = min(sec.addr + sec.size, addr + 512 * 1024)
                    } else {
                        secEnd = nil
                    }
                    refs.append(GlobalRef(name: name, address: addr, cType: cType, sectionStart: nil, sectionEnd: secEnd))
                }
            }
        }

        if let macho {
            // Map Ghidra `PTR_*_<hex>` static pointer-table symbols inside __DATA/__DATA_CONST
            // (excluding GOT/stub slots and CRT/libc external pointer slots) into address-mapped
            // memory buffers so negative/positive table indexing and chained-fixup relocations work.
            let gotSectionNames: Set<String> = ["__got", "__auth_got", "__la_symbol_ptr", "__nl_symbol_ptr", "__auth_ptr"]
            let externalPtrPrefixes = [
                "PTR____stderrp", "PTR___stderrp", "PTR____stdoutp", "PTR___stdoutp",
                "PTR____stdinp", "PTR___stdinp", "PTR____stack_chk_guard", "PTR___stack_chk_guard",
                "PTR___DefaultRuneLocale", "PTR____DefaultRuneLocale", "PTR____chkstk_darwin",
                "PTR___chkstk_darwin", "PTR__malloc_", "PTR_malloc_", "PTR__free_", "PTR_free_",
                "PTR__realloc_", "PTR_realloc_", "PTR__calloc_", "PTR_calloc_"
            ]
            let ptrPattern = #"\b(PTR_[A-Za-z0-9_]+_([0-9a-fA-F]{6,16}))\b"#
            if let ptrRegex = try? NSRegularExpression(pattern: ptrPattern) {
                let range = NSRange(source.startIndex..<source.endIndex, in: source)
                for match in ptrRegex.matches(in: source, options: [], range: range) {
                    guard match.numberOfRanges >= 3,
                          let fullRange = Range(match.range(at: 1), in: source),
                          let hexRange = Range(match.range(at: 2), in: source),
                          let addr = UInt64(source[hexRange], radix: 16) else { continue }
                    let name = String(source[fullRange])
                    guard !externalPtrPrefixes.contains(where: { name.hasPrefix($0) }),
                          let sec = macho.sections.first(where: {
                              ($0.segname == "__DATA" || $0.segname == "__DATA_CONST")
                              && !gotSectionNames.contains($0.sectname)
                              && addr >= $0.addr && addr < $0.addr + $0.size
                          }),
                          seen.insert(name).inserted else { continue }
                    refs.append(GlobalRef(
                        name: name,
                        address: addr,
                        cType: "undefined *",
                        sectionStart: sec.addr,
                        sectionEnd: sec.addr + sec.size
                    ))
                }
            }
            // Map Ghidra `s_*_<hex>` string symbols (both sub-register/subscripted accesses and bare
            // non-ASCII cstring labels like `s__100006e75` for UTF-8 BOM) backed by Mach-O sections
            // into `unbin_mem_*` buffers so string loads read the actual section bytes instead of NULL.
            let cstrPattern = #"\b(s_[A-Za-z0-9_]*_([0-9a-fA-F]{6,16}))(\._\d+_\d+_|\[)?"#
            if let cstrRegex = try? NSRegularExpression(pattern: cstrPattern) {
                let range = NSRange(source.startIndex..<source.endIndex, in: source)
                for match in cstrRegex.matches(in: source, options: [], range: range) {
                    guard match.numberOfRanges >= 3,
                          let fullRange = Range(match.range(at: 1), in: source),
                          let hexRange = Range(match.range(at: 2), in: source),
                          let addr = UInt64(source[hexRange], radix: 16) else { continue }
                    let name = String(source[fullRange])
                    let suffix = Range(match.range(at: 3), in: source).map { String(source[$0]) } ?? ""
                    let isSubReg = suffix.hasPrefix("._")
                    guard let sec = macho.sections.first(where: { addr >= $0.addr && addr < $0.addr + $0.size }),
                          seen.insert(name).inserted else { continue }
                    refs.append(GlobalRef(
                        name: name,
                        address: addr,
                        cType: isSubReg ? "uint8_t" : "char[]",
                        sectionStart: sec.addr,
                        sectionEnd: sec.addr + sec.size
                    ))
                }
            }
            let ramPattern = #"\b(ram0x([0-9a-fA-F]{6,16}))\b"#
            if let ramRegex = try? NSRegularExpression(pattern: ramPattern) {
                let range = NSRange(source.startIndex..<source.endIndex, in: source)
                for match in ramRegex.matches(in: source, options: [], range: range) {
                    guard match.numberOfRanges >= 3,
                          let fullRange = Range(match.range(at: 1), in: source),
                          let hexRange = Range(match.range(at: 2), in: source),
                          let addr = UInt64(source[hexRange], radix: 16) else { continue }
                    let name = String(source[fullRange])
                    guard let sec = macho.sections.first(where: { addr >= $0.addr && addr < $0.addr + $0.size }),
                          seen.insert(name).inserted else { continue }
                    refs.append(GlobalRef(
                        name: name,
                        address: addr,
                        cType: "uint64_t",
                        sectionStart: sec.addr,
                        sectionEnd: sec.addr + sec.size
                    ))
                }
            }
        }
        if let macho, !macho.dataSymbols.isEmpty {
            // Collect all identifiers referenced in the normalized pseudocode in one linear scan.
            var sourceIdentifiers = Set<String>()
            if let identRegex = try? NSRegularExpression(pattern: #"\b([A-Za-z_][A-Za-z0-9_]*)\b"#) {
                let range = NSRange(source.startIndex..<source.endIndex, in: source)
                for match in identRegex.matches(in: source, options: [], range: range) {
                    if let r = Range(match.range(at: 1), in: source) {
                        sourceIdentifiers.insert(String(source[r]))
                    }
                }
            }
            for sym in macho.dataSymbols {
                guard !excludedIdentifiers.contains(sym.name),
                      sourceIdentifiers.contains(sym.name),
                      seen.insert(sym.name).inserted else { continue }
                // When Ghidra emits byte-offset pointer arithmetic `&_sym + expr` on an untyped
                // Mach-O symbol (typed as `undefined` / 1-byte in Ghidra), `&_sym` must have 1-byte
                // stride (`uint8_t *`). Otherwise default to 32-bit `uint32_t` scalar access.
                let escaped = NSRegularExpression.escapedPattern(for: sym.name)
                let usesSubscript = source.range(of: #"\(&"# + escaped + #"\)\s*\["#, options: .regularExpression) != nil
                let usesBytePtrArith = source.range(of: "&" + escaped + #"\s*[+-]"#, options: .regularExpression) != nil
                let isRelocatedPointer = macho.chainedFixups[sym.address] != nil
                let cType: String
                if isRelocatedPointer && (usesSubscript || usesBytePtrArith) {
                    cType = "char *"
                } else if usesBytePtrArith || usesSubscript {
                    // Preserve typed element stride when Ghidra indexes `(&_sym)[idx]` with a
                    // typed cast (e.g. `(ushort)(&_utf8proc_stage1table)[idx]`) or assigns
                    // `&_sym + expr` directly to a typed pointer variable (e.g. `ushort *puVar = &_sym + ...`).
                    let inferredElemType = inferAddressMappedElementType(symName: sym.name, escapedName: escaped, in: source)
                    cType = inferredElemType ?? "uint8_t"
                } else if isRelocatedPointer {
                    cType = "uint64_t"
                } else {
                    cType = "uint32_t"
                }
                refs.append(GlobalRef(name: sym.name, address: sym.address, cType: cType, sectionStart: nil, sectionEnd: sym.sectionEnd))
            }
        }

        guard !refs.isEmpty else {
            return AddressMappedGlobals(headerDeclarations: "", storageDefinitions: "", emittedClusters: [])
        }

        refs.sort { ($0.address, $0.name) < ($1.address, $1.name) }

        // Cluster symbols within 4096 bytes of their predecessor into contiguous memory regions.
        var clusters: [[GlobalRef]] = []
        for ref in refs {
            if let lastCluster = clusters.last,
               let prevAddr = lastCluster.last?.address,
               ref.address >= prevAddr,
               ref.address - prevAddr <= 4096 {
                clusters[clusters.count - 1].append(ref)
            } else {
                clusters.append([ref])
            }
        }

        var headerLines: [String] = []
        var storageLines: [String] = []
        var emittedClusters: [(baseAddr: UInt64, span: Int, bufName: String)] = []

        for cluster in clusters {
            guard let minAddr = cluster.first?.address,
                  let maxAddr = cluster.last?.address else { continue }
            var baseAddr = minAddr & ~UInt64(7)
            if let minSectionStart = cluster.compactMap(\.sectionStart).min(),
               minSectionStart < baseAddr,
               baseAddr - minSectionStart <= 4096 {
                baseAddr = minSectionStart & ~UInt64(7)
            }
            var tail: UInt64 = 256
            if let maxSectionEnd = cluster.compactMap(\.sectionEnd).max(), maxSectionEnd > maxAddr {
                tail = max(tail, min(maxSectionEnd - maxAddr, 524288))
            }
            let span = Int(min((maxAddr - baseAddr) + tail, 524288))
            let baseHex = String(baseAddr, radix: 16)
            let bufName = "unbin_mem_\(baseHex)"
            emittedClusters.append((baseAddr: baseAddr, span: span, bufName: bufName))

            headerLines.append("extern uint8_t \(bufName)[\(span)];")

            // Populate initial bytes from Mach-O file-backed segments when available.
            var bytes = [UInt8](repeating: 0, count: span)
            var hasNonZero = false
            if let macho {
                for i in 0..<span {
                    let va = baseAddr + UInt64(i)
                    if let seg = macho.segments.first(where: { va >= $0.vmaddr && va < $0.vmaddr + $0.vmsize }) {
                        let segOff = va - seg.vmaddr
                        if segOff < seg.filesize {
                            let fileIdx = macho.sliceOffset + Int(seg.fileoff + segOff)
                            if fileIdx >= 0 && fileIdx < macho.data.count {
                                let b = macho.data[fileIdx]
                                bytes[i] = b
                                if b != 0 { hasNonZero = true }
                            }
                        }
                    }
                }
            }

            if hasNonZero {
                let hexBytes = bytes.map { String(format: "0x%02x", $0) }.joined(separator: ", ")
                storageLines.append("_Alignas(16) uint8_t \(bufName)[\(span)] = { \(hexBytes) };")
            } else {
                storageLines.append("_Alignas(16) uint8_t \(bufName)[\(span)] = { 0 };")
            }

            for ref in cluster {
                let offset = ref.address - baseAddr
                if ref.cType == "char[]" {
                    headerLines.append("#define \(ref.name) ((char *)(\(bufName) + 0x\(String(offset, radix: 16))))")
                } else {
                    headerLines.append("#define \(ref.name) (*(\(ref.cType) *)(\(bufName) + 0x\(String(offset, radix: 16))))")
                }
            }
        }

        if let macho, !emittedClusters.isEmpty {
            let reloc = buildMachORelocationInitializer(
                clusters: emittedClusters,
                macho: macho,
                functionAddressToName: functionAddressToName,
                validFunctionNames: excludedIdentifiers
            )
            storageLines.append(contentsOf: reloc.auxBuffers)
            if !reloc.initFunction.isEmpty {
                storageLines.append(reloc.initFunction)
            }
        }

        return AddressMappedGlobals(
            headerDeclarations: headerLines.joined(separator: "\n"),
            storageDefinitions: storageLines.joined(separator: "\n"),
            emittedClusters: emittedClusters
        )
    }

    /// Recovers ARM64 Darwin stack-passed immediate variadic arguments (`mov wN, #imm; str xN, [sp]; ... bl _callee`)
    /// that Ghidra omits when calling recovered variadic wrappers like `sdscatprintf(s, ":%d")`.
    /// Pure read-only static disassembly via `/usr/bin/otool -tV`; never executes the target binary.
    private static func recoverVariadicCallSiteImmediateArguments(
        implementationsByModule: inout [String: [String]],
        variadicFunctions: Set<String>,
        binaryURL: URL
    ) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/otool")
        proc.arguments = ["-tV", binaryURL.path]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            return
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0, let disasm = String(data: data, encoding: .utf8) else {
            return
        }

        let disasmLines = disasm.components(separatedBy: "\n")
        guard let blRegex = try? NSRegularExpression(pattern: #"\bbl\s+_([A-Za-z_][A-Za-z0-9_]*)\b"#),
              let movImmRegex = try? NSRegularExpression(pattern: #"\bmov\s+[wx](\d+),\s*#(0x[0-9a-fA-F]+|\d+)"#),
              let movSpRegex = try? NSRegularExpression(pattern: #"\bmov\s+(x\d+),\s*sp\b"#),
              let strBaseRegex = try? NSRegularExpression(pattern: #"\bstr\s+[wx](\d+),\s*\[(sp|x\d+)\]"#),
              let litPoolRegex = try? NSRegularExpression(pattern: #"literal pool for:\s*\"([^\"]+)\""#)
        else {
            return
        }

        // Map (callee, formatLiteral) -> immediate string
        var recoveredByCallSite: [String: String] = [:]
        for idx in 0..<disasmLines.count {
            let line = disasmLines[idx]
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            guard let blMatch = blRegex.firstMatch(in: line, options: [], range: r),
                  let fnRange = Range(blMatch.range(at: 1), in: line)
            else {
                continue
            }
            let callee = String(line[fnRange])
            guard variadicFunctions.contains(callee) else { continue }

            let startIdx = max(0, idx - 8)
            var fmtLiteral: String?
            var storedReg: String?
            var regImms: [String: String] = [:]
            var spAliases: Set<String> = ["sp"]
            for j in startIdx..<idx {
                let l = disasmLines[j]
                let lr = NSRange(l.startIndex..<l.endIndex, in: l)
                if let m = litPoolRegex.firstMatch(in: l, options: [], range: lr),
                   let fr = Range(m.range(at: 1), in: l) {
                    fmtLiteral = String(l[fr])
                }
                if let m = movSpRegex.firstMatch(in: l, options: [], range: lr),
                   let sr = Range(m.range(at: 1), in: l) {
                    spAliases.insert(String(l[sr]))
                }
                if let m = movImmRegex.firstMatch(in: l, options: [], range: lr),
                   let rr = Range(m.range(at: 1), in: l),
                   let ir = Range(m.range(at: 2), in: l) {
                    regImms[String(l[rr])] = String(l[ir])
                }
                if let m = strBaseRegex.firstMatch(in: l, options: [], range: lr),
                   let rr = Range(m.range(at: 1), in: l),
                   let br = Range(m.range(at: 2), in: l),
                   spAliases.contains(String(l[br])) {
                    storedReg = String(l[rr])
                }
            }
            if let fmt = fmtLiteral, fmt.contains("%"), let reg = storedReg, let imm = regImms[reg] {
                recoveredByCallSite["\(callee)\u{0}\(fmt)"] = imm
            }
        }
        guard !recoveredByCallSite.isEmpty else { return }

        for (modKey, blocks) in implementationsByModule {
            implementationsByModule[modKey] = blocks.map { block in
                var out = block
                for (key, imm) in recoveredByCallSite {
                    let parts = key.split(separator: "\u{0}", maxSplits: 1)
                    guard parts.count == 2 else { continue }
                    let callee = String(parts[0])
                    let fmt = String(parts[1])
                    let escapedCallee = NSRegularExpression.escapedPattern(for: callee)
                    let escapedFmt = NSRegularExpression.escapedPattern(for: fmt)
                    if let callRegex = try? NSRegularExpression(
                        pattern: #"\b"# + escapedCallee + #"\(([^;\n]+,\s*\""# + escapedFmt + #"\")\)"#
                    ) {
                        let range = NSRange(out.startIndex..<out.endIndex, in: out)
                        out = callRegex.stringByReplacingMatches(
                            in: out,
                            options: [],
                            range: range,
                            withTemplate: "\(callee)($1, \(imm))"
                        )
                    }
                }
                return out
            }
        }
    }

    /// Pure read-only static disassembly via `/usr/bin/otool -tV` to recover omitted ARM64 Darwin
    /// stack-passed variadic arguments (`str xN, [sp]` / `stp xN, xM, [sp]`) for 4-argument
    /// `__sprintf_chk(buf, flag, slen, "fmt")` calls (e.g. `semver_render`).
    private static func recoverSprintfChkStackVariadicArguments(
        implementationsByModule: inout [String: [String]],
        binaryURL: URL
    ) {
        guard let fourArgCallRegex = try? NSRegularExpression(
            pattern: #"__sprintf_chk\(([^,;\n]+),([^,;\n]+),([^,;\n]+),\s*\"([^\"]*%[^\"]*)\"\)"#
        ) else {
            return
        }
        var hasCandidate = false
        for blocks in implementationsByModule.values {
            for b in blocks where b.contains("__sprintf_chk(") {
                let r = NSRange(b.startIndex..<b.endIndex, in: b)
                if fourArgCallRegex.firstMatch(in: b, options: [], range: r) != nil {
                    hasCandidate = true
                    break
                }
            }
            if hasCandidate { break }
        }
        guard hasCandidate else { return }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/otool")
        proc.arguments = ["-tV", binaryURL.path]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            return
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0, let disasm = String(data: data, encoding: .utf8) else {
            return
        }

        guard let fnLabelRegex = try? NSRegularExpression(pattern: #"^(_[A-Za-z_][A-Za-z0-9_.]*):$"#),
              let movRegRegex = try? NSRegularExpression(pattern: #"\bmov\s+x(\d+),\s*x(\d+)\b"#),
              let litPoolRegex = try? NSRegularExpression(pattern: #"\badd\s+x(\d+),\s*x\d+,\s*#0x[0-9a-fA-F]+\s*;\s*literal pool for:\s*\"([^\"]*)\""#),
              let ldrParamRegex = try? NSRegularExpression(pattern: #"\bldr\s+([wx])(\d+),\s*\[x(\d+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]"#),
              let strSpRegex = try? NSRegularExpression(pattern: #"\bstr\s+[wx](\d+),\s*\[sp\]"#),
              let stpSpRegex = try? NSRegularExpression(pattern: #"\bstp\s+[wx](\d+),\s*[wx](\d+),\s*\[sp\]"#),
              let headerFnRegex = try? NSRegularExpression(pattern: #"/\* Recovered from (_[A-Za-z_][A-Za-z0-9_.]*) @"#),
              let fmtSpecRegex = try? NSRegularExpression(pattern: #"%[0-9.\-+ #*hlLzjt]*([diuoxXfFeEgGaAcsp])"#)
        else {
            return
        }

        // Map function symbol (e.g. "_semver_render") -> list of per-call-site stack args
        var callsByFunction: [String: [[String]]] = [:]
        var currentFn: String?
        var paramAlias: [String: String] = [:]
        var regExpr: [String: String] = [:]
        var pendingSpArgs: [String]?

        for line in disasm.components(separatedBy: "\n") {
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            if let m = fnLabelRegex.firstMatch(in: line, options: [], range: r),
               let nr = Range(m.range(at: 1), in: line) {
                currentFn = String(line[nr])
                paramAlias = ["0": "param_1", "1": "param_2", "2": "param_3", "3": "param_4", "4": "param_5", "5": "param_6"]
                regExpr = [:]
                pendingSpArgs = nil
                continue
            }
            guard let fn = currentFn else { continue }
            if let m = movRegRegex.firstMatch(in: line, options: [], range: r),
               let dr = Range(m.range(at: 1), in: line),
               let sr = Range(m.range(at: 2), in: line) {
                let dst = String(line[dr])
                let src = String(line[sr])
                if let alias = paramAlias[src] {
                    paramAlias[dst] = alias
                } else {
                    paramAlias.removeValue(forKey: dst)
                }
                if let expr = regExpr[src] {
                    regExpr[dst] = expr
                } else {
                    regExpr.removeValue(forKey: dst)
                }
                continue
            }
            if let m = litPoolRegex.firstMatch(in: line, options: [], range: r),
               let dr = Range(m.range(at: 1), in: line),
               let lr = Range(m.range(at: 2), in: line) {
                let dst = String(line[dr])
                let lit = String(line[lr])
                regExpr[dst] = "\"\(lit)\""
                paramAlias.removeValue(forKey: dst)
                continue
            }
            if let m = ldrParamRegex.firstMatch(in: line, options: [], range: r),
               let wr = Range(m.range(at: 1), in: line),
               let dr = Range(m.range(at: 2), in: line),
               let br = Range(m.range(at: 3), in: line) {
                let width = String(line[wr])
                let dst = String(line[dr])
                let base = String(line[br])
                let off = Range(m.range(at: 4), in: line).map { String(line[$0]) } ?? "0"
                if let pName = paramAlias[base] {
                    let addrExpr = off == "0" ? "(uintptr_t)\(pName)" : "((uintptr_t)\(pName) + \(off))"
                    regExpr[dst] = width == "w"
                        ? "(*(int32_t *)\(addrExpr))"
                        : "(*(uintptr_t *)\(addrExpr))"
                } else {
                    regExpr.removeValue(forKey: dst)
                }
                paramAlias.removeValue(forKey: dst)
                continue
            }
            if let m = stpSpRegex.firstMatch(in: line, options: [], range: r),
               let r1 = Range(m.range(at: 1), in: line),
               let r2 = Range(m.range(at: 2), in: line) {
                let reg1 = String(line[r1])
                let reg2 = String(line[r2])
                if let e1 = regExpr[reg1], let e2 = regExpr[reg2] {
                    pendingSpArgs = [e1, e2]
                } else {
                    pendingSpArgs = nil
                }
                continue
            }
            if let m = strSpRegex.firstMatch(in: line, options: [], range: r),
               let r1 = Range(m.range(at: 1), in: line) {
                let reg1 = String(line[r1])
                if let e1 = regExpr[reg1] {
                    pendingSpArgs = [e1]
                } else {
                    pendingSpArgs = nil
                }
                continue
            }
            if line.contains("symbol stub for: ___sprintf_chk") {
                if let args = pendingSpArgs {
                    callsByFunction[fn, default: []].append(args)
                } else {
                    callsByFunction[fn, default: []].append([])
                }
                pendingSpArgs = nil
            }
        }
        guard !callsByFunction.isEmpty else { return }

        for (modKey, blocks) in implementationsByModule {
            implementationsByModule[modKey] = blocks.map { block in
                guard block.contains("__sprintf_chk(") else { return block }
                let hr = NSRange(block.startIndex..<block.endIndex, in: block)
                guard let hm = headerFnRegex.firstMatch(in: block, options: [], range: hr),
                      let fnr = Range(hm.range(at: 1), in: block)
                else {
                    return block
                }
                let fnName = String(block[fnr])
                guard let callSites = callsByFunction[fnName], !callSites.isEmpty else { return block }

                var lines = block.components(separatedBy: "\n")
                var siteIdx = 0
                for idx in 0..<lines.count {
                    guard lines[idx].contains("__sprintf_chk(") else { continue }
                    let lr = NSRange(lines[idx].startIndex..<lines[idx].endIndex, in: lines[idx])
                    if let m = fourArgCallRegex.firstMatch(in: lines[idx], options: [], range: lr),
                       let fullRange = Range(m.range(at: 0), in: lines[idx]),
                       let a1 = Range(m.range(at: 1), in: lines[idx]),
                       let a2 = Range(m.range(at: 2), in: lines[idx]),
                       let a3 = Range(m.range(at: 3), in: lines[idx]),
                       let a4 = Range(m.range(at: 4), in: lines[idx]),
                       siteIdx < callSites.count {
                        let args = callSites[siteIdx]
                        let fmt = String(lines[idx][a4])
                        let fmtRange = NSRange(fmt.startIndex..<fmt.endIndex, in: fmt)
                        let specs = fmtSpecRegex.matches(in: fmt, options: [], range: fmtRange).compactMap { sm -> String? in
                            Range(sm.range(at: 1), in: fmt).map { String(fmt[$0]) }
                        }
                        if !args.isEmpty, args.count == specs.count {
                            let castArgs = zip(args, specs).map { arg, spec -> String in
                                if spec == "s" && !arg.hasPrefix("\"") {
                                    return "(const char *)(\(arg))"
                                }
                                return arg
                            }
                            let replacement = "__sprintf_chk(\(lines[idx][a1]),\(lines[idx][a2]),\(lines[idx][a3]),\"\(fmt)\",\(castArgs.joined(separator: ",")))"
                            var updated = lines[idx]
                            updated.replaceSubrange(fullRange, with: replacement)
                            lines[idx] = updated
                        }
                    }
                    siteIdx += 1
                }
        return lines.joined(separator: "\n")
            }
        }
    }

    private enum OtoolPrintfArgOrigin {
        case addrOfSpOffset(Int)
        case valueAtSpOffset(Int)
        case imm(String)
        case literal(String)
    }

    private struct OtoolPrintfCallSite {
        let frameAlloc: Int
        let fmt: String?
        let args: [OtoolPrintfArgOrigin]
    }

    private static func disassembleTextSection(binaryURL: URL) -> String? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/otool")
        proc.arguments = ["-tV", binaryURL.path]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            return nil
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func parseArm64IntLiteral(_ raw: String) -> Int? {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") {
            return Int(trimmed.dropFirst(2), radix: 16)
        }
        return Int(trimmed)
    }

    private static func findMatchingCallParen(in line: String, openParenIndex: String.Index) -> String.Index? {
        var depth = 0
        var inString = false
        var escaped = false
        var cursor = openParenIndex
        while cursor < line.endIndex {
            let ch = line[cursor]
            if escaped {
                escaped = false
            } else if inString {
                if ch == "\\" { escaped = true }
                else if ch == "\"" { inString = false }
            } else if ch == "\"" {
                inString = true
            } else if ch == "(" {
                depth += 1
            } else if ch == ")" {
                depth -= 1
                if depth == 0 {
                    return cursor
                }
            }
            cursor = line.index(after: cursor)
        }
        return nil
    }

    private static func isCodeOffsetOutsideQuotesAndComments(_ utf16Offset: Int, in line: String) -> Bool {
        var inString = false
        var escaped = false
        var prevChar: Character?
        var pos = 0
        for ch in line {
            if pos >= utf16Offset { break }
            pos += ch.utf16.count
            if inString {
                if escaped {
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inString = false
                }
                prevChar = ch
                continue
            }
            if prevChar == "/" && ch == "/" {
                return false
            }
            if prevChar == "/" && ch == "*" {
                return false
            }
            if ch == "\"" {
                inString = true
            }
            prevChar = ch
        }
        return !inString
    }

    private static func expandPrintfSpecs(
        in formatLiteral: String,
        using fmtSpecRx: NSRegularExpression
    ) -> [(full: String, conv: String)] {
        let fr = NSRange(formatLiteral.startIndex..<formatLiteral.endIndex, in: formatLiteral)
        var specs: [(full: String, conv: String)] = []
        for sm in fmtSpecRx.matches(in: formatLiteral, range: fr) {
            guard let fullR = Range(sm.range(at: 1), in: formatLiteral),
                  let convR = Range(sm.range(at: 2), in: formatLiteral) else { continue }
            let full = String(formatLiteral[fullR])
            let conv = String(formatLiteral[convR])
            guard conv != "%" else { continue }
            for ch in full where ch == "*" {
                specs.append((full: "*", conv: "*"))
            }
            specs.append((full: full, conv: conv))
        }
        return specs
    }

    private static func normalizePrintfFormatString(_ literal: String) -> String {
        var s = literal.trimmingCharacters(in: .whitespaces)
        if s.hasPrefix("\""), s.hasSuffix("\""), s.count >= 2 {
            s = String(s.dropFirst().dropLast())
        }
        s = s.replacingOccurrences(of: "\\\\", with: "\\")
        s = s.replacingOccurrences(of: "\\\"", with: "\"")
        s = s.replacingOccurrences(of: "\\n", with: "\n")
        s = s.replacingOccurrences(of: "\\r", with: "\r")
        s = s.replacingOccurrences(of: "\\t", with: "\t")
        return s
    }

    /// Pure read-only static disassembly parser for `-O0` `printf("...%...", ...)` call sites
    /// where ARM64 Darwin variadic arguments are stored through an SP alias (`mov xR, sp`,
    /// `add xD, sp, #imm`, `ldr [wx]D, [sp, #imm]`, `str/stp [xAlias, #off]`).
    private static func parseOtoolLiteralPrintfSites(disasm: String) -> [String: [OtoolPrintfCallSite]] {
        guard let fnLabelRx = try? NSRegularExpression(pattern: #"^(_[A-Za-z_][A-Za-z0-9_.]*):$"#),
              let stpPreIndexRx = try? NSRegularExpression(pattern: #"\bstp\s+[^,]+,\s*[^,]+,\s*\[sp,\s*#-(0x[0-9a-fA-F]+|\d+)\]!"#),
              let subSpRx = try? NSRegularExpression(pattern: #"\bsub\s+sp,\s*sp,\s*#(0x[0-9a-fA-F]+|\d+)(?:,\s*lsl\s*#(0x[0-9a-fA-F]+|\d+))?"#),
              let addFpRx = try? NSRegularExpression(pattern: #"\badd\s+x29,\s*sp,\s*#(0x[0-9a-fA-F]+|\d+)"#),
              let movSpRx = try? NSRegularExpression(pattern: #"\bmov\s+x(\d+),\s*sp\b"#),
              let addSpRx = try? NSRegularExpression(pattern: #"\badd\s+x(\d+),\s*sp,\s*#(0x[0-9a-fA-F]+|\d+)"#),
              let litPoolRx = try? NSRegularExpression(pattern: #"\badd\s+x(\d+),\s*x\d+,\s*#0x[0-9a-fA-F]+\s*;\s*literal pool for:\s*\"((?:[^\"\\]|\\.)*)\""#),
              let movRegRx = try? NSRegularExpression(pattern: #"\bmov\s+[wx](\d+),\s*[wx](\d+)\b"#),
              let movImmRx = try? NSRegularExpression(pattern: #"\bmov\s+[wx](\d+),\s*#(0x[0-9a-fA-F]+|\d+)"#),
              let movZeroRx = try? NSRegularExpression(pattern: #"\bmov\s+[wx](\d+),\s*[wx]zr\b"#),
              let ldrSpRx = try? NSRegularExpression(pattern: #"\bldr\s+[wx](\d+),\s*\[sp(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]"#),
              let ldurFpRx = try? NSRegularExpression(pattern: #"\bldur\s+[wx](\d+),\s*\[x29,\s*#-(0x[0-9a-fA-F]+|\d+)\]"#),
              let stpRx = try? NSRegularExpression(pattern: #"\bstp\s+[wx](\d+),\s*[wx](\d+),\s*\[(sp|x\d+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]"#),
              let strRx = try? NSRegularExpression(pattern: #"\bstr\s+[wx](\d+),\s*\[(sp|x\d+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]"#),
              let dstRegRx = try? NSRegularExpression(pattern: #"\b(?:ldr|ldur|add|sub|subs|mov|adrp|cset|orr|eor|and|lsl|lsr|asr|mul)\s+[wx](\d+),"#)
        else {
            return [:]
        }

        var result: [String: [OtoolPrintfCallSite]] = [:]
        var currentFn: String?
        var frameAlloc = 0
        var seenCall = false
        var fpOffFromSp: Int?
        var spAliases: Set<String> = []
        var spSlotOrigin: [Int: OtoolPrintfArgOrigin] = [:]
        var regOrigin: [String: OtoolPrintfArgOrigin] = [:]
        var pendingAliasSlots: [Int: OtoolPrintfArgOrigin] = [:]
        var pendingDirectSpSlots: [Int: OtoolPrintfArgOrigin] = [:]

        for line in disasm.components(separatedBy: "\n") {
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            if let m = fnLabelRx.firstMatch(in: line, range: r),
               let nr = Range(m.range(at: 1), in: line) {
                currentFn = String(line[nr])
                frameAlloc = 0
                seenCall = false
                fpOffFromSp = nil
                spAliases = []
                spSlotOrigin = [:]
                regOrigin = [:]
                pendingAliasSlots = [:]
                pendingDirectSpSlots = [:]
                continue
            }
            guard let fn = currentFn else { continue }
            if !seenCall, let m = stpPreIndexRx.firstMatch(in: line, range: r),
               let immR = Range(m.range(at: 1), in: line),
               let imm = parseArm64IntLiteral(String(line[immR])) {
                frameAlloc += imm
                continue
            }
            if !seenCall, let m = subSpRx.firstMatch(in: line, range: r),
               let immR = Range(m.range(at: 1), in: line),
               let imm = parseArm64IntLiteral(String(line[immR])) {
                let shift = Range(m.range(at: 2), in: line).flatMap { parseArm64IntLiteral(String(line[$0])) } ?? 0
                frameAlloc += (imm << shift)
                continue
            }
            if fpOffFromSp == nil, let m = addFpRx.firstMatch(in: line, range: r),
               let immR = Range(m.range(at: 1), in: line) {
                fpOffFromSp = parseArm64IntLiteral(String(line[immR]))
                continue
            }
            if let m = movSpRx.firstMatch(in: line, range: r),
               let dr = Range(m.range(at: 1), in: line) {
                let dst = String(line[dr])
                spAliases.insert("x\(dst)")
                regOrigin.removeValue(forKey: dst)
                pendingDirectSpSlots.removeAll()
                continue
            }
            if let m = addSpRx.firstMatch(in: line, range: r),
               let dr = Range(m.range(at: 1), in: line),
               let ir = Range(m.range(at: 2), in: line),
               let imm = parseArm64IntLiteral(String(line[ir])) {
                let dst = String(line[dr])
                if imm == 0 {
                    spAliases.insert("x\(dst)")
                    regOrigin.removeValue(forKey: dst)
                } else {
                    spAliases.remove("x\(dst)")
                    regOrigin[dst] = .addrOfSpOffset(imm)
                }
                continue
            }
            if let m = litPoolRx.firstMatch(in: line, range: r),
               let dr = Range(m.range(at: 1), in: line),
               let lr = Range(m.range(at: 2), in: line) {
                let dst = String(line[dr])
                spAliases.remove("x\(dst)")
                regOrigin[dst] = .literal("\"\(String(line[lr]))\"")
                continue
            }
            if let m = movRegRx.firstMatch(in: line, range: r),
               let dr = Range(m.range(at: 1), in: line),
               let sr = Range(m.range(at: 2), in: line) {
                let dst = String(line[dr])
                let src = String(line[sr])
                spAliases.remove("x\(dst)")
                regOrigin[dst] = regOrigin[src]
                continue
            }
            if let m = movImmRx.firstMatch(in: line, range: r),
               let dr = Range(m.range(at: 1), in: line),
               let ir = Range(m.range(at: 2), in: line) {
                let dst = String(line[dr])
                spAliases.remove("x\(dst)")
                regOrigin[dst] = .imm(String(line[ir]))
                continue
            }
            if let m = movZeroRx.firstMatch(in: line, range: r),
               let dr = Range(m.range(at: 1), in: line) {
                let dst = String(line[dr])
                spAliases.remove("x\(dst)")
                regOrigin[dst] = .imm("0")
                continue
            }
            if let m = ldrSpRx.firstMatch(in: line, range: r),
               let dr = Range(m.range(at: 1), in: line) {
                let dst = String(line[dr])
                let off = Range(m.range(at: 2), in: line).flatMap { parseArm64IntLiteral(String(line[$0])) } ?? 0
                spAliases.remove("x\(dst)")
                if case .addrOfSpOffset = spSlotOrigin[off] {
                    regOrigin[dst] = spSlotOrigin[off]
                } else {
                    regOrigin[dst] = .valueAtSpOffset(off)
                }
                continue
            }
            if let fpOff = fpOffFromSp,
               let m = ldurFpRx.firstMatch(in: line, range: r),
               let dr = Range(m.range(at: 1), in: line),
               let ir = Range(m.range(at: 2), in: line),
               let negOff = parseArm64IntLiteral(String(line[ir])) {
                let dst = String(line[dr])
                let spOff = fpOff - negOff
                spAliases.remove("x\(dst)")
                if spOff >= 0 {
                    if case .addrOfSpOffset = spSlotOrigin[spOff] {
                        regOrigin[dst] = spSlotOrigin[spOff]
                    } else {
                        regOrigin[dst] = .valueAtSpOffset(spOff)
                    }
                } else {
                    regOrigin.removeValue(forKey: dst)
                }
                continue
            }
            if let m = stpRx.firstMatch(in: line, range: r),
               let r1R = Range(m.range(at: 1), in: line),
               let r2R = Range(m.range(at: 2), in: line),
               let baseR = Range(m.range(at: 3), in: line) {
                let base = String(line[baseR])
                let off = Range(m.range(at: 4), in: line).flatMap { parseArm64IntLiteral(String(line[$0])) } ?? 0
                let o1 = regOrigin[String(line[r1R])]
                let o2 = regOrigin[String(line[r2R])]
                if base == "sp" {
                    if let o1 { spSlotOrigin[off] = o1 } else { spSlotOrigin.removeValue(forKey: off) }
                    if let o2 { spSlotOrigin[off + 8] = o2 } else { spSlotOrigin.removeValue(forKey: off + 8) }
                    if off % 8 == 0, off < 64, let o1, let o2 {
                        pendingDirectSpSlots[off] = o1
                        pendingDirectSpSlots[off + 8] = o2
                    }
                } else if spAliases.contains(base), let o1, let o2 {
                    pendingAliasSlots[off] = o1
                    pendingAliasSlots[off + 8] = o2
                }
                continue
            }
            if let m = strRx.firstMatch(in: line, range: r),
               let r1R = Range(m.range(at: 1), in: line),
               let baseR = Range(m.range(at: 2), in: line) {
                let base = String(line[baseR])
                let off = Range(m.range(at: 3), in: line).flatMap { parseArm64IntLiteral(String(line[$0])) } ?? 0
                let o1 = regOrigin[String(line[r1R])]
                if base == "sp" {
                    if let o1 { spSlotOrigin[off] = o1 } else { spSlotOrigin.removeValue(forKey: off) }
                    if off % 8 == 0, off < 64, let o1 {
                        pendingDirectSpSlots[off] = o1
                    }
                } else if spAliases.contains(base), let o1 {
                    pendingAliasSlots[off] = o1
                }
                continue
            }
            if line.contains("\tbl\t") || line.contains(" bl ") {
                seenCall = true
                if line.contains("symbol stub for: _printf") || line.hasSuffix("bl _printf") {
                    let chosen = !pendingAliasSlots.isEmpty ? pendingAliasSlots : pendingDirectSpSlots
                    var ordered: [OtoolPrintfArgOrigin] = []
                    var off = 0
                    while let argOrigin = chosen[off] {
                        ordered.append(argOrigin)
                        off += 8
                    }
                    let fmtLit: String?
                    if case let .literal(s) = regOrigin["0"] {
                        fmtLit = s
                    } else {
                        fmtLit = nil
                    }
                    result[fn, default: []].append(
                        OtoolPrintfCallSite(frameAlloc: frameAlloc, fmt: fmtLit, args: ordered)
                    )
                }
                pendingAliasSlots.removeAll()
                pendingDirectSpSlots.removeAll()
                for regIdx in 0...17 {
                    let key = String(regIdx)
                    regOrigin.removeValue(forKey: key)
                    spAliases.remove("x\(key)")
                }
                continue
            }
            if let m = dstRegRx.firstMatch(in: line, range: r),
               let dr = Range(m.range(at: 1), in: line) {
                let dst = String(line[dr])
                regOrigin.removeValue(forKey: dst)
                spAliases.remove("x\(dst)")
            }
        }
        return result
    }

    private static func recoverLiteralPrintfVariadicArguments(
        implementationsByModule: inout [String: [String]],
        binaryURL: URL
    ) {
        guard let printfCallRx = try? NSRegularExpression(pattern: #"\bprintf\s*\("#),
              let fmtSpecRx = try? NSRegularExpression(pattern: #"(%[0-9.\-+ #*hlLzjt]*([diuoxXfFeEgGaAcsp%]))"#),
              let headerFnRx = try? NSRegularExpression(pattern: #"/\* Recovered from (_[A-Za-z_][A-Za-z0-9_.]*) @"#),
              let stackVarDeclRx = try? NSRegularExpression(
                  pattern: #"(?:^#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+\(\*\(.+?\)\(unbin_stack_frame\s*\+\s*0x([0-9a-fA-F]+)\)\)|^\s+[A-Za-z_][A-Za-z0-9_\s\*]*\b((?:local|[A-Za-z]+Stack)_([0-9a-fA-F]+))(\s*\[\s*\d+\s*\])?\s*;)"#
              ),
              let scalarAssignRx = try? NSRegularExpression(
                  pattern: #"^\s*((?:bVar|uVar|iVar|lVar)\d+)\s*="#
              )
        else {
            return
        }

        var hasCandidate = false
        for blocks in implementationsByModule.values where !hasCandidate {
            for block in blocks where block.contains("printf(") {
                for line in block.components(separatedBy: "\n") where line.contains("printf(") {
                    let trimmedLine = line.trimmingCharacters(in: .whitespaces)
                    if trimmedLine.hasPrefix("//") || trimmedLine.hasPrefix("/*") || trimmedLine.hasPrefix("*") {
                        continue
                    }
                    let lr = NSRange(line.startIndex..<line.endIndex, in: line)
                    guard let m = printfCallRx.firstMatch(in: line, range: lr),
                          isCodeOffsetOutsideQuotesAndComments(m.range.location, in: line),
                          let openR = Range(m.range, in: line),
                          let closeIdx = findMatchingCallParen(in: line, openParenIndex: line.index(before: openR.upperBound)) else {
                        continue
                    }
                    let argsStr = String(line[openR.upperBound..<closeIdx])
                    let parts = splitTopLevelArguments(argsStr)
                    guard let first = parts.first, first.hasPrefix("\""), first.hasSuffix("\"") else { continue }
                    let specs = expandPrintfSpecs(in: first, using: fmtSpecRx)
                    if !specs.isEmpty && parts.count < 1 + specs.count {
                        hasCandidate = true
                        break
                    }
                }
                if hasCandidate { break }
            }
        }
        guard hasCandidate, let disasm = disassembleTextSection(binaryURL: binaryURL) else { return }
        let sitesByFunction = parseOtoolLiteralPrintfSites(disasm: disasm)
        guard !sitesByFunction.isEmpty else { return }

        for (modKey, blocks) in implementationsByModule {
            implementationsByModule[modKey] = blocks.map { block in
                guard block.contains("printf(") else { return block }
                let hr = NSRange(block.startIndex..<block.endIndex, in: block)
                guard let hm = headerFnRx.firstMatch(in: block, range: hr),
                      let fnR = Range(hm.range(at: 1), in: block) else {
                    return block
                }
                let fnName = String(block[fnR])
                guard let sites = sitesByFunction[fnName], !sites.isEmpty else { return block }

                var lines = block.components(separatedBy: "\n")
                var varByHex: [Int: (name: String, isArray: Bool)] = [:]
                var definedOffsetByName: [String: Int] = [:]
                var maxHex: Int?
                for l in lines {
                    let lr = NSRange(l.startIndex..<l.endIndex, in: l)
                    if let m = stackVarDeclRx.firstMatch(in: l, range: lr) {
                        if let nameR = Range(m.range(at: 1), in: l),
                           let relR = Range(m.range(at: 2), in: l),
                           let relOff = Int(l[relR], radix: 16) {
                            let name = String(l[nameR])
                            let isArr = l.contains("(*)[")
                            definedOffsetByName[name] = relOff
                            if let hexHex = name.split(separator: "_").last, let h = Int(hexHex, radix: 16) {
                                varByHex[h] = (name: name, isArray: isArr)
                                maxHex = max(maxHex ?? h, h + relOff)
                            }
                        } else if let nameR = Range(m.range(at: 3), in: l),
                                  let hexR = Range(m.range(at: 4), in: l),
                                  let h = Int(l[hexR], radix: 16) {
                            let name = String(l[nameR])
                            let isArr = m.range(at: 5).location != NSNotFound
                            varByHex[h] = (name: name, isArray: isArr)
                        }
                    }
                }
                if !definedOffsetByName.isEmpty, let firstDefined = definedOffsetByName.first,
                   let hexPart = firstDefined.key.split(separator: "_").last,
                   let h = Int(hexPart, radix: 16) {
                    maxHex = h + firstDefined.value
                }

                var siteIdx = 0
                var recentScalars: [String] = []
                for idx in 0..<lines.count {
                    let line = lines[idx]
                    let lr = NSRange(line.startIndex..<line.endIndex, in: line)
                    if let sm = scalarAssignRx.firstMatch(in: line, range: lr),
                       let sr = Range(sm.range(at: 1), in: line) {
                        let sName = String(line[sr])
                        recentScalars.removeAll { $0 == sName }
                        recentScalars.append(sName)
                    }
                    let trimmedLine = line.trimmingCharacters(in: .whitespaces)
                    if trimmedLine.hasPrefix("//") || trimmedLine.hasPrefix("/*") || trimmedLine.hasPrefix("*") {
                        continue
                    }
                    guard line.contains("printf("),
                          let m = printfCallRx.firstMatch(in: line, range: lr),
                          isCodeOffsetOutsideQuotesAndComments(m.range.location, in: line),
                          let openR = Range(m.range, in: line),
                          let closeIdx = findMatchingCallParen(in: line, openParenIndex: line.index(before: openR.upperBound)) else {
                        continue
                    }
                    let argsStr = String(line[openR.upperBound..<closeIdx])
                    let parts = splitTopLevelArguments(argsStr)
                    guard let first = parts.first, first.hasPrefix("\""), first.hasSuffix("\"") else {
                        siteIdx += 1
                        continue
                    }
                    let specs = expandPrintfSpecs(in: first, using: fmtSpecRx)
                    let normFirst = normalizePrintfFormatString(first)
                    guard !specs.isEmpty, parts.count < 1 + specs.count, siteIdx < sites.count else {
                        if siteIdx < sites.count {
                            if sites[siteIdx].fmt.map({ normalizePrintfFormatString($0) == normFirst }) ?? true {
                                siteIdx += 1
                            } else if let matchIdx = (siteIdx..<sites.count).first(where: {
                                sites[$0].fmt.map({ normalizePrintfFormatString($0) == normFirst }) ?? false
                            }) {
                                siteIdx = matchIdx + 1
                            }
                        }
                        continue
                    }
                    let resolvedSiteIdx: Int
                    if let siteFmt = sites[siteIdx].fmt, normalizePrintfFormatString(siteFmt) != normFirst {
                        guard let matchIdx = (siteIdx..<sites.count).first(where: {
                            sites[$0].fmt.map({ normalizePrintfFormatString($0) == normFirst }) ?? false
                        }) else {
                            continue
                        }
                        resolvedSiteIdx = matchIdx
                    } else {
                        resolvedSiteIdx = siteIdx
                    }
                    let site = sites[resolvedSiteIdx]
                    siteIdx = resolvedSiteIdx + 1
                    guard site.args.count >= specs.count else { continue }

                    var usedVars = Set(parts.dropFirst())
                    var resolvedArgs: [String] = []
                    var ok = true
                    for (argPos, spec) in specs.enumerated() {
                        if argPos < parts.count - 1 {
                            resolvedArgs.append(parts[argPos + 1])
                            continue
                        }
                        let expr: String?
                        switch site.args[argPos] {
                        case let .imm(v):
                            expr = v
                        case let .literal(s):
                            expr = s
                        case let .addrOfSpOffset(spOff):
                            let ghidraHex = site.frameAlloc - spOff
                            if let v = varByHex[ghidraHex] {
                                expr = v.isArray ? v.name : "&\(v.name)"
                            } else if let maxH = maxHex, ghidraHex <= maxH {
                                expr = "(unbin_stack_frame + 0x\(String(maxH - ghidraHex, radix: 16)))"
                            } else {
                                expr = nil
                            }
                        case let .valueAtSpOffset(spOff):
                            let ghidraHex = site.frameAlloc - spOff
                            if let v = varByHex[ghidraHex] {
                                expr = v.name
                            } else if let candidate = recentScalars.last(where: { !usedVars.contains($0) }) {
                                usedVars.insert(candidate)
                                expr = candidate
                            } else if let maxH = maxHex, ghidraHex <= maxH {
                                expr = "(*(uint64_t *)(unbin_stack_frame + 0x\(String(maxH - ghidraHex, radix: 16))))"
                            } else {
                                expr = nil
                            }
                        }
                        guard let rawExpr = expr else {
                            ok = false
                            break
                        }
                        let castExpr: String
                        switch spec.conv {
                        case "*":
                            castExpr = "(int)(\(rawExpr))"
                        case "s":
                            castExpr = rawExpr.hasPrefix("\"") ? rawExpr : "(const char *)(\(rawExpr))"
                        case "p":
                            castExpr = "(const void *)(\(rawExpr))"
                        case "d", "i", "c":
                            castExpr = spec.full.contains("z") ? "(ssize_t)(\(rawExpr))"
                                : (spec.full.contains("l") ? "(long)(\(rawExpr))" : "(int)(\(rawExpr))")
                        case "u", "x", "X", "o":
                            castExpr = spec.full.contains("z") ? "(size_t)(\(rawExpr))"
                                : (spec.full.contains("l") ? "(unsigned long)(\(rawExpr))" : "(unsigned int)(\(rawExpr))")
                        case "f", "F", "e", "E", "g", "G":
                            castExpr = "(double)(\(rawExpr))"
                        default:
                            castExpr = rawExpr
                        }
                        resolvedArgs.append(castExpr)
                    }
                    guard ok, resolvedArgs.count == specs.count else { continue }
                    let allArgs = [first] + resolvedArgs
                    var updated = line
                    updated.replaceSubrange(openR.upperBound..<closeIdx, with: allArgs.joined(separator: ", "))
                    lines[idx] = updated
                }
                return lines.joined(separator: "\n")
            }
        }
    }

    /// Fallback for `_main` when `recoveredMainDeclaration` is still `void` after pseudocode normalization:
    /// inspects `otool -tV` `_main` for multiple `ret` / stack-check epilogues setting `w0`/`x0`
    /// (e.g. `bl _puts; mov w0, #1` vs `bl _printf; mov w0, #0`) and promotes `unbin_recovered_main`
    /// to `int64_t` with matching `return <imm>;` statements so `src/main.c` preserves the exit code.
    private static func recoverMainVoidReturnFromDisassembly(
        declarations: inout [String],
        implementationsByModule: inout [String: [String]],
        recoveredMainDeclaration: inout String?,
        binaryURL: URL
    ) {
        guard let disasm = disassembleTextSection(binaryURL: binaryURL),
              let fnLabelRx = try? NSRegularExpression(pattern: #"^(_[A-Za-z_][A-Za-z0-9_.]*):$"#),
              let addrLineRx = try? NSRegularExpression(pattern: #"^\s*([0-9a-fA-F]+)\s+"#),
              let blRx = try? NSRegularExpression(pattern: #"\bbl\s+(?:0x[0-9a-fA-F]+\s*;\s*symbol stub for:\s*)?_([A-Za-z_][A-Za-z0-9_.]*)"#),
              let bTargetRx = try? NSRegularExpression(pattern: #"^\s*[0-9a-fA-F]+\s+(b(?:\.(?:eq|ne))?)\s+(0x[0-9a-fA-F]+)\b"#),
              let movW0ImmRx = try? NSRegularExpression(pattern: #"\bmov\s+[wx]0,\s*#(0x[0-9a-fA-F]+|\d+)"#),
              let movW0ZeroRx = try? NSRegularExpression(pattern: #"\bmov\s+[wx]0,\s*[wx]zr\b"#),
              let writeW0Rx = try? NSRegularExpression(pattern: #"\b(?:ldr|ldur|add|sub|subs|mov|adrp|cset|csel|orr|eor|and|lsl|lsr|asr|mul)\s+[wx]0,"#),
              let retRx = try? NSRegularExpression(pattern: #"^\s*[0-9a-fA-F]+\s+ret\b"#)
        else {
            return
        }

        var inMain = false
        var mainLines: [String] = []
        for line in disasm.components(separatedBy: "\n") {
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            if let m = fnLabelRx.firstMatch(in: line, range: r),
               let nr = Range(m.range(at: 1), in: line) {
                let name = String(line[nr])
                if inMain { break }
                if name == "_main" || name == "main" {
                    inMain = true
                }
                continue
            }
            if inMain { mainLines.append(line) }
        }
        guard !mainLines.isEmpty else { return }

        var addressLineIdx: [UInt64: Int] = [:]
        for (idx, line) in mainLines.enumerated() {
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            if let m = addrLineRx.firstMatch(in: line, range: r),
               let ar = Range(m.range(at: 1), in: line),
               let addrVal = UInt64(line[ar], radix: 16) {
                addressLineIdx[addrVal] = idx
            }
        }

        func targetReachesEpilogue(_ targetAddr: UInt64) -> Bool {
            guard let startIdx = addressLineIdx[targetAddr] else { return false }
            let endIdx = min(mainLines.count, startIdx + 24)
            for j in startIdx..<endIdx {
                let l = mainLines[j]
                let lr = NSRange(l.startIndex..<l.endIndex, in: l)
                if retRx.firstMatch(in: l, range: lr) != nil
                    || l.contains("___stack_chk_guard")
                    || l.contains("___stack_chk_fail") {
                    return true
                }
                if blRx.firstMatch(in: l, range: lr) != nil {
                    return false
                }
                if movW0ImmRx.firstMatch(in: l, range: lr) != nil
                    || movW0ZeroRx.firstMatch(in: l, range: lr) != nil
                    || writeW0Rx.firstMatch(in: l, range: lr) != nil {
                    return false
                }
            }
            return false
        }

        var retCount = 0
        var stackCheckCount = 0
        var lastCallee: String?
        var pendingW0: String?
        var pendingCallee: String?
        var distinctReturns = Set<String>()
        var immQueueByCallee: [String: [String]] = [:]

        func commitPending() {
            if let v = pendingW0 {
                distinctReturns.insert(v)
                if let callee = pendingCallee {
                    immQueueByCallee[callee, default: []].append(v)
                }
            }
            pendingW0 = nil
            pendingCallee = nil
        }

        for line in mainLines {
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            if line.contains("___stack_chk_guard") {
                stackCheckCount += 1
            }
            if let m = movW0ImmRx.firstMatch(in: line, range: r),
               let ir = Range(m.range(at: 1), in: line),
               let parsed = parseArm64IntLiteral(String(line[ir])) {
                pendingW0 = String(parsed)
                pendingCallee = lastCallee
                continue
            }
            if movW0ZeroRx.firstMatch(in: line, range: r) != nil {
                pendingW0 = "0"
                pendingCallee = lastCallee
                continue
            }
            if retRx.firstMatch(in: line, range: r) != nil {
                retCount += 1
                commitPending()
                lastCallee = nil
                continue
            }
            if line.contains("___stack_chk_fail") {
                commitPending()
                continue
            }
            if let m = bTargetRx.firstMatch(in: line, range: r),
               let opR = Range(m.range(at: 1), in: line),
               let targetR = Range(m.range(at: 2), in: line),
               let targetAddr = UInt64(String(line[targetR]).dropFirst(2), radix: 16),
               targetReachesEpilogue(targetAddr) {
                commitPending()
                if line[opR] == "b" {
                    lastCallee = nil
                }
                continue
            }
            if let m = blRx.firstMatch(in: line, range: r),
               let cr = Range(m.range(at: 1), in: line) {
                lastCallee = String(line[cr])
                pendingW0 = nil
                pendingCallee = nil
                continue
            }
            if writeW0Rx.firstMatch(in: line, range: r) != nil {
                pendingW0 = nil
                pendingCallee = nil
            }
        }

        let hasNonZero = distinctReturns.contains { $0 != "0" }
        guard hasNonZero, (retCount >= 2 || stackCheckCount >= 2 || distinctReturns.count >= 2) else {
            return
        }

        guard let voidHeaderRx = try? NSRegularExpression(pattern: #"(?m)^(\s*)void(\s+unbin_recovered_main\s*\()"#) else {
            return
        }
        var promotedMain = false
        for (modKey, blocks) in implementationsByModule {
            implementationsByModule[modKey] = blocks.map { block in
                guard block.contains("unbin_recovered_main(") else { return block }
                let br = NSRange(block.startIndex..<block.endIndex, in: block)
                guard voidHeaderRx.firstMatch(in: block, range: br) != nil else { return block }
                promotedMain = true
                var updated = voidHeaderRx.stringByReplacingMatches(in: block, range: br, withTemplate: "$1int64_t$2")
                var lines = updated.components(separatedBy: "\n")
                for idx in 0..<lines.count {
                    let trimmed = lines[idx].trimmingCharacters(in: .whitespaces)
                    guard trimmed == "return;" else { continue }
                    let indent = String(lines[idx].prefix(while: { $0 == " " || $0 == "\t" }))
                    var matchedImm: String?
                    var back = idx - 1
                    while back >= max(0, idx - 12) {
                        let bt = lines[back].trimmingCharacters(in: .whitespaces)
                        if bt == "{" || bt == "}" || bt.hasPrefix("}") || bt.hasPrefix("else") || bt.hasPrefix("return") { break }
                        for callee in immQueueByCallee.keys where bt.contains("\(callee)(") {
                            if var queue = immQueueByCallee[callee], !queue.isEmpty {
                                matchedImm = queue.count > 1 ? queue.removeFirst() : queue[0]
                                immQueueByCallee[callee] = queue
                            }
                            break
                        }
                        if matchedImm != nil { break }
                        back -= 1
                    }
                    lines[idx] = "\(indent)return \(matchedImm ?? "0");"
                }
                updated = lines.joined(separator: "\n")
                return updated
            }
        }
        guard promotedMain else { return }

        declarations = declarations.map { decl in
            guard decl.contains("unbin_recovered_main(") else { return decl }
            let dr = NSRange(decl.startIndex..<decl.endIndex, in: decl)
            return voidHeaderRx.stringByReplacingMatches(in: decl, range: dr, withTemplate: "$1int64_t$2")
        }
        if let mainDecl = recoveredMainDeclaration {
            let dr = NSRange(mainDecl.startIndex..<mainDecl.endIndex, in: mainDecl)
            recoveredMainDeclaration = voidHeaderRx.stringByReplacingMatches(in: mainDecl, range: dr, withTemplate: "$1int64_t$2")
        }
    }

    /// Rewrites raw Mach-O virtual address literals (e.g. `0x100008988` inside `__DATA`/`__bss`)
    /// that fall within an emitted `unbin_mem_*` buffer into `((uintptr_t)(bufName + 0x<off>))`.
    private static func rewriteMappedVirtualAddresses(
        in code: String,
        clusters: [(baseAddr: UInt64, span: Int, bufName: String)],
        machO: MachOImageMetadata? = nil
    ) -> String {
        guard (!clusters.isEmpty || machO != nil), code.contains("0x") else { return code }
        guard let hexRegex = try? NSRegularExpression(pattern: #"\b0x([0-9a-fA-F]{9,16})\b"#) else {
            return code
        }
        let range = NSRange(code.startIndex..<code.endIndex, in: code)
        let matches = hexRegex.matches(in: code, options: [], range: range)
        guard !matches.isEmpty else { return code }

        let cstringSections: [MachOSectionInfo] = machO?.sections.filter {
            $0.segname == "__TEXT" && $0.sectname == "__cstring"
        } ?? []

        var result = code
        for match in matches.reversed() {
            guard match.numberOfRanges >= 2,
                  let fullRange = Range(match.range(at: 0), in: result),
                  let hexRange = Range(match.range(at: 1), in: result),
                  let addr = UInt64(result[hexRange], radix: 16) else { continue }
            if let cluster = clusters.first(where: { addr >= $0.baseAddr && addr < $0.baseAddr + UInt64($0.span) }) {
                let offset = addr - cluster.baseAddr
                result.replaceSubrange(
                    fullRange,
                    with: "((uintptr_t)(\(cluster.bufName) + 0x\(String(offset, radix: 16))))"
                )
                continue
            }
            if let machO,
               let sec = cstringSections.first(where: { addr >= $0.addr && addr < $0.addr + $0.size }),
               let seg = machO.segments.first(where: { addr >= $0.vmaddr && addr < $0.vmaddr + $0.filesize }) {
                let fileOff = machO.sliceOffset + Int(seg.fileoff + (addr - seg.vmaddr))
                let secEndOff = machO.sliceOffset + Int(seg.fileoff + (sec.addr + sec.size - seg.vmaddr))
                let maxEnd = min(machO.data.count, secEndOff)
                if fileOff >= 0 && fileOff < maxEnd {
                    var bytes: [UInt8] = []
                    var pos = fileOff
                    var foundNul = false
                    while pos < maxEnd && bytes.count < 512 {
                        let b = machO.data[pos]
                        if b == 0 {
                            foundNul = true
                            break
                        }
                        bytes.append(b)
                        pos += 1
                    }
                    if foundNul {
                        var escaped = "\""
                        for b in bytes {
                            switch b {
                            case 0x22: escaped += "\\\""
                            case 0x5c: escaped += "\\\\"
                            case 0x0a: escaped += "\\n"
                            case 0x0d: escaped += "\\r"
                            case 0x09: escaped += "\\t"
                            case 0x20...0x7e: escaped.append(Character(UnicodeScalar(b)))
                            default: escaped += String(format: "\\x%02x", b)
                            }
                        }
                        escaped += "\""
                        result.replaceSubrange(fullRange, with: "((uintptr_t)\(escaped))")
                    }
                }
            }
        }
        return result
    }

    /// Locates the balanced `( ... )` span of the function call enclosing or starting at 1-based `column` in `line`.
}
