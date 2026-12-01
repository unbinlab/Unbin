import CryptoKit
import Foundation

struct CrossTargetBridgeConversion: Equatable, Sendable {
    var functions: [CrossTargetCandidateFunction]
    var recoveredCount: Int
    var shimCount: Int
    var coverageSummary: RecoveryCoverageSummary
    var skippedRecords: [SkippedFunctionRecord]
    var unresolvedImports: [String]
}

/// Bridges `GhidraResult` + `FileFacts` into portable C11/C++ `CrossTargetCandidateFunction`
/// bodies and drives native candidate generation + isolated build checks for PE, ELF, and Mach-O.
enum CrossTargetGhidraCandidateBridge {
    private static let ghidraTypeReplacements: [(pattern: String, replacement: String)] = [
        (#"\bundefined8\b"#, "uint64_t"),
        (#"\bundefined4\b"#, "uint32_t"),
        (#"\bundefined2\b"#, "uint16_t"),
        (#"\bundefined1\b"#, "uint8_t"),
        (#"\bundefined\b"#, "uint8_t"),
        (#"\bulonglong\b"#, "uint64_t"),
        (#"\blonglong\b"#, "int64_t"),
        (#"\bulong\b"#, "unsigned long"),
        (#"\buint\b"#, "uint32_t"),
        (#"\bushort\b"#, "uint16_t"),
        (#"\buchar\b"#, "uint8_t"),
        (#"\bschar\b"#, "int8_t"),
        (#"\bbyte\b"#, "uint8_t"),
        (#"\bdword\b"#, "uint32_t"),
        (#"\bqword\b"#, "uint64_t"),
        (#"\bword\b"#, "uint16_t"),
        (#"\bsdword\b"#, "int32_t"),
        (#"\bsqword\b"#, "int64_t"),
        (#"\bsword\b"#, "int16_t"),
        (#"\bfloat4\b"#, "float"),
        (#"\bfloat8\b"#, "double"),
        (#"\bfloat10\b"#, "long double")
    ]

    private static let standardHeaderSymbols: Set<String> = [
        "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsprintf", "vsnprintf",
        "puts", "fputs", "putchar", "fputc", "getchar", "fgetc", "fgets", "fopen", "fclose",
        "fread", "fwrite", "fseek", "ftell", "fflush", "rewind", "feof", "ferror", "clearerr", "perror",
        "malloc", "calloc", "realloc", "free", "abort", "exit", "atexit", "atoi", "atol", "atoll", "atof",
        "strtol", "strtoll", "strtoul", "strtoull", "strtod", "strtof", "qsort", "bsearch", "abs", "labs",
        "getenv", "system", "remove", "rename", "sizeof", "if", "for", "while", "switch", "return",
        "__builtin_expect", "return_value"
    ]

    private static let stdlibUnderscoreAliases: [String] = [
        "_printf", "_puts", "_putchar", "_getchar", "_atoi", "_atol", "_atof",
        "_strtol", "_strtoll", "_strtoul", "_strtoull", "_strtod", "_strtof",
        "_malloc", "_calloc", "_realloc", "_free", "_qsort", "_bsearch",
        "_exit", "_abort", "_abs", "_labs", "_snprintf", "_sprintf", "_fprintf",
        "_fopen", "_fclose", "_fgets", "_fputs", "_fputc", "_fgetc",
        "_fread", "_fwrite", "_fseek", "_ftell", "_fflush", "_rewind"
    ]

    static func buildCandidateFunctions(
        facts: FileFacts,
        analysis: GhidraResult
    ) -> CrossTargetBridgeConversion {
        let isEncrypted = facts.encrypted == true
        let classified = SourceProjectGenerator.classifyFunctions(from: analysis, encrypted: isEncrypted)
        let recoverable = classified.recoverable
        let symbolMap = buildSymbolMap(recoverable: recoverable, skipped: classified.skipped)

        var functions: [CrossTargetCandidateFunction] = []
        var emittedNames = Set<String>()

        for fn in recoverable {
            let key = SwiftDemanglerSupport.cSymbolKey(for: fn)
            let emittedName = symbolMap[key] ?? SwiftDemanglerSupport.cSafeIdentifier(for: key)
            guard emittedNames.insert(emittedName).inserted else { continue }
            let normalized = SourceProjectGenerator.normalizePseudocode(fn.pseudocode, symbolMap: symbolMap)
            let c11Text = replaceGhidraTypesWithC11(normalized)
            let (signature, body) = splitSignatureAndBody(from: c11Text, fallbackName: emittedName)
            let bodyWithPlaceholders = injectUnresolvedDataPlaceholders(in: body)
            let isCpp = (fn.rawMangledName ?? fn.name).hasPrefix("_Z")
                || fn.name.contains("::")
                || (fn.demangledName?.contains("::") == true)
            functions.append(CrossTargetCandidateFunction(
                name: emittedName,
                address: fn.entryAddress,
                signature: signature,
                body: bodyWithPlaceholders,
                isCpp: isCpp
            ))
        }

        let (shims, unresolvedImports) = buildExternalImportShims(
            facts: facts,
            skipped: classified.skipped,
            emittedFunctions: functions,
            emittedNames: &emittedNames,
            symbolMap: symbolMap
        )
        functions.append(contentsOf: shims)

        return CrossTargetBridgeConversion(
            functions: functions,
            recoveredCount: functions.count - shims.count,
            shimCount: shims.count,
            coverageSummary: classified.summary,
            skippedRecords: classified.skippedRecords,
            unresolvedImports: unresolvedImports
        )
    }

    static func stageNativeDelivery(
        id: UnifiedTargetIdentification,
        targetURL: URL,
        contentRoot: URL,
        targetSHA256: String,
        targetBytes: Int64,
        runNonExecutingChecks: Bool,
        ghidraResult: GhidraResult? = nil
    ) throws -> SourceDeliveryManifest {
        if let objcManifest = try ObjCCandidateProjectGenerator.stageIfObjCTarget(
            id: id,
            targetURL: targetURL,
            contentRoot: contentRoot,
            targetSHA256: targetSHA256,
            targetBytes: targetBytes,
            runNonExecutingChecks: runNonExecutingChecks,
            ghidraResult: ghidraResult
        ) {
            return objcManifest
        }
        let effectiveFormat: TargetBinaryFormat = (id.format == .macOSAppBundle) ? .machO : id.format
        let facts = try StaticAnalyzer.inspect(targetURL)
        let host = HostPlatformInfo.current
        let isoNow = ISO8601DateFormatter().string(from: Date())
        let targetName = targetURL.lastPathComponent

        if facts.encrypted == true {
            try writeStaticFactsJSON(facts: facts, to: contentRoot)
            return encryptedManifest(
                targetName: targetName,
                format: effectiveFormat,
                architectures: id.architectures,
                host: host,
                isoNow: isoNow,
                targetSHA256: targetSHA256,
                targetBytes: targetBytes,
                observedFactsCount: facts.symbols.count
            )
        }

        let targetArch = resolveTargetArchitecture(id: id, facts: facts)
        let inventory = HostCrossToolchainInventory.probe()
        let feasibility = CrossTargetBuildFeasibilityEvaluator.evaluate(
            format: effectiveFormat,
            architecture: targetArch,
            inventory: inventory
        )
        let resolvedGhidra = resolveGhidraResultIfAllowed(
            provided: ghidraResult,
            targetURL: targetURL,
            runNonExecutingChecks: runNonExecutingChecks
        )

        var bridgeNote: String
        var candidateFuncs: [CrossTargetCandidateFunction] = []
        var skippedCount = 0
        var skipReasons: [String: Int] = [:]
        var unresolvedDeps = feasibility.missingToolchains
        var recoveredItemCount = 0

        if let analysis = resolvedGhidra.result {
            let bridge = buildCandidateFunctions(facts: facts, analysis: analysis)
            candidateFuncs = bridge.functions
            recoveredItemCount = bridge.recoveredCount
            skippedCount = bridge.skippedRecords.count
            for record in bridge.skippedRecords {
                skipReasons[record.reason.rawValue, default: 0] += 1
            }
            unresolvedDeps.append(contentsOf: bridge.unresolvedImports)
            bridgeNote = "Recovered C/C++ candidate project from Ghidra 12.2 decompilation (\(bridge.recoveredCount) functions, \(bridge.shimCount) external import shims)."
        } else {
            candidateFuncs = staticSymbolSkeletons(from: facts)
            recoveredItemCount = candidateFuncs.count
            bridgeNote = resolvedGhidra.fallbackNote
                ?? "Generated portable C/C++ candidate skeleton from static symbol table; run Ghidra decompilation for full body recovery."
        }

        if candidateFuncs.isEmpty {
            try writeStaticFactsJSON(facts: facts, to: contentRoot)
            return staticNoSymbolsManifest(
                targetName: targetName,
                format: id.format,
                architectures: id.architectures,
                host: host,
                isoNow: isoNow,
                targetSHA256: targetSHA256,
                targetBytes: targetBytes,
                facts: facts,
                inventory: inventory,
                feasibility: feasibility
            )
        }

        let project = try CrossTargetNativeCandidateGenerator.generate(
            projectName: targetURL.deletingPathExtension().lastPathComponent,
            format: effectiveFormat,
            architecture: targetArch,
            functions: candidateFuncs,
            outputDirectory: contentRoot,
            inventory: inventory
        )
        let buildCheck = runNonExecutingChecks
            ? try CrossTargetNativeCandidateGenerator.runIsolatedBuildCheck(project: project)
            : nil
        let buildVerdict = buildCheck?.buildMode ?? "not_run"
        let detectedTools = detectedToolchains(from: inventory, ghidraUsed: resolvedGhidra.result != nil)
        let generatedFiles = [
            project.headerURL.lastPathComponent,
            project.implementationURL.lastPathComponent,
            project.mainURL.lastPathComponent,
            project.cmakeURL.lastPathComponent,
            project.makefileURL.lastPathComponent,
            project.manifestURL.lastPathComponent
        ]
        let isFull = resolvedGhidra.result != nil
            && skippedCount == 0
            && (buildCheck?.crossLinkSucceeded == true)
            && unresolvedDeps.isEmpty
        let deliveryStatus: SourceDeliveryStatus = isFull ? .fullProject : .partialRecovery

        return SourceDeliveryManifest(
            schemaVersion: MultiLanguageSourceZipPackager.schemaVersion,
            generatedAtISO8601: isoNow,
            targetName: targetName,
            targetFormat: id.format.rawValue,
            targetArchitectures: id.architectures.map { $0.rawValue },
            primaryLanguage: project.language == .cpp ? "C++" : "C",
            deliveryStatus: deliveryStatus,
            scope: SourceDeliveryScope(
                sourceFileCount: generatedFiles.count,
                resourceFileCount: 0,
                opaqueAssetCount: 0,
                sourceFiles: generatedFiles,
                resourceFiles: [],
                opaqueAssets: []
            ),
            buildEnvironment: SourceDeliveryBuildEnvironment(
                hostOS: host.os,
                hostArch: host.architecture.rawValue,
                detectedToolchains: detectedTools,
                missingDependencies: feasibility.missingToolchains,
                buildCheckVerdict: buildVerdict
            ),
            recoveryBreakdown: SourceDeliveryRecoveryBreakdown(
                recoveredItemCount: recoveredItemCount,
                skippedItemCount: skippedCount,
                skipReasons: skipReasons,
                isEncryptedTarget: false,
                notes: [bridgeNote]
            ),
            evidenceSummary: SourceDeliveryEvidenceSummary(
                targetSHA256: targetSHA256,
                targetBytes: targetBytes,
                backendID: resolvedGhidra.result != nil ? "unbin.builtin.cross-target-ghidra/1.0" : "unbin.builtin.cross-target-native/1.0",
                observedFactsCount: facts.symbols.count,
                derivedArtifactsCount: generatedFiles.count,
                verifiedClaimsCount: (buildCheck?.objectCompileSucceeded == true) ? 1 : 0,
                unresolvedItemsCount: unresolvedDeps.count
            ),
            unresolvedDependencies: unresolvedDeps,
            boundedBehavioralVerification: feasibility.behavioralVerificationSupport == .unsupported
                ? .unsupportedForTarget
                : .notRunUnauthorized,
            boundedBehavioralNote: "Cross-target native binaries are never executed automatically; behavioral verification requires explicit user authorization on a matching host.",
            originalBinaryIncluded: false,
            files: []
        )
    }

    static func runHeadlessRecoverBuild(
        options: HeadlessRecoverBuildRunner.Options,
        targetID: UnifiedTargetIdentification,
        facts: FileFacts,
        analysis: GhidraResult,
        sha256: String,
        sizeBytes: Int64,
        archSummary: String,
        ghidraElapsedMs: Double
    ) -> HeadlessRecoverBuildReport {
        let projectName = options.binaryURL.deletingPathExtension().lastPathComponent
        let recoveredDir = options.outputDirectory.appendingPathComponent("RecoveredProject", isDirectory: true)
        let targetArch = resolveTargetArchitecture(id: targetID, facts: facts)
        let bridge = buildCandidateFunctions(facts: facts, analysis: analysis)
        var skippedCounts: [String: Int] = [:]
        for record in bridge.skippedRecords {
            skippedCounts[record.reason.rawValue, default: 0] += 1
        }
        let completeness = bridge.coverageSummary.artifactCompleteness.rawValue

        guard !bridge.functions.isEmpty else {
            return HeadlessRecoverBuildReport(
                binaryPath: options.binaryURL.path,
                binarySHA256: sha256,
                binarySizeBytes: sizeBytes,
                architecture: archSummary,
                ghidraOK: true,
                ghidraElapsedMs: ghidraElapsedMs,
                totalFunctions: bridge.coverageSummary.totalDiscoveredFunctions,
                recoveredFunctionCount: 0,
                userFunctionTotal: bridge.coverageSummary.userFunctionTotal,
                userFunctionCoverage: bridge.coverageSummary.userFunctionCoverage,
                skippedByReason: skippedCounts,
                artifactCompleteness: RecoveryArtifactCompleteness.staticInvestigationOnly.rawValue,
                generatedFilesCount: 0,
                buildOK: false,
                buildElapsedMs: 0.0,
                buildStatus: ReconstructionVerificationStatus.researchOnly.rawValue,
                buildMode: "static_only_no_functions",
                repairIterations: 0,
                buildErrorsSummary: "No recoverable functions found in Ghidra output.",
                behavioralExecutionSkipped: true,
                outputDirectory: options.outputDirectory.path,
                error: nil
            )
        }

        let buildStart = Date()
        do {
            let project = try CrossTargetNativeCandidateGenerator.generate(
                projectName: projectName,
                format: targetID.format,
                architecture: targetArch,
                functions: bridge.functions,
                outputDirectory: recoveredDir
            )
            let check = try CrossTargetNativeCandidateGenerator.runIsolatedBuildCheck(project: project)
            let buildMs = Date().timeIntervalSince(buildStart) * 1000.0
            let buildOK = check.syntaxCheckSucceeded && check.objectCompileSucceeded
            let status: ReconstructionVerificationStatus = buildOK ? .partiallyReconstructed : .researchOnly
            let errorSummary = buildOK ? nil : (check.diagnostics.isEmpty ? "Object compilation failed." : String(check.diagnostics.prefix(1200)))
            return HeadlessRecoverBuildReport(
                binaryPath: options.binaryURL.path,
                binarySHA256: sha256,
                binarySizeBytes: sizeBytes,
                architecture: archSummary,
                ghidraOK: true,
                ghidraElapsedMs: ghidraElapsedMs,
                totalFunctions: bridge.coverageSummary.totalDiscoveredFunctions,
                recoveredFunctionCount: bridge.recoveredCount,
                userFunctionTotal: bridge.coverageSummary.userFunctionTotal,
                userFunctionCoverage: bridge.coverageSummary.userFunctionCoverage,
                skippedByReason: skippedCounts,
                artifactCompleteness: completeness,
                generatedFilesCount: 6,
                buildOK: buildOK,
                buildElapsedMs: buildMs,
                buildStatus: status.rawValue,
                buildMode: check.buildMode,
                repairIterations: 0,
                buildErrorsSummary: errorSummary,
                behavioralExecutionSkipped: true,
                outputDirectory: options.outputDirectory.path,
                error: nil
            )
        } catch {
            let buildMs = Date().timeIntervalSince(buildStart) * 1000.0
            return HeadlessRecoverBuildReport(
                binaryPath: options.binaryURL.path,
                binarySHA256: sha256,
                binarySizeBytes: sizeBytes,
                architecture: archSummary,
                ghidraOK: true,
                ghidraElapsedMs: ghidraElapsedMs,
                totalFunctions: bridge.coverageSummary.totalDiscoveredFunctions,
                recoveredFunctionCount: bridge.recoveredCount,
                userFunctionTotal: bridge.coverageSummary.userFunctionTotal,
                userFunctionCoverage: bridge.coverageSummary.userFunctionCoverage,
                skippedByReason: skippedCounts,
                artifactCompleteness: completeness,
                generatedFilesCount: 0,
                buildOK: false,
                buildElapsedMs: buildMs,
                buildStatus: ReconstructionVerificationStatus.researchOnly.rawValue,
                buildMode: "failed",
                repairIterations: 0,
                buildErrorsSummary: error.localizedDescription,
                behavioralExecutionSkipped: true,
                outputDirectory: options.outputDirectory.path,
                error: "Cross-target build verification failed: \(error.localizedDescription)"
            )
        }
    }

    // MARK: - Normalization & Symbol Mapping Helpers

    private static func buildSymbolMap(
        recoverable: [GhidraFunction],
        skipped: [GhidraFunction]
    ) -> [String: String] {
        var symbolMap: [String: String] = [:]
        let hasExplicitMain = recoverable.contains { $0.name == "main" || $0.name == "_main" }
        for fn in recoverable {
            let key = SwiftDemanglerSupport.cSymbolKey(for: fn)
            if (key == "main" || key == "_main") || (key == "entry" && !hasExplicitMain) {
                symbolMap[key] = "unbin_recovered_main"
            } else {
                symbolMap[key] = SwiftDemanglerSupport.cSafeIdentifier(for: key)
            }
        }
        for fn in skipped {
            let key = SwiftDemanglerSupport.cSymbolKey(for: fn)
            if key != "main" && key != "_main" && symbolMap[key] == nil {
                symbolMap[key] = SwiftDemanglerSupport.cSafeIdentifier(for: key)
            }
        }
        for sym in stdlibUnderscoreAliases where symbolMap[sym] == nil {
            symbolMap[sym] = String(sym.dropFirst())
        }
        return symbolMap
    }

    static func replaceGhidraTypesWithC11(_ code: String) -> String {
        var result = code
        for (pattern, replacement) in ghidraTypeReplacements {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(result.startIndex..<result.endIndex, in: result)
                result = regex.stringByReplacingMatches(in: result, range: range, withTemplate: replacement)
            }
        }
        return result
    }

    private static func splitSignatureAndBody(
        from normalizedC11: String,
        fallbackName: String
    ) -> (signature: String, body: String) {
        guard let openBrace = normalizedC11.firstIndex(of: "{"),
              let closeBrace = normalizedC11.lastIndex(of: "}"),
              openBrace < closeBrace else {
            return ("int32_t \(fallbackName)(void)", "/* Unable to parse Ghidra function body */\nreturn 0;")
        }

        let lineCommentPrefix = String(repeating: "/", count: 2)
        let rawHeader = String(normalizedC11[..<openBrace])
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix(lineCommentPrefix) && !$0.hasPrefix("/*") }
            .joined(separator: " ")
            .replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)

        let signature = normalizeC11Signature(rawHeader, fallbackName: fallbackName)
        let rawBody = String(normalizedC11[normalizedC11.index(after: openBrace)..<closeBrace])
            .trimmingCharacters(in: .newlines)
        let body = rawBody.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? "return;"
            : rawBody
        return (signature, body)
    }

    private static func normalizeC11Signature(_ header: String, fallbackName: String) -> String {
        guard let openParen = header.firstIndex(of: "("),
              let closeParen = header.lastIndex(of: ")"),
              openParen < closeParen else {
            return "int32_t \(fallbackName)(void)"
        }
        let prefix = String(header[..<openParen]).trimmingCharacters(in: .whitespaces)
        let rawParams = String(header[header.index(after: openParen)..<closeParen])
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let params: String
        if rawParams.isEmpty {
            params = "void"
        } else if rawParams == "void" {
            params = "void"
        } else {
            let parts = SourceProjectGenerator.splitTopLevelArguments(rawParams)
            let namedParts = parts.enumerated().map { idx, part -> String in
                let trimmed = part.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed == "..." || trimmed == "void" { return trimmed }
                if trimmed.range(of: #"[A-Za-z_][A-Za-z0-9_]*$"#, options: .regularExpression) == nil
                    || trimmed.hasSuffix("*") {
                    return "\(trimmed) arg\(idx)"
                }
                let tokens = trimmed.split(whereSeparator: \.isWhitespace).map(String.init)
                if tokens.count == 1 && !trimmed.contains("*") {
                    return "\(trimmed) arg\(idx)"
                }
                return trimmed
            }
            params = namedParts.joined(separator: ", ")
        }
        return "\(prefix)(\(params))"
    }

    private static func injectUnresolvedDataPlaceholders(in body: String) -> String {
        let pattern = #"\b((?:DAT|PTR|s)_[A-Za-z0-9_]+)\b"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return body }
        let matches = regex.matches(in: body, range: NSRange(body.startIndex..<body.endIndex, in: body))
        var seen = Set<String>()
        var placeholders: [String] = []
        for match in matches {
            guard let r = Range(match.range(at: 1), in: body) else { continue }
            let ident = String(body[r])
            if seen.insert(ident).inserted {
                placeholders.append("    uintptr_t \(ident) = 0; /* unresolved target symbol placeholder */")
            }
        }
        guard !placeholders.isEmpty else { return body }
        return placeholders.joined(separator: "\n") + "\n" + body
    }

    private static func buildExternalImportShims(
        facts: FileFacts,
        skipped: [GhidraFunction],
        emittedFunctions: [CrossTargetCandidateFunction],
        emittedNames: inout Set<String>,
        symbolMap: [String: String]
    ) -> (shims: [CrossTargetCandidateFunction], unresolvedImports: [String]) {
        let callRegex = try? NSRegularExpression(pattern: #"\b([A-Za-z_][A-Za-z0-9_]*)\s*\("#)
        var calledArgsByName: [String: [String]] = [:]
        var callOrder: [String] = []
        for fn in emittedFunctions {
            guard let callRegex else { break }
            let matches = callRegex.matches(in: fn.body, range: NSRange(fn.body.startIndex..<fn.body.endIndex, in: fn.body))
            for m in matches {
                guard let r = Range(m.range(at: 1), in: fn.body),
                      let fullR = Range(m.range, in: fn.body) else { continue }
                let name = String(fn.body[r])
                guard !emittedNames.contains(name), !standardHeaderSymbols.contains(name) else { continue }
                if calledArgsByName[name] == nil {
                    let openParen = fn.body.index(before: fullR.upperBound)
                    calledArgsByName[name] = extractCallArguments(in: fn.body, openParenIndex: openParen)
                    callOrder.append(name)
                }
            }
        }

        let skippedByMappedName: [String: GhidraFunction] = Dictionary(
            skipped.compactMap { fn in
                let key = SwiftDemanglerSupport.cSymbolKey(for: fn)
                let mapped = symbolMap[key] ?? SwiftDemanglerSupport.cSafeIdentifier(for: key)
                return (mapped, fn)
            },
            uniquingKeysWith: { first, _ in first }
        )

        var shims: [CrossTargetCandidateFunction] = []
        var unresolved: [String] = []

        for name in callOrder {
            guard emittedNames.insert(name).inserted else { continue }
            let address = skippedByMappedName[name]?.entryAddress ?? "external"
            let args = calledArgsByName[name] ?? []
            let paramList = buildShimParameterList(from: args)
            let unusedSilence = args.indices.map { "(void)arg\($0);" }.joined(separator: " ")
            let body = unusedSilence.isEmpty
                ? "/* Unresolved external import shim (target import; non-functional on host) */\nreturn 0;"
                : "/* Unresolved external import shim (target import; non-functional on host) */\n\(unusedSilence)\nreturn 0;"
            unresolved.append("external_import:\(name)")
            shims.append(CrossTargetCandidateFunction(
                name: name,
                address: address,
                signature: "uintptr_t \(name)(\(paramList))",
                body: body,
                isCpp: false
            ))
        }

        for rawSym in facts.symbols where rawSym.hasPrefix("import:") || rawSym.contains("!") {
            unresolved.append(rawSym)
        }
        return (shims, unresolved)
    }

    private static func extractCallArguments(in text: String, openParenIndex: String.Index) -> [String] {
        var depth = 0
        var inString = false
        var escaped = false
        var cursor = openParenIndex
        let startArgs = text.index(after: openParenIndex)
        while cursor < text.endIndex {
            let ch = text[cursor]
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
                    let raw = String(text[startArgs..<cursor]).trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !raw.isEmpty else { return [] }
                    return SourceProjectGenerator.splitTopLevelArguments(raw)
                }
            }
            cursor = text.index(after: cursor)
        }
        return []
    }

    private static func buildShimParameterList(from args: [String]) -> String {
        guard !args.isEmpty else { return "void" }
        return args.enumerated().map { idx, rawArg in
            let trimmed = rawArg.trimmingCharacters(in: .whitespacesAndNewlines)
            let isPointerLike = trimmed.hasPrefix("\"")
                || trimmed.hasPrefix("&")
                || trimmed.contains("void *")
                || trimmed.contains("char *")
                || trimmed.hasPrefix("PTR_")
                || trimmed.hasPrefix("s_")
            return isPointerLike ? "const void *arg\(idx)" : "uintptr_t arg\(idx)"
        }.joined(separator: ", ")
    }

    // MARK: - Delivery Helpers

    private static func resolveGhidraResultIfAllowed(
        provided: GhidraResult?,
        targetURL: URL,
        runNonExecutingChecks: Bool
    ) -> (result: GhidraResult?, fallbackNote: String?) {
        if let provided { return (provided, nil) }
        guard runNonExecutingChecks, GhidraAdapter.configuration() != nil else {
            return (nil, nil)
        }
        let tempGhidraDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-cross-ghidra-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempGhidraDir) }
        do {
            let result = try GhidraAdapter.analyze(targetURL, outputDirectory: tempGhidraDir)
            return (result, nil)
        } catch {
            return (nil, "Ghidra decompilation fallback to static symbols: \(error.localizedDescription)")
        }
    }

    private static func resolveTargetArchitecture(
        id: UnifiedTargetIdentification,
        facts: FileFacts
    ) -> TargetArchitecture {
        if let first = id.architectures.first, first != .unknown { return first }
        if let rawArch = facts.architectures.first { return TargetArchitecture.parse(rawArch) }
        return .unknown
    }

    private static func staticSymbolSkeletons(from facts: FileFacts) -> [CrossTargetCandidateFunction] {
        facts.symbols.prefix(16).enumerated().map { idx, sym in
            let clean = sym.replacingOccurrences(of: "[^A-Za-z0-9_]", with: "_", options: .regularExpression)
            let name = clean.isEmpty ? "sub_\(idx)" : (clean.first?.isNumber == true ? "fn_\(clean)" : clean)
            return CrossTargetCandidateFunction(
                name: name,
                address: "0x\(String(idx * 0x10, radix: 16))",
                signature: "int \(name)(void)",
                body: "return 0; /* static symbol skeleton — Ghidra decompilation required for body */",
                isCpp: sym.hasPrefix("_Z") || sym.contains("::")
            )
        }
    }

    private static func detectedToolchains(
        from inventory: HostCrossToolchainInventory,
        ghidraUsed: Bool
    ) -> [String] {
        var tools: [String] = []
        if ghidraUsed { tools.append("ghidra-12.2") }
        if inventory.hasClang { tools.append("clang") }
        if inventory.hasClangPP { tools.append("clang++") }
        if inventory.hasCMake { tools.append("cmake") }
        if inventory.hasZig { tools.append("zig") }
        return tools
    }

    private static func writeStaticFactsJSON(facts: FileFacts, to dir: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(facts).write(to: dir.appendingPathComponent("static-facts.json"), options: .atomic)
    }

    private static func encryptedManifest(
        targetName: String,
        format: TargetBinaryFormat,
        architectures: [TargetArchitecture],
        host: HostPlatformInfo,
        isoNow: String,
        targetSHA256: String,
        targetBytes: Int64,
        observedFactsCount: Int
    ) -> SourceDeliveryManifest {
        SourceDeliveryManifest(
            schemaVersion: MultiLanguageSourceZipPackager.schemaVersion,
            generatedAtISO8601: isoNow,
            targetName: targetName,
            targetFormat: format.rawValue,
            targetArchitectures: architectures.map { $0.rawValue },
            primaryLanguage: "None (Static Only)",
            deliveryStatus: .staticInvestigationOnly,
            scope: SourceDeliveryScope(
                sourceFileCount: 0,
                resourceFileCount: 0,
                opaqueAssetCount: 1,
                sourceFiles: [],
                resourceFiles: [],
                opaqueAssets: ["encrypted_image:\(targetName)"]
            ),
            buildEnvironment: SourceDeliveryBuildEnvironment(
                hostOS: host.os,
                hostArch: host.architecture.rawValue,
                detectedToolchains: [],
                missingDependencies: [],
                buildCheckVerdict: "skipped_encrypted_target"
            ),
            recoveryBreakdown: SourceDeliveryRecoveryBreakdown(
                recoveredItemCount: 0,
                skippedItemCount: 1,
                skipReasons: [FunctionSkipReason.encryptedUnreadable.rawValue: 1],
                isEncryptedTarget: true,
                notes: ["Target binary is encrypted (cryptid != 0). Unbin does not decrypt protected binaries; delivery is restricted to static investigation metadata."]
            ),
            evidenceSummary: SourceDeliveryEvidenceSummary(
                targetSHA256: targetSHA256,
                targetBytes: targetBytes,
                backendID: "unbin.builtin.static-analyzer/1.0",
                observedFactsCount: observedFactsCount,
                derivedArtifactsCount: 0,
                verifiedClaimsCount: 0,
                unresolvedItemsCount: 1
            ),
            unresolvedDependencies: ["encrypted_binary_not_decrypted"],
            boundedBehavioralVerification: .unsupportedForTarget,
            boundedBehavioralNote: "Encrypted targets are never executed or marked Build Verified.",
            originalBinaryIncluded: false,
            files: []
        )
    }

    private static func staticNoSymbolsManifest(
        targetName: String,
        format: TargetBinaryFormat,
        architectures: [TargetArchitecture],
        host: HostPlatformInfo,
        isoNow: String,
        targetSHA256: String,
        targetBytes: Int64,
        facts: FileFacts,
        inventory: HostCrossToolchainInventory,
        feasibility: CrossTargetFeasibilityReport
    ) -> SourceDeliveryManifest {
        SourceDeliveryManifest(
            schemaVersion: MultiLanguageSourceZipPackager.schemaVersion,
            generatedAtISO8601: isoNow,
            targetName: targetName,
            targetFormat: format.rawValue,
            targetArchitectures: architectures.map { $0.rawValue },
            primaryLanguage: "None (Static Only)",
            deliveryStatus: .staticInvestigationOnly,
            scope: SourceDeliveryScope(
                sourceFileCount: 0,
                resourceFileCount: 0,
                opaqueAssetCount: 0,
                sourceFiles: [],
                resourceFiles: [],
                opaqueAssets: []
            ),
            buildEnvironment: SourceDeliveryBuildEnvironment(
                hostOS: host.os,
                hostArch: host.architecture.rawValue,
                detectedToolchains: detectedToolchains(from: inventory, ghidraUsed: false),
                missingDependencies: feasibility.missingToolchains,
                buildCheckVerdict: "static_only_no_symbols"
            ),
            recoveryBreakdown: SourceDeliveryRecoveryBreakdown(
                recoveredItemCount: 0,
                skippedItemCount: 0,
                skipReasons: [:],
                isEncryptedTarget: false,
                notes: ["No static symbols recovered without Ghidra decompilation; exported static investigation metadata only."]
            ),
            evidenceSummary: SourceDeliveryEvidenceSummary(
                targetSHA256: targetSHA256,
                targetBytes: targetBytes,
                backendID: "unbin.builtin.static-analyzer/1.0",
                observedFactsCount: facts.symbols.count,
                derivedArtifactsCount: 0,
                verifiedClaimsCount: 0,
                unresolvedItemsCount: feasibility.missingToolchains.count
            ),
            unresolvedDependencies: feasibility.missingToolchains,
            boundedBehavioralVerification: .notRunUnauthorized,
            boundedBehavioralNote: "Native target execution is disabled unless explicitly authorized.",
            originalBinaryIncluded: false,
            files: []
        )
    }
}
