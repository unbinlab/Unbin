import Foundation
import CryptoKit

// MARK: - Electron ASAR / JS / TS Module Analysis & Candidate Export (Task 220)

enum ElectronModuleRole: String, Codable, Equatable, Sendable {
    case mainEntry = "main_entry"
    case preload = "preload"
    case rendererScript = "renderer_script"
    case jsModule = "js_module"
    case typescriptSource = "typescript_source"
    case sourceMap = "source_map"
    case configManifest = "config_manifest"
    case resourceAsset = "resource_asset"
    case nativeAddon = "native_addon"
    case v8BytecodeOrOpaque = "v8_bytecode_or_opaque"
}

struct ElectronModuleEntry: Codable, Equatable, Sendable {
    var relativePath: String
    var role: ElectronModuleRole
    var bytes: Int
    var sha256: String?
    var unpacked: Bool
    var imports: [String]
    var localImports: [String]
    var externalImports: [String]
    var exports: [String]
    var sourceMappingURL: String?
    var isMinifiedHeuristic: Bool
}

struct ElectronSourceMapRecoveryRecord: Codable, Equatable, Sendable {
    var mapRelativePath: String
    var originalSourceEntry: String
    var recoveredRelativePath: String?
    var bytes: Int
    var sha256: String?
    var status: String // "recovered", "rejected_unsafe_path", "missing_sources_content", "invalid_json"
}

struct ElectronModuleAnalysisReport: Codable, Equatable, Sendable {
    var targetName: String
    var targetSHA256: String
    var packageReport: ElectronPackageReport
    var modules: [ElectronModuleEntry]
    var sourceMapRecoveries: [ElectronSourceMapRecoveryRecord]
    var nativeAddons: [String]
    var opaqueBytecodeFiles: [String]
    var warnings: [String]
    var supportBoundaries: [String]
}

struct ElectronSyntaxValidationFailure: Codable, Equatable, Sendable {
    var relativePath: String
    var exitStatus: Int32
    var errorSummary: String
}

struct ElectronSyntaxValidationReport: Codable, Equatable, Sendable {
    var toolName: String
    var toolPath: String?
    var syntaxCheckSupported: Bool
    var targetExecuted: Bool
    var checkedFiles: [String]
    var passedFiles: [String]
    var failedFiles: [ElectronSyntaxValidationFailure]
    var skippedFiles: [String]
    var notes: [String]
}

enum ElectronCandidateCompleteness: String, Codable, Equatable, Sendable {
    case fullSourceWithMaps = "full_source_with_maps"
    case extractedJSWithoutMaps = "extracted_js_without_maps"
    case partialWithOpaqueAssets = "partial_with_opaque_assets"
}

struct ElectronCandidateExportReport: Codable, Equatable, Sendable {
    var targetName: String
    var targetSHA256: String
    var outputDirectory: String
    var completeness: ElectronCandidateCompleteness
    var exportedSourceFiles: [String]
    var recoveredSourceMapFiles: [String]
    var exportedResourceFiles: [String]
    var skippedFiles: [String]
    var unsafePathRejections: [String]
    var manifestFiles: [String]
    var moduleAnalysis: ElectronModuleAnalysisReport
    var syntaxValidation: ElectronSyntaxValidationReport?
    var supportBoundaries: [String]
}

struct ElectronModuleCandidateExporter {
    static let maxExportFileBytes: Int = 8 * 1_024 * 1_024
    static let maxSourceScanBytes: Int = 1 * 1_024 * 1_024

    static func analyzeModules(at asarURL: URL) throws -> ElectronModuleAnalysisReport {
        let packageReport = try ElectronASARAnalyzer.inspectASAR(at: asarURL)
        let (data, sha256, payloadBaseOffset, entries) = try ElectronASARAnalyzer.readEntries(at: asarURL)

        var modules: [ElectronModuleEntry] = []
        var sourceMapRecoveries: [ElectronSourceMapRecoveryRecord] = []
        var nativeAddons: [String] = []
        var opaqueBytecodeFiles: [String] = []
        var warnings = packageReport.warnings

        let normalizedMain = normalizeRelativeEntry(packageReport.mainEntry)

        for entry in entries {
            let role = classifyRole(relativePath: entry.relativePath, mainEntry: normalizedMain)
            if role == .nativeAddon {
                nativeAddons.append(entry.relativePath)
            } else if role == .v8BytecodeOrOpaque {
                opaqueBytecodeFiles.append(entry.relativePath)
            }

            if entry.unpacked {
                modules.append(ElectronModuleEntry(
                    relativePath: entry.relativePath,
                    role: role,
                    bytes: entry.size,
                    sha256: nil,
                    unpacked: true,
                    imports: [],
                    localImports: [],
                    externalImports: [],
                    exports: [],
                    sourceMappingURL: nil,
                    isMinifiedHeuristic: false
                ))
                continue
            }

            guard let relOffset = entry.offset else { continue }
            let absOffset = payloadBaseOffset + relOffset
            guard absOffset >= payloadBaseOffset,
                  entry.size >= 0,
                  absOffset <= data.count,
                  entry.size <= data.count - absOffset else {
                throw ElectronASARError.boundsExceeded("条目 \(entry.relativePath) 偏移越界")
            }

            let slice = data.subdata(in: absOffset..<(absOffset + entry.size))
            let fileHash = sha256Hex(slice)

            var imports: [String] = []
            var localImports: [String] = []
            var externalImports: [String] = []
            var exports: [String] = []
            var sourceMappingURL: String?
            var isMinified = false

            if isScriptRole(role), entry.size <= maxSourceScanBytes, let text = String(data: slice, encoding: .utf8) {
                let parsed = parseScriptMetadata(text)
                imports = parsed.imports
                localImports = parsed.localImports
                externalImports = parsed.externalImports
                exports = parsed.exports
                sourceMappingURL = parsed.sourceMappingURL
                isMinified = parsed.isMinified
            } else if role == .sourceMap, entry.size <= maxSourceScanBytes {
                let recovered = inspectSourceMap(slice, mapRelativePath: entry.relativePath)
                sourceMapRecoveries.append(contentsOf: recovered)
            }

            modules.append(ElectronModuleEntry(
                relativePath: entry.relativePath,
                role: role,
                bytes: entry.size,
                sha256: fileHash,
                unpacked: false,
                imports: imports,
                localImports: localImports,
                externalImports: externalImports,
                exports: exports,
                sourceMappingURL: sourceMappingURL,
                isMinifiedHeuristic: isMinified
            ))
        }

        if !nativeAddons.isEmpty {
            warnings.append("检测到 \(nativeAddons.count) 个原生 .node 扩展模块，需通过原生 Mach-O/ELF/PE 后端单独分析。")
        }
        if !opaqueBytecodeFiles.isEmpty {
            warnings.append("检测到 \(opaqueBytecodeFiles.count) 个 V8/Bytenode 字节码或不可直接还原文件，不支持直接反编译为 JS 源码。")
        }

        return ElectronModuleAnalysisReport(
            targetName: asarURL.lastPathComponent,
            targetSHA256: sha256,
            packageReport: packageReport,
            modules: modules,
            sourceMapRecoveries: sourceMapRecoveries,
            nativeAddons: nativeAddons.sorted(),
            opaqueBytecodeFiles: opaqueBytecodeFiles.sorted(),
            warnings: warnings,
            supportBoundaries: defaultExportSupportBoundaries()
        )
    }

    static func exportCandidate(
        from asarURL: URL,
        to outputDirectory: URL,
        runSyntaxCheck: Bool = true
    ) throws -> ElectronCandidateExportReport {
        let analysis = try analyzeModules(at: asarURL)
        let (data, sha256, payloadBaseOffset, entries) = try ElectronASARAnalyzer.readEntries(at: asarURL)

        let fm = FileManager.default
        let recoveredSrcDir = outputDirectory.appendingPathComponent("recovered-src", isDirectory: true)
        let sourceMapSourcesDir = recoveredSrcDir.appendingPathComponent("sourcemap-sources", isDirectory: true)
        let resourcesDir = outputDirectory.appendingPathComponent("resources", isDirectory: true)
        let manifestDir = outputDirectory.appendingPathComponent("manifest", isDirectory: true)

        try fm.createDirectory(at: recoveredSrcDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: resourcesDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: manifestDir, withIntermediateDirectories: true)

        var exportedSourceFiles: [String] = []
        var recoveredSourceMapFiles: [String] = []
        var exportedResourceFiles: [String] = []
        var skippedFiles: [String] = []
        var unsafePathRejections: [String] = []

        let normalizedMain = normalizeRelativeEntry(analysis.packageReport.mainEntry)

        for entry in entries {
            if entry.unpacked {
                skippedFiles.append("\(entry.relativePath) (unpacked external file)")
                continue
            }
            guard let relOffset = entry.offset else {
                skippedFiles.append("\(entry.relativePath) (missing offset)")
                continue
            }
            guard entry.size <= maxExportFileBytes else {
                skippedFiles.append("\(entry.relativePath) (exceeds \(maxExportFileBytes) byte export cap)")
                continue
            }
            let absOffset = payloadBaseOffset + relOffset
            guard absOffset >= payloadBaseOffset,
                  absOffset <= data.count,
                  entry.size <= data.count - absOffset else {
                throw ElectronASARError.boundsExceeded("导出条目 \(entry.relativePath) 越界")
            }

            let slice = data.subdata(in: absOffset..<(absOffset + entry.size))
            let role = classifyRole(relativePath: entry.relativePath, mainEntry: normalizedMain)

            switch role {
            case .nativeAddon, .v8BytecodeOrOpaque:
                skippedFiles.append("\(entry.relativePath) (\(role.rawValue))")
            case .sourceMap:
                // Save the raw .map alongside recovered-src and also extract safe sourcesContent
                if let safeDest = safeSubpathURL(base: recoveredSrcDir, relativePath: entry.relativePath) {
                    try fm.createDirectory(at: safeDest.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try slice.write(to: safeDest)
                    exportedSourceFiles.append("recovered-src/\(entry.relativePath)")
                }
                let extracted = try extractSourceMapContents(
                    slice,
                    mapRelativePath: entry.relativePath,
                    into: sourceMapSourcesDir
                )
                recoveredSourceMapFiles.append(contentsOf: extracted.recovered)
                unsafePathRejections.append(contentsOf: extracted.rejected)
            case .mainEntry, .preload, .rendererScript, .jsModule, .typescriptSource:
                if let safeDest = safeSubpathURL(base: recoveredSrcDir, relativePath: entry.relativePath) {
                    try fm.createDirectory(at: safeDest.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try slice.write(to: safeDest)
                    exportedSourceFiles.append("recovered-src/\(entry.relativePath)")
                } else {
                    unsafePathRejections.append(entry.relativePath)
                }
            case .configManifest:
                if entry.relativePath.lowercased() == "package.json" {
                    let pkgDest = manifestDir.appendingPathComponent("package.json")
                    try slice.write(to: pkgDest)
                }
                if let safeDest = safeSubpathURL(base: recoveredSrcDir, relativePath: entry.relativePath) {
                    try fm.createDirectory(at: safeDest.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try slice.write(to: safeDest)
                    exportedSourceFiles.append("recovered-src/\(entry.relativePath)")
                }
            case .resourceAsset:
                if let safeDest = safeSubpathURL(base: resourcesDir, relativePath: entry.relativePath) {
                    try fm.createDirectory(at: safeDest.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try slice.write(to: safeDest)
                    exportedResourceFiles.append("resources/\(entry.relativePath)")
                } else {
                    unsafePathRejections.append(entry.relativePath)
                }
            }
        }

        let syntaxValidation: ElectronSyntaxValidationReport? = runSyntaxCheck
            ? validateExportedJavaScript(in: recoveredSrcDir)
            : nil

        let completeness: ElectronCandidateCompleteness
        if !analysis.nativeAddons.isEmpty || !analysis.opaqueBytecodeFiles.isEmpty || !skippedFiles.isEmpty {
            completeness = .partialWithOpaqueAssets
        } else if !recoveredSourceMapFiles.isEmpty {
            completeness = .fullSourceWithMaps
        } else {
            completeness = .extractedJSWithoutMaps
        }

        var manifestFiles: [String] = []
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]

        let moduleGraphURL = manifestDir.appendingPathComponent("module-graph.json")
        try encoder.encode(analysis).write(to: moduleGraphURL)
        manifestFiles.append("manifest/module-graph.json")

        if fm.fileExists(atPath: manifestDir.appendingPathComponent("package.json").path) {
            manifestFiles.append("manifest/package.json")
        }

        let readmeURL = outputDirectory.appendingPathComponent("README.md")
        let readmeText = buildReadme(
            analysis: analysis,
            completeness: completeness,
            exportedSourceCount: exportedSourceFiles.count,
            recoveredSourceMapCount: recoveredSourceMapFiles.count,
            exportedResourceCount: exportedResourceFiles.count,
            skippedCount: skippedFiles.count,
            syntaxValidation: syntaxValidation
        )
        try Data(readmeText.utf8).write(to: readmeURL)
        manifestFiles.append("README.md")

        let exportReport = ElectronCandidateExportReport(
            targetName: asarURL.lastPathComponent,
            targetSHA256: sha256,
            outputDirectory: outputDirectory.path,
            completeness: completeness,
            exportedSourceFiles: exportedSourceFiles.sorted(),
            recoveredSourceMapFiles: recoveredSourceMapFiles.sorted(),
            exportedResourceFiles: exportedResourceFiles.sorted(),
            skippedFiles: skippedFiles.sorted(),
            unsafePathRejections: unsafePathRejections.sorted(),
            manifestFiles: (manifestFiles + ["manifest/export-report.json"]).sorted(),
            moduleAnalysis: analysis,
            syntaxValidation: syntaxValidation,
            supportBoundaries: defaultExportSupportBoundaries()
        )

        let exportReportURL = manifestDir.appendingPathComponent("export-report.json")
        try encoder.encode(exportReport).write(to: exportReportURL)

        return exportReport
    }

    /// Runs non-executing `node --check <file>` on exported JS/CJS/MJS files.
    /// Never executes target JavaScript and never installs npm dependencies.
    static func validateExportedJavaScript(in sourceDirectory: URL) -> ElectronSyntaxValidationReport {
        let nodePath = resolveNodeBinary()
        var checked: [String] = []
        var passed: [String] = []
        var failed: [ElectronSyntaxValidationFailure] = []
        var skipped: [String] = []
        var notes: [String] = []

        guard let enumerator = FileManager.default.enumerator(
            at: sourceDirectory,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        ) else {
            return ElectronSyntaxValidationReport(
                toolName: "node --check",
                toolPath: nodePath,
                syntaxCheckSupported: nodePath != nil,
                targetExecuted: false,
                checkedFiles: [],
                passedFiles: [],
                failedFiles: [],
                skippedFiles: [],
                notes: ["Unable to enumerate exported source directory."]
            )
        }

        let resolvedBase = sourceDirectory.resolvingSymlinksInPath().path
        let basePrefix = resolvedBase.hasSuffix("/") ? resolvedBase : resolvedBase + "/"

        var jsFiles: [URL] = []
        for case let fileURL as URL in enumerator {
            let ext = fileURL.pathExtension.lowercased()
            let resolvedFile = fileURL.resolvingSymlinksInPath().path
            let rel = resolvedFile.hasPrefix(basePrefix)
                ? String(resolvedFile.dropFirst(basePrefix.count))
                : fileURL.lastPathComponent
            if ext == "js" || ext == "cjs" || ext == "mjs" {
                jsFiles.append(fileURL)
            } else if ext == "ts" || ext == "tsx" || ext == "jsx" {
                skipped.append("\(rel) (TypeScript/JSX typecheck skipped: tsc not invoked in read-only mode)")
            }
        }
        jsFiles.sort { $0.path < $1.path }

        guard let node = nodePath else {
            notes.append("node binary not found on host PATH; JavaScript syntax validation unavailable.")
            return ElectronSyntaxValidationReport(
                toolName: "node --check",
                toolPath: nil,
                syntaxCheckSupported: false,
                targetExecuted: false,
                checkedFiles: [],
                passedFiles: [],
                failedFiles: [],
                skippedFiles: skipped.sorted() + jsFiles.map { $0.lastPathComponent },
                notes: notes
            )
        }

        notes.append("Validated with `node --check` (syntax-only parser check; target code is never executed).")
        for fileURL in jsFiles {
            let resolvedFile = fileURL.resolvingSymlinksInPath().path
            let rel = resolvedFile.hasPrefix(basePrefix)
                ? String(resolvedFile.dropFirst(basePrefix.count))
                : fileURL.lastPathComponent
            checked.append(rel)
            do {
                let res = try ProcessRunner.run(node, ["--check", fileURL.path], timeout: 10)
                if res.status == 0 {
                    passed.append(rel)
                } else {
                    let msg = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    failed.append(ElectronSyntaxValidationFailure(
                        relativePath: rel,
                        exitStatus: res.status,
                        errorSummary: msg.isEmpty ? "Syntax check failed with status \(res.status)" : String(msg.prefix(400))
                    ))
                }
            } catch {
                failed.append(ElectronSyntaxValidationFailure(
                    relativePath: rel,
                    exitStatus: -1,
                    errorSummary: error.localizedDescription
                ))
            }
        }

        return ElectronSyntaxValidationReport(
            toolName: "node --check",
            toolPath: node,
            syntaxCheckSupported: true,
            targetExecuted: false,
            checkedFiles: checked,
            passedFiles: passed,
            failedFiles: failed,
            skippedFiles: skipped.sorted(),
            notes: notes
        )
    }

    // MARK: - Helpers

    private static func resolveNodeBinary() -> String? {
        let candidates = ["/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"]
        for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
            return path
        }
        if let res = try? ProcessRunner.run("/usr/bin/which", ["node"], timeout: 5), res.status == 0 {
            let path = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if !path.isEmpty, FileManager.default.isExecutableFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    private static func classifyRole(relativePath: String, mainEntry: String?) -> ElectronModuleRole {
        let lower = relativePath.lowercased()
        if let mainEntry, lower == mainEntry.lowercased() {
            return .mainEntry
        }
        if lower.hasSuffix(".node") {
            return .nativeAddon
        }
        if lower.hasSuffix(".jsc") || lower.hasSuffix(".v8") || lower.hasSuffix(".bytenode") {
            return .v8BytecodeOrOpaque
        }
        if lower.hasSuffix(".map") {
            return .sourceMap
        }
        if lower.hasSuffix(".ts") || lower.hasSuffix(".tsx") {
            return .typescriptSource
        }
        if lower == "package.json" || lower.hasSuffix("/package.json") || lower == "tsconfig.json" {
            return .configManifest
        }
        if lower.hasSuffix(".js") || lower.hasSuffix(".mjs") || lower.hasSuffix(".cjs") || lower.hasSuffix(".jsx") {
            if lower.contains("preload") {
                return .preload
            }
            if lower.contains("renderer") {
                return .rendererScript
            }
            return .jsModule
        }
        return .resourceAsset
    }

    private static func isScriptRole(_ role: ElectronModuleRole) -> Bool {
        switch role {
        case .mainEntry, .preload, .rendererScript, .jsModule, .typescriptSource:
            return true
        default:
            return false
        }
    }

    private static func normalizeRelativeEntry(_ entry: String?) -> String? {
        guard var s = entry?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { return nil }
        while s.hasPrefix("./") {
            s.removeFirst(2)
        }
        return s
    }

    private struct ParsedScriptMeta {
        var imports: [String]
        var localImports: [String]
        var externalImports: [String]
        var exports: [String]
        var sourceMappingURL: String?
        var isMinified: Bool
    }

    private static func parseScriptMetadata(_ source: String) -> ParsedScriptMeta {
        var imports = Set<String>()
        var exports = Set<String>()
        var sourceMappingURL: String?

        let importPatterns = [
            #"\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)"#,
            #"\bimport\s+(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]"#,
            #"\bexport\s+[\s\S]*?\s+from\s+['"]([^'"]+)['"]"#
        ]
        for pattern in importPatterns {
            for match in regexCaptureGroup1(in: source, pattern: pattern) {
                imports.insert(match)
            }
        }

        let exportPatterns = [
            #"\bexports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*="#,
            #"\bexport\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)"#
        ]
        for pattern in exportPatterns {
            for match in regexCaptureGroup1(in: source, pattern: pattern) {
                exports.insert(match)
            }
        }
        if source.contains("export default") || source.contains("module.exports") {
            exports.insert("default")
        }

        if let mapMatch = regexCaptureGroup1(in: source, pattern: #"//[#@]\s*sourceMappingURL=([^\s]+)"#).first {
            sourceMappingURL = mapMatch
        }

        let lines = source.split(separator: "\n", omittingEmptySubsequences: false)
        let maxLineLen = lines.map(\.count).max() ?? 0
        let isMinified = source.count > 500 && maxLineLen > 300

        let sortedImports = imports.sorted()
        let localImports = sortedImports.filter { $0.hasPrefix("./") || $0.hasPrefix("../") || $0.hasPrefix("/") }
        let externalImports = sortedImports.filter { !($0.hasPrefix("./") || $0.hasPrefix("../") || $0.hasPrefix("/")) }

        return ParsedScriptMeta(
            imports: sortedImports,
            localImports: localImports,
            externalImports: externalImports,
            exports: exports.sorted(),
            sourceMappingURL: sourceMappingURL,
            isMinified: isMinified
        )
    }

    private static func regexCaptureGroup1(in text: String, pattern: String) -> [String] {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let range = NSRange(text.startIndex..., in: text)
        return regex.matches(in: text, range: range).compactMap { match in
            guard match.numberOfRanges > 1, let r = Range(match.range(at: 1), in: text) else { return nil }
            return String(text[r])
        }
    }

    private static func inspectSourceMap(_ data: Data, mapRelativePath: String) -> [ElectronSourceMapRecoveryRecord] {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let sources = obj["sources"] as? [String] else {
            return [ElectronSourceMapRecoveryRecord(
                mapRelativePath: mapRelativePath,
                originalSourceEntry: mapRelativePath,
                recoveredRelativePath: nil,
                bytes: 0,
                sha256: nil,
                status: "invalid_json"
            )]
        }
        let contents = obj["sourcesContent"] as? [Any]
        var records: [ElectronSourceMapRecoveryRecord] = []
        for (idx, srcPath) in sources.enumerated() {
            guard let sanitized = sanitizeSourceMapPath(srcPath) else {
                records.append(ElectronSourceMapRecoveryRecord(
                    mapRelativePath: mapRelativePath,
                    originalSourceEntry: srcPath,
                    recoveredRelativePath: nil,
                    bytes: 0,
                    sha256: nil,
                    status: "rejected_unsafe_path"
                ))
                continue
            }
            if let contents, idx < contents.count, let contentStr = contents[idx] as? String {
                let bytes = Data(contentStr.utf8)
                records.append(ElectronSourceMapRecoveryRecord(
                    mapRelativePath: mapRelativePath,
                    originalSourceEntry: srcPath,
                    recoveredRelativePath: "recovered-src/sourcemap-sources/\(sanitized)",
                    bytes: bytes.count,
                    sha256: sha256Hex(bytes),
                    status: "recovered"
                ))
            } else {
                records.append(ElectronSourceMapRecoveryRecord(
                    mapRelativePath: mapRelativePath,
                    originalSourceEntry: srcPath,
                    recoveredRelativePath: nil,
                    bytes: 0,
                    sha256: nil,
                    status: "missing_sources_content"
                ))
            }
        }
        return records
    }

    private static func extractSourceMapContents(
        _ data: Data,
        mapRelativePath: String,
        into baseDir: URL
    ) throws -> (recovered: [String], rejected: [String]) {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let sources = obj["sources"] as? [String],
              let contents = obj["sourcesContent"] as? [Any] else {
            return ([], [])
        }
        let fm = FileManager.default
        var recovered: [String] = []
        var rejected: [String] = []
        for (idx, srcPath) in sources.enumerated() {
            guard let sanitized = sanitizeSourceMapPath(srcPath),
                  let dest = safeSubpathURL(base: baseDir, relativePath: sanitized) else {
                rejected.append("\(mapRelativePath) -> \(srcPath)")
                continue
            }
            guard idx < contents.count, let contentStr = contents[idx] as? String else { continue }
            let bytes = Data(contentStr.utf8)
            guard bytes.count <= maxExportFileBytes else { continue }
            try fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
            try bytes.write(to: dest)
            recovered.append("recovered-src/sourcemap-sources/\(sanitized)")
        }
        return (recovered, rejected)
    }

    /// Rejects path traversal (`..`), absolute paths, and null bytes in source map entries.
    private static func sanitizeSourceMapPath(_ raw: String) -> String? {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.hasPrefix("webpack:///") {
            cleaned.removeFirst("webpack:///".count)
        } else if cleaned.hasPrefix("file://") {
            return nil
        }
        if cleaned.isEmpty || cleaned.hasPrefix("/") || cleaned.hasPrefix("\\") || cleaned.contains("\0") {
            return nil
        }
        let normalized = cleaned.replacingOccurrences(of: "\\", with: "/")
        let components = normalized.split(separator: "/").map(String.init)
        guard !components.isEmpty else { return nil }
        for comp in components {
            if comp.isEmpty || comp == "." || comp == ".." {
                return nil
            }
        }
        return components.joined(separator: "/")
    }

    private static func safeSubpathURL(base: URL, relativePath: String) -> URL? {
        let normalized = relativePath.replacingOccurrences(of: "\\", with: "/")
        let components = normalized.split(separator: "/").map(String.init)
        guard !components.isEmpty else { return nil }
        for comp in components {
            if comp.isEmpty || comp == "." || comp == ".." || comp.contains("\0") {
                return nil
            }
        }
        let dest = base.appendingPathComponent(components.joined(separator: "/")).standardizedFileURL
        let baseStd = base.standardizedFileURL.path
        guard dest.path.hasPrefix(baseStd + "/") else { return nil }
        return dest
    }

    private static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func buildReadme(
        analysis: ElectronModuleAnalysisReport,
        completeness: ElectronCandidateCompleteness,
        exportedSourceCount: Int,
        recoveredSourceMapCount: Int,
        exportedResourceCount: Int,
        skippedCount: Int,
        syntaxValidation: ElectronSyntaxValidationReport?
    ) -> String {
        var lines: [String] = []
        lines.append("# Electron ASAR Candidate Export — \(analysis.targetName)")
        lines.append("")
        lines.append("- **Target SHA-256**: `\(analysis.targetSHA256)`")
        lines.append("- **Package**: `\(analysis.packageReport.packageName ?? "unknown")@\(analysis.packageReport.packageVersion ?? "unknown")`")
        lines.append("- **Main Entry**: `\(analysis.packageReport.mainEntry ?? "unspecified")`")
        lines.append("- **Completeness**: `\(completeness.rawValue)`")
        lines.append("- **Exported Source Files**: \(exportedSourceCount)")
        lines.append("- **Recovered Source-Map Files**: \(recoveredSourceMapCount)")
        lines.append("- **Exported Resource Assets**: \(exportedResourceCount)")
        lines.append("- **Skipped / Opaque / Unpacked Files**: \(skippedCount)")
        if let syntax = syntaxValidation {
            lines.append("- **JS Syntax Check (`\(syntax.toolName)`)**: supported=\(syntax.syntaxCheckSupported), passed=\(syntax.passedFiles.count)/\(syntax.checkedFiles.count), failed=\(syntax.failedFiles.count), targetExecuted=\(syntax.targetExecuted)")
        }
        lines.append("")
        lines.append("## Support Boundaries")
        for b in analysis.supportBoundaries {
            lines.append("- \(b)")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func defaultExportSupportBoundaries() -> [String] {
        [
            "Read-only ASAR extraction, JS/TS module import/export graph analysis, and safe source-map recovery (sourcesContent).",
            "Non-executing JavaScript syntax validation via `node --check` when Node.js is installed; never runs target scripts or `npm install`.",
            "Minified bundles without source maps retain extracted JS only; native `.node` addons and `.jsc`/V8 bytecode are flagged as opaque/unsupported for JS source recovery."
        ]
    }
}
