import Foundation
import CryptoKit

// MARK: - Multi-Language sourcecode.zip Delivery & Cross-Platform Core Feasibility (Task 229)

/// Explicit 3-tier delivery completeness state required by Section 7.3.
enum SourceDeliveryStatus: String, Codable, Equatable, Sendable {
    case fullProject = "full_project"
    case partialRecovery = "partial_recovery"
    case staticInvestigationOnly = "static_investigation_only"

    var displayLabel: String {
        switch self {
        case .fullProject: return "Full Project (完整工程)"
        case .partialRecovery: return "Partial Recovery (部分恢复)"
        case .staticInvestigationOnly: return "Static Investigation Only (仅静态调查)"
        }
    }
}

enum BoundedBehavioralVerificationStatus: String, Codable, Equatable, Sendable {
    case verifiedBounded = "verified_bounded"
    case notRunUnauthorized = "not_run_unauthorized"
    case unsupportedForTarget = "unsupported_for_target"
    case failedOrMismatched = "failed_or_mismatched"
}

struct SourceDeliveryScope: Codable, Equatable, Sendable {
    var sourceFileCount: Int
    var resourceFileCount: Int
    var opaqueAssetCount: Int
    var sourceFiles: [String]
    var resourceFiles: [String]
    var opaqueAssets: [String]

    enum CodingKeys: String, CodingKey {
        case sourceFileCount = "source_file_count"
        case resourceFileCount = "resource_file_count"
        case opaqueAssetCount = "opaque_asset_count"
        case sourceFiles = "source_files"
        case resourceFiles = "resource_files"
        case opaqueAssets = "opaque_assets"
    }
}

struct SourceDeliveryBuildEnvironment: Codable, Equatable, Sendable {
    var hostOS: String
    var hostArch: String
    var detectedToolchains: [String]
    var missingDependencies: [String]
    var buildCheckVerdict: String

    enum CodingKeys: String, CodingKey {
        case hostOS = "host_os"
        case hostArch = "host_arch"
        case detectedToolchains = "detected_toolchains"
        case missingDependencies = "missing_dependencies"
        case buildCheckVerdict = "build_check_verdict"
    }
}

struct SourceDeliveryRecoveryBreakdown: Codable, Equatable, Sendable {
    var recoveredItemCount: Int
    var skippedItemCount: Int
    var skipReasons: [String: Int]
    var isEncryptedTarget: Bool
    var notes: [String]

    enum CodingKeys: String, CodingKey {
        case recoveredItemCount = "recovered_item_count"
        case skippedItemCount = "skipped_item_count"
        case skipReasons = "skip_reasons"
        case isEncryptedTarget = "is_encrypted_target"
        case notes
    }
}

struct SourceDeliveryEvidenceSummary: Codable, Equatable, Sendable {
    var targetSHA256: String
    var targetBytes: Int64
    var backendID: String
    var observedFactsCount: Int
    var derivedArtifactsCount: Int
    var verifiedClaimsCount: Int
    var unresolvedItemsCount: Int

    enum CodingKeys: String, CodingKey {
        case targetSHA256 = "target_sha256"
        case targetBytes = "target_bytes"
        case backendID = "backend_id"
        case observedFactsCount = "observed_facts_count"
        case derivedArtifactsCount = "derived_artifacts_count"
        case verifiedClaimsCount = "verified_claims_count"
        case unresolvedItemsCount = "unresolved_items_count"
    }
}

struct SourceDeliveryFileEntry: Codable, Equatable, Sendable {
    var path: String
    var bytes: Int64
    var sha256: String
}

/// Self-describing manifest embedded as `delivery-manifest.json` inside every multi-language `sourcecode.zip`.
struct SourceDeliveryManifest: Codable, Equatable, Sendable {
    var schemaVersion: String
    var generatedAtISO8601: String
    var targetName: String
    var targetFormat: String
    var targetArchitectures: [String]
    var primaryLanguage: String
    var deliveryStatus: SourceDeliveryStatus
    var scope: SourceDeliveryScope
    var buildEnvironment: SourceDeliveryBuildEnvironment
    var recoveryBreakdown: SourceDeliveryRecoveryBreakdown
    var evidenceSummary: SourceDeliveryEvidenceSummary
    var unresolvedDependencies: [String]
    var boundedBehavioralVerification: BoundedBehavioralVerificationStatus
    var boundedBehavioralNote: String
    var originalBinaryIncluded: Bool
    var files: [SourceDeliveryFileEntry]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case generatedAtISO8601 = "generated_at_iso8601"
        case targetName = "target_name"
        case targetFormat = "target_format"
        case targetArchitectures = "target_architectures"
        case primaryLanguage = "primary_language"
        case deliveryStatus = "delivery_status"
        case scope
        case buildEnvironment = "build_environment"
        case recoveryBreakdown = "recovery_breakdown"
        case evidenceSummary = "evidence_summary"
        case unresolvedDependencies = "unresolved_dependencies"
        case boundedBehavioralVerification = "bounded_behavioral_verification"
        case boundedBehavioralNote = "bounded_behavioral_note"
        case originalBinaryIncluded = "original_binary_included"
        case files
    }
}

struct MultiLanguageSourceZipResult: Codable, Equatable, Sendable {
    var archivePath: String
    var archiveSHA256: String
    var archiveBytes: Int64
    var manifest: SourceDeliveryManifest

    enum CodingKeys: String, CodingKey {
        case archivePath = "archive_path"
        case archiveSHA256 = "archive_sha256"
        case archiveBytes = "archive_bytes"
        case manifest
    }
}

enum MultiLanguageSourceZipError: LocalizedError, Equatable {
    case targetNotFound(String)
    case unsafeOutputPath(String)
    case zipCreationFailed(String)

    var errorDescription: String? {
        switch self {
        case .targetNotFound(let p): return "目标文件不存在：\(p)"
        case .unsafeOutputPath(let p): return "输出路径不安全：\(p)"
        case .zipCreationFailed(let msg): return "生成 sourcecode.zip 失败：\(msg)"
        }
    }
}

/// Unified multi-language `sourcecode.zip` delivery packager for GUI, CLI, and MCP workflows.
/// Never copies the original target binary into the archive and never executes unauthorized targets.
enum MultiLanguageSourceZipPackager {
    static let schemaVersion = "unbin.sourcecode-delivery.v1"

    /// Read-only delivery plan inspection (safe for MCP without writing any files to disk).
    static func inspectDeliveryPlan(for targetURL: URL) throws -> SourceDeliveryManifest {
        guard FileManager.default.fileExists(atPath: targetURL.path) else {
            throw MultiLanguageSourceZipError.targetNotFound(targetURL.path)
        }
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-plan-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        return try stageDelivery(for: targetURL, into: tempRoot, runNonExecutingChecks: false)
    }

    /// Packages a multi-language `sourcecode.zip` for the given target into `outputZipURL`.
    static func package(
        targetURL: URL,
        outputZipURL: URL,
        runNonExecutingChecks: Bool = true
    ) throws -> MultiLanguageSourceZipResult {
        guard FileManager.default.fileExists(atPath: targetURL.path) else {
            throw MultiLanguageSourceZipError.targetNotFound(targetURL.path)
        }
        guard !outputZipURL.path.split(separator: "/").contains("..") else {
            throw MultiLanguageSourceZipError.unsafeOutputPath(outputZipURL.path)
        }
        let standardizedOut = outputZipURL.standardizedFileURL

        let stagingRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-sourcezip-\(UUID().uuidString)", isDirectory: true)
        let contentRoot = stagingRoot.appendingPathComponent("sourcecode", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: stagingRoot) }
        try FileManager.default.createDirectory(at: contentRoot, withIntermediateDirectories: true)

        var manifest = try stageDelivery(
            for: targetURL,
            into: contentRoot,
            runNonExecutingChecks: runNonExecutingChecks
        )

        // Write human-readable DELIVERY_README.md first, then enumerate files, then write delivery-manifest.json.
        let readme = renderDeliveryReadme(manifest: manifest)
        try readme.write(
            to: contentRoot.appendingPathComponent("DELIVERY_README.md"),
            atomically: true,
            encoding: .utf8
        )

        // Ensure no SwiftPM .build scratch directory or cache leaks into the packaged archive.
        let nestedBuildDir = contentRoot.appendingPathComponent(".build", isDirectory: true)
        if FileManager.default.fileExists(atPath: nestedBuildDir.path) {
            try? FileManager.default.removeItem(at: nestedBuildDir)
        }

        manifest.files = try collectPackagedFiles(under: contentRoot)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let manifestData = try encoder.encode(manifest)
        let manifestURL = contentRoot.appendingPathComponent("delivery-manifest.json")
        try manifestData.write(to: manifestURL, options: .atomic)

        // Append manifest entry itself to the in-memory list for the return value.
        manifest.files.append(SourceDeliveryFileEntry(
            path: "delivery-manifest.json",
            bytes: Int64(manifestData.count),
            sha256: sha256Hex(manifestData)
        ))
        manifest.files.sort { $0.path < $1.path }

        try FileManager.default.createDirectory(
            at: standardizedOut.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        if FileManager.default.fileExists(atPath: standardizedOut.path) {
            try FileManager.default.removeItem(at: standardizedOut)
        }

        let zipResult = try ProcessRunner.run(
            "/usr/bin/zip",
            ["-r", "-q", standardizedOut.path, ".", "-x", ".build/*", "*/.build/*"],
            timeout: 30,
            workingDirectory: contentRoot.path
        )
        guard zipResult.status == 0, FileManager.default.fileExists(atPath: standardizedOut.path) else {
            throw MultiLanguageSourceZipError.zipCreationFailed(
                zipResult.stderr.isEmpty ? "exit \(zipResult.status)" : zipResult.stderr
            )
        }

        let archiveData = try Data(contentsOf: standardizedOut, options: [.mappedIfSafe])
        return MultiLanguageSourceZipResult(
            archivePath: standardizedOut.path,
            archiveSHA256: sha256Hex(archiveData),
            archiveBytes: Int64(archiveData.count),
            manifest: manifest
        )
    }

    // MARK: - Format Dispatch

    private static func stageDelivery(
        for targetURL: URL,
        into contentRoot: URL,
        runNonExecutingChecks: Bool
    ) throws -> SourceDeliveryManifest {
        let host = HostPlatformInfo.current
        let rawTargetData = (try? Data(contentsOf: targetURL, options: [.mappedIfSafe])) ?? Data()
        let targetSHA256 = sha256Hex(rawTargetData)
        let targetBytes = Int64(rawTargetData.count)
        let headerBytes = rawTargetData.prefix(4096)
        let id = UnifiedTargetIdentifier.identify(url: targetURL, headerBytes: Data(headerBytes))
        let targetName = targetURL.lastPathComponent
        let isoNow = ISO8601DateFormatter().string(from: Date())

        // 1. Electron ASAR & Electron .app (Contents/Resources/app.asar) -> JavaScript / TypeScript
        if let electronManifest = try ElectronAppProbe.stageIfElectronTarget(id: id, targetURL: targetURL, contentRoot: contentRoot, targetSHA256: targetSHA256, targetBytes: targetBytes, runNonExecutingChecks: runNonExecutingChecks) {
            return electronManifest
        }

        // 2. Java JAR / .class -> Java
        if id.format == .javaJAR {
            return try JavaDescriptorAndStubRenderer.stageDelivery(id: id, targetURL: targetURL, contentRoot: contentRoot, targetSHA256: targetSHA256, targetBytes: targetBytes, allowExternalTools: runNonExecutingChecks)
        }

        // 3. .NET / CIL (PE with CLR header) -> C#
        if id.format == .peCOFF && DotNetCILAnalyzer.isDotNetAssembly(at: targetURL) {
            let cilReport = try DotNetCILAnalyzer.inspectAssembly(at: targetURL)
            let csResult = try DotNetCSharpCandidateExporter.exportCandidate(
                report: cilReport,
                to: contentRoot,
                allowDotNetBuildCheck: false
            )
            let status: SourceDeliveryStatus = csResult.generatedSourceFiles.isEmpty
                ? .staticInvestigationOnly
                : .partialRecovery
            var unresolved = csResult.missingDependencies
            unresolved.append(contentsOf: cilReport.assemblyReferences.map { "assembly_ref:\($0)" })
            return SourceDeliveryManifest(
                schemaVersion: schemaVersion,
                generatedAtISO8601: isoNow,
                targetName: targetName,
                targetFormat: TargetBinaryFormat.dotNetCIL.rawValue,
                targetArchitectures: id.architectures.map { $0.rawValue },
                primaryLanguage: "C#",
                deliveryStatus: status,
                scope: SourceDeliveryScope(
                    sourceFileCount: csResult.generatedSourceFiles.count,
                    resourceFileCount: 0,
                    opaqueAssetCount: 0,
                    sourceFiles: csResult.generatedSourceFiles,
                    resourceFiles: [],
                    opaqueAssets: []
                ),
                buildEnvironment: SourceDeliveryBuildEnvironment(
                    hostOS: host.os,
                    hostArch: host.architecture.rawValue,
                    detectedToolchains: [],
                    missingDependencies: csResult.missingDependencies,
                    buildCheckVerdict: csResult.buildCheckStatus
                ),
                recoveryBreakdown: SourceDeliveryRecoveryBreakdown(
                    recoveredItemCount: cilReport.typeDefinitions.count,
                    skippedItemCount: 0,
                    skipReasons: [:],
                    isEncryptedTarget: false,
                    notes: ["Exported SDK-style C# candidate project from pure-Swift ECMA-335 metadata; IL method bodies require ilspycmd/dotnet."]
                ),
                evidenceSummary: SourceDeliveryEvidenceSummary(
                    targetSHA256: targetSHA256,
                    targetBytes: targetBytes,
                    backendID: "unbin.builtin.dotnet-cil-static/1.0",
                    observedFactsCount: cilReport.typeDefinitions.count,
                    derivedArtifactsCount: csResult.generatedSourceFiles.count,
                    verifiedClaimsCount: 0,
                    unresolvedItemsCount: unresolved.count
                ),
                unresolvedDependencies: unresolved,
                boundedBehavioralVerification: .unsupportedForTarget,
                boundedBehavioralNote: ".NET/CIL behavioral execution is unsupported on this host without authorized runtime and missing dotnet SDK.",
                originalBinaryIncluded: false,
                files: []
            )
        }

        // 4. Swift / macOS .app & Native Binaries (Mach-O / PE / ELF)
        if let swiftManifest = try SwiftCandidateProjectGenerator.stageIfSwiftTarget(id: id, targetURL: targetURL, contentRoot: contentRoot, targetSHA256: targetSHA256, targetBytes: targetBytes, runNonExecutingChecks: runNonExecutingChecks) { return swiftManifest }
        if id.format == .machO || id.format == .macOSAppBundle || id.format == .peCOFF || id.format == .elf {
            return try CrossTargetGhidraCandidateBridge.stageNativeDelivery(id: id, targetURL: targetURL, contentRoot: contentRoot, targetSHA256: targetSHA256, targetBytes: targetBytes, runNonExecutingChecks: runNonExecutingChecks)
        }

        // 5. Android APK / DEX -> Pure-Swift DEX skeletons + manifest + signature + embedded ELF
        if id.format == .androidAPK || id.format == .androidDEX {
            return try AndroidDEXCandidateExporter.stageDelivery(id: id, targetURL: targetURL, contentRoot: contentRoot, targetSHA256: targetSHA256, targetBytes: targetBytes)
        }

        // 6. Fallback: Static Investigation Only (unrecognized format)
        let summaryText = "Format: \(id.format.rawValue)\nSHA-256: \(targetSHA256)\nBytes: \(targetBytes)\nNotes: \(id.notes.joined(separator: "; "))\n"
        try summaryText.write(
            to: contentRoot.appendingPathComponent("static-investigation.txt"),
            atomically: true,
            encoding: .utf8
        )
        return SourceDeliveryManifest(
            schemaVersion: schemaVersion,
            generatedAtISO8601: isoNow,
            targetName: targetName,
            targetFormat: id.format.rawValue,
            targetArchitectures: id.architectures.map { $0.rawValue },
            primaryLanguage: "None (Static Only)",
            deliveryStatus: .staticInvestigationOnly,
            scope: SourceDeliveryScope(
                sourceFileCount: 0,
                resourceFileCount: 0,
                opaqueAssetCount: 1,
                sourceFiles: [],
                resourceFiles: [],
                opaqueAssets: [targetName]
            ),
            buildEnvironment: SourceDeliveryBuildEnvironment(
                hostOS: host.os,
                hostArch: host.architecture.rawValue,
                detectedToolchains: [],
                missingDependencies: [],
                buildCheckVerdict: "static_investigation_only"
            ),
            recoveryBreakdown: SourceDeliveryRecoveryBreakdown(
                recoveredItemCount: 0,
                skippedItemCount: 1,
                skipReasons: ["format_requires_external_decompiler_or_unsupported": 1],
                isEncryptedTarget: false,
                notes: ["Delivered static investigation metadata only; no compilable source project was fabricated."]
            ),
            evidenceSummary: SourceDeliveryEvidenceSummary(
                targetSHA256: targetSHA256,
                targetBytes: targetBytes,
                backendID: "unbin.builtin.target-identifier/1.0",
                observedFactsCount: 1,
                derivedArtifactsCount: 0,
                verifiedClaimsCount: 0,
                unresolvedItemsCount: 1
            ),
            unresolvedDependencies: ["unsupported_format:\(id.format.rawValue)"],
            boundedBehavioralVerification: .unsupportedForTarget,
            boundedBehavioralNote: "Format is delivered as static investigation only.",
            originalBinaryIncluded: false,
            files: []
        )
    }

    private static func renderDeliveryReadme(manifest: SourceDeliveryManifest) -> String {
        """
        # Unbin Multi-Language `sourcecode.zip` Delivery

        - **Target**: `\(manifest.targetName)`
        - **Format**: `\(manifest.targetFormat)`
        - **Architectures**: `\(manifest.targetArchitectures.joined(separator: ", "))`
        - **Primary Language**: `\(manifest.primaryLanguage)`
        - **Delivery Status**: `\(manifest.deliveryStatus.displayLabel)` (`\(manifest.deliveryStatus.rawValue)`)
        - **Original Binary Included**: `\(manifest.originalBinaryIncluded ? "true" : "false")` (never redistributed)

        ## Build Environment
        - **Host**: `\(manifest.buildEnvironment.hostOS)` / `\(manifest.buildEnvironment.hostArch)`
        - **Detected Toolchains**: \(manifest.buildEnvironment.detectedToolchains.isEmpty ? "none" : manifest.buildEnvironment.detectedToolchains.joined(separator: ", "))
        - **Missing Dependencies**: \(manifest.buildEnvironment.missingDependencies.isEmpty ? "none" : manifest.buildEnvironment.missingDependencies.joined(separator: ", "))
        - **Build Check Verdict**: `\(manifest.buildEnvironment.buildCheckVerdict)`

        ## Scope & Recovery Breakdown
        - **Source Files**: \(manifest.scope.sourceFileCount)
        - **Resource Files**: \(manifest.scope.resourceFileCount)
        - **Opaque Assets**: \(manifest.scope.opaqueAssetCount)
        - **Recovered Items**: \(manifest.recoveryBreakdown.recoveredItemCount)
        - **Skipped Items**: \(manifest.recoveryBreakdown.skippedItemCount)
        - **Encrypted Target**: `\(manifest.recoveryBreakdown.isEncryptedTarget)`

        ## Unresolved Dependencies
        \(manifest.unresolvedDependencies.isEmpty ? "- None" : manifest.unresolvedDependencies.map { "- `\($0)`" }.joined(separator: "\n"))

        ## Bounded Behavioral Verification
        - **Status**: `\(manifest.boundedBehavioralVerification.rawValue)`
        - **Note**: \(manifest.boundedBehavioralNote)
        """
    }

    private static func collectPackagedFiles(under root: URL) throws -> [SourceDeliveryFileEntry] {
        let fm = FileManager.default
        guard let enumerator = fm.enumerator(
            at: root,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }
        var results: [SourceDeliveryFileEntry] = []
        let basePath = root.standardizedFileURL.path
        for case let fileURL as URL in enumerator {
            let values = try fileURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true, values.isRegularFile == true else { continue }
            let fullPath = fileURL.standardizedFileURL.path
            guard fullPath.hasPrefix(basePath + "/") else { continue }
            let relPath = String(fullPath.dropFirst(basePath.count + 1))
            let data = try Data(contentsOf: fileURL, options: [.mappedIfSafe])
            results.append(SourceDeliveryFileEntry(
                path: relPath,
                bytes: Int64(data.count),
                sha256: sha256Hex(data)
            ))
        }
        return results.sorted { $0.path < $1.path }
    }

    private static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Cross-Platform Core / CLI Feasibility Assessment (Section 7.1 P2)

struct CrossPlatformHostAssessment: Codable, Equatable, Sendable {
    var platform: String
    var currentStatus: String
    var portableCoreModules: [String]
    var macOSOnlyBlockers: [String]
    var recommendedNextStep: String

    enum CodingKeys: String, CodingKey {
        case platform
        case currentStatus = "current_status"
        case portableCoreModules = "portable_core_modules"
        case macOSOnlyBlockers = "macos_only_blockers"
        case recommendedNextStep = "recommended_next_step"
    }
}

struct CrossPlatformCoreFeasibilityReport: Codable, Equatable, Sendable {
    var schemaVersion: String
    var currentHost: HostPlatformInfo
    var currentPackagePlatforms: [String]
    var assessments: [CrossPlatformHostAssessment]
    var policyNote: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case currentHost = "current_host"
        case currentPackagePlatforms = "current_package_platforms"
        case assessments
        case policyNote = "policy_note"
    }
}

enum CrossPlatformCoreFeasibilityAnalyzer {
    static func assess() -> CrossPlatformCoreFeasibilityReport {
        let portableModules = [
            "TargetBackendArchitecture.swift (pure Foundation)",
            "PECOFFAnalyzer.swift (pure Foundation)",
            "ELFAnalyzer.swift (pure Foundation)",
            "ElectronASARAnalyzer.swift (pure Foundation)",
            "ElectronModuleCandidateExporter.swift (pure Foundation)",
            "AndroidAPKAnalyzer.swift (Foundation + unzip)",
            "JavaJARAndAndroidAdapter.swift (Foundation + unzip/javac)",
            "DotNetCILAnalyzer.swift (pure Foundation)",
            "CrossTargetNativeCandidate.swift (Foundation + clang/cmake probe)",
            "WorkbenchMCPServer.swift (pure Foundation stdio JSON-RPC)",
            "AIOrchestrationScheduler.swift (pure Foundation)",
            "sdk/python/unbin_sdk.py (Python 3 stdlib, OS-agnostic)"
        ]
        let macOSBlockers = [
            "Package.swift currently declares single executableTarget with platforms: [.macOS(.v14)]",
            "SwiftUI / AppKit views (*View.swift, *Sheet.swift, DesignSystem.swift, RevoReverseApp.swift)",
            "Security.framework Keychain integration (SemanticAnalysis.swift / UnifiedAIProvider.swift)",
            "CryptoKit (replaceable with swift-crypto on Linux/Windows)",
            "macOS-specific CLI tools (/usr/bin/otool, /usr/bin/codesign, /usr/bin/zip)"
        ]
        return CrossPlatformCoreFeasibilityReport(
            schemaVersion: "unbin.cross-platform-feasibility.v1",
            currentHost: HostPlatformInfo.current,
            currentPackagePlatforms: ["macOS 14+ (arm64 verified)"],
            assessments: [
                CrossPlatformHostAssessment(
                    platform: "macOS (arm64)",
                    currentStatus: "verified_primary_host",
                    portableCoreModules: portableModules,
                    macOSOnlyBlockers: [],
                    recommendedNextStep: "Maintain native SwiftUI GUI + headless CLI/MCP."
                ),
                CrossPlatformHostAssessment(
                    platform: "Linux (x86_64 / aarch64)",
                    currentStatus: "feasible_via_UnbinCore_target_split",
                    portableCoreModules: portableModules,
                    macOSOnlyBlockers: macOSBlockers,
                    recommendedNextStep: "Extract portable analyzers + MCP/CLI into a `UnbinCore` SwiftPM library target gated by `#if canImport(CryptoKit)` / `swift-crypto` and `#if os(macOS)` for Keychain/AppKit."
                ),
                CrossPlatformHostAssessment(
                    platform: "Windows (x86_64 / arm64)",
                    currentStatus: "feasible_cli_core_only_high_effort",
                    portableCoreModules: portableModules,
                    macOSOnlyBlockers: macOSBlockers + ["ProcessRunner POSIX fork/exec & /usr/bin/* paths require Windows process/path abstraction"],
                    recommendedNextStep: "After Linux `UnbinCore` split, abstract ProcessRunner & ZIP writer (libarchive/minizip) before enabling Windows Swift toolchain CI."
                )
            ],
            policyNote: "Cross-target static analysis runs locally on macOS M1 Max today. Target execution and cross-OS builds are never delegated to unauthorized external services."
        )
    }
}
