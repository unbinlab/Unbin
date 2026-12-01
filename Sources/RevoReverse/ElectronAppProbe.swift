import Foundation

// MARK: - Electron .app Bundle Probe, Fuse Inspection & Non-Executing JS/TS Check (Packet M8b-3)

struct ElectronAppBundleProbeResult: Equatable, Sendable {
    var appBundleURL: URL
    var executableURL: URL
    var asarURL: URL?
    var isElectronApp: Bool
    var fuseSentinelFound: Bool
    var packageName: String?
    var packageVersion: String?
    var mainEntry: String?
    var asarFileCount: Int
    var ipcChannelCount: Int
    var preloadScripts: [String]
    var warnings: [String]
}

enum ElectronAppProbe {
    /// Checks whether a regular file has a readable, structurally valid Electron ASAR header.
    static func isValidASARArchive(at url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
              !isDirectory.boolValue else {
            return false
        }
        return (try? ElectronASARAnalyzer.readEntries(at: url)) != nil
    }

    /// Detects `Contents/Resources/app.asar` inside a macOS `.app` bundle and statically scans
    /// `Contents/MacOS/<exec>` for the Electron Fuses sentinel without executing any target code.
    static func probeAppBundle(
        at bundleURL: URL,
        executableURL: URL? = nil
    ) -> ElectronAppBundleProbeResult? {
        guard bundleURL.pathExtension.lowercased() == "app" else { return nil }
        guard let execURL = executableURL ?? ImportPreflight.resolveExecutable(in: bundleURL) else {
            return nil
        }

        let resourcesDir = bundleURL.appendingPathComponent("Contents/Resources", isDirectory: true)
            .resolvingSymlinksInPath()
            .standardizedFileURL
        let resourcesPrefix = resourcesDir.path.hasSuffix("/") ? resourcesDir.path : resourcesDir.path + "/"
        let candidateASAR = bundleURL.appendingPathComponent("Contents/Resources/app.asar")
        let resolvedASAR = candidateASAR.resolvingSymlinksInPath().standardizedFileURL

        var isDir: ObjCBool = false
        let asarExists = FileManager.default.fileExists(atPath: resolvedASAR.path, isDirectory: &isDir)
            && !isDir.boolValue
            && resolvedASAR.path.hasPrefix(resourcesPrefix)

        let fuseFound = ElectronASARAnalyzer.detectFuseSentinel(in: execURL)
        guard asarExists else {
            return ElectronAppBundleProbeResult(
                appBundleURL: bundleURL,
                executableURL: execURL,
                asarURL: nil,
                isElectronApp: false,
                fuseSentinelFound: fuseFound,
                packageName: nil,
                packageVersion: nil,
                mainEntry: nil,
                asarFileCount: 0,
                ipcChannelCount: 0,
                preloadScripts: [],
                warnings: []
            )
        }

        do {
            let report = try ElectronASARAnalyzer.inspectASAR(at: resolvedASAR)
            var warnings = report.warnings
            if fuseFound {
                warnings.append("Electron Fuses sentinel detected in \(execURL.lastPathComponent) (static binary scan).")
            }
            return ElectronAppBundleProbeResult(
                appBundleURL: bundleURL,
                executableURL: execURL,
                asarURL: resolvedASAR,
                isElectronApp: true,
                fuseSentinelFound: fuseFound,
                packageName: report.packageName,
                packageVersion: report.packageVersion,
                mainEntry: report.mainEntry,
                asarFileCount: report.totalFileCount,
                ipcChannelCount: report.ipcChannels.count,
                preloadScripts: report.preloadScripts,
                warnings: warnings
            )
        } catch {
            return ElectronAppBundleProbeResult(
                appBundleURL: bundleURL,
                executableURL: execURL,
                asarURL: resolvedASAR,
                isElectronApp: true,
                fuseSentinelFound: fuseFound,
                packageName: nil,
                packageVersion: nil,
                mainEntry: nil,
                asarFileCount: 0,
                ipcChannelCount: 0,
                preloadScripts: [],
                warnings: ["Contents/Resources/app.asar inspection failed: \(error.localizedDescription)"]
            )
        }
    }

    static func inspectASARTarget(at url: URL) throws -> HomeValidatedTarget {
        let report: ElectronPackageReport
        do {
            report = try ElectronASARAnalyzer.inspectASAR(at: url)
        } catch {
            throw HomeImportValidationError.invalid(
                UnbinL10n.t("Invalid Electron ASAR: \(error.localizedDescription)", "Electron ASAR 无效：\(error.localizedDescription)")
            )
        }
        let pkgLabel = report.packageName ?? url.lastPathComponent
        let summary = UnbinL10n.t(
            "Valid · Static ASAR (\(report.totalFileCount) files)",
            "有效 · ASAR 静态（\(report.totalFileCount) 文件）"
        )
        return HomeValidatedTarget(
            originalURL: url,
            analysisURL: url,
            fileName: url.lastPathComponent,
            formatLabel: "Electron ASAR",
            targetFormat: .electronASAR,
            fileSizeBytes: report.bytes,
            formattedSize: ByteCountFormatter.string(fromByteCount: report.bytes, countStyle: .file),
            architectures: ["js-asar"],
            platform: "Electron / JavaScript",
            recognitionSummary: summary,
            bundleIdentifier: pkgLabel,
            isEncrypted: false,
            warnings: report.warnings,
            supportsDecompilation: false
        )
    }

    static func inspectElectronAppTarget(
        bundleURL: URL,
        executableURL: URL,
        bundleID: String?,
        sizeBytes: Int64,
        architectures: [String],
        probe: ElectronAppBundleProbeResult
    ) -> HomeValidatedTarget {
        let asarTarget = probe.asarURL ?? executableURL
        let fuseSuffix = probe.fuseSentinelFound
            ? UnbinL10n.t(" · Fuses", " · Fuses")
            : ""
        let summary = UnbinL10n.t(
            "Electron .app · ASAR (\(probe.asarFileCount) files)\(fuseSuffix)",
            "Electron .app · ASAR（\(probe.asarFileCount) 文件）\(fuseSuffix)"
        )
        return HomeValidatedTarget(
            originalURL: bundleURL,
            analysisURL: asarTarget,
            fileName: bundleURL.lastPathComponent,
            formatLabel: "Electron .app (ASAR)",
            targetFormat: .electronASAR,
            fileSizeBytes: sizeBytes,
            formattedSize: ByteCountFormatter.string(fromByteCount: sizeBytes, countStyle: .file),
            architectures: architectures + ["js-asar"],
            platform: "Electron / macOS",
            recognitionSummary: summary,
            bundleIdentifier: bundleID ?? probe.packageName,
            isEncrypted: false,
            warnings: probe.warnings,
            supportsDecompilation: false
        )
    }

    /// Empirically probes whether host `node --experimental-strip-types --check` actually parses
    /// TypeScript annotations without execution. Never executes target code.
    static func probeTypeScriptStripTypesCheckSupport(nodePath: String?) -> Bool {
        guard let nodePath, FileManager.default.isExecutableFile(atPath: nodePath) else {
            return false
        }
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-ts-probe-\(UUID().uuidString)", isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let validTS = tempDir.appendingPathComponent("valid.ts")
            let invalidTS = tempDir.appendingPathComponent("invalid.ts")
            try "export const probeValue: number = 1;\n".write(to: validTS, atomically: true, encoding: .utf8)
            try "export const broken: number = ;\n".write(to: invalidTS, atomically: true, encoding: .utf8)
            let okRes = try ProcessRunner.run(nodePath, ["--experimental-strip-types", "--check", validTS.path], timeout: 5)
            guard okRes.status == 0 else { return false }
            let badRes = try ProcessRunner.run(nodePath, ["--experimental-strip-types", "--check", invalidTS.path], timeout: 5)
            return badRes.status != 0
        } catch {
            return false
        }
    }

    /// Runs non-executing `node --check` via `ElectronModuleCandidateExporter` and records
    /// empirical TypeScript `--check` capability honestly (`skipped` when unsupported on Node v26).
    static func verifyJavaScriptSyntax(in sourceDirectory: URL) -> ElectronSyntaxValidationReport {
        var report = ElectronModuleCandidateExporter.validateExportedJavaScript(in: sourceDirectory)
        if !report.skippedFiles.isEmpty, report.syntaxCheckSupported {
            let tsSupported = probeTypeScriptStripTypesCheckSupport(nodePath: report.toolPath)
            if !tsSupported {
                report.notes.append("TypeScript `--check` via `node --experimental-strip-types --check` is unsupported on host Node.js; `.ts`/`.tsx` files remain honestly skipped.")
            }
        }
        return report
    }

    /// Delegate helper for `MultiLanguageSourceZipPackager` handling both `.electronASAR`
    /// and Electron `.app` bundles containing `Contents/Resources/app.asar`.
    static func stageIfElectronTarget(
        id: UnifiedTargetIdentification,
        targetURL: URL,
        contentRoot: URL,
        targetSHA256: String,
        targetBytes: Int64,
        runNonExecutingChecks: Bool
    ) throws -> SourceDeliveryManifest? {
        var asarURL: URL?
        var bundleProbe: ElectronAppBundleProbeResult?
        var effectiveFormat = id.format.rawValue
        var effectiveArchs = id.architectures.map(\.rawValue)

        if id.format == .electronASAR {
            asarURL = targetURL
        } else if id.format == .macOSAppBundle,
                  let probe = probeAppBundle(at: targetURL),
                  let foundASAR = probe.asarURL {
            asarURL = foundASAR
            bundleProbe = probe
            effectiveFormat = TargetBinaryFormat.macOSAppBundle.rawValue
            effectiveArchs = ["js-asar"]
        }

        guard let resolvedASAR = asarURL else { return nil }

        let exportReport = try ElectronModuleCandidateExporter.exportCandidate(
            from: resolvedASAR,
            to: contentRoot,
            runSyntaxCheck: runNonExecutingChecks
        )
        let opaqueAssets = exportReport.moduleAnalysis.nativeAddons + exportReport.moduleAnalysis.opaqueBytecodeFiles
        let syntax = exportReport.syntaxValidation
        let hasOpaqueOrSkipped = !opaqueAssets.isEmpty || !(syntax?.skippedFiles.isEmpty ?? true)
        let status: SourceDeliveryStatus
        if exportReport.exportedSourceFiles.isEmpty {
            status = .staticInvestigationOnly
        } else if hasOpaqueOrSkipped || !(syntax?.failedFiles.isEmpty ?? true) {
            status = .partialRecovery
        } else {
            status = .fullProject
        }

        var unresolved = opaqueAssets.map { "opaque_asset:\($0)" }
        if let skipped = syntax?.skippedFiles, !skipped.isEmpty {
            unresolved.append("syntax_check_skipped:\(skipped.count)")
        }
        let nodeAvailable = syntax?.syntaxCheckSupported == true
        let buildVerdict: String = {
            guard let syntax else { return "not_run" }
            if !syntax.syntaxCheckSupported { return "skipped_missing_node" }
            return syntax.failedFiles.isEmpty ? "node_check_passed" : "node_check_failed"
        }()

        var notes = exportReport.supportBoundaries
        if let probe = bundleProbe {
            notes.append("Electron .app bundle probed statically via Contents/Resources/app.asar; fuse_sentinel_found=\(probe.fuseSentinelFound).")
        }

        let effectiveSHA256 = targetSHA256.isEmpty || bundleProbe != nil ? exportReport.targetSHA256 : targetSHA256
        let effectiveBytes = targetBytes > 0 ? targetBytes : exportReport.moduleAnalysis.packageReport.bytes

        return SourceDeliveryManifest(
            schemaVersion: MultiLanguageSourceZipPackager.schemaVersion,
            generatedAtISO8601: ISO8601DateFormatter().string(from: Date()),
            targetName: targetURL.lastPathComponent,
            targetFormat: effectiveFormat,
            targetArchitectures: effectiveArchs,
            primaryLanguage: "JavaScript/TypeScript",
            deliveryStatus: status,
            scope: SourceDeliveryScope(
                sourceFileCount: exportReport.exportedSourceFiles.count,
                resourceFileCount: exportReport.exportedResourceFiles.count,
                opaqueAssetCount: opaqueAssets.count,
                sourceFiles: exportReport.exportedSourceFiles,
                resourceFiles: exportReport.exportedResourceFiles,
                opaqueAssets: opaqueAssets
            ),
            buildEnvironment: SourceDeliveryBuildEnvironment(
                hostOS: HostPlatformInfo.current.os,
                hostArch: HostPlatformInfo.current.architecture.rawValue,
                detectedToolchains: nodeAvailable ? ["node --check (non-executing)"] : [],
                missingDependencies: nodeAvailable ? [] : ["node"],
                buildCheckVerdict: buildVerdict
            ),
            recoveryBreakdown: SourceDeliveryRecoveryBreakdown(
                recoveredItemCount: exportReport.exportedSourceFiles.count,
                skippedItemCount: opaqueAssets.count,
                skipReasons: opaqueAssets.isEmpty ? [:] : ["opaque_native_or_v8_bytecode": opaqueAssets.count],
                isEncryptedTarget: false,
                notes: notes
            ),
            evidenceSummary: SourceDeliveryEvidenceSummary(
                targetSHA256: effectiveSHA256,
                targetBytes: effectiveBytes,
                backendID: "unbin.builtin.electron-asar-static/1.0",
                observedFactsCount: exportReport.exportedSourceFiles.count + exportReport.exportedResourceFiles.count,
                derivedArtifactsCount: exportReport.recoveredSourceMapFiles.count,
                verifiedClaimsCount: syntax?.passedFiles.count ?? 0,
                unresolvedItemsCount: unresolved.count
            ),
            unresolvedDependencies: unresolved,
            boundedBehavioralVerification: .notRunUnauthorized,
            boundedBehavioralNote: "Electron JS/TS targets are never executed automatically; only non-executing syntax verification (node --check) is permitted.",
            originalBinaryIncluded: false,
            files: []
        )
    }
}
