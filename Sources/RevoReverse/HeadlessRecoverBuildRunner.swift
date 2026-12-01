import CryptoKit
import Foundation

struct HeadlessRecoverBuildReport: Codable, Equatable, Sendable {
    var schemaVersion: String = "unbin.headless-recover-build.v1"
    var binaryPath: String
    var binarySHA256: String
    var binarySizeBytes: Int64
    var architecture: String
    var ghidraOK: Bool
    var ghidraElapsedMs: Double
    var totalFunctions: Int
    var recoveredFunctionCount: Int
    var userFunctionTotal: Int
    var userFunctionCoverage: Double
    var skippedByReason: [String: Int]
    var artifactCompleteness: String
    var generatedFilesCount: Int
    var buildOK: Bool
    var buildElapsedMs: Double
    var buildStatus: String
    var buildMode: String? = nil
    var repairIterations: Int
    var buildErrorsSummary: String?
    var behavioralExecutionSkipped: Bool
    var outputDirectory: String
    var error: String?
}

enum HeadlessRecoverBuildRunner {
    struct Options: Equatable, Sendable {
        var binaryURL: URL
        var outputDirectory: URL
        var ghidraJSONURL: URL?
        var functionLimit: Int = 3000
        var maxRepairIterations: Int = 7
    }

    static func run(options: Options) -> HeadlessRecoverBuildReport {
        let fm = FileManager.default
        let binaryPath = options.binaryURL.path
        guard fm.fileExists(atPath: binaryPath) else {
            return failureReport(
                binaryPath: binaryPath,
                outputDirectory: options.outputDirectory.path,
                message: "Binary file does not exist: \(binaryPath)"
            )
        }

        let binaryData: Data
        do {
            binaryData = try Data(contentsOf: options.binaryURL)
        } catch {
            return failureReport(
                binaryPath: binaryPath,
                outputDirectory: options.outputDirectory.path,
                message: "Failed to read binary: \(error.localizedDescription)"
            )
        }

        let sha256 = SHA256.hash(data: binaryData).map { String(format: "%02x", $0) }.joined()
        let sizeBytes = Int64(binaryData.count)

        let facts: FileFacts
        do {
            facts = try StaticAnalyzer.inspect(options.binaryURL)
        } catch {
            return failureReport(
                binaryPath: binaryPath,
                binarySHA256: sha256,
                binarySizeBytes: sizeBytes,
                outputDirectory: options.outputDirectory.path,
                message: "Static analysis failed: \(error.localizedDescription)"
            )
        }

        let archSummary = facts.architectures.isEmpty ? "unknown" : facts.architectures.joined(separator: ",")

        do {
            try fm.createDirectory(at: options.outputDirectory, withIntermediateDirectories: true)
        } catch {
            return failureReport(
                binaryPath: binaryPath,
                binarySHA256: sha256,
                binarySizeBytes: sizeBytes,
                architecture: archSummary,
                outputDirectory: options.outputDirectory.path,
                message: "Failed to create output directory: \(error.localizedDescription)"
            )
        }

        let ghidraStart = Date()
        let ghidraResult: GhidraResult
        do {
            if let ghidraJSONURL = options.ghidraJSONURL {
                let data = try Data(contentsOf: ghidraJSONURL)
                ghidraResult = try JSONDecoder.revo.decode(GhidraResult.self, from: data)
            } else {
                let ghidraDir = options.outputDirectory.appendingPathComponent("ghidra", isDirectory: true)
                ghidraResult = try GhidraAdapter.analyze(
                    options.binaryURL,
                    outputDirectory: ghidraDir,
                    functionLimit: options.functionLimit
                )
            }
        } catch {
            let ghidraMs = Date().timeIntervalSince(ghidraStart) * 1000.0
            return HeadlessRecoverBuildReport(
                binaryPath: binaryPath,
                binarySHA256: sha256,
                binarySizeBytes: sizeBytes,
                architecture: archSummary,
                ghidraOK: false,
                ghidraElapsedMs: ghidraMs,
                totalFunctions: 0,
                recoveredFunctionCount: 0,
                userFunctionTotal: 0,
                userFunctionCoverage: 0.0,
                skippedByReason: [:],
                artifactCompleteness: RecoveryArtifactCompleteness.staticInvestigationOnly.rawValue,
                generatedFilesCount: 0,
                buildOK: false,
                buildElapsedMs: 0.0,
                buildStatus: ReconstructionVerificationStatus.researchOnly.rawValue,
                repairIterations: 0,
                buildErrorsSummary: nil,
                behavioralExecutionSkipped: true,
                outputDirectory: options.outputDirectory.path,
                error: "Ghidra analysis failed: \(error.localizedDescription)"
            )
        }
        let ghidraElapsedMs = Date().timeIntervalSince(ghidraStart) * 1000.0
        let targetID = UnifiedTargetIdentifier.identify(url: options.binaryURL)
        if targetID.format == .peCOFF || targetID.format == .elf {
            return CrossTargetGhidraCandidateBridge.runHeadlessRecoverBuild(
                options: options,
                targetID: targetID,
                facts: facts,
                analysis: ghidraResult,
                sha256: sha256,
                sizeBytes: sizeBytes,
                archSummary: archSummary,
                ghidraElapsedMs: ghidraElapsedMs
            )
        }
        return runMachORecoveryBuild(
            options: options,
            facts: facts,
            ghidraResult: ghidraResult,
            sha256: sha256,
            sizeBytes: sizeBytes,
            archSummary: archSummary,
            ghidraElapsedMs: ghidraElapsedMs
        )
    }

    private static func runMachORecoveryBuild(
        options: Options,
        facts: FileFacts,
        ghidraResult: GhidraResult,
        sha256: String,
        sizeBytes: Int64,
        archSummary: String,
        ghidraElapsedMs: Double
    ) -> HeadlessRecoverBuildReport {
        let binaryPath = options.binaryURL.path
        let projectName = options.binaryURL.deletingPathExtension().lastPathComponent
        let recoveredDir = options.outputDirectory.appendingPathComponent("RecoveredProject", isDirectory: true)

        let generated: GeneratedSourceProject
        do {
            generated = try SourceProjectGenerator.generate(
                projectName: projectName,
                facts: facts,
                analysis: ghidraResult,
                outputDirectory: recoveredDir,
                sourceBinaryURL: options.binaryURL
            )
        } catch {
            return HeadlessRecoverBuildReport(
                binaryPath: binaryPath,
                binarySHA256: sha256,
                binarySizeBytes: sizeBytes,
                architecture: archSummary,
                ghidraOK: true,
                ghidraElapsedMs: ghidraElapsedMs,
                totalFunctions: ghidraResult.functions.count,
                recoveredFunctionCount: 0,
                userFunctionTotal: 0,
                userFunctionCoverage: 0.0,
                skippedByReason: [:],
                artifactCompleteness: RecoveryArtifactCompleteness.staticInvestigationOnly.rawValue,
                generatedFilesCount: 0,
                buildOK: false,
                buildElapsedMs: 0.0,
                buildStatus: ReconstructionVerificationStatus.researchOnly.rawValue,
                buildMode: "darwin_clang",
                repairIterations: 0,
                buildErrorsSummary: nil,
                behavioralExecutionSkipped: true,
                outputDirectory: options.outputDirectory.path,
                error: "Source generation failed: \(error.localizedDescription)"
            )
        }

        let buildStart = Date()
        let buildReport: ReconstructionBuildReport
        do {
            // Strictly non-executing: executionAuthorized is always false for headless OSS recovery benchmarks.
            buildReport = try SourceProjectGenerator.buildAndVerify(
                project: generated,
                projectName: projectName,
                facts: facts,
                originalBinaryURL: options.binaryURL,
                executionAuthorized: false,
                maxRepairIterations: options.maxRepairIterations
            )
        } catch {
            let buildMs = Date().timeIntervalSince(buildStart) * 1000.0
            let coverage = generated.coverageSummary
            return HeadlessRecoverBuildReport(
                binaryPath: binaryPath,
                binarySHA256: sha256,
                binarySizeBytes: sizeBytes,
                architecture: archSummary,
                ghidraOK: true,
                ghidraElapsedMs: ghidraElapsedMs,
                totalFunctions: coverage?.totalDiscoveredFunctions ?? ghidraResult.functions.count,
                recoveredFunctionCount: generated.recoveredFunctions.count,
                userFunctionTotal: coverage?.userFunctionTotal ?? 0,
                userFunctionCoverage: coverage?.userFunctionCoverage ?? 0.0,
                skippedByReason: skippedReasonCounts(from: generated.skippedFunctionRecords),
                artifactCompleteness: coverage?.artifactCompleteness.rawValue ?? RecoveryArtifactCompleteness.partialRecovery.rawValue,
                generatedFilesCount: generated.allImplementationURLs.count + 4,
                buildOK: false,
                buildElapsedMs: buildMs,
                buildStatus: ReconstructionVerificationStatus.partiallyReconstructed.rawValue,
                buildMode: "darwin_clang",
                repairIterations: 0,
                buildErrorsSummary: error.localizedDescription,
                behavioralExecutionSkipped: true,
                outputDirectory: options.outputDirectory.path,
                error: "Build verification failed: \(error.localizedDescription)"
            )
        }
        let buildElapsedMs = Date().timeIntervalSince(buildStart) * 1000.0

        let coverage = buildReport.coverageSummary ?? generated.coverageSummary
        let lastDiag = buildReport.repairAttempts.last?.diagnostics
        let buildErrorsSummary: String? = buildReport.buildSucceeded ? nil : lastDiag.map { summarizeBuildDiagnostics($0) }
        let completeness = buildReport.artifactCompleteness?.rawValue
            ?? coverage?.artifactCompleteness.rawValue
            ?? RecoveryArtifactCompleteness.partialRecovery.rawValue

        return HeadlessRecoverBuildReport(
            binaryPath: binaryPath,
            binarySHA256: sha256,
            binarySizeBytes: sizeBytes,
            architecture: archSummary,
            ghidraOK: true,
            ghidraElapsedMs: ghidraElapsedMs,
            totalFunctions: coverage?.totalDiscoveredFunctions ?? ghidraResult.functions.count,
            recoveredFunctionCount: buildReport.recoveredFunctionCount,
            userFunctionTotal: coverage?.userFunctionTotal ?? 0,
            userFunctionCoverage: coverage?.userFunctionCoverage ?? 0.0,
            skippedByReason: skippedReasonCounts(from: buildReport.skippedFunctionRecords),
            artifactCompleteness: completeness,
            generatedFilesCount: generated.allImplementationURLs.count + 4,
            buildOK: buildReport.buildSucceeded,
            buildElapsedMs: buildElapsedMs,
            buildStatus: buildReport.status.rawValue,
            buildMode: "darwin_clang",
            repairIterations: buildReport.repairAttempts.count,
            buildErrorsSummary: buildErrorsSummary,
            behavioralExecutionSkipped: true,
            outputDirectory: options.outputDirectory.path,
            error: nil
        )
    }

    static func runCLI(args: [String]) -> Int32 {
        var binaryPath: String?
        var outputDir: String?
        var ghidraJSONPath: String?
        var functionLimit = 3000
        var maxRepairIterations = 7

        var i = 0
        while i < args.count {
            let arg = args[i]
            if arg == "--binary", i + 1 < args.count {
                binaryPath = args[i + 1]; i += 2
            } else if arg == "--output-dir", i + 1 < args.count {
                outputDir = args[i + 1]; i += 2
            } else if arg == "--ghidra-json", i + 1 < args.count {
                ghidraJSONPath = args[i + 1]; i += 2
            } else if arg == "--function-limit", i + 1 < args.count, let n = Int(args[i + 1]) {
                functionLimit = n; i += 2
            } else if arg == "--max-repairs", i + 1 < args.count, let n = Int(args[i + 1]) {
                maxRepairIterations = n; i += 2
            } else {
                i += 1
            }
        }

        guard let binaryPath, let outputDir else {
            let err = failureReport(
                binaryPath: binaryPath ?? "",
                outputDirectory: outputDir ?? "",
                message: "Usage: RevoReverse cli recover-build --binary <path> --output-dir <dir> [--ghidra-json <path>] [--function-limit <n>] [--max-repairs <n>]"
            )
            emitJSON(err)
            return 2
        }

        let report = run(options: Options(
            binaryURL: URL(fileURLWithPath: binaryPath),
            outputDirectory: URL(fileURLWithPath: outputDir, isDirectory: true),
            ghidraJSONURL: ghidraJSONPath.map { URL(fileURLWithPath: $0) },
            functionLimit: functionLimit,
            maxRepairIterations: maxRepairIterations
        ))
        emitJSON(report)
        return (report.ghidraOK && report.error == nil) ? 0 : 1
    }

    private static func summarizeBuildDiagnostics(_ diagnostics: String, maxChars: Int = 1200) -> String {
        let lines = diagnostics.components(separatedBy: .newlines)
        var errorLines: [String] = []
        for (idx, line) in lines.enumerated() {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.contains(": error:")
                || trimmed.contains(": fatal error:")
                || trimmed.contains("Undefined symbols for architecture")
                || trimmed.contains("ld: ")
                || trimmed.contains(", referenced from:") {
                errorLines.append(line)
                if idx + 1 < lines.count {
                    let next = lines[idx + 1]
                    if !next.trimmingCharacters(in: .whitespaces).isEmpty && !next.contains(": warning:") {
                        errorLines.append(next)
                    }
                }
            }
        }
        if !errorLines.isEmpty {
            return String(errorLines.joined(separator: "\n").prefix(maxChars))
        }
        return String(diagnostics.prefix(maxChars))
    }

    private static func skippedReasonCounts(from records: [SkippedFunctionRecord]) -> [String: Int] {
        var counts: [String: Int] = [:]
        for record in records {
            counts[record.reason.rawValue, default: 0] += 1
        }
        return counts
    }

    private static func failureReport(
        binaryPath: String,
        binarySHA256: String = "",
        binarySizeBytes: Int64 = 0,
        architecture: String = "unknown",
        outputDirectory: String,
        message: String
    ) -> HeadlessRecoverBuildReport {
        HeadlessRecoverBuildReport(
            binaryPath: binaryPath,
            binarySHA256: binarySHA256,
            binarySizeBytes: binarySizeBytes,
            architecture: architecture,
            ghidraOK: false,
            ghidraElapsedMs: 0.0,
            totalFunctions: 0,
            recoveredFunctionCount: 0,
            userFunctionTotal: 0,
            userFunctionCoverage: 0.0,
            skippedByReason: [:],
            artifactCompleteness: RecoveryArtifactCompleteness.staticInvestigationOnly.rawValue,
            generatedFilesCount: 0,
            buildOK: false,
            buildElapsedMs: 0.0,
            buildStatus: ReconstructionVerificationStatus.researchOnly.rawValue,
            repairIterations: 0,
            buildErrorsSummary: nil,
            behavioralExecutionSkipped: true,
            outputDirectory: outputDirectory,
            error: message
        )
    }

    private static func emitJSON(_ report: HeadlessRecoverBuildReport) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(report) {
            FileHandle.standardOutput.write(data)
            FileHandle.standardOutput.write(Data("\n".utf8))
        }
    }
}
