import CryptoKit
import Foundation

// MARK: - Swift Metadata Persistence & Source ZIP Export Support

@MainActor
extension ResearchCoordinator {
    /// Persists `Analysis/Swift/swift_metadata.json` and localized Swift metadata evidence
    /// whenever `SwiftMetadataAnalyzer.hasSwiftMetadata(at:)` is true for the project target.
    func persistSwiftMetadataIfApplicable(projectID: String) async {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return }
        let project = projects[index]
        let sourceURL = URL(fileURLWithPath: project.sourcePath).standardizedFileURL
        let projectDirectory = sourceURL.deletingLastPathComponent()
        let swiftMetadataURL = projectDirectory.appendingPathComponent("Analysis/Swift/swift_metadata.json")
        let facts = project.facts
        let cancellationToken = processCancellationToken

        let alreadyRecorded = project.evidence.contains { $0.title == "Swift 元数据恢复完成" }
        if alreadyRecorded, FileManager.default.fileExists(atPath: swiftMetadataURL.path) {
            return
        }

        let hasSwift = await Task.detached(priority: .utility) {
            SwiftMetadataAnalyzer.hasSwiftMetadata(at: sourceURL)
        }.value
        guard hasSwift else { return }
        if cancelRequested || cancellationToken.isCancelled { return }

        do {
            let report: SwiftMetadataReport = try await Task.detached(priority: .utility) {
                let inspected = try SwiftMetadataAnalyzer.inspect(
                    targetURL: sourceURL,
                    facts: facts,
                    cancellationToken: cancellationToken
                )
                _ = try SwiftMetadataAnalyzer.persist(inspected, projectDirectory: projectDirectory)
                return inspected
            }.value

            if cancelRequested || cancellationToken.isCancelled { return }
            guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return }

            let evidenceID = "swift-metadata-\(report.binarySHA256)"
            let detail = "恢复 \(report.types.count) 个类型、\(report.protocols.count) 个协议、\(report.conformances.count) 条一致性（\(report.swift5SectionsPresent.count) 个 __swift5_* 节）；已保存 Analysis/Swift/swift_metadata.json。"
            let evidence = Evidence(
                id: evidenceID,
                kind: .derived,
                title: "Swift 元数据恢复完成",
                detail: detail,
                source: "SwiftMetadataAnalyzer / \(SwiftMetadataAnalyzer.schemaVersion)；Analysis/Swift/swift_metadata.json",
                provenance: EvidenceProvenance(
                    projectID: projectID,
                    binarySHA256: report.binarySHA256,
                    imageUUID: facts?.imageUUID,
                    architecture: report.architecture,
                    tool: "SwiftMetadataAnalyzer",
                    toolVersion: SwiftMetadataAnalyzer.schemaVersion
                )
            )

            projects[latest].evidence.removeAll {
                $0.id == evidenceID || ($0.kind == .unresolved && $0.title == "Swift 元数据检查未完成")
            }
            projects[latest].evidence.append(evidence)
            if !projects[latest].completedStages.contains("Swift 元数据") {
                projects[latest].completedStages.append("Swift 元数据")
            }
            if let plan = projects[latest].orchestrationState?.autonomousPlan {
                projects[latest].orchestrationState?.autonomousPlan = AutonomousResearchPlanner.updatePlanWithEvidence(
                    plan: plan,
                    newEvidence: [evidence],
                    observations: []
                )
            }
            persist(&projects[latest])
        } catch is CancellationError {
            return
        } catch ProcessRunnerError.cancelled {
            return
        } catch {
            guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return }
            let failureID = "swift-metadata-failed-\(projectID)"
            projects[latest].evidence.removeAll { $0.id == failureID }
            projects[latest].evidence.append(Evidence(
                id: failureID,
                kind: .unresolved,
                title: "Swift 元数据检查未完成",
                detail: error.localizedDescription,
                source: "SwiftMetadataAnalyzer"
            ))
            persist(&projects[latest])
        }
    }

    /// Exports a multi-language candidate `sourcecode.zip` (+ sibling `delivery-manifest.json`)
    /// inside the project directory for GUI menu/toolbar export actions.
    @discardableResult
    func exportSourceZip(projectID: String? = nil) async -> URL? {
        guard !isExporting else { return nil }
        guard let targetID = projectID ?? selectedID,
              let index = projects.firstIndex(where: { $0.id == targetID }) else {
            errorMessage = UnbinL10n.t("Export failed: project not found.", "导出失败：未找到指定的分析项目。")
            return nil
        }
        guard projects[index].facts != nil else {
            errorMessage = UnbinL10n.t("Export failed: finish target inspection first.", "导出失败：该项目尚未完成文件识别。")
            return nil
        }
        isExporting = true
        defer { isExporting = false }

        let project = projects[index]
        let sourceURL = URL(fileURLWithPath: project.sourcePath).standardizedFileURL
        let projectDir = sourceURL.deletingLastPathComponent()
        let zipURL = projectDir.appendingPathComponent("\(project.name)-sourcecode.zip")

        do {
            let result = try await Task.detached(priority: .userInitiated) {
                try SourceZipExportSupport.packageWithManifestSidecar(
                    targetURL: sourceURL,
                    outputZipURL: zipURL,
                    runNonExecutingChecks: true
                )
            }.value
            return URL(fileURLWithPath: result.archivePath)
        } catch {
            errorMessage = UnbinL10n.t(
                "Export source ZIP failed: \(error.localizedDescription)",
                "导出源码 ZIP 失败：\(error.localizedDescription)"
            )
            return nil
        }
    }
}

enum SourceZipExportSupport {
    /// Packages `outputZipURL` via `MultiLanguageSourceZipPackager.package` and also writes
    /// a sibling `delivery-manifest.json` next to the archive inside the same directory.
    static func packageWithManifestSidecar(
        targetURL: URL,
        outputZipURL: URL,
        runNonExecutingChecks: Bool
    ) throws -> MultiLanguageSourceZipResult {
        let result = try MultiLanguageSourceZipPackager.package(
            targetURL: targetURL,
            outputZipURL: outputZipURL,
            runNonExecutingChecks: runNonExecutingChecks
        )
        let manifestURL = outputZipURL.standardizedFileURL
            .deletingLastPathComponent()
            .appendingPathComponent("delivery-manifest.json")
        if manifestURL.path != outputZipURL.standardizedFileURL.path {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let data = try encoder.encode(result.manifest)
            try data.write(to: manifestURL, options: .atomic)
        }
        return result
    }
}

enum SourceZipExportCLI {
    struct CLIErrorPayload: Codable {
        var error: String
        var usage: String
    }

    static func runCLI(args: [String]) async -> Int32 {
        var binaryPath: String?
        var outputZipPath: String?
        var outputDirPath: String?
        var runChecks = true
        var targetID: String?

        var i = 0
        while i < args.count {
            let arg = args[i]
            if (arg == "--binary" || arg == "--target-path"), i + 1 < args.count {
                binaryPath = args[i + 1]; i += 2
            } else if (arg == "--output" || arg == "--output-zip"), i + 1 < args.count {
                outputZipPath = args[i + 1]; i += 2
            } else if arg == "--output-dir", i + 1 < args.count {
                outputDirPath = args[i + 1]; i += 2
            } else if (arg == "--target" || arg == "--target-id"), i + 1 < args.count {
                targetID = args[i + 1]; i += 2
            } else if arg == "--skip-checks" {
                runChecks = false; i += 1
            } else if arg == "--project-root", i + 1 < args.count {
                i += 2
            } else {
                i += 1
            }
        }

        let usage = "Usage: RevoReverse cli export-source-zip (--binary <path> | --project-root <dir> [--target-id <id>]) (--output <zip-path> | --output-dir <dir>) [--skip-checks]"

        var resolvedBinaryURL = binaryPath.map { URL(fileURLWithPath: $0) }
        if resolvedBinaryURL == nil, args.contains("--project-root") {
            if let targets = try? await WorkbenchMCPCLI.loadTargets(from: args) {
                let picked = targetID.flatMap { tid in targets.first(where: { $0.id == tid }) } ?? targets.first
                resolvedBinaryURL = picked?.binaryURL
            }
        }

        let resolvedZipURL: URL?
        if let outputZipPath {
            resolvedZipURL = URL(fileURLWithPath: outputZipPath)
        } else if let outputDirPath {
            resolvedZipURL = URL(fileURLWithPath: outputDirPath, isDirectory: true)
                .appendingPathComponent("sourcecode.zip")
        } else {
            resolvedZipURL = nil
        }

        guard let binaryURL = resolvedBinaryURL, let zipURL = resolvedZipURL else {
            emitJSON(CLIErrorPayload(error: "Missing required --binary or --output/--output-dir argument.", usage: usage))
            return 2
        }

        do {
            let result = try SourceZipExportSupport.packageWithManifestSidecar(
                targetURL: binaryURL,
                outputZipURL: zipURL,
                runNonExecutingChecks: runChecks
            )
            emitJSON(result)
            return 0
        } catch {
            emitJSON(CLIErrorPayload(error: error.localizedDescription, usage: usage))
            return 1
        }
    }

    private static func emitJSON<T: Encodable>(_ value: T) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(value) {
            FileHandle.standardOutput.write(data)
            FileHandle.standardOutput.write(Data("\n".utf8))
        }
    }
}
