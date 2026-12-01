import Foundation
import CryptoKit

struct ZipPackagingRequest: Codable {
    var project: StudyProject
    var projectDirectory: URL
    var outputURL: URL
}

struct PackagedFileRecord: Codable, Equatable {
    var path: String
    var bytes: Int64
    var sha256: String
}

struct EvidenceProvenanceRecord: Codable {
    var id: String
    var kind: String
    var source: String
    var timestamp: String
    var provenance: EvidenceProvenance?
}

struct ZipPackagingResult: Codable, Equatable {
    var archiveURL: URL
    var archiveSHA256: String
    var archiveBytes: Int64
    var entryCount: Int
    var files: [PackagedFileRecord]
}

struct OrchestrationExport: Codable {
    var projectID: String
    var status: String
    var state: ResearchOrchestratorState?
}

struct ModelUsageExport: Codable {
    var projectID: String
    var accountingMode: String
    var currencyCost: String
    var maximumTokens: Int?
    var providerReportedTokens: Int
    var estimatedOrInFlightTokens: Int
    var conservativelyAccountedTokens: Int?
    var remainingTokens: Int?
    var unknownUsageCount: Int
    var providerUsageUnavailableCount: Int
    var budgetRejectedCount: Int
    var unmeteredHistoryActionIDs: [String]
    var entries: [ModelUsageBudgetEntry]
}

struct DifferentialArchiveIndex {
    var count: Int
    var artifactsByEvidenceID: [String: DifferentialExecutionArtifact]
}

struct AnalysisStatusEntry: Encodable {
    var status: String
    var detail: String
}

struct AnalysisStatusReport: Encodable {
    var staticAnalysis: AnalysisStatusEntry
    var dynamicAnalysis: AnalysisStatusEntry
    var stateLearning: AnalysisStatusEntry
    var coverage: AnalysisStatusEntry
    var constraintSolving: AnalysisStatusEntry
    var cegis: AnalysisStatusEntry
    var semanticAnalysis: AnalysisStatusEntry
}

enum ZipPackagingError: LocalizedError, Equatable {
    case projectNotReady
    case sourceOutsideProject
    case unsafeProjectPath(String)
    case missingRequiredEntries([String])
    case forbiddenTargetContent(String)
    case invalidArchive(String)

    var errorDescription: String? {
        switch self {
        case .projectNotReady: "研究项目尚无可导出的文件识别结果。"
        case .sourceOutsideProject: "待导出项目路径不属于指定的研究目录。"
        case .unsafeProjectPath(let path): "项目结果包含符号链接，拒绝读取或打包项目目录之外的内容：\(path)"
        case .missingRequiredEntries(let entries): "ZIP 缺少必需成果：\(entries.joined(separator: ", "))"
        case .forbiddenTargetContent(let path): "ZIP 中发现不应分发的目标内容：\(path)"
        case .invalidArchive(let reason): "ZIP 校验失败：\(reason)"
        }
    }
}

/// Builds a human-readable offline package from persisted project data. The imported
/// application is never copied into the export and generated pseudocode is labeled.
enum ZipPackagingSkill {
    static func package(_ request: ZipPackagingRequest) throws -> ZipPackagingResult {
        var normalizedRequest = request
        if let orchestrationState = request.project.orchestrationState {
            do {
                normalizedRequest.project.orchestrationState = try ResearchOrchestrator(
                    restoring: orchestrationState).state
            } catch {
                throw ZipPackagingError.invalidArchive("研究调度状态无效：\(error.localizedDescription)")
            }
        }
        return try packageValidated(normalizedRequest)
    }

    private static func packageValidated(_ request: ZipPackagingRequest) throws -> ZipPackagingResult {
        guard let facts = request.project.facts else { throw ZipPackagingError.projectNotReady }
        let projectDirectory = request.projectDirectory.resolvingSymlinksInPath().standardizedFileURL
        let sourceURL = URL(fileURLWithPath: request.project.sourcePath).standardizedFileURL
        guard sourceURL.deletingLastPathComponent() == projectDirectory else { throw ZipPackagingError.sourceOutsideProject }
        try rejectSymlinkComponents(from: projectDirectory, to: sourceURL)
        if facts.format == "iOS 应用归档" {
            let sourceValues = try sourceURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard sourceValues.isRegularFile == true, let fileSize = sourceValues.fileSize,
                  fileSize == facts.bytes, try sha256File(sourceURL) == facts.sha256 else {
                throw ZipPackagingError.invalidArchive("IPA 文件已改变，或其字节数/归档哈希与导入记录不符")
            }
        }
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)

        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis", isDirectory: true)
        try rejectSymlinkComponents(from: projectDirectory, to: analysisDirectory)

        let buildRoot = projectDirectory.appendingPathComponent(".package-\(UUID().uuidString)", isDirectory: true)
        let exportRoot = buildRoot.appendingPathComponent("export", isDirectory: true)
        let stagedArchive = buildRoot.appendingPathComponent("package.zip")
        defer { try? FileManager.default.removeItem(at: buildRoot) }
        try FileManager.default.createDirectory(at: exportRoot, withIntermediateDirectories: true)

        try write(JSONEncoder.revo.encode(request.project.evidence), to: exportRoot.appendingPathComponent("evidence.json"))
        try write(JSONEncoder.revo.encode(facts), to: exportRoot.appendingPathComponent("binary-info.json"))
        try write(JSONEncoder.revo.encode(OrchestrationExport(projectID: request.project.id,
            status: request.project.orchestrationState == nil ? "NOT_RUN" : "PERSISTED",
            state: request.project.orchestrationState)), to: exportRoot.appendingPathComponent("orchestration.json"))
        let usageLedger = request.project.orchestrationState?.modelTokenBudget
        let usageExport = ModelUsageExport(projectID: request.project.id,
            accountingMode: usageLedger?.maximumTokens == nil ? "TRACKING_ONLY" : "TOKEN_LIMIT",
            currencyCost: "NOT_AVAILABLE",
            maximumTokens: usageLedger?.maximumTokens,
            providerReportedTokens: usageLedger?.providerReportedTokens ?? 0,
            estimatedOrInFlightTokens: usageLedger?.estimatedOrInFlightTokens ?? 0,
            conservativelyAccountedTokens: usageLedger?.conservativelyAccountedTokens,
            remainingTokens: usageLedger?.remainingTokens,
            unknownUsageCount: usageLedger?.unknownCount ?? 0,
            providerUsageUnavailableCount: usageLedger?.providerUsageUnavailableCount ?? 0,
            budgetRejectedCount: usageLedger?.budgetRejectedCount ?? 0,
            unmeteredHistoryActionIDs: usageLedger?.unmeteredHistoryActionIDs ?? [],
            entries: usageLedger?.entries ?? [])
        try write(JSONEncoder.revo.encode(usageExport), to: exportRoot.appendingPathComponent("model-usage.json"))
        try write(JSONEncoder.revo.encode(provenance(from: request.project.evidence)), to: exportRoot.appendingPathComponent("evidence/provenance.json"))
        try write(JSONEncoder.revo.encode(request.project.evidence.filter { $0.kind == .observed }),
                  to: exportRoot.appendingPathComponent("evidence/observed.json"))
        try write(JSONEncoder.revo.encode(request.project.evidence.filter { $0.kind == .derived }),
                  to: exportRoot.appendingPathComponent("evidence/derived.json"))
        try write(JSONEncoder.revo.encode(request.project.evidence.filter { $0.kind == .verified }),
                  to: exportRoot.appendingPathComponent("evidence/verified.json"))
        try write(JSONEncoder.revo.encode(request.project.evidence.filter { $0.kind == .inferred }),
                  to: exportRoot.appendingPathComponent("evidence/inferred.json"))
        try write(JSONEncoder.revo.encode(request.project.evidence.filter { $0.kind == .unresolved }),
                  to: exportRoot.appendingPathComponent("evidence/unresolved.json"))

        let ghidraDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let ghidraJSON = ghidraDirectory.appendingPathComponent("functions.json")
        try rejectSymlinkComponents(from: projectDirectory, to: ghidraJSON)
        var ghidra: GhidraResult?
        if FileManager.default.fileExists(atPath: ghidraJSON.path) {
            let values = try ghidraJSON.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true, let fileSize = values.fileSize,
                  fileSize > 0, fileSize <= 128 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("Ghidra functions.json 不是普通文件或超过 128 MiB 上限")
            }
            let data = try Data(contentsOf: ghidraJSON, options: [.mappedIfSafe])
            guard data.count <= 128 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("Ghidra functions.json 读取期间超过 128 MiB 上限")
            }
            let result = try JSONDecoder().decode(GhidraResult.self, from: data)
            let hasMatchingEvidence = request.project.evidence.contains { evidence in
                guard evidence.kind == .derived, evidence.title == "Ghidra 函数恢复完成",
                      let provenance = evidence.provenance else { return false }
                return provenance.projectID == request.project.id
                    && provenance.binarySHA256 == result.sha256
                    && provenance.imageUUID == facts.imageUUID
                    && provenance.architecture == (result.analysisArchitecture ?? facts.architectures.first)
                    && provenance.analysisSliceSHA256 == result.analysisSliceSHA256
                    && provenance.tool == "Ghidra Headless"
                    && provenance.toolVersion == "12.2"
            }
            let imageMatchesSource: Bool
            switch facts.format {
            case "Mach-O":
                imageMatchesSource = result.sha256 == facts.sha256
            case "iOS 应用归档":
                // Validate the container above and compare Ghidra against the exact
                // extracted main image captured during intake.
                guard let executableSHA256 = facts.executableSHA256 else {
                    throw ZipPackagingError.invalidArchive("此项目未记录 IPA 主程序哈希；请重新导入该 IPA 后再导出")
                }
                imageMatchesSource = executableSHA256 == result.sha256
            default:
                imageMatchesSource = false
            }
            guard result.schemaVersion == 1, imageMatchesSource, hasMatchingEvidence else {
                throw ZipPackagingError.invalidArchive("Ghidra 函数结果缺少与当前二进制匹配的分析证据")
            }
            ghidra = result
            let destination = exportRoot.appendingPathComponent("static-analysis/ghidra/functions.json")
            try write(data, to: destination)
            let graphRoutes = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
                .route(signalTrigger: "static.callgraph.required")
            guard graphRoutes.contains(where: { $0.id == "call-graph-analysis" }) else {
                throw SkillRegistryError.missingManifest("call-graph-analysis")
            }
            guard case .callGraph(let callGraph) = try SkillExecutor.execute(.callGraphAnalysis(result)) else {
                throw SkillExecutionError.invalidInputForSkill("call-graph-analysis-output")
            }
            try write(JSONEncoder.revo.encode(callGraph),
                      to: exportRoot.appendingPathComponent("static-analysis/callgraph.json"))
            let pseudocodeSource = ghidraDirectory.appendingPathComponent("source-like", isDirectory: true)
            try rejectSymlinkComponents(from: projectDirectory, to: pseudocodeSource)
            if FileManager.default.fileExists(atPath: pseudocodeSource.path) {
                try rejectSymlinksInTree(pseudocodeSource)
                let pseudocodeDestination = exportRoot.appendingPathComponent("source-like/functions", isDirectory: true)
                try FileManager.default.createDirectory(at: pseudocodeDestination.deletingLastPathComponent(), withIntermediateDirectories: true)
                try FileManager.default.copyItem(at: pseudocodeSource, to: pseudocodeDestination)
            }
        }

        let automataArtifacts = try packageActiveAutomata(project: request.project, facts: facts,
            projectDirectory: projectDirectory, exportRoot: exportRoot)
        let activeModelCount = automataArtifacts.count
        let dynamicSliceArtifacts = try packageDynamicSlices(project: request.project, facts: facts,
            projectDirectory: projectDirectory, exportRoot: exportRoot)
        let dynamicSliceCount = dynamicSliceArtifacts.count
        let traceCorrelationCount = try packageFridaPcodeCorrelations(project: request.project, facts: facts,
            projectDirectory: projectDirectory, exportRoot: exportRoot)
        let differentialIndex = try packageDifferentialExecutions(project: request.project, facts: facts,
            ghidra: ghidra,
            projectDirectory: projectDirectory, exportRoot: exportRoot)
        let executionTraceCount = try packageExecutionTraces(project: request.project, facts: facts,
            projectDirectory: projectDirectory, exportRoot: exportRoot,
            differentialArtifactsByEvidenceID: differentialIndex.artifactsByEvidenceID)
        let differentialCount = differentialIndex.count
        let constraintPackage = try packageConstraintSolving(project: request.project, facts: facts,
            ghidra: ghidra, projectDirectory: projectDirectory, exportRoot: exportRoot)
        let constraintArtifactHashes = constraintPackage.hashes
        let constraintCandidateCount = constraintPackage.artifacts.count
        let cegisPackage = try packageCEGIS(project: request.project, facts: facts, ghidra: ghidra,
            projectDirectory: projectDirectory, exportRoot: exportRoot,
            validatedConstraintArtifactHashes: constraintArtifactHashes)
        let cegisCount = cegisPackage.artifacts.count
        let analysisArtifacts = AnalysisArtifacts.load(projectDirectory: projectDirectory)
        let reconstructedCount = try packageReconstructedSources(project: request.project, facts: facts,
            ghidra: ghidra, artifacts: analysisArtifacts, exportRoot: exportRoot)

        let projectJSON: [String: Any] = [
            "formatVersion": 1, "projectID": request.project.id, "name": request.project.name,
            "createdAt": ISO8601DateFormatter().string(from: request.project.createdAt),
            "state": request.project.state.rawValue, "depth": request.project.depth.rawValue,
            "binaryIncluded": false,
            "binarySHA256": facts.sha256,
            "architecture": facts.architectures.first ?? "unknown",
            "ghidraAnalysisArchitecture": ghidra?.analysisArchitecture as Any? ?? NSNull(),
            "ghidraAnalysisSliceSHA256": ghidra?.analysisSliceSHA256 as Any? ?? NSNull(),
            "modelUsageAccounting": usageExport.accountingMode,
            "modelTokenLimit": usageExport.maximumTokens as Any? ?? NSNull(),
            "providerReportedModelTokens": usageExport.providerReportedTokens,
            "estimatedOrInFlightModelTokens": usageExport.estimatedOrInFlightTokens,
            "verifiedFridaPcodeCorrelations": traceCorrelationCount,
            "analysisDossierCount": reconstructedCount,
            "toolchain": ghidra.map { ["/usr/bin/otool", "/usr/bin/nm", "/usr/bin/lipo", "Ghidra language \($0.languageID)"] }
                ?? ["/usr/bin/otool", "/usr/bin/nm", "/usr/bin/lipo"]
        ]
        let projectData = try JSONSerialization.data(withJSONObject: projectJSON, options: [.prettyPrinted, .sortedKeys])
        try write(projectData, to: exportRoot.appendingPathComponent("project.json"))
        try write(startHere(project: request.project, facts: facts, functionCount: ghidra?.functions.count,
                            dynamicSliceCount: dynamicSliceCount, differentialCount: differentialCount,
                            executionTraceCount: executionTraceCount, cegisCount: cegisCount, activeModelCount: activeModelCount,
                            reconstructedCount: reconstructedCount),
                  to: exportRoot.appendingPathComponent("START_HERE.html"), encoding: .utf8)
        try write(summary(project: request.project, facts: facts, ghidra: ghidra, reconstructedCount: reconstructedCount),
                  to: exportRoot.appendingPathComponent("reports/summary.md"), encoding: .utf8)
        try write(architecture(project: request.project, facts: facts, dynamicSliceCount: dynamicSliceCount, differentialCount: differentialCount, constraintCandidateCount: constraintCandidateCount, cegisCount: cegisCount, activeModelCount: activeModelCount, reconstructedCount: reconstructedCount),
                  to: exportRoot.appendingPathComponent("reports/architecture.md"), encoding: .utf8)
        try write(limitations(project: request.project, facts: facts, ghidra: ghidra,
            dynamicSliceCount: dynamicSliceCount, differentialCount: differentialCount,
            executionTraceCount: executionTraceCount, constraintCandidateCount: constraintCandidateCount,
            cegisCount: cegisCount, activeModelCount: activeModelCount, reconstructedCount: reconstructedCount),
                  to: exportRoot.appendingPathComponent("reports/limitations.md"), encoding: .utf8)
        try write("# Coverage\n\nNo imported-app runtime coverage was collected.\n",
                  to: exportRoot.appendingPathComponent("reports/coverage.md"), encoding: .utf8)
        if !automataArtifacts.isEmpty {
            try write(stateModelsReport(artifacts: automataArtifacts),
                      to: exportRoot.appendingPathComponent("reports/state-models.md"), encoding: .utf8)
        }
        if !dynamicSliceArtifacts.isEmpty {
            try write(dynamicSlicesReport(artifacts: dynamicSliceArtifacts),
                      to: exportRoot.appendingPathComponent("reports/dynamic-slices.md"), encoding: .utf8)
        }
        if differentialCount > 0 {
            try write(differentialExecutionsReport(artifacts: Array(differentialIndex.artifactsByEvidenceID.values)),
                      to: exportRoot.appendingPathComponent("reports/differential-executions.md"), encoding: .utf8)
        }
        if constraintCandidateCount > 0 {
            try write(pathConstraintsReport(artifacts: constraintPackage.artifacts),
                      to: exportRoot.appendingPathComponent("reports/path-constraints.md"), encoding: .utf8)
        }
        if cegisCount > 0 {
            try write(synthesizedFunctionsReport(artifacts: cegisPackage.artifacts),
                      to: exportRoot.appendingPathComponent("reports/synthesized-functions.md"), encoding: .utf8)
        }
        if let plan = request.project.orchestrationState?.autonomousPlan {
            try write(plan.toMarkdownReport(facts: facts),
                      to: exportRoot.appendingPathComponent("reports/autonomous-research-plan.md"), encoding: .utf8)
        }
        try packageRecoveredProjectProvenance(
            project: request.project,
            projectDirectory: projectDirectory,
            ghidraJSON: ghidraJSON,
            exportRoot: exportRoot
        )
        try write(try statusReport(project: request.project, ghidra: ghidra,
            dynamicSliceCount: dynamicSliceCount, differentialCount: differentialCount,
            executionTraceCount: executionTraceCount, constraintCandidateCount: constraintCandidateCount,
            cegisCount: cegisCount, activeModelCount: activeModelCount),
                  to: exportRoot.appendingPathComponent("analysis-status.json"))

        let records = try fileRecords(under: exportRoot)
        let manifest: [String: Any] = [
            "formatVersion": 1,
            "generatedAt": ISO8601DateFormatter().string(from: .now),
            "projectID": request.project.id,
            "binarySHA256": facts.sha256,
            "binaryIncluded": false,
            "files": records.map { ["path": $0.path, "bytes": $0.bytes, "sha256": $0.sha256] }
        ]
        let manifestData = try JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .sortedKeys])
        try write(manifestData, to: exportRoot.appendingPathComponent("manifest.json"))

        let packed = try ProcessRunner.run("/usr/bin/ditto",
            ["-c", "-k", "--norsrc", "--noextattr", "--noqtn", "--noacl", "--keepParent", exportRoot.path, stagedArchive.path], timeout: 300)
        guard packed.status == 0 else { throw ZipPackagingError.invalidArchive(String(packed.stderr.suffix(2_000))) }
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", stagedArchive.path], timeout: 30)
        guard listing.status == 0 else { throw ZipPackagingError.invalidArchive("无法读取 ZIP 中央目录") }
        let entries = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
        let required = ["export/START_HERE.html", "export/project.json", "export/binary-info.json",
                        "export/evidence.json", "export/evidence/provenance.json",
                        "export/evidence/observed.json", "export/evidence/derived.json", "export/evidence/verified.json",
                        "export/orchestration.json",
                        "export/model-usage.json", "export/manifest.json",
                        "export/reports/summary.md", "export/reports/limitations.md"]
        let entrySet = Set(entries)
        let missing = required.filter { !entrySet.contains($0) }
        guard missing.isEmpty else { throw ZipPackagingError.missingRequiredEntries(missing) }
        for entry in entries {
            let lower = entry.lowercased()
            if lower.hasSuffix(".ipa") || lower.contains("payload/") || lower.contains("/analysis/ghidra/input/") {
                throw ZipPackagingError.forbiddenTargetContent(entry)
            }
        }
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", stagedArchive.path], timeout: 30)
        guard integrity.status == 0 else { throw ZipPackagingError.invalidArchive(String(integrity.stderr.suffix(2_000))) }

        let destination = request.outputURL.standardizedFileURL
        guard destination.deletingLastPathComponent() == projectDirectory else { throw ZipPackagingError.sourceOutsideProject }
        try rejectSymlinkComponents(from: projectDirectory, to: destination)
        if FileManager.default.fileExists(atPath: destination.path) {
            _ = try FileManager.default.replaceItemAt(destination, withItemAt: stagedArchive)
        } else {
            try FileManager.default.moveItem(at: stagedArchive, to: destination)
        }
        let archiveData = try Data(contentsOf: destination, options: [.mappedIfSafe])
        return ZipPackagingResult(archiveURL: destination,
            archiveSHA256: SHA256.hash(data: archiveData).map { String(format: "%02x", $0) }.joined(),
            archiveBytes: Int64(archiveData.count), entryCount: entries.count, files: records)
    }

    private static func provenance(from evidence: [Evidence]) -> [EvidenceProvenanceRecord] {
        evidence.map { item in
            EvidenceProvenanceRecord(id: item.id, kind: item.kind.rawValue, source: item.source,
                timestamp: ISO8601DateFormatter().string(from: item.timestamp), provenance: item.provenance)
        }
    }


    static func sha256(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    static func rejectSymlinkComponents(from root: URL, to target: URL) throws {
        let rootPath = root.standardizedFileURL.path
        let targetPath = target.standardizedFileURL.path
        let prefix = rootPath.hasSuffix("/") ? rootPath : rootPath + "/"
        guard targetPath == rootPath || targetPath.hasPrefix(prefix) else {
            throw ZipPackagingError.sourceOutsideProject
        }
        let relativePath = targetPath == rootPath ? "" : String(targetPath.dropFirst(prefix.count))
        var current = root
        for component in relativePath.split(separator: "/") {
            current.appendPathComponent(String(component))
            guard FileManager.default.fileExists(atPath: current.path) else { continue }
            let values = try current.resourceValues(forKeys: [.isSymbolicLinkKey])
            if values.isSymbolicLink == true { throw ZipPackagingError.unsafeProjectPath(current.path) }
        }
    }

    static func rejectSymlinksInTree(_ root: URL) throws {
        guard FileManager.default.fileExists(atPath: root.path) else { return }
        guard let enumerator = FileManager.default.enumerator(at: root,
            includingPropertiesForKeys: [.isSymbolicLinkKey], options: []) else {
            throw ZipPackagingError.invalidArchive("无法检查项目分析目录中的符号链接")
        }
        for case let url as URL in enumerator {
            try rejectSymbolicLink(at: url)
        }
    }

    static func rejectSymbolicLink(at url: URL) throws {
        let values = try url.resourceValues(forKeys: [.isSymbolicLinkKey])
        if values.isSymbolicLink == true { throw ZipPackagingError.unsafeProjectPath(url.path) }
    }

    static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func sha256File(_ url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while let chunk = try handle.read(upToCount: 4 * 1_024 * 1_024), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }


    static func fileRecords(under root: URL) throws -> [PackagedFileRecord] {
        guard let enumerator = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey]) else {
            throw ZipPackagingError.invalidArchive("无法遍历暂存成果目录")
        }
        var records: [PackagedFileRecord] = []
        for case let file as URL in enumerator {
            let values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true else { continue }
            let data = try Data(contentsOf: file, options: [.mappedIfSafe])
            let rootPath = root.standardizedFileURL.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            let filePath = file.standardizedFileURL.path
            let prefix = "/" + rootPath + "/"
            guard filePath.hasPrefix(prefix) else { throw ZipPackagingError.invalidArchive("成果文件越过暂存目录边界") }
            let relative = String(filePath.dropFirst(prefix.count))
            records.append(PackagedFileRecord(path: relative, bytes: Int64(values.fileSize ?? data.count),
                sha256: SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()))
        }
        return records.sorted { $0.path < $1.path }
    }

    static func write(_ data: Data, to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url, options: .atomic)
    }

    static func write(_ text: String, to url: URL, encoding: String.Encoding) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try text.write(to: url, atomically: true, encoding: encoding)
    }


    static func count(_ kind: EvidenceKind, _ evidence: [Evidence]) -> Int {
        evidence.filter { $0.kind == kind }.count
    }

    static func html(_ value: String) -> String {
        value.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&#39;")
    }
}
