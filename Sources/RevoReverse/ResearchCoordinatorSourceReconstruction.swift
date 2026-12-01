import Foundation
import CryptoKit

@MainActor
extension ResearchCoordinator {
    /// Stage D/E/F Coordinator Entrypoint: Generates a standalone compilable C project from
    /// persisted Ghidra decompilation, runs real `make`/`clang` with bounded auto-repair,
    /// optionally runs authorized bounded behavioral verification, exports a standalone source
    /// ZIP (independent of Unbin), and persists an honest Evidence record to SQLite.
    @discardableResult
    func generateAndBuildRecoveredProject(projectID: String,
                                          behaviorTestArguments: [[String]] = [],
                                          behaviorTestSpecs: [BehaviorTestSpec] = [],
                                          executionAuthorized: Bool = false) async throws -> (report: ReconstructionBuildReport, zipURL: URL) {
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[index].facts else {
            throw engineDispatchError("研究项目尚未完成基础文件识别。")
        }
        if facts.encrypted == true {
            throw engineDispatchError("Mach-O 检测到 cryptid=1 加密镜像；拒绝从密文生成可编译工程。")
        }
        if executionAuthorized {
            let eligibility = RecoveredBehaviorVerificationGate.evaluate(project: projects[index])
            if let reason = eligibility.ineligibilityReason {
                throw engineDispatchError(reason)
            }
        }
        let sourceURL = URL(fileURLWithPath: projects[index].sourcePath).standardizedFileURL
        let projectDirectory = sourceURL.deletingLastPathComponent()
        let ghidraData = try readBoundedProjectArtifact("Analysis/Ghidra/functions.json",
                                                        projectDirectory: projectDirectory,
                                                        maximumBytes: 128 * 1_024 * 1_024)
        let analysis = try JSONDecoder.revo.decode(GhidraResult.self, from: ghidraData)
        let isIPA = facts.format == "iOS 应用归档" || sourceURL.pathExtension.lowercased() == "ipa"
        let expectedImageSHA256 = isIPA ? facts.executableSHA256 : facts.sha256
        guard let expectedImageSHA256, analysis.sha256 == expectedImageSHA256 else {
            let expectedPrefix = (expectedImageSHA256 ?? "未知").prefix(12)
            throw engineDispatchError("Ghidra 分析产物 SHA-256（\(analysis.sha256.prefix(12))）与当前目标二进制（\(expectedPrefix)）不一致，拒绝生成源码工程。")
        }
        let ghidraAnalysisSHA256 = SHA256.hash(data: ghidraData).map { String(format: "%02x", $0) }.joined()
        let ghidraEvidenceIDs = Array(Set(projects[index].evidence.compactMap { ev -> String? in
            let isGhidra = (ev.provenance?.tool?.localizedCaseInsensitiveContains("ghidra") == true)
                || ev.source.localizedCaseInsensitiveContains("ghidra")
            let binaryMatches = (ev.provenance?.binarySHA256 == nil)
                || (ev.provenance?.binarySHA256 == expectedImageSHA256)
                || (ev.provenance?.binarySHA256 == facts.sha256)
            return (isGhidra && binaryMatches) ? ev.id : nil
        })).sorted()
        let projectName = projects[index].name

        let analysisDir = projectDirectory.appendingPathComponent("Analysis", isDirectory: true)
        let recoveredDir = analysisDir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let stagingDir = analysisDir.appendingPathComponent(".RecoveredProject-staging-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: stagingDir) }

        var extractedIPAMachOURL: URL?
        defer {
            if let extractedIPAMachOURL {
                try? FileManager.default.removeItem(at: extractedIPAMachOURL)
            }
        }
        let machoBinaryURL: URL
        if isIPA {
            let tempMachO = FileManager.default.temporaryDirectory
                .appendingPathComponent("revo-ipa-reconstruct-\(UUID().uuidString)")
            let extractedSHA = try StaticAnalyzer.extractIPAMainExecutable(from: sourceURL, to: tempMachO)
            extractedIPAMachOURL = tempMachO
            guard extractedSHA == expectedImageSHA256 else {
                throw engineDispatchError("IPA 提取出的主程序 SHA-256（\(extractedSHA.prefix(12))）与导入记录（\(expectedImageSHA256.prefix(12))）不一致，拒绝生成源码工程。")
            }
            machoBinaryURL = tempMachO
        } else {
            machoBinaryURL = sourceURL
        }

        let artifacts = AnalysisArtifacts.load(projectDirectory: projectDirectory)
        let projectProposals = (try? store.proposals(forProjectID: projectID)) ?? []
        let projectAnnotations = Dictionary(
            ((try? store.annotations(forProjectID: projectID)) ?? []).map { ($0.targetAddress, $0) },
            uniquingKeysWith: { _, latest in latest }
        )
        let generated = try SourceProjectGenerator.generate(
            projectName: projectName,
            facts: facts,
            analysis: analysis,
            outputDirectory: stagingDir,
            artifacts: artifacts,
            evidence: projects[index].evidence,
            sourceBinaryURL: machoBinaryURL,
            proposals: projectProposals,
            annotations: projectAnnotations
        )
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: projectName,
            facts: facts,
            originalBinaryURL: sourceURL,
            behaviorTestArguments: behaviorTestArguments,
            behaviorTestSpecs: behaviorTestSpecs,
            executionAuthorized: executionAuthorized,
            maxRepairIterations: 3,
            ghidraAnalysisSHA256: ghidraAnalysisSHA256,
            ghidraEvidenceIDs: ghidraEvidenceIDs
        )

        // Transactional replacement: only replace existing RecoveredProject, ZIP, and provenance
        // receipt when build succeeds or when no prior RecoveredProject exists, preserving prior
        // working results and provenance chain consistency on failure.
        let fm = FileManager.default
        let shouldPublishArtifacts = report.buildSucceeded || !fm.fileExists(atPath: recoveredDir.path)
        let targetForReport: URL
        if shouldPublishArtifacts {
            if fm.fileExists(atPath: recoveredDir.path) {
                _ = try fm.replaceItemAt(recoveredDir, withItemAt: stagingDir)
            } else {
                try fm.moveItem(at: stagingDir, to: recoveredDir)
            }
            targetForReport = recoveredDir
        } else {
            targetForReport = stagingDir
        }

        let reportFileData = try Data(contentsOf: targetForReport.appendingPathComponent("reconstruction.json"), options: [.mappedIfSafe])
        let reportSHA256 = SHA256.hash(data: reportFileData).map { String(format: "%02x", $0) }.joined()

        let safeName = projectName
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
            .joined(separator: "_")
        let zipName = "\(safeName.isEmpty ? "RecoveredProject" : safeName)-RecoveredSource.zip"
        let zipURL = projectDirectory.appendingPathComponent(zipName)

        let evidenceID: String
        let zipDetailSummary: String
        if shouldPublishArtifacts {
            let zipMeta = try SourceProjectGenerator.exportStandaloneZIP(projectDirectory: targetForReport, outputZIP: zipURL)
            evidenceID = "recovered-project-\(projectID)-\(zipMeta.sha256.prefix(12))"
            let provenanceReceipt = RecoveredProjectProvenanceReceipt(
                projectID: projectID,
                projectName: projectName,
                sourceBinarySHA256: facts.sha256,
                ghidraAnalysisSHA256: ghidraAnalysisSHA256,
                ghidraEvidenceIDs: ghidraEvidenceIDs,
                sourceFileDigests: report.sourceFileDigests,
                behaviorCasesDigest: report.behaviorCasesDigest,
                reportSHA256: reportSHA256,
                evidenceID: evidenceID,
                zipFileName: zipURL.lastPathComponent,
                zipSHA256: zipMeta.sha256,
                zipBytes: zipMeta.bytes,
                exportedAt: .now
            )
            let receiptData = try JSONEncoder.revo.encode(provenanceReceipt)
            try receiptData.write(to: analysisDir.appendingPathComponent("RecoveredProject-provenance.json"), options: .atomic)
            zipDetailSummary = "独立源码 ZIP：\(zipURL.lastPathComponent)（SHA-256：\(zipMeta.sha256)）"
        } else {
            evidenceID = "recovered-project-failed-\(projectID)-\(reportSHA256.prefix(12))"
            zipDetailSummary = "已保留先前可编译的 RecoveredProject、ZIP 与溯源清单（未覆盖）"
        }

        let sideEffectCaseCount = report.behaviorCases.filter { !$0.fileComparisons.isEmpty }.count
        let sideEffectSummary = sideEffectCaseCount > 0 ? "（含 \(sideEffectCaseCount) 项文件副作用对照）" : ""
        let behaviorDigestSummary = report.behaviorCasesDigest.map { "，行为用例摘要：\($0.prefix(12))" } ?? ""
        let matchedCaseCount = report.behaviorCases.filter(\.matched).count

        // Enforce Observed-before-Verified: only record Observed when explicit execution
        // authorization was granted and bounded differential runs actually executed.
        let observedBehaviorEvidence: Evidence?
        if executionAuthorized && !report.behaviorCases.isEmpty {
            let observedID = "recovered-project-observed-\(projectID)-\((report.behaviorCasesDigest ?? reportSHA256).prefix(12))"
            observedBehaviorEvidence = Evidence(
                id: observedID,
                kind: .observed,
                title: "独立恢复工程行为对照观察（\(matchedCaseCount)/\(report.behaviorCases.count)）",
                detail: "在明确执行授权下完成 \(report.behaviorCases.count) 组有限输入差分执行观察（\(matchedCaseCount)/\(report.behaviorCases.count) 项一致\(sideEffectSummary)\(behaviorDigestSummary)）；仅证明所测有限输入行为，不代表全部输入等价或授予额外执行权限。",
                source: "SourceProjectGenerator / Bounded Differential Execution (Authorized)",
                provenance: EvidenceProvenance(
                    projectID: projectID,
                    binarySHA256: facts.sha256,
                    imageUUID: facts.imageUUID,
                    architecture: facts.architectures.first,
                    tool: "SourceProjectGenerator + ProcessRunner",
                    toolVersion: "1.0",
                    relatedEvidenceIDs: ghidraEvidenceIDs,
                    verificationScope: "bounded-\(report.behaviorCases.count)-cases",
                    analysisSliceSHA256: ghidraAnalysisSHA256
                )
            )
        } else {
            observedBehaviorEvidence = nil
        }

        let evidenceKind: EvidenceKind
        switch report.status {
        case .behaviorVerifiedBounded:
            // Never mark Verified without a matching Observed execution record and explicit authorization.
            if observedBehaviorEvidence != nil
                && executionAuthorized
                && !report.behaviorCases.isEmpty
                && report.behaviorCases.allSatisfy(\.matched) {
                evidenceKind = .verified
            } else {
                evidenceKind = .derived
            }
        case .buildVerified:
            evidenceKind = .derived
        case .partiallyReconstructed, .researchOnly, .unsupported:
            evidenceKind = .unresolved
        }

        let relatedIDs = ghidraEvidenceIDs + (observedBehaviorEvidence.map { [$0.id] } ?? [])
        let skipDetail: String
        if let cov = report.coverageSummary {
            let pct = Int((cov.userFunctionCoverage * 100).rounded())
            skipDetail = "恢复 \(report.recoveredFunctionCount)/\(cov.userFunctionTotal) 个用户函数（覆盖率 \(pct)%，桩/跳板 \(cov.systemThunkOrStubCount)、加密不可读 \(cov.encryptedUnreadableCount)、反编译失败 \(cov.decompilationFailedCount)、严重警告 \(cov.fatalDecompilerWarningCount)），产物状态 \(cov.artifactCompleteness.rawValue)"
        } else {
            skipDetail = "恢复 \(report.recoveredFunctionCount) 个函数（跳过 \(report.skippedFunctionCount) 个函数）"
        }
        let evidence = Evidence(
            id: evidenceID,
            kind: evidenceKind,
            title: "独立可编译源码工程重建：\(report.status.rawValue)",
            detail: "\(skipDetail)，源码清单 \(report.sourceFileDigests.count) 个文件，编译\(report.buildSucceeded ? "通过" : "失败")（尝试 \(report.repairAttempts.count) 轮），行为对照 \(matchedCaseCount)/\(report.behaviorCases.count) 项一致\(sideEffectSummary)\(behaviorDigestSummary)。Ghidra 摘要：\(ghidraAnalysisSHA256.prefix(12))，报告 SHA-256：\(reportSHA256)，\(zipDetailSummary)。",
            source: "SourceProjectGenerator / Apple clang",
            provenance: EvidenceProvenance(
                projectID: projectID,
                binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID,
                architecture: facts.architectures.first,
                tool: "SourceProjectGenerator + clang",
                toolVersion: "1.0",
                relatedEvidenceIDs: relatedIDs,
                verificationScope: report.behaviorCases.isEmpty ? "build-only" : "bounded-\(report.behaviorCases.count)-cases",
                analysisSliceSHA256: ghidraAnalysisSHA256
            )
        )
        if let latest = projects.firstIndex(where: { $0.id == projectID }) {
            let recordsToUpsert = (observedBehaviorEvidence.map { [$0] } ?? []) + [evidence]
            for record in recordsToUpsert {
                if let existingIdx = projects[latest].evidence.firstIndex(where: { $0.id == record.id }) {
                    projects[latest].evidence[existingIdx] = record
                } else {
                    projects[latest].evidence.append(record)
                }
            }
            if !projects[latest].completedStages.contains("候选源码工程") {
                projects[latest].completedStages.append("候选源码工程")
            }
            if executionAuthorized && !report.behaviorCases.isEmpty
                && !projects[latest].completedStages.contains("有界行为校验") {
                projects[latest].completedStages.append("有界行为校验")
            }
            projects[latest].updatedAt = .now
            persist(&projects[latest])
        }
        return (report: report, zipURL: zipURL)
    }

    /// Unified end-to-end source reconstruction entrypoint:
    /// Static Analysis (prerequisite) -> optional AI Semantic Recovery (Inferred proposals)
    /// -> Candidate Source Project Generation + Real Clang Build Verification -> ZIP Export.
    /// On user authorization decline, provider misconfiguration, timeout, or invalid model output,
    /// records the exact AI stage outcome and seamlessly falls back to Machine-mode source generation.
    @discardableResult
    func runSourceReconstructionPipeline(
        projectID: String,
        mode: ReconstructionPipelineMode,
        provider: SemanticProviderConfiguration? = nil,
        remoteDataAuthorized: Bool = false,
        maxAIFunctions: Int = 4,
        maximumSemanticTokens: Int? = nil,
        behaviorTestArguments: [[String]] = [],
        executionAuthorized: Bool = false,
        session: URLSession? = nil,
        credentialLookup: SemanticAnalysisSkill.CredentialLookup? = nil,
        onProgress: (@MainActor (String) -> Void)? = nil
    ) async throws -> EndToEndReconstructionResult {
        guard activeReconstructionProjectID == nil else {
            throw engineDispatchError("当前已有源码重建流程正在运行，请等待完成。")
        }
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[initialIndex].facts else {
            throw engineDispatchError("研究项目尚未完成基础文件识别。")
        }
        let logURL = ProjectTerminalLog.url(for: projects[initialIndex].sourcePath)
        activeReconstructionProjectID = projectID
        defer {
            activeReconstructionProjectID = nil
            reconstructionStageLabel = nil
        }

        func reportStage(_ label: String) {
            reconstructionStageLabel = label
            ProjectTerminalLog.append("Pipeline: \(label)", at: logURL)
            onProgress?(label)
        }

        var aiOutcome: PipelineAIStageOutcome = .skippedMachineOnly
        var aiEvidenceIDs: [String] = []
        let proposalIDsBefore = Set(((try? store.proposals(forProjectID: projectID)) ?? []).map(\.id))

        if mode == .machineWithAI {
            let resolvedProvider = provider ?? SemanticProviderPreferences.configuration(defaults: semanticDefaults)
            if let resolvedProvider {
                let isLoopback = SemanticAnalysisSkill.isLoopbackEndpoint(resolvedProvider.endpoint)
                    && !SemanticAnalysisSkill.cliTransports.contains(resolvedProvider.transport)
                if !isLoopback && !remoteDataAuthorized {
                    let reason = "用户未授权本次远程发送（模型：\(resolvedProvider.model)）"
                    reportStage("AI 语义已跳过（未授权），回退机器模式")
                    recordAIStageFallback(
                        projectID: projectID,
                        facts: facts,
                        kind: .observed,
                        stageName: "AI 语义跳过（未授权）",
                        title: "AI 语义阶段已跳过（用户未授权远程发送）",
                        detail: "\(reason)。已按机器模式继续生成候选源码工程。"
                    )
                    aiOutcome = .declinedFallback(reason: reason)
                } else {
                    let boundedCount = max(1, min(12, maxAIFunctions))
                    reportStage("AI 语义恢复（最多 \(boundedCount) 个优先函数 · \(resolvedProvider.model)）")
                    do {
                        let inferred = try await dispatchSemanticAnalysis(
                            projectID: projectID,
                            provider: resolvedProvider,
                            remoteDataAuthorized: remoteDataAuthorized,
                            maximumActions: boundedCount,
                            maximumSemanticTokens: maximumSemanticTokens,
                            applySemanticTokenBudget: maximumSemanticTokens != nil,
                            session: session,
                            credentialLookup: credentialLookup,
                            onProgress: { ev, index in
                                reportStage("AI 语义恢复 (\(index)/\(boundedCount))：\(ev.title)")
                            }
                        )
                        if inferred.isEmpty {
                            let reason = "模型未返回可写入的新增结构化语义结果"
                            reportStage("AI 阶段未产出建议，回退机器模式")
                            recordAIStageFallback(
                                projectID: projectID,
                                facts: facts,
                                kind: .unresolved,
                                stageName: "AI 语义回退（机器模式）",
                                title: "AI 语义阶段未产出有效建议，已回退机器模式",
                                detail: "\(reason)。已自动回退至机器模式继续生成候选源码工程。"
                            )
                            aiOutcome = .failedFallback(reason: reason)
                        } else {
                            aiEvidenceIDs = inferred.map(\.id)
                            let allProposals = (try? store.proposals(forProjectID: projectID)) ?? []
                            let newProposals = allProposals.filter { !proposalIDsBefore.contains($0.id) && $0.origin == .aiSuggested }
                            let returnedModel = inferred.first?.provenance?.toolVersion ?? resolvedProvider.model
                            if let idx = projects.firstIndex(where: { $0.id == projectID }) {
                                if !projects[idx].completedStages.contains("AI 语义恢复") {
                                    projects[idx].completedStages.append("AI 语义恢复")
                                }
                                projects[idx].updatedAt = .now
                                persist(&projects[idx])
                            }
                            aiOutcome = .succeeded(
                                functionCount: inferred.count,
                                proposalCount: newProposals.count,
                                model: returnedModel
                            )
                            reportStage("AI 语义恢复完成（\(inferred.count) 函数 · \(newProposals.count) 条建议）")
                        }
                    } catch {
                        let reason = error.localizedDescription
                        reportStage("AI 语义失败，自动回退机器模式")
                        recordAIStageFallback(
                            projectID: projectID,
                            facts: facts,
                            kind: .unresolved,
                            stageName: "AI 语义回退（机器模式）",
                            title: "AI 语义阶段失败，已回退机器模式",
                            detail: "模型调用失败或超时（\(reason)）。已自动回退至机器模式继续生成候选源码工程。"
                        )
                        aiOutcome = .failedFallback(reason: reason)
                    }
                }
            } else {
                let reason = "未配置可用的 AI 模型服务"
                reportStage("未配置 AI 模型，回退机器模式")
                recordAIStageFallback(
                    projectID: projectID,
                    facts: facts,
                    kind: .unresolved,
                    stageName: "AI 语义回退（机器模式）",
                    title: "AI 语义阶段跳过，已回退机器模式",
                    detail: "\(reason)。请在设置中配置模型；本次已按机器模式继续生成候选源码工程。"
                )
                aiOutcome = .failedFallback(reason: reason)
            }
        } else {
            reportStage("机器模式：跳过 AI，直接生成候选源码工程")
        }

        reportStage("正在生成候选源码工程并执行 clang 编译校验…")
        let (report, zipURL) = try await generateAndBuildRecoveredProject(
            projectID: projectID,
            behaviorTestArguments: behaviorTestArguments,
            executionAuthorized: executionAuthorized
        )
        reportStage("源码重建完成（\(report.status.rawValue)）")

        let allProposalsAfter = (try? store.proposals(forProjectID: projectID)) ?? []
        let createdProposals = allProposalsAfter.filter { !proposalIDsBefore.contains($0.id) && $0.origin == .aiSuggested }
        return EndToEndReconstructionResult(
            mode: mode,
            aiOutcome: aiOutcome,
            aiEvidenceIDs: aiEvidenceIDs,
            createdProposals: createdProposals,
            report: report,
            zipURL: zipURL
        )
    }

    private func recordAIStageFallback(projectID: String,
                                       facts: FileFacts,
                                       kind: EvidenceKind,
                                       stageName: String,
                                       title: String,
                                       detail: String) {
        guard let idx = projects.firstIndex(where: { $0.id == projectID }) else { return }
        let ev = Evidence(
            kind: kind,
            title: title,
            detail: detail,
            source: "ResearchCoordinator / source-reconstruction-pipeline",
            provenance: EvidenceProvenance(
                projectID: projectID,
                binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID,
                architecture: facts.architectures.first,
                tool: "source-reconstruction-pipeline",
                toolVersion: "1.0"
            )
        )
        projects[idx].evidence.append(ev)
        if !projects[idx].completedStages.contains(stageName) {
            projects[idx].completedStages.append(stageName)
        }
        projects[idx].updatedAt = .now
        persist(&projects[idx])
    }

    static func cleanupOrphanedRecoveredProjectStaging(for project: StudyProject) {
        let projectDirectory = URL(fileURLWithPath: project.sourcePath)
            .standardizedFileURL
            .deletingLastPathComponent()
        let analysisDir = projectDirectory.appendingPathComponent("Analysis", isDirectory: true)
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: analysisDir,
            includingPropertiesForKeys: nil
        ) else {
            return
        }
        for entry in entries where entry.lastPathComponent.hasPrefix(".RecoveredProject-staging-") {
            try? FileManager.default.removeItem(at: entry)
        }
    }

    /// Loads the persisted `RecoveredProject-provenance.json` receipt binding Ghidra analysis,
    /// standalone source files, behavior cases, `reconstruction.json`, Evidence, and ZIP SHA-256.
    func loadRecoveredProjectProvenance(projectID: String) -> RecoveredProjectProvenanceReceipt? {
        guard let project = projects.first(where: { $0.id == projectID }) else { return nil }
        let projectDirectory = URL(fileURLWithPath: project.sourcePath).standardizedFileURL.deletingLastPathComponent()
        let receiptURL = projectDirectory
            .appendingPathComponent("Analysis", isDirectory: true)
            .appendingPathComponent("RecoveredProject-provenance.json")
        guard let data = try? Data(contentsOf: receiptURL),
              let receipt = try? JSONDecoder.revo.decode(RecoveredProjectProvenanceReceipt.self, from: data) else {
            return nil
        }
        return receipt
    }

    enum RecoveredProjectLoadResult: Equatable {
        case notGenerated
        case loaded(report: ReconstructionBuildReport, zipURL: URL?, integrityWarning: String?)
        case failed(message: String)
    }

    struct RecoveredProjectEvidenceAudit: Equatable {
        enum TamperStatus: String, Equatable {
            case verifiedIntact = "完整未篡改"
            case tampered = "检测到篡改或链路断裂"
            case unverified = "未生成溯源凭证"
        }
        var evidenceKind: EvidenceKind?
        var evidenceID: String?
        var observedEvidenceIDs: [String]
        var ghidraEvidenceIDs: [String]
        var tamperStatus: TamperStatus
        var checkedLinks: [String]
        var failures: [String]
        var reportSHA256: String?
        var zipSHA256: String?
    }

    /// Runs full end-to-end cryptographic provenance & evidence-level auditing for a project's
    /// `RecoveredProject`, separating Observed / Verified / Derived links and tamper status.
    func auditRecoveredProjectEvidence(projectID: String) -> RecoveredProjectEvidenceAudit? {
        guard let project = projects.first(where: { $0.id == projectID }) else { return nil }
        let fm = FileManager.default
        let projectDirectory = URL(fileURLWithPath: project.sourcePath).standardizedFileURL.deletingLastPathComponent()
        let analysisDir = projectDirectory.appendingPathComponent("Analysis", isDirectory: true)
        let recoveredDir = analysisDir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let reportURL = recoveredDir.appendingPathComponent("reconstruction.json")
        let receiptURL = analysisDir.appendingPathComponent("RecoveredProject-provenance.json")
        let ghidraJSON = analysisDir.appendingPathComponent("Ghidra/functions.json")

        guard fm.fileExists(atPath: reportURL.path) || fm.fileExists(atPath: receiptURL.path) else {
            return nil
        }
        guard let reportData = try? Data(contentsOf: reportURL),
              let report = try? JSONDecoder.revo.decode(ReconstructionBuildReport.self, from: reportData) else {
            return RecoveredProjectEvidenceAudit(
                evidenceKind: nil,
                evidenceID: nil,
                observedEvidenceIDs: [],
                ghidraEvidenceIDs: [],
                tamperStatus: .tampered,
                checkedLinks: [],
                failures: ["reconstruction.json 缺失或无法解析"],
                reportSHA256: nil,
                zipSHA256: nil
            )
        }
        guard fm.fileExists(atPath: receiptURL.path) else {
            return RecoveredProjectEvidenceAudit(
                evidenceKind: nil,
                evidenceID: nil,
                observedEvidenceIDs: [],
                ghidraEvidenceIDs: report.ghidraEvidenceIDs,
                tamperStatus: .unverified,
                checkedLinks: [],
                failures: [],
                reportSHA256: nil,
                zipSHA256: nil
            )
        }
        guard let receiptData = try? Data(contentsOf: receiptURL),
              let receipt = try? JSONDecoder.revo.decode(RecoveredProjectProvenanceReceipt.self, from: receiptData) else {
            return RecoveredProjectEvidenceAudit(
                evidenceKind: nil,
                evidenceID: nil,
                observedEvidenceIDs: [],
                ghidraEvidenceIDs: report.ghidraEvidenceIDs,
                tamperStatus: .tampered,
                checkedLinks: [],
                failures: ["RecoveredProject-provenance.json 已损坏"],
                reportSHA256: nil,
                zipSHA256: nil
            )
        }

        let safeName = project.name
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
            .joined(separator: "_")
        let zipName = "\(safeName.isEmpty ? "RecoveredProject" : safeName)-RecoveredSource.zip"
        let zipURL = projectDirectory.appendingPathComponent(zipName)
        let evidence = project.evidence.first(where: { $0.id == receipt.evidenceID })
        let relatedIDs = evidence?.provenance?.relatedEvidenceIDs ?? []
        let observedIDs = relatedIDs.filter { $0.hasPrefix("recovered-project-observed-") }
        let verification = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: report,
            receipt: receipt,
            evidence: evidence,
            zipURL: zipURL,
            ghidraAnalysisURL: fm.fileExists(atPath: ghidraJSON.path) ? ghidraJSON : nil,
            allProjectEvidence: project.evidence
        )
        return RecoveredProjectEvidenceAudit(
            evidenceKind: evidence?.kind,
            evidenceID: evidence?.id ?? receipt.evidenceID,
            observedEvidenceIDs: observedIDs,
            ghidraEvidenceIDs: receipt.ghidraEvidenceIDs,
            tamperStatus: verification.verified ? .verifiedIntact : .tampered,
            checkedLinks: verification.checkedLinks,
            failures: verification.failures,
            reportSHA256: receipt.reportSHA256,
            zipSHA256: receipt.zipSHA256
        )
    }

    /// Inspects the persisted `RecoveredProject` artifacts, surfacing actionable errors for
    /// corrupted reports or provenance/ZIP integrity mismatches instead of silently returning `nil`.
    func inspectRecoveredProjectReport(projectID: String) -> RecoveredProjectLoadResult {
        guard let project = projects.first(where: { $0.id == projectID }) else { return .notGenerated }
        let fm = FileManager.default
        let projectDirectory = URL(fileURLWithPath: project.sourcePath).standardizedFileURL.deletingLastPathComponent()
        let analysisDir = projectDirectory.appendingPathComponent("Analysis", isDirectory: true)
        let recoveredDir = analysisDir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let reportURL = recoveredDir.appendingPathComponent("reconstruction.json")
        let receiptURL = analysisDir.appendingPathComponent("RecoveredProject-provenance.json")

        let hasRecoveredDir = fm.fileExists(atPath: recoveredDir.path)
        let hasReceipt = fm.fileExists(atPath: receiptURL.path)
        let hasReport = fm.fileExists(atPath: reportURL.path)

        if !hasRecoveredDir && !hasReceipt && !hasReport {
            return .notGenerated
        }
        guard hasReport else {
            return .failed(message: "已发现恢复工程目录，但缺少 reconstruction.json 报告，请重新点击“重建工程”生成。")
        }

        let reportData: Data
        let report: ReconstructionBuildReport
        do {
            reportData = try Data(contentsOf: reportURL)
            report = try JSONDecoder.revo.decode(ReconstructionBuildReport.self, from: reportData)
        } catch {
            return .failed(message: "恢复工程报告 reconstruction.json 已损坏或无法解析：\(error.localizedDescription)。请重新点击“重建工程”。")
        }

        let safeName = project.name
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
            .joined(separator: "_")
        let zipName = "\(safeName.isEmpty ? "RecoveredProject" : safeName)-RecoveredSource.zip"
        let zipURL = projectDirectory.appendingPathComponent(zipName)
        var resolvedZIP: URL? = fm.fileExists(atPath: zipURL.path) ? zipURL : nil
        var warnings: [String] = []

        if hasReceipt {
            do {
                let receiptData = try Data(contentsOf: receiptURL)
                let receipt = try JSONDecoder.revo.decode(RecoveredProjectProvenanceReceipt.self, from: receiptData)
                let actualReportSHA = SHA256.hash(data: reportData).map { String(format: "%02x", $0) }.joined()
                if actualReportSHA != receipt.reportSHA256 {
                    warnings.append("恢复工程报告 SHA-256 与溯源凭证不符，产物可能已被修改；建议重新重建工程。")
                }
                if let candidateZIP = resolvedZIP {
                    let zipData = try Data(contentsOf: candidateZIP)
                    let actualZIPSHA = SHA256.hash(data: zipData).map { String(format: "%02x", $0) }.joined()
                    if actualZIPSHA != receipt.zipSHA256 {
                        resolvedZIP = nil
                        warnings.append("源码 ZIP 哈希与溯源凭证不符，已阻止导出可能损坏或被篡改的归档；请重新点击“重建工程”。")
                    }
                }
            } catch {
                warnings.append("溯源凭证 RecoveredProject-provenance.json 已损坏，建议重新重建工程以恢复完整溯源。")
            }
        }

        if resolvedZIP == nil && report.buildSucceeded && warnings.isEmpty {
            warnings.append("独立源码 ZIP 文件缺失，请重新点击“重建工程”重新打包。")
        }

        let warningText = warnings.isEmpty ? nil : warnings.joined(separator: " ")
        return .loaded(report: report, zipURL: resolvedZIP, integrityWarning: warningText)
    }

    /// Loads the persisted `RECONSTRUCTION_REPORT.json` and exported standalone ZIP URL
    /// for a project if a recovered source project has been generated.
    func loadRecoveredProjectReport(projectID: String) -> (report: ReconstructionBuildReport, zipURL: URL?)? {
        switch inspectRecoveredProjectReport(projectID: projectID) {
        case .loaded(let report, let zipURL, _):
            return (report: report, zipURL: zipURL)
        case .notGenerated, .failed:
            return nil
        }
    }

    /// M3 Unattended End-to-End Reconstruction Pipeline:
    /// Chains safe autonomous plan steps (CallGraph) -> standalone C project generation ->
    /// real `clang` build + auto-repair -> optional bounded behavioral verification -> standalone ZIP.
    @discardableResult
    func runFullReconstructionPipeline(projectID: String,
                                       behaviorTestArguments: [[String]] = [],
                                       behaviorTestSpecs: [BehaviorTestSpec] = [],
                                       executionAuthorized: Bool = false) async throws -> (planResult: AutonomousStepExecutionResult, report: ReconstructionBuildReport, zipURL: URL) {
        let planResult = try await executeAutonomousPlanSteps(projectID: projectID, maxSteps: 5)
        let (report, zipURL) = try await generateAndBuildRecoveredProject(
            projectID: projectID,
            behaviorTestArguments: behaviorTestArguments,
            behaviorTestSpecs: behaviorTestSpecs,
            executionAuthorized: executionAuthorized
        )
        return (planResult: planResult, report: report, zipURL: zipURL)
    }

}
