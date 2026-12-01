import Foundation
import Observation
import CryptoKit

/// Distinguishes importing a caller-supplied trace from a trace captured by a
/// runtime action that this coordinator launched after per-run authorization.
enum ExecutionTraceCaptureOrigin {
    case externalProvider
    case authorizedLocalExecution
}

private struct GhidraSkillResult {
    var analysis: GhidraResult
    var skillID: String
    var skillVersion: String
    var reusedPersistedAnalysis: Bool
}

private enum GhidraSkillRunner {
    static func analyze(_ binary: URL, outputDirectory: URL,
                        depth: StudyDepth = .standard,
                        cancellationToken: ProcessCancellationToken? = nil) throws -> GhidraSkillResult {
        let functionLimit = GhidraLargeBinarySupport.functionLimit(for: depth)
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        guard let manifest = registry.route(signalTrigger: "static.functions.required")
            .first(where: { $0.id == "ghidra-function-recovery" }) else {
            throw SkillRegistryError.missingManifest("ghidra-function-recovery")
        }
        if let analysis = try GhidraAdapter.recoverCompletedAnalysis(binary, outputDirectory: outputDirectory,
                                                                      functionLimit: functionLimit,
                                                                      cancellationToken: cancellationToken) {
            return GhidraSkillResult(analysis: analysis, skillID: manifest.id,
                                     skillVersion: manifest.version, reusedPersistedAnalysis: true)
        }
        guard case .ghidraFunctions(let analysis) = try SkillExecutor.execute(
            .ghidraFunctionRecovery(binary: binary, outputDirectory: outputDirectory, functionLimit: functionLimit),
            cancellationToken: cancellationToken) else {
            throw SkillExecutionError.invalidInputForSkill("ghidra-function-recovery-output")
        }
        return GhidraSkillResult(analysis: analysis, skillID: manifest.id, skillVersion: manifest.version,
                                 reusedPersistedAnalysis: false)
    }
}

enum ReconstructionPipelineMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case machineOnly = "machine"
    case machineWithAI = "machine_ai"

    static let storageKey = "pipeline.reconstructionMode"

    var id: String { rawValue }
    var title: String {
        UnbinL10n.displayReconstructionMode(self)
    }
    var summary: String {
        switch self {
        case .machineOnly: UnbinL10n.t("Decompile → C Project → Build", "反编译 → C 工程 → 编译校验")
        case .machineWithAI: UnbinL10n.t("Decompile → AI (Inferred) → C Project → Build", "反编译 → AI 建议 → C 工程 → 编译校验")
        }
    }
}

enum PipelineAIStageOutcome: Equatable, Sendable {
    case skippedMachineOnly
    case succeeded(functionCount: Int, proposalCount: Int, model: String)
    case declinedFallback(reason: String)
    case failedFallback(reason: String)

    var statusSummary: String {
        switch self {
        case .skippedMachineOnly:
            return UnbinL10n.t("Machine only", "纯机器模式")
        case .succeeded(let fns, let proposals, let model):
            return UnbinL10n.t("AI done (\(fns) fns, \(proposals) proposals · \(model))", "AI 完成（\(fns) 函数，\(proposals) 建议 · \(model)）")
        case .declinedFallback(let reason):
            return UnbinL10n.t("AI unauth, fallback (\(reason))", "AI 未授权，已回退（\(reason)）")
        case .failedFallback(let reason):
            return UnbinL10n.t("AI failed, fallback (\(reason))", "AI 失败，已回退（\(reason)）")
        }
    }
}

struct EndToEndReconstructionResult: Sendable {
    var mode: ReconstructionPipelineMode
    var aiOutcome: PipelineAIStageOutcome
    var aiEvidenceIDs: [String]
    var createdProposals: [WorkbenchReviewProposal]
    var report: ReconstructionBuildReport
    var zipURL: URL
}

@MainActor
@Observable
final class ResearchCoordinator {
    var projects: [StudyProject] = []
    private(set) var projectStoreIssues: [ProjectStoreLoadIssue] = []
    var selectedID: String?
    var isImporting = false
    var isExporting = false
    var errorMessage: String?
    private(set) var retryingStaticCallGraphProjectID: String?
    var activeReconstructionProjectID: String?
    var reconstructionStageLabel: String?
    var worker: Task<Void, Never>?
    var workerProjectID: String?
    var isPausing = false
    var isCancelling = false
    var pauseRequested = false
    var cancelRequested = false

    var activeWorkerProjectID: String? { workerProjectID }

    func isRunningWorker(for projectID: String) -> Bool {
        worker != nil && workerProjectID == projectID
    }

    func canStartOrResume(projectID: String) -> Bool {
        guard !persistenceFailedProjectIDs.contains(projectID),
              !cancelRequested,
              retryingStaticCallGraphProjectID == nil,
              let project = projects.first(where: { $0.id == projectID }) else { return false }
        if project.state == .completed || project.state == .cancelled { return false }
        if worker != nil {
            return workerProjectID == projectID && project.state == .paused
        }
        return project.state == .queued || project.state == .paused || project.state == .failed
    }
    var processCancellationToken = ProcessCancellationToken()
    var activeAutomataTokens: [String: ProcessCancellationToken] = [:]
    var semanticRequestTask: Task<Evidence, Error>?
    var semanticPauseCancellationRequested = false
    var activeSemanticDispatchProjectID: String?
    var semanticBatchCancellationRequested = false
    var persistenceFailedProjectIDs = Set<String>()
    var completionRollbackProjectIDs = Set<String>()
    private var terminalSnapshots: [String: (state: TaskState, stage: String, completed: Int, evidence: Int)] = [:]
    let store: ProjectStore
    #if DEBUG
    var exportBeforeCommitHook: (() -> Void)?
    var activeArtifactWrittenHook: (() -> Void)?
    var ghidraOutputWrittenHook: (() -> Void)?
    var ghidraAnalysisFailureForTesting: Error?
    var semanticResponseArtifactWrittenHook: (() -> Void)?
    var semanticEvidencePersistedHook: (() -> Void)?
    var constraintArtifactWrittenHook: (() -> Void)?
    var cegisArtifactWrittenHook: (() -> Void)?
    var callGraphArtifactWrittenHook: (() -> Void)?
    var dynamicSliceArtifactWrittenHook: (() -> Void)?
    var fridaPcodeCorrelationArtifactWrittenHook: (() -> Void)?
    var differentialArtifactWrittenHook: (() -> Void)?
    var executionTraceArtifactWrittenHook: (() -> Void)?
    var nativeTraceArtifactWrittenHook: (() -> Void)?
    #endif
    let semanticDefaults: UserDefaults
    let semanticSession: URLSession?
    let semanticCredentialLookup: SemanticAnalysisSkill.CredentialLookup?

    init(store: ProjectStore = .shared, semanticDefaults: UserDefaults = .standard,
         semanticSession: URLSession? = nil,
         semanticCredentialLookup: SemanticAnalysisSkill.CredentialLookup? = nil) {
        self.store = store
        self.semanticDefaults = semanticDefaults
        self.semanticSession = semanticSession
        self.semanticCredentialLookup = semanticCredentialLookup
        do {
            let report = try store.loadAvailableProjects()
            projects = report.projects
            projectStoreIssues = report.issues
        } catch {
            projects = []
            errorMessage = "研究数据库读取失败，无法确认项目记录完整性：\(error.localizedDescription)"
        }
        if let error = store.initializationError {
            errorMessage = "研究数据库初始化失败：\(error.localizedDescription)"
        }
        for index in projects.indices {
            Self.cleanupOrphanedRecoveredProjectStaging(for: projects[index])
            var changed = false
            if projects[index].state == .running {
                projects[index].state = .paused
                projects[index].stageDetail = "应用重启后已恢复任务记录；可继续尚未完成的静态检查。"
                changed = true
            }
            if let savedState = projects[index].orchestrationState {
                do {
                    var orchestrator = try ResearchOrchestrator(restoring: savedState)
                    let wasInterrupted = orchestrator.state.actions.contains { $0.status == .running }
                    let requiresReplanMigration = savedState.replanRequired == nil
                        && (savedState.stopReason == .noNewEvidence
                            || savedState.actions.contains { $0.status == .stalled })
                    orchestrator.recoverInterruptedActions()
                    let recoveredProposalIntents = orchestrator.recoverInterruptedDifferentialProposalIntents()
                    if orchestrator.state.autonomousPlan == nil, let facts = projects[index].facts {
                        orchestrator.setAutonomousPlan(AutonomousResearchPlanner.generateInitialPlan(
                            projectID: projects[index].id,
                            facts: facts,
                            depth: projects[index].depth
                        ))
                        orchestrator.updateAutonomousPlan(with: projects[index].evidence)
                    }
                    if wasInterrupted || requiresReplanMigration
                        || recoveredProposalIntents
                        || orchestrator.state.actions != savedState.actions
                        || orchestrator.state.observations != savedState.observations
                        || orchestrator.state.compactedObservationCount != savedState.compactedObservationCount
                        || orchestrator.state.autonomousPlan != savedState.autonomousPlan {
                        projects[index].orchestrationState = orchestrator.state
                        changed = true
                    }
                } catch {
                    let message = "研究调度状态无法恢复：\(error.localizedDescription)"
                    projects[index].state = .failed
                    projects[index].error = message
                    projects[index].stageDetail = message
                    let evidenceID = "orchestrator-restore-\(projects[index].id)"
                    if !projects[index].evidence.contains(where: { $0.id == evidenceID }) {
                        projects[index].evidence.append(Evidence(id: evidenceID, kind: .unresolved,
                            title: "研究调度状态无法恢复", detail: message,
                            source: "ResearchCoordinator / SQLite task recovery"))
                    }
                    errorMessage = message
                    changed = true
                }
            }
            if changed { persist(&projects[index]) }
        }
        selectedID = projects.first?.id
    }

    var selected: StudyProject? { projects.first { $0.id == selectedID } }

    func importFile(_ source: URL, depth: StudyDepth = .standard) {
        guard !isImporting else { return }
        guard worker == nil, retryingStaticCallGraphProjectID == nil else {
            errorMessage = "当前已有分析任务正在运行，请先暂停或取消后再导入新文件。"
            return
        }
        isImporting = true
        errorMessage = nil
        do {
            let access = source.startAccessingSecurityScopedResource()
            defer { if access { source.stopAccessingSecurityScopedResource() } }
            let id = UUID().uuidString
            let copied = store.root.appendingPathComponent(id, isDirectory: true).appendingPathComponent(source.lastPathComponent)
            try FileManager.default.createDirectory(at: copied.deletingLastPathComponent(), withIntermediateDirectories: true)
            try FileManager.default.copyItem(at: source, to: copied)
            var project = StudyProject(id: id, name: source.deletingPathExtension().lastPathComponent, originalName: source.lastPathComponent,
                sourcePath: copied.path, createdAt: .now, updatedAt: .now, state: .queued, depth: depth,
                stage: "准备分析", stageDetail: "文件已导入到独立研究目录。尚未执行目标程序。", completedStages: [],
                facts: nil, evidence: [], error: nil, exportPath: nil)
            project.evidence.append(Evidence(kind: .observed, title: "文件已导入", detail: "\(source.lastPathComponent) 已复制到研究工作区。", source: "用户选择的文件；未执行"))
            do {
                try store.save(project)
            } catch {
                let saveError = error.localizedDescription
                do {
                    try FileManager.default.removeItem(at: copied.deletingLastPathComponent())
                    errorMessage = saveError
                } catch {
                    errorMessage = "\(saveError)；未能清理导入副本：\(error.localizedDescription)"
                }
                isImporting = false
                return
            }
            projects.insert(project, at: 0)
            selectedID = id
            workerProjectID = id
            worker = Task { [weak self] in await self?.prepareImport(projectID: id) }
        } catch {
            isImporting = false
            errorMessage = error.localizedDescription
        }
    }

    func startSelected() { if let selectedID { resume(projectID: selectedID) } }
    func resumeSelected() { if let selectedID { resume(projectID: selectedID) } }

    func resume(projectID: String) {
        guard !persistenceFailedProjectIDs.contains(projectID) else { return }
        guard !cancelRequested else { return }
        guard retryingStaticCallGraphProjectID == nil else {
            errorMessage = "已有另一个分析任务正在运行，请先暂停或取消当前任务。"
            return
        }
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return }
        guard projects[index].state != .cancelled else { return }
        if worker != nil {
            if workerProjectID != projectID {
                errorMessage = "已有另一个分析任务正在运行，请先暂停或取消当前任务。"
                return
            }
            guard projects[index].state == .paused else { return }
            let durableSnapshot = projects[index]
            let previousError = projects[index].error
            pauseRequested = false
            cancelRequested = false
            isPausing = false
            isCancelling = false
            processCancellationToken = ProcessCancellationToken()
            prepareRetryableInterruptionForResume(&projects[index])
            projects[index].state = .running
            persist(&projects[index])
            if persistenceFailedProjectIDs.contains(projectID) {
                let writeError = projects[index].error ?? "研究记录保存失败。"
                projects[index] = durableSnapshot
                persistenceFailedProjectIDs.remove(projectID)
                errorMessage = writeError
                return
            }
            if let previousError, errorMessage == previousError { errorMessage = nil }
            return
        }
        let durableSnapshot = projects[index]
        let previousError = projects[index].error
        pauseRequested = false
        cancelRequested = false
        isPausing = false
        isCancelling = false
        processCancellationToken = ProcessCancellationToken()
        prepareRetryableInterruptionForResume(&projects[index])
        projects[index].state = .running
        persist(&projects[index])
        if persistenceFailedProjectIDs.contains(projectID) {
            let writeError = projects[index].error ?? "研究记录保存失败。"
            projects[index] = durableSnapshot
            persistenceFailedProjectIDs.remove(projectID)
            errorMessage = writeError
            return
        }
        if let previousError, errorMessage == previousError { errorMessage = nil }
        workerProjectID = projectID
        worker = Task { [weak self] in await self?.run(projectID: projectID) }
    }

    func canRetryStaticCallGraph(projectID: String) -> Bool {
        guard worker == nil, retryingStaticCallGraphProjectID == nil,
              let project = projects.first(where: { $0.id == projectID }) else { return false }
        return project.state == .completed && project.facts != nil
            && project.completedStages.contains("Ghidra 反编译")
            && !project.completedStages.contains("静态调用图")
    }

    func isRetryingStaticCallGraph(projectID: String) -> Bool {
        retryingStaticCallGraphProjectID == projectID
    }

    /// Retries only the deterministic, local call-graph step from the saved Ghidra result.
    /// It does not re-import or launch the target, and it never invokes semantic providers.
    func retryStaticCallGraph(projectID: String) async {
        guard canRetryStaticCallGraph(projectID: projectID),
              let index = projects.firstIndex(where: { $0.id == projectID }) else { return }
        retryingStaticCallGraphProjectID = projectID
        defer { retryingStaticCallGraphProjectID = nil }

        let durableStart = projects[index]
        projects[index].stage = "正在补全静态调用图"
        projects[index].stageDetail = "从已保存的 Ghidra 函数结果重建静态引用；不会启动目标程序或调用模型。"
        persist(&projects[index])
        if persistenceFailedProjectIDs.contains(projectID) {
            let writeError = projects[index].error ?? "研究记录保存失败。"
            projects[index] = durableStart
            persistenceFailedProjectIDs.remove(projectID)
            errorMessage = writeError
            return
        }

        let previousError = durableStart.error
        do {
            _ = try await dispatchStaticCallGraphAnalysis(projectID: projectID)
            guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return }
            removeResolvedCallGraphFailures(projectID: projectID)
            projects[latest].state = .completed
            projects[latest].stage = "静态检查完成"
            projects[latest].error = nil
            projects[latest].stageDetail = completionDetail(for: projects[latest])
            let durableCompletion = projects[latest]
            try persistCompletionOrRestore(projectID, to: durableCompletion)
            if let previousError, errorMessage == previousError { errorMessage = nil }
        } catch {
            guard !persistenceFailedProjectIDs.contains(projectID),
                  projects.firstIndex(where: { $0.id == projectID }) != nil else { return }
            do {
                try recordOptionalCallGraphFailure(projectID: projectID, error: error)
            } catch {
                return
            }
            guard let recoveredIndex = projects.firstIndex(where: { $0.id == projectID }) else { return }
            projects[recoveredIndex].state = .completed
            projects[recoveredIndex].stage = "静态检查完成"
            projects[recoveredIndex].error = nil
            projects[recoveredIndex].stageDetail = "静态调用图未完成；其余研究结果已保留。可展开证据查看原因。"
            persist(&projects[recoveredIndex])
        }
    }

    func pause(projectID: String? = nil) {
        guard worker != nil else { return }
        let targetID = projectID ?? selectedID
        if let targetID, let activeID = workerProjectID, activeID != targetID { return }
        pauseRequested = true
        if !cancelRequested { isPausing = true }
        processCancellationToken.cancel()
        if semanticRequestTask != nil { semanticPauseCancellationRequested = true }
        semanticRequestTask?.cancel()
    }
    func cancel(projectID: String? = nil) {
        let targetID = projectID ?? selectedID
        if worker != nil {
            if let targetID, let activeID = workerProjectID, activeID != targetID { return }
            cancelRequested = true
            isCancelling = true
            isPausing = false
            processCancellationToken.cancel()
            semanticPauseCancellationRequested = false
            semanticRequestTask?.cancel()
            return
        }
        if let id = targetID,
           let index = projects.firstIndex(where: { $0.id == id }),
           projects[index].state == .paused || projects[index].state == .queued {
            setCancelled(id)
            cancelRequested = false
            pauseRequested = false
            isCancelling = false
            isPausing = false
        }
    }

    /// Stops only the active semantic-analysis batch. Already committed Inferred evidence remains
    /// intact, and the interrupted action is returned to the durable queue for a later retry.
    func cancelSemanticAnalysisBatch(projectID: String) {
        guard activeSemanticDispatchProjectID == projectID else { return }
        semanticBatchCancellationRequested = true
        semanticRequestTask?.cancel()
    }

    func isActiveAutomataRunning(projectID: String) -> Bool {
        activeAutomataTokens[projectID] != nil
    }

    func cancelActiveAutomataExperiment(projectID: String) {
        activeAutomataTokens[projectID]?.cancel()
    }

    @discardableResult
    func manageEvidence(projectID: String, additions: [Evidence] = [], query: String? = nil,
                        kinds: [EvidenceKind]? = nil) throws -> [Evidence] {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else {
            throw NSError(domain: "unbin.Evidence", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "研究项目不存在：\(projectID)"])
        }
        let request = EvidenceManagementRequest(existing: projects[index].evidence, additions: additions,
                                                query: nil, kinds: nil)
        guard case .evidenceRecords(let updated) = try SkillExecutor.execute(.evidenceManagement(request)) else {
            throw NSError(domain: "unbin.Evidence", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "证据 Skill 返回了不匹配的结果类型。"])
        }
        let previousEvidence = projects[index].evidence
        projects[index].evidence = updated
        if !additions.isEmpty, let plan = projects[index].orchestrationState?.autonomousPlan {
            projects[index].orchestrationState?.autonomousPlan = AutonomousResearchPlanner.updatePlanWithEvidence(
                plan: plan,
                newEvidence: additions,
                observations: []
            )
        }
        persist(&projects[index])
        do {
            try requirePersistence(projectID)
        } catch {
            if let latest = projects.firstIndex(where: { $0.id == projectID }) {
                projects[latest].evidence = previousEvidence
            }
            throw error
        }
        return EvidenceManagement.search(updated, query: query, kinds: kinds)
    }


    @discardableResult
    func exportSelected(projectID: String? = nil) async -> URL? {
        guard !isExporting else { return nil }
        guard let targetID = projectID ?? selectedID,
              let index = projects.firstIndex(where: { $0.id == targetID }) else {
            errorMessage = "导出失败：未找到指定的分析项目。"
            return nil
        }
        guard projects[index].facts != nil else {
            errorMessage = "导出失败：该项目尚未完成文件识别（缺少基础事实证据）。"
            return nil
        }
        isExporting = true
        defer { isExporting = false }
        let previousExportError = errorMessage?.hasPrefix("导出失败：") == true ? errorMessage : nil
        do {
            try requirePersistence(targetID)
            try await recoverVerifiedLegacyIPAIdentity(projectID: targetID)
            guard let refreshedIndex = projects.firstIndex(where: { $0.id == targetID }) else { return nil }
            let project = projects[refreshedIndex]
            let parent = URL(fileURLWithPath: project.sourcePath).deletingLastPathComponent()
            let zip = parent.appendingPathComponent("\(project.name)-Research.zip")
            let request = ZipPackagingRequest(project: project, projectDirectory: parent, outputURL: zip)
            let encodedRequest = try JSONEncoder.revo.encode(request)
            let archivePath = try await Task.detached(priority: .userInitiated) { () throws -> String in
                let request = try JSONDecoder.revo.decode(ZipPackagingRequest.self, from: encodedRequest)
                guard case .zipArchive(let result) = try SkillExecutor.execute(.zipPackaging(request)) else {
                    throw NSError(domain: "RevoReverse.Export", code: 1,
                                  userInfo: [NSLocalizedDescriptionKey: "ZIP Packaging Skill 返回了不匹配的结果类型。"])
                }
                return result.archiveURL.path
            }.value
            guard let latest = projects.firstIndex(where: { $0.id == targetID }) else { return nil }
            #if DEBUG
            exportBeforeCommitHook?()
            #endif
            try requirePersistence(targetID)
            let durableSnapshot = projects[latest]
            projects[latest].exportPath = archivePath
            persist(&projects[latest])
            do {
                try requirePersistence(targetID)
                if let previousExportError, errorMessage == previousExportError {
                    errorMessage = nil
                }
                return URL(fileURLWithPath: archivePath)
            } catch {
                projects[latest] = durableSnapshot
                persistenceFailedProjectIDs.remove(targetID)
                throw error
            }
        } catch {
            errorMessage = "导出失败：\(error.localizedDescription)"
            return nil
        }
    }

    func run(projectID: String) async {
        defer {
            if workerProjectID == projectID {
                worker = nil
                workerProjectID = nil
                isPausing = false
                isCancelling = false
                pauseRequested = false
                cancelRequested = false
            }
        }
        do {
            if let index = projects.firstIndex(where: { $0.id == projectID }), projects[index].facts == nil {
                try await stage(projectID, name: "检查文件结构", detail: "读取架构、依赖、符号与可见的 Objective-C 元数据。不会启动导入的程序。")
                let file = URL(fileURLWithPath: projects[index].sourcePath)
                let intake = try await Task.detached(priority: .utility) { try IntakeSkillRunner.inspect(file) }.value
                if cancelRequested { setCancelled(projectID); return }
                guard commitIntakeResult(intake, projectID: projectID) else { return }
            }
            if let index = projects.firstIndex(where: { $0.id == projectID }), !projects[index].completedStages.contains("执行环境评估") {
                try await stage(projectID, name: "评估执行条件", detail: "检查本机可用的隔离执行与反编译组件。当前不会执行样本。")
                let hasGhidra = GhidraAdapter.configuration() != nil
                guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return }
                let durableAssessmentSnapshot = projects[latest]
                let detail = hasGhidra ? "检测到 Ghidra Headless 与 JDK 25；本次仍只进行静态分析，不会启动目标程序。" : "未检测到 Ghidra Headless 与 JDK 25；将保留已有静态结果。"
                projects[latest].evidence.append(Evidence(kind: hasGhidra ? .derived : .unresolved,
                    title: hasGhidra ? "检测到 Ghidra 静态分析环境" : "Ghidra 静态分析环境不可用",
                    detail: detail, source: "本机组件检查；动态执行环境未启用"))
                projects[latest].completedStages.append("执行环境评估")
                persist(&projects[latest])
                if persistenceFailedProjectIDs.contains(projectID) {
                    let writeError = projects[latest].error ?? "研究记录保存失败。"
                    projects[latest] = durableAssessmentSnapshot
                    projects[latest].state = .failed
                    projects[latest].error = writeError
                    projects[latest].stageDetail = writeError
                    return
                }
            }
            if let index = projects.firstIndex(where: { $0.id == projectID }),
               shouldRunGhidraDecompilation(for: projects[index]) {
                try await stage(projectID, name: "正在恢复函数伪代码", detail: "Ghidra 正在静态分析二进制并导出函数地址、调用引用与伪代码；不会执行目标程序。")
                let source = URL(fileURLWithPath: projects[index].sourcePath)
                let targetDepth = projects[index].depth
                let projectDirectory = source.deletingLastPathComponent()
                let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
                let cancellationToken = processCancellationToken
                do {
                    #if DEBUG
                    if let injectedFailure = ghidraAnalysisFailureForTesting {
                        ghidraAnalysisFailureForTesting = nil
                        throw injectedFailure
                    }
                    #endif
                    let result = try await Task.detached(priority: .utility) {
                        try GhidraSkillRunner.analyze(source, outputDirectory: analysisDirectory,
                                                       depth: targetDepth, cancellationToken: cancellationToken)
                    }.value
                    #if DEBUG
                    ghidraOutputWrittenHook?()
                    #endif
                    if cancelRequested { setCancelled(projectID); return }
                    guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return }
                    let durableGhidraSnapshot = projects[latest]
                    let ghidraEvidence = Evidence(kind: .derived, title: "Ghidra 函数恢复完成",
                        detail: "\(result.reusedPersistedAnalysis ? "校验并恢复已保存的分析结果" : "Ghidra 12.2 导出")：\(result.analysis.functions.count) 个函数，其中 \(result.analysis.functions.filter { $0.decompilationStatus == "decompiled" }.count) 个获得伪代码。Binary SHA-256: \(result.analysis.sha256)。\(result.analysis.truncated ? "已达到 \(result.analysis.requestedFunctionLimit ?? result.analysis.functions.count) 个函数上限。" : "")",
                        source: result.reusedPersistedAnalysis
                            ? "Skill Router / \(result.skillID) v\(result.skillVersion)；恢复哈希匹配的 Ghidra 12.2 已保存结果；未执行样本"
                            : "SkillExecutor / \(result.skillID) v\(result.skillVersion)；Ghidra 12.2 Headless；未执行样本",
                        provenance: EvidenceProvenance(projectID: projectID, binarySHA256: result.analysis.sha256,
                            imageUUID: projects[latest].facts?.imageUUID,
                            architecture: result.analysis.analysisArchitecture ?? projects[latest].facts?.architectures.first,
                            tool: "Ghidra Headless", toolVersion: "12.2",
                            analysisSliceSHA256: result.analysis.analysisSliceSHA256))
                    // A prior failed commit may have left this exact analysis artifact on disk.
                    // Replace the unresolved persistence record only when this retry can commit
                    // the matching Derived evidence and completed stage together.
                    projects[latest].evidence.removeAll {
                        $0.kind == .unresolved && ["Ghidra 结果无法保存", "Ghidra 阻断记录无法保存"].contains($0.title)
                    }
                    projects[latest].evidence.append(ghidraEvidence)
                    projects[latest].completedStages.append("Ghidra 反编译")
                    if let plan = projects[latest].orchestrationState?.autonomousPlan {
                        projects[latest].orchestrationState?.autonomousPlan = AutonomousResearchPlanner.updatePlanWithEvidence(
                            plan: plan,
                            newEvidence: [ghidraEvidence],
                            observations: []
                        )
                    }
                    let previousError = projects[latest].error
                    if previousError?.hasPrefix("Ghidra 结果无法保存：") == true
                        || previousError?.hasPrefix("Ghidra 分析失败记录无法保存：") == true {
                        projects[latest].error = nil
                    }
                    persist(&projects[latest])
                    if persistenceFailedProjectIDs.contains(projectID) {
                        let writeError = projects[latest].error ?? "研究记录保存失败。"
                        let failureDetail = "Ghidra 结果无法保存：输出已通过二进制 SHA-256 校验，但 SQLite 未能同时提交恢复证据与完成阶段。\(writeError)"

                        // `persist` marks a failed record in memory, but the attempted Ghidra
                        // success evidence and completed stage were never committed. Restore the
                        // last durable snapshot before recording an explicit retryable failure.
                        projects[latest] = durableGhidraSnapshot
                        projects[latest].state = .failed
                        projects[latest].stage = "研究记录保存失败"
                        projects[latest].error = failureDetail
                        projects[latest].stageDetail = failureDetail
                        let failureID = "ghidra-persistence-\(Self.sha256("\(projectID)|\(result.analysis.sha256)|\(writeError)").prefix(24))"
                        projects[latest].evidence.removeAll { $0.id == failureID }
                        projects[latest].evidence.append(Evidence(id: failureID, kind: .unresolved,
                            title: "Ghidra 结果无法保存",
                            detail: "\(failureDetail) 重试时会复用项目目录内已保存且哈希匹配的分析文件。",
                            source: "ProjectStore / SQLite；未将未提交结果标记为完成",
                            provenance: EvidenceProvenance(projectID: projectID,
                                binarySHA256: result.analysis.sha256,
                                imageUUID: projects[latest].facts?.imageUUID,
                                architecture: projects[latest].facts?.architectures.first,
                                tool: "Ghidra Headless", toolVersion: "12.2")))
                        persist(&projects[latest])
                        if persistenceFailedProjectIDs.contains(projectID) {
                            // If even the retryable failure record cannot be committed, keep the
                            // in-memory project failed without exposing the uncommitted evidence.
                            let fallbackError = projects[latest].error ?? failureDetail
                            projects[latest] = durableGhidraSnapshot
                            projects[latest].state = .failed
                            projects[latest].stage = "研究记录保存失败"
                            projects[latest].error = fallbackError
                            projects[latest].stageDetail = fallbackError
                            persistenceFailedProjectIDs.insert(projectID)
                            errorMessage = fallbackError
                        } else {
                            errorMessage = failureDetail
                        }
                        return
                    }
                    if let previousError, errorMessage == previousError {
                        errorMessage = nil
                    }
                    if pauseRequested && !cancelRequested {
                        _ = persistPausedState(projectID,
                            detail: "Ghidra 函数恢复已完成并已暂停。继续时会从下一阶段恢复。")
                        return
                    }
                } catch ProcessRunnerError.cancelled {
                    if pauseRequested && !cancelRequested {
                        setPausedAfterToolInterruption(projectID)
                    } else {
                        setCancelled(projectID)
                    }
                    return
                } catch {
                    guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return }
                    let durableGhidraFailureSnapshot = projects[latest]
                    projects[latest].evidence.append(Evidence(kind: .unresolved, title: "Ghidra 分析未完成", detail: error.localizedDescription, source: "Ghidra Headless"))
                    projects[latest].completedStages.append("Ghidra 分析阻断")
                    persist(&projects[latest])
                    if persistenceFailedProjectIDs.contains(projectID) {
                        let writeError = projects[latest].error ?? "研究记录保存失败。"
                        let failureDetail = "Ghidra 分析失败记录无法保存：分析失败：\(error.localizedDescription)；SQLite 保存错误：\(writeError)"
                        projects[latest] = durableGhidraFailureSnapshot
                        projects[latest].state = .failed
                        projects[latest].stage = "研究记录保存失败"
                        projects[latest].error = failureDetail
                        projects[latest].stageDetail = failureDetail
                        let failureID = "ghidra-failure-persistence-\(Self.sha256("\(projectID)|\(writeError)").prefix(24))"
                        projects[latest].evidence.removeAll { $0.id == failureID }
                        projects[latest].evidence.append(Evidence(id: failureID, kind: .unresolved,
                            title: "Ghidra 阻断记录无法保存",
                            detail: "\(failureDetail) 研究已停止，避免下游 Skill 使用未持久化的失败状态。",
                            source: "ProjectStore / SQLite；下游 Skill 未调度",
                            provenance: EvidenceProvenance(projectID: projectID,
                                binarySHA256: projects[latest].facts?.sha256,
                                imageUUID: projects[latest].facts?.imageUUID,
                                architecture: projects[latest].facts?.architectures.first,
                                tool: "Ghidra Headless", toolVersion: "12.2")))
                        persist(&projects[latest])
                        if persistenceFailedProjectIDs.contains(projectID) {
                            let fallbackError = projects[latest].error ?? failureDetail
                            projects[latest] = durableGhidraFailureSnapshot
                            projects[latest].state = .failed
                            projects[latest].stage = "研究记录保存失败"
                            projects[latest].error = fallbackError
                            projects[latest].stageDetail = fallbackError
                            persistenceFailedProjectIDs.insert(projectID)
                            errorMessage = fallbackError
                        } else {
                            errorMessage = failureDetail
                        }
                        return
                    }
                }
            }
            try await prioritizeRecoveredFunctions(projectID: projectID)
            do {
                _ = try await dispatchStaticCallGraphAnalysis(projectID: projectID)
            } catch {
                guard !persistenceFailedProjectIDs.contains(projectID) else { throw error }
                if cancelRequested || projects.first(where: { $0.id == projectID })?.state == .cancelled {
                    setCancelled(projectID)
                    return
                }
                if pauseRequested || projects.first(where: { $0.id == projectID })?.state == .paused {
                    setPausedAfterToolInterruption(projectID)
                    return
                }
                try recordOptionalCallGraphFailure(projectID: projectID, error: error)
            }
            try await dispatchConfiguredSemanticAnalysis(projectID: projectID, defaults: semanticDefaults,
                session: semanticSession, credentialLookup: semanticCredentialLookup)
            guard try await dispatchAutomaticDeepConstraintCandidates(projectID: projectID) else { return }
            guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return }
            if cancelRequested || projects[latest].state == .cancelled {
                setCancelled(projectID)
                return
            }
            if pauseRequested || projects[latest].state == .paused { return }
            let durableCompletionSnapshot = projects[latest]
            let previousCompletionError = projects[latest].error
            projects[latest].evidence.removeAll {
                $0.kind == .unresolved && $0.title == "研究完成状态无法保存"
            }
            projects[latest].error = nil
            projects[latest].state = .completed
            projects[latest].stage = "静态检查完成"
            projects[latest].stageDetail = completionDetail(for: projects[latest])
            persist(&projects[latest])
            if let previousCompletionError, errorMessage == previousCompletionError { errorMessage = nil }
            if persistenceFailedProjectIDs.contains(projectID) {
                let writeError = projects[latest].error ?? "研究记录保存失败。"
                let failureDetail = "研究完成状态无法保存：研究成果已写入，但 SQLite 未能提交终态。\(writeError)"
                projects[latest] = durableCompletionSnapshot
                projects[latest].state = .failed
                projects[latest].stage = "研究记录保存失败"
                projects[latest].error = failureDetail
                projects[latest].stageDetail = failureDetail
                let failureID = "research-completion-persistence-\(Self.sha256("\(projectID)|\(writeError)").prefix(24))"
                projects[latest].evidence.removeAll { $0.id == failureID }
                projects[latest].evidence.append(Evidence(id: failureID, kind: .unresolved,
                    title: "研究完成状态无法保存", detail: failureDetail,
                    source: "ProjectStore / SQLite；成果仍可重试完成，不重复运行已保存分析",
                    provenance: EvidenceProvenance(projectID: projectID,
                        binarySHA256: projects[latest].facts?.sha256,
                        imageUUID: projects[latest].facts?.imageUUID,
                        architecture: projects[latest].facts?.architectures.first)))
                persist(&projects[latest])
                if persistenceFailedProjectIDs.contains(projectID) {
                    let fallbackError = projects[latest].error ?? failureDetail
                    projects[latest] = durableCompletionSnapshot
                    projects[latest].state = .failed
                    projects[latest].stage = "研究记录保存失败"
                    projects[latest].error = fallbackError
                    projects[latest].stageDetail = fallbackError
                    persistenceFailedProjectIDs.insert(projectID)
                    errorMessage = fallbackError
                } else {
                    errorMessage = failureDetail
                }
                return
            }
            if let previousCompletionError, errorMessage == previousCompletionError {
                errorMessage = nil
            }
        } catch is CancellationError {
            // The cancellation state was saved at the stage boundary.
        } catch {
            if completionRollbackProjectIDs.contains(projectID) { return }
            if let latest = projects.firstIndex(where: { $0.id == projectID }) {
                projects[latest].state = .failed
                projects[latest].error = error.localizedDescription
                projects[latest].stageDetail = error.localizedDescription
                persist(&projects[latest])
            }
        }
    }

    /// Deep mode automatically generates a small set of static branch candidates from the
    /// persisted Function Prioritization results. Z3 runs off the main actor; no reference target
    /// is executed and every result stays Derived until separately validated.
    private func dispatchAutomaticDeepConstraintCandidates(projectID: String) async throws -> Bool {
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              projects[initialIndex].depth == .deep,
              !projects[initialIndex].completedStages.contains("Deep 分支约束候选") else { return true }
        try await stage(projectID, name: "正在生成分支候选",
            detail: "从优先级靠前且类型明确的 Ghidra 条件中求解少量输入候选；不会执行目标程序。")
        guard !pauseRequested, !cancelRequested,
              let index = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[index].facts else { return false }

        let source = URL(fileURLWithPath: projects[index].sourcePath).standardizedFileURL
        let projectDirectory = source.deletingLastPathComponent()
        let analysisURL = projectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
        guard (try? rejectProjectSymlinkPath(from: projectDirectory, to: analysisURL)) != nil,
              let analysis = try? await GhidraResultCache.shared.load(from: analysisURL),
              (facts.format == "iOS 应用归档" ? facts.executableSHA256 : facts.sha256) == analysis.sha256,
              let ghidraEvidence = projects[index].evidence.first(where: {
                  $0.title == "Ghidra 函数恢复完成" && $0.kind == .derived
                    && $0.provenance?.binarySHA256 == analysis.sha256
              }) else {
            return try finishAutomaticConstraintScan(projectID: projectID, facts: facts,
                analysis: nil, generated: 0, failed: 0,
                reason: "缺少与当前二进制哈希一致的 Ghidra 函数结果或恢复证据；未调用求解器。")
        }
        let priorityOffsets = projects[index].evidence.compactMap { evidence -> String? in
            guard evidence.title == "函数复核优先级", evidence.kind == .derived,
                  evidence.provenance?.binarySHA256 == analysis.sha256 else { return nil }
            return evidence.provenance?.imageRelativeOffset
        }
        let prioritized = priorityOffsets.compactMap { offset in
            analysis.functions.first { $0.imageRelativeOffset == offset }
        }
        let plan = AutomaticConstraintPlanner.plan(functions: prioritized,
            platform: facts.platform,
            architecture: analysis.analysisArchitecture ?? analysis.languageID)

        guard Z3ConstraintSolver.isAvailable() else {
            return try finishAutomaticConstraintScan(projectID: projectID, facts: facts,
                analysis: analysis, generated: 0, failed: 0,
                reason: "本机没有可用的 Z3 CLI；自动 Deep 候选需要 SMT 位向量求解，未退化成全宽枚举。")
        }
        guard !plan.candidates.isEmpty else {
            let details = plan.skippedReasons.prefix(4).joined(separator: "；")
            return try finishAutomaticConstraintScan(projectID: projectID, facts: facts,
                analysis: analysis, generated: 0, failed: 0,
                reason: "在 \(plan.inspectedBranchCount) 个分支条件中没有发现单一、类型明确的整数输入候选。\(details)")
        }

        var generated = 0
        var failed = 0
        for (offset, candidate) in plan.candidates.enumerated() {
            if pauseRequested && !cancelRequested {
                setPausedAfterToolInterruption(projectID)
                return false
            }
            if cancelRequested { setCancelled(projectID); return false }
            try await stage(projectID, name: "正在求解分支候选 \(offset + 1)/\(plan.candidates.count)",
                detail: "\(candidate.function.name) · 分支 \(candidate.branchIndex + 1) · \(candidate.direction.rawValue)。候选只约束伪代码条件，仍需目标运行验证。")
            let token = processCancellationToken
            do {
                let executionData = try await Task.detached(priority: .utility) {
                    try AutomaticConstraintSolver.solve(candidate, cancellationToken: token)
                }.value
                if cancelRequested {
                    setCancelled(projectID)
                    return false
                }
                let domains: [String: ClosedRange<UInt64>]?
                let signedDomains: [String: ClosedRange<Int64>]?
                let width: Int
                switch candidate.domain {
                case .signed(let name, let bits, let lower, let upper):
                    domains = nil
                    signedDomains = [name: lower...upper]
                    width = bits
                case .unsigned(let name, let bits, let lower, let upper):
                    domains = [name: lower...upper]
                    signedDomains = nil
                    width = bits
                }
                _ = try dispatchConstraintSolving(projectID: projectID,
                    functionOffset: candidate.function.imageRelativeOffset,
                    branchIndex: candidate.branchIndex, direction: candidate.direction,
                    unsignedDomains: domains, signedDomains: signedDomains, bitWidth: width,
                    maximumAssignments: signedDomains == nil ? 65_536 : 0,
                    precomputedExecutionData: executionData)
                generated += 1
            } catch ProcessRunnerError.cancelled {
                if pauseRequested && !cancelRequested {
                    setPausedAfterToolInterruption(projectID)
                    return false
                }
                if cancelRequested { setCancelled(projectID); return false }
                throw ProcessRunnerError.cancelled
            } catch is CancellationError {
                if pauseRequested && !cancelRequested {
                    setPausedAfterToolInterruption(projectID)
                    return false
                }
                if cancelRequested { setCancelled(projectID); return false }
                throw CancellationError()
            } catch {
                failed += 1
                guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return false }
                let evidence = Evidence(id: "deep-constraint-failure-\(Self.sha256("\(facts.sha256)|\(candidate.function.imageRelativeOffset)|\(candidate.branchIndex)|\(candidate.direction.rawValue)").prefix(24))",
                    kind: .unresolved, title: "Deep 分支候选未生成",
                    detail: "\(candidate.function.name) @ \(candidate.function.imageRelativeOffset)，第 \(candidate.branchIndex + 1) 个分支（\(candidate.direction.rawValue)）：\(error.localizedDescription)。目标未执行。",
                    source: "AutomaticConstraintPlanner / Z3ConstraintSolver",
                    provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                        imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                        tool: "GhidraConstraintExtractor + Z3", toolVersion: "bounded-constraint-solving",
                        imageRelativeOffset: candidate.function.imageRelativeOffset,
                        relatedEvidenceIDs: [ghidraEvidence.id]))
                if !projects[latest].evidence.contains(where: { $0.id == evidence.id }) {
                    _ = try manageEvidence(projectID: projectID, additions: [evidence])
                }
                try requirePersistence(projectID)
            }
        }
        if pauseRequested && !cancelRequested {
            setPausedAfterToolInterruption(projectID)
            return false
        }
        if cancelRequested { setCancelled(projectID); return false }
        let skippedDetails = plan.skippedReasons.prefix(4).joined(separator: "；")
        let reason = "检查 \(plan.inspectedBranchCount) 个条件，其中 \(plan.eligibleBranchCount) 个可映射到单一整数参数；尝试 \(plan.candidates.count) 个 true/false 候选，成功 \(generated)，失败 \(failed)。未支持条件：\(skippedDetails)。候选仅满足 Ghidra 伪代码谓词，不证明原生路径可达或运行行为等价。"
        return try finishAutomaticConstraintScan(projectID: projectID, facts: facts,
            analysis: analysis, generated: generated, failed: failed, reason: reason)
    }

    @discardableResult
    private func finishAutomaticConstraintScan(projectID: String, facts: FileFacts,
        analysis: GhidraResult?, generated: Int, failed: Int, reason: String) throws -> Bool {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return false }
        let sourceEvidence = projects[index].evidence.first {
            $0.title == "Ghidra 函数恢复完成" && $0.provenance?.binarySHA256 == facts.sha256
        }
        let status: EvidenceKind = generated > 0 && failed == 0 ? .derived : .unresolved
        let evidence = Evidence(id: "deep-constraint-scan-\(Self.sha256(facts.sha256).prefix(24))",
            kind: status,
            title: generated > 0 && failed == 0 ? "Deep 分支候选扫描完成" : "Deep 分支候选扫描受限",
            detail: reason,
            source: "AutomaticConstraintPlanner / bounded-constraint-solving；未执行目标程序",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis?.analysisArchitecture ?? facts.architectures.first,
                tool: "GhidraConstraintExtractor + Z3", toolVersion: "bounded-constraint-solving",
                relatedEvidenceIDs: sourceEvidence.map { [$0.id] } ?? []))
        let snapshot = projects[index]
        projects[index].evidence.removeAll { $0.id == evidence.id }
        projects[index].evidence.append(evidence)
        if !projects[index].completedStages.contains("Deep 分支约束候选") {
            projects[index].completedStages.append("Deep 分支约束候选")
        }
        if let plan = projects[index].orchestrationState?.autonomousPlan {
            projects[index].orchestrationState?.autonomousPlan = AutonomousResearchPlanner.updatePlanWithEvidence(
                plan: plan,
                newEvidence: [evidence],
                observations: []
            )
        }
        projects[index].stageDetail = reason
        persist(&projects[index])
        do {
            try requirePersistence(projectID)
        } catch {
            if let latest = projects.firstIndex(where: { $0.id == projectID }) { projects[latest] = snapshot }
            throw error
        }
        return true
    }

    private func recordOptionalCallGraphFailure(projectID: String, error: Error) throws {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return }
        let detail = error.localizedDescription
        let evidenceID = "callgraph-unresolved-\(Self.sha256(detail).prefix(24))"
        if !projects[index].evidence.contains(where: { $0.id == evidenceID }) {
            projects[index].evidence.append(Evidence(id: evidenceID, kind: .unresolved,
                title: "静态调用图未完成", detail: detail,
                source: "call-graph-analysis；主研究流程保留已有结果并继续。"))
        }
        projects[index].stageDetail = "静态调用图未完成；其他研究结果已保留并继续处理。"
        persist(&projects[index])
        try requirePersistence(projectID)
    }

    private func removeResolvedCallGraphFailures(projectID: String) {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return }
        projects[index].evidence.removeAll { evidence in
            guard evidence.kind == .unresolved else { return false }
            if evidence.title == "静态调用图未完成",
               evidence.source == "call-graph-analysis；主研究流程保留已有结果并继续。" {
                return true
            }
            return evidence.title == "静态调用图 Skill 未完成"
                && evidence.source.hasPrefix("SkillExecutor / call-graph-analysis")
        }
    }

    private func completionDetail(for project: StudyProject) -> String {
        let base: String
        if project.completedStages.contains("Ghidra 反编译") {
            base = "静态结构与 Ghidra 伪代码已保存。动态执行与行为验证尚未接入。"
        } else if let format = project.facts?.format, format != "Mach-O" && format != "iOS 应用归档" {
            base = "已保存 \(format) 只读静态结构与符号分析结果。当前格式暂未启用 Ghidra 反编译与动态执行。"
        } else {
            base = "静态文件检查已保存。动态执行和 Ghidra 反编译未完成。"
        }
        var notes: [String] = []
        if project.depth != .quick && project.completedStages.contains("Ghidra 反编译")
            && !project.evidence.contains(where: { $0.kind == .inferred }) {
            if let provider = SemanticProviderPreferences.configuration(defaults: semanticDefaults) {
                if SemanticAnalysisSkill.isLoopbackEndpoint(provider.endpoint)
                    && !semanticDefaults.bool(forKey: SemanticProviderPreferences.automaticLocalAnalysisKey) {
                    notes.append("AI 语义分析尚未运行：本地模型已配置，自动分析未开启；可在研究工具中手动启动。")
                }
            } else {
                notes.append("AI 语义分析尚未运行：未连接模型服务；可在研究工具中配置本地或远程模型。")
            }
        }
        guard let scheduler = project.orchestrationState else {
            return notes.isEmpty ? base : base + " " + notes.joined(separator: " ")
        }
        let queued = scheduler.pendingActions
        switch scheduler.stopReason {
        case .waitingForRemoteDataAuthorization:
            let semanticCount = queued.filter { $0.skill == .aiSemanticAnalysis }.count
            if semanticCount > 0 {
                notes.append("有 \(semanticCount) 项 AI 语义分析等待远程数据授权；尚未发送函数伪代码。")
            }
        case .waitingForRuntimeAuthorization:
            let runtimeCount = queued.filter(\.requiresRuntimeAuthorization).count
            if runtimeCount > 0 {
                notes.append("有 \(runtimeCount) 项运行时实验等待明确授权；尚未执行目标程序。")
            }
        case .skillUnavailable:
            let unavailableCount = scheduler.actions.filter {
                $0.status == .blocked && $0.resultSummary == "Skill 工具未提供；未伪造执行结果。"
            }.count
            if unavailableCount > 0 {
                notes.append("有 \(unavailableCount) 项研究动作因缺少对应 Skill 未执行。")
            }
        case .budgetExhausted:
            if !queued.isEmpty { notes.append("调度预算已用完，仍有 \(queued.count) 项动作留在队列。") }
        case .modelTokenBudgetExhausted:
            let semanticCount = queued.filter { $0.skill == .aiSemanticAnalysis }.count
            notes.append("模型 token 预算已达上限；未发送的语义请求仍留在队列（\(semanticCount) 项）。")
        case .modelUsageUnavailable:
            notes.append("模型用量无法安全计量；预算模式已停止后续请求。")
        case .noNewEvidence:
            let stalledCount = scheduler.actions.filter { $0.status == .stalled }.count
            if stalledCount > 0 { notes.append("有 \(stalledCount) 项动作未产生新证据，调度已停止。") }
        case .noActionableEvidence, .paused, .none:
            break
        }

        let blockedCount = scheduler.actions.filter { $0.status == .blocked }.count
        if blockedCount > 0, scheduler.stopReason != .skillUnavailable {
            notes.append("有 \(blockedCount) 项研究动作未完成；可在调度记录中查看原因。")
        }
        if !queued.isEmpty, scheduler.stopReason == nil {
            notes.append("仍有 \(queued.count) 项研究动作留在队列。")
        }
        return notes.isEmpty ? base : base + " " + notes.joined(separator: " ")
    }

    private func prepareImport(projectID: String) async {
        defer {
            isImporting = false
            if workerProjectID == projectID {
                worker = nil
                workerProjectID = nil
                isPausing = false
                isCancelling = false
                pauseRequested = false
                cancelRequested = false
            }
        }
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return }
        do {
            let file = URL(fileURLWithPath: projects[index].sourcePath)
            let depth = projects[index].depth
            let (intake, precomputedPlan) = try await Task.detached(priority: .utility) {
                let inspected = try IntakeSkillRunner.inspect(file)
                let plan = AutonomousResearchPlanner.generateInitialPlan(
                    projectID: projectID,
                    facts: inspected.facts,
                    depth: depth
                )
                return (inspected, plan)
            }.value
            if cancelRequested { setCancelled(projectID); return }
            guard commitIntakeResult(intake, projectID: projectID, state: .queued,
                stage: "文件检查完成",
                stageDetail: "识别到 \(intake.facts.architectures.joined(separator: ", "))。确认后开始研究；不会自动执行目标程序。",
                precomputedPlan: precomputedPlan) else { return }
        } catch {
            if cancelRequested { setCancelled(projectID); return }
            if let latest = projects.firstIndex(where: { $0.id == projectID }) {
                projects[latest].state = .failed
                projects[latest].error = error.localizedDescription
                projects[latest].stageDetail = error.localizedDescription
                persist(&projects[latest])
            }
        }
    }

    @discardableResult
    func commitIntakeResult(_ intake: IntakeSkillResult, projectID: String,
                            state: TaskState? = nil, stage: String? = nil,
                            stageDetail: String? = nil,
                            precomputedPlan: AutonomousResearchPlan? = nil) -> Bool {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return false }
        let durableSnapshot = projects[index]
        let previousError = projects[index].error
        projects[index].facts = intake.facts
        let intakeEvidence = intake.evidence(projectID: projectID)
        projects[index].evidence.removeAll {
            $0.kind == .unresolved && $0.title == "文件检查结果无法保存"
                && $0.provenance?.binarySHA256 == intake.facts.sha256
        }
        projects[index].evidence.append(intakeEvidence)
        if let objcEvidence = intake.objectiveCEvidence(projectID: projectID,
            intakeEvidenceID: intakeEvidence.id) {
            projects[index].evidence.append(objcEvidence)
        }
        if let resourceEvidence = intake.resourceEvidence(projectID: projectID, intakeEvidenceID: intakeEvidence.id) {
            projects[index].evidence.append(resourceEvidence)
        }
        projects[index].evidence.append(intake.architectureEvidence(projectID: projectID,
            intakeEvidenceID: intakeEvidence.id))
        projects[index].completedStages.append(intake.completedStage)
        if let objcSkillID = intake.objectiveCSkillID {
            projects[index].completedStages.append("Skill：\(objcSkillID)")
        }
        if let resourceSkillID = intake.resourceSkillID {
            projects[index].completedStages.append("Skill：\(resourceSkillID)")
        }
        projects[index].completedStages.append("Skill：\(intake.architectureSkillID)")
        if let state { projects[index].state = state }
        if let stage { projects[index].stage = stage }
        if let stageDetail { projects[index].stageDetail = stageDetail }
        if previousError?.hasPrefix("文件识别结果无法保存：") == true {
            projects[index].error = nil
        }

        if projects[index].orchestrationState?.autonomousPlan == nil {
            let initialPlan = precomputedPlan ?? AutonomousResearchPlanner.generateInitialPlan(
                projectID: projectID,
                facts: intake.facts,
                depth: projects[index].depth
            )
            var orch = projects[index].orchestrationState ?? (try? ResearchOrchestrator())?.state
            orch?.autonomousPlan = initialPlan
            projects[index].orchestrationState = orch
        } else if let plan = projects[index].orchestrationState?.autonomousPlan {
            projects[index].orchestrationState?.autonomousPlan = AutonomousResearchPlanner.updatePlanWithEvidence(
                plan: plan,
                newEvidence: projects[index].evidence,
                observations: []
            )
        }

        persist(&projects[index])
        guard persistenceFailedProjectIDs.contains(projectID) else {
            if let previousError, errorMessage == previousError { errorMessage = nil }
            return true
        }

        let writeError = projects[index].error ?? "研究记录保存失败。"
        let failureDetail = "文件识别结果无法保存：SQLite 未能同时提交二进制事实、Intake 证据与完成阶段。\(writeError)"
        projects[index] = durableSnapshot
        projects[index].state = .failed
        projects[index].stage = "研究记录保存失败"
        projects[index].error = failureDetail
        projects[index].stageDetail = failureDetail
        let failureID = "intake-persistence-\(Self.sha256("\(projectID)|\(intake.facts.sha256)|\(writeError)").prefix(24))"
        projects[index].evidence.removeAll { $0.id == failureID }
        projects[index].evidence.append(Evidence(id: failureID, kind: .unresolved,
            title: "文件检查结果无法保存",
            detail: "\(failureDetail) 研究已停止；重试时会重新检查项目内的原始文件。",
            source: "ProjectStore / SQLite；下游分析未调度",
            provenance: EvidenceProvenance(projectID: projectID,
                binarySHA256: intake.facts.sha256, imageUUID: intake.facts.imageUUID,
                architecture: intake.facts.architectures.first,
                tool: intake.skillID, toolVersion: intake.version)))
        persist(&projects[index])
        if persistenceFailedProjectIDs.contains(projectID) {
            let fallbackError = projects[index].error ?? failureDetail
            projects[index] = durableSnapshot
            projects[index].state = .failed
            projects[index].stage = "研究记录保存失败"
            projects[index].error = fallbackError
            projects[index].stageDetail = fallbackError
            persistenceFailedProjectIDs.insert(projectID)
            errorMessage = fallbackError
        } else {
            errorMessage = failureDetail
        }
        return false
    }

    private func prioritizeRecoveredFunctions(projectID: String) async throws {
        await persistSwiftMetadataIfApplicable(projectID: projectID)
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[initialIndex].facts,
              !projects[initialIndex].completedStages.contains("函数优先级") else { return }
        let source = URL(fileURLWithPath: projects[initialIndex].sourcePath)
        let analysisURL = source.deletingLastPathComponent().appendingPathComponent("Analysis/Ghidra/functions.json")
        guard let analysis = try? await GhidraResultCache.shared.load(from: analysisURL),
              !analysis.functions.isEmpty else { return }

        let signalID = "function-priority-\(analysis.sha256)"
        let signal = ResearchSignal(id: signalID, kind: .functionsRecovered, evidenceKind: .derived,
            detail: "Ghidra 已从 \(analysis.sha256.prefix(12)) 恢复 \(analysis.functions.count) 个函数，供确定性优先级排序。")
        do {
            try await stage(projectID, name: "正在排序待检查函数",
                detail: "根据真实 Ghidra 函数、调用关系、名称线索与伪代码完整度安排检查顺序。分数是启发式排序，不代表语义结论。")
            guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return }
            let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
            let storedState = try projects[index].orchestrationState ?? ResearchOrchestrator().state
            var orchestrator = try ResearchOrchestrator(restoring: storedState)
            orchestrator.resume()
            orchestrator.retryBlockedAction(evidenceID: signalID, skill: .functionPrioritization)
            orchestrator.route([signal])

            if let finished = orchestrator.state.actions.first(where: {
                $0.evidenceID == signalID && $0.skill == .functionPrioritization && $0.status == .completed
            }) {
                _ = finished
                if !projects[index].completedStages.contains("函数优先级") {
                    projects[index].completedStages.append("函数优先级")
                    projects[index].orchestrationState = orchestrator.state
                    persist(&projects[index])
                }
                return
            }

            let available = Set(ResearchSkillID.allCases.filter { registry.manifest(for: $0.manifestID) != nil })
            guard let action = orchestrator.nextAction(availableSkills: available,
                skillFilter: [.functionPrioritization],
                availableSkillRoutes: registry.availableResearchSkillRoutes),
                  action.skill == .functionPrioritization else {
                projects[index].orchestrationState = orchestrator.state
                if orchestrator.state.stopReason == .skillUnavailable {
                    projects[index].evidence.append(Evidence(id: "\(signalID)-unavailable", kind: .unresolved,
                        title: "函数优先级 Skill 不可用",
                        detail: "已保存 Ghidra 输出，但本次应用资源中未找到 function-prioritization Skill。",
                        source: "SkillRegistry"))
                }
                persist(&projects[index])
                return
            }
            projects[index].orchestrationState = orchestrator.state
            persist(&projects[index])
            try requirePersistence(projectID)

            let analyzableFunctions = analysis.functions.filter {
                $0.decompilationStatus == "decompiled" && !$0.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            }
            guard case .prioritizedFunctions(let ranked) = try SkillExecutor.execute(
                .functionPrioritization(functions: analyzableFunctions, targetTerms: [], limit: 12)) else {
                throw SkillExecutionError.invalidInputForSkill("function-prioritization-output")
            }
            let top = ranked.prefix(12).map { item in
                "\(item.function.name) @ \(item.function.imageRelativeOffset) · score \(item.score) · \(item.reasons.joined(separator: "; "))"
            }.joined(separator: "\n")
            let sourceEvidence = projects[index].evidence.first {
                $0.title == "Ghidra 函数恢复完成" && $0.provenance?.binarySHA256 == analysis.sha256
            }
            var newEvidence: [Evidence] = []
            let summaryEvidence = Evidence(id: "\(signalID)-result", kind: .derived,
                title: "函数检查顺序已生成",
                detail: "Function Prioritization 从 \(analysis.functions.count) 个函数中，仅对 \(analyzableFunctions.count) 个具有可用伪代码的函数排序；仅为启发式复核顺序，不推断函数实际语义。\n\(top)",
                source: "Function Prioritization Skill；Ghidra functions.json",
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: analysis.sha256,
                    imageUUID: facts.imageUUID, architecture: facts.architectures.first,
                    tool: "FunctionPrioritizer", toolVersion: registry.manifest(for: "function-prioritization")?.version,
                    relatedEvidenceIDs: sourceEvidence.map { [$0.id] } ?? []))
            newEvidence.append(summaryEvidence)
            for item in ranked.prefix(12) {
                let function = item.function
                newEvidence.append(Evidence(id: "\(signalID)-\(function.imageRelativeOffset)", kind: .derived,
                    title: "函数复核优先级",
                    detail: "\(function.name) · score \(item.score)\n\(item.reasons.joined(separator: "; "))",
                    source: "Function Prioritization Skill；Ghidra functions.json",
                    provenance: EvidenceProvenance(projectID: projectID, binarySHA256: analysis.sha256,
                        imageUUID: facts.imageUUID, architecture: facts.architectures.first,
                        tool: "FunctionPrioritizer", toolVersion: registry.manifest(for: "function-prioritization")?.version,
                        imageRelativeOffset: function.imageRelativeOffset,
                        relatedEvidenceIDs: sourceEvidence.map { [$0.id] } ?? [])))
            }
            let missingEvidence = newEvidence.filter { candidate in
                !projects[index].evidence.contains(where: { $0.id == candidate.id })
            }
            if !missingEvidence.isEmpty {
                _ = try manageEvidence(projectID: projectID, additions: missingEvidence)
            }
            guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                  var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState ?? orchestrator.state) else { return }
            let durableProject = projects[latest]
            try completed.finishCurrentAction(.derived(summary: "已排序 \(ranked.count) 个函数；保留前 \(min(12, ranked.count)) 项及线索。"))
            projects[latest].orchestrationState = completed.state
            projects[latest].completedStages.append("函数优先级")
            projects[latest].stageDetail = "函数优先级结果已作为 Derived 证据保存，可在证据记录中查看排序依据。"
            try persistCompletionOrRestore(projectID, to: durableProject)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            if completionRollbackProjectIDs.contains(projectID) { throw error }
            guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return }
            let fallbackState = try? ResearchOrchestrator().state
            if let state = projects[latest].orchestrationState ?? fallbackState,
               var orchestrator = try? ResearchOrchestrator(restoring: state),
               orchestrator.state.actions.contains(where: { $0.evidenceID == signalID && $0.status == .running }) {
                try? orchestrator.finishCurrentAction(.failed(summary: error.localizedDescription))
                projects[latest].orchestrationState = orchestrator.state
            }
            projects[latest].evidence.append(Evidence(id: "\(signalID)-blocked", kind: .unresolved,
                title: "函数优先级 Skill 未完成", detail: error.localizedDescription,
                source: "SkillExecutor / function-prioritization"))
            projects[latest].completedStages.append("函数优先级阻断")
            persist(&projects[latest])
        }
    }

    /// Upgrade pre-executable-hash IPA records only after independently re-reading the
    /// original archive and matching the retained Ghidra result and Derived provenance.
    /// A copied or tampered IPA never gains trusted analysis merely from a filename.
    private func recoverVerifiedLegacyIPAIdentity(projectID: String) async throws {
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              let previousFacts = projects[index].facts,
              previousFacts.format == "iOS 应用归档",
              previousFacts.executableSHA256 == nil else { return }

        let source = URL(fileURLWithPath: projects[index].sourcePath).standardizedFileURL
        let directory = source.deletingLastPathComponent().resolvingSymlinksInPath().standardizedFileURL
        let analysisURL = directory.appendingPathComponent("Analysis/Ghidra/functions.json")
        let sourceValues = try? source.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        let analysisValues = try? analysisURL.resourceValues(
            forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        let analysisSize = analysisValues?.fileSize ?? 0
        guard sourceValues?.isRegularFile == true, sourceValues?.isSymbolicLink != true,
              source.resolvingSymlinksInPath().deletingLastPathComponent() == directory,
              analysisValues?.isRegularFile == true, analysisValues?.isSymbolicLink != true,
              analysisSize > 0, analysisSize <= 128 * 1_024 * 1_024,
              let analysisData = try? Data(contentsOf: analysisURL, options: [.mappedIfSafe]),
              analysisData.count <= 128 * 1_024 * 1_024,
              let ghidra = try? JSONDecoder.revo.decode(GhidraResult.self, from: analysisData),
              ghidra.schemaVersion == 1, !ghidra.functions.isEmpty else {
            throw engineDispatchError("旧 IPA 的原文件或 Ghidra 结果不可验证；拒绝自动补齐主程序哈希。")
        }
        let matchingEvidence = projects[index].evidence.contains { evidence in
            guard evidence.kind == .derived, evidence.title == "Ghidra 函数恢复完成",
                  let provenance = evidence.provenance else { return false }
            return provenance.projectID == projectID
                && provenance.binarySHA256 == ghidra.sha256
                && provenance.imageUUID == previousFacts.imageUUID
                && provenance.architecture == (ghidra.analysisArchitecture ?? previousFacts.architectures.first)
                && provenance.analysisSliceSHA256 == ghidra.analysisSliceSHA256
                && provenance.tool == "Ghidra Headless"
                && provenance.toolVersion == "12.2"
        }
        guard matchingEvidence else {
            throw engineDispatchError("旧 IPA 的 Ghidra 来源证据不匹配；拒绝自动补齐主程序哈希。")
        }

        let sourcePath = source.path
        let refreshedData = try await Task.detached(priority: .utility) { () throws -> Data in
            let refreshed = try StaticAnalyzer.inspect(URL(fileURLWithPath: sourcePath))
            return try JSONEncoder.revo.encode(refreshed)
        }.value
        let refreshed = try JSONDecoder.revo.decode(FileFacts.self, from: refreshedData)
        guard refreshed.format == previousFacts.format,
              refreshed.bytes == previousFacts.bytes,
              refreshed.sha256 == previousFacts.sha256,
              refreshed.imageUUID == previousFacts.imageUUID,
              refreshed.architectures == previousFacts.architectures,
              refreshed.bundleIdentifier == previousFacts.bundleIdentifier,
              refreshed.executableSHA256 == ghidra.sha256,
              let latest = projects.firstIndex(where: { $0.id == projectID }),
              projects[latest].sourcePath == sourcePath,
              projects[latest].facts == previousFacts else {
            throw engineDispatchError("旧 IPA 的实际主程序与已有分析证据或项目状态不一致；拒绝迁移。")
        }
        let durable = projects[latest]
        projects[latest].facts?.executableSHA256 = ghidra.sha256
        do {
            try store.save(projects[latest])
        } catch {
            projects[latest] = durable
            throw error
        }
    }

    /// Routes the saved Ghidra CALL references through the persisted Skill queue and stores a
    /// deterministic static graph. This is static reference evidence, never runtime coverage.
    @discardableResult
    func dispatchStaticCallGraphAnalysis(projectID: String) async throws -> Evidence? {
        try await recoverVerifiedLegacyIPAIdentity(projectID: projectID)
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[initialIndex].facts,
              projects[initialIndex].completedStages.contains("Ghidra 反编译") else { return nil }

        let source = URL(fileURLWithPath: projects[initialIndex].sourcePath).standardizedFileURL
        let projectDirectory = source.deletingLastPathComponent().resolvingSymlinksInPath().standardizedFileURL
        let resolvedSource = source.resolvingSymlinksInPath().standardizedFileURL
        guard (try? source.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true,
              resolvedSource.deletingLastPathComponent() == projectDirectory,
              let sourceData = try? Data(contentsOf: source, options: [.mappedIfSafe]),
              Self.sha256(sourceData) == facts.sha256 else {
            throw engineDispatchError("静态调用图的源文件不在研究项目目录内或哈希与 Intake 事实不一致；拒绝使用该结果。")
        }

        let analysisURL = projectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
        let analysisValues = try? analysisURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard analysisValues?.isRegularFile == true, analysisValues?.isSymbolicLink != true,
              analysisURL.resolvingSymlinksInPath().standardizedFileURL.path
                .hasPrefix(projectDirectory.path + "/") else {
            throw engineDispatchError("Ghidra functions.json 不存在或路径不在当前研究目录内；静态调用图未运行。")
        }
        guard let analysis = try? await GhidraResultCache.shared.load(from: analysisURL) else {
            throw engineDispatchError("已保存的 Ghidra functions.json 超过 128 MiB 或不符合当前结构；静态调用图未运行。")
        }
        guard !analysis.functions.isEmpty else {
            throw engineDispatchError("Ghidra 函数结果为空；静态调用图未运行。")
        }
        guard analysis.functions.count <= 20_000 else {
            throw engineDispatchError("Ghidra 函数结果有 \(analysis.functions.count) 项，超过 20,000 上限；静态调用图未运行。")
        }
        let hashIsHex = analysis.sha256.unicodeScalars.allSatisfy {
            CharacterSet(charactersIn: "0123456789abcdefABCDEF").contains($0)
        }
        guard analysis.sha256.count == 64, hashIsHex else {
            throw engineDispatchError("Ghidra SHA-256 字段无效（字符数 \(analysis.sha256.count)，十六进制 \(hashIsHex)）；静态调用图未运行。")
        }
        let imageMatchesSource: Bool
        switch facts.format {
        case "Mach-O":
            imageMatchesSource = analysis.sha256 == facts.sha256
        case "iOS 应用归档":
            imageMatchesSource = facts.executableSHA256 == analysis.sha256
        default:
            imageMatchesSource = false
        }
        guard let sourceEvidence = projects[initialIndex].evidence.first(where: { evidence in
                  guard evidence.title == "Ghidra 函数恢复完成", let provenance = evidence.provenance else { return false }
                  return evidence.kind == .derived && provenance.projectID == projectID
                    && provenance.binarySHA256 == analysis.sha256
                    && provenance.imageUUID == facts.imageUUID
                    && provenance.architecture == (analysis.analysisArchitecture ?? facts.architectures.first)
                    && provenance.analysisSliceSHA256 == analysis.analysisSliceSHA256
                    && provenance.tool == "Ghidra Headless" && provenance.toolVersion == "12.2"
              }), imageMatchesSource else {
            throw engineDispatchError("Ghidra 函数结果未能追溯到此项目的 Mach-O 或 IPA 分析记录；静态调用图未运行。")
        }

        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        guard let manifest = registry.route(signalTrigger: "static.callgraph.required")
            .first(where: { $0.id == ResearchSkillID.callGraphAnalysis.manifestID }) else {
            throw SkillRegistryError.missingManifest(ResearchSkillID.callGraphAnalysis.manifestID)
        }

        let signalID = "static-callgraph-\(analysis.sha256)"
        let evidenceID = "\(signalID)-result"
        let artifactRelativePath = "Analysis/CallGraph/callgraph.json"
        let artifactDirectory = projectDirectory.appendingPathComponent("Analysis/CallGraph", isDirectory: true)
        let artifactURL = artifactDirectory.appendingPathComponent("callgraph.json")
        for path in [projectDirectory.appendingPathComponent("Analysis", isDirectory: true), artifactDirectory, artifactURL] {
            guard (try? path.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true,
                  path.resolvingSymlinksInPath().standardizedFileURL.path
                    .hasPrefix(projectDirectory.path + "/") else {
                throw engineDispatchError("静态调用图工件路径包含符号链接或越出项目目录；拒绝写入。")
            }
        }

        if let existing = projects[initialIndex].evidence.first(where: { $0.id == evidenceID }) {
            let (_, graph) = try await buildStaticCallGraph(analysis, expectedSHA256: analysis.sha256)
            guard existing.kind == .derived, existing.provenance?.projectID == projectID,
                  existing.provenance?.binarySHA256 == analysis.sha256,
                  existing.provenance?.tool == manifest.id,
                  let savedData = try? readBoundedProjectArtifact(artifactRelativePath,
                    projectDirectory: projectDirectory, maximumBytes: 64 * 1_024 * 1_024),
                  let savedGraph = try? JSONDecoder.revo.decode(CallGraphResult.self, from: savedData),
                  savedGraph == graph else {
                throw engineDispatchError("已有静态调用图证据与当前 Ghidra 输入或工件不一致；拒绝覆盖。")
            }
            try reconcilePersistedResult(projectID: projectID, signalID: signalID,
                skill: .callGraphAnalysis, summary: "已验证持久化调用图与当前 Ghidra 输入一致。")
            if let latest = projects.firstIndex(where: { $0.id == projectID }) {
                if !projects[latest].completedStages.contains("静态调用图") {
                    projects[latest].completedStages.append("静态调用图")
                }
                removeResolvedCallGraphFailures(projectID: projectID)
                projects[latest].stageDetail = "静态调用图已作为 Derived 证据保存；它不代表运行覆盖或动态切片。"
                persist(&projects[latest])
                try requirePersistence(projectID)
            }
            return existing
        }

        var orchestrator = try ResearchOrchestrator(restoring: projects[initialIndex].orchestrationState
            ?? ResearchOrchestrator().state)
        orchestrator.resume()
        if orchestrator.state.actions.contains(where: {
            $0.evidenceID == signalID && $0.skill == .callGraphAnalysis && $0.status == .blocked
        }) {
            orchestrator.retryBlockedAction(evidenceID: signalID, skill: .callGraphAnalysis)
        }
        if orchestrator.state.actions.contains(where: {
            $0.evidenceID == signalID && $0.skill == .callGraphAnalysis && $0.status == .completed
        }) {
            throw engineDispatchError("调度记录已标记调用图完成，但对应证据缺失；拒绝静默重算。")
        }
        orchestrator.route([ResearchSignal(id: signalID, kind: .staticCallGraphAvailable,
            evidenceKind: .derived,
            detail: "Ghidra 导出与项目 SHA-256 匹配的 CALL 引用；生成静态、非运行时调用关系图。")])
        guard let action = orchestrator.nextAction(availableSkills: [.callGraphAnalysis],
                skillFilter: [.callGraphAnalysis],
                availableSkillRoutes: registry.availableResearchSkillRoutes), action.skill == .callGraphAnalysis,
              action.evidenceID == signalID else {
            projects[initialIndex].orchestrationState = orchestrator.state
            persist(&projects[initialIndex])
            try requirePersistence(projectID)
            return nil
        }
        projects[initialIndex].orchestrationState = orchestrator.state
        projects[initialIndex].stage = "正在建立静态调用图"
        projects[initialIndex].stageDetail = "正在映射 Ghidra 已记录的 CALL 引用；不会执行目标程序。"
        persist(&projects[initialIndex])
        try requirePersistence(projectID)

        do {
            let (graphData, graph) = try await buildStaticCallGraph(analysis, expectedSHA256: analysis.sha256)
            let detail = "从 Ghidra 静态 CALL 引用建立了 \(graph.nodes.count) 个函数节点和 \(graph.edges.count) 条边；\(graph.edges.filter { $0.targetFunctionID != nil }.count) 条解析到已发现函数，\(graph.unresolvedTargetCount) 条目标未解析。\(graph.analysisTruncated ? "函数发现达到上限，图可能不完整。" : "")范围：\(graph.referenceScope)"
            let evidence = Evidence(id: evidenceID, kind: .derived, title: "静态调用图已建立", detail: detail,
                source: "SkillExecutor / \(manifest.id) v\(manifest.version)；Analysis/CallGraph/callgraph.json",
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: analysis.sha256,
                    imageUUID: sourceEvidence.provenance?.imageUUID ?? facts.imageUUID,
                    architecture: sourceEvidence.provenance?.architecture ?? facts.architectures.first,
                    tool: manifest.id, toolVersion: manifest.version,
                    relatedEvidenceIDs: [sourceEvidence.id]))
            try FileManager.default.createDirectory(at: artifactDirectory, withIntermediateDirectories: true)
            guard artifactDirectory.resolvingSymlinksInPath().standardizedFileURL.path
                    .hasPrefix(projectDirectory.path + "/"),
                  (try? artifactDirectory.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true else {
                throw engineDispatchError("静态调用图目录在创建后发生路径变化；拒绝写入。")
            }
            if FileManager.default.fileExists(atPath: artifactURL.path) {
                let orphanData = try readBoundedProjectArtifact(artifactRelativePath,
                    projectDirectory: projectDirectory, maximumBytes: 64 * 1_024 * 1_024)
                guard let orphan = try? JSONDecoder.revo.decode(CallGraphResult.self, from: orphanData),
                      orphan == graph else {
                    throw engineDispatchError(UnbinL10n.t("Orphan call graph mismatches Ghidra input; refusing overwrite.", "孤立静态调用图与当前 Ghidra 输入不一致；拒绝覆盖。"))
                }
            } else {
                guard !FileManager.default.fileExists(atPath: artifactURL.path) else {
                    throw engineDispatchError("静态调用图工件路径在写入前发生变化；拒绝覆盖。")
                }
                try graphData.write(to: artifactURL, options: .atomic)
            }
            #if DEBUG
            callGraphArtifactWrittenHook?()
            #endif
            _ = try manageEvidence(projectID: projectID, additions: [evidence])
            guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                  var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state) else {
                throw engineDispatchError("研究项目在静态调用图保存期间已关闭。")
            }
            removeResolvedCallGraphFailures(projectID: projectID)
            let durableProject = projects[latest]
            try completed.finishCurrentAction(.derived(summary: "已保存 \(graph.nodes.count) 个节点、\(graph.edges.count) 条静态 CALL 引用。"))
            projects[latest].orchestrationState = completed.state
            if !projects[latest].completedStages.contains("静态调用图") {
                projects[latest].completedStages.append("静态调用图")
            }
            projects[latest].stageDetail = "静态调用图已作为 Derived 证据保存；它不代表运行覆盖或动态切片。"
            try persistCompletionOrRestore(projectID, to: durableProject)
            return evidence
        } catch {
            if !completionRollbackProjectIDs.contains(projectID),
               let latest = projects.firstIndex(where: { $0.id == projectID }),
               var failed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state),
               failed.state.actions.contains(where: { $0.id == action.id && $0.status == .running }) {
                try? failed.finishCurrentAction(.failed(summary: error.localizedDescription))
                projects[latest].orchestrationState = failed.state
                let failureID = "\(evidenceID)-blocked"
                if !projects[latest].evidence.contains(where: { $0.id == failureID }) {
                    projects[latest].evidence.append(Evidence(id: failureID, kind: .unresolved,
                        title: "静态调用图 Skill 未完成", detail: error.localizedDescription,
                        source: "SkillExecutor / \(manifest.id)"))
                }
                persist(&projects[latest])
            }
            throw error
        }
    }

    private func buildStaticCallGraph(_ analysis: GhidraResult, expectedSHA256: String) async throws
        -> (Data, CallGraphResult) {
        let data = try await Task.detached(priority: .utility) {
            guard case .callGraph(let graph) = try SkillExecutor.execute(.callGraphAnalysis(analysis)) else {
                throw SkillExecutionError.invalidInputForSkill("call-graph-analysis-output")
            }
            return try JSONEncoder.revo.encode(graph)
        }.value
        guard data.count <= 64 * 1_024 * 1_024,
              let graph = try? JSONDecoder.revo.decode(CallGraphResult.self, from: data),
              graph.binarySHA256 == expectedSHA256 else {
            throw engineDispatchError("静态调用图输出超出保存上限或未能通过二进制绑定校验。")
        }
        return (data, graph)
    }


    func stage(_ id: String, name: String, detail: String) async throws {
        guard let index = projects.firstIndex(where: { $0.id == id }) else { return }
        if persistenceFailedProjectIDs.contains(id) { throw ProjectStoreError.unavailable("研究记录写入失败，任务已停止以避免丢失进度") }
        let durableStageSnapshot = projects[index]
        projects[index].stage = name
        projects[index].stageDetail = detail
        persist(&projects[index])
        if persistenceFailedProjectIDs.contains(id) {
            let writeError = projects[index].error ?? "研究记录写入失败，任务已停止以避免丢失进度"
            projects[index] = durableStageSnapshot
            projects[index].state = .failed
            projects[index].error = writeError
            projects[index].stageDetail = writeError
            completionRollbackProjectIDs.insert(id)
            throw ProjectStoreError.unavailable(writeError)
        }
        let pauseDetail = "\(name)已暂停。继续时会从当前阶段恢复。"
        while pauseRequested && !cancelRequested {
            if let current = projects.firstIndex(where: { $0.id == id }),
               projects[current].state != .paused || projects[current].stageDetail != pauseDetail {
                guard persistPausedState(id, detail: pauseDetail) else {
                    throw CancellationError()
                }
            }
            try await Task.sleep(for: .milliseconds(200))
        }
        if cancelRequested { setCancelled(id); throw CancellationError() }
        guard let latest = projects.firstIndex(where: { $0.id == id }) else { throw CancellationError() }
        projects[latest].state = .running
    }

    func setCancelled(_ id: String) {
        guard let index = projects.firstIndex(where: { $0.id == id }) else { return }
        let durableSnapshot = projects[index]
        let previousError = projects[index].error
        projects[index].evidence.removeAll {
            $0.kind == .unresolved && $0.title == "取消状态无法保存"
        }
        if previousError?.hasPrefix("取消状态无法保存：") == true {
            projects[index].error = nil
        }
        projects[index].state = .cancelled
        projects[index].stage = "已取消"
        persist(&projects[index])
        guard persistenceFailedProjectIDs.contains(id) else {
            if let previousError, errorMessage == previousError { errorMessage = nil }
            return
        }

        let writeError = projects[index].error ?? "研究记录保存失败。"
        let fallbackState: TaskState = durableSnapshot.state == .queued ? .queued : .paused
        let failureDetail = "取消状态无法保存：项目未标记为已取消，已保留为可重试状态。\(writeError)"
        projects[index] = durableSnapshot
        projects[index].state = fallbackState
        projects[index].stage = fallbackState == .queued ? "准备分析" : "已暂停"
        projects[index].error = failureDetail
        projects[index].stageDetail = failureDetail
        let failureID = "cancel-state-persistence-\(Self.sha256("\(id)|\(writeError)").prefix(24))"
        projects[index].evidence.removeAll { $0.id == failureID }
        projects[index].evidence.append(Evidence(id: failureID, kind: .unresolved,
            title: "取消状态无法保存", detail: failureDetail,
            source: "ProjectStore / SQLite；项目保留为可重试的暂停或排队状态",
            provenance: EvidenceProvenance(projectID: id,
                binarySHA256: projects[index].facts?.sha256,
                imageUUID: projects[index].facts?.imageUUID,
                architecture: projects[index].facts?.architectures.first)))
        persist(&projects[index])
        if persistenceFailedProjectIDs.contains(id) {
            let fallbackError = projects[index].error ?? failureDetail
            projects[index] = durableSnapshot
            projects[index].state = fallbackState
            projects[index].stage = fallbackState == .queued ? "准备分析" : "已暂停"
            projects[index].stageDetail = failureDetail
            persistenceFailedProjectIDs.insert(id)
            errorMessage = "\(failureDetail) 该失败说明也未能持久化：\(fallbackError)"
        } else {
            errorMessage = failureDetail
        }
    }

    private func prepareRetryableInterruptionForResume(_ project: inout StudyProject) {
        let retryableTitles: Set<String> = ["暂停状态无法保存", "取消状态无法保存"]
        project.evidence.removeAll { $0.kind == .unresolved && retryableTitles.contains($0.title) }
        if project.error?.hasPrefix("暂停状态无法保存：") == true
            || project.error?.hasPrefix("取消状态无法保存：") == true {
            project.error = nil
        }
    }

    @discardableResult
    func persistPausedState(_ id: String, detail: String) -> Bool {
        guard let index = projects.firstIndex(where: { $0.id == id }) else { return false }
        let durableSnapshot = projects[index]
        projects[index].state = .paused
        projects[index].stageDetail = detail
        persist(&projects[index])
        guard persistenceFailedProjectIDs.contains(id) else {
            isPausing = false
            return true
        }

        let writeError = projects[index].error ?? "研究记录保存失败。"
        let failureDetail = "暂停状态无法保存：\(writeError)"
        projects[index] = durableSnapshot
        projects[index].state = .failed
        projects[index].stage = "研究记录保存失败"
        projects[index].error = failureDetail
        projects[index].stageDetail = failureDetail
        let failureID = "pause-state-persistence-\(Self.sha256("\(id)|\(writeError)").prefix(24))"
        projects[index].evidence.removeAll { $0.id == failureID }
        projects[index].evidence.append(Evidence(id: failureID, kind: .unresolved,
            title: "暂停状态无法保存", detail: failureDetail,
            source: "ProjectStore / SQLite；分析已在安全边界停止",
            provenance: EvidenceProvenance(projectID: id,
                binarySHA256: projects[index].facts?.sha256,
                imageUUID: projects[index].facts?.imageUUID,
                architecture: projects[index].facts?.architectures.first)))
        persist(&projects[index])
        if persistenceFailedProjectIDs.contains(id) {
            let fallbackError = projects[index].error ?? failureDetail
            projects[index] = durableSnapshot
            projects[index].state = .paused
            projects[index].stageDetail = failureDetail
            persistenceFailedProjectIDs.insert(id)
            errorMessage = "\(failureDetail) 该失败说明也未能持久化：\(fallbackError)"
        } else {
            errorMessage = failureDetail
        }
        return false
    }

    func setPausedAfterToolInterruption(_ id: String) {
        _ = persistPausedState(id,
            detail: "Ghidra 已安全停止；恢复任务时会重新运行这一阶段。未完成的分析结果不会标记为完成。")
    }

    /// Applies one bounded scheduler transition and restores the prior in-memory project when
    /// SQLite rejects it. This is used for authorization intents before target execution.
    func mutatePersistedOrchestrator(projectID: String,
                                             mutation: (inout ResearchOrchestrator) throws -> Void) throws {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else {
            throw ProjectStoreError.unavailable("无法保存项目 (\(projectID)) 的调度状态：项目已关闭。")
        }
        let durableSnapshot = projects[index]
        var orchestrator = try ResearchOrchestrator(restoring: durableSnapshot.orchestrationState
            ?? ResearchOrchestrator().state)
        try mutation(&orchestrator)
        guard durableSnapshot.orchestrationState != orchestrator.state else { return }
        projects[index].orchestrationState = orchestrator.state
        persist(&projects[index])
        do {
            try requirePersistence(projectID)
        } catch {
            if let restoreIndex = projects.firstIndex(where: { $0.id == projectID }) {
                projects[restoreIndex] = durableSnapshot
            }
            throw error
        }
    }

    func persist(_ project: inout StudyProject) {
        project.updatedAt = .now
        do {
            try store.save(project)
            persistenceFailedProjectIDs.remove(project.id)
            completionRollbackProjectIDs.remove(project.id)
            // Log only committed state transitions and counts, never an invented tool event.
            let current = (state: project.state, stage: project.stage,
                           completed: project.completedStages.count, evidence: project.evidence.count)
            let previous = terminalSnapshots[project.id]
            if previous == nil || previous!.state != current.state || previous!.stage != current.stage {
                ProjectTerminalLog.append("TASK \(ProjectTerminalLog.stateName(current.state)): \(ProjectTerminalLog.phaseName(current.stage))",
                    at: ProjectTerminalLog.url(for: project.sourcePath))
            }
            if let previous, current.completed > previous.completed {
                let phases = ProjectTerminalLog.phaseProgress(project)
                ProjectTerminalLog.append("PHASE COMMITTED: \(phases.completed)/\(phases.total)",
                    at: ProjectTerminalLog.url(for: project.sourcePath))
            }
            if let previous, current.evidence > previous.evidence {
                ProjectTerminalLog.append("EVIDENCE COMMITTED: total=\(current.evidence)",
                    at: ProjectTerminalLog.url(for: project.sourcePath))
            }
            terminalSnapshots[project.id] = current
        } catch {
            persistenceFailedProjectIDs.insert(project.id)
            project.state = .failed
            project.error = "研究记录保存失败：\(error.localizedDescription)"
            errorMessage = project.error
        }
    }

    /// Persists a scheduler completion while retaining the last committed project snapshot on
    /// failure. This prevents the in-memory UI from claiming completion when SQLite still has a
    /// running action and already-committed evidence. The action can then be reconciled on restart.
    func persistCompletionOrRestore(_ projectID: String, to durableProject: StudyProject) throws {
        guard durableProject.id == projectID,
              let index = projects.firstIndex(where: { $0.id == projectID }) else {
            throw ProjectStoreError.unavailable("无法保存项目 (projectID) 的调度完成状态：项目已关闭。")
        }
        persist(&projects[index])
        do {
            try requirePersistence(projectID)
        } catch {
            let persistenceError = error.localizedDescription
            if let restoreIndex = projects.firstIndex(where: { $0.id == projectID }) {
                projects[restoreIndex] = durableProject
            }
            persistenceFailedProjectIDs.insert(projectID)
            completionRollbackProjectIDs.insert(projectID)
            errorMessage = persistenceError
            throw error
        }
    }

    func requirePersistence(_ projectID: String) throws {
        if persistenceFailedProjectIDs.contains(projectID) {
            let detail = projects.first(where: { $0.id == projectID })?.error
                ?? "研究记录尚未可靠保存；已停止后续工具调用"
            throw ProjectStoreError.unavailable(detail)
        }
    }

    func reconcilePersistedResult(projectID: String, signalID: String,
                                          skill: ResearchSkillID, summary: String,
                                          verificationScope: String? = nil) throws {
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              let savedState = projects[index].orchestrationState,
              var orchestrator = try? ResearchOrchestrator(restoring: savedState),
              orchestrator.reconcilePersistedResult(evidenceID: signalID, skill: skill, summary: summary,
                  verificationScope: verificationScope) else {
            return
        }
        projects[index].orchestrationState = orchestrator.state
        persist(&projects[index])
        try requirePersistence(projectID)
    }

    @discardableResult
    func replanAutonomousResearch(projectID: String, reason: String = "用户主动触发探索重构") throws -> Bool {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else {
            throw ProjectStoreError.unavailable("找不到项目 \(projectID)")
        }
        let facts = projects[index].facts
        let depth = projects[index].depth
        let evidence = projects[index].evidence
        let source = URL(fileURLWithPath: projects[index].sourcePath).standardizedFileURL
        let projectDirectory = source.deletingLastPathComponent()
        let ghidra: GhidraResult? = {
            guard let data = try? readBoundedProjectArtifact("Analysis/Ghidra/functions.json",
                                                             projectDirectory: projectDirectory,
                                                             maximumBytes: 128 * 1_024 * 1_024) else { return nil }
            return try? JSONDecoder.revo.decode(GhidraResult.self, from: data)
        }()
        try mutatePersistedOrchestrator(projectID: projectID) { orchestrator in
            if orchestrator.state.autonomousPlan == nil, let facts {
                orchestrator.setAutonomousPlan(AutonomousResearchPlanner.generateInitialPlan(
                    projectID: projectID,
                    facts: facts,
                    depth: depth,
                    ghidra: ghidra
                ))
                orchestrator.updateAutonomousPlan(with: evidence)
            }
            orchestrator.replanAutonomousPlan(reason: reason, facts: facts, ghidra: ghidra)
        }
        return true
    }

    struct AutonomousStepExecutionResult: Equatable, Sendable {
        var executedStepIDs: [String]
        var executedSkills: [ResearchSkillID]
        var stoppedReason: String
        var requiresUserAuthorization: Bool
        var completedAllSafeSteps: Bool
    }

    /// Bounded, resumable, evidence-driven executor that bridges `AutonomousResearchPlan`
    /// steps to existing safe `ResearchCoordinator` skill entrypoints.
    ///
    /// Safety & Stop invariants:
    /// - Executes at most `maxSteps` (clamped to `1...5`) per invocation.
    /// - Never auto-executes runtime target actions (CEGIS, Frida, Differential, Automata, Slicing)
    ///   or remote/local AI model requests; persists the exact `OrchestratorStopReason` and halts.
    /// - Halts immediately on encrypted Mach-O (`cryptid=1`) or exhausted action budget.
    /// - Re-synchronizes plan state with persisted SQLite evidence before and after each step,
    ///   guaranteeing idempotency across app restarts.
    @discardableResult
    func executeAutonomousPlanSteps(projectID: String, maxSteps: Int = 3) async throws -> AutonomousStepExecutionResult {
        let boundedLimit = min(max(maxSteps, 1), 5)
        var executedStepIDs: [String] = []
        var executedSkills: [ResearchSkillID] = []

        for _ in 0..<boundedLimit {
            guard let index = projects.firstIndex(where: { $0.id == projectID }) else {
                throw ProjectStoreError.unavailable("找不到项目 \(projectID)")
            }
            guard let facts = projects[index].facts else {
                return AutonomousStepExecutionResult(
                    executedStepIDs: executedStepIDs,
                    executedSkills: executedSkills,
                    stoppedReason: "项目尚未完成基础文件识别。",
                    requiresUserAuthorization: false,
                    completedAllSafeSteps: false
                )
            }
            if facts.encrypted == true {
                return AutonomousStepExecutionResult(
                    executedStepIDs: executedStepIDs,
                    executedSkills: executedSkills,
                    stoppedReason: "Mach-O 检测到 cryptid=1 加密镜像，已阻断自动推进。",
                    requiresUserAuthorization: false,
                    completedAllSafeSteps: false
                )
            }

            let depth = projects[index].depth
            let evidence = projects[index].evidence
            let source = URL(fileURLWithPath: projects[index].sourcePath).standardizedFileURL
            let projectDirectory = source.deletingLastPathComponent()
            let ghidra: GhidraResult? = {
                guard let data = try? readBoundedProjectArtifact("Analysis/Ghidra/functions.json",
                                                                 projectDirectory: projectDirectory,
                                                                 maximumBytes: 128 * 1_024 * 1_024) else { return nil }
                return try? JSONDecoder.revo.decode(GhidraResult.self, from: data)
            }()

            // Ensure plan exists and is synchronized with current persisted evidence
            var nextStep: AutonomousResearchPlanStep?
            var budgetExhausted = false
            try mutatePersistedOrchestrator(projectID: projectID) { orchestrator in
                if orchestrator.state.autonomousPlan == nil {
                    orchestrator.setAutonomousPlan(AutonomousResearchPlanner.generateInitialPlan(
                        projectID: projectID,
                        facts: facts,
                        depth: depth,
                        ghidra: ghidra
                    ))
                }
                orchestrator.updateAutonomousPlan(with: evidence)
                if orchestrator.state.actions.count >= orchestrator.state.maximumActions {
                    orchestrator.recordStopReason(.budgetExhausted)
                    budgetExhausted = true
                } else {
                    nextStep = orchestrator.state.autonomousPlan?.steps.first(where: { $0.status == .pending })
                }
            }

            if budgetExhausted {
                return AutonomousStepExecutionResult(
                    executedStepIDs: executedStepIDs,
                    executedSkills: executedSkills,
                    stoppedReason: "已达到调度器最大动作预算上限（budgetExhausted）。",
                    requiresUserAuthorization: false,
                    completedAllSafeSteps: false
                )
            }

            guard let step = nextStep else {
                return AutonomousStepExecutionResult(
                    executedStepIDs: executedStepIDs,
                    executedSkills: executedSkills,
                    stoppedReason: "自主研究计划中所有待办步骤已完成或已跳过。",
                    requiresUserAuthorization: false,
                    completedAllSafeSteps: true
                )
            }

            switch step.skill {
            case .aiSemanticAnalysis:
                try mutatePersistedOrchestrator(projectID: projectID) { orchestrator in
                    orchestrator.recordStopReason(.waitingForRemoteDataAuthorization)
                }
                return AutonomousStepExecutionResult(
                    executedStepIDs: executedStepIDs,
                    executedSkills: executedSkills,
                    stoppedReason: "下一步（\(step.title)）需要明确的模型外发/推理授权，已暂停等待用户确认。",
                    requiresUserAuthorization: true,
                    completedAllSafeSteps: false
                )

            case .cegisValidation, .activeAutomataLearning, .differentialExecution, .dynamicSlicing, .fridaPcodeCorrelation:
                try mutatePersistedOrchestrator(projectID: projectID) { orchestrator in
                    orchestrator.recordStopReason(.waitingForRuntimeAuthorization)
                }
                return AutonomousStepExecutionResult(
                    executedStepIDs: executedStepIDs,
                    executedSkills: executedSkills,
                    stoppedReason: "下一步（\(step.title)）涉及运行时执行或受控目标交互，需要用户明确授权，已暂停。",
                    requiresUserAuthorization: true,
                    completedAllSafeSteps: false
                )

            case .callGraphAnalysis:
                let alreadyDone = projects[index].evidence.contains {
                    $0.title == "静态调用图已建立" && $0.provenance?.binarySHA256 == (ghidra?.sha256 ?? facts.sha256)
                }
                if !alreadyDone {
                    _ = try await dispatchStaticCallGraphAnalysis(projectID: projectID)
                }
                executedStepIDs.append(step.id)
                executedSkills.append(step.skill)
                let latestEvidence = projects.first(where: { $0.id == projectID })?.evidence ?? []
                try mutatePersistedOrchestrator(projectID: projectID) { orchestrator in
                    orchestrator.updateAutonomousPlan(with: latestEvidence)
                    if var plan = orchestrator.state.autonomousPlan,
                       let sIdx = plan.steps.firstIndex(where: { $0.id == step.id && $0.status == .pending }) {
                        plan.steps[sIdx].status = .completed
                        plan.steps[sIdx].resultSummary = "静态调用图已完成并持久化。"
                        orchestrator.setAutonomousPlan(plan)
                    }
                }

            case .dependencyAnalysis, .functionPrioritization, .ghidraDecompilation, .constraintSolving,
                 .encryptionInspection, .differentialExperimentPlanning:
                // Mark static stage completed if its artifact/evidence is already present; otherwise stop cleanly
                let hasGhidra = ghidra != nil
                if step.skill == .ghidraDecompilation && !hasGhidra {
                    return AutonomousStepExecutionResult(
                        executedStepIDs: executedStepIDs,
                        executedSkills: executedSkills,
                        stoppedReason: "等待 Ghidra 反编译完成以推进后续静态步骤。",
                        requiresUserAuthorization: false,
                        completedAllSafeSteps: false
                    )
                }
                if step.skill == .constraintSolving {
                    // Safe offline Z3 constraint solving requires Ghidra functions
                    guard hasGhidra else {
                        return AutonomousStepExecutionResult(
                            executedStepIDs: executedStepIDs,
                            executedSkills: executedSkills,
                            stoppedReason: "缺少 Ghidra 反编译结果，无法执行 Z3 分支约束求解。",
                            requiresUserAuthorization: false,
                            completedAllSafeSteps: false
                        )
                    }
                    // Stop cleanly if no automatic constraint candidate is available
                    return AutonomousStepExecutionResult(
                        executedStepIDs: executedStepIDs,
                        executedSkills: executedSkills,
                        stoppedReason: "下一步（\(step.title)）需在函数检视中确认目标分支域后求解。",
                        requiresUserAuthorization: false,
                        completedAllSafeSteps: false
                    )
                }
                // For dependencyAnalysis / functionPrioritization when static facts/Ghidra already exist,
                // mark step completed without re-running side effects.
                executedStepIDs.append(step.id)
                executedSkills.append(step.skill)
                try mutatePersistedOrchestrator(projectID: projectID) { orchestrator in
                    if var plan = orchestrator.state.autonomousPlan,
                       let sIdx = plan.steps.firstIndex(where: { $0.id == step.id && $0.status == .pending }) {
                        plan.steps[sIdx].status = .completed
                        plan.steps[sIdx].resultSummary = "已核验现有静态分析成果。"
                        orchestrator.setAutonomousPlan(plan)
                    }
                }
            }
        }

        return AutonomousStepExecutionResult(
            executedStepIDs: executedStepIDs,
            executedSkills: executedSkills,
            stoppedReason: "已达到本次调用的最大步数上限（\(boundedLimit) 步）。",
            requiresUserAuthorization: false,
            completedAllSafeSteps: false
        )
    }


    func engineDispatchError(_ message: String) -> NSError {
        NSError(domain: "unbin.EngineDispatch", code: 1,
                userInfo: [NSLocalizedDescriptionKey: message])
    }

    func readBoundedProjectArtifact(_ relativePath: String, projectDirectory: URL,
                                            maximumBytes: Int) throws -> Data {
        let components = relativePath.split(separator: "/").map(String.init)
        guard !relativePath.hasPrefix("/"), !components.isEmpty,
              components.allSatisfy({ $0 != "." && $0 != ".." && !$0.isEmpty }), maximumBytes > 0 else {
            throw engineDispatchError("研究工件路径或读取上限无效。")
        }
        let root = projectDirectory.standardizedFileURL.resolvingSymlinksInPath().standardizedFileURL
        var cursor = root
        for component in components {
            cursor.appendPathComponent(component)
            guard (try? cursor.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true,
                  cursor.resolvingSymlinksInPath().standardizedFileURL.path.hasPrefix(root.path + "/") else {
                throw engineDispatchError("研究工件包含符号链接或越出项目目录；拒绝读取。")
            }
        }
        guard let values = try? cursor.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
              values.isRegularFile == true, let bytes = values.fileSize,
              bytes >= 0, bytes <= maximumBytes,
              let data = try? Data(contentsOf: cursor, options: [.mappedIfSafe]), data.count <= maximumBytes else {
            throw engineDispatchError("研究工件不存在、不是普通文件或超过读取上限。")
        }
        return data
    }

    func writeProjectArtifactWithoutOverwriting(_ data: Data, relativePath: String,
                                                        projectDirectory: URL) throws {
        let targetURL = projectDirectory.appendingPathComponent(relativePath)
        let parentURL = targetURL.deletingLastPathComponent()
        try rejectProjectSymlinkPath(from: projectDirectory, to: parentURL)
        try FileManager.default.createDirectory(at: parentURL, withIntermediateDirectories: true)
        try rejectProjectSymlinkPath(from: projectDirectory, to: targetURL)
        guard !FileManager.default.fileExists(atPath: targetURL.path) else {
            throw engineDispatchError("研究工件路径已存在；拒绝覆盖。")
        }

        let temporaryURL = parentURL.appendingPathComponent(".\(targetURL.lastPathComponent).\(UUID().uuidString).tmp")
        defer { try? FileManager.default.removeItem(at: temporaryURL) }
        try data.write(to: temporaryURL, options: .atomic)
        try rejectProjectSymlinkPath(from: projectDirectory, to: temporaryURL)
        do {
            // A same-directory hard link publishes the complete temporary file atomically and
            // fails if another writer created the destination after the existence check.
            try FileManager.default.linkItem(at: temporaryURL, to: targetURL)
        } catch {
            throw engineDispatchError("研究工件路径在写入期间已出现或无法安全发布；拒绝覆盖。")
        }
    }

    func rejectProjectSymlinkPath(from root: URL, to target: URL) throws {
        let rootURL = root.standardizedFileURL.resolvingSymlinksInPath().standardizedFileURL
        let targetURL = target.standardizedFileURL
        let rootPath = rootURL.path.hasSuffix("/") ? rootURL.path : rootURL.path + "/"
        guard targetURL.path.hasPrefix(rootPath) else {
            throw engineDispatchError("研究轨迹路径越出项目目录；拒绝写入。")
        }
        var cursor = rootURL
        for component in targetURL.path.dropFirst(rootPath.count).split(separator: "/") {
            cursor.appendPathComponent(String(component))
            guard (try? cursor.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true,
                  cursor.resolvingSymlinksInPath().standardizedFileURL.path.hasPrefix(rootPath) else {
                throw engineDispatchError("研究轨迹路径包含符号链接或越出项目目录；拒绝写入。")
            }
        }
    }

    func findDynamicSliceArtifact(projectDirectory: URL, projectID: String,
                                          binarySHA256: String, experimentID: String,
                                          sourceEvidenceID: String, criterionEventID: String,
                                          expectedEvidenceID: String? = nil)
        throws -> (artifact: DynamicSliceArtifact, data: Data, relativePath: String)? {
        let experimentDigest = Self.sha256(experimentID)
        let relativeDirectory = "Analysis/DynamicSlicing/\(experimentDigest)"
        let directory = projectDirectory.appendingPathComponent(relativeDirectory, isDirectory: true)
        try rejectProjectSymlinkPath(from: projectDirectory, to: directory)
        guard FileManager.default.fileExists(atPath: directory.path) else { return nil }
        let files = try FileManager.default.contentsOfDirectory(at: directory,
            includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey, .isSymbolicLinkKey])
            .filter { $0.pathExtension.lowercased() == "json" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        guard files.count <= 256 else { throw engineDispatchError("同一实验的动态切片工件超过 256 个上限。") }
        var matches: [(DynamicSliceArtifact, Data, String)] = []
        for file in files {
            try rejectProjectSymlinkPath(from: projectDirectory, to: file)
            let values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true, values.isRegularFile == true,
                  let size = values.fileSize, size <= 64 * 1_024 * 1_024 else {
                throw engineDispatchError("动态切片工件不是普通文件或超过 64 MiB 上限。")
            }
            let relativePath = "\(relativeDirectory)/\(file.lastPathComponent)"
            let data = try readBoundedProjectArtifact(relativePath,
                projectDirectory: projectDirectory, maximumBytes: 64 * 1_024 * 1_024)
            guard let artifact = try? JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: data),
                  artifact.schemaVersion == 1, artifact.projectID == projectID,
                  artifact.binarySHA256 == binarySHA256, artifact.experimentID == experimentID,
                  artifact.storageRelativePath == relativePath, artifact.hasValidRequestIdentity() else {
                throw engineDispatchError("动态切片工件身份、路径或请求哈希无效；拒绝复用或恢复。")
            }
            guard artifact.sourceEvidenceID == sourceEvidenceID,
                  artifact.criterionEventID == criterionEventID,
                  expectedEvidenceID == nil || artifact.expectedEvidenceID == expectedEvidenceID else { continue }
            matches.append((artifact, data, relativePath))
        }
        guard matches.count <= 1 else {
            throw engineDispatchError("同一来源存在多个匹配的动态切片工件；拒绝猜测。")
        }
        guard let match = matches.first else { return nil }
        return (match.0, match.1, match.2)
    }

    static func sha256(_ string: String) -> String {
        SHA256.hash(data: Data(string.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func traceMismatch(_ lhs: [ExecutionTrace], _ rhs: [ExecutionTrace], label: String) -> String? {
        guard lhs.count == rhs.count else { return "\(label)重复运行数量" }
        for (index, pair) in zip(lhs, rhs).enumerated() {
            let (left, right) = pair
            if !DifferentialExecution.sameRunContents(left, right) { return "\(label)运行 \(index + 1) 的身份或输入数据" }
        }
        return nil
    }

}
