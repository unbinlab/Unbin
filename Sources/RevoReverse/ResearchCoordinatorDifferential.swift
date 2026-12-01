import Foundation
import CryptoKit

@MainActor
extension ResearchCoordinator {
    /// Runs an explicitly authorized macOS ARM64 executable using LLVM profiling or a bounded
    /// Frida function observation, persists real argv/traces, and routes repeated comparisons.
    /// Frida stops the target after the selected function returns. This is not a sandbox.
    @discardableResult
    func runDifferentialExperiment(projectID: String, experimentID: String,
                                   baseline: RuntimeExecutionCondition,
                                   variant: RuntimeExecutionCondition,
                                   repeatCount: Int = 2,
                                   runtimeExecutionAuthorized: Bool,
                                   cancellationToken: ProcessCancellationToken? = nil,
                                   frida: FridaTraceConfiguration? = nil,
                                   sourceDifferentialEvidenceID: String? = nil,
                                   sourceProposalID: String? = nil,
                                   onRunCompleted: (@MainActor @Sendable (_ conditionID: String, _ completed: Int, _ total: Int) -> Void)? = nil) async throws -> Evidence {
        guard !experimentID.isEmpty, experimentID.utf8.count <= 128,
              !baseline.id.isEmpty, !variant.id.isEmpty, baseline.id != variant.id,
              baseline.id.utf8.count <= 128, variant.id.utf8.count <= 128,
              (2...5).contains(repeatCount),
              [baseline, variant].allSatisfy({ condition in
                  condition.inputSequence.count <= 32 && condition.inputSequence.allSatisfy {
                      $0.utf8.count <= 4_096 && !$0.utf8.contains(0)
                  }
              }) else {
            throw engineDispatchError("动态实验无效：需要两个不同条件、每组 2–5 次重复，每次最多 32 个 argv 参数且单项不超过 4 KiB。")
        }
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[initialIndex].facts else {
            throw engineDispatchError("研究项目尚未完成文件识别。")
        }
        let binary = URL(fileURLWithPath: projects[initialIndex].sourcePath).standardizedFileURL
        let projectDirectory = binary.deletingLastPathComponent()
        let resolvedBinary = binary.resolvingSymlinksInPath().standardizedFileURL
        let resolvedProjectDirectory = projectDirectory.resolvingSymlinksInPath().standardizedFileURL
        guard facts.encrypted != true,
              facts.format == "Mach-O", facts.platform == "macOS", facts.architectures.contains("arm64"),
              facts.bytes > 0, facts.bytes <= 512 * 1_024 * 1_024,
              (try? binary.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true,
              resolvedBinary.deletingLastPathComponent() == resolvedProjectDirectory,
              FileManager.default.isExecutableFile(atPath: binary.path),
              let contents = try? Data(contentsOf: binary, options: [.mappedIfSafe]),
              Self.sha256(contents) == facts.sha256 else {
            throw engineDispatchError("动态采集仅允许与项目哈希一致、项目目录内的 macOS ARM64 可执行 Mach-O；iOS IPA 不会通过此接口运行。该运行方式不提供系统级沙盒。")
        }

        guard (sourceDifferentialEvidenceID == nil) == (sourceProposalID == nil) else {
            throw engineDispatchError("后续实验必须同时包含来源差分证据 ID 与提案 ID。")
        }
        var sourceProposalForIntent: DifferentialExperimentProposal?
        if let sourceDifferentialEvidenceID, let sourceProposalID {
            let sourceArtifact = try loadDifferentialExecutionArtifact(projectID: projectID,
                evidenceID: sourceDifferentialEvidenceID)
            guard let proposal = sourceArtifact.experimentPlan?.proposals.first(where: { $0.id == sourceProposalID }),
                  proposal.experimentID == experimentID,
                  proposal.baseline == baseline, proposal.variant == variant,
                  proposal.repeatCount == repeatCount,
                  proposal.sourceDifferentialEvidenceID == sourceDifferentialEvidenceID,
                  proposal.requiresRuntimeAuthorization,
                  sourceArtifact.collectionContext == currentCollectionContext(frida: frida) else {
                throw engineDispatchError("后续实验与已验证提案、输入参数或采集器不匹配；拒绝运行。")
            }
            guard runtimeExecutionAuthorized else { throw TraceCollectionError.executionNotAuthorized }
            sourceProposalForIntent = proposal

            if let existingIntent = projects[initialIndex].orchestrationState?.differentialProposalIntents?.first(where: {
                $0.sourceDifferentialEvidenceID == sourceDifferentialEvidenceID && $0.proposalID == sourceProposalID
            }), existingIntent.status == .completed {
                guard let childEvidenceID = existingIntent.childDifferentialEvidenceID,
                      let childEvidence = projects[initialIndex].evidence.first(where: { $0.id == childEvidenceID }) else {
                    throw engineDispatchError("已完成提案缺少已保存的子差分证据；拒绝重跑目标。")
                }
                let childArtifact = try loadDifferentialExecutionArtifact(projectID: projectID,
                    evidenceID: childEvidenceID)
                guard childArtifact.experimentID == experimentID,
                      childArtifact.proposalAssessment?.sourceDifferentialEvidenceID == sourceDifferentialEvidenceID,
                      childArtifact.proposalAssessment?.proposalID == sourceProposalID else {
                    throw engineDispatchError("已完成提案与子差分工件的来源不匹配；拒绝重跑目标。")
                }
                return childEvidence
            }

            try mutatePersistedOrchestrator(projectID: projectID) { orchestrator in
                _ = try orchestrator.recordDifferentialProposalIntents(
                    sourceDifferentialEvidenceID: sourceDifferentialEvidenceID,
                    proposals: sourceArtifact.experimentPlan?.proposals ?? [])
                try orchestrator.beginDifferentialProposalIntent(
                    sourceDifferentialEvidenceID: sourceDifferentialEvidenceID,
                    proposalID: sourceProposalID)
            }
        }

        do {
            var baselineTraces: [ExecutionTrace] = []
            var variantTraces: [ExecutionTrace] = []
            var sourceEvidenceIDsByRunID: [String: String] = [:]
            var completedRuns = 0
            let totalRuns = repeatCount * 2
            for condition in [baseline, variant] {
                for repeatIndex in 0..<repeatCount {
                    if cancellationToken?.isCancelled == true { throw ProcessRunnerError.cancelled }
                    let context = currentCollectionContext(frida: frida)
                    let runID = DifferentialCaptureIdentity.runID(conditionID: condition.id,
                        repeatIndex: repeatIndex, context: context)
                    let requestSHA256 = try DifferentialCaptureIdentity.requestSHA256(
                        projectID: projectID, binarySHA256: facts.sha256,
                        experimentID: experimentID, conditionID: condition.id,
                        inputSequence: condition.inputSequence, runID: runID,
                        repeatIndex: repeatIndex, context: context,
                        parentDifferentialEvidenceID: sourceDifferentialEvidenceID,
                        parentProposalID: sourceProposalID)
                    let (trace, evidence) = try await collectAndRecordRuntimeTrace(projectID: projectID,
                        binary: binary, facts: facts, projectDirectory: projectDirectory,
                        experimentID: experimentID, condition: condition, runID: runID,
                        requestSHA256: requestSHA256,
                        runtimeExecutionAuthorized: runtimeExecutionAuthorized,
                        cancellationToken: cancellationToken, frida: frida,
                        parentProposalID: sourceProposalID,
                        parentDifferentialEvidenceID: sourceDifferentialEvidenceID)
                    if condition.id == baseline.id { baselineTraces.append(trace) }
                    else { variantTraces.append(trace) }
                    sourceEvidenceIDsByRunID[runID] = evidence.id
                    completedRuns += 1
                    onRunCompleted?(condition.id, completedRuns, totalRuns)
                }
            }
            let result = try DifferentialExecution.compare(baseline: baselineTraces, variant: variantTraces)
            let evidence = try dispatchDifferentialExecution(projectID: projectID,
                sourceEvidenceIDsByRunID: sourceEvidenceIDsByRunID,
                baseline: baselineTraces, variant: variantTraces,
                collectionContext: currentCollectionContext(frida: frida))
            try await dispatchDifferentialConstraintRoutes(projectID: projectID,
                differentialEvidenceID: evidence.id, result: result,
                baseline: baselineTraces, variant: variantTraces,
                runtimeExecutionAuthorized: runtimeExecutionAuthorized)
            return evidence
        } catch {
            let originalError = error
            if let sourceDifferentialEvidenceID, let sourceProposalID, sourceProposalForIntent != nil {
                do {
                    try mutatePersistedOrchestrator(projectID: projectID) { orchestrator in
                        _ = orchestrator.resetInterruptedDifferentialProposalIntent(
                            sourceDifferentialEvidenceID: sourceDifferentialEvidenceID,
                            proposalID: sourceProposalID)
                    }
                } catch {
                    throw engineDispatchError("后续实验中断且待授权状态无法保存；重启后必须重新授权。原始错误：\(originalError.localizedDescription)；保存错误：\(error.localizedDescription)")
                }
            }
            throw originalError
        }
    }

    private func collectAndRecordRuntimeTrace(projectID: String, binary: URL, facts: FileFacts,
                                              projectDirectory: URL, experimentID: String,
                                              condition: RuntimeExecutionCondition, runID: String,
                                              requestSHA256: String,
                                              runtimeExecutionAuthorized: Bool,
                                              cancellationToken: ProcessCancellationToken?,
                                              frida: FridaTraceConfiguration?,
                                              parentProposalID: String?,
                                              parentDifferentialEvidenceID: String?) async throws -> (ExecutionTrace, Evidence) {
        let experimentDigest = Self.sha256(experimentID)
        let runDigest = Self.sha256(runID)
        let evidenceID = "execution-run-\(experimentDigest.prefix(20))-\(runDigest.prefix(20))"
        let actionEvidenceID = "\(evidenceID)-capture"
        if let project = projects.first(where: { $0.id == projectID }),
           let existing = project.evidence.first(where: { $0.id == evidenceID }) {
            let relativePath = "Analysis/ExecutionTraces/\(experimentDigest)/\(runDigest).json"
            let data = try readBoundedProjectArtifact(relativePath, projectDirectory: projectDirectory,
                maximumBytes: 16 * 1_024 * 1_024)
            guard let saved = try? JSONDecoder.revo.decode(ExecutionTrace.self, from: data) else {
                throw engineDispatchError("已持久化的动态运行证据缺少有效轨迹工件；拒绝重新执行或覆盖。")
            }
            guard existing.kind == .observed, saved.experimentID == experimentID,
                  saved.conditionID == condition.id, saved.inputSequence == condition.inputSequence,
                  saved.binarySHA256 == facts.sha256, saved.architecture == "arm64",
                  saved.runID == runID, saved.parentProposalID == parentProposalID,
                  saved.parentDifferentialEvidenceID == parentDifferentialEvidenceID,
                  existing.provenance?.projectID == projectID,
                  existing.provenance?.binarySHA256 == facts.sha256,
                  existing.provenance?.experimentID == experimentID,
                  existing.provenance?.executionRunID == runID,
                  (!existing.detail.contains("轨迹 SHA-256：")
                    || existing.detail.contains("轨迹 SHA-256：\(Self.sha256(data))")) else {
                throw engineDispatchError("已记录的动态运行 ID 与本次输入或条件不同；请使用新的实验 ID。")
            }
            let previouslyAuthorizedLiveRun = project.orchestrationState?.actions.contains(where: {
                $0.evidenceID == actionEvidenceID && $0.skill == .differentialExecution
                    && $0.requiresRuntimeAuthorization && $0.status == .completed
                    && $0.requestSHA256 == requestSHA256
            }) == true
            let captureOrigin: ExecutionTraceCaptureOrigin = previouslyAuthorizedLiveRun
                ? .authorizedLocalExecution : .externalProvider
            let durableEvidence = try recordExecutionTrace(projectID: projectID, trace: saved,
                captureOrigin: captureOrigin)
            try reconcilePersistedResult(projectID: projectID, signalID: actionEvidenceID,
                skill: .differentialExecution, summary: "已复用 SQLite 中已验证的运行轨迹。")
            return (saved, durableEvidence)
        }

        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }) else {
            throw engineDispatchError("动态运行对应的研究项目已关闭。")
        }
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        guard registry.manifest(for: ResearchSkillID.differentialExecution.manifestID) != nil else {
            throw SkillRegistryError.missingManifest(ResearchSkillID.differentialExecution.manifestID)
        }
        var orchestrator = try ResearchOrchestrator(restoring: projects[initialIndex].orchestrationState
            ?? ResearchOrchestrator().state)
        orchestrator.resume()
        if orchestrator.state.actions.contains(where: {
            $0.evidenceID == actionEvidenceID && $0.skill == .differentialExecution && $0.status == .blocked
        }) {
            orchestrator.retryBlockedAction(evidenceID: actionEvidenceID, skill: .differentialExecution)
        }
        if let prior = orchestrator.state.actions.first(where: {
            $0.evidenceID == actionEvidenceID && $0.skill == .differentialExecution
        }) {
            guard prior.requestSHA256 == requestSHA256 else {
                throw engineDispatchError("稳定的运行 ID 已绑定不同输入、二进制或采集工具；拒绝复用。")
            }
            guard prior.status != .completed && prior.status != .stalled else {
                throw engineDispatchError("运行调度已完成但 Observed 证据缺失；拒绝重复执行。")
            }
        } else {
            orchestrator.route([ResearchSignal(id: actionEvidenceID, kind: .differentialRunRequested,
                evidenceKind: .derived,
                detail: "需逐次授权的差分样本采集：实验 \(experimentID)，条件 \(condition.id)，运行 ID \(runID)。",
                requestSHA256: requestSHA256)])
        }
        if orchestrator.state.pendingActions.contains(where: {
            $0.skill == .differentialExecution && $0.evidenceID != actionEvidenceID
        }) {
            throw engineDispatchError("另一个差分执行动作仍在队列；请先完成或恢复该实验。")
        }
        guard let action = orchestrator.nextAction(availableSkills: [.differentialExecution],
                runtimeAuthorized: runtimeExecutionAuthorized,
                skillFilter: [.differentialExecution],
                availableSkillRoutes: registry.availableResearchSkillRoutes),
              action.evidenceID == actionEvidenceID, action.requiresRuntimeAuthorization else {
            projects[initialIndex].orchestrationState = orchestrator.state
            persist(&projects[initialIndex])
            try requirePersistence(projectID)
            if !runtimeExecutionAuthorized { throw TraceCollectionError.executionNotAuthorized }
            throw engineDispatchError("当前调度预算或队列状态不允许执行差分样本采集。")
        }
        projects[initialIndex].orchestrationState = orchestrator.state
        projects[initialIndex].stage = "正在采集差分样本"
        projects[initialIndex].stageDetail = "已保存运行请求并取得本次执行授权；轨迹采集只针对项目内、哈希匹配的 macOS ARM64 文件，且不提供系统级沙盒。"
        persist(&projects[initialIndex])
        try requirePersistence(projectID)

        let profilesRoot = projectDirectory.appendingPathComponent("Analysis/ExecutionProfiles", isDirectory: true)
        let profileExperimentDirectory = profilesRoot.appendingPathComponent(experimentDigest, isDirectory: true)
        let profileRunDirectory = profileExperimentDirectory.appendingPathComponent(runDigest, isDirectory: true)
        for path in [profilesRoot, profileExperimentDirectory, profileRunDirectory] {
            let resolved = path.resolvingSymlinksInPath().standardizedFileURL
            guard resolved.path == path.standardizedFileURL.path,
                  (try? path.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true else {
                throw engineDispatchError("动态采集目录包含符号链接；拒绝向项目目录之外写入。")
            }
        }
        let attemptDirectory = profileRunDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: attemptDirectory, withIntermediateDirectories: true)
        let trace: ExecutionTrace
        do {
            trace = try await Task.detached(priority: .utility) {
                var captured: ExecutionTrace
                if let frida {
                    captured = try FridaBlockTraceCollector.collect(binary: binary,
                        inputSequence: condition.inputSequence, symbol: frida.symbol,
                        experimentID: experimentID, conditionID: condition.id, runID: runID,
                        python: frida.python,
                        authorizedToExecute: runtimeExecutionAuthorized, imageUUID: facts.imageUUID,
                        cancellationToken: cancellationToken)
                } else {
                    captured = try LLVMProfileTraceCollector.collect(binary: binary,
                        inputSequence: condition.inputSequence, experimentID: experimentID,
                        conditionID: condition.id, runID: runID, outputDirectory: attemptDirectory,
                        authorizedToExecute: runtimeExecutionAuthorized, imageUUID: facts.imageUUID,
                        cancellationToken: cancellationToken)
                }
                captured.parentProposalID = parentProposalID
                captured.parentDifferentialEvidenceID = parentDifferentialEvidenceID
                return captured
            }.value
        } catch {
            try? FileManager.default.removeItem(at: attemptDirectory)
            if !completionRollbackProjectIDs.contains(projectID),
               let latest = projects.firstIndex(where: { $0.id == projectID }),
               var failed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state),
               failed.state.actions.contains(where: { $0.id == action.id && $0.status == .running }) {
                try? failed.finishCurrentAction(.failed(summary: error.localizedDescription))
                projects[latest].orchestrationState = failed.state
                persist(&projects[latest])
            }
            throw error
        }
        do {
            let evidence = try recordExecutionTrace(projectID: projectID, trace: trace,
                captureOrigin: .authorizedLocalExecution)
            guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                  var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state) else { throw engineDispatchError("研究项目在保存动态轨迹期间已关闭。") }
            let durableProject = projects[latest]
            try completed.finishCurrentAction(.derived(summary: "已采集并保存运行轨迹 \(runID)。"))
            projects[latest].orchestrationState = completed.state
            try persistCompletionOrRestore(projectID, to: durableProject)
            return (trace, evidence)
        } catch {
            if !persistenceFailedProjectIDs.contains(projectID),
               let latest = projects.firstIndex(where: { $0.id == projectID }),
               var failed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state),
               failed.state.actions.contains(where: { $0.id == action.id && $0.status == .running }) {
                try? failed.finishCurrentAction(.failed(summary: error.localizedDescription))
                projects[latest].orchestrationState = failed.state
                persist(&projects[latest])
            }
            throw error
        }
    }

    private func currentCollectionContext(frida: FridaTraceConfiguration?) -> DifferentialCollectionContext {
        if let frida {
            return DifferentialCollectionContext(adapter: .fridaStalker, symbol: frida.symbol)
        }
        return DifferentialCollectionContext(adapter: .llvmProfile, symbol: nil)
    }

    private func verifyAuthorizedCollectionContext(_ context: DifferentialCollectionContext,
                                                   baseline: [ExecutionTrace], variant: [ExecutionTrace],
                                                   project: StudyProject,
                                                   sourceEvidenceIDsByRunID: [String: String]) throws {
        guard context.isValid else { throw engineDispatchError("动态采集上下文无效。") }
        guard let digest = baseline.first.map({ Self.sha256($0.experimentID) }) else {
            throw engineDispatchError("差分采集上下文缺少基线轨迹。")
        }
        for (conditionID, traces) in [(baseline.first?.conditionID ?? "", baseline),
                                      (variant.first?.conditionID ?? "", variant)] {
            for (repeatIndex, trace) in traces.enumerated() {
                let expectedRunID = DifferentialCaptureIdentity.runID(conditionID: conditionID,
                    repeatIndex: repeatIndex, context: context)
                guard trace.runID == expectedRunID,
                      let sourceID = sourceEvidenceIDsByRunID[trace.runID],
                      let observed = project.evidence.first(where: { $0.id == sourceID }),
                      observed.kind == .observed,
                      observed.detail.contains("Revo Reverse 通过") else {
                    throw engineDispatchError("差分采集上下文没有对应的本应用实时运行记录。")
                }
                let requestHash = try DifferentialCaptureIdentity.requestSHA256(
                    projectID: project.id, binarySHA256: trace.binarySHA256,
                    experimentID: trace.experimentID, conditionID: trace.conditionID,
                    inputSequence: trace.inputSequence, runID: trace.runID,
                    repeatIndex: repeatIndex, context: context,
                    parentDifferentialEvidenceID: trace.parentDifferentialEvidenceID,
                    parentProposalID: trace.parentProposalID)
                let captureEvidenceID = "\(sourceID)-capture"
                guard project.orchestrationState?.actions.contains(where: {
                    $0.evidenceID == captureEvidenceID && $0.skill == .differentialExecution
                        && $0.requiresRuntimeAuthorization && $0.status == .completed
                        && $0.requestSHA256 == requestHash
                }) == true else {
                    throw engineDispatchError("差分采集上下文缺少匹配的已授权调度记录。")
                }
            }
        }
        guard baseline.allSatisfy({ $0.experimentID == variant.first?.experimentID }),
              baseline.allSatisfy({ Self.sha256($0.experimentID) == digest }) else {
            throw engineDispatchError("差分采集上下文的实验 ID 不一致。")
        }
    }

    /// Loads a differential artifact only after validating its Derived record, exact Observed
    /// trace artifacts, comparison result, and deterministic plan. The UI uses this before showing
    /// any proposed follow-up action.
    func loadDifferentialExecutionArtifact(projectID: String,
                                           evidenceID: String) throws -> DifferentialExecutionArtifact {
        try loadDifferentialExecutionArtifact(projectID: projectID, evidenceID: evidenceID,
            lineage: [], lineageDepth: 0)
    }

    private func loadDifferentialExecutionArtifact(projectID: String, evidenceID: String,
                                                   lineage: Set<String>, lineageDepth: Int) throws
        -> DifferentialExecutionArtifact {
        guard lineageDepth <= 16, !lineage.contains(evidenceID) else {
            throw engineDispatchError("差分提案证据链超过 16 层或包含循环引用。")
        }
        guard let project = projects.first(where: { $0.id == projectID }), let facts = project.facts,
              let evidence = project.evidence.first(where: { $0.id == evidenceID }),
              evidence.kind == .derived,
              evidence.provenance?.projectID == projectID,
              evidence.provenance?.binarySHA256 == facts.sha256,
              evidence.provenance?.tool == "execution-differential",
              let experimentID = evidence.provenance?.experimentID else {
            throw engineDispatchError("所选记录不是当前项目的差分分析证据。")
        }
        let projectDirectory = URL(fileURLWithPath: project.sourcePath).standardizedFileURL
            .deletingLastPathComponent()
        guard let relativePath = evidence.source.components(separatedBy: "；").last,
              relativePath.hasPrefix("Analysis/DifferentialExecution/"),
              relativePath.hasSuffix(".json"),
              !relativePath.hasPrefix("/"),
              !relativePath.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }) else {
            throw engineDispatchError("差分证据没有安全的持久化工件路径。")
        }
        let data = try readBoundedProjectArtifact(relativePath, projectDirectory: projectDirectory,
            maximumBytes: 64 * 1_024 * 1_024)
        guard let artifact = try? JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: data),
              (1...4).contains(artifact.schemaVersion),
              artifact.projectID == projectID, artifact.binarySHA256 == facts.sha256,
              artifact.experimentID == experimentID, artifact.result.experimentID == experimentID,
              artifact.result.binarySHA256 == facts.sha256,
              evidence.provenance?.relatedEvidenceIDs.sorted()
                == artifact.sourceEvidenceIDsByRunID.values.sorted(),
              evidence.detail.contains("工件 SHA-256：\(Self.sha256(data))") else {
            throw engineDispatchError("差分工件与当前证据哈希、项目或来源运行不匹配。")
        }
        let traces = artifact.baseline + artifact.variant
        guard Set(artifact.sourceEvidenceIDsByRunID.keys) == Set(traces.map(\.runID)),
              Set(artifact.sourceEvidenceIDsByRunID.values).count == traces.count else {
            throw engineDispatchError("差分工件中的运行 ID 与 Observed 来源映射不一致。")
        }
        for trace in traces {
            guard let sourceID = artifact.sourceEvidenceIDsByRunID[trace.runID],
                  let source = project.evidence.first(where: { $0.id == sourceID }),
                  source.kind == .observed else {
                throw engineDispatchError("差分工件引用了缺失的 Observed 轨迹。")
            }
            _ = try ExecutionTraceArtifactIntegrity.verifyPersisted(trace: trace, evidence: source,
                projectID: projectID, facts: facts, projectDirectory: projectDirectory)
        }
        let result = try DifferentialExecution.compare(baseline: artifact.baseline, variant: artifact.variant)
        guard result == artifact.result else {
            throw engineDispatchError("差分结果无法从已保存的运行轨迹重算。")
        }
        if artifact.schemaVersion == 1 {
            guard artifact.experimentPlan == nil, artifact.collectionContext == nil,
                  artifact.proposalAssessment == nil else {
                throw engineDispatchError("旧版差分工件不应包含后续实验计划或采集上下文。")
            }
        } else {
            if artifact.schemaVersion == 2,
               artifact.collectionContext != nil || artifact.proposalAssessment != nil {
                throw engineDispatchError("schema 2 差分工件不支持采集器上下文或提案评估。")
            }
            if let context = artifact.collectionContext, !context.isValid {
                throw engineDispatchError("差分工件中的采集器上下文无效。")
            }
            let expectedPlan = ExperimentPlanner.plan(projectID: projectID, binarySHA256: facts.sha256,
                baseline: artifact.baseline, variant: artifact.variant, result: result,
                sourceEvidenceIDsByRunID: artifact.sourceEvidenceIDsByRunID,
                collectionContext: artifact.collectionContext)
            guard artifact.experimentPlan == expectedPlan,
                  evidence.detail.contains("已提出 \(expectedPlan.proposals.count) 条后续实验草案") else {
                throw engineDispatchError("差分实验草案无法从已验证的运行轨迹重算。")
            }
        }
        if artifact.schemaVersion == 4 {
            guard let parentEvidenceID = traces.first?.parentDifferentialEvidenceID,
                  let proposalID = traces.first?.parentProposalID,
                  traces.allSatisfy({ $0.parentDifferentialEvidenceID == parentEvidenceID
                      && $0.parentProposalID == proposalID }) else {
                throw engineDispatchError("schema 4 差分工件缺少一致的父提案身份。")
            }
            let parentArtifact = try loadDifferentialExecutionArtifact(projectID: projectID,
                evidenceID: parentEvidenceID, lineage: lineage.union([evidenceID]),
                lineageDepth: lineageDepth + 1)
            guard let proposal = parentArtifact.experimentPlan?.proposals.first(where: { $0.id == proposalID }) else {
                throw engineDispatchError("差分提案评估引用了不存在的父提案。")
            }
            let expectedAssessment = try DifferentialProposalAssessment.evaluate(
                projectID: projectID, binarySHA256: facts.sha256,
                sourceDifferentialEvidenceID: parentEvidenceID, parent: parentArtifact,
                proposal: proposal, childExperimentID: artifact.experimentID,
                childBaseline: artifact.baseline, childVariant: artifact.variant,
                childResult: artifact.result, collectionContext: artifact.collectionContext)
            let assessmentID = DifferentialProposalAssessment.evidenceID(
                childDifferentialEvidenceID: evidenceID, proposalID: proposalID)
            guard artifact.proposalAssessment == expectedAssessment,
                  let assessmentEvidence = project.evidence.first(where: { $0.id == assessmentID }),
                  expectedAssessment.matchesEvidenceRecord(assessmentEvidence,
                    childDifferentialEvidenceID: evidenceID) else {
                throw engineDispatchError("父提案评估与重算结果、证据或来源不匹配。")
            }
        } else if artifact.proposalAssessment != nil {
            throw engineDispatchError("只有 schema 4 工件才能保存父提案评估。")
        }
        return artifact
    }

    func loadDifferentialExperimentProposal(projectID: String, evidenceID: String,
                                            proposalID: String) throws -> (DifferentialExperimentProposal, DifferentialCollectionContext) {
        let artifact = try loadDifferentialExecutionArtifact(projectID: projectID, evidenceID: evidenceID)
        guard let context = artifact.collectionContext, context.supportsFollowUp,
              let proposal = artifact.experimentPlan?.proposals.first(where: { $0.id == proposalID }),
              proposal.sourceDifferentialEvidenceID == evidenceID,
              proposal.requiresRuntimeAuthorization else {
            throw engineDispatchError("该建议没有可复用的本机采集上下文，或提案来源无法验证。")
        }
        return (proposal, context)
    }

    /// Compares already-collected repeated traces. This action analyzes evidence only; execution
    /// authorization belongs to the separate trace collector that produced each run.
    @discardableResult
    func dispatchDifferentialExecution(projectID: String, sourceEvidenceIDsByRunID: [String: String],
                                       baseline: [ExecutionTrace], variant: [ExecutionTrace],
                                       collectionContext: DifferentialCollectionContext? = nil) throws -> Evidence {
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[initialIndex].facts else {
            throw engineDispatchError("研究项目尚未完成文件识别。")
        }
        let result = try DifferentialExecution.compare(baseline: baseline, variant: variant)
        guard result.binarySHA256 == facts.sha256,
              facts.architectures.contains(result.architecture),
              facts.imageUUID == nil || (baseline + variant).allSatisfy({ $0.imageUUID == facts.imageUUID }) else {
            throw engineDispatchError("差分轨迹的二进制哈希、架构或 Image UUID 与当前项目不匹配。")
        }
        let traces = baseline + variant
        let runIDs = Set(traces.map(\.runID))
        guard Set(sourceEvidenceIDsByRunID.keys) == runIDs,
              Set(sourceEvidenceIDsByRunID.values).count == traces.count else {
            throw engineDispatchError("每条唯一运行轨迹都必须关联一条独立 Observed 证据。")
        }
        let projectDirectory = URL(fileURLWithPath: projects[initialIndex].sourcePath)
            .standardizedFileURL.deletingLastPathComponent()
        for trace in traces {
            guard let evidenceID = sourceEvidenceIDsByRunID[trace.runID],
                  let evidence = projects[initialIndex].evidence.first(where: { $0.id == evidenceID }),
                  evidence.kind == .observed,
                  evidence.provenance?.projectID == projectID,
                  evidence.provenance?.binarySHA256 == facts.sha256,
                  evidence.provenance?.experimentID == trace.experimentID,
                  evidence.provenance?.executionRunID == trace.runID else {
                throw engineDispatchError("运行 \(trace.runID) 缺少相同项目、二进制、实验与运行 ID 的 Observed 证据。")
            }
            do {
                _ = try ExecutionTraceArtifactIntegrity.verifyPersisted(trace: trace, evidence: evidence,
                    projectID: projectID, facts: facts, projectDirectory: projectDirectory)
            } catch {
                throw engineDispatchError("运行 \(trace.runID) 与其 Observed 轨迹工件不一致：\(error.localizedDescription)")
            }
        }
        if let collectionContext {
            try verifyAuthorizedCollectionContext(collectionContext, baseline: baseline, variant: variant,
                project: projects[initialIndex], sourceEvidenceIDsByRunID: sourceEvidenceIDsByRunID)
        }

        let proposalAssessment: DifferentialProposalAssessment?
        if traces.allSatisfy({ $0.parentProposalID == nil && $0.parentDifferentialEvidenceID == nil }) {
            proposalAssessment = nil
        } else {
            guard let parentEvidenceID = traces.first?.parentDifferentialEvidenceID,
                  let proposalID = traces.first?.parentProposalID,
                  !parentEvidenceID.isEmpty, !proposalID.isEmpty,
                  traces.allSatisfy({ $0.parentDifferentialEvidenceID == parentEvidenceID
                      && $0.parentProposalID == proposalID }) else {
                throw engineDispatchError("后续差分运行必须全部关联同一个父提案；拒绝混合或不完整的证据链。")
            }
            let parentArtifact = try loadDifferentialExecutionArtifact(projectID: projectID,
                evidenceID: parentEvidenceID)
            guard let proposal = parentArtifact.experimentPlan?.proposals.first(where: { $0.id == proposalID }) else {
                throw engineDispatchError("后续差分运行引用了不存在的父提案。")
            }
            proposalAssessment = try DifferentialProposalAssessment.evaluate(
                projectID: projectID, binarySHA256: facts.sha256,
                sourceDifferentialEvidenceID: parentEvidenceID, parent: parentArtifact,
                proposal: proposal, childExperimentID: result.experimentID,
                childBaseline: baseline, childVariant: variant, childResult: result,
                collectionContext: collectionContext)
        }

        let experimentDigest = Self.sha256(result.experimentID)
        let conditionKey = "\(result.baselineConditionID)\u{1f}\(result.variantConditionID)"
        let comparisonDigest = Self.sha256(conditionKey)
        let evidenceID = "execution-diff-\(experimentDigest.prefix(20))-\(comparisonDigest.prefix(20))"
        let signalID = "\(evidenceID)-request"
        let artifactRelativePath = "Analysis/DifferentialExecution/\(experimentDigest)/\(comparisonDigest).json"
        let artifactURL = projectDirectory.appendingPathComponent(artifactRelativePath)
        try rejectProjectSymlinkPath(from: projectDirectory, to: artifactURL)
        let generatedPlan = ExperimentPlanner.plan(projectID: projectID, binarySHA256: facts.sha256,
            baseline: baseline, variant: variant, result: result,
            sourceEvidenceIDsByRunID: sourceEvidenceIDsByRunID,
            collectionContext: collectionContext)
        func savedPlanMatches(_ saved: DifferentialExecutionArtifact) -> Bool {
            switch saved.schemaVersion {
            case 1:
                return saved.experimentPlan == nil && saved.collectionContext == nil
            case 2:
                guard saved.collectionContext == nil else { return false }
                let legacyPlan = ExperimentPlanner.plan(projectID: projectID, binarySHA256: facts.sha256,
                    baseline: baseline, variant: variant, result: result,
                    sourceEvidenceIDsByRunID: sourceEvidenceIDsByRunID)
                return saved.experimentPlan == legacyPlan
            case 3:
                return saved.collectionContext == collectionContext && saved.experimentPlan == generatedPlan
                    && saved.proposalAssessment == nil
            case 4:
                return proposalAssessment != nil && saved.collectionContext == collectionContext
                    && saved.experimentPlan == generatedPlan && saved.proposalAssessment == proposalAssessment
            default:
                return false
            }
        }
        if let existing = projects[initialIndex].evidence.first(where: { $0.id == evidenceID }) {
            let data = try readBoundedProjectArtifact(artifactRelativePath,
                projectDirectory: projectDirectory, maximumBytes: 64 * 1_024 * 1_024)
            guard let saved = try? JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: data),
                  (1...4).contains(saved.schemaVersion), saved.projectID == projectID,
                  saved.binarySHA256 == facts.sha256, saved.experimentID == result.experimentID else {
                throw engineDispatchError("已有差分证据缺少可读取的重放工件。")
            }
            guard existing.kind == .derived, existing.title == "差分执行分析已生成",
                  existing.provenance?.projectID == projectID,
                  existing.provenance?.binarySHA256 == facts.sha256,
                  existing.provenance?.experimentID == result.experimentID,
                  Set(existing.provenance?.relatedEvidenceIDs ?? []) == Set(sourceEvidenceIDsByRunID.values),
                  saved.sourceEvidenceIDsByRunID == sourceEvidenceIDsByRunID,
                  savedPlanMatches(saved),
                  (!existing.detail.contains("工件 SHA-256：") ||
                   existing.detail.contains("工件 SHA-256：\(Self.sha256(data))")),
                  (saved.schemaVersion != 4 || existing.detail.contains("工件 SHA-256：\(Self.sha256(data))")) else {
                throw engineDispatchError("已保存差分工件的运行观察证据映射不同。")
            }
            if let mismatch = Self.traceMismatch(saved.baseline, baseline, label: "基线") {
                throw engineDispatchError("\(mismatch) 已变化；请为新实验分配新的实验 ID。")
            }
            if let mismatch = Self.traceMismatch(saved.variant, variant, label: "变体") {
                throw engineDispatchError("\(mismatch) 已变化；请为新实验分配新的实验 ID。")
            }
            guard saved.result == result else {
                throw engineDispatchError("相同差分轨迹得到了不同结果；拒绝静默覆盖旧证据。")
            }
            if let savedAssessment = saved.proposalAssessment {
                let assessmentEvidence = savedAssessment.evidenceRecord(childDifferentialEvidenceID: evidenceID)
                if let persisted = projects[initialIndex].evidence.first(where: { $0.id == assessmentEvidence.id }) {
                    guard savedAssessment.matchesEvidenceRecord(persisted,
                        childDifferentialEvidenceID: evidenceID) else {
                        throw engineDispatchError("已存在的父提案评估证据与重算结果冲突。")
                    }
                } else {
                    _ = try manageEvidence(projectID: projectID, additions: [assessmentEvidence])
                }
            }
            try mutatePersistedOrchestrator(projectID: projectID) { reconciled in
                if let proposalAssessment {
                    let parentArtifact = try loadDifferentialExecutionArtifact(projectID: projectID,
                        evidenceID: proposalAssessment.sourceDifferentialEvidenceID)
                    _ = try reconciled.recordDifferentialProposalIntents(
                        sourceDifferentialEvidenceID: proposalAssessment.sourceDifferentialEvidenceID,
                        proposals: parentArtifact.experimentPlan?.proposals ?? [])
                    try reconciled.completeDifferentialProposalIntent(
                        sourceDifferentialEvidenceID: proposalAssessment.sourceDifferentialEvidenceID,
                        proposalID: proposalAssessment.proposalID,
                        childDifferentialEvidenceID: evidenceID)
                }
                _ = try reconciled.recordDifferentialProposalIntents(
                    sourceDifferentialEvidenceID: evidenceID,
                    proposals: saved.experimentPlan?.proposals ?? [])
                _ = reconciled.reconcilePersistedResult(evidenceID: signalID,
                    skill: .differentialExecution,
                    summary: "已重算并验证持久化差分结果，恢复调度完成状态。")
            }
            try persistDifferentialSemanticTargets(projectID: projectID, differentialEvidenceID: evidenceID,
                result: saved.result, baseline: saved.baseline, variant: saved.variant)
            _ = try dispatchAvailableFridaPcodeCorrelations(projectID: projectID,
                experimentID: result.experimentID)
            return existing
        }
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        let manifest = registry.route(signalTrigger: "behavior.changed")
            .first(where: { $0.id == ResearchSkillID.differentialExecution.manifestID })
        var orchestrator = try ResearchOrchestrator(restoring: projects[initialIndex].orchestrationState
            ?? ResearchOrchestrator().state)
        orchestrator.resume()
        orchestrator.retryBlockedAction(evidenceID: signalID, skill: .differentialExecution)
        if orchestrator.state.pendingActions.contains(where: {
            $0.skill == .differentialExecution && $0.evidenceID != signalID
        }) {
            throw engineDispatchError("另一个差分分析操作仍在队列中；请先完成或恢复该操作。")
        }
        orchestrator.route([ResearchSignal(id: signalID, kind: .unexplainedOutputDifference,
            evidenceKind: .observed, detail: "实验 \(result.experimentID) 比较 \(result.baselineConditionID) 与 \(result.variantConditionID)。")])
        guard let action = orchestrator.nextAction(availableSkills: manifest == nil ? [] : [.differentialExecution],
            skillFilter: [.differentialExecution],
            availableSkillRoutes: registry.availableResearchSkillRoutes), action.evidenceID == signalID,
            action.skill == .differentialExecution else {
            projects[initialIndex].orchestrationState = orchestrator.state
            persist(&projects[initialIndex])
            throw engineDispatchError(manifest == nil
                ? "当前安装资源中缺少 execution-differential Skill。"
                : "当前调度预算或队列状态不允许执行差分分析。")
        }
        projects[initialIndex].orchestrationState = orchestrator.state
        persist(&projects[initialIndex])
        try requirePersistence(projectID)

        do {
            guard case .differential(let dispatched) = try SkillExecutor.execute(
                .executionDifferential(baseline: baseline, variant: variant)), dispatched == result else {
                throw SkillExecutionError.invalidInputForSkill("execution-differential-output")
            }
            let artifact = DifferentialExecutionArtifact(schemaVersion: proposalAssessment == nil ? 3 : 4,
                projectID: projectID,
                binarySHA256: facts.sha256, experimentID: result.experimentID,
                sourceEvidenceIDsByRunID: sourceEvidenceIDsByRunID, baseline: baseline,
                variant: variant, result: result, experimentPlan: generatedPlan,
                collectionContext: collectionContext, proposalAssessment: proposalAssessment)
            let expectedData = try JSONEncoder.revo.encode(artifact)
            let artifactData: Data
            if FileManager.default.fileExists(atPath: artifactURL.path) {
                let orphanData = try readBoundedProjectArtifact(artifactRelativePath,
                    projectDirectory: projectDirectory, maximumBytes: 64 * 1_024 * 1_024)
                guard let orphan = try? JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: orphanData),
                      (2...4).contains(orphan.schemaVersion), orphan.projectID == projectID,
                      orphan.binarySHA256 == facts.sha256, orphan.experimentID == result.experimentID,
                      orphan.sourceEvidenceIDsByRunID == sourceEvidenceIDsByRunID,
                      savedPlanMatches(orphan),
                      orphan.baseline.count == baseline.count, orphan.variant.count == variant.count,
                      Self.traceMismatch(orphan.baseline, baseline, label: "基线") == nil,
                      Self.traceMismatch(orphan.variant, variant, label: "变体") == nil,
                      orphan.result == result else {
                    throw engineDispatchError("孤立差分工件损坏或与当前轨迹请求不匹配；拒绝覆盖。")
                }
                artifactData = orphanData
            } else {
                let artifactDirectory = artifactURL.deletingLastPathComponent()
                try rejectProjectSymlinkPath(from: projectDirectory, to: artifactDirectory)
                try FileManager.default.createDirectory(at: artifactDirectory, withIntermediateDirectories: true)
                try rejectProjectSymlinkPath(from: projectDirectory, to: artifactURL)
                guard !FileManager.default.fileExists(atPath: artifactURL.path) else {
                    throw engineDispatchError("差分工件路径在验证期间已出现文件；拒绝覆盖。")
                }
                try writeProjectArtifactWithoutOverwriting(expectedData, relativePath: artifactRelativePath,
                    projectDirectory: projectDirectory)
                artifactData = expectedData
            }
            #if DEBUG
            differentialArtifactWrittenHook?()
            #endif
            let relatedIDs = traces.compactMap { sourceEvidenceIDsByRunID[$0.runID] }
            let evidence = Evidence(id: evidenceID, kind: .derived, title: "差分执行分析已生成",
                detail: "实验 \(result.experimentID) 使用 \(baseline.count) 次基线和 \(variant.count) 次变体运行；稳定新增函数 \(result.addedFunctions.count) 个、稳定移除函数 \(result.removedFunctions.count) 个、新增基本块 \(result.addedBasicBlocks.count) 个、移除基本块 \(result.removedBasicBlocks.count) 个、变化状态键 \(result.changedStateKeys.count) 个、不稳定事件键 \(result.unstableEventKeys.count) 个。已提出 \(generatedPlan.proposals.count) 条后续实验草案；每条都需要新的逐次运行授权。比较器与规划器只分析已记录轨迹，不运行目标。工件 SHA-256：\(Self.sha256(artifactData))。",
                source: "SkillExecutor / execution-differential v\(manifest?.version ?? "unknown")；\(artifactRelativePath)",
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                    imageUUID: facts.imageUUID, architecture: result.architecture,
                    tool: "execution-differential", toolVersion: manifest?.version,
                    experimentID: result.experimentID, relatedEvidenceIDs: relatedIDs))
            _ = try manageEvidence(projectID: projectID, additions: [evidence])
            let persistedArtifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self,
                from: artifactData)
            if let persistedAssessment = persistedArtifact.proposalAssessment {
                guard persistedAssessment == proposalAssessment else {
                    throw engineDispatchError("持久化差分工件中的父提案评估与当前重算结果不同。")
                }
                let assessmentEvidence = persistedAssessment.evidenceRecord(childDifferentialEvidenceID: evidenceID)
                if let latestIndex = projects.firstIndex(where: { $0.id == projectID }),
                   let persisted = projects[latestIndex].evidence.first(where: { $0.id == assessmentEvidence.id }) {
                    guard persistedAssessment.matchesEvidenceRecord(persisted,
                        childDifferentialEvidenceID: evidenceID) else {
                        throw engineDispatchError("已存在的父提案评估证据与新计算结果冲突。")
                    }
                } else {
                    _ = try manageEvidence(projectID: projectID, additions: [assessmentEvidence])
                }
            }
            guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                  var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state) else { throw engineDispatchError("研究项目在差分分析期间已关闭。") }
            let durableProject = projects[latest]
            if let proposalAssessment {
                let parentArtifact = try loadDifferentialExecutionArtifact(projectID: projectID,
                    evidenceID: proposalAssessment.sourceDifferentialEvidenceID)
                _ = try completed.recordDifferentialProposalIntents(
                    sourceDifferentialEvidenceID: proposalAssessment.sourceDifferentialEvidenceID,
                    proposals: parentArtifact.experimentPlan?.proposals ?? [])
                try completed.completeDifferentialProposalIntent(
                    sourceDifferentialEvidenceID: proposalAssessment.sourceDifferentialEvidenceID,
                    proposalID: proposalAssessment.proposalID,
                    childDifferentialEvidenceID: evidenceID)
            }
            _ = try completed.recordDifferentialProposalIntents(
                sourceDifferentialEvidenceID: evidenceID,
                proposals: generatedPlan.proposals)
            try completed.finishCurrentAction(.derived(summary: "比较了 \(baseline.count + variant.count) 条重复轨迹并保留稳定差异。"))
            projects[latest].orchestrationState = completed.state
            try persistCompletionOrRestore(projectID, to: durableProject)
            try persistDifferentialSemanticTargets(projectID: projectID, differentialEvidenceID: evidenceID,
                result: result, baseline: baseline, variant: variant)
            _ = try dispatchAvailableFridaPcodeCorrelations(projectID: projectID,
                experimentID: result.experimentID)
            return evidence
        } catch {
            if !completionRollbackProjectIDs.contains(projectID),
               let latest = projects.firstIndex(where: { $0.id == projectID }),
               var failed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state),
               failed.state.actions.contains(where: { $0.id == action.id && $0.status == .running }) {
                try? failed.finishCurrentAction(.failed(summary: error.localizedDescription))
                projects[latest].orchestrationState = failed.state
                persist(&projects[latest])
            }
            throw error
        }
    }

    /// Automatically routes stable differential changes back to exact Ghidra functions.
    /// Only a persisted AI Skill action is created; this method never contacts a model.
    private func persistDifferentialSemanticTargets(projectID: String, differentialEvidenceID: String,
                                                    result: DifferentialResult, baseline: [ExecutionTrace],
                                                    variant: [ExecutionTrace]) throws {
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[index].facts,
              facts.format == "Mach-O", facts.platform == "macOS",
              facts.architectures.contains("arm64"),
              GhidraQualityAssessment.encryptedImageBlockReason(facts) == nil,
              let differentialEvidence = projects[index].evidence.first(where: { $0.id == differentialEvidenceID }),
              differentialEvidence.kind == .derived,
              differentialEvidence.provenance?.tool == "execution-differential",
              differentialEvidence.provenance?.binarySHA256 == facts.sha256,
              differentialEvidence.provenance?.experimentID == result.experimentID,
              result.binarySHA256 == facts.sha256, result.architecture.lowercased() == "arm64" else { return }

        let sourceURL = URL(fileURLWithPath: projects[index].sourcePath).standardizedFileURL
        let projectDirectory = sourceURL.deletingLastPathComponent()
        let analysisRelativePath = "Analysis/Ghidra/functions.json"
        let analysisURL = projectDirectory.appendingPathComponent(analysisRelativePath)
        guard FileManager.default.fileExists(atPath: analysisURL.path) else { return }
        let analysisData = try readBoundedProjectArtifact(analysisRelativePath,
            projectDirectory: projectDirectory, maximumBytes: 128 * 1_024 * 1_024)
        guard let analysis = try? JSONDecoder.revo.decode(GhidraResult.self, from: analysisData),
              let ghidraEvidence = DifferentialSemanticTargetPlanner.matchingGhidraEvidence(
                projectID: projectID, facts: facts, analysis: analysis, evidence: projects[index].evidence) else {
            return
        }
        let targets = DifferentialSemanticTargetPlanner.plan(result: result, baseline: baseline,
            variant: variant, analysis: analysis)
        guard !targets.isEmpty else { return }
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        let semanticTrigger = ResearchSignalKind.functionsNeedSemantics.manifestTrigger
        guard registry.availableResearchSkillRoutes.contains(
            ResearchSkillID.routeKey(skill: .aiSemanticAnalysis, trigger: semanticTrigger)) else { return }

        let projectSnapshot = projects[index]
        var orchestrator = try ResearchOrchestrator(restoring: projectSnapshot.orchestrationState
            ?? ResearchOrchestrator().state)
        // A paused or exhausted project keeps its state. The next explicit resume/dispatch may
        // revisit the persisted differential record; never silently reopen a stopped task here.
        guard !orchestrator.state.isPaused, !orchestrator.state.isBudgetExhausted else { return }

        let eligibleTargets = targets.filter { target in
            !projectSnapshot.evidence.contains { item in
                item.kind == .inferred && item.provenance?.binarySHA256 == facts.sha256
                    && item.provenance?.imageRelativeOffset == target.function.imageRelativeOffset
            }
        }
        guard !eligibleTargets.isEmpty else { return }
        let signals = eligibleTargets.map {
            DifferentialSemanticTargetPlanner.signal(for: $0, binarySHA256: facts.sha256,
                differentialEvidenceID: differentialEvidenceID)
        }
        orchestrator.route(signals)

        let admittedTargets = eligibleTargets.filter { target in
            let expectedSignal = DifferentialSemanticTargetPlanner.signal(for: target,
                binarySHA256: facts.sha256, differentialEvidenceID: differentialEvidenceID)
            let observations = orchestrator.state.observations.filter { $0.id == expectedSignal.id }
            return observations.count == 1 && observations[0] == expectedSignal
                && orchestrator.state.routedSignalKeys.contains("\(expectedSignal.id)|\(ResearchSkillID.aiSemanticAnalysis.rawValue)")
                && orchestrator.state.actions.contains {
                    $0.evidenceID == expectedSignal.id
                        && $0.skill == .aiSemanticAnalysis
                        && $0.manifestTrigger == semanticTrigger
                        && $0.reason == expectedSignal.detail
                        && $0.expectedUncertaintyReduction == expectedSignal.kind.expectedUncertaintyReduction
                        && !$0.requiresRuntimeAuthorization
                }
        }
        guard !admittedTargets.isEmpty else { return }
        let additions = admittedTargets.map {
            DifferentialSemanticTargetPlanner.evidence(for: $0, projectID: projectID, facts: facts,
                analysis: analysis, differentialEvidenceID: differentialEvidenceID,
                ghidraEvidenceID: ghidraEvidence.id, experimentID: result.experimentID)
        }
        for expected in additions {
            if let existing = projectSnapshot.evidence.first(where: { $0.id == expected.id }),
               !DifferentialSemanticTargetPlanner.matches(existing, expected: expected) {
                throw engineDispatchError("已存在的差分函数路由证据与当前轨迹或 Ghidra 函数不匹配；拒绝覆盖。")
            }
        }
        let missing = additions.filter { expected in
            !projectSnapshot.evidence.contains(where: { $0.id == expected.id })
        }
        guard projectSnapshot.orchestrationState != orchestrator.state || !missing.isEmpty else { return }
        projects[index].orchestrationState = orchestrator.state
        projects[index].evidence.append(contentsOf: missing)
        persist(&projects[index])
        do {
            try requirePersistence(projectID)
        } catch {
            if let rollbackIndex = projects.firstIndex(where: { $0.id == projectID }) {
                projects[rollbackIndex] = projectSnapshot
            }
            throw error
        }
    }

    /// In Deep mode, carries stable differential targets into the existing Ghidra→Z3 route.
    /// Only persisted traces are read; the solver receives recovered pseudocode and never
    /// launches the target. A separate Derived record links the differential, Ghidra and Z3
    /// evidence so ZIP replay can show why this branch was selected.
    private func dispatchDifferentialConstraintRoutes(projectID: String, differentialEvidenceID: String,
        result: DifferentialResult, baseline: [ExecutionTrace], variant: [ExecutionTrace],
        runtimeExecutionAuthorized: Bool) async throws {
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              projects[index].depth == .deep,
              let facts = projects[index].facts,
              facts.format == "Mach-O", facts.platform == "macOS",
              facts.architectures.contains("arm64"),
              GhidraQualityAssessment.encryptedImageBlockReason(facts) == nil,
              let differentialEvidence = projects[index].evidence.first(where: { $0.id == differentialEvidenceID }),
              differentialEvidence.kind == .derived,
              differentialEvidence.provenance?.tool == "execution-differential",
              differentialEvidence.provenance?.binarySHA256 == facts.sha256,
              differentialEvidence.provenance?.experimentID == result.experimentID,
              result.binarySHA256 == facts.sha256, result.architecture.lowercased() == "arm64" else { return }

        let currentState = try ResearchOrchestrator(restoring: projects[index].orchestrationState
            ?? ResearchOrchestrator().state).state
        guard !currentState.isPaused, !currentState.isBudgetExhausted,
              currentState.pendingActions.count < currentState.maximumActions else { return }

        let sourceURL = URL(fileURLWithPath: projects[index].sourcePath).standardizedFileURL
        let projectDirectory = sourceURL.deletingLastPathComponent()
        let analysisData = try readBoundedProjectArtifact("Analysis/Ghidra/functions.json",
            projectDirectory: projectDirectory, maximumBytes: 128 * 1_024 * 1_024)
        guard let analysis = try? JSONDecoder.revo.decode(GhidraResult.self, from: analysisData),
              analysis.sha256 == facts.sha256,
              let ghidraEvidence = DifferentialSemanticTargetPlanner.matchingGhidraEvidence(
                projectID: projectID, facts: facts, analysis: analysis, evidence: projects[index].evidence) else {
            return
        }
        let targets = DifferentialSemanticTargetPlanner.plan(result: result, baseline: baseline,
            variant: variant, analysis: analysis)
        let routes = DifferentialConstraintRouter.plan(targets: targets, platform: facts.platform,
            architecture: analysis.analysisArchitecture ?? analysis.languageID)
        guard !routes.isEmpty, Z3ConstraintSolver.isAvailable() else { return }

        // One bounded P-code causal slice per differential keeps Deep routing useful without
        // turning a small set of solved branches into an unbounded number of emulator runs.
        var pcodeSliceRouteAttempted = false
        for route in routes {
            guard !pauseRequested, !cancelRequested else { return }
            let candidate = route.candidate
            let token = processCancellationToken
            let executionData = try await Task.detached(priority: .utility) {
                try AutomaticConstraintSolver.solve(candidate, cancellationToken: token)
            }.value
            guard !pauseRequested, !cancelRequested else { return }

            let unsignedDomains: [String: ClosedRange<UInt64>]?
            let signedDomains: [String: ClosedRange<Int64>]?
            let bitWidth: Int
            let maximumAssignments: Int
            switch candidate.domain {
            case .signed(let name, let width, let lower, let upper):
                signedDomains = [name: lower...upper]
                unsignedDomains = nil
                bitWidth = width
                maximumAssignments = 0
            case .unsigned(let name, let width, let lower, let upper):
                unsignedDomains = [name: lower...upper]
                signedDomains = nil
                bitWidth = width
                maximumAssignments = 65_536
            }
            let constraintEvidence = try dispatchConstraintSolving(projectID: projectID,
                functionOffset: candidate.function.imageRelativeOffset,
                branchIndex: candidate.branchIndex, direction: candidate.direction,
                unsignedDomains: unsignedDomains, signedDomains: signedDomains,
                bitWidth: bitWidth, maximumAssignments: maximumAssignments,
                precomputedExecutionData: executionData)
            let expected = DifferentialConstraintRouter.evidence(for: route, projectID: projectID,
                facts: facts, differentialEvidenceID: differentialEvidenceID,
                ghidraEvidenceID: ghidraEvidence.id, constraintEvidence: constraintEvidence,
                experimentID: result.experimentID, analysisSliceSHA256: analysis.analysisSliceSHA256)

            guard let latest = projects.firstIndex(where: { $0.id == projectID }) else {
                throw engineDispatchError("差分约束路由期间研究项目已关闭。")
            }
            if let existing = projects[latest].evidence.first(where: { $0.id == expected.id }) {
                guard DifferentialConstraintRouter.matches(existing, expected: expected) else {
                    throw engineDispatchError("已有差分约束路由证据与本次差分、函数或 Z3 结果冲突；拒绝覆盖。")
                }
            } else {
                _ = try manageEvidence(projectID: projectID, additions: [expected])
            }

            guard !pcodeSliceRouteAttempted,
                  runtimeExecutionAuthorized,
                  let solved = try? JSONDecoder.revo.decode(GhidraConstraintExecution.self, from: executionData),
                  let sliceRequest = DifferentialPcodeSliceRouter.plan(candidate: candidate, execution: solved) else {
                continue
            }
            pcodeSliceRouteAttempted = true
            if pauseRequested && !cancelRequested {
                setPausedAfterToolInterruption(projectID)
                return
            }
            if cancelRequested {
                setCancelled(projectID)
                return
            }

            do {
                let slice = try await runEmulatedDynamicSlice(projectID: projectID,
                    experimentID: result.experimentID, functionName: sliceRequest.functionName,
                    inputX0: sliceRequest.rawInput,
                    runtimeExecutionAuthorized: runtimeExecutionAuthorized,
                    cancellationToken: processCancellationToken)
                guard let sliceProjectIndex = projects.firstIndex(where: { $0.id == projectID }),
                      let observedID = slice.provenance?.relatedEvidenceIDs.first else {
                    throw engineDispatchError("P-code 动态切片缺少当前项目或来源证据 ID。")
                }
                let sliceProjectDirectory = URL(fileURLWithPath: projects[sliceProjectIndex].sourcePath)
                    .deletingLastPathComponent()
                let sliceArtifactMatch = try findDynamicSliceArtifact(projectDirectory: sliceProjectDirectory,
                    projectID: projectID, binarySHA256: facts.sha256, experimentID: result.experimentID,
                    sourceEvidenceID: observedID, criterionEventID: "return-value",
                    expectedEvidenceID: slice.id)
                guard let latestIndex = projects.firstIndex(where: { $0.id == projectID }),
                      let observed = projects[latestIndex].evidence.first(where: { $0.id == observedID }),
                      let sliceArtifactMatch,
                      let pcodeTrace = sliceArtifactMatch.artifact.runtimeTrace,
                      sliceArtifactMatch.artifact.sourceEvidenceID == observed.id,
                      sliceArtifactMatch.artifact.criterionEventID == "return-value",
                      sliceArtifactMatch.artifact.criterionVariable == "return.value",
                      sliceArtifactMatch.artifact.inputEvents == pcodeTrace.events,
                      sliceArtifactMatch.artifact.inputEdges == pcodeTrace.edges,
                      (try? DynamicSlicing.backward(events: sliceArtifactMatch.artifact.inputEvents,
                          edges: sliceArtifactMatch.artifact.inputEdges,
                          criterionEventID: sliceArtifactMatch.artifact.criterionEventID,
                          variable: sliceArtifactMatch.artifact.criterionVariable)) == sliceArtifactMatch.artifact.result,
                      pcodeTrace.schemaVersion == 1,
                      pcodeTrace.method == "Ghidra P-code emulator",
                      pcodeTrace.function == sliceRequest.functionName
                        || pcodeTrace.function == "_\(sliceRequest.functionName)",
                      pcodeTrace.functionOffset.lowercased() == sliceRequest.functionOffset.lowercased(),
                      pcodeTrace.inputX0 == String(sliceRequest.rawInput),
                      pcodeTrace.criterionEventID == "return-value",
                      pcodeTrace.criterionVariable == "return.value",
                      pcodeTrace.executedImageRelativeOffsets.count == pcodeTrace.instructionCount,
                      pcodeTrace.executedImageRelativeOffsets.first == pcodeTrace.functionOffset,
                      slice.detail.contains("工件 SHA-256：\(Self.sha256(sliceArtifactMatch.data))"),
                      observed.kind == .observed,
                      observed.provenance?.tool == "ghidra-pcode-emulator",
                      observed.provenance?.projectID == projectID,
                      observed.provenance?.binarySHA256 == facts.sha256,
                      observed.provenance?.experimentID == result.experimentID,
                      observed.provenance?.imageRelativeOffset == sliceRequest.functionOffset,
                      slice.provenance?.projectID == projectID,
                      slice.provenance?.binarySHA256 == facts.sha256,
                      slice.provenance?.experimentID == result.experimentID,
                      slice.kind == .derived,
                      slice.provenance?.tool == "dynamic-slicing",
                      slice.provenance?.relatedEvidenceIDs == [observed.id],
                      slice.provenance?.imageRelativeOffset == pcodeTrace.events.first(where: {
                          $0.id == pcodeTrace.criterionEventID
                      })?.imageRelativeOffset else {
                    throw engineDispatchError("P-code 切片结果缺少与当前差分、二进制或 Ghidra 函数一致的来源证据。")
                }
                let relatedIDs = [differentialEvidenceID, ghidraEvidence.id, constraintEvidence.id,
                    expected.id, observed.id, slice.id]
                let routeDigest = Self.sha256(relatedIDs.joined(separator: "|")
                    + "|\(sliceRequest.rawInput)|\(sliceRequest.inputWidth)|\(sliceRequest.inputSignedness.rawValue)")
                let sliceRouteEvidence = Evidence(id: "differential-pcode-slice-route-\(routeDigest.prefix(28))",
                    kind: .derived, title: "差分约束输入已完成 P-code 因果切片",
                    detail: "差分实验 \(result.experimentID) 选中 \(sliceRequest.functionName) @ \(sliceRequest.functionOffset)。Z3 输入：\(sliceRequest.displayedInput)。Ghidra P-code Emulator 执行了该函数并沿真实 P-code 数据/控制依赖生成动态切片。此结果描述模拟器中的有界执行，不代表原生目标已到达该分支，也不证明全程序语义等价。",
                    source: "ResearchCoordinator / DifferentialConstraintRouter → Ghidra P-code Emulator → dynamic-slicing",
                    provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                        imageUUID: facts.imageUUID, architecture: "arm64",
                        tool: "differential-pcode-slice-router", toolVersion: "1",
                        experimentID: result.experimentID, executionRunID: observed.provenance?.executionRunID,
                        imageRelativeOffset: sliceRequest.functionOffset,
                        relatedEvidenceIDs: relatedIDs,
                        verificationScope: "仅为有界 Ghidra AArch64 P-code 模拟及对应动态依赖切片；不等于原生执行观察或原生分支可达性验证。"))
                if let existing = projects[latestIndex].evidence.first(where: { $0.id == sliceRouteEvidence.id }) {
                    guard existing.kind == sliceRouteEvidence.kind,
                          existing.title == sliceRouteEvidence.title,
                          existing.detail == sliceRouteEvidence.detail,
                          existing.source == sliceRouteEvidence.source,
                          existing.provenance == sliceRouteEvidence.provenance else {
                        throw engineDispatchError("已存在的差分/P-code 切片关联证据与重算结果不一致；拒绝覆盖。")
                    }
                } else {
                    _ = try manageEvidence(projectID: projectID, additions: [sliceRouteEvidence])
                }
                try requirePersistence(projectID)
            } catch {
                if pauseRequested && !cancelRequested {
                    setPausedAfterToolInterruption(projectID)
                    return
                }
                if cancelRequested {
                    setCancelled(projectID)
                    return
                }
                if let processError = error as? ProcessRunnerError, processError == .cancelled {
                    throw processError
                }
                let reason = String(error.localizedDescription.prefix(1_200))
                let relatedIDs = [differentialEvidenceID, ghidraEvidence.id,
                    constraintEvidence.id, expected.id]
                let failureDigest = Self.sha256(relatedIDs.joined(separator: "|")
                    + "|\(sliceRequest.rawInput)|\(reason)")
                let unresolved = Evidence(id: "differential-pcode-slice-unresolved-\(failureDigest.prefix(28))",
                    kind: .unresolved, title: "P-code 因果切片未完成",
                    detail: "\(sliceRequest.functionName) @ \(sliceRequest.functionOffset)，输入 \(sliceRequest.displayedInput)。原因：\(reason)。已有差分、Ghidra 与约束证据已保留；未生成或验证原生执行结论。",
                    source: "ResearchCoordinator / DifferentialConstraintRouter → Ghidra P-code Emulator",
                    provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                        imageUUID: facts.imageUUID, architecture: "arm64",
                        tool: "differential-pcode-slice-router", toolVersion: "1",
                        experimentID: result.experimentID, imageRelativeOffset: sliceRequest.functionOffset,
                        relatedEvidenceIDs: relatedIDs,
                        verificationScope: "本次 P-code 因果切片尝试失败；不改变约束候选或差分证据的状态。"))
                guard let latestIndex = projects.firstIndex(where: { $0.id == projectID }) else {
                    throw engineDispatchError("项目在记录 P-code 切片失败证据前已关闭。")
                }
                if let existing = projects[latestIndex].evidence.first(where: { $0.id == unresolved.id }) {
                    guard existing.kind == unresolved.kind, existing.title == unresolved.title,
                          existing.detail == unresolved.detail, existing.source == unresolved.source,
                          existing.provenance == unresolved.provenance else {
                        throw engineDispatchError("已有 P-code 切片失败证据内容冲突；拒绝覆盖。")
                    }
                } else {
                    _ = try manageEvidence(projectID: projectID, additions: [unresolved])
                }
                try requirePersistence(projectID)
            }
        }
    }
}
