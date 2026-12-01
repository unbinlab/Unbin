import Foundation
import CryptoKit

@MainActor
extension ResearchCoordinator {
    @discardableResult
    func analyzeFunctionSemantics(projectID: String, function: GhidraFunction, targetTerms: [String] = [],
                                  provider: SemanticProviderConfiguration, remoteDataAuthorized: Bool = false,
                                  session: URLSession? = nil,
                                  credentialLookup: SemanticAnalysisSkill.CredentialLookup? = nil) async throws -> Evidence {
        let request = try makeSemanticAnalysisRequest(projectID: projectID, function: function,
            targetTerms: targetTerms, provider: provider, remoteDataAuthorized: remoteDataAuthorized)
        return try await executeSemanticAnalysis(request, session: session, credentialLookup: credentialLookup)
    }

    private func makeSemanticAnalysisRequest(projectID: String, function: GhidraFunction, targetTerms: [String],
                                             provider: SemanticProviderConfiguration,
                                             remoteDataAuthorized: Bool) throws -> SemanticAnalysisRequest {
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[index].facts else {
            throw NSError(domain: "unbin.SemanticAnalysis", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "研究项目尚未完成文件识别。"])
        }
        let source = URL(fileURLWithPath: projects[index].sourcePath)
        let ghidraURL = source.deletingLastPathComponent()
            .appendingPathComponent("Analysis/Ghidra/functions.json")
        guard let data = try? Data(contentsOf: ghidraURL),
              let analysis = try? JSONDecoder().decode(GhidraResult.self, from: data),
              !analysis.sha256.isEmpty, analysis.functions.contains(function) else {
            throw NSError(domain: "unbin.SemanticAnalysis", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "函数记录不属于此项目当前保存的 Ghidra 分析结果。"])
        }
        return SemanticContextBuilder.makeSemanticAnalysisRequest(
            project: projects[index],
            function: function,
            analysis: analysis,
            facts: facts,
            targetTerms: targetTerms,
            provider: provider,
            remoteDataAuthorized: remoteDataAuthorized
        )
    }

    private func executeSemanticAnalysis(_ request: SemanticAnalysisRequest, session: URLSession?,
                                         credentialLookup: SemanticAnalysisSkill.CredentialLookup?) async throws -> Evidence {
        let result: SemanticAnalysisResult
        if let recovered = try loadPersistedSemanticResponse(request: request) {
            result = recovered
        } else if case .semanticAnalysis(let completed) = try await SkillExecutor.executeAsync(
            .aiSemanticAnalysis(request), session: session, credentialLookup: credentialLookup,
            onCompleteSemanticResponse: { [weak self] data in
                guard let self else {
                    throw NSError(domain: "unbin.SemanticAnalysis", code: 4,
                                  userInfo: [NSLocalizedDescriptionKey: "研究协调器已退出，无法保存模型响应检查点。"])
                }
                try self.persistSemanticResponseCheckpoint(data, request: request)
                #if DEBUG
                self.semanticResponseArtifactWrittenHook?()
                #endif
            }) {
            result = completed
        } else {
            throw NSError(domain: "unbin.SemanticAnalysis", code: 3,
                          userInfo: [NSLocalizedDescriptionKey: "AI Skill 返回类型或请求指纹不匹配。"])
        }
        guard result.evidence.kind == .inferred,
              result.requestSHA256 == (try SemanticAnalysisSkill.requestIdentity(for: request)).requestSHA256 else {
            throw NSError(domain: "unbin.SemanticAnalysis", code: 3,
                          userInfo: [NSLocalizedDescriptionKey: "AI Skill 返回类型或请求指纹不匹配。"])
        }
        _ = try manageEvidence(projectID: request.projectID, additions: [result.evidence])
        createAIReviewProposalsIfNeeded(from: result, request: request)
        #if DEBUG
        semanticEvidencePersistedHook?()
        #endif
        removePersistedSemanticResponse(request: request)
        return result.evidence
    }

    private func semanticResponseArtifactRelativePath(for request: SemanticAnalysisRequest) throws -> String {
        let identity = try SemanticAnalysisSkill.requestIdentity(for: request)
        return "Analysis/SemanticResponses/\(identity.requestSHA256).json"
    }

    private func loadPersistedSemanticResponse(request: SemanticAnalysisRequest) throws -> SemanticAnalysisResult? {
        guard let index = projects.firstIndex(where: { $0.id == request.projectID }) else {
            throw engineDispatchError("研究项目不存在，无法恢复 AI 响应检查点。")
        }
        let projectDirectory = URL(fileURLWithPath: projects[index].sourcePath).deletingLastPathComponent()
        let relativePath = try semanticResponseArtifactRelativePath(for: request)
        let artifactURL = projectDirectory.appendingPathComponent(relativePath)
        try rejectProjectSymlinkPath(from: projectDirectory, to: artifactURL)
        guard FileManager.default.fileExists(atPath: artifactURL.path) else { return nil }
        let data = try readBoundedProjectArtifact(relativePath, projectDirectory: projectDirectory,
            maximumBytes: SemanticAnalysisSkill.maximumPersistedResponseBytes)
        return try SemanticAnalysisSkill.recoverPersistedResponse(data, for: request)
    }

    private func persistSemanticResponseCheckpoint(_ data: Data, request: SemanticAnalysisRequest) throws {
        guard data.count <= SemanticAnalysisSkill.maximumPersistedResponseBytes else {
            throw engineDispatchError("AI 响应检查点超过大小上限。")
        }
        guard let index = projects.firstIndex(where: { $0.id == request.projectID }) else {
            throw engineDispatchError("研究项目不存在，无法保存 AI 响应检查点。")
        }
        let projectDirectory = URL(fileURLWithPath: projects[index].sourcePath).deletingLastPathComponent()
        let relativePath = try semanticResponseArtifactRelativePath(for: request)
        do {
            try writeProjectArtifactWithoutOverwriting(data, relativePath: relativePath,
                                                        projectDirectory: projectDirectory)
        } catch {
            let targetURL = projectDirectory.appendingPathComponent(relativePath)
            try rejectProjectSymlinkPath(from: projectDirectory, to: targetURL)
            guard FileManager.default.fileExists(atPath: targetURL.path) else { throw error }
            let existingData = try readBoundedProjectArtifact(relativePath, projectDirectory: projectDirectory,
                maximumBytes: SemanticAnalysisSkill.maximumPersistedResponseBytes)
            guard existingData == data else {
                throw engineDispatchError("同一语义请求已存在不同响应检查点；保留原文件并拒绝覆盖。")
            }
        }
    }

    private func removePersistedSemanticResponse(request: SemanticAnalysisRequest) {
        guard let index = projects.firstIndex(where: { $0.id == request.projectID }),
              let relativePath = try? semanticResponseArtifactRelativePath(for: request) else { return }
        let projectDirectory = URL(fileURLWithPath: projects[index].sourcePath).deletingLastPathComponent()
        let artifactURL = projectDirectory.appendingPathComponent(relativePath)
        guard (try? rejectProjectSymlinkPath(from: projectDirectory, to: artifactURL)) != nil,
              FileManager.default.fileExists(atPath: artifactURL.path) else { return }
        try? FileManager.default.removeItem(at: artifactURL)
    }

    /// Keeps a failed request in the audit trail while removing it from the unresolved set once
    /// the exact scheduler action has produced a durable Inferred result. The original error text
    /// and evidence ID remain intact; this records workflow recovery, not semantic verification.
    private func markSemanticFailureRecovered(actionID: String, inference: Evidence, projectID: String) {
        guard let projectIndex = projects.firstIndex(where: { $0.id == projectID }),
              let evidenceIndex = projects[projectIndex].evidence.firstIndex(where: {
                  $0.id == "\(actionID)-failure" && $0.kind == .unresolved
                      && $0.source == "SkillExecutor / ai-semantic-analysis"
              }) else { return }

        var failure = projects[projectIndex].evidence[evidenceIndex]
        let originalDetail = failure.detail
        failure.kind = .derived
        failure.title = "AI 语义请求已恢复"
        failure.detail = "此前失败：\(originalDetail)\n后续恢复：同一调度动作已保存 Inferred 证据 \(inference.id)。该模型推断仍未经行为验证。"
        failure.source = "ResearchCoordinator / ai-semantic-analysis"
        let oldProvenance = failure.provenance
        var relatedEvidenceIDs = oldProvenance?.relatedEvidenceIDs ?? []
        for id in [projects[projectIndex].orchestrationState?.actions.first(where: { $0.id == actionID })?.evidenceID,
                   inference.id].compactMap({ $0 }) where !relatedEvidenceIDs.contains(id) {
            relatedEvidenceIDs.append(id)
        }
        failure.provenance = EvidenceProvenance(
            projectID: projectID,
            binarySHA256: inference.provenance?.binarySHA256 ?? oldProvenance?.binarySHA256,
            imageUUID: inference.provenance?.imageUUID ?? oldProvenance?.imageUUID,
            architecture: inference.provenance?.architecture ?? oldProvenance?.architecture,
            tool: "AI Semantic Analysis retry recovery",
            toolVersion: inference.provenance?.toolVersion,
            imageRelativeOffset: inference.provenance?.imageRelativeOffset ?? oldProvenance?.imageRelativeOffset,
            relatedEvidenceIDs: relatedEvidenceIDs,
            promptSHA256: inference.provenance?.promptSHA256 ?? oldProvenance?.promptSHA256,
            requestSHA256: inference.provenance?.requestSHA256 ?? oldProvenance?.requestSHA256,
            analysisSliceSHA256: inference.provenance?.analysisSliceSHA256 ?? oldProvenance?.analysisSliceSHA256)
        projects[projectIndex].evidence[evidenceIndex] = failure
    }

    /// Repairs the evidence-before-scheduler crash window without making another model request.
    /// A match requires the exact persisted request fingerprint and all project/function/provider
    /// provenance fields; legacy or ambiguous records are deliberately left unreconciled.
    private func reconcilePersistedSemanticResults(projectID: String,
                                                   provider: SemanticProviderConfiguration,
                                                   targetTerms: [String],
                                                   functionsBySignalID: [String: GhidraFunction],
                                                   limit: Int) throws -> [Evidence] {
        guard semanticRequestTask == nil,
              let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let savedState = projects[initialIndex].orchestrationState else { return [] }
        var orchestrator = try ResearchOrchestrator(restoring: savedState)
        let pending = orchestrator.state.actions.filter {
            $0.skill == .aiSemanticAnalysis
                && ($0.status == .queued || $0.status == .running || $0.status == .blocked)
        }.prefix(limit)
        var reconciled: [Evidence] = []
        for action in pending {
            guard let function = functionsBySignalID[action.evidenceID],
                  let storedRequestHash = action.requestSHA256,
                  let index = projects.firstIndex(where: { $0.id == projectID }),
                  let request = try? makeSemanticAnalysisRequest(projectID: projectID, function: function,
                      targetTerms: targetTerms, provider: provider, remoteDataAuthorized: false),
                  let identity = try? SemanticAnalysisSkill.requestIdentity(for: request),
                  identity.requestSHA256 == storedRequestHash else { continue }

            let expectedSource = "\(provider.model) · prompt SHA-256 \(identity.promptSHA256) · request SHA-256 \(identity.requestSHA256)"
            let matches = projects[index].evidence.filter { evidence in
                guard evidence.kind == .inferred, evidence.source == expectedSource,
                      let provenance = evidence.provenance else { return false }
                return provenance.projectID == projectID
                    && provenance.binarySHA256 == request.binarySHA256
                    && provenance.imageUUID == request.imageUUID
                    && provenance.architecture == request.architecture
                    && provenance.analysisSliceSHA256 == request.analysisSliceSHA256
                    && provenance.tool == provider.endpoint.host
                    && provenance.imageRelativeOffset == function.imageRelativeOffset
                    && provenance.toolVersion?.isEmpty == false
            }
            let evidence: Evidence
            let recoveredResult: SemanticAnalysisResult?
            if matches.count == 1, let existing = matches.first {
                evidence = existing
                recoveredResult = try? loadPersistedSemanticResponse(request: request)
            } else if matches.isEmpty,
                      let result = try loadPersistedSemanticResponse(request: request) {
                evidence = result.evidence
                recoveredResult = result
                _ = try manageEvidence(projectID: projectID, additions: [evidence])
            } else {
                continue
            }
            guard orchestrator.reconcilePersistedSemanticResult(evidenceID: action.evidenceID,
                      requestSHA256: storedRequestHash, summary: evidence.title) else { continue }
            orchestrator.settleSemanticUsage(actionID: action.id, requestSHA256: storedRequestHash,
                usage: evidence.provenance?.modelTokenUsage)

            guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { continue }
            let priorState = projects[latest].orchestrationState
            let priorEvidence = projects[latest].evidence
            markSemanticFailureRecovered(actionID: action.id, inference: evidence, projectID: projectID)
            projects[latest].orchestrationState = orchestrator.state
            persist(&projects[latest])
            do {
                try requirePersistence(projectID)
            } catch {
                if let rollbackIndex = projects.firstIndex(where: { $0.id == projectID }) {
                    projects[rollbackIndex].orchestrationState = priorState
                    projects[rollbackIndex].evidence = priorEvidence
                }
                throw error
            }
            reconcileAIReviewProposalsIfNeeded(from: recoveredResult, evidence: evidence, request: request)
            removePersistedSemanticResponse(request: request)
            reconciled.append(evidence)
        }
        return reconciled
    }

    /// Routes real recovered functions through the persisted AI Skill queue. The caller supplies a
    /// provider explicitly; remote code/evidence transmission remains gated per invocation.
    func configureSemanticTokenBudget(projectID: String, maximumTokens: Int?) throws {
        guard activeSemanticDispatchProjectID == nil else {
            throw NSError(domain: "unbin.Orchestrator", code: 4,
                userInfo: [NSLocalizedDescriptionKey: "语义批次运行中时不能修改模型预算。"])
        }
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else {
            throw NSError(domain: "unbin.Orchestrator", code: 2,
                userInfo: [NSLocalizedDescriptionKey: "找不到要设置预算的研究项目。"])
        }
        let snapshot = projects[index]
        var orchestrator = try ResearchOrchestrator(restoring: snapshot.orchestrationState
            ?? ResearchOrchestrator().state)
        if let saved = snapshot.orchestrationState {
            let ledgerActionIDs = Set(saved.modelTokenBudget?.entries.map(\.actionID) ?? [])
            for action in saved.actions where action.skill == .aiSemanticAnalysis
                && action.status == .completed && !ledgerActionIDs.contains(action.id) {
                guard let requestSHA256 = action.requestSHA256,
                      let evidence = snapshot.evidence.first(where: {
                          $0.kind == .inferred && $0.source.contains("request SHA-256 \(requestSHA256)")
                      }) else { continue }
                orchestrator.settleSemanticUsage(actionID: action.id, requestSHA256: requestSHA256,
                    usage: evidence.provenance?.modelTokenUsage)
            }
        }
        try orchestrator.configureSemanticTokenBudget(maximumTokens: maximumTokens)
        projects[index].orchestrationState = orchestrator.state
        persist(&projects[index])
        do {
            try requirePersistence(projectID)
        } catch {
            if let rollbackIndex = projects.firstIndex(where: { $0.id == projectID }) {
                projects[rollbackIndex] = snapshot
            }
            throw error
        }
    }

    @discardableResult
    func dispatchSemanticAnalysis(projectID: String, provider: SemanticProviderConfiguration,
                                  targetTerms: [String] = [], remoteDataAuthorized: Bool = false,
                                  maximumActions: Int = 1, functionOffsets: Set<String>? = nil,
                                  maximumSemanticTokens: Int? = nil,
                                  applySemanticTokenBudget: Bool = false,
                                  session: URLSession? = nil,
                                  credentialLookup: SemanticAnalysisSkill.CredentialLookup? = nil,
                                  onProgress: (@MainActor (Evidence, Int) -> Void)? = nil) async throws -> [Evidence] {
        guard (1...12).contains(maximumActions) else {
            throw NSError(domain: "unbin.Orchestrator", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "本次语义分析操作数必须在 1…12 之间。"])
        }
        guard activeSemanticDispatchProjectID == nil else {
            throw NSError(domain: "unbin.Orchestrator", code: 4,
                          userInfo: [NSLocalizedDescriptionKey: "当前已有一个语义分析批次运行；请等待或先停止它。"])
        }
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[initialIndex].facts else {
            throw NSError(domain: "unbin.Orchestrator", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "研究项目尚未完成文件识别。"])
        }
        if let reason = GhidraQualityAssessment.encryptedImageBlockReason(facts) {
            throw NSError(domain: "unbin.Orchestrator", code: 5,
                          userInfo: [NSLocalizedDescriptionKey: reason])
        }
        let source = URL(fileURLWithPath: projects[initialIndex].sourcePath)
        let analysisURL = source.deletingLastPathComponent().appendingPathComponent("Analysis/Ghidra/functions.json")
        guard let data = try? Data(contentsOf: analysisURL),
              let analysis = try? JSONDecoder().decode(GhidraResult.self, from: data),
              !analysis.sha256.isEmpty else {
            throw NSError(domain: "unbin.Orchestrator", code: 3,
                          userInfo: [NSLocalizedDescriptionKey: "当前项目没有可路由的 Ghidra 函数结果。"])
        }
        // Keep a bounded queue of prioritized functions beyond the current 12-request batch so a
        // later user-authorized batch can resume at the next queued function instead of repeating
        // or losing candidates after the first page.
        let rankingLimit = functionOffsets == nil ? 64 : nil
        let candidates = FunctionPrioritizer.rankAnalyzable(analysis.functions, targetTerms: targetTerms,
            limit: rankingLimit).map(\.function).filter {
                functionOffsets == nil || functionOffsets?.contains($0.imageRelativeOffset) == true
            }
        guard !candidates.isEmpty else { return [] }
        activeSemanticDispatchProjectID = projectID
        semanticBatchCancellationRequested = false
        defer {
            activeSemanticDispatchProjectID = nil
            semanticBatchCancellationRequested = false
        }
        let functionsBySignalID = Dictionary(candidates.map { function in
            ("semantic-\(analysis.sha256)-\(function.imageRelativeOffset)", function)
        }, uniquingKeysWith: { first, _ in first })
        let signals = candidates.map { function in
            ResearchSignal(id: "semantic-\(analysis.sha256)-\(function.imageRelativeOffset)",
                kind: .functionsNeedSemantics, evidenceKind: .derived,
                detail: "Ghidra 已恢复 \(function.name) @ \(function.imageRelativeOffset)，请求 AI 生成可追溯的用途推测。")
        }
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        let skillAvailable = registry.manifest(for: ResearchSkillID.aiSemanticAnalysis.manifestID) != nil
        guard let routeIndex = projects.firstIndex(where: { $0.id == projectID }) else { return [] }
        var orchestrator = try ResearchOrchestrator(restoring: projects[routeIndex].orchestrationState
            ?? ResearchOrchestrator().state)
        var tokenBudgetWasRelaxed = false
        if applySemanticTokenBudget {
            let previousLimit = orchestrator.state.modelTokenBudget?.maximumTokens
            if let maximumSemanticTokens {
                tokenBudgetWasRelaxed = previousLimit.map { maximumSemanticTokens > $0 } ?? false
            } else {
                tokenBudgetWasRelaxed = previousLimit != nil
            }
            try orchestrator.configureSemanticTokenBudget(maximumTokens: maximumSemanticTokens)
        }
        orchestrator.route(signals)
        if tokenBudgetWasRelaxed {
            orchestrator.retrySemanticActionsRejectedByTokenBudget()
        }
        if functionOffsets != nil {
            for signal in signals {
                orchestrator.retryBlockedAction(evidenceID: signal.id, skill: .aiSemanticAnalysis)
            }
        }
        projects[routeIndex].orchestrationState = orchestrator.state
        persist(&projects[routeIndex])
        try requirePersistence(projectID)

        var results: [Evidence] = []
        results.append(contentsOf: try reconcilePersistedSemanticResults(projectID: projectID,
            provider: provider, targetTerms: targetTerms, functionsBySignalID: functionsBySignalID,
            limit: maximumActions))
        for (index, evidence) in results.enumerated() { onProgress?(evidence, index + 1) }
        semanticDispatchLoop: for _ in 0..<max(0, maximumActions - results.count) {
            if semanticBatchCancellationRequested {
                try persistSemanticBatchStopped(projectID: projectID)
                throw CancellationError()
            }
            if pauseRequested || cancelRequested { return results }
            guard let index = projects.firstIndex(where: { $0.id == projectID }),
                  var current = try? ResearchOrchestrator(restoring: projects[index].orchestrationState
                    ?? orchestrator.state) else { break }
            let action = current.nextAction(availableSkills: skillAvailable ? [.aiSemanticAnalysis] : [],
                remoteDataAuthorized: remoteDataAuthorized,
                localModelAvailable: SemanticAnalysisSkill.isLoopbackEndpoint(provider.endpoint),
                skillFilter: [.aiSemanticAnalysis], evidenceFilter: Set(functionsBySignalID.keys),
                availableSkillRoutes: registry.availableResearchSkillRoutes)
            projects[index].orchestrationState = current.state
            persist(&projects[index])
            try requirePersistence(projectID)
            guard let action else { break }
            guard let function = functionsBySignalID[action.evidenceID] else {
                try current.finishCurrentAction(.failed(summary: "找不到与 AI 调度信号对应的 Ghidra 函数。"))
                projects[index].orchestrationState = current.state
                persist(&projects[index])
                continue
            }

            var attemptedRequestSHA256: String?
            do {
                let request = try makeSemanticAnalysisRequest(projectID: projectID, function: function,
                    targetTerms: targetTerms, provider: provider, remoteDataAuthorized: remoteDataAuthorized)
                let identity = try SemanticAnalysisSkill.requestIdentity(for: request)
                attemptedRequestSHA256 = identity.requestSHA256
                guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                      var bound = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                        ?? current.state) else { break }
                try bound.bindRequestSHA256(identity.requestSHA256, to: action.id)
                let estimate = try SemanticAnalysisSkill.tokenReservationEstimate(for: request)
                let maySend = bound.reserveSemanticUsage(actionID: action.id,
                    requestSHA256: identity.requestSHA256, estimate: estimate)
                if !maySend,
                   bound.state.actions.contains(where: { $0.id == action.id && $0.status == .running }) {
                    bound.rejectCurrentActionForSemanticBudget(
                        "模型 token 预算无法安全预留；本次请求未发送。", stopReason: .modelUsageUnavailable)
                }
                projects[latest].orchestrationState = bound.state
                persist(&projects[latest])
                try requirePersistence(projectID)
                guard maySend else { break semanticDispatchLoop }

                let requestTask = Task { try await executeSemanticAnalysis(request, session: session,
                    credentialLookup: credentialLookup) }
                semanticRequestTask = requestTask
                defer { semanticRequestTask = nil }
                let evidence = try await requestTask.value
                guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                      var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                        ?? current.state) else { break }
                completed.settleSemanticUsage(actionID: action.id,
                    requestSHA256: identity.requestSHA256,
                    usage: evidence.provenance?.modelTokenUsage)
                try completed.finishCurrentAction(.inferred(summary: evidence.title))
                let priorOrchestrationState = projects[latest].orchestrationState
                let priorEvidence = projects[latest].evidence
                markSemanticFailureRecovered(actionID: action.id, inference: evidence, projectID: projectID)
                projects[latest].orchestrationState = completed.state
                persist(&projects[latest])
                do {
                    try requirePersistence(projectID)
                } catch {
                    if let rollbackIndex = projects.firstIndex(where: { $0.id == projectID }) {
                        projects[rollbackIndex].orchestrationState = priorOrchestrationState
                        projects[rollbackIndex].evidence = priorEvidence
                    }
                    throw error
                }
                results.append(evidence)
                onProgress?(evidence, results.count)
                if semanticBatchCancellationRequested {
                    try persistSemanticBatchStopped(projectID: projectID)
                    throw CancellationError()
                }
                if pauseRequested || cancelRequested { return results }
            } catch is CancellationError {
                guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                      var interrupted = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                        ?? current.state) else { throw CancellationError() }
                if semanticBatchCancellationRequested && !pauseRequested && !cancelRequested {
                    interrupted.recoverInterruptedActions()
                    let durableSnapshot = projects[latest]
                    projects[latest].orchestrationState = interrupted.state
                    projects[latest].stageDetail = "AI 语义分析已停止；已保存的推断保留，未完成函数仍在队列中。"
                    persist(&projects[latest])
                    do {
                        try requirePersistence(projectID)
                    } catch {
                        if let rollbackIndex = projects.firstIndex(where: { $0.id == projectID }) {
                            projects[rollbackIndex] = durableSnapshot
                        }
                        throw error
                    }
                    semanticBatchCancellationRequested = false
                } else if semanticPauseCancellationRequested && !cancelRequested {
                    interrupted.recoverInterruptedActions()
                    projects[latest].orchestrationState = interrupted.state
                    projects[latest].state = pauseRequested ? .paused : .running
                    projects[latest].stageDetail = pauseRequested
                        ? "AI 请求已停止；恢复时会重新排队该函数，不保留未验证的部分响应。"
                        : "AI 请求已停止；正在从队列恢复尚未完成的函数分析。"
                    persist(&projects[latest])
                    try requirePersistence(projectID)
                } else if cancelRequested {
                    try interrupted.finishCurrentAction(.failed(summary: "用户取消了 AI 语义请求。"))
                    projects[latest].orchestrationState = interrupted.state
                    setCancelled(projectID)
                }
                throw CancellationError()
            } catch {
                guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                      var failed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                        ?? current.state) else { break }
                guard failed.state.actions.contains(where: { $0.id == action.id && $0.status == .running }) else {
                    throw error
                }
                if let attemptedRequestSHA256 {
                    failed.settleSemanticUsage(actionID: action.id,
                        requestSHA256: attemptedRequestSHA256, usage: nil)
                }
                let previousEvidence = projects[latest].evidence
                let previousOrchestrationState = projects[latest].orchestrationState
                let previousUpdatedAt = projects[latest].updatedAt
                try failed.finishCurrentAction(.failed(summary: error.localizedDescription))
                projects[latest].orchestrationState = failed.state
                let failure = Evidence(id: "\(action.id)-failure", kind: .unresolved,
                    title: "AI 语义 Skill 未完成", detail: error.localizedDescription,
                    source: "SkillExecutor / ai-semantic-analysis",
                    provenance: EvidenceProvenance(projectID: projectID, binarySHA256: analysis.sha256,
                        imageUUID: facts.imageUUID,
                        architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                        tool: "AI Semantic Analysis", toolVersion: provider.model,
                        relatedEvidenceIDs: [action.evidenceID],
                        analysisSliceSHA256: analysis.analysisSliceSHA256))
                if !projects[latest].evidence.contains(where: { $0.id == failure.id }) {
                    projects[latest].evidence.append(failure)
                }
                persist(&projects[latest])
                do {
                    try requirePersistence(projectID)
                } catch {
                    if let currentIndex = projects.firstIndex(where: { $0.id == projectID }) {
                        projects[currentIndex].evidence = previousEvidence
                        projects[currentIndex].orchestrationState = previousOrchestrationState
                        projects[currentIndex].updatedAt = previousUpdatedAt
                    }
                    throw error
                }
            }
        }
        return results
    }

    private func persistSemanticBatchStopped(projectID: String) throws {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return }
        let durableSnapshot = projects[index]
        projects[index].stageDetail = "AI 语义分析已停止；已保存的推断保留，未完成函数仍在队列中。"
        persist(&projects[index])
        do {
            try requirePersistence(projectID)
        } catch {
            if let rollbackIndex = projects.firstIndex(where: { $0.id == projectID }) {
                projects[rollbackIndex] = durableSnapshot
            }
            throw error
        }
        semanticBatchCancellationRequested = false
    }

    func dispatchConfiguredSemanticAnalysis(projectID: String, defaults: UserDefaults = .standard,
                                            session: URLSession? = nil,
                                            credentialLookup: SemanticAnalysisSkill.CredentialLookup? = nil) async throws {
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              projects[index].completedStages.contains("Ghidra 反编译"),
              shouldRunConfiguredSemanticAnalysis(projectID: projectID, defaults: defaults),
              let provider = SemanticProviderPreferences.configuration(defaults: defaults) else { return }
        let isLocal = SemanticAnalysisSkill.isLoopbackEndpoint(provider.endpoint)
        let automaticLocal = defaults.bool(forKey: SemanticProviderPreferences.automaticLocalAnalysisKey)
        guard !isLocal || automaticLocal else { return }

        do {
            let maximumTokens = try SemanticProviderPreferences.maximumProjectTokenBudget(defaults: defaults)
            try await stage(projectID, name: isLocal ? "正在分析优先函数" : "等待远程分析授权",
                detail: isLocal
                    ? "已启用本地模型自动分析。正在对 Ghidra 伪代码生成可追溯的 Inferred 解释；不会上传目标二进制。"
                    : "已根据 Ghidra 结果准备 AI 语义分析任务。远程服务需要在函数浏览器中逐项授权后才会发送伪代码与关联证据。")
            guard !cancelRequested else { setCancelled(projectID); return }
            let lookup = credentialLookup ?? { account in
                SemanticCredentialStore.read(account: account)
            }
            _ = try await dispatchSemanticAnalysis(projectID: projectID, provider: provider,
                remoteDataAuthorized: false, maximumActions: 12,
                maximumSemanticTokens: maximumTokens,
                applySemanticTokenBudget: true,
                session: session, credentialLookup: lookup)
            if cancelRequested { setCancelled(projectID); return }
            if pauseRequested { throw CancellationError() }
        } catch is CancellationError {
            if cancelRequested {
                setCancelled(projectID)
                return
            }
            guard pauseRequested || semanticPauseCancellationRequested else { return }
            semanticPauseCancellationRequested = false
            let pauseDetail = "AI 请求已停止；恢复时会重新排队该函数，不保留未验证的部分响应。"
            if let index = projects.firstIndex(where: { $0.id == projectID }),
               projects[index].state != .paused || projects[index].stageDetail != pauseDetail {
                guard persistPausedState(projectID, detail: pauseDetail) else { return }
            }
            while pauseRequested && !cancelRequested {
                try? await Task.sleep(for: .milliseconds(200))
            }
            if cancelRequested { setCancelled(projectID); return }
            try await dispatchConfiguredSemanticAnalysis(projectID: projectID, defaults: defaults,
                session: session, credentialLookup: credentialLookup)
            return
        } catch {
            guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return }
            if persistenceFailedProjectIDs.contains(projectID) { throw error }
            let previousEvidence = projects[latest].evidence
            projects[latest].evidence.append(Evidence(kind: .unresolved,
                title: "AI 语义调度未完成", detail: error.localizedDescription,
                source: "ResearchCoordinator / ai-semantic-analysis"))
            persist(&projects[latest])
            do {
                try requirePersistence(projectID)
            } catch {
                if let currentIndex = projects.firstIndex(where: { $0.id == projectID }) {
                    projects[currentIndex].evidence = previousEvidence
                }
                throw error
            }
        }
    }
}
