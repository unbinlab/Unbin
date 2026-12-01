import CryptoKit
import Foundation

/// Logical task role for dividing reverse-engineering work across specialized or local-first models.
enum AIOrchestrationTaskRole: String, Codable, CaseIterable, Hashable, Sendable {
    case triage = "triage"
    case deepAnalysis = "deep_analysis"
    case codeRecovery = "code_recovery"
    case verificationReview = "verification_review"
}

/// One discrete unit of work in a scheduled AI orchestration plan.
struct AIOrchestrationTaskStep: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var title: String
    var role: AIOrchestrationTaskRole
    var systemPrompt: String
    var userPrompt: String
    var requiredJSONKeys: [String]
    var readOnlyToolCalls: [WorkbenchToolCall]
    var allowRemoteProvider: Bool

    init(
        id: String,
        title: String,
        role: AIOrchestrationTaskRole,
        systemPrompt: String,
        userPrompt: String,
        requiredJSONKeys: [String] = [],
        readOnlyToolCalls: [WorkbenchToolCall] = [],
        allowRemoteProvider: Bool = true
    ) {
        self.id = id
        self.title = title
        self.role = role
        self.systemPrompt = systemPrompt
        self.userPrompt = userPrompt
        self.requiredJSONKeys = requiredJSONKeys
        self.readOnlyToolCalls = readOnlyToolCalls
        self.allowRemoteProvider = allowRemoteProvider
    }
}

/// Configurable routing policy supporting local-first preference, per-role model assignment, and fallback.
struct AIModelRoutingPolicy: Sendable {
    var preferLocalFirst: Bool
    var roleCandidates: [AIOrchestrationTaskRole: [SemanticProviderConfiguration]]
    var defaultCandidates: [SemanticProviderConfiguration]
    var fallbackToDeterministicOffline: Bool

    init(
        preferLocalFirst: Bool = true,
        roleCandidates: [AIOrchestrationTaskRole: [SemanticProviderConfiguration]] = [:],
        defaultCandidates: [SemanticProviderConfiguration] = [],
        fallbackToDeterministicOffline: Bool = true
    ) {
        self.preferLocalFirst = preferLocalFirst
        self.roleCandidates = roleCandidates
        self.defaultCandidates = defaultCandidates
        self.fallbackToDeterministicOffline = fallbackToDeterministicOffline
    }

    /// Returns ordered provider candidates for a role, prioritizing local loopback/CLI when `preferLocalFirst` is true.
    func orderedCandidates(for role: AIOrchestrationTaskRole, allowRemote: Bool) -> [SemanticProviderConfiguration] {
        let base = roleCandidates[role] ?? defaultCandidates
        let filtered = base.filter { config in
            let scope = AIProviderAuthValidator.deploymentScope(for: config)
            return allowRemote || scope != .remoteAPI
        }
        guard preferLocalFirst else { return filtered }
        return filtered.sorted { lhs, rhs in
            Self.priorityRank(AIProviderAuthValidator.deploymentScope(for: lhs))
                < Self.priorityRank(AIProviderAuthValidator.deploymentScope(for: rhs))
        }
    }

    private static func priorityRank(_ scope: AIProviderDeploymentScope) -> Int {
        switch scope {
        case .localLoopback: return 0
        case .localCLI: return 1
        case .remoteAPI: return 2
        }
    }
}

/// Hard resource limits enforced before every model or tool invocation.
struct AIOrchestrationBudget: Codable, Equatable, Sendable {
    var maxTokens: Int?
    var maxWallTimeSeconds: Double?
    var maxEstimatedCostUSD: Double?
    var maxToolCalls: Int
    var maxRemoteCalls: Int?
    var estimatedUSDPer1KTokens: Double

    init(
        maxTokens: Int? = 64_000,
        maxWallTimeSeconds: Double? = 300,
        maxEstimatedCostUSD: Double? = 1.0,
        maxToolCalls: Int = 24,
        maxRemoteCalls: Int? = 8,
        estimatedUSDPer1KTokens: Double = 0.005
    ) {
        self.maxTokens = maxTokens
        self.maxWallTimeSeconds = maxWallTimeSeconds
        self.maxEstimatedCostUSD = maxEstimatedCostUSD
        self.maxToolCalls = maxToolCalls
        self.maxRemoteCalls = maxRemoteCalls
        self.estimatedUSDPer1KTokens = estimatedUSDPer1KTokens
    }
}

/// Cumulative resource usage tracked across a run (and persisted in checkpoints).
struct AIOrchestrationUsage: Codable, Equatable, Sendable {
    var tokensUsed: Int = 0
    var estimatedCostUSD: Double = 0
    var elapsedSeconds: Double = 0
    var toolCallsUsed: Int = 0
    var remoteCallsUsed: Int = 0
}

/// Context presented to the user / gate before each remote or external CLI invocation.
struct AIRemoteCallAuthorizationRequest: Codable, Equatable, Sendable {
    var runID: String
    var stepID: String
    var role: AIOrchestrationTaskRole
    var endpoint: String
    var model: String
    var deploymentScope: AIProviderDeploymentScope
    var estimatedInputTokens: Int
    var payloadSHA256: String
}

/// Explicit per-call authorization decision.
enum AIRemoteCallAuthorizationDecision: Equatable, Sendable {
    case approved(grantID: String)
    case denied(reason: String)
}

/// Structured audit event recorded for every scheduling, authorization, tool, and fallback decision.
enum AIOrchestrationAuditEventKind: String, Codable, Equatable, Sendable {
    case providerSelected = "provider_selected"
    case remoteAuthRequested = "remote_auth_requested"
    case remoteAuthGranted = "remote_auth_granted"
    case remoteAuthDenied = "remote_auth_denied"
    case toolCalled = "tool_called"
    case modelSucceeded = "model_succeeded"
    case modelFailed = "model_failed"
    case fallbackTriggered = "fallback_triggered"
    case deterministicFallback = "deterministic_fallback"
    case budgetExceeded = "budget_exceeded"
    case checkpointSaved = "checkpoint_saved"
    case cancelled = "cancelled"
}

struct AIOrchestrationAuditEntry: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var timestampISO8601: String
    var stepID: String
    var eventKind: AIOrchestrationAuditEventKind
    var providerID: String?
    var deploymentScope: AIProviderDeploymentScope?
    var provenance: AIExecutionProvenance?
    var payloadSHA256: String?
    var detail: String
}

/// Result of one completed (or deterministically fallen-back) task step.
struct AIOrchestrationStepOutcome: Codable, Equatable, Identifiable, Sendable {
    var id: String { stepID }
    var stepID: String
    var role: AIOrchestrationTaskRole
    var status: String
    var providerID: String
    var returnedModel: String
    var deploymentScope: AIProviderDeploymentScope?
    var provenance: AIExecutionProvenance?
    var isDeterministicOfflineFallback: Bool
    var outputText: String
    var validatedJSONText: String?
    var toolTraces: [WorkbenchToolTraceEntry]
    var tokensUsed: Int
    var estimatedCostUSD: Double
}

/// Explicit real-vs-mock provenance summary so test mocks can never be mistaken for live model evidence.
struct AIOrchestrationProvenanceSummary: Codable, Equatable, Sendable {
    var realLocalLoopbackCount: Int
    var realRemoteAPICount: Int
    var realExternalCLICount: Int
    var testMockCount: Int
    var deterministicOfflineFallbackCount: Int

    var containsMockExecution: Bool { testMockCount > 0 }
    var hasAnyRealModelExecution: Bool {
        realLocalLoopbackCount > 0 || realRemoteAPICount > 0 || realExternalCLICount > 0
    }
}

/// Lifecycle state of an orchestration run.
enum AIOrchestrationRunStatus: String, Codable, Equatable, Sendable {
    case running = "running"
    case completed = "completed"
    case completedWithFallbacks = "completed_with_fallbacks"
    case paused = "paused"
    case cancelled = "cancelled"
    case budgetExceeded = "budget_exceeded"
    case failed = "failed"
}

/// Serializable checkpoint enabling pause/resume without duplicating completed steps.
struct AIOrchestrationCheckpoint: Codable, Equatable, Sendable {
    var schemaVersion: Int
    var runID: String
    var targetSHA256: String
    var status: AIOrchestrationRunStatus
    var completedStepIDs: [String]
    var outcomes: [AIOrchestrationStepOutcome]
    var usage: AIOrchestrationUsage
    var auditLog: [AIOrchestrationAuditEntry]
    var updatedAtISO8601: String
}

/// Final result returned by `AIOrchestrationScheduler`.
struct AIOrchestrationRunResult: Codable, Equatable, Sendable {
    var runID: String
    var targetSHA256: String
    var status: AIOrchestrationRunStatus
    var outcomes: [AIOrchestrationStepOutcome]
    var remainingStepIDs: [String]
    var usage: AIOrchestrationUsage
    var provenanceSummary: AIOrchestrationProvenanceSummary
    var auditLog: [AIOrchestrationAuditEntry]
    var checkpointPath: String?
    var failureReason: String?
}

/// Atomic JSON checkpoint persistence helper.
enum AIOrchestrationCheckpointStore {
    static func save(_ checkpoint: AIOrchestrationCheckpoint, to url: URL) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(checkpoint)
        try data.write(to: url, options: .atomic)
    }

    static func load(from url: URL) throws -> AIOrchestrationCheckpoint {
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(AIOrchestrationCheckpoint.self, from: data)
    }
}

/// Unified AI orchestration scheduler with local-first routing, per-role division,
/// hard budget enforcement, per-call remote authorization, checkpoint/resume,
/// cancellation, provider fallback, deterministic offline fallback, auditable read-only tools,
/// and explicit real-vs-mock provenance accounting.
struct AIOrchestrationScheduler: Sendable {
    typealias RemoteAuthorizationHandler = @Sendable (AIRemoteCallAuthorizationRequest) async -> AIRemoteCallAuthorizationDecision
    typealias ToolExecutionContext = (project: StudyProject, ghidraResult: GhidraResult, annotations: [String: WorkbenchAnnotation])

    var registry: AIProviderRegistry
    var credentialLookup: SemanticAnalysisSkill.CredentialLookup
    var remoteAuthorizationHandler: RemoteAuthorizationHandler

    init(
        registry: AIProviderRegistry = .shared,
        credentialLookup: @escaping SemanticAnalysisSkill.CredentialLookup = SemanticCredentialStore.read,
        remoteAuthorizationHandler: @escaping RemoteAuthorizationHandler = { _ in
            .denied(reason: "未配置逐次远端授权回调，默认拒绝远端外发。")
        }
    ) {
        self.registry = registry
        self.credentialLookup = credentialLookup
        self.remoteAuthorizationHandler = remoteAuthorizationHandler
    }

    func execute(
        runID: String = UUID().uuidString,
        targetSHA256: String,
        steps: [AIOrchestrationTaskStep],
        routing: AIModelRoutingPolicy,
        budget: AIOrchestrationBudget = AIOrchestrationBudget(),
        toolContext: ToolExecutionContext? = nil,
        checkpointURL: URL? = nil,
        resumeFrom existingCheckpoint: AIOrchestrationCheckpoint? = nil,
        cancellationToken: ProcessCancellationToken? = nil
    ) async -> AIOrchestrationRunResult {
        let startedAt = Date()
        let activeRunID = existingCheckpoint?.runID ?? runID
        var completedIDs = Set(existingCheckpoint?.completedStepIDs ?? [])
        var outcomes = existingCheckpoint?.outcomes ?? []
        var usage = existingCheckpoint?.usage ?? AIOrchestrationUsage()
        var auditLog = existingCheckpoint?.auditLog ?? []
        var failureReason: String?
        var finalStatus: AIOrchestrationRunStatus = .running

        for step in steps {
            if completedIDs.contains(step.id) {
                continue
            }

            if cancellationToken?.isCancelled == true || Task.isCancelled {
                auditLog.append(makeAudit(
                    stepID: step.id,
                    kind: .cancelled,
                    detail: "收到取消信号，已保存断点并停止后续步骤。"
                ))
                finalStatus = .cancelled
                break
            }

            // Enforce wall-time and token/cost budgets before starting each step.
            let elapsed = usage.elapsedSeconds + Date().timeIntervalSince(startedAt)
            if let maxWall = budget.maxWallTimeSeconds, elapsed > maxWall {
                let msg = "超出总耗时上限（\(String(format: "%.2f", elapsed))s > \(maxWall)s）。"
                auditLog.append(makeAudit(stepID: step.id, kind: .budgetExceeded, detail: msg))
                failureReason = msg
                finalStatus = .budgetExceeded
                break
            }
            if let maxTokens = budget.maxTokens, usage.tokensUsed >= maxTokens {
                let msg = "超出总 token 预算上限（\(usage.tokensUsed) / \(maxTokens)）。"
                auditLog.append(makeAudit(stepID: step.id, kind: .budgetExceeded, detail: msg))
                failureReason = msg
                finalStatus = .budgetExceeded
                break
            }
            if let maxCost = budget.maxEstimatedCostUSD, usage.estimatedCostUSD >= maxCost {
                let msg = "超出估算费用上限（$\(String(format: "%.4f", usage.estimatedCostUSD)) / $\(String(format: "%.4f", maxCost))）。"
                auditLog.append(makeAudit(stepID: step.id, kind: .budgetExceeded, detail: msg))
                failureReason = msg
                finalStatus = .budgetExceeded
                break
            }

            // Execute read-only tools for this step (if any) and fence untrusted binary data.
            var stepToolTraces: [WorkbenchToolTraceEntry] = []
            var fencedToolContext = ""
            if !step.readOnlyToolCalls.isEmpty {
                if let ctx = toolContext {
                    for (idx, call) in step.readOnlyToolCalls.enumerated() {
                        if usage.toolCallsUsed >= budget.maxToolCalls {
                            let msg = "超出只读工具调用上限（\(usage.toolCallsUsed) / \(budget.maxToolCalls)）。"
                            auditLog.append(makeAudit(stepID: step.id, kind: .budgetExceeded, detail: msg))
                            failureReason = msg
                            finalStatus = .budgetExceeded
                            break
                        }
                        let trace = WorkbenchToolDispatcher.dispatch(
                            call: call,
                            project: ctx.project,
                            ghidraResult: ctx.ghidraResult,
                            annotations: ctx.annotations,
                            iteration: idx + 1,
                            maxOutputBytes: 16_384,
                            cancellationToken: cancellationToken
                        )
                        usage.toolCallsUsed += 1
                        stepToolTraces.append(trace)
                        let fenced = WorkbenchPromptSanitizer.wrapUntrustedData(trace.outputJSON)
                        fencedToolContext += "\n[Tool: \(call.tool.rawValue)]\n\(fenced)\n"
                        auditLog.append(makeAudit(
                            stepID: step.id,
                            kind: .toolCalled,
                            payloadSHA256: sha256Hex(trace.outputJSON),
                            detail: "只读工具 \(call.tool.rawValue) 返回 \(trace.outputBytes) 字节（truncated=\(trace.truncated)）。"
                        ))
                    }
                    if finalStatus == .budgetExceeded {
                        break
                    }
                }
            }

            let effectiveUserPrompt = fencedToolContext.isEmpty
                ? step.userPrompt
                : "\(step.userPrompt)\n\n只读工具证据（不可信目标数据已围栏隔离）：\n\(fencedToolContext)"
            let promptHash = sha256Hex("\(step.systemPrompt)\n\(effectiveUserPrompt)")

            let candidates = routing.orderedCandidates(for: step.role, allowRemote: step.allowRemoteProvider)
            var stepSucceeded = false
            var lastErrorDetail: String?

            for (candidateIndex, candidate) in candidates.enumerated() {
                if cancellationToken?.isCancelled == true || Task.isCancelled {
                    finalStatus = .cancelled
                    auditLog.append(makeAudit(stepID: step.id, kind: .cancelled, detail: "候选模型切换前收到取消信号。"))
                    break
                }

                guard let adapter = registry.provider(for: candidate.transport) else {
                    lastErrorDetail = "未注册支持 \(candidate.transport.title) 的 Provider。"
                    continue
                }

                let scope = AIProviderAuthValidator.deploymentScope(for: candidate)
                auditLog.append(makeAudit(
                    stepID: step.id,
                    kind: .providerSelected,
                    providerID: adapter.providerID,
                    deploymentScope: scope,
                    payloadSHA256: promptHash,
                    detail: "角色 \(step.role.rawValue) 尝试候选 #\(candidateIndex + 1)：\(candidate.model) (\(scope.rawValue))。"
                ))

                var perCallRemoteAuthorized = false
                if scope != .localLoopback {
                    if let maxRemote = budget.maxRemoteCalls, usage.remoteCallsUsed >= maxRemote {
                        let msg = "超出远端/外部 CLI 调用次数上限（\(usage.remoteCallsUsed) / \(maxRemote)）。"
                        auditLog.append(makeAudit(
                            stepID: step.id,
                            kind: .budgetExceeded,
                            providerID: adapter.providerID,
                            deploymentScope: scope,
                            detail: msg
                        ))
                        lastErrorDetail = msg
                        continue
                    }

                    let authRequest = AIRemoteCallAuthorizationRequest(
                        runID: activeRunID,
                        stepID: step.id,
                        role: step.role,
                        endpoint: candidate.endpoint.absoluteString,
                        model: candidate.model,
                        deploymentScope: scope,
                        estimatedInputTokens: max(1, effectiveUserPrompt.utf8.count / 4),
                        payloadSHA256: promptHash
                    )
                    auditLog.append(makeAudit(
                        stepID: step.id,
                        kind: .remoteAuthRequested,
                        providerID: adapter.providerID,
                        deploymentScope: scope,
                        payloadSHA256: promptHash,
                        detail: "请求逐次远端授权：\(candidate.endpoint.absoluteString)"
                    ))
                    let decision = await remoteAuthorizationHandler(authRequest)
                    switch decision {
                    case .approved(let grantID):
                        perCallRemoteAuthorized = true
                        auditLog.append(makeAudit(
                            stepID: step.id,
                            kind: .remoteAuthGranted,
                            providerID: adapter.providerID,
                            deploymentScope: scope,
                            payloadSHA256: promptHash,
                            detail: "逐次远端授权已批准（grantID=\(grantID)）。"
                        ))
                    case .denied(let reason):
                        auditLog.append(makeAudit(
                            stepID: step.id,
                            kind: .remoteAuthDenied,
                            providerID: adapter.providerID,
                            deploymentScope: scope,
                            payloadSHA256: promptHash,
                            detail: "逐次远端授权被拒绝：\(reason)"
                        ))
                        lastErrorDetail = "远端授权被拒绝：\(reason)"
                        if candidateIndex + 1 < candidates.count {
                            auditLog.append(makeAudit(
                                stepID: step.id,
                                kind: .fallbackTriggered,
                                providerID: adapter.providerID,
                                deploymentScope: scope,
                                detail: "因远端授权拒绝，尝试下一个候选 Provider。"
                            ))
                        }
                        continue
                    }
                }

                let request = AIUnifiedRequest(
                    configuration: candidate,
                    systemPrompt: step.systemPrompt,
                    userPrompt: effectiveUserPrompt,
                    requiredJSONKeys: step.requiredJSONKeys,
                    temperature: 0.0,
                    cancellationToken: cancellationToken
                )
                let policy = AIProviderAuthPolicy(
                    remoteDataAuthorized: perCallRemoteAuthorized,
                    allowLoopbackWithoutKey: true,
                    credentialLookup: credentialLookup
                )

                do {
                    let response = try await adapter.complete(request, authPolicy: policy)
                    let stepTokens = response.reportedUsage?.totalTokens
                        ?? (response.estimatedInputTokens + response.estimatedOutputTokens)
                    let stepCost = scope == .localLoopback
                        ? 0.0
                        : (Double(stepTokens) / 1000.0) * budget.estimatedUSDPer1KTokens

                    usage.tokensUsed += stepTokens
                    usage.estimatedCostUSD += stepCost
                    if scope != .localLoopback {
                        usage.remoteCallsUsed += 1
                    }

                    let outcome = AIOrchestrationStepOutcome(
                        stepID: step.id,
                        role: step.role,
                        status: "succeeded",
                        providerID: response.providerID,
                        returnedModel: response.returnedModel,
                        deploymentScope: response.deploymentScope,
                        provenance: response.provenance,
                        isDeterministicOfflineFallback: false,
                        outputText: response.rawText,
                        validatedJSONText: response.validatedJSONText,
                        toolTraces: stepToolTraces,
                        tokensUsed: stepTokens,
                        estimatedCostUSD: stepCost
                    )
                    outcomes.append(outcome)
                    completedIDs.insert(step.id)
                    stepSucceeded = true

                    auditLog.append(makeAudit(
                        stepID: step.id,
                        kind: .modelSucceeded,
                        providerID: response.providerID,
                        deploymentScope: response.deploymentScope,
                        provenance: response.provenance,
                        payloadSHA256: promptHash,
                        detail: "模型 \(response.returnedModel) 完成步骤（tokens=\(stepTokens), provenance=\(response.provenance.rawValue)）。"
                    ))
                    break
                } catch AIProviderError.cancelled {
                    finalStatus = .cancelled
                    auditLog.append(makeAudit(
                        stepID: step.id,
                        kind: .cancelled,
                        providerID: adapter.providerID,
                        deploymentScope: scope,
                        detail: "模型调用在执行中被取消。"
                    ))
                    break
                } catch {
                    lastErrorDetail = error.localizedDescription
                    auditLog.append(makeAudit(
                        stepID: step.id,
                        kind: .modelFailed,
                        providerID: adapter.providerID,
                        deploymentScope: scope,
                        detail: "模型调用失败：\(error.localizedDescription)"
                    ))
                    if candidateIndex + 1 < candidates.count {
                        auditLog.append(makeAudit(
                            stepID: step.id,
                            kind: .fallbackTriggered,
                            providerID: adapter.providerID,
                            deploymentScope: scope,
                            detail: "自动回退至下一个候选 Provider。"
                        ))
                    }
                }
            }

            if finalStatus == .cancelled {
                break
            }

            if !stepSucceeded {
                if routing.fallbackToDeterministicOffline {
                    let fallbackSummary = "离线确定性回退：未调用外部模型（原因：\(lastErrorDetail ?? "无可用候选")）。已保留 \(stepToolTraces.count) 条只读工具证据。"
                    let outcome = AIOrchestrationStepOutcome(
                        stepID: step.id,
                        role: step.role,
                        status: "deterministic_offline_fallback",
                        providerID: "unbin.deterministic.offline",
                        returnedModel: "none",
                        deploymentScope: nil,
                        provenance: nil,
                        isDeterministicOfflineFallback: true,
                        outputText: fallbackSummary,
                        validatedJSONText: nil,
                        toolTraces: stepToolTraces,
                        tokensUsed: 0,
                        estimatedCostUSD: 0
                    )
                    outcomes.append(outcome)
                    completedIDs.insert(step.id)
                    auditLog.append(makeAudit(
                        stepID: step.id,
                        kind: .deterministicFallback,
                        detail: fallbackSummary
                    ))
                } else {
                    failureReason = lastErrorDetail ?? "所有候选 Provider 均失败且未启用离线确定性回退。"
                    finalStatus = .failed
                    break
                }
            }

            // Persist checkpoint after each step.
            usage.elapsedSeconds += Date().timeIntervalSince(startedAt)
            if let checkpointURL {
                let cp = AIOrchestrationCheckpoint(
                    schemaVersion: 1,
                    runID: activeRunID,
                    targetSHA256: targetSHA256,
                    status: .running,
                    completedStepIDs: steps.map(\.id).filter { completedIDs.contains($0) },
                    outcomes: outcomes,
                    usage: usage,
                    auditLog: auditLog,
                    updatedAtISO8601: ISO8601DateFormatter().string(from: Date())
                )
                if (try? AIOrchestrationCheckpointStore.save(cp, to: checkpointURL)) != nil {
                    auditLog.append(makeAudit(
                        stepID: step.id,
                        kind: .checkpointSaved,
                        detail: "已持久化断点（completed=\(completedIDs.count)/\(steps.count)）。"
                    ))
                }
            }
        }

        let remainingStepIDs = steps.map(\.id).filter { !completedIDs.contains($0) }
        if finalStatus == .running {
            let hadFallback = outcomes.contains(where: \.isDeterministicOfflineFallback)
            finalStatus = hadFallback ? .completedWithFallbacks : .completed
        }

        if let checkpointURL {
            let finalCP = AIOrchestrationCheckpoint(
                schemaVersion: 1,
                runID: activeRunID,
                targetSHA256: targetSHA256,
                status: finalStatus,
                completedStepIDs: steps.map(\.id).filter { completedIDs.contains($0) },
                outcomes: outcomes,
                usage: usage,
                auditLog: auditLog,
                updatedAtISO8601: ISO8601DateFormatter().string(from: Date())
            )
            try? AIOrchestrationCheckpointStore.save(finalCP, to: checkpointURL)
        }

        let summary = AIOrchestrationProvenanceSummary(
            realLocalLoopbackCount: outcomes.filter { $0.provenance == .realLocalLoopback }.count,
            realRemoteAPICount: outcomes.filter { $0.provenance == .realRemoteAPI }.count,
            realExternalCLICount: outcomes.filter { $0.provenance == .realExternalCLI }.count,
            testMockCount: outcomes.filter { $0.provenance == .testMock }.count,
            deterministicOfflineFallbackCount: outcomes.filter(\.isDeterministicOfflineFallback).count
        )

        return AIOrchestrationRunResult(
            runID: activeRunID,
            targetSHA256: targetSHA256,
            status: finalStatus,
            outcomes: outcomes,
            remainingStepIDs: remainingStepIDs,
            usage: usage,
            provenanceSummary: summary,
            auditLog: auditLog,
            checkpointPath: checkpointURL?.path,
            failureReason: failureReason
        )
    }

    private func makeAudit(
        stepID: String,
        kind: AIOrchestrationAuditEventKind,
        providerID: String? = nil,
        deploymentScope: AIProviderDeploymentScope? = nil,
        provenance: AIExecutionProvenance? = nil,
        payloadSHA256: String? = nil,
        detail: String
    ) -> AIOrchestrationAuditEntry {
        AIOrchestrationAuditEntry(
            id: UUID().uuidString,
            timestampISO8601: ISO8601DateFormatter().string(from: Date()),
            stepID: stepID,
            eventKind: kind,
            providerID: providerID,
            deploymentScope: deploymentScope,
            provenance: provenance,
            payloadSHA256: payloadSHA256,
            detail: detail
        )
    }

    private func sha256Hex(_ text: String) -> String {
        let digest = SHA256.hash(data: Data(text.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
