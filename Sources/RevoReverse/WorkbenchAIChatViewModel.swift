import Foundation
import Observation

// MARK: - Right Sidebar Mode & AI Chat Binding (Task 277)

/// Top-level mode switch for the right sidebar of `IDEWorkspaceView`.
enum WorkbenchRightPaneMode: String, CaseIterable, Identifiable, Sendable {
    case inspector = "检查器"
    case aiChat = "AI 对话"

    var id: String { rawValue }
    var title: String {
        switch self {
        case .inspector: UnbinL10n.t("Inspector", "检查器")
        case .aiChat: UnbinL10n.t("AI Chat", "AI 对话")
        }
    }
}

/// Immutable snapshot of the active reverse-engineering context bound to the AI chat.
struct WorkbenchAIChatContextBinding: Equatable, Sendable {
    var projectID: String
    var projectName: String
    var targetID: String
    var targetSHA256: String
    var selectedFunctionID: String?
    var selectedFunctionName: String?
    var selectedFunctionAddress: String?
    var boundEvidenceCount: Int
    var boundEvidenceIDs: [String]

    var shortSHA256: String {
        let trimmed = targetSHA256.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return UnbinL10n.t("N/A", "未计算") }
        return String(trimmed.prefix(12))
    }

    var selectedFunctionSummary: String {
        guard let name = selectedFunctionName, !name.isEmpty else { return UnbinL10n.t("None", "未选中函数") }
        if let addr = selectedFunctionAddress, !addr.isEmpty {
            return "\(name) @ \(addr)"
        }
        return name
    }
}

/// One tool execution activity item rendered in the AI chat panel.
struct WorkbenchAIToolActivityItem: Identifiable, Equatable, Sendable {
    enum Status: String, Equatable, Sendable {
        case running = "执行中"
        case succeeded = "已完成"
        case failed = "失败"
        case approvalRequired = "待批准"

        var title: String {
            switch self {
            case .running: UnbinL10n.t("Running", "执行中")
            case .succeeded: UnbinL10n.t("Done", "已完成")
            case .failed: UnbinL10n.t("Failed", "失败")
            case .approvalRequired: UnbinL10n.t("Approval", "待批准")
            }
        }
    }

    var id: String
    var toolName: String
    var status: Status
    var summary: String
    var evidenceRefs: [String]
    var timestampISO8601: String
}

/// One pending side-effect approval surfaced by fail-closed policy enforcement.
struct WorkbenchAIPendingApproval: Identifiable, Equatable, Sendable {
    var id: String
    var toolName: String
    var sideEffect: AgentToolSideEffectClass
    var targetSHA256: String
    var reason: String
    var requestedAtISO8601: String
}

/// One sanitized chat turn rendered in the AI chat transcript.
struct WorkbenchAIChatMessage: Identifiable, Equatable, Sendable {
    enum Role: String, Equatable, Sendable {
        case user
        case assistant
        case system
    }

    var id: String
    var role: Role
    var text: String
    var evidenceRefs: [String]
    var timestamp: Date
    var provenance: AIExecutionProvenance? = nil
    var isMock: Bool = false
    var isOfflineFallback: Bool = false
}

// MARK: - Evidence Reference Resolver

/// Resolves AI citation strings into `WorkbenchEvidenceJumpAction` targets.
enum WorkbenchAIChatReferenceResolver {
    static func resolve(
        reference: String,
        analysis: GhidraResult?,
        browserData: GhidraBrowserData?
    ) -> WorkbenchEvidenceJumpAction? {
        let trimmed = reference.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if trimmed.lowercased().hasPrefix("file:") {
            let path = String(trimmed.dropFirst(5)).trimmingCharacters(in: .whitespacesAndNewlines)
            return path.isEmpty ? nil : .openProjectFile(suffix: path, searchTerm: nil)
        }

        if trimmed.lowercased().hasPrefix("str:") {
            let term = String(trimmed.dropFirst(4)).trimmingCharacters(in: .whitespacesAndNewlines)
            return term.isEmpty ? nil : .highlightInCode(term: term)
        }

        if trimmed.lowercased().hasPrefix("raw:") {
            let addr = String(trimmed.dropFirst(4)).trimmingCharacters(in: .whitespacesAndNewlines)
            return addr.isEmpty ? nil : .openRawFunctionSource(entryAddress: addr, offset: addr)
        }

        let normalizedAddress: String
        if trimmed.lowercased().hasPrefix("fn:") {
            normalizedAddress = String(trimmed.dropFirst(3)).trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            normalizedAddress = trimmed
        }
        guard !normalizedAddress.isEmpty else { return nil }

        let normHex = SemanticContextBuilder.normalizeHex(normalizedAddress)
        let effectiveAnalysis = browserData?.analysis ?? analysis
        if let effectiveAnalysis,
           let matchedFn = effectiveAnalysis.functions.first(where: {
               SemanticContextBuilder.normalizeHex($0.entryAddress) == normHex
                   || $0.entryAddress.caseInsensitiveCompare(normalizedAddress) == .orderedSame
                   || $0.name.caseInsensitiveCompare(normalizedAddress) == .orderedSame
           })
        {
            return .openRawFunctionSource(entryAddress: matchedFn.entryAddress, offset: matchedFn.entryAddress)
        }

        return .highlightInCode(term: normalizedAddress)
    }
}

// MARK: - Headless-Testable AI Chat Controller

/// Observable controller bridging `IDEWorkspaceView` with `AgentLoopRuntime` and `AgentPermissionGrantStore`.
@Observable
@MainActor
final class WorkbenchAIChatController {
    var context: WorkbenchAIChatContextBinding
    var draftPrompt: String = ""
    var messages: [WorkbenchAIChatMessage] = []
    var planSteps: [String] = []
    var toolActivities: [WorkbenchAIToolActivityItem] = []
    var pendingApprovals: [WorkbenchAIPendingApproval] = []
    var activeModelLabel: String = UnbinL10n.t("Offline (no model)", "未配置模型（离线）")
    var activeProviderID: String = "offline"
    var budget: AIOrchestrationBudget = AIOrchestrationBudget()
    var usage: AIOrchestrationUsage = AIOrchestrationUsage()
    var completedTurns: Int = 0
    var sessionState: AgentSessionState = .created
    var failureReason: String? = nil
    var isRunning: Bool = false
    var lastCheckpointPath: String? = nil
    var provenanceCounts: [String: Int] = [:]
    var hasOfflineFallback: Bool = false

    var canResumeSession: Bool {
        lastCheckpointPath != nil && (sessionState == .paused || sessionState == .cancelled || sessionState == .awaitingApproval)
    }

    var isMockOnly: Bool {
        let mockCount = provenanceCounts[AIExecutionProvenance.testMock.rawValue, default: 0]
        let realCount = provenanceCounts[AIExecutionProvenance.realLocalLoopback.rawValue, default: 0]
            + provenanceCounts[AIExecutionProvenance.realRemoteAPI.rawValue, default: 0]
            + provenanceCounts[AIExecutionProvenance.realExternalCLI.rawValue, default: 0]
        return mockCount > 0 && realCount == 0
    }

    let grantStore: AgentPermissionGrantStore
    private var activeCancellationToken: ProcessCancellationToken?
    private var activeTask: Task<Void, Never>?
    private var activeRunID: UUID?

    init(
        context: WorkbenchAIChatContextBinding,
        grantStore: AgentPermissionGrantStore = AgentPermissionGrantStore()
    ) {
        self.context = context
        self.grantStore = grantStore
    }

    func updateContext(_ newContext: WorkbenchAIChatContextBinding) {
        self.context = newContext
    }

    func syncProviderDisplay(defaults: UserDefaults = .standard) {
        let cfg = WorkbenchAIChatWiring.resolveActiveProviderConfiguration(defaults: defaults)
        let info = WorkbenchAIChatWiring.providerDisplayInfo(for: cfg)
        self.activeProviderID = info.providerID
        self.activeModelLabel = info.modelLabel
    }

    func registerActiveTask(_ task: Task<Void, Never>) {
        activeTask = task
    }

    func configureModelDisplay(providerID: String, modelLabel: String, budget: AIOrchestrationBudget? = nil) {
        self.activeProviderID = providerID
        self.activeModelLabel = modelLabel
        if let budget {
            self.budget = budget
        }
    }

    func cancelActiveRun() {
        activeRunID = nil
        activeCancellationToken?.cancel()
        activeCancellationToken = nil
        activeTask?.cancel()
        activeTask = nil
        if isRunning {
            isRunning = false
            sessionState = .cancelled
            failureReason = UnbinL10n.t("Cancelled.", "已取消。")
        }
    }

    func clearConversation() {
        cancelActiveRun()
        messages = []
        planSteps = []
        toolActivities = []
        pendingApprovals = []
        usage = AIOrchestrationUsage()
        completedTurns = 0
        sessionState = .created
        failureReason = nil
        lastCheckpointPath = nil
        provenanceCounts = [:]
        hasOfflineFallback = false
    }

    /// Approves a pending side-effect request by issuing a target-bound grant in `grantStore`.
    @discardableResult
    func approvePending(
        approvalID: String,
        scope: AgentPermissionScope = .singleAction
    ) -> AgentPermissionGrant? {
        guard let index = pendingApprovals.firstIndex(where: { $0.id == approvalID }) else {
            return nil
        }
        let item = pendingApprovals.remove(at: index)
        let grant = grantStore.issueGrant(
            sideEffectClass: item.sideEffect,
            scope: scope,
            targetSHA256: item.targetSHA256.isEmpty ? context.targetSHA256 : item.targetSHA256,
            ttlSeconds: scope == .singleAction ? 300 : 3600
        )
        messages.append(
            WorkbenchAIChatMessage(
                id: "sys-approve-\(UUID().uuidString.prefix(8))",
                role: .system,
                text: UnbinL10n.t("Approved \(item.toolName) (\(scope.rawValue), \(context.shortSHA256)).",
                                  "已批准 \(item.toolName)（\(scope.rawValue)，\(context.shortSHA256)）。"),
                evidenceRefs: [],
                timestamp: Date()
            )
        )
        return grant
    }

    /// Denies a pending side-effect request without issuing any grant.
    func denyPending(approvalID: String) {
        guard let index = pendingApprovals.firstIndex(where: { $0.id == approvalID }) else {
            return
        }
        let item = pendingApprovals.remove(at: index)
        messages.append(
            WorkbenchAIChatMessage(
                id: "sys-deny-\(UUID().uuidString.prefix(8))",
                role: .system,
                text: UnbinL10n.t("Denied \(item.toolName) (read-only preserved).",
                                  "已拒绝 \(item.toolName)（保持只读）。"),
                evidenceRefs: [],
                timestamp: Date()
            )
        )
        if pendingApprovals.isEmpty && sessionState == .awaitingApproval {
            sessionState = (completedTurns > 0 || lastCheckpointPath != nil) ? .paused : .created
        }
    }

    /// Applies one `AgentRuntimeEventEnvelope` emitted by `AgentLoopRuntime` to live UI state.
    func applyRuntimeEvent(_ event: AgentRuntimeEventEnvelope) {
        let cleanSummary = AgentEventSanitizer.sanitizeSummary(event.actionSummary)
        let eventID = "evt-\(event.sessionID)-\(event.sequenceNumber)-\(event.kind.rawValue)"
        switch event.kind {
        case .planUpdated:
            let steps = cleanSummary
                .split(separator: "\n")
                .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            if !steps.isEmpty {
                planSteps = steps
            }

        case .toolCallStarted:
            let name = event.toolName ?? "tool"
            toolActivities.append(
                WorkbenchAIToolActivityItem(
                    id: eventID,
                    toolName: name,
                    status: .running,
                    summary: cleanSummary,
                    evidenceRefs: event.evidenceRefs,
                    timestampISO8601: event.timestampISO8601
                )
            )

        case .toolCallCompleted:
            let name = event.toolName ?? "tool"
            if let idx = toolActivities.lastIndex(where: { $0.toolName == name && $0.status == .running }) {
                toolActivities[idx].status = .succeeded
                toolActivities[idx].summary = cleanSummary
                if !event.evidenceRefs.isEmpty {
                    toolActivities[idx].evidenceRefs = event.evidenceRefs
                }
            } else {
                toolActivities.append(
                    WorkbenchAIToolActivityItem(
                        id: eventID,
                        toolName: name,
                        status: .succeeded,
                        summary: cleanSummary,
                        evidenceRefs: event.evidenceRefs,
                        timestampISO8601: event.timestampISO8601
                    )
                )
            }

        case .toolCallFailed:
            let name = event.toolName ?? "tool"
            if let idx = toolActivities.lastIndex(where: { $0.toolName == name && $0.status == .running }) {
                toolActivities[idx].status = .failed
                toolActivities[idx].summary = cleanSummary
            } else {
                toolActivities.append(
                    WorkbenchAIToolActivityItem(
                        id: eventID,
                        toolName: name,
                        status: .failed,
                        summary: cleanSummary,
                        evidenceRefs: event.evidenceRefs,
                        timestampISO8601: event.timestampISO8601
                    )
                )
            }

        case .approvalRequested:
            let name = event.toolName ?? "action"
            let sideEffect = AgentToolCatalog.canonicalDescriptors.first(where: { $0.name == name })?.sideEffectClass ?? .workspaceWrite
            let targetSHA = (event.targetSHA256?.isEmpty == false) ? (event.targetSHA256 ?? context.targetSHA256) : context.targetSHA256
            if !pendingApprovals.contains(where: { $0.toolName == name }) {
                pendingApprovals.append(
                    WorkbenchAIPendingApproval(
                        id: eventID,
                        toolName: name,
                        sideEffect: sideEffect,
                        targetSHA256: targetSHA,
                        reason: cleanSummary,
                        requestedAtISO8601: event.timestampISO8601
                    )
                )
            }
            sessionState = .awaitingApproval
            toolActivities.append(
                WorkbenchAIToolActivityItem(
                    id: eventID,
                    toolName: name,
                    status: .approvalRequired,
                    summary: cleanSummary,
                    evidenceRefs: event.evidenceRefs,
                    timestampISO8601: event.timestampISO8601
                )
            )

        case .approvalResolved:
            if let name = event.toolName {
                pendingApprovals.removeAll { $0.toolName == name }
            } else {
                pendingApprovals.removeAll()
            }
            if sessionState == .awaitingApproval {
                sessionState = .running
            }

        case .sessionFailed:
            sessionState = .failed
            failureReason = cleanSummary

        case .budgetExhausted:
            sessionState = .budgetExhausted
            failureReason = cleanSummary

        case .sessionCancelled:
            sessionState = .cancelled
            failureReason = cleanSummary

        case .sessionCompleted:
            sessionState = .completed

        default:
            break
        }
    }

    /// Restores a persisted checkpoint read-only (never triggers model execution).
    @discardableResult
    func restoreCheckpointIfAvailable(
        from checkpointURL: URL,
        expectedProjectID: String,
        expectedTargetSHA256: String
    ) -> Bool {
        guard !isRunning,
              FileManager.default.fileExists(atPath: checkpointURL.path),
              let session = try? AgentSessionPersistenceStore.load(from: checkpointURL),
              AgentCLI.verifyCheckpointIntegrity(session),
              session.record.binding.projectID == expectedProjectID else {
            return false
        }
        let persistedSHA = session.record.binding.targetSHA256
        if !expectedTargetSHA256.isEmpty && !persistedSHA.isEmpty && persistedSHA != expectedTargetSHA256 {
            return false
        }
        applyRestoredSession(session, checkpointPath: checkpointURL.path, expectedTargetSHA256: expectedTargetSHA256)
        return true
    }

    private func applyRestoredSession(
        _ session: AgentPersistedSession,
        checkpointPath: String,
        expectedTargetSHA256: String
    ) {
        lastCheckpointPath = checkpointPath
        budget = session.record.budget
        usage = session.record.usage
        completedTurns = session.completedTurns
        provenanceCounts = session.provenanceCounts
        planSteps = session.planSteps
        hasOfflineFallback = Self.detectOfflineFallback(in: session)
        failureReason = session.failureReason.flatMap { $0.isEmpty ? nil : AgentEventSanitizer.sanitizeSummary($0) }
        let effectiveSHA = expectedTargetSHA256.isEmpty ? session.record.binding.targetSHA256 : expectedTargetSHA256
        grantStore.restoreProjectScopedGrants(session.record.activeGrants, targetSHA256: effectiveSHA)

        messages = session.transcript.enumerated().compactMap { idx, entry in
            switch entry.role {
            case "user":
                return WorkbenchAIChatMessage(
                    id: "restored-user-\(entry.turnIndex)-\(idx)",
                    role: .user,
                    text: Self.extractUserRequestText(from: entry.content),
                    evidenceRefs: entry.evidenceRefs,
                    timestamp: Date()
                )
            case "assistant":
                let lastProv = session.events.last(where: { $0.provenance != nil })?.provenance
                return WorkbenchAIChatMessage(
                    id: "restored-assistant-\(entry.turnIndex)-\(idx)",
                    role: .assistant,
                    text: AgentEventSanitizer.sanitizeSummary(entry.content),
                    evidenceRefs: entry.evidenceRefs,
                    timestamp: Date(),
                    provenance: lastProv,
                    isMock: isMockOnly,
                    isOfflineFallback: hasOfflineFallback
                )
            case "system_compaction":
                return WorkbenchAIChatMessage(
                    id: "restored-sys-\(entry.turnIndex)-\(idx)",
                    role: .system,
                    text: AgentEventSanitizer.sanitizeSummary(entry.content),
                    evidenceRefs: entry.evidenceRefs,
                    timestamp: Date()
                )
            default:
                return nil
            }
        }
        toolActivities = []
        pendingApprovals = []
        for event in session.events where [
            .toolCallStarted, .toolCallCompleted, .toolCallFailed, .approvalRequested, .approvalResolved
        ].contains(event.kind) {
            applyRuntimeEvent(event)
        }
        if session.record.state != .awaitingApproval {
            pendingApprovals.removeAll()
        } else if pendingApprovals.isEmpty, let pending = session.pendingApprovalAction {
            let sideEffect = AgentToolCatalog.descriptor(named: pending.toolName)?.sideEffectClass ?? .workspaceWrite
            pendingApprovals.append(WorkbenchAIPendingApproval(
                id: "restored-approval-\(pending.toolName)",
                toolName: pending.toolName,
                sideEffect: sideEffect,
                targetSHA256: effectiveSHA,
                reason: UnbinL10n.t("Approval required for \(pending.toolName).", "需要批准执行 \(pending.toolName)。"),
                requestedAtISO8601: session.record.updatedAtISO8601
            ))
        }
        sessionState = session.record.state == .running ? .paused : session.record.state
        isRunning = false
    }

    /// Runs one user prompt through `AgentLoopRuntime` bound to the current project/target/function context.
    func sendPrompt(
        _ rawPrompt: String? = nil,
        runtime: AgentLoopRuntime,
        actionContext: ProjectAgentActionContext,
        role: AIOrchestrationTaskRole = .deepAnalysis,
        checkpointURL: URL? = nil
    ) async {
        guard !isRunning else { return }
        let prompt = (rawPrompt ?? draftPrompt).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !prompt.isEmpty else { return }
        if rawPrompt == nil {
            draftPrompt = ""
        }

        let sanitizedUserText = AgentEventSanitizer.sanitizeSummary(prompt)
        messages.append(
            WorkbenchAIChatMessage(
                id: "user-\(UUID().uuidString.prefix(8))",
                role: .user,
                text: sanitizedUserText,
                evidenceRefs: [],
                timestamp: Date()
            )
        )

        isRunning = true
        failureReason = nil
        hasOfflineFallback = false
        sessionState = .running
        let token = ProcessCancellationToken()
        activeCancellationToken = token
        let runID = UUID()
        activeRunID = runID

        let contextualGoal = """
        [Bound Context]
        project_id=\(context.projectID)
        target_id=\(context.targetID)
        target_sha256=\(context.targetSHA256)
        selected_function=\(context.selectedFunctionSummary)
        bound_evidence_count=\(context.boundEvidenceCount)
        [User Request]
        \(sanitizedUserText)
        """

        let runtimeBox = UncheckedChatTransferBox(runtime)
        let contextBox = UncheckedChatTransferBox(actionContext)
        let grantStoreBox = UncheckedChatTransferBox(grantStore)
        let sessionID = actionContext.sessionID
        let eventForwarder: @Sendable (AgentRuntimeEventEnvelope) -> Void = { [weak self] event in
            Task { @MainActor in
                guard let self, self.activeRunID == runID else { return }
                self.applyRuntimeEvent(event)
            }
        }

        do {
            let outcome = try await Self.runLoopOffMainActor(
                runtimeBox: runtimeBox,
                sessionID: sessionID,
                goalPrompt: contextualGoal,
                role: role,
                contextBox: contextBox,
                grantStoreBox: grantStoreBox,
                checkpointURL: checkpointURL,
                cancellationToken: token,
                onEvent: eventForwarder
            )
            guard activeRunID == runID else { return }
            applyRunOutcome(outcome)
        } catch {
            guard activeRunID == runID else { return }
            applyRunFailure(error)
        }
    }

    /// Resumes an interrupted or approval-paused checkpointed session off the main actor.
    func resumeCheckpoint(
        runtime: AgentLoopRuntime,
        actionContext: ProjectAgentActionContext,
        checkpointURL: URL,
        additionalUserInput: String? = nil
    ) async {
        guard !isRunning else { return }
        let trimmedExtra = additionalUserInput?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !trimmedExtra.isEmpty {
            messages.append(
                WorkbenchAIChatMessage(
                    id: "user-\(UUID().uuidString.prefix(8))",
                    role: .user,
                    text: AgentEventSanitizer.sanitizeSummary(trimmedExtra),
                    evidenceRefs: [],
                    timestamp: Date()
                )
            )
        }

        isRunning = true
        failureReason = nil
        hasOfflineFallback = false
        sessionState = .running
        let token = ProcessCancellationToken()
        activeCancellationToken = token
        let runID = UUID()
        activeRunID = runID

        let runtimeBox = UncheckedChatTransferBox(runtime)
        let contextBox = UncheckedChatTransferBox(actionContext)
        let grantStoreBox = UncheckedChatTransferBox(grantStore)
        let eventForwarder: @Sendable (AgentRuntimeEventEnvelope) -> Void = { [weak self] event in
            Task { @MainActor in
                guard let self, self.activeRunID == runID else { return }
                self.applyRuntimeEvent(event)
            }
        }

        do {
            let outcome = try await Self.resumeLoopOffMainActor(
                runtimeBox: runtimeBox,
                checkpointURL: checkpointURL,
                additionalUserInput: trimmedExtra.isEmpty ? nil : trimmedExtra,
                contextBox: contextBox,
                grantStoreBox: grantStoreBox,
                cancellationToken: token,
                onEvent: eventForwarder
            )
            guard activeRunID == runID else { return }
            applyRunOutcome(outcome)
        } catch {
            guard activeRunID == runID else { return }
            applyRunFailure(error)
        }
    }

    private func applyRunOutcome(_ outcome: AgentLoopRunOutcome) {
        isRunning = false
        activeRunID = nil
        activeTask = nil
        activeCancellationToken = nil
        lastCheckpointPath = outcome.checkpointPath
        budget = outcome.session.record.budget
        usage = outcome.session.record.usage
        completedTurns = outcome.session.completedTurns
        sessionState = outcome.session.record.state
        provenanceCounts = outcome.session.provenanceCounts
        if sessionState != .awaitingApproval {
            pendingApprovals.removeAll()
        } else if pendingApprovals.isEmpty, let pending = outcome.session.pendingApprovalAction {
            let sideEffect = AgentToolCatalog.descriptor(named: pending.toolName)?.sideEffectClass ?? .workspaceWrite
            let effectiveSHA = context.targetSHA256.isEmpty ? outcome.session.record.binding.targetSHA256 : context.targetSHA256
            pendingApprovals.append(WorkbenchAIPendingApproval(
                id: "pending-approval-\(pending.toolName)",
                toolName: pending.toolName,
                sideEffect: sideEffect,
                targetSHA256: effectiveSHA,
                reason: UnbinL10n.t("Approval required for \(pending.toolName).", "需要批准执行 \(pending.toolName)。"),
                requestedAtISO8601: outcome.session.record.updatedAtISO8601
            ))
        }
        hasOfflineFallback = Self.detectOfflineFallback(in: outcome.session)
        if !outcome.session.planSteps.isEmpty {
            planSteps = outcome.session.planSteps
        }
        if let reason = outcome.session.failureReason, !reason.isEmpty {
            failureReason = AgentEventSanitizer.sanitizeSummary(reason)
        }
        if let answer = outcome.session.finalAnswer, !answer.isEmpty {
            let finalRefs = outcome.session.transcript.last?.evidenceRefs ?? []
            let lastProvenance = outcome.session.events.last(where: { $0.provenance != nil })?.provenance
            messages.append(
                WorkbenchAIChatMessage(
                    id: "assistant-\(UUID().uuidString.prefix(8))",
                    role: .assistant,
                    text: AgentEventSanitizer.sanitizeSummary(answer),
                    evidenceRefs: finalRefs,
                    timestamp: Date(),
                    provenance: lastProvenance,
                    isMock: isMockOnly,
                    isOfflineFallback: hasOfflineFallback
                )
            )
        }
    }

    private func applyRunFailure(_ error: Error) {
        isRunning = false
        activeRunID = nil
        activeTask = nil
        activeCancellationToken = nil
        sessionState = .failed
        hasOfflineFallback = true
        failureReason = AgentEventSanitizer.sanitizeSummary(error.localizedDescription)
    }

    private static func detectOfflineFallback(in session: AgentPersistedSession) -> Bool {
        if session.events.contains(where: { $0.kind == .providerFallback }) {
            return true
        }
        guard session.record.state == .failed else { return false }
        let fallbackCodes: Set<String> = [
            "remote_authorization_required", "provider_unavailable", "timeout",
            "missing_credential", "cli_not_installed", "insecure_remote_endpoint",
            "authentication_failed"
        ]
        return session.events.contains { fallbackCodes.contains($0.errorCode ?? "") }
    }

    private static func extractUserRequestText(from content: String) -> String {
        if let range = content.range(of: "[User Request]\n") {
            return AgentEventSanitizer.sanitizeSummary(String(content[range.upperBound...]))
        }
        return AgentEventSanitizer.sanitizeSummary(content)
    }

    private nonisolated static func runLoopOffMainActor(
        runtimeBox: UncheckedChatTransferBox<AgentLoopRuntime>,
        sessionID: String,
        goalPrompt: String,
        role: AIOrchestrationTaskRole,
        contextBox: UncheckedChatTransferBox<ProjectAgentActionContext>,
        grantStoreBox: UncheckedChatTransferBox<AgentPermissionGrantStore>,
        checkpointURL: URL?,
        cancellationToken: ProcessCancellationToken?,
        onEvent: @escaping @Sendable (AgentRuntimeEventEnvelope) -> Void
    ) async throws -> AgentLoopRunOutcome {
        try await runtimeBox.value.run(
            sessionID: sessionID,
            goalPrompt: goalPrompt,
            role: role,
            context: contextBox.value,
            grantStore: grantStoreBox.value,
            checkpointURL: checkpointURL,
            cancellationToken: cancellationToken,
            onEvent: { event in onEvent(event) }
        )
    }

    private nonisolated static func resumeLoopOffMainActor(
        runtimeBox: UncheckedChatTransferBox<AgentLoopRuntime>,
        checkpointURL: URL,
        additionalUserInput: String?,
        contextBox: UncheckedChatTransferBox<ProjectAgentActionContext>,
        grantStoreBox: UncheckedChatTransferBox<AgentPermissionGrantStore>,
        cancellationToken: ProcessCancellationToken?,
        onEvent: @escaping @Sendable (AgentRuntimeEventEnvelope) -> Void
    ) async throws -> AgentLoopRunOutcome {
        try await runtimeBox.value.resume(
            checkpointURL: checkpointURL,
            additionalUserInput: additionalUserInput,
            context: contextBox.value,
            grantStore: grantStoreBox.value,
            cancellationToken: cancellationToken,
            onEvent: { event in onEvent(event) }
        )
    }
}

private final class UncheckedChatTransferBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) {
        self.value = value
    }
}
