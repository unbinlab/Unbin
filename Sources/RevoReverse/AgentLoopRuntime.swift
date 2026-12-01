import CryptoKit
import Foundation

// MARK: - Unbin Primary Agent Multi-Turn Loop Runtime (Task 276)

/// Configuration for `AgentLoopRuntime` controlling turns, context compaction, and bounded retries.
struct AgentLoopConfiguration: Codable, Equatable, Sendable {
    var maxTurns: Int
    var maxContextTokens: Int
    var keepRecentTranscriptEntries: Int
    var maxProviderRetries: Int
    var retryBackoffMilliseconds: UInt64
    var retryOnTimeout: Bool = true
    var budget: AIOrchestrationBudget

    init(
        maxTurns: Int = 12,
        maxContextTokens: Int = 16_000,
        keepRecentTranscriptEntries: Int = 4,
        maxProviderRetries: Int = 2,
        retryBackoffMilliseconds: UInt64 = 10,
        retryOnTimeout: Bool = true,
        budget: AIOrchestrationBudget = AIOrchestrationBudget()
    ) {
        self.maxTurns = max(1, maxTurns)
        self.maxContextTokens = max(256, maxContextTokens)
        self.keepRecentTranscriptEntries = max(2, keepRecentTranscriptEntries)
        self.maxProviderRetries = max(0, maxProviderRetries)
        self.retryBackoffMilliseconds = retryBackoffMilliseconds
        self.retryOnTimeout = retryOnTimeout
        self.budget = budget
    }
}

/// One sanitized entry in the Agent's working transcript (never stores raw chain-of-thought).
struct AgentLoopTranscriptEntry: Codable, Equatable, Sendable {
    var turnIndex: Int
    var role: String
    var actionSummary: String
    var toolName: String?
    var content: String
    var evidenceRefs: [String]
    var estimatedTokens: Int
    var isCompactedSummary: Bool

    enum CodingKeys: String, CodingKey {
        case turnIndex = "turn_index"
        case role
        case actionSummary = "action_summary"
        case toolName = "tool_name"
        case content
        case evidenceRefs = "evidence_refs"
        case estimatedTokens = "estimated_tokens"
        case isCompactedSummary = "is_compacted_summary"
    }
}

/// Structured decision parsed from a single model turn.
enum AgentLoopModelDecision: Equatable, Sendable {
    case callTool(action: ProjectAgentAction, actionSummary: String, planSteps: [String]?)
    case finalAnswer(answer: String, actionSummary: String, evidenceRefs: [String])
}

/// Persisted session snapshot enabling full checkpoint/resume across restarts.
struct AgentPersistedSession: Codable, Equatable, Sendable {
    var record: AgentSessionRecord
    var goalPrompt: String
    var inputStateDigest: String
    var planSteps: [String]
    var transcript: [AgentLoopTranscriptEntry]
    var events: [AgentRuntimeEventEnvelope]
    var executedExpensiveFingerprints: [String]
    var completedTurns: Int
    var finalAnswer: String?
    var failureReason: String?
    var provenanceCounts: [String: Int]
    var pendingApprovalAction: ProjectAgentAction? = nil
    var explicitAbstained: Bool? = nil

    enum CodingKeys: String, CodingKey {
        case record
        case goalPrompt = "goal_prompt"
        case inputStateDigest = "input_state_digest"
        case planSteps = "plan_steps"
        case transcript
        case events
        case executedExpensiveFingerprints = "executed_expensive_fingerprints"
        case completedTurns = "completed_turns"
        case finalAnswer = "final_answer"
        case failureReason = "failure_reason"
        case provenanceCounts = "provenance_counts"
        case pendingApprovalAction = "pending_approval_action"
        case explicitAbstained = "explicit_abstained"
    }
}

/// Final outcome returned by `AgentLoopRuntime.run` or `AgentLoopRuntime.resume`.
struct AgentLoopRunOutcome: Codable, Equatable, Sendable {
    var session: AgentPersistedSession
    var checkpointPath: String?
    var explicitAbstained: Bool? = nil
}

// MARK: - Atomic Session Persistence Store

enum AgentSessionPersistenceStore {
    static func save(
        _ session: AgentPersistedSession,
        to url: URL,
        writeData: (Data, URL) throws -> Void = { data, dest in
            try data.write(to: dest, options: .atomic)
        }
    ) throws -> String {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        var copy = session
        copy.record.checkpointDigestSHA256 = nil
        let rawData = try encoder.encode(copy)
        let digest = SHA256.hash(data: rawData).map { String(format: "%02x", $0) }.joined()
        copy.record.checkpointDigestSHA256 = digest
        let finalData = try encoder.encode(copy)
        try writeData(finalData, url)
        return digest
    }

    static func load(from url: URL) throws -> AgentPersistedSession {
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(AgentPersistedSession.self, from: data)
    }
}

// MARK: - Context Budget & Compaction

enum AgentContextWindowManager {
    static func estimateTokens(for text: String) -> Int {
        max(1, (text.utf8.count + 3) / 4)
    }

    static func totalTokens(in transcript: [AgentLoopTranscriptEntry]) -> Int {
        transcript.reduce(0) { $0 + $1.estimatedTokens }
    }

    /// Compacts older transcript entries when estimated tokens exceed `maxContextTokens`.
    /// Preserves the initial user goal (index 0) and the most recent `keepRecent` entries.
    static func compactIfNeeded(
        transcript: inout [AgentLoopTranscriptEntry],
        maxContextTokens: Int,
        keepRecent: Int
    ) -> Bool {
        guard totalTokens(in: transcript) > maxContextTokens,
              transcript.count > keepRecent + 1 else {
            return false
        }
        let first = transcript[0]
        let tailStart = max(1, transcript.count - keepRecent)
        let middle = Array(transcript[1..<tailStart])
        guard !middle.isEmpty else { return false }

        let allRefs = Array(Set(middle.flatMap(\.evidenceRefs))).sorted()
        let summaryLines = middle.map { entry -> String in
            let toolTag = entry.toolName.map { "[\($0)] " } ?? ""
            return "- Turn \(entry.turnIndex) \(toolTag)\(AgentEventSanitizer.sanitizeSummary(entry.actionSummary, maxLength: 140))"
        }
        let compactedContent = "Compacted \(middle.count) earlier turns:\n" + summaryLines.joined(separator: "\n")
        let compactedEntry = AgentLoopTranscriptEntry(
            turnIndex: middle.last?.turnIndex ?? 0,
            role: "system_compaction",
            actionSummary: "Compacted \(middle.count) earlier transcript entries to stay within context budget.",
            toolName: nil,
            content: compactedContent,
            evidenceRefs: allRefs,
            estimatedTokens: estimateTokens(for: compactedContent),
            isCompactedSummary: true
        )
        transcript = [first, compactedEntry] + Array(transcript[tailStart...])
        return true
    }
}

// MARK: - Expensive Action Deduplication

enum AgentExpensiveActionDeduplicator {
    static func fingerprint(
        action: ProjectAgentAction,
        inputStateDigest: String
    ) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let actionJSON = (try? encoder.encode(action)).flatMap { String(data: $0, encoding: .utf8) } ?? action.toolName
        let payload = "\(action.toolName)|\(actionJSON)|\(inputStateDigest)"
        return SHA256.hash(data: Data(payload.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    static func advanceInputStateDigest(current: String, newInput: String) -> String {
        let payload = "\(current)|\(newInput)"
        return SHA256.hash(data: Data(payload.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Multi-Turn Agent Loop Runtime

/// Connects `UnifiedAIProvider` + `AIModelRoutingPolicy` + `ProjectAgentActionExecutor`
/// with streaming events, session persistence, context compaction, checkpoints, cancellation,
/// bounded retries, budget enforcement, and expensive-action deduplication.
final class AgentLoopRuntime {
    typealias ProviderResolver = (SemanticProviderConfiguration) throws -> any UnifiedAIProvider
    typealias RemoteAuthorizer = (AIRemoteCallAuthorizationRequest) -> AIRemoteCallAuthorizationDecision
    typealias EventObserver = (AgentRuntimeEventEnvelope) -> Void

    private let routingPolicy: AIModelRoutingPolicy
    private let configuration: AgentLoopConfiguration
    private let providerResolver: ProviderResolver
    private let remoteAuthorizer: RemoteAuthorizer
    private let authPolicy: AIProviderAuthPolicy

    init(
        routingPolicy: AIModelRoutingPolicy,
        configuration: AgentLoopConfiguration = AgentLoopConfiguration(),
        authPolicy: AIProviderAuthPolicy = AIProviderAuthPolicy(remoteDataAuthorized: false),
        providerResolver: @escaping ProviderResolver = { config in
            guard let provider = AIProviderRegistry.shared.provider(for: config.transport) else {
                throw AIProviderError.unsupportedTransport(config.transport)
            }
            return provider
        },
        remoteAuthorizer: @escaping RemoteAuthorizer = { req in
            .denied(reason: "Remote call to \(req.endpoint) denied by default (fail-closed).")
        }
    ) {
        self.routingPolicy = routingPolicy
        self.configuration = configuration
        self.authPolicy = authPolicy
        self.providerResolver = providerResolver
        self.remoteAuthorizer = remoteAuthorizer
    }

    /// Starts a new Agent session and executes the multi-turn tool loop.
    func run(
        sessionID: String = "agent-\(UUID().uuidString.lowercased())",
        goalPrompt: String,
        role: AIOrchestrationTaskRole = .deepAnalysis,
        context: ProjectAgentActionContext,
        grantStore: AgentPermissionGrantStore = AgentPermissionGrantStore(),
        checkpointURL: URL? = nil,
        cancellationToken: ProcessCancellationToken? = nil,
        onEvent: EventObserver? = nil
    ) async throws -> AgentLoopRunOutcome {
        let sanitizedGoal = AgentEventSanitizer.sanitizeSummary(goalPrompt, maxLength: 2048)
        let initialDigest = SHA256.hash(data: Data("\(context.binding.targetSHA256)|\(sanitizedGoal)".utf8))
            .map { String(format: "%02x", $0) }.joined()

        let record = AgentSessionRecord(
            sessionID: sessionID,
            binding: context.binding,
            state: .running,
            role: role,
            budget: configuration.budget,
            usage: AIOrchestrationUsage(),
            activeGrants: grantStore.allGrants
        )
        let goalEntry = AgentLoopTranscriptEntry(
            turnIndex: 0,
            role: "user",
            actionSummary: "User goal: \(AgentEventSanitizer.sanitizeSummary(sanitizedGoal, maxLength: 200))",
            toolName: nil,
            content: sanitizedGoal,
            evidenceRefs: [],
            estimatedTokens: AgentContextWindowManager.estimateTokens(for: sanitizedGoal),
            isCompactedSummary: false
        )
        var session = AgentPersistedSession(
            record: record,
            goalPrompt: sanitizedGoal,
            inputStateDigest: initialDigest,
            planSteps: [],
            transcript: [goalEntry],
            events: [],
            executedExpensiveFingerprints: [],
            completedTurns: 0,
            finalAnswer: nil,
            failureReason: nil,
            provenanceCounts: [:]
        )

        emit(
            kind: .sessionStarted,
            turnIndex: 0,
            summary: "Started Agent session \(sessionID) for target \(context.binding.targetID).",
            session: &session,
            onEvent: onEvent
        )

        return try await executeLoop(
            session: &session,
            context: context,
            grantStore: grantStore,
            checkpointURL: checkpointURL,
            cancellationToken: cancellationToken,
            onEvent: onEvent
        )
    }

    /// Resumes a persisted Agent session from disk, optionally appending new user input.
    func resume(
        checkpointURL: URL,
        additionalUserInput: String? = nil,
        context: ProjectAgentActionContext,
        grantStore: AgentPermissionGrantStore = AgentPermissionGrantStore(),
        cancellationToken: ProcessCancellationToken? = nil,
        onEvent: EventObserver? = nil
    ) async throws -> AgentLoopRunOutcome {
        var session = try AgentSessionPersistenceStore.load(from: checkpointURL)
        guard session.record.binding.projectID == context.binding.projectID else {
            throw AIProviderError.invalidConfiguration("Checkpoint project_id mismatch.")
        }
        if !context.binding.targetSHA256.isEmpty,
           !session.record.binding.targetSHA256.isEmpty,
           session.record.binding.targetSHA256 != context.binding.targetSHA256 {
            throw AIProviderError.invalidConfiguration("Checkpoint target_sha256 mismatch.")
        }
        grantStore.restoreProjectScopedGrants(session.record.activeGrants, targetSHA256: context.binding.targetSHA256)
        session.record.state = .running
        session.record.updatedAtISO8601 = ISO8601DateFormatter().string(from: Date())

        let trimmedInput = additionalUserInput?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if let pending = session.pendingApprovalAction {
            if trimmedInput.isEmpty {
                if let deniedOutcome = resolvePendingApprovalOnResume(
                    pending, session: &session, context: context, grantStore: grantStore,
                    checkpointURL: checkpointURL, onEvent: onEvent
                ) { return deniedOutcome }
            } else {
                session.pendingApprovalAction = nil
                let denialMsg = "Tool \(pending.toolName) was denied by user (read-only preserved)."
                session.transcript.append(AgentLoopTranscriptEntry(
                    turnIndex: session.completedTurns, role: "tool", actionSummary: denialMsg,
                    toolName: pending.toolName, content: denialMsg, evidenceRefs: [],
                    estimatedTokens: AgentContextWindowManager.estimateTokens(for: denialMsg), isCompactedSummary: false
                ))
            }
        }

        if !trimmedInput.isEmpty {
            let clean = AgentEventSanitizer.sanitizeSummary(trimmedInput, maxLength: 2048)
            session.inputStateDigest = AgentExpensiveActionDeduplicator.advanceInputStateDigest(
                current: session.inputStateDigest, newInput: clean
            )
            session.transcript.append(AgentLoopTranscriptEntry(
                turnIndex: session.completedTurns, role: "user", actionSummary: "New user input appended on resume.",
                toolName: nil, content: clean, evidenceRefs: [],
                estimatedTokens: AgentContextWindowManager.estimateTokens(for: clean), isCompactedSummary: false
            ))
        }

        emit(kind: .sessionResumed, turnIndex: session.completedTurns,
             summary: "Resumed Agent session \(session.record.sessionID) at turn \(session.completedTurns).",
             session: &session, onEvent: onEvent)

        return try await executeLoop(
            session: &session, context: context, grantStore: grantStore,
            checkpointURL: checkpointURL, cancellationToken: cancellationToken, onEvent: onEvent
        )
    }

    private func resolvePendingApprovalOnResume(
        _ pending: ProjectAgentAction,
        session: inout AgentPersistedSession,
        context: ProjectAgentActionContext,
        grantStore: AgentPermissionGrantStore,
        checkpointURL: URL,
        onEvent: EventObserver?
    ) -> AgentLoopRunOutcome? {
        let turnIndex = session.completedTurns + 1
        let executor = ProjectAgentActionExecutor(grantStore: grantStore)
        let result = executor.execute(pending, context: context, turnIndex: turnIndex)
        if result.errorCode == "permission_denied" {
            for var ev in executor.events {
                session.record.lastSequenceNumber += 1
                ev.sequenceNumber = session.record.lastSequenceNumber
                session.events.append(ev)
                onEvent?(ev)
            }
            session.record.state = .awaitingApproval
            session.record.activeGrants = grantStore.allGrants
            if let digest = try? AgentSessionPersistenceStore.save(session, to: checkpointURL) {
                session.record.checkpointDigestSHA256 = digest
            }
            return AgentLoopRunOutcome(session: session, checkpointPath: checkpointURL.path)
        }
        emit(kind: .approvalResolved, turnIndex: turnIndex, summary: "Approved \(pending.toolName).",
             toolName: pending.toolName, evidenceRefs: result.evidenceRefs, session: &session, onEvent: onEvent)
        for var ev in executor.events {
            session.record.lastSequenceNumber += 1
            ev.sequenceNumber = session.record.lastSequenceNumber
            session.events.append(ev)
            onEvent?(ev)
        }
        session.pendingApprovalAction = nil
        recordToolOutcome(action: pending, result: result, turnIndex: turnIndex, session: &session)
        session.completedTurns = turnIndex
        saveCheckpointIfConfigured(
            turnIndex: turnIndex, session: &session, grantStore: grantStore,
            checkpointURL: checkpointURL, onEvent: onEvent
        )
        return nil
    }

    // MARK: - Core Loop

    private enum TurnOutcome {
        case continueLoop
        case finished(AgentLoopRunOutcome)
    }

    private func executeLoop(
        session: inout AgentPersistedSession,
        context: ProjectAgentActionContext,
        grantStore: AgentPermissionGrantStore,
        checkpointURL: URL?,
        cancellationToken: ProcessCancellationToken?,
        onEvent: EventObserver?
    ) async throws -> AgentLoopRunOutcome {
        let executor = ProjectAgentActionExecutor(grantStore: grantStore)
        let loopStart = Date()
        let baseElapsed = session.record.usage.elapsedSeconds

        while session.completedTurns < configuration.maxTurns {
            let turnIndex = session.completedTurns + 1

            if cancellationToken?.isCancelled == true {
                return finalize(
                    state: .cancelled,
                    eventKind: .sessionCancelled,
                    turnIndex: turnIndex,
                    summary: "Agent session cancelled before turn \(turnIndex).",
                    failureReason: "cancelled_by_user",
                    session: &session,
                    grantStore: grantStore,
                    checkpointURL: checkpointURL,
                    onEvent: onEvent
                )
            }

            session.record.usage.elapsedSeconds = baseElapsed + Date().timeIntervalSince(loopStart)
            if let budgetError = checkBudget(usage: session.record.usage) {
                return finalize(
                    state: .budgetExhausted,
                    eventKind: .budgetExhausted,
                    turnIndex: turnIndex,
                    summary: "Budget exhausted before turn \(turnIndex): \(budgetError).",
                    failureReason: budgetError,
                    session: &session,
                    grantStore: grantStore,
                    checkpointURL: checkpointURL,
                    onEvent: onEvent
                )
            }

            if AgentContextWindowManager.compactIfNeeded(
                transcript: &session.transcript,
                maxContextTokens: configuration.maxContextTokens,
                keepRecent: configuration.keepRecentTranscriptEntries
            ) {
                emit(
                    kind: .contextCompacted,
                    turnIndex: turnIndex,
                    summary: "Compacted transcript to \(AgentContextWindowManager.totalTokens(in: session.transcript)) estimated tokens.",
                    session: &session,
                    onEvent: onEvent
                )
            }

            let outcome = try await runSingleTurn(
                turnIndex: turnIndex,
                executor: executor,
                session: &session,
                context: context,
                grantStore: grantStore,
                checkpointURL: checkpointURL,
                cancellationToken: cancellationToken,
                onEvent: onEvent
            )
            if case .finished(let finalOutcome) = outcome {
                return finalOutcome
            }
        }

        return finalize(
            state: .budgetExhausted,
            eventKind: .budgetExhausted,
            turnIndex: session.completedTurns,
            summary: "Reached maximum turn limit (\(configuration.maxTurns)).",
            failureReason: "max_turns_exceeded",
            session: &session,
            grantStore: grantStore,
            checkpointURL: checkpointURL,
            onEvent: onEvent
        )
    }

    private func runSingleTurn(
        turnIndex: Int,
        executor: ProjectAgentActionExecutor,
        session: inout AgentPersistedSession,
        context: ProjectAgentActionContext,
        grantStore: AgentPermissionGrantStore,
        checkpointURL: URL?,
        cancellationToken: ProcessCancellationToken?,
        onEvent: EventObserver?
    ) async throws -> TurnOutcome {
        let ghidraCount = context.ghidraResult?.functions.count
        var response: AIUnifiedResponse?
        var initialStructuredError: Error?
        do {
            let res = try await invokeRoutedProvider(
                turnIndex: turnIndex,
                ghidraFunctionCount: ghidraCount,
                session: &session,
                cancellationToken: cancellationToken,
                onEvent: onEvent
            )
            recordResponseAccounting(res, session: &session)
            response = res
        } catch let err as AIProviderError where err == .cancelled {
            return .finished(finalize(
                state: .cancelled,
                eventKind: .sessionCancelled,
                turnIndex: turnIndex,
                summary: "Agent session cancelled during provider call on turn \(turnIndex).",
                failureReason: "cancelled_by_user",
                session: &session,
                grantStore: grantStore,
                checkpointURL: checkpointURL,
                onEvent: onEvent
            ))
        } catch let err as AIProviderError where err.errorCode == "invalid_structured_output" {
            initialStructuredError = err
        } catch {
            let safeError = AgentEventSanitizer.sanitizeSummary(error.localizedDescription, maxLength: 512)
            let code = (error as? AIProviderError)?.errorCode
            return .finished(finalize(
                state: .failed,
                eventKind: .sessionFailed,
                turnIndex: turnIndex,
                summary: "Provider execution failed on turn \(turnIndex): \(safeError)",
                failureReason: safeError,
                eventErrorCode: code,
                session: &session,
                grantStore: grantStore,
                checkpointURL: checkpointURL,
                onEvent: onEvent
            ))
        }

        let decision: AgentLoopModelDecision
        let explicitAbstained: Bool?
        var finalProvenance: AIExecutionProvenance
        do {
            if let initialStructuredError {
                throw initialStructuredError
            }
            guard let validResponse = response else {
                throw AIProviderError.invalidStructuredOutput("Missing model response.")
            }
            let parsed = try AgentLoopStepParser.parseTurn(validResponse.validatedJSONText ?? validResponse.rawText)
            decision = parsed.decision
            explicitAbstained = parsed.explicitAbstained
            finalProvenance = validResponse.provenance
        } catch let firstParseError {
            do {
                let truncatedDesc = String(firstParseError.localizedDescription.prefix(180))
                let repairPrompt = "Your previous response was not valid JSON matching the required Agent schema (\(truncatedDesc)). Return ONLY one valid JSON object with keys: decision, action_summary, tool_name, arguments, final_answer, abstained, evidence_refs, plan_steps."
                let repairedResponse = try await invokeRoutedProvider(
                    turnIndex: turnIndex,
                    repairPromptSuffix: repairPrompt,
                    ghidraFunctionCount: ghidraCount,
                    session: &session,
                    cancellationToken: cancellationToken,
                    onEvent: onEvent
                )
                recordResponseAccounting(repairedResponse, session: &session)
                let parsed = try AgentLoopStepParser.parseTurn(repairedResponse.validatedJSONText ?? repairedResponse.rawText)
                decision = parsed.decision
                explicitAbstained = parsed.explicitAbstained
                finalProvenance = repairedResponse.provenance
            } catch let err as AIProviderError where err == .cancelled {
                return .finished(finalize(
                    state: .cancelled,
                    eventKind: .sessionCancelled,
                    turnIndex: turnIndex,
                    summary: "Agent session cancelled during JSON repair on turn \(turnIndex).",
                    failureReason: "cancelled_by_user",
                    session: &session,
                    grantStore: grantStore,
                    checkpointURL: checkpointURL,
                    onEvent: onEvent
                ))
            } catch {
                let safeError = AgentEventSanitizer.sanitizeSummary(error.localizedDescription, maxLength: 512)
                return .finished(finalize(
                    state: .failed,
                    eventKind: .sessionFailed,
                    turnIndex: turnIndex,
                    summary: "Invalid structured model output on turn \(turnIndex): \(safeError)",
                    failureReason: safeError,
                    session: &session,
                    grantStore: grantStore,
                    checkpointURL: checkpointURL,
                    onEvent: onEvent
                ))
            }
        }

        if let explicitAbstained {
            session.explicitAbstained = explicitAbstained
        }

        return applyTurnDecision(
            decision,
            turnIndex: turnIndex,
            provenance: finalProvenance,
            executor: executor,
            session: &session,
            context: context,
            grantStore: grantStore,
            checkpointURL: checkpointURL,
            onEvent: onEvent
        )
    }

    private func recordResponseAccounting(_ response: AIUnifiedResponse, session: inout AgentPersistedSession) {
        let turnTokens = response.reportedUsage?.totalTokens
            ?? (response.estimatedInputTokens + response.estimatedOutputTokens)
        session.record.usage.tokensUsed += max(0, turnTokens)
        session.record.usage.estimatedCostUSD +=
            (Double(max(0, turnTokens)) / 1000.0) * configuration.budget.estimatedUSDPer1KTokens
        session.provenanceCounts[response.provenance.rawValue, default: 0] += 1
    }

    private func applyTurnDecision(
        _ decision: AgentLoopModelDecision,
        turnIndex: Int,
        provenance: AIExecutionProvenance,
        executor: ProjectAgentActionExecutor,
        session: inout AgentPersistedSession,
        context: ProjectAgentActionContext,
        grantStore: AgentPermissionGrantStore,
        checkpointURL: URL?,
        onEvent: EventObserver?
    ) -> TurnOutcome {
        switch decision {
        case .finalAnswer(let answer, let actionSummary, let evidenceRefs):
            session.completedTurns = turnIndex
            session.finalAnswer = answer
            session.transcript.append(AgentLoopTranscriptEntry(
                turnIndex: turnIndex,
                role: "assistant",
                actionSummary: actionSummary,
                toolName: nil,
                content: answer,
                evidenceRefs: evidenceRefs,
                estimatedTokens: AgentContextWindowManager.estimateTokens(for: answer),
                isCompactedSummary: false
            ))
            return .finished(finalize(
                state: .completed,
                eventKind: .sessionCompleted,
                turnIndex: turnIndex,
                summary: actionSummary,
                evidenceRefs: evidenceRefs,
                provenance: provenance,
                failureReason: nil,
                session: &session,
                grantStore: grantStore,
                checkpointURL: checkpointURL,
                onEvent: onEvent
            ))

        case .callTool(let action, let actionSummary, let planSteps):
            if let planSteps, !planSteps.isEmpty {
                session.planSteps = planSteps.map { AgentEventSanitizer.sanitizeSummary($0, maxLength: 200) }
                emit(
                    kind: .planUpdated,
                    turnIndex: turnIndex,
                    summary: "Updated plan with \(session.planSteps.count) step(s).",
                    provenance: provenance,
                    session: &session,
                    onEvent: onEvent
                )
            }

            if session.record.usage.toolCallsUsed >= configuration.budget.maxToolCalls {
                return .finished(finalize(
                    state: .budgetExhausted,
                    eventKind: .budgetExhausted,
                    turnIndex: turnIndex,
                    summary: "Tool call budget exhausted (\(configuration.budget.maxToolCalls)).",
                    failureReason: "max_tool_calls_exceeded",
                    session: &session,
                    grantStore: grantStore,
                    checkpointURL: checkpointURL,
                    onEvent: onEvent
                ))
            }

            if let toolResult = executeToolTurn(
                action: action,
                actionSummary: actionSummary,
                turnIndex: turnIndex,
                provenance: provenance,
                executor: executor,
                context: context,
                session: &session,
                onEvent: onEvent
            ), toolResult.errorCode == "permission_denied" {
                session.pendingApprovalAction = action
                session.record.state = .awaitingApproval
                session.record.activeGrants = grantStore.allGrants
                session.record.updatedAtISO8601 = ISO8601DateFormatter().string(from: Date())
                session.failureReason = nil
                if let checkpointURL, let digest = try? AgentSessionPersistenceStore.save(session, to: checkpointURL) {
                    session.record.checkpointDigestSHA256 = digest
                }
                return .finished(AgentLoopRunOutcome(session: session, checkpointPath: checkpointURL?.path))
            }
            session.completedTurns = turnIndex
            saveCheckpointIfConfigured(
                turnIndex: turnIndex,
                session: &session,
                grantStore: grantStore,
                checkpointURL: checkpointURL,
                onEvent: onEvent
            )
            return .continueLoop
        }
    }

    // MARK: - Tool Execution & Expensive-Action Guard

    private func executeToolTurn(
        action: ProjectAgentAction,
        actionSummary: String,
        turnIndex: Int,
        provenance: AIExecutionProvenance,
        executor: ProjectAgentActionExecutor,
        context: ProjectAgentActionContext,
        session: inout AgentPersistedSession,
        onEvent: EventObserver?
    ) -> ProjectAgentActionResult? {
        let descriptor = AgentToolCatalog.descriptor(named: action.toolName)
        if descriptor?.expensiveAction == true {
            let fp = AgentExpensiveActionDeduplicator.fingerprint(
                action: action,
                inputStateDigest: session.inputStateDigest
            )
            if session.executedExpensiveFingerprints.contains(fp) {
                let msg = "Skipped duplicate expensive action '\(action.toolName)' because input state has not changed."
                emit(
                    kind: .toolCallFailed,
                    turnIndex: turnIndex,
                    summary: msg,
                    toolName: action.toolName,
                    errorCode: "duplicate_expensive_action_skipped",
                    session: &session,
                    onEvent: onEvent
                )
                session.transcript.append(AgentLoopTranscriptEntry(
                    turnIndex: turnIndex,
                    role: "tool",
                    actionSummary: msg,
                    toolName: action.toolName,
                    content: msg,
                    evidenceRefs: [],
                    estimatedTokens: AgentContextWindowManager.estimateTokens(for: msg),
                    isCompactedSummary: false
                ))
                return nil
            }
        }

        emit(
            kind: .toolCallStarted,
            turnIndex: turnIndex,
            summary: actionSummary,
            toolName: action.toolName,
            provenance: provenance,
            session: &session,
            onEvent: onEvent
        )

        let priorEventCount = executor.events.count
        let result = executor.execute(action, context: context, turnIndex: turnIndex)
        let newEvents = executor.events.dropFirst(priorEventCount)
        for var ev in newEvents {
            session.record.lastSequenceNumber += 1
            ev.sequenceNumber = session.record.lastSequenceNumber
            session.events.append(ev)
            onEvent?(ev)
        }
        if result.errorCode != "permission_denied" {
            recordToolOutcome(action: action, result: result, turnIndex: turnIndex, session: &session)
        }
        return result
    }

    private func recordToolOutcome(
        action: ProjectAgentAction,
        result: ProjectAgentActionResult,
        turnIndex: Int,
        session: inout AgentPersistedSession
    ) {
        let descriptor = AgentToolCatalog.descriptor(named: action.toolName)
        session.record.usage.toolCallsUsed += 1
        if descriptor?.expensiveAction == true {
            let fp = AgentExpensiveActionDeduplicator.fingerprint(
                action: action,
                inputStateDigest: session.inputStateDigest
            )
            if !session.executedExpensiveFingerprints.contains(fp) {
                session.executedExpensiveFingerprints.append(fp)
            }
        }
        if result.succeeded && descriptor?.sideEffectClass == .workspaceWrite {
            session.inputStateDigest = AgentExpensiveActionDeduplicator.advanceInputStateDigest(
                current: session.inputStateDigest,
                newInput: "\(action.toolName)|\(result.payloadJSON)"
            )
        }
        let summaryText = result.succeeded
            ? "Tool \(action.toolName) succeeded."
            : "Tool \(action.toolName) failed: \(result.summary)."
        let content = result.succeeded ? result.payloadJSON : result.summary
        session.transcript.append(AgentLoopTranscriptEntry(
            turnIndex: turnIndex,
            role: "tool",
            actionSummary: summaryText,
            toolName: action.toolName,
            content: content,
            evidenceRefs: result.evidenceRefs,
            estimatedTokens: AgentContextWindowManager.estimateTokens(for: content),
            isCompactedSummary: false
        ))
    }

    // MARK: - Routed Provider Invocation with Bounded Retries & Fallback

    private func invokeRoutedProvider(
        turnIndex: Int,
        repairPromptSuffix: String? = nil,
        ghidraFunctionCount: Int? = nil,
        session: inout AgentPersistedSession,
        cancellationToken: ProcessCancellationToken?,
        onEvent: EventObserver?
    ) async throws -> AIUnifiedResponse {
        let candidates = routingPolicy.orderedCandidates(for: session.record.role, allowRemote: true)
        guard !candidates.isEmpty else {
            throw AIProviderError.providerUnavailable("No provider candidates configured for role \(session.record.role.rawValue).")
        }

        let ghidraHint: String
        if let count = ghidraFunctionCount, count > 0 {
            ghidraHint = "Ghidra analysis is loaded (\(count) functions); use evidence.search_functions, evidence.get_function_detail, and evidence.get_call_graph to inspect pseudocode and constants."
        } else {
            ghidraHint = "Ghidra decompilation is NOT loaded (ghidra_loaded=false); do not loop on evidence.* function tools — rely on static.inspect_facts and static.inspect_format, and abstain if decompilation/disassembly is required to verify the answer."
        }

        let systemPrompt = """
        You are Unbin's reverse-engineering Agent. Respond with JSON only matching the schema (decision: "call_tool" or "final_answer"). Never include chain-of-thought.
        Available read-only tools: project.overview, project.list_artifacts(subdirectory), static.inspect_facts, static.inspect_format, evidence.search_functions(query,limit), evidence.get_function_detail(address_or_name), evidence.get_call_graph(address_or_name), evidence.list_unknowns(status_filter), source.inspect_delivery_plan, build.evaluate_cross_feasibility.
        \(ghidraHint)
        Inspect observed facts/evidence with tools before concluding. Cite exact observed symbol names, addresses, constants, or refusal reasons in evidence_refs. Set "abstained": true ONLY if the artifact is corrupted, encrypted, unsupported, or lacks verifiable evidence for the requested task; otherwise set "abstained": false.
        """

        var lastError: Error = AIProviderError.providerUnavailable("All provider candidates failed.")
        for (idx, config) in candidates.enumerated() {
            let provider = try providerResolver(config)
            let caps = provider.capabilities(for: config)
            let repairHeader = "\n\n[JSON Repair Request]\n"
            let repairOverhead = repairPromptSuffix.map { repairHeader.utf8.count + $0.utf8.count } ?? 0
            let promptAllowance = max(1_024, caps.maxRecommendedPromptBytes - systemPrompt.utf8.count - 2 - repairOverhead)
            var basePrompt = buildTurnPrompt(session: session, maxBytes: promptAllowance)
            if systemPrompt.utf8.count + 2 + basePrompt.utf8.count + repairOverhead > caps.maxRecommendedPromptBytes {
                let targetBaseBytes = max(256, caps.maxRecommendedPromptBytes - systemPrompt.utf8.count - 2 - repairOverhead)
                basePrompt = String(decoding: basePrompt.utf8.prefix(targetBaseBytes), as: UTF8.self)
            }
            let userPrompt = repairPromptSuffix.map { basePrompt + repairHeader + $0 } ?? basePrompt

            let scope = AIProviderAuthValidator.deploymentScope(for: config)
            var effectiveAuth = authPolicy

            if scope != .localLoopback {
                if scope == .remoteAPI,
                   let maxRemote = configuration.budget.maxRemoteCalls,
                   session.record.usage.remoteCallsUsed >= maxRemote {
                    lastError = AIProviderError.providerUnavailable("Remote call budget exceeded.")
                    continue
                }
                let payloadHash = SHA256.hash(data: Data(userPrompt.utf8))
                    .map { String(format: "%02x", $0) }.joined()
                let authReq = AIRemoteCallAuthorizationRequest(
                    runID: session.record.sessionID,
                    stepID: "turn-\(turnIndex)",
                    role: session.record.role,
                    endpoint: config.endpoint.absoluteString,
                    model: config.model,
                    deploymentScope: scope,
                    estimatedInputTokens: AgentContextWindowManager.estimateTokens(for: userPrompt),
                    payloadSHA256: payloadHash
                )
                switch remoteAuthorizer(authReq) {
                case .approved:
                    effectiveAuth.remoteDataAuthorized = true
                case .denied(let reason):
                    lastError = AIProviderError.remoteAuthorizationRequired(endpoint: "\(config.endpoint.absoluteString) (\(reason))")
                    continue
                }
            }

            let request = AIUnifiedRequest(
                configuration: config,
                systemPrompt: systemPrompt,
                userPrompt: userPrompt,
                jsonSchema: Self.agentTurnJSONSchema,
                requiredJSONKeys: ["decision"],
                cancellationToken: cancellationToken
            )

            for attempt in 0...configuration.maxProviderRetries {
                if cancellationToken?.isCancelled == true {
                    throw AIProviderError.cancelled
                }
                do {
                    let response = try await provider.complete(request, authPolicy: effectiveAuth)
                    if scope == .remoteAPI {
                        session.record.usage.remoteCallsUsed += 1
                    }
                    return response
                } catch let err as AIProviderError {
                    lastError = err
                    if err == .cancelled { throw err }
                    let shouldRetry: Bool
                    if case .timeout = err, !configuration.retryOnTimeout {
                        shouldRetry = false
                    } else {
                        shouldRetry = err.isRetryable
                    }
                    if shouldRetry && attempt < configuration.maxProviderRetries {
                        if case .rateLimited(let retryAfter) = err,
                           let retryAfter, retryAfter > 0,
                           configuration.retryBackoffMilliseconds > 0 {
                            let clamped = min(15, retryAfter)
                            try? await Task.sleep(nanoseconds: UInt64(clamped) * 1_000_000_000)
                        } else if configuration.retryBackoffMilliseconds > 0 {
                            try? await Task.sleep(nanoseconds: configuration.retryBackoffMilliseconds * 1_000_000)
                        }
                        continue
                    }
                    break
                } catch {
                    lastError = error
                    break
                }
            }

            if idx + 1 < candidates.count {
                emit(
                    kind: .providerFallback,
                    turnIndex: turnIndex,
                    summary: "Falling back from \(config.model) to next provider candidate after error.",
                    errorCode: (lastError as? AIProviderError)?.errorCode,
                    session: &session,
                    onEvent: onEvent
                )
            }
        }
        throw lastError
    }

    // MARK: - Helpers

    private func buildTurnPrompt(session: AgentPersistedSession, maxBytes: Int = 40_000) -> String {
        let rawLines = session.transcript.map { entry in
            "[\(entry.role)#\(entry.turnIndex)] \(entry.content)"
        }
        let joined = rawLines.joined(separator: "\n\n")
        if joined.utf8.count <= maxBytes {
            return joined
        }
        let perEntryBudget = max(1_024, maxBytes / max(1, rawLines.count))
        let boundedLines = session.transcript.map { entry -> String in
            let prefix = "[\(entry.role)#\(entry.turnIndex)] "
            let full = prefix + entry.content
            if full.utf8.count <= perEntryBudget {
                return full
            }
            let keep = max(256, perEntryBudget - prefix.utf8.count - 96)
            let truncated = String(decoding: entry.content.utf8.prefix(keep), as: UTF8.self)
            return prefix + truncated + "\n... [truncated \(entry.content.utf8.count - keep) bytes; use targeted search/detail tools]"
        }
        var result = boundedLines.joined(separator: "\n\n")
        if result.utf8.count > maxBytes {
            result = String(decoding: result.utf8.prefix(maxBytes), as: UTF8.self)
        }
        return result
    }

    private func checkBudget(usage: AIOrchestrationUsage) -> String? {
        if let maxTokens = configuration.budget.maxTokens, usage.tokensUsed >= maxTokens {
            return "max_tokens_exceeded (\(usage.tokensUsed)/\(maxTokens))"
        }
        if let maxCost = configuration.budget.maxEstimatedCostUSD, usage.estimatedCostUSD >= maxCost {
            return "max_cost_exceeded"
        }
        if let maxWall = configuration.budget.maxWallTimeSeconds, usage.elapsedSeconds >= maxWall {
            return "max_wall_time_exceeded"
        }
        return nil
    }

    private func emit(
        kind: AgentRuntimeEventKind,
        turnIndex: Int,
        summary: String,
        toolName: String? = nil,
        evidenceRefs: [String] = [],
        provenance: AIExecutionProvenance? = nil,
        errorCode: String? = nil,
        session: inout AgentPersistedSession,
        onEvent: EventObserver?
    ) {
        session.record.lastSequenceNumber += 1
        let envelope = AgentRuntimeEventEnvelope(
            sequenceNumber: session.record.lastSequenceNumber,
            sessionID: session.record.sessionID,
            turnIndex: turnIndex,
            kind: kind,
            actionSummary: summary,
            toolName: toolName,
            targetSHA256: session.record.binding.targetSHA256,
            evidenceRefs: evidenceRefs,
            provenance: provenance,
            errorCode: errorCode
        )
        session.events.append(envelope)
        onEvent?(envelope)
    }

    private func saveCheckpointIfConfigured(
        turnIndex: Int,
        session: inout AgentPersistedSession,
        grantStore: AgentPermissionGrantStore,
        checkpointURL: URL?,
        onEvent: EventObserver?
    ) {
        guard let checkpointURL else { return }
        session.record.activeGrants = grantStore.allGrants
        session.record.updatedAtISO8601 = ISO8601DateFormatter().string(from: Date())
        if let digest = try? AgentSessionPersistenceStore.save(session, to: checkpointURL) {
            session.record.checkpointDigestSHA256 = digest
            emit(
                kind: .checkpointSaved,
                turnIndex: turnIndex,
                summary: "Saved session checkpoint at turn \(turnIndex).",
                session: &session,
                onEvent: onEvent
            )
            _ = try? AgentSessionPersistenceStore.save(session, to: checkpointURL)
        }
    }

    private func finalize(
        state: AgentSessionState,
        eventKind: AgentRuntimeEventKind,
        turnIndex: Int,
        summary: String,
        evidenceRefs: [String] = [],
        provenance: AIExecutionProvenance? = nil,
        failureReason: String?,
        eventErrorCode: String? = nil,
        session: inout AgentPersistedSession,
        grantStore: AgentPermissionGrantStore,
        checkpointURL: URL?,
        onEvent: EventObserver?
    ) -> AgentLoopRunOutcome {
        session.record.state = state
        session.record.activeGrants = grantStore.allGrants
        session.record.updatedAtISO8601 = ISO8601DateFormatter().string(from: Date())
        let cleanFailure = failureReason.map { AgentEventSanitizer.sanitizeSummary($0, maxLength: 512) }
        session.failureReason = cleanFailure
        emit(
            kind: eventKind,
            turnIndex: turnIndex,
            summary: summary,
            evidenceRefs: evidenceRefs,
            provenance: provenance,
            errorCode: eventErrorCode ?? cleanFailure,
            session: &session,
            onEvent: onEvent
        )
        if let checkpointURL, let digest = try? AgentSessionPersistenceStore.save(session, to: checkpointURL) {
            session.record.checkpointDigestSHA256 = digest
        }
        return AgentLoopRunOutcome(
            session: session,
            checkpointPath: checkpointURL?.path,
            explicitAbstained: session.explicitAbstained
        )
    }
}
