import Foundation

// MARK: - Unbin Primary Agent Runtime Contracts (Task 274)

/// Frozen schema and runtime version identifiers for Unbin's single primary Agent Runtime.
enum AgentRuntimeContractVersion {
    static let runtimeID = "unbin.swift.primary-agent-runtime"
    static let eventSchemaVersion = "unbin.agent-event.v1"
    static let sessionSchemaVersion = "unbin.agent-session.v1"
    static let toolContractVersion = "unbin.agent-tool-contract.v1"
}

// MARK: - Architecture Decision Registry

/// Disposition of a candidate subsystem in Unbin's primary Agent Runtime architecture.
enum AgentRuntimeAdoptionDisposition: String, Codable, Equatable, Sendable {
    case directReuse = "direct_reuse"
    case patternPort = "pattern_port"
    case independentImpl = "independent_impl"
    case notAdopted = "not_adopted"
}

/// One recorded architectural decision entry for machine-verifiable ADR audits.
struct AgentRuntimeDecisionEntry: Codable, Equatable, Sendable {
    var component: String
    var disposition: AgentRuntimeAdoptionDisposition
    var sourceReference: String
    var rationale: String

    enum CodingKeys: String, CodingKey {
        case component
        case disposition
        case sourceReference = "source_reference"
        case rationale
    }
}

/// Canonical architecture decision summary for Unbin's single primary Agent Runtime.
struct AgentRuntimeArchitectureDecision: Codable, Equatable, Sendable {
    var runtimeID: String
    var eventSchemaVersion: String
    var sessionSchemaVersion: String
    var toolContractVersion: String
    var zeroThirdPartySwiftPMDependencies: Bool
    var entries: [AgentRuntimeDecisionEntry]

    enum CodingKeys: String, CodingKey {
        case runtimeID = "runtime_id"
        case eventSchemaVersion = "event_schema_version"
        case sessionSchemaVersion = "session_schema_version"
        case toolContractVersion = "tool_contract_version"
        case zeroThirdPartySwiftPMDependencies = "zero_third_party_swiftpm_dependencies"
        case entries
    }

    static let canonical = AgentRuntimeArchitectureDecision(
        runtimeID: AgentRuntimeContractVersion.runtimeID,
        eventSchemaVersion: AgentRuntimeContractVersion.eventSchemaVersion,
        sessionSchemaVersion: AgentRuntimeContractVersion.sessionSchemaVersion,
        toolContractVersion: AgentRuntimeContractVersion.toolContractVersion,
        zeroThirdPartySwiftPMDependencies: true,
        entries: [
            AgentRuntimeDecisionEntry(
                component: "UnifiedAIProvider",
                disposition: .directReuse,
                sourceReference: "Sources/RevoReverse/UnifiedAIProvider.swift",
                rationale: "Reuses unified OpenAI/Anthropic/Gemini/CLI transport, HTTPS/keychain fail-closed auth, secret redaction, and real-vs-mock provenance."
            ),
            AgentRuntimeDecisionEntry(
                component: "AIOrchestrationScheduler",
                disposition: .directReuse,
                sourceReference: "Sources/RevoReverse/AIOrchestrationScheduler.swift",
                rationale: "Reuses local-first routing, role candidates, hard token/wall-time/cost/tool/remote budgets, checkpoints, and offline fallback."
            ),
            AgentRuntimeDecisionEntry(
                component: "WorkbenchMCPServer_CLI_SDK",
                disposition: .directReuse,
                sourceReference: "Sources/RevoReverse/WorkbenchMCPServer.swift",
                rationale: "Reuses read-only MCP stdio JSON-RPC 2.0 server, CLI subcommands, and zero-dependency Python SDK."
            ),
            AgentRuntimeDecisionEntry(
                component: "AgentPermissionPolicyEvaluator",
                disposition: .patternPort,
                sourceReference: "Codex execpolicy + OpenCode permission -> AgentRuntimeContracts.swift",
                rationale: "Pure-Swift fail-closed action policy with default read-only access and revocable target-bound grants."
            ),
            AgentRuntimeDecisionEntry(
                component: "AgentRuntimeEventEnvelope",
                disposition: .patternPort,
                sourceReference: "OpenCode bus + Codex rollout -> AgentRuntimeContracts.swift",
                rationale: "Pure-Swift typed event stream carrying sanitized action summaries without persisting chain-of-thought or secrets."
            ),
            AgentRuntimeDecisionEntry(
                component: "AgentSessionRecord",
                disposition: .patternPort,
                sourceReference: "OpenCode session/snapshot -> AgentRuntimeContracts.swift",
                rationale: "Pure-Swift persistent session contract bound to project, target SHA-256, selected function, and budget usage."
            ),
            AgentRuntimeDecisionEntry(
                component: "ReverseEngineeringDomainBinding",
                disposition: .independentImpl,
                sourceReference: "Tasks 275-278",
                rationale: "Domain-specific Ghidra evidence citations, binary hash binding, bounded differential verification, and source recovery."
            ),
            AgentRuntimeDecisionEntry(
                component: "EmbeddedCodexRustRuntime",
                disposition: .notAdopted,
                sourceReference: "openai/codex@rust-v0.169.0 (Apache-2.0)",
                rationale: "Rejected to preserve zero third-party SwiftPM dependencies, avoid 110+ Rust crate CVE burden, and prevent dual-engine conflicts."
            ),
            AgentRuntimeDecisionEntry(
                component: "EmbeddedOpenCodeBunRuntime",
                disposition: .notAdopted,
                sourceReference: "anomalyco/opencode@v1.17.11 (MIT)",
                rationale: "Rejected to avoid bundling Bun/JS runtime and npm transitive dependency surface inside the signed macOS app."
            )
        ]
    )
}

// MARK: - Stable Event Contract (unbin.agent-event.v1)

/// Stable event types emitted by Unbin's primary Agent Runtime.
enum AgentRuntimeEventKind: String, Codable, CaseIterable, Equatable, Sendable {
    case sessionStarted = "session_started"
    case sessionResumed = "session_resumed"
    case sessionCompleted = "session_completed"
    case sessionFailed = "session_failed"
    case sessionCancelled = "session_cancelled"
    case planUpdated = "plan_updated"
    case toolCallStarted = "tool_call_started"
    case toolCallCompleted = "tool_call_completed"
    case toolCallFailed = "tool_call_failed"
    case approvalRequested = "approval_requested"
    case approvalResolved = "approval_resolved"
    case checkpointSaved = "checkpoint_saved"
    case contextCompacted = "context_compacted"
    case budgetExhausted = "budget_exhausted"
    case providerFallback = "provider_fallback"
}

/// Sanitizes event summaries so raw chain-of-thought blocks and secrets are never persisted.
enum AgentEventSanitizer {
    private static let thoughtBlockPatterns: [String] = [
        "(?is)<thinking>.*?</thinking>",
        "(?is)<thought>.*?</thought>",
        "(?is)<reasoning>.*?</reasoning>"
    ]

    static func sanitizeSummary(_ raw: String, knownSecrets: [String] = [], maxLength: Int = 512) -> String {
        var text = raw
        for pattern in thoughtBlockPatterns {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(text.startIndex..<text.endIndex, in: text)
                text = regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: "[REDACTED_REASONING]")
            }
        }
        text = SemanticContextBuilder.redactSensitiveText(
            AIProviderSecretRedactor.redact(text, knownSecrets: knownSecrets)
        )
        text = text.replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if text.count > maxLength {
            let end = text.index(text.startIndex, offsetBy: maxLength)
            return String(text[..<end]) + "..."
        }
        return text
    }
}

/// Versioned, JSON-serializable event emitted by the Agent Runtime.
struct AgentRuntimeEventEnvelope: Codable, Equatable, Sendable {
    var schemaVersion: String
    var sequenceNumber: Int
    var sessionID: String
    var turnIndex: Int
    var timestampISO8601: String
    var kind: AgentRuntimeEventKind
    var actionSummary: String
    var toolName: String?
    var targetSHA256: String?
    var evidenceRefs: [String]
    var provenance: AIExecutionProvenance?
    var errorCode: String?

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case sequenceNumber = "sequence_number"
        case sessionID = "session_id"
        case turnIndex = "turn_index"
        case timestampISO8601 = "timestamp_iso8601"
        case kind
        case actionSummary = "action_summary"
        case toolName = "tool_name"
        case targetSHA256 = "target_sha256"
        case evidenceRefs = "evidence_refs"
        case provenance
        case errorCode = "error_code"
    }

    init(
        sequenceNumber: Int,
        sessionID: String,
        turnIndex: Int,
        timestampISO8601: String = ISO8601DateFormatter().string(from: Date()),
        kind: AgentRuntimeEventKind,
        actionSummary: String,
        toolName: String? = nil,
        targetSHA256: String? = nil,
        evidenceRefs: [String] = [],
        provenance: AIExecutionProvenance? = nil,
        errorCode: String? = nil,
        knownSecrets: [String] = []
    ) {
        self.schemaVersion = AgentRuntimeContractVersion.eventSchemaVersion
        self.sequenceNumber = sequenceNumber
        self.sessionID = sessionID
        self.turnIndex = turnIndex
        self.timestampISO8601 = timestampISO8601
        self.kind = kind
        self.actionSummary = AgentEventSanitizer.sanitizeSummary(actionSummary, knownSecrets: knownSecrets)
        self.toolName = toolName
        self.targetSHA256 = targetSHA256
        self.evidenceRefs = evidenceRefs
        self.provenance = provenance
        self.errorCode = errorCode
    }
}

// MARK: - Stable Tool & Permission Contract (unbin.agent-tool-contract.v1)

/// Side-effect classification for every action exposed to the Agent Runtime.
enum AgentToolSideEffectClass: String, Codable, CaseIterable, Equatable, Sendable {
    case readOnly = "read_only"
    case workspaceWrite = "workspace_write"
    case controlledBuild = "controlled_build"
    case targetExecution = "target_execution"
    case remoteModelCall = "remote_model_call"

    var requiresExplicitGrant: Bool {
        self != .readOnly
    }
}

/// Scope of an explicit user authorization grant.
enum AgentPermissionScope: String, Codable, Equatable, Sendable {
    case singleAction = "single_action"
    case sessionOnly = "session_only"
    case projectScoped = "project_scoped"
    case revoked = "revoked"
}

/// Revocable, target-bound authorization grant for a non-read-only side-effect class.
struct AgentPermissionGrant: Codable, Equatable, Identifiable, Sendable {
    var grantID: String
    var sideEffectClass: AgentToolSideEffectClass
    var scope: AgentPermissionScope
    var targetSHA256: String?
    var grantedAtISO8601: String
    var expiresAtISO8601: String?
    var revoked: Bool

    var id: String { grantID }

    enum CodingKeys: String, CodingKey {
        case grantID = "grant_id"
        case sideEffectClass = "side_effect_class"
        case scope
        case targetSHA256 = "target_sha256"
        case grantedAtISO8601 = "granted_at_iso8601"
        case expiresAtISO8601 = "expires_at_iso8601"
        case revoked
    }

    func isActive(at now: Date = Date(), targetSHA256 requestedTargetSHA256: String?) -> Bool {
        guard !revoked, scope != .revoked else { return false }
        if sideEffectClass.requiresExplicitGrant {
            guard let boundHash = targetSHA256?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !boundHash.isEmpty,
                  let requested = requestedTargetSHA256?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !requested.isEmpty,
                  requested == boundHash else {
                return false
            }
        } else if let boundHash = targetSHA256, !boundHash.isEmpty {
            guard let requested = requestedTargetSHA256, !requested.isEmpty, requested == boundHash else {
                return false
            }
        }
        if let expiresAtISO8601 {
            guard let expiryDate = ISO8601DateFormatter().date(from: expiresAtISO8601) else {
                return false
            }
            if now >= expiryDate {
                return false
            }
        }
        return true
    }
}

/// Typed descriptor for an Agent tool registered in Unbin's primary runtime.
struct AgentToolContractDescriptor: Codable, Equatable, Sendable {
    var contractVersion: String
    var name: String
    var category: String
    var description: String
    var sideEffectClass: AgentToolSideEffectClass
    var requiresExplicitApproval: Bool
    var idempotent: Bool
    var expensiveAction: Bool
    var inputSchemaJSON: String
    var mcpToolAlias: String?

    enum CodingKeys: String, CodingKey {
        case contractVersion = "contract_version"
        case name
        case category
        case description
        case sideEffectClass = "side_effect_class"
        case requiresExplicitApproval = "requires_explicit_approval"
        case idempotent
        case expensiveAction = "expensive_action"
        case inputSchemaJSON = "input_schema_json"
        case mcpToolAlias = "mcp_tool_alias"
    }

    init(
        name: String,
        category: String,
        description: String,
        sideEffectClass: AgentToolSideEffectClass = .readOnly,
        idempotent: Bool = true,
        expensiveAction: Bool = false,
        inputSchemaJSON: String = "{}",
        mcpToolAlias: String? = nil
    ) {
        self.contractVersion = AgentRuntimeContractVersion.toolContractVersion
        self.name = name
        self.category = category
        self.description = description
        self.sideEffectClass = sideEffectClass
        self.requiresExplicitApproval = sideEffectClass.requiresExplicitGrant
        self.idempotent = idempotent
        self.expensiveAction = expensiveAction
        self.inputSchemaJSON = inputSchemaJSON
        self.mcpToolAlias = mcpToolAlias
    }
}

/// Fail-closed policy decision returned before executing any Agent tool.
struct AgentPermissionDecision: Codable, Equatable, Sendable {
    var allowed: Bool
    var matchedGrantID: String?
    var reason: String

    enum CodingKeys: String, CodingKey {
        case allowed
        case matchedGrantID = "matched_grant_id"
        case reason
    }
}

/// Fail-closed evaluator enforcing default read-only access and target-bound revocable grants.
enum AgentPermissionPolicyEvaluator {
    static func evaluate(
        tool: AgentToolContractDescriptor,
        targetSHA256: String?,
        grants: [AgentPermissionGrant],
        now: Date = Date()
    ) -> AgentPermissionDecision {
        if tool.sideEffectClass == .readOnly && !tool.requiresExplicitApproval {
            return AgentPermissionDecision(
                allowed: true,
                matchedGrantID: nil,
                reason: "Read-only action permitted by default."
            )
        }
        if let grant = grants.first(where: {
            $0.sideEffectClass == tool.sideEffectClass && $0.isActive(at: now, targetSHA256: targetSHA256)
        }) {
            return AgentPermissionDecision(
                allowed: true,
                matchedGrantID: grant.grantID,
                reason: "Authorized by active \(grant.scope.rawValue) grant \(grant.grantID)."
            )
        }
        return AgentPermissionDecision(
            allowed: false,
            matchedGrantID: nil,
            reason: "Denied (fail-closed): action '\(tool.name)' requires an active, unrevoked grant for '\(tool.sideEffectClass.rawValue)'."
        )
    }
}

// MARK: - Stable Session Contract (unbin.agent-session.v1)

/// Lifecycle state of a persisted Agent session.
enum AgentSessionState: String, Codable, Equatable, Sendable {
    case created = "created"
    case running = "running"
    case awaitingApproval = "awaiting_approval"
    case paused = "paused"
    case completed = "completed"
    case failed = "failed"
    case cancelled = "cancelled"
    case budgetExhausted = "budget_exhausted"
}

/// Domain context strongly binding an Agent session to a specific project and binary artifact.
struct AgentSessionBinding: Codable, Equatable, Sendable {
    var projectID: String
    var targetID: String
    var targetSHA256: String
    var selectedFunctionAddress: String?
    var workspaceRoot: String?

    enum CodingKeys: String, CodingKey {
        case projectID = "project_id"
        case targetID = "target_id"
        case targetSHA256 = "target_sha256"
        case selectedFunctionAddress = "selected_function_address"
        case workspaceRoot = "workspace_root"
    }
}

/// Persistent session record for resumable, auditable Agent runs.
struct AgentSessionRecord: Codable, Equatable, Identifiable, Sendable {
    var schemaVersion: String
    var sessionID: String
    var binding: AgentSessionBinding
    var state: AgentSessionState
    var role: AIOrchestrationTaskRole
    var budget: AIOrchestrationBudget
    var usage: AIOrchestrationUsage
    var activeGrants: [AgentPermissionGrant]
    var lastSequenceNumber: Int
    var checkpointDigestSHA256: String?
    var createdAtISO8601: String
    var updatedAtISO8601: String

    var id: String { sessionID }

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case sessionID = "session_id"
        case binding
        case state
        case role
        case budget
        case usage
        case activeGrants = "active_grants"
        case lastSequenceNumber = "last_sequence_number"
        case checkpointDigestSHA256 = "checkpoint_digest_sha256"
        case createdAtISO8601 = "created_at_iso8601"
        case updatedAtISO8601 = "updated_at_iso8601"
    }

    init(
        sessionID: String,
        binding: AgentSessionBinding,
        state: AgentSessionState = .created,
        role: AIOrchestrationTaskRole = .triage,
        budget: AIOrchestrationBudget = AIOrchestrationBudget(),
        usage: AIOrchestrationUsage = AIOrchestrationUsage(),
        activeGrants: [AgentPermissionGrant] = [],
        lastSequenceNumber: Int = 0,
        checkpointDigestSHA256: String? = nil,
        createdAtISO8601: String = ISO8601DateFormatter().string(from: Date()),
        updatedAtISO8601: String = ISO8601DateFormatter().string(from: Date())
    ) {
        self.schemaVersion = AgentRuntimeContractVersion.sessionSchemaVersion
        self.sessionID = sessionID
        self.binding = binding
        self.state = state
        self.role = role
        self.budget = budget
        self.usage = usage
        self.activeGrants = activeGrants
        self.lastSequenceNumber = lastSequenceNumber
        self.checkpointDigestSHA256 = checkpointDigestSHA256
        self.createdAtISO8601 = createdAtISO8601
        self.updatedAtISO8601 = updatedAtISO8601
    }
}
