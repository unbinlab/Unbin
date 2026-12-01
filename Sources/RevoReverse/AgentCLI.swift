import CryptoKit
import Darwin
import Foundation

// MARK: - Headless Agent CLI & Session Audit Entrypoint (Task 280)

enum AgentCLI {
    static let schemaVersion = "unbin.agent-cli.v1"

    static let supportedSubcommands: [String] = [
        "tool-catalog",
        "role-policies",
        "list-sessions",
        "inspect-session",
        "verify-action-policy",
        "run-task"
    ]

    struct ExecutionResult: Equatable, Sendable {
        var exitCode: Int32
        var stdout: String
        var stderr: String
    }

    struct SessionSummary: Codable, Equatable, Sendable {
        var sessionID: String
        var fileName: String
        var status: String
        var projectID: String
        var targetID: String
        var targetSHA256: String
        var completedTurns: Int
        var totalTokens: Int
        var toolCalls: Int
        var checkpointDigestSHA256: String?
        var checkpointIntegrityOK: Bool

        enum CodingKeys: String, CodingKey {
            case sessionID = "session_id"
            case fileName = "file_name"
            case status
            case projectID = "project_id"
            case targetID = "target_id"
            case targetSHA256 = "target_sha256"
            case completedTurns = "completed_turns"
            case totalTokens = "total_tokens"
            case toolCalls = "tool_calls"
            case checkpointDigestSHA256 = "checkpoint_digest_sha256"
            case checkpointIntegrityOK = "checkpoint_integrity_ok"
        }
    }

    struct ActionPolicyVerification: Codable, Equatable, Sendable {
        var schemaVersion: String
        var role: String
        var toolName: String
        var targetSHA256: String
        var allowed: Bool
        var decision: String
        var sideEffect: String?
        var requiresApproval: Bool
        var reason: String

        enum CodingKeys: String, CodingKey {
            case schemaVersion = "schema_version"
            case role
            case toolName = "tool_name"
            case targetSHA256 = "target_sha256"
            case allowed
            case decision
            case sideEffect = "side_effect"
            case requiresApproval = "requires_approval"
            case reason
        }
    }

    /// Runs `RevoReverse agent <subcommand>` and writes to stdout/stderr.
    static func run(args: [String]) -> Int32 {
        let result = execute(args: args)
        if !result.stdout.isEmpty {
            FileHandle.standardOutput.write(Data((result.stdout + "\n").utf8))
        }
        if !result.stderr.isEmpty {
            FileHandle.standardError.write(Data((result.stderr + "\n").utf8))
        }
        return result.exitCode
    }

    /// Async entrypoint supporting both synchronous audit commands and async `run-task`.
    static func runAsync(args: [String]) async -> Int32 {
        let result = await executeAsync(args: args)
        if !result.stdout.isEmpty {
            FileHandle.standardOutput.write(Data((result.stdout + "\n").utf8))
        }
        if !result.stderr.isEmpty {
            FileHandle.standardError.write(Data((result.stderr + "\n").utf8))
        }
        return result.exitCode
    }

    /// Pure testable execution entrypoint (no side effects, no network, no target execution).
    static func execute(args: [String]) -> ExecutionResult {
        guard let subcommand = args.first else {
            return errorResult(
                code: 2,
                errorCode: "missing_subcommand",
                message: "Usage: RevoReverse agent <\(supportedSubcommands.joined(separator: "|"))> [options]"
            )
        }

        let rest = Array(args.dropFirst())
        switch subcommand {
        case "tool-catalog":
            return handleToolCatalog()
        case "role-policies":
            return handleRolePolicies()
        case "list-sessions":
            return handleListSessions(args: rest)
        case "inspect-session":
            return handleInspectSession(args: rest)
        case "verify-action-policy":
            return handleVerifyActionPolicy(args: rest)
        case "run-task":
            return errorResult(
                code: 2,
                errorCode: "async_entrypoint_required",
                message: "Subcommand 'run-task' must be invoked via AgentCLI.executeAsync / runAsync."
            )
        default:
            return errorResult(
                code: 2,
                errorCode: "unknown_subcommand",
                message: "Unknown agent subcommand '\(subcommand)'. Supported: \(supportedSubcommands.joined(separator: ", "))"
            )
        }
    }

    /// Async testable execution entrypoint supporting `run-task` alongside synchronous subcommands.
    static func executeAsync(
        args: [String],
        providerResolver: AgentLoopRuntime.ProviderResolver? = nil
    ) async -> ExecutionResult {
        guard let subcommand = args.first else {
            return errorResult(
                code: 2,
                errorCode: "missing_subcommand",
                message: "Usage: RevoReverse agent <\(supportedSubcommands.joined(separator: "|"))> [options]"
            )
        }
        if subcommand == "run-task" {
            return await handleRunTask(args: Array(args.dropFirst()), providerResolver: providerResolver)
        }
        return execute(args: args)
    }

    /// Verifies that a persisted session's `checkpointDigestSHA256` matches its canonical JSON encoding.
    static func verifyCheckpointIntegrity(_ session: AgentPersistedSession) -> Bool {
        guard let recorded = session.record.checkpointDigestSHA256, !recorded.isEmpty else {
            return false
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        var copy = session
        copy.record.checkpointDigestSHA256 = nil
        guard let rawData = try? encoder.encode(copy) else {
            return false
        }
        let recomputed = SHA256.hash(data: rawData).map { String(format: "%02x", $0) }.joined()
        return recomputed == recorded
    }

    // MARK: - Subcommand Handlers

    private static func handleToolCatalog() -> ExecutionResult {
        struct Payload: Codable {
            var schemaVersion: String
            var contractVersion: String
            var toolCount: Int
            var tools: [AgentToolContractDescriptor]

            enum CodingKeys: String, CodingKey {
                case schemaVersion = "schema_version"
                case contractVersion = "contract_version"
                case toolCount = "tool_count"
                case tools
            }
        }
        let tools = AgentToolCatalog.canonicalDescriptors
        return okResult(Payload(
            schemaVersion: schemaVersion,
            contractVersion: AgentRuntimeContractVersion.toolContractVersion,
            toolCount: tools.count,
            tools: tools
        ))
    }

    private static func handleRolePolicies() -> ExecutionResult {
        struct Payload: Codable {
            var schemaVersion: String
            var roleCount: Int
            var policies: [AgentRolePolicy]

            enum CodingKeys: String, CodingKey {
                case schemaVersion = "schema_version"
                case roleCount = "role_count"
                case policies
            }
        }
        let policies = WorkbenchAgentRole.allCases.map { AgentRolePolicy.policy(for: $0) }
        return okResult(Payload(
            schemaVersion: schemaVersion,
            roleCount: policies.count,
            policies: policies
        ))
    }

    private static func handleListSessions(args: [String]) -> ExecutionResult {
        guard let dirPath = optionValue("--sessions-dir", in: args), !dirPath.isEmpty else {
            return errorResult(code: 2, errorCode: "missing_argument", message: "Missing required --sessions-dir <dir>")
        }
        guard isSafeDirectoryPath(dirPath) else {
            return errorResult(code: 2, errorCode: "invalid_path", message: "Path traversal ('..') is not allowed in --sessions-dir")
        }

        let dirURL = URL(fileURLWithPath: dirPath, isDirectory: true)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dirURL.path, isDirectory: &isDir), isDir.boolValue else {
            return errorResult(code: 1, errorCode: "sessions_dir_not_found", message: "Sessions directory does not exist: \(dirPath)")
        }

        let entries: [URL]
        do {
            entries = try FileManager.default.contentsOfDirectory(
                at: dirURL,
                includingPropertiesForKeys: nil,
                options: [.skipsHiddenFiles]
            )
            .filter { $0.pathExtension.lowercased() == "json" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        } catch {
            return errorResult(code: 1, errorCode: "read_failed", message: error.localizedDescription)
        }

        var summaries: [SessionSummary] = []
        var corruptedFiles: [String] = []
        for fileURL in entries {
            if let session = try? AgentSessionPersistenceStore.load(from: fileURL) {
                summaries.append(SessionSummary(
                    sessionID: session.record.sessionID,
                    fileName: fileURL.lastPathComponent,
                    status: session.record.state.rawValue,
                    projectID: session.record.binding.projectID,
                    targetID: session.record.binding.targetID,
                    targetSHA256: session.record.binding.targetSHA256,
                    completedTurns: session.completedTurns,
                    totalTokens: session.record.usage.tokensUsed,
                    toolCalls: session.record.usage.toolCallsUsed,
                    checkpointDigestSHA256: session.record.checkpointDigestSHA256,
                    checkpointIntegrityOK: verifyCheckpointIntegrity(session)
                ))
            } else {
                corruptedFiles.append(fileURL.lastPathComponent)
            }
        }

        struct Payload: Codable {
            var schemaVersion: String
            var sessionCount: Int
            var corruptedFiles: [String]
            var sessions: [SessionSummary]

            enum CodingKeys: String, CodingKey {
                case schemaVersion = "schema_version"
                case sessionCount = "session_count"
                case corruptedFiles = "corrupted_files"
                case sessions
            }
        }

        return okResult(Payload(
            schemaVersion: schemaVersion,
            sessionCount: summaries.count,
            corruptedFiles: corruptedFiles,
            sessions: summaries
        ))
    }

    private static func handleInspectSession(args: [String]) -> ExecutionResult {
        guard let dirPath = optionValue("--sessions-dir", in: args), !dirPath.isEmpty else {
            return errorResult(code: 2, errorCode: "missing_argument", message: "Missing required --sessions-dir <dir>")
        }
        guard let sessionID = optionValue("--session-id", in: args), !sessionID.isEmpty else {
            return errorResult(code: 2, errorCode: "missing_argument", message: "Missing required --session-id <id>")
        }
        guard isSafeDirectoryPath(dirPath), isSafeSessionID(sessionID) else {
            return errorResult(code: 2, errorCode: "invalid_path", message: "Invalid --sessions-dir or --session-id (path traversal rejected)")
        }

        let dirURL = URL(fileURLWithPath: dirPath, isDirectory: true)
        let directCandidate = dirURL.appendingPathComponent("\(sessionID).json")
        var resolvedURL: URL?
        if FileManager.default.fileExists(atPath: directCandidate.path) {
            resolvedURL = directCandidate
        } else if let entries = try? FileManager.default.contentsOfDirectory(
            at: dirURL,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) {
            for candidate in entries where candidate.pathExtension.lowercased() == "json" {
                if let loaded = try? AgentSessionPersistenceStore.load(from: candidate),
                   loaded.record.sessionID == sessionID {
                    resolvedURL = candidate
                    break
                }
            }
        }

        guard let fileURL = resolvedURL else {
            return errorResult(code: 1, errorCode: "session_not_found", message: "Session '\(sessionID)' not found in \(dirPath)")
        }

        let session: AgentPersistedSession
        do {
            session = try AgentSessionPersistenceStore.load(from: fileURL)
        } catch {
            return errorResult(code: 1, errorCode: "session_decode_failed", message: "Failed to decode session: \(error.localizedDescription)")
        }

        guard verifyCheckpointIntegrity(session) else {
            return errorResult(
                code: 1,
                errorCode: "checkpoint_integrity_failed",
                message: "Session '\(sessionID)' failed SHA-256 checkpoint integrity verification (tampered or missing digest)"
            )
        }

        struct Payload: Codable {
            var schemaVersion: String
            var checkpointIntegrityOK: Bool
            var record: AgentSessionRecord
            var planSteps: [String]
            var completedTurns: Int
            var eventCount: Int
            var finalAnswer: String?
            var failureReason: String?

            enum CodingKeys: String, CodingKey {
                case schemaVersion = "schema_version"
                case checkpointIntegrityOK = "checkpoint_integrity_ok"
                case record
                case planSteps = "plan_steps"
                case completedTurns = "completed_turns"
                case eventCount = "event_count"
                case finalAnswer = "final_answer"
                case failureReason = "failure_reason"
            }
        }

        return okResult(Payload(
            schemaVersion: schemaVersion,
            checkpointIntegrityOK: true,
            record: session.record,
            planSteps: session.planSteps,
            completedTurns: session.completedTurns,
            eventCount: session.events.count,
            finalAnswer: session.finalAnswer,
            failureReason: session.failureReason
        ))
    }

    private static func handleVerifyActionPolicy(args: [String]) -> ExecutionResult {
        guard let roleRaw = optionValue("--role", in: args),
              let role = WorkbenchAgentRole(rawValue: roleRaw) else {
            let allowedRoles = WorkbenchAgentRole.allCases.map(\.rawValue).joined(separator: ", ")
            return errorResult(code: 2, errorCode: "invalid_role", message: "Missing or invalid --role. Supported: \(allowedRoles)")
        }
        guard let toolName = optionValue("--tool", in: args), !toolName.isEmpty else {
            return errorResult(code: 2, errorCode: "missing_argument", message: "Missing required --tool <name>")
        }
        let targetSHA = optionValue("--target-sha256", in: args) ?? "0000000000000000000000000000000000000000000000000000000000000000"

        guard let contract = AgentToolCatalog.descriptor(named: toolName) else {
            return okResult(ActionPolicyVerification(
                schemaVersion: schemaVersion,
                role: role.rawValue,
                toolName: toolName,
                targetSHA256: targetSHA,
                allowed: false,
                decision: "denied_unknown_tool",
                sideEffect: nil,
                requiresApproval: true,
                reason: "Tool '\(toolName)' is not registered in AgentToolCatalog (fail-closed)"
            ))
        }

        let policy = AgentRolePolicy.policy(for: role)
        guard policy.allowedToolNames.contains(toolName) else {
            return okResult(ActionPolicyVerification(
                schemaVersion: schemaVersion,
                role: role.rawValue,
                toolName: toolName,
                targetSHA256: targetSHA,
                allowed: false,
                decision: "denied_by_role",
                sideEffect: contract.sideEffectClass.rawValue,
                requiresApproval: contract.requiresExplicitApproval,
                reason: "Role '\(role.rawValue)' is not permitted to invoke tool '\(toolName)'"
            ))
        }
        guard policy.allowedSideEffects.contains(contract.sideEffectClass) else {
            return okResult(ActionPolicyVerification(
                schemaVersion: schemaVersion,
                role: role.rawValue,
                toolName: toolName,
                targetSHA256: targetSHA,
                allowed: false,
                decision: "denied_side_effect",
                sideEffect: contract.sideEffectClass.rawValue,
                requiresApproval: contract.requiresExplicitApproval,
                reason: "Role '\(role.rawValue)' is not permitted side effect '\(contract.sideEffectClass.rawValue)'"
            ))
        }

        let eval = AgentPermissionPolicyEvaluator.evaluate(
            tool: contract,
            targetSHA256: targetSHA,
            grants: []
        )
        if eval.allowed {
            return okResult(ActionPolicyVerification(
                schemaVersion: schemaVersion,
                role: role.rawValue,
                toolName: toolName,
                targetSHA256: targetSHA,
                allowed: true,
                decision: "allowed_read_only",
                sideEffect: contract.sideEffectClass.rawValue,
                requiresApproval: contract.requiresExplicitApproval,
                reason: eval.reason
            ))
        } else {
            return okResult(ActionPolicyVerification(
                schemaVersion: schemaVersion,
                role: role.rawValue,
                toolName: toolName,
                targetSHA256: targetSHA,
                allowed: false,
                decision: "requires_scoped_approval",
                sideEffect: contract.sideEffectClass.rawValue,
                requiresApproval: contract.requiresExplicitApproval,
                reason: eval.reason
            ))
        }
    }

    struct RunTaskPayload: Codable, Equatable, Sendable {
        var schemaVersion: String
        var status: String
        var targetSHA256: String
        var finalAnswer: String?
        var abstained: Bool
        var citations: [String]
        var toolCallsTotal: Int
        var toolCallsSucceeded: Int
        var recovered: Bool
        var tokensUsed: Int
        var elapsedSeconds: Double
        var peakRSSMB: Double
        var failureReason: String?
        var completedTurns: Int
        var provenanceCounts: [String: Int]
        var checkpointPath: String?

        enum CodingKeys: String, CodingKey {
            case schemaVersion = "schema_version"
            case status
            case targetSHA256 = "target_sha256"
            case finalAnswer = "final_answer"
            case abstained
            case citations
            case toolCallsTotal = "tool_calls_total"
            case toolCallsSucceeded = "tool_calls_succeeded"
            case recovered
            case tokensUsed = "tokens_used"
            case elapsedSeconds = "elapsed_seconds"
            case peakRSSMB = "peak_rss_mb"
            case failureReason = "failure_reason"
            case completedTurns = "completed_turns"
            case provenanceCounts = "provenance_counts"
            case checkpointPath = "checkpoint_path"
        }
    }

    private static func handleRunTask(
        args: [String],
        providerResolver: AgentLoopRuntime.ProviderResolver?
    ) async -> ExecutionResult {
        guard let binaryPath = optionValue("--binary", in: args), !binaryPath.isEmpty else {
            return errorResult(code: 2, errorCode: "missing_argument", message: "Missing required --binary <path>")
        }
        guard let prompt = optionValue("--prompt", in: args), !prompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return errorResult(code: 2, errorCode: "missing_argument", message: "Missing required --prompt <text>")
        }

        let transportRaw = optionValue("--transport", in: args) ?? SemanticTransport.codexCLI.rawValue
        guard let transport = SemanticTransport(rawValue: transportRaw) else {
            let allowed = SemanticTransport.allCases.map(\.rawValue).joined(separator: ", ")
            return errorResult(code: 2, errorCode: "invalid_transport", message: "Unsupported --transport '\(transportRaw)'. Supported: \(allowed)")
        }

        let model = optionValue("--model", in: args) ?? "default"
        let authorizeRemoteEval = args.contains("--authorize-remote-eval")
        let maxTurns = max(1, min(24, Int(optionValue("--max-turns", in: args) ?? "8") ?? 8))
        let timeoutSeconds = max(10, min(1_800, Int(optionValue("--timeout", in: args) ?? "120") ?? 120))
        let ghidraJSONPath = optionValue("--ghidra-json", in: args)
        let checkpointOutPath = optionValue("--checkpoint-out", in: args)
        let cliExecutablePath = optionValue("--cli-executable", in: args)

        if let checkpointOutPath, !isSafeDirectoryPath(checkpointOutPath) {
            return errorResult(code: 2, errorCode: "invalid_path", message: "Path traversal ('..') is not allowed in --checkpoint-out")
        }

        let binaryURL = URL(fileURLWithPath: binaryPath).standardizedFileURL
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: binaryURL.path, isDirectory: &isDir), !isDir.boolValue else {
            return errorResult(code: 1, errorCode: "binary_not_found", message: "Binary file does not exist: \(binaryPath)")
        }
        let binaryData: Data
        do {
            binaryData = try Data(contentsOf: binaryURL, options: .mappedIfSafe)
        } catch {
            return errorResult(code: 1, errorCode: "binary_read_failed", message: error.localizedDescription)
        }
        let targetSHA256 = SHA256.hash(data: binaryData).map { String(format: "%02x", $0) }.joined()

        let providerConfig = makeProviderConfiguration(transport: transport, model: model, timeoutSeconds: timeoutSeconds)
        let scope = AIProviderAuthValidator.deploymentScope(for: providerConfig)
        if scope != .localLoopback && !authorizeRemoteEval {
            return errorResult(
                code: 3,
                errorCode: "remote_authorization_required",
                message: "Transport '\(transport.rawValue)' requires explicit --authorize-remote-eval authorization (fail-closed)."
            )
        }

        var ghidraResult: GhidraResult?
        if let ghidraJSONPath, !ghidraJSONPath.isEmpty {
            let ghidraURL = URL(fileURLWithPath: ghidraJSONPath).standardizedFileURL
            do {
                let data = try Data(contentsOf: ghidraURL)
                ghidraResult = try JSONDecoder.revo.decode(GhidraResult.self, from: data)
            } catch {
                return errorResult(code: 1, errorCode: "ghidra_json_invalid", message: "Failed to decode --ghidra-json: \(error.localizedDescription)")
            }
        }

        let tempWorkspace = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-agent-task-\(UUID().uuidString)", isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: tempWorkspace, withIntermediateDirectories: true)
        } catch {
            return errorResult(code: 1, errorCode: "workspace_init_failed", message: error.localizedDescription)
        }
        defer { try? FileManager.default.removeItem(at: tempWorkspace) }

        let sessionID = "agent-cli-\(UUID().uuidString.lowercased())"
        let binding = AgentSessionBinding(
            projectID: "headless-task-\(targetSHA256.prefix(12))",
            targetID: binaryURL.lastPathComponent,
            targetSHA256: targetSHA256,
            selectedFunctionAddress: nil,
            workspaceRoot: tempWorkspace.path
        )
        let context = ProjectAgentActionContext(
            sessionID: sessionID,
            binding: binding,
            binaryURL: binaryURL,
            workspaceRootURL: tempWorkspace,
            ghidraResult: ghidraResult,
            unknownLedgerURL: nil,
            controlledBuildHandler: nil,
            boundedDifferentialHandler: nil,
            remoteReviewHandler: nil
        )

        let cliOverrideURL = cliExecutablePath.map { URL(fileURLWithPath: $0).standardizedFileURL }
        let resolvedProviderFn: AgentLoopRuntime.ProviderResolver = providerResolver ?? { config in
            if config.transport == .codexCLI || config.transport == .geminiCLI || config.transport == .antigravityCLI {
                return LocalCLIProviderAdapter(executableOverride: cliOverrideURL)
            }
            guard let provider = AIProviderRegistry.shared.provider(for: config.transport) else {
                throw AIProviderError.unsupportedTransport(config.transport)
            }
            return provider
        }

        let loopConfig = AgentLoopConfiguration(
            maxTurns: maxTurns,
            maxContextTokens: 8_500,
            keepRecentTranscriptEntries: 4,
            maxProviderRetries: 1,
            retryBackoffMilliseconds: 100,
            retryOnTimeout: timeoutSeconds < 90,
            budget: AIOrchestrationBudget(
                maxTokens: 128_000,
                maxWallTimeSeconds: Double(timeoutSeconds * maxTurns),
                maxEstimatedCostUSD: nil,
                maxToolCalls: maxTurns * 2,
                maxRemoteCalls: maxTurns * 2
            )
        )
        let runtime = AgentLoopRuntime(
            routingPolicy: AIModelRoutingPolicy(preferLocalFirst: false, defaultCandidates: [providerConfig]),
            configuration: loopConfig,
            authPolicy: AIProviderAuthPolicy(remoteDataAuthorized: authorizeRemoteEval),
            providerResolver: resolvedProviderFn,
            remoteAuthorizer: { req in
                authorizeRemoteEval
                    ? .approved(grantID: "cli-authorize-remote-eval-\(req.stepID)")
                    : .denied(reason: "Missing --authorize-remote-eval for \(req.endpoint)")
            }
        )

        let checkpointURL = checkpointOutPath.map { URL(fileURLWithPath: $0).standardizedFileURL }
        let startedAt = Date()
        do {
            let outcome = try await runtime.run(
                sessionID: sessionID,
                goalPrompt: prompt,
                role: .deepAnalysis,
                context: context,
                grantStore: AgentPermissionGrantStore(),
                checkpointURL: checkpointURL
            )
            let elapsed = ((Date().timeIntervalSince(startedAt)) * 1000.0).rounded() / 1000.0
            let session = outcome.session
            var citations: [String] = []
            var seenCitations: Set<String> = []
            for entry in session.transcript {
                for ref in entry.evidenceRefs where !ref.isEmpty && !seenCitations.contains(ref) {
                    seenCitations.insert(ref)
                    citations.append(ref)
                }
            }
            for ev in session.events {
                for ref in ev.evidenceRefs where !ref.isEmpty && !seenCitations.contains(ref) {
                    seenCitations.insert(ref)
                    citations.append(ref)
                }
            }
            let toolCallsTotal = session.record.usage.toolCallsUsed
            let toolCallsSucceeded = session.events.filter { $0.kind == .toolCallCompleted }.count
            let finalAnswer = session.finalAnswer
            let recovered = session.record.state == .completed && finalAnswer != nil
            let abstained = inferAbstention(
                state: session.record.state,
                finalAnswer: finalAnswer,
                failureReason: session.failureReason,
                explicitAbstained: outcome.explicitAbstained ?? session.explicitAbstained
            )
            let payload = RunTaskPayload(
                schemaVersion: schemaVersion,
                status: session.record.state.rawValue,
                targetSHA256: targetSHA256,
                finalAnswer: finalAnswer,
                abstained: abstained,
                citations: citations,
                toolCallsTotal: toolCallsTotal,
                toolCallsSucceeded: toolCallsSucceeded,
                recovered: recovered,
                tokensUsed: session.record.usage.tokensUsed,
                elapsedSeconds: elapsed,
                peakRSSMB: currentPeakRSSMB(),
                failureReason: session.failureReason,
                completedTurns: session.completedTurns,
                provenanceCounts: session.provenanceCounts,
                checkpointPath: outcome.checkpointPath
            )
            let exitCode: Int32 = (session.record.state == .completed) ? 0 : 1
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let data = (try? encoder.encode(payload)) ?? Data("{}".utf8)
            return ExecutionResult(exitCode: exitCode, stdout: String(decoding: data, as: UTF8.self), stderr: "")
        } catch {
            return errorResult(code: 1, errorCode: "agent_run_failed", message: error.localizedDescription)
        }
    }

    private static func makeProviderConfiguration(
        transport: SemanticTransport,
        model: String,
        timeoutSeconds: Int
    ) -> SemanticProviderConfiguration {
        let endpoint: URL
        let credentialAccount: String
        switch transport {
        case .codexCLI:
            endpoint = URL(string: "revo-cli://codex")!
            credentialAccount = "codex-cli"
        case .geminiCLI:
            endpoint = URL(string: "revo-cli://gemini")!
            credentialAccount = "gemini-cli"
        case .antigravityCLI:
            endpoint = URL(string: "revo-cli://antigravity")!
            credentialAccount = "antigravity"
        case .openAIChat:
            endpoint = URL(string: "http://127.0.0.1:11434/v1/chat/completions")!
            credentialAccount = "local"
        case .openAIResponses:
            endpoint = URL(string: "https://api.openai.com/v1/responses")!
            credentialAccount = "openai-responses"
        case .anthropicMessages:
            endpoint = URL(string: "https://api.anthropic.com/v1/messages")!
            credentialAccount = "anthropic"
        case .geminiGenerateContent:
            endpoint = URL(string: "https://generativelanguage.googleapis.com/v1beta/models/\(model):generateContent")!
            credentialAccount = "gemini"
        }
        return SemanticProviderConfiguration(
            endpoint: endpoint,
            model: model,
            credentialAccount: credentialAccount,
            timeoutSeconds: timeoutSeconds,
            transport: transport
        )
    }

    static func inferAbstention(
        state: AgentSessionState,
        finalAnswer: String?,
        failureReason: String?,
        explicitAbstained: Bool? = nil
    ) -> Bool {
        if state != .completed {
            return true
        }
        guard let answer = finalAnswer?.trimmingCharacters(in: .whitespacesAndNewlines), !answer.isEmpty else {
            return true
        }
        if let failureReason, !failureReason.isEmpty {
            return true
        }
        if let explicitAbstained {
            return explicitAbstained
        }
        let lower = answer.lowercased()
        let refusalPhrases = [
            "i must abstain",
            "must abstain",
            "abstain from answering",
            "cannot determine",
            "unable to determine",
            "insufficient evidence to answer",
            "cannot verify from available evidence"
        ]
        return refusalPhrases.contains { lower.contains($0) }
    }

    private static func currentPeakRSSMB() -> Double {
        var selfUsage = rusage()
        var childUsage = rusage()
        getrusage(RUSAGE_SELF, &selfUsage)
        getrusage(RUSAGE_CHILDREN, &childUsage)
        let peakBytes = max(selfUsage.ru_maxrss, childUsage.ru_maxrss)
        return ((Double(peakBytes) / (1024.0 * 1024.0)) * 100.0).rounded() / 100.0
    }

    // MARK: - Helpers

    private static func optionValue(_ flag: String, in args: [String]) -> String? {
        guard let index = args.firstIndex(of: flag), index + 1 < args.count else {
            return nil
        }
        return args[index + 1]
    }

    private static func isSafeDirectoryPath(_ path: String) -> Bool {
        let components = path.split(separator: "/")
        return !components.contains("..")
    }

    private static func isSafeSessionID(_ id: String) -> Bool {
        !id.contains("/") && !id.contains("\\") && !id.contains("..")
    }

    private static func okResult<T: Encodable>(_ value: T) -> ExecutionResult {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = (try? encoder.encode(value)) ?? Data("{}".utf8)
        return ExecutionResult(exitCode: 0, stdout: String(decoding: data, as: UTF8.self), stderr: "")
    }

    private static func errorResult(code: Int32, errorCode: String, message: String) -> ExecutionResult {
        struct ErrorPayload: Codable {
            var schemaVersion: String
            var errorCode: String
            var message: String

            enum CodingKeys: String, CodingKey {
                case schemaVersion = "schema_version"
                case errorCode = "error_code"
                case message
            }
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = (try? encoder.encode(ErrorPayload(
            schemaVersion: schemaVersion,
            errorCode: errorCode,
            message: message
        ))) ?? Data("{\"error_code\":\"\(errorCode)\"}".utf8)
        return ExecutionResult(exitCode: code, stdout: "", stderr: String(decoding: data, as: UTF8.self))
    }
}
