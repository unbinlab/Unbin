import Foundation
import XCTest
@testable import RevoReverse

final class AgentLoopRuntimeTests: XCTestCase {

    private final class ScriptedUnifiedProvider: UnifiedAIProvider, @unchecked Sendable {
        let providerID: String
        var displayName: String { "Scripted Local Test Provider" }
        var supportedTransports: [SemanticTransport] { [.openAIChat] }
        private let responses: [Result<String, AIProviderError>]
        private var cursor = 0
        private(set) var callCount = 0

        init(providerID: String = "scripted-local", responses: [Result<String, AIProviderError>]) {
            self.providerID = providerID
            self.responses = responses
        }

        func capabilities(for configuration: SemanticProviderConfiguration) -> AIProviderCapabilities {
            AIProviderCapabilities(
                providerID: providerID,
                displayName: displayName,
                transport: configuration.transport,
                deploymentScope: .localLoopback,
                authModes: [.noneLoopback],
                supportsStructuredJSONSchema: true,
                supportsToolCalling: true,
                supportsModelDiscovery: false,
                supportsStreaming: false,
                requiresRemoteAuthorization: false,
                requiresAPIKey: false,
                maxRecommendedPromptBytes: 65_536
            )
        }

        func discoverModels(
            for configuration: SemanticProviderConfiguration,
            authPolicy: AIProviderAuthPolicy
        ) async throws -> AIModelDiscoveryReport {
            AIModelDiscoveryReport(
                providerID: providerID,
                transport: configuration.transport,
                deploymentScope: .localLoopback,
                models: [configuration.model],
                source: "test",
                warnings: []
            )
        }

        func complete(
            _ request: AIUnifiedRequest,
            authPolicy: AIProviderAuthPolicy
        ) async throws -> AIUnifiedResponse {
            callCount += 1
            let idx = min(cursor, max(0, responses.count - 1))
            cursor += 1
            switch responses[idx] {
            case .failure(let err):
                throw err
            case .success(let text):
                return AIUnifiedResponse(
                    providerID: providerID,
                    transport: request.configuration.transport,
                    deploymentScope: .localLoopback,
                    provenance: .testMock,
                    returnedModel: request.configuration.model,
                    rawText: text,
                    validatedJSONText: text,
                    estimatedInputTokens: 60,
                    estimatedOutputTokens: 40,
                    reportedUsage: SemanticTokenUsage(inputTokens: 60, outputTokens: 40, totalTokens: 100, reportingProtocol: "test"),
                    latencyMs: 5.0
                )
            }
        }
    }

    private func makeFixtureWorkspace(tag: String) throws -> (URL, ProjectAgentActionContext) {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-task276-\(tag)-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)

        let binaryURL = root.appendingPathComponent("sample.bin")
        try Data("UNBIN_LOOP_SAMPLE".utf8).write(to: binaryURL)

        let srcDir = root.appendingPathComponent("RecoveredCandidates")
        try FileManager.default.createDirectory(at: srcDir, withIntermediateDirectories: true)
        try "int helper(void) { return 42; }\n".write(
            to: srcDir.appendingPathComponent("helper.c"),
            atomically: true,
            encoding: .utf8
        )

        let sha = String(repeating: "c", count: 64)
        let binding = AgentSessionBinding(
            projectID: "proj-loop-276",
            targetID: "sample.bin",
            targetSHA256: sha,
            selectedFunctionAddress: "0x100001000",
            workspaceRoot: root.path
        )
        let context = ProjectAgentActionContext(
            sessionID: "sess-loop-276",
            binding: binding,
            binaryURL: binaryURL,
            workspaceRootURL: root,
            ghidraResult: nil,
            unknownLedgerURL: nil,
            controlledBuildHandler: { url in "syntax_ok:\(url.lastPathComponent)" },
            boundedDifferentialHandler: nil,
            remoteReviewHandler: nil
        )
        return (root, context)
    }

    private func localConfig(model: String = "local-loop-model") -> SemanticProviderConfiguration {
        SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
            model: model,
            credentialAccount: "unused",
            timeoutSeconds: 30,
            transport: .openAIChat
        )
    }

    func testMultiTurnLoopStreamsEventsPersistsSessionAndStripsChainOfThought() async throws {
        let (root, context) = try makeFixtureWorkspace(tag: "multiturn")
        defer { try? FileManager.default.removeItem(at: root) }

        let checkpointURL = root.appendingPathComponent("sessions/sess-1.json")
        let provider = ScriptedUnifiedProvider(responses: [
            .success(#"{"decision":"call_tool","action_summary":"<thinking>secret internal monologue</thinking>Inspect project overview","tool_name":"project.overview","arguments":{},"plan_steps":["Inspect overview","Summarize"]}"#),
            .success(#"{"decision":"final_answer","action_summary":"<thought>private reasoning</thought>Completed analysis","final_answer":"Target sample.bin inspected.","evidence_refs":["project:proj-loop-276"]}"#)
        ])

        let policy = AIModelRoutingPolicy(preferLocalFirst: true, defaultCandidates: [localConfig()])
        let runtime = AgentLoopRuntime(
            routingPolicy: policy,
            configuration: AgentLoopConfiguration(maxTurns: 5),
            providerResolver: { _ in provider }
        )

        var streamedKinds: [AgentRuntimeEventKind] = []
        let outcome = try await runtime.run(
            sessionID: "sess-1",
            goalPrompt: "Inspect sample.bin",
            context: context,
            checkpointURL: checkpointURL,
            onEvent: { streamedKinds.append($0.kind) }
        )

        XCTAssertEqual(outcome.session.record.state, .completed)
        XCTAssertEqual(outcome.session.completedTurns, 2)
        XCTAssertEqual(outcome.session.finalAnswer, "Target sample.bin inspected.")
        XCTAssertEqual(outcome.session.planSteps, ["Inspect overview", "Summarize"])
        XCTAssertTrue(streamedKinds.contains(.sessionStarted))
        XCTAssertTrue(streamedKinds.contains(.planUpdated))
        XCTAssertTrue(streamedKinds.contains(.toolCallStarted))
        XCTAssertTrue(streamedKinds.contains(.checkpointSaved))
        XCTAssertTrue(streamedKinds.contains(.sessionCompleted))

        let persistedText = try String(contentsOf: checkpointURL, encoding: .utf8)
        XCTAssertFalse(persistedText.contains("secret internal monologue"))
        XCTAssertFalse(persistedText.contains("private reasoning"))
        XCTAssertNotNil(outcome.session.record.checkpointDigestSHA256)
    }

    func testCancellationCheckpointsAndResumesCleanly() async throws {
        let (root, context) = try makeFixtureWorkspace(tag: "cancel-resume")
        defer { try? FileManager.default.removeItem(at: root) }

        let checkpointURL = root.appendingPathComponent("sessions/sess-resume.json")
        let token = ProcessCancellationToken()

        let firstProvider = ScriptedUnifiedProvider(responses: [
            .success(#"{"decision":"call_tool","action_summary":"Inspect overview","tool_name":"project.overview","arguments":{}}"#),
            .success(#"{"decision":"final_answer","action_summary":"Should not reach","final_answer":"Unreachable"}"#)
        ])
        let runtime1 = AgentLoopRuntime(
            routingPolicy: AIModelRoutingPolicy(defaultCandidates: [localConfig()]),
            providerResolver: { _ in firstProvider }
        )

        let cancelledOutcome = try await runtime1.run(
            sessionID: "sess-resume",
            goalPrompt: "Start and cancel after turn 1",
            context: context,
            checkpointURL: checkpointURL,
            cancellationToken: token,
            onEvent: { event in
                if event.kind == .checkpointSaved {
                    token.cancel()
                }
            }
        )
        XCTAssertEqual(cancelledOutcome.session.record.state, .cancelled)
        XCTAssertEqual(cancelledOutcome.session.completedTurns, 1)

        let resumeProvider = ScriptedUnifiedProvider(responses: [
            .success(#"{"decision":"final_answer","action_summary":"Resumed and finished","final_answer":"Resumed completion ok.","evidence_refs":["project:proj-loop-276"]}"#)
        ])
        let runtime2 = AgentLoopRuntime(
            routingPolicy: AIModelRoutingPolicy(defaultCandidates: [localConfig()]),
            providerResolver: { _ in resumeProvider }
        )

        let resumedOutcome = try await runtime2.resume(
            checkpointURL: checkpointURL,
            additionalUserInput: "Please finish now.",
            context: context
        )
        XCTAssertEqual(resumedOutcome.session.record.state, .completed)
        XCTAssertEqual(resumedOutcome.session.completedTurns, 2)
        XCTAssertEqual(resumedOutcome.session.finalAnswer, "Resumed completion ok.")
        XCTAssertTrue(resumedOutcome.session.events.contains { $0.kind == .sessionResumed })
    }

    func testBoundedRetriesProviderFallbackAndBudgetExhaustion() async throws {
        let (root, context) = try makeFixtureWorkspace(tag: "retry-budget")
        defer { try? FileManager.default.removeItem(at: root) }

        let primary = ScriptedUnifiedProvider(providerID: "primary", responses: [
            .failure(.rateLimited(retryAfterSeconds: 1)),
            .failure(.rateLimited(retryAfterSeconds: 1))
        ])
        let fallback = ScriptedUnifiedProvider(providerID: "fallback", responses: [
            .success(#"{"decision":"call_tool","action_summary":"Check overview","tool_name":"project.overview","arguments":{}}"#),
            .success(#"{"decision":"final_answer","action_summary":"Done","final_answer":"Done"}"#)
        ])

        let cfg1 = localConfig(model: "primary-model")
        let cfg2 = localConfig(model: "fallback-model")
        let runtime = AgentLoopRuntime(
            routingPolicy: AIModelRoutingPolicy(preferLocalFirst: true, defaultCandidates: [cfg1, cfg2]),
            configuration: AgentLoopConfiguration(
                maxTurns: 4,
                maxProviderRetries: 1,
                retryBackoffMilliseconds: 1,
                budget: AIOrchestrationBudget(maxTokens: 100, maxToolCalls: 4)
            ),
            providerResolver: { cfg in cfg.model == "primary-model" ? primary : fallback }
        )

        let outcome = try await runtime.run(
            sessionID: "sess-retry-budget",
            goalPrompt: "Test retry, fallback, and token budget exhaustion",
            context: context
        )

        XCTAssertEqual(primary.callCount, 2)
        XCTAssertEqual(fallback.callCount, 1)
        XCTAssertTrue(outcome.session.events.contains { $0.kind == .providerFallback })
        XCTAssertEqual(outcome.session.record.state, .budgetExhausted)
        XCTAssertTrue(outcome.session.events.contains { $0.kind == .budgetExhausted })
    }

    func testContextCompactionAndExpensiveActionDeduplication() async throws {
        let (root, context) = try makeFixtureWorkspace(tag: "compact-dedup")
        defer { try? FileManager.default.removeItem(at: root) }

        let grantStore = AgentPermissionGrantStore()
        grantStore.issueGrant(
            sideEffectClass: .controlledBuild,
            scope: .sessionOnly,
            targetSHA256: context.binding.targetSHA256
        )
        grantStore.issueGrant(
            sideEffectClass: .workspaceWrite,
            scope: .sessionOnly,
            targetSHA256: context.binding.targetSHA256
        )

        var buildExecutions = 0
        var ctx = context
        ctx.controlledBuildHandler = { url in
            buildExecutions += 1
            return "syntax_ok:\(url.lastPathComponent)#\(buildExecutions) " + String(repeating: "x", count: 800)
        }

        let provider = ScriptedUnifiedProvider(responses: [
            // 1. First expensive build -> executes
            .success(#"{"decision":"call_tool","action_summary":"Run syntax check #1","tool_name":"build.run_controlled_syntax_check","arguments":{"relative_source_path":"RecoveredCandidates/helper.c"}}"#),
            // 2. Duplicate expensive build with NO new input -> skipped!
            .success(#"{"decision":"call_tool","action_summary":"Run syntax check #2","tool_name":"build.run_controlled_syntax_check","arguments":{"relative_source_path":"RecoveredCandidates/helper.c"}}"#),
            // 3. Workspace write advances inputStateDigest
            .success(#"{"decision":"call_tool","action_summary":"Write note","tool_name":"source.write_candidate_note","arguments":{"relative_path":"note.md","content":"updated input state"}}"#),
            // 4. Expensive build after new input -> allowed again!
            .success(#"{"decision":"call_tool","action_summary":"Run syntax check #3","tool_name":"build.run_controlled_syntax_check","arguments":{"relative_source_path":"RecoveredCandidates/helper.c"}}"#),
            .success(#"{"decision":"final_answer","action_summary":"All done","final_answer":"Verified dedup and compaction."}"#)
        ])

        let runtime = AgentLoopRuntime(
            routingPolicy: AIModelRoutingPolicy(defaultCandidates: [localConfig()]),
            configuration: AgentLoopConfiguration(
                maxTurns: 6,
                maxContextTokens: 256,
                keepRecentTranscriptEntries: 2
            ),
            providerResolver: { _ in provider }
        )

        let outcome = try await runtime.run(
            sessionID: "sess-compact-dedup",
            goalPrompt: "Verify context compaction and expensive action deduplication",
            context: ctx,
            grantStore: grantStore
        )

        XCTAssertEqual(outcome.session.record.state, .completed)
        XCTAssertEqual(buildExecutions, 2, "Duplicate expensive action without new input must be skipped")
        XCTAssertTrue(outcome.session.events.contains { $0.errorCode == "duplicate_expensive_action_skipped" })
        XCTAssertTrue(outcome.session.events.contains { $0.kind == .contextCompacted })
    }

    func testAgentTurnJSONSchemaIsStrictAndParsesNullableCodexPayloads() throws {
        let schemaData = Data(AgentLoopRuntime.agentTurnJSONSchema.utf8)
        let schemaObj = try XCTUnwrap(JSONSerialization.jsonObject(with: schemaData) as? [String: Any])
        XCTAssertEqual(schemaObj["additionalProperties"] as? Bool, false)
        let props = try XCTUnwrap(schemaObj["properties"] as? [String: Any])
        let required = Set(try XCTUnwrap(schemaObj["required"] as? [String]))
        XCTAssertEqual(Set(props.keys), required)

        let argsSchema = try XCTUnwrap(props["arguments"] as? [String: Any])
        XCTAssertEqual(argsSchema["additionalProperties"] as? Bool, false)
        let argProps = try XCTUnwrap(argsSchema["properties"] as? [String: Any])
        let argReq = Set(try XCTUnwrap(argsSchema["required"] as? [String]))
        XCTAssertEqual(Set(argProps.keys), argReq)

        // Parse Codex-style nullable tool call payload
        let toolJSON = """
        {
          "decision": "call_tool",
          "action_summary": "Search parse functions",
          "tool_name": "evidence.search_functions",
          "arguments": {
            "subdirectory": null,
            "query": "parse",
            "limit": "10",
            "address_or_name": null,
            "status_filter": null,
            "relative_path": null,
            "content": null,
            "relative_output_path": null,
            "run_non_executing_checks": null,
            "relative_source_path": null,
            "case_label": null,
            "prompt_summary": null
          },
          "final_answer": null,
          "evidence_refs": null,
          "plan_steps": ["Search symbols"]
        }
        """
        let decision = try AgentLoopStepParser.parse(toolJSON)
        guard case .callTool(let action, _, let planSteps) = decision else {
            return XCTFail("Expected callTool")
        }
        XCTAssertEqual(action, .searchFunctions(query: "parse", limit: 10))
        XCTAssertEqual(planSteps, ["Search symbols"])

        // Parse final_answer with null arguments & null plan_steps
        let finalJSON = """
        {
          "decision": "final_answer",
          "action_summary": null,
          "tool_name": null,
          "arguments": null,
          "final_answer": "Found parse_value at 0x1000",
          "abstained": false,
          "evidence_refs": ["0x1000"],
          "plan_steps": null
        }
        """
        let finalTurn = try AgentLoopStepParser.parseTurn(finalJSON)
        guard case .finalAnswer(let ans, _, let refs) = finalTurn.decision else {
            return XCTFail("Expected finalAnswer")
        }
        XCTAssertEqual(ans, "Found parse_value at 0x1000")
        XCTAssertEqual(refs, ["0x1000"])
        XCTAssertEqual(finalTurn.explicitAbstained, false)
        XCTAssertFalse(AgentCLI.inferAbstention(
            state: .completed,
            finalAnswer: "The parser rejects unknown opcodes and refuses malformed headers.",
            failureReason: nil,
            explicitAbstained: nil
        ))
    }

    func testLocalCLIJSONRepairBoundsPromptWithin48KBAndNoTimeoutCascade() async throws {
        let (root, context) = try makeFixtureWorkspace(tag: "repair-bound")
        defer { try? FileManager.default.removeItem(at: root) }

        actor PromptLog {
            var prompts: [String] = []
            func append(_ p: String) { prompts.append(p) }
        }
        let log = PromptLog()
        let codexConfig = SemanticProviderConfiguration(
            endpoint: URL(string: "revo-cli://codex")!,
            model: "default",
            credentialAccount: "codex-cli",
            timeoutSeconds: 180,
            transport: .codexCLI
        )

        let adapter = LocalCLIProviderAdapter(
            codexRunner: { prompt, _, _, _, _, _ in
                await log.append(prompt)
                let count = await log.prompts.count
                if count == 1 {
                    return "NOT JSON " + String(repeating: "X", count: 400)
                }
                return #"{"decision":"final_answer","action_summary":"Done","tool_name":null,"arguments":null,"final_answer":"Recovered within 48KB prompt budget.","abstained":false,"evidence_refs":["sample.bin"],"plan_steps":null}"#
            }
        )

        let hugeGoal = "Analyze parser " + String(repeating: "A", count: 2_000)
        let runtime = AgentLoopRuntime(
            routingPolicy: AIModelRoutingPolicy(defaultCandidates: [codexConfig]),
            configuration: AgentLoopConfiguration(maxTurns: 3, maxProviderRetries: 1, retryOnTimeout: false),
            authPolicy: AIProviderAuthPolicy(remoteDataAuthorized: true),
            providerResolver: { _ in adapter },
            remoteAuthorizer: { _ in .approved(grantID: "test-grant") }
        )
        let outcome = try await runtime.run(goalPrompt: hugeGoal, context: context)
        XCTAssertEqual(outcome.session.record.state, .completed)
        XCTAssertEqual(outcome.explicitAbstained, false)
        let prompts = await log.prompts
        XCTAssertEqual(prompts.count, 2)
        XCTAssertLessThanOrEqual(prompts[1].utf8.count, 48_000)
        XCTAssertTrue(prompts[1].contains("[JSON Repair Request]"))

        // Verify retryOnTimeout=false stops after 1 attempt
        let timeoutProvider = ScriptedUnifiedProvider(responses: [.failure(.timeout(seconds: 180))])
        let noRetryRuntime = AgentLoopRuntime(
            routingPolicy: AIModelRoutingPolicy(defaultCandidates: [localConfig()]),
            configuration: AgentLoopConfiguration(maxTurns: 3, maxProviderRetries: 2, retryOnTimeout: false),
            providerResolver: { _ in timeoutProvider }
        )
        let timeoutOutcome = try await noRetryRuntime.run(goalPrompt: "Timeout check", context: context)
        XCTAssertEqual(timeoutOutcome.session.record.state, .failed)
        XCTAssertEqual(timeoutProvider.callCount, 1)
    }
}
