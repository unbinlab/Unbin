import CryptoKit
import Foundation
import XCTest
@testable import RevoReverse

private final class UncheckedWiringTestBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}

private final class M10ScriptedProvider: UnifiedAIProvider, @unchecked Sendable {
    let providerID: String
    let displayName = "M10 Scripted Provider"
    let supportedTransports: [SemanticTransport]
    private let delayNs: UInt64
    private let outcomes: [Result<String, AIProviderError>]
    private var cursor = 0
    private(set) var callCount = 0

    init(
        providerID: String = "m10-scripted",
        transports: [SemanticTransport] = [.openAIChat, .anthropicMessages, .geminiGenerateContent, .openAIResponses, .codexCLI],
        delayNs: UInt64 = 0,
        outcomes: [Result<String, AIProviderError>]
    ) {
        self.providerID = providerID
        self.supportedTransports = transports
        self.delayNs = delayNs
        self.outcomes = outcomes
    }

    func capabilities(for configuration: SemanticProviderConfiguration) -> AIProviderCapabilities {
        let scope = AIProviderAuthValidator.deploymentScope(for: configuration)
        return AIProviderCapabilities(
            providerID: providerID, displayName: displayName, transport: configuration.transport,
            deploymentScope: scope, authModes: [.noneLoopback], supportsStructuredJSONSchema: true,
            supportsToolCalling: true, supportsModelDiscovery: false, supportsStreaming: false,
            requiresRemoteAuthorization: scope != .localLoopback, requiresAPIKey: false, maxRecommendedPromptBytes: 65_536
        )
    }

    func discoverModels(for configuration: SemanticProviderConfiguration, authPolicy: AIProviderAuthPolicy) async throws -> AIModelDiscoveryReport {
        AIModelDiscoveryReport(
            providerID: providerID, transport: configuration.transport,
            deploymentScope: AIProviderAuthValidator.deploymentScope(for: configuration),
            models: [configuration.model], source: "m10-test", warnings: []
        )
    }

    func complete(_ request: AIUnifiedRequest, authPolicy: AIProviderAuthPolicy) async throws -> AIUnifiedResponse {
        callCount += 1
        if delayNs > 0 {
            try await Task.sleep(nanoseconds: delayNs)
        }
        if request.cancellationToken?.isCancelled == true {
            throw AIProviderError.cancelled
        }
        let idx = min(cursor, max(0, outcomes.count - 1))
        cursor += 1
        switch outcomes[idx] {
        case .failure(let err):
            throw err
        case .success(let text):
            return AIUnifiedResponse(
                providerID: providerID, transport: request.configuration.transport,
                deploymentScope: AIProviderAuthValidator.deploymentScope(for: request.configuration),
                provenance: .testMock, returnedModel: request.configuration.model,
                rawText: text, validatedJSONText: text, estimatedInputTokens: 20, estimatedOutputTokens: 15,
                reportedUsage: SemanticTokenUsage(inputTokens: 20, outputTokens: 15, totalTokens: 35, reportingProtocol: "m10-test"),
                latencyMs: 2.0
            )
        }
    }
}

final class M10AIChatWorkspaceWiringTests: XCTestCase {
    private func makeTempDir(tag: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-m10-\(tag)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func makeSampleProject(root: URL, binaryName: String = "demo.bin", sha256: String, facts: FileFacts? = nil) throws -> (StudyProject, URL) {
        let binURL = root.appendingPathComponent(binaryName)
        if !FileManager.default.fileExists(atPath: binURL.path) {
            try Data([0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00, 0x00, 0x00]).write(to: binURL)
        }
        let usedFacts = facts ?? FileFacts(
            name: binaryName, format: "Mach-O", platform: "macOS", bundleIdentifier: nil,
            architectures: ["arm64"], bytes: 8, sha256: sha256, imageUUID: nil, entryFileOffset: nil,
            encrypted: false, dependencies: [], resources: [], symbols: [],
            objectiveCClasses: [], objectiveCSelectors: [], warnings: []
        )
        let project = StudyProject(
            id: "proj-m10-\(UUID().uuidString.prefix(6))", name: binaryName, originalName: binaryName,
            sourcePath: binURL.path, createdAt: Date(), updatedAt: Date(),
            state: .completed, depth: .standard, stage: "Completed", stageDetail: "Done",
            completedStages: [], facts: usedFacts, evidence: []
        )
        return (project, binURL)
    }

    func testWiringResolvesAllTransportsTimeoutsAndDisplayInfo() {
        let suiteName = "unbin-m10-prefs-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        XCTAssertNil(WorkbenchAIChatWiring.resolveActiveProviderConfiguration(defaults: defaults))
        let offlineInfo = WorkbenchAIChatWiring.providerDisplayInfo(for: nil)
        XCTAssertEqual(offlineInfo.providerID, "offline")

        let cases: [(SemanticTransport, String, String, Int, Bool)] = [
            (.anthropicMessages, "https://api.anthropic.com/v1/messages", "claude-sonnet", 120, true),
            (.geminiGenerateContent, "https://generativelanguage.googleapis.com/v1beta/models", "gemini-2.5", 90, true),
            (.openAIResponses, "https://api.openai.com/v1/responses", "gpt-5", 150, true),
            (.codexCLI, "https://chatgpt.com/codex-cli", "codex-default", 900, true),
            (.openAIChat, "http://127.0.0.1:1234/v1/chat/completions", "qwen-local", 45, false)
        ]

        for (transport, endpoint, model, timeout, needsConsent) in cases {
            defaults.set(endpoint, forKey: SemanticProviderPreferences.endpointKey)
            defaults.set(model, forKey: SemanticProviderPreferences.modelKey)
            defaults.set(transport.rawValue, forKey: SemanticProviderPreferences.transportKey)
            defaults.set(timeout, forKey: SemanticProviderPreferences.timeoutKey)

            let cfg = WorkbenchAIChatWiring.resolveActiveProviderConfiguration(defaults: defaults)
            XCTAssertEqual(cfg?.transport, transport)
            XCTAssertEqual(cfg?.timeoutSeconds, timeout)
            XCTAssertEqual(cfg?.model, model)
            if let cfg {
                XCTAssertEqual(WorkbenchAIChatWiring.requiresRemoteConsent(for: cfg), needsConsent)
                let info = WorkbenchAIChatWiring.providerDisplayInfo(for: cfg)
                XCTAssertEqual(info.modelLabel, model)
                XCTAssertNotEqual(info.providerID, "offline")
            }
        }
    }

    func testRuntimeFailClosedRemoteAuthorizerAndTargetScopedGrant() async throws {
        let root = try makeTempDir(tag: "remote-auth")
        defer { try? FileManager.default.removeItem(at: root) }
        let sha = String(repeating: "a", count: 64)
        let (project, _) = try makeSampleProject(root: root, sha256: sha)
        let binding = WorkbenchAIChatContextBinding(
            projectID: project.id, projectName: project.name, targetID: project.name, targetSHA256: sha,
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil,
            boundEvidenceCount: 0, boundEvidenceIDs: []
        )
        let grantStore = AgentPermissionGrantStore()
        let remoteCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "https://api.anthropic.com/v1/messages")!,
            model: "claude-test", credentialAccount: "default", timeoutSeconds: 30, transport: .anthropicMessages
        )
        let actionCtx = WorkbenchAIChatWiring.makeActionContext(
            project: project, binding: binding, ghidraResult: nil, grantStore: grantStore, providerConfig: remoteCfg
        )
        let scripted = M10ScriptedProvider(outcomes: [
            .success(#"{"decision":"final_answer","action_summary":"ok","final_answer":"Authorized answer."}"#)
        ])
        let runtime = WorkbenchAIChatWiring.makeRuntime(
            routingPolicy: AIModelRoutingPolicy(preferLocalFirst: false, defaultCandidates: [remoteCfg]),
            grantStore: grantStore, targetSHA256: sha, providerResolver: { _ in scripted }
        )

        // Wrong SHA grant must still deny fail-closed.
        grantStore.issueGrant(sideEffectClass: .remoteModelCall, scope: .sessionOnly, targetSHA256: String(repeating: "b", count: 64))
        let denied = try await runtime.run(goalPrompt: "test remote", context: actionCtx, grantStore: grantStore)
        XCTAssertEqual(denied.session.record.state, .failed)
        XCTAssertEqual(scripted.callCount, 0)

        // Matching SHA .sessionOnly grant authorizes cleanly.
        grantStore.issueGrant(sideEffectClass: .remoteModelCall, scope: .sessionOnly, targetSHA256: sha)
        let allowed = try await runtime.run(goalPrompt: "test remote", context: actionCtx, grantStore: grantStore)
        XCTAssertEqual(allowed.session.record.state, .completed)
        XCTAssertEqual(allowed.session.finalAnswer, "Authorized answer.")
        XCTAssertEqual(scripted.callCount, 1)
    }

    func testActionContextWiresUnknownLedgerSyntaxCheckDiffGateAndRemoteReview() async throws {
        let root = try makeTempDir(tag: "action-delegates")
        defer { try? FileManager.default.removeItem(at: root) }

        let srcDir = root.appendingPathComponent("RecoveredCandidates", isDirectory: true)
        try FileManager.default.createDirectory(at: srcDir, withIntermediateDirectories: true)
        try "int helper(void) { return 7; }\n".write(to: srcDir.appendingPathComponent("ok.c"), atomically: true, encoding: .utf8)
        try "int bad(void) { return ; }\n".write(to: srcDir.appendingPathComponent("bad.c"), atomically: true, encoding: .utf8)
        try "#!/bin/sh\necho hi\n".write(to: srcDir.appendingPathComponent("bad.sh"), atomically: true, encoding: .utf8)

        let sha = String(repeating: "d", count: 64)
        let failedFn = GhidraFunction(
            name: "_missing", entryAddress: "0x100002000", imageRelativeOffset: "0x2000",
            signature: "void _missing(void)", bodyBytes: 16, thunk: false,
            decompilationStatus: "failed", calledAddresses: [], pseudocode: "/* DECOMPILATION FAILED */"
        )
        let ghidra = GhidraResult(
            schemaVersion: 1, program: "demo.bin", languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default", truncated: false, functions: [failedFn], sha256: sha
        )
        let (project, _) = try makeSampleProject(root: root, sha256: sha)
        let binding = WorkbenchAIChatContextBinding(
            projectID: project.id, projectName: project.name, targetID: project.name, targetSHA256: sha,
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil,
            boundEvidenceCount: 0, boundEvidenceIDs: []
        )
        let grantStore = AgentPermissionGrantStore()
        let remoteCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "https://api.openai.com/v1/chat/completions")!,
            model: "gpt-test", credentialAccount: "default", timeoutSeconds: 30, transport: .openAIChat
        )
        let reviewProvider = M10ScriptedProvider(outcomes: [.success("Remote review ok")])
        let ctx = WorkbenchAIChatWiring.makeActionContext(
            project: project, binding: binding, ghidraResult: ghidra,
            grantStore: grantStore, providerConfig: remoteCfg, providerOverride: reviewProvider
        )
        let executor = ProjectAgentActionExecutor(grantStore: grantStore)

        // 1. Unknown ledger seeded and readable; user edit preserved.
        let unknownsRes = executor.execute(.listUnknowns(statusFilter: nil), context: ctx)
        XCTAssertTrue(unknownsRes.succeeded)
        XCTAssertTrue(unknownsRes.payloadJSON.contains("derived-decompile-0x100002000"))
        let ledgerURL = try XCTUnwrap(ctx.unknownLedgerURL)
        try Data("{\"schema_version\":\"unbin.unknown-ledger.v1\",\"target_name\":\"custom\",\"target_sha256\":\"\(sha)\",\"entries\":[]}".utf8)
            .write(to: ledgerURL)
        _ = WorkbenchAIChatWiring.unknownLedgerURL(for: project, workspaceRoot: root, ghidraResult: ghidra)
        XCTAssertTrue(try String(contentsOf: ledgerURL, encoding: .utf8).contains("\"custom\""))

        // 2. Controlled clang -fsyntax-only check.
        grantStore.issueGrant(sideEffectClass: .controlledBuild, scope: .sessionOnly, targetSHA256: sha)
        XCTAssertTrue(executor.execute(.runControlledSyntaxCheck(relativeSourcePath: "RecoveredCandidates/ok.c"), context: ctx).succeeded)
        XCTAssertFalse(executor.execute(.runControlledSyntaxCheck(relativeSourcePath: "RecoveredCandidates/bad.c"), context: ctx).succeeded)
        XCTAssertFalse(executor.execute(.runControlledSyntaxCheck(relativeSourcePath: "RecoveredCandidates/bad.sh"), context: ctx).succeeded)

        // 3. Differential gate fails closed for non-eligible SHA mismatch binary.
        grantStore.issueGrant(sideEffectClass: .targetExecution, scope: .sessionOnly, targetSHA256: sha)
        let diffRes = executor.execute(.runBoundedDifferential(caseLabel: "[]"), context: ctx)
        XCTAssertFalse(diffRes.succeeded)

        // 4. Remote review fails closed without grant, succeeds off-MainActor with grant.
        let deniedReview = executor.execute(.requestRemoteReview(promptSummary: "Check"), context: ctx)
        XCTAssertFalse(deniedReview.succeeded)
        XCTAssertEqual(deniedReview.errorCode, "permission_denied")

        grantStore.issueGrant(sideEffectClass: .remoteModelCall, scope: .sessionOnly, targetSHA256: sha)
        let box = UncheckedWiringTestBox((executor, ctx))
        let approvedReview = await Task.detached {
            box.value.0.execute(.requestRemoteReview(promptSummary: "Check"), context: box.value.1)
        }.value
        XCTAssertTrue(approvedReview.succeeded, approvedReview.summary)
        XCTAssertTrue(approvedReview.payloadJSON.contains("Remote review ok"))
    }

    func testApprovalPauseSavesPendingActionAndResumesWithoutFingerprintPoisoning() async throws {
        let root = try makeTempDir(tag: "approval-resume")
        defer { try? FileManager.default.removeItem(at: root) }

        let srcDir = root.appendingPathComponent("RecoveredCandidates", isDirectory: true)
        try FileManager.default.createDirectory(at: srcDir, withIntermediateDirectories: true)
        try "int check(void) { return 1; }\n".write(to: srcDir.appendingPathComponent("check.c"), atomically: true, encoding: .utf8)

        let sha = String(repeating: "e", count: 64)
        let (project, _) = try makeSampleProject(root: root, sha256: sha)
        let binding = WorkbenchAIChatContextBinding(
            projectID: project.id, projectName: project.name, targetID: project.name, targetSHA256: sha,
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil,
            boundEvidenceCount: 0, boundEvidenceIDs: []
        )
        let grantStore = AgentPermissionGrantStore()
        let localCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
            model: "local-test", credentialAccount: "unused", timeoutSeconds: 30, transport: .openAIChat
        )
        let actionCtx = WorkbenchAIChatWiring.makeActionContext(
            project: project, binding: binding, ghidraResult: nil, grantStore: grantStore, providerConfig: localCfg
        )
        let checkpointURL = WorkbenchAIChatWiring.checkpointURL(for: root)
        let provider = M10ScriptedProvider(outcomes: [
            .success(#"{"decision":"call_tool","action_summary":"Syntax check candidate","tool_name":"build.run_controlled_syntax_check","arguments":{"relative_source_path":"RecoveredCandidates/check.c"}}"#),
            .success(#"{"decision":"final_answer","action_summary":"Completed after approval","final_answer":"Syntax verified."}"#)
        ])
        let runtime = WorkbenchAIChatWiring.makeRuntime(
            routingPolicy: AIModelRoutingPolicy(preferLocalFirst: true, defaultCandidates: [localCfg]),
            grantStore: grantStore, targetSHA256: sha, providerResolver: { _ in provider }
        )

        let paused = try await runtime.run(
            sessionID: "sess-approve", goalPrompt: "Verify check.c",
            context: actionCtx, grantStore: grantStore, checkpointURL: checkpointURL
        )
        XCTAssertEqual(paused.session.record.state, .awaitingApproval)
        XCTAssertEqual(paused.session.completedTurns, 0)
        XCTAssertNotNil(paused.session.pendingApprovalAction)
        XCTAssertTrue(paused.session.executedExpensiveFingerprints.isEmpty)

        // Issue single-action grant and resume: tool must NOT be skipped by deduplicator.
        grantStore.issueGrant(sideEffectClass: .controlledBuild, scope: .singleAction, targetSHA256: sha)
        let resumed = try await runtime.resume(
            checkpointURL: checkpointURL, additionalUserInput: nil, context: actionCtx, grantStore: grantStore
        )
        XCTAssertEqual(resumed.session.record.state, .completed)
        XCTAssertEqual(resumed.session.finalAnswer, "Syntax verified.")
        XCTAssertNil(resumed.session.pendingApprovalAction)
        XCTAssertTrue(resumed.session.events.contains { $0.kind == .approvalResolved })
        XCTAssertFalse(resumed.session.events.contains { $0.errorCode == "duplicate_expensive_action_skipped" })
    }

    @MainActor
    func testCheckpointRestoreFiltersEphemeralGrantsAndMapsRunningToPaused() throws {
        let root = try makeTempDir(tag: "restore-checkpoint")
        defer { try? FileManager.default.removeItem(at: root) }

        let sha = String(repeating: "f", count: 64)
        let grantStore = AgentPermissionGrantStore()
        grantStore.issueGrant(sideEffectClass: .workspaceWrite, scope: .projectScoped, targetSHA256: sha)
        grantStore.issueGrant(sideEffectClass: .controlledBuild, scope: .sessionOnly, targetSHA256: sha)
        grantStore.issueGrant(sideEffectClass: .remoteModelCall, scope: .singleAction, targetSHA256: sha)

        let binding = AgentSessionBinding(
            projectID: "proj-restore", targetID: "app.bin", targetSHA256: sha,
            selectedFunctionAddress: "0x1000", workspaceRoot: root.path
        )
        let record = AgentSessionRecord(
            sessionID: "chat-proj-restore", binding: binding, state: .running,
            role: .deepAnalysis, budget: AIOrchestrationBudget(),
            usage: AIOrchestrationUsage(tokensUsed: 140, estimatedCostUSD: 0.01, elapsedSeconds: 1.2, toolCallsUsed: 2, remoteCallsUsed: 0),
            activeGrants: grantStore.allGrants
        )
        let session = AgentPersistedSession(
            record: record, goalPrompt: "Goal", inputStateDigest: "dig",
            planSteps: ["Step 1", "Step 2"],
            transcript: [
                AgentLoopTranscriptEntry(turnIndex: 0, role: "user", actionSummary: "user", toolName: nil, content: "[Bound Context]\nproject_id=proj-restore\n[User Request]\nInspect main", evidenceRefs: [], estimatedTokens: 10, isCompactedSummary: false),
                AgentLoopTranscriptEntry(turnIndex: 1, role: "assistant", actionSummary: "done", toolName: nil, content: "Partial summary", evidenceRefs: ["fn:0x1000"], estimatedTokens: 12, isCompactedSummary: false)
            ],
            events: [], executedExpensiveFingerprints: [], completedTurns: 1,
            finalAnswer: nil, failureReason: nil, provenanceCounts: ["test_mock": 1]
        )
        let cpURL = WorkbenchAIChatWiring.checkpointURL(for: root)
        _ = try AgentSessionPersistenceStore.save(session, to: cpURL)

        let wrongCtrl = WorkbenchAIChatController(context: WorkbenchAIChatContextBinding(
            projectID: "other-proj", projectName: "Other", targetID: "Other", targetSHA256: sha,
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil, boundEvidenceCount: 0, boundEvidenceIDs: []
        ))
        XCTAssertFalse(wrongCtrl.restoreCheckpointIfAvailable(from: cpURL, expectedProjectID: "other-proj", expectedTargetSHA256: sha))

        let ctrl = WorkbenchAIChatController(context: WorkbenchAIChatContextBinding(
            projectID: "proj-restore", projectName: "app.bin", targetID: "app.bin", targetSHA256: sha,
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil, boundEvidenceCount: 0, boundEvidenceIDs: []
        ))
        XCTAssertTrue(ctrl.restoreCheckpointIfAvailable(from: cpURL, expectedProjectID: "proj-restore", expectedTargetSHA256: sha))
        XCTAssertEqual(ctrl.sessionState, .paused)
        XCTAssertTrue(ctrl.canResumeSession)
        XCTAssertEqual(ctrl.completedTurns, 1)
        XCTAssertEqual(ctrl.usage.tokensUsed, 140)
        XCTAssertEqual(ctrl.messages.first?.text, "Inspect main")
        XCTAssertEqual(ctrl.grantStore.allGrants.count, 1)
        XCTAssertEqual(ctrl.grantStore.allGrants.first?.scope, .projectScoped)
    }

    @MainActor
    func testCancellationPreventsLateMutationAndLinearElapsedSeconds() async throws {
        let root = try makeTempDir(tag: "cancel-elapsed")
        defer { try? FileManager.default.removeItem(at: root) }
        let sha = String(repeating: "1", count: 64)
        let (project, _) = try makeSampleProject(root: root, sha256: sha)
        let chatBinding = WorkbenchAIChatContextBinding(
            projectID: project.id, projectName: project.name, targetID: project.name, targetSHA256: sha,
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil, boundEvidenceCount: 0, boundEvidenceIDs: []
        )
        let controller = WorkbenchAIChatController(context: chatBinding)
        let localCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
            model: "local", credentialAccount: "unused", timeoutSeconds: 30, transport: .openAIChat
        )
        let actionCtx = WorkbenchAIChatWiring.makeActionContext(
            project: project, binding: chatBinding, ghidraResult: nil, grantStore: controller.grantStore, providerConfig: localCfg
        )

        let delayedProvider = M10ScriptedProvider(delayNs: 120_000_000, outcomes: [
            .success(#"{"decision":"final_answer","action_summary":"late","final_answer":"Stale answer"}"#)
        ])
        let cancelRuntime = WorkbenchAIChatWiring.makeRuntime(
            routingPolicy: AIModelRoutingPolicy(defaultCandidates: [localCfg]),
            grantStore: controller.grantStore, targetSHA256: sha, providerResolver: { _ in delayedProvider }
        )
        let task = Task {
            await controller.sendPrompt("Cancel me", runtime: cancelRuntime, actionContext: actionCtx)
        }
        controller.registerActiveTask(task)
        try await Task.sleep(nanoseconds: 20_000_000)
        controller.cancelActiveRun()
        await task.value
        try await Task.sleep(nanoseconds: 140_000_000)
        XCTAssertEqual(controller.sessionState, .cancelled)
        XCTAssertFalse(controller.isRunning)
        XCTAssertFalse(controller.messages.contains { $0.role == .assistant })
    }

    func testLinearElapsedSecondsAccountingAcrossMultiTurnLoop() async throws {
        let root = try makeTempDir(tag: "linear-elapsed")
        defer { try? FileManager.default.removeItem(at: root) }
        let sha = String(repeating: "2", count: 64)
        let (project, _) = try makeSampleProject(root: root, sha256: sha)
        let chatBinding = WorkbenchAIChatContextBinding(
            projectID: project.id, projectName: project.name, targetID: project.name, targetSHA256: sha,
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil, boundEvidenceCount: 0, boundEvidenceIDs: []
        )
        let grantStore = AgentPermissionGrantStore()
        let localCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
            model: "local", credentialAccount: "unused", timeoutSeconds: 30, transport: .openAIChat
        )
        let actionCtx = WorkbenchAIChatWiring.makeActionContext(
            project: project, binding: chatBinding, ghidraResult: nil, grantStore: grantStore, providerConfig: localCfg
        )
        let multiProvider = M10ScriptedProvider(delayNs: 25_000_000, outcomes: [
            .success(#"{"decision":"call_tool","action_summary":"t1","tool_name":"project.overview","arguments":{}}"#),
            .success(#"{"decision":"call_tool","action_summary":"t2","tool_name":"static.inspect_format","arguments":{}}"#),
            .success(#"{"decision":"call_tool","action_summary":"t3","tool_name":"build.evaluate_cross_feasibility","arguments":{}}"#),
            .success(#"{"decision":"final_answer","action_summary":"done","final_answer":"Done"}"#)
        ])
        let linearRuntime = WorkbenchAIChatWiring.makeRuntime(
            routingPolicy: AIModelRoutingPolicy(defaultCandidates: [localCfg]),
            grantStore: grantStore, targetSHA256: sha,
            providerResolver: { _ in multiProvider }
        )
        let outcome = try await linearRuntime.run(goalPrompt: "4 turns", context: actionCtx)
        XCTAssertEqual(outcome.session.completedTurns, 4)
        XCTAssertLessThan(outcome.session.record.usage.elapsedSeconds, 1.0)
    }

    func testRawFunctionResolverIgnoresDifferentSelectionAndNormalizesHex() {
        let fnA = GhidraFunction(
            name: "_fn_a", entryAddress: "0x100001000", imageRelativeOffset: "0x1000",
            signature: "void _fn_a(void)", bodyBytes: 32, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "void _fn_a(void) {}"
        )
        let fnB = GhidraFunction(
            name: "_fn_b", entryAddress: "0x100003f20", imageRelativeOffset: "0x3f20",
            signature: "void _fn_b(void)", bodyBytes: 32, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "void _fn_b(void) {}"
        )
        let analysis = GhidraResult(
            schemaVersion: 1, program: "demo", languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default", truncated: false, functions: [fnA, fnB], sha256: "deadbeef"
        )
        let resolved = WorkbenchAIChatWiring.resolveRawFunction(
            entryAddress: "0x00100003F20", in: analysis, selectedFunction: fnA
        )
        XCTAssertEqual(resolved?.entryAddress, fnB.entryAddress)
        let fallback = WorkbenchAIChatWiring.resolveRawFunction(
            entryAddress: "", in: analysis, selectedFunction: fnA
        )
        XCTAssertEqual(fallback?.entryAddress, fnA.entryAddress)
    }

    @MainActor
    func testAIProviderErrorsHaveZeroHanInEnglishAndStructuredFallbackFlag() async {
        let prev = AppLanguage.current
        UnbinL10n.setLanguage(.en)
        defer { UnbinL10n.setLanguage(prev) }

        let allErrors: [AIProviderError] = [
            .invalidConfiguration("bad"), .remoteAuthorizationRequired(endpoint: "https://x.test"),
            .missingCredential(account: "acct"), .insecureRemoteEndpoint("http://x.test"),
            .unsupportedTransport(.openAIChat), .cliNotInstalled("codex"),
            .authenticationFailed(statusCode: 401), .rateLimited(retryAfterSeconds: 5),
            .rateLimited(retryAfterSeconds: nil), .httpError(statusCode: 500, redactedMessage: "err"),
            .timeout(seconds: 30), .cancelled, .responseTooLarge(limitBytes: 1024),
            .invalidStructuredOutput("bad json"), .providerUnavailable("down")
        ]
        for err in allErrors {
            let text = err.errorDescription ?? ""
            XCTAssertFalse(text.isEmpty)
            XCTAssertNil(text.range(of: "\\p{Han}", options: .regularExpression), "Unexpected Han in EN error: \(text)")
        }

        let binding = WorkbenchAIChatContextBinding(
            projectID: "p-en", projectName: "p", targetID: "p", targetSHA256: String(repeating: "a", count: 64),
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil, boundEvidenceCount: 0, boundEvidenceIDs: []
        )
        let ctrl = WorkbenchAIChatController(context: binding)
        let remoteCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "https://api.openai.com/v1/chat/completions")!,
            model: "gpt", credentialAccount: "default", timeoutSeconds: 30, transport: .openAIChat
        )
        let runtime = WorkbenchAIChatWiring.makeRuntime(
            routingPolicy: AIModelRoutingPolicy(defaultCandidates: [remoteCfg]),
            grantStore: ctrl.grantStore, targetSHA256: binding.targetSHA256
        )
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory())
        let ctx = ProjectAgentActionContext(
            sessionID: "s-en",
            binding: AgentSessionBinding(projectID: "p-en", targetID: "p", targetSHA256: binding.targetSHA256),
            binaryURL: tmp.appendingPathComponent("p"), workspaceRootURL: tmp
        )
        await ctrl.sendPrompt("test auth failure", runtime: runtime, actionContext: ctx)
        XCTAssertEqual(ctrl.sessionState, .failed)
        XCTAssertTrue(ctrl.hasOfflineFallback)
        XCTAssertNil(ctrl.failureReason?.range(of: "\\p{Han}", options: .regularExpression))
    }

    @MainActor
    func testWorkbenchReviewProposalsHexNormalizationAcrossLifecycle() throws {
        let root = try makeTempDir(tag: "proposal-hex")
        defer { try? FileManager.default.removeItem(at: root) }

        let store = ProjectStore(root: root)
        let fn = GhidraFunction(
            name: "FUN_100003f20", entryAddress: "0x100003f20", imageRelativeOffset: "0x3f20",
            signature: "int FUN_100003f20(void)", bodyBytes: 24, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "int FUN_100003f20(void) { return 0; }"
        )
        let ghidra = GhidraResult(
            schemaVersion: 1, program: "demo", languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default", truncated: false, functions: [fn], sha256: "abc"
        )
        let (project, _) = try makeSampleProject(root: root, sha256: "abc")
        try store.saveAnnotation(WorkbenchAnnotation(
            projectID: project.id, targetAddress: "0x00100003F20",
            originalName: fn.name, customName: "", note: "initial note"
        ))

        let commentProp = try WorkbenchReviewService.createProposal(
            project: project, ghidraResult: ghidra, targetAddress: "0x00100003F20",
            kind: .addComment, proposedValue: "updated note", rationale: "better", origin: .userManual, store: store
        )
        XCTAssertEqual(commentProp.originalValue, "initial note")

        let polishProp = try WorkbenchReviewService.createProposal(
            project: project, ghidraResult: ghidra, targetAddress: "0x00100003F20",
            kind: .polishPseudocode, proposedValue: "int check(void) { return 0; }", rationale: "clean", origin: .userManual, store: store
        )
        _ = try WorkbenchReviewService.accept(proposalID: polishProp.id, projectID: project.id, ghidraResult: ghidra, store: store)

        var paddedProp = polishProp
        paddedProp.targetAddress = "0x00100003F20"
        paddedProp.status = .accepted
        let effective = WorkbenchReviewService.effectivePseudocode(for: fn, proposals: [paddedProp])
        XCTAssertTrue(effective.isPolished)

        _ = try WorkbenchReviewService.undo(proposalID: polishProp.id, projectID: project.id, ghidraResult: ghidra, store: store)
        let afterUndo = try store.proposals(forProjectID: project.id)
        XCTAssertEqual(afterUndo.first(where: { $0.id == polishProp.id })?.status, .reverted)
    }

    @MainActor
    func testM10Iteration2ValidateProviderENZeroHanAndPaddedHexResolver() async throws {
        let prev = AppLanguage.current
        UnbinL10n.setLanguage(.en)
        defer { UnbinL10n.setLanguage(prev) }

        let badPathCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:1234/wrong/path")!,
            model: "local", credentialAccount: "default", timeoutSeconds: 30, transport: .openAIChat
        )
        XCTAssertThrowsError(try SemanticAnalysisSkill.validateProvider(badPathCfg)) { error in
            XCTAssertNil(error.localizedDescription.range(of: "\\p{Han}", options: .regularExpression))
        }

        let binding = WorkbenchAIChatContextBinding(
            projectID: "p-val", projectName: "p", targetID: "p", targetSHA256: String(repeating: "c", count: 64),
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil, boundEvidenceCount: 0, boundEvidenceIDs: []
        )
        let ctrl = WorkbenchAIChatController(context: binding)
        let tmp = try makeTempDir(tag: "en-validate")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let ctx = ProjectAgentActionContext(
            sessionID: "s-val",
            binding: AgentSessionBinding(projectID: "p-val", targetID: "p", targetSHA256: binding.targetSHA256),
            binaryURL: tmp.appendingPathComponent("p"), workspaceRootURL: tmp
        )
        let runtime = WorkbenchAIChatWiring.makeRuntime(
            routingPolicy: AIModelRoutingPolicy(preferLocalFirst: true, defaultCandidates: [badPathCfg]),
            grantStore: ctrl.grantStore, targetSHA256: binding.targetSHA256
        )
        await ctrl.sendPrompt("test invalid path", runtime: runtime, actionContext: ctx)
        XCTAssertEqual(ctrl.sessionState, .failed)
        XCTAssertNil(ctrl.failureReason?.range(of: "\\p{Han}", options: .regularExpression), ctrl.failureReason ?? "")

        let fn = GhidraFunction(
            name: "_padded_target", entryAddress: "0x1000", imageRelativeOffset: "0x1000",
            signature: "void _padded_target(void)", bodyBytes: 16, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "void _padded_target(void) {}"
        )
        let analysis = GhidraResult(
            schemaVersion: 1, program: "demo", languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default", truncated: false, functions: [fn], sha256: "abc"
        )
        for ref in ["0x001000", "fn:0x001000"] {
            let action = WorkbenchAIChatReferenceResolver.resolve(reference: ref, analysis: analysis, browserData: nil)
            XCTAssertEqual(action, .openRawFunctionSource(entryAddress: "0x1000", offset: "0x1000"))
        }
    }

    func testM10Iteration2SymlinkEscapeAndEmptySHAGrantRejected() async throws {
        let root = try makeTempDir(tag: "symlink-ws")
        let outside = try makeTempDir(tag: "symlink-out")
        defer {
            try? FileManager.default.removeItem(at: root)
            try? FileManager.default.removeItem(at: outside)
        }

        let outsideFile = outside.appendingPathComponent("outside.c")
        try "int ext(void) { return 9; }\n".write(to: outsideFile, atomically: true, encoding: .utf8)
        let candidatesDir = root.appendingPathComponent("RecoveredCandidates", isDirectory: true)
        try FileManager.default.createDirectory(at: candidatesDir, withIntermediateDirectories: true)
        let escapedFileLink = candidatesDir.appendingPathComponent("symlink_out.c")
        try FileManager.default.createSymbolicLink(at: escapedFileLink, withDestinationURL: outsideFile)
        let escapedDirLink = root.appendingPathComponent("escape_dir")
        try FileManager.default.createSymbolicLink(at: escapedDirLink, withDestinationURL: outside)
        let danglingLink = candidatesDir.appendingPathComponent("dangling_out.c")
        try FileManager.default.createSymbolicLink(at: danglingLink, withDestinationURL: outside.appendingPathComponent("missing.c"))

        let sha = String(repeating: "d", count: 64)
        let (project, _) = try makeSampleProject(root: root, sha256: sha)
        let binding = WorkbenchAIChatContextBinding(
            projectID: project.id, projectName: project.name, targetID: project.name, targetSHA256: sha,
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil, boundEvidenceCount: 0, boundEvidenceIDs: []
        )
        let grantStore = AgentPermissionGrantStore()
        let ctx = WorkbenchAIChatWiring.makeActionContext(
            project: project, binding: binding, ghidraResult: nil, grantStore: grantStore, providerConfig: nil
        )
        let executor = ProjectAgentActionExecutor(grantStore: grantStore)

        // Empty SHA grant must NOT authorize privileged actions for target SHA.
        grantStore.issueGrant(sideEffectClass: .controlledBuild, scope: .sessionOnly, targetSHA256: "")
        grantStore.issueGrant(sideEffectClass: .workspaceWrite, scope: .sessionOnly, targetSHA256: "")
        grantStore.issueGrant(sideEffectClass: .remoteModelCall, scope: .sessionOnly, targetSHA256: "")
        XCTAssertTrue(grantStore.activeGrants(targetSHA256: sha).isEmpty)
        XCTAssertEqual(executor.execute(.runControlledSyntaxCheck(relativeSourcePath: "RecoveredCandidates/symlink_out.c"), context: ctx).errorCode, "permission_denied")

        let emptyRemoteRuntime = WorkbenchAIChatWiring.makeRuntime(
            routingPolicy: AIModelRoutingPolicy(preferLocalFirst: false, defaultCandidates: [
                SemanticProviderConfiguration(endpoint: URL(string: "https://api.openai.com/v1/chat/completions")!, model: "gpt", credentialAccount: "default", timeoutSeconds: 30)
            ]),
            grantStore: grantStore, targetSHA256: sha
        )
        let remoteDenied = try await emptyRemoteRuntime.run(goalPrompt: "test empty sha", context: ctx, grantStore: grantStore)
        XCTAssertEqual(remoteDenied.session.record.state, .failed)

        // With valid matching SHA grants, symlink escapes must still be rejected.
        grantStore.issueGrant(sideEffectClass: .controlledBuild, scope: .sessionOnly, targetSHA256: sha)
        grantStore.issueGrant(sideEffectClass: .workspaceWrite, scope: .sessionOnly, targetSHA256: sha)
        let checkEscaped = executor.execute(.runControlledSyntaxCheck(relativeSourcePath: "RecoveredCandidates/symlink_out.c"), context: ctx)
        XCTAssertFalse(checkEscaped.succeeded)
        XCTAssertEqual(checkEscaped.errorCode, "execution_failed")
        let writeEscaped = executor.execute(.writeCandidateNote(relativePath: "../escape_dir/pwn.c", content: "x"), context: ctx)
        XCTAssertFalse(writeEscaped.succeeded)
        let writeViaDirSymlink = executor.execute(.exportEvidenceBundle(relativeOutputPath: "escape_dir/bundle.json"), context: ctx)
        XCTAssertFalse(writeViaDirSymlink.succeeded)
        let writeDangling = executor.execute(.writeCandidateNote(relativePath: "dangling_out.c", content: "x"), context: ctx)
        XCTAssertFalse(writeDangling.succeeded)
        XCTAssertThrowsError(try ctx.controlledBuildHandler?(escapedFileLink))
    }

    @MainActor
    func testM10Iteration2DenyResumeToolCountAndDeclineConsentState() async throws {
        let root = try makeTempDir(tag: "deny-resume")
        defer { try? FileManager.default.removeItem(at: root) }
        let srcDir = root.appendingPathComponent("RecoveredCandidates", isDirectory: true)
        try FileManager.default.createDirectory(at: srcDir, withIntermediateDirectories: true)
        try "int ok(void) { return 1; }\n".write(to: srcDir.appendingPathComponent("ok.c"), atomically: true, encoding: .utf8)

        let sha = String(repeating: "7", count: 64)
        let (project, _) = try makeSampleProject(root: root, sha256: sha)
        let binding = WorkbenchAIChatContextBinding(
            projectID: project.id, projectName: project.name, targetID: project.name, targetSHA256: sha,
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil, boundEvidenceCount: 0, boundEvidenceIDs: []
        )
        let controller = WorkbenchAIChatController(context: binding)
        let localCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
            model: "local-test", credentialAccount: "unused", timeoutSeconds: 30, transport: .openAIChat
        )
        let actionCtx = WorkbenchAIChatWiring.makeActionContext(
            project: project, binding: binding, ghidraResult: nil, grantStore: controller.grantStore, providerConfig: localCfg
        )
        let cpURL = WorkbenchAIChatWiring.checkpointURL(for: root)
        let provider = M10ScriptedProvider(outcomes: [
            .success(#"{"decision":"call_tool","action_summary":"Syntax check","tool_name":"build.run_controlled_syntax_check","arguments":{"relative_source_path":"RecoveredCandidates/ok.c"}}"#),
            .success(#"{"decision":"final_answer","action_summary":"Done","final_answer":"Verified ok.c."}"#)
        ])
        let runtime = WorkbenchAIChatWiring.makeRuntime(
            routingPolicy: AIModelRoutingPolicy(preferLocalFirst: true, defaultCandidates: [localCfg]),
            grantStore: controller.grantStore, targetSHA256: sha, providerResolver: { _ in provider }
        )

        await controller.sendPrompt("check ok.c", runtime: runtime, actionContext: actionCtx, checkpointURL: cpURL)
        try await Task.sleep(nanoseconds: 20_000_000)
        XCTAssertEqual(controller.sessionState, .awaitingApproval)
        XCTAssertEqual(controller.pendingApprovals.count, 1)
        XCTAssertEqual(controller.usage.toolCallsUsed, 0)

        // Deny -> Resume without new user input must repopulate pendingApprovals cleanly.
        controller.denyPending(approvalID: controller.pendingApprovals[0].id)
        XCTAssertEqual(controller.sessionState, .paused)
        XCTAssertTrue(controller.pendingApprovals.isEmpty)

        await controller.resumeCheckpoint(runtime: runtime, actionContext: actionCtx, checkpointURL: cpURL, additionalUserInput: nil)
        try await Task.sleep(nanoseconds: 20_000_000)
        XCTAssertEqual(controller.sessionState, .awaitingApproval)
        XCTAssertEqual(controller.pendingApprovals.count, 1)
        XCTAssertEqual(controller.usage.toolCallsUsed, 0)

        // Approve once -> Resume executes tool once with toolCallsUsed == 1.
        _ = controller.approvePending(approvalID: controller.pendingApprovals[0].id, scope: .singleAction)
        await controller.resumeCheckpoint(runtime: runtime, actionContext: actionCtx, checkpointURL: cpURL, additionalUserInput: nil)
        XCTAssertEqual(controller.sessionState, .completed)
        XCTAssertEqual(controller.usage.toolCallsUsed, 1)
        XCTAssertTrue(controller.pendingApprovals.isEmpty)

        // Decline consent state & transport preference sync.
        let freshCtrl = WorkbenchAIChatController(context: binding)
        WorkbenchAIChatWiring.applyRemoteConsentDeclined(to: freshCtrl)
        XCTAssertEqual(freshCtrl.sessionState, .failed)
        XCTAssertTrue(freshCtrl.hasOfflineFallback)

        let pausedCtrl = WorkbenchAIChatController(context: binding)
        pausedCtrl.completedTurns = 1
        WorkbenchAIChatWiring.applyRemoteConsentDeclined(to: pausedCtrl)
        XCTAssertEqual(pausedCtrl.sessionState, .paused)

        let suite = "unbin-m10-transport-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        defaults.set("https://api.example.test/v1/responses", forKey: SemanticProviderPreferences.endpointKey)
        defaults.set("model-x", forKey: SemanticProviderPreferences.modelKey)
        defaults.set(SemanticTransport.openAIChat.rawValue, forKey: SemanticProviderPreferences.transportKey)
        freshCtrl.syncProviderDisplay(defaults: defaults)
        XCTAssertEqual(freshCtrl.activeProviderID, "unbin.ai.openai-compatible")
        defaults.set(SemanticTransport.anthropicMessages.rawValue, forKey: SemanticProviderPreferences.transportKey)
        freshCtrl.syncProviderDisplay(defaults: defaults)
        XCTAssertEqual(freshCtrl.activeProviderID, "unbin.ai.anthropic-messages")
    }

    func testM11EdgeFixesEmptyHostGeminiModelAndNestedDanglingSymlinkEscape() throws {
        // 1. Empty host URL (https:///v1/chat/completions) must be rejected fail-closed.
        let emptyHostCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "https:///v1/chat/completions")!,
            model: "gpt-test", credentialAccount: "default", timeoutSeconds: 30, transport: .openAIChat
        )
        XCTAssertThrowsError(try SemanticAnalysisSkill.validateProvider(emptyHostCfg))

        // 2. Gemini transport with empty/whitespace model (/:generateContent) must be rejected fail-closed.
        let emptyGeminiModelCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "https://generativelanguage.googleapis.com/v1beta/models/:generateContent")!,
            model: "", credentialAccount: "default", timeoutSeconds: 30, transport: .geminiGenerateContent
        )
        XCTAssertThrowsError(try SemanticAnalysisSkill.validateProvider(emptyGeminiModelCfg))

        let whitespaceGeminiModelCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "https://generativelanguage.googleapis.com/v1beta/models/:generateContent")!,
            model: "   ", credentialAccount: "default", timeoutSeconds: 30, transport: .geminiGenerateContent
        )
        XCTAssertThrowsError(try SemanticAnalysisSkill.validateProvider(whitespaceGeminiModelCfg))

        let paddedGeminiModelCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "https://generativelanguage.googleapis.com/v1beta/models/%20gemini%20:generateContent")!,
            model: " gemini ", credentialAccount: "default", timeoutSeconds: 30, transport: .geminiGenerateContent
        )
        XCTAssertThrowsError(try SemanticAnalysisSkill.validateProvider(paddedGeminiModelCfg))

        let paddedModelUnpaddedURLGeminiCfg = SemanticProviderConfiguration(
            endpoint: URL(string: "https://generativelanguage.googleapis.com/v1beta/models/gemini:generateContent")!,
            model: " gemini ", credentialAccount: "default", timeoutSeconds: 30, transport: .geminiGenerateContent
        )
        XCTAssertThrowsError(try SemanticAnalysisSkill.validateProvider(paddedModelUnpaddedURLGeminiCfg))

        // 3. Multi-component dangling symlink through escaping directory symlink must fail closed.
        let root = try makeTempDir(tag: "nested-dangling-ws")
        let outside = try makeTempDir(tag: "nested-dangling-out")
        defer {
            try? FileManager.default.removeItem(at: root)
            try? FileManager.default.removeItem(at: outside)
        }

        let dirOut = root.appendingPathComponent("dir_out")
        try FileManager.default.createSymbolicLink(at: dirOut, withDestinationURL: outside)
        let viaDirOut = root.appendingPathComponent("via_dir_out")
        try FileManager.default.createSymbolicLink(atPath: viaDirOut.path, withDestinationPath: "dir_out/nonexistent_dir")
        let danglingDir = root.appendingPathComponent("dangling_dir")
        try FileManager.default.createSymbolicLink(at: danglingDir, withDestinationURL: outside.appendingPathComponent("missing_dir"))
        let viaDanglingDir = root.appendingPathComponent("via_dangling_dir")
        try FileManager.default.createSymbolicLink(atPath: viaDanglingDir.path, withDestinationPath: "dangling_dir/child")

        let sha = String(repeating: "8", count: 64)
        let (project, _) = try makeSampleProject(root: root, sha256: sha)
        let binding = WorkbenchAIChatContextBinding(
            projectID: project.id, projectName: project.name, targetID: project.name, targetSHA256: sha,
            selectedFunctionID: nil, selectedFunctionName: nil, selectedFunctionAddress: nil,
            boundEvidenceCount: 0, boundEvidenceIDs: []
        )
        let grantStore = AgentPermissionGrantStore()
        grantStore.issueGrant(sideEffectClass: .controlledBuild, scope: .sessionOnly, targetSHA256: sha)
        grantStore.issueGrant(sideEffectClass: .workspaceWrite, scope: .sessionOnly, targetSHA256: sha)
        let ctx = WorkbenchAIChatWiring.makeActionContext(
            project: project, binding: binding, ghidraResult: nil, grantStore: grantStore, providerConfig: nil
        )
        let executor = ProjectAgentActionExecutor(grantStore: grantStore)

        let listVia = executor.execute(.listProjectArtifacts(subdirectory: "via_dir_out"), context: ctx)
        XCTAssertFalse(listVia.succeeded)
        XCTAssertEqual(listVia.errorCode, "execution_failed")

        let buildVia = executor.execute(.runControlledSyntaxCheck(relativeSourcePath: "via_dir_out/x.c"), context: ctx)
        XCTAssertFalse(buildVia.succeeded)
        XCTAssertEqual(buildVia.errorCode, "execution_failed")

        let exportVia = executor.execute(.exportSourceZip(relativeOutputPath: "via_dir_out/src.zip"), context: ctx)
        XCTAssertFalse(exportVia.succeeded)

        let listViaDangling = executor.execute(.listProjectArtifacts(subdirectory: "via_dangling_dir"), context: ctx)
        XCTAssertFalse(listViaDangling.succeeded)
        XCTAssertEqual(listViaDangling.errorCode, "execution_failed")
    }
}
