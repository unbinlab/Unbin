import Foundation
import XCTest
@testable import RevoReverse

private final class ScriptedChatTestProvider: UnifiedAIProvider, @unchecked Sendable {
    let providerID: String
    let displayName: String = "Scripted Chat Test Provider"
    let supportedTransports: [SemanticTransport] = [.openAIChat]
    let responses: [String]
    private var idx = 0

    init(providerID: String, responses: [String]) {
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
            source: "scripted_test",
            warnings: []
        )
    }

    func complete(_ request: AIUnifiedRequest, authPolicy: AIProviderAuthPolicy) async throws -> AIUnifiedResponse {
        let current = idx
        idx += 1
        let text = current < responses.count ? responses[current] : (responses.last ?? "{}")
        return AIUnifiedResponse(
            providerID: providerID,
            transport: request.configuration.transport,
            deploymentScope: .localLoopback,
            provenance: .testMock,
            returnedModel: request.configuration.model,
            rawText: text,
            validatedJSONText: text,
            estimatedInputTokens: 35,
            estimatedOutputTokens: 25,
            reportedUsage: SemanticTokenUsage(inputTokens: 35, outputTokens: 25, totalTokens: 60, reportingProtocol: "test"),
            latencyMs: 8.0
        )
    }
}

final class WorkbenchAIChatPanelTests: XCTestCase {
    @MainActor
    func testRightPaneModeToggleAndContextBindingUpdate() {
        XCTAssertEqual(WorkbenchRightPaneMode.allCases, [.inspector, .aiChat])
        XCTAssertEqual(WorkbenchRightPaneMode.inspector.rawValue, "检查器")
        XCTAssertEqual(WorkbenchRightPaneMode.aiChat.rawValue, "AI 对话")
        XCTAssertEqual(WorkbenchRightPaneMode.inspector.title, UnbinL10n.t("Inspector", "检查器"))
        XCTAssertEqual(WorkbenchRightPaneMode.aiChat.title, UnbinL10n.t("AI Chat", "AI 对话"))

        let projectID = "proj-\(UUID().uuidString.prefix(8))"
        let initial = WorkbenchAIChatContextBinding(
            projectID: projectID,
            projectName: "DemoApp",
            targetID: "DemoApp",
            targetSHA256: "abcdef0123456789abcdef0123456789",
            selectedFunctionID: nil,
            selectedFunctionName: nil,
            selectedFunctionAddress: nil,
            boundEvidenceCount: 2,
            boundEvidenceIDs: ["ev-1", "ev-2"]
        )
        let controller = WorkbenchAIChatController(context: initial)
        XCTAssertEqual(controller.context.shortSHA256, "abcdef012345")
        XCTAssertEqual(controller.context.selectedFunctionSummary, UnbinL10n.t("None", "未选中函数"))

        var updated = initial
        updated.selectedFunctionID = "0x100004000"
        updated.selectedFunctionName = "_verify_token"
        updated.selectedFunctionAddress = "0x100004000"
        updated.boundEvidenceCount = 5
        controller.updateContext(updated)

        XCTAssertEqual(controller.context.selectedFunctionSummary, "_verify_token @ 0x100004000")
        XCTAssertEqual(controller.context.boundEvidenceCount, 5)
    }

    func testReferenceResolverMapsCitationsToJumpActions() {
        let fn = GhidraFunction(
            name: "_check_license",
            entryAddress: "0x100003f20",
            imageRelativeOffset: "0x3f20",
            signature: "int _check_license(const char *key)",
            bodyBytes: 64,
            thunk: false,
            decompilationStatus: "ok",
            calledAddresses: [],
            pseudocode: "int _check_license(const char *key) { return 1; }"
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "Demo",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [fn],
            sha256: "1122334455667788"
        )

        let fnJump = WorkbenchAIChatReferenceResolver.resolve(reference: "fn:0x100003f20", analysis: analysis, browserData: nil)
        if case .openRawFunctionSource(let addr, let offset) = fnJump {
            XCTAssertEqual(addr, "0x100003f20")
            XCTAssertEqual(offset, "0x100003f20")
        } else {
            XCTFail("Expected openRawFunctionSource for fn:0x100003f20 without browserData, got \(String(describing: fnJump))")
        }

        let fileJump = WorkbenchAIChatReferenceResolver.resolve(reference: "file:Analysis/report.md", analysis: analysis, browserData: nil)
        if case .openProjectFile(let suffix, _) = fileJump {
            XCTAssertEqual(suffix, "Analysis/report.md")
        } else {
            XCTFail("Expected openProjectFile, got \(String(describing: fileJump))")
        }

        let strJump = WorkbenchAIChatReferenceResolver.resolve(reference: "str:LICENSE_OK", analysis: analysis, browserData: nil)
        if case .highlightInCode(let term) = strJump {
            XCTAssertEqual(term, "LICENSE_OK")
        } else {
            XCTFail("Expected highlightInCode, got \(String(describing: strJump))")
        }
    }

    @MainActor
    func testControllerRunsAgentLoopAndSurfacesPlanToolsBudgetAndSanitizedAnswer() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-chat-panel-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let targetURL = tempDir.appendingPathComponent("sample.bin")
        try Data([0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00, 0x00, 0x00]).write(to: targetURL)

        let fn = GhidraFunction(
            name: "_check_license",
            entryAddress: "0x100003f20",
            imageRelativeOffset: "0x3f20",
            signature: "int _check_license(const char *key)",
            bodyBytes: 64,
            thunk: false,
            decompilationStatus: "ok",
            calledAddresses: [],
            pseudocode: "int _check_license(const char *key) { return 1; }"
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "sample.bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [fn],
            sha256: "aabbccddeeff00112233445566778899"
        )

        let projectID = "proj-chat-001"
        let binding = WorkbenchAIChatContextBinding(
            projectID: projectID,
            projectName: "SampleProject",
            targetID: "sample.bin",
            targetSHA256: analysis.sha256,
            selectedFunctionID: fn.entryAddress,
            selectedFunctionName: fn.name,
            selectedFunctionAddress: fn.entryAddress,
            boundEvidenceCount: 1,
            boundEvidenceIDs: ["ev-1"]
        )
        let controller = WorkbenchAIChatController(context: binding)
        controller.configureModelDisplay(providerID: "local-chat-test", modelLabel: "local-mock-1")

        let provider = ScriptedChatTestProvider(
            providerID: "local-chat-test",
            responses: [
                """
                {
                  "decision": "call_tool",
                  "tool_name": "project.overview",
                  "arguments": {},
                  "action_summary": "Inspect bound project overview and target hash",
                  "plan_steps": ["Inspect bound project overview", "Summarize _check_license behavior with citations"]
                }
                """,
                """
                {
                  "decision": "final_answer",
                  "action_summary": "Completed bound function analysis",
                  "final_answer": "<thinking>hidden chain of thought</thinking>Function _check_license returns 1.",
                  "evidence_refs": ["fn:0x100003f20", "str:LICENSE_OK"]
                }
                """
            ]
        )

        let localConfig = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
            model: "local-mock-1",
            credentialAccount: "unused",
            timeoutSeconds: 30,
            transport: .openAIChat
        )
        let routing = AIModelRoutingPolicy(preferLocalFirst: true, defaultCandidates: [localConfig])
        let runtime = AgentLoopRuntime(
            routingPolicy: routing,
            providerResolver: { _ in provider }
        )

        let sessionBinding = AgentSessionBinding(
            projectID: projectID,
            targetID: "sample.bin",
            targetSHA256: analysis.sha256,
            selectedFunctionAddress: fn.entryAddress,
            workspaceRoot: tempDir.path
        )
        let actionCtx = ProjectAgentActionContext(
            sessionID: "sess-chat-test",
            binding: sessionBinding,
            binaryURL: targetURL,
            workspaceRootURL: tempDir,
            ghidraResult: analysis
        )

        await controller.sendPrompt(
            "分析当前选中的 _check_license 函数",
            runtime: runtime,
            actionContext: actionCtx
        )

        XCTAssertEqual(controller.sessionState, .completed)
        XCTAssertNil(controller.failureReason)
        XCTAssertEqual(controller.planSteps.count, 2)
        XCTAssertEqual(controller.completedTurns, 2)
        XCTAssertEqual(controller.usage.toolCallsUsed, 1)
        XCTAssertGreaterThan(controller.usage.tokensUsed, 0)
        XCTAssertEqual(controller.activeModelLabel, "local-mock-1")

        let assistantMsg = try XCTUnwrap(controller.messages.last(where: { $0.role == .assistant }))
        XCTAssertFalse(assistantMsg.text.contains("hidden chain of thought"))
        XCTAssertTrue(assistantMsg.text.contains("_check_license"))
        XCTAssertEqual(assistantMsg.evidenceRefs, ["fn:0x100003f20", "str:LICENSE_OK"])
    }

    @MainActor
    func testPendingApprovalApproveAndDenyFlow() {
        let binding = WorkbenchAIChatContextBinding(
            projectID: "proj-approve-001",
            projectName: "ApprovalProject",
            targetID: "app.bin",
            targetSHA256: "99887766554433221100",
            selectedFunctionID: nil,
            selectedFunctionName: nil,
            selectedFunctionAddress: nil,
            boundEvidenceCount: 0,
            boundEvidenceIDs: []
        )
        let controller = WorkbenchAIChatController(context: binding)

        let approvalEvent = AgentRuntimeEventEnvelope(
            sequenceNumber: 1,
            sessionID: "sess-1",
            turnIndex: 1,
            kind: .approvalRequested,
            actionSummary: "Requires explicit workspace_write grant",
            toolName: "source.write_candidate_note",
            evidenceRefs: []
        )
        controller.applyRuntimeEvent(approvalEvent)

        XCTAssertEqual(controller.pendingApprovals.count, 1)
        XCTAssertEqual(controller.pendingApprovals.first?.toolName, "source.write_candidate_note")
        XCTAssertEqual(controller.toolActivities.last?.status, .approvalRequired)

        let approvalID = controller.pendingApprovals[0].id
        let grant = controller.approvePending(approvalID: approvalID, scope: .singleAction)
        XCTAssertNotNil(grant)
        XCTAssertEqual(grant?.targetSHA256, binding.targetSHA256)
        XCTAssertTrue(controller.pendingApprovals.isEmpty)
        XCTAssertEqual(controller.grantStore.allGrants.count, 1)

        let secondEvent = AgentRuntimeEventEnvelope(
            sequenceNumber: 2,
            sessionID: "sess-1",
            turnIndex: 2,
            kind: .approvalRequested,
            actionSummary: "Requires explicit target_execution grant",
            toolName: "diff.run_bounded_differential",
            evidenceRefs: []
        )
        controller.applyRuntimeEvent(secondEvent)
        XCTAssertEqual(controller.pendingApprovals.count, 1)
        XCTAssertEqual(controller.pendingApprovals.first?.sideEffect, .targetExecution)
        controller.denyPending(approvalID: controller.pendingApprovals[0].id)
        XCTAssertTrue(controller.pendingApprovals.isEmpty)
        XCTAssertEqual(controller.grantStore.allGrants.count, 1)
    }
}
