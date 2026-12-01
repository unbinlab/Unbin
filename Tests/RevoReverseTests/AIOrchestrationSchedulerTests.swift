import Foundation
import XCTest
@testable import RevoReverse

final class AIOrchestrationSchedulerTests: XCTestCase {
    private struct MockUnifiedProvider: UnifiedAIProvider {
        let providerID: String
        let displayName: String = "Mock Provider"
        let supportedTransports: [SemanticTransport]
        let provenance: AIExecutionProvenance
        let handler: @Sendable (AIUnifiedRequest, AIProviderAuthPolicy) async throws -> AIUnifiedResponse

        func capabilities(for configuration: SemanticProviderConfiguration) -> AIProviderCapabilities {
            AIProviderCapabilities(
                providerID: providerID,
                displayName: "Mock Provider",
                transport: configuration.transport,
                deploymentScope: AIProviderAuthValidator.deploymentScope(for: configuration),
                authModes: [.noneLoopback],
                supportsStructuredJSONSchema: true,
                supportsToolCalling: true,
                supportsModelDiscovery: false,
                supportsStreaming: false,
                requiresRemoteAuthorization: AIProviderAuthValidator.deploymentScope(for: configuration) != .localLoopback,
                requiresAPIKey: false,
                maxRecommendedPromptBytes: 64_000
            )
        }

        func discoverModels(
            for configuration: SemanticProviderConfiguration,
            authPolicy: AIProviderAuthPolicy
        ) async throws -> AIModelDiscoveryReport {
            AIModelDiscoveryReport(
                providerID: providerID,
                transport: configuration.transport,
                deploymentScope: AIProviderAuthValidator.deploymentScope(for: configuration),
                models: [configuration.model],
                source: "test_mock",
                warnings: []
            )
        }

        func complete(
            _ request: AIUnifiedRequest,
            authPolicy: AIProviderAuthPolicy
        ) async throws -> AIUnifiedResponse {
            try await handler(request, authPolicy)
        }
    }

    private func makeLoopbackConfig(model: String = "qwen-local") -> SemanticProviderConfiguration {
        SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
            model: model,
            credentialAccount: "local",
            timeoutSeconds: 30,
            transport: .openAIChat
        )
    }

    private func makeRemoteConfig(model: String = "claude-remote") -> SemanticProviderConfiguration {
        SemanticProviderConfiguration(
            endpoint: URL(string: "https://api.anthropic.com/v1/messages")!,
            model: model,
            credentialAccount: "anthropic",
            timeoutSeconds: 30,
            transport: .anthropicMessages
        )
    }

    func testLocalFirstRoutingRoleDivisionAndExplicitMockProvenance() async {
        let localMock = MockUnifiedProvider(
            providerID: "mock.local",
            supportedTransports: [.openAIChat],
            provenance: .testMock
        ) { req, _ in
            AIUnifiedResponse(
                providerID: "mock.local",
                transport: req.configuration.transport,
                deploymentScope: .localLoopback,
                provenance: .testMock,
                returnedModel: req.configuration.model,
                rawText: #"{"summary":"local triage"}"#,
                validatedJSONText: #"{"summary":"local triage"}"#,
                estimatedInputTokens: 20,
                estimatedOutputTokens: 10,
                reportedUsage: SemanticTokenUsage(inputTokens: 20, outputTokens: 10, totalTokens: 30, reportingProtocol: "mock"),
                latencyMs: 5.0
            )
        }
        let remoteMock = MockUnifiedProvider(
            providerID: "mock.remote",
            supportedTransports: [.anthropicMessages],
            provenance: .testMock
        ) { req, policy in
            guard policy.remoteDataAuthorized else {
                throw AIProviderError.remoteAuthorizationRequired(endpoint: req.configuration.endpoint.absoluteString)
            }
            return AIUnifiedResponse(
                providerID: "mock.remote",
                transport: req.configuration.transport,
                deploymentScope: .remoteAPI,
                provenance: .testMock,
                returnedModel: req.configuration.model,
                rawText: #"{"summary":"remote deep"}"#,
                validatedJSONText: #"{"summary":"remote deep"}"#,
                estimatedInputTokens: 40,
                estimatedOutputTokens: 20,
                reportedUsage: SemanticTokenUsage(inputTokens: 40, outputTokens: 20, totalTokens: 60, reportingProtocol: "mock"),
                latencyMs: 12.0
            )
        }

        let registry = AIProviderRegistry(providers: [localMock, remoteMock])
        let scheduler = AIOrchestrationScheduler(
            registry: registry,
            remoteAuthorizationHandler: { req in
                .approved(grantID: "grant-\(req.stepID)")
            }
        )

        // Put remote first in roleCandidates, but preferLocalFirst=true must select local loopback first.
        let routing = AIModelRoutingPolicy(
            preferLocalFirst: true,
            roleCandidates: [
                .triage: [makeRemoteConfig(), makeLoopbackConfig()],
                .deepAnalysis: [makeRemoteConfig()]
            ]
        )
        let steps = [
            AIOrchestrationTaskStep(
                id: "s1",
                title: "Triage",
                role: .triage,
                systemPrompt: "sys",
                userPrompt: "triage binary",
                requiredJSONKeys: ["summary"]
            ),
            AIOrchestrationTaskStep(
                id: "s2",
                title: "Deep",
                role: .deepAnalysis,
                systemPrompt: "sys",
                userPrompt: "deep analyze",
                requiredJSONKeys: ["summary"]
            )
        ]

        let result = await scheduler.execute(
            targetSHA256: "abc123",
            steps: steps,
            routing: routing
        )

        XCTAssertEqual(result.status, .completed)
        XCTAssertEqual(result.outcomes.count, 2)
        XCTAssertEqual(result.outcomes[0].providerID, "mock.local")
        XCTAssertEqual(result.outcomes[1].providerID, "mock.remote")
        XCTAssertEqual(result.usage.tokensUsed, 90)
        XCTAssertEqual(result.usage.remoteCallsUsed, 1)
        XCTAssertTrue(result.provenanceSummary.containsMockExecution)
        XCTAssertFalse(result.provenanceSummary.hasAnyRealModelExecution)
        XCTAssertEqual(result.provenanceSummary.testMockCount, 2)
        XCTAssertTrue(result.auditLog.contains { $0.eventKind == .remoteAuthGranted })
    }

    func testPerCallRemoteAuthorizationDenialFallsBackDeterministicallyWithoutSending() async {
        final class Counter: @unchecked Sendable {
            var remoteCalls = 0
        }
        let counter = Counter()

        let remoteMock = MockUnifiedProvider(
            providerID: "mock.remote",
            supportedTransports: [.anthropicMessages],
            provenance: .testMock
        ) { _, _ in
            counter.remoteCalls += 1
            XCTFail("Remote provider must never be invoked when per-call authorization is denied")
            throw AIProviderError.providerUnavailable("unreachable")
        }

        let scheduler = AIOrchestrationScheduler(
            registry: AIProviderRegistry(providers: [remoteMock])
            // Default remoteAuthorizationHandler denies all remote calls.
        )
        let routing = AIModelRoutingPolicy(
            preferLocalFirst: true,
            defaultCandidates: [makeRemoteConfig()],
            fallbackToDeterministicOffline: true
        )
        let step = AIOrchestrationTaskStep(
            id: "s1",
            title: "Remote Only",
            role: .deepAnalysis,
            systemPrompt: "sys",
            userPrompt: "analyze"
        )

        let result = await scheduler.execute(
            targetSHA256: "deadbeef",
            steps: [step],
            routing: routing
        )

        XCTAssertEqual(counter.remoteCalls, 0)
        XCTAssertEqual(result.status, .completedWithFallbacks)
        XCTAssertEqual(result.outcomes.count, 1)
        XCTAssertTrue(result.outcomes[0].isDeterministicOfflineFallback)
        XCTAssertEqual(result.provenanceSummary.deterministicOfflineFallbackCount, 1)
        XCTAssertTrue(result.auditLog.contains { $0.eventKind == .remoteAuthDenied })
        XCTAssertTrue(result.auditLog.contains { $0.eventKind == .deterministicFallback })
    }

    func testBudgetEnforcementAndCheckpointResume() async throws {
        let localMock = MockUnifiedProvider(
            providerID: "mock.local",
            supportedTransports: [.openAIChat],
            provenance: .testMock
        ) { req, _ in
            AIUnifiedResponse(
                providerID: "mock.local",
                transport: req.configuration.transport,
                deploymentScope: .localLoopback,
                provenance: .testMock,
                returnedModel: req.configuration.model,
                rawText: #"{"ok":true}"#,
                validatedJSONText: #"{"ok":true}"#,
                estimatedInputTokens: 60,
                estimatedOutputTokens: 40,
                reportedUsage: SemanticTokenUsage(inputTokens: 60, outputTokens: 40, totalTokens: 100, reportingProtocol: "mock"),
                latencyMs: 3.0
            )
        }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ai-orch-cp-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let cpURL = tempDir.appendingPathComponent("checkpoint.json")

        let scheduler = AIOrchestrationScheduler(registry: AIProviderRegistry(providers: [localMock]))
        let routing = AIModelRoutingPolicy(defaultCandidates: [makeLoopbackConfig()])
        let steps = [
            AIOrchestrationTaskStep(id: "s1", title: "Step 1", role: .triage, systemPrompt: "s", userPrompt: "u1"),
            AIOrchestrationTaskStep(id: "s2", title: "Step 2", role: .codeRecovery, systemPrompt: "s", userPrompt: "u2")
        ]

        // Run 1: tight budget stops after step 1 (100 tokens used >= maxTokens 100).
        let firstRun = await scheduler.execute(
            runID: "run-resume-1",
            targetSHA256: "cafe",
            steps: steps,
            routing: routing,
            budget: AIOrchestrationBudget(maxTokens: 100),
            checkpointURL: cpURL
        )

        XCTAssertEqual(firstRun.status, .budgetExceeded)
        XCTAssertEqual(firstRun.outcomes.count, 1)
        XCTAssertEqual(firstRun.remainingStepIDs, ["s2"])

        // Load checkpoint and resume with expanded budget; step 1 must not be re-executed.
        let loadedCP = try AIOrchestrationCheckpointStore.load(from: cpURL)
        XCTAssertEqual(loadedCP.completedStepIDs, ["s1"])

        let resumedRun = await scheduler.execute(
            targetSHA256: "cafe",
            steps: steps,
            routing: routing,
            budget: AIOrchestrationBudget(maxTokens: 500),
            checkpointURL: cpURL,
            resumeFrom: loadedCP
        )

        XCTAssertEqual(resumedRun.status, .completed)
        XCTAssertEqual(resumedRun.runID, "run-resume-1")
        XCTAssertEqual(resumedRun.outcomes.count, 2)
        XCTAssertTrue(resumedRun.remainingStepIDs.isEmpty)
        XCTAssertEqual(resumedRun.usage.tokensUsed, 200)
    }

    func testCancellationStopsCleanlyAndRecordsAudit() async {
        let token = ProcessCancellationToken()
        token.cancel()

        let scheduler = AIOrchestrationScheduler(registry: AIProviderRegistry(providers: []))
        let step = AIOrchestrationTaskStep(id: "s1", title: "Cancelled", role: .triage, systemPrompt: "s", userPrompt: "u")

        let result = await scheduler.execute(
            targetSHA256: "beef",
            steps: [step],
            routing: AIModelRoutingPolicy(),
            cancellationToken: token
        )

        XCTAssertEqual(result.status, .cancelled)
        XCTAssertEqual(result.remainingStepIDs, ["s1"])
        XCTAssertTrue(result.auditLog.contains { $0.eventKind == .cancelled })
    }
}
