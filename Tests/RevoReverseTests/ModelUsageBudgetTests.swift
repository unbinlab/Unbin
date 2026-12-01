import XCTest
@testable import RevoReverse

final class ModelUsageBudgetTests: XCTestCase {
    func testProjectTokenBudgetPreferenceIsOptionalAndRangeChecked() throws {
        let suite = "unbin.model-budget.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        XCTAssertNil(try SemanticProviderPreferences.maximumProjectTokenBudget(defaults: defaults))
        defaults.set("250000", forKey: SemanticProviderPreferences.maximumSemanticTokensKey)
        XCTAssertEqual(try SemanticProviderPreferences.maximumProjectTokenBudget(defaults: defaults), 250_000)
        for invalid in ["0", "-1", "1.5", "1,000", "1000000001"] {
            defaults.set(invalid, forKey: SemanticProviderPreferences.maximumSemanticTokensKey)
            XCTAssertThrowsError(try SemanticProviderPreferences.maximumProjectTokenBudget(defaults: defaults),
                "Invalid project token limit should be rejected: \(invalid)")
        }
    }

    func testReservationSurvivesReloadAndUnknownAttemptConsumesItsEstimate() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4, maximumSemanticTokens: 100)
        orchestrator.route([ResearchSignal(id: "budget-probe", kind: .functionsNeedSemantics,
            evidenceKind: .derived, detail: "Controlled budget fixture.")])
        let action = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.aiSemanticAnalysis],
            remoteDataAuthorized: true))
        let requestHash = String(repeating: "a", count: 64)
        try orchestrator.bindRequestSHA256(requestHash, to: action.id)
        let estimate = try XCTUnwrap(ModelTokenReservationEstimate(transport: .openAIChat,
            requestBytes: 10, protocolMarginTokens: 0, outputTokenLimit: 40))
        XCTAssertTrue(orchestrator.reserveSemanticUsage(actionID: action.id,
            requestSHA256: requestHash, estimate: estimate))
        XCTAssertEqual(orchestrator.state.modelTokenBudget?.remainingTokens, 50)

        let reloadedState = try JSONDecoder.revo.decode(ResearchOrchestratorState.self,
            from: JSONEncoder.revo.encode(orchestrator.state))
        var reloaded = try ResearchOrchestrator(restoring: reloadedState)
        reloaded.recoverInterruptedActions()
        XCTAssertEqual(reloaded.state.modelTokenBudget?.entries.first?.status, .estimated,
            "A crash after reservation must retain a conservative charge until usage is reconciled.")
        XCTAssertEqual(reloaded.state.modelTokenBudget?.conservativelyAccountedTokens, 50)

        reloaded.resume()
        let retried = try XCTUnwrap(reloaded.nextAction(availableSkills: [.aiSemanticAnalysis],
            remoteDataAuthorized: true))
        try reloaded.bindRequestSHA256(requestHash, to: retried.id)
        XCTAssertTrue(reloaded.reserveSemanticUsage(actionID: retried.id,
            requestSHA256: requestHash, estimate: estimate),
            "An explicit retry is allowed only after reserving a second attempt in the same ledger.")
        reloaded.settleSemanticUsage(actionID: retried.id, requestSHA256: requestHash,
            usage: SemanticTokenUsage(inputTokens: 12, outputTokens: 3, totalTokens: 15,
                reportingProtocol: "openai-chat"))
        XCTAssertEqual(reloaded.state.modelTokenBudget?.providerReportedTokens, 15)
        XCTAssertEqual(reloaded.state.modelTokenBudget?.conservativelyAccountedTokens, 65,
            "The unreconciled first attempt stays estimated while the retry uses actual provider usage.")
        XCTAssertEqual(reloaded.state.modelTokenBudget?.remainingTokens, 35)
    }

    func testOverBudgetHTTPReservationIsRejectedBeforeProviderDispatch() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4, maximumSemanticTokens: 20)
        orchestrator.route([ResearchSignal(id: "too-large", kind: .functionsNeedSemantics,
            evidenceKind: .derived, detail: "The reservation does not fit.")])
        let action = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.aiSemanticAnalysis],
            remoteDataAuthorized: true))
        let requestHash = String(repeating: "b", count: 64)
        try orchestrator.bindRequestSHA256(requestHash, to: action.id)
        let estimate = try XCTUnwrap(ModelTokenReservationEstimate(transport: .openAIResponses,
            requestBytes: 10, protocolMarginTokens: 0, outputTokenLimit: 11))

        XCTAssertFalse(orchestrator.reserveSemanticUsage(actionID: action.id,
            requestSHA256: requestHash, estimate: estimate))
        XCTAssertEqual(orchestrator.state.actions.first?.status, .blocked)
        XCTAssertEqual(orchestrator.state.stopReason, .modelTokenBudgetExhausted)
        XCTAssertEqual(orchestrator.state.modelTokenBudget?.budgetRejectedCount, 1)
        XCTAssertEqual(orchestrator.state.modelTokenBudget?.providerReportedTokens, 0)

        try orchestrator.configureSemanticTokenBudget(maximumTokens: 1_000)
        XCTAssertEqual(orchestrator.retrySemanticActionsRejectedByTokenBudget(), 1,
            "Relaxing the project cap should restore a budget-rejected action for a later batch.")
        let retry = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.aiSemanticAnalysis],
            remoteDataAuthorized: true))
        XCTAssertEqual(retry.id, action.id)
        try orchestrator.bindRequestSHA256(requestHash, to: retry.id)
        XCTAssertTrue(orchestrator.reserveSemanticUsage(actionID: retry.id,
            requestSHA256: requestHash, estimate: estimate))
        XCTAssertEqual(orchestrator.state.modelTokenBudget?.budgetRejectedCount, 1,
            "The first no-send rejection remains in the audit ledger after retry.")
    }

    func testBudgetedCLIIsRefusedAndLegacyUnmeteredInferenceBlocksNewCalls() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4, maximumSemanticTokens: 100)
        orchestrator.route([ResearchSignal(id: "cli-probe", kind: .functionsNeedSemantics,
            evidenceKind: .derived, detail: "CLI token usage is unavailable.")])
        let action = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.aiSemanticAnalysis],
            remoteDataAuthorized: true))
        let requestHash = String(repeating: "c", count: 64)
        try orchestrator.bindRequestSHA256(requestHash, to: action.id)
        XCTAssertFalse(orchestrator.reserveSemanticUsage(actionID: action.id,
            requestSHA256: requestHash, estimate: nil))
        XCTAssertEqual(orchestrator.state.stopReason, .modelUsageUnavailable)
        XCTAssertEqual(orchestrator.state.actions.first?.status, .blocked)
        XCTAssertEqual(orchestrator.state.modelTokenBudget?.providerUsageUnavailableCount, 1)
        try orchestrator.configureSemanticTokenBudget(maximumTokens: 1_000)
        XCTAssertEqual(orchestrator.retrySemanticActionsRejectedByTokenBudget(), 0,
            "Unmetered CLI actions must not be automatically retried as if a larger cap solved the problem.")

        let legacyAction = ResearchAction(id: "legacy-action", evidenceID: "legacy-signal",
            skill: .aiSemanticAnalysis, status: .completed, reason: "old result",
            requiresRuntimeAuthorization: false, resultSummary: "Inferred：old", verificationScope: nil,
            requestSHA256: String(repeating: "d", count: 64))
        let legacy = ResearchOrchestratorState(maximumActions: 4, actionsStarted: 1,
            actions: [legacyAction], routedSignalKeys: ["legacy-signal|aiSemanticAnalysis"])
        var restored = try ResearchOrchestrator(restoring: legacy)
        try restored.configureSemanticTokenBudget(maximumTokens: 100)
        XCTAssertEqual(restored.state.modelTokenBudget?.unmeteredHistoryActionIDs, ["legacy-action"])
        restored.route([ResearchSignal(id: "next-signal", kind: .functionsNeedSemantics,
            evidenceKind: .derived, detail: "Must remain queued under an unmetered history.")])
        XCTAssertNil(restored.nextAction(availableSkills: [.aiSemanticAnalysis], remoteDataAuthorized: true))
        XCTAssertEqual(restored.state.stopReason, .modelUsageUnavailable)
    }
}
