import XCTest
@testable import RevoReverse

final class ResearchOrchestratorTests: XCTestCase {
    func testLegacySignalWithoutRequestHashStillDecodes() throws {
        let json = #"{"id":"legacy","kind":"unexploredUIState","evidenceKind":"Observed","detail":"old"}"#
        let signal = try JSONDecoder().decode(ResearchSignal.self, from: Data(json.utf8))
        XCTAssertNil(signal.requestSHA256)
        XCTAssertEqual(signal.id, "legacy")
    }

    func testSignalRoutesMatchInstalledManifestTriggers() throws {
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        let expected: [ResearchSignalKind: ResearchSkillID] = [
            .functionsRecovered: .functionPrioritization,
            .functionsNeedSemantics: .aiSemanticAnalysis,
            .staticCallGraphAvailable: .callGraphAnalysis,
            .fridaPcodeCorrelationAvailable: .fridaPcodeCorrelation,
            .unexploredUIState: .activeAutomataLearning,
            .unexplainedOutputDifference: .differentialExecution,
            .differentialRunRequested: .differentialExecution,
            .newStableCoverage: .dynamicSlicing,
            .causalOutputObserved: .dynamicSlicing,
            .uncoveredBranch: .constraintSolving,
            .candidateFunction: .cegisValidation,
            .constraintRequested: .constraintSolving,
            .nativeTraceRequested: .dynamicSlicing
        ]
        XCTAssertEqual(Set(expected.keys), Set(ResearchSignalKind.allCases))

        for (kind, expectedSkill) in expected {
            var orchestrator = try ResearchOrchestrator(maximumActions: 2)
            orchestrator.route([ResearchSignal(id: "route-\(kind.rawValue)", kind: kind,
                evidenceKind: .derived, detail: "manifest route fixture")])
            let action = try XCTUnwrap(orchestrator.nextAction(availableSkills: Set(ResearchSkillID.allCases),
                runtimeAuthorized: true, remoteDataAuthorized: true,
                availableSkillRoutes: registry.availableResearchSkillRoutes), "\(kind) did not route")
            XCTAssertEqual(action.skill, expectedSkill, "Unexpected skill for \(kind)")
            XCTAssertEqual(action.manifestTrigger, kind.manifestTrigger)
            XCTAssertEqual(action.expectedUncertaintyReduction, kind.expectedUncertaintyReduction,
                "Every routed action must persist the bounded uncertainty it is meant to reduce.")
            XCTAssertTrue(registry.route(signalTrigger: kind.manifestTrigger)
                .contains { $0.id == expectedSkill.manifestID },
                "\(expectedSkill.manifestID) must declare \(kind.manifestTrigger)")
        }
    }

    func testPersistedCEGISFollowupRemainsQueuedUntilExplicitRuntimeAuthorization() throws {
        let plan = CEGISFollowupPlan(constraintEvidenceID: "constraint-evidence",
            functionOffset: "0x1234", argumentPrefix: [], domain: -128...127, maximumNodes: 5)
        let signalID = "cegis-request-planned"
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)

        XCTAssertTrue(try orchestrator.routeCEGISFollowup(signalID: signalID,
            detail: "Owned signed-byte fixture follow-up.", plan: plan))
        let action = try XCTUnwrap(orchestrator.state.actions.first)
        XCTAssertEqual(action.skill, .cegisValidation)
        XCTAssertEqual(action.status, .queued)
        XCTAssertTrue(action.requiresRuntimeAuthorization)
        XCTAssertEqual(action.cegisFollowupPlan, plan)

        XCTAssertNil(orchestrator.nextAction(availableSkills: [.cegisValidation]))
        XCTAssertEqual(orchestrator.state.stopReason, .waitingForRuntimeAuthorization)
        XCTAssertEqual(orchestrator.state.actionsStarted, 0)

        let restored = try ResearchOrchestrator(restoring: JSONDecoder().decode(
            ResearchOrchestratorState.self, from: JSONEncoder().encode(orchestrator.state)))
        XCTAssertEqual(restored.state.actions.first?.cegisFollowupPlan, plan)
        var replay = restored
        XCTAssertFalse(try replay.routeCEGISFollowup(signalID: signalID,
            detail: "Replay must remain idempotent.", plan: plan))
        XCTAssertEqual(replay.state.actions.count, 1)

        let detached = CEGISFollowupPlan(constraintEvidenceID: "other-constraint",
            functionOffset: "0x1234", argumentPrefix: [], domain: -128...127, maximumNodes: 5)
        XCTAssertThrowsError(try replay.routeCEGISFollowup(signalID: signalID,
            detail: "Attempt to rebind a stable route.", plan: detached))
    }

    func testMissingManifestRoutePersistsBlockedActionAndRecoversAfterReload() throws {
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        var orchestrator = try ResearchOrchestrator(maximumActions: 2)
        let signal = signal("manifest-route-recovery", .functionsRecovered, .derived)
        orchestrator.route([signal])

        let routesWithoutPrioritization = registry.availableResearchSkillRoutes.subtracting([
            ResearchSkillID.routeKey(skill: .functionPrioritization, trigger: signal.kind.manifestTrigger)
        ])
        XCTAssertNil(orchestrator.nextAction(availableSkills: [.functionPrioritization],
            availableSkillRoutes: routesWithoutPrioritization))
        XCTAssertEqual(orchestrator.state.actions.first?.status, .blocked)
        XCTAssertEqual(orchestrator.state.actions.first?.manifestTrigger, "functions.available")
        XCTAssertEqual(orchestrator.state.actionsStarted, 0)

        let restored = try ResearchOrchestrator(restoring: JSONDecoder().decode(ResearchOrchestratorState.self,
            from: JSONEncoder().encode(orchestrator.state)))
        var resumed = restored
        resumed.resume()
        let recovered = try XCTUnwrap(resumed.nextAction(availableSkills: [.functionPrioritization],
            availableSkillRoutes: registry.availableResearchSkillRoutes))
        XCTAssertEqual(recovered.evidenceID, signal.id)
        XCTAssertEqual(recovered.status, .running)
        XCTAssertEqual(resumed.state.actionsStarted, 1)
        XCTAssertEqual(resumed.state.actions.count, 1)
    }

    func testLegacyActionWithoutManifestTriggerStillDecodes() throws {
        let json = #"{"id":"legacy-action","evidenceID":"evidence","skill":"functionPrioritization","status":"queued","reason":"legacy","requiresRuntimeAuthorization":false,"resultSummary":null,"verificationScope":null}"#
        let action = try JSONDecoder().decode(ResearchAction.self, from: Data(json.utf8))
        XCTAssertNil(action.manifestTrigger)
        XCTAssertEqual(action.skill, .functionPrioritization)
        XCTAssertNil(action.expectedUncertaintyReduction)

        let legacyState = ResearchOrchestratorState(maximumActions: 2, actions: [action])
        let restored = try ResearchOrchestrator(restoring: legacyState)
        XCTAssertEqual(restored.state.actions.first?.expectedUncertaintyReduction,
            ResearchSkillID.functionPrioritization.defaultUncertaintyReduction,
            "A legacy action without a route trigger still receives a bounded planning target.")
    }

    func testDifferentialProposalIntentPersistsAndRestartRequiresFreshAuthorization() throws {
        let proposal = DifferentialExperimentProposal(id: "proposal-1", kind: .numericMidpoint,
            experimentID: "child-experiment-1",
            baseline: RuntimeExecutionCondition(id: "baseline", inputSequence: ["0"]),
            variant: RuntimeExecutionCondition(id: "variant", inputSequence: ["4"]),
            repeatCount: 2, changedArgumentIndex: 0,
            sourceRunIDs: ["run-1", "run-2", "run-3", "run-4"],
            sourceEvidenceIDsByRunID: ["run-1": "obs-1", "run-2": "obs-2",
                "run-3": "obs-3", "run-4": "obs-4"],
            sourceDifferentialEvidenceID: "parent-differential", sourceToolVersion: "fixture-1",
            rationale: "One integer differs.", expectedUncertaintyReduction: "Test an unobserved midpoint.",
            requiresRuntimeAuthorization: true)
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)

        XCTAssertTrue(try orchestrator.recordDifferentialProposalIntents(
            sourceDifferentialEvidenceID: "parent-differential", proposals: [proposal]))
        XCTAssertEqual(orchestrator.state.pendingDifferentialProposalIntents.map(\.proposalID), [proposal.id])
        XCTAssertEqual(orchestrator.state.stopReason, .waitingForRuntimeAuthorization)
        XCTAssertNil(orchestrator.nextAction(availableSkills: Set(ResearchSkillID.allCases)),
            "Recording a plan must not dispatch or authorize target execution.")
        XCTAssertEqual(orchestrator.state.actionsStarted, 0)

        var restored = try ResearchOrchestrator(restoring: JSONDecoder().decode(ResearchOrchestratorState.self,
            from: JSONEncoder().encode(orchestrator.state)))
        try restored.beginDifferentialProposalIntent(sourceDifferentialEvidenceID: "parent-differential",
            proposalID: proposal.id)
        XCTAssertEqual(restored.state.differentialProposalIntents?.first?.status, .collecting)

        var restarted = try ResearchOrchestrator(restoring: JSONDecoder().decode(ResearchOrchestratorState.self,
            from: JSONEncoder().encode(restored.state)))
        XCTAssertTrue(restarted.recoverInterruptedDifferentialProposalIntents())
        XCTAssertEqual(restarted.state.differentialProposalIntents?.first?.status, .awaitingAuthorization)
        XCTAssertNil(restarted.state.differentialProposalIntents?.first?.childDifferentialEvidenceID)
        XCTAssertEqual(restarted.state.stopReason, .waitingForRuntimeAuthorization)

        try restarted.completeDifferentialProposalIntent(sourceDifferentialEvidenceID: "parent-differential",
            proposalID: proposal.id, childDifferentialEvidenceID: "child-differential")
        XCTAssertEqual(restarted.state.differentialProposalIntents?.first?.status, .completed)
        XCTAssertEqual(restarted.state.differentialProposalIntents?.first?.childDifferentialEvidenceID,
            "child-differential")
        XCTAssertTrue(restarted.state.pendingDifferentialProposalIntents.isEmpty)
        XCTAssertFalse(try restarted.recordDifferentialProposalIntents(
            sourceDifferentialEvidenceID: "parent-differential", proposals: [proposal]),
            "Replaying the same source plan must preserve the completed intent.")
        XCTAssertThrowsError(try restarted.completeDifferentialProposalIntent(
            sourceDifferentialEvidenceID: "parent-differential", proposalID: proposal.id,
            childDifferentialEvidenceID: "different-child"))
    }

    func testLegacyRoutedActionBackfillsUncertaintyTargetFromManifestTrigger() throws {
        let json = #"{"id":"legacy-action","evidenceID":"legacy-evidence","skill":"functionPrioritization","status":"queued","reason":"old route","requiresRuntimeAuthorization":false,"resultSummary":null,"verificationScope":null,"manifestTrigger":"functions.available"}"#
        let action = try JSONDecoder().decode(ResearchAction.self, from: Data(json.utf8))
        let state = ResearchOrchestratorState(maximumActions: 2,
            actions: [action], routedSignalKeys: ["legacy-evidence|functionPrioritization"])

        let restored = try ResearchOrchestrator(restoring: state)
        XCTAssertEqual(restored.state.actions.first?.expectedUncertaintyReduction,
            ResearchSignalKind.functionsRecovered.expectedUncertaintyReduction)
    }

    func testLegacySharedManifestTriggerUsesSkillFallbackInsteadOfGuessingSignalKind() throws {
        let action = ResearchAction(id: "legacy-slice", evidenceID: "legacy-trace",
            skill: .dynamicSlicing, status: .queued, reason: "old causal slice route",
            requiresRuntimeAuthorization: false, resultSummary: nil, verificationScope: nil,
            manifestTrigger: "causal.slice.requested")
        let restored = try ResearchOrchestrator(restoring: ResearchOrchestratorState(
            maximumActions: 2, actions: [action]))
        XCTAssertEqual(restored.state.actions.first?.expectedUncertaintyReduction,
            ResearchSkillID.dynamicSlicing.defaultUncertaintyReduction,
            "Shared manifest triggers are ambiguous, so migration must use the skill-level question.")
    }

    func testLegacyPausedStateWithStalledActionRestoresReplanGate() throws {
        let stalled = ResearchAction(id: "legacy-stalled", evidenceID: "stale-evidence",
            skill: .aiSemanticAnalysis, status: .stalled, reason: "old route",
            requiresRuntimeAuthorization: false, resultSummary: "No new evidence.",
            verificationScope: nil, manifestTrigger: "function.needs.semantic.explanation")
        let queued = ResearchAction(id: "legacy-queued", evidenceID: "old-queue",
            skill: .differentialExecution, status: .queued, reason: "old plan",
            requiresRuntimeAuthorization: false, resultSummary: nil, verificationScope: nil,
            manifestTrigger: "behavior.changed")
        let state = ResearchOrchestratorState(maximumActions: 4, actionsStarted: 1,
            actions: [stalled, queued], stopReason: .paused, isPaused: true)

        var restored = try ResearchOrchestrator(restoring: state)
        XCTAssertTrue(restored.state.requiresReplan,
            "Older paused records used to lose the no-evidence stop reason; the stalled action is durable evidence of that boundary.")
        restored.resume()
        XCTAssertEqual(restored.state.stopReason, .noNewEvidence)
        XCTAssertNil(restored.nextAction(availableSkills: Set(ResearchSkillID.allCases)))
    }

    func testRoutesOnlyFromConcreteEvidenceAndPreservesVerificationScope() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)
        orchestrator.route([signal("guess", .uncoveredBranch, .inferred)])
        XCTAssertTrue(orchestrator.state.actions.isEmpty)

        orchestrator.route([signal("branch-3", .uncoveredBranch, .observed)])
        let action = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.constraintSolving]))
        XCTAssertEqual(action.skill, .constraintSolving)
        try orchestrator.finishCurrentAction(.verified(summary: "Input reached branch 3", scope: "domain x=0...63; one concrete input"))
        let completed = try XCTUnwrap(orchestrator.state.actions.first)
        XCTAssertEqual(completed.status, .completed)
        XCTAssertEqual(completed.verificationScope, "domain x=0...63; one concrete input")
    }

    func testResumesSerializedWorkRoutesAroundConsentAndStopsWithoutNewEvidence() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)
        orchestrator.route([
            signal("diff-1", .unexplainedOutputDifference, .observed),
            signal("func-4", .functionsNeedSemantics, .derived)
        ])
        let staticAction = try XCTUnwrap(orchestrator.nextAction(availableSkills: Set(ResearchSkillID.allCases),
                                                                localModelAvailable: true,
                                                                skillFilter: [.aiSemanticAnalysis]))
        XCTAssertEqual(staticAction.skill, .aiSemanticAnalysis)
        try orchestrator.finishCurrentAction(.noNewEvidence(summary: "No new functions recovered"))
        XCTAssertEqual(orchestrator.state.stopReason, .noNewEvidence)
        XCTAssertTrue(orchestrator.state.requiresReplan)

        let encoded = try JSONEncoder().encode(orchestrator.state)
        let restored = try JSONDecoder().decode(ResearchOrchestratorState.self, from: encoded)
        var resumed = try ResearchOrchestrator(restoring: restored)
        resumed.resume()
        XCTAssertNil(resumed.nextAction(availableSkills: Set(ResearchSkillID.allCases)),
            "Resume alone must not restart stale queued work after the strategy stalled.")
        XCTAssertEqual(resumed.state.stopReason, .noNewEvidence)

        resumed.route([signal("func-4", .functionsNeedSemantics, .derived)])
        XCTAssertNil(resumed.nextAction(availableSkills: Set(ResearchSkillID.allCases)),
            "Duplicate evidence must not clear the persisted replan gate.")
        resumed.pause()
        resumed.resume()
        XCTAssertNil(resumed.nextAction(availableSkills: Set(ResearchSkillID.allCases)),
            "Pause/resume must preserve the need for new evidence.")

        resumed.route([signal("new-cause", .causalOutputObserved, .observed)])
        XCTAssertFalse(resumed.state.requiresReplan)
        let replannedAction = try XCTUnwrap(resumed.nextAction(
            availableSkills: Set(ResearchSkillID.allCases), evidenceFilter: ["new-cause"]))
        XCTAssertEqual(replannedAction.skill, .dynamicSlicing)
        XCTAssertFalse(replannedAction.requiresRuntimeAuthorization)
        try resumed.finishCurrentAction(.newEvidence([signal("new-coverage", .newStableCoverage, .observed)]))
        XCTAssertEqual(resumed.state.actions.last?.evidenceID, "new-coverage")
        XCTAssertTrue(resumed.state.pendingActions.contains { $0.evidenceID == "diff-1" })
        XCTAssertEqual(resumed.state.observations.map(\.id), ["diff-1", "func-4", "new-cause", "new-coverage"])
    }

    func testEmptyNewEvidenceResultStallsAndRequiresEvidenceDrivenReplan() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)
        orchestrator.route([signal("empty-result", .functionsRecovered, .derived)])
        _ = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.functionPrioritization]))
        try orchestrator.finishCurrentAction(.newEvidence([]))
        XCTAssertEqual(orchestrator.state.actions.first?.status, .stalled)
        XCTAssertTrue(orchestrator.state.requiresReplan)
        XCTAssertNil(orchestrator.nextAction(availableSkills: [.functionPrioritization]))

        orchestrator.route([signal("untrusted-guess", .candidateFunction, .inferred)])
        XCTAssertTrue(orchestrator.state.requiresReplan,
            "Inferred-only proposals are not enough to restart a stalled strategy.")
        orchestrator.route([signal("observed-difference", .unexplainedOutputDifference, .observed)])
        XCTAssertFalse(orchestrator.state.requiresReplan)
        XCTAssertNotNil(orchestrator.nextAction(availableSkills: [.differentialExecution],
            evidenceFilter: ["observed-difference"]))
    }

    func testDoesNotClaimVerificationWhenSkillOnlyInfers() throws {
        var orchestrator = try ResearchOrchestrator()
        orchestrator.route([signal("candidate-1", .candidateFunction, .derived)])
        _ = try XCTUnwrap(orchestrator.nextAction(availableSkills: Set(ResearchSkillID.allCases), runtimeAuthorized: true))
        try orchestrator.finishCurrentAction(.inferred(summary: "Looks like an input validator"))
        let action = try XCTUnwrap(orchestrator.state.actions.first)
        XCTAssertNil(action.verificationScope)
        XCTAssertTrue(action.resultSummary?.hasPrefix("Inferred：") == true)
    }

    func testActiveAutomataRouteRequiresRuntimeAuthorization() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 2)
        orchestrator.route([signal("screen-2", .unexploredUIState, .observed)])
        XCTAssertNil(orchestrator.nextAction(availableSkills: Set(ResearchSkillID.allCases)))
        XCTAssertEqual(orchestrator.state.stopReason, .waitingForRuntimeAuthorization)
        let action = try XCTUnwrap(orchestrator.nextAction(availableSkills: Set(ResearchSkillID.allCases), runtimeAuthorized: true))
        XCTAssertEqual(action.skill, .activeAutomataLearning)
    }

    func testRecoveredFunctionsRouteToManifestedPrioritizationSkill() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 2)
        orchestrator.route([signal("ghidra-hash-1", .functionsRecovered, .derived)])
        let action = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.functionPrioritization]))
        XCTAssertEqual(action.skill, .functionPrioritization)
        XCTAssertEqual(action.evidenceID, "ghidra-hash-1")
        try orchestrator.finishCurrentAction(.derived(summary: "Ranked six recovered functions"))
        XCTAssertEqual(orchestrator.state.actions.first?.status, .completed)
    }

    func testStaticCallGraphRoutesFromDerivedGhidraEvidenceWithoutRuntimeAuthorization() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 2)
        orchestrator.route([signal("static-callgraph-fixture", .staticCallGraphAvailable, .derived)])
        let action = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.callGraphAnalysis]))
        XCTAssertEqual(action.skill, .callGraphAnalysis)
        XCTAssertFalse(action.requiresRuntimeAuthorization)
        try orchestrator.finishCurrentAction(.derived(summary: "Saved 2 static CALL edges"))

        let saved = try JSONDecoder().decode(ResearchOrchestratorState.self,
            from: JSONEncoder().encode(orchestrator.state))
        XCTAssertEqual(saved.actions.first?.status, .completed)
        XCTAssertEqual(saved.actionsStarted, 1)
        XCTAssertTrue(saved.observations.contains { $0.id == "static-callgraph-fixture" })
    }

    func testFridaPcodeCorrelationRoutesAsBoundedVerificationWithoutExecutionAuthorization() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 2)
        orchestrator.route([signal("trace-correlation-fixture", .fridaPcodeCorrelationAvailable, .observed)])
        let action = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.fridaPcodeCorrelation]))
        XCTAssertEqual(action.skill, .fridaPcodeCorrelation)
        XCTAssertFalse(action.requiresRuntimeAuthorization)
        try orchestrator.finishCurrentAction(.verified(summary: "Input and return matched", scope: "one input x0=7"))
        XCTAssertEqual(orchestrator.state.actions.first?.status, .completed)
        XCTAssertEqual(orchestrator.state.actions.first?.verificationScope, "one input x0=7")
    }

    func testStaticCallGraphRetryConsumesNewBudgetAfterToolFailure() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 2)
        let signalID = "static-callgraph-retry-fixture"
        orchestrator.route([signal(signalID, .staticCallGraphAvailable, .derived)])
        _ = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.callGraphAnalysis]))
        try orchestrator.finishCurrentAction(.failed(summary: "temporary storage error"))
        orchestrator.retryBlockedAction(evidenceID: signalID, skill: .callGraphAnalysis)
        let retry = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.callGraphAnalysis]))
        XCTAssertEqual(retry.evidenceID, signalID)
        XCTAssertEqual(retry.status, .running)
        XCTAssertEqual(orchestrator.state.actionsStarted, 2)
    }

    func testEvidenceFilterSelectsRequestedAIActionAndLeavesOtherQueuedActionsUntouched() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)
        orchestrator.route([
            signal("older-function", .functionsNeedSemantics, .derived),
            signal("selected-function", .functionsNeedSemantics, .derived)
        ])

        let selected = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.aiSemanticAnalysis],
            remoteDataAuthorized: true, skillFilter: [.aiSemanticAnalysis],
            evidenceFilter: ["selected-function"]))
        XCTAssertEqual(selected.evidenceID, "selected-function")
        XCTAssertEqual(orchestrator.state.actions.first(where: { $0.evidenceID == "older-function" })?.status, .queued)
        XCTAssertEqual(orchestrator.state.actionsStarted, 1)
    }

    func testExplicitTargetRetryRequeuesOnlyThatBlockedAction() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)
        orchestrator.route([
            signal("older-function", .functionsNeedSemantics, .derived),
            signal("selected-function", .functionsNeedSemantics, .derived)
        ])
        let selected = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.aiSemanticAnalysis],
            remoteDataAuthorized: true, skillFilter: [.aiSemanticAnalysis],
            evidenceFilter: ["selected-function"]))
        try orchestrator.finishCurrentAction(.failed(summary: "temporary mapping failure"))

        orchestrator.retryBlockedAction(evidenceID: selected.evidenceID, skill: .aiSemanticAnalysis)
        let retried = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.aiSemanticAnalysis],
            remoteDataAuthorized: true, skillFilter: [.aiSemanticAnalysis],
            evidenceFilter: ["selected-function"]))
        XCTAssertEqual(retried.id, selected.id)
        XCTAssertEqual(retried.status, .running)
        XCTAssertEqual(orchestrator.state.actions.first(where: { $0.evidenceID == "older-function" })?.status, .queued)
        XCTAssertEqual(orchestrator.state.actionsStarted, 2,
            "An explicit user retry consumes one fresh action slot and must leave other queued work untouched.")
    }

    func testInterruptedActionReturnsToQueueButKeepsAttemptChargedAcrossRepeatedCrashes() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 2)
        orchestrator.route([signal("ghidra-hash-2", .functionsRecovered, .derived)])
        _ = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.functionPrioritization]))

        let saved = try JSONDecoder().decode(ResearchOrchestratorState.self,
            from: JSONEncoder().encode(orchestrator.state))
        var resumed = try ResearchOrchestrator(restoring: saved)
        resumed.recoverInterruptedActions()
        XCTAssertEqual(resumed.state.actionsStarted, 1,
            "A persisted running action may already have dispatched and must remain charged.")
        XCTAssertEqual(resumed.state.actions.first?.status, .queued)
        XCTAssertNotNil(resumed.nextAction(availableSkills: [.functionPrioritization]),
            "A remaining bounded attempt can recover the interrupted action.")
        XCTAssertEqual(resumed.state.actionsStarted, 2)

        let secondCrash = try JSONDecoder().decode(ResearchOrchestratorState.self,
            from: JSONEncoder().encode(resumed.state))
        var recoveredAgain = try ResearchOrchestrator(restoring: secondCrash)
        recoveredAgain.recoverInterruptedActions()
        XCTAssertEqual(recoveredAgain.state.actionsStarted, 2)
        XCTAssertEqual(recoveredAgain.state.actions.first?.status, .queued)
        XCTAssertEqual(recoveredAgain.state.stopReason, .budgetExhausted)
        XCTAssertNil(recoveredAgain.nextAction(availableSkills: [.functionPrioritization]),
            "Repeated crashes must not create unbounded retries beyond the action cap.")
    }

    func testNativeTraceRequestRequiresPerRunAuthorizationAfterReload() throws {
        let requestHash = String(repeating: "a", count: 64)
        let nativeRequest = ResearchSignal(id: "native-trace-request", kind: .nativeTraceRequested,
            evidenceKind: .derived, detail: "controlled native trace request", requestSHA256: requestHash)
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)
        orchestrator.route([nativeRequest])
        let queued = try XCTUnwrap(orchestrator.state.actions.first)
        XCTAssertEqual(queued.skill, .dynamicSlicing)
        XCTAssertTrue(queued.requiresRuntimeAuthorization)
        XCTAssertEqual(queued.requestSHA256, requestHash)
        XCTAssertNil(orchestrator.nextAction(availableSkills: [.dynamicSlicing],
            runtimeAuthorized: false, skillFilter: [.dynamicSlicing]))
        XCTAssertEqual(orchestrator.state.stopReason, .waitingForRuntimeAuthorization)
        XCTAssertEqual(orchestrator.state.actions.first?.status, .queued)

        let restored = try ResearchOrchestrator(restoring: orchestrator.state)
        var authorized = restored
        let action = try XCTUnwrap(authorized.nextAction(availableSkills: [.dynamicSlicing],
            runtimeAuthorized: true, skillFilter: [.dynamicSlicing]))
        XCTAssertEqual(action.id, queued.id)
        XCTAssertEqual(action.status, .running)
        XCTAssertEqual(action.requestSHA256, requestHash)
    }

    func testValidatedPersistedResultCanReconcilePreviouslyBlockedAction() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)
        orchestrator.route([signal("persisted-slice", .causalOutputObserved, .observed)])
        _ = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.dynamicSlicing]))
        try orchestrator.finishCurrentAction(.failed(summary: "transient database completion failure"))
        XCTAssertEqual(orchestrator.state.actions.first?.status, .blocked)
        XCTAssertTrue(orchestrator.reconcilePersistedResult(evidenceID: "persisted-slice",
            skill: .dynamicSlicing, summary: "validated artifact and evidence match"))
        XCTAssertEqual(orchestrator.state.actions.first?.status, .completed)
        XCTAssertEqual(orchestrator.state.actionsStarted, 1,
            "Reconciliation must not consume another budget slot for work already executed.")
    }

    func testReconciledPersistedResultAfterRestartDoesNotChargeRecoveredAttemptAgain() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)
        orchestrator.route([signal("persisted-callgraph", .staticCallGraphAvailable, .derived)])
        _ = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.callGraphAnalysis]))
        XCTAssertEqual(orchestrator.state.actionsStarted, 1)

        orchestrator.recoverInterruptedActions()
        XCTAssertEqual(orchestrator.state.actions.first?.status, .queued)
        XCTAssertEqual(orchestrator.state.actionsStarted, 1,
            "Restart recovery preserves the already charged dispatch.")
        XCTAssertTrue(orchestrator.reconcilePersistedResult(evidenceID: "persisted-callgraph",
            skill: .callGraphAnalysis, summary: "artifact and evidence validated after restart"))
        XCTAssertEqual(orchestrator.state.actions.first?.status, .completed)
        XCTAssertEqual(orchestrator.state.actionsStarted, 1,
            "Validating a saved result must not charge the recovered dispatch a second time.")
    }

    func testReconciledPersistedSemanticResultAfterRestartKeepsOriginalBudgetCharge() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)
        orchestrator.route([signal("persisted-semantic", .functionsNeedSemantics, .derived)])
        let action = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.aiSemanticAnalysis],
            localModelAvailable: true))
        let requestSHA256 = String(repeating: "a", count: 64)
        try orchestrator.bindRequestSHA256(requestSHA256, to: action.id)
        XCTAssertEqual(orchestrator.state.actionsStarted, 1)

        orchestrator.recoverInterruptedActions()
        XCTAssertEqual(orchestrator.state.actions.first?.status, .queued)
        XCTAssertTrue(orchestrator.reconcilePersistedSemanticResult(evidenceID: "persisted-semantic",
            requestSHA256: requestSHA256, summary: "saved semantic inference"))
        XCTAssertEqual(orchestrator.state.actions.first?.status, .completed)
        XCTAssertEqual(orchestrator.state.actionsStarted, 1,
            "Restoring hash-bound Inferred evidence must not consume a second model action slot.")
    }

    func testRejectsPersistedMultipleRunningActions() throws {
        let actions = ["a1", "a2"].map { id in
            ResearchAction(id: id, evidenceID: "evidence-\(id)", skill: .functionPrioritization,
                status: .running, reason: "fixture", requiresRuntimeAuthorization: false,
                resultSummary: nil, verificationScope: nil)
        }
        let invalid = ResearchOrchestratorState(maximumActions: 4, actionsStarted: 2, actions: actions)
        XCTAssertThrowsError(try ResearchOrchestrator(restoring: invalid)) { error in
            XCTAssertTrue(error.localizedDescription.contains("多个运行中动作"))
        }
    }

    func testDoesNotDispatchAnotherActionWhileOneIsRunning() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 4)
        orchestrator.route([
            signal("function-a", .functionsRecovered, .derived),
            signal("function-b", .functionsRecovered, .derived)
        ])

        let first = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.functionPrioritization]))
        XCTAssertNil(orchestrator.nextAction(availableSkills: [.functionPrioritization]))
        XCTAssertEqual(orchestrator.state.actions.filter { $0.status == .running }.map(\.id), [first.id])
        XCTAssertEqual(orchestrator.state.actionsStarted, 1)

        try orchestrator.finishCurrentAction(.derived(summary: "done"))
        XCTAssertNotNil(orchestrator.nextAction(availableSkills: [.functionPrioritization]))
    }

    func testRejectsPersistedDuplicateActionIdentifiers() throws {
        let action = ResearchAction(id: "same", evidenceID: "evidence", skill: .functionPrioritization,
            status: .queued, reason: "fixture", requiresRuntimeAuthorization: false,
            resultSummary: nil, verificationScope: nil)
        let invalid = ResearchOrchestratorState(maximumActions: 4, actionsStarted: 0, actions: [action, action])
        XCTAssertThrowsError(try ResearchOrchestrator(restoring: invalid)) { error in
            XCTAssertTrue(error.localizedDescription.contains("ID 为空或重复"))
        }
    }

    func testUnavailableSkillRetriesWhenItBecomesAvailableAfterResume() throws {
        var orchestrator = try ResearchOrchestrator(maximumActions: 2)
        orchestrator.route([signal("functions-pending-skill", .functionsRecovered, .derived)])
        XCTAssertNil(orchestrator.nextAction(availableSkills: []))
        XCTAssertEqual(orchestrator.state.actions.first?.status, .blocked)
        XCTAssertEqual(orchestrator.state.stopReason, .skillUnavailable)
        XCTAssertEqual(orchestrator.state.actionsStarted, 0)

        orchestrator.resume()
        let retried = try XCTUnwrap(orchestrator.nextAction(availableSkills: [.functionPrioritization]))
        XCTAssertEqual(retried.skill, .functionPrioritization)
        XCTAssertEqual(retried.status, .running)
        XCTAssertEqual(orchestrator.state.actionsStarted, 1)
    }

    private func signal(_ id: String, _ kind: ResearchSignalKind, _ evidence: EvidenceKind) -> ResearchSignal {
        ResearchSignal(id: id, kind: kind, evidenceKind: evidence, detail: "controlled test evidence: \(id)")
    }
}
