import XCTest
@testable import RevoReverse

final class ExperimentPlannerTests: XCTestCase {
    func testNumericMidpointProposalIsDeterministicAndRequiresAuthorization() throws {
        let baseline = [trace("b1", "base", ["0"], [
            .init(kind: .function, identifier: "0x100")
        ]), trace("b2", "base", ["0"], [
            .init(kind: .function, identifier: "0x100")
        ])]
        let variant = [trace("v1", "variant", ["8"], [
            .init(kind: .function, identifier: "0x100"), .init(kind: .basicBlock, identifier: "0x180")
        ]), trace("v2", "variant", ["8"], [
            .init(kind: .function, identifier: "0x100"), .init(kind: .basicBlock, identifier: "0x180")
        ])]
        let result = try DifferentialExecution.compare(baseline: baseline, variant: variant)
        let sourceMap = ["b1": "obs-b1", "b2": "obs-b2", "v1": "obs-v1", "v2": "obs-v2"]
        let plan = ExperimentPlanner.plan(projectID: "owned", binarySHA256: "sha-owned",
            baseline: baseline, variant: variant, result: result,
            sourceEvidenceIDsByRunID: sourceMap)

        XCTAssertEqual(plan.proposals.count, 1)
        let proposal = try XCTUnwrap(plan.proposals.first)
        XCTAssertEqual(proposal.kind, .numericMidpoint)
        XCTAssertEqual(proposal.changedArgumentIndex, 0)
        XCTAssertEqual(proposal.baseline.inputSequence, ["0"])
        XCTAssertEqual(proposal.variant.inputSequence, ["4"])
        XCTAssertEqual(proposal.repeatCount, 2)
        XCTAssertTrue(proposal.requiresRuntimeAuthorization)
        XCTAssertEqual(Set(proposal.sourceRunIDs), Set(["b1", "b2", "v1", "v2"]))
        XCTAssertTrue(proposal.expectedUncertaintyReduction.contains("不假设分支行为单调"))
        XCTAssertEqual(ExperimentPlanner.plan(projectID: "owned", binarySHA256: "sha-owned",
            baseline: baseline, variant: variant, result: result,
            sourceEvidenceIDsByRunID: sourceMap), plan)
        XCTAssertEqual(try JSONDecoder.revo.decode(DifferentialExperimentPlan.self,
            from: JSONEncoder.revo.encode(plan)), plan)
    }

    func testMultiArgumentDifferenceProducesOneFactorContrasts() throws {
        let baseline = [trace("b1", "base", ["10", "alpha"], [
            .init(kind: .function, identifier: "0x100")
        ]), trace("b2", "base", ["10", "alpha"], [
            .init(kind: .function, identifier: "0x100")
        ])]
        let variant = [trace("v1", "variant", ["20", "beta"], [
            .init(kind: .function, identifier: "0x100"), .init(kind: .state, identifier: "mode", value: "changed")
        ]), trace("v2", "variant", ["20", "beta"], [
            .init(kind: .function, identifier: "0x100"), .init(kind: .state, identifier: "mode", value: "changed")
        ])]
        let result = try DifferentialExecution.compare(baseline: baseline, variant: variant)
        let plan = ExperimentPlanner.plan(projectID: "owned", binarySHA256: "sha-owned",
            baseline: baseline, variant: variant, result: result,
            sourceEvidenceIDsByRunID: ["b1": "obs-b1", "b2": "obs-b2", "v1": "obs-v1", "v2": "obs-v2"])

        XCTAssertEqual(plan.proposals.map(\.changedArgumentIndex), [0, 1])
        XCTAssertEqual(plan.proposals.map(\.variant.inputSequence), [["20", "alpha"], ["10", "beta"]])
        XCTAssertTrue(plan.proposals.allSatisfy { $0.kind == .isolateArgument && $0.repeatCount == 2 })
        XCTAssertTrue(plan.proposals.allSatisfy(\.requiresRuntimeAuthorization))
    }

    func testUnstableEventsProposeBoundedAdditionalRepeatsOnly() throws {
        let baseline = [trace("b1", "base", [], [
            .init(kind: .function, identifier: "0x100"), .init(kind: .state, identifier: "transient", value: "a")
        ]), trace("b2", "base", [], [
            .init(kind: .function, identifier: "0x100"), .init(kind: .state, identifier: "transient", value: "b")
        ])]
        let variant = [trace("v1", "variant", ["tap"], [.init(kind: .function, identifier: "0x100")]),
                       trace("v2", "variant", ["tap"], [.init(kind: .function, identifier: "0x100")])]
        let result = try DifferentialExecution.compare(baseline: baseline, variant: variant)
        let plan = ExperimentPlanner.plan(projectID: "owned", binarySHA256: "sha-owned",
            baseline: baseline, variant: variant, result: result,
            sourceEvidenceIDsByRunID: ["b1": "obs-b1", "b2": "obs-b2", "v1": "obs-v1", "v2": "obs-v2"])

        XCTAssertFalse(result.unstableEventKeys.isEmpty)
        XCTAssertEqual(plan.proposals.count, 1)
        XCTAssertEqual(plan.proposals[0].kind, .repeatForStability)
        XCTAssertEqual(plan.proposals[0].repeatCount, ExperimentPlanner.maximumRepeatCount)
        XCTAssertEqual(plan.proposals[0].baseline.inputSequence, [])
        XCTAssertEqual(plan.proposals[0].variant.inputSequence, ["tap"])
        XCTAssertEqual(plan.proposals[0].experimentID, "planned-" + String(plan.proposals[0].id.dropFirst("experiment-plan-".count).prefix(24)))
        XCTAssertTrue(plan.proposals[0].requiresRuntimeAuthorization)
    }

    private func trace(_ runID: String, _ conditionID: String, _ inputs: [String],
                       _ events: [TraceEvent]) -> ExecutionTrace {
        ExecutionTrace(runID: runID, experimentID: "source-exp", conditionID: conditionID,
            binarySHA256: "sha-owned", imageUUID: "owned-image", architecture: "arm64",
            toolVersion: "owned-controlled-tracer/1", inputSequence: inputs,
            events: events, timestamp: .distantPast)
    }
}
