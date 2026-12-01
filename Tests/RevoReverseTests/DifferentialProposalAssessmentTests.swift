import XCTest
@testable import RevoReverse

final class DifferentialProposalAssessmentTests: XCTestCase {
    func testNumericFollowUpClassifiesBaselineVariantNovelAndBaselineDrift() throws {
        let fixture = try makeNumericFixture()

        XCTAssertEqual(try fixture.assess(childBaseline: [fixture.common, fixture.common],
            childVariant: [fixture.common, fixture.common]).outcome, .testedInputMatchesParentBaseline)
        XCTAssertEqual(try fixture.assess(childBaseline: [fixture.common, fixture.common],
            childVariant: [fixture.high, fixture.high]).outcome, .testedInputMatchesParentVariant)
        XCTAssertEqual(try fixture.assess(childBaseline: [fixture.common, fixture.common],
            childVariant: [fixture.novel, fixture.novel]).outcome, .testedInputShowsNovelBehavior)

        let drifted = [fixture.drifted, fixture.drifted]
        XCTAssertEqual(try fixture.assess(childBaseline: drifted,
            childVariant: [fixture.high, fixture.high]).outcome, .baselineBehaviorDrifted)
    }

    func testStabilityFollowUpReportsPersistenceDisappearanceAndProfileChange() throws {
        let fixture = try makeStabilityFixture()

        let persistent = try fixture.assess(
            childBaseline: [fixture.common + [fixture.transientA], fixture.common],
            childVariant: [fixture.high, fixture.high])
        XCTAssertEqual(persistent.outcome, .priorInstabilityPersists)
        XCTAssertEqual(persistent.parentUnstableEventKeys, [fixture.transientA.stableKey])
        XCTAssertEqual(persistent.childUnstableEventKeys, [fixture.transientA.stableKey])

        let disappeared = try fixture.assess(
            childBaseline: [fixture.common, fixture.common], childVariant: [fixture.high, fixture.high])
        XCTAssertEqual(disappeared.outcome, .priorInstabilityNotObserved)
        XCTAssertEqual(disappeared.instabilityKeysNoLongerPresent, [fixture.transientA.stableKey])

        let changed = try fixture.assess(
            childBaseline: [fixture.common + [fixture.transientB], fixture.common],
            childVariant: [fixture.high, fixture.high])
        XCTAssertEqual(changed.outcome, .instabilityProfileChanged)
        XCTAssertEqual(changed.instabilityKeysNoLongerPresent, [fixture.transientA.stableKey])
        XCTAssertEqual(changed.newlyUnstableEventKeys, [fixture.transientB.stableKey])
    }

    func testAssessmentEvidenceIsStableAndRoundTrips() throws {
        let fixture = try makeNumericFixture()
        let assessment = try fixture.assess(childBaseline: [fixture.common, fixture.common],
            childVariant: [fixture.common, fixture.common])
        let childEvidenceID = "execution-diff-child"
        let evidence = assessment.evidenceRecord(childDifferentialEvidenceID: childEvidenceID)
        let decoded = try JSONDecoder.revo.decode(DifferentialProposalAssessment.self,
            from: JSONEncoder.revo.encode(assessment))

        XCTAssertEqual(decoded, assessment)
        XCTAssertTrue(assessment.matchesEvidenceRecord(evidence,
            childDifferentialEvidenceID: childEvidenceID))
        XCTAssertEqual(evidence.kind, .derived)
        XCTAssertEqual(Set(evidence.provenance?.relatedEvidenceIDs ?? []),
            Set([fixture.parentEvidenceID, childEvidenceID]))
        XCTAssertTrue(evidence.detail.contains("不代表语义等价"))
    }

    private struct Fixture {
        let projectID = "owned-assessment-fixture"
        let binarySHA256 = String(repeating: "a", count: 64)
        let parentEvidenceID: String
        let parent: DifferentialExecutionArtifact
        let proposal: DifferentialExperimentProposal
        let common = [TraceEvent(kind: .function, identifier: "0x100")]
        let high = [TraceEvent(kind: .function, identifier: "0x100"),
                    TraceEvent(kind: .basicBlock, identifier: "0x180")]
        let novel = [TraceEvent(kind: .function, identifier: "0x100"),
                     TraceEvent(kind: .basicBlock, identifier: "0x1A0")]
        let drifted = [TraceEvent(kind: .function, identifier: "0x100"),
                       TraceEvent(kind: .state, identifier: "mode", value: "drift")]
        let transientA = TraceEvent(kind: .state, identifier: "nonce", value: "a")
        let transientB = TraceEvent(kind: .state, identifier: "nonce", value: "b")

        func assess(childBaseline baselineEvents: [[TraceEvent]],
                    childVariant variantEvents: [[TraceEvent]]) throws -> DifferentialProposalAssessment {
            let baseline = try makeChildTraces(condition: proposal.baseline, events: baselineEvents, prefix: "cb")
            let variant = try makeChildTraces(condition: proposal.variant, events: variantEvents, prefix: "cv")
            let result = try DifferentialExecution.compare(baseline: baseline, variant: variant)
            return try DifferentialProposalAssessment.evaluate(projectID: projectID,
                binarySHA256: binarySHA256, sourceDifferentialEvidenceID: parentEvidenceID,
                parent: parent, proposal: proposal, childExperimentID: proposal.experimentID,
                childBaseline: baseline, childVariant: variant, childResult: result,
                collectionContext: parent.collectionContext)
        }

        private func makeChildTraces(condition: RuntimeExecutionCondition, events: [[TraceEvent]],
                                     prefix: String) throws -> [ExecutionTrace] {
            guard !events.isEmpty, events.count <= proposal.repeatCount else {
                throw NSError(domain: "DifferentialProposalAssessmentTests", code: 1)
            }
            return (0..<proposal.repeatCount).map { index in
                let runEvents = events[index % events.count]
                return ExecutionTrace(runID: "\(prefix)-\(index)", experimentID: proposal.experimentID,
                    conditionID: condition.id, binarySHA256: binarySHA256, imageUUID: "owned-image",
                    architecture: "arm64", toolVersion: "owned-tracer/1",
                    inputSequence: condition.inputSequence, events: runEvents, timestamp: .distantPast,
                    parentProposalID: proposal.id, parentDifferentialEvidenceID: parentEvidenceID)
            }
        }
    }

    private func makeNumericFixture() throws -> Fixture {
        try makeFixture(baselineRuns: [
            [.init(kind: .function, identifier: "0x100")],
            [.init(kind: .function, identifier: "0x100")]
        ])
    }

    private func makeStabilityFixture() throws -> Fixture {
        try makeFixture(baselineRuns: [
            [.init(kind: .function, identifier: "0x100"), .init(kind: .state, identifier: "nonce", value: "a")],
            [.init(kind: .function, identifier: "0x100")]
        ])
    }

    private func makeFixture(baselineRuns: [[TraceEvent]]) throws -> Fixture {
        let context = DifferentialCollectionContext(adapter: .llvmProfile, symbol: nil)
        let baseline = baselineRuns.enumerated().map { index, events in
            sourceTrace("b\(index)", conditionID: "base", input: ["0"], events: events)
        }
        let variant = (0..<2).map { index in
            sourceTrace("v\(index)", conditionID: "variant", input: ["8"],
                events: [.init(kind: .function, identifier: "0x100"),
                         .init(kind: .basicBlock, identifier: "0x180")])
        }
        let result = try DifferentialExecution.compare(baseline: baseline, variant: variant)
        let sourceMap = Dictionary((baseline + variant).map { ($0.runID, "observed-\($0.runID)") },
            uniquingKeysWith: { first, _ in first })
        let projectID = "owned-assessment-fixture"
        let binarySHA256 = String(repeating: "a", count: 64)
        let plan = ExperimentPlanner.plan(projectID: projectID, binarySHA256: binarySHA256,
            baseline: baseline, variant: variant, result: result,
            sourceEvidenceIDsByRunID: sourceMap, collectionContext: context)
        let proposal = try XCTUnwrap(plan.proposals.first)
        let parentEvidenceID = proposal.sourceDifferentialEvidenceID
        let parent = DifferentialExecutionArtifact(schemaVersion: 3, projectID: projectID,
            binarySHA256: binarySHA256, experimentID: result.experimentID,
            sourceEvidenceIDsByRunID: sourceMap, baseline: baseline, variant: variant,
            result: result, experimentPlan: plan, collectionContext: context)
        return Fixture(parentEvidenceID: parentEvidenceID, parent: parent, proposal: proposal)
    }

    private func sourceTrace(_ runID: String, conditionID: String, input: [String],
                             events: [TraceEvent]) -> ExecutionTrace {
        ExecutionTrace(runID: runID, experimentID: "assessment-parent", conditionID: conditionID,
            binarySHA256: String(repeating: "a", count: 64), imageUUID: "owned-image",
            architecture: "arm64", toolVersion: "owned-tracer/1", inputSequence: input,
            events: events, timestamp: .distantPast)
    }
}
