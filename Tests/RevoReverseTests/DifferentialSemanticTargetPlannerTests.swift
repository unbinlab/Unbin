import XCTest
@testable import RevoReverse

final class DifferentialSemanticTargetPlannerTests: XCTestCase {
    func testMapsStableChangedFunctionToUniqueDecompiledOffset() throws {
        let (baseline, variant, result) = try traces(baseFunctions: ["0x100"], variantFunctions: ["0x100", "0x300"])
        let targetFunction = function("rope_action", offset: "0x300")
        let unrelatedFunction = function("stable_entry", offset: "0x100")
        let analysis = ghidra([unrelatedFunction, targetFunction])

        let targets = DifferentialSemanticTargetPlanner.plan(result: result, baseline: baseline,
            variant: variant, analysis: analysis)

        XCTAssertEqual(targets.map(\.function.imageRelativeOffset), ["0x300"])
        XCTAssertEqual(targets.first?.function.name, "rope_action")
        XCTAssertEqual(targets.first?.observedEventIdentifiers, ["0x300"])
        XCTAssertEqual(targets.first?.matchBasis, "image-relative-offset")
    }

    func testMapsLLVMSourceQualifiedFunctionsOnlyToUniqueExactGhidraSymbols() throws {
        let (baseline, variant, result) = try traces(
            baseFunctions: ["DifferentialFixture.c:idle_action"],
            variantFunctions: ["DifferentialFixture.c:tap_action"])
        let analysis = ghidra([
            function("tap_action", offset: "0x300"),
            function("idle_action", offset: "0x400")
        ])

        let targets = DifferentialSemanticTargetPlanner.plan(result: result, baseline: baseline,
            variant: variant, analysis: analysis)

        XCTAssertEqual(targets.map(\.function.name), ["tap_action", "idle_action"])
        XCTAssertTrue(targets.allSatisfy { $0.matchBasis == "source-qualified-symbol-name" })
        XCTAssertEqual(targets.map(\.observedEventIdentifiers), [
            ["DifferentialFixture.c:tap_action"], ["DifferentialFixture.c:idle_action"]
        ])

        let ambiguous = ghidra([
            function("tap_action", offset: "0x300"),
            function("tap_action", offset: "0x500"),
            function("idle_action", offset: "0x400")
        ])
        let ambiguousTargets = DifferentialSemanticTargetPlanner.plan(result: result,
            baseline: baseline, variant: variant, analysis: ambiguous)
        XCTAssertEqual(ambiguousTargets.map(\.function.name), ["idle_action"],
            "A duplicated Ghidra symbol must not resolve to an arbitrary function.")
    }

    func testMapsChangedRawReturnOnlyWhenEveryRunCarriesOneExactFunctionAndReturn() throws {
        func trace(_ runID: String, _ condition: String, _ resultValue: String) -> ExecutionTrace {
            ExecutionTrace(runID: runID, experimentID: "return-diff", conditionID: condition,
                binarySHA256: "fixture-hash", imageUUID: nil, architecture: "arm64",
                toolVersion: "owned-tracer/1", inputSequence: [], events: [
                    TraceEvent(kind: .function, identifier: "0x300"),
                    TraceEvent(kind: .state, identifier: "raw-x0-argument:_rope_action", value: "0x1"),
                    TraceEvent(kind: .state, identifier: "raw-x0-return:_rope_action", value: resultValue)
                ], timestamp: .distantPast)
        }
        let baseline = [trace("b1", "base", "0x0"), trace("b2", "base", "0x0")]
        let variant = [trace("v1", "tap", "0x1"), trace("v2", "tap", "0x1")]
        let result = try DifferentialExecution.compare(baseline: baseline, variant: variant)
        let targetFunction = function("rope_action", offset: "0x300")

        let targets = DifferentialSemanticTargetPlanner.plan(result: result, baseline: baseline,
            variant: variant, analysis: ghidra([targetFunction]))

        XCTAssertEqual(targets.map(\.function.name), ["rope_action"])
        XCTAssertEqual(targets.first?.observedEventIdentifiers, ["raw-x0-return:_rope_action"])
        XCTAssertEqual(targets.first?.matchBasis, "changed-return-of-uniquely-traced-function")

        var missingBaselineReturn = baseline
        missingBaselineReturn[0].events.removeAll { $0.identifier == "raw-x0-return:_rope_action" }
        let incompleteResult = try DifferentialExecution.compare(baseline: missingBaselineReturn, variant: variant)
        XCTAssertTrue(DifferentialSemanticTargetPlanner.plan(result: incompleteResult,
            baseline: missingBaselineReturn, variant: variant, analysis: ghidra([targetFunction])).isEmpty)
    }

    func testRejectsAmbiguousOffsetsThunksUndecompiledFunctionsAndMismatchedRunIdentity() throws {
        let (baseline, variant, result) = try traces(baseFunctions: ["0x100"], variantFunctions: ["0x100", "0x300"])
        let duplicateOffset = ghidra([
            function("first", offset: "0x300"),
            function("second", offset: "0x300")
        ])
        XCTAssertTrue(DifferentialSemanticTargetPlanner.plan(result: result, baseline: baseline,
            variant: variant, analysis: duplicateOffset).isEmpty)

        let notDecompiled = function("unavailable", offset: "0x300", status: "not-decompiled")
        XCTAssertTrue(DifferentialSemanticTargetPlanner.plan(result: result, baseline: baseline,
            variant: variant, analysis: ghidra([notDecompiled])).isEmpty)

        let thunk = function("thunk", offset: "0x300", thunk: true)
        XCTAssertTrue(DifferentialSemanticTargetPlanner.plan(result: result, baseline: baseline,
            variant: variant, analysis: ghidra([thunk])).isEmpty)

        var reorderedResult = result
        reorderedResult.variantRunIDs.reverse()
        XCTAssertTrue(DifferentialSemanticTargetPlanner.plan(result: reorderedResult, baseline: baseline,
            variant: variant, analysis: ghidra([function("rope_action", offset: "0x300")])).isEmpty)

        var wrongHash = ghidra([function("rope_action", offset: "0x300")])
        wrongHash.sha256 = "another-binary"
        XCTAssertTrue(DifferentialSemanticTargetPlanner.plan(result: result, baseline: baseline,
            variant: variant, analysis: wrongHash).isEmpty)
    }

    private func traces(baseFunctions: [String], variantFunctions: [String])
        throws -> (baseline: [ExecutionTrace], variant: [ExecutionTrace], result: DifferentialResult) {
        func make(_ runID: String, _ condition: String, _ functions: [String]) -> ExecutionTrace {
            ExecutionTrace(runID: runID, experimentID: "offset-diff", conditionID: condition,
                binarySHA256: "fixture-hash", imageUUID: nil, architecture: "arm64",
                toolVersion: "owned-tracer/1", inputSequence: [],
                events: functions.map { TraceEvent(kind: .function, identifier: $0) }, timestamp: .distantPast)
        }
        let baseline = [make("b1", "base", baseFunctions), make("b2", "base", baseFunctions)]
        let variant = [make("v1", "input", variantFunctions), make("v2", "input", variantFunctions)]
        return (baseline, variant, try DifferentialExecution.compare(baseline: baseline, variant: variant))
    }

    private func function(_ name: String, offset: String, thunk: Bool = false,
                          status: String = "decompiled") -> GhidraFunction {
        GhidraFunction(name: name, entryAddress: offset, imageRelativeOffset: offset,
            signature: "void \(name)()", bodyBytes: 16, thunk: thunk,
            decompilationStatus: status, calledAddresses: [], pseudocode: "return;")
    }

    private func ghidra(_ functions: [GhidraFunction]) -> GhidraResult {
        GhidraResult(schemaVersion: 1, program: "owned-planner-fixture",
            languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: false,
            functions: functions, sha256: "fixture-hash", analysisArchitecture: "arm64")
    }
}
