import XCTest
@testable import RevoReverse

final class BoundedCEGISTests: XCTestCase {
    func testCounterexampleHistoryRejectsInconsistentRecords() throws {
        let result = try BoundedCEGIS(maximumNodes: 3, maximumDomainSize: 9).synthesize(domain: -4...4) { $0 * $0 }
        XCTAssertFalse(result.counterexamples.isEmpty)
        XCTAssertTrue(result.hasConsistentHistory)
        XCTAssertTrue(result.iterations.allSatisfy { $0.candidateExpression != nil })
        var falseCounterexample = result
        let first = try XCTUnwrap(falseCounterexample.iterations.first)
        let input = try XCTUnwrap(first.counterexample)
        let candidate = try XCTUnwrap(first.candidateExpression)
        let observationIndex = try XCTUnwrap(falseCounterexample.referenceOutputs.firstIndex { $0.input == input })
        falseCounterexample.referenceOutputs[observationIndex].output = try XCTUnwrap(candidate.evaluate(input))
        XCTAssertFalse(falseCounterexample.hasConsistentHistory)
        var modified = result
        modified.counterexamples.removeAll()
        XCTAssertFalse(modified.hasConsistentHistory)
        modified = result
        modified.iterations[modified.iterations.count - 1].candidate = "unrelated"
        XCTAssertFalse(modified.hasConsistentHistory)
        modified = result
        modified.iterations[1].sampledInputs = modified.iterations[0].sampledInputs
        XCTAssertFalse(modified.hasConsistentHistory)
    }
    func testCEGISExportArtifactReadRejectsOversizedFile() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("CEGISReadLimit-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("artifact.json")
        let content = Data("{}".utf8)
        try content.write(to: file)
        XCTAssertEqual(try ZipPackagingSkill.readCEGISArtifact(file), content)
        let handle = try FileHandle(forWritingTo: file)
        try handle.truncate(atOffset: UInt64(16 * 1_024 * 1_024 + 1))
        try handle.close()
        XCTAssertThrowsError(try ZipPackagingSkill.readCEGISArtifact(file))
    }
    func testGrammarHonorsCancellationDuringCandidateGeneration() throws {
        var grammar = ExpressionGrammar(maximumCandidates: 50_000)
        var checks = 0
        XCTAssertThrowsError(try grammar.expressions(ofSize: 5) {
            checks += 1
            if checks == 30 { throw CEGISError.cancelled }
        }) { XCTAssertEqual($0 as? CEGISError, .cancelled) }
        XCTAssertEqual(checks, 30)
    }
    func testGrammarRetainsBothOrdersForSubtraction() throws {
        var grammar = ExpressionGrammar(maximumCandidates: 50_000)
        let expressions = try grammar.expressions(ofSize: 3)
        XCTAssertTrue(expressions.contains(.subtract(.input, .constant(1))))
        XCTAssertTrue(expressions.contains(.subtract(.constant(1), .input)))
    }

    func testInitialInputsSeedTheFirstCandidateAndAreValidated() throws {
        var executedInputs = Set<Int64>()
        let result = try BoundedCEGIS(maximumNodes: 5, maximumDomainSize: 17)
            .synthesize(domain: -8...8, initialInputs: [6]) { input in
                executedInputs.insert(input)
                return input * input + 3
            }
        XCTAssertEqual(result.iterations.first?.sampledInputs, [0, 6])
        XCTAssertTrue(executedInputs.contains(6), "The seeded sample must be sent to the reference oracle.")
        XCTAssertTrue(result.hasConsistentHistory)

        XCTAssertThrowsError(try BoundedCEGIS(maximumDomainSize: 17)
            .synthesize(domain: -8...8, initialInputs: [9]) { $0 }) {
                XCTAssertEqual($0 as? CEGISError, .invalidInitialInputs)
            }
        XCTAssertThrowsError(try BoundedCEGIS(maximumDomainSize: 17)
            .synthesize(domain: -8...8, initialInputs: [2, 2]) { $0 }) {
                XCTAssertEqual($0 as? CEGISError, .invalidInitialInputs)
            }
    }

    func testSynthesizesAgainstExecutableAndRetainsCounterexample() throws {
        let source = Bundle.module.url(forResource: "CEGISFixture", withExtension: "c", subdirectory: "Fixtures")!
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinCEGIS-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let binary = scratch.appendingPathComponent("CEGISFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-o", binary.path, source.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let result = try BoundedCEGIS(maximumNodes: 5, maximumDomainSize: 64).synthesize(domain: -16...16) { input in
            let run = try ProcessRunner.run(binary.path, [String(input)], timeout: 5)
            XCTAssertEqual(run.status, 0, run.stderr)
            return try XCTUnwrap(Int64(run.stdout.trimmingCharacters(in: .whitespacesAndNewlines)))
        }

        XCTAssertFalse(result.counterexamples.isEmpty)
        XCTAssertGreaterThan(result.iterations.count, 1)
        XCTAssertEqual(result.exhaustivelyVerifiedInputCount, 33)
        XCTAssertTrue(result.sourceLikeFunction.contains("reconstructed"))
        for input in -16...16 {
            let reference = try ProcessRunner.run(binary.path, [String(input)], timeout: 5)
            XCTAssertEqual(result.expression.evaluate(Int64(input)), Int64(reference.stdout.trimmingCharacters(in: .whitespacesAndNewlines)))
        }
    }

    func testRejectsOversizedDomain() throws {
        let synthesizer = try BoundedCEGIS(maximumDomainSize: 4)
        XCTAssertThrowsError(try synthesizer.synthesize(domain: 0...4) { $0 }) {
            XCTAssertEqual($0 as? CEGISError, .domainTooLarge(4))
        }
    }

    func testStopsWhenReferenceExceedsGlobalExecutionBudget() throws {
        let synthesizer = try BoundedCEGIS(maximumNodes: 1, maximumDomainSize: 8,
            maximumExecutionTime: 0.01)
        XCTAssertThrowsError(try synthesizer.synthesize(domain: 0...3) { input in
            Thread.sleep(forTimeInterval: 0.02)
            return input
        }) {
            XCTAssertEqual($0 as? CEGISError, .executionTimeBudgetExceeded)
        }
    }

    func testCancellationStopsBeforeCallingReferenceOracle() throws {
        let synthesizer = try BoundedCEGIS(maximumNodes: 3, maximumDomainSize: 8)
        let cancellation = ProcessCancellationToken()
        cancellation.cancel()
        XCTAssertThrowsError(try synthesizer.synthesize(domain: 0...3, cancellationToken: cancellation) { _ in
            XCTFail("A cancelled CEGIS run must not call its reference program.")
            return 0
        }) {
            XCTAssertEqual($0 as? CEGISError, .cancelled)
        }
    }

    func testPureFunctionExpressionEvaluationAndOverflow() {
        let expr = PureFunctionExpression.add(.multiply(.input, .constant(3)), .constant(1))
        XCTAssertEqual(expr.description, "((x * 3) + 1)")
        XCTAssertEqual(expr.nodeCount, 5)
        XCTAssertEqual(expr.evaluate(5), 16)
        XCTAssertEqual(expr.evaluate(-2), -5)

        let overflow = PureFunctionExpression.multiply(.constant(Int64.max), .constant(2))
        XCTAssertNil(overflow.evaluate(0))

        let negateOverflow = PureFunctionExpression.negate(.constant(Int64.min))
        XCTAssertNil(negateOverflow.evaluate(0))
    }

    func testSynthesizesBitwiseAndParity() throws {
        let synthesizer = try BoundedCEGIS(maximumNodes: 3, maximumDomainSize: 16)
        let result = try synthesizer.synthesize(domain: 0...15) { $0 & 1 }
        XCTAssertTrue(result.hasConsistentHistory)
        XCTAssertFalse(result.counterexamples.isEmpty)
        XCTAssertEqual(result.exhaustivelyVerifiedInputCount, 16)
        XCTAssertTrue(result.sourceLikeFunction.contains("&"))
        for x in 0...15 {
            XCTAssertEqual(result.expression.evaluate(Int64(x)), Int64(x & 1))
        }
    }

    func testSynthesizesBitwiseXorMask() throws {
        let synthesizer = try BoundedCEGIS(maximumNodes: 3, maximumDomainSize: 16)
        let result = try synthesizer.synthesize(domain: 0...15) { $0 ^ 2 }
        XCTAssertTrue(result.hasConsistentHistory)
        XCTAssertFalse(result.counterexamples.isEmpty)
        XCTAssertEqual(result.exhaustivelyVerifiedInputCount, 16)
        XCTAssertTrue(result.sourceLikeFunction.contains("^"))
        for x in 0...15 {
            XCTAssertEqual(result.expression.evaluate(Int64(x)), Int64(x ^ 2))
        }
    }

    func testBitwiseExpressionsEvaluateAndSerializeProperly() throws {
        let andExpr = PureFunctionExpression.bitwiseAnd(.input, .constant(1))
        XCTAssertEqual(andExpr.description, "(x & 1)")
        XCTAssertEqual(andExpr.nodeCount, 3)
        XCTAssertEqual(andExpr.evaluate(7), 1)
        XCTAssertEqual(andExpr.evaluate(8), 0)

        let xorExpr = PureFunctionExpression.bitwiseXor(.input, .constant(0x0F))
        XCTAssertEqual(xorExpr.description, "(x ^ 15)")
        XCTAssertEqual(xorExpr.nodeCount, 3)
        XCTAssertEqual(xorExpr.evaluate(0x05), 0x0A)

        // JSON serialization roundtrip
        let encoder = JSONEncoder.revo
        let data = try encoder.encode(andExpr)
        let decoder = JSONDecoder.revo
        let decoded = try decoder.decode(PureFunctionExpression.self, from: data)
        XCTAssertEqual(decoded, andExpr)
    }

    func testIncludeBitwiseToggleControlsGrammarCandidates() throws {
        var withBitwise = ExpressionGrammar(maximumCandidates: 50_000, includeBitwise: true)
        let expressionsWith = try withBitwise.expressions(ofSize: 3)
        XCTAssertTrue(expressionsWith.contains(where: { $0.description.contains("&") }))
        XCTAssertTrue(expressionsWith.contains(where: { $0.description.contains("^") }))

        var withoutBitwise = ExpressionGrammar(maximumCandidates: 50_000, includeBitwise: false)
        let expressionsWithout = try withoutBitwise.expressions(ofSize: 3)
        XCTAssertFalse(expressionsWithout.contains(where: { $0.description.contains("&") }))
        XCTAssertFalse(expressionsWithout.contains(where: { $0.description.contains("^") }))
    }

    func testCEGISResultToMermaidAndDelegation() throws {
        let result = try BoundedCEGIS(maximumNodes: 3, maximumDomainSize: 9).synthesize(domain: -4...4) { $0 * $0 }
        let mermaid = result.toMermaid()
        XCTAssertTrue(mermaid.hasPrefix("flowchart TD"))
        XCTAssertTrue(mermaid.contains("subgraph CEGISLoop"))
        XCTAssertTrue(mermaid.contains("反例证伪"))
        XCTAssertTrue(mermaid.contains("subgraph Synthesized"))
        XCTAssertTrue(mermaid.contains("完备验证点数: 9 个"))

        let function = GhidraFunction(name: "sq", entryAddress: "0x1000", imageRelativeOffset: "0x1000",
                                     signature: "long long sq(long long x)", bodyBytes: 16, thunk: false,
                                     decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return x*x;")
        let artifact = CEGISArtifact(
            schemaVersion: 3, evidenceID: "cegis-1", signalID: "cegis-1-request-1",
            projectID: "proj", binarySHA256: "sha", sourceGhidraEvidenceID: "ghidra-1",
            function: function, argumentPrefix: [], domain: -4...4, maximumNodes: 3, result: result
        )
        XCTAssertEqual(artifact.toMermaid(), mermaid)
        XCTAssertTrue(mermaid.contains("满足有限域"))
        XCTAssertTrue(mermaid.contains("有限域验证通过"))
        XCTAssertFalse(mermaid.contains("满足全域"))
        XCTAssertFalse(mermaid.contains("全域等价验证通过"))
    }
}
