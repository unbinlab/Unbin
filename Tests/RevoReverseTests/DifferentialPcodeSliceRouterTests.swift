import XCTest
@testable import RevoReverse

final class DifferentialPcodeSliceRouterTests: XCTestCase {
    func testSignedByteModelPreservesNegativeValueAsLowBitsForX0() throws {
        let candidate = candidate(domain: .signed(name: "value", width: 8, lower: -128, upper: 127))
        let request = try XCTUnwrap(DifferentialPcodeSliceRouter.plan(candidate: candidate,
            execution: execution(candidate: candidate, rawInput: 0xFF, width: 8,
                signedness: .signedBitVector)))

        XCTAssertEqual(request.rawInput, 255)
        XCTAssertEqual(request.displayedInput, "value=-1 (Int8; x0=0xFF)")
        XCTAssertEqual(request.inputSignedness, .signedBitVector)
    }

    func testUnsignedWordModelKeepsUnsignedInterpretation() throws {
        let candidate = candidate(domain: .unsigned(name: "value", width: 32,
            lower: 0, upper: UInt64(UInt32.max)))
        let request = try XCTUnwrap(DifferentialPcodeSliceRouter.plan(candidate: candidate,
            execution: execution(candidate: candidate, rawInput: 0xFFFF_FFFF, width: 32,
                signedness: .unsignedBitVector)))

        XCTAssertEqual(request.rawInput, 4_294_967_295)
        XCTAssertEqual(request.displayedInput, "value=4294967295 (UInt32; x0=0xFFFFFFFF)")
        XCTAssertEqual(request.inputSignedness, .unsignedBitVector)
    }

    func testRejectsNonFirstArgumentAndMismatchedSolverSemantics() {
        let nonFirst = candidate(domain: .signed(name: "value", width: 8, lower: -128, upper: 127),
            parameters: [parameter("flag"), parameter("value")])
        XCTAssertNil(DifferentialPcodeSliceRouter.plan(candidate: nonFirst,
            execution: execution(candidate: nonFirst, rawInput: 0xFF, width: 8,
                signedness: .signedBitVector)))

        let candidate = candidate(domain: .signed(name: "value", width: 8, lower: -128, upper: 127))
        XCTAssertNil(DifferentialPcodeSliceRouter.plan(candidate: candidate,
            execution: execution(candidate: candidate, rawInput: 0xFF, width: 8,
                signedness: .unsignedBitVector)))
    }

    func testRejectsValuesOutsidePcodeSignedLongInputRange() {
        let candidate = candidate(domain: .unsigned(name: "value", width: 64,
            lower: 0, upper: UInt64.max))
        XCTAssertNil(DifferentialPcodeSliceRouter.plan(candidate: candidate,
            execution: execution(candidate: candidate, rawInput: UInt64.max, width: 64,
                signedness: .unsignedBitVector)))
    }

    func testParsesFirstParameterFromSignatureWhenParametersArrayIsNil() throws {
        let function = GhidraFunction(name: "signatureTarget", entryAddress: "1000",
            imageRelativeOffset: "0x1000", signature: "int signatureTarget(int32_t value)",
            bodyBytes: 16, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "if (value < 0) return 1;", parameters: nil)
        let candidate = AutomaticConstraintCandidate(function: function, branchIndex: 0,
            direction: .conditionTrue, domain: .signed(name: "value", width: 32, lower: -100, upper: 100))
        let request = try XCTUnwrap(DifferentialPcodeSliceRouter.plan(candidate: candidate,
            execution: execution(candidate: candidate, rawInput: 42, width: 32, signedness: .signedBitVector)))

        XCTAssertEqual(request.rawInput, 42)
        XCTAssertEqual(request.functionName, "signatureTarget")
        XCTAssertEqual(request.inputVariable, "value")
        XCTAssertEqual(request.inputWidth, 32)
        XCTAssertEqual(request.inputSignedness, .signedBitVector)
    }

    func testRejectsSecondParameterWhenDerivedFromSignature() {
        let function = GhidraFunction(name: "multiParam", entryAddress: "1000",
            imageRelativeOffset: "0x1000", signature: "int multiParam(int flag, int value)",
            bodyBytes: 16, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "if (value < 0) return 1;", parameters: nil)
        let candidate = AutomaticConstraintCandidate(function: function, branchIndex: 0,
            direction: .conditionTrue, domain: .signed(name: "value", width: 32, lower: -100, upper: 100))
        XCTAssertNil(DifferentialPcodeSliceRouter.plan(candidate: candidate,
            execution: execution(candidate: candidate, rawInput: 42, width: 32, signedness: .signedBitVector)))
    }

    func testRejectsNonIntegerFirstParameterFromSignature() {
        let function = GhidraFunction(name: "pointerFirst", entryAddress: "1000",
            imageRelativeOffset: "0x1000", signature: "int pointerFirst(char *buf, int value)",
            bodyBytes: 16, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "if (value < 0) return 1;", parameters: nil)
        let candidate = AutomaticConstraintCandidate(function: function, branchIndex: 0,
            direction: .conditionTrue, domain: .signed(name: "value", width: 32, lower: -100, upper: 100))
        XCTAssertNil(DifferentialPcodeSliceRouter.plan(candidate: candidate,
            execution: execution(candidate: candidate, rawInput: 42, width: 32, signedness: .signedBitVector)))
    }

    private func candidate(domain: AutomaticConstraintCandidate.InputDomain,
                           parameters: [GhidraFunctionParameter]? = nil) -> AutomaticConstraintCandidate {
        let (kind, width): (GhidraFunctionParameter.Kind, Int)
        switch domain {
        case .signed(_, let bits, _, _): (kind, width) = (.signedInteger, bits)
        case .unsigned(_, let bits, _, _): (kind, width) = (.unsignedInteger, bits)
        }
        let function = GhidraFunction(name: "target", entryAddress: "1000", imageRelativeOffset: "0x1000",
            signature: "long target(int value)", bodyBytes: 16, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "if (value < 0) return 1;",
            parameters: parameters ?? [parameter("value", kind: kind, width: width)])
        return AutomaticConstraintCandidate(function: function, branchIndex: 0,
            direction: .conditionTrue, domain: domain)
    }

    private func parameter(_ name: String, kind: GhidraFunctionParameter.Kind = .signedInteger,
                           width: Int = 8) -> GhidraFunctionParameter {
        GhidraFunctionParameter(name: name, dataType: kind == .signedInteger ? "signed char" : "unsigned int",
            bitWidth: width, kind: kind)
    }

    private func execution(candidate: AutomaticConstraintCandidate, rawInput: UInt64, width: Int,
                           signedness: Z3IntegerSemantics) -> GhidraConstraintExecution {
        let metadata = ConstraintSolverRunMetadata(method: "Z3 SMT-LIB QF_BV", version: "5.3.3",
            querySHA256: String(repeating: "a", count: 64), bitWidth: width,
            signedness: signedness.rawValue)
        return GhidraConstraintExecution(extracted: ExtractedBranchConstraint(
            functionName: candidate.function.name, functionOffset: candidate.function.imageRelativeOffset,
            branchIndex: candidate.branchIndex, direction: candidate.direction,
            sourceCondition: "value < 0", predicate: .lessThan(.variable("value"), .constant(0))),
            solution: ConstraintSolution(inputs: ["value": rawInput], assignmentsExamined: 0,
                domainSize: 256, solvingMethod: "Z3", bitWidth: width, signedness: signedness.rawValue),
            verificationScope: "fixture", solverMetadata: metadata)
    }
}
