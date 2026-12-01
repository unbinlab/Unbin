import XCTest
@testable import RevoReverse

final class Z3ConstraintSolverTests: XCTestCase {
    func testSolvesUnsignedAndSignedBitVectorsWithReplayMetadata() throws {
        guard Z3ConstraintSolver.isAvailable() else { throw XCTSkip("Z3 is not installed.") }
        let x = ConstraintValue.variable("x")
        let unsigned = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: [.greaterThanOrEqual(x, .constant(200)), .lessThan(x, .constant(210))],
            semantics: .unsignedBitVector, bitWidth: 8))
        XCTAssertTrue(Z3ConstraintSolver.validate(unsigned, domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: [.greaterThanOrEqual(x, .constant(200)), .lessThan(x, .constant(210))],
            semantics: .unsignedBitVector, bitWidth: 8))
        XCTAssertEqual(unsigned.solverVersion, "5.3.3")
        XCTAssertEqual(unsigned.bitWidth, 8)
        XCTAssertEqual(unsigned.signedness, Z3IntegerSemantics.unsignedBitVector.rawValue)
        XCTAssertEqual(unsigned.querySHA256?.count, 64)

        let signedConstraints: [ConstraintPredicate] = [
            .lessThan(x, .signedConstant(-3)), .greaterThanOrEqual(x, .signedConstant(-8))
        ]
        let signed = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .signed(lower: -16, upper: 16)], constraints: signedConstraints,
            semantics: .signedBitVector, bitWidth: 8))
        XCTAssertTrue(Z3ConstraintSolver.validate(signed, domains: ["x": .signed(lower: -16, upper: 16)],
            constraints: signedConstraints, semantics: .signedBitVector, bitWidth: 8))
        let raw = try XCTUnwrap(signed.inputs["x"])
        let value = Int8(bitPattern: UInt8(truncatingIfNeeded: raw))
        XCTAssertLessThan(value, -3)
        XCTAssertGreaterThanOrEqual(value, -8)
    }

    func testReportsUnsatAndRejectsUndefinedModuloAndUnboundedRequestShapes() throws {
        guard Z3ConstraintSolver.isAvailable() else { throw XCTSkip("Z3 is not installed.") }
        let x = ConstraintValue.variable("x")
        XCTAssertNil(try Z3ConstraintSolver.solve(domains: ["x": .unsigned(lower: 0, upper: 10)],
            constraints: [.greaterThan(x, .constant(4)), .lessThan(x, .constant(3))],
            semantics: .unsignedBitVector, bitWidth: 8))
        XCTAssertThrowsError(try Z3ConstraintSolver.solve(domains: ["x": .unsigned(lower: 0, upper: 10)],
            constraints: [.equal(.modulo(x, 0), .constant(0))], semantics: .unsignedBitVector, bitWidth: 8)) {
            XCTAssertEqual($0 as? ConstraintSolverError, .invalidModulo)
        }
        let tooMany = Dictionary(uniqueKeysWithValues: (0..<129).map { ("v\($0)", Z3InputDomain.unsigned(lower: 0, upper: 1)) })
        XCTAssertThrowsError(try Z3ConstraintSolver.solve(domains: tooMany, constraints: [],
            semantics: .unsignedBitVector, bitWidth: 8)) {
            XCTAssertEqual($0 as? Z3ConstraintSolverError, .queryTooLarge)
        }
    }

    func testSame32BitAllOnesValueHasDifferentSignedAndUnsignedOrdering() throws {
        guard Z3ConstraintSolver.isAvailable() else { throw XCTSkip("Z3 is not installed.") }
        let x = ConstraintValue.variable("x")
        let allOnes = UInt64(UInt32.max)

        let signedCondition: [ConstraintPredicate] = [
            .equal(x, .signedConstant(-1)), .lessThan(x, .signedConstant(0))
        ]
        let signed = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .signed(lower: -1, upper: -1)], constraints: signedCondition,
            semantics: .signedBitVector, bitWidth: 32))
        XCTAssertEqual(signed.inputs["x"], allOnes)
        XCTAssertTrue(Z3ConstraintSolver.validate(signed, domains: ["x": .signed(lower: -1, upper: -1)],
            constraints: signedCondition, semantics: .signedBitVector, bitWidth: 32))

        let unsignedCondition: [ConstraintPredicate] = [
            .equal(x, .constant(allOnes)), .lessThan(x, .constant(0))
        ]
        let unsignedOutcome = try Z3ConstraintSolver.solveWithMetadata(
            domains: ["x": .unsigned(lower: allOnes, upper: allOnes)], constraints: unsignedCondition,
            semantics: .unsignedBitVector, bitWidth: 32)
        XCTAssertNil(unsignedOutcome.solution, "0xFFFFFFFF is 4294967295 unsigned, so it is not less than zero")
        XCTAssertEqual(unsignedOutcome.solverMetadata.bitWidth, 32)
        XCTAssertEqual(unsignedOutcome.solverMetadata.signedness, Z3IntegerSemantics.unsignedBitVector.rawValue)
        XCTAssertEqual(unsignedOutcome.solverMetadata.querySHA256.count, 64)

        let signedBoundaries: [(Int, Int64)] = [
            (8, Int64(Int8.min)), (8, Int64(Int8.max)),
            (16, Int64(Int16.min)), (16, Int64(Int16.max)),
            (32, Int64(Int32.min)), (32, Int64(Int32.max)),
            (64, Int64.min), (64, Int64.max)
        ]
        for (width, signedValue) in signedBoundaries {
            let solved = try XCTUnwrap(Z3ConstraintSolver.solve(
                domains: ["x": .signed(lower: signedValue, upper: signedValue)],
                constraints: [.equal(x, .signedConstant(signedValue))],
                semantics: .signedBitVector, bitWidth: width))
            XCTAssertTrue(Z3ConstraintSolver.validate(solved, domains: ["x": .signed(lower: signedValue, upper: signedValue)],
                constraints: [.equal(x, .signedConstant(signedValue))],
                semantics: .signedBitVector, bitWidth: width))
            XCTAssertEqual(solved.bitWidth, width)
        }
        let unsignedBoundaries: [(Int, UInt64)] = [
            (8, UInt64(UInt8.max)), (16, UInt64(UInt16.max)),
            (32, UInt64(UInt32.max)), (64, UInt64.max)
        ]
        for (width, unsignedValue) in unsignedBoundaries {
            let solved = try XCTUnwrap(Z3ConstraintSolver.solve(
                domains: ["x": .unsigned(lower: unsignedValue, upper: unsignedValue)],
                constraints: [.equal(x, .constant(unsignedValue))],
                semantics: .unsignedBitVector, bitWidth: width))
            XCTAssertEqual(solved.inputs["x"], unsignedValue)
            XCTAssertTrue(Z3ConstraintSolver.validate(solved,
                domains: ["x": .unsigned(lower: unsignedValue, upper: unsignedValue)],
                constraints: [.equal(x, .constant(unsignedValue))],
                semantics: .unsignedBitVector, bitWidth: width))
        }
        XCTAssertNotNil(try Z3ConstraintSolver.solve(domains: ["x": .unsigned(lower: 0, upper: 0)],
            constraints: [.equal(x, .constant(0))], semantics: .unsignedBitVector, bitWidth: 32),
            "Zero is a valid input and should remain distinct from no solution")
    }

    func testBitwiseOrXorAndSignedVsUnsignedRightShiftSemantics() throws {
        guard Z3ConstraintSolver.isAvailable() else { throw XCTSkip("Z3 is not installed.") }
        let x = ConstraintValue.variable("x")

        // Signed 8-bit arithmetic shift right: (-16) >> 2 == -4 (0xFC).
        let signedShiftConstraints: [ConstraintPredicate] = [
            .equal(.shiftRight(x, .constant(2)), .signedConstant(-4))
        ]
        let signedSolution = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .signed(lower: -128, upper: 127)],
            constraints: signedShiftConstraints,
            semantics: .signedBitVector,
            bitWidth: 8))
        XCTAssertTrue(Z3ConstraintSolver.validate(
            signedSolution,
            domains: ["x": .signed(lower: -128, upper: 127)],
            constraints: signedShiftConstraints,
            semantics: .signedBitVector,
            bitWidth: 8))
        let signedVal = Int8(bitPattern: UInt8(truncatingIfNeeded: try XCTUnwrap(signedSolution.inputs["x"])))
        XCTAssertEqual(signedVal >> 2, -4)

        // Unsigned 8-bit logical shift right: 0xF0 >> 2 == 0x3C (never 0xFC).
        let unsignedUnsat = try Z3ConstraintSolver.solve(
            domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: [.equal(.shiftRight(x, .constant(2)), .constant(0xFC))],
            semantics: .unsignedBitVector,
            bitWidth: 8)
        XCTAssertNil(unsignedUnsat, "Logical shift right of 8-bit unsigned by 2 cannot exceed 0x3F")

        // Bitwise XOR + OR + shift left on 16-bit unsigned.
        let compound: [ConstraintPredicate] = [
            .equal(.bitOr(.bitXor(x, .constant(0x00A5)), .shiftLeft(.constant(1), .constant(4))), .constant(0x00BD))
        ]
        let compoundSol = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: compound,
            semantics: .unsignedBitVector,
            bitWidth: 16))
        XCTAssertTrue(Z3ConstraintSolver.validate(
            compoundSol,
            domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: compound,
            semantics: .unsignedBitVector,
            bitWidth: 16))
    }

    func testRejectsBitWidthTruncatedZeroModuloAndHandlesNestedBitwiseAndSingletonCombinators() throws {
        guard Z3ConstraintSolver.isAvailable() else { throw XCTSkip("Z3 is not installed.") }
        let x = ConstraintValue.variable("x")
        let y = ConstraintValue.variable("y")

        // 256 truncates to 0 in 8-bit unsigned; -256 truncates to 0 in 8-bit signed.
        XCTAssertThrowsError(try Z3ConstraintSolver.solve(
            domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: [.equal(.modulo(x, 256), .constant(0))],
            semantics: .unsignedBitVector,
            bitWidth: 8)) {
            XCTAssertEqual($0 as? ConstraintSolverError, .invalidModulo)
        }
        XCTAssertThrowsError(try Z3ConstraintSolver.solve(
            domains: ["x": .signed(lower: -128, upper: 127)],
            constraints: [.equal(.signedModulo(x, -256), .signedConstant(0))],
            semantics: .signedBitVector,
            bitWidth: 8)) {
            XCTAssertEqual($0 as? ConstraintSolverError, .invalidModulo)
        }

        // 261 & 0xFF == 5 in 8-bit unsigned; Z3 and validate must agree.
        let maskedModPred: [ConstraintPredicate] = [
            .equal(.modulo(x, 261), .constant(3)),
            .greaterThan(x, .constant(10))
        ]
        let maskedModSol = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: maskedModPred,
            semantics: .unsignedBitVector,
            bitWidth: 8))
        XCTAssertTrue(Z3ConstraintSolver.validate(
            maskedModSol,
            domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: maskedModPred,
            semantics: .unsignedBitVector,
            bitWidth: 8))
        XCTAssertEqual((try XCTUnwrap(maskedModSol.inputs["x"])) % 5, 3)

        // Deeply nested bitwise + arithmetic + shift + singleton .all/.any/.not combinators.
        let nestedExpr = ConstraintValue.bitXor(
            .add(.shiftLeft(.bitAnd(x, 0x0F), .constant(2)), .bitOr(y, .constant(1))),
            .subtract(.multiply(x, .constant(3)), .shiftRight(y, .constant(1))))
        let nestedConstraints: [ConstraintPredicate] = [
            .all([
                .any([.equal(nestedExpr, .constant(0x3B))]),
                .not(.equal(x, y))
            ])
        ]
        let nestedSol = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .unsigned(lower: 1, upper: 63), "y": .unsigned(lower: 1, upper: 63)],
            constraints: nestedConstraints,
            semantics: .unsignedBitVector,
            bitWidth: 16))
        XCTAssertTrue(Z3ConstraintSolver.validate(
            nestedSol,
            domains: ["x": .unsigned(lower: 1, upper: 63), "y": .unsigned(lower: 1, upper: 63)],
            constraints: nestedConstraints,
            semantics: .unsignedBitVector,
            bitWidth: 16))
    }

    /// Differential regression for bit-width wraparound, shift >= bitWidth, 64-bit INT64_MIN % -1,
    /// and Z3 vs BoundedConstraintSolver agreement on 64-bit unsigned domains.
    /// Note: synthetic fixtures validate solver/extractor semantics only and do not imply arbitrary IPA equivalence.
    func testBitWidthOverflowSignedInt64MinModuloAndDifferentialConsistency() throws {
        guard Z3ConstraintSolver.isAvailable() else { throw XCTSkip("Z3 is not installed.") }
        let x = ConstraintValue.variable("x")
        let y = ConstraintValue.variable("y")

        // 1. 64-bit signed INT64_MIN % -1 == 0 in SMT-LIB2 bvsrem; Z3 and validate() must agree without trapping or throwing malformedModel.
        let int64MinDomain: [String: Z3InputDomain] = ["x": .signed(lower: Int64.min, upper: Int64.min)]
        let int64MinSignedMod: [ConstraintPredicate] = [.equal(.signedModulo(x, -1), .signedConstant(0))]
        let int64MinSol = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: int64MinDomain,
            constraints: int64MinSignedMod,
            semantics: .signedBitVector,
            bitWidth: 64))
        XCTAssertEqual(int64MinSol.inputs["x"], UInt64(bitPattern: Int64.min))
        XCTAssertTrue(Z3ConstraintSolver.validate(
            int64MinSol, domains: int64MinDomain, constraints: int64MinSignedMod,
            semantics: .signedBitVector, bitWidth: 64))

        let int64MinUnsignedModOp: [ConstraintPredicate] = [.equal(.modulo(x, UInt64(bitPattern: -1)), .signedConstant(0))]
        let int64MinSol2 = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: int64MinDomain,
            constraints: int64MinUnsignedModOp,
            semantics: .signedBitVector,
            bitWidth: 64))
        XCTAssertEqual(int64MinSol2.inputs["x"], UInt64(bitPattern: Int64.min))
        XCTAssertTrue(Z3ConstraintSolver.validate(
            int64MinSol2, domains: int64MinDomain, constraints: int64MinUnsignedModOp,
            semantics: .signedBitVector, bitWidth: 64))

        // 2. 8-bit unsigned wraparound: (x + 1) == 0 -> x == 255; (x - 1) == 255 -> x == 0; (x * 3) == 1 -> x == 171 (171*3=513=1 mod 256).
        let wrapAdd = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: [.equal(.add(x, .constant(1)), .constant(0))],
            semantics: .unsignedBitVector, bitWidth: 8))
        XCTAssertEqual(wrapAdd.inputs["x"], 255)

        let wrapSub = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: [.equal(.subtract(x, .constant(1)), .constant(255))],
            semantics: .unsignedBitVector, bitWidth: 8))
        XCTAssertEqual(wrapSub.inputs["x"], 0)

        let wrapMul = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .unsigned(lower: 0, upper: 255)],
            constraints: [.equal(.multiply(x, .constant(3)), .constant(1))],
            semantics: .unsignedBitVector, bitWidth: 8))
        XCTAssertEqual(wrapMul.inputs["x"], 171)

        // 3. Shift >= bitWidth: in 8-bit signed, (-1) >> 8 == -1 (0xFF), (+127) >> 8 == 0, x << 8 == 0.
        let shiftOverflowNeg = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .signed(lower: -128, upper: 127)],
            constraints: [
                .equal(.shiftRight(x, .constant(8)), .signedConstant(-1)),
                .equal(.shiftLeft(x, .constant(8)), .signedConstant(0))
            ],
            semantics: .signedBitVector, bitWidth: 8))
        XCTAssertLessThan(Int8(bitPattern: UInt8(truncatingIfNeeded: try XCTUnwrap(shiftOverflowNeg.inputs["x"]))), 0)

        // 4. Differential consistency: Z3 (64-bit unsigned) vs BoundedConstraintSolver on wraparound & bitwise predicates.
        let diffPredicates: [ConstraintPredicate] = [
            .equal(.add(x, .constant(UInt64.max - 10)), .constant(5)),
            .equal(.bitXor(.multiply(x, .constant(5)), y), .constant(0x5A))
        ]
        let boundedSolver = try BoundedConstraintSolver(maximumAssignments: 65_536)
        let boundedSol = try XCTUnwrap(boundedSolver.solve(
            domains: ["x": 0...31, "y": 0...255],
            constraints: diffPredicates))
        let z3Sol = try XCTUnwrap(Z3ConstraintSolver.solve(
            domains: ["x": .unsigned(lower: 0, upper: 31), "y": .unsigned(lower: 0, upper: 255)],
            constraints: diffPredicates,
            semantics: .unsignedBitVector, bitWidth: 64))
        XCTAssertEqual(boundedSol.inputs["x"], 16)
        XCTAssertEqual(z3Sol.inputs["x"], boundedSol.inputs["x"])
        XCTAssertEqual(z3Sol.inputs["y"], boundedSol.inputs["y"])
    }
}
