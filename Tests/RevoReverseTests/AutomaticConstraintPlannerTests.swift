import XCTest
@testable import RevoReverse

final class AutomaticConstraintPlannerTests: XCTestCase {
    func testPlansTrueAndFalseWithExactSignedAndUnsignedDomains() throws {
        let signed = function("signedTarget", signature: "int32_t signedTarget(int32_t value)",
            pseudocode: "int32_t signedTarget(int32_t value) { if (value < -3) return 1; return 0; }")
        let unsigned = function("unsignedTarget", signature: "uint32_t unsignedTarget(uint32_t input)",
            pseudocode: "uint32_t unsignedTarget(uint32_t input) { if (input == 4294967295) return 1; return 0; }")

        let plan = AutomaticConstraintPlanner.plan(functions: [signed, unsigned], platform: "macOS",
            architecture: "arm64", maximumCandidates: 4)

        XCTAssertEqual(plan.candidates.count, 4)
        XCTAssertEqual(plan.inspectedBranchCount, 2)
        XCTAssertEqual(plan.eligibleBranchCount, 2)
        XCTAssertEqual(plan.candidates.map(\.direction), [.conditionTrue, .conditionFalse,
                                                           .conditionTrue, .conditionFalse])
        XCTAssertEqual(plan.candidates[0].domain,
            .signed(name: "value", width: 32, lower: Int64(Int32.min), upper: Int64(Int32.max)))
        XCTAssertEqual(plan.candidates[2].domain,
            .unsigned(name: "input", width: 32, lower: 0, upper: UInt64(UInt32.max)))
    }

    func testUsesTypedParametersRecoveredByGhidraDecompilerWhenSignatureIsIncomplete() throws {
        let signed = function("signedTarget", signature: "undefined signedTarget()",
            pseudocode: "undefined signedTarget() { if (param_1 < -3) return 43; return 0; }",
            parameters: [GhidraFunctionParameter(name: "param_1", dataType: "int", bitWidth: 32,
                kind: .signedInteger)])
        let unsigned = function("unsignedTarget", signature: "undefined unsignedTarget()",
            pseudocode: "undefined unsignedTarget() { if (param_1 == 0xffffffff) return 45; return 0; }",
            parameters: [GhidraFunctionParameter(name: "param_1", dataType: "uint", bitWidth: 32,
                kind: .unsignedInteger)])

        let plan = AutomaticConstraintPlanner.plan(functions: [signed, unsigned], platform: "iOS",
            architecture: "AARCH64:LE:64:v8A", maximumCandidates: 4)

        XCTAssertEqual(plan.candidates.map(\.direction), [.conditionTrue, .conditionFalse,
                                                           .conditionTrue, .conditionFalse])
        XCTAssertEqual(plan.candidates[0].domain,
            .signed(name: "param_1", width: 32, lower: Int64(Int32.min), upper: Int64(Int32.max)))
        XCTAssertEqual(plan.candidates[2].domain,
            .unsigned(name: "param_1", width: 32, lower: 0, upper: UInt64(UInt32.max)))
    }

    func testRejectsLocalsPointersPlainCharAndMultiVariableBranches() throws {
        let functions = [
            function("local", signature: "int local(int input)",
                pseudocode: "int local(int input) { int localValue = input; if (localValue > 4) return 1; return 0; }"),
            function("pointer", signature: "int pointer(int *input)",
                pseudocode: "int pointer(int *input) { if (input != 0) return 1; return 0; }"),
            function("plainChar", signature: "int plainChar(char input)",
                pseudocode: "int plainChar(char input) { if (input < 0) return 1; return 0; }"),
            function("pair", signature: "int pair(int left, int right)",
                pseudocode: "int pair(int left, int right) { if (left > right) return 1; return 0; }")
        ]

        let plan = AutomaticConstraintPlanner.plan(functions: functions, platform: "macOS",
            architecture: "arm64", maximumCandidates: 8)

        XCTAssertTrue(plan.candidates.isEmpty)
        XCTAssertEqual(plan.inspectedBranchCount, 4)
        XCTAssertEqual(plan.eligibleBranchCount, 0)
        XCTAssertEqual(plan.skippedReasons.count, 4)
    }

    func testLongWidthRequiresKnownAppleABI() throws {
        let function = function("wide", signature: "long wide(long value)",
            pseudocode: "long wide(long value) { if (value < 0) return 1; return 0; }")

        let apple64 = AutomaticConstraintPlanner.plan(functions: [function], platform: "macOS",
            architecture: "AARCH64:LE:64:v8A")
        let unknownABI = AutomaticConstraintPlanner.plan(functions: [function], platform: "Windows",
            architecture: "x86_64")

        XCTAssertEqual(apple64.candidates.first?.domain,
            .signed(name: "value", width: 64, lower: Int64.min, upper: Int64.max))
        XCTAssertTrue(unknownABI.candidates.isEmpty)
    }

    func testStandardIntegerTypeAliasesAndPOSIXTypes() throws {
        let uintFn = function("uintFn", signature: "int uintFn(uint input)",
            pseudocode: "int uintFn(uint input) { if (input > 10) return 1; return 0; }")
        let ucharFn = function("ucharFn", signature: "int ucharFn(uchar byteVal)",
            pseudocode: "int ucharFn(uchar byteVal) { if (byteVal == 255) return 1; return 0; }")
        let sizeFn = function("sizeFn", signature: "int sizeFn(size_t len)",
            pseudocode: "int sizeFn(size_t len) { if (len != 0) return 1; return 0; }")
        let intptrFn = function("intptrFn", signature: "int intptrFn(intptr_t ptr)",
            pseudocode: "int intptrFn(intptr_t ptr) { if (ptr < 0) return 1; return 0; }")

        let plan = AutomaticConstraintPlanner.plan(
            functions: [uintFn, ucharFn, sizeFn, intptrFn],
            platform: "macOS",
            architecture: "arm64",
            maximumCandidates: 8
        )

        XCTAssertEqual(plan.candidates.count, 8)
        XCTAssertEqual(plan.eligibleBranchCount, 4)
        XCTAssertEqual(plan.candidates[0].domain,
            .unsigned(name: "input", width: 32, lower: 0, upper: UInt64(UInt32.max)))
        XCTAssertEqual(plan.candidates[2].domain,
            .unsigned(name: "byteVal", width: 8, lower: 0, upper: 255))
        XCTAssertEqual(plan.candidates[4].domain,
            .unsigned(name: "len", width: 64, lower: 0, upper: UInt64.max))
        XCTAssertEqual(plan.candidates[6].domain,
            .signed(name: "ptr", width: 64, lower: Int64.min, upper: Int64.max))
    }

    func testPlansUnnamedScalarParametersInSignature() throws {
        let fn = function("unnamedParamTarget", signature: "int unnamedParamTarget(int, unsigned long)",
            pseudocode: "int unnamedParamTarget(int param_1, unsigned long param_2) { if (param_1 == 10) return 1; return 0; }")

        let plan = AutomaticConstraintPlanner.plan(
            functions: [fn],
            platform: "macOS",
            architecture: "arm64",
            maximumCandidates: 2
        )

        XCTAssertEqual(plan.candidates.count, 2)
        XCTAssertEqual(plan.eligibleBranchCount, 1)
        XCTAssertEqual(plan.candidates[0].domain,
            .signed(name: "param_1", width: 32, lower: Int64(Int32.min), upper: Int64(Int32.max)))
    }

    func testPlansPositionalParamAliasWhenPseudocodeUsesParam1() throws {
        let fn = function("namedSigPositionalPseudo", signature: "int namedSigPositionalPseudo(int val)",
            pseudocode: "int namedSigPositionalPseudo(int val) { if (param_1 < 5) return 1; return 0; }")

        let plan = AutomaticConstraintPlanner.plan(
            functions: [fn],
            platform: "macOS",
            architecture: "arm64",
            maximumCandidates: 2
        )

        XCTAssertEqual(plan.candidates.count, 2)
        XCTAssertEqual(plan.eligibleBranchCount, 1)
        XCTAssertEqual(plan.candidates[0].domain,
            .signed(name: "param_1", width: 32, lower: Int64(Int32.min), upper: Int64(Int32.max)))
    }

    private func function(_ name: String, signature: String, pseudocode: String,
                          parameters: [GhidraFunctionParameter]? = nil) -> GhidraFunction {
        GhidraFunction(name: name, entryAddress: "0x1000", imageRelativeOffset: "0x1000",
            signature: signature, bodyBytes: 64, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: pseudocode, parameters: parameters)
    }
}
