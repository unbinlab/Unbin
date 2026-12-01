import XCTest
@testable import RevoReverse

final class FridaPcodeCorrelationTests: XCTestCase {
    func testCorrelatesSameInputFunctionReturnAndNativeBlockEntries() throws {
        let (frida, pcode) = fixture()

        let result = try FridaPcodeCorrelation.correlate(frida: frida, pcode: pcode)

        XCTAssertEqual(result.functionSymbol, "study_target")
        XCTAssertEqual(result.functionOffset, "0x1000")
        XCTAssertEqual(result.inputX0, "7")
        XCTAssertEqual(result.rawReturnX0, "0x11")
        XCTAssertEqual(result.nativeBlockEntryOffsets, ["0x1000", "0x1010"])
        XCTAssertEqual(result.pcodeInstructionCount, 3)
        XCTAssertTrue(result.verificationScope.contains("不验证原生寄存器/内存依赖"))
    }

    func testRejectsDifferentInputReturnFunctionAndUnmatchedBlockPath() throws {
        let (frida, pcode) = fixture()

        XCTAssertThrowsError(try FridaPcodeCorrelation.correlate(frida: frida,
            pcode: replacing(pcode, inputX0: "8"))) {
            XCTAssertEqual($0 as? FridaPcodeCorrelationError, .inputMismatch)
        }
        XCTAssertThrowsError(try FridaPcodeCorrelation.correlate(frida: frida,
            pcode: replacing(pcode, returnX0: "18"))) {
            XCTAssertEqual($0 as? FridaPcodeCorrelationError, .returnMismatch)
        }
        XCTAssertThrowsError(try FridaPcodeCorrelation.correlate(frida: frida,
            pcode: replacing(pcode, functionOffset: "0x2000", executedImageRelativeOffsets: ["0x2000"]))) {
            XCTAssertEqual($0 as? FridaPcodeCorrelationError, .functionEntryMismatch)
        }
        XCTAssertThrowsError(try FridaPcodeCorrelation.correlate(frida: frida,
            pcode: replacing(pcode, executedImageRelativeOffsets: ["0x1000", "0x1004", "0x1020"]))) {
            XCTAssertEqual($0 as? FridaPcodeCorrelationError, .nativeBlocksOutsidePcodePath(["0x1010"]))
        }
    }

    func testRejectsMissingOrAmbiguousRawRegisterEvidence() throws {
        let (frida, pcode) = fixture()
        let noArgument = ExecutionTrace(runID: frida.runID, experimentID: frida.experimentID,
            conditionID: frida.conditionID, binarySHA256: frida.binarySHA256, imageUUID: frida.imageUUID,
            architecture: frida.architecture, toolVersion: frida.toolVersion,
            inputSequence: frida.inputSequence,
            events: frida.events.filter { !$0.identifier.hasPrefix("raw-x0-argument:") }, timestamp: frida.timestamp)
        XCTAssertThrowsError(try FridaPcodeCorrelation.correlate(frida: noArgument, pcode: pcode)) {
            XCTAssertEqual($0 as? FridaPcodeCorrelationError, .missingOrDuplicateEvent("入口 x0"))
        }

        var ambiguous = frida
        ambiguous.events.append(TraceEvent(kind: .state, identifier: "raw-x0-argument:study_target", value: "0x7"))
        XCTAssertThrowsError(try FridaPcodeCorrelation.correlate(frida: ambiguous, pcode: pcode)) {
            XCTAssertEqual($0 as? FridaPcodeCorrelationError, .missingOrDuplicateEvent("入口 x0"))
        }
    }

    func testRawX0PreservesUnsignedBitPattern() {
        XCTAssertEqual(FridaPcodeCorrelation.rawX0("0xffffffffffffffff"), UInt64.max)
        XCTAssertEqual(FridaPcodeCorrelation.rawX0("-1"), UInt64.max)
        XCTAssertEqual(FridaPcodeCorrelation.rawX0("17"), 17)
        XCTAssertNil(FridaPcodeCorrelation.rawX0("0xnot-hex"))
    }

    private func fixture() -> (ExecutionTrace, PcodePathObservation) {
        let frida = ExecutionTrace(runID: "frida-run", experimentID: "same-experiment",
            conditionID: "x0-7", binarySHA256: String(repeating: "a", count: 64), imageUUID: "fixture-uuid",
            architecture: "arm64", toolVersion: "Frida 17 / CModule", inputSequence: ["7"],
            events: [
                TraceEvent(kind: .function, identifier: "0x1000"),
                TraceEvent(kind: .basicBlock, identifier: "0x1000"),
                TraceEvent(kind: .basicBlock, identifier: "0x1010"),
                TraceEvent(kind: .state, identifier: "raw-x0-argument:study_target", value: "0x7"),
                TraceEvent(kind: .state, identifier: "raw-x0-return:study_target", value: "0x11")
            ], timestamp: .now)
        let pcode = PcodePathObservation(GhidraDynamicTrace(schemaVersion: 1,
            method: "Ghidra P-code emulator", function: "study_target", functionOffset: "0x1000",
            inputX0: "7", returnX0: "17", instructionCount: 3,
            executedImageRelativeOffsets: ["0x1000", "0x1004", "0x1010"],
            criterionEventID: "return-value", criterionVariable: "return.value",
            events: [], edges: []))
        return (frida, pcode)
    }

    private func replacing(_ value: PcodePathObservation, inputX0: String? = nil, returnX0: String? = nil,
                           functionOffset: String? = nil,
                           executedImageRelativeOffsets: [String]? = nil) -> PcodePathObservation {
        var result = value
        if let inputX0 { result.inputX0 = inputX0 }
        if let returnX0 { result.returnX0 = returnX0 }
        if let functionOffset { result.functionOffset = functionOffset }
        if let executedImageRelativeOffsets {
            result.executedImageRelativeOffsets = executedImageRelativeOffsets
            result.instructionCount = executedImageRelativeOffsets.count
        }
        return result
    }
}
