import CryptoKit
import Foundation

struct PcodePathObservation: Codable, Equatable, Sendable {
    var method: String
    var function: String
    var functionOffset: String
    var inputX0: String
    var returnX0: String
    var instructionCount: Int
    var executedImageRelativeOffsets: [String]
    var criterionEventID: String

    init(_ trace: GhidraDynamicTrace) {
        method = trace.method
        function = trace.function
        functionOffset = trace.functionOffset
        inputX0 = trace.inputX0
        returnX0 = trace.returnX0
        instructionCount = trace.instructionCount
        executedImageRelativeOffsets = trace.executedImageRelativeOffsets
        criterionEventID = trace.criterionEventID
    }
}

struct FridaPcodeCorrelationResult: Codable, Equatable, Sendable {
    var functionSymbol: String
    var functionOffset: String
    var inputX0: String
    var rawReturnX0: String
    var nativeBlockEntryOffsets: [String]
    var pcodeInstructionCount: Int
    var verificationScope: String
}

struct FridaPcodeCorrelationArtifact: Codable, Equatable {
    var schemaVersion: Int
    var id: String
    var projectID: String
    var binarySHA256: String
    var experimentID: String
    var fridaEvidenceID: String
    var pcodeObservedEvidenceID: String
    var pcodeSliceEvidenceID: String
    var fridaTraceSHA256: String
    var pcodeSliceArtifactSHA256: String
    var fridaTrace: ExecutionTrace
    var pcodePath: PcodePathObservation
    var result: FridaPcodeCorrelationResult
}

enum FridaPcodeCorrelationError: LocalizedError, Equatable {
    case unsupportedArchitecture
    case missingOrDuplicateEvent(String)
    case functionSymbolMismatch
    case invalidRawX0(String)
    case inputMismatch
    case returnMismatch
    case functionEntryMismatch
    case invalidPcodePath
    case invalidTraceOffset
    case noNativeBlockEntries
    case nativeBlocksOutsidePcodePath([String])

    var errorDescription: String? {
        switch self {
        case .unsupportedArchitecture: "Frida 与 P-code 关联目前仅支持 ARM64 轨迹。"
        case .missingOrDuplicateEvent(let name): "Frida 轨迹必须恰有一个有效的 \(name) 事件。"
        case .functionSymbolMismatch: "Frida 的 x0 输入和返回观察不是来自同一函数。"
        case .invalidRawX0(let name): "无法将 \(name) 解析为 64 位原始 x0 位模式。"
        case .inputMismatch: "Frida 入口 x0 与 Ghidra P-code 输入不同。"
        case .returnMismatch: "Frida 原始返回 x0 与 Ghidra P-code 返回不同。"
        case .functionEntryMismatch: "Frida 和 Ghidra P-code 的镜像相对函数入口不同。"
        case .invalidPcodePath: "Ghidra P-code 路径缺少有效入口或指令数量不一致。"
        case .invalidTraceOffset: "Frida 或 P-code 轨迹包含无效的镜像相对地址。"
        case .noNativeBlockEntries: "Frida 轨迹没有观测到基本块入口。"
        case .nativeBlocksOutsidePcodePath(let offsets):
            "Frida 观察到的基本块入口未全部出现在对应 P-code 路径：\(offsets.joined(separator: ", "))。"
        }
    }
}

/// Checks a bounded native observation against one concrete Ghidra P-code emulation.
/// It never infers native data or control dependencies from block coverage.
enum FridaPcodeCorrelation {
    private static let argumentPrefix = "raw-x0-argument:"
    private static let returnPrefix = "raw-x0-return:"

    static func correlate(frida: ExecutionTrace, pcode: PcodePathObservation) throws
        -> FridaPcodeCorrelationResult {
        guard frida.architecture == "arm64", pcode.method == "Ghidra P-code emulator" else {
            throw FridaPcodeCorrelationError.unsupportedArchitecture
        }
        guard !frida.experimentID.isEmpty, !frida.runID.isEmpty,
              pcode.criterionEventID == "return-value",
              pcode.instructionCount > 0, pcode.instructionCount <= 2_000,
              pcode.executedImageRelativeOffsets.count == pcode.instructionCount,
              !pcode.executedImageRelativeOffsets.isEmpty else {
            throw FridaPcodeCorrelationError.invalidPcodePath
        }

        let argumentEvents = frida.events.filter { $0.identifier.hasPrefix(argumentPrefix) }
        let returnEvents = frida.events.filter { $0.identifier.hasPrefix(returnPrefix) }
        guard argumentEvents.count == 1, let argumentEvent = argumentEvents.first,
              let argumentValue = argumentEvent.value else {
            throw FridaPcodeCorrelationError.missingOrDuplicateEvent("入口 x0")
        }
        guard returnEvents.count == 1, let returnEvent = returnEvents.first,
              let returnValue = returnEvent.value else {
            throw FridaPcodeCorrelationError.missingOrDuplicateEvent("返回 x0")
        }
        let functionSymbol = String(argumentEvent.identifier.dropFirst(argumentPrefix.count))
        let returnSymbol = String(returnEvent.identifier.dropFirst(returnPrefix.count))
        guard !functionSymbol.isEmpty, functionSymbol == returnSymbol else {
            throw FridaPcodeCorrelationError.functionSymbolMismatch
        }

        guard let inputBits = rawX0(argumentValue) else {
            throw FridaPcodeCorrelationError.invalidRawX0("Frida 入口 x0")
        }
        guard let pcodeInputBits = rawX0(pcode.inputX0) else {
            throw FridaPcodeCorrelationError.invalidRawX0("P-code 输入 x0")
        }
        guard inputBits == pcodeInputBits else { throw FridaPcodeCorrelationError.inputMismatch }
        guard let returnBits = rawX0(returnValue) else {
            throw FridaPcodeCorrelationError.invalidRawX0("Frida 返回 x0")
        }
        guard let pcodeReturnBits = rawX0(pcode.returnX0) else {
            throw FridaPcodeCorrelationError.invalidRawX0("P-code 返回 x0")
        }
        guard returnBits == pcodeReturnBits else { throw FridaPcodeCorrelationError.returnMismatch }

        guard let functionOffset = imageOffset(pcode.functionOffset),
              let observedEntry = uniqueFunctionEntry(in: frida.events),
              observedEntry == functionOffset,
              let firstPcodeOffset = pcode.executedImageRelativeOffsets.first.flatMap(imageOffset),
              firstPcodeOffset == functionOffset else {
            throw FridaPcodeCorrelationError.functionEntryMismatch
        }

        let blockEvents = frida.events.filter { $0.kind == .basicBlock }
        let nativeOffsetValues = blockEvents.compactMap { imageOffset($0.identifier) }
        guard nativeOffsetValues.count == blockEvents.count else {
            throw FridaPcodeCorrelationError.invalidTraceOffset
        }
        let nativeOffsets = Set(nativeOffsetValues)
        guard !nativeOffsets.isEmpty else { throw FridaPcodeCorrelationError.noNativeBlockEntries }
        let pcodeOffsetValues = pcode.executedImageRelativeOffsets.compactMap(imageOffset)
        guard pcodeOffsetValues.count == pcode.executedImageRelativeOffsets.count else {
            throw FridaPcodeCorrelationError.invalidTraceOffset
        }
        let pcodeOffsets = Set(pcodeOffsetValues)
        let missing = nativeOffsets.subtracting(pcodeOffsets).sorted()
        guard missing.isEmpty else { throw FridaPcodeCorrelationError.nativeBlocksOutsidePcodePath(missing) }

        let inputDecimal = String(inputBits)
        let returnHex = String(format: "0x%llx", returnBits)
        let scope = "函数 \(functionSymbol) @ \(functionOffset)，具体原始输入 x0=\(inputDecimal)：Frida Interceptor 入口与 P-code 函数入口一致，返回 x0 位模式一致，\(nativeOffsets.count) 个观测到的 Frida 基本块入口全部出现在该 P-code 指令路径中。此关联不验证原生寄存器/内存依赖，不覆盖其他输入，也不证明全域语义等价。"
        return FridaPcodeCorrelationResult(functionSymbol: functionSymbol,
            functionOffset: functionOffset, inputX0: inputDecimal, rawReturnX0: returnHex,
            nativeBlockEntryOffsets: nativeOffsets.sorted(),
            pcodeInstructionCount: pcode.instructionCount, verificationScope: scope)
    }

    static func artifactID(projectID: String, experimentID: String,
                           fridaEvidenceID: String, pcodeEvidenceID: String) -> String {
        let identity = [projectID, experimentID, fridaEvidenceID, pcodeEvidenceID].joined(separator: "\u{1f}")
        return "frida-pcode-\(sha256(identity).prefix(32))"
    }

    static func rawX0(_ value: String) -> UInt64? {
        if value.hasPrefix("0x") || value.hasPrefix("0X") {
            return UInt64(value.dropFirst(2), radix: 16)
        }
        if let unsigned = UInt64(value) { return unsigned }
        if let signed = Int64(value) { return UInt64(bitPattern: signed) }
        return nil
    }

    static func imageOffset(_ value: String) -> String? {
        guard value.hasPrefix("0x") || value.hasPrefix("0X"),
              let offset = UInt64(value.dropFirst(2), radix: 16) else { return nil }
        return String(format: "0x%llx", offset)
    }

    private static func uniqueFunctionEntry(in events: [TraceEvent]) -> String? {
        let entries = events.filter { $0.kind == .function }
        guard entries.count == 1 else { return nil }
        return imageOffset(entries[0].identifier)
    }

    private static func sha256(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}
