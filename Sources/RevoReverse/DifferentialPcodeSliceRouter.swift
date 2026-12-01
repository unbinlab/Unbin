import Foundation

struct DifferentialPcodeSliceRequest: Equatable, Sendable {
    var functionName: String
    var functionOffset: String
    var inputVariable: String
    var inputWidth: Int
    var inputSignedness: Z3IntegerSemantics
    var rawInput: UInt64
    var displayedInput: String
}

/// Converts a solved single-parameter branch candidate into the bounded x0 input accepted by
/// Ghidra's AArch64 P-code emulator. Only the first recovered ABI parameter is eligible.
/// The returned request represents a modeled P-code run, never proof of native path reachability.
enum DifferentialPcodeSliceRouter {
    static func plan(candidate: AutomaticConstraintCandidate,
                     execution: GhidraConstraintExecution,
                     platform: String = "macOS",
                     architecture: String? = "arm64") -> DifferentialPcodeSliceRequest? {
        let (name, width, signedness, lowerSigned, upperSigned, lowerUnsigned, upperUnsigned) = domain(candidate.domain)
        guard execution.extracted.functionName == candidate.function.name,
              execution.extracted.functionOffset == candidate.function.imageRelativeOffset,
              execution.extracted.branchIndex == candidate.branchIndex,
              execution.extracted.direction == candidate.direction,
              let solution = execution.solution,
              [8, 16, 32, 64].contains(width),
              let firstParameter = firstParameter(from: candidate.function, platform: platform, architecture: architecture),
              firstParameter.name == name, firstParameter.bitWidth == width,
              (signedness == .signedBitVector
                ? firstParameter.kind == .signedInteger
                : firstParameter.kind == .unsignedInteger),
              solution.bitWidth == width,
              solution.signedness == signedness.rawValue,
              execution.solverMetadata?.bitWidth == width,
              execution.solverMetadata?.signedness == signedness.rawValue,
              execution.solverMetadata?.querySHA256.count == 64,
              let raw = solution.inputs[name], raw <= UInt64(Int64.max) else {
            return nil
        }

        let mask = width == 64 ? UInt64.max : (UInt64(1) << width) - 1
        guard raw <= mask else { return nil }
        let displayed: String
        switch signedness {
        case .signedBitVector:
            guard let lowerSigned, let upperSigned else { return nil }
            let signBit = UInt64(1) << (width - 1)
            let value: Int64
            if raw & signBit == 0 {
                value = Int64(raw)
            } else if width == 64 {
                value = Int64(bitPattern: raw)
            } else {
                value = Int64(bitPattern: raw | ~mask)
            }
            guard (lowerSigned...upperSigned).contains(value) else { return nil }
            displayed = "\(name)=\(value) (Int\(width); x0=0x\(String(raw, radix: 16).uppercased()))"
        case .unsignedBitVector:
            guard let lowerUnsigned, let upperUnsigned,
                  (lowerUnsigned...upperUnsigned).contains(raw) else { return nil }
            displayed = "\(name)=\(raw) (UInt\(width); x0=0x\(String(raw, radix: 16).uppercased()))"
        }
        return DifferentialPcodeSliceRequest(functionName: candidate.function.name,
            functionOffset: candidate.function.imageRelativeOffset, inputVariable: name,
            inputWidth: width, inputSignedness: signedness, rawInput: raw,
            displayedInput: displayed)
    }

    static func firstParameter(from function: GhidraFunction,
                               platform: String = "macOS",
                               architecture: String? = "arm64") -> GhidraFunctionParameter? {
        if let explicit = function.parameters {
            return explicit.first
        }
        return CDeclarationParser.parseParameters(from: function.signature, platform: platform, architecture: architecture)?.first
    }

    private static func domain(_ domain: AutomaticConstraintCandidate.InputDomain)
        -> (String, Int, Z3IntegerSemantics, Int64?, Int64?, UInt64?, UInt64?) {
        switch domain {
        case .signed(let name, let width, let lower, let upper):
            return (name, width, .signedBitVector, lower, upper, nil, nil)
        case .unsigned(let name, let width, let lower, let upper):
            return (name, width, .unsignedBitVector, nil, nil, lower, upper)
        }
    }
}
