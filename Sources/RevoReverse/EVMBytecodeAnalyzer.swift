import CryptoKit
import Foundation

public enum EVMBytecodeAnalyzerError: Error, LocalizedError, Sendable, Equatable {
    case fileUnreadable(String)
    case emptyInput
    case fileTooLarge(Int, Int)
    case invalidHexEncoding(String)
    case invalidBytecode(String)

    public var errorDescription: String? {
        switch self {
        case .fileUnreadable(let msg):
            return "Unable to read EVM bytecode file: \(msg)"
        case .emptyInput:
            return "EVM bytecode input is empty."
        case .fileTooLarge(let actual, let limit):
            return "EVM bytecode input (\(actual) bytes) exceeds static analysis limit (\(limit) bytes)."
        case .invalidHexEncoding(let msg):
            return "Invalid EVM hex bytecode: \(msg)"
        case .invalidBytecode(let msg):
            return "Invalid EVM bytecode: \(msg)"
        }
    }
}

public struct EVMSelectorMatch: Codable, Sendable, Equatable {
    public let selector: String
    public let pc: Int
    public let knownSignature: String?
    public let dispatchPattern: String

    public init(selector: String, pc: Int, knownSignature: String?, dispatchPattern: String) {
        self.selector = selector
        self.pc = pc
        self.knownSignature = knownSignature
        self.dispatchPattern = dispatchPattern
    }
}

public struct EVMMetadataTrailer: Codable, Sendable, Equatable {
    public let detected: Bool
    public let cborByteLength: Int
    public let trailerOffset: Int
    public let compiler: String?
    public let compilerVersion: String?
    public let hashType: String?
    public let hashHex: String?

    public init(
        detected: Bool,
        cborByteLength: Int,
        trailerOffset: Int,
        compiler: String?,
        compilerVersion: String?,
        hashType: String?,
        hashHex: String?
    ) {
        self.detected = detected
        self.cborByteLength = cborByteLength
        self.trailerOffset = trailerOffset
        self.compiler = compiler
        self.compilerVersion = compilerVersion
        self.hashType = hashType
        self.hashHex = hashHex
    }
}

public struct EVMSecurityIndicator: Codable, Sendable, Equatable {
    public let kind: String
    public let severity: String
    public let detail: String
    public let pcs: [Int]

    public init(kind: String, severity: String, detail: String, pcs: [Int]) {
        self.kind = kind
        self.severity = severity
        self.detail = detail
        self.pcs = pcs
    }
}

public struct EVMBytecodeReport: Codable, Sendable, Equatable {
    public let schema: String
    public let filePath: String?
    public let inputEncoding: String
    public let byteLength: Int
    public let bytecodeSHA256: String
    public let codeByteLength: Int
    public let instructionCount: Int
    public let jumpdestCount: Int
    public let hasCreationCodePattern: Bool
    public let selectors: [EVMSelectorMatch]
    public let detectedInterfaces: [String]
    public let opcodeHistogram: [String: Int]
    public let metadataTrailer: EVMMetadataTrailer?
    public let securityIndicators: [EVMSecurityIndicator]
    public let warnings: [String]
    public let nonExecutionGuarantee: Bool

    public init(
        schema: String = "unbin.evm-interface.v1",
        filePath: String?,
        inputEncoding: String,
        byteLength: Int,
        bytecodeSHA256: String,
        codeByteLength: Int,
        instructionCount: Int,
        jumpdestCount: Int,
        hasCreationCodePattern: Bool,
        selectors: [EVMSelectorMatch],
        detectedInterfaces: [String],
        opcodeHistogram: [String: Int],
        metadataTrailer: EVMMetadataTrailer?,
        securityIndicators: [EVMSecurityIndicator],
        warnings: [String],
        nonExecutionGuarantee: Bool = true
    ) {
        self.schema = schema
        self.filePath = filePath
        self.inputEncoding = inputEncoding
        self.byteLength = byteLength
        self.bytecodeSHA256 = bytecodeSHA256
        self.codeByteLength = codeByteLength
        self.instructionCount = instructionCount
        self.jumpdestCount = jumpdestCount
        self.hasCreationCodePattern = hasCreationCodePattern
        self.selectors = selectors
        self.detectedInterfaces = detectedInterfaces
        self.opcodeHistogram = opcodeHistogram
        self.metadataTrailer = metadataTrailer
        self.securityIndicators = securityIndicators
        self.warnings = warnings
        self.nonExecutionGuarantee = nonExecutionGuarantee
    }
}

/// Pure-Swift, zero-dependency, read-only static analyzer for EVM smart contract bytecode.
/// Never executes EVM bytecode or performs network/RPC calls.
public enum EVMBytecodeAnalyzer {
    public static let maxInputBytes = 4 * 1024 * 1024

    public static func inspect(fileURL: URL, maxItems: Int = 128) throws -> EVMBytecodeReport {
        let data: Data
        do {
            data = try Data(contentsOf: fileURL, options: [.mappedIfSafe])
        } catch {
            throw EVMBytecodeAnalyzerError.fileUnreadable(error.localizedDescription)
        }
        return try inspect(data: data, filePath: fileURL.path, maxItems: maxItems)
    }

    public static func inspect(data: Data, filePath: String? = nil, maxItems: Int = 128) throws -> EVMBytecodeReport {
        guard !data.isEmpty else {
            throw EVMBytecodeAnalyzerError.emptyInput
        }
        guard data.count <= maxInputBytes else {
            throw EVMBytecodeAnalyzerError.fileTooLarge(data.count, maxInputBytes)
        }

        let (bytes, encoding) = try decodeRawOrHex(data: data)
        guard !bytes.isEmpty else {
            throw EVMBytecodeAnalyzerError.emptyInput
        }

        let clampedMax = max(1, min(maxItems, 512))
        let sha256 = SHA256.hash(data: Data(bytes)).map { String(format: "%02x", $0) }.joined()

        let metadata = parseCBORMetadataTrailer(bytes: bytes)
        let codeLimit = metadata?.trailerOffset ?? bytes.count
        var warnings: [String] = []
        if codeLimit == 0 {
            throw EVMBytecodeAnalyzerError.invalidBytecode("Bytecode contains no executable instructions before metadata trailer.")
        }

        let scan = disassembleAndScan(bytes: bytes, codeLimit: codeLimit, maxItems: clampedMax)
        if scan.truncatedPushCount > 0 {
            warnings.append("Encountered \(scan.truncatedPushCount) truncated PUSH immediate(s) at end of code section.")
        }
        if scan.unknownOpcodeCount > 0 {
            warnings.append("Encountered \(scan.unknownOpcodeCount) unrecognized/invalid opcode byte(s).")
        }

        let interfaces = detectInterfaces(selectors: scan.selectors, indicators: scan.indicators)

        return EVMBytecodeReport(
            filePath: filePath,
            inputEncoding: encoding,
            byteLength: bytes.count,
            bytecodeSHA256: sha256,
            codeByteLength: codeLimit,
            instructionCount: scan.instructionCount,
            jumpdestCount: scan.jumpdestCount,
            hasCreationCodePattern: scan.hasCreationCodePattern,
            selectors: scan.selectors,
            detectedInterfaces: interfaces,
            opcodeHistogram: scan.histogram,
            metadataTrailer: metadata,
            securityIndicators: scan.indicators,
            warnings: warnings,
            nonExecutionGuarantee: true
        )
    }

    // MARK: - Input Decoding

    private static func decodeRawOrHex(data: Data) throws -> ([UInt8], String) {
        let rawBytes = [UInt8](data)
        let isPrintableASCII = rawBytes.allSatisfy { b in
            b == 0x09 || b == 0x0A || b == 0x0D || (b >= 0x20 && b <= 0x7E)
        }
        if isPrintableASCII, let text = String(data: data, encoding: .utf8) {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else {
                throw EVMBytecodeAnalyzerError.emptyInput
            }
            let hexBody: String
            let encodingLabel: String
            if trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") {
                hexBody = String(trimmed.dropFirst(2))
                encodingLabel = "hex_prefixed"
            } else {
                hexBody = trimmed
                encodingLabel = "hex_plain"
            }
            guard !hexBody.isEmpty else {
                throw EVMBytecodeAnalyzerError.emptyInput
            }
            guard hexBody.count % 2 == 0 else {
                throw EVMBytecodeAnalyzerError.invalidHexEncoding("Hex string has odd length (\(hexBody.count)).")
            }
            var decoded: [UInt8] = []
            decoded.reserveCapacity(hexBody.count / 2)
            let scalars = Array(hexBody.utf8)
            var idx = 0
            while idx < scalars.count {
                guard let hi = hexNibble(scalars[idx]), let lo = hexNibble(scalars[idx + 1]) else {
                    throw EVMBytecodeAnalyzerError.invalidHexEncoding("Non-hexadecimal character at offset \(idx).")
                }
                decoded.append((hi << 4) | lo)
                idx += 2
            }
            return (decoded, encodingLabel)
        }
        return (rawBytes, "raw_binary")
    }

    private static func hexNibble(_ ascii: UInt8) -> UInt8? {
        switch ascii {
        case 0x30...0x39: return ascii - 0x30
        case 0x41...0x46: return ascii - 0x41 + 10
        case 0x61...0x66: return ascii - 0x61 + 10
        default: return nil
        }
    }

    // MARK: - Disassembly & Pattern Scan

    private struct ScanResult {
        var instructionCount: Int = 0
        var jumpdestCount: Int = 0
        var truncatedPushCount: Int = 0
        var unknownOpcodeCount: Int = 0
        var hasCreationCodePattern: Bool = false
        var selectors: [EVMSelectorMatch] = []
        var histogram: [String: Int] = [:]
        var indicators: [EVMSecurityIndicator] = []
    }

    private static func disassembleAndScan(bytes: [UInt8], codeLimit: Int, maxItems: Int) -> ScanResult {
        var result = ScanResult()
        var seenSelectors = Set<String>()
        var indicatorPCs: [String: [Int]] = [:]
        var hasCodecopy = false
        var hasReturn = false

        var pc = 0
        while pc < codeLimit {
            let op = bytes[pc]
            result.instructionCount += 1

            let name = opcodeName(op)
            if name == "INVALID_OR_UNKNOWN" {
                result.unknownOpcodeCount += 1
            }
            result.histogram[name, default: 0] += 1

            if op == 0x5B { result.jumpdestCount += 1 }
            if op == 0x39 { hasCodecopy = true }
            if op == 0xF3 { hasReturn = true }

            recordSecurityOpcode(op: op, pc: pc, indicatorPCs: &indicatorPCs)

            if op >= 0x60 && op <= 0x7F {
                let pushLen = Int(op - 0x5F)
                let immStart = pc + 1
                let immEnd = immStart + pushLen
                if immEnd > codeLimit {
                    result.truncatedPushCount += 1
                    break
                }
                if pushLen == 4 && result.selectors.count < maxItems {
                    let selHex = String(format: "0x%02x%02x%02x%02x", bytes[immStart], bytes[immStart + 1], bytes[immStart + 2], bytes[immStart + 3])
                    if !seenSelectors.contains(selHex), let pattern = selectorDispatchPattern(bytes: bytes, afterPC: immEnd, limit: codeLimit) {
                        seenSelectors.insert(selHex)
                        result.selectors.append(EVMSelectorMatch(
                            selector: selHex,
                            pc: pc,
                            knownSignature: knownSelectors[selHex],
                            dispatchPattern: pattern
                        ))
                    }
                } else if pushLen == 32 {
                    let immHex = bytes[immStart..<immEnd].map { String(format: "%02x", $0) }.joined()
                    if immHex == eip1967ImplementationSlot {
                        indicatorPCs["eip1967_impl_slot", default: []].append(pc)
                    } else if immHex == eip1967AdminSlot {
                        indicatorPCs["eip1967_admin_slot", default: []].append(pc)
                    }
                }
                pc = immEnd
            } else {
                pc += 1
            }
        }

        result.hasCreationCodePattern = hasCodecopy && hasReturn
        result.indicators = buildIndicators(from: indicatorPCs)
        return result
    }

    private static func selectorDispatchPattern(bytes: [UInt8], afterPC: Int, limit: Int) -> String? {
        guard afterPC < limit else { return nil }
        let next = bytes[afterPC]
        switch next {
        case 0x14: return "PUSH4+EQ"
        case 0x11: return "PUSH4+GT"
        case 0x10: return "PUSH4+LT"
        case 0x03: return "PUSH4+SUB"
        case 0x80, 0x81:
            if afterPC + 1 < limit && bytes[afterPC + 1] == 0x14 {
                return "PUSH4+DUP+EQ"
            }
            return nil
        default:
            return nil
        }
    }

    private static func recordSecurityOpcode(op: UInt8, pc: Int, indicatorPCs: inout [String: [Int]]) {
        switch op {
        case 0xF4: indicatorPCs["delegatecall", default: []].append(pc)
        case 0xFF: indicatorPCs["selfdestruct", default: []].append(pc)
        case 0xF5: indicatorPCs["create2", default: []].append(pc)
        case 0xF2: indicatorPCs["callcode", default: []].append(pc)
        case 0x32: indicatorPCs["tx_origin", default: []].append(pc)
        default: break
        }
    }

    private static func buildIndicators(from pcs: [String: [Int]]) -> [EVMSecurityIndicator] {
        let specs: [(String, String, String)] = [
            ("delegatecall", "high", "DELEGATECALL executes external code in caller storage context (proxy or library risk)."),
            ("selfdestruct", "high", "SELFDESTRUCT can terminate contract or transfer remaining balance."),
            ("callcode", "high", "Deprecated CALLCODE executes external code in caller storage context."),
            ("create2", "medium", "CREATE2 deploys deterministic contracts (metamorphic contract potential)."),
            ("tx_origin", "medium", "ORIGIN (tx.origin) used; unsafe if relied upon for authorization."),
            ("eip1967_impl_slot", "info", "References EIP-1967 proxy implementation storage slot."),
            ("eip1967_admin_slot", "info", "References EIP-1967 proxy admin storage slot.")
        ]
        var out: [EVMSecurityIndicator] = []
        for (key, severity, detail) in specs {
            if let list = pcs[key], !list.isEmpty {
                out.append(EVMSecurityIndicator(kind: key, severity: severity, detail: detail, pcs: Array(list.prefix(16))))
            }
        }
        return out
    }

    // MARK: - Solidity / Vyper CBOR Metadata Trailer

    private static func parseCBORMetadataTrailer(bytes: [UInt8]) -> EVMMetadataTrailer? {
        guard bytes.count >= 4 else { return nil }
        let cborLen = (Int(bytes[bytes.count - 2]) << 8) | Int(bytes[bytes.count - 1])
        guard cborLen >= 4, cborLen <= 512, cborLen + 2 <= bytes.count else { return nil }
        let start = bytes.count - 2 - cborLen
        let firstByte = bytes[start]
        // CBOR major type 5 (map): 0xA1..0xB7
        guard firstByte >= 0xA1 && firstByte <= 0xB7 else { return nil }

        let slice = Array(bytes[start..<(start + cborLen)])
        let hasSolc = findSubsequence(slice, [0x64, 0x73, 0x6F, 0x6C, 0x63]) != nil // "solc"
        let hasIPFS = findSubsequence(slice, [0x64, 0x69, 0x70, 0x66, 0x73]) != nil // "ipfs"
        let hasBzzr = findSubsequence(slice, [0x65, 0x62, 0x7A, 0x7A, 0x72]) != nil // "bzzr"
        let hasVyper = findSubsequence(slice, [0x65, 0x76, 0x79, 0x70, 0x65, 0x72]) != nil // "vyper"
        guard hasSolc || hasIPFS || hasBzzr || hasVyper else { return nil }

        var compiler: String?
        var compilerVersion: String?
        if let solcIdx = findSubsequence(slice, [0x64, 0x73, 0x6F, 0x6C, 0x63]) {
            compiler = "solc"
            let valIdx = solcIdx + 5
            if valIdx + 3 < slice.count && slice[valIdx] == 0x43 { // 3-byte bstr
                compilerVersion = "\(slice[valIdx + 1]).\(slice[valIdx + 2]).\(slice[valIdx + 3])"
            }
        } else if hasVyper {
            compiler = "vyper"
        }

        var hashType: String?
        var hashHex: String?
        if let ipfsIdx = findSubsequence(slice, [0x64, 0x69, 0x70, 0x66, 0x73]) {
            hashType = "ipfs"
            let valIdx = ipfsIdx + 5
            if valIdx + 1 < slice.count && slice[valIdx] == 0x58 {
                let len = Int(slice[valIdx + 1])
                if valIdx + 2 + len <= slice.count {
                    hashHex = slice[(valIdx + 2)..<(valIdx + 2 + len)].map { String(format: "%02x", $0) }.joined()
                }
            }
        } else if let bzzrIdx = findSubsequence(slice, [0x65, 0x62, 0x7A, 0x7A, 0x72]) {
            hashType = "bzzr"
            let valIdx = bzzrIdx + 6
            if valIdx + 1 < slice.count && slice[valIdx] == 0x58 {
                let len = Int(slice[valIdx + 1])
                if valIdx + 2 + len <= slice.count {
                    hashHex = slice[(valIdx + 2)..<(valIdx + 2 + len)].map { String(format: "%02x", $0) }.joined()
                }
            }
        }

        return EVMMetadataTrailer(
            detected: true,
            cborByteLength: cborLen,
            trailerOffset: start,
            compiler: compiler,
            compilerVersion: compilerVersion,
            hashType: hashType,
            hashHex: hashHex
        )
    }

    private static func findSubsequence(_ haystack: [UInt8], _ needle: [UInt8]) -> Int? {
        guard !needle.isEmpty, haystack.count >= needle.count else { return nil }
        for i in 0...(haystack.count - needle.count) {
            if haystack[i] == needle[0] && Array(haystack[i..<(i + needle.count)]) == needle {
                return i
            }
        }
        return nil
    }

    private static func detectInterfaces(selectors: [EVMSelectorMatch], indicators: [EVMSecurityIndicator]) -> [String] {
        let selSet = Set(selectors.map(\.selector))
        var interfaces: [String] = []
        let erc20Core: Set<String> = ["0x70a08231", "0xa9059cbb", "0x18160ddd"]
        if erc20Core.isSubset(of: selSet) { interfaces.append("ERC-20") }
        let erc721Core: Set<String> = ["0x6352211e", "0x70a08231", "0x42842e0e"]
        if erc721Core.isSubset(of: selSet) { interfaces.append("ERC-721") }
        if selSet.contains("0x01ffc9a7") { interfaces.append("ERC-165") }
        if selSet.contains("0x8da5cb5b") { interfaces.append("Ownable") }
        let indKinds = Set(indicators.map(\.kind))
        if indKinds.contains("eip1967_impl_slot") || indKinds.contains("eip1967_admin_slot") {
            interfaces.append("EIP-1967-Proxy")
        }
        return interfaces
    }

    // MARK: - Constants & Tables

    private static let eip1967ImplementationSlot = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    private static let eip1967AdminSlot = "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"

    private static let knownSelectors: [String: String] = [
        "0x06fdde03": "name()",
        "0x95d89b41": "symbol()",
        "0x313ce567": "decimals()",
        "0x18160ddd": "totalSupply()",
        "0x70a08231": "balanceOf(address)",
        "0xa9059cbb": "transfer(address,uint256)",
        "0x23b872dd": "transferFrom(address,address,uint256)",
        "0x095ea7b3": "approve(address,uint256)",
        "0xdd62ed3e": "allowance(address,address)",
        "0x01ffc9a7": "supportsInterface(bytes4)",
        "0x6352211e": "ownerOf(uint256)",
        "0x42842e0e": "safeTransferFrom(address,address,uint256)",
        "0x8da5cb5b": "owner()",
        "0xf2fde38b": "transferOwnership(address)",
        "0x715018a6": "renounceOwnership()",
        "0x5c60da1b": "implementation()",
        "0x3659cfe6": "upgradeTo(address)",
        "0x4f1ef286": "upgradeToAndCall(address,bytes)"
    ]

    private static func opcodeName(_ op: UInt8) -> String {
        switch op {
        case 0x00: return "STOP"
        case 0x01: return "ADD"
        case 0x02: return "MUL"
        case 0x03: return "SUB"
        case 0x04: return "DIV"
        case 0x10: return "LT"
        case 0x11: return "GT"
        case 0x14: return "EQ"
        case 0x15: return "ISZERO"
        case 0x16: return "AND"
        case 0x17: return "OR"
        case 0x20: return "KECCAK256"
        case 0x32: return "ORIGIN"
        case 0x33: return "CALLER"
        case 0x34: return "CALLVALUE"
        case 0x35: return "CALLDATALOAD"
        case 0x36: return "CALLDATASIZE"
        case 0x37: return "CALLDATACOPY"
        case 0x39: return "CODECOPY"
        case 0x50: return "POP"
        case 0x51: return "MLOAD"
        case 0x52: return "MSTORE"
        case 0x54: return "SLOAD"
        case 0x55: return "SSTORE"
        case 0x56: return "JUMP"
        case 0x57: return "JUMPI"
        case 0x5B: return "JUMPDEST"
        case 0x5F: return "PUSH0"
        case 0x60...0x7F: return "PUSH\(op - 0x5F)"
        case 0x80...0x8F: return "DUP\(op - 0x7F)"
        case 0x90...0x9F: return "SWAP\(op - 0x8F)"
        case 0xA0...0xA4: return "LOG\(op - 0xA0)"
        case 0xF0: return "CREATE"
        case 0xF1: return "CALL"
        case 0xF2: return "CALLCODE"
        case 0xF3: return "RETURN"
        case 0xF4: return "DELEGATECALL"
        case 0xF5: return "CREATE2"
        case 0xFA: return "STATICCALL"
        case 0xFD: return "REVERT"
        case 0xFE: return "INVALID"
        case 0xFF: return "SELFDESTRUCT"
        default: return "INVALID_OR_UNKNOWN"
        }
    }
}
