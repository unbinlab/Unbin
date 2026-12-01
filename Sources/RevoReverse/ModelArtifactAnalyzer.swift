import CryptoKit
import Foundation

public enum ModelArtifactFormat: String, Codable, Sendable, Equatable {
    case safetensors
    case gguf
    case pytorchZipPickle = "pytorch_zip_pickle"
    case rawPickle = "raw_pickle"
}

public enum ModelArtifactAnalyzerError: Error, LocalizedError, Equatable, Sendable {
    case emptyFile
    case unsupportedFormat(String)
    case malformedHeader(String)
    case boundsViolation(String)
    case unsafeArchivePath(String)

    public var errorDescription: String? {
        switch self {
        case .emptyFile:
            return "Model artifact file is empty."
        case .unsupportedFormat(let detail):
            return "Unsupported or unrecognized ML model artifact format: \(detail)"
        case .malformedHeader(let detail):
            return "Malformed model artifact header: \(detail)"
        case .boundsViolation(let detail):
            return "Model artifact bounds violation: \(detail)"
        case .unsafeArchivePath(let path):
            return "Unsafe archive member path rejected: \(path)"
        }
    }
}

public struct ModelTensorSummary: Codable, Sendable, Equatable {
    public let name: String
    public let dtype: String
    public let shape: [Int]
    public let elementCount: UInt64
    public let byteOffsetStart: UInt64?
    public let byteOffsetEnd: UInt64?
}

public struct ModelPickleImportFinding: Codable, Sendable, Equatable {
    public let memberPath: String
    public let module: String
    public let symbol: String
    public let opcode: String
    public let severity: String
    public let reason: String
}

public struct ModelArtifactReport: Codable, Sendable, Equatable {
    public let analyzerID: String
    public let fileName: String
    public let fileSize: Int
    public let sha256: String
    public let format: ModelArtifactFormat
    public let formatVersion: String?
    public let architecture: String?
    public let modelName: String?
    public let tensorCount: Int
    public let totalParameters: UInt64
    public let dtypeHistogram: [String: Int]
    public let metadata: [String: String]
    public let tensors: [ModelTensorSummary]
    public let tensorsTruncated: Bool
    public let archiveMembers: [String]
    public let pickleImports: [ModelPickleImportFinding]
    public let securityFindings: [String]
    public let warnings: [String]
    public let executionPerformed: Bool
}

public enum ModelArtifactAnalyzer {
    public static let analyzerID = "unbin.builtin.model-artifact-static/1.0"
    private static let maxSafetensorsHeaderBytes = 64 * 1024 * 1024
    private static let maxGGUFKVEntries = 4096
    private static let maxGGUFTensorEntries = 65536
    private static let maxPickleScanBytes = 32 * 1024 * 1024

    private static let dangerousPickleModules: Set<String> = [
        "os", "posix", "nt", "subprocess", "sys", "socket", "http", "urllib",
        "requests", "shutil", "ctypes", "marshal", "importlib", "runpy",
        "webbrowser", "pty", "commands", "popen2", "platform"
    ]

    private static let dangerousBuiltinsSymbols: Set<String> = [
        "eval", "exec", "__import__", "compile", "open", "getattr", "setattr", "breakpoint"
    ]

    public static func inspect(at url: URL, maxItems: Int = 128) throws -> ModelArtifactReport {
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        let clampedMax = max(1, min(512, maxItems))
        return try inspect(data: data, fileName: url.lastPathComponent, maxItems: clampedMax)
    }

    public static func inspect(
        data: Data,
        fileName: String = "model.bin",
        maxItems: Int = 128
    ) throws -> ModelArtifactReport {
        guard !data.isEmpty else {
            throw ModelArtifactAnalyzerError.emptyFile
        }
        let clampedMax = max(1, min(512, maxItems))
        let sha = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let lowerName = fileName.lowercased()

        // 1. GGUF magic "GGUF"
        if data.count >= 4, data[0] == 0x47, data[1] == 0x47, data[2] == 0x55, data[3] == 0x46 {
            return try parseGGUF(data: data, fileName: fileName, sha256: sha, maxItems: clampedMax)
        }

        // 2. ZIP-wrapped PyTorch archive ("PK\x03\x04")
        if data.count >= 4, data[0] == 0x50, data[1] == 0x4B, data[2] == 0x03, data[3] == 0x04 {
            return try parsePyTorchZip(data: data, fileName: fileName, sha256: sha, maxItems: clampedMax)
        }

        // 3. Raw Python Pickle (protocol 2..5 starts with 0x80 <proto>)
        if data.count >= 2, data[0] == 0x80, (2...5).contains(data[1]) {
            return try parseRawPickle(data: data, fileName: fileName, sha256: sha, maxItems: clampedMax)
        }

        // 4. Safetensors: 8-byte LE header length followed by JSON object '{'
        if data.count >= 10 {
            let headerLen = readUInt64LE(data, at: 0)
            if headerLen >= 2,
               headerLen <= UInt64(maxSafetensorsHeaderBytes),
               headerLen <= UInt64(data.count - 8),
               data[8] == 0x7B { // '{'
                return try parseSafetensors(
                    data: data,
                    headerLen: Int(headerLen),
                    fileName: fileName,
                    sha256: sha,
                    maxItems: clampedMax
                )
            }
            if lowerName.hasSuffix(".safetensors") {
                throw ModelArtifactAnalyzerError.malformedHeader(
                    "Invalid safetensors header length (\(headerLen)) or non-JSON header."
                )
            }
        }

        throw ModelArtifactAnalyzerError.unsupportedFormat(
            "File '\(fileName)' does not match GGUF, Safetensors, PyTorch ZIP, or Pickle magic."
        )
    }

    // MARK: - Safetensors

    private static func parseSafetensors(
        data: Data,
        headerLen: Int,
        fileName: String,
        sha256: String,
        maxItems: Int
    ) throws -> ModelArtifactReport {
        let headerEnd = 8 + headerLen
        guard headerEnd <= data.count else {
            throw ModelArtifactAnalyzerError.boundsViolation("Safetensors header exceeds file size.")
        }
        let headerData = data.subdata(in: 8..<headerEnd)
        let jsonObject: Any
        do {
            jsonObject = try JSONSerialization.jsonObject(with: headerData, options: [])
        } catch {
            throw ModelArtifactAnalyzerError.malformedHeader("Safetensors JSON header parse failed: \(error.localizedDescription)")
        }
        guard let root = jsonObject as? [String: Any] else {
            throw ModelArtifactAnalyzerError.malformedHeader("Safetensors header root must be a JSON object.")
        }

        let payloadSize = UInt64(data.count - headerEnd)
        var metadata: [String: String] = [:]
        if let metaObj = root["__metadata__"] as? [String: Any] {
            for (k, v) in metaObj.sorted(by: { $0.key < $1.key }) {
                metadata[k] = String(describing: v)
            }
        }

        var tensors: [ModelTensorSummary] = []
        var dtypeHistogram: [String: Int] = [:]
        var totalParams: UInt64 = 0
        var totalTensorCount = 0

        for key in root.keys.sorted() where key != "__metadata__" {
            guard let entry = root[key] as? [String: Any],
                  let dtype = entry["dtype"] as? String,
                  let shapeAny = entry["shape"] as? [Any],
                  let offsetsAny = entry["data_offsets"] as? [Any],
                  offsetsAny.count == 2 else {
                throw ModelArtifactAnalyzerError.malformedHeader("Malformed tensor descriptor for '\(key)'.")
            }
            let shape = try shapeAny.map { raw -> Int in
                guard let n = raw as? Int, n >= 0 else {
                    throw ModelArtifactAnalyzerError.malformedHeader("Invalid shape dimension in tensor '\(key)'.")
                }
                return n
            }
            guard let start = (offsetsAny[0] as? NSNumber)?.uint64Value,
                  let end = (offsetsAny[1] as? NSNumber)?.uint64Value else {
                throw ModelArtifactAnalyzerError.malformedHeader("Invalid data_offsets in tensor '\(key)'.")
            }
            guard start <= end, end <= payloadSize else {
                throw ModelArtifactAnalyzerError.boundsViolation(
                    "Tensor '\(key)' offsets [\(start), \(end)] exceed payload size \(payloadSize)."
                )
            }

            let elemCount = shape.reduce(UInt64(1)) { acc, dim in
                acc.multipliedReportingOverflow(by: UInt64(dim)).partialValue
            }
            totalParams = totalParams.addingReportingOverflow(elemCount).partialValue
            dtypeHistogram[dtype, default: 0] += 1
            totalTensorCount += 1

            if tensors.count < maxItems {
                tensors.append(ModelTensorSummary(
                    name: key,
                    dtype: dtype,
                    shape: shape,
                    elementCount: elemCount,
                    byteOffsetStart: start,
                    byteOffsetEnd: end
                ))
            }
        }

        return ModelArtifactReport(
            analyzerID: analyzerID,
            fileName: fileName,
            fileSize: data.count,
            sha256: sha256,
            format: .safetensors,
            formatVersion: metadata["format"] ?? "safetensors",
            architecture: metadata["architecture"],
            modelName: metadata["model_name"] ?? metadata["name"],
            tensorCount: totalTensorCount,
            totalParameters: totalParams,
            dtypeHistogram: dtypeHistogram,
            metadata: metadata,
            tensors: tensors,
            tensorsTruncated: totalTensorCount > tensors.count,
            archiveMembers: [],
            pickleImports: [],
            securityFindings: [],
            warnings: [],
            executionPerformed: false
        )
    }

    // MARK: - GGUF

    private static func parseGGUF(
        data: Data,
        fileName: String,
        sha256: String,
        maxItems: Int
    ) throws -> ModelArtifactReport {
        guard data.count >= 24 else {
            throw ModelArtifactAnalyzerError.malformedHeader("GGUF header truncated (need >= 24 bytes).")
        }
        let version = readUInt32LE(data, at: 4)
        guard (1...3).contains(version) else {
            throw ModelArtifactAnalyzerError.malformedHeader("Unsupported GGUF version: \(version).")
        }
        let tensorCountU64 = readUInt64LE(data, at: 8)
        let kvCountU64 = readUInt64LE(data, at: 16)
        guard kvCountU64 <= UInt64(maxGGUFKVEntries) else {
            throw ModelArtifactAnalyzerError.boundsViolation("GGUF metadata KV count \(kvCountU64) exceeds safety limit.")
        }
        guard tensorCountU64 <= UInt64(maxGGUFTensorEntries) else {
            throw ModelArtifactAnalyzerError.boundsViolation("GGUF tensor count \(tensorCountU64) exceeds safety limit.")
        }

        var cursor = 24
        var metadata: [String: String] = [:]
        var warnings: [String] = []

        for _ in 0..<Int(kvCountU64) {
            let key = try readGGUFString(data, cursor: &cursor)
            guard cursor + 4 <= data.count else {
                throw ModelArtifactAnalyzerError.boundsViolation("Truncated GGUF KV value type for '\(key)'.")
            }
            let valueType = readUInt32LE(data, at: cursor)
            cursor += 4
            let valueSummary = try readGGUFValueSummary(data, type: valueType, cursor: &cursor, depth: 0)
            if metadata.count < maxItems {
                metadata[key] = valueSummary
            }
        }

        var tensors: [ModelTensorSummary] = []
        var dtypeHistogram: [String: Int] = [:]
        var totalParams: UInt64 = 0

        for _ in 0..<Int(tensorCountU64) {
            let name = try readGGUFString(data, cursor: &cursor)
            guard cursor + 4 <= data.count else {
                throw ModelArtifactAnalyzerError.boundsViolation("Truncated GGUF tensor ndims for '\(name)'.")
            }
            let nDims = Int(readUInt32LE(data, at: cursor))
            cursor += 4
            guard nDims >= 0, nDims <= 8, cursor + nDims * 8 + 12 <= data.count else {
                throw ModelArtifactAnalyzerError.boundsViolation("Invalid GGUF tensor dimensions for '\(name)'.")
            }
            var shape: [Int] = []
            for _ in 0..<nDims {
                let d = readUInt64LE(data, at: cursor)
                cursor += 8
                shape.append(Int(min(d, UInt64(Int.max))))
            }
            let ggmlType = readUInt32LE(data, at: cursor)
            cursor += 4
            let relOffset = readUInt64LE(data, at: cursor)
            cursor += 8

            let dtypeName = ggmlTypeName(ggmlType)
            let elemCount = shape.isEmpty ? 0 : shape.reduce(UInt64(1)) { acc, dim in
                acc.multipliedReportingOverflow(by: UInt64(dim)).partialValue
            }
            totalParams = totalParams.addingReportingOverflow(elemCount).partialValue
            dtypeHistogram[dtypeName, default: 0] += 1

            if tensors.count < maxItems {
                tensors.append(ModelTensorSummary(
                    name: name,
                    dtype: dtypeName,
                    shape: shape,
                    elementCount: elemCount,
                    byteOffsetStart: relOffset,
                    byteOffsetEnd: nil
                ))
            }
        }

        if Int(kvCountU64) > metadata.count {
            warnings.append("GGUF metadata truncated to \(metadata.count) of \(kvCountU64) entries.")
        }

        return ModelArtifactReport(
            analyzerID: analyzerID,
            fileName: fileName,
            fileSize: data.count,
            sha256: sha256,
            format: .gguf,
            formatVersion: "v\(version)",
            architecture: metadata["general.architecture"],
            modelName: metadata["general.name"],
            tensorCount: Int(tensorCountU64),
            totalParameters: totalParams,
            dtypeHistogram: dtypeHistogram,
            metadata: metadata,
            tensors: tensors,
            tensorsTruncated: Int(tensorCountU64) > tensors.count,
            archiveMembers: [],
            pickleImports: [],
            securityFindings: [],
            warnings: warnings,
            executionPerformed: false
        )
    }

    private static func readGGUFString(_ data: Data, cursor: inout Int) throws -> String {
        guard cursor + 8 <= data.count else {
            throw ModelArtifactAnalyzerError.boundsViolation("Truncated GGUF string length.")
        }
        let lenU64 = readUInt64LE(data, at: cursor)
        cursor += 8
        guard lenU64 <= 1_048_576, cursor + Int(lenU64) <= data.count else {
            throw ModelArtifactAnalyzerError.boundsViolation("GGUF string length \(lenU64) out of bounds.")
        }
        let sub = data.subdata(in: cursor..<(cursor + Int(lenU64)))
        cursor += Int(lenU64)
        return String(decoding: sub, as: UTF8.self)
    }

    private static func readGGUFValueSummary(
        _ data: Data,
        type: UInt32,
        cursor: inout Int,
        depth: Int
    ) throws -> String {
        guard depth <= 4 else {
            throw ModelArtifactAnalyzerError.boundsViolation("GGUF nested array depth exceeded.")
        }
        switch type {
        case 0: // UINT8
            guard cursor + 1 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated UINT8") }
            let v = data[cursor]; cursor += 1; return "\(v)"
        case 1: // INT8
            guard cursor + 1 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated INT8") }
            let v = Int8(bitPattern: data[cursor]); cursor += 1; return "\(v)"
        case 2: // UINT16
            guard cursor + 2 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated UINT16") }
            let v = readUInt16LE(data, at: cursor); cursor += 2; return "\(v)"
        case 3: // INT16
            guard cursor + 2 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated INT16") }
            let v = Int16(bitPattern: readUInt16LE(data, at: cursor)); cursor += 2; return "\(v)"
        case 4: // UINT32
            guard cursor + 4 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated UINT32") }
            let v = readUInt32LE(data, at: cursor); cursor += 4; return "\(v)"
        case 5: // INT32
            guard cursor + 4 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated INT32") }
            let v = Int32(bitPattern: readUInt32LE(data, at: cursor)); cursor += 4; return "\(v)"
        case 6: // FLOAT32
            guard cursor + 4 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated FLOAT32") }
            let v = Float(bitPattern: readUInt32LE(data, at: cursor)); cursor += 4; return "\(v)"
        case 7: // BOOL
            guard cursor + 1 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated BOOL") }
            let v = data[cursor] != 0; cursor += 1; return v ? "true" : "false"
        case 8: // STRING
            return try readGGUFString(data, cursor: &cursor)
        case 9: // ARRAY
            guard cursor + 12 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated ARRAY header") }
            let elemType = readUInt32LE(data, at: cursor)
            cursor += 4
            let count = readUInt64LE(data, at: cursor)
            cursor += 8
            guard count <= 1_000_000 else {
                throw ModelArtifactAnalyzerError.boundsViolation("GGUF array count \(count) exceeds safety limit.")
            }
            for _ in 0..<Int(count) {
                _ = try readGGUFValueSummary(data, type: elemType, cursor: &cursor, depth: depth + 1)
            }
            return "array(type=\(elemType), count=\(count))"
        case 10: // UINT64
            guard cursor + 8 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated UINT64") }
            let v = readUInt64LE(data, at: cursor); cursor += 8; return "\(v)"
        case 11: // INT64
            guard cursor + 8 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated INT64") }
            let v = Int64(bitPattern: readUInt64LE(data, at: cursor)); cursor += 8; return "\(v)"
        case 12: // FLOAT64
            guard cursor + 8 <= data.count else { throw ModelArtifactAnalyzerError.boundsViolation("Truncated FLOAT64") }
            let v = Double(bitPattern: readUInt64LE(data, at: cursor)); cursor += 8; return "\(v)"
        default:
            throw ModelArtifactAnalyzerError.malformedHeader("Unknown GGUF metadata value type \(type).")
        }
    }

    private static func ggmlTypeName(_ code: UInt32) -> String {
        switch code {
        case 0: return "F32"
        case 1: return "F16"
        case 2: return "Q4_0"
        case 3: return "Q4_1"
        case 6: return "Q5_0"
        case 7: return "Q5_1"
        case 8: return "Q8_0"
        case 9: return "Q8_1"
        case 10: return "Q2_K"
        case 11: return "Q3_K"
        case 12: return "Q4_K"
        case 13: return "Q5_K"
        case 14: return "Q6_K"
        case 15: return "Q8_K"
        case 30: return "BF16"
        default: return "GGML_TYPE_\(code)"
        }
    }

    // MARK: - PyTorch ZIP & Raw Pickle Security Scanner (Non-Executing)

    private static func parsePyTorchZip(
        data: Data,
        fileName: String,
        sha256: String,
        maxItems: Int
    ) throws -> ModelArtifactReport {
        var cursor = 0
        var members: [String] = []
        var pickleImports: [ModelPickleImportFinding] = []
        var warnings: [String] = []

        // Parse local file headers sequentially (stored entries scanned directly without executing).
        while cursor + 30 <= data.count {
            guard data[cursor] == 0x50, data[cursor + 1] == 0x4B else { break }
            // Stop at Central Directory header PK\x01\x02
            if data[cursor + 2] == 0x01, data[cursor + 3] == 0x02 { break }
            guard data[cursor + 2] == 0x03, data[cursor + 3] == 0x04 else { break }

            let compression = readUInt16LE(data, at: cursor + 8)
            let compSize = Int(readUInt32LE(data, at: cursor + 18))
            let nameLen = Int(readUInt16LE(data, at: cursor + 26))
            let extraLen = Int(readUInt16LE(data, at: cursor + 28))
            let nameStart = cursor + 30
            let dataStart = nameStart + nameLen + extraLen
            let dataEnd = dataStart + compSize
            guard dataStart <= data.count, dataEnd <= data.count else {
                throw ModelArtifactAnalyzerError.boundsViolation("ZIP local file header exceeds archive size.")
            }

            let memberName = String(decoding: data.subdata(in: nameStart..<(nameStart + nameLen)), as: UTF8.self)
            if memberName.hasPrefix("/") || memberName.contains("..") || memberName.contains("\\") {
                throw ModelArtifactAnalyzerError.unsafeArchivePath(memberName)
            }
            if members.count < maxItems {
                members.append(memberName)
            }

            if memberName.lowercased().hasSuffix(".pkl") {
                if compression == 0 {
                    let memberBytes = data.subdata(in: dataStart..<dataEnd)
                    pickleImports.append(contentsOf: scanPickleStream(memberBytes, memberPath: memberName))
                } else {
                    warnings.append("Compressed pickle member '\(memberName)' (method=\(compression)) skipped by stored-only scanner.")
                }
            }
            cursor = dataEnd
        }

        if members.isEmpty {
            throw ModelArtifactAnalyzerError.malformedHeader("ZIP archive contains no readable local file entries.")
        }

        let securityFindings = buildPickleSecurityFindings(pickleImports)
        let boundedImports = Array(pickleImports.prefix(maxItems))
        return ModelArtifactReport(
            analyzerID: analyzerID,
            fileName: fileName,
            fileSize: data.count,
            sha256: sha256,
            format: .pytorchZipPickle,
            formatVersion: "zip-pickle",
            architecture: nil,
            modelName: nil,
            tensorCount: 0,
            totalParameters: 0,
            dtypeHistogram: [:],
            metadata: ["zip_member_count": "\(members.count)"],
            tensors: [],
            tensorsTruncated: false,
            archiveMembers: members,
            pickleImports: boundedImports,
            securityFindings: securityFindings,
            warnings: warnings,
            executionPerformed: false
        )
    }

    private static func parseRawPickle(
        data: Data,
        fileName: String,
        sha256: String,
        maxItems: Int
    ) throws -> ModelArtifactReport {
        let proto = data[1]
        let imports = scanPickleStream(data, memberPath: fileName)
        let securityFindings = buildPickleSecurityFindings(imports)
        return ModelArtifactReport(
            analyzerID: analyzerID,
            fileName: fileName,
            fileSize: data.count,
            sha256: sha256,
            format: .rawPickle,
            formatVersion: "protocol-\(proto)",
            architecture: nil,
            modelName: nil,
            tensorCount: 0,
            totalParameters: 0,
            dtypeHistogram: [:],
            metadata: ["pickle_protocol": "\(proto)"],
            tensors: [],
            tensorsTruncated: false,
            archiveMembers: [],
            pickleImports: Array(imports.prefix(maxItems)),
            securityFindings: securityFindings,
            warnings: [],
            executionPerformed: false
        )
    }

    /// Static non-executing scanner for Python pickle opcodes (GLOBAL, STACK_GLOBAL, INST).
    private static func scanPickleStream(_ data: Data, memberPath: String) -> [ModelPickleImportFinding] {
        let limit = min(data.count, maxPickleScanBytes)
        var cursor = 0
        var stringStack: [String] = []
        var findings: [ModelPickleImportFinding] = []

        while cursor < limit {
            let op = data[cursor]
            cursor += 1
            switch op {
            case 0x80: // PROTO <1 byte>
                cursor += 1
            case 0x95: // FRAME <8 bytes>
                cursor += 8
            case 0x8C: // SHORT_BINUNICODE <1-byte len> <utf8>
                guard cursor < limit else { break }
                let len = Int(data[cursor]); cursor += 1
                guard cursor + len <= limit else { break }
                let s = String(decoding: data.subdata(in: cursor..<(cursor + len)), as: UTF8.self)
                cursor += len
                pushString(&stringStack, s)
            case 0x58: // BINUNICODE <4-byte len> <utf8>
                guard cursor + 4 <= limit else { break }
                let len = Int(readUInt32LE(data, at: cursor)); cursor += 4
                guard len >= 0, cursor + len <= limit else { break }
                let s = String(decoding: data.subdata(in: cursor..<(cursor + len)), as: UTF8.self)
                cursor += len
                pushString(&stringStack, s)
            case 0x55: // SHORT_BINSTRING <1-byte len> <bytes>
                guard cursor < limit else { break }
                let len = Int(data[cursor]); cursor += 1
                guard cursor + len <= limit else { break }
                let s = String(decoding: data.subdata(in: cursor..<(cursor + len)), as: UTF8.self)
                cursor += len
                pushString(&stringStack, s)
            case 0x63: // GLOBAL <module>\n<name>\n
                if let mod = readLineASCII(data, cursor: &cursor, limit: limit),
                   let sym = readLineASCII(data, cursor: &cursor, limit: limit) {
                    findings.append(classifyPickleImport(memberPath: memberPath, module: mod, symbol: sym, opcode: "GLOBAL"))
                }
            case 0x69: // INST <module>\n<name>\n
                if let mod = readLineASCII(data, cursor: &cursor, limit: limit),
                   let sym = readLineASCII(data, cursor: &cursor, limit: limit) {
                    findings.append(classifyPickleImport(memberPath: memberPath, module: mod, symbol: sym, opcode: "INST"))
                }
            case 0x93: // STACK_GLOBAL (pops name, then module)
                if stringStack.count >= 2 {
                    let sym = stringStack.removeLast()
                    let mod = stringStack.removeLast()
                    findings.append(classifyPickleImport(memberPath: memberPath, module: mod, symbol: sym, opcode: "STACK_GLOBAL"))
                }
            case 0x2E: // STOP
                return findings
            default:
                break
            }
        }
        return findings
    }

    private static func pushString(_ stack: inout [String], _ value: String) {
        if stack.count >= 16 {
            stack.removeFirst()
        }
        stack.append(value)
    }

    private static func readLineASCII(_ data: Data, cursor: inout Int, limit: Int) -> String? {
        let start = cursor
        while cursor < limit, data[cursor] != 0x0A {
            cursor += 1
        }
        guard cursor < limit else { return nil }
        let line = String(decoding: data.subdata(in: start..<cursor), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        cursor += 1
        return line
    }

    private static func classifyPickleImport(
        memberPath: String,
        module: String,
        symbol: String,
        opcode: String
    ) -> ModelPickleImportFinding {
        let rootMod = module.split(separator: ".").first.map(String.init) ?? module
        if dangerousPickleModules.contains(rootMod) {
            return ModelPickleImportFinding(
                memberPath: memberPath,
                module: module,
                symbol: symbol,
                opcode: opcode,
                severity: "high",
                reason: "Dangerous code-execution or system-access module '\(module).\(symbol)' referenced in pickle stream."
            )
        }
        if (module == "builtins" || module == "__builtin__") && dangerousBuiltinsSymbols.contains(symbol) {
            return ModelPickleImportFinding(
                memberPath: memberPath,
                module: module,
                symbol: symbol,
                opcode: opcode,
                severity: "high",
                reason: "Dangerous Python builtin '\(module).\(symbol)' referenced in pickle stream."
            )
        }
        return ModelPickleImportFinding(
            memberPath: memberPath,
            module: module,
            symbol: symbol,
            opcode: opcode,
            severity: "info",
            reason: "Standard pickle global reference."
        )
    }

    private static func buildPickleSecurityFindings(_ imports: [ModelPickleImportFinding]) -> [String] {
        imports.filter { $0.severity == "high" }.map {
            "HIGH [\($0.opcode)] \($0.memberPath): \($0.module).\($0.symbol) — \($0.reason)"
        }
    }

    // MARK: - Little-Endian Readers

    private static func readUInt16LE(_ data: Data, at offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    private static func readUInt64LE(_ data: Data, at offset: Int) -> UInt64 {
        let lo = UInt64(readUInt32LE(data, at: offset))
        let hi = UInt64(readUInt32LE(data, at: offset + 4))
        return lo | (hi << 32)
    }
}
