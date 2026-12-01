import Foundation
import CryptoKit

// MARK: - Python Bytecode (.pyc) & PyInstaller Read-Only Static Analyzer (Task 255 / 223b)

enum PythonBytecodeError: LocalizedError, Equatable {
    case unreadableFile(String)
    case truncatedHeader
    case invalidMagic(String)
    case malformedMarshal(String)
    case budgetExceeded(String)

    var errorDescription: String? {
        switch self {
        case .unreadableFile(let msg): return "无法读取 Python 字节码文件：\(msg)"
        case .truncatedHeader: return "Python .pyc 文件头被截断（不足 16 字节）。"
        case .invalidMagic(let msg): return "无效的 Python .pyc 魔数：\(msg)"
        case .malformedMarshal(let msg): return "Python marshal 数据损坏或越界：\(msg)"
        case .budgetExceeded(let msg): return "Python marshal 解析超出安全预算：\(msg)"
        }
    }
}

struct PythonCodeObjectSummary: Codable, Equatable, Sendable {
    var name: String
    var qualname: String
    var filename: String
    var firstLineNo: Int
    var argCount: Int
    var bytecodeLength: Int
    var names: [String]
    var stringConstants: [String]
}

struct PyInstallerTOCEntry: Codable, Equatable, Sendable {
    var name: String
    var typeCode: String
    var compressed: Bool
    var dataOffset: Int
    var compressedLength: Int
    var uncompressedLength: Int
}

struct PyInstallerArchiveSummary: Codable, Equatable, Sendable {
    var cookieOffset: Int
    var packageLength: Int
    var pythonVersion: Int
    var pylibName: String
    var entryCount: Int
    var entries: [PyInstallerTOCEntry]
}

struct PythonBytecodeReport: Codable, Equatable, Sendable {
    var fileName: String
    var sha256: String
    var fileSize: Int64
    var magicNumber: UInt16
    var pythonVersionHint: String
    var isHashBased: Bool
    var hashChecked: Bool
    var sourceTimestamp: UInt32?
    var sourceSize: UInt32?
    var sourceSipHashHex: String?
    var moduleFilename: String
    var codeObjectCount: Int
    var codeObjects: [PythonCodeObjectSummary]
    var importedOrReferencedNames: [String]
    var stringConstants: [String]
    var pyInstallerSummary: PyInstallerArchiveSummary?
    var sourceBackend: String
    var missingDependencies: [String]
    var warnings: [String]
    var unsupportedNotes: [String]
}

enum PythonBytecodeAnalyzer {
    static let maxMarshalDepth = 32
    static let maxMarshalNodes = 20_000
    static let maxCollectedCodeObjects = 256
    static let maxCollectedStrings = 512
    static let pyInstallerMagic: [UInt8] = [0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E]

    static func isValidPycHeader(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 16), header.count == 16 else { return false }
        let bytes = [UInt8](header)
        guard bytes[2] == 0x0D && bytes[3] == 0x0A else { return false }
        let magic = UInt16(bytes[0]) | (UInt16(bytes[1]) << 8)
        return magic >= 3300 && magic <= 4000
    }

    static func inspectPyc(at url: URL) throws -> PythonBytecodeReport {
        let data: Data
        do {
            data = try Data(contentsOf: url, options: [.mappedIfSafe])
        } catch {
            throw PythonBytecodeError.unreadableFile(error.localizedDescription)
        }
        guard data.count >= 16 else {
            throw PythonBytecodeError.truncatedHeader
        }
        let bytes = [UInt8](data)
        guard bytes[2] == 0x0D && bytes[3] == 0x0A else {
            throw PythonBytecodeError.invalidMagic("缺少 \\r\\n 魔数后缀")
        }
        let magic = UInt16(bytes[0]) | (UInt16(bytes[1]) << 8)
        guard magic >= 3300 && magic <= 4000 else {
            throw PythonBytecodeError.invalidMagic("不支持的 CPython 魔数 \(magic)")
        }

        let versionHint = mapPythonVersion(magic: magic)
        let isPython311Plus = magic >= 3450
        let bitfield = readUInt32LE(bytes, at: 4)
        let isHashBased = (bitfield & 0x1) != 0
        let hashChecked = (bitfield & 0x2) != 0

        var sourceTimestamp: UInt32? = nil
        var sourceSize: UInt32? = nil
        var sourceSipHashHex: String? = nil
        if isHashBased {
            sourceSipHashHex = bytes[8..<16].map { String(format: "%02x", $0) }.joined()
        } else {
            sourceTimestamp = readUInt32LE(bytes, at: 8)
            sourceSize = readUInt32LE(bytes, at: 12)
        }

        var reader = BoundedMarshalReader(bytes: bytes, offset: 16, isPython311Plus: isPython311Plus)
        let rootValue = try reader.readObject(depth: 0)

        var codeObjects: [PythonCodeObjectSummary] = []
        var allNames: Set<String> = []
        var allStrings: Set<String> = []
        collectCodeObjects(from: rootValue, codeObjects: &codeObjects, names: &allNames, strings: &allStrings)

        let moduleFilename = codeObjects.first?.filename ?? url.lastPathComponent
        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()

        var warnings = reader.warnings
        if codeObjects.isEmpty {
            warnings.append("marshal 根对象未包含 TYPE_CODE 代码对象。")
        }

        return PythonBytecodeReport(
            fileName: url.lastPathComponent,
            sha256: sha256,
            fileSize: Int64(data.count),
            magicNumber: magic,
            pythonVersionHint: versionHint,
            isHashBased: isHashBased,
            hashChecked: hashChecked,
            sourceTimestamp: sourceTimestamp,
            sourceSize: sourceSize,
            sourceSipHashHex: sourceSipHashHex,
            moduleFilename: moduleFilename,
            codeObjectCount: codeObjects.count,
            codeObjects: Array(codeObjects.prefix(maxCollectedCodeObjects)),
            importedOrReferencedNames: Array(allNames).sorted().prefix(maxCollectedStrings).map { $0 },
            stringConstants: Array(allStrings).sorted().prefix(maxCollectedStrings).map { $0 },
            pyInstallerSummary: scanPyInstallerTrailer(bytes: bytes),
            sourceBackend: "unbin.builtin.python-pyc-static/1.0",
            missingDependencies: ["pycdc (GPL-3.0, optional external only)", "uncompyle6 (GPL-3.0, optional external only)"],
            warnings: warnings,
            unsupportedNotes: [
                "Pure-Swift read-only PEP 552 & bounded marshal metadata parser; never executes target .pyc or invokes host marshal.loads.",
                "Full Python source decompilation is unsupported without user-installed external tools."
            ]
        )
    }

    static func scanPyInstallerTrailer(at url: URL) throws -> PyInstallerArchiveSummary? {
        let data: Data
        do {
            data = try Data(contentsOf: url, options: [.mappedIfSafe])
        } catch {
            throw PythonBytecodeError.unreadableFile(error.localizedDescription)
        }
        return scanPyInstallerTrailer(bytes: [UInt8](data))
    }

    static func scanPyInstallerTrailer(bytes: [UInt8]) -> PyInstallerArchiveSummary? {
        guard bytes.count >= 24 else { return nil }
        let searchStart = max(0, bytes.count - 4096)
        guard let cookieOffset = findLastSequence(pyInstallerMagic, in: bytes, from: searchStart) else {
            return nil
        }
        // PyInstaller CArchive cookie: magic(8) + pkgLen(4 BE) + toc(4 BE) + tocLen(4 BE) + pyver(4 BE) [+ pylibName(64)]
        guard cookieOffset + 24 <= bytes.count else { return nil }
        let pkgLen = Int(readUInt32BE(bytes, at: cookieOffset + 8))
        let tocOffset = Int(readUInt32BE(bytes, at: cookieOffset + 12))
        let tocLen = Int(readUInt32BE(bytes, at: cookieOffset + 16))
        let pyver = Int(readUInt32BE(bytes, at: cookieOffset + 20))

        var pylibName = ""
        if cookieOffset + 88 <= bytes.count {
            let nameSlice = bytes[(cookieOffset + 24)..<(cookieOffset + 88)]
            let trimmed = nameSlice.prefix { $0 != 0 }
            pylibName = String(decoding: trimmed, as: UTF8.self)
        }

        let cookieSize = (cookieOffset + 88 <= bytes.count) ? 88 : 24
        let archiveEnd = cookieOffset + cookieSize
        let archiveStart = archiveEnd - pkgLen
        var entries: [PyInstallerTOCEntry] = []

        if archiveStart >= 0, tocOffset >= 0, tocLen > 0, archiveStart + tocOffset + tocLen <= bytes.count {
            var pos = archiveStart + tocOffset
            let endPos = pos + tocLen
            while pos + 18 <= endPos && entries.count < 512 {
                let entrySize = Int(readUInt32BE(bytes, at: pos))
                guard entrySize >= 18, pos + entrySize <= endPos else { break }
                let dpos = Int(readUInt32BE(bytes, at: pos + 4))
                let dlen = Int(readUInt32BE(bytes, at: pos + 8))
                let ulen = Int(readUInt32BE(bytes, at: pos + 12))
                let cflag = bytes[pos + 16] != 0
                let typeByte = bytes[pos + 17]
                let typeCode = String(UnicodeScalar(typeByte))
                let nameBytes = bytes[(pos + 18)..<(pos + entrySize)].prefix { $0 != 0 }
                let name = String(decoding: nameBytes, as: UTF8.self)
                entries.append(PyInstallerTOCEntry(
                    name: name,
                    typeCode: typeCode,
                    compressed: cflag,
                    dataOffset: dpos,
                    compressedLength: dlen,
                    uncompressedLength: ulen
                ))
                pos += entrySize
            }
        }

        return PyInstallerArchiveSummary(
            cookieOffset: cookieOffset,
            packageLength: pkgLen,
            pythonVersion: pyver,
            pylibName: pylibName,
            entryCount: entries.count,
            entries: entries
        )
    }

    static func toFileFacts(_ report: PythonBytecodeReport) -> FileFacts {
        let symbols = report.codeObjects.map { "\($0.qualname) (\($0.filename):\($0.firstLineNo))" }
        return FileFacts(
            name: report.fileName,
            format: "Python Bytecode (.pyc)",
            platform: report.pythonVersionHint,
            bundleIdentifier: nil,
            architectures: ["python_vm"],
            bytes: report.fileSize,
            sha256: report.sha256,
            executableSHA256: report.sha256,
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: Array(report.importedOrReferencedNames.prefix(64)),
            resources: report.pyInstallerSummary?.entries.map(\.name) ?? [],
            symbols: symbols,
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: report.warnings + report.unsupportedNotes
        )
    }

    // MARK: - Helpers

    private static func mapPythonVersion(magic: UInt16) -> String {
        switch magic {
        case 3390...3394: return "CPython 3.7"
        case 3400...3413: return "CPython 3.8"
        case 3420...3425: return "CPython 3.9"
        case 3430...3439: return "CPython 3.10"
        case 3450...3495: return "CPython 3.11"
        case 3500...3531: return "CPython 3.12"
        case 3550...3571: return "CPython 3.13"
        case 3600...3649: return "CPython 3.14"
        case 3650...3799: return "CPython 3.15"
        default: return "CPython (magic \(magic))"
        }
    }

    private static func collectCodeObjects(
        from value: MarshalValue,
        codeObjects: inout [PythonCodeObjectSummary],
        names: inout Set<String>,
        strings: inout Set<String>
    ) {
        switch value {
        case .code(let code):
            if codeObjects.count < maxCollectedCodeObjects {
                codeObjects.append(code.summary)
            }
            for name in code.summary.names where !name.isEmpty { names.insert(name) }
            for str in code.summary.stringConstants where !str.isEmpty { strings.insert(str) }
            for nested in code.nestedConsts {
                collectCodeObjects(from: nested, codeObjects: &codeObjects, names: &names, strings: &strings)
            }
        case .sequence(let items):
            for item in items {
                collectCodeObjects(from: item, codeObjects: &codeObjects, names: &names, strings: &strings)
            }
        default:
            break
        }
    }

    private static func findLastSequence(_ needle: [UInt8], in haystack: [UInt8], from start: Int) -> Int? {
        guard !needle.isEmpty, haystack.count >= needle.count else { return nil }
        let lastPossible = haystack.count - needle.count
        guard lastPossible >= start else { return nil }
        var idx = lastPossible
        while idx >= start {
            var matched = true
            for j in 0..<needle.count {
                if haystack[idx + j] != needle[j] {
                    matched = false
                    break
                }
            }
            if matched { return idx }
            if idx == start { break }
            idx -= 1
        }
        return nil
    }

    private static func readUInt32LE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    private static func readUInt32BE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }
}

// MARK: - Bounded Pure-Swift Marshal Reader

private indirect enum MarshalValue {
    case null
    case primitive
    case bytes(Int)
    case string(String)
    case sequence([MarshalValue])
    case code(MarshalCodeObject)

    var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    var byteLength: Int {
        if case .bytes(let n) = self { return n }
        return 0
    }

    var sequenceItems: [MarshalValue] {
        if case .sequence(let items) = self { return items }
        return []
    }
}

private struct MarshalCodeObject {
    var summary: PythonCodeObjectSummary
    var nestedConsts: [MarshalValue]
}

private struct BoundedMarshalReader {
    let bytes: [UInt8]
    var offset: Int
    let isPython311Plus: Bool
    var nodeCount: Int = 0
    var refs: [MarshalValue] = []
    var warnings: [String] = []

    mutating func readObject(depth: Int) throws -> MarshalValue {
        guard depth <= PythonBytecodeAnalyzer.maxMarshalDepth else {
            throw PythonBytecodeError.budgetExceeded("marshal 嵌套深度超过上限 \(PythonBytecodeAnalyzer.maxMarshalDepth)")
        }
        nodeCount += 1
        guard nodeCount <= PythonBytecodeAnalyzer.maxMarshalNodes else {
            throw PythonBytecodeError.budgetExceeded("marshal 对象节点数超过上限 \(PythonBytecodeAnalyzer.maxMarshalNodes)")
        }

        let rawTag = try readByte()
        let flagRef = (rawTag & 0x80) != 0
        let tag = rawTag & 0x7F

        var refSlot: Int? = nil
        if flagRef {
            refSlot = refs.count
            refs.append(.null)
        }

        let value = try decodeTag(tag, depth: depth)
        if let slot = refSlot {
            refs[slot] = value
        }
        return value
    }

    private mutating func decodeTag(_ tag: UInt8, depth: Int) throws -> MarshalValue {
        switch Character(UnicodeScalar(tag)) {
        case "0": return .null
        case "N", "F", "T", "S", ".": return .primitive
        case "i":
            _ = try readUInt32()
            return .primitive
        case "I", "g":
            try skip(8)
            return .primitive
        case "f":
            let len = Int(try readByte())
            try skip(len)
            return .primitive
        case "l":
            let rawDigits = Int32(bitPattern: try readUInt32())
            let digitCount = abs(Int(rawDigits))
            guard digitCount <= 1024 else {
                throw PythonBytecodeError.budgetExceeded("TYPE_LONG 位数异常: \(digitCount)")
            }
            try skip(digitCount * 2)
            return .primitive
        case "s":
            let len = Int(try readUInt32())
            try skip(len)
            return .bytes(len)
        case "t", "u", "a", "A":
            let len = Int(try readUInt32())
            return .string(try readString(length: len))
        case "z", "Z":
            let len = Int(try readByte())
            return .string(try readString(length: len))
        case "(":
            let count = Int(try readUInt32())
            return .sequence(try readSequence(count: count, depth: depth))
        case ")":
            let count = Int(try readByte())
            return .sequence(try readSequence(count: count, depth: depth))
        case "[", "<", ">":
            let count = Int(try readUInt32())
            return .sequence(try readSequence(count: count, depth: depth))
        case "{":
            var items: [MarshalValue] = []
            while true {
                let key = try readObject(depth: depth + 1)
                if case .null = key { break }
                let val = try readObject(depth: depth + 1)
                items.append(key)
                items.append(val)
            }
            return .sequence(items)
        case "r":
            let idx = Int(try readUInt32())
            guard idx >= 0 && idx < refs.count else {
                throw PythonBytecodeError.malformedMarshal("TYPE_REF 索引越界: \(idx)")
            }
            return refs[idx]
        case "c":
            return .code(try readCodeObject(depth: depth))
        default:
            throw PythonBytecodeError.malformedMarshal("不支持的 marshal 类型标签 0x\(String(format: "%02x", tag))")
        }
    }

    private mutating func readCodeObject(depth: Int) throws -> MarshalCodeObject {
        let argCount = Int(try readUInt32())
        _ = try readUInt32() // posonlyargcount
        _ = try readUInt32() // kwonlyargcount
        if !isPython311Plus {
            _ = try readUInt32() // nlocals (3.8-3.10)
        }
        _ = try readUInt32() // stacksize
        _ = try readUInt32() // flags

        let codeObj = try readObject(depth: depth + 1)
        let constsObj = try readObject(depth: depth + 1)
        let namesObj = try readObject(depth: depth + 1)

        if isPython311Plus {
            _ = try readObject(depth: depth + 1) // localsplusnames
            _ = try readObject(depth: depth + 1) // localspluskinds
        } else {
            _ = try readObject(depth: depth + 1) // varnames
            _ = try readObject(depth: depth + 1) // freevars
            _ = try readObject(depth: depth + 1) // cellvars
        }

        let filenameObj = try readObject(depth: depth + 1)
        let nameObj = try readObject(depth: depth + 1)
        let qualnameObj = isPython311Plus ? try readObject(depth: depth + 1) : nameObj
        let firstLineNo = Int(try readUInt32())
        _ = try readObject(depth: depth + 1) // linetable / lnotab
        if isPython311Plus {
            _ = try readObject(depth: depth + 1) // exceptiontable
        }

        let names = namesObj.sequenceItems.compactMap(\.stringValue)
        let constItems = constsObj.sequenceItems
        let stringConsts = constItems.compactMap(\.stringValue).filter { !$0.isEmpty }
        let summary = PythonCodeObjectSummary(
            name: nameObj.stringValue ?? "<unknown>",
            qualname: qualnameObj.stringValue ?? nameObj.stringValue ?? "<unknown>",
            filename: filenameObj.stringValue ?? "<unknown>",
            firstLineNo: firstLineNo,
            argCount: argCount,
            bytecodeLength: codeObj.byteLength,
            names: names,
            stringConstants: stringConsts
        )
        return MarshalCodeObject(summary: summary, nestedConsts: constItems)
    }

    private mutating func readSequence(count: Int, depth: Int) throws -> [MarshalValue] {
        guard count >= 0 && count <= PythonBytecodeAnalyzer.maxMarshalNodes else {
            throw PythonBytecodeError.budgetExceeded("marshal 容器长度异常: \(count)")
        }
        var items: [MarshalValue] = []
        items.reserveCapacity(min(count, 256))
        for _ in 0..<count {
            items.append(try readObject(depth: depth + 1))
        }
        return items
    }

    private mutating func readByte() throws -> UInt8 {
        guard offset < bytes.count else {
            throw PythonBytecodeError.malformedMarshal("意外到达流末尾（offset \(offset)）")
        }
        let b = bytes[offset]
        offset += 1
        return b
    }

    private mutating func readUInt32() throws -> UInt32 {
        guard offset + 4 <= bytes.count else {
            throw PythonBytecodeError.malformedMarshal("读取 uint32 越界（offset \(offset)）")
        }
        let v = UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
        offset += 4
        return v
    }

    private mutating func skip(_ count: Int) throws {
        guard count >= 0 && offset + count <= bytes.count else {
            throw PythonBytecodeError.malformedMarshal("跳过字节越界（offset \(offset), count \(count)）")
        }
        offset += count
    }

    private mutating func readString(length: Int) throws -> String {
        guard length >= 0 && offset + length <= bytes.count else {
            throw PythonBytecodeError.malformedMarshal("字符串长度越界（offset \(offset), len \(length)）")
        }
        let slice = bytes[offset..<(offset + length)]
        offset += length
        return String(decoding: slice, as: UTF8.self)
    }
}

// MARK: - Builtin Read-Only Backend Plugin

struct PythonBytecodeBackendPlugin: AnalysisBackendPlugin {
    var descriptor: BackendPluginDescriptor {
        BackendPluginDescriptor(
            id: "unbin.builtin.python-pyc-static",
            displayName: "Unbin Python Bytecode (.pyc) & PyInstaller Static Analyzer",
            version: "1.0.0",
            license: "Project-Owned (Pure Swift)",
            supportedFormats: [.pythonBytecode],
            supportedArchitectures: [.pythonVM],
            capabilityProfile: TargetCapabilityProfile(
                staticAnalysis: .verified,
                decompilation: .unsupported,
                sourceReconstruction: .planned,
                reproducibleBuild: .unsupported,
                behavioralVerification: .unsupported
            ),
            externalDependencies: [],
            readOnly: true,
            notes: "Pure-Swift read-only PEP 552 .pyc header, bounded marshal metadata reader, and PyInstaller MEI TOC scanner."
        )
    }

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .pythonBytecode
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        let report = try PythonBytecodeAnalyzer.inspectPyc(at: request.targetURL)
        let facts = PythonBytecodeAnalyzer.toFileFacts(report)
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: [.pythonVM]
        )
        let evidence: [UnifiedEvidenceRecord] = [
            UnifiedEvidenceRecord(
                id: "pyc-header",
                kind: .observed,
                category: "format",
                title: "Python Bytecode PEP 552 Header",
                detail: "magic=\(report.magicNumber), version=\(report.pythonVersionHint), code_objects=\(report.codeObjectCount)",
                sourceBackendID: descriptor.id,
                sourceBackendVersion: descriptor.version,
                targetSHA256: report.sha256
            ),
            UnifiedEvidenceRecord(
                id: "pyc-boundary",
                kind: .observed,
                category: "boundary",
                title: "Read-Only Non-Executing Boundary",
                detail: report.unsupportedNotes.joined(separator: " "),
                sourceBackendID: descriptor.id,
                sourceBackendVersion: descriptor.version,
                targetSHA256: report.sha256
            )
        ]
        return UnifiedAnalysisArtifact(
            schemaVersion: UnifiedAnalysisArtifact.currentSchemaVersion,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            hostPlatform: .current,
            targetName: report.fileName,
            targetSHA256: report.sha256,
            format: .pythonBytecode,
            architectures: [.pythonVM],
            capabilityProfile: descriptor.capabilityProfile,
            fileFacts: facts,
            evidenceRecords: evidence,
            missingDependencies: report.missingDependencies,
            supportBoundaries: report.unsupportedNotes,
            cacheKey: cacheKey
        )
    }
}
