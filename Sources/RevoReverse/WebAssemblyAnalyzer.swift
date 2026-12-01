import CryptoKit
import Foundation

// MARK: - WebAssembly Static Analysis Models

struct WasmSectionSummary: Codable, Equatable, Sendable {
    var id: UInt8
    var name: String
    var customName: String?
    var offset: Int
    var size: Int
}

struct WasmImportEntry: Codable, Equatable, Sendable {
    var module: String
    var name: String
    var kind: String
    var typeIndex: UInt32?
}

struct WasmExportEntry: Codable, Equatable, Sendable {
    var name: String
    var kind: String
    var index: UInt32
}

struct WasmFunctionSignature: Codable, Equatable, Sendable {
    var index: Int
    var params: [String]
    var results: [String]
    var display: String
}

struct WasmStaticReport: Codable, Equatable, Sendable {
    var path: String
    var sha256: String
    var byteCount: Int64
    var version: UInt32
    var architecture: String
    var sections: [WasmSectionSummary]
    var types: [WasmFunctionSignature]
    var imports: [WasmImportEntry]
    var exports: [WasmExportEntry]
    var definedFunctionCount: Int
    var codeBodyCount: Int
    var startFunctionIndex: UInt32?
    var memoryCount: Int
    var tableCount: Int
    var globalCount: Int
    var dataSegmentCount: Int
    var customSections: [String]
    var functionNames: [String]
    var extractedStrings: [String]
    var isWASI: Bool
    var wasiImports: [String]
    var provenance: String
    var warnings: [String]
    var missingDependencies: [String]
    var supportBoundaries: [String]
}

enum WebAssemblyAnalyzerError: LocalizedError, Equatable {
    case fileTooSmall(Int)
    case invalidMagic
    case unsupportedVersion(UInt32)
    case truncatedSection(UInt8, Int, Int)
    case malformedLEB128(Int)
    case invalidUTF8(Int)

    var errorDescription: String? {
        switch self {
        case .fileTooSmall(let count):
            return "WebAssembly module is too small (\(count) bytes; minimum 8 bytes required)."
        case .invalidMagic:
            return "Invalid WebAssembly magic bytes (expected \\0asm)."
        case .unsupportedVersion(let ver):
            return "Unsupported WebAssembly binary version \(ver) (expected 1)."
        case .truncatedSection(let id, let expected, let available):
            return "Truncated WebAssembly section id=\(id): expected \(expected) bytes, only \(available) available."
        case .malformedLEB128(let offset):
            return "Malformed unsigned LEB128 integer at offset \(offset)."
        case .invalidUTF8(let offset):
            return "Invalid UTF-8 string in WebAssembly module at offset \(offset)."
        }
    }
}

// MARK: - Pure-Swift Bounds-Checked LEB128 Reader

private struct WasmCursor {
    let bytes: [UInt8]
    var offset: Int = 0

    var remaining: Int { max(0, bytes.count - offset) }

    mutating func readByte() throws -> UInt8 {
        guard offset < bytes.count else {
            throw WebAssemblyAnalyzerError.malformedLEB128(offset)
        }
        let b = bytes[offset]
        offset += 1
        return b
    }

    mutating func readU32LEB() throws -> UInt32 {
        var result: UInt32 = 0
        var shift: UInt32 = 0
        for _ in 0..<5 {
            guard offset < bytes.count else {
                throw WebAssemblyAnalyzerError.malformedLEB128(offset)
            }
            let byte = bytes[offset]
            offset += 1
            if shift == 28 && (byte & 0xF0) != 0 {
                throw WebAssemblyAnalyzerError.malformedLEB128(offset - 1)
            }
            result |= UInt32(byte & 0x7F) << shift
            if (byte & 0x80) == 0 {
                return result
            }
            shift += 7
        }
        throw WebAssemblyAnalyzerError.malformedLEB128(offset)
    }

    mutating func readName() throws -> String {
        let len = Int(try readU32LEB())
        guard len >= 0, offset + len <= bytes.count else {
            throw WebAssemblyAnalyzerError.malformedLEB128(offset)
        }
        let slice = bytes[offset..<(offset + len)]
        offset += len
        guard let str = String(bytes: slice, encoding: .utf8) else {
            throw WebAssemblyAnalyzerError.invalidUTF8(offset - len)
        }
        return str
    }

    mutating func skip(_ count: Int) throws {
        guard count >= 0, offset + count <= bytes.count else {
            throw WebAssemblyAnalyzerError.malformedLEB128(offset)
        }
        offset += count
    }
}

// MARK: - Pure-Swift Read-Only WebAssembly Analyzer

enum WebAssemblyAnalyzer {
    static let provenanceTag = "unbin.builtin.wasm-static/1.0"

    static func isValidWasmHeader(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 8), header.count == 8 else { return false }
        return header[0] == 0x00 && header[1] == 0x61 && header[2] == 0x73 && header[3] == 0x6D
    }

    static func inspectWasm(at url: URL) throws -> WasmStaticReport {
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        return try inspectWasmData(data, path: url.path)
    }

    static func inspectWasmData(_ data: Data, path: String) throws -> WasmStaticReport {
        guard data.count >= 8 else {
            throw WebAssemblyAnalyzerError.fileTooSmall(data.count)
        }
        let bytes = [UInt8](data)
        guard bytes[0] == 0x00, bytes[1] == 0x61, bytes[2] == 0x73, bytes[3] == 0x6D else {
            throw WebAssemblyAnalyzerError.invalidMagic
        }
        let version = UInt32(bytes[4])
            | (UInt32(bytes[5]) << 8)
            | (UInt32(bytes[6]) << 16)
            | (UInt32(bytes[7]) << 24)
        guard version == 1 else {
            throw WebAssemblyAnalyzerError.unsupportedVersion(version)
        }

        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        var cursor = WasmCursor(bytes: bytes, offset: 8)

        var sections: [WasmSectionSummary] = []
        var types: [WasmFunctionSignature] = []
        var imports: [WasmImportEntry] = []
        var exports: [WasmExportEntry] = []
        var definedFunctionCount = 0
        var codeBodyCount = 0
        var startFunctionIndex: UInt32? = nil
        var memoryCount = 0
        var tableCount = 0
        var globalCount = 0
        var dataSegmentCount = 0
        var customSections: [String] = []
        var functionNames: [String] = []
        var extractedStrings: [String] = []
        var warnings: [String] = []

        while cursor.remaining > 0 {
            let sectionOffset = cursor.offset
            let sectionID = try cursor.readByte()
            let payloadSize = Int(try cursor.readU32LEB())
            guard payloadSize <= cursor.remaining else {
                throw WebAssemblyAnalyzerError.truncatedSection(sectionID, payloadSize, cursor.remaining)
            }
            let payloadStart = cursor.offset
            let payloadEnd = payloadStart + payloadSize
            let payloadBytes = Array(bytes[payloadStart..<payloadEnd])
            cursor.offset = payloadEnd

            var customName: String? = nil
            switch sectionID {
            case 0:
                let parsed = parseCustomSection(payloadBytes)
                customName = parsed.name
                if let name = parsed.name {
                    customSections.append(name)
                }
                if !parsed.functionNames.isEmpty {
                    functionNames.append(contentsOf: parsed.functionNames)
                }
            case 1:
                types = parseTypeSection(payloadBytes)
            case 2:
                imports = parseImportSection(payloadBytes)
            case 3:
                definedFunctionCount = parseCountOnly(payloadBytes)
            case 4:
                tableCount = parseCountOnly(payloadBytes)
            case 5:
                memoryCount = parseCountOnly(payloadBytes)
            case 6:
                globalCount = parseCountOnly(payloadBytes)
            case 7:
                exports = parseExportSection(payloadBytes)
            case 8:
                var sub = WasmCursor(bytes: payloadBytes)
                startFunctionIndex = try? sub.readU32LEB()
            case 10:
                codeBodyCount = parseCountOnly(payloadBytes)
            case 11:
                dataSegmentCount = parseCountOnly(payloadBytes)
                extractedStrings.append(contentsOf: extractPrintableStrings(from: payloadBytes, limit: 64))
            default:
                break
            }

            sections.append(WasmSectionSummary(
                id: sectionID,
                name: sectionDisplayName(sectionID),
                customName: customName,
                offset: sectionOffset,
                size: payloadSize
            ))
        }

        if definedFunctionCount != codeBodyCount {
            warnings.append("Function section count (\(definedFunctionCount)) differs from Code section body count (\(codeBodyCount)).")
        }

        let wasiImports = imports
            .filter { $0.module.hasPrefix("wasi_") }
            .map { "\($0.module).\($0.name)" }
        let isWASI = !wasiImports.isEmpty

        return WasmStaticReport(
            path: path,
            sha256: sha256,
            byteCount: Int64(data.count),
            version: version,
            architecture: "wasm32",
            sections: sections,
            types: types,
            imports: imports,
            exports: exports,
            definedFunctionCount: definedFunctionCount,
            codeBodyCount: codeBodyCount,
            startFunctionIndex: startFunctionIndex,
            memoryCount: memoryCount,
            tableCount: tableCount,
            globalCount: globalCount,
            dataSegmentCount: dataSegmentCount,
            customSections: customSections,
            functionNames: Array(functionNames.prefix(200)),
            extractedStrings: Array(Set(extractedStrings)).sorted().prefix(64).map { $0 },
            isWASI: isWASI,
            wasiImports: wasiImports,
            provenance: provenanceTag,
            warnings: warnings,
            missingDependencies: [
                "wabt (wasm-objdump/wasm2wat/wasm-decompile, Apache-2.0) not installed; pure-Swift section & metadata parser used."
            ],
            supportBoundaries: [
                "Read-only WebAssembly binary header, section, type, import/export, WASI, name-section, and data-string inspection only.",
                "Never executes WebAssembly modules or WASI binaries; full WAT/C decompilation requires optional WABT tooling."
            ]
        )
    }

    static func toFileFacts(_ report: WasmStaticReport) -> FileFacts {
        let importedModules = Array(Set(report.imports.map(\.module))).sorted()
        let exportedSymbols = report.exports.map { "\($0.kind):\($0.name)#\($0.index)" }
        var notes = report.warnings
        if report.isWASI {
            notes.append("WASI module detected (\(report.wasiImports.count) WASI imports).")
        }
        notes.append(contentsOf: report.supportBoundaries)
        let summary: [String: String] = [
            "provenance": report.provenance,
            "wasm_version": "\(report.version)",
            "sections": "\(report.sections.count)",
            "defined_functions": "\(report.definedFunctionCount)",
            "imports": "\(report.imports.count)",
            "exports": "\(report.exports.count)",
            "is_wasi": report.isWASI ? "true" : "false"
        ]
        return FileFacts(
            name: URL(fileURLWithPath: report.path).lastPathComponent,
            format: "WebAssembly",
            platform: "WebAssembly (\(report.architecture))",
            bundleIdentifier: nil,
            architectures: [report.architecture],
            bytes: report.byteCount,
            sha256: report.sha256,
            executableSHA256: report.sha256,
            imageUUID: nil,
            entryFileOffset: report.startFunctionIndex.map { UInt64($0) },
            encrypted: false,
            dependencies: importedModules,
            resources: report.customSections,
            symbols: exportedSymbols + report.functionNames,
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            objectiveCCategories: [],
            objectiveCProtocols: [],
            swiftTypes: [],
            loadCommands: report.sections.map { "\($0.name) (size=\($0.size))" },
            entitlements: [:],
            infoPlistSummary: summary,
            warnings: notes
        )
    }

    // MARK: - Section Parsers

    private static func sectionDisplayName(_ id: UInt8) -> String {
        switch id {
        case 0: return "Custom"
        case 1: return "Type"
        case 2: return "Import"
        case 3: return "Function"
        case 4: return "Table"
        case 5: return "Memory"
        case 6: return "Global"
        case 7: return "Export"
        case 8: return "Start"
        case 9: return "Element"
        case 10: return "Code"
        case 11: return "Data"
        case 12: return "DataCount"
        default: return "Unknown(\(id))"
        }
    }

    private static func valueTypeName(_ byte: UInt8) -> String {
        switch byte {
        case 0x7F: return "i32"
        case 0x7E: return "i64"
        case 0x7D: return "f32"
        case 0x7C: return "f64"
        case 0x7B: return "v128"
        case 0x70: return "funcref"
        case 0x6F: return "externref"
        default: return String(format: "0x%02x", byte)
        }
    }

    private static func parseCountOnly(_ payload: [UInt8]) -> Int {
        var cursor = WasmCursor(bytes: payload)
        return Int((try? cursor.readU32LEB()) ?? 0)
    }

    private static func parseTypeSection(_ payload: [UInt8]) -> [WasmFunctionSignature] {
        var cursor = WasmCursor(bytes: payload)
        guard let count = try? cursor.readU32LEB() else { return [] }
        var results: [WasmFunctionSignature] = []
        for idx in 0..<min(Int(count), 512) {
            guard let form = try? cursor.readByte(), form == 0x60 else { break }
            guard let paramCount = try? cursor.readU32LEB() else { break }
            var params: [String] = []
            for _ in 0..<min(Int(paramCount), 64) {
                if let b = try? cursor.readByte() { params.append(valueTypeName(b)) }
            }
            guard let resultCount = try? cursor.readU32LEB() else { break }
            var outs: [String] = []
            for _ in 0..<min(Int(resultCount), 64) {
                if let b = try? cursor.readByte() { outs.append(valueTypeName(b)) }
            }
            let rhs = outs.isEmpty ? "void" : outs.joined(separator: ", ")
            results.append(WasmFunctionSignature(
                index: idx,
                params: params,
                results: outs,
                display: "(\(params.joined(separator: ", "))) -> \(rhs)"
            ))
        }
        return results
    }

    private static func parseImportSection(_ payload: [UInt8]) -> [WasmImportEntry] {
        var cursor = WasmCursor(bytes: payload)
        guard let count = try? cursor.readU32LEB() else { return [] }
        var imports: [WasmImportEntry] = []
        for _ in 0..<min(Int(count), 1024) {
            guard let mod = try? cursor.readName(),
                  let field = try? cursor.readName(),
                  let kindByte = try? cursor.readByte() else { break }
            var typeIndex: UInt32? = nil
            let kind: String
            switch kindByte {
            case 0x00:
                kind = "func"
                typeIndex = try? cursor.readU32LEB()
            case 0x01:
                kind = "table"
                _ = try? cursor.readByte()
                skipLimits(&cursor)
            case 0x02:
                kind = "memory"
                skipLimits(&cursor)
            case 0x03:
                kind = "global"
                _ = try? cursor.readByte()
                _ = try? cursor.readByte()
            default:
                kind = "unknown(\(kindByte))"
            }
            imports.append(WasmImportEntry(module: mod, name: field, kind: kind, typeIndex: typeIndex))
        }
        return imports
    }

    private static func skipLimits(_ cursor: inout WasmCursor) {
        guard let flags = try? cursor.readByte() else { return }
        _ = try? cursor.readU32LEB()
        if (flags & 0x01) != 0 {
            _ = try? cursor.readU32LEB()
        }
    }

    private static func parseExportSection(_ payload: [UInt8]) -> [WasmExportEntry] {
        var cursor = WasmCursor(bytes: payload)
        guard let count = try? cursor.readU32LEB() else { return [] }
        var exports: [WasmExportEntry] = []
        for _ in 0..<min(Int(count), 1024) {
            guard let name = try? cursor.readName(),
                  let kindByte = try? cursor.readByte(),
                  let index = try? cursor.readU32LEB() else { break }
            let kind: String
            switch kindByte {
            case 0x00: kind = "func"
            case 0x01: kind = "table"
            case 0x02: kind = "memory"
            case 0x03: kind = "global"
            default: kind = "unknown(\(kindByte))"
            }
            exports.append(WasmExportEntry(name: name, kind: kind, index: index))
        }
        return exports
    }

    private static func parseCustomSection(_ payload: [UInt8]) -> (name: String?, functionNames: [String]) {
        var cursor = WasmCursor(bytes: payload)
        guard let name = try? cursor.readName() else { return (nil, []) }
        guard name == "name" else { return (name, []) }

        var funcNames: [String] = []
        while cursor.remaining > 0 {
            guard let subID = try? cursor.readByte(),
                  let subSize = try? cursor.readU32LEB(),
                  Int(subSize) <= cursor.remaining else { break }
            let subStart = cursor.offset
            let subEnd = subStart + Int(subSize)
            if subID == 1 {
                var sub = WasmCursor(bytes: Array(payload[subStart..<subEnd]))
                if let count = try? sub.readU32LEB() {
                    for _ in 0..<min(Int(count), 512) {
                        if let idx = try? sub.readU32LEB(), let fn = try? sub.readName() {
                            funcNames.append("func#\(idx):\(fn)")
                        } else {
                            break
                        }
                    }
                }
            }
            cursor.offset = subEnd
        }
        return (name, funcNames)
    }

    private static func extractPrintableStrings(from bytes: [UInt8], limit: Int) -> [String] {
        var results: [String] = []
        var current: [UInt8] = []
        for b in bytes {
            if b >= 0x20 && b <= 0x7E {
                current.append(b)
            } else {
                if current.count >= 4, let s = String(bytes: current, encoding: .ascii) {
                    results.append(s)
                    if results.count >= limit { return results }
                }
                current.removeAll(keepingCapacity: true)
            }
        }
        if current.count >= 4, results.count < limit, let s = String(bytes: current, encoding: .ascii) {
            results.append(s)
        }
        return results
    }
}

// MARK: - Built-In WebAssembly Backend Plugin

struct WebAssemblyBackendPlugin: AnalysisBackendPlugin {
    let descriptor = BackendPluginDescriptor(
        id: "unbin.builtin.wasm-static",
        displayName: "Unbin WebAssembly Static Analyzer",
        version: "1.0.0",
        license: "Project-Owned (Pure Swift + optional WABT Apache-2.0)",
        supportedFormats: [.webAssembly],
        supportedArchitectures: [.wasm32],
        capabilityProfile: TargetCapabilityProfile(
            staticAnalysis: .verified,
            decompilation: .planned,
            sourceReconstruction: .planned,
            reproducibleBuild: .planned,
            behavioralVerification: .unsupported
        ),
        externalDependencies: ["wabt (optional, Apache-2.0, not installed)"],
        readOnly: true,
        notes: "Pure-Swift read-only WebAssembly binary header, section, type, import/export, WASI, name-section, and data-string analyzer."
    )

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .webAssembly
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        let report: WasmStaticReport
        do {
            report = try WebAssemblyAnalyzer.inspectWasm(at: request.targetURL)
        } catch {
            throw BackendPluginError.analysisFailed(error.localizedDescription)
        }
        let facts = WebAssemblyAnalyzer.toFileFacts(report)
        let archs: [TargetArchitecture] = [.wasm32]
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: archs
        )
        var records: [UnifiedEvidenceRecord] = [
            UnifiedEvidenceRecord(
                id: "wasm-header-\(report.sha256.prefix(12))",
                kind: .observed,
                category: "format",
                title: "WebAssembly v\(report.version) Module",
                detail: "sections=\(report.sections.count), functions=\(report.definedFunctionCount), imports=\(report.imports.count), exports=\(report.exports.count), wasi=\(report.isWASI)",
                sourceBackendID: descriptor.id,
                sourceBackendVersion: descriptor.version,
                targetSHA256: report.sha256
            )
        ]
        for exp in report.exports.prefix(32) {
            records.append(UnifiedEvidenceRecord(
                id: "wasm-export-\(exp.kind)-\(exp.index)",
                kind: .observed,
                category: "symbol",
                title: "Exported \(exp.kind) '\(exp.name)'",
                detail: "kind=\(exp.kind), index=\(exp.index)",
                sourceBackendID: descriptor.id,
                sourceBackendVersion: descriptor.version,
                targetSHA256: report.sha256
            ))
        }
        return UnifiedAnalysisArtifact(
            schemaVersion: UnifiedAnalysisArtifact.currentSchemaVersion,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            hostPlatform: .current,
            targetName: URL(fileURLWithPath: report.path).lastPathComponent,
            targetSHA256: report.sha256,
            format: .webAssembly,
            architectures: archs,
            capabilityProfile: descriptor.capabilityProfile,
            fileFacts: facts,
            evidenceRecords: records,
            missingDependencies: report.missingDependencies,
            supportBoundaries: report.supportBoundaries,
            cacheKey: cacheKey
        )
    }
}
