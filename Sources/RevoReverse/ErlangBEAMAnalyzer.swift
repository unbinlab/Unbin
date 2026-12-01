import Foundation
import CryptoKit

// MARK: - Erlang/Elixir BEAM Bytecode Static Analyzer (Read-Only, Pure Swift)

public enum ErlangBEAMAnalyzerError: Error, LocalizedError, Equatable {
    case emptyFile
    case notBEAMFile(String)
    case truncatedHeader
    case invalidChunkBounds(String)

    public var errorDescription: String? {
        switch self {
        case .emptyFile:
            return "File is empty."
        case .notBEAMFile(let detail):
            return "Not a valid Erlang/Elixir BEAM file: \(detail)"
        case .truncatedHeader:
            return "Truncated BEAM IFF header."
        case .invalidChunkBounds(let detail):
            return "Invalid or out-of-bounds BEAM chunk: \(detail)"
        }
    }
}

public struct BEAMChunkSummary: Codable, Equatable, Sendable {
    public let tag: String
    public let offset: Int
    public let size: Int
}

public struct BEAMCodeHeader: Codable, Equatable, Sendable {
    public let subSize: UInt32
    public let instructionSet: UInt32
    public let opcodeMax: UInt32
    public let labelCount: UInt32
    public let functionCount: UInt32
    public let codeByteLength: Int
}

public struct BEAMExportEntry: Codable, Equatable, Sendable {
    public let function: String
    public let arity: UInt32
    public let label: UInt32
    public let signature: String
}

public struct BEAMImportEntry: Codable, Equatable, Sendable {
    public let module: String
    public let function: String
    public let arity: UInt32
    public let signature: String
}

public struct ErlangBEAMReport: Codable, Equatable, Sendable {
    public let filePath: String
    public let fileSize: Int
    public let sha256: String
    public let declaredPayloadSize: UInt32
    public let moduleName: String?
    public let isElixirModule: Bool
    public let atomTableChunk: String?
    public let totalAtoms: Int
    public let atoms: [String]
    public let codeHeader: BEAMCodeHeader?
    public let totalExports: Int
    public let exports: [BEAMExportEntry]
    public let totalImports: Int
    public let imports: [BEAMImportEntry]
    public let stringTableSize: Int
    public let strings: [String]
    public let literalsUncompressedSize: UInt32?
    public let hasDebugInfo: Bool
    public let hasAbstractCode: Bool
    public let hasLineTable: Bool
    public let hasAttributes: Bool
    public let hasCompileInfo: Bool
    public let compileInfoHints: [String]
    public let chunks: [BEAMChunkSummary]
    public let warnings: [String]
    public let source: String
}

public enum ErlangBEAMAnalyzer {
    public static let sourceIdentifier = "unbin.builtin.erlang-beam-static/1.0"
    public static let maxAllowedItems = 512

    public static func inspect(fileURL: URL, maxItems: Int = 128) throws -> ErlangBEAMReport {
        let data = try Data(contentsOf: fileURL)
        return try inspect(data: data, filePath: fileURL.path, maxItems: maxItems)
    }

    public static func inspect(data: Data, filePath: String, maxItems: Int = 128) throws -> ErlangBEAMReport {
        guard !data.isEmpty else { throw ErlangBEAMAnalyzerError.emptyFile }
        guard data.count >= 12 else { throw ErlangBEAMAnalyzerError.truncatedHeader }

        let bytes = [UInt8](data)
        let formTag = String(bytes: bytes[0..<4], encoding: .ascii) ?? ""
        guard formTag == "FOR1" else {
            throw ErlangBEAMAnalyzerError.notBEAMFile("expected 'FOR1' magic, found '\(formTag)'")
        }
        let declaredSize = readBE32(bytes, at: 4)
        let beamTag = String(bytes: bytes[8..<12], encoding: .ascii) ?? ""
        guard beamTag == "BEAM" else {
            throw ErlangBEAMAnalyzerError.notBEAMFile("expected 'BEAM' form type, found '\(beamTag)'")
        }

        let sha = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let limit = max(1, min(maxItems, maxAllowedItems))
        let endBound = min(bytes.count, 8 + Int(declaredSize))
        var warnings: [String] = []
        if 8 + Int(declaredSize) > bytes.count {
            throw ErlangBEAMAnalyzerError.invalidChunkBounds(
                "declared FOR1 payload size (\(declaredSize)) exceeds file size (\(bytes.count))"
            )
        }
        if endBound < bytes.count {
            warnings.append("Trailing \(bytes.count - endBound) bytes after FOR1 payload.")
        }

        var chunks: [BEAMChunkSummary] = []
        var chunkPayloads: [String: ArraySlice<UInt8>] = [:]
        var cursor = 12
        while cursor + 8 <= endBound {
            let tag = String(bytes: bytes[cursor..<(cursor + 4)], encoding: .ascii) ?? "????"
            let size = Int(readBE32(bytes, at: cursor + 4))
            let payloadStart = cursor + 8
            let payloadEnd = payloadStart + size
            guard payloadEnd <= endBound else {
                throw ErlangBEAMAnalyzerError.invalidChunkBounds(
                    "chunk '\(tag)' at offset \(cursor) declares size \(size) past payload end \(endBound)"
                )
            }
            chunks.append(BEAMChunkSummary(tag: tag, offset: cursor, size: size))
            chunkPayloads[tag] = bytes[payloadStart..<payloadEnd]
            let paddedSize = (size + 3) & ~3
            cursor = payloadStart + paddedSize
        }

        var atomChunkName: String?
        var atoms: [String] = []
        if let atu8 = chunkPayloads["AtU8"] {
            atomChunkName = "AtU8"
            atoms = parseAtomChunk(Array(atu8), isUTF8: true, warnings: &warnings)
        } else if let atom = chunkPayloads["Atom"] {
            atomChunkName = "Atom"
            atoms = parseAtomChunk(Array(atom), isUTF8: false, warnings: &warnings)
        } else {
            warnings.append("No AtU8 or Atom chunk found.")
        }

        let moduleName = atoms.first
        let isElixir = moduleName?.hasPrefix("Elixir.") ?? false

        let codeHeader = chunkPayloads["Code"].flatMap { parseCodeChunk(Array($0), warnings: &warnings) }
        let allExports = chunkPayloads["ExpT"].map {
            parseExportsChunk(Array($0), atoms: atoms, moduleName: moduleName, warnings: &warnings)
        } ?? []
        let allImports = chunkPayloads["ImpT"].map {
            parseImportsChunk(Array($0), atoms: atoms, warnings: &warnings)
        } ?? []

        let strBytes = chunkPayloads["StrT"].map(Array.init) ?? []
        let strings = extractPrintableStrings(from: strBytes, limit: limit)

        var literalsUncompressed: UInt32?
        if let litSlice = chunkPayloads["LitT"], litSlice.count >= 4 {
            let litBytes = Array(litSlice)
            literalsUncompressed = readBE32(litBytes, at: 0)
        }

        var compileHints: [String] = []
        if let cinf = chunkPayloads["CInf"] {
            compileHints = extractPrintableStrings(from: Array(cinf), minLength: 4, limit: min(limit, 32))
        } else if let attr = chunkPayloads["Attr"] {
            compileHints = extractPrintableStrings(from: Array(attr), minLength: 4, limit: min(limit, 32))
        }

        return ErlangBEAMReport(
            filePath: filePath,
            fileSize: data.count,
            sha256: sha,
            declaredPayloadSize: declaredSize,
            moduleName: moduleName,
            isElixirModule: isElixir,
            atomTableChunk: atomChunkName,
            totalAtoms: atoms.count,
            atoms: Array(atoms.prefix(limit)),
            codeHeader: codeHeader,
            totalExports: allExports.count,
            exports: Array(allExports.prefix(limit)),
            totalImports: allImports.count,
            imports: Array(allImports.prefix(limit)),
            stringTableSize: strBytes.count,
            strings: strings,
            literalsUncompressedSize: literalsUncompressed,
            hasDebugInfo: chunkPayloads["Dbgi"] != nil,
            hasAbstractCode: chunkPayloads["Abst"] != nil,
            hasLineTable: chunkPayloads["Line"] != nil,
            hasAttributes: chunkPayloads["Attr"] != nil,
            hasCompileInfo: chunkPayloads["CInf"] != nil,
            compileInfoHints: compileHints,
            chunks: chunks,
            warnings: warnings,
            source: sourceIdentifier
        )
    }

    // MARK: - Chunk Parsers

    private static func parseAtomChunk(_ bytes: [UInt8], isUTF8: Bool, warnings: inout [String]) -> [String] {
        guard bytes.count >= 4 else {
            warnings.append("Atom chunk truncated before count.")
            return []
        }
        let rawCount = Int32(bitPattern: readBE32(bytes, at: 0))
        let count = Int(abs(Int64(rawCount)))
        let isExtended = rawCount < 0
        var result: [String] = []
        result.reserveCapacity(min(count, 1024))
        var cursor = 4

        for _ in 0..<count {
            guard cursor < bytes.count else {
                warnings.append("Atom table truncated at index \(result.count)/\(count).")
                break
            }
            let len: Int
            if isExtended {
                let first = Int(bytes[cursor])
                cursor += 1
                if (first & 0x08) == 0 {
                    len = first >> 4
                } else if (first & 0x10) == 0 {
                    guard cursor < bytes.count else { break }
                    let second = Int(bytes[cursor])
                    cursor += 1
                    len = ((first & 0xE0) << 3) | second
                } else {
                    warnings.append("Unsupported extended atom length tag in AtU8 chunk.")
                    break
                }
            } else {
                len = Int(bytes[cursor])
                cursor += 1
            }
            guard cursor + len <= bytes.count else {
                warnings.append("Atom entry length \(len) exceeds chunk bounds.")
                break
            }
            let slice = bytes[cursor..<(cursor + len)]
            cursor += len
            let atomStr = isUTF8
                ? (String(bytes: slice, encoding: .utf8) ?? String(bytes: slice, encoding: .isoLatin1) ?? "")
                : (String(bytes: slice, encoding: .isoLatin1) ?? "")
            result.append(atomStr)
        }
        return result
    }

    private static func parseCodeChunk(_ bytes: [UInt8], warnings: inout [String]) -> BEAMCodeHeader? {
        guard bytes.count >= 20 else {
            warnings.append("Code chunk shorter than 20-byte header.")
            return nil
        }
        let subSize = readBE32(bytes, at: 0)
        let instructionSet = readBE32(bytes, at: 4)
        let opcodeMax = readBE32(bytes, at: 8)
        let labelCount = readBE32(bytes, at: 12)
        let functionCount = readBE32(bytes, at: 16)
        let headerBytes = min(bytes.count, 4 + Int(subSize))
        return BEAMCodeHeader(
            subSize: subSize,
            instructionSet: instructionSet,
            opcodeMax: opcodeMax,
            labelCount: labelCount,
            functionCount: functionCount,
            codeByteLength: max(0, bytes.count - headerBytes)
        )
    }

    private static func parseExportsChunk(
        _ bytes: [UInt8],
        atoms: [String],
        moduleName: String?,
        warnings: inout [String]
    ) -> [BEAMExportEntry] {
        guard bytes.count >= 4 else { return [] }
        let count = Int(readBE32(bytes, at: 0))
        var entries: [BEAMExportEntry] = []
        var cursor = 4
        for _ in 0..<count {
            guard cursor + 12 <= bytes.count else {
                warnings.append("ExpT chunk truncated at entry \(entries.count)/\(count).")
                break
            }
            let atomIdx = Int(readBE32(bytes, at: cursor))
            let arity = readBE32(bytes, at: cursor + 4)
            let label = readBE32(bytes, at: cursor + 8)
            cursor += 12
            let fnName = (atomIdx >= 1 && atomIdx <= atoms.count) ? atoms[atomIdx - 1] : "atom#\(atomIdx)"
            let prefix = moduleName.map { "\($0):" } ?? ""
            entries.append(BEAMExportEntry(
                function: fnName,
                arity: arity,
                label: label,
                signature: "\(prefix)\(fnName)/\(arity)"
            ))
        }
        return entries
    }

    private static func parseImportsChunk(
        _ bytes: [UInt8],
        atoms: [String],
        warnings: inout [String]
    ) -> [BEAMImportEntry] {
        guard bytes.count >= 4 else { return [] }
        let count = Int(readBE32(bytes, at: 0))
        var entries: [BEAMImportEntry] = []
        var cursor = 4
        for _ in 0..<count {
            guard cursor + 12 <= bytes.count else {
                warnings.append("ImpT chunk truncated at entry \(entries.count)/\(count).")
                break
            }
            let modIdx = Int(readBE32(bytes, at: cursor))
            let fnIdx = Int(readBE32(bytes, at: cursor + 4))
            let arity = readBE32(bytes, at: cursor + 8)
            cursor += 12
            let modName = (modIdx >= 1 && modIdx <= atoms.count) ? atoms[modIdx - 1] : "atom#\(modIdx)"
            let fnName = (fnIdx >= 1 && fnIdx <= atoms.count) ? atoms[fnIdx - 1] : "atom#\(fnIdx)"
            entries.append(BEAMImportEntry(
                module: modName,
                function: fnName,
                arity: arity,
                signature: "\(modName):\(fnName)/\(arity)"
            ))
        }
        return entries
    }

    private static func extractPrintableStrings(
        from bytes: [UInt8],
        minLength: Int = 3,
        limit: Int
    ) -> [String] {
        var results: [String] = []
        var current: [UInt8] = []
        var seen = Set<String>()
        for b in bytes {
            if b >= 0x20 && b <= 0x7E {
                current.append(b)
            } else {
                if current.count >= minLength, let s = String(bytes: current, encoding: .ascii), !seen.contains(s) {
                    seen.insert(s)
                    results.append(s)
                    if results.count >= limit { return results }
                }
                current.removeAll(keepingCapacity: true)
            }
        }
        if current.count >= minLength, let s = String(bytes: current, encoding: .ascii), !seen.contains(s) {
            results.append(s)
        }
        return results
    }

    private static func readBE32(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }
}
