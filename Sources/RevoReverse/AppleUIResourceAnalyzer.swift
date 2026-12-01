import CryptoKit
import Foundation

public enum AppleUIResourceArtifactKind: String, Codable, Sendable {
    case nibArchive = "nib_archive"
    case assetCatalog = "asset_catalog"
}

public enum AppleUIResourceAnalyzerError: Error, LocalizedError, Equatable, Sendable {
    case fileUnreadable(String)
    case emptyFile
    case unsupportedFormat(String)
    case invalidNIBArchive(String)
    case invalidBOMStore(String)

    public var errorDescription: String? {
        switch self {
        case .fileUnreadable(let detail):
            return "Unable to read Apple UI resource artifact: \(detail)"
        case .emptyFile:
            return "Apple UI resource artifact is empty."
        case .unsupportedFormat(let detail):
            return "Unsupported Apple UI resource format: \(detail)"
        case .invalidNIBArchive(let detail):
            return "Invalid or truncated NIBArchive (.nib): \(detail)"
        case .invalidBOMStore(let detail):
            return "Invalid or truncated BOMStore (Assets.car): \(detail)"
        }
    }
}

public struct NIBArchiveObjectSummary: Codable, Equatable, Sendable {
    public let index: Int
    public let className: String
    public let propertyCount: Int
    public let stringProperties: [String: String]
}

public struct NIBArchiveReport: Codable, Equatable, Sendable {
    public let version: UInt32
    public let codingVersion: UInt32
    public let objectCount: Int
    public let keyCount: Int
    public let valueCount: Int
    public let classCount: Int
    public let classes: [String]
    public let keys: [String]
    public let extractedStrings: [String]
    public let objects: [NIBArchiveObjectSummary]
    public let warnings: [String]
}

public struct BOMStoreVariableEntry: Codable, Equatable, Sendable {
    public let name: String
    public let blockIndex: UInt32
    public let address: UInt32
    public let length: UInt32
}

public struct AssetCatalogHeaderSummary: Codable, Equatable, Sendable {
    public let coreuiVersion: UInt32
    public let storageVersion: UInt32
    public let storageTimestamp: UInt32
    public let renditionCount: UInt32
    public let mainVersionString: String
    public let versionString: String
    public let uuid: String
    public let associatedChecksum: UInt32
    public let schemaVersion: UInt32
    public let colorSpaceID: UInt32
    public let keySemantics: UInt32
}

public struct AssetCatalogExtendedMetadata: Codable, Equatable, Sendable {
    public let thinningArguments: String
    public let deploymentPlatformVersion: String
    public let deploymentPlatform: String
    public let authoringTool: String
}

public struct AssetCatalogReport: Codable, Equatable, Sendable {
    public let bomVersion: UInt32
    public let numberOfBlocks: UInt32
    public let indexBlockCount: Int
    public let variables: [BOMStoreVariableEntry]
    public let carHeader: AssetCatalogHeaderSummary?
    public let extendedMetadata: AssetCatalogExtendedMetadata?
    public let warnings: [String]
}

public struct AppleUIResourceReport: Codable, Equatable, Sendable {
    public let schemaVersion: String
    public let kind: AppleUIResourceArtifactKind
    public let fileName: String
    public let fileSize: Int
    public let sha256: String
    public let nibArchive: NIBArchiveReport?
    public let assetCatalog: AssetCatalogReport?
    public let warnings: [String]
}

public enum AppleUIResourceAnalyzer {
    public static let schemaVersion = "unbin.apple-ui-resource.v1"
    private static let nibMagic = Data("NIBArchive".utf8)
    private static let bomMagic = Data("BOMStore".utf8)
    private static let maxScanBytes = 64 * 1024 * 1024

    public static func inspect(
        fileURL: URL,
        mode: String = "auto",
        maxItems: Int = 128
    ) throws -> AppleUIResourceReport {
        let data: Data
        do {
            data = try Data(contentsOf: fileURL, options: [.mappedIfSafe])
        } catch {
            throw AppleUIResourceAnalyzerError.fileUnreadable(error.localizedDescription)
        }
        guard !data.isEmpty else {
            throw AppleUIResourceAnalyzerError.emptyFile
        }

        let boundedMax = max(1, min(maxItems, 512))
        let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let normalizedMode = mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        let resolvedKind: AppleUIResourceArtifactKind
        switch normalizedMode {
        case "", "auto":
            if data.count >= nibMagic.count && data.prefix(nibMagic.count) == nibMagic {
                resolvedKind = .nibArchive
            } else if data.count >= bomMagic.count && data.prefix(bomMagic.count) == bomMagic {
                resolvedKind = .assetCatalog
            } else {
                throw AppleUIResourceAnalyzerError.unsupportedFormat(
                    "Expected NIBArchive (.nib) or BOMStore (Assets.car) magic header."
                )
            }
        case "nib_archive", "nib":
            resolvedKind = .nibArchive
        case "asset_catalog", "car", "bomstore":
            resolvedKind = .assetCatalog
        default:
            throw AppleUIResourceAnalyzerError.unsupportedFormat("Unknown mode '\(mode)'.")
        }

        var warnings: [String] = []
        if data.count > maxScanBytes {
            warnings.append("File exceeds \(maxScanBytes) bytes; results are bounded.")
        }

        switch resolvedKind {
        case .nibArchive:
            let nib = try parseNIBArchive(data: data, maxItems: boundedMax)
            warnings.append(contentsOf: nib.warnings)
            return AppleUIResourceReport(
                schemaVersion: schemaVersion,
                kind: .nibArchive,
                fileName: fileURL.lastPathComponent,
                fileSize: data.count,
                sha256: hash,
                nibArchive: nib,
                assetCatalog: nil,
                warnings: warnings
            )
        case .assetCatalog:
            let car = try parseBOMStore(data: data, maxItems: boundedMax)
            warnings.append(contentsOf: car.warnings)
            return AppleUIResourceReport(
                schemaVersion: schemaVersion,
                kind: .assetCatalog,
                fileName: fileURL.lastPathComponent,
                fileSize: data.count,
                sha256: hash,
                nibArchive: nil,
                assetCatalog: car,
                warnings: warnings
            )
        }
    }

    // MARK: - NIBArchive (.nib)

    private static func parseNIBArchive(data: Data, maxItems: Int) throws -> NIBArchiveReport {
        guard data.count >= 50 else {
            throw AppleUIResourceAnalyzerError.invalidNIBArchive("Header shorter than 50 bytes.")
        }
        guard data.prefix(nibMagic.count) == nibMagic else {
            throw AppleUIResourceAnalyzerError.invalidNIBArchive("Missing NIBArchive magic header.")
        }

        let version = readUInt32LE(data, at: 10)
        let codingVersion = readUInt32LE(data, at: 14)
        let objectsCount = Int(readUInt32LE(data, at: 18))
        let objectsOffset = Int(readUInt32LE(data, at: 22))
        let keysCount = Int(readUInt32LE(data, at: 26))
        let keysOffset = Int(readUInt32LE(data, at: 30))
        let valuesCount = Int(readUInt32LE(data, at: 34))
        let valuesOffset = Int(readUInt32LE(data, at: 38))
        let classesCount = Int(readUInt32LE(data, at: 42))
        let classesOffset = Int(readUInt32LE(data, at: 46))

        let maxReasonableEntries = 200_000
        guard objectsCount <= maxReasonableEntries,
              keysCount <= maxReasonableEntries,
              valuesCount <= maxReasonableEntries,
              classesCount <= maxReasonableEntries else {
            throw AppleUIResourceAnalyzerError.invalidNIBArchive("Table count exceeds safety bound.")
        }

        for (label, offset, count) in [
            ("objects", objectsOffset, objectsCount),
            ("keys", keysOffset, keysCount),
            ("values", valuesOffset, valuesCount),
            ("classes", classesOffset, classesCount),
        ] {
            if count > 0 && (offset < 50 || offset >= data.count) {
                throw AppleUIResourceAnalyzerError.invalidNIBArchive(
                    "\(label) table offset \(offset) is out of bounds."
                )
            }
        }

        var warnings: [String] = []

        // Parse classes table
        var classes: [String] = []
        classes.reserveCapacity(min(classesCount, maxItems))
        var cursor = classesOffset
        for idx in 0..<classesCount {
            let nameLen = try readNIBVarint(data, cursor: &cursor, context: "class[\(idx)].nameLen")
            let extraCount = try readNIBVarint(data, cursor: &cursor, context: "class[\(idx)].extraCount")
            let extraBytes = extraCount * 4
            guard extraBytes >= 0, cursor + extraBytes <= data.count else {
                throw AppleUIResourceAnalyzerError.invalidNIBArchive("class[\(idx)] extra data out of bounds.")
            }
            cursor += extraBytes
            guard nameLen >= 0, cursor + nameLen <= data.count else {
                throw AppleUIResourceAnalyzerError.invalidNIBArchive("class[\(idx)] name out of bounds.")
            }
            let slice = data.subdata(in: cursor..<(cursor + nameLen))
            cursor += nameLen
            let name = decodeTrimmedUTF8(slice)
            classes.append(name)
        }

        // Parse keys table
        var keys: [String] = []
        keys.reserveCapacity(keysCount)
        cursor = keysOffset
        for idx in 0..<keysCount {
            let keyLen = try readNIBVarint(data, cursor: &cursor, context: "key[\(idx)].len")
            guard keyLen >= 0, cursor + keyLen <= data.count else {
                throw AppleUIResourceAnalyzerError.invalidNIBArchive("key[\(idx)] out of bounds.")
            }
            let slice = data.subdata(in: cursor..<(cursor + keyLen))
            cursor += keyLen
            keys.append(decodeTrimmedUTF8(slice))
        }

        // Parse values table
        struct RawNIBValue {
            let keyIndex: Int
            let stringValue: String?
        }
        var rawValues: [RawNIBValue] = []
        rawValues.reserveCapacity(valuesCount)
        var extractedStringsSet: Set<String> = []
        var extractedStrings: [String] = []

        cursor = valuesOffset
        for idx in 0..<valuesCount {
            let keyIdx = try readNIBVarint(data, cursor: &cursor, context: "value[\(idx)].keyIndex")
            guard cursor < data.count else {
                throw AppleUIResourceAnalyzerError.invalidNIBArchive("value[\(idx)] type byte out of bounds.")
            }
            let valueType = data[cursor]
            cursor += 1

            var stringVal: String?
            switch valueType {
            case 0x00: // int8
                try advance(&cursor, by: 1, in: data, context: "value[\(idx)].int8")
            case 0x01: // int16
                try advance(&cursor, by: 2, in: data, context: "value[\(idx)].int16")
            case 0x02: // int32
                try advance(&cursor, by: 4, in: data, context: "value[\(idx)].int32")
            case 0x03: // int64
                try advance(&cursor, by: 8, in: data, context: "value[\(idx)].int64")
            case 0x04, 0x05, 0x09: // bool false, bool true, nil
                break
            case 0x06: // float32
                try advance(&cursor, by: 4, in: data, context: "value[\(idx)].float32")
            case 0x07: // float64
                try advance(&cursor, by: 8, in: data, context: "value[\(idx)].float64")
            case 0x08: // data / string
                let byteLen = try readNIBVarint(data, cursor: &cursor, context: "value[\(idx)].dataLen")
                guard byteLen >= 0, cursor + byteLen <= data.count else {
                    throw AppleUIResourceAnalyzerError.invalidNIBArchive("value[\(idx)] data out of bounds.")
                }
                let slice = data.subdata(in: cursor..<(cursor + byteLen))
                cursor += byteLen
                if let str = decodePrintableUTF8(slice), !str.isEmpty {
                    stringVal = str
                    if extractedStrings.count < maxItems && extractedStringsSet.insert(str).inserted {
                        extractedStrings.append(str)
                    }
                }
            case 0x0a: // objectRef (UInt32)
                try advance(&cursor, by: 4, in: data, context: "value[\(idx)].objectRef")
            default:
                throw AppleUIResourceAnalyzerError.invalidNIBArchive(
                    "value[\(idx)] has unknown NIBArchive type tag 0x\(String(format: "%02x", valueType))."
                )
            }
            rawValues.append(RawNIBValue(keyIndex: keyIdx, stringValue: stringVal))
        }

        // Parse objects table
        var objects: [NIBArchiveObjectSummary] = []
        cursor = objectsOffset
        for idx in 0..<objectsCount {
            let classIdx = try readNIBVarint(data, cursor: &cursor, context: "object[\(idx)].classIdx")
            let valuesIdx = try readNIBVarint(data, cursor: &cursor, context: "object[\(idx)].valuesIdx")
            let propCount = try readNIBVarint(data, cursor: &cursor, context: "object[\(idx)].propCount")

            guard classIdx >= 0, classIdx < classes.count else {
                throw AppleUIResourceAnalyzerError.invalidNIBArchive("object[\(idx)] class index \(classIdx) out of bounds.")
            }
            guard valuesIdx >= 0, propCount >= 0, valuesIdx + propCount <= rawValues.count else {
                throw AppleUIResourceAnalyzerError.invalidNIBArchive("object[\(idx)] value range out of bounds.")
            }

            if objects.count < maxItems {
                var props: [String: String] = [:]
                for vIdx in valuesIdx..<(valuesIdx + propCount) {
                    let raw = rawValues[vIdx]
                    if let s = raw.stringValue, raw.keyIndex >= 0, raw.keyIndex < keys.count {
                        props[keys[raw.keyIndex]] = s
                    }
                }
                objects.append(
                    NIBArchiveObjectSummary(
                        index: idx,
                        className: classes[classIdx],
                        propertyCount: propCount,
                        stringProperties: props
                    )
                )
            }
        }

        if objectsCount > maxItems {
            warnings.append("Object list truncated to \(maxItems) of \(objectsCount) objects.")
        }

        return NIBArchiveReport(
            version: version,
            codingVersion: codingVersion,
            objectCount: objectsCount,
            keyCount: keysCount,
            valueCount: valuesCount,
            classCount: classesCount,
            classes: Array(classes.prefix(maxItems)),
            keys: Array(keys.prefix(maxItems)),
            extractedStrings: extractedStrings,
            objects: objects,
            warnings: warnings
        )
    }

    private static func readNIBVarint(_ data: Data, cursor: inout Int, context: String) throws -> Int {
        var result = 0
        var shift = 0
        for _ in 0..<5 {
            guard cursor < data.count else {
                throw AppleUIResourceAnalyzerError.invalidNIBArchive("Truncated varint at \(context).")
            }
            let byte = data[cursor]
            cursor += 1
            result |= Int(byte & 0x7F) << shift
            if (byte & 0x80) != 0 {
                return result
            }
            shift += 7
        }
        throw AppleUIResourceAnalyzerError.invalidNIBArchive("Varint exceeds 5 bytes at \(context).")
    }

    private static func advance(_ cursor: inout Int, by count: Int, in data: Data, context: String) throws {
        guard count >= 0, cursor + count <= data.count else {
            throw AppleUIResourceAnalyzerError.invalidNIBArchive("Truncated field at \(context).")
        }
        cursor += count
    }

    // MARK: - BOMStore (Assets.car)

    private static func parseBOMStore(data: Data, maxItems: Int) throws -> AssetCatalogReport {
        guard data.count >= 32 else {
            throw AppleUIResourceAnalyzerError.invalidBOMStore("Header shorter than 32 bytes.")
        }
        guard data.prefix(bomMagic.count) == bomMagic else {
            throw AppleUIResourceAnalyzerError.invalidBOMStore("Missing BOMStore magic header.")
        }

        let bomVersion = readUInt32BE(data, at: 8)
        let numberOfBlocks = readUInt32BE(data, at: 12)
        let indexOffset = Int(readUInt32BE(data, at: 16))
        let indexLength = Int(readUInt32BE(data, at: 20))
        let varsOffset = Int(readUInt32BE(data, at: 24))
        let varsLength = Int(readUInt32BE(data, at: 28))

        guard indexOffset >= 32, indexLength >= 4, indexOffset + indexLength <= data.count else {
            throw AppleUIResourceAnalyzerError.invalidBOMStore("Block index table out of bounds.")
        }
        guard varsOffset >= 32, varsLength >= 4, varsOffset + varsLength <= data.count else {
            throw AppleUIResourceAnalyzerError.invalidBOMStore("Variables table out of bounds.")
        }

        // Parse block pointer table
        let indexBlockCount = Int(readUInt32BE(data, at: indexOffset))
        let requiredIndexBytes = 4 + indexBlockCount * 8
        guard indexBlockCount >= 0, indexBlockCount <= 200_000, requiredIndexBytes <= indexLength else {
            throw AppleUIResourceAnalyzerError.invalidBOMStore("Block pointer table count out of bounds.")
        }

        var blocks: [(address: UInt32, length: UInt32)] = []
        blocks.reserveCapacity(indexBlockCount)
        for i in 0..<indexBlockCount {
            let entryOffset = indexOffset + 4 + i * 8
            let addr = readUInt32BE(data, at: entryOffset)
            let len = readUInt32BE(data, at: entryOffset + 4)
            blocks.append((addr, len))
        }

        // Parse BOMVars table
        let varsCount = Int(readUInt32BE(data, at: varsOffset))
        guard varsCount >= 0, varsCount <= 10_000 else {
            throw AppleUIResourceAnalyzerError.invalidBOMStore("Variables count exceeds safety bound.")
        }

        var variables: [BOMStoreVariableEntry] = []
        var warnings: [String] = []
        var cursor = varsOffset + 4
        let varsEnd = varsOffset + varsLength

        for idx in 0..<varsCount {
            guard cursor + 5 <= varsEnd else {
                throw AppleUIResourceAnalyzerError.invalidBOMStore("Variable[\(idx)] header out of bounds.")
            }
            let blockIdx = readUInt32BE(data, at: cursor)
            let nameLen = Int(data[cursor + 4])
            cursor += 5
            guard cursor + nameLen <= varsEnd else {
                throw AppleUIResourceAnalyzerError.invalidBOMStore("Variable[\(idx)] name out of bounds.")
            }
            let nameSlice = data.subdata(in: cursor..<(cursor + nameLen))
            cursor += nameLen
            let name = decodeTrimmedUTF8(nameSlice)

            guard Int(blockIdx) < blocks.count else {
                throw AppleUIResourceAnalyzerError.invalidBOMStore(
                    "Variable '\(name)' references out-of-bounds block index \(blockIdx)."
                )
            }
            let block = blocks[Int(blockIdx)]
            if variables.count < maxItems {
                variables.append(
                    BOMStoreVariableEntry(
                        name: name,
                        blockIndex: blockIdx,
                        address: block.address,
                        length: block.length
                    )
                )
            }
        }

        var carHeader: AssetCatalogHeaderSummary?
        var extendedMetadata: AssetCatalogExtendedMetadata?

        for variable in variables {
            let addr = Int(variable.address)
            let len = Int(variable.length)
            guard addr >= 0, len >= 0, addr + len <= data.count else {
                warnings.append("Variable '\(variable.name)' block (\(addr)+\(len)) exceeds file size.")
                continue
            }
            let blockData = data.subdata(in: addr..<(addr + len))
            if variable.name == "CARHEADER" {
                carHeader = parseCARHeader(blockData)
                if carHeader == nil {
                    warnings.append("CARHEADER block present but did not match expected 436-byte CTAR/RATC layout.")
                }
            } else if variable.name == "EXTENDED_METADATA" {
                extendedMetadata = parseExtendedMetadata(blockData)
            }
        }

        return AssetCatalogReport(
            bomVersion: bomVersion,
            numberOfBlocks: numberOfBlocks,
            indexBlockCount: indexBlockCount,
            variables: variables,
            carHeader: carHeader,
            extendedMetadata: extendedMetadata,
            warnings: warnings
        )
    }

    private static func parseCARHeader(_ data: Data) -> AssetCatalogHeaderSummary? {
        guard data.count >= 436 else { return nil }
        let tag = String(decoding: data.prefix(4), as: UTF8.self)
        guard tag == "RATC" || tag == "CTAR" else { return nil }

        let coreuiVersion = readUInt32LE(data, at: 4)
        let storageVersion = readUInt32LE(data, at: 8)
        let storageTimestamp = readUInt32LE(data, at: 12)
        let renditionCount = readUInt32LE(data, at: 16)
        let mainVersionString = decodeTrimmedUTF8(data.subdata(in: 20..<148))
        let versionString = decodeTrimmedUTF8(data.subdata(in: 148..<404))
        let uuidBytes = data.subdata(in: 404..<420)
        let uuid = formatUUID(uuidBytes)
        let associatedChecksum = readUInt32LE(data, at: 420)
        let schemaVersion = readUInt32LE(data, at: 424)
        let colorSpaceID = readUInt32LE(data, at: 428)
        let keySemantics = readUInt32LE(data, at: 432)

        return AssetCatalogHeaderSummary(
            coreuiVersion: coreuiVersion,
            storageVersion: storageVersion,
            storageTimestamp: storageTimestamp,
            renditionCount: renditionCount,
            mainVersionString: mainVersionString,
            versionString: versionString,
            uuid: uuid,
            associatedChecksum: associatedChecksum,
            schemaVersion: schemaVersion,
            colorSpaceID: colorSpaceID,
            keySemantics: keySemantics
        )
    }

    private static func parseExtendedMetadata(_ data: Data) -> AssetCatalogExtendedMetadata? {
        guard data.count >= 1028 else { return nil }
        let tag = String(decoding: data.prefix(4), as: UTF8.self)
        guard tag == "META" || tag == "ATEM" else { return nil }
        return AssetCatalogExtendedMetadata(
            thinningArguments: decodeTrimmedUTF8(data.subdata(in: 4..<260)),
            deploymentPlatformVersion: decodeTrimmedUTF8(data.subdata(in: 260..<516)),
            deploymentPlatform: decodeTrimmedUTF8(data.subdata(in: 516..<772)),
            authoringTool: decodeTrimmedUTF8(data.subdata(in: 772..<1028))
        )
    }

    // MARK: - Helpers

    private static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    private static func readUInt32BE(_ data: Data, at offset: Int) -> UInt32 {
        (UInt32(data[offset]) << 24)
            | (UInt32(data[offset + 1]) << 16)
            | (UInt32(data[offset + 2]) << 8)
            | UInt32(data[offset + 3])
    }

    private static func decodeTrimmedUTF8(_ data: Data) -> String {
        let trimmed: Data
        if let nulIndex = data.firstIndex(of: 0) {
            trimmed = data.prefix(upTo: nulIndex)
        } else {
            trimmed = data
        }
        return String(decoding: trimmed, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func decodePrintableUTF8(_ data: Data) -> String? {
        guard !data.isEmpty, data.count <= 4096 else { return nil }
        let trimmed: Data
        if let nulIndex = data.firstIndex(of: 0) {
            trimmed = data.prefix(upTo: nulIndex)
        } else {
            trimmed = data
        }
        guard !trimmed.isEmpty, let str = String(data: trimmed, encoding: .utf8) else { return nil }
        let printableCount = str.unicodeScalars.filter { scalar in
            (scalar.value >= 0x20 && scalar.value != 0x7F) || scalar == "\n" || scalar == "\t"
        }.count
        guard printableCount == str.unicodeScalars.count else { return nil }
        return str
    }

    private static func formatUUID(_ bytes: Data) -> String {
        guard bytes.count == 16 else { return "" }
        let hex = bytes.map { String(format: "%02X", $0) }
        return "\(hex[0..<4].joined())-\(hex[4..<6].joined())-\(hex[6..<8].joined())-\(hex[8..<10].joined())-\(hex[10..<16].joined())"
    }
}
