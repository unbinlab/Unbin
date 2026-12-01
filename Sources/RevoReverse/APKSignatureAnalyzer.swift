import CryptoKit
import Foundation

// MARK: - Models

public struct APKSignatureSchemeEntry: Codable, Sendable, Equatable {
    public let blockIDHex: String
    public let schemeName: String
    public let payloadByteCount: Int
    public let signerCount: Int
    public let signatureAlgorithms: [String]
    public let certificateSHA256s: [String]
    public let minSDKVersion: UInt32?
    public let maxSDKVersion: UInt32?
}

public struct APKV1SignatureSummary: Codable, Sendable, Equatable {
    public let present: Bool
    public let manifestPresent: Bool
    public let signatureFiles: [String]
    public let signatureBlockFiles: [String]
}

public struct APKSignatureReport: Codable, Sendable, Equatable {
    public let filePath: String
    public let fileSize: Int
    public let fileSHA256: String
    public let zipEntryCount: Int
    public let centralDirectoryOffset: UInt64
    public let hasAPKSigningBlock: Bool
    public let signingBlockSize: UInt64?
    public let detectedSchemes: [String]
    public let v1Summary: APKV1SignatureSummary
    public let signingBlockEntries: [APKSignatureSchemeEntry]
    public let warnings: [String]
    public let securityNote: String
}

public enum APKSignatureAnalyzerError: Error, LocalizedError, Equatable {
    case emptyFile
    case notAZipArchive
    case corruptedZipStructure(String)
    case corruptedSigningBlock(String)

    public var errorDescription: String? {
        switch self {
        case .emptyFile:
            return "APK file is empty."
        case .notAZipArchive:
            return "File is not a valid ZIP/APK archive (missing EOCD record)."
        case .corruptedZipStructure(let detail):
            return "Corrupted ZIP structure: \(detail)"
        case .corruptedSigningBlock(let detail):
            return "Corrupted APK Signing Block: \(detail)"
        }
    }
}

// MARK: - Analyzer

/// Pure-Swift, read-only static inspector for Android APK signatures
/// (v1 JAR META-INF + APK Signing Block v2/v3/v3.1/Source Stamp).
/// Never executes target code or invokes external signing tools.
public enum APKSignatureAnalyzer {
    private static let eocdSignature: UInt32 = 0x0605_4B50
    private static let cdFileHeaderSignature: UInt32 = 0x0201_4B50
    private static let apkSigBlockMagic = Data("APK Sig Block 42".utf8)

    private static let schemeV2ID: UInt32 = 0x7109_871A
    private static let schemeV3ID: UInt32 = 0xF053_68C0
    private static let schemeV31ID: UInt32 = 0x1B93_AD61
    private static let verityPaddingID: UInt32 = 0x4272_6577
    private static let dependencyInfoID: UInt32 = 0x504B_4453
    private static let sourceStampV1ID: UInt32 = 0x7177_7777
    private static let sourceStampV2ID: UInt32 = 0x6DFF_800D

    public static func inspect(at url: URL) throws -> APKSignatureReport {
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        return try inspect(data: data, filePath: url.path)
    }

    public static func inspect(data: Data, filePath: String = "<memory>") throws -> APKSignatureReport {
        guard !data.isEmpty else {
            throw APKSignatureAnalyzerError.emptyFile
        }
        guard data.count >= 22 else {
            throw APKSignatureAnalyzerError.notAZipArchive
        }

        let fileSHA256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        var warnings: [String] = []

        // 1. Locate End of Central Directory (EOCD) scanning backwards up to 65557 bytes.
        let eocdOffset = try findEOCDOffset(in: data)
        let entryCount = Int(readUInt16LE(data, at: eocdOffset + 10))
        let cdSize = UInt64(readUInt32LE(data, at: eocdOffset + 12))
        let cdOffset = UInt64(readUInt32LE(data, at: eocdOffset + 16))

        guard cdOffset <= UInt64(eocdOffset), cdOffset + cdSize <= UInt64(eocdOffset) else {
            throw APKSignatureAnalyzerError.corruptedZipStructure(
                "Central directory bounds (\(cdOffset)..<\(cdOffset + cdSize)) exceed EOCD offset \(eocdOffset)."
            )
        }

        // 2. Parse Central Directory entries for v1 JAR signature files.
        let v1Summary = try parseV1SignaturesFromCD(
            data: data,
            cdOffset: Int(cdOffset),
            cdSize: Int(cdSize),
            expectedEntries: entryCount,
            warnings: &warnings
        )

        // 3. Check for APK Signing Block immediately before Central Directory.
        var hasSigningBlock = false
        var signingBlockSize: UInt64?
        var blockEntries: [APKSignatureSchemeEntry] = []

        if cdOffset >= 32 {
            let magicStart = Int(cdOffset) - 16
            let trailingSizeStart = Int(cdOffset) - 24
            if data.subdata(in: magicStart..<Int(cdOffset)) == apkSigBlockMagic {
                hasSigningBlock = true
                let trailingSize = readUInt64LE(data, at: trailingSizeStart)
                // Total block size on disk = trailingSize + 8 (leading uint64 size field)
                guard trailingSize >= 24, trailingSize <= cdOffset - 8 else {
                    throw APKSignatureAnalyzerError.corruptedSigningBlock(
                        "Invalid APK Signing Block trailing size \(trailingSize) for CD offset \(cdOffset)."
                    )
                }
                let blockStart = Int(cdOffset) - Int(trailingSize) - 8
                let leadingSize = readUInt64LE(data, at: blockStart)
                guard leadingSize == trailingSize else {
                    throw APKSignatureAnalyzerError.corruptedSigningBlock(
                        "Leading size (\(leadingSize)) does not match trailing size (\(trailingSize))."
                    )
                }
                signingBlockSize = trailingSize
                blockEntries = try parseSigningBlockPairs(
                    data: data,
                    pairsStart: blockStart + 8,
                    pairsEnd: trailingSizeStart,
                    warnings: &warnings
                )
            }
        }

        // 4. Summarize detected schemes.
        var schemes: [String] = []
        if v1Summary.present {
            schemes.append("v1_jar")
        }
        for entry in blockEntries {
            switch entry.schemeName {
            case "v2", "v3", "v3.1", "source_stamp_v1", "source_stamp_v2":
                if !schemes.contains(entry.schemeName) {
                    schemes.append(entry.schemeName)
                }
            default:
                break
            }
        }
        if schemes.isEmpty {
            warnings.append("No v1 JAR or v2/v3/v3.1 APK Signing Block signatures detected (unsigned APK).")
        }

        return APKSignatureReport(
            filePath: filePath,
            fileSize: data.count,
            fileSHA256: fileSHA256,
            zipEntryCount: entryCount,
            centralDirectoryOffset: cdOffset,
            hasAPKSigningBlock: hasSigningBlock,
            signingBlockSize: signingBlockSize,
            detectedSchemes: schemes,
            v1Summary: v1Summary,
            signingBlockEntries: blockEntries,
            warnings: warnings,
            securityNote: "Static read-only inspection only; cryptographic signature verification over APK content digests is not executed."
        )
    }

    // MARK: - ZIP EOCD & Central Directory

    private static func findEOCDOffset(in data: Data) throws -> Int {
        let minOffset = max(0, data.count - 65_557)
        var pos = data.count - 22
        while pos >= minOffset {
            if readUInt32LE(data, at: pos) == eocdSignature {
                let commentLen = Int(readUInt16LE(data, at: pos + 20))
                if pos + 22 + commentLen == data.count {
                    return pos
                }
            }
            pos -= 1
        }
        throw APKSignatureAnalyzerError.notAZipArchive
    }

    private static func parseV1SignaturesFromCD(
        data: Data,
        cdOffset: Int,
        cdSize: Int,
        expectedEntries: Int,
        warnings: inout [String]
    ) throws -> APKV1SignatureSummary {
        var cursor = cdOffset
        let end = cdOffset + cdSize
        var manifestPresent = false
        var sfFiles: [String] = []
        var blockFiles: [String] = []
        var parsedCount = 0

        while cursor < end && parsedCount < max(expectedEntries, 65_535) {
            guard cursor + 46 <= end else {
                throw APKSignatureAnalyzerError.corruptedZipStructure("Truncated central directory header at \(cursor).")
            }
            guard readUInt32LE(data, at: cursor) == cdFileHeaderSignature else {
                throw APKSignatureAnalyzerError.corruptedZipStructure("Invalid central directory signature at \(cursor).")
            }
            let nameLen = Int(readUInt16LE(data, at: cursor + 28))
            let extraLen = Int(readUInt16LE(data, at: cursor + 30))
            let commentLen = Int(readUInt16LE(data, at: cursor + 32))
            let nameStart = cursor + 46
            let nameEnd = nameStart + nameLen
            guard nameEnd + extraLen + commentLen <= end else {
                throw APKSignatureAnalyzerError.corruptedZipStructure("Central directory entry overflows bounds at \(cursor).")
            }
            let name = String(decoding: data[nameStart..<nameEnd], as: UTF8.self)
            let upper = name.uppercased()
            if upper == "META-INF/MANIFEST.MF" {
                manifestPresent = true
            } else if upper.hasPrefix("META-INF/") && !upper.dropFirst("META-INF/".count).contains("/") {
                if upper.hasSuffix(".SF") {
                    sfFiles.append(name)
                } else if upper.hasSuffix(".RSA") || upper.hasSuffix(".DSA") || upper.hasSuffix(".EC") {
                    blockFiles.append(name)
                }
            }
            cursor = nameEnd + extraLen + commentLen
            parsedCount += 1
        }

        if parsedCount != expectedEntries {
            warnings.append("Central directory entry count mismatch: header=\(expectedEntries), parsed=\(parsedCount).")
        }

        let present = manifestPresent && !sfFiles.isEmpty && !blockFiles.isEmpty
        return APKV1SignatureSummary(
            present: present,
            manifestPresent: manifestPresent,
            signatureFiles: sfFiles.sorted(),
            signatureBlockFiles: blockFiles.sorted()
        )
    }

    // MARK: - APK Signing Block Pairs

    private static func parseSigningBlockPairs(
        data: Data,
        pairsStart: Int,
        pairsEnd: Int,
        warnings: inout [String]
    ) throws -> [APKSignatureSchemeEntry] {
        var cursor = pairsStart
        var entries: [APKSignatureSchemeEntry] = []

        while cursor < pairsEnd {
            guard cursor + 12 <= pairsEnd else {
                throw APKSignatureAnalyzerError.corruptedSigningBlock("Truncated ID-value pair header at \(cursor).")
            }
            let pairLen = readUInt64LE(data, at: cursor)
            cursor += 8
            guard pairLen >= 4, pairLen <= UInt64(pairsEnd - cursor) else {
                throw APKSignatureAnalyzerError.corruptedSigningBlock("ID-value pair length \(pairLen) exceeds block bounds.")
            }
            let blockID = readUInt32LE(data, at: cursor)
            let payloadStart = cursor + 4
            let payloadLen = Int(pairLen) - 4
            let payloadEnd = payloadStart + payloadLen
            let payload = data.subdata(in: payloadStart..<payloadEnd)
            cursor = payloadEnd

            let schemeName = schemeNameForID(blockID)
            var signerCount = 0
            var algorithms: [String] = []
            var certHashes: [String] = []
            var minSDK: UInt32?
            var maxSDK: UInt32?

            if blockID == schemeV2ID || blockID == schemeV3ID || blockID == schemeV31ID {
                let isV3 = (blockID == schemeV3ID || blockID == schemeV31ID)
                parseSignersBlock(
                    payload: payload,
                    isV3: isV3,
                    signerCount: &signerCount,
                    algorithms: &algorithms,
                    certHashes: &certHashes,
                    minSDK: &minSDK,
                    maxSDK: &maxSDK,
                    warnings: &warnings
                )
            }

            entries.append(
                APKSignatureSchemeEntry(
                    blockIDHex: String(format: "0x%08x", blockID),
                    schemeName: schemeName,
                    payloadByteCount: payloadLen,
                    signerCount: signerCount,
                    signatureAlgorithms: algorithms,
                    certificateSHA256s: certHashes,
                    minSDKVersion: minSDK,
                    maxSDKVersion: maxSDK
                )
            )
        }

        return entries
    }

    private static func parseSignersBlock(
        payload: Data,
        isV3: Bool,
        signerCount: inout Int,
        algorithms: inout [String],
        certHashes: inout [String],
        minSDK: inout UInt32?,
        maxSDK: inout UInt32?,
        warnings: inout [String]
    ) {
        var cursor = 0
        guard let signersData = readLengthPrefixed(payload, cursor: &cursor) else {
            warnings.append("Unable to parse signers sequence in \(isV3 ? "v3" : "v2") block.")
            return
        }

        var sCursor = 0
        while sCursor < signersData.count {
            guard let signer = readLengthPrefixed(signersData, cursor: &sCursor) else {
                warnings.append("Truncated signer entry in \(isV3 ? "v3" : "v2") block.")
                break
            }
            signerCount += 1
            var inner = 0
            // 1. signed_data
            if let signedData = readLengthPrefixed(signer, cursor: &inner) {
                parseSignedData(
                    signedData,
                    isV3: isV3,
                    algorithms: &algorithms,
                    certHashes: &certHashes,
                    minSDK: &minSDK,
                    maxSDK: &maxSDK
                )
            }
            // For v3/v3.1, minSDK & maxSDK also appear right after signed_data in signer
            if isV3 && inner + 8 <= signer.count {
                let sMin = readUInt32LE(signer, at: inner)
                let sMax = readUInt32LE(signer, at: inner + 4)
                if minSDK == nil { minSDK = sMin }
                if maxSDK == nil { maxSDK = sMax }
                inner += 8
            }
            // 2. signatures
            if let sigs = readLengthPrefixed(signer, cursor: &inner) {
                var sigCursor = 0
                while sigCursor < sigs.count {
                    guard let sigEntry = readLengthPrefixed(sigs, cursor: &sigCursor),
                          sigEntry.count >= 4 else { break }
                    let algID = readUInt32LE(sigEntry, at: 0)
                    let algName = signatureAlgorithmName(algID)
                    if !algorithms.contains(algName) {
                        algorithms.append(algName)
                    }
                }
            }
        }
    }

    private static func parseSignedData(
        _ signedData: Data,
        isV3: Bool,
        algorithms: inout [String],
        certHashes: inout [String],
        minSDK: inout UInt32?,
        maxSDK: inout UInt32?
    ) {
        var cursor = 0
        // digests
        if let digests = readLengthPrefixed(signedData, cursor: &cursor) {
            var dCursor = 0
            while dCursor < digests.count {
                guard let digestEntry = readLengthPrefixed(digests, cursor: &dCursor),
                      digestEntry.count >= 4 else { break }
                let algID = readUInt32LE(digestEntry, at: 0)
                let algName = signatureAlgorithmName(algID)
                if !algorithms.contains(algName) {
                    algorithms.append(algName)
                }
            }
        }
        // certificates
        if let certs = readLengthPrefixed(signedData, cursor: &cursor) {
            var cCursor = 0
            while cCursor < certs.count {
                guard let certBlob = readLengthPrefixed(certs, cursor: &cCursor), !certBlob.isEmpty else { break }
                let hash = SHA256.hash(data: certBlob).map { String(format: "%02x", $0) }.joined()
                if !certHashes.contains(hash) {
                    certHashes.append(hash)
                }
            }
        }
        if isV3 && cursor + 8 <= signedData.count {
            minSDK = readUInt32LE(signedData, at: cursor)
            maxSDK = readUInt32LE(signedData, at: cursor + 4)
        }
    }

    private static func readLengthPrefixed(_ data: Data, cursor: inout Int) -> Data? {
        guard cursor + 4 <= data.count else { return nil }
        let len = Int(readUInt32LE(data, at: cursor))
        cursor += 4
        guard len >= 0, cursor + len <= data.count else { return nil }
        let slice = data.subdata(in: cursor..<(cursor + len))
        cursor += len
        return slice
    }

    private static func schemeNameForID(_ id: UInt32) -> String {
        switch id {
        case schemeV2ID: return "v2"
        case schemeV3ID: return "v3"
        case schemeV31ID: return "v3.1"
        case verityPaddingID: return "verity_padding"
        case dependencyInfoID: return "dependency_info"
        case sourceStampV1ID: return "source_stamp_v1"
        case sourceStampV2ID: return "source_stamp_v2"
        default: return "unknown"
        }
    }

    private static func signatureAlgorithmName(_ id: UInt32) -> String {
        switch id {
        case 0x0101: return "RSASSA-PSS-SHA256"
        case 0x0102: return "RSASSA-PSS-SHA512"
        case 0x0103: return "RSASSA-PKCS1-v1_5-SHA256"
        case 0x0104: return "RSASSA-PKCS1-v1_5-SHA512"
        case 0x0201: return "ECDSA-SHA256"
        case 0x0202: return "ECDSA-SHA512"
        case 0x0301: return "DSA-SHA256"
        case 0x0421: return "VERITY-RSA-PKCS1-v1_5-SHA256"
        case 0x0423: return "VERITY-ECDSA-SHA256"
        case 0x0425: return "VERITY-DSA-SHA256"
        default: return String(format: "0x%04x", id)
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
