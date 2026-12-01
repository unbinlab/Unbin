import Foundation
import CryptoKit

// MARK: - Pure-Swift Read-Only Firmware Region Scanner & Flattened DeviceTree (DTB) Analyzer (Task 258 / 223e)

enum FirmwareImageAnalyzerError: Error, LocalizedError, Equatable {
    case fileNotFound(String)
    case emptyImage
    case invalidFDTHeader(String)
    case corruptFDTStructure(String)
    case unrecognizedFirmwareImage(String)

    var errorDescription: String? {
        switch self {
        case .fileNotFound(let path):
            return "Firmware image not found: \(path)"
        case .emptyImage:
            return "Firmware image is empty."
        case .invalidFDTHeader(let detail):
            return "Invalid Flattened DeviceTree (FDT/DTB) header: \(detail)"
        case .corruptFDTStructure(let detail):
            return "Corrupt Flattened DeviceTree structure block: \(detail)"
        case .unrecognizedFirmwareImage(let detail):
            return "Unrecognized firmware image: \(detail)"
        }
    }
}

struct FirmwareRegionSignature: Codable, Equatable, Sendable {
    var kind: String
    var offset: Int
    var summary: String
}

struct FirmwareUBootHeader: Codable, Equatable, Sendable {
    var offset: Int
    var imageName: String
    var dataSize: UInt32
    var loadAddress: UInt32
    var entryPoint: UInt32
    var osCode: UInt8
    var archCode: UInt8
    var imageTypeCode: UInt8
    var compressionCode: UInt8
}

struct FirmwareFDTNode: Codable, Equatable, Sendable {
    var path: String
    var properties: [String: String]
}

struct FirmwareFDTReport: Codable, Equatable, Sendable {
    var offset: Int
    var totalSize: UInt32
    var version: UInt32
    var lastCompatibleVersion: UInt32
    var bootCPUID: UInt32
    var nodeCount: Int
    var propertyCount: Int
    var nodes: [FirmwareFDTNode]
}

struct FirmwareEntropyRegion: Codable, Equatable, Sendable {
    var offset: Int
    var length: Int
    var entropy: Double
    var classification: String
}

struct FirmwareImageReport: Codable, Equatable, Sendable {
    var targetName: String
    var targetPath: String
    var sha256: String
    var byteCount: Int64
    var overallEntropy: Double
    var highEntropyRegionCount: Int
    var entropyRegions: [FirmwareEntropyRegion]
    var detectedSignatures: [FirmwareRegionSignature]
    var ubootHeaders: [FirmwareUBootHeader]
    var deviceTrees: [FirmwareFDTReport]
    var provenance: String
    var missingDependencies: [String]
    var supportBoundaries: [String]
    var warnings: [String]
}

enum FirmwareImageAnalyzer {
    static let provenanceTag = "unbin.builtin.firmware-static/1.0"
    static let maxScanBytes = 32 * 1024 * 1024
    static let maxFDTTokens = 20_000
    static let maxFDTDepth = 32

    static func isValidFirmwareHeader(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let header = (try? handle.read(upToCount: 64)) ?? Data()
        return isValidFirmwareHeader(bytes: [UInt8](header))
    }

    static func isValidFirmwareHeader(bytes: [UInt8]) -> Bool {
        guard bytes.count >= 4 else { return false }
        // FDT / DTB: 0xD00DFEED (big-endian)
        if bytes[0] == 0xD0 && bytes[1] == 0x0D && bytes[2] == 0xFE && bytes[3] == 0xED {
            return true
        }
        // U-Boot legacy uImage: 0x27051956 (big-endian)
        if bytes[0] == 0x27 && bytes[1] == 0x05 && bytes[2] == 0x19 && bytes[3] == 0x56 {
            return true
        }
        // SquashFS little-endian ("hsqs") or big-endian ("sqsh")
        if (bytes[0] == 0x68 && bytes[1] == 0x73 && bytes[2] == 0x71 && bytes[3] == 0x73) ||
           (bytes[0] == 0x73 && bytes[1] == 0x71 && bytes[2] == 0x73 && bytes[3] == 0x68) {
            return true
        }
        // Newc CPIO ASCII: "070701"
        if bytes.count >= 6 &&
           bytes[0] == 0x30 && bytes[1] == 0x37 && bytes[2] == 0x30 &&
           bytes[3] == 0x37 && bytes[4] == 0x30 && bytes[5] == 0x31 {
            return true
        }
        return false
    }

    static func inspectFirmware(at url: URL) throws -> FirmwareImageReport {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw FirmwareImageAnalyzerError.fileNotFound(url.path)
        }
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        guard !data.isEmpty else {
            throw FirmwareImageAnalyzerError.emptyImage
        }

        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let bytes = [UInt8](data.prefix(maxScanBytes))
        var warnings: [String] = []
        if data.count > maxScanBytes {
            warnings.append("Image exceeds \(maxScanBytes) byte read-only scan cap; region scan truncated to first \(maxScanBytes) bytes.")
        }

        let overallEntropy = shannonEntropy(bytes)
        let entropyRegions = computeEntropyRegions(bytes: bytes, windowSize: 4096)
        let highEntropyCount = entropyRegions.filter { $0.classification == "high_entropy_encrypted_or_compressed" }.count

        let signatures = scanSignatures(bytes: bytes)
        var ubootHeaders: [FirmwareUBootHeader] = []
        var deviceTrees: [FirmwareFDTReport] = []

        let ext = url.pathExtension.lowercased()
        let isExplicitDTB = (ext == "dtb" || ext == "fdt")

        for sig in signatures {
            if sig.kind == "uboot_uimage", let hdr = parseUBootHeader(bytes: bytes, offset: sig.offset) {
                ubootHeaders.append(hdr)
            } else if sig.kind == "fdt_dtb" {
                do {
                    let fdt = try parseFDT(bytes: bytes, offset: sig.offset)
                    deviceTrees.append(fdt)
                } catch {
                    if isExplicitDTB && sig.offset == 0 {
                        throw error
                    }
                    warnings.append("Embedded FDT signature at 0x\(String(sig.offset, radix: 16)) failed strict validation: \(error.localizedDescription)")
                }
            }
        }

        if isExplicitDTB && deviceTrees.isEmpty {
            throw FirmwareImageAnalyzerError.invalidFDTHeader("File has .dtb/.fdt extension but no valid 0xD00DFEED Flattened DeviceTree header was found.")
        }

        if signatures.isEmpty {
            throw FirmwareImageAnalyzerError.unrecognizedFirmwareImage("No known firmware container signature (FDT/DTB, uImage, SquashFS, CPIO, gzip, xz, lz4, zstd) detected.")
        }

        return FirmwareImageReport(
            targetName: url.lastPathComponent,
            targetPath: url.path,
            sha256: sha256,
            byteCount: Int64(data.count),
            overallEntropy: (overallEntropy * 1000).rounded() / 1000,
            highEntropyRegionCount: highEntropyCount,
            entropyRegions: Array(entropyRegions.prefix(64)),
            detectedSignatures: Array(signatures.prefix(64)),
            ubootHeaders: ubootHeaders,
            deviceTrees: deviceTrees,
            provenance: provenanceTag,
            missingDependencies: [
                "binwalk (optional external firmware extractor; missing on host, never auto-installed)",
                "unsquashfs (optional SquashFS extractor; GPL-2.0, missing on host, never auto-installed)",
                "dtc (optional DeviceTree compiler; GPL-2.0, missing on host, never auto-installed)"
            ],
            supportBoundaries: [
                "Read-only pure-Swift entropy profiling, container magic scanning, U-Boot legacy uImage header parsing, and Flattened DeviceTree (FDT/DTB) inspection.",
                "Does not extract filesystems, create device nodes, follow symlinks, or execute firmware code."
            ],
            warnings: warnings
        )
    }

    static func toFileFacts(_ report: FirmwareImageReport) -> FileFacts {
        var warnings = report.warnings
        if report.highEntropyRegionCount > 0 {
            warnings.append("Detected \(report.highEntropyRegionCount) high-entropy region(s) (>= 7.2 bits/byte), indicating compressed or encrypted firmware payloads.")
        }
        var resources: [String] = []
        for sig in report.detectedSignatures.prefix(32) {
            resources.append("\(sig.kind)@0x\(String(sig.offset, radix: 16)): \(sig.summary)")
        }
        for dt in report.deviceTrees.prefix(4) {
            for node in dt.nodes.prefix(16) {
                resources.append("fdt:\(node.path)")
            }
        }
        var sampleStrings: [String] = []
        for hdr in report.ubootHeaders {
            if !hdr.imageName.isEmpty { sampleStrings.append("uImage: \(hdr.imageName)") }
        }
        for dt in report.deviceTrees {
            for node in dt.nodes {
                if let model = node.properties["model"] { sampleStrings.append("fdt.model=\(model)") }
                if let compat = node.properties["compatible"] { sampleStrings.append("fdt.compatible=\(compat)") }
            }
        }
        return FileFacts(
            name: report.targetName,
            format: "Firmware Image",
            platform: "Firmware",
            bundleIdentifier: nil,
            architectures: ["unknown"],
            bytes: report.byteCount,
            sha256: report.sha256,
            executableSHA256: report.sha256,
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: [],
            resources: resources,
            symbols: sampleStrings,
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: warnings + report.missingDependencies + report.supportBoundaries
        )
    }

    // MARK: - Entropy & Signature Scanning

    private static func shannonEntropy(_ slice: ArraySlice<UInt8>) -> Double {
        guard !slice.isEmpty else { return 0.0 }
        var counts = [Int](repeating: 0, count: 256)
        for b in slice { counts[Int(b)] += 1 }
        let total = Double(slice.count)
        var entropy = 0.0
        for count in counts where count > 0 {
            let p = Double(count) / total
            entropy -= p * log2(p)
        }
        return entropy
    }

    private static func shannonEntropy(_ bytes: [UInt8]) -> Double {
        shannonEntropy(bytes[...])
    }

    private static func computeEntropyRegions(bytes: [UInt8], windowSize: Int) -> [FirmwareEntropyRegion] {
        guard !bytes.isEmpty else { return [] }
        let step = max(1, windowSize)
        var regions: [FirmwareEntropyRegion] = []
        var offset = 0
        while offset < bytes.count {
            let end = min(bytes.count, offset + step)
            let ent = shannonEntropy(bytes[offset..<end])
            let rounded = (ent * 1000).rounded() / 1000
            let classification: String
            if ent >= 7.2 {
                classification = "high_entropy_encrypted_or_compressed"
            } else if ent <= 1.0 {
                classification = "low_entropy_padding"
            } else {
                classification = "structured_code_or_data"
            }
            regions.append(FirmwareEntropyRegion(offset: offset, length: end - offset, entropy: rounded, classification: classification))
            offset = end
        }
        return regions
    }

    private static func scanSignatures(bytes: [UInt8]) -> [FirmwareRegionSignature] {
        var found: [FirmwareRegionSignature] = []
        let count = bytes.count
        var i = 0
        while i + 4 <= count && found.count < 64 {
            let b0 = bytes[i], b1 = bytes[i + 1], b2 = bytes[i + 2], b3 = bytes[i + 3]
            if b0 == 0xD0 && b1 == 0x0D && b2 == 0xFE && b3 == 0xED {
                found.append(FirmwareRegionSignature(kind: "fdt_dtb", offset: i, summary: "Flattened DeviceTree (FDT/DTB)"))
                i += 4
                continue
            }
            if b0 == 0x27 && b1 == 0x05 && b2 == 0x19 && b3 == 0x56 {
                found.append(FirmwareRegionSignature(kind: "uboot_uimage", offset: i, summary: "U-Boot legacy uImage header"))
                i += 4
                continue
            }
            if (b0 == 0x68 && b1 == 0x73 && b2 == 0x71 && b3 == 0x73) ||
               (b0 == 0x73 && b1 == 0x71 && b2 == 0x73 && b3 == 0x68) {
                let endian = (b0 == 0x68) ? "little-endian" : "big-endian"
                found.append(FirmwareRegionSignature(kind: b0 == 0x68 ? "squashfs_le" : "squashfs_be", offset: i, summary: "SquashFS filesystem (\(endian))"))
                i += 4
                continue
            }
            if i + 6 <= count && b0 == 0x30 && b1 == 0x37 && b2 == 0x30 && b3 == 0x37 && bytes[i + 4] == 0x30 && bytes[i + 5] == 0x31 {
                found.append(FirmwareRegionSignature(kind: "cpio_newc", offset: i, summary: "SVR4 portable CPIO archive (070701)"))
                i += 6
                continue
            }
            if b0 == 0x1F && b1 == 0x8B && b2 == 0x08 {
                found.append(FirmwareRegionSignature(kind: "gzip", offset: i, summary: "gzip compressed stream"))
                i += 3
                continue
            }
            if i + 6 <= count && b0 == 0xFD && b1 == 0x37 && b2 == 0x7A && b3 == 0x58 && bytes[i + 4] == 0x5A && bytes[i + 5] == 0x00 {
                found.append(FirmwareRegionSignature(kind: "xz", offset: i, summary: "XZ compressed stream"))
                i += 6
                continue
            }
            if b0 == 0x04 && b1 == 0x22 && b2 == 0x4D && b3 == 0x18 {
                found.append(FirmwareRegionSignature(kind: "lz4", offset: i, summary: "LZ4 frame stream"))
                i += 4
                continue
            }
            if b0 == 0x28 && b1 == 0xB5 && b2 == 0x2F && b3 == 0xFD {
                found.append(FirmwareRegionSignature(kind: "zstd", offset: i, summary: "Zstandard compressed stream"))
                i += 4
                continue
            }
            i += 1
        }
        return found
    }

    // MARK: - U-Boot Legacy uImage Header (64 bytes, big-endian)

    private static func parseUBootHeader(bytes: [UInt8], offset: Int) -> FirmwareUBootHeader? {
        guard offset + 64 <= bytes.count else { return nil }
        let dataSize = readBE32(bytes, offset + 12)
        let loadAddr = readBE32(bytes, offset + 16)
        let entryPoint = readBE32(bytes, offset + 20)
        let osCode = bytes[offset + 28]
        let archCode = bytes[offset + 29]
        let typeCode = bytes[offset + 30]
        let compCode = bytes[offset + 31]
        let nameSlice = bytes[(offset + 32)..<(offset + 64)]
        let nameBytes = nameSlice.prefix { $0 != 0 }
        let imageName = String(decoding: nameBytes, as: UTF8.self)
        return FirmwareUBootHeader(
            offset: offset,
            imageName: imageName,
            dataSize: dataSize,
            loadAddress: loadAddr,
            entryPoint: entryPoint,
            osCode: osCode,
            archCode: archCode,
            imageTypeCode: typeCode,
            compressionCode: compCode
        )
    }

    // MARK: - Flattened DeviceTree (FDT/DTB) Parser

    private static func parseFDT(bytes: [UInt8], offset: Int) throws -> FirmwareFDTReport {
        guard offset + 40 <= bytes.count else {
            throw FirmwareImageAnalyzerError.invalidFDTHeader("Truncated FDT header (< 40 bytes).")
        }
        let magic = readBE32(bytes, offset)
        guard magic == 0xD00DFEED else {
            throw FirmwareImageAnalyzerError.invalidFDTHeader("Unexpected magic 0x\(String(magic, radix: 16)).")
        }
        let totalSize = readBE32(bytes, offset + 4)
        let offStruct = readBE32(bytes, offset + 8)
        let offStrings = readBE32(bytes, offset + 12)
        let version = readBE32(bytes, offset + 20)
        let lastCompVersion = readBE32(bytes, offset + 24)
        let bootCPUID = readBE32(bytes, offset + 28)
        let sizeStrings = readBE32(bytes, offset + 32)
        let sizeStruct = readBE32(bytes, offset + 36)

        guard totalSize >= 40, offset + Int(totalSize) <= bytes.count else {
            throw FirmwareImageAnalyzerError.invalidFDTHeader("FDT totalsize (\(totalSize)) exceeds image bounds.")
        }
        guard version >= 16, version <= 32 else {
            throw FirmwareImageAnalyzerError.invalidFDTHeader("Unsupported FDT version \(version).")
        }
        guard Int(offStruct) + Int(sizeStruct) <= Int(totalSize),
              Int(offStrings) + Int(sizeStrings) <= Int(totalSize) else {
            throw FirmwareImageAnalyzerError.invalidFDTHeader("FDT struct/strings block exceeds totalsize.")
        }

        let structStart = offset + Int(offStruct)
        let structEnd = structStart + Int(sizeStruct)
        let stringsStart = offset + Int(offStrings)
        let stringsEnd = stringsStart + Int(sizeStrings)

        var cursor = structStart
        var stack: [(path: String, props: [String: String])] = []
        var completedNodes: [FirmwareFDTNode] = []
        var totalProps = 0
        var tokenCount = 0

        while cursor + 4 <= structEnd {
            tokenCount += 1
            if tokenCount > maxFDTTokens {
                throw FirmwareImageAnalyzerError.corruptFDTStructure("Exceeded maximum FDT token limit (\(maxFDTTokens)).")
            }
            let token = readBE32(bytes, cursor)
            cursor += 4

            switch token {
            case 1: // FDT_BEGIN_NODE
                guard stack.count < maxFDTDepth else {
                    throw FirmwareImageAnalyzerError.corruptFDTStructure("FDT node nesting exceeded \(maxFDTDepth).")
                }
                guard let (name, nextCursor) = readNullTerminatedString(bytes: bytes, start: cursor, limit: structEnd) else {
                    throw FirmwareImageAnalyzerError.corruptFDTStructure("Unterminated node name.")
                }
                cursor = align4(nextCursor)
                let parentPath = stack.last?.path ?? ""
                let nodePath: String
                if name.isEmpty && stack.isEmpty {
                    nodePath = "/"
                } else if parentPath == "/" {
                    nodePath = "/\(name)"
                } else {
                    nodePath = "\(parentPath)/\(name)"
                }
                stack.append((path: nodePath, props: [:]))

            case 2: // FDT_END_NODE
                guard let finished = stack.popLast() else {
                    throw FirmwareImageAnalyzerError.corruptFDTStructure("Unexpected FDT_END_NODE with empty stack.")
                }
                completedNodes.append(FirmwareFDTNode(path: finished.path, properties: finished.props))

            case 3: // FDT_PROP
                guard cursor + 8 <= structEnd else {
                    throw FirmwareImageAnalyzerError.corruptFDTStructure("Truncated FDT_PROP header.")
                }
                let propLen = Int(readBE32(bytes, cursor))
                let nameOff = Int(readBE32(bytes, cursor + 4))
                cursor += 8
                guard cursor + propLen <= structEnd else {
                    throw FirmwareImageAnalyzerError.corruptFDTStructure("FDT_PROP value exceeds struct block.")
                }
                guard stringsStart + nameOff < stringsEnd,
                      let (propName, _) = readNullTerminatedString(bytes: bytes, start: stringsStart + nameOff, limit: stringsEnd) else {
                    throw FirmwareImageAnalyzerError.corruptFDTStructure("FDT_PROP name offset out of strings block.")
                }
                let valSlice = bytes[cursor..<(cursor + propLen)]
                cursor = align4(cursor + propLen)
                if !stack.isEmpty {
                    stack[stack.count - 1].props[propName] = formatFDTPropertyValue(valSlice)
                    totalProps += 1
                }

            case 4: // FDT_NOP
                continue

            case 9: // FDT_END
                return FirmwareFDTReport(
                    offset: offset,
                    totalSize: totalSize,
                    version: version,
                    lastCompatibleVersion: lastCompVersion,
                    bootCPUID: bootCPUID,
                    nodeCount: completedNodes.count,
                    propertyCount: totalProps,
                    nodes: Array(completedNodes.reversed().prefix(64))
                )

            default:
                throw FirmwareImageAnalyzerError.corruptFDTStructure("Unknown FDT token 0x\(String(token, radix: 16)).")
            }
        }

        throw FirmwareImageAnalyzerError.corruptFDTStructure("Missing FDT_END token.")
    }

    private static func formatFDTPropertyValue(_ slice: ArraySlice<UInt8>) -> String {
        if slice.isEmpty { return "" }
        // Check if printable null-terminated ASCII string(s)
        if slice.last == 0 {
            let trimmed = slice.dropLast()
            let allPrintable = trimmed.allSatisfy { ($0 >= 0x20 && $0 <= 0x7E) || $0 == 0 }
            if allPrintable && !trimmed.isEmpty {
                let parts = trimmed.split(separator: 0).map { String(decoding: $0, as: UTF8.self) }
                return parts.joined(separator: ", ")
            }
        }
        if slice.count == 4 {
            let arr = Array(slice)
            let v = (UInt32(arr[0]) << 24) | (UInt32(arr[1]) << 16) | (UInt32(arr[2]) << 8) | UInt32(arr[3])
            return "0x\(String(v, radix: 16))"
        }
        return "<\(slice.count) bytes>"
    }

    private static func readNullTerminatedString(bytes: [UInt8], start: Int, limit: Int) -> (String, Int)? {
        var idx = start
        while idx < limit {
            if bytes[idx] == 0 {
                let str = String(decoding: bytes[start..<idx], as: UTF8.self)
                return (str, idx + 1)
            }
            idx += 1
        }
        return nil
    }

    private static func align4(_ value: Int) -> Int {
        (value + 3) & ~3
    }

    private static func readBE32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24) |
        (UInt32(bytes[offset + 1]) << 16) |
        (UInt32(bytes[offset + 2]) << 8) |
        UInt32(bytes[offset + 3])
    }
}

// MARK: - Builtin Read-Only Backend Plugin (Task 258 / 223e)

struct FirmwareImageBackendPlugin: AnalysisBackendPlugin {
    let descriptor = BackendPluginDescriptor(
        id: "unbin.builtin.firmware-static",
        displayName: "Unbin Pure-Swift Firmware & DeviceTree Static Scanner",
        version: "1.0.0",
        license: "Project-Owned (Pure Swift)",
        supportedFormats: [.firmwareRaw],
        supportedArchitectures: [.arm32, .arm64, .mips, .riscv64, .unknown],
        capabilityProfile: TargetCapabilityProfile(
            staticAnalysis: .verified,
            decompilation: .unsupported,
            sourceReconstruction: .unsupported,
            reproducibleBuild: .unsupported,
            behavioralVerification: .unsupported
        ),
        externalDependencies: [],
        readOnly: true,
        notes: "Read-only sliding-window entropy profiler, container magic scanner (FDT/DTB, uImage, SquashFS, CPIO, gzip/xz/lz4/zstd), U-Boot uImage header parser, and Flattened DeviceTree (FDT/DTB) inspector."
    )

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .firmwareRaw
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        let report = try FirmwareImageAnalyzer.inspectFirmware(at: request.targetURL)
        let facts = FirmwareImageAnalyzer.toFileFacts(report)
        let archs: [TargetArchitecture] = [.unknown]
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: archs
        )
        let records: [UnifiedEvidenceRecord] = [
            UnifiedEvidenceRecord(
                id: "firmware-summary",
                kind: .observed,
                category: "format",
                title: "Firmware Static Triage Summary",
                detail: "signatures=\(report.detectedSignatures.count), device_trees=\(report.deviceTrees.count), uboot_headers=\(report.ubootHeaders.count), overall_entropy=\(report.overallEntropy)",
                sourceBackendID: descriptor.id,
                sourceBackendVersion: descriptor.version,
                targetSHA256: report.sha256
            ),
            UnifiedEvidenceRecord(
                id: "firmware-boundary",
                kind: .observed,
                category: "boundary",
                title: "Read-Only Non-Extracting Boundary",
                detail: report.supportBoundaries.joined(separator: " "),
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
            targetName: report.targetName,
            targetSHA256: report.sha256,
            format: .firmwareRaw,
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
