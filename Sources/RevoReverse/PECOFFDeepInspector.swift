import CryptoKit
import Foundation

// MARK: - PE Deep Inspector (Resources, Load Config, Authenticode Certificates)

public enum PECOFFDeepInspectorError: Error, LocalizedError, Sendable, Equatable {
    case emptyInput
    case notPEFormat(String)
    case truncatedStructure(String)
    case invalidMode(String)

    public var errorDescription: String? {
        switch self {
        case .emptyInput:
            return "PE deep inspection failed: input file is empty."
        case .notPEFormat(let detail):
            return "PE deep inspection failed: not a valid PE/COFF image (\(detail))."
        case .truncatedStructure(let detail):
            return "PE deep inspection failed: truncated or out-of-bounds PE structure (\(detail))."
        case .invalidMode(let mode):
            return "PE deep inspection failed: unsupported mode '\(mode)' (expected auto, resources, load_config, or certificates)."
        }
    }
}

public struct PEResourceEntrySummary: Codable, Sendable, Equatable {
    public let typeName: String
    public let nameOrID: String
    public let languageID: UInt32
    public let dataRVA: UInt32
    public let dataSize: UInt32
    public let codePage: UInt32
}

public struct PEVersionInfoSummary: Codable, Sendable, Equatable {
    public let fileVersion: String?
    public let productVersion: String?
    public let fileOS: UInt32?
    public let fileType: UInt32?
    public let stringValues: [String: String]
}

public struct PEManifestSummary: Codable, Sendable, Equatable {
    public let requestedExecutionLevel: String?
    public let uiAccess: Bool?
    public let rawExcerpt: String
}

public struct PEResourcesReport: Codable, Sendable, Equatable {
    public let present: Bool
    public let directoryRVA: UInt32
    public let directorySize: UInt32
    public let totalEntries: Int
    public let entries: [PEResourceEntrySummary]
    public let versionInfo: PEVersionInfoSummary?
    public let manifest: PEManifestSummary?
    public let warnings: [String]
}

public struct PELoadConfigReport: Codable, Sendable, Equatable {
    public let present: Bool
    public let directoryRVA: UInt32
    public let directorySize: UInt32
    public let structSize: UInt32
    public let isPE32Plus: Bool
    public let securityCookieVA: String?
    public let seHandlerTableVA: String?
    public let seHandlerCount: UInt64
    public let guardCFCheckFunctionVA: String?
    public let guardCFFunctionTableVA: String?
    public let guardCFFunctionCount: UInt64
    public let guardFlagsRaw: UInt32
    public let guardFlagsDecoded: [String]
    public let warnings: [String]
}

public struct PEAuthenticodeCertificateSummary: Codable, Sendable, Equatable {
    public let index: Int
    public let fileOffset: UInt32
    public let length: UInt32
    public let revision: String
    public let certificateType: String
    public let payloadSize: Int
    public let payloadSHA256: String
    public let detectedOIDs: [String]
    public let printableHints: [String]
}

public struct PECertificatesReport: Codable, Sendable, Equatable {
    public let present: Bool
    public let securityDirectoryFileOffset: UInt32
    public let securityDirectorySize: UInt32
    public let certificates: [PEAuthenticodeCertificateSummary]
    public let warnings: [String]
}

public struct PECOFFDeepInspectionReport: Codable, Sendable, Equatable {
    public let schemaVersion: String
    public let source: String
    public let filePath: String
    public let fileSize: Int
    public let fileSHA256: String
    public let mode: String
    public let isPE32Plus: Bool
    public let machine: String
    public let sectionCount: Int
    public let resources: PEResourcesReport?
    public let loadConfig: PELoadConfigReport?
    public let certificates: PECertificatesReport?
    public let warnings: [String]
}

public enum PECOFFDeepInspector {
    public static let schemaVersion = "unbin.pe-deep-inspection.v1"
    public static let sourceID = "unbin.builtin.pe-deep-inspector/1.0"

    private struct SectionMapping {
        let name: String
        let virtualAddress: UInt32
        let virtualSize: UInt32
        let rawOffset: UInt32
        let rawSize: UInt32
    }

    private struct DataDirEntry {
        let rvaOrOffset: UInt32
        let size: UInt32
    }

    private struct ParsedPEContext {
        let data: Data
        let isPE32Plus: Bool
        let machine: String
        let sections: [SectionMapping]
        let dataDirectories: [DataDirEntry]

        func rvaToFileOffset(_ rva: UInt32) -> Int? {
            for sec in sections {
                let span = max(sec.virtualSize, sec.rawSize)
                guard span > 0 else { continue }
                let start = UInt64(sec.virtualAddress)
                let end = start + UInt64(span)
                let target = UInt64(rva)
                if target >= start && target < end {
                    let delta = target - start
                    if delta < UInt64(sec.rawSize) {
                        let fileOff = UInt64(sec.rawOffset) + delta
                        if fileOff <= UInt64(data.count) {
                            return Int(fileOff)
                        }
                    }
                    return nil
                }
            }
            return nil
        }

        func directory(at index: Int) -> DataDirEntry {
            guard index >= 0 && index < dataDirectories.count else {
                return DataDirEntry(rvaOrOffset: 0, size: 0)
            }
            return dataDirectories[index]
        }
    }

    public static func inspect(
        fileURL: URL,
        mode: String = "auto",
        maxItems: Int = 128
    ) throws -> PECOFFDeepInspectionReport {
        let normalizedMode = mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let allowedModes: Set<String> = ["auto", "resources", "load_config", "certificates"]
        guard allowedModes.contains(normalizedMode) else {
            throw PECOFFDeepInspectorError.invalidMode(mode)
        }
        let clampedMax = max(1, min(maxItems, 512))
        let data = try Data(contentsOf: fileURL)
        return try inspectData(
            data,
            filePath: fileURL.path,
            mode: normalizedMode,
            maxItems: clampedMax
        )
    }

    public static func inspectData(
        _ data: Data,
        filePath: String = "<memory>",
        mode: String = "auto",
        maxItems: Int = 128
    ) throws -> PECOFFDeepInspectionReport {
        guard !data.isEmpty else {
            throw PECOFFDeepInspectorError.emptyInput
        }
        let ctx = try parsePEHeaders(data)
        let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        var warnings: [String] = []

        var resourcesReport: PEResourcesReport?
        var loadConfigReport: PELoadConfigReport?
        var certificatesReport: PECertificatesReport?

        if mode == "auto" || mode == "resources" {
            let r = parseResources(ctx: ctx, maxItems: maxItems)
            resourcesReport = r
            warnings.append(contentsOf: r.warnings)
        }
        if mode == "auto" || mode == "load_config" {
            let lc = parseLoadConfig(ctx: ctx)
            loadConfigReport = lc
            warnings.append(contentsOf: lc.warnings)
        }
        if mode == "auto" || mode == "certificates" {
            let cert = parseCertificates(ctx: ctx, maxItems: maxItems)
            certificatesReport = cert
            warnings.append(contentsOf: cert.warnings)
        }

        return PECOFFDeepInspectionReport(
            schemaVersion: schemaVersion,
            source: sourceID,
            filePath: filePath,
            fileSize: data.count,
            fileSHA256: digest,
            mode: mode,
            isPE32Plus: ctx.isPE32Plus,
            machine: ctx.machine,
            sectionCount: ctx.sections.count,
            resources: resourcesReport,
            loadConfig: loadConfigReport,
            certificates: certificatesReport,
            warnings: warnings
        )
    }

    // MARK: - PE Header Parsing

    private static func parsePEHeaders(_ data: Data) throws -> ParsedPEContext {
        guard data.count >= 64 else {
            throw PECOFFDeepInspectorError.truncatedStructure("DOS header < 64 bytes")
        }
        guard data[0] == 0x4D && data[1] == 0x5A else {
            throw PECOFFDeepInspectorError.notPEFormat("missing MZ signature")
        }
        guard let peOffsetU32 = readU32(data, at: 0x3C) else {
            throw PECOFFDeepInspectorError.truncatedStructure("e_lfanew")
        }
        let peOffset = Int(peOffsetU32)
        guard peOffset >= 64, peOffset + 24 <= data.count else {
            throw PECOFFDeepInspectorError.truncatedStructure("COFF header out of bounds")
        }
        guard data[peOffset] == 0x50 && data[peOffset + 1] == 0x45
                && data[peOffset + 2] == 0x00 && data[peOffset + 3] == 0x00 else {
            throw PECOFFDeepInspectorError.notPEFormat("missing PE\\0\\0 signature")
        }
        let coffOffset = peOffset + 4
        let machineRaw = readU16(data, at: coffOffset) ?? 0
        let sectionCount = Int(readU16(data, at: coffOffset + 2) ?? 0)
        let optHeaderSize = Int(readU16(data, at: coffOffset + 16) ?? 0)
        let optOffset = coffOffset + 20
        guard optHeaderSize >= 96, optOffset + optHeaderSize <= data.count else {
            throw PECOFFDeepInspectorError.truncatedStructure("Optional header out of bounds")
        }
        let optMagic = readU16(data, at: optOffset) ?? 0
        let isPE32Plus: Bool
        let numRvaOffset: Int
        let dataDirOffset: Int
        if optMagic == 0x010B {
            isPE32Plus = false
            numRvaOffset = optOffset + 92
            dataDirOffset = optOffset + 96
        } else if optMagic == 0x020B {
            isPE32Plus = true
            guard optHeaderSize >= 112 else {
                throw PECOFFDeepInspectorError.truncatedStructure("PE32+ optional header < 112 bytes")
            }
            numRvaOffset = optOffset + 108
            dataDirOffset = optOffset + 112
        } else {
            throw PECOFFDeepInspectorError.notPEFormat(String(format: "unsupported optional header magic 0x%04x", optMagic))
        }

        let numRva = min(Int(readU32(data, at: numRvaOffset) ?? 0), 16)
        var dirs: [DataDirEntry] = []
        dirs.reserveCapacity(numRva)
        for i in 0..<numRva {
            let off = dataDirOffset + i * 8
            guard off + 8 <= optOffset + optHeaderSize else { break }
            let rva = readU32(data, at: off) ?? 0
            let sz = readU32(data, at: off + 4) ?? 0
            dirs.append(DataDirEntry(rvaOrOffset: rva, size: sz))
        }

        let secTableOffset = optOffset + optHeaderSize
        let boundedSections = min(sectionCount, 256)
        guard secTableOffset + boundedSections * 40 <= data.count else {
            throw PECOFFDeepInspectorError.truncatedStructure("section table out of bounds")
        }
        var sections: [SectionMapping] = []
        sections.reserveCapacity(boundedSections)
        for i in 0..<boundedSections {
            let sOff = secTableOffset + i * 40
            let nameBytes = data.subdata(in: sOff..<(sOff + 8))
            let name = String(bytes: nameBytes.prefix(while: { $0 != 0 }), encoding: .utf8) ?? ""
            let vSize = readU32(data, at: sOff + 8) ?? 0
            let vAddr = readU32(data, at: sOff + 12) ?? 0
            let rSize = readU32(data, at: sOff + 16) ?? 0
            let rOff = readU32(data, at: sOff + 20) ?? 0
            sections.append(SectionMapping(
                name: name,
                virtualAddress: vAddr,
                virtualSize: vSize,
                rawOffset: rOff,
                rawSize: rSize
            ))
        }

        return ParsedPEContext(
            data: data,
            isPE32Plus: isPE32Plus,
            machine: machineName(machineRaw),
            sections: sections,
            dataDirectories: dirs
        )
    }

    // MARK: - Resources (Directory Index 2)

    private static func parseResources(ctx: ParsedPEContext, maxItems: Int) -> PEResourcesReport {
        let dir = ctx.directory(at: 2)
        guard dir.rvaOrOffset != 0, dir.size > 0 else {
            return PEResourcesReport(
                present: false,
                directoryRVA: 0,
                directorySize: 0,
                totalEntries: 0,
                entries: [],
                versionInfo: nil,
                manifest: nil,
                warnings: []
            )
        }
        guard let rootFileOffset = ctx.rvaToFileOffset(dir.rvaOrOffset) else {
            return PEResourcesReport(
                present: true,
                directoryRVA: dir.rvaOrOffset,
                directorySize: dir.size,
                totalEntries: 0,
                entries: [],
                versionInfo: nil,
                manifest: nil,
                warnings: ["Resource directory RVA 0x\(String(dir.rvaOrOffset, radix: 16)) could not be mapped to a file offset."]
            )
        }

        var warnings: [String] = []
        var entries: [PEResourceEntrySummary] = []
        var visitedDirs: Set<Int> = []
        var versionInfo: PEVersionInfoSummary?
        var manifest: PEManifestSummary?

        func readResourceName(relativeOffset: Int) -> String {
            let off = rootFileOffset + relativeOffset
            guard off >= 0, off + 2 <= ctx.data.count, let charCount = readU16(ctx.data, at: off) else {
                return "<invalid_name>"
            }
            let boundedChars = min(Int(charCount), 128)
            let byteLen = boundedChars * 2
            guard off + 2 + byteLen <= ctx.data.count else { return "<truncated_name>" }
            let sub = ctx.data.subdata(in: (off + 2)..<(off + 2 + byteLen))
            return String(data: sub, encoding: .utf16LittleEndian) ?? "<utf16_error>"
        }

        func walkDirectory(relOffset: Int, depth: Int, typeLabel: String?, nameLabel: String?) {
            guard depth <= 3, entries.count < maxItems else { return }
            let dirOff = rootFileOffset + relOffset
            guard dirOff >= 0, dirOff + 16 <= ctx.data.count else {
                warnings.append("Truncated resource directory at relative offset \(relOffset).")
                return
            }
            guard !visitedDirs.contains(dirOff) else {
                warnings.append("Cycle detected in resource directory at offset \(dirOff).")
                return
            }
            visitedDirs.insert(dirOff)

            let namedCount = Int(readU16(ctx.data, at: dirOff + 12) ?? 0)
            let idCount = Int(readU16(ctx.data, at: dirOff + 14) ?? 0)
            let total = min(namedCount + idCount, 256)

            for i in 0..<total {
                guard entries.count < maxItems else { break }
                let entryOff = dirOff + 16 + i * 8
                guard entryOff + 8 <= ctx.data.count else { break }
                let nameOrIDRaw = readU32(ctx.data, at: entryOff) ?? 0
                let offsetToData = readU32(ctx.data, at: entryOff + 4) ?? 0

                let isNamed = (nameOrIDRaw & 0x8000_0000) != 0
                let idVal = nameOrIDRaw & 0x7FFF_FFFF
                let isSubDir = (offsetToData & 0x8000_0000) != 0
                let childRel = Int(offsetToData & 0x7FFF_FFFF)

                let label: String
                if isNamed {
                    label = readResourceName(relativeOffset: Int(idVal))
                } else if depth == 0 {
                    label = resourceTypeName(idVal)
                } else {
                    label = "#\(idVal)"
                }

                if isSubDir {
                    walkDirectory(
                        relOffset: childRel,
                        depth: depth + 1,
                        typeLabel: depth == 0 ? label : typeLabel,
                        nameLabel: depth == 1 ? label : nameLabel
                    )
                } else {
                    let dataEntryOff = rootFileOffset + childRel
                    guard dataEntryOff >= 0, dataEntryOff + 16 <= ctx.data.count else { continue }
                    let dataRVA = readU32(ctx.data, at: dataEntryOff) ?? 0
                    let dataSize = readU32(ctx.data, at: dataEntryOff + 4) ?? 0
                    let codePage = readU32(ctx.data, at: dataEntryOff + 8) ?? 0
                    let resolvedType = typeLabel ?? label
                    let resolvedName = nameLabel ?? label
                    let langID = depth >= 2 ? idVal : 0

                    entries.append(PEResourceEntrySummary(
                        typeName: resolvedType,
                        nameOrID: resolvedName,
                        languageID: langID,
                        dataRVA: dataRVA,
                        dataSize: dataSize,
                        codePage: codePage
                    ))

                    if resolvedType == "RT_MANIFEST", manifest == nil,
                       let payload = readResourcePayload(ctx: ctx, rva: dataRVA, size: dataSize, limit: 32_768) {
                        manifest = extractManifestSummary(payload)
                    } else if resolvedType == "RT_VERSION", versionInfo == nil,
                              let payload = readResourcePayload(ctx: ctx, rva: dataRVA, size: dataSize, limit: 32_768) {
                        versionInfo = extractVersionInfo(payload)
                    }
                }
            }
        }

        walkDirectory(relOffset: 0, depth: 0, typeLabel: nil, nameLabel: nil)

        return PEResourcesReport(
            present: true,
            directoryRVA: dir.rvaOrOffset,
            directorySize: dir.size,
            totalEntries: entries.count,
            entries: entries,
            versionInfo: versionInfo,
            manifest: manifest,
            warnings: warnings
        )
    }

    private static func readResourcePayload(ctx: ParsedPEContext, rva: UInt32, size: UInt32, limit: Int) -> Data? {
        guard size > 0, let off = ctx.rvaToFileOffset(rva) else { return nil }
        let len = min(Int(size), limit)
        guard off >= 0, off + len <= ctx.data.count else { return nil }
        return ctx.data.subdata(in: off..<(off + len))
    }

    private static func extractManifestSummary(_ data: Data) -> PEManifestSummary {
        let text = String(data: data, encoding: .utf8)
            ?? String(data: data, encoding: .utf16LittleEndian)
            ?? ""
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        var level: String?
        if let range = trimmed.range(of: "level=\"") {
            let tail = trimmed[range.upperBound...]
            if let end = tail.firstIndex(of: "\"") {
                level = String(tail[..<end])
            }
        }
        var uiAccess: Bool?
        if let range = trimmed.range(of: "uiAccess=\"") {
            let tail = trimmed[range.upperBound...]
            if let end = tail.firstIndex(of: "\"") {
                uiAccess = String(tail[..<end]).lowercased() == "true"
            }
        }
        let excerpt = String(trimmed.prefix(512))
        return PEManifestSummary(
            requestedExecutionLevel: level,
            uiAccess: uiAccess,
            rawExcerpt: excerpt
        )
    }

    private static func extractVersionInfo(_ data: Data) -> PEVersionInfoSummary {
        // Locate VS_FIXEDFILEINFO signature 0xFEEF04BD (little-endian: BD 04 EF FE)
        let sig = Data([0xBD, 0x04, 0xEF, 0xFE])
        var fileVersion: String?
        var productVersion: String?
        var fileOS: UInt32?
        var fileType: UInt32?

        if let sigRange = data.range(of: sig) {
            let base = sigRange.lowerBound
            if base + 52 <= data.count {
                let fvMS = readU32(data, at: base + 8) ?? 0
                let fvLS = readU32(data, at: base + 12) ?? 0
                let pvMS = readU32(data, at: base + 16) ?? 0
                let pvLS = readU32(data, at: base + 20) ?? 0
                fileVersion = "\(fvMS >> 16).\(fvMS & 0xFFFF).\(fvLS >> 16).\(fvLS & 0xFFFF)"
                productVersion = "\(pvMS >> 16).\(pvMS & 0xFFFF).\(pvLS >> 16).\(pvLS & 0xFFFF)"
                fileOS = readU32(data, at: base + 32)
                fileType = readU32(data, at: base + 36)
            }
        }

        // Extract well-known UTF-16LE StringFileInfo key/value pairs safely
        let knownKeys = ["CompanyName", "FileDescription", "FileVersion", "InternalName", "OriginalFilename", "ProductName", "ProductVersion"]
        var pairs: [String: String] = [:]
        for key in knownKeys {
            guard let keyData = (key + "\0").data(using: .utf16LittleEndian),
                  let range = data.range(of: keyData) else { continue }
            var valStart = range.upperBound
            // Align to 4-byte boundary
            let rem = valStart % 4
            if rem != 0 { valStart += (4 - rem) }
            guard valStart + 2 <= data.count else { continue }
            var valEnd = valStart
            while valEnd + 2 <= data.count && valEnd - valStart < 256 {
                if data[valEnd] == 0 && data[valEnd + 1] == 0 { break }
                valEnd += 2
            }
            if valEnd > valStart,
               let val = String(data: data.subdata(in: valStart..<valEnd), encoding: .utf16LittleEndian) {
                let clean = val.trimmingCharacters(in: .whitespacesAndNewlines)
                if !clean.isEmpty {
                    pairs[key] = clean
                }
            }
        }

        return PEVersionInfoSummary(
            fileVersion: fileVersion,
            productVersion: productVersion,
            fileOS: fileOS,
            fileType: fileType,
            stringValues: pairs
        )
    }

    // MARK: - Load Config (Directory Index 10)

    private static func parseLoadConfig(ctx: ParsedPEContext) -> PELoadConfigReport {
        let dir = ctx.directory(at: 10)
        guard dir.rvaOrOffset != 0, dir.size > 0 else {
            return PELoadConfigReport(
                present: false,
                directoryRVA: 0,
                directorySize: 0,
                structSize: 0,
                isPE32Plus: ctx.isPE32Plus,
                securityCookieVA: nil,
                seHandlerTableVA: nil,
                seHandlerCount: 0,
                guardCFCheckFunctionVA: nil,
                guardCFFunctionTableVA: nil,
                guardCFFunctionCount: 0,
                guardFlagsRaw: 0,
                guardFlagsDecoded: [],
                warnings: []
            )
        }
        guard let off = ctx.rvaToFileOffset(dir.rvaOrOffset), off + 4 <= ctx.data.count else {
            return PELoadConfigReport(
                present: true,
                directoryRVA: dir.rvaOrOffset,
                directorySize: dir.size,
                structSize: 0,
                isPE32Plus: ctx.isPE32Plus,
                securityCookieVA: nil,
                seHandlerTableVA: nil,
                seHandlerCount: 0,
                guardCFCheckFunctionVA: nil,
                guardCFFunctionTableVA: nil,
                guardCFFunctionCount: 0,
                guardFlagsRaw: 0,
                guardFlagsDecoded: [],
                warnings: ["Load Config directory RVA 0x\(String(dir.rvaOrOffset, radix: 16)) could not be mapped."]
            )
        }

        let structSize = readU32(ctx.data, at: off) ?? 0
        let available = min(Int(structSize), ctx.data.count - off)
        var warnings: [String] = []
        if Int(structSize) > ctx.data.count - off {
            warnings.append("Load Config struct size (\(structSize)) exceeds remaining file bytes.")
        }

        var securityCookieVA: String?
        var seHandlerTableVA: String?
        var seHandlerCount: UInt64 = 0
        var guardCFCheckVA: String?
        var guardCFTableVA: String?
        var guardCFCount: UInt64 = 0
        var guardFlagsRaw: UInt32 = 0

        if ctx.isPE32Plus {
            if available >= 96, let v = readU64(ctx.data, at: off + 88), v != 0 {
                securityCookieVA = String(format: "0x%llx", v)
            }
            if available >= 112 {
                if let t = readU64(ctx.data, at: off + 96), t != 0 {
                    seHandlerTableVA = String(format: "0x%llx", t)
                }
                seHandlerCount = readU64(ctx.data, at: off + 104) ?? 0
            }
            if available >= 148 {
                if let chk = readU64(ctx.data, at: off + 112), chk != 0 {
                    guardCFCheckVA = String(format: "0x%llx", chk)
                }
                if let tbl = readU64(ctx.data, at: off + 128), tbl != 0 {
                    guardCFTableVA = String(format: "0x%llx", tbl)
                }
                guardCFCount = readU64(ctx.data, at: off + 136) ?? 0
                guardFlagsRaw = readU32(ctx.data, at: off + 144) ?? 0
            }
        } else {
            if available >= 64, let v = readU32(ctx.data, at: off + 60), v != 0 {
                securityCookieVA = String(format: "0x%x", v)
            }
            if available >= 72 {
                if let t = readU32(ctx.data, at: off + 64), t != 0 {
                    seHandlerTableVA = String(format: "0x%x", t)
                }
                seHandlerCount = UInt64(readU32(ctx.data, at: off + 68) ?? 0)
            }
            if available >= 92 {
                if let chk = readU32(ctx.data, at: off + 72), chk != 0 {
                    guardCFCheckVA = String(format: "0x%x", chk)
                }
                if let tbl = readU32(ctx.data, at: off + 80), tbl != 0 {
                    guardCFTableVA = String(format: "0x%x", tbl)
                }
                guardCFCount = UInt64(readU32(ctx.data, at: off + 84) ?? 0)
                guardFlagsRaw = readU32(ctx.data, at: off + 88) ?? 0
            }
        }

        return PELoadConfigReport(
            present: true,
            directoryRVA: dir.rvaOrOffset,
            directorySize: dir.size,
            structSize: structSize,
            isPE32Plus: ctx.isPE32Plus,
            securityCookieVA: securityCookieVA,
            seHandlerTableVA: seHandlerTableVA,
            seHandlerCount: seHandlerCount,
            guardCFCheckFunctionVA: guardCFCheckVA,
            guardCFFunctionTableVA: guardCFTableVA,
            guardCFFunctionCount: guardCFCount,
            guardFlagsRaw: guardFlagsRaw,
            guardFlagsDecoded: decodeGuardFlags(guardFlagsRaw),
            warnings: warnings
        )
    }

    // MARK: - Authenticode Certificates (Directory Index 4 — File Offset, NOT RVA)

    private static func parseCertificates(ctx: ParsedPEContext, maxItems: Int) -> PECertificatesReport {
        let dir = ctx.directory(at: 4)
        guard dir.rvaOrOffset != 0, dir.size > 0 else {
            return PECertificatesReport(
                present: false,
                securityDirectoryFileOffset: 0,
                securityDirectorySize: 0,
                certificates: [],
                warnings: []
            )
        }
        let startOff = Int(dir.rvaOrOffset)
        let endOff = min(startOff + Int(dir.size), ctx.data.count)
        var warnings: [String] = []
        if startOff >= ctx.data.count || startOff + Int(dir.size) > ctx.data.count {
            warnings.append("Security directory range [\(startOff), \(startOff + Int(dir.size))) exceeds file size (\(ctx.data.count)).")
        }

        var certs: [PEAuthenticodeCertificateSummary] = []
        var cursor = startOff
        var idx = 0
        while cursor + 8 <= endOff && certs.count < maxItems {
            let dwLength = readU32(ctx.data, at: cursor) ?? 0
            let wRevision = readU16(ctx.data, at: cursor + 4) ?? 0
            let wCertType = readU16(ctx.data, at: cursor + 6) ?? 0
            guard dwLength >= 8 else {
                warnings.append("WIN_CERTIFICATE at offset \(cursor) has invalid dwLength=\(dwLength).")
                break
            }
            let payloadStart = cursor + 8
            let payloadEnd = min(cursor + Int(dwLength), endOff)
            let payload = ctx.data.subdata(in: payloadStart..<payloadEnd)
            let digest = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()

            certs.append(PEAuthenticodeCertificateSummary(
                index: idx,
                fileOffset: UInt32(cursor),
                length: dwLength,
                revision: certRevisionName(wRevision),
                certificateType: certTypeName(wCertType),
                payloadSize: payload.count,
                payloadSHA256: digest,
                detectedOIDs: detectAuthenticodeOIDs(in: payload),
                printableHints: extractPrintableHints(in: payload, limit: 16)
            ))

            idx += 1
            // WIN_CERTIFICATE entries are 8-byte aligned
            let alignedLen = (Int(dwLength) + 7) & ~7
            if alignedLen <= 0 { break }
            cursor += alignedLen
        }

        return PECertificatesReport(
            present: true,
            securityDirectoryFileOffset: dir.rvaOrOffset,
            securityDirectorySize: dir.size,
            certificates: certs,
            warnings: warnings
        )
    }

    // MARK: - Helpers

    private static func machineName(_ raw: UInt16) -> String {
        switch raw {
        case 0x014C: return "x86 (0x014c)"
        case 0x8664: return "x86_64 (0x8664)"
        case 0xAA64: return "arm64 (0xaa64)"
        case 0x01C4: return "armnt (0x01c4)"
        default: return String(format: "unknown (0x%04x)", raw)
        }
    }

    private static func resourceTypeName(_ id: UInt32) -> String {
        switch id {
        case 1: return "RT_CURSOR"
        case 2: return "RT_BITMAP"
        case 3: return "RT_ICON"
        case 4: return "RT_MENU"
        case 5: return "RT_DIALOG"
        case 6: return "RT_STRING"
        case 9: return "RT_ACCELERATOR"
        case 10: return "RT_RCDATA"
        case 12: return "RT_GROUP_CURSOR"
        case 14: return "RT_GROUP_ICON"
        case 16: return "RT_VERSION"
        case 24: return "RT_MANIFEST"
        default: return "RT_#\(id)"
        }
    }

    private static func decodeGuardFlags(_ flags: UInt32) -> [String] {
        let table: [(UInt32, String)] = [
            (0x0000_0100, "CF_INSTRUMENTED"),
            (0x0000_0200, "CFW_INSTRUMENTED"),
            (0x0000_0400, "CF_FUNCTION_TABLE_PRESENT"),
            (0x0000_0800, "SECURITY_COOKIE_UNUSED"),
            (0x0000_1000, "PROTECT_DELAYLOAD_IAT"),
            (0x0000_2000, "DELAYLOAD_IAT_IN_ITS_OWN_SECTION"),
            (0x0000_4000, "CF_EXPORT_SUPPRESSION_INFO_PRESENT"),
            (0x0000_8000, "CF_ENABLE_EXPORT_SUPPRESSION"),
            (0x0001_0000, "CF_LONGJUMP_TABLE_PRESENT"),
            (0x0002_0000, "RF_INSTRUMENTED"),
            (0x0004_0000, "RF_ENABLE"),
            (0x0010_0000, "EH_CONTINUATION_TABLE_PRESENT"),
            (0x0080_0000, "XFG_ENABLED"),
            (0x0200_0000, "CASTGUARD_PRESENT")
        ]
        return table.compactMap { (flags & $0.0) != 0 ? $0.1 : nil }
    }

    private static func certRevisionName(_ rev: UInt16) -> String {
        switch rev {
        case 0x0100: return "WIN_CERT_REVISION_1_0 (0x0100)"
        case 0x0200: return "WIN_CERT_REVISION_2_0 (0x0200)"
        default: return String(format: "0x%04x", rev)
        }
    }

    private static func certTypeName(_ type: UInt16) -> String {
        switch type {
        case 1: return "WIN_CERT_TYPE_X509"
        case 2: return "WIN_CERT_TYPE_PKCS_SIGNED_DATA"
        case 3: return "WIN_CERT_TYPE_RESERVED_1"
        case 4: return "WIN_CERT_TYPE_TS_STACK_SIGNED"
        default: return "UNKNOWN(\(type))"
        }
    }

    private static func detectAuthenticodeOIDs(in data: Data) -> [String] {
        let known: [(String, [UInt8])] = [
            ("1.2.840.113549.1.7.2 (PKCS#7 signedData)", [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]),
            ("1.3.6.1.4.1.311.2.1.4 (SPC_INDIRECT_DATA)", [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04]),
            ("2.16.840.1.101.3.4.2.1 (SHA-256)", [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])
        ]
        return known.compactMap { label, bytes in
            data.range(of: Data(bytes)) != nil ? label : nil
        }
    }

    private static func extractPrintableHints(in data: Data, limit: Int) -> [String] {
        var results: [String] = []
        var current: [UInt8] = []
        let scanBound = min(data.count, 16_384)
        for i in 0..<scanBound {
            let b = data[i]
            if b >= 0x20 && b <= 0x7E {
                current.append(b)
            } else {
                if current.count >= 5, let s = String(bytes: current, encoding: .ascii) {
                    let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
                    if trimmed.count >= 5, !results.contains(trimmed) {
                        results.append(trimmed)
                        if results.count >= limit { break }
                    }
                }
                current.removeAll(keepingCapacity: true)
            }
        }
        if results.count < limit, current.count >= 5, let s = String(bytes: current, encoding: .ascii) {
            let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.count >= 5, !results.contains(trimmed) {
                results.append(trimmed)
            }
        }
        return results
    }

    private static func readU16(_ data: Data, at offset: Int) -> UInt16? {
        guard offset >= 0, offset + 2 <= data.count else { return nil }
        return UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func readU32(_ data: Data, at offset: Int) -> UInt32? {
        guard offset >= 0, offset + 4 <= data.count else { return nil }
        return UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    private static func readU64(_ data: Data, at offset: Int) -> UInt64? {
        guard let lo = readU32(data, at: offset), let hi = readU32(data, at: offset + 4) else {
            return nil
        }
        return UInt64(lo) | (UInt64(hi) << 32)
    }
}
