import Foundation
import CryptoKit

// MARK: - Linux/Unix ELF Read-Only Static Analyzer (Task 218)

struct ELFSectionInfo: Codable, Equatable, Sendable {
    var name: String
    var type: String
    var address: UInt64
    var offset: UInt64
    var size: UInt64
    var flags: UInt64
    var permissions: String
    var entropy: Double
}

struct ELFSegmentInfo: Codable, Equatable, Sendable {
    var type: String
    var offset: UInt64
    var virtualAddress: UInt64
    var fileSize: UInt64
    var memorySize: UInt64
    var permissions: String
}

struct ELFReport: Codable, Equatable, Sendable {
    var targetName: String
    var format: String
    var sha256: String
    var bytes: Int64
    var is64Bit: Bool
    var isLittleEndian: Bool
    var architecture: String
    var machineRaw: UInt16
    var eFlags: UInt32 = 0
    var architectureFlags: [String] = []
    var elfType: String
    var osABI: String
    var entryPoint: UInt64
    var interpreter: String?
    var soname: String?
    var runpaths: [String]
    var neededLibraries: [String]
    var securityMitigations: [String]
    var segments: [ELFSegmentInfo]
    var sections: [ELFSectionInfo]
    var exportedSymbols: [String]
    var importedSymbols: [String]
    var sampleStrings: [String]
    var provenance: String
    var missingDependencies: [String]
    var supportBoundaries: [String]
    var warnings: [String]
}

enum ELFAnalyzerError: LocalizedError, Equatable {
    case unreadableFile(String)
    case invalidHeader(String)
    case boundsExceeded(String)

    var errorDescription: String? {
        switch self {
        case .unreadableFile(let msg): return "无法读取 ELF 目标：\(msg)"
        case .invalidHeader(let msg): return "无效的 ELF 头：\(msg)"
        case .boundsExceeded(let msg): return "ELF 结构越界或已截断：\(msg)"
        }
    }
}

struct ELFAnalyzer {
    static let parserProvenance = "unbin.builtin.elf-static/1.0 (pure-swift-readonly)"
    static let maxSections = 512
    static let maxSegments = 128
    static let maxSymbols = 2048
    static let maxSampleStrings = 200

    /// Cheap, bounds-checked check for a structurally valid ELF32 (>=52B) or ELF64 (>=64B) header.
    static func isValidELFHeader(at url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
              !isDirectory.boolValue else { return false }
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 64), header.count >= 52 else { return false }
        guard header[0] == 0x7f, header[1] == 0x45, header[2] == 0x4c, header[3] == 0x46 else { return false }
        let eiClass = header[4]
        let eiData = header[5]
        let eiVersion = header[6]
        guard (eiClass == 1 || eiClass == 2), (eiData == 1 || eiData == 2), eiVersion == 1 else { return false }
        if eiClass == 2 && header.count < 64 { return false }
        return true
    }

    static func inspectELF(at url: URL) throws -> ELFReport {
        guard FileManager.default.fileExists(atPath: url.path),
              FileManager.default.isReadableFile(atPath: url.path) else {
            throw ELFAnalyzerError.unreadableFile(url.lastPathComponent)
        }
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        return try parseELF(data, targetName: url.lastPathComponent)
    }

    static func parseELF(_ data: Data, targetName: String) throws -> ELFReport {
        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        guard data.count >= 52 else {
            throw ELFAnalyzerError.invalidHeader("文件长度 \(data.count) 小于最小 ELF32 头 52 字节")
        }
        guard data[0] == 0x7f, data[1] == 0x45, data[2] == 0x4c, data[3] == 0x46 else {
            throw ELFAnalyzerError.invalidHeader("缺少 \\x7fELF 魔数")
        }

        let eiClass = data[4]
        let eiData = data[5]
        let eiVersion = data[6]
        let eiOSABI = data[7]

        guard eiClass == 1 || eiClass == 2 else {
            throw ELFAnalyzerError.invalidHeader("不支持的 ELF 类别 ei_class=\(eiClass)")
        }
        guard eiData == 1 || eiData == 2 else {
            throw ELFAnalyzerError.invalidHeader("不支持的 ELF 字节序 ei_data=\(eiData)")
        }
        guard eiVersion == 1 else {
            throw ELFAnalyzerError.invalidHeader("不支持的 ELF 版本 ei_version=\(eiVersion)")
        }

        let is64Bit = (eiClass == 2)
        let isLE = (eiData == 1)
        let minHeaderSize = is64Bit ? 64 : 52
        guard data.count >= minHeaderSize else {
            throw ELFAnalyzerError.invalidHeader("文件长度 \(data.count) 小于 ELF\(is64Bit ? "64" : "32") 头最小长度 \(minHeaderSize)")
        }

        let eType = readUInt16(data, at: 16, le: isLE)
        let eMachine = readUInt16(data, at: 18, le: isLE)
        let entryPoint: UInt64
        let phOff: UInt64
        let shOff: UInt64
        let eFlags: UInt32
        let phEntSize: UInt16
        let phNum: UInt16
        let shEntSize: UInt16
        let shNum: UInt16
        let shStrNdx: UInt16

        if is64Bit {
            entryPoint = readUInt64(data, at: 24, le: isLE)
            phOff = readUInt64(data, at: 32, le: isLE)
            shOff = readUInt64(data, at: 40, le: isLE)
            eFlags = readUInt32(data, at: 48, le: isLE)
            phEntSize = readUInt16(data, at: 54, le: isLE)
            phNum = readUInt16(data, at: 56, le: isLE)
            shEntSize = readUInt16(data, at: 58, le: isLE)
            shNum = readUInt16(data, at: 60, le: isLE)
            shStrNdx = readUInt16(data, at: 62, le: isLE)
        } else {
            entryPoint = UInt64(readUInt32(data, at: 24, le: isLE))
            phOff = UInt64(readUInt32(data, at: 28, le: isLE))
            shOff = UInt64(readUInt32(data, at: 32, le: isLE))
            eFlags = readUInt32(data, at: 36, le: isLE)
            phEntSize = readUInt16(data, at: 42, le: isLE)
            phNum = readUInt16(data, at: 44, le: isLE)
            shEntSize = readUInt16(data, at: 46, le: isLE)
            shNum = readUInt16(data, at: 48, le: isLE)
            shStrNdx = readUInt16(data, at: 50, le: isLE)
        }

        var warnings: [String] = []
        let archName = machineName(eMachine, is64Bit: is64Bit)
        let archFlags = decodeArchitectureFlags(machine: eMachine, eFlags: eFlags)
        if archName == "unknown" {
            warnings.append("未识别的 ELF e_machine=0x\(String(format: "%04x", eMachine))")
        }

        // Parse Program Headers
        var segments: [ELFSegmentInfo] = []
        var interpreter: String?
        var hasGnuStack = false
        var gnuStackExecutable = false
        var hasGnuRelro = false

        let expectedPhEntSize = is64Bit ? 56 : 32
        if phNum > 0 && phOff > 0 {
            if Int(phEntSize) < expectedPhEntSize {
                warnings.append("ELF Program Header 条目大小异常：\(phEntSize)")
            } else {
                let count = min(Int(phNum), maxSegments)
                if Int(phNum) > maxSegments {
                    warnings.append("Program Header 数量 \(phNum) 超过上限，仅解析前 \(maxSegments) 项。")
                }
                for i in 0..<count {
                    let base64 = phOff &+ UInt64(i) &* UInt64(phEntSize)
                    guard base64 <= UInt64(data.count), Int(base64) + expectedPhEntSize <= data.count else {
                        warnings.append("Program Header #\(i) 越界，已停止解析后续段。")
                        break
                    }
                    let base = Int(base64)
                    let pType = readUInt32(data, at: base, le: isLE)
                    let pFlags: UInt32
                    let pOffset: UInt64
                    let pVaddr: UInt64
                    let pFilesz: UInt64
                    let pMemsz: UInt64
                    if is64Bit {
                        pFlags = readUInt32(data, at: base + 4, le: isLE)
                        pOffset = readUInt64(data, at: base + 8, le: isLE)
                        pVaddr = readUInt64(data, at: base + 16, le: isLE)
                        pFilesz = readUInt64(data, at: base + 32, le: isLE)
                        pMemsz = readUInt64(data, at: base + 40, le: isLE)
                    } else {
                        pOffset = UInt64(readUInt32(data, at: base + 4, le: isLE))
                        pVaddr = UInt64(readUInt32(data, at: base + 8, le: isLE))
                        pFilesz = UInt64(readUInt32(data, at: base + 16, le: isLE))
                        pMemsz = UInt64(readUInt32(data, at: base + 20, le: isLE))
                        pFlags = readUInt32(data, at: base + 24, le: isLE)
                    }

                    let perms = formatSegmentPermissions(pFlags)
                    segments.append(ELFSegmentInfo(
                        type: segmentTypeName(pType),
                        offset: pOffset,
                        virtualAddress: pVaddr,
                        fileSize: pFilesz,
                        memorySize: pMemsz,
                        permissions: perms
                    ))

                    if pType == 3 && pFilesz > 0 && pOffset + pFilesz <= UInt64(data.count) { // PT_INTERP
                        let slice = data[Int(pOffset)..<Int(pOffset + min(pFilesz, 512))]
                        if let interp = readNullTerminatedUTF8(slice, at: 0), !interp.isEmpty {
                            interpreter = interp
                        }
                    } else if pType == 0x6474e551 { // PT_GNU_STACK
                        hasGnuStack = true
                        gnuStackExecutable = (pFlags & 0x1) != 0
                    } else if pType == 0x6474e552 { // PT_GNU_RELRO
                        hasGnuRelro = true
                    }
                }
            }
        }

        // Parse Section Headers
        struct RawSection {
            var nameOffset: UInt32
            var type: UInt32
            var flags: UInt64
            var addr: UInt64
            var offset: UInt64
            var size: UInt64
            var link: UInt32
            var entSize: UInt64
        }

        var rawSections: [RawSection] = []
        let expectedShEntSize = is64Bit ? 64 : 40
        if shNum > 0 && shOff > 0 {
            if Int(shEntSize) < expectedShEntSize {
                warnings.append("ELF Section Header 条目大小异常：\(shEntSize)")
            } else {
                let count = min(Int(shNum), maxSections)
                if Int(shNum) > maxSections {
                    warnings.append("Section Header 数量 \(shNum) 超过上限，仅解析前 \(maxSections) 项。")
                }
                for i in 0..<count {
                    let base64 = shOff &+ UInt64(i) &* UInt64(shEntSize)
                    guard base64 <= UInt64(data.count), Int(base64) + expectedShEntSize <= data.count else {
                        warnings.append("Section Header #\(i) 越界，已停止解析后续节。")
                        break
                    }
                    let base = Int(base64)
                    if is64Bit {
                        rawSections.append(RawSection(
                            nameOffset: readUInt32(data, at: base, le: isLE),
                            type: readUInt32(data, at: base + 4, le: isLE),
                            flags: readUInt64(data, at: base + 8, le: isLE),
                            addr: readUInt64(data, at: base + 16, le: isLE),
                            offset: readUInt64(data, at: base + 24, le: isLE),
                            size: readUInt64(data, at: base + 32, le: isLE),
                            link: readUInt32(data, at: base + 40, le: isLE),
                            entSize: readUInt64(data, at: base + 56, le: isLE)
                        ))
                    } else {
                        rawSections.append(RawSection(
                            nameOffset: readUInt32(data, at: base, le: isLE),
                            type: readUInt32(data, at: base + 4, le: isLE),
                            flags: UInt64(readUInt32(data, at: base + 8, le: isLE)),
                            addr: UInt64(readUInt32(data, at: base + 12, le: isLE)),
                            offset: UInt64(readUInt32(data, at: base + 16, le: isLE)),
                            size: UInt64(readUInt32(data, at: base + 20, le: isLE)),
                            link: readUInt32(data, at: base + 24, le: isLE),
                            entSize: UInt64(readUInt32(data, at: base + 36, le: isLE))
                        ))
                    }
                }
            }
        }

        // Resolve .shstrtab
        var shstrData: Data?
        if Int(shStrNdx) < rawSections.count {
            let shstr = rawSections[Int(shStrNdx)]
            if shstr.offset <= UInt64(data.count), shstr.size <= UInt64(data.count) - shstr.offset {
                shstrData = data.subdata(in: Int(shstr.offset)..<Int(shstr.offset + shstr.size))
            }
        }

        var sections: [ELFSectionInfo] = []
        for (idx, raw) in rawSections.enumerated() {
            let name: String
            if let shstrData, let resolved = readNullTerminatedUTF8(shstrData, at: Int(raw.nameOffset)) {
                name = resolved.isEmpty && idx == 0 ? "(null)" : resolved
            } else {
                name = idx == 0 ? "(null)" : "section_\(idx)"
            }
            var entropy = 0.0
            if raw.type != 8 && raw.size > 0 && raw.offset <= UInt64(data.count) { // != SHT_NOBITS
                let end = min(UInt64(data.count), raw.offset + min(raw.size, 4 * 1024 * 1024))
                if end > raw.offset {
                    entropy = shannonEntropy(data[Int(raw.offset)..<Int(end)])
                }
            }
            if entropy > 7.2 && raw.size >= 4096 {
                warnings.append("节 \(name) 信息熵较高（\(String(format: "%.2f", entropy))），可能经过压缩、加壳或加密。")
            }
            sections.append(ELFSectionInfo(
                name: name,
                type: sectionTypeName(raw.type),
                address: raw.addr,
                offset: raw.offset,
                size: raw.size,
                flags: raw.flags,
                permissions: formatSectionPermissions(raw.flags),
                entropy: (entropy * 100).rounded() / 100
            ))
        }

        // Parse SHT_DYNAMIC (DT_NEEDED, DT_SONAME, DT_RPATH/DT_RUNPATH, BIND_NOW, PIE)
        var neededLibraries: [String] = []
        var soname: String?
        var runpaths: [String] = []
        var hasBindNow = false
        var hasPieFlag = false

        for raw in rawSections where raw.type == 6 { // SHT_DYNAMIC
            guard Int(raw.link) < rawSections.count else { continue }
            let strSec = rawSections[Int(raw.link)]
            guard strSec.offset <= UInt64(data.count), strSec.size <= UInt64(data.count) - strSec.offset else { continue }
            let dynstr = data.subdata(in: Int(strSec.offset)..<Int(strSec.offset + strSec.size))

            let entSize = is64Bit ? 16 : 8
            guard raw.offset <= UInt64(data.count), raw.size <= UInt64(data.count) - raw.offset else { continue }
            let count = min(Int(raw.size) / entSize, 512)
            for i in 0..<count {
                let off = Int(raw.offset) + i * entSize
                let tag: Int64
                let val: UInt64
                if is64Bit {
                    tag = Int64(bitPattern: readUInt64(data, at: off, le: isLE))
                    val = readUInt64(data, at: off + 8, le: isLE)
                } else {
                    tag = Int64(Int32(bitPattern: readUInt32(data, at: off, le: isLE)))
                    val = UInt64(readUInt32(data, at: off + 4, le: isLE))
                }
                if tag == 0 { break } // DT_NULL
                switch tag {
                case 1: // DT_NEEDED
                    if let s = readNullTerminatedUTF8(dynstr, at: Int(val)), !s.isEmpty, !neededLibraries.contains(s) {
                        neededLibraries.append(s)
                    }
                case 14: // DT_SONAME
                    if let s = readNullTerminatedUTF8(dynstr, at: Int(val)), !s.isEmpty {
                        soname = s
                    }
                case 15, 29: // DT_RPATH, DT_RUNPATH
                    if let s = readNullTerminatedUTF8(dynstr, at: Int(val)), !s.isEmpty, !runpaths.contains(s) {
                        runpaths.append(s)
                    }
                case 24: // DT_BIND_NOW
                    hasBindNow = true
                case 30: // DT_FLAGS
                    if (val & 0x8) != 0 { hasBindNow = true } // DF_BIND_NOW
                case 0x6ffffffb: // DT_FLAGS_1
                    if (val & 0x1) != 0 { hasBindNow = true } // DF_1_NOW
                    if (val & 0x08000000) != 0 { hasPieFlag = true } // DF_1_PIE
                default:
                    break
                }
            }
        }

        // Parse SHT_SYMTAB (2) and SHT_DYNSYM (11)
        var exportedSet = Set<String>()
        var importedSet = Set<String>()
        for raw in rawSections where raw.type == 2 || raw.type == 11 {
            guard Int(raw.link) < rawSections.count else { continue }
            let strSec = rawSections[Int(raw.link)]
            guard strSec.offset <= UInt64(data.count), strSec.size <= UInt64(data.count) - strSec.offset else { continue }
            let strtab = data.subdata(in: Int(strSec.offset)..<Int(strSec.offset + strSec.size))

            let entSize = max(Int(raw.entSize), is64Bit ? 24 : 16)
            guard raw.offset <= UInt64(data.count), raw.size <= UInt64(data.count) - raw.offset else { continue }
            let count = min(Int(raw.size) / entSize, maxSymbols)
            for i in 0..<count {
                let off = Int(raw.offset) + i * entSize
                guard off + entSize <= data.count else { break }
                let stName = readUInt32(data, at: off, le: isLE)
                let stShndx: UInt16
                if is64Bit {
                    stShndx = readUInt16(data, at: off + 6, le: isLE)
                } else {
                    stShndx = readUInt16(data, at: off + 14, le: isLE)
                }
                guard stName > 0, let name = readNullTerminatedUTF8(strtab, at: Int(stName)), !name.isEmpty else { continue }
                if stShndx == 0 { // SHN_UNDEF
                    importedSet.insert(name)
                } else {
                    exportedSet.insert(name)
                }
            }
        }

        let exportedSymbols = exportedSet.sorted()
        let importedSymbols = importedSet.sorted()

        // Security mitigations
        var mitigations: [String] = []
        if eType == 3 && (hasPieFlag || interpreter != nil) {
            mitigations.append("PIE")
        }
        if hasGnuStack && !gnuStackExecutable {
            mitigations.append("NX")
        }
        if hasGnuRelro {
            mitigations.append(hasBindNow ? "Full RELRO" : "Partial RELRO")
        }
        if importedSet.contains("__stack_chk_fail") || importedSet.contains("__stack_chk_guard") {
            mitigations.append("Stack Canary")
        }

        let sampleStrings = extractSampleStrings(from: data, limit: maxSampleStrings)

        let supportBoundaries = [
            "Read-only ELF32/ELF64 static analysis (headers, segments, sections, entropy, dynamic dependencies, symbols, security mitigations).",
            "Target ELF binary is never executed on macOS host.",
            "Native Linux rebuild, dynamic tracing, and automatic unpacking are not supported in this static backend."
        ]

        return ELFReport(
            targetName: targetName,
            format: is64Bit ? "ELF64" : "ELF32",
            sha256: sha256,
            bytes: Int64(data.count),
            is64Bit: is64Bit,
            isLittleEndian: isLE,
            architecture: archName,
            machineRaw: eMachine,
            eFlags: eFlags,
            architectureFlags: archFlags,
            elfType: elfTypeName(eType),
            osABI: osABIName(eiOSABI),
            entryPoint: entryPoint,
            interpreter: interpreter,
            soname: soname,
            runpaths: runpaths,
            neededLibraries: neededLibraries,
            securityMitigations: mitigations,
            segments: segments,
            sections: sections,
            exportedSymbols: exportedSymbols,
            importedSymbols: importedSymbols,
            sampleStrings: sampleStrings,
            provenance: parserProvenance,
            missingDependencies: [],
            supportBoundaries: supportBoundaries,
            warnings: warnings
        )
    }

    static func toFileFacts(_ report: ELFReport) -> FileFacts {
        var warnings = report.warnings
        warnings.append(contentsOf: report.supportBoundaries.map { "支持边界：\($0)" })

        var summary: [String: String] = [
            "ELFType": report.elfType,
            "OSABI": report.osABI,
            "Endianness": report.isLittleEndian ? "little" : "big",
            "EntryPoint": String(format: "0x%llx", report.entryPoint),
            "Provenance": report.provenance,
            "Mitigations": report.securityMitigations.isEmpty ? "none_detected" : report.securityMitigations.joined(separator: ", ")
        ]
        if let interp = report.interpreter {
            summary["Interpreter"] = interp
        }
        if let soname = report.soname {
            summary["SONAME"] = soname
        }
        if report.eFlags != 0 {
            summary["EFlags"] = String(format: "0x%x", report.eFlags)
        }
        if !report.architectureFlags.isEmpty {
            summary["ArchFlags"] = report.architectureFlags.joined(separator: ", ")
        }

        var combinedSymbols: [String] = []
        combinedSymbols.append(contentsOf: report.exportedSymbols.prefix(500))
        combinedSymbols.append(contentsOf: report.importedSymbols.prefix(500).map { "import:\($0)" })

        let sectionDescriptions = report.sections.map {
            "\($0.name) (\($0.type), \($0.permissions), size=\($0.size), entropy=\(String(format: "%.2f", $0.entropy)))"
        }

        return FileFacts(
            name: report.targetName,
            format: report.format,
            platform: "Linux/Unix (\(report.architecture))",
            bundleIdentifier: report.soname,
            architectures: [report.architecture],
            bytes: report.bytes,
            sha256: report.sha256,
            executableSHA256: report.sha256,
            imageUUID: nil,
            entryFileOffset: report.entryPoint,
            encrypted: nil,
            dependencies: report.neededLibraries,
            resources: sectionDescriptions,
            symbols: combinedSymbols,
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            objectiveCCategories: [],
            objectiveCProtocols: [],
            swiftTypes: [],
            loadCommands: report.segments.map { "\($0.type) \($0.permissions)" },
            entitlements: [:],
            infoPlistSummary: summary,
            warnings: warnings
        )
    }

    // MARK: - Helpers

    private static func readUInt16(_ data: Data, at offset: Int, le: Bool) -> UInt16 {
        let b0 = UInt16(data[offset])
        let b1 = UInt16(data[offset + 1])
        return le ? (b0 | (b1 << 8)) : ((b0 << 8) | b1)
    }

    private static func readUInt32(_ data: Data, at offset: Int, le: Bool) -> UInt32 {
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1])
        let b2 = UInt32(data[offset + 2])
        let b3 = UInt32(data[offset + 3])
        return le
            ? (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
            : ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
    }

    private static func readUInt64(_ data: Data, at offset: Int, le: Bool) -> UInt64 {
        let lo = UInt64(readUInt32(data, at: offset, le: le))
        let hi = UInt64(readUInt32(data, at: offset + 4, le: le))
        return le ? (lo | (hi << 32)) : ((lo << 32) | hi)
    }

    private static func readNullTerminatedUTF8(_ data: Data, at offset: Int) -> String? {
        guard offset >= 0, offset < data.count else { return nil }
        let start = data.startIndex + offset
        let maxEnd = min(data.endIndex, start + 512)
        var end = start
        while end < maxEnd && data[end] != 0 {
            end += 1
        }
        return String(data: data[start..<end], encoding: .utf8)
    }

    private static func machineName(_ machine: UInt16, is64Bit: Bool) -> String {
        switch machine {
        case 3: return "x86"
        case 8: return is64Bit ? "mips64" : "mips"
        case 20: return "ppc"
        case 21: return "ppc64"
        case 40: return "arm32"
        case 62: return "x86_64"
        case 183: return "arm64"
        case 243: return is64Bit ? "riscv64" : "riscv32"
        case 258: return is64Bit ? "loongarch64" : "loongarch32"
        default: return "unknown"
        }
    }

    private static func decodeArchitectureFlags(machine: UInt16, eFlags: UInt32) -> [String] {
        var flags: [String] = []
        switch machine {
        case 243: // EM_RISCV
            if (eFlags & 0x0001) != 0 { flags.append("RVC") }
            switch eFlags & 0x0006 {
            case 0x0000: flags.append("float_abi=soft")
            case 0x0002: flags.append("float_abi=single")
            case 0x0004: flags.append("float_abi=double")
            case 0x0006: flags.append("float_abi=quad")
            default: break
            }
            if (eFlags & 0x0008) != 0 { flags.append("RVE") }
            if (eFlags & 0x0010) != 0 { flags.append("TSO") }
        case 8: // EM_MIPS
            if (eFlags & 0x0002) != 0 { flags.append("PIC") }
            if (eFlags & 0x0004) != 0 { flags.append("CPIC") }
            if (eFlags & 0x0020) != 0 { flags.append("ABI2") }
            let isa = (eFlags >> 28) & 0xf
            if isa != 0 { flags.append(String(format: "MIPS_ARCH=0x%x", isa)) }
        case 258: // EM_LOONGARCH
            switch eFlags & 0x0007 {
            case 0x0001: flags.append("ABI_SOFT_FLOAT")
            case 0x0002: flags.append("ABI_SINGLE_FLOAT")
            case 0x0003: flags.append("ABI_DOUBLE_FLOAT")
            default: break
            }
        default:
            break
        }
        return flags
    }

    private static func elfTypeName(_ type: UInt16) -> String {
        switch type {
        case 1: return "ET_REL"
        case 2: return "ET_EXEC"
        case 3: return "ET_DYN"
        case 4: return "ET_CORE"
        default: return "ET_UNKNOWN(\(type))"
        }
    }

    private static func osABIName(_ abi: UInt8) -> String {
        switch abi {
        case 0: return "UNIX - System V"
        case 3: return "UNIX - GNU/Linux"
        case 9: return "UNIX - FreeBSD"
        default: return "OSABI(\(abi))"
        }
    }

    private static func segmentTypeName(_ type: UInt32) -> String {
        switch type {
        case 0: return "PT_NULL"
        case 1: return "PT_LOAD"
        case 2: return "PT_DYNAMIC"
        case 3: return "PT_INTERP"
        case 4: return "PT_NOTE"
        case 6: return "PT_PHDR"
        case 7: return "PT_TLS"
        case 0x6474e550: return "PT_GNU_EH_FRAME"
        case 0x6474e551: return "PT_GNU_STACK"
        case 0x6474e552: return "PT_GNU_RELRO"
        default: return String(format: "PT_0x%x", type)
        }
    }

    private static func sectionTypeName(_ type: UInt32) -> String {
        switch type {
        case 0: return "SHT_NULL"
        case 1: return "SHT_PROGBITS"
        case 2: return "SHT_SYMTAB"
        case 3: return "SHT_STRTAB"
        case 4: return "SHT_RELA"
        case 6: return "SHT_DYNAMIC"
        case 7: return "SHT_NOTE"
        case 8: return "SHT_NOBITS"
        case 9: return "SHT_REL"
        case 11: return "SHT_DYNSYM"
        default: return String(format: "SHT_0x%x", type)
        }
    }

    private static func formatSegmentPermissions(_ flags: UInt32) -> String {
        let r = (flags & 0x4) != 0 ? "r" : "-"
        let w = (flags & 0x2) != 0 ? "w" : "-"
        let x = (flags & 0x1) != 0 ? "x" : "-"
        return "\(r)\(w)\(x)"
    }

    private static func formatSectionPermissions(_ flags: UInt64) -> String {
        let r = (flags & 0x2) != 0 ? "r" : "-" // SHF_ALLOC
        let w = (flags & 0x1) != 0 ? "w" : "-" // SHF_WRITE
        let x = (flags & 0x4) != 0 ? "x" : "-" // SHF_EXECINSTR
        return "\(r)\(w)\(x)"
    }

    private static func shannonEntropy(_ slice: Data) -> Double {
        guard !slice.isEmpty else { return 0.0 }
        var counts = [Int](repeating: 0, count: 256)
        for byte in slice {
            counts[Int(byte)] += 1
        }
        let total = Double(slice.count)
        var entropy = 0.0
        for count in counts where count > 0 {
            let p = Double(count) / total
            entropy -= p * log2(p)
        }
        return entropy
    }

    private static func extractSampleStrings(from data: Data, limit: Int) -> [String] {
        var results: [String] = []
        var current: [UInt8] = []
        let scanLimit = min(data.count, 512 * 1024)
        for i in 0..<scanLimit {
            let b = data[i]
            if b >= 0x20 && b <= 0x7e {
                current.append(b)
            } else {
                if current.count >= 6 {
                    if let s = String(bytes: current, encoding: .ascii) {
                        results.append(s)
                        if results.count >= limit { break }
                    }
                }
                current.removeAll(keepingCapacity: true)
            }
        }
        if results.count < limit && current.count >= 6, let s = String(bytes: current, encoding: .ascii) {
            results.append(s)
        }
        return results
    }
}
