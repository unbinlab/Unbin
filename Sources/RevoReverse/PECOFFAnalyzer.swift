import Foundation
import CryptoKit

// MARK: - Windows PE/COFF Read-Only Static Analyzer (Task 217)

struct PESectionInfo: Codable, Equatable, Sendable {
    var name: String
    var virtualAddress: UInt32
    var virtualSize: UInt32
    var rawDataOffset: UInt32
    var rawDataSize: UInt32
    var characteristics: UInt32
    var permissions: String
    var entropy: Double
}

struct PEImportDLL: Codable, Equatable, Sendable {
    var dllName: String
    var functions: [String]
}

struct PEExportSymbol: Codable, Equatable, Sendable {
    var name: String
    var ordinal: UInt32
    var rva: UInt32
}

struct PECOFFReport: Codable, Equatable, Sendable {
    var targetName: String
    var format: String
    var sha256: String
    var bytes: Int64
    var architecture: String
    var machineRaw: UInt16
    var isPE32Plus: Bool
    var isDLL: Bool
    var isDotNetManaged: Bool
    var hasAuthenticodeTable: Bool
    var subsystem: String
    var timeDateStamp: UInt32
    var entryPointRVA: UInt32
    var imageBase: UInt64
    var securityMitigations: [String]
    var sections: [PESectionInfo]
    var imports: [PEImportDLL]
    var exports: [PEExportSymbol]
    var exportDLLName: String?
    var sampleStrings: [String]
    var provenance: String
    var missingDependencies: [String]
    var supportBoundaries: [String]
    var warnings: [String]
}

enum PECOFFError: LocalizedError, Equatable {
    case unreadableFile(String)
    case invalidDOSHeader(String)
    case invalidPEHeader(String)
    case invalidOptionalHeader(String)
    case boundsExceeded(String)

    var errorDescription: String? {
        switch self {
        case .unreadableFile(let msg): return "无法读取 PE/COFF 目标：\(msg)"
        case .invalidDOSHeader(let msg): return "无效的 DOS/MZ 头：\(msg)"
        case .invalidPEHeader(let msg): return "无效的 PE/COFF 头：\(msg)"
        case .invalidOptionalHeader(let msg): return "无效的 PE Optional Header：\(msg)"
        case .boundsExceeded(let msg): return "PE/COFF 结构越界或已截断：\(msg)"
        }
    }
}

struct PECOFFAnalyzer {
    static let parserProvenance = "unbin.builtin.pe-coff-static/1.0 (pure-swift-readonly)"
    static let maxSections = 128
    static let maxImportDLLs = 256
    static let maxImportFunctionsPerDLL = 512
    static let maxExports = 1024
    static let maxSampleStrings = 200

    /// Cheap, bounds-checked check for valid MZ + PE\0\0 header.
    static func isValidPEHeader(at url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
              !isDirectory.boolValue else { return false }
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let dos = try? handle.read(upToCount: 64), dos.count >= 64 else { return false }
        guard dos[0] == 0x4d, dos[1] == 0x5a else { return false } // "MZ"
        let peOffset = UInt64(readUInt32LE(dos, at: 0x3c))
        guard peOffset >= 64, peOffset <= 16 * 1024 * 1024 else { return false }
        do {
            try handle.seek(toOffset: peOffset)
            guard let sig = try handle.read(upToCount: 4), sig.count == 4 else { return false }
            return sig[0] == 0x50 && sig[1] == 0x45 && sig[2] == 0x00 && sig[3] == 0x00 // "PE\0\0"
        } catch {
            return false
        }
    }

    static func inspectPE(at url: URL) throws -> PECOFFReport {
        guard FileManager.default.fileExists(atPath: url.path),
              FileManager.default.isReadableFile(atPath: url.path) else {
            throw PECOFFError.unreadableFile(url.lastPathComponent)
        }
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        return try parsePE(data, targetName: url.lastPathComponent)
    }

    static func parsePE(_ data: Data, targetName: String) throws -> PECOFFReport {
        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        guard data.count >= 64 else {
            throw PECOFFError.invalidDOSHeader("文件长度 \(data.count) 小于最小 DOS 头 64 字节")
        }
        guard data[0] == 0x4d, data[1] == 0x5a else {
            throw PECOFFError.invalidDOSHeader("缺少 MZ 魔数")
        }

        let peOffset = Int(readUInt32LE(data, at: 0x3c))
        guard peOffset >= 64, peOffset + 24 <= data.count else {
            throw PECOFFError.boundsExceeded("e_lfanew (0x\(String(peOffset, radix: 16))) 越界或指向文件末尾之外")
        }
        guard data[peOffset] == 0x50,
              data[peOffset + 1] == 0x45,
              data[peOffset + 2] == 0x00,
              data[peOffset + 3] == 0x00 else {
            throw PECOFFError.invalidPEHeader("在偏移 0x\(String(peOffset, radix: 16)) 处未找到 PE\\0\\0 签名")
        }

        // COFF File Header (20 bytes starting at peOffset + 4)
        let coffOffset = peOffset + 4
        let machine = readUInt16LE(data, at: coffOffset)
        let numberOfSections = Int(readUInt16LE(data, at: coffOffset + 2))
        let timeDateStamp = readUInt32LE(data, at: coffOffset + 4)
        let sizeOfOptionalHeader = Int(readUInt16LE(data, at: coffOffset + 16))
        let characteristics = readUInt16LE(data, at: coffOffset + 18)

        guard numberOfSections <= maxSections else {
            throw PECOFFError.boundsExceeded("节表数量 \(numberOfSections) 超过安全上限 \(maxSections)")
        }

        let optOffset = coffOffset + 20
        guard sizeOfOptionalHeader >= 24, optOffset + sizeOfOptionalHeader <= data.count else {
            throw PECOFFError.invalidOptionalHeader("Optional Header 大小 \(sizeOfOptionalHeader) 非法或越界")
        }

        let optMagic = readUInt16LE(data, at: optOffset)
        let isPE32Plus: Bool
        switch optMagic {
        case 0x010b: isPE32Plus = false // PE32
        case 0x020b: isPE32Plus = true  // PE32+
        default:
            throw PECOFFError.invalidOptionalHeader("不支持的 Optional Header magic: 0x\(String(optMagic, radix: 16))")
        }

        let minOptSize = isPE32Plus ? 112 : 96
        guard sizeOfOptionalHeader >= minOptSize else {
            throw PECOFFError.invalidOptionalHeader("Optional Header 长度 \(sizeOfOptionalHeader) 小于最小要求 \(minOptSize)")
        }

        let entryPointRVA = readUInt32LE(data, at: optOffset + 16)
        let imageBase: UInt64 = isPE32Plus
            ? readUInt64LE(data, at: optOffset + 24)
            : UInt64(readUInt32LE(data, at: optOffset + 28))
        let subsystemRaw = readUInt16LE(data, at: optOffset + 68)
        let dllCharacteristics = readUInt16LE(data, at: optOffset + 70)
        let numberOfRvaAndSizesOffset = optOffset + (isPE32Plus ? 108 : 92)
        let numberOfRvaAndSizes = min(Int(readUInt32LE(data, at: numberOfRvaAndSizesOffset)), 16)
        let dataDirBase = numberOfRvaAndSizesOffset + 4

        func dataDirectory(_ index: Int) -> (rva: UInt32, size: UInt32)? {
            guard index < numberOfRvaAndSizes else { return nil }
            let off = dataDirBase + index * 8
            guard off + 8 <= optOffset + sizeOfOptionalHeader, off + 8 <= data.count else { return nil }
            let rva = readUInt32LE(data, at: off)
            let size = readUInt32LE(data, at: off + 4)
            return (rva, size)
        }

        // Section Table
        let sectionTableOffset = optOffset + sizeOfOptionalHeader
        guard sectionTableOffset + numberOfSections * 40 <= data.count else {
            throw PECOFFError.boundsExceeded("节表超出文件边界")
        }

        var sections: [PESectionInfo] = []
        var warnings: [String] = []
        for idx in 0..<numberOfSections {
            let off = sectionTableOffset + idx * 40
            let nameBytes = data[off..<(off + 8)].prefix { $0 != 0 }
            let name = String(bytes: nameBytes, encoding: .ascii) ?? ".sec\(idx)"
            let virtualSize = readUInt32LE(data, at: off + 8)
            let virtualAddress = readUInt32LE(data, at: off + 12)
            let rawSize = readUInt32LE(data, at: off + 16)
            let rawOffset = readUInt32LE(data, at: off + 20)
            let secChars = readUInt32LE(data, at: off + 36)

            let entropy: Double
            if rawSize > 0, Int(rawOffset) < data.count {
                let end = min(data.count, Int(rawOffset) + Int(rawSize))
                entropy = shannonEntropy(data[Int(rawOffset)..<end])
                if Int(rawOffset) + Int(rawSize) > data.count {
                    warnings.append("节 \(name) 原始数据声明超出文件末尾，已截断计算。")
                }
            } else {
                entropy = 0.0
            }
            if entropy >= 7.2 && rawSize >= 4096 {
                warnings.append("节 \(name) 熵值较高 (\(String(format: "%.2f", entropy)))，可能经过压缩、加壳或加密。")
            }

            sections.append(PESectionInfo(
                name: name,
                virtualAddress: virtualAddress,
                virtualSize: virtualSize,
                rawDataOffset: rawOffset,
                rawDataSize: rawSize,
                characteristics: secChars,
                permissions: formatSectionPermissions(secChars),
                entropy: (entropy * 100).rounded() / 100
            ))
        }

        // Exports (Data Directory 0)
        var exportDLLName: String?
        var exports: [PEExportSymbol] = []
        if let expDir = dataDirectory(0), expDir.rva != 0, expDir.size >= 40 {
            let parsedExports = parseExportDirectory(data: data, rva: expDir.rva, sections: sections)
            exportDLLName = parsedExports.dllName
            exports = parsedExports.symbols
        }

        // Imports (Data Directory 1)
        var imports: [PEImportDLL] = []
        if let impDir = dataDirectory(1), impDir.rva != 0, impDir.size >= 20 {
            imports = parseImportDirectory(data: data, rva: impDir.rva, isPE32Plus: isPE32Plus, sections: sections)
        }

        // Security / Authenticode (Data Directory 4)
        let hasAuthenticode = (dataDirectory(4)?.size ?? 0) > 0

        // CLR / .NET Runtime Header (Data Directory 14)
        let isDotNetManaged = (dataDirectory(14)?.rva ?? 0) != 0 && (dataDirectory(14)?.size ?? 0) > 0
        if isDotNetManaged {
            warnings.append("检测到 CLR/.NET 元数据头：已由 DotNetCILAnalyzer（Task 222）支持 ECMA-335 元数据解析与 C# 候选导出，完整 CIL 方法体反编译需已授权的 ilspycmd。")
        }

        let archName = decodeMachine(machine)
        if archName == "unknown" {
            warnings.append("未识别的 PE Machine 类型：0x\(String(machine, radix: 16))。")
        }

        let isDLL = (characteristics & 0x2000) != 0
        let mitigations = decodeDllCharacteristics(dllCharacteristics)
        let sampleStrings = extractSampleStrings(from: data, sections: sections)

        return PECOFFReport(
            targetName: targetName,
            format: isPE32Plus ? "Windows PE32+" : "Windows PE32",
            sha256: sha256,
            bytes: Int64(data.count),
            architecture: archName,
            machineRaw: machine,
            isPE32Plus: isPE32Plus,
            isDLL: isDLL,
            isDotNetManaged: isDotNetManaged,
            hasAuthenticodeTable: hasAuthenticode,
            subsystem: decodeSubsystem(subsystemRaw),
            timeDateStamp: timeDateStamp,
            entryPointRVA: entryPointRVA,
            imageBase: imageBase,
            securityMitigations: mitigations,
            sections: sections,
            imports: imports,
            exports: exports,
            exportDLLName: exportDLLName,
            sampleStrings: sampleStrings,
            provenance: parserProvenance,
            missingDependencies: detectMissingDependencies(),
            supportBoundaries: defaultSupportBoundaries(isDotNetManaged: isDotNetManaged),
            warnings: warnings
        )
    }

    static func toFileFacts(_ report: PECOFFReport) -> FileFacts {
        var summary: [String: String] = [
            "pe.provenance": report.provenance,
            "pe.format": report.format,
            "pe.architecture": report.architecture,
            "pe.machineRaw": String(format: "0x%04x", report.machineRaw),
            "pe.subsystem": report.subsystem,
            "pe.isDLL": report.isDLL ? "true" : "false",
            "pe.isDotNetManaged": report.isDotNetManaged ? "true" : "false",
            "pe.hasAuthenticode": report.hasAuthenticodeTable ? "true" : "false",
            "pe.entryPointRVA": String(format: "0x%08x", report.entryPointRVA),
            "pe.imageBase": String(format: "0x%llx", report.imageBase),
            "pe.sectionCount": String(report.sections.count),
            "pe.importDLLCount": String(report.imports.count),
            "pe.exportCount": String(report.exports.count),
            "pe.securityMitigations": report.securityMitigations.joined(separator: ", ")
        ]
        if let exportDLL = report.exportDLLName {
            summary["pe.exportDLLName"] = exportDLL
        }
        if !report.missingDependencies.isEmpty {
            summary["pe.missingDependencies"] = report.missingDependencies.joined(separator: "; ")
        }

        let dependencies = report.imports.map(\.dllName)
        let importedSymbols = report.imports.flatMap { dll in
            dll.functions.prefix(32).map { "\(dll.dllName)!\($0)" }
        }
        let exportedSymbols = report.exports.prefix(128).map { "export:\($0.name) (ord \($0.ordinal))" }
        let sectionLoadSummary = report.sections.map {
            "SECTION \($0.name) va=0x\(String($0.virtualAddress, radix: 16)) vsize=\($0.virtualSize) raw=\($0.rawDataSize) \($0.permissions) entropy=\(String(format: "%.2f", $0.entropy))"
        }

        var warnings = report.warnings
        for boundary in report.supportBoundaries {
            warnings.append("[SupportBoundary] \(boundary)")
        }

        return FileFacts(
            name: report.targetName,
            format: report.format,
            platform: "Windows",
            bundleIdentifier: report.exportDLLName,
            architectures: [report.architecture],
            bytes: report.bytes,
            sha256: report.sha256,
            imageUUID: nil,
            entryFileOffset: UInt64(report.entryPointRVA),
            encrypted: false,
            dependencies: dependencies,
            resources: report.sections.map(\.name),
            symbols: Array((exportedSymbols + importedSymbols).prefix(250)),
            objectiveCClasses: [],
            objectiveCSelectors: [],
            loadCommands: sectionLoadSummary,
            infoPlistSummary: summary,
            warnings: warnings
        )
    }

    // MARK: - Helpers

    private static func rvaToFileOffset(_ rva: UInt32, sections: [PESectionInfo]) -> Int? {
        for sec in sections {
            let span = max(sec.virtualSize, sec.rawDataSize)
            if rva >= sec.virtualAddress && rva < sec.virtualAddress &+ span {
                let delta = rva - sec.virtualAddress
                guard delta < sec.rawDataSize else { return nil }
                return Int(sec.rawDataOffset) + Int(delta)
            }
        }
        return nil
    }

    private static func readNullTerminatedASCII(_ data: Data, at offset: Int, maxLength: Int = 256) -> String? {
        guard offset >= 0, offset < data.count else { return nil }
        let limit = min(data.count, offset + maxLength)
        var bytes: [UInt8] = []
        for i in offset..<limit {
            let b = data[i]
            if b == 0 { break }
            if b < 0x20 || b > 0x7e { return nil }
            bytes.append(b)
        }
        guard !bytes.isEmpty else { return nil }
        return String(bytes: bytes, encoding: .ascii)
    }

    private static func parseImportDirectory(
        data: Data,
        rva: UInt32,
        isPE32Plus: Bool,
        sections: [PESectionInfo]
    ) -> [PEImportDLL] {
        guard let baseOffset = rvaToFileOffset(rva, sections: sections) else { return [] }
        var result: [PEImportDLL] = []
        var idx = 0
        while idx < maxImportDLLs {
            let descOff = baseOffset + idx * 20
            guard descOff + 20 <= data.count else { break }
            let originalFirstThunk = readUInt32LE(data, at: descOff)
            let nameRVA = readUInt32LE(data, at: descOff + 12)
            let firstThunk = readUInt32LE(data, at: descOff + 16)
            if originalFirstThunk == 0 && nameRVA == 0 && firstThunk == 0 { break }

            let dllName: String
            if let nameOff = rvaToFileOffset(nameRVA, sections: sections),
               let parsed = readNullTerminatedASCII(data, at: nameOff) {
                dllName = parsed
            } else {
                dllName = "unknown_dll_\(idx)"
            }

            let thunkRVA = originalFirstThunk != 0 ? originalFirstThunk : firstThunk
            var functions: [String] = []
            if thunkRVA != 0, let thunkBase = rvaToFileOffset(thunkRVA, sections: sections) {
                let entrySize = isPE32Plus ? 8 : 4
                for fIdx in 0..<maxImportFunctionsPerDLL {
                    let entryOff = thunkBase + fIdx * entrySize
                    guard entryOff + entrySize <= data.count else { break }
                    if isPE32Plus {
                        let val = readUInt64LE(data, at: entryOff)
                        if val == 0 { break }
                        if (val & 0x8000_0000_0000_0000) != 0 {
                            functions.append("Ordinal#\(val & 0xffff)")
                        } else if let hintNameOff = rvaToFileOffset(UInt32(val & 0x7fff_ffff), sections: sections),
                                  hintNameOff + 2 < data.count,
                                  let fnName = readNullTerminatedASCII(data, at: hintNameOff + 2) {
                            functions.append(fnName)
                        }
                    } else {
                        let val = readUInt32LE(data, at: entryOff)
                        if val == 0 { break }
                        if (val & 0x8000_0000) != 0 {
                            functions.append("Ordinal#\(val & 0xffff)")
                        } else if let hintNameOff = rvaToFileOffset(val & 0x7fff_ffff, sections: sections),
                                  hintNameOff + 2 < data.count,
                                  let fnName = readNullTerminatedASCII(data, at: hintNameOff + 2) {
                            functions.append(fnName)
                        }
                    }
                }
            }
            result.append(PEImportDLL(dllName: dllName, functions: functions))
            idx += 1
        }
        return result
    }

    private static func parseExportDirectory(
        data: Data,
        rva: UInt32,
        sections: [PESectionInfo]
    ) -> (dllName: String?, symbols: [PEExportSymbol]) {
        guard let baseOff = rvaToFileOffset(rva, sections: sections),
              baseOff + 40 <= data.count else {
            return (nil, [])
        }
        let nameRVA = readUInt32LE(data, at: baseOff + 12)
        let ordinalBase = readUInt32LE(data, at: baseOff + 16)
        let numberOfFunctions = Int(readUInt32LE(data, at: baseOff + 20))
        let numberOfNames = min(Int(readUInt32LE(data, at: baseOff + 24)), maxExports)
        let addressOfFunctionsRVA = readUInt32LE(data, at: baseOff + 28)
        let addressOfNamesRVA = readUInt32LE(data, at: baseOff + 32)
        let addressOfOrdinalsRVA = readUInt32LE(data, at: baseOff + 36)

        let dllName = rvaToFileOffset(nameRVA, sections: sections).flatMap { readNullTerminatedASCII(data, at: $0) }
        guard let funcsOff = rvaToFileOffset(addressOfFunctionsRVA, sections: sections),
              let namesOff = rvaToFileOffset(addressOfNamesRVA, sections: sections),
              let ordsOff = rvaToFileOffset(addressOfOrdinalsRVA, sections: sections) else {
            return (dllName, [])
        }

        var symbols: [PEExportSymbol] = []
        for i in 0..<numberOfNames {
            guard namesOff + (i + 1) * 4 <= data.count,
                  ordsOff + (i + 1) * 2 <= data.count else { break }
            let symNameRVA = readUInt32LE(data, at: namesOff + i * 4)
            let ordIndex = Int(readUInt16LE(data, at: ordsOff + i * 2))
            guard ordIndex < numberOfFunctions,
                  funcsOff + (ordIndex + 1) * 4 <= data.count else { continue }
            let fnRVA = readUInt32LE(data, at: funcsOff + ordIndex * 4)
            let symName = rvaToFileOffset(symNameRVA, sections: sections)
                .flatMap { readNullTerminatedASCII(data, at: $0) } ?? "ord_\(ordinalBase + UInt32(ordIndex))"
            symbols.append(PEExportSymbol(name: symName, ordinal: ordinalBase + UInt32(ordIndex), rva: fnRVA))
        }
        return (dllName, symbols)
    }

    private static func extractSampleStrings(from data: Data, sections: [PESectionInfo]) -> [String] {
        var found: [String] = []
        var seen = Set<String>()
        for sec in sections where sec.rawDataSize > 0 {
            let start = Int(sec.rawDataOffset)
            let end = min(data.count, start + min(Int(sec.rawDataSize), 256 * 1024))
            guard start < end else { continue }
            var current: [UInt8] = []
            for i in start..<end {
                let b = data[i]
                if b >= 0x20 && b <= 0x7e {
                    current.append(b)
                } else {
                    if current.count >= 6, let str = String(bytes: current, encoding: .ascii), !seen.contains(str) {
                        seen.insert(str)
                        found.append(str)
                        if found.count >= maxSampleStrings { return found }
                    }
                    current.removeAll(keepingCapacity: true)
                }
            }
            if current.count >= 6, let str = String(bytes: current, encoding: .ascii), !seen.contains(str) {
                seen.insert(str)
                found.append(str)
                if found.count >= maxSampleStrings { return found }
            }
        }
        return found
    }

    private static func decodeMachine(_ machine: UInt16) -> String {
        switch machine {
        case 0x014c: return "x86"
        case 0x8664: return "x86_64"
        case 0xaa64: return "arm64"
        case 0x01c4: return "armv7"
        case 0x01c0: return "arm32"
        default: return "unknown"
        }
    }

    private static func decodeSubsystem(_ subsystem: UInt16) -> String {
        switch subsystem {
        case 1: return "Native"
        case 2: return "Windows GUI"
        case 3: return "Windows CUI (Console)"
        case 7: return "POSIX CUI"
        case 9: return "Windows CE GUI"
        case 10: return "EFI Application"
        case 14: return "Xbox"
        case 16: return "Windows Boot Application"
        default: return "Unknown (\(subsystem))"
        }
    }

    private static func decodeDllCharacteristics(_ flags: UInt16) -> [String] {
        var list: [String] = []
        if (flags & 0x0020) != 0 { list.append("HIGH_ENTROPY_VA") }
        if (flags & 0x0040) != 0 { list.append("DYNAMIC_BASE(ASLR)") }
        if (flags & 0x0080) != 0 { list.append("FORCE_INTEGRITY") }
        if (flags & 0x0100) != 0 { list.append("NX_COMPAT(DEP)") }
        if (flags & 0x0400) != 0 { list.append("NO_SEH") }
        if (flags & 0x4000) != 0 { list.append("GUARD_CF") }
        return list
    }

    private static func formatSectionPermissions(_ chars: UInt32) -> String {
        let r = (chars & 0x4000_0000) != 0 ? "R" : "-"
        let w = (chars & 0x8000_0000) != 0 ? "W" : "-"
        let x = (chars & 0x2000_0000) != 0 ? "X" : "-"
        return "\(r)\(w)\(x)"
    }

    private static func shannonEntropy(_ slice: Data.SubSequence) -> Double {
        guard !slice.isEmpty else { return 0.0 }
        var counts = [Int](repeating: 0, count: 256)
        for b in slice { counts[Int(b)] += 1 }
        let total = Double(slice.count)
        var entropy = 0.0
        for c in counts where c > 0 {
            let p = Double(c) / total
            entropy -= p * log2(p)
        }
        return entropy
    }

    private static func detectMissingDependencies() -> [String] {
        var missing: [String] = []
        if !FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/x86_64-w64-mingw32-gcc") &&
           !FileManager.default.isExecutableFile(atPath: "/usr/local/bin/x86_64-w64-mingw32-gcc") {
            missing.append("mingw-w64 cross-compiler not installed (Windows PE cross-build unavailable on this host)")
        }
        return missing
    }

    private static func defaultSupportBoundaries(isDotNetManaged: Bool) -> [String] {
        var boundaries = [
            "Read-only static PE/COFF analysis on macOS host (x86, x86_64, ARM64); target binaries are never executed.",
            "No automatic unpacking or decryption for packed/obfuscated PE executables.",
            "Native Windows PE reproducible build and behavioral execution are unsupported on macOS host."
        ]
        if isDotNetManaged {
            boundaries.append("Managed .NET/CIL IL decompilation is not yet enabled (planned for Task 222).")
        }
        return boundaries
    }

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
