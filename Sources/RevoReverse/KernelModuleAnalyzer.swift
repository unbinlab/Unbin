import Foundation

// MARK: - Kernel Module & ELF Notes Static Analyzer (Read-Only, Pure Swift)

public struct KernelModuleModinfoEntry: Codable, Sendable, Equatable {
    public let key: String
    public let value: String

    public init(key: String, value: String) {
        self.key = key
        self.value = value
    }
}

public struct ELFNoteRecord: Codable, Sendable, Equatable {
    public let source: String
    public let name: String
    public let type: UInt32
    public let typeName: String
    public let summary: String
    public let descriptorHex: String

    public init(source: String, name: String, type: UInt32, typeName: String, summary: String, descriptorHex: String) {
        self.source = source
        self.name = name
        self.type = type
        self.typeName = typeName
        self.summary = summary
        self.descriptorHex = descriptorHex
    }
}

public struct LinuxKernelModuleSummary: Codable, Sendable, Equatable {
    public let isELF64: Bool
    public let isLittleEndian: Bool
    public let elfType: UInt16
    public let elfTypeName: String
    public let machine: UInt16
    public let machineName: String
    public let moduleName: String?
    public let license: String?
    public let author: String?
    public let description: String?
    public let version: String?
    public let vermagic: String?
    public let srcversion: String?
    public let depends: [String]
    public let aliases: [String]
    public let parameters: [String]
    public let modinfoEntries: [KernelModuleModinfoEntry]
    public let exportedKernelSymbols: [String]
    public let notes: [ELFNoteRecord]
    public let gnuBuildID: String?
    public let securityProperties: [String]

    public init(
        isELF64: Bool,
        isLittleEndian: Bool,
        elfType: UInt16,
        elfTypeName: String,
        machine: UInt16,
        machineName: String,
        moduleName: String?,
        license: String?,
        author: String?,
        description: String?,
        version: String?,
        vermagic: String?,
        srcversion: String?,
        depends: [String],
        aliases: [String],
        parameters: [String],
        modinfoEntries: [KernelModuleModinfoEntry],
        exportedKernelSymbols: [String],
        notes: [ELFNoteRecord],
        gnuBuildID: String?,
        securityProperties: [String]
    ) {
        self.isELF64 = isELF64
        self.isLittleEndian = isLittleEndian
        self.elfType = elfType
        self.elfTypeName = elfTypeName
        self.machine = machine
        self.machineName = machineName
        self.moduleName = moduleName
        self.license = license
        self.author = author
        self.description = description
        self.version = version
        self.vermagic = vermagic
        self.srcversion = srcversion
        self.depends = depends
        self.aliases = aliases
        self.parameters = parameters
        self.modinfoEntries = modinfoEntries
        self.exportedKernelSymbols = exportedKernelSymbols
        self.notes = notes
        self.gnuBuildID = gnuBuildID
        self.securityProperties = securityProperties
    }
}

public struct MacOSKEXTPersonalitySummary: Codable, Sendable, Equatable {
    public let name: String
    public let ioClass: String?
    public let ioProviderClass: String?
    public let cfBundleIdentifier: String?

    public init(name: String, ioClass: String?, ioProviderClass: String?, cfBundleIdentifier: String?) {
        self.name = name
        self.ioClass = ioClass
        self.ioProviderClass = ioProviderClass
        self.cfBundleIdentifier = cfBundleIdentifier
    }
}

public struct MacOSKEXTSummary: Codable, Sendable, Equatable {
    public let bundleIdentifier: String?
    public let bundleVersion: String?
    public let bundleExecutable: String?
    public let osBundleRequired: String?
    public let osBundleLibraries: [String: String]
    public let ioKitPersonalities: [MacOSKEXTPersonalitySummary]
    public let executableArchitectures: [String]
    public let isMachOKextBundle: Bool
    public let uuids: [String]

    public init(
        bundleIdentifier: String?,
        bundleVersion: String?,
        bundleExecutable: String?,
        osBundleRequired: String?,
        osBundleLibraries: [String: String],
        ioKitPersonalities: [MacOSKEXTPersonalitySummary],
        executableArchitectures: [String],
        isMachOKextBundle: Bool,
        uuids: [String]
    ) {
        self.bundleIdentifier = bundleIdentifier
        self.bundleVersion = bundleVersion
        self.bundleExecutable = bundleExecutable
        self.osBundleRequired = osBundleRequired
        self.osBundleLibraries = osBundleLibraries
        self.ioKitPersonalities = ioKitPersonalities
        self.executableArchitectures = executableArchitectures
        self.isMachOKextBundle = isMachOKextBundle
        self.uuids = uuids
    }
}

public struct KernelModuleInspectionReport: Codable, Sendable, Equatable {
    public let schemaVersion: String
    public let analyzerID: String
    public let targetPath: String
    public let detectedFormat: String
    public let fileSizeBytes: Int
    public let linuxModule: LinuxKernelModuleSummary?
    public let macOSKEXT: MacOSKEXTSummary?
    public let warnings: [String]

    public init(
        schemaVersion: String = "unbin.kernel-module-inspection.v1",
        analyzerID: String = "unbin.builtin.kernel-module-static/1.0",
        targetPath: String,
        detectedFormat: String,
        fileSizeBytes: Int,
        linuxModule: LinuxKernelModuleSummary?,
        macOSKEXT: MacOSKEXTSummary?,
        warnings: [String]
    ) {
        self.schemaVersion = schemaVersion
        self.analyzerID = analyzerID
        self.targetPath = targetPath
        self.detectedFormat = detectedFormat
        self.fileSizeBytes = fileSizeBytes
        self.linuxModule = linuxModule
        self.macOSKEXT = macOSKEXT
        self.warnings = warnings
    }
}

public enum KernelModuleAnalyzerError: Error, LocalizedError, Equatable {
    case unreadableFile(String)
    case emptyFile
    case unsupportedFormat(String)
    case truncatedStructure(String)

    public var errorDescription: String? {
        switch self {
        case .unreadableFile(let path):
            return "Unable to read kernel module target at \(path)."
        case .emptyFile:
            return "Target file is empty."
        case .unsupportedFormat(let detail):
            return "Unsupported kernel module or ELF notes format: \(detail)"
        case .truncatedStructure(let detail):
            return "Truncated or malformed kernel module structure: \(detail)"
        }
    }
}

public enum KernelModuleAnalyzer {
    public static func inspect(
        fileURL: URL,
        mode: String = "auto",
        maxItems: Int = 128
    ) throws -> KernelModuleInspectionReport {
        let clampedMax = max(1, min(maxItems, 512))
        let normalizedMode = mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: fileURL.path, isDirectory: &isDir) else {
            throw KernelModuleAnalyzerError.unreadableFile(fileURL.path)
        }

        if isDir.boolValue {
            if normalizedMode == "auto" || normalizedMode == "macos_kext" {
                return try inspectMacOSKEXTBundle(at: fileURL, maxItems: clampedMax)
            }
            throw KernelModuleAnalyzerError.unsupportedFormat("Directory target is only supported for macOS .kext bundles.")
        }

        let data: Data
        do {
            data = try Data(contentsOf: fileURL)
        } catch {
            throw KernelModuleAnalyzerError.unreadableFile(fileURL.path)
        }
        guard !data.isEmpty else {
            throw KernelModuleAnalyzerError.emptyFile
        }

        switch normalizedMode {
        case "linux_ko", "elf_notes":
            return try inspectELFOrLinuxKO(data: data, targetPath: fileURL.path, maxItems: clampedMax)
        case "macos_kext":
            return try inspectStandaloneMachOKEXT(data: data, targetPath: fileURL.path)
        case "auto":
            if data.count >= 4 && data[0] == 0x7F && data[1] == 0x45 && data[2] == 0x4C && data[3] == 0x46 {
                return try inspectELFOrLinuxKO(data: data, targetPath: fileURL.path, maxItems: clampedMax)
            }
            if isMachOOrFatHeader(data) {
                return try inspectStandaloneMachOKEXT(data: data, targetPath: fileURL.path)
            }
            throw KernelModuleAnalyzerError.unsupportedFormat("Expected ELF (.ko / ELF notes), Mach-O MH_KEXT_BUNDLE, or macOS .kext bundle.")
        default:
            throw KernelModuleAnalyzerError.unsupportedFormat("Unknown mode '\(mode)'. Expected auto, linux_ko, elf_notes, or macos_kext.")
        }
    }

    // MARK: - Linux .ko & ELF Notes

    private static func inspectELFOrLinuxKO(
        data: Data,
        targetPath: String,
        maxItems: Int
    ) throws -> KernelModuleInspectionReport {
        guard data.count >= 52 else {
            throw KernelModuleAnalyzerError.truncatedStructure("ELF header is shorter than 52 bytes.")
        }
        guard data[0] == 0x7F && data[1] == 0x45 && data[2] == 0x4C && data[3] == 0x46 else {
            throw KernelModuleAnalyzerError.unsupportedFormat("Missing ELF magic.")
        }

        let eiClass = data[4]
        let eiData = data[5]
        guard eiClass == 1 || eiClass == 2 else {
            throw KernelModuleAnalyzerError.truncatedStructure("Invalid ELF class \(eiClass).")
        }
        guard eiData == 1 || eiData == 2 else {
            throw KernelModuleAnalyzerError.truncatedStructure("Invalid ELF endianness \(eiData).")
        }

        let is64 = (eiClass == 2)
        let isLE = (eiData == 1)
        if is64 && data.count < 64 {
            throw KernelModuleAnalyzerError.truncatedStructure("ELF64 header is shorter than 64 bytes.")
        }

        let elfType = readU16(data, 16, le: isLE)
        let machine = readU16(data, 18, le: isLE)
        let phoff = is64 ? Int(readU64(data, 32, le: isLE)) : Int(readU32(data, 28, le: isLE))
        let shoff = is64 ? Int(readU64(data, 40, le: isLE)) : Int(readU32(data, 32, le: isLE))
        let phentsize = Int(readU16(data, is64 ? 54 : 42, le: isLE))
        let phnum = Int(readU16(data, is64 ? 56 : 44, le: isLE))
        let shentsize = Int(readU16(data, is64 ? 58 : 46, le: isLE))
        let shnum = Int(readU16(data, is64 ? 60 : 48, le: isLE))
        let shstrndx = Int(readU16(data, is64 ? 62 : 50, le: isLE))

        var warnings: [String] = []
        var modinfoEntries: [KernelModuleModinfoEntry] = []
        var notes: [ELFNoteRecord] = []
        var exportedSymbols: [String] = []
        var seenNotes = Set<String>()

        // Parse Section Headers
        struct SectionMeta {
            let name: String
            let type: UInt32
            let offset: Int
            let size: Int
        }
        var sections: [SectionMeta] = []
        let minShentSize = is64 ? 64 : 40
        if shoff > 0 && shnum > 0 && shentsize >= minShentSize {
            guard shoff + shnum * shentsize <= data.count else {
                throw KernelModuleAnalyzerError.truncatedStructure("ELF section header table exceeds file bounds.")
            }
            var shstrData = Data()
            if shstrndx < shnum {
                let strBase = shoff + shstrndx * shentsize
                let strOff = is64 ? Int(readU64(data, strBase + 24, le: isLE)) : Int(readU32(data, strBase + 16, le: isLE))
                let strSize = is64 ? Int(readU64(data, strBase + 32, le: isLE)) : Int(readU32(data, strBase + 20, le: isLE))
                if strOff >= 0 && strSize >= 0 && strOff + strSize <= data.count {
                    shstrData = data.subdata(in: strOff..<(strOff + strSize))
                }
            }

            for i in 0..<shnum {
                let base = shoff + i * shentsize
                let nameOff = Int(readU32(data, base, le: isLE))
                let shType = readU32(data, base + 4, le: isLE)
                let offset = is64 ? Int(readU64(data, base + 24, le: isLE)) : Int(readU32(data, base + 16, le: isLE))
                let size = is64 ? Int(readU64(data, base + 32, le: isLE)) : Int(readU32(data, base + 20, le: isLE))
                let name = readCString(from: shstrData, at: nameOff)
                sections.append(SectionMeta(name: name, type: shType, offset: offset, size: size))
            }
        }

        for sec in sections {
            guard sec.offset >= 0 && sec.size > 0 && sec.offset + sec.size <= data.count else { continue }
            let slice = data.subdata(in: sec.offset..<(sec.offset + sec.size))

            if sec.name == ".modinfo" {
                modinfoEntries.append(contentsOf: parseModinfo(slice, maxItems: maxItems))
            } else if sec.type == 7 || sec.name.hasPrefix(".note") { // SHT_NOTE = 7
                let parsed = parseELFNotes(slice, source: sec.name.isEmpty ? "SHT_NOTE" : sec.name, isLE: isLE, maxItems: maxItems)
                for n in parsed {
                    let dedupKey = "\(n.name):\(n.type):\(n.descriptorHex)"
                    if seenNotes.insert(dedupKey).inserted && notes.count < maxItems {
                        notes.append(n)
                    }
                }
            } else if sec.name == "__ksymtab_strings" {
                let syms = parseNullSeparatedStrings(slice, maxItems: maxItems)
                exportedSymbols.append(contentsOf: syms)
            }
        }

        // Parse PT_NOTE Program Headers
        let minPhentSize = is64 ? 56 : 32
        if phoff > 0 && phnum > 0 && phentsize >= minPhentSize && phoff + phnum * phentsize <= data.count {
            for i in 0..<phnum {
                let base = phoff + i * phentsize
                let pType = readU32(data, base, le: isLE)
                if pType != 4 { continue } // PT_NOTE = 4
                let pOffset = is64 ? Int(readU64(data, base + 8, le: isLE)) : Int(readU32(data, base + 4, le: isLE))
                let pFilesz = is64 ? Int(readU64(data, base + 32, le: isLE)) : Int(readU32(data, base + 16, le: isLE))
                if pOffset >= 0 && pFilesz > 0 && pOffset + pFilesz <= data.count {
                    let slice = data.subdata(in: pOffset..<(pOffset + pFilesz))
                    let parsed = parseELFNotes(slice, source: "PT_NOTE", isLE: isLE, maxItems: maxItems)
                    for n in parsed {
                        let dedupKey = "\(n.name):\(n.type):\(n.descriptorHex)"
                        if seenNotes.insert(dedupKey).inserted && notes.count < maxItems {
                            notes.append(n)
                        }
                    }
                }
            }
        }

        var moduleName: String?
        var license: String?
        var author: String?
        var description: String?
        var version: String?
        var vermagic: String?
        var srcversion: String?
        var depends: [String] = []
        var aliases: [String] = []
        var parameters: [String] = []

        for entry in modinfoEntries {
            switch entry.key {
            case "name": moduleName = entry.value
            case "license": license = entry.value
            case "author": author = entry.value
            case "description": description = entry.value
            case "version": version = entry.value
            case "vermagic": vermagic = entry.value
            case "srcversion": srcversion = entry.value
            case "depends":
                let deps = entry.value.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                depends.append(contentsOf: deps)
            case "alias": aliases.append(entry.value)
            case "parm", "parmtype": parameters.append("\(entry.key)=\(entry.value)")
            default: break
            }
        }

        var gnuBuildID: String?
        var securityProps: [String] = []
        for note in notes {
            if note.name == "GNU" && note.type == 3 {
                gnuBuildID = note.descriptorHex
            } else if note.name == "GNU" && note.type == 5 && !note.summary.isEmpty {
                securityProps.append(note.summary)
            }
        }

        let isLinuxKO = !modinfoEntries.isEmpty || (elfType == 1 && targetPath.lowercased().hasSuffix(".ko"))
        let detectedFormat = isLinuxKO ? "linux_kernel_module" : "elf_notes"
        if !isLinuxKO && notes.isEmpty {
            warnings.append("ELF binary contains neither .modinfo nor ELF note sections.")
        }

        let summary = LinuxKernelModuleSummary(
            isELF64: is64,
            isLittleEndian: isLE,
            elfType: elfType,
            elfTypeName: elfTypeName(elfType),
            machine: machine,
            machineName: elfMachineName(machine),
            moduleName: moduleName,
            license: license,
            author: author,
            description: description,
            version: version,
            vermagic: vermagic,
            srcversion: srcversion,
            depends: depends,
            aliases: aliases,
            parameters: parameters,
            modinfoEntries: modinfoEntries,
            exportedKernelSymbols: exportedSymbols,
            notes: notes,
            gnuBuildID: gnuBuildID,
            securityProperties: securityProps
        )

        return KernelModuleInspectionReport(
            targetPath: targetPath,
            detectedFormat: detectedFormat,
            fileSizeBytes: data.count,
            linuxModule: summary,
            macOSKEXT: nil,
            warnings: warnings
        )
    }

    private static func parseModinfo(_ data: Data, maxItems: Int) -> [KernelModuleModinfoEntry] {
        let rawStrings = parseNullSeparatedStrings(data, maxItems: maxItems)
        return rawStrings.compactMap { line in
            guard let eqIdx = line.firstIndex(of: "=") else {
                return KernelModuleModinfoEntry(key: line, value: "")
            }
            let k = String(line[..<eqIdx])
            let v = String(line[line.index(after: eqIdx)...])
            return KernelModuleModinfoEntry(key: k, value: v)
        }
    }

    private static func parseNullSeparatedStrings(_ data: Data, maxItems: Int) -> [String] {
        var results: [String] = []
        var start = 0
        let bytes = [UInt8](data)
        var i = 0
        while i < bytes.count && results.count < maxItems {
            if bytes[i] == 0 {
                if i > start, let str = String(bytes: bytes[start..<i], encoding: .utf8), !str.isEmpty {
                    results.append(str)
                }
                start = i + 1
            }
            i += 1
        }
        if start < bytes.count && results.count < maxItems,
           let str = String(bytes: bytes[start..<bytes.count], encoding: .utf8), !str.isEmpty {
            results.append(str)
        }
        return results
    }

    private static func parseELFNotes(_ data: Data, source: String, isLE: Bool, maxItems: Int) -> [ELFNoteRecord] {
        var results: [ELFNoteRecord] = []
        var offset = 0
        while offset + 12 <= data.count && results.count < maxItems {
            let namesz = Int(readU32(data, offset, le: isLE))
            let descsz = Int(readU32(data, offset + 4, le: isLE))
            let noteType = readU32(data, offset + 8, le: isLE)
            offset += 12

            let alignedNamesz = align4(namesz)
            let alignedDescsz = align4(descsz)
            guard namesz >= 0 && descsz >= 0 && offset + alignedNamesz + alignedDescsz <= data.count else {
                break
            }

            let nameSlice = data.subdata(in: offset..<(offset + namesz))
            let name = String(data: nameSlice, encoding: .utf8)?
                .trimmingCharacters(in: CharacterSet(charactersIn: "\0")) ?? ""
            offset += alignedNamesz

            let descSlice = data.subdata(in: offset..<(offset + descsz))
            offset += alignedDescsz

            let descHex = descSlice.prefix(64).map { String(format: "%02x", $0) }.joined()
            let (typeName, summary) = decodeELFNote(name: name, type: noteType, desc: descSlice, isLE: isLE)
            results.append(ELFNoteRecord(
                source: source,
                name: name,
                type: noteType,
                typeName: typeName,
                summary: summary,
                descriptorHex: descHex
            ))
        }
        return results
    }

    private static func decodeELFNote(name: String, type: UInt32, desc: Data, isLE: Bool) -> (String, String) {
        if name == "GNU" {
            switch type {
            case 1: // NT_GNU_ABI_TAG
                if desc.count >= 16 {
                    let os = readU32(desc, 0, le: isLE)
                    let major = readU32(desc, 4, le: isLE)
                    let minor = readU32(desc, 8, le: isLE)
                    let patch = readU32(desc, 12, le: isLE)
                    let osName = (os == 0) ? "Linux" : "OS(\(os))"
                    return ("NT_GNU_ABI_TAG", "\(osName) \(major).\(minor).\(patch)")
                }
                return ("NT_GNU_ABI_TAG", "truncated")
            case 3: // NT_GNU_BUILD_ID
                let hex = desc.map { String(format: "%02x", $0) }.joined()
                return ("NT_GNU_BUILD_ID", hex)
            case 5: // NT_GNU_PROPERTY_TYPE_0
                return ("NT_GNU_PROPERTY_TYPE_0", decodeGNUProperties(desc, isLE: isLE))
            default:
                return ("GNU_NOTE_\(type)", "\(desc.count) bytes")
            }
        }
        if name == "CORE" {
            switch type {
            case 1: return ("NT_PRSTATUS", "\(desc.count) bytes")
            case 3: return ("NT_PRPSINFO", "\(desc.count) bytes")
            default: return ("CORE_NOTE_\(type)", "\(desc.count) bytes")
            }
        }
        return ("NOTE_\(type)", "\(desc.count) bytes")
    }

    private static func decodeGNUProperties(_ desc: Data, isLE: Bool) -> String {
        var props: [String] = []
        var off = 0
        while off + 8 <= desc.count {
            let prType = readU32(desc, off, le: isLE)
            let prDatasz = Int(readU32(desc, off + 4, le: isLE))
            off += 8
            guard prDatasz >= 0 && off + prDatasz <= desc.count else { break }
            if prDatasz >= 4 {
                let flags = readU32(desc, off, le: isLE)
                if prType == 0xc0000002 { // GNU_PROPERTY_X86_FEATURE_1_AND
                    if (flags & 1) != 0 { props.append("X86_CET_IBT") }
                    if (flags & 2) != 0 { props.append("X86_CET_SHSTK") }
                } else if prType == 0xc0000000 { // GNU_PROPERTY_AARCH64_FEATURE_1_AND
                    if (flags & 1) != 0 { props.append("AARCH64_BTI") }
                    if (flags & 2) != 0 { props.append("AARCH64_PAC") }
                }
            }
            let padded = (prDatasz + 7) & ~7
            off += padded
        }
        return props.isEmpty ? "gnu_properties(\(desc.count)B)" : props.joined(separator: ",")
    }

    // MARK: - macOS .kext Bundle & MH_KEXT_BUNDLE

    private static func inspectMacOSKEXTBundle(at bundleURL: URL, maxItems: Int) throws -> KernelModuleInspectionReport {
        let infoPlistURL = bundleURL.appendingPathComponent("Contents/Info.plist")
        guard let plistData = try? Data(contentsOf: infoPlistURL), !plistData.isEmpty else {
            throw KernelModuleAnalyzerError.unsupportedFormat("Missing Contents/Info.plist in .kext bundle.")
        }
        guard let plistObj = try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil) as? [String: Any] else {
            throw KernelModuleAnalyzerError.truncatedStructure("Invalid Info.plist in .kext bundle.")
        }

        let bundleID = plistObj["CFBundleIdentifier"] as? String
        let bundleVersion = plistObj["CFBundleVersion"] as? String
        let bundleExec = plistObj["CFBundleExecutable"] as? String
        let osBundleRequired = plistObj["OSBundleRequired"] as? String
        let rawLibs = plistObj["OSBundleLibraries"] as? [String: Any] ?? [:]
        var osLibs: [String: String] = [:]
        for (k, v) in rawLibs {
            osLibs[k] = "\(v)"
        }

        var personalities: [MacOSKEXTPersonalitySummary] = []
        if let rawPers = plistObj["IOKitPersonalities"] as? [String: Any] {
            for (name, val) in rawPers.sorted(by: { $0.key < $1.key }).prefix(maxItems) {
                if let dict = val as? [String: Any] {
                    personalities.append(MacOSKEXTPersonalitySummary(
                        name: name,
                        ioClass: dict["IOClass"] as? String,
                        ioProviderClass: dict["IOProviderClass"] as? String,
                        cfBundleIdentifier: dict["CFBundleIdentifier"] as? String
                    ))
                }
            }
        }

        var warnings: [String] = []
        var archs: [String] = []
        var isKextMachO = false
        var uuids: [String] = []
        var totalSize = plistData.count

        if let execName = bundleExec, !execName.isEmpty {
            let execURL = bundleURL.appendingPathComponent("Contents/MacOS/\(execName)")
            if let execData = try? Data(contentsOf: execURL), !execData.isEmpty {
                totalSize += execData.count
                let parsed = parseMachOKEXTBinary(execData)
                archs = parsed.architectures
                isKextMachO = parsed.isKextBundle
                uuids = parsed.uuids
                if !isKextMachO {
                    warnings.append("Bundle executable is Mach-O but filetype is not MH_KEXT_BUNDLE (11).")
                }
            } else {
                warnings.append("CFBundleExecutable '\(execName)' not found under Contents/MacOS/.")
            }
        } else {
            warnings.append("Codeless .kext bundle (no CFBundleExecutable in Info.plist).")
        }

        let summary = MacOSKEXTSummary(
            bundleIdentifier: bundleID,
            bundleVersion: bundleVersion,
            bundleExecutable: bundleExec,
            osBundleRequired: osBundleRequired,
            osBundleLibraries: osLibs,
            ioKitPersonalities: personalities,
            executableArchitectures: archs,
            isMachOKextBundle: isKextMachO,
            uuids: uuids
        )

        return KernelModuleInspectionReport(
            targetPath: bundleURL.path,
            detectedFormat: "macos_kext_bundle",
            fileSizeBytes: totalSize,
            linuxModule: nil,
            macOSKEXT: summary,
            warnings: warnings
        )
    }

    private static func inspectStandaloneMachOKEXT(data: Data, targetPath: String) throws -> KernelModuleInspectionReport {
        guard isMachOOrFatHeader(data) else {
            throw KernelModuleAnalyzerError.unsupportedFormat("Not a Mach-O or Fat binary.")
        }
        let parsed = parseMachOKEXTBinary(data)
        guard parsed.isKextBundle else {
            throw KernelModuleAnalyzerError.unsupportedFormat("Mach-O binary is not MH_KEXT_BUNDLE (filetype 11).")
        }
        let summary = MacOSKEXTSummary(
            bundleIdentifier: nil,
            bundleVersion: nil,
            bundleExecutable: URL(fileURLWithPath: targetPath).lastPathComponent,
            osBundleRequired: nil,
            osBundleLibraries: [:],
            ioKitPersonalities: [],
            executableArchitectures: parsed.architectures,
            isMachOKextBundle: true,
            uuids: parsed.uuids
        )
        return KernelModuleInspectionReport(
            targetPath: targetPath,
            detectedFormat: "macos_kext_macho",
            fileSizeBytes: data.count,
            linuxModule: nil,
            macOSKEXT: summary,
            warnings: []
        )
    }

    private static func isMachOOrFatHeader(_ data: Data) -> Bool {
        guard data.count >= 4 else { return false }
        let magic = readU32(data, 0, le: false)
        return magic == 0xFEEDFACE || magic == 0xCEFAEDFE ||
               magic == 0xFEEDFACF || magic == 0xCFFAEDFE ||
               magic == 0xCAFEBABE || magic == 0xBEBAFECA
    }

    private static func parseMachOKEXTBinary(_ data: Data) -> (architectures: [String], isKextBundle: Bool, uuids: [String]) {
        guard data.count >= 28 else { return ([], false, []) }
        let magicBE = readU32(data, 0, le: false)
        if magicBE == 0xCAFEBABE {
            let nfat = Int(readU32(data, 4, le: false))
            var archs: [String] = []
            var anyKext = false
            var uuids: [String] = []
            for i in 0..<min(nfat, 16) {
                let entryOff = 8 + i * 20
                guard entryOff + 20 <= data.count else { break }
                let sliceOff = Int(readU32(data, entryOff + 8, le: false))
                let sliceSize = Int(readU32(data, entryOff + 12, le: false))
                if sliceOff >= 0 && sliceSize > 0 && sliceOff + sliceSize <= data.count {
                    let sub = parseSingleMachOSlice(data.subdata(in: sliceOff..<(sliceOff + sliceSize)))
                    if let a = sub.arch { archs.append(a) }
                    if sub.isKext { anyKext = true }
                    if let u = sub.uuid { uuids.append(u) }
                }
            }
            return (archs, anyKext, uuids)
        } else {
            let sub = parseSingleMachOSlice(data)
            return (sub.arch.map { [$0] } ?? [], sub.isKext, sub.uuid.map { [$0] } ?? [])
        }
    }

    private static func parseSingleMachOSlice(_ data: Data) -> (arch: String?, isKext: Bool, uuid: String?) {
        guard data.count >= 28 else { return (nil, false, nil) }
        let magicLE = readU32(data, 0, le: true)
        let is64 = (magicLE == 0xFEEDFACF)
        let is32 = (magicLE == 0xFEEDFACE)
        guard is64 || is32 else { return (nil, false, nil) }
        let headerSize = is64 ? 32 : 28
        guard data.count >= headerSize else { return (nil, false, nil) }

        let cpuType = readU32(data, 4, le: true)
        let fileType = readU32(data, 12, le: true)
        let ncmds = Int(readU32(data, 16, le: true))
        let archName: String
        switch cpuType {
        case 0x0100000C: archName = "arm64"
        case 0x01000007: archName = "x86_64"
        case 0x00000007: archName = "i386"
        case 0x0000000C: archName = "arm"
        default: archName = String(format: "0x%x", cpuType)
        }

        var uuidStr: String?
        var off = headerSize
        for _ in 0..<min(ncmds, 256) {
            guard off + 8 <= data.count else { break }
            let cmd = readU32(data, off, le: true)
            let cmdsize = Int(readU32(data, off + 4, le: true))
            guard cmdsize >= 8 && off + cmdsize <= data.count else { break }
            if cmd == 0x1B && cmdsize >= 24 { // LC_UUID
                let b = [UInt8](data[(off + 8)..<(off + 24)])
                uuidStr = String(
                    format: "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                    b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
                )
            }
            off += cmdsize
        }
        return (archName, fileType == 11, uuidStr) // MH_KEXT_BUNDLE = 11
    }

    // MARK: - Low-Level Helpers

    private static func align4(_ n: Int) -> Int {
        (n + 3) & ~3
    }

    private static func readU16(_ data: Data, _ offset: Int, le: Bool) -> UInt16 {
        let b0 = UInt16(data[offset])
        let b1 = UInt16(data[offset + 1])
        return le ? (b0 | (b1 << 8)) : ((b0 << 8) | b1)
    }

    private static func readU32(_ data: Data, _ offset: Int, le: Bool) -> UInt32 {
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1])
        let b2 = UInt32(data[offset + 2])
        let b3 = UInt32(data[offset + 3])
        return le
            ? (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
            : ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
    }

    private static func readU64(_ data: Data, _ offset: Int, le: Bool) -> UInt64 {
        let lo = UInt64(readU32(data, offset, le: le))
        let hi = UInt64(readU32(data, offset + 4, le: le))
        return le ? (lo | (hi << 32)) : ((lo << 32) | hi)
    }

    private static func readCString(from data: Data, at offset: Int) -> String {
        guard offset >= 0 && offset < data.count else { return "" }
        var end = offset
        while end < data.count && data[end] != 0 {
            end += 1
        }
        return String(data: data.subdata(in: offset..<end), encoding: .utf8) ?? ""
    }

    private static func elfTypeName(_ type: UInt16) -> String {
        switch type {
        case 1: return "ET_REL"
        case 2: return "ET_EXEC"
        case 3: return "ET_DYN"
        case 4: return "ET_CORE"
        default: return "ET_\(type)"
        }
    }

    private static func elfMachineName(_ machine: UInt16) -> String {
        switch machine {
        case 3: return "x86"
        case 40: return "arm"
        case 62: return "x86_64"
        case 183: return "aarch64"
        case 243: return "riscv"
        case 8: return "mips"
        case 20: return "powerpc"
        case 21: return "powerpc64"
        case 258: return "loongarch"
        default: return "machine_\(machine)"
        }
    }
}
