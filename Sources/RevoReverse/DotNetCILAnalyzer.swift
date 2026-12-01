import Foundation
import CryptoKit

// MARK: - .NET / CIL & Unity Mono Pure-Swift Read-Only Analyzer + C# Candidate Exporter (Task 222)

struct DotNetTypeRefSummary: Codable, Equatable, Sendable {
    var namespaceName: String
    var typeName: String

    var fullName: String {
        namespaceName.isEmpty ? typeName : "\(namespaceName).\(typeName)"
    }
}

struct DotNetFieldSummary: Codable, Equatable, Sendable {
    var name: String
    var flags: UInt16
    var accessModifiers: [String]
}

struct DotNetMethodSummary: Codable, Equatable, Sendable {
    var name: String
    var rva: UInt32
    var flags: UInt16
    var implFlags: UInt16
    var accessModifiers: [String]
}

struct DotNetTypeDefSummary: Codable, Equatable, Sendable {
    var namespaceName: String
    var typeName: String
    var flags: UInt32
    var kind: String // "class", "interface", "struct", "enum", "module"
    var visibility: String
    var fields: [DotNetFieldSummary]
    var methods: [DotNetMethodSummary]

    var fullName: String {
        namespaceName.isEmpty ? typeName : "\(namespaceName).\(typeName)"
    }
}

struct DotNetAssemblyIdentity: Codable, Equatable, Sendable {
    var name: String
    var version: String
    var culture: String
}

struct DotNetCILReport: Codable, Equatable, Sendable {
    var targetName: String
    var format: String
    var sha256: String
    var bytes: Int64
    var peArchitecture: String
    var isPE32Plus: Bool
    var clrRuntimeVersion: String
    var metadataVersion: String
    var clrFlags: UInt32
    var entryPointToken: UInt32
    var streams: [String]
    var moduleName: String?
    var assembly: DotNetAssemblyIdentity?
    var assemblyReferences: [DotNetAssemblyIdentity]
    var typeReferences: [DotNetTypeRefSummary]
    var typeDefinitions: [DotNetTypeDefSummary]
    var userStrings: [String]
    var isUnityMono: Bool
    var unityHints: [String]
    var toolInventory: [MatureToolStatus]
    var missingDependencies: [String]
    var supportBoundaries: [String]
    var warnings: [String]
    var provenance: String
}

struct UnityManagedDirectoryReport: Codable, Equatable, Sendable {
    var directoryName: String
    var detectedBackend: String // "unity_mono", "unity_il2cpp_detected", "unknown"
    var assemblyFiles: [String]
    var hasAssemblyCSharp: Bool
    var hasGlobalMetadataDat: Bool
    var primaryAssemblyReport: DotNetCILReport?
    var warnings: [String]
}

struct DotNetCSharpCandidateResult: Codable, Equatable, Sendable {
    var outputDirectory: String
    var projectFile: String
    var targetFramework: String
    var generatedSourceFiles: [String]
    var manifestPath: String
    var readmePath: String
    var completeness: String // "partial_recovery" or "static_investigation_only"
    var buildCheckStatus: String // "passed", "failed", "skipped_missing_toolchain", "skipped_unauthorized"
    var buildCheckOutput: String
    var missingDependencies: [String]
    var notes: [String]
}

enum DotNetCILError: LocalizedError, Equatable {
    case unreadableFile(String)
    case notDotNetAssembly(String)
    case invalidCLRHeader(String)
    case invalidMetadataRoot(String)
    case boundsExceeded(String)

    var errorDescription: String? {
        switch self {
        case .unreadableFile(let msg): return "无法读取 .NET/CIL 目标：\(msg)"
        case .notDotNetAssembly(let msg): return "目标不是有效的 .NET/CIL 托管程序集：\(msg)"
        case .invalidCLRHeader(let msg): return "无效的 CLR/CLI 头（IMAGE_COR20_HEADER）：\(msg)"
        case .invalidMetadataRoot(let msg): return "无效的 ECMA-335 元数据根（BSJB）：\(msg)"
        case .boundsExceeded(let msg): return ".NET 元数据结构越界或已截断：\(msg)"
        }
    }
}

// MARK: - License- & Authorization-Gated .NET / Mono External Tooling Probe

struct DotNetToolingAdapter {
    struct ToolSpec {
        var name: String
        var purpose: String
        var license: String
        var candidatePaths: [String]
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "ilspycmd",
            purpose: "Full CIL to C# decompilation (ILSpy CLI)",
            license: "MIT",
            candidatePaths: ["/opt/homebrew/bin/ilspycmd", "/usr/local/bin/ilspycmd", "/usr/bin/ilspycmd"]
        ),
        ToolSpec(
            name: "dotnet",
            purpose: "Isolated C# candidate project compilation check (dotnet build --no-restore)",
            license: "MIT",
            candidatePaths: ["/usr/local/share/dotnet/dotnet", "/opt/homebrew/bin/dotnet", "/usr/local/bin/dotnet", "/usr/bin/dotnet"]
        ),
        ToolSpec(
            name: "monodis",
            purpose: "Read-only Mono CIL disassembler",
            license: "MIT / LGPL-2.0",
            candidatePaths: ["/opt/homebrew/bin/monodis", "/usr/local/bin/monodis", "/Library/Frameworks/Mono.framework/Versions/Current/Commands/monodis"]
        ),
        ToolSpec(
            name: "mcs",
            purpose: "Mono C# compiler for isolated syntax/build checks",
            license: "MIT / GPL-2.0",
            candidatePaths: ["/opt/homebrew/bin/mcs", "/usr/local/bin/mcs", "/Library/Frameworks/Mono.framework/Versions/Current/Commands/mcs"]
        )
    ]

    static func probeInventory(allowExternalTools: Bool = false, acceptedLicenses: Set<String> = []) -> [MatureToolStatus] {
        specs.map { spec in
            let found = spec.candidatePaths.first { FileManager.default.isExecutableFile(atPath: $0) }
            let status: String
            if found == nil {
                status = "missing"
            } else if allowExternalTools && (acceptedLicenses.isEmpty || acceptedLicenses.contains(spec.license)) {
                status = "available_authorized"
            } else {
                status = "available_unauthorized"
            }
            return MatureToolStatus(
                toolName: spec.name,
                purpose: spec.purpose,
                license: spec.license,
                installedPath: found,
                status: status,
                readOnlyOnly: true
            )
        }
    }
}

// MARK: - Pure-Swift ECMA-335 .NET/CIL & Unity Mono Static Analyzer

struct DotNetCILAnalyzer {
    static let parserProvenance = "unbin.builtin.dotnet-cil-static/1.0 (pure-swift-ecma335-readonly)"
    static let maxTableRows = 65_536
    static let maxUserStrings = 200

    /// Fast read-only check whether a PE file contains a non-zero CLR Data Directory (index 14).
    static func isDotNetAssembly(at url: URL) -> Bool {
        guard PECOFFAnalyzer.isValidPEHeader(at: url),
              let data = try? Data(contentsOf: url, options: [.mappedIfSafe]) else {
            return false
        }
        return (try? locateCLRDirectory(in: data)) != nil
    }

    static func inspectAssembly(at url: URL) throws -> DotNetCILReport {
        guard FileManager.default.fileExists(atPath: url.path),
              FileManager.default.isReadableFile(atPath: url.path) else {
            throw DotNetCILError.unreadableFile(url.lastPathComponent)
        }
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        return try parseAssembly(data, targetName: url.lastPathComponent)
    }

    static func parseAssembly(_ data: Data, targetName: String) throws -> DotNetCILReport {
        let peReport: PECOFFReport
        do {
            peReport = try PECOFFAnalyzer.parsePE(data, targetName: targetName)
        } catch {
            throw DotNetCILError.notDotNetAssembly(error.localizedDescription)
        }
        guard peReport.isDotNetManaged else {
            throw DotNetCILError.notDotNetAssembly("PE Data Directory 14 (CLR Runtime Header) 为空")
        }

        let clrDir = try locateCLRDirectory(in: data)
        guard let clrOffset = rvaToFileOffset(clrDir.rva, sections: peReport.sections),
              clrOffset + 72 <= data.count else {
            throw DotNetCILError.invalidCLRHeader("IMAGE_COR20_HEADER RVA 0x\(String(clrDir.rva, radix: 16)) 无法映射到文件偏移或已截断")
        }

        let cb = readUInt32LE(data, at: clrOffset)
        guard cb >= 72 else {
            throw DotNetCILError.invalidCLRHeader("IMAGE_COR20_HEADER.cb (\(cb)) 小于 72 字节")
        }
        let majorRuntimeVersion = readUInt16LE(data, at: clrOffset + 4)
        let minorRuntimeVersion = readUInt16LE(data, at: clrOffset + 6)
        let metaDataRVA = readUInt32LE(data, at: clrOffset + 8)
        let metaDataSize = readUInt32LE(data, at: clrOffset + 12)
        let clrFlags = readUInt32LE(data, at: clrOffset + 16)
        let entryPointToken = readUInt32LE(data, at: clrOffset + 20)

        guard metaDataRVA != 0, metaDataSize >= 16,
              let metaOffset = rvaToFileOffset(metaDataRVA, sections: peReport.sections),
              metaOffset + 16 <= data.count else {
            throw DotNetCILError.invalidMetadataRoot("CLR Metadata RVA 0x\(String(metaDataRVA, radix: 16)) 无效或越界")
        }

        // Metadata Root: signature "BSJB" (0x424A5342)
        let bsjb = readUInt32LE(data, at: metaOffset)
        guard bsjb == 0x424A5342 else {
            throw DotNetCILError.invalidMetadataRoot("缺少 BSJB 魔数 (实际: 0x\(String(bsjb, radix: 16)))")
        }

        let versionLen = Int(readUInt32LE(data, at: metaOffset + 12))
        guard versionLen >= 0, versionLen <= 256, metaOffset + 16 + versionLen + 4 <= data.count else {
            throw DotNetCILError.boundsExceeded("元数据版本字符串长度越界 (\(versionLen))")
        }
        let versionBytes = data[(metaOffset + 16)..<(metaOffset + 16 + versionLen)].prefix { $0 != 0 }
        let metadataVersion = String(bytes: versionBytes, encoding: .utf8) ?? "unknown"

        // Align to 4-byte boundary after version string
        let paddedVersionLen = (versionLen + 3) & ~3
        let flagsOffset = metaOffset + 16 + paddedVersionLen
        guard flagsOffset + 4 <= data.count else {
            throw DotNetCILError.boundsExceeded("元数据流计数头越界")
        }
        let streamCount = Int(readUInt16LE(data, at: flagsOffset + 2))
        guard streamCount <= 32 else {
            throw DotNetCILError.boundsExceeded("元数据流数量异常 (\(streamCount))")
        }

        struct StreamHeader {
            var name: String
            var offset: Int
            var size: Int
        }

        var streams: [StreamHeader] = []
        var cursor = flagsOffset + 4
        for _ in 0..<streamCount {
            guard cursor + 8 <= data.count else {
                throw DotNetCILError.boundsExceeded("流头定义截断")
            }
            let relOffset = Int(readUInt32LE(data, at: cursor))
            let size = Int(readUInt32LE(data, at: cursor + 4))
            cursor += 8
            var nameBytes: [UInt8] = []
            while cursor < data.count && data[cursor] != 0 && nameBytes.count < 64 {
                nameBytes.append(data[cursor])
                cursor += 1
            }
            guard cursor < data.count else {
                throw DotNetCILError.boundsExceeded("流名称未以 NUL 结尾")
            }
            cursor += 1 // consume NUL
            // Align cursor relative to metaOffset to 4-byte boundary
            let relCursor = cursor - metaOffset
            let alignedRel = (relCursor + 3) & ~3
            cursor = metaOffset + alignedRel

            let absOffset = metaOffset + relOffset
            guard absOffset >= metaOffset, absOffset + size <= data.count else {
                throw DotNetCILError.boundsExceeded("元数据流越界")
            }
            let name = String(bytes: nameBytes, encoding: .ascii) ?? ""
            streams.append(StreamHeader(name: name, offset: absOffset, size: size))
        }

        let stringsStream = streams.first { $0.name == "#Strings" }
        let usStream = streams.first { $0.name == "#US" }
        let tablesStream = streams.first { $0.name == "#~" || $0.name == "#-" }

        func readStringHeap(index: Int) -> String {
            guard let s = stringsStream, index >= 0, index < s.size else { return "" }
            let start = s.offset + index
            let limit = min(data.count, s.offset + s.size)
            var end = start
            while end < limit && data[end] != 0 && (end - start) < 512 {
                end += 1
            }
            return String(bytes: data[start..<end], encoding: .utf8) ?? ""
        }

        var userStrings: [String] = []
        if let us = usStream {
            userStrings = parseUserStrings(data: data, offset: us.offset, size: us.size)
        }

        var moduleName: String?
        var assemblyIdentity: DotNetAssemblyIdentity?
        var assemblyRefs: [DotNetAssemblyIdentity] = []
        var typeRefs: [DotNetTypeRefSummary] = []
        var typeDefs: [DotNetTypeDefSummary] = []
        var warnings: [String] = []

        if let ts = tablesStream {
            let parsed = try parseMetadataTables(
                data: data,
                offset: ts.offset,
                size: ts.size,
                readString: readStringHeap
            )
            moduleName = parsed.moduleName
            assemblyIdentity = parsed.assembly
            assemblyRefs = parsed.assemblyRefs
            typeRefs = parsed.typeRefs
            typeDefs = parsed.typeDefs
            warnings.append(contentsOf: parsed.warnings)
        } else {
            warnings.append("未找到 #~ 或 #- 元数据表流，仅提取了 CLR/BSJB 基础头信息。")
        }

        // Detect Unity Mono hints
        var unityHints: [String] = []
        let lowerTarget = targetName.lowercased()
        if lowerTarget == "assembly-csharp.dll" || lowerTarget == "assembly-csharp-firstpass.dll" {
            unityHints.append("Assembly filename matches Unity Mono user script assembly (\(targetName)).")
        }
        for ref in assemblyRefs {
            if ref.name.hasPrefix("UnityEngine") || ref.name.hasPrefix("UnityEditor") {
                unityHints.append("References Unity assembly: \(ref.name) v\(ref.version)")
            }
        }
        for tref in typeRefs {
            if tref.namespaceName == "UnityEngine" || tref.typeName == "MonoBehaviour" || tref.typeName == "ScriptableObject" {
                unityHints.append("References Unity type: \(tref.fullName)")
            }
        }
        let isUnityMono = !unityHints.isEmpty

        let toolInventory = DotNetToolingAdapter.probeInventory(allowExternalTools: false)
        let missingDeps = toolInventory.filter { $0.status == "missing" }.map { "\($0.toolName) (\($0.license)): \($0.purpose)" }

        let boundaries = [
            "Pure-Swift ECMA-335 read-only parser extracts CLR header, BSJB metadata, Assembly/AssemblyRef, TypeDef/TypeRef, Field, MethodDef, and #US user strings without executing the assembly.",
            "Full CIL instruction-level decompilation to C# method bodies requires licensed external tooling (ilspycmd) which is never auto-installed or run without explicit authorization.",
            "C# candidate export emits compilable/reviewable SDK-style skeleton projects (.csproj + .cs) and never executes target managed binaries."
        ]

        return DotNetCILReport(
            targetName: targetName,
            format: isUnityMono ? "unity_mono_cil" : "dotnet_cil",
            sha256: peReport.sha256,
            bytes: peReport.bytes,
            peArchitecture: peReport.architecture,
            isPE32Plus: peReport.isPE32Plus,
            clrRuntimeVersion: "\(majorRuntimeVersion).\(minorRuntimeVersion)",
            metadataVersion: metadataVersion,
            clrFlags: clrFlags,
            entryPointToken: entryPointToken,
            streams: streams.map(\.name),
            moduleName: moduleName,
            assembly: assemblyIdentity,
            assemblyReferences: assemblyRefs,
            typeReferences: typeRefs,
            typeDefinitions: typeDefs,
            userStrings: userStrings,
            isUnityMono: isUnityMono,
            unityHints: Array(Set(unityHints)).sorted(),
            toolInventory: toolInventory,
            missingDependencies: missingDeps,
            supportBoundaries: boundaries,
            warnings: warnings,
            provenance: parserProvenance
        )
    }

    /// Inspects a Unity game's Data/Managed (or root Data/) directory to distinguish Unity Mono vs IL2CPP.
    static func inspectUnityManagedDirectory(at directoryURL: URL) throws -> UnityManagedDirectoryReport {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: directoryURL.path, isDirectory: &isDir),
              isDir.boolValue else {
            throw DotNetCILError.unreadableFile("目标不是有效目录：\(directoryURL.lastPathComponent)")
        }

        let fm = FileManager.default
        let items = (try? fm.contentsOfDirectory(at: directoryURL, includingPropertiesForKeys: nil)) ?? []
        let dlls = items.filter { $0.pathExtension.lowercased() == "dll" }.sorted { $0.lastPathComponent < $1.lastPathComponent }
        let hasAssemblyCSharp = dlls.contains { $0.lastPathComponent.lowercased() == "assembly-csharp.dll" }
        let hasGlobalMetadata = items.contains { $0.lastPathComponent.lowercased() == "global-metadata.dat" }
            || fm.fileExists(atPath: directoryURL.appendingPathComponent("il2cpp_data/Metadata/global-metadata.dat").path)

        var warnings: [String] = []
        var primaryReport: DotNetCILReport?
        if let primaryDLL = dlls.first(where: { $0.lastPathComponent.lowercased() == "assembly-csharp.dll" }) ?? dlls.first {
            do {
                primaryReport = try inspectAssembly(at: primaryDLL)
            } catch {
                warnings.append("主程序集 \(primaryDLL.lastPathComponent) 解析失败：\(error.localizedDescription)")
            }
        }

        let detectedBackend: String
        if hasGlobalMetadata && !hasAssemblyCSharp {
            detectedBackend = "unity_il2cpp_detected"
            warnings.append("检测到 Unity IL2CPP global-metadata.dat：IL2CPP 可行性审计归属 Task 223，当前不伪报 Mono 支持。")
        } else if hasAssemblyCSharp || (primaryReport?.isUnityMono == true) {
            detectedBackend = "unity_mono"
        } else {
            detectedBackend = "unknown"
        }

        return UnityManagedDirectoryReport(
            directoryName: directoryURL.lastPathComponent,
            detectedBackend: detectedBackend,
            assemblyFiles: dlls.map(\.lastPathComponent),
            hasAssemblyCSharp: hasAssemblyCSharp,
            hasGlobalMetadataDat: hasGlobalMetadata,
            primaryAssemblyReport: primaryReport,
            warnings: warnings
        )
    }

    // MARK: - Internal ECMA-335 Parsing Helpers

    private struct ParsedTables {
        var moduleName: String?
        var assembly: DotNetAssemblyIdentity?
        var assemblyRefs: [DotNetAssemblyIdentity]
        var typeRefs: [DotNetTypeRefSummary]
        var typeDefs: [DotNetTypeDefSummary]
        var warnings: [String]
    }

    private static func parseMetadataTables(
        data: Data,
        offset: Int,
        size: Int,
        readString: (Int) -> String
    ) throws -> ParsedTables {
        guard offset + 24 <= data.count, size >= 24 else {
            throw DotNetCILError.boundsExceeded("#~ 元数据表头不足 24 字节")
        }
        let heapSizes = data[offset + 6]
        let strIdxSize = (heapSizes & 0x01) != 0 ? 4 : 2
        let guidIdxSize = (heapSizes & 0x02) != 0 ? 4 : 2
        let blobIdxSize = (heapSizes & 0x04) != 0 ? 4 : 2
        let validMask = readUInt64LE(data, at: offset + 8)

        var rowCounts = [Int](repeating: 0, count: 64)
        var cursor = offset + 24
        for tableID in 0..<64 {
            if (validMask & (UInt64(1) << UInt64(tableID))) != 0 {
                guard cursor + 4 <= offset + size, cursor + 4 <= data.count else {
                    throw DotNetCILError.boundsExceeded("元数据表行数区越界")
                }
                let count = Int(readUInt32LE(data, at: cursor))
                guard count <= maxTableRows else {
                    throw DotNetCILError.boundsExceeded("表 0x\(String(tableID, radix: 16)) 行数 \(count) 超出安全上限")
                }
                rowCounts[tableID] = count
                cursor += 4
            }
        }

        func simpleIdx(_ tableID: Int) -> Int {
            rowCounts[tableID] < 65536 ? 2 : 4
        }
        func codedIdx(_ tables: [Int], tagBits: Int) -> Int {
            let maxRows = tables.map { rowCounts[$0] }.max() ?? 0
            return maxRows < (1 << (16 - tagBits)) ? 2 : 4
        }
        func readIdx(_ size: Int, at pos: inout Int) -> Int {
            let val: Int
            if size == 4 {
                val = Int(readUInt32LE(data, at: pos))
            } else {
                val = Int(readUInt16LE(data, at: pos))
            }
            pos += size
            return val
        }

        // Coded index sizes (ECMA-335 II.24.2.6)
        let typeDefOrRefSize = codedIdx([0x02, 0x01, 0x1b], tagBits: 2)
        let hasConstantSize = codedIdx([0x04, 0x08, 0x17], tagBits: 2)
        let hasCustomAttrSize = codedIdx([0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23, 0x26, 0x27, 0x28], tagBits: 5)
        let customAttrTypeSize = codedIdx([0x06, 0x0a], tagBits: 3)
        let hasFieldMarshalSize = codedIdx([0x04, 0x08], tagBits: 1)
        let hasDeclSecuritySize = codedIdx([0x02, 0x06, 0x20], tagBits: 2)
        let memberRefParentSize = codedIdx([0x02, 0x01, 0x1a, 0x06, 0x1b], tagBits: 3)
        let hasSemanticsSize = codedIdx([0x14, 0x17], tagBits: 1)
        let methodDefOrRefSize = codedIdx([0x06, 0x0a], tagBits: 1)
        let memberForwardedSize = codedIdx([0x04, 0x06], tagBits: 1)
        let resolutionScopeSize = codedIdx([0x00, 0x1a, 0x23, 0x01], tagBits: 2)

        func rowSize(for tableID: Int) -> Int? {
            switch tableID {
            case 0x00: return 2 + strIdxSize + guidIdxSize * 3 // Module
            case 0x01: return resolutionScopeSize + strIdxSize * 2 // TypeRef
            case 0x02: return 4 + strIdxSize * 2 + typeDefOrRefSize + simpleIdx(0x04) + simpleIdx(0x06) // TypeDef
            case 0x04: return 2 + strIdxSize + blobIdxSize // Field
            case 0x06: return 4 + 2 + 2 + strIdxSize + blobIdxSize + simpleIdx(0x08) // MethodDef
            case 0x08: return 2 + 2 + strIdxSize // Param
            case 0x09: return simpleIdx(0x02) + typeDefOrRefSize // InterfaceImpl
            case 0x0a: return memberRefParentSize + strIdxSize + blobIdxSize // MemberRef
            case 0x0b: return 2 + hasConstantSize + blobIdxSize // Constant
            case 0x0c: return hasCustomAttrSize + customAttrTypeSize + blobIdxSize // CustomAttribute
            case 0x0d: return hasFieldMarshalSize + blobIdxSize // FieldMarshal
            case 0x0e: return 2 + hasDeclSecuritySize + blobIdxSize // DeclSecurity
            case 0x0f: return 2 + 4 + simpleIdx(0x02) // ClassLayout
            case 0x10: return 4 + simpleIdx(0x04) // FieldLayout
            case 0x11: return blobIdxSize // StandAloneSig
            case 0x12: return simpleIdx(0x02) + simpleIdx(0x14) // EventMap
            case 0x14: return 2 + strIdxSize + typeDefOrRefSize // Event
            case 0x15: return simpleIdx(0x02) + simpleIdx(0x17) // PropertyMap
            case 0x17: return 2 + strIdxSize + blobIdxSize // Property
            case 0x18: return 2 + simpleIdx(0x06) + hasSemanticsSize // MethodSemantics
            case 0x19: return simpleIdx(0x02) + methodDefOrRefSize * 2 // MethodImpl
            case 0x1a: return strIdxSize // ModuleRef
            case 0x1b: return blobIdxSize // TypeSpec
            case 0x1c: return 2 + memberForwardedSize + strIdxSize + simpleIdx(0x1a) // ImplMap
            case 0x1d: return 4 + simpleIdx(0x04) // FieldRVA
            case 0x20: return 4 + 2 * 4 + 4 + blobIdxSize + strIdxSize * 2 // Assembly
            case 0x21: return 4 // AssemblyProcessor
            case 0x22: return 12 // AssemblyOS
            case 0x23: return 2 * 4 + 4 + blobIdxSize + strIdxSize * 2 + blobIdxSize // AssemblyRef
            default: return nil
            }
        }

        struct RawTypeDef {
            var flags: UInt32
            var name: String
            var namespaceName: String
            var fieldList: Int // 1-based
            var methodList: Int // 1-based
        }

        var moduleName: String?
        var typeRefs: [DotNetTypeRefSummary] = []
        var rawTypeDefs: [RawTypeDef] = []
        var allFields: [DotNetFieldSummary] = []
        var allMethods: [DotNetMethodSummary] = []
        var assembly: DotNetAssemblyIdentity?
        var assemblyRefs: [DotNetAssemblyIdentity] = []
        var warnings: [String] = []

        let streamEnd = min(data.count, offset + size)

        for tableID in 0...0x23 {
            let count = rowCounts[tableID]
            guard count > 0 else { continue }
            guard let rSize = rowSize(for: tableID) else {
                warnings.append("遇到未实现的中间元数据表 0x\(String(tableID, radix: 16))，提前停止后续表解析。")
                break
            }
            let tableBytes = count * rSize
            guard cursor + tableBytes <= streamEnd else {
                throw DotNetCILError.boundsExceeded("元数据表 0x\(String(tableID, radix: 16)) 数据越界")
            }

            let tableStart = cursor
            switch tableID {
            case 0x00: // Module
                var pos = tableStart + 2 // skip Generation
                let nameIdx = readIdx(strIdxSize, at: &pos)
                moduleName = readString(nameIdx)

            case 0x01: // TypeRef
                for row in 0..<count {
                    var pos = tableStart + row * rSize + resolutionScopeSize
                    let nameIdx = readIdx(strIdxSize, at: &pos)
                    let nsIdx = readIdx(strIdxSize, at: &pos)
                    typeRefs.append(DotNetTypeRefSummary(
                        namespaceName: readString(nsIdx),
                        typeName: readString(nameIdx)
                    ))
                }

            case 0x02: // TypeDef
                for row in 0..<count {
                    var pos = tableStart + row * rSize
                    let flags = readUInt32LE(data, at: pos); pos += 4
                    let nameIdx = readIdx(strIdxSize, at: &pos)
                    let nsIdx = readIdx(strIdxSize, at: &pos)
                    pos += typeDefOrRefSize // skip Extends
                    let fieldList = readIdx(simpleIdx(0x04), at: &pos)
                    let methodList = readIdx(simpleIdx(0x06), at: &pos)
                    rawTypeDefs.append(RawTypeDef(
                        flags: flags,
                        name: readString(nameIdx),
                        namespaceName: readString(nsIdx),
                        fieldList: fieldList,
                        methodList: methodList
                    ))
                }

            case 0x04: // Field
                for row in 0..<count {
                    var pos = tableStart + row * rSize
                    let flags = readUInt16LE(data, at: pos); pos += 2
                    let nameIdx = readIdx(strIdxSize, at: &pos)
                    allFields.append(DotNetFieldSummary(
                        name: readString(nameIdx),
                        flags: flags,
                        accessModifiers: decodeFieldFlags(flags)
                    ))
                }

            case 0x06: // MethodDef
                for row in 0..<count {
                    var pos = tableStart + row * rSize
                    let rva = readUInt32LE(data, at: pos); pos += 4
                    let implFlags = readUInt16LE(data, at: pos); pos += 2
                    let flags = readUInt16LE(data, at: pos); pos += 2
                    let nameIdx = readIdx(strIdxSize, at: &pos)
                    allMethods.append(DotNetMethodSummary(
                        name: readString(nameIdx),
                        rva: rva,
                        flags: flags,
                        implFlags: implFlags,
                        accessModifiers: decodeMethodFlags(flags)
                    ))
                }

            case 0x20: // Assembly
                var pos = tableStart + 4 // skip HashAlgId
                let major = readUInt16LE(data, at: pos); pos += 2
                let minor = readUInt16LE(data, at: pos); pos += 2
                let build = readUInt16LE(data, at: pos); pos += 2
                let rev = readUInt16LE(data, at: pos); pos += 2
                pos += 4 // Flags
                pos += blobIdxSize // PublicKey
                let nameIdx = readIdx(strIdxSize, at: &pos)
                let cultureIdx = readIdx(strIdxSize, at: &pos)
                assembly = DotNetAssemblyIdentity(
                    name: readString(nameIdx),
                    version: "\(major).\(minor).\(build).\(rev)",
                    culture: readString(cultureIdx)
                )

            case 0x23: // AssemblyRef
                for row in 0..<count {
                    var pos = tableStart + row * rSize
                    let major = readUInt16LE(data, at: pos); pos += 2
                    let minor = readUInt16LE(data, at: pos); pos += 2
                    let build = readUInt16LE(data, at: pos); pos += 2
                    let rev = readUInt16LE(data, at: pos); pos += 2
                    pos += 4 // Flags
                    pos += blobIdxSize // PublicKeyOrToken
                    let nameIdx = readIdx(strIdxSize, at: &pos)
                    let cultureIdx = readIdx(strIdxSize, at: &pos)
                    assemblyRefs.append(DotNetAssemblyIdentity(
                        name: readString(nameIdx),
                        version: "\(major).\(minor).\(build).\(rev)",
                        culture: readString(cultureIdx)
                    ))
                }

            default:
                break
            }
            cursor += tableBytes
        }

        // Associate fields and methods to TypeDefs using ECMA-335 1-based range lists
        var typeDefs: [DotNetTypeDefSummary] = []
        for idx in 0..<rawTypeDefs.count {
            let td = rawTypeDefs[idx]
            let fieldStart = max(0, td.fieldList - 1)
            let fieldEnd: Int
            if idx + 1 < rawTypeDefs.count {
                fieldEnd = min(allFields.count, max(fieldStart, rawTypeDefs[idx + 1].fieldList - 1))
            } else {
                fieldEnd = allFields.count
            }
            let fields = fieldStart < fieldEnd ? Array(allFields[fieldStart..<fieldEnd]) : []

            let methodStart = max(0, td.methodList - 1)
            let methodEnd: Int
            if idx + 1 < rawTypeDefs.count {
                methodEnd = min(allMethods.count, max(methodStart, rawTypeDefs[idx + 1].methodList - 1))
            } else {
                methodEnd = allMethods.count
            }
            let methods = methodStart < methodEnd ? Array(allMethods[methodStart..<methodEnd]) : []

            let kind: String
            if td.name == "<Module>" {
                kind = "module"
            } else if (td.flags & 0x00000020) != 0 {
                kind = "interface"
            } else {
                kind = "class"
            }

            typeDefs.append(DotNetTypeDefSummary(
                namespaceName: td.namespaceName,
                typeName: td.name,
                flags: td.flags,
                kind: kind,
                visibility: decodeTypeVisibility(td.flags),
                fields: fields,
                methods: methods
            ))
        }

        return ParsedTables(
            moduleName: moduleName,
            assembly: assembly,
            assemblyRefs: assemblyRefs,
            typeRefs: typeRefs,
            typeDefs: typeDefs,
            warnings: warnings
        )
    }

    private static func parseUserStrings(data: Data, offset: Int, size: Int) -> [String] {
        var results: [String] = []
        var cursor = offset + 1 // index 0 is empty blob
        let end = min(data.count, offset + size)
        while cursor < end && results.count < maxUserStrings {
            guard let (blobLen, bytesRead) = readCompressedUInt(data: data, at: cursor, limit: end) else { break }
            cursor += bytesRead
            guard blobLen > 0, cursor + blobLen <= end else { break }
            // ECMA-335 #US strings are UTF-16LE followed by 1 trailing flag byte
            let charByteLen = max(0, blobLen - 1) & ~1
            if charByteLen > 0,
               let str = String(data: data[cursor..<(cursor + charByteLen)], encoding: .utf16LittleEndian),
               !str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                results.append(str)
            }
            cursor += blobLen
        }
        return results
    }

    private static func readCompressedUInt(data: Data, at offset: Int, limit: Int) -> (Int, Int)? {
        guard offset < limit else { return nil }
        let b0 = Int(data[offset])
        if (b0 & 0x80) == 0 {
            return (b0, 1)
        } else if (b0 & 0xC0) == 0x80, offset + 1 < limit {
            let val = ((b0 & 0x3F) << 8) | Int(data[offset + 1])
            return (val, 2)
        } else if (b0 & 0xE0) == 0xC0, offset + 3 < limit {
            let val = ((b0 & 0x1F) << 24)
                | (Int(data[offset + 1]) << 16)
                | (Int(data[offset + 2]) << 8)
                | Int(data[offset + 3])
            return (val, 4)
        }
        return nil
    }

    private static func locateCLRDirectory(in data: Data) throws -> (rva: UInt32, size: UInt32) {
        guard data.count >= 64, data[0] == 0x4d, data[1] == 0x5a else {
            throw DotNetCILError.notDotNetAssembly("缺少 MZ 头")
        }
        let peOffset = Int(readUInt32LE(data, at: 0x3c))
        guard peOffset >= 64, peOffset + 24 <= data.count else {
            throw DotNetCILError.notDotNetAssembly("e_lfanew 越界")
        }
        let coffOffset = peOffset + 4
        let sizeOfOptionalHeader = Int(readUInt16LE(data, at: coffOffset + 16))
        let optOffset = coffOffset + 20
        guard sizeOfOptionalHeader >= 96, optOffset + sizeOfOptionalHeader <= data.count else {
            throw DotNetCILError.notDotNetAssembly("Optional Header 无效")
        }
        let optMagic = readUInt16LE(data, at: optOffset)
        let isPE32Plus = (optMagic == 0x020b)
        let numRvaOffset = optOffset + (isPE32Plus ? 108 : 92)
        guard numRvaOffset + 4 <= optOffset + sizeOfOptionalHeader else {
            throw DotNetCILError.notDotNetAssembly("缺少 DataDirectory 表")
        }
        let numRvas = Int(readUInt32LE(data, at: numRvaOffset))
        guard numRvas > 14 else {
            throw DotNetCILError.notDotNetAssembly("DataDirectory 数量不足以包含 CLR 头 (index 14)")
        }
        let clrEntryOffset = numRvaOffset + 4 + 14 * 8
        guard clrEntryOffset + 8 <= optOffset + sizeOfOptionalHeader else {
            throw DotNetCILError.notDotNetAssembly("CLR DataDirectory 越界")
        }
        let rva = readUInt32LE(data, at: clrEntryOffset)
        let size = readUInt32LE(data, at: clrEntryOffset + 4)
        guard rva != 0, size >= 72 else {
            throw DotNetCILError.notDotNetAssembly("CLR DataDirectory 为空或小于 72 字节")
        }
        return (rva, size)
    }

    private static func rvaToFileOffset(_ rva: UInt32, sections: [PESectionInfo]) -> Int? {
        for sec in sections {
            let span = max(sec.virtualSize, sec.rawDataSize)
            if rva >= sec.virtualAddress && rva < sec.virtualAddress &+ span {
                let delta = rva - sec.virtualAddress
                return Int(sec.rawDataOffset &+ delta)
            }
        }
        return nil
    }

    private static func decodeTypeVisibility(_ flags: UInt32) -> String {
        switch flags & 0x07 {
        case 0x01: return "public"
        case 0x02: return "nested_public"
        case 0x03: return "nested_private"
        default: return "internal"
        }
    }

    private static func decodeFieldFlags(_ flags: UInt16) -> [String] {
        var mods: [String] = []
        switch flags & 0x07 {
        case 0x06: mods.append("public")
        case 0x01: mods.append("private")
        case 0x04: mods.append("protected")
        default: mods.append("internal")
        }
        if (flags & 0x0010) != 0 { mods.append("static") }
        if (flags & 0x0020) != 0 { mods.append("readonly") }
        return mods
    }

    private static func decodeMethodFlags(_ flags: UInt16) -> [String] {
        var mods: [String] = []
        switch flags & 0x07 {
        case 0x06: mods.append("public")
        case 0x01: mods.append("private")
        case 0x04: mods.append("protected")
        default: mods.append("internal")
        }
        if (flags & 0x0010) != 0 { mods.append("static") }
        if (flags & 0x0040) != 0 { mods.append("virtual") }
        if (flags & 0x0400) != 0 { mods.append("abstract") }
        return mods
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

// MARK: - C# SDK-Style Candidate Project Exporter

struct DotNetCSharpCandidateExporter {
    static func exportCandidate(
        report: DotNetCILReport,
        to outputDir: URL,
        allowDotNetBuildCheck: Bool = false
    ) throws -> DotNetCSharpCandidateResult {
        let fm = FileManager.default
        try fm.createDirectory(at: outputDir, withIntermediateDirectories: true)
        let srcDir = outputDir.appendingPathComponent("src", isDirectory: true)
        try fm.createDirectory(at: srcDir, withIntermediateDirectories: true)

        let rawAssemblyName = report.assembly?.name.isEmpty == false
            ? report.assembly!.name
            : URL(fileURLWithPath: report.targetName).deletingPathExtension().lastPathComponent
        let assemblyName = sanitizeIdentifier(rawAssemblyName, fallback: "RecoveredAssembly")
        let targetFramework = report.isUnityMono ? "netstandard2.1" : "net8.0"

        var generatedFiles: [String] = []
        let exportableTypes = report.typeDefinitions.filter { $0.kind != "module" && !$0.typeName.isEmpty }

        for typeDef in exportableTypes {
            let safeType = sanitizeIdentifier(typeDef.typeName, fallback: "RecoveredType")
            let nsDir: URL
            if typeDef.namespaceName.isEmpty {
                nsDir = srcDir
            } else {
                let nsPath = typeDef.namespaceName
                    .split(separator: ".")
                    .map { sanitizeIdentifier(String($0), fallback: "Ns") }
                    .joined(separator: "/")
                nsDir = srcDir.appendingPathComponent(nsPath, isDirectory: true)
                try fm.createDirectory(at: nsDir, withIntermediateDirectories: true)
            }
            let fileURL = nsDir.appendingPathComponent("\(safeType).cs")
            let source = renderCSharpType(typeDef, isUnityMono: report.isUnityMono)
            try source.write(to: fileURL, atomically: true, encoding: .utf8)
            generatedFiles.append(fileURL.path)
        }

        // Write SDK-style .csproj
        let csprojURL = outputDir.appendingPathComponent("\(assemblyName).csproj")
        let csproj = """
        <Project Sdk="Microsoft.NET.Sdk">
          <PropertyGroup>
            <TargetFramework>\(targetFramework)</TargetFramework>
            <AssemblyName>\(assemblyName)</AssemblyName>
            <Nullable>disable</Nullable>
            <ImplicitUsings>disable</ImplicitUsings>
            <EnableDefaultCompileItems>true</EnableDefaultCompileItems>
          </PropertyGroup>
        </Project>
        """
        try csproj.write(to: csprojURL, atomically: true, encoding: .utf8)

        let completeness = exportableTypes.isEmpty ? "static_investigation_only" : "partial_recovery"

        // Optional isolated non-executing `dotnet build --no-restore` check
        var buildStatus = "skipped_unauthorized"
        var buildOutput = "Isolated dotnet build check was not authorized."
        let dotnetTool = report.toolInventory.first { $0.toolName == "dotnet" }
        if allowDotNetBuildCheck {
            if let dotnetPath = dotnetTool?.installedPath {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: dotnetPath)
                proc.arguments = ["build", csprojURL.path, "--no-restore", "-nologo"]
                proc.currentDirectoryURL = outputDir
                let pipe = Pipe()
                proc.standardOutput = pipe
                proc.standardError = pipe
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    let outData = pipe.fileHandleForReading.readDataToEndOfFile()
                    buildOutput = String(data: outData, encoding: .utf8) ?? ""
                    buildStatus = proc.terminationStatus == 0 ? "passed" : "failed"
                } catch {
                    buildStatus = "failed"
                    buildOutput = error.localizedDescription
                }
            } else {
                buildStatus = "skipped_missing_toolchain"
                buildOutput = "dotnet SDK is not installed on host; C# candidate project emitted without host compilation."
            }
        } else if dotnetTool?.installedPath == nil {
            buildStatus = "skipped_missing_toolchain"
            buildOutput = "dotnet SDK is not installed on host; C# candidate project emitted without host compilation."
        }

        let manifestURL = outputDir.appendingPathComponent("recovery-manifest.json")
        let manifestObj: [String: Any] = [
            "target_name": report.targetName,
            "sha256": report.sha256,
            "format": report.format,
            "assembly_name": assemblyName,
            "target_framework": targetFramework,
            "is_unity_mono": report.isUnityMono,
            "completeness": completeness,
            "build_check_status": buildStatus,
            "type_count": exportableTypes.count,
            "missing_dependencies": report.missingDependencies
        ]
        let manifestData = try JSONSerialization.data(withJSONObject: manifestObj, options: [.prettyPrinted, .sortedKeys])
        try manifestData.write(to: manifestURL, options: .atomic)

        let readmeURL = outputDir.appendingPathComponent("README.md")
        let readme = """
        # Unbin C# Candidate Project — \(assemblyName)

        - **Source Target:** `\(report.targetName)` (`\(report.sha256)`)
        - **Format:** `\(report.format)` (Unity Mono: `\(report.isUnityMono)`)
        - **Completeness:** `\(completeness)` (ECMA-335 metadata skeleton; CIL method bodies require licensed `ilspycmd`)
        - **Target Framework:** `\(targetFramework)`
        - **Build Check Status:** `\(buildStatus)`
        - **Missing Host Dependencies:** \(report.missingDependencies.isEmpty ? "None" : report.missingDependencies.joined(separator: "; "))

        > Note: Unbin never executes target .NET/Mono assemblies during static analysis or candidate export.
        """
        try readme.write(to: readmeURL, atomically: true, encoding: .utf8)

        return DotNetCSharpCandidateResult(
            outputDirectory: outputDir.path,
            projectFile: csprojURL.path,
            targetFramework: targetFramework,
            generatedSourceFiles: generatedFiles.sorted(),
            manifestPath: manifestURL.path,
            readmePath: readmeURL.path,
            completeness: completeness,
            buildCheckStatus: buildStatus,
            buildCheckOutput: buildOutput,
            missingDependencies: report.missingDependencies,
            notes: [
                "Generated \(generatedFiles.count) C# skeleton file(s) from ECMA-335 metadata.",
                "Never executes target .NET or Unity Mono assemblies."
            ]
        )
    }

    private static func renderCSharpType(_ typeDef: DotNetTypeDefSummary, isUnityMono: Bool) -> String {
        var lines: [String] = [
            "// Auto-generated by Unbin .NET/CIL Static Analyzer (Task 222)",
            "// Completeness: partial_recovery (method bodies require licensed ilspycmd)",
            "using System;",
            ""
        ]
        let safeType = sanitizeIdentifier(typeDef.typeName, fallback: "RecoveredType")
        let visibility = typeDef.visibility == "public" ? "public" : "internal"
        let declKeyword = typeDef.kind == "interface" ? "interface" : "class"

        let indent: String
        if !typeDef.namespaceName.isEmpty {
            lines.append("namespace \(typeDef.namespaceName)")
            lines.append("{")
            indent = "    "
        } else {
            indent = ""
        }

        if isUnityMono {
            lines.append("\(indent)// Unity Mono assembly type")
        }
        lines.append("\(indent)\(visibility) \(declKeyword) \(safeType)")
        lines.append("\(indent){")

        for field in typeDef.fields {
            let safeField = sanitizeIdentifier(field.name, fallback: "field")
            let mods = field.accessModifiers.filter { ["public", "private", "protected", "internal", "static", "readonly"].contains($0) }
            let prefix = mods.isEmpty ? "private" : mods.joined(separator: " ")
            lines.append("\(indent)    \(prefix) object \(safeField);")
        }

        for method in typeDef.methods {
            if method.name == ".ctor" || method.name == ".cctor" {
                continue
            }
            let safeMethod = sanitizeIdentifier(method.name, fallback: "Method")
            let mods = method.accessModifiers.filter { ["public", "private", "protected", "internal", "static"].contains($0) }
            let prefix = mods.isEmpty ? "public" : mods.joined(separator: " ")
            if typeDef.kind == "interface" {
                lines.append("\(indent)    void \(safeMethod)(); // RVA 0x\(String(method.rva, radix: 16))")
            } else {
                lines.append("\(indent)    \(prefix) void \(safeMethod)() // RVA 0x\(String(method.rva, radix: 16))")
                lines.append("\(indent)    {")
                lines.append("\(indent)        throw new NotImplementedException(\"CIL body not decompiled\");")
                lines.append("\(indent)    }")
            }
        }

        lines.append("\(indent)}")
        if !typeDef.namespaceName.isEmpty {
            lines.append("}")
        }
        lines.append("")
        return lines.joined(separator: "\n")
    }

    private static func sanitizeIdentifier(_ raw: String, fallback: String) -> String {
        let cleaned = raw.map { ch -> Character in
            (ch.isLetter || ch.isNumber || ch == "_") ? ch : "_"
        }
        let str = String(cleaned)
        guard let first = str.first else { return fallback }
        if first.isNumber {
            return "_\(str)"
        }
        return str
    }
}

// MARK: - Unified Backend Plugin Registration

struct DotNetCILBackendPlugin: AnalysisBackendPlugin {
    let descriptor = BackendPluginDescriptor(
        id: "unbin.builtin.dotnet-cil-static",
        displayName: "Unbin .NET / CIL & Unity Mono Static Analyzer",
        version: "1.0.0",
        license: "Project-Owned (Pure Swift ECMA-335; optional ilspycmd/dotnet MIT license-gated)",
        supportedFormats: [.dotNetCIL],
        supportedArchitectures: [.cilBytecode, .x86, .x86_64, .arm64],
        capabilityProfile: TargetCapabilityProfile(
            staticAnalysis: .verified,
            decompilation: .partial,
            sourceReconstruction: .partial,
            reproducibleBuild: .partial,
            behavioralVerification: .unsupported
        ),
        externalDependencies: ["ilspycmd (optional, MIT license-gated)", "dotnet (optional, MIT license-gated)"],
        readOnly: true,
        notes: "Pure-Swift read-only ECMA-335 CLR/BSJB metadata analyzer with Unity Mono Managed/ detection and SDK-style C# candidate project export."
    )

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .dotNetCIL
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        let report: DotNetCILReport
        do {
            report = try DotNetCILAnalyzer.inspectAssembly(at: request.targetURL)
        } catch {
            throw BackendPluginError.analysisFailed(error.localizedDescription)
        }
        let archs: [TargetArchitecture] = [.cilBytecode]
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: archs
        )
        let records = [
            UnifiedEvidenceRecord(
                id: "dotnet-static-\(report.sha256.prefix(12))",
                kind: .observed,
                category: "format",
                title: ".NET/CIL ECMA-335 Metadata (\(report.format))",
                detail: "assembly=\(report.assembly?.name ?? report.targetName), types=\(report.typeDefinitions.count), refs=\(report.assemblyReferences.count), clr=\(report.clrRuntimeVersion), unityMono=\(report.isUnityMono)",
                sourceBackendID: descriptor.id,
                sourceBackendVersion: descriptor.version,
                targetSHA256: report.sha256
            )
        ]
        let facts = FileFacts(
            name: report.targetName,
            format: report.isUnityMono ? "Unity Mono .NET Assembly (CIL)" : ".NET Managed Assembly (CIL)",
            platform: report.isUnityMono ? "Unity Mono" : ".NET / CLR",
            bundleIdentifier: report.assembly?.name,
            architectures: ["cil_bytecode", report.peArchitecture],
            bytes: report.bytes,
            sha256: report.sha256,
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: report.assemblyReferences.map { "\($0.name) (\($0.version))" },
            resources: [],
            symbols: report.typeDefinitions.flatMap { td in td.methods.map { "\(td.fullName).\($0.name)" } },
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: report.warnings
        )
        return UnifiedAnalysisArtifact(
            schemaVersion: UnifiedAnalysisArtifact.currentSchemaVersion,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            hostPlatform: .current,
            targetName: report.targetName,
            targetSHA256: report.sha256,
            format: .dotNetCIL,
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
