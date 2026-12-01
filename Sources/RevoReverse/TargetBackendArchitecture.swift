import Foundation
import CryptoKit

// MARK: - Unified Target Format, Architecture, Backend Plugin Contract & Capability Matrix (Task 216)

/// Canonical binary/package format recognized by Unbin's unified identification layer.
enum TargetBinaryFormat: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case machO = "macho"
    case macOSAppBundle = "macos_app"
    case iOSIPA = "ios_ipa"
    case peCOFF = "pe_coff"
    case elf = "elf"
    case electronASAR = "electron_asar"
    case androidAPK = "android_apk"
    case androidDEX = "android_dex"
    case javaJAR = "java_jar"
    case dotNetCIL = "dotnet_cil"
    case webAssembly = "wasm"
    case pythonBytecode = "python_pyc"
    case unityIL2CPP = "unity_il2cpp"
    case firmwareRaw = "firmware_raw"
    case flutterDartAOT = "flutter_dart_aot"
    case unknown = "unknown"

    var displayName: String {
        switch self {
        case .machO: return "Mach-O"
        case .macOSAppBundle: return "macOS Application Bundle (.app)"
        case .iOSIPA: return "iOS Application Archive (.ipa)"
        case .peCOFF: return "Windows PE/COFF"
        case .elf: return "Linux/Unix ELF"
        case .electronASAR: return "Electron ASAR"
        case .androidAPK: return "Android APK"
        case .androidDEX: return "Android DEX"
        case .javaJAR: return "Java Archive (JAR)"
        case .dotNetCIL: return ".NET / CIL Assembly"
        case .webAssembly: return "WebAssembly (WASM)"
        case .pythonBytecode: return "Python Bytecode (.pyc)"
        case .unityIL2CPP: return "Unity IL2CPP Metadata (global-metadata.dat)"
        case .firmwareRaw: return "Raw Firmware Image"
        case .flutterDartAOT: return "Flutter / Dart AOT Snapshot"
        case .unknown: return "Unknown"
        }
    }
}

/// Canonical target CPU / VM architecture. Strictly separated from host execution architecture.
enum TargetArchitecture: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case arm64 = "arm64"
    case arm64e = "arm64e"
    case x86_64 = "x86_64"
    case x86 = "x86"
    case arm32 = "arm32"
    case armv7 = "armv7"
    case riscv32 = "riscv32"
    case riscv64 = "riscv64"
    case mips = "mips"
    case mips64 = "mips64"
    case ppc = "ppc"
    case ppc64 = "ppc64"
    case loongarch32 = "loongarch32"
    case loongarch64 = "loongarch64"
    case wasm32 = "wasm32"
    case jvmBytecode = "jvm_bytecode"
    case dalvikBytecode = "dalvik_bytecode"
    case cilBytecode = "cil_bytecode"
    case javascript = "javascript"
    case pythonVM = "python_vm"
    case unknown = "unknown"

    static func parse(_ raw: String) -> TargetArchitecture {
        let normalized = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch normalized {
        case "arm64", "aarch64", "arm64-v8a": return .arm64
        case "arm64e": return .arm64e
        case "x86_64", "amd64", "x64": return .x86_64
        case "x86", "i386", "i686", "ia32": return .x86
        case "arm", "arm32", "armeabi": return .arm32
        case "armv7", "armv7s", "armeabi-v7a": return .armv7
        case "riscv32", "rv32": return .riscv32
        case "riscv64", "rv64": return .riscv64
        case "mips", "mipsel", "mips32": return .mips
        case "mips64", "mips64el": return .mips64
        case "ppc", "powerpc", "ppc32": return .ppc
        case "ppc64", "ppc64le", "powerpc64": return .ppc64
        case "loongarch32", "la32": return .loongarch32
        case "loongarch64", "la64": return .loongarch64
        case "wasm", "wasm32": return .wasm32
        case "jvm", "jvm_bytecode", "java": return .jvmBytecode
        case "dalvik", "dalvik_bytecode", "dex": return .dalvikBytecode
        case "cil", "cil_bytecode", "msil", "dotnet": return .cilBytecode
        case "js", "javascript", "ts", "typescript", "electron": return .javascript
        case "python", "python_vm", "pyc": return .pythonVM
        default: return .unknown
        }
    }
}

/// Host environment where Unbin is currently running.
struct HostPlatformInfo: Codable, Equatable, Sendable {
    var os: String
    var architecture: TargetArchitecture

    static var current: HostPlatformInfo {
        #if os(macOS)
        let osName = "macOS"
        #elseif os(Linux)
        let osName = "Linux"
        #elseif os(Windows)
        let osName = "Windows"
        #else
        let osName = "Unknown"
        #endif

        #if arch(arm64)
        let arch: TargetArchitecture = .arm64
        #elseif arch(x86_64)
        let arch: TargetArchitecture = .x86_64
        #else
        let arch: TargetArchitecture = .unknown
        #endif
        return HostPlatformInfo(os: osName, architecture: arch)
    }
}

/// Honest capability level per analysis dimension (Section 7.1).
enum CapabilitySupportLevel: String, Codable, Equatable, Sendable {
    case verified = "verified"
    case supported = "supported"
    case partial = "partial"
    case planned = "planned"
    case unsupported = "unsupported"
}

/// Per-dimension capability profile for a format/backend pair.
struct TargetCapabilityProfile: Codable, Equatable, Sendable {
    var staticAnalysis: CapabilitySupportLevel
    var decompilation: CapabilitySupportLevel
    var sourceReconstruction: CapabilitySupportLevel
    var reproducibleBuild: CapabilitySupportLevel
    var behavioralVerification: CapabilitySupportLevel

    enum CodingKeys: String, CodingKey {
        case staticAnalysis = "static_analysis"
        case decompilation
        case sourceReconstruction = "source_reconstruction"
        case reproducibleBuild = "reproducible_build"
        case behavioralVerification = "behavioral_verification"
    }
}

/// Result of unified safe format and architecture identification from magic bytes and path.
struct UnifiedTargetIdentification: Codable, Equatable, Sendable {
    var format: TargetBinaryFormat
    var architectures: [TargetArchitecture]
    var confidence: String // "magic_bytes", "container_extension", "unknown"
    var isContainer: Bool
    var notes: [String]
}

/// Safe, read-only target format & architecture identifier using magic bytes first, then container extension.
enum UnifiedTargetIdentifier {
    static func identify(url: URL, headerBytes: Data) -> UnifiedTargetIdentification {
        let ext = url.pathExtension.lowercased()
        let bytes = [UInt8](headerBytes)
        let magic4: UInt32 = bytes.count >= 4
            ? UInt32(bytes[0]) | (UInt32(bytes[1]) << 8) | (UInt32(bytes[2]) << 16) | (UInt32(bytes[3]) << 24)
            : 0

        // 1. macOS .app bundle
        if ext == "app" {
            return UnifiedTargetIdentification(
                format: .macOSAppBundle,
                architectures: [],
                confidence: "container_extension",
                isContainer: true,
                notes: ["macOS .app bundle; main Mach-O architecture resolved from Contents/MacOS executable."]
            )
        }

        // 2. Mach-O thin/fat magic bytes
        if magic4 == 0xfeedfacf || magic4 == 0xcffaedfe || magic4 == 0xfeedface || magic4 == 0xcefaedfe {
            let arch = parseMachOThinArchitecture(bytes: bytes, magic4: magic4)
            return UnifiedTargetIdentification(
                format: .machO,
                architectures: arch == .unknown ? [] : [arch],
                confidence: "magic_bytes",
                isContainer: false,
                notes: ["Mach-O thin binary identified by magic bytes."]
            )
        }
        if magic4 == 0xcafebabe || magic4 == 0xbebafeca {
            // Note: 0xCAFEBABE big-endian is shared between Mach-O Fat and Java class files.
            // Fat Mach-O has nfat_arch (big-endian) <= 32; Java .class has major_version >= 45.
            if bytes.count >= 8 {
                let nfat = (UInt32(bytes[4]) << 24) | (UInt32(bytes[5]) << 16) | (UInt32(bytes[6]) << 8) | UInt32(bytes[7])
                if nfat > 0 && nfat <= 32 {
                    var sliceArchs: [TargetArchitecture] = []
                    for i in 0..<Int(nfat) {
                        let off = 8 + i * 20
                        guard off + 8 <= bytes.count else { break }
                        let cputype = (UInt32(bytes[off]) << 24) | (UInt32(bytes[off + 1]) << 16) | (UInt32(bytes[off + 2]) << 8) | UInt32(bytes[off + 3])
                        let cpusubtype = (UInt32(bytes[off + 4]) << 24) | (UInt32(bytes[off + 5]) << 16) | (UInt32(bytes[off + 6]) << 8) | UInt32(bytes[off + 7])
                        let arch = mapMachOCPUType(cputype: cputype, cpusubtype: cpusubtype)
                        if arch != .unknown && !sliceArchs.contains(arch) {
                            sliceArchs.append(arch)
                        }
                    }
                    return UnifiedTargetIdentification(
                        format: .machO,
                        architectures: sliceArchs,
                        confidence: "magic_bytes",
                        isContainer: true,
                        notes: ["Mach-O Universal/Fat binary (\(nfat) slices); per-slice architectures resolved from fat_arch header."]
                    )
                }
                let majorVersion = (UInt16(bytes[6]) << 8) | UInt16(bytes[7])
                if majorVersion >= 45 {
                    return UnifiedTargetIdentification(
                        format: .javaJAR,
                        architectures: [.jvmBytecode],
                        confidence: "magic_bytes",
                        isContainer: false,
                        notes: ["Java .class bytecode identified by 0xCAFEBABE magic and major version \(majorVersion)."]
                    )
                }
            }
        }

        // 3. ELF (\x7fELF = 0x464c457f little-endian)
        if magic4 == 0x464c457f {
            let arch = parseELFArchitecture(bytes: bytes)
            return UnifiedTargetIdentification(
                format: .elf,
                architectures: [arch],
                confidence: "magic_bytes",
                isContainer: false,
                notes: ["ELF binary identified by magic bytes."]
            )
        }

        // 4. PE/COFF ("MZ")
        if bytes.count >= 2 && bytes[0] == 0x4d && bytes[1] == 0x5a {
            let arch = parsePEArchitecture(bytes: bytes)
            return UnifiedTargetIdentification(
                format: .peCOFF,
                architectures: [arch],
                confidence: "magic_bytes",
                isContainer: false,
                notes: ["PE/COFF binary identified by MZ header."]
            )
        }

        // 5. Android DEX ("dex\n" = 0x0a786564)
        if magic4 == 0x0a786564 {
            return UnifiedTargetIdentification(
                format: .androidDEX,
                architectures: [.dalvikBytecode],
                confidence: "magic_bytes",
                isContainer: false,
                notes: ["Android DEX bytecode identified by magic bytes."]
            )
        }

        // 6. WebAssembly ("\0asm" = 0x6d736100)
        if magic4 == 0x6d736100 {
            return UnifiedTargetIdentification(
                format: .webAssembly,
                architectures: [.wasm32],
                confidence: "magic_bytes",
                isContainer: false,
                notes: ["WebAssembly module identified by magic bytes."]
            )
        }

        // 6b. Unity IL2CPP global-metadata.dat (0xFAB11BAF)
        if magic4 == UnityIL2CPPAnalyzer.sanityMagic {
            return UnifiedTargetIdentification(
                format: .unityIL2CPP,
                architectures: [.cilBytecode],
                confidence: "magic_bytes",
                isContainer: false,
                notes: ["Unity IL2CPP global-metadata.dat identified by 0xFAB11BAF magic."]
            )
        }

        // 6d. Firmware containers (FDT/DTB 0xD00DFEED, uImage 0x27051956, SquashFS hsqs/sqsh, CPIO 070701)
        if FirmwareImageAnalyzer.isValidFirmwareHeader(bytes: bytes) {
            return UnifiedTargetIdentification(
                format: .firmwareRaw,
                architectures: [.unknown],
                confidence: "magic_bytes",
                isContainer: true,
                notes: ["Firmware container (FDT/DTB, uImage, SquashFS, or CPIO) identified by magic bytes."]
            )
        }

        // 6e. Raw Flutter / Dart AOT Snapshot (0xF5F5DCDC)
        if bytes.count >= 4 && Array(bytes[0..<4]) == FlutterDartAOTAnalyzer.snapshotMagic {
            return UnifiedTargetIdentification(
                format: .flutterDartAOT,
                architectures: [.unknown],
                confidence: "magic_bytes",
                isContainer: false,
                notes: ["Raw Flutter/Dart AOT snapshot identified by 0xF5F5DCDC magic bytes."]
            )
        }

        // 7. ZIP-based containers (PK\x03\x04)
        let isZipMagic = bytes.count >= 4 && bytes[0] == 0x50 && bytes[1] == 0x4b && bytes[2] == 0x03 && bytes[3] == 0x04
        if ext == "ipa" {
            return UnifiedTargetIdentification(
                format: .iOSIPA,
                architectures: [],
                confidence: isZipMagic ? "magic_bytes" : "container_extension",
                isContainer: true,
                notes: ["iOS IPA archive."]
            )
        }
        if ext == "apk" {
            return UnifiedTargetIdentification(
                format: .androidAPK,
                architectures: [.dalvikBytecode],
                confidence: isZipMagic ? "magic_bytes" : "container_extension",
                isContainer: true,
                notes: ["Android APK archive."]
            )
        }
        if ext == "jar" || ext == "class" {
            let isJAR = (ext == "jar")
            return UnifiedTargetIdentification(
                format: .javaJAR,
                architectures: [.jvmBytecode],
                confidence: (isJAR && isZipMagic) ? "magic_bytes" : "container_extension",
                isContainer: isJAR,
                notes: [isJAR ? "Java JAR archive." : "Java .class bytecode."]
            )
        }

        // 8. Electron ASAR (Chromium Pickle header: first uint32 == 4)
        if ext == "asar" || (bytes.count >= 16 && magic4 == 4) {
            return UnifiedTargetIdentification(
                format: .electronASAR,
                architectures: [.javascript],
                confidence: magic4 == 4 ? "magic_bytes" : "container_extension",
                isContainer: true,
                notes: ["Electron ASAR archive."]
            )
        }

        // 9. Extension fallbacks for planned formats
        if ext == "dex" {
            return UnifiedTargetIdentification(format: .androidDEX, architectures: [.dalvikBytecode], confidence: "container_extension", isContainer: false, notes: [])
        }
        if ext == "exe" || ext == "dll" {
            return UnifiedTargetIdentification(format: .peCOFF, architectures: [.unknown], confidence: "container_extension", isContainer: false, notes: [])
        }
        if ext == "elf" || ext == "so" {
            return UnifiedTargetIdentification(format: .elf, architectures: [.unknown], confidence: "container_extension", isContainer: false, notes: [])
        }
        if ext == "wasm" {
            return UnifiedTargetIdentification(format: .webAssembly, architectures: [.wasm32], confidence: "container_extension", isContainer: false, notes: [])
        }
        if ext == "pyc" {
            return UnifiedTargetIdentification(format: .pythonBytecode, architectures: [.pythonVM], confidence: "container_extension", isContainer: false, notes: [])
        }

        return UnifiedTargetIdentification(
            format: .unknown,
            architectures: [.unknown],
            confidence: "unknown",
            isContainer: false,
            notes: ["Unrecognized file header and extension."]
        )
    }

    static func identify(url: URL) -> UnifiedTargetIdentification {
        var header = Data()
        if let handle = try? FileHandle(forReadingFrom: url) {
            defer { try? handle.close() }
            header = (try? handle.read(upToCount: 512)) ?? Data()
        }
        return identify(url: url, headerBytes: header)
    }

    private static func parseMachOThinArchitecture(bytes: [UInt8], magic4: UInt32) -> TargetArchitecture {
        guard bytes.count >= 12 else { return .unknown }
        let isLittleEndian = (magic4 == 0xfeedfacf || magic4 == 0xfeedface)
        let cputype: UInt32
        let cpusubtype: UInt32
        if isLittleEndian {
            cputype = UInt32(bytes[4]) | (UInt32(bytes[5]) << 8) | (UInt32(bytes[6]) << 16) | (UInt32(bytes[7]) << 24)
            cpusubtype = UInt32(bytes[8]) | (UInt32(bytes[9]) << 8) | (UInt32(bytes[10]) << 16) | (UInt32(bytes[11]) << 24)
        } else {
            cputype = (UInt32(bytes[4]) << 24) | (UInt32(bytes[5]) << 16) | (UInt32(bytes[6]) << 8) | UInt32(bytes[7])
            cpusubtype = (UInt32(bytes[8]) << 24) | (UInt32(bytes[9]) << 16) | (UInt32(bytes[10]) << 8) | UInt32(bytes[11])
        }
        return mapMachOCPUType(cputype: cputype, cpusubtype: cpusubtype)
    }

    private static func mapMachOCPUType(cputype: UInt32, cpusubtype: UInt32) -> TargetArchitecture {
        switch cputype {
        case 0x0100000c: // CPU_TYPE_ARM64
            let subtype = cpusubtype & 0x00ffffff
            return subtype == 2 ? .arm64e : .arm64
        case 0x01000007: // CPU_TYPE_X86_64
            return .x86_64
        case 0x00000007: // CPU_TYPE_X86
            return .x86
        case 0x0000000c: // CPU_TYPE_ARM
            let subtype = cpusubtype & 0x00ffffff
            return (subtype == 9 || subtype == 11) ? .armv7 : .arm32
        default:
            return .unknown
        }
    }

    private static func parseELFArchitecture(bytes: [UInt8]) -> TargetArchitecture {
        guard bytes.count >= 20 else { return .unknown }
        let is64Bit = (bytes[4] == 2)
        let isLittleEndian = (bytes[5] != 2) // ELFDATA2LSB == 1, ELFDATA2MSB == 2
        let eMachine: UInt16 = isLittleEndian
            ? UInt16(bytes[18]) | (UInt16(bytes[19]) << 8)
            : (UInt16(bytes[18]) << 8) | UInt16(bytes[19])
        switch eMachine {
        case 3: return .x86         // EM_386
        case 8: return is64Bit ? .mips64 : .mips // EM_MIPS
        case 20: return .ppc        // EM_PPC
        case 21: return .ppc64      // EM_PPC64
        case 40: return .arm32      // EM_ARM
        case 62: return .x86_64     // EM_X86_64
        case 183: return .arm64     // EM_AARCH64
        case 243: return is64Bit ? .riscv64 : .riscv32 // EM_RISCV
        case 258: return is64Bit ? .loongarch64 : .loongarch32 // EM_LOONGARCH
        default: return .unknown
        }
    }

    private static func parsePEArchitecture(bytes: [UInt8]) -> TargetArchitecture {
        guard bytes.count >= 0x40 else { return .unknown }
        let peOffset = Int(UInt32(bytes[0x3c]) | (UInt32(bytes[0x3d]) << 8) | (UInt32(bytes[0x3e]) << 16) | (UInt32(bytes[0x3f]) << 24))
        guard peOffset >= 0, peOffset + 6 <= bytes.count else { return .unknown }
        guard bytes[peOffset] == 0x50, bytes[peOffset + 1] == 0x45, bytes[peOffset + 2] == 0x00, bytes[peOffset + 3] == 0x00 else {
            return .unknown
        }
        let machine = UInt16(bytes[peOffset + 4]) | (UInt16(bytes[peOffset + 5]) << 8)
        switch machine {
        case 0x014c: return .x86        // IMAGE_FILE_MACHINE_I386
        case 0x8664: return .x86_64     // IMAGE_FILE_MACHINE_AMD64
        case 0xaa64: return .arm64      // IMAGE_FILE_MACHINE_ARM64
        case 0x01c0, 0x01c4: return .arm32
        default: return .unknown
        }
    }
}

// MARK: - Unified Evidence Schema (Version 1)

struct UnifiedEvidenceRecord: Codable, Equatable, Sendable {
    var id: String
    var kind: EvidenceKind
    var category: String // "format", "symbol", "dependency", "resource", "security", "boundary"
    var title: String
    var detail: String
    var sourceBackendID: String
    var sourceBackendVersion: String
    var targetSHA256: String
}

struct UnifiedAnalysisArtifact: Codable, Equatable, Sendable {
    static let currentSchemaVersion = 1

    var schemaVersion: Int
    var backendID: String
    var backendVersion: String
    var hostPlatform: HostPlatformInfo
    var targetName: String
    var targetSHA256: String
    var format: TargetBinaryFormat
    var architectures: [TargetArchitecture]
    var capabilityProfile: TargetCapabilityProfile
    var fileFacts: FileFacts
    var evidenceRecords: [UnifiedEvidenceRecord]
    var missingDependencies: [String]
    var supportBoundaries: [String]
    var cacheKey: String
}

// MARK: - Typed Backend Plugin Contract

struct BackendExecutionBudget: Codable, Equatable, Sendable {
    var timeoutSeconds: TimeInterval
    var maxOutputBytes: Int

    static let defaultStatic = BackendExecutionBudget(timeoutSeconds: 45, maxOutputBytes: 16 * 1_024 * 1_024)
}

struct BackendExecutionRequest: Sendable {
    var targetURL: URL
    var identification: UnifiedTargetIdentification
    var budget: BackendExecutionBudget
    var allowExternalTools: Bool

    init(targetURL: URL,
         identification: UnifiedTargetIdentification? = nil,
         budget: BackendExecutionBudget = .defaultStatic,
         allowExternalTools: Bool = true) {
        self.targetURL = targetURL
        self.identification = identification ?? UnifiedTargetIdentifier.identify(url: targetURL)
        self.budget = budget
        self.allowExternalTools = allowExternalTools
    }
}

enum BackendPluginError: LocalizedError, Equatable, Sendable {
    case unsupportedFormat(TargetBinaryFormat)
    case missingDependency(String)
    case budgetExceeded(String)
    case cancelled
    case analysisFailed(String)

    var errorDescription: String? {
        switch self {
        case .unsupportedFormat(let fmt): return "后端不支持格式：\(fmt.displayName)"
        case .missingDependency(let dep): return "缺少外部依赖：\(dep)"
        case .budgetExceeded(let msg): return "超出执行预算：\(msg)"
        case .cancelled: return "后端分析已取消"
        case .analysisFailed(let msg): return "后端分析失败：\(msg)"
        }
    }
}

struct BackendPluginDescriptor: Codable, Equatable, Sendable {
    var id: String
    var displayName: String
    var version: String
    var license: String
    var supportedFormats: [TargetBinaryFormat]
    var supportedArchitectures: [TargetArchitecture]
    var capabilityProfile: TargetCapabilityProfile
    var externalDependencies: [String]
    var readOnly: Bool
    var notes: String

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case version
        case license
        case supportedFormats = "supported_formats"
        case supportedArchitectures = "supported_architectures"
        case capabilityProfile = "capability_profile"
        case externalDependencies = "external_dependencies"
        case readOnly = "read_only"
        case notes
    }
}

protocol AnalysisBackendPlugin: Sendable {
    var descriptor: BackendPluginDescriptor { get }
    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool
    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact
}

enum BackendCacheKeyBuilder {
    static func makeKey(targetSHA256: String,
                        backendID: String,
                        backendVersion: String,
                        schemaVersion: Int = UnifiedAnalysisArtifact.currentSchemaVersion,
                        architectures: [TargetArchitecture]) -> String {
        let archPart = architectures.map(\.rawValue).sorted().joined(separator: ",")
        let raw = "\(schemaVersion)|\(backendID)|\(backendVersion)|\(targetSHA256)|\(archPart)"
        let digest = SHA256.hash(data: Data(raw.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Built-In Read-Only Backend Plugins (Reusing Verified Modules)

struct MachOStaticBackendPlugin: AnalysisBackendPlugin {
    let descriptor = BackendPluginDescriptor(
        id: "unbin.builtin.macho-static",
        displayName: "Unbin Mach-O / IPA Static Backend",
        version: "0.2.0",
        license: "Project-Owned (Uses Apple CLI tools otool/nm/lipo/codesign)",
        supportedFormats: [.machO, .macOSAppBundle, .iOSIPA],
        supportedArchitectures: [.arm64, .arm64e, .x86_64, .armv7],
        capabilityProfile: TargetCapabilityProfile(
            staticAnalysis: .verified,
            decompilation: .verified,
            sourceReconstruction: .partial,
            reproducibleBuild: .partial,
            behavioralVerification: .partial
        ),
        externalDependencies: ["/usr/bin/otool", "/usr/bin/nm", "/usr/bin/lipo", "/usr/bin/codesign"],
        readOnly: true,
        notes: "Wraps existing StaticAnalyzer for Mach-O/.app/.ipa. Encrypted images (cryptid=1) remain static-only."
    )

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        descriptor.supportedFormats.contains(identification.format)
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        guard canHandle(request.identification) else {
            throw BackendPluginError.unsupportedFormat(request.identification.format)
        }
        let facts: FileFacts
        do {
            facts = try StaticAnalyzer.inspect(request.targetURL)
        } catch {
            throw BackendPluginError.analysisFailed(error.localizedDescription)
        }
        let archs = facts.architectures.map(TargetArchitecture.parse)
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: facts.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: archs
        )
        let records = [
            UnifiedEvidenceRecord(
                id: "macho-format-\(facts.sha256.prefix(12))",
                kind: .observed,
                category: "format",
                title: "Mach-O Static Facts",
                detail: "format=\(facts.format), platform=\(facts.platform), archs=\(facts.architectures.joined(separator: ",")), symbols=\(facts.symbols.count), deps=\(facts.dependencies.count)",
                sourceBackendID: descriptor.id,
                sourceBackendVersion: descriptor.version,
                targetSHA256: facts.sha256
            )
        ]
        var boundaries = [
            "Read-only static inspection; target binary is never executed.",
            "Encrypted Mach-O images (cryptid=1) are not decrypted."
        ]
        if facts.encrypted == true {
            boundaries.append("Detected encrypted Mach-O image (cryptid=1): source reconstruction is blocked.")
        }
        return UnifiedAnalysisArtifact(
            schemaVersion: UnifiedAnalysisArtifact.currentSchemaVersion,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            hostPlatform: .current,
            targetName: facts.name,
            targetSHA256: facts.sha256,
            format: request.identification.format,
            architectures: archs.isEmpty ? request.identification.architectures : archs,
            capabilityProfile: descriptor.capabilityProfile,
            fileFacts: facts,
            evidenceRecords: records,
            missingDependencies: [],
            supportBoundaries: boundaries,
            cacheKey: cacheKey
        )
    }
}

struct ElectronASARBackendPlugin: AnalysisBackendPlugin {
    let descriptor = BackendPluginDescriptor(
        id: "unbin.builtin.electron-asar",
        displayName: "Unbin Electron ASAR Static Backend",
        version: "0.2.0",
        license: "Project-Owned (Pure Swift)",
        supportedFormats: [.electronASAR],
        supportedArchitectures: [.javascript],
        capabilityProfile: TargetCapabilityProfile(
            staticAnalysis: .verified,
            decompilation: .unsupported,
            sourceReconstruction: .verified,
            reproducibleBuild: .partial,
            behavioralVerification: .unsupported
        ),
        externalDependencies: ["node (optional, syntax-only `node --check`)"],
        readOnly: true,
        notes: "Wraps ElectronASARAnalyzer and ElectronModuleCandidateExporter for read-only Pickle header, package.json, module graph, source-map TS/JS candidate export, and non-executing `node --check` syntax validation."
    )

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .electronASAR
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        guard canHandle(request.identification) else {
            throw BackendPluginError.unsupportedFormat(request.identification.format)
        }
        let report: ElectronPackageReport
        do {
            report = try ElectronASARAnalyzer.inspectASAR(at: request.targetURL)
        } catch {
            throw BackendPluginError.analysisFailed(error.localizedDescription)
        }
        let facts = ElectronASARAnalyzer.toFileFacts(report)
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: [.javascript]
        )
        let records = [
            UnifiedEvidenceRecord(
                id: "asar-pkg-\(report.sha256.prefix(12))",
                kind: .observed,
                category: "format",
                title: "Electron ASAR Manifest & IPC",
                detail: "package=\(report.packageName ?? "unknown"), files=\(report.totalFileCount), ipc=\(report.ipcChannels.count), preloads=\(report.preloadScripts.count)",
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
            format: .electronASAR,
            architectures: [.javascript],
            capabilityProfile: descriptor.capabilityProfile,
            fileFacts: facts,
            evidenceRecords: records,
            missingDependencies: report.missingDependencies,
            supportBoundaries: report.supportBoundaries,
            cacheKey: cacheKey
        )
    }
}

struct AndroidAPKBackendPlugin: AnalysisBackendPlugin {
    let descriptor = BackendPluginDescriptor(
        id: "unbin.builtin.android-apk-dex",
        displayName: "Unbin Android APK/DEX Static Backend",
        version: "0.2.0",
        license: "Project-Owned (Pure Swift + /usr/bin/unzip)",
        supportedFormats: [.androidAPK, .androidDEX],
        supportedArchitectures: [.dalvikBytecode, .arm64, .armv7, .x86_64, .x86],
        capabilityProfile: TargetCapabilityProfile(
            staticAnalysis: .verified,
            decompilation: .planned,
            sourceReconstruction: .planned,
            reproducibleBuild: .planned,
            behavioralVerification: .unsupported
        ),
        externalDependencies: ["/usr/bin/unzip"],
        readOnly: true,
        notes: "Wraps AndroidAPKAnalyzer for read-only APK/AXML/DEX static metadata inspection."
    )

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .androidAPK || identification.format == .androidDEX
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        guard canHandle(request.identification) else {
            throw BackendPluginError.unsupportedFormat(request.identification.format)
        }
        let report: AndroidAPKReport
        do {
            if request.identification.format == .androidDEX {
                report = try AndroidAPKAnalyzer.inspectDEX(at: request.targetURL)
            } else {
                report = try AndroidAPKAnalyzer.inspectAPK(at: request.targetURL)
            }
        } catch {
            throw BackendPluginError.analysisFailed(error.localizedDescription)
        }
        let facts = AndroidAPKAnalyzer.toFileFacts(report)
        var archs: [TargetArchitecture] = [.dalvikBytecode]
        for abi in report.nativeABIs {
            let parsed = TargetArchitecture.parse(abi)
            if parsed != .unknown && !archs.contains(parsed) {
                archs.append(parsed)
            }
        }
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: archs
        )
        let records = [
            UnifiedEvidenceRecord(
                id: "android-pkg-\(report.sha256.prefix(12))",
                kind: .observed,
                category: "format",
                title: "Android APK/DEX Static Metadata",
                detail: "package=\(report.manifest?.packageName ?? "unknown"), dex_files=\(report.dexFiles.count), native_abis=\(report.nativeABIs.joined(separator: ","))",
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
            format: request.identification.format,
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

/// Built-in read-only PE/COFF backend plugin (x86, x86_64, ARM64).
struct PECOFFBackendPlugin: AnalysisBackendPlugin {
    let descriptor = BackendPluginDescriptor(
        id: "unbin.builtin.pe-coff-static",
        displayName: "Unbin PE/COFF Static Analyzer",
        version: "1.0.0",
        license: "Project-Owned (Pure Swift)",
        supportedFormats: [.peCOFF],
        supportedArchitectures: [.x86, .x86_64, .arm64, .armv7, .arm32],
        capabilityProfile: TargetCapabilityProfile(
            staticAnalysis: .verified,
            decompilation: .planned,
            sourceReconstruction: .planned,
            reproducibleBuild: .unsupported,
            behavioralVerification: .unsupported
        ),
        externalDependencies: [],
        readOnly: true,
        notes: "Pure-Swift read-only PE32/PE32+ static analyzer (headers, sections, entropy, mitigations, imports, exports, CLR detection)."
    )

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .peCOFF
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        let report: PECOFFReport
        do {
            report = try PECOFFAnalyzer.inspectPE(at: request.targetURL)
        } catch {
            throw BackendPluginError.analysisFailed(error.localizedDescription)
        }
        let facts = PECOFFAnalyzer.toFileFacts(report)
        let arch = TargetArchitecture.parse(report.architecture)
        let archs: [TargetArchitecture] = arch == .unknown ? [.unknown] : [arch]
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: archs
        )
        let records = [
            UnifiedEvidenceRecord(
                id: "pe-static-\(report.sha256.prefix(12))",
                kind: .observed,
                category: "format",
                title: "PE/COFF Static Metadata (\(report.architecture))",
                detail: "format=\(report.format), subsystem=\(report.subsystem), sections=\(report.sections.count), imports=\(report.imports.count), exports=\(report.exports.count), dotnet=\(report.isDotNetManaged)",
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
            format: .peCOFF,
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

/// Built-in read-only ELF backend plugin (x86, x86_64, ARM32, AArch64).
struct ELFBackendPlugin: AnalysisBackendPlugin {
    let descriptor = BackendPluginDescriptor(
        id: "unbin.builtin.elf-static",
        displayName: "Unbin ELF Static Analyzer",
        version: "1.0.0",
        license: "Project-Owned (Pure Swift)",
        supportedFormats: [.elf],
        supportedArchitectures: [.x86, .x86_64, .arm32, .arm64, .riscv32, .riscv64, .mips, .mips64, .ppc, .ppc64, .loongarch32, .loongarch64],
        capabilityProfile: TargetCapabilityProfile(
            staticAnalysis: .verified,
            decompilation: .planned,
            sourceReconstruction: .planned,
            reproducibleBuild: .unsupported,
            behavioralVerification: .unsupported
        ),
        externalDependencies: [],
        readOnly: true,
        notes: "Pure-Swift read-only ELF32/ELF64 static analyzer (headers, segments, sections, entropy, dynamic dependencies, symbols, PIE/NX/RELRO/Canary mitigations)."
    )

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .elf
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        let report: ELFReport
        do {
            report = try ELFAnalyzer.inspectELF(at: request.targetURL)
        } catch {
            throw BackendPluginError.analysisFailed(error.localizedDescription)
        }
        let facts = ELFAnalyzer.toFileFacts(report)
        let arch = TargetArchitecture.parse(report.architecture)
        let archs: [TargetArchitecture] = arch == .unknown ? [.unknown] : [arch]
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: archs
        )
        let records = [
            UnifiedEvidenceRecord(
                id: "elf-static-\(report.sha256.prefix(12))",
                kind: .observed,
                category: "format",
                title: "ELF Static Metadata (\(report.architecture))",
                detail: "format=\(report.format), type=\(report.elfType), segments=\(report.segments.count), sections=\(report.sections.count), needed=\(report.neededLibraries.count), exported=\(report.exportedSymbols.count), imported=\(report.importedSymbols.count)",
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
            format: .elf,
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

/// Built-in read-only Java JAR / .class backend plugin with license-gated mature tooling support (Task 221).
struct JavaJARBackendPlugin: AnalysisBackendPlugin {
    let descriptor = BackendPluginDescriptor(
        id: "unbin.builtin.java-jar-static",
        displayName: "Unbin Java JAR / Class Static Analyzer",
        version: "1.0.0",
        license: "Project-Owned (Pure Swift + unzip; optional JDK javap/javac gated by license)",
        supportedFormats: [.javaJAR],
        supportedArchitectures: [.jvmBytecode],
        capabilityProfile: TargetCapabilityProfile(
            staticAnalysis: .verified,
            decompilation: .partial,
            sourceReconstruction: .partial,
            reproducibleBuild: .partial,
            behavioralVerification: .unsupported
        ),
        externalDependencies: ["javap (optional, license-gated)", "javac (optional, isolated candidate compile check)"],
        readOnly: true,
        notes: "Pure-Swift read-only JAR/class static analyzer (MANIFEST.MF, constant pool, classes, fields, methods, strings) with license-gated javap disassembly and candidate Java stub export."
    )

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .javaJAR
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        let report: JavaJARReport
        do {
            if request.targetURL.pathExtension.lowercased() == "jar" {
                report = try JavaJARAnalyzer.inspectJAR(at: request.targetURL, allowExternalTools: request.allowExternalTools)
            } else {
                report = try JavaJARAnalyzer.inspectClassFile(at: request.targetURL, allowExternalTools: request.allowExternalTools)
            }
        } catch {
            throw BackendPluginError.analysisFailed(error.localizedDescription)
        }
        let facts = JavaJARAnalyzer.toFileFacts(report)
        let archs: [TargetArchitecture] = [.jvmBytecode]
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: archs
        )
        let records = [
            UnifiedEvidenceRecord(
                id: "java-static-\(report.sha256.prefix(12))",
                kind: .observed,
                category: "format",
                title: "Java/JVM Static Metadata (\(report.format))",
                detail: "classes=\(report.classes.count), packages=\(report.packages.count), mainClass=\(report.manifest?.mainClass ?? "none"), services=\(report.serviceProviders.count)",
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
            format: .javaJAR,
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

// MARK: - Backend Plugin Registry & Honest Capability Matrix

struct CapabilityMatrixEntry: Codable, Equatable, Sendable {
    var format: TargetBinaryFormat
    var architectures: [TargetArchitecture]
    var hostSupport: String
    var backendID: String?
    var license: String
    var capabilities: TargetCapabilityProfile
    var verificationStatus: String
    var limitations: String

    enum CodingKeys: String, CodingKey {
        case format
        case architectures
        case hostSupport = "host_support"
        case backendID = "backend_id"
        case license
        case capabilities
        case verificationStatus = "verification_status"
        case limitations
    }
}

struct BackendPluginRegistry: Sendable {
    let plugins: [any AnalysisBackendPlugin]

    static let shared = BackendPluginRegistry(plugins: [
        MachOStaticBackendPlugin(),
        ElectronASARBackendPlugin(),
        AndroidAPKBackendPlugin(),
        JavaJARBackendPlugin(),
        DotNetCILBackendPlugin(),
        PECOFFBackendPlugin(),
        ELFBackendPlugin(),
        WebAssemblyBackendPlugin(),
        PythonBytecodeBackendPlugin(),
        UnityIL2CPPBackendPlugin(),
        FirmwareImageBackendPlugin(),
        FlutterDartAOTBackendPlugin()
    ])

    func descriptors() -> [BackendPluginDescriptor] {
        plugins.map(\.descriptor)
    }

    func plugin(for identification: UnifiedTargetIdentification) -> (any AnalysisBackendPlugin)? {
        plugins.first { $0.canHandle(identification) }
    }

    func analyze(url: URL, budget: BackendExecutionBudget = .defaultStatic) throws -> UnifiedAnalysisArtifact {
        let identification = UnifiedTargetIdentifier.identify(url: url)
        guard let plugin = plugin(for: identification) else {
            throw BackendPluginError.unsupportedFormat(identification.format)
        }
        let request = BackendExecutionRequest(targetURL: url, identification: identification, budget: budget)
        return try plugin.analyze(request)
    }

    /// Honest, evidence-backed capability matrix covering implemented and planned formats (Section 7.1).
    static func capabilityMatrix() -> [CapabilityMatrixEntry] {
        [
            CapabilityMatrixEntry(
                format: .machO,
                architectures: [.arm64, .arm64e, .x86_64, .armv7],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.macho-static",
                license: "Project-Owned + Ghidra (Apache-2.0)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .verified,
                    sourceReconstruction: .partial,
                    reproducibleBuild: .partial,
                    behavioralVerification: .partial
                ),
                verificationStatus: "verified_owned_fixtures",
                limitations: "Static analysis verified across arm64/arm64e/x86_64/armv7; full rebuild & bounded verification on unencrypted macOS ARM64; armv7 native execution and encrypted images (cryptid=1) are unsupported."
            ),
            CapabilityMatrixEntry(
                format: .iOSIPA,
                architectures: [.arm64, .arm64e],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.macho-static",
                license: "Project-Owned + Ghidra (Apache-2.0)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .supported,
                    sourceReconstruction: .partial,
                    reproducibleBuild: .unsupported,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_static_only",
                limitations: "Static analysis and ObjC/Swift metadata supported; FairPlay decryption and macOS native execution are unsupported."
            ),
            CapabilityMatrixEntry(
                format: .electronASAR,
                architectures: [.javascript],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.electron-asar",
                license: "Project-Owned (Pure Swift)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .unsupported,
                    sourceReconstruction: .verified,
                    reproducibleBuild: .partial,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_source_candidate_and_syntax",
                limitations: "Read-only ASAR module graph, source-map TS/JS & resource candidate export, and non-executing `node --check` syntax validation; minified bundles without maps, `.node` native addons, and V8 `.jsc` bytecode are bounded/unsupported; never executes target JS."
            ),
            CapabilityMatrixEntry(
                format: .androidAPK,
                architectures: [.dalvikBytecode, .arm64, .armv7, .x86_64, .x86],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.android-apk-dex",
                license: "Project-Owned (Pure Swift + unzip; jadx/apktool/aapt2 Apache-2.0 gated)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .planned,
                    sourceReconstruction: .planned,
                    reproducibleBuild: .planned,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_static_and_tooling_gate",
                limitations: "Read-only APK/AXML/DEX metadata, native ABI enumeration, and license-gated mature tooling inventory; jadx/apktool/aapt2 are currently missing on host and never auto-installed."
            ),
            CapabilityMatrixEntry(
                format: .javaJAR,
                architectures: [.jvmBytecode],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.java-jar-static",
                license: "Project-Owned (Pure Swift + unzip; optional JDK javap/javac license-gated)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .partial,
                    sourceReconstruction: .partial,
                    reproducibleBuild: .partial,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_real_jar_and_candidate_compile",
                limitations: "Pure-Swift JAR/.class static analysis, license-gated read-only javap disassembly, and isolated javac candidate stub compilation check verified; never executes target JVM bytecode."
            ),
            CapabilityMatrixEntry(
                format: .peCOFF,
                architectures: [.x86, .x86_64, .arm64],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.pe-coff-static",
                license: "Project-Owned (Pure Swift)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .planned,
                    sourceReconstruction: .partial,
                    reproducibleBuild: .partial,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_static_and_candidate_c",
                limitations: "Read-only PE32/PE32+ static analysis and portable C/C++ candidate emission + host syntax/object check verified on macOS; native Windows cross-linking requires MinGW/Zig sysroot, and Windows execution is unsupported on macOS."
            ),
            CapabilityMatrixEntry(
                format: .elf,
                architectures: [.x86, .x86_64, .arm32, .arm64, .riscv32, .riscv64, .mips, .mips64, .ppc, .ppc64, .loongarch32, .loongarch64],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.elf-static",
                license: "Project-Owned (Pure Swift)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .planned,
                    sourceReconstruction: .partial,
                    reproducibleBuild: .partial,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_static_extended_arches_and_candidate_c",
                limitations: "Read-only ELF32/ELF64 static analysis verified across x86/x86_64/ARM/AArch64/RISC-V(32/64)/MIPS(32/64 BE&LE)/PowerPC(32/64)/LoongArch(32/64) and portable C/C++ candidate emission + host syntax/object check verified on macOS; native Linux ELF cross-linking requires target cross-GCC/Zig sysroot, and Linux execution is unsupported on macOS."
            ),
            CapabilityMatrixEntry(
                format: .dotNetCIL,
                architectures: [.cilBytecode, .x86, .x86_64, .arm64],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.dotnet-cil-static",
                license: "Project-Owned (Pure Swift ECMA-335; optional ilspycmd/dotnet MIT license-gated)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .partial,
                    sourceReconstruction: .partial,
                    reproducibleBuild: .partial,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_ecma335_and_csharp_candidate",
                limitations: "Pure-Swift ECMA-335 CLR/BSJB metadata, TypeDef/TypeRef/Field/MethodDef/#US extraction, Unity Mono Managed/ detection, and SDK-style C# candidate export verified; full CIL method-body decompilation requires ilspycmd and host compilation requires dotnet SDK (both missing on host and never auto-installed)."
            ),
            CapabilityMatrixEntry(
                format: .webAssembly,
                architectures: [.wasm32],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.wasm-static",
                license: "Project-Owned (Pure Swift + optional WABT Apache-2.0)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .planned,
                    sourceReconstruction: .planned,
                    reproducibleBuild: .planned,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_static_wasm_sections",
                limitations: "Pure-Swift read-only WebAssembly binary header, section, type, import/export, WASI, name-section, and data-string analysis verified; full WAT/C decompilation requires optional WABT tools (missing on host, never auto-installed); never executes .wasm modules."
            ),
            CapabilityMatrixEntry(
                format: .pythonBytecode,
                architectures: [.pythonVM],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.python-pyc-static",
                license: "Project-Owned (Pure Swift PEP 552/marshal + PyInstaller TOC scanner)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .unsupported,
                    sourceReconstruction: .planned,
                    reproducibleBuild: .unsupported,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_static_pyc_and_pyinstaller",
                limitations: "Pure-Swift read-only PEP 552 .pyc header, bounded marshal code-object/name/constant reader, and PyInstaller MEI TOC scanner verified; untrusted .pyc is never executed or marshal.loads'd in-process; full Python source decompilation requires optional external tools."
            ),
            CapabilityMatrixEntry(
                format: .unityIL2CPP,
                architectures: [.cilBytecode],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.unity-il2cpp-static",
                license: "Project-Owned (Pure Swift IL2CPP metadata v24-v31; optional Il2CppDumper MIT)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .unsupported,
                    sourceReconstruction: .planned,
                    reproducibleBuild: .unsupported,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_static_il2cpp_metadata",
                limitations: "Pure-Swift read-only global-metadata.dat (0xFAB11BAF, v24-v31) table/string/image parser and companion native binary correlation verified; encrypted/obfuscated metadata fails closed; full C# method-body decompilation and native CodeRegistration pointer recovery are unsupported."
            ),
            CapabilityMatrixEntry(
                format: .firmwareRaw,
                architectures: [.arm32, .arm64, .mips, .riscv64, .unknown],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.firmware-static",
                license: "Project-Owned (Pure Swift read-only scanner + FDT/DTB)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .unsupported,
                    sourceReconstruction: .unsupported,
                    reproducibleBuild: .unsupported,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_static_firmware_scanner_and_fdt",
                limitations: "Pure-Swift read-only sliding-window entropy profiling, container magic scanning (FDT/DTB, uImage, SquashFS, CPIO, gzip/xz/lz4/zstd), U-Boot uImage header parsing, and Flattened DeviceTree (FDT/DTB) node/property inspection verified; filesystem extraction (binwalk/unsquashfs/dtc missing on host), rebuild, and execution are unsupported."
            ),
            CapabilityMatrixEntry(
                format: .flutterDartAOT,
                architectures: [.arm64, .arm32, .x86_64, .unknown],
                hostSupport: "macOS arm64",
                backendID: "unbin.builtin.flutter-dart-aot-static",
                license: "Project-Owned (Pure Swift read-only snapshot detector)",
                capabilities: TargetCapabilityProfile(
                    staticAnalysis: .verified,
                    decompilation: .unsupported,
                    sourceReconstruction: .unsupported,
                    reproducibleBuild: .unsupported,
                    behavioralVerification: .unsupported
                ),
                verificationStatus: "verified_static_flutter_dart_aot_detector",
                limitations: "Pure-Swift read-only detection of _kDart*Snapshot* symbols, 0xF5F5DCDC snapshot headers, Dart SDK version hash, build mode, and package string triage verified; full Dart AOT decompilation (flutter/dart/blutter missing on host), rebuild, and execution are unsupported."
            )
        ]
    }
}
