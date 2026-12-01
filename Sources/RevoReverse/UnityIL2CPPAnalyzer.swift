import Foundation
import CryptoKit

// MARK: - Unity IL2CPP global-metadata.dat Pure-Swift Read-Only Static Analyzer (Task 257 / 223d)

enum UnityIL2CPPAnalyzerError: Error, LocalizedError, Equatable {
    case fileTooSmall(Int)
    case encryptedOrObfuscatedMetadata(String)
    case unsupportedVersion(UInt32)
    case invalidTableBounds(table: String, offset: Int, size: Int, fileSize: Int)

    var errorDescription: String? {
        switch self {
        case .fileTooSmall(let n):
            return "Unity IL2CPP global-metadata.dat is too small (\(n) bytes); expected at least 184 bytes."
        case .encryptedOrObfuscatedMetadata(let reason):
            return "Unity IL2CPP metadata failed validation (possible encryption or obfuscation): \(reason)"
        case .unsupportedVersion(let v):
            return "Unsupported Unity IL2CPP metadata version \(v); supported read-only versions are 24...31."
        case .invalidTableBounds(let table, let offset, let size, let fileSize):
            return "Unity IL2CPP metadata table '\(table)' bounds [\(offset)..<\(offset + size)] exceed file size \(fileSize) (possible obfuscation or corruption)."
        }
    }
}

struct UnityIL2CPPTableRange: Codable, Equatable, Sendable {
    var name: String
    var offset: Int
    var size: Int
}

struct UnityIL2CPPCompanionBinary: Codable, Equatable, Sendable {
    var fileName: String
    var relativePath: String
    var detectedFormat: String
    var architectures: [String]
}

struct UnityIL2CPPStaticReport: Codable, Equatable, Sendable {
    var targetPath: String
    var sha256: String
    var fileSize: Int
    var magic: String
    var metadataVersion: UInt32
    var tables: [UnityIL2CPPTableRange]
    var stringLiteralCount: Int
    var stringLiteralSamples: [String]
    var stringTableCount: Int
    var stringTableSamples: [String]
    var imageNameSamples: [String]
    var typeDefinitionTableBytes: Int
    var methodDefinitionTableBytes: Int
    var fieldDefinitionTableBytes: Int
    var companionNativeBinaries: [UnityIL2CPPCompanionBinary]
    var provenance: String
    var missingDependencies: [String]
    var unsupportedBoundaries: [String]
    var warnings: [String]
}

enum UnityIL2CPPAnalyzer {
    static let sanityMagic: UInt32 = 0xFAB11BAF
    static let minimumHeaderSize = 0xB8 // 184 bytes through assembliesOffset/Size

    /// Fast read-only magic check (`0xFAB11BAF` little-endian: AF 1B B1 FA).
    static func isValidIL2CPPMetadataHeader(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 8), header.count >= 8 else { return false }
        let b = [UInt8](header)
        let magic = UInt32(b[0]) | (UInt32(b[1]) << 8) | (UInt32(b[2]) << 16) | (UInt32(b[3]) << 24)
        let version = UInt32(b[4]) | (UInt32(b[5]) << 8) | (UInt32(b[6]) << 16) | (UInt32(b[7]) << 24)
        return magic == sanityMagic && (24...31).contains(version)
    }

    /// Pure-Swift read-only parser for Unity IL2CPP `global-metadata.dat` (v24–v31).
    /// Fails closed on invalid magic, unsupported version, or out-of-bounds table offsets.
    static func inspectMetadata(at url: URL) throws -> UnityIL2CPPStaticReport {
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let bytes = [UInt8](data)

        guard bytes.count >= minimumHeaderSize else {
            throw UnityIL2CPPAnalyzerError.fileTooSmall(bytes.count)
        }

        let magic = readU32LE(bytes, at: 0)
        guard magic == sanityMagic else {
            throw UnityIL2CPPAnalyzerError.encryptedOrObfuscatedMetadata(
                String(format: "unexpected magic 0x%08X (expected 0x%08X)", magic, sanityMagic)
            )
        }

        let version = readU32LE(bytes, at: 4)
        guard (24...31).contains(version) else {
            throw UnityIL2CPPAnalyzerError.unsupportedVersion(version)
        }

        let tableSpecs: [(String, Int)] = [
            ("stringLiteral", 0x08),
            ("stringLiteralData", 0x10),
            ("string", 0x18),
            ("events", 0x20),
            ("properties", 0x28),
            ("methods", 0x30),
            ("fields", 0x60),
            ("typeDefinitions", 0xA0),
            ("images", 0xA8),
            ("assemblies", 0xB0)
        ]

        var tables: [UnityIL2CPPTableRange] = []
        var tableMap: [String: UnityIL2CPPTableRange] = [:]
        for (name, headerOffset) in tableSpecs {
            let offset = Int(Int32(bitPattern: readU32LE(bytes, at: headerOffset)))
            let size = Int(Int32(bitPattern: readU32LE(bytes, at: headerOffset + 4)))
            guard offset >= 0, size >= 0, offset <= bytes.count, size <= bytes.count - offset else {
                throw UnityIL2CPPAnalyzerError.invalidTableBounds(
                    table: name,
                    offset: offset,
                    size: size,
                    fileSize: bytes.count
                )
            }
            let range = UnityIL2CPPTableRange(name: name, offset: offset, size: size)
            tables.append(range)
            tableMap[name] = range
        }

        var warnings: [String] = []

        // Parse string literals
        let slTable = tableMap["stringLiteral"]!
        let slData = tableMap["stringLiteralData"]!
        let literalCount = slTable.size / 8
        var literalSamples: [String] = []
        for idx in 0..<min(literalCount, 256) {
            let entryOff = slTable.offset + idx * 8
            guard entryOff + 8 <= bytes.count else { break }
            let first = Int(readU32LE(bytes, at: entryOff))
            let second = Int(readU32LE(bytes, at: entryOff + 4))
            // Standard layout: (length, dataIndex); some v29 variants swap to (dataIndex, length).
            let candidate: (Int, Int)?
            if first <= 4096 && second <= slData.size && first <= slData.size - second {
                candidate = (second, first)
            } else if second <= 4096 && first <= slData.size && second <= slData.size - first {
                candidate = (first, second)
            } else {
                candidate = nil
            }
            if let (dataIdx, length) = candidate, length > 0 {
                let start = slData.offset + dataIdx
                let end = start + length
                if end <= bytes.count, let str = String(bytes: bytes[start..<end], encoding: .utf8) {
                    let trimmed = str.trimmingCharacters(in: .controlCharacters)
                    if !trimmed.isEmpty && literalSamples.count < 64 {
                        literalSamples.append(trimmed)
                    }
                }
            }
        }

        // Parse null-terminated string table
        let strTable = tableMap["string"]!
        var stringTableSamples: [String] = []
        var stringTableCount = 0
        if strTable.size > 0 {
            var cursor = strTable.offset
            let limit = strTable.offset + strTable.size
            while cursor < limit && stringTableCount < 10_000 {
                var end = cursor
                while end < limit && bytes[end] != 0 {
                    end += 1
                }
                if end > cursor {
                    stringTableCount += 1
                    if stringTableSamples.count < 64,
                       let s = String(bytes: bytes[cursor..<end], encoding: .utf8),
                       !s.isEmpty {
                        stringTableSamples.append(s)
                    }
                }
                cursor = end + 1
            }
        }

        // Parse image definition names (first Int32 of each 40-byte Il2CppImageDefinition is nameIndex)
        let imgTable = tableMap["images"]!
        var imageNameSamples: [String] = []
        let imageStride = 40
        if imgTable.size >= imageStride && strTable.size > 0 {
            let count = min(imgTable.size / imageStride, 64)
            for idx in 0..<count {
                let entryOff = imgTable.offset + idx * imageStride
                let nameIndex = Int(Int32(bitPattern: readU32LE(bytes, at: entryOff)))
                if let name = readNullTerminatedString(bytes: bytes, table: strTable, index: nameIndex),
                   !name.isEmpty {
                    imageNameSamples.append(name)
                }
            }
        }

        let companions = findCompanionNativeBinaries(near: url)
        if companions.isEmpty {
            warnings.append("No sibling/parent IL2CPP native binary (GameAssembly.dll / libil2cpp.so / UnityFramework) found near global-metadata.dat.")
        }

        return UnityIL2CPPStaticReport(
            targetPath: url.path,
            sha256: sha256,
            fileSize: bytes.count,
            magic: String(format: "0x%08X", magic),
            metadataVersion: version,
            tables: tables,
            stringLiteralCount: literalCount,
            stringLiteralSamples: literalSamples,
            stringTableCount: stringTableCount,
            stringTableSamples: stringTableSamples,
            imageNameSamples: imageNameSamples,
            typeDefinitionTableBytes: tableMap["typeDefinitions"]?.size ?? 0,
            methodDefinitionTableBytes: tableMap["methods"]?.size ?? 0,
            fieldDefinitionTableBytes: tableMap["fields"]?.size ?? 0,
            companionNativeBinaries: companions,
            provenance: "unbin.builtin.unity-il2cpp-static/1.0",
            missingDependencies: [
                "Il2CppDumper (optional, MIT, not installed on host; never auto-installed)"
            ],
            unsupportedBoundaries: [
                "Full C# method-body decompilation and CodeRegistration/MetadataRegistration native pointer recovery are unsupported in pure-Swift static mode.",
                "Encrypted or obfuscated global-metadata.dat files fail closed and are never decrypted.",
                "Target native binaries and Unity code are never executed."
            ],
            warnings: warnings
        )
    }

    static func toFileFacts(_ report: UnityIL2CPPStaticReport) -> FileFacts {
        let name = URL(fileURLWithPath: report.targetPath).lastPathComponent
        var combinedStrings = report.imageNameSamples + report.stringLiteralSamples + report.stringTableSamples
        if combinedStrings.count > 128 {
            combinedStrings = Array(combinedStrings.prefix(128))
        }
        return FileFacts(
            name: name,
            format: "Unity IL2CPP Metadata (v\(report.metadataVersion))",
            platform: "Unity IL2CPP",
            bundleIdentifier: report.imageNameSamples.first,
            architectures: ["cil_bytecode"],
            bytes: Int64(report.fileSize),
            sha256: report.sha256,
            executableSHA256: report.sha256,
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: report.companionNativeBinaries.map(\.fileName),
            resources: report.companionNativeBinaries.map(\.relativePath),
            symbols: combinedStrings,
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: report.warnings + report.missingDependencies + report.unsupportedBoundaries
        )
    }

    private static func findCompanionNativeBinaries(near metadataURL: URL) -> [UnityIL2CPPCompanionBinary] {
        let candidateNames: Set<String> = [
            "gameassembly.dll",
            "libil2cpp.so",
            "unityframework",
            "gameassembly.dylib"
        ]
        var searchDirs: [URL] = []
        let dir1 = metadataURL.deletingLastPathComponent()
        searchDirs.append(dir1)
        let dir2 = dir1.deletingLastPathComponent()
        if dir2.path != dir1.path { searchDirs.append(dir2) }
        let dir3 = dir2.deletingLastPathComponent()
        if dir3.path != dir2.path { searchDirs.append(dir3) }

        var results: [UnityIL2CPPCompanionBinary] = []
        var seenPaths: Set<String> = []
        let fm = FileManager.default

        for dir in searchDirs {
            guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.isRegularFileKey], options: [.skipsHiddenFiles]) else {
                continue
            }
            for item in items {
                let lower = item.lastPathComponent.lowercased()
                guard candidateNames.contains(lower), !seenPaths.contains(item.path) else { continue }
                seenPaths.insert(item.path)
                let ident = UnifiedTargetIdentifier.identify(url: item)
                results.append(UnityIL2CPPCompanionBinary(
                    fileName: item.lastPathComponent,
                    relativePath: item.path,
                    detectedFormat: ident.format.rawValue,
                    architectures: ident.architectures.map(\.rawValue)
                ))
            }
        }
        return results.sorted { $0.fileName < $1.fileName }
    }

    private static func readNullTerminatedString(bytes: [UInt8], table: UnityIL2CPPTableRange, index: Int) -> String? {
        guard index >= 0, index < table.size else { return nil }
        let start = table.offset + index
        let limit = table.offset + table.size
        var end = start
        while end < limit && bytes[end] != 0 {
            end += 1
        }
        guard end > start else { return "" }
        return String(bytes: bytes[start..<end], encoding: .utf8)
    }

    private static func readU32LE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }
}

// MARK: - Built-in Read-Only Backend Plugin

struct UnityIL2CPPBackendPlugin: AnalysisBackendPlugin {
    var descriptor: BackendPluginDescriptor {
        BackendPluginDescriptor(
            id: "unbin.builtin.unity-il2cpp-static",
            displayName: "Unity IL2CPP Metadata Static Analyzer",
            version: "1.0.0",
            license: "Project-Owned (Pure Swift)",
            supportedFormats: [.unityIL2CPP],
            supportedArchitectures: [.cilBytecode],
            capabilityProfile: TargetCapabilityProfile(
                staticAnalysis: .verified,
                decompilation: .unsupported,
                sourceReconstruction: .planned,
                reproducibleBuild: .unsupported,
                behavioralVerification: .unsupported
            ),
            externalDependencies: ["Il2CppDumper (optional, MIT, not installed)"],
            readOnly: true,
            notes: "Pure-Swift read-only Unity IL2CPP global-metadata.dat (0xFAB11BAF, v24-v31) parser and companion native binary correlator."
        )
    }

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .unityIL2CPP
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        let report = try UnityIL2CPPAnalyzer.inspectMetadata(at: request.targetURL)
        let facts = UnityIL2CPPAnalyzer.toFileFacts(report)
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: [.cilBytecode]
        )
        let evidence: [UnifiedEvidenceRecord] = [
            UnifiedEvidenceRecord(
                id: "il2cpp-header",
                kind: .observed,
                category: "format",
                title: "Unity IL2CPP Metadata Header",
                detail: "magic=\(report.magic), version=\(report.metadataVersion), string_literals=\(report.stringLiteralCount), images=\(report.imageNameSamples.count), companions=\(report.companionNativeBinaries.count)",
                sourceBackendID: descriptor.id,
                sourceBackendVersion: descriptor.version,
                targetSHA256: report.sha256
            ),
            UnifiedEvidenceRecord(
                id: "il2cpp-boundary",
                kind: .observed,
                category: "boundary",
                title: "Read-Only Non-Executing Boundary",
                detail: report.unsupportedBoundaries.joined(separator: " "),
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
            targetName: URL(fileURLWithPath: report.targetPath).lastPathComponent,
            targetSHA256: report.sha256,
            format: .unityIL2CPP,
            architectures: [.cilBytecode],
            capabilityProfile: descriptor.capabilityProfile,
            fileFacts: facts,
            evidenceRecords: evidence,
            missingDependencies: report.missingDependencies,
            supportBoundaries: report.unsupportedBoundaries,
            cacheKey: cacheKey
        )
    }
}
