import Foundation
import CryptoKit

// MARK: - Pure-Swift Read-Only Flutter / Dart AOT Snapshot Detector & Version Triage (Task 259 / 223f)

enum FlutterDartAOTError: Error, LocalizedError, Equatable {
    case fileNotFound(String)
    case notFlutterOrDartAOT(String)
    case invalidSnapshotHeader(String)

    var errorDescription: String? {
        switch self {
        case .fileNotFound(let p): return "Flutter/Dart AOT target not found: \(p)"
        case .notFlutterOrDartAOT(let r): return "Not a recognized Flutter/Dart AOT snapshot or binary: \(r)"
        case .invalidSnapshotHeader(let r): return "Invalid Dart AOT snapshot header: \(r)"
        }
    }
}

struct DartSnapshotHeaderInfo: Codable, Equatable, Sendable {
    var offset: Int
    var declaredSize: UInt64
    var kindCode: UInt64
    var kindName: String
    var versionHash: String
    var features: String
    var buildMode: String

    enum CodingKeys: String, CodingKey {
        case offset
        case declaredSize = "declared_size"
        case kindCode = "kind_code"
        case kindName = "kind_name"
        case versionHash = "version_hash"
        case features
        case buildMode = "build_mode"
    }
}

struct FlutterDartAOTReport: Codable, Equatable, Sendable {
    var fileName: String
    var fileSize: Int
    var sha256: String
    var containerFormat: String
    var architecture: String
    var isFlutterDartAOT: Bool
    var detectedSymbols: [String]
    var snapshots: [DartSnapshotHeaderInfo]
    var inferredBuildMode: String
    var dartPackageReferences: [String]
    var flutterAssetHints: [String]
    var analysisSource: String
    var missingDependencies: [String]
    var unsupportedCapabilities: [String]
    var warnings: [String]

    enum CodingKeys: String, CodingKey {
        case fileName = "file_name"
        case fileSize = "file_size"
        case sha256
        case containerFormat = "container_format"
        case architecture
        case isFlutterDartAOT = "is_flutter_dart_aot"
        case detectedSymbols = "detected_symbols"
        case snapshots
        case inferredBuildMode = "inferred_build_mode"
        case dartPackageReferences = "dart_package_references"
        case flutterAssetHints = "flutter_asset_hints"
        case analysisSource = "analysis_source"
        case missingDependencies = "missing_dependencies"
        case unsupportedCapabilities = "unsupported_capabilities"
        case warnings
    }
}

enum FlutterDartAOTAnalyzer {
    static let snapshotMagic: [UInt8] = [0xF5, 0xF5, 0xDC, 0xDC]
    static let canonicalSymbols: [String] = [
        "_kDartVmSnapshotData",
        "_kDartVmSnapshotInstructions",
        "_kDartIsolateSnapshotData",
        "_kDartIsolateSnapshotInstructions",
        "kDartVmSnapshotData",
        "kDartVmSnapshotInstructions",
        "kDartIsolateSnapshotData",
        "kDartIsolateSnapshotInstructions"
    ]

    static func isRawDartSnapshotHeader(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let data = handle.readData(ofLength: 4)
        return data.count == 4 && Array(data) == snapshotMagic
    }

    static func containsFlutterDartAOTMarkers(at url: URL) -> Bool {
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return false }
        let scanLimit = min(data.count, 8 * 1024 * 1024)
        let slice = data.prefix(scanLimit)
        if slice.range(of: Data(snapshotMagic)) != nil {
            return true
        }
        for sym in ["kDartVmSnapshotData", "kDartIsolateSnapshotData"] {
            if slice.range(of: Data(sym.utf8)) != nil {
                return true
            }
        }
        return false
    }

    static func inspect(at url: URL) throws -> FlutterDartAOTReport {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw FlutterDartAOTError.fileNotFound(url.path)
        }
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let bytes = [UInt8](data)

        let (containerFormat, architecture) = detectContainerAndArch(bytes: bytes)
        let detectedSymbols = detectSymbols(in: data)
        let snapshots = scanSnapshotHeaders(in: bytes)

        if snapshots.isEmpty && detectedSymbols.isEmpty {
            throw FlutterDartAOTError.notFlutterOrDartAOT(
                "No Dart AOT snapshot magic (0xF5F5DCDC) or _kDart*Snapshot* symbols found in \(url.lastPathComponent)."
            )
        }

        let inferredBuildMode = snapshots.first(where: { $0.buildMode != "unknown" })?.buildMode ?? "unknown"
        let (packages, assetHints) = extractDartReferences(from: bytes)

        var warnings: [String] = []
        if snapshots.isEmpty {
            warnings.append("Dart AOT symbols were detected, but no valid 0xF5F5DCDC snapshot header was parsed (snapshot may be compressed, encrypted, or stripped).")
        }
        if detectedSymbols.isEmpty && containerFormat != "raw_snapshot" {
            warnings.append("Dart snapshot magic was detected without exported _kDart*Snapshot* symbols.")
        }

        return FlutterDartAOTReport(
            fileName: url.lastPathComponent,
            fileSize: data.count,
            sha256: sha256,
            containerFormat: containerFormat,
            architecture: architecture,
            isFlutterDartAOT: true,
            detectedSymbols: detectedSymbols,
            snapshots: snapshots,
            inferredBuildMode: inferredBuildMode,
            dartPackageReferences: packages,
            flutterAssetHints: assetHints,
            analysisSource: "unbin.builtin.flutter-dart-aot-static/1.0",
            missingDependencies: ["flutter", "dart", "blutter"],
            unsupportedCapabilities: [
                "Full Dart AOT decompilation and Dart source reconstruction are unsupported (Dart AOT object pool layout shifts every minor SDK release).",
                "Target execution, dynamic Frida/Dart VM attachment, and reproducible Flutter rebuild are unsupported."
            ],
            warnings: warnings
        )
    }

    static func toFileFacts(from report: FlutterDartAOTReport) -> FileFacts {
        return FileFacts(
            name: report.fileName,
            format: "Flutter / Dart AOT Snapshot (\(report.containerFormat), build=\(report.inferredBuildMode))",
            platform: "Flutter/Dart",
            bundleIdentifier: nil,
            architectures: report.architecture == "unknown" ? [] : [report.architecture],
            bytes: Int64(report.fileSize),
            sha256: report.sha256,
            executableSHA256: report.sha256,
            imageUUID: report.snapshots.first?.versionHash,
            entryFileOffset: report.snapshots.first.map { UInt64($0.offset) },
            encrypted: false,
            dependencies: report.dartPackageReferences,
            resources: report.flutterAssetHints,
            symbols: report.detectedSymbols,
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: report.warnings
        )
    }

    // MARK: - Private Parsing Helpers

    private static func detectContainerAndArch(bytes: [UInt8]) -> (String, String) {
        guard bytes.count >= 4 else { return ("unknown", "unknown") }
        if Array(bytes[0..<4]) == snapshotMagic {
            return ("raw_snapshot", "unknown")
        }
        // ELF
        if bytes[0] == 0x7F && bytes[1] == 0x45 && bytes[2] == 0x4C && bytes[3] == 0x46 {
            var arch = "unknown"
            if bytes.count >= 20 {
                let isLE = bytes[5] != 2
                let machine = isLE
                    ? (UInt16(bytes[18]) | (UInt16(bytes[19]) << 8))
                    : ((UInt16(bytes[18]) << 8) | UInt16(bytes[19]))
                switch machine {
                case 183: arch = "arm64"
                case 40: arch = "arm32"
                case 62: arch = "x86_64"
                case 3: arch = "x86"
                default: arch = "unknown"
                }
            }
            return ("elf", arch)
        }
        // Mach-O
        let magic4 = UInt32(bytes[0]) | (UInt32(bytes[1]) << 8) | (UInt32(bytes[2]) << 16) | (UInt32(bytes[3]) << 24)
        if magic4 == 0xfeedfacf || magic4 == 0xcffaedfe || magic4 == 0xfeedface || magic4 == 0xcefaedfe {
            var arch = "unknown"
            if bytes.count >= 8 {
                let cputype = UInt32(bytes[4]) | (UInt32(bytes[5]) << 8) | (UInt32(bytes[6]) << 16) | (UInt32(bytes[7]) << 24)
                if cputype == 0x0100000c { arch = "arm64" }
                else if cputype == 0x01000007 { arch = "x86_64" }
                else if cputype == 0x0000000c { arch = "arm32" }
            }
            return ("macho", arch)
        }
        return ("unknown", "unknown")
    }

    private static func detectSymbols(in data: Data) -> [String] {
        var found: [String] = []
        var seen = Set<String>()
        for sym in canonicalSymbols {
            if data.range(of: Data(sym.utf8)) != nil {
                let normalized = sym.hasPrefix("_") ? String(sym.dropFirst()) : sym
                if !seen.contains(normalized) {
                    seen.insert(normalized)
                    found.append(sym)
                }
            }
        }
        return found
    }

    private static func scanSnapshotHeaders(in bytes: [UInt8]) -> [DartSnapshotHeaderInfo] {
        var results: [DartSnapshotHeaderInfo] = []
        guard bytes.count >= 52 else { return results }
        let limit = min(bytes.count - 52, 16 * 1024 * 1024)
        var i = 0
        while i <= limit && results.count < 16 {
            if bytes[i] == 0xF5 && bytes[i + 1] == 0xF5 && bytes[i + 2] == 0xDC && bytes[i + 3] == 0xDC {
                if let parsed = parseSnapshotHeader(bytes: bytes, at: i) {
                    results.append(parsed)
                    i += 52
                    continue
                }
            }
            i += 1
        }
        return results
    }

    private static func parseSnapshotHeader(bytes: [UInt8], at offset: Int) -> DartSnapshotHeaderInfo? {
        guard offset + 52 <= bytes.count else { return nil }
        let size = readUInt64LE(bytes, at: offset + 4)
        let kindCode = readUInt64LE(bytes, at: offset + 12)
        // Validate 32-char ASCII hex version hash
        let hashSlice = bytes[(offset + 20)..<(offset + 52)]
        guard hashSlice.allSatisfy(isASCIIHex) else { return nil }
        let versionHash = String(bytes: hashSlice, encoding: .ascii) ?? ""

        // Read null-terminated ASCII features string (bounded to 512 bytes)
        var featBytes: [UInt8] = []
        var cursor = offset + 52
        let featEnd = min(bytes.count, offset + 52 + 512)
        while cursor < featEnd {
            let b = bytes[cursor]
            if b == 0 { break }
            if b >= 0x20 && b <= 0x7E {
                featBytes.append(b)
            } else {
                break
            }
            cursor += 1
        }
        let features = String(bytes: featBytes, encoding: .ascii) ?? ""
        let kindName: String
        switch kindCode {
        case 0: kindName = "full"
        case 1: kindName = "full_core"
        case 2: kindName = "full_jit"
        case 3: kindName = "full_aot"
        case 4: kindName = "module"
        case 5: kindName = "none"
        default: kindName = "unknown(\(kindCode))"
        }

        let tokens = Set(features.split(separator: " ").map(String.init))
        let buildMode: String
        if tokens.contains("product") {
            buildMode = "release (product)"
        } else if tokens.contains("no-asserts") {
            buildMode = "profile"
        } else if tokens.contains("asserts") {
            buildMode = "debug"
        } else {
            buildMode = "unknown"
        }

        return DartSnapshotHeaderInfo(
            offset: offset,
            declaredSize: size,
            kindCode: kindCode,
            kindName: kindName,
            versionHash: versionHash,
            features: features,
            buildMode: buildMode
        )
    }

    private static func extractDartReferences(from bytes: [UInt8]) -> ([String], [String]) {
        let scanLimit = min(bytes.count, 4 * 1024 * 1024)
        var packages: [String] = []
        var seenPkg = Set<String>()
        var assets: [String] = []
        var seenAssets = Set<String>()

        var current: [UInt8] = []
        current.reserveCapacity(128)

        func flush() {
            guard current.count >= 6 else {
                current.removeAll(keepingCapacity: true)
                return
            }
            if let s = String(bytes: current, encoding: .ascii) {
                if (s.hasPrefix("package:") || s.hasPrefix("dart:")), packages.count < 64, !seenPkg.contains(s) {
                    seenPkg.insert(s)
                    packages.append(s)
                } else if (s.contains("flutter_assets") || s.contains("AssetManifest.json")), assets.count < 16, !seenAssets.contains(s) {
                    seenAssets.insert(s)
                    assets.append(s)
                }
            }
            current.removeAll(keepingCapacity: true)
        }

        for idx in 0..<scanLimit {
            let b = bytes[idx]
            if b >= 0x20 && b <= 0x7E && current.count < 256 {
                current.append(b)
            } else {
                flush()
            }
        }
        flush()
        return (packages, assets)
    }

    private static func readUInt64LE(_ bytes: [UInt8], at offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for i in 0..<8 {
            value |= UInt64(bytes[offset + i]) << UInt64(i * 8)
        }
        return value
    }

    private static func isASCIIHex(_ b: UInt8) -> Bool {
        (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66) || (b >= 0x41 && b <= 0x46)
    }
}

// MARK: - Built-in Read-Only Backend Plugin (12th Plugin)

struct FlutterDartAOTBackendPlugin: AnalysisBackendPlugin {
    let descriptor = BackendPluginDescriptor(
        id: "unbin.builtin.flutter-dart-aot-static",
        displayName: "Unbin Built-in Flutter/Dart AOT Static Detector",
        version: "1.0.0",
        license: "Project-Owned (Pure Swift)",
        supportedFormats: [.flutterDartAOT],
        supportedArchitectures: [.arm64, .arm32, .x86_64, .unknown],
        capabilityProfile: TargetCapabilityProfile(
            staticAnalysis: .verified,
            decompilation: .unsupported,
            sourceReconstruction: .unsupported,
            reproducibleBuild: .unsupported,
            behavioralVerification: .unsupported
        ),
        externalDependencies: [],
        readOnly: true,
        notes: "Pure-Swift read-only Flutter/Dart AOT snapshot detector (_kDart*Snapshot* symbols, 0xF5F5DCDC snapshot headers, version hash, build mode, and Dart package string triage); full Dart AOT decompilation is unsupported."
    )

    func canHandle(_ identification: UnifiedTargetIdentification) -> Bool {
        identification.format == .flutterDartAOT
    }

    func analyze(_ request: BackendExecutionRequest) throws -> UnifiedAnalysisArtifact {
        let report = try FlutterDartAOTAnalyzer.inspect(at: request.targetURL)
        let facts = FlutterDartAOTAnalyzer.toFileFacts(from: report)
        let arch = TargetArchitecture.parse(report.architecture)
        let archs: [TargetArchitecture] = arch == .unknown ? [.unknown] : [arch]
        let cacheKey = BackendCacheKeyBuilder.makeKey(
            targetSHA256: report.sha256,
            backendID: descriptor.id,
            backendVersion: descriptor.version,
            architectures: archs
        )
        let records: [UnifiedEvidenceRecord] = [
            UnifiedEvidenceRecord(
                id: "flutter-dart-aot-summary",
                kind: .observed,
                category: "format",
                title: "Flutter / Dart AOT Snapshot Triage",
                detail: "container=\(report.containerFormat), arch=\(report.architecture), build=\(report.inferredBuildMode), snapshots=\(report.snapshots.count), symbols=\(report.detectedSymbols.count), version_hash=\(report.snapshots.first?.versionHash ?? "none")",
                sourceBackendID: descriptor.id,
                sourceBackendVersion: descriptor.version,
                targetSHA256: report.sha256
            ),
            UnifiedEvidenceRecord(
                id: "flutter-dart-aot-boundary",
                kind: .observed,
                category: "boundary",
                title: "Read-Only Non-Decompiling Boundary",
                detail: report.unsupportedCapabilities.joined(separator: " "),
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
            targetName: report.fileName,
            targetSHA256: report.sha256,
            format: .flutterDartAOT,
            architectures: archs,
            capabilityProfile: descriptor.capabilityProfile,
            fileFacts: facts,
            evidenceRecords: records,
            missingDependencies: report.missingDependencies,
            supportBoundaries: report.unsupportedCapabilities,
            cacheKey: cacheKey
        )
    }
}
