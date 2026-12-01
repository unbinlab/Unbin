import Foundation
import Observation

/// Cheap read-only pre-check that mirrors what the intake Skill accepts. It exists so an
/// unsupported drop is rejected before a project record is created; the intake Skill stays
/// the authority and still validates every accepted file.
enum ImportPreflight {
    static var unsupportedFormat: String {
        UnbinL10n.t(
            "Unsupported format. Supports Mach-O (.app), IPA, PE/.NET, ELF, ASAR, JAR/.class, and APK/DEX.",
            "不支持的格式。支持 Mach-O（.app）、IPA、PE/.NET、ELF、ASAR、JAR/.class 与 APK/DEX。"
        )
    }

    /// Resolves the main Mach-O executable within a macOS `.app` bundle, if present.
    static func resolveExecutable(in bundleURL: URL) -> URL? {
        guard bundleURL.pathExtension.lowercased() == "app" else { return nil }
        let macosDir = bundleURL.appendingPathComponent("Contents/MacOS")
        let canonicalMacOSDir = macosDir.resolvingSymlinksInPath().standardizedFileURL
        let macOSPrefix = canonicalMacOSDir.path.hasSuffix("/") ? canonicalMacOSDir.path : canonicalMacOSDir.path + "/"

        func isContainedMachO(_ candidate: URL) -> Bool {
            let resolved = candidate.resolvingSymlinksInPath().standardizedFileURL.path
            guard resolved.hasPrefix(macOSPrefix) else { return false }
            return isMachO(at: candidate)
        }

        let infoPlist = bundleURL.appendingPathComponent("Contents/Info.plist")
        if let data = try? Data(contentsOf: infoPlist),
           let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
           let execName = plist["CFBundleExecutable"] as? String {
            guard StaticAnalyzer.isSafeBundleExecutable(execName) else { return nil }
            let candidate = macosDir.appendingPathComponent(execName)
            if isContainedMachO(candidate) {
                return candidate
            }
        }
        if let contents = try? FileManager.default.contentsOfDirectory(at: macosDir, includingPropertiesForKeys: [.isRegularFileKey]) {
            for file in contents where isContainedMachO(file) {
                return file
            }
        }
        return nil
    }

    /// Resolves the preferred analysis target for an imported file or `.app` bundle,
    /// routing Electron `.app` bundles to `Contents/Resources/app.asar` consistently with Home import.
    static func resolveAnalysisTarget(for url: URL) -> URL {
        let resolvedExec = resolveExecutable(in: url)
        if url.pathExtension.lowercased() == "app",
           let execURL = resolvedExec,
           let probe = ElectronAppProbe.probeAppBundle(at: url, executableURL: execURL),
           probe.isElectronApp,
           let asarURL = probe.asarURL {
            return asarURL
        }
        return resolvedExec ?? url
    }

    /// Verifies whether the file at the given URL has a valid Mach-O magic number.
    static func isMachO(at url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
              !isDirectory.boolValue else { return false }
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 8), header.count >= 4 else { return false }
        let magic = header.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian }
        let thinMagics: Set<UInt32> = [0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE]
        if thinMagics.contains(magic) { return true }

        // Distinguish Fat Mach-O (0xCAFEBABE / 0xCAFEBABF / 0xBEBAFECA) from Java .class files.
        let fatMagics: Set<UInt32> = [0xCAFEBABE, 0xCAFEBABF, 0xBEBAFECA]
        guard fatMagics.contains(magic), header.count >= 8 else { return false }
        let rawCount = header.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 4, as: UInt32.self) }
        let nfatArch = (magic == 0xBEBAFECA) ? UInt32(littleEndian: rawCount) : UInt32(bigEndian: rawCount)
        return (1...32).contains(nfatArch)
    }

    /// Verifies whether the file at the given URL starts with a standard ZIP signature.
    static func isZipArchive(at url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
              !isDirectory.boolValue else { return false }
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 4), header.count == 4 else { return false }
        let sig = header.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian }
        return sig == 0x504B0304 || sig == 0x504B0506 || sig == 0x504B0708
    }

    static func rejectionReason(for url: URL) -> String? {
        let ext = url.pathExtension.lowercased()
        if ext == "apk" && !isZipArchive(at: url) { return unsupportedFormat }
        if ext == "dex" && !AndroidDEXCandidateExporter.isValidDEXHeader(at: url) { return unsupportedFormat }
        if ext == "elf" && !ELFAnalyzer.isValidELFHeader(at: url) { return unsupportedFormat }
        if ext == "exe" && !PECOFFAnalyzer.isValidPEHeader(at: url) { return unsupportedFormat }

        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory) else {
            return UnbinL10n.t("File not found.", "找不到所选文件。")
        }
        guard FileManager.default.isReadableFile(atPath: url.path) else {
            return UnbinL10n.t("No read permission.", "无读取权限。")
        }
        if ext == "app" {
            if resolveExecutable(in: url) != nil {
                return nil
            }
            return UnbinL10n.t("No Mach-O executable in .app.", "应用包内未找到有效的 Mach-O。")
        }
        if isDirectory.boolValue {
            return UnbinL10n.t("Choose a file or .app bundle.", "请选择文件或 .app。")
        }
        if ext == "ipa" {
            guard isZipArchive(at: url) else {
                return UnbinL10n.t("Corrupt IPA or invalid ZIP.", "IPA 已损坏或非有效 ZIP。")
            }
            return nil
        }
        if ext == "apk" {
            return nil
        }
        if ext == "dex" || AndroidDEXCandidateExporter.isValidDEXHeader(at: url) {
            return nil
        }
        if ext == "asar" {
            guard ElectronAppProbe.isValidASARArchive(at: url) else {
                return UnbinL10n.t("Corrupt or invalid Electron ASAR.", "Electron ASAR 已损坏或无效。")
            }
            return nil
        }
        if ext == "jar" {
            guard isZipArchive(at: url) else {
                return UnbinL10n.t("Corrupt JAR or invalid ZIP.", "JAR 已损坏或非有效 ZIP。")
            }
            return nil
        }
        if ext == "class" {
            guard (try? JavaJARAnalyzer.inspectClassFile(at: url)) != nil else {
                return UnbinL10n.t("Invalid or corrupt Java .class file.", "无效或已损坏的 Java .class 文件。")
            }
            return nil
        }
        if JavaJARAnalyzer.isValidJavaClassHeader(at: url),
           (try? JavaJARAnalyzer.inspectClassFile(at: url)) != nil {
            return nil
        }
        if PECOFFAnalyzer.isValidPEHeader(at: url) {
            return nil
        }
        if ELFAnalyzer.isValidELFHeader(at: url) {
            return nil
        }
        guard isMachO(at: url) else {
            return unsupportedFormat
        }
        return nil
    }
}

enum HomeImportState: Equatable {
    case empty
    case dragging
    case validating(url: URL, sourceLabel: String)
    case ready(HomeValidatedTarget)
    case analyzing(projectID: String, target: HomeValidatedTarget?)
    case error(message: String, failedURL: URL?)
}

struct HomeValidatedTarget: Equatable, Sendable {
    let originalURL: URL
    let analysisURL: URL
    let fileName: String
    let formatLabel: String
    let targetFormat: TargetBinaryFormat
    let fileSizeBytes: Int64
    let formattedSize: String
    let architectures: [String]
    let platform: String
    let recognitionSummary: String
    let bundleIdentifier: String?
    let isEncrypted: Bool
    let warnings: [String]
    let supportsDecompilation: Bool
}

enum HomeImportValidationError: LocalizedError, Equatable {
    case invalid(String)

    var errorDescription: String? {
        switch self {
        case .invalid(let message): message
        }
    }
}

enum HomeImportInspector {
    static func inspect(url: URL) async throws -> HomeValidatedTarget {
        try await Task.detached(priority: .userInitiated) {
            try Task.checkCancellation()
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }

            if let reason = ImportPreflight.rejectionReason(for: url) {
                throw HomeImportValidationError.invalid(reason)
            }
            try Task.checkCancellation()

            let ext = url.pathExtension.lowercased()
            if ext == "ipa" {
                return try inspectIPA(at: url)
            }
            if ext == "apk" {
                return try inspectAndroidAPK(at: url)
            }
            if ext == "dex" || AndroidDEXCandidateExporter.isValidDEXHeader(at: url) {
                return try inspectAndroidDEX(at: url)
            }
            if ext == "asar" {
                return try ElectronAppProbe.inspectASARTarget(at: url)
            }
            if ext == "jar" {
                return try inspectJava(at: url, isArchive: true)
            }
            if ext == "class" || JavaJARAnalyzer.isValidJavaClassHeader(at: url) {
                return try inspectJava(at: url, isArchive: false)
            }
            if DotNetCILAnalyzer.isDotNetAssembly(at: url) {
                return try inspectDotNet(at: url)
            }
            if PECOFFAnalyzer.isValidPEHeader(at: url) {
                return try inspectPE(at: url)
            }
            if ELFAnalyzer.isValidELFHeader(at: url) {
                return try inspectELF(at: url)
            }
            return try inspectMachOOrApp(at: url, isAppBundle: ext == "app")
        }.value
    }

    private static func inspectMachOOrApp(at url: URL, isAppBundle: Bool) throws -> HomeValidatedTarget {
        let executableURL: URL
        var bundleID: String?
        if isAppBundle {
            guard let resolved = ImportPreflight.resolveExecutable(in: url) else {
                throw HomeImportValidationError.invalid(UnbinL10n.t("No Mach-O executable in .app.", "应用包内未找到有效的 Mach-O。"))
            }
            executableURL = resolved
            let infoPlist = url.appendingPathComponent("Contents/Info.plist")
            if let data = try? Data(contentsOf: infoPlist),
               let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
                bundleID = plist["CFBundleIdentifier"] as? String
            }
        } else {
            executableURL = url
        }

        let sizeBytes = isAppBundle ? shallowBundleSize(at: url, fallbackFile: executableURL) : regularFileSize(at: url)
        let archs = try readMachOArchitectures(at: executableURL)
        try Task.checkCancellation()
        if isAppBundle,
           let probe = ElectronAppProbe.probeAppBundle(at: url, executableURL: executableURL),
           probe.isElectronApp {
            return ElectronAppProbe.inspectElectronAppTarget(
                bundleURL: url,
                executableURL: executableURL,
                bundleID: bundleID,
                sizeBytes: sizeBytes,
                architectures: archs,
                probe: probe
            )
        }
        let loadInfo = try readMachOLoadInfo(at: executableURL, primaryArch: archs.first)

        var warnings: [String] = []
        if loadInfo.isEncrypted {
            warnings.append(UnbinL10n.t("Encrypted (cryptid=1); metadata only.", "检测到加密标记 (cryptid=1)；仅元数据检查。"))
        }

        let summary: String
        if loadInfo.isEncrypted {
            summary = UnbinL10n.t("Encrypted · Metadata only", "加密镜像 · 仅元数据")
        } else if let bundleID, !bundleID.isEmpty {
            summary = UnbinL10n.t("Valid · Decompile ready (\(bundleID))", "有效 · 可反编译 (\(bundleID))")
        } else {
            summary = UnbinL10n.t("Valid · Decompile ready", "有效 · 可反编译")
        }

        return HomeValidatedTarget(
            originalURL: url,
            analysisURL: executableURL,
            fileName: url.lastPathComponent,
            formatLabel: isAppBundle ? "macOS .app" : "Mach-O",
            targetFormat: isAppBundle ? .macOSAppBundle : .machO,
            fileSizeBytes: sizeBytes,
            formattedSize: ByteCountFormatter.string(fromByteCount: sizeBytes, countStyle: .file),
            architectures: archs,
            platform: loadInfo.platform,
            recognitionSummary: summary,
            bundleIdentifier: bundleID,
            isEncrypted: loadInfo.isEncrypted,
            warnings: warnings,
            supportsDecompilation: true
        )
    }

    private static func inspectIPA(at url: URL) throws -> HomeValidatedTarget {
        let listing: ProcessResult
        do {
            listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", url.path], timeout: 15,
                                            outputLimitPerStream: 16 * 1_024 * 1_024)
        } catch ProcessRunnerError.outputLimitExceeded {
            throw HomeImportValidationError.invalid(UnbinL10n.t("IPA index exceeds size limit.", "IPA 目录超过大小上限。"))
        }
        guard listing.status == 0 else {
            throw HomeImportValidationError.invalid(UnbinL10n.t("Corrupt IPA or unreadable ZIP.", "IPA 已损坏或无法读取。"))
        }
        try Task.checkCancellation()

        let entries = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
        let plistEntries = entries.filter { $0.hasPrefix("Payload/") && $0.hasSuffix(".app/Info.plist") }
        let infoCandidates = plistEntries.filter(StaticAnalyzer.isSafeIPAInfoPath)
        guard infoCandidates.count == 1, let infoPath = infoCandidates.first else {
            throw HomeImportValidationError.invalid(UnbinL10n.t("IPA must have one safe Payload/<App>.app/Info.plist.", "IPA 须包含唯一 Payload/<应用>.app/Info.plist。"))
        }

        let plistResult = try ProcessRunner.run("/usr/bin/unzip", ["-p", url.path, infoPath], timeout: 15,
                                                outputLimitPerStream: 2 * 1_024 * 1_024)
        let parsedPlist = try? PropertyListSerialization.propertyList(from: plistResult.stdoutData, format: nil)
        guard plistResult.status == 0, let plist = parsedPlist as? [String: Any] else {
            throw HomeImportValidationError.invalid(UnbinL10n.t("Invalid Info.plist in IPA.", "IPA 内 Info.plist 无法解析。"))
        }

        let bundleExecutable = plist["CFBundleExecutable"] as? String ?? ""
        guard StaticAnalyzer.isSafeBundleExecutable(bundleExecutable) else {
            throw HomeImportValidationError.invalid(UnbinL10n.t("Missing valid CFBundleExecutable.", "Info.plist 缺少有效的 CFBundleExecutable。"))
        }

        let appPrefix = String(infoPath.dropLast("Info.plist".count))
        let executablePath = appPrefix + bundleExecutable
        guard entries.filter({ $0 == executablePath }).count == 1 else {
            throw HomeImportValidationError.invalid(UnbinL10n.t("Main executable missing (\(bundleExecutable)).", "IPA 缺少主程序（\(bundleExecutable)）。"))
        }

        let extraction = try ProcessRunner.run("/usr/bin/unzip", ["-p", url.path, executablePath], timeout: 25)
        guard extraction.status == 0, !extraction.stdoutData.isEmpty else {
            throw HomeImportValidationError.invalid(UnbinL10n.t("Cannot extract main executable from IPA.", "无法提取 IPA 主程序。"))
        }

        let tempExec = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-preflight-\(UUID().uuidString)-\(bundleExecutable)")
        try extraction.stdoutData.write(to: tempExec, options: .atomic)
        defer { try? FileManager.default.removeItem(at: tempExec) }

        guard ImportPreflight.isMachO(at: tempExec) else {
            throw HomeImportValidationError.invalid(UnbinL10n.t("IPA executable is not valid Mach-O.", "IPA 主程序非有效 Mach-O。"))
        }
        let archs = try readMachOArchitectures(at: tempExec)
        let loadInfo = try readMachOLoadInfo(at: tempExec, primaryArch: archs.first)
        let bundleID = plist["CFBundleIdentifier"] as? String
        let sizeBytes = regularFileSize(at: url)

        var warnings: [String] = []
        if loadInfo.isEncrypted {
            warnings.append(UnbinL10n.t("Encrypted (cryptid=1); metadata only.", "检测到加密标记 (cryptid=1)；仅元数据检查。"))
        }

        let summary: String
        if loadInfo.isEncrypted {
            summary = UnbinL10n.t("Encrypted IPA · Metadata only", "加密 IPA · 仅元数据")
        } else if let bundleID, !bundleID.isEmpty {
            summary = UnbinL10n.t("Valid · Decompile ready (\(bundleID))", "有效 · 可反编译 (\(bundleID))")
        } else {
            summary = UnbinL10n.t("Valid · Decompile ready", "有效 · 可反编译")
        }

        return HomeValidatedTarget(
            originalURL: url,
            analysisURL: url,
            fileName: url.lastPathComponent,
            formatLabel: "iOS IPA",
            targetFormat: .iOSIPA,
            fileSizeBytes: sizeBytes,
            formattedSize: ByteCountFormatter.string(fromByteCount: sizeBytes, countStyle: .file),
            architectures: archs,
            platform: loadInfo.platform == "未知" ? "iOS" : loadInfo.platform,
            recognitionSummary: summary,
            bundleIdentifier: bundleID,
            isEncrypted: loadInfo.isEncrypted,
            warnings: warnings,
            supportsDecompilation: true
        )
    }

    private static func inspectPE(at url: URL) throws -> HomeValidatedTarget {
        let report = try PECOFFAnalyzer.inspectPE(at: url)
        let canDecompile = !report.isDotNetManaged && GhidraAdapter.configuration() != nil
        let summary = canDecompile
            ? UnbinL10n.t("Valid · Decompile ready (\(report.architecture))", "有效 · 可反编译 (\(report.architecture))")
            : UnbinL10n.t("Valid · Static only (\(report.architecture))", "有效 · 只读静态 (\(report.architecture))")
        return HomeValidatedTarget(
            originalURL: url,
            analysisURL: url,
            fileName: url.lastPathComponent,
            formatLabel: report.format,
            targetFormat: .peCOFF,
            fileSizeBytes: report.bytes,
            formattedSize: ByteCountFormatter.string(fromByteCount: report.bytes, countStyle: .file),
            architectures: [report.architecture],
            platform: "Windows",
            recognitionSummary: summary,
            bundleIdentifier: report.exportDLLName,
            isEncrypted: false,
            warnings: report.warnings,
            supportsDecompilation: canDecompile
        )
    }

    private static func inspectELF(at url: URL) throws -> HomeValidatedTarget {
        let report = try ELFAnalyzer.inspectELF(at: url)
        let canDecompile = GhidraAdapter.configuration() != nil
        let summary = canDecompile
            ? UnbinL10n.t("Valid · Decompile ready (\(report.architecture))", "有效 · 可反编译 (\(report.architecture))")
            : UnbinL10n.t("Valid · Static only (\(report.architecture))", "有效 · 只读静态 (\(report.architecture))")
        return HomeValidatedTarget(
            originalURL: url,
            analysisURL: url,
            fileName: url.lastPathComponent,
            formatLabel: report.format,
            targetFormat: .elf,
            fileSizeBytes: report.bytes,
            formattedSize: ByteCountFormatter.string(fromByteCount: report.bytes, countStyle: .file),
            architectures: [report.architecture],
            platform: "Linux/Unix",
            recognitionSummary: summary,
            bundleIdentifier: report.soname,
            isEncrypted: false,
            warnings: report.warnings,
            supportsDecompilation: canDecompile
        )
    }

    private static func inspectJava(at url: URL, isArchive: Bool) throws -> HomeValidatedTarget {
        let report = isArchive
            ? try JavaJARAnalyzer.inspectJAR(at: url, allowExternalTools: false)
            : try JavaJARAnalyzer.inspectClassFile(at: url, allowExternalTools: false)
        let count = report.classes.count
        let summary = UnbinL10n.t(
            "Valid · Static JVM (\(count) \(count == 1 ? "class" : "classes"))",
            "有效 · JVM 静态（\(count) 类）"
        )
        return HomeValidatedTarget(
            originalURL: url,
            analysisURL: url,
            fileName: url.lastPathComponent,
            formatLabel: report.format,
            targetFormat: .javaJAR,
            fileSizeBytes: report.bytes,
            formattedSize: ByteCountFormatter.string(fromByteCount: report.bytes, countStyle: .file),
            architectures: ["jvm_bytecode"],
            platform: "JVM",
            recognitionSummary: summary,
            bundleIdentifier: report.manifest?.automaticModuleName ?? report.manifest?.mainClass ?? report.packages.first,
            isEncrypted: false,
            warnings: report.warnings,
            supportsDecompilation: false
        )
    }

    private static func inspectDotNet(at url: URL) throws -> HomeValidatedTarget {
        let report = try DotNetCILAnalyzer.inspectAssembly(at: url)
        let count = report.typeDefinitions.count
        let summary = UnbinL10n.t(
            "Valid · Static .NET (\(count) \(count == 1 ? "type" : "types"))",
            "有效 · .NET 静态（\(count) 类型）"
        )
        return HomeValidatedTarget(
            originalURL: url,
            analysisURL: url,
            fileName: url.lastPathComponent,
            formatLabel: report.isUnityMono ? "Unity Mono .NET Assembly (CIL)" : ".NET Managed Assembly (CIL)",
            targetFormat: .dotNetCIL,
            fileSizeBytes: report.bytes,
            formattedSize: ByteCountFormatter.string(fromByteCount: report.bytes, countStyle: .file),
            architectures: ["cil_bytecode", report.peArchitecture],
            platform: report.isUnityMono ? "Unity Mono" : ".NET / CLR",
            recognitionSummary: summary,
            bundleIdentifier: report.assembly?.name,
            isEncrypted: false,
            warnings: report.warnings,
            supportsDecompilation: false
        )
    }

    private static func inspectAndroidAPK(at url: URL) throws -> HomeValidatedTarget {
        let report = try AndroidAPKAnalyzer.inspectAPK(at: url)
        let classCount = report.dexFiles.reduce(0) { $0 + $1.classDefCount }
        let summary = UnbinL10n.t(
            "Valid · Static Android (\(classCount) \(classCount == 1 ? "class" : "classes"))",
            "有效 · Android 静态（\(classCount) 类）"
        )
        var archs = ["dalvik_bytecode"]
        for abi in report.nativeABIs where !archs.contains(abi) {
            archs.append(abi)
        }
        return HomeValidatedTarget(
            originalURL: url,
            analysisURL: url,
            fileName: url.lastPathComponent,
            formatLabel: report.format,
            targetFormat: .androidAPK,
            fileSizeBytes: report.bytes,
            formattedSize: ByteCountFormatter.string(fromByteCount: report.bytes, countStyle: .file),
            architectures: archs,
            platform: "Android",
            recognitionSummary: summary,
            bundleIdentifier: report.manifest?.packageName,
            isEncrypted: false,
            warnings: report.warnings,
            supportsDecompilation: false
        )
    }

    private static func inspectAndroidDEX(at url: URL) throws -> HomeValidatedTarget {
        let report = try AndroidAPKAnalyzer.inspectDEX(at: url)
        let classCount = report.dexFiles.reduce(0) { $0 + $1.classDefCount }
        let summary = UnbinL10n.t(
            "Valid · Static DEX (\(classCount) \(classCount == 1 ? "class" : "classes"))",
            "有效 · DEX 静态（\(classCount) 类）"
        )
        return HomeValidatedTarget(
            originalURL: url,
            analysisURL: url,
            fileName: url.lastPathComponent,
            formatLabel: report.format,
            targetFormat: .androidDEX,
            fileSizeBytes: report.bytes,
            formattedSize: ByteCountFormatter.string(fromByteCount: report.bytes, countStyle: .file),
            architectures: ["dalvik_bytecode"],
            platform: "Android",
            recognitionSummary: summary,
            bundleIdentifier: nil,
            isEncrypted: false,
            warnings: report.warnings,
            supportsDecompilation: false
        )
    }

    private static func readMachOArchitectures(at url: URL) throws -> [String] {
        let result = try ProcessRunner.run("/usr/bin/lipo", ["-archs", url.path], timeout: 10)
        guard result.status == 0 else {
            throw HomeImportValidationError.invalid(UnbinL10n.t("Invalid Mach-O header or architecture.", "无法识别 Mach-O 架构。"))
        }
        let values = result.stdout
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        guard !values.isEmpty else {
            throw HomeImportValidationError.invalid(UnbinL10n.t("No Mach-O architectures found.", "未找到有效的 Mach-O 架构。"))
        }
        return StaticAnalyzer.prioritizedArchitectures(values)
    }

    private static func readMachOLoadInfo(at url: URL, primaryArch: String?) throws -> (platform: String, isEncrypted: Bool) {
        var args = ["-l"]
        if let primaryArch { args += ["-arch", primaryArch] }
        args.append(url.path)
        let load = try ProcessRunner.run("/usr/bin/otool", args, timeout: 10)
        guard load.status == 0 else {
            throw HomeImportValidationError.invalid(UnbinL10n.t("Failed to read Mach-O load commands.", "Mach-O 加载命令读取失败。"))
        }
        let text = load.stdout
        let isEncrypted = text.contains("LC_ENCRYPTION_INFO") && text.contains("cryptid 1")
        return (detectPlatform(from: text), isEncrypted)
    }

    private static func detectPlatform(from loadCommands: String) -> String {
        if loadCommands.contains("LC_VERSION_MIN_IPHONEOS") { return "iOS" }
        if loadCommands.contains("LC_VERSION_MIN_MACOSX") { return "macOS" }
        if loadCommands.contains("LC_VERSION_MIN_TVOS") { return "tvOS" }
        if loadCommands.contains("LC_VERSION_MIN_WATCHOS") { return "watchOS" }
        if loadCommands.contains("LC_BUILD_VERSION") {
            let lines = loadCommands.components(separatedBy: .newlines)
            for index in lines.indices where lines[index].contains("LC_BUILD_VERSION") {
                let section = lines[index..<min(lines.count, index + 8)].joined(separator: " ")
                if section.contains("platform 2") { return "iOS" }
                if section.contains("platform 1") { return "macOS" }
                if section.contains("platform 3") { return "tvOS" }
                if section.contains("platform 4") { return "watchOS" }
            }
            return "Apple"
        }
        return "未知"
    }

    private static func regularFileSize(at url: URL) -> Int64 {
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        return Int64(size)
    }

    private static func shallowBundleSize(at bundleURL: URL, fallbackFile: URL) -> Int64 {
        guard let enumerator = FileManager.default.enumerator(
            at: bundleURL,
            includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else {
            return regularFileSize(at: fallbackFile)
        }
        var total: Int64 = 0
        var count = 0
        for case let fileURL as URL in enumerator {
            count += 1
            if count > 4_000 { break }
            if let values = try? fileURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
               values.isRegularFile == true,
               let bytes = values.fileSize {
                total += Int64(bytes)
            }
        }
        return total > 0 ? total : regularFileSize(at: fallbackFile)
    }
}

@MainActor
@Observable
final class HomeFileImportViewModel {
    var state: HomeImportState = .empty
    var pathInput: String = ""
    var isPathInputExpanded: Bool = false
    var isAdvancedExpanded: Bool = false
    var trackedProjectID: String?
    var lastValidatedTarget: HomeValidatedTarget?
    var cancelledNotice: String?
    var lastErrorIsAnalysisFailure: Bool = false

    private var stateBeforeDrag: HomeImportState = .empty
    private var dragExitTask: Task<Void, Never>?
    private var validationTask: Task<Void, Never>?
    private var validationGeneration = UUID()

    var isDragging: Bool {
        state == .dragging
    }

    var stableUnderlyingState: HomeImportState {
        state == .dragging ? stateBeforeDrag : state
    }

    var isAnalyzingInProgress: Bool {
        if case .analyzing = state {
            return !lastErrorIsAnalysisFailure && trackedProjectID != nil
        }
        return false
    }

    var readyTarget: HomeValidatedTarget? {
        if case .ready(let target) = state { return target }
        return nil
    }

    var canStartAnalysis: Bool {
        readyTarget != nil
    }

    func dragEntered() {
        dragExitTask?.cancel()
        dragExitTask = nil
        guard state != .dragging else { return }
        stateBeforeDrag = state
        state = .dragging
    }

    func dragExited() {
        guard state == .dragging else { return }
        dragExitTask?.cancel()
        dragExitTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(80))
            guard let self, !Task.isCancelled, self.state == .dragging else { return }
            self.state = self.stateBeforeDrag
        }
    }

    func handleDrop(url: URL?) {
        dragExitTask?.cancel()
        dragExitTask = nil
        guard let url else {
            lastErrorIsAnalysisFailure = false
            state = .error(message: UnbinL10n.t("Unable to read dropped file.", "无法读取拖入的文件。"), failedURL: nil)
            return
        }
        validateAndStage(url: url, sourceLabel: UnbinL10n.t("Drop", "拖放"))
    }

    func selectFile(url: URL) {
        validateAndStage(url: url, sourceLabel: UnbinL10n.t("Picker", "选择"))
    }

    func submitLocalPath() {
        let cleaned = pathInput
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        guard !cleaned.isEmpty else {
            lastErrorIsAnalysisFailure = false
            state = .error(message: UnbinL10n.t("Enter a local file path.", "请输入本地文件路径。"), failedURL: nil)
            return
        }
        let expanded = (cleaned as NSString).expandingTildeInPath
        validateAndStage(url: URL(fileURLWithPath: expanded), sourceLabel: UnbinL10n.t("Path", "路径"))
    }

    func validateAndStage(url: URL, sourceLabel: String) {
        validationTask?.cancel()
        let generation = UUID()
        validationGeneration = generation
        cancelledNotice = nil
        lastErrorIsAnalysisFailure = false
        trackedProjectID = nil
        state = .validating(url: url, sourceLabel: sourceLabel)

        validationTask = Task { @MainActor [weak self] in
            do {
                let target = try await HomeImportInspector.inspect(url: url)
                guard let self, self.validationGeneration == generation, !Task.isCancelled else { return }
                self.lastValidatedTarget = target
                self.pathInput = ""
                self.isPathInputExpanded = false
                self.state = .ready(target)
            } catch is CancellationError {
                return
            } catch {
                guard let self, self.validationGeneration == generation, !Task.isCancelled else { return }
                self.state = .error(message: error.localizedDescription, failedURL: url)
            }
        }
    }

    func removeFile() {
        validationTask?.cancel()
        validationGeneration = UUID()
        trackedProjectID = nil
        lastValidatedTarget = nil
        cancelledNotice = nil
        lastErrorIsAnalysisFailure = false
        pathInput = ""
        isPathInputExpanded = false
        state = .empty
    }

    @discardableResult
    func startAnalysis(
        coordinator: ResearchCoordinator,
        depth: StudyDepth,
        reconstructionMode: ReconstructionPipelineMode
    ) -> String? {
        guard case .ready(let target) = state else { return nil }
        let displayName = (target.targetFormat == .macOSAppBundle || target.originalURL.pathExtension.lowercased() == "app")
            ? target.originalURL.deletingPathExtension().lastPathComponent
            : nil
        let projectID = coordinator.importAndStartAnalysis(
            target.analysisURL,
            displayName: displayName,
            originalName: target.fileName,
            depth: depth,
            reconstructionMode: reconstructionMode
        )
        guard let projectID else {
            // Busy with another running task: preserve READY target and surface coordinator alert
            if coordinator.activeWorkerProjectID != nil {
                return nil
            }
            let message = coordinator.errorMessage ?? UnbinL10n.t("Failed to start analysis.", "无法启动分析。")
            coordinator.errorMessage = nil
            lastErrorIsAnalysisFailure = true
            state = .error(message: message, failedURL: target.originalURL)
            return nil
        }
        trackedProjectID = projectID
        cancelledNotice = nil
        lastErrorIsAnalysisFailure = false
        state = .analyzing(projectID: projectID, target: target)
        return projectID
    }

    func syncWithCoordinator(projects: [StudyProject]) {
        guard let projectID = trackedProjectID else { return }
        guard let project = projects.first(where: { $0.id == projectID }) else {
            trackedProjectID = nil
            if case .analyzing = state { state = .empty }
            return
        }
        switch project.state {
        case .queued, .running, .paused, .completed:
            if case .dragging = state { return }
            if case .validating = state { return }
            lastErrorIsAnalysisFailure = false
            state = .analyzing(projectID: projectID, target: lastValidatedTarget)
        case .failed:
            let message = project.error?.isEmpty == false ? project.error! : UnbinL10n.displayStageDetail(project.stageDetail)
            lastErrorIsAnalysisFailure = true
            state = .error(
                message: message.isEmpty ? UnbinL10n.t("Analysis failed.", "分析失败。") : message,
                failedURL: lastValidatedTarget?.originalURL
            )
        case .cancelled:
            trackedProjectID = nil
            lastErrorIsAnalysisFailure = false
            cancelledNotice = UnbinL10n.t("Cancelled: \(project.originalName)", "已取消：\(project.originalName)")
            state = .empty
        }
    }
}
