import CryptoKit
import Foundation

struct GhidraPreparedExecutable: Equatable, Sendable {
    var url: URL
    var sourceImageSHA256: String
    var architecture: String
    var sliceSHA256: String
    var format: TargetBinaryFormat

    var isMachO: Bool {
        format == .machO || format == .iOSIPA || format == .macOSAppBundle
    }
}

/// Multi-format Ghidra input preparation and post-processing router.
/// Dispatches Mach-O/IPA via thin-slice `lipo` extraction and routes PE/COFF
/// and ELF targets directly to Ghidra 12.2 while skipping Mach-O-only `swift-demangle`.
enum GhidraMultiFormatSupport {
    static func prepareInput(
        _ source: URL,
        in directory: URL,
        cancellationToken: ProcessCancellationToken? = nil
    ) throws -> GhidraPreparedExecutable {
        if cancellationToken?.isCancelled == true {
            throw ProcessRunnerError.cancelled
        }
        let identification = UnifiedTargetIdentifier.identify(url: source)
        switch identification.format {
        case .machO, .iOSIPA, .macOSAppBundle:
            return try prepareMachOOrContainer(
                source,
                format: identification.format,
                in: directory,
                cancellationToken: cancellationToken
            )
        case .peCOFF:
            return try preparePE(source, cancellationToken: cancellationToken)
        case .elf:
            return try prepareELF(source, cancellationToken: cancellationToken)
        default:
            throw makeError(UnbinL10n.t(
                "Ghidra decompilation is unsupported for format \(identification.format.displayName).",
                "当前格式（\(identification.format.displayName)）不支持 Ghidra 反编译。"
            ))
        }
    }

    static func enrichAndDemangleIfApplicable(
        _ result: inout GhidraResult,
        prepared: GhidraPreparedExecutable,
        cancellationToken: ProcessCancellationToken? = nil
    ) throws {
        guard prepared.isMachO else { return }
        try SwiftDemanglerSupport.enrichAndDemangle(
            &result,
            thinMachOURL: prepared.url,
            cancellationToken: cancellationToken
        )
    }

    static func shouldRunSwiftDemangleRecovery(
        for result: GhidraResult,
        prepared: GhidraPreparedExecutable
    ) -> Bool {
        guard prepared.isMachO, result.swiftDemangleApplied != true else {
            return false
        }
        return result.functions.contains {
            $0.name.hasPrefix("FUN_") || SwiftDemanglerSupport.isSwiftMangledSymbol($0.name)
        }
    }

    // MARK: - Format-Specific Preparation

    private static func preparePE(
        _ source: URL,
        cancellationToken: ProcessCancellationToken?
    ) throws -> GhidraPreparedExecutable {
        guard PECOFFAnalyzer.isValidPEHeader(at: source) else {
            throw makeError(UnbinL10n.t(
                "Ghidra input is not a valid PE/COFF binary.",
                "Ghidra 输入不是有效的 PE/COFF 二进制文件。"
            ))
        }
        let report = try PECOFFAnalyzer.inspectPE(at: source)
        if cancellationToken?.isCancelled == true {
            throw ProcessRunnerError.cancelled
        }
        let sha = try sha256(of: source)
        return GhidraPreparedExecutable(
            url: source,
            sourceImageSHA256: sha,
            architecture: report.architecture,
            sliceSHA256: sha,
            format: .peCOFF
        )
    }

    private static func prepareELF(
        _ source: URL,
        cancellationToken: ProcessCancellationToken?
    ) throws -> GhidraPreparedExecutable {
        guard ELFAnalyzer.isValidELFHeader(at: source) else {
            throw makeError(UnbinL10n.t(
                "Ghidra input is not a valid ELF binary.",
                "Ghidra 输入不是有效的 ELF 二进制文件。"
            ))
        }
        let report = try ELFAnalyzer.inspectELF(at: source)
        if cancellationToken?.isCancelled == true {
            throw ProcessRunnerError.cancelled
        }
        let sha = try sha256(of: source)
        return GhidraPreparedExecutable(
            url: source,
            sourceImageSHA256: sha,
            architecture: report.architecture,
            sliceSHA256: sha,
            format: .elf
        )
    }

    private static func prepareMachOOrContainer(
        _ source: URL,
        format: TargetBinaryFormat,
        in directory: URL,
        cancellationToken: ProcessCancellationToken?
    ) throws -> GhidraPreparedExecutable {
        let candidate: URL
        if format == .iOSIPA {
            candidate = try extractMainExecutableFromIPA(
                source,
                in: directory,
                cancellationToken: cancellationToken
            )
        } else if format == .macOSAppBundle {
            guard let resolved = ImportPreflight.resolveExecutable(in: source) else {
                throw makeError(UnbinL10n.t(
                    "No Mach-O executable in .app.",
                    "应用包内未找到有效的 Mach-O。"
                ))
            }
            candidate = resolved
        } else {
            candidate = source
        }

        let archResult = try ProcessRunner.run(
            "/usr/bin/lipo",
            ["-archs", candidate.path],
            timeout: 15,
            cancellationToken: cancellationToken
        )
        guard archResult.status == 0 else {
            let detail = archResult.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw makeError(UnbinL10n.t(
                "Ghidra input is not a recognized Mach-O: \(detail)",
                "Ghidra 输入不是可识别的 Mach-O：\(detail)"
            ))
        }
        let architectures = archResult.stdout
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        guard !architectures.isEmpty,
              let selected = GhidraAdapter.preferredAnalysisArchitecture(architectures) else {
            throw makeError(UnbinL10n.t(
                "Mach-O contains no selectable analysis architecture.",
                "Mach-O 不包含可选的分析架构"
            ))
        }
        if cancellationToken?.isCancelled == true {
            throw ProcessRunnerError.cancelled
        }
        let sourceImageSHA256 = try sha256(of: candidate)
        guard architectures.count > 1 else {
            return GhidraPreparedExecutable(
                url: candidate,
                sourceImageSHA256: sourceImageSHA256,
                architecture: selected,
                sliceSHA256: sourceImageSHA256,
                format: format
            )
        }
        return try extractThinSlice(
            candidate,
            selected: selected,
            sourceImageSHA256: sourceImageSHA256,
            format: format,
            in: directory,
            cancellationToken: cancellationToken
        )
    }

    private static func extractMainExecutableFromIPA(
        _ source: URL,
        in directory: URL,
        cancellationToken: ProcessCancellationToken?
    ) throws -> URL {
        let listing = try ProcessRunner.run(
            "/usr/bin/unzip",
            ["-Z1", source.path],
            timeout: 60,
            cancellationToken: cancellationToken
        )
        guard listing.status == 0 else {
            throw makeError(UnbinL10n.t("Unable to read IPA archive listing.", "无法读取 IPA 目录清单"))
        }
        let entries = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
        // A nested WatchKit .app must not be mistaken for the main iOS executable.
        let mainInfoCandidates = entries.filter(StaticAnalyzer.isSafeIPAInfoPath)
        guard mainInfoCandidates.count == 1, let infoPath = mainInfoCandidates.first else {
            throw makeError(UnbinL10n.t(
                "IPA must contain exactly one top-level Payload/*.app/Info.plist.",
                "IPA 必须包含且只能包含一个顶层主 App 的 Info.plist"
            ))
        }
        let plist = try ProcessRunner.run(
            "/usr/bin/unzip",
            ["-p", source.path, infoPath],
            timeout: 20,
            cancellationToken: cancellationToken
        )
        guard plist.status == 0,
              let object = try PropertyListSerialization.propertyList(from: plist.stdoutData, format: nil) as? [String: Any],
              let executableName = object["CFBundleExecutable"] as? String,
              StaticAnalyzer.isSafeBundleExecutable(executableName) else {
            throw makeError(UnbinL10n.t("Invalid CFBundleExecutable in IPA.", "IPA 的 CFBundleExecutable 无效"))
        }
        let member = String(infoPath.dropLast("Info.plist".count)) + executableName
        guard entries.filter({ $0 == member }).count == 1 else {
            throw makeError(UnbinL10n.t("Missing unique main executable in IPA.", "IPA 中缺少唯一的主程序文件"))
        }
        let extractDir = directory.appendingPathComponent("ipa-extract-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: extractDir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: extractDir) }

        let extraction = try ProcessRunner.run(
            "/usr/bin/unzip",
            ["-j", "-qq", "-o", source.path, member, "-d", extractDir.path],
            timeout: 90,
            cancellationToken: cancellationToken,
            outputLimitPerStream: 1_024 * 1_024
        )
        let extractedFile = extractDir.appendingPathComponent(executableName)
        guard extraction.status == 0,
              let values = try? extractedFile.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]),
              values.isRegularFile == true,
              values.isSymbolicLink != true,
              let fileSize = values.fileSize,
              fileSize > 0 else {
            throw makeError(UnbinL10n.t("Failed to extract main executable from IPA.", "提取 IPA 主程序失败"))
        }
        let candidate = directory.appendingPathComponent("main-executable")
        try? FileManager.default.removeItem(at: candidate)
        try FileManager.default.moveItem(at: extractedFile, to: candidate)
        return candidate
    }

    private static func extractThinSlice(
        _ candidate: URL,
        selected: String,
        sourceImageSHA256: String,
        format: TargetBinaryFormat,
        in directory: URL,
        cancellationToken: ProcessCancellationToken?
    ) throws -> GhidraPreparedExecutable {
        let selectedURL = directory.appendingPathComponent("main-executable-\(selected)")
        let thin = try ProcessRunner.run(
            "/usr/bin/lipo",
            [candidate.path, "-thin", selected, "-output", selectedURL.path],
            timeout: 90,
            cancellationToken: cancellationToken
        )
        guard thin.status == 0 else {
            let detail = thin.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw makeError(UnbinL10n.t(
                "Unable to extract Ghidra \(selected) architecture slice: \(detail)",
                "无法提取 Ghidra 选择的 \(selected) 架构 slice：\(detail)"
            ))
        }
        let verified = try ProcessRunner.run(
            "/usr/bin/lipo",
            ["-archs", selectedURL.path],
            timeout: 15,
            cancellationToken: cancellationToken
        )
        let verifiedArchitectures = verified.stdout
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        guard verified.status == 0, verifiedArchitectures == [selected] else {
            throw makeError(UnbinL10n.t(
                "Ghidra architecture slice verification failed; original input kept.",
                "Ghidra 架构 slice 校验失败；保留原始分析输入。"
            ))
        }
        if cancellationToken?.isCancelled == true {
            throw ProcessRunnerError.cancelled
        }
        let sliceSHA256 = try sha256(of: selectedURL)
        return GhidraPreparedExecutable(
            url: selectedURL,
            sourceImageSHA256: sourceImageSHA256,
            architecture: selected,
            sliceSHA256: sliceSHA256,
            format: format
        )
    }

    private static func sha256(of url: URL) throws -> String {
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func makeError(_ message: String) -> NSError {
        NSError(domain: "unbin.Ghidra", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    // MARK: - Non-Dot Ghidra Workspace Staging

    static func containsDotPrefixedComponent(_ url: URL) -> Bool {
        let candidates = [url.standardizedFileURL, url.resolvingSymlinksInPath().standardizedFileURL]
        return candidates.contains { candidate in
            candidate.pathComponents.contains { $0.count > 1 && $0.hasPrefix(".") }
        }
    }

    static func makeCleanGhidraStagingDirectory() throws -> URL {
        let fm = FileManager.default
        let sysTemp = fm.temporaryDirectory
        let baseTemp = containsDotPrefixedComponent(sysTemp)
            ? URL(fileURLWithPath: "/tmp", isDirectory: true)
            : sysTemp
        let stagingRoot = baseTemp.appendingPathComponent("unbin_ghidra_\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: stagingRoot, withIntermediateDirectories: true)
        return stagingRoot
    }

    static func ensureNonDotInput(
        _ prepared: GhidraPreparedExecutable,
        in cleanInputDirectory: URL
    ) throws -> GhidraPreparedExecutable {
        guard containsDotPrefixedComponent(prepared.url) else {
            return prepared
        }
        let fm = FileManager.default
        try fm.createDirectory(at: cleanInputDirectory, withIntermediateDirectories: true)
        let rawName = prepared.url.lastPathComponent
        let cleanName = rawName.hasPrefix(".") ? "target_\(rawName.dropFirst())" : rawName
        let stagedURL = cleanInputDirectory.appendingPathComponent(cleanName.isEmpty ? "target_bin" : cleanName)
        if stagedURL.standardizedFileURL != prepared.url.standardizedFileURL {
            if fm.fileExists(atPath: stagedURL.path) {
                try? fm.removeItem(at: stagedURL)
            }
            try fm.copyItem(at: prepared.url, to: stagedURL)
        }
        var updated = prepared
        updated.url = stagedURL
        return updated
    }

    static func ensureNonDotScriptDirectory(
        _ scriptDirectory: URL,
        stagingRoot: URL
    ) throws -> URL {
        guard containsDotPrefixedComponent(scriptDirectory) else {
            return scriptDirectory
        }
        let fm = FileManager.default
        let cleanScripts = stagingRoot.appendingPathComponent("scripts", isDirectory: true)
        try fm.createDirectory(at: cleanScripts, withIntermediateDirectories: true)
        if let items = try? fm.contentsOfDirectory(at: scriptDirectory, includingPropertiesForKeys: nil) {
            for item in items where item.pathExtension == "java" {
                let dst = cleanScripts.appendingPathComponent(item.lastPathComponent)
                try? fm.removeItem(at: dst)
                try fm.copyItem(at: item, to: dst)
            }
        }
        return cleanScripts
    }
}
