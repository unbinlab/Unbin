import Foundation
import CryptoKit

struct StaticAnalyzer {
    static func inspect(_ url: URL) throws -> FileFacts {
        let ext = url.pathExtension.lowercased()
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw analysisError("找不到所选文件，它可能已被移动或删除。")
        }
        guard FileManager.default.isReadableFile(atPath: url.path) else {
            throw analysisError("没有读取所选文件或应用包的权限。")
        }
        if ext == "asar" {
            let report = try ElectronASARAnalyzer.inspectASAR(at: url)
            return ElectronASARAnalyzer.toFileFacts(report)
        }
        if ext == "apk" {
            let report = try AndroidAPKAnalyzer.inspectAPK(at: url)
            return AndroidAPKAnalyzer.toFileFacts(report)
        }
        if ext == "dex" {
            let report = try AndroidAPKAnalyzer.inspectDEX(at: url)
            return AndroidAPKAnalyzer.toFileFacts(report)
        }
        if ext == "jar" {
            let report = try JavaJARAnalyzer.inspectJAR(at: url)
            return JavaJARAnalyzer.toFileFacts(report)
        }
        if ext == "class" || JavaJARAnalyzer.isValidJavaClassHeader(at: url) {
            let report = try JavaJARAnalyzer.inspectClassFile(at: url)
            return JavaJARAnalyzer.toFileFacts(report)
        }
        if DotNetCILAnalyzer.isDotNetAssembly(at: url) {
            let report = try DotNetCILAnalyzer.inspectAssembly(at: url)
            return dotNetFileFacts(for: report)
        }
        if ["exe", "dll", "sys"].contains(ext) || PECOFFAnalyzer.isValidPEHeader(at: url) {
            let report = try PECOFFAnalyzer.inspectPE(at: url)
            return PECOFFAnalyzer.toFileFacts(report)
        }
        if ["elf", "so"].contains(ext) || ELFAnalyzer.isValidELFHeader(at: url) {
            let report = try ELFAnalyzer.inspectELF(at: url)
            return ELFAnalyzer.toFileFacts(report)
        }
        if ext == "wasm" || WebAssemblyAnalyzer.isValidWasmHeader(at: url) {
            let report = try WebAssemblyAnalyzer.inspectWasm(at: url)
            return WebAssemblyAnalyzer.toFileFacts(report)
        }
        if ext == "pyc" || PythonBytecodeAnalyzer.isValidPycHeader(at: url) {
            let report = try PythonBytecodeAnalyzer.inspectPyc(at: url)
            return PythonBytecodeAnalyzer.toFileFacts(report)
        }
        if url.lastPathComponent.lowercased() == "global-metadata.dat" || UnityIL2CPPAnalyzer.isValidIL2CPPMetadataHeader(at: url) {
            let report = try UnityIL2CPPAnalyzer.inspectMetadata(at: url)
            return UnityIL2CPPAnalyzer.toFileFacts(report)
        }
        if ["dtb", "fdt", "uimage", "squashfs"].contains(ext) || FirmwareImageAnalyzer.isValidFirmwareHeader(at: url) {
            let report = try FirmwareImageAnalyzer.inspectFirmware(at: url)
            return FirmwareImageAnalyzer.toFileFacts(report)
        }
        if ext == "snapshot" || FlutterDartAOTAnalyzer.isRawDartSnapshotHeader(at: url) {
            let report = try FlutterDartAOTAnalyzer.inspect(at: url)
            return FlutterDartAOTAnalyzer.toFileFacts(from: report)
        }
        if ext == "ipa" { return try inspectIPA(url) }
        if ext == "app" {
            guard let resolved = ImportPreflight.resolveExecutable(in: url) else {
                throw analysisError("未在 .app 应用包内找到有效的主程序 Mach-O")
            }
            return try inspectMachOEnclosed(resolved, bundleURL: url)
        }
        if let enclosingBundle = locateEnclosingAppBundle(for: url) {
            return try inspectMachOEnclosed(url, bundleURL: enclosingBundle)
        }
        return try inspectMachO(url, name: url.lastPathComponent, format: "Mach-O", bundleIdentifier: nil, resources: [])
    }

    private static func inspectMachOEnclosed(_ executableURL: URL, bundleURL: URL) throws -> FileFacts {
        let infoPlistURL = bundleURL.appendingPathComponent("Contents/Info.plist")
        var bundleID: String? = nil
        var infoPlistSummary: [String: String] = [:]
        if let data = try? Data(contentsOf: infoPlistURL),
           let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
            bundleID = plist["CFBundleIdentifier"] as? String
            infoPlistSummary = summarizeInfoPlist(plist)
        }

        let resourcesDir = bundleURL.appendingPathComponent("Contents/Resources").resolvingSymlinksInPath().standardizedFileURL
        var resources: [String] = []
        let baseDirStr = resourcesDir.path.hasSuffix("/") ? resourcesDir.path : resourcesDir.path + "/"
        if let enumerator = FileManager.default.enumerator(at: resourcesDir,
                                                           includingPropertiesForKeys: [.isRegularFileKey],
                                                           options: [.skipsHiddenFiles]) {
            for case let fileURL as URL in enumerator {
                if let vals = try? fileURL.resourceValues(forKeys: [.isRegularFileKey]),
                   vals.isRegularFile == true {
                    let filePath = fileURL.resolvingSymlinksInPath().standardizedFileURL.path
                    if filePath.hasPrefix(baseDirStr) {
                        let relative = String(filePath.dropFirst(baseDirStr.count))
                        resources.append(relative)
                    }
                    if resources.count >= 500 { break }
                }
            }
        }

        let execData = try Data(contentsOf: executableURL, options: [.mappedIfSafe])
        let execSHA256 = SHA256.hash(data: execData).map { String(format: "%02x", $0) }.joined()
        let byteCount = (try? executableURL.resourceValues(forKeys: [.fileSizeKey]).fileSize).map(Int64.init) ?? 0

        return try inspectMachO(executableURL, name: bundleURL.lastPathComponent, format: "Mach-O",
                                bundleIdentifier: bundleID, resources: resources,
                                byteCount: byteCount,
                                hashURL: executableURL, executableSHA256: execSHA256,
                                infoPlistSummary: infoPlistSummary)
    }

    private static func locateEnclosingAppBundle(for url: URL) -> URL? {
        let parent = url.deletingLastPathComponent()
        if parent.lastPathComponent == "MacOS" {
            let contents = parent.deletingLastPathComponent()
            if contents.lastPathComponent == "Contents" {
                let app = contents.deletingLastPathComponent()
                if app.pathExtension.lowercased() == "app" {
                    return app
                }
            }
        }
        if parent.pathExtension.lowercased() == "app" {
            return parent
        }
        return nil
    }

    private static func inspectIPA(_ url: URL) throws -> FileFacts {
        let listing: ProcessResult
        do {
            listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", url.path], timeout: 45,
                                            outputLimitPerStream: 16 * 1_024 * 1_024)
        } catch ProcessRunnerError.outputLimitExceeded {
            throw analysisError("IPA 归档目录列表超过安全大小上限")
        }
        guard listing.status == 0 else { throw analysisError("无法读取 IPA 归档") }
        let entries = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
        // Nested .app packages (for example a WatchKit app inside PlugIns/*.appex)
        // also have Info.plist files. Only a *direct* Payload/<Main>.app is the IPA.
        let plistEntries = entries.filter { $0.hasPrefix("Payload/") && $0.hasSuffix(".app/Info.plist") }
        guard !plistEntries.contains(where: containsUnsafeArchivePathComponent) else {
            throw analysisError("IPA 包含不安全的 Info.plist 路径")
        }
        let infoCandidates = plistEntries.filter(isSafeIPAInfoPath)
        guard infoCandidates.count == 1, let infoPath = infoCandidates.first else {
            throw analysisError("IPA 必须包含且只能包含一个位于 Payload/<应用>.app/Info.plist 的安全路径")
        }
        let appPrefix = String(infoPath.dropLast("Info.plist".count))
        let plistResult: ProcessResult
        do {
            plistResult = try ProcessRunner.run("/usr/bin/unzip", ["-p", url.path, infoPath], timeout: 15,
                                                outputLimitPerStream: 2 * 1_024 * 1_024)
        } catch ProcessRunnerError.outputLimitExceeded {
            throw analysisError("IPA Info.plist 超过安全大小上限")
        }
        let parsedPlist = try? PropertyListSerialization.propertyList(from: plistResult.stdoutData, format: nil)
        guard plistResult.status == 0, let plist = parsedPlist as? [String: Any] else {
            throw analysisError("IPA Info.plist 无法解析")
        }
        let bundleExecutable = plist["CFBundleExecutable"] as? String ?? ""
        guard isSafeBundleExecutable(bundleExecutable) else {
            throw analysisError("Info.plist 的 CFBundleExecutable 为空或包含不安全路径")
        }
        let executablePath = appPrefix + bundleExecutable
        guard entries.filter({ $0 == executablePath }).count == 1 else {
            throw analysisError("IPA 中未找到唯一的应用主程序条目")
        }
        let extraction = try ProcessRunner.run("/usr/bin/unzip", ["-p", url.path, executablePath], timeout: 45)
        guard extraction.status == 0, !extraction.stdoutData.isEmpty else { throw analysisError("未能提取 IPA 主程序") }
        let executableSHA256 = SHA256.hash(data: extraction.stdoutData).map { String(format: "%02x", $0) }.joined()
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent("revo-\(UUID().uuidString)-\(bundleExecutable)")
        try extraction.stdoutData.write(to: temp)
        defer { try? FileManager.default.removeItem(at: temp) }
        let resources = entries.filter {
            $0.hasPrefix(appPrefix) && !$0.hasSuffix("/") && $0 != infoPath && $0 != executablePath
                && !containsUnsafeArchivePathComponent($0)
        }.prefix(500).map { String($0.dropFirst(appPrefix.count)) }
        return try inspectMachO(temp, name: url.lastPathComponent, format: "iOS 应用归档",
                                bundleIdentifier: plist["CFBundleIdentifier"] as? String, resources: Array(resources),
                                byteCount: (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map(Int64.init) ?? 0,
                                hashURL: url, executableSHA256: executableSHA256,
                                infoPlistSummary: summarizeInfoPlist(plist))
    }

    static func extractIPAMainExecutable(from url: URL, to destination: URL) throws -> String {
        let list: ProcessResult
        do {
            list = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", url.path], timeout: 30,
                                         outputLimitPerStream: 16 * 1_024 * 1_024)
        } catch ProcessRunnerError.outputLimitExceeded {
            throw analysisError("IPA 目录清单超过安全大小上限")
        }
        guard list.status == 0 else {
            throw analysisError("无法读取 IPA 归档：\(list.stderr.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        let entries = list.stdout.split(whereSeparator: \.isNewline).map(String.init)
        let infoCandidates = entries.filter(isSafeIPAInfoPath)
        guard infoCandidates.count == 1, let infoPath = infoCandidates.first else {
            throw analysisError("IPA 必须包含且只能包含一个位于 Payload/<应用>.app/Info.plist 的安全路径")
        }
        let appPrefix = String(infoPath.dropLast("Info.plist".count))
        let plistResult: ProcessResult
        do {
            plistResult = try ProcessRunner.run("/usr/bin/unzip", ["-p", url.path, infoPath], timeout: 15,
                                                outputLimitPerStream: 2 * 1_024 * 1_024)
        } catch ProcessRunnerError.outputLimitExceeded {
            throw analysisError("IPA Info.plist 超过安全大小上限")
        }
        let parsedPlist = try? PropertyListSerialization.propertyList(from: plistResult.stdoutData, format: nil)
        guard plistResult.status == 0, let plist = parsedPlist as? [String: Any] else {
            throw analysisError("IPA Info.plist 无法解析")
        }
        let bundleExecutable = plist["CFBundleExecutable"] as? String ?? ""
        guard isSafeBundleExecutable(bundleExecutable) else {
            throw analysisError("Info.plist 的 CFBundleExecutable 为空或包含不安全路径")
        }
        let executablePath = appPrefix + bundleExecutable
        guard entries.filter({ $0 == executablePath }).count == 1 else {
            throw analysisError("IPA 中未找到唯一的应用主程序条目")
        }
        let extraction = try ProcessRunner.run("/usr/bin/unzip", ["-p", url.path, executablePath], timeout: 45)
        guard extraction.status == 0, !extraction.stdoutData.isEmpty else {
            throw analysisError("未能提取 IPA 主程序")
        }
        try extraction.stdoutData.write(to: destination, options: .atomic)
        return SHA256.hash(data: extraction.stdoutData).map { String(format: "%02x", $0) }.joined()
    }

    static func isSafeIPAInfoPath(_ path: String) -> Bool {
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard components.count == 3,
              components[0] == "Payload",
              components[1].hasSuffix(".app"),
              components[1] != ".app",
              components[2] == "Info.plist" else { return false }
        return components.allSatisfy { component in
            !component.isEmpty && component != "." && component != ".."
                && !component.contains("\\")
                && !component.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
        }
    }

    private static func containsUnsafeArchivePathComponent(_ path: String) -> Bool {
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        return components.contains { component in
            component.isEmpty || component == "." || component == ".."
                || component.contains("\\")
                || component.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
        }
    }

    static func isSafeBundleExecutable(_ name: String) -> Bool {
        !name.isEmpty && name.count <= 255 && name != "." && name != ".."
            && !name.contains("/") && !name.contains("\\")
            && !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
    }

    private static func inspectMachO(_ executable: URL, name: String, format: String,
                                     bundleIdentifier: String?, resources: [String], byteCount: Int64? = nil,
                                     hashURL: URL? = nil, executableSHA256: String? = nil,
                                     infoPlistSummary: [String: String] = [:]) throws -> FileFacts {
        let architectures = Self.prioritizedArchitectures(try architectureList(executable))
        let arch = architectures.contains("arm64") ? "arm64" : architectures.first
        var loadArgs = ["-l"]
        if let arch { loadArgs += ["-arch", arch] }
        loadArgs.append(executable.path)
        let load = try ProcessRunner.run("/usr/bin/otool", loadArgs, timeout: 30)
        var platform = detectPlatform(load.stdout)
        var warnings: [String] = []
        if load.status != 0 { warnings.append("otool load command 读取失败：\(load.stderr.trimmingCharacters(in: .whitespacesAndNewlines))") }
        if platform == "未知" { platform = "Mach-O（平台未识别）" }
        let loadCommands = parseLoadCommands(load.stdout)
        let dependencies = try dependenciesFor(executable, arch)
        let symbolResult = try ProcessRunner.run("/usr/bin/nm", ["-arch", arch ?? "arm64", executable.path], timeout: 45)
        let symbolLines = symbolResult.stdout.split(whereSeparator: \.isNewline)
        let parsedSymbols = symbolLines.compactMap { line -> (name: String, type: String?, address: UInt64?)? in
            let columns = line.split(maxSplits: 2, whereSeparator: \.isWhitespace)
            guard let name = columns.last else { return nil }
            let type: String? = columns.count >= 3 ? String(columns[1]) : (columns.count == 2 && columns[0].count == 1 ? String(columns[0]) : nil)
            let address = UInt64(columns[0], radix: 16)
            return (String(name), type, address)
        }
        let symbols = symbolResult.status == 0 ? Array(Set(parsedSymbols.map(\.name))).sorted() : []
        if let truncationWarning = detectMachOTruncationWarning(
            executable: executable,
            loadCommands: loadCommands,
            symbols: symbols,
            dependencies: dependencies
        ) {
            warnings.append(truncationWarning)
        }
        if symbols.isEmpty { warnings.append("未提取到符号；文件可能已剥离符号或格式不受支持。") }
        let nmClasses = parsedSymbols.compactMap { item -> String? in
            guard item.type != "U" else { return nil }
            let symbol = item.name
            guard let range = symbol.range(of: "OBJC_(?:META)?CLASS_\\$_", options: .regularExpression) else { return nil }
            return String(symbol[range.upperBound...])
        }
        let metadata = try ProcessRunner.run("/usr/bin/otool", ["-ov", "-arch", arch ?? "arm64", executable.path], timeout: 45)
        let textBase = textVirtualAddress(load.stdout)
        let selrefsBase = sectionVirtualAddress(load.stdout, named: "__objc_selrefs")
        let parsedObjC = metadata.status == 0
            ? parseObjectiveCMetadata(metadata.stdout, textBase: textBase, selrefsBase: selrefsBase)
            : ParsedObjCMetadata(classes: [], categories: [], protocols: [], selectors: [], methods: [])
        let classes = Array(Set(nmClasses + parsedObjC.classes)).sorted()
        let selectors = parsedObjC.selectors
        let nmMethods = parsedSymbols.compactMap { item -> ObjectiveCMethod? in
            guard item.type != "U", let address = item.address,
                  let (className, selector) = methodSymbol(item.name) else { return nil }
            let relative = textBase.flatMap { address >= $0 ? address - $0 : nil }
            return ObjectiveCMethod(className: className, selector: selector,
                                    preferredAddress: String(format: "0x%llX", address),
                                    imageRelativeOffset: relative.map { String(format: "0x%llX", $0) })
        }
        var mergedMethodsByKey: [String: ObjectiveCMethod] = [:]
        for method in parsedObjC.methods {
            mergedMethodsByKey["\(method.className).\(method.selector)"] = method
        }
        for method in nmMethods {
            mergedMethodsByKey["\(method.className).\(method.selector)"] = method
        }
        let methods = mergedMethodsByKey.values.sorted { ($0.className, $0.selector) < ($1.className, $1.selector) }
        let swiftTypes = extractSwiftTypes(from: symbols)
        let entitlements = extractEntitlements(for: executable)
        let encryption: Bool? = load.stdout.contains("LC_ENCRYPTION_INFO") ? load.stdout.contains("cryptid 1") : nil
        if encryption == true {
            warnings.append("检测到 Mach-O cryptid=1；加密代码区可能导致反汇编和伪代码不可靠。当前流程不会尝试解密。")
        }
        let uuidResult = try? ProcessRunner.run("/usr/bin/dwarfdump", ["--uuid", executable.path], timeout: 15)
        let uuid = uuidResult?.stdout.range(of: "[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", options: .regularExpression)
            .map { String(uuidResult!.stdout[$0]) }
        let bytes = (try? (hashURL ?? executable).resourceValues(forKeys: [.fileSizeKey]).fileSize).map(Int64.init) ?? byteCount ?? 0
        let entryOffset = entryPointFileOffset(load.stdout)
        let fileData = try Data(contentsOf: hashURL ?? executable, options: [.mappedIfSafe])
        let digest = SHA256.hash(data: fileData).map { String(format: "%02x", $0) }.joined()
        return FileFacts(name: name, format: format, platform: platform, bundleIdentifier: bundleIdentifier,
                         architectures: architectures, bytes: byteCount ?? bytes, sha256: digest,
                         executableSHA256: executableSHA256, imageUUID: uuid,
                         entryFileOffset: entryOffset,
                         encrypted: encryption, dependencies: dependencies, resources: resources,
                         symbols: symbols, objectiveCClasses: classes, objectiveCSelectors: selectors,
                         objectiveCMethods: methods, objectiveCCategories: parsedObjC.categories,
                         objectiveCProtocols: parsedObjC.protocols, swiftTypes: swiftTypes,
                         loadCommands: loadCommands, entitlements: entitlements,
                         infoPlistSummary: infoPlistSummary, warnings: warnings)
    }

    private static func entryPointFileOffset(_ loadCommands: String) -> UInt64? {
        let lines = loadCommands.components(separatedBy: .newlines)
        for index in lines.indices where lines[index].contains("cmd LC_MAIN") {
            for line in lines[index..<min(lines.count, index + 6)] {
                let parts = line.split(whereSeparator: \.isWhitespace)
                if parts.first == "entryoff", let value = parts.last { return UInt64(value) }
            }
        }
        return nil
    }

    private struct ParsedObjCMetadata {
        var classes: [String]
        var categories: [String]
        var protocols: [String]
        var selectors: [String]
        var methods: [ObjectiveCMethod]
    }

    private static func parseObjectiveCMetadata(_ output: String, textBase: UInt64?, selrefsBase: UInt64? = nil) -> ParsedObjCMetadata {
        let lines = output.components(separatedBy: .newlines)
        var classes = Set<String>()
        var categories = Set<String>()
        var protocols = Set<String>()
        var selectors = Set<String>()
        var methodsByKey: [String: ObjectiveCMethod] = [:]

        enum Section { case none, classList, catList, protoList, selRefs }
        var section: Section = .none
        var currentClassName: String?
        var currentCategoryName: String?
        var currentCategoryClass: String?
        var inBaseProtocols = false
        var inPropertiesOrIvars = false

        // First pass: collect __objc_selrefs slot address -> selector name for ARM64 relative method lists.
        var selrefsByAddress: [UInt64: String] = [:]
        var inSelRefsPass = false
        var selRefIndex: UInt64 = 0
        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Contents of ") {
                inSelRefsPass = line.contains("__objc_selrefs")
                selRefIndex = 0
                continue
            }
            if inSelRefsPass {
                let fields = line.split(whereSeparator: \.isWhitespace)
                if fields.count >= 3,
                   let slotAddr = UInt64(fields[0], radix: 16),
                   fields[1].hasPrefix("0x") {
                    let selName = String(fields[2])
                    if !selName.contains("(") {
                        selrefsByAddress[slotAddr] = selName
                        selectors.insert(selName)
                    }
                    selRefIndex += 1
                } else if fields.count == 2, fields[0].hasPrefix("0x"), !fields[1].contains("(") {
                    let selName = String(fields[1])
                    selectors.insert(selName)
                    if let base = selrefsBase {
                        selrefsByAddress[base + selRefIndex * 8] = selName
                    }
                    selRefIndex += 1
                }
            }
        }

        func extractParenthesizedHex(_ text: String) -> UInt64? {
            guard let open = text.firstIndex(of: "("),
                  let close = text[open...].firstIndex(of: ")") else { return nil }
            let inner = text[text.index(after: open)..<close].trimmingCharacters(in: .whitespaces)
            guard inner.hasPrefix("0x") else { return nil }
            return UInt64(inner.dropFirst(2), radix: 16)
        }

        func flushCategoryIfReady() {
            guard let cat = currentCategoryName, !cat.isEmpty else { return }
            if let cls = currentCategoryClass, !cls.isEmpty {
                categories.insert("\(cls)(\(cat))")
            } else {
                categories.insert(cat)
            }
        }

        for index in lines.indices {
            let rawLine = lines[index]
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Contents of ") {
                flushCategoryIfReady()
                currentClassName = nil
                currentCategoryName = nil
                currentCategoryClass = nil
                inBaseProtocols = false
                inPropertiesOrIvars = false
                if line.contains("__objc_classlist") { section = .classList }
                else if line.contains("__objc_catlist") { section = .catList }
                else if line.contains("__objc_protolist") { section = .protoList }
                else if line.contains("__objc_selrefs") { section = .selRefs }
                else { section = .none }
                continue
            }

            if section == .selRefs {
                let fields = line.split(maxSplits: 1, whereSeparator: \.isWhitespace)
                if fields.count == 2, fields[0].hasPrefix("0x"), !fields[1].contains("(") {
                    selectors.insert(String(fields[1]))
                }
                continue
            }

            if line.hasPrefix("baseProtocols ") {
                inBaseProtocols = !line.contains("0x0")
                inPropertiesOrIvars = false
                continue
            }
            if line.hasPrefix("ivars ") || line.hasPrefix("baseProperties ") || line.hasPrefix("instanceProperties ") {
                inBaseProtocols = false
                inPropertiesOrIvars = true
                continue
            }
            if line.hasPrefix("baseMethods ") || line.hasPrefix("instanceMethods ") || line.hasPrefix("classMethods ")
                || line.hasPrefix("optionalInstanceMethods ") || line.hasPrefix("optionalClassMethods ")
                || line.hasPrefix("Meta Class") || line.hasPrefix("data ") {
                inBaseProtocols = false
                inPropertiesOrIvars = false
                continue
            }

            // Method triple: name / types / imp (supports both classic and ARM64 relative method lists)
            if index + 2 < lines.count,
               line.hasPrefix("name "),
               lines[index + 1].trimmingCharacters(in: .whitespaces).hasPrefix("types "),
               lines[index + 2].trimmingCharacters(in: .whitespaces).hasPrefix("imp ") {
                let nameParts = line.split(maxSplits: 2, whereSeparator: \.isWhitespace)
                var resolvedSelector: String?
                if nameParts.count == 3 {
                    let third = String(nameParts[2])
                    if third.hasPrefix("("), let selSlotAddr = extractParenthesizedHex(third) {
                        resolvedSelector = selrefsByAddress[selSlotAddr]
                    } else if UInt64(nameParts[1].dropFirst(2), radix: 16) != nil, !third.contains("(") {
                        resolvedSelector = third
                    }
                }
                if let sel = resolvedSelector, !sel.isEmpty, sel.count < 200 {
                    selectors.insert(sel)
                    let impLine = lines[index + 2].trimmingCharacters(in: .whitespaces)
                    let impParts = impLine.split(maxSplits: 2, whereSeparator: \.isWhitespace)
                    var impAddr: UInt64?
                    if let parenAddr = extractParenthesizedHex(impLine) {
                        impAddr = parenAddr
                    } else if impParts.count >= 2, impParts[1].hasPrefix("0x") {
                        impAddr = UInt64(impParts[1].dropFirst(2), radix: 16)
                    }
                    if let impAddr, impAddr != 0 {
                        let owner: String?
                        if section == .catList, let cat = currentCategoryName {
                            owner = currentCategoryClass.map { "\($0)(\(cat))" } ?? cat
                        } else {
                            owner = currentClassName
                        }
                        if let owner, !owner.isEmpty {
                            let relative = textBase.flatMap { impAddr >= $0 ? impAddr - $0 : nil }
                            let method = ObjectiveCMethod(
                                className: owner,
                                selector: sel,
                                preferredAddress: String(format: "0x%llX", impAddr),
                                imageRelativeOffset: relative.map { String(format: "0x%llX", $0) }
                            )
                            methodsByKey["\(owner).\(sel)"] = method
                        }
                    }
                }
                continue
            }

            // Standalone `name 0x... Identifier` (class, category, or protocol name)
            if line.hasPrefix("name "), !inPropertiesOrIvars {
                let parts = line.split(maxSplits: 2, whereSeparator: \.isWhitespace)
                if parts.count == 3, parts[1].hasPrefix("0x") {
                    let identifier = String(parts[2]).trimmingCharacters(in: .whitespaces)
                    if !identifier.isEmpty && !identifier.contains(" ") && !identifier.contains("(") {
                        if inBaseProtocols || section == .protoList {
                            protocols.insert(identifier)
                        } else if section == .classList {
                            // Ignore metaclass/ro repeats; record class name
                            classes.insert(identifier)
                            currentClassName = identifier
                        } else if section == .catList {
                            flushCategoryIfReady()
                            currentCategoryName = identifier
                            currentCategoryClass = nil
                        }
                    }
                }
                continue
            }

            if section == .catList, line.hasPrefix("cls ") {
                if let range = line.range(of: "OBJC_CLASS_\\$_([A-Za-z0-9_]+)", options: .regularExpression) {
                    let matched = String(line[range]).replacingOccurrences(of: "OBJC_CLASS_$_", with: "")
                    currentCategoryClass = matched
                    flushCategoryIfReady()
                }
            }
        }
        flushCategoryIfReady()

        return ParsedObjCMetadata(
            classes: classes.sorted(),
            categories: categories.sorted(),
            protocols: protocols.sorted(),
            selectors: selectors.sorted(),
            methods: methodsByKey.values.sorted { ($0.className, $0.selector) < ($1.className, $1.selector) }
        )
    }

    private static func detectMachOTruncationWarning(
        executable: URL,
        loadCommands: [String],
        symbols: [String],
        dependencies: [String]
    ) -> String? {
        let fileSize = (try? executable.resourceValues(forKeys: [.fileSizeKey]).fileSize).map(Int64.init) ?? 0
        if let handle = try? FileHandle(forReadingFrom: executable) {
            defer { try? handle.close() }
            let header = (try? handle.read(upToCount: 32)) ?? Data()
            let bytes = [UInt8](header)
            if bytes.count >= 24 {
                let leMagic = UInt32(bytes[0]) | (UInt32(bytes[1]) << 8) | (UInt32(bytes[2]) << 16) | (UInt32(bytes[3]) << 24)
                let beMagic = (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16) | (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
                var headerSize: Int64?
                var ncmds: UInt32 = 0
                var sizeofcmds: UInt32 = 0
                if leMagic == 0xFEEDFACF || leMagic == 0xFEEDFACE {
                    headerSize = leMagic == 0xFEEDFACF ? 32 : 28
                    ncmds = UInt32(bytes[16]) | (UInt32(bytes[17]) << 8) | (UInt32(bytes[18]) << 16) | (UInt32(bytes[19]) << 24)
                    sizeofcmds = UInt32(bytes[20]) | (UInt32(bytes[21]) << 8) | (UInt32(bytes[22]) << 16) | (UInt32(bytes[23]) << 24)
                } else if beMagic == 0xFEEDFACF || beMagic == 0xFEEDFACE {
                    headerSize = beMagic == 0xFEEDFACF ? 32 : 28
                    ncmds = (UInt32(bytes[16]) << 24) | (UInt32(bytes[17]) << 16) | (UInt32(bytes[18]) << 8) | UInt32(bytes[19])
                    sizeofcmds = (UInt32(bytes[20]) << 24) | (UInt32(bytes[21]) << 16) | (UInt32(bytes[22]) << 8) | UInt32(bytes[23])
                }
                if let headerSize, ncmds > 0, headerSize + Int64(sizeofcmds) > fileSize {
                    return "Mach-O load commands truncated or corrupt (ncmds=\(ncmds), sizeofcmds=\(sizeofcmds), fileBytes=\(fileSize))."
                }
            }
        }
        if loadCommands.contains(where: { $0.hasPrefix("?(") }) && symbols.isEmpty && dependencies.isEmpty {
            return "Mach-O load commands unreadable or corrupt (\(loadCommands.joined(separator: ", "))) with no symbols or dependencies."
        }
        return nil
    }

    private static func parseLoadCommands(_ loadOutput: String) -> [String] {
        var counts: [String: Int] = [:]
        var order: [String] = []
        for line in loadOutput.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("cmd ") else { continue }
            let parts = trimmed.split(whereSeparator: \.isWhitespace)
            guard parts.count >= 2 else { continue }
            let cmd = String(parts[1])
            if counts[cmd] == nil { order.append(cmd) }
            counts[cmd, default: 0] += 1
        }
        return order.map { cmd in
            let count = counts[cmd] ?? 1
            return count > 1 ? "\(cmd) (\(count))" : cmd
        }
    }

    private static func extractSwiftTypes(from symbols: [String]) -> [String] {
        let candidates = symbols.filter { sym in
            (sym.hasPrefix("_$s") || sym.hasPrefix("$s") || sym.hasPrefix("_$S") || sym.hasPrefix("$S")) &&
            (sym.hasSuffix("N") || sym.hasSuffix("Mn") || sym.hasSuffix("Ma"))
        }
        guard !candidates.isEmpty else { return [] }
        if let mapped = try? SwiftDemanglerSupport.demangleBatch(candidates), !mapped.isEmpty {
            let cleaned = mapped.values
                .map(SwiftDemanglerSupport.cleanDemangledTypeName)
                .filter { !$0.isEmpty }
            return Array(Set(cleaned)).sorted()
        }
        return Array(Set(candidates)).sorted()
    }

    private static func extractEntitlements(for executable: URL) -> [String: String] {
        guard let result = try? ProcessRunner.run("/usr/bin/codesign", ["-d", "--entitlements", ":-", executable.path], timeout: 10),
              result.status == 0,
              !result.stdoutData.isEmpty else {
            return [:]
        }
        let xmlData: Data
        if let xmlMarker = "<?xml".data(using: .utf8),
           let range = result.stdoutData.range(of: xmlMarker) {
            xmlData = result.stdoutData.subdata(in: range.lowerBound..<result.stdoutData.endIndex)
        } else {
            xmlData = result.stdoutData
        }
        guard let plist = try? PropertyListSerialization.propertyList(from: xmlData, format: nil) as? [String: Any] else {
            return [:]
        }
        var summary: [String: String] = [:]
        for (key, value) in plist {
            if let boolVal = value as? Bool {
                summary[key] = boolVal ? "true" : "false"
            } else if let strVal = value as? String {
                summary[key] = strVal
            } else if let numVal = value as? NSNumber {
                summary[key] = numVal.stringValue
            } else if let arrVal = value as? [Any] {
                summary[key] = arrVal.map { String(describing: $0) }.joined(separator: ", ")
            } else {
                summary[key] = String(describing: value)
            }
        }
        return summary
    }

    private static func summarizeInfoPlist(_ plist: [String: Any]) -> [String: String] {
        let interestingKeys = [
            "CFBundleIdentifier",
            "CFBundleName",
            "CFBundleExecutable",
            "CFBundleShortVersionString",
            "CFBundleVersion",
            "LSMinimumSystemVersion",
            "MinimumOSVersion",
            "NSPrincipalClass",
            "LSUIElement"
        ]
        var result: [String: String] = [:]
        for key in interestingKeys {
            guard let value = plist[key] else { continue }
            if let str = value as? String, !str.isEmpty {
                result[key] = str
            } else if let boolVal = value as? Bool {
                result[key] = boolVal ? "true" : "false"
            } else if let numVal = value as? NSNumber {
                result[key] = numVal.stringValue
            }
        }
        return result
    }

    private static func methodSymbol(_ symbol: String) -> (String, String)? {
        guard let range = symbol.range(of: "^[+-]\\[([^ ]+) ([^\\]]+)\\]$", options: .regularExpression) else { return nil }
        let body = symbol[range]
        guard body.count > 4 else { return nil }
        let content = body.dropFirst(2).dropLast()
        guard let separator = content.firstIndex(of: " ") else { return nil }
        return (String(content[..<separator]), String(content[content.index(after: separator)...]))
    }

    private static func textVirtualAddress(_ loadCommands: String) -> UInt64? {
        let lines = loadCommands.components(separatedBy: .newlines)
        for index in lines.indices where lines[index].trimmingCharacters(in: .whitespaces) == "segname __TEXT" {
            for line in lines[index..<min(lines.count, index + 5)] {
                let parts = line.split(whereSeparator: \.isWhitespace)
                if parts.first == "vmaddr", let value = parts.last {
                    return UInt64(value.hasPrefix("0x") ? value.dropFirst(2) : value, radix: 16)
                }
            }
        }
        return nil
    }

    private static func sectionVirtualAddress(_ loadCommands: String, named sectName: String) -> UInt64? {
        let lines = loadCommands.components(separatedBy: .newlines)
        for index in lines.indices where lines[index].trimmingCharacters(in: .whitespaces) == "sectname \(sectName)" {
            for line in lines[index..<min(lines.count, index + 6)] {
                let parts = line.split(whereSeparator: \.isWhitespace)
                if parts.first == "addr", let value = parts.last {
                    return UInt64(value.hasPrefix("0x") ? value.dropFirst(2) : value, radix: 16)
                }
            }
        }
        return nil
    }

    private static func detectPlatform(_ loadCommands: String) -> String {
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
            return "Apple 平台（build version）"
        }
        return "未知"
    }

    private static func architectureList(_ url: URL) throws -> [String] {
        let result = try ProcessRunner.run("/usr/bin/lipo", ["-archs", url.path], timeout: 10)
        guard result.status == 0 else { throw analysisError("无法识别为受支持的 Mach-O：\(result.stderr.trimmingCharacters(in: .whitespacesAndNewlines))") }
        let values = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines).split(whereSeparator: \.isWhitespace).map(String.init)
        guard !values.isEmpty else { throw analysisError("Mach-O 未包含可识别架构") }
        return values
    }

    static func prioritizedArchitectures(_ architectures: [String]) -> [String] {
        guard architectures.contains("arm64") else { return architectures }
        return ["arm64"] + architectures.filter { $0 != "arm64" }
    }

    private static func dependenciesFor(_ url: URL, _ arch: String?) throws -> [String] {
        var args = ["-L"]
        if let arch { args += ["-arch", arch] }
        args.append(url.path)
        let result = try ProcessRunner.run("/usr/bin/otool", args, timeout: 30)
        guard result.status == 0 else { return [] }
        return result.stdout.components(separatedBy: .newlines).dropFirst().compactMap { line in
            let text = line.trimmingCharacters(in: .whitespaces)
            guard text.hasPrefix("/") else { return nil }
            return text.components(separatedBy: " (").first
        }
    }

    private static func dotNetFileFacts(for report: DotNetCILReport) -> FileFacts {
        var summary: [String: String] = [
            "pe.isDotNetManaged": "true",
            "dotnet.clrRuntimeVersion": report.clrRuntimeVersion,
            "dotnet.metadataVersion": report.metadataVersion,
            "dotnet.typeCount": String(report.typeDefinitions.count),
            "dotnet.backend": DotNetCILAnalyzer.parserProvenance
        ]
        if let asm = report.assembly {
            summary["dotnet.assemblyName"] = asm.name
            summary["dotnet.assemblyVersion"] = asm.version
        }
        if !report.missingDependencies.isEmpty {
            summary["dotnet.missingDependencies"] = report.missingDependencies.joined(separator: "; ")
        }
        let symbols = report.typeDefinitions.flatMap { td in
            td.methods.map { "\(td.fullName).\($0.name)" }
        }
        let warnings = report.warnings + report.supportBoundaries.map { "[SupportBoundary] \($0)" }
        return FileFacts(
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
            symbols: Array(symbols.prefix(500)),
            objectiveCClasses: [],
            objectiveCSelectors: [],
            infoPlistSummary: summary,
            warnings: warnings
        )
    }

    private static func analysisError(_ message: String) -> NSError {
        NSError(domain: "RevoReverse.Analysis", code: 2, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
