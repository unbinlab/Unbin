import Foundation

// MARK: - Android APK/DEX Pure-Swift Static Skeleton Exporter (Packet M8b-4)

struct AndroidEmbeddedELFReport: Codable, Equatable, Sendable {
    var entryPath: String
    var abi: String
    var elfReport: ELFReport?
    var parseError: String?
}

struct AndroidDEXExportReport: Codable, Equatable, Sendable {
    var targetName: String
    var format: String
    var outputDirectory: String
    var exportedJavaFiles: [String]
    var reportFiles: [String]
    var manifestSummary: AndroidManifestSummary?
    var signatureReport: APKSignatureReport?
    var embeddedELFs: [AndroidEmbeddedELFReport]
    var missingDependencies: [String]
    var targetExecuted: Bool
    var supportBoundaries: [String]
    var warnings: [String]
}

enum AndroidDEXCandidateExporter {
    static let maxNativeLibReadBytes = 32 * 1_024 * 1_024
    static let maxNativeLibsToInspect = 32
    static let maxDEXFilesToInspect = 16
    static let maxDEXStrings = 16_384
    static let maxDEXClasses = 512
    static let maxDEXMembers = 8_192

    private static let androidToolNames: Set<String> = ["jadx", "apktool", "aapt2", "d8", "dx"]

    /// Bounds-checked header validation for standalone `.dex` files.
    static func isValidDEXHeader(at url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
              !isDirectory.boolValue else { return false }
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 112), header.count >= 112 else { return false }
        guard header[0] == 0x64, header[1] == 0x65, header[2] == 0x78, header[3] == 0x0A, header[7] == 0x00 else {
            return false
        }
        let fileSize = readUInt32LE(header, at: 32)
        let headerSize = readUInt32LE(header, at: 36)
        let endianTag = readUInt32LE(header, at: 40)
        return headerSize == 0x70 && endianTag == 0x1234_5678 && fileSize >= 112
    }

    static func exportCandidate(from targetURL: URL, to outputDir: URL) throws -> AndroidDEXExportReport {
        let fm = FileManager.default
        try fm.createDirectory(at: outputDir, withIntermediateDirectories: true)

        let isDEX = targetURL.pathExtension.lowercased() == "dex" || isValidDEXHeader(at: targetURL)
        let apkReport = isDEX
            ? try AndroidAPKAnalyzer.inspectDEX(at: targetURL)
            : try AndroidAPKAnalyzer.inspectAPK(at: targetURL)

        var warnings = apkReport.warnings
        let dexPayloads = try loadDEXPayloads(from: targetURL, isDEX: isDEX, warnings: &warnings)
        let parsedModels = dexPayloads.compactMap { entryName, data -> ParsedDEXModel? in
            do {
                return try parseDEXModel(data, fileName: entryName)
            } catch {
                warnings.append("DEX skeleton parse failed for \(entryName): \(error.localizedDescription)")
                return nil
            }
        }

        let knownClasses = Set(parsedModels.flatMap { $0.classes.map(\.javaClassName) })
        var exportedJavaFiles: [String] = []
        var seenRelativePaths = Set<String>()
        let srcDir = outputDir.appendingPathComponent("src", isDirectory: true)
        try fm.createDirectory(at: srcDir, withIntermediateDirectories: true)

        for model in parsedModels {
            for cls in model.classes {
                let path = try writeJavaSkeleton(
                    cls: cls,
                    dexFileName: model.fileName,
                    dexVersion: model.version,
                    targetName: apkReport.targetName,
                    targetSHA256: apkReport.sha256,
                    knownClasses: knownClasses,
                    seenRelativePaths: &seenRelativePaths,
                    into: srcDir
                )
                exportedJavaFiles.append(path)
            }
        }

        var signatureReport: APKSignatureReport?
        var embeddedELFs: [AndroidEmbeddedELFReport] = []
        if !isDEX {
            do {
                signatureReport = try APKSignatureAnalyzer.inspect(at: targetURL)
            } catch {
                warnings.append("APK signature inspection failed: \(error.localizedDescription)")
            }
            embeddedELFs = inspectEmbeddedNativeLibraries(
                in: targetURL,
                entries: apkReport.nativeLibraries,
                warnings: &warnings
            )
        }

        let missingDeps = missingAndroidDependencies()
        let reportFiles = try writeStaticReports(
            to: outputDir,
            apkReport: apkReport,
            signatureReport: signatureReport,
            embeddedELFs: embeddedELFs,
            missingDependencies: missingDeps,
            exportedJavaCount: exportedJavaFiles.count,
            isDEX: isDEX
        )

        return AndroidDEXExportReport(
            targetName: apkReport.targetName,
            format: apkReport.format,
            outputDirectory: outputDir.path,
            exportedJavaFiles: exportedJavaFiles.sorted(),
            reportFiles: reportFiles.sorted(),
            manifestSummary: apkReport.manifest,
            signatureReport: signatureReport,
            embeddedELFs: embeddedELFs,
            missingDependencies: missingDeps,
            targetExecuted: false,
            supportBoundaries: apkReport.supportBoundaries,
            warnings: warnings
        )
    }

    static func stageDelivery(
        id: UnifiedTargetIdentification,
        targetURL: URL,
        contentRoot: URL,
        targetSHA256: String,
        targetBytes: Int64
    ) throws -> SourceDeliveryManifest {
        let host = HostPlatformInfo.current
        let exportReport = try exportCandidate(from: targetURL, to: contentRoot)
        let basePath = contentRoot.standardizedFileURL.path

        func relativePaths(from paths: [String]) -> [String] {
            paths.map { fullPath -> String in
                let std = URL(fileURLWithPath: fullPath).standardizedFileURL.path
                if std.hasPrefix(basePath + "/") {
                    return String(std.dropFirst(basePath.count + 1))
                }
                return URL(fileURLWithPath: fullPath).lastPathComponent
            }.sorted()
        }

        let sourceFiles = relativePaths(from: exportReport.exportedJavaFiles)
        let resourceFiles = relativePaths(from: exportReport.reportFiles)
        let status: SourceDeliveryStatus = sourceFiles.isEmpty ? .staticInvestigationOnly : .partialRecovery

        var architectures = ["dalvik_bytecode"]
        for embedded in exportReport.embeddedELFs {
            if !embedded.abi.isEmpty && !architectures.contains(embedded.abi) {
                architectures.append(embedded.abi)
            }
            if let arch = embedded.elfReport?.architecture, !arch.isEmpty, !architectures.contains(arch) {
                architectures.append(arch)
            }
        }

        let opaqueAssets = ([targetURL.lastPathComponent] + exportReport.embeddedELFs.map(\.entryPath))
            .reduce(into: [String]()) { acc, item in
                if !acc.contains(item) { acc.append(item) }
            }
        var unresolved = exportReport.missingDependencies
        unresolved.append("dalvik_method_bodies_require_jadx_or_apktool")
        for embedded in exportReport.embeddedELFs {
            unresolved.append("embedded_elf:\(embedded.entryPath)")
        }

        var skipReasons: [String: Int] = ["dalvik_bodies_require_jadx": max(sourceFiles.count, 1)]
        if !exportReport.embeddedELFs.isEmpty {
            skipReasons["embedded_native_elf_not_decompiled"] = exportReport.embeddedELFs.count
        }

        var notes = [
            "Exported \(sourceFiles.count) pure-Swift DEX Java skeleton file(s) (Partial Recovery; method bodies not decompiled).",
            "Target was never executed (targetExecuted=false); original APK/DEX/SO binaries are excluded."
        ]
        if let sig = exportReport.signatureReport {
            let schemes = sig.detectedSchemes.isEmpty ? "unsigned" : sig.detectedSchemes.joined(separator: ", ")
            notes.append("APKSignatureAnalyzer schemes: \(schemes).")
        }
        if !exportReport.embeddedELFs.isEmpty {
            notes.append("ELFAnalyzer inspected \(exportReport.embeddedELFs.count) embedded native .so library/libraries.")
        }

        let backendID = id.format == .androidDEX
            ? "unbin.builtin.android-dex-static/1.0"
            : "unbin.builtin.android-apk-static/1.0"

        return SourceDeliveryManifest(
            schemaVersion: MultiLanguageSourceZipPackager.schemaVersion,
            generatedAtISO8601: ISO8601DateFormatter().string(from: Date()),
            targetName: targetURL.lastPathComponent,
            targetFormat: id.format.rawValue,
            targetArchitectures: architectures,
            primaryLanguage: "Java",
            deliveryStatus: status,
            scope: SourceDeliveryScope(
                sourceFileCount: sourceFiles.count,
                resourceFileCount: resourceFiles.count,
                opaqueAssetCount: opaqueAssets.count,
                sourceFiles: sourceFiles,
                resourceFiles: resourceFiles,
                opaqueAssets: opaqueAssets
            ),
            buildEnvironment: SourceDeliveryBuildEnvironment(
                hostOS: host.os,
                hostArch: host.architecture.rawValue,
                detectedToolchains: [],
                missingDependencies: exportReport.missingDependencies,
                buildCheckVerdict: "not_run_missing_android_toolchain"
            ),
            recoveryBreakdown: SourceDeliveryRecoveryBreakdown(
                recoveredItemCount: sourceFiles.count + exportReport.embeddedELFs.count,
                skippedItemCount: opaqueAssets.count,
                skipReasons: skipReasons,
                isEncryptedTarget: false,
                notes: notes
            ),
            evidenceSummary: SourceDeliveryEvidenceSummary(
                targetSHA256: targetSHA256,
                targetBytes: targetBytes,
                backendID: backendID,
                observedFactsCount: sourceFiles.count + exportReport.embeddedELFs.count + (exportReport.signatureReport == nil ? 0 : 1),
                derivedArtifactsCount: sourceFiles.count + resourceFiles.count,
                verifiedClaimsCount: 0,
                unresolvedItemsCount: unresolved.count
            ),
            unresolvedDependencies: unresolved,
            boundedBehavioralVerification: .unsupportedForTarget,
            boundedBehavioralNote: "Android APK/DEX behavioral execution is unsupported on macOS host (targetExecuted=false).",
            originalBinaryIncluded: false,
            files: []
        )
    }

    static func missingAndroidDependencies() -> [String] {
        let inventory = JVMAndroidToolingAdapter.probeInventory(allowExternalTools: false)
            .filter { androidToolNames.contains($0.toolName) }
        return JVMAndroidToolingAdapter.missingDependencies(from: inventory)
    }

    // MARK: - Internal DEX & Native Inspection Models

    private struct ParsedDEXField {
        var name: String
        var descriptor: String
        var accessFlags: [String]
    }

    private struct ParsedDEXMethod {
        var name: String
        var descriptor: String
        var accessFlags: [String]
        var hasProtoDescriptor: Bool
    }

    private struct ParsedDEXClass {
        var descriptor: String
        var javaClassName: String
        var superDescriptor: String?
        var interfaceDescriptors: [String]
        var accessFlags: [String]
        var fields: [ParsedDEXField]
        var methods: [ParsedDEXMethod]
    }

    private struct ParsedDEXModel {
        var fileName: String
        var version: String
        var classes: [ParsedDEXClass]
    }

    private static func loadDEXPayloads(
        from targetURL: URL,
        isDEX: Bool,
        warnings: inout [String]
    ) throws -> [(String, Data)] {
        if isDEX {
            let data = try Data(contentsOf: targetURL, options: [.mappedIfSafe])
            return [(targetURL.lastPathComponent, data)]
        }
        let listing = try ProcessRunner.run(
            "/usr/bin/unzip",
            ["-Z1", targetURL.path],
            timeout: 30,
            outputLimitPerStream: AndroidAPKAnalyzer.maxArchiveListingBytes
        )
        guard listing.status == 0 else { return [] }
        let dexEntries = listing.stdout
            .split(whereSeparator: \.isNewline)
            .map(String.init)
            .filter { $0.hasSuffix(".dex") && !$0.contains("/") && !$0.contains("..") }
            .sorted()
            .prefix(maxDEXFilesToInspect)
        var payloads: [(String, Data)] = []
        for entry in dexEntries {
            let res = try ProcessRunner.run(
                "/usr/bin/unzip",
                ["-p", targetURL.path, entry],
                timeout: 30,
                outputLimitPerStream: AndroidAPKAnalyzer.maxDEXReadBytes
            )
            if res.status == 0, !res.stdoutData.isEmpty {
                payloads.append((entry, res.stdoutData))
            } else {
                warnings.append("Failed to extract DEX entry \(entry).")
            }
        }
        return payloads
    }

    private static func parseDEXModel(_ data: Data, fileName: String) throws -> ParsedDEXModel {
        guard data.count >= 112 else {
            throw AndroidAPKError.invalidDEX("DEX smaller than 112 bytes")
        }
        guard data[0] == 0x64, data[1] == 0x65, data[2] == 0x78, data[3] == 0x0A, data[7] == 0x00 else {
            throw AndroidAPKError.invalidDEX("Invalid DEX magic")
        }
        let version = String(bytes: data[4..<7], encoding: .ascii) ?? "unknown"
        let fileSize = Int(readUInt32LE(data, at: 32))
        let headerSize = Int(readUInt32LE(data, at: 36))
        let endianTag = readUInt32LE(data, at: 40)
        guard headerSize == 0x70, endianTag == 0x1234_5678, fileSize <= data.count else {
            throw AndroidAPKError.invalidDEX("Invalid DEX header or bounds")
        }

        let stringIdsSize = Int(readUInt32LE(data, at: 56))
        let stringIdsOff = Int(readUInt32LE(data, at: 60))
        let typeIdsSize = Int(readUInt32LE(data, at: 64))
        let typeIdsOff = Int(readUInt32LE(data, at: 68))
        let protoIdsSize = Int(readUInt32LE(data, at: 72))
        let protoIdsOff = Int(readUInt32LE(data, at: 76))
        let fieldIdsSize = Int(readUInt32LE(data, at: 80))
        let fieldIdsOff = Int(readUInt32LE(data, at: 84))
        let methodIdsSize = Int(readUInt32LE(data, at: 88))
        let methodIdsOff = Int(readUInt32LE(data, at: 92))
        let classDefsSize = Int(readUInt32LE(data, at: 96))
        let classDefsOff = Int(readUInt32LE(data, at: 100))

        let strings = readDEXStrings(data, count: min(stringIdsSize, maxDEXStrings), offset: stringIdsOff)
        let types = readDEXTypes(data, count: min(typeIdsSize, maxDEXStrings), offset: typeIdsOff, strings: strings)
        let protos = readDEXProtos(data, count: min(protoIdsSize, maxDEXMembers), offset: protoIdsOff, types: types)

        var fieldsByClass: [Int: [ParsedDEXField]] = [:]
        for i in 0..<min(fieldIdsSize, maxDEXMembers) {
            let off = fieldIdsOff + i * 8
            guard off >= 0, off + 8 <= data.count else { break }
            let classIdx = Int(readUInt16LE(data, at: off))
            let typeIdx = Int(readUInt16LE(data, at: off + 2))
            let nameIdx = Int(readUInt32LE(data, at: off + 4))
            guard nameIdx >= 0, nameIdx < strings.count else { continue }
            let typeDesc = (typeIdx >= 0 && typeIdx < types.count) ? types[typeIdx] : "Ljava/lang/Object;"
            fieldsByClass[classIdx, default: []].append(
                ParsedDEXField(name: strings[nameIdx], descriptor: typeDesc, accessFlags: ["public"])
            )
        }

        var methodsByClass: [Int: [ParsedDEXMethod]] = [:]
        for i in 0..<min(methodIdsSize, maxDEXMembers) {
            let off = methodIdsOff + i * 8
            guard off >= 0, off + 8 <= data.count else { break }
            let classIdx = Int(readUInt16LE(data, at: off))
            let protoIdx = Int(readUInt16LE(data, at: off + 2))
            let nameIdx = Int(readUInt32LE(data, at: off + 4))
            guard nameIdx >= 0, nameIdx < strings.count else { continue }
            let hasProto = protoIdx >= 0 && protoIdx < protos.count
            let descriptor = hasProto ? protos[protoIdx] : "()V"
            methodsByClass[classIdx, default: []].append(
                ParsedDEXMethod(
                    name: strings[nameIdx],
                    descriptor: descriptor,
                    accessFlags: ["public"],
                    hasProtoDescriptor: hasProto
                )
            )
        }

        var classes: [ParsedDEXClass] = []
        for i in 0..<min(classDefsSize, maxDEXClasses) {
            let off = classDefsOff + i * 32
            guard off >= 0, off + 32 <= data.count else { break }
            let classIdx = Int(readUInt32LE(data, at: off))
            guard classIdx >= 0, classIdx < types.count else { continue }
            let desc = types[classIdx]
            guard desc.hasPrefix("L"), desc.hasSuffix(";") else { continue }
            let accessRaw = readUInt32LE(data, at: off + 4)
            let superIdx = readUInt32LE(data, at: off + 8)
            let interfacesOff = Int(readUInt32LE(data, at: off + 12))
            let superDesc = (superIdx != 0xFFFF_FFFF && Int(superIdx) < types.count) ? types[Int(superIdx)] : nil
            let ifaces = readDEXTypeList(data, offset: interfacesOff, types: types)
            classes.append(ParsedDEXClass(
                descriptor: desc,
                javaClassName: descriptorToJavaClassName(desc),
                superDescriptor: superDesc,
                interfaceDescriptors: ifaces,
                accessFlags: decodeDEXAccessFlags(accessRaw, isClass: true),
                fields: fieldsByClass[classIdx] ?? [],
                methods: methodsByClass[classIdx] ?? []
            ))
        }

        return ParsedDEXModel(fileName: fileName, version: version, classes: classes)
    }

    private static func readDEXStrings(_ data: Data, count: Int, offset: Int) -> [String] {
        var out: [String] = []
        out.reserveCapacity(count)
        for i in 0..<count {
            let entryOff = offset + i * 4
            guard entryOff >= 0, entryOff + 4 <= data.count else { break }
            let strDataOff = Int(readUInt32LE(data, at: entryOff))
            out.append(readMUTF8String(data, at: strDataOff) ?? "")
        }
        return out
    }

    private static func readDEXTypes(_ data: Data, count: Int, offset: Int, strings: [String]) -> [String] {
        var out: [String] = []
        out.reserveCapacity(count)
        for i in 0..<count {
            let entryOff = offset + i * 4
            guard entryOff >= 0, entryOff + 4 <= data.count else { break }
            let strIdx = Int(readUInt32LE(data, at: entryOff))
            out.append((strIdx >= 0 && strIdx < strings.count) ? strings[strIdx] : "")
        }
        return out
    }

    private static func readDEXProtos(_ data: Data, count: Int, offset: Int, types: [String]) -> [String] {
        var out: [String] = []
        out.reserveCapacity(count)
        for i in 0..<count {
            let entryOff = offset + i * 12
            guard entryOff >= 0, entryOff + 12 <= data.count else { break }
            let retIdx = Int(readUInt32LE(data, at: entryOff + 4))
            let paramsOff = Int(readUInt32LE(data, at: entryOff + 8))
            let retDesc = (retIdx >= 0 && retIdx < types.count && !types[retIdx].isEmpty) ? types[retIdx] : "V"
            let paramDescs = readDEXTypeList(data, offset: paramsOff, types: types)
            out.append("(\(paramDescs.joined()))\(retDesc)")
        }
        return out
    }

    private static func readDEXTypeList(_ data: Data, offset: Int, types: [String]) -> [String] {
        guard offset > 0, offset + 4 <= data.count else { return [] }
        let count = min(Int(readUInt32LE(data, at: offset)), 64)
        var out: [String] = []
        for i in 0..<count {
            let itemOff = offset + 4 + i * 2
            guard itemOff + 2 <= data.count else { break }
            let idx = Int(readUInt16LE(data, at: itemOff))
            if idx >= 0, idx < types.count, !types[idx].isEmpty {
                out.append(types[idx])
            }
        }
        return out
    }

    private static func writeJavaSkeleton(
        cls: ParsedDEXClass,
        dexFileName: String,
        dexVersion: String,
        targetName: String,
        targetSHA256: String,
        knownClasses: Set<String>,
        seenRelativePaths: inout Set<String>,
        into srcDir: URL
    ) throws -> String {
        let parts = cls.javaClassName.split(separator: ".").map(String.init)
        let baseName = JavaDescriptorAndStubRenderer.sanitizeIdentifier(parts.last ?? "RecoveredDexClass", fallback: "RecoveredDexClass")
        let pkgParts = parts.dropLast().map { JavaDescriptorAndStubRenderer.sanitizeIdentifier($0, fallback: "pkg") }
        let pkgDir = pkgParts.reduce(srcDir) { $0.appendingPathComponent($1, isDirectory: true) }
        try FileManager.default.createDirectory(at: pkgDir, withIntermediateDirectories: true)
        let pkgRelPrefix = pkgParts.isEmpty ? "" : pkgParts.joined(separator: "/") + "/"
        var simpleName = baseName
        var suffix = 2
        while !seenRelativePaths.insert("\(pkgRelPrefix)\(simpleName).java".lowercased()).inserted {
            simpleName = "\(baseName)_\(suffix)"
            suffix += 1
        }
        let fileURL = pkgDir.appendingPathComponent("\(simpleName).java")

        var lines: [String] = [
            "// Partial Recovery — Pure-Swift DEX metadata skeleton (no target execution)",
            "// Target: \(targetName) (SHA-256: \(targetSHA256.prefix(16))) | DEX: \(dexFileName) (v\(dexVersion))",
            "// Dalvik bytecode method bodies require external decompiler (jadx/apktool; missing on host)."
        ]
        if !pkgParts.isEmpty {
            lines.append("package \(pkgParts.joined(separator: "."));")
            lines.append("")
        }

        let isInterface = cls.accessFlags.contains("interface")
        let isEnum = cls.accessFlags.contains("enum")
        let kind = isInterface ? "interface" : (isEnum ? "enum" : "class")
        var mods = cls.accessFlags.filter { $0 == "public" || (!isInterface && !isEnum && ($0 == "abstract" || $0 == "final")) }
        if mods.isEmpty && !isInterface { mods = ["public"] }
        var header = "\(mods.joined(separator: " ")) \(kind) \(simpleName)"
        if !isInterface, !isEnum, let superDesc = cls.superDescriptor {
            let superJava = descriptorToJavaClassName(superDesc)
            if superJava != "java.lang.Object" {
                if knownClasses.contains(superJava) || superJava.hasPrefix("java.") {
                    header += " extends \(superJava)"
                } else {
                    lines.append("// Unresolved superclass: \(superJava)")
                }
            }
        }
        lines.append("\(header) {")
        if isEnum { lines.append("    ;") }

        var seenFields = Set<String>()
        for field in cls.fields {
            let name = JavaDescriptorAndStubRenderer.sanitizeIdentifier(field.name, fallback: "field")
            guard seenFields.insert(name).inserted else { continue }
            let typeName = JavaDescriptorAndStubRenderer.parseFieldDescriptor(field.descriptor, knownClasses: knownClasses)
            let val = JavaDescriptorAndStubRenderer.defaultValueLiteral(forFieldDescriptor: field.descriptor)
            lines.append("    public \(typeName) \(name) = \(val);")
        }

        var seenMethods = Set<String>()
        for method in cls.methods {
            if method.name == "<clinit>" { continue }
            let sig = JavaDescriptorAndStubRenderer.parseMethodDescriptor(method.descriptor, knownClasses: knownClasses)
            let sigKey = "\(method.name)(\(sig.parameterTypes.joined(separator: ",")))"
            guard seenMethods.insert(sigKey).inserted else { continue }
            let params = sig.parameterTypes.enumerated().map { " \($1) arg\($0)" }.joined(separator: ",").trimmingCharacters(in: .whitespaces)
            let note = method.hasProtoDescriptor ? "" : " /* proto_id omitted in DEX; defaulted to ()V */"
            if method.name == "<init>" {
                if !isInterface {
                    lines.append("    public \(simpleName)(\(params)) {\(note) }")
                }
                continue
            }
            let mName = JavaDescriptorAndStubRenderer.sanitizeIdentifier(method.name, fallback: "method")
            if isInterface {
                lines.append("    public \(sig.returnType) \(mName)(\(params));\(note)")
            } else if let ret = JavaDescriptorAndStubRenderer.defaultReturnStatement(forReturnDescriptor: sig.returnDescriptor) {
                lines.append("    public \(sig.returnType) \(mName)(\(params)) {\(note) \(ret) }")
            } else {
                lines.append("    public \(sig.returnType) \(mName)(\(params)) {\(note) }")
            }
        }
        lines.append("}")
        lines.append("")
        try lines.joined(separator: "\n").write(to: fileURL, atomically: true, encoding: .utf8)
        return fileURL.path
    }

    private static func inspectEmbeddedNativeLibraries(
        in apkURL: URL,
        entries: [String],
        warnings: inout [String]
    ) -> [AndroidEmbeddedELFReport] {
        var reports: [AndroidEmbeddedELFReport] = []
        for entry in entries.prefix(maxNativeLibsToInspect) {
            let parts = entry.split(separator: "/")
            let abi = parts.count >= 3 ? String(parts[1]) : "unknown"
            do {
                let res = try ProcessRunner.run(
                    "/usr/bin/unzip",
                    ["-p", apkURL.path, entry],
                    timeout: 20,
                    outputLimitPerStream: maxNativeLibReadBytes
                )
                guard res.status == 0, !res.stdoutData.isEmpty else {
                    let msg = "Failed to extract native library \(entry)."
                    warnings.append(msg)
                    reports.append(AndroidEmbeddedELFReport(entryPath: entry, abi: abi, elfReport: nil, parseError: msg))
                    continue
                }
                let elf = try ELFAnalyzer.parseELF(res.stdoutData, targetName: entry)
                reports.append(AndroidEmbeddedELFReport(entryPath: entry, abi: abi, elfReport: elf, parseError: nil))
            } catch {
                let msg = error.localizedDescription
                warnings.append("ELF analysis failed for \(entry): \(msg)")
                reports.append(AndroidEmbeddedELFReport(entryPath: entry, abi: abi, elfReport: nil, parseError: msg))
            }
        }
        return reports
    }

    private static func writeStaticReports(
        to outputDir: URL,
        apkReport: AndroidAPKReport,
        signatureReport: APKSignatureReport?,
        embeddedELFs: [AndroidEmbeddedELFReport],
        missingDependencies: [String],
        exportedJavaCount: Int,
        isDEX: Bool
    ) throws -> [String] {
        let fm = FileManager.default
        let reportsDir = outputDir.appendingPathComponent("reports", isDirectory: true)
        try fm.createDirectory(at: reportsDir, withIntermediateDirectories: true)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        var written: [String] = []

        if !isDEX {
            let manifestURL = reportsDir.appendingPathComponent("android-manifest-summary.json")
            let manifestPayload = apkReport.manifest ?? AndroidManifestSummary(
                packageName: nil, versionName: nil, permissions: [], activities: [],
                services: [], receivers: [], providers: [], rawStringsSample: []
            )
            try encoder.encode(manifestPayload).write(to: manifestURL, options: .atomic)
            written.append(manifestURL.path)

            if let signatureReport {
                let sigURL = reportsDir.appendingPathComponent("apk-signature-report.json")
                try encoder.encode(signatureReport).write(to: sigURL, options: .atomic)
                written.append(sigURL.path)
            }

            let elfURL = reportsDir.appendingPathComponent("native-libraries-elf.json")
            try encoder.encode(embeddedELFs).write(to: elfURL, options: .atomic)
            written.append(elfURL.path)
        } else {
            let dexURL = reportsDir.appendingPathComponent("dex-inspection-summary.json")
            try encoder.encode(apkReport).write(to: dexURL, options: .atomic)
            written.append(dexURL.path)
        }

        let readmeURL = outputDir.appendingPathComponent("README.md")
        let sigSchemes = signatureReport?.detectedSchemes.joined(separator: ", ") ?? (isDEX ? "n/a (raw DEX)" : "unavailable")
        let elfSummaryLines = embeddedELFs.map { item -> String in
            if let elf = item.elfReport {
                return "- `\(item.entryPath)` (ABI `\(item.abi)`): `\(elf.format)` `\(elf.architecture)` (\(elf.elfType))"
            }
            return "- `\(item.entryPath)` (ABI `\(item.abi)`): error — \(item.parseError ?? "unknown")"
        }
        let readme = """
        # Unbin Android Static Skeleton Export

        - Target: `\(apkReport.targetName)` (`\(apkReport.format)`)
        - SHA-256: `\(apkReport.sha256)`
        - Exported Java Skeletons: \(exportedJavaCount) (`Partial Recovery`)
        - Package: `\(apkReport.manifest?.packageName ?? "unknown")`
        - APK Signature Schemes: \(sigSchemes.isEmpty ? "unsigned" : sigSchemes)
        - Target Executed: `false`
        - Original Binary Included: `false`

        ## Embedded Native Libraries (`ELFAnalyzer`)
        \(elfSummaryLines.isEmpty ? "- None" : elfSummaryLines.joined(separator: "\n"))

        ## Missing External Dependencies
        \(missingDependencies.isEmpty ? "- None" : missingDependencies.map { "- `\($0)`" }.joined(separator: "\n"))
        """
        try readme.write(to: readmeURL, atomically: true, encoding: .utf8)
        written.append(readmeURL.path)
        return written
    }

    // MARK: - Low-Level Helpers

    private static func descriptorToJavaClassName(_ descriptor: String) -> String {
        var stripped = descriptor
        if stripped.hasPrefix("L") { stripped.removeFirst() }
        if stripped.hasSuffix(";") { stripped.removeLast() }
        return stripped.replacingOccurrences(of: "/", with: ".").replacingOccurrences(of: "$", with: ".")
    }

    private static func decodeDEXAccessFlags(_ flags: UInt32, isClass: Bool) -> [String] {
        var out: [String] = []
        if (flags & 0x0001) != 0 { out.append("public") }
        if (flags & 0x0010) != 0 { out.append("final") }
        if isClass && (flags & 0x0200) != 0 { out.append("interface") }
        if (flags & 0x0400) != 0 { out.append("abstract") }
        if (flags & 0x4000) != 0 { out.append("enum") }
        return out
    }

    private static func readMUTF8String(_ data: Data, at offset: Int) -> String? {
        guard offset >= 0, offset < data.count else { return nil }
        var p = offset
        for _ in 0..<5 {
            guard p < data.count else { return nil }
            let byte = data[p]
            p += 1
            if (byte & 0x80) == 0 { break }
        }
        var end = p
        let maxEnd = min(data.count, p + 4096)
        while end < maxEnd && data[end] != 0 {
            end += 1
        }
        return String(bytes: data[p..<end], encoding: .utf8)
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
}
