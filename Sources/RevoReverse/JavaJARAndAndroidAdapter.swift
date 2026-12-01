import Foundation
import CryptoKit

// MARK: - Java JAR / .class Pure-Swift Static Analysis & License-Gated JVM/Android Tooling Adapter (Task 221)

struct JavaClassFieldSummary: Codable, Equatable, Sendable {
    var name: String
    var descriptor: String
    var accessFlags: [String]
}

struct JavaClassMethodSummary: Codable, Equatable, Sendable {
    var name: String
    var descriptor: String
    var accessFlags: [String]
}

struct JavaClassSummary: Codable, Equatable, Sendable {
    var fileName: String
    var className: String
    var superClassName: String?
    var interfaces: [String]
    var majorVersion: Int
    var minorVersion: Int
    var javaRelease: String
    var accessFlags: [String]
    var fields: [JavaClassFieldSummary]
    var methods: [JavaClassMethodSummary]
    var sampleStrings: [String]
}

struct JavaJARManifestSummary: Codable, Equatable, Sendable {
    var mainClass: String?
    var implementationTitle: String?
    var implementationVersion: String?
    var automaticModuleName: String?
    var multiRelease: Bool
    var attributes: [String: String]
}

struct MatureToolStatus: Codable, Equatable, Sendable {
    var toolName: String
    var purpose: String
    var license: String
    var installedPath: String?
    var status: String // "available_authorized", "available_unauthorized", "missing"
    var readOnlyOnly: Bool
}

struct JavaJARReport: Codable, Equatable, Sendable {
    var targetName: String
    var format: String
    var sha256: String
    var bytes: Int64
    var manifest: JavaJARManifestSummary?
    var classes: [JavaClassSummary]
    var packages: [String]
    var serviceProviders: [String]
    var signingFiles: [String]
    var resources: [String]
    var totalEntryCount: Int
    var toolInventory: [MatureToolStatus]
    var missingDependencies: [String]
    var supportBoundaries: [String]
    var warnings: [String]
    var sourceBackendID: String
}

enum JavaJARError: LocalizedError {
    case unreadableFile(String)
    case unsafeArchivePath(String)
    case invalidArchive(String)
    case invalidClassFile(String)
    case externalToolUnauthorized(String)
    case externalToolMissing(String)

    var errorDescription: String? {
        switch self {
        case .unreadableFile(let msg): return "无法读取 Java 目标：\(msg)"
        case .unsafeArchivePath(let msg): return "JAR 包含不安全的归档路径：\(msg)"
        case .invalidArchive(let msg): return "无效的 JAR 归档：\(msg)"
        case .invalidClassFile(let msg): return "无效的 Java .class 字节码：\(msg)"
        case .externalToolUnauthorized(let msg): return "外部成熟工具未获授权或未接受许可：\(msg)"
        case .externalToolMissing(let msg): return "缺少外部成熟工具：\(msg)"
        }
    }
}

// MARK: - License- & Authorization-Gated Mature External Tooling Adapter

struct JVMAndroidToolingAdapter {
    struct ToolSpec {
        var name: String
        var purpose: String
        var license: String
        var candidatePaths: [String]
    }

    static let specs: [ToolSpec] = [
        ToolSpec(name: "javap", purpose: "Read-only JVM bytecode disassembly", license: "GPL-2.0-with-classpath-exception (JDK)", candidatePaths: ["/usr/bin/javap", "/opt/homebrew/bin/javap", "/usr/local/bin/javap"]),
        ToolSpec(name: "javac", purpose: "Isolated candidate Java stub compilation check", license: "GPL-2.0-with-classpath-exception (JDK)", candidatePaths: ["/usr/bin/javac", "/opt/homebrew/bin/javac", "/usr/local/bin/javac"]),
        ToolSpec(name: "jadx", purpose: "Android DEX/APK to Java decompilation", license: "Apache-2.0", candidatePaths: ["/opt/homebrew/bin/jadx", "/usr/local/bin/jadx", "/usr/bin/jadx"]),
        ToolSpec(name: "apktool", purpose: "Full AndroidManifest.xml & Smali decoding", license: "Apache-2.0", candidatePaths: ["/opt/homebrew/bin/apktool", "/usr/local/bin/apktool", "/usr/bin/apktool"]),
        ToolSpec(name: "aapt2", purpose: "Android resources.arsc table decoding", license: "Apache-2.0", candidatePaths: ["/opt/homebrew/bin/aapt2", "/usr/local/bin/aapt2", "/usr/bin/aapt2"]),
        ToolSpec(name: "d8", purpose: "DEX bytecode compilation", license: "Apache-2.0", candidatePaths: ["/opt/homebrew/bin/d8", "/usr/local/bin/d8", "/usr/bin/d8"]),
        ToolSpec(name: "dx", purpose: "Legacy DEX bytecode conversion", license: "Apache-2.0", candidatePaths: ["/opt/homebrew/bin/dx", "/usr/local/bin/dx", "/usr/bin/dx"])
    ]

    static func probeInventory(allowExternalTools: Bool = false, acceptedLicenses: Set<String> = []) -> [MatureToolStatus] {
        probeInventory(specs: specs, allowExternalTools: allowExternalTools, acceptedLicenses: acceptedLicenses)
    }

    static func probeInventory(
        specs customSpecs: [ToolSpec],
        allowExternalTools: Bool = false,
        acceptedLicenses: Set<String> = []
    ) -> [MatureToolStatus] {
        customSpecs.map { spec in
            let found = spec.candidatePaths.first { isValidToolCandidate(spec, atPath: $0) }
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

    static func isValidToolCandidate(_ spec: ToolSpec, atPath path: String) -> Bool {
        guard FileManager.default.isExecutableFile(atPath: path) else { return false }
        if spec.name == "dx" {
            return isGenuineAndroidDX(atPath: path)
        }
        return true
    }

    /// Rejects non-Android `dx` binaries such as Homebrew's Deno CLI (`/opt/homebrew/bin/dx -> ../Cellar/deno/.../dx`).
    static func isGenuineAndroidDX(atPath path: String) -> Bool {
        guard FileManager.default.isExecutableFile(atPath: path) else { return false }
        let resolved = URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path.lowercased()
        if isDenoBinaryPath(resolved) {
            return false
        }
        if let rawDest = try? FileManager.default.destinationOfSymbolicLink(atPath: path).lowercased(),
           isDenoBinaryPath(rawDest) {
            return false
        }
        if let handle = try? FileHandle(forReadingFrom: URL(fileURLWithPath: resolved)),
           let prefix = try? handle.read(upToCount: 512),
           let text = String(data: prefix, encoding: .utf8)?.lowercased(),
           text.hasPrefix("#!") && text.contains("deno") {
            try? handle.close()
            return false
        }
        return true
    }

    private static func isDenoBinaryPath(_ path: String) -> Bool {
        let components = path.split(separator: "/").map { String($0).lowercased() }
        return components.last == "deno" || components.contains("deno")
    }

    static func missingDependencies(from inventory: [MatureToolStatus]) -> [String] {
        inventory.filter { $0.status == "missing" }.map {
            "\($0.toolName) not installed (\($0.purpose) unavailable; license: \($0.license))"
        }
    }

    /// Read-only `javap -p -c` disassembly, strictly gated by `allowExternalTools` and license acceptance.
    /// Never executes target Java bytecode.
    static func disassembleClassWithJavap(
        jarOrClassURL: URL,
        className: String,
        allowExternalTools: Bool,
        acceptedLicenses: Set<String> = ["GPL-2.0-with-classpath-exception (JDK)"]
    ) throws -> String {
        let license = "GPL-2.0-with-classpath-exception (JDK)"
        guard allowExternalTools, acceptedLicenses.contains(license) else {
            throw JavaJARError.externalToolUnauthorized("javap requires explicit allowExternalTools=true and license acceptance (\(license))")
        }
        guard let javapPath = specs.first(where: { $0.name == "javap" })?.candidatePaths.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            throw JavaJARError.externalToolMissing("javap not found on host")
        }
        let args: [String]
        if jarOrClassURL.pathExtension.lowercased() == "jar" {
            args = ["-p", "-c", "-cp", jarOrClassURL.path, className]
        } else {
            args = ["-p", "-c", jarOrClassURL.path]
        }
        let res = try ProcessRunner.run(javapPath, args, timeout: 20, outputLimitPerStream: 2 * 1_024 * 1_024)
        guard res.status == 0 else {
            throw JavaJARError.invalidClassFile("javap failed: \(res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        return res.stdout
    }
}

// MARK: - Pure-Swift Read-Only Java JAR & .class Analyzer

struct JavaJARAnalyzer {
    static let backendID = "unbin.builtin.java-jar-static/1.0"
    static let maxArchiveListingBytes = 16 * 1_024 * 1_024
    static let maxClassReadBytes = 8 * 1_024 * 1_024

    static func isValidJavaClassHeader(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 8), header.count >= 8 else { return false }
        // 0xCAFEBABE big-endian, and majorVersion (bytes 6..7) >= 45 (JDK 1.1+) to distinguish from Mach-O Fat (nfat <= 32).
        guard header[0] == 0xCA, header[1] == 0xFE, header[2] == 0xBA, header[3] == 0xBE else { return false }
        let major = (UInt16(header[6]) << 8) | UInt16(header[7])
        return major >= 45
    }

    static func inspectJAR(at url: URL, allowExternalTools: Bool = false) throws -> JavaJARReport {
        guard FileManager.default.fileExists(atPath: url.path),
              FileManager.default.isReadableFile(atPath: url.path) else {
            throw JavaJARError.unreadableFile(url.lastPathComponent)
        }
        let fileData = try Data(contentsOf: url, options: [.mappedIfSafe])
        let sha256 = SHA256.hash(data: fileData).map { String(format: "%02x", $0) }.joined()
        let bytes = Int64(fileData.count)

        let listing: ProcessResult
        do {
            listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", url.path], timeout: 45,
                                            outputLimitPerStream: maxArchiveListingBytes)
        } catch ProcessRunnerError.outputLimitExceeded {
            throw JavaJARError.invalidArchive("JAR 归档目录列表超过安全大小上限")
        }
        guard listing.status == 0 else {
            throw JavaJARError.invalidArchive(listing.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }

        let entries = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
        for entry in entries {
            if isUnsafeArchivePath(entry) {
                throw JavaJARError.unsafeArchivePath(entry)
            }
        }

        var warnings: [String] = []
        var manifestSummary: JavaJARManifestSummary? = nil
        if entries.contains("META-INF/MANIFEST.MF") {
            let mRes = try ProcessRunner.run("/usr/bin/unzip", ["-p", url.path, "META-INF/MANIFEST.MF"],
                                             timeout: 15, outputLimitPerStream: 1 * 1_024 * 1_024)
            if mRes.status == 0 {
                manifestSummary = parseManifest(mRes.stdout)
            } else {
                warnings.append("META-INF/MANIFEST.MF 提取失败")
            }
        }

        let classEntries = entries.filter { $0.hasSuffix(".class") && !$0.hasSuffix("module-info.class") }.sorted()
        var classes: [JavaClassSummary] = []
        for classEntry in classEntries.prefix(256) {
            do {
                let cRes = try ProcessRunner.run("/usr/bin/unzip", ["-p", url.path, classEntry],
                                                 timeout: 15, outputLimitPerStream: maxClassReadBytes)
                if cRes.status == 0, !cRes.stdoutData.isEmpty {
                    let parsed = try parseClassFile(cRes.stdoutData, fileName: classEntry)
                    classes.append(parsed)
                } else {
                    warnings.append("类文件 \(classEntry) 提取失败")
                }
            } catch {
                warnings.append("类文件 \(classEntry) 解析失败：\(error.localizedDescription)")
            }
        }
        if classEntries.count > 256 {
            warnings.append("JAR 包含 \(classEntries.count) 个类文件，已按安全上限解析前 256 个。")
        }

        let packages = Array(Set(classes.compactMap { cls -> String? in
            guard let dot = cls.className.lastIndex(of: ".") else { return nil }
            return String(cls.className[..<dot])
        })).sorted()

        let serviceProviders = entries.filter { $0.hasPrefix("META-INF/services/") && !$0.hasSuffix("/") }.sorted()
        let signingFiles = entries.filter {
            $0.hasPrefix("META-INF/") && ($0.hasSuffix(".RSA") || $0.hasSuffix(".DSA") || $0.hasSuffix(".EC") || $0.hasSuffix(".SF"))
        }.sorted()
        let resources = Array(entries.filter { !$0.hasSuffix("/") && !$0.hasSuffix(".class") }.prefix(500))

        let inventory = JVMAndroidToolingAdapter.probeInventory(allowExternalTools: allowExternalTools)
        return JavaJARReport(
            targetName: url.lastPathComponent,
            format: "Java Archive (JAR)",
            sha256: sha256,
            bytes: bytes,
            manifest: manifestSummary,
            classes: classes,
            packages: packages,
            serviceProviders: serviceProviders,
            signingFiles: signingFiles,
            resources: resources,
            totalEntryCount: entries.count,
            toolInventory: inventory,
            missingDependencies: JVMAndroidToolingAdapter.missingDependencies(from: inventory),
            supportBoundaries: defaultSupportBoundaries(),
            warnings: warnings,
            sourceBackendID: backendID
        )
    }

    static func inspectClassFile(at url: URL, allowExternalTools: Bool = false) throws -> JavaJARReport {
        guard FileManager.default.fileExists(atPath: url.path),
              FileManager.default.isReadableFile(atPath: url.path) else {
            throw JavaJARError.unreadableFile(url.lastPathComponent)
        }
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let parsed = try parseClassFile(data, fileName: url.lastPathComponent)
        let pkg: [String]
        if let dot = parsed.className.lastIndex(of: ".") {
            pkg = [String(parsed.className[..<dot])]
        } else {
            pkg = []
        }
        let inventory = JVMAndroidToolingAdapter.probeInventory(allowExternalTools: allowExternalTools)
        return JavaJARReport(
            targetName: url.lastPathComponent,
            format: "Java Class (.class)",
            sha256: sha256,
            bytes: Int64(data.count),
            manifest: nil,
            classes: [parsed],
            packages: pkg,
            serviceProviders: [],
            signingFiles: [],
            resources: [],
            totalEntryCount: 1,
            toolInventory: inventory,
            missingDependencies: JVMAndroidToolingAdapter.missingDependencies(from: inventory),
            supportBoundaries: defaultSupportBoundaries(),
            warnings: [],
            sourceBackendID: backendID
        )
    }

    static func toFileFacts(_ report: JavaJARReport) -> FileFacts {
        var summary: [String: String] = [
            "java.classCount": String(report.classes.count),
            "java.packageCount": String(report.packages.count),
            "java.backend": report.sourceBackendID
        ]
        if let mainClass = report.manifest?.mainClass { summary["java.mainClass"] = mainClass }
        if let version = report.manifest?.implementationVersion { summary["java.version"] = version }
        if !report.missingDependencies.isEmpty {
            summary["java.missingDependencies"] = report.missingDependencies.joined(separator: "; ")
        }

        let symbols: [String] = report.classes.flatMap { cls -> [String] in
            [cls.className] + cls.methods.map { "\(cls.className).\($0.name)\($0.descriptor)" }
        }
        var warnings = report.warnings
        for boundary in report.supportBoundaries {
            warnings.append("[SupportBoundary] \(boundary)")
        }

        return FileFacts(
            name: report.targetName,
            format: report.format,
            platform: "JVM",
            bundleIdentifier: report.manifest?.automaticModuleName ?? report.manifest?.mainClass ?? report.packages.first,
            architectures: ["jvm_bytecode"],
            bytes: report.bytes,
            sha256: report.sha256,
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: report.serviceProviders + report.signingFiles,
            resources: report.resources,
            symbols: Array(symbols.prefix(200)),
            objectiveCClasses: [],
            objectiveCSelectors: [],
            infoPlistSummary: summary,
            warnings: warnings
        )
    }

    // MARK: - Pure-Swift JVM .class Parser (Bounds-Checked)

    static func parseClassFile(_ data: Data, fileName: String) throws -> JavaClassSummary {
        guard data.count >= 10 else {
            throw JavaJARError.invalidClassFile("文件长度不足 10 字节")
        }
        guard data[0] == 0xCA, data[1] == 0xFE, data[2] == 0xBA, data[3] == 0xBE else {
            throw JavaJARError.invalidClassFile("缺少 0xCAFEBABE 魔数")
        }
        let minor = Int(readUInt16BE(data, at: 4))
        let major = Int(readUInt16BE(data, at: 6))
        guard major >= 45 else {
            throw JavaJARError.invalidClassFile("不支持的 class 主版本号：\(major)")
        }
        let cpCount = Int(readUInt16BE(data, at: 8))
        guard cpCount >= 1 else {
            throw JavaJARError.invalidClassFile("常量池计数非法：\(cpCount)")
        }

        var utf8Pool: [Int: String] = [:]
        var classIndexPool: [Int: Int] = [:]
        var stringIndexPool: [Int: Int] = [:]

        var offset = 10
        var idx = 1
        while idx < cpCount {
            guard offset < data.count else {
                throw JavaJARError.invalidClassFile("常量池在第 \(idx) 项处截断")
            }
            let tag = data[offset]
            offset += 1
            switch tag {
            case 1: // CONSTANT_Utf8
                guard offset + 2 <= data.count else { throw JavaJARError.invalidClassFile("CONSTANT_Utf8 长度截断") }
                let len = Int(readUInt16BE(data, at: offset))
                offset += 2
                guard offset + len <= data.count else { throw JavaJARError.invalidClassFile("CONSTANT_Utf8 内容截断") }
                if let str = String(bytes: data[offset..<(offset + len)], encoding: .utf8) {
                    utf8Pool[idx] = str
                }
                offset += len
            case 3, 4: // Integer, Float
                guard offset + 4 <= data.count else { throw JavaJARError.invalidClassFile("常量池 4 字节项截断") }
                offset += 4
            case 5, 6: // Long, Double (occupies 2 constant pool entries)
                guard offset + 8 <= data.count else { throw JavaJARError.invalidClassFile("常量池 8 字节项截断") }
                offset += 8
                idx += 1
            case 7: // Class
                guard offset + 2 <= data.count else { throw JavaJARError.invalidClassFile("CONSTANT_Class 截断") }
                classIndexPool[idx] = Int(readUInt16BE(data, at: offset))
                offset += 2
            case 8: // String
                guard offset + 2 <= data.count else { throw JavaJARError.invalidClassFile("CONSTANT_String 截断") }
                stringIndexPool[idx] = Int(readUInt16BE(data, at: offset))
                offset += 2
            case 9, 10, 11, 12, 17, 18: // Fieldref, Methodref, InterfaceMethodref, NameAndType, Dynamic, InvokeDynamic
                guard offset + 4 <= data.count else { throw JavaJARError.invalidClassFile("常量池引用项截断") }
                offset += 4
            case 15: // MethodHandle
                guard offset + 3 <= data.count else { throw JavaJARError.invalidClassFile("CONSTANT_MethodHandle 截断") }
                offset += 3
            case 16, 19, 20: // MethodType, Module, Package
                guard offset + 2 <= data.count else { throw JavaJARError.invalidClassFile("常量池 2 字节项截断") }
                offset += 2
            default:
                throw JavaJARError.invalidClassFile("未知常量池 tag=\(tag) at offset=\(offset - 1)")
            }
            idx += 1
        }

        func resolveClassName(_ cpIdx: Int) -> String? {
            guard cpIdx > 0, let nameIdx = classIndexPool[cpIdx], let raw = utf8Pool[nameIdx] else { return nil }
            return raw.replacingOccurrences(of: "/", with: ".")
        }

        guard offset + 8 <= data.count else {
            throw JavaJARError.invalidClassFile("类头（access_flags/this_class/super_class/interfaces_count）截断")
        }
        let accessFlagsRaw = readUInt16BE(data, at: offset)
        let thisClassIdx = Int(readUInt16BE(data, at: offset + 2))
        let superClassIdx = Int(readUInt16BE(data, at: offset + 4))
        let interfacesCount = Int(readUInt16BE(data, at: offset + 6))
        offset += 8

        var interfaces: [String] = []
        for _ in 0..<interfacesCount {
            guard offset + 2 <= data.count else { break }
            let ifaceIdx = Int(readUInt16BE(data, at: offset))
            offset += 2
            if let name = resolveClassName(ifaceIdx) {
                interfaces.append(name)
            }
        }

        func parseMembers() -> [(String, String, [String])] {
            guard offset + 2 <= data.count else { return [] }
            let count = Int(readUInt16BE(data, at: offset))
            offset += 2
            var out: [(String, String, [String])] = []
            for _ in 0..<count {
                guard offset + 8 <= data.count else { break }
                let flags = readUInt16BE(data, at: offset)
                let nameIdx = Int(readUInt16BE(data, at: offset + 2))
                let descIdx = Int(readUInt16BE(data, at: offset + 4))
                let attrCount = Int(readUInt16BE(data, at: offset + 6))
                offset += 8
                for _ in 0..<attrCount {
                    guard offset + 6 <= data.count else { break }
                    let attrLen = Int(readUInt32BE(data, at: offset + 2))
                    offset += 6
                    guard attrLen >= 0, offset + attrLen <= data.count else {
                        offset = data.count
                        break
                    }
                    offset += attrLen
                }
                let name = utf8Pool[nameIdx] ?? "?"
                let desc = utf8Pool[descIdx] ?? "?"
                out.append((name, desc, decodeMemberAccessFlags(flags)))
            }
            return out
        }

        let fields = parseMembers().map { JavaClassFieldSummary(name: $0.0, descriptor: $0.1, accessFlags: $0.2) }
        let methods = parseMembers().map { JavaClassMethodSummary(name: $0.0, descriptor: $0.1, accessFlags: $0.2) }

        let stringLiterals = stringIndexPool.values.compactMap { utf8Pool[$0] }.filter { !$0.isEmpty }.sorted()

        return JavaClassSummary(
            fileName: fileName,
            className: resolveClassName(thisClassIdx) ?? fileName,
            superClassName: resolveClassName(superClassIdx),
            interfaces: interfaces,
            majorVersion: major,
            minorVersion: minor,
            javaRelease: mapJavaRelease(major: major),
            accessFlags: decodeClassAccessFlags(accessFlagsRaw),
            fields: fields,
            methods: methods,
            sampleStrings: Array(stringLiterals.prefix(64))
        )
    }

    // MARK: - Helpers

    private static func parseManifest(_ raw: String) -> JavaJARManifestSummary {
        var attrs: [String: String] = [:]
        var lastKey: String? = nil
        for line in raw.split(whereSeparator: \.isNewline) {
            let s = String(line)
            if s.hasPrefix(" "), let key = lastKey {
                attrs[key] = (attrs[key] ?? "") + s.dropFirst()
            } else if let colon = s.firstIndex(of: ":") {
                let key = String(s[..<colon]).trimmingCharacters(in: .whitespaces)
                let value = String(s[s.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                attrs[key] = value
                lastKey = key
            }
        }
        return JavaJARManifestSummary(
            mainClass: attrs["Main-Class"],
            implementationTitle: attrs["Implementation-Title"],
            implementationVersion: attrs["Implementation-Version"],
            automaticModuleName: attrs["Automatic-Module-Name"],
            multiRelease: attrs["Multi-Release"]?.lowercased() == "true",
            attributes: attrs
        )
    }

    private static func mapJavaRelease(major: Int) -> String {
        if major >= 45 {
            let release = major - 44
            return "Java \(release)"
        }
        return "JVM major \(major)"
    }

    private static func decodeClassAccessFlags(_ flags: UInt16) -> [String] {
        var out: [String] = []
        if (flags & 0x0001) != 0 { out.append("public") }
        if (flags & 0x0010) != 0 { out.append("final") }
        if (flags & 0x0200) != 0 { out.append("interface") }
        if (flags & 0x0400) != 0 { out.append("abstract") }
        if (flags & 0x1000) != 0 { out.append("synthetic") }
        if (flags & 0x2000) != 0 { out.append("annotation") }
        if (flags & 0x4000) != 0 { out.append("enum") }
        return out
    }

    private static func decodeMemberAccessFlags(_ flags: UInt16) -> [String] {
        var out: [String] = []
        if (flags & 0x0001) != 0 { out.append("public") }
        if (flags & 0x0002) != 0 { out.append("private") }
        if (flags & 0x0004) != 0 { out.append("protected") }
        if (flags & 0x0008) != 0 { out.append("static") }
        if (flags & 0x0010) != 0 { out.append("final") }
        if (flags & 0x0100) != 0 { out.append("native") }
        if (flags & 0x0400) != 0 { out.append("abstract") }
        return out
    }

    private static func isUnsafeArchivePath(_ path: String) -> Bool {
        if path.hasPrefix("/") || path.hasPrefix("\\") || path.contains("\\") { return true }
        return path.split(separator: "/").contains("..")
    }

    private static func readUInt16BE(_ data: Data, at offset: Int) -> UInt16 {
        (UInt16(data[offset]) << 8) | UInt16(data[offset + 1])
    }

    private static func readUInt32BE(_ data: Data, at offset: Int) -> UInt32 {
        (UInt32(data[offset]) << 24)
            | (UInt32(data[offset + 1]) << 16)
            | (UInt32(data[offset + 2]) << 8)
            | UInt32(data[offset + 3])
    }

    static func defaultSupportBoundaries() -> [String] {
        [
            "Pure-Swift read-only JAR/class inspection (MANIFEST.MF, constant pool, classes, interfaces, fields, methods, string literals, signing files).",
            "Never executes target JVM bytecode; optional read-only javap disassembly requires explicit allowExternalTools=true and license acceptance."
        ]
    }
}

// MARK: - Candidate Java Source Export & Isolated Non-Executing Compile Check

struct JavaCandidateExportReport: Codable, Equatable, Sendable {
    var targetName: String
    var outputDirectory: String
    var exportedJavaFiles: [String]
    var javapDisassemblyIncluded: Bool
    var compileCheckAttempted: Bool
    var compileCheckPassed: Bool
    var compileCheckDiagnostics: String?
    var supportBoundaries: [String]
}

struct JavaAndroidCandidateExporter {
    static func exportFromJAR(
        jarURL: URL,
        to outputDir: URL,
        allowExternalTools: Bool = false,
        runIsolatedCompileCheck: Bool = false
    ) throws -> JavaCandidateExportReport {
        try JavaDescriptorAndStubRenderer.exportJavaCandidate(
            from: jarURL,
            to: outputDir,
            allowExternalTools: allowExternalTools,
            runIsolatedCompileCheck: runIsolatedCompileCheck
        )
    }
}
