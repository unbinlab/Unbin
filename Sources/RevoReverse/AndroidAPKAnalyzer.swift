import Foundation
import CryptoKit

// MARK: - Android APK / DEX / Binary AXML Read-Only Static Analysis (F03)

struct DEXSummary: Codable, Equatable {
    var fileName: String
    var version: String
    var fileSize: Int
    var stringCount: Int
    var typeCount: Int
    var protoCount: Int
    var fieldCount: Int
    var methodCount: Int
    var classDefCount: Int
    var sampleClasses: [String]
    var sampleMethods: [String]
    var sampleStrings: [String]
}

struct AndroidManifestSummary: Codable, Equatable {
    var packageName: String?
    var versionName: String?
    var permissions: [String]
    var activities: [String]
    var services: [String]
    var receivers: [String]
    var providers: [String]
    var rawStringsSample: [String]
}

struct AndroidAPKReport: Codable, Equatable {
    var targetName: String
    var format: String
    var sha256: String
    var bytes: Int64
    var manifest: AndroidManifestSummary?
    var dexFiles: [DEXSummary]
    var nativeLibraries: [String]
    var nativeABIs: [String]
    var signingFiles: [String]
    var resources: [String]
    var totalEntryCount: Int
    var missingDependencies: [String]
    var supportBoundaries: [String]
    var warnings: [String]
}

enum AndroidAPKError: LocalizedError {
    case unreadableFile(String)
    case unsafeArchivePath(String)
    case invalidArchive(String)
    case invalidDEX(String)

    var errorDescription: String? {
        switch self {
        case .unreadableFile(let msg): return "无法读取 Android 目标：\(msg)"
        case .unsafeArchivePath(let msg): return "APK 包含不安全的归档路径：\(msg)"
        case .invalidArchive(let msg): return "无效的 APK 归档：\(msg)"
        case .invalidDEX(let msg): return "无效的 DEX 二进制格式：\(msg)"
        }
    }
}

struct AndroidAPKAnalyzer {
    static let maxArchiveListingBytes = 16 * 1_024 * 1_024
    static let maxDEXReadBytes = 32 * 1_024 * 1_024
    static let maxManifestReadBytes = 4 * 1_024 * 1_024

    static func inspectAPK(at url: URL) throws -> AndroidAPKReport {
        guard FileManager.default.fileExists(atPath: url.path),
              FileManager.default.isReadableFile(atPath: url.path) else {
            throw AndroidAPKError.unreadableFile(url.lastPathComponent)
        }
        let fileData = try Data(contentsOf: url, options: [.mappedIfSafe])
        let sha256 = SHA256.hash(data: fileData).map { String(format: "%02x", $0) }.joined()
        let bytes = Int64(fileData.count)

        let listing: ProcessResult
        do {
            listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", url.path], timeout: 45,
                                            outputLimitPerStream: maxArchiveListingBytes)
        } catch ProcessRunnerError.outputLimitExceeded {
            throw AndroidAPKError.invalidArchive("APK 归档目录列表超过安全大小上限")
        }
        guard listing.status == 0 else {
            throw AndroidAPKError.invalidArchive(listing.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }

        let entries = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
        for entry in entries {
            if isUnsafeArchivePath(entry) {
                throw AndroidAPKError.unsafeArchivePath(entry)
            }
        }

        var warnings: [String] = []
        var manifestSummary: AndroidManifestSummary? = nil
        if entries.contains("AndroidManifest.xml") {
            do {
                let manifestRes = try ProcessRunner.run("/usr/bin/unzip", ["-p", url.path, "AndroidManifest.xml"],
                                                        timeout: 15, outputLimitPerStream: maxManifestReadBytes)
                if manifestRes.status == 0, !manifestRes.stdoutData.isEmpty {
                    manifestSummary = parseBinaryAXML(manifestRes.stdoutData)
                } else {
                    warnings.append("AndroidManifest.xml 提取失败")
                }
            } catch {
                warnings.append("AndroidManifest.xml 读取异常：\(error.localizedDescription)")
            }
        } else {
            warnings.append("APK 缺少 AndroidManifest.xml")
        }

        let dexEntries = entries.filter { $0.hasSuffix(".dex") && !$0.contains("/") }.sorted()
        var dexSummaries: [DEXSummary] = []
        for dexEntry in dexEntries.prefix(16) {
            do {
                let dexRes = try ProcessRunner.run("/usr/bin/unzip", ["-p", url.path, dexEntry],
                                                   timeout: 30, outputLimitPerStream: maxDEXReadBytes)
                if dexRes.status == 0, !dexRes.stdoutData.isEmpty {
                    let summary = try parseDEX(dexRes.stdoutData, fileName: dexEntry)
                    dexSummaries.append(summary)
                } else {
                    warnings.append("DEX 条目 \(dexEntry) 提取失败")
                }
            } catch {
                warnings.append("DEX 条目 \(dexEntry) 解析失败：\(error.localizedDescription)")
            }
        }

        let nativeLibraries = entries.filter { $0.hasPrefix("lib/") && $0.hasSuffix(".so") }.sorted()
        let nativeABIs = Array(Set(nativeLibraries.compactMap { entry -> String? in
            let parts = entry.split(separator: "/")
            return parts.count >= 3 ? String(parts[1]) : nil
        })).sorted()

        let signingFiles = entries.filter {
            $0.hasPrefix("META-INF/") && ($0.hasSuffix(".RSA") || $0.hasSuffix(".DSA") || $0.hasSuffix(".EC") || $0.hasSuffix(".SF"))
        }.sorted()

        let resources = Array(entries.filter { !$0.hasSuffix("/") }.prefix(500))

        return AndroidAPKReport(
            targetName: url.lastPathComponent,
            format: "Android APK",
            sha256: sha256,
            bytes: bytes,
            manifest: manifestSummary,
            dexFiles: dexSummaries,
            nativeLibraries: nativeLibraries,
            nativeABIs: nativeABIs,
            signingFiles: signingFiles,
            resources: resources,
            totalEntryCount: entries.count,
            missingDependencies: detectMissingDependencies(),
            supportBoundaries: defaultSupportBoundaries(),
            warnings: warnings
        )
    }

    static func inspectDEX(at url: URL) throws -> AndroidAPKReport {
        guard FileManager.default.fileExists(atPath: url.path),
              FileManager.default.isReadableFile(atPath: url.path) else {
            throw AndroidAPKError.unreadableFile(url.lastPathComponent)
        }
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let summary = try parseDEX(data, fileName: url.lastPathComponent)
        return AndroidAPKReport(
            targetName: url.lastPathComponent,
            format: "Android DEX",
            sha256: sha256,
            bytes: Int64(data.count),
            manifest: nil,
            dexFiles: [summary],
            nativeLibraries: [],
            nativeABIs: [],
            signingFiles: [],
            resources: [],
            totalEntryCount: 1,
            missingDependencies: detectMissingDependencies(),
            supportBoundaries: defaultSupportBoundaries(),
            warnings: []
        )
    }

    static func toFileFacts(_ report: AndroidAPKReport) -> FileFacts {
        var summary: [String: String] = [:]
        if let pkg = report.manifest?.packageName { summary["android.package"] = pkg }
        if let ver = report.manifest?.versionName { summary["android.versionName"] = ver }
        summary["android.dexCount"] = String(report.dexFiles.count)
        summary["android.nativeLibCount"] = String(report.nativeLibraries.count)
        summary["android.permissionCount"] = String(report.manifest?.permissions.count ?? 0)
        summary["android.missingDependencies"] = report.missingDependencies.joined(separator: "; ")

        let allClasses = report.dexFiles.flatMap(\.sampleClasses)
        let allMethods = report.dexFiles.flatMap(\.sampleMethods)
        let perms = report.manifest?.permissions ?? []

        var warnings = report.warnings
        for boundary in report.supportBoundaries {
            warnings.append("[SupportBoundary] \(boundary)")
        }

        return FileFacts(
            name: report.targetName,
            format: report.format,
            platform: "Android",
            bundleIdentifier: report.manifest?.packageName,
            architectures: report.nativeABIs.isEmpty ? ["dalvik-dex"] : report.nativeABIs,
            bytes: report.bytes,
            sha256: report.sha256,
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: report.nativeLibraries + perms,
            resources: report.resources,
            symbols: Array((allClasses + allMethods).prefix(200)),
            objectiveCClasses: [],
            objectiveCSelectors: [],
            infoPlistSummary: summary,
            warnings: warnings
        )
    }

    // MARK: - Pure-Swift DEX Parser (Read-Only, Bounds-Checked)

    static func parseDEX(_ data: Data, fileName: String) throws -> DEXSummary {
        guard data.count >= 112 else {
            throw AndroidAPKError.invalidDEX("DEX 文件小于 112 字节最小头长度")
        }
        // Magic: "dex\n035\0" .. "dex\n041\0"
        guard data[0] == 0x64, data[1] == 0x65, data[2] == 0x78, data[3] == 0x0A, data[7] == 0x00 else {
            throw AndroidAPKError.invalidDEX("DEX 魔数不匹配")
        }
        let version = String(bytes: data[4..<7], encoding: .ascii) ?? "unknown"
        let fileSize = Int(readUInt32LE(data, at: 32))
        let headerSize = Int(readUInt32LE(data, at: 36))
        let endianTag = readUInt32LE(data, at: 40)
        guard headerSize == 0x70, endianTag == 0x12345678 else {
            throw AndroidAPKError.invalidDEX("DEX headerSize(\(headerSize)) 或 endianTag(0x\(String(endianTag, radix: 16))) 非法")
        }
        guard fileSize <= data.count else {
            throw AndroidAPKError.invalidDEX("DEX 声明大小 \(fileSize) 超出实际字节数 \(data.count)")
        }

        let stringIdsSize = Int(readUInt32LE(data, at: 56))
        let stringIdsOff = Int(readUInt32LE(data, at: 60))
        let typeIdsSize = Int(readUInt32LE(data, at: 64))
        let typeIdsOff = Int(readUInt32LE(data, at: 68))
        let protoIdsSize = Int(readUInt32LE(data, at: 72))
        let fieldIdsSize = Int(readUInt32LE(data, at: 80))
        let methodIdsSize = Int(readUInt32LE(data, at: 88))
        let methodIdsOff = Int(readUInt32LE(data, at: 92))
        let classDefsSize = Int(readUInt32LE(data, at: 96))
        let classDefsOff = Int(readUInt32LE(data, at: 100))

        // Decode bounded string table (up to 4096 strings for fast lookup)
        let maxStringsToRead = min(stringIdsSize, 4096)
        var strings: [String] = []
        strings.reserveCapacity(maxStringsToRead)
        for i in 0..<maxStringsToRead {
            let entryOff = stringIdsOff + i * 4
            guard entryOff >= 0, entryOff + 4 <= data.count else { break }
            let strDataOff = Int(readUInt32LE(data, at: entryOff))
            if let s = readMUTF8String(data, at: strDataOff) {
                strings.append(s)
            } else {
                strings.append("")
            }
        }

        func typeDescriptor(at typeIdx: Int) -> String? {
            guard typeIdx >= 0, typeIdx < typeIdsSize else { return nil }
            let entryOff = typeIdsOff + typeIdx * 4
            guard entryOff >= 0, entryOff + 4 <= data.count else { return nil }
            let strIdx = Int(readUInt32LE(data, at: entryOff))
            guard strIdx >= 0, strIdx < strings.count else { return nil }
            return strings[strIdx]
        }

        var sampleClasses: [String] = []
        for i in 0..<min(classDefsSize, 128) {
            let entryOff = classDefsOff + i * 32
            guard entryOff >= 0, entryOff + 4 <= data.count else { break }
            let classIdx = Int(readUInt32LE(data, at: entryOff))
            if let desc = typeDescriptor(at: classIdx), !desc.isEmpty {
                sampleClasses.append(desc)
            }
        }

        var sampleMethods: [String] = []
        for i in 0..<min(methodIdsSize, 128) {
            let entryOff = methodIdsOff + i * 8
            guard entryOff >= 0, entryOff + 8 <= data.count else { break }
            let classIdx = Int(readUInt16LE(data, at: entryOff))
            let nameIdx = Int(readUInt32LE(data, at: entryOff + 4))
            if nameIdx >= 0, nameIdx < strings.count {
                let cls = typeDescriptor(at: classIdx) ?? "?"
                sampleMethods.append("\(cls)->\(strings[nameIdx])")
            }
        }

        return DEXSummary(
            fileName: fileName,
            version: version,
            fileSize: fileSize,
            stringCount: stringIdsSize,
            typeCount: typeIdsSize,
            protoCount: protoIdsSize,
            fieldCount: fieldIdsSize,
            methodCount: methodIdsSize,
            classDefCount: classDefsSize,
            sampleClasses: sampleClasses,
            sampleMethods: sampleMethods,
            sampleStrings: Array(strings.prefix(64))
        )
    }

    // MARK: - Pure-Swift Android Binary XML (AXML) String Pool & Metadata Extractor

    static func parseBinaryAXML(_ data: Data) -> AndroidManifestSummary {
        var strings: [String] = []
        // Binary XML starts with ResChunk_header: type=0x0003 (RES_XML_TYPE), headerSize=8, size=total
        if data.count >= 8, readUInt16LE(data, at: 0) == 0x0003 {
            var offset = Int(readUInt16LE(data, at: 2))
            while offset + 8 <= data.count {
                let chunkType = readUInt16LE(data, at: offset)
                let chunkSize = Int(readUInt32LE(data, at: offset + 4))
                guard chunkSize >= 8, offset + chunkSize <= data.count else { break }
                if chunkType == 0x0001 { // RES_STRING_POOL_TYPE
                    strings = parseAXMLStringPool(data, chunkOffset: offset, chunkSize: chunkSize)
                    break
                }
                offset += chunkSize
            }
        }

        var packageName: String?
        var versionName: String?
        var permissions: [String] = []
        var activities: [String] = []
        var services: [String] = []
        var receivers: [String] = []
        var providers: [String] = []

        for s in strings {
            if s.hasPrefix("android.permission.") || s.contains(".permission.") {
                if !permissions.contains(s) { permissions.append(s) }
            } else if s.hasSuffix("Activity") && s.contains(".") {
                if !activities.contains(s) { activities.append(s) }
            } else if s.hasSuffix("Service") && s.contains(".") {
                if !services.contains(s) { services.append(s) }
            } else if s.hasSuffix("Receiver") && s.contains(".") {
                if !receivers.contains(s) { receivers.append(s) }
            } else if s.hasSuffix("Provider") && s.contains(".") {
                if !providers.contains(s) { providers.append(s) }
            } else if packageName == nil,
                      s.contains("."),
                      !s.hasPrefix("http"),
                      !s.hasPrefix("android."),
                      s.range(of: #"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$"#, options: .regularExpression) != nil {
                packageName = s
            } else if versionName == nil,
                      s.range(of: #"^\d+\.\d+(\.\d+)?$"#, options: .regularExpression) != nil {
                versionName = s
            }
        }

        return AndroidManifestSummary(
            packageName: packageName,
            versionName: versionName,
            permissions: permissions.sorted(),
            activities: activities.sorted(),
            services: services.sorted(),
            receivers: receivers.sorted(),
            providers: providers.sorted(),
            rawStringsSample: Array(strings.prefix(64))
        )
    }

    private static func parseAXMLStringPool(_ data: Data, chunkOffset: Int, chunkSize: Int) -> [String] {
        guard chunkOffset + 28 <= data.count else { return [] }
        let stringCount = Int(readUInt32LE(data, at: chunkOffset + 8))
        let flags = readUInt32LE(data, at: chunkOffset + 16)
        let stringsStart = Int(readUInt32LE(data, at: chunkOffset + 20))
        let isUTF8 = (flags & (1 << 8)) != 0
        let offsetsBase = chunkOffset + 28
        let poolDataBase = chunkOffset + stringsStart
        let chunkEnd = chunkOffset + chunkSize

        var result: [String] = []
        let limit = min(stringCount, 2048)
        for i in 0..<limit {
            let offPos = offsetsBase + i * 4
            guard offPos + 4 <= chunkEnd else { break }
            let relOff = Int(readUInt32LE(data, at: offPos))
            let strPos = poolDataBase + relOff
            guard strPos >= poolDataBase, strPos < chunkEnd else { continue }
            if isUTF8 {
                var p = strPos
                // Skip UTF-16 length varint (1 or 2 bytes)
                if p < chunkEnd { p += ((data[p] & 0x80) != 0) ? 2 : 1 }
                // Read UTF-8 byte length varint (1 or 2 bytes)
                guard p < chunkEnd else { continue }
                let byteLen: Int
                if (data[p] & 0x80) != 0, p + 1 < chunkEnd {
                    byteLen = (Int(data[p] & 0x7F) << 8) | Int(data[p + 1])
                    p += 2
                } else {
                    byteLen = Int(data[p])
                    p += 1
                }
                guard p + byteLen <= chunkEnd else { continue }
                if let s = String(bytes: data[p..<(p + byteLen)], encoding: .utf8) {
                    result.append(s)
                }
            } else {
                guard strPos + 2 <= chunkEnd else { continue }
                let charLen = Int(readUInt16LE(data, at: strPos))
                let byteLen = charLen * 2
                let start = strPos + 2
                guard start + byteLen <= chunkEnd else { continue }
                if let s = String(bytes: data[start..<(start + byteLen)], encoding: .utf16LittleEndian) {
                    result.append(s)
                }
            }
        }
        return result
    }

    // MARK: - Helpers & Dependency Detection

    private static func readMUTF8String(_ data: Data, at offset: Int) -> String? {
        guard offset >= 0, offset < data.count else { return nil }
        var p = offset
        // Skip ULEB128 utf16_size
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

    private static func isUnsafeArchivePath(_ path: String) -> Bool {
        if path.hasPrefix("/") || path.hasPrefix("\\") || path.contains("\\") { return true }
        let components = path.split(separator: "/")
        return components.contains("..")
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

    static func detectMissingDependencies() -> [String] {
        var missing: [String] = []
        let candidates = [
            ("jadx", "Dalvik-to-Java decompilation"),
            ("apktool", "Full AndroidManifest.xml XML reconstruction and Smali disassembly"),
            ("aapt2", "Full resources.arsc table decoding")
        ]
        let searchPaths = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"]
        for (tool, purpose) in candidates {
            let found = searchPaths.contains { FileManager.default.isExecutableFile(atPath: "\($0)/\(tool)") }
            if !found {
                missing.append("\(tool) not installed (\(purpose) unavailable)")
            }
        }
        return missing
    }

    static func defaultSupportBoundaries() -> [String] {
        [
            "Read-only static APK ZIP inspection, pure-Swift binary AndroidManifest.xml string-pool extraction, DEX header/class/method/string table parsing, and native .so ABI enumeration.",
            "Does not execute APKs, does not attach via ADB/Frida, and requires jadx/apktool for full Java/Smali decompilation or resources.arsc decoding."
        ]
    }
}
