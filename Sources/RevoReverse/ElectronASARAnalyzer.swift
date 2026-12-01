import Foundation
import CryptoKit

// MARK: - Electron / ASAR / JS Read-Only Static Analysis (F03)

struct ElectronPackageReport: Codable, Equatable {
    var targetName: String
    var format: String
    var sha256: String
    var bytes: Int64
    var packageName: String?
    var packageVersion: String?
    var mainEntry: String?
    var dependencies: [String]
    var devDependencies: [String]
    var files: [String]
    var totalFileCount: Int
    var unpackedFiles: [String]
    var ipcChannels: [String]
    var preloadScripts: [String]
    var securityFlags: [String: String]
    var fuseSentinelFound: Bool
    var missingDependencies: [String]
    var supportBoundaries: [String]
    var warnings: [String]
}

enum ElectronASARError: LocalizedError {
    case unreadableFile(String)
    case invalidHeader(String)
    case unsafePath(String)
    case boundsExceeded(String)

    var errorDescription: String? {
        switch self {
        case .unreadableFile(let msg): return "无法读取 ASAR/Electron 目标：\(msg)"
        case .invalidHeader(let msg): return "无效的 ASAR 二进制头：\(msg)"
        case .unsafePath(let msg): return "ASAR 包含不安全路径：\(msg)"
        case .boundsExceeded(let msg): return "ASAR 条目越界或超过安全大小限制：\(msg)"
        }
    }
}

struct ElectronASARAnalyzer {
    static let maxHeaderBytes: Int = 16 * 1_024 * 1_024
    static let maxInspectedFiles: Int = 500
    static let maxTextReadBytes: Int = 256 * 1_024
    static let fuseSentinel = Data("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX".utf8)

    struct ASAREntry {
        var relativePath: String
        var offset: Int?
        var size: Int
        var unpacked: Bool
    }

    static func readEntries(at url: URL) throws -> (data: Data, sha256: String, payloadBaseOffset: Int, entries: [ASAREntry]) {
        guard FileManager.default.fileExists(atPath: url.path),
              FileManager.default.isReadableFile(atPath: url.path) else {
            throw ElectronASARError.unreadableFile(url.lastPathComponent)
        }
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let (headerJSON, payloadBaseOffset) = try parsePickleHeader(from: data)
        var entries: [ASAREntry] = []
        try collectEntries(from: headerJSON, prefix: "", into: &entries)
        return (data, sha256, payloadBaseOffset, entries)
    }

    static func inspectASAR(at url: URL) throws -> ElectronPackageReport {
        let (data, sha256, payloadBaseOffset, entries) = try readEntries(at: url)
        var warnings: [String] = []

        let totalFileCount = entries.count
        let listedFiles = Array(entries.prefix(maxInspectedFiles).map(\.relativePath))
        let unpackedFiles = entries.filter(\.unpacked).prefix(100).map(\.relativePath)

        var packageName: String?
        var packageVersion: String?
        var mainEntry: String?
        var dependencies: [String] = []
        var devDependencies: [String] = []
        var ipcChannels = Set<String>()
        var preloadScripts = Set<String>()
        var securityFlags: [String: String] = [:]

        for entry in entries {
            guard !entry.unpacked, let relOffset = entry.offset else { continue }
            let absOffset = payloadBaseOffset + relOffset
            guard absOffset >= payloadBaseOffset,
                  entry.size >= 0,
                  absOffset <= data.count,
                  entry.size <= data.count - absOffset else {
                throw ElectronASARError.boundsExceeded("条目 \(entry.relativePath) 偏移 \(absOffset) + 大小 \(entry.size) 超出文件长度 \(data.count)")
            }

            let lower = entry.relativePath.lowercased()
            if lower == "package.json", entry.size <= maxTextReadBytes {
                let slice = data.subdata(in: absOffset..<(absOffset + entry.size))
                if let pkg = try? JSONSerialization.jsonObject(with: slice) as? [String: Any] {
                    packageName = pkg["name"] as? String
                    packageVersion = pkg["version"] as? String
                    mainEntry = pkg["main"] as? String
                    if let deps = pkg["dependencies"] as? [String: Any] {
                        dependencies = deps.keys.sorted()
                    }
                    if let devDeps = pkg["devDependencies"] as? [String: Any] {
                        devDependencies = devDeps.keys.sorted()
                    }
                } else {
                    warnings.append("package.json 存在但无法解析为有效 JSON")
                }
            } else if (lower.hasSuffix(".js") || lower.hasSuffix(".mjs") || lower.hasSuffix(".cjs")),
                      entry.size <= maxTextReadBytes {
                let slice = data.subdata(in: absOffset..<(absOffset + entry.size))
                if let source = String(data: slice, encoding: .utf8) {
                    scanJavaScriptSource(source,
                                         relativePath: entry.relativePath,
                                         ipcChannels: &ipcChannels,
                                         preloadScripts: &preloadScripts,
                                         securityFlags: &securityFlags)
                }
            }
        }

        return ElectronPackageReport(
            targetName: url.lastPathComponent,
            format: "Electron ASAR",
            sha256: sha256,
            bytes: Int64(data.count),
            packageName: packageName,
            packageVersion: packageVersion,
            mainEntry: mainEntry,
            dependencies: dependencies,
            devDependencies: devDependencies,
            files: listedFiles,
            totalFileCount: totalFileCount,
            unpackedFiles: Array(unpackedFiles),
            ipcChannels: ipcChannels.sorted(),
            preloadScripts: preloadScripts.sorted(),
            securityFlags: securityFlags,
            fuseSentinelFound: false,
            missingDependencies: defaultMissingDependencies(),
            supportBoundaries: defaultSupportBoundaries(),
            warnings: warnings
        )
    }

    /// Scans an executable binary for the Electron Fuses sentinel without executing it.
    static func detectFuseSentinel(in executableURL: URL) -> Bool {
        guard let data = try? Data(contentsOf: executableURL, options: [.mappedIfSafe]) else {
            return false
        }
        return data.range(of: fuseSentinel) != nil
    }

    static func toFileFacts(_ report: ElectronPackageReport) -> FileFacts {
        var summary: [String: String] = [:]
        if let name = report.packageName { summary["package.name"] = name }
        if let ver = report.packageVersion { summary["package.version"] = ver }
        if let main = report.mainEntry { summary["package.main"] = main }
        summary["asar.totalFiles"] = String(report.totalFileCount)
        summary["electron.fuseSentinel"] = report.fuseSentinelFound ? "present" : "not_checked_or_absent"
        for (k, v) in report.securityFlags {
            summary["electron.\(k)"] = v
        }

        var warnings = report.warnings
        for boundary in report.supportBoundaries {
            warnings.append("[SupportBoundary] \(boundary)")
        }

        return FileFacts(
            name: report.targetName,
            format: report.format,
            platform: "Electron / JavaScript",
            bundleIdentifier: report.packageName,
            architectures: ["js-asar"],
            bytes: report.bytes,
            sha256: report.sha256,
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: report.dependencies,
            resources: report.files,
            symbols: report.ipcChannels.map { "ipc:\($0)" } + report.preloadScripts.map { "preload:\($0)" },
            objectiveCClasses: [],
            objectiveCSelectors: [],
            infoPlistSummary: summary,
            warnings: warnings
        )
    }

    // MARK: - Chromium Pickle & Tree Parsing

    private static func parsePickleHeader(from data: Data) throws -> ([String: Any], Int) {
        // ASAR starts with two Chromium Pickle headers:
        // [0..3]:   uint32LE outer pickle payload size (typically 4)
        // [4..7]:   uint32LE header pickle size
        // [8..11]:  uint32LE header pickle payload size
        // [12..15]: uint32LE header JSON string length
        // [16..16+jsonLen]: UTF-8 JSON
        // payloadBaseOffset = 8 + headerPickleSize
        guard data.count >= 16 else {
            throw ElectronASARError.invalidHeader("文件长度小于 16 字节")
        }
        let headerPickleSize = Int(readUInt32LE(data, at: 4))
        let jsonLength = Int(readUInt32LE(data, at: 12))
        guard headerPickleSize > 0, headerPickleSize <= maxHeaderBytes,
              jsonLength > 0, jsonLength <= headerPickleSize else {
            throw ElectronASARError.invalidHeader("Pickle 头长度异常（headerPickleSize=\(headerPickleSize), jsonLength=\(jsonLength)）")
        }
        let payloadBaseOffset = 8 + headerPickleSize
        guard 16 + jsonLength <= data.count, payloadBaseOffset <= data.count else {
            throw ElectronASARError.boundsExceeded("ASAR 头超出文件实际长度 \(data.count)")
        }
        let jsonData = data.subdata(in: 16..<(16 + jsonLength))
        guard let obj = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any] else {
            throw ElectronASARError.invalidHeader("ASAR 头 JSON 解析失败")
        }
        return (obj, payloadBaseOffset)
    }

    private static func collectEntries(from node: [String: Any], prefix: String, into entries: inout [ASAREntry]) throws {
        guard let files = node["files"] as? [String: Any] else { return }
        for key in files.keys.sorted() {
            if key.isEmpty || key == "." || key == ".." || key.contains("/") || key.contains("\\") {
                throw ElectronASARError.unsafePath(key)
            }
            let relativePath = prefix.isEmpty ? key : "\(prefix)/\(key)"
            guard let child = files[key] as? [String: Any] else { continue }
            if child["files"] != nil {
                try collectEntries(from: child, prefix: relativePath, into: &entries)
            } else {
                let unpacked = (child["unpacked"] as? Bool) ?? false
                let size = (child["size"] as? Int) ?? 0
                let offset: Int?
                if let offsetStr = child["offset"] as? String {
                    offset = Int(offsetStr)
                } else if let offsetInt = child["offset"] as? Int {
                    offset = offsetInt
                } else {
                    offset = nil
                }
                entries.append(ASAREntry(relativePath: relativePath, offset: offset, size: size, unpacked: unpacked))
            }
        }
    }

    private static func scanJavaScriptSource(_ source: String,
                                             relativePath: String,
                                             ipcChannels: inout Set<String>,
                                             preloadScripts: inout Set<String>,
                                             securityFlags: inout [String: String]) {
        if relativePath.lowercased().contains("preload") {
            preloadScripts.insert(relativePath)
        }
        let ipcPatterns = [
            #"ipcMain\.(?:handle|on|once)\s*\(\s*['"]([^'"]+)['"]"#,
            #"ipcRenderer\.(?:invoke|send|sendSync|on)\s*\(\s*['"]([^'"]+)['"]"#,
            #"contextBridge\.exposeInMainWorld\s*\(\s*['"]([^'"]+)['"]"#
        ]
        for pattern in ipcPatterns {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(source.startIndex..., in: source)
                for match in regex.matches(in: source, range: range) {
                    if let r = Range(match.range(at: 1), in: source) {
                        ipcChannels.insert(String(source[r]))
                    }
                }
            }
        }

        let flagPatterns: [(String, String)] = [
            ("nodeIntegration", #"nodeIntegration\s*:\s*(true|false)"#),
            ("contextIsolation", #"contextIsolation\s*:\s*(true|false)"#),
            ("sandbox", #"sandbox\s*:\s*(true|false)"#),
            ("webSecurity", #"webSecurity\s*:\s*(true|false)"#)
        ]
        for (flag, pattern) in flagPatterns {
            if let regex = try? NSRegularExpression(pattern: pattern),
               let match = regex.firstMatch(in: source, range: NSRange(source.startIndex..., in: source)),
               let r = Range(match.range(at: 1), in: source) {
                securityFlags[flag] = String(source[r])
            }
        }
    }

    private static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1]) << 8
        let b2 = UInt32(data[offset + 2]) << 16
        let b3 = UInt32(data[offset + 3]) << 24
        return b0 | b1 | b2 | b3
    }

    static func defaultMissingDependencies() -> [String] {
        [
            "node/v8-bytecode-disassembler (optional, not used for static ASAR inspection)",
            "chromium-cdp-runtime (optional, live Electron attachment disabled in read-only mode)"
        ]
    }

    static func defaultSupportBoundaries() -> [String] {
        [
            "Read-only static ASAR header/tree, package.json, preload/IPC channel regex scan, and BrowserWindow flag extraction.",
            "Does not execute JavaScript, does not decompile V8 snapshot bytecode, and does not attach to live Electron CDP targets."
        ]
    }
}
