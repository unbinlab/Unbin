import CryptoKit
import Foundation

// MARK: - Go & Rust Native Binary Static Analyzer (Read-Only, Pure Swift)

struct GoBuildInfoReport: Codable, Equatable, Sendable {
    var goVersion: String?
    var mainModule: String?
    var mainVersion: String?
    var buildSettings: [String: String]
    var dependencies: [String]
}

struct GoPclntabReport: Codable, Equatable, Sendable {
    var magic: String
    var versionEra: String
    var quantum: Int
    var pointerSize: Int
    var functionCount: Int
    var fileCount: Int
    var recoveredFunctionNames: [String]
}

struct GoBinaryInspectionReport: Codable, Equatable, Sendable {
    var detected: Bool
    var buildInfo: GoBuildInfoReport?
    var pclntab: GoPclntabReport?
    var warnings: [String]
}

struct RustCrateReference: Codable, Equatable, Sendable {
    var name: String
    var version: String
    var sourcePath: String
}

struct RustDemangledSymbol: Codable, Equatable, Sendable {
    var mangled: String
    var demangled: String
    var scheme: String // "legacy" | "v0"
}

struct RustBinaryInspectionReport: Codable, Equatable, Sendable {
    var detected: Bool
    var rustcVersion: String?
    var rustcCommit: String?
    var panicMarkers: [String]
    var crates: [RustCrateReference]
    var demangledSymbols: [RustDemangledSymbol]
    var warnings: [String]
}

struct GoRustBinaryInspectionReport: Codable, Equatable, Sendable {
    var schemaVersion: String = "unbin.go-rust-inspection.v1"
    var filePath: String
    var sha256: String
    var fileSizeBytes: Int
    var detectedLanguage: String // "go" | "rust" | "go_and_rust" | "none"
    var go: GoBinaryInspectionReport
    var rust: RustBinaryInspectionReport
    var sourceBackend: String = "unbin.builtin.go-rust-static/1.0"
    var readOnlyNoExecution: Bool = true
    var warnings: [String]
}

enum GoRustBinaryAnalyzerError: Error, LocalizedError, Equatable {
    case fileTooLarge(size: Int, limit: Int)
    case unreadableFile(String)

    var errorDescription: String? {
        switch self {
        case .fileTooLarge(let size, let limit):
            return "Binary size \(size) bytes exceeds static Go/Rust inspection limit of \(limit) bytes."
        case .unreadableFile(let path):
            return "Unable to read binary file at '\(path)'."
        }
    }
}

enum GoRustBinaryAnalyzer {
    static let defaultMaxBytes = 64 * 1024 * 1024

    static func inspect(url: URL, maxBytes: Int = defaultMaxBytes) throws -> GoRustBinaryInspectionReport {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw GoRustBinaryAnalyzerError.unreadableFile(url.path)
        }
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        let size = (attrs[.size] as? NSNumber)?.intValue ?? 0
        if size > maxBytes {
            throw GoRustBinaryAnalyzerError.fileTooLarge(size: size, limit: maxBytes)
        }
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        return inspect(data: data, filePath: url.path)
    }

    static func inspect(data: Data, filePath: String = "<memory>") -> GoRustBinaryInspectionReport {
        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let goReport = parseGoMetadata(in: data)
        let rustReport = parseRustMetadata(in: data)

        let detectedLanguage: String
        switch (goReport.detected, rustReport.detected) {
        case (true, true): detectedLanguage = "go_and_rust"
        case (true, false): detectedLanguage = "go"
        case (false, true): detectedLanguage = "rust"
        case (false, false): detectedLanguage = "none"
        }

        var warnings = goReport.warnings + rustReport.warnings
        if detectedLanguage == "none" {
            warnings.append("No Go (buildinfo/gopclntab) or Rust (rustc/cargo/mangled symbols) metadata detected.")
        }

        return GoRustBinaryInspectionReport(
            filePath: filePath,
            sha256: sha256,
            fileSizeBytes: data.count,
            detectedLanguage: detectedLanguage,
            go: goReport,
            rust: rustReport,
            warnings: warnings
        )
    }

    // MARK: - Go Parsing

    static func parseGoMetadata(in data: Data) -> GoBinaryInspectionReport {
        let buildInfo = parseGoBuildInfo(in: data)
        let pclntab = parseGoPclntab(in: data)
        let detected = buildInfo != nil || pclntab != nil
        var warnings: [String] = []
        if detected && buildInfo == nil {
            warnings.append("Go gopclntab detected without Go buildinfo header.")
        }
        if detected && pclntab == nil {
            warnings.append("Go buildinfo detected without readable gopclntab header.")
        }
        return GoBinaryInspectionReport(
            detected: detected,
            buildInfo: buildInfo,
            pclntab: pclntab,
            warnings: warnings
        )
    }

    static func parseGoBuildInfo(in data: Data) -> GoBuildInfoReport? {
        let magic = Data([0xff]) + Data(" Go buildinf:".utf8)
        guard let magicRange = data.range(of: magic) else { return nil }
        let headerStart = magicRange.lowerBound
        guard headerStart + 32 <= data.count else { return nil }

        let flags = data[headerStart + 15]
        let isInline = (flags & 0x02) != 0

        var goVersion: String?
        var modInfoText: String?

        if isInline {
            var cursor = headerStart + 32
            if let (ver, next1) = readUVarintString(in: data, at: cursor, maxLength: 128) {
                goVersion = ver
                cursor = next1
                if let (modRaw, _) = readUVarintString(in: data, at: cursor, maxLength: 65536) {
                    modInfoText = stripGoModInfoSentinel(modRaw)
                }
            }
        }

        // Fallback: scan bounded window after header for go1.x and mod/dep/build lines
        if goVersion == nil || modInfoText == nil {
            let windowEnd = min(data.count, headerStart + 65536)
            let slice = data[headerStart..<windowEnd]
            let strings = extractPrintableStrings(in: slice, minLength: 4, maxCount: 256)
            if goVersion == nil {
                goVersion = strings.first(where: { $0.hasPrefix("go1.") && $0.count <= 32 })
            }
            if modInfoText == nil {
                let modLines = strings.filter {
                    $0.hasPrefix("path\t") || $0.hasPrefix("mod\t") || $0.hasPrefix("dep\t") || $0.hasPrefix("build\t")
                }
                if !modLines.isEmpty {
                    modInfoText = modLines.joined(separator: "\n")
                }
            }
        }

        var mainModule: String?
        var mainVersion: String?
        var buildSettings: [String: String] = [:]
        var dependencies: [String] = []

        if let text = modInfoText {
            for rawLine in text.split(separator: "\n", omittingEmptySubsequences: true) {
                let parts = rawLine.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
                guard let tag = parts.first else { continue }
                switch tag {
                case "path":
                    if parts.count >= 2 && mainModule == nil {
                        mainModule = parts[1]
                    }
                case "mod":
                    if parts.count >= 2 { mainModule = parts[1] }
                    if parts.count >= 3 { mainVersion = parts[2] }
                case "dep":
                    if parts.count >= 3 {
                        dependencies.append("\(parts[1])@\(parts[2])")
                    } else if parts.count >= 2 {
                        dependencies.append(parts[1])
                    }
                case "build":
                    if parts.count >= 2 {
                        let kv = parts[1]
                        if let eq = kv.firstIndex(of: "=") {
                            let k = String(kv[..<eq])
                            let v = String(kv[kv.index(after: eq)...])
                            buildSettings[k] = v
                        } else if parts.count >= 3 {
                            buildSettings[parts[1]] = parts[2]
                        }
                    }
                default:
                    break
                }
            }
        }

        return GoBuildInfoReport(
            goVersion: goVersion,
            mainModule: mainModule,
            mainVersion: mainVersion,
            buildSettings: buildSettings,
            dependencies: Array(dependencies.prefix(200))
        )
    }

    static func parseGoPclntab(in data: Data) -> GoPclntabReport? {
        let magics: [(bytes: [UInt8], label: String, era: String, is118Plus: Bool)] = [
            ([0xf1, 0xff, 0xff, 0xff], "0xfffffff1", "Go 1.20+", true),
            ([0xf0, 0xff, 0xff, 0xff], "0xfffffff0", "Go 1.18-1.19", true),
            ([0xfa, 0xff, 0xff, 0xff], "0xfffffffa", "Go 1.16-1.17", false),
            ([0xfb, 0xff, 0xff, 0xff], "0xfffffffb", "Go 1.2-1.15", false)
        ]

        for entry in magics {
            let needle = Data(entry.bytes)
            var searchStart = data.startIndex
            while let range = data.range(of: needle, in: searchStart..<data.endIndex) {
                let base = range.lowerBound
                searchStart = range.upperBound
                guard base + 16 <= data.count else { continue }
                let pad1 = data[base + 4]
                let pad2 = data[base + 5]
                let minLC = Int(data[base + 6])
                let ptrSize = Int(data[base + 7])
                guard pad1 == 0, pad2 == 0,
                      (minLC == 1 || minLC == 2 || minLC == 4),
                      (ptrSize == 4 || ptrSize == 8) else {
                    continue
                }

                let nfunc = readUIntPtrLE(in: data, at: base + 8, ptrSize: ptrSize) ?? 0
                guard nfunc <= 2_000_000 else { continue }

                var nfiles = 0
                var recoveredNames: [String] = []
                if entry.is118Plus && base + 8 + ptrSize * 7 <= data.count {
                    nfiles = readUIntPtrLE(in: data, at: base + 8 + ptrSize, ptrSize: ptrSize) ?? 0
                    // Go 1.18/1.20 header: nfunc(0), nfiles(1), textStart(2), funcnameOffset(3)
                    let funcnameOffset = readUIntPtrLE(in: data, at: base + 8 + ptrSize * 3, ptrSize: ptrSize) ?? 0
                    if funcnameOffset > 0 && base + funcnameOffset < data.count {
                        recoveredNames = readNullTerminatedNames(
                            in: data,
                            start: base + funcnameOffset,
                            maxCount: min(200, max(1, nfunc)),
                            maxScanBytes: 65536
                        )
                    }
                }

                return GoPclntabReport(
                    magic: entry.label,
                    versionEra: entry.era,
                    quantum: minLC,
                    pointerSize: ptrSize,
                    functionCount: nfunc,
                    fileCount: nfiles,
                    recoveredFunctionNames: recoveredNames
                )
            }
        }
        return nil
    }

    // MARK: - Rust Parsing & Demangling

    static func parseRustMetadata(in data: Data) -> RustBinaryInspectionReport {
        let strings = extractPrintableStrings(in: data, minLength: 5, maxCount: 20_000)
        var rustcVersion: String?
        var rustcCommit: String?
        var panicMarkers: [String] = []
        var panicSet: Set<String> = []
        var crates: [RustCrateReference] = []
        var crateKeySet: Set<String> = []
        var demangledSymbols: [RustDemangledSymbol] = []
        var mangledSet: Set<String> = []

        let knownPanicTokens = [
            "panicked at",
            "rust_begin_unwind",
            "core::panicking",
            "std::panicking",
            "RUST_BACKTRACE"
        ]

        for str in strings {
            if rustcVersion == nil, let range = str.range(of: "rustc version ") {
                let tail = String(str[range.lowerBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                rustcVersion = String(tail.prefix(96))
            }
            if rustcCommit == nil, let range = str.range(of: "/rustc/") {
                let after = str[range.upperBound...]
                let candidate = String(after.prefix(40))
                if candidate.count == 40 && candidate.allSatisfy({ $0.isHexDigit }) {
                    rustcCommit = candidate
                }
            }
            for marker in knownPanicTokens where str.contains(marker) {
                if panicSet.insert(marker).inserted {
                    panicMarkers.append(marker)
                }
            }
            if let crateRef = extractCargoCrate(from: str) {
                let key = "\(crateRef.name)@\(crateRef.version)"
                if crateKeySet.insert(key).inserted && crates.count < 200 {
                    crates.append(crateRef)
                }
            }
            if demangledSymbols.count < 200 {
                for token in extractRustMangledTokens(from: str) {
                    if mangledSet.insert(token).inserted, let demangled = demangleRustSymbol(token) {
                        demangledSymbols.append(demangled)
                        if demangledSymbols.count >= 200 { break }
                    }
                }
            }
        }

        let detected = rustcVersion != nil || rustcCommit != nil || !panicMarkers.isEmpty || !crates.isEmpty || !demangledSymbols.isEmpty
        return RustBinaryInspectionReport(
            detected: detected,
            rustcVersion: rustcVersion,
            rustcCommit: rustcCommit,
            panicMarkers: panicMarkers.sorted(),
            crates: crates.sorted { ($0.name, $0.version) < ($1.name, $1.version) },
            demangledSymbols: demangledSymbols,
            warnings: []
        )
    }

    static func demangleRustSymbol(_ rawSymbol: String) -> RustDemangledSymbol? {
        let symbol = rawSymbol.hasPrefix("__ZN") || rawSymbol.hasPrefix("__R")
            ? String(rawSymbol.dropFirst())
            : rawSymbol

        if symbol.hasPrefix("_ZN") && symbol.hasSuffix("E") {
            if let decoded = demangleRustLegacy(symbol) {
                return RustDemangledSymbol(mangled: rawSymbol, demangled: decoded, scheme: "legacy")
            }
        }
        if symbol.hasPrefix("_R") {
            if let decoded = demangleRustV0(symbol) {
                return RustDemangledSymbol(mangled: rawSymbol, demangled: decoded, scheme: "v0")
            }
        }
        return nil
    }

    private static func demangleRustLegacy(_ symbol: String) -> String? {
        let chars = Array(symbol)
        var idx = 3 // skip "_ZN"
        var components: [String] = []
        while idx < chars.count - 1 {
            var len = 0
            var digits = 0
            while idx < chars.count - 1, let d = chars[idx].wholeNumberValue {
                len = len * 10 + d
                idx += 1
                digits += 1
                if digits > 6 { return nil }
            }
            guard digits > 0, len > 0, idx + len <= chars.count - 1 else { return nil }
            let part = String(chars[idx..<(idx + len)])
            idx += len
            components.append(unescapeRustLegacyPart(part))
        }
        guard idx == chars.count - 1, chars[idx] == "E", !components.isEmpty else { return nil }
        // Require Rust legacy hash suffix (17h<16 hex>) to avoid false positives on plain C++ Itanium symbols
        guard let last = components.last, last.count == 17, last.hasPrefix("h"),
              last.dropFirst().allSatisfy({ $0.isHexDigit }) else {
            return nil
        }
        components.removeLast()
        guard !components.isEmpty else { return nil }
        return components.joined(separator: "::")
    }

    private static func unescapeRustLegacyPart(_ part: String) -> String {
        part
            .replacingOccurrences(of: "$LT$", with: "<")
            .replacingOccurrences(of: "$GT$", with: ">")
            .replacingOccurrences(of: "$C$", with: ",")
            .replacingOccurrences(of: "$SP$", with: "@")
            .replacingOccurrences(of: "$BP$", with: "*")
            .replacingOccurrences(of: "$RF$", with: "&")
            .replacingOccurrences(of: "$u20$", with: " ")
            .replacingOccurrences(of: "$u27$", with: "'")
            .replacingOccurrences(of: "$u7b$", with: "{")
            .replacingOccurrences(of: "$u7d$", with: "}")
            .replacingOccurrences(of: "..", with: "::")
    }

    private static func demangleRustV0(_ symbol: String) -> String? {
        // Basic safe Rust v0 path demangler for _RNv... / _RC...
        let chars = Array(symbol)
        guard chars.count >= 5, chars[0] == "_", chars[1] == "R" else { return nil }
        var idx = 2
        var parts: [String] = []
        var steps = 0
        while idx < chars.count && steps < 64 {
            steps += 1
            let ch = chars[idx]
            if ch == "N" {
                // Namespace: N <ns-tag> <path> <ident>
                idx += 2 // skip N and ns tag ('v', 't', 'c', etc.)
                continue
            } else if ch == "C" {
                idx += 1 // crate root
                if idx < chars.count && chars[idx] == "s" {
                    // skip disambiguator base-62 ending in '_'
                    idx += 1
                    while idx < chars.count && chars[idx] != "_" { idx += 1 }
                    if idx < chars.count { idx += 1 }
                }
            }
            // Parse length-prefixed identifier
            if idx < chars.count, chars[idx].isNumber {
                var len = 0
                var digits = 0
                while idx < chars.count, let d = chars[idx].wholeNumberValue {
                    len = len * 10 + d
                    idx += 1
                    digits += 1
                    if digits > 6 { return nil }
                }
                if idx < chars.count && chars[idx] == "_" { idx += 1 }
                guard len > 0, idx + len <= chars.count else { break }
                let ident = String(chars[idx..<(idx + len)])
                idx += len
                if ident.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") }) {
                    parts.append(ident)
                }
            } else {
                break
            }
        }
        guard parts.count >= 2 else { return nil }
        return parts.joined(separator: "::")
    }

    // MARK: - Low-Level Helpers

    private static func readUVarintString(in data: Data, at offset: Int, maxLength: Int) -> (String, Int)? {
        var value: UInt64 = 0
        var shift: UInt64 = 0
        var idx = offset
        while idx < data.count && shift < 64 {
            let b = data[idx]
            idx += 1
            value |= UInt64(b & 0x7f) << shift
            if (b & 0x80) == 0 {
                let len = Int(value)
                guard len >= 0, len <= maxLength, idx + len <= data.count else { return nil }
                let slice = data[idx..<(idx + len)]
                guard let str = String(data: slice, encoding: .utf8) else { return nil }
                return (str, idx + len)
            }
            shift += 7
        }
        return nil
    }

    private static func stripGoModInfoSentinel(_ raw: String) -> String {
        // Go wraps modinfo in 16-byte start/end sentinels when embedded
        if raw.count >= 32 {
            let trimmed = raw.trimmingCharacters(in: .controlCharacters)
            return trimmed
        }
        return raw
    }

    private static func readUIntPtrLE(in data: Data, at offset: Int, ptrSize: Int) -> Int? {
        guard offset + ptrSize <= data.count else { return nil }
        var val: UInt64 = 0
        for i in 0..<ptrSize {
            val |= UInt64(data[offset + i]) << UInt64(i * 8)
        }
        return Int(truncatingIfNeeded: val)
    }

    private static func readNullTerminatedNames(
        in data: Data,
        start: Int,
        maxCount: Int,
        maxScanBytes: Int
    ) -> [String] {
        var results: [String] = []
        var cursor = start
        let limit = min(data.count, start + maxScanBytes)
        while cursor < limit && results.count < maxCount {
            var end = cursor
            while end < limit && data[end] != 0 { end += 1 }
            if end > cursor {
                if let name = String(data: data[cursor..<end], encoding: .utf8),
                   name.count >= 2 && name.count <= 256,
                   name.allSatisfy({ $0.isASCII && ($0.asciiValue ?? 0) >= 0x20 && ($0.asciiValue ?? 0) <= 0x7e }) {
                    results.append(name)
                }
            }
            cursor = end + 1
        }
        return results
    }

    private static func extractPrintableStrings(in data: Data, minLength: Int, maxCount: Int) -> [String] {
        var results: [String] = []
        var current: [UInt8] = []
        current.reserveCapacity(128)
        for byte in data {
            if byte >= 0x20 && byte <= 0x7e {
                current.append(byte)
                if current.count > 1024 {
                    if let s = String(bytes: current, encoding: .utf8) { results.append(s) }
                    current.removeAll(keepingCapacity: true)
                    if results.count >= maxCount { break }
                }
            } else {
                if current.count >= minLength, let s = String(bytes: current, encoding: .utf8) {
                    results.append(s)
                    if results.count >= maxCount { break }
                }
                current.removeAll(keepingCapacity: true)
            }
        }
        if results.count < maxCount && current.count >= minLength, let s = String(bytes: current, encoding: .utf8) {
            results.append(s)
        }
        return results
    }

    private static func extractCargoCrate(from line: String) -> RustCrateReference? {
        guard let marker = line.range(of: ".cargo/registry/src/") else { return nil }
        let after = String(line[marker.upperBound...])
        let parts = after.split(separator: "/").map(String.init)
        guard parts.count >= 2 else { return nil }
        let crateDir = parts[1] // e.g., "serde-1.0.210"
        guard let dash = crateDir.lastIndex(of: "-") else { return nil }
        let name = String(crateDir[..<dash])
        let version = String(crateDir[crateDir.index(after: dash)...])
        guard !name.isEmpty, let first = version.first, first.isNumber else { return nil }
        return RustCrateReference(name: name, version: version, sourcePath: String(after.prefix(160)))
    }

    private static func extractRustMangledTokens(from line: String) -> [String] {
        let separators = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\"'(),;[]{}"))
        return line.components(separatedBy: separators).filter { token in
            token.count >= 8 && (
                token.hasPrefix("_ZN") || token.hasPrefix("__ZN") ||
                token.hasPrefix("_RN") || token.hasPrefix("__RN")
            )
        }
    }
}
