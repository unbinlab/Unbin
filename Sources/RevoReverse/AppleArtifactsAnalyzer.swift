import Foundation

// MARK: - Apple Artifacts Static Analyzer (.ips crash, NSKeyedArchiver, Mach-O @rpath dylib resolution)

public enum AppleArtifactAnalyzerError: Error, LocalizedError, Equatable {
    case fileUnreadable(String)
    case invalidIPSFormat(String)
    case invalidKeyedArchive(String)
    case invalidMachO(String)
    case unsupportedArtifact(String)

    public var errorDescription: String? {
        switch self {
        case .fileUnreadable(let msg): return "Apple artifact unreadable: \(msg)"
        case .invalidIPSFormat(let msg): return "Invalid Apple IPS crash report: \(msg)"
        case .invalidKeyedArchive(let msg): return "Invalid NSKeyedArchiver plist: \(msg)"
        case .invalidMachO(let msg): return "Invalid Mach-O binary for dylib resolution: \(msg)"
        case .unsupportedArtifact(let msg): return "Unsupported Apple artifact: \(msg)"
        }
    }
}

// MARK: - 1. Apple IPS Crash Report Models

public struct AppleIPSUsedImage: Codable, Equatable, Sendable {
    public let index: Int
    public let name: String
    public let path: String?
    public let uuid: String?
    public let baseAddress: String
    public let size: UInt64?
    public let arch: String?
}

public struct AppleIPSStackFrame: Codable, Equatable, Sendable {
    public let frameIndex: Int
    public let imageIndex: Int
    public let imageName: String
    public let imageUUID: String?
    public let imageOffset: UInt64
    public let symbol: String?
    public let symbolLocation: UInt64?
}

public struct AppleIPSCrashReport: Codable, Equatable, Sendable {
    public let schemaVersion: String
    public let analyzerID: String
    public let sourcePath: String
    public let nonExecutionGuarantee: Bool
    public let appName: String?
    public let appVersion: String?
    public let bugType: String?
    public let incidentID: String?
    public let osVersion: String?
    public let procName: String?
    public let cpuType: String?
    public let exceptionType: String?
    public let exceptionSubtype: String?
    public let exceptionSignal: String?
    public let terminationNamespace: String?
    public let terminationIndicator: String?
    public let faultingThreadIndex: Int?
    public let threadCount: Int
    public let usedImageCount: Int
    public let faultingThreadFrames: [AppleIPSStackFrame]
    public let usedImages: [AppleIPSUsedImage]
    public let warnings: [String]
}

// MARK: - 2. NSKeyedArchiver Models

public struct AppleKeyedArchiveReport: Codable, Equatable, Sendable {
    public let schemaVersion: String
    public let analyzerID: String
    public let sourcePath: String
    public let nonExecutionGuarantee: Bool
    public let archiver: String
    public let archiveVersion: Int
    public let objectCount: Int
    public let archivedClasses: [String]
    public let topLevelKeys: [String]
    public let extractedStrings: [String]
    public let resolvedRootSummary: [String: String]
    public let cycleDetected: Bool
    public let depthTruncated: Bool
    public let warnings: [String]
}

// MARK: - 3. Mach-O Dylib Resolution Models

public enum DylibResolutionStatus: String, Codable, Equatable, Sendable {
    case resolvedOnDisk = "resolved_on_disk"
    case systemDyldSharedCache = "system_dyld_shared_cache"
    case unresolved = "unresolved"
}

public struct DylibResolutionEntry: Codable, Equatable, Sendable {
    public let installName: String
    public let loadKind: String
    public let status: DylibResolutionStatus
    public let resolvedPath: String?
    public let candidatePathsChecked: [String]
}

public struct AppleDylibResolutionReport: Codable, Equatable, Sendable {
    public let schemaVersion: String
    public let analyzerID: String
    public let sourcePath: String
    public let nonExecutionGuarantee: Bool
    public let rpaths: [String]
    public let dylibCount: Int
    public let resolvedCount: Int
    public let systemCacheCount: Int
    public let unresolvedCount: Int
    public let entries: [DylibResolutionEntry]
    public let warnings: [String]
}

// MARK: - Unified Envelope

public struct AppleArtifactInspectionReport: Codable, Equatable, Sendable {
    public let schemaVersion: String
    public let artifactKind: String
    public let ipsCrash: AppleIPSCrashReport?
    public let keyedArchive: AppleKeyedArchiveReport?
    public let dylibResolution: AppleDylibResolutionReport?
}

// MARK: - Analyzer Implementation

public enum AppleArtifactsAnalyzer {
    public static let schemaVersion = "unbin.apple-artifacts.v1"
    public static let analyzerID = "unbin.builtin.apple-artifacts-static/1.0"
    private static let maxDecodeDepth = 16
    private static let maxExtractedStrings = 200
    private static let maxUsedImagesReturned = 128

    // MARK: Auto-dispatch

    public static func inspect(url: URL, kind: String = "auto") throws -> AppleArtifactInspectionReport {
        switch kind.lowercased() {
        case "ips_crash", "ips":
            return AppleArtifactInspectionReport(
                schemaVersion: schemaVersion,
                artifactKind: "ips_crash",
                ipsCrash: try inspectIPSCrash(at: url),
                keyedArchive: nil,
                dylibResolution: nil
            )
        case "keyed_archive", "nib", "plist":
            return AppleArtifactInspectionReport(
                schemaVersion: schemaVersion,
                artifactKind: "keyed_archive",
                ipsCrash: nil,
                keyedArchive: try inspectKeyedArchive(at: url),
                dylibResolution: nil
            )
        case "dylib_resolution", "rpath", "macho":
            return AppleArtifactInspectionReport(
                schemaVersion: schemaVersion,
                artifactKind: "dylib_resolution",
                ipsCrash: nil,
                keyedArchive: nil,
                dylibResolution: try traceDylibResolution(at: url)
            )
        case "auto":
            let ext = url.pathExtension.lowercased()
            if ext == "ips" {
                return try inspect(url: url, kind: "ips_crash")
            }
            if ["plist", "nib", "archive"].contains(ext) {
                return try inspect(url: url, kind: "keyed_archive")
            }
            if isMachOBinary(at: url) {
                return try inspect(url: url, kind: "dylib_resolution")
            }
            if let ips = try? inspectIPSCrash(at: url) {
                return AppleArtifactInspectionReport(
                    schemaVersion: schemaVersion,
                    artifactKind: "ips_crash",
                    ipsCrash: ips,
                    keyedArchive: nil,
                    dylibResolution: nil
                )
            }
            if let keyed = try? inspectKeyedArchive(at: url) {
                return AppleArtifactInspectionReport(
                    schemaVersion: schemaVersion,
                    artifactKind: "keyed_archive",
                    ipsCrash: nil,
                    keyedArchive: keyed,
                    dylibResolution: nil
                )
            }
            throw AppleArtifactAnalyzerError.unsupportedArtifact("File '\(url.lastPathComponent)' is not a recognized .ips crash report, NSKeyedArchiver plist, or Mach-O binary.")
        default:
            throw AppleArtifactAnalyzerError.unsupportedArtifact("Unknown artifact_kind '\(kind)'. Expected auto, ips_crash, keyed_archive, or dylib_resolution.")
        }
    }

    // MARK: 1. Apple IPS Crash Report Parser

    public static func inspectIPSCrash(at url: URL) throws -> AppleIPSCrashReport {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            throw AppleArtifactAnalyzerError.fileUnreadable(url.path)
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw AppleArtifactAnalyzerError.invalidIPSFormat("Empty file.")
        }

        // IPS format: line 1 is JSON header, remaining lines form JSON body.
        guard let newlineIdx = trimmed.firstIndex(of: "\n") else {
            throw AppleArtifactAnalyzerError.invalidIPSFormat("Missing two-part IPS header/body separator.")
        }
        let headerStr = String(trimmed[..<newlineIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
        let bodyStr = String(trimmed[trimmed.index(after: newlineIdx)...]).trimmingCharacters(in: .whitespacesAndNewlines)

        guard let headerData = headerStr.data(using: .utf8),
              let bodyData = bodyStr.data(using: .utf8),
              let headerObj = try? JSONSerialization.jsonObject(with: headerData) as? [String: Any],
              let bodyObj = try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any] else {
            throw AppleArtifactAnalyzerError.invalidIPSFormat("Header or body is not valid JSON object.")
        }

        // Validate minimal IPS markers
        let hasIPSMarker = headerObj["bug_type"] != nil || headerObj["app_name"] != nil || bodyObj["usedImages"] != nil || bodyObj["threads"] != nil
        guard hasIPSMarker else {
            throw AppleArtifactAnalyzerError.invalidIPSFormat("JSON does not contain Apple IPS crash metadata.")
        }

        let rawImages = bodyObj["usedImages"] as? [[String: Any]] ?? []
        var parsedImages: [AppleIPSUsedImage] = []
        parsedImages.reserveCapacity(min(rawImages.count, maxUsedImagesReturned))
        for (idx, img) in rawImages.enumerated() {
            let name = (img["name"] as? String) ?? ((img["path"] as? String).map { URL(fileURLWithPath: $0).lastPathComponent }) ?? "<unknown>"
            let baseVal = (img["base"] as? NSNumber)?.uint64Value ?? 0
            let sizeVal = (img["size"] as? NSNumber)?.uint64Value
            parsedImages.append(AppleIPSUsedImage(
                index: idx,
                name: name,
                path: img["path"] as? String,
                uuid: img["uuid"] as? String,
                baseAddress: String(format: "0x%llx", baseVal),
                size: sizeVal,
                arch: img["arch"] as? String
            ))
        }

        let threads = bodyObj["threads"] as? [[String: Any]] ?? []
        let faultingIdx = (bodyObj["faultingThread"] as? NSNumber)?.intValue
        var faultingFrames: [AppleIPSStackFrame] = []
        var warnings: [String] = []

        if let fIdx = faultingIdx, fIdx >= 0, fIdx < threads.count {
            let frames = threads[fIdx]["frames"] as? [[String: Any]] ?? []
            for (frameIdx, frame) in frames.enumerated() {
                let imageIdx = (frame["imageIndex"] as? NSNumber)?.intValue ?? -1
                let imageOffset = (frame["imageOffset"] as? NSNumber)?.uint64Value ?? 0
                let matchedImg = (imageIdx >= 0 && imageIdx < parsedImages.count) ? parsedImages[imageIdx] : nil
                faultingFrames.append(AppleIPSStackFrame(
                    frameIndex: frameIdx,
                    imageIndex: imageIdx,
                    imageName: matchedImg?.name ?? "<image-\(imageIdx)>",
                    imageUUID: matchedImg?.uuid,
                    imageOffset: imageOffset,
                    symbol: frame["symbol"] as? String,
                    symbolLocation: (frame["symbolLocation"] as? NSNumber)?.uint64Value
                ))
            }
        } else if faultingIdx != nil {
            warnings.append("faultingThread index out of bounds for threads array.")
        }

        let exception = bodyObj["exception"] as? [String: Any]
        let termination = bodyObj["termination"] as? [String: Any]
        let osVersion = (headerObj["os_version"] as? String)
            ?? ((bodyObj["osVersion"] as? [String: Any])?["train"] as? String)

        if parsedImages.count > maxUsedImagesReturned {
            warnings.append("usedImages truncated from \(parsedImages.count) to \(maxUsedImagesReturned) entries.")
        }

        return AppleIPSCrashReport(
            schemaVersion: schemaVersion,
            analyzerID: analyzerID,
            sourcePath: url.path,
            nonExecutionGuarantee: true,
            appName: headerObj["app_name"] as? String,
            appVersion: headerObj["app_version"] as? String,
            bugType: headerObj["bug_type"] as? String,
            incidentID: (headerObj["incident_id"] as? String) ?? (bodyObj["incident"] as? String),
            osVersion: osVersion,
            procName: bodyObj["procName"] as? String,
            cpuType: bodyObj["cpuType"] as? String,
            exceptionType: exception?["type"] as? String,
            exceptionSubtype: exception?["subtype"] as? String,
            exceptionSignal: exception?["signal"] as? String,
            terminationNamespace: termination?["namespace"] as? String,
            terminationIndicator: termination?["indicator"] as? String,
            faultingThreadIndex: faultingIdx,
            threadCount: threads.count,
            usedImageCount: rawImages.count,
            faultingThreadFrames: faultingFrames,
            usedImages: Array(parsedImages.prefix(maxUsedImagesReturned)),
            warnings: warnings
        )
    }

    // MARK: 2. NSKeyedArchiver Safe Read-Only Decoder

    public static func inspectKeyedArchive(at url: URL) throws -> AppleKeyedArchiveReport {
        guard let data = try? Data(contentsOf: url), !data.isEmpty else {
            throw AppleArtifactAnalyzerError.fileUnreadable(url.path)
        }
        var format = PropertyListSerialization.PropertyListFormat.binary
        guard let rawPlist = try? PropertyListSerialization.propertyList(from: data, options: [], format: &format),
              let rootDict = rawPlist as? [String: Any] else {
            throw AppleArtifactAnalyzerError.invalidKeyedArchive("Not a valid binary or XML property list.")
        }
        guard let archiver = rootDict["$archiver"] as? String, archiver == "NSKeyedArchiver" else {
            throw AppleArtifactAnalyzerError.invalidKeyedArchive("Missing '$archiver == NSKeyedArchiver' marker.")
        }
        guard let objects = rootDict["$objects"] as? [Any] else {
            throw AppleArtifactAnalyzerError.invalidKeyedArchive("Missing '$objects' array.")
        }
        let version = (rootDict["$version"] as? NSNumber)?.intValue ?? 0
        let top = rootDict["$top"] as? [String: Any] ?? [:]

        var classSet = Set<String>()
        var extractedStrings: [String] = []
        for obj in objects {
            if let str = obj as? String, str != "$null", !str.isEmpty {
                if extractedStrings.count < maxExtractedStrings {
                    extractedStrings.append(str)
                }
            } else if let dict = obj as? [String: Any] {
                if let cls = dict["$classname"] as? String {
                    classSet.insert(cls)
                }
                if let classes = dict["$classes"] as? [String] {
                    for c in classes { classSet.insert(c) }
                }
            }
        }

        var cycleDetected = false
        var depthTruncated = false
        var resolvedRootSummary: [String: String] = [:]
        for key in top.keys.sorted() {
            if let val = top[key] {
                resolvedRootSummary[key] = summarizeKeyedValue(
                    val,
                    objects: objects,
                    depth: 0,
                    visiting: [],
                    cycleDetected: &cycleDetected,
                    depthTruncated: &depthTruncated
                )
            }
        }

        var warnings: [String] = []
        if cycleDetected { warnings.append("Object graph cycle detected and broken safely.") }
        if depthTruncated { warnings.append("Object graph depth exceeded \(maxDecodeDepth) and was truncated.") }

        return AppleKeyedArchiveReport(
            schemaVersion: schemaVersion,
            analyzerID: analyzerID,
            sourcePath: url.path,
            nonExecutionGuarantee: true,
            archiver: archiver,
            archiveVersion: version,
            objectCount: objects.count,
            archivedClasses: classSet.sorted(),
            topLevelKeys: top.keys.sorted(),
            extractedStrings: extractedStrings,
            resolvedRootSummary: resolvedRootSummary,
            cycleDetected: cycleDetected,
            depthTruncated: depthTruncated,
            warnings: warnings
        )
    }

    private static func extractCFUID(from value: Any) -> Int? {
        if let dict = value as? [String: Any] {
            if dict.count == 1, let num = dict["CF$UID"] as? NSNumber {
                return num.intValue
            }
            return nil
        }
        if value is [Any] || value is String || value is NSNumber || value is Data {
            return nil
        }
        // PropertyListSerialization decodes binary/XML plist UIDs as CFKeyedArchiverUID (__NSCFType)
        // whose description starts with "<CFKeyedArchiverUID 0x...>{value = 1}".
        let desc = String(describing: value)
        if desc.hasPrefix("<CFKeyedArchiverUID"), let range = desc.range(of: "value = ") {
            let tail = desc[range.upperBound...]
            let digits = tail.prefix(while: { $0.isNumber })
            if let idx = Int(digits) { return idx }
        }
        return nil
    }

    private static func summarizeKeyedValue(
        _ value: Any,
        objects: [Any],
        depth: Int,
        visiting: Set<Int>,
        cycleDetected: inout Bool,
        depthTruncated: inout Bool
    ) -> String {
        if depth >= maxDecodeDepth {
            depthTruncated = true
            return "<depth-limit>"
        }
        if let uid = extractCFUID(from: value) {
            if visiting.contains(uid) {
                cycleDetected = true
                return "<cycle@\(uid)>"
            }
            guard uid >= 0, uid < objects.count else {
                return "<invalid-uid:\(uid)>"
            }
            var nextVisiting = visiting
            nextVisiting.insert(uid)
            return summarizeKeyedValue(
                objects[uid],
                objects: objects,
                depth: depth + 1,
                visiting: nextVisiting,
                cycleDetected: &cycleDetected,
                depthTruncated: &depthTruncated
            )
        }
        if let str = value as? String {
            return str == "$null" ? "null" : str
        }
        if let num = value as? NSNumber {
            return num.stringValue
        }
        if let data = value as? Data {
            return "<Data \(data.count) bytes>"
        }
        if let arr = value as? [Any] {
            let items = arr.prefix(8).map {
                summarizeKeyedValue($0, objects: objects, depth: depth + 1, visiting: visiting, cycleDetected: &cycleDetected, depthTruncated: &depthTruncated)
            }
            let suffix = arr.count > 8 ? ", ...(\(arr.count) total)" : ""
            return "[\(items.joined(separator: ", "))\(suffix)]"
        }
        if let dict = value as? [String: Any] {
            var classLabel = "Object"
            if let classRef = dict["$class"], let classUID = extractCFUID(from: classRef),
               classUID >= 0, classUID < objects.count,
               let classDict = objects[classUID] as? [String: Any],
               let clsName = classDict["$classname"] as? String {
                classLabel = clsName
            }
            let userKeys = dict.keys.filter { $0 != "$class" }.sorted().prefix(6)
            let pairs = userKeys.map { k -> String in
                let vSummary = summarizeKeyedValue(dict[k]!, objects: objects, depth: depth + 1, visiting: visiting, cycleDetected: &cycleDetected, depthTruncated: &depthTruncated)
                return "\(k)=\(vSummary)"
            }
            return "\(classLabel){\(pairs.joined(separator: ", "))}"
        }
        return "<\(type(of: value))>"
    }

    // MARK: 3. Pure-Swift Mach-O Dylib @rpath / @loader_path / @executable_path Resolution

    public static func isMachOBinary(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 4), header.count == 4 else { return false }
        let magic = header.withUnsafeBytes { $0.load(as: UInt32.self) }
        let known: Set<UInt32> = [0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE, 0xCAFEBABE, 0xBEBAFECA]
        return known.contains(magic)
    }

    public static func traceDylibResolution(at url: URL, executableURL: URL? = nil) throws -> AppleDylibResolutionReport {
        guard let data = try? Data(contentsOf: url), data.count >= 28 else {
            throw AppleArtifactAnalyzerError.invalidMachO("File unreadable or smaller than Mach-O header.")
        }
        let (rpaths, dylibs) = try parseMachOLoadCommands(data: data)
        let loaderDir = url.deletingLastPathComponent().path
        let execDir = (executableURL ?? url).deletingLastPathComponent().path
        let fm = FileManager.default

        var entries: [DylibResolutionEntry] = []
        var resolvedCount = 0
        var systemCacheCount = 0
        var unresolvedCount = 0

        for (installName, loadKind) in dylibs {
            var candidates: [String] = []
            if installName.hasPrefix("@rpath/") {
                let suffix = String(installName.dropFirst("@rpath/".count))
                for rp in rpaths {
                    let expandedRpath = expandLoadPathToken(rp, loaderDir: loaderDir, execDir: execDir)
                    candidates.append(URL(fileURLWithPath: expandedRpath).appendingPathComponent(suffix).standardized.path)
                }
            } else if installName.hasPrefix("@loader_path/") || installName.hasPrefix("@executable_path/") {
                candidates.append(expandLoadPathToken(installName, loaderDir: loaderDir, execDir: execDir))
            } else {
                candidates.append(URL(fileURLWithPath: installName).standardized.path)
            }

            if let hit = candidates.first(where: { fm.fileExists(atPath: $0) }) {
                resolvedCount += 1
                entries.append(DylibResolutionEntry(
                    installName: installName,
                    loadKind: loadKind,
                    status: .resolvedOnDisk,
                    resolvedPath: hit,
                    candidatePathsChecked: candidates
                ))
            } else if installName.hasPrefix("/usr/lib/") || installName.hasPrefix("/System/Library/") {
                systemCacheCount += 1
                entries.append(DylibResolutionEntry(
                    installName: installName,
                    loadKind: loadKind,
                    status: .systemDyldSharedCache,
                    resolvedPath: installName,
                    candidatePathsChecked: candidates
                ))
            } else {
                unresolvedCount += 1
                entries.append(DylibResolutionEntry(
                    installName: installName,
                    loadKind: loadKind,
                    status: .unresolved,
                    resolvedPath: nil,
                    candidatePathsChecked: candidates
                ))
            }
        }

        return AppleDylibResolutionReport(
            schemaVersion: schemaVersion,
            analyzerID: analyzerID,
            sourcePath: url.path,
            nonExecutionGuarantee: true,
            rpaths: rpaths,
            dylibCount: entries.count,
            resolvedCount: resolvedCount,
            systemCacheCount: systemCacheCount,
            unresolvedCount: unresolvedCount,
            entries: entries,
            warnings: rpaths.isEmpty && dylibs.contains(where: { $0.0.hasPrefix("@rpath/") })
                ? ["Binary references @rpath dylibs but defines no LC_RPATH entries."]
                : []
        )
    }

    private static func expandLoadPathToken(_ path: String, loaderDir: String, execDir: String) -> String {
        if path == "@loader_path" { return loaderDir }
        if path.hasPrefix("@loader_path/") {
            let rest = String(path.dropFirst("@loader_path/".count))
            return URL(fileURLWithPath: loaderDir).appendingPathComponent(rest).standardized.path
        }
        if path == "@executable_path" { return execDir }
        if path.hasPrefix("@executable_path/") {
            let rest = String(path.dropFirst("@executable_path/".count))
            return URL(fileURLWithPath: execDir).appendingPathComponent(rest).standardized.path
        }
        return URL(fileURLWithPath: path).standardized.path
    }

    private static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        var val: UInt32 = 0
        _ = withUnsafeMutableBytes(of: &val) { data.copyBytes(to: $0, from: offset..<(offset + 4)) }
        return UInt32(littleEndian: val)
    }

    private static func readUInt32BE(_ data: Data, at offset: Int) -> UInt32 {
        var val: UInt32 = 0
        _ = withUnsafeMutableBytes(of: &val) { data.copyBytes(to: $0, from: offset..<(offset + 4)) }
        return UInt32(bigEndian: val)
    }

    private static func parseMachOLoadCommands(data: Data) throws -> ([String], [(String, String)]) {
        var sliceOffset = 0
        let rawMagic = readUInt32LE(data, at: 0)
        // Fat Mach-O (0xBEBAFECA in LE == 0xCAFEBABE in BE)
        if rawMagic == 0xBEBAFECA {
            guard data.count >= 28 else { throw AppleArtifactAnalyzerError.invalidMachO("Truncated fat Mach-O header.") }
            let nfat = Int(readUInt32BE(data, at: 4))
            guard nfat > 0, 8 + nfat * 20 <= data.count else {
                throw AppleArtifactAnalyzerError.invalidMachO("Invalid fat_arch count.")
            }
            sliceOffset = Int(readUInt32BE(data, at: 8 + 8)) // first slice offset
            guard sliceOffset + 28 <= data.count else {
                throw AppleArtifactAnalyzerError.invalidMachO("Fat slice offset out of bounds.")
            }
        }

        let magic = readUInt32LE(data, at: sliceOffset)
        let headerSize: Int
        if magic == 0xFEEDFACF {
            headerSize = 32 // 64-bit LE
        } else if magic == 0xFEEDFACE {
            headerSize = 28 // 32-bit LE
        } else {
            throw AppleArtifactAnalyzerError.invalidMachO(String(format: "Unsupported Mach-O magic 0x%08x.", magic))
        }

        guard sliceOffset + headerSize <= data.count else {
            throw AppleArtifactAnalyzerError.invalidMachO("Truncated Mach-O header.")
        }
        let ncmds = Int(readUInt32LE(data, at: sliceOffset + 16))
        let sizeofcmds = Int(readUInt32LE(data, at: sliceOffset + 20))
        let cmdsStart = sliceOffset + headerSize
        guard cmdsStart + sizeofcmds <= data.count else {
            throw AppleArtifactAnalyzerError.invalidMachO("Load commands exceed file bounds.")
        }

        let lcLoadDylib: UInt32 = 0x0C
        let lcLoadWeakDylib: UInt32 = 0x80000018
        let lcReexportDylib: UInt32 = 0x8000001F
        let lcLazyLoadDylib: UInt32 = 0x20
        let lcLoadUpwardDylib: UInt32 = 0x80000023
        let lcRpath: UInt32 = 0x8000001C

        var rpaths: [String] = []
        var dylibs: [(String, String)] = []
        var cursor = cmdsStart
        let cmdsEnd = cmdsStart + sizeofcmds

        for _ in 0..<ncmds {
            guard cursor + 8 <= cmdsEnd else { break }
            let cmd = readUInt32LE(data, at: cursor)
            let cmdsize = Int(readUInt32LE(data, at: cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= cmdsEnd else { break }

            if cmd == lcRpath, cmdsize >= 12 {
                let strOffset = Int(readUInt32LE(data, at: cursor + 8))
                if let str = readCString(data, start: cursor + strOffset, limit: cursor + cmdsize) {
                    rpaths.append(str)
                }
            } else if [lcLoadDylib, lcLoadWeakDylib, lcReexportDylib, lcLazyLoadDylib, lcLoadUpwardDylib].contains(cmd),
                      cmdsize >= 24 {
                let strOffset = Int(readUInt32LE(data, at: cursor + 8))
                let kindName: String
                switch cmd {
                case lcLoadDylib: kindName = "LC_LOAD_DYLIB"
                case lcLoadWeakDylib: kindName = "LC_LOAD_WEAK_DYLIB"
                case lcReexportDylib: kindName = "LC_REEXPORT_DYLIB"
                case lcLazyLoadDylib: kindName = "LC_LAZY_LOAD_DYLIB"
                default: kindName = "LC_LOAD_UPWARD_DYLIB"
                }
                if let str = readCString(data, start: cursor + strOffset, limit: cursor + cmdsize) {
                    dylibs.append((str, kindName))
                }
            }
            cursor += cmdsize
        }

        return (rpaths, dylibs)
    }

    private static func readCString(_ data: Data, start: Int, limit: Int) -> String? {
        guard start >= 0, start < limit, limit <= data.count else { return nil }
        var end = start
        while end < limit && data[end] != 0 {
            end += 1
        }
        guard end > start else { return nil }
        return String(data: data[start..<end], encoding: .utf8)
    }
}
