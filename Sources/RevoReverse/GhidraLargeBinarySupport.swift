import CryptoKit
import Foundation

/// Large-binary performance & caching helpers for Ghidra exports:
/// - Depth-derived `functionLimit` (`.quick`: 3k, `.standard`: 8k, `.deep`: 20k)
/// - Manifest-backed `source-like/` verification (eliminates 15k file reads on cache hits)
/// - Bounded LRU `GhidraResultCache` actor (eliminates repeated 60+ MB `functions.json` decodes)
enum GhidraLargeBinarySupport {
    struct SourceLikeManifest: Codable, Equatable, Sendable {
        var schemaVersion: Int
        var binarySHA256: String
        var decompiledCount: Int
        var functionsDigest: String
    }

    static let manifestFileName = ".source-like-manifest.json"

    static func functionLimit(for depth: StudyDepth) -> Int {
        switch depth {
        case .quick: return 3_000
        case .standard: return 8_000
        case .deep: return 20_000
        }
    }

    static func computeSourceLikeDigest(_ result: GhidraResult) -> (count: Int, digest: String) {
        var hasher = SHA256()
        var count = 0
        for (index, function) in result.functions.enumerated() where function.decompilationStatus == "decompiled" {
            count += 1
            let line = "\(index)|\(function.imageRelativeOffset)|\(function.pseudocode.utf8.count)\n"
            hasher.update(data: Data(line.utf8))
        }
        let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        return (count, digest)
    }

    static func writeSourceLikeFiles(
        _ result: GhidraResult,
        in outputDirectory: URL,
        cancellationToken: ProcessCancellationToken? = nil
    ) throws {
        let sourceDirectory = outputDirectory.appendingPathComponent("source-like", isDirectory: true)
        try? FileManager.default.removeItem(at: sourceDirectory)
        try FileManager.default.createDirectory(at: sourceDirectory, withIntermediateDirectories: true)

        for (index, function) in result.functions.enumerated() where function.decompilationStatus == "decompiled" {
            if index % 256 == 0, cancellationToken?.isCancelled == true || Task.isCancelled {
                throw ProcessRunnerError.cancelled
            }
            let name = String(format: "%05d-%@.c", index, function.imageRelativeOffset.replacingOccurrences(of: "0x", with: ""))
            try function.pseudocode.write(to: sourceDirectory.appendingPathComponent(name), atomically: true, encoding: .utf8)
        }
        try writeManifest(for: result, in: outputDirectory)
    }

    static func restoreSourceLikeFiles(
        _ result: GhidraResult,
        in outputDirectory: URL,
        cancellationToken: ProcessCancellationToken? = nil
    ) throws {
        if cancellationToken?.isCancelled == true || Task.isCancelled {
            throw ProcessRunnerError.cancelled
        }
        let sourceDirectory = outputDirectory.appendingPathComponent("source-like", isDirectory: true)
        let manifestURL = outputDirectory.appendingPathComponent(manifestFileName)
        let (expectedCount, expectedDigest) = computeSourceLikeDigest(result)

        if FileManager.default.fileExists(atPath: sourceDirectory.path) {
            let values = try sourceDirectory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            guard values.isDirectory == true, values.isSymbolicLink != true else {
                throw NSError(domain: "unbin.Ghidra", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: UnbinL10n.t(
                        "Saved source-like path is not a safe directory; Ghidra output kept.",
                        "已保存的 source-like 路径不是安全目录；Ghidra 结果已保留。"
                    )
                ])
            }
            if FileManager.default.fileExists(atPath: manifestURL.path),
               let manifestData = try? Data(contentsOf: manifestURL),
               let manifest = try? JSONDecoder.revo.decode(SourceLikeManifest.self, from: manifestData),
               manifest.schemaVersion == 1,
               manifest.binarySHA256 == result.sha256,
               manifest.decompiledCount == expectedCount,
               manifest.functionsDigest == expectedDigest,
               let entries = try? FileManager.default.contentsOfDirectory(atPath: sourceDirectory.path),
               entries.filter({ $0.hasSuffix(".c") }).count == expectedCount {
                return
            }
        } else {
            try FileManager.default.createDirectory(at: sourceDirectory, withIntermediateDirectories: false)
        }

        for (index, function) in result.functions.enumerated() where function.decompilationStatus == "decompiled" {
            if index % 256 == 0, cancellationToken?.isCancelled == true || Task.isCancelled {
                throw ProcessRunnerError.cancelled
            }
            let name = String(format: "%05d-%@.c", index, function.imageRelativeOffset.replacingOccurrences(of: "0x", with: ""))
            let destination = sourceDirectory.appendingPathComponent(name)
            let expected = Data(function.pseudocode.utf8)
            if FileManager.default.fileExists(atPath: destination.path) {
                let values = try destination.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
                guard values.isRegularFile == true, values.isSymbolicLink != true,
                      try Data(contentsOf: destination) == expected else {
                    throw NSError(domain: "unbin.Ghidra", code: 1, userInfo: [
                        NSLocalizedDescriptionKey: UnbinL10n.t(
                            "Saved source-like file mismatches Ghidra output; existing file kept.",
                            "已保存的 source-like 文件与 Ghidra 结果不一致；原文件已保留。"
                        )
                    ])
                }
                continue
            }
            let temporary = outputDirectory.appendingPathComponent(".source-like-recovery-\(UUID().uuidString).tmp")
            defer { try? FileManager.default.removeItem(at: temporary) }
            try expected.write(to: temporary, options: .atomic)
            do {
                try FileManager.default.moveItem(at: temporary, to: destination)
            } catch {
                if FileManager.default.fileExists(atPath: destination.path),
                   (try? Data(contentsOf: destination)) == expected {
                    continue
                }
                throw error
            }
        }
        try writeManifest(for: result, in: outputDirectory)
    }

    private static func writeManifest(for result: GhidraResult, in outputDirectory: URL) throws {
        let (count, digest) = computeSourceLikeDigest(result)
        let manifest = SourceLikeManifest(
            schemaVersion: 1,
            binarySHA256: result.sha256,
            decompiledCount: count,
            functionsDigest: digest
        )
        let data = try JSONEncoder.revo.encode(manifest)
        try data.write(to: outputDirectory.appendingPathComponent(manifestFileName), options: .atomic)
    }
}

/// Bounded LRU in-memory cache of decoded `GhidraResult` objects keyed by `(path, fileSize, modifiedAt)`.
actor GhidraResultCache {
    static let shared = GhidraResultCache(maxEntries: 4)

    private struct CacheEntry: Sendable {
        let path: String
        let fileSize: Int
        let modifiedAt: Date?
        let result: GhidraResult
    }

    private let maxEntries: Int
    private var entries: [String: CacheEntry] = [:]
    private var lruOrder: [String] = []

    init(maxEntries: Int = 4) {
        self.maxEntries = max(1, maxEntries)
    }

    func load(from url: URL) throws -> GhidraResult {
        let standardized = url.standardizedFileURL
        let path = standardized.path
        let attrs = try FileManager.default.attributesOfItem(atPath: path)
        let fileSize = attrs[.size] as? Int ?? 0
        let modifiedAt = attrs[.modificationDate] as? Date

        if let cached = entries[path],
           cached.fileSize == fileSize,
           cached.modifiedAt == modifiedAt {
            touch(path)
            return cached.result
        }

        let values = try standardized.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true,
              let size = values.fileSize, size > 0, size <= 128 * 1_024 * 1_024 else {
            throw NSError(domain: "unbin.Ghidra", code: 1, userInfo: [
                NSLocalizedDescriptionKey: UnbinL10n.t(
                    "Ghidra functions.json is invalid or exceeds 128 MiB limit.",
                    "Ghidra functions.json 无效或超过 128 MiB 上限。"
                )
            ])
        }

        let data = try Data(contentsOf: standardized, options: [.mappedIfSafe])
        let decoded = try JSONDecoder.revo.decode(GhidraResult.self, from: data)
        entries[path] = CacheEntry(path: path, fileSize: fileSize, modifiedAt: modifiedAt, result: decoded)
        touch(path)
        evictIfNeeded()
        return decoded
    }

    func invalidate(url: URL) {
        let path = url.standardizedFileURL.path
        entries.removeValue(forKey: path)
        lruOrder.removeAll { $0 == path }
    }

    func clear() {
        entries.removeAll()
        lruOrder.removeAll()
    }

    private func touch(_ path: String) {
        lruOrder.removeAll { $0 == path }
        lruOrder.append(path)
    }

    private func evictIfNeeded() {
        while entries.count > maxEntries, !lruOrder.isEmpty {
            let oldest = lruOrder.removeFirst()
            entries.removeValue(forKey: oldest)
        }
    }
}
