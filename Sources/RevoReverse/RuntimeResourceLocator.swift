import Foundation

/// Resolves bundled app resources first, then falls back to repository-relative paths
/// discovered from `UNBIN_REPO_ROOT`, the current working directory, or executable ancestors.
/// Avoids compile-time source path macros so developer machine absolute paths are never embedded in release binaries.
enum RuntimeResourceLocator {
    static func resolve(
        bundledRelativePath: String,
        sourceRelativePath: String,
        requireReadable: Bool = false
    ) -> URL? {
        let fm = FileManager.default
        let matches: (URL) -> Bool = { url in
            requireReadable ? fm.isReadableFile(atPath: url.path) : fm.fileExists(atPath: url.path)
        }

        if let bundled = Bundle.main.resourceURL?.appendingPathComponent(bundledRelativePath),
           matches(bundled) {
            return bundled
        }

        for root in candidateRepositoryRoots() {
            let candidate = root.appendingPathComponent(sourceRelativePath)
            if matches(candidate) {
                return candidate
            }
        }

        return nil
    }

    static func resolveOrFallback(
        bundledRelativePath: String,
        sourceRelativePath: String,
        requireReadable: Bool = false
    ) -> URL {
        if let resolved = resolve(
            bundledRelativePath: bundledRelativePath,
            sourceRelativePath: sourceRelativePath,
            requireReadable: requireReadable
        ) {
            return resolved
        }
        return URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent(sourceRelativePath)
    }

    private static func candidateRepositoryRoots() -> [URL] {
        var roots: [URL] = []
        var seen = Set<String>()

        func appendAncestors(of start: URL, maxDepth: Int = 8) {
            var current = start.standardizedFileURL
            for _ in 0...maxDepth {
                let path = current.path
                if seen.insert(path).inserted {
                    roots.append(current)
                }
                let parent = current.deletingLastPathComponent()
                if parent.path == current.path {
                    break
                }
                current = parent
            }
        }

        if let envRoot = ProcessInfo.processInfo.environment["UNBIN_REPO_ROOT"]?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !envRoot.isEmpty {
            appendAncestors(of: URL(fileURLWithPath: envRoot), maxDepth: 2)
        }

        appendAncestors(of: URL(fileURLWithPath: FileManager.default.currentDirectoryPath))
        appendAncestors(of: Bundle.main.bundleURL)
        if let executableURL = Bundle.main.executableURL {
            appendAncestors(of: executableURL.deletingLastPathComponent())
        }
        return roots
    }
}
