import Foundation

/// Bounded collection of analytical engine artifacts associated with a project.
/// Covers Engines 1 through 5:
/// - Engine 1: Active Automata Learning (`ActiveAutomataArtifact`)
/// - Engine 2: Differential Execution (`DifferentialExecutionArtifact`)
/// - Engine 3: Dynamic Slicing (`DynamicSliceArtifact`)
/// - Engine 4: Constraint Solving (`ConstraintSolvingArtifact`)
/// - Engine 5: Bounded CEGIS Inductive Synthesis (`CEGISArtifact`)
struct AnalysisArtifacts: Sendable {
    let automata: [ActiveAutomataArtifact]
    let differentials: [DifferentialExecutionArtifact]
    let dynamicSlices: [DynamicSliceArtifact]
    let constraints: [ConstraintSolvingArtifact]
    let cegis: [CEGISArtifact]

    var isEmpty: Bool {
        automata.isEmpty && differentials.isEmpty && dynamicSlices.isEmpty
            && constraints.isEmpty && cegis.isEmpty
    }

    var totalCount: Int {
        automata.count + differentials.count + dynamicSlices.count
            + constraints.count + cegis.count
    }

    /// Finds CEGIS synthesized results matching a specific Ghidra function.
    func cegis(for function: GhidraFunction) -> [CEGISArtifact] {
        cegis.filter {
            $0.function.imageRelativeOffset == function.imageRelativeOffset
                || $0.function.name == function.name
                || $0.function.entryAddress == function.entryAddress
        }
    }

    /// Finds path constraints solved for a specific Ghidra function.
    func constraints(for function: GhidraFunction) -> [ConstraintSolvingArtifact] {
        constraints.filter {
            $0.function.imageRelativeOffset == function.imageRelativeOffset
                || $0.function.name == function.name
                || $0.function.entryAddress == function.entryAddress
        }
    }

    /// Finds dynamic slices that include the given function (as criterion or traversed event).
    func dynamicSlices(for function: GhidraFunction) -> [DynamicSliceArtifact] {
        dynamicSlices.filter { artifact in
            artifact.result.includedEvents.contains { event in
                event.functionID == function.name
                    || event.functionID == function.imageRelativeOffset
                    || event.imageRelativeOffset == function.imageRelativeOffset
                    || event.imageRelativeOffset == function.entryAddress
            }
        }
    }

    /// Finds differential executions contrasting or including the given function symbol.
    func differentials(for function: GhidraFunction) -> [DifferentialExecutionArtifact] {
        differentials.filter { artifact in
            artifact.collectionContext?.symbol == function.name
                || artifact.result.addedFunctions.contains(function.name)
                || artifact.result.removedFunctions.contains(function.name)
        }
    }

    /// Returns the total count of analytical engine findings specifically touching the given function.
    func count(for function: GhidraFunction) -> Int {
        cegis(for: function).count
            + constraints(for: function).count
            + dynamicSlices(for: function).count
            + differentials(for: function).count
    }

    /// Loads artifacts safely from the project directory with bounds checking (<= 64 MiB).
    static func load(projectDirectory: URL) -> AnalysisArtifacts {
        let base = projectDirectory.standardizedFileURL
        let automata = loadArtifacts(in: base.appendingPathComponent("Analysis/ActiveAutomata", isDirectory: true),
                                    as: ActiveAutomataArtifact.self)
        let differentials = loadArtifacts(in: base.appendingPathComponent("Analysis/DifferentialExecution", isDirectory: true),
                                         as: DifferentialExecutionArtifact.self)
        let dynamicSlices = loadArtifacts(in: base.appendingPathComponent("Analysis/DynamicSlicing", isDirectory: true),
                                         as: DynamicSliceArtifact.self)
        let constraints = loadArtifacts(in: base.appendingPathComponent("Analysis/ConstraintSolving", isDirectory: true),
                                       as: ConstraintSolvingArtifact.self)
        let cegis = loadArtifacts(in: base.appendingPathComponent("Analysis/CEGIS", isDirectory: true),
                                 as: CEGISArtifact.self)

        return AnalysisArtifacts(
            automata: automata,
            differentials: differentials,
            dynamicSlices: dynamicSlices,
            constraints: constraints,
            cegis: cegis
        )
    }

    private static func loadArtifacts<T: Decodable>(
        in directory: URL,
        as type: T.Type,
        maxFileSize: Int = 64 * 1024 * 1024
    ) -> [T] {
        guard FileManager.default.fileExists(atPath: directory.path) else { return [] }
        guard let enumerator = FileManager.default.enumerator(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else { return [] }

        var results: [T] = []
        for case let fileURL as URL in enumerator where fileURL.pathExtension.lowercased() == "json" {
            guard let values = try? fileURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
                  values.isRegularFile == true,
                  let size = values.fileSize,
                  size <= maxFileSize else {
                continue
            }
            guard let data = try? Data(contentsOf: fileURL, options: [.mappedIfSafe]) else {
                continue
            }
            if let decoded = try? JSONDecoder.revo.decode(T.self, from: data) {
                results.append(decoded)
            }
        }
        return results
    }
}

/// Actor caching the parsed analytical engine artifacts per project directory
/// with bounded capacity and LRU eviction.
actor AnalysisArtifactsCache {
    static let defaultMaxEntries = 8
    static let shared = AnalysisArtifactsCache()

    private struct CacheEntry {
        let path: String
        let latestModificationDate: Date?
        let artifacts: AnalysisArtifacts
    }

    private let maxEntries: Int
    private var entries: [String: CacheEntry] = [:]
    private var accessOrder: [String] = []

    init(maxEntries: Int = AnalysisArtifactsCache.defaultMaxEntries) {
        self.maxEntries = max(1, maxEntries)
    }

    var cachedCount: Int {
        entries.count
    }

    func contains(projectDirectory: URL) -> Bool {
        entries[projectDirectory.standardizedFileURL.path] != nil
    }

    func load(projectDirectory: URL) -> AnalysisArtifacts {
        let standardized = projectDirectory.standardizedFileURL
        let path = standardized.path
        let latestDate = computeLatestModification(in: standardized)

        if let cached = entries[path], cached.latestModificationDate == latestDate {
            touch(path)
            return cached.artifacts
        }

        let fresh = AnalysisArtifacts.load(projectDirectory: standardized)
        entries[path] = CacheEntry(path: path, latestModificationDate: latestDate, artifacts: fresh)
        touch(path)
        evictIfNeeded()
        return fresh
    }

    func invalidate(projectDirectory: URL) {
        let path = projectDirectory.standardizedFileURL.path
        entries.removeValue(forKey: path)
        accessOrder.removeAll { $0 == path }
    }

    func clear() {
        entries.removeAll()
        accessOrder.removeAll()
    }

    private func touch(_ path: String) {
        accessOrder.removeAll { $0 == path }
        accessOrder.append(path)
    }

    private func evictIfNeeded() {
        while entries.count > maxEntries, !accessOrder.isEmpty {
            let lruPath = accessOrder.removeFirst()
            entries.removeValue(forKey: lruPath)
        }
    }

    private func computeLatestModification(in projectDirectory: URL) -> Date? {
        let subpaths = [
            "Analysis/ActiveAutomata",
            "Analysis/DifferentialExecution",
            "Analysis/DynamicSlicing",
            "Analysis/ConstraintSolving",
            "Analysis/CEGIS"
        ]
        var latest: Date? = nil
        for subpath in subpaths {
            let dir = projectDirectory.appendingPathComponent(subpath, isDirectory: true)
            if let attrs = try? FileManager.default.attributesOfItem(atPath: dir.path),
               let modDate = attrs[.modificationDate] as? Date {
                if latest == nil || modDate > latest! { latest = modDate }
            }
            if let enumerator = FileManager.default.enumerator(
                at: dir,
                includingPropertiesForKeys: [.contentModificationDateKey],
                options: [.skipsHiddenFiles]
            ) {
                for case let url as URL in enumerator {
                    if let values = try? url.resourceValues(forKeys: [.contentModificationDateKey]),
                       let modDate = values.contentModificationDate {
                        if latest == nil || modDate > latest! { latest = modDate }
                    }
                }
            }
        }
        return latest
    }
}
