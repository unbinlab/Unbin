import Foundation

struct GhidraBrowserData: Sendable {
    let analysis: GhidraResult
    let prioritizedFunctions: [FunctionPriority]
    let callGraph: CallGraphResult

    static func load(projectDirectory: URL) throws -> GhidraBrowserData {
        let resultURL = projectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
        let data = try Data(contentsOf: resultURL, options: [.mappedIfSafe])
        let analysis = try JSONDecoder().decode(GhidraResult.self, from: data)
        return GhidraBrowserData(analysis: analysis,
            prioritizedFunctions: FunctionPrioritizer.rank(analysis.functions),
            callGraph: CallGraphAnalysisSkill.analyze(analysis))
    }

    func functions(matching query: String) -> [FunctionPriority] {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else { return prioritizedFunctions }
        return prioritizedFunctions.filter {
            $0.function.name.localizedCaseInsensitiveContains(term) ||
            $0.function.signature.localizedCaseInsensitiveContains(term) ||
            $0.function.imageRelativeOffset.localizedCaseInsensitiveContains(term) ||
            $0.function.entryAddress.localizedCaseInsensitiveContains(term)
        }
    }

    func callers(of functionOffset: String) -> [CallGraphEdge] {
        callGraph.edges.filter { $0.targetFunctionID == functionOffset }
    }

    func callees(of functionOffset: String) -> [CallGraphEdge] {
        callGraph.edges.filter { $0.callerFunctionID == functionOffset }
    }

    func function(at offset: String) -> GhidraFunction? {
        prioritizedFunctions.first { $0.id == offset }?.function
    }
}

/// Keeps the active project's decoded browser model warm while the user moves
/// between Research, Results and Explore. Re-opening Explore used to decode and
/// rank the complete Ghidra export and rebuild its call graph every time.
/// A single-entry cache bounds memory use and validates against the source file
/// metadata before returning a cached value.
actor GhidraBrowserDataCache {
    static let shared = GhidraBrowserDataCache()

    private struct Entry: Sendable {
        let path: String
        let modifiedAt: Date?
        let fileSize: Int?
        let value: GhidraBrowserData
    }

    private var entry: Entry?

    func load(projectDirectory: URL) async throws -> GhidraBrowserData {
        let resultURL = projectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
        let attributes = try FileManager.default.attributesOfItem(atPath: resultURL.path)
        let modifiedAt = attributes[.modificationDate] as? Date
        let fileSize = attributes[.size] as? Int
        let path = resultURL.standardizedFileURL.path

        if let entry, entry.path == path,
           entry.modifiedAt == modifiedAt, entry.fileSize == fileSize {
            return entry.value
        }

        let analysis = try await GhidraResultCache.shared.load(from: resultURL)
        let value = GhidraBrowserData(analysis: analysis,
            prioritizedFunctions: FunctionPrioritizer.rank(analysis.functions),
            callGraph: CallGraphAnalysisSkill.analyze(analysis))
        entry = Entry(path: path, modifiedAt: modifiedAt, fileSize: fileSize, value: value)
        return value
    }
}
