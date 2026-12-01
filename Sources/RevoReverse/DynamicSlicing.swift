import Foundation
import CryptoKit

struct DynamicTraceEvent: Codable, Hashable, Identifiable {
    var id: String
    var sequence: Int
    var imageRelativeOffset: String
    var functionID: String
    var reads: [String]
    var writes: [String]
}

enum DynamicDependencyKind: String, Codable {
    case data
    case control
}

struct DynamicDependencyEdge: Codable, Hashable {
    var sourceEventID: String
    var targetEventID: String
    var kind: DynamicDependencyKind
    var variable: String?
}

struct DynamicSliceResult: Codable, Equatable {
    var criterionEventID: String
    var criterionVariable: String?
    var includedEventIDs: [String]
    var includedEvents: [DynamicTraceEvent]
    var dependencyEdges: [DynamicDependencyEdge]
    var dataDependencyCount: Int
    var controlDependencyCount: Int
}

struct DynamicSliceArtifact: Codable {
    var schemaVersion: Int
    var projectID: String
    var binarySHA256: String
    var experimentID: String
    var sourceEvidenceID: String
    var inputEvents: [DynamicTraceEvent]
    var inputEdges: [DynamicDependencyEdge]
    var criterionEventID: String
    var criterionVariable: String?
    var result: DynamicSliceResult
    var runtimeTrace: GhidraDynamicTrace? = nil
    var nativeTrace: FridaNativeTrace? = nil
    var nativeTraceSHA256: String? = nil
    /// Added when the request-identity scheme was introduced. Nil remains readable for
    /// historical artifacts whose identity was only experiment + criterion.
    var requestSHA256: String? = nil
    var usesRequestIdentity: Bool? = nil

    var expectedEvidenceID: String {
        let experimentDigest = Self.sha256(experimentID)
        let suffix = usesRequestIdentity == true
            ? (requestSHA256 ?? "invalid")
            : Self.sha256(criterionEventID)
        return "dynamic-slice-\(experimentDigest.prefix(20))-\(usesRequestIdentity == true ? suffix : String(suffix.prefix(20)))"
    }

    var storageRelativePath: String {
        let experimentDigest = Self.sha256(experimentID)
        let fileKey = usesRequestIdentity == true
            ? (requestSHA256 ?? "invalid")
            : Self.sha256(criterionEventID)
        return "Analysis/DynamicSlicing/\(experimentDigest)/\(fileKey).json"
    }

    func hasValidRequestIdentity() -> Bool {
        guard let requestSHA256 else { return usesRequestIdentity != true }
        guard let expected = try? Self.requestSHA256(projectID: projectID,
            binarySHA256: binarySHA256, experimentID: experimentID,
            sourceEvidenceID: sourceEvidenceID, inputEvents: inputEvents,
            inputEdges: inputEdges, criterionEventID: criterionEventID,
            criterionVariable: criterionVariable, runtimeTrace: runtimeTrace,
            nativeTraceSHA256: nativeTraceSHA256) else { return false }
        return expected == requestSHA256
    }

    static func requestSHA256(projectID: String, binarySHA256: String, experimentID: String,
                              sourceEvidenceID: String, inputEvents: [DynamicTraceEvent],
                              inputEdges: [DynamicDependencyEdge], criterionEventID: String,
                              criterionVariable: String?, runtimeTrace: GhidraDynamicTrace?,
                              nativeTraceSHA256: String?) throws -> String {
        let traceDigest = try runtimeTrace.map { trace -> String in
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            return Self.sha256(try encoder.encode(trace))
        }
        let material = RequestIdentityMaterial(projectID: projectID, binarySHA256: binarySHA256,
            experimentID: experimentID, sourceEvidenceID: sourceEvidenceID,
            inputEvents: inputEvents, inputEdges: inputEdges, criterionEventID: criterionEventID,
            criterionVariable: criterionVariable, runtimeTraceSHA256: traceDigest,
            nativeTraceSHA256: nativeTraceSHA256)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return Self.sha256(try encoder.encode(material))
    }

    private static func sha256(_ value: String) -> String {
        sha256(Data(value.utf8))
    }

    private static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

private struct RequestIdentityMaterial: Codable {
    var projectID: String
    var binarySHA256: String
    var experimentID: String
    var sourceEvidenceID: String
    var inputEvents: [DynamicTraceEvent]
    var inputEdges: [DynamicDependencyEdge]
    var criterionEventID: String
    var criterionVariable: String?
    var runtimeTraceSHA256: String?
    var nativeTraceSHA256: String?
}

enum DynamicSliceError: LocalizedError, Equatable {
    case duplicateEvent(String)
    case missingEvent(String)
    case eventOrderInvalid(String)
    case criterionDoesNotWriteVariable(String)
    case invalidDataDependency(String)
    case invalidControlDependency(String)

    var errorDescription: String? {
        switch self {
        case .duplicateEvent(let id): "动态轨迹中事件 ID 重复：\(id)"
        case .missingEvent(let id): "依赖边引用了不存在的事件：\(id)"
        case .eventOrderInvalid(let id): "依赖边违反轨迹先后顺序：\(id)"
        case .criterionDoesNotWriteVariable(let variable): "切片准则事件没有写入变量 \(variable)。"
        case .invalidDataDependency(let variable): "数据依赖与轨迹读写集合不符：\(variable)"
        case .invalidControlDependency(let variable): "控制依赖没有对应的分支条件写入：\(variable)"
        }
    }
}

/// Computes a backward slice from dependencies recorded during one concrete execution.
/// It deliberately does not infer dependencies from call graphs, symbols, or coverage.
enum DynamicSlicing {
    static func backward(events: [DynamicTraceEvent], edges: [DynamicDependencyEdge],
                         criterionEventID: String, variable: String? = nil) throws -> DynamicSliceResult {
        var eventByID: [String: DynamicTraceEvent] = [:]
        for event in events {
            guard eventByID[event.id] == nil else { throw DynamicSliceError.duplicateEvent(event.id) }
            eventByID[event.id] = event
        }
        guard let criterion = eventByID[criterionEventID] else { throw DynamicSliceError.missingEvent(criterionEventID) }
        if let variable, !criterion.writes.contains(variable) {
            throw DynamicSliceError.criterionDoesNotWriteVariable(variable)
        }

        var writesByVariable: [String: [Int]] = [:]
        for event in events {
            for variable in Set(event.writes) { writesByVariable[variable, default: []].append(event.sequence) }
        }
        for variable in writesByVariable.keys { writesByVariable[variable]?.sort() }

        var reverseEdges: [String: [DynamicDependencyEdge]] = [:]
        for edge in edges {
            guard let source = eventByID[edge.sourceEventID] else { throw DynamicSliceError.missingEvent(edge.sourceEventID) }
            guard let target = eventByID[edge.targetEventID] else { throw DynamicSliceError.missingEvent(edge.targetEventID) }
            guard source.sequence < target.sequence else { throw DynamicSliceError.eventOrderInvalid(edge.targetEventID) }
            switch edge.kind {
            case .data:
                guard let variable = edge.variable, source.writes.contains(variable), target.reads.contains(variable) else {
                    throw DynamicSliceError.invalidDataDependency(edge.variable ?? "<missing>")
                }
                let writes = writesByVariable[variable] ?? []
                var low = 0
                var high = writes.count
                while low < high {
                    let middle = low + (high - low) / 2
                    if writes[middle] < target.sequence { low = middle + 1 } else { high = middle }
                }
                if low > 0 && writes[low - 1] > source.sequence {
                    throw DynamicSliceError.invalidDataDependency(variable)
                }
            case .control:
                guard let variable = edge.variable, source.writes.contains(variable) else {
                    throw DynamicSliceError.invalidControlDependency(edge.variable ?? "<missing>")
                }
            }
            reverseEdges[edge.targetEventID, default: []].append(edge)
        }

        var included: Set<String> = [criterionEventID]
        var selectedEdges = Set<DynamicDependencyEdge>()
        var pending = [criterionEventID]
        while let target = pending.popLast() {
            for edge in reverseEdges[target, default: []] {
                selectedEdges.insert(edge)
                if included.insert(edge.sourceEventID).inserted { pending.append(edge.sourceEventID) }
            }
        }

        let selectedEvents = events.filter { included.contains($0.id) }.sorted { $0.sequence < $1.sequence }
        let orderedEdges = selectedEdges.sorted {
            let leftTarget = eventByID[$0.targetEventID]?.sequence ?? 0
            let rightTarget = eventByID[$1.targetEventID]?.sequence ?? 0
            if leftTarget != rightTarget { return leftTarget < rightTarget }
            if $0.sourceEventID != $1.sourceEventID { return $0.sourceEventID < $1.sourceEventID }
            if $0.kind != $1.kind { return $0.kind.rawValue < $1.kind.rawValue }
            return ($0.variable ?? "") < ($1.variable ?? "")
        }
        return DynamicSliceResult(criterionEventID: criterionEventID, criterionVariable: variable,
                                  includedEventIDs: selectedEvents.map(\.id), includedEvents: selectedEvents,
                                  dependencyEdges: orderedEdges,
                                  dataDependencyCount: orderedEdges.filter { $0.kind == .data }.count,
                                  controlDependencyCount: orderedEdges.filter { $0.kind == .control }.count)
    }
}

extension DynamicSliceResult {
    /// Generates a Mermaid flowchart TD visualizing the backward slice causal dependency graph.
    ///
    /// - Parameters:
    ///   - maximumEvents: Maximum number of events to render in the graph (default: 128).
    ///   - maximumEdges: Maximum number of dependency edges to render in the graph (default: 128).
    /// - Returns: A standard GitHub Flavored Markdown-compatible Mermaid flowchart TD.
    public func toMermaid(maximumEvents: Int = 128, maximumEdges: Int = 128) -> String {
        guard !includedEvents.isEmpty else {
            return "flowchart TD\n    empty[\"(无切片事件)\"]"
        }
        var lines: [String] = ["flowchart TD"]

        let renderEvents: [DynamicTraceEvent]
        let truncatedEvents: Int
        if includedEvents.count <= maximumEvents {
            renderEvents = includedEvents
            truncatedEvents = 0
        } else {
            let critEvent = includedEvents.first(where: { $0.id == criterionEventID })
            var subset = Array(includedEvents.prefix(maximumEvents - (critEvent != nil ? 1 : 0)))
            if let crit = critEvent, !subset.contains(where: { $0.id == crit.id }) {
                subset.append(crit)
            }
            renderEvents = subset.sorted { $0.sequence < $1.sequence }
            truncatedEvents = includedEvents.count - renderEvents.count
        }

        var nodeIDs: [String: String] = [:]
        for (idx, event) in renderEvents.enumerated() {
            let safeID = "ev_\(idx + 1)"
            nodeIDs[event.id] = safeID

            var labelParts: [String] = []
            if event.id == criterionEventID {
                if let critVar = criterionVariable, !critVar.isEmpty {
                    let sanitizedVar = critVar.replacingOccurrences(of: "\"", with: "'")
                    labelParts.append("🎯 CRITERION(\(sanitizedVar)) #\(event.sequence)")
                } else {
                    labelParts.append("🎯 CRITERION #\(event.sequence)")
                }
            } else {
                labelParts.append("#\(event.sequence)")
            }
            if !event.imageRelativeOffset.isEmpty {
                labelParts.append("@ \(event.imageRelativeOffset)")
            }
            if !event.functionID.isEmpty {
                labelParts.append("fn: \(event.functionID)")
            }
            if !event.reads.isEmpty {
                labelParts.append("R: [\(event.reads.joined(separator: ", "))]")
            }
            if !event.writes.isEmpty {
                labelParts.append("W: [\(event.writes.joined(separator: ", "))]")
            }
            let label = labelParts.joined(separator: " · ")
                .replacingOccurrences(of: "\"", with: "'")
            lines.append("    \(safeID)[\"\(label)\"]")
        }

        if truncatedEvents > 0 {
            lines.append("    trunc[\"... 另有 \(truncatedEvents) 个事件未在此图展开 ...\"]")
        }

        if let critSafeID = nodeIDs[criterionEventID] {
            lines.append("    style \(critSafeID) stroke:#e11d48,stroke-width:2px,fill:#ffe4e6")
        }

        var edgeCount = 0
        for edge in dependencyEdges {
            guard let fromNode = nodeIDs[edge.sourceEventID],
                  let toNode = nodeIDs[edge.targetEventID] else { continue }
            if edgeCount >= maximumEdges {
                let remaining = dependencyEdges.count - edgeCount
                lines.append("    %% 省略其余 \(remaining) 条依赖边")
                break
            }
            edgeCount += 1
            let varText = edge.variable.map { " (\($0.replacingOccurrences(of: "\"", with: "'")))" } ?? ""
            switch edge.kind {
            case .data:
                lines.append("    \(fromNode) -->|\"data\(varText)\"| \(toNode)")
            case .control:
                lines.append("    \(fromNode) -.->|\"ctrl\(varText)\"| \(toNode)")
            }
        }

        return lines.joined(separator: "\n")
    }

    /// Generates a Graphviz DOT representation of the causal dependency graph.
    public func toDot() -> String {
        guard !includedEvents.isEmpty else {
            return "digraph DynamicSlice {\n    empty [label=\"(empty)\"];\n}"
        }
        var lines: [String] = [
            "digraph DynamicSlice {",
            "    rankdir=TB;",
            "    node [shape=box, style=rounded, fontname=\"Helvetica\"];"
        ]
        for (idx, event) in includedEvents.enumerated() {
            let safeID = "ev_\(idx + 1)"
            var labelParts: [String] = []
            if event.id == criterionEventID {
                labelParts.append("[CRITERION] #\(event.sequence)")
            } else {
                labelParts.append("#\(event.sequence)")
            }
            if !event.imageRelativeOffset.isEmpty { labelParts.append("@ \(event.imageRelativeOffset)") }
            if !event.functionID.isEmpty { labelParts.append("fn: \(event.functionID)") }
            if !event.reads.isEmpty { labelParts.append("R: [\(event.reads.joined(separator: ", "))]") }
            if !event.writes.isEmpty { labelParts.append("W: [\(event.writes.joined(separator: ", "))]") }
            let label = labelParts.joined(separator: "\\n").replacingOccurrences(of: "\"", with: "\\\"")
            let color = event.id == criterionEventID ? ", color=\"#e11d48\", penwidth=2.0" : ""
            lines.append("    \(safeID) [label=\"\(label)\"\(color)];")
        }
        for edge in dependencyEdges {
            guard let sourceIndex = includedEvents.firstIndex(where: { $0.id == edge.sourceEventID }),
                  let targetIndex = includedEvents.firstIndex(where: { $0.id == edge.targetEventID }) else { continue }
            let fromNode = "ev_\(sourceIndex + 1)"
            let toNode = "ev_\(targetIndex + 1)"
            let style = edge.kind == .control ? ", style=dashed" : ""
            let varLabel = edge.variable.map { " [\(edge.kind.rawValue): \($0)]" } ?? " [\(edge.kind.rawValue)]"
            let label = varLabel.replacingOccurrences(of: "\"", with: "\\\"")
            lines.append("    \(fromNode) -> \(toNode) [label=\"\(label)\"\(style)];")
        }
        lines.append("}")
        return lines.joined(separator: "\n")
    }
}

extension DynamicSliceArtifact {
    public func toMermaid(maximumEvents: Int = 128, maximumEdges: Int = 128) -> String {
        result.toMermaid(maximumEvents: maximumEvents, maximumEdges: maximumEdges)
    }

    public func toDot() -> String {
        result.toDot()
    }
}
