import Foundation

struct CallGraphNode: Codable, Equatable, Sendable, Identifiable {
    var id: String
    var name: String
    var entryAddress: String
    var imageRelativeOffset: String
    var thunk: Bool
}

struct CallGraphEdge: Codable, Equatable, Sendable, Identifiable {
    var id: String
    var callerFunctionID: String
    var targetFunctionID: String?
    var targetEntryAddress: String
    var resolution: String
}

struct CallGraphResult: Codable, Equatable, Sendable {
    var schemaVersion: Int
    var binarySHA256: String
    var program: String
    var languageID: String
    var analysisTruncated: Bool
    var referenceScope: String
    var nodes: [CallGraphNode]
    var edges: [CallGraphEdge]
    var unresolvedTargetCount: Int
}

/// Turns Ghidra's instruction-level CALL references into a binary-bound graph.
/// This is a static call-reference graph; it is not runtime coverage or a dynamic slice.
enum CallGraphAnalysisSkill {
    static let referenceScope = "Ghidra internal direct CALL references resolving to discovered functions; external, indirect, and non-CALL references are excluded. If function discovery was truncated, edges to omitted functions remain unresolved."

    static func analyze(_ analysis: GhidraResult, cancellationToken: ProcessCancellationToken? = nil) -> CallGraphResult {
        (try? analyzeCancellable(analysis, cancellationToken: cancellationToken))
            ?? CallGraphResult(schemaVersion: 1, binarySHA256: analysis.sha256, program: analysis.program,
                               languageID: analysis.languageID, analysisTruncated: analysis.truncated,
                               referenceScope: referenceScope, nodes: [], edges: [], unresolvedTargetCount: 0)
    }

    static func analyzeCancellable(_ analysis: GhidraResult,
                                   cancellationToken: ProcessCancellationToken? = nil) throws -> CallGraphResult {
        if cancellationToken?.isCancelled == true || Task.isCancelled {
            throw ProcessRunnerError.cancelled
        }
        let functions = analysis.functions.sorted {
            $0.imageRelativeOffset.localizedStandardCompare($1.imageRelativeOffset) == .orderedAscending
        }
        let byAddress = Dictionary(functions.map { ($0.entryAddress, $0) }, uniquingKeysWith: { first, _ in first })
        let nodes = functions.map { function in
            CallGraphNode(id: function.imageRelativeOffset, name: function.name,
                entryAddress: function.entryAddress, imageRelativeOffset: function.imageRelativeOffset,
                thunk: function.thunk)
        }
        var edgeMap: [String: CallGraphEdge] = [:]
        for (idx, caller) in functions.enumerated() {
            if idx % 256 == 0, cancellationToken?.isCancelled == true || Task.isCancelled {
                throw ProcessRunnerError.cancelled
            }
            let callerID = caller.imageRelativeOffset
            for targetAddress in Set(caller.calledAddresses).sorted() {
                let target = byAddress[targetAddress]
                let identity = callerID + "->" + (target?.imageRelativeOffset ?? targetAddress)
                edgeMap[identity] = CallGraphEdge(id: identity, callerFunctionID: callerID,
                    targetFunctionID: target?.imageRelativeOffset, targetEntryAddress: targetAddress,
                    resolution: target == nil ? "unresolved" : "resolved")
            }
        }
        let edges = edgeMap.values.sorted { $0.id.localizedStandardCompare($1.id) == .orderedAscending }
        return CallGraphResult(schemaVersion: 1, binarySHA256: analysis.sha256, program: analysis.program,
            languageID: analysis.languageID, analysisTruncated: analysis.truncated,
            referenceScope: referenceScope, nodes: nodes, edges: edges,
            unresolvedTargetCount: edges.filter { $0.targetFunctionID == nil }.count)
    }
}
