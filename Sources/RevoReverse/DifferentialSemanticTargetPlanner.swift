import CryptoKit
import Foundation

struct DifferentialSemanticTarget: Equatable, Sendable {
    var function: GhidraFunction
    var observedEventIdentifiers: [String]
    var matchBasis: String

    func signalID(for binarySHA256: String) -> String {
        "semantic-\(binarySHA256)-\(function.imageRelativeOffset)"
    }
}

/// Links only stable differential observations to an exact, hash-bound Ghidra function.
/// It produces a bounded analysis target list; it does not infer causality or invoke a model.
enum DifferentialSemanticTargetPlanner {
    static let maximumTargets = 12
    static let version = "1"

    private struct AccumulatedTarget {
        var function: GhidraFunction
        var eventIdentifiers: Set<String>
        var matchBases: Set<String>
    }

    static func plan(result: DifferentialResult, baseline: [ExecutionTrace], variant: [ExecutionTrace],
                     analysis: GhidraResult) -> [DifferentialSemanticTarget] {
        guard result.binarySHA256 == analysis.sha256,
              result.architecture.lowercased() == "arm64",
              analysis.analysisArchitecture.map({ $0.lowercased() == "arm64" }) ?? true,
              baseline.count >= 2, variant.count >= 2,
              result.baselineRunIDs == baseline.map(\.runID),
              result.variantRunIDs == variant.map(\.runID),
              result.repeatCount == min(baseline.count, variant.count),
              (baseline + variant).allSatisfy({ $0.binarySHA256 == result.binarySHA256
                  && $0.experimentID == result.experimentID
                  && $0.architecture.lowercased() == result.architecture.lowercased() }) else { return [] }

        let analyzable = analysis.functions.filter {
            !$0.thunk && $0.decompilationStatus == "decompiled"
                && !$0.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        let byOffset = Dictionary(grouping: analyzable.compactMap { function -> (String, GhidraFunction)? in
            guard let offset = normalizeOffset(function.imageRelativeOffset) else { return nil }
            return (offset, function)
        }, by: { $0.0 }).mapValues { $0.map { $0.1 } }
        let byName = Dictionary(grouping: analyzable, by: \.name)
        var accumulated: [String: AccumulatedTarget] = [:]

        func add(_ function: GhidraFunction, event: String, basis: String) {
            let key = function.imageRelativeOffset
            if var existing = accumulated[key] {
                existing.eventIdentifiers.insert(event)
                existing.matchBases.insert(basis)
                accumulated[key] = existing
            } else {
                accumulated[key] = AccumulatedTarget(function: function,
                    eventIdentifiers: [event], matchBases: [basis])
            }
        }

        for identifier in Set(result.addedFunctions + result.removedFunctions).sorted() {
            if let offset = normalizeOffset(identifier), let matches = byOffset[offset], matches.count == 1,
               let function = matches.first {
                add(function, event: identifier, basis: "image-relative-offset")
            } else if let matches = byName[identifier], matches.count == 1, let function = matches.first {
                add(function, event: identifier, basis: "exact-symbol-name")
            } else if let symbol = sourceQualifiedSymbolName(identifier),
                      let matches = byName[symbol], matches.count == 1, let function = matches.first {
                // LLVM coverage export identifies functions as <source-file>:<symbol>, while
                // Ghidra records the binary symbol. Accept only a unique exact suffix match
                // from a recognized source file so this remains a name link, not a causal claim.
                add(function, event: identifier, basis: "source-qualified-symbol-name")
            }
        }

        // Frida's selected-function trace emits the exact image-relative entry and raw x0 return.
        // Only map a changed return when every variant repetition names the same single function.
        let returnChanged = result.changedStateKeys.contains { $0.hasPrefix("raw-x0-return:") }
        if returnChanged {
            let perTraceFunctionIDs = variant.map { trace in
                Set(trace.events.filter { $0.kind == .function }.map(\.identifier))
            }
            let union = perTraceFunctionIDs.reduce(into: Set<String>()) { $0.formUnion($1) }
            let consistent = perTraceFunctionIDs.allSatisfy { $0 == union }
            let changedReturnKeys = result.changedStateKeys.filter { $0.hasPrefix("raw-x0-return:") }
            let returnObservedInEveryRun = (baseline + variant).allSatisfy { trace in
                changedReturnKeys.allSatisfy { key in
                    trace.events.filter { $0.kind == .state && $0.identifier == key }.count == 1
                }
            }
            if consistent, returnObservedInEveryRun, union.count == 1, let identifier = union.first,
               let offset = normalizeOffset(identifier), let matches = byOffset[offset], matches.count == 1,
               let function = matches.first {
                for key in changedReturnKeys {
                    add(function, event: key, basis: "changed-return-of-uniquely-traced-function")
                }
            }
        }

        return accumulated.values
            .map { item in
                DifferentialSemanticTarget(function: item.function,
                    observedEventIdentifiers: item.eventIdentifiers.sorted(),
                    matchBasis: item.matchBases.sorted().joined(separator: ", "))
            }
            .sorted {
                if $0.function.imageRelativeOffset != $1.function.imageRelativeOffset {
                    return $0.function.imageRelativeOffset.localizedStandardCompare($1.function.imageRelativeOffset)
                        == .orderedAscending
                }
                return $0.function.name.localizedStandardCompare($1.function.name) == .orderedAscending
            }
            .prefix(maximumTargets)
            .map { $0 }
    }

    static func matchingGhidraEvidence(projectID: String, facts: FileFacts, analysis: GhidraResult,
                                       evidence: [Evidence]) -> Evidence? {
        guard analysis.schemaVersion == 1, analysis.sha256 == facts.sha256,
              facts.format == "Mach-O", facts.platform == "macOS",
              facts.architectures.contains("arm64") else { return nil }
        return evidence.first { item in
            guard item.kind == .derived, item.title == "Ghidra 函数恢复完成",
                  let provenance = item.provenance else { return false }
            return provenance.projectID == projectID
                && provenance.binarySHA256 == analysis.sha256
                && provenance.imageUUID == facts.imageUUID
                && provenance.architecture == (analysis.analysisArchitecture ?? facts.architectures.first)
                && provenance.analysisSliceSHA256 == analysis.analysisSliceSHA256
                && provenance.tool == "Ghidra Headless"
                && provenance.toolVersion == "12.2"
        }
    }

    static func signal(for target: DifferentialSemanticTarget, binarySHA256: String,
                       differentialEvidenceID: String) -> ResearchSignal {
        ResearchSignal(id: target.signalID(for: binarySHA256), kind: .functionsNeedSemantics,
            evidenceKind: .derived,
            detail: "差分证据 \(differentialEvidenceID) 将稳定变化关联到 \(target.function.name) @ \(target.function.imageRelativeOffset)（\(target.matchBasis)）；等待语义分析授权。")
    }

    static func evidence(for target: DifferentialSemanticTarget, projectID: String, facts: FileFacts,
                         analysis: GhidraResult, differentialEvidenceID: String,
                         ghidraEvidenceID: String, experimentID: String) -> Evidence {
        let stableKey = "\(projectID)|\(facts.sha256)|\(differentialEvidenceID)|\(target.function.imageRelativeOffset)"
        let digest = SHA256.hash(data: Data(stableKey.utf8)).map { String(format: "%02x", $0) }.joined()
        let eventSummary = target.observedEventIdentifiers.joined(separator: ", ")
        return Evidence(id: "differential-semantic-target-\(digest.prefix(28))", kind: .derived,
            title: "差分目标函数已路由",
            detail: "稳定差异事件 \(eventSummary) 与 Ghidra 函数 \(target.function.name) @ \(target.function.imageRelativeOffset) 精确匹配（\(target.matchBasis)）。已创建待授权语义分析任务；尚未调用模型。此关联用于优先复核，不证明该函数导致了差异或其语义正确。",
            source: "DifferentialSemanticTargetPlanner v\(version)；已验证差分轨迹与 Ghidra functions.json",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "differential-semantic-target-router", toolVersion: version,
                experimentID: experimentID,
                imageRelativeOffset: target.function.imageRelativeOffset,
                relatedEvidenceIDs: [differentialEvidenceID, ghidraEvidenceID],
                analysisSliceSHA256: analysis.analysisSliceSHA256))
    }

    static func matches(_ actual: Evidence, expected: Evidence) -> Bool {
        actual.id == expected.id && actual.kind == expected.kind && actual.title == expected.title
            && actual.detail == expected.detail && actual.source == expected.source
            && actual.provenance == expected.provenance
    }

    private static func normalizeOffset(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard trimmed.hasPrefix("0x"), let parsed = UInt64(trimmed.dropFirst(2), radix: 16) else { return nil }
        return String(format: "0x%llx", parsed)
    }

    private static func sourceQualifiedSymbolName(_ identifier: String) -> String? {
        guard let separator = identifier.lastIndex(of: ":") else { return nil }
        let sourcePath = String(identifier[..<separator])
        let symbol = String(identifier[identifier.index(after: separator)...])
        guard !sourcePath.isEmpty, !symbol.isEmpty else { return nil }
        let sourceURL = URL(fileURLWithPath: sourcePath)
        guard ["c", "cc", "cpp", "cxx", "m", "mm"].contains(sourceURL.pathExtension.lowercased()) else {
            return nil
        }
        return symbol
    }
}
