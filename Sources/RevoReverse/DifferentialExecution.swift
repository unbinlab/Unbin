import CryptoKit
import Foundation

enum TraceEventKind: String, Codable, CaseIterable, Sendable {
    case function
    case basicBlock
    case coverageRegion
    case state
    case clock
    case random
    case threadScheduling
}

struct TraceEvent: Codable, Hashable, Sendable {
    var kind: TraceEventKind
    /// Function/block identifiers should use image-relative offsets when available.
    var identifier: String
    var value: String?

    var stableKey: String { "\(kind.rawValue)\u{1f}\(identifier)\u{1f}\(value ?? "")" }
}

struct ExecutionTrace: Codable, Equatable, Sendable {
    var runID: String
    var experimentID: String
    var conditionID: String
    var binarySHA256: String
    var imageUUID: String?
    var architecture: String
    var toolVersion: String
    var inputSequence: [String]
    var events: [TraceEvent]
    var timestamp: Date
    var parentProposalID: String? = nil
    var parentDifferentialEvidenceID: String? = nil
}

struct RuntimeExecutionCondition: Codable, Equatable, Sendable {
    var id: String
    /// Passed directly as an argv array; values are never interpolated into a shell command.
    var inputSequence: [String]
}

struct DifferentialResult: Codable, Equatable {
    var experimentID: String
    var baselineConditionID: String
    var variantConditionID: String
    var binarySHA256: String
    var architecture: String
    var baselineRunIDs: [String]
    var variantRunIDs: [String]
    var baselineStableEvents: [TraceEvent]
    var variantStableEvents: [TraceEvent]
    var addedStableEvents: [TraceEvent]
    var removedStableEvents: [TraceEvent]
    var unstableEventKeys: [String]
    var ignoredNondeterministicEventKeys: [String]
    var addedFunctions: [String]
    var removedFunctions: [String]
    var addedBasicBlocks: [String]
    var removedBasicBlocks: [String]
    var changedStateKeys: [String]
    var repeatCount: Int
}

struct DifferentialExecutionArtifact: Codable, Equatable {
    var schemaVersion: Int
    var projectID: String
    var binarySHA256: String
    var experimentID: String
    var sourceEvidenceIDsByRunID: [String: String]
    var baseline: [ExecutionTrace]
    var variant: [ExecutionTrace]
    var result: DifferentialResult
    var experimentPlan: DifferentialExperimentPlan? = nil
    var collectionContext: DifferentialCollectionContext? = nil
    /// Present only when this experiment is the authorized child of a saved proposal.
    /// Recomputed from the parent artifact and child traces during SQLite load and ZIP export.
    var proposalAssessment: DifferentialProposalAssessment? = nil
}

enum DifferentialCollectorAdapter: String, Codable, Equatable {
    case llvmProfile
    case fridaStalker
}

struct DifferentialCollectionContext: Codable, Equatable {
    var adapter: DifferentialCollectorAdapter
    var symbol: String?

    var isValid: Bool {
        switch adapter {
        case .llvmProfile:
            return symbol == nil
        case .fridaStalker:
            guard let symbol else { return false }
            return !symbol.isEmpty && symbol.utf8.count <= 512 && !symbol.utf8.contains(0)
        }
    }

    var supportsFollowUp: Bool {
        isValid
    }
}

private struct DifferentialCaptureRequestIdentity: Codable {
    var projectID: String
    var binarySHA256: String
    var experimentID: String
    var conditionID: String
    var inputSequence: [String]
    var runID: String
    var repeatIndex: Int
    var collector: String
    var selectedSymbol: String?
    var parentDifferentialEvidenceID: String?
    var parentProposalID: String?
}

enum DifferentialCaptureIdentity {
    static func runID(conditionID: String, repeatIndex: Int,
                      context: DifferentialCollectionContext) -> String {
        let key = context.adapter == .fridaStalker
            ? "frida:\(context.symbol ?? ""):\(conditionID):\(repeatIndex)"
            : "\(conditionID):\(repeatIndex)"
        return "runtime-\(sha256(key).prefix(32))"
    }

    static func requestSHA256(projectID: String, binarySHA256: String, experimentID: String,
                              conditionID: String, inputSequence: [String], runID: String,
                              repeatIndex: Int, context: DifferentialCollectionContext,
                              parentDifferentialEvidenceID: String?, parentProposalID: String?) throws -> String {
        let identity = DifferentialCaptureRequestIdentity(projectID: projectID,
            binarySHA256: binarySHA256, experimentID: experimentID, conditionID: conditionID,
            inputSequence: inputSequence, runID: runID, repeatIndex: repeatIndex,
            collector: context.adapter == .llvmProfile ? "llvm-profile" : "frida-stalker",
            selectedSymbol: context.symbol,
            parentDifferentialEvidenceID: parentDifferentialEvidenceID,
            parentProposalID: parentProposalID)
        return sha256(try JSONEncoder.revo.encode(identity))
    }

    private static func sha256(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

enum DifferentialExecutionError: LocalizedError, Equatable {
    case tooFewRepeats
    case mismatchedExperiment
    case mismatchedBinary
    case mismatchedArchitecture
    case mismatchedImageUUID
    case mismatchedToolVersion
    case invalidConditionPair
    case inconsistentInputs
    case duplicateRunID(String)

    var errorDescription: String? {
        switch self {
        case .tooFewRepeats: "差分分析至少需要每个条件两次重复运行，才能识别不稳定事件。"
        case .mismatchedExperiment: "轨迹属于不同实验 ID。"
        case .mismatchedBinary: "轨迹目标 SHA-256 不一致。"
        case .mismatchedArchitecture: "轨迹目标架构不一致。"
        case .mismatchedImageUUID: "轨迹目标 Image UUID 不一致。"
        case .mismatchedToolVersion: "轨迹工具版本不一致。"
        case .invalidConditionPair: "基线组和变体组必须使用不同且各自一致的条件 ID。"
        case .inconsistentInputs: "同一条件下重复运行必须使用相同输入序列。"
        case .duplicateRunID(let id): "运行 ID 重复：\(id)"
        }
    }
}

/// Compares already-collected traces. It never launches or instruments the target process.
enum DifferentialExecution {
    private static let nondeterministicKinds: Set<TraceEventKind> = [.clock, .random, .threadScheduling]

    static func compare(baseline: [ExecutionTrace], variant: [ExecutionTrace]) throws -> DifferentialResult {
        guard baseline.count >= 2, variant.count >= 2 else { throw DifferentialExecutionError.tooFewRepeats }
        let all = baseline + variant
        guard Set(all.map(\.runID)).count == all.count else {
            let duplicate = all.map(\.runID).first { id in all.filter { $0.runID == id }.count > 1 } ?? "unknown"
            throw DifferentialExecutionError.duplicateRunID(duplicate)
        }
        let first = all[0]
        guard all.allSatisfy({ $0.experimentID == first.experimentID }) else { throw DifferentialExecutionError.mismatchedExperiment }
        guard all.allSatisfy({ $0.binarySHA256 == first.binarySHA256 }) else { throw DifferentialExecutionError.mismatchedBinary }
        guard all.allSatisfy({ $0.architecture == first.architecture }) else { throw DifferentialExecutionError.mismatchedArchitecture }
        guard all.allSatisfy({ $0.imageUUID == first.imageUUID }) else { throw DifferentialExecutionError.mismatchedImageUUID }
        guard all.allSatisfy({ $0.toolVersion == first.toolVersion }) else { throw DifferentialExecutionError.mismatchedToolVersion }
        let baselineCondition = baseline[0].conditionID
        let variantCondition = variant[0].conditionID
        guard baselineCondition != variantCondition,
              baseline.allSatisfy({ $0.conditionID == baselineCondition }),
              variant.allSatisfy({ $0.conditionID == variantCondition }) else {
            throw DifferentialExecutionError.invalidConditionPair
        }
        guard baseline.allSatisfy({ $0.inputSequence == baseline[0].inputSequence }),
              variant.allSatisfy({ $0.inputSequence == variant[0].inputSequence }) else {
            throw DifferentialExecutionError.inconsistentInputs
        }

        let baselineEvents = baseline.map { Set($0.events.filter { !nondeterministicKinds.contains($0.kind) }) }
        let variantEvents = variant.map { Set($0.events.filter { !nondeterministicKinds.contains($0.kind) }) }
        let baselineStable = intersection(baselineEvents)
        let variantStable = intersection(variantEvents)
        let baselineUnion = baselineEvents.reduce(into: Set<TraceEvent>()) { $0.formUnion($1) }
        let variantUnion = variantEvents.reduce(into: Set<TraceEvent>()) { $0.formUnion($1) }
        let unstableKeys = baselineUnion.subtracting(baselineStable)
            .union(variantUnion.subtracting(variantStable)).map(\.stableKey)
        let ignoredNoiseKeys = Set(all.flatMap(\.events).filter { nondeterministicKinds.contains($0.kind) }.map(\.stableKey))
        let added = variantStable.subtracting(baselineStable)
        let removed = baselineStable.subtracting(variantStable)
        let stateChanges = Set((added.union(removed)).filter { $0.kind == .state }.map(\.identifier))

        return DifferentialResult(
            experimentID: first.experimentID,
            baselineConditionID: baselineCondition,
            variantConditionID: variantCondition,
            binarySHA256: first.binarySHA256,
            architecture: first.architecture,
            baselineRunIDs: baseline.map(\.runID),
            variantRunIDs: variant.map(\.runID),
            baselineStableEvents: sorted(baselineStable),
            variantStableEvents: sorted(variantStable),
            addedStableEvents: sorted(added),
            removedStableEvents: sorted(removed),
            unstableEventKeys: unstableKeys.sorted(),
            ignoredNondeterministicEventKeys: ignoredNoiseKeys.sorted(),
            addedFunctions: added.filter { $0.kind == .function }.map(\.identifier).sorted(),
            removedFunctions: removed.filter { $0.kind == .function }.map(\.identifier).sorted(),
            addedBasicBlocks: added.filter { $0.kind == .basicBlock }.map(\.identifier).sorted(),
            removedBasicBlocks: removed.filter { $0.kind == .basicBlock }.map(\.identifier).sorted(),
            changedStateKeys: stateChanges.sorted(),
            repeatCount: min(baseline.count, variant.count)
        )
    }

    /// Timestamps are descriptive metadata and are normalized by the archive's ISO-8601 codec;
    /// all fields that affect comparison or run identity must remain identical.
    static func sameRunContents(_ lhs: ExecutionTrace, _ rhs: ExecutionTrace) -> Bool {
        lhs.runID == rhs.runID && lhs.experimentID == rhs.experimentID
            && lhs.conditionID == rhs.conditionID && lhs.binarySHA256 == rhs.binarySHA256
            && lhs.imageUUID == rhs.imageUUID && lhs.architecture == rhs.architecture
            && lhs.toolVersion == rhs.toolVersion && lhs.inputSequence == rhs.inputSequence
            && lhs.events == rhs.events && lhs.parentProposalID == rhs.parentProposalID
            && lhs.parentDifferentialEvidenceID == rhs.parentDifferentialEvidenceID
    }

    private static func intersection(_ sets: [Set<TraceEvent>]) -> Set<TraceEvent> {
        guard let first = sets.first else { return [] }
        return sets.dropFirst().reduce(first) { $0.intersection($1) }
    }

    private static func sorted(_ events: Set<TraceEvent>) -> [TraceEvent] {
        events.sorted { $0.stableKey < $1.stableKey }
    }
}

extension DifferentialResult {
    /// Generates a Mermaid flowchart TD visualizing the differential execution contrast.
    public func toMermaid(maximumItems: Int = 32) -> String {
        var lines: [String] = ["flowchart TD"]

        let safeBaseCond = baselineConditionID.replacingOccurrences(of: "\"", with: "'")
        let safeVarCond = variantConditionID.replacingOccurrences(of: "\"", with: "'")

        lines.append("    subgraph Conditions [\"执行条件与输入对比\"]")
        lines.append("        cond_base[\"基线条件: \(safeBaseCond) · 重复 \(baselineRunIDs.count) 次\"]")
        lines.append("        cond_var[\"变体条件: \(safeVarCond) · 重复 \(variantRunIDs.count) 次\"]")
        lines.append("    end")

        lines.append("    subgraph Traces [\"稳定事件对比\"]")
        lines.append("        stable_base[\"基线稳定事件: \(baselineStableEvents.count) 个\"]")
        lines.append("        stable_var[\"变体稳定事件: \(variantStableEvents.count) 个\"]")
        lines.append("    end")

        lines.append("    cond_base --> stable_base")
        lines.append("    cond_var --> stable_var")

        if !addedFunctions.isEmpty || !addedBasicBlocks.isEmpty || !removedFunctions.isEmpty || !removedBasicBlocks.isEmpty {
            lines.append("    subgraph Divergence [\"执行分支差分 (Divergence)\"]")
            if !addedFunctions.isEmpty {
                let fns = addedFunctions.prefix(4).joined(separator: ", ")
                let more = addedFunctions.count > 4 ? " 等 \(addedFunctions.count) 个" : ""
                let safeFns = "\(fns)\(more)".replacingOccurrences(of: "\"", with: "'")
                lines.append("        diff_add_fn[\"➕ 新增函数 (\(addedFunctions.count)): \(safeFns)\"]")
                lines.append("        style diff_add_fn stroke:#16a34a,stroke-width:2px,fill:#f0fdf4")
                lines.append("        stable_var --> diff_add_fn")
            }
            if !addedBasicBlocks.isEmpty {
                let bbs = addedBasicBlocks.prefix(4).joined(separator: ", ")
                let more = addedBasicBlocks.count > 4 ? " 等 \(addedBasicBlocks.count) 个" : ""
                let safeBBs = "\(bbs)\(more)".replacingOccurrences(of: "\"", with: "'")
                lines.append("        diff_add_bb[\"➕ 新增基本块 (\(addedBasicBlocks.count)): \(safeBBs)\"]")
                lines.append("        style diff_add_bb stroke:#16a34a,stroke-width:2px,fill:#f0fdf4")
                lines.append("        stable_var --> diff_add_bb")
            }
            if !removedFunctions.isEmpty {
                let fns = removedFunctions.prefix(4).joined(separator: ", ")
                let more = removedFunctions.count > 4 ? " 等 \(removedFunctions.count) 个" : ""
                let safeFns = "\(fns)\(more)".replacingOccurrences(of: "\"", with: "'")
                lines.append("        diff_rem_fn[\"➖ 减少函数 (\(removedFunctions.count)): \(safeFns)\"]")
                lines.append("        style diff_rem_fn stroke:#dc2626,stroke-width:2px,fill:#fef2f2")
                lines.append("        stable_base --> diff_rem_fn")
            }
            if !removedBasicBlocks.isEmpty {
                let bbs = removedBasicBlocks.prefix(4).joined(separator: ", ")
                let more = removedBasicBlocks.count > 4 ? " 等 \(removedBasicBlocks.count) 个" : ""
                let safeBBs = "\(bbs)\(more)".replacingOccurrences(of: "\"", with: "'")
                lines.append("        diff_rem_bb[\"➖ 减少基本块 (\(removedBasicBlocks.count)): \(safeBBs)\"]")
                lines.append("        style diff_rem_bb stroke:#dc2626,stroke-width:2px,fill:#fef2f2")
                lines.append("        stable_base --> diff_rem_bb")
            }
            lines.append("    end")
        } else {
            lines.append("    subgraph Divergence [\"执行分支差分 (Divergence)\"]")
            lines.append("        diff_identical[\"✔ 基线与变体控制流无差异\"]")
            lines.append("    end")
            lines.append("    stable_base --> diff_identical")
            lines.append("    stable_var --> diff_identical")
        }

        if !unstableEventKeys.isEmpty || !ignoredNondeterministicEventKeys.isEmpty {
            lines.append("    subgraph NoiseFilter [\"噪声过滤 (Noise Filter)\"]")
            if !unstableEventKeys.isEmpty {
                lines.append("        noise_unstable[\"排除不稳定事件: \(unstableEventKeys.count) 个\"]")
            }
            if !ignoredNondeterministicEventKeys.isEmpty {
                lines.append("        noise_nondet[\"忽略非确定性事件: \(ignoredNondeterministicEventKeys.count) 个\"]")
            }
            lines.append("    end")
        }

        return lines.joined(separator: "\n")
    }
}

extension DifferentialExecutionArtifact {
    public func toMermaid(maximumItems: Int = 32) -> String {
        result.toMermaid(maximumItems: maximumItems)
    }
}
