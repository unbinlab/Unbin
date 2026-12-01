import CryptoKit
import Foundation

enum DifferentialProposalKind: String, Codable, Equatable, Sendable {
    case repeatForStability
    case isolateArgument
    case numericMidpoint
}

struct DifferentialExperimentProposal: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var kind: DifferentialProposalKind
    var experimentID: String
    var baseline: RuntimeExecutionCondition
    var variant: RuntimeExecutionCondition
    var repeatCount: Int
    var changedArgumentIndex: Int?
    var sourceRunIDs: [String]
    var sourceEvidenceIDsByRunID: [String: String]
    var sourceDifferentialEvidenceID: String
    var sourceToolVersion: String
    var rationale: String
    var expectedUncertaintyReduction: String
    var requiresRuntimeAuthorization: Bool
}

struct DifferentialExperimentPlan: Codable, Equatable, Sendable {
    var schemaVersion: Int
    var proposals: [DifferentialExperimentProposal]
    var omittedProposalCount: Int
    var noActionReason: String?
    var collectionContext: DifferentialCollectionContext? = nil
}

/// Deterministically proposes follow-up inputs from already validated differential traces.
/// It never starts the target or claims that an unexecuted proposal is evidence.
enum ExperimentPlanner {
    static let maximumProposals = 16
    static let maximumRepeatCount = 5

    private struct ProposalIdentity: Codable {
        var projectID: String
        var binarySHA256: String
        var sourceExperimentID: String
        var sourceRunIDs: [String]
        var sourceEvidenceIDsByRunID: [String: String]
        var sourceDifferentialEvidenceID: String
        var sourceToolVersion: String
        var collectionContext: DifferentialCollectionContext?
        var kind: DifferentialProposalKind
        var changedArgumentIndex: Int?
        var baselineArguments: [String]
        var variantArguments: [String]
        var repeatCount: Int
    }

    static func plan(projectID: String, binarySHA256: String,
                     baseline: [ExecutionTrace], variant: [ExecutionTrace],
                     result: DifferentialResult,
                     sourceEvidenceIDsByRunID: [String: String],
                     collectionContext: DifferentialCollectionContext? = nil) -> DifferentialExperimentPlan {
        guard let baselineTrace = baseline.first, let variantTrace = variant.first,
              result.experimentID == baselineTrace.experimentID,
              baseline.allSatisfy({ $0.inputSequence == baselineTrace.inputSequence }),
              variant.allSatisfy({ $0.inputSequence == variantTrace.inputSequence }),
              Set(sourceEvidenceIDsByRunID.keys) == Set((baseline + variant).map(\.runID)) else {
            return DifferentialExperimentPlan(schemaVersion: 1, proposals: [], omittedProposalCount: 0,
                noActionReason: "轨迹输入或来源映射不完整；未生成后续实验草案。",
                collectionContext: collectionContext)
        }

        let baselineCondition = RuntimeExecutionCondition(id: "baseline", inputSequence: baselineTrace.inputSequence)
        let allSourceRunIDs = (baseline + variant).map(\.runID).sorted()
        let toolVersion = baselineTrace.toolVersion
        let sourceDifferentialEvidenceID = differentialEvidenceID(result)
        var candidates: [(DifferentialProposalKind, Int?, [String], Int, String, String)] = []

        if !result.unstableEventKeys.isEmpty, result.repeatCount < maximumRepeatCount {
            candidates.append((.repeatForStability, nil, variantTrace.inputSequence, maximumRepeatCount,
                "同一实验仍有跨重复运行不稳定的结构事件。",
                "追加相同输入的重复实验，观察不稳定事件是否收敛为稳定差异。"))
        }

        let baselineArguments = baselineTrace.inputSequence
        let variantArguments = variantTrace.inputSequence
        let hasStableBehaviorDifference = !result.addedStableEvents.isEmpty || !result.removedStableEvents.isEmpty
        if hasStableBehaviorDifference, baselineArguments != variantArguments {
            let changedIndices = (0..<max(baselineArguments.count, variantArguments.count)).filter { index in
                index >= baselineArguments.count || index >= variantArguments.count
                    || baselineArguments[index] != variantArguments[index]
            }
            if changedIndices.count == 1, let index = changedIndices.first,
               baselineArguments.indices.contains(index), variantArguments.indices.contains(index),
               let lower = Int64(baselineArguments[index]), let upper = Int64(variantArguments[index]), lower != upper,
               let midpoint = midpointBetween(lower, upper) {
                var probe = baselineArguments
                probe[index] = String(midpoint)
                candidates.append((.numericMidpoint, index, probe, 2,
                    "只有 argv[\(index)] 不同，且两个已观察值之间存在未测试的整数。",
                    "测试一个中间输入，观察稳定差异是否也出现在此值；不假设分支行为单调。"))
            } else if changedIndices.count > 1 {
                for index in changedIndices {
                    var probe = baselineArguments
                    if baselineArguments.indices.contains(index), variantArguments.indices.contains(index) {
                        probe[index] = variantArguments[index]
                    } else if variantArguments.indices.contains(index) {
                        probe.append(variantArguments[index])
                    } else if probe.indices.contains(index) {
                        probe.remove(at: index)
                    }
                    guard probe != baselineArguments, probe != variantArguments else { continue }
                    candidates.append((.isolateArgument, index, probe, 2,
                        "基线与变体有多个 argv 位置同时变化。",
                        "仅改变 argv[\(index)] 并保持其余基线参数不变，判断该参数是否足以复现稳定差异。"))
                }
            }
        }

        let omitted = max(0, candidates.count - maximumProposals)
        let selected = Array(candidates.prefix(maximumProposals))
        let proposals = selected.map { kind, index, inputs, repeats, rationale, uncertainty in
            makeProposal(projectID: projectID, binarySHA256: binarySHA256,
                sourceExperimentID: result.experimentID, sourceRunIDs: allSourceRunIDs,
                sourceEvidenceIDsByRunID: sourceEvidenceIDsByRunID,
                sourceDifferentialEvidenceID: sourceDifferentialEvidenceID, sourceToolVersion: toolVersion,
                collectionContext: collectionContext,
                kind: kind, changedArgumentIndex: index, baseline: baselineCondition,
                variantArguments: inputs, repeatCount: repeats, rationale: rationale,
                expectedUncertaintyReduction: uncertainty)
        }
        return DifferentialExperimentPlan(schemaVersion: 1, proposals: proposals,
            omittedProposalCount: omitted,
            noActionReason: proposals.isEmpty
                ? "现有重复轨迹没有足够的稳定差异与输入变化来提出有证据依据的下一步实验。"
                : nil,
            collectionContext: collectionContext)
    }

    private static func makeProposal(projectID: String, binarySHA256: String, sourceExperimentID: String,
                                     sourceRunIDs: [String], sourceEvidenceIDsByRunID: [String: String],
                                     sourceDifferentialEvidenceID: String,
                                     sourceToolVersion: String,
                                     collectionContext: DifferentialCollectionContext?,
                                     kind: DifferentialProposalKind,
                                     changedArgumentIndex: Int?, baseline: RuntimeExecutionCondition,
                                     variantArguments: [String], repeatCount: Int, rationale: String,
                                     expectedUncertaintyReduction: String) -> DifferentialExperimentProposal {
        let identity = ProposalIdentity(projectID: projectID, binarySHA256: binarySHA256,
            sourceExperimentID: sourceExperimentID, sourceRunIDs: sourceRunIDs,
            sourceEvidenceIDsByRunID: sourceEvidenceIDsByRunID,
            sourceDifferentialEvidenceID: sourceDifferentialEvidenceID,
            sourceToolVersion: sourceToolVersion, collectionContext: collectionContext,
            kind: kind, changedArgumentIndex: changedArgumentIndex,
            baselineArguments: baseline.inputSequence, variantArguments: variantArguments,
            repeatCount: repeatCount)
        let encoded = (try? JSONEncoder.revo.encode(identity)) ?? Data()
        let digest = SHA256.hash(data: encoded).map { String(format: "%02x", $0) }.joined()
        let short = String(digest.prefix(28))
        return DifferentialExperimentProposal(id: "experiment-plan-\(short)", kind: kind,
            experimentID: "planned-\(String(digest.prefix(24)))",
            baseline: baseline,
            variant: RuntimeExecutionCondition(id: "variant", inputSequence: variantArguments),
            repeatCount: repeatCount, changedArgumentIndex: changedArgumentIndex,
            sourceRunIDs: sourceRunIDs, sourceEvidenceIDsByRunID: sourceEvidenceIDsByRunID,
            sourceDifferentialEvidenceID: sourceDifferentialEvidenceID,
            sourceToolVersion: sourceToolVersion, rationale: rationale,
            expectedUncertaintyReduction: expectedUncertaintyReduction,
            requiresRuntimeAuthorization: true)
    }

    private static func midpointBetween(_ first: Int64, _ second: Int64) -> Int64? {
        let lower = min(first, second)
        let upper = max(first, second)
        let (difference, overflow) = upper.subtractingReportingOverflow(lower)
        guard !overflow, difference > 1 else { return nil }
        return lower + difference / 2
    }

    private static func differentialEvidenceID(_ result: DifferentialResult) -> String {
        let experimentDigest = SHA256.hash(data: Data(result.experimentID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let conditionKey = "\(result.baselineConditionID)\u{1f}\(result.variantConditionID)"
        let comparisonDigest = SHA256.hash(data: Data(conditionKey.utf8))
            .map { String(format: "%02x", $0) }.joined()
        return "execution-diff-\(experimentDigest.prefix(20))-\(comparisonDigest.prefix(20))"
    }
}
