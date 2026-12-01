import CryptoKit
import Foundation

enum DifferentialProposalOutcome: String, Codable, Equatable {
    case testedInputMatchesParentBaseline
    case testedInputMatchesParentVariant
    case testedInputShowsNovelBehavior
    case baselineBehaviorDrifted
    case priorInstabilityNotObserved
    case priorInstabilityPersists
    case instabilityProfileChanged
}

/// A deterministic, bounded comparison between a saved experiment proposal and its child run.
/// It records exact stable-event set matches; it does not claim semantic equivalence or monotonicity.
struct DifferentialProposalAssessment: Codable, Equatable {
    var schemaVersion: Int
    var projectID: String
    var binarySHA256: String
    var sourceDifferentialEvidenceID: String
    var sourceExperimentID: String
    var proposalID: String
    var childExperimentID: String
    var kind: DifferentialProposalKind
    var expectedUncertaintyReduction: String
    var outcome: DifferentialProposalOutcome
    var summary: String
    var baselineStableEventsMatchParent: Bool
    var childVariantMatchesParentBaseline: Bool
    var childVariantMatchesParentVariant: Bool
    var parentUnstableEventKeys: [String]
    var childUnstableEventKeys: [String]
    var instabilityKeysNoLongerPresent: [String]
    var newlyUnstableEventKeys: [String]

    // Keep the worst-case serialized assessment comfortably below the 64 MiB artifact limit.
    static let maximumComparedEventKeys = 4_096
    static let maximumEventKeyBytes = 1_024

    static func evidenceID(childDifferentialEvidenceID: String, proposalID: String) -> String {
        let identity = "\(childDifferentialEvidenceID)\u{1f}\(proposalID)"
        let digest = SHA256.hash(data: Data(identity.utf8)).map { String(format: "%02x", $0) }.joined()
        return "differential-assessment-\(digest.prefix(28))"
    }

    static func evaluate(projectID: String, binarySHA256: String,
                         sourceDifferentialEvidenceID: String,
                         parent: DifferentialExecutionArtifact,
                         proposal: DifferentialExperimentProposal,
                         childExperimentID: String,
                         childBaseline: [ExecutionTrace], childVariant: [ExecutionTrace],
                         childResult: DifferentialResult,
                         collectionContext: DifferentialCollectionContext?) throws -> DifferentialProposalAssessment {
        guard parent.schemaVersion >= 3, parent.projectID == projectID,
              parent.binarySHA256 == binarySHA256,
              parent.experimentPlan?.proposals.contains(proposal) == true,
              proposal.sourceDifferentialEvidenceID == sourceDifferentialEvidenceID,
              proposal.experimentID == childExperimentID,
              proposal.requiresRuntimeAuthorization,
              proposal.repeatCount == childBaseline.count,
              proposal.repeatCount == childVariant.count,
              parent.collectionContext?.supportsFollowUp == true,
              collectionContext == parent.collectionContext,
              childResult.experimentID == childExperimentID,
              childResult.binarySHA256 == binarySHA256,
              childBaseline.allSatisfy({ $0.experimentID == childExperimentID
                  && $0.conditionID == proposal.baseline.id
                  && $0.inputSequence == proposal.baseline.inputSequence
                  && $0.parentProposalID == proposal.id
                  && $0.parentDifferentialEvidenceID == sourceDifferentialEvidenceID }),
              childVariant.allSatisfy({ $0.experimentID == childExperimentID
                  && $0.conditionID == proposal.variant.id
                  && $0.inputSequence == proposal.variant.inputSequence
                  && $0.parentProposalID == proposal.id
                  && $0.parentDifferentialEvidenceID == sourceDifferentialEvidenceID }) else {
            throw DifferentialProposalAssessmentError.invalidLineage
        }

        let recomputed = try DifferentialExecution.compare(baseline: childBaseline, variant: childVariant)
        guard recomputed == childResult else { throw DifferentialProposalAssessmentError.childResultMismatch }

        let parentUnstable = Set(parent.result.unstableEventKeys)
        let childUnstable = Set(childResult.unstableEventKeys)
        let noLongerUnstable = parentUnstable.subtracting(childUnstable)
        let newlyUnstable = childUnstable.subtracting(parentUnstable)
        let comparedKeys = parentUnstable.union(childUnstable)
        guard comparedKeys.count <= maximumComparedEventKeys,
              comparedKeys.allSatisfy({ $0.utf8.count <= maximumEventKeyBytes }) else {
            throw DifferentialProposalAssessmentError.eventSetTooLarge
        }

        let parentBaseline = Set(parent.result.baselineStableEvents)
        let parentVariant = Set(parent.result.variantStableEvents)
        let childBaselineSet = Set(childResult.baselineStableEvents)
        let childVariantSet = Set(childResult.variantStableEvents)
        let baselineMatches = childBaselineSet == parentBaseline
        let variantMatchesBaseline = childVariantSet == parentBaseline
        let variantMatchesVariant = childVariantSet == parentVariant

        let outcome: DifferentialProposalOutcome
        let summary: String
        if proposal.kind == .repeatForStability {
            if noLongerUnstable.isEmpty && newlyUnstable.isEmpty {
                outcome = .priorInstabilityPersists
                summary = "后续重复运行仍观察到相同的不稳定事件。"
            } else if noLongerUnstable.isEmpty {
                outcome = .instabilityProfileChanged
                summary = "后续重复运行改变了不稳定事件集合；需保留差异并继续调查。"
            } else if newlyUnstable.isEmpty {
                outcome = .priorInstabilityNotObserved
                summary = "部分先前不稳定事件在本轮重复中未再出现；这不证明程序行为已确定。"
            } else {
                outcome = .instabilityProfileChanged
                summary = "后续重复运行改变了不稳定事件集合；需保留差异并继续调查。"
            }
        } else if !baselineMatches {
            outcome = .baselineBehaviorDrifted
            summary = "重跑基线的稳定事件集合与父实验不同，本轮不对变体作因果归因。"
        } else if variantMatchesVariant {
            outcome = .testedInputMatchesParentVariant
            switch proposal.kind {
            case .isolateArgument:
                summary = "单参数变体与父实验变体具有相同稳定事件集合；仅在本次输入和采样范围内支持该参数足以复现差异。"
            case .numericMidpoint:
                summary = "中间值与父实验变体具有相同稳定事件集合；此单点结果不证明行为单调或阈值位置。"
            case .repeatForStability:
                summary = "重复提案结果与父实验变体一致；仍需查看不稳定事件集合。"
            }
        } else if variantMatchesBaseline {
            outcome = .testedInputMatchesParentBaseline
            switch proposal.kind {
            case .isolateArgument:
                summary = "单参数变体与父实验基线具有相同稳定事件集合；该单独变化未复现父实验差异。"
            case .numericMidpoint:
                summary = "中间值与父实验基线具有相同稳定事件集合；此单点结果不证明行为单调或阈值位置。"
            case .repeatForStability:
                summary = "重复提案结果与父实验基线一致；仍需查看不稳定事件集合。"
            }
        } else {
            outcome = .testedInputShowsNovelBehavior
            summary = "测试输入产生了不同于父实验基线与变体的稳定事件集合；已保留为新行为线索。"
        }

        return DifferentialProposalAssessment(schemaVersion: 1, projectID: projectID,
            binarySHA256: binarySHA256, sourceDifferentialEvidenceID: sourceDifferentialEvidenceID,
            sourceExperimentID: parent.experimentID, proposalID: proposal.id,
            childExperimentID: childExperimentID, kind: proposal.kind,
            expectedUncertaintyReduction: proposal.expectedUncertaintyReduction,
            outcome: outcome, summary: summary,
            baselineStableEventsMatchParent: baselineMatches,
            childVariantMatchesParentBaseline: variantMatchesBaseline,
            childVariantMatchesParentVariant: variantMatchesVariant,
            parentUnstableEventKeys: parent.result.unstableEventKeys.sorted(),
            childUnstableEventKeys: childResult.unstableEventKeys.sorted(),
            instabilityKeysNoLongerPresent: noLongerUnstable.sorted(),
            newlyUnstableEventKeys: newlyUnstable.sorted())
    }

    func evidenceRecord(childDifferentialEvidenceID: String) -> Evidence {
        Evidence(id: Self.evidenceID(childDifferentialEvidenceID: childDifferentialEvidenceID,
                    proposalID: proposalID),
            kind: .derived, title: "差分后续实验结果已评估",
            detail: "\(summary)\n预期减少的不确定性：\(expectedUncertaintyReduction)\n评估仅比较重复运行中的稳定事件集合，不代表语义等价，也不证明输入行为单调。",
            source: "DifferentialProposalAssessment / v1",
            provenance: EvidenceProvenance(projectID: projectID,
                binarySHA256: binarySHA256, tool: "execution-differential-assessment",
                toolVersion: "1", experimentID: childExperimentID,
                relatedEvidenceIDs: [sourceDifferentialEvidenceID, childDifferentialEvidenceID].sorted()))
    }

    func matchesEvidenceRecord(_ evidence: Evidence, childDifferentialEvidenceID: String) -> Bool {
        let expected = evidenceRecord(childDifferentialEvidenceID: childDifferentialEvidenceID)
        return evidence.id == expected.id && evidence.kind == expected.kind
            && evidence.title == expected.title && evidence.detail == expected.detail
            && evidence.source == expected.source && evidence.provenance == expected.provenance
    }
}

enum DifferentialProposalAssessmentError: Error, Equatable {
    case invalidLineage
    case childResultMismatch
    case eventSetTooLarge
}
