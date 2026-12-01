import CryptoKit
import Foundation

struct DifferentialConstraintRoute: Equatable, Sendable {
    var target: DifferentialSemanticTarget
    var candidate: AutomaticConstraintCandidate
}

/// Restricts automatic Z3 work to functions linked to stable differential events.
/// It does not claim that the changed function caused the observation or that a solved
/// pseudocode predicate is reachable in the original executable.
enum DifferentialConstraintRouter {
    static let maximumCandidates = 4
    static let version = "1"

    static func plan(targets: [DifferentialSemanticTarget], platform: String,
                     architecture: String?) -> [DifferentialConstraintRoute] {
        guard !targets.isEmpty else { return [] }
        let constraintPlan = AutomaticConstraintPlanner.plan(
            functions: targets.map(\.function), platform: platform,
            architecture: architecture, maximumCandidates: maximumCandidates)
        return constraintPlan.candidates.compactMap { candidate in
            guard let target = targets.first(where: {
                $0.function.imageRelativeOffset == candidate.function.imageRelativeOffset
            }) else { return nil }
            return DifferentialConstraintRoute(target: target, candidate: candidate)
        }
    }

    static func evidence(for route: DifferentialConstraintRoute, projectID: String,
                         facts: FileFacts, differentialEvidenceID: String,
                         ghidraEvidenceID: String, constraintEvidence: Evidence,
                         experimentID: String, analysisSliceSHA256: String?) -> Evidence {
        let candidate = route.candidate
        let identity = [projectID, facts.sha256, differentialEvidenceID,
                        candidate.function.imageRelativeOffset,
                        String(candidate.branchIndex), candidate.direction.rawValue,
                        constraintEvidence.id].joined(separator: "|")
        let digest = SHA256.hash(data: Data(identity.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let domainDescription: String
        switch candidate.domain {
        case .signed(let name, let width, let lower, let upper):
            domainDescription = "\(name): Int\(width) [\(lower), \(upper)]"
        case .unsigned(let name, let width, let lower, let upper):
            domainDescription = "\(name): UInt\(width) [\(lower), \(upper)]"
        }
        return Evidence(id: "differential-constraint-route-\(digest.prefix(28))", kind: .derived,
            title: "差分目标分支已路由至约束求解",
            detail: "差分实验 \(experimentID) 的稳定事件将 \(route.target.function.name) @ \(candidate.function.imageRelativeOffset) 选为复核目标。Ghidra 第 \(candidate.branchIndex + 1) 个条件的 \(candidate.direction.rawValue) 分支已由 Z3 求解，输入域为 \(domainDescription)。结果关联约束证据 \(constraintEvidence.id)；这只说明候选满足恢复出的伪代码条件，目标程序未在本步骤中执行，不能据此声称原生路径可达或语义等价。",
            source: "DifferentialConstraintRouter v\(version)；LLVM/Frida 差分、Ghidra 函数与 bounded-constraint-solving",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: facts.architectures.first,
                tool: "differential-constraint-router", toolVersion: version,
                experimentID: experimentID, imageRelativeOffset: candidate.function.imageRelativeOffset,
                relatedEvidenceIDs: [differentialEvidenceID, ghidraEvidenceID, constraintEvidence.id],
                analysisSliceSHA256: analysisSliceSHA256))
    }

    static func matches(_ actual: Evidence, expected: Evidence) -> Bool {
        actual.id == expected.id && actual.kind == expected.kind && actual.title == expected.title
            && actual.detail == expected.detail && actual.source == expected.source
            && actual.provenance == expected.provenance
    }
}
