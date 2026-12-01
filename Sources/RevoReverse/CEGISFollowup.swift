import CryptoKit
import Foundation

/// A persisted, evidence-bound CEGIS proposal. It is a plan only: the reference program
/// still requires a fresh per-run authorization before it can execute.
struct CEGISFollowupPlan: Codable, Equatable, Sendable {
    var constraintEvidenceID: String?
    var functionOffset: String
    var argumentPrefix: [String]
    var domain: ClosedRange<Int64>
    var maximumNodes: Int

    var isValid: Bool {
        let span = domain.upperBound.subtractingReportingOverflow(domain.lowerBound)
        return constraintEvidenceID.map { !$0.isEmpty && $0.utf8.count <= 512 } ?? true
            && !functionOffset.isEmpty && functionOffset.utf8.count <= 128
            && argumentPrefix.count <= 32
            && argumentPrefix.allSatisfy { $0.utf8.count <= 4_096 && !$0.utf8.contains(0) }
            && !span.overflow && span.partialValue >= 0 && span.partialValue < 256
            && (1...7).contains(maximumNodes)
    }
}

/// Stable identity shared by automatic planning and authorized CEGIS execution.
/// Keep the encoded fields aligned with the identity used by existing CEGIS artifacts.
enum CEGISRequestIdentity {
    private struct Request: Codable {
        var projectID: String
        var binarySHA256: String
        var functionOffset: String
        var argumentPrefix: [String]
        var domain: ClosedRange<Int64>
        var maximumNodes: Int
    }

    private struct SeededRequest: Codable {
        var projectID: String
        var binarySHA256: String
        var functionOffset: String
        var argumentPrefix: [String]
        var domain: ClosedRange<Int64>
        var maximumNodes: Int
        var constraintEvidenceID: String
    }

    static func digest(projectID: String, binarySHA256: String, plan: CEGISFollowupPlan) throws -> String {
        guard plan.isValid else { throw ResearchOrchestratorError.invalidCEGISFollowupPlan("参数超出限制。") }
        let data: Data
        if let constraintEvidenceID = plan.constraintEvidenceID {
            data = try JSONEncoder.revo.encode(SeededRequest(projectID: projectID,
                binarySHA256: binarySHA256, functionOffset: plan.functionOffset,
                argumentPrefix: plan.argumentPrefix, domain: plan.domain,
                maximumNodes: plan.maximumNodes, constraintEvidenceID: constraintEvidenceID))
        } else {
            data = try JSONEncoder.revo.encode(Request(projectID: projectID, binarySHA256: binarySHA256,
                functionOffset: plan.functionOffset, argumentPrefix: plan.argumentPrefix,
                domain: plan.domain, maximumNodes: plan.maximumNodes))
        }
        let digest = SHA256.hash(data: Data(data.base64EncodedString().utf8))
            .map { String(format: "%02x", $0) }.joined()
        return digest
    }

    static func evidenceID(projectID: String, binarySHA256: String, plan: CEGISFollowupPlan) throws -> String {
        "cegis-\(try digest(projectID: projectID, binarySHA256: binarySHA256, plan: plan).prefix(28))"
    }

    static func requestPrefix(projectID: String, binarySHA256: String, plan: CEGISFollowupPlan) throws -> String {
        "\(try evidenceID(projectID: projectID, binarySHA256: binarySHA256, plan: plan))-request-"
    }
}
