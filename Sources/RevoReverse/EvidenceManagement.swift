import Foundation

enum EvidenceManagementError: LocalizedError, Equatable {
    case duplicateEvidenceID(String)
    case verifiedClaimMissingScope(String)
    case verifiedClaimMissingObservedEvidence(String)
    case danglingReference(evidenceID: String, referenceID: String)
    case crossBinaryReference(evidenceID: String, referenceID: String)

    var errorDescription: String? {
        switch self {
        case .duplicateEvidenceID(let id): "证据 ID 重复：\(id)"
        case .verifiedClaimMissingScope(let id): "Verified 证据 \(id) 缺少明确的验证范围。"
        case .verifiedClaimMissingObservedEvidence(let id): "Verified 证据 \(id) 必须引用至少一条 Observed 或 Derived 依据。"
        case .danglingReference(let id, let reference): "证据 \(id) 引用了不存在的证据 \(reference)。"
        case .crossBinaryReference(let id, let reference): "证据 \(id) 与引用 \(reference) 的二进制哈希不一致。"
        }
    }
}

struct EvidenceManagementRequest: Codable {
    var existing: [Evidence]
    var additions: [Evidence]
    var query: String?
    var kinds: [EvidenceKind]?
}

/// Append-only evidence storage and search. It never edits an existing evidence kind
/// or converts an Inferred record into Verified.
enum EvidenceManagement {
    static func append(existing: [Evidence], additions: [Evidence]) throws -> [Evidence] {
        let combined = existing + additions
        var byID: [String: Evidence] = [:]
        for evidence in combined {
            guard byID[evidence.id] == nil else { throw EvidenceManagementError.duplicateEvidenceID(evidence.id) }
            byID[evidence.id] = evidence
        }

        for evidence in additions where evidence.kind == .verified {
            guard let provenance = evidence.provenance,
                  let scope = provenance.verificationScope?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !scope.isEmpty else {
                throw EvidenceManagementError.verifiedClaimMissingScope(evidence.id)
            }
            let linked = try provenance.relatedEvidenceIDs.map { referenceID -> Evidence in
                guard let reference = byID[referenceID], referenceID != evidence.id else {
                    throw EvidenceManagementError.danglingReference(evidenceID: evidence.id, referenceID: referenceID)
                }
                if let currentHash = provenance.binarySHA256,
                   let referenceHash = reference.provenance?.binarySHA256,
                   currentHash != referenceHash {
                    throw EvidenceManagementError.crossBinaryReference(evidenceID: evidence.id, referenceID: referenceID)
                }
                return reference
            }
            guard linked.contains(where: { $0.kind == .observed || $0.kind == .derived }) else {
                throw EvidenceManagementError.verifiedClaimMissingObservedEvidence(evidence.id)
            }
        }
        return combined
    }

    static func search(_ evidence: [Evidence], query: String? = nil, kinds: [EvidenceKind]? = nil) -> [Evidence] {
        let normalizedQuery = query?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let allowedKinds = kinds.map(Set.init)
        return evidence.filter { item in
            if let allowedKinds, !allowedKinds.contains(item.kind) { return false }
            guard let normalizedQuery, !normalizedQuery.isEmpty else { return true }
            return [item.title, item.detail, item.source].contains { $0.lowercased().contains(normalizedQuery) }
        }
    }
}
