import Foundation

enum WorkbenchProposalKind: String, Codable, CaseIterable, Sendable {
    case renameFunction = "rename_function"
    case addComment = "add_comment"
    case polishPseudocode = "polish_pseudocode"

    var displayLabel: String {
        switch self {
        case .renameFunction: return UnbinL10n.t("Rename", "命名建议")
        case .addComment: return UnbinL10n.t("Comment", "注释建议")
        case .polishPseudocode: return UnbinL10n.t("Polish", "代码润色")
        }
    }
}

enum WorkbenchProposalOrigin: String, Codable, Equatable, Sendable {
    case aiSuggested = "ai_suggested"
    case userManual = "user_manual"
}

enum WorkbenchProposalStatus: String, Codable, Equatable, Sendable {
    case pendingReview = "pending_review"
    case accepted = "accepted"
    case rejected = "rejected"
    case reverted = "reverted"

    var displayLabel: String {
        switch self {
        case .pendingReview: return UnbinL10n.t("Pending", "待审阅")
        case .accepted: return UnbinL10n.t("Accepted", "已接受")
        case .rejected: return UnbinL10n.t("Rejected", "已拒绝")
        case .reverted: return UnbinL10n.t("Reverted", "已撤销")
        }
    }
}

enum WorkbenchDiffLineKind: String, Codable, Equatable, Sendable {
    case unchanged
    case removed
    case added
}

struct WorkbenchDiffLine: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var kind: WorkbenchDiffLineKind
    var text: String

    var prefix: String {
        switch kind {
        case .unchanged: return " "
        case .removed: return "-"
        case .added: return "+"
        }
    }
}

struct WorkbenchReviewProposal: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var projectID: String
    var targetAddress: String
    var kind: WorkbenchProposalKind
    var origin: WorkbenchProposalOrigin
    var evidenceLevel: EvidenceKind
    var modelName: String?
    var rationale: String
    var citedFunctionAddresses: [String]
    var citedEvidenceIDs: [String]
    /// Immutable snapshot of the original Ghidra name, prior comment, or original Ghidra pseudocode.
    var originalValue: String
    var proposedValue: String
    var status: WorkbenchProposalStatus
    var createdAt: Date
    var reviewedAt: Date?

    init(
        id: String = UUID().uuidString,
        projectID: String,
        targetAddress: String,
        kind: WorkbenchProposalKind,
        origin: WorkbenchProposalOrigin = .aiSuggested,
        evidenceLevel: EvidenceKind = .inferred,
        modelName: String? = nil,
        rationale: String,
        citedFunctionAddresses: [String] = [],
        citedEvidenceIDs: [String] = [],
        originalValue: String,
        proposedValue: String,
        status: WorkbenchProposalStatus = .pendingReview,
        createdAt: Date = Date(),
        reviewedAt: Date? = nil
    ) {
        self.id = id
        self.projectID = projectID
        self.targetAddress = targetAddress
        self.kind = kind
        self.origin = origin
        self.evidenceLevel = origin == .aiSuggested ? .inferred : evidenceLevel
        self.modelName = modelName
        self.rationale = rationale
        self.citedFunctionAddresses = citedFunctionAddresses
        self.citedEvidenceIDs = citedEvidenceIDs
        self.originalValue = originalValue
        self.proposedValue = proposedValue
        self.status = status
        self.createdAt = createdAt
        self.reviewedAt = reviewedAt
    }

    var diffLines: [WorkbenchDiffLine] {
        WorkbenchReviewService.computeLineDiff(original: originalValue, proposed: proposedValue)
    }
}

struct WorkbenchEffectivePseudocode: Equatable, Sendable {
    var text: String
    var isPolished: Bool
    var provenanceLabel: String
    var activeProposalID: String?
    var originalPseudocode: String
}

enum WorkbenchReviewError: LocalizedError, Equatable, Sendable {
    case unknownTargetAddress(String)
    case emptyProposedValue
    case noEffectiveChange
    case fabricatedCitation([String])
    case proposalNotFound(String)
    case invalidStateTransition(current: WorkbenchProposalStatus, attempted: String)

    var errorDescription: String? {
        switch self {
        case .unknownTargetAddress(let addr):
            return UnbinL10n.t("Target function \(addr) not found in Ghidra results.", "目标函数地址 \(addr) 不存在于当前 Ghidra 分析结果中。")
        case .emptyProposedValue:
            return UnbinL10n.t("Proposal content cannot be empty.", "建议内容不能为空。")
        case .noEffectiveChange:
            return UnbinL10n.t("Proposal matches original output; nothing to save.", "建议内容与原始结果完全一致，无需创建差异建议。")
        case .fabricatedCitation(let items):
            return UnbinL10n.t("Blocked unverified references: \(items.joined(separator: ", "))", "拒绝保存包含未验证引用的建议：\(items.joined(separator: ", "))")
        case .proposalNotFound(let id):
            return UnbinL10n.t("Proposal not found: \(id)", "未找到审阅建议：\(id)")
        case .invalidStateTransition(let current, let attempted):
            return UnbinL10n.t("Cannot \(attempted) proposal in state \(current.displayLabel).", "建议当前状态为 \(current.displayLabel)，无法执行\(attempted)。")
        }
    }
}

/// Manages reviewable AI/user naming, comment, and pseudocode polish proposals with line diffs and undo.
/// Never mutates `GhidraResult`; all accepted overlays are stored separately in SQLite and remain reversible.
enum WorkbenchReviewService {
    static func computeLineDiff(original: String, proposed: String) -> [WorkbenchDiffLine] {
        let oldLines = original.isEmpty ? [] : original.components(separatedBy: "\n")
        let newLines = proposed.isEmpty ? [] : proposed.components(separatedBy: "\n")

        let m = oldLines.count
        let n = newLines.count
        // Standard LCS table for deterministic minimal line diffs (bounded for UI responsiveness).
        if m * n > 250_000 {
            var fallback: [WorkbenchDiffLine] = []
            for (idx, line) in oldLines.enumerated() {
                fallback.append(WorkbenchDiffLine(id: "r-\(idx)", kind: .removed, text: line))
            }
            for (idx, line) in newLines.enumerated() {
                fallback.append(WorkbenchDiffLine(id: "a-\(idx)", kind: .added, text: line))
            }
            return fallback
        }

        var dp = Array(repeating: Array(repeating: 0, count: n + 1), count: m + 1)
        if m > 0 && n > 0 {
            for i in stride(from: m - 1, through: 0, by: -1) {
                for j in stride(from: n - 1, through: 0, by: -1) {
                    if oldLines[i] == newLines[j] {
                        dp[i][j] = dp[i + 1][j + 1] + 1
                    } else {
                        dp[i][j] = max(dp[i + 1][j], dp[i][j + 1])
                    }
                }
            }
        }

        var result: [WorkbenchDiffLine] = []
        var i = 0
        var j = 0
        var seq = 0
        while i < m && j < n {
            if oldLines[i] == newLines[j] {
                result.append(WorkbenchDiffLine(id: "u-\(seq)", kind: .unchanged, text: oldLines[i]))
                i += 1
                j += 1
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                result.append(WorkbenchDiffLine(id: "r-\(seq)", kind: .removed, text: oldLines[i]))
                i += 1
            } else {
                result.append(WorkbenchDiffLine(id: "a-\(seq)", kind: .added, text: newLines[j]))
                j += 1
            }
            seq += 1
        }
        while i < m {
            result.append(WorkbenchDiffLine(id: "r-\(seq)", kind: .removed, text: oldLines[i]))
            i += 1
            seq += 1
        }
        while j < n {
            result.append(WorkbenchDiffLine(id: "a-\(seq)", kind: .added, text: newLines[j]))
            j += 1
            seq += 1
        }
        return result
    }

    @MainActor
    @discardableResult
    static func createProposal(
        project: StudyProject,
        ghidraResult: GhidraResult,
        targetAddress: String,
        kind: WorkbenchProposalKind,
        proposedValue: String,
        rationale: String,
        origin: WorkbenchProposalOrigin = .aiSuggested,
        modelName: String? = nil,
        citedFunctionAddresses: [String] = [],
        citedEvidenceIDs: [String] = [],
        store: ProjectStore = .shared
    ) throws -> WorkbenchReviewProposal {
        let trimmedProposal = proposedValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedProposal.isEmpty else {
            throw WorkbenchReviewError.emptyProposedValue
        }

        let normalizedTarget = SemanticContextBuilder.normalizeHex(targetAddress)
        guard let fn = ghidraResult.functions.first(where: {
            SemanticContextBuilder.normalizeHex($0.entryAddress) == normalizedTarget
        }) else {
            throw WorkbenchReviewError.unknownTargetAddress(targetAddress)
        }

        // Fail-closed citation validation against actual Ghidra functions and project evidence.
        let validAddresses = Set(ghidraResult.functions.map { SemanticContextBuilder.normalizeHex($0.entryAddress) })
        let validEvidenceIDs = Set(project.evidence.map(\.id))
        var fabricated: [String] = []
        for addr in citedFunctionAddresses {
            let norm = SemanticContextBuilder.normalizeHex(addr)
            if norm.isEmpty || !validAddresses.contains(norm) {
                fabricated.append(addr)
            }
        }
        for evID in citedEvidenceIDs {
            let trimmed = evID.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || !validEvidenceIDs.contains(trimmed) {
                fabricated.append("evidence:\(evID)")
            }
        }
        if !fabricated.isEmpty {
            throw WorkbenchReviewError.fabricatedCitation(Array(Set(fabricated)).sorted())
        }

        let existingAnnotations = (try? store.annotations(forProjectID: project.id)) ?? []
        let currentAnnotation = existingAnnotations.first {
            SemanticContextBuilder.normalizeHex($0.targetAddress) == normalizedTarget
        }

        let originalValue: String
        switch kind {
        case .renameFunction:
            originalValue = fn.name
        case .addComment:
            originalValue = currentAnnotation?.note ?? ""
        case .polishPseudocode:
            originalValue = fn.pseudocode
        }

        if originalValue == proposedValue {
            throw WorkbenchReviewError.noEffectiveChange
        }

        let proposal = WorkbenchReviewProposal(
            projectID: project.id,
            targetAddress: fn.entryAddress,
            kind: kind,
            origin: origin,
            evidenceLevel: origin == .aiSuggested ? .inferred : .derived,
            modelName: modelName,
            rationale: rationale,
            citedFunctionAddresses: citedFunctionAddresses,
            citedEvidenceIDs: citedEvidenceIDs,
            originalValue: originalValue,
            proposedValue: proposedValue,
            status: .pendingReview
        )
        try store.saveProposal(proposal)
        return proposal
    }

    @MainActor
    @discardableResult
    static func accept(
        proposalID: String,
        projectID: String,
        ghidraResult: GhidraResult,
        store: ProjectStore = .shared
    ) throws -> WorkbenchReviewProposal {
        let all = try store.proposals(forProjectID: projectID)
        guard var target = all.first(where: { $0.id == proposalID }) else {
            throw WorkbenchReviewError.proposalNotFound(proposalID)
        }
        guard target.status == .pendingReview || target.status == .reverted else {
            throw WorkbenchReviewError.invalidStateTransition(current: target.status, attempted: UnbinL10n.t("accept", "接受"))
        }

        target.status = .accepted
        target.reviewedAt = Date()
        try store.saveProposal(target)
        try syncOverlayAnnotation(for: target.targetAddress, projectID: projectID, ghidraResult: ghidraResult, store: store)
        return target
    }

    @MainActor
    @discardableResult
    static func reject(
        proposalID: String,
        projectID: String,
        store: ProjectStore = .shared
    ) throws -> WorkbenchReviewProposal {
        let all = try store.proposals(forProjectID: projectID)
        guard var target = all.first(where: { $0.id == proposalID }) else {
            throw WorkbenchReviewError.proposalNotFound(proposalID)
        }
        guard target.status == .pendingReview else {
            throw WorkbenchReviewError.invalidStateTransition(current: target.status, attempted: UnbinL10n.t("reject", "拒绝"))
        }
        target.status = .rejected
        target.reviewedAt = Date()
        try store.saveProposal(target)
        return target
    }

    @MainActor
    @discardableResult
    static func undo(
        proposalID: String,
        projectID: String,
        ghidraResult: GhidraResult,
        store: ProjectStore = .shared
    ) throws -> WorkbenchReviewProposal {
        let all = try store.proposals(forProjectID: projectID)
        guard var target = all.first(where: { $0.id == proposalID }) else {
            throw WorkbenchReviewError.proposalNotFound(proposalID)
        }
        guard target.status == .accepted else {
            throw WorkbenchReviewError.invalidStateTransition(current: target.status, attempted: UnbinL10n.t("undo", "撤销"))
        }
        target.status = .reverted
        target.reviewedAt = Date()
        try store.saveProposal(target)
        try syncOverlayAnnotation(for: target.targetAddress, projectID: projectID, ghidraResult: ghidraResult, store: store)
        return target
    }

    static func effectivePseudocode(
        for function: GhidraFunction,
        proposals: [WorkbenchReviewProposal]
    ) -> WorkbenchEffectivePseudocode {
        let normEntry = SemanticContextBuilder.normalizeHex(function.entryAddress)
        let acceptedPolish = proposals
            .filter {
                SemanticContextBuilder.normalizeHex($0.targetAddress) == normEntry
                && $0.kind == .polishPseudocode
                && $0.status == .accepted
            }
            .sorted { ($0.reviewedAt ?? $0.createdAt) > ($1.reviewedAt ?? $1.createdAt) }
            .first

        if let polish = acceptedPolish {
            return WorkbenchEffectivePseudocode(
                text: polish.proposedValue,
                isPolished: true,
                provenanceLabel: UnbinL10n.t("AI Polished (Accepted · Inferred)", "AI 润色（已接受 · Inferred）"),
                activeProposalID: polish.id,
                originalPseudocode: function.pseudocode
            )
        }
        return WorkbenchEffectivePseudocode(
            text: function.pseudocode,
            isPolished: false,
            provenanceLabel: UnbinL10n.t("Ghidra Decompiled (Observed)", "Ghidra 反编译（Observed）"),
            activeProposalID: nil,
            originalPseudocode: function.pseudocode
        )
    }

    @MainActor
    private static func syncOverlayAnnotation(
        for targetAddress: String,
        projectID: String,
        ghidraResult: GhidraResult,
        store: ProjectStore
    ) throws {
        let normTarget = SemanticContextBuilder.normalizeHex(targetAddress)
        guard let fn = ghidraResult.functions.first(where: {
            SemanticContextBuilder.normalizeHex($0.entryAddress) == normTarget
        }) else {
            return
        }
        let normFn = SemanticContextBuilder.normalizeHex(fn.entryAddress)
        let allForTarget = try store.proposals(forProjectID: projectID).filter {
            SemanticContextBuilder.normalizeHex($0.targetAddress) == normFn
        }
        let latestAcceptedRename = allForTarget
            .filter { $0.kind == .renameFunction && $0.status == .accepted }
            .sorted { ($0.reviewedAt ?? $0.createdAt) > ($1.reviewedAt ?? $1.createdAt) }
            .first
        let latestAcceptedComment = allForTarget
            .filter { $0.kind == .addComment && $0.status == .accepted }
            .sorted { ($0.reviewedAt ?? $0.createdAt) > ($1.reviewedAt ?? $1.createdAt) }
            .first

        let existing = (try? store.annotations(forProjectID: projectID))?
            .first { SemanticContextBuilder.normalizeHex($0.targetAddress) == normFn }

        let customName = latestAcceptedRename?.proposedValue ?? ""
        let note = latestAcceptedComment?.proposedValue ?? ""

        if customName.isEmpty && note.isEmpty {
            if existing != nil {
                try store.deleteAnnotation(projectID: projectID, targetAddress: fn.entryAddress)
            }
        } else {
            let updated = WorkbenchAnnotation(
                projectID: projectID,
                targetAddress: fn.entryAddress,
                originalName: fn.name,
                customName: customName,
                note: note,
                tags: existing?.tags ?? [],
                source: "ai_reviewed"
            )
            try store.saveAnnotation(updated)
        }
    }
}
