import Foundation

enum ModelUsageRecordStatus: String, Codable {
    /// Persisted before starting the provider request.
    case reserved
    /// The response included enough provider metadata to account for the call.
    case reported
    /// Usage was unavailable; the conservative preflight reservation remains charged.
    case estimated
    /// No call was sent because the selected transport cannot be budgeted safely.
    case providerUsageUnavailable
    /// No call was sent because the conservative reservation did not fit.
    case budgetRejected
}

/// Preflight accounting for one HTTP inference. Request bytes plus a small protocol margin
/// conservatively bound prompt tokens; output is bounded by the request's configured cap.
/// This is an estimate, never a provider billing statement.
struct ModelTokenReservationEstimate: Codable, Equatable, Sendable {
    var transport: SemanticTransport
    var requestBytes: Int
    var inputTokenUpperBound: Int
    var protocolMarginTokens: Int
    var outputTokenLimit: Int
    var reservedTokens: Int

    init?(transport: SemanticTransport, requestBytes: Int,
          protocolMarginTokens: Int = 128, outputTokenLimit: Int) {
        guard requestBytes >= 0, protocolMarginTokens >= 0, outputTokenLimit > 0 else { return nil }
        let (inputUpperBound, inputOverflow) = requestBytes.addingReportingOverflow(protocolMarginTokens)
        let (total, totalOverflow) = inputUpperBound.addingReportingOverflow(outputTokenLimit)
        guard !inputOverflow, !totalOverflow else { return nil }
        self.transport = transport
        self.requestBytes = requestBytes
        self.inputTokenUpperBound = inputUpperBound
        self.protocolMarginTokens = protocolMarginTokens
        self.outputTokenLimit = outputTokenLimit
        self.reservedTokens = total
    }

    var isValid: Bool {
        guard requestBytes >= 0, protocolMarginTokens >= 0, outputTokenLimit > 0 else { return false }
        let (expectedInput, inputOverflow) = requestBytes.addingReportingOverflow(protocolMarginTokens)
        let (expectedTotal, totalOverflow) = expectedInput.addingReportingOverflow(outputTokenLimit)
        return !inputOverflow && !totalOverflow
            && inputTokenUpperBound == expectedInput && reservedTokens == expectedTotal
    }
}

struct ModelUsageBudgetEntry: Codable, Equatable, Identifiable {
    var id: String
    var actionID: String
    var requestSHA256: String
    var status: ModelUsageRecordStatus
    var reservation: ModelTokenReservationEstimate?
    var usage: SemanticTokenUsage?
    var createdAt: Date

    var accountedTokens: Int? {
        switch status {
        case .reported:
            return usage?.budgetAccountedTokens ?? reservation?.reservedTokens
        case .reserved, .estimated:
            return reservation?.reservedTokens
        case .providerUsageUnavailable, .budgetRejected:
            return 0
        }
    }

    var isUnboundedUnknown: Bool {
        (status == .reserved || status == .estimated) && reservation == nil
    }
}

/// Project-persisted ledger. Unknown HTTP usage consumes its preflight reservation; transports
/// without a bounded, metered request are refused whenever a token limit is active.
struct ModelTokenBudgetLedger: Codable, Equatable {
    static let maximumTokenLimit = 1_000_000_000
    static let maximumEntries = 1_024

    var maximumTokens: Int?
    var entries: [ModelUsageBudgetEntry] = []
    /// Completed pre-ledger actions cannot be included in a newly enabled hard budget.
    var unmeteredHistoryActionIDs: [String] = []

    var providerReportedTokens: Int {
        entries.reduce(into: 0) { total, entry in
            guard entry.status == .reported,
                  let count = entry.usage?.budgetAccountedTokens else { return }
            total = Self.saturatingAdd(total, count)
        }
    }

    var conservativelyAccountedTokens: Int? {
        guard unmeteredHistoryActionIDs.isEmpty,
              !entries.contains(where: \.isUnboundedUnknown) else { return nil }
        return entries.reduce(into: 0) { total, entry in
            total = Self.saturatingAdd(total, entry.accountedTokens ?? Int.max)
        }
    }

    var estimatedOrInFlightTokens: Int {
        entries.reduce(into: 0) { total, entry in
            guard entry.status == .reserved || entry.status == .estimated else { return }
            total = Self.saturatingAdd(total, entry.reservation?.reservedTokens ?? Int.max)
        }
    }

    var unknownCount: Int {
        entries.filter { $0.status == .estimated }.count
            + unmeteredHistoryActionIDs.count
    }

    var providerUsageUnavailableCount: Int {
        entries.filter { $0.status == .providerUsageUnavailable }.count
    }

    var budgetRejectedCount: Int {
        entries.filter { $0.status == .budgetRejected }.count
    }

    var remainingTokens: Int? {
        guard let maximumTokens else { return nil }
        guard let accounted = conservativelyAccountedTokens else { return 0 }
        return max(0, maximumTokens - accounted)
    }

    static func saturatingAdd(_ left: Int, _ right: Int) -> Int {
        let (value, overflow) = left.addingReportingOverflow(right)
        return overflow ? Int.max : value
    }
}

extension SemanticTokenUsage {
    /// Provider total when supplied, otherwise the sum of both independently reported sides.
    var budgetAccountedTokens: Int? {
        if let totalTokens { return totalTokens }
        guard let inputTokens, let outputTokens else { return nil }
        let (sum, overflow) = inputTokens.addingReportingOverflow(outputTokens)
        return overflow ? nil : sum
    }
}
