import Foundation

enum ResearchSignalKind: String, Codable, CaseIterable, Hashable {
    case functionsRecovered
    case functionsNeedSemantics
    case staticCallGraphAvailable
    case fridaPcodeCorrelationAvailable
    case unexploredUIState
    case unexplainedOutputDifference
    case differentialRunRequested
    case newStableCoverage
    case causalOutputObserved
    case uncoveredBranch
    case candidateFunction
    case constraintRequested
    case nativeTraceRequested

    var manifestTrigger: String {
        switch self {
        case .functionsRecovered: "functions.available"
        case .functionsNeedSemantics: "function.needs.semantic.explanation"
        case .staticCallGraphAvailable: "static.callgraph.required"
        case .fridaPcodeCorrelationAvailable: "trace.correlation.requested"
        case .unexploredUIState: "ui.state.unexplored"
        case .unexplainedOutputDifference, .differentialRunRequested: "behavior.changed"
        case .newStableCoverage, .causalOutputObserved, .nativeTraceRequested: "causal.slice.requested"
        case .uncoveredBranch: "branch.uncovered"
        case .candidateFunction: "candidate.needs.validation"
        case .constraintRequested: "constraint.solve.requested"
        }
    }

    /// The bounded question this signal's next action is expected to resolve.
    /// This is deterministic routing metadata, not a claim that the action succeeded.
    var expectedUncertaintyReduction: String {
        switch self {
        case .functionsRecovered:
            "确定哪些已恢复函数最值得优先复核。"
        case .functionsNeedSemantics:
            "收窄该函数的用途、输入输出语义及仍未验证的部分。"
        case .staticCallGraphAvailable:
            "确定哪些函数之间存在可由静态引用支持的调用关系。"
        case .fridaPcodeCorrelationAvailable:
            "判断已记录的动态轨迹与哪些 Ghidra P-code 操作对应。"
        case .unexploredUIState:
            "判断受控输入能否从当前状态到达新的可观察状态。"
        case .unexplainedOutputDifference, .differentialRunRequested:
            "定位哪些输入变化与稳定的执行行为差异相关。"
        case .newStableCoverage:
            "确定哪些已覆盖代码路径参与了观察到的结果。"
        case .causalOutputObserved:
            "追溯哪些实际执行事件通过数据依赖影响目标输出。"
        case .uncoveredBranch, .constraintRequested:
            "求出满足目标分支条件的输入，并验证其可达性。"
        case .candidateFunction:
            "寻找能够推翻候选函数实现的输入反例。"
        case .nativeTraceRequested:
            "用获授权的指令轨迹确认目标输出的数据依赖来源。"
        }
    }
}

struct ResearchSignal: Codable, Equatable, Identifiable {
    var id: String
    var kind: ResearchSignalKind
    var evidenceKind: EvidenceKind
    var detail: String
    var requestSHA256: String? = nil
}

enum ResearchSkillID: String, Codable, CaseIterable {
    case ghidraDecompilation
    case functionPrioritization
    case callGraphAnalysis
    case fridaPcodeCorrelation
    case aiSemanticAnalysis
    case activeAutomataLearning
    case differentialExecution
    case dynamicSlicing
    case constraintSolving
    case cegisValidation
    case dependencyAnalysis
    case encryptionInspection
    case differentialExperimentPlanning

    init?(manifestID: String) {
        guard let skill = Self.allCases.first(where: { $0.manifestID == manifestID }) else { return nil }
        self = skill
    }

    static func routeKey(skill: ResearchSkillID, trigger: String) -> String {
        "\(skill.rawValue)|\(trigger)"
    }

    var manifestID: String {
        switch self {
        case .ghidraDecompilation: "ghidra-function-recovery"
        case .functionPrioritization: "function-prioritization"
        case .callGraphAnalysis: "call-graph-analysis"
        case .fridaPcodeCorrelation: "frida-pcode-correlation"
        case .aiSemanticAnalysis: "ai-semantic-analysis"
        case .activeAutomataLearning: "active-automata-learning"
        case .differentialExecution: "execution-differential"
        case .dynamicSlicing: "dynamic-slicing"
        case .constraintSolving: "bounded-constraint-solving"
        case .cegisValidation: "bounded-cegis"
        case .dependencyAnalysis: "dependency-analysis"
        case .encryptionInspection: "encryption-inspection"
        case .differentialExperimentPlanning: "differential-experiment-planning"
        }
    }

    var defaultUncertaintyReduction: String {
        switch self {
        case .ghidraDecompilation:
            "恢复二进制中可验证的函数边界、控制流与伪代码。"
        case .functionPrioritization:
            "确定哪些已有函数线索最值得投入后续分析。"
        case .callGraphAnalysis:
            "确定函数之间可由静态引用支持的调用关系。"
        case .fridaPcodeCorrelation:
            "判断动态执行轨迹与静态 P-code 操作之间的对应关系。"
        case .aiSemanticAnalysis:
            "收窄函数的用途、输入输出语义及仍未验证的部分。"
        case .activeAutomataLearning:
            "确定受控输入能够到达的可观察状态与状态转换。"
        case .differentialExecution:
            "定位输入条件变化对应的稳定执行行为差异。"
        case .dynamicSlicing:
            "追溯哪些实际执行事件通过数据依赖影响目标输出。"
        case .constraintSolving:
            "求出满足目标分支条件的输入，并验证其可达性。"
        case .cegisValidation:
            "寻找能够推翻候选函数实现的输入反例。"
        case .dependencyAnalysis:
            "分类动态库依赖并识别私有框架与动态加载边界。"
        case .encryptionInspection:
            "检测 FairPlay DRM 加密标志及对静态反编译与动态插桩的影响。"
        case .differentialExperimentPlanning:
            "基于反例引导对比规划差分执行与变体输入实验。"
        }
    }
}

enum ResearchActionStatus: String, Codable {
    case queued
    case running
    case completed
    case blocked
    case stalled
}

struct ResearchAction: Codable, Identifiable, Equatable {
    var id: String
    var evidenceID: String
    var skill: ResearchSkillID
    var status: ResearchActionStatus
    var reason: String
    var requiresRuntimeAuthorization: Bool
    var resultSummary: String?
    var verificationScope: String?
    /// Stable identity of the exact external request, when a Skill needs replay protection.
    var requestSHA256: String? = nil
    /// Manifest trigger that caused this action; nil is accepted for pre-router persisted tasks.
    var manifestTrigger: String? = nil
    /// Persisted planning intent for this bounded action; it is not a success claim.
    var expectedUncertaintyReduction: String? = nil
    /// Exact bounded CEGIS request derived from validated constraints; it never grants consent.
    var cegisFollowupPlan: CEGISFollowupPlan? = nil
}

enum OrchestratorStopReason: String, Codable {
    case paused
    case budgetExhausted
    case modelTokenBudgetExhausted
    case modelUsageUnavailable
    case noActionableEvidence
    case waitingForRuntimeAuthorization
    case waitingForRemoteDataAuthorization
    case skillUnavailable
    case noNewEvidence
}

enum DifferentialProposalIntentStatus: String, Codable {
    case awaitingAuthorization
    case collecting
    case completed
}

/// Persisted, evidence-bound follow-up intent. It records a plan and its explicit authorization
/// boundary; it never authorizes or launches a target process by itself.
struct DifferentialProposalIntent: Codable, Equatable, Identifiable {
    var sourceDifferentialEvidenceID: String
    var proposalID: String
    var experimentID: String
    var expectedUncertaintyReduction: String
    var status: DifferentialProposalIntentStatus
    var childDifferentialEvidenceID: String?

    var id: String { "\(sourceDifferentialEvidenceID)\u{1f}\(proposalID)" }

    init(sourceDifferentialEvidenceID: String, proposalID: String, experimentID: String,
         expectedUncertaintyReduction: String,
         status: DifferentialProposalIntentStatus = .awaitingAuthorization,
         childDifferentialEvidenceID: String? = nil) {
        self.sourceDifferentialEvidenceID = sourceDifferentialEvidenceID
        self.proposalID = proposalID
        self.experimentID = experimentID
        self.expectedUncertaintyReduction = expectedUncertaintyReduction
        self.status = status
        self.childDifferentialEvidenceID = childDifferentialEvidenceID
    }
}

enum SkillRunResult: Equatable {
    case newEvidence([ResearchSignal])
    case derived(summary: String)
    case verified(summary: String, scope: String)
    case inferred(summary: String)
    case noNewEvidence(summary: String)
    case failed(summary: String)
}

struct ResearchOrchestratorState: Codable, Equatable {
    var maximumActions: Int
    var actionsStarted: Int = 0
    var actions: [ResearchAction] = []
    var observations: [ResearchSignal] = []
    /// Number of non-action observations compacted from this scheduler snapshot.
    /// Optional for compatibility with existing SQLite rows and exported ZIPs.
    var compactedObservationCount: Int? = nil
    var routedSignalKeys: [String] = []
    var stopReason: OrchestratorStopReason?
    var isPaused = false
    /// Optional for older persisted projects; once true, queued work waits for a new route.
    var replanRequired: Bool? = nil
    /// Optional for backward compatibility with project databases created before usage accounting.
    var modelTokenBudget: ModelTokenBudgetLedger? = nil
    /// Optional so existing SQLite snapshots and ZIPs remain decodable.
    var differentialProposalIntents: [DifferentialProposalIntent]? = nil
    /// Optional autonomous multi-step research plan managed by Engine 6.
    var autonomousPlan: AutonomousResearchPlan? = nil

    var pendingActions: [ResearchAction] { actions.filter { $0.status == .queued } }
    var pendingDifferentialProposalIntents: [DifferentialProposalIntent] {
        (differentialProposalIntents ?? []).filter { $0.status == .awaitingAuthorization }
    }
    var isBudgetExhausted: Bool { actionsStarted >= maximumActions }
    var requiresReplan: Bool { replanRequired ?? (stopReason == .noNewEvidence) }
}

enum ResearchOrchestratorError: LocalizedError, Equatable {
    case invalidBudget
    case invalidPersistedState(String)
    case noRunningAction
    case emptyVerificationScope
    case invalidDifferentialProposalIntent(String)
    case invalidCEGISFollowupPlan(String)

    var errorDescription: String? {
        switch self {
        case .invalidBudget: "研究调度操作预算必须大于 0。"
        case .invalidPersistedState(let reason): "研究调度持久化状态无效：\(reason)"
        case .noRunningAction: "当前没有正在运行的研究操作。"
        case .emptyVerificationScope: "Verified 结果必须记录明确的验证范围。"
        case .invalidDifferentialProposalIntent(let reason): "差分实验提案状态无效：\(reason)"
        case .invalidCEGISFollowupPlan(let reason): "CEGIS 后续验证计划无效：\(reason)"
        }
    }
}

/// Deterministic, bounded orchestration core. It routes only from non-inferred evidence and does not call tools itself.
struct ResearchOrchestrator {
    /// Keep a bounded recent window in addition to every observation referenced by an action.
    /// Full evidence remains in the project evidence store and analysis artifacts.
    static let maximumUnroutedObservationHistory = 448

    private(set) var state: ResearchOrchestratorState

    init(maximumActions: Int = 64, maximumSemanticTokens: Int? = nil) throws {
        guard maximumActions > 0,
              maximumSemanticTokens.map({ (1...ModelTokenBudgetLedger.maximumTokenLimit).contains($0) }) ?? true else {
            throw ResearchOrchestratorError.invalidBudget
        }
        self.state = ResearchOrchestratorState(maximumActions: maximumActions,
            modelTokenBudget: ModelTokenBudgetLedger(maximumTokens: maximumSemanticTokens))
    }

    init(restoring state: ResearchOrchestratorState) throws {
        guard state.maximumActions > 0, state.actionsStarted >= 0,
              state.actionsStarted <= state.maximumActions else {
            throw ResearchOrchestratorError.invalidBudget
        }
        guard state.actions.count <= state.maximumActions else {
            throw ResearchOrchestratorError.invalidPersistedState("动作总数超过配置上限。")
        }
        guard state.compactedObservationCount.map({ $0 >= 0 }) ?? true else {
            throw ResearchOrchestratorError.invalidPersistedState("观察历史压缩计数无效。")
        }
        guard Set(state.observations.map(\.id)).count == state.observations.count else {
            throw ResearchOrchestratorError.invalidPersistedState("观察信号 ID 重复，无法安全恢复证据关联。")
        }
        let actionIDs = state.actions.map(\.id)
        guard actionIDs.allSatisfy({ !$0.isEmpty }), Set(actionIDs).count == actionIDs.count else {
            throw ResearchOrchestratorError.invalidPersistedState("动作 ID 为空或重复。")
        }
        guard state.actions.filter({ $0.status == .running }).count <= 1 else {
            throw ResearchOrchestratorError.invalidPersistedState("串行调度中存在多个运行中动作。")
        }
        guard state.actions.allSatisfy({ action in
            guard let hash = action.requestSHA256 else { return true }
            return hash.count == 64 && hash.allSatisfy { $0.isHexDigit && !$0.isUppercase }
        }) else {
            throw ResearchOrchestratorError.invalidPersistedState("操作请求 SHA-256 格式无效。")
        }
        guard state.actions.allSatisfy({ action in
            guard let plan = action.cegisFollowupPlan else { return true }
            return action.skill == .cegisValidation && action.requiresRuntimeAuthorization && plan.isValid
        }) else {
            throw ResearchOrchestratorError.invalidPersistedState("CEGIS 后续计划缺少授权边界或参数越界。")
        }
        guard Set(state.routedSignalKeys).count == state.routedSignalKeys.count else {
            throw ResearchOrchestratorError.invalidPersistedState("信号路由键重复。")
        }
        let proposalIntents = state.differentialProposalIntents ?? []
        guard proposalIntents.count <= 1_024,
              Set(proposalIntents.map(\.id)).count == proposalIntents.count,
              proposalIntents.allSatisfy(Self.validDifferentialProposalIntent) else {
            throw ResearchOrchestratorError.invalidPersistedState("差分提案意图重复、超限或字段无效。")
        }
        var restored = state
        if restored.replanRequired == nil {
            restored.replanRequired = restored.stopReason == .noNewEvidence
                || restored.actions.contains { $0.status == .stalled }
        }
        for index in restored.actions.indices where restored.actions[index].expectedUncertaintyReduction == nil {
            let action = restored.actions[index]
            let matchingTargets = action.manifestTrigger.map { trigger in
                Set(ResearchSignalKind.allCases.filter { $0.manifestTrigger == trigger }
                    .map(\.expectedUncertaintyReduction))
            } ?? []
            restored.actions[index].expectedUncertaintyReduction = matchingTargets.count == 1
                ? matchingTargets.first
                : action.skill.defaultUncertaintyReduction
        }
        guard restored.actions.allSatisfy({ action in
            guard let target = action.expectedUncertaintyReduction else { return false }
            return !target.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && target.utf8.count <= 512
        }) else {
            throw ResearchOrchestratorError.invalidPersistedState("操作缺少有效的不确定性降低目标。")
        }
        let ledger = restored.modelTokenBudget ?? ModelTokenBudgetLedger(maximumTokens: nil)
        guard ledger.maximumTokens.map({ (1...ModelTokenBudgetLedger.maximumTokenLimit).contains($0) }) ?? true,
              ledger.entries.count <= ModelTokenBudgetLedger.maximumEntries,
              Set(ledger.entries.map(\.id)).count == ledger.entries.count,
              Set(ledger.unmeteredHistoryActionIDs).count == ledger.unmeteredHistoryActionIDs.count,
              ledger.unmeteredHistoryActionIDs.allSatisfy({ !$0.isEmpty }),
              ledger.entries.allSatisfy({ entry in
                  !entry.id.isEmpty && !entry.actionID.isEmpty
                      && entry.requestSHA256.count == 64
                      && entry.requestSHA256.allSatisfy { $0.isHexDigit && !$0.isUppercase }
                      && (entry.reservation?.isValid ?? true)
                      && entry.usage.map(Self.validUsage) ?? true
              }) else {
            throw ResearchOrchestratorError.invalidPersistedState("模型 token 预算账本无效。")
        }
        restored.modelTokenBudget = ledger
        restored.differentialProposalIntents = proposalIntents.isEmpty && state.differentialProposalIntents == nil
            ? nil : proposalIntents
        if let plan = state.autonomousPlan {
            guard plan.isValid else {
                throw ResearchOrchestratorError.invalidPersistedState("自主研究计划结构无效或参数越界。")
            }
        }
        self.state = restored
        compactObservationHistory()
    }

    /// Preserves every signal referenced by an action and the most recent unlinked window.
    /// The complete evidence itself is stored separately and is never deleted here.
    private mutating func compactObservationHistory() {
        let actionEvidenceIDs = Set(state.actions.map(\.evidenceID))
        var recentUnlinkedIDs = Set<String>()
        for observation in state.observations.reversed() where !actionEvidenceIDs.contains(observation.id) {
            recentUnlinkedIDs.insert(observation.id)
            if recentUnlinkedIDs.count >= Self.maximumUnroutedObservationHistory { break }
        }
        let retained = state.observations.filter {
            actionEvidenceIDs.contains($0.id) || recentUnlinkedIDs.contains($0.id)
        }
        let droppedCount = state.observations.count - retained.count
        guard droppedCount > 0 else { return }
        state.observations = retained
        let priorCount = state.compactedObservationCount ?? 0
        let (total, overflow) = priorCount.addingReportingOverflow(droppedCount)
        state.compactedObservationCount = overflow ? Int.max : total
    }

    private static func validDifferentialProposalIntent(_ intent: DifferentialProposalIntent) -> Bool {
        let uncertainty = intent.expectedUncertaintyReduction.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !intent.sourceDifferentialEvidenceID.isEmpty,
              intent.sourceDifferentialEvidenceID.utf8.count <= 512,
              !intent.proposalID.isEmpty, intent.proposalID.utf8.count <= 512,
              !intent.experimentID.isEmpty, intent.experimentID.utf8.count <= 128,
              !uncertainty.isEmpty, uncertainty.utf8.count <= 512 else { return false }
        switch intent.status {
        case .awaitingAuthorization, .collecting:
            return intent.childDifferentialEvidenceID == nil
        case .completed:
            guard let childID = intent.childDifferentialEvidenceID else { return false }
            return !childID.isEmpty && childID.utf8.count <= 512
        }
    }

    /// Adds only proposals reconstructed from a validated persisted differential artifact.
    /// Existing status is never reset, so replay cannot reopen completed work.
    @discardableResult
    mutating func recordDifferentialProposalIntents(sourceDifferentialEvidenceID: String,
                                                     proposals: [DifferentialExperimentProposal]) throws -> Bool {
        guard !sourceDifferentialEvidenceID.isEmpty, sourceDifferentialEvidenceID.utf8.count <= 512,
              proposals.count <= ExperimentPlanner.maximumProposals else {
            throw ResearchOrchestratorError.invalidDifferentialProposalIntent("来源 ID 或提案数量无效。")
        }
        var intents = state.differentialProposalIntents ?? []
        let initialCount = intents.count
        for proposal in proposals {
            guard proposal.sourceDifferentialEvidenceID == sourceDifferentialEvidenceID,
                  proposal.requiresRuntimeAuthorization else {
                throw ResearchOrchestratorError.invalidDifferentialProposalIntent("提案来源不匹配或未声明运行授权要求。")
            }
            let candidate = DifferentialProposalIntent(
                sourceDifferentialEvidenceID: sourceDifferentialEvidenceID,
                proposalID: proposal.id, experimentID: proposal.experimentID,
                expectedUncertaintyReduction: proposal.expectedUncertaintyReduction)
            guard Self.validDifferentialProposalIntent(candidate) else {
                throw ResearchOrchestratorError.invalidDifferentialProposalIntent("提案身份或不确定性目标无效。")
            }
            if let existingIndex = intents.firstIndex(where: { $0.id == candidate.id }) {
                let existing = intents[existingIndex]
                guard existing.experimentID == candidate.experimentID,
                      existing.expectedUncertaintyReduction == candidate.expectedUncertaintyReduction else {
                    throw ResearchOrchestratorError.invalidDifferentialProposalIntent("相同提案 ID 对应了不同计划内容。")
                }
            } else {
                guard intents.count < 1_024 else {
                    throw ResearchOrchestratorError.invalidDifferentialProposalIntent("持久化提案达到 1,024 条上限。")
                }
                intents.append(candidate)
            }
        }
        guard intents.count > initialCount else { return false }
        state.differentialProposalIntents = intents
        // A validated, newly derived plan is fresh evidence that can open a replan gate, but its
        // intent remains inert until the user explicitly starts an authorized experiment.
        state.replanRequired = false
        refreshStopReasonForProposalIntents()
        return true
    }

    mutating func beginDifferentialProposalIntent(sourceDifferentialEvidenceID: String,
                                                   proposalID: String) throws {
        guard let index = state.differentialProposalIntents?.firstIndex(where: {
            $0.sourceDifferentialEvidenceID == sourceDifferentialEvidenceID && $0.proposalID == proposalID
        }) else {
            throw ResearchOrchestratorError.invalidDifferentialProposalIntent("找不到已持久化的来源提案。")
        }
        switch state.differentialProposalIntents![index].status {
        case .awaitingAuthorization:
            state.differentialProposalIntents![index].status = .collecting
        case .collecting:
            throw ResearchOrchestratorError.invalidDifferentialProposalIntent("该提案已在采集中。")
        case .completed:
            throw ResearchOrchestratorError.invalidDifferentialProposalIntent("该提案已有已验证的子实验结果。")
        }
        refreshStopReasonForProposalIntents()
    }

    /// Completes an intent only after its child artifact and evidence have been validated.
    /// Accepting `.awaitingAuthorization` also supports reconciliation after artifact-before-SQLite crashes.
    mutating func completeDifferentialProposalIntent(sourceDifferentialEvidenceID: String,
                                                      proposalID: String,
                                                      childDifferentialEvidenceID: String) throws {
        guard !childDifferentialEvidenceID.isEmpty,
              let index = state.differentialProposalIntents?.firstIndex(where: {
                  $0.sourceDifferentialEvidenceID == sourceDifferentialEvidenceID && $0.proposalID == proposalID
              }) else {
            throw ResearchOrchestratorError.invalidDifferentialProposalIntent("来源提案或子差分证据 ID 无效。")
        }
        if state.differentialProposalIntents![index].status == .completed {
            guard state.differentialProposalIntents![index].childDifferentialEvidenceID == childDifferentialEvidenceID else {
                throw ResearchOrchestratorError.invalidDifferentialProposalIntent("已完成提案不能改绑到另一个子结果。")
            }
            return
        }
        state.differentialProposalIntents![index].status = .completed
        state.differentialProposalIntents![index].childDifferentialEvidenceID = childDifferentialEvidenceID
        refreshStopReasonForProposalIntents()
    }

    /// A restart discards transient authorization; the exact plan stays available for a fresh user action.
    @discardableResult
    mutating func recoverInterruptedDifferentialProposalIntents() -> Bool {
        guard var intents = state.differentialProposalIntents else { return false }
        var changed = false
        for index in intents.indices where intents[index].status == .collecting {
            intents[index].status = .awaitingAuthorization
            changed = true
        }
        guard changed else { return false }
        state.differentialProposalIntents = intents
        refreshStopReasonForProposalIntents()
        return true
    }

    @discardableResult
    mutating func resetInterruptedDifferentialProposalIntent(sourceDifferentialEvidenceID: String,
                                                              proposalID: String) -> Bool {
        guard let index = state.differentialProposalIntents?.firstIndex(where: {
            $0.sourceDifferentialEvidenceID == sourceDifferentialEvidenceID && $0.proposalID == proposalID
        }), state.differentialProposalIntents?[index].status == .collecting else { return false }
        state.differentialProposalIntents?[index].status = .awaitingAuthorization
        refreshStopReasonForProposalIntents()
        return true
    }

    private mutating func refreshStopReasonForProposalIntents() {
        guard !state.isPaused else { return }
        if semanticBudgetStopReason != nil || state.isBudgetExhausted || state.requiresReplan {
            return
        }
        if !state.pendingActions.isEmpty {
            if state.stopReason == .waitingForRuntimeAuthorization { state.stopReason = nil }
        } else if state.pendingDifferentialProposalIntents.isEmpty {
            if state.stopReason == .waitingForRuntimeAuthorization { state.stopReason = .noActionableEvidence }
        } else {
            state.stopReason = .waitingForRuntimeAuthorization
        }
    }

    private static func validUsage(_ usage: SemanticTokenUsage) -> Bool {
        [usage.inputTokens, usage.outputTokens, usage.totalTokens, usage.cachedInputTokens]
            .compactMap { $0 }.allSatisfy { (0...ModelTokenBudgetLedger.maximumTokenLimit).contains($0) }
            && !usage.reportingProtocol.isEmpty && usage.reportingProtocol.count <= 64
    }

    mutating func configureSemanticTokenBudget(maximumTokens: Int?) throws {
        guard maximumTokens.map({ (1...ModelTokenBudgetLedger.maximumTokenLimit).contains($0) }) ?? true else {
            throw ResearchOrchestratorError.invalidBudget
        }
        guard !state.actions.contains(where: { $0.status == .running }) else {
            throw ResearchOrchestratorError.invalidPersistedState("模型请求运行中时不能修改 token 预算。")
        }
        var ledger = state.modelTokenBudget ?? ModelTokenBudgetLedger(maximumTokens: nil)
        if maximumTokens != nil {
            let alreadyRecorded = Set(ledger.entries.map(\.actionID))
            let historicActions = state.actions.filter {
                $0.skill == .aiSemanticAnalysis && $0.status == .completed
                    && !alreadyRecorded.contains($0.id)
            }.map(\.id)
            for actionID in historicActions where !ledger.unmeteredHistoryActionIDs.contains(actionID) {
                ledger.unmeteredHistoryActionIDs.append(actionID)
            }
        }
        ledger.maximumTokens = maximumTokens
        state.modelTokenBudget = ledger
        state.stopReason = semanticBudgetStopReason
        if state.stopReason == nil { refreshStopReasonForProposalIntents() }
    }

    /// Persists a conservative reservation before network I/O. The decision is based on the
    /// current project ledger and therefore also accounts for in-flight requests after recovery.
    mutating func reserveSemanticUsage(actionID: String, requestSHA256: String,
                                       estimate: ModelTokenReservationEstimate?) -> Bool {
        guard let actionIndex = state.actions.firstIndex(where: {
            $0.id == actionID && $0.skill == .aiSemanticAnalysis && $0.status == .running
                && $0.requestSHA256 == requestSHA256
        }), requestSHA256.count == 64,
        requestSHA256.allSatisfy({ $0.isHexDigit && !$0.isUppercase }) else { return false }

        var ledger = state.modelTokenBudget ?? ModelTokenBudgetLedger(maximumTokens: nil)
        guard ledger.entries.count < ModelTokenBudgetLedger.maximumEntries else {
            state.actions[actionIndex].status = .blocked
            state.actions[actionIndex].resultSummary = "模型用量账本已达到 1,024 条记录上限；未发送请求。"
            state.stopReason = .modelUsageUnavailable
            state.modelTokenBudget = ledger
            return false
        }

        if ledger.maximumTokens != nil {
            if !ledger.unmeteredHistoryActionIDs.isEmpty
                || ledger.entries.contains(where: \.isUnboundedUnknown) {
                ledger.entries.append(Self.usageBudgetEntry(actionID: actionID,
                    requestSHA256: requestSHA256, status: .providerUsageUnavailable,
                    reservation: nil, usage: nil))
                state.actions[actionIndex].status = .blocked
                state.actions[actionIndex].resultSummary = "项目存在无法计量的历史模型用量；预算启用前未发送新请求。"
                state.stopReason = .modelUsageUnavailable
                state.modelTokenBudget = ledger
                return false
            }
            guard let estimate else {
                ledger.entries.append(Self.usageBudgetEntry(actionID: actionID,
                    requestSHA256: requestSHA256, status: .providerUsageUnavailable,
                    reservation: nil, usage: nil))
                state.actions[actionIndex].status = .blocked
                state.actions[actionIndex].resultSummary = "此 CLI 没有可确认的 token 计数或输出上限；预算启用时拒绝发送。"
                state.stopReason = .modelUsageUnavailable
                state.modelTokenBudget = ledger
                return false
            }
            guard estimate.isValid,
                  let accounted = ledger.conservativelyAccountedTokens else {
                state.actions[actionIndex].status = .blocked
                state.actions[actionIndex].resultSummary = "模型用量无法安全计量；未发送请求。"
                state.stopReason = .modelUsageUnavailable
                state.modelTokenBudget = ledger
                return false
            }
            let projected = ModelTokenBudgetLedger.saturatingAdd(accounted, estimate.reservedTokens)
            guard projected <= ledger.maximumTokens! else {
                ledger.entries.append(Self.usageBudgetEntry(actionID: actionID,
                    requestSHA256: requestSHA256, status: .budgetRejected,
                    reservation: estimate, usage: nil))
                state.actions[actionIndex].status = .blocked
                state.actions[actionIndex].resultSummary = "本次保守 token 预留（\(estimate.reservedTokens)）超过剩余额度；未发送请求。"
                state.stopReason = .modelTokenBudgetExhausted
                state.modelTokenBudget = ledger
                return false
            }
        }

        ledger.entries.append(Self.usageBudgetEntry(actionID: actionID,
            requestSHA256: requestSHA256, status: .reserved, reservation: estimate, usage: nil))
        state.modelTokenBudget = ledger
        return true
    }

    mutating func settleSemanticUsage(actionID: String, requestSHA256: String,
                                      usage: SemanticTokenUsage?) {
        var ledger = state.modelTokenBudget ?? ModelTokenBudgetLedger(maximumTokens: nil)
        if let index = ledger.entries.lastIndex(where: {
            $0.actionID == actionID && $0.requestSHA256 == requestSHA256
                && ($0.status == .reserved || $0.status == .estimated)
        }) {
            ledger.entries[index].usage = usage
            ledger.entries[index].status = usage?.budgetAccountedTokens == nil ? .estimated : .reported
        } else if !ledger.entries.contains(where: {
            $0.actionID == actionID && $0.requestSHA256 == requestSHA256 && $0.status == .reported
        }) {
            let status: ModelUsageRecordStatus = usage?.budgetAccountedTokens == nil ? .estimated : .reported
            ledger.entries.append(Self.usageBudgetEntry(actionID: actionID,
                requestSHA256: requestSHA256, status: status, reservation: nil, usage: usage))
        }
        state.modelTokenBudget = ledger
        if let reason = semanticBudgetStopReason { state.stopReason = reason }
    }

    mutating func rejectCurrentActionForSemanticBudget(_ summary: String,
                                                       stopReason: OrchestratorStopReason) {
        guard let index = state.actions.firstIndex(where: { $0.status == .running }) else { return }
        state.actions[index].status = .blocked
        state.actions[index].resultSummary = summary
        state.stopReason = stopReason
    }

    mutating func recordStopReason(_ reason: OrchestratorStopReason) {
        state.stopReason = reason
    }

    private static func usageBudgetEntry(actionID: String, requestSHA256: String,
                                         status: ModelUsageRecordStatus,
                                         reservation: ModelTokenReservationEstimate?,
                                         usage: SemanticTokenUsage?) -> ModelUsageBudgetEntry {
        ModelUsageBudgetEntry(id: UUID().uuidString, actionID: actionID,
            requestSHA256: requestSHA256, status: status,
            reservation: reservation, usage: usage, createdAt: .now)
    }

    private var semanticBudgetStopReason: OrchestratorStopReason? {
        guard let ledger = state.modelTokenBudget, let limit = ledger.maximumTokens else { return nil }
        if !ledger.unmeteredHistoryActionIDs.isEmpty || ledger.entries.contains(where: \.isUnboundedUnknown) {
            return .modelUsageUnavailable
        }
        if (ledger.conservativelyAccountedTokens ?? Int.max) >= limit { return .modelTokenBudgetExhausted }
        return nil
    }

    mutating func route(_ signals: [ResearchSignal]) {
        let mayRouteActions = !state.isPaused && !state.isBudgetExhausted
            && state.actions.count < state.maximumActions
        let initialActionCount = state.actions.count
        var knownSignalIDs = Set(state.observations.map(\.id))
        for signal in signals {
            if knownSignalIDs.insert(signal.id).inserted {
                state.observations.append(signal)
            }
            guard mayRouteActions, !state.isBudgetExhausted,
                  state.actions.count < state.maximumActions,
                  signal.evidenceKind != .inferred,
                  let skill = skill(for: signal.kind) else {
                compactObservationHistory()
                continue
            }
            let key = "\(signal.id)|\(skill.rawValue)"
            guard !state.routedSignalKeys.contains(key) else {
                compactObservationHistory()
                continue
            }
            state.routedSignalKeys.append(key)
            state.actions.append(ResearchAction(
                id: UUID().uuidString,
                evidenceID: signal.id,
                skill: skill,
                status: .queued,
                reason: signal.detail,
                requiresRuntimeAuthorization: skill == .activeAutomataLearning || skill == .cegisValidation
                    || signal.kind == .nativeTraceRequested || signal.kind == .differentialRunRequested,
                resultSummary: nil,
                verificationScope: nil,
                requestSHA256: signal.requestSHA256,
                manifestTrigger: signal.kind.manifestTrigger,
                expectedUncertaintyReduction: signal.kind.expectedUncertaintyReduction
            ))
            compactObservationHistory()
        }
        guard mayRouteActions else { return }
        if state.actions.count > initialActionCount {
            state.replanRequired = false
        }
        if state.requiresReplan { state.stopReason = .noNewEvidence }
        else if !state.pendingActions.isEmpty { state.stopReason = nil }
        else if !state.isBudgetExhausted {
            state.stopReason = state.pendingDifferentialProposalIntents.isEmpty
                ? .noActionableEvidence : .waitingForRuntimeAuthorization
        }
    }

    /// Routes one validated CEGIS plan as a durable, authorization-gated follow-up action.
    /// Replaying the same plan is idempotent; a stable action ID cannot be rebound to new inputs.
    @discardableResult
    mutating func routeCEGISFollowup(signalID: String, detail: String,
                                     plan: CEGISFollowupPlan) throws -> Bool {
        guard !signalID.isEmpty, signalID.utf8.count <= 512, plan.isValid else {
            throw ResearchOrchestratorError.invalidCEGISFollowupPlan("计划或信号 ID 超出范围。")
        }
        if let index = state.actions.firstIndex(where: {
            $0.evidenceID == signalID && $0.skill == .cegisValidation
        }) {
            if let existing = state.actions[index].cegisFollowupPlan, existing != plan {
                throw ResearchOrchestratorError.invalidCEGISFollowupPlan("稳定请求 ID 已绑定到不同参数。")
            }
            state.actions[index].cegisFollowupPlan = plan
            return false
        }
        guard !state.actions.contains(where: { $0.evidenceID == signalID }) else {
            throw ResearchOrchestratorError.invalidCEGISFollowupPlan("相同信号 ID 已用于其他 Skill。")
        }
        let before = state.actions.count
        route([ResearchSignal(id: signalID, kind: .candidateFunction, evidenceKind: .derived,
            detail: detail)])
        guard let index = state.actions.firstIndex(where: {
            $0.evidenceID == signalID && $0.skill == .cegisValidation
        }) else { return false }
        state.actions[index].cegisFollowupPlan = plan
        return state.actions.count > before
    }

    mutating func pause() {
        state.isPaused = true
        state.stopReason = .paused
    }

    mutating func recoverInterruptedActions() {
        let interrupted = state.actions.indices.filter { state.actions[$0].status == .running }
        let interruptedIDs = Set(interrupted.map { state.actions[$0].id })
        if !interruptedIDs.isEmpty, var ledger = state.modelTokenBudget {
            for index in ledger.entries.indices where interruptedIDs.contains(ledger.entries[index].actionID)
                && ledger.entries[index].status == .reserved {
                ledger.entries[index].status = .estimated
            }
            state.modelTokenBudget = ledger
        }
        for index in interrupted {
            state.actions[index].status = .queued
            state.actions[index].resultSummary = "上次进程在操作完成前退出；已排回队列。"
        }
        // `running` is durably written before dispatch. Once persisted, a crash cannot tell
        // whether a provider request or target process crossed its side-effect boundary, so
        // keep the attempt charged. The token ledger separately retains any in-flight estimate.
        // This prevents restart loops from bypassing the finite action budget.
        if !interrupted.isEmpty {
            state.stopReason = semanticBudgetStopReason
                ?? (state.isBudgetExhausted ? .budgetExhausted
                    : (state.requiresReplan ? .noNewEvidence : nil))
        }
        refreshStopReasonForProposalIntents()
    }

    mutating func resume() {
        state.isPaused = false
        state.stopReason = semanticBudgetStopReason
            ?? (state.isBudgetExhausted ? .budgetExhausted
                : (state.requiresReplan ? .noNewEvidence
                    : (state.pendingActions.isEmpty
                        ? (state.pendingDifferentialProposalIntents.isEmpty
                            ? .noActionableEvidence : .waitingForRuntimeAuthorization)
                        : nil)))
    }

    /// Explicit retry consumes a new action budget slot; previous failed work remains counted.
    mutating func retryBlockedAction(evidenceID: String, skill: ResearchSkillID) {
        guard !state.isBudgetExhausted,
              let index = state.actions.firstIndex(where: { $0.evidenceID == evidenceID && $0.skill == skill && $0.status == .blocked }) else { return }
        state.actions[index].status = .queued
        state.actions[index].resultSummary = nil
        state.stopReason = nil
    }

    /// Requeues only semantic actions rejected by the previous token cap. Other failures and
    /// unmetered CLI requests remain blocked; their existing evidence is preserved in the ledger.
    @discardableResult
    mutating func retrySemanticActionsRejectedByTokenBudget() -> Int {
        guard !state.isBudgetExhausted,
              let ledger = state.modelTokenBudget else { return 0 }
        let rejectedIDs = Set(ledger.entries.filter { $0.status == .budgetRejected }.map(\.actionID))
        guard !rejectedIDs.isEmpty else { return 0 }
        var requeued = 0
        for index in state.actions.indices where rejectedIDs.contains(state.actions[index].id)
            && state.actions[index].skill == .aiSemanticAnalysis
            && state.actions[index].status == .blocked {
            state.actions[index].status = .queued
            state.actions[index].resultSummary = nil
            requeued += 1
        }
        if requeued > 0 { state.stopReason = nil }
        return requeued
    }

    mutating func nextAction(availableSkills: Set<ResearchSkillID>, runtimeAuthorized: Bool = false,
                             remoteDataAuthorized: Bool = false, localModelAvailable: Bool = false,
                             skillFilter: Set<ResearchSkillID>? = nil,
                             evidenceFilter: Set<String>? = nil,
                             availableSkillRoutes: Set<String>? = nil) -> ResearchAction? {
        guard !state.isPaused else { state.stopReason = .paused; return nil }
        guard !state.isBudgetExhausted else { state.stopReason = .budgetExhausted; return nil }
        guard !state.requiresReplan else { state.stopReason = .noNewEvidence; return nil }
        guard !state.actions.contains(where: { $0.status == .running }) else { return nil }
        for index in state.actions.indices where state.actions[index].status == .blocked
            && state.actions[index].resultSummary == "Skill 工具未提供；未伪造执行结果。"
            && availableSkills.contains(state.actions[index].skill)
            && Self.routeIsAvailable(state.actions[index], in: availableSkillRoutes) {
            state.actions[index].status = .queued
            state.actions[index].resultSummary = nil
        }
        var waitingForRuntimeAuthorization = false
        var waitingForRemoteDataAuthorization = false
        for index in state.actions.indices where state.actions[index].status == .queued {
            guard skillFilter == nil || skillFilter?.contains(state.actions[index].skill) == true else { continue }
            guard evidenceFilter == nil || evidenceFilter?.contains(state.actions[index].evidenceID) == true else { continue }
            if state.actions[index].skill == .aiSemanticAnalysis,
               let reason = semanticBudgetStopReason {
                state.stopReason = reason
                return nil
            }
            guard availableSkills.contains(state.actions[index].skill),
                  Self.routeIsAvailable(state.actions[index], in: availableSkillRoutes) else {
                state.actions[index].status = .blocked
                state.actions[index].resultSummary = "Skill 工具未提供；未伪造执行结果。"
                state.stopReason = .skillUnavailable
                continue
            }
            if state.actions[index].requiresRuntimeAuthorization && !runtimeAuthorized {
                waitingForRuntimeAuthorization = true
                continue
            }
            if state.actions[index].skill == .aiSemanticAnalysis && !remoteDataAuthorized && !localModelAvailable {
                waitingForRemoteDataAuthorization = true
                continue
            }
            state.actions[index].status = .running
            state.actionsStarted += 1
            state.stopReason = nil
            return state.actions[index]
        }
        if waitingForRemoteDataAuthorization { state.stopReason = .waitingForRemoteDataAuthorization; return nil }
        if waitingForRuntimeAuthorization { state.stopReason = .waitingForRuntimeAuthorization; return nil }
        if state.pendingActions.isEmpty, state.stopReason == nil {
            state.stopReason = state.pendingDifferentialProposalIntents.isEmpty
                ? .noActionableEvidence : .waitingForRuntimeAuthorization
        }
        return nil
    }

    mutating func finishCurrentAction(_ result: SkillRunResult) throws {
        guard let index = state.actions.firstIndex(where: { $0.status == .running }) else {
            throw ResearchOrchestratorError.noRunningAction
        }
        switch result {
        case .newEvidence(let signals):
            if signals.isEmpty {
                state.actions[index].status = .stalled
                state.actions[index].resultSummary = "没有产生新证据；当前策略已停止，等待新证据以重新规划。"
                state.replanRequired = true
                state.stopReason = .noNewEvidence
            } else {
                state.actions[index].status = .completed
                state.actions[index].resultSummary = "产生 \(signals.count) 条新证据。"
                route(signals)
            }
        case .derived(let summary):
            state.actions[index].status = .completed
            state.actions[index].resultSummary = summary
        case .verified(let summary, let scope):
            guard !scope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw ResearchOrchestratorError.emptyVerificationScope
            }
            state.actions[index].status = .completed
            state.actions[index].resultSummary = summary
            state.actions[index].verificationScope = scope
        case .inferred(let summary):
            state.actions[index].status = .completed
            state.actions[index].resultSummary = "Inferred：\(summary)"
        case .noNewEvidence(let summary):
            state.actions[index].status = .stalled
            state.actions[index].resultSummary = summary
            state.replanRequired = true
            state.stopReason = .noNewEvidence
        case .failed(let summary):
            state.actions[index].status = .blocked
            state.actions[index].resultSummary = summary
        }
        if let reason = semanticBudgetStopReason { state.stopReason = reason }
        else if state.isBudgetExhausted { state.stopReason = .budgetExhausted }
        else if state.requiresReplan { state.stopReason = .noNewEvidence }
        else if state.pendingActions.isEmpty, state.stopReason == nil {
            state.stopReason = state.pendingDifferentialProposalIntents.isEmpty
                ? .noActionableEvidence : .waitingForRuntimeAuthorization
        }
    }

    /// Binds a running action to the exact semantic request before any network I/O.
    mutating func bindRequestSHA256(_ requestSHA256: String, to actionID: String) throws {
        guard requestSHA256.count == 64,
              requestSHA256.allSatisfy({ $0.isHexDigit && !$0.isUppercase }),
              let index = state.actions.firstIndex(where: { $0.id == actionID }),
              state.actions[index].status == .running else {
            throw ResearchOrchestratorError.invalidPersistedState("无法将有效请求指纹绑定到运行中的操作。")
        }
        state.actions[index].requestSHA256 = requestSHA256
    }

    /// Reconciles a persisted Inferred result without repeating a provider request.
    /// The caller must first match the action's identity to the saved evidence.
    @discardableResult
    mutating func reconcilePersistedSemanticResult(evidenceID: String, requestSHA256: String,
                                                   summary: String) -> Bool {
        guard requestSHA256.count == 64,
              requestSHA256.allSatisfy({ $0.isHexDigit && !$0.isUppercase }),
              let index = state.actions.firstIndex(where: {
                  $0.evidenceID == evidenceID && $0.skill == .aiSemanticAnalysis
                      && $0.requestSHA256 == requestSHA256
              }) else { return false }
        switch state.actions[index].status {
        case .queued, .running, .blocked:
            // A queued action can be a running action recovered after restart. Its start was
            // already durably charged before dispatch, so reconciling the saved provider result
            // must not consume another slot.
            break
        case .completed, .stalled:
            return false
        }
        state.actions[index].status = .completed
        state.actions[index].resultSummary = "Inferred：\(summary)"
        if state.isBudgetExhausted { state.stopReason = .budgetExhausted }
        else if state.pendingActions.isEmpty {
            state.stopReason = state.pendingDifferentialProposalIntents.isEmpty
                ? .noActionableEvidence : .waitingForRuntimeAuthorization
        }
        return true
    }

    /// Repairs the narrow crash window where a result was persisted but the action completion was not.
    /// Callers must validate the saved artifact against a fresh deterministic result before reconciling.
    /// A blocked action may be reconciled only when that persisted result has since been validated.
    @discardableResult
    mutating func reconcilePersistedResult(evidenceID: String, skill: ResearchSkillID,
                                           summary: String, verificationScope: String? = nil) -> Bool {
        guard let index = state.actions.firstIndex(where: {
            $0.evidenceID == evidenceID && $0.skill == skill
        }) else { return false }
        if let verificationScope,
           verificationScope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return false
        }
        switch state.actions[index].status {
        case .queued, .running, .blocked:
            // Reconciliation validates existing evidence/artifacts; it does not start a new
            // action. Startup recovery preserves the original charged attempt in actionsStarted.
            break
        case .completed, .stalled:
            return false
        }
        state.actions[index].status = .completed
        state.actions[index].resultSummary = summary
        if let verificationScope {
            state.actions[index].verificationScope = verificationScope
        }
        if state.isBudgetExhausted { state.stopReason = .budgetExhausted }
        else if state.pendingActions.isEmpty {
            state.stopReason = state.pendingDifferentialProposalIntents.isEmpty
                ? .noActionableEvidence : .waitingForRuntimeAuthorization
        }
        return true
    }

    mutating func setAutonomousPlan(_ plan: AutonomousResearchPlan) {
        state.autonomousPlan = plan
    }

    mutating func updateAutonomousPlan(with evidence: [Evidence], observations: [ResearchSignal] = []) {
        guard let current = state.autonomousPlan else { return }
        state.autonomousPlan = AutonomousResearchPlanner.updatePlanWithEvidence(plan: current, newEvidence: evidence, observations: observations)
    }

    mutating func replanAutonomousPlan(reason: String, facts: FileFacts?, ghidra: GhidraResult? = nil) {
        guard let current = state.autonomousPlan else { return }
        state.autonomousPlan = AutonomousResearchPlanner.replanAfterStagnation(plan: current, reason: reason, facts: facts, ghidra: ghidra)
        state.replanRequired = false
    }

    private func skill(for signal: ResearchSignalKind) -> ResearchSkillID? {
        switch signal {
        case .functionsRecovered: .functionPrioritization
        case .functionsNeedSemantics: .aiSemanticAnalysis
        case .staticCallGraphAvailable: .callGraphAnalysis
        case .fridaPcodeCorrelationAvailable: .fridaPcodeCorrelation
        case .unexploredUIState: .activeAutomataLearning
        case .unexplainedOutputDifference: .differentialExecution
        case .differentialRunRequested: .differentialExecution
        case .newStableCoverage, .causalOutputObserved, .nativeTraceRequested: .dynamicSlicing
        case .uncoveredBranch: .constraintSolving
        case .constraintRequested: .constraintSolving
        case .candidateFunction: .cegisValidation
        }
    }

    private static func routeIsAvailable(_ action: ResearchAction, in routes: Set<String>?) -> Bool {
        guard let routes, let trigger = action.manifestTrigger else { return true }
        return routes.contains(ResearchSkillID.routeKey(skill: action.skill, trigger: trigger))
    }
}
