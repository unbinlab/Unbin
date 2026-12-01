import SwiftUI
import AppKit

private enum GhidraBrowserMode: String, CaseIterable {
    case functions = "函数", classes = "类", modules = "模块", evidence = "证据"
    var title: String {
        switch self {
        case .functions: return UnbinL10n.t("Functions", "函数")
        case .classes: return UnbinL10n.t("Classes", "类")
        case .modules: return UnbinL10n.t("Modules", "模块")
        case .evidence: return UnbinL10n.t("Evidence", "证据")
        }
    }
}
private enum DifferentialDraftRestoreError: LocalizedError {
    case proposalMismatch
    var errorDescription: String? { UnbinL10n.t("Saved proposal draft mismatches source proposal.", "保存的建议草案参数与来源提案不一致。") }
}

struct GhidraBrowserView: View {
    @Environment(ResearchCoordinator.self) private var coordinator
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.openSettings) private var openSettings
    @AppStorage(SemanticProviderPreferences.endpointKey) private var semanticEndpoint = ""
    @AppStorage(SemanticProviderPreferences.modelKey) private var semanticModel = ""
    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue
    @AppStorage(SemanticProviderPreferences.maximumSemanticTokensKey) private var semanticMaximumProjectTokens = ""
    let project: StudyProject
    var focusSearchRequest = false

    @State private var browserData: GhidraBrowserData?
    @State private var visibleFunctions: [FunctionPriority] = []
    @State private var search = ""
    @State private var mode: GhidraBrowserMode = .functions
    @State private var selectedOffset: String?
    @State private var selectedClass: String?
    @State private var selectedMethodOffset: String?
    @State private var selectedModule: String?
    @State private var selectedEvidenceID: String?
    @State private var showInspector = false
    @State private var showCallGraphDetails = false
    @State private var loadError: String?
    @State private var semanticError: String?
    @State private var semanticMessage: String?
    @State private var isRunningSemanticAnalysis = false
    @State private var semanticBatchLimit = 1
    @State private var semanticFunctionOffsets: Set<String>?
    @State private var semanticIsBatch = false
    @State private var semanticCompletedCount = 0
    @State private var showRemoteAuthorization = false
    @State private var pendingRemoteProvider: SemanticProviderConfiguration?
    @State private var showCEGISAuthorization = false
    @State private var cegisLowerBound = "-16"
    @State private var cegisUpperBound = "16"
    @State private var showConstraintSolveSheet = false
    @State private var constraintBranchNumber = "1"
    @State private var constraintSolveDirection: BranchDirection = .conditionTrue
    @State private var constraintLowerBound = "-16"
    @State private var constraintUpperBound = "16"
    @State private var constraintBitWidth = 32
    @State private var isSolvingConstraint = false
    @State private var constraintSolveMessage: String?
    @State private var constraintSolveError: String?
    @State private var cachedConstraintBranchConditions: [String] = []
    @State private var cachedConstraintVariables: [String] = []
    @State private var constraintSeedEvidenceID: String?
    @State private var constraintSeedValue: Int64?
    @State private var isRunningCEGIS = false
    @State private var cegisCancellationToken: ProcessCancellationToken?
    @State private var cegisMessage: String?
    @State private var cegisError: String?
    @State private var showAutomataAuthorization = false
    @State private var automataSymbols = ""
    @State private var automataStarting = false
    @State private var automataMessage: String?
    @State private var automataError: String?
    @State private var showNativeSliceAuthorization = false
    @State private var nativeSliceArguments = ""
    @State private var nativePythonPath = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python").path
    @State private var isRunningNativeSlice = false
    @State private var nativeSliceCancellationToken: ProcessCancellationToken?
    @State private var nativeSliceMessage: String?
    @State private var nativeSliceError: String?
    @State private var showDifferentialAuthorization = false
    @State private var differentialSymbol = ""
    @State private var differentialBaselineArgumentsJSON = "[]"
    @State private var differentialVariantArgumentsJSON = "[]"
    @State private var differentialRepeatCount = 2
    @State private var differentialPythonPath = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python").path
    @State private var isRunningDifferential = false
    @State private var differentialCancellationToken: ProcessCancellationToken?
    @State private var differentialExperimentID: String?
    @State private var differentialProgress: String?
    @State private var differentialMessage: String?
    @State private var differentialError: String?
    @State private var differentialDraftRestoredProjectID: String?
    @State private var differentialPlan: DifferentialExperimentPlan?
    @State private var differentialPlanEvidenceID: String?
    @State private var differentialPlanError: String?
    @State private var selectedDifferentialProposal: DifferentialExperimentProposal?
    @State private var selectedProposalSourceEvidenceID: String?
    @State private var selectedProposalCollectionContext: DifferentialCollectionContext?
    @FocusState private var searchFocused: Bool

    private var classes: [String] {
        let names = project.facts?.objectiveCClasses ?? []
        let term = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return term.isEmpty ? names : names.filter { $0.localizedCaseInsensitiveContains(term) }
    }

    private var modules: [String] {
        let names = project.facts?.dependencies ?? []
        let term = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return term.isEmpty ? names : names.filter { $0.localizedCaseInsensitiveContains(term) }
    }

    private var evidences: [Evidence] {
        let entries = project.evidence.sorted { $0.timestamp > $1.timestamp }
        let term = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return term.isEmpty ? entries : entries.filter {
            $0.title.localizedCaseInsensitiveContains(term) || $0.detail.localizedCaseInsensitiveContains(term) || $0.source.localizedCaseInsensitiveContains(term) || UnbinL10n.displayEvidenceTitle($0.title).localizedCaseInsensitiveContains(term) || UnbinL10n.displayEvidenceDetail($0.detail).localizedCaseInsensitiveContains(term) || UnbinL10n.displayEvidenceSource($0.source).localizedCaseInsensitiveContains(term)
        }
    }

    private var hasConfiguredSemanticProvider: Bool {
        !semanticModel.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && URL(string: semanticEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)) != nil
    }

    private var selectedFunction: FunctionPriority? {
        guard let selectedOffset else { return nil }
        return browserData?.prioritizedFunctions.first { $0.function.imageRelativeOffset == selectedOffset }
    }

    private var semanticBatchPendingCount: Int {
        guard let browserData, project.orchestrationState?.isBudgetExhausted != true else { return 0 }
        let candidates = FunctionPrioritizer.rankAnalyzable(browserData.analysis.functions, targetTerms: [], limit: 64)
            .map(\.function)
        let actions = project.orchestrationState?.actions ?? []
        let retryableBudgetActionIDs = canRetryBudgetRejectedBatch
            ? Set(project.orchestrationState?.modelTokenBudget?.entries
                .filter { $0.status == .budgetRejected }.map(\.actionID) ?? [])
            : []
        let pending = candidates.filter { function in
            let signalID = "semantic-\(browserData.analysis.sha256)-\(function.imageRelativeOffset)"
            guard let action = actions.first(where: {
                $0.evidenceID == signalID && $0.skill == .aiSemanticAnalysis
            }) else { return true }
            return action.status == .queued
                || (action.status == .blocked && retryableBudgetActionIDs.contains(action.id))
        }.count
        return min(12, pending)
    }

    private var canRetryBudgetRejectedBatch: Bool {
        guard let ledger = project.orchestrationState?.modelTokenBudget,
              ledger.entries.contains(where: { $0.status == .budgetRejected }) else { return false }
        do {
            let configuredLimit = try SemanticProviderPreferences.maximumProjectTokenBudget(
                rawValue: semanticMaximumProjectTokens)
            guard let previousLimit = ledger.maximumTokens else { return false }
            guard let configuredLimit else { return true }
            return configuredLimit > previousLimit
        } catch {
            return false
        }
    }

    private var canRunCEGIS: Bool {
        guard let facts = project.facts, let selectedFunction else { return false }
        return facts.format == "Mach-O" && facts.platform == "macOS" && facts.architectures.contains("arm64")
            && GhidraQualityAssessment.encryptedImageBlockReason(facts) == nil
            && FileManager.default.isExecutableFile(atPath: project.sourcePath)
            && selectedFunction.function.decompilationStatus == "decompiled"
            && !selectedFunction.function.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var selectedConstraintBranchIndex: Int? {
        guard let number = Int(constraintBranchNumber),
              number >= 1, number <= cachedConstraintBranchConditions.count else { return nil }
        return number - 1
    }

    private var selectedConstraintCondition: String? {
        guard let index = selectedConstraintBranchIndex,
              cachedConstraintBranchConditions.indices.contains(index) else { return nil }
        return cachedConstraintBranchConditions[index]
    }

    private var selectedConstraintVariables: [String] {
        cachedConstraintVariables
    }

    private var canUseSelectedConstraintEvidence: Bool {
        guard let evidence = selectedEvidence, evidence.kind == .derived,
              evidence.title == "Ghidra 分支约束候选已生成",
              let offset = evidence.provenance?.imageRelativeOffset,
              let facts = project.facts,
              facts.format == "Mach-O", facts.platform == "macOS", facts.architectures.contains("arm64"),
              GhidraQualityAssessment.encryptedImageBlockReason(facts) == nil,
              FileManager.default.isExecutableFile(atPath: project.sourcePath),
              let function = browserData?.analysis.functions.first(where: { $0.imageRelativeOffset == offset }) else {
            return false
        }
        return GhidraQualityAssessment.isSuitableForSemanticInference(function)
    }

    private var signedConstraintDomain: ClosedRange<Int64>? {
        guard let lower = Int64(constraintLowerBound), let upper = Int64(constraintUpperBound), lower <= upper,
              [8, 16, 32, 64].contains(constraintBitWidth) else { return nil }
        if constraintBitWidth < 64 {
            let magnitude = Int64(1) << (constraintBitWidth - 1)
            guard lower >= -magnitude, upper < magnitude else { return nil }
        }
        return lower...upper
    }

    private var canSolveSelectedConstraint: Bool {
        guard canRunCEGIS, let facts = project.facts,
              GhidraQualityAssessment.encryptedImageBlockReason(facts) == nil,
              (1...8).contains(selectedConstraintVariables.count),
              let domain = signedConstraintDomain else { return false }
        let (difference, differenceOverflow) = domain.upperBound.subtractingReportingOverflow(domain.lowerBound)
        let (span, spanOverflow) = difference.addingReportingOverflow(1)
        guard !differenceOverflow, !spanOverflow, span > 0, span <= 65_536 else { return false }
        var assignments = 1
        for _ in selectedConstraintVariables {
            guard assignments <= 65_536 / Int(span) else { return false }
            assignments *= Int(span)
        }
        return true
    }

    private var canAuthorizeCEGIS: Bool {
        guard canRunCEGIS, !isRunningCEGIS, let domain = requestedCEGISDomain else { return false }
        return constraintSeedValue.map(domain.contains) ?? true
    }

    private var canRunNativeSlice: Bool {
        guard canRunCEGIS, let selectedFunction else { return false }
        let bytes = selectedFunction.function.bodyBytes
        return (4...4096).contains(bytes) && bytes.isMultiple(of: 4)
    }

    private var nativeSliceArgumentsArray: [String]? {
        let trimmed = nativeSliceArguments.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        let items = nativeSliceArguments.components(separatedBy: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard items.count <= 8, items.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 512 }) else { return nil }
        return items
    }

    private var canAuthorizeNativeSlice: Bool {
        canRunNativeSlice && nativeSliceArgumentsArray != nil
            && FileManager.default.isExecutableFile(atPath: nativePythonPath)
            && !isRunningNativeSlice
    }

    private var canRunAutomata: Bool {
        guard let facts = project.facts else { return false }
        return facts.format == "Mach-O" && facts.platform == "macOS" && facts.architectures.contains("arm64")
            && FileManager.default.isExecutableFile(atPath: project.sourcePath)
    }

    private var canRunDifferential: Bool {
        guard let facts = project.facts else { return false }
        return facts.format == "Mach-O" && facts.platform == "macOS" && facts.architectures.contains("arm64")
            && facts.bytes <= 512 * 1_024 * 1_024
            && FileManager.default.isExecutableFile(atPath: project.sourcePath)
    }

    private var differentialBaselineArguments: [String]? {
        try? RuntimeArgumentList.decode(differentialBaselineArgumentsJSON)
    }

    private var differentialVariantArguments: [String]? {
        try? RuntimeArgumentList.decode(differentialVariantArgumentsJSON)
    }

    private var canAuthorizeDifferential: Bool {
        guard canRunDifferential, differentialBaselineArguments != nil, differentialVariantArguments != nil,
              (2...5).contains(differentialRepeatCount), !isRunningDifferential else { return false }
        if let proposal = selectedDifferentialProposal {
            guard let context = selectedProposalCollectionContext, context.supportsFollowUp,
                  proposal.requiresRuntimeAuthorization,
                  differentialExperimentID == proposal.experimentID else { return false }
            if context.adapter == .fridaStalker {
                return context.symbol?.isEmpty == false
                    && FileManager.default.isExecutableFile(atPath: differentialPythonPath)
            }
            return true
        }
        return !differentialSymbol.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && differentialSymbol.utf8.count <= 512
            && !differentialSymbol.utf8.contains(0)
            && FileManager.default.isExecutableFile(atPath: differentialPythonPath)
    }

    private var differentialDraftKey: String { "unbin.differential-draft.\(project.id)" }

    private var automataAlphabet: [String]? {
        let symbols = automataSymbols.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard (1...4).contains(symbols.count), symbols.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 128 && !$0.utf8.contains(0) }),
              Set(symbols).count == symbols.count else { return nil }
        return symbols
    }

    private var requestedCEGISDomain: ClosedRange<Int64>? {
        guard let lower = Int64(cegisLowerBound), let upper = Int64(cegisUpperBound), lower <= upper else { return nil }
        let span = upper.subtractingReportingOverflow(lower)
        guard !span.overflow, span.partialValue < 256 else { return nil }
        return lower...upper
    }

    private var classMethods: [ObjectiveCMethod] {
        guard let selectedClass else { return [] }
        return (project.facts?.objectiveCMethods ?? []).filter { $0.className == selectedClass }
    }

    private var linkedEvidence: [Evidence] {
        guard let selectedFunction, let browserData else { return [] }
        return project.evidence.filter { evidence in
            guard let provenance = evidence.provenance,
                  provenance.imageRelativeOffset == selectedFunction.function.imageRelativeOffset else { return false }
            return provenance.binarySHA256 == nil || provenance.binarySHA256 == browserData.analysis.sha256
        }
    }

    private var incomingCallEdges: [CallGraphEdge] {
        guard let selectedFunction else { return [] }
        return browserData?.callers(of: selectedFunction.id) ?? []
    }

    private var outgoingCallEdges: [CallGraphEdge] {
        guard let selectedFunction else { return [] }
        return browserData?.callees(of: selectedFunction.id) ?? []
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(UnbinL10n.t("Research Browser", "研究工作台")).font(RevoType.section(14))
                    Text(browserData.map { UnbinL10n.t("\($0.analysis.functions.count) functions · \($0.analysis.languageID)", "\($0.analysis.functions.count) 函数 · \($0.analysis.languageID)") } ?? UnbinL10n.t("Structure, modules & evidence", "结构、模块与证据"))
                        .font(RevoType.mono(10)).foregroundStyle(Palette.muted)
                    if let automataMessage {
                        Text(automataMessage).font(RevoType.caption(11)).foregroundStyle(Palette.muted)
                    }
                    if let nativeSliceMessage {
                        Text(nativeSliceMessage).font(RevoType.caption(11)).foregroundStyle(Palette.muted)
                    }
                    if let differentialProgress {
                        Text(differentialProgress).font(RevoType.caption(11)).foregroundStyle(Palette.muted)
                    } else if let differentialMessage {
                        Text(differentialMessage).font(RevoType.caption(11)).foregroundStyle(Palette.muted)
                    }
                    if let constraintSolveMessage {
                        Text(constraintSolveMessage).font(RevoType.caption(11)).foregroundStyle(Palette.muted)
                            .lineLimit(1)
                    }
                }
                Spacer()
                if canRunAutomata || coordinator.isActiveAutomataRunning(projectID: project.id) {
                    Button {
                        if coordinator.isActiveAutomataRunning(projectID: project.id) {
                            coordinator.cancelActiveAutomataExperiment(projectID: project.id)
                        } else {
                            automataMessage = nil
                            showAutomataAuthorization = true
                        }
                    } label: {
                        Text(coordinator.isActiveAutomataRunning(projectID: project.id) ? UnbinL10n.t("Stop Automata", "停止状态实验") : UnbinL10n.t("Automata", "状态实验"))
                            .frame(minHeight: 40).contentShape(Rectangle())
                    }.buttonStyle(.borderless).font(RevoType.caption(11))
                        .disabled(automataStarting && !coordinator.isActiveAutomataRunning(projectID: project.id))
                }
                if canRunDifferential || isRunningDifferential {
                    Button {
                        if isRunningDifferential {
                            differentialCancellationToken?.cancel()
                        } else {
                            differentialError = nil
                            showDifferentialAuthorization = true
                        }
                    } label: {
                        Label(isRunningDifferential ? UnbinL10n.t("Stop Diff", "停止差分") : UnbinL10n.t("Differential", "差分实验"),
                              systemImage: isRunningDifferential ? "stop.fill" : "point.3.connected.trianglepath.dotted")
                            .frame(minHeight: 44).contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .font(RevoType.caption(11))
                    .accessibilityLabel(isRunningDifferential ? UnbinL10n.t("Stop differential run", "停止差分执行实验") : UnbinL10n.t("Configure differential run", "配置差分执行实验"))
                }
                if browserData != nil && (mode == .functions || mode == .evidence) {
                    Button { showInspector.toggle() } label: {
                        Label(UnbinL10n.t("Evidence", "证据与属性"), systemImage: "sidebar.right").labelStyle(.titleAndIcon)
                            .frame(minHeight: 40).contentShape(Rectangle())
                    }.buttonStyle(.borderless).font(RevoType.caption(11))
                        .accessibilityLabel(showInspector ? UnbinL10n.t("Hide evidence", "隐藏函数证据") : UnbinL10n.t("Show evidence", "查看函数证据"))
                }
            }.padding(.horizontal, 24).padding(.vertical, 16)
            Rectangle().fill(Color(nsColor: .separatorColor).opacity(0.6)).frame(height: 1)

            browserContent
        }
        .onChange(of: focusSearchRequest) { _, _ in searchFocused = true }
        .onChange(of: search) { _, query in updateFunctionSearch(query) }
        .onChange(of: selectedOffset) { _, _ in refreshConstraintBranchPreview() }
        .onChange(of: constraintBranchNumber) { _, _ in refreshConstraintVariables() }
        .onChange(of: constraintSolveDirection) { _, _ in refreshConstraintVariables() }
        .onChange(of: selectedEvidenceID) { _, _ in
            differentialPlan = nil
            differentialPlanEvidenceID = nil
            differentialPlanError = nil
        }
        .confirmationDialog(UnbinL10n.t("Authorize remote semantic analysis?", "授权本次远程语义分析？"), isPresented: $showRemoteAuthorization,
                            titleVisibility: .visible) {
            Button(semanticIsBatch ? UnbinL10n.t("Send batch once", "发送本批函数，仅本次授权") : UnbinL10n.t("Send function once", "发送当前函数，仅本次授权")) {
                guard let provider = pendingRemoteProvider else { return }
                let limit = semanticBatchLimit
                let offsets = semanticFunctionOffsets
                Task {
                    await runSemanticAnalysis(provider: provider, remoteDataAuthorized: true,
                        maximumActions: limit, functionOffsets: offsets)
                }
            }
            Button(UnbinL10n.t("Cancel", "取消"), role: .cancel) {
                pendingRemoteProvider = nil
                semanticFunctionOffsets = nil
                semanticIsBatch = false
            }
        } message: {
            if !semanticIsBatch {
                Text(UnbinL10n.t("Sends this function's pseudocode and up to 12 evidence items to \(pendingRemoteProvider?.endpoint.host ?? "remote"). Raw binary not sent; one-time authorization.", "将把当前函数伪代码和最多 12 条关联证据发送到 \(pendingRemoteProvider?.endpoint.host ?? "远程服务")。不发送原始二进制；仅限当前函数。"))
            } else {
                Text(UnbinL10n.t("Sends up to \(semanticBatchLimit) priority functions' pseudocode and evidence to \(pendingRemoteProvider?.endpoint.host ?? "remote"). Raw binary not sent; stoppable anytime.", "将逐个发送最多 \(semanticBatchLimit) 个优先函数的伪代码和证据到 \(pendingRemoteProvider?.endpoint.host ?? "远程服务")。不发送原始二进制；可随时停止。"))
            }
        }
        .alert(UnbinL10n.t("Action Incomplete", "研究操作未完成"), isPresented: Binding(
            get: { semanticError != nil || cegisError != nil || automataError != nil || nativeSliceError != nil
                || differentialError != nil || constraintSolveError != nil }, set: {
                if !$0 { semanticError = nil; cegisError = nil; automataError = nil; nativeSliceError = nil
                    differentialError = nil; constraintSolveError = nil }
            }
        )) {
            Button(UnbinL10n.t("OK", "好"), role: .cancel) {
                semanticError = nil; cegisError = nil; automataError = nil; nativeSliceError = nil
                differentialError = nil; constraintSolveError = nil
            }
        } message: {
            Text(semanticError ?? cegisError ?? automataError ?? nativeSliceError ?? differentialError
                ?? constraintSolveError ?? "")
        }
        .sheet(isPresented: $showCEGISAuthorization) {
            cegisAuthorizationSheet
        }
        .sheet(isPresented: $showConstraintSolveSheet) { constraintSolveSheet }
        .sheet(isPresented: $showAutomataAuthorization) { automataAuthorizationSheet }
        .sheet(isPresented: $showNativeSliceAuthorization) { nativeSliceAuthorizationSheet }
        .sheet(isPresented: $showDifferentialAuthorization) { differentialAuthorizationSheet }
        .task(id: project.id) {
            restoreDifferentialDraftIfNeeded()
            await loadAnalysis()
        }
    }

    private var differentialAuthorizationSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(selectedDifferentialProposal == nil
                ? (differentialExperimentID == nil ? UnbinL10n.t("Differential Run", "差分执行实验") : UnbinL10n.t("Resume Differential", "继续差分实验"))
                : UnbinL10n.t("Review Follow-up Proposal", "审阅后续实验建议"))
                .font(.system(size: 19, weight: .semibold))
            if let proposal = selectedDifferentialProposal,
               let context = selectedProposalCollectionContext {
                Text(UnbinL10n.t("Recomputed from saved traces (\(context.adapter == .fridaStalker ? "Frida: \(context.symbol ?? "")" : "LLVM Profile")). Unsandboxed; explicit run authorization required.", "已从来源轨迹重算（\(context.adapter == .fridaStalker ? "Frida：\(context.symbol ?? "")" : "LLVM Profile")）。无系统沙盒，仍需本次明确授权。"))
                    .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                Text(UnbinL10n.t("\(differentialProposalTitle(proposal.kind)) · Base \(argumentSummary(proposal.baseline.inputSequence)) → Var \(argumentSummary(proposal.variant.inputSequence)) · \(proposal.repeatCount)x", "\(differentialProposalTitle(proposal.kind)) · 基线 \(argumentSummary(proposal.baseline.inputSequence)) → 候选 \(argumentSummary(proposal.variant.inputSequence)) · 每组 \(proposal.repeatCount) 次"))
                    .font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                Text(proposal.expectedUncertaintyReduction)
                    .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else {
                Text(UnbinL10n.t("Runs project macOS ARM64 binary unsandboxed via Frida on two argument sets. Authorized test targets only; never runs IPA.", "使用 Frida 在本机无沙盒运行项目中 ARM64 程序并对照两组参数轨迹。仅限授权 macOS 测试程序，不运行 IPA。"))
                    .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                Text(UnbinL10n.t("Symbol must be exported; argv uses a JSON string array without shell expansion.", "须为导出符号；argv 按 JSON 字符串数组传入，不经 Shell 展开。"))
                    .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: 6) {
                    Text(UnbinL10n.t("Exported Symbol", "导出符号")).font(.system(size: 12, weight: .medium))
                    TextField(UnbinL10n.t("e.g. study_target", "例如 study_target"), text: $differentialSymbol)
                        .textFieldStyle(.roundedBorder).frame(minHeight: 44)
                }
            }
            if selectedDifferentialProposal == nil {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(UnbinL10n.t("Baseline argv", "基线 argv")).font(.system(size: 12, weight: .medium))
                        TextField(UnbinL10n.t("e.g. [\"0\"]", "例如 [\"0\"]"), text: $differentialBaselineArgumentsJSON)
                            .textFieldStyle(.roundedBorder).frame(minHeight: 44)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Text(UnbinL10n.t("Variant argv", "变体 argv")).font(.system(size: 12, weight: .medium))
                        TextField(UnbinL10n.t("e.g. [\"7\"]", "例如 [\"7\"]"), text: $differentialVariantArgumentsJSON)
                            .textFieldStyle(.roundedBorder).frame(minHeight: 44)
                    }
                }
                Stepper(UnbinL10n.t("Repeat \(differentialRepeatCount)x each", "每组重复 \(differentialRepeatCount) 次"), value: $differentialRepeatCount, in: 2...5)
                    .frame(minHeight: 44)
            }
            if selectedDifferentialProposal == nil
                || selectedProposalCollectionContext?.adapter == .fridaStalker {
                VStack(alignment: .leading, spacing: 6) {
                    Text(UnbinL10n.t("Frida Python", "Frida Python 路径")).font(.system(size: 12, weight: .medium))
                    TextField(UnbinL10n.t("Python executable path", "Python 可执行文件路径"), text: $differentialPythonPath)
                        .textFieldStyle(.roundedBorder).font(.system(size: 11, design: .monospaced)).frame(minHeight: 44)
                }
            }

            if let message = differentialInputValidationMessage {
                Text(message).font(.system(size: 11)).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            if differentialExperimentID != nil {
                Text(UnbinL10n.t("Saved request detected; identical inputs reuse recorded traces.", "检测到此前实验请求；相同输入会复用已记录轨迹。"))
                    .font(.system(size: 10)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button(UnbinL10n.t("Cancel", "取消")) { showDifferentialAuthorization = false }
                    .keyboardShortcut(.cancelAction).frame(minHeight: 44)
                Button(selectedDifferentialProposal != nil ? UnbinL10n.t("Authorize & Run Proposal", "授权并运行建议")
                    : (differentialExperimentID == nil ? UnbinL10n.t("Authorize & Run", "授权并运行") : UnbinL10n.t("Authorize & Resume", "授权并继续"))) {
                    authorizeAndRunDifferential()
                }
                .keyboardShortcut(.defaultAction)
                .frame(minHeight: 44)
                .disabled(!canAuthorizeDifferential)
            }
        }
        .padding(24)
        .frame(width: 590)
    }

    private var differentialInputValidationMessage: String? {
        guard canRunDifferential else { return UnbinL10n.t("Requires an executable macOS ARM64 Mach-O inside the project.", "仅支持项目目录内、可执行且已识别为 macOS ARM64 的 Mach-O。") }
        if let proposal = selectedDifferentialProposal {
            guard let context = selectedProposalCollectionContext, context.supportsFollowUp,
                  proposal.requiresRuntimeAuthorization,
                  selectedProposalSourceEvidenceID != nil,
                  differentialExperimentID == proposal.experimentID,
                  differentialBaselineArguments == proposal.baseline.inputSequence,
                  differentialVariantArguments == proposal.variant.inputSequence,
                  differentialRepeatCount == proposal.repeatCount else {
                return UnbinL10n.t("Proposal or inputs mismatch verified source; reload proposal.", "后续建议或输入与已验证记录不一致；请重新载入建议。")
            }
            if context.adapter == .fridaStalker,
               !FileManager.default.isExecutableFile(atPath: differentialPythonPath) {
                return UnbinL10n.t("Frida Python not executable; select a Python with Frida installed.", "当前 Frida Python 不可执行；请选择已安装 Frida 的 Python。")
            }
            return nil
        }
        guard !differentialSymbol.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              differentialSymbol.utf8.count <= 512, !differentialSymbol.utf8.contains(0) else {
            return UnbinL10n.t("Enter a valid exported symbol name.", "请输入有效的导出符号名称。")
        }
        do { _ = try RuntimeArgumentList.decode(differentialBaselineArgumentsJSON) }
        catch { return UnbinL10n.t("Baseline argv: \(error.localizedDescription)", "基线 argv：\(error.localizedDescription)") }
        do { _ = try RuntimeArgumentList.decode(differentialVariantArgumentsJSON) }
        catch { return UnbinL10n.t("Variant argv: \(error.localizedDescription)", "变体 argv：\(error.localizedDescription)") }
        guard (2...5).contains(differentialRepeatCount) else { return UnbinL10n.t("Repeat count must be 2–5.", "重复次数必须在 2–5 次之间。") }
        guard FileManager.default.isExecutableFile(atPath: differentialPythonPath) else {
            return UnbinL10n.t("Frida Python not executable; select a Python with Frida installed.", "当前 Frida Python 不可执行；请安装或选择已安装 Frida 的 Python。")
        }
        return nil
    }

    private func restoreDifferentialDraftIfNeeded() {
        guard differentialDraftRestoredProjectID != project.id else { return }
        differentialDraftRestoredProjectID = project.id
        differentialSymbol = ""
        differentialBaselineArgumentsJSON = "[]"
        differentialVariantArgumentsJSON = "[]"
        differentialRepeatCount = 2
        differentialPythonPath = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python").path
        differentialExperimentID = nil
        differentialMessage = nil
        selectedDifferentialProposal = nil
        selectedProposalSourceEvidenceID = nil
        selectedProposalCollectionContext = nil
        guard let data = UserDefaults.standard.string(forKey: differentialDraftKey)?.data(using: .utf8),
              let draft = try? JSONDecoder().decode(DifferentialExperimentDraft.self, from: data),
              draft.projectID == project.id, draft.binarySHA256 == project.facts?.sha256,
              !draft.experimentID.isEmpty, (2...5).contains(draft.repeatCount) else { return }
        differentialSymbol = draft.symbol
        differentialBaselineArgumentsJSON = String(decoding: (try? JSONEncoder().encode(draft.baselineArguments)) ?? Data("[]".utf8), as: UTF8.self)
        differentialVariantArgumentsJSON = String(decoding: (try? JSONEncoder().encode(draft.variantArguments)) ?? Data("[]".utf8), as: UTF8.self)
        differentialRepeatCount = draft.repeatCount
        differentialPythonPath = draft.pythonPath
        differentialExperimentID = draft.experimentID
        if let sourceEvidenceID = draft.sourceDifferentialEvidenceID,
           let sourceProposalID = draft.sourceProposalID {
            do {
                let (proposal, context) = try coordinator.loadDifferentialExperimentProposal(
                    projectID: project.id, evidenceID: sourceEvidenceID, proposalID: sourceProposalID)
                guard proposal.experimentID == draft.experimentID,
                      proposal.baseline.inputSequence == draft.baselineArguments,
                      proposal.variant.inputSequence == draft.variantArguments,
                      proposal.repeatCount == draft.repeatCount,
                      (context.symbol ?? "") == draft.symbol else {
                    throw DifferentialDraftRestoreError.proposalMismatch
                }
                selectedDifferentialProposal = proposal
                selectedProposalSourceEvidenceID = sourceEvidenceID
                selectedProposalCollectionContext = context
                differentialMessage = UnbinL10n.t("Proposal draft restored; run requires authorization.", "已恢复建议草案；运行仍需本次授权。")
            } catch {
                differentialError = UnbinL10n.t("Saved proposal draft failed verification: \(error.localizedDescription)", "保存的后续实验草案无法验证：\(error.localizedDescription)")
                UserDefaults.standard.removeObject(forKey: differentialDraftKey)
            }
        } else if draft.sourceDifferentialEvidenceID == nil && draft.sourceProposalID == nil {
            differentialMessage = UnbinL10n.t("Restored unfinished differential config.", "已恢复未完成的差分实验配置。")
        } else {
            differentialError = UnbinL10n.t("Proposal draft missing provenance; reload proposal.", "后续实验草案缺少完整来源；请重新载入建议。")
            UserDefaults.standard.removeObject(forKey: differentialDraftKey)
        }
    }

    private func authorizeAndRunDifferential() {
        guard canAuthorizeDifferential, let facts = project.facts,
              let baselineArguments = differentialBaselineArguments,
              let variantArguments = differentialVariantArguments else { return }
        let symbol = differentialSymbol.trimmingCharacters(in: .whitespacesAndNewlines)
        let existing = UserDefaults.standard.string(forKey: differentialDraftKey)
            .flatMap { $0.data(using: .utf8) }
            .flatMap { try? JSONDecoder().decode(DifferentialExperimentDraft.self, from: $0) }
        let experimentID: String
        if let proposal = selectedDifferentialProposal {
            experimentID = proposal.experimentID
        } else if let existing, existing.matches(projectID: project.id, binarySHA256: facts.sha256,
            symbol: symbol, baselineArguments: baselineArguments, variantArguments: variantArguments,
            repeatCount: differentialRepeatCount, pythonPath: differentialPythonPath,
            sourceDifferentialEvidenceID: selectedProposalSourceEvidenceID,
            sourceProposalID: selectedDifferentialProposal?.id) {
            experimentID = existing.experimentID
        } else {
            experimentID = UUID().uuidString
        }
        let draft = DifferentialExperimentDraft(projectID: project.id, binarySHA256: facts.sha256,
            experimentID: experimentID, symbol: symbol, baselineArguments: baselineArguments,
            variantArguments: variantArguments, repeatCount: differentialRepeatCount,
            pythonPath: differentialPythonPath,
            sourceDifferentialEvidenceID: selectedProposalSourceEvidenceID,
            sourceProposalID: selectedDifferentialProposal?.id)
        guard let draftData = try? JSONEncoder().encode(draft) else { return }
        UserDefaults.standard.set(String(decoding: draftData, as: UTF8.self), forKey: differentialDraftKey)

        showDifferentialAuthorization = false
        differentialExperimentID = experimentID
        differentialError = nil
        differentialMessage = nil
        differentialProgress = UnbinL10n.t("Preparing differential capture · 0 / \(differentialRepeatCount * 2)", "准备差分采集 · 0 / \(differentialRepeatCount * 2)")
        let token = ProcessCancellationToken()
        differentialCancellationToken = token
        isRunningDifferential = true
        let configuration: FridaTraceConfiguration?
        if selectedDifferentialProposal != nil, let context = selectedProposalCollectionContext {
            configuration = context.adapter == .fridaStalker
                ? FridaTraceConfiguration(python: URL(fileURLWithPath: differentialPythonPath),
                    symbol: context.symbol ?? symbol)
                : nil
        } else {
            configuration = FridaTraceConfiguration(python: URL(fileURLWithPath: differentialPythonPath),
                symbol: symbol)
        }
        Task { @MainActor in
            defer {
                isRunningDifferential = false
                differentialCancellationToken = nil
                differentialProgress = nil
            }
            do {
                let evidence = try await coordinator.runDifferentialExperiment(projectID: project.id,
                    experimentID: experimentID,
                    baseline: RuntimeExecutionCondition(id: "baseline", inputSequence: baselineArguments),
                    variant: RuntimeExecutionCondition(id: "variant", inputSequence: variantArguments),
                    repeatCount: differentialRepeatCount, runtimeExecutionAuthorized: true,
                    cancellationToken: token, frida: configuration,
                    sourceDifferentialEvidenceID: selectedProposalSourceEvidenceID,
                    sourceProposalID: selectedDifferentialProposal?.id,
                    onRunCompleted: { conditionID, completed, total in
                        let condition = conditionID == "baseline" ? UnbinL10n.t("Baseline", "基线") : UnbinL10n.t("Variant", "变体")
                        differentialProgress = UnbinL10n.t("\(condition) trace saved · \(completed) / \(total)", "\(condition)轨迹已保存 · \(completed) / \(total)")
                    })
                UserDefaults.standard.removeObject(forKey: differentialDraftKey)
                differentialExperimentID = nil
                selectedDifferentialProposal = nil
                selectedProposalSourceEvidenceID = nil
                selectedProposalCollectionContext = nil
                differentialMessage = UnbinL10n.t("Differential saved · \(evidence.id)", "差分结果已保存 · \(evidence.id)")
                mode = .evidence
                selectedEvidenceID = evidence.id
                showInspector = true
            } catch {
                if token.isCancelled {
                    differentialMessage = UnbinL10n.t("Stopped; saved runs reusable with identical inputs.", "已停止；已记录的运行可用相同输入继续。")
                } else {
                    differentialError = error.localizedDescription
                }
            }
        }
    }

    private var nativeSliceAuthorizationSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(UnbinL10n.t("Frida Dynamic Slice", "Frida 原生动态切片")).font(.system(size: 18, weight: .semibold))
            if let selectedFunction {
                Text("\(selectedFunction.function.name) · \(selectedFunction.function.imageRelativeOffset) · \(selectedFunction.function.bodyBytes) bytes")
                    .font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
            }
            Text(UnbinL10n.t("Runs this binary on macOS without sandboxing to record register/memory traces. Authorized test targets only; never runs IPA.", "在本机无沙盒运行项目程序并采集寄存器/内存轨迹。仅限授权 macOS 测试程序，不运行 IPA。"))
                .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
            Text(UnbinL10n.t("Supports locatable short functions and controlled paths; results are saved as runtime evidence.", "仅支持可定位短函数与受控路径，结果保存为运行证据。"))
                .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            TextField(UnbinL10n.t("Arguments (optional, comma-separated)", "程序参数（可选，逗号分隔）"), text: $nativeSliceArguments)
                .textFieldStyle(.roundedBorder)
            TextField(UnbinL10n.t("Frida Python path", "Frida Python 绝对路径"), text: $nativePythonPath)
                .textFieldStyle(.roundedBorder)
            if !FileManager.default.isExecutableFile(atPath: nativePythonPath) {
                Text(UnbinL10n.t("Frida Python not executable; choose a Python with Frida installed.", "当前 Frida Python 不可执行，请指定已安装 Frida 的 Python。"))
                    .font(.system(size: 11)).foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button(UnbinL10n.t("Cancel", "取消")) { showNativeSliceAuthorization = false }.keyboardShortcut(.cancelAction)
                Button(UnbinL10n.t("Authorize & Slice", "确认授权并采集")) { authorizeAndRunNativeSlice() }
                    .keyboardShortcut(.defaultAction).disabled(!canAuthorizeNativeSlice)
            }
        }
        .padding(24).frame(width: 520)
    }

    private func authorizeAndRunNativeSlice() {
        guard canAuthorizeNativeSlice, let selectedFunction,
              let arguments = nativeSliceArgumentsArray else { return }
        showNativeSliceAuthorization = false
        nativeSliceMessage = nil
        let token = ProcessCancellationToken()
        nativeSliceCancellationToken = token
        isRunningNativeSlice = true
        let function = selectedFunction.function
        let python = URL(fileURLWithPath: nativePythonPath)
        Task { @MainActor in
            defer { isRunningNativeSlice = false; nativeSliceCancellationToken = nil }
            do {
                let evidence = try await coordinator.runNativeDynamicSlice(
                    projectID: project.id, experimentID: UUID().uuidString,
                    functionName: function.name, functionOffset: function.imageRelativeOffset,
                    functionBytes: Int(function.bodyBytes), arguments: arguments, python: python,
                    runtimeExecutionAuthorized: true, cancellationToken: token)
                nativeSliceMessage = UnbinL10n.t("Slice saved · \(evidence.id)", "原生切片已保存 · \(evidence.id)")
                mode = .evidence
                selectedEvidenceID = evidence.id
                showInspector = true
            } catch {
                if token.isCancelled { nativeSliceMessage = UnbinL10n.t("Native slice cancelled.", "原生切片采集已取消。") }
                else { nativeSliceError = error.localizedDescription }
            }
        }
    }

    private var automataAuthorizationSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(UnbinL10n.t("Automata Learning", "状态实验")).font(.system(size: 19, weight: .semibold))
            Text(UnbinL10n.t("Runs project macOS binary unsandboxed (files/network accessible). Trusted test binaries only.", "无沙盒反复运行项目中 macOS 程序（可访问文件与网络）。仅限可信测试程序。"))
                .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
            Text(UnbinL10n.t("Target must read one JSON string array arg and print an equal-length JSON string array from reset.", "程序须接收 JSON 字符串数组参数并输出等长 JSON 数组；每次从初始状态启动。"))
                .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 6) {
                Text(UnbinL10n.t("Input Symbols", "输入符号")).font(.system(size: 12, weight: .medium))
                TextField(UnbinL10n.t("e.g. read, toggle", "例如 read, toggle"), text: $automataSymbols).textFieldStyle(.roundedBorder)
                Text(UnbinL10n.t("Comma-separated, max 4 symbols · <=200 queries, 5s each · depth 3.", "逗号分隔，最多 4 项 · 最多 200 次查询（每次 5 秒）· 深度 3。"))
                    .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button(UnbinL10n.t("Cancel", "取消")) { showAutomataAuthorization = false }.keyboardShortcut(.cancelAction)
                Button(UnbinL10n.t("Authorize & Run", "授权并运行")) { startAutomataExperiment() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(automataAlphabet == nil || automataStarting || !canRunAutomata)
            }
        }.padding(24).frame(width: 480)
    }

    private func startAutomataExperiment() {
        guard let alphabet = automataAlphabet, canRunAutomata else { return }
        showAutomataAuthorization = false
        automataStarting = true
        let projectID = project.id
        let experimentID = UUID().uuidString
        Task { @MainActor in
            defer { automataStarting = false }
            do {
                _ = try await coordinator.runActiveAutomataExperiment(projectID: projectID,
                    experimentID: experimentID, alphabet: alphabet, maximumQueries: 200,
                    equivalenceDepth: 3, perQueryTimeout: 5, runtimeExecutionAuthorized: true)
                automataMessage = UnbinL10n.t("Automata saved", "状态模型已保存")
            } catch {
                if error as? ProcessRunnerError == .cancelled { automataMessage = UnbinL10n.t("Automata stopped.", "状态实验已停止。") }
                else { automataError = error.localizedDescription }
            }
        }
    }

    private var constraintSolveSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(UnbinL10n.t("Solve Ghidra Branch", "求解 Ghidra 分支")).font(.system(size: 19, weight: .semibold))
            if let selectedFunction {
                Text("\(selectedFunction.function.name) · \(selectedFunction.function.imageRelativeOffset)")
                    .font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
            }
            Text(UnbinL10n.t("Extracts bit-vector constraints via Z3. Does not execute the target.", "提取位向量约束并调用 Z3；此步骤不会运行目标程序。"))
                .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
            Picker(UnbinL10n.t("Branch", "分支"), selection: $constraintBranchNumber) {
                ForEach(cachedConstraintBranchConditions.indices, id: \.self) { index in
                    Text(UnbinL10n.t("Branch \(index + 1)", "分支 \(index + 1)")).tag(String(index + 1))
                }
            }
            .pickerStyle(.menu).frame(minHeight: 40)
            if let selectedConstraintCondition {
                Text(selectedConstraintCondition)
                    .font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
                    .lineLimit(4).fixedSize(horizontal: false, vertical: true)
                    .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 7))
            }
            Picker(UnbinL10n.t("Target", "求解方向"), selection: $constraintSolveDirection) {
                Text(UnbinL10n.t("Condition True", "条件成立")).tag(BranchDirection.conditionTrue)
                Text(UnbinL10n.t("Condition False", "条件不成立")).tag(BranchDirection.conditionFalse)
            }
            .pickerStyle(.segmented)
            if selectedConstraintVariables.isEmpty {
                Text(UnbinL10n.t("Unsupported condition or no solvable input variables.", "此条件不受当前约束语法支持或无可求解变量。"))
                    .font(.system(size: 11)).foregroundStyle(Palette.error)
            } else {
                Text(UnbinL10n.t("Vars: \(selectedConstraintVariables.joined(separator: ", ")) · shared range below", "变量：\(selectedConstraintVariables.joined(separator: "、")) · 共用下方范围"))
                    .font(.system(size: 11)).foregroundStyle(.secondary)
            }
            HStack(spacing: 10) {
                TextField(UnbinL10n.t("Min", "最小值"), text: $constraintLowerBound).textFieldStyle(.roundedBorder)
                Text(UnbinL10n.t("to", "至")).foregroundStyle(.secondary)
                TextField(UnbinL10n.t("Max", "最大值"), text: $constraintUpperBound).textFieldStyle(.roundedBorder)
                Picker(UnbinL10n.t("Bits", "位宽"), selection: $constraintBitWidth) {
                    ForEach([8, 16, 32, 64], id: \.self) { width in
                        Text(UnbinL10n.t("\(width)-bit", "\(width) 位")).tag(width)
                    }
                }
                .labelsHidden().pickerStyle(.menu).frame(width: 90)
            }
            if !selectedConstraintVariables.isEmpty && signedConstraintDomain == nil {
                Text(UnbinL10n.t("Enter an integer range within the selected signed bit width.", "请输入落在所选有符号位宽范围内的整数区间。"))
                    .font(.system(size: 11)).foregroundStyle(Palette.error)
            } else if selectedConstraintVariables.count > 1 {
                Text(UnbinL10n.t("CEGIS seeds single-variable solutions only; multi-variable results still export.", "CEGIS 仅映射单变量初始样本；多变量结果仍可导出。"))
                    .font(.system(size: 11)).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button(UnbinL10n.t("Cancel", "取消")) { showConstraintSolveSheet = false }
                    .keyboardShortcut(.cancelAction)
                Button(isSolvingConstraint ? UnbinL10n.t("Solving…", "正在求解…") : UnbinL10n.t("Solve & Save", "求解并保存")) { solveSelectedConstraint() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSolveSelectedConstraint || isSolvingConstraint)
            }
        }
        .padding(24)
        .frame(width: 540)
    }

    private var cegisAuthorizationSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(UnbinL10n.t("Bounded Reference Verification", "有限域参考验证")).font(.system(size: 19, weight: .semibold))
            if let selectedFunction {
                Text("\(selectedFunction.function.name) · \(selectedFunction.function.imageRelativeOffset)")
                    .font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
            }
            Text(UnbinL10n.t("Runs this macOS binary unsandboxed (10s/input, 10m total). Confirm entry matches the selected function.", "无沙盒运行项目 macOS 程序（10s/输入，总限 10m）；请自核入口与当前函数对应关系。"))
                .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
            if let constraintSeedValue, let constraintSeedEvidenceID {
                Text(UnbinL10n.t("Seed: \(constraintSeedValue) · from \(constraintSeedEvidenceID)", "初始样本：\(constraintSeedValue) · 来自约束 \(constraintSeedEvidenceID)"))
                    .font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
                    .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 12) {
                TextField(UnbinL10n.t("Min input", "最小输入"), text: $cegisLowerBound).textFieldStyle(.roundedBorder)
                Text(UnbinL10n.t("to", "至")).foregroundStyle(.secondary)
                TextField(UnbinL10n.t("Max input", "最大输入"), text: $cegisUpperBound).textFieldStyle(.roundedBorder)
            }
            if requestedCEGISDomain == nil {
                Text(UnbinL10n.t("Enter a valid signed integer range (max 256 inputs).", "请输入有效的有符号整数范围，最多 256 个输入。")).font(.system(size: 11)).foregroundStyle(.red)
            } else if let domain = requestedCEGISDomain {
                Text(UnbinL10n.t("Checks \(domain.count) inputs; bounded to this domain only.", "将逐一验证 \(domain.count) 个输入；结果仅适用于此范围。"))
                    .font(.system(size: 11)).foregroundStyle(.secondary)
            }
            if let constraintSeedValue, let domain = requestedCEGISDomain,
               !domain.contains(constraintSeedValue) {
                Text(UnbinL10n.t("Range must include seed \(constraintSeedValue).", "验证范围必须包含初始样本 \(constraintSeedValue)。"))
                    .font(.system(size: 11)).foregroundStyle(Palette.error)
            }
            HStack {
                Spacer()
                Button(UnbinL10n.t("Cancel", "取消")) { showCEGISAuthorization = false }
                    .keyboardShortcut(.cancelAction)
                Button(UnbinL10n.t("Authorize & Run", "授权并运行")) { authorizeAndRunCEGIS() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canAuthorizeCEGIS)
            }
        }
        .padding(24)
        .frame(width: 470)
    }

    private var browserContent: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 2) {
                    ForEach(GhidraBrowserMode.allCases, id: \.self) { item in
                        Button(item.title) {
                            mode = item
                            showInspector = false
                        }
                            .buttonStyle(.plain)
                            .font(.system(size: 11, weight: mode == item ? .semibold : .regular))
                            .foregroundStyle(mode == item ? Color.primary : Color.secondary)
                            .frame(maxWidth: .infinity, minHeight: 40).contentShape(Rectangle())
                            .background(mode == item ? Color(nsColor: .controlBackgroundColor) : .clear,
                                        in: RoundedRectangle(cornerRadius: 5))
                    }
                    Spacer(minLength: 0)
                }
                HStack(spacing: 7) {
                    Image(systemName: "magnifyingglass").font(.system(size: 10)).foregroundStyle(.tertiary)
                    TextField(searchPlaceholder, text: $search)
                        .textFieldStyle(.plain).font(RevoType.body(12)).focused($searchFocused)
                        .accessibilityLabel(searchPlaceholder)
                    if !search.isEmpty {
                        Button { search = "" } label: { Image(systemName: "xmark.circle.fill") }
                            .buttonStyle(.plain).foregroundStyle(.tertiary)
                            .frame(width: 36, height: 36).contentShape(Rectangle())
                    }
                }.padding(.horizontal, 10).padding(.vertical, 8)
                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 7))

                HStack {
                    Text(listHeading)
                    Spacer()
                    Text("\(listCount)")
                        .font(.system(size: 9, design: .monospaced))
                }.font(.system(size: 10, weight: .medium)).foregroundStyle(.secondary)

                ScrollView {
                    LazyVStack(spacing: 2) {
                        if mode == .functions {
                            if browserData == nil {
                                emptySearchResult(loadError ?? UnbinL10n.t("Ghidra function data unavailable; browse classes, modules, or evidence.", "Ghidra 函数数据尚不可用；可先浏览类、模块与证据。"))
                            } else if visibleFunctions.isEmpty {
                                emptySearchResult(UnbinL10n.t("No matching functions.", "没有匹配的函数。"))
                            } else {
                                ForEach(visibleFunctions) { item in functionRow(item) }
                            }
                        } else if mode == .classes {
                            if classes.isEmpty {
                                emptySearchResult(UnbinL10n.t("No matching Objective-C classes.", "没有匹配的 Objective-C 类。"))
                            } else {
                                ForEach(classes, id: \.self) { name in classRow(name) }
                            }
                        } else if mode == .modules {
                            if modules.isEmpty {
                                emptySearchResult(UnbinL10n.t("No dynamic libraries recorded.", "没有动态库依赖记录。"))
                            } else {
                                ForEach(modules, id: \.self) { name in moduleRow(name) }
                            }
                        } else {
                            if evidences.isEmpty {
                                emptySearchResult(UnbinL10n.t("No matching evidence.", "尚无匹配证据。"))
                            } else {
                                ForEach(evidences) { evidence in evidenceRow(evidence) }
                            }
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .frame(width: 236).padding(14)
            Rectangle().fill(Palette.line).frame(width: 1)

            detailContent
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                .padding(22)

            if showInspector, ((mode == .functions && selectedFunction != nil) || (mode == .evidence && selectedEvidence != nil)) {
                Rectangle().fill(Palette.line).frame(width: 1)
                Group {
                    if mode == .evidence, selectedEvidence != nil {
                        evidenceInspector
                    } else {
                        functionInspector
                    }
                }
                .frame(width: 286).padding(16).transition(.move(edge: .trailing).combined(with: .opacity))
            }
        }
        .background(Palette.canvas)
        .animation(reduceMotion ? .none : .easeOut(duration: 0.2), value: showInspector)
    }

    private var searchPlaceholder: String {
        switch mode {
        case .functions: UnbinL10n.t("Name, address, or signature", "名称、地址或签名")
        case .classes: UnbinL10n.t("Search class name", "搜索类名")
        case .modules: UnbinL10n.t("Search dependencies", "搜索依赖")
        case .evidence: UnbinL10n.t("Search evidence", "搜索证据")
        }
    }

    private var listHeading: String {
        switch mode {
        case .functions: UnbinL10n.t("Functions", "函数")
        case .classes: UnbinL10n.t("Objective-C Classes", "Objective-C 类")
        case .modules: UnbinL10n.t("Linked Libraries", "动态库依赖")
        case .evidence: UnbinL10n.t("Evidence", "研究证据")
        }
    }

    private var listCount: Int {
        switch mode {
        case .functions: visibleFunctions.count
        case .classes: classes.count
        case .modules: modules.count
        case .evidence: evidences.count
        }
    }

    @ViewBuilder private var detailContent: some View {
        if mode == .modules {
            VStack(alignment: .leading, spacing: 11) {
                Text(selectedModule ?? UnbinL10n.t("Linked Library", "动态库依赖")).font(RevoType.pageTitle(19)).lineLimit(2)
                Text(UnbinL10n.t("Mach-O load commands", "Mach-O 加载命令")).font(RevoType.mono(10)).foregroundStyle(Palette.secondaryText)
                Rectangle().fill(Palette.line).frame(height: 1).padding(.vertical, 3)
                if let selectedModule {
                    Text(UnbinL10n.t("Declared in binary metadata; does not indicate runtime load.", "来自二进制依赖声明，不表示运行时已加载。"))
                        .font(RevoType.body(12)).foregroundStyle(Palette.secondaryText).fixedSize(horizontal: false, vertical: true)
                    Text(selectedModule).font(RevoType.mono(11)).textSelection(.enabled)
                } else {
                    ContentUnavailableView(UnbinL10n.t("Select a Library", "选择一个依赖"), systemImage: "point.3.connected.trianglepath.dotted",
                        description: Text(UnbinL10n.t("Library names come from binary metadata.", "依赖名称来自真实二进制元数据。")))
                }
                Spacer()
            }
        } else if mode == .evidence {
            if let selectedEvidence {
                VStack(alignment: .leading, spacing: 11) {
                    HStack(spacing: 8) {
                        Circle().fill(evidenceColor(selectedEvidence.kind)).frame(width: 8, height: 8)
                        Text(EvidenceKindUI.label(selectedEvidence.kind)).font(RevoType.caption(10)).foregroundStyle(evidenceColor(selectedEvidence.kind))
                    }
                    Text(UnbinL10n.displayEvidenceTitle(selectedEvidence.title)).font(RevoType.pageTitle(19)).fixedSize(horizontal: false, vertical: true)
                    Text(UnbinL10n.formatDateTime(selectedEvidence.timestamp))
                        .font(RevoType.mono(10)).foregroundStyle(Palette.tertiary)
                    Rectangle().fill(Palette.line).frame(height: 1).padding(.vertical, 3)
                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            Text(UnbinL10n.displayEvidenceDetail(selectedEvidence.detail)).font(RevoType.body(12)).textSelection(.enabled)
                            Text(UnbinL10n.displayEvidenceSource(selectedEvidence.source)).font(RevoType.mono(10)).foregroundStyle(Palette.secondaryText).textSelection(.enabled)
                            if selectedEvidence.title == "差分执行分析已生成" {
                                differentialPlanSection(for: selectedEvidence)
                            }
                        }.frame(maxWidth: .infinity, alignment: .leading)
                    }
                    Button(UnbinL10n.t("Open Inspector", "打开证据检查器")) { showInspector = true }.buttonStyle(.plain)
                        .foregroundStyle(Palette.accent).padding(.horizontal, 8).frame(minHeight: 40)
                        .contentShape(Rectangle())
                }
            } else {
                ContentUnavailableView(UnbinL10n.t("Select Evidence", "选择一条证据"), systemImage: "text.book.closed",
                    description: Text(UnbinL10n.t("Evidence details and provenance appear here.", "证据原文与来源会在此显示。")))
            }
        } else if mode == .classes, let selectedClass {
            VStack(alignment: .leading, spacing: 12) {
                Text(selectedClass).font(.system(size: 20, weight: .medium, design: .rounded))
                Text(UnbinL10n.t("Objective-C Metadata", "Objective-C 元数据恢复")).font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary)
                Rectangle().fill(Color(nsColor: .separatorColor).opacity(0.6)).frame(height: 1).padding(.vertical, 3)
                Text(UnbinL10n.t("Methods (\(classMethods.count))", "方法（\(classMethods.count)）")).font(.system(size: 11, weight: .medium))
                if classMethods.isEmpty {
                    Text(UnbinL10n.t("Class observed in metadata; no addressed methods recovered.", "类名已观察到，尚未恢复带地址的方法记录。"))
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 3) {
                            ForEach(classMethods) { method in
                                methodRow(method)
                            }
                        }
                    }
                }
                if let selectedMethod = classMethods.first(where: {
                    ($0.imageRelativeOffset ?? $0.preferredAddress) == selectedMethodOffset
                }) {
                    Rectangle().fill(Color(nsColor: .separatorColor).opacity(0.6)).frame(height: 1).padding(.vertical, 3)
                    Text("\(selectedClass) · \(selectedMethod.selector)")
                        .font(.system(size: 11, weight: .medium, design: .monospaced)).textSelection(.enabled)
                    Text("\(selectedMethod.imageRelativeOffset ?? selectedMethod.preferredAddress) · \(browserData?.analysis.functions.contains { $0.imageRelativeOffset == (selectedMethod.imageRelativeOffset ?? selectedMethod.preferredAddress) } == true ? UnbinL10n.t("Matched Ghidra function", "匹配到 Ghidra 函数") : UnbinL10n.t("No Ghidra match", "Ghidra 函数尚未匹配"))")
                        .font(.system(size: 9, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Spacer(minLength: 0)
            }
        } else if mode == .classes {
            ContentUnavailableView(UnbinL10n.t("Select a Class", "选择一个类"), systemImage: "shippingbox",
                description: Text(UnbinL10n.t("Classes and methods come from Objective-C metadata.", "类名与方法记录来自 Objective-C 元数据。")))
        } else if let selectedFunction {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .firstTextBaseline) {
                    Text(selectedFunction.function.name).font(.system(size: 17, weight: .medium, design: .rounded)).lineLimit(1)
                    Spacer()
                    Text(selectedFunction.function.imageRelativeOffset)
                        .font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Text(selectedFunction.function.signature.isEmpty ? UnbinL10n.t("Signature unavailable", "函数签名未恢复") : selectedFunction.function.signature)
                    .font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                HStack(spacing: 8) {
                    statusTag(selectedFunction.function.decompilationStatus)
                    Text(UnbinL10n.t("\(selectedFunction.function.bodyBytes) bytes", "\(selectedFunction.function.bodyBytes) 字节"))
                    Text(UnbinL10n.t("score \(selectedFunction.score)", "评分 \(selectedFunction.score)"))
                }.font(.system(size: 9, design: .monospaced)).foregroundStyle(.tertiary)
                HStack(spacing: 10) {
                    if isRunningSemanticAnalysis {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text(semanticMessage ?? (semanticIsBatch
                                ? UnbinL10n.t("Analyzing priority functions · \(semanticCompletedCount) saved", "正在分析优先函数 · 已保存 \(semanticCompletedCount) 条推断")
                                : UnbinL10n.t("Analyzing current function", "正在分析当前函数")))
                                .font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(1)
                            Button(UnbinL10n.t("Stop", "停止")) { coordinator.cancelSemanticAnalysisBatch(projectID: project.id) }
                                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true)).controlSize(.regular).frame(minHeight: 40)
                                .accessibilityLabel(UnbinL10n.t("Stop AI batch", "停止当前 AI 语义分析批次"))
                        }
                    } else if hasConfiguredSemanticProvider {
                        Menu {
                            Button(UnbinL10n.t("Analyze Current Function", "分析当前函数")) { requestSemanticAnalysis() }
                                .disabled(selectedFunction.function.pseudocode.isEmpty)
                            if project.orchestrationState?.isBudgetExhausted == true {
                                Button(UnbinL10n.t("Token Budget Exhausted", "研究操作预算已用尽")) {}.disabled(true)
                            } else if semanticBatchPendingCount > 0 {
                                Button(UnbinL10n.t("Analyze Priority Functions (up to \(semanticBatchLimit))", "分析优先函数（最多 \(semanticBatchLimit) 个）")) { requestSemanticBatchAnalysis() }
                            } else {
                                Button(UnbinL10n.t("No Pending Priority Functions", "没有待分析的优先函数")) {}.disabled(true)
                            }
                        } label: {
                            Label(UnbinL10n.t("AI Semantic", "AI 语义分析"), systemImage: "sparkles")
                                .frame(minHeight: 40).contentShape(Rectangle())
                        }
                        .accessibilityLabel(UnbinL10n.t("AI semantic options", "AI 语义分析选项"))
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true)).controlSize(.regular)
                    } else {
                        Button(UnbinL10n.t("Connect AI", "连接 AI 模型")) { openSettings() }
                            .accessibilityLabel(UnbinL10n.t("Connect AI model", "连接 AI 模型"))
                            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true)).controlSize(.regular).frame(minHeight: 40)
                    }
                    if canRunCEGIS {
                        if !cachedConstraintBranchConditions.isEmpty {
                            Button {
                                constraintSolveError = nil
                                constraintSolveMessage = nil
                                showConstraintSolveSheet = true
                            } label: {
                                Label(UnbinL10n.t("Solve Branch", "分支求解"), systemImage: "function")
                                    .frame(minHeight: 40).contentShape(Rectangle())
                            }
                            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true)).controlSize(.regular)
                            .accessibilityHint(UnbinL10n.t("Generates signed Z3 candidates without running the target", "从当前函数的 Ghidra if 条件生成有符号 Z3 候选；不运行目标程序"))
                        }
                        Button {
                            if isRunningCEGIS {
                                cegisCancellationToken?.cancel()
                            } else {
                                cegisMessage = nil
                                constraintSeedEvidenceID = nil
                                constraintSeedValue = nil
                                showCEGISAuthorization = true
                            }
                        } label: {
                            if isRunningCEGIS {
                                Label(UnbinL10n.t("Cancel Run", "取消运行"), systemImage: "stop.fill")
                            } else {
                                Label(UnbinL10n.t("Verify Bounded", "有限域验证"), systemImage: "checkmark.shield")
                            }
                        }
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                        .controlSize(.regular).frame(minHeight: 40)
                        .disabled(!isRunningCEGIS && !canRunCEGIS)
                    }
                    if canRunNativeSlice || isRunningNativeSlice {
                        Button {
                            if isRunningNativeSlice {
                                nativeSliceCancellationToken?.cancel()
                            } else {
                                showNativeSliceAuthorization = true
                            }
                        } label: {
                            Label(isRunningNativeSlice ? UnbinL10n.t("Stop Slice", "停止切片") : UnbinL10n.t("Native Slice", "原生切片"),
                                systemImage: isRunningNativeSlice ? "stop.fill" : "waveform.path")
                        }
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true)).controlSize(.regular).frame(minHeight: 40)
                    }
                    if let semanticMessage {
                        Text(semanticMessage).font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(2)
                    }
                }
                if let cegisMessage {
                    Text(cegisMessage).font(.system(size: 10)).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Rectangle().fill(Palette.line).frame(height: 1).padding(.vertical, 3)
                HStack(spacing: 6) {
                    Label(UnbinL10n.t("Ghidra Pseudocode", "Ghidra 伪代码"), systemImage: "curlybraces")
                        .font(RevoType.caption(10).weight(.medium)).foregroundStyle(Palette.ink)
                        .padding(.horizontal, 8).padding(.vertical, 5)
                        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 5))
                    Text(UnbinL10n.t("Assembly unavailable", "汇编数据不可用")).font(RevoType.caption(10)).foregroundStyle(Palette.tertiary)
                }
                if selectedFunction.function.pseudocode.isEmpty {
                    ContentUnavailableView(UnbinL10n.t("No Pseudocode", "没有伪代码"), systemImage: "text.page",
                        description: Text(UnbinL10n.t("Ghidra did not produce decompiled output for this function.", "Ghidra 未为此函数生成可用的反编译文本。")))
                } else {
                    codeViewer(selectedFunction.function.pseudocode)
                }
                Spacer(minLength: 0)
            }
        } else {
            ContentUnavailableView(UnbinL10n.t("Select a Function", "选择一个函数"), systemImage: "curlybraces",
                description: Text(UnbinL10n.t("Shows Ghidra pseudocode and relative offset. Assembly unavailable.", "此视图显示 Ghidra 伪代码与镜像相对偏移。汇编数据当前不可用。")))
        }
    }

    private var selectedEvidence: Evidence? {
        project.evidence.first { $0.id == selectedEvidenceID }
    }

    @ViewBuilder private func differentialPlanSection(for evidence: Evidence) -> some View {
        Rectangle().fill(Palette.line).frame(height: 1).padding(.vertical, 5)
        HStack {
            Text(UnbinL10n.t("Follow-up Proposals", "后续实验建议")).font(RevoType.section(12))
            Spacer()
            if let plan = differentialPlan, differentialPlanEvidenceID == evidence.id {
                Text("\(plan.proposals.count)").font(RevoType.mono(10)).foregroundStyle(Palette.tertiary)
            }
        }
        if let plan = differentialPlan, differentialPlanEvidenceID == evidence.id {
            if plan.proposals.isEmpty {
                Text(plan.noActionReason ?? UnbinL10n.t("No follow-up proposals from current evidence.", "当前证据没有可提出的后续实验。"))
                    .font(RevoType.body(11)).foregroundStyle(Palette.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(plan.proposals) { proposal in
                VStack(alignment: .leading, spacing: 7) {
                    Text(differentialProposalTitle(proposal.kind)).font(RevoType.caption(11).weight(.semibold))
                    Text(UnbinL10n.t("\(proposal.baseline.id): \(argumentSummary(proposal.baseline.inputSequence)) → \(proposal.variant.id): \(argumentSummary(proposal.variant.inputSequence)) · \(proposal.repeatCount)x", "\(proposal.baseline.id)：\(argumentSummary(proposal.baseline.inputSequence))  →  \(proposal.variant.id)：\(argumentSummary(proposal.variant.inputSequence)) · 每组 \(proposal.repeatCount) 次"))
                        .font(RevoType.mono(9)).foregroundStyle(Palette.secondaryText)
                        .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    Text(proposal.rationale).font(RevoType.body(10)).foregroundStyle(Palette.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(UnbinL10n.t("Tests: \(proposal.expectedUncertaintyReduction)", "将检验：\(proposal.expectedUncertaintyReduction)"))
                        .font(RevoType.body(10)).foregroundStyle(Palette.tertiary)
                        .fixedSize(horizontal: false, vertical: true)
                    if let context = plan.collectionContext, context.supportsFollowUp {
                        Button(UnbinL10n.t("Review & Authorize", "审阅并授权")) {
                            reviewDifferentialProposal(proposal, evidenceID: evidence.id, context: context)
                        }
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true)).controlSize(.regular).frame(minHeight: 40)
                        .accessibilityLabel(UnbinL10n.t("Review and authorize follow-up proposal", "审阅后续实验建议并逐次授权运行"))
                    } else {
                        Text(UnbinL10n.t("No reusable capture setup; inspect or export only.", "缺少可复用的本机采集设置；可查看或导出。"))
                            .font(RevoType.caption(10)).foregroundStyle(Palette.tertiary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 8)
                Rectangle().fill(Palette.line.opacity(0.7)).frame(height: 1)
            }
            if plan.omittedProposalCount > 0 {
                Text(UnbinL10n.t("+\(plan.omittedProposalCount) more proposals omitted.", "另有 \(plan.omittedProposalCount) 条建议未显示。"))
                    .font(RevoType.caption(10)).foregroundStyle(Palette.tertiary)
            }
        } else {
            Button {
                do {
                    let artifact = try coordinator.loadDifferentialExecutionArtifact(
                        projectID: project.id, evidenceID: evidence.id)
                    differentialPlan = artifact.experimentPlan
                    differentialPlanEvidenceID = evidence.id
                    differentialPlanError = nil
                } catch {
                    differentialPlanError = error.localizedDescription
                }
            } label: {
                Label(UnbinL10n.t("Verify Proposals", "验证后续建议"), systemImage: "arrow.triangle.branch")
                    .frame(minHeight: 40).contentShape(Rectangle())
            }
            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true)).controlSize(.regular)
            .accessibilityHint(UnbinL10n.t("Recomputes from saved traces without running the target", "从已保存的运行轨迹重算建议；不会启动目标程序"))
            if let differentialPlanError {
                Text(differentialPlanError).font(RevoType.caption(10)).foregroundStyle(Palette.error)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text(UnbinL10n.t("Recomputed from saved traces; target not executed.", "从已保存轨迹重新验证，不会启动目标程序。"))
                    .font(RevoType.caption(10)).foregroundStyle(Palette.tertiary)
            }
        }
    }

    private func differentialProposalTitle(_ kind: DifferentialProposalKind) -> String {
        switch kind {
        case .repeatForStability: UnbinL10n.t("Repeat for stability check", "重复对照以检查稳定性")
        case .isolateArgument: UnbinL10n.t("Isolate single argument", "单独检查一个输入")
        case .numericMidpoint: UnbinL10n.t("Test numeric midpoint", "测试数值中点")
        }
    }

    private func argumentSummary(_ arguments: [String]) -> String {
        guard let data = try? JSONEncoder.revo.encode(arguments) else { return "[]" }
        return String(decoding: data, as: UTF8.self)
    }

    private func reviewDifferentialProposal(_ proposal: DifferentialExperimentProposal,
                                            evidenceID: String,
                                            context: DifferentialCollectionContext) {
        selectedDifferentialProposal = proposal
        selectedProposalSourceEvidenceID = evidenceID
        selectedProposalCollectionContext = context
        differentialSymbol = context.symbol ?? ""
        differentialBaselineArgumentsJSON = argumentSummary(proposal.baseline.inputSequence)
        differentialVariantArgumentsJSON = argumentSummary(proposal.variant.inputSequence)
        differentialRepeatCount = proposal.repeatCount
        differentialExperimentID = proposal.experimentID
        differentialMessage = nil
        differentialError = nil
        showDifferentialAuthorization = true
    }

    private func evidenceColor(_ kind: EvidenceKind) -> Color {
        switch kind {
        case .observed: Palette.accent
        case .derived: Palette.success
        case .inferred: Palette.warning
        case .verified: Palette.success
        case .unresolved: Palette.error
        }
    }

    private func codeViewer(_ source: String) -> some View {
        let lineCount = max(1, source.split(separator: "\n", omittingEmptySubsequences: false).count)
        let lineNumbers = (1...lineCount).map(String.init).joined(separator: "\n")
        return ScrollView([.vertical, .horizontal]) {
            HStack(alignment: .top, spacing: 14) {
                Text(lineNumbers).font(RevoType.mono(11)).foregroundStyle(Palette.tertiary)
                    .multilineTextAlignment(.trailing).accessibilityHidden(true)
                Text(source).font(RevoType.mono(12)).foregroundStyle(Palette.ink)
                    .textSelection(.enabled).lineSpacing(2).accessibilityLabel(UnbinL10n.t("Ghidra pseudocode", "Ghidra 反编译伪代码"))
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.bottom, 20)
        }
    }

    private var functionInspector: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(UnbinL10n.t("Function Evidence", "函数证据")).font(.system(size: 12, weight: .medium))
                Spacer()
                Button { showInspector = false } label: { Image(systemName: "xmark") }
                    .buttonStyle(.plain).font(.system(size: 10)).foregroundStyle(.secondary)
                    .frame(width: 40, height: 40).contentShape(Rectangle())
            }
            if let selectedFunction {
                Text(UnbinL10n.t("Priority Reason", "优先级依据")).font(.system(size: 10, weight: .medium)).foregroundStyle(.secondary)
                ForEach(Array(selectedFunction.reasons.enumerated()), id: \.offset) { _, reason in
                    Text("·  \(reason)").font(.system(size: 10)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                DisclosureGroup(isExpanded: $showCallGraphDetails) {
                    VStack(alignment: .leading, spacing: 9) {
                        callGraphRows(title: UnbinL10n.t("Callers", "调用者"), edges: incomingCallEdges, incoming: true)
                        callGraphRows(title: UnbinL10n.t("Callees", "调用目标"), edges: outgoingCallEdges, incoming: false)
                        Text(UnbinL10n.t("Static Ghidra CALL edges; not guaranteed at runtime.", "来自 Ghidra 静态 CALL 引用；不表示运行时一定执行。"))
                            .font(.system(size: 9)).foregroundStyle(.tertiary)
                            .fixedSize(horizontal: false, vertical: true)
                    }.padding(.top, 7)
                } label: {
                    HStack {
                        Text(UnbinL10n.t("Calls", "调用关系"))
                        Spacer()
                        Text(UnbinL10n.t("\(incomingCallEdges.count) in · \(outgoingCallEdges.count) out", "\(incomingCallEdges.count) 入 · \(outgoingCallEdges.count) 出"))
                            .font(.system(size: 9, design: .monospaced)).foregroundStyle(.tertiary)
                    }.font(.system(size: 10, weight: .medium))
                        .frame(maxWidth: .infinity, minHeight: 40, alignment: .leading)
                        .contentShape(Rectangle())
                }
                Rectangle().fill(Color(nsColor: .separatorColor).opacity(0.6)).frame(height: 1).padding(.vertical, 3)
                Text(UnbinL10n.t("Linked Evidence", "关联证据")).font(.system(size: 10, weight: .medium)).foregroundStyle(.secondary)
                if linkedEvidence.isEmpty {
                    Text(UnbinL10n.t("No additional evidence bound to this offset.", "尚无绑定到此偏移的其他证据。"))
                        .font(.system(size: 10)).foregroundStyle(.tertiary).fixedSize(horizontal: false, vertical: true)
                } else {
                    ScrollView {
                        ForEach(linkedEvidence) { evidence in
                            VStack(alignment: .leading, spacing: 5) {
                                HStack(spacing: 5) {
                                    Text(EvidenceKindUI.shortLabel(evidence.kind).uppercased()).font(.system(size: 8, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(evidence.kind == .unresolved ? .orange : Color(red: 0.12, green: 0.40, blue: 0.39))
                                    Text(UnbinL10n.displayEvidenceTitle(evidence.title)).font(.system(size: 10, weight: .medium))
                                }
                                Text(UnbinL10n.displayEvidenceDetail(evidence.detail)).font(.system(size: 9)).foregroundStyle(.secondary).textSelection(.enabled)
                                Text(UnbinL10n.displayEvidenceSource(evidence.source)).font(.system(size: 8, design: .monospaced)).foregroundStyle(.tertiary)
                            }.padding(.vertical, 7)
                            Rectangle().fill(Color(nsColor: .separatorColor).opacity(0.45)).frame(height: 1)
                        }
                    }
                }
            }
            Spacer(minLength: 0)
        }
    }

    @ViewBuilder private func callGraphRows(title: String, edges: [CallGraphEdge], incoming: Bool) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.system(size: 9, weight: .medium)).foregroundStyle(.secondary)
            if edges.isEmpty {
                Text(UnbinL10n.t("No resolved \(title) edges.", "没有已解析的\(title)引用。"))
                    .font(.system(size: 9)).foregroundStyle(.tertiary)
            } else {
                ForEach(edges.prefix(12)) { edge in
                    let functionID = incoming ? edge.callerFunctionID : edge.targetFunctionID
                    if let functionID, let function = browserData?.function(at: functionID) {
                        Button {
                            mode = .functions
                            search = ""
                            selectedClass = nil
                            selectedOffset = functionID
                        } label: {
                            HStack(spacing: 6) {
                                Text(function.name.isEmpty ? "<unnamed>" : function.name)
                                    .lineLimit(1)
                                Spacer(minLength: 4)
                                Text(function.imageRelativeOffset)
                                    .font(.system(size: 8, design: .monospaced)).foregroundStyle(.tertiary)
                            }
                            .font(.system(size: 9)).frame(maxWidth: .infinity, minHeight: 40, alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help(UnbinL10n.t("Open \(function.name)", "打开 \(function.name)"))
                    } else {
                        HStack(spacing: 6) {
                            Text(UnbinL10n.t("Unresolved target", "未解析目标")).foregroundStyle(.secondary)
                            Spacer(minLength: 4)
                            Text(edge.targetEntryAddress).font(.system(size: 8, design: .monospaced))
                                .foregroundStyle(.tertiary).textSelection(.enabled)
                        }.font(.system(size: 9))
                    }
                }
                if edges.count > 12 {
                    Text(UnbinL10n.t("+\(edges.count - 12) more; full graph in exported ZIP.", "另有 \(edges.count - 12) 项；完整关系在导出 ZIP。"))
                        .font(.system(size: 8)).foregroundStyle(.tertiary)
                }
            }
        }
    }

    private func moduleRow(_ name: String) -> some View {
        let selected = selectedModule == name
        return Button {
            selectedModule = name
            showInspector = false
        } label: {
            HStack(spacing: 8) {
                Image(systemName: "shippingbox").font(.system(size: 9)).foregroundStyle(Palette.secondaryText)
                Text(name).font(.system(size: 10, weight: selected ? .medium : .regular)).lineLimit(1)
            }
            .frame(maxWidth: .infinity, minHeight: 40, alignment: .leading).padding(.horizontal, 9)
            .contentShape(Rectangle())
            .background(selected ? Palette.accent.opacity(0.10) : .clear, in: RoundedRectangle(cornerRadius: 5))
        }.buttonStyle(.plain).help(name)
    }

    private func evidenceRow(_ evidence: Evidence) -> some View {
        let selected = selectedEvidenceID == evidence.id
        return Button {
            selectedEvidenceID = evidence.id
            showInspector = false
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Circle().fill(evidenceColor(evidence.kind)).frame(width: 5, height: 5)
                    Text(UnbinL10n.displayEvidenceTitle(evidence.title)).font(.system(size: 10, weight: selected ? .medium : .regular)).lineLimit(1)
                }
                Text(UnbinL10n.formatTimeShort(evidence.timestamp))
                    .font(.system(size: 8, design: .monospaced)).foregroundStyle(Palette.tertiary)
            }
            .frame(maxWidth: .infinity, minHeight: 40, alignment: .leading).padding(.horizontal, 9)
            .contentShape(Rectangle())
            .background(selected ? Palette.accent.opacity(0.10) : .clear, in: RoundedRectangle(cornerRadius: 5))
        }.buttonStyle(.plain)
    }

    private var evidenceInspector: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(UnbinL10n.t("Evidence Detail", "证据详情")).font(RevoType.section(12))
                Spacer()
                Button { showInspector = false } label: { Image(systemName: "xmark") }
                    .buttonStyle(.plain).frame(width: 40, height: 40).contentShape(Rectangle())
                    .accessibilityLabel(UnbinL10n.t("Close evidence detail", "关闭证据详情"))
            }
            if let selectedEvidence {
                Text(selectedEvidence.id).font(RevoType.mono(9)).foregroundStyle(Palette.tertiary).textSelection(.enabled)
                ScrollView {
                    VStack(alignment: .leading, spacing: 11) {
                        Text(UnbinL10n.displayEvidenceDetail(selectedEvidence.detail)).font(RevoType.body(11)).textSelection(.enabled)
                        DisclosureGroup {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(UnbinL10n.displayEvidenceSource(selectedEvidence.source)).font(RevoType.mono(9)).textSelection(.enabled)
                                if let offset = selectedEvidence.provenance?.imageRelativeOffset {
                                    Text(UnbinL10n.t("Offset  \(offset)", "偏移  \(offset)")).font(RevoType.mono(9)).textSelection(.enabled)
                                }
                                if let experiment = selectedEvidence.provenance?.experimentID {
                                    Text(UnbinL10n.t("Experiment  \(experiment)", "实验  \(experiment)")).font(RevoType.mono(9)).textSelection(.enabled)
                                }
                            }.padding(.top, 7)
                        } label: {
                            HStack {
                                Text(UnbinL10n.t("Source & Raw Fields", "来源与原始字段"))
                                Spacer(minLength: 0)
                            }
                            .frame(maxWidth: .infinity, minHeight: 40, alignment: .leading)
                            .contentShape(Rectangle())
                        }.font(RevoType.caption(10))
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
                Button(UnbinL10n.t("Copy Evidence ID", "复制证据 ID")) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(selectedEvidence.id, forType: .string)
                }.buttonStyle(UnbinPillButtonStyle(.secondary, compact: true)).controlSize(.regular).frame(minHeight: 40)
                if canUseSelectedConstraintEvidence {
                    Button(UnbinL10n.t("Seed CEGIS", "以此候选启动 CEGIS")) { prepareCEGISSeed(from: selectedEvidence) }
                        .buttonStyle(UnbinPillButtonStyle(.primary, compact: true)).controlSize(.regular).frame(minHeight: 40)
                        .help(UnbinL10n.t("Previews Z3 candidate; target runs only after authorization", "重算并预览 Z3 候选；目标仅在授权后运行"))
                }
            }
            Spacer(minLength: 0)
        }
    }

    private func functionRow(_ item: FunctionPriority) -> some View {
        let selected = selectedOffset == item.id
        return Button {
            selectedOffset = item.id
            showInspector = false
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 5) {
                    Text(item.function.name.isEmpty ? "<unnamed>" : item.function.name)
                        .font(.system(size: 10, weight: selected ? .medium : .regular)).lineLimit(1)
                    Spacer(minLength: 0)
                    Text("\(item.score)").font(.system(size: 9, design: .monospaced)).foregroundStyle(.tertiary)
                }
                HStack {
                    Text(item.function.imageRelativeOffset)
                    Spacer()
                    Text(item.function.decompilationStatus == "decompiled" ? "C" : "—")
                }.font(.system(size: 8, design: .monospaced)).foregroundStyle(.tertiary)
            }
            .frame(maxWidth: .infinity, minHeight: 40, alignment: .leading).padding(.horizontal, 9)
            .contentShape(Rectangle())
            .background(selected ? Color.accentColor.opacity(0.10) : .clear, in: RoundedRectangle(cornerRadius: 5))
        }.buttonStyle(.plain)
    }

    private func classRow(_ name: String) -> some View {
        let selected = selectedClass == name
        return Button {
            selectedClass = name
            selectedMethodOffset = nil
            showInspector = false
        } label: {
            HStack(spacing: 8) {
                Image(systemName: "shippingbox").font(.system(size: 9)).foregroundStyle(.tertiary)
                Text(name).font(.system(size: 10, weight: selected ? .medium : .regular)).lineLimit(1)
                Spacer(minLength: 0)
                Text("\((project.facts?.objectiveCMethods ?? []).filter { $0.className == name }.count)")
                    .font(.system(size: 8, design: .monospaced)).foregroundStyle(.tertiary)
            }.padding(.horizontal, 9).frame(minHeight: 40).contentShape(Rectangle())
                .background(selected ? Color.accentColor.opacity(0.10) : .clear, in: RoundedRectangle(cornerRadius: 5))
        }.buttonStyle(.plain)
    }

    private func methodRow(_ method: ObjectiveCMethod) -> some View {
        let offset = method.imageRelativeOffset ?? method.preferredAddress
        let recovered = browserData?.analysis.functions.first { $0.imageRelativeOffset == offset }
        return Button {
            selectedMethodOffset = offset
            if recovered != nil {
                mode = .functions
                selectedOffset = offset
                showInspector = true
            }
        } label: {
            HStack(spacing: 8) {
                Text(method.selector).font(.system(size: 10, design: .monospaced)).lineLimit(1)
                Spacer(minLength: 8)
                Text(offset).font(.system(size: 9, design: .monospaced)).foregroundStyle(.tertiary)
                if recovered != nil { Image(systemName: "arrow.up.right").font(.system(size: 8)).foregroundStyle(.secondary) }
            }.padding(.horizontal, 9).frame(minHeight: 40).contentShape(Rectangle())
                .background(selectedMethodOffset == offset ? Color.accentColor.opacity(0.08) : .clear, in: RoundedRectangle(cornerRadius: 5))
        }.buttonStyle(.plain).help(recovered == nil ? UnbinL10n.t("No matching Ghidra function", "尚未匹配到 Ghidra 函数") : UnbinL10n.t("Open Ghidra function", "打开对应的 Ghidra 函数"))
    }

    private func statusTag(_ status: String) -> some View {
        Text(status.uppercased()).padding(.horizontal, 6).padding(.vertical, 3)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 4))
    }

    private func emptySearchResult(_ message: String) -> some View {
        Text(message).font(.system(size: 10)).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true).padding(.horizontal, 8).padding(.vertical, 12)
    }

    @MainActor
    private func loadAnalysis() async {
        browserData = nil
        visibleFunctions = []
        loadError = nil
        let source = URL(fileURLWithPath: project.sourcePath)
        let projectDirectory = source.deletingLastPathComponent()
        let url = projectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
        do {
            let loaded = try await Task.detached(priority: .utility) {
                try await GhidraBrowserDataCache.shared.load(projectDirectory: projectDirectory)
            }.value
            browserData = loaded
            if search.isEmpty {
                visibleFunctions = loaded.prioritizedFunctions
            } else {
                updateFunctionSearch(search)
            }
            let currentSelectionIsInspectable = selectedOffset.map { offset in
                loaded.prioritizedFunctions.contains {
                    $0.id == offset && $0.function.decompilationStatus == "decompiled"
                        && !$0.function.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                }
            } ?? false
            if !currentSelectionIsInspectable {
                selectedOffset = loaded.prioritizedFunctions.first(where: {
                    $0.function.decompilationStatus == "decompiled"
                        && !$0.function.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                })?.id ?? loaded.prioritizedFunctions.first?.id
            }
            refreshConstraintBranchPreview()
        } catch {
            loadError = FileManager.default.fileExists(atPath: url.path)
                ? error.localizedDescription
                : UnbinL10n.t("Missing Analysis/Ghidra/functions.json. Run Standard or Deep analysis first.", "缺少 Analysis/Ghidra/functions.json；请先完成 Standard 或 Deep 分析。")
        }
    }

    @MainActor
    private func updateFunctionSearch(_ query: String) {
        guard let browserData else {
            visibleFunctions = []
            return
        }
        if query.isEmpty {
            visibleFunctions = browserData.prioritizedFunctions
            return
        }
        let data = browserData
        Task {
            let matches = await Task.detached(priority: .userInitiated) {
                data.functions(matching: query)
            }.value
            guard search == query else { return }
            visibleFunctions = matches
        }
    }

    private func requestSemanticAnalysis() {
        guard let provider = SemanticProviderPreferences.configuration() else {
            semanticError = UnbinL10n.t("Configure endpoint and model in Settings first.", "请先在设置中填写模型接口地址和模型名称。")
            return
        }
        guard selectedFunction != nil else { return }
        semanticBatchLimit = 1
        semanticFunctionOffsets = selectedFunction.map { Set([$0.function.imageRelativeOffset]) }
        semanticIsBatch = false
        if SemanticAnalysisSkill.isLoopbackEndpoint(provider.endpoint) {
            Task { await runSemanticAnalysis(provider: provider, remoteDataAuthorized: false,
                maximumActions: 1, functionOffsets: semanticFunctionOffsets) }
        } else {
            pendingRemoteProvider = provider
            showRemoteAuthorization = true
        }
    }

    private func requestSemanticBatchAnalysis() {
        guard let provider = SemanticProviderPreferences.configuration(), semanticBatchPendingCount > 0 else { return }
        semanticBatchLimit = semanticBatchPendingCount
        semanticFunctionOffsets = nil
        semanticIsBatch = true
        semanticCompletedCount = 0
        if SemanticAnalysisSkill.isLoopbackEndpoint(provider.endpoint) {
            Task { await runSemanticAnalysis(provider: provider, remoteDataAuthorized: false,
                maximumActions: semanticBatchLimit, functionOffsets: nil) }
        } else {
            pendingRemoteProvider = provider
            showRemoteAuthorization = true
        }
    }

    private func refreshConstraintBranchPreview() {
        guard let selectedFunction,
              let conditions = try? GhidraConstraintExtractor.branchConditions(
                in: selectedFunction.function.pseudocode) else {
            cachedConstraintBranchConditions = []
            cachedConstraintVariables = []
            constraintBranchNumber = "1"
            return
        }
        cachedConstraintBranchConditions = conditions
        if let number = Int(constraintBranchNumber), number < 1 || number > conditions.count {
            constraintBranchNumber = "1"
        }
        refreshConstraintVariables()
    }

    private func refreshConstraintVariables() {
        guard let selectedFunction, let branchIndex = selectedConstraintBranchIndex,
              let extracted = try? GhidraConstraintExtractor.extract(from: selectedFunction.function,
                branchIndex: branchIndex, direction: constraintSolveDirection) else {
            cachedConstraintVariables = []
            return
        }
        cachedConstraintVariables = GhidraConstraintExtractor.variableNames(in: extracted)
    }

    private func solveSelectedConstraint() {
        guard canSolveSelectedConstraint, let selectedFunction,
              let branchIndex = selectedConstraintBranchIndex,
              let domain = signedConstraintDomain else { return }
        let projectID = project.id
        let functionOffset = selectedFunction.function.imageRelativeOffset
        let direction = constraintSolveDirection
        let bitWidth = constraintBitWidth
        let domains = Dictionary(uniqueKeysWithValues: selectedConstraintVariables.map { ($0, domain) })
        showConstraintSolveSheet = false
        isSolvingConstraint = true
        constraintSolveMessage = UnbinL10n.t("Solving branch constraints…", "正在求解 Ghidra 分支约束…")
        constraintSeedEvidenceID = nil
        constraintSeedValue = nil
        Task { @MainActor in
            defer { isSolvingConstraint = false }
            do {
                let evidence = try coordinator.dispatchSignedConstraintSolving(projectID: projectID,
                    functionOffset: functionOffset, branchIndex: branchIndex,
                    direction: direction, domains: domains, bitWidth: bitWidth)
                constraintSolveMessage = UnbinL10n.t("Constraint candidate saved · \(evidence.id)", "约束候选已保存 · \(evidence.id)")
                selectedEvidenceID = evidence.id
                mode = .evidence
                showInspector = true
            } catch {
                constraintSolveMessage = nil
                constraintSolveError = error.localizedDescription
            }
        }
    }

    private func prepareCEGISSeed(from evidence: Evidence) {
        guard canUseSelectedConstraintEvidence,
              let offset = evidence.provenance?.imageRelativeOffset else { return }
        do {
            let seed = try coordinator.previewCEGISConstraintSeed(projectID: project.id,
                functionOffset: offset, evidenceID: evidence.id)
            selectedOffset = offset
            constraintSeedEvidenceID = evidence.id
            constraintSeedValue = seed
            cegisMessage = nil
            cegisError = nil
            showInspector = false
            mode = .functions
            showCEGISAuthorization = true
        } catch {
            cegisError = error.localizedDescription
        }
    }

    private func authorizeAndRunCEGIS() {
        guard let selectedFunction, let domain = requestedCEGISDomain, canAuthorizeCEGIS else { return }
        showCEGISAuthorization = false
        let cancellationToken = ProcessCancellationToken()
        cegisCancellationToken = cancellationToken
        let seedEvidenceID = constraintSeedEvidenceID
        Task {
            await runCEGIS(functionOffset: selectedFunction.function.imageRelativeOffset,
                domain: domain, cancellationToken: cancellationToken,
                constraintEvidenceID: seedEvidenceID)
        }
    }

    @MainActor
    private func runCEGIS(functionOffset: String, domain: ClosedRange<Int64>,
                          cancellationToken: ProcessCancellationToken,
                          constraintEvidenceID: String?) async {
        isRunningCEGIS = true
        cegisMessage = nil
        defer { isRunningCEGIS = false; cegisCancellationToken = nil }
        do {
            let evidence = try await coordinator.dispatchCEGISValidation(projectID: project.id,
                functionOffset: functionOffset, domain: domain, maximumNodes: 5,
                runtimeExecutionAuthorized: true, cancellationToken: cancellationToken,
                constraintEvidenceID: constraintEvidenceID)
            cegisMessage = UnbinL10n.t("Bounded check saved · \(evidence.id)", "已保存有限域验证 · \(evidence.id)")
            selectedEvidenceID = evidence.id
            mode = .evidence
            showInspector = true
        } catch {
            if error as? CEGISError == .cancelled {
                cegisMessage = UnbinL10n.t("CEGIS cancelled; no candidate saved.", "CEGIS 已取消；未保存候选结果。")
            } else {
                cegisError = error.localizedDescription
            }
        }
    }

    @MainActor
    private func runSemanticAnalysis(provider: SemanticProviderConfiguration, remoteDataAuthorized: Bool,
                                     maximumActions: Int, functionOffsets: Set<String>?) async {
        guard semanticIsBatch || selectedFunction != nil else { return }
        isRunningSemanticAnalysis = true
        semanticMessage = nil
        semanticCompletedCount = 0
        defer {
            isRunningSemanticAnalysis = false
            pendingRemoteProvider = nil
        }
        do {
            let results = try await coordinator.dispatchSemanticAnalysis(projectID: project.id,
                provider: provider, remoteDataAuthorized: remoteDataAuthorized, maximumActions: maximumActions,
                functionOffsets: functionOffsets,
                maximumSemanticTokens: try SemanticProviderPreferences.maximumProjectTokenBudget(),
                applySemanticTokenBudget: true,
                onProgress: { evidence, count in
                    semanticCompletedCount = count
                    semanticMessage = semanticIsBatch ? UnbinL10n.t("Saved \(count) inferences · continuing", "已保存 \(count) 条推断 · 正在继续") : UnbinL10n.t("Saved inference · \(UnbinL10n.displayEvidenceTitle(evidence.title))", "已保存推断 · \(UnbinL10n.displayEvidenceTitle(evidence.title))")
                })
            let stopReason = coordinator.selected?.orchestrationState?.stopReason
            if stopReason == .modelTokenBudgetExhausted { semanticMessage = UnbinL10n.t("Project token budget exhausted.", "项目 Token 预算已用尽；未发送新请求。") }
            else if stopReason == .modelUsageUnavailable { semanticMessage = UnbinL10n.t("Usage unmeasurable; request skipped.", "用量无法安全计量；请求未发送。") }
            else if semanticIsBatch { semanticMessage = results.isEmpty ? UnbinL10n.t("No pending priority functions.", "没有新的待分析函数。") : UnbinL10n.t("Saved \(results.count) inferences.", "已保存 \(results.count) 条推断。") }
            else if let result = results.first { semanticMessage = UnbinL10n.t("Saved inference · \(UnbinL10n.displayEvidenceTitle(result.title))", "已保存推断 · \(UnbinL10n.displayEvidenceTitle(result.title))") }
            else if stopReason == .waitingForRemoteDataAuthorization { semanticError = UnbinL10n.t("Remote analysis requires explicit authorization.", "远程分析仍需要本次明确授权。") }
            else { semanticMessage = UnbinL10n.t("No new results generated.", "没有生成新结果；请检查调度状态。") }
        } catch is CancellationError {
            semanticMessage = UnbinL10n.t("Stopped; saved inferences kept.", "已停止；已保存的推断保留，其余函数仍在队列中。")
        } catch {
            semanticError = error.localizedDescription
        }
        semanticIsBatch = false
        semanticFunctionOffsets = nil
    }
}
