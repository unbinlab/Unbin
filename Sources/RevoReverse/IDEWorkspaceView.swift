import AppKit
import SwiftUI

struct IDEWorkspaceView: View {
    let project: StudyProject
    let findRequest: Bool
    var exportedZIPURL: URL? = nil
    var onDismissExportNotice: () -> Void = {}
    let onGoHome: () -> Void
    let onExport: () -> Void
    var onImportNew: () -> Void = {}
    var onReanalyzeSample: (URL, StudyDepth) -> Void = { _, _ in }

    var openProjectRecords = false

    @Environment(ResearchCoordinator.self) var model
    @Environment(\.openSettings) var openSettings
    @Environment(\.accessibilityReduceMotion) var reduceMotion
    @AppStorage("appearance") var appearance = "dark"
    @AppStorage("ide.showNavigator") var showNavigator = true
    @AppStorage("ide.showInspector") var showInspector = true
    @AppStorage("ide.showConsole") var showConsole = false
    @AppStorage("ide.consoleHeight") var consoleHeight: Double = 168
    @AppStorage("ide.wrapLines") var wrapLines = false
    @AppStorage("ide.favoriteFunctions") var favoriteFunctionsRaw = ""
    @AppStorage(SemanticProviderPreferences.endpointKey) var semanticEndpoint = ""
    @AppStorage(SemanticProviderPreferences.modelKey) var semanticModel = ""
    @AppStorage(SemanticProviderPreferences.transportKey) var semanticTransport = ""
    @AppStorage(ReconstructionPipelineMode.storageKey) var reconstructionModeRaw = ReconstructionPipelineMode.machineWithAI.rawValue

    var reconstructionMode: ReconstructionPipelineMode {
        ReconstructionPipelineMode(rawValue: reconstructionModeRaw) ?? .machineWithAI
    }

    @State var tree: WorkspaceFileTree?
    @State var treeError: String?
    @State var selectedPath: String?
    @State var expandedPaths: Set<String> = []
    @State var fileFilter = ""
    @State var pinnedPaths: [String] = []
    @AppStorage(AppLanguage.storageKey) var appLanguageRaw = AppLanguage.en.rawValue
    @State var restoredWorkspaceState = false

    @State var document: EditorDocument?
    @State var documentIsLoading = false
    @State var browserData: GhidraBrowserData?
    @State var selectedFunctionID: String?
    @State var functionHistory: [String] = []
    @State var functionHistoryIndex: Int = -1
    @State var isNavigatingHistory = false

    @State var functionFilter = ""
    @State var functionSort: WorkbenchFunctionSort = .priority
    @State var functionScope: WorkbenchFunctionScope = .all
    @State var stringFilter = ""
    @State var stringScope = "all"
    @State var stringSort = "address"
    @State var showCompletedStagesDetail = false
    @State var navigatorMode = "functions"
    @State var rightPaneMode: WorkbenchRightPaneMode = .inspector
    @State var inspectorTab: WorkbenchInspectorTab = .status
    @State var aiChatController: WorkbenchAIChatController? = nil
    @State var highlightedEvidenceID: String?
    @State var scrollToEvidenceRequest = 0

    @State var annotationsByAddress: [String: WorkbenchAnnotation] = [:]
    @State var proposalsByAddress: [String: [WorkbenchReviewProposal]] = [:]
    @State var draftCustomName = ""
    @State var draftNote = ""
    @State var annotationStatusMessage: String?

    @State var showFunctionPicker = false
    @State var quickFunctionFilter = ""
    @State var quickFunctionIndex = 0
    @FocusState var quickFunctionFocused: Bool

    @State var showCodeSearch = false
    @State var codeSearchTerm = ""
    @State var codeSearchRequest = 0
    @State var codeSearchForward = true
    @FocusState var codeSearchFocused: Bool

    @State var terminalOutput = ""
    @State var terminalClock: Date = .now
    @State var consoleExportError: String?
    @State var executionCenterTab: String = "console"
    @State var consoleSearchText: String = ""
    @State var consoleErrorsOnly: Bool = false
    @State var consoleAutoScroll: Bool = true
    @State var consoleClearedPrefixLength: Int = 0
    @State var centerAnalysisTab: String = "code"
    @State var centerStringFilter: String = ""
    @State var callGraphZoom: CGFloat = 1.0
    @State var callGraphPan: CGSize = .zero
    @State var workspaceEnvLoaded: Bool = false
    @State var workspaceGhidraIssue: String? = nil
    @State var workspaceZ3Issue: String? = nil
    @State var showResearchTools = false
    @State var analysisArtifacts: AnalysisArtifacts?
    @State var presentedMermaid: MermaidDiagramItem?
    @State var isSolvingBranch = false
    @State var solvingCandidateError: String?
    @State var presentedCEGISRequest: CEGISAuthorizationRequest?
    @State var showActiveAutomataSheet = false
    @State var showDifferentialSheet = false
    @State var differentialTargetSymbol: String?
    @State var differentialInitialBaselineJSON: String?
    @State var differentialInitialVariantJSON: String?
    @State var showDynamicSliceSheet = false
    @State var dynamicSliceTargetFunction: GhidraFunction?
    @State var showNotePopover = false
    @State var showHashPopover = false
    @State var showPriorityPopover = false
    @State var showDossierSheet = false
    @State var showProjectPipelineSheet = false
    @State var presentedRawFunctionSource: RawFunctionSourceItem?
    @State var pendingCallSiteHighlight: String?
    @State var pendingFileSearchTerm: String?
    @State var recoveredProjectReport: ReconstructionBuildReport?
    @State var recoveredProjectZIPURL: URL?
    @State var recoveredProjectError: String?
    @State var recoveredProjectWarning: String?
    @State var recoveredProjectAudit: ResearchCoordinator.RecoveredProjectEvidenceAudit?
    @State var isReconstructingProject = false
    @State var showRecoveredBehaviorAuthSheet = false
    @State var showAIRemoteConsentSheet = false
    @State var pendingAIChatConsentAction: PendingAIChatConsentAction? = nil
    @State var lastAIStageOutcome: PipelineAIStageOutcome? = nil
    private struct StatusHUDObserverModifier: ViewModifier {
        let projectState: TaskState
        let exportedZIPURL: URL?
        let buildSucceeded: Bool?
        let statusHUD: XcodeStatusHUDItem?
        let onTrigger: (String, String, Color) -> Void

        func body(content: Content) -> some View {
            content
                .overlay {
                    if let statusHUD {
                        XcodeStatusHUDOverlay(item: statusHUD)
                            .transition(.scale(scale: 0.92).combined(with: .opacity))
                    }
                }
                .onChange(of: projectState) { oldState, newState in
                    guard oldState != newState else { return }
                    switch newState {
                    case .completed:
                        onTrigger("checkmark", UnbinL10n.t("Done", "分析完成"), Palette.success)
                    case .failed:
                        onTrigger("hammer.fill", UnbinL10n.t("Failed", "分析失败"), Palette.error)
                    case .cancelled:
                        onTrigger("stop.circle", UnbinL10n.t("Cancelled", "已取消"), Palette.secondaryText)
                    default:
                        break
                    }
                }
                .onChange(of: exportedZIPURL) { _, newURL in
                    if newURL != nil {
                        onTrigger("square.and.arrow.up", UnbinL10n.t("Exported", "已导出"), Palette.accent)
                    }
                }
                .onChange(of: buildSucceeded) { _, succeeded in
                    guard let succeeded else { return }
                    onTrigger("hammer.fill", succeeded ? UnbinL10n.t("Build OK", "构建成功") : UnbinL10n.t("Build Failed", "构建失败"), succeeded ? Palette.success : Palette.error)
                }
        }
    }

    private struct AIChatLifecycleModifier: ViewModifier {
        let analysisSHA: String?
        let factsSHA: String?
        let semanticEndpoint: String
        let semanticModel: String
        let semanticTransport: String
        let appLanguageRaw: String
        let onDisappearAction: () -> Void
        let onAnalysisSHA: (String?) -> Void
        let onFactsSHA: () -> Void
        let onProviderPrefs: () -> Void

        func body(content: Content) -> some View {
            content
                .onDisappear(perform: onDisappearAction)
                .onChange(of: analysisSHA) { _, sha in onAnalysisSHA(sha) }
                .onChange(of: factsSHA) { _, _ in onFactsSHA() }
                .onChange(of: semanticEndpoint) { _, _ in onProviderPrefs() }
                .onChange(of: semanticModel) { _, _ in onProviderPrefs() }
                .onChange(of: semanticTransport) { _, _ in onProviderPrefs() }
                .onChange(of: appLanguageRaw) { _, _ in onProviderPrefs() }
        }
    }
    @State var statusHUD: XcodeStatusHUDItem? = nil
    @State var hudDismissTask: Task<Void, Never>? = nil

    func showStatusHUD(symbol: String, title: String, tint: Color = Palette.ink) {
        hudDismissTask?.cancel()
        withAnimation(reduceMotion ? nil : .spring(response: 0.28, dampingFraction: 0.85)) {
            statusHUD = XcodeStatusHUDItem(symbol: symbol, title: title, tint: tint)
        }
        hudDismissTask = Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(1750))
            guard !Task.isCancelled else { return }
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.22)) {
                statusHUD = nil
            }
        }
    }

    var hasConfiguredAI: Bool {
        let ep = semanticEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        let md = semanticModel.trimmingCharacters(in: .whitespacesAndNewlines)
        return !ep.isEmpty && !md.isEmpty && URL(string: ep) != nil
    }

    var workspaceKey: String { "ide.workspace.\(project.id)" }
    var currentNode: WorkspaceFileNode? { tree?.node(at: selectedPath) }
    var targetBinaryNode: WorkspaceFileNode? { tree?.targetBinary(matching: project.facts?.name) }
    var isTargetBinarySelected: Bool {
        guard let currentNode, let targetBinaryNode else { return false }
        return currentNode.relativePath == targetBinaryNode.relativePath
    }
    var selectedFunction: FunctionPriority? {
        guard let selectedFunctionID else { return nil }
        return browserData?.prioritizedFunctions.first { $0.id == selectedFunctionID }
    }
    var codeText: String {
        if isTargetBinarySelected, let selectedFunction {
            return selectedFunction.function.pseudocode
        }
        return document?.text ?? ""
    }
    var contentKind: EditorDocumentKind {
        if isTargetBinarySelected, selectedFunction != nil { return .decompilation }
        return document?.kind ?? .pending
    }
    var isMediaDocument: Bool {
        contentKind == .image || contentKind == .svg || contentKind == .video
    }
    var editorLanguage: String {
        if isTargetBinarySelected, selectedFunction != nil {
            return "c"
        }
        return document?.language ?? "text"
    }

    func functionEvidenceRows(for fn: GhidraFunction) -> [WorkbenchFunctionEvidenceRow] {
        WorkbenchFunctionEvidenceBuilder.build(
            for: fn,
            project: project,
            browserData: browserData,
            artifacts: analysisArtifacts,
            proposals: proposalsByAddress[fn.entryAddress] ?? [],
            annotations: annotationsByAddress
        )
    }

    func functionHasSpecificEvidence(_ fn: GhidraFunction) -> Bool {
        if annotationsByAddress[fn.entryAddress] != nil { return true }
        if (analysisArtifacts?.count(for: fn) ?? 0) > 0 { return true }
        if !(proposalsByAddress[fn.entryAddress] ?? []).isEmpty { return true }
        if fn.decompilationStatus != "decompiled" || fn.pseudocode.isEmpty
            || GhidraQualityAssessment.hasFatalDecompilerWarning(fn.pseudocode) {
            return true
        }
        if project.evidence.contains(where: { ev in
            guard !WorkbenchFunctionEvidenceBuilder.isProjectWideRecord(ev),
                  let off = ev.provenance?.imageRelativeOffset else { return false }
            return off.caseInsensitiveCompare(fn.imageRelativeOffset) == .orderedSame
                || off.caseInsensitiveCompare(fn.entryAddress) == .orderedSame
        }) {
            return true
        }
        if let strings = browserData?.analysis.strings,
           strings.contains(where: { s in s.referencingFunctions.contains { $0.caseInsensitiveCompare(fn.entryAddress) == .orderedSame } }) {
            return true
        }
        return false
    }

    func displayName(for fn: GhidraFunction) -> String {
        if let custom = annotationsByAddress[fn.entryAddress]?.customName, !custom.isEmpty {
            return custom
        }
        return fn.name
    }

    var functionChoices: [FunctionPriority] {
        var list = browserData?.prioritizedFunctions ?? []
        switch functionScope {
        case .all:
            break
        case .nonThunk:
            list = list.filter { !$0.function.thunk }
        case .withFindings:
            list = list.filter { functionHasSpecificEvidence($0.function) }
        }
        let term = functionFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        if !term.isEmpty {
            list = list.filter { item in
                let custom = annotationsByAddress[item.function.entryAddress]?.customName ?? ""
                return item.function.name.localizedCaseInsensitiveContains(term)
                    || custom.localizedCaseInsensitiveContains(term)
                    || item.function.signature.localizedCaseInsensitiveContains(term)
                    || item.function.imageRelativeOffset.localizedCaseInsensitiveContains(term)
                    || item.function.entryAddress.localizedCaseInsensitiveContains(term)
            }
        }
        switch functionSort {
        case .priority:
            return list
        case .address:
            return list.sorted {
                $0.function.entryAddress.localizedStandardCompare($1.function.entryAddress) == .orderedAscending
            }
        case .size:
            return list.sorted {
                if $0.function.bodyBytes != $1.function.bodyBytes { return $0.function.bodyBytes > $1.function.bodyBytes }
                return $0.function.imageRelativeOffset.localizedStandardCompare($1.function.imageRelativeOffset) == .orderedAscending
            }
        case .name:
            return list.sorted {
                displayName(for: $0.function).localizedStandardCompare(displayName(for: $1.function)) == .orderedAscending
            }
        }
    }

    var quickFunctionChoices: [FunctionPriority] {
        let base = browserData?.prioritizedFunctions ?? []
        let term = quickFunctionFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else { return base }
        return base.filter { item in
            let custom = annotationsByAddress[item.function.entryAddress]?.customName ?? ""
            return item.function.name.localizedCaseInsensitiveContains(term)
                || custom.localizedCaseInsensitiveContains(term)
                || item.function.signature.localizedCaseInsensitiveContains(term)
                || item.function.imageRelativeOffset.localizedCaseInsensitiveContains(term)
                || item.function.entryAddress.localizedCaseInsensitiveContains(term)
        }
    }

    var visibleTabs: [WorkspaceFileNode] {
        guard let tree else { return [] }
        var tabs = pinnedPaths.compactMap { tree.node(at: $0) }.filter { !$0.isDirectory }
        if let currentNode, !currentNode.isDirectory, !tabs.contains(where: { $0.id == currentNode.id }) {
            tabs.append(currentNode)
        }
        return tabs
    }

    var shouldShowTabStrip: Bool {
        visibleTabs.count > 1 || !pinnedPaths.isEmpty
    }

    var canNavigateBack: Bool {
        functionHistoryIndex > 0 && functionHistory.indices.contains(functionHistoryIndex - 1)
    }

    var canNavigateForward: Bool {
        functionHistoryIndex >= 0 && functionHistory.indices.contains(functionHistoryIndex + 1)
    }

    var isActiveWorkerForProject: Bool {
        model.isRunningWorker(for: project.id)
    }
    var isAnotherProjectRunning: Bool {
        model.activeWorkerProjectID != nil && model.activeWorkerProjectID != project.id
    }
    var statusTitle: String {
        if isActiveWorkerForProject && model.isCancelling { return UnbinL10n.t("Cancelling…", "正在取消…") }
        if isActiveWorkerForProject && model.isPausing { return UnbinL10n.t("Pausing…", "正在暂停…") }
        return switch project.state {
        case .queued: project.facts == nil ? UnbinL10n.t("Inspecting", "检查中") : UnbinL10n.t("Ready", "等待开始")
        case .running: UnbinL10n.displayStage(project.stage)
        case .paused: UnbinL10n.t("Paused", "已暂停")
        case .completed: UnbinL10n.t("Completed", "分析完成")
        case .failed: UnbinL10n.t("Failed", "分析失败")
        case .cancelled: UnbinL10n.t("Cancelled", "已取消")
        }
    }
    var statusDescription: String {
        switch project.state {
        case .queued: UnbinL10n.displayStageDetail(project.stageDetail)
        case .running: UnbinL10n.displayStageDetail(project.stageDetail)
        case .paused: UnbinL10n.displayStageDetail(project.stageDetail)
        case .completed: UnbinL10n.t("Analysis and evidence saved", "静态分析与证据已保存")
        case .failed: project.error ?? UnbinL10n.displayStageDetail(project.stageDetail)
        case .cancelled: UnbinL10n.displayStageDetail(project.stageDetail)
        }
    }
    var phaseProgress: (completed: Int, total: Int) {
        ProjectTerminalLog.phaseProgress(project)
    }

    var stageElapsed: String {
        let seconds = max(0, Int(terminalClock.timeIntervalSince(project.updatedAt)))
        return String(format: "%02d:%02d", seconds / 60, seconds % 60)
    }

    var body: some View {
        GeometryReader { windowGeo in
            let isCompactWindow = windowGeo.size.width < 1060
            VStack(spacing: 0) {
                HSplitView {
                    if showNavigator {
                        navigator(isCompact: isCompactWindow)
                            .frame(
                                minWidth: 180,
                                idealWidth: isCompactWindow ? 196 : 220,
                                maxWidth: 360
                            )
                            .clipped()
                            .transition(.move(edge: .leading).combined(with: .opacity))
                    }
                    editor(isCompact: isCompactWindow)
                        .frame(minWidth: isCompactWindow ? 380 : 460, maxWidth: .infinity, maxHeight: .infinity)
                        .layoutPriority(1)
                        .clipped()
                    if showInspector {
                        inspector
                            .frame(
                                minWidth: 232,
                                idealWidth: isCompactWindow ? 240 : 272,
                                maxWidth: 420
                            )
                            .clipped()
                            .transition(.move(edge: .trailing).combined(with: .opacity))
                    }
                }
                .animation(reduceMotion ? nil : .spring(response: 0.15, dampingFraction: 0.90), value: showNavigator)
                .animation(reduceMotion ? nil : .spring(response: 0.15, dampingFraction: 0.90), value: showInspector)
                if showConsole {
                    consoleSection
                        .frame(height: CGFloat(min(max(consoleHeight, 110), isCompactWindow ? 280 : 420)))
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                }
                statusBar
            }
            .animation(reduceMotion ? nil : .spring(response: 0.14, dampingFraction: 0.90), value: showConsole)
        }
        .background(Palette.canvas)
        .modifier(StatusHUDObserverModifier(
            projectState: project.state,
            exportedZIPURL: exportedZIPURL,
            buildSucceeded: recoveredProjectReport?.buildSucceeded,
            statusHUD: statusHUD,
            onTrigger: { symbol, title, tint in
                showStatusHUD(symbol: symbol, title: title, tint: tint)
            }
        ))
        .navigationTitle("Unbin")
        .focusedSceneValue(\.workbenchCommandActions, WorkbenchCommandActions(
            jumpToFunction: {
                if isTargetBinarySelected, browserData != nil {
                    quickFunctionFilter = ""
                    quickFunctionIndex = 0
                    showFunctionPicker = true
                }
            },
            revealEvidence: { revealEvidenceForCurrentContext() },
            navigateBack: { navigateHistory(delta: -1) },
            navigateForward: { navigateHistory(delta: 1) },
            canNavigateBack: canNavigateBack,
            canNavigateForward: canNavigateForward,
            toggleWrap: { wrapLines.toggle() },
            toggleNavigator: { showNavigator.toggle() },
            toggleInspector: { showInspector.toggle() },
            toggleConsole: { showConsole.toggle() }
        ))
        .toolbar {
            ToolbarItemGroup(placement: .navigation) {
                Button(action: onGoHome) {
                    Image(systemName: "chevron.left")
                        .font(.system(size: 12, weight: .semibold))
                }
                .help(UnbinL10n.t("Home", "返回首页"))
                .accessibilityLabel(UnbinL10n.t("Back to library", "返回项目库"))

                Button {
                    withAnimation(reduceMotion ? nil : .easeOut(duration: 0.07)) { showNavigator.toggle() }
                } label: {
                    Image(systemName: "sidebar.left")
                }
                .help(showNavigator ? UnbinL10n.t("Hide Navigator (⌘0)", "隐藏导航栏 (⌘0)") : UnbinL10n.t("Show Navigator (⌘0)", "显示导航栏 (⌘0)"))
                .accessibilityLabel(showNavigator ? UnbinL10n.t("Hide navigator", "隐藏文件浏览器") : UnbinL10n.t("Show navigator", "显示文件浏览器"))
            }

            ToolbarItem(placement: .principal) {
                HStack(spacing: 8) {
                    analysisToolbar
                    taskControlButton
                }
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    withAnimation(reduceMotion ? nil : .easeOut(duration: 0.07)) { showInspector.toggle() }
                } label: {
                    Image(systemName: "sidebar.right")
                }
                .help(showInspector ? UnbinL10n.t("Hide Inspector (⌘⌥0)", "隐藏检查器 (⌘⌥0)") : UnbinL10n.t("Show Inspector (⌘⌥0)", "显示检查器 (⌘⌥0)"))
                .accessibilityLabel(showInspector ? UnbinL10n.t("Hide inspector", "隐藏检查器") : UnbinL10n.t("Show inspector", "显示检查器"))

                Menu {
                    Section(UnbinL10n.t("Appearance", "外观")) {
                        appearanceChoice(UnbinL10n.t("System", "跟随系统"), value: "system")
                        appearanceChoice(UnbinL10n.t("Light", "浅色"), value: "light")
                        appearanceChoice(UnbinL10n.t("Dark", "深色"), value: "dark")
                    }
                    Section(UnbinL10n.t("Language", "语言")) {
                        ForEach(AppLanguage.allCases) { lang in
                            Button {
                                UnbinL10n.setLanguage(lang)
                            } label: {
                                if AppLanguage.current == lang {
                                    Label(lang.displayName, systemImage: "checkmark")
                                } else {
                                    Text(lang.displayName)
                                }
                            }
                        }
                    }
                    Divider()
                    if model.canRetryStaticCallGraph(projectID: project.id)
                        || model.isRetryingStaticCallGraph(projectID: project.id) {
                        Section(UnbinL10n.t("Static Analysis", "静态分析")) {
                            Button {
                                Task { await model.retryStaticCallGraph(projectID: project.id) }
                            } label: {
                                Label(
                                    model.isRetryingStaticCallGraph(projectID: project.id)
                                        ? UnbinL10n.t("Retrying…", "补全中…") : UnbinL10n.t("Retry Call Graph", "补全调用图"),
                                    systemImage: "point.3.connected.trianglepath.dotted"
                                )
                            }
                            .disabled(model.isRetryingStaticCallGraph(projectID: project.id))
                        }
                        Divider()
                    }
                    if project.state == .running || project.state == .paused {
                        Button(UnbinL10n.t("Cancel Analysis", "取消分析"), role: .destructive) { model.cancel(projectID: project.id) }
                            .disabled(model.isCancelling || isAnotherProjectRunning)
                        Divider()
                    }
                    Button(UnbinL10n.t("Research Browser…", "研究面板…")) { showResearchTools = true }
                        .disabled(project.facts == nil)
                    Button(UnbinL10n.t("Settings…", "设置…")) { openSettings() }
                    Button(UnbinL10n.t("Home", "返回首页")) { onGoHome() }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .help(UnbinL10n.t("More", "更多"))
                .accessibilityLabel(UnbinL10n.t("More options", "更多选项"))
            }
        }
        .task(id: project.id) {
            resetAndRestoreAIChatController()
            reloadAnnotations()
            if openProjectRecords { showProjectPipelineSheet = true }
            await loadTree()
        }
        .modifier(AIChatLifecycleModifier(
            analysisSHA: browserData?.analysis.sha256,
            factsSHA: project.facts?.sha256,
            semanticEndpoint: semanticEndpoint,
            semanticModel: semanticModel,
            semanticTransport: semanticTransport,
            appLanguageRaw: appLanguageRaw,
            onDisappearAction: { aiChatController?.cancelActiveRun() },
            onAnalysisSHA: { newSHA in
                aiChatController?.updateContext(currentAIChatContextBinding)
                if let newSHA, !newSHA.isEmpty, let ctrl = aiChatController, ctrl.messages.isEmpty, ctrl.lastCheckpointPath == nil {
                    let workspaceDir = URL(fileURLWithPath: project.sourcePath).deletingLastPathComponent()
                    _ = ctrl.restoreCheckpointIfAvailable(
                        from: WorkbenchAIChatWiring.checkpointURL(for: workspaceDir),
                        expectedProjectID: project.id,
                        expectedTargetSHA256: newSHA
                    )
                }
            },
            onFactsSHA: { aiChatController?.updateContext(currentAIChatContextBinding) },
            onProviderPrefs: { aiChatController?.syncProviderDisplay() }
        ))
        .task(id: "\(project.id)|\(project.evidence.count)") { await loadAnalysisArtifacts() }
        .task(id: "\(project.id)|\(project.state.rawValue)|\(project.stage)|\(isReconstructingProject)") {
            if project.state == .running || project.state == .failed {
                if !showConsole { showConsole = true }
            }
            let path = ProjectTerminalLog.url(for: project.sourcePath)
            let initialSnapshot = await Task.detached(priority: .utility) {
                ProjectTerminalLog.tail(path)
            }.value
            if initialSnapshot != terminalOutput { terminalOutput = initialSnapshot }
            guard project.state == .running || isReconstructingProject else { return }
            terminalClock = .now
            var ticks = 0
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(500))
                guard !Task.isCancelled else { break }
                let snapshot = await Task.detached(priority: .background) {
                    ProjectTerminalLog.tail(path)
                }.value
                if snapshot != terminalOutput { terminalOutput = snapshot }
                ticks += 1
                if ticks % 2 == 0 {
                    terminalClock = .now
                }
            }
        }
        .task(id: selectedPath.map { "\(project.id)|\($0)|\(project.state.rawValue)|\(project.stage)" } ?? "\(project.id)|none") {
            await loadSelectedDocument()
        }
        .onChange(of: selectedPath) { _, path in
            if let path { UserDefaults.standard.set(path, forKey: "\(workspaceKey).selection") }
        }
        .onChange(of: navigatorMode) { _, mode in
            UserDefaults.standard.set(mode, forKey: "\(workspaceKey).navigatorMode")
        }
        .onChange(of: inspectorTab) { _, tab in
            UserDefaults.standard.set(tab.rawValue, forKey: "\(workspaceKey).inspectorTab")
        }
        .onChange(of: pinnedPaths) { _, paths in
            UserDefaults.standard.set(paths, forKey: "\(workspaceKey).pinnedPaths")
        }
        .onChange(of: findRequest) { _, _ in
            showCodeSearch = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { codeSearchFocused = true }
        }
        .sheet(isPresented: $showDossierSheet) {
            if let fn = selectedFunction?.function {
                FunctionDossierSheet(
                    function: fn,
                    project: project,
                    artifacts: analysisArtifacts,
                    onDismiss: { showDossierSheet = false }
                )
            }
        }
        .sheet(isPresented: $showProjectPipelineSheet) {
            ProjectPipelineEvidenceSheet(
                project: project,
                onJumpToOffset: { offset in
                    jumpToFunction(offset: offset, symbol: nil)
                },
                onDismiss: { showProjectPipelineSheet = false }
            )
        }
        .sheet(item: $presentedRawFunctionSource) { item in
            RawFunctionSourceSheet(
                item: item,
                onDismiss: { presentedRawFunctionSource = nil }
            )
        }
        .sheet(isPresented: $showResearchTools, onDismiss: handleResearchToolsDismiss) {
            VStack(spacing: 0) {
                HStack {
                    Text(UnbinL10n.t("Analysis Browser", "独立分析浏览器")).font(RevoType.section(14))
                    Spacer()
                    Button(UnbinL10n.t("Back", "返回工作台")) { showResearchTools = false }
                        .keyboardShortcut(.cancelAction)
                }
                .padding(.horizontal, 20).padding(.vertical, 10)
                Divider()
                GhidraBrowserView(project: project)
            }
            .frame(minWidth: 860, minHeight: 560)
        }
        .sheet(item: $presentedMermaid) { item in
            MermaidDiagramSheet(title: item.title, mermaidContent: item.content)
        }
        .sheet(item: $presentedCEGISRequest) { req in
            CEGISAuthorizationSheet(
                project: project,
                request: req,
                onDismiss: { presentedCEGISRequest = nil },
                onCompleted: {
                    Task { await loadAnalysisArtifacts() }
                }
            )
        }
        .sheet(isPresented: $showActiveAutomataSheet) {
            ActiveAutomataAuthorizationSheet(
                project: project,
                onDismiss: { showActiveAutomataSheet = false },
                onCompleted: {
                    Task { await loadAnalysisArtifacts() }
                }
            )
        }
        .sheet(isPresented: $showDifferentialSheet) {
            DifferentialAuthorizationSheet(
                project: project,
                initialSymbol: differentialTargetSymbol,
                initialBaselineJSON: differentialInitialBaselineJSON,
                initialVariantJSON: differentialInitialVariantJSON,
                onDismiss: { showDifferentialSheet = false },
                onCompleted: {
                    Task { await loadAnalysisArtifacts() }
                }
            )
        }
        .sheet(isPresented: $showDynamicSliceSheet) {
            if let fn = dynamicSliceTargetFunction {
                DynamicSliceAuthorizationSheet(
                    project: project,
                    function: fn,
                    onDismiss: { showDynamicSliceSheet = false },
                    onCompleted: {
                        Task { await loadAnalysisArtifacts() }
                    }
                )
            }
        }
        .sheet(isPresented: $showRecoveredBehaviorAuthSheet) {
            BoundedBehaviorVerificationSheet(
                project: project,
                onDismiss: { showRecoveredBehaviorAuthSheet = false },
                onCompleted: { report, zipURL in
                    recoveredProjectReport = report
                    recoveredProjectZIPURL = zipURL
                    Task { await loadTree() }
                }
            )
        }
        .sheet(isPresented: $showAIRemoteConsentSheet) {
            aiRemoteConsentSheet
        }
        .alert(UnbinL10n.t("Export Log Failed", "无法导出控制台日志"), isPresented: Binding(
            get: { consoleExportError != nil }, set: { if !$0 { consoleExportError = nil } }
        )) {
            Button(UnbinL10n.t("OK", "好"), role: .cancel) { consoleExportError = nil }
        } message: { Text(consoleExportError ?? "") }
        .alert(UnbinL10n.t("Constraint Solve Incomplete", "分支约束求解未完成"), isPresented: Binding(
            get: { solvingCandidateError != nil }, set: { if !$0 { solvingCandidateError = nil } }
        )) {
            Button(UnbinL10n.t("OK", "好"), role: .cancel) { solvingCandidateError = nil }
        } message: { Text(solvingCandidateError ?? "") }
    }

    private func handleResearchToolsDismiss() {
        reloadAnnotations()
        Task { await loadAnalysisArtifacts() }
    }

}
