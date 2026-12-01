import SwiftUI
import UniformTypeIdentifiers
import AppKit

@main
enum UnbinAppEntrypoint {
    static func main() {
        if WorkbenchMCPCLI.shouldHandle(arguments: CommandLine.arguments) {
            let args = CommandLine.arguments
            // Use dispatchMain() instead of blocking the main thread with a
            // semaphore so @MainActor work (e.g. ProjectStore) inside CLI
            // subcommands can execute without deadlocking.
            Task.detached(priority: .userInitiated) {
                let code = await WorkbenchMCPCLI.run(arguments: args)
                exit(code)
            }
            dispatchMain()
        }
        RevoReverseApp.main()
    }
}

struct RevoReverseApp: App {
    @State private var coordinator = ResearchCoordinator()
    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue

    private var appLocale: Locale {
        (AppLanguage.parse(appLanguageRaw) ?? .en).locale
    }

    var body: some Scene {
        WindowGroup("Unbin") {
            WorkspaceView()
                .environment(coordinator)
                .environment(\.locale, appLocale)
                .frame(minWidth: 900, minHeight: 540)
        }
        .defaultSize(width: 1400, height: 860)
        .windowResizability(.contentMinSize)
        .commands { WorkspaceCommands() }

        Settings {
            SemanticProviderSettingsView()
                .environment(\.locale, appLocale)
        }
        .defaultSize(width: 900, height: 700)
        .windowResizability(.contentMinSize)
    }
}

private struct WorkspaceCommandActions {
    var importFile: () -> Void
    var find: () -> Void
    var navigate: (HomeSection) -> Void
    var export: () -> Void
    var canExport: Bool
    var exportSourceZip: () -> Void
    var canExportSourceZip: Bool
    var appearance: String
    var setAppearance: (String) -> Void
}

private struct WorkspaceCommandActionsKey: FocusedValueKey {
    typealias Value = WorkspaceCommandActions
}

extension FocusedValues {
    fileprivate var workspaceCommandActions: WorkspaceCommandActions? {
        get { self[WorkspaceCommandActionsKey.self] }
        set { self[WorkspaceCommandActionsKey.self] = newValue }
    }
}

private struct WorkspaceCommands: Commands {
    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue
    @FocusedValue(\.workspaceCommandActions) private var actions
    @FocusedValue(\.workbenchCommandActions) private var workbench

    private var currentLanguage: AppLanguage {
        AppLanguage.parse(appLanguageRaw) ?? AppLanguage.current
    }

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button(UnbinL10n.t("New Analysis…", "新建分析…", language: currentLanguage)) { actions?.importFile() }
                .keyboardShortcut("n", modifiers: .command)
                .disabled(actions == nil)
            Button(UnbinL10n.t("Import File…", "导入文件…", language: currentLanguage)) { actions?.importFile() }
                .keyboardShortcut("o", modifiers: .command)
                .disabled(actions == nil)
        }
        CommandMenu(UnbinL10n.t("Navigate", "导航", language: currentLanguage)) {
            Button(UnbinL10n.t("Home", "首页", language: currentLanguage)) { actions?.navigate(.home) }
                .keyboardShortcut("1", modifiers: .command)
                .disabled(actions == nil)
            Button(UnbinL10n.t("Projects", "项目", language: currentLanguage)) { actions?.navigate(.recent) }
                .keyboardShortcut("2", modifiers: .command)
                .disabled(actions == nil)
            Button(UnbinL10n.t("Resources", "资源", language: currentLanguage)) { actions?.navigate(.library) }
                .keyboardShortcut("3", modifiers: .command)
                .disabled(actions == nil)
            Divider()
            Button(UnbinL10n.t("Find…", "搜索…", language: currentLanguage)) { actions?.find() }
                .keyboardShortcut("f", modifiers: .command)
                .disabled(actions == nil)
            Divider()
            Button(UnbinL10n.t("Export ZIP…", "导出 ZIP…", language: currentLanguage)) { actions?.export() }
                .keyboardShortcut("e", modifiers: .command)
                .disabled(actions?.canExport != true)
            Button(UnbinL10n.t("Export Source ZIP…", "导出源码 ZIP…", language: currentLanguage)) { actions?.exportSourceZip() }
                .keyboardShortcut("e", modifiers: [.command, .option])
                .disabled(actions?.canExportSourceZip != true)
            Divider()
            Menu(UnbinL10n.t("Appearance", "外观", language: currentLanguage)) {
                Button {
                    actions?.setAppearance("system")
                } label: {
                    let label = UnbinL10n.t("System", "跟随系统", language: currentLanguage)
                    if actions?.appearance == "system" { Label(label, systemImage: "checkmark") } else { Text(label) }
                }
                Button {
                    actions?.setAppearance("light")
                } label: {
                    let label = UnbinL10n.t("Light", "浅色", language: currentLanguage)
                    if actions?.appearance == "light" { Label(label, systemImage: "checkmark") } else { Text(label) }
                }
                Button {
                    actions?.setAppearance("dark")
                } label: {
                    let label = UnbinL10n.t("Dark", "深色", language: currentLanguage)
                    if actions?.appearance == "dark" { Label(label, systemImage: "checkmark") } else { Text(label) }
                }
            }
            .disabled(actions == nil)
            Menu(UnbinL10n.t("Language", "语言", language: currentLanguage)) {
                ForEach(AppLanguage.allCases) { lang in
                    Button {
                        appLanguageRaw = lang.rawValue
                        UnbinL10n.setLanguage(lang)
                    } label: {
                        if currentLanguage == lang {
                            Label(lang.displayName, systemImage: "checkmark")
                        } else {
                            Text(lang.displayName)
                        }
                    }
                }
            }
        }
        CommandMenu(UnbinL10n.t("Workbench", "工作台", language: currentLanguage)) {
            Button(UnbinL10n.t("Jump to Function…", "跳转函数…", language: currentLanguage)) { workbench?.jumpToFunction() }
                .keyboardShortcut("j", modifiers: .command)
                .disabled(workbench == nil)
            Button(UnbinL10n.t("Show Evidence", "定位证据", language: currentLanguage)) { workbench?.revealEvidence() }
                .keyboardShortcut("e", modifiers: [.command, .shift])
                .disabled(workbench == nil)
            Divider()
            Button(UnbinL10n.t("Back", "返回", language: currentLanguage)) { workbench?.navigateBack() }
                .keyboardShortcut("[", modifiers: .command)
                .disabled(workbench?.canNavigateBack != true)
            Button(UnbinL10n.t("Forward", "前进", language: currentLanguage)) { workbench?.navigateForward() }
                .keyboardShortcut("]", modifiers: .command)
                .disabled(workbench?.canNavigateForward != true)
            Divider()
            Button(UnbinL10n.t("Toggle Line Wrap", "切换换行", language: currentLanguage)) { workbench?.toggleWrap() }
                .keyboardShortcut("z", modifiers: .option)
                .disabled(workbench == nil)
            Button(UnbinL10n.t("Toggle Navigator", "显隐导航栏", language: currentLanguage)) { workbench?.toggleNavigator() }
                .keyboardShortcut("0", modifiers: .command)
                .disabled(workbench == nil)
            Button(UnbinL10n.t("Toggle Inspector", "显隐检查器", language: currentLanguage)) { workbench?.toggleInspector() }
                .keyboardShortcut("0", modifiers: [.command, .option])
                .disabled(workbench == nil)
            Button(UnbinL10n.t("Toggle Console", "显隐控制台", language: currentLanguage)) { workbench?.toggleConsole() }
                .keyboardShortcut("y", modifiers: [.command, .shift])
                .disabled(workbench == nil)
        }
    }
}

struct WorkspaceView: View {
    @Environment(ResearchCoordinator.self) private var model
    @AppStorage("appearance") private var appearance = "dark"
    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue
    @AppStorage(ReconstructionPipelineMode.storageKey) private var reconstructionModeRaw = ReconstructionPipelineMode.machineWithAI.rawValue
    @State private var depth: StudyDepth = .standard
    @State private var homeImportModel = HomeFileImportViewModel()
    @State private var openProjectRecordsID: String?
    @State private var section: HomeSection = .home
    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @State private var exportSuccessURL: URL?
    @State private var focusBrowserSearch = false
    @Environment(\.openSettings) private var openSettings
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Group {
            if section == .research, let project = model.selected {
                IDEWorkspaceView(
                    project: project,
                    findRequest: focusBrowserSearch,
                    exportedZIPURL: exportSuccessURL,
                    onDismissExportNotice: { exportSuccessURL = nil },
                    onGoHome: { openProjectRecordsID = nil; navigate(to: .home) },
                    onExport: { exportWithSavePanel(project) },
                    onImportNew: { presentImporter() },
                    onReanalyzeSample: { url, preferredDepth in
                        importSelectedFile(url, preferredDepth: preferredDepth)
                    },
                    openProjectRecords: openProjectRecordsID == project.id
                )
                .id(project.id)
                .background(Palette.canvas)
            } else {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    UnbinSidebarView(selection: sidebarSelection, onSettings: { openSettings() })
                        .navigationSplitViewColumnWidth(min: 172, ideal: 196, max: 250)
                } detail: {
                    detailContent
                        .background(Palette.canvas)
                }
                .toolbar {
                    ToolbarItem(placement: .primaryAction) {
                        Button(action: presentImporter) {
                            Label(UnbinL10n.t("Import", "导入"), systemImage: "plus")
                        }
                        .help(UnbinL10n.t("Import File (⌘O)", "导入文件 (⌘O)"))
                        .disabled(model.isImporting)
                    }
                }
            }
        }
        .preferredColorScheme(appearance == "light" ? .light : (appearance == "dark" ? .dark : nil))
        .onAppear {
            syncAppAppearance(appearance)
            homeImportModel.syncWithCoordinator(projects: model.projects)
        }
        .onChange(of: appearance) { _, newValue in syncAppAppearance(newValue) }
        .onChange(of: model.projects.map { "\($0.id)|\($0.state.rawValue)|\($0.stage)|\($0.completedStages.count)" }) { _, _ in
            homeImportModel.syncWithCoordinator(projects: model.projects)
        }
        .focusedSceneValue(\.workspaceCommandActions, WorkspaceCommandActions(
            importFile: { presentImporter() },
            find: { focusBrowserSearch.toggle() },
            navigate: { navigate(to: $0) },
            export: { if let project = model.selected { exportWithSavePanel(project) } },
            canExport: model.selected?.state == .completed,
            exportSourceZip: { if let project = model.selected { exportSourceZipWithSavePanel(project) } },
            canExportSourceZip: model.selected?.facts != nil && !model.isExporting,
            appearance: appearance,
            setAppearance: { appearance = $0 }
        ))
        .alert(UnbinL10n.t("Import Failed", "导入失败"), isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })) {
            Button(UnbinL10n.t("OK", "好"), role: .cancel) { model.errorMessage = nil }
        } message: { Text(model.errorMessage ?? "") }
    }

    private func syncAppAppearance(_ mode: String) {
        switch mode {
        case "light":
            NSApp?.appearance = NSAppearance(named: .aqua)
        case "dark":
            NSApp?.appearance = NSAppearance(named: .darkAqua)
        default:
            NSApp?.appearance = nil
        }
    }

    private func presentImporter() {
        if section == .home {
            presentHomeFilePicker()
            return
        }
        guard !model.isImporting else { return }
        let panel = NSOpenPanel()
        panel.title = UnbinL10n.t("Choose IPA, Mach-O, or .app", "选择 IPA、Mach-O 或 .app")
        panel.prompt = UnbinL10n.t("Import", "导入")
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        panel.allowedContentTypes = [.item]
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            Task { @MainActor in
                importSelectedFile(url)
            }
        }
    }

    private func presentHomeFilePicker() {
        guard !model.isImporting else { return }
        let panel = NSOpenPanel()
        panel.title = UnbinL10n.t("Choose Target File", "选择目标文件")
        panel.prompt = UnbinL10n.t("Choose", "选择")
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        panel.allowedContentTypes = [.item]
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            Task { @MainActor in
                homeImportModel.selectFile(url: url)
            }
        }
    }

    private func importSelectedFile(_ url: URL, preferredDepth: StudyDepth? = nil) {
        if let reason = ImportPreflight.rejectionReason(for: url) {
            model.errorMessage = reason
            return
        }
        let targetURL = ImportPreflight.resolveAnalysisTarget(for: url)
        exportSuccessURL = nil
        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.08)) {
            section = .research
        }
        model.importFile(targetURL, depth: preferredDepth ?? depth)
    }

    private var sidebarSelection: Binding<HomeSection?> {
        Binding(
            get: { section == .research ? nil : section },
            set: { if let target = $0 { navigate(to: target) } }
        )
    }

    private func navigate(to target: HomeSection) {
        guard target != .research else { return }
        openProjectRecordsID = nil
        exportSuccessURL = nil
        if section != target {
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.07)) { section = target }
        }
        if target != .research { model.selectedID = nil }
    }

    private func openProject(id: String) {
        guard model.projects.contains(where: { $0.id == id }) else { return }
        exportSuccessURL = nil
        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.07)) {
            model.selectedID = id
            section = .research
        }
    }

    /// Every home surface shares one thin status strip; the analysis workspace keeps its own.
    private func pageContainer<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        VStack(spacing: 0) {
            content()
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            UnbinStatusBarView(projects: model.projects)
        }
    }

    @ViewBuilder private var detailContent: some View {
        if section == .recent {
            pageContainer {
                RecentProjectsView(onOpenProject: { openProject(id: $0) },
                                   onImport: { presentImporter() })
            }
            .navigationTitle(HomeSection.recent.title)
            .transition(reduceMotion ? .identity : .opacity)
        } else if section == .library {
            pageContainer { ResourceLibraryView() }
                .navigationTitle(HomeSection.library.title)
                .transition(reduceMotion ? .identity : .opacity)
        } else {
            homeContainer
                .navigationTitle("Unbin")
                .transition(reduceMotion ? .identity : .opacity)
                .onAppear {
                    if section == .research && model.selected == nil { section = .home }
                }
        }
    }

    private var homeContainer: some View {
        pageContainer {
            UnbinHomeView(
                projects: model.projects,
                projectStoreIssues: model.projectStoreIssues,
                importModel: homeImportModel,
                depth: $depth,
                isImporting: model.isImporting,
                onChooseFile: { presentHomeFilePicker() },
                onStartAnalysis: {
                    let mode = ReconstructionPipelineMode(rawValue: reconstructionModeRaw) ?? .machineWithAI
                    _ = homeImportModel.startAnalysis(coordinator: model, depth: depth, reconstructionMode: mode)
                },
                onOpenProject: { openProject(id: $0) },
                onOpenRecentList: { navigate(to: .recent) },
                onOpenProjectIssues: { id in
                    openProjectRecordsID = id
                    openProject(id: id)
                },
                onPauseTask: { id in model.pause(projectID: id) },
                onResumeTask: { id in model.resume(projectID: id) },
                onCancelTask: { id in model.cancel(projectID: id) },
                onOpenSettings: { openSettings() }
            )
        }
    }

    private func exportWithSavePanel(_ project: StudyProject) {
        Task { @MainActor in
            guard let source = await model.exportSelected(projectID: project.id) else {
                if model.errorMessage == nil {
                    model.errorMessage = UnbinL10n.t("Export ZIP unavailable. Finish analysis first.", "未能生成 ZIP，请先完成分析。")
                }
                return
            }
            presentSavePanel(for: source)
        }
    }

    private func exportSourceZipWithSavePanel(_ project: StudyProject) {
        Task { @MainActor in
            guard let source = await model.exportSourceZip(projectID: project.id) else {
                if model.errorMessage == nil {
                    model.errorMessage = UnbinL10n.t("Source ZIP unavailable. Finish inspection first.", "未能生成源码 ZIP，请先完成基础分析。")
                }
                return
            }
            presentSavePanel(for: source)
        }
    }

    private func presentSavePanel(for source: URL) {
        guard FileManager.default.fileExists(atPath: source.path) else {
            model.errorMessage = UnbinL10n.t("ZIP missing: \(source.path)", "ZIP 不存在：\(source.path)")
            return
        }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = source.lastPathComponent
        panel.allowedContentTypes = [.zip]
        panel.begin { response in
            guard response == .OK, let destination = panel.url else { return }
            do {
                try Self.copyExport(source, to: destination)
                DispatchQueue.main.async { exportSuccessURL = destination }
            } catch {
                DispatchQueue.main.async {
                    model.errorMessage = UnbinL10n.t("Save failed: \(error.localizedDescription)", "保存失败：\(error.localizedDescription)")
                }
            }
        }
    }

    private static func copyExport(_ source: URL, to destination: URL) throws {
        let source = source.standardizedFileURL
        let destination = destination.standardizedFileURL
        guard source != destination else { return }

        let fileManager = FileManager.default
        let staged = destination.deletingLastPathComponent()
            .appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).tmp")
        defer { try? fileManager.removeItem(at: staged) }
        try fileManager.copyItem(at: source, to: staged)
        if fileManager.fileExists(atPath: destination.path) {
            _ = try fileManager.replaceItemAt(destination, withItemAt: staged)
        } else {
            try fileManager.moveItem(at: staged, to: destination)
        }
    }
}
