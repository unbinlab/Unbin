import SwiftUI

/// Destinations reachable from the application sidebar. `.research` is the analysis
/// workspace and is never offered as a sidebar row.
enum HomeSection: String, CaseIterable, Identifiable {
    case home = "Home"
    case recent = "Recent"
    case library = "Library"
    case research = "Research"

    var id: String { rawValue }

    static var sidebarCases: [HomeSection] { [.home, .recent, .library] }

    var title: String {
        switch self {
        case .home: UnbinL10n.t("Home", "首页")
        case .recent: UnbinL10n.t("Projects", "项目")
        case .library: UnbinL10n.t("Resources", "资源")
        case .research: UnbinL10n.t("Workbench", "工作台")
        }
    }

    var symbol: String {
        switch self {
        case .home: "house"
        case .recent: "clock.arrow.circlepath"
        case .library: "shippingbox"
        case .research: "hammer"
        }
    }
}

/// Home surface: File Import First hierarchy — (1) File Import & Start Analysis,
/// (2) Active Tasks (subordinate to Tier 1), (3) Compact Recent Projects list.
struct UnbinHomeView: View {
    let projects: [StudyProject]
    let projectStoreIssues: [ProjectStoreLoadIssue]
    @Bindable var importModel: HomeFileImportViewModel
    @Binding var depth: StudyDepth
    let isImporting: Bool
    let onChooseFile: () -> Void
    let onStartAnalysis: () -> Void
    let onOpenProject: (String) -> Void
    let onOpenRecentList: () -> Void
    var onOpenProjectIssues: ((String) -> Void)? = nil
    var onPauseTask: ((String) -> Void)? = nil
    var onResumeTask: ((String) -> Void)? = nil
    var onCancelTask: ((String) -> Void)? = nil
    var onOpenSettings: (() -> Void)? = nil

    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue
    @AppStorage(ReconstructionPipelineMode.storageKey) private var reconstructionModeRaw = ReconstructionPipelineMode.machineWithAI.rawValue
    @State private var hoveredProjectID: String?
    @State private var selectedProjectID: String?
    @State private var projectSearchText = ""
    @State private var lastTapProjectID: String?
    @State private var lastTapDate = Date.distantPast
    @State private var missingProjectIDs: Set<String> = []
    @State private var showingProjectStoreIssues = false

    private static let recentLimit = 10

    private var activeTasks: [StudyProject] {
        projects.filter {
            ($0.state == .running || $0.state == .paused || $0.state == .queued)
                && $0.id != importModel.trackedProjectID
        }
        .sorted { $0.updatedAt > $1.updatedAt }
    }

    private var activeTaskIDs: Set<String> {
        Set(activeTasks.map(\.id))
    }

    private var duplicateProjectNames: Set<String> {
        var counts: [String: Int] = [:]
        for p in projects { counts[p.name, default: 0] += 1 }
        return Set(counts.filter { $0.value > 1 }.keys)
    }

    private var displayedRecent: [StudyProject] {
        let query = projectSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        var base = projects
        if !query.isEmpty {
            base = base.filter { proj in
                proj.name.localizedCaseInsensitiveContains(query)
                    || objectTypeBadge(for: proj).localizedCaseInsensitiveContains(query)
                    || (proj.facts?.architectures.joined(separator: " ").localizedCaseInsensitiveContains(query) ?? false)
            }
        } else {
            let activeAnalyzingID: String? = {
                guard let pid = importModel.trackedProjectID,
                      let proj = projects.first(where: { $0.id == pid }),
                      proj.state == .running || proj.state == .paused || proj.state == .queued else { return nil }
                return pid
            }()
            base = base.filter { !activeTaskIDs.contains($0.id) && $0.id != activeAnalyzingID }
        }
        base.sort { $0.updatedAt > $1.updatedAt }
        return Array(base.prefix(Self.recentLimit))
    }

    var body: some View {
        GeometryReader { geometry in
            let compact = geometry.size.width < 680 || geometry.size.height < 520
            let hPad: CGFloat = compact ? 20 : 32

            VStack(alignment: .leading, spacing: 0) {
                if !projectStoreIssues.isEmpty {
                    projectStoreWarning
                        .padding(.horizontal, hPad)
                        .padding(.top, 14)
                }

                // Tier 1: File Import & Start Analysis (Primary Visual Focus)
                HomeImportSectionView(
                    viewModel: importModel,
                    projects: projects,
                    depth: $depth,
                    reconstructionModeRaw: $reconstructionModeRaw,
                    isImporting: isImporting,
                    compact: compact,
                    onChooseFile: onChooseFile,
                    onStartAnalysis: onStartAnalysis,
                    onOpenProject: onOpenProject,
                    onOpenProjectIssues: onOpenProjectIssues ?? onOpenProject,
                    onPauseTask: { onPauseTask?($0) },
                    onResumeTask: { onResumeTask?($0) },
                    onCancelTask: { onCancelTask?($0) },
                    onOpenSettings: { onOpenSettings?() }
                )
                .padding(.horizontal, hPad)
                .padding(.top, compact ? 16 : 24)
                .padding(.bottom, activeTasks.isEmpty ? 20 : 16)

                // Tier 2: Active Tasks (Prominent but subordinate to Tier 1)
                if !activeTasks.isEmpty {
                    activeTasksSection(hPad: hPad)
                        .padding(.bottom, 16)
                }

                // Tier 3: Compact Recent Projects List
                recentSection(compact: compact, hPad: hPad)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            }
            .frame(maxWidth: 1020, maxHeight: .infinity, alignment: .topLeading)
            .frame(maxWidth: .infinity, alignment: .top)
        }
        .background(Palette.canvas)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("unbin.home")
        .task { missingProjectIDs = Self.missingSourceIDs(projects) }
        .onChange(of: projects.count) { _, _ in
            missingProjectIDs = Self.missingSourceIDs(projects)
        }
        .alert(UnbinL10n.t("Unreadable Projects", "无法读取的项目"), isPresented: $showingProjectStoreIssues) {
            Button(UnbinL10n.t("OK", "好"), role: .cancel) { showingProjectStoreIssues = false }
        } message: {
            Text(projectStoreIssueDetails)
        }
    }

    // MARK: - Store Warning

    private var projectStoreWarning: some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle")
                .font(.system(size: 11.5))
                .foregroundStyle(Palette.warning)
                .accessibilityHidden(true)
            Text(UnbinL10n.t("\(projectStoreIssues.count) project record(s) failed to load.", "\(projectStoreIssues.count) 条项目记录读取失败。"))
                .font(RevoType.caption(11.5))
                .foregroundStyle(Palette.secondaryText)
                .lineLimit(1)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button(UnbinL10n.t("Details", "详情")) { showingProjectStoreIssues = true }
                .font(RevoType.caption(11.5).weight(.medium))
                .foregroundStyle(Palette.accent)
                .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Palette.warning.opacity(0.08), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var projectStoreIssueDetails: String {
        var lines = projectStoreIssues.prefix(5).map {
            "\($0.projectName) · \($0.projectID) · \($0.storedState)\n\($0.reason)"
        }
        if projectStoreIssues.count > 5 {
            lines.append(UnbinL10n.t("+\(projectStoreIssues.count - 5) more.", "另有 \(projectStoreIssues.count - 5) 条未列出。"))
        }
        return lines.joined(separator: "\n\n")
    }

    // MARK: - Tier 2: Active Tasks

    private func activeTasksSection(hPad: CGFloat) -> some View {
        let runningCount = activeTasks.filter { $0.state == .running }.count
        let summaryLabel = runningCount > 0
            ? UnbinL10n.t("\(runningCount) running", "\(runningCount) 个运行中")
            : UnbinL10n.t("\(activeTasks.count) active", "\(activeTasks.count) 个进行中")

        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(UnbinL10n.t("Active Tasks", "运行中任务"))
                    .font(RevoType.section(12))
                    .foregroundStyle(Palette.secondaryText)
                Spacer()
                Text(summaryLabel)
                    .font(RevoType.mono(10.5))
                    .foregroundStyle(Palette.muted)
            }
            .padding(.horizontal, hPad)

            VStack(spacing: 5) {
                ForEach(activeTasks.prefix(3)) { task in
                    activeTaskRow(task)
                }
            }
            .padding(.horizontal, hPad)
        }
        .accessibilityIdentifier("unbin.home.activeTasks")
    }

    private func activeTaskRow(_ project: StudyProject) -> some View {
        let progress = ProjectTerminalLog.phaseProgress(project)
        let ratio = Double(progress.completed) / Double(max(progress.total, 1))
        let isPaused = project.state == .paused
        let statusTint: Color = isPaused ? Palette.warning : Color(red: 0.14, green: 0.47, blue: 0.96)
        let statusText: String = TaskStateUI.label(project.state)

        return Button {
            onOpenProject(project.id)
        } label: {
            HStack(spacing: 10) {
                UnbinCircularProgressRing(
                    progress: ratio,
                    isRunning: project.state == .running,
                    tint: statusTint,
                    size: 14,
                    lineWidth: 2
                )
                Text(project.name)
                    .font(RevoType.body(12.5).weight(.medium))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                objectTypePill(objectTypeBadge(for: project))
                Text(project.stage.isEmpty ? UnbinL10n.t("Preparing", "准备中") : UnbinL10n.displayStage(project.stage))
                    .font(RevoType.caption(11))
                    .foregroundStyle(Palette.secondaryText)
                    .lineLimit(1)
                Spacer(minLength: 8)
                Text("\(progress.completed)/\(progress.total)")
                    .font(RevoType.mono(10.5))
                    .monospacedDigit()
                    .foregroundStyle(Palette.muted)
                Text(statusText)
                    .font(RevoType.caption(10.5).weight(.medium))
                    .foregroundStyle(statusTint)
                if project.state == .running, let onPauseTask {
                    Button { onPauseTask(project.id) } label: {
                        Image(systemName: "pause.fill").font(.system(size: 9.5)).foregroundStyle(Palette.secondaryText)
                    }.buttonStyle(.plain)
                } else if project.state == .paused, let onResumeTask {
                    Button { onResumeTask(project.id) } label: {
                        Image(systemName: "play.fill").font(.system(size: 9.5)).foregroundStyle(Palette.accent)
                    }.buttonStyle(.plain)
                }
                if (project.state == .running || project.state == .paused), let onCancelTask {
                    Button { onCancelTask(project.id) } label: {
                        Image(systemName: "xmark").font(.system(size: 9.5, weight: .semibold)).foregroundStyle(Palette.muted)
                    }.buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 12)
            .frame(height: 36)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    // MARK: - Tier 3: Compact Recent Projects

    private func recentSection(compact: Bool, hPad: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Text(UnbinL10n.t("Recent", "最近项目"))
                    .font(RevoType.section(12.5))
                    .foregroundStyle(Palette.secondaryText)

                if !projects.isEmpty {
                    Text("\(projects.count)")
                        .font(RevoType.mono(10.5))
                        .monospacedDigit()
                        .foregroundStyle(Palette.muted)
                }

                Spacer(minLength: 8)

                if !projects.isEmpty {
                    HStack(spacing: 5) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 10))
                            .foregroundStyle(Palette.muted)
                        TextField(UnbinL10n.t("Search", "搜索"), text: $projectSearchText)
                            .textFieldStyle(.plain)
                            .font(RevoType.caption(11))
                            .foregroundStyle(Palette.ink)
                            .frame(width: compact ? 112 : 148)
                        if !projectSearchText.isEmpty {
                            Button { projectSearchText = "" } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 10))
                                    .foregroundStyle(Palette.muted)
                            }.buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 7)
                    .frame(height: 23)
                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(Palette.subtleLine, lineWidth: 1))

                    Button {
                        onOpenRecentList()
                    } label: {
                        HStack(spacing: 3) {
                            Text(UnbinL10n.t("View All", "查看全部"))
                                .font(RevoType.caption(11).weight(.medium))
                            Image(systemName: "arrow.right")
                                .font(.system(size: 9.5, weight: .semibold))
                        }
                        .foregroundStyle(Palette.secondaryText)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, hPad)
            .padding(.bottom, 8)

            Hairline()
                .padding(.horizontal, hPad)

            if displayedRecent.isEmpty {
                emptyRecents
                    .padding(.horizontal, hPad)
            } else {
                recentList(hPad: hPad)
            }
        }
        .accessibilityIdentifier("unbin.home.recents")
    }

    private var emptyRecents: some View {
        HStack(spacing: 6) {
            Image(systemName: "tray")
                .font(.system(size: 11.5))
                .foregroundStyle(Palette.muted)
            Text(
                !projectSearchText.isEmpty ? UnbinL10n.t("No matches for \"\(projectSearchText)\"", "无匹配「\(projectSearchText)」的项目") :
                (activeTasks.isEmpty && displayedRecent.isEmpty && projects.contains(where: { $0.id == importModel.trackedProjectID && ($0.state == .running || $0.state == .paused || $0.state == .queued) })
                 ? UnbinL10n.t("Task running above", "任务运行中")
                 : (activeTasks.isEmpty ? UnbinL10n.t("No recent projects", "暂无项目") : UnbinL10n.t("All projects active", "所有项目运行中")))
            )
            .font(RevoType.caption(11.5))
            .foregroundStyle(Palette.muted)
        }
        .padding(.top, 14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .accessibilityIdentifier("unbin.home.recents.empty")
    }

    private func recentList(hPad: CGFloat) -> some View {
        let rows = displayedRecent
        return ScrollView(.vertical) {
            LazyVStack(spacing: 0) {
                ForEach(rows) { project in
                    recentRow(project)
                        .contextMenu { projectContextMenu(project) }
                    Hairline()
                        .opacity(0.45)
                        .padding(.horizontal, 10)
                }
            }
            .padding(.horizontal, max(12, hPad - 10))
            .padding(.vertical, 4)
        }
        .scrollIndicators(.automatic)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .onKeyPress(.return) {
            if let id = selectedProjectID ?? rows.first?.id {
                onOpenProject(id)
                return .handled
            }
            return .ignored
        }
    }

    private func recentRow(_ project: StudyProject) -> some View {
        let missing = missingProjectIDs.contains(project.id)
        let unresolved = project.evidence.filter { $0.kind == .unresolved }.count
        let meta = rowMeta(project, missing: missing)
        let isSelected = selectedProjectID == project.id
        let isHovered = hoveredProjectID == project.id

        return HStack(spacing: 10) {
            statusDot(project, unresolved: unresolved, missing: missing)

            Text(project.name)
                .font(RevoType.body(12.5).weight(.medium))
                .foregroundStyle(Palette.ink)
                .lineLimit(1)
                .truncationMode(.middle)

            objectTypePill(objectTypeBadge(for: project))

            if !meta.isEmpty {
                Text(meta)
                    .font(RevoType.mono(10.5))
                    .foregroundStyle(missing ? Palette.warning : Palette.muted)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: 8)

            statusLabel(project, unresolved: unresolved, missing: missing)

            Text(Self.shortTimestamp(project.updatedAt))
                .font(RevoType.mono(10.5))
                .monospacedDigit()
                .foregroundStyle(Palette.muted)
                .frame(width: 78, alignment: .trailing)
                .lineLimit(1)

            Button {
                if project.state == .failed { (onOpenProjectIssues ?? onOpenProject)(project.id) }
                else { onOpenProject(project.id) }
            } label: {
                Image(systemName: "arrow.up.right")
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(isHovered || isSelected ? Palette.accent : Palette.muted)
                    .frame(width: 20, height: 20)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(UnbinL10n.t("Open", "打开"))
        }
        .padding(.horizontal, 10)
        .frame(height: 36)
        .background(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .fill(isSelected ? Palette.selectionFill : (isHovered ? Palette.surface : Color.clear))
        )
        .contentShape(Rectangle())
        .onHover { hovering in
            if hovering {
                hoveredProjectID = project.id
            } else if hoveredProjectID == project.id {
                hoveredProjectID = nil
            }
        }
        .onTapGesture {
            let now = Date()
            if lastTapProjectID == project.id,
               now.timeIntervalSince(lastTapDate) < NSEvent.doubleClickInterval {
                lastTapProjectID = nil
                lastTapDate = .distantPast
                onOpenProject(project.id)
            } else {
                lastTapProjectID = project.id
                lastTapDate = now
                selectedProjectID = project.id
            }
        }
    }

    @ViewBuilder
    private func statusDot(_ project: StudyProject, unresolved: Int, missing: Bool) -> some View {
        let color: Color = switch project.state {
        case .failed: Palette.error
        case .running, .queued: Color(red: 0.14, green: 0.47, blue: 0.96)
        case .paused: Palette.warning
        case .cancelled: Palette.muted
        case .completed:
            (unresolved > 0 || missing || project.completedStages.contains("Ghidra 分析阻断")) ? Palette.warning : Palette.success
        }
        Circle().fill(color).frame(width: 6, height: 6)
    }

    @ViewBuilder
    private func statusLabel(_ project: StudyProject, unresolved: Int, missing: Bool) -> some View {
        switch project.state {
        case .failed:
            Text(UnbinL10n.t("Failed", "失败"))
                .font(RevoType.caption(10.5).weight(.medium))
                .foregroundStyle(Palette.error)
        case .running:
            Text(UnbinL10n.t("Running", "运行中"))
                .font(RevoType.caption(10.5).weight(.medium))
                .foregroundStyle(Color(red: 0.14, green: 0.47, blue: 0.96))
        case .queued:
            Text(UnbinL10n.t("Queued", "排队"))
                .font(RevoType.caption(10.5))
                .foregroundStyle(Palette.secondaryText)
        case .paused:
            Text(UnbinL10n.t("Paused", "已暂停"))
                .font(RevoType.caption(10.5).weight(.medium))
                .foregroundStyle(Palette.warning)
        case .cancelled:
            Text(UnbinL10n.t("Cancelled", "已取消"))
                .font(RevoType.caption(10.5))
                .foregroundStyle(Palette.muted)
        case .completed:
            if unresolved > 0 || missing || project.completedStages.contains("Ghidra 分析阻断") {
                Text(unresolved > 0
                     ? UnbinL10n.t("\(unresolved) warnings", "\(unresolved) 项警告")
                     : (missing ? UnbinL10n.t("Missing", "缺失") : UnbinL10n.t("Warnings", "有警告")))
                    .font(RevoType.caption(10.5).weight(.medium))
                    .foregroundStyle(Palette.warning)
            } else {
                Text(UnbinL10n.t("Ready", "就绪"))
                    .font(RevoType.caption(10.5).weight(.medium))
                    .foregroundStyle(Palette.success)
            }
        }
    }

    private func objectTypeBadge(for project: StudyProject) -> String {
        let fmt = project.facts?.format.lowercased() ?? ""
        let ext = URL(fileURLWithPath: project.sourcePath).pathExtension.lowercased()
        if ext == "ipa" || fmt.contains("ipa") { return "IPA" }
        if ext == "app" || fmt.contains("bundle") { return "macOS App" }
        if fmt.contains("mach-o") || fmt.contains("macho") { return "Mach-O" }
        if fmt.contains("pe") || ext == "exe" || ext == "dll" { return "PE" }
        if fmt.contains("elf") || ext == "elf" { return "ELF" }
        return "Target"
    }

    private func objectTypePill(_ label: String) -> some View {
        Text(label)
            .font(RevoType.mono(9.5).weight(.medium))
            .foregroundStyle(Palette.secondaryText)
            .padding(.horizontal, 5)
            .padding(.vertical, 1.5)
            .background(Palette.raisedSurface, in: RoundedRectangle(cornerRadius: 4, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 4, style: .continuous).strokeBorder(Palette.subtleLine, lineWidth: 0.75))
    }

    private static func shortTimestamp(_ date: Date) -> String {
        let comps = Calendar.current.dateComponents([.month, .day, .hour, .minute], from: date)
        return String(format: "%02d/%02d %02d:%02d", comps.month ?? 1, comps.day ?? 1, comps.hour ?? 0, comps.minute ?? 0)
    }

    private func rowMeta(_ project: StudyProject, missing: Bool) -> String {
        if missing { return UnbinL10n.t("Missing file", "文件缺失") }
        if project.state == .failed, let err = project.error, !err.isEmpty { return err }
        var parts: [String] = []
        if let facts = project.facts {
            parts.append(facts.architectures.first ?? "—")
            parts.append(ByteCountFormatter.string(fromByteCount: facts.bytes, countStyle: .file))
        }
        if duplicateProjectNames.contains(project.name) {
            parts.append("#\(project.id.prefix(6))")
        }
        return parts.joined(separator: " · ")
    }

    private static func missingSourceIDs(_ projects: [StudyProject]) -> Set<String> {
        let fileManager = FileManager.default
        return Set(projects.filter { !fileManager.fileExists(atPath: $0.sourcePath) }.map(\.id))
    }

    @ViewBuilder
    private func projectContextMenu(_ project: StudyProject) -> some View {
        Button(UnbinL10n.t("Open", "打开")) { onOpenProject(project.id) }
        Button(UnbinL10n.t("Show in Finder", "在 Finder 中显示")) {
            let url = URL(fileURLWithPath: project.sourcePath)
            let reveal = FileManager.default.fileExists(atPath: url.path) ? url : url.deletingLastPathComponent()
            NSWorkspace.shared.activateFileViewerSelecting([reveal])
        }
        Divider()
        Button(UnbinL10n.t("Copy Path", "复制路径")) {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(project.sourcePath, forType: .string)
        }
    }
}
