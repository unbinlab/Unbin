import SwiftUI

/// Full project list: dense, filterable table of persisted local research projects.
struct RecentProjectsView: View {
    let onOpenProject: (String) -> Void
    let onImport: () -> Void

    @Environment(ResearchCoordinator.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue

    @State private var filter = ""
    @State private var stateFilter: StateFilter = .all
    @State private var sort = Sort.updated
    @State private var selectedID: String?
    @State private var hoveredID: String?
    @State private var missingIDs: Set<String> = []

    private enum Sort: String, CaseIterable, Identifiable {
        case updated, name, state
        var id: String { rawValue }
        var title: String {
            switch self {
            case .updated: UnbinL10n.t("Updated", "时间")
            case .name: UnbinL10n.t("Name", "名称")
            case .state: UnbinL10n.t("State", "状态")
            }
        }
    }

    private enum StateFilter: String, CaseIterable, Identifiable {
        case all, completed, active, issues
        var id: String { rawValue }
        var title: String {
            switch self {
            case .all: UnbinL10n.t("All", "全部")
            case .completed: UnbinL10n.t("Done", "完成")
            case .active: UnbinL10n.t("Active", "进行")
            case .issues: UnbinL10n.t("Issues", "异常")
            }
        }
    }

    private var visibleProjects: [StudyProject] {
        let query = filter.trimmingCharacters(in: .whitespacesAndNewlines)
        var list = model.projects
        switch stateFilter {
        case .all:
            break
        case .completed:
            list = list.filter { $0.state == .completed }
        case .active:
            list = list.filter { $0.state == .running || $0.state == .queued || $0.state == .paused }
        case .issues:
            list = list.filter { $0.state == .failed || $0.state == .cancelled }
        }
        if !query.isEmpty {
            list = list.filter { project in
                project.name.localizedCaseInsensitiveContains(query)
                    || project.originalName.localizedCaseInsensitiveContains(query)
                    || (project.facts?.architectures.contains { $0.localizedCaseInsensitiveContains(query) } ?? false)
                    || (project.facts?.format.localizedCaseInsensitiveContains(query) ?? false)
            }
        }
        switch sort {
        case .updated:
            return list.sorted { $0.updatedAt > $1.updatedAt }
        case .name:
            return list.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        case .state:
            return list.sorted {
                if $0.state == $1.state { return $0.updatedAt > $1.updatedAt }
                return stateOrder($0.state) < stateOrder($1.state)
            }
        }
    }

    private func stateOrder(_ state: TaskState) -> Int {
        switch state {
        case .running: 0
        case .paused: 1
        case .queued: 2
        case .failed: 3
        case .completed: 4
        case .cancelled: 5
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            filterBar
            Hairline()

            if model.projects.isEmpty {
                emptyState
            } else if visibleProjects.isEmpty {
                ContentUnavailableView(UnbinL10n.t("No Matches", "无匹配"), systemImage: "magnifyingglass")
            } else {
                projectList
            }
        }
        .background(Palette.canvas)
        .accessibilityIdentifier("unbin.recent")
        .onAppear { missingIDs = Self.missingSourceIDs(model.projects) }
        .onChange(of: model.projects.count) { _, _ in
            missingIDs = Self.missingSourceIDs(model.projects)
        }
    }

    private var filterBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 11))
                    .foregroundStyle(Palette.muted)
                TextField(UnbinL10n.t("Search", "搜索"), text: $filter)
                    .textFieldStyle(.plain)
                    .font(RevoType.body(12))
                    .accessibilityLabel(UnbinL10n.t("Search projects", "搜索项目"))
                if !filter.isEmpty {
                    Button { filter = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(Palette.muted)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(UnbinL10n.t("Clear filter", "清除筛选"))
                }
            }
            .padding(.horizontal, 8)
            .frame(minHeight: 27)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .strokeBorder(Palette.line, lineWidth: 1)
            }
            .frame(minWidth: 160, maxWidth: 260)

            UnbinSegmentedPill(items: StateFilter.allCases, selection: $stateFilter, title: \.title)
                .accessibilityLabel(UnbinL10n.t("Filter by state", "状态筛选"))

            Spacer(minLength: 6)

            UnbinDropdownPill(items: Sort.allCases, selection: $sort, title: \.title)
                .accessibilityLabel(UnbinL10n.t("Sort", "排序"))

            Text("\(visibleProjects.count)/\(model.projects.count)")
                .font(RevoType.mono(10.5))
                .monospacedDigit()
                .foregroundStyle(Palette.muted)
                .fixedSize()
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 10)
        .background(Palette.sidebar)
    }

    nonisolated static let compactRowWidthThreshold: CGFloat = 760

    nonisolated static func usesCompactRowLayout(availableWidth: CGFloat) -> Bool {
        availableWidth < compactRowWidthThreshold
    }

    private var projectList: some View {
        GeometryReader { proxy in
            let compact = Self.usesCompactRowLayout(availableWidth: proxy.size.width)
            List(selection: $selectedID) {
                ForEach(visibleProjects) { project in
                    row(project, compact: compact)
                        .tag(project.id)
                        .listRowInsets(EdgeInsets(top: 3, leading: 12, bottom: 3, trailing: 12))
                        .listRowBackground(rowBackground(project))
                        .contextMenu { contextMenu(project) }
                }
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .onKeyPress(.return) {
                if let id = selectedID ?? visibleProjects.first?.id {
                    onOpenProject(id)
                    return .handled
                }
                return .ignored
            }
        }
    }

    private func rowBackground(_ project: StudyProject) -> Color {
        if selectedID == project.id { return Palette.selectionFill }
        if hoveredID == project.id { return Palette.raisedSurface }
        return .clear
    }

    private func row(_ project: StudyProject, compact: Bool) -> some View {
        let missing = missingIDs.contains(project.id)
        let archLabel = project.facts?.architectures.first ?? "—"
        let sizeLabel = project.facts.map { ByteCountFormatter.string(fromByteCount: $0.bytes, countStyle: .file) } ?? ""
        let unresolvedCount = project.evidence.filter { $0.kind == .unresolved }.count
        let subtitle: String = {
            if missing { return UnbinL10n.t("Missing file", "文件缺失") }
            if project.state == .failed, let err = project.error, !err.isEmpty { return err }
            var parts: [String] = []
            if compact {
                parts.append(archLabel)
                if !sizeLabel.isEmpty { parts.append(sizeLabel) }
            }
            return parts.joined(separator: " · ")
        }()

        return HStack(spacing: compact ? 10 : 14) {
            Image(systemName: TaskStateUI.symbol(project.state))
                .font(.system(size: 13))
                .foregroundStyle(TaskStateUI.color(project.state))
                .frame(width: 16)
                .help(TaskStateUI.label(project.state))
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 2) {
                Text(project.name)
                    .font(RevoType.body(13).weight(.medium))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if !subtitle.isEmpty {
                    Text(subtitle)
                        .font(RevoType.caption(10.5))
                        .foregroundStyle(missing || project.state == .failed ? Palette.warning : Palette.muted)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            .frame(minWidth: 130, maxWidth: .infinity, alignment: .leading)
            .layoutPriority(1)

            if !compact {
                Text(archLabel)
                    .font(RevoType.mono(10.5))
                    .foregroundStyle(Palette.muted)
                    .frame(minWidth: 48, maxWidth: 64, alignment: .leading)
                    .lineLimit(1)

                if !sizeLabel.isEmpty {
                    Text(sizeLabel)
                        .font(RevoType.mono(10.5))
                        .foregroundStyle(Palette.muted)
                        .frame(minWidth: 56, maxWidth: 74, alignment: .trailing)
                        .lineLimit(1)
                }
            }

            if unresolvedCount > 0 {
                HStack(spacing: 3) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 9.5))
                    Text("\(unresolvedCount)")
                        .font(RevoType.mono(10.5))
                        .monospacedDigit()
                }
                .foregroundStyle(Palette.warning)
                .help(UnbinL10n.t("\(unresolvedCount) unresolved", "\(unresolvedCount) 项待核实"))
            }

            Text(Self.compactTimestamp(project.updatedAt, includeYear: !compact))
                .font(RevoType.mono(10.5))
                .monospacedDigit()
                .foregroundStyle(Palette.tertiary)
                .fixedSize()
                .lineLimit(1)

            Button {
                onOpenProject(project.id)
            } label: {
                Image(systemName: project.state == .failed ? "exclamationmark.circle" : "arrow.up.right")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(project.state == .failed ? Palette.error : (hoveredID == project.id || selectedID == project.id ? Palette.accent : Palette.tertiary))
                    .frame(width: 26, height: 26)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .fixedSize()
            .layoutPriority(2)
            .help(UnbinL10n.t("Open", "打开"))
            .accessibilityLabel(UnbinL10n.t("Open \(project.name)", "打开项目 \(project.name)"))
            .accessibilityIdentifier("recent.open.\(project.id)")
        }
        .padding(.vertical, 4)
        .frame(minHeight: 38)
        .contentShape(Rectangle())
        .onHover { hovering in
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.12)) {
                hoveredID = hovering ? project.id : nil
            }
        }
        .onTapGesture(count: 2) { onOpenProject(project.id) }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(accessibilityLabel(project, missing: missing))
        .accessibilityHint(UnbinL10n.t("Open project", "打开项目"))
    }

    private static func compactTimestamp(_ date: Date, includeYear: Bool) -> String {
        let cal = Calendar.current
        let comps = cal.dateComponents([.year, .month, .day, .hour, .minute], from: date)
        let m = comps.month ?? 1
        let d = comps.day ?? 1
        let h = comps.hour ?? 0
        let min = comps.minute ?? 0
        if includeYear, let y = comps.year {
            return String(format: "%04d-%02d-%02d %02d:%02d", y, m, d, h, min)
        }
        return String(format: "%02d-%02d %02d:%02d", m, d, h, min)
    }

    private func accessibilityLabel(_ project: StudyProject, missing: Bool) -> String {
        var parts = [project.name, TaskStateUI.label(project.state)]
        if let facts = project.facts {
            parts.append("\(UnbinL10n.displayFormat(facts.format)), \(facts.architectures.joined(separator: ", "))")
        }
        if missing { parts.append(UnbinL10n.t("Missing file", "文件缺失")) }
        parts.append(UnbinL10n.formatDateTimeShort(project.updatedAt))
        let unresolved = project.evidence.filter { $0.kind == .unresolved }.count
        if unresolved > 0 { parts.append(UnbinL10n.t("\(unresolved) warnings", "\(unresolved) 项警告")) }
        return parts.joined(separator: ", ")
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label(UnbinL10n.t("No Projects", "无项目"), systemImage: "clock")
        } actions: {
            Button { onImport() } label: {
                Image(systemName: "plus")
                    .font(.system(size: 13, weight: .semibold))
                    .frame(width: 32, height: 32)
            }
            .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
            .tint(Palette.accent)
            .help(UnbinL10n.t("Import", "导入"))
            .accessibilityLabel(UnbinL10n.t("Choose File", "选择文件"))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder
    private func contextMenu(_ project: StudyProject) -> some View {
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

    private static func missingSourceIDs(_ projects: [StudyProject]) -> Set<String> {
        let fileManager = FileManager.default
        return Set(projects.filter { !fileManager.fileExists(atPath: $0.sourcePath) }.map(\.id))
    }
}
