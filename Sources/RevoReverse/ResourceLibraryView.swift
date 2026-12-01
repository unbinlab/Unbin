import SwiftUI

/// Resource library: aggregated application resource lists that IPA Intake already
/// recorded for each project. It only reads persisted paths — no resource content is
/// opened and no new analysis is run here.
struct ResourceLibraryView: View {
    @Environment(ResearchCoordinator.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue

    @State private var selectedID: String?
    @State private var hoveredID: String?
    @State private var inventories: [String: ResourceInventory] = [:]
    @State private var isPreparing = false
    @State private var expandedCategories: Set<String> = []

    private var candidates: [StudyProject] {
        model.projects
            .filter { $0.facts?.resources.isEmpty == false }
            .sorted { $0.updatedAt > $1.updatedAt }
    }

    private var selectedProject: StudyProject? {
        candidates.first { $0.id == selectedID } ?? candidates.first
    }

    var body: some View {
        Group {
            if candidates.isEmpty {
                emptyState
            } else {
                content
            }
        }
        .background(Palette.canvas)
        .accessibilityIdentifier("unbin.library")
        .task(id: candidates.map(\.id).joined(separator: "|")) {
            await prepareInventories()
        }
        .onChange(of: candidates.count) { _, _ in
            if let selectedProject, selectedID == nil { selectedID = selectedProject.id }
        }
    }

    private var content: some View {
        HSplitView {
            projectPane
                .frame(minWidth: 210, idealWidth: 250, maxWidth: 320)
            detailPane
                .frame(minWidth: 380, maxWidth: .infinity, maxHeight: .infinity)
        }
        .onAppear {
            if selectedID == nil { selectedID = candidates.first?.id }
        }
    }

    // MARK: Project pane

    private var projectPane: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(UnbinL10n.t("Apps", "应用"))
                    .font(RevoType.caption(11).weight(.semibold))
                    .foregroundStyle(Palette.secondaryText)
                Spacer(minLength: 6)
                Text("\(candidates.count)")
                    .font(RevoType.mono(10))
                    .foregroundStyle(Palette.tertiary)
            }
            .padding(.horizontal, 14)
            .frame(height: 36)
            .overlay(alignment: .bottom) { Hairline() }

            List(selection: $selectedID) {
                ForEach(candidates) { project in
                    projectRow(project)
                        .tag(project.id)
                        .listRowInsets(EdgeInsets(top: 3, leading: 8, bottom: 3, trailing: 8))
                        .listRowBackground(rowBackground(project))
                }
            }
            .listStyle(.sidebar)
            .scrollContentBackground(.hidden)
        }
        .background(Palette.sidebar)
    }

    private func rowBackground(_ project: StudyProject) -> Color {
        if hoveredID == project.id { return Palette.surface }
        if selectedProject?.id == project.id { return Palette.accentSubtle }
        return .clear
    }

    private func projectRow(_ project: StudyProject) -> some View {
        let count = inventories[project.id]?.indexedCount ?? project.facts?.resources.count ?? 0
        return HStack(spacing: 8) {
            Text(project.name)
                .font(RevoType.body(12.5))
                .foregroundStyle(Palette.ink)
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer(minLength: 6)
            Text("\(count)")
                .font(RevoType.mono(10))
                .monospacedDigit()
                .foregroundStyle(Palette.muted)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .onHover { hovering in
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.13)) {
                hoveredID = hovering ? project.id : nil
            }
        }
        .accessibilityLabel(UnbinL10n.t("\(project.name), \(count) resources", "\(project.name)，\(count) 项资源"))
    }

    // MARK: Detail pane

    private var detailPane: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let project = selectedProject {
                header(for: project)
                Hairline()
                detail(for: project)
            } else {
                Color.clear
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private func header(for project: StudyProject) -> some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(project.name)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if let bundleID = project.facts?.bundleIdentifier, !bundleID.isEmpty {
                    Text(bundleID)
                        .font(RevoType.mono(10))
                        .foregroundStyle(Palette.muted)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 8)
            if let inventory = inventories[project.id] {
                Text("\(inventory.indexedCount)/\(inventory.sourceCount)")
                    .font(RevoType.mono(11))
                    .monospacedDigit()
                    .foregroundStyle(Palette.muted)
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 14)
    }

    @ViewBuilder
    private func detail(for project: StudyProject) -> some View {
        if let inventory = inventories[project.id] {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if inventory.ignoredUnsafePathCount > 0 {
                        HStack(spacing: 4) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 10))
                            Text(UnbinL10n.t("Skipped \(inventory.ignoredUnsafePathCount)", "跳过 \(inventory.ignoredUnsafePathCount)"))
                                .font(RevoType.mono(10.5))
                        }
                        .foregroundStyle(Palette.warning)
                        .padding(.bottom, 10)
                        .help(UnbinL10n.t("Skipped \(inventory.ignoredUnsafePathCount) unsafe paths", "跳过 \(inventory.ignoredUnsafePathCount) 个不安全路径"))
                    }

                    ForEach(inventory.categories) { category in
                        categoryRow(category)
                        Hairline().padding(.vertical, 2)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 24)
                .padding(.vertical, 14)
            }
        } else if isPreparing {
            ProgressView()
                .controlSize(.small)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ContentUnavailableView(UnbinL10n.t("No Resources", "无资源"), systemImage: "shippingbox")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func categoryRow(_ category: ResourceCategory) -> some View {
        let catTitle = UnbinL10n.displayResourceCategory(category.name)
        return DisclosureGroup(isExpanded: expandedBinding(category)) {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(category.examples, id: \.self) { example in
                    Text(example)
                        .font(RevoType.mono(10))
                        .foregroundStyle(Palette.secondaryText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }
                if category.count > category.examples.count {
                    Text("+\(category.count - category.examples.count)")
                        .font(RevoType.mono(10))
                        .foregroundStyle(Palette.muted)
                }
            }
            .padding(.leading, 4)
            .padding(.vertical, 6)
        } label: {
            HStack(spacing: 8) {
                Image(systemName: "folder")
                    .font(.system(size: 11))
                    .foregroundStyle(Palette.secondaryText)
                    .frame(width: 15)
                Text(catTitle)
                    .font(RevoType.body(12.5))
                    .foregroundStyle(Palette.ink)
                Spacer(minLength: 8)
                Text("\(category.count)")
                    .font(RevoType.mono(10))
                    .foregroundStyle(Palette.muted)
            }
            .frame(minHeight: 30)
            .contentShape(Rectangle())
        }
        .font(RevoType.body(12.5))
        .tint(Palette.secondaryText)
        .padding(.vertical, 2)
        .accessibilityLabel("\(catTitle), \(category.count)")
    }

    /// Categories stay collapsed until the reader asks for them; the map is per category
    /// so opening one never disturbs another.
    private func expandedBinding(_ category: ResourceCategory) -> Binding<Bool> {
        Binding(
            get: { expandedCategories.contains(categoryKey(category)) },
            set: { expanded in
                if expanded {
                    expandedCategories.insert(categoryKey(category))
                } else {
                    expandedCategories.remove(categoryKey(category))
                }
            }
        )
    }

    private func categoryKey(_ category: ResourceCategory) -> String {
        "\(selectedProject?.id ?? "")|\(category.name)"
    }

    // MARK: Empty state

    private var emptyState: some View {
        ContentUnavailableView(UnbinL10n.t("No Resources", "无资源"), systemImage: "shippingbox")
    }

    private func prepareInventories() async {
        let sources: [(String, FileFacts)] = candidates.compactMap { project in
            project.facts.map { (project.id, $0) }
        }
        guard !sources.isEmpty else {
            inventories = [:]
            return
        }
        isPreparing = true
        defer { isPreparing = false }
        let prepared = await Task.detached(priority: .utility) {
            var map: [String: ResourceInventory] = [:]
            for (id, facts) in sources {
                if let inventory = try? ResourceDiscoverySkill.inspect(facts) {
                    map[id] = inventory
                }
            }
            return map
        }.value
        inventories = prepared
    }
}
