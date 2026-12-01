import SwiftUI

struct WorkbenchCommandActions {
    var jumpToFunction: () -> Void
    var revealEvidence: () -> Void
    var navigateBack: () -> Void
    var navigateForward: () -> Void
    var canNavigateBack: Bool
    var canNavigateForward: Bool
    var toggleWrap: () -> Void
    var toggleNavigator: () -> Void
    var toggleInspector: () -> Void
    var toggleConsole: () -> Void
}

struct WorkbenchCommandActionsKey: FocusedValueKey {
    typealias Value = WorkbenchCommandActions
}

extension FocusedValues {
    var workbenchCommandActions: WorkbenchCommandActions? {
        get { self[WorkbenchCommandActionsKey.self] }
        set { self[WorkbenchCommandActionsKey.self] = newValue }
    }
}

/// Application sidebar: the three permanent destinations, with Settings pinned to the
/// bottom so it never scrolls away with the main list.
struct UnbinSidebarView: View {
    @Binding var selection: HomeSection?
    let onSettings: () -> Void

    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hoveredItem: HomeSection?
    @State private var hoveredSettings = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(spacing: 2) {
                ForEach(HomeSection.sidebarCases) { item in
                    sidebarRow(item)
                }
            }
            .padding(.horizontal, 8)
            .padding(.top, 10)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)

            Hairline()
            settingsRow
        }
        .background(Palette.sidebar)
        .accessibilityIdentifier("unbin.sidebar")
    }

    private func sidebarRow(_ item: HomeSection) -> some View {
        let isSelected = selection == item
        let isHovered = hoveredItem == item

        return Button {
            selection = item
        } label: {
            HStack(spacing: 9) {
                Image(systemName: item.symbol)
                    .font(.system(size: 13, weight: isSelected ? .medium : .regular))
                    .foregroundStyle(isSelected ? Palette.ink : Palette.secondaryText)
                    .frame(width: 18, alignment: .center)

                Text(item.title)
                    .font(RevoType.body(13).weight(isSelected ? .medium : .regular))
                    .foregroundStyle(isSelected ? Palette.ink : Palette.secondaryText)

                Spacer(minLength: 0)
            }
            .padding(.horizontal, 10)
            .frame(height: 30)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(isSelected ? Palette.raisedSurface : (isHovered ? Palette.surface.opacity(0.6) : Color.clear))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(isSelected ? Palette.line : Color.clear, lineWidth: 0.75)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            hoveredItem = hovering ? item : (hoveredItem == item ? nil : hoveredItem)
        }
        .accessibilityLabel(item.title)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private var settingsRow: some View {
        Button {
            onSettings()
        } label: {
            HStack(spacing: 9) {
                Image(systemName: "gearshape")
                    .font(.system(size: 13))
                    .foregroundStyle(hoveredSettings ? Palette.ink : Palette.secondaryText)
                    .frame(width: 18, alignment: .center)
                Text(UnbinL10n.t("Settings", "设置"))
                    .font(RevoType.body(13))
                    .foregroundStyle(hoveredSettings ? Palette.ink : Palette.secondaryText)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 10)
            .frame(height: 30)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(hoveredSettings ? Palette.surface.opacity(0.7) : Color.clear)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            hoveredSettings = hovering
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .help(UnbinL10n.t("Settings (⌘,)", "设置 (⌘,)"))
        .accessibilityLabel(UnbinL10n.t("Settings", "设置"))
    }
}

/// Thin global status strip shared by the home surfaces. Clickable environment detail popover.
struct UnbinStatusBarView: View {
    let projects: [StudyProject]

    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue
    @State private var ghidraLoaded = false
    @State private var ghidraIssue: String?
    @State private var ghidraPath: String?
    @State private var javaPath: String?
    @State private var z3Loaded = false
    @State private var z3Issue: String?
    @State private var showEnvironmentPopover = false

    private static let height: CGFloat = 26

    var body: some View {
        HStack(spacing: 12) {
            HStack(spacing: 5) {
                Image(systemName: "folder")
                    .font(.system(size: 10))
                    .foregroundStyle(Palette.secondaryText)
                Text(UnbinL10n.projectCount(projects.count))
                    .font(RevoType.caption(10.5).weight(.medium))
                    .monospacedDigit()
                    .foregroundStyle(Palette.secondaryText)
            }
            .help(UnbinL10n.t("\(projects.count) local projects", "共 \(projects.count) 个项目"))

            Rectangle()
                .fill(Palette.line)
                .frame(width: 1, height: 11)

            Button {
                showEnvironmentPopover.toggle()
            } label: {
                Text(UnbinL10n.t("Toolchain", "工具链"))
                    .font(RevoType.caption(10.5))
                    .foregroundStyle(Palette.secondaryText)
            }
            .buttonStyle(.plain)
            .help(UnbinL10n.t("Toolchain status", "工具链状态"))
            .popover(isPresented: $showEnvironmentPopover, arrowEdge: .top) {
                environmentDetailPopover
            }

            if let storeError = ProjectStore.shared.initializationError {
                HStack(spacing: 4) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 10))
                    Text(UnbinL10n.t("DB Error", "数据库异常"))
                    EngineIssueHoverInfoBadge(
                        detail: storeError.errorDescription ?? UnbinL10n.t("Database init failed.", "数据库初始化失败。"),
                        tint: Palette.error,
                        edge: .top
                    )
                }
                .foregroundStyle(Palette.error)
            }

            Spacer(minLength: 8)

            if ghidraLoaded {
                statusDotLabel("Ghidra", issue: ghidraIssue,
                               okText: UnbinL10n.t("OK", "可用"),
                               badText: UnbinL10n.t("Error", "异常")) {
                    showEnvironmentPopover.toggle()
                }
            }

            if z3Loaded {
                statusDotLabel("Z3", issue: z3Issue,
                               okText: UnbinL10n.t("OK", "可用"),
                               badText: UnbinL10n.t("Missing", "未安装")) {
                    showEnvironmentPopover.toggle()
                }
            }
        }
        .font(RevoType.caption(10.5))
        .foregroundStyle(Palette.secondaryText)
        .lineLimit(1)
        .padding(.horizontal, 14)
        .frame(height: Self.height)
        .background(Palette.sidebar)
        .overlay(alignment: .top) { Hairline() }
        .task {
            guard !ghidraLoaded || !z3Loaded else { return }
            async let ghidraDiag = Task.detached(priority: .utility) { () -> (String?, String?, String?) in
                let cfg = GhidraAdapter.configuration()
                return (GhidraAdapter.diagnosticIssue(), cfg?.headless.path, cfg?.javaHome.path)
            }.value
            async let z3 = Task.detached(priority: .utility) {
                Z3ConstraintSolver.diagnosticIssue()
            }.value
            let (gIssue, gPath, jPath) = await ghidraDiag
            ghidraIssue = gIssue
            ghidraPath = gPath
            javaPath = jPath
            ghidraLoaded = true
            z3Issue = await z3
            z3Loaded = true
        }
        .accessibilityIdentifier("unbin.statusbar")
    }

    private func statusDotLabel(_ name: String, issue: String?, okText: String, badText: String, onTap: @escaping () -> Void) -> some View {
        let ok = issue == nil
        return HStack(spacing: 4) {
            Button(action: onTap) {
                HStack(spacing: 4) {
                    Circle()
                        .fill(ok ? Palette.success : Palette.warning)
                        .frame(width: 6, height: 6)
                    Text("\(name) \(ok ? okText : badText)")
                        .font(RevoType.mono(10.5))
                        .foregroundStyle(ok ? Palette.secondaryText : Palette.warning)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if let issue {
                EngineIssueHoverInfoBadge(detail: issue, tint: Palette.warning, edge: .top)
            }
        }
        .help(ok ? UnbinL10n.t("\(name) ready", "\(name) 可用") : "")
    }

    private var environmentDetailPopover: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(UnbinL10n.t("Local Toolchain", "本机工具链"))
                .font(RevoType.section(12.5))
                .foregroundStyle(Palette.ink)

            Hairline()

            envRow(
                name: "Ghidra Headless",
                status: ghidraIssue == nil ? UnbinL10n.t("OK", "可用") : UnbinL10n.t("Unavailable", "不可用"),
                ok: ghidraIssue == nil,
                detail: ghidraPath ?? ghidraIssue ?? UnbinL10n.t("Not found", "未检测到")
            )

            envRow(
                name: "OpenJDK 25",
                status: javaPath != nil ? UnbinL10n.t("OK", "可用") : UnbinL10n.t("Missing", "未检测到"),
                ok: javaPath != nil,
                detail: javaPath ?? UnbinL10n.t("Missing openjdk@25 or UNBIN_JAVA_HOME", "缺少 openjdk@25 或 UNBIN_JAVA_HOME")
            )

            envRow(
                name: "Z3 SMT",
                status: z3Issue == nil ? UnbinL10n.t("OK", "可用") : UnbinL10n.t("Missing", "未安装"),
                ok: z3Issue == nil,
                detail: z3Issue ?? UnbinL10n.t("Ready for Deep mode", "可用于深度约束求解")
            )
        }
        .padding(12)
        .frame(width: 300)
    }

    private func envRow(name: String, status: String, ok: Bool, detail: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Circle()
                    .fill(ok ? Palette.success : Palette.warning)
                    .frame(width: 6, height: 6)
                Text(name)
                    .font(RevoType.body(12).weight(.medium))
                    .foregroundStyle(Palette.ink)
                Spacer()
                Text(status)
                    .font(RevoType.caption(10.5).weight(.medium))
                    .foregroundStyle(ok ? Palette.success : Palette.warning)
            }
            Text(detail)
                .font(RevoType.mono(10))
                .foregroundStyle(Palette.secondaryText)
                .lineLimit(2)
                .textSelection(.enabled)
        }
    }
}
