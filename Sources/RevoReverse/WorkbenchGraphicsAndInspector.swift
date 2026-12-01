import SwiftUI
import AppKit

/// Xcode 26 Liquid Glass icon-only tab bar for Navigator and Inspector headers.
struct WorkbenchIconTabBar<Item: Hashable>: View {
    struct Tab: Identifiable {
        let id: Item
        let symbol: String
        let title: String
    }

    let label: String
    let tabs: [Tab]
    @Binding var selection: Item

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Namespace private var activeTabNS

    var body: some View {
        HStack(spacing: 2) {
            ForEach(tabs) { tab in
                let isSelected = selection == tab.id
                Button {
                    withAnimation(reduceMotion ? nil : .spring(response: 0.14, dampingFraction: 0.86)) {
                        selection = tab.id
                    }
                } label: {
                    Image(systemName: tab.symbol)
                        .font(.system(size: 12, weight: isSelected ? .semibold : .regular))
                        .foregroundStyle(isSelected ? Palette.accent : Palette.secondaryText)
                        .frame(maxWidth: .infinity)
                        .frame(height: 24)
                        .background {
                            if isSelected {
                                Capsule(style: .continuous)
                                    .fill(Palette.surface.opacity(0.92))
                                    .overlay(
                                        Capsule(style: .continuous)
                                            .strokeBorder(Palette.line.opacity(0.85), lineWidth: 0.75)
                                    )
                                    .matchedGeometryEffect(id: "icon-tab-active", in: activeTabNS)
                            }
                        }
                        .contentShape(Capsule(style: .continuous))
                }
                .buttonStyle(.plain)
                .help(tab.title)
                .accessibilityLabel(tab.title)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(3)
        .liquidGlassCapsule()
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .frame(height: 40)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(label)
    }
}

/// Lightweight flat tab bar retained for secondary views.
struct WorkbenchQuietTabBar<Item: Hashable>: View {
    struct Tab: Identifiable {
        let id: Item
        let title: String
    }

    let label: String
    let tabs: [Tab]
    @Binding var selection: Item

    var body: some View {
        HStack(spacing: 0) {
            ForEach(tabs) { tab in
                let isSelected = selection == tab.id
                Button {
                    selection = tab.id
                } label: {
                    VStack(spacing: 0) {
                        Spacer(minLength: 0)
                        Text(tab.title)
                            .font(RevoType.caption(11.5).weight(isSelected ? .semibold : .regular))
                            .foregroundStyle(isSelected ? Palette.ink : Palette.muted)
                            .lineLimit(1)
                        Spacer(minLength: 0)
                        Rectangle()
                            .fill(isSelected ? Palette.accent : Color.clear)
                            .frame(height: 2)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(tab.title)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(.horizontal, 6)
        .frame(height: 33)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(label)
    }
}

enum WorkbenchInspectorTab: String, CaseIterable, Identifiable {
    case status = "分析状态"
    case evidence = "函数证据"
    case calls = "调用关系"
    case target = "目标信息"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .status: return UnbinL10n.t("Status", "分析状态")
        case .evidence: return UnbinL10n.t("Evidence", "函数证据")
        case .calls: return UnbinL10n.t("Calls", "调用关系")
        case .target: return UnbinL10n.t("Target", "目标信息")
        }
    }
}

enum WorkbenchFunctionSort: String, CaseIterable, Identifiable {
    case priority = "优先级"
    case address = "地址"
    case size = "大小"
    case name = "名称"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .priority: return UnbinL10n.t("Priority", "优先级")
        case .address: return UnbinL10n.t("Address", "地址")
        case .size: return UnbinL10n.t("Size", "大小")
        case .name: return UnbinL10n.t("Name", "名称")
        }
    }
}

enum WorkbenchFunctionScope: String, CaseIterable, Identifiable {
    case all = "全部"
    case nonThunk = "非桩函数"
    case withFindings = "含证据/异常"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: return UnbinL10n.t("All", "全部")
        case .nonThunk: return UnbinL10n.t("Non-Thunk", "非桩函数")
        case .withFindings: return UnbinL10n.t("Findings", "含证据/异常")
        }
    }
}

struct WorkbenchStageTimingItem: Identifiable {
    let id: String
    let title: String
    let isCompleted: Bool
    let isActive: Bool
    let isBlocked: Bool
    let durationLabel: String?
}

enum WorkbenchStageTimelineBuilder {
    static func build(for project: StudyProject) -> [WorkbenchStageTimingItem] {
        let done = Set(project.completedStages)
        let sortedEv = project.evidence.sorted { $0.timestamp < $1.timestamp }
        let importTime = sortedEv.first?.timestamp ?? project.createdAt

        func timestampMatching(_ keywords: [String]) -> Date? {
            sortedEv.first { ev in
                keywords.contains { kw in
                    ev.title.localizedCaseInsensitiveContains(kw) || ev.source.localizedCaseInsensitiveContains(kw)
                }
            }?.timestamp
        }

        let intakeDone = project.facts != nil || done.contains(where: { $0.hasPrefix("Skill：") })
        let envDone = done.contains("执行环境评估")
        let ghidraDone = done.contains("Ghidra 反编译")
        let ghidraBlocked = done.contains("Ghidra 分析阻断")
        let rankDone = done.contains("函数优先级")
        let graphDone = done.contains("静态调用图")

        let tIntake = timestampMatching(["文件检查完成", "架构路线已识别"])
        let tEnv = timestampMatching(["静态分析环境", "执行环境"])
        let tGhidra = timestampMatching(["Ghidra 函数恢复完成", "Ghidra 分析"])
        let tRank = timestampMatching(["函数检查顺序", "函数复核优先级"])
        let tGraph = timestampMatching(["静态调用图"])

        func fmtDelta(from start: Date?, to end: Date?) -> String? {
            guard let start, let end else { return nil }
            let sec = max(0, end.timeIntervalSince(start))
            if sec < 0.05 { return "<0.1s" }
            if sec < 60 { return String(format: "%.1fs", sec) }
            let mins = Int(sec) / 60
            let rem = Int(sec) % 60
            return "\(mins)m\(rem)s"
        }

        let completionFlags = [intakeDone, envDone, ghidraDone, rankDone, graphDone]
        let activeIdx: Int? = {
            guard project.state == .running || project.state == .paused else { return nil }
            return completionFlags.firstIndex(of: false)
        }()

        var items: [WorkbenchStageTimingItem] = [
            WorkbenchStageTimingItem(
                id: "intake",
                title: UnbinL10n.t("Inspect", "结构检查"),
                isCompleted: intakeDone,
                isActive: activeIdx == 0,
                isBlocked: false,
                durationLabel: intakeDone ? fmtDelta(from: importTime, to: tIntake) : nil
            ),
            WorkbenchStageTimingItem(
                id: "env",
                title: UnbinL10n.t("Toolchain", "环境评估"),
                isCompleted: envDone,
                isActive: activeIdx == 1,
                isBlocked: false,
                durationLabel: envDone ? fmtDelta(from: tIntake ?? importTime, to: tEnv) : nil
            ),
            WorkbenchStageTimingItem(
                id: "ghidra",
                title: UnbinL10n.t("Ghidra", "Ghidra 反编译"),
                isCompleted: ghidraDone,
                isActive: activeIdx == 2,
                isBlocked: ghidraBlocked,
                durationLabel: ghidraDone ? fmtDelta(from: tEnv ?? tIntake ?? importTime, to: tGhidra) : nil
            ),
            WorkbenchStageTimingItem(
                id: "rank",
                title: UnbinL10n.t("Rank", "优先级排序"),
                isCompleted: rankDone,
                isActive: activeIdx == 3,
                isBlocked: false,
                durationLabel: rankDone ? fmtDelta(from: tGhidra, to: tRank) : nil
            ),
            WorkbenchStageTimingItem(
                id: "callgraph",
                title: UnbinL10n.t("Call Graph", "静态调用图"),
                isCompleted: graphDone,
                isActive: activeIdx == 4,
                isBlocked: false,
                durationLabel: graphDone ? fmtDelta(from: tRank ?? tGhidra, to: tGraph) : nil
            )
        ]

        let aiSucceeded = done.contains("AI 语义恢复")
        let aiFallback = done.contains("AI 语义回退（机器模式）")
        let aiSkipped = done.contains("AI 语义跳过（未授权）")
        let hasInferred = project.evidence.contains { $0.kind == .inferred }
        if aiSucceeded || aiFallback || aiSkipped || hasInferred || project.stage.contains("AI 语义") {
            let tAI = timestampMatching(["AI 函数语义推测", "AI 语义阶段"])
            let title = aiSucceeded || hasInferred
                ? UnbinL10n.t("AI Semantic", "AI 语义恢复")
                : (aiSkipped ? UnbinL10n.t("AI Skipped", "AI 已跳过") : UnbinL10n.t("AI Fallback", "AI 已回退"))
            items.append(WorkbenchStageTimingItem(
                id: "ai-semantic",
                title: title,
                isCompleted: aiSucceeded || hasInferred,
                isActive: project.stage.contains("AI 语义"),
                isBlocked: aiFallback || aiSkipped,
                durationLabel: fmtDelta(from: tGraph ?? tRank ?? tGhidra, to: tAI)
            ))
        }

        let sourceDone = done.contains("候选源码工程")
            || project.evidence.contains(where: { $0.title.contains("独立可编译源码工程重建") })
        if sourceDone || project.stage.contains("候选源码") {
            let tSource = timestampMatching(["独立可编译源码工程重建"])
            items.append(WorkbenchStageTimingItem(
                id: "source-project",
                title: UnbinL10n.t("Source Project", "候选源码工程"),
                isCompleted: sourceDone,
                isActive: project.stage.contains("候选源码"),
                isBlocked: false,
                durationLabel: fmtDelta(from: tGraph ?? tGhidra, to: tSource)
            ))
        }

        let behaviorDone = done.contains("有界行为校验")
            || project.evidence.contains(where: { $0.title.contains("独立恢复工程行为对照观察") })
        if behaviorDone {
            let tBehavior = timestampMatching(["独立恢复工程行为对照观察"])
            items.append(WorkbenchStageTimingItem(
                id: "bounded-behavior",
                title: UnbinL10n.t("Behavior Check", "有界行为校验"),
                isCompleted: true,
                isActive: false,
                isBlocked: false,
                durationLabel: fmtDelta(from: tGraph ?? tGhidra, to: tBehavior)
            ))
        }

        return items
    }
}

/// Full-width task banner shown ONLY when `project.state != .completed` (queued, running,
/// paused, failed, or cancelled) — i.e., when status directly changes the user's next action.
struct WorkbenchTaskStateBanner: View {
    let project: StudyProject
    let isActiveWorker: Bool
    let isAnotherProjectRunning: Bool
    let isPausing: Bool
    let isCancelling: Bool
    let stageElapsed: String
    let onStartOrResume: () -> Void
    let onPause: () -> Void
    let onCancel: () -> Void
    let onReanalyzeSample: () -> Void
    let onImportNew: () -> Void
    let onOpenConsole: () -> Void

    private var stages: [WorkbenchStageTimingItem] {
        WorkbenchStageTimelineBuilder.build(for: project)
    }

    private var sourceFileExists: Bool {
        FileManager.default.fileExists(atPath: project.sourcePath)
    }

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: TaskStateUI.symbol(project.state))
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(TaskStateUI.color(project.state))

            Text(headlineText)
                .font(RevoType.caption(11.5).weight(.medium))
                .foregroundStyle(project.state == .failed ? Palette.error : Palette.ink)
                .lineLimit(1)
                .truncationMode(.tail)

            if project.state == .running {
                Text(stageElapsed)
                    .font(RevoType.mono(10.5))
                    .monospacedDigit()
                    .foregroundStyle(Palette.accent)
            }

            Spacer(minLength: 8)

            actionButtons
        }
        .padding(.horizontal, 12)
        .frame(height: 34)
        .background(Palette.sidebar)
        .overlay(alignment: .bottom) { Hairline() }
        .accessibilityElement(children: .contain)
    }

    private var headlineText: String {
        if isActiveWorker && isCancelling { return UnbinL10n.t("Cancelling…", "正在取消…") }
        if isActiveWorker && isPausing { return UnbinL10n.t("Pausing…", "正在暂停…") }
        return switch project.state {
        case .queued:
            project.facts == nil ? UnbinL10n.t("Inspecting file…", "正在检查文件…") : UnbinL10n.t("Ready to analyze", "等待开始分析")
        case .running:
            UnbinL10n.displayStage(project.stage)
        case .paused:
            UnbinL10n.t("Paused", "已暂停")
        case .failed:
            UnbinL10n.t("Failed", "分析中断")
        case .cancelled:
            UnbinL10n.t("Cancelled", "已取消")
        case .completed:
            UnbinL10n.t("Completed", "分析完成")
        }
    }

    @ViewBuilder
    private var actionButtons: some View {
        switch project.state {
        case .queued:
            if project.facts != nil {
                Button(action: onStartOrResume) {
                    Label(UnbinL10n.t("Start Analysis", "开始分析"), systemImage: "play.fill")
                        .font(.system(size: 12, weight: .semibold))
                }
                .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                .tint(Palette.accent)
                .controlSize(.regular)
                .disabled(isAnotherProjectRunning)
                .accessibilityLabel(UnbinL10n.t("Start local analysis", "开始本机分析"))
            }
        case .running:
            HStack(spacing: 6) {
                Button(UnbinL10n.t("Output", "查看输出"), action: onOpenConsole)
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.small)
                Button(action: onPause) {
                    Label(UnbinL10n.t("Pause", "暂停"), systemImage: "pause.fill")
                }
                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                .controlSize(.small)
                .disabled(isPausing || isCancelling)
                .accessibilityLabel(UnbinL10n.t("Pause analysis", "暂停分析"))

                Button(role: .destructive, action: onCancel) {
                    Label(UnbinL10n.t("Cancel", "取消"), systemImage: "stop.fill")
                }
                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                .controlSize(.small)
                .disabled(isCancelling)
                .accessibilityLabel(UnbinL10n.t("Cancel analysis", "取消分析"))
            }
        case .paused:
            HStack(spacing: 6) {
                Button(action: onStartOrResume) {
                    Label(UnbinL10n.t("Resume", "继续分析"), systemImage: "play.fill")
                }
                .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                .tint(Palette.accent)
                .controlSize(.small)
                .disabled(isAnotherProjectRunning)
                .accessibilityLabel(UnbinL10n.t("Resume analysis", "继续分析"))

                Button(UnbinL10n.t("Cancel", "取消"), role: .destructive, action: onCancel)
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.small)
                    .accessibilityLabel(UnbinL10n.t("Cancel analysis", "取消分析"))
            }
        case .failed:
            HStack(spacing: 6) {
                Button(UnbinL10n.t("Diagnostics", "查看诊断"), action: onOpenConsole)
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.small)
                Button(action: onStartOrResume) {
                    Label(UnbinL10n.t("Retry", "重试分析"), systemImage: "arrow.clockwise")
                }
                .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                .tint(Palette.accent)
                .controlSize(.small)
                .disabled(isAnotherProjectRunning)
                .accessibilityLabel(UnbinL10n.t("Resume analysis", "继续分析"))
            }
        case .cancelled:
            HStack(spacing: 6) {
                if sourceFileExists && !isAnotherProjectRunning {
                    Button(action: onReanalyzeSample) {
                        Label(UnbinL10n.t("Re-analyze", "重新分析"), systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                    .tint(Palette.accent)
                    .controlSize(.small)
                    .accessibilityLabel(UnbinL10n.t("Re-analyze sample", "以此样本重新分析"))
                }
                Button(UnbinL10n.t("Import Sample…", "导入新样本…"), action: onImportNew)
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.small)
                    .disabled(isAnotherProjectRunning)
            }
        case .completed:
            EmptyView()
        }
    }
}

/// Interactive 1-hop static call topology (Callers -> Active Function -> Callees).
struct WorkbenchCallGraphDiagram: View {
    let function: GhidraFunction
    let callers: [GhidraFunction]
    let callees: [GhidraFunction]
    let unresolvedCalleeAddresses: [String]
    let annotations: [String: WorkbenchAnnotation]
    let onSelectFunctionOffset: (String, String?) -> Void

    private func displayName(_ fn: GhidraFunction) -> String {
        if let custom = annotations[fn.entryAddress]?.customName, !custom.isEmpty {
            return custom
        }
        return fn.name
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(UnbinL10n.t("Call Topology", "直接调用拓扑"))
                    .font(RevoType.section(12))
                    .foregroundStyle(Palette.ink)
                Spacer()
                Text(UnbinL10n.t("In \(callers.count) · Out \(callees.count + unresolvedCalleeAddresses.count)", "入 \(callers.count) · 出 \(callees.count + unresolvedCalleeAddresses.count)"))
                    .font(RevoType.mono(10))
                    .monospacedDigit()
                    .foregroundStyle(Palette.muted)
            }

            if callers.isEmpty && callees.isEmpty && unresolvedCalleeAddresses.isEmpty {
                Text(UnbinL10n.t("No direct CALL edges found (leaf or indirect jump).", "未发现直接静态 CALL 边（叶函数或间接跳转）。"))
                    .font(RevoType.caption(11))
                    .foregroundStyle(Palette.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.vertical, 4)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    if !callers.isEmpty {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(UnbinL10n.t("Callers (\(callers.count))", "调用方（\(callers.count)）"))
                                .font(RevoType.caption(10))
                                .foregroundStyle(Palette.muted)
                            ForEach(callers.prefix(12), id: \.imageRelativeOffset) { caller in
                                Button {
                                    onSelectFunctionOffset(caller.imageRelativeOffset, function.name)
                                } label: {
                                    HStack(spacing: 6) {
                                        Image(systemName: "arrow.down.right")
                                            .font(.system(size: 9, weight: .semibold))
                                            .foregroundStyle(Palette.accent)
                                        Text(displayName(caller))
                                            .font(RevoType.mono(10.5))
                                            .foregroundStyle(Palette.ink)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                        Spacer(minLength: 4)
                                        Text(caller.imageRelativeOffset)
                                            .font(RevoType.mono(9.5))
                                            .foregroundStyle(Palette.muted)
                                    }
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 4)
                                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 4))
                                    .overlay(RoundedRectangle(cornerRadius: 4).strokeBorder(Palette.line, lineWidth: 1))
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(UnbinL10n.t("Jump to caller \(displayName(caller))", "跳转到调用方 \(displayName(caller))"))
                            }
                            if callers.count > 12 {
                                Text(UnbinL10n.t("+\(callers.count - 12) more callers", "另有 \(callers.count - 12) 个调用方"))
                                    .font(RevoType.caption(9.5))
                                    .foregroundStyle(Palette.muted)
                            }
                        }

                        HStack {
                            Spacer()
                            Image(systemName: "arrow.down")
                                .font(.system(size: 9.5, weight: .semibold))
                                .foregroundStyle(Palette.muted)
                            Spacer()
                        }
                    }

                    HStack(spacing: 6) {
                        Image(systemName: "function")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(Palette.accent)
                        Text(displayName(function))
                            .font(RevoType.mono(11).weight(.semibold))
                            .foregroundStyle(Palette.ink)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer(minLength: 4)
                        Text(function.imageRelativeOffset)
                            .font(RevoType.mono(10))
                            .foregroundStyle(Palette.accent)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5.5)
                    .background(Palette.selectionFill, in: RoundedRectangle(cornerRadius: 5))
                    .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Palette.accent, lineWidth: 1))

                    if !callees.isEmpty || !unresolvedCalleeAddresses.isEmpty {
                        HStack {
                            Spacer()
                            Image(systemName: "arrow.down")
                                .font(.system(size: 9.5, weight: .semibold))
                                .foregroundStyle(Palette.muted)
                            Spacer()
                        }

                        VStack(alignment: .leading, spacing: 3) {
                            Text(UnbinL10n.t("Callees (\(callees.count + unresolvedCalleeAddresses.count))", "被调函数（\(callees.count + unresolvedCalleeAddresses.count)）"))
                                .font(RevoType.caption(10))
                                .foregroundStyle(Palette.muted)
                            ForEach(callees.prefix(14), id: \.imageRelativeOffset) { callee in
                                Button {
                                    onSelectFunctionOffset(callee.imageRelativeOffset, nil)
                                } label: {
                                    HStack(spacing: 6) {
                                        Image(systemName: "arrow.turn.down.right")
                                            .font(.system(size: 9, weight: .semibold))
                                            .foregroundStyle(Palette.secondaryText)
                                        Text(displayName(callee))
                                            .font(RevoType.mono(10.5))
                                            .foregroundStyle(Palette.ink)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                        if callee.thunk {
                                            Text(UnbinL10n.t("Thunk", "桩"))
                                                .font(RevoType.caption(8.5))
                                                .foregroundStyle(Palette.muted)
                                                .padding(.horizontal, 4)
                                                .padding(.vertical, 0.5)
                                                .background(Palette.sidebar, in: RoundedRectangle(cornerRadius: 3))
                                        }
                                        Spacer(minLength: 4)
                                        Text(callee.imageRelativeOffset)
                                            .font(RevoType.mono(9.5))
                                            .foregroundStyle(Palette.muted)
                                    }
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 4)
                                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 4))
                                    .overlay(RoundedRectangle(cornerRadius: 4).strokeBorder(Palette.line, lineWidth: 1))
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(UnbinL10n.t("Jump to callee \(displayName(callee))", "跳转到被调函数 \(displayName(callee))"))
                            }
                            if callees.count > 14 {
                                Text(UnbinL10n.t("+\(callees.count - 14) more callees", "另有 \(callees.count - 14) 个被调函数"))
                                    .font(RevoType.caption(9.5))
                                    .foregroundStyle(Palette.muted)
                            }
                            if !unresolvedCalleeAddresses.isEmpty {
                                Text(UnbinL10n.t("+\(unresolvedCalleeAddresses.count) unresolved (\(unresolvedCalleeAddresses.prefix(2).joined(separator: ", ")))", "另有 \(unresolvedCalleeAddresses.count) 个未解析地址（\(unresolvedCalleeAddresses.prefix(2).joined(separator: ", "))）"))
                                    .font(RevoType.caption(9.5))
                                    .foregroundStyle(Palette.muted)
                                    .lineLimit(2)
                            }
                        }
                    }
                }
            }
        }
    }
}

// MARK: - Strict Function-Scoped Evidence Model & Jump Actions

enum WorkbenchEvidenceJumpAction: Equatable {
    case highlightInCode(term: String)
    case jumpToFunction(offset: String, highlightCallTarget: String?)
    case openProjectFile(suffix: String, searchTerm: String?)
    case openRawFunctionSource(entryAddress: String, offset: String)
    case openMermaid(title: String, content: String)
    case openConsole
    case switchToCallsTab
}

struct WorkbenchFunctionEvidenceRow: Identifiable {
    let id: String
    let kind: EvidenceKind
    let category: String
    let summary: String
    let location: String
    let sourceLabel: String
    let jumpAction: WorkbenchEvidenceJumpAction
    var secondaryLabel: String? = nil
    var secondaryAction: WorkbenchEvidenceJumpAction? = nil
}

enum WorkbenchFunctionEvidenceBuilder {
    private static let projectWideBatchSources: [String] = [
        "function prioritization",
        "call-graph-analysis",
        "mach-o-metadata",
        "objc-metadata-recovery",
        "binary-architecture-detection",
        "encryption-inspection",
        "dependency-analysis",
        "用户选择的文件",
        "本机组件检查"
    ]

    private static let projectWideBatchTitles: [String] = [
        "函数检查顺序",
        "函数复核优先级",
        "静态调用图",
        "文件已导入",
        "静态分析环境",
        "架构路线已识别",
        "文件检查完成",
        "元数据恢复完成",
        "Ghidra 函数恢复完成"
    ]

    static func isProjectWideRecord(_ ev: Evidence) -> Bool {
        let lowerSource = ev.source.lowercased()
        if projectWideBatchSources.contains(where: { lowerSource.contains($0.lowercased()) }) {
            return true
        }
        return projectWideBatchTitles.contains(where: { ev.title.localizedCaseInsensitiveContains($0) })
    }

    /// Builds ONLY evidence rows genuinely scoped to `function`. Never includes
    /// project-wide prioritization score dumps or unrelated binary intake records.
    static func build(
        for function: GhidraFunction,
        project: StudyProject,
        browserData: GhidraBrowserData?,
        artifacts: AnalysisArtifacts?,
        proposals: [WorkbenchReviewProposal],
        annotations: [String: WorkbenchAnnotation]
    ) -> [WorkbenchFunctionEvidenceRow] {
        var rows: [WorkbenchFunctionEvidenceRow] = []

        func displayName(_ fn: GhidraFunction) -> String {
            if let custom = annotations[fn.entryAddress]?.customName, !custom.isEmpty {
                return custom
            }
            return fn.name
        }

        // 1. Decompilation failure / fatal warning on this specific function
        if function.decompilationStatus != "decompiled" || function.pseudocode.isEmpty {
            rows.append(WorkbenchFunctionEvidenceRow(
                id: "decomp-status-\(function.entryAddress)",
                kind: .unresolved,
                category: UnbinL10n.t("Incomplete Decompilation", "反编译不完整"),
                summary: UnbinL10n.t("Ghidra status \(function.decompilationStatus); partial pseudocode.", "Ghidra 状态为 \(function.decompilationStatus)，未产出完整伪代码。"),
                location: function.imageRelativeOffset,
                sourceLabel: UnbinL10n.t("Tool Log", "查看工具日志"),
                jumpAction: .openConsole,
                secondaryLabel: UnbinL10n.t("Raw JSON", "原始 JSON"),
                secondaryAction: .openRawFunctionSource(entryAddress: function.entryAddress, offset: function.imageRelativeOffset)
            ))
        } else if GhidraQualityAssessment.hasFatalDecompilerWarning(function.pseudocode) {
            rows.append(WorkbenchFunctionEvidenceRow(
                id: "decomp-warn-\(function.entryAddress)",
                kind: .unresolved,
                category: UnbinL10n.t("Decompiler Warning", "反编译告警"),
                summary: UnbinL10n.t("Pseudocode contains unresolved flow or bad instruction markers.", "伪代码含未解控制流或坏指令标记，请结合汇编/JSON 复核。"),
                location: function.imageRelativeOffset,
                sourceLabel: UnbinL10n.t("Locate Warning", "定位告警"),
                jumpAction: .highlightInCode(term: "WARNING"),
                secondaryLabel: UnbinL10n.t("Raw JSON", "原始 JSON"),
                secondaryAction: .openRawFunctionSource(entryAddress: function.entryAddress, offset: function.imageRelativeOffset)
            ))
        }

        // 2. Analytical engine artifacts specifically targeting this function (CEGIS, Z3, Slice, Differential)
        var representedEvidenceIDs = Set<String>()
        if let artifacts {
            let expectedBinaryHashes: Set<String> = Set(
                [project.facts?.executableSHA256, project.facts?.sha256]
                    .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                    .filter { !$0.isEmpty }
            )
            let evidenceByID = Dictionary(
                project.evidence.map { ($0.id, $0) },
                uniquingKeysWith: { first, _ in first }
            )

            for cegis in artifacts.cegis(for: function) {
                let artifactHash = cegis.binarySHA256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let hashMatchesProject = !expectedBinaryHashes.isEmpty
                    && !artifactHash.isEmpty
                    && expectedBinaryHashes.contains(artifactHash)
                let persistedEvidence = evidenceByID[cegis.evidenceID]
                let resolvedKind: EvidenceKind
                if !hashMatchesProject {
                    resolvedKind = .unresolved
                } else if let persistedEvidence, persistedEvidence.kind == .verified {
                    resolvedKind = .verified
                } else {
                    resolvedKind = .derived
                }
                representedEvidenceIDs.insert(cegis.evidenceID)
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "cegis-\(cegis.evidenceID)",
                    kind: resolvedKind,
                    category: UnbinL10n.t("CEGIS Synthesis", "CEGIS 有界合成"),
                    summary: cegis.result.expression.description,
                    location: UnbinL10n.t("Domain [\(cegis.domain.lowerBound), \(cegis.domain.upperBound)]", "域 [\(cegis.domain.lowerBound), \(cegis.domain.upperBound)]"),
                    sourceLabel: UnbinL10n.t("Synthesis Flow", "合成流程图"),
                    jumpAction: .openMermaid(
                        title: UnbinL10n.t("CEGIS Synthesis · \(function.name)", "CEGIS 归纳合成 · \(function.name)"),
                        content: cegis.toMermaid()
                    ),
                    secondaryLabel: UnbinL10n.t("Raw JSON", "原始 JSON"),
                    secondaryAction: .openRawFunctionSource(entryAddress: function.entryAddress, offset: function.imageRelativeOffset)
                ))
            }

            for constraint in artifacts.constraints(for: function) {
                representedEvidenceIDs.insert(constraint.evidenceID)
                let cond = constraint.execution.extracted.sourceCondition
                let summary: String
                if let sol = constraint.execution.solution {
                    let inputs = sol.inputs.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }.joined(separator: ", ")
                    summary = UnbinL10n.t("SAT (\(inputs.isEmpty ? "reachable" : inputs)) · \(cond)", "SAT (\(inputs.isEmpty ? "可达" : inputs)) · 条件 \(cond)")
                } else {
                    summary = UnbinL10n.t("UNSAT (bounded) · \(cond)", "UNSAT（有界域无解）· 条件 \(cond)")
                }
                let searchToken = cond.split(whereSeparator: { $0 == "(" || $0 == ")" || $0 == " " }).first.map(String.init) ?? cond
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "z3-\(constraint.evidenceID)",
                    kind: .derived,
                    category: UnbinL10n.t("Z3 Constraint", "Z3 分支约束"),
                    summary: summary,
                    location: "\(function.imageRelativeOffset) #\(constraint.branchIndex)",
                    sourceLabel: UnbinL10n.t("Locate Branch", "定位分支"),
                    jumpAction: .highlightInCode(term: searchToken),
                    secondaryLabel: UnbinL10n.t("Constraint Graph", "约束图"),
                    secondaryAction: .openMermaid(
                        title: UnbinL10n.t("Z3 Constraint · \(function.name)", "Z3 分支约束 · \(function.name)"),
                        content: constraint.toMermaid()
                    )
                ))
            }

            for slice in artifacts.dynamicSlices(for: function) {
                representedEvidenceIDs.insert(slice.expectedEvidenceID)
                let crit = slice.criterionVariable ?? slice.criterionEventID
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "slice-\(slice.expectedEvidenceID)",
                    kind: .derived,
                    category: UnbinL10n.t("P-code Slice", "P-code 因果切片"),
                    summary: UnbinL10n.t("Criterion \(crit) · \(slice.result.includedEvents.count) events", "准则 \(crit) · 纳入 \(slice.result.includedEvents.count) 条依赖事件"),
                    location: function.imageRelativeOffset,
                    sourceLabel: UnbinL10n.t("Slice Flow", "切片流图"),
                    jumpAction: .openMermaid(
                        title: UnbinL10n.t("Causal Slice · \(function.name)", "因果切片 · \(function.name)"),
                        content: slice.toMermaid()
                    )
                ))
            }

            for diff in artifacts.differentials(for: function) {
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "diff-\(diff.experimentID)",
                    kind: .observed,
                    category: UnbinL10n.t("Block Diff", "执行块差分"),
                    summary: UnbinL10n.t("+\(diff.result.addedBasicBlocks.count) / -\(diff.result.removedBasicBlocks.count) blocks", "新增 \(diff.result.addedBasicBlocks.count) 块 / 移除 \(diff.result.removedBasicBlocks.count) 块"),
                    location: function.imageRelativeOffset,
                    sourceLabel: UnbinL10n.t("View Log", "查看日志"),
                    jumpAction: .openConsole
                ))
            }
        }

        // 3. Direct function-bound Evidence rows from project.evidence (e.g. semantic inference / unresolved / custom provenance)
        for ev in project.evidence where !representedEvidenceIDs.contains(ev.id) && !isProjectWideRecord(ev) {
            let matchesOffset: Bool = {
                guard let provOffset = ev.provenance?.imageRelativeOffset else { return false }
                return provOffset.caseInsensitiveCompare(function.imageRelativeOffset) == .orderedSame
                    || provOffset.caseInsensitiveCompare(function.entryAddress) == .orderedSame
            }()
            if matchesOffset {
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "ev-\(ev.id)",
                    kind: ev.kind,
                    category: UnbinL10n.displayEvidenceTitle(ev.title),
                    summary: UnbinL10n.displayEvidenceDetail(ev.detail),
                    location: ev.provenance?.imageRelativeOffset ?? function.imageRelativeOffset,
                    sourceLabel: ev.source.localizedCaseInsensitiveContains("Ghidra") ? UnbinL10n.t("Tool Log", "工具日志") : UnbinL10n.t("Raw Record", "原始记录"),
                    jumpAction: ev.source.localizedCaseInsensitiveContains("Ghidra")
                        ? .openConsole
                        : .openRawFunctionSource(entryAddress: function.entryAddress, offset: function.imageRelativeOffset)
                ))
            }
        }

        // 4. AI Review Proposals targeting this function's entry address
        for proposal in proposals {
            rows.append(WorkbenchFunctionEvidenceRow(
                id: "proposal-\(proposal.id)",
                kind: proposal.evidenceLevel,
                category: UnbinL10n.t("AI Proposal · \(proposal.kind.displayLabel)", "AI 建议 · \(proposal.kind.displayLabel)"),
                summary: proposal.rationale.isEmpty ? proposal.status.displayLabel : proposal.rationale,
                location: function.imageRelativeOffset,
                sourceLabel: UnbinL10n.t("Locate Function", "定位函数"),
                jumpAction: .highlightInCode(term: function.name)
            ))
        }

        // 5. Mach-O / ObjC / Swift / Info.plist / Entitlement links specifically matched to this function
        if let facts = project.facts, let browserData {
            let report = WorkbenchQueryService.correlateMachOEvidence(
                facts: facts,
                analysis: browserData.analysis,
                annotations: annotations
            )
            for link in report.links where link.matchedFunctionAddress.caseInsensitiveCompare(function.entryAddress) == .orderedSame {
                let category: String
                let sourceLabel: String
                let action: WorkbenchEvidenceJumpAction
                switch link.kind {
                case "objc_method":
                    category = UnbinL10n.t("ObjC Method", "ObjC 方法实现")
                    sourceLabel = UnbinL10n.t("Raw JSON", "原始 JSON")
                    action = .openRawFunctionSource(entryAddress: function.entryAddress, offset: function.imageRelativeOffset)
                case "swift_type":
                    category = UnbinL10n.t("Swift Metadata", "Swift 类型元数据")
                    sourceLabel = UnbinL10n.t("Locate Symbol", "定位符号")
                    let short = link.label.split(separator: ".").last.map(String.init) ?? link.label
                    action = .highlightInCode(term: short)
                case "entitlement":
                    category = UnbinL10n.t("Entitlement", "Entitlement 引用")
                    sourceLabel = UnbinL10n.t("Locate Const", "定位常量")
                    action = .highlightInCode(term: link.label)
                case "info_plist":
                    category = UnbinL10n.t("Info.plist", "Info.plist 引用")
                    sourceLabel = UnbinL10n.t("Open Info.plist", "打开 Info.plist")
                    let keyPart = link.label.split(separator: "=").first.map(String.init) ?? link.label
                    action = .openProjectFile(suffix: "Info.plist", searchTerm: keyPart)
                default:
                    category = UnbinL10n.t("Binary Metadata", "二进制元数据")
                    sourceLabel = UnbinL10n.t("Raw JSON", "原始 JSON")
                    action = .openRawFunctionSource(entryAddress: function.entryAddress, offset: function.imageRelativeOffset)
                }
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "macho-\(link.id)",
                    kind: link.kind == "swift_type" ? .derived : .observed,
                    category: category,
                    summary: link.label,
                    location: link.detail,
                    sourceLabel: sourceLabel,
                    jumpAction: action
                ))
            }
        }

        // 6. String literals referenced directly inside this function
        if let strings = browserData?.analysis.strings {
            let matchingStrings = strings.filter { str in
                str.referencingFunctions.contains { $0.caseInsensitiveCompare(function.entryAddress) == .orderedSame }
            }
            for str in matchingStrings.prefix(12) {
                let clean = str.value.replacingOccurrences(of: "\n", with: "\\n")
                let snippet = clean.count > 48 ? String(clean.prefix(48)) + "…" : clean
                let searchKey = String(str.value.split(separator: "\n").first ?? Substring(str.value)).prefix(24)
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "str-\(str.address)",
                    kind: .observed,
                    category: UnbinL10n.t("String Ref", "字符串引用"),
                    summary: "\"\(snippet)\"",
                    location: str.imageRelativeOffset,
                    sourceLabel: UnbinL10n.t("Locate Code", "定位代码"),
                    jumpAction: .highlightInCode(term: String(searchKey))
                ))
            }
        }

        // 7. Direct inbound & outbound static CALL edges (capped cleanly so hubs remain scannable)
        if let browserData {
            let callerEdges = browserData.callers(of: function.imageRelativeOffset)
            let callers = callerEdges.compactMap { browserData.function(at: $0.callerFunctionID) }
            for caller in callers.prefix(6) {
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "caller-\(caller.imageRelativeOffset)",
                    kind: .derived,
                    category: UnbinL10n.t("Incoming Call", "调用入边"),
                    summary: UnbinL10n.t("Called by \(displayName(caller))", "被 \(displayName(caller)) 调用"),
                    location: caller.imageRelativeOffset,
                    sourceLabel: UnbinL10n.t("Go to Caller", "跳至调用方"),
                    jumpAction: .jumpToFunction(offset: caller.imageRelativeOffset, highlightCallTarget: function.name)
                ))
            }
            if callers.count > 6 {
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "caller-more-\(function.entryAddress)",
                    kind: .derived,
                    category: UnbinL10n.t("More Callers", "其余调用入边"),
                    summary: UnbinL10n.t("+\(callers.count - 6) more callers", "另有 \(callers.count - 6) 个函数调用此函数"),
                    location: function.imageRelativeOffset,
                    sourceLabel: UnbinL10n.t("Call Topology", "查看调用拓扑"),
                    jumpAction: .switchToCallsTab
                ))
            }

            let calleeEdges = browserData.callees(of: function.imageRelativeOffset)
            let callees = calleeEdges.compactMap { edge -> GhidraFunction? in
                guard let target = edge.targetFunctionID else { return nil }
                return browserData.function(at: target)
            }
            for callee in callees.prefix(5) {
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "callee-\(callee.imageRelativeOffset)",
                    kind: .derived,
                    category: callee.thunk ? UnbinL10n.t("External Call", "外部符号调用") : UnbinL10n.t("Internal Call", "内部函数调用"),
                    summary: UnbinL10n.t("Calls \(displayName(callee))", "调用 \(displayName(callee))"),
                    location: callee.imageRelativeOffset,
                    sourceLabel: UnbinL10n.t("Locate Call", "定位调用处"),
                    jumpAction: .highlightInCode(term: callee.name.trimmingCharacters(in: CharacterSet(charactersIn: "_"))),
                    secondaryLabel: UnbinL10n.t("Go to Target", "跳至目标"),
                    secondaryAction: .jumpToFunction(offset: callee.imageRelativeOffset, highlightCallTarget: nil)
                ))
            }
            if callees.count > 5 {
                rows.append(WorkbenchFunctionEvidenceRow(
                    id: "callee-more-\(function.entryAddress)",
                    kind: .derived,
                    category: UnbinL10n.t("More Callees", "其余调用出边"),
                    summary: UnbinL10n.t("+\(callees.count - 5) more callees", "另有 \(callees.count - 5) 个被调目标"),
                    location: function.imageRelativeOffset,
                    sourceLabel: UnbinL10n.t("Call Topology", "查看调用拓扑"),
                    jumpAction: .switchToCallsTab
                ))
            }
        }

        return rows
    }
}

/// Right Inspector default view: displays ONLY the active function's evidence rows
/// (type, location, and clickable jump-to-source). Project-wide intake records stay
/// tucked into an explicit secondary sheet button at the bottom.
struct WorkbenchFunctionEvidencePane: View {
    let project: StudyProject
    let selectedFunction: FunctionPriority?
    let rows: [WorkbenchFunctionEvidenceRow]
    let proposals: [WorkbenchReviewProposal]
    let ghidraAnalysis: GhidraResult?
    let onPerformJump: (WorkbenchEvidenceJumpAction) -> Void
    let onOpenProjectPipelineSheet: () -> Void
    let onAcceptProposal: (String) -> Void
    let onRejectProposal: (String) -> Void
    let onUndoProposal: (String) -> Void

    private var attentionCount: Int {
        rows.filter { $0.kind == .inferred || $0.kind == .unresolved }.count
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let selectedFunction {
                let fn = selectedFunction.function
                // Header: explicit function scope + exact count
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(UnbinL10n.t("Function Evidence", "当前函数证据"))
                        .font(RevoType.section(12))
                        .foregroundStyle(Palette.ink)
                    Spacer(minLength: 4)
                    if attentionCount > 0 {
                        Text(UnbinL10n.t("\(attentionCount) to review ·", "\(attentionCount) 待核实 ·"))
                            .font(RevoType.caption(10).weight(.medium))
                            .foregroundStyle(Palette.warning)
                    }
                    Text(UnbinL10n.t("\(rows.count)", "\(rows.count) 项"))
                        .font(RevoType.mono(10))
                        .monospacedDigit()
                        .foregroundStyle(Palette.muted)
                }
                .id("inspector-evidence-top")

                if rows.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(UnbinL10n.t("No function evidence", "暂无函数级证据"))
                            .font(RevoType.caption(11))
                            .foregroundStyle(Palette.secondaryText)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(UnbinL10n.t("Static export · \(fn.imageRelativeOffset) · \(fn.bodyBytes) B", "静态导出 · \(fn.imageRelativeOffset) · \(fn.bodyBytes) B"))
                            .font(RevoType.caption(10.5))
                            .foregroundStyle(Palette.muted)
                            .fixedSize(horizontal: false, vertical: true)
                        Button {
                            onPerformJump(.openRawFunctionSource(entryAddress: fn.entryAddress, offset: fn.imageRelativeOffset))
                        } label: {
                            HStack(spacing: 4) {
                                Text(UnbinL10n.t("View raw functions.json", "查看 functions.json 原始条目"))
                                Image(systemName: "arrow.up.right")
                                    .font(.system(size: 8.5, weight: .semibold))
                            }
                            .font(RevoType.caption(10.5).weight(.medium))
                            .foregroundStyle(Palette.accent)
                        }
                        .buttonStyle(.plain)
                        .padding(.top, 2)
                    }
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                            evidenceRowView(row)
                            if index < rows.count - 1 {
                                Hairline()
                            }
                        }
                    }
                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6))
                    .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))

                    // Raw Ghidra source anchor at bottom of function evidence list
                    HStack(spacing: 6) {
                        Text(UnbinL10n.t("Source: functions.json", "反编译源：functions.json"))
                            .font(RevoType.mono(9.5))
                            .foregroundStyle(Palette.muted)
                        Spacer()
                        Button {
                            onPerformJump(.openRawFunctionSource(entryAddress: fn.entryAddress, offset: fn.imageRelativeOffset))
                        } label: {
                            HStack(spacing: 3) {
                                Text(UnbinL10n.t("Raw JSON", "查看原始 JSON"))
                                Image(systemName: "arrow.up.right")
                                    .font(.system(size: 8, weight: .semibold))
                            }
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.accent)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(UnbinL10n.t("View raw JSON record for function", "查看当前函数原始 JSON 记录"))
                    }
                    .padding(.horizontal, 2)
                }

                // Inline review controls if AI proposals exist for this function (diff + accept/reject/undo)
                if !proposals.isEmpty, ghidraAnalysis != nil {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 5) {
                            Text(UnbinL10n.t("AI Proposals (\(proposals.count))", "AI 建议差异与审阅（\(proposals.count)）"))
                                .font(RevoType.caption(10.5).weight(.semibold))
                                .foregroundStyle(Palette.ink)
                            Spacer()
                            epistemicTag(.inferred)
                        }
                        ForEach(proposals.prefix(6)) { proposal in
                            VStack(alignment: .leading, spacing: 5) {
                                HStack(spacing: 5) {
                                    Text("\(proposal.kind.displayLabel) · \(proposal.status.displayLabel)")
                                        .font(RevoType.caption(10).weight(.semibold))
                                        .foregroundStyle(Palette.ink)
                                    Spacer()
                                    if let modelName = proposal.modelName, !modelName.isEmpty {
                                        Text(modelName)
                                            .font(RevoType.mono(9))
                                            .foregroundStyle(Palette.muted)
                                            .lineLimit(1)
                                    }
                                }
                                let changedLines = proposal.diffLines.filter { $0.kind != .unchanged }
                                if !changedLines.isEmpty {
                                    VStack(alignment: .leading, spacing: 2) {
                                        ForEach(changedLines.prefix(6)) { line in
                                            Text("\(line.prefix) \(line.text)")
                                                .font(RevoType.mono(9.5))
                                                .foregroundStyle(line.kind == .added ? Palette.accent : Palette.secondaryText)
                                                .lineLimit(2)
                                                .textSelection(.enabled)
                                        }
                                    }
                                    .padding(5)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Palette.codeBackground, in: RoundedRectangle(cornerRadius: 4))
                                }
                                HStack(spacing: 6) {
                                    if proposal.status == .pendingReview || proposal.status == .reverted {
                                        Button(UnbinL10n.t("Accept", "接受")) { onAcceptProposal(proposal.id) }
                                            .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                                            .controlSize(.mini)
                                    }
                                    if proposal.status == .pendingReview {
                                        Button(UnbinL10n.t("Reject", "拒绝")) { onRejectProposal(proposal.id) }
                                            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                                            .controlSize(.mini)
                                    }
                                    if proposal.status == .accepted {
                                        Button(UnbinL10n.t("Undo", "撤销")) { onUndoProposal(proposal.id) }
                                            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                                            .controlSize(.mini)
                                    }
                                    Spacer()
                                    if let evID = proposal.citedEvidenceIDs.first {
                                        Text(String(evID.prefix(12)))
                                            .font(RevoType.mono(8.5))
                                            .foregroundStyle(Palette.muted)
                                    }
                                }
                            }
                            .padding(7)
                            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 5))
                            .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Palette.line, lineWidth: 1))
                        }
                    }
                }

                Hairline().padding(.top, 4)

                // Explicit secondary entry for project-wide pipeline logs
                Button(action: onOpenProjectPipelineSheet) {
                    HStack(spacing: 6) {
                        Text(UnbinL10n.t("Project Pipeline Log", "查看项目级流水线记录"))
                            .font(RevoType.caption(10.5))
                            .foregroundStyle(Palette.secondaryText)
                        Spacer()
                        Text(UnbinL10n.t("\(project.evidence.count) total", "全项目 \(project.evidence.count) 条"))
                            .font(RevoType.mono(9.5))
                            .monospacedDigit()
                            .foregroundStyle(Palette.muted)
                        Image(systemName: "chevron.right")
                            .font(.system(size: 8.5, weight: .semibold))
                            .foregroundStyle(Palette.muted)
                    }
                    .padding(.vertical, 4)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(UnbinL10n.t("View \(project.evidence.count) project pipeline evidence items", "查看整个项目的流水线证据记录，共 \(project.evidence.count) 条"))

            } else {
                // Non-function context (e.g. queued binary before Ghidra or viewing Info.plist)
                HStack {
                    Text(UnbinL10n.t("Pipeline Evidence", "项目流水线证据"))
                        .font(RevoType.section(12))
                        .foregroundStyle(Palette.ink)
                    Spacer()
                    Text(UnbinL10n.t("\(project.evidence.count) total", "全项目 \(project.evidence.count) 条"))
                        .font(RevoType.mono(10))
                        .monospacedDigit()
                        .foregroundStyle(Palette.muted)
                }

                if project.evidence.isEmpty {
                    Text(UnbinL10n.t("No evidence recorded yet.", "当前项目尚无证据记录。"))
                        .font(RevoType.caption(11))
                        .foregroundStyle(Palette.secondaryText)
                        .padding(.vertical, 8)
                } else {
                    VStack(alignment: .leading, spacing: 0) {
                        let sorted = project.evidence.sorted { $0.timestamp > $1.timestamp }
                        ForEach(Array(sorted.prefix(12).enumerated()), id: \.element.id) { idx, ev in
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 5) {
                                    epistemicTag(ev.kind)
                                    Text(UnbinL10n.displayEvidenceTitle(ev.title))
                                        .font(RevoType.caption(11).weight(.medium))
                                        .foregroundStyle(Palette.ink)
                                        .lineLimit(1)
                                    Spacer(minLength: 2)
                                }
                                Text(UnbinL10n.displayEvidenceDetail(ev.detail))
                                    .font(RevoType.caption(10))
                                    .foregroundStyle(Palette.secondaryText)
                                    .lineLimit(2)
                                HStack {
                                    Text(UnbinL10n.displayEvidenceSource(ev.source))
                                        .font(RevoType.mono(9))
                                        .foregroundStyle(Palette.muted)
                                        .lineLimit(1)
                                    Spacer()
                                    if let offset = ev.provenance?.imageRelativeOffset {
                                        Button(offset) {
                                            onPerformJump(.jumpToFunction(offset: offset, highlightCallTarget: nil))
                                        }
                                        .buttonStyle(.plain)
                                        .font(RevoType.mono(9.5))
                                        .foregroundStyle(Palette.accent)
                                    }
                                }
                            }
                            .padding(.horizontal, 9)
                            .padding(.vertical, 7)
                            if idx < min(sorted.count, 12) - 1 {
                                Hairline()
                            }
                        }
                    }
                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6))
                    .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))
                }
            }
        }
    }

    private func evidenceRowView(_ row: WorkbenchFunctionEvidenceRow) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 5) {
                epistemicTag(row.kind)
                Text(row.category)
                    .font(RevoType.caption(10.5).weight(.semibold))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                Spacer(minLength: 4)
                Text(row.location)
                    .font(RevoType.mono(9.5))
                    .monospacedDigit()
                    .foregroundStyle(Palette.muted)
                    .lineLimit(1)
            }

            Text(row.summary)
                .font(RevoType.caption(10.5))
                .foregroundStyle(Palette.secondaryText)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)

            HStack(spacing: 8) {
                Button {
                    onPerformJump(row.jumpAction)
                } label: {
                    HStack(spacing: 3) {
                        Text(row.sourceLabel)
                        Image(systemName: "arrow.turn.down.right")
                            .font(.system(size: 8, weight: .semibold))
                    }
                    .font(RevoType.caption(10).weight(.medium))
                    .foregroundStyle(Palette.accent)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("\(row.category)：\(row.sourceLabel)")

                if let secLabel = row.secondaryLabel, let secAction = row.secondaryAction {
                    Button {
                        onPerformJump(secAction)
                    } label: {
                        Text(secLabel)
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.secondaryText)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("\(row.category)：\(secLabel)")
                }

                Spacer(minLength: 0)
            }
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 7.5)
    }

    private func epistemicTag(_ kind: EvidenceKind) -> some View {
        let tint = EvidenceKindUI.color(kind)
        let isProminent = (kind == .verified || kind == .inferred || kind == .unresolved)
        return HStack(spacing: 2.5) {
            Image(systemName: EvidenceKindUI.symbol(kind))
                .font(.system(size: 8, weight: .semibold))
            Text(EvidenceKindUI.shortLabel(kind))
                .font(RevoType.caption(9).weight(.medium))
        }
        .padding(.horizontal, 4.5)
        .padding(.vertical, 1)
        .background(
            isProminent ? tint.opacity(0.14) : Palette.sidebar,
            in: RoundedRectangle(cornerRadius: 3)
        )
        .foregroundStyle(tint)
    }
}

// MARK: - Dedicated Sheets & Popovers (Keeping Secondary Reports Off the Primary Screen)

struct RawFunctionSourceItem: Identifiable {
    let id = UUID()
    let function: GhidraFunction
    let jsonURL: URL
    let rawJSONSlice: String
    let sha256: String
}

struct RawFunctionSourceSheet: View {
    let item: RawFunctionSourceItem
    let onDismiss: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Text(UnbinL10n.t("Raw Record · \(item.function.name)", "原始导出记录 · \(item.function.name)"))
                    .font(RevoType.section(13))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Button(UnbinL10n.t("Copy JSON", "复制 JSON")) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(item.rawJSONSlice, forType: .string)
                }
                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                .controlSize(.small)

                if FileManager.default.fileExists(atPath: item.jsonURL.path) {
                    Button(UnbinL10n.t("Show in Finder", "在 Finder 中显示")) {
                        NSWorkspace.shared.activateFileViewerSelecting([item.jsonURL])
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.small)
                }

                Button(UnbinL10n.t("Back", "返回代码"), action: onDismiss)
                    .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                    .tint(Palette.accent)
                    .controlSize(.small)
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 11)
            .background(Palette.sidebar)

            Hairline()

            CodeEditorView(
                documentID: "raw-json-\(item.function.entryAddress)",
                source: item.rawJSONSlice,
                language: "json",
                searchTerm: item.function.entryAddress,
                searchRequest: 0,
                searchForward: true,
                wrapLines: false
            )
        }
        .frame(minWidth: 720, idealWidth: 780, minHeight: 460, idealHeight: 520)
    }
}

struct FunctionDossierSheet: View {
    let function: GhidraFunction
    let project: StudyProject
    let artifacts: AnalysisArtifacts?
    let onDismiss: () -> Void

    @State private var mode: CodeViewMode = .reconstructed

    private var renderedText: String {
        switch mode {
        case .pseudocode:
            return function.pseudocode
        case .reconstructed:
            return SourceCodeReconstructor.reconstruct(function: function, project: project, artifacts: artifacts)
        case .semantic:
            return SourceCodeReconstructor.semanticSummary(function: function, project: project, artifacts: artifacts)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Text(UnbinL10n.t("Function Dossier · \(function.name)", "完整函数档案 · \(function.name)"))
                    .font(RevoType.section(13))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Picker(UnbinL10n.t("View", "视图"), selection: $mode) {
                    Text(UnbinL10n.t("Dossier", "候选与证据档案")).tag(CodeViewMode.reconstructed)
                    Text(UnbinL10n.t("Semantic", "语义摘要")).tag(CodeViewMode.semantic)
                }
                .pickerStyle(.segmented)
                .controlSize(.small)
                .fixedSize()
                .labelsHidden()

                Button(UnbinL10n.t("Copy", "复制")) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(renderedText, forType: .string)
                }
                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                .controlSize(.small)

                Button(UnbinL10n.t("Close", "关闭"), action: onDismiss)
                    .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                    .tint(Palette.accent)
                    .controlSize(.small)
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(Palette.sidebar)

            Hairline()

            CodeEditorView(
                documentID: "dossier-\(function.entryAddress)-\(mode.rawValue)",
                source: renderedText,
                language: mode.language,
                searchTerm: "",
                searchRequest: 0,
                searchForward: true,
                wrapLines: mode == .semantic
            )
        }
        .frame(minWidth: 760, idealWidth: 840, minHeight: 500, idealHeight: 580)
    }
}

struct ProjectPipelineEvidenceSheet: View {
    let project: StudyProject
    let onJumpToOffset: (String) -> Void
    let onDismiss: () -> Void

    var body: some View {
        let items = project.evidence.sorted { $0.timestamp > $1.timestamp }
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(UnbinL10n.t("Pipeline Log (\(items.count))", "项目流水线记录（\(items.count)）"))
                    .font(RevoType.section(13))
                    .foregroundStyle(Palette.ink)
                Spacer()
                Button(UnbinL10n.t("Close", "关闭"), action: onDismiss)
                    .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                    .tint(Palette.accent)
                    .controlSize(.small)
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 11)
            .background(Palette.sidebar)

            Hairline()

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    if let error = project.error, !error.isEmpty {
                        Label(error, systemImage: "exclamationmark.circle.fill")
                            .font(RevoType.body(12))
                            .foregroundStyle(Palette.error)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.bottom, 8)
                    }
                    if items.isEmpty {
                        Text(UnbinL10n.t("No pipeline records", "暂无流水线记录"))
                            .font(RevoType.body(12))
                            .foregroundStyle(Palette.secondaryText)
                    }
                    ForEach(items) { ev in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Text(EvidenceKindUI.label(ev.kind))
                                    .font(RevoType.caption(9.5).weight(.semibold))
                                    .foregroundStyle(EvidenceKindUI.color(ev.kind))
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background(Palette.sidebar, in: RoundedRectangle(cornerRadius: 3))
                                Text(UnbinL10n.displayEvidenceTitle(ev.title))
                                    .font(RevoType.body(12).weight(.medium))
                                    .foregroundStyle(Palette.ink)
                                Spacer()
                                Text(UnbinL10n.formatTimeStandard(ev.timestamp))
                                    .font(RevoType.mono(9.5))
                                    .foregroundStyle(Palette.muted)
                            }
                            Text(UnbinL10n.displayEvidenceDetail(ev.detail))
                                .font(RevoType.caption(11))
                                .foregroundStyle(Palette.secondaryText)
                                .textSelection(.enabled)
                            HStack {
                                Text(UnbinL10n.t("Source: \(UnbinL10n.displayEvidenceSource(ev.source))", "来源：\(UnbinL10n.displayEvidenceSource(ev.source))"))
                                    .font(RevoType.mono(9.5))
                                    .foregroundStyle(Palette.muted)
                                Spacer()
                                if let offset = ev.provenance?.imageRelativeOffset {
                                    Button(UnbinL10n.t("Go to \(offset)", "跳至 \(offset)")) {
                                        onDismiss()
                                        onJumpToOffset(offset)
                                    }
                                    .buttonStyle(.plain)
                                    .font(RevoType.mono(10))
                                    .foregroundStyle(Palette.accent)
                                }
                            }
                        }
                        .padding(10)
                        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6))
                        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))
                    }
                }
                .padding(14)
            }
            .background(Palette.canvas)
        }
        .frame(minWidth: 680, idealWidth: 740, minHeight: 460, idealHeight: 540)
    }
}
