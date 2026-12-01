import AppKit
import SwiftUI

extension IDEWorkspaceView {
    // MARK: - Bottom Execution Center (Console / Tasks / Issues) & Status Bar

    private var workspaceIssuesCount: Int {
        var count = project.evidence.filter { $0.kind == .unresolved }.count
        if project.state == .failed { count += 1 }
        if project.completedStages.contains("Ghidra 分析阻断") { count += 1 }
        return count
    }

    private var visibleTerminalOutput: String {
        guard consoleClearedPrefixLength > 0, consoleClearedPrefixLength <= terminalOutput.count else {
            return terminalOutput
        }
        let idx = terminalOutput.index(terminalOutput.startIndex, offsetBy: consoleClearedPrefixLength)
        return String(terminalOutput[idx...])
    }

    private var filteredConsoleLines: [String] {
        let source = visibleTerminalOutput
        let allLines = source.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let query = consoleSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return allLines.filter { line in
            if consoleErrorsOnly {
                let lower = line.lowercased()
                let isIssue = lower.contains("error") || lower.contains("warn") || lower.contains("fail")
                    || lower.contains("exception") || lower.contains("阻断") || lower.contains("失败")
                if !isIssue { return false }
            }
            if !query.isEmpty {
                return line.localizedCaseInsensitiveContains(query)
            }
            return true
        }
    }

    var consoleSection: some View {
        let activeRunCount = model.projects.filter { $0.state == .running || $0.state == .queued || $0.state == .paused }.count
        let issuesCount = workspaceIssuesCount

        return VStack(spacing: 0) {
            // Draggable top resize handle
            Rectangle()
                .fill(Color.clear)
                .frame(height: 5)
                .contentShape(Rectangle())
                .overlay(alignment: .top) { Hairline() }
                .gesture(
                    DragGesture(coordinateSpace: .global)
                        .onChanged { value in
                            let proposed = consoleHeight - Double(value.translation.height)
                            consoleHeight = min(max(proposed, 110), 420)
                        }
                )
                .onHover { inside in
                    if inside { NSCursor.resizeUpDown.push() } else { NSCursor.pop() }
                }

            // Execution Center Tab Header
            HStack(spacing: 14) {
                executionTabButton(id: "console", title: UnbinL10n.t("Console", "控制台"), badge: nil)
                executionTabButton(id: "tasks", title: UnbinL10n.t("Tasks", "任务"), badge: activeRunCount > 0 ? "\(activeRunCount)" : nil)
                executionTabButton(id: "issues", title: UnbinL10n.t("Issues", "问题"), badge: issuesCount > 0 ? "\(issuesCount)" : nil, badgeTint: Palette.warning)

                Spacer(minLength: 8)

                if executionCenterTab == "console" {
                    // Compact log filter
                    HStack(spacing: 4) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 9.5))
                            .foregroundStyle(Palette.muted)
                        TextField(UnbinL10n.t("Filter logs", "过滤日志"), text: $consoleSearchText)
                            .textFieldStyle(.plain)
                            .font(RevoType.caption(10.5))
                            .frame(width: 120)
                        if !consoleSearchText.isEmpty {
                            Button { consoleSearchText = "" } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 9.5))
                                    .foregroundStyle(Palette.muted)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 6)
                    .frame(height: 20)
                    .background(Palette.canvas, in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 4, style: .continuous).strokeBorder(Palette.subtleLine, lineWidth: 1))

                    Button {
                        consoleErrorsOnly.toggle()
                    } label: {
                        Image(systemName: "exclamationmark.triangle")
                            .font(.system(size: 10.5))
                            .foregroundStyle(consoleErrorsOnly ? Palette.warning : Palette.secondaryText)
                            .frame(width: 22, height: 22)
                            .background(consoleErrorsOnly ? Palette.warning.opacity(0.14) : Color.clear, in: RoundedRectangle(cornerRadius: 4))
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help(consoleErrorsOnly ? UnbinL10n.t("Show all logs", "显示全部日志") : UnbinL10n.t("Errors and warnings only", "仅显示错误与警告"))

                    Button {
                        consoleAutoScroll.toggle()
                    } label: {
                        Image(systemName: "arrow.down.to.line")
                            .font(.system(size: 10.5))
                            .foregroundStyle(consoleAutoScroll ? Palette.accent : Palette.secondaryText)
                            .frame(width: 22, height: 22)
                            .background(consoleAutoScroll ? Palette.accentSubtle : Color.clear, in: RoundedRectangle(cornerRadius: 4))
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help(consoleAutoScroll ? UnbinL10n.t("Pause auto-scroll", "暂停自动滚动") : UnbinL10n.t("Enable auto-scroll", "开启自动滚动"))

                    Button {
                        consoleClearedPrefixLength = terminalOutput.count
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 10.5))
                            .frame(width: 22, height: 22)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Palette.secondaryText)
                    .help(UnbinL10n.t("Clear view", "清空当前显示"))

                    Button(action: copyConsole) {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 10.5))
                            .frame(width: 22, height: 22)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Palette.secondaryText)
                    .help(UnbinL10n.t("Copy log", "复制日志"))
                    .accessibilityLabel(UnbinL10n.t("Copy console output", "复制终端输出"))

                    Button(action: saveConsole) {
                        Image(systemName: "square.and.arrow.down")
                            .font(.system(size: 10.5))
                            .frame(width: 22, height: 22)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Palette.secondaryText)
                    .help(UnbinL10n.t("Save log", "保存日志"))
                    .accessibilityLabel(UnbinL10n.t("Save console output", "保存终端输出"))
                }

                Button {
                    withAnimation(reduceMotion ? nil : .easeOut(duration: 0.07)) { showConsole = false }
                } label: {
                    Image(systemName: "chevron.down")
                        .font(.system(size: 10, weight: .semibold))
                        .frame(width: 22, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .foregroundStyle(Palette.secondaryText)
                .help(UnbinL10n.t("Collapse console", "收起执行中心"))
                .accessibilityLabel(UnbinL10n.t("Close console", "关闭执行中心"))
            }
            .padding(.horizontal, 12)
            .frame(height: 28)
            .background(Palette.sidebar)

            Hairline()

            switch executionCenterTab {
            case "tasks":
                executionTasksBody
            case "issues":
                executionIssuesBody
            default:
                executionConsoleBody
            }
        }
        .background(Palette.consoleBackground)
    }

    private func executionTabButton(id: String, title: String, badge: String?, badgeTint: Color = Palette.secondaryText) -> some View {
        let active = executionCenterTab == id
        return Button {
            executionCenterTab = id
        } label: {
            HStack(spacing: 4) {
                Text(title)
                    .font(RevoType.caption(11).weight(active ? .semibold : .regular))
                    .foregroundStyle(active ? Palette.ink : Palette.secondaryText)
                if let badge {
                    Text(badge)
                        .font(RevoType.mono(9.5))
                        .monospacedDigit()
                        .foregroundStyle(badgeTint)
                        .padding(.horizontal, 4)
                        .padding(.vertical, 0.5)
                        .background(badgeTint.opacity(0.14), in: Capsule())
                }
            }
            .frame(height: 28)
            .overlay(alignment: .bottom) {
                if active {
                    Rectangle()
                        .fill(Palette.accent)
                        .frame(height: 2)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var executionConsoleBody: some View {
        let visible = visibleTerminalOutput
        let displayText: String = {
            if visible.isEmpty { return consoleEmptyGuidance }
            if consoleSearchText.isEmpty && !consoleErrorsOnly { return visible }
            let filtered = filteredConsoleLines
            return filtered.isEmpty ? UnbinL10n.t("No matching log lines", "没有匹配的日志记录") : filtered.joined(separator: "\n")
        }()

        return ScrollViewReader { proxy in
            ScrollView(.vertical) {
                Text(displayText)
                    .font(RevoType.mono(10.5))
                    .foregroundStyle(visible.isEmpty ? Palette.muted : Palette.ink)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .topLeading)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                Color.clear.frame(height: 1).id("terminal-end")
            }
            .onChange(of: terminalOutput) { _, _ in
                if consoleAutoScroll {
                    proxy.scrollTo("terminal-end", anchor: .bottom)
                }
            }
        }
    }

    private var executionTasksBody: some View {
        let sortedProjects = model.projects.sorted { lhs, rhs in
            let lActive = lhs.state == .running || lhs.state == .queued || lhs.state == .paused
            let rActive = rhs.state == .running || rhs.state == .queued || rhs.state == .paused
            if lActive != rActive { return lActive }
            return lhs.updatedAt > rhs.updatedAt
        }

        return ScrollView(.vertical) {
            LazyVStack(spacing: 2) {
                ForEach(sortedProjects.prefix(12)) { item in
                    let p = ProjectTerminalLog.phaseProgress(item)
                    HStack(spacing: 10) {
                        Circle()
                            .fill(TaskStateUI.color(item.state))
                            .frame(width: 6, height: 6)
                        Text(item.name)
                            .font(RevoType.body(11.5).weight(item.id == project.id ? .semibold : .regular))
                            .foregroundStyle(Palette.ink)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .frame(width: 160, alignment: .leading)
                        Text(item.state == .completed ? UnbinL10n.t("Completed", "分析完成") : UnbinL10n.displayStage(item.stage))
                            .font(RevoType.caption(11))
                            .foregroundStyle(Palette.secondaryText)
                            .lineLimit(1)
                        Spacer(minLength: 8)
                        Text(UnbinL10n.t("Stage \(p.completed)/\(p.total)", "阶段 \(p.completed)/\(p.total)"))
                            .font(RevoType.mono(10))
                            .monospacedDigit()
                            .foregroundStyle(Palette.muted)
                        Text(TaskStateUI.label(item.state))
                            .font(RevoType.caption(10.5).weight(.medium))
                            .foregroundStyle(TaskStateUI.color(item.state))
                            .frame(width: 56, alignment: .trailing)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 5)
                    .background(item.id == project.id ? Palette.surface.opacity(0.6) : Color.clear)
                }
            }
            .padding(.vertical, 4)
        }
    }

    private var executionIssuesBody: some View {
        let unresolved = project.evidence.filter { $0.kind == .unresolved }
        return ScrollView(.vertical) {
            LazyVStack(alignment: .leading, spacing: 2) {
                if project.state == .failed {
                    HStack(spacing: 8) {
                        Image(systemName: "xmark.octagon.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(Palette.error)
                        Text(UnbinL10n.t("Analysis Failed", "分析失败"))
                            .font(RevoType.caption(11).weight(.semibold))
                            .foregroundStyle(Palette.error)
                        Text(UnbinL10n.displayStageDetail(project.error ?? project.stageDetail))
                            .font(RevoType.caption(11))
                            .foregroundStyle(Palette.ink)
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Spacer()
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                }

                if project.completedStages.contains("Ghidra 分析阻断") {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(Palette.warning)
                        Text(UnbinL10n.t("Ghidra Blocked", "Ghidra 阻断"))
                            .font(RevoType.caption(11).weight(.semibold))
                            .foregroundStyle(Palette.warning)
                        Text(GhidraAdapter.diagnosticIssue() ?? UnbinL10n.t("Ghidra unavailable.", "Ghidra 未就绪，未能执行静态反编译。"))
                            .font(RevoType.caption(11))
                            .foregroundStyle(Palette.ink)
                            .lineLimit(1)
                        Spacer()
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                }

                ForEach(unresolved) { ev in
                    Button {
                        showInspector = true
                        rightPaneMode = .inspector
                        inspectorTab = .evidence
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle")
                                .font(.system(size: 10.5))
                                .foregroundStyle(Palette.warning)
                            Text(UnbinL10n.displayEvidenceTitle(ev.title))
                                .font(RevoType.caption(11).weight(.medium))
                                .foregroundStyle(Palette.ink)
                                .lineLimit(1)
                            Text(UnbinL10n.displayEvidenceDetail(ev.detail))
                                .font(RevoType.caption(10.5))
                                .foregroundStyle(Palette.secondaryText)
                                .lineLimit(1)
                                .truncationMode(.tail)
                            Spacer(minLength: 6)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 5)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }

                if project.state != .failed && !project.completedStages.contains("Ghidra 分析阻断") && unresolved.isEmpty {
                    Text(UnbinL10n.t("No unresolved errors or warnings.", "当前项目没有未解决的错误或警告。"))
                        .font(RevoType.caption(11))
                        .foregroundStyle(Palette.muted)
                        .padding(12)
                }
            }
            .padding(.vertical, 4)
        }
    }

    var consoleEmptyGuidance: String {
        switch project.state {
        case .queued:
            return UnbinL10n.t("No logs", "暂无日志")
        case .cancelled:
            return UnbinL10n.t("Cancelled", "已取消")
        case .failed:
            let detail = UnbinL10n.displayStageDetail(project.error ?? project.stageDetail)
            return UnbinL10n.t("Failed: \(detail)", "失败：\(detail)")
        default:
            return UnbinL10n.t("No output", "暂无输出")
        }
    }

    /// Bottom status bar: icon-first, minimal text.
    var statusBar: some View {
        HStack(spacing: 10) {
            if project.state != .completed || project.completedStages.contains("Ghidra 分析阻断") {
                statusSymbol(statusForRoot(), size: 11)
            }
            Text(statusTitle)
                .font(RevoType.caption(10.5).weight(.medium))
                .foregroundStyle(project.state == .completed ? Palette.secondaryText : Palette.ink)
                .lineLimit(1)

            if project.state == .failed || project.completedStages.contains("Ghidra 分析阻断") {
                let rawDetail = project.completedStages.contains("Ghidra 分析阻断")
                    ? (GhidraAdapter.diagnosticIssue() ?? project.error ?? project.stageDetail)
                    : (project.error ?? project.stageDetail)
                let issueDetail = UnbinL10n.displayStageDetail(rawDetail)
                if !issueDetail.isEmpty {
                    EngineIssueHoverInfoBadge(
                        detail: issueDetail,
                        tint: project.state == .failed ? Palette.error : Palette.warning,
                        edge: .top
                    )
                }
            }

            if project.state != .completed {
                Text("\(phaseProgress.completed)/\(phaseProgress.total)")
                    .font(RevoType.mono(10))
                    .monospacedDigit()
                    .foregroundStyle(Palette.muted)
            }

            if let browserData {
                let totalFns = browserData.analysis.functions.count
                let decompFns = browserData.analysis.functions.filter { $0.decompilationStatus == "decompiled" && !$0.pseudocode.isEmpty }.count
                HStack(spacing: 3) {
                    Image(systemName: "function")
                        .font(.system(size: 9.5))
                    Text(decompFns == totalFns ? "\(totalFns)" : "\(decompFns)/\(totalFns)")
                        .font(RevoType.mono(10))
                        .monospacedDigit()
                }
                .foregroundStyle(Palette.muted)
                .help(UnbinL10n.t("Decompiled \(decompFns)/\(totalFns) functions", "已恢复 \(decompFns)/\(totalFns) 个函数"))
            }

            Spacer(minLength: 8)

            if workspaceEnvLoaded {
                HStack(spacing: 4) {
                    Circle()
                        .fill(workspaceGhidraIssue == nil ? Palette.success : Palette.warning)
                        .frame(width: 5.5, height: 5.5)
                    Text(workspaceGhidraIssue == nil ? UnbinL10n.t("Ghidra Ready", "Ghidra 可用") : UnbinL10n.t("Ghidra Issue", "Ghidra 异常"))
                        .font(RevoType.mono(10))
                        .foregroundStyle(workspaceGhidraIssue == nil ? Palette.secondaryText : Palette.warning)
                    if let workspaceGhidraIssue {
                        EngineIssueHoverInfoBadge(detail: workspaceGhidraIssue, tint: Palette.warning, edge: .top)
                    }
                }

                HStack(spacing: 4) {
                    Circle()
                        .fill(workspaceZ3Issue == nil ? Palette.success : Palette.warning)
                        .frame(width: 5.5, height: 5.5)
                    Text(workspaceZ3Issue == nil ? UnbinL10n.t("Z3 Ready", "Z3 可用") : UnbinL10n.t("Z3 Missing", "Z3 未安装"))
                        .font(RevoType.mono(10))
                        .foregroundStyle(workspaceZ3Issue == nil ? Palette.secondaryText : Palette.warning)
                    if let workspaceZ3Issue {
                        EngineIssueHoverInfoBadge(detail: workspaceZ3Issue, tint: Palette.warning, edge: .top)
                    }
                }
            }

            Button {
                openSettings()
            } label: {
                Image(systemName: "sparkles")
                    .font(.system(size: 10.5))
                    .foregroundStyle(hasConfiguredAI ? Palette.accent : Palette.tertiary)
            }
            .buttonStyle(.plain)
            .help(hasConfiguredAI ? UnbinL10n.t("Model configured", "模型已配置") : UnbinL10n.t("Offline (no AI configured)", "未配置模型（纯离线）"))
            .accessibilityLabel(hasConfiguredAI ? UnbinL10n.t("AI model configured; open settings", "AI 模型已配置，打开设置") : UnbinL10n.t("Offline mode; open model settings", "纯本机离线模式，打开模型设置"))

            if let architecture = project.facts?.architectures.first {
                Text(architecture)
                    .font(RevoType.mono(10))
                    .foregroundStyle(Palette.secondaryText)
            }

            Button {
                withAnimation(reduceMotion ? nil : .easeOut(duration: 0.07)) { showConsole.toggle() }
            } label: {
                Image(systemName: "terminal")
                    .font(.system(size: 11))
                    .foregroundStyle(showConsole ? Palette.accent : Palette.secondaryText)
            }
            .buttonStyle(.plain)
            .help(showConsole ? UnbinL10n.t("Hide Console (⌘⇧Y)", "隐藏执行中心 (⌘⇧Y)") : UnbinL10n.t("Show Console (⌘⇧Y)", "显示执行中心 (⌘⇧Y)"))
            .accessibilityLabel(showConsole ? UnbinL10n.t("Hide console", "隐藏执行中心") : UnbinL10n.t("Show console", "显示执行中心"))
        }
        .padding(.horizontal, 12)
        .frame(height: 26)
        .background(Palette.sidebar)
        .overlay(alignment: .top) { Hairline() }
        .task {
            guard !workspaceEnvLoaded else { return }
            async let g = Task.detached(priority: .utility) { GhidraAdapter.diagnosticIssue() }.value
            async let z = Task.detached(priority: .utility) { Z3ConstraintSolver.diagnosticIssue() }.value
            workspaceGhidraIssue = await g
            workspaceZ3Issue = await z
            workspaceEnvLoaded = true
        }
    }

    /// Top toolbar center: Xcode-style circular progress ring + flat target title + honest primary/sub-task status.
    var analysisToolbar: some View {
        let ratio = Double(phaseProgress.completed) / Double(max(phaseProgress.total, 1))
        let isSubtaskActive = project.state == .completed && isReconstructingProject
        let ringTint: Color = {
            if isSubtaskActive { return Color(red: 0.14, green: 0.47, blue: 0.96) }
            switch project.state {
            case .failed: return Palette.error
            case .paused: return Palette.warning
            case .completed: return Palette.success
            case .queued: return Palette.secondaryText
            default: return Color(red: 0.14, green: 0.47, blue: 0.96)
            }
        }()
        let subtitleLabel: String = {
            if isSubtaskActive { return UnbinL10n.t("Generating Source", "源码生成中") }
            switch project.state {
            case .completed: return UnbinL10n.t("Completed", "分析完成")
            case .failed: return UnbinL10n.t("Failed", "分析失败")
            case .paused: return UnbinL10n.t("Paused", "已暂停")
            case .cancelled: return UnbinL10n.t("Cancelled", "已取消")
            case .queued: return UnbinL10n.t("Queued", "排队中")
            case .running: return UnbinL10n.displayStage(project.stage)
            }
        }()
        let subtitleColor: Color = {
            if isSubtaskActive { return Color(red: 0.14, green: 0.47, blue: 0.96) }
            switch project.state {
            case .completed: return Palette.success
            case .failed: return Palette.error
            case .paused: return Palette.warning
            default: return Palette.muted
            }
        }()

        return HStack(spacing: 10) {
            if project.state == .queued && !isSubtaskActive {
                Image(systemName: "clock")
                    .font(.system(size: 14))
                    .foregroundStyle(Palette.secondaryText)
                    .frame(width: 18, height: 18)
            } else {
                UnbinCircularProgressRing(
                    progress: isSubtaskActive ? 0.0 : (project.state == .completed ? 1.0 : ratio),
                    isRunning: project.state == .running || isSubtaskActive,
                    tint: ringTint,
                    size: 18,
                    lineWidth: 2.4
                )
            }

            VStack(alignment: .leading, spacing: 1) {
                Text(project.name)
                    .font(RevoType.body(12.5).weight(.semibold))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)

                HStack(spacing: 6) {
                    Text(subtitleLabel)
                        .font(RevoType.caption(10))
                        .foregroundStyle(subtitleColor)
                        .lineLimit(1)

                    Text(UnbinL10n.t("Stage \(phaseProgress.completed)/\(phaseProgress.total)", "阶段 \(phaseProgress.completed)/\(phaseProgress.total)"))
                        .font(RevoType.mono(9.5))
                        .monospacedDigit()
                        .foregroundStyle(Palette.tertiary)

                    if project.state == .running || isSubtaskActive {
                        Text(isActiveWorkerForProject && model.isCancelling ? UnbinL10n.t("Cancelling…", "取消中…") :
                             (isActiveWorkerForProject && model.isPausing ? UnbinL10n.t("Pausing…", "暂停中…") : stageElapsed))
                            .font(RevoType.mono(9.5))
                            .monospacedDigit()
                            .foregroundStyle(model.isCancelling ? Palette.error : Palette.accent)
                    }
                }
            }
            .frame(minWidth: 120, maxWidth: 260, alignment: .leading)

            if project.state == .failed {
                Button {
                    withAnimation(reduceMotion ? nil : .spring(response: 0.14, dampingFraction: 0.88)) {
                        showConsole = true
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "xmark.octagon.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(Palette.error)
                        Text("1")
                            .font(RevoType.mono(10.5).weight(.semibold))
                            .foregroundStyle(Palette.ink)
                    }
                    .padding(.horizontal, 8)
                    .frame(height: 24)
                    .liquidGlassCapsule()
                }
                .buttonStyle(.plain)
                .help(project.error ?? UnbinL10n.t("View error", "查看分析错误"))
                .accessibilityLabel(UnbinL10n.t("View analysis error", "查看分析错误"))
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(UnbinL10n.t("Target \(project.name)", "当前目标 \(project.name)"))
    }

    @ViewBuilder var taskControlButton: some View {
        let canResumeOrRetryExisting = (project.state == .failed || project.state == .paused || (project.state == .queued && project.facts != nil))
            && model.canStartOrResume(projectID: project.id)
        let canReanalyzeFromFile = (project.state == .completed || project.state == .cancelled)
            && FileManager.default.fileExists(atPath: project.sourcePath)
            && !isAnotherProjectRunning

        HStack(spacing: 4) {
            if project.state == .paused || (project.state == .queued && project.facts != nil) {
                Button { model.resume(projectID: project.id) } label: {
                    Image(systemName: "play.fill")
                        .font(.system(size: 11))
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .disabled(!model.canStartOrResume(projectID: project.id))
                .help(isAnotherProjectRunning ? UnbinL10n.t("Another project is running", "另一个项目正在分析中") : UnbinL10n.t("Resume analysis", "继续分析"))
                .accessibilityLabel(UnbinL10n.t("Resume analysis", "继续分析"))
            } else {
                Button { model.pause(projectID: project.id) } label: {
                    Image(systemName: "pause.fill")
                        .font(.system(size: 11))
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .disabled(project.state != .running || model.isPausing || model.isCancelling)
                .help(model.isPausing ? UnbinL10n.t("Pausing…", "正在暂停分析…") : UnbinL10n.t("Pause analysis", "暂停分析"))
                .accessibilityLabel(UnbinL10n.t("Pause analysis", "暂停分析"))
            }

            Button {
                if canResumeOrRetryExisting {
                    model.resume(projectID: project.id)
                } else if canReanalyzeFromFile {
                    onReanalyzeSample(URL(fileURLWithPath: project.sourcePath), project.depth)
                }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 11.5))
                    .frame(width: 24, height: 24)
                    .contentShape(Rectangle())
            }
            .disabled(!(canResumeOrRetryExisting || canReanalyzeFromFile))
            .help(project.state == .running ? UnbinL10n.t("Analysis running", "分析进行中") : UnbinL10n.t("Retry analysis", "重试分析"))
            .accessibilityLabel(UnbinL10n.t("Retry analysis", "重试分析"))
        }
    }


    func copyConsole() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(consoleText(), forType: .string)
    }

    func consoleText() -> String {
        terminalOutput.isEmpty ? "\(consoleEmptyGuidance)\n" : terminalOutput
    }

    func saveConsole() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(project.name)-console.txt"
        panel.allowedContentTypes = [.plainText]
        panel.canCreateDirectories = true
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            let content = consoleText()
            do {
                try content.write(to: url, atomically: true, encoding: .utf8)
            } catch {
                consoleExportError = error.localizedDescription
            }
        }
    }
}
