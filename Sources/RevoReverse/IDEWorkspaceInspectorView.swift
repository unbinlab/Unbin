import AppKit
import SwiftUI

extension IDEWorkspaceView {
    // MARK: - Right Contextual Inspector (Lightweight Tabs, Function-Scoped Evidence Default)

    private enum UnifiedInspectorTab: String, Hashable {
        case status
        case evidence
        case calls
        case target
        case ai
    }

    private var unifiedInspectorBinding: Binding<UnifiedInspectorTab> {
        Binding(
            get: {
                if rightPaneMode == .aiChat { return .ai }
                switch inspectorTab {
                case .status: return .status
                case .evidence: return .evidence
                case .calls: return .calls
                case .target: return .target
                }
            },
            set: { chosen in
                switch chosen {
                case .ai:
                    rightPaneMode = .aiChat
                case .status:
                    rightPaneMode = .inspector
                    inspectorTab = .status
                case .evidence:
                    rightPaneMode = .inspector
                    inspectorTab = .evidence
                case .calls:
                    rightPaneMode = .inspector
                    inspectorTab = .calls
                case .target:
                    rightPaneMode = .inspector
                    inspectorTab = .target
                }
            }
        )
    }

    var inspector: some View {
        VStack(spacing: 0) {
            WorkbenchIconTabBar(
                label: UnbinL10n.t("Inspector", "检查器"),
                tabs: [
                    .init(id: UnifiedInspectorTab.status, symbol: "waveform.path.ecg", title: UnbinL10n.t("Status", "分析状态")),
                    .init(id: UnifiedInspectorTab.evidence, symbol: "doc.text.magnifyingglass", title: UnbinL10n.t("Evidence", "证据")),
                    .init(id: UnifiedInspectorTab.calls, symbol: "arrow.triangle.branch", title: UnbinL10n.t("Calls & Notes", "调用与标注")),
                    .init(id: UnifiedInspectorTab.target, symbol: "cube", title: UnbinL10n.t("Target", "目标与引擎")),
                    .init(id: UnifiedInspectorTab.ai, symbol: "sparkles", title: "AI")
                ],
                selection: unifiedInspectorBinding
            )
            .overlay(alignment: .bottom) { Hairline() }

            if rightPaneMode == .aiChat {
                aiChatRightPane
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            switch inspectorTab {
                            case .status:
                                analysisStatusTab

                            case .evidence:
                                let fnRows = selectedFunction.map { functionEvidenceRows(for: $0.function) } ?? []
                                let fnProposals = selectedFunction.map { proposalsByAddress[$0.function.entryAddress] ?? [] } ?? []
                                WorkbenchFunctionEvidencePane(
                                    project: project,
                                    selectedFunction: selectedFunction,
                                    rows: fnRows,
                                    proposals: fnProposals,
                                    ghidraAnalysis: browserData?.analysis,
                                    onPerformJump: { action in
                                        performEvidenceJump(action)
                                    },
                                    onOpenProjectPipelineSheet: {
                                        showProjectPipelineSheet = true
                                    },
                                    onAcceptProposal: { pid in
                                        if let analysis = browserData?.analysis {
                                            _ = try? WorkbenchReviewService.accept(proposalID: pid, projectID: project.id, ghidraResult: analysis)
                                            reloadAnnotations()
                                        }
                                    },
                                    onRejectProposal: { pid in
                                        _ = try? WorkbenchReviewService.reject(proposalID: pid, projectID: project.id)
                                        reloadAnnotations()
                                    },
                                    onUndoProposal: { pid in
                                        if let analysis = browserData?.analysis {
                                            _ = try? WorkbenchReviewService.undo(proposalID: pid, projectID: project.id, ghidraResult: analysis)
                                            reloadAnnotations()
                                        }
                                    }
                                )

                            case .calls:
                                callsAndAnnotationTab

                            case .target:
                                targetAndEnginesTab
                            }
                        }
                        .padding(12)
                    }
                    .onChange(of: scrollToEvidenceRequest) { _, _ in
                        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.08)) {
                            proxy.scrollTo("inspector-evidence-top", anchor: .top)
                        }
                    }
                }
                .background(Palette.sidebar)
            }
        }
        .background(Palette.sidebar)
        .onChange(of: selectedFunctionID) { _, _ in
            aiChatController?.updateContext(currentAIChatContextBinding)
        }
        .onChange(of: project.evidence.count) { _, _ in
            aiChatController?.updateContext(currentAIChatContextBinding)
        }
    }

    private enum AnalysisStepState {
        case pending
        case running
        case completed
        case warning
        case failed
    }

    private struct AnalysisStatusStep: Identifiable {
        let id: String
        let title: String
        let symbol: String
        let state: AnalysisStepState
        let detail: String?
        let diagnostic: String?
    }

    private var analysisStatusSteps: [AnalysisStatusStep] {
        let done = Set(project.completedStages)
        let isRunning = project.state == .running || project.state == .queued
        let isFailed = project.state == .failed
        let stage = project.stage

        let intakeDone = done.contains(where: {
            $0.hasPrefix("Skill：ipa") || $0.hasPrefix("Skill：file")
            || $0.hasPrefix("Skill：macho") || $0.hasPrefix("Skill：binary-intake")
        }) || project.facts != nil
        let envDone = done.contains("执行环境评估")
        let ghidraDone = done.contains("Ghidra 反编译")
        let ghidraBlocked = done.contains("Ghidra 分析阻断")
        let rankDone = done.contains("函数优先级")
        let rankBlocked = done.contains("函数优先级阻断")
        let graphDone = done.contains("静态调用图")
        let z3Done = done.contains("Deep 分支约束候选")
        let aiDone = done.contains("AI 语义恢复")
        let aiFallback = done.contains("AI 语义回退（机器模式）") || done.contains("AI 语义跳过（未授权）")
        let sourceDone = done.contains("候选源码工程")

        func stateFor(
            isDone: Bool,
            isWarn: Bool = false,
            activeMatch: Bool,
            previousDone: Bool
        ) -> AnalysisStepState {
            if isDone { return .completed }
            if isWarn { return .warning }
            if isRunning && activeMatch { return .running }
            if isFailed && (activeMatch || previousDone) { return .failed }
            return .pending
        }

        var steps: [AnalysisStatusStep] = []

        steps.append(.init(
            id: "intake",
            title: UnbinL10n.t("File Inspection", "文件解析"),
            symbol: "doc.text.magnifyingglass",
            state: stateFor(
                isDone: intakeDone,
                activeMatch: !intakeDone && (stage.contains("检查文件") || stage.contains("准备")),
                previousDone: true
            ),
            detail: !intakeDone && isRunning ? UnbinL10n.t("Reading headers & segments", "读取结构与段信息") : nil,
            diagnostic: !intakeDone && isFailed ? UnbinL10n.displayStageDetail(project.error ?? project.stageDetail) : nil
        ))

        steps.append(.init(
            id: "env",
            title: UnbinL10n.t("Toolchain Check", "环境评估"),
            symbol: "cpu",
            state: stateFor(
                isDone: envDone,
                activeMatch: intakeDone && !envDone && stage.contains("环境"),
                previousDone: intakeDone
            ),
            detail: nil,
            diagnostic: !envDone && isFailed ? UnbinL10n.displayStageDetail(project.error ?? project.stageDetail) : nil
        ))

        let ghidraStepState = stateFor(
            isDone: ghidraDone,
            isWarn: ghidraBlocked,
            activeMatch: envDone && !ghidraDone && (stage.contains("伪代码") || stage.contains("反编译") || stage.contains("Ghidra")),
            previousDone: envDone
        )
        steps.append(.init(
            id: "ghidra",
            title: UnbinL10n.t("Ghidra Decompile", "Ghidra 反编译"),
            symbol: "chevron.left.forwardslash.chevron.right",
            state: ghidraStepState,
            detail: ghidraBlocked ? UnbinL10n.t("Ghidra unavailable", "Ghidra 未就绪") : (envDone && !ghidraDone && isRunning ? UnbinL10n.t("Large binaries take longer", "大型二进制耗时较长") : nil),
            diagnostic: (ghidraStepState == .warning || ghidraStepState == .failed)
                ? UnbinL10n.displayStageDetail(GhidraAdapter.diagnosticIssue() ?? project.error ?? project.stageDetail)
                : nil
        ))

        let rankStepState = stateFor(
            isDone: rankDone,
            isWarn: rankBlocked,
            activeMatch: ghidraDone && !rankDone && stage.contains("排序"),
            previousDone: ghidraDone
        )
        steps.append(.init(
            id: "rank",
            title: UnbinL10n.t("Function Ranking", "函数优先级"),
            symbol: "list.number",
            state: rankStepState,
            detail: rankBlocked ? UnbinL10n.t("Skipped", "已跳过") : nil,
            diagnostic: (rankStepState == .warning || rankStepState == .failed)
                ? (project.error ?? UnbinL10n.t("No functions recovered; ranking skipped.", "无可用函数列表，已跳过优先级排序。"))
                : nil
        ))

        if project.depth == .standard || project.depth == .deep {
            let graphStepState = stateFor(
                isDone: graphDone,
                activeMatch: rankDone && !graphDone && stage.contains("调用图"),
                previousDone: rankDone
            )
            steps.append(.init(
                id: "callgraph",
                title: UnbinL10n.t("Call Graph", "静态调用图"),
                symbol: "point.3.connected.trianglepath.dotted",
                state: graphStepState,
                detail: nil,
                diagnostic: graphStepState == .failed ? UnbinL10n.displayStageDetail(project.error ?? project.stageDetail) : nil
            ))
        }

        if project.depth == .deep {
            let z3Issue = Z3ConstraintSolver.diagnosticIssue()
            let z3StepState = stateFor(
                isDone: z3Done,
                isWarn: !z3Done && z3Issue != nil,
                activeMatch: graphDone && !z3Done && (stage.contains("约束") || stage.contains("Z3") || stage.contains("Deep")),
                previousDone: graphDone
            )
            steps.append(.init(
                id: "z3",
                title: UnbinL10n.t("Z3 Constraints", "Z3 分支约束"),
                symbol: "function",
                state: z3StepState,
                detail: !z3Done && z3Issue != nil ? UnbinL10n.t("Z3 unavailable", "Z3 未就绪") : nil,
                diagnostic: (z3StepState == .warning || z3StepState == .failed)
                    ? UnbinL10n.displayStageDetail(z3Issue ?? project.error ?? project.stageDetail)
                    : nil
            ))
        }

        if reconstructionMode == .machineWithAI || aiDone || aiFallback || stage.contains("AI") {
            let aiStepState = stateFor(
                isDone: aiDone,
                isWarn: aiFallback,
                activeMatch: stage.contains("AI") || stage.contains("优先函数"),
                previousDone: false
            )
            steps.append(.init(
                id: "ai",
                title: UnbinL10n.t("AI Semantic", "AI 语义恢复"),
                symbol: "sparkles",
                state: aiStepState,
                detail: aiFallback ? UnbinL10n.t("Fallback", "已回退") : (!hasConfiguredAI && !aiDone ? UnbinL10n.t("Unconfigured", "未配置模型") : nil),
                diagnostic: aiFallback
                    ? UnbinL10n.t("Not authorized or failed; fell back to local mode.", "未获远程授权或请求失败，已自动回退。")
                    : (!hasConfiguredAI && !aiDone ? UnbinL10n.t("Configure endpoint & model in Settings → AI.", "可在「设置 → AI」配置模型。") : nil)
            ))
        }

        steps.append(.init(
            id: "source",
            title: UnbinL10n.t("Source Project", "候选源码工程"),
            symbol: "hammer",
            state: sourceDone ? .completed : (isReconstructingProject || stage.contains("候选源码") ? .running : .pending),
            detail: isReconstructingProject ? UnbinL10n.t("Generating…", "正在生成…") : nil,
            diagnostic: recoveredProjectError
        ))

        return steps
    }

    private var liveTerminalTailLines: [String] {
        terminalOutput
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .suffix(5)
    }

    var analysisStatusTab: some View {
        let steps = analysisStatusSteps
        let isSubtaskActive = project.state == .completed && isReconstructingProject
        let isMainCompletedIdle = project.state == .completed && !isReconstructingProject
        let progressRatio = isSubtaskActive
            ? 0.0
            : (project.state == .completed
                ? 1.0
                : Double(phaseProgress.completed) / Double(max(phaseProgress.total, 1)))
        let ringTint: Color = {
            if isSubtaskActive { return Color(red: 0.14, green: 0.47, blue: 0.96) }
            switch project.state {
            case .completed: return Palette.success
            case .failed: return Palette.error
            case .paused: return Palette.warning
            case .queued: return Palette.secondaryText
            default: return Color(red: 0.14, green: 0.47, blue: 0.96)
            }
        }()
        let headerTitle = isSubtaskActive ? UnbinL10n.t("Generating Source", "源码生成中") : statusTitle

        return VStack(alignment: .leading, spacing: 12) {
            // Summary header
            HStack(spacing: 10) {
                if project.state == .queued && !isSubtaskActive {
                    Image(systemName: "clock")
                        .font(.system(size: 20))
                        .foregroundStyle(Palette.secondaryText)
                        .frame(width: 26, height: 26)
                } else {
                    UnbinCircularProgressRing(
                        progress: progressRatio,
                        isRunning: project.state == .running || isSubtaskActive,
                        tint: ringTint,
                        size: 26,
                        lineWidth: 2.8
                    )
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(headerTitle)
                        .font(RevoType.body(12.5).weight(.semibold))
                        .foregroundStyle(
                            isSubtaskActive ? Color(red: 0.14, green: 0.47, blue: 0.96) :
                            (project.state == .completed ? Palette.success : (project.state == .failed ? Palette.error : Palette.ink))
                        )
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        Text(isSubtaskActive ? UnbinL10n.t("Analysis \(phaseProgress.completed)/\(phaseProgress.total) done", "主分析 \(phaseProgress.completed)/\(phaseProgress.total) 已完成") : UnbinL10n.t("Stage \(phaseProgress.completed)/\(phaseProgress.total)", "阶段 \(phaseProgress.completed)/\(phaseProgress.total)"))
                            .font(RevoType.mono(10))
                            .monospacedDigit()
                            .foregroundStyle(Palette.secondaryText)
                        if project.state == .running || isSubtaskActive {
                            Text(stageElapsed)
                                .font(RevoType.mono(10))
                                .monospacedDigit()
                                .foregroundStyle(Palette.accent)
                        }
                    }
                }
                Spacer(minLength: 4)
            }
            .padding(10)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))

            // Active mode badges
            let depthLabel: String = switch project.depth {
            case .quick: UnbinL10n.t("Quick", "快速")
            case .standard: UnbinL10n.t("Standard", "标准")
            case .deep: UnbinL10n.t("Deep", "深度")
            }
            HStack(spacing: 6) {
                HStack(spacing: 4) {
                    Image(systemName: "slider.horizontal.3")
                        .font(.system(size: 9.5))
                    Text(depthLabel)
                        .font(RevoType.caption(10.5).weight(.medium))
                }
                .foregroundStyle(Palette.ink)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(Palette.surface, in: Capsule())
                .overlay(Capsule().strokeBorder(Palette.line, lineWidth: 1))

                HStack(spacing: 4) {
                    Image(systemName: reconstructionMode == .machineWithAI ? "sparkles" : "cpu")
                        .font(.system(size: 9.5))
                    Text(reconstructionMode.title)
                        .font(RevoType.caption(10.5).weight(.medium))
                }
                .foregroundStyle(reconstructionMode == .machineWithAI ? Palette.accent : Palette.ink)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(Palette.surface, in: Capsule())
                .overlay(Capsule().strokeBorder(Palette.line, lineWidth: 1))

                Spacer(minLength: 0)
            }

            // When main analysis is completed and idle, show compact analysis summary + collapsible steps
            if isMainCompletedIdle {
                VStack(alignment: .leading, spacing: 6) {
                    if let browserData {
                        let totalFns = browserData.analysis.functions.count
                        let decompFns = browserData.analysis.functions.filter { $0.decompilationStatus == "decompiled" && !$0.pseudocode.isEmpty }.count
                        let strCount = browserData.analysis.strings?.count ?? 0
                        summaryStatRow(UnbinL10n.t("Decompiled", "反编译函数"), "\(decompFns) / \(totalFns)")
                        summaryStatRow(UnbinL10n.t("Strings", "已提取字符串"), "\(strCount)")
                    }
                    let observedCount = project.evidence.filter { $0.kind == .observed || $0.kind == .derived || $0.kind == .verified }.count
                    let unresolvedCount = project.evidence.filter { $0.kind == .unresolved }.count
                    summaryStatRow(UnbinL10n.t("Observed", "已确认证据"), UnbinL10n.t("\(observedCount)", "\(observedCount) 条"))
                    if unresolvedCount > 0 {
                        summaryStatRow(UnbinL10n.t("Warnings", "待核实警告"), UnbinL10n.t("\(unresolvedCount)", "\(unresolvedCount) 条"), valueTint: Palette.warning)
                    }
                }
                .padding(10)
                .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))

                Button {
                    withAnimation(reduceMotion ? nil : .easeOut(duration: 0.08)) {
                        showCompletedStagesDetail.toggle()
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: showCompletedStagesDetail ? "chevron.down" : "chevron.right")
                            .font(.system(size: 9.5, weight: .semibold))
                        Text(UnbinL10n.t("Stages (\(phaseProgress.completed)/\(phaseProgress.total))", "执行阶段明细 (\(phaseProgress.completed)/\(phaseProgress.total))"))
                            .font(RevoType.caption(11).weight(.medium))
                        Spacer()
                    }
                    .foregroundStyle(Palette.secondaryText)
                    .padding(.horizontal, 4)
                    .padding(.vertical, 2)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            // Dynamic mode-adaptive steps (always visible while running/failed/queued/paused, collapsible when completed)
            if !isMainCompletedIdle || showCompletedStagesDetail {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(steps.enumerated()), id: \.element.id) { index, step in
                        HStack(alignment: .center, spacing: 8) {
                            Group {
                                switch step.state {
                                case .completed:
                                    Image(systemName: "checkmark.circle.fill")
                                        .font(.system(size: 13))
                                        .foregroundStyle(Palette.success)
                                case .running:
                                    UnbinCircularProgressRing(
                                        progress: 0.3,
                                        isRunning: true,
                                        tint: Color(red: 0.14, green: 0.47, blue: 0.96),
                                        size: 13,
                                        lineWidth: 1.8
                                    )
                                case .warning:
                                    Image(systemName: "exclamationmark.triangle.fill")
                                        .font(.system(size: 12))
                                        .foregroundStyle(Palette.warning)
                                case .failed:
                                    Image(systemName: "xmark.circle.fill")
                                        .font(.system(size: 13))
                                        .foregroundStyle(Palette.error)
                                case .pending:
                                    Circle()
                                        .strokeBorder(Palette.line, lineWidth: 1.2)
                                        .frame(width: 12, height: 12)
                                }
                            }
                            .frame(width: 16, height: 16)

                            Image(systemName: step.symbol)
                                .font(.system(size: 10.5))
                                .foregroundStyle(step.state == .pending ? Palette.tertiary : Palette.secondaryText)
                                .frame(width: 14)

                            VStack(alignment: .leading, spacing: 1) {
                                Text(step.title)
                                    .font(RevoType.body(11.5).weight(step.state == .running ? .semibold : .regular))
                                    .foregroundStyle(step.state == .pending ? Palette.muted : Palette.ink)
                                    .lineLimit(1)
                                if let detail = step.detail {
                                    Text(detail)
                                        .font(RevoType.caption(9.5))
                                        .foregroundStyle(step.state == .warning ? Palette.warning : Palette.secondaryText)
                                        .lineLimit(1)
                                }
                            }
                            Spacer(minLength: 4)

                            if let diagnostic = step.diagnostic, !diagnostic.isEmpty {
                                EngineIssueHoverInfoBadge(
                                    detail: diagnostic,
                                    tint: step.state == .failed ? Palette.error : Palette.warning,
                                    edge: .leading
                                )
                            }
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)

                        if index < steps.count - 1 {
                            Hairline().padding(.leading, 34)
                        }
                    }
                }
                .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))
            }

            // Link to Bottom Execution Center (keeps logs in the wide bottom pane, never truncated in sidebar)
            if project.state == .running || project.state == .failed || isReconstructingProject {
                Button {
                    withAnimation(reduceMotion ? nil : .easeOut(duration: 0.07)) {
                        executionCenterTab = project.state == .failed ? "issues" : "console"
                        showConsole = true
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "terminal")
                            .font(.system(size: 10.5))
                        Text(project.state == .failed ? UnbinL10n.t("See Console for failure details", "在底部执行中心查看故障详情") : UnbinL10n.t("See Console for live logs", "在底部执行中心查看实时日志"))
                            .font(RevoType.caption(11).weight(.medium))
                        Spacer()
                        Image(systemName: "arrow.down.right")
                            .font(.system(size: 9.5, weight: .semibold))
                    }
                    .foregroundStyle(Palette.accent)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func summaryStatRow(_ label: String, _ value: String, valueTint: Color = Palette.ink) -> some View {
        HStack {
            Text(label)
                .font(RevoType.caption(11))
                .foregroundStyle(Palette.secondaryText)
            Spacer()
            Text(value)
                .font(RevoType.mono(11).weight(.medium))
                .monospacedDigit()
                .foregroundStyle(valueTint)
        }
    }

    @ViewBuilder
    var callsAndAnnotationTab: some View {
        if let selectedFunction, let browserData {
            let fn = selectedFunction.function
            let callerEdges = browserData.callers(of: selectedFunction.id)
            let callers = callerEdges.compactMap { browserData.function(at: $0.callerFunctionID) }
            let calleeEdges = browserData.callees(of: selectedFunction.id)
            let resolvedCallees = calleeEdges.compactMap { edge -> GhidraFunction? in
                guard let target = edge.targetFunctionID else { return nil }
                return browserData.function(at: target)
            }
            let unresolvedAddrs = calleeEdges.filter { $0.targetFunctionID == nil }.map(\.targetEntryAddress)

            WorkbenchCallGraphDiagram(
                function: fn,
                callers: callers,
                callees: resolvedCallees,
                unresolvedCalleeAddresses: unresolvedAddrs,
                annotations: annotationsByAddress,
                onSelectFunctionOffset: { targetOffset, highlightTarget in
                    if let highlightTarget {
                        pendingCallSiteHighlight = highlightTarget
                    }
                    selectedFunctionID = targetOffset
                }
            )

            Hairline()
            VStack(alignment: .leading, spacing: 6) {
                Text(UnbinL10n.t("Notes", "函数标注"))
                    .font(RevoType.section(12))
                    .foregroundStyle(Palette.ink)
                TextField(UnbinL10n.t("Custom name", "自定义函数名"), text: $draftCustomName)
                    .textFieldStyle(.roundedBorder)
                    .font(RevoType.body(11.5))
                    .accessibilityLabel(UnbinL10n.t("Custom function name", "自定义函数名"))
                TextField(UnbinL10n.t("Research note", "研究备注"), text: $draftNote)
                    .textFieldStyle(.roundedBorder)
                    .font(RevoType.body(11.5))
                    .accessibilityLabel(UnbinL10n.t("Function research note", "函数研究备注"))
                if annotationsByAddress[fn.entryAddress] != nil {
                    Text(UnbinL10n.t("Reset clears custom name and note.", "恢复原始将删除自定义函数名与备注。"))
                        .font(RevoType.caption(9.5))
                        .foregroundStyle(Palette.muted)
                }
                HStack(spacing: 6) {
                    Button(UnbinL10n.t("Save", "保存标注")) { saveCurrentAnnotation(for: fn) }
                        .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                        .tint(Palette.accent)
                        .controlSize(.small)
                    if annotationsByAddress[fn.entryAddress] != nil {
                        Button(UnbinL10n.t("Reset", "恢复原始"), role: .destructive) { revertCurrentAnnotation(for: fn) }
                            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                            .controlSize(.small)
                    }
                    if let annotationStatusMessage {
                        Text(annotationStatusMessage)
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.secondaryText)
                            .lineLimit(1)
                    }
                }
            }
        } else {
            VStack(alignment: .leading, spacing: 6) {
                Text(UnbinL10n.t("No Function Selected", "尚未选中反编译函数"))
                    .font(RevoType.section(12))
                    .foregroundStyle(Palette.ink)
                Text(browserData == nil
                    ? UnbinL10n.t("Shows callers and callees after Ghidra completes.", "完成 Ghidra 静态反编译后，此处显示所选函数的调用方/被调方拓扑。")
                    : UnbinL10n.t("Select a function in the navigator to inspect calls.", "在左侧“函数”列表选择一个函数，即可查看静态调用关系。"))
                    .font(RevoType.caption(11))
                    .foregroundStyle(Palette.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    func proposalCard(_ proposal: WorkbenchReviewProposal, analysis: GhidraResult) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Text("\(proposal.kind.displayLabel) · \(proposal.status.displayLabel)")
                    .font(RevoType.caption(10).weight(.semibold))
                Spacer()
                Text(EvidenceKindUI.label(proposal.evidenceLevel))
                    .font(RevoType.caption(9))
                    .foregroundStyle(EvidenceKindUI.color(proposal.evidenceLevel))
            }
            if !proposal.rationale.isEmpty {
                Text(proposal.rationale)
                    .font(RevoType.caption(10))
                    .foregroundStyle(Palette.secondaryText)
                    .lineLimit(2)
            }
            ForEach(proposal.diffLines.filter { $0.kind != .unchanged }.prefix(4)) { line in
                Text("\(line.prefix) \(line.text)")
                    .font(RevoType.mono(9.5))
                    .foregroundStyle(line.kind == .added ? Palette.accent : Palette.secondaryText)
                    .lineLimit(1)
            }
            HStack(spacing: 6) {
                if proposal.status == .pendingReview || proposal.status == .reverted {
                    Button(UnbinL10n.t("Accept", "接受")) {
                        _ = try? WorkbenchReviewService.accept(proposalID: proposal.id, projectID: project.id, ghidraResult: analysis)
                        reloadAnnotations()
                    }
                    .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                    .controlSize(.mini)
                }
                if proposal.status == .pendingReview {
                    Button(UnbinL10n.t("Reject", "拒绝")) {
                        _ = try? WorkbenchReviewService.reject(proposalID: proposal.id, projectID: project.id)
                        reloadAnnotations()
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.mini)
                }
                if proposal.status == .accepted {
                    Button(UnbinL10n.t("Undo", "撤销")) {
                        _ = try? WorkbenchReviewService.undo(proposalID: proposal.id, projectID: project.id, ghidraResult: analysis)
                        reloadAnnotations()
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.mini)
                }
            }
        }
        .padding(7)
        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 5))
        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Palette.line, lineWidth: 1))
    }

    @ViewBuilder
    var targetAndEnginesTab: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let sel = selectedFunction {
                let fn = sel.function
                VStack(alignment: .leading, spacing: 6) {
                    Text(UnbinL10n.t("Selected Function", "当前选中函数"))
                        .font(RevoType.section(12))
                        .foregroundStyle(Palette.ink)
                    metadataRow(UnbinL10n.t("Name", "函数名称"), displayName(for: fn), selectable: true)
                    metadataRow(UnbinL10n.t("Entry", "入口地址"), "\(fn.entryAddress) (\(fn.imageRelativeOffset))", selectable: true)
                    metadataRow(UnbinL10n.t("Size", "函数体量"), "\(fn.bodyBytes) B")
                    if let arch = project.facts?.architectures.first {
                        metadataRow(UnbinL10n.t("Arch", "架构"), arch)
                    }
                    metadataRow(UnbinL10n.t("Calls", "调用关系"), UnbinL10n.t("In \(sel.inboundCallCount) · Out \(fn.calledAddresses.count)", "调用方 \(sel.inboundCallCount) · 被调方 \(fn.calledAddresses.count)"))
                    metadataRow(UnbinL10n.t("Decompile", "反编译状态"), fn.decompilationStatus)
                }
                .padding(10)
                .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))
            }

            Text(UnbinL10n.t("Target Info", "目标文件信息"))
                .font(RevoType.section(12))
                .foregroundStyle(Palette.ink)

            if let currentNode {
                metadataRow(UnbinL10n.t("Node", "当前节点"), currentNode.name, selectable: true)
                metadataRow(UnbinL10n.t("Kind", "类型"), typeLabel(for: currentNode))
            }
            if let facts = project.facts {
                metadataRow(UnbinL10n.t("Format", "格式"), UnbinL10n.displayFormat(facts.format))
                metadataRow(UnbinL10n.t("Platform / Arch", "平台 / 架构"), "\(UnbinL10n.displayPlatform(facts.platform)) · \(facts.architectures.joined(separator: ", "))")
                metadataRow(UnbinL10n.t("Size", "文件体积"), ByteCountFormatter.string(fromByteCount: facts.bytes, countStyle: .file))
                metadataRow(UnbinL10n.t("Encryption", "加密检测"), facts.encrypted == true ? UnbinL10n.t("Encrypted (cryptid=1)", "检测到加密段 (cryptid=1)") : UnbinL10n.t("Unencrypted", "未加密"))
                metadataRow(UnbinL10n.t("Symbols / Libs", "符号 / 依赖"), UnbinL10n.t("\(facts.symbols.count) symbols · \(facts.dependencies.count) libs", "\(facts.symbols.count) 符号 · \(facts.dependencies.count) 动态库"))
                if let browserData {
                    let decompiled = browserData.analysis.functions.filter { $0.decompilationStatus == "decompiled" }.count
                    metadataRow(UnbinL10n.t("Ghidra", "Ghidra 恢复"), UnbinL10n.t("\(decompiled)/\(browserData.analysis.functions.count) funcs", "\(decompiled)/\(browserData.analysis.functions.count) 函数"))
                }
                if !facts.sha256.isEmpty {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text("SHA-256")
                            .font(RevoType.body(11))
                            .foregroundStyle(Palette.secondaryText)
                            .frame(width: 72, alignment: .leading)
                        Text(String(facts.sha256.prefix(16)) + "…")
                            .font(RevoType.mono(10.5))
                            .foregroundStyle(Palette.ink)
                        Spacer()
                        Button(UnbinL10n.t("Copy", "复制")) {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(facts.sha256, forType: .string)
                        }
                        .buttonStyle(.plain)
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.accent)
                    }
                }
                if !facts.warnings.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(facts.warnings, id: \.self) { warning in
                            Label(warning, systemImage: "exclamationmark.triangle.fill")
                                .font(RevoType.caption(10))
                                .foregroundStyle(Palette.warning)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(7)
                    .background(Palette.warning.opacity(0.09), in: RoundedRectangle(cornerRadius: 5))
                }
            }

            // Mach-O / ObjC metadata links
            if let facts = project.facts, let browserData {
                let report = WorkbenchQueryService.correlateMachOEvidence(
                    facts: facts,
                    analysis: browserData.analysis,
                    annotations: annotationsByAddress
                )
                if !report.links.isEmpty {
                    DisclosureGroup(UnbinL10n.t("Metadata Links (\(report.links.count))", "元数据关联函数（\(report.links.count)）")) {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(report.links.prefix(12)) { link in
                                Button {
                                    jumpToFunction(offset: nil, symbol: link.matchedFunctionName)
                                } label: {
                                    HStack(spacing: 4) {
                                        Text(link.kind)
                                            .font(RevoType.mono(9))
                                            .foregroundStyle(Palette.muted)
                                        Text("\(link.label) → \(link.matchedFunctionName)")
                                            .font(RevoType.mono(10))
                                            .lineLimit(1)
                                            .foregroundStyle(Palette.accent)
                                    }
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.top, 4)
                    }
                    .font(RevoType.body(11))
                }
            }
        }

        engineAnalysisSection
        recoveredProjectSection
        autonomousPlanSection
    }

    @ViewBuilder
    var engineAnalysisSection: some View {
        if isTargetBinarySelected {
            let artifacts = analysisArtifacts ?? AnalysisArtifacts(automata: [], differentials: [], dynamicSlices: [], constraints: [], cegis: [])
            if !artifacts.isEmpty || selectedFunction != nil {
                Hairline()
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(UnbinL10n.t("Engines & Verification", "分析引擎与验证"))
                            .font(RevoType.section(12))
                            .foregroundStyle(Palette.ink)
                        Spacer()
                        if let selectedFunction {
                            let count = artifacts.count(for: selectedFunction.function)
                            Text(count > 0 ? UnbinL10n.t("\(count) results", "\(count) 项成果") : UnbinL10n.t("Current function", "当前函数"))
                                .font(RevoType.caption(10))
                                .foregroundStyle(count > 0 ? Palette.accent : Palette.muted)
                        }
                    }

                    if let selectedFunction {
                        functionAnalysisDetails(for: selectedFunction.function, in: artifacts)
                    } else {
                        projectAnalysisOverview(in: artifacts)
                    }
                }
            }
        }
    }

    @ViewBuilder
    func functionAnalysisDetails(for function: GhidraFunction, in artifacts: AnalysisArtifacts) -> some View {
        let cegisList = artifacts.cegis(for: function)
        let constraintList = artifacts.constraints(for: function)
        let sliceList = artifacts.dynamicSlices(for: function)
        let diffList = artifacts.differentials(for: function)
        let total = cegisList.count + constraintList.count + sliceList.count + diffList.count

        if total == 0 {
            let plan = AutomaticConstraintPlanner.plan(
                functions: [function],
                platform: project.facts?.platform ?? "macOS",
                architecture: project.facts?.architectures.first ?? "arm64",
                maximumCandidates: 3
            )
            if !plan.candidates.isEmpty {
                candidateSuggestionCard(plan: plan, function: function)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    Text(UnbinL10n.t("No function experiments run yet:", "当前函数尚未运行专项验证："))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.secondaryText)
                    HStack(spacing: 6) {
                        Button {
                            differentialTargetSymbol = function.name
                            differentialInitialBaselineJSON = "[\"0\"]"
                            differentialInitialVariantJSON = "[\"1\"]"
                            showDifferentialSheet = true
                        } label: {
                            Label(UnbinL10n.t("Differential", "差分对比"), systemImage: "arrow.triangle.branch")
                                .font(RevoType.caption(10).weight(.medium))
                        }
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                        .controlSize(.small)

                        Button {
                            dynamicSliceTargetFunction = function
                            showDynamicSliceSheet = true
                        } label: {
                            Label(UnbinL10n.t("Dynamic Slice", "动态切片"), systemImage: "point.filled.topleft.down.curvedto.point.bottomright.up")
                                .font(RevoType.caption(10).weight(.medium))
                        }
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                        .controlSize(.small)
                    }
                }
            }
        } else {
            ForEach(cegisList, id: \.evidenceID) { item in
                cegisCard(item, functionName: function.name)
            }
            ForEach(constraintList, id: \.evidenceID) { item in
                constraintCard(item, functionName: function.name)
            }
            ForEach(sliceList, id: \.expectedEvidenceID) { item in
                dynamicSliceCard(item, functionName: function.name)
            }
            ForEach(diffList, id: \.experimentID) { item in
                differentialCard(item, functionName: function.name)
            }
        }
    }

    func cegisCard(_ item: CEGISArtifact, functionName: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(UnbinL10n.t("CEGIS Synthesis", "CEGIS 归纳合成"))
                    .font(RevoType.caption(9.5).weight(.bold))
                    .foregroundStyle(Palette.success)
                Spacer()
                Text(UnbinL10n.t("Bounded Pass", "有界域通过"))
                    .font(RevoType.caption(9).weight(.semibold))
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .background(Palette.success.opacity(0.14), in: RoundedRectangle(cornerRadius: 3))
                    .foregroundStyle(Palette.success)
            }
            Text(item.result.sourceLikeFunction)
                .font(RevoType.mono(9.5))
                .foregroundStyle(Palette.ink)
                .padding(6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Palette.surface, in: RoundedRectangle(cornerRadius: 4))
                .textSelection(.enabled)
            HStack {
                Text(UnbinL10n.t("Domain [\(item.domain.lowerBound), \(item.domain.upperBound)] · \(item.result.iterations.count) iters", "域 [\(item.domain.lowerBound), \(item.domain.upperBound)] · \(item.result.iterations.count) 轮"))
                    .font(RevoType.caption(9.5))
                    .foregroundStyle(Palette.secondaryText)
                Spacer()
                Button {
                    presentedMermaid = MermaidDiagramItem(
                        title: UnbinL10n.t("CEGIS Flow · \(functionName)", "CEGIS 归纳合成流程图 · \(functionName)"),
                        content: item.toMermaid()
                    )
                } label: {
                    Label(UnbinL10n.t("Flow", "流程图"), systemImage: "arrow.triangle.branch")
                        .font(RevoType.caption(9.5))
                        .foregroundStyle(Palette.accent)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(8)
        .background(Palette.raisedSurface, in: RoundedRectangle(cornerRadius: 5))
        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Palette.line, lineWidth: 1))
    }

    func constraintCard(_ item: ConstraintSolvingArtifact, functionName: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(UnbinL10n.t("Z3 Constraint", "Z3 路径约束"))
                    .font(RevoType.caption(9.5).weight(.bold))
                    .foregroundStyle(Palette.accent)
                Spacer()
                Text(item.direction == .conditionTrue ? UnbinL10n.t("True Branch", "True 分支") : UnbinL10n.t("False Branch", "False 分支"))
                    .font(RevoType.caption(9).weight(.semibold))
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .background(Palette.accentSubtle, in: RoundedRectangle(cornerRadius: 3))
                    .foregroundStyle(Palette.accent)
            }
            Text(UnbinL10n.t("Condition: \(item.execution.extracted.sourceCondition)", "谓词: \(item.execution.extracted.sourceCondition)"))
                .font(RevoType.mono(9.5))
                .foregroundStyle(Palette.ink)
                .lineLimit(2)
            if let sol = item.execution.solution {
                let inputsSummary = sol.inputs.map { "\($0.key) = \($0.value)" }.joined(separator: ", ")
                HStack {
                    Text("SAT: \(inputsSummary.isEmpty ? UnbinL10n.t("Reachable", "有解") : inputsSummary)")
                        .font(RevoType.caption(9.5))
                        .foregroundStyle(Palette.success)
                    Spacer()
                    if !sol.inputs.isEmpty {
                        Button(UnbinL10n.t("Synthesize", "归纳合成")) { initiateCEGIS(from: item) }
                            .buttonStyle(.plain)
                            .font(RevoType.caption(9.5).weight(.medium))
                            .foregroundStyle(Palette.success)
                    }
                }
            } else {
                Text(UnbinL10n.t("Bounded Result: UNSAT", "有界域结果: UNSAT"))
                    .font(RevoType.caption(9.5))
                    .foregroundStyle(Palette.warning)
            }
            HStack {
                Text(item.execution.solverMetadata?.method ?? "Z3 QF_BV")
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.muted)
                Spacer()
                Button {
                    presentedMermaid = MermaidDiagramItem(
                        title: UnbinL10n.t("SMT Constraint Graph · \(functionName)", "SMT 分支约束求解图 · \(functionName)"),
                        content: item.toMermaid()
                    )
                } label: {
                    Label(UnbinL10n.t("Constraints", "约束图"), systemImage: "arrow.triangle.branch")
                        .font(RevoType.caption(9.5))
                        .foregroundStyle(Palette.accent)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(8)
        .background(Palette.raisedSurface, in: RoundedRectangle(cornerRadius: 5))
        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Palette.line, lineWidth: 1))
    }

    func dynamicSliceCard(_ item: DynamicSliceArtifact, functionName: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(UnbinL10n.t("Dynamic Slice", "因果动态切片"))
                    .font(RevoType.caption(9.5).weight(.bold))
                    .foregroundStyle(Palette.accent)
                Spacer()
                Text(UnbinL10n.t("\(item.result.includedEvents.count) events", "\(item.result.includedEvents.count) 指令事件"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
            }
            Text(UnbinL10n.t("Criterion: \(item.criterionVariable ?? item.criterionEventID)", "准则: \(item.criterionVariable ?? item.criterionEventID)"))
                .font(RevoType.mono(9.5))
                .foregroundStyle(Palette.ink)
            HStack {
                Text(UnbinL10n.t("Data deps \(item.result.dataDependencyCount) · Control deps \(item.result.controlDependencyCount)", "数据依赖 \(item.result.dataDependencyCount) · 控制依赖 \(item.result.controlDependencyCount)"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                Spacer()
                Button {
                    presentedMermaid = MermaidDiagramItem(
                        title: UnbinL10n.t("Slice Graph · \(functionName)", "因果切片流图 · \(functionName)"),
                        content: item.toMermaid()
                    )
                } label: {
                    Label(UnbinL10n.t("Slice", "切片图"), systemImage: "arrow.triangle.branch")
                        .font(RevoType.caption(9.5))
                        .foregroundStyle(Palette.accent)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(8)
        .background(Palette.raisedSurface, in: RoundedRectangle(cornerRadius: 5))
        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Palette.line, lineWidth: 1))
    }

    func differentialCard(_ item: DifferentialExecutionArtifact, functionName: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(UnbinL10n.t("Differential Trace", "差分分流对比"))
                    .font(RevoType.caption(9.5).weight(.bold))
                    .foregroundStyle(Palette.warning)
                Spacer()
                Text(UnbinL10n.t("+\(item.result.addedBasicBlocks.count) / -\(item.result.removedBasicBlocks.count) blocks", "+\(item.result.addedBasicBlocks.count) / -\(item.result.removedBasicBlocks.count) 基本块"))
                    .font(RevoType.mono(9))
                    .foregroundStyle(Palette.secondaryText)
            }
            HStack {
                Text(UnbinL10n.t("Repeats: \(item.result.repeatCount)", "重复采样 \(item.result.repeatCount) 次"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                Spacer()
                Button {
                    presentedMermaid = MermaidDiagramItem(
                        title: UnbinL10n.t("Differential Flow · \(functionName)", "差分执行分流图 · \(functionName)"),
                        content: item.toMermaid()
                    )
                } label: {
                    Label(UnbinL10n.t("Flow", "分流图"), systemImage: "arrow.triangle.branch")
                        .font(RevoType.caption(9.5))
                        .foregroundStyle(Palette.accent)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(8)
        .background(Palette.raisedSurface, in: RoundedRectangle(cornerRadius: 5))
        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Palette.line, lineWidth: 1))
    }

    func projectAnalysisOverview(in artifacts: AnalysisArtifacts) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            metadataRow(UnbinL10n.t("Automata", "主动状态机"), UnbinL10n.t("\(artifacts.automata.count) models", "\(artifacts.automata.count) 个模型"))
            metadataRow(UnbinL10n.t("Differential", "差分对比"), UnbinL10n.t("\(artifacts.differentials.count) runs", "\(artifacts.differentials.count) 组实验"))
            metadataRow(UnbinL10n.t("Dynamic Slices", "动态切片"), UnbinL10n.t("\(artifacts.dynamicSlices.count) slices", "\(artifacts.dynamicSlices.count) 份分析"))
            metadataRow(UnbinL10n.t("Constraints", "路径约束"), UnbinL10n.t("\(artifacts.constraints.count) branches", "\(artifacts.constraints.count) 处分支"))
            metadataRow(UnbinL10n.t("CEGIS", "CEGIS 合成"), UnbinL10n.t("\(artifacts.cegis.count) funcs", "\(artifacts.cegis.count) 个函数"))

            HStack(spacing: 6) {
                Button(UnbinL10n.t("Learn Automata…", "启动状态机学习…")) { showActiveAutomataSheet = true }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.small)
                Button(UnbinL10n.t("Differential Run…", "启动差分实验…")) {
                    differentialTargetSymbol = nil
                    differentialInitialBaselineJSON = nil
                    differentialInitialVariantJSON = nil
                    showDifferentialSheet = true
                }
                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                .controlSize(.small)
            }
        }
    }

    func candidateSuggestionCard(plan: AutomaticConstraintPlan, function: GhidraFunction) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(UnbinL10n.t("Branch Solve Candidates", "标量分支求解候选"))
                    .font(RevoType.caption(10).weight(.semibold))
                    .foregroundStyle(Palette.accent)
                Spacer()
                Text(UnbinL10n.t("\(plan.candidates.count)", "\(plan.candidates.count) 处"))
                    .font(RevoType.mono(9.5))
                    .foregroundStyle(Palette.accent)
            }
            ForEach(Array(plan.candidates.prefix(2).enumerated()), id: \.offset) { _, candidate in
                HStack(spacing: 6) {
                    Text(UnbinL10n.t("Branch #\(candidate.branchIndex + 1) · \(candidate.direction == .conditionTrue ? "True" : "False")", "分支 #\(candidate.branchIndex + 1) · \(candidate.direction == .conditionTrue ? "真" : "假")"))
                        .font(RevoType.mono(9.5))
                        .foregroundStyle(Palette.ink)
                    Spacer()
                    Button(UnbinL10n.t("Solve Z3", "Z3 求解")) {
                        solveCandidate(candidate, function: function)
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.mini)
                    .disabled(isSolvingBranch)
                    Button("CEGIS") {
                        initiateCEGIS(from: candidate, function: function)
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.mini)
                }
            }
        }
        .padding(8)
        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 5))
        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Palette.line, lineWidth: 1))
    }

    @ViewBuilder
    var recoveredProjectSection: some View {
        if project.completedStages.contains("Ghidra 反编译") || recoveredProjectReport != nil || recoveredProjectError != nil {
            Hairline()
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(UnbinL10n.t("Source Project", "候选源码工程"))
                        .font(RevoType.section(12))
                        .foregroundStyle(Palette.ink)
                    Spacer()
                    if let report = recoveredProjectReport {
                        Text(UnbinL10n.displayVerificationStatus(report.status))
                            .font(RevoType.caption(9.5).weight(.semibold))
                            .foregroundStyle(recoveredStatusColor(report.status))
                    }
                }

                // Mode selector + trigger
                HStack(spacing: 6) {
                    Menu {
                        ForEach(ReconstructionPipelineMode.allCases) { mode in
                            Button(mode.title) { reconstructionModeRaw = mode.rawValue }
                        }
                    } label: {
                        HStack(spacing: 4) {
                            Text(reconstructionMode.title)
                                .font(RevoType.caption(10.5).weight(.medium))
                                .foregroundStyle(Palette.ink)
                            Image(systemName: "chevron.up.chevron.down")
                                .font(.system(size: 8, weight: .semibold))
                                .foregroundStyle(Palette.secondaryText)
                        }
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 4))
                        .overlay(RoundedRectangle(cornerRadius: 4).strokeBorder(Palette.line, lineWidth: 1))
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                    .disabled(isReconstructingProject)
                    .accessibilityLabel(UnbinL10n.t("Source reconstruction mode", "源码重建模式"))

                    Button(isReconstructingProject ? UnbinL10n.t("Generating…", "生成中…") : UnbinL10n.t("Generate", "生成源码")) {
                        initiateSourceReconstruction()
                    }
                    .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                    .tint(Palette.accent)
                    .controlSize(.small)
                    .disabled(isReconstructingProject || !project.completedStages.contains("Ghidra 反编译"))
                }

                if isReconstructingProject, let stageLabel = model.reconstructionStageLabel {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.mini)
                        Text(UnbinL10n.displayReconstructionStage(stageLabel))
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.accent)
                            .lineLimit(2)
                    }
                }

                if let aiOutcome = lastAIStageOutcome {
                    metadataRow(UnbinL10n.t("AI Stage", "AI 阶段"), aiOutcome.statusSummary)
                }

                if let error = recoveredProjectError {
                    Text(error)
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.warning)
                        .fixedSize(horizontal: false, vertical: true)
                } else if let report = recoveredProjectReport {
                    metadataRow(UnbinL10n.t("Recovered", "恢复函数"), UnbinL10n.t("\(report.recoveredFunctionCount) (\(report.skippedFunctionCount) thunks skipped)", "\(report.recoveredFunctionCount)（跳过 \(report.skippedFunctionCount) 桩）"))
                    metadataRow(UnbinL10n.t("Build", "编译校验"), report.buildSucceeded ? UnbinL10n.t("Pass (\(report.repairAttempts.count) rounds)", "通过（\(report.repairAttempts.count) 轮）") : UnbinL10n.t("Failed", "未通过"))
                    let behaviorSummary: String = {
                        if report.behaviorCases.isEmpty {
                            return UnbinL10n.t("Not run (build check only)", "未执行（仅完成编译校验）")
                        }
                        let matched = report.behaviorCases.filter(\.matched).count
                        return UnbinL10n.t("\(matched)/\(report.behaviorCases.count) matched", "\(matched)/\(report.behaviorCases.count) 项一致")
                    }()
                    metadataRow(UnbinL10n.t("Behavior", "行为对比"), behaviorSummary)
                    if let zipURL = recoveredProjectZIPURL {
                        HStack(spacing: 6) {
                            if let recoveredNode = tree?.recoveredSourceNode() {
                                Button(UnbinL10n.t("Browse", "浏览工程")) {
                                    navigatorMode = "files"
                                    expandedPaths.insert("RecoveredProject")
                                    expandedPaths.insert("RecoveredProject/src")
                                    selectedPath = recoveredNode.relativePath
                                }
                                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                                .controlSize(.small)
                            }
                            Button(UnbinL10n.t("Export ZIP…", "导出工程 ZIP…")) { exportRecoveredProjectZIP(zipURL) }
                                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                                .controlSize(.small)
                            if report.buildSucceeded {
                                Button(UnbinL10n.t("Verify Behavior…", "有界验证…")) { showRecoveredBehaviorAuthSheet = true }
                                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                                    .controlSize(.small)
                            }
                        }
                    }
                }
            }
        }
    }

    func initiateSourceReconstruction() {
        guard !isReconstructingProject else { return }
        if reconstructionMode == .machineOnly {
            executeSourceReconstruction(mode: .machineOnly, remoteDataAuthorized: false)
            return
        }
        if let provider = SemanticProviderPreferences.configuration() {
            let isLoopback = SemanticAnalysisSkill.isLoopbackEndpoint(provider.endpoint)
                && !SemanticAnalysisSkill.cliTransports.contains(provider.transport)
            if !isLoopback {
                showAIRemoteConsentSheet = true
                return
            }
        }
        executeSourceReconstruction(mode: .machineWithAI, remoteDataAuthorized: false)
    }

    func executeSourceReconstruction(mode: ReconstructionPipelineMode, remoteDataAuthorized: Bool) {
        guard !isReconstructingProject else { return }
        isReconstructingProject = true
        recoveredProjectError = nil
        Task {
            defer { isReconstructingProject = false }
            do {
                let budget = try? SemanticProviderPreferences.maximumProjectTokenBudget()
                let result = try await model.runSourceReconstructionPipeline(
                    projectID: project.id,
                    mode: mode,
                    provider: SemanticProviderPreferences.configuration(),
                    remoteDataAuthorized: remoteDataAuthorized,
                    maxAIFunctions: 4,
                    maximumSemanticTokens: budget
                )
                recoveredProjectReport = result.report
                recoveredProjectZIPURL = result.zipURL
                lastAIStageOutcome = result.aiOutcome
                reloadAnnotations()
                await loadTree()
                if !result.report.buildSucceeded {
                    let detail = result.report.notes.last.map { " \($0)" } ?? ""
                    model.errorMessage = UnbinL10n.t("Source project build failed (\(UnbinL10n.displayVerificationStatus(result.report.status))).\(detail)", "源码工程重建完成但编译失败（状态：\(UnbinL10n.displayVerificationStatus(result.report.status))）。\(detail)")
                }
            } catch {
                recoveredProjectError = error.localizedDescription
                model.errorMessage = UnbinL10n.t("Source reconstruction failed: \(error.localizedDescription)", "源码工程重建失败：\(error.localizedDescription)")
            }
        }
    }

    var aiRemoteConsentSheet: some View {
        let provider = WorkbenchAIChatWiring.resolveActiveProviderConfiguration()
        let isChatConsent = pendingAIChatConsentAction != nil
        let targetName = project.facts?.name ?? project.name
        let budgetText: String = {
            if let limit = try? SemanticProviderPreferences.maximumProjectTokenBudget() {
                return UnbinL10n.t("\(limit) tokens / project", "\(limit) tokens / 项目")
            }
            return UnbinL10n.t("No token cap", "未设上限")
        }()
        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "network.badge.shield.half.filled")
                    .font(.system(size: 18))
                    .foregroundStyle(Palette.accent)
                VStack(alignment: .leading, spacing: 2) {
                    Text(UnbinL10n.t("Remote AI Authorization", "远程 AI 分析授权"))
                        .font(RevoType.section(15))
                        .foregroundStyle(Palette.ink)
                    Text(UnbinL10n.t("Review outbound scope and token cap.", "确认本次外发数据范围与预算控制"))
                        .font(RevoType.caption(11))
                        .foregroundStyle(Palette.secondaryText)
                }
                Spacer()
            }

            // Section 1: Model & Provider
            VStack(alignment: .leading, spacing: 6) {
                Text(UnbinL10n.t("Model & Transport", "模型与通道"))
                    .font(RevoType.caption(10.5).weight(.semibold))
                    .foregroundStyle(Palette.secondaryText)
                metadataRow(UnbinL10n.t("Model", "模型"), provider?.model ?? UnbinL10n.t("Unconfigured", "未配置"))
                metadataRow(UnbinL10n.t("Transport", "通信通道"), provider?.transport.title ?? UnbinL10n.t("Unconfigured", "未配置"))
                metadataRow(UnbinL10n.t("Endpoint", "服务端点"), provider?.endpoint.absoluteString ?? UnbinL10n.t("None", "无"), selectable: true)
            }
            .padding(10)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))

            // Section 2: Explicit Data Scope
            VStack(alignment: .leading, spacing: 6) {
                Text(UnbinL10n.t("Data Scope", "数据发送范围"))
                    .font(RevoType.caption(10.5).weight(.semibold))
                    .foregroundStyle(Palette.secondaryText)
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "arrow.up.circle")
                        .font(.system(size: 10.5))
                        .foregroundStyle(Palette.accent)
                    Text(isChatConsent
                         ? UnbinL10n.t("Sent: Bound context and sanitized prompt for \(targetName).", "发送：\(targetName) 的绑定上下文与脱敏提问。")
                         : UnbinL10n.t("Sent: Up to 4 high-priority pseudocode slices from \(targetName).", "发送：\(targetName) 最多 4 个高优先级伪代码切片与静态证据。"))
                        .font(RevoType.caption(11))
                        .foregroundStyle(Palette.ink)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 10.5))
                        .foregroundStyle(Palette.success)
                    Text(UnbinL10n.t("Not sent: Raw binary, app bundle, or unrelated files.", "不发送：原始二进制、完整应用包及无关文件。"))
                        .font(RevoType.caption(11))
                        .foregroundStyle(Palette.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(10)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))

            // Section 3: Budget Control & Provenance Note
            VStack(alignment: .leading, spacing: 6) {
                Text(UnbinL10n.t("Budget", "预算控制"))
                    .font(RevoType.caption(10.5).weight(.semibold))
                    .foregroundStyle(Palette.secondaryText)
                metadataRow(UnbinL10n.t("Project Limit", "项目上限"), budgetText)
                Text(UnbinL10n.t("AI outputs are labeled Inferred; denying falls back to local mode.", "所有 AI 产物标记为 Inferred；拒绝授权自动回退至本机模式。"))
                    .font(RevoType.caption(10.5))
                    .foregroundStyle(Palette.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(10)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))

            HStack(spacing: 8) {
                Button(UnbinL10n.t("Cancel", "取消")) {
                    pendingAIChatConsentAction = nil
                    showAIRemoteConsentSheet = false
                }
                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                .keyboardShortcut(.cancelAction)
                Spacer()
                if isChatConsent {
                    Button(UnbinL10n.t("Stay Offline", "保持离线")) { declinePendingAIChatRemoteConsent() }
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    Button(UnbinL10n.t("Authorize Session", "授权本次会话")) { authorizePendingAIChatRemoteConsent() }
                        .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                        .keyboardShortcut(.defaultAction)
                } else {
                    Button(UnbinL10n.t("Local Only", "仅用机器模式")) {
                        showAIRemoteConsentSheet = false
                        executeSourceReconstruction(mode: .machineWithAI, remoteDataAuthorized: false)
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    Button(UnbinL10n.t("Authorize & Run", "授权并运行")) {
                        showAIRemoteConsentSheet = false
                        executeSourceReconstruction(mode: .machineWithAI, remoteDataAuthorized: true)
                    }
                    .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                    .keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(18)
        .frame(width: 480)
    }

    @ViewBuilder
    var autonomousPlanSection: some View {
        if let plan = project.orchestrationState?.autonomousPlan {
            Hairline()
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(UnbinL10n.t("Research & Rebuild", "研究推进与工程重建"))
                        .font(RevoType.section(12))
                        .foregroundStyle(Palette.ink)
                    Spacer()
                    Text("\(plan.completedStepsCount)/\(plan.steps.count)")
                        .font(RevoType.mono(10))
                        .monospacedDigit()
                        .foregroundStyle(Palette.muted)
                }

                HStack(spacing: 6) {
                    Button {
                        guard !isReconstructingProject else { return }
                        isReconstructingProject = true
                        Task {
                            defer { isReconstructingProject = false }
                            do {
                                let (report, zipURL) = try await model.generateAndBuildRecoveredProject(projectID: project.id)
                                recoveredProjectReport = report
                                recoveredProjectZIPURL = zipURL
                                await loadTree()
                                if !report.buildSucceeded {
                                    let detail = report.notes.last.map { " \($0)" } ?? ""
                                    model.errorMessage = UnbinL10n.t("Source project build failed (\(UnbinL10n.displayVerificationStatus(report.status))). \(detail)", "源码工程重建完成但编译失败（状态：\(UnbinL10n.displayVerificationStatus(report.status))）。\(detail)")
                                }
                            } catch {
                                model.errorMessage = UnbinL10n.t("Source reconstruction failed: \(error.localizedDescription)", "源码工程重建失败：\(error.localizedDescription)")
                            }
                        }
                    } label: {
                        Label(isReconstructingProject ? UnbinL10n.t("Rebuilding…", "重建中…") : UnbinL10n.t("Rebuild", "重建"), systemImage: "hammer")
                            .font(RevoType.caption(10.5))
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.small)
                    .disabled(isReconstructingProject || !project.completedStages.contains("Ghidra 反编译"))

                    Button {
                        presentedMermaid = MermaidDiagramItem(
                            title: UnbinL10n.t("Research Plan · \(plan.goal.title)", "研究计划流程图 · \(plan.goal.title)"),
                            content: plan.toMermaid()
                        )
                    } label: {
                        Label(UnbinL10n.t("Plan", "计划图"), systemImage: "point.filled.topleft.down.curvedto.point.bottomright.up")
                            .font(RevoType.caption(10.5))
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.small)

                    Button(UnbinL10n.t("Step", "推进")) {
                        Task {
                            do {
                                _ = try await model.executeAutonomousPlanSteps(projectID: project.id, maxSteps: 3)
                            } catch {
                                model.errorMessage = UnbinL10n.t("Step failed: \(error.localizedDescription)", "推进计划失败：\(error.localizedDescription)")
                            }
                        }
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.small)
                }

                if !plan.steps.isEmpty {
                    DisclosureGroup(UnbinL10n.t("Plan Steps (\(plan.completedStepsCount)/\(plan.steps.count))", "计划步骤（\(plan.completedStepsCount)/\(plan.steps.count)）")) {
                        VStack(alignment: .leading, spacing: 5) {
                            ForEach(Array(plan.steps.enumerated()), id: \.element.id) { index, step in
                                HStack(spacing: 5) {
                                    planStepStatusView(step.status)
                                    Text("\(index + 1). \(step.title)")
                                        .font(RevoType.caption(10))
                                        .foregroundStyle(Palette.ink)
                                        .lineLimit(1)
                                    Spacer()
                                    if step.targetOffset != nil || step.targetSymbol != nil {
                                        Button {
                                            jumpToFunction(offset: step.targetOffset, symbol: step.targetSymbol)
                                        } label: {
                                            Image(systemName: "arrow.right.circle")
                                                .font(.system(size: 10))
                                                .foregroundStyle(Palette.accent)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                        }
                        .padding(.top, 4)
                    }
                    .font(RevoType.caption(11))
                }
            }
        }
    }

}
