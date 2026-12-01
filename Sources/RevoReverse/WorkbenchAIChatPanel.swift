import SwiftUI

// MARK: - Compact Right-Pane AI Chat Panel (Task 277)

struct WorkbenchAIChatPanel: View {
    @Bindable var controller: WorkbenchAIChatController
    let analysis: GhidraResult?
    let browserData: GhidraBrowserData?
    let onSendPrompt: () -> Void
    let onPerformJump: (WorkbenchEvidenceJumpAction) -> Void
    var onApproveAndResume: ((WorkbenchAIPendingApproval) -> Void)? = nil
    var onResumeSession: (() -> Void)? = nil

    var body: some View {
        VStack(spacing: 0) {
            contextHeader
            Hairline()

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    if !controller.planSteps.isEmpty {
                        planSection
                    }

                    if !controller.pendingApprovals.isEmpty {
                        pendingApprovalsSection
                    }

                    if !controller.toolActivities.isEmpty {
                        toolActivitiesSection
                    }

                    if let failure = controller.failureReason, !failure.isEmpty {
                        failureBanner(failure)
                    }

                    conversationSection
                }
                .padding(10)
            }
            .background(Palette.sidebar)

            Hairline()
            composerBar
        }
        .background(Palette.sidebar)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("workbench-ai-chat-panel")
    }

    private var contextHeader: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Image(systemName: "function")
                    .font(.system(size: 10.5))
                    .foregroundStyle(Palette.muted)
                Text(controller.context.selectedFunctionName ?? controller.context.projectName)
                    .font(RevoType.mono(11).weight(.medium))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 4)
                if controller.context.boundEvidenceCount > 0 {
                    HStack(spacing: 3) {
                        Image(systemName: "doc.text.magnifyingglass")
                            .font(.system(size: 9.5))
                        Text("\(controller.context.boundEvidenceCount)")
                            .font(RevoType.mono(10))
                            .monospacedDigit()
                    }
                    .foregroundStyle(Palette.muted)
                    .help(UnbinL10n.t("\(controller.context.boundEvidenceCount) evidence", "\(controller.context.boundEvidenceCount) 条证据"))
                }
            }
            HStack(spacing: 6) {
                Text(controller.activeModelLabel)
                    .font(RevoType.mono(9.5))
                    .foregroundStyle(Palette.muted)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if controller.isMockOnly {
                    Text(UnbinL10n.t("Mock", "模拟"))
                        .font(RevoType.caption(9).weight(.medium))
                        .foregroundStyle(Palette.warning)
                }
                if controller.hasOfflineFallback {
                    Text(UnbinL10n.t("Fallback", "已回退"))
                        .font(RevoType.caption(9).weight(.medium))
                        .foregroundStyle(Palette.warning)
                }
                Spacer(minLength: 4)
                if controller.completedTurns > 0 || controller.usage.tokensUsed > 0 {
                    Text("\(controller.completedTurns)t · \(controller.usage.tokensUsed) tok")
                        .font(RevoType.mono(9.5))
                        .monospacedDigit()
                        .foregroundStyle(Palette.muted)
                }
                if controller.canResumeSession && !controller.isRunning {
                    Button(UnbinL10n.t("Resume", "继续")) {
                        onResumeSession?()
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.mini)
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
    }

    private var planSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(UnbinL10n.t("Plan", "计划"))
                .font(RevoType.section(11))
                .foregroundStyle(Palette.ink)
            ForEach(Array(controller.planSteps.enumerated()), id: \.offset) { idx, step in
                HStack(alignment: .top, spacing: 5) {
                    Text("\(idx + 1).")
                        .font(RevoType.mono(10))
                        .foregroundStyle(Palette.muted)
                    Text(step)
                        .font(RevoType.body(11))
                        .foregroundStyle(Palette.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.raisedSurface)
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private var pendingApprovalsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(UnbinL10n.t("Approval Required", "待批准"))
                .font(RevoType.section(11))
                .foregroundStyle(Palette.warning)

            ForEach(controller.pendingApprovals) { item in
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 6) {
                        Text(item.toolName)
                            .font(RevoType.mono(10.5))
                            .foregroundStyle(Palette.ink)
                        Spacer(minLength: 4)
                        Text(UnbinL10n.displayAgentSideEffect(item.sideEffect))
                            .font(RevoType.caption(9.5))
                            .foregroundStyle(Palette.warning)
                    }
                    Text(item.reason)
                        .font(RevoType.body(10.5))
                        .foregroundStyle(Palette.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 6) {
                        Button(UnbinL10n.t("Approve Once", "单次批准")) {
                            _ = controller.approvePending(approvalID: item.id, scope: .singleAction)
                            onApproveAndResume?(item)
                        }
                        .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                        .controlSize(.mini)

                        Button(UnbinL10n.t("Deny", "拒绝")) {
                            controller.denyPending(approvalID: item.id)
                        }
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                        .controlSize(.mini)
                    }
                }
                .padding(7)
                .background(Palette.surface)
                .clipShape(RoundedRectangle(cornerRadius: 5))
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.warning.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private var toolActivitiesSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(UnbinL10n.t("Tools", "工具"))
                .font(RevoType.section(11))
                .foregroundStyle(Palette.ink)
            ForEach(controller.toolActivities.suffix(8)) { item in
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 5) {
                        Text(item.toolName)
                            .font(RevoType.mono(10))
                            .foregroundStyle(Palette.ink)
                        Spacer(minLength: 4)
                        Text(item.status.title)
                            .font(RevoType.caption(9.5))
                            .foregroundStyle(colorForToolStatus(item.status))
                    }
                    if !item.summary.isEmpty {
                        Text(item.summary)
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.muted)
                            .lineLimit(2)
                    }
                    if !item.evidenceRefs.isEmpty {
                        citationRow(item.evidenceRefs)
                    }
                }
                .padding(.vertical, 3)
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.raisedSurface)
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private func failureBanner(_ reason: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(UnbinL10n.displayAgentSessionState(controller.sessionState))
                .font(RevoType.section(10.5))
                .foregroundStyle(Palette.error)
            Text(reason)
                .font(RevoType.body(10.5))
                .foregroundStyle(Palette.secondaryText)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.error.opacity(0.09))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private var conversationSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            if controller.messages.isEmpty {
                EmptyView()
            } else {
                ForEach(controller.messages) { msg in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(roleLabel(msg.role))
                            .font(RevoType.caption(9.5))
                            .foregroundStyle(Palette.muted)
                        Text(msg.text)
                            .font(RevoType.body(11.5))
                            .foregroundStyle(Palette.ink)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                        if !msg.evidenceRefs.isEmpty {
                            citationRow(msg.evidenceRefs)
                        }
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(msg.role == .user ? Palette.accent.opacity(0.08) : Palette.surface)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                }
            }
        }
    }

    private func citationRow(_ refs: [String]) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 4) {
                ForEach(refs, id: \.self) { ref in
                    Button {
                        if let action = WorkbenchAIChatReferenceResolver.resolve(
                            reference: ref,
                            analysis: analysis,
                            browserData: browserData
                        ) {
                            onPerformJump(action)
                        }
                    } label: {
                        Text(ref)
                            .font(RevoType.mono(9.5))
                            .foregroundStyle(Palette.accent)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Palette.accent.opacity(0.12))
                            .clipShape(RoundedRectangle(cornerRadius: 4))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(UnbinL10n.t("Jump to \(ref)", "跳转到 \(ref)"))
                }
            }
        }
    }

    private var composerBar: some View {
        let canSend = !controller.draftPrompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return HStack(spacing: 6) {
            TextField(UnbinL10n.t("Ask…", "提问…"), text: $controller.draftPrompt)
                .textFieldStyle(.plain)
                .font(RevoType.body(11.5))
                .disabled(controller.isRunning)
                .onSubmit {
                    if !controller.isRunning && canSend {
                        onSendPrompt()
                    }
                }
                .accessibilityLabel(UnbinL10n.t("AI prompt", "AI 输入框"))

            if controller.isRunning {
                Button {
                    controller.cancelActiveRun()
                } label: {
                    Image(systemName: "stop.fill")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(Palette.error)
                        .frame(width: 24, height: 24)
                        .background(Palette.error.opacity(0.14), in: Circle())
                }
                .buttonStyle(.plain)
                .help(UnbinL10n.t("Stop", "停止"))
                .accessibilityLabel(UnbinL10n.t("Stop", "停止"))
            } else {
                Button {
                    onSendPrompt()
                } label: {
                    Image(systemName: "arrow.up")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(canSend ? Color(red: 0.14, green: 0.47, blue: 0.96) : Palette.muted)
                        .frame(width: 24, height: 24)
                        .background(canSend ? Color.white : Palette.raisedSurface, in: Circle())
                }
                .buttonStyle(.plain)
                .disabled(!canSend)
                .help(UnbinL10n.t("Send", "发送"))
                .accessibilityLabel(UnbinL10n.t("Send", "发送"))
            }
        }
        .padding(.leading, 12)
        .padding(.trailing, 5)
        .frame(height: 34)
        .liquidGlassCapsule()
        .padding(8)
    }

    private func roleLabel(_ role: WorkbenchAIChatMessage.Role) -> String {
        switch role {
        case .user: return UnbinL10n.t("You", "你")
        case .assistant: return "Unbin Agent"
        case .system: return UnbinL10n.t("System", "系统")
        }
    }

    private func colorForToolStatus(_ status: WorkbenchAIToolActivityItem.Status) -> Color {
        switch status {
        case .running: return Palette.accent
        case .succeeded: return Palette.success
        case .failed: return Palette.error
        case .approvalRequired: return Palette.warning
        }
    }
}
