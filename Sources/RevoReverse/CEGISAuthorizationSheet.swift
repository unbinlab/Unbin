import AppKit
import SwiftUI

/// Parameters passed to initiate a bounded CEGIS inductive synthesis session in the IDE.
struct CEGISAuthorizationRequest: Identifiable, Sendable {
    let id: UUID
    var function: GhidraFunction
    var constraintEvidenceID: String?
    var seedValue: Int64?
    var initialLowerBound: Int64
    var initialUpperBound: Int64
    var maximumNodes: Int

    init(
        id: UUID = UUID(),
        function: GhidraFunction,
        constraintEvidenceID: String? = nil,
        seedValue: Int64? = nil,
        initialLowerBound: Int64 = -16,
        initialUpperBound: Int64 = 16,
        maximumNodes: Int = 7
    ) {
        self.id = id
        self.function = function
        self.constraintEvidenceID = constraintEvidenceID
        self.seedValue = seedValue
        self.initialLowerBound = initialLowerBound
        self.initialUpperBound = initialUpperBound
        self.maximumNodes = maximumNodes
    }
}

/// Native macOS modal sheet for configuring and explicitly authorizing Engine 5 CEGIS.
struct CEGISAuthorizationSheet: View {
    let project: StudyProject
    let request: CEGISAuthorizationRequest
    let onDismiss: () -> Void
    let onCompleted: () -> Void

    @Environment(ResearchCoordinator.self) private var model

    @State private var lowerBoundText: String
    @State private var upperBoundText: String
    @State private var maximumNodes: Int
    @State private var isRunning = false
    @State private var userConfirmedExecution = false
    @State private var errorMessage: String?
    @State private var cancellationToken: ProcessCancellationToken?

    init(
        project: StudyProject,
        request: CEGISAuthorizationRequest,
        onDismiss: @escaping () -> Void,
        onCompleted: @escaping () -> Void
    ) {
        self.project = project
        self.request = request
        self.onDismiss = onDismiss
        self.onCompleted = onCompleted
        _lowerBoundText = State(initialValue: String(request.initialLowerBound))
        _upperBoundText = State(initialValue: String(request.initialUpperBound))
        _maximumNodes = State(initialValue: request.maximumNodes)
    }

    private var parsedLowerBound: Int64? {
        Int64(lowerBoundText.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private var parsedUpperBound: Int64? {
        Int64(upperBoundText.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private var parsedDomain: ClosedRange<Int64>? {
        guard let lower = parsedLowerBound, let upper = parsedUpperBound, lower <= upper else { return nil }
        let span = upper.subtractingReportingOverflow(lower)
        guard !span.overflow, span.partialValue >= 0, span.partialValue < 256 else { return nil }
        return lower...upper
    }

    private var domainContainsSeed: Bool {
        guard let domain = parsedDomain else { return false }
        if let seed = request.seedValue {
            return domain.contains(seed)
        }
        return true
    }

    private var isTargetEligible: Bool {
        guard let facts = project.facts else { return false }
        return facts.encrypted != true
            && facts.format == "Mach-O"
            && facts.platform == "macOS"
            && facts.architectures.contains("arm64")
    }

    private var canAuthorize: Bool {
        !isRunning && isTargetEligible && userConfirmedExecution && parsedDomain != nil && domainContainsSeed && (1...7).contains(maximumNodes)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            // Header
            HStack(spacing: 8) {
                Image(systemName: "wand.and.stars")
                    .font(.system(size: 18))
                    .foregroundStyle(Palette.success)
                VStack(alignment: .leading, spacing: 2) {
                    Text(UnbinL10n.t("CEGIS Synthesis", "CEGIS 归纳合成配置与授权"))
                        .font(RevoType.section(16))
                        .foregroundStyle(Palette.ink)
                    Text(UnbinL10n.t("Engine 5 · Bounded Counterexample-Guided Synthesis", "Engine 5 · 反例引导归纳合成"))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.secondaryText)
                }
                Spacer()
            }

            // Function Information Card
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(request.function.name)
                        .font(RevoType.mono(11).weight(.bold))
                        .foregroundStyle(Palette.ink)
                        .lineLimit(1)
                    Spacer()
                    Text("Offset: \(request.function.imageRelativeOffset)")
                        .font(RevoType.mono(10))
                        .foregroundStyle(Palette.secondaryText)
                }
                if !request.function.signature.isEmpty {
                    Text(request.function.signature)
                        .font(RevoType.mono(10))
                        .foregroundStyle(Palette.secondaryText)
                        .lineLimit(2)
                }
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))

            // Initial Seed Badge (if derived from SMT constraint)
            if let seed = request.seedValue {
                HStack(spacing: 6) {
                    Image(systemName: "number.circle.fill")
                        .foregroundStyle(Palette.accent)
                    Text(UnbinL10n.t("Seed sample: \(seed)", "初始约束种子样本: \(seed)"))
                        .font(RevoType.caption(10).weight(.medium))
                        .foregroundStyle(Palette.ink)
                    if let evidenceID = request.constraintEvidenceID {
                        Text("(\(evidenceID))")
                            .font(RevoType.mono(9))
                            .foregroundStyle(Palette.secondaryText)
                            .lineLimit(1)
                    }
                    Spacer()
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Palette.accent.opacity(0.1), in: RoundedRectangle(cornerRadius: 6))
            }

            // Ineligibility Warning
            if !isTargetEligible {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(Palette.error)
                        .font(.system(size: 14))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(UnbinL10n.t("Target Unsupported", "目标平台不支持本地执行"))
                            .font(RevoType.caption(11).weight(.bold))
                            .foregroundStyle(Palette.error)
                        Text(UnbinL10n.t("Requires unencrypted macOS ARM64 Mach-O (found: \(UnbinL10n.displayPlatform(project.facts?.platform ?? "未知")) / \(UnbinL10n.displayFormat(project.facts?.format ?? "未知"))).", "仅接受未加密 macOS ARM64 Mach-O（当前：\(UnbinL10n.displayPlatform(project.facts?.platform ?? "未知")) / \(UnbinL10n.displayFormat(project.facts?.format ?? "未知"))）。"))
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.secondaryText)
                    }
                }
                .padding(10)
                .background(Palette.error.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            }

            // Domain & Parameters Configuration
            VStack(alignment: .leading, spacing: 10) {
                Text(UnbinL10n.t("Finite Domain & Parameters", "输入有限域与合成参数"))
                    .font(RevoType.section(11))
                    .foregroundStyle(Palette.ink)

                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(UnbinL10n.t("Lower Bound", "输入下界"))
                            .font(RevoType.caption(9))
                            .foregroundStyle(Palette.secondaryText)
                        TextField(UnbinL10n.t("e.g. -16", "例如 -16"), text: $lowerBoundText)
                            .textFieldStyle(.roundedBorder)
                            .disabled(isRunning)
                    }
                    Text(UnbinL10n.t("to", "至"))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.secondaryText)
                        .padding(.top, 14)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(UnbinL10n.t("Upper Bound", "输入上界"))
                            .font(RevoType.caption(9))
                            .foregroundStyle(Palette.secondaryText)
                        TextField(UnbinL10n.t("e.g. 16", "例如 16"), text: $upperBoundText)
                            .textFieldStyle(.roundedBorder)
                            .disabled(isRunning)
                    }
                }

                // Domain validation feedback
                if let domain = parsedDomain {
                    if !domainContainsSeed, let seed = request.seedValue {
                        Text(UnbinL10n.t("Domain must include seed \(seed).", "输入域必须包含初始种子样本 \(seed)。"))
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.error)
                    } else {
                        Text(UnbinL10n.t("Domain: [\(domain.lowerBound), \(domain.upperBound)] · \(domain.count) inputs", "有效有限域: [\(domain.lowerBound), \(domain.upperBound)] · \(domain.count) 个输入"))
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.success)
                    }
                } else {
                    Text(UnbinL10n.t("Enter a signed 64-bit integer range (1...256 inputs).", "请输入合法的有符号 64 位整数区间（1...256 个输入）。"))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.warning)
                }

                Stepper(UnbinL10n.t("Max AST Nodes: \(maximumNodes)", "最大语法树节点: \(maximumNodes)"), value: $maximumNodes, in: 1...7)
                    .font(RevoType.caption(10))
                    .foregroundStyle(Palette.ink)
                    .disabled(isRunning)
            }
            .padding(10)
            .background(Palette.raisedSurface, in: RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))

            // Safety and Scope Notice
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 4) {
                    Image(systemName: "shield.lefthalf.filled")
                        .foregroundStyle(Palette.accent)
                        .font(.system(size: 10))
                    Text(UnbinL10n.t("Execution & Safety", "执行与安全边界"))
                        .font(RevoType.caption(10).weight(.bold))
                        .foregroundStyle(Palette.accent)
                }
                Text(UnbinL10n.t("• Runs this macOS binary (10s/input, 10m total).", "• 将运行项目中的 macOS 程序（10s/输入，总限 10m）。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                Text(UnbinL10n.t("• Unsandboxed under current user privileges.", "• 按普通用户权限无沙盒运行。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                Text(UnbinL10n.t("• Bounded to the selected integer domain only.", "• 结论仅代表所选有限整数域内等价，不代表全域等价。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
            }
            .padding(10)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6))

            Toggle(UnbinL10n.t("I confirm this binary is trusted and authorize bounded CEGIS execution.", "我已确认目标可信，并授权执行有限域 CEGIS 验证。"), isOn: $userConfirmedExecution)
                .font(RevoType.caption(10))
                .foregroundStyle(Palette.ink)
                .disabled(isRunning || !isTargetEligible)

            // Error Banner
            if let error = errorMessage {
                HStack {
                    Image(systemName: "exclamationmark.circle.fill")
                        .foregroundStyle(Palette.error)
                    Text(error)
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.error)
                        .lineLimit(2)
                    Spacer()
                }
                .padding(8)
                .background(Palette.error.opacity(0.1), in: RoundedRectangle(cornerRadius: 4))
            }

            // Actions
            HStack {
                if isRunning {
                    Button(UnbinL10n.t("Stop", "中止运行")) {
                        cancellationToken?.cancel()
                    }
                    .keyboardShortcut(.cancelAction)
                } else {
                    Button(UnbinL10n.t("Cancel", "取消")) {
                        onDismiss()
                    }
                    .keyboardShortcut(.cancelAction)
                }

                Spacer()

                if isRunning {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text(UnbinL10n.t("Synthesizing…", "正在合成…"))
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.secondaryText)
                    }
                }

                Button(UnbinL10n.t("Authorize & Run", "授权并运行")) {
                    executeCEGIS()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!canAuthorize)
            }
        }
        .padding(20)
        .frame(width: 480)
        .onChange(of: lowerBoundText) { _, _ in userConfirmedExecution = false }
        .onChange(of: upperBoundText) { _, _ in userConfirmedExecution = false }
        .onChange(of: maximumNodes) { _, _ in userConfirmedExecution = false }
    }

    private func executeCEGIS() {
        guard let domain = parsedDomain, canAuthorize else { return }
        isRunning = true
        errorMessage = nil
        let token = ProcessCancellationToken()
        cancellationToken = token

        Task {
            do {
                _ = try await model.dispatchCEGISValidation(
                    projectID: project.id,
                    functionOffset: request.function.imageRelativeOffset,
                    domain: domain,
                    maximumNodes: maximumNodes,
                    runtimeExecutionAuthorized: true,
                    cancellationToken: token,
                    constraintEvidenceID: request.constraintEvidenceID
                )
                await MainActor.run {
                    isRunning = false
                    userConfirmedExecution = false
                    cancellationToken = nil
                    onCompleted()
                    onDismiss()
                }
            } catch {
                await MainActor.run {
                    isRunning = false
                    userConfirmedExecution = false
                    cancellationToken = nil
                    if (error as? CEGISError) == .cancelled {
                        errorMessage = UnbinL10n.t("CEGIS cancelled; no candidate saved.", "CEGIS 已取消；未保存候选结果。")
                    } else {
                        errorMessage = error.localizedDescription
                    }
                }
            }
        }
    }
}
