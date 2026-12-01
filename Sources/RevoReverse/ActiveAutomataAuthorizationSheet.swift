import AppKit
import SwiftUI

/// Native macOS modal sheet for configuring and explicitly authorizing Engine 1 Active Automata Learning.
struct ActiveAutomataAuthorizationSheet: View {
    let project: StudyProject
    let onDismiss: () -> Void
    let onCompleted: () -> Void

    @Environment(ResearchCoordinator.self) private var model

    @State private var symbolsText: String = "read, write, reset"
    @State private var equivalenceDepth: Int = 3
    @State private var maximumQueries: Int = 200
    @State private var perQueryTimeout: TimeInterval = 5
    @State private var isRunning = false
    @State private var userConfirmedExecution = false
    @State private var errorMessage: String?
    @State private var cancellationToken: ProcessCancellationToken?

    private var parsedAlphabet: [String]? {
        let items = symbolsText.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let unique = Array(NSOrderedSet(array: items)) as? [String] ?? []
        guard (1...4).contains(unique.count),
              unique.allSatisfy({ $0.utf8.count <= 64 && !$0.utf8.contains(0) }) else {
            return nil
        }
        return unique
    }

    private var isTargetEligible: Bool {
        guard let facts = project.facts else { return false }
        return facts.encrypted != true
            && facts.format == "Mach-O"
            && facts.platform == "macOS"
            && facts.architectures.contains("arm64")
    }

    private var canAuthorize: Bool {
        !isRunning && isTargetEligible && userConfirmedExecution && parsedAlphabet != nil && (1...4).contains(equivalenceDepth)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            // Header
            HStack(spacing: 8) {
                Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                    .font(.system(size: 18))
                    .foregroundStyle(Color.teal)
                VStack(alignment: .leading, spacing: 2) {
                    Text(UnbinL10n.t("Automata Learning", "主动状态机学习配置与授权"))
                        .font(RevoType.section(16))
                        .foregroundStyle(Palette.ink)
                    Text(UnbinL10n.t("Engine 1 · Active Automata Learning (Angluin L* / Mealy)", "Engine 1 · 主动状态机学习 (Angluin L* / Mealy)"))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.secondaryText)
                }
                Spacer()
            }

            // Project / Target Info
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(project.facts?.name ?? UnbinL10n.t("Target Binary", "目标二进制"))
                        .font(RevoType.mono(11).weight(.bold))
                        .foregroundStyle(Palette.ink)
                    Spacer()
                    Text(project.facts?.architectures.joined(separator: ", ") ?? "")
                        .font(RevoType.mono(10))
                        .foregroundStyle(Palette.secondaryText)
                }
                Text(UnbinL10n.t("Source: \(project.sourcePath)", "来源路径: \(project.sourcePath)"))
                    .font(RevoType.mono(9))
                    .foregroundStyle(Palette.secondaryText)
                    .lineLimit(1)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))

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

            // Configuration Form
            VStack(alignment: .leading, spacing: 10) {
                Text(UnbinL10n.t("Input Alphabet & Parameters", "输入符号字母表与学习参数"))
                    .font(RevoType.section(11))
                    .foregroundStyle(Palette.ink)

                VStack(alignment: .leading, spacing: 2) {
                    Text(UnbinL10n.t("Alphabet (comma-separated, 1...4 symbols)", "输入字母表 (逗号分隔，1...4 个符号)"))
                        .font(RevoType.caption(9))
                        .foregroundStyle(Palette.secondaryText)
                    TextField(UnbinL10n.t("e.g. read, write, reset", "例如 read, write, reset"), text: $symbolsText)
                        .textFieldStyle(.roundedBorder)
                        .disabled(isRunning)
                }

                if let alphabet = parsedAlphabet {
                    Text(UnbinL10n.t("Symbols: [\(alphabet.joined(separator: ", "))] · \(alphabet.count) inputs", "有效符号集: [\(alphabet.joined(separator: ", "))] · 共 \(alphabet.count) 个"))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.success)
                } else {
                    Text(UnbinL10n.t("Enter 1...4 comma-separated symbols (max 64 chars each).", "请输入 1...4 个有效的逗号分隔符号（每个限 64 字符）。"))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.warning)
                }

                HStack(spacing: 16) {
                    Stepper(UnbinL10n.t("Equivalence Depth: \(equivalenceDepth)", "等价测试深度: \(equivalenceDepth)"), value: $equivalenceDepth, in: 1...4)
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.ink)
                        .disabled(isRunning)

                    Stepper(UnbinL10n.t("Max Queries: \(maximumQueries)", "最大查询次数: \(maximumQueries)"), value: $maximumQueries, in: 50...500, step: 50)
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.ink)
                        .disabled(isRunning)
                }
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
                Text(UnbinL10n.t("• Runs this macOS binary (5s/query, max \(maximumQueries) queries).", "• 将运行项目 macOS 程序（5s/查询，最多 \(maximumQueries) 次）。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                Text(UnbinL10n.t("• Unsandboxed under current user privileges.", "• 按普通用户权限无沙盒运行。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                Text(UnbinL10n.t("• Learned Mealy model covers observable behavior up to depth \(equivalenceDepth).", "• 学得 Mealy 状态机仅覆盖等价深度 ≤ \(equivalenceDepth) 的行为。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
            }
            .padding(10)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6))

            Toggle(UnbinL10n.t("I confirm this binary is trusted and authorize bounded automata queries.", "我已确认目标可信，并授权执行上述状态学习查询。"), isOn: $userConfirmedExecution)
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
                        model.cancelActiveAutomataExperiment(projectID: project.id)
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
                        Text(UnbinL10n.t("Learning automata…", "正在进行主动状态学习…"))
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.secondaryText)
                    }
                }

                Button(UnbinL10n.t("Authorize & Run", "授权并运行")) {
                    executeLearning()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!canAuthorize)
            }
        }
        .padding(20)
        .frame(width: 480)
        .onChange(of: symbolsText) { _, _ in userConfirmedExecution = false }
        .onChange(of: equivalenceDepth) { _, _ in userConfirmedExecution = false }
        .onChange(of: maximumQueries) { _, _ in userConfirmedExecution = false }
    }

    private func executeLearning() {
        guard let alphabet = parsedAlphabet, canAuthorize else { return }
        isRunning = true
        errorMessage = nil
        let token = ProcessCancellationToken()
        cancellationToken = token
        let experimentID = UUID().uuidString

        Task {
            do {
                _ = try await model.runActiveAutomataExperiment(
                    projectID: project.id,
                    experimentID: experimentID,
                    alphabet: alphabet,
                    maximumQueries: maximumQueries,
                    equivalenceDepth: equivalenceDepth,
                    perQueryTimeout: perQueryTimeout,
                    runtimeExecutionAuthorized: true,
                    cancellationToken: token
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
                    if (error as? ProcessRunnerError) == .cancelled {
                        errorMessage = UnbinL10n.t("Automata learning stopped; model not saved.", "状态学习已中止；未保存模型。")
                    } else {
                        errorMessage = error.localizedDescription
                    }
                }
            }
        }
    }
}
