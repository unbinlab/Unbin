import AppKit
import SwiftUI

/// Native macOS modal sheet for configuring and explicitly authorizing Engine 2 Differential Execution.
struct DifferentialAuthorizationSheet: View {
    let project: StudyProject
    var initialSymbol: String? = nil
    var initialBaselineJSON: String? = nil
    var initialVariantJSON: String? = nil
    let onDismiss: () -> Void
    let onCompleted: () -> Void

    @Environment(ResearchCoordinator.self) private var coordinator

    @State private var symbol: String
    @State private var baselineArgumentsJSON: String
    @State private var variantArgumentsJSON: String
    @State private var repeatCount: Int = 2
    @State private var adapter: DifferentialCollectorAdapter = .fridaStalker
    @State private var pythonPath: String
    @State private var isRunning = false
    @State private var progressMessage: String?
    @State private var errorMessage: String?
    @State private var userConfirmedExecution = false
    @State private var showAdvancedConfig = false
    @State private var cancellationToken: ProcessCancellationToken?

    init(project: StudyProject,
         initialSymbol: String? = nil,
         initialBaselineJSON: String? = nil,
         initialVariantJSON: String? = nil,
         onDismiss: @escaping () -> Void,
         onCompleted: @escaping () -> Void) {
        self.project = project
        self.initialSymbol = initialSymbol
        self.initialBaselineJSON = initialBaselineJSON
        self.initialVariantJSON = initialVariantJSON
        self.onDismiss = onDismiss
        self.onCompleted = onCompleted

        _symbol = State(initialValue: initialSymbol ?? "")
        _baselineArgumentsJSON = State(initialValue: initialBaselineJSON ?? "[\"0\"]")
        _variantArgumentsJSON = State(initialValue: initialVariantJSON ?? "[\"1\"]")

        let defaultFridaPython = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python").path
        if FileManager.default.isExecutableFile(atPath: defaultFridaPython) {
            _pythonPath = State(initialValue: defaultFridaPython)
        } else if FileManager.default.isExecutableFile(atPath: "/usr/bin/python3") {
            _pythonPath = State(initialValue: "/usr/bin/python3")
        } else {
            _pythonPath = State(initialValue: "/usr/local/bin/python3")
        }
    }

    private var isTargetEligible: Bool {
        guard let facts = project.facts else { return false }
        let binaryURL = URL(fileURLWithPath: project.sourcePath).standardizedFileURL
        let isSymlink = (try? binaryURL.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true
        return facts.encrypted != true
            && facts.format == "Mach-O"
            && facts.platform == "macOS"
            && facts.architectures.contains("arm64")
            && !isSymlink
            && FileManager.default.isExecutableFile(atPath: binaryURL.path)
    }

    private var decodedBaseline: [String]? {
        try? RuntimeArgumentList.decode(baselineArgumentsJSON)
    }

    private var decodedVariant: [String]? {
        try? RuntimeArgumentList.decode(variantArgumentsJSON)
    }

    private var validationErrorMessage: String? {
        guard isTargetEligible else {
            return UnbinL10n.t("Unsupported target: requires unencrypted, hash-matched macOS ARM64 Mach-O inside project.", "仅支持项目目录内、未加密且哈希一致的 macOS ARM64 可执行 Mach-O，不运行 IPA。")
        }
        guard let base = decodedBaseline else {
            return UnbinL10n.t("Invalid baseline argv: JSON string array (max 32 items, 4 KiB each).", "基线 argv 无效：请输入 JSON 字符串数组，最多 32 项。")
        }
        guard let variant = decodedVariant else {
            return UnbinL10n.t("Invalid variant argv: JSON string array (max 32 items, 4 KiB each).", "变体 argv 无效：请输入 JSON 字符串数组，最多 32 项。")
        }
        guard base != variant else {
            return UnbinL10n.t("Baseline and variant argv must differ.", "基线与变体参数相同；差分实验需要两组不同输入。")
        }
        if adapter == .fridaStalker {
            let trimmed = symbol.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else {
                return UnbinL10n.t("Enter an exported symbol to trace (e.g. main).", "请输入被追踪的导出符号名称（例如 main）。")
            }
            guard trimmed.utf8.count <= 512, !trimmed.utf8.contains(0) else {
                return UnbinL10n.t("Symbol contains invalid characters or exceeds 512 bytes.", "符号名称包含非法字符或超过 512 字节。")
            }
            guard FileManager.default.isExecutableFile(atPath: pythonPath) else {
                return UnbinL10n.t("Frida Python not executable: \(pythonPath).", "当前 Frida Python 不可执行：\(pythonPath)。")
            }
        }
        guard (2...5).contains(repeatCount) else {
            return UnbinL10n.t("Repeat count must be between 2 and 5.", "重复次数必须在 2 到 5 之间。")
        }
        guard userConfirmedExecution else {
            return UnbinL10n.t("Confirm local unsandboxed execution acknowledgement.", "请勾选确认已知晓本地无沙盒执行风险。")
        }
        return nil
    }

    private var canAuthorize: Bool {
        !isRunning && validationErrorMessage == nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Header
            HStack(spacing: 10) {
                Image(systemName: "arrow.triangle.branch")
                    .font(.system(size: 16))
                    .foregroundStyle(Palette.accent)
                VStack(alignment: .leading, spacing: 2) {
                    Text(UnbinL10n.t("Differential Run", "差分执行实验"))
                        .font(RevoType.section(15))
                        .foregroundStyle(Palette.ink)
                    Text("\(project.facts?.name ?? project.name) · \(project.facts?.architectures.joined(separator: ", ") ?? "")")
                        .font(RevoType.mono(10.5))
                        .foregroundStyle(Palette.secondaryText)
                }
                Spacer()
            }

            // Ineligibility Warning
            if !isTargetEligible {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(Palette.error)
                        .font(.system(size: 14))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(UnbinL10n.t("Target Unsupported", "目标平台不支持本地动态执行"))
                            .font(RevoType.caption(11).weight(.bold))
                            .foregroundStyle(Palette.error)
                        Text(UnbinL10n.t("Requires unencrypted, hash-matched macOS ARM64 Mach-O (found: \(UnbinL10n.displayPlatform(project.facts?.platform ?? "未知")) / \(UnbinL10n.displayFormat(project.facts?.format ?? "未知"))).", "仅支持项目内未加密 macOS ARM64 Mach-O（当前：\(UnbinL10n.displayPlatform(project.facts?.platform ?? "未知")) / \(UnbinL10n.displayFormat(project.facts?.format ?? "未知"))）。"))
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.secondaryText)
                    }
                }
                .padding(8)
                .background(Palette.error.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            }

            // Primary Configuration Form
            VStack(alignment: .leading, spacing: 10) {
                if adapter == .fridaStalker {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(UnbinL10n.t("Exported Symbol", "导出符号"))
                            .font(RevoType.caption(10.5).weight(.medium))
                            .foregroundStyle(Palette.secondaryText)
                        TextField(UnbinL10n.t("e.g. study_target or main", "例如 study_target 或 main"), text: $symbol)
                            .textFieldStyle(.roundedBorder)
                            .font(RevoType.mono(11.5))
                            .disabled(isRunning)
                    }
                }

                // Arguments
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(UnbinL10n.t("Baseline argv (JSON)", "基线参数 argv (JSON)"))
                            .font(RevoType.caption(10.5).weight(.medium))
                            .foregroundStyle(Palette.secondaryText)
                        TextField(UnbinL10n.t("e.g. [\"0\"]", "例如 [\"0\"]"), text: $baselineArgumentsJSON)
                            .textFieldStyle(.roundedBorder)
                            .font(RevoType.mono(11))
                            .disabled(isRunning)
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        Text(UnbinL10n.t("Variant argv (JSON)", "变体参数 argv (JSON)"))
                            .font(RevoType.caption(10.5).weight(.medium))
                            .foregroundStyle(Palette.secondaryText)
                        TextField(UnbinL10n.t("e.g. [\"1\"]", "例如 [\"1\"]"), text: $variantArgumentsJSON)
                            .textFieldStyle(.roundedBorder)
                            .font(RevoType.mono(11))
                            .disabled(isRunning)
                    }
                }

                // Presets
                HStack(spacing: 6) {
                    Text(UnbinL10n.t("Presets", "模板"))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.secondaryText)
                    presetButton("0 vs 1", base: "[\"0\"]", variant: "[\"1\"]")
                    presetButton("0 vs 7", base: "[\"0\"]", variant: "[\"7\"]")
                    presetButton(UnbinL10n.t("Empty vs Help", "空 vs 帮助"), base: "[]", variant: "[\"-h\"]")
                    presetButton("alpha vs beta", base: "[\"alpha\"]", variant: "[\"beta\"]")
                }

                HStack(spacing: 12) {
                    Stepper(UnbinL10n.t("Repeats: \(repeatCount)x", "重复次数：\(repeatCount) 次"), value: $repeatCount, in: 2...5)
                        .font(RevoType.caption(11))
                        .foregroundStyle(Palette.ink)
                        .disabled(isRunning)
                    Spacer()
                }

                Hairline()

                DisclosureGroup(UnbinL10n.t("Advanced", "高级配置"), isExpanded: $showAdvancedConfig) {
                    advancedConfigSection
                }
                .font(RevoType.caption(11).weight(.medium))
                .foregroundStyle(Palette.secondaryText)
            }
            .padding(12)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))

            // Safety Warning & Confirmation
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 4) {
                    Image(systemName: "shield.lefthalf.filled")
                        .foregroundStyle(Palette.warning)
                        .font(.system(size: 11))
                    Text(UnbinL10n.t("Safety & Scope", "安全须知与执行边界"))
                        .font(RevoType.caption(10).weight(.bold))
                        .foregroundStyle(Palette.ink)
                }
                Text(UnbinL10n.t("Runs target unsandboxed on macOS (files/network accessible); args pass directly via argv without shell expansion. Authorized targets only.", "在本机无沙盒直接启动目标（可访问文件与网络）；argv 不经 Shell 展开。仅限授权测试目标。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)

                Toggle(isOn: $userConfirmedExecution) {
                    Text(UnbinL10n.t("I acknowledge local execution risk and authorize this differential run.", "我已知晓本地运行风险，并授权执行差分对比实验"))
                        .font(RevoType.caption(10).weight(.medium))
                        .foregroundStyle(Palette.ink)
                }
                .toggleStyle(.checkbox)
                .disabled(isRunning)
            }
            .padding(8)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))

            // Progress or Error status
            if let progressMessage {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(progressMessage)
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.ink)
                }
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(RevoType.caption(10))
                    .foregroundStyle(Palette.error)
                    .fixedSize(horizontal: false, vertical: true)
            } else if let validationMessage = validationErrorMessage, !isRunning {
                Text(validationMessage)
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }

            // Action Buttons
            HStack {
                if isRunning {
                    Button(UnbinL10n.t("Cancelling…", "取消采集中"), role: .destructive) {
                        cancellationToken?.cancel()
                    }
                    .font(RevoType.caption(11))
                }
                Spacer()
                Button(UnbinL10n.t("Cancel", "取消")) {
                    cancellationToken?.cancel()
                    onDismiss()
                }
                .keyboardShortcut(.cancelAction)
                .disabled(isRunning)

                Button(UnbinL10n.t("Authorize & Run", "授权并开始差分对比")) {
                    startDifferentialExperiment()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!canAuthorize)
            }
        }
        .padding(20)
        .frame(width: 580)
        .onChange(of: adapter) { _, _ in userConfirmedExecution = false }
        .onChange(of: symbol) { _, _ in userConfirmedExecution = false }
        .onChange(of: baselineArgumentsJSON) { _, _ in userConfirmedExecution = false }
        .onChange(of: variantArgumentsJSON) { _, _ in userConfirmedExecution = false }
        .onChange(of: repeatCount) { _, _ in userConfirmedExecution = false }
        .onChange(of: pythonPath) { _, _ in userConfirmedExecution = false }
    }

    private var advancedConfigSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(UnbinL10n.t("Capture Adapter", "采集适配器"))
                    .font(RevoType.caption(10.5))
                    .foregroundStyle(Palette.secondaryText)
                Spacer()
                HStack(spacing: 4) {
                    Button("Frida Stalker") { adapter = .fridaStalker }
                        .buttonStyle(UnbinPillButtonStyle(adapter == .fridaStalker ? .primary : .secondary, compact: true))
                        .disabled(isRunning)
                    Button("LLVM Profile") { adapter = .llvmProfile }
                        .buttonStyle(UnbinPillButtonStyle(adapter == .llvmProfile ? .primary : .secondary, compact: true))
                        .disabled(isRunning)
                }
            }

            if adapter == .fridaStalker {
                VStack(alignment: .leading, spacing: 3) {
                    Text(UnbinL10n.t("Frida Python Path", "Frida Python 路径"))
                        .font(RevoType.caption(10.5))
                        .foregroundStyle(Palette.secondaryText)
                    TextField(UnbinL10n.t("Executable path", "可执行文件路径"), text: $pythonPath)
                        .textFieldStyle(.roundedBorder)
                        .font(RevoType.mono(10.5))
                        .disabled(isRunning)
                }
            }
        }
        .padding(.top, 6)
    }

    private func presetButton(_ title: String, base: String, variant: String) -> some View {
        Button {
            baselineArgumentsJSON = base
            variantArgumentsJSON = variant
        } label: {
            Text(title)
                .font(RevoType.caption(9))
                .padding(.horizontal, 6).padding(.vertical, 2)
                .background(Palette.surface, in: RoundedRectangle(cornerRadius: 4))
                .overlay(RoundedRectangle(cornerRadius: 4).strokeBorder(Palette.line, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .disabled(isRunning)
    }

    private func startDifferentialExperiment() {
        guard canAuthorize,
              let baselineArgs = decodedBaseline,
              let variantArgs = decodedVariant else { return }

        let trimmedSymbol = symbol.trimmingCharacters(in: .whitespacesAndNewlines)
        let token = ProcessCancellationToken()
        cancellationToken = token
        isRunning = true
        errorMessage = nil
        progressMessage = UnbinL10n.t("Preparing differential capture (\(repeatCount)x each)...", "正在准备差分采集 (每组重复 \(repeatCount) 次)...")

        let config: FridaTraceConfiguration? = adapter == .fridaStalker
            ? FridaTraceConfiguration(python: URL(fileURLWithPath: pythonPath), symbol: trimmedSymbol)
            : nil

        Task { @MainActor in
            defer {
                isRunning = false
                cancellationToken = nil
                userConfirmedExecution = false
            }
            do {
                _ = try await coordinator.runDifferentialExperiment(
                    projectID: project.id,
                    experimentID: UUID().uuidString,
                    baseline: RuntimeExecutionCondition(id: "baseline", inputSequence: baselineArgs),
                    variant: RuntimeExecutionCondition(id: "variant", inputSequence: variantArgs),
                    repeatCount: repeatCount,
                    runtimeExecutionAuthorized: true,
                    cancellationToken: token,
                    frida: config,
                    onRunCompleted: { conditionID, completed, total in
                        let conditionName = conditionID == "baseline" ? UnbinL10n.t("Baseline", "基线") : UnbinL10n.t("Variant", "变体")
                        progressMessage = UnbinL10n.t("\(conditionName) trace saved (\(completed) / \(total))...", "\(conditionName)轨迹已采集 (\(completed) / \(total))...")
                    }
                )
                progressMessage = UnbinL10n.t("Differential & branch divergence complete!", "差分对比与约束分流分析完成！")
                onCompleted()
                try? await Task.sleep(for: .milliseconds(400))
                onDismiss()
            } catch {
                if token.isCancelled {
                    progressMessage = UnbinL10n.t("Differential capture cancelled.", "差分采集已由用户取消。")
                } else {
                    errorMessage = error.localizedDescription
                    progressMessage = nil
                }
            }
        }
    }
}
