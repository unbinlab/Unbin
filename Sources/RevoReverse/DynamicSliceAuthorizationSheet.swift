import AppKit
import SwiftUI

/// Native macOS modal sheet for configuring and explicitly authorizing Engine 3 Dynamic Slicing (Native Frida trace).
struct DynamicSliceAuthorizationSheet: View {
    let project: StudyProject
    let function: GhidraFunction
    let onDismiss: () -> Void
    let onCompleted: () -> Void

    @Environment(ResearchCoordinator.self) private var coordinator

    @State private var argumentsText: String = ""
    @State private var pythonPath: String
    @State private var isRunning = false
    @State private var progressMessage: String?
    @State private var errorMessage: String?
    @State private var userConfirmedExecution = false
    @State private var cancellationToken: ProcessCancellationToken?

    init(project: StudyProject,
         function: GhidraFunction,
         onDismiss: @escaping () -> Void,
         onCompleted: @escaping () -> Void) {
        self.project = project
        self.function = function
        self.onDismiss = onDismiss
        self.onCompleted = onCompleted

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

    nonisolated static func parseArguments(_ text: String) -> [String] {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        return trimmed.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    nonisolated static func isFunctionEligible(_ function: GhidraFunction) -> Bool {
        let offset = function.imageRelativeOffset
        guard offset.hasPrefix("0x"), UInt64(offset.dropFirst(2), radix: 16) != nil else { return false }
        let bytes = Int(function.bodyBytes)
        return (4...4096).contains(bytes) && bytes.isMultiple(of: 4)
    }

    private var parsedArguments: [String] {
        Self.parseArguments(argumentsText)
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

    private var isFunctionEligible: Bool {
        Self.isFunctionEligible(function)
    }

    private var validationErrorMessage: String? {
        guard isTargetEligible else {
            return UnbinL10n.t("Unsupported target: requires unencrypted, hash-matched macOS ARM64 Mach-O inside project.", "仅支持项目目录内、未加密且哈希一致的 macOS ARM64 可执行 Mach-O，不运行 IPA。")
        }
        guard isFunctionEligible else {
            return UnbinL10n.t("Function ineligible for native slice: requires hex offset and 4–4096 B, 4-byte aligned (got \(function.bodyBytes) B).", "函数不符合原生切片要求：偏移须为十六进制，体积须 4–4096 B 且 4 字节对齐（当前: \(function.bodyBytes) B）。")
        }
        guard FileManager.default.isExecutableFile(atPath: pythonPath) else {
            return UnbinL10n.t("Frida Python not executable: \(pythonPath).", "当前 Frida Python 不可执行：\(pythonPath)。")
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
            HStack(spacing: 8) {
                Image(systemName: "point.filled.topleft.down.curvedto.point.bottomright.up")
                    .font(.system(size: 18))
                    .foregroundStyle(Color.purple)
                VStack(alignment: .leading, spacing: 2) {
                    Text(UnbinL10n.t("Frida Dynamic Slice", "原生因果动态切片"))
                        .font(RevoType.section(16))
                        .foregroundStyle(Palette.ink)
                    Text(UnbinL10n.t("Engine 3 · Dynamic Slicing (Frida register/memory dependencies)", "Engine 3 · 动态切片 (基于 Frida 寄存器/内存因果轨迹)"))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.secondaryText)
                }
                Spacer()
            }

            // Function & Project Info
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(function.name)
                        .font(RevoType.mono(11).weight(.bold))
                        .foregroundStyle(Palette.ink)
                    Spacer()
                    Text(UnbinL10n.t("Offset: \(function.imageRelativeOffset) · Size: \(function.bodyBytes) B", "偏移: \(function.imageRelativeOffset) · 体积: \(function.bodyBytes) 字节"))
                        .font(RevoType.mono(10))
                        .foregroundStyle(Palette.secondaryText)
                }
                Text(UnbinL10n.t("Target: \(project.facts?.name ?? "Unknown") · Arch: \(project.facts?.architectures.joined(separator: ", ") ?? "")", "目标: \(project.facts?.name ?? "未知") · 架构: \(project.facts?.architectures.joined(separator: ", ") ?? "")"))
                    .font(RevoType.mono(9))
                    .foregroundStyle(Palette.secondaryText)
            }
            .padding(8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))

            // Ineligibility Warning
            if !isTargetEligible || !isFunctionEligible {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(Palette.error)
                        .font(.system(size: 14))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(!isTargetEligible ? UnbinL10n.t("Target Unsupported", "目标平台不支持本地执行") : UnbinL10n.t("Function Out of Range", "函数规格超出限制"))
                            .font(RevoType.caption(11).weight(.bold))
                            .foregroundStyle(Palette.error)
                        Text(!isTargetEligible
                            ? UnbinL10n.t("Requires macOS ARM64 Mach-O; IPA cannot execute here.", "动态切片要求 macOS ARM64 原生 Mach-O；iOS IPA 无法执行。")
                            : UnbinL10n.t("Requires short function (4–4096 B, 4-byte aligned; got \(function.bodyBytes) B).", "仅支持短函数（4–4096 字节且 4 字节对齐；当前 \(function.bodyBytes) 字节）。"))
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.secondaryText)
                    }
                }
                .padding(8)
                .background(Palette.error.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            }

            // Configuration Form
            VStack(alignment: .leading, spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(UnbinL10n.t("Arguments argv (comma-separated, optional)", "程序启动参数 argv (逗号分隔，可选)"))
                        .font(RevoType.caption(9))
                        .foregroundStyle(Palette.secondaryText)
                    TextField(UnbinL10n.t("e.g. 0 or test, --verbose", "例如 0 或 test, --verbose"), text: $argumentsText)
                        .textFieldStyle(.roundedBorder)
                        .disabled(isRunning)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(UnbinL10n.t("Frida Python Path", "Frida Python 解释器路径"))
                        .font(RevoType.caption(9))
                        .foregroundStyle(Palette.secondaryText)
                    TextField(UnbinL10n.t("Executable path", "可执行文件路径"), text: $pythonPath)
                        .textFieldStyle(.roundedBorder)
                        .font(RevoType.mono(10))
                        .disabled(isRunning)
                }
            }
            .padding(10)
            .background(Palette.raisedSurface, in: RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))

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
                Text(UnbinL10n.t("Runs target unsandboxed with Frida attached to trace registers and memory writes. Authorized targets only.", "在本机无沙盒直接启动目标并注入 Frida 跟踪寄存器与内存。仅限授权测试目标。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)

                Toggle(isOn: $userConfirmedExecution) {
                    Text(UnbinL10n.t("I acknowledge local execution risk and authorize native dynamic slicing.", "我已知晓本地运行风险，并授权采集原生动态切片"))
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

                Button(UnbinL10n.t("Authorize & Slice", "授权并开始切片采集")) {
                    startDynamicSlice()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!canAuthorize)
            }
        }
        .padding(20)
        .frame(width: 560)
        .onChange(of: argumentsText) { _, _ in userConfirmedExecution = false }
        .onChange(of: pythonPath) { _, _ in userConfirmedExecution = false }
    }

    private func startDynamicSlice() {
        guard canAuthorize else { return }

        let token = ProcessCancellationToken()
        cancellationToken = token
        isRunning = true
        errorMessage = nil
        progressMessage = UnbinL10n.t("Launching target to capture native trace...", "正在启动目标程序并采集原生轨迹...")

        let python = URL(fileURLWithPath: pythonPath)
        let args = parsedArguments

        Task { @MainActor in
            defer {
                isRunning = false
                cancellationToken = nil
                userConfirmedExecution = false
            }
            do {
                _ = try await coordinator.runNativeDynamicSlice(
                    projectID: project.id,
                    experimentID: UUID().uuidString,
                    functionName: function.name,
                    functionOffset: function.imageRelativeOffset,
                    functionBytes: Int(function.bodyBytes),
                    arguments: args,
                    python: python,
                    runtimeExecutionAuthorized: true,
                    cancellationToken: token
                )
                progressMessage = UnbinL10n.t("Dynamic slice complete!", "动态切片分析完成！")
                onCompleted()
                try? await Task.sleep(for: .milliseconds(400))
                onDismiss()
            } catch {
                if token.isCancelled {
                    progressMessage = UnbinL10n.t("Dynamic slice cancelled.", "动态切片采集已由用户取消。")
                } else {
                    errorMessage = error.localizedDescription
                    progressMessage = nil
                }
            }
        }
    }
}
