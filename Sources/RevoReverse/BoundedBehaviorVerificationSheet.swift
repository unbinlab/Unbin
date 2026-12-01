import CryptoKit
import SwiftUI

/// Fail-closed eligibility evaluation for local macOS ARM64 bounded differential verification.
enum RecoveredBehaviorEligibility: Equatable, Sendable {
    case eligible(binaryName: String, binarySHA256: String, architecture: String)
    case ineligible(reason: String)

    var isEligible: Bool {
        if case .eligible = self { return true }
        return false
    }

    var ineligibilityReason: String? {
        if case .ineligible(let reason) = self { return reason }
        return nil
    }
}

enum RecoveredBehaviorVerificationGate {
    static let maxFiniteCases = 16

    /// Evaluates whether a project is eligible for local macOS ARM64 bounded differential execution.
    /// Fails closed for imported IPAs, non-macOS binaries, non-ARM64 binaries, encrypted binaries,
    /// missing files, or on-disk SHA-256 mismatches.
    static func evaluate(project: StudyProject) -> RecoveredBehaviorEligibility {
        guard let facts = project.facts else {
            return .ineligible(reason: UnbinL10n.t("Target inspection incomplete; local execution blocked.", "项目尚未完成基础文件识别，禁止本地执行。"))
        }
        let sourceURL = URL(fileURLWithPath: project.sourcePath).standardizedFileURL
        if sourceURL.pathExtension.lowercased() == "ipa" || facts.format.uppercased() == "IPA" {
            return .ineligible(reason: UnbinL10n.t("Local execution blocked for IPA archives; only macOS ARM64 Mach-O binaries are allowed.", "禁止对导入的 iOS IPA 执行本地行为验证；仅允许本地 macOS ARM64 Mach-O 可执行文件。"))
        }
        if facts.encrypted == true {
            return .ineligible(reason: UnbinL10n.t("Encrypted Mach-O (cryptid=1); local execution blocked.", "目标 Mach-O 报告 cryptid=1 加密镜像，禁止本地执行。"))
        }
        guard facts.format == "Mach-O" else {
            return .ineligible(reason: UnbinL10n.t("Only macOS ARM64 Mach-O binaries allowed (found: \(UnbinL10n.displayFormat(facts.format))).", "仅允许本地 macOS ARM64 Mach-O 可执行文件（当前格式：\(UnbinL10n.displayFormat(facts.format))）。"))
        }
        guard facts.platform == "macOS" else {
            return .ineligible(reason: UnbinL10n.t("Only macOS binaries allowed (found: \(UnbinL10n.displayPlatform(facts.platform))).", "仅允许 macOS 平台可执行文件（当前平台：\(UnbinL10n.displayPlatform(facts.platform))）。"))
        }
        guard facts.architectures.contains("arm64") else {
            let arches = facts.architectures.isEmpty ? UnbinL10n.t("Unknown", "未知") : facts.architectures.joined(separator: ", ")
            return .ineligible(reason: UnbinL10n.t("Only ARM64 binaries allowed (found: \(arches)).", "仅允许 ARM64 架构可执行文件（当前架构：\(arches)）。"))
        }
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: sourceURL.path, isDirectory: &isDir), !isDir.boolValue else {
            return .ineligible(reason: UnbinL10n.t("Target executable missing; execution blocked.", "目标可执行文件不存在或已被移除，拒绝执行。"))
        }
        guard let data = try? Data(contentsOf: sourceURL, options: [.mappedIfSafe]) else {
            return .ineligible(reason: UnbinL10n.t("Cannot read executable to verify SHA-256; execution blocked.", "无法读取目标可执行文件以校验 SHA-256，拒绝执行。"))
        }
        let actualSHA = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        guard actualSHA == facts.sha256 else {
            return .ineligible(reason: UnbinL10n.t("Disk binary SHA-256 mismatches project record; execution blocked.", "磁盘上的目标二进制 SHA-256 与项目记录不一致，拒绝执行。"))
        }
        return .eligible(binaryName: facts.name, binarySHA256: facts.sha256, architecture: "arm64")
    }
}

/// Pure, testable state model for one-shot GUI authorization of bounded differential verification.
struct BoundedBehaviorAuthorizationDraft: Equatable, Sendable {
    var rawTestCasesText: String = "1\n2"
    var acknowledgedNoSandbox: Bool = false
    var acknowledgedBoundedScope: Bool = false
    var authorizationConsumed: Bool = false

    /// Parses non-empty lines into finite CLI argument lists (1...maxFiniteCases).
    /// A line equal to `""` or `[]` represents an explicit zero-argument invocation.
    var parsedArguments: [[String]]? {
        let lines = rawTestCasesText
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !lines.isEmpty, lines.count <= RecoveredBehaviorVerificationGate.maxFiniteCases else {
            return nil
        }
        return lines.map { line in
            if line == "\"\"" || line == "[]" {
                return []
            }
            return line.split(whereSeparator: \.isWhitespace).map(String.init)
        }
    }

    func canAuthorize(eligibility: RecoveredBehaviorEligibility, isRunning: Bool) -> Bool {
        !isRunning
            && !authorizationConsumed
            && eligibility.isEligible
            && acknowledgedNoSandbox
            && acknowledgedBoundedScope
            && parsedArguments != nil
    }

    /// Consumes the one-shot authorization if and only if all fail-closed preconditions hold.
    mutating func consumeOneShotAuthorization(
        eligibility: RecoveredBehaviorEligibility,
        isRunning: Bool
    ) -> [[String]]? {
        guard canAuthorize(eligibility: eligibility, isRunning: isRunning),
              let args = parsedArguments else {
            return nil
        }
        authorizationConsumed = true
        return args
    }
}

/// Native macOS modal sheet for fail-closed, one-shot user authorization of bounded differential
/// behavioral verification on local macOS ARM64 Mach-O executables.
struct BoundedBehaviorVerificationSheet: View {
    let project: StudyProject
    let onDismiss: () -> Void
    let onCompleted: (ReconstructionBuildReport, URL) -> Void

    @Environment(ResearchCoordinator.self) private var model
    @State private var draft = BoundedBehaviorAuthorizationDraft()
    @State private var isRunning = false
    @State private var errorMessage: String?

    private var eligibility: RecoveredBehaviorEligibility {
        RecoveredBehaviorVerificationGate.evaluate(project: project)
    }

    private var canAuthorize: Bool {
        draft.canAuthorize(eligibility: eligibility, isRunning: isRunning)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Image(systemName: "checkmark.shield.fill")
                    .font(.system(size: 18))
                    .foregroundStyle(eligibility.isEligible ? Palette.accent : Palette.error)
                VStack(alignment: .leading, spacing: 2) {
                    Text(UnbinL10n.t("Bounded Behavior Verification", "有界行为验证授权"))
                        .font(RevoType.section(16))
                        .foregroundStyle(Palette.ink)
                    Text(UnbinL10n.t("Local macOS ARM64 differential run · One-Shot", "本地 macOS ARM64 差分执行 · 单次授权"))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.secondaryText)
                }
                Spacer()
            }

            // Target identity card
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(project.facts?.name ?? project.name)
                        .font(RevoType.mono(11).weight(.bold))
                        .foregroundStyle(Palette.ink)
                        .lineLimit(1)
                    Spacer()
                    Text("\(UnbinL10n.displayPlatform(project.facts?.platform ?? "未知")) · \(UnbinL10n.displayFormat(project.facts?.format ?? "未知"))")
                        .font(RevoType.mono(10))
                        .foregroundStyle(Palette.secondaryText)
                }
                if let sha = project.facts?.sha256 {
                    Text("SHA-256: \(sha)")
                        .font(RevoType.mono(9))
                        .foregroundStyle(Palette.secondaryText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))

            // Ineligibility warning (fail-closed)
            if let reason = eligibility.ineligibilityReason {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "xmark.octagon.fill")
                        .foregroundStyle(Palette.error)
                        .font(.system(size: 14))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(UnbinL10n.t("Verification Blocked", "已禁止本地行为验证"))
                            .font(RevoType.caption(11).weight(.bold))
                            .foregroundStyle(Palette.error)
                        Text(reason)
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.secondaryText)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Palette.error.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            }

            // Finite input domain configuration
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(UnbinL10n.t("Finite inputs (one argv list per line)", "有限测试输入（每行一组参数）"))
                        .font(RevoType.section(11))
                        .foregroundStyle(Palette.ink)
                    Spacer()
                    if let parsed = draft.parsedArguments {
                        Text(UnbinL10n.t("\(parsed.count)/\(RecoveredBehaviorVerificationGate.maxFiniteCases) cases", "\(parsed.count)/\(RecoveredBehaviorVerificationGate.maxFiniteCases) 组"))
                            .font(RevoType.mono(10))
                            .foregroundStyle(Palette.success)
                    } else {
                        Text(UnbinL10n.t("Enter 1–\(RecoveredBehaviorVerificationGate.maxFiniteCases) cases", "请输入 1–\(RecoveredBehaviorVerificationGate.maxFiniteCases) 组"))
                            .font(RevoType.mono(10))
                            .foregroundStyle(Palette.warning)
                    }
                }
                TextEditor(text: $draft.rawTestCasesText)
                    .font(RevoType.mono(11))
                    .frame(height: 82)
                    .padding(4)
                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 5))
                    .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Palette.line, lineWidth: 1))
                    .disabled(isRunning || !eligibility.isEligible || draft.authorizationConsumed)
                Text(UnbinL10n.t("Use `[]` for empty argv; separate args with spaces.", "使用 `[]` 表示无参数；空格分隔多个参数。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
            }
            .padding(10)
            .background(Palette.raisedSurface, in: RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Palette.line, lineWidth: 1))

            // Explicit safety & bounded-scope disclosure
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 4) {
                    Image(systemName: "shield.lefthalf.filled")
                        .foregroundStyle(Palette.accent)
                        .font(.system(size: 10))
                    Text(UnbinL10n.t("Safety & Scope", "安全边界与有限域"))
                        .font(RevoType.caption(10).weight(.bold))
                        .foregroundStyle(Palette.accent)
                }
                Text(UnbinL10n.t("• Never runs IPA or non-macOS ARM64 binaries.", "• 禁止运行 iOS IPA 或非 macOS ARM64 程序。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                Text(UnbinL10n.t("• Unsandboxed execution under current user privileges.", "• 原程序与重建程序均无沙盒，按当前用户权限运行。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                Text(UnbinL10n.t("• Finite domain only; passing does not prove full equivalence.", "• 仅对照所列有限输入，不证明全域等价。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
                Text(UnbinL10n.t("• One-shot authorization for this run only (not persisted).", "• 单次授权，仅用于本次验证，不持久化。"))
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.secondaryText)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.accent.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))

            // Explicit user acknowledgements
            VStack(alignment: .leading, spacing: 6) {
                Toggle(UnbinL10n.t("I confirm this binary is authorized and runs unsandboxed under my user.", "我已确认样本获授权，将在无沙盒环境按当前用户运行"), isOn: $draft.acknowledgedNoSandbox)
                    .font(RevoType.caption(10))
                    .disabled(isRunning || !eligibility.isEligible || draft.authorizationConsumed)
                Toggle(UnbinL10n.t("I understand this is one-shot and bounded to the inputs above.", "我已了解本次为单次授权，仅验证所列有限输入"), isOn: $draft.acknowledgedBoundedScope)
                    .font(RevoType.caption(10))
                    .disabled(isRunning || !eligibility.isEligible || draft.authorizationConsumed)
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(RevoType.caption(10))
                    .foregroundStyle(Palette.error)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Spacer()
                Button(UnbinL10n.t("Cancel", "取消")) {
                    onDismiss()
                }
                .keyboardShortcut(.cancelAction)
                .disabled(isRunning)

                Button {
                    guard let args = draft.consumeOneShotAuthorization(
                        eligibility: eligibility,
                        isRunning: isRunning
                    ) else { return }
                    isRunning = true
                    errorMessage = nil
                    Task {
                        defer { isRunning = false }
                        do {
                            let (report, zipURL) = try await model.generateAndBuildRecoveredProject(
                                projectID: project.id,
                                behaviorTestArguments: args,
                                executionAuthorized: true
                            )
                            onCompleted(report, zipURL)
                            onDismiss()
                        } catch {
                            errorMessage = UnbinL10n.t("Bounded behavior check failed: \(error.localizedDescription)", "有界行为验证失败：\(error.localizedDescription)")
                        }
                    }
                } label: {
                    HStack(spacing: 6) {
                        if isRunning {
                            ProgressView().controlSize(.small)
                        }
                        Text(isRunning ? UnbinL10n.t("Verifying…", "正在验证…") : UnbinL10n.t("Authorize & Verify", "单次授权并验证"))
                    }
                }
                .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                .disabled(!canAuthorize)
            }
        }
        .padding(18)
        .frame(width: 520)
    }
}
