import Foundation
import Darwin

/// Executes ONLY the official, unmodified local Codex CLI. ChatGPT authentication remains owned
/// by Codex. This is not a generic shell executor, API token bridge, or executable for imported IPA.
enum CodexSubscriptionRunner {
    enum RunnerError: LocalizedError {
        case unavailable, notSubscriptionAuthenticated, timeout, commandFailed(Int32), invalidOutput
        var errorDescription: String? {
            switch self {
            case .unavailable: "未找到 Codex CLI；请通过官方方式安装并使用 codex login 完成 ChatGPT 授权。"
            case .notSubscriptionAuthenticated: "Codex CLI 未确认 ChatGPT 套餐登录；为避免使用 API 余额计费，本次没有运行。请先检查 codex login status。"
            case .timeout: "Codex CLI 本轮推断超过设定超时，已终止。"
            case .commandFailed(let status): "Codex CLI 未成功返回结果（退出状态 \(status)）。请在终端检查登录状态、套餐额度与本机 CLI。"
            case .invalidOutput: "Codex CLI 未输出有效且有界的模型结果。"
            }
        }
    }

    /// Runs `codex login status` off the main actor via ProcessRunner so pipes are drained
    /// non-blockingly, FDs are always closed, and the full process group is reaped on cancel/timeout.
    private static func requireChatGPTSubscription(_ executable: URL) async throws {
        // Never allow inherited API credentials to change the selected billing method.
        var environment = ProcessInfo.processInfo.environment
        for key in ["OPENAI_API_KEY", "CODEX_API_KEY"] { environment.removeValue(forKey: key) }
        let envSnapshot = environment
        let executablePath = executable.path
        let token = ProcessCancellationToken()
        let result: ProcessResult
        do {
            result = try await withTaskCancellationHandler {
                try await Task.detached(priority: .userInitiated) {
                    try ProcessRunner.run(
                        executablePath,
                        ["login", "status"],
                        timeout: 5,
                        environment: envSnapshot,
                        cancellationToken: token,
                        outputLimitPerStream: 16_384,
                        monitorOwnerDeath: true
                    )
                }.value
            } onCancel: {
                token.cancel()
            }
        } catch ProcessRunnerError.cancelled {
            throw CancellationError()
        } catch ProcessRunnerError.timedOut {
            throw RunnerError.notSubscriptionAuthenticated
        } catch {
            throw RunnerError.notSubscriptionAuthenticated
        }
        let combined = result.stdout + "\n" + result.stderr
        guard result.status == 0,
              combined.utf8.count < 8_192,
              combined.contains("Logged in using ChatGPT") else {
            throw RunnerError.notSubscriptionAuthenticated
        }
    }

    private static let defaultOutputSchema = """
    {
      "type":"object",
      "properties":{
        "suggestedName":{"type":"string"},
        "purpose":{"type":"string"},
        "rationale":{"type":"string"},
        "uncertainty":{"type":"number"},
        "openQuestions":{"type":"array","items":{"type":"string"}}
      },
      "required":["suggestedName","purpose","rationale","uncertainty","openQuestions"],
      "additionalProperties":false
    }
    """

    /// Local CLI status check only; never starts inference or reads authentication files.
    @MainActor
    static func isChatGPTSubscriptionReady() async -> Bool {
        guard let executable = SubscriptionTool.codex.findExecutable() else { return false }
        do {
            try await requireChatGPTSubscription(executable)
            return true
        } catch { return false }
    }

    @MainActor
    static func run(
        prompt: String,
        model: String,
        timeoutSeconds: Int,
        executableOverride: URL? = nil,
        schemaOverride: String? = nil,
        cancellationToken: ProcessCancellationToken? = nil
    ) async throws -> String {
        if cancellationToken?.isCancelled == true {
            throw CancellationError()
        }
        guard let executable = executableOverride ?? SubscriptionTool.codex.findExecutable() else {
            throw RunnerError.unavailable
        }
        guard prompt.utf8.count <= 48_000, (1...1_800).contains(timeoutSeconds) else {
            throw RunnerError.invalidOutput
        }
        try await requireChatGPTSubscription(executable)
        if cancellationToken?.isCancelled == true {
            throw CancellationError()
        }
        let fm = FileManager.default
        let workdir = fm.temporaryDirectory.appendingPathComponent("Revo-Codex-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: workdir, withIntermediateDirectories: false,
                               attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: workdir) }
        let outputURL = workdir.appendingPathComponent("result.txt")
        guard fm.createFile(atPath: outputURL.path, contents: nil,
                            attributes: [.posixPermissions: 0o600]) else {
            throw RunnerError.invalidOutput
        }
        let schemaURL = workdir.appendingPathComponent("answer.schema.json")
        let trimmedOverride = schemaOverride?.trimmingCharacters(in: .whitespacesAndNewlines)
        let schema = (trimmedOverride?.isEmpty == false) ? trimmedOverride! : defaultOutputSchema
        try Data(schema.utf8).write(to: schemaURL, options: .atomic)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: schemaURL.path)

        // Approval mode is a root CLI option (before "exec") in supported Codex builds.
        var arguments = ["--ask-for-approval", "never", "exec",
                         "--ephemeral", "--sandbox", "read-only",
                         "--ignore-user-config", "--ignore-rules",
                         "--skip-git-repo-check",
                         "--output-schema", schemaURL.path,
                         "--output-last-message", outputURL.path]
        if !model.isEmpty && model != "default" {
            arguments += ["--model", model]
        }
        arguments += ["-"]
        // Prevent inherited API keys from silently converting plan usage into per-token API billing.
        var environment = ProcessInfo.processInfo.environment
        for key in ["OPENAI_API_KEY", "CODEX_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"] {
            environment.removeValue(forKey: key)
        }
        let envSnapshot = environment
        let argsSnapshot = arguments
        let executablePath = executable.path
        let workdirPath = workdir.path
        let promptBytes = Data(prompt.utf8)
        let token = cancellationToken ?? ProcessCancellationToken()
        let result: ProcessResult
        do {
            result = try await withTaskCancellationHandler {
                try await Task.detached(priority: .userInitiated) {
                    try ProcessRunner.run(
                        executablePath,
                        argsSnapshot,
                        timeout: TimeInterval(timeoutSeconds),
                        environment: envSnapshot,
                        stdinData: promptBytes,
                        workingDirectory: workdirPath,
                        cancellationToken: token,
                        outputLimitPerStream: 1_024 * 1_024,
                        monitorOwnerDeath: true
                    )
                }.value
            } onCancel: {
                token.cancel()
            }
        } catch ProcessRunnerError.cancelled {
            throw CancellationError()
        } catch ProcessRunnerError.timedOut {
            throw RunnerError.timeout
        }
        guard result.status == 0 else {
            throw RunnerError.commandFailed(result.status)
        }
        guard let attrs = try? fm.attributesOfItem(atPath: outputURL.path),
              let size = attrs[.size] as? NSNumber, size.intValue > 0, size.intValue <= 192_000,
              let content = try? String(contentsOf: outputURL, encoding: .utf8),
              !content.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw RunnerError.invalidOutput
        }
        return content.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
