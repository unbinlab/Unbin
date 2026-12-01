import Foundation

/// Deployment scope of an AI provider, used to enforce authorization and privacy boundaries.
enum AIProviderDeploymentScope: String, Codable, Equatable, Sendable {
    case localLoopback = "local_loopback"
    case localCLI = "local_cli"
    case remoteAPI = "remote_api"
}

/// Supported authentication mechanisms for an AI provider.
enum AIProviderAuthMode: String, Codable, Equatable, Sendable {
    case noneLoopback = "none_loopback"
    case keychainAPIKey = "keychain_api_key"
    case externalCLISession = "external_cli_session"
}

/// Explicit provenance distinguishing real model executions from deterministic test mocks.
enum AIExecutionProvenance: String, Codable, Equatable, Sendable {
    case realLocalLoopback = "real_local_loopback"
    case realRemoteAPI = "real_remote_api"
    case realExternalCLI = "real_external_cli"
    case testMock = "test_mock"
}

/// Machine-readable capability advertisement for a provider configuration.
struct AIProviderCapabilities: Codable, Equatable, Sendable {
    var providerID: String
    var displayName: String
    var transport: SemanticTransport
    var deploymentScope: AIProviderDeploymentScope
    var authModes: [AIProviderAuthMode]
    var supportsStructuredJSONSchema: Bool
    var supportsToolCalling: Bool
    var supportsModelDiscovery: Bool
    var supportsStreaming: Bool
    var requiresRemoteAuthorization: Bool
    var requiresAPIKey: Bool
    var maxRecommendedPromptBytes: Int
}

/// Result of model capability discovery for a provider configuration.
struct AIModelDiscoveryReport: Codable, Equatable, Sendable {
    var providerID: String
    var transport: SemanticTransport
    var deploymentScope: AIProviderDeploymentScope
    var models: [String]
    var source: String
    var warnings: [String]
}

/// Policy governing remote authorization and credential resolution for a single AI request.
struct AIProviderAuthPolicy: Sendable {
    var remoteDataAuthorized: Bool
    var allowLoopbackWithoutKey: Bool
    var credentialLookup: SemanticAnalysisSkill.CredentialLookup

    init(
        remoteDataAuthorized: Bool = false,
        allowLoopbackWithoutKey: Bool = true,
        credentialLookup: @escaping SemanticAnalysisSkill.CredentialLookup = SemanticCredentialStore.read
    ) {
        self.remoteDataAuthorized = remoteDataAuthorized
        self.allowLoopbackWithoutKey = allowLoopbackWithoutKey
        self.credentialLookup = credentialLookup
    }
}

/// Unified request payload accepted by all `UnifiedAIProvider` implementations.
struct AIUnifiedRequest: Sendable {
    var configuration: SemanticProviderConfiguration
    var systemPrompt: String
    var userPrompt: String
    var jsonSchema: String?
    var requiredJSONKeys: [String]
    var temperature: Double
    var maxOutputTokens: Int?
    var cancellationToken: ProcessCancellationToken?

    init(
        configuration: SemanticProviderConfiguration,
        systemPrompt: String,
        userPrompt: String,
        jsonSchema: String? = nil,
        requiredJSONKeys: [String] = [],
        temperature: Double = 0.0,
        maxOutputTokens: Int? = nil,
        cancellationToken: ProcessCancellationToken? = nil
    ) {
        self.configuration = configuration
        self.systemPrompt = systemPrompt
        self.userPrompt = userPrompt
        self.jsonSchema = jsonSchema
        self.requiredJSONKeys = requiredJSONKeys
        self.temperature = temperature
        self.maxOutputTokens = maxOutputTokens
        self.cancellationToken = cancellationToken
    }
}

/// Unified response payload returned by all `UnifiedAIProvider` implementations.
struct AIUnifiedResponse: Codable, Equatable, Sendable {
    var providerID: String
    var transport: SemanticTransport
    var deploymentScope: AIProviderDeploymentScope
    var provenance: AIExecutionProvenance
    var returnedModel: String
    var rawText: String
    var validatedJSONText: String?
    var estimatedInputTokens: Int
    var estimatedOutputTokens: Int
    var reportedUsage: SemanticTokenUsage?
    var latencyMs: Double
}

/// Standardized error semantics across all local, remote, and CLI AI providers.
enum AIProviderError: LocalizedError, Equatable, Sendable {
    case invalidConfiguration(String)
    case remoteAuthorizationRequired(endpoint: String)
    case missingCredential(account: String)
    case insecureRemoteEndpoint(String)
    case unsupportedTransport(SemanticTransport)
    case cliNotInstalled(String)
    case authenticationFailed(statusCode: Int)
    case rateLimited(retryAfterSeconds: Int?)
    case httpError(statusCode: Int, redactedMessage: String)
    case timeout(seconds: Int)
    case cancelled
    case responseTooLarge(limitBytes: Int)
    case invalidStructuredOutput(String)
    case providerUnavailable(String)

    var errorCode: String {
        switch self {
        case .invalidConfiguration: return "invalid_configuration"
        case .remoteAuthorizationRequired: return "remote_authorization_required"
        case .missingCredential: return "missing_credential"
        case .insecureRemoteEndpoint: return "insecure_remote_endpoint"
        case .unsupportedTransport: return "unsupported_transport"
        case .cliNotInstalled: return "cli_not_installed"
        case .authenticationFailed: return "authentication_failed"
        case .rateLimited: return "rate_limited"
        case .httpError: return "http_error"
        case .timeout: return "timeout"
        case .cancelled: return "cancelled"
        case .responseTooLarge: return "response_too_large"
        case .invalidStructuredOutput: return "invalid_structured_output"
        case .providerUnavailable: return "provider_unavailable"
        }
    }

    var isRetryable: Bool {
        switch self {
        case .rateLimited, .timeout, .providerUnavailable:
            return true
        case .httpError(let statusCode, _):
            return statusCode == 408 || statusCode == 429 || (500...599).contains(statusCode)
        default:
            return false
        }
    }

    var errorDescription: String? {
        switch self {
        case .invalidConfiguration(let detail):
            return UnbinL10n.t("Invalid AI provider configuration: \(detail)", "AI Provider 配置无效：\(detail)")
        case .remoteAuthorizationRequired(let endpoint):
            return UnbinL10n.t("Explicit authorization required for remote or CLI model (\(endpoint)).", "向远端或外部 CLI 模型（\(endpoint)）发送数据前必须获得明确用户授权。")
        case .missingCredential(let account):
            return UnbinL10n.t("Credential account (\(account)) not found in Keychain.", "钥匙串中未找到凭据账户（\(account)）。")
        case .insecureRemoteEndpoint(let endpoint):
            return UnbinL10n.t("Remote model endpoint must use HTTPS; rejected: \(endpoint)", "远端模型端点必须使用 HTTPS，已拒绝不安全地址：\(endpoint)")
        case .unsupportedTransport(let transport):
            return UnbinL10n.t("Provider adapter does not support transport: \(transport.title)", "当前 Provider 适配器不支持传输协议：\(transport.title)")
        case .cliNotInstalled(let name):
            return UnbinL10n.t("External CLI tool not installed: \(name)", "未检测到已安装的外部 CLI 工具：\(name)")
        case .authenticationFailed(let statusCode):
            return UnbinL10n.t("Model authentication failed (HTTP \(statusCode)). Check your Keychain API key or CLI login.", "模型服务鉴权失败（HTTP \(statusCode)），请检查钥匙串中的 API 密钥或登录状态。")
        case .rateLimited(let retryAfter):
            if let retryAfter {
                return UnbinL10n.t("Model rate limited (HTTP 429); retry after \(retryAfter)s.", "模型服务触发限流（HTTP 429），建议 \(retryAfter) 秒后重试。")
            }
            return UnbinL10n.t("Model rate limited (HTTP 429); retry later.", "模型服务触发限流（HTTP 429），请稍后重试。")
        case .httpError(let statusCode, let redactedMessage):
            return UnbinL10n.t("Model HTTP \(statusCode): \(redactedMessage)", "模型服务返回 HTTP \(statusCode)：\(redactedMessage)")
        case .timeout(let seconds):
            return UnbinL10n.t("Model request timed out (\(seconds)s).", "模型调用超时（\(seconds) 秒）。")
        case .cancelled:
            return UnbinL10n.t("Model request cancelled.", "模型调用已取消。")
        case .responseTooLarge(let limitBytes):
            return UnbinL10n.t("Model response exceeded size limit (\(limitBytes) bytes).", "模型响应超过安全大小上限（\(limitBytes) 字节）。")
        case .invalidStructuredOutput(let detail):
            return UnbinL10n.t("Invalid structured model output: \(detail)", "模型结构化输出校验失败：\(detail)")
        case .providerUnavailable(let detail):
            return UnbinL10n.t("Model provider unavailable: \(detail)", "模型服务暂不可用：\(detail)")
        }
    }
}

/// Redacts API keys, Bearer tokens, and known secrets from diagnostic strings before surfacing errors.
enum AIProviderSecretRedactor {
    private static let tokenPatterns: [String] = [
        #"(?i)bearer\s+[A-Za-z0-9._\-~+/=]{8,}"#,
        #"(?i)(api[_-]?key|x-api-key|x-goog-api-key|authorization)\s*[:=]\s*[^\s,;\"']+"#,
        #"\bsk-[A-Za-z0-9_\-]{12,}\b"#,
        #"\bAIza[0-9A-Za-z_\-]{20,}\b"#
    ]

    static func redact(_ text: String, knownSecrets: [String] = []) -> String {
        var result = text
        for secret in knownSecrets where secret.count >= 4 {
            result = result.replacingOccurrences(of: secret, with: "[REDACTED_SECRET]")
        }
        for pattern in tokenPatterns {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(result.startIndex..<result.endIndex, in: result)
                result = regex.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: "[REDACTED_SECRET]")
            }
        }
        return result
    }
}

/// Validates and normalizes structured JSON outputs from any model provider.
enum AIStructuredOutputValidator {
    static func stripMarkdownFences(_ text: String) -> String {
        var trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("```") {
            if let firstNewline = trimmed.firstIndex(of: "\n") {
                trimmed = String(trimmed[trimmed.index(after: firstNewline)...])
            }
            if trimmed.hasSuffix("```") {
                trimmed = String(trimmed.dropLast(3))
            }
            trimmed = trimmed.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return trimmed
    }

    static func extractJSONObjectCandidates(from rawText: String) -> [String] {
        SemanticContextBuilder.extractJSONObjectCandidates(from: stripMarkdownFences(rawText))
    }

    static func validateJSONObject(_ rawText: String, requiredKeys: [String] = []) throws -> String {
        let candidates = extractJSONObjectCandidates(from: rawText)
        let textsToTry = candidates.isEmpty ? [stripMarkdownFences(rawText)] : candidates
        var firstMissingKey: String?

        for candidate in textsToTry {
            guard let data = candidate.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                continue
            }
            if let missing = requiredKeys.first(where: { obj[$0] == nil }) {
                if firstMissingKey == nil { firstMissingKey = missing }
                continue
            }
            let canonical = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
            return String(decoding: canonical, as: UTF8.self)
        }

        if let missing = firstMissingKey {
            throw AIProviderError.invalidStructuredOutput(UnbinL10n.t("Missing required field: \(missing)", "缺少必需字段：\(missing)"))
        }
        guard stripMarkdownFences(rawText).data(using: .utf8) != nil else {
            throw AIProviderError.invalidStructuredOutput(UnbinL10n.t("Output is not valid UTF-8 text.", "输出不是有效的 UTF-8 文本。"))
        }
        throw AIProviderError.invalidStructuredOutput(UnbinL10n.t("Output is not a valid JSON object.", "输出不是合法的 JSON 对象。"))
    }
}

/// Shared security validator enforcing HTTPS, remote authorization, and Keychain-only secrets.
enum AIProviderAuthValidator {
    static func deploymentScope(for config: SemanticProviderConfiguration) -> AIProviderDeploymentScope {
        if SemanticAnalysisSkill.cliTransports.contains(config.transport) {
            return .localCLI
        }
        if SemanticAnalysisSkill.isLoopbackEndpoint(config.endpoint) {
            return .localLoopback
        }
        return .remoteAPI
    }

    static func validateAndResolveSecret(
        for config: SemanticProviderConfiguration,
        policy: AIProviderAuthPolicy
    ) throws -> (scope: AIProviderDeploymentScope, secret: String?) {
        let scope = deploymentScope(for: config)

        if scope == .remoteAPI {
            guard config.endpoint.scheme?.lowercased() == "https" else {
                throw AIProviderError.insecureRemoteEndpoint(config.endpoint.absoluteString)
            }
        }

        if scope != .localLoopback && !policy.remoteDataAuthorized {
            throw AIProviderError.remoteAuthorizationRequired(endpoint: config.endpoint.absoluteString)
        }

        do {
            try SemanticAnalysisSkill.validateProvider(config)
        } catch {
            throw AIProviderError.invalidConfiguration(error.localizedDescription)
        }

        switch scope {
        case .localLoopback:
            if policy.allowLoopbackWithoutKey {
                return (scope, nil)
            }
            let secret = policy.credentialLookup(config.credentialAccount)
            return (scope, secret?.isEmpty == true ? nil : secret)
        case .localCLI:
            return (scope, nil)
        case .remoteAPI:
            guard let secret = policy.credentialLookup(config.credentialAccount),
                  !secret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw AIProviderError.missingCredential(account: config.credentialAccount)
            }
            return (scope, secret)
        }
    }
}

/// Unified protocol for all AI model providers in Unbin.
protocol UnifiedAIProvider: Sendable {
    var providerID: String { get }
    var displayName: String { get }
    var supportedTransports: [SemanticTransport] { get }

    func capabilities(for configuration: SemanticProviderConfiguration) -> AIProviderCapabilities
    func discoverModels(
        for configuration: SemanticProviderConfiguration,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIModelDiscoveryReport
    func complete(
        _ request: AIUnifiedRequest,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIUnifiedResponse
}

typealias UnifiedHTTPTransport = @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

enum UnifiedHTTPTransportDefaults {
    static let maximumResponseBytes = 256 * 1024

    static func ephemeralNoRedirect(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.urlCache = nil
        let delegate = UnifiedNoRedirectDelegate()
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw AIProviderError.providerUnavailable(UnbinL10n.t("No valid HTTP response received.", "未收到有效的 HTTP 响应。"))
        }
        return (data, http)
    }

    static func mapHTTPError(
        statusCode: Int,
        data: Data,
        headers: [AnyHashable: Any],
        knownSecrets: [String]
    ) -> AIProviderError {
        if statusCode == 401 || statusCode == 403 {
            return .authenticationFailed(statusCode: statusCode)
        }
        if statusCode == 429 {
            let retryAfter = (headers["Retry-After"] as? String).flatMap { Int($0.trimmingCharacters(in: .whitespaces)) }
            return .rateLimited(retryAfterSeconds: retryAfter)
        }
        let rawBody = String(decoding: data.prefix(512), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let redacted = SemanticContextBuilder.redactSensitiveText(
            AIProviderSecretRedactor.redact(
                rawBody.isEmpty ? "HTTP \(statusCode)" : rawBody,
                knownSecrets: knownSecrets
            )
        )
        return .httpError(statusCode: statusCode, redactedMessage: redacted)
    }
}

private final class UnifiedNoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Adapter for OpenAI-compatible Chat Completions and Responses APIs (both local loopback and remote).
struct OpenAICompatibleAIProvider: UnifiedAIProvider {
    let providerID = "unbin.ai.openai-compatible"
    let displayName = "OpenAI-Compatible HTTP (Local & Remote)"
    let supportedTransports: [SemanticTransport] = [.openAIChat, .openAIResponses]

    var httpTransport: UnifiedHTTPTransport

    init(httpTransport: @escaping UnifiedHTTPTransport = UnifiedHTTPTransportDefaults.ephemeralNoRedirect) {
        self.httpTransport = httpTransport
    }

    func capabilities(for configuration: SemanticProviderConfiguration) -> AIProviderCapabilities {
        let scope = AIProviderAuthValidator.deploymentScope(for: configuration)
        return AIProviderCapabilities(
            providerID: providerID,
            displayName: displayName,
            transport: configuration.transport,
            deploymentScope: scope,
            authModes: scope == .localLoopback ? [.noneLoopback, .keychainAPIKey] : [.keychainAPIKey],
            supportsStructuredJSONSchema: true,
            supportsToolCalling: true,
            supportsModelDiscovery: true,
            supportsStreaming: false,
            requiresRemoteAuthorization: scope != .localLoopback,
            requiresAPIKey: scope != .localLoopback,
            maxRecommendedPromptBytes: 64_000
        )
    }

    func discoverModels(
        for configuration: SemanticProviderConfiguration,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIModelDiscoveryReport {
        guard supportedTransports.contains(configuration.transport) else {
            throw AIProviderError.unsupportedTransport(configuration.transport)
        }
        let (scope, secret) = try AIProviderAuthValidator.validateAndResolveSecret(for: configuration, policy: authPolicy)
        let catalogURL = try ProviderModelDiscovery.catalogURL(for: configuration)
        var req = URLRequest(url: catalogURL, timeoutInterval: 15)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let secret {
            req.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        }
        let (data, http) = try await httpTransport(req)
        guard data.count <= 512 * 1024 else {
            throw AIProviderError.responseTooLarge(limitBytes: 512 * 1024)
        }
        guard (200..<300).contains(http.statusCode) else {
            throw UnifiedHTTPTransportDefaults.mapHTTPError(
                statusCode: http.statusCode,
                data: data,
                headers: http.allHeaderFields,
                knownSecrets: secret.map { [$0] } ?? []
            )
        }
        let models = try ProviderModelDiscovery.parse(data, transport: configuration.transport)
        return AIModelDiscoveryReport(
            providerID: providerID,
            transport: configuration.transport,
            deploymentScope: scope,
            models: models,
            source: catalogURL.absoluteString,
            warnings: []
        )
    }

    func complete(
        _ request: AIUnifiedRequest,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIUnifiedResponse {
        if request.cancellationToken?.isCancelled == true {
            throw AIProviderError.cancelled
        }
        guard supportedTransports.contains(request.configuration.transport) else {
            throw AIProviderError.unsupportedTransport(request.configuration.transport)
        }
        let (scope, secret) = try AIProviderAuthValidator.validateAndResolveSecret(
            for: request.configuration,
            policy: authPolicy
        )

        let startedAt = Date()
        var urlRequest = URLRequest(url: request.configuration.endpoint)
        urlRequest.httpMethod = "POST"
        urlRequest.timeoutInterval = TimeInterval(request.configuration.timeoutSeconds)
        urlRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let secret {
            urlRequest.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        }

        let bodyObj: [String: Any]
        if request.configuration.transport == .openAIResponses {
            var payload: [String: Any] = [
                "model": request.configuration.model,
                "temperature": request.temperature,
                "instructions": request.systemPrompt,
                "input": request.userPrompt
            ]
            if let maxTokens = request.maxOutputTokens {
                payload["max_output_tokens"] = maxTokens
            }
            bodyObj = payload
        } else {
            var payload: [String: Any] = [
                "model": request.configuration.model,
                "temperature": request.temperature,
                "messages": [
                    ["role": "system", "content": request.systemPrompt],
                    ["role": "user", "content": request.userPrompt]
                ]
            ]
            if let maxTokens = request.maxOutputTokens {
                payload["max_tokens"] = maxTokens
            }
            if request.configuration.responseFormat == .lmStudioJSONSchema {
                if let schemaStr = request.jsonSchema,
                   let schemaData = schemaStr.data(using: .utf8),
                   let schemaObj = try? JSONSerialization.jsonObject(with: schemaData) as? [String: Any] {
                    payload["response_format"] = [
                        "type": "json_schema",
                        "json_schema": [
                            "name": "unbin_structured_response",
                            "strict": true,
                            "schema": schemaObj
                        ]
                    ]
                } else {
                    payload["response_format"] = SemanticAnalysisSkill.semanticAnswerJSONSchema()
                }
            } else if scope != .localLoopback && (request.jsonSchema != nil || !request.requiredJSONKeys.isEmpty) {
                payload["response_format"] = ["type": "json_object"]
            }
            bodyObj = payload
        }
        urlRequest.httpBody = try JSONSerialization.data(withJSONObject: bodyObj, options: [.sortedKeys])

        let (data, http) = try await httpTransport(urlRequest)
        guard data.count <= UnifiedHTTPTransportDefaults.maximumResponseBytes else {
            throw AIProviderError.responseTooLarge(limitBytes: UnifiedHTTPTransportDefaults.maximumResponseBytes)
        }
        guard (200..<300).contains(http.statusCode) else {
            throw UnifiedHTTPTransportDefaults.mapHTTPError(
                statusCode: http.statusCode,
                data: data,
                headers: http.allHeaderFields,
                knownSecrets: secret.map { [$0] } ?? []
            )
        }

        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw AIProviderError.invalidStructuredOutput(UnbinL10n.t("Response body is not valid JSON.", "响应体不是合法的 JSON。"))
        }

        let rawText: String
        if request.configuration.transport == .openAIResponses {
            if let outputText = json["output_text"] as? String, !outputText.isEmpty {
                rawText = outputText
            } else if let output = json["output"] as? [[String: Any]],
                      let first = output.first,
                      let content = first["content"] as? [[String: Any]],
                      let text = content.first?["text"] as? String, !text.isEmpty {
                rawText = text
            } else {
                throw AIProviderError.invalidStructuredOutput(UnbinL10n.t("OpenAI Responses payload missing output_text.", "OpenAI Responses 响应缺少 output_text。"))
            }
        } else {
            guard let choices = json["choices"] as? [[String: Any]],
                  let message = choices.first?["message"] as? [String: Any],
                  let content = message["content"] as? String,
                  !content.isEmpty else {
                throw AIProviderError.invalidStructuredOutput(UnbinL10n.t("OpenAI Chat payload missing choices[0].message.content.", "OpenAI Chat 响应缺少 choices[0].message.content。"))
            }
            rawText = content
        }

        let validatedJSON: String?
        if request.jsonSchema != nil || !request.requiredJSONKeys.isEmpty {
            validatedJSON = try AIStructuredOutputValidator.validateJSONObject(
                rawText,
                requiredKeys: request.requiredJSONKeys
            )
        } else {
            validatedJSON = nil
        }

        let usageDict = json["usage"] as? [String: Any]
        let promptTokens = (usageDict?["prompt_tokens"] as? Int) ?? (usageDict?["input_tokens"] as? Int)
        let completionTokens = (usageDict?["completion_tokens"] as? Int) ?? (usageDict?["output_tokens"] as? Int)
        let totalTokens = usageDict?["total_tokens"] as? Int
        let reportedUsage: SemanticTokenUsage?
        if promptTokens != nil || completionTokens != nil || totalTokens != nil {
            reportedUsage = SemanticTokenUsage(
                inputTokens: promptTokens,
                outputTokens: completionTokens,
                totalTokens: totalTokens ?? ((promptTokens ?? 0) + (completionTokens ?? 0)),
                reportingProtocol: request.configuration.transport.rawValue
            )
        } else {
            reportedUsage = nil
        }

        let elapsedMs = Date().timeIntervalSince(startedAt) * 1000.0
        let estIn = max(1, (request.systemPrompt.utf8.count + request.userPrompt.utf8.count) / 4)
        let estOut = max(1, rawText.utf8.count / 4)
        return AIUnifiedResponse(
            providerID: providerID,
            transport: request.configuration.transport,
            deploymentScope: scope,
            provenance: scope == .localLoopback ? .realLocalLoopback : .realRemoteAPI,
            returnedModel: (json["model"] as? String) ?? request.configuration.model,
            rawText: rawText,
            validatedJSONText: validatedJSON,
            estimatedInputTokens: estIn,
            estimatedOutputTokens: estOut,
            reportedUsage: reportedUsage,
            latencyMs: (elapsedMs * 100).rounded() / 100
        )
    }
}

/// Adapter for Anthropic Messages API (`/v1/messages`).
struct AnthropicMessagesAIProvider: UnifiedAIProvider {
    let providerID = "unbin.ai.anthropic-messages"
    let displayName = "Anthropic Messages API"
    let supportedTransports: [SemanticTransport] = [.anthropicMessages]

    var httpTransport: UnifiedHTTPTransport

    init(httpTransport: @escaping UnifiedHTTPTransport = UnifiedHTTPTransportDefaults.ephemeralNoRedirect) {
        self.httpTransport = httpTransport
    }

    func capabilities(for configuration: SemanticProviderConfiguration) -> AIProviderCapabilities {
        let scope = AIProviderAuthValidator.deploymentScope(for: configuration)
        return AIProviderCapabilities(
            providerID: providerID,
            displayName: displayName,
            transport: .anthropicMessages,
            deploymentScope: scope,
            authModes: [.keychainAPIKey],
            supportsStructuredJSONSchema: true,
            supportsToolCalling: true,
            supportsModelDiscovery: true,
            supportsStreaming: false,
            requiresRemoteAuthorization: scope != .localLoopback,
            requiresAPIKey: scope != .localLoopback,
            maxRecommendedPromptBytes: 64_000
        )
    }

    func discoverModels(
        for configuration: SemanticProviderConfiguration,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIModelDiscoveryReport {
        let (scope, secret) = try AIProviderAuthValidator.validateAndResolveSecret(for: configuration, policy: authPolicy)
        let catalogURL = try ProviderModelDiscovery.catalogURL(for: configuration)
        var req = URLRequest(url: catalogURL, timeoutInterval: 15)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let secret {
            req.setValue(secret, forHTTPHeaderField: "x-api-key")
            req.setValue("2023-06-01", forHTTPHeaderField: "anthropic-version")
        }
        let (data, http) = try await httpTransport(req)
        guard (200..<300).contains(http.statusCode) else {
            throw UnifiedHTTPTransportDefaults.mapHTTPError(
                statusCode: http.statusCode,
                data: data,
                headers: http.allHeaderFields,
                knownSecrets: secret.map { [$0] } ?? []
            )
        }
        let models = try ProviderModelDiscovery.parse(data, transport: .anthropicMessages)
        return AIModelDiscoveryReport(
            providerID: providerID,
            transport: .anthropicMessages,
            deploymentScope: scope,
            models: models,
            source: catalogURL.absoluteString,
            warnings: []
        )
    }

    func complete(
        _ request: AIUnifiedRequest,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIUnifiedResponse {
        if request.cancellationToken?.isCancelled == true {
            throw AIProviderError.cancelled
        }
        let (scope, secret) = try AIProviderAuthValidator.validateAndResolveSecret(
            for: request.configuration,
            policy: authPolicy
        )
        let startedAt = Date()
        var urlRequest = URLRequest(url: request.configuration.endpoint)
        urlRequest.httpMethod = "POST"
        urlRequest.timeoutInterval = TimeInterval(request.configuration.timeoutSeconds)
        urlRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        urlRequest.setValue("2023-06-01", forHTTPHeaderField: "anthropic-version")
        if let secret {
            urlRequest.setValue(secret, forHTTPHeaderField: "x-api-key")
        }

        let bodyObj: [String: Any] = [
            "model": request.configuration.model,
            "max_tokens": request.maxOutputTokens ?? 2048,
            "temperature": request.temperature,
            "system": request.systemPrompt,
            "messages": [
                ["role": "user", "content": request.userPrompt]
            ]
        ]
        urlRequest.httpBody = try JSONSerialization.data(withJSONObject: bodyObj, options: [.sortedKeys])

        let (data, http) = try await httpTransport(urlRequest)
        guard data.count <= UnifiedHTTPTransportDefaults.maximumResponseBytes else {
            throw AIProviderError.responseTooLarge(limitBytes: UnifiedHTTPTransportDefaults.maximumResponseBytes)
        }
        guard (200..<300).contains(http.statusCode) else {
            throw UnifiedHTTPTransportDefaults.mapHTTPError(
                statusCode: http.statusCode,
                data: data,
                headers: http.allHeaderFields,
                knownSecrets: secret.map { [$0] } ?? []
            )
        }

        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let content = json["content"] as? [[String: Any]],
              let text = content.first(where: { ($0["type"] as? String) == "text" })?["text"] as? String,
              !text.isEmpty else {
            throw AIProviderError.invalidStructuredOutput(UnbinL10n.t("Anthropic Messages payload missing text content.", "Anthropic Messages 响应缺少文本内容。"))
        }

        let validatedJSON: String?
        if request.jsonSchema != nil || !request.requiredJSONKeys.isEmpty {
            validatedJSON = try AIStructuredOutputValidator.validateJSONObject(
                text,
                requiredKeys: request.requiredJSONKeys
            )
        } else {
            validatedJSON = nil
        }

        let usage = json["usage"] as? [String: Any]
        let inputTokens = usage?["input_tokens"] as? Int
        let outputTokens = usage?["output_tokens"] as? Int
        let reportedUsage: SemanticTokenUsage? = (inputTokens != nil || outputTokens != nil)
            ? SemanticTokenUsage(
                inputTokens: inputTokens,
                outputTokens: outputTokens,
                totalTokens: (inputTokens ?? 0) + (outputTokens ?? 0),
                reportingProtocol: SemanticTransport.anthropicMessages.rawValue
            )
            : nil

        return AIUnifiedResponse(
            providerID: providerID,
            transport: .anthropicMessages,
            deploymentScope: scope,
            provenance: scope == .localLoopback ? .realLocalLoopback : .realRemoteAPI,
            returnedModel: (json["model"] as? String) ?? request.configuration.model,
            rawText: text,
            validatedJSONText: validatedJSON,
            estimatedInputTokens: max(1, (request.systemPrompt.utf8.count + request.userPrompt.utf8.count) / 4),
            estimatedOutputTokens: max(1, text.utf8.count / 4),
            reportedUsage: reportedUsage,
            latencyMs: (Date().timeIntervalSince(startedAt) * 1000.0 * 100).rounded() / 100
        )
    }
}

/// Adapter for Google Gemini GenerateContent HTTP API.
struct GeminiHTTPProvider: UnifiedAIProvider {
    let providerID = "unbin.ai.gemini-http"
    let displayName = "Google Gemini GenerateContent API"
    let supportedTransports: [SemanticTransport] = [.geminiGenerateContent]

    var httpTransport: UnifiedHTTPTransport

    init(httpTransport: @escaping UnifiedHTTPTransport = UnifiedHTTPTransportDefaults.ephemeralNoRedirect) {
        self.httpTransport = httpTransport
    }

    func capabilities(for configuration: SemanticProviderConfiguration) -> AIProviderCapabilities {
        let scope = AIProviderAuthValidator.deploymentScope(for: configuration)
        return AIProviderCapabilities(
            providerID: providerID,
            displayName: displayName,
            transport: .geminiGenerateContent,
            deploymentScope: scope,
            authModes: [.keychainAPIKey],
            supportsStructuredJSONSchema: true,
            supportsToolCalling: true,
            supportsModelDiscovery: true,
            supportsStreaming: false,
            requiresRemoteAuthorization: scope != .localLoopback,
            requiresAPIKey: scope != .localLoopback,
            maxRecommendedPromptBytes: 64_000
        )
    }

    func discoverModels(
        for configuration: SemanticProviderConfiguration,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIModelDiscoveryReport {
        let (scope, secret) = try AIProviderAuthValidator.validateAndResolveSecret(for: configuration, policy: authPolicy)
        let catalogURL = try ProviderModelDiscovery.catalogURL(for: configuration)
        var req = URLRequest(url: catalogURL, timeoutInterval: 15)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let secret {
            req.setValue(secret, forHTTPHeaderField: "x-goog-api-key")
        }
        let (data, http) = try await httpTransport(req)
        guard (200..<300).contains(http.statusCode) else {
            throw UnifiedHTTPTransportDefaults.mapHTTPError(
                statusCode: http.statusCode,
                data: data,
                headers: http.allHeaderFields,
                knownSecrets: secret.map { [$0] } ?? []
            )
        }
        let models = try ProviderModelDiscovery.parse(data, transport: .geminiGenerateContent)
        return AIModelDiscoveryReport(
            providerID: providerID,
            transport: .geminiGenerateContent,
            deploymentScope: scope,
            models: models,
            source: catalogURL.absoluteString,
            warnings: []
        )
    }

    func complete(
        _ request: AIUnifiedRequest,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIUnifiedResponse {
        if request.cancellationToken?.isCancelled == true {
            throw AIProviderError.cancelled
        }
        let (scope, secret) = try AIProviderAuthValidator.validateAndResolveSecret(
            for: request.configuration,
            policy: authPolicy
        )
        let startedAt = Date()
        var urlRequest = URLRequest(url: request.configuration.endpoint)
        urlRequest.httpMethod = "POST"
        urlRequest.timeoutInterval = TimeInterval(request.configuration.timeoutSeconds)
        urlRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let secret {
            urlRequest.setValue(secret, forHTTPHeaderField: "x-goog-api-key")
        }

        var generationConfig: [String: Any] = ["temperature": request.temperature]
        if request.jsonSchema != nil || !request.requiredJSONKeys.isEmpty {
            generationConfig["responseMimeType"] = "application/json"
        }
        if let maxTokens = request.maxOutputTokens {
            generationConfig["maxOutputTokens"] = maxTokens
        }

        let bodyObj: [String: Any] = [
            "systemInstruction": ["parts": [["text": request.systemPrompt]]],
            "contents": [["role": "user", "parts": [["text": request.userPrompt]]]],
            "generationConfig": generationConfig
        ]
        urlRequest.httpBody = try JSONSerialization.data(withJSONObject: bodyObj, options: [.sortedKeys])

        let (data, http) = try await httpTransport(urlRequest)
        guard data.count <= UnifiedHTTPTransportDefaults.maximumResponseBytes else {
            throw AIProviderError.responseTooLarge(limitBytes: UnifiedHTTPTransportDefaults.maximumResponseBytes)
        }
        guard (200..<300).contains(http.statusCode) else {
            throw UnifiedHTTPTransportDefaults.mapHTTPError(
                statusCode: http.statusCode,
                data: data,
                headers: http.allHeaderFields,
                knownSecrets: secret.map { [$0] } ?? []
            )
        }

        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let candidates = json["candidates"] as? [[String: Any]],
              let content = candidates.first?["content"] as? [String: Any],
              let parts = content["parts"] as? [[String: Any]],
              let text = parts.first?["text"] as? String,
              !text.isEmpty else {
            throw AIProviderError.invalidStructuredOutput(UnbinL10n.t("Gemini GenerateContent payload missing text content.", "Gemini GenerateContent 响应缺少文本内容。"))
        }

        let validatedJSON: String?
        if request.jsonSchema != nil || !request.requiredJSONKeys.isEmpty {
            validatedJSON = try AIStructuredOutputValidator.validateJSONObject(
                text,
                requiredKeys: request.requiredJSONKeys
            )
        } else {
            validatedJSON = nil
        }

        let usage = json["usageMetadata"] as? [String: Any]
        let promptTokens = usage?["promptTokenCount"] as? Int
        let outputTokens = usage?["candidatesTokenCount"] as? Int
        let totalTokens = usage?["totalTokenCount"] as? Int
        let reportedUsage: SemanticTokenUsage? = (promptTokens != nil || outputTokens != nil || totalTokens != nil)
            ? SemanticTokenUsage(
                inputTokens: promptTokens,
                outputTokens: outputTokens,
                totalTokens: totalTokens,
                reportingProtocol: SemanticTransport.geminiGenerateContent.rawValue
            )
            : nil

        return AIUnifiedResponse(
            providerID: providerID,
            transport: .geminiGenerateContent,
            deploymentScope: scope,
            provenance: scope == .localLoopback ? .realLocalLoopback : .realRemoteAPI,
            returnedModel: request.configuration.model,
            rawText: text,
            validatedJSONText: validatedJSON,
            estimatedInputTokens: max(1, (request.systemPrompt.utf8.count + request.userPrompt.utf8.count) / 4),
            estimatedOutputTokens: max(1, text.utf8.count / 4),
            reportedUsage: reportedUsage,
            latencyMs: (Date().timeIntervalSince(startedAt) * 1000.0 * 100).rounded() / 100
        )
    }
}

/// Adapter for official external CLI tools (Antigravity CLI, Gemini CLI, Codex CLI).
struct LocalCLIProviderAdapter: UnifiedAIProvider {
    typealias CodexRunner = @Sendable (String, String, Int, URL?, String?, ProcessCancellationToken?) async throws -> String

    let providerID = "unbin.ai.external-cli"
    let displayName = "Official External CLI (Antigravity / Gemini / Codex)"
    let supportedTransports: [SemanticTransport] = [.antigravityCLI, .geminiCLI, .codexCLI]

    var cliRunner: LiveWorkbenchModelDriver.CLIRunner
    var codexRunner: CodexRunner
    var executableOverride: URL?

    init(
        cliRunner: @escaping LiveWorkbenchModelDriver.CLIRunner = LiveWorkbenchModelDriver.defaultCLIRunner,
        codexRunner: @escaping CodexRunner = LocalCLIProviderAdapter.defaultCodexRunner,
        executableOverride: URL? = nil
    ) {
        self.cliRunner = cliRunner
        self.codexRunner = codexRunner
        self.executableOverride = executableOverride
    }

    static func defaultCodexRunner(
        prompt: String,
        model: String,
        timeoutSeconds: Int,
        executableOverride: URL?,
        schemaOverride: String?,
        cancellationToken: ProcessCancellationToken?
    ) async throws -> String {
        let effectiveToken = cancellationToken ?? ProcessCancellationToken()
        let task = Task { @MainActor in
            try await CodexSubscriptionRunner.run(
                prompt: prompt,
                model: model,
                timeoutSeconds: timeoutSeconds,
                executableOverride: executableOverride,
                schemaOverride: schemaOverride,
                cancellationToken: effectiveToken
            )
        }
        return try await withTaskCancellationHandler {
            try await task.value
        } onCancel: {
            effectiveToken.cancel()
            task.cancel()
        }
    }

    func capabilities(for configuration: SemanticProviderConfiguration) -> AIProviderCapabilities {
        AIProviderCapabilities(
            providerID: providerID,
            displayName: displayName,
            transport: configuration.transport,
            deploymentScope: .localCLI,
            authModes: [.externalCLISession],
            supportsStructuredJSONSchema: supportedTransports.contains(configuration.transport),
            supportsToolCalling: supportedTransports.contains(configuration.transport),
            supportsModelDiscovery: false,
            supportsStreaming: false,
            requiresRemoteAuthorization: true,
            requiresAPIKey: false,
            maxRecommendedPromptBytes: 48_000
        )
    }

    func discoverModels(
        for configuration: SemanticProviderConfiguration,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIModelDiscoveryReport {
        AIModelDiscoveryReport(
            providerID: providerID,
            transport: configuration.transport,
            deploymentScope: .localCLI,
            models: [configuration.model.isEmpty ? "default" : configuration.model],
            source: "cli-default",
            warnings: [UnbinL10n.t("External subscription CLIs do not expose an HTTP model list; using configured or default model.", "外部订阅 CLI 不提供标准 HTTP 模型目录；使用 CLI 默认或显式指定的模型名称。")]
        )
    }

    func complete(
        _ request: AIUnifiedRequest,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIUnifiedResponse {
        if request.cancellationToken?.isCancelled == true {
            throw AIProviderError.cancelled
        }
        let (scope, _) = try AIProviderAuthValidator.validateAndResolveSecret(
            for: request.configuration,
            policy: authPolicy
        )
        guard supportedTransports.contains(request.configuration.transport) else {
            throw AIProviderError.unsupportedTransport(request.configuration.transport)
        }
        let startedAt = Date()
        let combinedPrompt = request.systemPrompt + "\n\n" + request.userPrompt
        let rawText: String
        do {
            if request.configuration.transport == .codexCLI {
                rawText = try await codexRunner(
                    combinedPrompt,
                    request.configuration.model,
                    request.configuration.timeoutSeconds,
                    executableOverride,
                    request.jsonSchema,
                    request.cancellationToken
                )
            } else {
                rawText = try await cliRunner(
                    request.configuration.transport,
                    combinedPrompt,
                    request.configuration.model,
                    request.configuration.timeoutSeconds,
                    executableOverride,
                    request.jsonSchema
                )
            }
        } catch is CancellationError {
            throw AIProviderError.cancelled
        } catch let err as CodexSubscriptionRunner.RunnerError {
            switch err {
            case .unavailable: throw AIProviderError.cliNotInstalled("codex")
            case .notSubscriptionAuthenticated: throw AIProviderError.authenticationFailed(statusCode: 401)
            case .timeout: throw AIProviderError.timeout(seconds: request.configuration.timeoutSeconds)
            case .commandFailed(let code): throw AIProviderError.providerUnavailable(UnbinL10n.t("Codex CLI exited with code \(code)", "Codex CLI 退出码 \(code)"))
            case .invalidOutput: throw AIProviderError.invalidStructuredOutput(err.localizedDescription)
            }
        } catch let err as GoogleCLIRunner.RunnerError {
            switch err {
            case .missingCLI(let tool): throw AIProviderError.cliNotInstalled(tool)
            case .timeout: throw AIProviderError.timeout(seconds: request.configuration.timeoutSeconds)
            case .oversizedOutput: throw AIProviderError.responseTooLarge(limitBytes: 1024 * 1024)
            case .invalidOutput: throw AIProviderError.invalidStructuredOutput(err.localizedDescription)
            case .failed(let code): throw AIProviderError.providerUnavailable(UnbinL10n.t("CLI exited with code \(code)", "CLI 退出码 \(code)"))
            }
        }

        let validatedJSON: String?
        if request.jsonSchema != nil || !request.requiredJSONKeys.isEmpty {
            validatedJSON = try AIStructuredOutputValidator.validateJSONObject(
                rawText,
                requiredKeys: request.requiredJSONKeys
            )
        } else {
            validatedJSON = nil
        }

        return AIUnifiedResponse(
            providerID: providerID,
            transport: request.configuration.transport,
            deploymentScope: scope,
            provenance: .realExternalCLI,
            returnedModel: request.configuration.model,
            rawText: rawText,
            validatedJSONText: validatedJSON,
            estimatedInputTokens: max(1, combinedPrompt.utf8.count / 4),
            estimatedOutputTokens: max(1, rawText.utf8.count / 4),
            reportedUsage: nil,
            latencyMs: (Date().timeIntervalSince(startedAt) * 1000.0 * 100).rounded() / 100
        )
    }
}

/// Central registry resolving any `SemanticProviderConfiguration` to its unified AI provider adapter.
final class AIProviderRegistry: @unchecked Sendable {
    static let shared = AIProviderRegistry()

    private let providers: [any UnifiedAIProvider]

    init(providers: [any UnifiedAIProvider] = [
        OpenAICompatibleAIProvider(),
        AnthropicMessagesAIProvider(),
        GeminiHTTPProvider(),
        LocalCLIProviderAdapter()
    ]) {
        self.providers = providers
    }

    func provider(for transport: SemanticTransport) -> (any UnifiedAIProvider)? {
        providers.first { $0.supportedTransports.contains(transport) }
    }

    func allCapabilitiesCatalog() -> [AIProviderCapabilities] {
        var catalog: [AIProviderCapabilities] = []
        let sampleConfigs: [SemanticProviderConfiguration] = [
            SemanticProviderConfiguration(
                endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
                model: "local-default",
                credentialAccount: "local",
                timeoutSeconds: 60,
                transport: .openAIChat
            ),
            SemanticProviderConfiguration(
                endpoint: URL(string: "https://api.openai.com/v1/chat/completions")!,
                model: "gpt-4o",
                credentialAccount: "openai",
                timeoutSeconds: 60,
                transport: .openAIChat
            ),
            SemanticProviderConfiguration(
                endpoint: URL(string: "https://api.openai.com/v1/responses")!,
                model: "gpt-4.1",
                credentialAccount: "openai-responses",
                timeoutSeconds: 60,
                transport: .openAIResponses
            ),
            SemanticProviderConfiguration(
                endpoint: URL(string: "https://api.anthropic.com/v1/messages")!,
                model: "claude-sonnet",
                credentialAccount: "anthropic",
                timeoutSeconds: 60,
                transport: .anthropicMessages
            ),
            SemanticProviderConfiguration(
                endpoint: URL(string: "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent")!,
                model: "gemini-2.5-pro",
                credentialAccount: "gemini",
                timeoutSeconds: 60,
                transport: .geminiGenerateContent
            ),
            SemanticProviderConfiguration(
                endpoint: URL(string: "revo-cli://antigravity")!,
                model: "default",
                credentialAccount: "antigravity",
                timeoutSeconds: 180,
                transport: .antigravityCLI
            ),
            SemanticProviderConfiguration(
                endpoint: URL(string: "revo-cli://gemini")!,
                model: "default",
                credentialAccount: "gemini-cli",
                timeoutSeconds: 180,
                transport: .geminiCLI
            )
        ]
        for cfg in sampleConfigs {
            if let adapter = provider(for: cfg.transport) {
                catalog.append(adapter.capabilities(for: cfg))
            }
        }
        return catalog
    }
}
