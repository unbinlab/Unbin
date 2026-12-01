import Foundation

enum ProviderModelDiscovery {
    enum DiscoveryError: LocalizedError {
        case unsupported, missingKey, invalidURL, invalidResponse, httpStatus(Int), tooLarge
        var errorDescription: String? {
            switch self {
            case .unsupported: "此类订阅工具不提供标准 HTTP 模型目录。"
            case .missingKey: "该服务未保存 API 密钥。"
            case .invalidURL: "服务地址无效或无法定位模型列表接口。"
            case .invalidResponse: "服务未返回可识别的模型列表；可能不支持此接口。"
            case .httpStatus(let code): "读取模型目录失败（HTTP \(code)），没有向语义服务发送代码。"
            case .tooLarge: "模型列表超过 512 KiB 限制。"
            }
        }
    }

    static func catalogURL(for provider: SemanticProviderConfiguration) throws -> URL {
        try SemanticAnalysisSkill.validateProvider(provider)
        guard provider.transport != .codexCLI,
              var components = URLComponents(url: provider.endpoint, resolvingAgainstBaseURL: false) else {
            throw DiscoveryError.unsupported
        }
        let path = components.path
        switch provider.transport {
        case .openAIChat:
            components.path = String(path.dropLast("/chat/completions".count)) + "/models"
        case .openAIResponses:
            components.path = String(path.dropLast("/responses".count)) + "/models"
        case .anthropicMessages:
            components.path = String(path.dropLast("/messages".count)) + "/models"
        case .geminiGenerateContent:
            guard let range = path.range(of: "/models/", options: .backwards) else {
                throw DiscoveryError.invalidURL
            }
            components.path = String(path[..<range.lowerBound]) + "/models"
        case .codexCLI, .geminiCLI, .antigravityCLI:
            throw DiscoveryError.unsupported
        }
        guard let result = components.url else { throw DiscoveryError.invalidURL }
        return result
    }

    static func parse(_ response: Data, transport: SemanticTransport) throws -> [String] {
        guard let root = try JSONSerialization.jsonObject(with: response) as? [String: Any] else {
            throw DiscoveryError.invalidResponse
        }
        let records: [[String: Any]]
        switch transport {
        case .geminiGenerateContent:
            records = root["models"] as? [[String: Any]] ?? []
        case .openAIChat, .openAIResponses, .anthropicMessages:
            records = root["data"] as? [[String: Any]] ?? []
        case .codexCLI, .geminiCLI, .antigravityCLI:
            throw DiscoveryError.unsupported
        }
        guard !records.isEmpty else { throw DiscoveryError.invalidResponse }
        var names = Set<String>()
        for record in records {
            var value = (transport == .geminiGenerateContent ? record["name"] : record["id"]) as? String ?? ""
            if value.hasPrefix("models/") { value.removeFirst("models/".count) }
            guard !value.isEmpty, value.utf8.count <= 160,
                  !value.contains("\n"), !value.contains("\r") else { continue }
            names.insert(value)
        }
        let values = Array(names).sorted()
        guard !values.isEmpty else { throw DiscoveryError.invalidResponse }
        return Array(values.prefix(300))
    }

    /// Does not send any app code. Uses the same Keychain account as inference, without redirects.
    static func discover(_ provider: SemanticProviderConfiguration,
                         session suppliedSession: URLSession? = nil,
                         credentialLookup: SemanticAnalysisSkill.CredentialLookup? = nil) async throws -> [String] {
        let url = try catalogURL(for: provider)
        let isLocal = SemanticAnalysisSkill.isLoopbackEndpoint(provider.endpoint)
        var request = URLRequest(url: url, timeoutInterval: 15)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if !isLocal {
            guard let secret = (credentialLookup ?? SemanticCredentialStore.read)(provider.credentialAccount),
                  !secret.isEmpty else { throw DiscoveryError.missingKey }
            switch provider.transport {
            case .openAIChat, .openAIResponses:
                request.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
            case .anthropicMessages:
                request.setValue(secret, forHTTPHeaderField: "x-api-key")
                request.setValue("2023-06-01", forHTTPHeaderField: "anthropic-version")
            case .geminiGenerateContent:
                request.setValue(secret, forHTTPHeaderField: "x-goog-api-key")
            case .codexCLI, .geminiCLI, .antigravityCLI:
                throw DiscoveryError.unsupported
            }
        }
        let session = suppliedSession ?? URLSession(configuration: .ephemeral,
                                                     delegate: DiscoveryNoRedirectDelegate(), delegateQueue: nil)
        defer { if suppliedSession == nil { session.invalidateAndCancel() } }
        let (bytes, response) = try await session.bytes(for: request)
        var data = Data()
        for try await byte in bytes {
            guard data.count < 512 * 1_024 else { throw DiscoveryError.tooLarge }
            data.append(byte)
        }
        guard let http = response as? HTTPURLResponse else { throw DiscoveryError.invalidResponse }
        guard (200..<300).contains(http.statusCode) else {
            throw DiscoveryError.httpStatus(http.statusCode)
        }
        return try parse(data, transport: provider.transport)
    }
}

private final class DiscoveryNoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
