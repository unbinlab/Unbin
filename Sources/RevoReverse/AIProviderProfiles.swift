import Foundation

/// Non-secret provider profiles. API credentials belong only in macOS Keychain.
struct AIProviderProfile: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var presetID: String
    var endpoint: String
    var model: String
    var credentialAccount: String
    var transport: SemanticTransport
    var timeoutSeconds: Int

    static func new(preset: AIProviderPreset) -> Self {
        let id = UUID().uuidString
        return .init(id: id, name: preset.name, presetID: preset.id,
                     endpoint: preset.endpoint, model: preset.suggestedModel,
                     credentialAccount: "revo.provider.\(id)", transport: preset.transport,
                     timeoutSeconds: SemanticAnalysisSkill.cliTransports.contains(preset.transport) ? 180 : 60)
    }
}

struct AIProviderPreset: Identifiable {
    let id: String
    let name: String
    let endpoint: String
    let transport: SemanticTransport
    let suggestedModel: String

    static let all: [Self] = [
        .init(id: "codex-cli", name: "Codex CLI · ChatGPT 套餐",
              endpoint: "revo-cli://codex", transport: .codexCLI, suggestedModel: "default"),
        .init(id: "gemini-cli", name: "Gemini CLI · Google 账号",
              endpoint: "revo-cli://gemini", transport: .geminiCLI, suggestedModel: "default"),
        .init(id: "antigravity-cli", name: "Antigravity CLI · Google 账号",
              endpoint: "revo-cli://antigravity", transport: .antigravityCLI, suggestedModel: "default"),
        .init(id: "openai-responses", name: "OpenAI Responses API", endpoint: "https://api.openai.com/v1/responses", transport: .openAIResponses, suggestedModel: ""),
        .init(id: "openai-chat", name: "OpenAI Chat API", endpoint: "https://api.openai.com/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "anthropic", name: "Anthropic Claude API", endpoint: "https://api.anthropic.com/v1/messages", transport: .anthropicMessages, suggestedModel: ""),
        .init(id: "claude-plan-credits", name: "Claude Max / Ultra 附赠 API 额度",
              endpoint: "https://api.anthropic.com/v1/messages", transport: .anthropicMessages, suggestedModel: ""),
        .init(id: "gemini", name: "Google Gemini API", endpoint: "https://generativelanguage.googleapis.com/v1beta/models/MODEL:generateContent", transport: .geminiGenerateContent, suggestedModel: ""),
        .init(id: "openrouter", name: "OpenRouter", endpoint: "https://openrouter.ai/api/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "deepseek", name: "DeepSeek", endpoint: "https://api.deepseek.com/chat/completions", transport: .openAIChat, suggestedModel: "deepseek-flash"),
        .init(id: "bigmodel", name: "智谱 GLM（普通 API）", endpoint: "https://open.bigmodel.cn/api/paas/v4/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "bigmodel-coding", name: "智谱 GLM Coding Plan API", endpoint: "https://open.bigmodel.cn/api/coding/paas/v4/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "dashscope", name: "阿里云百炼 Qwen（按区域调整）", endpoint: "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "moonshot", name: "Moonshot Kimi", endpoint: "https://api.moonshot.cn/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "siliconflow", name: "硅基流动", endpoint: "https://api.siliconflow.cn/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "xai", name: "xAI Grok", endpoint: "https://api.x.ai/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "groq", name: "Groq", endpoint: "https://api.groq.com/openai/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "together", name: "Together AI", endpoint: "https://api.together.xyz/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "fireworks", name: "Fireworks AI", endpoint: "https://api.fireworks.ai/inference/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "lmstudio", name: "LM Studio（本机）", endpoint: "http://127.0.0.1:1234/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "ollama", name: "Ollama（本机）", endpoint: "http://127.0.0.1:11434/v1/chat/completions", transport: .openAIChat, suggestedModel: ""),
        .init(id: "custom", name: "自定义 OpenAI 兼容服务", endpoint: "", transport: .openAIChat, suggestedModel: "")
    ]

    static func byID(_ id: String) -> Self? { all.first { $0.id == id } }

    static func endpoint(for profile: AIProviderProfile) -> String {
        guard profile.transport == .geminiGenerateContent,
              !profile.model.isEmpty else { return profile.endpoint }
        return profile.endpoint.replacingOccurrences(of: "/MODEL:generateContent",
                                                     with: "/\(profile.model):generateContent")
    }
}

enum AIProviderProfileStore {
    static let profilesKey = "semanticProvider.savedProfiles"
    static let activeIDKey = "semanticProvider.activeProfileID"
    static let maxProfiles = 30

    static func load(defaults: UserDefaults = .standard) -> [AIProviderProfile] {
        if let bytes = defaults.data(forKey: profilesKey),
           let profiles = try? JSONDecoder().decode([AIProviderProfile].self, from: bytes) {
            return Array(profiles.prefix(maxProfiles))
        }
        guard let legacy = SemanticProviderPreferences.configuration(defaults: defaults) else { return [] }
        return [.init(id: "legacy", name: UnbinL10n.t("Legacy Profile", "旧版服务"), presetID: "custom",
                      endpoint: legacy.endpoint.absoluteString, model: legacy.model,
                      credentialAccount: legacy.credentialAccount, transport: legacy.transport,
                      timeoutSeconds: legacy.timeoutSeconds)]
    }

    static func save(_ profiles: [AIProviderProfile], defaults: UserDefaults = .standard) throws {
        guard profiles.count <= maxProfiles,
              Set(profiles.map(\.id)).count == profiles.count else {
            throw SemanticAnalysisError.invalidConfiguration(UnbinL10n.t("Max 30 profiles allowed.", "最多可保存 30 个配置。"))
        }
        // Reject a reused Keychain account when the destination host changes. Even if the
        // user edits a profile manually, its secret must not silently become a cross-vendor key.
        let keyedProfiles = Dictionary(grouping: profiles, by: \.credentialAccount)
        for (account, items) in keyedProfiles where !account.isEmpty {
            let hosts = Set(items.compactMap { URL(string: $0.endpoint)?.host?.lowercased() })
            guard hosts.count <= 1 else {
                throw SemanticAnalysisError.invalidConfiguration(UnbinL10n.t("Keychain account cannot be shared across hosts.", "不同服务不能共用同一钥匙串账户。"))
            }
        }
        defaults.set(try JSONEncoder().encode(profiles), forKey: profilesKey)
    }

    static func activate(_ profile: AIProviderProfile, defaults: UserDefaults = .standard) {
        defaults.set(profile.id, forKey: activeIDKey)
        defaults.set(profile.endpoint, forKey: SemanticProviderPreferences.endpointKey)
        defaults.set(profile.model, forKey: SemanticProviderPreferences.modelKey)
        defaults.set(profile.credentialAccount, forKey: SemanticProviderPreferences.credentialAccountKey)
        defaults.set(profile.transport.rawValue, forKey: SemanticProviderPreferences.transportKey)
        defaults.set(profile.timeoutSeconds, forKey: SemanticProviderPreferences.timeoutKey)
        if let responseFormat = responseFormat(for: profile) {
            defaults.set(responseFormat.rawValue, forKey: SemanticProviderPreferences.responseFormatKey)
        } else {
            defaults.removeObject(forKey: SemanticProviderPreferences.responseFormatKey)
        }
    }

    /// Reads only saved profile data, avoiding the legacy fallback through provider preferences.
    /// This also upgrades an already-active LM Studio profile without requiring another click.
    static func activeResponseFormat(defaults: UserDefaults = .standard) -> SemanticResponseFormat? {
        guard let bytes = defaults.data(forKey: profilesKey),
              let profiles = try? JSONDecoder().decode([AIProviderProfile].self, from: bytes) else { return nil }
        let activeID = defaults.string(forKey: activeIDKey)
        guard let profile = profiles.first(where: { $0.id == activeID }) ?? profiles.first else { return nil }
        return responseFormat(for: profile)
    }

    private static func responseFormat(for profile: AIProviderProfile) -> SemanticResponseFormat? {
        guard profile.presetID == "lmstudio", profile.transport == .openAIChat else { return nil }
        return .lmStudioJSONSchema
    }

    static func requiresCredentialRotation(previous: AIProviderProfile?, endpoint: URL,
                                           currentAccount: String) -> Bool {
        guard let previous,
              previous.credentialAccount == currentAccount,
              let oldHost = URL(string: previous.endpoint)?.host?.lowercased(),
              let newHost = endpoint.host?.lowercased() else { return false }
        return oldHost != newHost
    }

    static func current(defaults: UserDefaults = .standard) -> AIProviderProfile? {
        let profiles = load(defaults: defaults)
        return profiles.first { $0.id == defaults.string(forKey: activeIDKey) } ?? profiles.first
    }
}
