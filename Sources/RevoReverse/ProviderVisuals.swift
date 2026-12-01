import SwiftUI

/// Unified, non-impersonating vector pictograms for model provider selection.
enum ProviderVisuals {
    static func symbol(for id: String) -> String {
        switch id {
        case "codex-cli", "openai-chat", "openai-responses": "circle.hexagongrid"
        case "gemini-cli", "gemini": "sparkles"
        case "antigravity-cli": "bolt.horizontal.circle"
        case "anthropic", "claude-plan-credits": "asterisk"
        case "lmstudio", "ollama": "desktopcomputer"
        case "openrouter": "arrow.triangle.branch"
        case "deepseek": "water.waves"
        case "bigmodel", "bigmodel-coding": "brain.head.profile"
        case "dashscope": "cloud"
        case "moonshot": "moon.stars"
        case "siliconflow": "cpu"
        default: "network"
        }
    }

    static func tint(for id: String) -> Color {
        switch id {
        case "codex-cli", "openai-chat", "openai-responses": .green
        case "gemini-cli", "gemini": .blue
        case "antigravity-cli": .mint
        case "anthropic", "claude-plan-credits": .orange
        case "lmstudio", "ollama": .gray
        case "deepseek": .cyan
        case "moonshot": .purple
        default: .indigo
        }
    }
}

struct ProviderIcon: View {
    let id: String
    var size: CGFloat = 31

    var body: some View {
        Image(systemName: ProviderVisuals.symbol(for: id))
            .font(.system(size: size * 0.49, weight: .medium))
            .foregroundStyle(ProviderVisuals.tint(for: id))
            .frame(width: size, height: size)
            .background(ProviderVisuals.tint(for: id).opacity(0.12),
                        in: RoundedRectangle(cornerRadius: size * 0.24))
            .accessibilityHidden(true)
    }
}
