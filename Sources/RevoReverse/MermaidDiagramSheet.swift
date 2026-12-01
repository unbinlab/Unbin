import AppKit
import SwiftUI

struct MermaidDiagramItem: Identifiable {
    let id = UUID()
    let title: String
    let content: String
}

struct MermaidDiagramSheet: View {
    let title: String
    let mermaidContent: String
    @Environment(\.dismiss) private var dismiss
    @State private var copied = false

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(title)
                    .font(RevoType.section(14))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                Spacer()
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(mermaidContent, forType: .string)
                    copied = true
                    Task {
                        try? await Task.sleep(nanoseconds: 1_500_000_000)
                        copied = false
                    }
                } label: {
                    Label(copied ? UnbinL10n.t("Copied", "已复制") : UnbinL10n.t("Copy Mermaid", "复制 Mermaid"), systemImage: copied ? "checkmark" : "doc.on.doc")
                        .font(RevoType.caption(11))
                }
                .buttonStyle(.plain)
                .padding(.horizontal, 10).padding(.vertical, 5)
                .background(copied ? Palette.success.opacity(0.15) : Palette.surface, in: RoundedRectangle(cornerRadius: 5))
                .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Palette.line, lineWidth: 1))
                .foregroundStyle(copied ? Palette.success : Palette.ink)

                Button { dismiss() } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 16))
                        .foregroundStyle(Palette.tertiary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(UnbinL10n.t("Close", "关闭"))
            }
            .padding(.horizontal, 16).frame(height: 48)
            .background(Palette.sidebar)
            .overlay(alignment: .bottom) { Rectangle().fill(Palette.line).frame(height: 1) }

            ScrollView {
                Text(mermaidContent)
                    .font(RevoType.mono(11))
                    .foregroundStyle(Palette.ink)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
            }
            .background(Palette.surface)
        }
        .frame(minWidth: 560, minHeight: 400)
    }
}
