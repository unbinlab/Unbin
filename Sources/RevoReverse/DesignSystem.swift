import SwiftUI
import AppKit

enum Palette {
    static let canvas = adaptive(light: 0xF6F7F8, dark: 0x16181A)
    static let sidebar = adaptive(light: 0xEFEFF1, dark: 0x1C1E21)
    static let surface = adaptive(light: 0xFFFFFF, dark: 0x212428)
    static let raisedSurface = adaptive(light: 0xF9F9FB, dark: 0x282C31)
    static let codeBackground = adaptive(light: 0xFFFFFF, dark: 0x191B1E)
    static let rulerBackground = adaptive(light: 0xF5F6F8, dark: 0x16181B)
    static let consoleBackground = adaptive(light: 0xF3F4F6, dark: 0x141619)
    static let line = adaptive(light: 0xDFDFE3, dark: 0x30343A)
    static let subtleLine = adaptive(light: 0xEAEAEF, dark: 0x262A2F)
    static let ink = adaptive(light: 0x16181A, dark: 0xEFF1F3)
    static let secondaryText = adaptive(light: 0x55595E, dark: 0xB3B8BE)
    static let muted = adaptive(light: 0x6E737A, dark: 0x8F969E)
    static let tertiary = adaptive(light: 0x8C9198, dark: 0x6E757D)
    static let dropSurface = adaptive(light: 0xECEEF1, dark: 0x1E2125)
    static let buttonText = adaptive(light: 0xFFFFFF, dark: 0x151719)
    static let accent = adaptive(light: 0x2F5F90, dark: 0x5B93C9)
    static let accentSubtle = adaptive(light: 0xE6EEF7, dark: 0x233242)
    static let selectionFill = adaptive(light: 0xDCE8F5, dark: 0x293B4E)
    static let success = adaptive(light: 0x25795B, dark: 0x46A884)
    static let warning = adaptive(light: 0xA66920, dark: 0xD49444)
    static let error = adaptive(light: 0xB4443E, dark: 0xDB6B64)

    static func adaptive(light: UInt32, dark: UInt32) -> Color {
        Color(nsColor: adaptiveNSColor(light: light, dark: dark))
    }

    static func adaptiveNSColor(light: UInt32, dark: UInt32) -> NSColor {
        NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            let value = isDark ? dark : light
            return NSColor(
                srgbRed: CGFloat((value >> 16) & 0xff) / 255,
                green: CGFloat((value >> 8) & 0xff) / 255,
                blue: CGFloat(value & 0xff) / 255,
                alpha: 1
            )
        }
    }
}

/// Epistemic classification helper so every screen clearly separates observed/derived
/// program facts from model inferences and unresolved questions — never by color alone.
enum EvidenceKindUI {
    enum EpistemicGroup {
        case fact
        case inference

        var title: String {
            switch self {
            case .fact: UnbinL10n.t("Observed & Derived", "观察与推导")
            case .inference: UnbinL10n.t("Inferred & Open", "推断与待核实")
            }
        }
    }

    static func group(_ kind: EvidenceKind) -> EpistemicGroup {
        switch kind {
        case .observed, .derived, .verified: .fact
        case .inferred, .unresolved: .inference
        }
    }

    static func label(_ kind: EvidenceKind) -> String {
        switch kind {
        case .observed: UnbinL10n.t("Observed", "实测观察")
        case .derived: UnbinL10n.t("Derived", "静态推导")
        case .verified: UnbinL10n.t("Verified", "有界验证")
        case .inferred: UnbinL10n.t("Inferred", "模型推断")
        case .unresolved: UnbinL10n.t("Unresolved", "待核实")
        }
    }

    static func shortLabel(_ kind: EvidenceKind) -> String {
        switch kind {
        case .observed: UnbinL10n.t("Observed", "观察")
        case .derived: UnbinL10n.t("Derived", "推导")
        case .verified: UnbinL10n.t("Verified", "已验证")
        case .inferred: UnbinL10n.t("Inferred", "推断")
        case .unresolved: UnbinL10n.t("Unresolved", "待解")
        }
    }

    static func symbol(_ kind: EvidenceKind) -> String {
        switch kind {
        case .observed: "eye"
        case .derived: "cpu"
        case .verified: "checkmark.seal.fill"
        case .inferred: "sparkles"
        case .unresolved: "questionmark.diamond"
        }
    }

    static func color(_ kind: EvidenceKind) -> Color {
        switch kind {
        case .observed: Palette.secondaryText
        case .derived: Palette.accent
        case .verified: Palette.success
        case .inferred: Palette.warning
        case .unresolved: Palette.error
        }
    }
}

/// Single source of truth for how a task state is written, coloured and symbolised,
/// so the home surface, the project list and the analysis workspace agree.
enum TaskStateUI {
    static func label(_ state: TaskState) -> String {
        switch state {
        case .queued: UnbinL10n.t("Queued", "排队")
        case .running: UnbinL10n.t("Running", "运行中")
        case .paused: UnbinL10n.t("Paused", "已暂停")
        case .completed: UnbinL10n.t("Done", "完成")
        case .failed: UnbinL10n.t("Failed", "失败")
        case .cancelled: UnbinL10n.t("Cancelled", "已取消")
        }
    }

    static func color(_ state: TaskState) -> Color {
        switch state {
        case .queued, .cancelled: Palette.muted
        case .running: Palette.accent
        case .paused: Palette.warning
        case .completed: Palette.secondaryText
        case .failed: Palette.error
        }
    }

    static func symbol(_ state: TaskState) -> String {
        switch state {
        case .queued: "clock"
        case .running: "arrow.triangle.2.circlepath"
        case .paused: "pause.circle"
        case .completed: "checkmark.circle"
        case .failed: "xmark.circle.fill"
        case .cancelled: "minus.circle"
        }
    }
}

/// Hairline shared by every panel edge so dividers never disagree with layout bounds.
struct Hairline: View {
    var axis: Axis = .horizontal

    var body: some View {
        if axis == .horizontal {
            Rectangle().fill(Palette.line).frame(height: 1)
        } else {
            Rectangle().fill(Palette.line).frame(width: 1)
        }
    }
}

enum RevoSpacing {
    static let xSmall: CGFloat = 4
    static let small: CGFloat = 8
    static let regular: CGFloat = 12
    static let medium: CGFloat = 16
    static let large: CGFloat = 24
    static let xLarge: CGFloat = 32
    static let xxLarge: CGFloat = 48
}

enum RevoType {
    static func display(_ size: CGFloat = 24) -> Font { .system(size: size, weight: .semibold) }
    static func pageTitle(_ size: CGFloat = 18) -> Font { .system(size: size, weight: .semibold) }
    static func section(_ size: CGFloat = 13) -> Font { .system(size: size, weight: .semibold) }
    static func body(_ size: CGFloat = 12.5) -> Font { .system(size: size, weight: .regular) }
    static func caption(_ size: CGFloat = 11) -> Font { .system(size: size, weight: .regular) }
    static func mono(_ size: CGFloat = 11) -> Font { .system(size: size, weight: .regular, design: .monospaced) }
}

// MARK: - Liquid Glass Surface Primitives (macOS 26+ native glassEffect with macOS 14–15 material fallback)

extension View {
    @ViewBuilder
    func liquidGlassCapsule(interactive: Bool = false) -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            if interactive {
                self.glassEffect(.regular.interactive(), in: .capsule)
            } else {
                self.glassEffect(.regular, in: .capsule)
            }
        } else {
            self.liquidGlassFallback(Capsule(style: .continuous))
        }
        #else
        self.liquidGlassFallback(Capsule(style: .continuous))
        #endif
    }

    @ViewBuilder
    func liquidGlassRect(cornerRadius: CGFloat = 10, interactive: Bool = false) -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            if interactive {
                self.glassEffect(.regular.interactive(), in: .rect(cornerRadius: cornerRadius))
            } else {
                self.glassEffect(.regular, in: .rect(cornerRadius: cornerRadius))
            }
        } else {
            self.liquidGlassFallback(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
        }
        #else
        self.liquidGlassFallback(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
        #endif
    }

    private func liquidGlassFallback<S: InsettableShape>(_ shape: S) -> some View {
        self
            .background(.ultraThinMaterial, in: shape)
            .overlay(
                shape.strokeBorder(
                    LinearGradient(
                        colors: [Color.white.opacity(0.24), Color.white.opacity(0.06)],
                        startPoint: .top,
                        endPoint: .bottom
                    ),
                    lineWidth: 0.75
                )
            )
            .shadow(color: Color.black.opacity(0.14), radius: 8, x: 0, y: 3)
    }
}

// MARK: - Custom Unbin Controls (Replacing Stock SwiftUI .bordered / .borderedProminent / Pickers)

struct UnbinPillButtonStyle: ButtonStyle {
    enum Tone {
        case primary
        case secondary
        case destructive
    }

    let tone: Tone
    var compact: Bool = false

    init(_ tone: Tone, compact: Bool = false) {
        self.tone = tone
        self.compact = compact
    }

    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        UnbinPillButtonBody(
            configuration: configuration,
            tone: tone,
            compact: compact,
            isEnabled: isEnabled
        )
    }
}

private struct UnbinPillButtonBody: View {
    let configuration: ButtonStyle.Configuration
    let tone: UnbinPillButtonStyle.Tone
    let compact: Bool
    let isEnabled: Bool

    @State private var isHovered = false

    private var foreground: Color {
        switch tone {
        case .primary: Color.white
        case .secondary: Palette.ink
        case .destructive: Palette.error
        }
    }

    private var fill: Color {
        switch tone {
        case .primary:
            let base = Color(red: 0.14, green: 0.47, blue: 0.96)
            return configuration.isPressed ? base.opacity(0.82) : (isHovered ? base.opacity(0.92) : base)
        case .secondary:
            return configuration.isPressed ? Palette.line.opacity(0.7) : (isHovered ? Palette.raisedSurface : Palette.surface)
        case .destructive:
            return configuration.isPressed ? Palette.error.opacity(0.22) : (isHovered ? Palette.error.opacity(0.16) : Palette.error.opacity(0.10))
        }
    }

    private var border: Color {
        switch tone {
        case .primary: Color.white.opacity(0.16)
        case .secondary: isHovered ? Palette.line : Palette.subtleLine
        case .destructive: Palette.error.opacity(0.32)
        }
    }

    var body: some View {
        configuration.label
            .font(RevoType.caption(compact ? 11 : 12).weight(.medium))
            .foregroundStyle(foreground)
            .padding(.horizontal, compact ? 10 : 13)
            .frame(height: compact ? 26 : 30)
            .background(fill, in: Capsule(style: .continuous))
            .overlay(Capsule(style: .continuous).strokeBorder(border, lineWidth: 1))
            .scaleEffect(configuration.isPressed ? 0.97 : 1.0)
            .opacity(isEnabled ? 1.0 : 0.45)
            .contentShape(Capsule(style: .continuous))
            .onHover { isHovered = $0 }
    }
}

/// Custom Liquid Glass segmented pill selector replacing stock `.pickerStyle(.segmented)`.
struct UnbinSegmentedPill<Item: Hashable & Identifiable>: View {
    let items: [Item]
    @Binding var selection: Item
    let title: (Item) -> String

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Namespace private var pillNamespace

    var body: some View {
        HStack(spacing: 2) {
            ForEach(items) { item in
                let active = selection == item
                Button {
                    withAnimation(reduceMotion ? nil : .spring(response: 0.14, dampingFraction: 0.86)) {
                        selection = item
                    }
                } label: {
                    Text(title(item))
                        .font(RevoType.caption(11).weight(active ? .semibold : .regular))
                        .foregroundStyle(active ? Palette.ink : Palette.secondaryText)
                        .padding(.horizontal, 10)
                        .frame(height: 24)
                        .background {
                            if active {
                                Capsule(style: .continuous)
                                    .fill(Palette.surface)
                                    .overlay(
                                        Capsule(style: .continuous)
                                            .strokeBorder(Palette.line.opacity(0.85), lineWidth: 0.75)
                                    )
                                    .matchedGeometryEffect(id: "segmented-active", in: pillNamespace)
                            }
                        }
                        .contentShape(Capsule(style: .continuous))
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(active ? .isSelected : [])
            }
        }
        .padding(3)
        .liquidGlassCapsule()
    }
}

/// Xcode-style circular progress ring for toolbar and active task rows.
struct UnbinCircularProgressRing: View {
    let progress: Double
    let isRunning: Bool
    let tint: Color
    var size: CGFloat = 18
    var lineWidth: CGFloat = 2.4

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var clamped: Double { min(max(progress, 0), 1) }
    private var isIndeterminate: Bool { isRunning && clamped < 0.05 }

    var body: some View {
        ZStack {
            Circle()
                .stroke(Palette.line.opacity(0.65), lineWidth: lineWidth)

            if isIndeterminate {
                TimelineView(.animation(paused: reduceMotion)) { context in
                    let angle = reduceMotion
                        ? 0.0
                        : (context.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 1.05) / 1.05) * 360.0
                    Circle()
                        .trim(from: 0, to: 0.34)
                        .stroke(tint, style: StrokeStyle(lineWidth: lineWidth, lineCap: .round))
                        .rotationEffect(.degrees(angle))
                }
            } else {
                Circle()
                    .trim(from: 0, to: max(clamped, 0.04))
                    .stroke(tint, style: StrokeStyle(lineWidth: lineWidth, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                    .animation(reduceMotion ? nil : .spring(response: 0.28, dampingFraction: 0.88), value: clamped)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// Custom pill dropdown replacing stock `.pickerStyle(.menu)` with clean capsule chrome.
struct UnbinDropdownPill<Item: Hashable & Identifiable>: View {
    let items: [Item]
    @Binding var selection: Item
    let title: (Item) -> String

    @State private var isHovered = false

    var body: some View {
        Menu {
            ForEach(items) { item in
                Button {
                    selection = item
                } label: {
                    HStack {
                        Text(title(item))
                        if selection == item {
                            Image(systemName: "checkmark")
                        }
                    }
                }
            }
        } label: {
            Text(title(selection))
                .font(RevoType.caption(11.5).weight(.medium))
                .foregroundStyle(Palette.ink)
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
        .padding(.horizontal, 11)
        .frame(height: 28)
        .background(isHovered ? Palette.raisedSurface : Palette.surface, in: Capsule(style: .continuous))
        .overlay(Capsule(style: .continuous).strokeBorder(isHovered ? Palette.line : Palette.subtleLine, lineWidth: 1))
        .onHover { isHovered = $0 }
    }
}

// MARK: - Xcode-Style Translucent Status HUD Bezel

struct XcodeStatusHUDItem: Equatable, Identifiable {
    let id = UUID()
    let symbol: String
    let title: String
    let tint: Color

    static func == (lhs: XcodeStatusHUDItem, rhs: XcodeStatusHUDItem) -> Bool {
        lhs.id == rhs.id
    }
}

struct XcodeStatusHUDOverlay: View {
    let item: XcodeStatusHUDItem

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: item.symbol)
                .font(.system(size: 50, weight: .regular))
                .foregroundStyle(item.tint)
            Text(item.title)
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(Palette.ink)
                .lineLimit(1)
        }
        .frame(width: 168, height: 168)
        .liquidGlassRect(cornerRadius: 24)
        .shadow(color: Color.black.opacity(0.24), radius: 24, x: 0, y: 10)
        .allowsHitTesting(false)
    }
}

// MARK: - Hover Diagnostic Info Badge (Tiny ⓘ with Instant Hover Card)

struct EngineIssueHoverInfoBadge: View {
    let detail: String
    var tint: Color = Palette.warning
    var edge: Edge = .top

    @State private var isPresented = false
    @State private var dismissTask: Task<Void, Never>?

    var body: some View {
        Image(systemName: "info.circle")
            .font(.system(size: 10, weight: .medium))
            .foregroundStyle(isPresented ? tint : tint.opacity(0.85))
            .frame(width: 14, height: 14)
            .contentShape(Rectangle())
            .onHover { hovering in
                dismissTask?.cancel()
                if hovering {
                    isPresented = true
                } else {
                    dismissTask = Task { @MainActor in
                        try? await Task.sleep(for: .milliseconds(90))
                        guard !Task.isCancelled else { return }
                        isPresented = false
                    }
                }
            }
            .popover(isPresented: $isPresented, arrowEdge: edge) {
                Text(detail)
                    .font(RevoType.body(12))
                    .foregroundStyle(Palette.ink)
                    .lineSpacing(3)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(minWidth: 190, maxWidth: 270, alignment: .leading)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .onHover { hovering in
                        dismissTask?.cancel()
                        if !hovering {
                            dismissTask = Task { @MainActor in
                                try? await Task.sleep(for: .milliseconds(90))
                                guard !Task.isCancelled else { return }
                                isPresented = false
                            }
                        }
                    }
            }
            .accessibilityLabel(UnbinL10n.t("Issue Details", "查看详情"))
    }
}
