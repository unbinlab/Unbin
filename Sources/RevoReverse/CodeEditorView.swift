import AppKit
import SwiftUI

struct CodeEditorView: NSViewRepresentable {
    let documentID: String
    let source: String
    let language: String
    let searchTerm: String
    let searchRequest: Int
    let searchForward: Bool
    var wrapLines: Bool = false

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSScrollView {
        let scrollView = CodeEditorScrollView()
        scrollView.hasVerticalScroller = true
        scrollView.hasHorizontalScroller = true
        scrollView.autohidesScrollers = true
        scrollView.borderType = .noBorder
        scrollView.automaticallyAdjustsContentInsets = false
        scrollView.contentInsets = NSEdgeInsetsZero
        scrollView.scrollerInsets = NSEdgeInsetsZero
        scrollView.clipsToBounds = true
        scrollView.wantsLayer = true
        scrollView.layer?.masksToBounds = true
        scrollView.drawsBackground = true
        scrollView.backgroundColor = Palette.adaptiveNSColor(light: 0xFFFFFF, dark: 0x191B1E)

        let textView = NSTextView()
        textView.isEditable = false
        textView.isSelectable = true
        textView.isRichText = true
        textView.allowsUndo = false
        textView.drawsBackground = true
        textView.backgroundColor = Palette.adaptiveNSColor(light: 0xFFFFFF, dark: 0x191B1E)
        textView.textColor = .textColor
        textView.insertionPointColor = .controlAccentColor
        textView.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        textView.textContainerInset = NSSize(width: 14, height: 10)
        textView.textContainer?.lineFragmentPadding = 6
        textView.minSize = .zero
        textView.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude,
            height: CGFloat.greatestFiniteMagnitude)
        textView.isHorizontallyResizable = true
        textView.isVerticallyResizable = true
        textView.autoresizingMask = [.width]
        textView.textContainer?.widthTracksTextView = false
        textView.textContainer?.containerSize = NSSize(width: CGFloat.greatestFiniteMagnitude,
            height: CGFloat.greatestFiniteMagnitude)
        textView.usesFindBar = true
        textView.isIncrementalSearchingEnabled = true
        textView.setAccessibilityLabel(UnbinL10n.t("Code viewer", "代码内容"))
        scrollView.documentView = textView

        let ruler = LineNumberRulerView(textView: textView, scrollView: scrollView)
        ruler.clientView = textView
        ruler.clipsToBounds = true
        ruler.wantsLayer = true
        ruler.layer?.masksToBounds = true
        scrollView.verticalRulerView = ruler
        scrollView.hasVerticalRuler = true
        scrollView.rulersVisible = language != "hex"
        applyAppearance(to: scrollView, colorScheme: context.environment.colorScheme)
        configureWrapping(for: textView, scrollView: scrollView, language: language, wrapLines: wrapLines)
        scrollView.tile()

        context.coordinator.scrollView = scrollView
        context.coordinator.textView = textView
        context.coordinator.apply(
            documentID: documentID,
            source: Self.normalizedDisplaySource(source, language: language),
            language: language,
            colorScheme: context.environment.colorScheme,
            searchTerm: searchTerm,
            searchRequest: searchRequest,
            searchForward: searchForward
        )
        return scrollView
    }

    func updateNSView(_ scrollView: NSScrollView, context: Context) {
        context.coordinator.scrollView = scrollView
        let textView = scrollView.documentView as? NSTextView
        context.coordinator.textView = textView
        applyAppearance(to: scrollView, colorScheme: context.environment.colorScheme)
        let shouldShowRuler = language != "hex"
        if scrollView.rulersVisible != shouldShowRuler {
            scrollView.rulersVisible = shouldShowRuler
            scrollView.tile()
        }
        if let textView {
            configureWrapping(for: textView, scrollView: scrollView, language: language, wrapLines: wrapLines)
        }
        context.coordinator.apply(
            documentID: documentID,
            source: Self.normalizedDisplaySource(source, language: language),
            language: language,
            colorScheme: context.environment.colorScheme,
            searchTerm: searchTerm,
            searchRequest: searchRequest,
            searchForward: searchForward
        )
    }

    private func applyAppearance(to scrollView: NSScrollView, colorScheme: ColorScheme) {
        let targetName: NSAppearance.Name = (colorScheme == .light) ? .aqua : .darkAqua
        if scrollView.appearance?.name != targetName {
            let nsAppearance = NSAppearance(named: targetName)
            scrollView.appearance = nsAppearance
            scrollView.documentView?.appearance = nsAppearance
            scrollView.verticalRulerView?.appearance = nsAppearance
            scrollView.verticalRulerView?.needsDisplay = true
        }
    }

    private func configureWrapping(for textView: NSTextView, scrollView: NSScrollView, language: String, wrapLines: Bool) {
        let wrapProse = (language == "text") || (wrapLines && language != "hex")
        if textView.textContainer?.widthTracksTextView != wrapProse {
            textView.textContainer?.widthTracksTextView = wrapProse
            textView.isHorizontallyResizable = !wrapProse
            scrollView.hasHorizontalScroller = !wrapProse
            if wrapProse {
                let targetWidth = max(120, scrollView.contentView.bounds.width)
                textView.frame.size.width = targetWidth
                textView.textContainer?.containerSize = NSSize(width: targetWidth, height: CGFloat.greatestFiniteMagnitude)
            } else {
                textView.textContainer?.containerSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
            }
        }
    }

    /// Strips leading empty blank lines from Ghidra decompiler exports so line 1 starts on
    /// the function signature rather than a blank line, preserving internal line structure.
    static func normalizedDisplaySource(_ raw: String, language: String) -> String {
        guard language != "hex", !raw.isEmpty else { return raw }
        var idx = raw.startIndex
        while idx < raw.endIndex, raw[idx] == "\n" || raw[idx] == "\r" {
            idx = raw.index(after: idx)
        }
        return idx == raw.startIndex ? raw : String(raw[idx...])
    }

    static func dismantleNSView(_ scrollView: NSScrollView, coordinator: Coordinator) {
        if let ruler = scrollView.verticalRulerView {
            NotificationCenter.default.removeObserver(ruler)
            ruler.clientView = nil
        }
        if let textView = scrollView.documentView as? NSTextView {
            textView.setSelectedRange(NSRange(location: 0, length: 0))
            textView.usesFindBar = false
            textView.textStorage?.setAttributedString(NSAttributedString())
            textView.removeFromSuperview()
        }
        scrollView.verticalRulerView = nil
        scrollView.hasVerticalRuler = false
        scrollView.documentView = nil
        coordinator.reset()
    }

    @MainActor final class Coordinator {
        private static let maxCachedScrollPositions = 128
        weak var scrollView: NSScrollView?
        weak var textView: NSTextView?
        private var lastSource: String?
        private var lastDocumentID: String?
        private var scrollPositions: [String: NSPoint] = [:]
        private var scrollPositionOrder: [String] = []
        private var lastLanguage: String?
        private var lastColorScheme: ColorScheme?
        private var lastSearchTerm: String?
        private var lastSearchRequest = 0

        func reset() {
            scrollView = nil
            textView = nil
            lastSource = nil
            lastDocumentID = nil
            scrollPositions.removeAll(keepingCapacity: false)
            scrollPositionOrder.removeAll(keepingCapacity: false)
            lastLanguage = nil
            lastColorScheme = nil
            lastSearchTerm = nil
            lastSearchRequest = 0
        }

        private func recordScrollPosition(_ point: NSPoint, for id: String) {
            scrollPositions[id] = point
            if let existing = scrollPositionOrder.firstIndex(of: id) {
                scrollPositionOrder.remove(at: existing)
            }
            scrollPositionOrder.append(id)
            while scrollPositionOrder.count > Self.maxCachedScrollPositions {
                let evicted = scrollPositionOrder.removeFirst()
                scrollPositions.removeValue(forKey: evicted)
            }
        }

        func apply(documentID: String, source: String, language: String, colorScheme: ColorScheme,
                   searchTerm: String, searchRequest: Int, searchForward: Bool) {
            guard let textView else { return }
            let documentChanged = lastSource != source || lastLanguage != language || lastDocumentID != documentID
            let themeChanged = lastColorScheme != colorScheme
            if documentChanged || themeChanged {
                if documentChanged, let lastDocumentID, let scrollView {
                    recordScrollPosition(scrollView.contentView.bounds.origin, for: lastDocumentID)
                }
                let currentScroll = scrollView?.contentView.bounds.origin
                textView.textStorage?.setAttributedString(
                    Self.highlighted(source, language: language, isDark: colorScheme == .dark)
                )
                textView.setSelectedRange(NSRange(location: 0, length: 0))
                if let container = textView.textContainer {
                    textView.layoutManager?.ensureLayout(for: container)
                }
                if !documentChanged, let currentScroll, let scrollView {
                    scrollView.contentView.scroll(to: currentScroll)
                    scrollView.reflectScrolledClipView(scrollView.contentView)
                } else if let position = scrollPositions[documentID], let scrollView {
                    scrollView.contentView.scroll(to: position)
                    scrollView.reflectScrolledClipView(scrollView.contentView)
                } else {
                    textView.scrollToBeginningOfDocument(nil)
                }
                lastSource = source
                lastLanguage = language
                lastDocumentID = documentID
                lastColorScheme = colorScheme
                lastSearchTerm = nil
            }
            if lastSearchTerm != searchTerm {
                applySearchHighlights(searchTerm)
                lastSearchTerm = searchTerm
            }
            if lastSearchRequest != searchRequest {
                moveToSearchResult(searchTerm, forward: searchForward)
                lastSearchRequest = searchRequest
            }
            scrollView?.tile()
            scrollView?.verticalRulerView?.needsDisplay = true
        }

        private func applySearchHighlights(_ searchTerm: String) {
            guard let textView, let storage = textView.textStorage else { return }
            storage.beginEditing()
            defer { storage.endEditing() }
            let fullRange = NSRange(location: 0, length: storage.length)
            storage.removeAttribute(.backgroundColor, range: fullRange)
            guard !searchTerm.isEmpty else { return }
            let source = textView.string as NSString
            var location = 0
            while location < source.length {
                let range = source.range(of: searchTerm, options: [.caseInsensitive],
                    range: NSRange(location: location, length: source.length - location))
                guard range.location != NSNotFound, range.length > 0 else { break }
                storage.addAttribute(.backgroundColor, value: NSColor.systemYellow.withAlphaComponent(0.35), range: range)
                location = NSMaxRange(range)
            }
        }

        private func moveToSearchResult(_ term: String, forward: Bool) {
            guard let textView, !term.isEmpty else { return }
            let source = textView.string as NSString
            guard source.length > 0 else { return }
            let selection = textView.selectedRange()
            let found: NSRange
            if forward {
                let start = min(source.length, max(selection.location + selection.length, 0))
                let after = source.range(of: term, options: [.caseInsensitive],
                    range: NSRange(location: start, length: source.length - start))
                found = after.location == NSNotFound
                    ? source.range(of: term, options: [.caseInsensitive]) : after
            } else {
                let start = max(0, selection.location - 1)
                let before = source.range(of: term, options: [.caseInsensitive, .backwards],
                    range: NSRange(location: 0, length: start))
                found = before.location == NSNotFound
                    ? source.range(of: term, options: [.caseInsensitive, .backwards]) : before
            }
            guard found.location != NSNotFound else { return }
            textView.setSelectedRange(found)
            textView.scrollRangeToVisible(found)
        }

        private static let numberRegex = try? NSRegularExpression(pattern: "\\b(?:0[xX][0-9A-Fa-f]+|[0-9]+(?:\\.[0-9]+)?)\\b")
        private static let stringRegex = try? NSRegularExpression(pattern: "\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*'")
        private static let typeRegex = try? NSRegularExpression(
            pattern: "\\b(?:int8_t|uint8_t|int16_t|uint16_t|int32_t|uint32_t|int64_t|uint64_t|size_t|ssize_t|uintptr_t|undefined[1248]?|ulong|ushort|uchar|byte|dword|qword|BOOL|id|SEL|Class|CFStringRef|NSString)\\b"
        )
        private static let keywordRegex = try? NSRegularExpression(
            pattern: "\\b(?:auto|bool|break|case|catch|char|class|const|continue|default|do|double|else|enum|extern|false|float|for|func|goto|if|import|in|init|inline|int|let|long|namespace|new|nil|noexcept|nullptr|private|public|return|self|short|signed|sizeof|static|struct|super|switch|this|throw|true|try|typedef|uint|union|unsigned|using|var|void|volatile|while|xor|__block|__kindof)\\b"
        )
        private static let commentRegex = try? NSRegularExpression(pattern: "//[^\\n]*|/\\*[\\s\\S]*?\\*/")

        private static func highlighted(_ source: String, language: String, isDark: Bool) -> NSAttributedString {
            let font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
            let paragraph = NSMutableParagraphStyle()
            paragraph.lineSpacing = 2.0
            let baseText = isDark
                ? NSColor(srgbRed: 0.91, green: 0.92, blue: 0.94, alpha: 1)
                : NSColor(srgbRed: 0.10, green: 0.11, blue: 0.13, alpha: 1)
            let result = NSMutableAttributedString(string: source, attributes: [
                .font: font,
                .foregroundColor: baseText,
                .paragraphStyle: paragraph
            ])
            guard !source.isEmpty else { return result }
            guard language != "hex" && language != "text" else { return result }
            let nsSource = source as NSString
            let fullRange = NSRange(location: 0, length: nsSource.length)

            let numberColor = isDark
                ? NSColor(srgbRed: 0.88, green: 0.65, blue: 0.36, alpha: 1)
                : NSColor(srgbRed: 0.68, green: 0.38, blue: 0.05, alpha: 1)
            let stringColor = isDark
                ? NSColor(srgbRed: 0.86, green: 0.48, blue: 0.45, alpha: 1)
                : NSColor(srgbRed: 0.69, green: 0.18, blue: 0.16, alpha: 1)
            let typeColor = isDark
                ? NSColor(srgbRed: 0.44, green: 0.75, blue: 0.78, alpha: 1)
                : NSColor(srgbRed: 0.11, green: 0.46, blue: 0.52, alpha: 1)
            let keywordColor = isDark
                ? NSColor(srgbRed: 0.52, green: 0.70, blue: 0.92, alpha: 1)
                : NSColor(srgbRed: 0.16, green: 0.36, blue: 0.66, alpha: 1)
            let commentColor = isDark
                ? NSColor(srgbRed: 0.53, green: 0.57, blue: 0.62, alpha: 1)
                : NSColor(srgbRed: 0.42, green: 0.46, blue: 0.50, alpha: 1)

            func color(_ regex: NSRegularExpression?, _ color: NSColor) {
                guard let regex else { return }
                for match in regex.matches(in: source, range: fullRange) {
                    result.addAttribute(.foregroundColor, value: color, range: match.range)
                }
            }

            color(numberRegex, numberColor)
            color(typeRegex, typeColor)
            color(keywordRegex, keywordColor)
            color(stringRegex, stringColor)
            if language != "plist" && language != "json" {
                color(commentRegex, commentColor)
            }
            return result
        }
    }
}

@MainActor private final class CodeEditorScrollView: NSScrollView {
    override func tile() {
        super.tile()
        enforceRulerNonOverlap()
    }

    override func layout() {
        super.layout()
        enforceRulerNonOverlap()
    }

    private func enforceRulerNonOverlap() {
        guard hasVerticalRuler, rulersVisible, let ruler = verticalRulerView else { return }
        let thickness = max(ruler.ruleThickness, 46)
        let totalWidth = bounds.width
        let totalHeight = bounds.height
        guard totalWidth > thickness + 16, totalHeight > 0 else { return }

        let targetRulerFrame = NSRect(x: 0, y: 0, width: thickness, height: totalHeight)
        if ruler.frame != targetRulerFrame {
            ruler.frame = targetRulerFrame
        }
        if contentView.frame.minX < thickness {
            var clipFrame = contentView.frame
            let delta = thickness - clipFrame.minX
            clipFrame.origin.x = thickness
            clipFrame.size.width = max(0, clipFrame.size.width - delta)
            contentView.frame = clipFrame
        }
        if let textView = documentView as? NSTextView {
            let minDocWidth = contentView.bounds.width
            if textView.textContainer?.widthTracksTextView == true {
                if abs(textView.frame.width - minDocWidth) > 0.5 {
                    textView.frame.size.width = minDocWidth
                    textView.textContainer?.containerSize = NSSize(width: minDocWidth, height: CGFloat.greatestFiniteMagnitude)
                }
            } else if textView.frame.width < minDocWidth {
                textView.frame.size.width = minDocWidth
            }
        }
    }
}

@MainActor private final class LineNumberRulerView: NSRulerView {
    private weak var textView: NSTextView?

    init(textView: NSTextView, scrollView: NSScrollView) {
        self.textView = textView
        super.init(scrollView: scrollView, orientation: .verticalRuler)
        ruleThickness = 46
        scrollView.contentView.postsBoundsChangedNotifications = true
        NotificationCenter.default.addObserver(self, selector: #selector(clipViewDidScroll),
            name: NSView.boundsDidChangeNotification, object: scrollView.contentView)
    }

    required init(coder: NSCoder) {
        super.init(coder: coder)
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
    }

    override var isFlipped: Bool { textView?.isFlipped ?? false }

    @objc private func clipViewDidScroll() { needsDisplay = true }

    override func drawHashMarksAndLabels(in rect: NSRect) {
        guard let textView,
              let layoutManager = textView.layoutManager,
              let textContainer = textView.textContainer,
              let storage = textView.textStorage else { return }

        let drawRect = bounds.intersection(rect)
        guard !drawRect.isEmpty else { return }

        NSGraphicsContext.saveGraphicsState()
        defer { NSGraphicsContext.restoreGraphicsState() }
        NSBezierPath(rect: drawRect).addClip()

        let isDark = effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
        let bg = isDark
            ? NSColor(srgbRed: 0.09, green: 0.10, blue: 0.11, alpha: 1)
            : NSColor(srgbRed: 0.96, green: 0.965, blue: 0.975, alpha: 1)
        bg.setFill()
        drawRect.fill()

        let sep = isDark
            ? NSColor(srgbRed: 0.19, green: 0.21, blue: 0.23, alpha: 1)
            : NSColor(srgbRed: 0.87, green: 0.88, blue: 0.90, alpha: 1)
        sep.setFill()
        NSRect(x: bounds.maxX - 1, y: drawRect.minY, width: 1, height: drawRect.height).fill()

        guard storage.length > 0 else { return }
        let visibleRect = textView.visibleRect
        let visibleGlyphs = layoutManager.glyphRange(forBoundingRect: visibleRect, in: textContainer)
        let visibleCharacters = layoutManager.characterRange(forGlyphRange: visibleGlyphs, actualGlyphRange: nil)
        let nsString = storage.string as NSString
        let precedingText = nsString.substring(to: min(visibleCharacters.location, storage.length))
        var lineNumber = precedingText.reduce(into: 1) { count, character in
            if character == "\n" { count += 1 }
        }

        let attributes: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedDigitSystemFont(ofSize: 10.5, weight: .regular),
            .foregroundColor: isDark
                ? NSColor(srgbRed: 0.46, green: 0.50, blue: 0.55, alpha: 1)
                : NSColor(srgbRed: 0.52, green: 0.55, blue: 0.60, alpha: 1)
        ]
        let containerOrigin = textView.textContainerOrigin
        let relativeOrigin = convert(containerOrigin, from: textView)
        var lastCharacterIndex = visibleCharacters.location

        layoutManager.enumerateLineFragments(forGlyphRange: visibleGlyphs) { _, usedRect, _, glyphRange, _ in
            let charRange = layoutManager.characterRange(forGlyphRange: glyphRange, actualGlyphRange: nil)
            // Only draw line number on the first wrapped fragment of each logical line
            let isContinuation = charRange.location > lastCharacterIndex
                && charRange.location > 0
                && nsString.character(at: charRange.location - 1) != 10
            if charRange.location > lastCharacterIndex {
                let deltaSlice = nsString.substring(with: NSRange(
                    location: lastCharacterIndex,
                    length: charRange.location - lastCharacterIndex
                ))
                for scalar in deltaSlice.unicodeScalars where scalar == "\n" {
                    lineNumber += 1
                }
                lastCharacterIndex = charRange.location
            }
            if !isContinuation {
                let label = "\(lineNumber)" as NSString
                let size = label.size(withAttributes: attributes)
                let y = usedRect.minY + relativeOrigin.y + max(0, (usedRect.height - size.height) * 0.5 - 1)
                label.draw(at: NSPoint(x: self.ruleThickness - size.width - 9, y: y), withAttributes: attributes)
            }
        }
    }
}
