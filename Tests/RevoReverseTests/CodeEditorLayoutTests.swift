import AppKit
import SwiftUI
import XCTest
@testable import RevoReverse

@MainActor
final class CodeEditorLayoutTests: XCTestCase {
    func testCodeEditorRulerNeverOverlapsFirstGlyphAt900x600And1280x800() {
        let samplePseudocode = """
        undefined8 entry(int param_1, long param_2)
        {
          int iVar1;
          int iVar2;
          uint uVar3;

          if (param_1 < 2) {
            uVar3 = 0x16;
            iVar1 = 5;
          } else {
            iVar1 = _atoi(*(char **)(param_2 + 8));
            uVar3 = (uint)(iVar1 * 0x11) ^ 0x16;
          }
          printf("item157=%d\\n", uVar3);
          return 0;
        }
        """

        let widths: [CGFloat] = [360, 460, 820]
        let appearances: [NSAppearance.Name] = [.aqua, .darkAqua]

        for appearanceName in appearances {
            for editorWidth in widths {
                let hosting = NSHostingView(
                    rootView: CodeEditorView(
                        documentID: "doc-\(appearanceName.rawValue)-\(Int(editorWidth))",
                        source: samplePseudocode,
                        language: "c",
                        searchTerm: "",
                        searchRequest: 0,
                        searchForward: true
                    )
                    .frame(width: editorWidth, height: 420)
                )
                hosting.appearance = NSAppearance(named: appearanceName)
                hosting.frame = NSRect(x: 0, y: 0, width: editorWidth, height: 420)
                hosting.layoutSubtreeIfNeeded()

                guard let scrollView = findFirst(NSScrollView.self, in: hosting),
                      let textView = scrollView.documentView as? NSTextView,
                      let ruler = scrollView.verticalRulerView,
                      let layoutManager = textView.layoutManager,
                      let textContainer = textView.textContainer else {
                    XCTFail("Expected NSScrollView, NSTextView, and LineNumberRulerView for width \(editorWidth)")
                    return
                }

                scrollView.tile()
                scrollView.layoutSubtreeIfNeeded()
                layoutManager.ensureLayout(for: textContainer)

                XCTAssertTrue(scrollView.hasVerticalRuler)
                XCTAssertTrue(scrollView.rulersVisible)
                XCTAssertGreaterThanOrEqual(
                    scrollView.contentView.frame.minX,
                    ruler.frame.maxX - 0.5,
                    "contentView must start at or after ruler.maxX (width=\(editorWidth), appearance=\(appearanceName.rawValue))"
                )

                let firstGlyphRect = layoutManager.boundingRect(
                    forGlyphRange: NSRange(location: 0, length: 1),
                    in: textContainer
                )
                let glyphInTextView = NSRect(
                    x: firstGlyphRect.origin.x + textView.textContainerOrigin.x,
                    y: firstGlyphRect.origin.y + textView.textContainerOrigin.y,
                    width: firstGlyphRect.width,
                    height: firstGlyphRect.height
                )
                let glyphInScrollView = scrollView.convert(glyphInTextView, from: textView)
                XCTAssertGreaterThanOrEqual(
                    glyphInScrollView.minX,
                    ruler.frame.maxX,
                    "First glyph of pseudocode must not be clipped behind the 46pt line-number ruler (width=\(editorWidth), appearance=\(appearanceName.rawValue))"
                )
            }
        }
    }

    private func findFirst<T: NSView>(_ type: T.Type, in view: NSView) -> T? {
        if let match = view as? T { return match }
        for subview in view.subviews {
            if let match = findFirst(type, in: subview) { return match }
        }
        return nil
    }
}
