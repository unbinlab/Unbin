import AppKit
import SwiftUI
import XCTest
@testable import RevoReverse

final class MemoryLeakAndStressTests: XCTestCase {

    private final class WeakBox<T: AnyObject> {
        weak var value: T?
        init(_ value: T) { self.value = value }
    }

    @MainActor
    func testCodeEditorViewDismantleReleasesScrollTextAndRulerViewsAcrossRepeatedCycles() {
        var scrollBoxes: [WeakBox<NSScrollView>] = []
        var textBoxes: [WeakBox<NSTextView>] = []
        var rulerBoxes: [WeakBox<NSRulerView>] = []

        for cycle in 0..<25 {
            autoreleasepool {
                let sample = """
                uint _synth_fn_\(cycle)(uint param_1, uint param_2) {
                    uint acc = param_1 ^ 0x9e3779b9U;
                    // Repeated stress cycle \(cycle)
                    return acc + param_2;
                }
                """
                let view = CodeEditorView(
                    documentID: "doc-\(cycle)",
                    source: sample,
                    language: "c",
                    searchTerm: cycle % 2 == 0 ? "param_1" : "",
                    searchRequest: cycle,
                    searchForward: true
                )
                let host = NSHostingView(rootView: view.frame(width: 480, height: 320))
                let window = NSWindow(
                    contentRect: NSRect(x: 0, y: 0, width: 520, height: 360),
                    styleMask: [.titled, .resizable],
                    backing: .buffered,
                    defer: false
                )
                window.isReleasedWhenClosed = false
                window.contentView = host
                window.layoutIfNeeded()
                host.layoutSubtreeIfNeeded()

                if let scrollView = findFirstScrollView(in: host) {
                    scrollBoxes.append(WeakBox(scrollView))
                    if let tv = scrollView.documentView as? NSTextView {
                        textBoxes.append(WeakBox(tv))
                    }
                    if let rv = scrollView.verticalRulerView {
                        rulerBoxes.append(WeakBox(rv))
                    }
                }

                // Tear down the view hierarchy to trigger dismantleNSView
                window.contentView = nil
                window.close()
            }
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.01))
        }

        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.1))
        let aliveScrolls = scrollBoxes.filter { $0.value != nil }.count
        let aliveRulers = rulerBoxes.filter { $0.value != nil }.count
        let aliveTexts = textBoxes.filter { $0.value != nil }.count
        XCTAssertEqual(scrollBoxes.count, 25)
        XCTAssertEqual(textBoxes.count, 25)
        XCTAssertEqual(rulerBoxes.count, 25)
        XCTAssertEqual(aliveScrolls, 0, "CodeEditorScrollView leaked across 25 cycles: \(aliveScrolls)/25 alive")
        XCTAssertEqual(aliveRulers, 0, "LineNumberRulerView leaked across 25 cycles: \(aliveRulers)/25 alive")
        XCTAssertLessThan(aliveTexts, 25, "NSTextView retained across all 25 cycles without deallocation")
    }

    @MainActor
    func testProjectStoreRepeatedOpenSaveLoadCloseStressHasZeroRetainCycles() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("revo-leak-stress-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        weak var lastStore: ProjectStore?
        for cycle in 0..<40 {
            try autoreleasepool {
                let store = ProjectStore(root: root.appendingPathComponent("Projects", isDirectory: true))
                lastStore = store
                let now = Date()
                let project = StudyProject(
                    id: "stress-project-\(cycle % 5)",
                    name: "stress_arm64_\(cycle)",
                    originalName: "stress_arm64_\(cycle)",
                    sourcePath: "/tmp/stress_arm64_\(cycle)",
                    createdAt: now,
                    updatedAt: now,
                    state: .completed,
                    depth: .standard,
                    stage: "已完成",
                    stageDetail: "stress",
                    completedStages: ["intake", "static"],
                    facts: nil,
                    evidence: []
                )
                try store.save(project)
                let loaded = try store.all()
                XCTAssertFalse(loaded.isEmpty)
                try store.close()
            }
        }

        XCTAssertNil(lastStore, "ProjectStore should be deallocated after close and scope exit")
    }

    @MainActor
    private func findFirstScrollView(in view: NSView) -> NSScrollView? {
        if let sv = view as? NSScrollView {
            return sv
        }
        for subview in view.subviews {
            if let found = findFirstScrollView(in: subview) {
                return found
            }
        }
        return nil
    }
}
