import XCTest
@testable import RevoReverse

final class ProjectTerminalLogTests: XCTestCase {
    func testLiveProcessOutputArrivesBeforeProcessExit() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("revo-terminal-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let path = root.appendingPathComponent("Analysis/terminal.log")
        let observer = LiveProcessOutputSink(destination: path, tool: "TEST")
        let done = expectation(description: "child finished")

        DispatchQueue.global(qos: .userInitiated).async {
            defer { done.fulfill() }
            do {
                let result = try ProcessRunner.run("/bin/sh",
                    ["-c", "printf 'first line\\n'; sleep 1; printf 'second line\\n' >&2"],
                    timeout: 5, outputObserver: { stream, bytes in
                        observer.ingest(stream: stream, bytes: bytes)
                    })
                XCTAssertEqual(result.status, 0)
                observer.finish()
            } catch {
                XCTFail("Unexpected process failure: \(error)")
            }
        }

        var live = false
        let deadline = Date().addingTimeInterval(0.75)
        while Date() < deadline {
            if ProjectTerminalLog.tail(path).contains("TEST stdout: first line") {
                live = true
                break
            }
            Thread.sleep(forTimeInterval: 0.025)
        }
        XCTAssertTrue(live, "The first stdout line should appear before the one-second child exits")
        wait(for: [done], timeout: 6)
        let text = ProjectTerminalLog.tail(path)
        XCTAssertTrue(text.contains("TEST stdout: first line"))
        XCTAssertTrue(text.contains("TEST stderr: second line"))
    }

    func testTerminalOnlyRecordsActualLinesAndStripsControlCharacters() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("revo-terminal-safe-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let path = root.appendingPathComponent("Analysis/terminal.log")
        let sink = LiveProcessOutputSink(destination: path, tool: "GHIDRA")
        sink.ingest(stream: "stdout", bytes: Data("Real par".utf8))
        XCTAssertEqual(ProjectTerminalLog.tail(path), "")
        sink.ingest(stream: "stdout", bytes: Data("tial line\nNext line\n".utf8))
        sink.ingest(stream: "stderr", bytes: Data("warning\r\n".utf8))
        sink.finish()
        let result = ProjectTerminalLog.tail(path)
        XCTAssertTrue(result.contains("GHIDRA stdout: Real partial line"))
        XCTAssertTrue(result.contains("GHIDRA stdout: Next line"))
        XCTAssertTrue(result.contains("GHIDRA stderr: warning"))
        XCTAssertFalse(result.contains("\r"))
        XCTAssertFalse(result.contains("No output yet"))
    }

    func testPhaseCountComesOnlyFromCompletedStages() {
        var project = StudyProject(
            id: "test", name: "Fixture", originalName: "fixture.ipa", sourcePath: "/tmp/fixture.ipa",
            createdAt: .now, updatedAt: .now, state: .running, depth: .standard,
            stage: "正在恢复函数伪代码", stageDetail: "Testing",
            completedStages: ["执行环境评估"], facts: nil, evidence: [], error: nil, exportPath: nil)
        XCTAssertEqual(ProjectTerminalLog.phaseProgress(project).completed, 1)
        project.completedStages.append("Ghidra 反编译")
        XCTAssertEqual(ProjectTerminalLog.phaseProgress(project).completed, 2)
        project.completedStages.append("函数优先级")
        project.completedStages.append("静态调用图")
        XCTAssertEqual(ProjectTerminalLog.phaseProgress(project).completed, 4)
        XCTAssertEqual(ProjectTerminalLog.phaseProgress(project).total, 5)
    }
}
