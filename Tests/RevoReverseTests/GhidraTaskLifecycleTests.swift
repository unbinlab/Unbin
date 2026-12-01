import Foundation
import Testing
@testable import RevoReverse

@Suite("Ghidra Task Lifecycle, Re-entrancy & Recovery")
struct GhidraTaskLifecycleTests {
    private func makeProject(id: String, root: URL, state: TaskState,
                             completedStages: [String] = [],
                             withPersistedGhidra: Bool = false) throws -> StudyProject {
        let projectDir = root.appendingPathComponent(id, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDir, withIntermediateDirectories: true)
        let binaryURL = projectDir.appendingPathComponent("sample-\(id)")
        try Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01]).write(to: binaryURL)
        let facts = FileFacts(
            name: binaryURL.lastPathComponent,
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 8,
            sha256: "sha-\(id)",
            imageUUID: "uuid-\(id)",
            entryFileOffset: nil,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: []
        )
        if withPersistedGhidra {
            let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
            try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)
            let json = """
            {
              "schemaVersion": 1,
              "program": "\(binaryURL.lastPathComponent)",
              "sha256": "sha-\(id)",
              "languageID": "AARCH64:LE:64:AppleSilicon",
              "compilerSpecID": "default",
              "truncated": false,
              "functions": [
                {
                  "name": "_main",
                  "entry": "0x100000000",
                  "imageRelativeOffset": "0x0",
                  "size": 16,
                  "signature": "int main(void)",
                  "decompilationStatus": "decompiled",
                  "pseudocode": "int main(void) { return 0; }",
                  "calls": [],
                  "calledBy": [],
                  "strings": []
                }
              ]
            }
            """
            try Data(json.utf8).write(to: ghidraDir.appendingPathComponent("functions.json"))
        }
        return StudyProject(
            id: id,
            name: "Project-\(id)",
            originalName: binaryURL.lastPathComponent,
            sourcePath: binaryURL.path,
            createdAt: .now,
            updatedAt: .now,
            state: state,
            depth: .quick,
            stage: state == .running ? "正在恢复函数伪代码" : "准备分析",
            stageDetail: "测试项目",
            completedStages: completedStages,
            facts: facts,
            evidence: [],
            error: nil,
            exportPath: nil
        )
    }

    @MainActor
    @Test("Re-entrancy protection blocks concurrent project start, import, and cross-project cancel")
    func testReentrancyAndCrossProjectIsolation() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinLifecycle-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = ProjectStore(root: root)
        let projectA = try makeProject(id: "proj-a", root: root, state: .queued,
                                       completedStages: ["执行环境评估"])
        let projectB = try makeProject(id: "proj-b", root: root, state: .queued,
                                       completedStages: ["执行环境评估"])
        let projectDone = try makeProject(id: "proj-done", root: root, state: .completed,
                                          completedStages: ["执行环境评估", "Ghidra 反编译"])
        let projectCancelled = try makeProject(id: "proj-cancelled", root: root, state: .cancelled)
        try store.save(projectA)
        try store.save(projectB)
        try store.save(projectDone)
        try store.save(projectCancelled)

        let coordinator = ResearchCoordinator(store: store)
        // Cancelled projects are never re-runnable; completed projects are not offered as primary start/resume in toolbar.
        #expect(coordinator.canStartOrResume(projectID: "proj-done") == false)
        #expect(coordinator.canStartOrResume(projectID: "proj-cancelled") == false)
        coordinator.resume(projectID: "proj-cancelled")
        #expect(coordinator.activeWorkerProjectID == nil)

        // Start project A; it enters .running immediately with activeWorkerProjectID == "proj-a".
        #expect(coordinator.canStartOrResume(projectID: "proj-a") == true)
        coordinator.selectedID = "proj-a"
        coordinator.resume(projectID: "proj-a")
        #expect(coordinator.activeWorkerProjectID == "proj-a")
        #expect(coordinator.isRunningWorker(for: "proj-a") == true)
        #expect(coordinator.canStartOrResume(projectID: "proj-a") == false)
        #expect(coordinator.canStartOrResume(projectID: "proj-b") == false)

        // Attempt to start project B while A is running: must be rejected without mutating B.
        coordinator.resume(projectID: "proj-b")
        #expect(coordinator.activeWorkerProjectID == "proj-a")
        #expect(coordinator.projects.first(where: { $0.id == "proj-b" })?.state == .queued)
        #expect(coordinator.errorMessage?.contains("另一个分析任务") == true)

        // Attempt to import a new file while A is running: must be rejected without clobbering worker.
        let extraFile = root.appendingPathComponent("extra.bin")
        try Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: extraFile)
        coordinator.importFile(extraFile)
        #expect(coordinator.activeWorkerProjectID == "proj-a")
        #expect(coordinator.errorMessage?.contains("已有分析任务正在运行") == true)

        // Switching selection to B and calling cancel()/pause() must NOT cancel A!
        coordinator.selectedID = "proj-b"
        coordinator.pause()
        #expect(coordinator.isPausing == false)
        coordinator.cancel()
        #expect(coordinator.isCancelling == false)
        #expect(coordinator.activeWorkerProjectID == "proj-a")

        // Explicit cancel for A transitions isCancelling -> true and cleanly terminates worker.
        coordinator.cancel(projectID: "proj-a")
        #expect(coordinator.isCancelling == true || coordinator.activeWorkerProjectID == nil)

        let deadline = Date().addingTimeInterval(5)
        while coordinator.activeWorkerProjectID != nil && Date() < deadline {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(coordinator.activeWorkerProjectID == nil)
        #expect(coordinator.isCancelling == false)
        #expect(coordinator.isPausing == false)
        #expect(coordinator.projects.first(where: { $0.id == "proj-a" })?.state == .cancelled)
    }

    @MainActor
    @Test("Interrupted running project recovers to paused on restart and completes on resume")
    func testRestartStateRecoveryAndCompletion() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinRecovery-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = ProjectStore(root: root)
        let interrupted = try makeProject(id: "proj-interrupted", root: root, state: .running,
                                          completedStages: ["执行环境评估", "Ghidra 反编译"],
                                          withPersistedGhidra: true)
        try store.save(interrupted)

        // Simulate app restart: coordinator must recover .running -> .paused in SQLite.
        let coordinator = ResearchCoordinator(store: store)
        let recovered = try #require(coordinator.projects.first(where: { $0.id == "proj-interrupted" }))
        #expect(recovered.state == .paused)
        #expect(recovered.stageDetail.contains("应用重启后已恢复任务记录"))
        #expect(coordinator.canStartOrResume(projectID: "proj-interrupted") == true)

        // Resuming must transition .paused -> .running -> .completed cleanly.
        coordinator.resume(projectID: "proj-interrupted")
        let deadline = Date().addingTimeInterval(10)
        while coordinator.activeWorkerProjectID != nil && Date() < deadline {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(coordinator.activeWorkerProjectID == nil)
        #expect(coordinator.isPausing == false)
        #expect(coordinator.isCancelling == false)
        let finished = try #require(coordinator.projects.first(where: { $0.id == "proj-interrupted" }))
        #expect(finished.state == .completed)
    }
}
