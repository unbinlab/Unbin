import XCTest
import CryptoKit
import Darwin
@testable import RevoReverse

extension WorkflowTests {
    func testStaticCallGraphRoutesPersistsReloadsAndMatchesZIPRecomputation() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("CallGraphDispatch-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "callgraph-fixture"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.ipa")
        let sourceData = Data("owned archive bytes for an IPA-style fixture".utf8)
        try sourceData.write(to: sourceURL)
        let archiveSHA256 = SHA256.hash(data: sourceData).map { String(format: "%02x", $0) }.joined()
        let binarySHA256 = SHA256.hash(data: Data("embedded main Mach-O bytes".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let caller = GhidraFunction(name: "caller", entryAddress: "0x1000", imageRelativeOffset: "0x0",
            signature: "void caller()", bodyBytes: 32, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: ["0x2000", "0x3000"], pseudocode: "callee();")
        let callee = GhidraFunction(name: "callee", entryAddress: "0x2000", imageRelativeOffset: "0x1000",
            signature: "void callee()", bodyBytes: 24, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "return;")
        let analysis = GhidraResult(schemaVersion: 1, program: "owned-fixture",
            languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: true,
            functions: [callee, caller], sha256: binarySHA256)
        let ghidraDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDirectory, withIntermediateDirectories: true)
        try JSONEncoder.revo.encode(analysis).write(to: ghidraDirectory.appendingPathComponent("functions.json"))

        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Call graph fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        var facts = try XCTUnwrap(project.facts)
        facts.format = "iOS 应用归档"
        facts.platform = "iOS"
        facts.sha256 = archiveSHA256
        facts.executableSHA256 = binarySHA256
        facts.bytes = Int64(sourceData.count)
        project.facts = facts
        let ghidraEvidence = Evidence(id: "ghidra-callgraph-source", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned fixture analysis. Binary SHA-256: \(binarySHA256)",
            source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: binarySHA256,
                imageUUID: facts.imageUUID, architecture: "arm64", tool: "Ghidra Headless", toolVersion: "12.2"))
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        try store.save(project)

        let database = projectDirectory.deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("projects.sqlite")
        let installTrigger = """
        import sqlite3,sys
        c=sqlite3.connect(sys.argv[1])
        c.execute("CREATE TRIGGER fail_callgraph_evidence BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '静态调用图已建立')>0 BEGIN SELECT RAISE(ABORT, 'fixture callgraph evidence persistence failure'); END")
        c.commit(); c.close()
        """
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)
        let failingCoordinator = ResearchCoordinator(store: store)
        do {
            _ = try await failingCoordinator.dispatchStaticCallGraphAnalysis(projectID: projectID)
            XCTFail("A failed SQLite evidence write must not report a completed call graph.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture callgraph evidence persistence failure"),
                error.localizedDescription)
        }
        let artifactURL = projectDirectory.appendingPathComponent("Analysis/CallGraph/callgraph.json")
        let orphanBytes = try Data(contentsOf: artifactURL)
        let failedProject = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertFalse(failedProject.evidence.contains { $0.title == "静态调用图已建立" })
        XCTAssertEqual(failedProject.orchestrationState?.actions.last?.status, .blocked)

        let removeTrigger = """
        import sqlite3,sys
        c=sqlite3.connect(sys.argv[1])
        c.execute("DROP TRIGGER fail_callgraph_evidence")
        c.commit(); c.close()
        """
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        var mismatchedGraph = try JSONDecoder.revo.decode(CallGraphResult.self, from: orphanBytes)
        mismatchedGraph.program += "-mismatched"
        let mismatchedBytes = try JSONEncoder.revo.encode(mismatchedGraph)
        try mismatchedBytes.write(to: artifactURL, options: .atomic)
        let mismatchCoordinator = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        do {
            _ = try await mismatchCoordinator.dispatchStaticCallGraphAnalysis(projectID: projectID)
            XCTFail("A mismatched orphan graph must be rejected rather than overwritten.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("Orphan call graph mismatches Ghidra input") || error.localizedDescription.contains("孤立静态调用图与当前 Ghidra 输入不一致"), error.localizedDescription)
        }
        XCTAssertEqual(try Data(contentsOf: artifactURL), mismatchedBytes,
            "A mismatched orphan must remain byte-for-byte available for investigation.")
        try orphanBytes.write(to: artifactURL, options: .atomic)
        let coordinator = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        let firstResult = try await coordinator.dispatchStaticCallGraphAnalysis(projectID: projectID)
        let firstEvidence = try XCTUnwrap(firstResult)
        XCTAssertEqual(firstEvidence.kind, .derived)
        XCTAssertEqual(firstEvidence.provenance?.relatedEvidenceIDs, [ghidraEvidence.id])
        XCTAssertTrue(firstEvidence.detail.contains("静态 CALL"))
        XCTAssertFalse(firstEvidence.kind == .observed, "Static CALL references must not be labeled as runtime observations")

        XCTAssertEqual(try Data(contentsOf: artifactURL), orphanBytes,
            "Recovery must reuse deterministic orphan bytes rather than silently overwrite them.")
        let savedGraph = try JSONDecoder.revo.decode(CallGraphResult.self, from: Data(contentsOf: artifactURL))
        XCTAssertEqual(savedGraph.binarySHA256, binarySHA256)
        XCTAssertEqual(savedGraph.nodes.count, 2)
        XCTAssertEqual(savedGraph.edges.count, 2)
        XCTAssertEqual(savedGraph.unresolvedTargetCount, 1)

        var interruptedBeforeEvidence = try XCTUnwrap(try store.all().first { $0.id == projectID })
        var firstScheduler = try XCTUnwrap(interruptedBeforeEvidence.orchestrationState)
        let firstAction = try XCTUnwrap(firstScheduler.actions.firstIndex { $0.skill == .callGraphAnalysis })
        firstScheduler.actions[firstAction].status = .running
        firstScheduler.actionsStarted = 1
        interruptedBeforeEvidence.orchestrationState = firstScheduler
        interruptedBeforeEvidence.evidence.removeAll { $0.id == firstEvidence.id }
        try store.save(interruptedBeforeEvidence)

        let recoveryAfterArtifact = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        XCTAssertEqual(recoveryAfterArtifact.selected?.orchestrationState?.actions.first?.status, .queued)
        let installCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_callgraph_completion BEFORE UPDATE ON projects WHEN json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].skill')='callGraphAnalysis' AND json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].status')='completed' BEGIN SELECT RAISE(ABORT, 'fixture callgraph completion failure'); END\"); c.commit(); c.close()"
        let completionTriggerInstalled = try ProcessRunner.run("/usr/bin/python3", ["-c", installCompletionTrigger, database.path])
        XCTAssertEqual(completionTriggerInstalled.status, 0, completionTriggerInstalled.stderr)
        do {
            _ = try await recoveryAfterArtifact.dispatchStaticCallGraphAnalysis(projectID: projectID)
            XCTFail("A scheduler-completion SQLite failure must not report a completed call graph.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture callgraph completion failure"), error.localizedDescription)
        }
        let completionFailureLive = try XCTUnwrap(recoveryAfterArtifact.selected)
        XCTAssertEqual(completionFailureLive.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(completionFailureLive.evidence.filter { $0.id == firstEvidence.id }.count, 1)
        let completionFailureDurable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(completionFailureDurable.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(completionFailureDurable.evidence.filter { $0.id == firstEvidence.id }.count, 1)
        XCTAssertEqual(try Data(contentsOf: artifactURL), orphanBytes)

        let removeCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_callgraph_completion'); c.commit(); c.close()"
        let completionTriggerRemoved = try ProcessRunner.run("/usr/bin/python3", ["-c", removeCompletionTrigger, database.path])
        XCTAssertEqual(completionTriggerRemoved.status, 0, completionTriggerRemoved.stderr)
        let recoveryAfterCompletionFailure = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        XCTAssertEqual(recoveryAfterCompletionFailure.selected?.orchestrationState?.actions.first?.status, .queued)
        let replayedResult = try await recoveryAfterCompletionFailure.dispatchStaticCallGraphAnalysis(projectID: projectID)
        XCTAssertEqual(try XCTUnwrap(replayedResult).id, firstEvidence.id)
        let persistedReplay = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(persistedReplay.evidence.filter { $0.id == firstEvidence.id }.count, 1)
        XCTAssertEqual(persistedReplay.orchestrationState?.actionsStarted, 2,
            "The interrupted artifact-only recovery had to dispatch the graph action again; the later evidence-only reconciliation must not add another charge.")
        XCTAssertEqual(persistedReplay.completedStages.filter { $0 == "静态调用图" }.count, 1)

        var interruptedBeforeFinish = persistedReplay
        var secondScheduler = try XCTUnwrap(interruptedBeforeFinish.orchestrationState)
        let secondAction = try XCTUnwrap(secondScheduler.actions.firstIndex { $0.skill == .callGraphAnalysis })
        secondScheduler.actions[secondAction].status = .running
        secondScheduler.actionsStarted = 1
        interruptedBeforeFinish.orchestrationState = secondScheduler
        try store.save(interruptedBeforeFinish)
        let restarted = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        XCTAssertEqual(restarted.selected?.orchestrationState?.actions.first?.status, .queued)
        let repeatedResult = try await restarted.dispatchStaticCallGraphAnalysis(projectID: projectID)
        XCTAssertEqual(try XCTUnwrap(repeatedResult).id, firstEvidence.id)

        let afterRestart = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(afterRestart.evidence.filter { $0.id == firstEvidence.id }.count, 1)
        XCTAssertEqual(afterRestart.orchestrationState?.actionsStarted, 1)
        XCTAssertEqual(afterRestart.facts?.executableSHA256, binarySHA256,
            "The extracted IPA image hash must survive SQLite/project reload.")

        var detachedAnalysisProject = afterRestart
        detachedAnalysisProject.facts?.executableSHA256 = String(repeating: "0", count: 64)
        try store.save(detachedAnalysisProject)
        let detachedAnalysisCoordinator = ResearchCoordinator(
            store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        do {
            _ = try await detachedAnalysisCoordinator.dispatchStaticCallGraphAnalysis(projectID: projectID)
            XCTFail("Static call-graph dispatch must reject a Ghidra image detached from the current IPA.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("Ghidra 函数结果未能追溯"), error.localizedDescription)
        }
        try store.save(afterRestart)

        let archive = projectDirectory.appendingPathComponent("callgraph.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: afterRestart,
            projectDirectory: projectDirectory, outputURL: archive))
        let exportedJSON = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path,
            "export/static-analysis/callgraph.json"])
        let exportedGraph = try JSONDecoder.revo.decode(CallGraphResult.self, from: exportedJSON.stdoutData)
        XCTAssertEqual(exportedGraph, savedGraph, "ZIP recomputation must match the persisted routed result")

        var detachedImage = afterRestart
        detachedImage.facts?.executableSHA256 = String(repeating: "0", count: 64)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: detachedImage,
            projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("detached-image.zip"))),
            "An IPA Ghidra result must match the exact main executable hash captured at intake.")

        try Data("modified archive bytes must invalidate prior analysis".utf8).write(to: sourceURL, options: .atomic)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: afterRestart,
            projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("stale-source.zip"))),
            "An IPA whose bytes changed after analysis must not export stale Ghidra output.")
    }

    #if DEBUG
    func testSIGKILLAfterCallGraphArtifactBeforeSQLiteRecoversAndExports() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("CallGraphArtifactCrash-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "callgraph-artifact-sigkill"
        let projectDirectory = root.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.ipa")
        let sourceData = Data("owned non-executable archive marker".utf8)
        try sourceData.write(to: sourceURL)
        let archiveSHA256 = SHA256.hash(data: sourceData).map { String(format: "%02x", $0) }.joined()
        let binarySHA256 = SHA256.hash(data: Data("owned embedded ARM64 image marker".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let caller = GhidraFunction(name: "caller", entryAddress: "0x1000", imageRelativeOffset: "0x0",
            signature: "void caller()", bodyBytes: 32, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: ["0x2000"], pseudocode: "callee();")
        let callee = GhidraFunction(name: "callee", entryAddress: "0x2000", imageRelativeOffset: "0x1000",
            signature: "void callee()", bodyBytes: 24, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "return;")
        let analysis = GhidraResult(schemaVersion: 1, program: "owned-callgraph-fixture",
            languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: false,
            functions: [caller, callee], sha256: binarySHA256)
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: analysisDirectory, withIntermediateDirectories: true)
        try JSONEncoder.revo.encode(analysis).write(to: analysisDirectory.appendingPathComponent("functions.json"))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Call graph SIGKILL fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        var facts = try XCTUnwrap(project.facts)
        facts.format = "iOS 应用归档"
        facts.platform = "iOS"
        facts.bytes = Int64(sourceData.count)
        facts.sha256 = archiveSHA256
        facts.executableSHA256 = binarySHA256
        facts.imageUUID = "OWNED-IMAGE-UUID"
        project.facts = facts
        let ghidraEvidence = Evidence(id: "callgraph-sigkill-source", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned static metadata fixture.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: binarySHA256,
                imageUUID: "OWNED-IMAGE-UUID", architecture: "arm64",
                tool: "Ghidra Headless", toolVersion: "12.2"))
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: root)
        try store.save(project)

        let ready = scratch.appendingPathComponent("callgraph-artifact-ready")
        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testCallGraphArtifactCrashFixtureChild",
                           Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_CALLGRAPH_CRASH_ROOT"] = root.path
        environment["REVO_CALLGRAPH_CRASH_PROJECT_ID"] = projectID
        environment["REVO_CALLGRAPH_CRASH_READY"] = ready.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }

        let deadline = Date().addingTimeInterval(30)
        while child.isRunning && !FileManager.default.fileExists(atPath: ready.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path),
                      "The child did not stop at the call-graph artifact / pre-SQLite boundary.")
        let artifactURL = projectDirectory.appendingPathComponent("Analysis/CallGraph/callgraph.json")
        let orphanBytes = try Data(contentsOf: artifactURL)
        let orphan = try JSONDecoder.revo.decode(CallGraphResult.self, from: orphanBytes)
        XCTAssertEqual(orphan.binarySHA256, binarySHA256)
        XCTAssertEqual(orphan.nodes.count, 2)
        XCTAssertEqual(orphan.edges.count, 1)
        let durable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertFalse(durable.evidence.contains { $0.id == "static-callgraph-\(binarySHA256)-result" })
        XCTAssertEqual(durable.orchestrationState?.actions.last?.status, .running)

        XCTAssertEqual(Darwin.kill(child.processIdentifier, SIGKILL), 0)
        child.waitUntilExit()
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let recovered = ResearchCoordinator(store: ProjectStore(root: root))
        XCTAssertEqual(recovered.selected?.orchestrationState?.actions.last?.status, .queued)
        let evidence = try await recovered.dispatchStaticCallGraphAnalysis(projectID: projectID)
        let result = try XCTUnwrap(evidence)
        XCTAssertEqual(result.kind, .derived)
        XCTAssertEqual(result.provenance?.relatedEvidenceIDs, [ghidraEvidence.id])
        XCTAssertEqual(try Data(contentsOf: artifactURL), orphanBytes,
                       "Restart must reuse the exact deterministic call-graph artifact bytes.")
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.evidence.filter { $0.id == result.id }.count, 1)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        XCTAssertTrue(saved.completedStages.contains("静态调用图"))

        let archive = projectDirectory.appendingPathComponent("callgraph-sigkill.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory, outputURL: archive))
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path,
            "export/static-analysis/callgraph.json"])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        XCTAssertEqual(try JSONDecoder.revo.decode(CallGraphResult.self, from: exported.stdoutData), orphan)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertFalse(listing.stdout.contains("fixture.ipa"))
    }

    func testCallGraphArtifactCrashFixtureChild() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let root = environment["REVO_CALLGRAPH_CRASH_ROOT"],
              let projectID = environment["REVO_CALLGRAPH_CRASH_PROJECT_ID"],
              let readyPath = environment["REVO_CALLGRAPH_CRASH_READY"] else {
            throw XCTSkip("Child-only static call-graph artifact crash fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        coordinator.callGraphArtifactWrittenHook = {
            try? Data("call graph artifact is durable; waiting before SQLite evidence".utf8)
                .write(to: URL(fileURLWithPath: readyPath), options: .atomic)
            while true { Thread.sleep(forTimeInterval: 0.05) }
        }
        _ = try await coordinator.dispatchStaticCallGraphAnalysis(projectID: projectID)
        XCTFail("The child should stop after call-graph artifact publication and before evidence persistence.")
    }
    #endif

    func testUnboundCallGraphEvidenceIsRecordedWithoutFailingResearch() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("CallGraphUnbound-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let projectDirectory = root.appendingPathComponent("Projects/unbound", isDirectory: true)
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: analysisDirectory, withIntermediateDirectories: true)
        let source = projectDirectory.appendingPathComponent("fixture.macho")
        let sourceBytes = Data("owned, non-executable fixture bytes".utf8)
        try sourceBytes.write(to: source)
        let sourceHash = SHA256.hash(data: sourceBytes).map { String(format: "%02x", $0) }.joined()
        let analysisHash = SHA256.hash(data: Data("different image identity".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let function = GhidraFunction(name: "owned_function", entryAddress: "0x1000",
            imageRelativeOffset: "0x0", signature: "void owned_function()", bodyBytes: 8,
            thunk: false, decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return;")
        let analysis = GhidraResult(schemaVersion: 1, program: "owned-unbound-fixture",
            languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: false,
            functions: [function], sha256: analysisHash)
        try JSONEncoder.revo.encode(analysis).write(to: analysisDirectory.appendingPathComponent("functions.json"))

        var project = recoveryProject(state: .queued)
        project.id = "unbound"
        project.name = "Unbound Ghidra fixture"
        project.originalName = source.lastPathComponent
        project.sourcePath = source.path
        project.facts = FileFacts(name: source.lastPathComponent, format: "Mach-O", platform: "macOS",
            bundleIdentifier: nil, architectures: ["arm64"], bytes: Int64(sourceBytes.count),
            sha256: sourceHash, imageUUID: nil, entryFileOffset: nil, encrypted: false,
            dependencies: [], resources: [], symbols: [], objectiveCClasses: [],
            objectiveCSelectors: [], warnings: [])
        project.evidence = [Evidence(id: "unbound-ghidra", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned fixture with a deliberately mismatched image hash.",
            source: "Ghidra test fixture", provenance: EvidenceProvenance(projectID: project.id,
                binarySHA256: analysisHash, architecture: "arm64", tool: "Ghidra Headless", toolVersion: "12.2"))]
        let store = ProjectStore(root: root.appendingPathComponent("Projects", isDirectory: true))
        try store.save(project)
        let suiteName = "CallGraphUnbound-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let coordinator = ResearchCoordinator(store: store, semanticDefaults: defaults)
        coordinator.resume(projectID: project.id)
        for _ in 0..<300 {
            if coordinator.selected?.state == .completed || coordinator.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(10))
        }

        XCTAssertEqual(coordinator.selected?.state, .completed,
            "An optional, hash-unbound call graph must not fail the remaining static workflow.")
        let unresolved = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "静态调用图未完成" })
        XCTAssertEqual(unresolved.kind, .unresolved)
        XCTAssertNil(unresolved.provenance, "A rejected cross-binary artifact must not be assigned false binary provenance.")
        XCTAssertFalse(coordinator.selected?.completedStages.contains("静态调用图未完成") == true,
            "A failed optional stage must stay out of the completed-stage list.")
        XCTAssertFalse(FileManager.default.fileExists(atPath:
            projectDirectory.appendingPathComponent("Analysis/CallGraph/callgraph.json").path))
        let rejectedProject = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(
            project: rejectedProject, projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("unbound-ghidra.zip"))),
            "ZIP must not present Ghidra functions from a different binary as current analysis.")
    }

    func testExistingRopesProjectRoutesCallGraphAndRecomputesZIPWithoutExecutingIPA() async throws {
        guard let rootPath = ProcessInfo.processInfo.environment["REVO_TEST_ROPES_PROJECTS_ROOT"] else {
            throw XCTSkip("Set REVO_TEST_ROPES_PROJECTS_ROOT to a saved static-only Ropes project for the real-sample routing check.")
        }
        let projectID = ProcessInfo.processInfo.environment["REVO_TEST_ROPES_PROJECT_ID"]
            ?? "24E6E660-47B6-4898-AF69-82F70C984009"
        let projectsRoot = URL(fileURLWithPath: rootPath, isDirectory: true)
        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let readProject = """
        import sqlite3, sys
        connection = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
        row = connection.execute("SELECT payload FROM projects WHERE id = ?", (sys.argv[2],)).fetchone()
        if row is None: raise SystemExit("project ID was not found")
        sys.stdout.buffer.write(row[0])
        """
        let payload = try ProcessRunner.run("/usr/bin/python3", ["-c", readProject, database.path, projectID])
        XCTAssertEqual(payload.status, 0, payload.stderr)
        let original = try JSONDecoder.revo.decode(StudyProject.self, from: payload.stdoutData)
        let originalSource = URL(fileURLWithPath: original.sourcePath)
        let originalAnalysis = originalSource.deletingLastPathComponent()
            .appendingPathComponent("Analysis/Ghidra/functions.json")
        XCTAssertEqual(original.name, "Ropes-iOS7-arm64")
        XCTAssertTrue(FileManager.default.isReadableFile(atPath: originalSource.path))
        XCTAssertTrue(FileManager.default.isReadableFile(atPath: originalAnalysis.path))
        XCTAssertTrue(original.completedStages.contains("Ghidra 反编译"))

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RopesCallGraph-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let copiedProjectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: copiedProjectDirectory, withIntermediateDirectories: true)
        let copiedSource = copiedProjectDirectory.appendingPathComponent(originalSource.lastPathComponent)
        try FileManager.default.copyItem(at: originalSource, to: copiedSource)
        let copiedAnalysis = copiedProjectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
        try FileManager.default.createDirectory(at: copiedAnalysis.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: originalAnalysis, to: copiedAnalysis)
        let copiedAnalysisBytes = try Data(contentsOf: copiedAnalysis)
        let persistedAnalysis = try JSONDecoder.revo.decode(GhidraResult.self, from: copiedAnalysisBytes)
        let recoveredAnalysis = try XCTUnwrap(GhidraAdapter.recoverCompletedAnalysis(copiedSource,
            outputDirectory: copiedAnalysis.deletingLastPathComponent()))
        XCTAssertEqual(recoveredAnalysis, persistedAnalysis,
                       "Recovery from IPA must bind the export to its embedded main executable.")
        XCTAssertNotEqual(recoveredAnalysis.sha256, original.facts?.sha256,
                          "IPA-container identity must not be confused with the Ghidra image identity.")
        let restoredPseudocode = try FileManager.default.contentsOfDirectory(at:
            copiedAnalysis.deletingLastPathComponent().appendingPathComponent("source-like", isDirectory: true),
            includingPropertiesForKeys: nil)
        XCTAssertEqual(restoredPseudocode.count,
            recoveredAnalysis.functions.filter { $0.decompilationStatus == "decompiled" }.count)
        var project = original
        project.sourcePath = copiedSource.path
        project.exportPath = nil
        let store = ProjectStore(root: scratch.appendingPathComponent("Projects", isDirectory: true))
        try store.save(project)

        // Missing provenance must never be treated as permission to fill in a legacy hash.
        var missingEvidence = project
        missingEvidence.evidence.removeAll { $0.title == "Ghidra 函数恢复完成" }
        try store.save(missingEvidence)
        let untrustedCoordinator = ResearchCoordinator(store: store)
        do {
            _ = try await untrustedCoordinator.dispatchStaticCallGraphAnalysis(projectID: projectID)
            XCTFail("Legacy IPA identity repair must reject absent Ghidra provenance.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("拒绝自动补齐主程序哈希"),
                error.localizedDescription)
        }
        XCTAssertNil(try XCTUnwrap(store.all().first).facts?.executableSHA256)
        try store.save(project)

        let coordinator = ResearchCoordinator(store: store)
        XCTAssertNil(try XCTUnwrap(store.all().first).facts?.executableSHA256,
            "The saved Ropes fixture must exercise the actual pre-migration record.")
        let optionalEvidence = try await coordinator.dispatchStaticCallGraphAnalysis(projectID: projectID)
        let migrated = try XCTUnwrap(store.all().first)
        XCTAssertEqual(migrated.facts?.executableSHA256, recoveredAnalysis.sha256,
            "Legacy executable hash must be independently verified and persisted.")
        let evidence = try XCTUnwrap(optionalEvidence)
        XCTAssertEqual(evidence.kind, .derived)
        XCTAssertEqual(evidence.provenance?.projectID, projectID)
        let graphURL = copiedProjectDirectory.appendingPathComponent("Analysis/CallGraph/callgraph.json")
        let graph = try JSONDecoder.revo.decode(CallGraphResult.self, from: Data(contentsOf: graphURL))
        XCTAssertEqual(graph.binarySHA256, evidence.provenance?.binarySHA256)
        XCTAssertEqual(graph.nodes.count, 134)
        XCTAssertFalse(graph.edges.isEmpty)
        XCTAssertEqual(graph.unresolvedTargetCount, 0)

        let archive = copiedProjectDirectory.appendingPathComponent("Ropes-CallGraph-Verification.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: try XCTUnwrap(store.all().first),
            projectDirectory: copiedProjectDirectory, outputURL: archive))
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path,
            "export/static-analysis/callgraph.json"])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        XCTAssertEqual(try JSONDecoder.revo.decode(CallGraphResult.self, from: exported.stdoutData), graph)
        let archiveList = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertFalse(archiveList.stdout.contains(".ipa"), "The commercial/sample IPA must remain outside the research ZIP.")

        // Exercise the actual application coordinator export path, not only the ZIP Skill.
        await coordinator.exportSelected(projectID: projectID)
        let savedExport = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let exportedURL = try XCTUnwrap(savedExport.exportPath.map { URL(fileURLWithPath: $0) },
            "The app export path must persist the completed archive URL.")
        XCTAssertTrue(FileManager.default.fileExists(atPath: exportedURL.path))
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", exportedURL.path])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
        let exportedListing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", exportedURL.path])
        XCTAssertTrue(exportedListing.stdout.contains("export/static-analysis/ghidra/functions.json"))
        XCTAssertTrue(exportedListing.stdout.contains("export/static-analysis/callgraph.json"))
        XCTAssertTrue(exportedListing.stdout.contains("export/evidence.json"))
        XCTAssertFalse(exportedListing.stdout.contains(".ipa"))
    }

    func testDynamicSliceRoutesThroughOrchestratorPersistsArtifactAndExportsReproducibly() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoSliceDispatch-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "slice-project"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.macho")
        try Data("owned fixture marker".utf8).write(to: sourceURL)
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Slice fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        let observation = Evidence(id: "slice-run", kind: .observed, title: "Owned trace output",
            detail: "Controlled fixture experiment produced sprite.visible.", source: "Owned runtime fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: "fixture-sha256",
                imageUUID: "fixture-uuid", architecture: "arm64", tool: "fixture-tracer",
                toolVersion: "1", experimentID: "experiment-7"))
        project.evidence = [observation]
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        let database = projectDirectory.deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("projects.sqlite")
        let installCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_slice_completion BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '从 4 个轨迹事件中保留 4 个切片事件。')>0 BEGIN SELECT RAISE(ABORT, 'fixture dynamic slice completion failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installCompletionTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)
        let events = [
            DynamicTraceEvent(id: "input", sequence: 1, imageRelativeOffset: "0x100", functionID: "touch",
                reads: ["screen.point"], writes: ["input.touch"]),
            DynamicTraceEvent(id: "branch", sequence: 2, imageRelativeOffset: "0x200", functionID: "route",
                reads: ["input.touch"], writes: ["branch.touch"]),
            DynamicTraceEvent(id: "effect", sequence: 3, imageRelativeOffset: "0x300", functionID: "breakRope",
                reads: ["rope.attached"], writes: ["rope.broken"]),
            DynamicTraceEvent(id: "render", sequence: 4, imageRelativeOffset: "0x400", functionID: "render",
                reads: ["rope.broken"], writes: ["sprite.visible"])
        ]
        let edges = [
            DynamicDependencyEdge(sourceEventID: "input", targetEventID: "branch", kind: .data, variable: "input.touch"),
            DynamicDependencyEdge(sourceEventID: "branch", targetEventID: "effect", kind: .control, variable: "branch.touch"),
            DynamicDependencyEdge(sourceEventID: "effect", targetEventID: "render", kind: .data, variable: "rope.broken")
        ]

        do {
            _ = try coordinator.dispatchDynamicSlice(projectID: projectID, experimentID: "experiment-7",
                sourceEvidenceID: observation.id, events: events, edges: edges,
                criterionEventID: "render", variable: "sprite.visible")
            XCTFail("The fixture must reject scheduler completion after the Derived slice evidence is durable.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture dynamic slice completion failure"),
                error.localizedDescription)
        }
        let liveAfterFailure = try XCTUnwrap(coordinator.selected)
        XCTAssertEqual(liveAfterFailure.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(liveAfterFailure.evidence.filter { $0.id.hasPrefix("dynamic-slice-") }.count, 1)
        let durableAfterFailure = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(durableAfterFailure.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(durableAfterFailure.evidence.filter { $0.id.hasPrefix("dynamic-slice-") }.count, 1)

        let digestDrop = try ProcessRunner.run("/usr/bin/python3", ["-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_slice_completion'); c.commit(); c.close()",
            database.path])
        XCTAssertEqual(digestDrop.status, 0, digestDrop.stderr)
        let experimentDigest = SHA256.hash(data: Data("experiment-7".utf8)).map { String(format: "%02x", $0) }.joined()
        let criterionDigest = SHA256.hash(data: Data("render".utf8)).map { String(format: "%02x", $0) }.joined()
        let recoveredArtifactURL = projectDirectory.appendingPathComponent(
            "Analysis/DynamicSlicing/\(experimentDigest)/\(criterionDigest).json")
        let originalArtifactData = try Data(contentsOf: recoveredArtifactURL)
        let resumedCoordinator = ResearchCoordinator(store: store)
        let output = try resumedCoordinator.dispatchDynamicSlice(projectID: projectID, experimentID: "experiment-7",
            sourceEvidenceID: observation.id, events: events, edges: edges,
            criterionEventID: "render", variable: "sprite.visible")
        XCTAssertEqual(try Data(contentsOf: recoveredArtifactURL), originalArtifactData,
            "Restart must reconcile the exact validated slice artifact bytes.")
        XCTAssertEqual(output.kind, .derived)
        XCTAssertEqual(output.provenance?.experimentID, "experiment-7")
        XCTAssertEqual(output.provenance?.binarySHA256, "fixture-sha256")
        XCTAssertEqual(output.provenance?.relatedEvidenceIDs, [observation.id])
        XCTAssertTrue(output.detail.contains("纳入 4 个事件"))
        XCTAssertTrue(output.detail.contains("不代表全程序因果完备"))
        var saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.evidence.last?.id, output.id)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.skill, .dynamicSlicing)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)

        let duplicate = try resumedCoordinator.dispatchDynamicSlice(projectID: projectID, experimentID: "experiment-7",
            sourceEvidenceID: observation.id, events: events, edges: edges,
            criterionEventID: "render", variable: "sprite.visible")
        XCTAssertEqual(duplicate.id, output.id)
        saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        XCTAssertEqual(saved.orchestrationState?.actionsStarted, 1)
        var changedEvents = events
        changedEvents[0].writes = ["alternate.input"]
        changedEvents[1].reads = ["alternate.input"]
        var changedEdges = edges
        changedEdges[0].variable = "alternate.input"
        let variantObservation = Evidence(id: "slice-run-variant", kind: .observed,
            title: "Owned trace output · variant", detail: "Second controlled input produced sprite.visible.",
            source: "Owned runtime fixture · variant",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: "fixture-sha256",
                imageUUID: "fixture-uuid", architecture: "arm64", tool: "fixture-tracer",
                toolVersion: "1", experimentID: "experiment-7"))
        _ = try resumedCoordinator.manageEvidence(projectID: projectID, additions: [variantObservation])
        let variant = try resumedCoordinator.dispatchDynamicSlice(projectID: projectID,
            experimentID: "experiment-7", sourceEvidenceID: variantObservation.id,
            events: changedEvents, edges: changedEdges,
            criterionEventID: "render", variable: "sprite.visible")
        XCTAssertNotEqual(variant.id, output.id)
        XCTAssertEqual(variant.provenance?.relatedEvidenceIDs, [variantObservation.id])
        let restored = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        let restoredVariant = try restored.dispatchDynamicSlice(projectID: projectID,
            experimentID: "experiment-7", sourceEvidenceID: variantObservation.id,
            events: changedEvents, edges: changedEdges,
            criterionEventID: "render", variable: "sprite.visible")
        XCTAssertEqual(restoredVariant.id, variant.id)
        let afterVariant = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(afterVariant.evidence.filter { $0.id.hasPrefix("dynamic-slice-") }.count, 2)
        XCTAssertEqual(afterVariant.orchestrationState?.actionsStarted, 2)

        let dynamicSliceRoot = projectDirectory.appendingPathComponent("Analysis/DynamicSlicing", isDirectory: true)
        let experimentFolders = try FileManager.default.contentsOfDirectory(at: dynamicSliceRoot,
            includingPropertiesForKeys: [.isDirectoryKey])
        XCTAssertEqual(experimentFolders.count, 1)
        let artifactFiles = try FileManager.default.contentsOfDirectory(at: experimentFolders[0],
            includingPropertiesForKeys: nil)
        XCTAssertEqual(artifactFiles.count, 2)
        let archiveURL = projectDirectory.appendingPathComponent("slice-fixture.zip")
        guard case .zipArchive(let zip) = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: afterVariant, projectDirectory: projectDirectory, outputURL: archiveURL))) else {
            return XCTFail("ZIP Skill returned an unexpected result type")
        }
        XCTAssertGreaterThan(zip.entryCount, 0)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archiveURL.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertEqual(listing.stdout.components(separatedBy: "\n")
            .filter { $0.hasPrefix("export/causal-analysis/dynamic-slices/") && $0.hasSuffix(".json") }.count, 2)
        XCTAssertTrue(listing.stdout.contains("export/causal-analysis/dynamic-slices/"))
        XCTAssertTrue(listing.stdout.contains("export/reports/dynamic-slices.md"))
        let dynamicReport = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/reports/dynamic-slices.md"])
        XCTAssertTrue(dynamicReport.stdout.contains("动态切片与因果依赖分析报告"))
        XCTAssertTrue(dynamicReport.stdout.contains("flowchart TD"))
        XCTAssertFalse(listing.stdout.contains("fixture.macho"))
        let status = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/analysis-status.json"])
        XCTAssertEqual(status.status, 0, status.stderr)
        XCTAssertTrue(status.stdout.contains("TRACE_ANALYZED"))

        var withoutSliceEvidence = saved
        withoutSliceEvidence.evidence.removeAll { $0.id == output.id }
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(
            project: withoutSliceEvidence, projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("slice-without-evidence.zip"))),
            "ZIP must not export a recomputable slice without its SQLite Derived evidence.")
        var detachedSliceEvidence = saved
        let evidenceIndex = try XCTUnwrap(detachedSliceEvidence.evidence.firstIndex { $0.id == output.id })
        detachedSliceEvidence.evidence[evidenceIndex].detail = "工件 SHA-256：\(String(repeating: "0", count: 64))"
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(
            project: detachedSliceEvidence, projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("slice-with-detached-evidence.zip"))),
            "ZIP must verify the exact artifact hash in the matching Derived evidence.")

        let artifactURL = try XCTUnwrap(artifactFiles.first)
        var tampered = try JSONDecoder().decode(DynamicSliceArtifact.self, from: Data(contentsOf: artifactURL))
        tampered.result.includedEventIDs.removeAll()
        try JSONEncoder.revo.encode(tampered).write(to: artifactURL, options: .atomic)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("tampered-slice.zip"))))
    }

    func testDynamicSliceRequiresMatchingObservedExperimentEvidence() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoSliceGate-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        var project = recoveryProject(state: .completed)
        project.id = "slice-gate"
        project.sourcePath = scratch.appendingPathComponent("fixture.macho").path
        project.evidence = [Evidence(id: "other-run", kind: .observed, title: "Other run", detail: "", source: "fixture",
            provenance: EvidenceProvenance(projectID: project.id, binarySHA256: "fixture-sha256", experimentID: "experiment-A"))]
        let store = ProjectStore(root: scratch.appendingPathComponent("Projects"))
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        XCTAssertThrowsError(try coordinator.dispatchDynamicSlice(projectID: project.id, experimentID: "experiment-B",
            sourceEvidenceID: "other-run", events: [], edges: [], criterionEventID: "missing"))
        XCTAssertTrue(coordinator.selected?.evidence.allSatisfy { $0.id == "other-run" } == true)
        XCTAssertTrue(coordinator.selected?.orchestrationState?.actions.isEmpty != false)
    }

    #if DEBUG
    func testSIGKILLAfterDynamicSliceArtifactBeforeSQLiteRecoversAndExports() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("DynamicSliceArtifactCrash-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "dynamic-slice-artifact-sigkill"
        let projectDirectory = root.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.macho")
        try Data("owned non-executable marker".utf8).write(to: sourceURL)

        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Dynamic slice SIGKILL fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        let experimentID = "dynamic-slice-sigkill-experiment"
        let observation = Evidence(id: "dynamic-slice-sigkill-observed", kind: .observed,
            title: "Owned trace output", detail: "Synthetic, non-executed trace fixture.",
            source: "Synthetic trace fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: "fixture-sha256",
                architecture: "arm64", tool: "synthetic-test-trace", toolVersion: "1",
                experimentID: experimentID))
        project.evidence = [observation]
        let store = ProjectStore(root: root)
        try store.save(project)

        let ready = scratch.appendingPathComponent("dynamic-slice-artifact-ready")
        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testDynamicSliceArtifactCrashFixtureChild",
                           Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_SLICE_CRASH_ROOT"] = root.path
        environment["REVO_SLICE_CRASH_PROJECT_ID"] = projectID
        environment["REVO_SLICE_CRASH_READY"] = ready.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }

        let deadline = Date().addingTimeInterval(30)
        while child.isRunning && !FileManager.default.fileExists(atPath: ready.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path),
            "The child did not stop after the dynamic-slice artifact was written and before SQLite evidence.")
        let experimentDigest = SHA256.hash(data: Data(experimentID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let criterionID = "output"
        let criterionDigest = SHA256.hash(data: Data(criterionID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let artifactURL = projectDirectory.appendingPathComponent(
            "Analysis/DynamicSlicing/\(experimentDigest)/\(criterionDigest).json")
        let orphanBytes = try Data(contentsOf: artifactURL)
        let orphan = try JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: orphanBytes)
        XCTAssertEqual(orphan.projectID, projectID)
        XCTAssertEqual(orphan.binarySHA256, "fixture-sha256")
        XCTAssertEqual(orphan.experimentID, experimentID)
        XCTAssertEqual(orphan.result.includedEventIDs, [criterionID])
        let durable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertFalse(durable.evidence.contains { $0.title == "动态切片已生成" })
        XCTAssertEqual(durable.orchestrationState?.actions.last?.status, .running)

        XCTAssertEqual(Darwin.kill(child.processIdentifier, SIGKILL), 0)
        child.waitUntilExit()
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let recoveredCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        XCTAssertEqual(recoveredCoordinator.selected?.orchestrationState?.actions.last?.status, .queued)
        let event = DynamicTraceEvent(id: criterionID, sequence: 1, imageRelativeOffset: "0x100",
            functionID: "render", reads: [], writes: ["sprite.visible"])
        let recovered = try recoveredCoordinator.dispatchDynamicSlice(projectID: projectID,
            experimentID: experimentID, sourceEvidenceID: observation.id, events: [event], edges: [],
            criterionEventID: criterionID, variable: "sprite.visible")
        XCTAssertEqual(recovered.kind, .derived)
        XCTAssertEqual(try Data(contentsOf: artifactURL), orphanBytes,
            "Restart must reuse the exact deterministic dynamic-slice artifact bytes.")

        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.evidence.filter { $0.id == recovered.id }.count, 1)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        let archive = projectDirectory.appendingPathComponent("dynamic-slice-sigkill.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory, outputURL: archive))
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let exportedPath = "export/causal-analysis/dynamic-slices/\(experimentDigest)/\(criterionDigest).json"
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, exportedPath])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        let exportedArtifact = try JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: exported.stdoutData)
        XCTAssertEqual(exportedArtifact.result, orphan.result)
        XCTAssertEqual(exportedArtifact.sourceEvidenceID, observation.id)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertFalse(listing.stdout.contains("fixture.macho"), "The marker file is never included in the research ZIP.")
    }

    func testDynamicSliceArtifactCrashFixtureChild() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let root = environment["REVO_SLICE_CRASH_ROOT"],
              let projectID = environment["REVO_SLICE_CRASH_PROJECT_ID"],
              let readyPath = environment["REVO_SLICE_CRASH_READY"] else {
            throw XCTSkip("Child-only dynamic-slice artifact crash fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        coordinator.dynamicSliceArtifactWrittenHook = {
            try? Data("dynamic-slice artifact is durable; waiting before SQLite evidence".utf8)
                .write(to: URL(fileURLWithPath: readyPath), options: .atomic)
            while true { Thread.sleep(forTimeInterval: 0.05) }
        }
        let event = DynamicTraceEvent(id: "output", sequence: 1, imageRelativeOffset: "0x100",
            functionID: "render", reads: [], writes: ["sprite.visible"])
        _ = try coordinator.dispatchDynamicSlice(projectID: projectID,
            experimentID: "dynamic-slice-sigkill-experiment", sourceEvidenceID: "dynamic-slice-sigkill-observed",
            events: [event], edges: [], criterionEventID: "output", variable: "sprite.visible")
        XCTFail("The child should stop after dynamic-slice artifact publication and before evidence persistence.")
    }
    #endif

}
