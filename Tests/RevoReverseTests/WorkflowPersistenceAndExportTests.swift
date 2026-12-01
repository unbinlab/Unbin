import XCTest
import CryptoKit
import Darwin
@testable import RevoReverse

extension WorkflowTests {
    func testGhidraEvidencePersistenceFailureRestoresDurableProjectAndRetries() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("GhidraEvidenceRetry-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "ghidra-evidence-retry"
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let binary = projectDirectory.appendingPathComponent("fixture")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binary)
        let facts = try StaticAnalyzer.inspect(binary)
        let original = GhidraResult(schemaVersion: 1, program: "owned Ghidra fixture",
            languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: false,
            functions: [GhidraFunction(name: "retry_entry", entryAddress: "0x100000000",
                imageRelativeOffset: "0x0", signature: "int retry_entry(void)", bodyBytes: 24,
                thunk: false, decompilationStatus: "decompiled", calledAddresses: [],
                pseudocode: "return 7;")], sha256: facts.sha256)
        let ghidraDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDirectory, withIntermediateDirectories: true)
        let resultURL = ghidraDirectory.appendingPathComponent("functions.json")
        let originalBytes = try JSONEncoder.revo.encode(original)
        try originalBytes.write(to: resultURL)

        var project = recoveryProject(state: .paused)
        project.id = projectID
        project.name = "Ghidra evidence retry"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.completedStages = ["文件识别", "执行环境评估"]
        project.evidence = []
        let store = ProjectStore(root: projectsRoot)
        try store.save(project)

        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_ghidra_evidence BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), 'Ghidra 函数恢复完成')>0 BEGIN SELECT RAISE(ABORT, 'fixture Ghidra evidence failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let suiteName = "GhidraEvidenceRetry-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let first = ResearchCoordinator(store: store, semanticDefaults: defaults)
        first.resume(projectID: projectID)
        for _ in 0..<400 {
            if first.projects.first(where: { $0.id == projectID })?.state == .failed,
               first.projects.first(where: { $0.id == projectID })?.stageDetail.contains("fixture Ghidra evidence failure") == true {
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        try await Task.sleep(for: .milliseconds(50))

        let failedLive = try XCTUnwrap(first.projects.first { $0.id == projectID })
        let failedDurable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertFalse(failedLive.evidence.contains { $0.title == "Ghidra 函数恢复完成" },
            "A failed project-record write must not leave unsaved successful Ghidra evidence visible.")
        XCTAssertFalse(failedLive.completedStages.contains("Ghidra 反编译"))
        XCTAssertEqual(failedLive.evidence.map(\.id), failedDurable.evidence.map(\.id))
        XCTAssertEqual(failedLive.state, failedDurable.state)
        XCTAssertTrue(failedDurable.evidence.contains { $0.title == "Ghidra 结果无法保存" })

        let removeTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_ghidra_evidence'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)

        let recoveredStore = ProjectStore(root: projectsRoot)
        let restored = ResearchCoordinator(store: recoveredStore, semanticDefaults: defaults)
        restored.resume(projectID: projectID)
        for _ in 0..<400 {
            if restored.projects.first(where: { $0.id == projectID })?.state == .completed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let recovered = try XCTUnwrap(restored.projects.first { $0.id == projectID })
        XCTAssertEqual(recovered.state, .completed, recovered.error ?? "Recovery did not complete.")
        XCTAssertEqual(recovered.evidence.filter { $0.title == "Ghidra 函数恢复完成" }.count, 1)
        XCTAssertFalse(recovered.evidence.contains { $0.title == "Ghidra 结果无法保存" },
            "A successful retry must retire the prior unresolved persistence warning.")
        XCTAssertNil(recovered.error, "A completed retry must not retain the transient SQLite failure.")
        XCTAssertEqual(try Data(contentsOf: resultURL), originalBytes,
            "Retry must reuse the hash-bound analysis already written before the SQLite failure.")
        let persisted = try XCTUnwrap(try recoveredStore.all().first { $0.id == projectID })
        XCTAssertEqual(persisted.evidence.map(\.id), recovered.evidence.map(\.id))
        XCTAssertEqual(persisted.state, .completed)

        await restored.exportSelected(projectID: projectID)
        let zipPath = try XCTUnwrap(restored.projects.first { $0.id == projectID }?.exportPath,
            restored.errorMessage ?? "ZIP export after Ghidra evidence recovery failed.")
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", zipPath])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
        let exportedEvidence = try ProcessRunner.run("/usr/bin/unzip", ["-p", zipPath, "export/evidence.json"])
        XCTAssertEqual(exportedEvidence.status, 0, exportedEvidence.stderr)
        let evidence = try JSONDecoder.revo.decode([Evidence].self, from: exportedEvidence.stdoutData)
        XCTAssertEqual(evidence.filter { $0.title == "Ghidra 函数恢复完成" }.count, 1)
    }

    func testGhidraFailureEvidencePersistenceStopsRoutingAndRecovers() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("GhidraFailureEvidenceRetry-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "ghidra-failure-evidence-retry"
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let binary = projectDirectory.appendingPathComponent("fixture")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binary)
        let facts = try StaticAnalyzer.inspect(binary)
        let analysis = GhidraResult(schemaVersion: 1, program: "owned failure recovery fixture",
            languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: false,
            functions: [GhidraFunction(name: "retry_entry", entryAddress: "0x100000000",
                imageRelativeOffset: "0x0", signature: "int retry_entry(void)", bodyBytes: 24,
                thunk: false, decompilationStatus: "decompiled", calledAddresses: [],
                pseudocode: "return 9;")], sha256: facts.sha256)
        let ghidraDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDirectory, withIntermediateDirectories: true)
        let resultURL = ghidraDirectory.appendingPathComponent("functions.json")
        let originalBytes = try JSONEncoder.revo.encode(analysis)
        try originalBytes.write(to: resultURL)

        var project = recoveryProject(state: .paused)
        project.id = projectID
        project.name = "Ghidra failure evidence retry"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.completedStages = ["文件识别", "执行环境评估"]
        project.evidence = []
        project.orchestrationState = nil
        let store = ProjectStore(root: projectsRoot)
        try store.save(project)

        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_ghidra_failure_evidence BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), 'Ghidra 分析未完成')>0 BEGIN SELECT RAISE(ABORT, 'fixture Ghidra failure evidence rejection'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let suiteName = "GhidraFailureEvidence-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let first = ResearchCoordinator(store: store, semanticDefaults: defaults)
        first.ghidraAnalysisFailureForTesting = NSError(domain: "FixtureGhidra", code: 7,
            userInfo: [NSLocalizedDescriptionKey: "fixture analysis failure"])
        first.resume(projectID: projectID)
        for _ in 0..<400 {
            if first.projects.first(where: { $0.id == projectID })?.state == .failed,
               first.projects.first(where: { $0.id == projectID })?.stageDetail.contains("Ghidra 分析失败记录无法保存") == true {
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        try await Task.sleep(for: .milliseconds(50))

        let failedLive = try XCTUnwrap(first.projects.first { $0.id == projectID })
        let failedDurable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(failedLive.state, .failed)
        XCTAssertEqual(failedLive.state, failedDurable.state)
        XCTAssertEqual(failedLive.evidence.map(\.id), failedDurable.evidence.map(\.id))
        XCTAssertFalse(failedLive.evidence.contains { $0.title == "Ghidra 分析未完成" })
        XCTAssertFalse(failedLive.completedStages.contains("Ghidra 分析阻断"))
        XCTAssertTrue(failedDurable.evidence.contains { $0.title == "Ghidra 阻断记录无法保存" })
        XCTAssertTrue(failedLive.orchestrationState?.actions.isEmpty ?? true,
            "Downstream Skills must not be dispatched after the failure record cannot be committed.")

        let removeTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_ghidra_failure_evidence'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)

        let recoveredStore = ProjectStore(root: projectsRoot)
        let restored = ResearchCoordinator(store: recoveredStore, semanticDefaults: defaults)
        restored.resume(projectID: projectID)
        for _ in 0..<400 {
            if restored.projects.first(where: { $0.id == projectID })?.state == .completed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let recovered = try XCTUnwrap(restored.projects.first { $0.id == projectID })
        XCTAssertEqual(recovered.state, .completed, recovered.error ?? "Ghidra recovery did not complete.")
        XCTAssertEqual(recovered.evidence.filter { $0.title == "Ghidra 函数恢复完成" }.count, 1)
        XCTAssertFalse(recovered.evidence.contains { $0.title == "Ghidra 阻断记录无法保存" })
        XCTAssertNil(recovered.error)
        XCTAssertEqual(try Data(contentsOf: resultURL), originalBytes)
        await restored.exportSelected(projectID: projectID)
        let zipPath = try XCTUnwrap(restored.projects.first { $0.id == projectID }?.exportPath,
            restored.errorMessage ?? "ZIP export after Ghidra failure recovery failed.")
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", zipPath])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
    }

    func testRejectedStageTransitionDoesNotPersistUnsavedStage() async throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("StageWriteFailure-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects")
        let directory = root.appendingPathComponent("fixture")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let binary = directory.appendingPathComponent("true")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binary)
        var project = recoveryProject(state: .paused)
        project.id = "fixture"
        project.sourcePath = binary.path
        project.facts = try StaticAnalyzer.inspect(binary)
        project.completedStages = []
        project.stage = "准备分析"
        let store = ProjectStore(root: root)
        try store.save(project)
        let db = scratch.appendingPathComponent("projects.sqlite")
        let trigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER reject_stage BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '检查本机可用的隔离执行')>0 BEGIN SELECT RAISE(ABORT, 'stage write rejected'); END\"); c.commit()"
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/python3", ["-c", trigger, db.path]).status, 0)
        let coordinator = ResearchCoordinator(store: store)
        coordinator.resume(projectID: project.id)
        for _ in 0..<300 {
            if coordinator.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        let live = try XCTUnwrap(coordinator.selected)
        let durable = try XCTUnwrap(try store.all().first)
        XCTAssertEqual(live.state, .failed)
        XCTAssertEqual(live.stage, "准备分析")
        XCTAssertEqual(durable.stage, "准备分析")
        XCTAssertFalse(live.completedStages.contains("执行环境评估"))
        XCTAssertTrue(coordinator.errorMessage?.contains("stage write rejected") == true)
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/python3", ["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER reject_stage'); c.commit()", db.path]).status, 0)
        let analysisDirectory = directory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: analysisDirectory, withIntermediateDirectories: true)
        let resultURL = analysisDirectory.appendingPathComponent("functions.json")
        let resultBytes = try JSONEncoder.revo.encode(GhidraResult(schemaVersion: 1,
            program: "owned stage recovery fixture", languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default", truncated: false,
            functions: [GhidraFunction(name: "stage_entry", entryAddress: "0x100000000",
                imageRelativeOffset: "0x0", signature: "int stage_entry(void)", bodyBytes: 20,
                thunk: false, decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return 5;")],
            sha256: try XCTUnwrap(project.facts?.sha256)))
        try resultBytes.write(to: resultURL)
        let suiteName = "StageRecovery-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let recovered = ResearchCoordinator(store: ProjectStore(root: root), semanticDefaults: defaults)
        XCTAssertEqual(recovered.selected?.state, .paused)
        recovered.resume(projectID: project.id)
        for _ in 0..<400 {
            if recovered.selected?.state == .completed || recovered.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertEqual(recovered.selected?.state, .completed, recovered.selected?.error ?? "Recovery failed")
        XCTAssertEqual(recovered.selected?.completedStages.filter { $0 == "执行环境评估" }.count, 1)
        XCTAssertEqual(try Data(contentsOf: resultURL), resultBytes)
        await recovered.exportSelected(projectID: project.id)
        let zip = try XCTUnwrap(recovered.selected?.exportPath, recovered.errorMessage ?? "ZIP export failed")
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/unzip", ["-t", zip]).status, 0)
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", zip, "export/static-analysis/ghidra/functions.json"])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        XCTAssertEqual(exported.stdoutData, resultBytes)
    }

    func testExecutionAssessmentWriteFailureStopsWithoutUnsavedStage() async throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("AssessmentWriteFailure-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects")
        let directory = root.appendingPathComponent("fixture")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let binary = directory.appendingPathComponent("true")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binary)
        var project = recoveryProject(state: .paused)
        project.id = "fixture"
        project.sourcePath = binary.path
        project.facts = try StaticAnalyzer.inspect(binary)
        project.completedStages = []
        project.evidence = []
        let store = ProjectStore(root: root)
        try store.save(project)
        let db = scratch.appendingPathComponent("projects.sqlite")
        let trigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER reject_assessment BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '执行环境评估')>0 BEGIN SELECT RAISE(ABORT, 'assessment write rejected'); END\"); c.commit()"
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/python3", ["-c", trigger, db.path]).status, 0)
        let coordinator = ResearchCoordinator(store: store)
        coordinator.resume(projectID: project.id)
        for _ in 0..<300 {
            if coordinator.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        let live = try XCTUnwrap(coordinator.selected)
        let durable = try XCTUnwrap(try store.all().first)
        XCTAssertEqual(live.state, .failed)
        XCTAssertFalse(live.completedStages.contains("执行环境评估"))
        XCTAssertFalse(durable.completedStages.contains("执行环境评估"))
        XCTAssertFalse(live.evidence.contains { $0.title == "检测到 Ghidra 静态分析环境" || $0.title == "Ghidra 静态分析环境不可用" })
        XCTAssertTrue(coordinator.errorMessage?.contains("assessment write rejected") == true)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("Analysis/Ghidra/functions.json").path))
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/python3", ["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER reject_assessment'); c.commit()", db.path]).status, 0)
        let suiteName = "AssessmentRecovery-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let analysisDirectory = directory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: analysisDirectory, withIntermediateDirectories: true)
        let resultURL = analysisDirectory.appendingPathComponent("functions.json")
        let resultBytes = try JSONEncoder.revo.encode(GhidraResult(schemaVersion: 1,
            program: "owned assessment fixture", languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default", truncated: false,
            functions: [GhidraFunction(name: "assessment_entry", entryAddress: "0x100000000",
                imageRelativeOffset: "0x0", signature: "int assessment_entry(void)", bodyBytes: 20,
                thunk: false, decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return 4;")],
            sha256: try XCTUnwrap(project.facts?.sha256)))
        try resultBytes.write(to: resultURL)
        let recovered = ResearchCoordinator(store: ProjectStore(root: root), semanticDefaults: defaults)
        XCTAssertEqual(recovered.selected?.state, .paused)
        XCTAssertFalse(recovered.selected?.completedStages.contains("执行环境评估") == true)
        recovered.resume(projectID: project.id)
        for _ in 0..<400 {
            if recovered.selected?.state == .completed || recovered.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let finished = try XCTUnwrap(recovered.selected)
        XCTAssertEqual(finished.state, .completed, finished.error ?? "Recovery failed")
        XCTAssertEqual(finished.completedStages.filter { $0 == "执行环境评估" }.count, 1)
        XCTAssertEqual(finished.evidence.filter { $0.title == "检测到 Ghidra 静态分析环境" || $0.title == "Ghidra 静态分析环境不可用" }.count, 1)
        XCTAssertEqual(try Data(contentsOf: resultURL), resultBytes)
        await recovered.exportSelected(projectID: project.id)
        let zip = try XCTUnwrap(recovered.selected?.exportPath, recovered.errorMessage ?? "ZIP export failed")
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/unzip", ["-t", zip]).status, 0)
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", zip, "export/static-analysis/ghidra/functions.json"])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        XCTAssertEqual(exported.stdoutData, resultBytes)
    }

    func testImportedProjectIntakeWriteFailureCanResumeThroughZIP() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("ImportedIntakeWriteRetry-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: projectsRoot)
        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_import_intake BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), 'mach-o-metadata 文件检查完成')>0 BEGIN SELECT RAISE(ABORT, 'fixture imported intake write failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let suiteName = "ImportedIntakeWriteRetry-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let importing = ResearchCoordinator(store: store, semanticDefaults: defaults)
        importing.importFile(URL(fileURLWithPath: "/usr/bin/true"))
        for _ in 0..<400 {
            if !importing.isImporting { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let firstProject = try XCTUnwrap(importing.selected)
        XCTAssertNil(firstProject.facts)
        XCTAssertEqual(firstProject.state, .failed)
        XCTAssertNil(try store.all().first?.facts)
        XCTAssertTrue(firstProject.evidence.contains { $0.title == "文件检查结果无法保存" })

        let binary = URL(fileURLWithPath: firstProject.sourcePath)
        let facts = try StaticAnalyzer.inspect(binary)
        let projectDirectory = binary.deletingLastPathComponent()
        let ghidraDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDirectory, withIntermediateDirectories: true)
        let resultURL = ghidraDirectory.appendingPathComponent("functions.json")
        let originalBytes = try JSONEncoder.revo.encode(GhidraResult(schemaVersion: 1,
            program: "owned imported recovery fixture", languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default", truncated: false,
            functions: [GhidraFunction(name: "import_retry_entry", entryAddress: "0x100000000",
                imageRelativeOffset: "0x0", signature: "int import_retry_entry(void)", bodyBytes: 20,
                thunk: false, decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return 6;")],
            sha256: facts.sha256))
        try originalBytes.write(to: resultURL)

        let removeTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_import_intake'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        let restoredStore = ProjectStore(root: projectsRoot)
        let restored = ResearchCoordinator(store: restoredStore, semanticDefaults: defaults)
        restored.resume(projectID: firstProject.id)
        for _ in 0..<400 {
            if restored.projects.first(where: { $0.id == firstProject.id })?.state == .completed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let recovered = try XCTUnwrap(restored.projects.first { $0.id == firstProject.id })
        XCTAssertEqual(recovered.state, .completed, recovered.error ?? "Imported Intake recovery did not complete.")
        XCTAssertEqual(recovered.facts?.sha256, facts.sha256)
        XCTAssertEqual(recovered.evidence.filter { $0.title == "mach-o-metadata 文件检查完成" }.count, 1)
        XCTAssertFalse(recovered.evidence.contains { $0.title == "文件检查结果无法保存" })
        XCTAssertEqual(recovered.evidence.filter { $0.title == "文件已导入" }.count, 1)
        XCTAssertEqual(try Data(contentsOf: resultURL), originalBytes)
        await restored.exportSelected(projectID: firstProject.id)
        let zipPath = try XCTUnwrap(restored.projects.first { $0.id == firstProject.id }?.exportPath,
            restored.errorMessage ?? "ZIP export after imported Intake recovery failed.")
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", zipPath])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
    }

    func testIntakeEvidencePersistenceFailureRestoresAndRetriesBeforeAnalysis() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("IntakeEvidenceRetry-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "intake-evidence-retry"
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let binary = projectDirectory.appendingPathComponent("fixture")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binary)
        let facts = try StaticAnalyzer.inspect(binary)
        let ghidraDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDirectory, withIntermediateDirectories: true)
        let resultURL = ghidraDirectory.appendingPathComponent("functions.json")
        let originalBytes = try JSONEncoder.revo.encode(GhidraResult(schemaVersion: 1,
            program: "owned intake retry fixture", languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default", truncated: false,
            functions: [GhidraFunction(name: "intake_retry_entry", entryAddress: "0x100000000",
                imageRelativeOffset: "0x0", signature: "int intake_retry_entry(void)", bodyBytes: 20,
                thunk: false, decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return 3;")],
            sha256: facts.sha256))
        try originalBytes.write(to: resultURL)

        var project = recoveryProject(state: .paused)
        project.id = projectID
        project.name = "Intake evidence retry"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = nil
        project.completedStages = []
        project.evidence = []
        project.orchestrationState = nil
        let store = ProjectStore(root: projectsRoot)
        try store.save(project)

        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_intake_evidence BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), 'mach-o-metadata 文件检查完成')>0 BEGIN SELECT RAISE(ABORT, 'fixture intake evidence failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let suiteName = "IntakeEvidenceRetry-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let first = ResearchCoordinator(store: store, semanticDefaults: defaults)
        first.resume(projectID: projectID)
        for _ in 0..<400 {
            if first.projects.first(where: { $0.id == projectID })?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        try await Task.sleep(for: .milliseconds(50))

        let failedLive = try XCTUnwrap(first.projects.first { $0.id == projectID })
        let failedDurable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertNil(failedLive.facts,
            "Uncommitted intake facts must not remain visible when their evidence write fails.")
        XCTAssertNil(failedDurable.facts)
        XCTAssertFalse(failedLive.evidence.contains { $0.title == "mach-o-metadata 文件检查完成" })
        XCTAssertEqual(failedLive.state, .failed)
        XCTAssertEqual(failedLive.state, failedDurable.state)
        XCTAssertEqual(failedLive.evidence.map(\.id), failedDurable.evidence.map(\.id))
        XCTAssertTrue(failedDurable.evidence.contains { $0.title == "文件检查结果无法保存" })
        XCTAssertFalse(failedLive.completedStages.contains("Ghidra 反编译"))
        XCTAssertTrue(failedLive.orchestrationState?.actions.isEmpty ?? true)

        let removeTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_intake_evidence'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)

        let recoveredStore = ProjectStore(root: projectsRoot)
        let restored = ResearchCoordinator(store: recoveredStore, semanticDefaults: defaults)
        restored.resume(projectID: projectID)
        for _ in 0..<400 {
            if restored.projects.first(where: { $0.id == projectID })?.state == .completed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let recovered = try XCTUnwrap(restored.projects.first { $0.id == projectID })
        XCTAssertEqual(recovered.state, .completed, recovered.error ?? "Intake recovery did not complete.")
        XCTAssertEqual(recovered.facts?.sha256, facts.sha256)
        XCTAssertEqual(recovered.evidence.filter { $0.title == "mach-o-metadata 文件检查完成" }.count, 1)
        XCTAssertFalse(recovered.evidence.contains { $0.title == "文件检查结果无法保存" })
        XCTAssertNil(recovered.error)
        XCTAssertEqual(try Data(contentsOf: resultURL), originalBytes)
        await restored.exportSelected(projectID: projectID)
        let zipPath = try XCTUnwrap(restored.projects.first { $0.id == projectID }?.exportPath,
            restored.errorMessage ?? "ZIP export after intake recovery failed.")
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", zipPath])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
    }

    func testResearchCompletionStateWriteFailureRestoresAndRetriesWithoutDuplicates() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("ResearchCompletionWriteRetry-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "research-completion-write-retry"
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let binary = projectDirectory.appendingPathComponent("fixture")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binary)
        let facts = try StaticAnalyzer.inspect(binary)
        let ghidraDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDirectory, withIntermediateDirectories: true)
        let analysis = GhidraResult(schemaVersion: 1, program: "owned completion fixture",
            languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: false,
            functions: [GhidraFunction(name: "completion_entry", entryAddress: "0x100000000",
                imageRelativeOffset: "0x0", signature: "int completion_entry(void)", bodyBytes: 20,
                thunk: false, decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return 4;")],
            sha256: facts.sha256)
        let resultURL = ghidraDirectory.appendingPathComponent("functions.json")
        try JSONEncoder.revo.encode(analysis).write(to: resultURL)
        let ghidraEvidence = Evidence(id: "completion-ghidra-\(projectID)", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Authored hash-bound fixture.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .paused)
        project.id = projectID
        project.name = "Research completion persistence retry"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.completedStages = ["文件识别", "执行环境评估", "Ghidra 反编译", "函数优先级"]
        project.evidence = [ghidraEvidence]
        project.orchestrationState = nil
        let store = ProjectStore(root: projectsRoot)
        try store.save(project)

        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_research_completion BEFORE UPDATE ON projects WHEN NEW.state='completed' BEGIN SELECT RAISE(ABORT, 'fixture final completion failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let suiteName = "ResearchCompletionRetry-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let first = ResearchCoordinator(store: store, semanticDefaults: defaults)
        first.resume(projectID: projectID)
        for _ in 0..<400 {
            if first.projects.first(where: { $0.id == projectID })?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        try await Task.sleep(for: .milliseconds(50))
        let failedLive = try XCTUnwrap(first.projects.first { $0.id == projectID })
        let failedDurable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(failedLive.state, .failed)
        XCTAssertEqual(failedLive.state, failedDurable.state)
        XCTAssertEqual(failedLive.evidence.map(\.id), failedDurable.evidence.map(\.id))
        XCTAssertTrue(failedDurable.evidence.contains { $0.title == "研究完成状态无法保存" })
        XCTAssertEqual(failedLive.evidence.filter { $0.title == "Ghidra 函数恢复完成" }.count, 1)
        XCTAssertEqual(failedLive.evidence.filter { $0.title == "静态调用图已建立" }.count, 1)

        let removeTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_research_completion'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        let restored = ResearchCoordinator(store: ProjectStore(root: projectsRoot), semanticDefaults: defaults)
        restored.resume(projectID: projectID)
        for _ in 0..<400 {
            if restored.projects.first(where: { $0.id == projectID })?.state == .completed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let recovered = try XCTUnwrap(restored.projects.first { $0.id == projectID })
        XCTAssertEqual(recovered.state, .completed, recovered.error ?? "Terminal state recovery failed.")
        XCTAssertNil(recovered.error)
        XCTAssertFalse(recovered.evidence.contains { $0.title == "研究完成状态无法保存" })
        XCTAssertEqual(recovered.evidence.filter { $0.title == "Ghidra 函数恢复完成" }.count, 1)
        XCTAssertEqual(recovered.evidence.filter { $0.title == "静态调用图已建立" }.count, 1)
        await restored.exportSelected(projectID: projectID)
        let zipPath = try XCTUnwrap(restored.projects.first { $0.id == projectID }?.exportPath,
            restored.errorMessage ?? "ZIP export after terminal-state recovery failed.")
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", zipPath])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
    }

    func testPausedCancellationWriteFailureKeepsRetryableState() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("CancelWriteRetry-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: projectsRoot)
        var project = recoveryProject(state: .paused)
        project.evidence = []
        try store.save(project)
        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_cancel_state BEFORE UPDATE ON projects WHEN NEW.state='cancelled' BEGIN SELECT RAISE(ABORT, 'fixture cancel state rejection'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let coordinator = ResearchCoordinator(store: store)
        coordinator.cancel()
        let rejected = try XCTUnwrap(coordinator.selected)
        XCTAssertEqual(rejected.state, .paused,
            "A rejected cancellation must not make the in-memory project look failed or cancelled.")
        let rejectedDurable = try XCTUnwrap(try store.all().first)
        XCTAssertEqual(rejectedDurable.state, .paused)
        XCTAssertEqual(rejected.evidence.map(\.id), rejectedDurable.evidence.map(\.id))
        XCTAssertTrue(rejected.evidence.contains { $0.title == "取消状态无法保存" })
        XCTAssertTrue(coordinator.errorMessage?.contains("fixture cancel state rejection") == true)

        let removeTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_cancel_state'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        coordinator.cancel()
        XCTAssertEqual(coordinator.selected?.state, .cancelled)
        XCTAssertEqual(try store.all().first?.state, .cancelled)
        XCTAssertFalse(coordinator.selected?.evidence.contains { $0.title == "取消状态无法保存" } == true)
    }

    func testRunningCancellationWriteFailureFallsBackToPausedAndCanRetry() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RunningCancelWriteRetry-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: projectsRoot)
        var project = recoveryProject(state: .queued)
        project.evidence = []
        try store.save(project)
        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_running_cancel BEFORE UPDATE ON projects WHEN NEW.state='cancelled' BEGIN SELECT RAISE(ABORT, 'fixture running cancel rejection'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let coordinator = ResearchCoordinator(store: store)
        coordinator.startSelected()
        coordinator.cancel()
        for _ in 0..<200 {
            if coordinator.selected?.state == .paused,
               coordinator.selected?.evidence.contains(where: { $0.title == "取消状态无法保存" }) == true { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        try await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(coordinator.selected?.state, .paused)
        XCTAssertEqual(try store.all().first?.state, .paused)
        XCTAssertTrue(coordinator.selected?.evidence.contains { $0.title == "取消状态无法保存" } == true)
        XCTAssertTrue(coordinator.errorMessage?.contains("fixture running cancel rejection") == true)

        let removeTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_running_cancel'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        coordinator.cancel()
        XCTAssertEqual(coordinator.selected?.state, .cancelled)
        XCTAssertEqual(try store.all().first?.state, .cancelled)
    }

    func testResumeStateWriteFailureLeavesProjectRetryable() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("ResumeWriteRetry-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: projectsRoot)
        try store.save(recoveryProject(state: .paused))
        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_resume_state BEFORE UPDATE ON projects WHEN NEW.state='running' BEGIN SELECT RAISE(ABORT, 'fixture resume state rejection'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let coordinator = ResearchCoordinator(store: store)
        coordinator.resumeSelected()
        XCTAssertEqual(coordinator.selected?.state, .paused)
        XCTAssertEqual(try store.all().first?.state, .paused)
        XCTAssertTrue(coordinator.errorMessage?.contains("fixture resume state rejection") == true)

        let removeTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_resume_state'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        coordinator.resumeSelected()
        for _ in 0..<400 {
            if coordinator.selected?.state == .completed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertEqual(coordinator.selected?.state, .completed, coordinator.selected?.error ?? "Resume retry did not complete.")
        XCTAssertEqual(try store.all().first?.state, .completed)
    }

    func testPauseStateWriteFailureStopsWorkerAndRecovers() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("PauseWriteRecovery-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: projectsRoot)
        var project = recoveryProject(state: .queued)
        project.evidence = []
        try store.save(project)
        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_pause_state BEFORE UPDATE ON projects WHEN NEW.state='paused' BEGIN SELECT RAISE(ABORT, 'fixture pause state rejection'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let suiteName = "PauseWriteRecovery-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let coordinator = ResearchCoordinator(store: store, semanticDefaults: defaults)
        coordinator.startSelected()
        coordinator.pause()
        for _ in 0..<200 {
            if coordinator.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let failedLive = try XCTUnwrap(coordinator.selected)
        let failedDurable = try XCTUnwrap(try store.all().first)
        XCTAssertEqual(failedLive.state, .failed)
        XCTAssertEqual(failedLive.state, failedDurable.state)
        XCTAssertEqual(failedLive.evidence.map(\.id), failedDurable.evidence.map(\.id))
        XCTAssertTrue(failedLive.evidence.contains { $0.title == "暂停状态无法保存" })
        XCTAssertTrue(coordinator.errorMessage?.contains("fixture pause state rejection") == true)

        let removeTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_pause_state'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        coordinator.resumeSelected()
        for _ in 0..<400 {
            if coordinator.selected?.state == .completed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertEqual(coordinator.selected?.state, .completed, coordinator.selected?.error ?? "Pause failure recovery did not complete.")
        XCTAssertFalse(coordinator.selected?.evidence.contains { $0.title == "暂停状态无法保存" } == true)
        XCTAssertEqual(try store.all().first?.state, .completed)
    }

    func testFunctionPrioritizationRetriesAfterTransientEvidencePersistenceFailure() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("FunctionPriorityRetry-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "function-priority-retry"
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)

        let binary = projectDirectory.appendingPathComponent("fixture")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binary)
        let facts = try StaticAnalyzer.inspect(binary)
        let functions = [
            GhidraFunction(name: "fixture_entry", entryAddress: "0x100000000", imageRelativeOffset: "0x0",
                signature: "int fixture_entry(void)", bodyBytes: 32, thunk: false,
                decompilationStatus: "decompiled", calledAddresses: ["0x100000020"],
                pseudocode: "return fixture_helper();"),
            GhidraFunction(name: "fixture_helper", entryAddress: "0x100000020", imageRelativeOffset: "0x20",
                signature: "int fixture_helper(void)", bodyBytes: 16, thunk: false,
                decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return 1;")
        ]
        let analysis = GhidraResult(schemaVersion: 1, program: "owned fixture", languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default", truncated: false, functions: functions, sha256: facts.sha256)
        let ghidraDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDirectory, withIntermediateDirectories: true)
        try JSONEncoder.revo.encode(analysis).write(to: ghidraDirectory.appendingPathComponent("functions.json"))

        var project = recoveryProject(state: .paused)
        project.id = projectID
        project.name = "Function priority retry"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.completedStages = ["文件识别", "执行环境评估", "Ghidra 反编译"]
        project.evidence = [Evidence(id: "function-priority-ghidra", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned fixture; Binary SHA-256: \(facts.sha256)",
            source: "Ghidra fixture", provenance: EvidenceProvenance(projectID: projectID,
                binarySHA256: facts.sha256, imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))]
        let store = ProjectStore(root: projectsRoot)
        try store.save(project)

        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_function_priority_evidence BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '函数检查顺序已生成')>0 BEGIN SELECT RAISE(ABORT, 'fixture function-priority evidence failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let suiteName = "FunctionPriorityRetry-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let first = ResearchCoordinator(store: store, semanticDefaults: defaults)
        first.resume(projectID: projectID)
        for _ in 0..<400 {
            if first.projects.first(where: { $0.id == projectID })?.state == .completed { break }
            try await Task.sleep(for: .milliseconds(25))
        }

        let signalID = "function-priority-\(facts.sha256)"
        let firstProject = try XCTUnwrap(first.projects.first { $0.id == projectID })
        XCTAssertEqual(firstProject.state, .completed, firstProject.error ?? "Initial workflow did not settle.")
        XCTAssertFalse(firstProject.evidence.contains { $0.title == "函数检查顺序已生成" })
        XCTAssertTrue(firstProject.evidence.contains { $0.title == "函数优先级 Skill 未完成" })
        XCTAssertEqual(firstProject.orchestrationState?.actions.first(where: {
            $0.evidenceID == signalID && $0.skill == .functionPrioritization
        })?.status, .blocked)
        let persistedFailure = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(persistedFailure.evidence.map(\.id), firstProject.evidence.map(\.id))
        XCTAssertEqual(persistedFailure.orchestrationState?.actions.first(where: {
            $0.evidenceID == signalID && $0.skill == .functionPrioritization
        })?.status, .blocked)
        let actionsStartedBeforeRetry = try XCTUnwrap(persistedFailure.orchestrationState?.actionsStarted)

        let removeTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_function_priority_evidence'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)

        let restored = ResearchCoordinator(store: ProjectStore(root: projectsRoot), semanticDefaults: defaults)
        restored.resume(projectID: projectID)
        for _ in 0..<400 {
            if restored.projects.first(where: { $0.id == projectID })?.state == .completed,
               restored.projects.first(where: { $0.id == projectID })?.evidence.contains(where: {
                   $0.title == "函数检查顺序已生成"
               }) == true { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let recovered = try XCTUnwrap(restored.projects.first { $0.id == projectID })
        XCTAssertEqual(recovered.state, .completed, recovered.error ?? "Retry workflow did not settle.")
        XCTAssertEqual(recovered.evidence.filter { $0.title == "函数检查顺序已生成" }.count, 1)
        XCTAssertEqual(recovered.evidence.filter { $0.title == "函数优先级 Skill 未完成" }.count, 1,
            "The unresolved record preserves the failed attempt as history after the retry succeeds.")
        XCTAssertEqual(recovered.orchestrationState?.actions.filter {
            $0.evidenceID == signalID && $0.skill == .functionPrioritization
        }.count, 1, "Retry should reuse the persisted route rather than duplicate the action.")
        XCTAssertEqual(recovered.orchestrationState?.actions.first(where: {
            $0.evidenceID == signalID && $0.skill == .functionPrioritization
        })?.status, .completed)
        XCTAssertEqual(recovered.orchestrationState?.actionsStarted, actionsStartedBeforeRetry + 1,
            "A successful retry must consume exactly one additional persisted action start.")

        await restored.exportSelected(projectID: projectID)
        let zipPath = try XCTUnwrap(restored.projects.first { $0.id == projectID }?.exportPath,
            restored.errorMessage ?? "ZIP export after route recovery failed.")
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", zipPath])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
        let exportedEvidence = try ProcessRunner.run("/usr/bin/unzip", ["-p", zipPath, "export/evidence.json"])
        XCTAssertEqual(exportedEvidence.status, 0, exportedEvidence.stderr)
        let evidence = try JSONDecoder.revo.decode([Evidence].self, from: exportedEvidence.stdoutData)
        XCTAssertEqual(evidence.filter { $0.title == "函数检查顺序已生成" }.count, 1)
    }

    func testIPAStudyPersistsAndExportsReadableZip() async throws {
        guard let path = ProcessInfo.processInfo.environment["REVO_TEST_IPA"] else {
            throw XCTSkip("Set REVO_TEST_IPA to a locally authorized IPA fixture.")
        }
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2/JDK 25 are required for the real TTFUR benchmark.")
        }
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoWorkflow-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let store = ProjectStore(root: scratch.appendingPathComponent("Projects", isDirectory: true))
        let coordinator = ResearchCoordinator(store: store)
        coordinator.importFile(URL(fileURLWithPath: path))

        for _ in 0..<200 {
            if coordinator.selected?.facts != nil { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertEqual(coordinator.selected?.state, .queued)
        XCTAssertEqual(coordinator.selected?.facts?.format, "iOS 应用归档")
        XCTAssertTrue(coordinator.selected?.completedStages.contains("Skill：ipa-intake") == true)
        let intakeEvidence = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "ipa-intake 文件检查完成" })
        XCTAssertEqual(intakeEvidence.kind, .derived)
        XCTAssertEqual(intakeEvidence.provenance?.tool, "ipa-intake")
        XCTAssertEqual(intakeEvidence.provenance?.toolVersion, "0.1.0")
        XCTAssertEqual(intakeEvidence.provenance?.binarySHA256, coordinator.selected?.facts?.sha256)
        XCTAssertTrue(coordinator.selected?.completedStages.contains("Skill：objc-metadata-recovery") == true)
        let objectiveCEvidence = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "Objective-C 元数据恢复完成" })
        XCTAssertEqual(objectiveCEvidence.provenance?.tool, "objc-metadata-recovery")
        XCTAssertEqual(objectiveCEvidence.provenance?.relatedEvidenceIDs, [intakeEvidence.id])
        XCTAssertTrue(objectiveCEvidence.detail.contains("4 个类"))
        XCTAssertTrue(coordinator.selected?.completedStages.contains("Skill：resource-discovery") == true)
        let resourceEvidence = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "IPA 资源发现完成" })
        XCTAssertEqual(resourceEvidence.kind, .derived)
        XCTAssertEqual(resourceEvidence.provenance?.tool, "resource-discovery")
        XCTAssertEqual(resourceEvidence.provenance?.binarySHA256, coordinator.selected?.facts?.sha256)
        XCTAssertEqual(resourceEvidence.provenance?.relatedEvidenceIDs, [intakeEvidence.id])
        XCTAssertTrue(resourceEvidence.detail.contains("清单 SHA-256"))
        XCTAssertTrue(coordinator.selected?.completedStages.contains("Skill：binary-architecture-detection") == true)
        let architectureEvidence = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "二进制架构路线已识别" })
        XCTAssertEqual(architectureEvidence.kind, .derived)
        XCTAssertEqual(architectureEvidence.provenance?.tool, "binary-architecture-detection")
        XCTAssertEqual(architectureEvidence.provenance?.binarySHA256, coordinator.selected?.facts?.sha256)
        XCTAssertEqual(architectureEvidence.provenance?.relatedEvidenceIDs, [intakeEvidence.id])
        XCTAssertTrue(architectureEvidence.detail.contains("iOS 应用归档"))
        XCTAssertTrue(architectureEvidence.detail.contains("未执行应用"))

        // Model a previously observed runtime result that is queued for a different Engine 6 Skill.
        // The current static workflow must not accidentally claim it while routing function priority.
        var seededProject = try XCTUnwrap(coordinator.selected)
        let pendingSliceSignal = ResearchSignal(id: "fixture-pending-slice",
            kind: .causalOutputObserved, evidenceKind: .observed,
            detail: "A prior controlled experiment supplied a causal output for the fixture.")
        var seededOrchestrator = try ResearchOrchestrator()
        seededOrchestrator.route([pendingSliceSignal])
        seededProject.orchestrationState = seededOrchestrator.state
        try store.save(seededProject)
        if let seededIndex = coordinator.projects.firstIndex(where: { $0.id == seededProject.id }) {
            coordinator.projects[seededIndex] = seededProject
        }

        let analysisStartedAt = ProcessInfo.processInfo.systemUptime
        coordinator.startSelected()
        var ttfurSeconds: TimeInterval?
        for _ in 0..<1_800 {
            if coordinator.selected?.evidence.contains(where: { $0.title == "Ghidra 函数恢复完成" }) == true {
                ttfurSeconds = ProcessInfo.processInfo.systemUptime - analysisStartedAt
                break
            }
            if coordinator.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        let measuredTTFUR = try XCTUnwrap(ttfurSeconds,
            "The workflow did not produce a real Ghidra result to measure; state: \(coordinator.selected?.state.rawValue ?? "missing")")
        let measuredBytes = coordinator.selected?.facts?.bytes ?? 0
        let inputHash = coordinator.selected?.facts?.sha256 ?? "missing"
        let binaryHash = coordinator.selected?.evidence.first(where: { $0.title == "Ghidra 函数恢复完成" })?
            .provenance?.binarySHA256 ?? "missing"
        print(String(format: "PERF-TTFUR seconds=%.3f input_bytes=%lld input_sha256=%@ executable_sha256=%@ milestone=Ghidra-functions",
            measuredTTFUR, measuredBytes, inputHash, binaryHash))
        XCTAssertLessThan(measuredTTFUR, 180, "TTFUR target for this fixture is under three minutes.")
        // A cold Ghidra headless run can exceed ten seconds; do not export while it is still writing.
        for _ in 0..<1_800 {
            if coordinator.selected?.state == .completed { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        XCTAssertEqual(coordinator.selected?.state, .completed)
        XCTAssertEqual(try store.all().count, 1)
        let routed = try XCTUnwrap(coordinator.selected?.orchestrationState)
        XCTAssertTrue(routed.actions.contains { $0.skill == .functionPrioritization && $0.status == .completed })
        XCTAssertEqual(routed.actions.first(where: { $0.evidenceID == "fixture-pending-slice" })?.status, .queued,
            "Function-prioritization routing must leave unrelated Engine 3 work queued, not claim it without execution.")
        XCTAssertFalse(routed.actions.contains { $0.status == .running },
            "The completed IPA workflow must not persist an orphaned running action.")
        XCTAssertTrue(coordinator.selected?.completedStages.contains("函数优先级") == true)
        let priority = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "函数检查顺序已生成" })
        XCTAssertEqual(priority.kind, .derived)
        XCTAssertEqual(priority.provenance?.binarySHA256,
                       coordinator.selected?.evidence.first { $0.title == "Ghidra 函数恢复完成" }?.provenance?.binarySHA256)
        let ghidraEvidence = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "Ghidra 函数恢复完成" })
        XCTAssertTrue(ghidraEvidence.source.contains("SkillExecutor / ghidra-function-recovery v0.1.0"))
        XCTAssertEqual(ghidraEvidence.provenance?.toolVersion, "12.2")
        let functionPriority = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "函数复核优先级" })
        XCTAssertEqual(functionPriority.kind, .derived)
        XCTAssertNotNil(functionPriority.provenance?.imageRelativeOffset)
        XCTAssertEqual(functionPriority.provenance?.relatedEvidenceIDs.count, 1)

        let exportTask = Task { await coordinator.exportSelected(projectID: coordinator.selected?.id) }
        var observedExportInProgress = false
        for _ in 0..<100 {
            if coordinator.isExporting {
                observedExportInProgress = true
                break
            }
            try await Task.sleep(for: .milliseconds(1))
        }
        XCTAssertTrue(observedExportInProgress, "The main actor should remain responsive while ZIP work runs off-thread.")
        await exportTask.value
        XCTAssertFalse(coordinator.isExporting)
        let zipPath = try XCTUnwrap(coordinator.selected?.exportPath, coordinator.errorMessage ?? "ZIP export path was not saved")
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", zipPath])
        XCTAssertEqual(listing.status, 0)
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", zipPath])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
        XCTAssertTrue(listing.stdout.contains("START_HERE.html"))
        XCTAssertTrue(listing.stdout.contains("binary-info.json"))
        XCTAssertTrue(listing.stdout.contains("evidence.json"))
        XCTAssertTrue(listing.stdout.contains("evidence/provenance.json"))
        XCTAssertTrue(listing.stdout.contains("orchestration.json"))
        XCTAssertTrue(listing.stdout.contains("reports/limitations.md"))
        XCTAssertTrue(listing.stdout.contains("analysis-status.json"))
        XCTAssertFalse(listing.stdout.lowercased().contains(".ipa")) // The original package is not distributed in the results archive.
        XCTAssertFalse(listing.stdout.contains("Payload/"))
        XCTAssertFalse(listing.stdout.contains("main-executable"))
        XCTAssertFalse(listing.stdout.contains("__MACOSX"))
        let schedulerOutput = try ProcessRunner.run("/usr/bin/unzip", ["-p", zipPath, "export/orchestration.json"])
        let schedulerExport = try XCTUnwrap(JSONDecoder.revo.decode(OrchestrationExportFixture.self, from: schedulerOutput.stdoutData))
        XCTAssertEqual(schedulerExport.status, "PERSISTED")
        XCTAssertTrue(schedulerExport.actionStatuses.contains { $0.skill == "functionPrioritization" && $0.status == "completed" })
        let manifestOutput = try ProcessRunner.run("/usr/bin/unzip", ["-p", zipPath, "export/manifest.json"])
        let manifest = try XCTUnwrap(JSONSerialization.jsonObject(with: manifestOutput.stdoutData) as? [String: Any])
        XCTAssertEqual(manifest["binaryIncluded"] as? Bool, false)
        let packagedFiles = try XCTUnwrap(manifest["files"] as? [[String: Any]])
        XCTAssertFalse(packagedFiles.isEmpty)
        for record in packagedFiles {
            let relativePath = try XCTUnwrap(record["path"] as? String)
            let packaged = try ProcessRunner.run("/usr/bin/unzip", ["-p", zipPath, "export/\(relativePath)"])
            XCTAssertEqual(packaged.status, 0, relativePath)
            let digest = SHA256.hash(data: packaged.stdoutData).map { String(format: "%02x", $0) }.joined()
            XCTAssertEqual(digest, record["sha256"] as? String, relativePath)
            XCTAssertEqual(packaged.stdoutData.count, record["bytes"] as? Int, relativePath)
        }
        if GhidraAdapter.configuration() != nil {
            XCTAssertTrue(listing.stdout.contains("static-analysis/ghidra/functions.json"))
            XCTAssertTrue(listing.stdout.contains("static-analysis/callgraph.json"))
            XCTAssertTrue(listing.stdout.contains("source-like/functions/"))
            let ghidraOutput = try ProcessRunner.run("/usr/bin/unzip", ["-p", zipPath, "export/static-analysis/ghidra/functions.json"])
            let analysis = try JSONDecoder().decode(GhidraResult.self, from: ghidraOutput.stdoutData)
            XCTAssertFalse(analysis.functions.isEmpty)
            XCTAssertTrue(analysis.functions.contains { $0.decompilationStatus == "decompiled" && !$0.pseudocode.isEmpty })
            XCTAssertTrue(analysis.functions.contains { !$0.calledAddresses.isEmpty }, "Ghidra should retain actual function-call references")
            let graphOutput = try ProcessRunner.run("/usr/bin/unzip", ["-p", zipPath, "export/static-analysis/callgraph.json"])
            let graph = try XCTUnwrap(JSONDecoder().decode(CallGraphResult.self, from: graphOutput.stdoutData))
            XCTAssertEqual(graph.binarySHA256, analysis.sha256)
            XCTAssertEqual(graph.nodes.count, analysis.functions.count)
            XCTAssertGreaterThan(graph.edges.count, 0, "Call graph should contain calls observed by Ghidra")
            XCTAssertTrue(graph.edges.contains { $0.resolution == "resolved" })
            XCTAssertTrue(graph.referenceScope.contains("external, indirect"))
            let invalidOffsets = analysis.functions.filter { !$0.imageRelativeOffset.hasPrefix("0x") || $0.imageRelativeOffset.hasPrefix("0x0x") }
            XCTAssertTrue(invalidOffsets.isEmpty, invalidOffsets.prefix(5).map { "\($0.name)=\($0.imageRelativeOffset)" }.joined(separator: ", "))
        }
        let html = try ProcessRunner.run("/usr/bin/unzip", ["-p", zipPath, "export/START_HERE.html"])
        XCTAssertEqual(html.status, 0)
        XCTAssertTrue(html.stdout.contains("unbin"), "Offline package must retain the product identity.")
        XCTAssertTrue(html.stdout.contains("MattiRaty.Ropes") || html.stdout.contains("研究范围"))
        let factsOutput = try ProcessRunner.run("/usr/bin/unzip", ["-p", zipPath, "export/binary-info.json"])
        let exportedFacts = try JSONDecoder.revo.decode(FileFacts.self, from: factsOutput.stdoutData)
        XCTAssertFalse(exportedFacts.objectiveCMethods.isEmpty)
        await coordinator.exportSelected(projectID: coordinator.selected?.id)
        XCTAssertNil(coordinator.errorMessage)
        XCTAssertEqual(coordinator.selected?.exportPath, zipPath)
        let replacedArchive = try ProcessRunner.run("/usr/bin/unzip", ["-t", zipPath])
        XCTAssertEqual(replacedArchive.status, 0, replacedArchive.stderr)
        if let destination = ProcessInfo.processInfo.environment["REVO_EXPORT_SAMPLE"] {
            let output = URL(fileURLWithPath: destination)
            let imported = URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL
            let sample = output.resolvingSymlinksInPath().standardizedFileURL
            guard sample != imported else {
                throw NSError(domain: "RevoReverseTests", code: 1,
                              userInfo: [NSLocalizedDescriptionKey: "REVO_EXPORT_SAMPLE must not point to the imported test fixture."])
            }
            try FileManager.default.createDirectory(at: output.deletingLastPathComponent(), withIntermediateDirectories: true)
            try? FileManager.default.removeItem(at: output)
            try FileManager.default.copyItem(at: URL(fileURLWithPath: zipPath), to: output)
        }
    }

    func testZIPRejectsOversizedCEGISArtifactWithoutPublishingArchive() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("CEGISZipLimit-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: scratch) }
        let analysis = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let artifacts = scratch.appendingPathComponent("Analysis/CEGIS", isDirectory: true)
        try FileManager.default.createDirectory(at: analysis, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: artifacts, withIntermediateDirectories: true)
        let binary = scratch.appendingPathComponent("true")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: binary)
        let facts = try StaticAnalyzer.inspect(binary)
        let ghidra = GhidraResult(schemaVersion: 1, program: "fixture", languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default", truncated: false, functions: [], sha256: facts.sha256)
        try JSONEncoder.revo.encode(ghidra).write(to: analysis.appendingPathComponent("functions.json"))
        var project = recoveryProject(state: .completed)
        project.id = "fixture"
        project.sourcePath = binary.path
        project.facts = facts
        project.evidence = [Evidence(kind: .derived, title: "Ghidra 函数恢复完成", detail: "fixture",
            source: "test", provenance: EvidenceProvenance(projectID: project.id, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: facts.architectures.first, tool: "Ghidra Headless", toolVersion: "12.2"))]
        let artifact = artifacts.appendingPathComponent("oversized.json")
        try Data().write(to: artifact)
        let handle = try FileHandle(forWritingTo: artifact)
        try handle.truncate(atOffset: UInt64(16 * 1_024 * 1_024 + 1))
        try handle.close()
        let archive = scratch.appendingPathComponent("result.zip")
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: project,
            projectDirectory: scratch, outputURL: archive))) {
            XCTAssertTrue($0.localizedDescription.contains("16 MiB"), $0.localizedDescription)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: archive.path))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: scratch.path).allSatisfy { !$0.hasPrefix(".package-") })
    }

    func testExportPathWriteFailureRestoresDurableStateAndCanRetry() async throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("ExportWriteFailure-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects")
        let directory = root.appendingPathComponent("fixture")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let source = directory.appendingPathComponent("true")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: source)
        var project = recoveryProject(state: .completed)
        project.id = "fixture"
        project.sourcePath = source.path
        project.facts = try StaticAnalyzer.inspect(source)
        project.completedStages = []
        let store = ProjectStore(root: root)
        try store.save(project)
        let db = scratch.appendingPathComponent("projects.sqlite")
        let trigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER reject_export BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), 'Research.zip')>0 BEGIN SELECT RAISE(ABORT, 'export path rejected'); END\"); c.commit()"
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/python3", ["-c", trigger, db.path]).status, 0)
        let coordinator = ResearchCoordinator(store: store)
        await coordinator.exportSelected(projectID: project.id)
        XCTAssertNil(coordinator.selected?.exportPath)
        XCTAssertEqual(coordinator.selected?.state, .completed)
        XCTAssertNil(try store.all().first?.exportPath)
        XCTAssertTrue(coordinator.errorMessage?.contains("export path rejected") == true)
        let zip = directory.appendingPathComponent("Recovery-Research.zip")
        XCTAssertTrue(FileManager.default.fileExists(atPath: zip.path))
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/unzip", ["-t", zip.path]).status, 0)
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/python3", ["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER reject_export'); c.commit()", db.path]).status, 0)
        await coordinator.exportSelected(projectID: project.id)
        XCTAssertEqual(coordinator.selected?.exportPath, zip.path)
        XCTAssertEqual(try store.all().first?.exportPath, zip.path)
        XCTAssertNil(coordinator.errorMessage, "A successful retry must clear the earlier export failure.")
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/unzip", ["-t", zip.path]).status, 0)
    }

    func testExportDoesNotCommitConcurrentFailedEvidenceState() async throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("ExportConcurrentFailure-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects")
        let directory = root.appendingPathComponent("fixture")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let source = directory.appendingPathComponent("true")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: source)
        var project = recoveryProject(state: .completed)
        project.id = "fixture"
        project.sourcePath = source.path
        project.facts = try StaticAnalyzer.inspect(source)
        project.completedStages = []
        let store = ProjectStore(root: root)
        try store.save(project)
        let db = scratch.appendingPathComponent("projects.sqlite")
        let sql = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER reject_concurrent BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), 'concurrent evidence marker')>0 BEGIN SELECT RAISE(ABORT, 'concurrent evidence rejected'); END\"); c.commit()"
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/python3", ["-c", sql, db.path]).status, 0)
        let coordinator = ResearchCoordinator(store: store)
        #if DEBUG
        var sawFailure = false
        coordinator.exportBeforeCommitHook = {
            do {
                _ = try coordinator.manageEvidence(projectID: project.id, additions: [Evidence(kind: .derived, title: "concurrent evidence marker", detail: "fixture", source: "test")])
            } catch { sawFailure = true }
            _ = try? ProcessRunner.run("/usr/bin/python3", ["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER reject_concurrent'); c.commit()", db.path])
        }
        await coordinator.exportSelected(projectID: project.id)
        XCTAssertTrue(sawFailure)
        XCTAssertNil(coordinator.selected?.exportPath)
        let durable = try XCTUnwrap(try store.all().first)
        XCTAssertEqual(durable.state, .completed)
        XCTAssertNil(durable.exportPath)
        XCTAssertFalse(durable.evidence.contains { $0.title == "concurrent evidence marker" })
        XCTAssertTrue(coordinator.errorMessage?.contains("concurrent evidence rejected") == true)
        var secondPackagingCompleted = false
        coordinator.exportBeforeCommitHook = { secondPackagingCompleted = true }
        await coordinator.exportSelected(projectID: project.id)
        XCTAssertFalse(secondPackagingCompleted, "A known unresolved persistence failure must stop export before packaging.")
        XCTAssertNil(try store.all().first?.exportPath)
        #endif
    }

    func testCompletedProjectRetriesOnlyStaticCallGraphFromSavedGhidraArtifact() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(
            "CallGraphResume-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let projectsRoot = root.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "callgraph-resume"
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)

        let sourceURL = projectDirectory.appendingPathComponent("fixture.macho")
        let sourceBytes = Data("owned, inert Mach-O marker".utf8)
        try sourceBytes.write(to: sourceURL)
        let binarySHA256 = SHA256.hash(data: sourceBytes).map { String(format: "%02x", $0) }.joined()
        let caller = GhidraFunction(name: "caller", entryAddress: "0x1000", imageRelativeOffset: "0x0",
            signature: "void caller()", bodyBytes: 16, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: ["0x2000"], pseudocode: "callee();")
        let callee = GhidraFunction(name: "callee", entryAddress: "0x2000", imageRelativeOffset: "0x1000",
            signature: "void callee()", bodyBytes: 8, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "return;")
        let analysis = GhidraResult(schemaVersion: 1, program: "owned-fixture",
            languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: false,
            functions: [caller, callee], sha256: binarySHA256)
        let ghidraDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDirectory, withIntermediateDirectories: true)
        try JSONEncoder.revo.encode(analysis).write(to: ghidraDirectory.appendingPathComponent("functions.json"))

        guard case .callGraph(let graph) = try SkillExecutor.execute(.callGraphAnalysis(analysis)) else {
            return XCTFail("The call-graph Skill must return a deterministic result.")
        }
        let orphanURL = projectDirectory.appendingPathComponent("Analysis/CallGraph/callgraph.json")
        try FileManager.default.createDirectory(at: orphanURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let orphanBytes = try JSONEncoder.revo.encode(graph)
        try orphanBytes.write(to: orphanURL)

        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Call graph recovery fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        project.facts?.sha256 = binarySHA256
        project.facts?.bytes = Int64(sourceBytes.count)
        project.error = "IPA 必须包含且只能包含一个位于 Payload/<应用>.app/Info.plist 的安全路径"
        let sourceEvidence = Evidence(id: "ghidra-callgraph-recovery-source", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned inert fixture; no target execution.",
            source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: binarySHA256,
                architecture: "arm64", tool: "Ghidra Headless", toolVersion: "12.2"))
        let staleFailure = Evidence(id: "stale-callgraph-failure", kind: .unresolved,
            title: "静态调用图未完成", detail: "A prior failure before artifact persistence.",
            source: "call-graph-analysis；主研究流程保留已有结果并继续。")
        project.evidence = [sourceEvidence, staleFailure]

        let store = ProjectStore(root: projectsRoot)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        XCTAssertTrue(coordinator.canRetryStaticCallGraph(projectID: projectID))
        await coordinator.retryStaticCallGraph(projectID: projectID)

        let recovered = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(recovered.state, .completed)
        XCTAssertNil(recovered.error, "A successful recovery must clear the prior intake error from the live task status.")
        XCTAssertTrue(recovered.completedStages.contains("静态调用图"))
        XCTAssertTrue(recovered.evidence.contains { $0.kind == .derived && $0.title == "静态调用图已建立" })
        XCTAssertFalse(recovered.evidence.contains { $0.id == staleFailure.id })
        XCTAssertEqual(try Data(contentsOf: orphanURL), orphanBytes,
            "Recovery should reuse the byte-identical orphan instead of replacing it.")
        XCTAssertFalse(coordinator.canRetryStaticCallGraph(projectID: projectID))

        let archive = projectDirectory.appendingPathComponent("recovered.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: recovered,
            projectDirectory: projectDirectory, outputURL: archive))
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/static-analysis/callgraph.json"))
        XCTAssertTrue(listing.stdout.contains("export/evidence.json"))
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(integrity.status, 0, integrity.stdout + integrity.stderr)
    }

    func testRetainedEvernoteGhidraAnalysisCanBuildCallGraphWhenSampleIsOptedIn() async throws {
        guard let samplePath = ProcessInfo.processInfo.environment["REVO_TEST_EVERNOTE_PROJECT"] else {
            throw XCTSkip("Set REVO_TEST_EVERNOTE_PROJECT to the retained Evernote project folder to run this integration check.")
        }
        let projectID = "B20BF609-1400-4D5C-A196-C4B8F98AA8EB"
        let original = try XCTUnwrap(try ProjectStore.shared.all().first { $0.id == projectID })
        let originalDirectory = URL(fileURLWithPath: samplePath, isDirectory: true)
        let originalIPA = URL(fileURLWithPath: original.sourcePath)
        let sampleGhidra = originalDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(
            "EvernoteCallGraph-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let projectsRoot = root.appendingPathComponent("Projects", isDirectory: true)
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let copiedIPA = projectDirectory.appendingPathComponent(originalIPA.lastPathComponent)
        try FileManager.default.copyItem(at: originalIPA, to: copiedIPA)
        try FileManager.default.createDirectory(at: projectDirectory.appendingPathComponent("Analysis", isDirectory: true),
            withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: sampleGhidra,
            to: projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true))

        var project = original
        project.sourcePath = copiedIPA.path
        project.exportPath = nil
        project.state = .completed
        project.stage = "静态检查完成"
        // The retained project may already have passed this step during a prior real-app
        // acceptance run. Recreate the exact pre-call-graph checkpoint in the isolated copy
        // so the integration test remains repeatable without mutating the retained project.
        project.completedStages.removeAll { $0 == "静态调用图" }
        project.evidence.removeAll { $0.title == "静态调用图已建立"
            || ($0.kind == .unresolved && $0.title.contains("调用图")) }
        project.orchestrationState = nil
        project.error = "旧的 IPA 导入警告，仅用于验证恢复会清除陈旧状态"
        let store = ProjectStore(root: projectsRoot)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        XCTAssertTrue(coordinator.canRetryStaticCallGraph(projectID: projectID))
        await coordinator.retryStaticCallGraph(projectID: projectID)

        let recovered = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let unresolved = recovered.evidence.first { $0.title == "静态调用图未完成" }
        XCTAssertTrue(recovered.completedStages.contains("静态调用图"), unresolved?.detail ?? "静态调用图阶段未完成")
        XCTAssertTrue(recovered.evidence.contains { $0.kind == .derived && $0.title == "静态调用图已建立" })
        XCTAssertNil(recovered.error)

        let archive = projectDirectory.appendingPathComponent("Evernote-recovered.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: recovered,
            projectDirectory: projectDirectory, outputURL: archive))
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(integrity.status, 0, integrity.stdout + integrity.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertTrue(listing.stdout.contains("export/static-analysis/callgraph.json"))
    }

    struct OrchestrationExportFixture: Decodable {
        struct State: Decodable { var actions: [Action] }
        struct Action: Decodable { var skill: String; var status: String }
        var status: String
        var state: State?
        var actionStatuses: [Action] { state?.actions ?? [] }
    }

    func recoveryProject(state: TaskState) -> StudyProject {
        StudyProject(id: "recovery-project", name: "Recovery", originalName: "fixture.macho",
            sourcePath: "/tmp/fixture.macho", createdAt: .now, updatedAt: .now, state: state,
            depth: .quick, stage: "评估执行条件", stageDetail: "恢复边界测试",
            completedStages: ["Ghidra 反编译", "函数优先级"],
            facts: FileFacts(name: "fixture.macho", format: "Mach-O", platform: "macOS",
                bundleIdentifier: nil, architectures: ["arm64"], bytes: 100, sha256: "fixture-sha256",
                imageUUID: nil, entryFileOffset: nil, encrypted: false, dependencies: [], resources: [],
                symbols: [], objectiveCClasses: [], objectiveCSelectors: [], warnings: []),
            evidence: [], error: nil, exportPath: nil)
    }

    func crashFixtureDescendants(_ processTable: String, rootPID: Int32) -> [(pid: Int32, processGroup: Int32, command: String)] {
        var processes: [(pid: Int32, parent: Int32, processGroup: Int32, command: String)] = []
        for line in processTable.split(whereSeparator: \.isNewline) {
            let fields = line.split(maxSplits: 3, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
            guard fields.count == 4, let pid = Int32(fields[0]), let parent = Int32(fields[1]),
                  let group = Int32(fields[2]) else { continue }
            processes.append((pid, parent, group, String(fields[3])))
        }
        var descendants: [(pid: Int32, processGroup: Int32, command: String)] = []
        var frontier: Set<Int32> = [rootPID]
        while !frontier.isEmpty {
            let direct = processes.filter { frontier.contains($0.parent) }
            frontier = Set(direct.map(\.pid))
            descendants.append(contentsOf: direct.map { ($0.pid, $0.processGroup, $0.command) })
        }
        return descendants
    }

    func terminateCrashFixtureProcess(_ process: Process) {
        guard process.isRunning else { return }
        if let table = try? ProcessRunner.run("/bin/ps", ["-axo", "pid=,ppid=,pgid=,command="]), table.status == 0 {
            let groups = Set(crashFixtureDescendants(table.stdout, rootPID: process.processIdentifier)
                .map(\.processGroup).filter { $0 != getpgrp() && $0 != process.processIdentifier })
            for group in groups { _ = kill(-group, SIGKILL) }
        }
        _ = kill(process.processIdentifier, SIGKILL)
        process.waitUntilExit()
    }

    func processPID(parent: pid_t, commandPart: String) throws -> Int32? {
        let listing = try ProcessRunner.run("/bin/ps", ["-axo", "pid=,ppid=,stat=,command="], timeout: 5)
        XCTAssertEqual(listing.status, 0, listing.stderr)
        for line in listing.stdout.split(whereSeparator: \.isNewline) {
            let columns = line.split(maxSplits: 3, whereSeparator: \.isWhitespace)
            guard columns.count == 4, Int32(columns[1]) == parent,
                  columns[3].contains(commandPart), let pid = Int32(columns[0]) else { continue }
            return pid
        }
        return nil
    }

    @MainActor
    func testCancelDuringPrepareImportCancelsProjectAndDoesNotLeakCancelFlag() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = ProjectStore(root: root)
        let coordinator = ResearchCoordinator(store: store)
        let binary = URL(fileURLWithPath: "/usr/bin/true")

        coordinator.importFile(binary, depth: .quick)
        let firstID = try XCTUnwrap(coordinator.selectedID)
        coordinator.cancel(projectID: firstID)

        for _ in 0..<100 {
            if !coordinator.isImporting && coordinator.activeWorkerProjectID == nil { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertFalse(coordinator.isImporting)
        XCTAssertNil(coordinator.activeWorkerProjectID)
        XCTAssertFalse(coordinator.isCancelling, "Cancelling during prepareImport must reset isCancelling")
        XCTAssertEqual(coordinator.projects.first(where: { $0.id == firstID })?.state, .cancelled)

        // A second project must still be importable and resumable (cancelRequested must not leak).
        coordinator.importFile(binary, depth: .quick)
        let secondID = try XCTUnwrap(coordinator.selectedID)
        XCTAssertNotEqual(secondID, firstID)
        for _ in 0..<100 {
            if !coordinator.isImporting && coordinator.activeWorkerProjectID == nil { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertTrue(coordinator.canStartOrResume(projectID: secondID),
            "Leaked cancelRequested flag would permanently block canStartOrResume for subsequent projects")
    }

    @MainActor
    func testPauseClearsIsPausingFlagAndAvoidsRepeatedSQLiteWritesWhilePaused() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = ProjectStore(root: root)
        var project = StudyProject(id: UUID().uuidString, name: "pause-idle", originalName: "true",
            sourcePath: "/usr/bin/true", createdAt: .now, updatedAt: .now, state: .queued, depth: .quick,
            stage: "文件检查完成", stageDetail: "等待开始",
            completedStages: ["Skill：mach-o-metadata", "Skill：objc-metadata-recovery",
                              "Skill：binary-architecture-detection", "执行环境评估", "Ghidra 反编译"],
            facts: FileFacts(name: "true", format: "Mach-O", platform: "macOS", bundleIdentifier: nil,
                architectures: ["arm64"], bytes: 100, sha256: String(repeating: "a", count: 64),
                imageUUID: nil, entryFileOffset: nil, encrypted: false, dependencies: [], resources: [],
                symbols: [], objectiveCClasses: [], objectiveCSelectors: [], warnings: []),
            evidence: [], error: nil, exportPath: nil)
        project.updatedAt = Date(timeIntervalSince1970: 1_700_000_000)
        try store.save(project)

        let coordinator = ResearchCoordinator(store: store)
        coordinator.selectedID = project.id
        coordinator.resume(projectID: project.id)
        coordinator.pause(projectID: project.id)

        for _ in 0..<50 {
            if coordinator.projects.first(where: { $0.id == project.id })?.state == .paused { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        guard coordinator.projects.first(where: { $0.id == project.id })?.state == .paused else {
            // Fast completion before pause took effect is valid; verify clean idle flags.
            XCTAssertFalse(coordinator.isPausing)
            return
        }
        XCTAssertFalse(coordinator.isPausing, "isPausing must clear once paused state is persisted")
        let pausedUpdatedAt = try XCTUnwrap(coordinator.projects.first(where: { $0.id == project.id })?.updatedAt)
        try await Task.sleep(for: .milliseconds(450))
        let afterIdleUpdatedAt = try XCTUnwrap(coordinator.projects.first(where: { $0.id == project.id })?.updatedAt)
        XCTAssertEqual(pausedUpdatedAt, afterIdleUpdatedAt,
            "Paused worker must not repeatedly rewrite SQLite every 200ms while idle")

        coordinator.resume(projectID: project.id)
        for _ in 0..<100 {
            if coordinator.activeWorkerProjectID == nil { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertEqual(coordinator.projects.first(where: { $0.id == project.id })?.state, .completed)
    }

}
