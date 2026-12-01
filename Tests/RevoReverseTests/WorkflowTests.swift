import XCTest
import CryptoKit
import Darwin
@testable import RevoReverse

struct WorkflowOrchestrationEnvelope: Decodable {
    var state: ResearchOrchestratorState?
}

@MainActor
final class WorkflowTests: XCTestCase {
    func testActiveOracleCancellationStopsProcessAndCanRetryWithAuthorization() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("AutomataCancel-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let directory = root.appendingPathComponent("Projects/cancel")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let source = root.appendingPathComponent("oracle.c")
        let code = """
        #include <unistd.h>
        #include <stdio.h>
        int main(int argc, char **argv) {
          if (argc != 4) return 2;
          if (access(argv[1], F_OK) != 0) { FILE *f = fopen(argv[2], "w"); if (!f) return 3; fclose(f); sleep(30); }
          puts(argv[3]); return 0;
        }
        """
        try code.write(to: source, atomically: true, encoding: .utf8)
        let binary = directory.appendingPathComponent("oracle")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", source.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        var project = recoveryProject(state: .completed)
        project.id = "cancel"; project.sourcePath = binary.path
        project.facts = try StaticAnalyzer.inspect(binary); project.evidence = []
        let store = ProjectStore(root: directory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        let flag = directory.appendingPathComponent("continue-flag")
        let ready = directory.appendingPathComponent("oracle-running")
        let started = Date()
        let task = Task {
            try await coordinator.runActiveAutomataExperiment(projectID: project.id, experimentID: "cancel-run",
                alphabet: ["read"], argumentPrefix: [flag.path, ready.path], maximumQueries: 100, equivalenceDepth: 2,
                perQueryTimeout: 10, runtimeExecutionAuthorized: true)
        }
        let deadline = Date().addingTimeInterval(5)
        while !FileManager.default.fileExists(atPath: ready.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(coordinator.isActiveAutomataRunning(projectID: project.id))
        do {
            _ = try await coordinator.runActiveAutomataExperiment(projectID: project.id, experimentID: "overlap",
                alphabet: ["read"], argumentPrefix: [flag.path, ready.path], maximumQueries: 100, equivalenceDepth: 2,
                perQueryTimeout: 10, runtimeExecutionAuthorized: true)
            XCTFail("A project cannot start two active learning experiments at once")
        } catch { XCTAssertTrue(error.localizedDescription.contains("已有正在运行")) }
        coordinator.cancelActiveAutomataExperiment(projectID: "another-project")
        XCTAssertTrue(coordinator.isActiveAutomataRunning(projectID: project.id))
        coordinator.cancelActiveAutomataExperiment(projectID: project.id)
        do {
            _ = try await task.value
            XCTFail("Cancellation must stop the Oracle")
        } catch { XCTAssertEqual(error as? ProcessRunnerError, .cancelled) }
        XCTAssertFalse(coordinator.isActiveAutomataRunning(projectID: project.id))
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path), "Oracle must be running before cancellation")
        XCTAssertLessThan(Date().timeIntervalSince(started), 4)
        var saved = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .blocked)
        XCTAssertTrue(saved.evidence.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("Analysis/ActiveAutomata").path))
        XCTAssertEqual(saved.orchestrationState?.observations.last?.requestSHA256?.count, 64)
        let restarted = ResearchCoordinator(store: ProjectStore(root: directory.deletingLastPathComponent()))
        do {
            _ = try await restarted.runActiveAutomataExperiment(projectID: project.id, experimentID: "cancel-run",
                alphabet: ["read"], argumentPrefix: [flag.path, ready.path], maximumQueries: 101, equivalenceDepth: 2,
                perQueryTimeout: 10, runtimeExecutionAuthorized: true)
            XCTFail("A cancelled request must retain its original identity after restart")
        } catch { XCTAssertTrue(error.localizedDescription.contains("已绑定不同请求")) }
        saved = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(saved.orchestrationState?.actionsStarted, 1)
        try Data().write(to: flag)
        do {
            _ = try await restarted.runActiveAutomataExperiment(projectID: project.id, experimentID: "cancel-run",
                alphabet: ["read"], argumentPrefix: [flag.path, ready.path], maximumQueries: 100, equivalenceDepth: 2,
                perQueryTimeout: 10, runtimeExecutionAuthorized: false)
            XCTFail("Retry needs fresh authorization")
        } catch { XCTAssertEqual(error as? SkillExecutionError, .executionAuthorizationRequired) }
        let result = try await restarted.runActiveAutomataExperiment(projectID: project.id, experimentID: "cancel-run",
            alphabet: ["read"], argumentPrefix: [flag.path, ready.path], maximumQueries: 100, equivalenceDepth: 2,
            perQueryTimeout: 10, runtimeExecutionAuthorized: true)
        XCTAssertEqual(result.kind, .derived)
        saved = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        XCTAssertEqual(saved.orchestrationState?.actionsStarted, 2)
    }
    func testZIPReportsNoStateLearningWhenNoModelExists() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("NoAutomataZIP-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let source = directory.appendingPathComponent("fixture.macho")
        try Data("owned fixture".utf8).write(to: source)
        var project = recoveryProject(state: .completed)
        project.sourcePath = source.path
        let archive = directory.appendingPathComponent("result.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: archive))
        let status = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/analysis-status.json"])
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: status.stdoutData) as? [String: Any])
        XCTAssertEqual((json["stateLearning"] as? [String: String])?["status"], "NOT_RUN")
        XCTAssertEqual((json["dynamicAnalysis"] as? [String: String])?["status"], "NOT_RUN")
    }
    #if DEBUG
    func testSIGKILLAfterActiveArtifactWriteQuarantinesAndReruns() async throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("AutomataCrash-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects")
        let directory = root.appendingPathComponent("automata-crash")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let source = scratch.appendingPathComponent("oracle.m")
        let code = """
        #import <Foundation/Foundation.h>
        int main(int argc, const char *argv[]) { @autoreleasepool {
          if (argc != 2) return 2;
          NSData *data = [[NSString stringWithUTF8String:argv[1]] dataUsingEncoding:NSUTF8StringEncoding];
          NSArray *input = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
          if (![input isKindOfClass:[NSArray class]]) return 3;
          NSData *output = [NSJSONSerialization dataWithJSONObject:input options:0 error:nil];
          fwrite(output.bytes, 1, output.length, stdout); return 0;
        } }
        """
        try code.write(to: source, atomically: true, encoding: .utf8)
        let binary = directory.appendingPathComponent("oracle")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-framework", "Foundation", source.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        var project = recoveryProject(state: .completed)
        project.id = "automata-crash"; project.sourcePath = binary.path
        project.facts = try StaticAnalyzer.inspect(binary); project.evidence = []
        let store = ProjectStore(root: root)
        try store.save(project)
        let ready = scratch.appendingPathComponent("artifact-written")
        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testActiveArtifactCrashFixtureChild", Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_AUTOMATA_CRASH_ROOT"] = root.path
        environment["REVO_AUTOMATA_CRASH_READY"] = ready.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice; child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }
        let deadline = Date().addingTimeInterval(30)
        while child.isRunning && !FileManager.default.fileExists(atPath: ready.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path), "Child did not reach the artifact/evidence boundary")
        let beforeKill = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertFalse(beforeKill.evidence.contains { $0.kind == .observed || $0.kind == .derived })
        XCTAssertEqual(beforeKill.orchestrationState?.actions.last?.status, .running)
        let written = try FileManager.default.contentsOfDirectory(at: directory.appendingPathComponent("Analysis/ActiveAutomata"), includingPropertiesForKeys: nil)
        XCTAssertEqual(written.count, 1)
        let orphanBytes = try Data(contentsOf: XCTUnwrap(written.first))
        terminateCrashFixtureProcess(child)
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)
        let restored = ResearchCoordinator(store: ProjectStore(root: root))
        do {
            _ = try await restored.runActiveAutomataExperiment(projectID: project.id, experimentID: "crash",
                alphabet: ["read"], maximumQueries: 100, equivalenceDepth: 2, runtimeExecutionAuthorized: false)
            XCTFail("Recovery must require fresh authorization")
        } catch { XCTAssertEqual(error as? SkillExecutionError, .executionAuthorizationRequired) }
        XCTAssertEqual(try Data(contentsOf: XCTUnwrap(written.first)), orphanBytes)
        let recovered = try await restored.runActiveAutomataExperiment(projectID: project.id, experimentID: "crash",
            alphabet: ["read"], maximumQueries: 100, equivalenceDepth: 2, runtimeExecutionAuthorized: true)
        XCTAssertEqual(recovered.kind, .derived)
        let quarantine = try FileManager.default.contentsOfDirectory(at: directory.appendingPathComponent("Analysis/ActiveAutomataQuarantine"), includingPropertiesForKeys: nil)
        XCTAssertEqual(quarantine.count, 1)
        XCTAssertEqual(try Data(contentsOf: XCTUnwrap(quarantine.first)), orphanBytes)
        let saved = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        let archive = directory.appendingPathComponent("recovered.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved, projectDirectory: directory, outputURL: archive))
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertTrue(listing.stdout.contains("dynamic-analysis/state-models/"))
        XCTAssertTrue(listing.stdout.contains("reports/state-models.md"))
        let stateModels = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/reports/state-models.md"])
        XCTAssertTrue(stateModels.stdout.contains("状态模型与主动自动机学习报告"))
        XCTAssertTrue(stateModels.stdout.contains("mermaid"))
        let status = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/analysis-status.json"])
        let statusJSON = try XCTUnwrap(try JSONSerialization.jsonObject(with: status.stdoutData) as? [String: Any])
        XCTAssertEqual((statusJSON["stateLearning"] as? [String: String])?["status"], "BOUNDED_MODEL_RECORDED")
        XCTAssertEqual((statusJSON["dynamicAnalysis"] as? [String: String])?["status"], "STATE_MODEL_RECORDED")
        let architecture = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/reports/architecture.md"])
        XCTAssertFalse(architecture.stdout.contains("unbin did not launch the imported target"))
        XCTAssertTrue(architecture.stdout.contains("状态学习"))
        XCTAssertFalse(listing.stdout.contains(".orphan"))
    }

    func testActiveArtifactCrashFixtureChild() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let root = env["REVO_AUTOMATA_CRASH_ROOT"], let ready = env["REVO_AUTOMATA_CRASH_READY"] else {
            throw XCTSkip("Child-only active artifact crash fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        coordinator.activeArtifactWrittenHook = {
            try? Data("ready".utf8).write(to: URL(fileURLWithPath: ready), options: .atomic)
            while true { Thread.sleep(forTimeInterval: 1) }
        }
        _ = try await coordinator.runActiveAutomataExperiment(projectID: "automata-crash", experimentID: "crash",
            alphabet: ["read"], maximumQueries: 100, equivalenceDepth: 2, runtimeExecutionAuthorized: true)
        XCTFail("Parent should kill this child before evidence persistence")
    }
    #endif
    func testActiveAutomataProcessPersistsAndExportsAfterReload() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("AutomataCoordinator-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let directory = root.appendingPathComponent("Projects/automata")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let sourceFile = root.appendingPathComponent("oracle.m")
        let code = """
        #import <Foundation/Foundation.h>
        int main(int argc, const char * argv[]) { @autoreleasepool {
          if (argc != 2) return 2;
          NSData *data = [[NSString stringWithUTF8String:argv[1]] dataUsingEncoding:NSUTF8StringEncoding];
          NSArray *inputs = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
          if (![inputs isKindOfClass:[NSArray class]]) return 3;
          BOOL open = NO; NSMutableArray *out = [NSMutableArray array];
          for (NSString *s in inputs) { if ([s isEqualToString:@"toggle"]) open = !open; [out addObject:open ? @"open" : @"closed"]; }
          NSData *json = [NSJSONSerialization dataWithJSONObject:out options:0 error:nil];
          fwrite(json.bytes, 1, json.length, stdout); return 0;
        } }
        """
        try code.write(to: sourceFile, atomically: true, encoding: .utf8)
        let binary = directory.appendingPathComponent("oracle")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-framework", "Foundation", sourceFile.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        var project = recoveryProject(state: .completed)
        project.id = "automata"; project.sourcePath = binary.path; project.facts = facts; project.evidence = []
        let store = ProjectStore(root: directory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        do {
            _ = try await coordinator.runActiveAutomataExperiment(projectID: project.id, experimentID: "run-1",
                alphabet: ["read", "toggle"], maximumQueries: 100, equivalenceDepth: 2,
                runtimeExecutionAuthorized: false)
            XCTFail("Expected explicit authorization")
        } catch { XCTAssertEqual(error as? SkillExecutionError, .executionAuthorizationRequired) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("Analysis/ActiveAutomata").path))
        let database = directory.deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("projects.sqlite")
        let installCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_automata_completion BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '个有界状态。')>0 BEGIN SELECT RAISE(ABORT, 'fixture automata completion failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installCompletionTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)
        do {
            _ = try await coordinator.runActiveAutomataExperiment(projectID: project.id, experimentID: "run-1",
                alphabet: ["read", "toggle"], maximumQueries: 100, equivalenceDepth: 2,
                runtimeExecutionAuthorized: true)
            XCTFail("The fixture must reject scheduler completion after observed and derived state evidence is durable.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture automata completion failure"), error.localizedDescription)
        }
        let experimentDigest = SHA256.hash(data: Data("run-1".utf8)).map { String(format: "%02x", $0) }.joined()
        let expectedModelID = "automata-model-\(experimentDigest)"
        let liveAfterFailure = try XCTUnwrap(coordinator.selected)
        XCTAssertEqual(liveAfterFailure.state, .completed)
        XCTAssertEqual(liveAfterFailure.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(liveAfterFailure.evidence.filter { $0.kind == .observed }.count, 1)
        XCTAssertEqual(liveAfterFailure.evidence.filter { $0.id == expectedModelID }.count, 1)
        let durableAfterFailure = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(durableAfterFailure.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(durableAfterFailure.evidence.filter { $0.kind == .observed }.count, 1)
        let removeCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_automata_completion'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeCompletionTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        let restored = ResearchCoordinator(store: ProjectStore(root: directory.deletingLastPathComponent()))
        let output = try await restored.runActiveAutomataExperiment(projectID: project.id, experimentID: "run-1",
            alphabet: ["read", "toggle"], maximumQueries: 100, equivalenceDepth: 2,
            runtimeExecutionAuthorized: false)
        XCTAssertEqual(output.kind, .derived)
        XCTAssertEqual(output.id, expectedModelID)
        let again = try await restored.runActiveAutomataExperiment(projectID: project.id, experimentID: "run-1",
            alphabet: ["read", "toggle"], maximumQueries: 100, equivalenceDepth: 2,
            runtimeExecutionAuthorized: false)
        XCTAssertEqual(again.id, output.id)
        do {
            _ = try await restored.runActiveAutomataExperiment(projectID: project.id, experimentID: "run-1",
                alphabet: ["read", "toggle"], maximumQueries: 101, equivalenceDepth: 2,
                runtimeExecutionAuthorized: true)
            XCTFail("A stable experiment ID must reject changed parameters")
        } catch { XCTAssertTrue(error.localizedDescription.contains("不同或不完整")) }
        let saved = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        XCTAssertEqual(saved.evidence.filter { $0.kind == .observed }.count, 1)
        let archive = directory.appendingPathComponent("result.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved, projectDirectory: directory, outputURL: archive))
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertTrue(listing.stdout.contains("dynamic-analysis/state-models/"))
        let models = directory.appendingPathComponent("Analysis/ActiveAutomata")
        let firstFile = try XCTUnwrap(try FileManager.default.contentsOfDirectory(at: models, includingPropertiesForKeys: nil).first)
        var orphan = try JSONDecoder.revo.decode(ActiveAutomataArtifact.self, from: Data(contentsOf: firstFile))
        orphan.experimentID = "run-2"
        let orphanURL = models.appendingPathComponent("\(orphan.experimentDigest).json")
        var mismatched = orphan
        mismatched.alphabet = ["bad"]
        try JSONEncoder.revo.encode(mismatched).write(to: orphanURL)
        do {
            _ = try await restored.runActiveAutomataExperiment(projectID: project.id, experimentID: "run-2",
                alphabet: ["read", "toggle"], maximumQueries: 100, equivalenceDepth: 2,
                runtimeExecutionAuthorized: true)
            XCTFail("Mismatched orphan must not be reused")
        } catch { XCTAssertTrue(error.localizedDescription.contains("不匹配")) }
        XCTAssertTrue(FileManager.default.fileExists(atPath: orphanURL.path))
        let orphanBytes = try JSONEncoder.revo.encode(orphan)
        try orphanBytes.write(to: orphanURL)
        do {
            _ = try await restored.runActiveAutomataExperiment(projectID: project.id, experimentID: "run-2",
                alphabet: ["read", "toggle"], maximumQueries: 100, equivalenceDepth: 2,
                runtimeExecutionAuthorized: false)
            XCTFail("Recovery must require fresh authorization")
        } catch { XCTAssertEqual(error as? SkillExecutionError, .executionAuthorizationRequired) }
        let recovered = try await restored.runActiveAutomataExperiment(projectID: project.id, experimentID: "run-2",
            alphabet: ["read", "toggle"], maximumQueries: 100, equivalenceDepth: 2,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(recovered.kind, .derived)
        let quarantined = try FileManager.default.contentsOfDirectory(at: directory.appendingPathComponent("Analysis/ActiveAutomataQuarantine"), includingPropertiesForKeys: nil)
        XCTAssertEqual(quarantined.count, 1)
        XCTAssertEqual(quarantined[0].pathExtension, "orphan")
        XCTAssertEqual(try Data(contentsOf: quarantined[0]), orphanBytes)
        let afterRecovery = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(afterRecovery.orchestrationState?.actionsStarted, 3)
        let recoveredZIP = directory.appendingPathComponent("recovered.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: afterRecovery, projectDirectory: directory, outputURL: recoveredZIP))
        let recoveredListing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", recoveredZIP.path])
        XCTAssertFalse(recoveredListing.stdout.contains(".orphan"))
    }
    func testActiveAutomataZIPValidatesEvidenceAndReplaysArtifact() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("AutomataZIP-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let models = directory.appendingPathComponent("Analysis/ActiveAutomata")
        try FileManager.default.createDirectory(at: models, withIntermediateDirectories: true)
        let source = directory.appendingPathComponent("fixture.macho")
        try Data("owned fixture".utf8).write(to: source)
        let result = try ActiveAutomataLearningSkill.learn(alphabet: ["read", "toggle"],
            maximumQueries: 200, equivalenceDepth: 3, runtimeAuthorized: true) { inputs in
                var open = false
                return inputs.map { input in
                    if input == "toggle" { open.toggle() }
                    return open ? "open" : "closed"
                }
            }
        let hash = String(repeating: "a", count: 64)
        var artifact = ActiveAutomataArtifact(projectID: "automata", binarySHA256: hash,
            experimentID: "experiment", alphabet: ["read", "toggle"], maximumQueries: 200,
            maximumStates: 256, maximumCounterexamples: 32, equivalenceDepth: 3, result: result)
        let artifactURL = models.appendingPathComponent("model.json")
        try JSONEncoder.revo.encode(artifact).write(to: artifactURL)
        var project = recoveryProject(state: .completed)
        project.id = "automata"
        project.sourcePath = source.path
        project.facts?.sha256 = hash
        let provenance = EvidenceProvenance(projectID: project.id, binarySHA256: hash, experimentID: artifact.experimentID)
        let observed = Evidence(id: artifact.observedEvidenceID, kind: .observed, title: "观察", detail: "受控实验", source: "active-automata-observations-sha256:\(try artifact.observationDigest())", provenance: provenance)
        var derivedProvenance = provenance
        derivedProvenance.relatedEvidenceIDs = [observed.id]
        let artifactHash = SHA256.hash(data: try Data(contentsOf: artifactURL)).map { String(format: "%02x", $0) }.joined()
        let derived = Evidence(id: artifact.derivedEvidenceID, kind: .derived, title: "模型", detail: "有限深度 工件 SHA-256：\(artifactHash)", source: "fixture", provenance: derivedProvenance)
        project.evidence = [observed, derived]
        let archive = directory.appendingPathComponent("result.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: archive))
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertTrue(listing.stdout.contains("dynamic-analysis/state-models/\(artifact.experimentDigest).json"))
        project.evidence.removeFirst()
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: archive)))
        project.evidence = [observed, derived]
        artifact.result.model.transitions[0].output = "tampered"
        try JSONEncoder.revo.encode(artifact).write(to: artifactURL)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: archive)))
        artifact.result = result
        artifact.result.observations[0].outputSequence[0] = "tampered"
        try JSONEncoder.revo.encode(artifact).write(to: artifactURL)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: archive)))
    }
    func testZIPRejectsAnalysisSymlinkBeforeReadingOutsideProjectResults() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoZIPSymlink-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectDirectory = scratch.appendingPathComponent("Projects/symlink-project", isDirectory: true)
        let outsideAnalysis = scratch.appendingPathComponent("Outside/Analysis", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: outsideAnalysis.appendingPathComponent("Ghidra", isDirectory: true), withIntermediateDirectories: true)
        let source = projectDirectory.appendingPathComponent("fixture.macho")
        try Data("owned fixture".utf8).write(to: source)
        let outsideResult = outsideAnalysis.appendingPathComponent("Ghidra/functions.json")
        try Data("outside project result".utf8).write(to: outsideResult)
        try FileManager.default.createSymbolicLink(at: projectDirectory.appendingPathComponent("Analysis", isDirectory: true),
                                                   withDestinationURL: outsideAnalysis)

        var project = recoveryProject(state: .completed)
        project.id = "symlink-project"
        project.sourcePath = source.path
        let output = projectDirectory.appendingPathComponent("result.zip")
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(
            project: project, projectDirectory: projectDirectory, outputURL: output))) { error in
            guard let zipError = error as? ZipPackagingError, case .unsafeProjectPath = zipError else {
                return XCTFail("Expected the exporter to reject the project analysis symlink, got \(error)")
            }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))

        try FileManager.default.removeItem(at: projectDirectory.appendingPathComponent("Analysis"))
        let ghidra = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidra, withIntermediateDirectories: true)
        let ghidraResult = GhidraResult(schemaVersion: 1, program: "fixture", languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default", truncated: false, functions: [], sha256: "fixture-sha256")
        try JSONEncoder.revo.encode(ghidraResult).write(to: ghidra.appendingPathComponent("functions.json"))
        // The nested symlink test must pass the independent Ghidra provenance gate first.
        project.evidence = [Evidence(kind: .derived, title: "Ghidra 函数恢复完成",
            detail: "Owned symlink-test fixture.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: project.id,
                binarySHA256: ghidraResult.sha256, imageUUID: project.facts?.imageUUID,
                architecture: project.facts?.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2"))]
        let outsideSourceLike = scratch.appendingPathComponent("Outside/source-like", isDirectory: true)
        try FileManager.default.createDirectory(at: outsideSourceLike, withIntermediateDirectories: true)
        try Data("private source-like data".utf8).write(to: outsideSourceLike.appendingPathComponent("private.c"))
        try FileManager.default.createSymbolicLink(at: ghidra.appendingPathComponent("source-like", isDirectory: true),
                                                   withDestinationURL: outsideSourceLike)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(
            project: project, projectDirectory: projectDirectory, outputURL: output))) { error in
            guard let zipError = error as? ZipPackagingError, case .unsafeProjectPath = zipError else {
                return XCTFail("Expected the exporter to reject the nested result symlink, got \(error)")
            }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
    }

    func testProjectStoreReportsDatabaseInitializationFailureInsteadOfEmptyHistory() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoStoreFailure-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: scratch.appendingPathComponent("projects.sqlite", isDirectory: true), withIntermediateDirectories: true)

        let store = ProjectStore(root: root)
        XCTAssertNotNil(store.initializationError)
        XCTAssertThrowsError(try store.all())
        let coordinator = ResearchCoordinator(store: store)
        XCTAssertTrue(coordinator.errorMessage?.contains("数据库初始化失败") == true)
    }

    func testProjectStoreLoadsValidProjectsAlongsideUnreadableRecords() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoCorruptProject-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: root)
        try store.save(recoveryProject(state: .completed))
        var healthy = recoveryProject(state: .completed)
        healthy.id = "healthy-project"
        healthy.name = "Healthy project"
        try store.save(healthy)
        let database = root.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let script = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"UPDATE projects SET payload=? WHERE id=?\", (b'not-json','recovery-project')); c.commit(); c.close()"
        let corruption = try ProcessRunner.run("/usr/bin/python3", ["-c", script, database.path])
        XCTAssertEqual(corruption.status, 0, corruption.stderr)

        let payloadQuery = "import sqlite3,sys; c=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True); print(c.execute('select hex(payload) from projects where id=?',('recovery-project',)).fetchone()[0])"
        let malformedPayloadBefore = try ProcessRunner.run("/usr/bin/python3", ["-c", payloadQuery, database.path])
        XCTAssertEqual(malformedPayloadBefore.status, 0, malformedPayloadBefore.stderr)

        let report = try store.loadAvailableProjects()
        XCTAssertEqual(report.projects.map(\.id), ["healthy-project"])
        XCTAssertEqual(report.issues.map(\.projectID), ["recovery-project"])
        XCTAssertEqual(report.issues.first?.projectName, "Recovery")

        XCTAssertThrowsError(try store.all()) { error in
            XCTAssertTrue(error.localizedDescription.contains("unreadable") || error.localizedDescription.contains("无法读取"))
        }
        let coordinator = ResearchCoordinator(store: store)
        XCTAssertNil(coordinator.errorMessage)
        XCTAssertEqual(coordinator.projects.map(\.id), ["healthy-project"])
        XCTAssertEqual(coordinator.selected?.id, "healthy-project")
        XCTAssertEqual(coordinator.projectStoreIssues.map(\.projectID), ["recovery-project"])

        let malformedPayloadAfter = try ProcessRunner.run("/usr/bin/python3", ["-c", payloadQuery, database.path])
        XCTAssertEqual(malformedPayloadAfter.status, 0, malformedPayloadAfter.stderr)
        XCTAssertEqual(malformedPayloadAfter.stdout, malformedPayloadBefore.stdout,
            "Loading a malformed record must preserve its original SQLite payload bytes.")
    }

    func testOrchestratorDoesNotRunSkillWhenActionPersistenceFails() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoOrchestratorWriteFailure-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectDirectory = scratch.appendingPathComponent("Projects/failure-project", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let source = projectDirectory.appendingPathComponent("fixture.macho")
        try Data("owned fixture".utf8).write(to: source)
        var project = recoveryProject(state: .completed)
        project.id = "failure-project"
        project.name = "Persistence failure fixture"
        project.sourcePath = source.path
        let observation = Evidence(id: "observed-failure-run", kind: .observed, title: "Controlled trace",
            detail: "Owned fixture produced an output.", source: "test fixture",
            provenance: EvidenceProvenance(projectID: project.id, binarySHA256: "fixture-sha256",
                architecture: "arm64", tool: "test-tracer", toolVersion: "1", experimentID: "failure-experiment"))
        project.evidence = [observation]
        let root = projectDirectory.deletingLastPathComponent()
        let store = ProjectStore(root: root)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        let script = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_project_update BEFORE UPDATE ON projects BEGIN SELECT RAISE(ABORT, 'fixture persistence failure'); END\"); c.commit(); c.close()"
        let trigger = try ProcessRunner.run("/usr/bin/python3", ["-c", script, root.deletingLastPathComponent().appendingPathComponent("projects.sqlite").path])
        XCTAssertEqual(trigger.status, 0, trigger.stderr)
        let event = DynamicTraceEvent(id: "output", sequence: 1, imageRelativeOffset: "0x100",
            functionID: "render", reads: [], writes: ["sprite.visible"])

        XCTAssertThrowsError(try coordinator.dispatchDynamicSlice(projectID: project.id,
            experimentID: "failure-experiment", sourceEvidenceID: observation.id, events: [event], edges: [],
            criterionEventID: event.id, variable: "sprite.visible"))
        XCTAssertEqual(coordinator.selected?.state, .failed)
        XCTAssertTrue(coordinator.errorMessage?.contains("fixture persistence failure") == true)
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectDirectory.appendingPathComponent("Analysis/DynamicSlicing").path))
    }

    func testDynamicSliceDoesNotReportSuccessWhenEvidencePersistenceFails() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoEvidenceWriteFailure-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectDirectory = scratch.appendingPathComponent("Projects/evidence-project", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let source = projectDirectory.appendingPathComponent("fixture.macho")
        try Data("owned fixture".utf8).write(to: source)
        var project = recoveryProject(state: .completed)
        project.id = "evidence-project"
        project.name = "Evidence persistence fixture"
        project.sourcePath = source.path
        let observation = Evidence(id: "observed-evidence-run", kind: .observed, title: "Controlled trace",
            detail: "Owned fixture produced an output.", source: "test fixture",
            provenance: EvidenceProvenance(projectID: project.id, binarySHA256: "fixture-sha256",
                architecture: "arm64", tool: "test-tracer", toolVersion: "1", experimentID: "evidence-experiment"))
        project.evidence = [observation]
        let root = projectDirectory.deletingLastPathComponent()
        let store = ProjectStore(root: root)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        let database = root.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let script = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_slice_evidence BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '动态切片已生成')>0 BEGIN SELECT RAISE(ABORT, 'fixture evidence persistence failure'); END\"); c.commit(); c.close()"
        let trigger = try ProcessRunner.run("/usr/bin/python3", ["-c", script, database.path])
        XCTAssertEqual(trigger.status, 0, trigger.stderr)
        let event = DynamicTraceEvent(id: "output", sequence: 1, imageRelativeOffset: "0x100",
            functionID: "render", reads: [], writes: ["sprite.visible"])

        XCTAssertThrowsError(try coordinator.dispatchDynamicSlice(projectID: project.id,
            experimentID: "evidence-experiment", sourceEvidenceID: observation.id, events: [event], edges: [],
            criterionEventID: event.id, variable: "sprite.visible")) { error in
            XCTAssertTrue(error.localizedDescription.contains("fixture evidence persistence failure"))
        }
        XCTAssertEqual(coordinator.selected?.state, .failed)
        XCTAssertTrue(coordinator.errorMessage?.contains("fixture evidence persistence failure") == true)
        XCTAssertFalse(coordinator.selected?.evidence.contains(where: { $0.title == "动态切片已生成" }) == true,
            "An in-memory result whose SQLite write failed must not be presented as saved evidence.")

        let experimentDigest = SHA256.hash(data: Data("evidence-experiment".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let criterionDigest = SHA256.hash(data: Data("output".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let artifactURL = projectDirectory.appendingPathComponent(
            "Analysis/DynamicSlicing/\(experimentDigest)/\(criterionDigest).json")
        XCTAssertTrue(FileManager.default.fileExists(atPath: artifactURL.path),
            "The deterministic artifact should survive an SQLite evidence-write failure.")
        let originalArtifactData = try Data(contentsOf: artifactURL)

        let dropTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_slice_evidence'); c.commit(); c.close()"
        let dropped = try ProcessRunner.run("/usr/bin/python3", ["-c", dropTrigger, database.path])
        XCTAssertEqual(dropped.status, 0, dropped.stderr)

        let resumedCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        var mismatched = try JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: originalArtifactData)
        mismatched.binarySHA256 = "different-binary"
        let mismatchedData = try JSONEncoder.revo.encode(mismatched)
        try mismatchedData.write(to: artifactURL, options: .atomic)
        XCTAssertThrowsError(try resumedCoordinator.dispatchDynamicSlice(projectID: project.id,
            experimentID: "evidence-experiment", sourceEvidenceID: observation.id, events: [event], edges: [],
            criterionEventID: event.id, variable: "sprite.visible")) { error in
            XCTAssertTrue(error.localizedDescription.contains("拒绝覆盖"), error.localizedDescription)
        }
        XCTAssertEqual(try Data(contentsOf: artifactURL), mismatchedData,
            "A mismatched orphan must remain untouched for inspection.")
        XCTAssertFalse(try XCTUnwrap(try store.all().first { $0.id == project.id }).evidence
            .contains(where: { $0.title == "动态切片已生成" }))

        try originalArtifactData.write(to: artifactURL, options: .atomic)
        let recovered = try resumedCoordinator.dispatchDynamicSlice(projectID: project.id,
            experimentID: "evidence-experiment", sourceEvidenceID: observation.id, events: [event], edges: [],
            criterionEventID: event.id, variable: "sprite.visible")
        XCTAssertEqual(recovered.kind, .derived)
        XCTAssertEqual(try Data(contentsOf: artifactURL), originalArtifactData,
            "Recovery must reuse the matching artifact bytes instead of replacing them.")

        let saved = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(saved.evidence.filter { $0.title == "动态切片已生成" }.count, 1)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        XCTAssertTrue(recovered.detail.contains("工件 SHA-256：\(SHA256.hash(data: originalArtifactData).map { String(format: "%02x", $0) }.joined())"))

        let archiveURL = projectDirectory.appendingPathComponent("recovered-slice.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory, outputURL: archiveURL))
        let exportedPath = "export/causal-analysis/dynamic-slices/\(experimentDigest)/\(criterionDigest).json"
        let exportedArtifact = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, exportedPath])
        XCTAssertEqual(exportedArtifact.status, 0, exportedArtifact.stderr)
        let decodedExport = try JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: exportedArtifact.stdoutData)
        XCTAssertEqual(decodedExport.projectID, project.id)
        XCTAssertEqual(decodedExport.binarySHA256, "fixture-sha256")
        XCTAssertEqual(decodedExport.result.includedEventIDs, ["output"])

        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archiveURL.path])
        XCTAssertTrue(listing.stdout.contains("export/reports/dynamic-slices.md"))
        let report = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/reports/dynamic-slices.md"])
        XCTAssertTrue(report.stdout.contains("动态切片与因果依赖分析报告"))
        XCTAssertTrue(report.stdout.contains("flowchart TD"))
    }

    func testRunningProjectRecoversAsPausedThroughSQLiteAfterCoordinatorRestart() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoRecovery-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let initialStore = ProjectStore(root: root)
        try initialStore.save(recoveryProject(state: .running))

        let restartedStore = ProjectStore(root: root)
        let coordinator = ResearchCoordinator(store: restartedStore)
        XCTAssertEqual(coordinator.selected?.state, .paused)
        XCTAssertTrue(coordinator.selected?.stageDetail.contains("应用重启后") == true)
        XCTAssertEqual(try restartedStore.all().first?.state, .paused)
    }

    func testInterruptedActionBudgetSurvivesSQLiteRestartAndZIPExport() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent(
            "Engine6ActionBudgetRecovery-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectDirectory = root.appendingPathComponent("action-budget", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)

        let sourceBytes = Data("owned scheduler persistence fixture".utf8)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.bin")
        try sourceBytes.write(to: sourceURL)
        let sourceHash = SHA256.hash(data: sourceBytes).map { String(format: "%02x", $0) }.joined()

        var scheduler = try ResearchOrchestrator(maximumActions: 1)
        scheduler.route([ResearchSignal(id: "recovery-signal", kind: .functionsRecovered,
            evidenceKind: .derived, detail: "Owned fixture action with a bounded attempt.")])
        let running = try XCTUnwrap(scheduler.nextAction(availableSkills: [.functionPrioritization]))
        XCTAssertEqual(running.status, .running)
        XCTAssertEqual(scheduler.state.actionsStarted, 1)

        var project = recoveryProject(state: .running)
        project.id = "action-budget"
        project.name = "Owned action budget fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        project.facts = FileFacts(name: sourceURL.lastPathComponent, format: "Owned fixture",
            platform: "macOS", bundleIdentifier: nil, architectures: ["arm64"],
            bytes: Int64(sourceBytes.count), sha256: sourceHash, imageUUID: nil,
            entryFileOffset: nil, encrypted: false, dependencies: [], resources: [], symbols: [],
            objectiveCClasses: [], objectiveCSelectors: [], warnings: [])
        project.orchestrationState = scheduler.state

        let initialStore = ProjectStore(root: root)
        try initialStore.save(project)
        let recoveredCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        let recovered = try XCTUnwrap(recoveredCoordinator.selected)
        XCTAssertEqual(recovered.state, .paused)
        XCTAssertEqual(recovered.orchestrationState?.actions.first?.status, .queued)
        XCTAssertEqual(recovered.orchestrationState?.actionsStarted, 1)
        XCTAssertEqual(recovered.orchestrationState?.actions.first?.expectedUncertaintyReduction,
            ResearchSignalKind.functionsRecovered.expectedUncertaintyReduction)
        XCTAssertEqual(recovered.orchestrationState?.stopReason, .budgetExhausted)
        var exhaustedScheduler = try ResearchOrchestrator(restoring: XCTUnwrap(recovered.orchestrationState))
        exhaustedScheduler.resume()
        XCTAssertNil(exhaustedScheduler.nextAction(availableSkills: [.functionPrioritization]),
            "The single-attempt budget must prevent a restart loop from redispatching the action.")

        let persisted = try XCTUnwrap(try initialStore.all().first { $0.id == project.id })
        let archive = projectDirectory.appendingPathComponent("action-budget.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: persisted,
            projectDirectory: projectDirectory, outputURL: archive))
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path]).status, 0)
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/orchestration.json"])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        let rootObject = try XCTUnwrap(try JSONSerialization.jsonObject(with: exported.stdoutData) as? [String: Any])
        let exportedState = try XCTUnwrap(rootObject["state"] as? [String: Any])
        XCTAssertEqual(exportedState["actionsStarted"] as? Int, 1)
        XCTAssertEqual(exportedState["maximumActions"] as? Int, 1)
        XCTAssertEqual(exportedState["stopReason"] as? String, OrchestratorStopReason.budgetExhausted.rawValue)
        let exportedActions = try XCTUnwrap(exportedState["actions"] as? [[String: Any]])
        XCTAssertEqual(exportedActions.first?["status"] as? String, ResearchActionStatus.queued.rawValue)
        XCTAssertEqual(exportedActions.first?["expectedUncertaintyReduction"] as? String,
            ResearchSignalKind.functionsRecovered.expectedUncertaintyReduction)
    }

    func testEvidenceDrivenReplanGateSurvivesSQLiteRestartAndZIPExport() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent(
            "Engine6ReplanGate-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectDirectory = root.appendingPathComponent("replan-gate", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceBytes = Data("owned replan persistence fixture".utf8)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.bin")
        try sourceBytes.write(to: sourceURL)
        let sourceHash = SHA256.hash(data: sourceBytes).map { String(format: "%02x", $0) }.joined()

        var scheduler = try ResearchOrchestrator(maximumActions: 5)
        scheduler.route([
            ResearchSignal(id: "stalled-function", kind: .functionsNeedSemantics,
                evidenceKind: .derived, detail: "Owned stale strategy fixture."),
            ResearchSignal(id: "queued-difference", kind: .unexplainedOutputDifference,
                evidenceKind: .observed, detail: "Must wait for a replan.")
        ])
        _ = try XCTUnwrap(scheduler.nextAction(availableSkills: [.aiSemanticAnalysis],
            localModelAvailable: true, skillFilter: [.aiSemanticAnalysis]))
        try scheduler.finishCurrentAction(.noNewEvidence(summary: "No usable semantic result."))
        scheduler.pause()
        XCTAssertTrue(scheduler.state.requiresReplan)

        var project = recoveryProject(state: .paused)
        project.id = "replan-gate"
        project.name = "Owned replan gate fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        project.facts = FileFacts(name: sourceURL.lastPathComponent, format: "Owned fixture",
            platform: "macOS", bundleIdentifier: nil, architectures: ["arm64"],
            bytes: Int64(sourceBytes.count), sha256: sourceHash, imageUUID: nil,
            entryFileOffset: nil, encrypted: false, dependencies: [], resources: [], symbols: [],
            objectiveCClasses: [], objectiveCSelectors: [], warnings: [])
        var legacySchedulerState = scheduler.state
        legacySchedulerState.replanRequired = nil
        project.orchestrationState = legacySchedulerState
        let store = ProjectStore(root: root)
        try store.save(project)

        let restartedCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        let persisted = try XCTUnwrap(restartedCoordinator.selected)
        XCTAssertEqual(persisted.orchestrationState?.replanRequired, true,
            "Coordinator startup must durably migrate a legacy paused stalled action.")
        var restored = try ResearchOrchestrator(restoring: XCTUnwrap(persisted.orchestrationState))
        XCTAssertTrue(restored.state.requiresReplan)
        restored.resume()
        XCTAssertEqual(restored.state.stopReason, .noNewEvidence)
        XCTAssertNil(restored.nextAction(availableSkills: Set(ResearchSkillID.allCases)),
            "Queued work must stay stopped after SQLite restart until a fresh actionable signal arrives.")

        let archive = projectDirectory.appendingPathComponent("replan-gate.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: persisted,
            projectDirectory: projectDirectory, outputURL: archive))
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path]).status, 0)
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/orchestration.json"])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        let rootObject = try XCTUnwrap(try JSONSerialization.jsonObject(with: exported.stdoutData) as? [String: Any])
        let exportedState = try XCTUnwrap(rootObject["state"] as? [String: Any])
        XCTAssertEqual(exportedState["replanRequired"] as? Bool, true)
        XCTAssertEqual(exportedState["stopReason"] as? String, OrchestratorStopReason.paused.rawValue)
        let exportedActions = try XCTUnwrap(exportedState["actions"] as? [[String: Any]])
        XCTAssertTrue(exportedActions.contains { $0["status"] as? String == ResearchActionStatus.stalled.rawValue })
        XCTAssertTrue(exportedActions.contains { $0["status"] as? String == ResearchActionStatus.queued.rawValue })

        restored.route([ResearchSignal(id: "fresh-causal-evidence", kind: .causalOutputObserved,
            evidenceKind: .observed, detail: "A new observation permits a replan.")])
        XCTAssertFalse(restored.state.requiresReplan)
        XCTAssertNotNil(restored.nextAction(availableSkills: [.dynamicSlicing],
            evidenceFilter: ["fresh-causal-evidence"]))
    }

    func testOrchestratorObservationHistoryCompactsAcrossSQLiteRestoreAndZIP() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent(
            "Engine6ObservationCompaction-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectDirectory = root.appendingPathComponent("observation-compaction", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceBytes = Data("owned observation compaction fixture".utf8)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.bin")
        try sourceBytes.write(to: sourceURL)
        let sourceHash = SHA256.hash(data: sourceBytes).map { String(format: "%02x", $0) }.joined()

        var scheduler = try ResearchOrchestrator(maximumActions: 3)
        let actionSignals = (0..<3).map { index in
            ResearchSignal(id: "action-signal-\(index)", kind: .functionsRecovered,
                evidenceKind: .derived, detail: "Owned action signal \(index).")
        }
        scheduler.route(actionSignals)
        XCTAssertEqual(scheduler.state.actions.count, 3)
        var legacyState = scheduler.state
        legacyState.observations.append(contentsOf: (0..<1_500).map { index in
            ResearchSignal(id: "legacy-observation-\(index)", kind: .newStableCoverage,
                evidenceKind: .observed, detail: "Owned legacy scheduler observation \(index).")
        })
        XCTAssertEqual(legacyState.compactedObservationCount, nil,
            "This fixture represents an older unbounded persisted scheduler row.")

        var project = recoveryProject(state: .completed)
        project.id = "observation-compaction"
        project.name = "Owned observation compaction fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        project.facts = FileFacts(name: sourceURL.lastPathComponent, format: "Owned fixture",
            platform: "macOS", bundleIdentifier: nil, architectures: ["arm64"],
            bytes: Int64(sourceBytes.count), sha256: sourceHash, imageUUID: nil,
            entryFileOffset: nil, encrypted: false, dependencies: [], resources: [], symbols: [],
            objectiveCClasses: [], objectiveCSelectors: [], warnings: [])
        project.evidence = [Evidence(id: "legacy-observation-0", kind: .observed,
            title: "Full evidence remains in project storage",
            detail: "Compacting the scheduler index must not remove original evidence.",
            source: "Owned observation-compaction fixture")]
        project.orchestrationState = legacyState

        let store = ProjectStore(root: root)
        try store.save(project)
        let restarted = ResearchCoordinator(store: ProjectStore(root: root))
        let recovered = try XCTUnwrap(restarted.selected)
        let compacted = try XCTUnwrap(recovered.orchestrationState)
        XCTAssertEqual(compacted.observations.count,
            actionSignals.count + ResearchOrchestrator.maximumUnroutedObservationHistory)
        XCTAssertEqual(compacted.compactedObservationCount, 1_052)
        XCTAssertTrue(actionSignals.allSatisfy { signal in
            compacted.observations.contains(where: { $0 == signal })
        }, "Action-linked observations must survive context compaction for audit and ZIP validation.")
        XCTAssertFalse(compacted.observations.contains(where: { $0.id == "legacy-observation-0" }))
        XCTAssertTrue(compacted.observations.contains(where: { $0.id == "legacy-observation-1499" }))
        XCTAssertEqual(recovered.evidence.first?.id, "legacy-observation-0",
            "Full evidence is retained separately from the bounded scheduler context.")

        let persisted = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(persisted.orchestrationState?.observations.count, compacted.observations.count,
            "Coordinator startup must persist compaction back to SQLite.")
        XCTAssertEqual(persisted.orchestrationState?.compactedObservationCount, 1_052)

        var resumedScheduler = try ResearchOrchestrator(restoring: compacted)
        resumedScheduler.route((0..<1_000).map { index in
            ResearchSignal(id: "live-observation-\(index)", kind: .newStableCoverage,
                evidenceKind: .observed, detail: "New bounded live observation \(index).")
        })
        XCTAssertEqual(resumedScheduler.state.observations.count,
            actionSignals.count + ResearchOrchestrator.maximumUnroutedObservationHistory,
            "New evidence after resume must keep the scheduler window bounded too.")
        XCTAssertEqual(resumedScheduler.state.compactedObservationCount, 2_052)
        XCTAssertTrue(actionSignals.allSatisfy { signal in
            resumedScheduler.state.observations.contains(where: { $0 == signal })
        })
        XCTAssertFalse(resumedScheduler.state.observations.contains(where: {
            $0.id == "live-observation-0" || $0.id == "legacy-observation-1499"
        }))
        XCTAssertTrue(resumedScheduler.state.observations.contains(where: { $0.id == "live-observation-999" }))

        var resumedProject = persisted
        resumedProject.orchestrationState = resumedScheduler.state
        try store.save(resumedProject)
        let resumedPersisted = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(resumedPersisted.orchestrationState?.compactedObservationCount, 2_052)

        let archive = projectDirectory.appendingPathComponent("observation-compaction.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: project,
            projectDirectory: projectDirectory, outputURL: archive))
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path]).status, 0)
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/orchestration.json"])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        let envelope = try XCTUnwrap(try JSONDecoder.revo.decode(WorkflowOrchestrationEnvelope.self,
            from: exported.stdoutData).state)
        XCTAssertEqual(envelope.observations.count, compacted.observations.count,
            "ZIP export must normalize legacy unbounded scheduler history too.")
        XCTAssertEqual(envelope.compactedObservationCount, 1_052)
        XCTAssertTrue(actionSignals.allSatisfy { signal in
            envelope.observations.contains(where: { $0 == signal })
        })
        let exportedEvidence = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/evidence.json"])
        XCTAssertEqual(exportedEvidence.status, 0, exportedEvidence.stderr)
        let fullEvidence = try JSONDecoder.revo.decode([Evidence].self, from: exportedEvidence.stdoutData)
        XCTAssertTrue(fullEvidence.contains(where: { $0.id == "legacy-observation-0" }),
            "Compaction affects only the scheduler context, never the evidence archive.")
    }

    func testInvalidPersistedOrchestratorStateFailsProjectWithUnresolvedEvidence() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoInvalidOrchestrator-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: root)
        var project = recoveryProject(state: .running)
        project.orchestrationState = ResearchOrchestratorState(maximumActions: 0)
        try store.save(project)

        let coordinator = ResearchCoordinator(store: store)
        let recovered = try XCTUnwrap(coordinator.selected)
        XCTAssertEqual(recovered.state, .failed)
        XCTAssertTrue(recovered.error?.contains("操作预算必须大于 0") == true)
        XCTAssertTrue(coordinator.errorMessage?.contains("调度状态无法恢复") == true)
        XCTAssertTrue(recovered.evidence.contains(where: {
            $0.kind == .unresolved && $0.title == "研究调度状态无法恢复"
        }))

        let restarted = ResearchCoordinator(store: ProjectStore(root: root))
        XCTAssertEqual(restarted.selected?.state, .failed)
        XCTAssertEqual(restarted.selected?.evidence.filter { $0.title == "研究调度状态无法恢复" }.count, 1)
    }

    func testSIGKILLDuringSQLiteWriteRecoversLastCommittedRunningProject() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoCrash-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let initialStore = ProjectStore(root: root)
        try initialStore.save(recoveryProject(state: .running))
        let database = root.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let ready = scratch.appendingPathComponent("writer-ready")
        let helper = URL(fileURLWithPath: "/usr/bin/python3")
        guard FileManager.default.isExecutableFile(atPath: helper.path) else {
            throw XCTSkip("The system Python runtime is unavailable for the SQLite crash fixture.")
        }
        let script = """
        import pathlib, sqlite3, sys, time
        db, ready, project = sys.argv[1:]
        connection = sqlite3.connect(db, timeout=5)
        connection.execute('BEGIN IMMEDIATE')
        connection.execute('UPDATE projects SET updated=updated WHERE id=?', (project,))
        pathlib.Path(ready).write_text('ready')
        time.sleep(60)
        connection.commit()
        """
        let writer = Process()
        writer.executableURL = helper
        writer.arguments = ["-c", script, database.path, ready.path, "recovery-project"]
        writer.standardOutput = FileHandle.nullDevice
        writer.standardError = FileHandle.nullDevice
        try writer.run()
        defer {
            if writer.isRunning {
                _ = Darwin.kill(writer.processIdentifier, SIGKILL)
                writer.waitUntilExit()
            }
        }

        let deadline = Date().addingTimeInterval(5)
        while !FileManager.default.fileExists(atPath: ready.path), writer.isRunning, Date() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path), "SQLite helper did not enter its write transaction")
        XCTAssertEqual(Darwin.kill(writer.processIdentifier, SIGKILL), 0)
        writer.waitUntilExit()
        XCTAssertEqual(writer.terminationReason, .uncaughtSignal)
        XCTAssertEqual(writer.terminationStatus, SIGKILL)

        let recoveredStore = ProjectStore(root: root)
        let coordinator = ResearchCoordinator(store: recoveredStore)
        XCTAssertEqual(coordinator.selected?.state, .paused)
        XCTAssertEqual(try recoveredStore.all().first?.state, .paused)
        XCTAssertEqual(try recoveredStore.all().first?.id, "recovery-project")
    }

    func testSIGKILLDuringCoordinatorGhidraAnalysisRecoversPausedProject() async throws {
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2/JDK 25 is required for active-analysis recovery coverage.")
        }
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoActiveCrash-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectDirectory = root.appendingPathComponent("active-crash", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let source = projectDirectory.appendingPathComponent("true")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: source)

        var project = recoveryProject(state: .queued)
        project.id = "active-crash"
        project.name = "Active crash fixture"
        project.originalName = source.lastPathComponent
        project.sourcePath = source.path
        project.facts = nil
        project.completedStages = []
        let store = ProjectStore(root: root)
        try store.save(project)

        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testCoordinatorCrashFixtureChild", Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_CRASH_FIXTURE_CHILD"] = "1"
        environment["REVO_CRASH_FIXTURE_ROOT"] = root.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }

        let ghidra = GhidraAdapter.configuration()!
        let deadline = Date().addingTimeInterval(90)
        var observedHeadless = false
        while child.isRunning && Date() < deadline {
            if let table = try? ProcessRunner.run("/bin/ps", ["-axo", "pid=,ppid=,pgid=,command="]),
               table.status == 0,
               crashFixtureDescendants(table.stdout, rootPID: child.processIdentifier)
                .contains(where: { $0.command.contains(ghidra.headless.lastPathComponent) || $0.command.contains("analyzeHeadless") }) {
                observedHeadless = true
                break
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertTrue(observedHeadless, "Coordinator did not reach a live Ghidra Headless process before timeout.")

        terminateCrashFixtureProcess(child)
        XCTAssertFalse(child.isRunning)
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let recoveredStore = ProjectStore(root: root)
        let coordinator = ResearchCoordinator(store: recoveredStore)
        XCTAssertEqual(coordinator.selected?.id, project.id)
        XCTAssertEqual(coordinator.selected?.state, .paused)
        XCTAssertEqual(coordinator.selected?.stage, "正在恢复函数伪代码")
        XCTAssertFalse(coordinator.selected?.completedStages.contains("Ghidra 反编译") == true)
        XCTAssertFalse(coordinator.selected?.evidence.contains(where: { $0.title == "Ghidra 函数恢复完成" }) == true)
    }

    func testCoordinatorCrashFixtureChild() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard environment["REVO_CRASH_FIXTURE_CHILD"] == "1",
              let rootPath = environment["REVO_CRASH_FIXTURE_ROOT"] else {
            throw XCTSkip("This test is a child-process fixture launched by the recovery integration test.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: rootPath)))
        coordinator.resume(projectID: "active-crash")
        for _ in 0..<1_800 {
            if coordinator.selected?.stage == "正在恢复函数伪代码" { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        guard coordinator.selected?.stage == "正在恢复函数伪代码" else {
            XCTFail("Coordinator never reached the persisted Ghidra analysis stage.")
            return
        }
        try await Task.sleep(for: .seconds(120))
    }

    func testSIGKILLAfterGhidraOutputBeforeSQLiteCommitRecoversAndExports() async throws {
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2/JDK 25 is required for the post-output crash fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoGhidraOutputCrash-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = UUID().uuidString
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixture = Bundle.module.url(forResource: "UnbinFixture", withExtension: "m", subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("UnbinFixture")
        let compiled = try ProcessRunner.run("/usr/bin/clang", ["-fobjc-arc", "-g", "-o", binary.path,
            fixture.path, "-framework", "Foundation"], timeout: 30)
        XCTAssertEqual(compiled.status, 0, compiled.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        var project = recoveryProject(state: .queued)
        project.id = projectID
        project.name = "Ghidra Output Crash Fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.stage = "评估执行条件"
        project.completedStages = ["文件识别", "执行环境评估"]
        project.facts = facts
        project.evidence = []
        project.orchestrationState = nil
        let store = ProjectStore(root: projectsRoot)
        try store.save(project)

        let ready = projectDirectory.appendingPathComponent("ghidra-output-durable-before-sqlite")
        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testGhidraOutputBeforeSQLiteCommitCrashFixtureChild",
                          Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_GHIDRA_OUTPUT_CRASH_CHILD"] = "1"
        environment["REVO_GHIDRA_OUTPUT_CRASH_ROOT"] = projectsRoot.path
        environment["REVO_GHIDRA_OUTPUT_CRASH_PROJECT_ID"] = projectID
        environment["REVO_GHIDRA_OUTPUT_CRASH_READY"] = ready.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }

        let deadline = Date().addingTimeInterval(90)
        while child.isRunning && !FileManager.default.fileExists(atPath: ready.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path),
                      "The child did not reach the post-Ghidra, pre-SQLite boundary.")
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let resultURL = analysisDirectory.appendingPathComponent("functions.json")
        let resultBytes = try Data(contentsOf: resultURL)
        let result = try JSONDecoder.revo.decode(GhidraResult.self, from: resultBytes)
        XCTAssertEqual(result.sha256, facts.sha256)
        XCTAssertEqual(result.analysisArchitecture, "arm64")
        XCTAssertEqual(result.analysisSliceSHA256?.count, 64)
        XCTAssertFalse(result.functions.isEmpty)
        let durable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(durable.state, .running)
        XCTAssertEqual(durable.stage, "正在恢复函数伪代码")
        XCTAssertFalse(durable.completedStages.contains("Ghidra 反编译"))
        XCTAssertFalse(durable.evidence.contains { $0.title == "Ghidra 函数恢复完成" })

        terminateCrashFixtureProcess(child)
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let headlessProject = analysisDirectory.appendingPathComponent("ghidra-project", isDirectory: true)
        if FileManager.default.fileExists(atPath: headlessProject.path) {
            try FileManager.default.removeItem(at: headlessProject)
        }
        let projectMarker = Data("Headless must not run again after recovery".utf8)
        try projectMarker.write(to: headlessProject)
        let suiteName = "GhidraOutputCrash-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let recovered = ResearchCoordinator(store: ProjectStore(root: projectsRoot), semanticDefaults: defaults)
        XCTAssertEqual(recovered.selected?.state, .paused)
        recovered.resume(projectID: projectID)
        for _ in 0..<600 {
            if recovered.selected?.state == .completed || recovered.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertEqual(recovered.selected?.state, .completed, recovered.selected?.error ?? "Recovered Ghidra task did not complete.")
        XCTAssertTrue(recovered.selected?.evidence.first(where: { $0.title == "Ghidra 函数恢复完成" })?.detail
            .contains("校验并恢复已保存的分析结果") == true)
        XCTAssertEqual(recovered.selected?.completedStages.filter { $0 == "Ghidra 反编译" }.count, 1)
        XCTAssertEqual(try Data(contentsOf: resultURL), resultBytes)
        XCTAssertEqual(try Data(contentsOf: headlessProject), projectMarker)

        await recovered.exportSelected(projectID: projectID)
        let archivePath = try XCTUnwrap(recovered.projects.first { $0.id == projectID }?.exportPath)
        let archive = URL(fileURLWithPath: archivePath)
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
        let exportedFunctions = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path,
            "export/static-analysis/ghidra/functions.json"])
        XCTAssertEqual(exportedFunctions.status, 0, exportedFunctions.stderr)
        XCTAssertEqual(exportedFunctions.stdoutData, resultBytes)
        let exportedEvidence = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/evidence.json"])
        XCTAssertEqual(exportedEvidence.status, 0, exportedEvidence.stderr)
        let evidence = try JSONDecoder.revo.decode([Evidence].self, from: exportedEvidence.stdoutData)
        let ghidraEvidence = try XCTUnwrap(evidence.first { $0.title == "Ghidra 函数恢复完成" })
        XCTAssertEqual(evidence.filter { $0.title == "Ghidra 函数恢复完成" }.count, 1)
        XCTAssertEqual(ghidraEvidence.provenance?.architecture, result.analysisArchitecture)
        XCTAssertEqual(ghidraEvidence.provenance?.analysisSliceSHA256, result.analysisSliceSHA256)
        let projectMetadata = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/project.json"])
        XCTAssertEqual(projectMetadata.status, 0, projectMetadata.stderr)
        let metadata = try XCTUnwrap(JSONSerialization.jsonObject(with: projectMetadata.stdoutData) as? [String: Any])
        XCTAssertEqual(metadata["ghidraAnalysisArchitecture"] as? String, result.analysisArchitecture)
        XCTAssertEqual(metadata["ghidraAnalysisSliceSHA256"] as? String, result.analysisSliceSHA256)
    }

    func testGhidraOutputBeforeSQLiteCommitCrashFixtureChild() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard environment["REVO_GHIDRA_OUTPUT_CRASH_CHILD"] == "1",
              let root = environment["REVO_GHIDRA_OUTPUT_CRASH_ROOT"],
              let projectID = environment["REVO_GHIDRA_OUTPUT_CRASH_PROJECT_ID"],
              let ready = environment["REVO_GHIDRA_OUTPUT_CRASH_READY"] else {
            throw XCTSkip("Child-only Ghidra post-output crash fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        coordinator.ghidraOutputWrittenHook = {
            try? Data("ready".utf8).write(to: URL(fileURLWithPath: ready), options: .atomic)
            while true { Thread.sleep(forTimeInterval: 1) }
        }
        coordinator.resume(projectID: projectID)
        for _ in 0..<1_800 {
            if FileManager.default.fileExists(atPath: ready) {
                XCTFail("The crash parent should kill the child while it is blocked at the hook.")
                return
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTFail("The coordinator never returned from Ghidra to the pre-SQLite hook.")
    }

    func testPausingLiveGhidraStopsTheProcessAndResumeCompletesTheStage() async throws {
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2/JDK 25 is required for active-pause coverage.")
        }
        guard let ipaPath = ProcessInfo.processInfo.environment["REVO_TEST_IPA"],
              FileManager.default.isReadableFile(atPath: ipaPath) else {
            throw XCTSkip("Set REVO_TEST_IPA to the authorized static-analysis fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoPauseGhidra-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectDirectory = root.appendingPathComponent("pause-ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let source = projectDirectory.appendingPathComponent("authorized-static-fixture.ipa")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: ipaPath), to: source)
        var project = recoveryProject(state: .queued)
        project.id = "pause-ghidra"
        project.name = "Pause Ghidra fixture"
        project.originalName = source.lastPathComponent
        project.sourcePath = source.path
        project.facts = nil
        project.completedStages = []
        let store = ProjectStore(root: root)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        coordinator.resumeSelected()

        let headlessName = GhidraAdapter.configuration()!.headless.lastPathComponent
        let deadline = Date().addingTimeInterval(90)
        var pausedDuringGhidra = false
        while Date() < deadline {
            if coordinator.selected?.stage == "正在恢复函数伪代码",
               let table = try? ProcessRunner.run("/bin/ps", ["-axo", "pid=,ppid=,pgid=,command="]),
               table.status == 0,
               crashFixtureDescendants(table.stdout, rootPID: getpid())
                .contains(where: { $0.command.contains(headlessName) || $0.command.contains("analyzeHeadless") }) {
                coordinator.pause()
                pausedDuringGhidra = true
                break
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertTrue(pausedDuringGhidra, "The task did not expose a live Ghidra process to pause.")

        for _ in 0..<300 {
            if coordinator.selected?.state == .paused { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertEqual(coordinator.selected?.state, .paused)
        XCTAssertTrue(coordinator.selected?.stageDetail.contains("会重新运行这一阶段") == true)
        XCTAssertFalse(coordinator.selected?.completedStages.contains("Ghidra 反编译") == true)
        XCTAssertFalse(coordinator.selected?.evidence.contains(where: { $0.title == "Ghidra 函数恢复完成" }) == true)
        XCTAssertFalse(FileManager.default.fileExists(atPath:
            projectDirectory.appendingPathComponent("Analysis/Ghidra/ghidra-project").path))
        let afterPause = try ProcessRunner.run("/bin/ps", ["-axo", "pid=,ppid=,pgid=,command="])
        XCTAssertEqual(afterPause.status, 0, afterPause.stderr)
        XCTAssertFalse(crashFixtureDescendants(afterPause.stdout, rootPID: getpid())
            .contains(where: { $0.command.contains(headlessName) || $0.command.contains("analyzeHeadless") }))

        coordinator.resumeSelected()
        for _ in 0..<3_600 {
            if coordinator.selected?.state == .completed || coordinator.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertEqual(coordinator.selected?.state, .completed, coordinator.selected?.error ?? "Ghidra did not finish after resume.")
        XCTAssertTrue(coordinator.selected?.completedStages.contains("Ghidra 反编译") == true)
        XCTAssertEqual(coordinator.selected?.evidence.filter { $0.title == "Ghidra 函数恢复完成" }.count, 1)
    }

    func testCoordinatorRecoversHashBoundGhidraOutputAfterSQLiteStageGap() async throws {
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2/JDK 25 is required for Ghidra result recovery coverage.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoGhidraSQLiteRecovery-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = UUID().uuidString
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)

        let fixture = Bundle.module.url(forResource: "UnbinFixture", withExtension: "m", subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("UnbinFixture")
        let compiled = try ProcessRunner.run("/usr/bin/clang", ["-fobjc-arc", "-g", "-o", binary.path,
            fixture.path, "-framework", "Foundation"], timeout: 30)
        XCTAssertEqual(compiled.status, 0, compiled.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let generated = try GhidraAdapter.analyze(binary, outputDirectory: analysisDirectory)
        let resultURL = analysisDirectory.appendingPathComponent("functions.json")
        let resultBytes = try Data(contentsOf: resultURL)

        // Model the durable state after the expensive tool finished but before SQLite stored its stage/evidence.
        // This marker makes a second Ghidra invocation fail, so completion proves persisted output was reused.
        let headlessProject = analysisDirectory.appendingPathComponent("ghidra-project", isDirectory: true)
        if FileManager.default.fileExists(atPath: headlessProject.path) {
            try FileManager.default.removeItem(at: headlessProject)
        }
        let projectMarker = Data("prior Ghidra execution must not be repeated".utf8)
        try projectMarker.write(to: headlessProject)
        var project = recoveryProject(state: .paused)
        project.id = projectID
        project.name = "Ghidra Recovery Fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.stage = "正在恢复函数伪代码"
        project.stageDetail = "进程在结果文件写入后中断；SQLite 尚无 Ghidra 完成阶段。"
        project.completedStages = ["文件识别", "执行环境评估"]
        project.facts = facts
        project.evidence = []
        project.orchestrationState = nil
        let store = ProjectStore(root: projectsRoot)
        try store.save(project)

        let suiteName = "GhidraRecovery-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let coordinator = ResearchCoordinator(store: store, semanticDefaults: defaults)
        coordinator.resume(projectID: projectID)
        for _ in 0..<600 {
            if coordinator.selected?.state == .completed || coordinator.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(50))
        }

        XCTAssertEqual(coordinator.selected?.state, .completed, coordinator.selected?.error ?? "Recovered Ghidra project did not complete.")
        XCTAssertEqual(coordinator.selected?.completedStages.filter { $0 == "Ghidra 反编译" }.count, 1)
        let recoveredEvidence = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "Ghidra 函数恢复完成" })
        XCTAssertEqual(recoveredEvidence.kind, .derived)
        XCTAssertTrue(recoveredEvidence.detail.contains("校验并恢复已保存的分析结果"), recoveredEvidence.detail)
        XCTAssertTrue(recoveredEvidence.source.contains("Skill Router"), recoveredEvidence.source)
        XCTAssertEqual(recoveredEvidence.provenance?.binarySHA256, generated.sha256)
        XCTAssertEqual(try Data(contentsOf: resultURL), resultBytes)
        XCTAssertEqual(try Data(contentsOf: headlessProject), projectMarker)

        let persisted = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(persisted.evidence.filter { $0.title == "Ghidra 函数恢复完成" }.count, 1)
        await coordinator.exportSelected(projectID: projectID)
        let archivePath = try XCTUnwrap(coordinator.projects.first { $0.id == projectID }?.exportPath)
        let archive = URL(fileURLWithPath: archivePath)
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
        let zippedFunctions = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path,
            "export/static-analysis/ghidra/functions.json"])
        XCTAssertEqual(zippedFunctions.status, 0, zippedFunctions.stderr)
        XCTAssertEqual(zippedFunctions.stdoutData, resultBytes)
        let zippedEvidence = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/evidence.json"])
        XCTAssertEqual(zippedEvidence.status, 0, zippedEvidence.stderr)
        let exportedEvidence = try JSONDecoder.revo.decode([Evidence].self, from: zippedEvidence.stdoutData)
        XCTAssertEqual(exportedEvidence.filter { $0.title == "Ghidra 函数恢复完成" }.count, 1)
    }

    func testCancelPausedResearchPersistsCancelledStateWithoutWorker() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoCancelPaused-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let store = ProjectStore(root: scratch.appendingPathComponent("Projects", isDirectory: true))
        try store.save(recoveryProject(state: .paused))
        let coordinator = ResearchCoordinator(store: store)

        coordinator.cancel()

        XCTAssertEqual(coordinator.selected?.state, .cancelled)
        XCTAssertEqual(try store.all().first?.state, .cancelled)
    }

    func testPausedResearchCanContinueOnTheSameWorkerAndPersistCompletion() async throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoResume-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let store = ProjectStore(root: scratch.appendingPathComponent("Projects", isDirectory: true))
        try store.save(recoveryProject(state: .queued))
        let coordinator = ResearchCoordinator(store: store)

        coordinator.resumeSelected()
        coordinator.pause()
        for _ in 0..<100 {
            if coordinator.selected?.state == .paused { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertEqual(coordinator.selected?.state, .paused)
        XCTAssertEqual(try store.all().first?.state, .paused)

        coordinator.resumeSelected()
        XCTAssertEqual(coordinator.selected?.state, .running)
        for _ in 0..<150 {
            if coordinator.selected?.state == .completed { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertEqual(coordinator.selected?.state, .completed)
        XCTAssertEqual(try store.all().first?.state, .completed)
    }

    func testCancellationPersistsAtResearchStageBoundary() async throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoCancel-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let store = ProjectStore(root: scratch.appendingPathComponent("Projects", isDirectory: true))
        try store.save(recoveryProject(state: .queued))
        let coordinator = ResearchCoordinator(store: store)

        coordinator.startSelected()
        coordinator.cancel()
        for _ in 0..<100 {
            if coordinator.selected?.state == .cancelled { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertEqual(coordinator.selected?.state, .cancelled)
        XCTAssertEqual(try store.all().first?.state, .cancelled)
    }

    func testInitialProjectInsertFailureDoesNotLeaveGhostProjectOrCopy() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("InitialImportWriteFailure-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: projectsRoot)
        var existing = recoveryProject(state: .completed)
        existing.id = "existing-project"
        existing.name = "Existing"
        try store.save(existing)

        let source = scratch.appendingPathComponent("owned-input.bin")
        try Data("owned import fixture".utf8).write(to: source)
        let database = projectsRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let trigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_new_project_insert BEFORE INSERT ON projects WHEN NEW.id != 'existing-project' BEGIN SELECT RAISE(ABORT, 'fixture initial import save failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", trigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        let coordinator = ResearchCoordinator(store: store)
        XCTAssertEqual(coordinator.selectedID, "existing-project")
        coordinator.importFile(source)

        XCTAssertFalse(coordinator.isImporting)
        XCTAssertTrue(coordinator.errorMessage?.contains("fixture initial import save failure") == true,
            coordinator.errorMessage ?? "The initial SQLite insert failure was not reported.")
        XCTAssertEqual(coordinator.projects.map(\.id), ["existing-project"],
            "A project that SQLite rejected must not appear as a ghost project in memory.")
        XCTAssertEqual(coordinator.selectedID, "existing-project",
            "Failed import must preserve the user's previous selection.")
        XCTAssertEqual(try store.all().map(\.id), ["existing-project"])
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: projectsRoot.path), [],
            "The failed import must remove only the newly copied project folder.")
        XCTAssertTrue(FileManager.default.fileExists(atPath: source.path),
            "The user's original input must remain untouched.")
    }

    func testMachOImportRunsManifestSkillThroughCoordinator() async throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoMachOIntake-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let store = ProjectStore(root: scratch.appendingPathComponent("Projects", isDirectory: true))
        let coordinator = ResearchCoordinator(store: store)
        coordinator.importFile(URL(fileURLWithPath: "/usr/bin/true"))

        for _ in 0..<200 {
            if coordinator.selected?.facts != nil || coordinator.selected?.state == .failed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertEqual(coordinator.selected?.state, .queued, coordinator.selected?.error ?? "No import error was recorded.")
        XCTAssertEqual(coordinator.selected?.facts?.format, "Mach-O")
        XCTAssertTrue(coordinator.selected?.completedStages.contains("Skill：mach-o-metadata") == true)
        XCTAssertTrue(coordinator.selected?.completedStages.contains("Skill：objc-metadata-recovery") == true)
        let evidence = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "mach-o-metadata 文件检查完成" })
        XCTAssertEqual(evidence.provenance?.tool, "mach-o-metadata")
        XCTAssertEqual(evidence.provenance?.binarySHA256, coordinator.selected?.facts?.sha256)
        let objectiveCEvidence = try XCTUnwrap(coordinator.selected?.evidence.first { $0.title == "Objective-C 元数据恢复完成" })
        XCTAssertEqual(objectiveCEvidence.provenance?.relatedEvidenceIDs, [evidence.id])
        XCTAssertTrue(objectiveCEvidence.detail.contains("0 个类"))
    }

    func testEvidenceSkillWritesProvenanceRecordsThroughSQLiteCoordinator() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoEvidence-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let store = ProjectStore(root: scratch.appendingPathComponent("Projects", isDirectory: true))
        let now = Date.now
        let observation = Evidence(id: "observed-1", kind: .observed, title: "Fixture output",
                                  detail: "The compiled fixture returned 1.", source: "fixture run",
                                  provenance: EvidenceProvenance(projectID: "project-1", binarySHA256: "fixture-hash",
                                                                architecture: "arm64", tool: "fixture", toolVersion: "1"))
        var scheduler = try ResearchOrchestrator(maximumActions: 3)
        scheduler.route([ResearchSignal(id: "functions-fixture", kind: .functionsRecovered,
                                        evidenceKind: .derived, detail: "Fixture Ghidra output")])
        _ = try XCTUnwrap(scheduler.nextAction(availableSkills: [.functionPrioritization]))
        var project = StudyProject(id: "project-1", name: "Fixture", originalName: "fixture", sourcePath: "/tmp/fixture",
                                   createdAt: now, updatedAt: now, state: .completed, depth: .quick,
                                   stage: "done", stageDetail: "done", completedStages: [], facts: nil,
                                   evidence: [observation], error: nil, exportPath: nil)
        project.orchestrationState = scheduler.state
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        let recovered = try XCTUnwrap(coordinator.selected?.orchestrationState)
        XCTAssertEqual(recovered.actions.first?.status, .queued)
        XCTAssertEqual(recovered.actionsStarted, 1,
            "SQLite startup recovery requeues the action but preserves its consumed attempt.")
        let verified = Evidence(id: "verified-1", kind: .verified, title: "Bounded branch check",
                                detail: "Input 10 reaches the branch.", source: "fixture comparison",
                                provenance: EvidenceProvenance(projectID: "project-1", binarySHA256: "fixture-hash",
                                    architecture: "arm64", tool: "fixture comparator", toolVersion: "1",
                                    relatedEvidenceIDs: ["observed-1"], verificationScope: "Inputs 0...31 for the fixture function"))

        let matches = try coordinator.manageEvidence(projectID: "project-1", additions: [verified], query: "branch")
        XCTAssertEqual(matches.map(\.id), ["verified-1"])
        let saved = try XCTUnwrap(try store.all().first { $0.id == "project-1" })
        XCTAssertEqual(saved.evidence.count, 2)
        XCTAssertEqual(saved.evidence[1].kind, .verified)
        XCTAssertEqual(saved.evidence[1].provenance?.binarySHA256, "fixture-hash")
    }


    func processIsLive(_ pid: pid_t, commandPart: String) -> Bool {
        guard let result = try? ProcessRunner.run("/bin/ps", ["-p", String(pid), "-o", "stat=,command="], timeout: 5),
              result.status == 0 else { return false }
        let columns = result.stdout.split(maxSplits: 1, whereSeparator: \.isWhitespace)
        guard columns.count == 2, !columns[0].hasPrefix("Z") else { return false }
        return columns[1].contains(commandPart)
    }
}
