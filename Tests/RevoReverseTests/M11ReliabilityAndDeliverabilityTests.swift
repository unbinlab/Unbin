import CSQLite
import Darwin
import Foundation
import XCTest
@testable import RevoReverse

final class M11ReliabilityAndDeliverabilityTests: XCTestCase {

    private final class ScriptedProvider: UnifiedAIProvider, @unchecked Sendable {
        let providerID = "m11-scripted"
        let displayName = "M11 Scripted"
        let supportedTransports: [SemanticTransport] = [.openAIChat]
        private let responses: [Result<String, AIProviderError>]
        private var index = 0

        init(responses: [Result<String, AIProviderError>]) {
            self.responses = responses
        }

        func capabilities(for configuration: SemanticProviderConfiguration) -> AIProviderCapabilities {
            AIProviderCapabilities(
                providerID: providerID, displayName: displayName, transport: configuration.transport,
                deploymentScope: .localLoopback, authModes: [.noneLoopback],
                supportsStructuredJSONSchema: true, supportsToolCalling: true,
                supportsModelDiscovery: false, supportsStreaming: false,
                requiresRemoteAuthorization: false, requiresAPIKey: false, maxRecommendedPromptBytes: 65_536
            )
        }

        func discoverModels(for configuration: SemanticProviderConfiguration, authPolicy: AIProviderAuthPolicy) async throws -> AIModelDiscoveryReport {
            AIModelDiscoveryReport(
                providerID: providerID, transport: configuration.transport,
                deploymentScope: .localLoopback, models: [configuration.model], source: "m11-test", warnings: []
            )
        }

        func complete(_ request: AIUnifiedRequest, authPolicy: AIProviderAuthPolicy) async throws -> AIUnifiedResponse {
            if request.cancellationToken?.isCancelled == true { throw AIProviderError.cancelled }
            let item = responses[min(index, max(0, responses.count - 1))]
            index += 1
            switch item {
            case .failure(let error):
                throw error
            case .success(let text):
                return AIUnifiedResponse(
                    providerID: providerID, transport: request.configuration.transport,
                    deploymentScope: .localLoopback, provenance: .testMock, returnedModel: request.configuration.model,
                    rawText: text, validatedJSONText: text, estimatedInputTokens: 24, estimatedOutputTokens: 16,
                    reportedUsage: SemanticTokenUsage(inputTokens: 24, outputTokens: 16, totalTokens: 40, reportingProtocol: "m11-test"),
                    latencyMs: 1.0
                )
            }
        }
    }

    private func makeTempDir(tag: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-m11-rel-\(tag)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func makeProject(id: String, name: String) -> StudyProject {
        StudyProject(
            id: id,
            name: name,
            originalName: "\(name).macho",
            sourcePath: "/tmp/\(name).macho",
            createdAt: Date(timeIntervalSince1970: 1_700_000_000),
            updatedAt: Date(timeIntervalSince1970: 1_700_000_100),
            state: .completed,
            depth: .quick,
            stage: "Completed",
            stageDetail: "Static analysis done",
            completedStages: ["static"],
            facts: nil,
            evidence: [Evidence(kind: .observed, title: "Mach-O", detail: "arm64", source: "StaticAnalyzer")],
            error: nil,
            exportPath: nil
        )
    }

    // MARK: - 1. Disk-Full (ENOSPC) Failure Injection

    @MainActor
    func testProjectStoreENOSPCAndSQLiteFullPreservePriorValidProjects() throws {
        let root = try makeTempDir(tag: "proj-enospc")
        defer { try? FileManager.default.removeItem(at: root) }
        let projectsDir = root.appendingPathComponent("Projects", isDirectory: true)

        let store = ProjectStore(root: projectsDir)
        defer { try? store.close() }
        let baseline = makeProject(id: "proj-valid-1", name: "ValidOne")
        try store.save(baseline)

        // Inject ENOSPC via atomic preSaveHook
        store.preSaveHook = { _ in
            throw POSIXError(.ENOSPC)
        }
        let second = makeProject(id: "proj-fail-2", name: "FailTwo")
        XCTAssertThrowsError(try store.save(second)) { error in
            let posix = error as? POSIXError
            XCTAssertEqual(posix?.code, .ENOSPC)
        }

        // Prior valid project must remain completely intact
        store.preSaveHook = nil
        let loaded = try store.all()
        XCTAssertEqual(loaded.map(\.id), ["proj-valid-1"])
        XCTAssertEqual(loaded.first?.evidence.count, 1)

        // Also verify genuine SQLite SQLITE_FULL handling against an isolated SQLite DB capped by PRAGMA max_page_count
        let capDBURL = root.appendingPathComponent("capped.sqlite")
        var capHandle: OpaquePointer?
        XCTAssertEqual(sqlite3_open(capDBURL.path, &capHandle), SQLITE_OK)
        defer { if let capHandle { sqlite3_close(capHandle) } }
        XCTAssertEqual(sqlite3_exec(capHandle, "CREATE TABLE t (x BLOB); PRAGMA max_page_count = 2;", nil, nil, nil), SQLITE_OK)
        let bigBlobSQL = "INSERT INTO t (x) VALUES (zeroblob(16384));"
        let fullCode = sqlite3_exec(capHandle, bigBlobSQL, nil, nil, nil)
        XCTAssertEqual(fullCode, 13, "Expected SQLITE_FULL (13)")
    }

    func testAgentCheckpointAndEvidenceBundleENOSPCLeavePriorValidArtifactsIntact() throws {
        let root = try makeTempDir(tag: "atomic-enospc")
        defer { try? FileManager.default.removeItem(at: root) }

        // 1. AgentSessionPersistenceStore ENOSPC
        let sha = String(repeating: "a", count: 64)
        let binding = AgentSessionBinding(projectID: "p-enospc", targetID: "t", targetSHA256: sha, workspaceRoot: root.path)
        let record = AgentSessionRecord(
            sessionID: "sess-enospc", binding: binding, state: .paused, role: .deepAnalysis,
            budget: AIOrchestrationBudget(), usage: AIOrchestrationUsage(), activeGrants: []
        )
        let initialSession = AgentPersistedSession(
            record: record, goalPrompt: "Initial goal", inputStateDigest: "dig1",
            planSteps: ["Step 1"], transcript: [], events: [],
            executedExpensiveFingerprints: [], completedTurns: 1,
            finalAnswer: nil, failureReason: nil, provenanceCounts: [:]
        )
        let cpURL = root.appendingPathComponent("checkpoint.json")
        let initialDigest = try AgentSessionPersistenceStore.save(initialSession, to: cpURL)

        var updatedSession = initialSession
        updatedSession.completedTurns = 2
        updatedSession.finalAnswer = "Should fail to persist"
        XCTAssertThrowsError(
            try AgentSessionPersistenceStore.save(updatedSession, to: cpURL, writeData: { _, _ in
                throw POSIXError(.ENOSPC)
            })
        ) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .ENOSPC)
        }

        let reloaded = try AgentSessionPersistenceStore.load(from: cpURL)
        XCTAssertEqual(reloaded.completedTurns, 1)
        XCTAssertEqual(reloaded.record.checkpointDigestSHA256, initialDigest)
        XCTAssertTrue(AgentCLI.verifyCheckpointIntegrity(reloaded))

        // 2. PortableEvidenceBundleService ENOSPC mid-export
        let ghidra = GhidraResult(
            schemaVersion: 1, program: "demo", languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default", truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main", entryAddress: "0x1000", imageRelativeOffset: "0x1000",
                    signature: "int _main(void)", bodyBytes: 16, thunk: false,
                    decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "int _main(void) { return 0; }"
                )
            ],
            sha256: sha
        )
        let bundleDir = root.appendingPathComponent("evidence-bundle", isDirectory: true)
        _ = try PortableEvidenceBundleService.exportBundle(
            to: bundleDir, targetName: "demo", facts: nil, ghidraResult: ghidra, unknownLedger: nil
        )
        var writeCount = 0
        XCTAssertThrowsError(
            try PortableEvidenceBundleService.exportBundle(
                to: bundleDir, targetName: "demo-v2", facts: nil, ghidraResult: ghidra, unknownLedger: nil,
                writeData: { data, dest in
                    writeCount += 1
                    if writeCount >= 2 {
                        throw POSIXError(.ENOSPC)
                    }
                    try data.write(to: dest, options: .atomic)
                }
            )
        ) { error in
            XCTAssertEqual((error as? POSIXError)?.code, .ENOSPC)
        }

        let verified = PortableEvidenceBundleService.verifyAndImportBundle(from: bundleDir)
        XCTAssertTrue(verified.valid, "Prior valid bundle must survive mid-export ENOSPC: \(verified.issues)")
        XCTAssertEqual(verified.manifest?.targetName, "demo")
    }

    // MARK: - 2. Whole-DB SQLite Header & -wal Corruption

    @MainActor
    func testWholeDatabaseHeaderAndWALCorruptionFailClosedSafely() throws {
        // Case A: Corrupt SQLite file header
        let rootHeader = try makeTempDir(tag: "db-header-corrupt")
        defer { try? FileManager.default.removeItem(at: rootHeader) }
        let projectsHeader = rootHeader.appendingPathComponent("Projects", isDirectory: true)
        let store1 = ProjectStore(root: projectsHeader)
        try store1.save(makeProject(id: "p1", name: "One"))
        try store1.close()

        let dbURL = rootHeader.appendingPathComponent("projects.sqlite")
        var dbBytes = try Data(contentsOf: dbURL)
        XCTAssertGreaterThan(dbBytes.count, 64)
        for idx in 0..<32 { dbBytes[idx] = 0xFF }
        try dbBytes.write(to: dbURL, options: .atomic)

        let reopenedHeader = ProjectStore(root: projectsHeader)
        XCTAssertNotNil(reopenedHeader.initializationError)
        XCTAssertThrowsError(try reopenedHeader.all())
        XCTAssertThrowsError(try reopenedHeader.loadAvailableProjects())
        XCTAssertThrowsError(try reopenedHeader.save(makeProject(id: "p2", name: "Two")))
        let coordHeader = ResearchCoordinator(store: reopenedHeader)
        XCTAssertTrue(coordHeader.projects.isEmpty)
        XCTAssertNotNil(coordHeader.errorMessage)

        // Case B: Corrupt / truncated -wal file while main DB has committed baseline
        let rootWAL = try makeTempDir(tag: "db-wal-corrupt")
        defer { try? FileManager.default.removeItem(at: rootWAL) }
        let projectsWAL = rootWAL.appendingPathComponent("Projects", isDirectory: true)
        let liveStore = ProjectStore(root: projectsWAL)
        try liveStore.save(makeProject(id: "committed-1", name: "Committed"))
        try liveStore.close()

        // Re-open with raw handle, write uncommitted WAL frames without checkpointing, then corrupt -wal
        let walDBURL = rootWAL.appendingPathComponent("projects.sqlite")
        let walFileURL = rootWAL.appendingPathComponent("projects.sqlite-wal")
        var rawDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open(walDBURL.path, &rawDB), SQLITE_OK)
        XCTAssertEqual(sqlite3_exec(rawDB, "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;", nil, nil, nil), SQLITE_OK)
        let payloadData = try JSONEncoder.revo.encode(makeProject(id: "wal-2", name: "WalSecond"))
        let hexPayload = payloadData.map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(
            sqlite3_exec(rawDB, "INSERT INTO projects (id,name,state,updated,payload) VALUES ('wal-2','WalSecond','completed',1700000200,X'\(hexPayload)');", nil, nil, nil),
            SQLITE_OK
        )
        // Snapshot the WAL bytes before closing so we can inject a truncated/corrupted WAL
        let walSnapshot = try Data(contentsOf: walFileURL)
        sqlite3_close(rawDB)

        var corruptedWAL = walSnapshot.prefix(max(32, walSnapshot.count / 2))
        if corruptedWAL.count >= 40 {
            corruptedWAL[corruptedWAL.count - 1] ^= 0xFF
            corruptedWAL[corruptedWAL.count - 2] ^= 0xFF
        } else {
            corruptedWAL.append(Data(repeating: 0xAA, count: 24))
        }
        try corruptedWAL.write(to: walFileURL, options: .atomic)

        let recoveredStore = ProjectStore(root: projectsWAL)
        defer { try? recoveredStore.close() }
        if recoveredStore.initializationError == nil {
            let report = try recoveredStore.loadAvailableProjects()
            XCTAssertTrue(report.projects.contains { $0.id == "committed-1" })
            XCTAssertTrue(report.issues.isEmpty)
        } else {
            XCTAssertThrowsError(try recoveredStore.all())
        }
    }

    // MARK: - 3. SQLITE_BUSY Contention, Hung Subprocess Group Reaping & Cancel/Pause/Resume

    @MainActor
    func testSQLiteBusyContentionRecoveryAndFailClosedTimeout() throws {
        let root = try makeTempDir(tag: "sqlite-busy")
        defer { try? FileManager.default.removeItem(at: root) }
        let projectsDir = root.appendingPathComponent("Projects", isDirectory: true)

        let setupStore = ProjectStore(root: projectsDir)
        try setupStore.save(makeProject(id: "base-1", name: "BaseOne"))
        try setupStore.close()

        let dbURL = root.appendingPathComponent("projects.sqlite")

        // A. Short exclusive lock (0.2s): 5000ms busy_timeout waits cleanly and succeeds
        final class HandleBox: @unchecked Sendable {
            let db: OpaquePointer?
            init(_ db: OpaquePointer?) { self.db = db }
        }
        var lockDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open(dbURL.path, &lockDB), SQLITE_OK)
        XCTAssertEqual(sqlite3_exec(lockDB, "BEGIN EXCLUSIVE;", nil, nil, nil), SQLITE_OK)
        let lockBox = HandleBox(lockDB)
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) {
            sqlite3_exec(lockBox.db, "COMMIT;", nil, nil, nil)
            sqlite3_close(lockBox.db)
        }

        let patientStore = ProjectStore(root: projectsDir, busyTimeoutMilliseconds: 5000)
        defer { try? patientStore.close() }
        try patientStore.save(makeProject(id: "after-wait-2", name: "AfterWait"))
        XCTAssertEqual(try patientStore.all().count, 2)

        // B. Sustained exclusive lock with short busy timeout: fails closed with SQLITE_BUSY (5)
        var longLockDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open(dbURL.path, &longLockDB), SQLITE_OK)
        XCTAssertEqual(sqlite3_exec(longLockDB, "BEGIN EXCLUSIVE;", nil, nil, nil), SQLITE_OK)
        defer {
            sqlite3_exec(longLockDB, "ROLLBACK;", nil, nil, nil)
            sqlite3_close(longLockDB)
        }

        let fastFailStore = ProjectStore(root: projectsDir, busyTimeoutMilliseconds: 30)
        defer { try? fastFailStore.close() }
        if let initErr = fastFailStore.initializationError {
            guard case ProjectStoreError.sqlite(_, let code, _) = initErr else {
                return XCTFail("Expected SQLITE_BUSY error, got \(initErr)")
            }
            XCTAssertEqual(code, 5, "Expected SQLITE_BUSY (5)")
        } else {
            XCTAssertThrowsError(try fastFailStore.save(makeProject(id: "blocked-3", name: "Blocked"))) { err in
                guard case ProjectStoreError.sqlite(_, let code, _) = err else {
                    return XCTFail("Expected SQLITE_BUSY error, got \(err)")
                }
                XCTAssertEqual(code, 5, "Expected SQLITE_BUSY (5)")
            }
        }
    }

    func testProcessRunnerTimeoutReapsSpawnedChildProcessGroup() throws {
        let root = try makeTempDir(tag: "pgid-reap")
        defer { try? FileManager.default.removeItem(at: root) }
        let pidFile = root.appendingPathComponent("child.pid")

        let script = "sleep 30 & echo $! > '\(pidFile.path)'; wait"
        let start = Date()
        XCTAssertThrowsError(
            try ProcessRunner.run("/bin/sh", ["-c", script], timeout: 0.4)
        ) { error in
            guard case ProcessRunnerError.timedOut = error else {
                XCTFail("Expected timedOut, got \(error)")
                return
            }
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 3.0)

        let pidText = try String(contentsOf: pidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let childPID = try XCTUnwrap(pid_t(pidText))
        // Verify the background child spawned by /bin/sh was reaped with the process group
        let probe = kill(childPID, 0)
        XCTAssertEqual(probe, -1)
        XCTAssertEqual(errno, ESRCH, "Spawned child PID \(childPID) should have been reaped")
    }

    func testAgentLoopCancelPauseAndApprovalResumeReentrancy() async throws {
        let root = try makeTempDir(tag: "loop-reentrant")
        defer { try? FileManager.default.removeItem(at: root) }

        let binaryURL = root.appendingPathComponent("demo.bin")
        try Data([0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0]).write(to: binaryURL)
        let srcDir = root.appendingPathComponent("RecoveredCandidates", isDirectory: true)
        try FileManager.default.createDirectory(at: srcDir, withIntermediateDirectories: true)
        try "int ok(void) { return 1; }\n".write(to: srcDir.appendingPathComponent("ok.c"), atomically: true, encoding: .utf8)

        let sha = String(repeating: "9", count: 64)
        let context = ProjectAgentActionContext(
            sessionID: "sess-reentrant",
            binding: AgentSessionBinding(projectID: "p-reen", targetID: "demo.bin", targetSHA256: sha, workspaceRoot: root.path),
            binaryURL: binaryURL,
            workspaceRootURL: root,
            controlledBuildHandler: { url in "syntax_ok:\(url.lastPathComponent)" }
        )
        let cpURL = root.appendingPathComponent("checkpoint.json")
        let cfg = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
            model: "local", credentialAccount: "unused", timeoutSeconds: 30, transport: .openAIChat
        )
        let grantStore = AgentPermissionGrantStore()
        let token = ProcessCancellationToken()

        // Run 1: Turn 1 read-only tool succeeds, then cancel before Turn 2
        let p1 = ScriptedProvider(responses: [
            .success(#"{"decision":"call_tool","action_summary":"Overview","tool_name":"project.overview","arguments":{}}"#),
            .success(#"{"decision":"final_answer","action_summary":"Unreachable","final_answer":"Unreachable"}"#)
        ])
        let rt1 = AgentLoopRuntime(routingPolicy: AIModelRoutingPolicy(defaultCandidates: [cfg]), providerResolver: { _ in p1 })
        let cancelled = try await rt1.run(
            sessionID: "sess-reentrant", goalPrompt: "Analyze demo", context: context,
            grantStore: grantStore, checkpointURL: cpURL, cancellationToken: token,
            onEvent: { if $0.kind == .checkpointSaved { token.cancel() } }
        )
        XCTAssertEqual(cancelled.session.record.state, .cancelled)
        XCTAssertEqual(cancelled.session.completedTurns, 1)

        // Run 2: Resume hits controlled build -> pauses with awaitingApproval
        let p2 = ScriptedProvider(responses: [
            .success(#"{"decision":"call_tool","action_summary":"Check ok.c","tool_name":"build.run_controlled_syntax_check","arguments":{"relative_source_path":"RecoveredCandidates/ok.c"}}"#),
            .success(#"{"decision":"final_answer","action_summary":"Done","final_answer":"Verified after cancel and approval pause."}"#)
        ])
        let rt2 = AgentLoopRuntime(routingPolicy: AIModelRoutingPolicy(defaultCandidates: [cfg]), providerResolver: { _ in p2 })
        let paused = try await rt2.resume(
            checkpointURL: cpURL, additionalUserInput: nil, context: context, grantStore: grantStore
        )
        XCTAssertEqual(paused.session.record.state, .awaitingApproval)
        XCTAssertNotNil(paused.session.pendingApprovalAction)

        // Run 3: Grant single-action approval -> resume completes cleanly
        grantStore.issueGrant(sideEffectClass: .controlledBuild, scope: .singleAction, targetSHA256: sha)
        let completed = try await rt2.resume(
            checkpointURL: cpURL, additionalUserInput: nil, context: context, grantStore: grantStore
        )
        XCTAssertEqual(completed.session.record.state, .completed)
        XCTAssertEqual(completed.session.completedTurns, 3)
        XCTAssertEqual(completed.session.finalAnswer, "Verified after cancel and approval pause.")
        XCTAssertTrue(completed.session.events.contains { $0.kind == .sessionResumed })
        XCTAssertTrue(completed.session.events.contains { $0.kind == .approvalResolved })
    }

    // MARK: - 4. Environment Diagnostics & CLI Interop

    func testEnvironmentDiagnosticsDetectsCoreAndMissingOverridesFailClosed() throws {
        let missingReport = EnvironmentDiagnostics.inspect(environment: [
            "HOME": "/tmp/unbin-clean-home",
            "UNBIN_APP_SUPPORT_DIR": "/tmp/unbin-clean-support",
            "UNBIN_GHIDRA_HOME": "/nonexistent/ghidra",
            "UNBIN_JAVA_HOME": "/nonexistent/java",
            "REVO_Z3_PATH": "/nonexistent/z3"
        ])
        XCTAssertEqual(missingReport.schemaVersion, EnvironmentDiagnosticReport.currentSchema)
        XCTAssertFalse(missingReport.decompileReady)
        XCTAssertFalse(missingReport.z3Ready)
        let byID = Dictionary(uniqueKeysWithValues: missingReport.tools.map { ($0.toolID, $0) })
        XCTAssertEqual(byID["ghidra"]?.available, false)
        XCTAssertEqual(byID["openjdk"]?.available, false)
        XCTAssertEqual(byID["z3"]?.available, false)
        XCTAssertTrue(byID["ghidra"]?.remediation.contains("/nonexistent/ghidra") == true)
        XCTAssertEqual(byID["clang"]?.available, true)
        XCTAssertEqual(byID["codesign"]?.available, true)

        // Verify cli ghidra-interop round-trip export & import exit 0
        let root = try makeTempDir(tag: "cli-interop")
        defer { try? FileManager.default.removeItem(at: root) }
        let sha = String(repeating: "c", count: 64)
        let ghidra = GhidraResult(
            schemaVersion: 1, program: "demo", languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default", truncated: false,
            functions: [
                GhidraFunction(
                    name: "_check", entryAddress: "0x1000", imageRelativeOffset: "0x1000",
                    signature: "int _check(int a)", bodyBytes: 32, thunk: false,
                    decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "int _check(int a) { return a; }"
                )
            ],
            sha256: sha
        )
        let ghidraURL = root.appendingPathComponent("ghidra.json")
        let exchangeURL = root.appendingPathComponent("exchange.json")
        try JSONEncoder.revo.encode(ghidra).write(to: ghidraURL)

        let exportExit = GhidraRoundTripInteropCLI.runCLI(args: [
            "--mode", "export", "--ghidra-json", ghidraURL.path, "--output-json", exchangeURL.path
        ])
        XCTAssertEqual(exportExit, 0)
        XCTAssertTrue(FileManager.default.fileExists(atPath: exchangeURL.path))

        let importExit = GhidraRoundTripInteropCLI.runCLI(args: [
            "--mode", "import", "--ghidra-json", ghidraURL.path, "--exchange-json", exchangeURL.path
        ])
        XCTAssertEqual(importExit, 0)
    }
}
