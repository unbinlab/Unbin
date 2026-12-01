import XCTest
import CSQLite
@testable import RevoReverse

@MainActor
final class ProjectStoreTests: XCTestCase {
    func testCloseIsIdempotentAndPersistsRowsForReopen() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoProjectStoreClose-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = ProjectStore(root: root.appendingPathComponent("Projects", isDirectory: true))
        defer { try? store.close() }
        let project = StudyProject(id: "store-close-fixture", name: "Fixture", originalName: "fixture.macho",
            sourcePath: "/tmp/fixture.macho", createdAt: .now, updatedAt: .now,
            state: .completed, depth: .quick, stage: "完成", stageDetail: "",
            completedStages: [], facts: nil, evidence: [], error: nil, exportPath: nil)
        try store.save(project)

        try store.close()
        try store.close()
        XCTAssertThrowsError(try store.all(), "A closed store must fail closed instead of using a stale handle.")

        let reopened = ProjectStore(root: root.appendingPathComponent("Projects", isDirectory: true))
        defer { try? reopened.close() }
        XCTAssertEqual(try reopened.all().map(\.id), [project.id])
    }

    func testRejectsEmptyProjectIDFailClosed() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoProjectStoreEmptyID-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = ProjectStore(root: root.appendingPathComponent("Projects", isDirectory: true))
        defer { try? store.close() }
        let blankProject = StudyProject(id: "   ", name: "Blank", originalName: "blank.macho",
            sourcePath: "/tmp/blank.macho", createdAt: .now, updatedAt: .now,
            state: .queued, depth: .quick, stage: "排队中", stageDetail: "",
            completedStages: [], facts: nil, evidence: [], error: nil, exportPath: nil)
        XCTAssertThrowsError(try store.save(blankProject))
        XCTAssertTrue(try store.all().isEmpty)
    }

    func testBadRowIsolationPreservesValidProjectsAndLeavesCorruptRowsIntactByteForByte() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoProjectStoreBadRows-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let projectsRoot = root.appendingPathComponent("Projects", isDirectory: true)

        let store = ProjectStore(root: projectsRoot)
        let validA = StudyProject(id: "valid-a", name: "Valid A", originalName: "a.macho",
            sourcePath: "/tmp/a.macho", createdAt: Date(timeIntervalSince1970: 1_700_000_000),
            updatedAt: Date(timeIntervalSince1970: 1_700_000_100),
            state: .completed, depth: .quick, stage: "完成", stageDetail: "已核验",
            completedStages: ["静态分析"], facts: nil,
            evidence: [
                Evidence(kind: .observed, title: "Mach-O Header", detail: "arm64 mh_execute", source: "StaticAnalyzer"),
                Evidence(kind: .verified, title: "Bounded Parity", detail: "6/6 cases matched", source: "SourceProjectGenerator")
            ], error: nil, exportPath: nil)
        let validB = StudyProject(id: "valid-b", name: "Valid B", originalName: "b.macho",
            sourcePath: "/tmp/b.macho", createdAt: Date(timeIntervalSince1970: 1_700_000_050),
            updatedAt: Date(timeIntervalSince1970: 1_700_000_200),
            state: .paused, depth: .standard, stage: "静态分析", stageDetail: "已暂停",
            completedStages: [], facts: nil,
            evidence: [
                Evidence(kind: .derived, title: "Candidate Helper", detail: "derived from call graph", source: "GhidraAdapter")
            ], error: nil, exportPath: nil)
        try store.save(validA)
        try store.save(validB)
        try store.close()

        // Inject 3 distinct bad rows directly into SQLite:
        // 1. Empty BLOB payload
        // 2. Truncated/corrupt JSON payload
        // 3. Valid JSON whose internal `id` mismatches the SQLite primary key
        let dbURL = root.appendingPathComponent("projects.sqlite")
        var rawDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open(dbURL.path, &rawDB), SQLITE_OK)
        defer { if let rawDB { sqlite3_close(rawDB) } }

        let mismatchedPayload = try JSONEncoder.revo.encode(validA)
        let truncatedBytes = Data("{\"id\":\"bad-json\",\"name\":\"Truncated".utf8)

        XCTAssertEqual(
            sqlite3_exec(rawDB, "INSERT INTO projects (id,name,state,updated,payload) VALUES ('bad-empty','Empty Row','running',1700000150,X'');", nil, nil, nil),
            SQLITE_OK
        )

        var stmt: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(rawDB, "INSERT INTO projects (id,name,state,updated,payload) VALUES (?,?,?,?,?);", -1, &stmt, nil), SQLITE_OK)
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        sqlite3_bind_text(stmt, 1, "bad-json", -1, transient)
        sqlite3_bind_text(stmt, 2, "Truncated JSON Row", -1, transient)
        sqlite3_bind_text(stmt, 3, "paused", -1, transient)
        sqlite3_bind_double(stmt, 4, 1_700_000_160)
        _ = truncatedBytes.withUnsafeBytes { sqlite3_bind_blob(stmt, 5, $0.baseAddress, Int32($0.count), transient) }
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_DONE)
        sqlite3_finalize(stmt)

        stmt = nil
        XCTAssertEqual(sqlite3_prepare_v2(rawDB, "INSERT INTO projects (id,name,state,updated,payload) VALUES (?,?,?,?,?);", -1, &stmt, nil), SQLITE_OK)
        sqlite3_bind_text(stmt, 1, "bad-id-mismatch", -1, transient)
        sqlite3_bind_text(stmt, 2, "Mismatched ID Row", -1, transient)
        sqlite3_bind_text(stmt, 3, "completed", -1, transient)
        sqlite3_bind_double(stmt, 4, 1_700_000_170)
        _ = mismatchedPayload.withUnsafeBytes { sqlite3_bind_blob(stmt, 5, $0.baseAddress, Int32($0.count), transient) }
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_DONE)
        sqlite3_finalize(stmt)

        sqlite3_close(rawDB)
        rawDB = nil

        // Reopen store and verify isolation
        let reopened = ProjectStore(root: projectsRoot)
        defer { try? reopened.close() }
        let report = try reopened.loadAvailableProjects()
        XCTAssertEqual(report.projects.map(\.id), ["valid-b", "valid-a"])
        XCTAssertEqual(report.projects.first(where: { $0.id == "valid-a" })?.evidence.count, 2)
        XCTAssertEqual(report.issues.map(\.projectID), ["bad-id-mismatch", "bad-json", "bad-empty"])
        let mismatchReason = report.issues.first(where: { $0.projectID == "bad-id-mismatch" })?.reason ?? ""
        XCTAssertTrue(mismatchReason.contains("mismatches") || mismatchReason.contains("不一致"), mismatchReason)

        // Strict all() must fail closed when any bad row exists
        XCTAssertThrowsError(try reopened.all()) { error in
            guard case ProjectStoreError.corruptProject = error else {
                return XCTFail("Expected corruptProject error, got \(error)")
            }
        }

        // Saving a new valid project must not destroy or alter the isolated bad rows
        let validC = StudyProject(id: "valid-c", name: "Valid C", originalName: "c.macho",
            sourcePath: "/tmp/c.macho", createdAt: .now, updatedAt: Date(timeIntervalSince1970: 1_700_000_300),
            state: .queued, depth: .quick, stage: "排队中", stageDetail: "",
            completedStages: [], facts: nil, evidence: [], error: nil, exportPath: nil)
        try reopened.save(validC)

        // Verify ResearchCoordinator surfaces issues while keeping all 3 valid projects usable
        let coordinator = ResearchCoordinator(store: reopened)
        XCTAssertEqual(coordinator.projects.map(\.id), ["valid-c", "valid-b", "valid-a"])
        XCTAssertEqual(coordinator.projectStoreIssues.count, 3)

        // Verify raw truncated JSON bytes remain intact in SQLite
        var checkDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open(dbURL.path, &checkDB), SQLITE_OK)
        defer { if let checkDB { sqlite3_close(checkDB) } }
        var selectStmt: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(checkDB, "SELECT payload FROM projects WHERE id = 'bad-json';", -1, &selectStmt, nil), SQLITE_OK)
        defer { sqlite3_finalize(selectStmt) }
        XCTAssertEqual(sqlite3_step(selectStmt), SQLITE_ROW)
        let rawLen = Int(sqlite3_column_bytes(selectStmt, 0))
        let rawPtr = sqlite3_column_blob(selectStmt, 0)
        XCTAssertNotNil(rawPtr)
        let persistedBadBytes = Data(bytes: rawPtr!, count: rawLen)
        XCTAssertEqual(persistedBadBytes, truncatedBytes)
    }

    func testCorruptDatabaseFileFailsClosedWithoutCrashingCoordinator() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoProjectStoreCorruptFile-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let dbURL = root.appendingPathComponent("projects.sqlite")
        try Data("NOT A VALID SQLITE DATABASE HEADER -- CORRUPT BYTES".utf8).write(to: dbURL)

        let store = ProjectStore(root: root.appendingPathComponent("Projects", isDirectory: true))
        XCTAssertNotNil(store.initializationError)
        XCTAssertThrowsError(try store.all())
        XCTAssertThrowsError(try store.loadAvailableProjects())

        let coordinator = ResearchCoordinator(store: store)
        XCTAssertTrue(coordinator.projects.isEmpty)
        XCTAssertNotNil(coordinator.errorMessage)
    }

    func testWALCrashRecoveryAndCoordinatorRestartPreservesProjectsAndEvidence() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoProjectStoreWALCrash-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let projectsRoot = root.appendingPathComponent("Projects", isDirectory: true)

        // Simulate a live store that writes in WAL mode and is NOT cleanly closed before a crash snapshot
        let liveStore = ProjectStore(root: projectsRoot)
        defer { try? liveStore.close() }

        let evidence: [Evidence] = [
            Evidence(kind: .observed, title: "Mach-O Binary", detail: "ARM64 executable, 16384 bytes", source: "StaticAnalyzer"),
            Evidence(kind: .derived, title: "Key Schedule", detail: "XOR/rotate loop at 0x100003f00", source: "GhidraAdapter"),
            Evidence(kind: .verified, title: "Z3 Model", detail: "SAT model verified on target", source: "Z3ConstraintSolver")
        ]
        let runningProject = StudyProject(id: "crash-recovery-proj", name: "CrashFixture",
            originalName: "crash_fixture.macho", sourcePath: "/tmp/crash_fixture.macho",
            createdAt: Date(timeIntervalSince1970: 1_700_000_000),
            updatedAt: Date(timeIntervalSince1970: 1_700_000_500),
            state: .running, depth: .standard, stage: "反编译分析", stageDetail: "正在导出函数",
            completedStages: ["静态检查"], facts: nil, evidence: evidence, error: nil, exportPath: nil)
        try liveStore.save(runningProject)

        // Open a second store against the same live WAL database (testing busy_timeout + WAL visibility)
        let restartedStore = ProjectStore(root: projectsRoot)
        defer { try? restartedStore.close() }
        let coordinator = ResearchCoordinator(store: restartedStore)

        let recovered = try XCTUnwrap(coordinator.projects.first(where: { $0.id == "crash-recovery-proj" }))
        XCTAssertEqual(recovered.state, .paused, "A running project must recover to paused after restart")
        XCTAssertEqual(recovered.evidence.count, 3)
        XCTAssertEqual(recovered.evidence.map(\.kind), [.observed, .derived, .verified])
        XCTAssertEqual(recovered.completedStages, ["静态检查"])

        // Verify the recovered paused state was durably persisted and survives a second restart
        let secondRestart = ProjectStore(root: projectsRoot)
        defer { try? secondRestart.close() }
        let persistedAfterRecovery = try XCTUnwrap(try secondRestart.all().first(where: { $0.id == "crash-recovery-proj" }))
        XCTAssertEqual(persistedAfterRecovery.state, .paused)
        XCTAssertEqual(persistedAfterRecovery.evidence.map(\.id), evidence.map(\.id))
        XCTAssertEqual(persistedAfterRecovery.evidence.map(\.title), evidence.map(\.title))
        XCTAssertEqual(persistedAfterRecovery.evidence.map(\.detail), evidence.map(\.detail))
    }
}
