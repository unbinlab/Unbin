import Foundation
import SQLite3
import XCTest
@testable import RevoReverse

final class SQLiteArtifactAnalyzerTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-sqlite-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    private func createSampleDatabase(named name: String = "sample.sqlite") throws -> URL {
        let dbURL = tempDir.appendingPathComponent(name)
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(dbURL.path, &db), SQLITE_OK)
        guard let handle = db else {
            XCTFail("Failed to create test SQLite DB")
            return dbURL
        }
        defer { sqlite3_close(handle) }

        let ddl = """
        PRAGMA user_version = 42;
        PRAGMA application_id = 1431192142;
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            score REAL DEFAULT 0.0,
            avatar BLOB,
            bio TEXT
        );
        CREATE INDEX idx_users_username ON users(username);
        CREATE VIEW active_users AS SELECT id, username FROM users WHERE score > 0;
        CREATE TRIGGER trg_users_insert AFTER INSERT ON users BEGIN SELECT 1; END;
        INSERT INTO users (id, username, score, avatar, bio) VALUES
            (1, 'alice', 98.5, X'DEADBEEF', '\(String(repeating: "A", count: 200))'),
            (2, 'bob', 12.0, NULL, 'short bio');
        """
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(handle, ddl, nil, nil, &errMsg)
        if let errMsg {
            let msg = String(cString: errMsg)
            sqlite3_free(errMsg)
            XCTFail("DDL failed: \(msg)")
        }
        XCTAssertEqual(rc, SQLITE_OK)
        return dbURL
    }

    func testInspectValidSQLiteDatabaseImmutableAndComplete() throws {
        let dbURL = try createSampleDatabase()
        let beforeData = try Data(contentsOf: dbURL)

        let report = try SQLiteArtifactAnalyzer.inspect(url: dbURL, maxTables: 32, maxSampleRows: 5)
        XCTAssertTrue(report.readOnlyImmutableMode)
        XCTAssertEqual(report.analyzerID, SQLiteArtifactAnalyzer.analyzerID)
        XCTAssertEqual(report.header.textEncoding, "UTF-8")
        XCTAssertEqual(report.header.userVersion, 42)
        XCTAssertEqual(report.header.applicationID, 1_431_192_142)
        XCTAssertGreaterThanOrEqual(report.header.pageSize, 512)

        XCTAssertEqual(report.tables.count, 1)
        let users = try XCTUnwrap(report.tables.first)
        XCTAssertEqual(users.name, "users")
        XCTAssertEqual(users.rowCount, 2)
        XCTAssertEqual(users.columns.map(\.name), ["id", "username", "score", "avatar", "bio"])
        XCTAssertEqual(users.sampleRows.count, 2)
        XCTAssertEqual(users.sampleRows[0]["username"], "alice")
        XCTAssertEqual(users.sampleRows[0]["avatar"], "<BLOB 4 bytes>")
        XCTAssertTrue(users.sampleRows[0]["bio"]?.hasSuffix("...") == true)
        XCTAssertEqual(users.sampleRows[1]["avatar"], "NULL")

        XCTAssertEqual(report.indexes.map(\.name), ["idx_users_username"])
        XCTAssertEqual(report.views.map(\.name), ["active_users"])
        XCTAssertEqual(report.triggers.map(\.name), ["trg_users_insert"])

        // Confirm strict immutability: file bytes unchanged and no -wal/-shm created
        let afterData = try Data(contentsOf: dbURL)
        XCTAssertEqual(beforeData, afterData)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dbURL.path + "-wal"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dbURL.path + "-shm"))
    }

    func testInspectDetectsWALSidecarWarningWithoutMutation() throws {
        let dbURL = try createSampleDatabase(named: "with_wal.sqlite")
        let walURL = URL(fileURLWithPath: dbURL.path + "-wal")
        try Data(repeating: 0x55, count: 64).write(to: walURL)

        let report = try SQLiteArtifactAnalyzer.inspect(url: dbURL)
        XCTAssertTrue(report.sidecarFiles.contains { $0.suffix == "-wal" && $0.sizeBytes == 64 })
        XCTAssertTrue(report.warnings.contains { $0.contains("-wal") })
    }

    func testFailClosedOnTruncatedAndInvalidMagicFiles() throws {
        let truncatedURL = tempDir.appendingPathComponent("tiny.sqlite")
        try Data("SQLite format 3\0".utf8).write(to: truncatedURL)
        XCTAssertThrowsError(try SQLiteArtifactAnalyzer.inspect(url: truncatedURL)) { error in
            XCTAssertEqual(error as? SQLiteArtifactError, .truncatedFile(16))
        }

        let bogusURL = tempDir.appendingPathComponent("bogus.sqlite")
        try Data(repeating: 0x42, count: 256).write(to: bogusURL)
        XCTAssertFalse(SQLiteArtifactAnalyzer.isValidSQLiteHeader(at: bogusURL))
        XCTAssertThrowsError(try SQLiteArtifactAnalyzer.inspect(url: bogusURL)) { error in
            XCTAssertEqual(error as? SQLiteArtifactError, .invalidMagic)
        }
    }

    func testMCPInspectSQLiteDatabaseAndSecurityGuards() async throws {
        let dbURL = try createSampleDatabase(named: "mcp_target.sqlite")
        let target = WorkbenchMCPTarget(
            id: "sqlite-target",
            name: "mcp_target.sqlite",
            binaryURL: dbURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "artifact"
        )
        let server = WorkbenchMCPServer(targets: [target])

        let okLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_sqlite_database","arguments":{"target_id":"sqlite-target","max_sample_rows":1}}}"#
        )
        let text = try XCTUnwrap(okLine)
        XCTAssertTrue(text.contains("\"isError\":false"))
        XCTAssertTrue(text.contains("userVersion"))
        XCTAssertTrue(text.contains("readOnlyImmutableMode"))

        // Reject arbitrary path argument (target isolation)
        let pathLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"unbin_inspect_sqlite_database","arguments":{"target_id":"sqlite-target","path":"/etc/passwd"}}}"#
        )
        XCTAssertTrue(pathLine?.contains("TARGET_ISOLATION_VIOLATION") == true)

        // Reject write/execute privilege escalation
        let execLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"unbin_inspect_sqlite_database","arguments":{"target_id":"sqlite-target","allow_execute":true}}}"#
        )
        XCTAssertTrue(execLine?.contains("PERMISSION_DENIED_READ_ONLY") == true)
    }
}
