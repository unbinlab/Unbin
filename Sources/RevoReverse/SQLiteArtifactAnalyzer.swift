import CryptoKit
import Foundation
import SQLite3

// MARK: - SQLite Artifact Static Analyzer (Read-Only, Immutable Mode)

public enum SQLiteArtifactError: Error, LocalizedError, Equatable {
    case fileNotFound(String)
    case truncatedFile(Int)
    case invalidMagic
    case openFailed(Int32, String)
    case queryFailed(String)

    public var errorDescription: String? {
        switch self {
        case .fileNotFound(let path):
            return "SQLite artifact not found: \(path)"
        case .truncatedFile(let size):
            return "File too small to be a valid SQLite 3 database (\(size) bytes; minimum 100 bytes)."
        case .invalidMagic:
            return "File does not begin with the SQLite format 3 header magic."
        case .openFailed(let code, let message):
            return "Failed to open SQLite database in read-only immutable mode (code \(code)): \(message)"
        case .queryFailed(let message):
            return "Read-only SQLite metadata query failed: \(message)"
        }
    }
}

public struct SQLiteHeaderInfo: Codable, Sendable, Equatable {
    public let pageSize: Int
    public let fileFormatWriteVersion: UInt8
    public let fileFormatReadVersion: UInt8
    public let journalModeFromHeader: String
    public let reservedBytesPerPage: UInt8
    public let fileChangeCounter: UInt32
    public let databaseSizeInPages: UInt32
    public let freelistPageCount: UInt32
    public let schemaCookie: UInt32
    public let schemaFormat: UInt32
    public let textEncoding: String
    public let userVersion: UInt32
    public let applicationID: UInt32
    public let sqliteVersionNumber: UInt32
    public let sqliteVersionString: String
}

public struct SQLiteColumnSummary: Codable, Sendable, Equatable {
    public let cid: Int
    public let name: String
    public let declaredType: String
    public let notNull: Bool
    public let defaultValue: String?
    public let primaryKeyIndex: Int
}

public struct SQLiteTableSummary: Codable, Sendable, Equatable {
    public let name: String
    public let rootPage: Int
    public let rowCount: Int
    public let columns: [SQLiteColumnSummary]
    public let createSQL: String?
    public let sampleRows: [[String: String]]
}

public struct SQLiteSchemaObjectSummary: Codable, Sendable, Equatable {
    public let type: String
    public let name: String
    public let tableName: String
    public let rootPage: Int
    public let sql: String?
}

public struct SQLiteSidecarFileInfo: Codable, Sendable, Equatable {
    public let suffix: String
    public let sizeBytes: Int
}

public struct SQLiteArtifactReport: Codable, Sendable, Equatable {
    public let analyzerID: String
    public let readOnlyImmutableMode: Bool
    public let fileName: String
    public let fileSize: Int
    public let sha256: String
    public let header: SQLiteHeaderInfo
    public let sidecarFiles: [SQLiteSidecarFileInfo]
    public let tables: [SQLiteTableSummary]
    public let indexes: [SQLiteSchemaObjectSummary]
    public let views: [SQLiteSchemaObjectSummary]
    public let triggers: [SQLiteSchemaObjectSummary]
    public let warnings: [String]
}

public enum SQLiteArtifactAnalyzer {
    public static let analyzerID = "unbin.builtin.sqlite-static/1.0"
    private static let sqliteMagic = Data("SQLite format 3\0".utf8)

    public static func isValidSQLiteHeader(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let prefix = try? handle.read(upToCount: 16), prefix.count == 16 else { return false }
        return prefix == sqliteMagic
    }

    public static func parseHeader(from data: Data) throws -> SQLiteHeaderInfo {
        guard data.count >= 100 else {
            throw SQLiteArtifactError.truncatedFile(data.count)
        }
        guard data.prefix(16) == sqliteMagic else {
            throw SQLiteArtifactError.invalidMagic
        }

        let rawPageSize = readUInt16BE(data, offset: 16)
        let pageSize = rawPageSize == 1 ? 65536 : Int(rawPageSize)
        let writeVersion = data[18]
        let readVersion = data[19]
        let journalMode: String
        if writeVersion == 2 || readVersion == 2 {
            journalMode = "WAL"
        } else if writeVersion == 1 && readVersion == 1 {
            journalMode = "legacy_rollback"
        } else {
            journalMode = "unknown(\(writeVersion)/\(readVersion))"
        }

        let reservedBytes = data[20]
        let changeCounter = readUInt32BE(data, offset: 24)
        let dbPages = readUInt32BE(data, offset: 28)
        let freelistCount = readUInt32BE(data, offset: 36)
        let schemaCookie = readUInt32BE(data, offset: 40)
        let schemaFormat = readUInt32BE(data, offset: 44)
        let rawEncoding = readUInt32BE(data, offset: 56)
        let encoding: String
        switch rawEncoding {
        case 1: encoding = "UTF-8"
        case 2: encoding = "UTF-16le"
        case 3: encoding = "UTF-16be"
        default: encoding = "unknown(\(rawEncoding))"
        }

        let userVersion = readUInt32BE(data, offset: 60)
        let applicationID = readUInt32BE(data, offset: 68)
        let versionNumber = readUInt32BE(data, offset: 96)
        let major = versionNumber / 1_000_000
        let minor = (versionNumber % 1_000_000) / 1_000
        let patch = versionNumber % 1_000
        let versionString = versionNumber == 0 ? "unknown" : "\(major).\(minor).\(patch)"

        return SQLiteHeaderInfo(
            pageSize: pageSize,
            fileFormatWriteVersion: writeVersion,
            fileFormatReadVersion: readVersion,
            journalModeFromHeader: journalMode,
            reservedBytesPerPage: reservedBytes,
            fileChangeCounter: changeCounter,
            databaseSizeInPages: dbPages,
            freelistPageCount: freelistCount,
            schemaCookie: schemaCookie,
            schemaFormat: schemaFormat,
            textEncoding: encoding,
            userVersion: userVersion,
            applicationID: applicationID,
            sqliteVersionNumber: versionNumber,
            sqliteVersionString: versionString
        )
    }

    public static func inspect(
        url: URL,
        maxTables: Int = 64,
        maxSampleRows: Int = 0
    ) throws -> SQLiteArtifactReport {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else {
            throw SQLiteArtifactError.fileNotFound(url.path)
        }
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        let header = try parseHeader(from: data)
        let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()

        var warnings: [String] = []
        var sidecars: [SQLiteSidecarFileInfo] = []
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecarPath = url.path + suffix
            if fm.fileExists(atPath: sidecarPath),
               let attrs = try? fm.attributesOfItem(atPath: sidecarPath),
               let size = attrs[.size] as? Int {
                sidecars.append(SQLiteSidecarFileInfo(suffix: suffix, sizeBytes: size))
            }
        }
        if sidecars.contains(where: { $0.suffix == "-wal" && $0.sizeBytes > 0 }) {
            warnings.append("Non-empty -wal sidecar detected; immutable read-only inspection reads main database pages without replaying or mutating WAL.")
        }

        let boundedTables = max(1, min(maxTables, 128))
        let boundedSamples = max(0, min(maxSampleRows, 10))

        let uri = makeImmutableReadOnlyURI(for: url)
        var db: OpaquePointer?
        let openFlags = SQLITE_OPEN_READONLY | SQLITE_OPEN_URI
        let rc = sqlite3_open_v2(uri, &db, openFlags, nil)
        guard rc == SQLITE_OK, let handle = db else {
            let msg = db.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "sqlite3_open_v2 failed"
            if let db { sqlite3_close(db) }
            throw SQLiteArtifactError.openFailed(rc, msg)
        }
        defer { sqlite3_close(handle) }

        _ = sqlite3_exec(handle, "PRAGMA query_only = ON;", nil, nil, nil)

        let schemaObjects = try fetchSchemaObjects(db: handle, limit: 256)
        var tables: [SQLiteTableSummary] = []
        var indexes: [SQLiteSchemaObjectSummary] = []
        var views: [SQLiteSchemaObjectSummary] = []
        var triggers: [SQLiteSchemaObjectSummary] = []

        for obj in schemaObjects {
            switch obj.type {
            case "table":
                if tables.count < boundedTables {
                    let columns = fetchColumns(db: handle, tableName: obj.name)
                    let rowCount = fetchRowCount(db: handle, tableName: obj.name)
                    let samples = boundedSamples > 0
                        ? fetchSampleRows(db: handle, tableName: obj.name, limit: boundedSamples)
                        : []
                    tables.append(SQLiteTableSummary(
                        name: obj.name,
                        rootPage: obj.rootPage,
                        rowCount: rowCount,
                        columns: columns,
                        createSQL: obj.sql,
                        sampleRows: samples
                    ))
                }
            case "index":
                indexes.append(obj)
            case "view":
                views.append(obj)
            case "trigger":
                triggers.append(obj)
            default:
                break
            }
        }

        return SQLiteArtifactReport(
            analyzerID: analyzerID,
            readOnlyImmutableMode: true,
            fileName: url.lastPathComponent,
            fileSize: data.count,
            sha256: digest,
            header: header,
            sidecarFiles: sidecars,
            tables: tables,
            indexes: indexes,
            views: views,
            triggers: triggers,
            warnings: warnings
        )
    }

    // MARK: - Private SQLite Helpers

    private static func makeImmutableReadOnlyURI(for url: URL) -> String {
        let resolved = url.standardizedFileURL.path
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "?#")
        let encoded = resolved.addingPercentEncoding(withAllowedCharacters: allowed) ?? resolved
        return "file://\(encoded)?mode=ro&immutable=1"
    }

    private static func escapeIdentifier(_ identifier: String) -> String {
        "\"\(identifier.replacingOccurrences(of: "\"", with: "\"\""))\""
    }

    private static func fetchSchemaObjects(db: OpaquePointer, limit: Int) throws -> [SQLiteSchemaObjectSummary] {
        let sql = "SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master ORDER BY type, name LIMIT ?;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            let msg = String(cString: sqlite3_errmsg(db))
            throw SQLiteArtifactError.queryFailed(msg)
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int(stmt, 1, Int32(limit))

        var results: [SQLiteSchemaObjectSummary] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let type = columnText(stmt, 0) ?? ""
            let name = columnText(stmt, 1) ?? ""
            let tblName = columnText(stmt, 2) ?? ""
            let rootPage = Int(sqlite3_column_int(stmt, 3))
            let ddl = columnText(stmt, 4)
            results.append(SQLiteSchemaObjectSummary(
                type: type,
                name: name,
                tableName: tblName,
                rootPage: rootPage,
                sql: ddl
            ))
        }
        return results
    }

    private static func fetchColumns(db: OpaquePointer, tableName: String) -> [SQLiteColumnSummary] {
        let sql = "PRAGMA table_info(\(escapeIdentifier(tableName)));"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            return []
        }
        defer { sqlite3_finalize(stmt) }

        var cols: [SQLiteColumnSummary] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            cols.append(SQLiteColumnSummary(
                cid: Int(sqlite3_column_int(stmt, 0)),
                name: columnText(stmt, 1) ?? "",
                declaredType: columnText(stmt, 2) ?? "",
                notNull: sqlite3_column_int(stmt, 3) != 0,
                defaultValue: columnText(stmt, 4),
                primaryKeyIndex: Int(sqlite3_column_int(stmt, 5))
            ))
        }
        return cols
    }

    private static func fetchRowCount(db: OpaquePointer, tableName: String) -> Int {
        let sql = "SELECT COUNT(*) FROM \(escapeIdentifier(tableName));"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            return -1
        }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else { return -1 }
        return Int(sqlite3_column_int64(stmt, 0))
    }

    private static func fetchSampleRows(db: OpaquePointer, tableName: String, limit: Int) -> [[String: String]] {
        let sql = "SELECT * FROM \(escapeIdentifier(tableName)) LIMIT ?;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            return []
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int(stmt, 1, Int32(limit))

        let colCount = Int(sqlite3_column_count(stmt))
        var rows: [[String: String]] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            var row: [String: String] = [:]
            for idx in 0..<colCount {
                let colName = sqlite3_column_name(stmt, Int32(idx)).map { String(cString: $0) } ?? "col_\(idx)"
                let colType = sqlite3_column_type(stmt, Int32(idx))
                switch colType {
                case SQLITE_NULL:
                    row[colName] = "NULL"
                case SQLITE_INTEGER:
                    row[colName] = String(sqlite3_column_int64(stmt, Int32(idx)))
                case SQLITE_FLOAT:
                    row[colName] = String(sqlite3_column_double(stmt, Int32(idx)))
                case SQLITE_BLOB:
                    let bytes = Int(sqlite3_column_bytes(stmt, Int32(idx)))
                    row[colName] = "<BLOB \(bytes) bytes>"
                default:
                    let text = columnText(stmt, Int32(idx)) ?? ""
                    row[colName] = text.count > 160 ? String(text.prefix(160)) + "..." : text
                }
            }
            rows.append(row)
        }
        return rows
    }

    private static func columnText(_ stmt: OpaquePointer, _ index: Int32) -> String? {
        guard let cStr = sqlite3_column_text(stmt, index) else { return nil }
        return String(cString: cStr)
    }

    private static func readUInt16BE(_ data: Data, offset: Int) -> UInt16 {
        UInt16(data[offset]) << 8 | UInt16(data[offset + 1])
    }

    private static func readUInt32BE(_ data: Data, offset: Int) -> UInt32 {
        (UInt32(data[offset]) << 24) |
        (UInt32(data[offset + 1]) << 16) |
        (UInt32(data[offset + 2]) << 8) |
        UInt32(data[offset + 3])
    }
}
