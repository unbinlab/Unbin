import Foundation
import CSQLite

enum ProjectStoreError: LocalizedError, Equatable {
    case unavailable(String)
    case sqlite(operation: String, code: Int32, message: String)
    case corruptProject(String)

    var errorDescription: String? {
        switch self {
        case .unavailable(let operation): return UnbinL10n.t("Project database unavailable: \(operation)", "项目数据库不可用：\(operation)")
        case .sqlite(let operation, let code, let message):
            return UnbinL10n.t("Project database \(operation) failed (SQLite \(code)): \(message)", "项目数据库\(operation)失败（SQLite \(code)）：\(message)")
        case .corruptProject(let reason): return UnbinL10n.t("Project database contains unreadable record: \(reason)", "项目数据库包含无法读取的研究记录：\(reason)")
        }
    }
}

struct ProjectStoreLoadIssue: Identifiable, Equatable {
    let projectID: String
    let projectName: String
    let storedState: String
    let reason: String

    var id: String { projectID }
}

struct ProjectStoreLoadReport {
    let projects: [StudyProject]
    let issues: [ProjectStoreLoadIssue]
}

@MainActor
final class ProjectStore {
    static let shared = ProjectStore()
    let root: URL
    private var db: OpaquePointer?
    private(set) var initializationError: ProjectStoreError?
    var preSaveHook: ((StudyProject) throws -> Void)?

    init(root customRoot: URL? = nil, busyTimeoutMilliseconds: Int32 = 5000) {
        let envAppSupport = ProcessInfo.processInfo.environment["UNBIN_APP_SUPPORT_DIR"]?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let baseDir: URL
        if let envAppSupport, !envAppSupport.isEmpty {
            baseDir = URL(fileURLWithPath: envAppSupport, isDirectory: true)
        } else {
            baseDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("unbin", isDirectory: true)
        }
        root = customRoot ?? baseDir.appendingPathComponent("Projects", isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            let dbURL = root.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
            var handle: OpaquePointer?
            let openCode = sqlite3_open(dbURL.path, &handle)
            guard openCode == SQLITE_OK, let handle else {
                let message = handle.map { String(cString: sqlite3_errmsg($0)) } ?? UnbinL10n.t("Cannot open database file", "无法打开数据库文件")
                if let handle { sqlite3_close(handle) }
                throw ProjectStoreError.sqlite(operation: UnbinL10n.t("open", "打开"), code: openCode, message: message)
            }
            db = handle
            let timeoutMs = max(0, busyTimeoutMilliseconds)
            try execute(
                """
                PRAGMA busy_timeout=\(timeoutMs);
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, name TEXT NOT NULL, state TEXT NOT NULL, updated REAL NOT NULL, payload BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS workbench_annotations (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, target_address TEXT NOT NULL, updated REAL NOT NULL, payload BLOB NOT NULL);
                CREATE INDEX IF NOT EXISTS idx_workbench_annotations_project ON workbench_annotations(project_id);
                CREATE TABLE IF NOT EXISTS workbench_proposals (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, target_address TEXT NOT NULL, updated REAL NOT NULL, payload BLOB NOT NULL);
                CREATE INDEX IF NOT EXISTS idx_workbench_proposals_project ON workbench_proposals(project_id, target_address);
                """,
                operation: UnbinL10n.t("initialize", "初始化")
            )
        } catch let error as ProjectStoreError {
            initializationError = error
            if let db { sqlite3_close(db); self.db = nil }
        } catch {
            initializationError = .unavailable(error.localizedDescription)
        }
    }

    isolated deinit {
        if let db { sqlite3_close(db) }
    }

    /// Closes the store before its backing directory is removed or moved. Normal app lifetime
    /// relies on deinit; isolated workflows and tests can close deterministically.
    func close() throws {
        guard let db else { return }
        let code = sqlite3_close(db)
        guard code == SQLITE_OK else { throw sqliteError(UnbinL10n.t("close", "关闭"), code: code, db: db) }
        self.db = nil
    }

    func save(_ project: StudyProject) throws {
        guard !project.id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ProjectStoreError.unavailable(UnbinL10n.t("Project ID cannot be empty", "项目 ID 不能为空"))
        }
        if let preSaveHook {
            try preSaveHook(project)
        }
        let db = try requiredDatabase(operation: UnbinL10n.t("write", "写入"))
        let payload: Data
        do { payload = try JSONEncoder.revo.encode(project) }
        catch {
            throw ProjectStoreError.unavailable(
                UnbinL10n.t("Failed to encode project \(project.id): \(error.localizedDescription)",
                            "编码项目 \(project.id) 失败：\(error.localizedDescription)")
            )
        }
        let sql = "INSERT INTO projects (id,name,state,updated,payload) VALUES (?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,state=excluded.state,updated=excluded.updated,payload=excluded.payload;"
        var statement: OpaquePointer?
        let prepareCode = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard prepareCode == SQLITE_OK, let statement else {
            throw sqliteError(UnbinL10n.t("prepare write", "准备写入"), code: prepareCode, db: db)
        }
        defer { sqlite3_finalize(statement) }
        try bind(sqlite3_bind_text(statement, 1, project.id, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind project ID", "绑定项目 ID"), db: db)
        try bind(sqlite3_bind_text(statement, 2, project.name, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind project name", "绑定项目名称"), db: db)
        try bind(sqlite3_bind_text(statement, 3, project.state.rawValue, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind project state", "绑定项目状态"), db: db)
        try bind(sqlite3_bind_double(statement, 4, project.updatedAt.timeIntervalSince1970), operation: UnbinL10n.t("bind update time", "绑定更新时间"), db: db)
        let blobCode = payload.withUnsafeBytes { sqlite3_bind_blob(statement, 5, $0.baseAddress, Int32($0.count), SQLITE_TRANSIENT) }
        try bind(blobCode, operation: UnbinL10n.t("bind project payload", "绑定项目内容"), db: db)
        let stepCode = sqlite3_step(statement)
        guard stepCode == SQLITE_DONE else { throw sqliteError(UnbinL10n.t("write project", "写入项目"), code: stepCode, db: db) }
    }

    func all() throws -> [StudyProject] {
        let report = try loadAvailableProjects()
        guard report.issues.isEmpty else {
            let details = report.issues.prefix(3).map { "\($0.projectName) (\($0.projectID)): \($0.reason)" }
                .joined(separator: UnbinL10n.t("; ", "；"))
            throw ProjectStoreError.corruptProject(
                UnbinL10n.t("\(report.issues.count) unreadable record(s): \(details)",
                            "无法读取 \(report.issues.count) 条研究记录：\(details)")
            )
        }
        return report.projects
    }

    /// Reads every row independently. An unreadable project remains byte-for-byte in SQLite,
    /// while valid projects can still be shown and worked on. SQLite-level query errors remain fatal.
    func loadAvailableProjects() throws -> ProjectStoreLoadReport {
        let db = try requiredDatabase(operation: UnbinL10n.t("read", "读取"))
        var statement: OpaquePointer?
        let prepareCode = sqlite3_prepare_v2(db,
            "SELECT id,name,state,payload FROM projects ORDER BY updated DESC", -1, &statement, nil)
        guard prepareCode == SQLITE_OK, let statement else {
            throw sqliteError(UnbinL10n.t("prepare read", "准备读取"), code: prepareCode, db: db)
        }
        defer { sqlite3_finalize(statement) }
        var projects: [StudyProject] = []
        var issues: [ProjectStoreLoadIssue] = []
        while true {
            let stepCode = sqlite3_step(statement)
            if stepCode == SQLITE_DONE { return ProjectStoreLoadReport(projects: projects, issues: issues) }
            guard stepCode == SQLITE_ROW else { throw sqliteError(UnbinL10n.t("read projects", "读取项目"), code: stepCode, db: db) }
            let projectID = Self.columnText(statement, 0, fallback: UnbinL10n.t("<unknown ID>", "<未知 ID>"), maximumCharacters: 128)
            let projectName = Self.columnText(statement, 1, fallback: UnbinL10n.t("Untitled Project", "未命名项目"), maximumCharacters: 128)
            let storedState = Self.columnText(statement, 2, fallback: UnbinL10n.t("<unknown state>", "<未知状态>"), maximumCharacters: 64)
            let byteCount = Int(sqlite3_column_bytes(statement, 3))
            guard byteCount > 0, let bytes = sqlite3_column_blob(statement, 3) else {
                issues.append(ProjectStoreLoadIssue(projectID: projectID, projectName: projectName,
                    storedState: storedState, reason: UnbinL10n.t("Empty database payload.", "数据库中的 payload 为空。")))
                continue
            }
            do {
                let decoded = try JSONDecoder.revo.decode(StudyProject.self,
                    from: Data(bytes: bytes, count: byteCount))
                guard decoded.id == projectID else {
                    issues.append(ProjectStoreLoadIssue(projectID: projectID, projectName: projectName,
                        storedState: storedState,
                        reason: UnbinL10n.t(
                            "Database primary key (\(projectID)) mismatches payload ID (\(decoded.id)).",
                            "数据库主键（\(projectID)）与项目内容 ID（\(decoded.id)）不一致。"
                        )))
                    continue
                }
                projects.append(decoded)
            } catch {
                issues.append(ProjectStoreLoadIssue(projectID: projectID, projectName: projectName,
                    storedState: storedState, reason: String(error.localizedDescription.prefix(512))))
            }
        }
    }

    func saveAnnotation(_ annotation: WorkbenchAnnotation) throws {
        guard !annotation.projectID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !annotation.targetAddress.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ProjectStoreError.unavailable(UnbinL10n.t("Annotation projectID and targetAddress cannot be empty", "标注的 projectID 与 targetAddress 不能为空"))
        }
        let db = try requiredDatabase(operation: UnbinL10n.t("write annotation", "写入标注"))
        let payload = try JSONEncoder.revo.encode(annotation)
        let sql = """
            INSERT INTO workbench_annotations (id,project_id,target_address,updated,payload)
            VALUES (?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET
                updated=excluded.updated,
                payload=excluded.payload;
            """
        var statement: OpaquePointer?
        let prepareCode = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard prepareCode == SQLITE_OK, let statement else {
            throw sqliteError(UnbinL10n.t("prepare annotation write", "准备写入标注"), code: prepareCode, db: db)
        }
        defer { sqlite3_finalize(statement) }
        try bind(sqlite3_bind_text(statement, 1, annotation.id, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind annotation ID", "绑定标注 ID"), db: db)
        try bind(sqlite3_bind_text(statement, 2, annotation.projectID, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind project ID", "绑定项目 ID"), db: db)
        try bind(sqlite3_bind_text(statement, 3, annotation.targetAddress, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind target address", "绑定目标地址"), db: db)
        try bind(sqlite3_bind_double(statement, 4, annotation.updatedAt.timeIntervalSince1970), operation: UnbinL10n.t("bind annotation timestamp", "绑定标注时间"), db: db)
        let blobCode = payload.withUnsafeBytes { sqlite3_bind_blob(statement, 5, $0.baseAddress, Int32($0.count), SQLITE_TRANSIENT) }
        try bind(blobCode, operation: UnbinL10n.t("bind annotation payload", "绑定标注内容"), db: db)
        let stepCode = sqlite3_step(statement)
        guard stepCode == SQLITE_DONE else { throw sqliteError(UnbinL10n.t("write annotation", "写入标注"), code: stepCode, db: db) }
    }

    func annotations(forProjectID projectID: String) throws -> [WorkbenchAnnotation] {
        let db = try requiredDatabase(operation: UnbinL10n.t("read annotations", "读取标注"))
        let sql = "SELECT payload FROM workbench_annotations WHERE project_id=? ORDER BY updated DESC;"
        var statement: OpaquePointer?
        let prepareCode = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard prepareCode == SQLITE_OK, let statement else {
            throw sqliteError(UnbinL10n.t("prepare annotation read", "准备读取标注"), code: prepareCode, db: db)
        }
        defer { sqlite3_finalize(statement) }
        try bind(sqlite3_bind_text(statement, 1, projectID, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind query project ID", "绑定查询项目 ID"), db: db)
        var results: [WorkbenchAnnotation] = []
        while true {
            let stepCode = sqlite3_step(statement)
            if stepCode == SQLITE_DONE { return results }
            guard stepCode == SQLITE_ROW else { throw sqliteError(UnbinL10n.t("read annotations", "读取标注"), code: stepCode, db: db) }
            let byteCount = Int(sqlite3_column_bytes(statement, 0))
            guard byteCount > 0, let bytes = sqlite3_column_blob(statement, 0) else { continue }
            if let decoded = try? JSONDecoder.revo.decode(WorkbenchAnnotation.self, from: Data(bytes: bytes, count: byteCount)) {
                results.append(decoded)
            }
        }
    }

    func deleteAnnotation(projectID: String, targetAddress: String) throws {
        let db = try requiredDatabase(operation: UnbinL10n.t("delete annotation", "删除标注"))
        let sql = "DELETE FROM workbench_annotations WHERE project_id=? AND target_address=?;"
        var statement: OpaquePointer?
        let prepareCode = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard prepareCode == SQLITE_OK, let statement else {
            throw sqliteError(UnbinL10n.t("prepare annotation delete", "准备删除标注"), code: prepareCode, db: db)
        }
        defer { sqlite3_finalize(statement) }
        try bind(sqlite3_bind_text(statement, 1, projectID, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind project ID", "绑定项目 ID"), db: db)
        try bind(sqlite3_bind_text(statement, 2, targetAddress, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind target address", "绑定目标地址"), db: db)
        let stepCode = sqlite3_step(statement)
        guard stepCode == SQLITE_DONE else { throw sqliteError(UnbinL10n.t("delete annotation", "删除标注"), code: stepCode, db: db) }
    }

    func saveProposal(_ proposal: WorkbenchReviewProposal) throws {
        guard !proposal.id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !proposal.projectID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !proposal.targetAddress.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ProjectStoreError.unavailable(UnbinL10n.t("Proposal id, projectID, and targetAddress cannot be empty", "审阅建议的 id、projectID 与 targetAddress 不能为空"))
        }
        let db = try requiredDatabase(operation: UnbinL10n.t("write proposal", "写入审阅建议"))
        let payload = try JSONEncoder.revo.encode(proposal)
        let sql = """
            INSERT INTO workbench_proposals (id,project_id,target_address,updated,payload)
            VALUES (?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET
                updated=excluded.updated,
                payload=excluded.payload;
            """
        var statement: OpaquePointer?
        let prepareCode = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard prepareCode == SQLITE_OK, let statement else {
            throw sqliteError(UnbinL10n.t("prepare proposal write", "准备写入审阅建议"), code: prepareCode, db: db)
        }
        defer { sqlite3_finalize(statement) }
        let timestamp = (proposal.reviewedAt ?? proposal.createdAt).timeIntervalSince1970
        try bind(sqlite3_bind_text(statement, 1, proposal.id, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind proposal ID", "绑定建议 ID"), db: db)
        try bind(sqlite3_bind_text(statement, 2, proposal.projectID, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind project ID", "绑定项目 ID"), db: db)
        try bind(sqlite3_bind_text(statement, 3, proposal.targetAddress, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind target address", "绑定目标地址"), db: db)
        try bind(sqlite3_bind_double(statement, 4, timestamp), operation: UnbinL10n.t("bind proposal timestamp", "绑定建议时间"), db: db)
        let blobCode = payload.withUnsafeBytes { sqlite3_bind_blob(statement, 5, $0.baseAddress, Int32($0.count), SQLITE_TRANSIENT) }
        try bind(blobCode, operation: UnbinL10n.t("bind proposal payload", "绑定建议内容"), db: db)
        let stepCode = sqlite3_step(statement)
        guard stepCode == SQLITE_DONE else { throw sqliteError(UnbinL10n.t("write proposal", "写入审阅建议"), code: stepCode, db: db) }
    }

    func proposals(forProjectID projectID: String, targetAddress: String? = nil) throws -> [WorkbenchReviewProposal] {
        let db = try requiredDatabase(operation: UnbinL10n.t("read proposals", "读取审阅建议"))
        let sql: String
        if targetAddress != nil {
            sql = "SELECT payload FROM workbench_proposals WHERE project_id=? AND lower(target_address)=lower(?) ORDER BY updated DESC;"
        } else {
            sql = "SELECT payload FROM workbench_proposals WHERE project_id=? ORDER BY updated DESC;"
        }
        var statement: OpaquePointer?
        let prepareCode = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard prepareCode == SQLITE_OK, let statement else {
            throw sqliteError(UnbinL10n.t("prepare proposal read", "准备读取审阅建议"), code: prepareCode, db: db)
        }
        defer { sqlite3_finalize(statement) }
        try bind(sqlite3_bind_text(statement, 1, projectID, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind query project ID", "绑定查询项目 ID"), db: db)
        if let targetAddress {
            try bind(sqlite3_bind_text(statement, 2, targetAddress, -1, SQLITE_TRANSIENT), operation: UnbinL10n.t("bind target address", "绑定目标地址"), db: db)
        }
        var results: [WorkbenchReviewProposal] = []
        while true {
            let stepCode = sqlite3_step(statement)
            if stepCode == SQLITE_DONE { return results }
            guard stepCode == SQLITE_ROW else { throw sqliteError(UnbinL10n.t("read proposals", "读取审阅建议"), code: stepCode, db: db) }
            let byteCount = Int(sqlite3_column_bytes(statement, 0))
            guard byteCount > 0, let bytes = sqlite3_column_blob(statement, 0) else { continue }
            if let decoded = try? JSONDecoder.revo.decode(WorkbenchReviewProposal.self, from: Data(bytes: bytes, count: byteCount)) {
                results.append(decoded)
            }
        }
    }

    private static func columnText(_ statement: OpaquePointer, _ index: Int32,
                                   fallback: String, maximumCharacters: Int) -> String {
        guard let value = sqlite3_column_text(statement, index) else { return fallback }
        let byteCount = Int(sqlite3_column_bytes(statement, index))
        guard byteCount > 0 else { return "" }
        let bytes = UnsafeBufferPointer(start: value, count: byteCount)
        return String(String(decoding: bytes, as: UTF8.self).prefix(maximumCharacters))
    }

    private func requiredDatabase(operation: String) throws -> OpaquePointer {
        if let initializationError { throw initializationError }
        guard let db else { throw ProjectStoreError.unavailable(UnbinL10n.t("Database not open (\(operation))", "数据库未打开（\(operation)）")) }
        return db
    }

    private func execute(_ sql: String, operation: String) throws {
        let db = try requiredDatabase(operation: operation)
        let code = sqlite3_exec(db, sql, nil, nil, nil)
        guard code == SQLITE_OK else { throw sqliteError(operation, code: code, db: db) }
    }

    private func bind(_ code: Int32, operation: String, db: OpaquePointer) throws {
        guard code == SQLITE_OK else { throw sqliteError(operation, code: code, db: db) }
    }

    private func sqliteError(_ operation: String, code: Int32, db: OpaquePointer) -> ProjectStoreError {
        .sqlite(operation: operation, code: code, message: String(cString: sqlite3_errmsg(db)))
    }
}

extension JSONEncoder {
    static var revo: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return encoder
    }
}

extension JSONDecoder {
    static var revo: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}

private let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
