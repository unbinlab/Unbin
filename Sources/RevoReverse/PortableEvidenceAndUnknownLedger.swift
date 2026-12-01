import CryptoKit
import Foundation

// MARK: - Formal Unknown Ledger

enum UnknownEntryStatus: String, Codable, Equatable, CaseIterable, Sendable {
    case open
    case investigating
    case resolved
    case wontFix = "wont_fix"
    case blocked
}

enum UnknownSeverity: String, Codable, Equatable, CaseIterable, Sendable {
    case low
    case medium
    case high
    case critical
}

enum UnknownLedgerCategory: String, Codable, Equatable, CaseIterable, Sendable {
    case skippedFunction = "skipped_function"
    case unresolvedDependency = "unresolved_dependency"
    case encryptedSection = "encrypted_section"
    case decompilationFailure = "decompilation_failure"
    case incomparableBehavior = "incomparable_behavior"
    case untestedBranchOrState = "untested_branch_or_state"
    case opaqueAsset = "opaque_asset"
    case other
}

struct UnknownEntry: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var targetSHA256: String
    var category: UnknownLedgerCategory
    var title: String
    var detail: String
    var functionAddress: String?
    var severity: UnknownSeverity
    var status: UnknownEntryStatus
    var evidenceRefs: [String]
    var resolutionSummary: String?
    var createdAt: String
    var updatedAt: String

    enum CodingKeys: String, CodingKey {
        case id
        case targetSHA256 = "target_sha256"
        case category
        case title
        case detail
        case functionAddress = "function_address"
        case severity
        case status
        case evidenceRefs = "evidence_refs"
        case resolutionSummary = "resolution_summary"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
    }
}

struct UnknownResolutionVerification: Codable, Equatable, Sendable {
    var unknownID: String
    var status: UnknownEntryStatus
    var verified: Bool
    var issues: [String]

    enum CodingKeys: String, CodingKey {
        case unknownID = "unknown_id"
        case status
        case verified
        case issues
    }
}

struct UnknownLedgerDocument: Codable, Equatable, Sendable {
    static let currentSchemaVersion = 1

    var schemaVersion: Int
    var targetName: String
    var targetSHA256: String
    var entries: [UnknownEntry]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case targetName = "target_name"
        case targetSHA256 = "target_sha256"
        case entries
    }

    init(
        schemaVersion: Int = UnknownLedgerDocument.currentSchemaVersion,
        targetName: String,
        targetSHA256: String,
        entries: [UnknownEntry] = []
    ) {
        self.schemaVersion = schemaVersion
        self.targetName = targetName
        self.targetSHA256 = targetSHA256
        self.entries = entries
    }
}

enum UnknownLedgerError: Error, LocalizedError, Equatable {
    case duplicateUnknownID(String)
    case unknownNotFound(String)
    case resolutionRequiresEvidence(String)
    case emptyTitleOrDetail

    var errorDescription: String? {
        switch self {
        case .duplicateUnknownID(let id):
            return "Unknown entry '\(id)' already exists in ledger."
        case .unknownNotFound(let id):
            return "Unknown entry '\(id)' was not found in ledger."
        case .resolutionRequiresEvidence(let id):
            return "Cannot mark unknown '\(id)' as resolved without non-empty evidence_refs and resolution_summary."
        case .emptyTitleOrDetail:
            return "Unknown entry title and detail must be non-empty."
        }
    }
}

struct UnknownLedgerStore: Sendable {
    private(set) var document: UnknownLedgerDocument

    init(targetName: String, targetSHA256: String, entries: [UnknownEntry] = []) {
        self.document = UnknownLedgerDocument(
            targetName: targetName,
            targetSHA256: targetSHA256,
            entries: entries
        )
    }

    init(document: UnknownLedgerDocument) {
        self.document = document
    }

    mutating func record(
        id: String,
        category: UnknownLedgerCategory,
        title: String,
        detail: String,
        functionAddress: String? = nil,
        severity: UnknownSeverity = .medium,
        evidenceRefs: [String] = [],
        timestamp: String = ISO8601DateFormatter().string(from: Date())
    ) throws -> UnknownEntry {
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedDetail = detail.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTitle.isEmpty, !trimmedDetail.isEmpty else {
            throw UnknownLedgerError.emptyTitleOrDetail
        }
        guard !document.entries.contains(where: { $0.id == id }) else {
            throw UnknownLedgerError.duplicateUnknownID(id)
        }
        let cleanedRefs = evidenceRefs
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let entry = UnknownEntry(
            id: id,
            targetSHA256: document.targetSHA256,
            category: category,
            title: trimmedTitle,
            detail: trimmedDetail,
            functionAddress: functionAddress,
            severity: severity,
            status: .open,
            evidenceRefs: cleanedRefs,
            resolutionSummary: nil,
            createdAt: timestamp,
            updatedAt: timestamp
        )
        document.entries.append(entry)
        return entry
    }

    mutating func update(
        id: String,
        status: UnknownEntryStatus? = nil,
        severity: UnknownSeverity? = nil,
        detail: String? = nil,
        evidenceRefs: [String]? = nil,
        resolutionSummary: String? = nil,
        timestamp: String = ISO8601DateFormatter().string(from: Date())
    ) throws -> UnknownEntry {
        guard let index = document.entries.firstIndex(where: { $0.id == id }) else {
            throw UnknownLedgerError.unknownNotFound(id)
        }
        var updated = document.entries[index]
        if let severity { updated.severity = severity }
        if let detail, !detail.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            updated.detail = detail.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let evidenceRefs {
            updated.evidenceRefs = evidenceRefs
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
        }
        if let resolutionSummary {
            let trimmed = resolutionSummary.trimmingCharacters(in: .whitespacesAndNewlines)
            updated.resolutionSummary = trimmed.isEmpty ? nil : trimmed
        }
        if let status {
            if status == .resolved {
                let hasEvidence = !updated.evidenceRefs.isEmpty
                let hasSummary = !(updated.resolutionSummary ?? "").isEmpty
                guard hasEvidence && hasSummary else {
                    throw UnknownLedgerError.resolutionRequiresEvidence(id)
                }
            }
            updated.status = status
        }
        updated.updatedAt = timestamp
        document.entries[index] = updated
        return updated
    }

    func verifyResolution(id: String) -> UnknownResolutionVerification {
        guard let entry = document.entries.first(where: { $0.id == id }) else {
            return UnknownResolutionVerification(
                unknownID: id,
                status: .open,
                verified: false,
                issues: ["Unknown entry '\(id)' not found in ledger."]
            )
        }
        var issues: [String] = []
        if entry.status != .resolved {
            issues.append("Unknown entry status is '\(entry.status.rawValue)', not 'resolved'.")
        }
        if entry.evidenceRefs.isEmpty {
            issues.append("Resolved unknown is missing evidence_refs.")
        }
        if (entry.resolutionSummary ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            issues.append("Resolved unknown is missing resolution_summary.")
        }
        if entry.targetSHA256 != document.targetSHA256 {
            issues.append("Unknown target_sha256 does not match ledger target_sha256.")
        }
        return UnknownResolutionVerification(
            unknownID: id,
            status: entry.status,
            verified: issues.isEmpty,
            issues: issues
        )
    }

    func list(
        status: UnknownEntryStatus? = nil,
        severity: UnknownSeverity? = nil,
        category: UnknownLedgerCategory? = nil
    ) -> [UnknownEntry] {
        document.entries.filter { entry in
            if let status, entry.status != status { return false }
            if let severity, entry.severity != severity { return false }
            if let category, entry.category != category { return false }
            return true
        }
    }

    func save(to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(document)
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try data.write(to: url, options: .atomic)
    }

    static func load(from url: URL) throws -> UnknownLedgerStore {
        let data = try Data(contentsOf: url)
        let document = try JSONDecoder().decode(UnknownLedgerDocument.self, from: data)
        return UnknownLedgerStore(document: document)
    }
}

// MARK: - Reconstruction Coverage Evaluation

struct ReconstructionCoverageReport: Codable, Equatable, Sendable {
    var targetName: String
    var targetSHA256: String
    var encrypted: Bool
    var totalFunctions: Int
    var thunkFunctions: Int
    var userFunctions: Int
    var decompiledUserFunctions: Int
    var failedUserFunctions: Int
    var decompilationCoverageRate: Double
    var openUnknownCount: Int
    var criticalUnknownCount: Int
    var readinessTier: String
    var blockingReasons: [String]

    enum CodingKeys: String, CodingKey {
        case targetName = "target_name"
        case targetSHA256 = "target_sha256"
        case encrypted
        case totalFunctions = "total_functions"
        case thunkFunctions = "thunk_functions"
        case userFunctions = "user_functions"
        case decompiledUserFunctions = "decompiled_user_functions"
        case failedUserFunctions = "failed_user_functions"
        case decompilationCoverageRate = "decompilation_coverage_rate"
        case openUnknownCount = "open_unknown_count"
        case criticalUnknownCount = "critical_unknown_count"
        case readinessTier = "readiness_tier"
        case blockingReasons = "blocking_reasons"
    }
}

enum ReconstructionCoverageEvaluator {
    static func deriveImplicitUnknowns(
        targetName: String,
        facts: FileFacts?,
        ghidraResult: GhidraResult?
    ) -> [UnknownEntry] {
        let sha = ghidraResult?.sha256 ?? facts?.sha256 ?? ""
        let timestamp = "derived"
        var entries: [UnknownEntry] = []

        if facts?.encrypted == true {
            entries.append(UnknownEntry(
                id: "derived-encrypted-binary",
                targetSHA256: sha,
                category: .encryptedSection,
                title: "Encrypted binary (cryptid != 0)",
                detail: "Mach-O LC_ENCRYPTION_INFO indicates encrypted payload; decompilation and source recovery are blocked.",
                functionAddress: nil,
                severity: .critical,
                status: .blocked,
                evidenceRefs: ["static_facts:encrypted=true"],
                resolutionSummary: nil,
                createdAt: timestamp,
                updatedAt: timestamp
            ))
        }

        if let ghidraResult {
            for fn in ghidraResult.functions where !fn.thunk {
                let code = fn.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines)
                if code.isEmpty || code.contains("DECOMPILATION FAILED") {
                    entries.append(UnknownEntry(
                        id: "derived-decompile-\(fn.entryAddress)",
                        targetSHA256: sha,
                        category: .decompilationFailure,
                        title: "Function \(fn.name) failed decompilation",
                        detail: "Non-thunk function at \(fn.entryAddress) has no usable decompiled pseudocode.",
                        functionAddress: fn.entryAddress,
                        severity: .high,
                        status: .open,
                        evidenceRefs: ["ghidra_function:\(fn.entryAddress)"],
                        resolutionSummary: nil,
                        createdAt: timestamp,
                        updatedAt: timestamp
                    ))
                }
            }
        }
        return entries
    }

    static func evaluate(
        targetName: String,
        facts: FileFacts?,
        ghidraResult: GhidraResult?,
        unknownLedger: UnknownLedgerDocument?
    ) -> ReconstructionCoverageReport {
        let sha = ghidraResult?.sha256 ?? facts?.sha256 ?? ""
        let encrypted = facts?.encrypted ?? false
        let functions = ghidraResult?.functions ?? []
        let totalFunctions = functions.count
        let thunkFunctions = functions.filter { $0.thunk }.count
        let userFuncs = functions.filter { !$0.thunk }
        let userFunctions = userFuncs.count
        let decompiledUserFunctions = userFuncs.filter { fn in
            let code = fn.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines)
            return !code.isEmpty && !code.contains("DECOMPILATION FAILED")
        }.count
        let failedUserFunctions = userFunctions - decompiledUserFunctions
        let coverageRate = userFunctions > 0
            ? Double(decompiledUserFunctions) / Double(userFunctions)
            : 0.0

        let ledgerEntries = unknownLedger?.entries ?? deriveImplicitUnknowns(
            targetName: targetName,
            facts: facts,
            ghidraResult: ghidraResult
        )
        let openUnknowns = ledgerEntries.filter { $0.status == .open || $0.status == .investigating || $0.status == .blocked }
        let criticalUnknowns = openUnknowns.filter { $0.severity == .critical }

        var blockingReasons: [String] = []
        if encrypted {
            blockingReasons.append("Target binary is encrypted (cryptid != 0).")
        }
        if ghidraResult == nil {
            blockingReasons.append("No Ghidra decompilation index is available for this target.")
        } else if decompiledUserFunctions == 0 {
            blockingReasons.append("Zero non-thunk user functions were decompiled.")
        }
        if failedUserFunctions > 0 {
            blockingReasons.append("\(failedUserFunctions) non-thunk user function(s) failed decompilation.")
        }
        if !criticalUnknowns.isEmpty {
            blockingReasons.append("\(criticalUnknowns.count) critical unknown(s) remain unresolved.")
        }

        let readinessTier: String
        if encrypted || ghidraResult == nil || decompiledUserFunctions == 0 {
            readinessTier = "static_investigation_only"
        } else if failedUserFunctions > 0 || !criticalUnknowns.isEmpty {
            readinessTier = "partial_recovery"
        } else {
            readinessTier = "full_project"
        }

        return ReconstructionCoverageReport(
            targetName: targetName,
            targetSHA256: sha,
            encrypted: encrypted,
            totalFunctions: totalFunctions,
            thunkFunctions: thunkFunctions,
            userFunctions: userFunctions,
            decompiledUserFunctions: decompiledUserFunctions,
            failedUserFunctions: failedUserFunctions,
            decompilationCoverageRate: coverageRate,
            openUnknownCount: openUnknowns.count,
            criticalUnknownCount: criticalUnknowns.count,
            readinessTier: readinessTier,
            blockingReasons: blockingReasons
        )
    }
}

// MARK: - Portable Evidence Bundle

struct PortableEvidenceBundleFileEntry: Codable, Equatable, Sendable {
    var relativePath: String
    var sha256: String
    var byteCount: Int
    var role: String

    enum CodingKeys: String, CodingKey {
        case relativePath = "relative_path"
        case sha256
        case byteCount = "byte_count"
        case role
    }
}

struct PortableEvidenceBundleManifest: Codable, Equatable, Sendable {
    static let currentSchema = "unbin.evidence-bundle.v1"

    var schema: String
    var exportedAt: String
    var targetName: String
    var targetSHA256: String
    var nonExecutionGuarantee: Bool
    var readinessTier: String
    var openUnknownCount: Int
    var files: [PortableEvidenceBundleFileEntry]

    enum CodingKeys: String, CodingKey {
        case schema
        case exportedAt = "exported_at"
        case targetName = "target_name"
        case targetSHA256 = "target_sha256"
        case nonExecutionGuarantee = "non_execution_guarantee"
        case readinessTier = "readiness_tier"
        case openUnknownCount = "open_unknown_count"
        case files
    }
}

struct PortableEvidenceBundleVerification: Codable, Equatable, Sendable {
    var valid: Bool
    var issues: [String]
    var manifest: PortableEvidenceBundleManifest?
    var coverageReport: ReconstructionCoverageReport?
    var unknownLedger: UnknownLedgerDocument?

    enum CodingKeys: String, CodingKey {
        case valid
        case issues
        case manifest
        case coverageReport = "coverage_report"
        case unknownLedger = "unknown_ledger"
    }
}

enum PortableEvidenceBundleError: Error, LocalizedError, Equatable {
    case unsafeRelativePath(String)
    case missingManifest

    var errorDescription: String? {
        switch self {
        case .unsafeRelativePath(let path):
            return "Unsafe relative path '\(path)' in evidence bundle."
        case .missingManifest:
            return "Evidence bundle is missing evidence-bundle-manifest.json."
        }
    }
}

enum PortableEvidenceBundleService {
    static let manifestFileName = "evidence-bundle-manifest.json"
    static let coverageFileName = "coverage-report.json"
    static let unknownLedgerFileName = "unknown-ledger.json"
    static let staticFactsFileName = "static-facts.json"

    static func exportBundle(
        to directory: URL,
        targetName: String,
        facts: FileFacts?,
        ghidraResult: GhidraResult?,
        unknownLedger: UnknownLedgerDocument?,
        extraArtifacts: [(relativePath: String, role: String, data: Data)] = [],
        writeData: (Data, URL) throws -> Void = { data, dest in
            try data.write(to: dest, options: .atomic)
        }
    ) throws -> PortableEvidenceBundleManifest {
        let fm = FileManager.default
        let parentDir = directory.deletingLastPathComponent()
        try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)
        let stagingDir = parentDir.appendingPathComponent(".export-staging-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: stagingDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: stagingDir) }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]

        let coverage = ReconstructionCoverageEvaluator.evaluate(
            targetName: targetName,
            facts: facts,
            ghidraResult: ghidraResult,
            unknownLedger: unknownLedger
        )
        let ledgerToWrite = unknownLedger ?? UnknownLedgerDocument(
            targetName: targetName,
            targetSHA256: coverage.targetSHA256,
            entries: ReconstructionCoverageEvaluator.deriveImplicitUnknowns(
                targetName: targetName,
                facts: facts,
                ghidraResult: ghidraResult
            )
        )

        var entries: [PortableEvidenceBundleFileEntry] = []

        func writeArtifact(relativePath: String, role: String, data: Data) throws {
            guard isSafeRelativePath(relativePath) else {
                throw PortableEvidenceBundleError.unsafeRelativePath(relativePath)
            }
            let dest = stagingDir.appendingPathComponent(relativePath)
            try fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
            try writeData(data, dest)
            entries.append(PortableEvidenceBundleFileEntry(
                relativePath: relativePath,
                sha256: sha256Hex(data),
                byteCount: data.count,
                role: role
            ))
        }

        try writeArtifact(
            relativePath: coverageFileName,
            role: "coverage_report",
            data: try encoder.encode(coverage)
        )
        try writeArtifact(
            relativePath: unknownLedgerFileName,
            role: "unknown_ledger",
            data: try encoder.encode(ledgerToWrite)
        )
        if let facts {
            try writeArtifact(
                relativePath: staticFactsFileName,
                role: "static_facts",
                data: try encoder.encode(facts)
            )
        }
        for artifact in extraArtifacts {
            try writeArtifact(
                relativePath: artifact.relativePath,
                role: artifact.role,
                data: artifact.data
            )
        }

        let manifest = PortableEvidenceBundleManifest(
            schema: PortableEvidenceBundleManifest.currentSchema,
            exportedAt: ISO8601DateFormatter().string(from: Date()),
            targetName: targetName,
            targetSHA256: coverage.targetSHA256,
            nonExecutionGuarantee: true,
            readinessTier: coverage.readinessTier,
            openUnknownCount: coverage.openUnknownCount,
            files: entries.sorted { $0.relativePath < $1.relativePath }
        )
        let manifestData = try encoder.encode(manifest)
        try writeData(manifestData, stagingDir.appendingPathComponent(manifestFileName))
        if fm.fileExists(atPath: directory.path) {
            _ = try fm.replaceItemAt(directory, withItemAt: stagingDir)
        } else {
            try fm.moveItem(at: stagingDir, to: directory)
        }
        return manifest
    }

    static func verifyAndImportBundle(from directory: URL) -> PortableEvidenceBundleVerification {
        let manifestURL = directory.appendingPathComponent(manifestFileName)
        guard FileManager.default.fileExists(atPath: manifestURL.path) else {
            return PortableEvidenceBundleVerification(
                valid: false,
                issues: ["Missing \(manifestFileName)."],
                manifest: nil,
                coverageReport: nil,
                unknownLedger: nil
            )
        }

        let manifest: PortableEvidenceBundleManifest
        do {
            let data = try Data(contentsOf: manifestURL)
            manifest = try JSONDecoder().decode(PortableEvidenceBundleManifest.self, from: data)
        } catch {
            return PortableEvidenceBundleVerification(
                valid: false,
                issues: ["Failed to decode manifest: \(error.localizedDescription)"],
                manifest: nil,
                coverageReport: nil,
                unknownLedger: nil
            )
        }

        var issues: [String] = []
        if manifest.schema != PortableEvidenceBundleManifest.currentSchema {
            issues.append("Unexpected manifest schema '\(manifest.schema)'.")
        }

        for entry in manifest.files {
            guard isSafeRelativePath(entry.relativePath) else {
                issues.append("Unsafe relative path '\(entry.relativePath)' in manifest.")
                continue
            }
            let fileURL = directory.appendingPathComponent(entry.relativePath)
            guard let data = try? Data(contentsOf: fileURL) else {
                issues.append("Missing referenced artifact '\(entry.relativePath)'.")
                continue
            }
            let actualHash = sha256Hex(data)
            if actualHash != entry.sha256 {
                issues.append("SHA-256 mismatch for '\(entry.relativePath)': expected \(entry.sha256), got \(actualHash).")
            }
            if data.count != entry.byteCount {
                issues.append("Byte count mismatch for '\(entry.relativePath)': expected \(entry.byteCount), got \(data.count).")
            }
        }

        var coverageReport: ReconstructionCoverageReport?
        if let covData = try? Data(contentsOf: directory.appendingPathComponent(coverageFileName)) {
            coverageReport = try? JSONDecoder().decode(ReconstructionCoverageReport.self, from: covData)
            if let coverageReport, coverageReport.targetSHA256 != manifest.targetSHA256 {
                issues.append("Coverage report target_sha256 does not match manifest target_sha256.")
            }
        }

        var unknownLedger: UnknownLedgerDocument?
        if let ledgerData = try? Data(contentsOf: directory.appendingPathComponent(unknownLedgerFileName)) {
            unknownLedger = try? JSONDecoder().decode(UnknownLedgerDocument.self, from: ledgerData)
            if let unknownLedger, unknownLedger.targetSHA256 != manifest.targetSHA256 {
                issues.append("Unknown ledger target_sha256 does not match manifest target_sha256.")
            }
        }

        return PortableEvidenceBundleVerification(
            valid: issues.isEmpty,
            issues: issues,
            manifest: manifest,
            coverageReport: coverageReport,
            unknownLedger: unknownLedger
        )
    }

    private static func isSafeRelativePath(_ path: String) -> Bool {
        if path.isEmpty || path.hasPrefix("/") || path.hasPrefix("\\") { return false }
        let components = path.split(separator: "/")
        return !components.contains("..") && !components.contains(".")
    }

    private static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
