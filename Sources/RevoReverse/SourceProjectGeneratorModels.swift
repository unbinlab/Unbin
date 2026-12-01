import CryptoKit
import Foundation

/// Honest reconstruction outcome classification (Stage F of Unbin Product Spec).
enum ReconstructionVerificationStatus: String, Codable, Equatable, Sendable {
    case buildVerified = "Build Verified"
    case behaviorVerifiedBounded = "Behavior Verified (Bounded)"
    case partiallyReconstructed = "Partially Reconstructed"
    case researchOnly = "Research Only"
    case unsupported = "Unsupported"
}

/// Explicit classification for why a discovered function was excluded from candidate C recovery.
enum FunctionSkipReason: String, Codable, Equatable, Hashable, Sendable, CaseIterable {
    case systemThunkOrStub = "system_thunk_or_stub"
    case encryptedUnreadable = "encrypted_unreadable"
    case decompilationFailed = "decompilation_failed"
    case fatalDecompilerWarning = "fatal_decompiler_warning"
    case filteredOut = "filtered_out"
}

struct SkippedFunctionRecord: Codable, Equatable, Sendable {
    var name: String
    var address: String
    var reason: FunctionSkipReason
    var detail: String
}

/// Explicit artifact completeness classification (Section 7.3).
enum RecoveryArtifactCompleteness: String, Codable, Equatable, Sendable {
    case fullProject = "full_project"
    case partialRecovery = "partial_recovery"
    case staticInvestigationOnly = "static_investigation_only"
}

/// Transparent function-level recovery coverage breakdown.
struct RecoveryCoverageSummary: Codable, Equatable, Sendable {
    var totalDiscoveredFunctions: Int
    var recoveredFunctionCount: Int
    var systemThunkOrStubCount: Int
    var encryptedUnreadableCount: Int
    var decompilationFailedCount: Int
    var fatalDecompilerWarningCount: Int
    var filteredOutCount: Int
    var userFunctionTotal: Int
    var userFunctionCoverage: Double
    var encryptedTarget: Bool
    var artifactCompleteness: RecoveryArtifactCompleteness

    var nonStubSkippedCount: Int {
        encryptedUnreadableCount + decompilationFailedCount + fatalDecompilerWarningCount + filteredOutCount
    }
}

struct CompilerRepairAttempt: Codable, Equatable, Sendable {
    var iteration: Int
    var exitCode: Int32
    var diagnostics: String
    var appliedRepairs: [String]
    var errorCount: Int = 0
    var rolledBack: Bool = false
    var stopReason: String? = nil

    init(
        iteration: Int,
        exitCode: Int32,
        diagnostics: String,
        appliedRepairs: [String],
        errorCount: Int = 0,
        rolledBack: Bool = false,
        stopReason: String? = nil
    ) {
        self.iteration = iteration
        self.exitCode = exitCode
        self.diagnostics = diagnostics
        self.appliedRepairs = appliedRepairs
        self.errorCount = errorCount
        self.rolledBack = rolledBack
        self.stopReason = stopReason
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.iteration = try c.decode(Int.self, forKey: .iteration)
        self.exitCode = try c.decode(Int32.self, forKey: .exitCode)
        self.diagnostics = try c.decode(String.self, forKey: .diagnostics)
        self.appliedRepairs = try c.decode([String].self, forKey: .appliedRepairs)
        self.errorCount = try c.decodeIfPresent(Int.self, forKey: .errorCount) ?? 0
        self.rolledBack = try c.decodeIfPresent(Bool.self, forKey: .rolledBack) ?? false
        self.stopReason = try c.decodeIfPresent(String.self, forKey: .stopReason)
    }
}

struct BehaviorTestSpec: Codable, Equatable, Sendable {
    /// Arguments passed to the binary. Any occurrence of `{{WORK_DIR}}` is replaced with an isolated
    /// per-run temporary directory path so original and rebuilt binaries never clobber each other's files.
    var arguments: [String]
    /// Optional UTF-8 text piped to the process's standard input.
    var stdin: String = ""
    /// Optional environment variables merged into the process environment. Values support `{{WORK_DIR}}`.
    var environment: [String: String] = [:]
    /// Relative paths inside `{{WORK_DIR}}` pre-populated with exact byte contents before execution.
    /// Supports nested subdirectories (e.g. `"in/data.txt"`) and in-place mutation when the same
    /// path is also listed in `comparedOutputFiles`.
    var inputFiles: [String: Data] = [:]
    /// Relative paths inside `{{WORK_DIR}}` whose existence and byte-for-byte SHA-256 contents are compared.
    var comparedOutputFiles: [String] = []

    init(
        arguments: [String],
        stdin: String = "",
        environment: [String: String] = [:],
        inputFiles: [String: Data] = [:],
        comparedOutputFiles: [String] = []
    ) {
        self.arguments = arguments
        self.stdin = stdin
        self.environment = environment
        self.inputFiles = inputFiles
        self.comparedOutputFiles = comparedOutputFiles
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.arguments = try c.decode([String].self, forKey: .arguments)
        self.stdin = try c.decodeIfPresent(String.self, forKey: .stdin) ?? ""
        self.environment = try c.decodeIfPresent([String: String].self, forKey: .environment) ?? [:]
        self.inputFiles = try c.decodeIfPresent([String: Data].self, forKey: .inputFiles) ?? [:]
        self.comparedOutputFiles = try c.decodeIfPresent([String].self, forKey: .comparedOutputFiles) ?? []
    }
}

struct BehaviorFileComparison: Codable, Equatable, Sendable {
    var relativePath: String
    var originalExists: Bool
    var rebuiltExists: Bool
    var originalSHA256: String?
    var rebuiltSHA256: String?
    var originalBytes: Int
    var rebuiltBytes: Int
    var matched: Bool
}

struct BehaviorComparisonCase: Codable, Equatable, Sendable {
    var arguments: [String]
    var stdin: String = ""
    var environment: [String: String] = [:]
    var seededInputFiles: [String] = []
    var originalExitCode: Int32
    var rebuiltExitCode: Int32
    var originalStdout: String
    var rebuiltStdout: String
    var originalStderr: String = ""
    var rebuiltStderr: String = ""
    var fileComparisons: [BehaviorFileComparison] = []
    var matched: Bool

    init(
        arguments: [String],
        stdin: String = "",
        environment: [String: String] = [:],
        seededInputFiles: [String] = [],
        originalExitCode: Int32,
        rebuiltExitCode: Int32,
        originalStdout: String,
        rebuiltStdout: String,
        originalStderr: String = "",
        rebuiltStderr: String = "",
        fileComparisons: [BehaviorFileComparison] = [],
        matched: Bool
    ) {
        self.arguments = arguments
        self.stdin = stdin
        self.environment = environment
        self.seededInputFiles = seededInputFiles
        self.originalExitCode = originalExitCode
        self.rebuiltExitCode = rebuiltExitCode
        self.originalStdout = originalStdout
        self.rebuiltStdout = rebuiltStdout
        self.originalStderr = originalStderr
        self.rebuiltStderr = rebuiltStderr
        self.fileComparisons = fileComparisons
        self.matched = matched
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.arguments = try c.decode([String].self, forKey: .arguments)
        self.stdin = try c.decodeIfPresent(String.self, forKey: .stdin) ?? ""
        self.environment = try c.decodeIfPresent([String: String].self, forKey: .environment) ?? [:]
        self.seededInputFiles = try c.decodeIfPresent([String].self, forKey: .seededInputFiles) ?? []
        self.originalExitCode = try c.decode(Int32.self, forKey: .originalExitCode)
        self.rebuiltExitCode = try c.decode(Int32.self, forKey: .rebuiltExitCode)
        self.originalStdout = try c.decode(String.self, forKey: .originalStdout)
        self.rebuiltStdout = try c.decode(String.self, forKey: .rebuiltStdout)
        self.originalStderr = try c.decodeIfPresent(String.self, forKey: .originalStderr) ?? ""
        self.rebuiltStderr = try c.decodeIfPresent(String.self, forKey: .rebuiltStderr) ?? ""
        self.fileComparisons = try c.decodeIfPresent([BehaviorFileComparison].self, forKey: .fileComparisons) ?? []
        self.matched = try c.decode(Bool.self, forKey: .matched)
    }
}

struct ReconstructionBuildReport: Codable, Equatable, Sendable {
    var projectName: String
    var sourceBinarySHA256: String
    var status: ReconstructionVerificationStatus
    var buildSucceeded: Bool
    var buildCommand: String
    var repairAttempts: [CompilerRepairAttempt]
    var recoveredFunctionCount: Int
    var skippedFunctionCount: Int
    var behaviorCases: [BehaviorComparisonCase]
    var generatedAt: Date
    var notes: [String]
    /// SHA-256 of the source Ghidra `functions.json` artifact used to generate this project.
    var ghidraAnalysisSHA256: String? = nil
    /// IDs of Ghidra `Evidence` records in the project that fed this reconstruction.
    var ghidraEvidenceIDs: [String] = []
    /// Relative path -> SHA-256 of every standalone source/build/test file in `RecoveredProject/`
    /// (excluding `build/` and `reconstruction.json` itself).
    var sourceFileDigests: [String: String] = [:]
    /// Canonical SHA-256 over `behaviorCases` (sorted-keys JSON) when behavioral cases exist.
    var behaviorCasesDigest: String? = nil
    /// Classified skip records distinguishing system stubs/thunks from encrypted/decompilation failures.
    var skippedFunctionRecords: [SkippedFunctionRecord] = []
    /// Transparent function-level recovery coverage summary.
    var coverageSummary: RecoveryCoverageSummary? = nil
    /// Whether the source binary was flagged as encrypted (`cryptid=1`).
    var encryptedTarget: Bool = false
    /// Explicit completeness tier (`full_project` / `partial_recovery` / `static_investigation_only`).
    var artifactCompleteness: RecoveryArtifactCompleteness? = nil

    init(
        projectName: String,
        sourceBinarySHA256: String,
        status: ReconstructionVerificationStatus,
        buildSucceeded: Bool,
        buildCommand: String,
        repairAttempts: [CompilerRepairAttempt],
        recoveredFunctionCount: Int,
        skippedFunctionCount: Int,
        behaviorCases: [BehaviorComparisonCase],
        generatedAt: Date,
        notes: [String],
        ghidraAnalysisSHA256: String? = nil,
        ghidraEvidenceIDs: [String] = [],
        sourceFileDigests: [String: String] = [:],
        behaviorCasesDigest: String? = nil,
        skippedFunctionRecords: [SkippedFunctionRecord] = [],
        coverageSummary: RecoveryCoverageSummary? = nil,
        encryptedTarget: Bool = false,
        artifactCompleteness: RecoveryArtifactCompleteness? = nil
    ) {
        self.projectName = projectName
        self.sourceBinarySHA256 = sourceBinarySHA256
        self.status = status
        self.buildSucceeded = buildSucceeded
        self.buildCommand = buildCommand
        self.repairAttempts = repairAttempts
        self.recoveredFunctionCount = recoveredFunctionCount
        self.skippedFunctionCount = skippedFunctionCount
        self.behaviorCases = behaviorCases
        self.generatedAt = generatedAt
        self.notes = notes
        self.ghidraAnalysisSHA256 = ghidraAnalysisSHA256
        self.ghidraEvidenceIDs = ghidraEvidenceIDs
        self.sourceFileDigests = sourceFileDigests
        self.behaviorCasesDigest = behaviorCasesDigest
        self.skippedFunctionRecords = skippedFunctionRecords
        self.coverageSummary = coverageSummary
        self.encryptedTarget = encryptedTarget
        self.artifactCompleteness = artifactCompleteness
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.projectName = try c.decode(String.self, forKey: .projectName)
        self.sourceBinarySHA256 = try c.decode(String.self, forKey: .sourceBinarySHA256)
        self.status = try c.decode(ReconstructionVerificationStatus.self, forKey: .status)
        self.buildSucceeded = try c.decode(Bool.self, forKey: .buildSucceeded)
        self.buildCommand = try c.decode(String.self, forKey: .buildCommand)
        self.repairAttempts = try c.decode([CompilerRepairAttempt].self, forKey: .repairAttempts)
        self.recoveredFunctionCount = try c.decode(Int.self, forKey: .recoveredFunctionCount)
        self.skippedFunctionCount = try c.decode(Int.self, forKey: .skippedFunctionCount)
        self.behaviorCases = try c.decode([BehaviorComparisonCase].self, forKey: .behaviorCases)
        self.generatedAt = try c.decode(Date.self, forKey: .generatedAt)
        self.notes = try c.decode([String].self, forKey: .notes)
        self.ghidraAnalysisSHA256 = try c.decodeIfPresent(String.self, forKey: .ghidraAnalysisSHA256)
        self.ghidraEvidenceIDs = try c.decodeIfPresent([String].self, forKey: .ghidraEvidenceIDs) ?? []
        self.sourceFileDigests = try c.decodeIfPresent([String: String].self, forKey: .sourceFileDigests) ?? [:]
        self.behaviorCasesDigest = try c.decodeIfPresent(String.self, forKey: .behaviorCasesDigest)
        self.skippedFunctionRecords = try c.decodeIfPresent([SkippedFunctionRecord].self, forKey: .skippedFunctionRecords) ?? []
        self.coverageSummary = try c.decodeIfPresent(RecoveryCoverageSummary.self, forKey: .coverageSummary)
        self.encryptedTarget = try c.decodeIfPresent(Bool.self, forKey: .encryptedTarget) ?? false
        self.artifactCompleteness = try c.decodeIfPresent(RecoveryArtifactCompleteness.self, forKey: .artifactCompleteness)
    }
}

/// External provenance receipt persisted outside `RecoveredProject/` (at
/// `Analysis/RecoveredProject-provenance.json`) so it can bind the exported ZIP's SHA-256
/// to `reconstruction.json`, standalone source files, behavior cases, Ghidra analysis, and Evidence
/// without creating a circular hash inside the ZIP.
struct RecoveredProjectProvenanceReceipt: Codable, Equatable, Sendable {
    var projectID: String
    var projectName: String
    var sourceBinarySHA256: String
    var ghidraAnalysisSHA256: String?
    var ghidraEvidenceIDs: [String]
    var sourceFileDigests: [String: String]
    var behaviorCasesDigest: String?
    var reportSHA256: String
    var evidenceID: String
    var zipFileName: String
    var zipSHA256: String
    var zipBytes: Int64
    var exportedAt: Date
}

struct ProvenanceVerificationResult: Equatable, Sendable {
    var verified: Bool
    var checkedLinks: [String]
    var failures: [String]
}

struct GeneratedSourceProject: Equatable, Sendable {
    var rootDirectory: URL
    var makefileURL: URL
    var cmakeURL: URL
    var headerURL: URL
    var implementationURL: URL
    var globalsURL: URL? = nil
    var moduleURLs: [URL] = []
    var mainURL: URL
    var objcHeaderURL: URL?
    var reportURL: URL
    var recoveredFunctions: [String]
    var skippedFunctions: [String]
    var skippedFunctionRecords: [SkippedFunctionRecord] = []
    var coverageSummary: RecoveryCoverageSummary? = nil

    /// All implementation `.c` translation units (excluding `src/main.c`), deduplicated and sorted by path.
    var allImplementationURLs: [URL] {
        var seen = Set<String>()
        var urls: [URL] = []
        let candidates = [implementationURL] + (globalsURL.map { [$0] } ?? []) + moduleURLs
        for url in candidates {
            if seen.insert(url.path).inserted {
                urls.append(url)
            }
        }
        return urls.sorted { $0.path < $1.path }
    }
}

