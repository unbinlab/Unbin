import CryptoKit
import Foundation

// MARK: - Provenance Layers (Ghidra Original vs Machine Candidate vs AI Proposal vs User Edit)

enum WorkbenchSourceLayerKind: String, Codable, Equatable, Sendable {
    case ghidraOriginal = "ghidra_original"
    case machineCandidate = "machine_candidate"
    case aiProposal = "ai_proposal"
    case userManualEdit = "user_manual_edit"

    var displayLabel: String {
        switch self {
        case .ghidraOriginal: return "Ghidra 原始反编译"
        case .machineCandidate: return "机器生成可编译候选"
        case .aiProposal: return "AI 润色建议 (Inferred)"
        case .userManualEdit: return "人工编辑"
        }
    }
}

struct WorkbenchSourceLayerSnapshot: Codable, Equatable, Sendable {
    var layer: WorkbenchSourceLayerKind
    var evidenceLevel: EvidenceKind
    var sourceLabel: String
    var relativeFilePath: String?
    var content: String
    var sha256: String
    var modelName: String?
    var proposalID: String?

    init(
        layer: WorkbenchSourceLayerKind,
        evidenceLevel: EvidenceKind,
        sourceLabel: String,
        relativeFilePath: String? = nil,
        content: String,
        modelName: String? = nil,
        proposalID: String? = nil
    ) {
        self.layer = layer
        self.evidenceLevel = evidenceLevel
        self.sourceLabel = sourceLabel
        self.relativeFilePath = relativeFilePath
        self.content = content
        self.sha256 = WorkbenchRecoveryVerificationService.sha256Hex(Data(content.utf8))
        self.modelName = modelName
        self.proposalID = proposalID
    }
}

struct WorkbenchProvenanceComparison: Codable, Equatable, Sendable {
    var functionName: String
    var functionAddress: String
    var layers: [WorkbenchSourceLayerSnapshot]
    var candidateVsGhidraDiff: [WorkbenchDiffLine]
    var activeEditVsCandidateDiff: [WorkbenchDiffLine]
    var nonEquivalenceNotice: String
}

// MARK: - Controlled Differential Counterexample & Verification Result

enum WorkbenchRecoveryVerificationError: LocalizedError, Equatable, Sendable {
    case executionNotAuthorized
    case encryptedTargetRefused
    case missingOriginalBinary
    case emptyTestSpecification
    case candidateFileOutsideProject(String)
    case patchTargetNotFound(String)
    case bundleIntegrityFailed(String)

    var errorDescription: String? {
        switch self {
        case .executionNotAuthorized:
            return "受控差分执行需要显式用户授权（executionAuthorized == true）；已 fail-closed 拒绝执行。"
        case .encryptedTargetRefused:
            return "目标二进制已加密（cryptid != 0），禁止执行差分验证。"
        case .missingOriginalBinary:
            return "缺少原始二进制文件，无法执行受控差分对比。"
        case .emptyTestSpecification:
            return "至少需要提供一组有限输入测试规范（BehaviorTestSpec）。"
        case .candidateFileOutsideProject(let path):
            return "候选文件路径越界：\(path)"
        case .patchTargetNotFound(let needle):
            return "在候选源文件中未找到待替换片段：\(needle)"
        case .bundleIntegrityFailed(let detail):
            return "证据包完整性校验失败：\(detail)"
        }
    }
}

struct WorkbenchDifferentialCounterexample: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var caseIndex: Int
    var arguments: [String]
    var stdin: String
    var environment: [String: String]
    var originalExitCode: Int32
    var rebuiltExitCode: Int32
    var originalStdout: String
    var rebuiltStdout: String
    var originalStderr: String
    var rebuiltStderr: String
    var mismatchedFiles: [BehaviorFileComparison]
    var mismatchReasons: [String]
    var reproducerCommand: String
}

struct WorkbenchDifferentialCoverageDisclosure: Codable, Equatable, Sendable {
    var totalCases: Int
    var passedCases: Int
    var failedCases: Int
    var inputBoundarySummary: String
    var scopeLimitations: [String]
    var nonEquivalenceDisclaimer: String
}

struct WorkbenchCandidatePatchRecord: Codable, Equatable, Sendable {
    var id: String
    var relativeFilePath: String
    var origin: WorkbenchSourceLayerKind
    var rationale: String
    var originalContent: String
    var patchedContent: String
    var originalSHA256: String
    var patchedSHA256: String
    var diffLines: [WorkbenchDiffLine]
    var appliedAt: Date
    var revertedAt: Date?
}

enum WorkbenchDifferentialVerdict: String, Codable, Equatable, Sendable {
    case matched = "matched"
    case mismatched = "mismatched"
    case incomparable = "incomparable"
    case buildFailed = "build_failed"
}

enum WorkbenchRecoveryUnknownCategory: String, Codable, Equatable, Sendable {
    case skippedFunction = "skipped_function"
    case unresolvedDependency = "unresolved_dependency"
    case incomparableBehavior = "incomparable_behavior"
    case untestedBranchOrState = "untested_branch_or_state"
    case optimizationArtifact = "optimization_artifact"
}

struct WorkbenchRecoveryUnknown: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var category: WorkbenchRecoveryUnknownCategory
    var summary: String
    var evidenceRef: String?
}

struct WorkbenchProposedPatch: Codable, Equatable, Sendable {
    var relativeFilePath: String
    var targetSubstring: String
    var replacement: String
    var origin: WorkbenchSourceLayerKind
    var rationale: String
}

struct WorkbenchCounterexampleRepairAttempt: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var iteration: Int
    var beforeCounterexampleCount: Int
    var afterCounterexampleCount: Int
    var buildSucceeded: Bool
    var revertedDueToRegression: Bool
    var patchRecord: WorkbenchCandidatePatchRecord
    var notes: String
}

struct WorkbenchCounterexampleRepairReport: Codable, Equatable, Sendable {
    var initialResult: WorkbenchRecoveryVerificationResult
    var finalResult: WorkbenchRecoveryVerificationResult
    var attempts: [WorkbenchCounterexampleRepairAttempt]
    var converged: Bool
}

struct WorkbenchSpecificationEntry: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var evidenceLevel: EvidenceKind
    var category: String
    var statement: String
    var evidenceRef: String?
}

struct WorkbenchProgramSpecificationDraft: Codable, Equatable, Sendable {
    var projectName: String
    var targetBinarySHA256: String
    var observedFacts: [WorkbenchSpecificationEntry]
    var derivedStructure: [WorkbenchSpecificationEntry]
    var boundedVerifiedBehaviors: [WorkbenchSpecificationEntry]
    var unknownsAndConflicts: [WorkbenchSpecificationEntry]
    var nonEquivalenceDisclaimer: String
    var generatedAt: Date
}

struct WorkbenchRecoveryVerificationResult: Codable, Equatable, Sendable {
    var projectName: String
    var targetBinarySHA256: String
    var ghidraAnalysisSHA256: String?
    var buildSucceeded: Bool
    var differentialPassed: Bool
    var verdict: WorkbenchDifferentialVerdict
    var buildReport: ReconstructionBuildReport
    var counterexamples: [WorkbenchDifferentialCounterexample]
    var coverage: WorkbenchDifferentialCoverageDisclosure
    var provenance: [WorkbenchProvenanceComparison]
    var appliedPatches: [WorkbenchCandidatePatchRecord]
    var unknowns: [WorkbenchRecoveryUnknown]
    var unresolvedDependencies: [String]
    var skippedFunctions: [String]
    var verifiedAt: Date

    init(
        projectName: String,
        targetBinarySHA256: String,
        ghidraAnalysisSHA256: String?,
        buildSucceeded: Bool,
        differentialPassed: Bool,
        verdict: WorkbenchDifferentialVerdict? = nil,
        buildReport: ReconstructionBuildReport,
        counterexamples: [WorkbenchDifferentialCounterexample],
        coverage: WorkbenchDifferentialCoverageDisclosure,
        provenance: [WorkbenchProvenanceComparison],
        appliedPatches: [WorkbenchCandidatePatchRecord],
        unknowns: [WorkbenchRecoveryUnknown] = [],
        unresolvedDependencies: [String] = [],
        skippedFunctions: [String] = [],
        verifiedAt: Date
    ) {
        self.projectName = projectName
        self.targetBinarySHA256 = targetBinarySHA256
        self.ghidraAnalysisSHA256 = ghidraAnalysisSHA256
        self.buildSucceeded = buildSucceeded
        self.differentialPassed = differentialPassed
        if let verdict {
            self.verdict = verdict
        } else if !buildSucceeded {
            self.verdict = .buildFailed
        } else if differentialPassed {
            self.verdict = .matched
        } else if !counterexamples.isEmpty {
            self.verdict = .mismatched
        } else {
            self.verdict = .incomparable
        }
        self.buildReport = buildReport
        self.counterexamples = counterexamples
        self.coverage = coverage
        self.provenance = provenance
        self.appliedPatches = appliedPatches
        self.unknowns = unknowns
        self.unresolvedDependencies = unresolvedDependencies
        self.skippedFunctions = skippedFunctions
        self.verifiedAt = verifiedAt
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let buildSucceeded = try c.decode(Bool.self, forKey: .buildSucceeded)
        let differentialPassed = try c.decode(Bool.self, forKey: .differentialPassed)
        let counterexamples = try c.decode([WorkbenchDifferentialCounterexample].self, forKey: .counterexamples)
        self.projectName = try c.decode(String.self, forKey: .projectName)
        self.targetBinarySHA256 = try c.decode(String.self, forKey: .targetBinarySHA256)
        self.ghidraAnalysisSHA256 = try c.decodeIfPresent(String.self, forKey: .ghidraAnalysisSHA256)
        self.buildSucceeded = buildSucceeded
        self.differentialPassed = differentialPassed
        self.verdict = try c.decodeIfPresent(WorkbenchDifferentialVerdict.self, forKey: .verdict)
            ?? (!buildSucceeded ? .buildFailed : (differentialPassed ? .matched : (!counterexamples.isEmpty ? .mismatched : .incomparable)))
        self.buildReport = try c.decode(ReconstructionBuildReport.self, forKey: .buildReport)
        self.counterexamples = counterexamples
        self.coverage = try c.decode(WorkbenchDifferentialCoverageDisclosure.self, forKey: .coverage)
        self.provenance = try c.decode([WorkbenchProvenanceComparison].self, forKey: .provenance)
        self.appliedPatches = try c.decode([WorkbenchCandidatePatchRecord].self, forKey: .appliedPatches)
        self.unknowns = try c.decodeIfPresent([WorkbenchRecoveryUnknown].self, forKey: .unknowns) ?? []
        self.unresolvedDependencies = try c.decodeIfPresent([String].self, forKey: .unresolvedDependencies) ?? []
        self.skippedFunctions = try c.decodeIfPresent([String].self, forKey: .skippedFunctions) ?? []
        self.verifiedAt = try c.decode(Date.self, forKey: .verifiedAt)
    }
}

struct WorkbenchVerificationEvidenceManifest: Codable, Equatable, Sendable {
    var schemaVersion: String
    var projectName: String
    var targetBinarySHA256: String
    var ghidraAnalysisSHA256: String?
    var differentialPassed: Bool
    var counterexampleCount: Int
    var exportedAt: Date
    var fileSHA256s: [String: String]
}

// MARK: - Service

enum WorkbenchRecoveryVerificationService {
    static let nonEquivalenceNotice =
        "有限域差分验证仅证明重建候选在已测试的有限输入、参数、标准输入与隔离文件副作用上与原始样本一致，不构成任意输入或第三方 IPA 的全域行为等价证明；AI 润色建议属于 Inferred，不等同于恢复原始源码。"

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// Builds an explicit layered provenance view distinguishing Ghidra original pseudocode,
    /// machine-generated compilable C candidate, AI review proposals, and manual user edits.
    static func buildProvenanceComparison(
        function: GhidraFunction,
        candidateRelativePath: String,
        candidateContent: String,
        proposals: [WorkbenchReviewProposal] = [],
        manualEditedContent: String? = nil
    ) -> WorkbenchProvenanceComparison {
        let ghidraText = function.pseudocode
        let fnAddr = function.entryAddress
        var layers: [WorkbenchSourceLayerSnapshot] = [
            WorkbenchSourceLayerSnapshot(
                layer: .ghidraOriginal,
                evidenceLevel: .derived,
                sourceLabel: "Ghidra Headless 反编译原文 (\(function.name) @ \(fnAddr))",
                content: ghidraText
            ),
            WorkbenchSourceLayerSnapshot(
                layer: .machineCandidate,
                evidenceLevel: .derived,
                sourceLabel: "SourceProjectGenerator 可编译候选 (\(candidateRelativePath))",
                relativeFilePath: candidateRelativePath,
                content: candidateContent
            ),
        ]

        let normalizedAddr = fnAddr.lowercased()
        let matchingPolish = proposals.first { proposal in
            proposal.targetAddress.lowercased() == normalizedAddr
                && proposal.kind == .polishPseudocode
                && (proposal.status == .accepted || proposal.status == .pendingReview)
        }
        if let proposal = matchingPolish {
            layers.append(
                WorkbenchSourceLayerSnapshot(
                    layer: .aiProposal,
                    evidenceLevel: .inferred,
                    sourceLabel: "AI 润色建议 (\(proposal.status.displayLabel))",
                    content: proposal.proposedValue,
                    modelName: proposal.modelName,
                    proposalID: proposal.id
                )
            )
        }

        if let manual = manualEditedContent, manual != candidateContent {
            layers.append(
                WorkbenchSourceLayerSnapshot(
                    layer: .userManualEdit,
                    evidenceLevel: .derived,
                    sourceLabel: "人工修改 (\(candidateRelativePath))",
                    relativeFilePath: candidateRelativePath,
                    content: manual
                )
            )
        }

        let candidateVsGhidra = WorkbenchReviewService.computeLineDiff(
            original: ghidraText,
            proposed: candidateContent
        )
        let activeEditVsCandidate: [WorkbenchDiffLine]
        if let manual = manualEditedContent, manual != candidateContent {
            activeEditVsCandidate = WorkbenchReviewService.computeLineDiff(
                original: candidateContent,
                proposed: manual
            )
        } else if let proposal = matchingPolish {
            activeEditVsCandidate = WorkbenchReviewService.computeLineDiff(
                original: ghidraText,
                proposed: proposal.proposedValue
            )
        } else {
            activeEditVsCandidate = []
        }

        return WorkbenchProvenanceComparison(
            functionName: function.name,
            functionAddress: fnAddr,
            layers: layers,
            candidateVsGhidraDiff: candidateVsGhidra,
            activeEditVsCandidateDiff: activeEditVsCandidate,
            nonEquivalenceNotice: nonEquivalenceNotice
        )
    }

    /// Applies a reversible patch to a file inside `project.rootDirectory` (e.g. a manual edit,
    /// accepted AI polish candidate, or deliberate regression test) and returns the rollback record.
    static func applyCandidatePatch(
        in project: GeneratedSourceProject,
        relativeFilePath: String,
        targetSubstring: String,
        replacement: String,
        origin: WorkbenchSourceLayerKind,
        rationale: String
    ) throws -> WorkbenchCandidatePatchRecord {
        let fileURL = try resolveSafeProjectFile(project: project, relativeFilePath: relativeFilePath)
        let original = try String(contentsOf: fileURL, encoding: .utf8)
        guard let range = original.range(of: targetSubstring) else {
            throw WorkbenchRecoveryVerificationError.patchTargetNotFound(targetSubstring)
        }
        let patched = original.replacingCharacters(in: range, with: replacement)
        try patched.write(to: fileURL, atomically: true, encoding: .utf8)

        return WorkbenchCandidatePatchRecord(
            id: UUID().uuidString,
            relativeFilePath: relativeFilePath,
            origin: origin,
            rationale: rationale,
            originalContent: original,
            patchedContent: patched,
            originalSHA256: sha256Hex(Data(original.utf8)),
            patchedSHA256: sha256Hex(Data(patched.utf8)),
            diffLines: WorkbenchReviewService.computeLineDiff(original: original, proposed: patched),
            appliedAt: Date(),
            revertedAt: nil
        )
    }

    /// Reverts a previously applied candidate patch back to its exact original bytes and clears stale build artifacts.
    static func revertCandidatePatch(
        in project: GeneratedSourceProject,
        record: inout WorkbenchCandidatePatchRecord
    ) throws {
        let fileURL = try resolveSafeProjectFile(project: project, relativeFilePath: record.relativeFilePath)
        try record.originalContent.write(to: fileURL, atomically: true, encoding: .utf8)
        try? FileManager.default.removeItem(at: project.rootDirectory.appendingPathComponent("build", isDirectory: true))
        record.revertedAt = Date()
    }

    /// Runs controlled build + differential verification on an explicitly authorized, non-encrypted target.
    /// Extracts reproducible counterexamples for any behavioral mismatch and discloses coverage boundaries.
    static func runControlledDifferentialVerification(
        project: GeneratedSourceProject,
        projectName: String,
        facts: FileFacts,
        originalBinaryURL: URL,
        testSpecs: [BehaviorTestSpec],
        executionAuthorized: Bool,
        inputBoundarySummary: String,
        ghidraAnalysisSHA256: String? = nil,
        ghidraEvidenceIDs: [String] = [],
        provenance: [WorkbenchProvenanceComparison] = [],
        appliedPatches: [WorkbenchCandidatePatchRecord] = [],
        maxRepairIterations: Int = 3
    ) throws -> WorkbenchRecoveryVerificationResult {
        guard executionAuthorized else {
            throw WorkbenchRecoveryVerificationError.executionNotAuthorized
        }
        guard facts.encrypted != true else {
            throw WorkbenchRecoveryVerificationError.encryptedTargetRefused
        }
        guard FileManager.default.isReadableFile(atPath: originalBinaryURL.path) else {
            throw WorkbenchRecoveryVerificationError.missingOriginalBinary
        }
        guard !testSpecs.isEmpty else {
            throw WorkbenchRecoveryVerificationError.emptyTestSpecification
        }

        // Clean build directory so patched/reverted C files always recompile cleanly.
        try? FileManager.default.removeItem(at: project.rootDirectory.appendingPathComponent("build", isDirectory: true))

        let report = try SourceProjectGenerator.buildAndVerify(
            project: project,
            projectName: projectName,
            facts: facts,
            originalBinaryURL: originalBinaryURL,
            behaviorTestSpecs: testSpecs,
            executionAuthorized: true,
            maxRepairIterations: maxRepairIterations,
            ghidraAnalysisSHA256: ghidraAnalysisSHA256,
            ghidraEvidenceIDs: ghidraEvidenceIDs
        )

        var counterexamples: [WorkbenchDifferentialCounterexample] = []
        var passedCount = 0
        for (idx, item) in report.behaviorCases.enumerated() {
            if item.matched {
                passedCount += 1
                continue
            }
            var reasons: [String] = []
            if item.originalExitCode != item.rebuiltExitCode {
                reasons.append("exit_code mismatch: original=\(item.originalExitCode) vs rebuilt=\(item.rebuiltExitCode)")
            }
            if item.originalStdout != item.rebuiltStdout {
                reasons.append("stdout mismatch")
            }
            if item.originalStderr != item.rebuiltStderr {
                reasons.append("stderr mismatch")
            }
            let badFiles = item.fileComparisons.filter { !$0.matched }
            if !badFiles.isEmpty {
                reasons.append("file side-effect mismatch: \(badFiles.map(\.relativePath).joined(separator: ", "))")
            }
            let escapedArgs = item.arguments.map { shellQuote($0) }.joined(separator: " ")
            let rebuiltPath = project.rootDirectory.appendingPathComponent("build/rebuilt").path
            let reproducer = """
            # Reproducible counterexample #\(idx + 1)
            \(shellQuote(originalBinaryURL.path)) \(escapedArgs)
            \(shellQuote(rebuiltPath)) \(escapedArgs)
            """
            counterexamples.append(
                WorkbenchDifferentialCounterexample(
                    id: "counterexample-\(idx + 1)",
                    caseIndex: idx,
                    arguments: item.arguments,
                    stdin: item.stdin,
                    environment: item.environment,
                    originalExitCode: item.originalExitCode,
                    rebuiltExitCode: item.rebuiltExitCode,
                    originalStdout: item.originalStdout,
                    rebuiltStdout: item.rebuiltStdout,
                    originalStderr: item.originalStderr,
                    rebuiltStderr: item.rebuiltStderr,
                    mismatchedFiles: badFiles,
                    mismatchReasons: reasons,
                    reproducerCommand: reproducer
                )
            )
        }

        let total = report.behaviorCases.count
        let failed = total - passedCount
        let coverage = WorkbenchDifferentialCoverageDisclosure(
            totalCases: total,
            passedCases: passedCount,
            failedCases: failed,
            inputBoundarySummary: inputBoundarySummary,
            scopeLimitations: [
                "仅覆盖本次提供的 \(total) 组有限输入（参数、stdin、环境变量与隔离工作目录文件副作用）。",
                "未覆盖未测试分支、并发竞态、网络/UI 交互与任意外部系统状态。",
                "Ghidra 反编译、机器生成候选与 AI 润色建议分属不同溯源层，均不等同于原始源码。",
            ],
            nonEquivalenceDisclaimer: nonEquivalenceNotice
        )

        let differentialPassed = report.buildSucceeded && total == testSpecs.count && counterexamples.isEmpty
        let verdict: WorkbenchDifferentialVerdict
        if !report.buildSucceeded {
            verdict = .buildFailed
        } else if total < testSpecs.count {
            verdict = .incomparable
        } else if counterexamples.isEmpty {
            verdict = .matched
        } else {
            verdict = .mismatched
        }

        let unresolvedDependencies = facts.dependencies.filter { dep in
            let lower = dep.lowercased()
            return !lower.hasPrefix("/usr/lib/libsystem")
                && !lower.hasPrefix("/usr/lib/libc")
                && !lower.hasPrefix("/system/library/frameworks/foundation")
        }

        var unknowns: [WorkbenchRecoveryUnknown] = []
        for fnName in project.skippedFunctions {
            unknowns.append(
                WorkbenchRecoveryUnknown(
                    id: "unknown-skipped-\(fnName)",
                    category: .skippedFunction,
                    summary: "函数 \(fnName) 未被自动恢复到可编译候选工程中，可能存在未覆盖逻辑或符号缺失。",
                    evidenceRef: "skipped_function:\(fnName)"
                )
            )
        }
        for dep in unresolvedDependencies {
            unknowns.append(
                WorkbenchRecoveryUnknown(
                    id: "unknown-dep-\(sha256Hex(Data(dep.utf8)).prefix(8))",
                    category: .unresolvedDependency,
                    summary: "目标依赖外部动态库 \(dep)，差分候选未重建该外部库内部实现。",
                    evidenceRef: "dependency:\(dep)"
                )
            )
        }
        if total < testSpecs.count {
            unknowns.append(
                WorkbenchRecoveryUnknown(
                    id: "unknown-incomparable-cases",
                    category: .incomparableBehavior,
                    summary: "仅完成 \(total)/\(testSpecs.count) 组用例比较，其余用例因构建失败、超时或运行异常处于不可比较状态。",
                    evidenceRef: "behavior_cases:\(total)/\(testSpecs.count)"
                )
            )
        }
        unknowns.append(
            WorkbenchRecoveryUnknown(
                id: "unknown-finite-domain",
                category: .untestedBranchOrState,
                summary: "有限域差分未覆盖未测输入分支、并发竞态、网络与非隔离系统状态。",
                evidenceRef: "coverage:\(passedCount)/\(total)"
            )
        )

        return WorkbenchRecoveryVerificationResult(
            projectName: projectName,
            targetBinarySHA256: facts.executableSHA256 ?? facts.sha256,
            ghidraAnalysisSHA256: ghidraAnalysisSHA256,
            buildSucceeded: report.buildSucceeded,
            differentialPassed: differentialPassed,
            verdict: verdict,
            buildReport: report,
            counterexamples: counterexamples,
            coverage: coverage,
            provenance: provenance,
            appliedPatches: appliedPatches,
            unknowns: unknowns,
            unresolvedDependencies: unresolvedDependencies,
            skippedFunctions: project.skippedFunctions,
            verifiedAt: Date()
        )
    }

    /// Runs a reproducible counterexample-driven repair loop.
    /// Each proposed patch is applied, rebuilt with the real C toolchain, and re-verified on the finite input suite.
    /// Any patch that fails to compile or increases the counterexample count is automatically reverted.
    static func runCounterexampleDrivenRepair(
        project: GeneratedSourceProject,
        projectName: String,
        facts: FileFacts,
        originalBinaryURL: URL,
        testSpecs: [BehaviorTestSpec],
        executionAuthorized: Bool,
        inputBoundarySummary: String,
        ghidraAnalysisSHA256: String? = nil,
        ghidraEvidenceIDs: [String] = [],
        provenance: [WorkbenchProvenanceComparison] = [],
        maxRepairRounds: Int = 3,
        proposePatch: (WorkbenchRecoveryVerificationResult) throws -> WorkbenchProposedPatch?
    ) throws -> WorkbenchCounterexampleRepairReport {
        let initial = try runControlledDifferentialVerification(
            project: project,
            projectName: projectName,
            facts: facts,
            originalBinaryURL: originalBinaryURL,
            testSpecs: testSpecs,
            executionAuthorized: executionAuthorized,
            inputBoundarySummary: inputBoundarySummary,
            ghidraAnalysisSHA256: ghidraAnalysisSHA256,
            ghidraEvidenceIDs: ghidraEvidenceIDs,
            provenance: provenance
        )

        var current = initial
        var attempts: [WorkbenchCounterexampleRepairAttempt] = []
        var acceptedPatches: [WorkbenchCandidatePatchRecord] = []

        guard !current.differentialPassed, maxRepairRounds > 0 else {
            return WorkbenchCounterexampleRepairReport(
                initialResult: initial,
                finalResult: current,
                attempts: [],
                converged: current.differentialPassed
            )
        }

        for round in 1...maxRepairRounds {
            guard !current.differentialPassed, !current.counterexamples.isEmpty else { break }
            guard let proposal = try proposePatch(current) else { break }

            var patchRecord = try applyCandidatePatch(
                in: project,
                relativeFilePath: proposal.relativeFilePath,
                targetSubstring: proposal.targetSubstring,
                replacement: proposal.replacement,
                origin: proposal.origin,
                rationale: proposal.rationale
            )

            let next = try runControlledDifferentialVerification(
                project: project,
                projectName: projectName,
                facts: facts,
                originalBinaryURL: originalBinaryURL,
                testSpecs: testSpecs,
                executionAuthorized: executionAuthorized,
                inputBoundarySummary: inputBoundarySummary,
                ghidraAnalysisSHA256: ghidraAnalysisSHA256,
                ghidraEvidenceIDs: ghidraEvidenceIDs,
                provenance: provenance,
                appliedPatches: acceptedPatches + [patchRecord]
            )

            let regressed = !next.buildSucceeded || next.counterexamples.count > current.counterexamples.count
            if regressed {
                try revertCandidatePatch(in: project, record: &patchRecord)
                attempts.append(
                    WorkbenchCounterexampleRepairAttempt(
                        id: "repair-round-\(round)",
                        iteration: round,
                        beforeCounterexampleCount: current.counterexamples.count,
                        afterCounterexampleCount: next.counterexamples.count,
                        buildSucceeded: next.buildSucceeded,
                        revertedDueToRegression: true,
                        patchRecord: patchRecord,
                        notes: !next.buildSucceeded
                            ? "补丁导致编译失败，已自动回滚到前一状态。"
                            : "补丁导致反例数从 \(current.counterexamples.count) 增至 \(next.counterexamples.count)，已自动回滚。"
                    )
                )
            } else {
                acceptedPatches.append(patchRecord)
                attempts.append(
                    WorkbenchCounterexampleRepairAttempt(
                        id: "repair-round-\(round)",
                        iteration: round,
                        beforeCounterexampleCount: current.counterexamples.count,
                        afterCounterexampleCount: next.counterexamples.count,
                        buildSucceeded: next.buildSucceeded,
                        revertedDueToRegression: false,
                        patchRecord: patchRecord,
                        notes: next.differentialPassed
                            ? "补丁编译通过且有限域差分全部通过（0 反例）。"
                            : "补丁编译通过，反例数由 \(current.counterexamples.count) 降至 \(next.counterexamples.count)。"
                    )
                )
                current = next
            }
        }

        return WorkbenchCounterexampleRepairReport(
            initialResult: initial,
            finalResult: current,
            attempts: attempts,
            converged: current.differentialPassed
        )
    }

    /// Synthesizes a reviewable, evidence-grounded program specification draft (E03).
    /// Explicitly separates Observed facts, Derived structure, Bounded Verified behaviors, and Unknowns/Conflicts.
    static func buildProgramSpecificationDraft(
        projectName: String,
        facts: FileFacts,
        analysis: GhidraResult? = nil,
        verificationResult: WorkbenchRecoveryVerificationResult
    ) -> WorkbenchProgramSpecificationDraft {
        var observed: [WorkbenchSpecificationEntry] = [
            WorkbenchSpecificationEntry(
                id: "obs-format",
                evidenceLevel: .observed,
                category: "binary_metadata",
                statement: "格式: \(facts.format)，平台: \(facts.platform)，架构: \(facts.architectures.joined(separator: ", "))，大小: \(facts.bytes) 字节。",
                evidenceRef: "sha256:\(facts.executableSHA256 ?? facts.sha256)"
            ),
            WorkbenchSpecificationEntry(
                id: "obs-encryption",
                evidenceLevel: .observed,
                category: "encryption",
                statement: facts.encrypted == true ? "目标已加密（cryptid != 0），静态反编译与动态执行受限。" : "目标未加密（cryptid == 0）。",
                evidenceRef: "file_facts.encrypted"
            ),
        ]
        if !facts.dependencies.isEmpty {
            observed.append(
                WorkbenchSpecificationEntry(
                    id: "obs-deps",
                    evidenceLevel: .observed,
                    category: "dependencies",
                    statement: "动态库依赖 (\(facts.dependencies.count)): \(facts.dependencies.prefix(8).joined(separator: ", "))",
                    evidenceRef: "file_facts.dependencies"
                )
            )
        }

        var derived: [WorkbenchSpecificationEntry] = []
        if let analysis {
            derived.append(
                WorkbenchSpecificationEntry(
                    id: "der-ghidra-summary",
                    evidenceLevel: .derived,
                    category: "call_graph",
                    statement: "Ghidra 反编译提取 \(analysis.functions.count) 个函数与 \(analysis.strings?.count ?? 0) 条字符串。",
                    evidenceRef: "ghidra:\(analysis.sha256)"
                )
            )
        }
        derived.append(
            WorkbenchSpecificationEntry(
                id: "der-build",
                evidenceLevel: .derived,
                category: "reconstruction_build",
                statement: "重建候选构建状态: \(verificationResult.buildSucceeded ? "编译成功" : "编译失败")，差分裁定: \(verificationResult.verdict.rawValue)。",
                evidenceRef: "verification:\(verificationResult.projectName)"
            )
        )

        var verified: [WorkbenchSpecificationEntry] = []
        for (idx, item) in verificationResult.buildReport.behaviorCases.enumerated() where item.matched {
            verified.append(
                WorkbenchSpecificationEntry(
                    id: "ver-case-\(idx + 1)",
                    evidenceLevel: .verified,
                    category: "bounded_behavior",
                    statement: "有限输入用例 #\(idx + 1) (args=\(item.arguments)) 原始与重建候选行为一致（exit=\(item.originalExitCode)）。",
                    evidenceRef: "behavior_case:\(idx + 1)"
                )
            )
        }

        var unknowns: [WorkbenchSpecificationEntry] = verificationResult.unknowns.map { item in
            WorkbenchSpecificationEntry(
                id: item.id,
                evidenceLevel: .unresolved,
                category: item.category.rawValue,
                statement: item.summary,
                evidenceRef: item.evidenceRef
            )
        }
        for cx in verificationResult.counterexamples {
            unknowns.append(
                WorkbenchSpecificationEntry(
                    id: "conflict-\(cx.id)",
                    evidenceLevel: .unresolved,
                    category: "behavioral_counterexample",
                    statement: "反例 \(cx.id) (args=\(cx.arguments)) 存在行为冲突: \(cx.mismatchReasons.joined(separator: "; "))",
                    evidenceRef: cx.id
                )
            )
        }

        return WorkbenchProgramSpecificationDraft(
            projectName: projectName,
            targetBinarySHA256: verificationResult.targetBinarySHA256,
            observedFacts: observed,
            derivedStructure: derived,
            boundedVerifiedBehaviors: verified,
            unknownsAndConflicts: unknowns,
            nonEquivalenceDisclaimer: nonEquivalenceNotice,
            generatedAt: Date()
        )
    }

    static func renderSpecificationMarkdown(_ draft: WorkbenchProgramSpecificationDraft) -> String {
        var lines: [String] = [
            "# 可审阅程序规格草案 — \(draft.projectName)",
            "",
            "- 目标二进制 SHA-256: `\(draft.targetBinarySHA256)`",
            "",
            "> \(draft.nonEquivalenceDisclaimer)",
            "",
            "## Observed（直接观测事实）",
        ]
        for item in draft.observedFacts {
            lines.append("- [\(item.evidenceLevel.rawValue)] \(item.statement) (`\(item.evidenceRef ?? "-")`)")
        }
        lines.append("")
        lines.append("## Derived（静态/重建推导结构）")
        for item in draft.derivedStructure {
            lines.append("- [\(item.evidenceLevel.rawValue)] \(item.statement) (`\(item.evidenceRef ?? "-")`)")
        }
        lines.append("")
        lines.append("## Bounded Verified（有限域已验证行为）")
        if draft.boundedVerifiedBehaviors.isEmpty {
            lines.append("- 无已通过的有限域差分用例。")
        } else {
            for item in draft.boundedVerifiedBehaviors {
                lines.append("- [\(item.evidenceLevel.rawValue)] \(item.statement) (`\(item.evidenceRef ?? "-")`)")
            }
        }
        lines.append("")
        lines.append("## Unknowns & Conflicts（未知与冲突）")
        for item in draft.unknownsAndConflicts {
            lines.append("- [\(item.evidenceLevel.rawValue)] (\(item.category)) \(item.statement) (`\(item.evidenceRef ?? "-")`)")
        }
        lines.append("")
        return lines.joined(separator: "\n")
    }

    /// Exports a SHA-256 hash-bound evidence bundle containing the full verification report,
    /// reproducible counterexamples, layered provenance diffs, and a human-readable Markdown summary.
    static func exportEvidenceBundle(
        result: WorkbenchRecoveryVerificationResult,
        to directory: URL,
        specificationDraft: WorkbenchProgramSpecificationDraft? = nil
    ) throws -> WorkbenchVerificationEvidenceManifest {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601

        let reportData = try encoder.encode(result)
        let counterexamplesData = try encoder.encode(result.counterexamples)
        let provenanceData = try encoder.encode(result.provenance)
        let markdownData = Data(renderMarkdownReport(result: result).utf8)

        var files: [(String, Data)] = [
            ("verification-report.json", reportData),
            ("counterexamples.json", counterexamplesData),
            ("provenance-layers.json", provenanceData),
            ("verification-report.md", markdownData),
        ]
        if let specificationDraft {
            files.append(("specification-draft.json", try encoder.encode(specificationDraft)))
            files.append(("specification-draft.md", Data(renderSpecificationMarkdown(specificationDraft).utf8)))
        }

        var digests: [String: String] = [:]
        for (name, data) in files {
            try data.write(to: directory.appendingPathComponent(name), options: .atomic)
            digests[name] = sha256Hex(data)
        }

        let manifest = WorkbenchVerificationEvidenceManifest(
            schemaVersion: "unbin.workbench.recovery_verification.v1",
            projectName: result.projectName,
            targetBinarySHA256: result.targetBinarySHA256,
            ghidraAnalysisSHA256: result.ghidraAnalysisSHA256,
            differentialPassed: result.differentialPassed,
            counterexampleCount: result.counterexamples.count,
            exportedAt: Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970)),
            fileSHA256s: digests
        )
        let manifestData = try encoder.encode(manifest)
        try manifestData.write(to: directory.appendingPathComponent("manifest.sha256.json"), options: .atomic)
        return manifest
    }

    /// Verifies that every file listed in `manifest.sha256.json` exists and matches its recorded SHA-256 digest.
    static func verifyEvidenceBundle(at directory: URL) throws -> WorkbenchVerificationEvidenceManifest {
        let manifestURL = directory.appendingPathComponent("manifest.sha256.json")
        guard let manifestData = try? Data(contentsOf: manifestURL) else {
            throw WorkbenchRecoveryVerificationError.bundleIntegrityFailed("missing manifest.sha256.json")
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let manifest = try decoder.decode(WorkbenchVerificationEvidenceManifest.self, from: manifestData)

        for (relativeName, expectedHash) in manifest.fileSHA256s.sorted(by: { $0.key < $1.key }) {
            let fileURL = directory.appendingPathComponent(relativeName)
            guard let data = try? Data(contentsOf: fileURL) else {
                throw WorkbenchRecoveryVerificationError.bundleIntegrityFailed("missing file \(relativeName)")
            }
            let actualHash = sha256Hex(data)
            if actualHash != expectedHash {
                throw WorkbenchRecoveryVerificationError.bundleIntegrityFailed(
                    "SHA-256 mismatch for \(relativeName): expected \(expectedHash), got \(actualHash)"
                )
            }
        }
        return manifest
    }

    // MARK: - Helpers

    private static func resolveSafeProjectFile(
        project: GeneratedSourceProject,
        relativeFilePath: String
    ) throws -> URL {
        let root = project.rootDirectory.standardizedFileURL.resolvingSymlinksInPath()
        let candidate = root.appendingPathComponent(relativeFilePath).standardizedFileURL.resolvingSymlinksInPath()
        guard candidate.path.hasPrefix(root.path + "/") else {
            throw WorkbenchRecoveryVerificationError.candidateFileOutsideProject(relativeFilePath)
        }
        return candidate
    }

    private static func shellQuote(_ value: String) -> String {
        if value.isEmpty { return "''" }
        return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func renderMarkdownReport(result: WorkbenchRecoveryVerificationResult) -> String {
        var lines: [String] = [
            "# 受控源码恢复与差分验证报告 — \(result.projectName)",
            "",
            "- 目标二进制 SHA-256: `\(result.targetBinarySHA256)`",
            "- 构建结果: \(result.buildSucceeded ? "PASS" : "FAIL")",
            "- 差分裁定: `\(result.verdict.rawValue)`",
            "- 有限域差分结果: \(result.differentialPassed ? "PASS" : "FAIL") (\(result.coverage.passedCases)/\(result.coverage.totalCases))",
            "- 反例数量: \(result.counterexamples.count)",
            "- 未知/未解决项数量: \(result.unknowns.count)",
            "- 输入边界: \(result.coverage.inputBoundarySummary)",
            "",
            "> \(result.coverage.nonEquivalenceDisclaimer)",
            "",
        ]
        if !result.unknowns.isEmpty {
            lines.append("## 未知与未解决依赖")
            for item in result.unknowns {
                lines.append("- [\(item.category.rawValue)] \(item.summary)")
            }
            lines.append("")
        }
        if !result.counterexamples.isEmpty {
            lines.append("## 可复验反例")
            for cx in result.counterexamples {
                lines.append("- **\(cx.id)** (`args=\(cx.arguments)`): \(cx.mismatchReasons.joined(separator: "; "))")
                lines.append("  - original exit=\(cx.originalExitCode), stdout=`\(cx.originalStdout.trimmingCharacters(in: .newlines))`")
                lines.append("  - rebuilt exit=\(cx.rebuiltExitCode), stdout=`\(cx.rebuiltStdout.trimmingCharacters(in: .newlines))`")
            }
            lines.append("")
        }
        return lines.joined(separator: "\n")
    }
}
