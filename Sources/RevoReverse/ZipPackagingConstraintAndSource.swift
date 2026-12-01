import Foundation
import CryptoKit

extension ZipPackagingSkill {
    static func packageConstraintSolving(project: StudyProject, facts: FileFacts, ghidra: GhidraResult?,
                                                 projectDirectory: URL, exportRoot: URL) throws -> (hashes: [String: String], artifacts: [ConstraintSolvingArtifact]) {
        struct RequestIdentity: Codable {
            var projectID: String
            var binarySHA256: String
            var functionOffset: String
            var branchIndex: Int
            var direction: BranchDirection
            var domains: [String: ClosedRange<UInt64>]
            var signedDomains: [String: ClosedRange<Int64>]?
            var bitWidth: Int?
            var maximumAssignments: Int
        }
        struct ImageRequestIdentity: Codable {
            var projectID: String
            var binarySHA256: String
            var imageSHA256: String
            var functionOffset: String
            var branchIndex: Int
            var direction: BranchDirection
            var domains: [String: ClosedRange<UInt64>]
            var signedDomains: [String: ClosedRange<Int64>]?
            var bitWidth: Int?
            var maximumAssignments: Int
        }

        let inputRoot = projectDirectory.appendingPathComponent("Analysis/ConstraintSolving", isDirectory: true)
        try rejectSymlinkComponents(from: projectDirectory, to: inputRoot)
        guard FileManager.default.fileExists(atPath: inputRoot.path) else { return ([:], []) }
        let expectedImageSHA256 = facts.format == "iOS 应用归档" ? facts.executableSHA256 : facts.sha256
        guard let ghidra, ghidra.sha256 == expectedImageSHA256,
              let enumerator = FileManager.default.enumerator(at: inputRoot, includingPropertiesForKeys: [.isRegularFileKey]) else {
            throw ZipPackagingError.invalidArchive("约束候选缺少同一二进制的 Ghidra 静态分析结果")
        }
        let evidenceByID = Dictionary(project.evidence.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var artifacts: [(ConstraintSolvingArtifact, String)] = []
        for case let file as URL in enumerator where file.pathExtension.lowercased() == "json" {
            try rejectSymbolicLink(at: file)
            let values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true,
                  let fileSize = values.fileSize, fileSize > 0, fileSize <= 16 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("约束工件不是普通文件或超过 16 MiB 上限")
            }
            let artifactData = try Data(contentsOf: file, options: [.mappedIfSafe])
            guard artifactData.count <= 16 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("约束工件读取期间超过 16 MiB 上限")
            }
            let artifact = try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: artifactData)
            let requestIdentity = RequestIdentity(projectID: artifact.projectID,
                binarySHA256: artifact.binarySHA256, functionOffset: artifact.function.imageRelativeOffset,
                branchIndex: artifact.branchIndex, direction: artifact.direction,
                domains: artifact.domains, signedDomains: artifact.signedDomains,
                bitWidth: (artifact.signedDomains != nil || artifact.bitWidth != 64) ? artifact.bitWidth : nil,
                maximumAssignments: artifact.maximumAssignments)
            let identityData: Data
            if let imageSHA256 = artifact.imageSHA256 {
                identityData = try JSONEncoder.revo.encode(ImageRequestIdentity(
                    projectID: artifact.projectID, binarySHA256: artifact.binarySHA256,
                    imageSHA256: imageSHA256, functionOffset: artifact.function.imageRelativeOffset,
                    branchIndex: artifact.branchIndex, direction: artifact.direction,
                    domains: artifact.domains, signedDomains: artifact.signedDomains,
                    bitWidth: (artifact.signedDomains != nil || artifact.bitWidth != 64) ? artifact.bitWidth : nil,
                    maximumAssignments: artifact.maximumAssignments))
            } else {
                identityData = try JSONEncoder.revo.encode(requestIdentity)
            }
            let digest = sha256(identityData.base64EncodedString())
            let expectedEvidenceID = "constraint-solve-\(digest.prefix(28))"
            let expectedRelativePath = "Analysis/ConstraintSolving/\(digest).json"
            let expectedArtifactURL = projectDirectory.appendingPathComponent(expectedRelativePath)
            guard artifact.schemaVersion == 1, artifact.projectID == project.id,
                  artifact.evidenceID == expectedEvidenceID, artifact.binarySHA256 == facts.sha256,
                  artifact.imageSHA256 == (ghidra.sha256 == facts.sha256 ? nil : ghidra.sha256),
                  file.standardizedFileURL.path == expectedArtifactURL.standardizedFileURL.path,
                  ghidra.functions.contains(artifact.function),
                  let source = evidenceByID[artifact.sourceGhidraEvidenceID], source.kind == .derived,
                  source.title == "Ghidra 函数恢复完成", source.provenance?.projectID == project.id,
                  source.provenance?.binarySHA256 == ghidra.sha256,
                  let evidence = evidenceByID[artifact.evidenceID], evidence.kind == .derived,
                  evidence.title == "Ghidra 分支约束候选已生成",
                  evidence.provenance?.projectID == project.id,
                  evidence.provenance?.binarySHA256 == facts.sha256,
                  evidence.provenance?.tool == "bounded-constraint-solving",
                  evidence.provenance?.imageRelativeOffset == artifact.function.imageRelativeOffset,
                  evidence.provenance?.relatedEvidenceIDs == [artifact.sourceGhidraEvidenceID],
                  evidence.provenance?.verificationScope == artifact.execution.verificationScope,
                  evidence.source.contains(expectedRelativePath),
                  evidence.detail.contains("工件 SHA-256：\(sha256(artifactData))") else {
                throw ZipPackagingError.invalidArchive("约束工件、请求身份与匹配的 Derived 证据不一致")
            }
            let invocation: SkillInvocation
            if let signedDomains = artifact.signedDomains, let bitWidth = artifact.bitWidth,
               artifact.domains.isEmpty {
                invocation = .ghidraSignedBitVectorConstraint(function: artifact.function,
                    branchIndex: artifact.branchIndex, direction: artifact.direction,
                    domains: signedDomains, bitWidth: bitWidth)
            } else if artifact.signedDomains == nil {
                invocation = .ghidraBranchConstraint(function: artifact.function,
                    branchIndex: artifact.branchIndex, direction: artifact.direction,
                    domains: artifact.domains, maximumAssignments: artifact.maximumAssignments,
                    bitWidth: artifact.bitWidth ?? 64)
            } else {
                throw ZipPackagingError.invalidArchive("约束候选的有符号/无符号输入域标记不一致")
            }
            guard case .ghidraConstraint(let recomputed) = try SkillExecutor.execute(invocation),
                  recomputed.isEquivalentTo(artifact.execution) else {
                throw ZipPackagingError.invalidArchive("约束候选无法由记录的 Ghidra 条件和有限域重算")
            }
            artifacts.append((artifact, sha256(artifactData)))
        }
        var artifactHashes: [String: String] = [:]
        for (artifact, artifactHash) in artifacts {
            let destination = exportRoot.appendingPathComponent(
                "causal-analysis/path-constraints/\(sha256(artifact.evidenceID)).json")
            try write(JSONEncoder.revo.encode(artifact), to: destination)
            artifactHashes[artifact.evidenceID] = artifactHash
        }
        return (hashes: artifactHashes, artifacts: artifacts.map(\.0))
    }

    /// Exports persisted CEGIS results without re-running the reference executable. The
    /// finite-domain oracle outputs and candidate are checked against each other locally.
    static func packageCEGIS(project: StudyProject, facts: FileFacts, ghidra: GhidraResult?,
                                    projectDirectory: URL, exportRoot: URL,
                                    validatedConstraintArtifactHashes: [String: String]) throws -> (count: Int, artifacts: [CEGISArtifact]) {
        let inputRoot = projectDirectory.appendingPathComponent("Analysis/CEGIS", isDirectory: true)
        try rejectSymlinkComponents(from: projectDirectory, to: inputRoot)
        guard FileManager.default.fileExists(atPath: inputRoot.path) else { return (0, []) }
        guard let ghidra, ghidra.sha256 == facts.sha256,
              let enumerator = FileManager.default.enumerator(at: inputRoot,
                includingPropertiesForKeys: [.isRegularFileKey]) else {
            throw ZipPackagingError.invalidArchive("CEGIS 结果缺少同一二进制的 Ghidra 静态分析结果")
        }
        let evidenceByID = Dictionary(project.evidence.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var artifacts: [(CEGISArtifact, Evidence)] = []
        for case let file as URL in enumerator where file.pathExtension.lowercased() == "json" {
            try rejectSymbolicLink(at: file)
            guard try file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else { continue }
            let data = try readCEGISArtifact(file)
            let artifact = try JSONDecoder.revo.decode(CEGISArtifact.self, from: data)
            let result = artifact.result
            let evidenceDetail = evidenceByID[artifact.evidenceID]?.detail ?? ""
            let historyMarkerMatches: Bool
            if artifact.schemaVersion == 1 {
                // Schema 1 predates the persisted version marker; its evidence is hash-bound instead.
                historyMarkerMatches = !evidenceDetail.contains("CEGIS 历史格式：2") &&
                    !evidenceDetail.contains("CEGIS 历史格式：3")
            } else {
                historyMarkerMatches = evidenceDetail.contains("CEGIS 历史格式：\(artifact.schemaVersion)")
            }
            let constraintLinkIsValid: Bool
            if artifact.schemaVersion == 3,
               let constraintEvidenceID = artifact.constraintEvidenceID,
               let sourceHash = artifact.constraintArtifactSHA256,
               validatedConstraintArtifactHashes[constraintEvidenceID] == sourceHash,
               let constraintEvidence = evidenceByID[constraintEvidenceID],
               constraintEvidence.kind == .derived,
               constraintEvidence.title == "Ghidra 分支约束候选已生成",
               constraintEvidence.provenance?.projectID == project.id,
               constraintEvidence.provenance?.binarySHA256 == facts.sha256,
               constraintEvidence.detail.contains("工件 SHA-256：\(sourceHash)") {
                constraintLinkIsValid = true
            } else {
                constraintLinkIsValid = artifact.schemaVersion != 3 &&
                    artifact.constraintEvidenceID == nil && artifact.constraintArtifactSHA256 == nil &&
                    (artifact.seedInputs ?? []).isEmpty
            }
            let span = artifact.domain.upperBound.subtractingReportingOverflow(artifact.domain.lowerBound)
            guard !span.overflow, span.partialValue >= 0, span.partialValue < 256 else {
                throw ZipPackagingError.invalidArchive("CEGIS 工件声明了无效或超限输入域")
            }
            let expectedInputs = Array(artifact.domain.lowerBound...artifact.domain.upperBound)
            guard artifact.hasValidVersionedHistory, artifact.projectID == project.id,
                  artifact.evidenceID.hasPrefix("cegis-"),
                  artifact.signalID.hasPrefix("\(artifact.evidenceID)-request-"),
                  artifact.binarySHA256 == facts.sha256,
                  let function = ghidra.functions.first(where: { $0 == artifact.function }),
                  function.decompilationStatus == "decompiled",
                  let source = evidenceByID[artifact.sourceGhidraEvidenceID], source.kind == .derived,
                  source.title == "Ghidra 函数恢复完成", source.provenance?.projectID == project.id,
                  source.provenance?.binarySHA256 == facts.sha256,
                  let evidence = evidenceByID[artifact.evidenceID], evidence.kind == .verified,
                  historyMarkerMatches,
                  evidence.provenance?.binarySHA256 == facts.sha256,
                  evidence.provenance?.imageRelativeOffset == function.imageRelativeOffset,
                  evidence.provenance?.relatedEvidenceIDs.contains(artifact.sourceGhidraEvidenceID) == true,
                  (artifact.constraintEvidenceID.map {
                    evidence.provenance?.relatedEvidenceIDs.contains($0) == true
                  } ?? true),
                  constraintLinkIsValid,
                  evidence.detail.contains("工件 SHA-256：\(sha256(data))"),
                  result.domain == artifact.domain,
                  result.exhaustivelyVerifiedInputCount == expectedInputs.count,
                  result.referenceOutputs.map(\.input) == expectedInputs,
                  result.referenceOutputs.allSatisfy({ result.expression.evaluate($0.input) == $0.output }),
                  result.hasConsistentHistory else {
                throw ZipPackagingError.invalidArchive("CEGIS 结果、有限域观测、Ghidra 函数或证据来源不匹配")
            }
            artifacts.append((artifact, evidence))
        }
        for (artifact, _) in artifacts {
            let destination = exportRoot.appendingPathComponent(
                "causal-analysis/synthesized-functions/\(sha256(artifact.evidenceID)).json")
            try write(JSONEncoder.revo.encode(artifact), to: destination)
            let source = exportRoot.appendingPathComponent(
                "source-like/functions/cegis-\(sha256(artifact.evidenceID)).c")
            let historyScope = artifact.schemaVersion == 1 ? "Legacy iteration history: structural checks only." : "Iteration candidates replayed against recorded observations."
            try write("/* Bounded CEGIS reconstruction. Verified only within the recorded finite domain. \(historyScope) */\n\(artifact.result.sourceLikeFunction)\n",
                to: source, encoding: .utf8)
        }
        return (count: artifacts.count, artifacts: artifacts.map(\.0))
    }

    static func packageReconstructedSources(project: StudyProject,
                                                    facts: FileFacts,
                                                    ghidra: GhidraResult?,
                                                    artifacts: AnalysisArtifacts,
                                                    exportRoot: URL) throws -> Int {
        guard let ghidra, !ghidra.functions.isEmpty else { return 0 }
        let dossierDir = exportRoot.appendingPathComponent("analysis-dossiers/functions", isDirectory: true)
        let reportsDir = exportRoot.appendingPathComponent("reports/functions", isDirectory: true)
        try FileManager.default.createDirectory(at: dossierDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: reportsDir, withIntermediateDirectories: true)

        var count = 0
        for (index, function) in ghidra.functions.enumerated() {
            let offsetName = function.imageRelativeOffset.replacingOccurrences(of: "0x", with: "")
            let fileName = String(format: "%05d-%@.c", index, offsetName)
            let reportName = String(format: "%05d-%@.md", index, offsetName)

            let dossierContent = SourceCodeReconstructor.reconstruct(
                function: function,
                project: project,
                artifacts: artifacts
            )
            let semanticReport = SourceCodeReconstructor.semanticSummary(
                function: function,
                project: project,
                artifacts: artifacts
            )

            try write(dossierContent, to: dossierDir.appendingPathComponent(fileName), encoding: .utf8)
            try write(semanticReport, to: reportsDir.appendingPathComponent(reportName), encoding: .utf8)
            count += 1
        }

        let readme = """
        # Program Analysis Dossiers (NOT Original Source Code)

        This directory contains evidence-classified function analysis dossiers produced by Unbin / Revo Reverse.
        These files are program analysis research records — they are **NOT** original source code or proofs of global equivalence.

        ## Structure
        - `functions/`: Per-function analysis dossiers strictly separating:
          1. Provenance header (target SHA-256, architecture, image UUID, relative offset, body size, static calls) and persisted analytical artifacts labeled by their actual `EvidenceKind` (`Observed`, `Derived`, `Inferred`, `Verified`, `Unresolved`, or `Unknown` if no persisted evidence matches).
          2. Section 1A: Engine 5 (Bounded CEGIS) pure-function candidates, valid ONLY within their declared finite integer domains.
          3. Section 1B: Engine 4 (Z3 SMT) predicate model solutions extracted from Ghidra pseudocode; not native reachability proofs.
          4. Section 2: Ghidra-reported static signature and parsed parameters.
          5. Section 3: Unmodified raw Ghidra decompiler pseudocode.

        ## Verification & Scope Caveats
        - Bounded CEGIS candidates are checked exclusively over their declared finite integer domains; they do not establish global equivalence, ABI match, or absence of side effects.
        - Z3 SMT solutions are model assignments for Ghidra pseudocode predicates; they do not prove native reachability.
        - Encrypted Mach-O images (`cryptid=1`) or functions with fatal Ghidra decompiler warnings suppress candidate synthesis and SMT model sections.
        - Raw Ghidra pseudocode files also remain unmodified in `source-like/functions/`.
        - Per-function Markdown technical reports are available in `reports/functions/`.
        """
        try write(readme, to: exportRoot.appendingPathComponent("analysis-dossiers/README.md"), encoding: .utf8)

        return count
    }

    static func readCEGISArtifact(_ file: URL) throws -> Data {
        let limit = 16 * 1_024 * 1_024
        let values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile == true, let size = values.fileSize, size <= limit else {
            throw ZipPackagingError.invalidArchive("CEGIS 工件不是普通文件或超过 16 MiB 上限")
        }
        let handle = try FileHandle(forReadingFrom: file)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: limit + 1) ?? Data()
        guard data.count <= limit else {
            throw ZipPackagingError.invalidArchive("CEGIS 工件读取期间超过 16 MiB 上限")
        }
        return data
    }


    private struct RecoveredProjectProvenanceExport: Encodable {
        var projectID: String
        var projectName: String
        var status: String
        var evidenceKind: String
        var evidenceID: String
        var observedEvidenceIDs: [String]
        var ghidraEvidenceIDs: [String]
        var tamperStatus: String
        var checkedLinks: [String]
        var reportSHA256: String
        var zipFileName: String
        var zipSHA256: String
        var zipBytes: Int64
        var behaviorCasesDigest: String?
        var behaviorCaseCount: Int
        var behaviorMatchedCount: Int
        var sourceFileDigests: [String: String]
        var scopeNote: String
    }

    static func packageRecoveredProjectProvenance(project: StudyProject,
                                                          projectDirectory: URL,
                                                          ghidraJSON: URL,
                                                          exportRoot: URL) throws {
        let fm = FileManager.default
        let analysisDir = projectDirectory.appendingPathComponent("Analysis", isDirectory: true)
        let recoveredDir = analysisDir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let reportURL = recoveredDir.appendingPathComponent("reconstruction.json")
        let receiptURL = analysisDir.appendingPathComponent("RecoveredProject-provenance.json")

        let hasRecoveredDir = fm.fileExists(atPath: recoveredDir.path)
        let hasReceipt = fm.fileExists(atPath: receiptURL.path)
        let hasReport = fm.fileExists(atPath: reportURL.path)
        guard hasRecoveredDir || hasReceipt || hasReport else { return }

        if hasRecoveredDir {
            try rejectSymlinkComponents(from: projectDirectory, to: recoveredDir)
        }
        if hasReceipt {
            try rejectSymlinkComponents(from: projectDirectory, to: receiptURL)
        }
        guard hasReport else {
            if hasReceipt {
                throw ZipPackagingError.invalidArchive("存在恢复工程溯源凭证，但缺少 reconstruction.json 报告。")
            }
            return
        }

        let reportData = try Data(contentsOf: reportURL)
        let report: ReconstructionBuildReport
        do {
            report = try JSONDecoder.revo.decode(ReconstructionBuildReport.self, from: reportData)
        } catch {
            throw ZipPackagingError.invalidArchive("恢复工程报告 reconstruction.json 损坏或无法解析：\(error.localizedDescription)")
        }

        guard hasReceipt else {
            if report.buildSucceeded {
                throw ZipPackagingError.invalidArchive("恢复工程缺少溯源凭证 RecoveredProject-provenance.json，拒绝导出未验签的重建产物。")
            }
            return
        }

        let receiptData = try Data(contentsOf: receiptURL)
        let receipt: RecoveredProjectProvenanceReceipt
        do {
            receipt = try JSONDecoder.revo.decode(RecoveredProjectProvenanceReceipt.self, from: receiptData)
        } catch {
            throw ZipPackagingError.invalidArchive("恢复工程溯源凭证 RecoveredProject-provenance.json 已损坏：\(error.localizedDescription)")
        }

        let safeName = project.name
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
            .joined(separator: "_")
        let zipName = "\(safeName.isEmpty ? "RecoveredProject" : safeName)-RecoveredSource.zip"
        let zipURL = projectDirectory.appendingPathComponent(zipName)
        let evidence = project.evidence.first(where: { $0.id == receipt.evidenceID })
        let verification = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: report,
            receipt: receipt,
            evidence: evidence,
            zipURL: zipURL,
            ghidraAnalysisURL: fm.fileExists(atPath: ghidraJSON.path) ? ghidraJSON : nil,
            allProjectEvidence: project.evidence
        )
        guard verification.verified else {
            throw ZipPackagingError.invalidArchive(UnbinL10n.t("Recovered project provenance check failed: \(verification.failures.joined(separator: "; "))", "恢复工程溯源链校验失败：\(verification.failures.joined(separator: "; "))"))
        }

        let relatedIDs = evidence?.provenance?.relatedEvidenceIDs ?? []
        let observedIDs = relatedIDs.filter { $0.hasPrefix("recovered-project-observed-") }
        let matchedCount = report.behaviorCases.filter(\.matched).count
        let scopeNote: String
        if evidence?.kind == .verified && !observedIDs.isEmpty {
            scopeNote = "Verified (bounded): \(matchedCount)/\(report.behaviorCases.count) authorized differential cases matched between original and rebuilt binaries; general equivalence outside tested inputs remains unresolved."
        } else {
            scopeNote = "Derived (static Ghidra + compilation): no target execution was observed; behavioral equivalence is unverified."
        }

        let exported = RecoveredProjectProvenanceExport(
            projectID: project.id,
            projectName: project.name,
            status: report.status.rawValue,
            evidenceKind: evidence?.kind.rawValue ?? EvidenceKind.unresolved.rawValue,
            evidenceID: receipt.evidenceID,
            observedEvidenceIDs: observedIDs,
            ghidraEvidenceIDs: receipt.ghidraEvidenceIDs,
            tamperStatus: "VERIFIED_INTACT",
            checkedLinks: verification.checkedLinks,
            reportSHA256: receipt.reportSHA256,
            zipFileName: receipt.zipFileName,
            zipSHA256: receipt.zipSHA256,
            zipBytes: receipt.zipBytes,
            behaviorCasesDigest: receipt.behaviorCasesDigest,
            behaviorCaseCount: report.behaviorCases.count,
            behaviorMatchedCount: matchedCount,
            sourceFileDigests: receipt.sourceFileDigests,
            scopeNote: scopeNote
        )
        try write(JSONEncoder.revo.encode(exported),
                  to: exportRoot.appendingPathComponent("recovered-project/provenance.json"))

        var md = """
        # Recovered Source Provenance & Evidence Audit

        - **Status**: `\(report.status.rawValue)`
        - **Evidence Level**: `\(exported.evidenceKind)`
        - **Tamper Verification**: `VERIFIED_INTACT` (\(verification.checkedLinks.count) links verified: `\(verification.checkedLinks.joined(separator: ", "))`)
        - **Scope Boundary**: \(scopeNote)
        - **Primary Evidence ID**: `\(receipt.evidenceID)`
        - **Linked Observed Execution Evidence**: \(observedIDs.isEmpty ? "None (target not executed)" : observedIDs.map { "`\($0)`" }.joined(separator: ", "))
        - **Linked Ghidra Derived Evidence**: \(receipt.ghidraEvidenceIDs.isEmpty ? "None" : receipt.ghidraEvidenceIDs.map { "`\($0)`" }.joined(separator: ", "))
        - **Report SHA-256**: `\(receipt.reportSHA256)`
        - **Standalone Source ZIP**: `\(receipt.zipFileName)` (`\(receipt.zipSHA256)`, \(receipt.zipBytes) bytes; delivered separately, original binary excluded)

        """
        if !report.behaviorCases.isEmpty {
            md += "## Bounded Differential Cases (\(matchedCount)/\(report.behaviorCases.count) matched)\n\n"
            if let digest = receipt.behaviorCasesDigest {
                md += "- **Behavior Cases Digest**: `\(digest)`\n"
            }
        }
        try write(md, to: exportRoot.appendingPathComponent("reports/recovered-source.md"), encoding: .utf8)
    }

}
