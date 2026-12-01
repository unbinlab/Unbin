import XCTest
import CryptoKit
@testable import RevoReverse

final class SourceCodeReconstructorTests: XCTestCase {

    private func makeFacts(encrypted: Bool = false) -> FileFacts {
        FileFacts(
            name: "test_binary",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: "com.revo.test",
            architectures: ["arm64"],
            bytes: 102400,
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            executableSHA256: nil,
            imageUUID: "12345678-1234-1234-1234-123456789abc",
            entryFileOffset: 0x1000,
            encrypted: encrypted,
            dependencies: ["/usr/lib/libSystem.B.dylib"],
            resources: [],
            symbols: ["_main", "_test_fn"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
    }

    private func makeProject(encrypted: Bool = false, evidence: [Evidence] = []) -> StudyProject {
        StudyProject(
            id: "proj-recon-01",
            name: "ReconstructTest",
            originalName: "test_binary",
            sourcePath: "/tmp/test_binary",
            createdAt: .now,
            updatedAt: .now,
            state: .completed,
            depth: .deep,
            stage: "完成",
            stageDetail: "分析完成",
            completedStages: ["Ghidra 反编译"],
            facts: makeFacts(encrypted: encrypted),
            evidence: evidence,
            error: nil,
            exportPath: nil
        )
    }

    private func makeFunction(name: String = "_test_fn",
                              offset: String = "0x1000",
                              pseudocode: String = "long long _test_fn(long long param_1) {\n    return param_1 & 1;\n}") -> GhidraFunction {
        GhidraFunction(
            name: name,
            entryAddress: "0x100001000",
            imageRelativeOffset: offset,
            signature: "long long _test_fn(long long param_1)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: ["0x100002000"],
            pseudocode: pseudocode,
            parameters: [
                GhidraFunctionParameter(name: "param_1", dataType: "long long", bitWidth: 64, kind: .signedInteger)
            ]
        )
    }

    func testCodeViewModeLanguageMappingAndNonMisleadingTitle() {
        XCTAssertEqual(CodeViewMode.pseudocode.language, "c")
        XCTAssertEqual(CodeViewMode.reconstructed.language, "c")
        XCTAssertEqual(CodeViewMode.semantic.language, "text")
        XCTAssertEqual(CodeViewMode.allCases.count, 3)
        XCTAssertNotEqual(CodeViewMode.reconstructed.rawValue, "恢复源码")
        XCTAssertEqual(CodeViewMode.reconstructed.rawValue, "候选与证据档案")
    }

    func testDossierSeparatesRawPseudocodeAndNeverClaimsOriginalSource() {
        let project = makeProject()
        let function = makeFunction()
        let dossier = SourceCodeReconstructor.reconstruct(function: function, project: project, artifacts: nil)

        XCTAssertTrue(dossier.contains("UNBIN FUNCTION ANALYSIS DOSSIER (PROGRAM ANALYSIS OUTPUT — NOT ORIGINAL SOURCE)"))
        XCTAssertFalse(dossier.contains("Analytical Engine Verified Evidence"))
        XCTAssertTrue(dossier.contains("Target Binary  : test_binary"))
        XCTAssertTrue(dossier.contains("Architecture   : arm64 (macOS)"))
        XCTAssertTrue(dossier.contains("Function Name  : _test_fn"))
        XCTAssertTrue(dossier.contains("Relative Offset: 0x1000"))
        XCTAssertTrue(dossier.contains("SECTION 2: GHIDRA REPORTED SIGNATURE"))
        XCTAssertTrue(dossier.contains("Ghidra Signature: long long _test_fn(long long param_1)"))
        XCTAssertTrue(dossier.contains("SECTION 3: RAW GHIDRA PSEUDOCODE (UNMODIFIED)"))
        XCTAssertTrue(dossier.contains("return param_1 & 1;"))
    }

    func testCEGISArtifactUsesActualPersistedEvidenceKindAndDoesNotUpgradeDerivedOrMissing() {
        let function = makeFunction()
        let facts = makeFacts()
        let expr = PureFunctionExpression.bitwiseAnd(.input, .constant(1))
        let iter = CEGISIteration(candidate: expr.description, sampledInputs: [0, 1], counterexample: nil, candidateExpression: expr)
        let cegisResult = CEGISResult(
            expression: expr,
            domain: 0...32,
            counterexamples: [],
            iterations: [iter],
            exhaustivelyVerifiedInputCount: 33,
            referenceOutputs: [
                CEGISOracleObservation(input: 0, output: 0),
                CEGISOracleObservation(input: 1, output: 1)
            ]
        )
        let cegisArtifact = CEGISArtifact(
            schemaVersion: 1,
            evidenceID: "cegis-ev-01",
            signalID: "sig-01",
            projectID: "proj-recon-01",
            binarySHA256: facts.sha256,
            sourceGhidraEvidenceID: "ghidra-ev-01",
            function: function,
            argumentPrefix: [],
            domain: 0...32,
            maximumNodes: 7,
            result: cegisResult
        )
        let artifacts = AnalysisArtifacts(automata: [], differentials: [], dynamicSlices: [], constraints: [], cegis: [cegisArtifact])

        // Case 1: Missing persisted Evidence -> must be [Unknown], NOT [Verified]
        let projectWithoutEvidence = makeProject(evidence: [])
        let dossierUnknown = SourceCodeReconstructor.reconstruct(function: function, project: projectWithoutEvidence, artifacts: artifacts)
        XCTAssertTrue(dossierUnknown.contains("[Unknown] [Engine 5 CEGIS Candidate]"))
        XCTAssertTrue(dossierUnknown.contains("[EvidenceKind: Unknown]"))
        XCTAssertFalse(dossierUnknown.contains("[Verified]"))

        let summaryUnknown = SourceCodeReconstructor.semanticSummary(function: function, project: projectWithoutEvidence, artifacts: artifacts)
        XCTAssertTrue(summaryUnknown.contains("Engine 5: Bounded CEGIS 候选合成 [Unknown]"))
        XCTAssertFalse(summaryUnknown.contains("[Verified]"))

        // Case 2: Persisted Evidence is Derived -> must stay [Derived], NOT upgraded to [Verified]
        let derivedEvidence = Evidence(id: "cegis-ev-01", kind: .derived, title: "CEGIS", detail: "derived", source: "test")
        let projectDerived = makeProject(evidence: [derivedEvidence])
        let dossierDerived = SourceCodeReconstructor.reconstruct(function: function, project: projectDerived, artifacts: artifacts)
        XCTAssertTrue(dossierDerived.contains("[Derived] [Engine 5 CEGIS Candidate]"))
        XCTAssertFalse(dossierDerived.contains("[Verified]"))

        // Case 3: Persisted Evidence is Verified -> labeled [Verified] with explicit finite-domain caveat
        let verifiedEvidence = Evidence(id: "cegis-ev-01", kind: .verified, title: "CEGIS", detail: "verified", source: "test")
        let projectVerified = makeProject(evidence: [verifiedEvidence])
        let dossierVerified = SourceCodeReconstructor.reconstruct(function: function, project: projectVerified, artifacts: artifacts)
        XCTAssertTrue(dossierVerified.contains("[Verified] [Engine 5 CEGIS Candidate]"))
        XCTAssertTrue(dossierVerified.contains("Does NOT prove global equivalence"))
        XCTAssertTrue(dossierVerified.contains("long long reconstructed(long long x) { return (x & 1); }"))
    }

    func testSMTArtifactUsesPersistedDerivedKindAndRejectsMismatchedBinaryHash() {
        let function = makeFunction()
        let facts = makeFacts()
        let pred = ConstraintPredicate.equal(.variable("param_1"), .constant(42))
        let extracted = ExtractedBranchConstraint(
            functionName: function.name,
            functionOffset: function.imageRelativeOffset,
            branchIndex: 0,
            direction: .conditionTrue,
            sourceCondition: "param_1 == 42",
            predicate: pred
        )
        let execution = GhidraConstraintExecution(
            extracted: extracted,
            solution: ConstraintSolution(inputs: ["param_1": 42], assignmentsExamined: 1, domainSize: 100),
            verificationScope: "scope-1"
        )
        let matchingArtifact = ConstraintSolvingArtifact(
            schemaVersion: 1,
            evidenceID: "constraint-ev-01",
            projectID: "proj-recon-01",
            binarySHA256: facts.sha256,
            sourceGhidraEvidenceID: "ghidra-ev-01",
            function: function,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: ["param_1": 0...100],
            maximumAssignments: 100,
            execution: execution
        )
        let mismatchedArtifact = ConstraintSolvingArtifact(
            schemaVersion: 1,
            evidenceID: "constraint-ev-bad",
            projectID: "proj-recon-01",
            binarySHA256: String(repeating: "f", count: 64),
            sourceGhidraEvidenceID: "ghidra-ev-01",
            function: function,
            branchIndex: 1,
            direction: .conditionFalse,
            domains: ["param_1": 0...100],
            maximumAssignments: 100,
            execution: execution
        )

        let derivedEvidence = Evidence(id: "constraint-ev-01", kind: .derived, title: "SMT", detail: "derived", source: "Z3")
        let project = makeProject(evidence: [derivedEvidence])
        let artifacts = AnalysisArtifacts(automata: [], differentials: [], dynamicSlices: [], constraints: [matchingArtifact, mismatchedArtifact], cegis: [])

        let dossier = SourceCodeReconstructor.reconstruct(function: function, project: project, artifacts: artifacts)
        XCTAssertTrue(dossier.contains("[Derived] [Engine 4 Z3 SMT Model] Branch 1 (conditionTrue): param_1=42"))
        XCTAssertTrue(dossier.contains("Does NOT prove native reachability"))
        XCTAssertTrue(dossier.contains("1 artifact(s) rejected due to binary SHA-256 mismatch [Unresolved]"))
        XCTAssertFalse(dossier.contains("Branch 2 (conditionFalse)"))
    }

    func testEncryptedBinaryOrFatalGhidraWarningSuppressesCandidatesAndConstraints() {
        let function = makeFunction(pseudocode: "void _bad(void) {\n  /* WARNING: Control flow encountered bad instruction data */\n  halt_baddata();\n}")
        let encryptedProject = makeProject(encrypted: true)
        let dossier = SourceCodeReconstructor.reconstruct(function: function, project: encryptedProject, artifacts: nil)

        XCTAssertTrue(dossier.contains("QUALITY GATE BLOCKED"))
        XCTAssertTrue(dossier.contains("Mach-O cryptid=1 detected"))
        XCTAssertTrue(dossier.contains("Fatal Ghidra decompiler warning detected"))

        let summary = SourceCodeReconstructor.semanticSummary(function: function, project: encryptedProject, artifacts: nil)
        XCTAssertTrue(summary.contains("[Unresolved / 质量门禁触发]"))
    }

    func testSemanticSummaryReportStructure() {
        var project = makeProject()
        let function = makeFunction()

        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: project.id,
            facts: project.facts!,
            depth: .deep
        )
        plan.hypotheses.append(AutonomousResearchHypothesis(
            category: .securityCheckOrConstraint,
            statement: "函数 _test_fn 包含输入校验",
            targetSymbol: "_test_fn",
            targetOffset: "0x1000",
            confidence: 0.85,
            status: .supported,
            uncertaintyStatement: "校验边界参数"
        ))
        var orch = ResearchOrchestratorState(maximumActions: 10)
        orch.autonomousPlan = plan
        project.orchestrationState = orch

        let summary = SourceCodeReconstructor.semanticSummary(function: function, project: project, artifacts: nil)

        XCTAssertTrue(summary.contains("# 函数分析报告：`_test_fn`"))
        XCTAssertTrue(summary.contains("## 1. 静态边界与特征"))
        XCTAssertTrue(summary.contains("## 2. 分析引擎工件与证据等级"))
        XCTAssertTrue(summary.contains("## 3. 关联科学研究假设 (Engine 6)"))
        XCTAssertTrue(summary.contains("函数 _test_fn 包含输入校验"))
        XCTAssertTrue(summary.contains("85%"))
    }

    func testZipPackagingIncludesAnalysisDossiersAndSemanticReports() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("ReconZipTest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let sourceFile = scratch.appendingPathComponent("test_binary")
        let facts = makeFacts()
        try Data("dummy binary bytes".utf8).write(to: sourceFile)

        let ghidraDir = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let function = makeFunction(name: "_test_fn", offset: "0x1000", pseudocode: "long long _test_fn(long long x) {\n    return x * 2;\n}")
        let ghidraResult = GhidraResult(
            schemaVersion: 1,
            program: "test_binary",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [function],
            sha256: facts.sha256
        )
        try JSONEncoder.revo.encode(ghidraResult).write(to: ghidraDir.appendingPathComponent("functions.json"))

        // Add CEGIS artifact
        let cegisDir = scratch.appendingPathComponent("Analysis/CEGIS", isDirectory: true)
        try FileManager.default.createDirectory(at: cegisDir, withIntermediateDirectories: true)
        let domain: ClosedRange<Int64> = 0...4
        let cegisResult = try BoundedCEGIS(maximumNodes: 3, maximumDomainSize: 5).synthesize(domain: domain) { $0 * 2 }
        let evidenceID = "cegis-recon-zip"
        let sourceEvidenceID = "ghidra-ev-zip"
        let cegisArtifact = CEGISArtifact(
            schemaVersion: 2,
            evidenceID: evidenceID,
            signalID: "\(evidenceID)-request-zip",
            projectID: "proj-recon-zip",
            binarySHA256: facts.sha256,
            sourceGhidraEvidenceID: sourceEvidenceID,
            function: function,
            argumentPrefix: [],
            domain: domain,
            maximumNodes: 3,
            result: cegisResult
        )
        let artifactBytes = try JSONEncoder.revo.encode(cegisArtifact)
        try artifactBytes.write(to: cegisDir.appendingPathComponent("cegis-artifact.json"))
        let artifactHash = SHA256.hash(data: artifactBytes).map { String(format: "%02x", $0) }.joined()

        var project = makeProject()
        project.id = "proj-recon-zip"
        project.sourcePath = sourceFile.path
        project.facts = facts
        let sourceEvidence = Evidence(
            id: sourceEvidenceID,
            kind: .derived,
            title: "Ghidra 函数恢复完成",
            detail: "Synthetic Ghidra fixture.",
            source: "Ghidra fixture",
            provenance: EvidenceProvenance(
                projectID: project.id,
                binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID,
                architecture: facts.architectures.first,
                tool: "Ghidra Headless",
                toolVersion: "12.2"
            )
        )
        let cegisEvidence = Evidence(
            id: evidenceID,
            kind: .verified,
            title: "CEGIS 归纳合成完成",
            detail: "CEGIS 历史格式：2。工件 SHA-256：\(artifactHash)",
            source: "CEGIS",
            provenance: EvidenceProvenance(
                projectID: project.id,
                binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID,
                architecture: facts.architectures.first,
                imageRelativeOffset: function.imageRelativeOffset,
                relatedEvidenceIDs: [sourceEvidenceID],
                verificationScope: "0...4"
            )
        )
        project.evidence = [sourceEvidence, cegisEvidence]

        let outputZIP = scratch.appendingPathComponent("result.zip")
        let packagingResult = try ZipPackagingSkill.package(ZipPackagingRequest(
            project: project,
            projectDirectory: scratch,
            outputURL: outputZIP
        ))

        XCTAssertEqual(packagingResult.archiveURL, outputZIP)
        XCTAssertTrue(packagingResult.archiveBytes > 0)

        // Verify ZIP integrity
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", outputZIP.path])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)

        // Verify analysis dossier exists in ZIP (and NOT misleading reconstructed-src)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", outputZIP.path])
        XCTAssertEqual(listing.status, 0)
        let entries = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
        XCTAssertTrue(entries.contains("export/analysis-dossiers/README.md"), "Missing analysis-dossiers/README.md in \(entries)")
        XCTAssertTrue(entries.contains("export/analysis-dossiers/functions/00000-1000.c"), "Missing 00000-1000.c in \(entries)")
        XCTAssertTrue(entries.contains("export/reports/functions/00000-1000.md"), "Missing 00000-1000.md in \(entries)")
        XCTAssertFalse(entries.contains(where: { $0.contains("reconstructed-src") }))

        // Verify content of analysis dossier file
        let dossierFile = try ProcessRunner.run("/usr/bin/unzip", ["-p", outputZIP.path, "export/analysis-dossiers/functions/00000-1000.c"])
        XCTAssertEqual(dossierFile.status, 0)
        XCTAssertTrue(dossierFile.stdout.contains("UNBIN FUNCTION ANALYSIS DOSSIER (PROGRAM ANALYSIS OUTPUT — NOT ORIGINAL SOURCE)"))
        XCTAssertTrue(dossierFile.stdout.contains("[Verified] [Engine 5 CEGIS Candidate] \(cegisResult.expression.description)"))
        XCTAssertTrue(dossierFile.stdout.contains("SECTION 3: RAW GHIDRA PSEUDOCODE (UNMODIFIED)"))
        XCTAssertTrue(dossierFile.stdout.contains("return x * 2;"))

        // Verify content of semantic report
        let reportFile = try ProcessRunner.run("/usr/bin/unzip", ["-p", outputZIP.path, "export/reports/functions/00000-1000.md"])
        XCTAssertEqual(reportFile.status, 0)
        XCTAssertTrue(reportFile.stdout.contains("# 函数分析报告：`_test_fn`"))
        XCTAssertTrue(reportFile.stdout.contains("Engine 5: Bounded CEGIS 候选合成 [Verified]"))

        // Verify START_HERE.html mentions analysis-dossiers
        let startHere = try ProcessRunner.run("/usr/bin/unzip", ["-p", outputZIP.path, "export/START_HERE.html"])
        XCTAssertEqual(startHere.status, 0)
        XCTAssertTrue(startHere.stdout.contains("analysis-dossiers/functions/"))
        XCTAssertTrue(startHere.stdout.contains("reports/functions/"))

        // Verify project.json contains analysisDossierCount
        let projJSON = try ProcessRunner.run("/usr/bin/unzip", ["-p", outputZIP.path, "export/project.json"])
        XCTAssertEqual(projJSON.status, 0)
        let parsedJSON = try XCTUnwrap(try JSONSerialization.jsonObject(with: projJSON.stdoutData) as? [String: Any])
        XCTAssertEqual(parsedJSON["analysisDossierCount"] as? Int, 1)

        // Verify manifest.json records the dossier files
        let manifest = try ProcessRunner.run("/usr/bin/unzip", ["-p", outputZIP.path, "export/manifest.json"])
        XCTAssertEqual(manifest.status, 0)
        let manifestData = try XCTUnwrap(try JSONSerialization.jsonObject(with: manifest.stdoutData) as? [String: Any])
        let files = try XCTUnwrap(manifestData["files"] as? [[String: Any]])
        XCTAssertTrue(files.contains { ($0["path"] as? String) == "analysis-dossiers/functions/00000-1000.c" })
        XCTAssertTrue(files.contains { ($0["path"] as? String) == "reports/functions/00000-1000.md" })
        XCTAssertTrue(files.contains { ($0["path"] as? String) == "analysis-dossiers/README.md" })
    }

    func testSMTConstraintDualPathSATAndUNSATDossierSummaryAndBadgeSemantics() {
        let function = makeFunction()
        let facts = makeFacts()

        let satExtracted = ExtractedBranchConstraint(
            functionName: function.name,
            functionOffset: function.imageRelativeOffset,
            branchIndex: 0,
            direction: .conditionTrue,
            sourceCondition: "param_1 == 42",
            predicate: .equal(.variable("param_1"), .constant(42))
        )
        let satExecution = GhidraConstraintExecution(
            extracted: satExtracted,
            solution: ConstraintSolution(inputs: ["param_1": 42], assignmentsExamined: 1, domainSize: 101),
            verificationScope: "bounded-domain-0..100"
        )
        let satArtifact = ConstraintSolvingArtifact(
            schemaVersion: 1,
            evidenceID: "constraint-sat-01",
            projectID: "proj-recon-01",
            binarySHA256: facts.sha256,
            sourceGhidraEvidenceID: "ghidra-ev-01",
            function: function,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: ["param_1": 0...100],
            maximumAssignments: 101,
            execution: satExecution
        )

        let unsatExtracted = ExtractedBranchConstraint(
            functionName: function.name,
            functionOffset: function.imageRelativeOffset,
            branchIndex: 1,
            direction: .conditionFalse,
            sourceCondition: "param_1 > 500",
            predicate: .greaterThan(.variable("param_1"), .constant(500))
        )
        let unsatExecution = GhidraConstraintExecution(
            extracted: unsatExtracted,
            solution: nil,
            verificationScope: "bounded-domain-0..100"
        )
        let unsatArtifact = ConstraintSolvingArtifact(
            schemaVersion: 1,
            evidenceID: "constraint-unsat-02",
            projectID: "proj-recon-01",
            binarySHA256: facts.sha256,
            sourceGhidraEvidenceID: "ghidra-ev-01",
            function: function,
            branchIndex: 1,
            direction: .conditionFalse,
            domains: ["param_1": 0...100],
            maximumAssignments: 101,
            execution: unsatExecution
        )

        // Verify GhidraConstraintExecution badge & dossier helpers directly (used by IDEWorkspaceView & SourceCodeReconstructor)
        XCTAssertTrue(satExecution.isSatisfiable)
        XCTAssertEqual(satExecution.dossierModelSummary, "param_1=42")
        XCTAssertEqual(satExecution.compactBadgeSummary, "param_1=42")
        XCTAssertTrue(satExecution.badgeHelpText.contains("分支谓词解：param_1=42"))

        XCTAssertFalse(unsatExecution.isSatisfiable)
        XCTAssertEqual(unsatExecution.dossierModelSummary, "UNSAT (finite domain)")
        XCTAssertEqual(unsatExecution.compactBadgeSummary, "有限域 UNSAT")
        XCTAssertTrue(unsatExecution.badgeHelpText.contains("有限域无解 (UNSAT)"))
        XCTAssertFalse(unsatExecution.compactBadgeSummary == "SAT")

        let satEvidence = Evidence(id: "constraint-sat-01", kind: .derived, title: "SMT SAT", detail: "sat", source: "Z3")
        let unsatEvidence = Evidence(id: "constraint-unsat-02", kind: .derived, title: "SMT UNSAT", detail: "unsat", source: "Z3")
        let project = makeProject(evidence: [satEvidence, unsatEvidence])
        let artifacts = AnalysisArtifacts(automata: [], differentials: [], dynamicSlices: [], constraints: [satArtifact, unsatArtifact], cegis: [])

        let dossier = SourceCodeReconstructor.reconstruct(function: function, project: project, artifacts: artifacts)
        XCTAssertTrue(dossier.contains("[Derived] [Engine 4 Z3 SMT Model] Branch 1 (conditionTrue): param_1=42 | Ghidra Predicate: param_1 == 42"))
        XCTAssertTrue(dossier.contains("[Derived] [Engine 4 Z3 SMT Model] Branch 2 (conditionFalse): UNSAT (finite domain) | Ghidra Predicate: param_1 > 500"))
        XCTAssertTrue(dossier.contains("Model Assignment: (param_1 == 42) -> satisfies Branch 1 (conditionTrue) predicate"))
        XCTAssertTrue(dossier.contains("Finite-Domain UNSAT: no assignment in bounded domain satisfies Branch 2 (conditionFalse) predicate"))
        XCTAssertFalse(dossier.contains("Branch 2 (conditionFalse): SAT"))

        let summary = SourceCodeReconstructor.semanticSummary(function: function, project: project, artifacts: artifacts)
        XCTAssertTrue(summary.contains("**分支 1**（conditionTrue）[Derived]：模型解 `param_1=42`"))
        XCTAssertTrue(summary.contains("**分支 2**（conditionFalse）[Derived]：求解结果 `有限域 UNSAT（在给定有界域内无解）`"))
        XCTAssertTrue(summary.contains("基于 Ghidra 伪代码提取并在给定有界域内判定无解，不证明原生可执行路径不可达。"))
        XCTAssertFalse(summary.contains("模型解 `SAT`"))
    }

    func testZipPackagingExportsSATAndUNSATConstraintDossiersAndPathConstraintsReport() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("ReconZipConstraintTest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let sourceFile = scratch.appendingPathComponent("test_binary")
        let facts = makeFacts()
        try Data("dummy binary bytes".utf8).write(to: sourceFile)

        let ghidraDir = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let constraintsDir = scratch.appendingPathComponent("Analysis/ConstraintSolving", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: constraintsDir, withIntermediateDirectories: true)

        let function = makeFunction(name: "_test_fn", offset: "0x1000", pseudocode: "long long _test_fn(long long param_1) {\n    if (param_1 == 42) return 1;\n    if (param_1 > 500) return 2;\n    return 0;\n}")
        let ghidraResult = GhidraResult(
            schemaVersion: 1,
            program: "test_binary",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [function],
            sha256: facts.sha256
        )
        try JSONEncoder.revo.encode(ghidraResult).write(to: ghidraDir.appendingPathComponent("functions.json"))

        struct ConstraintRequestIdentity: Codable {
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
        func constraintDigest(projectID: String, branchIndex: Int, direction: BranchDirection) throws -> String {
            let identity = ConstraintRequestIdentity(
                projectID: projectID,
                binarySHA256: facts.sha256,
                functionOffset: function.imageRelativeOffset,
                branchIndex: branchIndex,
                direction: direction,
                domains: ["param_1": 0...100],
                signedDomains: nil,
                bitWidth: nil,
                maximumAssignments: 101
            )
            let data = try JSONEncoder.revo.encode(identity)
            return SHA256.hash(data: Data(data.base64EncodedString().utf8)).map { String(format: "%02x", $0) }.joined()
        }

        let projectID = "proj-recon-zip-smt"
        let sourceEvidenceID = "ghidra-ev-zip-smt"
        let satDigest = try constraintDigest(projectID: projectID, branchIndex: 0, direction: .conditionTrue)
        let unsatDigest = try constraintDigest(projectID: projectID, branchIndex: 1, direction: .conditionTrue)

        guard case .ghidraConstraint(let satExecution) = try SkillExecutor.execute(.ghidraBranchConstraint(
            function: function, branchIndex: 0, direction: .conditionTrue,
            domains: ["param_1": 0...100], maximumAssignments: 101, bitWidth: 64
        )) else {
            return XCTFail("Expected ghidraConstraint output for SAT branch")
        }
        XCTAssertNotNil(satExecution.solution)

        guard case .ghidraConstraint(let unsatExecution) = try SkillExecutor.execute(.ghidraBranchConstraint(
            function: function, branchIndex: 1, direction: .conditionTrue,
            domains: ["param_1": 0...100], maximumAssignments: 101, bitWidth: 64
        )) else {
            return XCTFail("Expected ghidraConstraint output for UNSAT branch")
        }
        XCTAssertNil(unsatExecution.solution)

        let satArtifact = ConstraintSolvingArtifact(
            schemaVersion: 1,
            evidenceID: "constraint-solve-\(satDigest.prefix(28))",
            projectID: projectID,
            binarySHA256: facts.sha256,
            sourceGhidraEvidenceID: sourceEvidenceID,
            function: function,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: ["param_1": 0...100],
            maximumAssignments: 101,
            execution: satExecution
        )
        let unsatArtifact = ConstraintSolvingArtifact(
            schemaVersion: 1,
            evidenceID: "constraint-solve-\(unsatDigest.prefix(28))",
            projectID: projectID,
            binarySHA256: facts.sha256,
            sourceGhidraEvidenceID: sourceEvidenceID,
            function: function,
            branchIndex: 1,
            direction: .conditionTrue,
            domains: ["param_1": 0...100],
            maximumAssignments: 101,
            execution: unsatExecution
        )

        let satRelativePath = "Analysis/ConstraintSolving/\(satDigest).json"
        let unsatRelativePath = "Analysis/ConstraintSolving/\(unsatDigest).json"
        let satBytes = try JSONEncoder.revo.encode(satArtifact)
        let unsatBytes = try JSONEncoder.revo.encode(unsatArtifact)
        try satBytes.write(to: constraintsDir.appendingPathComponent("\(satDigest).json"))
        try unsatBytes.write(to: constraintsDir.appendingPathComponent("\(unsatDigest).json"))
        let satHash = SHA256.hash(data: satBytes).map { String(format: "%02x", $0) }.joined()
        let unsatHash = SHA256.hash(data: unsatBytes).map { String(format: "%02x", $0) }.joined()

        var project = makeProject()
        project.id = projectID
        project.sourcePath = sourceFile.path
        project.facts = facts
        project.evidence = [
            Evidence(
                id: sourceEvidenceID,
                kind: .derived,
                title: "Ghidra 函数恢复完成",
                detail: "Synthetic Ghidra fixture.",
                source: "Ghidra fixture",
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256, imageUUID: facts.imageUUID, architecture: "arm64", tool: "Ghidra Headless", toolVersion: "12.2")
            ),
            Evidence(
                id: satArtifact.evidenceID,
                kind: .derived,
                title: "Ghidra 分支约束候选已生成",
                detail: "工件 SHA-256：\(satHash)",
                source: satRelativePath,
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256, imageUUID: facts.imageUUID, architecture: "arm64", tool: "bounded-constraint-solving", imageRelativeOffset: function.imageRelativeOffset, relatedEvidenceIDs: [sourceEvidenceID], verificationScope: satExecution.verificationScope)
            ),
            Evidence(
                id: unsatArtifact.evidenceID,
                kind: .derived,
                title: "Ghidra 分支约束候选已生成",
                detail: "工件 SHA-256：\(unsatHash)",
                source: unsatRelativePath,
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256, imageUUID: facts.imageUUID, architecture: "arm64", tool: "bounded-constraint-solving", imageRelativeOffset: function.imageRelativeOffset, relatedEvidenceIDs: [sourceEvidenceID], verificationScope: unsatExecution.verificationScope)
            )
        ]

        let outputZIP = scratch.appendingPathComponent("smt-dual-path.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: scratch, outputURL: outputZIP))

        let dossierFile = try ProcessRunner.run("/usr/bin/unzip", ["-p", outputZIP.path, "export/analysis-dossiers/functions/00000-1000.c"])
        XCTAssertEqual(dossierFile.status, 0)
        XCTAssertTrue(dossierFile.stdout.contains("Branch 1 (conditionTrue): param_1=42"))
        XCTAssertTrue(dossierFile.stdout.contains("Branch 2 (conditionTrue): UNSAT (finite domain)"))
        XCTAssertTrue(dossierFile.stdout.contains("Finite-Domain UNSAT: no assignment in bounded domain satisfies Branch 2 (conditionTrue) predicate"))
        XCTAssertFalse(dossierFile.stdout.contains("Branch 2 (conditionTrue): SAT"))

        let reportFile = try ProcessRunner.run("/usr/bin/unzip", ["-p", outputZIP.path, "export/reports/functions/00000-1000.md"])
        XCTAssertEqual(reportFile.status, 0)
        XCTAssertTrue(reportFile.stdout.contains("模型解 `param_1=42`"))
        XCTAssertTrue(reportFile.stdout.contains("求解结果 `有限域 UNSAT（在给定有界域内无解）`"))
        XCTAssertFalse(reportFile.stdout.contains("模型解 `SAT`"))

        let pathConstraintsFile = try ProcessRunner.run("/usr/bin/unzip", ["-p", outputZIP.path, "export/reports/path-constraints.md"])
        XCTAssertEqual(pathConstraintsFile.status, 0)
        XCTAssertTrue(pathConstraintsFile.stdout.contains("✔ SAT"))
        XCTAssertTrue(pathConstraintsFile.stdout.contains("❌ UNSAT"))
    }
}
