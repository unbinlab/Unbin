import XCTest
import CryptoKit
@testable import RevoReverse

final class EvidenceLevelAndGateAuditTests: XCTestCase {
    @MainActor
    func testRecoveredProjectNeverMarksVerifiedWithoutObservedAndAuthorization() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinEvidenceAudit-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        // Compile a tiny self-owned ARM64 fixture
        let srcURL = tempRoot.appendingPathComponent("audit_add.c")
        let binURL = tempRoot.appendingPathComponent("audit_add")
        try """
        #include <stdio.h>
        #include <stdlib.h>
        int main(int argc, char **argv) {
            int a = argc > 1 ? atoi(argv[1]) : 1;
            printf("%d\\n", a + 41);
            return 0;
        }
        """.write(to: srcURL, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/clang", ["-O2", "-o", binURL.path, srcURL.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, "clang failed: \(compile.stderr)")

        let store = ProjectStore(root: tempRoot)
        let projectDir = tempRoot.appendingPathComponent("proj", isDirectory: true)
        let analysisDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: analysisDir, withIntermediateDirectories: true)
        let copiedBin = projectDir.appendingPathComponent("audit_add")
        try FileManager.default.copyItem(at: binURL, to: copiedBin)

        let facts = try StaticAnalyzer.inspect(copiedBin)
        let binSHA = facts.sha256

        let ghidraJSON = """
        {
          "schemaVersion": 1,
          "program": "audit_add",
          "languageID": "AARCH64:LE:64:AppleSilicon",
          "compilerSpecID": "default",
          "truncated": false,
          "sha256": "\(binSHA)",
          "functions": [
            {
              "name": "_main",
              "entryAddress": "0x100000400",
              "imageRelativeOffset": "0x400",
              "signature": "int main(int argc, char **argv)",
              "bodyBytes": 64,
              "thunk": false,
              "decompilationStatus": "decompiled",
              "calledAddresses": [],
              "pseudocode": "int _main(int argc, char **argv) { int a = argc > 1 ? atoi(argv[1]) : 1; printf(\\"%d\\\\n\\", a + 41); return 0; }"
            }
          ]
        }
        """
        let ghidraURL = analysisDir.appendingPathComponent("functions.json")
        try Data(ghidraJSON.utf8).write(to: ghidraURL, options: .atomic)

        let ghidraEv = Evidence(
            id: "ghidra-audit-1",
            kind: .derived,
            title: "Ghidra 反编译完成",
            detail: "1 function",
            source: "Ghidra 12.2",
            provenance: EvidenceProvenance(projectID: "audit-proj", binarySHA256: binSHA, tool: "Ghidra")
        )
        let now = Date()
        let project = StudyProject(
            id: "audit-proj",
            name: "audit_add",
            originalName: "audit_add",
            sourcePath: copiedBin.path,
            createdAt: now,
            updatedAt: now,
            state: .completed,
            depth: .standard,
            stage: "分析完成",
            stageDetail: "完成",
            completedStages: ["检查文件结构"],
            facts: facts,
            evidence: [ghidraEv]
        )
        try store.save(project)

        let coordinator = ResearchCoordinator(store: store)
        coordinator.projects = [project]

        // 1. Without executionAuthorized, behavior specs must be skipped, no Observed/Verified recorded.
        let unauth = try await coordinator.generateAndBuildRecoveredProject(
            projectID: "audit-proj",
            behaviorTestArguments: [["1"], ["9"]],
            executionAuthorized: false
        )
        XCTAssertEqual(unauth.report.status, .buildVerified)
        XCTAssertTrue(unauth.report.behaviorCases.isEmpty)
        XCTAssertTrue(unauth.report.notes.contains(where: { $0.contains("explicit execution authorization not granted") }))
        let unauthProject = try XCTUnwrap(coordinator.projects.first(where: { $0.id == "audit-proj" }))
        XCTAssertFalse(unauthProject.evidence.contains(where: { $0.kind == .verified }))
        XCTAssertFalse(unauthProject.evidence.contains(where: { $0.id.hasPrefix("recovered-project-observed-") }))
        let unauthRecEv = try XCTUnwrap(unauthProject.evidence.first(where: { $0.id.hasPrefix("recovered-project-audit-proj-") }))
        XCTAssertEqual(unauthRecEv.kind, .derived)

        // 2. With explicit executionAuthorized, Observed is recorded and Verified links to Observed.
        let auth = try await coordinator.generateAndBuildRecoveredProject(
            projectID: "audit-proj",
            behaviorTestArguments: [["1"], ["9"]],
            executionAuthorized: true
        )
        XCTAssertEqual(auth.report.status, .behaviorVerifiedBounded)
        XCTAssertEqual(auth.report.behaviorCases.count, 2)
        let authProject = try XCTUnwrap(coordinator.projects.first(where: { $0.id == "audit-proj" }))
        let observedEv = try XCTUnwrap(authProject.evidence.first(where: { $0.id.hasPrefix("recovered-project-observed-") }))
        XCTAssertEqual(observedEv.kind, .observed)
        let verifiedEv = try XCTUnwrap(authProject.evidence.first(where: { $0.kind == .verified }))
        XCTAssertTrue(verifiedEv.provenance?.relatedEvidenceIDs.contains(observedEv.id) == true)
        XCTAssertTrue(verifiedEv.provenance?.relatedEvidenceIDs.contains("ghidra-audit-1") == true)

        let receipt = try XCTUnwrap(coordinator.loadRecoveredProjectProvenance(projectID: "audit-proj"))
        let recoveredDir = projectDir.appendingPathComponent("Analysis/RecoveredProject", isDirectory: true)
        let chainOK = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: auth.report,
            receipt: receipt,
            evidence: verifiedEv,
            zipURL: auth.zipURL,
            ghidraAnalysisURL: ghidraURL
        )
        XCTAssertTrue(chainOK.failures.isEmpty, "Expected valid provenance chain, got: \(chainOK.failures)")

        // 3. Forged Verified evidence without linked Observed evidence must fail closed.
        let forgedVerified = Evidence(
            id: verifiedEv.id,
            kind: .verified,
            title: verifiedEv.title,
            detail: verifiedEv.detail,
            source: verifiedEv.source,
            provenance: EvidenceProvenance(
                projectID: "audit-proj",
                binarySHA256: binSHA,
                tool: "SourceProjectGenerator + clang",
                relatedEvidenceIDs: ["ghidra-audit-1"],
                analysisSliceSHA256: receipt.ghidraAnalysisSHA256
            )
        )
        let chainForged = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: auth.report,
            receipt: receipt,
            evidence: forgedVerified,
            zipURL: auth.zipURL,
            ghidraAnalysisURL: ghidraURL
        )
        XCTAssertFalse(chainForged.failures.isEmpty)
        XCTAssertTrue(chainForged.failures.contains(where: { $0.contains("Verified evidence requires linked Observed") }))

        // 4. Missing primary SQLite Evidence record (evidence == nil) must fail closed.
        let chainMissingEvidence = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: auth.report,
            receipt: receipt,
            evidence: nil,
            zipURL: auth.zipURL,
            ghidraAnalysisURL: ghidraURL
        )
        XCTAssertFalse(chainMissingEvidence.verified)
        XCTAssertTrue(chainMissingEvidence.failures.contains(where: { $0.contains("Missing primary SQLite Evidence record") }))
    }

    @MainActor
    func testResearchZIPExportsRecoveredProjectEvidenceChainAndRejectsTampering() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinZIPEvidenceChain-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let srcC = root.appendingPathComponent("chain_sample.c")
        let binURL = root.appendingPathComponent("chain_sample")
        try """
        #include <stdio.h>
        int main(int argc, char **argv) {
            printf("ok:%d\\n", argc);
            return 0;
        }
        """.write(to: srcC, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/clang", ["-arch", "arm64", "-O2", srcC.path, "-o", binURL.path], timeout: 30)
        XCTAssertEqual(cc.status, 0, cc.stderr)

        let projectDir = root.appendingPathComponent("Projects/zip-chain", isDirectory: true)
        let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)
        let copiedBin = projectDir.appendingPathComponent("chain_sample")
        try FileManager.default.copyItem(at: binURL, to: copiedBin)
        let binData = try Data(contentsOf: copiedBin)
        let binSHA = SHA256.hash(data: binData).map { String(format: "%02x", $0) }.joined()

        let ghidraResult = GhidraResult(
            schemaVersion: 1,
            program: "chain_sample",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "int _main(int argc, char **argv)",
                    bodyBytes: 40,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    int _main(int argc, char **argv) {
                        printf("ok:%d\\n", argc);
                        return 0;
                    }
                    """
                )
            ],
            sha256: binSHA
        )
        let ghidraURL = ghidraDir.appendingPathComponent("functions.json")
        try JSONEncoder.revo.encode(ghidraResult).write(to: ghidraURL)

        let store = ProjectStore(root: root)
        let facts = try StaticAnalyzer.inspect(copiedBin)
        let ghidraEv = Evidence(
            id: "ghidra-zip-chain-1",
            kind: .derived,
            title: "Ghidra 函数恢复完成",
            detail: "fixture",
            source: "Ghidra 12.2",
            provenance: EvidenceProvenance(
                projectID: "zip-chain",
                binarySHA256: binSHA,
                imageUUID: facts.imageUUID,
                architecture: facts.architectures.first,
                tool: "Ghidra Headless",
                toolVersion: "12.2"
            )
        )
        let now = Date()
        let project = StudyProject(
            id: "zip-chain",
            name: "ChainSample",
            originalName: "chain_sample",
            sourcePath: copiedBin.path,
            createdAt: now,
            updatedAt: now,
            state: .completed,
            depth: .standard,
            stage: "完成",
            stageDetail: "完成",
            completedStages: ["检查文件结构", "静态反编译"],
            facts: facts,
            evidence: [ghidraEv]
        )
        try store.save(project)

        let coordinator = ResearchCoordinator(store: store)
        _ = try await coordinator.generateAndBuildRecoveredProject(
            projectID: "zip-chain",
            behaviorTestArguments: [["a"]],
            executionAuthorized: true
        )

        // 1. Audit should report Verified + Observed link + intact tamper status
        let audit = try XCTUnwrap(coordinator.auditRecoveredProjectEvidence(projectID: "zip-chain"))
        XCTAssertEqual(audit.evidenceKind, .verified)
        XCTAssertEqual(audit.tamperStatus, .verifiedIntact)
        XCTAssertFalse(audit.observedEvidenceIDs.isEmpty)
        XCTAssertEqual(audit.ghidraEvidenceIDs, ["ghidra-zip-chain-1"])
        XCTAssertTrue(audit.failures.isEmpty)

        // 2. Main Research ZIP export should succeed and include separated evidence buckets + recovered-project provenance
        let exportedZIP = await coordinator.exportSelected(projectID: "zip-chain")
        let zipURL = try XCTUnwrap(exportedZIP, "Expected research ZIP export to succeed: \(coordinator.errorMessage ?? "nil")")
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", zipURL.path], timeout: 15)
        XCTAssertEqual(listing.status, 0)
        let entries = Set(listing.stdout.split(whereSeparator: \.isNewline).map(String.init))
        XCTAssertTrue(entries.contains("export/evidence/observed.json"))
        XCTAssertTrue(entries.contains("export/evidence/derived.json"))
        XCTAssertTrue(entries.contains("export/evidence/verified.json"))
        XCTAssertTrue(entries.contains("export/recovered-project/provenance.json"))
        XCTAssertTrue(entries.contains("export/reports/recovered-source.md"))

        let provOut = try ProcessRunner.run("/usr/bin/unzip", ["-p", zipURL.path, "export/recovered-project/provenance.json"], timeout: 15)
        XCTAssertEqual(provOut.status, 0)
        XCTAssertTrue(provOut.stdout.contains("VERIFIED_INTACT"))
        XCTAssertTrue(provOut.stdout.contains("recovered-project-observed-"))

        // 3. Tamper with RecoveredProject/src/core.c -> audit detects tampering AND main ZIP export fails closed
        let coreC = projectDir.appendingPathComponent("Analysis/RecoveredProject/src/core.c")
        let originalCore = try String(contentsOf: coreC, encoding: .utf8)
        try (originalCore + "\n/* tampered */\n").write(to: coreC, atomically: true, encoding: .utf8)

        let tamperedAudit = try XCTUnwrap(coordinator.auditRecoveredProjectEvidence(projectID: "zip-chain"))
        XCTAssertEqual(tamperedAudit.tamperStatus, .tampered)
        XCTAssertFalse(tamperedAudit.failures.isEmpty)

        let blockedZIP = await coordinator.exportSelected(projectID: "zip-chain")
        XCTAssertNil(blockedZIP, "Main research ZIP export must fail closed when RecoveredProject is tampered")
        XCTAssertTrue(
            coordinator.errorMessage?.contains("provenance check failed") == true
                || coordinator.errorMessage?.contains("恢复工程溯源链校验失败") == true,
            "Expected provenance tamper error, got: \(coordinator.errorMessage ?? "nil")"
        )
    }

    @MainActor
    func testBoundedBehaviorVerificationGateAndOneShotAuthorizationDraft() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinBehaviorAuthGate-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        // Compile a local macOS ARM64 Mach-O fixture
        let srcC = root.appendingPathComponent("auth_gate.c")
        let binURL = root.appendingPathComponent("auth_gate")
        try """
        #include <stdio.h>
        int main(int argc, char **argv) { printf("%d\\n", argc); return 0; }
        """.write(to: srcC, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/clang", ["-arch", "arm64", "-O2", srcC.path, "-o", binURL.path], timeout: 30)
        XCTAssertEqual(cc.status, 0, cc.stderr)

        let facts = try StaticAnalyzer.inspect(binURL)
        let now = Date()
        let eligibleProject = StudyProject(
            id: "gate-ok",
            name: "auth_gate",
            originalName: "auth_gate",
            sourcePath: binURL.path,
            createdAt: now,
            updatedAt: now,
            state: .completed,
            depth: .standard,
            stage: "完成",
            stageDetail: "完成",
            completedStages: [],
            facts: facts,
            evidence: []
        )

        // 1. Valid local macOS ARM64 Mach-O is eligible
        let okEval = RecoveredBehaviorVerificationGate.evaluate(project: eligibleProject)
        XCTAssertTrue(okEval.isEligible, "Expected local macOS ARM64 Mach-O to be eligible, got: \(okEval)")

        // 2. Imported IPA is fail-closed blocked (both in Gate and in ResearchCoordinator)
        let ipaURL = root.appendingPathComponent("SampleApp.ipa")
        try Data("PK\u{03}\u{04}dummy".utf8).write(to: ipaURL)
        var ipaFacts = facts
        ipaFacts.format = "IPA"
        ipaFacts.platform = "iOS"
        let ipaProject = StudyProject(
            id: "gate-ipa",
            name: "SampleApp",
            originalName: "SampleApp.ipa",
            sourcePath: ipaURL.path,
            createdAt: now,
            updatedAt: now,
            state: .completed,
            depth: .standard,
            stage: "完成",
            stageDetail: "完成",
            completedStages: [],
            facts: ipaFacts,
            evidence: []
        )
        let ipaEval = RecoveredBehaviorVerificationGate.evaluate(project: ipaProject)
        XCTAssertFalse(ipaEval.isEligible)
        XCTAssertTrue(ipaEval.ineligibilityReason?.contains("IPA") == true)

        let store = ProjectStore(root: root)
        try store.save(ipaProject)
        let coordinator = ResearchCoordinator(store: store)
        do {
            _ = try await coordinator.generateAndBuildRecoveredProject(
                projectID: "gate-ipa",
                behaviorTestArguments: [["1"]],
                executionAuthorized: true
            )
            XCTFail("Expected ResearchCoordinator to fail closed when executionAuthorized=true on an IPA")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("IPA"), "Unexpected error: \(error.localizedDescription)")
        }

        // 3. Non-ARM64 and encrypted Mach-O are blocked
        var x86Facts = facts
        x86Facts.architectures = ["x86_64"]
        var x86Project = eligibleProject
        x86Project.facts = x86Facts
        XCTAssertFalse(RecoveredBehaviorVerificationGate.evaluate(project: x86Project).isEligible)

        var encFacts = facts
        encFacts.encrypted = true
        var encProject = eligibleProject
        encProject.facts = encFacts
        XCTAssertFalse(RecoveredBehaviorVerificationGate.evaluate(project: encProject).isEligible)

        // 4. One-shot draft requires both acknowledgements, valid finite cases (1...16), and cannot be reused
        var draft = BoundedBehaviorAuthorizationDraft(rawTestCasesText: "[]\nalpha beta\n42")
        XCTAssertEqual(draft.parsedArguments, [[], ["alpha", "beta"], ["42"]])
        XCTAssertFalse(draft.canAuthorize(eligibility: okEval, isRunning: false), "Must require explicit acknowledgements")

        draft.acknowledgedNoSandbox = true
        XCTAssertFalse(draft.canAuthorize(eligibility: okEval, isRunning: false), "Must require bounded-scope acknowledgement")

        draft.acknowledgedBoundedScope = true
        XCTAssertTrue(draft.canAuthorize(eligibility: okEval, isRunning: false))
        XCTAssertFalse(draft.canAuthorize(eligibility: ipaEval, isRunning: false), "Must stay disabled for IPA even when checked")

        // Exceeding finite case limit fails closed
        draft.rawTestCasesText = (1...17).map(String.init).joined(separator: "\n")
        XCTAssertNil(draft.parsedArguments)
        XCTAssertFalse(draft.canAuthorize(eligibility: okEval, isRunning: false))

        // Restore valid cases and consume one-shot authorization
        draft.rawTestCasesText = "1\n2"
        let consumed = draft.consumeOneShotAuthorization(eligibility: okEval, isRunning: false)
        XCTAssertEqual(consumed, [["1"], ["2"]])
        XCTAssertTrue(draft.authorizationConsumed)
        XCTAssertFalse(draft.canAuthorize(eligibility: okEval, isRunning: false), "One-shot authorization must not be reusable")
        XCTAssertNil(draft.consumeOneShotAuthorization(eligibility: okEval, isRunning: false))

        // 5. On-disk SHA-256 tamper fails closed
        try Data("tampered".utf8).write(to: binURL)
        let tamperedEval = RecoveredBehaviorVerificationGate.evaluate(project: eligibleProject)
        XCTAssertFalse(tamperedEval.isEligible)
        XCTAssertTrue(tamperedEval.ineligibilityReason?.contains("SHA-256") == true)
    }

    @MainActor
    func testIndependentZIPManifestAndSourceSHA256ChainTamperRejectionAndEvidenceLabels() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinIndependentAudit-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let srcC = root.appendingPathComponent("audit_chain.c")
        let binURL = root.appendingPathComponent("audit_chain")
        try """
        #include <stdio.h>
        #include <stdlib.h>
        int main(int argc, char **argv) {
            int n = argc > 1 ? atoi(argv[1]) : 7;
            printf("val=%d\\n", n * 3);
            return 0;
        }
        """.write(to: srcC, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/clang", ["-arch", "arm64", "-O2", srcC.path, "-o", binURL.path], timeout: 30)
        XCTAssertEqual(cc.status, 0, cc.stderr)

        let projectDir = root.appendingPathComponent("Projects/ind-audit", isDirectory: true)
        let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)
        let copiedBin = projectDir.appendingPathComponent("audit_chain")
        try FileManager.default.copyItem(at: binURL, to: copiedBin)
        let binSHA = SHA256.hash(data: try Data(contentsOf: copiedBin)).map { String(format: "%02x", $0) }.joined()

        let ghidraResult = GhidraResult(
            schemaVersion: 1,
            program: "audit_chain",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "int _main(int argc, char **argv)",
                    bodyBytes: 48,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    int _main(int argc, char **argv) {
                        int n = argc > 1 ? atoi(argv[1]) : 7;
                        printf("val=%d\\n", n * 3);
                        return 0;
                    }
                    """
                )
            ],
            sha256: binSHA
        )
        let ghidraURL = ghidraDir.appendingPathComponent("functions.json")
        try JSONEncoder.revo.encode(ghidraResult).write(to: ghidraURL)

        let store = ProjectStore(root: root)
        let facts = try StaticAnalyzer.inspect(copiedBin)
        let ghidraEv = Evidence(
            id: "ghidra-ind-1",
            kind: .derived,
            title: "Ghidra 函数恢复完成",
            detail: "fixture",
            source: "Ghidra 12.2",
            provenance: EvidenceProvenance(
                projectID: "ind-audit",
                binarySHA256: binSHA,
                imageUUID: facts.imageUUID,
                architecture: facts.architectures.first,
                tool: "Ghidra Headless",
                toolVersion: "12.2"
            )
        )
        let now = Date()
        let project = StudyProject(
            id: "ind-audit",
            name: "IndAudit",
            originalName: "audit_chain",
            sourcePath: copiedBin.path,
            createdAt: now,
            updatedAt: now,
            state: .completed,
            depth: .standard,
            stage: "完成",
            stageDetail: "完成",
            completedStages: ["检查文件结构", "静态反编译"],
            facts: facts,
            evidence: [ghidraEv]
        )
        try store.save(project)

        let coordinator = ResearchCoordinator(store: store)
        let gen = try await coordinator.generateAndBuildRecoveredProject(
            projectID: "ind-audit",
            behaviorTestArguments: [["2"], ["5"]],
            executionAuthorized: true
        )
        let exportedResearchZIP = await coordinator.exportSelected(projectID: "ind-audit")
        let researchZIP = try XCTUnwrap(exportedResearchZIP)

        // 1. Independently unpack research ZIP and recompute SHA-256 for every file in manifest.json
        let unpackDir = root.appendingPathComponent("unpacked-research", isDirectory: true)
        try FileManager.default.createDirectory(at: unpackDir, withIntermediateDirectories: true)
        let unzipRes = try ProcessRunner.run("/usr/bin/unzip", ["-q", researchZIP.path, "-d", unpackDir.path], timeout: 30)
        XCTAssertEqual(unzipRes.status, 0, unzipRes.stderr)

        let exportRoot = unpackDir.appendingPathComponent("export", isDirectory: true)
        let manifestData = try Data(contentsOf: exportRoot.appendingPathComponent("manifest.json"))
        let manifestObj = try XCTUnwrap(JSONSerialization.jsonObject(with: manifestData) as? [String: Any])
        XCTAssertEqual(manifestObj["binaryIncluded"] as? Bool, false)
        XCTAssertEqual(manifestObj["binarySHA256"] as? String, binSHA)
        let manifestFiles = try XCTUnwrap(manifestObj["files"] as? [[String: Any]])
        XCTAssertFalse(manifestFiles.isEmpty)

        for entry in manifestFiles {
            let relPath = try XCTUnwrap(entry["path"] as? String)
            let expectedSHA = try XCTUnwrap(entry["sha256"] as? String)
            let expectedBytes = try XCTUnwrap(entry["bytes"] as? Int)
            let fileURL = exportRoot.appendingPathComponent(relPath)
            let data = try Data(contentsOf: fileURL)
            let actualSHA = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            XCTAssertEqual(data.count, expectedBytes, "Byte count mismatch for \(relPath)")
            XCTAssertEqual(actualSHA, expectedSHA, "SHA-256 mismatch for \(relPath)")
        }

        // 2. Verify separated Observed/Derived/Verified buckets strictly match their EvidenceKind
        let observedBucket = try JSONDecoder.revo.decode([Evidence].self, from: Data(contentsOf: exportRoot.appendingPathComponent("evidence/observed.json")))
        let derivedBucket = try JSONDecoder.revo.decode([Evidence].self, from: Data(contentsOf: exportRoot.appendingPathComponent("evidence/derived.json")))
        let verifiedBucket = try JSONDecoder.revo.decode([Evidence].self, from: Data(contentsOf: exportRoot.appendingPathComponent("evidence/verified.json")))
        XCTAssertFalse(observedBucket.isEmpty)
        XCTAssertFalse(derivedBucket.isEmpty)
        XCTAssertFalse(verifiedBucket.isEmpty)
        XCTAssertTrue(observedBucket.allSatisfy { $0.kind == .observed })
        XCTAssertTrue(derivedBucket.allSatisfy { $0.kind == .derived })
        XCTAssertTrue(verifiedBucket.allSatisfy { $0.kind == .verified })

        // 3. Independently verify standalone recovered source ZIP SHA-256 and embedded sourceFileDigests
        let provData = try Data(contentsOf: exportRoot.appendingPathComponent("recovered-project/provenance.json"))
        let provObj = try XCTUnwrap(JSONSerialization.jsonObject(with: provData) as? [String: Any])
        let expectedZipSHA = try XCTUnwrap(provObj["zipSHA256"] as? String)
        let actualStandaloneZipSHA = SHA256.hash(data: try Data(contentsOf: gen.zipURL)).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(actualStandaloneZipSHA, expectedZipSHA)

        let sourceDigests = try XCTUnwrap(provObj["sourceFileDigests"] as? [String: String])
        XCTAssertFalse(sourceDigests.isEmpty)
        let unpackSourceDir = root.appendingPathComponent("unpacked-source", isDirectory: true)
        try FileManager.default.createDirectory(at: unpackSourceDir, withIntermediateDirectories: true)
        let unzipSrc = try ProcessRunner.run("/usr/bin/unzip", ["-q", gen.zipURL.path, "-d", unpackSourceDir.path], timeout: 30)
        XCTAssertEqual(unzipSrc.status, 0, unzipSrc.stderr)
        for (relPath, expectedDigest) in sourceDigests {
            let unpackedFile = unpackSourceDir.appendingPathComponent("RecoveredProject").appendingPathComponent(relPath)
            let actualDigest = SHA256.hash(data: try Data(contentsOf: unpackedFile)).map { String(format: "%02x", $0) }.joined()
            XCTAssertEqual(actualDigest, expectedDigest, "Standalone ZIP source digest mismatch for \(relPath)")
        }

        // 4. Tamper rejection: deleting or downgrading linked Observed evidence must fail closed
        let savedProject = try XCTUnwrap(coordinator.projects.first(where: { $0.id == "ind-audit" }))
        var downgradedProject = savedProject
        downgradedProject.evidence = downgradedProject.evidence.map { ev in
            if ev.id.hasPrefix("recovered-project-observed-") {
                var copy = ev
                copy.kind = .inferred
                return copy
            }
            return ev
        }
        try store.save(downgradedProject)
        coordinator.projects = [downgradedProject]
        let downgradedAudit = try XCTUnwrap(coordinator.auditRecoveredProjectEvidence(projectID: "ind-audit"))
        XCTAssertEqual(downgradedAudit.tamperStatus, .tampered)
        XCTAssertTrue(downgradedAudit.failures.contains(where: { $0.contains("missing, downgraded, or mismatched Observed") }))
        let blockedDowngradedZIP = await coordinator.exportSelected(projectID: "ind-audit")
        XCTAssertNil(blockedDowngradedZIP)

        // Restore valid evidence, then tamper with standalone ZIP bytes -> must fail closed
        try store.save(savedProject)
        coordinator.projects = [savedProject]
        let originalZipBytes = try Data(contentsOf: gen.zipURL)
        try (originalZipBytes + Data([0x00])).write(to: gen.zipURL)
        let tamperedZipAudit = try XCTUnwrap(coordinator.auditRecoveredProjectEvidence(projectID: "ind-audit"))
        XCTAssertEqual(tamperedZipAudit.tamperStatus, .tampered)
        XCTAssertTrue(tamperedZipAudit.failures.contains(where: { $0.contains("Standalone ZIP SHA-256") }))
        let blockedTamperedZIP = await coordinator.exportSelected(projectID: "ind-audit")
        XCTAssertNil(blockedTamperedZIP)
    }
}
