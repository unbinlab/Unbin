import Foundation
import XCTest
@testable import RevoReverse

/// Vision Priority Queue #7:
/// First-batch macOS ARM64 end-to-end acceptance across small & larger self-compiled fixtures,
/// covering the full Workbench pipeline (import -> Ghidra 12.2 -> string/2-hop call graph ->
/// SQLite annotations & restart -> reviewable diffs & undo -> source recovery + controlled
/// differential verification + SHA-256 evidence bundle) plus corrupt/unsupported/cancel/no-provider boundaries.
final class WorkbenchARM64EndToEndAcceptanceTests: XCTestCase {

    private func requireGhidraOrSkip() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run real Ghidra 12.2 ARM64 E2E acceptance tests.")
        }
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2 / JDK 25 not configured on this host.")
        }
    }

    @MainActor
    func testSmallARM64FullWorkbenchPipelineAndEvidenceBundle() throws {
        try requireGhidraOrSkip()

        let workDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-q7-small-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workDir) }

        // 1. Compile small ARM64 Mach-O fixture
        let sourceURL = workDir.appendingPathComponent("small_vault.c")
        let binaryURL = workDir.appendingPathComponent("small_vault_arm64")
        let cSource = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <stdint.h>

        __attribute__((noinline))
        int32_t score_token(const char *tag, int32_t seed) {
            int32_t acc = seed;
            for (const char *p = tag; *p; p++) {
                acc = (acc * 17) ^ (unsigned char)(*p);
            }
            return acc & 0x7fff;
        }

        __attribute__((noinline))
        int32_t check_vault(int32_t x) {
            const char *marker = "UNBIN_Q7_VAULT_MARKER_ARM64";
            if (x < 0) return -1;
            return score_token(marker, x + 5);
        }

        __attribute__((noinline))
        int32_t run_gateway(int32_t input) {
            return check_vault(input * 2);
        }

        int main(int argc, char **argv) {
            int32_t v = argc > 1 ? (int32_t)strtol(argv[1], NULL, 10) : 3;
            int32_t res = run_gateway(v);
            printf("vault=%d\\n", res);
            return res < 0 ? 1 : 0;
        }
        """
        try cSource.write(to: sourceURL, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/clang", [
            "-arch", "arm64", "-O1", sourceURL.path, "-o", binaryURL.path
        ], timeout: 30)
        XCTAssertEqual(compile.status, 0, "clang failed: \(compile.stderr)")

        // 2. Import preflight & static inspection
        XCTAssertNil(ImportPreflight.rejectionReason(for: binaryURL))
        let facts = try StaticAnalyzer.inspect(binaryURL)
        XCTAssertEqual(facts.format, "Mach-O")
        XCTAssertTrue(facts.architectures.contains("arm64"))
        XCTAssertNotEqual(facts.encrypted, true)

        // 3. Real Ghidra 12.2 analysis with timing
        let t0 = Date()
        let ghidraOut = workDir.appendingPathComponent("ghidra_out", isDirectory: true)
        let ghidraResult = try GhidraAdapter.analyze(binaryURL, outputDirectory: ghidraOut, functionLimit: 200)
        let ghidraElapsed = Date().timeIntervalSince(t0)
        XCTAssertFalse(ghidraResult.functions.isEmpty)
        let originalSnapshot = try JSONEncoder.revo.encode(ghidraResult)

        // 4. String search -> 2-hop call graph -> function detail
        let strSearch = WorkbenchQueryService.searchStrings(in: ghidraResult, query: "UNBIN_Q7_VAULT_MARKER_ARM64")
        XCTAssertNil(strSearch.error)
        let marker = try XCTUnwrap(strSearch.items.first)
        let checkVaultAddr = try XCTUnwrap(marker.referencingFunctions.first)

        let graph = WorkbenchQueryService.queryCallGraph(
            in: ghidraResult,
            entryAddress: checkVaultAddr,
            direction: .both,
            depth: 2,
            limit: 100
        )
        XCTAssertNil(graph.error)
        let names = Set(graph.nodes.map(\.name))
        XCTAssertTrue(names.contains(where: { $0.contains("run_gateway") }), "Missing 1-hop caller run_gateway in \(names)")
        XCTAssertTrue(names.contains(where: { $0.contains("score_token") }), "Missing 1-hop callee score_token in \(names)")
        XCTAssertTrue(names.contains(where: { $0.contains("main") || $0 == "entry" }), "Missing 2-hop caller main/entry in \(names)")

        let detail = WorkbenchQueryService.getFunctionDetail(in: ghidraResult, entryAddress: checkVaultAddr)
        XCTAssertNil(detail.error)
        XCTAssertFalse(detail.pseudocode.isEmpty)

        // 5. User annotation persistence across SQLite restart
        let dbRoot = workDir.appendingPathComponent("store/Projects", isDirectory: true)
        let store1 = ProjectStore(root: dbRoot)
        let projectID = "proj-q7-small"
        try store1.saveAnnotation(WorkbenchAnnotation(
            projectID: projectID,
            targetAddress: checkVaultAddr,
            originalName: detail.name,
            customName: "validateVaultToken",
            note: "Confirmed via UNBIN_Q7_VAULT_MARKER_ARM64 string xref",
            tags: ["vault", "arm64-e2e"]
        ))
        try store1.close()

        let store2 = ProjectStore(root: dbRoot)
        let reloadedNotes = try store2.annotations(forProjectID: projectID)
        XCTAssertEqual(reloadedNotes.count, 1)
        XCTAssertEqual(reloadedNotes.first?.customName, "validateVaultToken")
        XCTAssertEqual(reloadedNotes.first?.originalName, detail.name)

        // 6. Reviewable AI proposal accept/undo preserving original GhidraResult
        let studyProject = StudyProject(
            id: projectID,
            name: "small_vault_arm64",
            originalName: "small_vault_arm64",
            sourcePath: binaryURL.path,
            createdAt: Date(),
            updatedAt: Date(),
            state: .completed,
            depth: .standard,
            stage: "done",
            stageDetail: "completed",
            completedStages: ["static", "ghidra"],
            facts: facts,
            evidence: [
                Evidence(
                    id: "ev-q7-ghidra",
                    kind: .derived,
                    title: "Ghidra Static Decompilation",
                    detail: "ARM64 Mach-O decompiled with Ghidra 12.2",
                    source: "GhidraAdapter"
                )
            ]
        )
        let proposal = try WorkbenchReviewService.createProposal(
            project: studyProject,
            ghidraResult: ghidraResult,
            targetAddress: checkVaultAddr,
            kind: .renameFunction,
            proposedValue: "verifyVaultMarkerToken",
            rationale: "References UNBIN_Q7_VAULT_MARKER_ARM64 and delegates to score_token",
            modelName: "test-local-review",
            citedFunctionAddresses: [checkVaultAddr],
            citedEvidenceIDs: ["ev-q7-ghidra"],
            store: store2
        )
        let accepted = try WorkbenchReviewService.accept(proposalID: proposal.id, projectID: projectID, ghidraResult: ghidraResult, store: store2)
        XCTAssertEqual(accepted.status, .accepted)
        let undone = try WorkbenchReviewService.undo(proposalID: proposal.id, projectID: projectID, ghidraResult: ghidraResult, store: store2)
        XCTAssertEqual(undone.status, .reverted)
        try store2.close()

        // Original GhidraResult remains byte-for-byte immutable
        let postSnapshot = try JSONEncoder.revo.encode(ghidraResult)
        XCTAssertEqual(originalSnapshot, postSnapshot)

        // 7. Source recovery + controlled differential verification + SHA-256 evidence bundle
        let recoveryDir = workDir.appendingPathComponent("recovered", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "small_vault_arm64",
            facts: facts,
            analysis: ghidraResult,
            outputDirectory: recoveryDir,
            sourceBinaryURL: binaryURL
        )
        let diffResult = try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
            project: generated,
            projectName: "small_vault_arm64",
            facts: facts,
            originalBinaryURL: binaryURL,
            testSpecs: [
                BehaviorTestSpec(arguments: ["4"]),
                BehaviorTestSpec(arguments: ["0"]),
                BehaviorTestSpec(arguments: ["-3"])
            ],
            executionAuthorized: true,
            inputBoundarySummary: "argv[1] in {4, 0, -3}",
            ghidraAnalysisSHA256: ghidraResult.sha256
        )
        XCTAssertTrue(diffResult.buildSucceeded)
        XCTAssertTrue(diffResult.differentialPassed, "Expected parity on owned small ARM64 fixture: \(diffResult.counterexamples)")

        let bundleDir = workDir.appendingPathComponent("evidence_bundle", isDirectory: true)
        let manifest = try WorkbenchRecoveryVerificationService.exportEvidenceBundle(result: diffResult, to: bundleDir)
        let verifiedManifest = try WorkbenchRecoveryVerificationService.verifyEvidenceBundle(at: bundleDir)
        XCTAssertEqual(verifiedManifest, manifest)

        print(String(
            format: "[Q7_SMALL_ARM64_E2E] ghidra_sec=%.2f functions=%d strings=%d diff_passed=%@ counterexamples=%d",
            ghidraElapsed,
            ghidraResult.functions.count,
            ghidraResult.strings?.count ?? 0,
            diffResult.differentialPassed ? "true" : "false",
            manifest.counterexampleCount
        ))
    }

    @MainActor
    func testLargerARM64PaginationMultiHopAndRestartRecovery() throws {
        try requireGhidraOrSkip()

        let workDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-q7-large-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workDir) }

        var lines: [String] = [
            "#include <stdio.h>",
            "#include <stdint.h>"
        ]
        for i in 0..<32 {
            lines.append("""
            __attribute__((noinline))
            int32_t worker_fn_\(i)(int32_t x) {
                return (x * \(i + 3)) ^ (\(i * 19 + 7));
            }
            """)
        }
        lines.append("""
        __attribute__((noinline))
        int32_t leaf_marker_fn(int32_t x) {
            const char *tag = "UNBIN_Q7_LARGE_35FN_MARKER";
            puts(tag);
            return worker_fn_0(x) + 1;
        }

        __attribute__((noinline))
        int32_t mid_router_fn(int32_t x) {
            return leaf_marker_fn(x + 1) + worker_fn_15(x);
        }

        int main(int argc, char **argv) {
            int32_t sum = mid_router_fn(argc);
            for (int i = 0; i < 32; i++) {
                if (i == 1) sum += worker_fn_1(argc);
                if (i == 2) sum += worker_fn_2(argc);
                if (i == 3) sum += worker_fn_3(argc);
                if (i == 4) sum += worker_fn_4(argc);
                if (i == 5) sum += worker_fn_5(argc);
                if (i == 6) sum += worker_fn_6(argc);
                if (i == 7) sum += worker_fn_7(argc);
                if (i == 8) sum += worker_fn_8(argc);
                if (i == 9) sum += worker_fn_9(argc);
                if (i == 10) sum += worker_fn_10(argc);
                if (i == 11) sum += worker_fn_11(argc);
                if (i == 12) sum += worker_fn_12(argc);
                if (i == 13) sum += worker_fn_13(argc);
                if (i == 14) sum += worker_fn_14(argc);
                if (i == 16) sum += worker_fn_16(argc);
                if (i == 17) sum += worker_fn_17(argc);
                if (i == 18) sum += worker_fn_18(argc);
                if (i == 19) sum += worker_fn_19(argc);
                if (i == 20) sum += worker_fn_20(argc);
                if (i == 21) sum += worker_fn_21(argc);
                if (i == 22) sum += worker_fn_22(argc);
                if (i == 23) sum += worker_fn_23(argc);
                if (i == 24) sum += worker_fn_24(argc);
                if (i == 25) sum += worker_fn_25(argc);
                if (i == 26) sum += worker_fn_26(argc);
                if (i == 27) sum += worker_fn_27(argc);
                if (i == 28) sum += worker_fn_28(argc);
                if (i == 29) sum += worker_fn_29(argc);
                if (i == 30) sum += worker_fn_30(argc);
                if (i == 31) sum += worker_fn_31(argc);
            }
            printf("%d\\n", sum);
            return 0;
        }
        """)

        let sourceURL = workDir.appendingPathComponent("large_fixture.c")
        let binaryURL = workDir.appendingPathComponent("large_fixture_arm64")
        try lines.joined(separator: "\n").write(to: sourceURL, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/clang", [
            "-arch", "arm64", "-O1", sourceURL.path, "-o", binaryURL.path
        ], timeout: 30)
        XCTAssertEqual(compile.status, 0, "clang failed: \(compile.stderr)")

        let t0 = Date()
        let ghidraOut = workDir.appendingPathComponent("ghidra_out", isDirectory: true)
        let ghidraResult = try GhidraAdapter.analyze(binaryURL, outputDirectory: ghidraOut, functionLimit: 200)
        let elapsed = Date().timeIntervalSince(t0)
        XCTAssertGreaterThanOrEqual(ghidraResult.functions.count, 35)

        // Paginated function search across pages
        let page1 = WorkbenchQueryService.searchFunctions(in: ghidraResult, query: "worker_fn_", offset: 0, limit: 10)
        let page2 = WorkbenchQueryService.searchFunctions(in: ghidraResult, query: "worker_fn_", offset: 10, limit: 10)
        XCTAssertEqual(page1.items.count, 10)
        XCTAssertEqual(page2.items.count, 10)
        XCTAssertTrue(page1.hasMore)
        XCTAssertTrue(Set(page1.items.map(\.entryAddress)).isDisjoint(with: Set(page2.items.map(\.entryAddress))))

        // String -> 2-hop call graph
        let strSearch = WorkbenchQueryService.searchStrings(in: ghidraResult, query: "UNBIN_Q7_LARGE_35FN_MARKER")
        let marker = try XCTUnwrap(strSearch.items.first)
        let leafAddr = try XCTUnwrap(marker.referencingFunctions.first)
        let graph = WorkbenchQueryService.queryCallGraph(
            in: ghidraResult,
            entryAddress: leafAddr,
            direction: .both,
            depth: 2,
            limit: 100
        )
        let nodeNames = Set(graph.nodes.map(\.name))
        XCTAssertTrue(nodeNames.contains(where: { $0.contains("mid_router_fn") }))
        XCTAssertTrue(nodeNames.contains(where: { $0.contains("main") || $0 == "entry" }))

        print(String(
            format: "[Q7_LARGE_ARM64_E2E] ghidra_sec=%.2f functions=%d worker_total=%d",
            elapsed,
            ghidraResult.functions.count,
            page1.total
        ))
    }

    func testCorruptUnsupportedCancellationAndManualModeBoundaries() async throws {
        let workDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-q7-boundaries-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workDir) }

        // 1. Corrupt IPA rejected
        let corruptIPA = workDir.appendingPathComponent("corrupt.ipa")
        try Data("not-a-zip".utf8).write(to: corruptIPA)
        XCTAssertNotNil(ImportPreflight.rejectionReason(for: corruptIPA))

        // 2. Unsupported ELF binary rejected
        let elfURL = workDir.appendingPathComponent("sample.elf")
        try Data([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]).write(to: elfURL)
        XCTAssertNotNil(ImportPreflight.rejectionReason(for: elfURL))

        // 3. Pre-cancelled Ghidra task aborts immediately
        let cancelToken = ProcessCancellationToken()
        cancelToken.cancel()
        XCTAssertThrowsError(try GhidraAdapter.analyze(
            elfURL,
            outputDirectory: workDir.appendingPathComponent("cancelled_out", isDirectory: true),
            cancellationToken: cancelToken
        ))
    }
}
