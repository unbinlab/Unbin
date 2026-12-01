import Foundation
import XCTest
@testable import RevoReverse

final class WorkbenchVerticalSliceTests: XCTestCase {

    /// End-to-end vertical slice on a real self-compiled ARM64 fixture:
    /// import -> Ghidra 12.2 analysis -> string search -> 2-hop call graph -> SQLite annotation persistence & revert.
    @MainActor
    func testRealARM64StringToTwoHopCallGraphAndSQLiteAnnotationPersistence() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run real Ghidra 12.2 vertical slice test")
        }
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2 / JDK 25 not configured on this host")
        }

        let workDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-workbench-slice-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workDir) }

        let sourceURL = workDir.appendingPathComponent("slice_fixture.c")
        let binaryURL = workDir.appendingPathComponent("slice_fixture_arm64")
        let cSource = """
        #include <stdio.h>
        #include <string.h>

        __attribute__((noinline))
        int compute_hash(const char *tag) {
            int acc = 0;
            for (const char *p = tag; *p; p++) {
                acc = (acc * 31) ^ (unsigned char)(*p);
            }
            return acc;
        }

        __attribute__((noinline))
        int verify_secret(int seed) {
            const char *marker = "UNBIN_SLICE_SECRET_MARKER_2026";
            return compute_hash(marker) + seed;
        }

        __attribute__((noinline))
        int dispatch_token(int x) {
            return verify_secret(x + 7);
        }

        int main(int argc, char **argv) {
            int out = dispatch_token(argc);
            printf("%d\\n", out);
            return out & 0x7f;
        }
        """
        try cSource.write(to: sourceURL, atomically: true, encoding: .utf8)

        let compile = try ProcessRunner.run(
            "/usr/bin/clang",
            ["-arch", "arm64", "-O1", "-o", binaryURL.path, sourceURL.path],
            timeout: 30
        )
        XCTAssertEqual(compile.status, 0, "clang failed: \(compile.stderr)")

        let ghidraOut = workDir.appendingPathComponent("ghidra_out", isDirectory: true)
        let ghidraResult = try GhidraAdapter.analyze(binaryURL, outputDirectory: ghidraOut, functionLimit: 500)
        XCTAssertFalse(ghidraResult.functions.isEmpty)
        XCTAssertNotNil(ghidraResult.strings, "ExportProgram.java must export defined strings")

        // 1. Locate the distinctive string and its referencing function
        let stringSearch = WorkbenchQueryService.searchStrings(
            in: ghidraResult,
            query: "UNBIN_SLICE_SECRET_MARKER_2026"
        )
        XCTAssertNil(stringSearch.error)
        let markerItem = try XCTUnwrap(stringSearch.items.first, "Expected exported marker string")
        XCTAssertTrue(markerItem.value.contains("UNBIN_SLICE_SECRET_MARKER_2026"))
        let verifyAddr = try XCTUnwrap(markerItem.referencingFunctions.first, "Expected referencing function for marker string")

        // 2. 2-hop call graph from verify_secret:
        //    hop 1 caller: dispatch_token, hop 2 caller: main
        //    hop 1 callee: compute_hash
        let graph = WorkbenchQueryService.queryCallGraph(
            in: ghidraResult,
            entryAddress: verifyAddr,
            direction: .both,
            depth: 2,
            limit: 100
        )
        XCTAssertNil(graph.error)
        XCTAssertEqual(graph.targetSHA256, ghidraResult.sha256)
        let nodeNames = Set(graph.nodes.map { $0.name })
        XCTAssertTrue(nodeNames.contains(where: { $0.contains("dispatch_token") }), "Expected 1-hop caller dispatch_token in \(nodeNames)")
        XCTAssertTrue(nodeNames.contains(where: { $0.contains("compute_hash") }), "Expected 1-hop callee compute_hash in \(nodeNames)")
        XCTAssertTrue(
            nodeNames.contains(where: { $0.contains("main") || $0 == "entry" }),
            "Expected 2-hop caller main/entry in \(nodeNames)"
        )
        XCTAssertTrue(
            graph.nodes.contains(where: { ($0.name.contains("main") || $0.name == "entry") && $0.hop == 2 }),
            "Expected main/entry at hop 2"
        )

        // 3. Persist user annotation in SQLite, reopen store, verify original Ghidra name is untouched, then revert
        let dbRoot = workDir.appendingPathComponent("store/Projects", isDirectory: true)
        let store1 = ProjectStore(root: dbRoot)
        XCTAssertNil(store1.initializationError)

        let origFn = try XCTUnwrap(ghidraResult.functions.first(where: { $0.entryAddress == verifyAddr }))
        let annotation = WorkbenchAnnotation(
            projectID: "proj-slice-1",
            targetAddress: verifyAddr,
            originalName: origFn.name,
            customName: "checkLicenseToken",
            note: "References UNBIN_SLICE_SECRET_MARKER_2026 and calls compute_hash",
            tags: ["auth", "verified-by-user"]
        )
        try store1.saveAnnotation(annotation)
        try store1.close()

        let store2 = ProjectStore(root: dbRoot)
        let reloaded = try store2.annotations(forProjectID: "proj-slice-1")
        XCTAssertEqual(reloaded.count, 1)
        XCTAssertEqual(reloaded.first?.customName, "checkLicenseToken")
        XCTAssertEqual(reloaded.first?.originalName, origFn.name)

        let annotationMap = Dictionary(uniqueKeysWithValues: reloaded.map { ($0.targetAddress, $0) })
        let detail = WorkbenchQueryService.getFunctionDetail(
            in: ghidraResult,
            entryAddress: verifyAddr,
            annotations: annotationMap
        )
        XCTAssertEqual(detail.name, origFn.name, "Original Ghidra function name must never be overwritten")
        XCTAssertEqual(detail.displayName, "checkLicenseToken")
        XCTAssertEqual(detail.annotation?.note, "References UNBIN_SLICE_SECRET_MARKER_2026 and calls compute_hash")

        try store2.deleteAnnotation(projectID: "proj-slice-1", targetAddress: verifyAddr)
        XCTAssertTrue(try store2.annotations(forProjectID: "proj-slice-1").isEmpty)
        try store2.close()
    }

    func testCancellationLegacySchemaAndMissingDependencyFailClosed() {
        let legacyResult = GhidraResult(
            schemaVersion: 1,
            program: "legacy_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main", entryAddress: "100001000", imageRelativeOffset: "0x1000",
                    signature: "int main()", bodyBytes: 32, thunk: false,
                    decompilationStatus: "decompiled", calledAddresses: ["100001040"],
                    pseudocode: "int main() { return helper(); }"
                ),
                GhidraFunction(
                    name: "_helper", entryAddress: "100001040", imageRelativeOffset: "0x1040",
                    signature: "int helper()", bodyBytes: 16, thunk: false,
                    decompilationStatus: "decompiled", calledAddresses: [],
                    pseudocode: "int helper() { return 42; }"
                )
            ],
            sha256: "abc123",
            strings: nil
        )

        // Legacy schema without strings fails closed with UNSUPPORTED_IN_SCHEMA_V1
        let legacyStrings = WorkbenchQueryService.searchStrings(in: legacyResult, query: "test")
        XCTAssertEqual(legacyStrings.error, "UNSUPPORTED_IN_SCHEMA_V1")
        XCTAssertTrue(legacyStrings.items.isEmpty)

        // Cancelled token aborts query immediately
        let token = ProcessCancellationToken()
        token.cancel()
        let cancelledSearch = WorkbenchQueryService.searchFunctions(in: legacyResult, cancellationToken: token)
        XCTAssertEqual(cancelledSearch.error, "CANCELLED")
        let cancelledGraph = WorkbenchQueryService.queryCallGraph(in: legacyResult, entryAddress: "100001000", cancellationToken: token)
        XCTAssertEqual(cancelledGraph.error, "CANCELLED")

        // Missing dependency surfaced cleanly in target overview
        let facts = FileFacts(
            name: "legacy_bin", format: "Mach-O", platform: "macOS",
            bundleIdentifier: nil, architectures: ["arm64"], bytes: 4096, sha256: "abc123",
            imageUUID: nil, entryFileOffset: nil, encrypted: false,
            dependencies: [], resources: [], symbols: [],
            objectiveCClasses: [], objectiveCSelectors: [], warnings: []
        )
        let project = StudyProject(
            id: "p1", name: "legacy_bin", originalName: "legacy_bin", sourcePath: "/tmp/legacy_bin",
            createdAt: .now, updatedAt: .now, state: .completed, depth: .standard,
            stage: "done", stageDetail: "", completedStages: ["static"], facts: facts, evidence: []
        )
        let overview = WorkbenchQueryService.getTargetOverview(
            project: project, ghidraResult: nil, ghidraAvailable: false
        )
        XCTAssertFalse(overview.ghidraAvailable)
        XCTAssertTrue(overview.error?.contains("MISSING_DEPENDENCY") == true)
    }
}
