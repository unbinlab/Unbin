import XCTest
@testable import RevoReverse

final class EndToEndAcceptanceTests: XCTestCase {
    @MainActor
    func testFullClosedLoopARM64FixtureImportGhidraReconstructBuildVerifyAndZIP() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the full closed-loop ARM64 acceptance test.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinFullClosedLoop-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)

        // 1. Compile a realistic self-compiled ARM64 -O2 fixture exercising:
        //    CLI args, stdin, environment variable, struct + global state, file I/O side effect, and non-zero exit codes.
        let cSource = scratch.appendingPathComponent("e2e_ledger.c")
        let binaryURL = scratch.appendingPathComponent("e2e_ledger")
        let cCode = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <stdint.h>

        typedef struct {
            uint32_t count;
            uint32_t checksum;
        } LedgerState;

        static LedgerState g_ledger = { 0, 0x1357u };

        __attribute__((noinline))
        static uint32_t fold_bytes(const unsigned char *buf, size_t n, uint32_t seed) {
            uint32_t acc = seed;
            for (size_t i = 0; i < n; i++) {
                acc = ((acc << 5) | (acc >> 27)) ^ (uint32_t)buf[i];
                acc = acc * 33u + 7u;
            }
            return acc;
        }

        int main(int argc, char **argv) {
            if (argc < 3) {
                fprintf(stderr, "usage: e2e_ledger <in> <out>\\n");
                return 2;
            }
            const char *tag = getenv("LEDGER_TAG");
            if (!tag || tag[0] == '\\0') tag = "DEFAULT";

            FILE *fin = fopen(argv[1], "rb");
            if (!fin) {
                fprintf(stderr, "missing_input\\n");
                return 3;
            }
            unsigned char buf[256];
            size_t n = fread(buf, 1, sizeof(buf), fin);
            fclose(fin);

            char extra[64];
            size_t m = fread(extra, 1, sizeof(extra) - 1, stdin);
            extra[m] = '\\0';

            uint32_t h1 = fold_bytes(buf, n, g_ledger.checksum);
            uint32_t h2 = fold_bytes((const unsigned char *)extra, m, h1);
            g_ledger.count += 1;
            g_ledger.checksum = h2;

            FILE *fout = fopen(argv[2], "wb");
            if (!fout) {
                fprintf(stderr, "write_err:%s\\n", argv[2]);
                return 4;
            }
            fprintf(fout, "tag=%s count=%u hash=%08x\\n", tag, g_ledger.count, g_ledger.checksum);
            fclose(fout);

            printf("OK %s %08x\\n", tag, g_ledger.checksum);
            return (int)(g_ledger.checksum % 7u);
        }
        """
        try cCode.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run(
            "/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O2", cSource.path, "-o", binaryURL.path],
            timeout: 30
        )
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let strip = try ProcessRunner.run("/usr/bin/strip", ["-x", binaryURL.path], timeout: 15)
        XCTAssertEqual(strip.status, 0, strip.stderr)

        // 2. Preflight + real ResearchCoordinator.importFile -> Ghidra static analysis -> SQLite persistence
        XCTAssertNil(ImportPreflight.rejectionReason(for: binaryURL))

        let storeRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }
        let coordinator = ResearchCoordinator(store: store)
        coordinator.importFile(binaryURL, depth: .standard)

        let projectID = try XCTUnwrap(coordinator.selectedID, "importFile did not select new project")

        func waitUntilIdle(timeoutSeconds: TimeInterval = 180) async throws {
            let deadline = Date().addingTimeInterval(timeoutSeconds)
            while coordinator.isImporting || coordinator.isRunningWorker(for: projectID) {
                if Date() > deadline {
                    XCTFail("Timed out waiting for ResearchCoordinator worker to finish")
                    return
                }
                try await Task.sleep(nanoseconds: 100_000_000)
            }
        }

        try await waitUntilIdle()
        if let proj = coordinator.projects.first(where: { $0.id == projectID }), proj.state == .queued {
            coordinator.startSelected()
            try await waitUntilIdle()
        }

        let analyzedProject = try XCTUnwrap(coordinator.projects.first(where: { $0.id == projectID }))
        XCTAssertEqual(analyzedProject.state, .completed, "Analysis did not complete: \(analyzedProject.error ?? analyzedProject.stageDetail)")
        XCTAssertNotNil(analyzedProject.facts)

        let projectDir = storeRoot.appendingPathComponent(projectID, isDirectory: true)
        let functionsJSON = projectDir.appendingPathComponent("Analysis/Ghidra/functions.json")
        XCTAssertTrue(FileManager.default.fileExists(atPath: functionsJSON.path))

        // 3. Reconstruct -> build -> auto-repair -> bounded differential verification -> standalone ZIP
        let specs: [BehaviorTestSpec] = [
            .init(arguments: []),
            .init(
                arguments: ["{{WORK_DIR}}/missing.bin", "{{WORK_DIR}}/out.txt"],
                environment: ["LEDGER_TAG": "ERR"]
            ),
            .init(
                arguments: ["{{WORK_DIR}}/in1.bin", "{{WORK_DIR}}/out1.txt"],
                stdin: "alpha-stdin",
                environment: ["LEDGER_TAG": "ALPHA"],
                inputFiles: ["in1.bin": Data("payload-one-12345".utf8)],
                comparedOutputFiles: ["out1.txt"]
            ),
            .init(
                arguments: ["{{WORK_DIR}}/in2.bin", "{{WORK_DIR}}/out2.txt"],
                stdin: "",
                environment: ["LEDGER_TAG": "BETA"],
                inputFiles: ["in2.bin": Data("payload-two-67890".utf8)],
                comparedOutputFiles: ["out2.txt"]
            ),
        ]

        let (report, recoveredZIPURL) = try await coordinator.generateAndBuildRecoveredProject(
            projectID: projectID,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )

        XCTAssertTrue(report.buildSucceeded, "Recovered build failed: \(report.notes)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "Behavior verification failed: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, 4)
        XCTAssertTrue(report.behaviorCases.allSatisfy(\.matched))
        XCTAssertTrue(FileManager.default.fileExists(atPath: recoveredZIPURL.path))

        // 4. Verify GUI workspace tree + inspector + end-to-end provenance chain
        let updatedProject = try XCTUnwrap(coordinator.projects.first(where: { $0.id == projectID }))
        let recoveredDir = projectDir.appendingPathComponent("Analysis/RecoveredProject", isDirectory: true)
        let tree = try WorkspaceFileTreeLoader.load(
            sourcePath: updatedProject.sourcePath,
            originalName: updatedProject.originalName,
            projectName: updatedProject.name,
            recoveredProjectDirectory: recoveredDir
        )
        XCTAssertNotNil(tree.recoveredSourceNode())

        switch coordinator.inspectRecoveredProjectReport(projectID: projectID) {
        case .loaded(let inspectedReport, let inspectedZIP, let warning):
            XCTAssertEqual(inspectedReport.status, .behaviorVerifiedBounded)
            XCTAssertEqual(inspectedZIP?.path, recoveredZIPURL.path)
            XCTAssertNil(warning)
        default:
            XCTFail("Expected .loaded with no integrity warning")
        }

        let receipt = try XCTUnwrap(coordinator.loadRecoveredProjectProvenance(projectID: projectID))
        let reconEvidence = try XCTUnwrap(updatedProject.evidence.first { $0.id == receipt.evidenceID })
        XCTAssertEqual(reconEvidence.kind, .verified)
        let provenanceCheck = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: report,
            receipt: receipt,
            evidence: reconEvidence,
            zipURL: recoveredZIPURL,
            ghidraAnalysisURL: functionsJSON
        )
        XCTAssertTrue(provenanceCheck.verified, "Provenance chain failed: \(provenanceCheck.failures)")

        // 5. Restart SQLite ProjectStore + ResearchCoordinator and verify persisted state
        let reloadedStore = ProjectStore(root: storeRoot)
        defer { try? reloadedStore.close() }
        let reloadedCoordinator = ResearchCoordinator(store: reloadedStore)
        let reloadedProject = try XCTUnwrap(reloadedCoordinator.projects.first(where: { $0.id == projectID }))
        XCTAssertEqual(reloadedProject.state, .completed)
        XCTAssertTrue(reloadedProject.evidence.contains { $0.id == receipt.evidenceID && $0.kind == .verified })
        if case .loaded(_, let zip, let warning) = reloadedCoordinator.inspectRecoveredProjectReport(projectID: projectID) {
            XCTAssertEqual(zip?.path, recoveredZIPURL.path)
            XCTAssertNil(warning)
        } else {
            XCTFail("Reloaded coordinator failed to inspect recovered project")
        }

        // 6. Clean-room unpack of standalone recovered ZIP -> make + cmake + tests/verify_behavior.sh
        let unzipTest = try ProcessRunner.run("/usr/bin/unzip", ["-t", recoveredZIPURL.path], timeout: 30)
        XCTAssertEqual(unzipTest.status, 0, unzipTest.stderr)

        let cleanRoom = scratch.appendingPathComponent("CleanRoomUnpack", isDirectory: true)
        try FileManager.default.createDirectory(at: cleanRoom, withIntermediateDirectories: true)
        let unpack = try ProcessRunner.run("/usr/bin/unzip", ["-q", recoveredZIPURL.path, "-d", cleanRoom.path], timeout: 30)
        XCTAssertEqual(unpack.status, 0, unpack.stderr)

        let unpackedProject = cleanRoom.appendingPathComponent("RecoveredProject", isDirectory: true)
        let makeRun = try ProcessRunner.run("/usr/bin/make", ["-C", unpackedProject.path], timeout: 60)
        XCTAssertEqual(makeRun.status, 0, "Clean-room make failed: \(makeRun.stderr)")

        let cmakeConfig = try ProcessRunner.run(
            "/usr/bin/env",
            ["cmake", "-S", unpackedProject.path, "-B", unpackedProject.appendingPathComponent("cmake-build").path],
            timeout: 60
        )
        XCTAssertEqual(cmakeConfig.status, 0, "Clean-room cmake configure failed: \(cmakeConfig.stderr)")
        let cmakeBuild = try ProcessRunner.run(
            "/usr/bin/env",
            ["cmake", "--build", unpackedProject.appendingPathComponent("cmake-build").path],
            timeout: 60
        )
        XCTAssertEqual(cmakeBuild.status, 0, "Clean-room cmake build failed: \(cmakeBuild.stderr)")

        let verifyScript = try ProcessRunner.run(
            "/bin/bash",
            [unpackedProject.appendingPathComponent("tests/verify_behavior.sh").path],
            timeout: 60
        )
        XCTAssertEqual(verifyScript.status, 0, "Clean-room verify_behavior.sh failed: \(verifyScript.stdout)\n\(verifyScript.stderr)")

        // 7. Full research ZIP export via coordinator.exportSelected + verify binary exclusion
        let researchZIP = await reloadedCoordinator.exportSelected(projectID: projectID)
        let researchZIPURL = try XCTUnwrap(researchZIP, "exportSelected failed: \(reloadedCoordinator.errorMessage ?? "unknown")")
        XCTAssertTrue(FileManager.default.fileExists(atPath: researchZIPURL.path))
        let researchUnzipTest = try ProcessRunner.run("/usr/bin/unzip", ["-t", researchZIPURL.path], timeout: 30)
        XCTAssertEqual(researchUnzipTest.status, 0, researchUnzipTest.stderr)
        let researchList = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", researchZIPURL.path], timeout: 30)
        XCTAssertEqual(researchList.status, 0)
        let entries = researchList.stdout.split(separator: "\n").map(String.init)
        XCTAssertFalse(entries.contains { $0 == "e2e_ledger" || $0.hasSuffix("/e2e_ledger") }, "Original binary must not be included in research ZIP")
    }
}
