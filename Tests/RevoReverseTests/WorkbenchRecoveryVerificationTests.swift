import Foundation
import XCTest
@testable import RevoReverse

final class WorkbenchRecoveryVerificationTests: XCTestCase {

    private func requireGhidraOrSkip() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run real Ghidra 12.2 recovery & differential verification tests.")
        }
    }

    private func compileMultiFileFixture(optimization: String, in dir: URL) throws -> URL {
        let helperC = dir.appendingPathComponent("helper.c")
        let mainC = dir.appendingPathComponent("main.c")
        let binary = dir.appendingPathComponent("fixture_\(optimization.replacingOccurrences(of: "-", with: ""))")

        try """
        #include <stdint.h>

        __attribute__((noinline))
        int32_t classify_value(int32_t x, int32_t bias) {
            if (x == 0) {
                return bias;
            } else if (x < 0) {
                return -10 - bias;
            } else if (x == 2147483647) {
                return 777 + bias;
            } else if (x > 100) {
                return (x % 97) + 100 + bias;
            }
            return x * 2 + bias;
        }
        """.write(to: helperC, atomically: true, encoding: .utf8)

        try """
        #include <stdio.h>
        #include <stdlib.h>
        #include <stdint.h>

        int32_t classify_value(int32_t x, int32_t bias);

        int main(int argc, char **argv) {
            if (argc < 2) {
                puts("usage");
                return 2;
            }
            int32_t x = (int32_t)strtol(argv[1], NULL, 10);
            int32_t out = classify_value(x, argc);
            printf("in=%d res=%d\\n", x, out);
            return out < 0 ? 3 : 0;
        }
        """.write(to: mainC, atomically: true, encoding: .utf8)

        let res = try ProcessRunner.run("/usr/bin/clang", [
            "-arch", "arm64", optimization,
            helperC.path, mainC.path,
            "-o", binary.path
        ], timeout: 30)
        XCTAssertEqual(res.status, 0, "clang failed: \(res.stderr)")
        return binary
    }

    func testAuthorizationAndEncryptionFailClosedBeforeExecution() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("wb-auth-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let dummyBin = tmp.appendingPathComponent("dummy")
        try Data("macho".utf8).write(to: dummyBin)
        let project = GeneratedSourceProject(
            rootDirectory: tmp,
            makefileURL: tmp.appendingPathComponent("Makefile"),
            cmakeURL: tmp.appendingPathComponent("CMakeLists.txt"),
            headerURL: tmp.appendingPathComponent("recovered.h"),
            implementationURL: tmp.appendingPathComponent("core.c"),
            mainURL: tmp.appendingPathComponent("main.c"),
            reportURL: tmp.appendingPathComponent("reconstruction.json"),
            recoveredFunctions: [],
            skippedFunctions: []
        )
        let plainFacts = FileFacts(
            name: "dummy",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 5,
            sha256: "abc",
            executableSHA256: "abc",
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: [],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let encryptedFacts = FileFacts(
            name: "dummy",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 5,
            sha256: "abc",
            executableSHA256: "abc",
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: true,
            dependencies: [],
            resources: [],
            symbols: [],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let specs = [BehaviorTestSpec(arguments: ["1"])]

        XCTAssertThrowsError(
            try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
                project: project,
                projectName: "dummy",
                facts: plainFacts,
                originalBinaryURL: dummyBin,
                testSpecs: specs,
                executionAuthorized: false,
                inputBoundarySummary: "x in {1}"
            )
        ) { error in
            XCTAssertEqual(error as? WorkbenchRecoveryVerificationError, .executionNotAuthorized)
        }

        XCTAssertThrowsError(
            try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
                project: project,
                projectName: "dummy",
                facts: encryptedFacts,
                originalBinaryURL: dummyBin,
                testSpecs: specs,
                executionAuthorized: true,
                inputBoundarySummary: "x in {1}"
            )
        ) { error in
            XCTAssertEqual(error as? WorkbenchRecoveryVerificationError, .encryptedTargetRefused)
        }
    }

    func testMultiFileO0AndO2RecoveryDifferentialCounterexampleRollbackAndEvidenceBundle() async throws {
        try requireGhidraOrSkip()

        for opt in ["-O0", "-O2"] {
            let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("wb-diff-\(opt)-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: tmp) }

            let binaryURL = try compileMultiFileFixture(optimization: opt, in: tmp)
            let facts = try StaticAnalyzer.inspect(binaryURL)
            let ghidraOutDir = tmp.appendingPathComponent("ghidra", isDirectory: true)
            let ghidraResult = try GhidraAdapter.analyze(
                binaryURL,
                outputDirectory: ghidraOutDir
            )

            let projectDir = tmp.appendingPathComponent("recovered", isDirectory: true)
            let generated = try SourceProjectGenerator.generate(
                projectName: "MultiFile_\(opt)",
                facts: facts,
                analysis: ghidraResult,
                outputDirectory: projectDir,
                sourceBinaryURL: binaryURL
            )

            // 1. Build layered provenance (Ghidra original vs machine candidate vs AI proposal vs manual edit)
            let targetFn = try XCTUnwrap(
                ghidraResult.functions.first(where: { $0.name.contains("classify_value") })
                    ?? ghidraResult.functions.first(where: { $0.name.contains("main") })
            )
            let coreRelative = "src/core.c"
            let coreContent = try String(contentsOf: generated.implementationURL, encoding: .utf8)
            let aiProposal = WorkbenchReviewProposal(
                projectID: "proj-\(opt)",
                targetAddress: targetFn.entryAddress,
                kind: .polishPseudocode,
                origin: .aiSuggested,
                modelName: "offline-test-model",
                rationale: "Improve readability without claiming equivalence",
                originalValue: targetFn.pseudocode,
                proposedValue: "// AI polish suggestion (Inferred)\n" + targetFn.pseudocode,
                status: .pendingReview
            )
            let provenance = WorkbenchRecoveryVerificationService.buildProvenanceComparison(
                function: targetFn,
                candidateRelativePath: coreRelative,
                candidateContent: coreContent,
                proposals: [aiProposal]
            )
            let layerKinds: [WorkbenchSourceLayerKind] = provenance.layers.map(\.layer)
            XCTAssertEqual(layerKinds, [.ghidraOriginal, .machineCandidate, .aiProposal])
            XCTAssertEqual(provenance.layers.last?.evidenceLevel, .inferred)
            XCTAssertFalse(provenance.nonEquivalenceNotice.isEmpty)

            // 2. Authorized controlled differential verification across branches & integer boundaries
            let specs: [BehaviorTestSpec] = [
                BehaviorTestSpec(arguments: []),                  // usage stderr + exit 2
                BehaviorTestSpec(arguments: ["0"]),               // zero branch
                BehaviorTestSpec(arguments: ["-5"]),              // negative branch + exit 3
                BehaviorTestSpec(arguments: ["42"]),              // normal branch
                BehaviorTestSpec(arguments: ["250"]),             // > 100 branch
                BehaviorTestSpec(arguments: ["2147483647"]),      // INT32_MAX boundary
            ]

            let passResult = try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
                project: generated,
                projectName: "MultiFile_\(opt)",
                facts: facts,
                originalBinaryURL: binaryURL,
                testSpecs: specs,
                executionAuthorized: true,
                inputBoundarySummary: "argc in {1,2}, argv[1] in {0, -5, 42, 250, INT32_MAX}",
                ghidraAnalysisSHA256: ghidraResult.sha256,
                provenance: [provenance]
            )
            XCTAssertTrue(passResult.buildSucceeded, "Build failed for \(opt): \(passResult.buildReport.repairAttempts.last?.diagnostics ?? "")")
            XCTAssertTrue(passResult.differentialPassed, "Expected differential pass for \(opt), counterexamples: \(passResult.counterexamples)")
            XCTAssertTrue(passResult.counterexamples.isEmpty)
            XCTAssertEqual(passResult.coverage.passedCases, specs.count)

            // 3. Deliberately inject a behavioral bug into src/main.c -> must be caught with reproducible counterexample
            let mainContent = try String(contentsOf: generated.mainURL, encoding: .utf8)
            let needle = "return "
            XCTAssertTrue(mainContent.contains(needle))
            var bugPatch = try WorkbenchRecoveryVerificationService.applyCandidatePatch(
                in: generated,
                relativeFilePath: "src/main.c",
                targetSubstring: needle,
                replacement: "printf(\"INJECTED_BUG\\n\"); return ",
                origin: .userManualEdit,
                rationale: "Deliberate behavioral regression injection for differential detection test"
            )
            XCTAssertNotEqual(bugPatch.originalSHA256, bugPatch.patchedSHA256)

            let failResult = try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
                project: generated,
                projectName: "MultiFile_\(opt)",
                facts: facts,
                originalBinaryURL: binaryURL,
                testSpecs: specs,
                executionAuthorized: true,
                inputBoundarySummary: "argc in {1,2}, argv[1] in {0, -5, 42, 250, INT32_MAX}",
                ghidraAnalysisSHA256: ghidraResult.sha256,
                provenance: [provenance],
                appliedPatches: [bugPatch]
            )
            XCTAssertTrue(failResult.buildSucceeded)
            XCTAssertFalse(failResult.differentialPassed, "Deliberate bug must be caught by differential verification")
            let firstCounterexample = try XCTUnwrap(failResult.counterexamples.first)
            XCTAssertTrue(firstCounterexample.mismatchReasons.contains(where: { $0.contains("stdout") }))
            XCTAssertTrue(firstCounterexample.reproducerCommand.contains(binaryURL.path))

            // 4. Export SHA-256 evidence bundle & verify tamper rejection
            let bundleDir = tmp.appendingPathComponent("evidence-bundle", isDirectory: true)
            let manifest = try WorkbenchRecoveryVerificationService.exportEvidenceBundle(result: failResult, to: bundleDir)
            XCTAssertFalse(manifest.differentialPassed)
            XCTAssertEqual(manifest.counterexampleCount, failResult.counterexamples.count)
            let verifiedManifest = try WorkbenchRecoveryVerificationService.verifyEvidenceBundle(at: bundleDir)
            XCTAssertEqual(verifiedManifest, manifest)

            // Tamper with counterexamples.json -> fail-closed rejection
            let cxURL = bundleDir.appendingPathComponent("counterexamples.json")
            try Data("[]".utf8).write(to: cxURL)
            XCTAssertThrowsError(try WorkbenchRecoveryVerificationService.verifyEvidenceBundle(at: bundleDir))

            // 5. Revert the buggy patch -> differential verification must recover to PASS
            try WorkbenchRecoveryVerificationService.revertCandidatePatch(in: generated, record: &bugPatch)
            XCTAssertNotNil(bugPatch.revertedAt)

            let recoveredResult = try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
                project: generated,
                projectName: "MultiFile_\(opt)",
                facts: facts,
                originalBinaryURL: binaryURL,
                testSpecs: specs,
                executionAuthorized: true,
                inputBoundarySummary: "argc in {1,2}, argv[1] in {0, -5, 42, 250, INT32_MAX}",
                ghidraAnalysisSHA256: ghidraResult.sha256,
                provenance: [provenance],
                appliedPatches: [bugPatch]
            )
            XCTAssertTrue(recoveredResult.buildSucceeded)
            XCTAssertTrue(recoveredResult.differentialPassed, "Reverted candidate must recover to PASS")
            XCTAssertTrue(recoveredResult.counterexamples.isEmpty)
        }
    }
}
