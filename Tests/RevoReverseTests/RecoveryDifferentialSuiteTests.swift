import Foundation
import XCTest
@testable import RevoReverse

final class RecoveryDifferentialSuiteTests: XCTestCase {

    /// Builds a real ARM64 binary + matching multi-module candidate project covering:
    /// - signed integer boundary/overflow semantics
    /// - IEEE-754 floating-point accumulation
    /// - memory aliasing (aliased vs non-aliased buffers)
    /// - function pointer callbacks
    /// - isolated file side-effects in `{{WORK_DIR}}`
    private func makeRealMultiModuleHarness(
        optimization: String,
        injectCoreBug: Bool = false,
        in dir: URL
    ) throws -> (originalBinary: URL, facts: FileFacts, project: GeneratedSourceProject) {
        let origDir = dir.appendingPathComponent("orig_\(optimization.replacingOccurrences(of: "-", with: ""))", isDirectory: true)
        let projDir = dir.appendingPathComponent("proj_\(optimization.replacingOccurrences(of: "-", with: ""))", isDirectory: true)
        let srcDir = projDir.appendingPathComponent("src", isDirectory: true)
        try FileManager.default.createDirectory(at: origDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: srcDir, withIntermediateDirectories: true)

        let headerSource = """
        #ifndef RECOVERED_H
        #define RECOVERED_H
        #include <stdint.h>
        #include <stddef.h>

        typedef int32_t (*transform_cb_t)(int32_t);
        int32_t signed_wrap_mix(int32_t a, int32_t b);
        double fp_weighted_sum(const double *vals, size_t n);
        void alias_accumulate(int32_t *dst, const int32_t *src, size_t n, transform_cb_t cb);
        int32_t cb_double_plus_one(int32_t v);
        #endif
        """

        let coreSourceTemplate = """
        #include "recovered.h"
        #include <math.h>

        int32_t signed_wrap_mix(int32_t a, int32_t b) {
            uint32_t ua = (uint32_t)a;
            uint32_t ub = (uint32_t)b;
            uint32_t sum = ua + ub;
            return (int32_t)(sum ^ 0x5Au);
        }

        double fp_weighted_sum(const double *vals, size_t n) {
            double acc = 0.0;
            for (size_t i = 0; i < n; i++) {
                if (isnan(vals[i])) {
                    acc += -1.0;
                } else {
                    acc += vals[i] * (double)(i + 1);
                }
            }
            return acc;
        }

        void alias_accumulate(int32_t *dst, const int32_t *src, size_t n, transform_cb_t cb) {
            for (size_t i = 0; i < n; i++) {
                int32_t v = cb ? cb(src[i]) : src[i];
                dst[i] = dst[i] + v;
            }
        }

        int32_t cb_double_plus_one(int32_t v) {
            return (int32_t)((uint32_t)v * 2u + 1u);
        }
        """

        let mainSource = """
        #include "recovered.h"
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <math.h>

        int main(int argc, char **argv) {
            if (argc < 2) {
                fprintf(stderr, "missing mode\\n");
                return 2;
            }
            if (strcmp(argv[1], "int") == 0 && argc >= 4) {
                int32_t a = (int32_t)strtoll(argv[2], NULL, 10);
                int32_t b = (int32_t)strtoll(argv[3], NULL, 10);
                printf("int=%d\\n", signed_wrap_mix(a, b));
                return 0;
            }
            if (strcmp(argv[1], "fp") == 0 && argc >= 4) {
                double vals[2] = { strtod(argv[2], NULL), strtod(argv[3], NULL) };
                printf("fp=%.4f\\n", fp_weighted_sum(vals, 2));
                return 0;
            }
            if (strcmp(argv[1], "alias") == 0 && argc >= 3) {
                int32_t seed = (int32_t)strtol(argv[2], NULL, 10);
                int32_t buf[3] = { seed, seed + 1, seed + 2 };
                // Intentionally pass aliased dst == src with callback
                alias_accumulate(buf, buf, 3, cb_double_plus_one);
                printf("alias=%d,%d,%d\\n", buf[0], buf[1], buf[2]);
                return 0;
            }
            if (strcmp(argv[1], "file") == 0 && argc >= 4) {
                FILE *in = fopen(argv[2], "rb");
                if (!in) return 4;
                char line[128] = {0};
                size_t got = fread(line, 1, sizeof(line) - 1, in);
                fclose(in);
                FILE *out = fopen(argv[3], "wb");
                if (!out) return 5;
                fprintf(out, "len=%zu:%s", got, line);
                fclose(out);
                printf("file_ok=%zu\\n", got);
                return 0;
            }
            return 1;
        }
        """

        // Compile real original ARM64 binary
        let origH = origDir.appendingPathComponent("recovered.h")
        let origCore = origDir.appendingPathComponent("core.c")
        let origMain = origDir.appendingPathComponent("main.c")
        let origBin = origDir.appendingPathComponent("orig_bin")
        try headerSource.write(to: origH, atomically: true, encoding: .utf8)
        try coreSourceTemplate.write(to: origCore, atomically: true, encoding: .utf8)
        try mainSource.write(to: origMain, atomically: true, encoding: .utf8)

        let compileRes = try ProcessRunner.run("/usr/bin/clang", [
            "-arch", "arm64", optimization, "-I", origDir.path,
            origCore.path, origMain.path, "-lm", "-o", origBin.path,
        ], timeout: 30)
        XCTAssertEqual(compileRes.status, 0, "clang failed: \(compileRes.stderr)")

        let facts = try StaticAnalyzer.inspect(origBin)

        // Create candidate project
        let projH = srcDir.appendingPathComponent("recovered.h")
        let projCore = srcDir.appendingPathComponent("core.c")
        let projMain = srcDir.appendingPathComponent("main.c")
        let makefile = projDir.appendingPathComponent("Makefile")
        let cmake = projDir.appendingPathComponent("CMakeLists.txt")
        let reportURL = projDir.appendingPathComponent("reconstruction.json")

        let candidateCore = injectCoreBug
            ? coreSourceTemplate.replacingOccurrences(of: "return (int32_t)(sum ^ 0x5Au);", with: "return (int32_t)(sum ^ 0x5Bu);")
            : coreSourceTemplate

        try headerSource.write(to: projH, atomically: true, encoding: .utf8)
        try candidateCore.write(to: projCore, atomically: true, encoding: .utf8)
        try mainSource.write(to: projMain, atomically: true, encoding: .utf8)
        try """
        all: build/rebuilt

        build/rebuilt: src/core.c src/main.c src/recovered.h
        \t@mkdir -p build
        \t/usr/bin/clang -arch arm64 \(optimization) -I src src/core.c src/main.c -lm -o build/rebuilt
        """.write(to: makefile, atomically: true, encoding: .utf8)
        try "cmake_minimum_required(VERSION 3.16)\nproject(recovered C)\n".write(to: cmake, atomically: true, encoding: .utf8)
        try "{}".write(to: reportURL, atomically: true, encoding: .utf8)

        let project = GeneratedSourceProject(
            rootDirectory: projDir,
            makefileURL: makefile,
            cmakeURL: cmake,
            headerURL: projH,
            implementationURL: projCore,
            mainURL: projMain,
            reportURL: reportURL,
            recoveredFunctions: ["signed_wrap_mix", "fp_weighted_sum", "alias_accumulate", "cb_double_plus_one", "main"],
            skippedFunctions: ["__mh_execute_header"]
        )
        return (origBin, facts, project)
    }

    func testRealBuildDifferentialSuiteAcrossO0O2O3CoversOverflowFloatAliasingCallbackAndFiles() throws {
        let specs: [BehaviorTestSpec] = [
            BehaviorTestSpec(arguments: []),                                    // missing mode -> exit 2
            BehaviorTestSpec(arguments: ["int", "2147483647", "1"]),            // INT32_MAX signed wrap
            BehaviorTestSpec(arguments: ["int", "-2147483648", "-1"]),          // INT32_MIN underflow wrap
            BehaviorTestSpec(arguments: ["fp", "1.25", "2.5"]),                 // IEEE-754 weighted sum
            BehaviorTestSpec(arguments: ["fp", "nan", "3.0"]),                  // NaN edge handling
            BehaviorTestSpec(arguments: ["alias", "10"]),                       // aliased buffer + callback
            BehaviorTestSpec(
                arguments: ["file", "{{WORK_DIR}}/in.txt", "{{WORK_DIR}}/out.txt"],
                inputFiles: ["in.txt": Data("hello-diff".utf8)],
                comparedOutputFiles: ["out.txt"]
            ),
        ]

        for opt in ["-O0", "-O2", "-O3"] {
            let tmp = FileManager.default.temporaryDirectory
                .appendingPathComponent("revo-diff-suite-\(opt)-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: tmp) }

            let (origBin, facts, project) = try makeRealMultiModuleHarness(optimization: opt, in: tmp)
            let result = try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
                project: project,
                projectName: "Suite_\(opt)",
                facts: facts,
                originalBinaryURL: origBin,
                testSpecs: specs,
                executionAuthorized: true,
                inputBoundarySummary: "opt=\(opt), 7 finite cases (int overflow, fp/NaN, aliased callback, isolated file I/O)"
            )

            XCTAssertTrue(result.buildSucceeded, "Build failed for \(opt)")
            XCTAssertTrue(result.differentialPassed, "Differential failed for \(opt): \(result.counterexamples)")
            XCTAssertEqual(result.verdict, .matched)
            XCTAssertEqual(result.coverage.passedCases, specs.count)
            XCTAssertTrue(result.skippedFunctions.contains("__mh_execute_header"))
            XCTAssertTrue(result.unknowns.contains(where: { $0.category == .skippedFunction }))
            XCTAssertTrue(result.unknowns.contains(where: { $0.category == .untestedBranchOrState }))

            // Verify E03 specification draft & hash-bound evidence bundle export
            let specDraft = WorkbenchRecoveryVerificationService.buildProgramSpecificationDraft(
                projectName: "Suite_\(opt)",
                facts: facts,
                verificationResult: result
            )
            XCTAssertFalse(specDraft.observedFacts.isEmpty)
            XCTAssertEqual(specDraft.boundedVerifiedBehaviors.count, specs.count)
            XCTAssertFalse(specDraft.unknownsAndConflicts.isEmpty)

            let bundleDir = tmp.appendingPathComponent("evidence", isDirectory: true)
            let manifest = try WorkbenchRecoveryVerificationService.exportEvidenceBundle(
                result: result,
                to: bundleDir,
                specificationDraft: specDraft
            )
            XCTAssertNotNil(manifest.fileSHA256s["specification-draft.md"])
            let verifiedManifest = try WorkbenchRecoveryVerificationService.verifyEvidenceBundle(at: bundleDir)
            XCTAssertEqual(verifiedManifest.fileSHA256s, manifest.fileSHA256s)
        }
    }

    func testCounterexampleDrivenRepairRevertsRegressionAndConvergesOnValidFix() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("revo-repair-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let (origBin, facts, project) = try makeRealMultiModuleHarness(
            optimization: "-O2",
            injectCoreBug: true,
            in: tmp
        )
        let specs = [
            BehaviorTestSpec(arguments: ["int", "2147483647", "1"]),
            BehaviorTestSpec(arguments: ["alias", "5"]),
        ]

        var roundCounter = 0
        let repairReport = try WorkbenchRecoveryVerificationService.runCounterexampleDrivenRepair(
            project: project,
            projectName: "RepairSuite",
            facts: facts,
            originalBinaryURL: origBin,
            testSpecs: specs,
            executionAuthorized: true,
            inputBoundarySummary: "int wrap + aliased callback",
            maxRepairRounds: 3
        ) { current in
            roundCounter += 1
            if roundCounter == 1 {
                // Round 1: propose a broken patch that fails to compile -> must auto-revert
                return WorkbenchProposedPatch(
                    relativeFilePath: "src/core.c",
                    targetSubstring: "return (int32_t)(sum ^ 0x5Bu);",
                    replacement: "return SYNTAX_ERROR_BROKEN((;",
                    origin: .aiProposal,
                    rationale: "Simulated broken patch to verify auto-rollback"
                )
            } else {
                // Round 2: propose the valid fix driven by the counterexample
                XCTAssertFalse(current.counterexamples.isEmpty)
                return WorkbenchProposedPatch(
                    relativeFilePath: "src/core.c",
                    targetSubstring: "return (int32_t)(sum ^ 0x5Bu);",
                    replacement: "return (int32_t)(sum ^ 0x5Au);",
                    origin: .userManualEdit,
                    rationale: "Fix XOR constant mismatch observed in counterexample"
                )
            }
        }

        XCTAssertEqual(repairReport.initialResult.verdict, .mismatched)
        XCTAssertEqual(repairReport.initialResult.counterexamples.count, 1)
        XCTAssertEqual(repairReport.attempts.count, 2)
        XCTAssertTrue(repairReport.attempts[0].revertedDueToRegression)
        XCTAssertFalse(repairReport.attempts[0].buildSucceeded)
        XCTAssertFalse(repairReport.attempts[1].revertedDueToRegression)
        XCTAssertTrue(repairReport.attempts[1].buildSucceeded)
        XCTAssertTrue(repairReport.converged)
        XCTAssertEqual(repairReport.finalResult.verdict, .matched)
        XCTAssertTrue(repairReport.finalResult.counterexamples.isEmpty)
    }
}
