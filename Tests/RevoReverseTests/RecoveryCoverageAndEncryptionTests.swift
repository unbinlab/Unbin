import Foundation
import XCTest
@testable import RevoReverse

final class RecoveryCoverageAndEncryptionTests: XCTestCase {

    private func makeTempDir(_ prefix: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func compileOwnedARM64Fixture(source: String, in dir: URL, name: String = "fixture") throws -> URL {
        let cURL = dir.appendingPathComponent("\(name).c")
        let binURL = dir.appendingPathComponent(name)
        try source.write(to: cURL, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/clang", ["-O0", cURL.path, "-o", binURL.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, "clang failed: \(compile.stderr)")
        return binURL
    }

    private func makeFacts(name: String, sha256: String, encrypted: Bool?) -> FileFacts {
        FileFacts(
            name: name,
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 4096,
            sha256: sha256,
            imageUUID: "TEST-UUID-215",
            entryFileOffset: 0x1000,
            encrypted: encrypted,
            dependencies: ["/usr/lib/libSystem.B.dylib"],
            resources: [],
            symbols: ["_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: encrypted == true ? ["Mach-O cryptid=1 detected"] : []
        )
    }

    private func makeFn(
        name: String,
        address: String,
        signature: String,
        bodyBytes: Int64 = 32,
        thunk: Bool = false,
        status: String = "decompiled",
        pseudocode: String
    ) -> GhidraFunction {
        GhidraFunction(
            name: name,
            entryAddress: address,
            imageRelativeOffset: "0x1000",
            signature: signature,
            bodyBytes: bodyBytes,
            thunk: thunk,
            decompilationStatus: status,
            calledAddresses: [],
            pseudocode: pseudocode
        )
    }

    private func makeAnalysis(program: String, sha256: String, functions: [GhidraFunction]) -> GhidraResult {
        GhidraResult(
            schemaVersion: 1,
            program: program,
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: functions,
            sha256: sha256
        )
    }

    /// 1. Legitimate unencrypted owned ARM64 fixture with 100% user-function recovery
    ///    (system stubs excluded separately) -> Build Verified / Behavior Verified (Bounded).
    func testUnencryptedOwnedFixtureFullRecoveryAchievesBuildAndBehaviorVerified() throws {
        let dir = try makeTempDir("UnbinTask215-Full")
        defer { try? FileManager.default.removeItem(at: dir) }

        let binURL = try compileOwnedARM64Fixture(source: """
        #include <stdio.h>
        #include <stdlib.h>
        int add_pair(int a, int b) { return a + b; }
        int main(int argc, char **argv) {
            int x = argc > 1 ? atoi(argv[1]) : 3;
            int y = argc > 2 ? atoi(argv[2]) : 4;
            printf("%d\\n", add_pair(x, y));
            return 0;
        }
        """, in: dir)

        let facts = try StaticAnalyzer.inspect(binURL)
        XCTAssertNotEqual(facts.encrypted, true, "Owned clang fixture must be unencrypted")

        let analysis = makeAnalysis(
            program: binURL.lastPathComponent,
            sha256: facts.sha256,
            functions: [
                makeFn(
                    name: "_add_pair",
                    address: "100003f00",
                    signature: "int _add_pair(int a, int b)",
                    bodyBytes: 24,
                    pseudocode: "int _add_pair(int a, int b) { return a + b; }"
                ),
                makeFn(
                    name: "_main",
                    address: "100003f40",
                    signature: "int _main(int argc, char **argv)",
                    bodyBytes: 64,
                    pseudocode: """
                    int _main(int argc, char **argv) {
                        int x = (argc > 1) ? _atoi(argv[1]) : 3;
                        int y = (argc > 2) ? _atoi(argv[2]) : 4;
                        _printf("%d\\n", _add_pair(x, y));
                        return 0;
                    }
                    """
                ),
                makeFn(
                    name: "_printf",
                    address: "100003fc0",
                    signature: "int _printf(char *fmt, ...)",
                    bodyBytes: 12,
                    thunk: true,
                    pseudocode: ""
                )
            ]
        )

        let outDir = dir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "owned_full",
            facts: facts,
            analysis: analysis,
            outputDirectory: outDir
        )

        XCTAssertEqual(generated.recoveredFunctions.count, 2)
        XCTAssertEqual(generated.skippedFunctionRecords.count, 1)
        XCTAssertEqual(generated.skippedFunctionRecords.first?.reason, .systemThunkOrStub)
        XCTAssertEqual(generated.coverageSummary?.userFunctionTotal, 2)
        XCTAssertEqual(generated.coverageSummary?.userFunctionCoverage ?? 0, 1.0, accuracy: 0.0001)
        XCTAssertEqual(generated.coverageSummary?.artifactCompleteness, .fullProject)
        XCTAssertEqual(generated.coverageSummary?.encryptedTarget, false)

        // Build-only (unauthorized execution) -> Build Verified
        let buildOnlyReport = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "owned_full",
            facts: facts,
            originalBinaryURL: binURL,
            behaviorTestArguments: [["10", "20"]],
            executionAuthorized: false
        )
        XCTAssertTrue(buildOnlyReport.buildSucceeded)
        XCTAssertEqual(buildOnlyReport.status, .buildVerified)
        XCTAssertEqual(buildOnlyReport.artifactCompleteness, .fullProject)
        XCTAssertFalse(buildOnlyReport.encryptedTarget)

        // Authorized bounded differential -> Behavior Verified (Bounded)
        let verifiedReport = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "owned_full",
            facts: facts,
            originalBinaryURL: binURL,
            behaviorTestArguments: [["10", "20"], ["7", "-2"]],
            executionAuthorized: true
        )
        XCTAssertTrue(verifiedReport.buildSucceeded)
        XCTAssertEqual(verifiedReport.status, .behaviorVerifiedBounded)
        XCTAssertEqual(verifiedReport.artifactCompleteness, .fullProject)
        XCTAssertEqual(verifiedReport.behaviorCases.count, 2)
        XCTAssertTrue(verifiedReport.behaviorCases.allSatisfy(\.matched))
    }

    /// 2. Partial recovery: one user function compiles, but two user functions failed decompilation
    ///    or had fatal Ghidra warnings -> MUST NOT be Build Verified; downgraded to Partially Reconstructed.
    func testPartialRecoveryDowngradesBuildVerifiedToPartiallyReconstructed() throws {
        let dir = try makeTempDir("UnbinTask215-Partial")
        defer { try? FileManager.default.removeItem(at: dir) }

        let facts = makeFacts(name: "partial_sample", sha256: "bbbb2222", encrypted: false)
        let analysis = makeAnalysis(
            program: "partial_sample",
            sha256: facts.sha256,
            functions: [
                makeFn(
                    name: "_main",
                    address: "100001000",
                    signature: "int _main(void)",
                    bodyBytes: 16,
                    pseudocode: "int _main(void) { return 0; }"
                ),
                makeFn(
                    name: "_broken_timeout",
                    address: "100001100",
                    signature: "int _broken_timeout(int x)",
                    bodyBytes: 120,
                    status: "timeout",
                    pseudocode: ""
                ),
                makeFn(
                    name: "_bad_instruction",
                    address: "100001200",
                    signature: "void _bad_instruction(void)",
                    bodyBytes: 64,
                    pseudocode: "void _bad_instruction(void) { /* WARNING: Bad instruction - Truncating control flow here */ halt_baddata(); }"
                ),
                makeFn(
                    name: "__dyld_stub_binder",
                    address: "100001300",
                    signature: "void __dyld_stub_binder(void)",
                    bodyBytes: 8,
                    thunk: true,
                    pseudocode: ""
                )
            ]
        )

        let outDir = dir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "partial_sample",
            facts: facts,
            analysis: analysis,
            outputDirectory: outDir
        )

        XCTAssertEqual(generated.recoveredFunctions, ["_main"])
        let reasons = Set(generated.skippedFunctionRecords.map(\.reason))
        XCTAssertTrue(reasons.contains(.decompilationFailed))
        XCTAssertTrue(reasons.contains(.fatalDecompilerWarning))
        XCTAssertTrue(reasons.contains(.systemThunkOrStub))
        XCTAssertEqual(generated.coverageSummary?.userFunctionTotal, 3)
        XCTAssertEqual(generated.coverageSummary?.decompilationFailedCount, 1)
        XCTAssertEqual(generated.coverageSummary?.fatalDecompilerWarningCount, 1)
        XCTAssertEqual(generated.coverageSummary?.systemThunkOrStubCount, 1)
        XCTAssertEqual(generated.coverageSummary?.artifactCompleteness, .partialRecovery)

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "partial_sample",
            facts: facts,
            originalBinaryURL: nil,
            executionAuthorized: false
        )

        XCTAssertTrue(report.buildSucceeded, "Recovered subset should still compile")
        XCTAssertEqual(report.status, .partiallyReconstructed, "Low/partial user recovery must NOT be masked as Build Verified")
        XCTAssertEqual(report.artifactCompleteness, .partialRecovery)
        XCTAssertTrue(report.notes.contains(where: { $0.contains("Partial recovery coverage") }))
    }

    /// 3. Zero recovered user functions (even if stub main.c compiles) -> Research Only, NOT Build Verified.
    func testZeroRecoveredFunctionsCannotBeBuildVerified() throws {
        let dir = try makeTempDir("UnbinTask215-Zero")
        defer { try? FileManager.default.removeItem(at: dir) }

        let facts = makeFacts(name: "zero_recovered", sha256: "cccc3333", encrypted: false)
        let analysis = makeAnalysis(
            program: "zero_recovered",
            sha256: facts.sha256,
            functions: [
                makeFn(
                    name: "_secret_fn",
                    address: "100001000",
                    signature: "int _secret_fn(void)",
                    bodyBytes: 40,
                    status: "failed",
                    pseudocode: ""
                )
            ]
        )

        let outDir = dir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "zero_recovered",
            facts: facts,
            analysis: analysis,
            outputDirectory: outDir
        )

        XCTAssertTrue(generated.recoveredFunctions.isEmpty)
        XCTAssertEqual(generated.coverageSummary?.artifactCompleteness, .staticInvestigationOnly)

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "zero_recovered",
            facts: facts,
            originalBinaryURL: nil,
            executionAuthorized: false
        )

        XCTAssertEqual(report.status, .researchOnly, "0 recovered functions must never be Build Verified")
        XCTAssertEqual(report.artifactCompleteness, .staticInvestigationOnly)
    }

    /// 4. Negative encryption detection (cryptid=1): suppresses all candidate recovery,
    ///    classifies functions as encryptedUnreadable, blocks Build Verified / Behavior Verified,
    ///    and explicitly marks README.md + reconstruction.json as Research Only / static_investigation_only.
    func testEncryptedTargetSuppressesBuildVerifiedAndMarksEncryptedUnreadable() throws {
        let dir = try makeTempDir("UnbinTask215-Encrypted")
        defer { try? FileManager.default.removeItem(at: dir) }

        let facts = makeFacts(name: "encrypted_app", sha256: "dddd4444", encrypted: true)
        XCTAssertNotNil(GhidraQualityAssessment.encryptedImageBlockReason(facts))

        let analysis = makeAnalysis(
            program: "encrypted_app",
            sha256: facts.sha256,
            functions: [
                makeFn(
                    name: "_main",
                    address: "100001000",
                    signature: "int _main(void)",
                    bodyBytes: 32,
                    pseudocode: "int _main(void) { return 0; }"
                ),
                makeFn(
                    name: "_objc_msgSend",
                    address: "100001080",
                    signature: "void _objc_msgSend(void)",
                    bodyBytes: 8,
                    thunk: true,
                    pseudocode: ""
                )
            ]
        )

        let outDir = dir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "encrypted_app",
            facts: facts,
            analysis: analysis,
            outputDirectory: outDir
        )

        XCTAssertTrue(generated.recoveredFunctions.isEmpty, "Encrypted target must not emit recovered user functions")
        XCTAssertEqual(generated.coverageSummary?.encryptedTarget, true)
        XCTAssertEqual(generated.coverageSummary?.encryptedUnreadableCount, 1)
        XCTAssertEqual(generated.coverageSummary?.systemThunkOrStubCount, 1)
        XCTAssertEqual(generated.coverageSummary?.artifactCompleteness, .staticInvestigationOnly)
        XCTAssertTrue(generated.skippedFunctionRecords.contains(where: { $0.name == "_main" && $0.reason == .encryptedUnreadable }))

        let readme = try String(contentsOf: outDir.appendingPathComponent("README.md"), encoding: .utf8)
        XCTAssertTrue(readme.contains("ENCRYPTED (cryptid=1"))
        XCTAssertTrue(readme.contains("static_investigation_only"))

        // Even if executionAuthorized is true, encrypted target must stay Research Only and run 0 behavior cases
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "encrypted_app",
            facts: facts,
            originalBinaryURL: nil,
            behaviorTestArguments: [[]],
            executionAuthorized: true
        )

        XCTAssertEqual(report.status, .researchOnly)
        XCTAssertTrue(report.encryptedTarget)
        XCTAssertEqual(report.artifactCompleteness, .staticInvestigationOnly)
        XCTAssertTrue(report.behaviorCases.isEmpty)
        XCTAssertTrue(report.notes.contains(where: { $0.contains("Encrypted Mach-O target") }))

        // Verify JSON round-trip preserves all new fields
        let decoded = try JSONDecoder.revo.decode(ReconstructionBuildReport.self, from: Data(contentsOf: generated.reportURL))
        XCTAssertEqual(decoded.status, .researchOnly)
        XCTAssertTrue(decoded.encryptedTarget)
        XCTAssertEqual(decoded.artifactCompleteness, .staticInvestigationOnly)
        XCTAssertEqual(decoded.coverageSummary?.encryptedUnreadableCount, 1)
        XCTAssertEqual(decoded.skippedFunctionRecords.count, 2)
    }
}
