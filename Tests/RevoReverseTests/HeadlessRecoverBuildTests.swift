import Foundation
import XCTest
@testable import RevoReverse

final class HeadlessRecoverBuildTests: XCTestCase {
    func testHeadlessRecoverBuildSucceedsWithOwnedFixtureAndPreExportedGhidra() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-headless-rb-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let srcURL = tmpDir.appendingPathComponent("demo.c")
        let binURL = tmpDir.appendingPathComponent("demo")
        let cSource = """
        #include <stdio.h>
        int add_pair(int a, int b) { return a + b; }
        int main(void) { return add_pair(2, 3) == 5 ? 0 : 1; }
        """
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)

        let compile = try ProcessRunner.run("/usr/bin/clang", ["-arch", "arm64", "-O0", srcURL.path, "-o", binURL.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, "clang failed: \(compile.stderr)")

        let ghidraResult = GhidraResult(
            schemaVersion: 2,
            program: "demo",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_add_pair",
                    entryAddress: "0x100003f40",
                    imageRelativeOffset: "0x3f40",
                    signature: "int _add_pair(int a, int b)",
                    bodyBytes: 32,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: "int _add_pair(int a, int b) {\n    return a + b;\n}"
                ),
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f60",
                    imageRelativeOffset: "0x3f60",
                    signature: "int _main(void)",
                    bodyBytes: 40,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: ["0x100003f40"],
                    pseudocode: "int _main(void) {\n    int r = _add_pair(2, 3);\n    return r == 5 ? 0 : 1;\n}"
                )
            ],
            sha256: "test-sha256"
        )
        let ghidraJSONURL = tmpDir.appendingPathComponent("ghidra.json")
        let encoded = try JSONEncoder.revo.encode(ghidraResult)
        try encoded.write(to: ghidraJSONURL)

        let outDir = tmpDir.appendingPathComponent("out", isDirectory: true)
        let report = HeadlessRecoverBuildRunner.run(options: .init(
            binaryURL: binURL,
            outputDirectory: outDir,
            ghidraJSONURL: ghidraJSONURL,
            maxRepairIterations: 2
        ))

        XCTAssertNil(report.error)
        XCTAssertTrue(report.ghidraOK)
        XCTAssertEqual(report.totalFunctions, 2)
        XCTAssertEqual(report.recoveredFunctionCount, 2)
        XCTAssertEqual(report.userFunctionCoverage, 1.0, accuracy: 0.001)
        XCTAssertTrue(report.buildOK, "Expected buildOK, errors: \(report.buildErrorsSummary ?? "none")")
        XCTAssertTrue(report.behavioralExecutionSkipped)
        XCTAssertFalse(report.binarySHA256.isEmpty)
        XCTAssertTrue(FileManager.default.fileExists(atPath: outDir.appendingPathComponent("RecoveredProject/Makefile").path))
    }

    func testHeadlessRecoverBuildFailsClosedOnMissingBinary() {
        let missing = FileManager.default.temporaryDirectory.appendingPathComponent("nonexistent-\(UUID().uuidString)")
        let outDir = FileManager.default.temporaryDirectory.appendingPathComponent("out-\(UUID().uuidString)", isDirectory: true)
        let report = HeadlessRecoverBuildRunner.run(options: .init(
            binaryURL: missing,
            outputDirectory: outDir
        ))
        XCTAssertFalse(report.ghidraOK)
        XCTAssertFalse(report.buildOK)
        XCTAssertTrue(report.behavioralExecutionSkipped)
        XCTAssertNotNil(report.error)
    }

    func testCLISubcommandsIncludeRecoverBuild() {
        XCTAssertTrue(WorkbenchMCPCLI.supportedSubcommands.contains("recover-build"))
    }
}
