import Foundation
import XCTest
@testable import RevoReverse

final class CrossTargetNativeCandidateTests: XCTestCase {

    func testMachOX86_64CppCandidateCrossCompilesAndLinksIsolatedWithoutExecution() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-cross-macho-x64-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let fn = CrossTargetCandidateFunction(
            name: "compute_checksum",
            address: "0x100003f20",
            signature: "uint32_t compute_checksum(uint32_t seed, uint32_t count)",
            body: "    uint32_t acc = seed;\n    for (uint32_t i = 0; i < count; ++i) { acc = (acc * 33u) ^ i; }\n    return acc;",
            isCpp: true
        )

        let project = try CrossTargetNativeCandidateGenerator.generate(
            projectName: "macho-x64-cpp-demo",
            format: .machO,
            architecture: .x86_64,
            functions: [fn],
            outputDirectory: tmpDir
        )

        XCTAssertEqual(project.language, .cpp)
        XCTAssertEqual(project.feasibility.staticAnalysisSupport, .verified)
        XCTAssertEqual(project.feasibility.sourceCandidateSupport, .verified)
        XCTAssertEqual(project.feasibility.isolatedCrossBuildSupport, .verified)
        XCTAssertEqual(project.feasibility.behavioralVerificationSupport, .partial)
        XCTAssertFalse(project.feasibility.targetExecutionPermittedByDefault)
        XCTAssertTrue(FileManager.default.fileExists(atPath: project.manifestURL.path))

        let build = try CrossTargetNativeCandidateGenerator.runIsolatedBuildCheck(project: project)
        XCTAssertEqual(build.buildMode, "target_arch_linked", "Diagnostics: \(build.diagnostics)")
        XCTAssertTrue(build.syntaxCheckSucceeded)
        XCTAssertTrue(build.objectCompileSucceeded)
        XCTAssertTrue(build.crossLinkSucceeded)
        XCTAssertEqual(build.outputBinaryArchitecture, .x86_64)
        XCTAssertFalse(build.executedTargetBinary, "Must never execute unauthorized target binary")
    }

    func testELFCandidateHonestPartialCrossBuildAndUnsupportedHostExecution() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-cross-elf-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let fn = CrossTargetCandidateFunction(
            name: "elf_mix",
            address: "0x401136",
            signature: "UNBIN_EXPORT int32_t elf_mix(int32_t a, int32_t b)",
            body: "    return (a ^ b) + 7;"
        )

        let project = try CrossTargetNativeCandidateGenerator.generate(
            projectName: "linux-elf-x64-demo",
            format: .elf,
            architecture: .x86_64,
            functions: [fn],
            outputDirectory: tmpDir
        )

        XCTAssertEqual(project.language, .c)
        XCTAssertEqual(project.feasibility.staticAnalysisSupport, .verified)
        XCTAssertEqual(project.feasibility.sourceCandidateSupport, .verified)
        XCTAssertEqual(project.feasibility.behavioralVerificationSupport, .unsupported)
        XCTAssertFalse(project.feasibility.targetExecutionPermittedByDefault)

        let build = try CrossTargetNativeCandidateGenerator.runIsolatedBuildCheck(project: project)
        XCTAssertEqual(build.buildMode, "host_syntax_and_object_only", "Diagnostics: \(build.diagnostics)")
        XCTAssertTrue(build.syntaxCheckSucceeded)
        XCTAssertTrue(build.objectCompileSucceeded)
        XCTAssertFalse(build.crossLinkSucceeded)
        XCTAssertFalse(build.executedTargetBinary)
        if !project.feasibility.canCrossLinkOnHost {
            XCTAssertFalse(build.missingToolchains.isEmpty)
        }
    }

    func testPECOFFCandidateWithCallingConventionShimsAndUnsupportedHostExecution() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-cross-pe-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let fn = CrossTargetCandidateFunction(
            name: "win_add",
            address: "0x140001000",
            signature: "uint32_t UNBIN_STDCALL win_add(uint32_t x, uint32_t y)",
            body: "    return x + y + 1u;"
        )

        let project = try CrossTargetNativeCandidateGenerator.generate(
            projectName: "win-pe-x86-demo",
            format: .peCOFF,
            architecture: .x86,
            functions: [fn],
            outputDirectory: tmpDir
        )

        XCTAssertEqual(project.feasibility.staticAnalysisSupport, .verified)
        XCTAssertEqual(project.feasibility.sourceCandidateSupport, .verified)
        XCTAssertEqual(project.feasibility.behavioralVerificationSupport, .unsupported)
        XCTAssertFalse(project.feasibility.targetExecutionPermittedByDefault)

        let build = try CrossTargetNativeCandidateGenerator.runIsolatedBuildCheck(project: project)
        XCTAssertEqual(build.buildMode, "host_syntax_and_object_only", "Diagnostics: \(build.diagnostics)")
        XCTAssertTrue(build.syntaxCheckSucceeded)
        XCTAssertTrue(build.objectCompileSucceeded)
        XCTAssertFalse(build.crossLinkSucceeded)
        XCTAssertFalse(build.executedTargetBinary)
    }

    func testMCPEvaluateCrossBuildFeasibilityTool() async throws {
        let server = WorkbenchMCPServer()
        let argsData = try JSONSerialization.data(withJSONObject: ["format": "elf", "architecture": "arm64"])
        let (isError, text) = await server.callToolForCLI(
            name: "unbin_evaluate_cross_build_feasibility",
            argumentsJSON: argsData
        )
        XCTAssertFalse(isError)
        XCTAssertTrue(text.contains("\"staticAnalysisSupport\":\"verified\""))
        XCTAssertTrue(text.contains("\"behavioralVerificationSupport\":\"unsupported\""))
        XCTAssertTrue(text.contains("\"targetExecutionPermittedByDefault\":false"))
    }
}
