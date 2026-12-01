import Foundation
import XCTest
@testable import RevoReverse

private actor ScriptedReviewAIProvider: UnifiedAIProvider {
    let providerID: String
    let displayName: String
    let supportedTransports: [SemanticTransport] = [.openAIChat]
    private let deploymentScope: AIProviderDeploymentScope
    private let responseProvenance: AIExecutionProvenance
    private var responses: [String]
    private(set) var callCount: Int = 0

    init(
        providerID: String,
        deploymentScope: AIProviderDeploymentScope,
        responseProvenance: AIExecutionProvenance,
        responses: [String]
    ) {
        self.providerID = providerID
        self.displayName = providerID
        self.deploymentScope = deploymentScope
        self.responseProvenance = responseProvenance
        self.responses = responses
    }

    nonisolated func capabilities(for configuration: SemanticProviderConfiguration) -> AIProviderCapabilities {
        AIProviderCapabilities(
            providerID: providerID,
            displayName: displayName,
            transport: configuration.transport,
            deploymentScope: deploymentScope,
            authModes: deploymentScope == .remoteAPI ? [.keychainAPIKey] : [.noneLoopback],
            supportsStructuredJSONSchema: true,
            supportsToolCalling: false,
            supportsModelDiscovery: false,
            supportsStreaming: false,
            requiresRemoteAuthorization: deploymentScope == .remoteAPI,
            requiresAPIKey: deploymentScope == .remoteAPI,
            maxRecommendedPromptBytes: 64 * 1024
        )
    }

    func discoverModels(
        for configuration: SemanticProviderConfiguration,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIModelDiscoveryReport {
        AIModelDiscoveryReport(
            providerID: providerID,
            transport: configuration.transport,
            deploymentScope: deploymentScope,
            models: [configuration.model],
            source: "test_scripted",
            warnings: []
        )
    }

    func complete(
        _ request: AIUnifiedRequest,
        authPolicy: AIProviderAuthPolicy
    ) async throws -> AIUnifiedResponse {
        callCount += 1
        let text = responses.isEmpty ? "{}" : responses.removeFirst()
        return AIUnifiedResponse(
            providerID: providerID,
            transport: request.configuration.transport,
            deploymentScope: deploymentScope,
            provenance: responseProvenance,
            returnedModel: request.configuration.model,
            rawText: text,
            validatedJSONText: text,
            estimatedInputTokens: 50,
            estimatedOutputTokens: 40,
            reportedUsage: nil,
            latencyMs: 5.0
        )
    }

    func totalCalls() -> Int { callCount }
}

final class MachineVsMachineAICandidateReviewTests: XCTestCase {
    private func buildOwnedARM64Fixture(in root: URL) throws -> (originalBinary: URL, project: GeneratedSourceProject, facts: FileFacts) {
        let fm = FileManager.default
        let origSrc = root.appendingPathComponent("orig.c")
        let origBin = root.appendingPathComponent("orig_bin")
        let origCode = """
        #include <stdio.h>
        #include <stdlib.h>
        int main(int argc, char **argv) {
            if (argc < 2) return 1;
            int x = atoi(argv[1]);
            printf("%d\\n", x * 2 + 1);
            return 0;
        }
        """
        try origCode.write(to: origSrc, atomically: true, encoding: .utf8)

        let compile = Process()
        compile.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        compile.arguments = ["-O2", origSrc.path, "-o", origBin.path]
        try compile.run()
        compile.waitUntilExit()
        XCTAssertEqual(compile.terminationStatus, 0, "clang must compile owned fixture")

        let projDir = root.appendingPathComponent("machine_candidate", isDirectory: true)
        let srcDir = projDir.appendingPathComponent("src", isDirectory: true)
        try fm.createDirectory(at: srcDir, withIntermediateDirectories: true)

        let headerURL = srcDir.appendingPathComponent("recovered.h")
        try "#ifndef RECOVERED_H\n#define RECOVERED_H\nint compute_val(int x);\n#endif\n".write(to: headerURL, atomically: true, encoding: .utf8)

        let implURL = srcDir.appendingPathComponent("recovered.c")
        try """
        #include "recovered.h"
        int compute_val(int x) {
            return x * 2;
        }
        """.write(to: implURL, atomically: true, encoding: .utf8)

        let mainURL = srcDir.appendingPathComponent("main.c")
        try """
        #include <stdio.h>
        #include <stdlib.h>
        #include "recovered.h"
        int main(int argc, char **argv) {
            if (argc < 2) return 1;
            int x = atoi(argv[1]);
            printf("%d\\n", compute_val(x));
            return 0;
        }
        """.write(to: mainURL, atomically: true, encoding: .utf8)

        let makefileURL = projDir.appendingPathComponent("Makefile")
        try """
        all:
        \tmkdir -p build
        \tclang -O2 -Isrc src/recovered.c src/main.c -o build/rebuilt
        """.write(to: makefileURL, atomically: true, encoding: .utf8)

        let cmakeURL = projDir.appendingPathComponent("CMakeLists.txt")
        try "cmake_minimum_required(VERSION 3.16)\nproject(rebuilt C)\n".write(to: cmakeURL, atomically: true, encoding: .utf8)

        let reportURL = projDir.appendingPathComponent("reconstruction.json")
        try "{}".write(to: reportURL, atomically: true, encoding: .utf8)

        let project = GeneratedSourceProject(
            rootDirectory: projDir,
            makefileURL: makefileURL,
            cmakeURL: cmakeURL,
            headerURL: headerURL,
            implementationURL: implURL,
            mainURL: mainURL,
            objcHeaderURL: nil,
            reportURL: reportURL,
            recoveredFunctions: ["compute_val", "main"],
            skippedFunctions: []
        )
        let facts = try StaticAnalyzer.inspect(origBin)
        return (origBin, project, facts)
    }

    func testRemoteProviderIsBlockedFailClosedWhenUnauthorizedOrGateNotPassed() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-review-remote-block-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let (origBin, project, facts) = try buildOwnedARM64Fixture(in: root)
        let specs = [
            BehaviorTestSpec(arguments: ["5"], stdin: ""),
            BehaviorTestSpec(arguments: ["10"], stdin: ""),
        ]

        let remoteConfig = SemanticProviderConfiguration(
            endpoint: URL(string: "https://api.openai.com/v1/chat/completions")!,
            model: "gpt-test",
            credentialAccount: "openai-test",
            timeoutSeconds: 30,
            transport: .openAIChat
        )
        let remoteProvider = ScriptedReviewAIProvider(
            providerID: "remote-openai",
            deploymentScope: .remoteAPI,
            responseProvenance: .realRemoteAPI,
            responses: ["{}"]
        )

        // Case 1: remoteAuthorizationApproved == false
        let report1 = try await MachineVsMachineAICandidateReviewService.evaluate(
            project: project,
            projectName: "fixture-remote-blocked-auth",
            facts: facts,
            originalBinaryURL: origBin,
            testSpecs: specs,
            policy: MachineAIReviewPolicy(
                executionAuthorized: true,
                remoteAuthorizationApproved: false,
                remoteGatePassed: true
            ),
            provider: remoteProvider,
            configuration: remoteConfig
        )
        XCTAssertEqual(report1.effectivenessVerdict, .localOnlyRemoteBlocked)
        XCTAssertEqual(report1.remoteAuthStatus, .blockedMissingUserAuthorization)
        XCTAssertEqual(report1.machineBaseline.counterexampleCount, 2)
        let callsAfter1 = await remoteProvider.totalCalls()
        XCTAssertEqual(callsAfter1, 0, "Unauthorized remote provider must never be invoked")

        // Case 2: remoteAuthorizationApproved == true, but remoteGatePassed == false
        let report2 = try await MachineVsMachineAICandidateReviewService.evaluate(
            project: project,
            projectName: "fixture-remote-blocked-gate",
            facts: facts,
            originalBinaryURL: origBin,
            testSpecs: specs,
            policy: MachineAIReviewPolicy(
                executionAuthorized: true,
                remoteAuthorizationApproved: true,
                remoteGatePassed: false
            ),
            provider: remoteProvider,
            configuration: remoteConfig
        )
        XCTAssertEqual(report2.effectivenessVerdict, .localOnlyRemoteBlocked)
        XCTAssertEqual(report2.remoteAuthStatus, .blockedGateNotPassed)
        let callsAfter2 = await remoteProvider.totalCalls()
        XCTAssertEqual(callsAfter2, 0, "Gate-blocked remote provider must never be invoked")
    }

    func testRealCompilerDifferentialRollbackAndConvergenceWithProvenanceSeparation() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-review-rollback-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let (origBin, project, facts) = try buildOwnedARM64Fixture(in: root)
        let originalMachineImplContent = try String(contentsOf: project.implementationURL, encoding: .utf8)
        let specs = [
            BehaviorTestSpec(arguments: ["0"], stdin: ""),
            BehaviorTestSpec(arguments: ["7"], stdin: ""),
            BehaviorTestSpec(arguments: ["-3"], stdin: ""),
        ]

        let brokenCompilePatch = """
        {
          "relativeFilePath": "src/recovered.c",
          "targetSubstring": "return x * 2;",
          "replacement": "return x * 2 + SYNTAX_ERROR_HERE;",
          "rationale": "Intentionally broken patch to verify compile-failure rollback"
        }
        """
        let fixingPatch = """
        {
          "relativeFilePath": "src/recovered.c",
          "targetSubstring": "return x * 2;",
          "replacement": "return x * 2 + 1;",
          "rationale": "Fix off-by-one constant based on differential counterexample"
        }
        """

        let localConfig = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
            model: "local-coder",
            credentialAccount: "",
            timeoutSeconds: 30,
            transport: .openAIChat
        )

        // 1. Mock provenance must never be labeled improvedVerified
        let mockProvider = ScriptedReviewAIProvider(
            providerID: "local-loopback-mock",
            deploymentScope: .localLoopback,
            responseProvenance: .testMock,
            responses: [brokenCompilePatch, fixingPatch]
        )
        let mockReport = try await MachineVsMachineAICandidateReviewService.evaluate(
            project: project,
            projectName: "fixture-rollback-mock",
            facts: facts,
            originalBinaryURL: origBin,
            testSpecs: specs,
            policy: MachineAIReviewPolicy(executionAuthorized: true, maxRepairRounds: 3),
            provider: mockProvider,
            configuration: localConfig
        )
        XCTAssertTrue(mockReport.machineBaseline.buildSucceeded)
        XCTAssertEqual(mockReport.machineBaseline.counterexampleCount, 3)
        XCTAssertTrue(mockReport.machineAIResult.buildSucceeded)
        XCTAssertTrue(mockReport.machineAIResult.differentialPassed)
        XCTAssertEqual(mockReport.machineAIResult.counterexampleCount, 0)
        XCTAssertEqual(mockReport.revertedAttemptCount, 1)
        XCTAssertEqual(mockReport.acceptedPatchCount, 1)
        XCTAssertTrue(mockReport.delta.convergedWithAI)
        XCTAssertEqual(mockReport.effectivenessVerdict, .mockOnlyNotRealEffectiveness)

        // Verify original Machine candidate directory was NOT mutated
        let afterMachineImplContent = try String(contentsOf: project.implementationURL, encoding: .utf8)
        XCTAssertEqual(afterMachineImplContent, originalMachineImplContent)

        // 2. Real local provenance is eligible for improvedVerified
        let localProvider = ScriptedReviewAIProvider(
            providerID: "local-loopback-real",
            deploymentScope: .localLoopback,
            responseProvenance: .realLocalLoopback,
            responses: [fixingPatch]
        )
        let realLocalReport = try await MachineVsMachineAICandidateReviewService.evaluate(
            project: project,
            projectName: "fixture-converge-local",
            facts: facts,
            originalBinaryURL: origBin,
            testSpecs: specs,
            policy: MachineAIReviewPolicy(executionAuthorized: true, maxRepairRounds: 2),
            provider: localProvider,
            configuration: localConfig
        )
        XCTAssertEqual(realLocalReport.effectivenessVerdict, .improvedVerified)
        XCTAssertEqual(realLocalReport.remoteAuthStatus, .notRequiredLocal)
        let md = realLocalReport.formatMarkdownSummary()
        XCTAssertTrue(md.contains("improved_verified"))
        XCTAssertTrue(md.contains("real_local_loopback"))
    }
}
