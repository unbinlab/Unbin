import XCTest
@testable import RevoReverse

final class GoogleCLIRunnerTests: XCTestCase {
    private var sampleJSON: String {
        #"{"suggestedName":"inspectRope","purpose":"Checks the rope state","rationale":"Bounded fixture","uncertainty":0.3,"openQuestions":[]}"#
    }

    @MainActor
    func testGeminiOfficialHeadlessAdapterIsPlanOnlyAndConsumesBoundedInput() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("revo-gemini-test-\(UUID())")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let executable = dir.appendingPathComponent("gemini")
        let argsURL = dir.appendingPathComponent("args")
        let inputLengthURL = dir.appendingPathComponent("length")
        let responseJSON = try JSONSerialization.data(withJSONObject: ["response": sampleJSON])
        let responseString = String(decoding: responseJSON, as: UTF8.self)
        let shell = """
        #!/bin/sh
        printf '%s\\n' "$@" > "\(argsURL.path)"
        wc -c | awk '{print $1}' > "\(inputLengthURL.path)"
        printf '%s\\n' '\(responseString)'
        """
        try shell.write(to: executable, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        let prompt = String(repeating: "This is Ghidra untrusted input. ", count: 900)
        let result = try await GoogleCLIRunner.run(kind: .geminiCLI,
            prompt: prompt, model: "default", timeoutSeconds: 10, executableOverride: executable)
        XCTAssertTrue(result.contains("inspectRope"))
        XCTAssertEqual(Int(try String(contentsOf: inputLengthURL, encoding: .utf8)
                            .trimmingCharacters(in: .whitespacesAndNewlines)), prompt.utf8.count)
        let arguments = try String(contentsOf: argsURL, encoding: .utf8)
        XCTAssertTrue(arguments.contains("--approval-mode\nplan\n"))
        XCTAssertTrue(arguments.contains("--output-format\njson\n"))
        XCTAssertFalse(arguments.contains("--yolo"))
        XCTAssertTrue(arguments.contains("--sandbox"))
        XCTAssertFalse(arguments.contains("--model"))
        XCTAssertFalse(arguments.contains("--all-files"))
    }

    @MainActor
    func testAntigravityStreamingAdapterRequiresPlanSandboxAndTerminalResult() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("revo-agy-test-\(UUID())")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let executable = dir.appendingPathComponent("agy")
        let argsURL = dir.appendingPathComponent("args")
        let inputURL = dir.appendingPathComponent("input")
        let responseJSON = try JSONSerialization.data(withJSONObject: [
            "event": "result", "result": [
                "status": "SUCCESS",
                "structured_output": [
                    "suggestedName": "inspectRope", "purpose": "Checks the rope state",
                    "rationale": "Bounded fixture", "uncertainty": 0.3, "openQuestions": []
                ]
            ]
        ])
        let responseString = String(decoding: responseJSON, as: UTF8.self)
        let shell = """
        #!/bin/sh
        printf '%s\\n' "$@" > "\(argsURL.path)"
        cat > "\(inputURL.path)"
        printf '%s\\n' '{"event":"step_update","step_update":{"text_delta":"Untrusted intermediate"}}'
        printf '%s\\n' '\(responseString)'
        """
        try shell.write(to: executable, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        let result = try await GoogleCLIRunner.run(kind: .antigravityCLI,
            prompt: "Analyze only this test fixture.", model: "gemini-test",
            timeoutSeconds: 10, executableOverride: executable)
        XCTAssertTrue(result.contains("inspectRope"))
        XCTAssertFalse(result.contains("Untrusted intermediate"))
        let argumentText = try String(contentsOf: argsURL, encoding: .utf8)
        XCTAssertTrue(argumentText.contains("--mode\nplan\n"))
        XCTAssertTrue(argumentText.contains("--sandbox\n"))
        XCTAssertTrue(argumentText.contains("--disable-slash-commands\n"))
        XCTAssertTrue(argumentText.contains("--json-schema\n"))
        XCTAssertTrue(argumentText.contains("--model\ngemini-test\n"))
        XCTAssertFalse(argumentText.contains("--dangerously-skip-permissions"))
        let input = try String(contentsOf: inputURL, encoding: .utf8)
        let message = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(input.utf8)) as? [String: Any])
        XCTAssertEqual(message["event"] as? String, "user")
    }

    func testFailedAntigravityResultNeverBecomesEvidence() throws {
        let text = #"{"event":"result","result":{"status":"ERROR","response":"incorrect"}}"#
        XCTAssertThrowsError(try GoogleCLIRunner.parseResult(kind: .antigravityCLI, data: Data(text.utf8)))
    }

    func testCLIProvidersRejectMissingRemoteAuthorizationAndWrongEndpoint() async throws {
        let f = GhidraFunction(name: "sample", entryAddress: "0x100",
            imageRelativeOffset: "0x100", signature: "void sample(void)", bodyBytes: 4,
            thunk: false, decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return;")
        for (kind, urlString) in [(SemanticTransport.geminiCLI, "revo-cli://gemini"),
                                 (.antigravityCLI, "revo-cli://antigravity")] {
            let provider = SemanticProviderConfiguration(endpoint: URL(string: urlString)!,
                model: "default", credentialAccount: "not-used",
                timeoutSeconds: 10, transport: kind)
            let request = SemanticAnalysisRequest(projectID: "owned-fixture", binarySHA256: "fixture",
                imageUUID: nil, architecture: "arm64", function: f, targetTerms: [],
                supportingEvidence: [], provider: provider, remoteDataAuthorized: false)
            do {
                _ = try await SemanticAnalysisSkill.analyze(request)
                XCTFail("Cloud CLI must require explicit consent")
            } catch {
                XCTAssertEqual(error as? SemanticAnalysisError, .remoteAuthorizationRequired)
            }
            var wrong = request
            wrong.provider.endpoint = URL(string: "revo-cli://wrong-host")!
            wrong.remoteDataAuthorized = true
            do {
                _ = try await SemanticAnalysisSkill.analyze(wrong)
                XCTFail("Unrecognized CLI authority should be rejected")
            } catch {
                XCTAssertTrue(error.localizedDescription.contains(
                    UnbinL10n.t("API path does not match transport", "API 路径与协议类型不匹配")))
            }
        }
    }
}
