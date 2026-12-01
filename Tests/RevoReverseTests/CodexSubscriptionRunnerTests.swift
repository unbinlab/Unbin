import XCTest
@testable import RevoReverse

final class CodexSubscriptionRunnerTests: XCTestCase {
    @MainActor
    func testBoundedOfficialCLIBridgeDoesNotRunImportedCodeOrPassAPITokens() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Revo-CLI-test-\(UUID())")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fixture = root.appendingPathComponent("codex")
        let probe = root.appendingPathComponent("probe.txt")
        let script = """
        #!/bin/sh
        output=""
        if [ "$1" = "login" ] && [ "$2" = "status" ]; then
          echo "Logged in using ChatGPT" >&2
          exit 0
        fi
        [ "$1" = "--ask-for-approval" ] && [ "$2" = "never" ] && [ "$3" = "exec" ] || exit 11
        while [ "$#" -gt 0 ]; do
          if [ "$1" = "--output-last-message" ]; then
            shift
            output="$1"
          fi
          case "$1" in
            --dangerously-bypass-approvals-and-sandbox|--sandbox=workspace-write) exit 12;;
          esac
          printf '%s\\n' "$1" >> "\(probe.path)"
          shift
        done
        [ -n "$output" ] || exit 13
        cat > /dev/null
        printf '%s' '{"suggestedName":"fixture","purpose":"bounded","rationale":"self-authored test only","uncertainty":0.5,"openQuestions":[]}' > "$output"
        """
        try script.write(to: fixture, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fixture.path)
        let answer = try await CodexSubscriptionRunner.run(
            prompt: String(repeating: "Self-authored test input with bounded content. ", count: 900),
            model: "default", timeoutSeconds: 10, executableOverride: fixture)
        XCTAssertTrue(answer.contains("suggestedName"))
        let arguments = try String(contentsOf: probe, encoding: .utf8)
        XCTAssertTrue(arguments.hasPrefix("--ask-for-approval\nnever\nexec\n"),
            "CLI approval policy must precede the exec subcommand.")
        XCTAssertTrue(arguments.contains("--ephemeral"))
        XCTAssertTrue(arguments.contains("--ignore-user-config"))
        XCTAssertTrue(arguments.contains("--ignore-rules"))
        XCTAssertTrue(arguments.contains("--output-schema"))
        XCTAssertTrue(arguments.contains("read-only"))
        XCTAssertTrue(arguments.contains("never"))
        XCTAssertTrue(arguments.contains("--skip-git-repo-check"))
        XCTAssertFalse(arguments.contains("workspace-write"))
        XCTAssertFalse(arguments.contains("--model"))
    }

    @MainActor
    func testCodexCLIRejectsAPIKeyAuthBeforeAnyPaidInference() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Revo-auth-guard-\(UUID())")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let executable = root.appendingPathComponent("codex")
        let called = root.appendingPathComponent("exec-called")
        let script = """
        #!/bin/sh
        if [ "$1" = "login" ]; then
          echo "Logged in using an API key"
          exit 0
        fi
        touch "\(called.path)"
        exit 0
        """
        try script.write(to: executable, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        do {
            _ = try await CodexSubscriptionRunner.run(prompt: "authorized fixture",
                model: "default", timeoutSeconds: 5, executableOverride: executable)
            XCTFail("API-key-backed Codex must not be charged as a subscription")
        } catch {
            guard case CodexSubscriptionRunner.RunnerError.notSubscriptionAuthenticated = error else {
                return XCTFail("Expected subscription authentication guard; got \(error)")
            }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: called.path))
    }

    func testCLITransportRefusesUnapprovedExternalInferenceBeforeLaunchingProcess() async throws {
        let fixture = GhidraFunction(name: "fixture", entryAddress: "0x100",
            imageRelativeOffset: "0x100", signature: "void fixture(void)", bodyBytes: 4,
            thunk: false, decompilationStatus: "decompiled", calledAddresses: [],
            pseudocode: "return;")
        let provider = SemanticProviderConfiguration(endpoint: URL(string: "revo-cli://codex")!,
            model: "default", credentialAccount: "unused", timeoutSeconds: 10, transport: .codexCLI)
        let request = SemanticAnalysisRequest(projectID: "owned-test", binarySHA256: "fixture",
            imageUUID: nil, architecture: "arm64", function: fixture, targetTerms: [],
            supportingEvidence: [], provider: provider, remoteDataAuthorized: false)
        do {
            _ = try await SemanticAnalysisSkill.analyze(request)
            XCTFail("The unapproved subscription call must not be executed.")
        } catch {
            XCTAssertEqual(error as? SemanticAnalysisError, .remoteAuthorizationRequired)
        }
    }

    @MainActor
    func testCodexRunnerSchemaOverrideAndCancellation() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Revo-CLI-schema-\(UUID())")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fixture = root.appendingPathComponent("codex")
        let capturedSchema = root.appendingPathComponent("captured_schema.json")
        let calledMarker = root.appendingPathComponent("called.txt")
        let script = """
        #!/bin/sh
        if [ "$1" = "login" ] && [ "$2" = "status" ]; then
          echo "Logged in using ChatGPT"
          exit 0
        fi
        schema_file=""
        output=""
        while [ "$#" -gt 0 ]; do
          if [ "$1" = "--output-schema" ]; then
            shift
            schema_file="$1"
          elif [ "$1" = "--output-last-message" ]; then
            shift
            output="$1"
          fi
          shift
        done
        touch "\(calledMarker.path)"
        cp "$schema_file" "\(capturedSchema.path)"
        cat > /dev/null
        printf '%s' '{"decision":"final_answer","action_summary":"done","tool_name":null,"arguments":null,"final_answer":"ok","evidence_refs":["0x1000"],"plan_steps":null}' > "$output"
        """
        try script.write(to: fixture, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fixture.path)

        let customSchema = AgentLoopRuntime.agentTurnJSONSchema
        let out = try await CodexSubscriptionRunner.run(
            prompt: "Inspect binary",
            model: "default",
            timeoutSeconds: 10,
            executableOverride: fixture,
            schemaOverride: customSchema
        )
        XCTAssertTrue(out.contains("final_answer"))
        let writtenSchema = try String(contentsOf: capturedSchema, encoding: .utf8)
        XCTAssertTrue(writtenSchema.contains("\"decision\""))
        XCTAssertFalse(writtenSchema.contains("\"suggestedName\""))

        // Cancelled token must abort before spawning CLI
        try? FileManager.default.removeItem(at: calledMarker)
        let cancelToken = ProcessCancellationToken()
        cancelToken.cancel()
        do {
            _ = try await CodexSubscriptionRunner.run(
                prompt: "Inspect binary",
                model: "default",
                timeoutSeconds: 10,
                executableOverride: fixture,
                schemaOverride: customSchema,
                cancellationToken: cancelToken
            )
            XCTFail("Cancelled token must abort before invoking codex")
        } catch is CancellationError {
            XCTAssertFalse(FileManager.default.fileExists(atPath: calledMarker.path))
        }
    }
}
