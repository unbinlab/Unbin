import Foundation
import XCTest
@testable import RevoReverse

final class AgentCLITests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-agent-cli-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func makeSampleSession(sessionID: String) -> AgentPersistedSession {
        let record = AgentSessionRecord(
            sessionID: sessionID,
            binding: AgentSessionBinding(
                projectID: "proj-agent-cli",
                targetID: "target-demo",
                targetSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                selectedFunctionAddress: "0x100003f00",
                workspaceRoot: nil
            ),
            state: .completed,
            budget: AIOrchestrationBudget(),
            usage: AIOrchestrationUsage(
                tokensUsed: 512,
                estimatedCostUSD: 0.0,
                elapsedSeconds: 0.5,
                toolCallsUsed: 1,
                remoteCallsUsed: 0
            )
        )
        return AgentPersistedSession(
            record: record,
            goalPrompt: "Inspect main entry point",
            inputStateDigest: "digest-001",
            planSteps: ["Inspect static facts", "Summarize findings"],
            transcript: [],
            events: [],
            executedExpensiveFingerprints: [],
            completedTurns: 2,
            finalAnswer: "Verified entry point at 0x100003f00",
            failureReason: nil,
            provenanceCounts: ["local_deterministic": 1]
        )
    }

    func testToolCatalogAndRolePoliciesOutputValidJSON() throws {
        XCTAssertTrue(WorkbenchMCPCLI.shouldHandle(arguments: ["RevoReverse", "agent", "tool-catalog"]))
        XCTAssertTrue(WorkbenchMCPCLI.shouldHandle(arguments: ["RevoReverse", "--agent", "role-policies"]))

        let catalogResult = AgentCLI.execute(args: ["tool-catalog"])
        XCTAssertEqual(catalogResult.exitCode, 0)
        XCTAssertTrue(catalogResult.stderr.isEmpty)
        let catalogJSON = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(catalogResult.stdout.utf8)) as? [String: Any]
        )
        XCTAssertEqual(catalogJSON["schema_version"] as? String, AgentCLI.schemaVersion)
        XCTAssertEqual(catalogJSON["tool_count"] as? Int, AgentToolCatalog.canonicalDescriptors.count)

        let rolesResult = AgentCLI.execute(args: ["role-policies"])
        XCTAssertEqual(rolesResult.exitCode, 0)
        let rolesJSON = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(rolesResult.stdout.utf8)) as? [String: Any]
        )
        XCTAssertEqual(rolesJSON["role_count"] as? Int, WorkbenchAgentRole.allCases.count)
    }

    func testListAndInspectPersistedSessionsWithCheckpointIntegrity() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let session = makeSampleSession(sessionID: "sess-cli-001")
        let sessionURL = dir.appendingPathComponent("sess-cli-001.json")
        let digest = try AgentSessionPersistenceStore.save(session, to: sessionURL)
        XCTAssertFalse(digest.isEmpty)

        let listResult = AgentCLI.execute(args: ["list-sessions", "--sessions-dir", dir.path])
        XCTAssertEqual(listResult.exitCode, 0)
        let listJSON = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(listResult.stdout.utf8)) as? [String: Any]
        )
        XCTAssertEqual(listJSON["session_count"] as? Int, 1)
        let sessions = try XCTUnwrap(listJSON["sessions"] as? [[String: Any]])
        XCTAssertEqual(sessions.first?["session_id"] as? String, "sess-cli-001")
        XCTAssertEqual(sessions.first?["checkpoint_integrity_ok"] as? Bool, true)

        let inspectResult = AgentCLI.execute(args: [
            "inspect-session",
            "--sessions-dir", dir.path,
            "--session-id", "sess-cli-001"
        ])
        XCTAssertEqual(inspectResult.exitCode, 0)
        let inspectJSON = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(inspectResult.stdout.utf8)) as? [String: Any]
        )
        XCTAssertEqual(inspectJSON["checkpoint_integrity_ok"] as? Bool, true)
        XCTAssertEqual(inspectJSON["final_answer"] as? String, "Verified entry point at 0x100003f00")
    }

    func testTamperedSessionAndPathTraversalFailClosed() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let session = makeSampleSession(sessionID: "sess-tamper-001")
        let sessionURL = dir.appendingPathComponent("sess-tamper-001.json")
        _ = try AgentSessionPersistenceStore.save(session, to: sessionURL)

        // Tamper with the persisted JSON without updating checkpoint_digest_sha256
        var rawText = try String(contentsOf: sessionURL, encoding: .utf8)
        rawText = rawText.replacingOccurrences(of: "Verified entry point at 0x100003f00", with: "Forged answer")
        try rawText.write(to: sessionURL, atomically: true, encoding: .utf8)

        let inspectResult = AgentCLI.execute(args: [
            "inspect-session",
            "--sessions-dir", dir.path,
            "--session-id", "sess-tamper-001"
        ])
        XCTAssertNotEqual(inspectResult.exitCode, 0)
        XCTAssertTrue(inspectResult.stderr.contains("checkpoint_integrity_failed"))

        let traversalResult = AgentCLI.execute(args: [
            "inspect-session",
            "--sessions-dir", dir.path + "/../outside",
            "--session-id", "sess-tamper-001"
        ])
        XCTAssertEqual(traversalResult.exitCode, 2)
        XCTAssertTrue(traversalResult.stderr.contains("invalid_path"))
    }

    func testVerifyActionPolicyEnforcesLeastPrivilegeFailClosed() throws {
        let allowedResult = AgentCLI.execute(args: [
            "verify-action-policy",
            "--role", "analyst",
            "--tool", "project.overview"
        ])
        XCTAssertEqual(allowedResult.exitCode, 0)
        let allowedJSON = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(allowedResult.stdout.utf8)) as? [String: Any]
        )
        XCTAssertEqual(allowedJSON["allowed"] as? Bool, true)
        XCTAssertEqual(allowedJSON["decision"] as? String, "allowed_read_only")

        let deniedRoleResult = AgentCLI.execute(args: [
            "verify-action-policy",
            "--role", "analyst",
            "--tool", "source.write_candidate_note"
        ])
        XCTAssertEqual(deniedRoleResult.exitCode, 0)
        let deniedRoleJSON = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(deniedRoleResult.stdout.utf8)) as? [String: Any]
        )
        XCTAssertEqual(deniedRoleJSON["allowed"] as? Bool, false)
        XCTAssertEqual(deniedRoleJSON["decision"] as? String, "denied_by_role")

        let approvalRequiredResult = AgentCLI.execute(args: [
            "verify-action-policy",
            "--role", "reconstructor",
            "--tool", "source.write_candidate_note"
        ])
        XCTAssertEqual(approvalRequiredResult.exitCode, 0)
        let approvalJSON = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(approvalRequiredResult.stdout.utf8)) as? [String: Any]
        )
        XCTAssertEqual(approvalJSON["allowed"] as? Bool, false)
        XCTAssertEqual(approvalJSON["decision"] as? String, "requires_scoped_approval")

        let unknownToolResult = AgentCLI.execute(args: [
            "verify-action-policy",
            "--role", "verifier",
            "--tool", "shell.exec"
        ])
        XCTAssertEqual(unknownToolResult.exitCode, 0)
        let unknownJSON = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(unknownToolResult.stdout.utf8)) as? [String: Any]
        )
        XCTAssertEqual(unknownJSON["allowed"] as? Bool, false)
        XCTAssertEqual(unknownJSON["decision"] as? String, "denied_unknown_tool")
    }

    func testRunTaskFailsClosedWithoutAuthorizationAndRunsHeadlessLoop() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let binURL = dir.appendingPathComponent("sample.bin")
        try Data("SAMPLE_MACHO_OR_DATA".utf8).write(to: binURL)

        // 1. Missing --authorize-remote-eval fails closed with exit 3
        let unauthorized = await AgentCLI.executeAsync(args: [
            "run-task",
            "--binary", binURL.path,
            "--prompt", "Inspect binary",
            "--transport", "codex-cli"
        ])
        XCTAssertEqual(unauthorized.exitCode, 3)
        XCTAssertTrue(unauthorized.stderr.contains("remote_authorization_required"))

        // 2. Invalid transport fails closed with exit 2
        let invalidTransport = await AgentCLI.executeAsync(args: [
            "run-task",
            "--binary", binURL.path,
            "--prompt", "Inspect binary",
            "--transport", "bogus-transport",
            "--authorize-remote-eval"
        ])
        XCTAssertEqual(invalidTransport.exitCode, 2)
        XCTAssertTrue(invalidTransport.stderr.contains("invalid_transport"))

        // 3. Valid run-task with deterministic mock CodexRunner executes tool loop and emits telemetry JSON
        let checkpointURL = dir.appendingPathComponent("checkpoint.json")
        actor TurnBox {
            var count = 0
            func next() -> Int {
                count += 1
                return count
            }
        }
        let turnBox = TurnBox()
        let mockAdapter = LocalCLIProviderAdapter(
            codexRunner: { _, model, _, _, schema, _ in
                XCTAssertEqual(model, "default")
                XCTAssertEqual(schema, AgentLoopRuntime.agentTurnJSONSchema)
                let turn = await turnBox.next()
                if turn == 1 {
                    return #"{"decision":"call_tool","action_summary":"Inspect target overview","tool_name":"project.overview","arguments":null,"final_answer":null,"evidence_refs":null,"plan_steps":["Inspect project overview"]}"#
                }
                return #"{"decision":"final_answer","action_summary":"Conclude","tool_name":null,"arguments":null,"final_answer":"Observed sample.bin project overview.","evidence_refs":["sample.bin"],"plan_steps":null}"#
            }
        )

        let okRun = await AgentCLI.executeAsync(
            args: [
                "run-task",
                "--binary", binURL.path,
                "--prompt", "Inspect binary facts",
                "--transport", "codex-cli",
                "--model", "default",
                "--authorize-remote-eval",
                "--max-turns", "4",
                "--timeout", "30",
                "--checkpoint-out", checkpointURL.path
            ],
            providerResolver: { _ in mockAdapter }
        )
        XCTAssertEqual(okRun.exitCode, 0, "stderr: \(okRun.stderr)")
        let payload = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(okRun.stdout.utf8)) as? [String: Any]
        )
        XCTAssertEqual(payload["status"] as? String, "completed")
        XCTAssertEqual(payload["final_answer"] as? String, "Observed sample.bin project overview.")
        XCTAssertEqual(payload["abstained"] as? Bool, false)
        XCTAssertEqual(payload["recovered"] as? Bool, true)
        XCTAssertEqual(payload["tool_calls_total"] as? Int, 1)
        XCTAssertEqual(payload["tool_calls_succeeded"] as? Int, 1)
        XCTAssertGreaterThan(payload["tokens_used"] as? Int ?? 0, 0)
        XCTAssertNotNil(payload["elapsed_seconds"] as? Double)
        XCTAssertGreaterThan(payload["peak_rss_mb"] as? Double ?? 0.0, 0.0)
        XCTAssertEqual((payload["citations"] as? [String])?.contains("sample.bin"), true)
        XCTAssertTrue(FileManager.default.fileExists(atPath: checkpointURL.path))
    }

    func testRunTaskInferAbstentionDoesNotFalsePositiveOnUnknownOrRefusesAndSupportsJSONRepair() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let binURL = dir.appendingPathComponent("sample.bin")
        try Data("SAMPLE_MACHO_OR_DATA".utf8).write(to: binURL)

        // 1. "unknown" and "refuses" in valid answer must NOT trigger false abstention (explicit null & explicit false)
        for abstainedLiteral in ["null", "false"] {
            let adapter = LocalCLIProviderAdapter(
                codexRunner: { _, _, _, _, _, _ in
                    #"{"decision":"final_answer","action_summary":"Identified guard","tool_name":null,"arguments":null,"final_answer":"The parser rejects unknown opcodes and refuses malformed headers.","abstained":\#(abstainedLiteral),"evidence_refs":["_parse_array"],"plan_steps":null}"#
                }
            )
            let res = await AgentCLI.executeAsync(
                args: [
                    "run-task",
                    "--binary", binURL.path,
                    "--prompt", "Describe parser validation",
                    "--transport", "codex-cli",
                    "--authorize-remote-eval",
                    "--max-turns", "4",
                    "--timeout", "30"
                ],
                providerResolver: { _ in adapter }
            )
            XCTAssertEqual(res.exitCode, 0, "stderr: \(res.stderr)")
            let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(res.stdout.utf8)) as? [String: Any])
            XCTAssertEqual(payload["status"] as? String, "completed")
            XCTAssertEqual(payload["abstained"] as? Bool, false)
        }

        // 2. Explicit abstained=true is honored
        let explicitAbstainAdapter = LocalCLIProviderAdapter(
            codexRunner: { _, _, _, _, _, _ in
                #"{"decision":"final_answer","action_summary":"Abstain","tool_name":null,"arguments":null,"final_answer":"Target lacks the requested cipher routine.","abstained":true,"evidence_refs":[],"plan_steps":null}"#
            }
        )
        let abstainRes = await AgentCLI.executeAsync(
            args: [
                "run-task",
                "--binary", binURL.path,
                "--prompt", "Find cipher",
                "--transport", "codex-cli",
                "--authorize-remote-eval",
                "--max-turns", "4",
                "--timeout", "30"
            ],
            providerResolver: { _ in explicitAbstainAdapter }
        )
        XCTAssertEqual(abstainRes.exitCode, 0)
        let abstainPayload = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(abstainRes.stdout.utf8)) as? [String: Any])
        XCTAssertEqual(abstainPayload["abstained"] as? Bool, true)

        // 3. Turn 1 non-JSON triggers Turn 2 JSON repair through LocalCLIProviderAdapter
        actor TurnCounter {
            var count = 0
            var prompts: [String] = []
            func record(_ prompt: String) -> Int {
                count += 1
                prompts.append(prompt)
                return count
            }
        }
        let counter = TurnCounter()
        let repairAdapter = LocalCLIProviderAdapter(
            codexRunner: { prompt, _, _, _, _, _ in
                let turn = await counter.record(prompt)
                if turn == 1 {
                    return "NOT VALID JSON AT ALL"
                }
                return #"{"decision":"final_answer","action_summary":"Repaired","tool_name":null,"arguments":null,"final_answer":"Repaired answer on turn 2.","abstained":false,"evidence_refs":["sample.bin"],"plan_steps":null}"#
            }
        )
        let repairRes = await AgentCLI.executeAsync(
            args: [
                "run-task",
                "--binary", binURL.path,
                "--prompt", "Inspect binary",
                "--transport", "codex-cli",
                "--authorize-remote-eval",
                "--max-turns", "4",
                "--timeout", "30"
            ],
            providerResolver: { _ in repairAdapter }
        )
        XCTAssertEqual(repairRes.exitCode, 0, "stderr: \(repairRes.stderr)")
        let repairPayload = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(repairRes.stdout.utf8)) as? [String: Any])
        XCTAssertEqual(repairPayload["status"] as? String, "completed")
        XCTAssertEqual(repairPayload["final_answer"] as? String, "Repaired answer on turn 2.")
        XCTAssertEqual(repairPayload["abstained"] as? Bool, false)
        let capturedPrompts = await counter.prompts
        XCTAssertEqual(capturedPrompts.count, 2)
        XCTAssertTrue(capturedPrompts[1].contains("[JSON Repair Request]"))
    }
}
