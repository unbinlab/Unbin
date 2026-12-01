import Foundation
import XCTest
@testable import RevoReverse

final class AgentRuntimeContractsTests: XCTestCase {

    func testCanonicalArchitectureDecisionEstablishesSinglePrimarySwiftRuntime() {
        let decision = AgentRuntimeArchitectureDecision.canonical
        XCTAssertEqual(decision.runtimeID, "unbin.swift.primary-agent-runtime")
        XCTAssertEqual(decision.eventSchemaVersion, "unbin.agent-event.v1")
        XCTAssertEqual(decision.sessionSchemaVersion, "unbin.agent-session.v1")
        XCTAssertEqual(decision.toolContractVersion, "unbin.agent-tool-contract.v1")
        XCTAssertTrue(decision.zeroThirdPartySwiftPMDependencies)

        let byComponent = Dictionary(uniqueKeysWithValues: decision.entries.map { ($0.component, $0.disposition) })
        XCTAssertEqual(byComponent["UnifiedAIProvider"], .directReuse)
        XCTAssertEqual(byComponent["AIOrchestrationScheduler"], .directReuse)
        XCTAssertEqual(byComponent["WorkbenchMCPServer_CLI_SDK"], .directReuse)
        XCTAssertEqual(byComponent["AgentPermissionPolicyEvaluator"], .patternPort)
        XCTAssertEqual(byComponent["EmbeddedCodexRustRuntime"], .notAdopted)
        XCTAssertEqual(byComponent["EmbeddedOpenCodeBunRuntime"], .notAdopted)
    }

    func testEventEnvelopeSanitizesReasoningAndSecretsAndRoundTripsJSON() throws {
        let envelope = AgentRuntimeEventEnvelope(
            sequenceNumber: 7,
            sessionID: "sess-274",
            turnIndex: 2,
            timestampISO8601: "2026-11-28T10:00:00Z",
            kind: .toolCallCompleted,
            actionSummary: "<thinking>internal chain of thought</thinking> Called static analyzer with Authorization: Bearer sk-secret-token-1234567890",
            toolName: "unbin_inspect_static_facts",
            targetSHA256: "abc123",
            evidenceRefs: ["func:0x100001200"],
            provenance: .realLocalLoopback,
            errorCode: nil,
            knownSecrets: ["sk-secret-token-1234567890"]
        )

        XCTAssertFalse(envelope.actionSummary.contains("internal chain of thought"))
        XCTAssertFalse(envelope.actionSummary.contains("sk-secret-token-1234567890"))
        XCTAssertTrue(envelope.actionSummary.contains("[REDACTED_REASONING]"))

        let data = try JSONEncoder().encode(envelope)
        let decoded = try JSONDecoder().decode(AgentRuntimeEventEnvelope.self, from: data)
        XCTAssertEqual(decoded, envelope)
        XCTAssertEqual(decoded.schemaVersion, "unbin.agent-event.v1")
    }

    func testPermissionPolicyEvaluatorIsFailClosedAndHonorsScopeRevocationAndExpiry() {
        let readOnlyTool = AgentToolContractDescriptor(
            name: "unbin_search_functions",
            category: "query",
            description: "Search decompiled functions",
            sideEffectClass: .readOnly
        )
        let writeTool = AgentToolContractDescriptor(
            name: "unbin_write_source_candidate",
            category: "reconstruction",
            description: "Write candidate C source file",
            sideEffectClass: .workspaceWrite,
            idempotent: false
        )
        let remoteTool = AgentToolContractDescriptor(
            name: "unbin_remote_model_step",
            category: "ai",
            description: "Invoke remote model",
            sideEffectClass: .remoteModelCall,
            idempotent: false,
            expensiveAction: true
        )

        let now = ISO8601DateFormatter().date(from: "2026-11-28T10:00:00Z")!

        // Read-only allowed by default
        let roDecision = AgentPermissionPolicyEvaluator.evaluate(
            tool: readOnlyTool,
            targetSHA256: "sha-target-1",
            grants: [],
            now: now
        )
        XCTAssertTrue(roDecision.allowed)

        // Write and remote denied by default (fail-closed)
        XCTAssertFalse(AgentPermissionPolicyEvaluator.evaluate(tool: writeTool, targetSHA256: "sha-target-1", grants: [], now: now).allowed)
        XCTAssertFalse(AgentPermissionPolicyEvaluator.evaluate(tool: remoteTool, targetSHA256: "sha-target-1", grants: [], now: now).allowed)

        // Active target-bound grant allows matching target, denies mismatched target
        let activeGrant = AgentPermissionGrant(
            grantID: "grant-1",
            sideEffectClass: .workspaceWrite,
            scope: .sessionOnly,
            targetSHA256: "sha-target-1",
            grantedAtISO8601: "2026-11-28T09:50:00Z",
            expiresAtISO8601: "2026-11-28T11:00:00Z",
            revoked: false
        )
        let allowedDecision = AgentPermissionPolicyEvaluator.evaluate(
            tool: writeTool,
            targetSHA256: "sha-target-1",
            grants: [activeGrant],
            now: now
        )
        XCTAssertTrue(allowedDecision.allowed)
        XCTAssertEqual(allowedDecision.matchedGrantID, "grant-1")

        let mismatchDecision = AgentPermissionPolicyEvaluator.evaluate(
            tool: writeTool,
            targetSHA256: "sha-other-target",
            grants: [activeGrant],
            now: now
        )
        XCTAssertFalse(mismatchDecision.allowed)

        // Revoked grant denies
        var revokedGrant = activeGrant
        revokedGrant.revoked = true
        XCTAssertFalse(AgentPermissionPolicyEvaluator.evaluate(tool: writeTool, targetSHA256: "sha-target-1", grants: [revokedGrant], now: now).allowed)

        // Expired grant denies
        var expiredGrant = activeGrant
        expiredGrant.expiresAtISO8601 = "2026-11-28T09:59:59Z"
        XCTAssertFalse(AgentPermissionPolicyEvaluator.evaluate(tool: writeTool, targetSHA256: "sha-target-1", grants: [expiredGrant], now: now).allowed)
    }

    func testSessionRecordRoundTripsJSONWithBindingAndBudget() throws {
        let session = AgentSessionRecord(
            sessionID: "sess-001",
            binding: AgentSessionBinding(
                projectID: "proj-42",
                targetID: "target-demo",
                targetSHA256: "deadbeef",
                selectedFunctionAddress: "0x100001000",
                workspaceRoot: "/tmp/unbin-ws"
            ),
            state: .running,
            role: .deepAnalysis,
            budget: AIOrchestrationBudget(maxTokens: 32_000, maxWallTimeSeconds: 180, maxEstimatedCostUSD: 0.5, maxToolCalls: 16, maxRemoteCalls: 4),
            usage: AIOrchestrationUsage(tokensUsed: 1200, estimatedCostUSD: 0.01, elapsedSeconds: 3.5, toolCallsUsed: 2, remoteCallsUsed: 0),
            activeGrants: [],
            lastSequenceNumber: 4,
            checkpointDigestSHA256: "cafebabe",
            createdAtISO8601: "2026-11-28T10:00:00Z",
            updatedAtISO8601: "2026-11-28T10:01:00Z"
        )

        let data = try JSONEncoder().encode(session)
        let decoded = try JSONDecoder().decode(AgentSessionRecord.self, from: data)
        XCTAssertEqual(decoded, session)
        XCTAssertEqual(decoded.schemaVersion, "unbin.agent-session.v1")
    }
}
