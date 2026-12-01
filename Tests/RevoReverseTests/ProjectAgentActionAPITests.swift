import Foundation
import XCTest
@testable import RevoReverse

final class ProjectAgentActionAPITests: XCTestCase {
    private func makeTempFixture() throws -> (workspace: URL, binary: URL, sha256: String, context: ProjectAgentActionContext) {
        let workspace = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-action-api-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true)

        // Minimal valid WebAssembly module (\0asm + version 1) so pure-Swift StaticAnalyzer & UnifiedTargetIdentifier succeed without external tools.
        let wasmBytes = Data([0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00])
        let binary = workspace.appendingPathComponent("sample.wasm")
        try wasmBytes.write(to: binary)

        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        let binding = AgentSessionBinding(
            projectID: "proj-action-api",
            targetID: "target-wasm-01",
            targetSHA256: sha256,
            selectedFunctionAddress: "0x100001000",
            workspaceRoot: workspace.path
        )
        let fn = GhidraFunction(
            name: "compute_checksum",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "uint32_t compute_checksum(const uint8_t *buf, size_t len)",
            bodyBytes: 48,
            thunk: false,
            decompilationStatus: "ok",
            calledAddresses: ["0x100001100"],
            pseudocode: "uint32_t compute_checksum(const uint8_t *buf, size_t len) { return 0x42; }"
        )
        let ghidra = GhidraResult(
            schemaVersion: 2,
            program: "sample.wasm",
            languageID: "wasm:LE:32:default",
            compilerSpecID: "default",
            truncated: false,
            functions: [fn],
            sha256: sha256
        )
        let context = ProjectAgentActionContext(
            sessionID: "sess-action-01",
            binding: binding,
            binaryURL: binary,
            workspaceRootURL: workspace,
            ghidraResult: ghidra,
            unknownLedgerURL: nil,
            controlledBuildHandler: { url in "syntax_ok:\(url.lastPathComponent)" },
            boundedDifferentialHandler: { label, _ in "matched:\(label)" },
            remoteReviewHandler: { summary in "reviewed:\(summary)" }
        )
        return (workspace, binary, sha256, context)
    }

    func testCatalogCoversAllRequiredDomainsAndSideEffectBoundaries() {
        let categories = Set(AgentToolCatalog.canonicalDescriptors.map(\.category))
        XCTAssertTrue(categories.contains("project_query"))
        XCTAssertTrue(categories.contains("static_analysis"))
        XCTAssertTrue(categories.contains("function_evidence"))
        XCTAssertTrue(categories.contains("source_candidate"))
        XCTAssertTrue(categories.contains("controlled_build_diff"))
        XCTAssertTrue(categories.contains("evidence_export"))
        XCTAssertTrue(categories.contains("remote_model"))

        XCTAssertEqual(AgentToolCatalog.canonicalDescriptors.count, 16)
        XCTAssertTrue(AgentToolCatalog.readOnlyDescriptors.allSatisfy { !$0.requiresExplicitApproval })
        XCTAssertTrue(AgentToolCatalog.privilegedDescriptors.allSatisfy { $0.requiresExplicitApproval })
    }

    func testReadOnlyActionsSucceedByDefaultWithoutGrants() throws {
        let (workspace, _, _, context) = try makeTempFixture()
        defer { try? FileManager.default.removeItem(at: workspace) }

        let executor = ProjectAgentActionExecutor()

        let overview = executor.execute(.projectOverview, context: context)
        XCTAssertTrue(overview.succeeded)
        XCTAssertTrue(overview.payloadJSON.contains("proj-action-api"))

        let list = executor.execute(.listProjectArtifacts(subdirectory: nil), context: context)
        XCTAssertTrue(list.succeeded)
        XCTAssertTrue(list.payloadJSON.contains("sample.wasm"))

        let format = executor.execute(.inspectTargetFormat, context: context)
        XCTAssertTrue(format.succeeded)
        XCTAssertTrue(format.payloadJSON.contains("wasm"))

        let search = executor.execute(.searchFunctions(query: "checksum", limit: 10), context: context)
        XCTAssertTrue(search.succeeded)
        XCTAssertTrue(search.payloadJSON.contains("compute_checksum"))

        let detail = executor.execute(.getFunctionDetail(addressOrName: "0x100001000"), context: context)
        XCTAssertTrue(detail.succeeded)
        XCTAssertTrue(detail.payloadJSON.contains("<UNTRUSTED_BINARY_DATA"))

        let graph = executor.execute(.getCallGraph(addressOrName: "compute_checksum"), context: context)
        XCTAssertTrue(graph.succeeded)
        XCTAssertTrue(graph.payloadJSON.contains("0x100001100"))

        let unknowns = executor.execute(.listUnknowns(statusFilter: nil), context: context)
        XCTAssertTrue(unknowns.succeeded)

        let feasibility = executor.execute(.evaluateCrossBuildFeasibility, context: context)
        XCTAssertTrue(feasibility.succeeded)

        // When ghidraResult == nil, search_functions returns diagnostic ghidra_loaded=false
        var noGhidraCtx = context
        noGhidraCtx.ghidraResult = nil
        let noGhidraSearch = executor.execute(.searchFunctions(query: "main", limit: 10), context: noGhidraCtx)
        XCTAssertTrue(noGhidraSearch.succeeded)
        XCTAssertTrue(noGhidraSearch.payloadJSON.contains("\"ghidra_loaded\":false"))
    }

    func testPrivilegedActionsFailClosedWithoutGrants() throws {
        let (workspace, _, _, context) = try makeTempFixture()
        defer { try? FileManager.default.removeItem(at: workspace) }

        let executor = ProjectAgentActionExecutor()

        let writeRes = executor.execute(.writeCandidateNote(relativePath: "notes.md", content: "hello"), context: context)
        XCTAssertFalse(writeRes.succeeded)
        XCTAssertEqual(writeRes.errorCode, "permission_denied")

        let buildRes = executor.execute(.runControlledSyntaxCheck(relativeSourcePath: "sample.c"), context: context)
        XCTAssertFalse(buildRes.succeeded)
        XCTAssertEqual(buildRes.errorCode, "permission_denied")

        let diffRes = executor.execute(.runBoundedDifferential(caseLabel: "case1"), context: context)
        XCTAssertFalse(diffRes.succeeded)
        XCTAssertEqual(diffRes.errorCode, "permission_denied")

        let exportRes = executor.execute(.exportEvidenceBundle(relativeOutputPath: "bundle.json"), context: context)
        XCTAssertFalse(exportRes.succeeded)
        XCTAssertEqual(exportRes.errorCode, "permission_denied")

        let remoteRes = executor.execute(.requestRemoteReview(promptSummary: "Check function"), context: context)
        XCTAssertFalse(remoteRes.succeeded)
        XCTAssertEqual(remoteRes.errorCode, "permission_denied")

        XCTAssertEqual(executor.events.filter { $0.kind == .approvalRequested }.count, 5)
    }

    func testScopedGrantsSingleActionConsumptionRevocationAndPathTraversalGuard() throws {
        let (workspace, _, sha256, context) = try makeTempFixture()
        defer { try? FileManager.default.removeItem(at: workspace) }

        let store = AgentPermissionGrantStore()
        let executor = ProjectAgentActionExecutor(grantStore: store)

        // Wrong target SHA-256 grant must be rejected.
        store.issueGrant(sideEffectClass: .workspaceWrite, scope: .sessionOnly, targetSHA256: "wrong_hash")
        let wrongHashRes = executor.execute(.writeCandidateNote(relativePath: "a.md", content: "x"), context: context)
        XCTAssertFalse(wrongHashRes.succeeded)
        XCTAssertEqual(wrongHashRes.errorCode, "permission_denied")

        // Single-action grant succeeds once and is automatically consumed.
        store.issueGrant(sideEffectClass: .workspaceWrite, scope: .singleAction, targetSHA256: sha256)
        let firstWrite = executor.execute(.writeCandidateNote(relativePath: "candidate.c", content: "int ok(void) { return 1; }"), context: context)
        XCTAssertTrue(firstWrite.succeeded)

        let secondWrite = executor.execute(.writeCandidateNote(relativePath: "candidate2.c", content: "int ok2(void) { return 2; }"), context: context)
        XCTAssertFalse(secondWrite.succeeded)
        XCTAssertEqual(secondWrite.errorCode, "permission_denied")

        // Session grant allows export & controlled build, rejects path traversal, and stops working after revoke.
        let writeGrant = store.issueGrant(sideEffectClass: .workspaceWrite, scope: .sessionOnly, targetSHA256: sha256)
        let traversalRes = executor.execute(.writeCandidateNote(relativePath: "../escape.txt", content: "bad"), context: context)
        XCTAssertFalse(traversalRes.succeeded)
        XCTAssertEqual(traversalRes.errorCode, "execution_failed")

        let exportRes = executor.execute(.exportEvidenceBundle(relativeOutputPath: "exports/evidence-bundle"), context: context)
        XCTAssertTrue(exportRes.succeeded)
        XCTAssertTrue(FileManager.default.fileExists(atPath: workspace.appendingPathComponent("exports/evidence-bundle/\(PortableEvidenceBundleService.manifestFileName)").path))

        XCTAssertTrue(store.revokeGrant(grantID: writeGrant.grantID))
        let afterRevoke = executor.execute(.exportEvidenceBundle(relativeOutputPath: "exports/evidence2.json"), context: context)
        XCTAssertFalse(afterRevoke.succeeded)
        XCTAssertEqual(afterRevoke.errorCode, "permission_denied")

        // Controlled build, bounded differential, and remote review with explicit grants.
        store.issueGrant(sideEffectClass: .controlledBuild, scope: .singleAction, targetSHA256: sha256)
        let buildRes = executor.execute(.runControlledSyntaxCheck(relativeSourcePath: "RecoveredCandidates/candidate.c"), context: context)
        XCTAssertTrue(buildRes.succeeded)
        XCTAssertTrue(buildRes.payloadJSON.contains("syntax_ok:candidate.c"))

        store.issueGrant(sideEffectClass: .targetExecution, scope: .singleAction, targetSHA256: sha256)
        let diffRes = executor.execute(.runBoundedDifferential(caseLabel: "smoke"), context: context)
        XCTAssertTrue(diffRes.succeeded)
        XCTAssertTrue(diffRes.payloadJSON.contains("matched:smoke"))

        store.issueGrant(sideEffectClass: .remoteModelCall, scope: .singleAction, targetSHA256: sha256)
        let remoteRes = executor.execute(.requestRemoteReview(promptSummary: "<thinking>secret</thinking>Summarize"), context: context)
        XCTAssertTrue(remoteRes.succeeded)
        XCTAssertFalse(remoteRes.payloadJSON.contains("secret"))
    }
}
