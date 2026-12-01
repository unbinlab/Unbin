import Foundation
import XCTest
@testable import RevoReverse

final class PortableEvidenceAndUnknownLedgerTests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-evidence-ledger-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func makeFunction(
        name: String,
        entry: String,
        isThunk: Bool = false,
        decompiledC: String
    ) -> GhidraFunction {
        GhidraFunction(
            name: name,
            entryAddress: entry,
            imageRelativeOffset: "0x1000",
            signature: "int \(name)(void)",
            bodyBytes: 64,
            thunk: isThunk,
            decompilationStatus: decompiledC.isEmpty ? "failed" : "ok",
            calledAddresses: [],
            pseudocode: decompiledC
        )
    }

    private func makeGhidraResult(name: String, sha: String, functions: [GhidraFunction]) -> GhidraResult {
        GhidraResult(
            schemaVersion: 1,
            program: name,
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: functions,
            sha256: sha,
            strings: []
        )
    }

    func testUnknownLedgerLifecycleAndFailClosedResolution() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        var store = UnknownLedgerStore(targetName: "sample.bin", targetSHA256: "abc123")
        let entry = try store.record(
            id: "unk-1",
            category: .decompilationFailure,
            title: "Opaque helper",
            detail: "Helper function failed decompilation.",
            functionAddress: "0x100004000",
            severity: .high
        )
        XCTAssertEqual(entry.status, .open)

        // Duplicate ID must fail
        XCTAssertThrowsError(try store.record(
            id: "unk-1",
            category: .other,
            title: "Dup",
            detail: "Dup detail"
        ))

        // Resolving without evidence_refs or resolution_summary must fail closed
        XCTAssertThrowsError(try store.update(id: "unk-1", status: .resolved))
        XCTAssertThrowsError(try store.update(
            id: "unk-1",
            status: .resolved,
            evidenceRefs: ["ghidra:0x100004000"],
            resolutionSummary: "   "
        ))
        XCTAssertFalse(store.verifyResolution(id: "unk-1").verified)

        // Resolving with both evidence_refs and resolution_summary succeeds
        let resolved = try store.update(
            id: "unk-1",
            status: .resolved,
            evidenceRefs: ["ghidra:0x100004000", "diff:test_helper"],
            resolutionSummary: "Manually verified assembly and confirmed equivalent C helper."
        )
        XCTAssertEqual(resolved.status, .resolved)
        let verification = store.verifyResolution(id: "unk-1")
        XCTAssertTrue(verification.verified)
        XCTAssertTrue(verification.issues.isEmpty)

        // Persist and reload
        let ledgerURL = dir.appendingPathComponent("unknown-ledger.json")
        try store.save(to: ledgerURL)
        let reloaded = try UnknownLedgerStore.load(from: ledgerURL)
        XCTAssertEqual(reloaded.document, store.document)
        XCTAssertEqual(reloaded.list(status: .resolved, severity: .high).count, 1)
    }

    func testReconstructionCoverageTiersAndDerivedUnknowns() {
        let goodFn = makeFunction(name: "_compute", entry: "0x100001000", decompiledC: "int _compute(void) { return 42; }")
        let badFn = makeFunction(name: "_broken", entry: "0x100001100", decompiledC: "/* DECOMPILATION FAILED */")
        let thunkFn = makeFunction(name: "_printf", entry: "0x100001200", isThunk: true, decompiledC: "")

        let fullResult = makeGhidraResult(name: "full", sha: "sha-full", functions: [goodFn, thunkFn])
        let fullCoverage = ReconstructionCoverageEvaluator.evaluate(
            targetName: "full",
            facts: nil,
            ghidraResult: fullResult,
            unknownLedger: nil
        )
        XCTAssertEqual(fullCoverage.readinessTier, "full_project")
        XCTAssertEqual(fullCoverage.decompilationCoverageRate, 1.0, accuracy: 0.001)
        XCTAssertEqual(fullCoverage.openUnknownCount, 0)

        let partialResult = makeGhidraResult(name: "partial", sha: "sha-partial", functions: [goodFn, badFn, thunkFn])
        let partialCoverage = ReconstructionCoverageEvaluator.evaluate(
            targetName: "partial",
            facts: nil,
            ghidraResult: partialResult,
            unknownLedger: nil
        )
        XCTAssertEqual(partialCoverage.readinessTier, "partial_recovery")
        XCTAssertEqual(partialCoverage.decompilationCoverageRate, 0.5, accuracy: 0.001)
        XCTAssertEqual(partialCoverage.openUnknownCount, 1)

        let encryptedFacts = FileFacts(
            name: "enc",
            format: "Mach-O",
            platform: "iOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 4096,
            sha256: "sha-enc",
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: true,
            dependencies: [],
            resources: [],
            symbols: [],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: []
        )
        let encryptedCoverage = ReconstructionCoverageEvaluator.evaluate(
            targetName: "enc",
            facts: encryptedFacts,
            ghidraResult: fullResult,
            unknownLedger: nil
        )
        XCTAssertEqual(encryptedCoverage.readinessTier, "static_investigation_only")
        XCTAssertEqual(encryptedCoverage.criticalUnknownCount, 1)
    }

    func testPortableEvidenceBundleExportVerifyAndTamperDetection() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let ghidra = makeGhidraResult(
            name: "sample",
            sha: "sha-bundle-1",
            functions: [makeFunction(name: "_main", entry: "0x100001000", decompiledC: "int _main(void) { return 0; }")]
        )
        var ledger = UnknownLedgerStore(targetName: "sample", targetSHA256: "sha-bundle-1")
        _ = try ledger.record(
            id: "unk-edge",
            category: .untestedBranchOrState,
            title: "Error path untested",
            detail: "Null pointer branch was not exercised.",
            severity: .low
        )

        // Reject unsafe relative path
        XCTAssertThrowsError(try PortableEvidenceBundleService.exportBundle(
            to: dir.appendingPathComponent("bad"),
            targetName: "sample",
            facts: nil,
            ghidraResult: ghidra,
            unknownLedger: ledger.document,
            extraArtifacts: [(relativePath: "../escape.txt", role: "extra", data: Data("x".utf8))]
        ))

        let bundleDir = dir.appendingPathComponent("bundle", isDirectory: true)
        let manifest = try PortableEvidenceBundleService.exportBundle(
            to: bundleDir,
            targetName: "sample",
            facts: nil,
            ghidraResult: ghidra,
            unknownLedger: ledger.document
        )
        XCTAssertEqual(manifest.schema, PortableEvidenceBundleManifest.currentSchema)
        XCTAssertTrue(manifest.nonExecutionGuarantee)
        XCTAssertEqual(manifest.readinessTier, "full_project")
        XCTAssertEqual(manifest.openUnknownCount, 1)

        let okVerification = PortableEvidenceBundleService.verifyAndImportBundle(from: bundleDir)
        XCTAssertTrue(okVerification.valid, "Expected valid bundle, got issues: \(okVerification.issues)")
        XCTAssertEqual(okVerification.unknownLedger?.entries.count, 1)

        // Tamper with coverage-report.json -> must fail closed
        let covURL = bundleDir.appendingPathComponent(PortableEvidenceBundleService.coverageFileName)
        try Data("{\"tampered\":true}".utf8).write(to: covURL)
        let tampered = PortableEvidenceBundleService.verifyAndImportBundle(from: bundleDir)
        XCTAssertFalse(tampered.valid)
        XCTAssertTrue(tampered.issues.contains { $0.contains("SHA-256 mismatch") })
    }

    private func callMCPTool(
        _ server: WorkbenchMCPServer,
        id: String,
        name: String,
        arguments: [String: Any]
    ) async throws -> [String: Any] {
        let req: [String: Any] = [
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": ["name": name, "arguments": arguments]
        ]
        let reqData = try JSONSerialization.data(withJSONObject: req)
        let reqLine = String(decoding: reqData, as: UTF8.self)
        let respLine = await server.handleJSONRPCLine(reqLine)
        let respData = Data((respLine ?? "{}").utf8)
        let respObj = try JSONSerialization.jsonObject(with: respData) as? [String: Any]
        return (respObj?["result"] as? [String: Any]) ?? [:]
    }

    func testMCPReadOnlyUnknownsCoverageAndEvidenceBundleTools() async throws {
        let ghidra = makeGhidraResult(
            name: "mcp-sample",
            sha: "sha-mcp-1",
            functions: [
                makeFunction(name: "_ok", entry: "0x100001000", decompiledC: "int _ok(void) { return 1; }"),
                makeFunction(name: "_fail", entry: "0x100001100", decompiledC: "")
            ]
        )
        let target = WorkbenchMCPTarget(
            id: "target_ev",
            name: "mcp-sample",
            binaryURL: nil,
            facts: nil,
            ghidraResult: ghidra,
            annotations: [:],
            sourceKind: "ghidra_json"
        )
        let server = WorkbenchMCPServer(targets: [target])

        let unknownsResult = try await callMCPTool(server, id: "1", name: "unbin_list_unknowns", arguments: ["target_id": "target_ev"])
        XCTAssertEqual(unknownsResult["isError"] as? Bool, false)

        let covResult = try await callMCPTool(server, id: "2", name: "unbin_evaluate_reconstruction_coverage", arguments: ["target_id": "target_ev"])
        XCTAssertEqual(covResult["isError"] as? Bool, false)

        let bundleResult = try await callMCPTool(server, id: "3", name: "unbin_inspect_evidence_bundle", arguments: ["target_id": "target_ev"])
        XCTAssertEqual(bundleResult["isError"] as? Bool, false)

        // Path traversal must be rejected
        let badResult = try await callMCPTool(server, id: "4", name: "unbin_list_unknowns", arguments: ["target_id": "../etc/passwd"])
        XCTAssertEqual(badResult["isError"] as? Bool, true)
    }
}
