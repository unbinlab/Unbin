import Foundation
import XCTest
@testable import RevoReverse

final class WorkbenchMCPServerTests: XCTestCase {
    private func makeFixtureTarget() -> WorkbenchMCPTarget {
        let ghidra = GhidraResult(
            schemaVersion: 1,
            program: "fixture_sample",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "int main(int argc, char **argv)",
                    bodyBytes: 96,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: ["0x100003f60"],
                    pseudocode: "int main(int argc, char **argv) { return verify_token(argv[1]); }"
                ),
                GhidraFunction(
                    name: "_verify_token",
                    entryAddress: "0x100003f60",
                    imageRelativeOffset: "0x3f60",
                    signature: "int verify_token(const char *s)",
                    bodyBytes: 128,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: ["0x100003fc0"],
                    pseudocode: "int verify_token(const char *s) { return strcmp(s, \"UNBIN_OK\") == 0; }"
                ),
                GhidraFunction(
                    name: "_strcmp",
                    entryAddress: "0x100003fc0",
                    imageRelativeOffset: "0x3fc0",
                    signature: "int strcmp(const char *a, const char *b)",
                    bodyBytes: 16,
                    thunk: true,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: "int strcmp(const char *a, const char *b) { return 0; }"
                )
            ],
            sha256: "deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678",
            strings: [
                GhidraStringReference(
                    address: "0x100004010",
                    imageRelativeOffset: "0x4010",
                    value: "UNBIN_OK",
                    referencingFunctions: ["0x100003f60"]
                ),
                GhidraStringReference(
                    address: "0x100004020",
                    imageRelativeOffset: "0x4020",
                    value: "com.example.unbin.entitlement",
                    referencingFunctions: ["0x100003f00"]
                )
            ]
        )
        let facts = FileFacts(
            name: "fixture_sample",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: "com.example.unbin.fixture",
            architectures: ["arm64"],
            bytes: 4096,
            sha256: ghidra.sha256,
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: [],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            loadCommands: ["LC_SEGMENT_64", "LC_MAIN"],
            entitlements: ["com.example.unbin.entitlement": "true"],
            warnings: []
        )
        return WorkbenchMCPTarget(
            id: "sample_target",
            name: "fixture_sample",
            binaryURL: nil,
            facts: facts,
            ghidraResult: ghidra,
            annotations: [:],
            sourceKind: "ghidra_json"
        )
    }

    private func decodeJSON(_ line: String?) throws -> [String: Any] {
        let raw = try XCTUnwrap(line)
        let data = try XCTUnwrap(raw.data(using: .utf8))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    private func decodeToolPayload(_ response: [String: Any]) throws -> (isError: Bool, payload: [String: Any]) {
        let result = try XCTUnwrap(response["result"] as? [String: Any])
        let isError = try XCTUnwrap(result["isError"] as? Bool)
        let content = try XCTUnwrap(result["content"] as? [[String: Any]])
        let text = try XCTUnwrap(content.first?["text"] as? String)
        let data = try XCTUnwrap(text.data(using: .utf8))
        let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        return (isError, payload)
    }

    func testInitializeVersionNegotiationAndToolDiscovery() async throws {
        let server = WorkbenchMCPServer(targets: [makeFixtureTarget()])

        // Negotiate 2024-11-05
        let init2024 = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"swift-test","version":"1.0"}}}"#
        ))
        let res2024 = try XCTUnwrap(init2024["result"] as? [String: Any])
        XCTAssertEqual(res2024["protocolVersion"] as? String, "2024-11-05")

        // Negotiate 2025-03-26
        let init2025 = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"swift-test","version":"1.0"}}}"#
        ))
        let res2025 = try XCTUnwrap(init2025["result"] as? [String: Any])
        XCTAssertEqual(res2025["protocolVersion"] as? String, "2025-03-26")

        // Notification returns nil
        let notif = await server.handleJSONRPCLine(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        XCTAssertNil(notif)

        // List tools
        let toolsResp = try decodeJSON(await server.handleJSONRPCLine(#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#))
        let toolsResult = try XCTUnwrap(toolsResp["result"] as? [String: Any])
        let tools = try XCTUnwrap(toolsResult["tools"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(tools.count, 9)
        for tool in tools {
            let annotations = try XCTUnwrap(tool["annotations"] as? [String: Any])
            XCTAssertEqual(annotations["readOnlyHint"] as? Bool, true)
            XCTAssertEqual(annotations["destructiveHint"] as? Bool, false)
            XCTAssertEqual(annotations["openWorldHint"] as? Bool, false)
        }
    }

    func testStaticInvestigationPaginationAndMachOEvidence() async throws {
        let server = WorkbenchMCPServer(targets: [makeFixtureTarget()])

        // Search functions with pagination limit=2
        let page1Resp = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"unbin_search_functions","arguments":{"target_id":"sample_target","offset":0,"limit":2}}}"#
        ))
        let (isErr1, page1) = try decodeToolPayload(page1Resp)
        XCTAssertFalse(isErr1)
        XCTAssertEqual(page1["total"] as? Int, 3)
        XCTAssertEqual(page1["hasMore"] as? Bool, true)
        XCTAssertEqual((page1["items"] as? [[String: Any]])?.count, 2)

        // Get function detail
        let detailResp = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"unbin_get_function_detail","arguments":{"target_id":"sample_target","entry_address":"0x100003f60"}}}"#
        ))
        let (isErr2, detail) = try decodeToolPayload(detailResp)
        XCTAssertFalse(isErr2)
        XCTAssertEqual(detail["name"] as? String, "_verify_token")
        XCTAssertTrue((detail["pseudocode"] as? String ?? "").contains("UNBIN_OK"))

        // Search strings
        let strResp = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"unbin_search_strings","arguments":{"target_id":"sample_target","query":"UNBIN_OK"}}}"#
        ))
        let (isErr3, strings) = try decodeToolPayload(strResp)
        XCTAssertFalse(isErr3)
        XCTAssertEqual(strings["total"] as? Int, 1)

        // Call graph
        let cgResp = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"unbin_get_call_graph","arguments":{"target_id":"sample_target","entry_address":"0x100003f60","direction":"both","depth":2}}}"#
        ))
        let (isErr4, cg) = try decodeToolPayload(cgResp)
        XCTAssertFalse(isErr4)
        XCTAssertGreaterThanOrEqual((cg["nodes"] as? [[String: Any]])?.count ?? 0, 2)

        // Correlate Mach-O evidence
        let machoResp = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"unbin_correlate_macho_evidence","arguments":{"target_id":"sample_target"}}}"#
        ))
        let (isErr5, macho) = try decodeToolPayload(machoResp)
        XCTAssertFalse(isErr5)
        let links = try XCTUnwrap(macho["links"] as? [[String: Any]])
        XCTAssertEqual(links.count, 1)
        XCTAssertEqual(links.first?["kind"] as? String, "entitlement")
    }

    func testStructuredErrorsIsolationPermissionsAndCancellation() async throws {
        let server = WorkbenchMCPServer(targets: [makeFixtureTarget()])

        // 1. Target isolation violation via path traversal
        let traversalResp = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"unbin_get_target_overview","arguments":{"target_id":"../etc/passwd"}}}"#
        ))
        let (isErr1, p1) = try decodeToolPayload(traversalResp)
        XCTAssertTrue(isErr1)
        XCTAssertEqual(p1["error_code"] as? String, "TARGET_ISOLATION_VIOLATION")

        // 2. Arbitrary path argument rejected
        let pathResp = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"unbin_inspect_static_facts","arguments":{"path":"/bin/ls"}}}"#
        ))
        let (isErr2, p2) = try decodeToolPayload(pathResp)
        XCTAssertTrue(isErr2)
        XCTAssertEqual(p2["error_code"] as? String, "TARGET_ISOLATION_VIOLATION")

        // 3. Read-only permission enforcement
        let execResp = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"unbin_get_target_overview","arguments":{"mode":"execute"}}}"#
        ))
        let (isErr3, p3) = try decodeToolPayload(execResp)
        XCTAssertTrue(isErr3)
        XCTAssertEqual(p3["error_code"] as? String, "PERMISSION_DENIED_READ_ONLY")

        // 4. Unknown tool
        let unknownResp = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"unbin_nonexistent_tool","arguments":{}}}"#
        ))
        let (isErr4, p4) = try decodeToolPayload(unknownResp)
        XCTAssertTrue(isErr4)
        XCTAssertEqual(p4["error_code"] as? String, "UNKNOWN_TOOL")

        // 5. Request cancellation via notifications/cancelled
        _ = await server.handleJSONRPCLine(#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}"#)
        let cancelledResp = try decodeJSON(await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"unbin_search_functions","arguments":{"target_id":"sample_target"}}}"#
        ))
        let (isErr5, p5) = try decodeToolPayload(cancelledResp)
        XCTAssertTrue(isErr5)
        XCTAssertEqual(p5["error_code"] as? String, "CANCELLED")
    }

    func testProjectRootLoadsCanonicalGhidraFunctionsAndDeduplicatesAnnotations() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("revo-mcp-root-\(UUID().uuidString)", isDirectory: true)
        let projectsRoot = tempDir.appendingPathComponent("Projects", isDirectory: true)
        let projID = "proj-mcp-1"
        let projDir = projectsRoot.appendingPathComponent(projID, isDirectory: true)
        let ghidraDir = projDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let target = makeFixtureTarget()
        let ghidra = try XCTUnwrap(target.ghidraResult)
        try JSONEncoder.revo.encode(ghidra).write(to: ghidraDir.appendingPathComponent("functions.json"))

        let binaryURL = projDir.appendingPathComponent("sample_target")
        try Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: binaryURL)

        try await MainActor.run {
            let store = ProjectStore(root: projectsRoot)
            defer { try? store.close() }
            let project = StudyProject(
                id: projID,
                name: "sample_target",
                originalName: "sample_target",
                sourcePath: binaryURL.path,
                createdAt: Date(),
                updatedAt: Date(),
                state: .completed,
                depth: .standard,
                stage: "静态检查完成",
                stageDetail: "completed",
                completedStages: ["Ghidra 反编译"],
                facts: target.facts,
                evidence: []
            )
            try store.save(project)
            let older = WorkbenchAnnotation(
                projectID: projID,
                targetAddress: "0x100003f60",
                originalName: "_verify_token",
                customName: "old_name",
                note: nil,
                updatedAt: Date(timeIntervalSince1970: 100)
            )
            let newer = WorkbenchAnnotation(
                projectID: projID,
                targetAddress: "0x100003f60",
                originalName: "_verify_token",
                customName: "verify_token_v2",
                note: "latest",
                updatedAt: Date(timeIntervalSince1970: 200)
            )
            try store.saveAnnotation(older)
            try store.saveAnnotation(newer)
        }

        let loaded = try await WorkbenchMCPCLI.loadTargets(from: ["--project-root", projectsRoot.path])
        XCTAssertEqual(loaded.count, 1)
        let loadedTarget = try XCTUnwrap(loaded.first)
        XCTAssertEqual(loadedTarget.ghidraResult?.functions.count, ghidra.functions.count)
        XCTAssertEqual(loadedTarget.annotations["0x100003f60"]?.customName, "verify_token_v2")
    }
}
