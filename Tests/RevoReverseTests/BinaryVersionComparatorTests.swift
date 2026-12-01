import XCTest
@testable import RevoReverse

final class BinaryVersionComparatorTests: XCTestCase {
    private func compileMachO(source: String, name: String, optFlag: String = "-O0", in dir: URL) throws -> URL {
        let srcURL = dir.appendingPathComponent("\(name).c")
        let binURL = dir.appendingPathComponent(name)
        try source.write(to: srcURL, atomically: true, encoding: .utf8)
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        proc.arguments = ["-arch", "arm64", optFlag, "-o", binURL.path, srcURL.path]
        let errPipe = Pipe()
        proc.standardError = errPipe
        try proc.run()
        proc.waitUntilExit()
        XCTAssertEqual(proc.terminationStatus, 0, String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? "")
        return binURL
    }

    func testCompareRealCompiledMachOV1VsV2() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-bvc-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let v1Src = """
        #include <stdio.h>
        int legacy_helper(int x) { return x * 3 + 1; }
        int shared_compute(int x) { return x + 42; }
        int main(void) {
            printf("v1_banner\\n");
            return legacy_helper(2) + shared_compute(1);
        }
        """
        let v2Src = """
        #include <stdio.h>
        int shared_compute(int x) { return x + 42; }
        int new_feature_v2(int x) { return x * 7; }
        int main(void) {
            printf("v2_banner\\n");
            return new_feature_v2(2) + shared_compute(1);
        }
        """

        let v1Bin = try compileMachO(source: v1Src, name: "app_v1", in: tmp)
        let v2Bin = try compileMachO(source: v2Src, name: "app_v2", in: tmp)

        let report = try BinaryVersionComparator.compareBinaries(baselineURL: v1Bin, candidateURL: v2Bin)
        XCTAssertEqual(report.provenance, BinaryVersionComparator.provenanceTag)
        XCTAssertFalse(report.identicalBytes)
        XCTAssertNotEqual(report.baselineSHA256, report.candidateSHA256)
        XCTAssertTrue(report.symbolsDelta.added.contains { $0.contains("new_feature_v2") })
        XCTAssertTrue(report.symbolsDelta.removed.contains { $0.contains("legacy_helper") })
        XCTAssertGreaterThan(report.symbolsDelta.unchangedCount, 0)

        let selfReport = try BinaryVersionComparator.compareBinaries(baselineURL: v1Bin, candidateURL: v1Bin)
        XCTAssertTrue(selfReport.identicalBytes)
        XCTAssertTrue(selfReport.symbolsDelta.added.isEmpty)
        XCTAssertTrue(selfReport.symbolsDelta.removed.isEmpty)
    }

    func testFunctionComparisonHandlesDriftModificationRenameOptimizationAndFalseMatchNegative() {
        let baseResult = GhidraResult(
            schemaVersion: 2,
            program: "demo_v1",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                // 1. Exact name with address drift, unchanged body
                GhidraFunction(
                    name: "_verify_token",
                    entryAddress: "0x100001000",
                    imageRelativeOffset: "0x1000",
                    signature: "int _verify_token(char *s)",
                    bodyBytes: 120,
                    thunk: false,
                    decompilationStatus: "ok",
                    calledAddresses: ["0x100003000"],
                    pseudocode: "int _verify_token(char *param_1) { int iVar1 = _strlen(param_1); return iVar1 > 8; }"
                ),
                // 2. Exact name with modified body & added callee
                GhidraFunction(
                    name: "_process_order",
                    entryAddress: "0x100001100",
                    imageRelativeOffset: "0x1100",
                    signature: "int _process_order(int n)",
                    bodyBytes: 160,
                    thunk: false,
                    decompilationStatus: "ok",
                    calledAddresses: ["0x100001000"],
                    pseudocode: "int _process_order(int param_1) { if (param_1 < 0) return -1; return param_1 * 2; }"
                ),
                // 3. Stripped/renamed function (matched by structure + callee + string ref)
                GhidraFunction(
                    name: "FUN_100001200",
                    entryAddress: "0x100001200",
                    imageRelativeOffset: "0x1200",
                    signature: "void FUN_100001200(void)",
                    bodyBytes: 200,
                    thunk: false,
                    decompilationStatus: "ok",
                    calledAddresses: ["0x100003000"],
                    pseudocode: "void FUN_100001200(void) { long lVar1 = 0x100008000; _log_msg(lVar1, \"auth_handshake_ok\"); return; }"
                ),
                // 4. Optimized (-O0 -> -O2) size-shifted function
                GhidraFunction(
                    name: "FUN_100001300",
                    entryAddress: "0x100001300",
                    imageRelativeOffset: "0x1300",
                    signature: "int FUN_100001300(int a, int b)",
                    bodyBytes: 260,
                    thunk: false,
                    decompilationStatus: "ok",
                    calledAddresses: ["0x100003000"],
                    pseudocode: "int FUN_100001300(int param_1, int param_2) { int local_10 = param_1 + param_2; _log_msg(\"sum_done\"); return local_10 * 4; }"
                ),
                // 5. Negative false-match case: completely unrelated function removed in v2
                GhidraFunction(
                    name: "FUN_100008000",
                    entryAddress: "0x100008000",
                    imageRelativeOffset: "0x8000",
                    signature: "double FUN_100008000(double x)",
                    bodyBytes: 96,
                    thunk: false,
                    decompilationStatus: "ok",
                    calledAddresses: [],
                    pseudocode: "double FUN_100008000(double x) { return sin(x) * cos(x) + 3.14159; }"
                )
            ],
            sha256: "aaa111",
            strings: [
                GhidraStringReference(address: "0x100008000", imageRelativeOffset: "0x8000", value: "auth_handshake_ok", referencingFunctions: ["0x100001200"]),
                GhidraStringReference(address: "0x100008020", imageRelativeOffset: "0x8020", value: "sum_done", referencingFunctions: ["0x100001300"]),
                GhidraStringReference(address: "0x100008040", imageRelativeOffset: "0x8040", value: "removed_legacy_banner", referencingFunctions: ["0x100008000"])
            ]
        )

        let candResult = GhidraResult(
            schemaVersion: 2,
            program: "demo_v2",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                // 1. Address drifted
                GhidraFunction(
                    name: "_verify_token",
                    entryAddress: "0x100001040",
                    imageRelativeOffset: "0x1040",
                    signature: "int _verify_token(char *s)",
                    bodyBytes: 120,
                    thunk: false,
                    decompilationStatus: "ok",
                    calledAddresses: ["0x100003000"],
                    pseudocode: "int _verify_token(char *param_1) { int iVar2 = _strlen(param_1); return iVar2 > 8; }"
                ),
                // 2. Modified body + new callee
                GhidraFunction(
                    name: "_process_order",
                    entryAddress: "0x100001180",
                    imageRelativeOffset: "0x1180",
                    signature: "int _process_order(int n)",
                    bodyBytes: 210,
                    thunk: false,
                    decompilationStatus: "ok",
                    calledAddresses: ["0x100001040", "0x100003000"],
                    pseudocode: "int _process_order(int param_1) { if (param_1 <= 0) { _audit_reject(); return -2; } return param_1 * 5 + 1; }"
                ),
                // 3. Stripped/renamed & drifted
                GhidraFunction(
                    name: "FUN_100002200",
                    entryAddress: "0x100002200",
                    imageRelativeOffset: "0x2200",
                    signature: "void FUN_100002200(void)",
                    bodyBytes: 204,
                    thunk: false,
                    decompilationStatus: "ok",
                    calledAddresses: ["0x100003000"],
                    pseudocode: "void FUN_100002200(void) { long lVar9 = 0x100009000; _log_msg(lVar9, \"auth_handshake_ok\"); return; }"
                ),
                // 4. Optimized (-O2) smaller body
                GhidraFunction(
                    name: "FUN_100002300",
                    entryAddress: "0x100002300",
                    imageRelativeOffset: "0x2300",
                    signature: "int FUN_100002300(int a, int b)",
                    bodyBytes: 140,
                    thunk: false,
                    decompilationStatus: "ok",
                    calledAddresses: ["0x100003000"],
                    pseudocode: "int FUN_100002300(int param_1, int param_2) { _log_msg(\"sum_done\"); return (param_1 + param_2) * 4; }"
                ),
                // 5. Unrelated new function added in v2 (must NOT match FUN_100008000!)
                GhidraFunction(
                    name: "FUN_100009000",
                    entryAddress: "0x100009000",
                    imageRelativeOffset: "0x9000",
                    signature: "void FUN_100009000(uint8_t *buf, size_t len)",
                    bodyBytes: 312,
                    thunk: false,
                    decompilationStatus: "ok",
                    calledAddresses: ["0x100009999"],
                    pseudocode: "void FUN_100009000(uint8_t *buf, size_t len) { memset(buf, 0, len); socket_close(fd); }"
                )
            ],
            sha256: "bbb222",
            strings: [
                GhidraStringReference(address: "0x100009000", imageRelativeOffset: "0x9000", value: "auth_handshake_ok", referencingFunctions: ["0x100002200"]),
                GhidraStringReference(address: "0x100009020", imageRelativeOffset: "0x9020", value: "sum_done", referencingFunctions: ["0x100002300"]),
                GhidraStringReference(address: "0x100009040", imageRelativeOffset: "0x9040", value: "added_v2_socket_cleanup", referencingFunctions: ["0x100009000"])
            ]
        )

        let report = BinaryVersionComparator.compareGhidraResults(baseline: baseResult, candidate: candResult)
        XCTAssertEqual(report.matchedCount, 4)
        XCTAssertEqual(report.removedFunctions.map(\.name), ["FUN_100008000"])
        XCTAssertEqual(report.addedFunctions.map(\.name), ["FUN_100009000"])
        XCTAssertEqual(report.addedStrings, ["added_v2_socket_cleanup"])
        XCTAssertEqual(report.removedStrings, ["removed_legacy_banner"])

        let verifyMatch = report.matches.first { $0.baselineName == "_verify_token" }
        XCTAssertEqual(verifyMatch?.matchKind, .exactNameAddressDrifted)
        XCTAssertEqual(verifyMatch?.addressDrifted, true)

        let orderMatch = report.matches.first { $0.baselineName == "_process_order" }
        XCTAssertEqual(orderMatch?.matchKind, .exactNameModified)
        XCTAssertTrue(orderMatch?.addedCallees.contains("0x100003000") == true)

        let renamedMatch = report.matches.first { $0.baselineName == "FUN_100001200" }
        XCTAssertEqual(renamedMatch?.candidateName, "FUN_100002200")
        XCTAssertEqual(renamedMatch?.matchKind, .renamedOrStrippedStructural)
        XCTAssertGreaterThanOrEqual(renamedMatch?.confidence ?? 0, 0.85)

        let optMatch = report.matches.first { $0.baselineName == "FUN_100001300" }
        XCTAssertEqual(optMatch?.candidateName, "FUN_100002300")
        XCTAssertEqual(optMatch?.matchKind, .optimizedStructural)
        XCTAssertGreaterThanOrEqual(optMatch?.confidence ?? 0, 0.70)
    }

    func testMCPCompareBinariesEnforcesTargetIsolationAndReturnsDiff() async throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-mcp-bvc-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let v1 = try compileMachO(source: "int f1(void){return 1;} int main(void){return f1();}", name: "m1", in: tmp)
        let v2 = try compileMachO(source: "int f2(void){return 2;} int main(void){return f2();}", name: "m2", in: tmp)

        let server = WorkbenchMCPServer(targets: [
            WorkbenchMCPTarget(id: "v1", name: "m1", binaryURL: v1, facts: nil, ghidraResult: nil, annotations: [:], sourceKind: "binary"),
            WorkbenchMCPTarget(id: "v2", name: "m2", binaryURL: v2, facts: nil, ghidraResult: nil, annotations: [:], sourceKind: "binary")
        ])

        let okLine = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_compare_binaries","arguments":{"baseline_target_id":"v1","candidate_target_id":"v2"}}}"#
        let okStr = await server.handleJSONRPCLine(okLine)
        let okData = try XCTUnwrap(okStr?.data(using: .utf8))
        let okResp = try XCTUnwrap(try JSONSerialization.jsonObject(with: okData) as? [String: Any])
        let result = okResp["result"] as? [String: Any]
        XCTAssertEqual(result?["isError"] as? Bool, false)
        let content = try XCTUnwrap(result?["content"] as? [[String: Any]])
        let payloadText = try XCTUnwrap(content.first?["text"] as? String)
        let decoded = try JSONDecoder().decode(BinaryVersionComparisonReport.self, from: Data(payloadText.utf8))
        XCTAssertFalse(decoded.identicalBytes)
        XCTAssertEqual(decoded.provenance, BinaryVersionComparator.provenanceTag)
        XCTAssertTrue(decoded.symbolsDelta.added.contains { $0.contains("f2") })
        XCTAssertTrue(decoded.symbolsDelta.removed.contains { $0.contains("f1") })

        // Target isolation: reject path traversal
        let badLine = #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"unbin_compare_binaries","arguments":{"baseline_target_id":"../etc/passwd","candidate_target_id":"v2"}}}"#
        let badStr = await server.handleJSONRPCLine(badLine)
        let badData = try XCTUnwrap(badStr?.data(using: .utf8))
        let badResp = try XCTUnwrap(try JSONSerialization.jsonObject(with: badData) as? [String: Any])
        let badResult = badResp["result"] as? [String: Any]
        XCTAssertEqual(badResult?["isError"] as? Bool, true)
    }
}
