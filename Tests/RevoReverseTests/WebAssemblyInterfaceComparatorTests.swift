import Foundation
import XCTest
@testable import RevoReverse

final class WebAssemblyInterfaceComparatorTests: XCTestCase {
    private func encodeU32LEB(_ value: UInt32) -> [UInt8] {
        var v = value
        var out: [UInt8] = []
        repeat {
            var byte = UInt8(v & 0x7F)
            v >>= 7
            if v != 0 { byte |= 0x80 }
            out.append(byte)
        } while v != 0
        return out
    }

    private func encodeString(_ s: String) -> [UInt8] {
        let utf8 = Array(s.utf8)
        return encodeU32LEB(UInt32(utf8.count)) + utf8
    }

    private func makeSection(id: UInt8, payload: [UInt8]) -> [UInt8] {
        [id] + encodeU32LEB(UInt32(payload.count)) + payload
    }

    private func buildWasmModule(
        imports: [(module: String, name: String, kind: UInt8, typeIdx: UInt32)] = [],
        funcTypeIndices: [UInt32] = [0],
        exports: [(name: String, kind: UInt8, index: UInt32)] = [],
        customSections: [String] = []
    ) -> Data {
        var bytes: [UInt8] = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]

        // Type section (id=1): 2 function types: () -> () and (i32) -> (i32)
        var typePayload: [UInt8] = encodeU32LEB(2)
        typePayload += [0x60, 0x00, 0x00] // type 0: () -> ()
        typePayload += [0x60, 0x01, 0x7F, 0x01, 0x7F] // type 1: (i32) -> (i32)
        bytes += makeSection(id: 1, payload: typePayload)

        // Import section (id=2)
        if !imports.isEmpty {
            var impPayload: [UInt8] = encodeU32LEB(UInt32(imports.count))
            for imp in imports {
                impPayload += encodeString(imp.module)
                impPayload += encodeString(imp.name)
                impPayload.append(imp.kind)
                if imp.kind == 0x00 {
                    impPayload += encodeU32LEB(imp.typeIdx)
                } else if imp.kind == 0x02 {
                    // memory: flags=0, initial=1
                    impPayload += [0x00, 0x01]
                }
            }
            bytes += makeSection(id: 2, payload: impPayload)
        }

        // Function section (id=3)
        if !funcTypeIndices.isEmpty {
            var funcPayload: [UInt8] = encodeU32LEB(UInt32(funcTypeIndices.count))
            for idx in funcTypeIndices {
                funcPayload += encodeU32LEB(idx)
            }
            bytes += makeSection(id: 3, payload: funcPayload)
        }

        // Memory section (id=5): 1 memory with initial=1
        bytes += makeSection(id: 5, payload: [0x01, 0x00, 0x01])

        // Export section (id=7)
        if !exports.isEmpty {
            var expPayload: [UInt8] = encodeU32LEB(UInt32(exports.count))
            for exp in exports {
                expPayload += encodeString(exp.name)
                expPayload.append(exp.kind)
                expPayload += encodeU32LEB(exp.index)
            }
            bytes += makeSection(id: 7, payload: expPayload)
        }

        // Code section (id=10): minimal empty bodies
        if !funcTypeIndices.isEmpty {
            var codePayload: [UInt8] = encodeU32LEB(UInt32(funcTypeIndices.count))
            for _ in funcTypeIndices {
                // body size=2, 0 locals, end (0x0B)
                codePayload += [0x02, 0x00, 0x0B]
            }
            bytes += makeSection(id: 10, payload: codePayload)
        }

        // Custom sections (id=0)
        for name in customSections {
            bytes += makeSection(id: 0, payload: encodeString(name) + [0x00])
        }

        return Data(bytes)
    }

    func testIdenticalAndAdditiveWasmComparison() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("wasm-cmp-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let baseURL = dir.appendingPathComponent("v1.wasm")
        let additiveURL = dir.appendingPathComponent("v2.wasm")

        let v1 = buildWasmModule(
            imports: [("env", "log", 0x00, 0)],
            funcTypeIndices: [0],
            exports: [("run", 0x00, 1), ("memory", 0x02, 0)],
            customSections: ["producers"]
        )
        let v2 = buildWasmModule(
            imports: [],
            funcTypeIndices: [0, 1],
            exports: [("run", 0x00, 0), ("memory", 0x02, 0), ("compute", 0x00, 1)],
            customSections: ["producers", "target_features"]
        )
        try v1.write(to: baseURL)
        try v2.write(to: additiveURL)

        let same = try WebAssemblyInterfaceComparator.compare(baselineURL: baseURL, candidateURL: baseURL)
        XCTAssertEqual(same.verdict, "identical_binary")
        XCTAssertTrue(same.isIdenticalBinary)
        XCTAssertTrue(same.isABICompatible)
        XCTAssertTrue(same.breakingChanges.isEmpty)

        let diff = try WebAssemblyInterfaceComparator.compare(baselineURL: baseURL, candidateURL: additiveURL)
        XCTAssertEqual(diff.verdict, "additive_change")
        XCTAssertFalse(diff.isIdenticalBinary)
        XCTAssertTrue(diff.isABICompatible)
        XCTAssertTrue(diff.breakingChanges.isEmpty)
        XCTAssertEqual(diff.addedExports.map(\.name), ["compute"])
        XCTAssertEqual(diff.removedImports.map(\.name), ["log"])
        XCTAssertEqual(diff.addedCustomSections, ["target_features"])
        XCTAssertEqual(diff.definedFunctionCountDelta, 1)
    }

    func testBreakingWasmComparisonDetectsRemovedExportChangedKindAndAddedWASIImport() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("wasm-break-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let baseURL = dir.appendingPathComponent("base.wasm")
        let breakURL = dir.appendingPathComponent("breaking.wasm")

        let base = buildWasmModule(
            imports: [("env", "helper", 0x00, 0)],
            funcTypeIndices: [0],
            exports: [("alpha", 0x00, 1), ("beta", 0x00, 1)]
        )
        let breaking = buildWasmModule(
            imports: [
                ("env", "helper", 0x00, 1), // signature changed: ()->() to (i32)->(i32)
                ("wasi_snapshot_preview1", "fd_write", 0x00, 1) // new required WASI import
            ],
            funcTypeIndices: [0],
            exports: [("alpha", 0x02, 0)] // kind changed func->memory; beta removed
        )
        try base.write(to: baseURL)
        try breaking.write(to: breakURL)

        let diff = try WebAssemblyInterfaceComparator.compare(baselineURL: baseURL, candidateURL: breakURL)
        XCTAssertEqual(diff.verdict, "breaking_change")
        XCTAssertFalse(diff.isABICompatible)
        XCTAssertEqual(diff.removedExports.map(\.name), ["beta"])
        XCTAssertEqual(diff.changedExports.map(\.name), ["alpha"])
        XCTAssertEqual(diff.addedWASIImports, ["wasi_snapshot_preview1.fd_write"])
        XCTAssertEqual(diff.changedImports.count, 1)
        XCTAssertGreaterThanOrEqual(diff.breakingChanges.count, 4)
    }

    func testFailClosedOnInvalidWasm() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("wasm-bad-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let goodURL = dir.appendingPathComponent("good.wasm")
        let badURL = dir.appendingPathComponent("bad.wasm")
        try buildWasmModule(exports: [("ok", 0x00, 0)]).write(to: goodURL)
        try Data("NOT_WASM".utf8).write(to: badURL)

        XCTAssertThrowsError(
            try WebAssemblyInterfaceComparator.compare(baselineURL: goodURL, candidateURL: badURL)
        )
    }

    func testMCPCompareWasmInterfacesAndSecurityGuards() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("wasm-mcp-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let v1URL = dir.appendingPathComponent("v1.wasm")
        let v2URL = dir.appendingPathComponent("v2.wasm")
        try buildWasmModule(exports: [("init", 0x00, 0)]).write(to: v1URL)
        try buildWasmModule(exports: [("init", 0x00, 0), ("extra", 0x00, 0)]).write(to: v2URL)

        let server = WorkbenchMCPServer(targets: [
            WorkbenchMCPTarget(id: "wasm_v1", name: "v1.wasm", binaryURL: v1URL, annotations: [:], sourceKind: "wasm"),
            WorkbenchMCPTarget(id: "wasm_v2", name: "v2.wasm", binaryURL: v2URL, annotations: [:], sourceKind: "wasm")
        ])

        let okArgs = try JSONSerialization.data(withJSONObject: [
            "baseline_target_id": "wasm_v1",
            "candidate_target_id": "wasm_v2"
        ])
        let okRes = await server.callToolForCLI(name: "unbin_compare_wasm_interfaces", argumentsJSON: okArgs)
        XCTAssertFalse(okRes.isError)
        XCTAssertTrue(okRes.text.contains("additive_change"))
        XCTAssertTrue(okRes.text.contains("extra"))

        let pathArgs = try JSONSerialization.data(withJSONObject: [
            "baseline_target_id": "wasm_v1",
            "candidate_target_id": "wasm_v2",
            "path": "/etc/passwd"
        ])
        let pathRes = await server.callToolForCLI(name: "unbin_compare_wasm_interfaces", argumentsJSON: pathArgs)
        XCTAssertTrue(pathRes.isError)
        XCTAssertTrue(pathRes.text.contains("TARGET_ISOLATION_VIOLATION"))

        let execArgs = try JSONSerialization.data(withJSONObject: [
            "baseline_target_id": "wasm_v1",
            "candidate_target_id": "wasm_v2",
            "allow_execute": true
        ])
        let execRes = await server.callToolForCLI(name: "unbin_compare_wasm_interfaces", argumentsJSON: execArgs)
        XCTAssertTrue(execRes.isError)
        XCTAssertTrue(execRes.text.contains("PERMISSION_DENIED_READ_ONLY"))
    }
}
