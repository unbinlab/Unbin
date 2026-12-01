import Foundation
import XCTest
@testable import RevoReverse

final class WebAssemblyAnalyzerTests: XCTestCase {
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

    private func encodeString(_ str: String) -> [UInt8] {
        let utf8 = Array(str.utf8)
        return encodeU32LEB(UInt32(utf8.count)) + utf8
    }

    private func makeSection(id: UInt8, payload: [UInt8]) -> [UInt8] {
        [id] + encodeU32LEB(UInt32(payload.count)) + payload
    }

    private func buildSampleWasmModule() -> Data {
        var bytes: [UInt8] = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]

        // Type section: 1 type (i32, i32) -> i32
        let typePayload: [UInt8] = [0x01, 0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F]
        bytes += makeSection(id: 1, payload: typePayload)

        // Import section: 1 WASI import wasi_snapshot_preview1.fd_write (func type 0)
        var importPayload: [UInt8] = [0x01]
        importPayload += encodeString("wasi_snapshot_preview1")
        importPayload += encodeString("fd_write")
        importPayload += [0x00, 0x00]
        bytes += makeSection(id: 2, payload: importPayload)

        // Function section: 1 defined function using type 0
        bytes += makeSection(id: 3, payload: [0x01, 0x00])

        // Memory section: 1 memory, min=1 page
        bytes += makeSection(id: 5, payload: [0x01, 0x00, 0x01])

        // Export section: 2 exports (func "add" #1, memory "memory" #0)
        var exportPayload: [UInt8] = [0x02]
        exportPayload += encodeString("add") + [0x00, 0x01]
        exportPayload += encodeString("memory") + [0x02, 0x00]
        bytes += makeSection(id: 7, payload: exportPayload)

        // Start section: func #1
        bytes += makeSection(id: 8, payload: [0x01])

        // Code section: 1 body (local.get 0; local.get 1; i32.add; end)
        let body: [UInt8] = [0x00, 0x20, 0x00, 0x20, 0x01, 0x6A, 0x0B]
        let codePayload: [UInt8] = [0x01] + encodeU32LEB(UInt32(body.count)) + body
        bytes += makeSection(id: 10, payload: codePayload)

        // Data section: 1 segment with printable ASCII string "unbin_wasm_marker"
        let marker = Array("unbin_wasm_marker".utf8)
        let dataPayload: [UInt8] = [0x01, 0x00, 0x41, 0x00, 0x0B] + encodeU32LEB(UInt32(marker.count)) + marker
        bytes += makeSection(id: 11, payload: dataPayload)

        // Custom "name" section with function name subsection (id=1): func#1 -> "add_impl"
        var funcNameSub: [UInt8] = [0x01, 0x01] + encodeString("add_impl")
        funcNameSub = [0x01] + encodeU32LEB(UInt32(funcNameSub.count)) + funcNameSub
        let customPayload = encodeString("name") + funcNameSub
        bytes += makeSection(id: 0, payload: customPayload)

        return Data(bytes)
    }

    func testInspectValidWasmModuleStaticPluginAndMCP() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-wasm-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let wasmURL = tmpDir.appendingPathComponent("sample.wasm")
        try buildSampleWasmModule().write(to: wasmURL)

        let report = try WebAssemblyAnalyzer.inspectWasm(at: wasmURL)
        XCTAssertEqual(report.version, 1)
        XCTAssertEqual(report.architecture, "wasm32")
        XCTAssertEqual(report.types.count, 1)
        XCTAssertEqual(report.types[0].display, "(i32, i32) -> i32")
        XCTAssertEqual(report.imports.count, 1)
        XCTAssertTrue(report.isWASI)
        XCTAssertEqual(report.wasiImports, ["wasi_snapshot_preview1.fd_write"])
        XCTAssertEqual(report.exports.map(\.name), ["add", "memory"])
        XCTAssertEqual(report.definedFunctionCount, 1)
        XCTAssertEqual(report.codeBodyCount, 1)
        XCTAssertEqual(report.startFunctionIndex, 1)
        XCTAssertEqual(report.memoryCount, 1)
        XCTAssertEqual(report.customSections, ["name"])
        XCTAssertEqual(report.functionNames, ["func#1:add_impl"])
        XCTAssertTrue(report.extractedStrings.contains("unbin_wasm_marker"))
        XCTAssertEqual(report.provenance, WebAssemblyAnalyzer.provenanceTag)

        let facts = try StaticAnalyzer.inspect(wasmURL)
        XCTAssertEqual(facts.format, "WebAssembly")
        XCTAssertEqual(facts.architectures, ["wasm32"])
        XCTAssertEqual(facts.entryFileOffset, 1)
        XCTAssertTrue(facts.symbols.contains("func:add#1"))

        let artifact = try BackendPluginRegistry.shared.analyze(url: wasmURL)
        XCTAssertEqual(artifact.backendID, "unbin.builtin.wasm-static")
        XCTAssertEqual(artifact.capabilityProfile.staticAnalysis, .verified)
        XCTAssertEqual(artifact.capabilityProfile.behavioralVerification, .unsupported)

        let server = WorkbenchMCPServer(targets: [
            WorkbenchMCPTarget(
                id: "wasm_sample",
                name: "Sample Wasm",
                binaryURL: wasmURL,
                facts: nil,
                ghidraResult: nil,
                annotations: [:],
                sourceKind: "fixture"
            )
        ])
        let reqLine = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_package_format","arguments":{"target_id":"wasm_sample"}}}"#
        let rawResp = await server.handleJSONRPCLine(reqLine)
        let respLine = try XCTUnwrap(rawResp)
        let respData = try XCTUnwrap(respLine.data(using: .utf8))
        let resp = try XCTUnwrap(JSONSerialization.jsonObject(with: respData) as? [String: Any])
        let result = try XCTUnwrap(resp["result"] as? [String: Any])
        XCTAssertEqual(result["isError"] as? Bool, false)
        let content = try XCTUnwrap(result["content"] as? [[String: Any]])
        let text = try XCTUnwrap(content.first?["text"] as? String)
        let payloadData = try XCTUnwrap(text.data(using: .utf8))
        let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: payloadData) as? [String: Any])
        XCTAssertEqual(payload["isWASI"] as? Bool, true)
    }

    func testFailClosedOnInvalidAndTruncatedWasm() throws {
        XCTAssertThrowsError(try WebAssemblyAnalyzer.inspectWasmData(Data([0x00, 0x61]), path: "tiny.wasm")) { err in
            XCTAssertEqual(err as? WebAssemblyAnalyzerError, .fileTooSmall(2))
        }
        XCTAssertThrowsError(try WebAssemblyAnalyzer.inspectWasmData(Data([0x7F, 0x45, 0x4C, 0x46, 0x01, 0x00, 0x00, 0x00]), path: "elf.wasm")) { err in
            XCTAssertEqual(err as? WebAssemblyAnalyzerError, .invalidMagic)
        }
        XCTAssertThrowsError(try WebAssemblyAnalyzer.inspectWasmData(Data([0x00, 0x61, 0x73, 0x6D, 0x02, 0x00, 0x00, 0x00]), path: "v2.wasm")) { err in
            XCTAssertEqual(err as? WebAssemblyAnalyzerError, .unsupportedVersion(2))
        }
        // Section id=1 claims 50 bytes, but only 2 bytes follow
        let truncated = Data([0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, 0x01, 0x32, 0x00, 0x00])
        XCTAssertThrowsError(try WebAssemblyAnalyzer.inspectWasmData(truncated, path: "trunc.wasm")) { err in
            XCTAssertEqual(err as? WebAssemblyAnalyzerError, .truncatedSection(1, 50, 2))
        }
    }
}
