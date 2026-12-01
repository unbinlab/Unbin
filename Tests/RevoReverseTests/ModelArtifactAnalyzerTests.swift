import Foundation
import XCTest
@testable import RevoReverse

final class ModelArtifactAnalyzerTests: XCTestCase {
    func testSafetensorsValidInspection() throws {
        let headerObj: [String: Any] = [
            "__metadata__": [
                "format": "pt",
                "architecture": "transformer",
                "model_name": "unbin-tiny"
            ],
            "weight": [
                "dtype": "F16",
                "shape": [4, 8],
                "data_offsets": [0, 64]
            ],
            "bias": [
                "dtype": "F32",
                "shape": [8],
                "data_offsets": [64, 96]
            ]
        ]
        let headerJSON = try JSONSerialization.data(withJSONObject: headerObj, options: [.sortedKeys])
        var blob = Data()
        appendUInt64LE(&blob, UInt64(headerJSON.count))
        blob.append(headerJSON)
        blob.append(Data(repeating: 0x00, count: 96))

        let report = try ModelArtifactAnalyzer.inspect(data: blob, fileName: "model.safetensors")
        XCTAssertEqual(report.format, .safetensors)
        XCTAssertEqual(report.architecture, "transformer")
        XCTAssertEqual(report.modelName, "unbin-tiny")
        XCTAssertEqual(report.tensorCount, 2)
        XCTAssertEqual(report.totalParameters, 40)
        XCTAssertEqual(report.dtypeHistogram["F16"], 1)
        XCTAssertEqual(report.dtypeHistogram["F32"], 1)
        XCTAssertFalse(report.tensorsTruncated)
        XCTAssertFalse(report.executionPerformed)
        XCTAssertTrue(report.securityFindings.isEmpty)
    }

    func testGGUFValidInspection() throws {
        var blob = Data()
        blob.append(contentsOf: [0x47, 0x47, 0x55, 0x46]) // "GGUF"
        appendUInt32LE(&blob, 3) // version 3
        appendUInt64LE(&blob, 1) // 1 tensor
        appendUInt64LE(&blob, 3) // 3 KV pairs

        // KV 1: general.architecture = "llama"
        appendGGUFString(&blob, "general.architecture")
        appendUInt32LE(&blob, 8) // STRING
        appendGGUFString(&blob, "llama")

        // KV 2: general.name = "tiny-llama"
        appendGGUFString(&blob, "general.name")
        appendUInt32LE(&blob, 8) // STRING
        appendGGUFString(&blob, "tiny-llama")

        // KV 3: llama.block_count = 2 (UINT32)
        appendGGUFString(&blob, "llama.block_count")
        appendUInt32LE(&blob, 4) // UINT32
        appendUInt32LE(&blob, 2)

        // Tensor 1: blk.0.attn_q.weight, ndims=2, [16, 16], Q4_K (12), offset 0
        appendGGUFString(&blob, "blk.0.attn_q.weight")
        appendUInt32LE(&blob, 2)
        appendUInt64LE(&blob, 16)
        appendUInt64LE(&blob, 16)
        appendUInt32LE(&blob, 12) // Q4_K
        appendUInt64LE(&blob, 0)

        let report = try ModelArtifactAnalyzer.inspect(data: blob, fileName: "tiny.gguf")
        XCTAssertEqual(report.format, .gguf)
        XCTAssertEqual(report.formatVersion, "v3")
        XCTAssertEqual(report.architecture, "llama")
        XCTAssertEqual(report.modelName, "tiny-llama")
        XCTAssertEqual(report.metadata["llama.block_count"], "2")
        XCTAssertEqual(report.tensorCount, 1)
        XCTAssertEqual(report.totalParameters, 256)
        XCTAssertEqual(report.dtypeHistogram["Q4_K"], 1)
        XCTAssertEqual(report.tensors.first?.name, "blk.0.attn_q.weight")
        XCTAssertFalse(report.executionPerformed)
    }

    func testPyTorchZipAndRawPickleSecurityScan() throws {
        // Build raw pickle protocol 4 with STACK_GLOBAL os.system + GLOBAL torch._utils._rebuild_tensor_v2
        var pkl = Data([0x80, 0x04]) // PROTO 4
        // SHORT_BINUNICODE "os"
        pkl.append(0x8C); pkl.append(2); pkl.append(contentsOf: "os".utf8)
        // SHORT_BINUNICODE "system"
        pkl.append(0x8C); pkl.append(6); pkl.append(contentsOf: "system".utf8)
        pkl.append(0x93) // STACK_GLOBAL
        // GLOBAL torch._utils\n_rebuild_tensor_v2\n
        pkl.append(0x63)
        pkl.append(contentsOf: "torch._utils\n_rebuild_tensor_v2\n".utf8)
        pkl.append(0x2E) // STOP

        let rawReport = try ModelArtifactAnalyzer.inspect(data: pkl, fileName: "weights.pkl")
        XCTAssertEqual(rawReport.format, .rawPickle)
        XCTAssertEqual(rawReport.pickleImports.count, 2)
        XCTAssertEqual(rawReport.securityFindings.count, 1)
        XCTAssertTrue(rawReport.securityFindings[0].contains("os.system"))
        XCTAssertFalse(rawReport.executionPerformed)

        // Wrap a second pickle with builtins.eval inside a stored ZIP (.pt)
        var evilPkl = Data([0x80, 0x02])
        evilPkl.append(0x63)
        evilPkl.append(contentsOf: "builtins\neval\n".utf8)
        evilPkl.append(0x2E)

        let zipData = makeStoredZip(entries: [
            ("archive/version", Data("3\n".utf8)),
            ("archive/data.pkl", evilPkl)
        ])
        let ptReport = try ModelArtifactAnalyzer.inspect(data: zipData, fileName: "model.pt")
        XCTAssertEqual(ptReport.format, .pytorchZipPickle)
        XCTAssertEqual(ptReport.archiveMembers, ["archive/version", "archive/data.pkl"])
        XCTAssertEqual(ptReport.securityFindings.count, 1)
        XCTAssertTrue(ptReport.securityFindings[0].contains("builtins.eval"))
        XCTAssertFalse(ptReport.executionPerformed)

        // Path traversal in ZIP must fail closed
        let traversalZip = makeStoredZip(entries: [("../evil.pkl", evilPkl)])
        XCTAssertThrowsError(try ModelArtifactAnalyzer.inspect(data: traversalZip, fileName: "bad.pt")) { err in
            XCTAssertEqual(err as? ModelArtifactAnalyzerError, .unsafeArchivePath("../evil.pkl"))
        }
    }

    func testFailClosedNegativeCasesAndMCPContract() async throws {
        // 1. Empty file
        XCTAssertThrowsError(try ModelArtifactAnalyzer.inspect(data: Data(), fileName: "empty.safetensors")) { err in
            XCTAssertEqual(err as? ModelArtifactAnalyzerError, .emptyFile)
        }
        // 2. Safetensors out-of-bounds tensor offsets
        let badHeader = try JSONSerialization.data(withJSONObject: [
            "w": ["dtype": "F32", "shape": [4], "data_offsets": [0, 9999]]
        ])
        var badST = Data()
        appendUInt64LE(&badST, UInt64(badHeader.count))
        badST.append(badHeader)
        badST.append(Data(repeating: 0, count: 16))
        XCTAssertThrowsError(try ModelArtifactAnalyzer.inspect(data: badST, fileName: "bad.safetensors"))
        // 3. Unrecognized garbage
        XCTAssertThrowsError(try ModelArtifactAnalyzer.inspect(data: Data("not a model".utf8), fileName: "junk.bin"))

        // 4. MCP contract & target-isolation / least-privilege guards
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-model-mcp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let modelURL = tmpDir.appendingPathComponent("demo.safetensors")
        let okHeader = try JSONSerialization.data(withJSONObject: [
            "w": ["dtype": "F32", "shape": [2], "data_offsets": [0, 8]]
        ])
        var okST = Data()
        appendUInt64LE(&okST, UInt64(okHeader.count))
        okST.append(okHeader)
        okST.append(Data(repeating: 0, count: 8))
        try okST.write(to: modelURL)

        let target = WorkbenchMCPTarget(
            id: "demo-model",
            name: "Demo Safetensors",
            binaryURL: modelURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "ml_model"
        )
        let server = WorkbenchMCPServer(targets: [target])

        let tools = WorkbenchMCPServer.toolDefinitions()
        let toolDef = try XCTUnwrap(tools.first { ($0["name"] as? String) == "unbin_inspect_model_artifact" })
        let annotations = try XCTUnwrap(toolDef["annotations"] as? [String: Any])
        XCTAssertEqual(annotations["readOnlyHint"] as? Bool, true)

        let okRes = await server.callToolForCLI(
            name: "unbin_inspect_model_artifact",
            argumentsJSON: Data(#"{"target_id":"demo-model"}"#.utf8)
        )
        XCTAssertFalse(okRes.isError)
        let decoded = try JSONDecoder().decode(ModelArtifactReport.self, from: Data(okRes.text.utf8))
        XCTAssertEqual(decoded.format, .safetensors)
        XCTAssertEqual(decoded.tensorCount, 1)
        XCTAssertFalse(decoded.executionPerformed)

        // Reject arbitrary path
        let pathRes = await server.callToolForCLI(
            name: "unbin_inspect_model_artifact",
            argumentsJSON: Data(#"{"target_id":"demo-model","path":"/etc/passwd"}"#.utf8)
        )
        XCTAssertTrue(pathRes.isError)

        // Reject allow_execute=true
        let execRes = await server.callToolForCLI(
            name: "unbin_inspect_model_artifact",
            argumentsJSON: Data(#"{"target_id":"demo-model","allow_execute":true}"#.utf8)
        )
        XCTAssertTrue(execRes.isError)
    }

    // MARK: - Helpers

    private func appendUInt16LE(_ data: inout Data, _ value: UInt16) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
    }

    private func appendUInt32LE(_ data: inout Data, _ value: UInt32) {
        for shift in stride(from: 0, to: 32, by: 8) {
            data.append(UInt8((value >> shift) & 0xFF))
        }
    }

    private func appendUInt64LE(_ data: inout Data, _ value: UInt64) {
        for shift in stride(from: 0, to: 64, by: 8) {
            data.append(UInt8((value >> shift) & 0xFF))
        }
    }

    private func appendGGUFString(_ data: inout Data, _ text: String) {
        let utf8 = Data(text.utf8)
        appendUInt64LE(&data, UInt64(utf8.count))
        data.append(utf8)
    }

    private func makeStoredZip(entries: [(String, Data)]) -> Data {
        var out = Data()
        for (name, payload) in entries {
            let nameBytes = Data(name.utf8)
            out.append(contentsOf: [0x50, 0x4B, 0x03, 0x04]) // local file header
            appendUInt16LE(&out, 20) // version needed
            appendUInt16LE(&out, 0)  // flags
            appendUInt16LE(&out, 0)  // compression = stored
            appendUInt16LE(&out, 0)  // mod time
            appendUInt16LE(&out, 0)  // mod date
            appendUInt32LE(&out, 0)  // crc32 (unused by static scanner)
            appendUInt32LE(&out, UInt32(payload.count))
            appendUInt32LE(&out, UInt32(payload.count))
            appendUInt16LE(&out, UInt16(nameBytes.count))
            appendUInt16LE(&out, 0)  // extra len
            out.append(nameBytes)
            out.append(payload)
        }
        return out
    }
}
