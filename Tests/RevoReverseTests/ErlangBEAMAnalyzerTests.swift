import XCTest
@testable import RevoReverse

final class ErlangBEAMAnalyzerTests: XCTestCase {

    // MARK: - Synthetic BEAM Builder Helpers

    private func be32(_ v: UInt32) -> [UInt8] {
        [
            UInt8((v >> 24) & 0xFF),
            UInt8((v >> 16) & 0xFF),
            UInt8((v >> 8) & 0xFF),
            UInt8(v & 0xFF)
        ]
    }

    private func makeChunk(tag: String, payload: [UInt8]) -> [UInt8] {
        var out: [UInt8] = Array(tag.utf8.prefix(4))
        out.append(contentsOf: be32(UInt32(payload.count)))
        out.append(contentsOf: payload)
        let rem = payload.count % 4
        if rem != 0 {
            out.append(contentsOf: [UInt8](repeating: 0, count: 4 - rem))
        }
        return out
    }

    private func makeBEAM(chunks: [(String, [UInt8])]) -> Data {
        var body: [UInt8] = Array("BEAM".utf8)
        for (tag, payload) in chunks {
            body.append(contentsOf: makeChunk(tag: tag, payload: payload))
        }
        var file: [UInt8] = Array("FOR1".utf8)
        file.append(contentsOf: be32(UInt32(body.count)))
        file.append(contentsOf: body)
        return Data(file)
    }

    private func makeAtomPayload(_ atoms: [String]) -> [UInt8] {
        var payload = be32(UInt32(atoms.count))
        for atom in atoms {
            let utf8 = Array(atom.utf8)
            payload.append(UInt8(utf8.count))
            payload.append(contentsOf: utf8)
        }
        return payload
    }

    private func makeCodePayload(instrSet: UInt32, opcodeMax: UInt32, labels: UInt32, funcs: UInt32, codeLen: Int) -> [UInt8] {
        var payload: [UInt8] = []
        payload.append(contentsOf: be32(16)) // subSize
        payload.append(contentsOf: be32(instrSet))
        payload.append(contentsOf: be32(opcodeMax))
        payload.append(contentsOf: be32(labels))
        payload.append(contentsOf: be32(funcs))
        payload.append(contentsOf: [UInt8](repeating: 0x01, count: codeLen))
        return payload
    }

    private func makeExportsPayload(_ entries: [(atomIdx: UInt32, arity: UInt32, label: UInt32)]) -> [UInt8] {
        var payload = be32(UInt32(entries.count))
        for e in entries {
            payload.append(contentsOf: be32(e.atomIdx))
            payload.append(contentsOf: be32(e.arity))
            payload.append(contentsOf: be32(e.label))
        }
        return payload
    }

    private func makeImportsPayload(_ entries: [(modIdx: UInt32, fnIdx: UInt32, arity: UInt32)]) -> [UInt8] {
        var payload = be32(UInt32(entries.count))
        for e in entries {
            payload.append(contentsOf: be32(e.modIdx))
            payload.append(contentsOf: be32(e.fnIdx))
            payload.append(contentsOf: be32(e.arity))
        }
        return payload
    }

    // MARK: - Tests

    func testErlangBEAMFullChunkExtraction() throws {
        let atoms = ["auth_server", "verify_token", "start_link", "crypto", "hash", "module_info"]
        let beamData = makeBEAM(chunks: [
            ("AtU8", makeAtomPayload(atoms)),
            ("Code", makeCodePayload(instrSet: 0, opcodeMax: 178, labels: 14, funcs: 3, codeLen: 64)),
            ("ExpT", makeExportsPayload([(2, 2, 4), (3, 1, 7)])),
            ("ImpT", makeImportsPayload([(4, 5, 2)])),
            ("StrT", Array("token_secret_v1\0auth_ok".utf8)),
            ("LitT", be32(256) + [0x78, 0x9C, 0x03, 0x00]),
            ("Dbgi", [0x83, 0x64, 0x00, 0x04]),
            ("Line", [0x00, 0x00, 0x00, 0x00]),
            ("CInf", [0x83] + Array("otp_27_source_auth_server.erl".utf8))
        ])

        let report = try ErlangBEAMAnalyzer.inspect(data: beamData, filePath: "/tmp/auth_server.beam")
        XCTAssertEqual(report.moduleName, "auth_server")
        XCTAssertFalse(report.isElixirModule)
        XCTAssertEqual(report.atomTableChunk, "AtU8")
        XCTAssertEqual(report.totalAtoms, 6)
        XCTAssertEqual(report.codeHeader?.opcodeMax, 178)
        XCTAssertEqual(report.codeHeader?.functionCount, 3)
        XCTAssertEqual(report.codeHeader?.codeByteLength, 64)
        XCTAssertEqual(report.exports.map(\.signature), ["auth_server:verify_token/2", "auth_server:start_link/1"])
        XCTAssertEqual(report.imports.map(\.signature), ["crypto:hash/2"])
        XCTAssertTrue(report.strings.contains("token_secret_v1"))
        XCTAssertEqual(report.literalsUncompressedSize, 256)
        XCTAssertTrue(report.hasDebugInfo)
        XCTAssertFalse(report.hasAbstractCode)
        XCTAssertTrue(report.hasLineTable)
        XCTAssertTrue(report.hasCompileInfo)
        XCTAssertTrue(report.compileInfoHints.contains("otp_27_source_auth_server.erl"))
        XCTAssertEqual(report.source, ErlangBEAMAnalyzer.sourceIdentifier)
    }

    func testElixirBEAMWithLatin1AtomAndAbstractCode() throws {
        let beamData = makeBEAM(chunks: [
            ("Atom", makeAtomPayload(["Elixir.Demo.Worker", "handle_call"])),
            ("ExpT", makeExportsPayload([(2, 3, 2)])),
            ("Abst", [0x83, 0x6A])
        ])

        let report = try ErlangBEAMAnalyzer.inspect(data: beamData, filePath: "/tmp/Elixir.Demo.Worker.beam")
        XCTAssertEqual(report.moduleName, "Elixir.Demo.Worker")
        XCTAssertTrue(report.isElixirModule)
        XCTAssertEqual(report.atomTableChunk, "Atom")
        XCTAssertTrue(report.hasAbstractCode)
        XCTAssertEqual(report.exports.first?.signature, "Elixir.Demo.Worker:handle_call/3")
    }

    func testFailClosedOnEmptyNonBEAMAndTruncatedInputs() {
        XCTAssertThrowsError(try ErlangBEAMAnalyzer.inspect(data: Data(), filePath: "/tmp/empty.beam")) { err in
            XCTAssertEqual(err as? ErlangBEAMAnalyzerError, .emptyFile)
        }
        XCTAssertThrowsError(try ErlangBEAMAnalyzer.inspect(data: Data([0x46, 0x4F, 0x52, 0x31]), filePath: "/tmp/short.beam")) { err in
            XCTAssertEqual(err as? ErlangBEAMAnalyzerError, .truncatedHeader)
        }
        XCTAssertThrowsError(try ErlangBEAMAnalyzer.inspect(data: Data("NOT_A_BEAM_FILE!!".utf8), filePath: "/tmp/bad.beam")) { err in
            guard case .notBEAMFile = err as? ErlangBEAMAnalyzerError else {
                return XCTFail("Expected notBEAMFile, got \(err)")
            }
        }
        // Declared FOR1 payload size exceeds file length
        let truncatedPayload = Data("FOR1".utf8) + Data(be32(9999)) + Data("BEAM".utf8)
        XCTAssertThrowsError(try ErlangBEAMAnalyzer.inspect(data: truncatedPayload, filePath: "/tmp/trunc.beam")) { err in
            guard case .invalidChunkBounds = err as? ErlangBEAMAnalyzerError else {
                return XCTFail("Expected invalidChunkBounds, got \(err)")
            }
        }
    }

    func testMCPToolContractTargetIsolationAndLeastPrivilege() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("beam-mcp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let beamURL = tempDir.appendingPathComponent("demo.beam")
        let beamData = makeBEAM(chunks: [
            ("AtU8", makeAtomPayload(["demo", "run"])),
            ("ExpT", makeExportsPayload([(2, 0, 2)]))
        ])
        try beamData.write(to: beamURL)

        let target = WorkbenchMCPTarget(
            id: "beam-target",
            name: "demo.beam",
            binaryURL: beamURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "beam"
        )
        let server = WorkbenchMCPServer(targets: [target])

        let tools = WorkbenchMCPServer.toolDefinitions()
        let toolDef = try XCTUnwrap(tools.first { ($0["name"] as? String) == "unbin_inspect_erlang_beam" })
        let annotations = try XCTUnwrap(toolDef["annotations"] as? [String: Any])
        XCTAssertEqual(annotations["readOnlyHint"] as? Bool, true)

        // 1. Valid read-only call
        let okRes = await server.callToolForCLI(
            name: "unbin_inspect_erlang_beam",
            argumentsJSON: Data(#"{"target_id":"beam-target"}"#.utf8)
        )
        XCTAssertFalse(okRes.isError)
        let decoded = try JSONDecoder().decode(ErlangBEAMReport.self, from: Data(okRes.text.utf8))
        XCTAssertEqual(decoded.moduleName, "demo")
        XCTAssertEqual(decoded.exports.first?.signature, "demo:run/0")

        // 2. Reject arbitrary path argument (target isolation)
        let pathRes = await server.callToolForCLI(
            name: "unbin_inspect_erlang_beam",
            argumentsJSON: Data(#"{"target_id":"beam-target","path":"/etc/passwd"}"#.utf8)
        )
        XCTAssertTrue(pathRes.isError)

        // 3. Reject allow_execute (least privilege)
        let execRes = await server.callToolForCLI(
            name: "unbin_inspect_erlang_beam",
            argumentsJSON: Data(#"{"target_id":"beam-target","allow_execute":true}"#.utf8)
        )
        XCTAssertTrue(execRes.isError)
    }
}
