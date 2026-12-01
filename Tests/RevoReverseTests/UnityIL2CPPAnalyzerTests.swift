import XCTest
@testable import RevoReverse

final class UnityIL2CPPAnalyzerTests: XCTestCase {
    private func makeSyntheticMetadata(version: UInt32 = 29, corruptBounds: Bool = false) -> Data {
        var bytes = [UInt8](repeating: 0, count: 0x100)
        func writeU32(_ v: UInt32, at off: Int) {
            bytes[off] = UInt8(v & 0xFF)
            bytes[off + 1] = UInt8((v >> 8) & 0xFF)
            bytes[off + 2] = UInt8((v >> 16) & 0xFF)
            bytes[off + 3] = UInt8((v >> 24) & 0xFF)
        }

        // Magic 0xFAB11BAF + version
        writeU32(0xFAB11BAF, at: 0x00)
        writeU32(version, at: 0x04)

        // Append stringLiteralData
        let slDataOffset = bytes.count
        let lit1 = Array("UnbinIL2CPPLiteral".utf8)
        bytes.append(contentsOf: lit1)
        let slDataSize = lit1.count

        // Append stringLiteral table (1 entry: length, dataIndex)
        let slTableOffset = bytes.count
        var entry = [UInt8](repeating: 0, count: 8)
        let len = UInt32(lit1.count)
        entry[0] = UInt8(len & 0xFF)
        entry[1] = UInt8((len >> 8) & 0xFF)
        bytes.append(contentsOf: entry)
        let slTableSize = 8

        // Append null-terminated string table
        let strTableOffset = bytes.count
        let imgName = Array("Assembly-CSharp.dll\0PlayerController\0".utf8)
        bytes.append(contentsOf: imgName)
        let strTableSize = imgName.count

        // Append 1 Il2CppImageDefinition (40 bytes, nameIndex = 0)
        let imgTableOffset = bytes.count
        bytes.append(contentsOf: [UInt8](repeating: 0, count: 40))
        let imgTableSize = 40

        writeU32(UInt32(slTableOffset), at: 0x08)
        writeU32(UInt32(slTableSize), at: 0x0C)
        writeU32(UInt32(slDataOffset), at: 0x10)
        writeU32(UInt32(slDataSize), at: 0x14)
        writeU32(UInt32(strTableOffset), at: 0x18)
        writeU32(UInt32(strTableSize), at: 0x1C)
        writeU32(UInt32(imgTableOffset), at: 0xA8)
        writeU32(UInt32(imgTableSize), at: 0xAC)

        if corruptBounds {
            writeU32(0x00FFFFFF, at: 0xA0) // out-of-bounds typeDefinitionsOffset
            writeU32(0x1000, at: 0xA4)
        }
        return Data(bytes)
    }

    func testValidIL2CPPMetadataEndToEndAndCompanionCorrelation() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-il2cpp-\(UUID().uuidString)")
        let metaDir = dir.appendingPathComponent("Data/Managed/Metadata")
        try FileManager.default.createDirectory(at: metaDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let metaURL = metaDir.appendingPathComponent("global-metadata.dat")
        try makeSyntheticMetadata(version: 29).write(to: metaURL)

        // Create a companion GameAssembly.dll with MZ header in parent dir
        let companionURL = dir.appendingPathComponent("Data/GameAssembly.dll")
        try Data([0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]).write(to: companionURL)

        XCTAssertTrue(UnityIL2CPPAnalyzer.isValidIL2CPPMetadataHeader(at: metaURL))

        let ident = UnifiedTargetIdentifier.identify(url: metaURL)
        XCTAssertEqual(ident.format, .unityIL2CPP)
        XCTAssertEqual(ident.architectures, [.cilBytecode])

        let report = try UnityIL2CPPAnalyzer.inspectMetadata(at: metaURL)
        XCTAssertEqual(report.metadataVersion, 29)
        XCTAssertEqual(report.stringLiteralCount, 1)
        XCTAssertTrue(report.stringLiteralSamples.contains("UnbinIL2CPPLiteral"))
        XCTAssertTrue(report.imageNameSamples.contains("Assembly-CSharp.dll"))
        XCTAssertEqual(report.companionNativeBinaries.count, 1)
        XCTAssertEqual(report.companionNativeBinaries.first?.fileName, "GameAssembly.dll")
        XCTAssertEqual(report.provenance, "unbin.builtin.unity-il2cpp-static/1.0")

        let facts = try StaticAnalyzer.inspect(metaURL)
        XCTAssertTrue(facts.format.contains("Unity IL2CPP"))
        XCTAssertTrue(facts.symbols.contains("UnbinIL2CPPLiteral"))

        let artifact = try BackendPluginRegistry.shared.analyze(url: metaURL)
        XCTAssertEqual(artifact.backendID, "unbin.builtin.unity-il2cpp-static")
        XCTAssertEqual(artifact.capabilityProfile.staticAnalysis, .verified)
        XCTAssertEqual(artifact.capabilityProfile.behavioralVerification, .unsupported)

        // MCP unbin_inspect_package_format
        let server = WorkbenchMCPServer(targets: [
            WorkbenchMCPTarget(id: "il2cpp-demo", name: "global-metadata.dat", binaryURL: metaURL, facts: nil, ghidraResult: nil, annotations: [:], sourceKind: "fixture")
        ])
        let requestLine = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_package_format","arguments":{"target_id":"il2cpp-demo"}}}"#
        let respLine = await server.handleJSONRPCLine(requestLine)
        let respText = try XCTUnwrap(respLine)
        XCTAssertTrue(respText.contains("unbin.builtin.unity-il2cpp-static"))
        XCTAssertTrue(respText.contains("UnbinIL2CPPLiteral"))
    }

    func testObfuscatedOrCorruptMetadataFailsClosed() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-il2cpp-bad-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. Obfuscated magic
        let obfURL = dir.appendingPathComponent("global-metadata.dat")
        try Data([UInt8](repeating: 0xAA, count: 256)).write(to: obfURL)
        XCTAssertFalse(UnityIL2CPPAnalyzer.isValidIL2CPPMetadataHeader(at: obfURL))
        XCTAssertThrowsError(try UnityIL2CPPAnalyzer.inspectMetadata(at: obfURL)) { error in
            guard case UnityIL2CPPAnalyzerError.encryptedOrObfuscatedMetadata = error else {
                XCTFail("Expected encryptedOrObfuscatedMetadata, got \(error)")
                return
            }
        }

        // 2. Out-of-bounds table offset
        let badBoundsURL = dir.appendingPathComponent("bad-bounds.dat")
        try makeSyntheticMetadata(version: 29, corruptBounds: true).write(to: badBoundsURL)
        XCTAssertThrowsError(try UnityIL2CPPAnalyzer.inspectMetadata(at: badBoundsURL)) { error in
            guard case UnityIL2CPPAnalyzerError.invalidTableBounds = error else {
                XCTFail("Expected invalidTableBounds, got \(error)")
                return
            }
        }
    }
}
