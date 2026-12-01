import XCTest
@testable import RevoReverse

final class FirmwareImageAnalyzerTests: XCTestCase {

    // MARK: - Synthetic FDT/DTB & U-Boot Helpers

    private func appendBE32(_ data: inout Data, _ value: UInt32) {
        data.append(UInt8((value >> 24) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    private func pad4(_ data: inout Data) {
        while data.count % 4 != 0 { data.append(0) }
    }

    private func buildMinimalFDT() -> Data {
        // Strings block: "model\0compatible\0bootargs\0"
        var strings = Data()
        let offModel = UInt32(strings.count)
        strings.append(contentsOf: "model\0".utf8)
        let offCompatible = UInt32(strings.count)
        strings.append(contentsOf: "compatible\0".utf8)
        let offBootargs = UInt32(strings.count)
        strings.append(contentsOf: "bootargs\0".utf8)

        // Struct block
        var structBlock = Data()
        // Root node "/"
        appendBE32(&structBlock, 1) // FDT_BEGIN_NODE
        structBlock.append(0)       // ""
        pad4(&structBlock)

        // prop: model = "Unbin Eval Board\0"
        let modelVal = Data("Unbin Eval Board\0".utf8)
        appendBE32(&structBlock, 3) // FDT_PROP
        appendBE32(&structBlock, UInt32(modelVal.count))
        appendBE32(&structBlock, offModel)
        structBlock.append(modelVal)
        pad4(&structBlock)

        // prop: compatible = "unbin,eval-v1\0"
        let compatVal = Data("unbin,eval-v1\0".utf8)
        appendBE32(&structBlock, 3) // FDT_PROP
        appendBE32(&structBlock, UInt32(compatVal.count))
        appendBE32(&structBlock, offCompatible)
        structBlock.append(compatVal)
        pad4(&structBlock)

        // Child node "/chosen"
        appendBE32(&structBlock, 1) // FDT_BEGIN_NODE
        structBlock.append(contentsOf: "chosen\0".utf8)
        pad4(&structBlock)

        let bootargsVal = Data("console=ttyS0,115200\0".utf8)
        appendBE32(&structBlock, 3) // FDT_PROP
        appendBE32(&structBlock, UInt32(bootargsVal.count))
        appendBE32(&structBlock, offBootargs)
        structBlock.append(bootargsVal)
        pad4(&structBlock)

        appendBE32(&structBlock, 2) // FDT_END_NODE (chosen)
        appendBE32(&structBlock, 2) // FDT_END_NODE (/)
        appendBE32(&structBlock, 9) // FDT_END

        // Memory reservation block (16 zero bytes)
        let rsvMap = Data(repeating: 0, count: 16)
        let headerSize: UInt32 = 40
        let offRsvMap = headerSize
        let offStruct = offRsvMap + UInt32(rsvMap.count)
        let offStrings = offStruct + UInt32(structBlock.count)
        let totalSize = offStrings + UInt32(strings.count)

        var fdt = Data()
        appendBE32(&fdt, 0xD00DFEED) // magic
        appendBE32(&fdt, totalSize)
        appendBE32(&fdt, offStruct)
        appendBE32(&fdt, offStrings)
        appendBE32(&fdt, offRsvMap)
        appendBE32(&fdt, 17)         // version
        appendBE32(&fdt, 16)         // last_comp_version
        appendBE32(&fdt, 0)          // boot_cpuid_phys
        appendBE32(&fdt, UInt32(strings.count))
        appendBE32(&fdt, UInt32(structBlock.count))
        fdt.append(rsvMap)
        fdt.append(structBlock)
        fdt.append(strings)
        return fdt
    }

    private func buildUBootHeader(name: String, dataSize: UInt32) -> Data {
        var hdr = Data(repeating: 0, count: 64)
        // Magic 0x27051956
        hdr[0] = 0x27; hdr[1] = 0x05; hdr[2] = 0x19; hdr[3] = 0x56
        // Data size at offset 12
        hdr[12] = UInt8((dataSize >> 24) & 0xFF)
        hdr[13] = UInt8((dataSize >> 16) & 0xFF)
        hdr[14] = UInt8((dataSize >> 8) & 0xFF)
        hdr[15] = UInt8(dataSize & 0xFF)
        // Load address 0x80008000 at offset 16
        hdr[16] = 0x80; hdr[17] = 0x00; hdr[18] = 0x80; hdr[19] = 0x00
        // Entry point 0x80008000 at offset 20
        hdr[20] = 0x80; hdr[21] = 0x00; hdr[22] = 0x80; hdr[23] = 0x00
        // OS=Linux(5), Arch=ARM64(22), Type=Kernel(2), Comp=Gzip(1)
        hdr[28] = 5; hdr[29] = 22; hdr[30] = 2; hdr[31] = 1
        let nameBytes = Array(name.utf8.prefix(31))
        for (idx, b) in nameBytes.enumerated() {
            hdr[32 + idx] = b
        }
        return hdr
    }

    // MARK: - Tests

    func testFDTStaticAnalysisPluginAndMCPPipeline() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-fdt-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let dtbURL = dir.appendingPathComponent("board.dtb")
        try buildMinimalFDT().write(to: dtbURL)

        XCTAssertTrue(FirmwareImageAnalyzer.isValidFirmwareHeader(at: dtbURL))

        let report = try FirmwareImageAnalyzer.inspectFirmware(at: dtbURL)
        XCTAssertEqual(report.provenance, FirmwareImageAnalyzer.provenanceTag)
        XCTAssertEqual(report.deviceTrees.count, 1)
        let fdt = try XCTUnwrap(report.deviceTrees.first)
        XCTAssertEqual(fdt.version, 17)
        XCTAssertEqual(fdt.nodeCount, 2)
        XCTAssertEqual(fdt.propertyCount, 3)

        let rootNode = try XCTUnwrap(fdt.nodes.first { $0.path == "/" })
        XCTAssertEqual(rootNode.properties["model"], "Unbin Eval Board")
        XCTAssertEqual(rootNode.properties["compatible"], "unbin,eval-v1")

        let chosenNode = try XCTUnwrap(fdt.nodes.first { $0.path == "/chosen" })
        XCTAssertEqual(chosenNode.properties["bootargs"], "console=ttyS0,115200")

        // StaticAnalyzer integration
        let facts = try StaticAnalyzer.inspect(dtbURL)
        XCTAssertEqual(facts.format, "Firmware Image")
        XCTAssertTrue(facts.symbols.contains("fdt.model=Unbin Eval Board"))

        // BackendPluginRegistry integration
        let artifact = try BackendPluginRegistry.shared.analyze(url: dtbURL)
        XCTAssertEqual(artifact.format, .firmwareRaw)
        XCTAssertEqual(artifact.backendID, "unbin.builtin.firmware-static")
        XCTAssertEqual(artifact.capabilityProfile.staticAnalysis, .verified)
        XCTAssertEqual(artifact.capabilityProfile.behavioralVerification, .unsupported)

        // MCP unbin_inspect_package_format integration
        let server = WorkbenchMCPServer(targets: [
            WorkbenchMCPTarget(id: "dtb-target", name: "board.dtb", binaryURL: dtbURL, facts: nil, ghidraResult: nil, annotations: [:], sourceKind: "fixture")
        ])
        let requestLine = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_package_format","arguments":{"target_id":"dtb-target"}}}"#
        let respLine = await server.handleJSONRPCLine(requestLine)
        let respText = try XCTUnwrap(respLine)
        XCTAssertTrue(respText.contains("Unbin Eval Board"))
        XCTAssertTrue(respText.contains("unbin.builtin.firmware-static"))
    }

    func testCompositeFirmwareImageUBootSquashFSAndEntropy() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-fw-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        var image = buildUBootHeader(name: "Unbin-Linux-6.1", dataSize: 4096)
        image.append(Data(repeating: 0x00, count: 64))
        // Embedded SquashFS LE magic "hsqs"
        image.append(contentsOf: [0x68, 0x73, 0x71, 0x73, 0x01, 0x00, 0x00, 0x00])
        // Embedded FDT
        image.append(buildMinimalFDT())
        // High-entropy 4096-byte region (uniform distribution across 0..255 => 8.0 bits/byte)
        var highEnt = Data(capacity: 4096)
        for i in 0..<4096 {
            highEnt.append(UInt8(i & 0xFF))
        }
        image.append(highEnt)

        let fwURL = dir.appendingPathComponent("router.uimage")
        try image.write(to: fwURL)

        let report = try FirmwareImageAnalyzer.inspectFirmware(at: fwURL)
        XCTAssertEqual(report.ubootHeaders.count, 1)
        XCTAssertEqual(report.ubootHeaders.first?.imageName, "Unbin-Linux-6.1")
        XCTAssertEqual(report.ubootHeaders.first?.loadAddress, 0x80008000)
        XCTAssertTrue(report.detectedSignatures.contains { $0.kind == "uboot_uimage" })
        XCTAssertTrue(report.detectedSignatures.contains { $0.kind == "squashfs_le" })
        XCTAssertTrue(report.detectedSignatures.contains { $0.kind == "fdt_dtb" })
        XCTAssertEqual(report.deviceTrees.count, 1)
        XCTAssertGreaterThanOrEqual(report.highEntropyRegionCount, 1)
    }

    func testCorruptDTBAndUnrecognizedFirmwareFailClosed() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-fw-bad-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // Truncated .dtb with valid magic but < 40 bytes
        let badDTB = dir.appendingPathComponent("corrupt.dtb")
        try Data([0xD0, 0x0D, 0xFE, 0xED, 0x00, 0x00, 0x10, 0x00]).write(to: badDTB)
        XCTAssertThrowsError(try FirmwareImageAnalyzer.inspectFirmware(at: badDTB))

        // Unrecognized raw bytes
        let randomBin = dir.appendingPathComponent("unknown.bin")
        try Data([0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44]).write(to: randomBin)
        XCTAssertThrowsError(try FirmwareImageAnalyzer.inspectFirmware(at: randomBin))
    }
}
