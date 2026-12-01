import XCTest
@testable import RevoReverse

final class PECOFFAnalyzerTests: XCTestCase {

    // MARK: - Synthetic Valid PE Builder (x86 / x64 / ARM64)

    private func makeMinimalPE(
        machine: UInt16,
        isPE32Plus: Bool,
        isDLL: Bool = false,
        withDotNetCLR: Bool = false,
        exportName: String? = "UnbinExportedFunc",
        importDLL: String? = "KERNEL32.dll",
        importFunc: String? = "ExitProcess"
    ) -> Data {
        var buf = Data(repeating: 0, count: 0x1000)

        // 1. DOS Header
        buf[0] = 0x4d; buf[1] = 0x5a // "MZ"
        writeUInt32LE(&buf, 0x80, at: 0x3c) // e_lfanew = 0x80

        // 2. PE Signature
        let peOff = 0x80
        buf[peOff] = 0x50; buf[peOff + 1] = 0x45; buf[peOff + 2] = 0x00; buf[peOff + 3] = 0x00

        // 3. COFF Header (20 bytes at 0x84)
        let coffOff = peOff + 4
        writeUInt16LE(&buf, machine, at: coffOff)
        writeUInt16LE(&buf, 2, at: coffOff + 2) // 2 sections: .text, .rdata
        writeUInt32LE(&buf, 0x67000000, at: coffOff + 4) // timestamp
        let optSize: UInt16 = isPE32Plus ? 0xF0 : 0xE0
        writeUInt16LE(&buf, optSize, at: coffOff + 16)
        writeUInt16LE(&buf, isDLL ? 0x2022 : 0x0022, at: coffOff + 18) // characteristics

        // 4. Optional Header
        let optOff = coffOff + 20
        writeUInt16LE(&buf, isPE32Plus ? 0x020b : 0x010b, at: optOff)
        writeUInt32LE(&buf, 0x1000, at: optOff + 16) // EntryPoint RVA
        if isPE32Plus {
            writeUInt64LE(&buf, 0x0000_0001_4000_0000, at: optOff + 24)
        } else {
            writeUInt32LE(&buf, 0x0040_0000, at: optOff + 28)
        }
        writeUInt16LE(&buf, 3, at: optOff + 68) // Subsystem: Windows CUI
        writeUInt16LE(&buf, 0x0160, at: optOff + 70) // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT

        let numRvaOff = optOff + (isPE32Plus ? 108 : 92)
        writeUInt32LE(&buf, 16, at: numRvaOff)
        let dataDirBase = numRvaOff + 4

        // Export Directory (index 0) at RVA 0x2000 (file offset 0x400)
        if exportName != nil {
            writeUInt32LE(&buf, 0x2000, at: dataDirBase + 0 * 8)
            writeUInt32LE(&buf, 0x100, at: dataDirBase + 0 * 8 + 4)
        }
        // Import Directory (index 1) at RVA 0x2200 (file offset 0x600)
        if importDLL != nil {
            writeUInt32LE(&buf, 0x2200, at: dataDirBase + 1 * 8)
            writeUInt32LE(&buf, 0x100, at: dataDirBase + 1 * 8 + 4)
        }
        // CLR Header (index 14)
        if withDotNetCLR {
            writeUInt32LE(&buf, 0x2400, at: dataDirBase + 14 * 8)
            writeUInt32LE(&buf, 0x48, at: dataDirBase + 14 * 8 + 4)
        }

        // 5. Section Table (starts at optOff + optSize)
        let secOff = optOff + Int(optSize)
        // Section 0: .text (VA 0x1000, Raw 0x200, Size 0x200, RX)
        writeASCII(&buf, ".text", at: secOff)
        writeUInt32LE(&buf, 0x200, at: secOff + 8)
        writeUInt32LE(&buf, 0x1000, at: secOff + 12)
        writeUInt32LE(&buf, 0x200, at: secOff + 16)
        writeUInt32LE(&buf, 0x200, at: secOff + 20)
        writeUInt32LE(&buf, 0x6000_0020, at: secOff + 36)

        // Section 1: .rdata (VA 0x2000, Raw 0x400, Size 0x600, R)
        let sec1 = secOff + 40
        writeASCII(&buf, ".rdata", at: sec1)
        writeUInt32LE(&buf, 0x600, at: sec1 + 8)
        writeUInt32LE(&buf, 0x2000, at: sec1 + 12)
        writeUInt32LE(&buf, 0x600, at: sec1 + 16)
        writeUInt32LE(&buf, 0x400, at: sec1 + 20)
        writeUInt32LE(&buf, 0x4000_0040, at: sec1 + 36)

        // 6. Populate Export Table at file offset 0x400 (RVA 0x2000)
        if let expName = exportName {
            let expOff = 0x400
            writeUInt32LE(&buf, 0x2040, at: expOff + 12) // Name RVA ("sample.dll")
            writeUInt32LE(&buf, 1, at: expOff + 16)      // Ordinal base
            writeUInt32LE(&buf, 1, at: expOff + 20)      // NumberOfFunctions
            writeUInt32LE(&buf, 1, at: expOff + 24)      // NumberOfNames
            writeUInt32LE(&buf, 0x2060, at: expOff + 28) // AddressOfFunctions RVA
            writeUInt32LE(&buf, 0x2064, at: expOff + 32) // AddressOfNames RVA
            writeUInt32LE(&buf, 0x2068, at: expOff + 36) // AddressOfNameOrdinals RVA

            writeASCII(&buf, "sample_unbin.dll", at: 0x440)
            writeUInt32LE(&buf, 0x1010, at: 0x460) // Function RVA
            writeUInt32LE(&buf, 0x2070, at: 0x464) // Name RVA
            writeUInt16LE(&buf, 0, at: 0x468)      // Ordinal index 0
            writeASCII(&buf, expName, at: 0x470)
        }

        // 7. Populate Import Table at file offset 0x600 (RVA 0x2200)
        if let dll = importDLL, let fn = importFunc {
            let impOff = 0x600
            writeUInt32LE(&buf, 0x2240, at: impOff + 0)  // OriginalFirstThunk RVA
            writeUInt32LE(&buf, 0x2260, at: impOff + 12) // DLL Name RVA
            writeUInt32LE(&buf, 0x2240, at: impOff + 16) // FirstThunk RVA

            if isPE32Plus {
                writeUInt64LE(&buf, 0x2280, at: 0x640) // Hint/Name RVA
                writeUInt64LE(&buf, 0, at: 0x648)
            } else {
                writeUInt32LE(&buf, 0x2280, at: 0x640)
                writeUInt32LE(&buf, 0, at: 0x644)
            }
            writeASCII(&buf, dll, at: 0x660)
            writeUInt16LE(&buf, 0, at: 0x680) // Hint
            writeASCII(&buf, fn, at: 0x682)
        }

        // Sample printable string in .rdata
        writeASCII(&buf, "UnbinPETestBannerString", at: 0x800)
        return buf
    }

    private func writeUInt16LE(_ data: inout Data, _ val: UInt16, at offset: Int) {
        data[offset] = UInt8(val & 0xff)
        data[offset + 1] = UInt8((val >> 8) & 0xff)
    }

    private func writeUInt32LE(_ data: inout Data, _ val: UInt32, at offset: Int) {
        data[offset] = UInt8(val & 0xff)
        data[offset + 1] = UInt8((val >> 8) & 0xff)
        data[offset + 2] = UInt8((val >> 16) & 0xff)
        data[offset + 3] = UInt8((val >> 24) & 0xff)
    }

    private func writeUInt64LE(_ data: inout Data, _ val: UInt64, at offset: Int) {
        writeUInt32LE(&data, UInt32(val & 0xffff_ffff), at: offset)
        writeUInt32LE(&data, UInt32((val >> 32) & 0xffff_ffff), at: offset + 4)
    }

    private func writeASCII(_ data: inout Data, _ text: String, at offset: Int) {
        for (i, b) in text.utf8.enumerated() {
            data[offset + i] = b
        }
    }

    // MARK: - Tests

    func testPECOFFEndToEndX86X64ARM64AcrossStaticAnalyzerPluginRegistryGUIPreflightAndMCP() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-pe-e2e-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let cases: [(name: String, machine: UInt16, is64: Bool, expectedArch: String, targetArch: TargetArchitecture)] = [
            ("sample_x86.exe", 0x014c, false, "x86", .x86),
            ("sample_x64.exe", 0x8664, true, "x86_64", .x86_64),
            ("sample_arm64.dll", 0xaa64, true, "arm64", .arm64)
        ]

        for item in cases {
            let url = dir.appendingPathComponent(item.name)
            let peData = makeMinimalPE(machine: item.machine, isPE32Plus: item.is64, isDLL: item.name.hasSuffix(".dll"))
            try peData.write(to: url)

            // 1. GUI ImportPreflight accepts valid PE/COFF
            XCTAssertNil(ImportPreflight.rejectionReason(for: url), "GUI preflight should accept valid PE \(item.name)")

            // 2. StaticAnalyzer.inspect -> FileFacts
            let facts = try StaticAnalyzer.inspect(url)
            XCTAssertEqual(facts.platform, "Windows")
            XCTAssertEqual(facts.architectures, [item.expectedArch])
            XCTAssertTrue(facts.dependencies.contains("KERNEL32.dll"))
            XCTAssertTrue(facts.symbols.contains(where: { $0.contains("UnbinExportedFunc") }))
            XCTAssertTrue(facts.symbols.contains(where: { $0.contains("KERNEL32.dll!ExitProcess") }))
            XCTAssertEqual(facts.infoPlistSummary["pe.provenance"], PECOFFAnalyzer.parserProvenance)
            XCTAssertTrue(facts.warnings.contains(where: { $0.contains("[SupportBoundary]") }))

            // 3. Unified BackendPluginRegistry dispatch
            let artifact = try BackendPluginRegistry.shared.analyze(url: url)
            XCTAssertEqual(artifact.format, .peCOFF)
            XCTAssertEqual(artifact.architectures, [item.targetArch])
            XCTAssertEqual(artifact.backendID, "unbin.builtin.pe-coff-static")
            XCTAssertEqual(artifact.capabilityProfile.staticAnalysis, .verified)
            XCTAssertEqual(artifact.capabilityProfile.behavioralVerification, .unsupported)

            // 4. MCP Server read-only inspection
            let server = WorkbenchMCPServer(targets: [
                WorkbenchMCPTarget(id: item.name, name: item.name, binaryURL: url, facts: nil, ghidraResult: nil, annotations: [:], sourceKind: "binary")
            ])
            let reqLine = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_package_format","arguments":{"target_id":"\#(item.name)"}}}"#
            let rawRespLine = await server.handleJSONRPCLine(reqLine)
            let respLine = try XCTUnwrap(rawRespLine)
            let respData = try XCTUnwrap(respLine.data(using: .utf8))
            let resp = try XCTUnwrap(JSONSerialization.jsonObject(with: respData) as? [String: Any])
            let result = try XCTUnwrap(resp["result"] as? [String: Any])
            XCTAssertEqual(result["isError"] as? Bool, false)
            let content = (result["content"] as? [[String: Any]])?.first?["text"] as? String ?? ""
            XCTAssertTrue(content.contains(item.expectedArch))
            XCTAssertTrue(content.contains("UnbinExportedFunc"))
            XCTAssertTrue(content.contains("unbin.builtin.pe-coff-static"))
        }
    }

    func testPECOFFDiagnosticsForDotNetManagedAndCorruptInputs() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-pe-diag-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. .NET/CIL managed PE emits explicit unsupported IL diagnostic
        let dotnetURL = dir.appendingPathComponent("managed.exe")
        let dotnetData = makeMinimalPE(machine: 0x8664, isPE32Plus: true, withDotNetCLR: true)
        try dotnetData.write(to: dotnetURL)

        let report = try PECOFFAnalyzer.inspectPE(at: dotnetURL)
        XCTAssertTrue(report.isDotNetManaged)
        XCTAssertTrue(report.warnings.contains(where: { $0.contains("CLR/.NET") && $0.contains("Task 222") }))
        XCTAssertTrue(report.supportBoundaries.contains(where: { $0.contains("Task 222") }))

        // 2. Corrupt/truncated PE fails closed
        let corruptURL = dir.appendingPathComponent("broken.exe")
        try Data([0x4d, 0x5a, 0x00, 0x00]).write(to: corruptURL)
        XCTAssertThrowsError(try PECOFFAnalyzer.inspectPE(at: corruptURL)) { err in
            XCTAssertTrue(err is PECOFFError)
        }
        XCTAssertEqual(ImportPreflight.rejectionReason(for: corruptURL), ImportPreflight.unsupportedFormat)
    }
}
