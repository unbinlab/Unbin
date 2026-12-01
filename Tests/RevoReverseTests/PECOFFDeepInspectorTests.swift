import Foundation
import XCTest
@testable import RevoReverse

final class PECOFFDeepInspectorTests: XCTestCase {

    // MARK: - Helpers

    private func appendU16(_ data: inout Data, _ v: UInt16) {
        data.append(UInt8(v & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
    }

    private func appendU32(_ data: inout Data, _ v: UInt32) {
        data.append(UInt8(v & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
        data.append(UInt8((v >> 16) & 0xFF))
        data.append(UInt8((v >> 24) & 0xFF))
    }

    private func appendU64(_ data: inout Data, _ v: UInt64) {
        appendU32(&data, UInt32(v & 0xFFFF_FFFF))
        appendU32(&data, UInt32((v >> 32) & 0xFFFF_FFFF))
    }

    private func buildSyntheticPE32Plus() -> Data {
        // Layout:
        // 0x000..0x200: DOS + PE32+ headers + 2 sections (.rdata @ RVA 0x1000 / raw 0x200, .rsrc @ RVA 0x2000 / raw 0x400)
        // 0x200..0x400: .rdata (Load Config 64-bit at offset 0x00 -> RVA 0x1000)
        // 0x400..0x800: .rsrc (Resource tree + RT_MANIFEST + RT_VERSION payloads)
        // 0x800..0x880: WIN_CERTIFICATE (Authenticode PKCS#7 blob)

        let rdataRawOff: UInt32 = 0x200
        let rdataRawSize: UInt32 = 0x200
        let rdataRVA: UInt32 = 0x1000

        let rsrcRawOff: UInt32 = 0x400
        let rsrcRawSize: UInt32 = 0x400
        let rsrcRVA: UInt32 = 0x2000

        // Build .rdata with IMAGE_LOAD_CONFIG_DIRECTORY64 (size 148)
        var rdata = Data(repeating: 0, count: Int(rdataRawSize))
        func writeU32(_ buf: inout Data, at off: Int, _ v: UInt32) {
            buf[off] = UInt8(v & 0xFF)
            buf[off + 1] = UInt8((v >> 8) & 0xFF)
            buf[off + 2] = UInt8((v >> 16) & 0xFF)
            buf[off + 3] = UInt8((v >> 24) & 0xFF)
        }
        func writeU64(_ buf: inout Data, at off: Int, _ v: UInt64) {
            writeU32(&buf, at: off, UInt32(v & 0xFFFF_FFFF))
            writeU32(&buf, at: off + 4, UInt32((v >> 32) & 0xFFFF_FFFF))
        }
        writeU32(&rdata, at: 0, 148) // Size
        writeU64(&rdata, at: 88, 0x14000_5000) // SecurityCookie
        writeU64(&rdata, at: 112, 0x14000_1234) // GuardCFCheckFunctionPointer
        writeU64(&rdata, at: 128, 0x14000_2000) // GuardCFFunctionTable
        writeU64(&rdata, at: 136, 12) // GuardCFFunctionCount
        let guardFlags: UInt32 = 0x0000_0100 | 0x0000_0400 | 0x0080_0000 | 0x0200_0000
        writeU32(&rdata, at: 144, guardFlags)

        // Build .rsrc:
        // Root dir @ 0x00 (2 ID entries: RT_VERSION=16 -> 0x20, RT_MANIFEST=24 -> 0x38)
        // Name dir (VERSION) @ 0x20 (1 ID entry: #1 -> 0x50)
        // Name dir (MANIFEST) @ 0x38 (1 ID entry: #1 -> 0x68)
        // Lang dir (VERSION) @ 0x50 (1 ID entry: 0x0409 -> DataEntry @ 0x80)
        // Lang dir (MANIFEST) @ 0x68 (1 ID entry: 0x0409 -> DataEntry @ 0x90)
        // DataEntry (VERSION) @ 0x80 -> payload @ 0x100
        // DataEntry (MANIFEST) @ 0x90 -> payload @ 0x240
        var rsrc = Data(repeating: 0, count: Int(rsrcRawSize))
        func writeU16(_ buf: inout Data, at off: Int, _ v: UInt16) {
            buf[off] = UInt8(v & 0xFF)
            buf[off + 1] = UInt8((v >> 8) & 0xFF)
        }
        // Root dir @ 0x00
        writeU16(&rsrc, at: 0x00 + 14, 2) // NumberOfIdEntries = 2
        writeU32(&rsrc, at: 0x00 + 16, 16) // RT_VERSION
        writeU32(&rsrc, at: 0x00 + 20, 0x8000_0020)
        writeU32(&rsrc, at: 0x00 + 24, 24) // RT_MANIFEST
        writeU32(&rsrc, at: 0x00 + 28, 0x8000_0038)

        // Name dir (VERSION) @ 0x20
        writeU16(&rsrc, at: 0x20 + 14, 1)
        writeU32(&rsrc, at: 0x20 + 16, 1)
        writeU32(&rsrc, at: 0x20 + 20, 0x8000_0050)

        // Name dir (MANIFEST) @ 0x38
        writeU16(&rsrc, at: 0x38 + 14, 1)
        writeU32(&rsrc, at: 0x38 + 16, 1)
        writeU32(&rsrc, at: 0x38 + 20, 0x8000_0068)

        // Lang dir (VERSION) @ 0x50
        writeU16(&rsrc, at: 0x50 + 14, 1)
        writeU32(&rsrc, at: 0x50 + 16, 0x0409)
        writeU32(&rsrc, at: 0x50 + 20, 0x0000_0080)

        // Lang dir (MANIFEST) @ 0x68
        writeU16(&rsrc, at: 0x68 + 14, 1)
        writeU32(&rsrc, at: 0x68 + 16, 0x0409)
        writeU32(&rsrc, at: 0x68 + 20, 0x0000_0090)

        // RT_VERSION payload @ 0x100
        var verPayload = Data()
        appendU32(&verPayload, 0xFEEF04BD) // dwSignature
        appendU32(&verPayload, 0x00010000) // dwStrucVersion
        appendU32(&verPayload, (1 << 16) | 2) // FileVersionMS = 1.2
        appendU32(&verPayload, (3 << 16) | 4) // FileVersionLS = 3.4
        appendU32(&verPayload, (2 << 16) | 5) // ProductVersionMS = 2.5
        appendU32(&verPayload, (0 << 16) | 1) // ProductVersionLS = 0.1
        appendU32(&verPayload, 0) // FileFlagsMask
        appendU32(&verPayload, 0) // FileFlags
        appendU32(&verPayload, 0x00040004) // VOS_NT_WINDOWS32
        appendU32(&verPayload, 0x00000001) // VFT_APP
        appendU32(&verPayload, 0) // FileSubtype
        appendU32(&verPayload, 0) // FileDateMS
        appendU32(&verPayload, 0) // FileDateLS
        // Add UTF-16LE CompanyName + ProductName
        verPayload.append("CompanyName\0".data(using: .utf16LittleEndian)!)
        while verPayload.count % 4 != 0 { verPayload.append(0) }
        verPayload.append("Unbin Labs\0".data(using: .utf16LittleEndian)!)
        while verPayload.count % 4 != 0 { verPayload.append(0) }
        verPayload.append("ProductName\0".data(using: .utf16LittleEndian)!)
        while verPayload.count % 4 != 0 { verPayload.append(0) }
        verPayload.append("Unbin Sample PE\0".data(using: .utf16LittleEndian)!)
        rsrc.replaceSubrange(0x100..<(0x100 + verPayload.count), with: verPayload)

        // DataEntry (VERSION) @ 0x80
        writeU32(&rsrc, at: 0x80, rsrcRVA + 0x100)
        writeU32(&rsrc, at: 0x84, UInt32(verPayload.count))
        writeU32(&rsrc, at: 0x88, 1200)

        // RT_MANIFEST payload @ 0x240
        let manifestXML = """
        <?xml version="1.0" encoding="UTF-8"?>
        <assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
          <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
            <security><requestedPrivileges>
              <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
            </requestedPrivileges></security>
          </trustInfo>
        </assembly>
        """
        let manifestData = Data(manifestXML.utf8)
        rsrc.replaceSubrange(0x240..<(0x240 + manifestData.count), with: manifestData)

        // DataEntry (MANIFEST) @ 0x90
        writeU32(&rsrc, at: 0x90, rsrcRVA + 0x240)
        writeU32(&rsrc, at: 0x94, UInt32(manifestData.count))
        writeU32(&rsrc, at: 0x98, 65001)

        // Build WIN_CERTIFICATE @ file offset 0x800
        let certFileOff: UInt32 = 0x800
        var certPayload = Data([
            0x30, 0x40,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, // PKCS#7 signedData
            0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04, // SPC_INDIRECT_DATA
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 // SHA-256
        ])
        certPayload.append(Data("Unbin Test Code Signing Authority".utf8))
        var certBlob = Data()
        let certLen = UInt32(8 + certPayload.count)
        appendU32(&certBlob, certLen)
        appendU16(&certBlob, 0x0200) // WIN_CERT_REVISION_2_0
        appendU16(&certBlob, 0x0002) // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        certBlob.append(certPayload)
        while certBlob.count % 8 != 0 { certBlob.append(0) }

        // Build DOS + PE32+ headers (0x200 bytes)
        var pe = Data(repeating: 0, count: 0x200)
        pe[0] = 0x4D; pe[1] = 0x5A // MZ
        writeU32(&pe, at: 0x3C, 0x80) // e_lfanew = 0x80

        let peOff = 0x80
        pe[peOff] = 0x50; pe[peOff + 1] = 0x45; pe[peOff + 2] = 0; pe[peOff + 3] = 0 // PE\0\0
        let coff = peOff + 4
        writeU16(&pe, at: coff, 0x8664) // x86_64
        writeU16(&pe, at: coff + 2, 2) // 2 sections
        writeU16(&pe, at: coff + 16, 240) // OptionalHeader size (PE32+)

        let opt = coff + 20
        writeU16(&pe, at: opt, 0x020B) // PE32+
        writeU32(&pe, at: opt + 108, 16) // NumberOfRvaAndSizes

        let dd = opt + 112
        // Index 2: Resource
        writeU32(&pe, at: dd + 2 * 8, rsrcRVA)
        writeU32(&pe, at: dd + 2 * 8 + 4, rsrcRawSize)
        // Index 4: Security (FILE OFFSET!)
        writeU32(&pe, at: dd + 4 * 8, certFileOff)
        writeU32(&pe, at: dd + 4 * 8 + 4, UInt32(certBlob.count))
        // Index 10: Load Config
        writeU32(&pe, at: dd + 10 * 8, rdataRVA)
        writeU32(&pe, at: dd + 10 * 8 + 4, 148)

        let secOff = opt + 240
        // Section 0: .rdata
        let rdataName = Data(".rdata\0\0".utf8)
        pe.replaceSubrange(secOff..<(secOff + 8), with: rdataName)
        writeU32(&pe, at: secOff + 8, rdataRawSize)
        writeU32(&pe, at: secOff + 12, rdataRVA)
        writeU32(&pe, at: secOff + 16, rdataRawSize)
        writeU32(&pe, at: secOff + 20, rdataRawOff)

        // Section 1: .rsrc
        let sec1 = secOff + 40
        let rsrcName = Data(".rsrc\0\0\0".utf8)
        pe.replaceSubrange(sec1..<(sec1 + 8), with: rsrcName)
        writeU32(&pe, at: sec1 + 8, rsrcRawSize)
        writeU32(&pe, at: sec1 + 12, rsrcRVA)
        writeU32(&pe, at: sec1 + 16, rsrcRawSize)
        writeU32(&pe, at: sec1 + 20, rsrcRawOff)

        pe.append(rdata)
        pe.append(rsrc)
        pe.append(certBlob)
        return pe
    }

    private func buildSyntheticPE32WithSafeSEH() -> Data {
        var pe = Data(repeating: 0, count: 0x200)
        func writeU16(_ buf: inout Data, at off: Int, _ v: UInt16) {
            buf[off] = UInt8(v & 0xFF)
            buf[off + 1] = UInt8((v >> 8) & 0xFF)
        }
        func writeU32(_ buf: inout Data, at off: Int, _ v: UInt32) {
            buf[off] = UInt8(v & 0xFF)
            buf[off + 1] = UInt8((v >> 8) & 0xFF)
            buf[off + 2] = UInt8((v >> 16) & 0xFF)
            buf[off + 3] = UInt8((v >> 24) & 0xFF)
        }
        pe[0] = 0x4D; pe[1] = 0x5A
        writeU32(&pe, at: 0x3C, 0x80)
        pe[0x80] = 0x50; pe[0x81] = 0x45
        let coff = 0x84
        writeU16(&pe, at: coff, 0x014C) // x86
        writeU16(&pe, at: coff + 2, 1) // 1 section
        writeU16(&pe, at: coff + 16, 224) // OptionalHeader size (PE32)
        let opt = coff + 20
        writeU16(&pe, at: opt, 0x010B) // PE32
        writeU32(&pe, at: opt + 92, 16)
        let dd = opt + 96
        writeU32(&pe, at: dd + 10 * 8, 0x1000)
        writeU32(&pe, at: dd + 10 * 8 + 4, 92)

        let secOff = opt + 224
        pe.replaceSubrange(secOff..<(secOff + 8), with: Data(".rdata\0\0".utf8))
        writeU32(&pe, at: secOff + 8, 0x200)
        writeU32(&pe, at: secOff + 12, 0x1000)
        writeU32(&pe, at: secOff + 16, 0x200)
        writeU32(&pe, at: secOff + 20, 0x200)

        var rdata = Data(repeating: 0, count: 0x200)
        writeU32(&rdata, at: 0, 92) // Size
        writeU32(&rdata, at: 60, 0x0040_3000) // SecurityCookie
        writeU32(&rdata, at: 64, 0x0040_3100) // SEHandlerTable
        writeU32(&rdata, at: 68, 4) // SEHandlerCount
        pe.append(rdata)
        return pe
    }

    // MARK: - Tests

    func testPE32PlusResourcesLoadConfigAndCertificates() throws {
        let pe = buildSyntheticPE32Plus()
        let report = try PECOFFDeepInspector.inspectData(pe, filePath: "/tmp/sample.exe", mode: "auto")

        XCTAssertTrue(report.isPE32Plus)
        XCTAssertEqual(report.machine, "x86_64 (0x8664)")
        XCTAssertEqual(report.sectionCount, 2)

        let resources = try XCTUnwrap(report.resources)
        XCTAssertTrue(resources.present)
        XCTAssertEqual(resources.totalEntries, 2)
        XCTAssertEqual(resources.manifest?.requestedExecutionLevel, "requireAdministrator")
        XCTAssertEqual(resources.manifest?.uiAccess, false)
        XCTAssertEqual(resources.versionInfo?.fileVersion, "1.2.3.4")
        XCTAssertEqual(resources.versionInfo?.productVersion, "2.5.0.1")
        XCTAssertEqual(resources.versionInfo?.stringValues["CompanyName"], "Unbin Labs")
        XCTAssertEqual(resources.versionInfo?.stringValues["ProductName"], "Unbin Sample PE")

        let lc = try XCTUnwrap(report.loadConfig)
        XCTAssertTrue(lc.present)
        XCTAssertEqual(lc.securityCookieVA, "0x140005000")
        XCTAssertEqual(lc.guardCFCheckFunctionVA, "0x140001234")
        XCTAssertEqual(lc.guardCFFunctionCount, 12)
        XCTAssertTrue(lc.guardFlagsDecoded.contains("CF_INSTRUMENTED"))
        XCTAssertTrue(lc.guardFlagsDecoded.contains("CF_FUNCTION_TABLE_PRESENT"))
        XCTAssertTrue(lc.guardFlagsDecoded.contains("XFG_ENABLED"))
        XCTAssertTrue(lc.guardFlagsDecoded.contains("CASTGUARD_PRESENT"))

        let certs = try XCTUnwrap(report.certificates)
        XCTAssertTrue(certs.present)
        XCTAssertEqual(certs.certificates.count, 1)
        XCTAssertEqual(certs.certificates[0].revision, "WIN_CERT_REVISION_2_0 (0x0200)")
        XCTAssertEqual(certs.certificates[0].certificateType, "WIN_CERT_TYPE_PKCS_SIGNED_DATA")
        XCTAssertEqual(certs.certificates[0].detectedOIDs.count, 3)
        XCTAssertTrue(certs.certificates[0].printableHints.contains(where: { $0.contains("Unbin Test Code Signing Authority") }))
    }

    func testPE32SafeSEHLoadConfig() throws {
        let pe32 = buildSyntheticPE32WithSafeSEH()
        let report = try PECOFFDeepInspector.inspectData(pe32, mode: "load_config")

        XCTAssertFalse(report.isPE32Plus)
        XCTAssertEqual(report.machine, "x86 (0x014c)")
        XCTAssertNil(report.resources)
        XCTAssertNil(report.certificates)
        let lc = try XCTUnwrap(report.loadConfig)
        XCTAssertTrue(lc.present)
        XCTAssertEqual(lc.securityCookieVA, "0x403000")
        XCTAssertEqual(lc.seHandlerTableVA, "0x403100")
        XCTAssertEqual(lc.seHandlerCount, 4)
    }

    func testFailClosedNegativeCases() {
        XCTAssertThrowsError(try PECOFFDeepInspector.inspectData(Data())) { err in
            XCTAssertEqual(err as? PECOFFDeepInspectorError, .emptyInput)
        }
        XCTAssertThrowsError(try PECOFFDeepInspector.inspectData(Data(repeating: 0x90, count: 128))) { err in
            guard case .notPEFormat = (err as? PECOFFDeepInspectorError) else {
                return XCTFail("Expected notPEFormat, got \(err)")
            }
        }
        XCTAssertThrowsError(try PECOFFDeepInspector.inspectData(Data([0x4D, 0x5A, 0x00, 0x00]))) { err in
            guard case .truncatedStructure = (err as? PECOFFDeepInspectorError) else {
                return XCTFail("Expected truncatedStructure, got \(err)")
            }
        }
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("invalid-mode-\(UUID().uuidString).exe")
        try? buildSyntheticPE32Plus().write(to: tmp)
        defer { try? FileManager.default.removeItem(at: tmp) }
        XCTAssertThrowsError(try PECOFFDeepInspector.inspect(fileURL: tmp, mode: "execute")) { err in
            XCTAssertEqual(err as? PECOFFDeepInspectorError, .invalidMode("execute"))
        }
    }

    func testMCPInspectPEDeepAndGuards() async throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("pe-deep-mcp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let peURL = tmpDir.appendingPathComponent("sample.exe")
        try buildSyntheticPE32Plus().write(to: peURL)

        let target = WorkbenchMCPTarget(
            id: "pe-sample-1",
            name: "sample.exe",
            binaryURL: peURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "pe"
        )
        let server = WorkbenchMCPServer(targets: [target])

        let tools = WorkbenchMCPServer.toolDefinitions()
        let toolDef = try XCTUnwrap(tools.first { ($0["name"] as? String) == "unbin_inspect_pe_deep" })
        let annotations = try XCTUnwrap(toolDef["annotations"] as? [String: Any])
        XCTAssertEqual(annotations["readOnlyHint"] as? Bool, true)

        let okRes = await server.callToolForCLI(
            name: "unbin_inspect_pe_deep",
            argumentsJSON: Data(#"{"target_id":"pe-sample-1","mode":"auto"}"#.utf8)
        )
        XCTAssertFalse(okRes.isError)
        XCTAssertTrue(okRes.text.contains("requireAdministrator"))
        XCTAssertTrue(okRes.text.contains("CASTGUARD_PRESENT"))
        XCTAssertTrue(okRes.text.contains("WIN_CERT_TYPE_PKCS_SIGNED_DATA"))

        // Target isolation guard: arbitrary path rejected
        let pathRes = await server.callToolForCLI(
            name: "unbin_inspect_pe_deep",
            argumentsJSON: Data(#"{"target_id":"pe-sample-1","path":"/etc/passwd"}"#.utf8)
        )
        XCTAssertTrue(pathRes.isError)

        // Least-privilege guard: allow_execute rejected
        let execRes = await server.callToolForCLI(
            name: "unbin_inspect_pe_deep",
            argumentsJSON: Data(#"{"target_id":"pe-sample-1","allow_execute":true}"#.utf8)
        )
        XCTAssertTrue(execRes.isError)
    }
}
