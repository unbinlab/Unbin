import Foundation
import XCTest
@testable import RevoReverse

final class KernelModuleAnalyzerTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-kernel-module-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    func testInspectSyntheticLinuxKernelModuleAndELFNotes() throws {
        let koURL = tempDir.appendingPathComponent("demo_driver.ko")
        let koData = buildSyntheticLinuxKO()
        try koData.write(to: koURL)

        let report = try KernelModuleAnalyzer.inspect(fileURL: koURL)
        XCTAssertEqual(report.detectedFormat, "linux_kernel_module")
        XCTAssertNil(report.macOSKEXT)

        let linux = try XCTUnwrap(report.linuxModule)
        XCTAssertTrue(linux.isELF64)
        XCTAssertTrue(linux.isLittleEndian)
        XCTAssertEqual(linux.elfTypeName, "ET_REL")
        XCTAssertEqual(linux.machineName, "aarch64")
        XCTAssertEqual(linux.moduleName, "demo_driver")
        XCTAssertEqual(linux.license, "GPL")
        XCTAssertEqual(linux.author, "Unbin Test")
        XCTAssertEqual(linux.description, "Synthetic Linux Driver")
        XCTAssertEqual(linux.vermagic, "6.8.0-arm64 SMP")
        XCTAssertEqual(linux.depends, ["usbcore", "hid"])
        XCTAssertEqual(linux.aliases, ["usb:v1234p5678*"])
        XCTAssertEqual(linux.exportedKernelSymbols, ["demo_register_dev", "demo_unregister_dev"])
        XCTAssertEqual(linux.gnuBuildID, "deadbeefcafebabe0102030405060708")
        XCTAssertTrue(linux.securityProperties.contains(where: { $0.contains("AARCH64_BTI") && $0.contains("AARCH64_PAC") }))
        XCTAssertTrue(linux.notes.contains(where: { $0.typeName == "NT_GNU_ABI_TAG" && $0.summary == "Linux 6.8.0" }))
    }

    func testInspectSyntheticMacOSKEXTBundle() throws {
        let kextURL = tempDir.appendingPathComponent("DemoDriver.kext", isDirectory: true)
        let contentsURL = kextURL.appendingPathComponent("Contents", isDirectory: true)
        let macosURL = contentsURL.appendingPathComponent("MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macosURL, withIntermediateDirectories: true)

        let plist: [String: Any] = [
            "CFBundleIdentifier": "com.unbin.test.DemoDriver",
            "CFBundleVersion": "1.2.3",
            "CFBundleExecutable": "DemoDriver",
            "OSBundleRequired": "Safe Boot",
            "OSBundleLibraries": [
                "com.apple.kpi.bsd": "23.0",
                "com.apple.kpi.iokit": "23.0"
            ],
            "IOKitPersonalities": [
                "DemoPersonality": [
                    "IOClass": "UnbinDemoService",
                    "IOProviderClass": "IOResources",
                    "CFBundleIdentifier": "com.unbin.test.DemoDriver"
                ]
            ]
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: contentsURL.appendingPathComponent("Info.plist"))

        let machOData = buildSyntheticKextMachO()
        try machOData.write(to: macosURL.appendingPathComponent("DemoDriver"))

        let report = try KernelModuleAnalyzer.inspect(fileURL: kextURL)
        XCTAssertEqual(report.detectedFormat, "macos_kext_bundle")
        XCTAssertNil(report.linuxModule)

        let kext = try XCTUnwrap(report.macOSKEXT)
        XCTAssertEqual(kext.bundleIdentifier, "com.unbin.test.DemoDriver")
        XCTAssertEqual(kext.bundleVersion, "1.2.3")
        XCTAssertEqual(kext.bundleExecutable, "DemoDriver")
        XCTAssertEqual(kext.osBundleRequired, "Safe Boot")
        XCTAssertEqual(kext.osBundleLibraries["com.apple.kpi.iokit"], "23.0")
        XCTAssertEqual(kext.ioKitPersonalities.count, 1)
        XCTAssertEqual(kext.ioKitPersonalities.first?.ioClass, "UnbinDemoService")
        XCTAssertTrue(kext.isMachOKextBundle)
        XCTAssertEqual(kext.executableArchitectures, ["arm64"])
        XCTAssertEqual(kext.uuids, ["00112233-4455-6677-8899-AABBCCDDEEFF"])
    }

    func testFailClosedOnInvalidInputs() throws {
        let emptyURL = tempDir.appendingPathComponent("empty.ko")
        try Data().write(to: emptyURL)
        XCTAssertThrowsError(try KernelModuleAnalyzer.inspect(fileURL: emptyURL))

        let plainURL = tempDir.appendingPathComponent("plain.txt")
        try Data("not a kernel module".utf8).write(to: plainURL)
        XCTAssertThrowsError(try KernelModuleAnalyzer.inspect(fileURL: plainURL))

        let truncatedELF = tempDir.appendingPathComponent("trunc.ko")
        try Data([0x7F, 0x45, 0x4C, 0x46, 2, 1, 1, 0]).write(to: truncatedELF)
        XCTAssertThrowsError(try KernelModuleAnalyzer.inspect(fileURL: truncatedELF))

        let badKextDir = tempDir.appendingPathComponent("Bad.kext", isDirectory: true)
        try FileManager.default.createDirectory(at: badKextDir, withIntermediateDirectories: true)
        XCTAssertThrowsError(try KernelModuleAnalyzer.inspect(fileURL: badKextDir))
    }

    func testMCPInspectKernelModuleAndGuards() async throws {
        let koURL = tempDir.appendingPathComponent("mcp_driver.ko")
        try buildSyntheticLinuxKO().write(to: koURL)

        let target = WorkbenchMCPTarget(
            id: "ko-1",
            name: "mcp_driver.ko",
            binaryURL: koURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "artifact"
        )
        let server = WorkbenchMCPServer(targets: [target])

        // Verify tool is listed as read-only
        let tools = WorkbenchMCPServer.toolDefinitions()
        let toolDef = try XCTUnwrap(tools.first { ($0["name"] as? String) == "unbin_inspect_kernel_module" })
        let annotations = try XCTUnwrap(toolDef["annotations"] as? [String: Any])
        XCTAssertEqual(annotations["readOnlyHint"] as? Bool, true)

        // Valid registered target call
        let okRes = await server.callToolForCLI(
            name: "unbin_inspect_kernel_module",
            argumentsJSON: Data(#"{"target_id":"ko-1","mode":"auto"}"#.utf8)
        )
        XCTAssertFalse(okRes.isError)
        XCTAssertTrue(okRes.text.contains("demo_driver"))
        XCTAssertTrue(okRes.text.contains("deadbeefcafebabe0102030405060708"))

        // Guard: arbitrary path must be rejected
        let pathRes = await server.callToolForCLI(
            name: "unbin_inspect_kernel_module",
            argumentsJSON: Data(#"{"target_id":"ko-1","path":"/etc/passwd"}"#.utf8)
        )
        XCTAssertTrue(pathRes.isError)

        // Guard: allow_execute must be rejected
        let execRes = await server.callToolForCLI(
            name: "unbin_inspect_kernel_module",
            argumentsJSON: Data(#"{"target_id":"ko-1","allow_execute":true}"#.utf8)
        )
        XCTAssertTrue(execRes.isError)
    }

    // MARK: - Synthetic Fixture Builders

    private func buildSyntheticLinuxKO() -> Data {
        func appendU16LE(_ data: inout Data, _ v: UInt16) {
            data.append(UInt8(v & 0xFF))
            data.append(UInt8((v >> 8) & 0xFF))
        }
        func appendU32LE(_ data: inout Data, _ v: UInt32) {
            for shift in stride(from: 0, through: 24, by: 8) {
                data.append(UInt8((v >> shift) & 0xFF))
            }
        }
        func appendU64LE(_ data: inout Data, _ v: UInt64) {
            for shift in stride(from: 0, through: 56, by: 8) {
                data.append(UInt8((v >> shift) & 0xFF))
            }
        }
        func buildNote(name: String, type: UInt32, desc: Data) -> Data {
            var out = Data()
            let nameBytes = Data((name + "\0").utf8)
            appendU32LE(&out, UInt32(nameBytes.count))
            appendU32LE(&out, UInt32(desc.count))
            appendU32LE(&out, type)
            out.append(nameBytes)
            while out.count % 4 != 0 { out.append(0) }
            out.append(desc)
            while out.count % 4 != 0 { out.append(0) }
            return out
        }

        // Section contents
        let modinfoStr = [
            "name=demo_driver",
            "license=GPL",
            "author=Unbin Test",
            "description=Synthetic Linux Driver",
            "vermagic=6.8.0-arm64 SMP",
            "depends=usbcore,hid",
            "alias=usb:v1234p5678*",
            "parm=debug:enable debug"
        ].joined(separator: "\0") + "\0"
        let modinfoData = Data(modinfoStr.utf8)

        let ksymData = Data("demo_register_dev\0demo_unregister_dev\0".utf8)

        var notesData = Data()
        // NT_GNU_BUILD_ID (3)
        let buildIDBytes = Data([0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
        notesData.append(buildNote(name: "GNU", type: 3, desc: buildIDBytes))
        // NT_GNU_ABI_TAG (1): Linux 6.8.0
        var abiDesc = Data()
        appendU32LE(&abiDesc, 0)
        appendU32LE(&abiDesc, 6)
        appendU32LE(&abiDesc, 8)
        appendU32LE(&abiDesc, 0)
        notesData.append(buildNote(name: "GNU", type: 1, desc: abiDesc))
        // NT_GNU_PROPERTY_TYPE_0 (5): AArch64 BTI (1) | PAC (2) = 3
        var propDesc = Data()
        appendU32LE(&propDesc, 0xc0000000)
        appendU32LE(&propDesc, 4)
        appendU32LE(&propDesc, 3)
        appendU32LE(&propDesc, 0) // 8-byte alignment pad
        notesData.append(buildNote(name: "GNU", type: 5, desc: propDesc))

        // .shstrtab
        var shstrtab = Data([0])
        let offModinfo = UInt32(shstrtab.count); shstrtab.append(Data(".modinfo\0".utf8))
        let offKsym = UInt32(shstrtab.count); shstrtab.append(Data("__ksymtab_strings\0".utf8))
        let offNote = UInt32(shstrtab.count); shstrtab.append(Data(".note.gnu.build-id\0".utf8))
        let offShstr = UInt32(shstrtab.count); shstrtab.append(Data(".shstrtab\0".utf8))

        // Layout: [64B ELF64 header][modinfo][ksym][notes][shstrtab][5 * 64B section headers]
        let modinfoOff = 64
        let ksymOff = modinfoOff + modinfoData.count
        let notesOff = ksymOff + ksymData.count
        let shstrOff = notesOff + notesData.count
        let shTableOff = shstrOff + shstrtab.count

        var elf = Data()
        elf.append(contentsOf: [0x7F, 0x45, 0x4C, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        appendU16LE(&elf, 1) // ET_REL
        appendU16LE(&elf, 183) // EM_AARCH64
        appendU32LE(&elf, 1) // EV_CURRENT
        appendU64LE(&elf, 0) // e_entry
        appendU64LE(&elf, 0) // e_phoff
        appendU64LE(&elf, UInt64(shTableOff)) // e_shoff
        appendU32LE(&elf, 0) // e_flags
        appendU16LE(&elf, 64) // e_ehsize
        appendU16LE(&elf, 0) // e_phentsize
        appendU16LE(&elf, 0) // e_phnum
        appendU16LE(&elf, 64) // e_shentsize
        appendU16LE(&elf, 5) // e_shnum
        appendU16LE(&elf, 4) // e_shstrndx

        elf.append(modinfoData)
        elf.append(ksymData)
        elf.append(notesData)
        elf.append(shstrtab)

        func appendShdr(name: UInt32, type: UInt32, offset: Int, size: Int) {
            appendU32LE(&elf, name)
            appendU32LE(&elf, type)
            appendU64LE(&elf, 0) // flags
            appendU64LE(&elf, 0) // addr
            appendU64LE(&elf, UInt64(offset))
            appendU64LE(&elf, UInt64(size))
            appendU32LE(&elf, 0) // link
            appendU32LE(&elf, 0) // info
            appendU64LE(&elf, 1) // addralign
            appendU64LE(&elf, 0) // entsize
        }

        appendShdr(name: 0, type: 0, offset: 0, size: 0) // SHT_NULL
        appendShdr(name: offModinfo, type: 1, offset: modinfoOff, size: modinfoData.count)
        appendShdr(name: offKsym, type: 1, offset: ksymOff, size: ksymData.count)
        appendShdr(name: offNote, type: 7, offset: notesOff, size: notesData.count) // SHT_NOTE
        appendShdr(name: offShstr, type: 3, offset: shstrOff, size: shstrtab.count) // SHT_STRTAB
        return elf
    }

    private func buildSyntheticKextMachO() -> Data {
        func appendU32LE(_ data: inout Data, _ v: UInt32) {
            for shift in stride(from: 0, through: 24, by: 8) {
                data.append(UInt8((v >> shift) & 0xFF))
            }
        }
        var data = Data()
        // mach_header_64 (32 bytes)
        appendU32LE(&data, 0xFEEDFACF) // MH_MAGIC_64
        appendU32LE(&data, 0x0100000C) // CPU_TYPE_ARM64
        appendU32LE(&data, 0) // cpusubtype
        appendU32LE(&data, 11) // MH_KEXT_BUNDLE
        appendU32LE(&data, 1) // ncmds
        appendU32LE(&data, 24) // sizeofcmds
        appendU32LE(&data, 0) // flags
        appendU32LE(&data, 0) // reserved
        // LC_UUID (24 bytes)
        appendU32LE(&data, 0x1B) // LC_UUID
        appendU32LE(&data, 24) // cmdsize
        data.append(contentsOf: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        return data
    }
}
