import XCTest
@testable import RevoReverse

final class ELFAndMachOArchTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-elf-macho-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
        try super.tearDownWithError()
    }

    // MARK: - ELF Fixtures Builder (ELF32 & ELF64)

    private func appendU16(_ data: inout Data, _ v: UInt16, le: Bool) {
        if le {
            data.append(UInt8(v & 0xff))
            data.append(UInt8((v >> 8) & 0xff))
        } else {
            data.append(UInt8((v >> 8) & 0xff))
            data.append(UInt8(v & 0xff))
        }
    }

    private func appendU32(_ data: inout Data, _ v: UInt32, le: Bool) {
        if le {
            data.append(UInt8(v & 0xff))
            data.append(UInt8((v >> 8) & 0xff))
            data.append(UInt8((v >> 16) & 0xff))
            data.append(UInt8((v >> 24) & 0xff))
        } else {
            data.append(UInt8((v >> 24) & 0xff))
            data.append(UInt8((v >> 16) & 0xff))
            data.append(UInt8((v >> 8) & 0xff))
            data.append(UInt8(v & 0xff))
        }
    }

    private func appendU64(_ data: inout Data, _ v: UInt64, le: Bool) {
        if le {
            appendU32(&data, UInt32(v & 0xffff_ffff), le: true)
            appendU32(&data, UInt32((v >> 32) & 0xffff_ffff), le: true)
        } else {
            appendU32(&data, UInt32((v >> 32) & 0xffff_ffff), le: false)
            appendU32(&data, UInt32(v & 0xffff_ffff), le: false)
        }
    }

    private func appendU32LE(_ data: inout Data, _ v: UInt32) {
        appendU32(&data, v, le: true)
    }

    private func buildSyntheticELF(is64Bit: Bool,
                                   isLittleEndian: Bool = true,
                                   machine: UInt16,
                                   eFlags: UInt32 = 0,
                                   interpreter: String,
                                   soname: String,
                                   needed: [String],
                                   exported: [String],
                                   imported: [String]) -> Data {
        let le = isLittleEndian
        // Layout:
        // [0] ELF Header (64B or 52B)
        // [phOff] 3 Program Headers: PT_INTERP, PT_GNU_STACK (rw-), PT_GNU_RELRO
        // [interpOff] interpreter string
        // [shstrOff] .shstrtab
        // [dynstrOff] .dynstr
        // [dynOff] .dynamic
        // [dynsymOff] .dynsym
        // [textOff] .text
        // [shOff] 6 Section Headers: NULL, .text, .shstrtab, .dynstr, .dynamic, .dynsym
        let ehSize = is64Bit ? 64 : 52
        let phEntSize = is64Bit ? 56 : 32
        let phNum = 3
        let shEntSize = is64Bit ? 64 : 40
        let shNum = 6

        let interpBytes = Data((interpreter + "\0").utf8)

        var shstr = Data([0])
        func addShStr(_ s: String) -> UInt32 {
            let off = UInt32(shstr.count)
            shstr.append(Data((s + "\0").utf8))
            return off
        }
        let nameText = addShStr(".text")
        let nameShstr = addShStr(".shstrtab")
        let nameDynstr = addShStr(".dynstr")
        let nameDynamic = addShStr(".dynamic")
        let nameDynsym = addShStr(".dynsym")

        var dynstr = Data([0])
        func addDynStr(_ s: String) -> UInt32 {
            let off = UInt32(dynstr.count)
            dynstr.append(Data((s + "\0").utf8))
            return off
        }
        let neededOffs = needed.map(addDynStr)
        let sonameOff = addDynStr(soname)
        let exportedOffs = exported.map(addDynStr)
        let importedOffs = imported.map(addDynStr)

        var dynamicData = Data()
        func addDynEntry(tag: UInt64, val: UInt64) {
            if is64Bit {
                appendU64(&dynamicData, tag, le: le)
                appendU64(&dynamicData, val, le: le)
            } else {
                appendU32(&dynamicData, UInt32(truncatingIfNeeded: tag), le: le)
                appendU32(&dynamicData, UInt32(truncatingIfNeeded: val), le: le)
            }
        }
        for off in neededOffs { addDynEntry(tag: 1, val: UInt64(off)) } // DT_NEEDED
        addDynEntry(tag: 14, val: UInt64(sonameOff)) // DT_SONAME
        addDynEntry(tag: 0x6ffffffb, val: 0x08000001) // DT_FLAGS_1 = DF_1_NOW | DF_1_PIE
        addDynEntry(tag: 0, val: 0) // DT_NULL

        let symEntSize = is64Bit ? 24 : 16
        var dynsymData = Data(repeating: 0, count: symEntSize) // STN_UNDEF
        func addSym(nameOff: UInt32, shndx: UInt16) {
            if is64Bit {
                appendU32(&dynsymData, nameOff, le: le)
                dynsymData.append(0x12) // STB_GLOBAL | STT_FUNC
                dynsymData.append(0)
                appendU16(&dynsymData, shndx, le: le)
                appendU64(&dynsymData, shndx == 0 ? 0 : 0x1000, le: le)
                appendU64(&dynsymData, 16, le: le)
            } else {
                appendU32(&dynsymData, nameOff, le: le)
                appendU32(&dynsymData, shndx == 0 ? 0 : 0x1000, le: le)
                appendU32(&dynsymData, 16, le: le)
                dynsymData.append(0x12)
                dynsymData.append(0)
                appendU16(&dynsymData, shndx, le: le)
            }
        }
        for off in exportedOffs { addSym(nameOff: off, shndx: 1) }
        for off in importedOffs { addSym(nameOff: off, shndx: 0) }

        let textData = Data("unbin_elf_marker_string\0".utf8) + Data(repeating: 0x90, count: 32)

        let phOff = ehSize
        let interpOff = phOff + phNum * phEntSize
        let shstrOff = interpOff + interpBytes.count
        let dynstrOff = shstrOff + shstr.count
        let dynOff = dynstrOff + dynstr.count
        let dynsymOff = dynOff + dynamicData.count
        let textOff = dynsymOff + dynsymData.count
        let shOff = textOff + textData.count

        var out = Data()
        // e_ident (16B)
        out.append(contentsOf: [0x7f, 0x45, 0x4c, 0x46, is64Bit ? 2 : 1, le ? 1 : 2, 1, 3])
        out.append(Data(repeating: 0, count: 8))
        appendU16(&out, 3, le: le) // ET_DYN (PIE)
        appendU16(&out, machine, le: le)
        appendU32(&out, 1, le: le) // EV_CURRENT
        if is64Bit {
            appendU64(&out, 0x401000, le: le) // e_entry
            appendU64(&out, UInt64(phOff), le: le)
            appendU64(&out, UInt64(shOff), le: le)
        } else {
            appendU32(&out, 0x08041000, le: le)
            appendU32(&out, UInt32(phOff), le: le)
            appendU32(&out, UInt32(shOff), le: le)
        }
        appendU32(&out, eFlags, le: le) // e_flags
        appendU16(&out, UInt16(ehSize), le: le)
        appendU16(&out, UInt16(phEntSize), le: le)
        appendU16(&out, UInt16(phNum), le: le)
        appendU16(&out, UInt16(shEntSize), le: le)
        appendU16(&out, UInt16(shNum), le: le)
        appendU16(&out, 2, le: le) // e_shstrndx = 2 (.shstrtab)

        // Program Headers
        func appendPhdr(type: UInt32, flags: UInt32, offset: Int, size: Int) {
            if is64Bit {
                appendU32(&out, type, le: le)
                appendU32(&out, flags, le: le)
                appendU64(&out, UInt64(offset), le: le)
                appendU64(&out, 0x400000, le: le)
                appendU64(&out, 0x400000, le: le)
                appendU64(&out, UInt64(size), le: le)
                appendU64(&out, UInt64(size), le: le)
                appendU64(&out, 8, le: le)
            } else {
                appendU32(&out, type, le: le)
                appendU32(&out, UInt32(offset), le: le)
                appendU32(&out, 0x08040000, le: le)
                appendU32(&out, 0x08040000, le: le)
                appendU32(&out, UInt32(size), le: le)
                appendU32(&out, UInt32(size), le: le)
                appendU32(&out, flags, le: le)
                appendU32(&out, 4, le: le)
            }
        }
        appendPhdr(type: 3, flags: 4, offset: interpOff, size: interpBytes.count) // PT_INTERP
        appendPhdr(type: 0x6474e551, flags: 6, offset: 0, size: 0) // PT_GNU_STACK rw- (NX)
        appendPhdr(type: 0x6474e552, flags: 4, offset: dynOff, size: dynamicData.count) // PT_GNU_RELRO

        out.append(interpBytes)
        out.append(shstr)
        out.append(dynstr)
        out.append(dynamicData)
        out.append(dynsymData)
        out.append(textData)

        // Section Headers
        func appendShdr(name: UInt32, type: UInt32, flags: UInt64, addr: UInt64, offset: Int, size: Int, link: UInt32, entSize: Int) {
            appendU32(&out, name, le: le)
            appendU32(&out, type, le: le)
            if is64Bit {
                appendU64(&out, flags, le: le)
                appendU64(&out, addr, le: le)
                appendU64(&out, UInt64(offset), le: le)
                appendU64(&out, UInt64(size), le: le)
                appendU32(&out, link, le: le)
                appendU32(&out, 0, le: le)
                appendU64(&out, 8, le: le)
                appendU64(&out, UInt64(entSize), le: le)
            } else {
                appendU32(&out, UInt32(flags), le: le)
                appendU32(&out, UInt32(addr), le: le)
                appendU32(&out, UInt32(offset), le: le)
                appendU32(&out, UInt32(size), le: le)
                appendU32(&out, link, le: le)
                appendU32(&out, 0, le: le)
                appendU32(&out, 4, le: le)
                appendU32(&out, UInt32(entSize), le: le)
            }
        }
        appendShdr(name: 0, type: 0, flags: 0, addr: 0, offset: 0, size: 0, link: 0, entSize: 0) // 0: NULL
        appendShdr(name: nameText, type: 1, flags: 6, addr: 0x1000, offset: textOff, size: textData.count, link: 0, entSize: 0) // 1: .text
        appendShdr(name: nameShstr, type: 3, flags: 0, addr: 0, offset: shstrOff, size: shstr.count, link: 0, entSize: 0) // 2: .shstrtab
        appendShdr(name: nameDynstr, type: 3, flags: 2, addr: 0x2000, offset: dynstrOff, size: dynstr.count, link: 0, entSize: 0) // 3: .dynstr
        appendShdr(name: nameDynamic, type: 6, flags: 3, addr: 0x3000, offset: dynOff, size: dynamicData.count, link: 3, entSize: is64Bit ? 16 : 8) // 4: .dynamic
        appendShdr(name: nameDynsym, type: 11, flags: 2, addr: 0x4000, offset: dynsymOff, size: dynsymData.count, link: 3, entSize: symEntSize) // 5: .dynsym

        return out
    }

    // MARK: - ELF x86 / x86_64 / ARM / AArch64 End-to-End Tests

    func testELFEndToEndAcrossX86X64ARMAArch64() async throws {
        struct Case {
            let name: String
            let is64Bit: Bool
            let machine: UInt16
            let expectedArch: String
            let expectedTargetArch: TargetArchitecture
            let interp: String
        }
        let cases: [Case] = [
            Case(name: "demo_x86.elf", is64Bit: false, machine: 3, expectedArch: "x86", expectedTargetArch: .x86, interp: "/lib/ld-linux.so.2"),
            Case(name: "demo_x64.elf", is64Bit: true, machine: 62, expectedArch: "x86_64", expectedTargetArch: .x86_64, interp: "/lib64/ld-linux-x86-64.so.2"),
            Case(name: "demo_arm32.elf", is64Bit: false, machine: 40, expectedArch: "arm32", expectedTargetArch: .arm32, interp: "/lib/ld-linux-armhf.so.3"),
            Case(name: "demo_aarch64.elf", is64Bit: true, machine: 183, expectedArch: "arm64", expectedTargetArch: .arm64, interp: "/lib/ld-linux-aarch64.so.1")
        ]

        let registry = BackendPluginRegistry.shared
        for item in cases {
            let url = tempDir.appendingPathComponent(item.name)
            let data = buildSyntheticELF(
                is64Bit: item.is64Bit,
                machine: item.machine,
                interpreter: item.interp,
                soname: "lib\(item.expectedArch).so.1",
                needed: ["libc.so.6", "libm.so.6"],
                exported: ["compute_score", "init_engine"],
                imported: ["printf", "__stack_chk_fail"]
            )
            try data.write(to: url)

            // 1. GUI ImportPreflight accepts valid ELF
            XCTAssertTrue(ELFAnalyzer.isValidELFHeader(at: url))
            XCTAssertNil(ImportPreflight.rejectionReason(for: url))

            // 2. Direct ELFAnalyzer inspection
            let report = try ELFAnalyzer.inspectELF(at: url)
            XCTAssertEqual(report.architecture, item.expectedArch)
            XCTAssertEqual(report.is64Bit, item.is64Bit)
            XCTAssertEqual(report.interpreter, item.interp)
            XCTAssertEqual(report.neededLibraries, ["libc.so.6", "libm.so.6"])
            XCTAssertTrue(report.exportedSymbols.contains("compute_score"))
            XCTAssertTrue(report.importedSymbols.contains("__stack_chk_fail"))
            XCTAssertTrue(report.securityMitigations.contains("PIE"))
            XCTAssertTrue(report.securityMitigations.contains("NX"))
            XCTAssertTrue(report.securityMitigations.contains("Full RELRO"))
            XCTAssertTrue(report.securityMitigations.contains("Stack Canary"))
            XCTAssertTrue(report.provenance.contains("unbin.builtin.elf-static"))

            // 3. StaticAnalyzer & Unified BackendPluginRegistry
            let facts = try StaticAnalyzer.inspect(url)
            XCTAssertEqual(facts.architectures, [item.expectedArch])
            XCTAssertTrue(facts.dependencies.contains("libc.so.6"))

            let artifact = try registry.analyze(url: url)
            XCTAssertEqual(artifact.format, .elf)
            XCTAssertEqual(artifact.backendID, "unbin.builtin.elf-static")
            XCTAssertEqual(artifact.architectures, [item.expectedTargetArch])
            XCTAssertEqual(artifact.capabilityProfile.staticAnalysis, .verified)
            XCTAssertEqual(artifact.capabilityProfile.behavioralVerification, .unsupported)

            // 4. MCP unbin_inspect_package_format
            let server = WorkbenchMCPServer(targets: [
                WorkbenchMCPTarget(id: item.name, name: item.name, binaryURL: url, annotations: [:], sourceKind: "test")
            ])
            let req = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_package_format","arguments":{"target_id":"\#(item.name)"}}}"#
            let rawResp = await server.handleJSONRPCLine(req)
            let resp = try XCTUnwrap(rawResp)
            XCTAssertTrue(resp.contains(item.expectedArch))
            XCTAssertTrue(resp.contains("libc.so.6"))
        }
    }

    func testELFExtendedArchitecturesRISCVMIPSPowerPCLoongArch() async throws {
        struct Case {
            let name: String
            let is64Bit: Bool
            let isLittleEndian: Bool
            let machine: UInt16
            let eFlags: UInt32
            let expectedArch: String
            let expectedTargetArch: TargetArchitecture
            let expectedFlagToken: String?
            let interp: String
        }
        let cases: [Case] = [
            Case(name: "demo_rv64.elf", is64Bit: true, isLittleEndian: true, machine: 243, eFlags: 0x0005, expectedArch: "riscv64", expectedTargetArch: .riscv64, expectedFlagToken: "float_abi=double", interp: "/lib/ld-linux-riscv64-lp64d.so.1"),
            Case(name: "demo_rv32.elf", is64Bit: false, isLittleEndian: true, machine: 243, eFlags: 0x0001, expectedArch: "riscv32", expectedTargetArch: .riscv32, expectedFlagToken: "RVC", interp: "/lib/ld-linux-riscv32-ilp32.so.1"),
            Case(name: "demo_mips_be.elf", is64Bit: false, isLittleEndian: false, machine: 8, eFlags: 0x50000006, expectedArch: "mips", expectedTargetArch: .mips, expectedFlagToken: "CPIC", interp: "/lib/ld.so.1"),
            Case(name: "demo_mips64_le.elf", is64Bit: true, isLittleEndian: true, machine: 8, eFlags: 0x60000002, expectedArch: "mips64", expectedTargetArch: .mips64, expectedFlagToken: "PIC", interp: "/lib64/ld.so.1"),
            Case(name: "demo_ppc_be.elf", is64Bit: false, isLittleEndian: false, machine: 20, eFlags: 0, expectedArch: "ppc", expectedTargetArch: .ppc, expectedFlagToken: nil, interp: "/lib/ld.so.1"),
            Case(name: "demo_ppc64_le.elf", is64Bit: true, isLittleEndian: true, machine: 21, eFlags: 2, expectedArch: "ppc64", expectedTargetArch: .ppc64, expectedFlagToken: nil, interp: "/lib64/ld64.so.2"),
            Case(name: "demo_loongarch64.elf", is64Bit: true, isLittleEndian: true, machine: 258, eFlags: 0x0003, expectedArch: "loongarch64", expectedTargetArch: .loongarch64, expectedFlagToken: "ABI_DOUBLE_FLOAT", interp: "/lib64/ld-linux-loongarch-lp64d.so.1")
        ]

        let registry = BackendPluginRegistry.shared
        for item in cases {
            let url = tempDir.appendingPathComponent(item.name)
            let data = buildSyntheticELF(
                is64Bit: item.is64Bit,
                isLittleEndian: item.isLittleEndian,
                machine: item.machine,
                eFlags: item.eFlags,
                interpreter: item.interp,
                soname: "lib\(item.expectedArch).so.1",
                needed: ["libc.so.6"],
                exported: ["arch_entry"],
                imported: ["puts"]
            )
            try data.write(to: url)

            XCTAssertTrue(ELFAnalyzer.isValidELFHeader(at: url))
            XCTAssertNil(ImportPreflight.rejectionReason(for: url))

            let report = try ELFAnalyzer.inspectELF(at: url)
            XCTAssertEqual(report.architecture, item.expectedArch)
            XCTAssertEqual(report.is64Bit, item.is64Bit)
            XCTAssertEqual(report.isLittleEndian, item.isLittleEndian)
            XCTAssertEqual(report.eFlags, item.eFlags)
            XCTAssertEqual(report.interpreter, item.interp)
            if let token = item.expectedFlagToken {
                XCTAssertTrue(report.architectureFlags.contains(token), "Expected \(token) in \(report.architectureFlags)")
            }

            let artifact = try registry.analyze(url: url)
            XCTAssertEqual(artifact.format, .elf)
            XCTAssertEqual(artifact.architectures, [item.expectedTargetArch])
            XCTAssertEqual(artifact.capabilityProfile.staticAnalysis, .verified)
            XCTAssertEqual(artifact.capabilityProfile.behavioralVerification, .unsupported)

            let server = WorkbenchMCPServer(targets: [
                WorkbenchMCPTarget(id: item.name, name: item.name, binaryURL: url, annotations: [:], sourceKind: "test")
            ])
            let req = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_package_format","arguments":{"target_id":"\#(item.name)"}}}"#
            let rawResp = await server.handleJSONRPCLine(req)
            let resp = try XCTUnwrap(rawResp)
            XCTAssertTrue(resp.contains(item.expectedArch))
        }
    }

    func testTruncatedELFFailsClosed() throws {
        let badURL = tempDir.appendingPathComponent("truncated.elf")
        try Data([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).write(to: badURL)
        XCTAssertFalse(ELFAnalyzer.isValidELFHeader(at: badURL))
        XCTAssertNotNil(ImportPreflight.rejectionReason(for: badURL))
        XCTAssertThrowsError(try ELFAnalyzer.inspectELF(at: badURL))
    }

    // MARK: - Mach-O x86_64, Universal (x86_64+arm64) & ARMv7 Per-Architecture Acceptance

    func testMachOX8664AndUniversalPerArchitectureAcceptance() throws {
        let srcURL = tempDir.appendingPathComponent("arch_demo.c")
        try """
        int compute_magic(int x) { return x * 3 + 7; }
        int main(void) { return compute_magic(5) == 22 ? 0 : 1; }
        """.write(to: srcURL, atomically: true, encoding: .utf8)

        let x64URL = tempDir.appendingPathComponent("arch_demo_x86_64")
        let arm64URL = tempDir.appendingPathComponent("arch_demo_arm64")
        let fatURL = tempDir.appendingPathComponent("arch_demo_universal")

        let c1 = try ProcessRunner.run("/usr/bin/clang", ["-arch", "x86_64", "-O1", srcURL.path, "-o", x64URL.path], timeout: 30)
        XCTAssertEqual(c1.status, 0, "clang x86_64 failed: \(c1.stderr)")

        let c2 = try ProcessRunner.run("/usr/bin/clang", ["-arch", "arm64", "-O1", srcURL.path, "-o", arm64URL.path], timeout: 30)
        XCTAssertEqual(c2.status, 0, "clang arm64 failed: \(c2.stderr)")

        let lipo = try ProcessRunner.run("/usr/bin/lipo", ["-create", x64URL.path, arm64URL.path, "-output", fatURL.path], timeout: 15)
        XCTAssertEqual(lipo.status, 0, "lipo failed: \(lipo.stderr)")

        // x86_64 thin Mach-O
        let idX64 = UnifiedTargetIdentifier.identify(url: x64URL)
        XCTAssertEqual(idX64.format, .machO)
        XCTAssertEqual(idX64.architectures, [.x86_64])
        XCTAssertNil(ImportPreflight.rejectionReason(for: x64URL))
        let artifactX64 = try BackendPluginRegistry.shared.analyze(url: x64URL)
        XCTAssertEqual(artifactX64.backendID, "unbin.builtin.macho-static")
        XCTAssertTrue(artifactX64.architectures.contains(.x86_64))
        XCTAssertTrue(artifactX64.fileFacts.symbols.contains { $0.contains("compute_magic") })

        // Universal Fat Mach-O (x86_64 + arm64)
        let idFat = UnifiedTargetIdentifier.identify(url: fatURL)
        XCTAssertEqual(idFat.format, .machO)
        XCTAssertTrue(idFat.isContainer)
        XCTAssertTrue(idFat.architectures.contains(.x86_64))
        XCTAssertTrue(idFat.architectures.contains(.arm64))
        let artifactFat = try BackendPluginRegistry.shared.analyze(url: fatURL)
        XCTAssertTrue(artifactFat.architectures.contains(.x86_64))
        XCTAssertTrue(artifactFat.architectures.contains(.arm64))
    }

    func testMachOARMv7IdentificationAndPreflightAcceptance() throws {
        // Minimal valid 32-bit little-endian Mach-O header: MH_MAGIC (0xfeedface), CPU_TYPE_ARM (12), CPU_SUBTYPE_ARM_V7 (9)
        var data = Data()
        appendU32LE(&data, 0xfeedface)
        appendU32LE(&data, 12) // CPU_TYPE_ARM
        appendU32LE(&data, 9)  // CPU_SUBTYPE_ARM_V7
        appendU32LE(&data, 2)  // MH_EXECUTE
        appendU32LE(&data, 0)  // ncmds
        appendU32LE(&data, 0)  // sizeofcmds
        appendU32LE(&data, 0)  // flags

        let armv7URL = tempDir.appendingPathComponent("legacy_armv7_macho")
        try data.write(to: armv7URL)

        let id = UnifiedTargetIdentifier.identify(url: armv7URL)
        XCTAssertEqual(id.format, .machO)
        XCTAssertEqual(id.architectures, [.armv7])
        XCTAssertNil(ImportPreflight.rejectionReason(for: armv7URL))

        let plugin = MachOStaticBackendPlugin()
        XCTAssertTrue(plugin.descriptor.supportedArchitectures.contains(.armv7))
        XCTAssertTrue(plugin.canHandle(id))
    }
}
