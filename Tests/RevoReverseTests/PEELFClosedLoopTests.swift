import XCTest
@testable import RevoReverse

final class PEELFClosedLoopTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-pe-elf-closed-loop-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
        try super.tearDownWithError()
    }

    // MARK: - Runtime-Compiled Owned Fixtures (Zero Committed Binaries)

    private func compileOwnedELFFixture(named name: String = "owned_elf_crc.o") throws -> URL {
        let srcURL = tempDir.appendingPathComponent("elf_crc.c")
        let outURL = tempDir.appendingPathComponent(name)
        let source = """
        #include <stdint.h>
        uint32_t elf_crc_step(uint32_t crc, uint32_t byte_val) {
            uint32_t x = crc ^ (byte_val & 0xFFu);
            for (int i = 0; i < 8; i++) {
                x = (x & 1u) ? ((x >> 1) ^ 0xEDB88320u) : (x >> 1);
            }
            return x;
        }
        uint32_t elf_entry(void) {
            return elf_crc_step(0x12345678u, 0xABu);
        }
        """
        try source.write(to: srcURL, atomically: true, encoding: .utf8)
        let result = try ProcessRunner.run(
            "/usr/bin/clang",
            ["-target", "x86_64-unknown-none-elf", "-O1", "-c", srcURL.path, "-o", outURL.path],
            timeout: 30
        )
        XCTAssertEqual(result.status, 0, "ELF clang -c failed: \(result.stderr)")
        return outURL
    }

    private func compileOwnedPEFixture(named name: String = "owned_win_crc.exe") throws -> URL {
        let srcURL = tempDir.appendingPathComponent("win_crc.c")
        let objURL = tempDir.appendingPathComponent("win_crc.obj")
        let exeURL = tempDir.appendingPathComponent(name)
        let source = """
        #include <stdint.h>
        uint32_t win_crc_step(uint32_t crc, uint32_t byte_val) {
            uint32_t x = crc ^ (byte_val & 0xFFu);
            for (int i = 0; i < 8; i++) {
                x = (x & 1u) ? ((x >> 1) ^ 0xEDB88320u) : (x >> 1);
            }
            return x;
        }
        uint32_t win_entry(void) {
            return win_crc_step(0x12345678u, 0xABu);
        }
        """
        try source.write(to: srcURL, atomically: true, encoding: .utf8)
        let result = try ProcessRunner.run(
            "/usr/bin/clang",
            ["-target", "x86_64-pc-windows-msvc", "-O1", "-c", srcURL.path, "-o", objURL.path],
            timeout: 30
        )
        XCTAssertEqual(result.status, 0, "Windows COFF clang -c failed: \(result.stderr)")
        let objData = try Data(contentsOf: objURL)
        let (textBytes, symbols) = try extractCOFFTextAndSymbols(from: objData)
        let winCrcOffset = try XCTUnwrap(symbols["win_crc_step"], "Missing win_crc_step in COFF .obj")
        let winEntryOffset = try XCTUnwrap(symbols["win_entry"], "Missing win_entry in COFF .obj")
        let peData = buildMinimalPE32Plus(
            textBytes: textBytes,
            entryOffsetInText: winEntryOffset,
            exports: [("win_crc_step", winCrcOffset), ("win_entry", winEntryOffset)],
            dllName: name
        )
        try peData.write(to: exeURL, options: .atomic)
        return exeURL
    }

    private func extractCOFFTextAndSymbols(from data: Data) throws -> (text: Data, offsets: [String: UInt32]) {
        func u16(_ off: Int) -> UInt16 {
            UInt16(data[off]) | (UInt16(data[off + 1]) << 8)
        }
        func u32(_ off: Int) -> UInt32 {
            UInt32(data[off]) | (UInt32(data[off + 1]) << 8)
                | (UInt32(data[off + 2]) << 16) | (UInt32(data[off + 3]) << 24)
        }
        let numSections = Int(u16(2))
        let symOff = Int(u32(8))
        let numSyms = Int(u32(12))
        let optSize = Int(u16(16))
        let secBase = 20 + optSize
        var textSectionIndex = -1
        var textBytes = Data()
        for i in 0..<numSections {
            let off = secBase + i * 40
            let name = String(bytes: data[off..<(off + 8)].prefix { $0 != 0 }, encoding: .ascii) ?? ""
            if name == ".text" {
                textSectionIndex = i + 1
                let rawSize = Int(u32(off + 16))
                let rawPtr = Int(u32(off + 20))
                textBytes = Data(data[rawPtr..<(rawPtr + rawSize)])
                break
            }
        }
        guard textSectionIndex > 0, !textBytes.isEmpty else {
            throw NSError(domain: "PEELFTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "Missing .text section in COFF .obj"])
        }
        let strTableBase = symOff + numSyms * 18
        var symbolOffsets: [String: UInt32] = [:]
        var idx = 0
        while idx < numSyms {
            let entry = symOff + idx * 18
            let zeros = u32(entry)
            let symName: String
            if zeros == 0 {
                let strOff = Int(u32(entry + 4))
                let slice = data[(strTableBase + strOff)...].prefix { $0 != 0 }
                symName = String(bytes: slice, encoding: .ascii) ?? ""
            } else {
                let slice = data[entry..<(entry + 8)].prefix { $0 != 0 }
                symName = String(bytes: slice, encoding: .ascii) ?? ""
            }
            let value = u32(entry + 8)
            let secNum = Int(Int16(bitPattern: u16(entry + 12)))
            let auxCount = Int(data[entry + 17])
            if secNum == textSectionIndex && !symName.isEmpty {
                symbolOffsets[symName] = value
            }
            idx += 1 + auxCount
        }
        return (textBytes, symbolOffsets)
    }

    private func buildMinimalPE32Plus(
        textBytes: Data,
        entryOffsetInText: UInt32,
        exports: [(name: String, offsetInText: UInt32)],
        dllName: String
    ) -> Data {
        func append16(_ d: inout Data, _ v: UInt16) {
            var le = v.littleEndian; withUnsafeBytes(of: &le) { d.append(contentsOf: $0) }
        }
        func append32(_ d: inout Data, _ v: UInt32) {
            var le = v.littleEndian; withUnsafeBytes(of: &le) { d.append(contentsOf: $0) }
        }
        func append64(_ d: inout Data, _ v: UInt64) {
            var le = v.littleEndian; withUnsafeBytes(of: &le) { d.append(contentsOf: $0) }
        }
        func align(_ val: Int, to boundary: Int) -> Int {
            ((val + boundary - 1) / boundary) * boundary
        }

        let textRVA: UInt32 = 0x1000
        let textRawOffset: UInt32 = 0x200
        let textRawSize = align(textBytes.count, to: 0x200)
        let edataRVA: UInt32 = 0x2000
        let edataRawOffset = textRawOffset + UInt32(textRawSize)

        let sortedExports = exports.sorted { $0.name < $1.name }
        var edata = Data(repeating: 0, count: 40)
        let eatOffset = 40
        let nptOffset = eatOffset + sortedExports.count * 4
        let ordOffset = nptOffset + sortedExports.count * 4
        var stringPoolOffset = ordOffset + sortedExports.count * 2

        var stringPool = Data()
        let dllNameRVA = edataRVA + UInt32(stringPoolOffset)
        stringPool.append(contentsOf: dllName.utf8); stringPool.append(0)
        stringPoolOffset += dllName.utf8.count + 1

        var eat = Data()
        var npt = Data()
        var ords = Data()
        for (idx, exp) in sortedExports.enumerated() {
            append32(&eat, textRVA + exp.offsetInText)
            append32(&npt, edataRVA + UInt32(stringPoolOffset))
            append16(&ords, UInt16(idx))
            stringPool.append(contentsOf: exp.name.utf8); stringPool.append(0)
            stringPoolOffset += exp.name.utf8.count + 1
        }

        edata.replaceSubrange(12..<16, with: withUnsafeBytes(of: dllNameRVA.littleEndian) { Data($0) })
        edata.replaceSubrange(16..<20, with: withUnsafeBytes(of: UInt32(1).littleEndian) { Data($0) })
        edata.replaceSubrange(20..<24, with: withUnsafeBytes(of: UInt32(sortedExports.count).littleEndian) { Data($0) })
        edata.replaceSubrange(24..<28, with: withUnsafeBytes(of: UInt32(sortedExports.count).littleEndian) { Data($0) })
        edata.replaceSubrange(28..<32, with: withUnsafeBytes(of: (edataRVA + UInt32(eatOffset)).littleEndian) { Data($0) })
        edata.replaceSubrange(32..<36, with: withUnsafeBytes(of: (edataRVA + UInt32(nptOffset)).littleEndian) { Data($0) })
        edata.replaceSubrange(36..<40, with: withUnsafeBytes(of: (edataRVA + UInt32(ordOffset)).littleEndian) { Data($0) })
        edata.append(eat); edata.append(npt); edata.append(ords); edata.append(stringPool)
        let edataRawSize = align(edata.count, to: 0x200)

        var pe = Data(repeating: 0, count: 0x200)
        pe[0] = 0x4d; pe[1] = 0x5a
        pe[0x3c] = 0x80
        let peOff = 0x80
        pe[peOff] = 0x50; pe[peOff + 1] = 0x45

        let coff = peOff + 4
        var coffHeader = Data()
        append16(&coffHeader, 0x8664) // AMD64
        append16(&coffHeader, 2)      // 2 sections
        append32(&coffHeader, 0)
        append32(&coffHeader, 0)
        append32(&coffHeader, 0)
        append16(&coffHeader, 0xF0)   // Optional header size
        append16(&coffHeader, 0x0022) // Executable, 64-bit
        pe.replaceSubrange(coff..<(coff + 20), with: coffHeader)

        let opt = coff + 20
        var optHeader = Data(repeating: 0, count: 0xF0)
        func set16(_ o: Int, _ v: UInt16) {
            var le = v.littleEndian; withUnsafeBytes(of: &le) { optHeader.replaceSubrange(o..<(o + 2), with: $0) }
        }
        func set32(_ o: Int, _ v: UInt32) {
            var le = v.littleEndian; withUnsafeBytes(of: &le) { optHeader.replaceSubrange(o..<(o + 4), with: $0) }
        }
        func set64(_ o: Int, _ v: UInt64) {
            var le = v.littleEndian; withUnsafeBytes(of: &le) { optHeader.replaceSubrange(o..<(o + 8), with: $0) }
        }
        set16(0, 0x020b) // PE32+
        set32(4, UInt32(textBytes.count))
        set32(16, textRVA + entryOffsetInText)
        set32(20, textRVA)
        set64(24, 0x140000000)
        set32(32, 0x1000)
        set32(36, 0x200)
        set16(40, 6); set16(48, 6)
        set32(56, 0x3000) // SizeOfImage
        set32(60, 0x200)  // SizeOfHeaders
        set16(68, 3)      // Windows CUI
        set16(70, 0x8160) // NX + DynamicBase
        set32(108, 16)
        set32(112, edataRVA)
        set32(116, UInt32(edata.count))
        pe.replaceSubrange(opt..<(opt + 0xF0), with: optHeader)

        func makeSection(name: String, vSize: UInt32, vAddr: UInt32, rSize: UInt32, rAddr: UInt32, chars: UInt32) -> Data {
            var sec = Data(repeating: 0, count: 40)
            let nameBytes = Array(name.utf8.prefix(8))
            sec.replaceSubrange(0..<nameBytes.count, with: nameBytes)
            var d = Data()
            append32(&d, vSize); append32(&d, vAddr); append32(&d, rSize); append32(&d, rAddr)
            sec.replaceSubrange(8..<24, with: d)
            var ch = chars.littleEndian
            withUnsafeBytes(of: &ch) { sec.replaceSubrange(36..<40, with: $0) }
            return sec
        }

        let secOff = opt + 0xF0
        let secText = makeSection(name: ".text", vSize: UInt32(textBytes.count), vAddr: textRVA, rSize: UInt32(textRawSize), rAddr: textRawOffset, chars: 0x60000020)
        let secEdata = makeSection(name: ".edata", vSize: UInt32(edata.count), vAddr: edataRVA, rSize: UInt32(edataRawSize), rAddr: edataRawOffset, chars: 0x40000040)
        pe.replaceSubrange(secOff..<(secOff + 40), with: secText)
        pe.replaceSubrange((secOff + 40)..<(secOff + 80), with: secEdata)

        pe.append(textBytes)
        if textRawSize > textBytes.count { pe.append(Data(repeating: 0, count: textRawSize - textBytes.count)) }
        pe.append(edata)
        if edataRawSize > edata.count { pe.append(Data(repeating: 0, count: edataRawSize - edata.count)) }
        return pe
    }

    // MARK: - Tests

    func testELFAndPEStaticFactsAndImportCapability() async throws {
        let elfURL = try compileOwnedELFFixture()
        let peURL = try compileOwnedPEFixture()
        let ghidraConfigured = GhidraAdapter.configuration() != nil

        let elfFacts = try StaticAnalyzer.inspect(elfURL)
        XCTAssertEqual(elfFacts.format, "ELF64")
        XCTAssertEqual(elfFacts.architectures, ["x86_64"])
        XCTAssertTrue(elfFacts.symbols.contains("elf_crc_step"))

        let peFacts = try StaticAnalyzer.inspect(peURL)
        XCTAssertEqual(peFacts.format, "Windows PE32+")
        XCTAssertEqual(peFacts.architectures, ["x86_64"])
        XCTAssertTrue(peFacts.symbols.contains { $0.contains("win_crc_step") })

        let elfImport = try await HomeImportInspector.inspect(url: elfURL)
        XCTAssertEqual(elfImport.targetFormat, .elf)
        XCTAssertEqual(elfImport.supportsDecompilation, ghidraConfigured)

        let peImport = try await HomeImportInspector.inspect(url: peURL)
        XCTAssertEqual(peImport.targetFormat, .peCOFF)
        XCTAssertEqual(peImport.supportsDecompilation, ghidraConfigured)

        let elfPrepared = try GhidraMultiFormatSupport.prepareInput(elfURL, in: tempDir)
        XCTAssertEqual(elfPrepared.format, .elf)
        XCTAssertEqual(elfPrepared.architecture, "x86_64")
        XCTAssertEqual(elfPrepared.sourceImageSHA256, elfPrepared.sliceSHA256)
        XCTAssertFalse(elfPrepared.isMachO)

        let pePrepared = try GhidraMultiFormatSupport.prepareInput(peURL, in: tempDir)
        XCTAssertEqual(pePrepared.format, .peCOFF)
        XCTAssertEqual(pePrepared.architecture, "x86_64")
        XCTAssertEqual(pePrepared.sourceImageSHA256, pePrepared.sliceSHA256)
        XCTAssertFalse(pePrepared.isMachO)

        let bogus = tempDir.appendingPathComponent("unsupported.txt")
        try "hello".write(to: bogus, atomically: true, encoding: .utf8)
        XCTAssertThrowsError(try GhidraMultiFormatSupport.prepareInput(bogus, in: tempDir))
    }

    func testCrossTargetGhidraCandidateBridgeEmitsImportShimsAndCompilesWithClang() throws {
        let fakeFacts = FileFacts(
            name: "sample_pe.exe",
            format: "Windows PE32+",
            platform: "Windows",
            bundleIdentifier: nil,
            architectures: ["x86_64"],
            bytes: 4096,
            sha256: String(repeating: "a", count: 64),
            imageUUID: nil,
            entryFileOffset: 0x1000,
            encrypted: false,
            dependencies: ["KERNEL32.dll"],
            resources: [".text"],
            symbols: ["export:win_crc_step", "KERNEL32.dll!ExitProcess"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            loadCommands: [],
            infoPlistSummary: ["pe.isDotNetManaged": "false"],
            warnings: []
        )
        let ghidra = GhidraResult(
            schemaVersion: 1,
            program: "sample_pe.exe",
            languageID: "x86:LE:64:default",
            compilerSpecID: "windows",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "win_crc_step",
                    entryAddress: "140001000",
                    imageRelativeOffset: "0x1000",
                    signature: "uint win_crc_step(uint param_1, byte param_2)",
                    bodyBytes: 42,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: "\nuint __cdecl win_crc_step(uint param_1, byte param_2)\n{\n  uint uVar1;\n  uVar1 = param_1 ^ param_2;\n  if (uVar1 == 0) {\n    ExitProcess(1);\n  }\n  return uVar1 ^ 0xedb88320;\n}\n"
                )
            ],
            sha256: fakeFacts.sha256,
            analysisArchitecture: "x86_64",
            analysisSliceSHA256: fakeFacts.sha256
        )

        let conversion = CrossTargetGhidraCandidateBridge.buildCandidateFunctions(facts: fakeFacts, analysis: ghidra)
        XCTAssertEqual(conversion.recoveredCount, 1)
        XCTAssertEqual(conversion.shimCount, 1)
        XCTAssertTrue(conversion.functions.contains { $0.name == "win_crc_step" && $0.body.contains("0xedb88320") })
        XCTAssertTrue(conversion.functions.contains { $0.name == "ExitProcess" && $0.body.contains("Unresolved external import shim") })

        let outDir = tempDir.appendingPathComponent("bridge-proj", isDirectory: true)
        let project = try CrossTargetNativeCandidateGenerator.generate(
            projectName: "sample_pe",
            format: .peCOFF,
            architecture: .x86_64,
            functions: conversion.functions,
            outputDirectory: outDir
        )
        let check = try CrossTargetNativeCandidateGenerator.runIsolatedBuildCheck(project: project)
        XCTAssertTrue(check.syntaxCheckSucceeded, check.diagnostics)
        XCTAssertTrue(check.objectCompileSucceeded, check.diagnostics)
        XCTAssertEqual(check.buildMode, "host_syntax_and_object_only")
        XCTAssertFalse(check.crossLinkSucceeded)
        XCTAssertFalse(check.executedTargetBinary)
        XCTAssertTrue(check.missingToolchains.contains { $0.contains("mingw32") || $0.contains("zig") })
    }

    func testELFVerticalClosedLoopWithGhidraDecompileAndObjectBuild() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run live Ghidra 12.2 ELF vertical closed-loop test.")
        }
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2 not configured on host.")
        }

        let elfURL = try compileOwnedELFFixture()
        let ghidraDir = tempDir.appendingPathComponent("elf-ghidra", isDirectory: true)
        let ghidraResult = try GhidraAdapter.analyze(elfURL, outputDirectory: ghidraDir)
        XCTAssertEqual(ghidraResult.analysisArchitecture, "x86_64")
        XCTAssertNil(ghidraResult.swiftDemangleApplied)
        XCTAssertTrue(ghidraResult.functions.contains {
            $0.name == "elf_crc_step" && $0.decompilationStatus == "decompiled" && $0.pseudocode.contains("0xedb88320")
        })

        let zipURL = tempDir.appendingPathComponent("elf-sourcecode.zip")
        let packaged = try MultiLanguageSourceZipPackager.package(
            targetURL: elfURL,
            outputZipURL: zipURL,
            runNonExecutingChecks: true
        )
        XCTAssertFalse(packaged.manifest.originalBinaryIncluded)
        XCTAssertEqual(packaged.manifest.targetFormat, TargetBinaryFormat.elf.rawValue)
        XCTAssertEqual(packaged.manifest.deliveryStatus, .partialRecovery)
        XCTAssertEqual(packaged.manifest.buildEnvironment.buildCheckVerdict, "host_syntax_and_object_only")
        XCTAssertEqual(packaged.manifest.boundedBehavioralVerification, .unsupportedForTarget)
        XCTAssertTrue(packaged.manifest.buildEnvironment.missingDependencies.contains { $0.contains("zig") })

        let unpackDir = tempDir.appendingPathComponent("elf-unpack", isDirectory: true)
        try FileManager.default.createDirectory(at: unpackDir, withIntermediateDirectories: true)
        let unzip = try ProcessRunner.run("/usr/bin/unzip", ["-qq", zipURL.path, "-d", unpackDir.path], timeout: 20)
        XCTAssertEqual(unzip.status, 0)
        let recoveredC = try String(contentsOf: unpackDir.appendingPathComponent("src/recovered.c"), encoding: .utf8)
        XCTAssertTrue(recoveredC.contains("elf_crc_step"))
        XCTAssertTrue(recoveredC.contains("0xedb88320"))
        XCTAssertFalse(recoveredC.contains("static symbol skeleton"))

        let headlessOut = tempDir.appendingPathComponent("elf-headless", isDirectory: true)
        let report = HeadlessRecoverBuildRunner.run(options: .init(binaryURL: elfURL, outputDirectory: headlessOut))
        XCTAssertTrue(report.ghidraOK, report.error ?? "")
        XCTAssertTrue(report.buildOK, report.buildErrorsSummary ?? report.error ?? "")
        XCTAssertEqual(report.buildMode, "host_syntax_and_object_only")
        XCTAssertTrue(report.behavioralExecutionSkipped)
        XCTAssertGreaterThanOrEqual(report.recoveredFunctionCount, 2)
    }

    func testPEVerticalClosedLoopWithGhidraDecompileAndObjectBuild() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run live Ghidra 12.2 PE vertical closed-loop test.")
        }
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2 not configured on host.")
        }

        let peURL = try compileOwnedPEFixture()
        let ghidraDir = tempDir.appendingPathComponent("pe-ghidra", isDirectory: true)
        let ghidraResult = try GhidraAdapter.analyze(peURL, outputDirectory: ghidraDir)
        XCTAssertEqual(ghidraResult.analysisArchitecture, "x86_64")
        XCTAssertEqual(ghidraResult.compilerSpecID, "windows")
        XCTAssertNil(ghidraResult.swiftDemangleApplied)
        XCTAssertTrue(ghidraResult.functions.contains {
            $0.decompilationStatus == "decompiled" && $0.pseudocode.contains("0xedb88320")
        })

        let zipURL = tempDir.appendingPathComponent("pe-sourcecode.zip")
        let packaged = try MultiLanguageSourceZipPackager.package(
            targetURL: peURL,
            outputZipURL: zipURL,
            runNonExecutingChecks: true
        )
        XCTAssertFalse(packaged.manifest.originalBinaryIncluded)
        XCTAssertEqual(packaged.manifest.targetFormat, TargetBinaryFormat.peCOFF.rawValue)
        XCTAssertEqual(packaged.manifest.deliveryStatus, .partialRecovery)
        XCTAssertEqual(packaged.manifest.buildEnvironment.buildCheckVerdict, "host_syntax_and_object_only")
        XCTAssertEqual(packaged.manifest.boundedBehavioralVerification, .unsupportedForTarget)
        XCTAssertTrue(packaged.manifest.buildEnvironment.missingDependencies.contains { $0.contains("mingw32") || $0.contains("zig") })

        let unpackDir = tempDir.appendingPathComponent("pe-unpack", isDirectory: true)
        try FileManager.default.createDirectory(at: unpackDir, withIntermediateDirectories: true)
        let unzip = try ProcessRunner.run("/usr/bin/unzip", ["-qq", zipURL.path, "-d", unpackDir.path], timeout: 20)
        XCTAssertEqual(unzip.status, 0)
        let recoveredC = try String(contentsOf: unpackDir.appendingPathComponent("src/recovered.c"), encoding: .utf8)
        XCTAssertTrue(recoveredC.contains("0xedb88320"))
        XCTAssertFalse(recoveredC.contains("static symbol skeleton"))

        let headlessOut = tempDir.appendingPathComponent("pe-headless", isDirectory: true)
        let report = HeadlessRecoverBuildRunner.run(options: .init(binaryURL: peURL, outputDirectory: headlessOut))
        XCTAssertTrue(report.ghidraOK, report.error ?? "")
        XCTAssertTrue(report.buildOK, report.buildErrorsSummary ?? report.error ?? "")
        XCTAssertEqual(report.buildMode, "host_syntax_and_object_only")
        XCTAssertTrue(report.behavioralExecutionSkipped)
        XCTAssertGreaterThanOrEqual(report.recoveredFunctionCount, 2)
    }

    @MainActor
    func testResearchCoordinatorRunsGhidraOnELFAndLocalizesEvidenceCleanly() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run ResearchCoordinator ELF Ghidra test.")
        }
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2 not configured on host.")
        }

        let storeRoot = tempDir.appendingPathComponent("coord-elf/Projects", isDirectory: true)
        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }
        let coordinator = ResearchCoordinator(store: store)
        let vm = HomeFileImportViewModel()

        let elfURL = try compileOwnedELFFixture()
        vm.selectFile(url: elfURL)
        for _ in 0..<80 {
            if case .ready = vm.state { break }
            try await Task.sleep(for: .milliseconds(40))
        }
        let pid = vm.startAnalysis(coordinator: coordinator, depth: .quick, reconstructionMode: .machineOnly)
        XCTAssertNotNil(pid)
        while coordinator.worker != nil {
            try await Task.sleep(for: .milliseconds(50))
        }
        let project = try XCTUnwrap(coordinator.projects.first { $0.id == pid })
        XCTAssertEqual(project.state, .completed)
        XCTAssertTrue(project.completedStages.contains("Ghidra 反编译"))
        for ev in project.evidence {
            let enTitle = UnbinL10n.displayEvidenceTitle(ev.title, language: .en)
            let enDetail = UnbinL10n.displayEvidenceDetail(ev.detail, language: .en)
            XCTAssertNil(enTitle.range(of: "\\p{Han}", options: .regularExpression), enTitle)
            XCTAssertNil(enDetail.range(of: "\\p{Han}", options: .regularExpression), enDetail)
        }
    }
}
