import XCTest
@testable import RevoReverse

final class TargetBackendArchitectureTests: XCTestCase {

    // MARK: - Unified Format & Architecture Identification

    func testUnifiedIdentifierDistinguishesFormatsAndArchitecturesFromMagicBytes() {
        // 1. Mach-O 64-bit ARM64 (little-endian MH_MAGIC_64 = 0xfeedfacf, CPU_TYPE_ARM64 = 0x0100000c)
        let machoArm64 = Data([
            0xcf, 0xfa, 0xed, 0xfe,
            0x0c, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00
        ])
        let idMachoArm64 = UnifiedTargetIdentifier.identify(url: URL(fileURLWithPath: "/tmp/bin"), headerBytes: machoArm64)
        XCTAssertEqual(idMachoArm64.format, .machO)
        XCTAssertEqual(idMachoArm64.architectures, [.arm64])
        XCTAssertEqual(idMachoArm64.confidence, "magic_bytes")

        // 2. Mach-O 64-bit ARM64e (subtype = 2)
        let machoArm64e = Data([
            0xcf, 0xfa, 0xed, 0xfe,
            0x0c, 0x00, 0x00, 0x01,
            0x02, 0x00, 0x00, 0x80
        ])
        let idMachoArm64e = UnifiedTargetIdentifier.identify(url: URL(fileURLWithPath: "/tmp/bin"), headerBytes: machoArm64e)
        XCTAssertEqual(idMachoArm64e.format, .machO)
        XCTAssertEqual(idMachoArm64e.architectures, [.arm64e])

        // 3. Mach-O 64-bit x86_64 (CPU_TYPE_X86_64 = 0x01000007)
        let machoX64 = Data([
            0xcf, 0xfa, 0xed, 0xfe,
            0x07, 0x00, 0x00, 0x01,
            0x03, 0x00, 0x00, 0x00
        ])
        let idMachoX64 = UnifiedTargetIdentifier.identify(url: URL(fileURLWithPath: "/tmp/bin"), headerBytes: machoX64)
        XCTAssertEqual(idMachoX64.format, .machO)
        XCTAssertEqual(idMachoX64.architectures, [.x86_64])

        // 4. ELF AArch64 (e_machine = 183 = 0x00b7)
        var elfArm64 = Data(repeating: 0, count: 24)
        elfArm64[0] = 0x7f; elfArm64[1] = 0x45; elfArm64[2] = 0x4c; elfArm64[3] = 0x46
        elfArm64[5] = 1 // little-endian
        elfArm64[18] = 0xb7; elfArm64[19] = 0x00
        let idElfArm64 = UnifiedTargetIdentifier.identify(url: URL(fileURLWithPath: "/tmp/app"), headerBytes: elfArm64)
        XCTAssertEqual(idElfArm64.format, .elf)
        XCTAssertEqual(idElfArm64.architectures, [.arm64])

        // 5. ELF x86_64 (e_machine = 62 = 0x003e)
        var elfX64 = elfArm64
        elfX64[18] = 0x3e; elfX64[19] = 0x00
        let idElfX64 = UnifiedTargetIdentifier.identify(url: URL(fileURLWithPath: "/tmp/app"), headerBytes: elfX64)
        XCTAssertEqual(idElfX64.format, .elf)
        XCTAssertEqual(idElfX64.architectures, [.x86_64])

        // 6. PE/COFF x64 (MZ + PE\0\0 at 0x40 + IMAGE_FILE_MACHINE_AMD64 = 0x8664)
        var peX64 = Data(repeating: 0, count: 0x50)
        peX64[0] = 0x4d; peX64[1] = 0x5a
        peX64[0x3c] = 0x40
        peX64[0x40] = 0x50; peX64[0x41] = 0x45; peX64[0x42] = 0x00; peX64[0x43] = 0x00
        peX64[0x44] = 0x64; peX64[0x45] = 0x86
        let idPeX64 = UnifiedTargetIdentifier.identify(url: URL(fileURLWithPath: "/tmp/tool.bin"), headerBytes: peX64)
        XCTAssertEqual(idPeX64.format, .peCOFF)
        XCTAssertEqual(idPeX64.architectures, [.x86_64])

        // 7. Android DEX
        let dexHeader = Data([0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x35, 0x00])
        let idDex = UnifiedTargetIdentifier.identify(url: URL(fileURLWithPath: "/tmp/classes.bin"), headerBytes: dexHeader)
        XCTAssertEqual(idDex.format, .androidDEX)
        XCTAssertEqual(idDex.architectures, [.dalvikBytecode])

        // 8. WebAssembly
        let wasmHeader = Data([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
        let idWasm = UnifiedTargetIdentifier.identify(url: URL(fileURLWithPath: "/tmp/mod.bin"), headerBytes: wasmHeader)
        XCTAssertEqual(idWasm.format, .webAssembly)
        XCTAssertEqual(idWasm.architectures, [.wasm32])

        // 9. Unknown
        let unknown = UnifiedTargetIdentifier.identify(url: URL(fileURLWithPath: "/tmp/random.dat"), headerBytes: Data([0xde, 0xad, 0xbe, 0xef]))
        XCTAssertEqual(unknown.format, .unknown)
        XCTAssertEqual(unknown.architectures, [.unknown])
    }

    // MARK: - Backend Plugin Contract & Cache Isolation

    func testBackendPluginRegistryDispatchesMachOAndFailsClosedOnPlannedFormats() throws {
        let registry = BackendPluginRegistry.shared
        let descriptors = registry.descriptors()
        XCTAssertEqual(descriptors.count, 12)
        XCTAssertTrue(descriptors.allSatisfy(\.readOnly))

        // Compile a tiny real ARM64 Mach-O to test end-to-end plugin dispatch
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-plugin-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let cFile = dir.appendingPathComponent("mini.c")
        let binFile = dir.appendingPathComponent("mini")
        try "int main(void) { return 42; }\n".write(to: cFile, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/clang", ["-arch", "arm64", "-O0", cFile.path, "-o", binFile.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, "clang failed: \(compile.stderr)")

        let artifact = try registry.analyze(url: binFile)
        XCTAssertEqual(artifact.schemaVersion, UnifiedAnalysisArtifact.currentSchemaVersion)
        XCTAssertEqual(artifact.backendID, "unbin.builtin.macho-static")
        XCTAssertEqual(artifact.format, .machO)
        XCTAssertTrue(artifact.architectures.contains(.arm64))
        XCTAssertEqual(artifact.capabilityProfile.staticAnalysis, .verified)
        XCTAssertFalse(artifact.cacheKey.isEmpty)
        XCTAssertFalse(artifact.evidenceRecords.isEmpty)

        // Verify cache key isolation across backend versions and architectures
        let keyA = BackendCacheKeyBuilder.makeKey(targetSHA256: artifact.targetSHA256, backendID: "b1", backendVersion: "1.0", architectures: [.arm64])
        let keyB = BackendCacheKeyBuilder.makeKey(targetSHA256: artifact.targetSHA256, backendID: "b1", backendVersion: "1.1", architectures: [.arm64])
        let keyC = BackendCacheKeyBuilder.makeKey(targetSHA256: artifact.targetSHA256, backendID: "b1", backendVersion: "1.0", architectures: [.x86_64])
        XCTAssertNotEqual(keyA, keyB)
        XCTAssertNotEqual(keyA, keyC)

        // Planned format (unknown/firmware) must fail closed with unsupportedFormat
        let fakeFirmware = dir.appendingPathComponent("router.bin")
        try Data([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03]).write(to: fakeFirmware)
        XCTAssertThrowsError(try registry.analyze(url: fakeFirmware)) { error in
            XCTAssertEqual(error as? BackendPluginError, .unsupportedFormat(.unknown))
        }
    }

    // MARK: - Honest Capability Matrix

    func testCapabilityMatrixSeparatesStaticBuildAndBehaviorHonesty() throws {
        let matrix = BackendPluginRegistry.capabilityMatrix()
        XCTAssertGreaterThanOrEqual(matrix.count, 8)

        let macho = try XCTUnwrap(matrix.first { $0.format == .machO })
        XCTAssertEqual(macho.capabilities.staticAnalysis, .verified)
        XCTAssertEqual(macho.capabilities.reproducibleBuild, .partial)
        XCTAssertTrue(macho.architectures.contains(.x86_64))
        XCTAssertTrue(macho.architectures.contains(.armv7))

        let pe = try XCTUnwrap(matrix.first { $0.format == .peCOFF })
        XCTAssertEqual(pe.capabilities.staticAnalysis, .verified)
        XCTAssertEqual(pe.backendID, "unbin.builtin.pe-coff-static")
        XCTAssertEqual(pe.capabilities.behavioralVerification, .unsupported)

        let elf = try XCTUnwrap(matrix.first { $0.format == .elf })
        XCTAssertEqual(elf.capabilities.staticAnalysis, .verified)
        XCTAssertEqual(elf.backendID, "unbin.builtin.elf-static")
        XCTAssertEqual(elf.capabilities.behavioralVerification, .unsupported)

        let wasm = try XCTUnwrap(matrix.first { $0.format == .webAssembly })
        XCTAssertEqual(wasm.capabilities.staticAnalysis, .verified)
        XCTAssertEqual(wasm.backendID, "unbin.builtin.wasm-static")
        XCTAssertEqual(wasm.verificationStatus, "verified_static_wasm_sections")

        let pyc = try XCTUnwrap(matrix.first { $0.format == .pythonBytecode })
        XCTAssertEqual(pyc.capabilities.staticAnalysis, .verified)
        XCTAssertEqual(pyc.backendID, "unbin.builtin.python-pyc-static")
        XCTAssertEqual(pyc.verificationStatus, "verified_static_pyc_and_pyinstaller")

        let firmware = try XCTUnwrap(matrix.first { $0.format == .firmwareRaw })
        XCTAssertEqual(firmware.capabilities.staticAnalysis, .verified)
        XCTAssertEqual(firmware.backendID, "unbin.builtin.firmware-static")
        XCTAssertEqual(firmware.verificationStatus, "verified_static_firmware_scanner_and_fdt")

        // No placeholder support: any entry with backendID == nil must never claim verified/supported static analysis.
        for entry in matrix where entry.backendID == nil {
            XCTAssertNotEqual(entry.capabilities.staticAnalysis, .verified)
            XCTAssertNotEqual(entry.capabilities.staticAnalysis, .supported)
        }

        // Ensure JSON round-trip for MCP/CLI consumers
        let encoded = try JSONEncoder().encode(matrix)
        let decoded = try JSONDecoder().decode([CapabilityMatrixEntry].self, from: encoded)
        XCTAssertEqual(decoded, matrix)
    }
}
