import XCTest
@testable import RevoReverse

final class FlutterDartAOTAnalyzerTests: XCTestCase {

    private func makeDartSnapshotHeader(
        size: UInt64 = 4096,
        kind: UInt64 = 3, // full_aot
        versionHash: String = "0123456789abcdef0123456789abcdef",
        features: String = "product no-dwarf_stack_traces_mode sound-null-safety arm64"
    ) -> Data {
        var data = Data([0xF5, 0xF5, 0xDC, 0xDC])
        var leSize = size.littleEndian
        var leKind = kind.littleEndian
        data.append(Data(bytes: &leSize, count: 8))
        data.append(Data(bytes: &leKind, count: 8))
        data.append(Data(versionHash.utf8))
        data.append(Data(features.utf8))
        data.append(0x00)
        return data
    }

    func testRawDartAOTSnapshotEndToEndStaticPluginAndMCP() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-flutter-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        var payload = makeDartSnapshotHeader()
        payload.append(Data("\0package:flutter/material.dart\0dart:core\0flutter_assets/AssetManifest.json\0".utf8))
        let snapURL = dir.appendingPathComponent("isolate.snapshot")
        try payload.write(to: snapURL)

        // 1. Direct analyzer
        let report = try FlutterDartAOTAnalyzer.inspect(at: snapURL)
        XCTAssertTrue(report.isFlutterDartAOT)
        XCTAssertEqual(report.containerFormat, "raw_snapshot")
        XCTAssertEqual(report.snapshots.count, 1)
        XCTAssertEqual(report.snapshots[0].kindName, "full_aot")
        XCTAssertEqual(report.snapshots[0].versionHash, "0123456789abcdef0123456789abcdef")
        XCTAssertEqual(report.inferredBuildMode, "release (product)")
        XCTAssertTrue(report.dartPackageReferences.contains("package:flutter/material.dart"))
        XCTAssertTrue(report.flutterAssetHints.contains("flutter_assets/AssetManifest.json"))
        XCTAssertTrue(report.unsupportedCapabilities.joined(separator: " ").contains("unsupported"))

        // 2. StaticAnalyzer
        let facts = try StaticAnalyzer.inspect(snapURL)
        XCTAssertTrue(facts.format.contains("Flutter / Dart AOT"))
        XCTAssertEqual(facts.sha256, report.sha256)

        // 3. BackendPluginRegistry (12th plugin)
        let artifact = try BackendPluginRegistry.shared.analyze(url: snapURL)
        XCTAssertEqual(artifact.backendID, "unbin.builtin.flutter-dart-aot-static")
        XCTAssertEqual(artifact.format, .flutterDartAOT)
        XCTAssertEqual(artifact.capabilityProfile.staticAnalysis, .verified)
        XCTAssertEqual(artifact.capabilityProfile.decompilation, .unsupported)
        XCTAssertEqual(artifact.capabilityProfile.behavioralVerification, .unsupported)

        // 4. MCP unbin_inspect_package_format
        let server = WorkbenchMCPServer(targets: [
            WorkbenchMCPTarget(
                id: "flutter-snap",
                name: "isolate.snapshot",
                binaryURL: snapURL,
                annotations: [:],
                sourceKind: "test_fixture"
            )
        ])
        let reqLine = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_package_format","arguments":{"target_id":"flutter-snap"}}}"#
        let respLine = await server.handleJSONRPCLine(reqLine) ?? ""
        XCTAssertTrue(respLine.contains("0123456789abcdef0123456789abcdef"))
        XCTAssertTrue(respLine.contains("release (product)"))
    }

    func testELFAndMachOFlutterLibappDetection() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-flutter-elf-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // Minimal ELF64 AArch64 header + symbols + embedded Dart AOT snapshot
        var elf = Data(repeating: 0, count: 64)
        elf[0] = 0x7F; elf[1] = 0x45; elf[2] = 0x4C; elf[3] = 0x46
        elf[4] = 2 // ELF64
        elf[5] = 1 // LE
        elf[18] = 0xB7; elf[19] = 0x00 // EM_AARCH64 (183)
        elf.append(Data("_kDartVmSnapshotData\0_kDartIsolateSnapshotData\0".utf8))
        elf.append(makeDartSnapshotHeader(features: "no-asserts sound-null-safety arm64"))
        let libappURL = dir.appendingPathComponent("libapp.so")
        try elf.write(to: libappURL)

        let elfReport = try FlutterDartAOTAnalyzer.inspect(at: libappURL)
        XCTAssertEqual(elfReport.containerFormat, "elf")
        XCTAssertEqual(elfReport.architecture, "arm64")
        XCTAssertEqual(elfReport.inferredBuildMode, "profile")
        XCTAssertTrue(elfReport.detectedSymbols.contains("_kDartVmSnapshotData"))

        // Minimal Mach-O 64-bit ARM64 header + symbols + embedded Dart AOT snapshot
        var macho = Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
        macho.append(Data("_kDartVmSnapshotInstructions\0".utf8))
        macho.append(makeDartSnapshotHeader(features: "product arm64"))
        let appURL = dir.appendingPathComponent("App")
        try macho.write(to: appURL)

        let machoReport = try FlutterDartAOTAnalyzer.inspect(at: appURL)
        XCTAssertEqual(machoReport.containerFormat, "macho")
        XCTAssertEqual(machoReport.architecture, "arm64")
        XCTAssertEqual(machoReport.inferredBuildMode, "release (product)")
        XCTAssertTrue(machoReport.detectedSymbols.contains("_kDartVmSnapshotInstructions"))
    }

    func testNonFlutterBinaryFailsClosed() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-flutter-neg-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let plainURL = dir.appendingPathComponent("plain.bin")
        try Data("just some ordinary non-flutter bytes".utf8).write(to: plainURL)

        XCTAssertThrowsError(try FlutterDartAOTAnalyzer.inspect(at: plainURL)) { error in
            guard case FlutterDartAOTError.notFlutterOrDartAOT = error else {
                XCTFail("Expected notFlutterOrDartAOT, got \(error)")
                return
            }
        }
    }
}
