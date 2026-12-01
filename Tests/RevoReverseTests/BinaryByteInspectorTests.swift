import Foundation
import XCTest
@testable import RevoReverse

final class BinaryByteInspectorTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-byte-inspector-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    func testCompiledMachOReadSearchEntropyAndAddressMapping() throws {
        let srcURL = tempDir.appendingPathComponent("sample.c")
        let binURL = tempDir.appendingPathComponent("sample_arm64")
        let cSource = """
        #include <stdio.h>
        static const char kMarker[] = "UNBIN_BYTE_MARKER_2026";
        int main(void) {
            return (int)kMarker[0];
        }
        """
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        proc.arguments = ["-arch", "arm64", "-O0", "-o", binURL.path, srcURL.path]
        try proc.run()
        proc.waitUntilExit()
        XCTAssertEqual(proc.terminationStatus, 0, "clang must compile sample ARM64 Mach-O")

        // 1. Read magic bytes at offset 0
        let headerRead = try BinaryByteInspector.readBytes(url: binURL, offset: 0, length: 4)
        XCTAssertEqual(headerRead.format, "macho")
        XCTAssertEqual(headerRead.hex, "cf fa ed fe")
        XCTAssertEqual(headerRead.length, 4)

        // 2. Wildcard hex search for Mach-O 64 magic and ASCII marker prefix "UNBIN" (55 4e 42 49 4e)
        let magicHits = try BinaryByteInspector.searchBytes(url: binURL, hexPattern: "cf ?? ed fe")
        XCTAssertGreaterThanOrEqual(magicHits.totalHits, 1)
        XCTAssertEqual(magicHits.hits.first?.fileOffset, 0)

        let markerHits = try BinaryByteInspector.searchBytes(url: binURL, hexPattern: "55 4e ?? 49 4e")
        XCTAssertGreaterThanOrEqual(markerHits.totalHits, 1)
        let firstHit = try XCTUnwrap(markerHits.hits.first)
        XCTAssertNotNil(firstHit.virtualAddress, "Mach-O hit should resolve to a virtual address")

        // 3. Round-trip VA <-> file offset and read by VA
        let va = try XCTUnwrap(firstHit.virtualAddress)
        let addrToOff = try BinaryByteInspector.translateAddressToOffset(url: binURL, virtualAddress: va)
        XCTAssertTrue(addrToOff.mapped)
        XCTAssertEqual(addrToOff.fileOffset, UInt64(firstHit.fileOffset))

        let offToAddr = try BinaryByteInspector.translateOffsetToAddress(url: binURL, fileOffset: UInt64(firstHit.fileOffset))
        XCTAssertTrue(offToAddr.mapped)
        XCTAssertEqual(offToAddr.virtualAddress, va)

        let vaRead = try BinaryByteInspector.readBytes(url: binURL, virtualAddress: va, length: 22)
        XCTAssertEqual(vaRead.asciiPreview, "UNBIN_BYTE_MARKER_2026")
        XCTAssertEqual(vaRead.fileOffset, firstHit.fileOffset)

        // 4. Entropy profile
        let entropy = try BinaryByteInspector.inspectEntropy(url: binURL, windowSize: 1024)
        XCTAssertEqual(entropy.format, "macho")
        XCTAssertGreaterThan(entropy.windowCount, 0)
        XCTAssertFalse(entropy.sectionEntropies.isEmpty)
        XCTAssertFalse(entropy.suspectedPackedOrEncrypted)
    }

    func testEntropyDistinguishesZeroPaddingFromHighEntropyData() throws {
        let zeroURL = tempDir.appendingPathComponent("zeros.bin")
        try Data(repeating: 0x00, count: 4096).write(to: zeroURL)
        let zeroEntropy = try BinaryByteInspector.inspectEntropy(url: zeroURL, windowSize: 1024)
        XCTAssertEqual(zeroEntropy.overallEntropy, 0.0)
        XCTAssertEqual(zeroEntropy.lowEntropyWindowCount, 4)
        XCTAssertFalse(zeroEntropy.suspectedPackedOrEncrypted)

        // Deterministic uniform 0..255 cycle has exact Shannon entropy 8.0
        var highBytes = [UInt8]()
        highBytes.reserveCapacity(4096)
        for i in 0..<4096 {
            highBytes.append(UInt8(i & 0xFF))
        }
        let highURL = tempDir.appendingPathComponent("high.bin")
        try Data(highBytes).write(to: highURL)
        let highEntropy = try BinaryByteInspector.inspectEntropy(url: highURL, windowSize: 1024)
        XCTAssertGreaterThanOrEqual(highEntropy.overallEntropy, 7.99)
        XCTAssertEqual(highEntropy.highEntropyWindowCount, 4)
        XCTAssertTrue(highEntropy.suspectedPackedOrEncrypted)
    }

    func testFailClosedErrors() throws {
        let emptyURL = tempDir.appendingPathComponent("empty.bin")
        try Data().write(to: emptyURL)
        XCTAssertThrowsError(try BinaryByteInspector.readBytes(url: emptyURL, offset: 0, length: 4)) { error in
            XCTAssertEqual(error as? BinaryByteInspectorError, .emptyFile)
        }

        let smallURL = tempDir.appendingPathComponent("small.bin")
        try Data([0xDE, 0xAD, 0xBE, 0xEF]).write(to: smallURL)
        XCTAssertThrowsError(try BinaryByteInspector.readBytes(url: smallURL, offset: 10, length: 4)) { error in
            XCTAssertEqual(error as? BinaryByteInspectorError, .offsetOutOfBounds(offset: 10, fileSize: 4))
        }
        XCTAssertThrowsError(try BinaryByteInspector.readBytes(url: smallURL, virtualAddress: 0x100004000, length: 4)) { error in
            XCTAssertEqual(error as? BinaryByteInspectorError, .unmappedVirtualAddress(0x100004000))
        }
        XCTAssertThrowsError(try BinaryByteInspector.searchBytes(url: smallURL, hexPattern: "ZZ 11")) { error in
            guard case .invalidHexPattern = error as? BinaryByteInspectorError else {
                return XCTFail("Expected invalidHexPattern, got \(error)")
            }
        }
    }

    func testMCPToolAndSecurityGuards() async throws {
        let binURL = tempDir.appendingPathComponent("payload.bin")
        try Data([0x01, 0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x03, 0x04]).write(to: binURL)

        let server = WorkbenchMCPServer(targets: [
            WorkbenchMCPTarget(
                id: "t-bytes",
                name: "payload.bin",
                binaryURL: binURL,
                facts: nil,
                ghidraResult: nil,
                annotations: [:],
                sourceKind: "binary"
            )
        ])

        // Tool is listed in tools/list
        let listLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#
        )
        XCTAssertTrue(listLine?.contains("unbin_inspect_binary_bytes") == true)

        // search_bytes via MCP
        let searchLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"unbin_inspect_binary_bytes","arguments":{"target_id":"t-bytes","operation":"search_bytes","pattern":"DE ?? BE EF"}}}"#
        )
        let text = try XCTUnwrap(searchLine)
        XCTAssertTrue(text.contains("\"isError\":false"))
        XCTAssertTrue(text.contains("total_hits"))
        XCTAssertTrue(text.contains("file_offset"))

        // Least-privilege guard rejects allow_execute=true
        let execLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"unbin_inspect_binary_bytes","arguments":{"target_id":"t-bytes","operation":"read_bytes","allow_execute":true}}}"#
        )
        XCTAssertTrue(execLine?.contains("PERMISSION_DENIED_READ_ONLY") == true)

        // Target-isolation guard rejects arbitrary path
        let pathLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"unbin_inspect_binary_bytes","arguments":{"target_id":"t-bytes","operation":"read_bytes","path":"/etc/passwd"}}}"#
        )
        XCTAssertTrue(pathLine?.contains("TARGET_ISOLATION_VIOLATION") == true)
    }
}
