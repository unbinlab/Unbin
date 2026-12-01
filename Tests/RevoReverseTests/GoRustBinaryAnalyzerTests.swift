import Foundation
import XCTest
@testable import RevoReverse

final class GoRustBinaryAnalyzerTests: XCTestCase {
    func testGoBuildInfoAndPclntabRecovery() throws {
        var blob = Data(repeating: 0x00, count: 64)

        // 1) Embed Go 1.18+ inline buildinfo header (\xff Go buildinf:, ptrSize=8, flags=0x02 inline)
        blob.append(0xff)
        blob.append(Data(" Go buildinf:".utf8))
        blob.append(8)    // ptrSize
        blob.append(0x02) // flags: inline varint strings
        blob.append(Data(repeating: 0x00, count: 16)) // pad to 32-byte header

        let versionBytes = Data("go1.22.5".utf8)
        blob.append(UInt8(versionBytes.count))
        blob.append(versionBytes)

        let modInfo = """
        path\tgithub.com/example/unbin-go-demo
        mod\tgithub.com/example/unbin-go-demo\tv0.2.0\t
        dep\tgolang.org/x/sys\tv0.20.0\th1:abc
        build\tGOOS=darwin
        build\tGOARCH=arm64
        build\tCGO_ENABLED=0
        """
        let modBytes = Data(modInfo.utf8)
        // Encode length as uvarint
        var len = modBytes.count
        while len >= 0x80 {
            blob.append(UInt8((len & 0x7f) | 0x80))
            len >>= 7
        }
        blob.append(UInt8(len))
        blob.append(modBytes)

        // Pad to 16-byte boundary
        blob.append(Data(repeating: 0x00, count: 32))

        // 2) Embed Go 1.20+ gopclntab (0xfffffff1, pad=0,0, minLC=4, ptrSize=8)
        var pclntab = Data([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x04, 0x08])
        func appendUInt64LE(_ v: UInt64, to d: inout Data) {
            var le = v.littleEndian
            withUnsafeBytes(of: &le) { d.append(contentsOf: $0) }
        }
        appendUInt64LE(3, to: &pclntab)   // nfunc
        appendUInt64LE(2, to: &pclntab)   // nfiles
        appendUInt64LE(0x100000, to: &pclntab) // textStart
        let funcnameOffset: UInt64 = 64   // 8 + 7*8
        appendUInt64LE(funcnameOffset, to: &pclntab)
        appendUInt64LE(0, to: &pclntab)
        appendUInt64LE(0, to: &pclntab)
        appendUInt64LE(0, to: &pclntab)
        pclntab.append(Data("main.main\0main.handleAuth\0runtime.goexit\0".utf8))
        blob.append(pclntab)

        let report = GoRustBinaryAnalyzer.inspect(data: blob, filePath: "/tmp/demo_go")
        XCTAssertEqual(report.detectedLanguage, "go")
        XCTAssertTrue(report.go.detected)
        XCTAssertFalse(report.rust.detected)
        XCTAssertEqual(report.go.buildInfo?.goVersion, "go1.22.5")
        XCTAssertEqual(report.go.buildInfo?.mainModule, "github.com/example/unbin-go-demo")
        XCTAssertEqual(report.go.buildInfo?.mainVersion, "v0.2.0")
        XCTAssertEqual(report.go.buildInfo?.buildSettings["GOOS"], "darwin")
        XCTAssertEqual(report.go.buildInfo?.buildSettings["GOARCH"], "arm64")
        XCTAssertEqual(report.go.buildInfo?.dependencies, ["golang.org/x/sys@v0.20.0"])

        XCTAssertEqual(report.go.pclntab?.magic, "0xfffffff1")
        XCTAssertEqual(report.go.pclntab?.versionEra, "Go 1.20+")
        XCTAssertEqual(report.go.pclntab?.functionCount, 3)
        XCTAssertEqual(report.go.pclntab?.fileCount, 2)
        XCTAssertEqual(report.go.pclntab?.recoveredFunctionNames, ["main.main", "main.handleAuth", "runtime.goexit"])
    }

    func testRustMetadataAndSymbolDemangling() throws {
        let content = """
        \0rustc version 1.82.0 (f6e511eec 2024-10-15)\0
        /rustc/f6e511eec7342f59a25f7c0534f1dbea00d01b14/library/core/src/panicking.rs\0
        thread 'main' panicked at src/main.rs:42:9\0
        /Users/dev/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.210/src/lib.rs\0
        /Users/dev/.cargo/registry/src/index.crates.io-6f17d22bba15001f/tokio-1.40.0/src/runtime/mod.rs\0
        _ZN4core3ptr13drop_in_place17h0123456789abcdefE\0
        __ZN6my_app6crypto4sign17hfedcba9876543210E\0
        _RNvCs1234_8my_crate7handler\0
        _ZN3std6vectorIiE9push_backEi\0
        """
        let report = GoRustBinaryAnalyzer.inspect(data: Data(content.utf8), filePath: "/tmp/demo_rust")
        XCTAssertEqual(report.detectedLanguage, "rust")
        XCTAssertFalse(report.go.detected)
        XCTAssertTrue(report.rust.detected)
        XCTAssertEqual(report.rust.rustcVersion, "rustc version 1.82.0 (f6e511eec 2024-10-15)")
        XCTAssertEqual(report.rust.rustcCommit, "f6e511eec7342f59a25f7c0534f1dbea00d01b14")
        XCTAssertTrue(report.rust.panicMarkers.contains("panicked at"))

        let crateNames = report.rust.crates.map { "\($0.name)@\($0.version)" }
        XCTAssertEqual(crateNames, ["serde@1.0.210", "tokio@1.40.0"])

        let demangledMap = Dictionary(uniqueKeysWithValues: report.rust.demangledSymbols.map { ($0.mangled, $0.demangled) })
        XCTAssertEqual(demangledMap["_ZN4core3ptr13drop_in_place17h0123456789abcdefE"], "core::ptr::drop_in_place")
        XCTAssertEqual(demangledMap["__ZN6my_app6crypto4sign17hfedcba9876543210E"], "my_app::crypto::sign")
        XCTAssertEqual(demangledMap["_RNvCs1234_8my_crate7handler"], "my_crate::handler")
        // Plain C++ Itanium symbol without Rust hash must not be misclassified
        XCTAssertNil(demangledMap["_ZN3std6vectorIiE9push_backEi"])
    }

    func testPlainBinaryReturnsNoneFailClosed() throws {
        let blob = Data("Hello plain C binary without Go or Rust metadata\0".utf8)
        let report = GoRustBinaryAnalyzer.inspect(data: blob, filePath: "/tmp/plain_c")
        XCTAssertEqual(report.detectedLanguage, "none")
        XCTAssertFalse(report.go.detected)
        XCTAssertFalse(report.rust.detected)
        XCTAssertTrue(report.readOnlyNoExecution)
        XCTAssertFalse(report.warnings.isEmpty)
    }

    func testMCPToolInspectGoRustBinaryAndTargetIsolation() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-go-rust-mcp-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let binURL = tmpDir.appendingPathComponent("rust_sample.bin")
        try Data("rustc version 1.81.0\0panicked at\0_ZN4demo4main17h0123456789abcdefE\0".utf8).write(to: binURL)

        let target = WorkbenchMCPTarget(
            id: "rust_sample",
            name: "rust_sample.bin",
            binaryURL: binURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "binary"
        )
        let server = WorkbenchMCPServer(targets: [target])

        // 1) Valid registered target
        let okLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_go_rust_binary","arguments":{"target_id":"rust_sample"}}}"#
        )
        XCTAssertNotNil(okLine)
        XCTAssertTrue(okLine!.contains("\"isError\":false"))
        XCTAssertTrue(okLine!.contains("rustc version 1.81.0"))
        XCTAssertTrue(okLine!.contains("demo::main"))

        // 2) Path traversal rejected
        let traversalLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"unbin_inspect_go_rust_binary","arguments":{"target_id":"../etc/passwd"}}}"#
        )
        XCTAssertTrue(traversalLine?.contains("TARGET_ISOLATION_VIOLATION") == true)

        // 3) Least-privilege execution flag rejected
        let execLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"unbin_inspect_go_rust_binary","arguments":{"target_id":"rust_sample","allow_execute":true}}}"#
        )
        XCTAssertTrue(execLine?.contains("PERMISSION_DENIED_READ_ONLY") == true)
    }
}
