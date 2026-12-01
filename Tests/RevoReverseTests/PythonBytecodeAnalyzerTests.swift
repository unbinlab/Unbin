import XCTest
@testable import RevoReverse

final class PythonBytecodeAnalyzerTests: XCTestCase {

    func testInspectsRealCompiledPycEndToEndThroughStaticPluginAndMCP() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-pyc-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let pyFile = dir.appendingPathComponent("sample_mod.py")
        let pycFile = dir.appendingPathComponent("sample_mod.pyc")
        let source = """
        import hashlib

        GREETING_BANNER = "UNBIN_PYC_MARKER_2026"

        def compute_digest(payload):
            return hashlib.sha256(payload).hexdigest()
        """
        try source.write(to: pyFile, atomically: true, encoding: .utf8)

        let compile = try ProcessRunner.run(
            "/usr/bin/env",
            ["python3", "-c", "import py_compile; py_compile.compile(r'\(pyFile.path)', cfile=r'\(pycFile.path)', doraise=True)"],
            timeout: 30
        )
        XCTAssertEqual(compile.status, 0, "python3 py_compile failed: \(compile.stderr)")
        XCTAssertTrue(PythonBytecodeAnalyzer.isValidPycHeader(at: pycFile))

        // 1. Direct analyzer inspection
        let report = try PythonBytecodeAnalyzer.inspectPyc(at: pycFile)
        XCTAssertGreaterThanOrEqual(report.codeObjectCount, 2)
        XCTAssertTrue(report.codeObjects.contains { $0.name == "compute_digest" && $0.argCount == 1 })
        XCTAssertTrue(report.importedOrReferencedNames.contains("hashlib"))
        XCTAssertTrue(report.stringConstants.contains("UNBIN_PYC_MARKER_2026"))
        XCTAssertEqual(report.sourceBackend, "unbin.builtin.python-pyc-static/1.0")

        // 2. StaticAnalyzer routing
        let facts = try StaticAnalyzer.inspect(pycFile)
        XCTAssertEqual(facts.format, "Python Bytecode (.pyc)")
        XCTAssertTrue(facts.dependencies.contains("hashlib"))
        XCTAssertTrue(facts.symbols.contains { $0.contains("compute_digest") })

        // 3. BackendPluginRegistry dispatch
        let artifact = try BackendPluginRegistry.shared.analyze(url: pycFile)
        XCTAssertEqual(artifact.backendID, "unbin.builtin.python-pyc-static")
        XCTAssertEqual(artifact.format, .pythonBytecode)
        XCTAssertEqual(artifact.capabilityProfile.staticAnalysis, .verified)
        XCTAssertEqual(artifact.capabilityProfile.behavioralVerification, .unsupported)

        // 4. MCP unbin_inspect_package_format routing
        let target = WorkbenchMCPTarget(
            id: "pyc-target",
            name: "sample_mod.pyc",
            binaryURL: pycFile,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "fixture"
        )
        let server = WorkbenchMCPServer(targets: [target])
        let requestLine = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_package_format","arguments":{"target_id":"pyc-target"}}}"#
        let respLine = await server.handleJSONRPCLine(requestLine)
        let respText = try XCTUnwrap(respLine)
        XCTAssertTrue(respText.contains("unbin.builtin.python-pyc-static"))
        XCTAssertTrue(respText.contains("compute_digest"))
    }

    func testScansSyntheticPyInstallerMEITrailerReadOnly() throws {
        var blob = Data(repeating: 0x90, count: 64)
        let archiveStart = blob.count
        let payload = Data("fake_pyz_payload".utf8)
        blob.append(payload)

        // Build one PyInstaller TOC entry: entrySize(4) + dpos(4) + dlen(4) + ulen(4) + cflag(1) + typecd(1) + name
        let entryName = Data("struct.pyc\0".utf8)
        let entrySize = UInt32(18 + entryName.count)
        let tocOffset = UInt32(blob.count - archiveStart)
        var toc = Data()
        toc.append(contentsOf: bigEndianBytes(entrySize))
        toc.append(contentsOf: bigEndianBytes(UInt32(0)))
        toc.append(contentsOf: bigEndianBytes(UInt32(payload.count)))
        toc.append(contentsOf: bigEndianBytes(UInt32(payload.count)))
        toc.append(1) // compressed
        toc.append(UInt8(ascii: "s")) // script/module
        toc.append(entryName)
        blob.append(toc)

        let tocLen = UInt32(toc.count)
        let cookieSize = 24
        let pkgLen = UInt32((blob.count - archiveStart) + cookieSize)
        blob.append(contentsOf: PythonBytecodeAnalyzer.pyInstallerMagic)
        blob.append(contentsOf: bigEndianBytes(pkgLen))
        blob.append(contentsOf: bigEndianBytes(tocOffset))
        blob.append(contentsOf: bigEndianBytes(tocLen))
        blob.append(contentsOf: bigEndianBytes(UInt32(312))) // Python 3.12

        let summary = try XCTUnwrap(PythonBytecodeAnalyzer.scanPyInstallerTrailer(bytes: [UInt8](blob)))
        XCTAssertEqual(summary.pythonVersion, 312)
        XCTAssertEqual(summary.entryCount, 1)
        XCTAssertEqual(summary.entries.first?.name, "struct.pyc")
        XCTAssertEqual(summary.entries.first?.typeCode, "s")
        XCTAssertEqual(summary.entries.first?.compressed, true)
    }

    func testFailsClosedOnTruncatedOrMalformedPyc() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-pyc-bad-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. Truncated header
        let truncated = dir.appendingPathComponent("trunc.pyc")
        try Data([0xA7, 0x0D, 0x0D, 0x0A]).write(to: truncated)
        XCTAssertThrowsError(try PythonBytecodeAnalyzer.inspectPyc(at: truncated)) { error in
            XCTAssertEqual(error as? PythonBytecodeError, .truncatedHeader)
        }

        // 2. Invalid magic suffix
        let badMagic = dir.appendingPathComponent("badmagic.pyc")
        try Data(repeating: 0x41, count: 24).write(to: badMagic)
        XCTAssertThrowsError(try PythonBytecodeAnalyzer.inspectPyc(at: badMagic)) { error in
            if case .invalidMagic = error as? PythonBytecodeError {
                // expected
            } else {
                XCTFail("Expected invalidMagic, got \(error)")
            }
        }

        // 3. Excessive nesting depth in marshal stream
        var deep = Data([0xCB, 0x0D, 0x0D, 0x0A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        for _ in 0..<40 {
            deep.append(UInt8(ascii: ")"))
            deep.append(1)
        }
        deep.append(UInt8(ascii: "N"))
        let deepURL = dir.appendingPathComponent("deep.pyc")
        try deep.write(to: deepURL)
        XCTAssertThrowsError(try PythonBytecodeAnalyzer.inspectPyc(at: deepURL)) { error in
            if case .budgetExceeded = error as? PythonBytecodeError {
                // expected
            } else {
                XCTFail("Expected budgetExceeded, got \(error)")
            }
        }
    }

    private func bigEndianBytes(_ value: UInt32) -> [UInt8] {
        [
            UInt8((value >> 24) & 0xFF),
            UInt8((value >> 16) & 0xFF),
            UInt8((value >> 8) & 0xFF),
            UInt8(value & 0xFF)
        ]
    }
}
