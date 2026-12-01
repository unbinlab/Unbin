import XCTest
@testable import RevoReverse

final class MultiLanguageSourceZipTests: XCTestCase {

    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-multilang-zip-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func buildMinimalASAR(files: [(String, Data)]) throws -> Data {
        var payload = Data()
        var fileEntries: [String: Any] = [:]
        for (name, content) in files {
            let offset = payload.count
            payload.append(content)
            fileEntries[name] = [
                "offset": String(offset),
                "size": content.count
            ]
        }
        let headerObj: [String: Any] = ["files": fileEntries]
        let headerJSON = try JSONSerialization.data(withJSONObject: headerObj, options: [.sortedKeys])
        let paddedLen = ((headerJSON.count + 3) / 4) * 4
        var paddedJSON = headerJSON
        if paddedLen > headerJSON.count {
            paddedJSON.append(Data(repeating: 0, count: paddedLen - headerJSON.count))
        }
        var headerPickle = Data()
        func appendLE32(_ v: UInt32, to d: inout Data) {
            var le = v.littleEndian
            withUnsafeBytes(of: &le) { d.append(contentsOf: $0) }
        }
        // Chromium Pickle outer size header (4 bytes payload size = 4, then payload = inner pickle size)
        let innerPickleSize = UInt32(4 + paddedJSON.count)
        let outerHeaderSize = UInt32(4)
        appendLE32(outerHeaderSize, to: &headerPickle)
        appendLE32(innerPickleSize + 4, to: &headerPickle)
        appendLE32(innerPickleSize, to: &headerPickle)
        appendLE32(UInt32(headerJSON.count), to: &headerPickle)
        headerPickle.append(paddedJSON)
        headerPickle.append(payload)
        return headerPickle
    }

    func testElectronASARPackagesMultiLanguageSourceZipWithFullAndPartialStates() throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // 1. Clean JS ASAR -> full_project
        let cleanASAR = tempDir.appendingPathComponent("clean.asar")
        let pkgJSON = Data(#"{"name":"clean-app","main":"index.js"}"#.utf8)
        let indexJS = Data("function greet(x) { return 'hi ' + x; }\nmodule.exports = { greet };\n".utf8)
        try buildMinimalASAR(files: [("package.json", pkgJSON), ("index.js", indexJS)]).write(to: cleanASAR)

        let cleanZip = tempDir.appendingPathComponent("clean-sourcecode.zip")
        let cleanResult = try MultiLanguageSourceZipPackager.package(
            targetURL: cleanASAR,
            outputZipURL: cleanZip,
            runNonExecutingChecks: true
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: cleanZip.path))
        XCTAssertEqual(cleanResult.manifest.primaryLanguage, "JavaScript/TypeScript")
        XCTAssertEqual(cleanResult.manifest.deliveryStatus, .fullProject)
        XCTAssertFalse(cleanResult.manifest.originalBinaryIncluded)
        XCTAssertEqual(cleanResult.manifest.boundedBehavioralVerification, .notRunUnauthorized)
        XCTAssertTrue(cleanResult.manifest.files.contains { $0.path == "delivery-manifest.json" })
        XCTAssertTrue(cleanResult.manifest.files.contains { $0.path == "DELIVERY_README.md" })
        XCTAssertFalse(cleanResult.manifest.files.contains { $0.path.hasSuffix(".asar") })

        // 2. ASAR with opaque native .node asset -> partial_recovery
        let partialASAR = tempDir.appendingPathComponent("partial.asar")
        try buildMinimalASAR(files: [
            ("package.json", pkgJSON),
            ("index.js", indexJS),
            ("addon.node", Data([0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00, 0x00, 0x00]))
        ]).write(to: partialASAR)

        let partialZip = tempDir.appendingPathComponent("partial-sourcecode.zip")
        let partialResult = try MultiLanguageSourceZipPackager.package(
            targetURL: partialASAR,
            outputZipURL: partialZip,
            runNonExecutingChecks: true
        )
        XCTAssertEqual(partialResult.manifest.deliveryStatus, .partialRecovery)
        XCTAssertEqual(partialResult.manifest.scope.opaqueAssetCount, 1)
        XCTAssertTrue(partialResult.manifest.unresolvedDependencies.contains { $0.contains("addon.node") })
    }

    func testUnrecognizedTargetFallsBackToStaticInvestigationOnly() throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let unknownFile = tempDir.appendingPathComponent("mystery.bin")
        try Data("NOT_A_KNOWN_EXECUTABLE_FORMAT_12345".utf8).write(to: unknownFile)

        let zipURL = tempDir.appendingPathComponent("mystery-sourcecode.zip")
        let result = try MultiLanguageSourceZipPackager.package(
            targetURL: unknownFile,
            outputZipURL: zipURL,
            runNonExecutingChecks: false
        )
        XCTAssertEqual(result.manifest.deliveryStatus, .staticInvestigationOnly)
        XCTAssertEqual(result.manifest.primaryLanguage, "None (Static Only)")
        XCTAssertEqual(result.manifest.boundedBehavioralVerification, .unsupportedForTarget)
        XCTAssertFalse(result.manifest.originalBinaryIncluded)
        XCTAssertTrue(result.manifest.files.contains { $0.path == "static-investigation.txt" })
    }

    func testMCPDeliveryPlanAndCrossPlatformFeasibilityTools() async throws {
        let tempDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let unknownFile = tempDir.appendingPathComponent("sample.bin")
        try Data("RAW_BYTES".utf8).write(to: unknownFile)

        let target = WorkbenchMCPTarget(
            id: "t1",
            name: "sample.bin",
            binaryURL: unknownFile,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "binary"
        )
        let server = WorkbenchMCPServer(targets: [target])

        let (planIsErr, planText) = await server.callToolForCLI(
            name: "unbin_inspect_source_delivery_plan",
            argumentsJSON: Data(#"{"target_id":"t1"}"#.utf8)
        )
        XCTAssertFalse(planIsErr, planText)
        XCTAssertTrue(planText.contains("static_investigation_only"))
        XCTAssertTrue(planText.contains("unbin.sourcecode-delivery.v1"))

        let (cpIsErr, cpText) = await server.callToolForCLI(
            name: "unbin_assess_cross_platform_feasibility",
            argumentsJSON: Data("{}".utf8)
        )
        XCTAssertFalse(cpIsErr, cpText)
        XCTAssertTrue(cpText.contains("Linux"))
        XCTAssertTrue(cpText.contains("Windows"))
        XCTAssertTrue(cpText.contains("UnbinCore"))
    }
}
