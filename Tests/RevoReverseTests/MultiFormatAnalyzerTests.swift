import XCTest
@testable import RevoReverse

final class MultiFormatAnalyzerTests: XCTestCase {

    // MARK: - Electron ASAR Tests

    func testElectronASARInspectionExtractsPackageIPCAndSecurityFlags() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-asar-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let packageJSON = """
        {
          "name": "acme-electron-notes",
          "version": "1.4.2",
          "main": "dist/main.js",
          "dependencies": {
            "electron-store": "^8.1.0",
            "marked": "^12.0.0"
          }
        }
        """
        let mainJS = """
        const { app, BrowserWindow, ipcMain } = require('electron');
        ipcMain.handle('notes:save', async (_e, payload) => payload);
        ipcMain.on('telemetry:ping', () => {});
        new BrowserWindow({
          webPreferences: {
            nodeIntegration: false,
            contextIsolation: true,
            sandbox: true,
            webSecurity: true
          }
        });
        """
        let preloadJS = """
        const { contextBridge, ipcRenderer } = require('electron');
        contextBridge.exposeInMainWorld('notesAPI', {
          save: (p) => ipcRenderer.invoke('notes:save', p)
        });
        """

        let asarURL = dir.appendingPathComponent("app.asar")
        try buildASAR(
            files: [
                ("package.json", Data(packageJSON.utf8)),
                ("dist/main.js", Data(mainJS.utf8)),
                ("preload.js", Data(preloadJS.utf8))
            ],
            to: asarURL
        )

        let report = try ElectronASARAnalyzer.inspectASAR(at: asarURL)
        XCTAssertEqual(report.packageName, "acme-electron-notes")
        XCTAssertEqual(report.packageVersion, "1.4.2")
        XCTAssertEqual(report.mainEntry, "dist/main.js")
        XCTAssertEqual(report.dependencies, ["electron-store", "marked"])
        XCTAssertEqual(report.totalFileCount, 3)
        XCTAssertTrue(report.ipcChannels.contains("notes:save"))
        XCTAssertTrue(report.ipcChannels.contains("telemetry:ping"))
        XCTAssertTrue(report.ipcChannels.contains("notesAPI"))
        XCTAssertEqual(report.preloadScripts, ["preload.js"])
        XCTAssertEqual(report.securityFlags["nodeIntegration"], "false")
        XCTAssertEqual(report.securityFlags["contextIsolation"], "true")
        XCTAssertEqual(report.securityFlags["sandbox"], "true")
        XCTAssertFalse(report.supportBoundaries.isEmpty)

        // Verify integration with StaticAnalyzer
        let facts = try StaticAnalyzer.inspect(asarURL)
        XCTAssertEqual(facts.format, "Electron ASAR")
        XCTAssertEqual(facts.platform, "Electron / JavaScript")
        XCTAssertEqual(facts.bundleIdentifier, "acme-electron-notes")
        XCTAssertTrue(facts.symbols.contains("ipc:notes:save"))
    }

    func testElectronASARRejectsPathTraversalAndBoundsOverflow() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-asar-neg-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // Negative 1: path traversal in header JSON
        let badHeader = #"{"files":{"..":{"size":4,"offset":"0"}}}"#
        let badURL = dir.appendingPathComponent("traversal.asar")
        try writeRawASAR(headerJSON: Data(badHeader.utf8), payload: Data("abcd".utf8), to: badURL)
        XCTAssertThrowsError(try ElectronASARAnalyzer.inspectASAR(at: badURL))

        // Negative 2: offset + size exceeds file length
        let overflowHeader = #"{"files":{"a.js":{"size":9999,"offset":"0"}}}"#
        let overflowURL = dir.appendingPathComponent("overflow.asar")
        try writeRawASAR(headerJSON: Data(overflowHeader.utf8), payload: Data("abcd".utf8), to: overflowURL)
        XCTAssertThrowsError(try ElectronASARAnalyzer.inspectASAR(at: overflowURL))
    }

    // MARK: - Android APK & DEX Tests

    func testAndroidAPKAndDEXInspectionExtractsManifestDEXAndNativeABIs() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-apk-\(UUID().uuidString)")
        let stageDir = dir.appendingPathComponent("stage")
        try FileManager.default.createDirectory(at: stageDir.appendingPathComponent("lib/arm64-v8a"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stageDir.appendingPathComponent("META-INF"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let axml = buildMinimalAXML(strings: [
            "com.example.vault",
            "2.3.1",
            "android.permission.INTERNET",
            "android.permission.CAMERA",
            "com.example.vault.MainActivity",
            "com.example.vault.SyncService"
        ])
        try axml.write(to: stageDir.appendingPathComponent("AndroidManifest.xml"))

        let dex = buildMinimalDEX(
            strings: ["Lcom/example/vault/MainActivity;", "onCreate", "unlockVault"],
            typeStringIndices: [0],
            classTypeIndices: [0],
            methods: [(classTypeIdx: 0, nameStrIdx: 1), (classTypeIdx: 0, nameStrIdx: 2)]
        )
        let dexURL = stageDir.appendingPathComponent("classes.dex")
        try dex.write(to: dexURL)
        try Data([0x7F, 0x45, 0x4C, 0x46]).write(to: stageDir.appendingPathComponent("lib/arm64-v8a/libcrypto_bridge.so"))
        try Data("CERT".utf8).write(to: stageDir.appendingPathComponent("META-INF/CERT.RSA"))

        let apkURL = dir.appendingPathComponent("vault.apk")
        let zipRes = try ProcessRunner.run(
            "/usr/bin/zip",
            ["-q", "-r", apkURL.path, "AndroidManifest.xml", "classes.dex", "lib/arm64-v8a/libcrypto_bridge.so", "META-INF/CERT.RSA"],
            timeout: 15,
            workingDirectory: stageDir.path
        )
        XCTAssertEqual(zipRes.status, 0, "zip failed: \(zipRes.stderr)")

        let report = try AndroidAPKAnalyzer.inspectAPK(at: apkURL)
        XCTAssertEqual(report.manifest?.packageName, "com.example.vault")
        XCTAssertEqual(report.manifest?.versionName, "2.3.1")
        XCTAssertEqual(report.manifest?.permissions, ["android.permission.CAMERA", "android.permission.INTERNET"])
        XCTAssertEqual(report.manifest?.activities, ["com.example.vault.MainActivity"])
        XCTAssertEqual(report.manifest?.services, ["com.example.vault.SyncService"])
        XCTAssertEqual(report.dexFiles.count, 1)
        XCTAssertEqual(report.dexFiles[0].version, "035")
        XCTAssertEqual(report.dexFiles[0].sampleClasses, ["Lcom/example/vault/MainActivity;"])
        XCTAssertEqual(report.dexFiles[0].sampleMethods, [
            "Lcom/example/vault/MainActivity;->onCreate",
            "Lcom/example/vault/MainActivity;->unlockVault"
        ])
        XCTAssertEqual(report.nativeABIs, ["arm64-v8a"])
        XCTAssertEqual(report.nativeLibraries, ["lib/arm64-v8a/libcrypto_bridge.so"])
        XCTAssertEqual(report.signingFiles, ["META-INF/CERT.RSA"])
        XCTAssertFalse(report.supportBoundaries.isEmpty)

        // Verify StaticAnalyzer integration for both .apk and standalone .dex
        let apkFacts = try StaticAnalyzer.inspect(apkURL)
        XCTAssertEqual(apkFacts.format, "Android APK")
        XCTAssertEqual(apkFacts.platform, "Android")
        XCTAssertEqual(apkFacts.bundleIdentifier, "com.example.vault")
        XCTAssertEqual(apkFacts.architectures, ["arm64-v8a"])

        let dexFacts = try StaticAnalyzer.inspect(dexURL)
        XCTAssertEqual(dexFacts.format, "Android DEX")
        XCTAssertTrue(dexFacts.symbols.contains("Lcom/example/vault/MainActivity;->unlockVault"))
    }

    func testAndroidDEXRejectsCorruptOrTruncatedBinary() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-dex-neg-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let badDEX = dir.appendingPathComponent("corrupt.dex")
        try Data("not-a-dex-file".utf8).write(to: badDEX)
        XCTAssertThrowsError(try AndroidAPKAnalyzer.inspectDEX(at: badDEX))
    }

    func testMCPServerInspectPackageFormatForElectronAndAndroid() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-mcp-fmt-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let asarURL = dir.appendingPathComponent("sample.asar")
        try buildASAR(
            files: [("package.json", Data(#"{"name":"mcp-electron","version":"0.1.0"}"#.utf8))],
            to: asarURL
        )

        let server = WorkbenchMCPServer()
        await server.registerTarget(WorkbenchMCPTarget(
            id: "electron_1",
            name: "sample.asar",
            binaryURL: asarURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "asar"
        ))

        let (isError, text) = await server.callToolForCLI(
            name: "unbin_inspect_package_format",
            argumentsJSON: Data(#"{"target_id":"electron_1"}"#.utf8)
        )
        XCTAssertFalse(isError)
        XCTAssertTrue(text.contains("mcp-electron"))
        XCTAssertTrue(text.contains("supportBoundaries"))
    }

    // MARK: - Binary Fixture Builders

    private func buildASAR(files: [(String, Data)], to url: URL) throws {
        var root: [String: Any] = ["files": [String: Any]()]
        var payload = Data()

        func insert(_ pathComponents: [String], offset: Int, size: Int, into node: inout [String: Any]) {
            var filesMap = (node["files"] as? [String: Any]) ?? [:]
            let head = pathComponents[0]
            if pathComponents.count == 1 {
                filesMap[head] = ["size": size, "offset": String(offset)]
            } else {
                var child = (filesMap[head] as? [String: Any]) ?? ["files": [String: Any]()]
                insert(Array(pathComponents.dropFirst()), offset: offset, size: size, into: &child)
                filesMap[head] = child
            }
            node["files"] = filesMap
        }

        for (relPath, content) in files {
            let offset = payload.count
            payload.append(content)
            let comps = relPath.split(separator: "/").map(String.init)
            insert(comps, offset: offset, size: content.count, into: &root)
        }

        let headerJSON = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
        try writeRawASAR(headerJSON: headerJSON, payload: payload, to: url)
    }

    private func writeRawASAR(headerJSON: Data, payload: Data, to url: URL) throws {
        let alignedJSONLen = (headerJSON.count + 3) & ~3
        let headerPicklePayloadSize = 4 + alignedJSONLen
        let headerPickleSize = 4 + headerPicklePayloadSize

        var out = Data()
        appendUInt32LE(&out, 4) // outer pickle payload size
        appendUInt32LE(&out, UInt32(headerPickleSize))
        appendUInt32LE(&out, UInt32(headerPicklePayloadSize))
        appendUInt32LE(&out, UInt32(headerJSON.count))
        out.append(headerJSON)
        let pad = alignedJSONLen - headerJSON.count
        if pad > 0 { out.append(Data(repeating: 0, count: pad)) }
        out.append(payload)
        try out.write(to: url)
    }

    private func buildMinimalAXML(strings: [String]) -> Data {
        // Build UTF-8 ResStringPool chunk
        var stringOffsets = Data()
        var stringPoolData = Data()
        for s in strings {
            appendUInt32LE(&stringOffsets, UInt32(stringPoolData.count))
            let utf8 = Data(s.utf8)
            stringPoolData.append(UInt8(s.utf16.count))
            stringPoolData.append(UInt8(utf8.count))
            stringPoolData.append(utf8)
            stringPoolData.append(0)
        }
        while stringPoolData.count % 4 != 0 { stringPoolData.append(0) }

        let headerSize: UInt16 = 28
        let stringsStart = UInt32(Int(headerSize) + stringOffsets.count)
        let poolChunkSize = UInt32(Int(stringsStart) + stringPoolData.count)

        var poolChunk = Data()
        appendUInt16LE(&poolChunk, 0x0001) // RES_STRING_POOL_TYPE
        appendUInt16LE(&poolChunk, headerSize)
        appendUInt32LE(&poolChunk, poolChunkSize)
        appendUInt32LE(&poolChunk, UInt32(strings.count))
        appendUInt32LE(&poolChunk, 0) // styleCount
        appendUInt32LE(&poolChunk, 1 << 8) // UTF8_FLAG
        appendUInt32LE(&poolChunk, stringsStart)
        appendUInt32LE(&poolChunk, 0) // stylesStart
        poolChunk.append(stringOffsets)
        poolChunk.append(stringPoolData)

        var xml = Data()
        appendUInt16LE(&xml, 0x0003) // RES_XML_TYPE
        appendUInt16LE(&xml, 8)
        appendUInt32LE(&xml, UInt32(8 + poolChunk.count))
        xml.append(poolChunk)
        return xml
    }

    private func buildMinimalDEX(
        strings: [String],
        typeStringIndices: [Int],
        classTypeIndices: [Int],
        methods: [(classTypeIdx: Int, nameStrIdx: Int)]
    ) -> Data {
        let headerSize = 112
        let stringIdsOff = headerSize
        let typeIdsOff = stringIdsOff + strings.count * 4
        let methodIdsOff = typeIdsOff + typeStringIndices.count * 4
        let classDefsOff = methodIdsOff + methods.count * 8
        let stringDataStart = classDefsOff + classTypeIndices.count * 32

        var stringDataSection = Data()
        var stringOffsets: [Int] = []
        for s in strings {
            stringOffsets.append(stringDataStart + stringDataSection.count)
            let utf8 = Data(s.utf8)
            stringDataSection.append(UInt8(s.utf16.count))
            stringDataSection.append(utf8)
            stringDataSection.append(0)
        }

        let totalFileSize = stringDataStart + stringDataSection.count
        var data = Data(repeating: 0, count: headerSize)

        // Magic "dex\n035\0"
        let magic = Data([0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00])
        data.replaceSubrange(0..<8, with: magic)
        writeUInt32LE(&data, UInt32(totalFileSize), at: 32)
        writeUInt32LE(&data, 0x70, at: 36)
        writeUInt32LE(&data, 0x12345678, at: 40)
        writeUInt32LE(&data, UInt32(strings.count), at: 56)
        writeUInt32LE(&data, UInt32(stringIdsOff), at: 60)
        writeUInt32LE(&data, UInt32(typeStringIndices.count), at: 64)
        writeUInt32LE(&data, UInt32(typeIdsOff), at: 68)
        writeUInt32LE(&data, UInt32(methods.count), at: 88)
        writeUInt32LE(&data, UInt32(methodIdsOff), at: 92)
        writeUInt32LE(&data, UInt32(classTypeIndices.count), at: 96)
        writeUInt32LE(&data, UInt32(classDefsOff), at: 100)

        for off in stringOffsets { appendUInt32LE(&data, UInt32(off)) }
        for idx in typeStringIndices { appendUInt32LE(&data, UInt32(idx)) }
        for m in methods {
            appendUInt16LE(&data, UInt16(m.classTypeIdx))
            appendUInt16LE(&data, 0) // proto_idx
            appendUInt32LE(&data, UInt32(m.nameStrIdx))
        }
        for clsIdx in classTypeIndices {
            appendUInt32LE(&data, UInt32(clsIdx))
            data.append(Data(repeating: 0, count: 28))
        }
        data.append(stringDataSection)
        return data
    }

    private func appendUInt16LE(_ data: inout Data, _ value: UInt16) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
    }

    private func appendUInt32LE(_ data: inout Data, _ value: UInt32) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 24) & 0xFF))
    }

    private func writeUInt32LE(_ data: inout Data, _ value: UInt32, at offset: Int) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
        data[offset + 2] = UInt8((value >> 16) & 0xFF)
        data[offset + 3] = UInt8((value >> 24) & 0xFF)
    }
}
