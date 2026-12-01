import XCTest
@testable import RevoReverse

final class ElectronModuleCandidateTests: XCTestCase {

    func testElectronModuleAnalysisAndCandidateExportWithSourceMapsAndNodeSyntaxCheck() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-electron-cand-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let packageJSON = """
        {
          "name": "legal-notes-workbench",
          "version": "2.1.0",
          "main": "dist/main.js",
          "dependencies": {
            "electron-store": "^8.1.0"
          }
        }
        """

        let mainTS = """
        import { app, BrowserWindow, ipcMain } from 'electron';
        import { formatNote } from './shared/formatter';

        export function createMainWindow(): void {
          ipcMain.handle('notes:format', async (_e, text: string) => formatNote(text));
          new BrowserWindow({
            webPreferences: {
              nodeIntegration: false,
              contextIsolation: true,
              sandbox: true
            }
          });
        }
        """

        let mainJS = """
        'use strict';
        const { app, BrowserWindow, ipcMain } = require('electron');
        const { formatNote } = require('./shared/formatter');

        function createMainWindow() {
          ipcMain.handle('notes:format', async (_e, text) => formatNote(text));
          return new BrowserWindow({
            webPreferences: {
              nodeIntegration: false,
              contextIsolation: true,
              sandbox: true
            }
          });
        }
        exports.createMainWindow = createMainWindow;
        //# sourceMappingURL=main.js.map
        """

        let mainMapObj: [String: Any] = [
            "version": 3,
            "file": "main.js",
            "sources": ["src/main.ts"],
            "sourcesContent": [mainTS],
            "mappings": "AAAA"
        ]
        let mainMapData = try JSONSerialization.data(withJSONObject: mainMapObj, options: [.sortedKeys])

        let formatterJS = """
        'use strict';
        function formatNote(text) {
          return String(text || '').trim();
        }
        module.exports = { formatNote };
        """

        let preloadJS = """
        'use strict';
        const { contextBridge, ipcRenderer } = require('electron');
        contextBridge.exposeInMainWorld('notesBridge', {
          format: (text) => ipcRenderer.invoke('notes:format', text)
        });
        """

        let rendererMJS = """
        import { renderHeader } from './ui-helper.mjs';
        export function bootRenderer() {
          return renderHeader('Legal Notes');
        }
        """

        let uiHelperMJS = """
        export function renderHeader(title) {
          return `<h1>${title}</h1>`;
        }
        """

        let indexHTML = "<!doctype html><html><body><div id=\"app\"></div></body></html>"
        let iconSVG = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\"></svg>"
        let fakeBytecode = Data([0xDE, 0xC0, 0xAD, 0xDE, 0x01, 0x02, 0x03, 0x04])

        let asarURL = dir.appendingPathComponent("legal-notes.asar")
        try buildASAR(
            files: [
                ("package.json", Data(packageJSON.utf8), false),
                ("dist/main.js", Data(mainJS.utf8), false),
                ("dist/main.js.map", mainMapData, false),
                ("dist/shared/formatter.js", Data(formatterJS.utf8), false),
                ("dist/preload.js", Data(preloadJS.utf8), false),
                ("renderer/app.mjs", Data(rendererMJS.utf8), false),
                ("renderer/ui-helper.mjs", Data(uiHelperMJS.utf8), false),
                ("renderer/index.html", Data(indexHTML.utf8), false),
                ("assets/icon.svg", Data(iconSVG.utf8), false),
                ("native/sqlite_bridge.node", Data(), true),
                ("dist/protected.jsc", fakeBytecode, false)
            ],
            to: asarURL
        )

        // 1. Module graph analysis
        let analysis = try ElectronModuleCandidateExporter.analyzeModules(at: asarURL)
        XCTAssertEqual(analysis.packageReport.packageName, "legal-notes-workbench")
        XCTAssertEqual(analysis.nativeAddons, ["native/sqlite_bridge.node"])
        XCTAssertEqual(analysis.opaqueBytecodeFiles, ["dist/protected.jsc"])

        let mainEntry = try XCTUnwrap(analysis.modules.first { $0.relativePath == "dist/main.js" })
        XCTAssertEqual(mainEntry.role, .mainEntry)
        XCTAssertTrue(mainEntry.externalImports.contains("electron"))
        XCTAssertTrue(mainEntry.localImports.contains("./shared/formatter"))
        XCTAssertTrue(mainEntry.exports.contains("createMainWindow"))
        XCTAssertEqual(mainEntry.sourceMappingURL, "main.js.map")

        let rendererEntry = try XCTUnwrap(analysis.modules.first { $0.relativePath == "renderer/app.mjs" })
        XCTAssertEqual(rendererEntry.role, .rendererScript)
        XCTAssertTrue(rendererEntry.localImports.contains("./ui-helper.mjs"))
        XCTAssertTrue(rendererEntry.exports.contains("bootRenderer"))

        XCTAssertEqual(analysis.sourceMapRecoveries.count, 1)
        XCTAssertEqual(analysis.sourceMapRecoveries[0].status, "recovered")

        // 2. Candidate export + non-executing `node --check` syntax validation
        let exportDir = dir.appendingPathComponent("exported-candidate")
        let exportReport = try ElectronModuleCandidateExporter.exportCandidate(
            from: asarURL,
            to: exportDir,
            runSyntaxCheck: true
        )

        XCTAssertEqual(exportReport.completeness, .partialWithOpaqueAssets)
        XCTAssertTrue(exportReport.recoveredSourceMapFiles.contains("recovered-src/sourcemap-sources/src/main.ts"))
        XCTAssertTrue(exportReport.exportedResourceFiles.contains("resources/renderer/index.html"))
        XCTAssertTrue(exportReport.exportedResourceFiles.contains("resources/assets/icon.svg"))
        XCTAssertTrue(exportReport.manifestFiles.contains("manifest/module-graph.json"))
        XCTAssertTrue(exportReport.manifestFiles.contains("manifest/export-report.json"))
        XCTAssertTrue(exportReport.manifestFiles.contains("README.md"))
        XCTAssertTrue(exportReport.skippedFiles.contains { $0.contains("sqlite_bridge.node") })
        XCTAssertTrue(exportReport.skippedFiles.contains { $0.contains("protected.jsc") })

        let recoveredTSURL = exportDir.appendingPathComponent("recovered-src/sourcemap-sources/src/main.ts")
        XCTAssertTrue(FileManager.default.fileExists(atPath: recoveredTSURL.path))
        let recoveredTS = try String(contentsOf: recoveredTSURL, encoding: .utf8)
        XCTAssertTrue(recoveredTS.contains("export function createMainWindow()"))

        let syntax = try XCTUnwrap(exportReport.syntaxValidation)
        XCTAssertFalse(syntax.targetExecuted, "Syntax validation must never execute target JS")
        if syntax.syntaxCheckSupported {
            XCTAssertEqual(syntax.checkedFiles.count, 5)
            XCTAssertEqual(syntax.passedFiles.count, 5)
            XCTAssertTrue(syntax.failedFiles.isEmpty, "Unexpected syntax failures: \(syntax.failedFiles)")
            XCTAssertTrue(syntax.skippedFiles.contains { $0.contains("src/main.ts") })
        }
    }

    func testSourceMapPathTraversalRejectedAndBrokenJavaScriptSyntaxCaught() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-electron-neg-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let brokenJS = "function broken( { return 42; "
        let evilMapObj: [String: Any] = [
            "version": 3,
            "file": "broken.js",
            "sources": ["../../etc/passwd", "src/safe.ts"],
            "sourcesContent": ["root:x:0:0", "export const ok: number = 1;"],
            "mappings": ""
        ]
        let evilMapData = try JSONSerialization.data(withJSONObject: evilMapObj, options: [.sortedKeys])

        let asarURL = dir.appendingPathComponent("neg.asar")
        try buildASAR(
            files: [
                ("package.json", Data(#"{"name":"neg-test","version":"0.0.1","main":"broken.js"}"#.utf8), false),
                ("broken.js", Data(brokenJS.utf8), false),
                ("broken.js.map", evilMapData, false)
            ],
            to: asarURL
        )

        let exportDir = dir.appendingPathComponent("export")
        let report = try ElectronModuleCandidateExporter.exportCandidate(
            from: asarURL,
            to: exportDir,
            runSyntaxCheck: true
        )

        XCTAssertTrue(report.unsafePathRejections.contains { $0.contains("../../etc/passwd") })
        XCTAssertTrue(report.recoveredSourceMapFiles.contains("recovered-src/sourcemap-sources/src/safe.ts"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("etc/passwd").path))

        let syntax = try XCTUnwrap(report.syntaxValidation)
        XCTAssertFalse(syntax.targetExecuted)
        if syntax.syntaxCheckSupported {
            XCTAssertEqual(syntax.failedFiles.count, 1)
            XCTAssertEqual(syntax.failedFiles[0].relativePath, "broken.js")
        }
    }

    func testMCPAnalyzeElectronModulesTool() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-electron-mcp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let asarURL = dir.appendingPathComponent("mcp-mod.asar")
        try buildASAR(
            files: [
                ("package.json", Data(#"{"name":"mcp-mod-app","version":"1.0.0","main":"index.js"}"#.utf8), false),
                ("index.js", Data("const fs = require('fs'); exports.hello = () => 'hi';".utf8), false)
            ],
            to: asarURL
        )

        let server = WorkbenchMCPServer()
        await server.registerTarget(WorkbenchMCPTarget(
            id: "asar_mod_1",
            name: "mcp-mod.asar",
            binaryURL: asarURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "asar"
        ))

        let (isError, text) = await server.callToolForCLI(
            name: "unbin_analyze_electron_modules",
            argumentsJSON: Data(#"{"target_id":"asar_mod_1"}"#.utf8)
        )
        XCTAssertFalse(isError, "MCP tool returned error: \(text)")
        XCTAssertTrue(text.contains("mcp-mod-app"))
        XCTAssertTrue(text.contains("main_entry"))
        XCTAssertTrue(text.contains("hello"))
    }

    // MARK: - Fixture Builder

    private func buildASAR(files: [(String, Data, Bool)], to url: URL) throws {
        var root: [String: Any] = ["files": [String: Any]()]
        var payload = Data()

        func insert(_ pathComponents: [String], offset: Int?, size: Int, unpacked: Bool, into node: inout [String: Any]) {
            var filesMap = (node["files"] as? [String: Any]) ?? [:]
            let head = pathComponents[0]
            if pathComponents.count == 1 {
                if unpacked {
                    filesMap[head] = ["size": size, "unpacked": true]
                } else {
                    filesMap[head] = ["size": size, "offset": String(offset ?? 0)]
                }
            } else {
                var child = (filesMap[head] as? [String: Any]) ?? ["files": [String: Any]()]
                insert(Array(pathComponents.dropFirst()), offset: offset, size: size, unpacked: unpacked, into: &child)
                filesMap[head] = child
            }
            node["files"] = filesMap
        }

        for (relPath, content, unpacked) in files {
            let offset: Int? = unpacked ? nil : payload.count
            if !unpacked {
                payload.append(content)
            }
            let comps = relPath.split(separator: "/").map(String.init)
            insert(comps, offset: offset, size: content.count, unpacked: unpacked, into: &root)
        }

        let headerJSON = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
        let alignedJSONLen = (headerJSON.count + 3) & ~3
        let headerPicklePayloadSize = 4 + alignedJSONLen
        let headerPickleSize = 4 + headerPicklePayloadSize

        var out = Data()
        appendUInt32LE(&out, 4)
        appendUInt32LE(&out, UInt32(headerPickleSize))
        appendUInt32LE(&out, UInt32(headerPicklePayloadSize))
        appendUInt32LE(&out, UInt32(headerJSON.count))
        out.append(headerJSON)
        let pad = alignedJSONLen - headerJSON.count
        if pad > 0 { out.append(Data(repeating: 0, count: pad)) }
        out.append(payload)
        try out.write(to: url)
    }

    private func appendUInt32LE(_ data: inout Data, _ value: UInt32) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 24) & 0xFF))
    }
}
