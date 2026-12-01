import XCTest
import Foundation
@testable import RevoReverse

final class ElectronJavaClosedLoopTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-electron-java-closedloop-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
        try super.tearDownWithError()
    }

    // MARK: - Electron ASAR + Electron .app Closed Loop

    func testElectronASARAndAppBundleClosedLoopWithNodeSyntaxCheckAndCoordinator() async throws {
        let packageJSON = """
        {
          "name": "unbin-electron-loop",
          "version": "1.2.3",
          "main": "main.js"
        }
        """

        let appTS = """
        export interface GreetingPayload {
          name: string;
          count: number;
        }
        export function formatGreeting(payload: GreetingPayload): string {
          return `${payload.name}:${payload.count}`;
        }
        """

        let mainJS = """
        'use strict';
        const { app, BrowserWindow, ipcMain } = require('electron');
        function createMainWindow() {
          ipcMain.handle('notes:ping', async (_evt, msg) => String(msg || ''));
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

        let preloadJS = """
        'use strict';
        const { contextBridge, ipcRenderer } = require('electron');
        contextBridge.exposeInMainWorld('notesAPI', {
          ping: (msg) => ipcRenderer.invoke('notes:ping', msg)
        });
        """

        let mapObj: [String: Any] = [
            "version": 3,
            "file": "main.js",
            "sources": ["src/app.ts"],
            "sourcesContent": [appTS],
            "mappings": "AAAA"
        ]
        let mapData = try JSONSerialization.data(withJSONObject: mapObj, options: [.sortedKeys])

        let asarURL = tempDir.appendingPathComponent("app.asar")
        try buildASAR(
            files: [
                ("package.json", Data(packageJSON.utf8)),
                ("main.js", Data(mainJS.utf8)),
                ("main.js.map", mapData),
                ("preload.js", Data(preloadJS.utf8))
            ],
            to: asarURL
        )

        // 1. Standalone ASAR GUI inspection
        let asarTarget = try await HomeImportInspector.inspect(url: asarURL)
        XCTAssertEqual(asarTarget.targetFormat, .electronASAR)
        XCTAssertEqual(asarTarget.formatLabel, "Electron ASAR")
        XCTAssertFalse(asarTarget.supportsDecompilation)
        XCTAssertEqual(asarTarget.bundleIdentifier, "unbin-electron-loop")

        // 2. Synthetic Electron .app bundle containing Contents/Resources/app.asar + Fuse sentinel
        let appBundleURL = try buildSyntheticElectronAppBundle(named: "SynthElectron", asarURL: asarURL)
        let probe = try XCTUnwrap(ElectronAppProbe.probeAppBundle(at: appBundleURL))
        XCTAssertTrue(probe.isElectronApp)
        XCTAssertTrue(probe.fuseSentinelFound)
        XCTAssertEqual(probe.packageName, "unbin-electron-loop")
        XCTAssertEqual(probe.preloadScripts, ["preload.js"])

        let appTarget = try await HomeImportInspector.inspect(url: appBundleURL)
        XCTAssertEqual(appTarget.formatLabel, "Electron .app (ASAR)")
        XCTAssertEqual(appTarget.targetFormat, .electronASAR)
        XCTAssertEqual(appTarget.analysisURL.lastPathComponent, "app.asar")
        XCTAssertFalse(appTarget.supportsDecompilation)
        XCTAssertTrue(appTarget.warnings.contains { $0.contains("Fuses") })

        // 3. StaticAnalyzer + ElectronModuleCandidateExporter + non-executing node --check
        let facts = try StaticAnalyzer.inspect(asarURL)
        XCTAssertEqual(facts.format, "Electron ASAR")
        XCTAssertTrue(facts.symbols.contains("ipc:notes:ping"))
        XCTAssertTrue(facts.symbols.contains("ipc:notesAPI"))
        XCTAssertTrue(facts.symbols.contains("preload:preload.js"))

        let exportDir = tempDir.appendingPathComponent("electron-export", isDirectory: true)
        let exportReport = try ElectronModuleCandidateExporter.exportCandidate(
            from: asarURL,
            to: exportDir,
            runSyntaxCheck: true
        )
        XCTAssertEqual(exportReport.completeness, .fullSourceWithMaps)
        XCTAssertTrue(exportReport.recoveredSourceMapFiles.contains("recovered-src/sourcemap-sources/src/app.ts"))
        let mainModule = try XCTUnwrap(exportReport.moduleAnalysis.modules.first { $0.relativePath == "main.js" })
        XCTAssertEqual(mainModule.role, .mainEntry)
        XCTAssertTrue(mainModule.exports.contains("createMainWindow"))
        XCTAssertTrue(mainModule.externalImports.contains("electron"))

        let syntax = try XCTUnwrap(exportReport.syntaxValidation)
        XCTAssertFalse(syntax.targetExecuted)
        XCTAssertTrue(syntax.syntaxCheckSupported, "Expected host node to support --check")
        XCTAssertEqual(Set(syntax.passedFiles), Set(["main.js", "preload.js"]))
        XCTAssertTrue(syntax.failedFiles.isEmpty)

        // Empirical TypeScript `--experimental-strip-types --check` capability check via ElectronAppProbe
        let probeSyntax = ElectronAppProbe.verifyJavaScriptSyntax(
            in: exportDir.appendingPathComponent("recovered-src", isDirectory: true)
        )
        XCTAssertFalse(probeSyntax.targetExecuted)
        XCTAssertTrue(probeSyntax.skippedFiles.contains { $0.contains("src/app.ts") })

        // 4. MultiLanguageSourceZipPackager for BOTH .asar and Electron .app
        let asarZipURL = tempDir.appendingPathComponent("electron-asar-sourcecode.zip")
        let asarZipResult = try MultiLanguageSourceZipPackager.package(
            targetURL: asarURL,
            outputZipURL: asarZipURL,
            runNonExecutingChecks: true
        )
        XCTAssertFalse(asarZipResult.manifest.originalBinaryIncluded)
        XCTAssertEqual(asarZipResult.manifest.boundedBehavioralVerification, .notRunUnauthorized)
        XCTAssertEqual(asarZipResult.manifest.buildEnvironment.buildCheckVerdict, "node_check_passed")
        XCTAssertTrue(asarZipResult.manifest.files.contains { $0.path == "recovered-src/main.js" })
        XCTAssertTrue(asarZipResult.manifest.files.contains { $0.path == "recovered-src/preload.js" })
        XCTAssertTrue(asarZipResult.manifest.files.contains { $0.path == "recovered-src/sourcemap-sources/src/app.ts" })
        XCTAssertFalse(asarZipResult.manifest.files.contains { $0.path.hasSuffix(".asar") })

        let appZipURL = tempDir.appendingPathComponent("electron-app-sourcecode.zip")
        let appZipResult = try MultiLanguageSourceZipPackager.package(
            targetURL: appBundleURL,
            outputZipURL: appZipURL,
            runNonExecutingChecks: true
        )
        XCTAssertFalse(appZipResult.manifest.originalBinaryIncluded)
        XCTAssertEqual(appZipResult.manifest.primaryLanguage, "JavaScript/TypeScript")
        XCTAssertEqual(appZipResult.manifest.buildEnvironment.buildCheckVerdict, "node_check_passed")
        XCTAssertTrue(appZipResult.manifest.recoveryBreakdown.notes.contains { $0.contains("fuse_sentinel_found=true") })
        XCTAssertTrue(appZipResult.manifest.files.contains { $0.path == "recovered-src/sourcemap-sources/src/app.ts" })
        XCTAssertFalse(appZipResult.manifest.files.contains { $0.path.contains("SynthElectron") && !$0.path.hasPrefix("manifest/") })

        // 5. Coordinator + Localization closed loop (must use electron-asar-static, zero Han leakage in EN)
        let storeRoot = tempDir.appendingPathComponent("store-electron-\(UUID().uuidString)/Projects", isDirectory: true)
        try await Self.runCoordinatorAndAssertNoEnglishHanLeakage(
            target: appTarget,
            expectedSkillID: "electron-asar-static",
            storeRoot: storeRoot
        )
    }

    // MARK: - Java JAR & Standalone .class Closed Loop

    func testJavaJARAndStandaloneClassClosedLoopWithDescriptorRenderingAndJavac() async throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/javac"),
              FileManager.default.isExecutableFile(atPath: "/usr/bin/jar"),
              FileManager.default.isExecutableFile(atPath: "/usr/bin/javap") else {
            throw XCTSkip("Host JDK javac/jar/javap not installed")
        }

        // Verify descriptor parser unit behaviors directly
        let parsedSig = JavaDescriptorAndStubRenderer.parseMethodDescriptor("(IILjava/lang/String;[B)I")
        XCTAssertEqual(parsedSig.parameterTypes, ["int", "int", "String", "byte[]"])
        XCTAssertEqual(parsedSig.returnType, "int")
        XCTAssertEqual(JavaDescriptorAndStubRenderer.defaultReturnStatement(forReturnDescriptor: "V"), nil)
        XCTAssertEqual(JavaDescriptorAndStubRenderer.defaultReturnStatement(forReturnDescriptor: "I"), "return 0;")
        XCTAssertEqual(JavaDescriptorAndStubRenderer.defaultReturnStatement(forReturnDescriptor: "J"), "return 0L;")
        XCTAssertEqual(JavaDescriptorAndStubRenderer.defaultReturnStatement(forReturnDescriptor: "F"), "return 0.0f;")
        XCTAssertEqual(JavaDescriptorAndStubRenderer.defaultReturnStatement(forReturnDescriptor: "D"), "return 0.0;")
        XCTAssertEqual(JavaDescriptorAndStubRenderer.defaultReturnStatement(forReturnDescriptor: "Z"), "return false;")
        XCTAssertEqual(JavaDescriptorAndStubRenderer.defaultReturnStatement(forReturnDescriptor: "Ljava/lang/String;"), "return null;")

        let srcPkgDir = tempDir.appendingPathComponent("java-src/com/unbin/closedloop", isDirectory: true)
        let classesDir = tempDir.appendingPathComponent("java-classes", isDirectory: true)
        try FileManager.default.createDirectory(at: srcPkgDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: classesDir, withIntermediateDirectories: true)

        let interfaceSrc = """
        package com.unbin.closedloop;

        public interface TaxPolicy {
            int BASE_RATE = 500;
            int applyTax(int amount, String region);
            static String policyKind() { return "standard"; }
        }
        """

        let classSrc = """
        package com.unbin.closedloop;

        public final class OrderCalculator implements TaxPolicy {
            public static final String ENGINE = "unbin-java";
            private final int multiplier;
            private byte[] digestSalt;

            public OrderCalculator(int multiplier, byte[] salt) {
                this.multiplier = multiplier;
                this.digestSalt = salt;
            }

            @Override
            public int applyTax(int amount, String region) {
                return amount + (amount * multiplier) / 10000;
            }

            public long computeLong(int a, long b) { return a + b; }
            public float computeFloat(float f) { return f * 1.5f; }
            public double computeDouble(double d) { return d + 0.5; }
            public boolean isEligible(String code) { return code != null; }
            public String summarize(int count, byte[] payload) { return ENGINE + ":" + count; }
            public void reset() {}
        }
        """

        let ifaceFile = srcPkgDir.appendingPathComponent("TaxPolicy.java")
        let classFile = srcPkgDir.appendingPathComponent("OrderCalculator.java")
        try interfaceSrc.write(to: ifaceFile, atomically: true, encoding: .utf8)
        try classSrc.write(to: classFile, atomically: true, encoding: .utf8)

        let javacRes = try ProcessRunner.run("/usr/bin/javac", ["-d", classesDir.path, ifaceFile.path, classFile.path], timeout: 30)
        XCTAssertEqual(javacRes.status, 0, "javac compile failed: \(javacRes.stderr)")

        let manifestFile = tempDir.appendingPathComponent("MANIFEST.MF")
        try "Manifest-Version: 1.0\nMain-Class: com.unbin.closedloop.OrderCalculator\n".write(
            to: manifestFile, atomically: true, encoding: .utf8
        )
        let jarURL = tempDir.appendingPathComponent("closedloop.jar")
        let jarRes = try ProcessRunner.run("/usr/bin/jar", ["cfm", jarURL.path, manifestFile.path, "-C", classesDir.path, "."], timeout: 30)
        XCTAssertEqual(jarRes.status, 0, "jar creation failed: \(jarRes.stderr)")

        let standaloneClassURL = classesDir.appendingPathComponent("com/unbin/closedloop/OrderCalculator.class")

        // 1. GUI HomeImportInspector for BOTH .jar and standalone .class
        let jarTarget = try await HomeImportInspector.inspect(url: jarURL)
        XCTAssertEqual(jarTarget.targetFormat, .javaJAR)
        XCTAssertEqual(jarTarget.formatLabel, "Java Archive (JAR)")
        XCTAssertEqual(jarTarget.platform, "JVM")
        XCTAssertFalse(jarTarget.supportsDecompilation)

        let classTarget = try await HomeImportInspector.inspect(url: standaloneClassURL)
        XCTAssertEqual(classTarget.targetFormat, .javaJAR)
        XCTAssertEqual(classTarget.formatLabel, "Java Class (.class)")
        XCTAssertEqual(classTarget.platform, "JVM")
        XCTAssertFalse(classTarget.supportsDecompilation)

        // 2. MultiLanguageSourceZipPackager with runNonExecutingChecks: true on .jar
        let jarZipURL = tempDir.appendingPathComponent("java-jar-sourcecode.zip")
        let jarZipResult = try MultiLanguageSourceZipPackager.package(
            targetURL: jarURL,
            outputZipURL: jarZipURL,
            runNonExecutingChecks: true
        )
        XCTAssertFalse(jarZipResult.manifest.originalBinaryIncluded)
        XCTAssertEqual(jarZipResult.manifest.primaryLanguage, "Java")
        XCTAssertEqual(jarZipResult.manifest.buildEnvironment.buildCheckVerdict, "javac_typed_stubs_compiled")
        XCTAssertTrue(jarZipResult.manifest.buildEnvironment.detectedToolchains.contains { $0.contains("GPL-2.0-with-classpath-exception (JDK)") })
        XCTAssertTrue(jarZipResult.manifest.recoveryBreakdown.notes.contains { $0.contains("GPL-2.0-with-classpath-exception (JDK)") })
        XCTAssertFalse(jarZipResult.manifest.files.contains { $0.path.hasSuffix(".jar") || $0.path.hasSuffix(".class") })

        let jarUnzipDir = tempDir.appendingPathComponent("unzipped-jar", isDirectory: true)
        try FileManager.default.createDirectory(at: jarUnzipDir, withIntermediateDirectories: true)
        let unzipJar = try ProcessRunner.run("/usr/bin/unzip", ["-oq", jarZipURL.path, "-d", jarUnzipDir.path], timeout: 20)
        XCTAssertEqual(unzipJar.status, 0)

        let recoveredCalc = try String(
            contentsOf: jarUnzipDir.appendingPathComponent("src/com/unbin/closedloop/OrderCalculator.java"),
            encoding: .utf8
        )
        XCTAssertTrue(recoveredCalc.contains("public OrderCalculator(int arg0, byte[] arg1)"))
        XCTAssertTrue(recoveredCalc.contains("public int applyTax(int arg0, String arg1) { return 0; }"))
        XCTAssertTrue(recoveredCalc.contains("public long computeLong(int arg0, long arg1) { return 0L; }"))
        XCTAssertTrue(recoveredCalc.contains("public float computeFloat(float arg0) { return 0.0f; }"))
        XCTAssertTrue(recoveredCalc.contains("public double computeDouble(double arg0) { return 0.0; }"))
        XCTAssertTrue(recoveredCalc.contains("public boolean isEligible(String arg0) { return false; }"))
        XCTAssertTrue(recoveredCalc.contains("public String summarize(int arg0, byte[] arg1) { return null; }"))
        XCTAssertTrue(recoveredCalc.contains("public void reset() {}"))
        XCTAssertTrue(recoveredCalc.contains("Read-only javap -p -c bytecode disassembly"))
        XCTAssertFalse(recoveredCalc.contains("// method:"))

        let recoveredIface = try String(
            contentsOf: jarUnzipDir.appendingPathComponent("src/com/unbin/closedloop/TaxPolicy.java"),
            encoding: .utf8
        )
        XCTAssertTrue(recoveredIface.contains("public interface TaxPolicy"))
        XCTAssertTrue(recoveredIface.contains("public int applyTax(int arg0, String arg1);"))

        // 3. MultiLanguageSourceZipPackager with runNonExecutingChecks: true on standalone .class
        let classZipURL = tempDir.appendingPathComponent("java-class-sourcecode.zip")
        let classZipResult = try MultiLanguageSourceZipPackager.package(
            targetURL: standaloneClassURL,
            outputZipURL: classZipURL,
            runNonExecutingChecks: true
        )
        XCTAssertFalse(classZipResult.manifest.originalBinaryIncluded)
        XCTAssertEqual(classZipResult.manifest.buildEnvironment.buildCheckVerdict, "javac_typed_stubs_compiled")
        XCTAssertTrue(classZipResult.manifest.files.contains { $0.path == "src/com/unbin/closedloop/OrderCalculator.java" })
        XCTAssertFalse(classZipResult.manifest.files.contains { $0.path.hasSuffix(".class") })

        // 4. Honest fallback when allowExternalTools == false (inspectDeliveryPlan)
        let plan = try MultiLanguageSourceZipPackager.inspectDeliveryPlan(for: standaloneClassURL)
        XCTAssertEqual(plan.buildEnvironment.buildCheckVerdict, "not_run")
        XCTAssertTrue(plan.buildEnvironment.detectedToolchains.isEmpty)
        XCTAssertTrue(plan.recoveryBreakdown.notes.contains { $0.contains("allowExternalTools=false") })

        // 5. Coordinator + Localization closed loop on standalone .class
        let storeRoot = tempDir.appendingPathComponent("store-java-\(UUID().uuidString)/Projects", isDirectory: true)
        try await Self.runCoordinatorAndAssertNoEnglishHanLeakage(
            target: classTarget,
            expectedSkillID: "java-class-static",
            storeRoot: storeRoot
        )
    }

    // MARK: - Helpers

    @MainActor
    private static func runCoordinatorAndAssertNoEnglishHanLeakage(
        target: HomeValidatedTarget,
        expectedSkillID: String,
        storeRoot: URL
    ) async throws {
        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }
        let coordinator = ResearchCoordinator(store: store)
        let vm = HomeFileImportViewModel()

        vm.selectFile(url: target.originalURL)
        for _ in 0..<80 {
            if case .ready = vm.state { break }
            try await Task.sleep(for: .milliseconds(40))
        }
        guard case .ready = vm.state else {
            return XCTFail("Expected .ready for \(target.fileName), got \(vm.state)")
        }

        let projectID = vm.startAnalysis(coordinator: coordinator, depth: .standard, reconstructionMode: .machineOnly)
        XCTAssertNotNil(projectID)
        while coordinator.worker != nil {
            try await Task.sleep(for: .milliseconds(40))
        }
        vm.syncWithCoordinator(projects: coordinator.projects)

        let project = try XCTUnwrap(coordinator.projects.first(where: { $0.id == projectID }))
        XCTAssertEqual(project.state, .completed)
        XCTAssertTrue(project.completedStages.contains("Skill：\(expectedSkillID)"))
        XCTAssertFalse(project.completedStages.contains("Ghidra 反编译"))

        let stageEN = UnbinL10n.displayStage(project.stage, language: .en)
        let detailEN = UnbinL10n.displayStageDetail(project.stageDetail, language: .en)
        XCTAssertNil(stageEN.range(of: "\\p{Han}", options: .regularExpression), "Han in stage: \(stageEN)")
        XCTAssertNil(detailEN.range(of: "\\p{Han}", options: .regularExpression), "Han in stageDetail: \(detailEN)")
        for ev in project.evidence {
            let tEN = UnbinL10n.displayEvidenceTitle(ev.title, language: .en)
            let dEN = UnbinL10n.displayEvidenceDetail(ev.detail, language: .en)
            let sEN = UnbinL10n.displayEvidenceSource(ev.source, language: .en)
            XCTAssertNil(tEN.range(of: "\\p{Han}", options: .regularExpression), "Han in evidence title: \(tEN)")
            XCTAssertNil(dEN.range(of: "\\p{Han}", options: .regularExpression), "Han in evidence detail: \(dEN)")
            XCTAssertNil(sEN.range(of: "\\p{Han}", options: .regularExpression), "Han in evidence source: \(sEN)")
        }
    }

    private func buildSyntheticElectronAppBundle(named name: String, asarURL: URL) throws -> URL {
        let srcURL = tempDir.appendingPathComponent("\(name).c")
        let binURL = tempDir.appendingPathComponent(name)
        let code = """
        #include <stdio.h>
        static const char *FUSE_SENTINEL = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
        int main(void) { return FUSE_SENTINEL[0] == 'd' ? 0 : 1; }
        """
        try code.write(to: srcURL, atomically: true, encoding: .utf8)
        let res = try ProcessRunner.run("/usr/bin/clang", ["-arch", "arm64", srcURL.path, "-o", binURL.path], timeout: 30)
        XCTAssertEqual(res.status, 0, "clang failed: \(res.stderr)")

        let appURL = tempDir.appendingPathComponent("\(name).app", isDirectory: true)
        let macosDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let resourcesDir = appURL.appendingPathComponent("Contents/Resources", isDirectory: true)
        try FileManager.default.createDirectory(at: macosDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resourcesDir, withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: binURL, to: macosDir.appendingPathComponent(name))
        try FileManager.default.copyItem(at: asarURL, to: resourcesDir.appendingPathComponent("app.asar"))

        let plist: [String: Any] = [
            "CFBundleExecutable": name,
            "CFBundleIdentifier": "com.unbin.synthelectron",
            "CFBundleName": name
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: appURL.appendingPathComponent("Contents/Info.plist"))
        return appURL
    }

    private func buildASAR(files: [(String, Data)], to url: URL) throws {
        var root: [String: Any] = ["files": [String: Any]()]
        var payload = Data()

        func insert(_ comps: [String], offset: Int, size: Int, into node: inout [String: Any]) {
            var map = (node["files"] as? [String: Any]) ?? [:]
            let head = comps[0]
            if comps.count == 1 {
                map[head] = ["size": size, "offset": String(offset)]
            } else {
                var child = (map[head] as? [String: Any]) ?? ["files": [String: Any]()]
                insert(Array(comps.dropFirst()), offset: offset, size: size, into: &child)
                map[head] = child
            }
            node["files"] = map
        }

        for (relPath, content) in files {
            let offset = payload.count
            payload.append(content)
            insert(relPath.split(separator: "/").map(String.init), offset: offset, size: content.count, into: &root)
        }

        let headerJSON = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
        let alignedLen = (headerJSON.count + 3) & ~3
        let innerPayloadSize = 4 + alignedLen
        let headerPickleSize = 4 + innerPayloadSize

        var out = Data()
        func appendLE32(_ v: UInt32) {
            out.append(UInt8(v & 0xFF))
            out.append(UInt8((v >> 8) & 0xFF))
            out.append(UInt8((v >> 16) & 0xFF))
            out.append(UInt8((v >> 24) & 0xFF))
        }
        appendLE32(4)
        appendLE32(UInt32(headerPickleSize))
        appendLE32(UInt32(innerPayloadSize))
        appendLE32(UInt32(headerJSON.count))
        out.append(headerJSON)
        if alignedLen > headerJSON.count {
            out.append(Data(repeating: 0, count: alignedLen - headerJSON.count))
        }
        out.append(payload)
        try out.write(to: url)
    }
}
