import XCTest
@testable import RevoReverse

final class AndroidDotNetRoutingTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-android-dotnet-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
        try super.tearDownWithError()
    }

    // MARK: - Test 1: .NET PE/BSJB vs Native PE32+ Routing

    func testDotNetRoutesToDotNetAnalyzerWhileNativePE32PlusRoutesToPECOFF() async throws {
        let dotnetURL = tempDir.appendingPathComponent("ManagedSample.dll")
        try buildMinimalDotNetPE(
            assemblyName: "ManagedSample",
            namespaceName: "Unbin.Managed",
            typeName: "CipherHelper",
            fieldName: "_seed",
            methodName: "Compute"
        ).write(to: dotnetURL)

        let nativePEURL = tempDir.appendingPathComponent("NativeSample.exe")
        try buildMinimalNativePE32Plus().write(to: nativePEURL)

        // 1. StaticAnalyzer routing
        let dnFacts = try StaticAnalyzer.inspect(dotnetURL)
        XCTAssertEqual(dnFacts.format, ".NET Managed Assembly (CIL)")
        XCTAssertEqual(dnFacts.platform, ".NET / CLR")
        XCTAssertEqual(dnFacts.bundleIdentifier, "ManagedSample")
        XCTAssertEqual(dnFacts.infoPlistSummary["pe.isDotNetManaged"], "true")
        XCTAssertTrue(dnFacts.symbols.contains("Unbin.Managed.CipherHelper.Compute"))

        let nativeFacts = try StaticAnalyzer.inspect(nativePEURL)
        XCTAssertEqual(nativeFacts.format, "Windows PE32+")
        XCTAssertEqual(nativeFacts.platform, "Windows")
        XCTAssertNotEqual(nativeFacts.infoPlistSummary["pe.isDotNetManaged"], "true")

        // 2. HomeImportInspector routing
        let dnTarget = try await HomeImportInspector.inspect(url: dotnetURL)
        XCTAssertEqual(dnTarget.targetFormat, .dotNetCIL)
        XCTAssertEqual(dnTarget.platform, ".NET / CLR")
        XCTAssertFalse(dnTarget.supportsDecompilation)
        XCTAssertTrue(dnTarget.architectures.contains("cil_bytecode"))

        let nativeTarget = try await HomeImportInspector.inspect(url: nativePEURL)
        XCTAssertEqual(nativeTarget.targetFormat, .peCOFF)
        XCTAssertEqual(nativeTarget.platform, "Windows")
        XCTAssertEqual(nativeTarget.supportsDecompilation, GhidraAdapter.configuration() != nil)

        // 3. IntakeSkillRunner routing
        let dnIntake = try IntakeSkillRunner.inspect(dotnetURL)
        XCTAssertEqual(dnIntake.skillID, "dotnet-cil-static")
        let nativeIntake = try IntakeSkillRunner.inspect(nativePEURL)
        XCTAssertEqual(nativeIntake.skillID, "pe-coff-static")

        // 4. MultiLanguageSourceZipPackager .dotNetAssembly export & honest missingDependencies
        let dnZipURL = tempDir.appendingPathComponent("dotnet-sourcecode.zip")
        let dnPackaged = try MultiLanguageSourceZipPackager.package(
            targetURL: dotnetURL,
            outputZipURL: dnZipURL,
            runNonExecutingChecks: false
        )
        XCTAssertEqual(dnPackaged.manifest.primaryLanguage, "C#")
        XCTAssertEqual(dnPackaged.manifest.targetFormat, TargetBinaryFormat.dotNetCIL.rawValue)
        XCTAssertEqual(dnPackaged.manifest.deliveryStatus, .partialRecovery)
        XCTAssertFalse(dnPackaged.manifest.originalBinaryIncluded)
        XCTAssertEqual(dnPackaged.manifest.boundedBehavioralVerification, .unsupportedForTarget)
        if DotNetToolingAdapter.probeInventory().first(where: { $0.toolName == "ilspycmd" })?.installedPath == nil {
            XCTAssertTrue(dnPackaged.manifest.buildEnvironment.missingDependencies.contains { $0.contains("ilspycmd") })
        }
        if DotNetToolingAdapter.probeInventory().first(where: { $0.toolName == "dotnet" })?.installedPath == nil {
            XCTAssertTrue(dnPackaged.manifest.buildEnvironment.missingDependencies.contains { $0.contains("dotnet") })
        }
    }

    // MARK: - Test 2: JVMAndroidToolingAdapter Deno `dx` False-Positive Fix

    func testDXProbeRejectsDenoSymlinksAndAcceptsGenuineDXPath() throws {
        // Real host probe: if /opt/homebrew/bin/dx resolves to Deno, inventory must mark `dx` as missing.
        let hostInventory = JVMAndroidToolingAdapter.probeInventory(allowExternalTools: false)
        let hostDX = try XCTUnwrap(hostInventory.first(where: { $0.toolName == "dx" }))
        let homebrewDX = "/opt/homebrew/bin/dx"
        if FileManager.default.isExecutableFile(atPath: homebrewDX) {
            let resolved = URL(fileURLWithPath: homebrewDX).resolvingSymlinksInPath().path.lowercased()
            if resolved.contains("deno") {
                XCTAssertEqual(hostDX.status, "missing")
                XCTAssertNil(hostDX.installedPath)
            }
        }

        // Deterministic unit test: Deno symlink vs Deno wrapper vs genuine non-Deno `dx`
        let denoBin = tempDir.appendingPathComponent("Cellar/deno/2.9.8/bin/dx", isDirectory: false)
        try FileManager.default.createDirectory(at: denoBin.deletingLastPathComponent(), withIntermediateDirectories: true)
        try "#!/bin/sh\necho deno\n".write(to: denoBin, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: denoBin.path)

        let denoSymlink = tempDir.appendingPathComponent("bin-deno/dx")
        try FileManager.default.createDirectory(at: denoSymlink.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: denoSymlink, withDestinationURL: denoBin)

        let wrapperDX = tempDir.appendingPathComponent("bin-wrapper/dx")
        try FileManager.default.createDirectory(at: wrapperDX.deletingLastPathComponent(), withIntermediateDirectories: true)
        try "#!/bin/sh\nexec /opt/homebrew/bin/deno \"$@\"\n".write(to: wrapperDX, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: wrapperDX.path)

        let androidDX = tempDir.appendingPathComponent("android-sdk/build-tools/dx")
        try FileManager.default.createDirectory(at: androidDX.deletingLastPathComponent(), withIntermediateDirectories: true)
        try "#!/bin/sh\necho \"dx version 1.16\"\n".write(to: androidDX, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: androidDX.path)

        XCTAssertFalse(JVMAndroidToolingAdapter.isGenuineAndroidDX(atPath: denoSymlink.path))
        XCTAssertFalse(JVMAndroidToolingAdapter.isGenuineAndroidDX(atPath: wrapperDX.path))
        XCTAssertTrue(JVMAndroidToolingAdapter.isGenuineAndroidDX(atPath: androidDX.path))

        let denoSpec = [JVMAndroidToolingAdapter.ToolSpec(
            name: "dx",
            purpose: "Legacy DEX bytecode conversion",
            license: "Apache-2.0",
            candidatePaths: [denoSymlink.path, wrapperDX.path]
        )]
        let denoResult = JVMAndroidToolingAdapter.probeInventory(specs: denoSpec, allowExternalTools: true)
        XCTAssertEqual(denoResult.first?.status, "missing")
        XCTAssertNil(denoResult.first?.installedPath)

        let realSpec = [JVMAndroidToolingAdapter.ToolSpec(
            name: "dx",
            purpose: "Legacy DEX bytecode conversion",
            license: "Apache-2.0",
            candidatePaths: [denoSymlink.path, androidDX.path]
        )]
        let realResult = JVMAndroidToolingAdapter.probeInventory(specs: realSpec, allowExternalTools: false)
        XCTAssertEqual(realResult.first?.status, "available_unauthorized")
        XCTAssertEqual(realResult.first?.installedPath, androidDX.path)
    }

    // MARK: - Test 3: Android APK & DEX Static Intake, Java Skeletons, Embedded ELF & Signatures

    func testAndroidAPKAndDEXIntakeSkeletonsEmbeddedELFAndSignaturePackaging() async throws {
        let stage = tempDir.appendingPathComponent("apk-stage", isDirectory: true)
        try FileManager.default.createDirectory(at: stage.appendingPathComponent("lib/arm64-v8a"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stage.appendingPathComponent("META-INF"), withIntermediateDirectories: true)

        let axml = buildMinimalAXML(strings: [
            "com.unbin.demo",
            "1.2.0",
            "android.permission.INTERNET",
            "com.unbin.demo.MainBridgeActivity"
        ])
        try axml.write(to: stage.appendingPathComponent("AndroidManifest.xml"))

        let dexData = buildRichMinimalDEX()
        let dexURL = stage.appendingPathComponent("classes.dex")
        try dexData.write(to: dexURL)

        let soURL = stage.appendingPathComponent("lib/arm64-v8a/libnative.so")
        try compileOwnedArm64ELF(to: soURL)

        try "Manifest-Version: 1.0\n".write(to: stage.appendingPathComponent("META-INF/MANIFEST.MF"), atomically: true, encoding: .utf8)
        try "Signature-Version: 1.0\n".write(to: stage.appendingPathComponent("META-INF/CERT.SF"), atomically: true, encoding: .utf8)
        try Data("DUMMY-PKCS7".utf8).write(to: stage.appendingPathComponent("META-INF/CERT.RSA"))

        let apkURL = tempDir.appendingPathComponent("demo-app.apk")
        let zip = try ProcessRunner.run(
            "/usr/bin/zip",
            ["-qr", apkURL.path, "AndroidManifest.xml", "classes.dex", "lib/arm64-v8a/libnative.so",
             "META-INF/MANIFEST.MF", "META-INF/CERT.SF", "META-INF/CERT.RSA"],
            timeout: 20,
            workingDirectory: stage.path
        )
        XCTAssertEqual(zip.status, 0, "zip failed: \(zip.stderr)")

        // 1. GUI ImportPreflight + HomeImportInspector for .apk and .dex
        XCTAssertNil(ImportPreflight.rejectionReason(for: apkURL))
        XCTAssertNil(ImportPreflight.rejectionReason(for: dexURL))

        let apkTarget = try await HomeImportInspector.inspect(url: apkURL)
        XCTAssertEqual(apkTarget.targetFormat, .androidAPK)
        XCTAssertEqual(apkTarget.platform, "Android")
        XCTAssertEqual(apkTarget.bundleIdentifier, "com.unbin.demo")
        XCTAssertFalse(apkTarget.supportsDecompilation)
        XCTAssertTrue(apkTarget.architectures.contains("arm64-v8a"))

        let dexTarget = try await HomeImportInspector.inspect(url: dexURL)
        XCTAssertEqual(dexTarget.targetFormat, .androidDEX)
        XCTAssertEqual(dexTarget.platform, "Android")
        XCTAssertFalse(dexTarget.supportsDecompilation)

        // 2. IntakeSkillRunner + EN localization (zero Han leakage)
        let apkIntake = try IntakeSkillRunner.inspect(apkURL)
        XCTAssertEqual(apkIntake.skillID, "android-apk-static")
        let enTitle = UnbinL10n.displayEvidenceTitle(apkIntake.evidence(projectID: "p").title, language: .en)
        let enDetail = UnbinL10n.displayEvidenceDetail(apkIntake.evidence(projectID: "p").detail, language: .en)
        XCTAssertNil(enTitle.range(of: "\\p{Han}", options: .regularExpression))
        XCTAssertNil(enDetail.range(of: "\\p{Han}", options: .regularExpression))

        // 3. MultiLanguageSourceZipPackager -> AndroidDEXCandidateExporter
        let apkZip = tempDir.appendingPathComponent("apk-sourcecode.zip")
        let apkResult = try MultiLanguageSourceZipPackager.package(
            targetURL: apkURL,
            outputZipURL: apkZip,
            runNonExecutingChecks: false
        )
        XCTAssertEqual(apkResult.manifest.targetFormat, TargetBinaryFormat.androidAPK.rawValue)
        XCTAssertEqual(apkResult.manifest.deliveryStatus, .partialRecovery)
        XCTAssertFalse(apkResult.manifest.originalBinaryIncluded)
        XCTAssertEqual(apkResult.manifest.boundedBehavioralVerification, .unsupportedForTarget)
        XCTAssertTrue(apkResult.manifest.scope.sourceFiles.contains("src/com/unbin/demo/MainBridgeActivity.java"))
        XCTAssertTrue(apkResult.manifest.files.contains { $0.path == "reports/android-manifest-summary.json" })
        XCTAssertTrue(apkResult.manifest.files.contains { $0.path == "reports/native-libraries-elf.json" })
        XCTAssertTrue(apkResult.manifest.files.contains { $0.path == "reports/apk-signature-report.json" })
        XCTAssertFalse(apkResult.manifest.files.contains { $0.path.hasSuffix(".apk") || $0.path.hasSuffix(".dex") || $0.path.hasSuffix(".so") })

        for expectedTool in ["jadx", "apktool", "aapt2"] {
            XCTAssertTrue(
                apkResult.manifest.buildEnvironment.missingDependencies.contains { $0.contains(expectedTool) },
                "Missing expected honest dependency: \(expectedTool)"
            )
        }

        // Verify contents of exported Java skeleton, ELF report, and signature report inside zip
        let unzipDir = tempDir.appendingPathComponent("unzipped", isDirectory: true)
        try FileManager.default.createDirectory(at: unzipDir, withIntermediateDirectories: true)
        let unzip = try ProcessRunner.run("/usr/bin/unzip", ["-oq", apkZip.path, "-d", unzipDir.path], timeout: 20)
        XCTAssertEqual(unzip.status, 0)

        let javaText = try String(contentsOf: unzipDir.appendingPathComponent("src/com/unbin/demo/MainBridgeActivity.java"), encoding: .utf8)
        XCTAssertTrue(javaText.contains("package com.unbin.demo;"))
        XCTAssertTrue(javaText.contains("public class MainBridgeActivity"))
        XCTAssertTrue(javaText.contains("public int versionCode = 0;"))
        XCTAssertTrue(javaText.contains("public int addValues(int arg0, int arg1)"))

        let elfReportData = try Data(contentsOf: unzipDir.appendingPathComponent("reports/native-libraries-elf.json"))
        let elfReports = try JSONDecoder().decode([AndroidEmbeddedELFReport].self, from: elfReportData)
        XCTAssertEqual(elfReports.count, 1)
        XCTAssertEqual(elfReports[0].abi, "arm64-v8a")
        XCTAssertEqual(elfReports[0].elfReport?.architecture, "arm64")
        XCTAssertTrue(elfReports[0].elfReport?.exportedSymbols.contains("native_bridge_add") == true)

        let sigReportData = try Data(contentsOf: unzipDir.appendingPathComponent("reports/apk-signature-report.json"))
        let sigReport = try JSONDecoder().decode(APKSignatureReport.self, from: sigReportData)
        XCTAssertTrue(sigReport.detectedSchemes.contains("v1_jar"))
        XCTAssertTrue(sigReport.v1Summary.present)

        // Standalone .dex packaging
        let dexZip = tempDir.appendingPathComponent("dex-sourcecode.zip")
        let dexResult = try MultiLanguageSourceZipPackager.package(
            targetURL: dexURL,
            outputZipURL: dexZip,
            runNonExecutingChecks: false
        )
        XCTAssertEqual(dexResult.manifest.targetFormat, TargetBinaryFormat.androidDEX.rawValue)
        XCTAssertEqual(dexResult.manifest.deliveryStatus, .partialRecovery)
        XCTAssertFalse(dexResult.manifest.originalBinaryIncluded)
        XCTAssertTrue(dexResult.manifest.scope.sourceFiles.contains("src/com/unbin/demo/MainBridgeActivity.java"))
    }

    // MARK: - Synthetic Fixture Builders

    private func compileOwnedArm64ELF(to outURL: URL) throws {
        let cURL = tempDir.appendingPathComponent("native_bridge.c")
        let code = """
        #include <stdint.h>
        int32_t native_bridge_add(int32_t a, int32_t b) { return a + b; }
        """
        try code.write(to: cURL, atomically: true, encoding: .utf8)
        let res = try ProcessRunner.run(
            "/usr/bin/clang",
            ["-target", "aarch64-unknown-none-elf", "-O1", "-c", cURL.path, "-o", outURL.path],
            timeout: 20
        )
        XCTAssertEqual(res.status, 0, "clang ELF failed: \(res.stderr)")
    }

    private func buildMinimalNativePE32Plus() -> Data {
        var buf = Data(repeating: 0, count: 0x200)
        buf[0] = 0x4d; buf[1] = 0x5a
        buf[0x3c] = 0x80
        let pe = 0x80
        buf[pe] = 0x50; buf[pe + 1] = 0x45
        let coff = pe + 4
        buf[coff] = 0x64; buf[coff + 1] = 0x86
        buf[coff + 16] = 0xF0
        buf[coff + 18] = 0x22
        let opt = coff + 20
        buf[opt] = 0x0b; buf[opt + 1] = 0x02
        return buf
    }

    private func buildMinimalDotNetPE(
        assemblyName: String,
        namespaceName: String,
        typeName: String,
        fieldName: String,
        methodName: String
    ) -> Data {
        var strings = Data([0])
        var offsets: [String: UInt16] = ["": 0]
        func intern(_ s: String) -> UInt16 {
            if let existing = offsets[s] { return existing }
            let off = UInt16(strings.count)
            strings.append(contentsOf: s.utf8)
            strings.append(0)
            offsets[s] = off
            return off
        }
        let modIdx = intern("\(assemblyName).dll")
        let asmIdx = intern(assemblyName)
        let emptyIdx = intern("")
        let modTypeIdx = intern("<Module>")
        let typeIdx = intern(typeName)
        let nsIdx = intern(namespaceName)
        let fIdx = intern(fieldName)
        let mIdx = intern(methodName)
        while strings.count % 4 != 0 { strings.append(0) }

        var tables = Data()
        appendUInt32LE(&tables, 0)
        tables.append(contentsOf: [2, 0, 0, 1])
        let validMask: UInt64 = (1 << 0x00) | (1 << 0x02) | (1 << 0x04) | (1 << 0x06) | (1 << 0x20)
        appendUInt64LE(&tables, validMask)
        appendUInt64LE(&tables, 0)
        for c: UInt32 in [1, 2, 1, 1, 1] { appendUInt32LE(&tables, c) }
        // Module (0x00)
        appendUInt16LE(&tables, 0); appendUInt16LE(&tables, modIdx); appendUInt16LE(&tables, 1)
        appendUInt16LE(&tables, 0); appendUInt16LE(&tables, 0)
        // TypeDef (0x02): <Module>, then typeName
        appendUInt32LE(&tables, 0); appendUInt16LE(&tables, modTypeIdx); appendUInt16LE(&tables, emptyIdx)
        appendUInt16LE(&tables, 0); appendUInt16LE(&tables, 1); appendUInt16LE(&tables, 1)
        appendUInt32LE(&tables, 1); appendUInt16LE(&tables, typeIdx); appendUInt16LE(&tables, nsIdx)
        appendUInt16LE(&tables, 0); appendUInt16LE(&tables, 1); appendUInt16LE(&tables, 1)
        // Field (0x04)
        appendUInt16LE(&tables, 0x0001); appendUInt16LE(&tables, fIdx); appendUInt16LE(&tables, 0)
        // MethodDef (0x06)
        appendUInt32LE(&tables, 0x2060); appendUInt16LE(&tables, 0); appendUInt16LE(&tables, 0x0006)
        appendUInt16LE(&tables, mIdx); appendUInt16LE(&tables, 0); appendUInt16LE(&tables, 1)
        // Assembly (0x20)
        appendUInt32LE(&tables, 0x8004)
        appendUInt16LE(&tables, 1); appendUInt16LE(&tables, 0); appendUInt16LE(&tables, 0); appendUInt16LE(&tables, 0)
        appendUInt32LE(&tables, 0); appendUInt16LE(&tables, 0); appendUInt16LE(&tables, asmIdx); appendUInt16LE(&tables, emptyIdx)
        while tables.count % 4 != 0 { tables.append(0) }

        var meta = Data()
        appendUInt32LE(&meta, 0x424A5342) // BSJB
        appendUInt16LE(&meta, 1); appendUInt16LE(&meta, 1); appendUInt32LE(&meta, 0)
        let ver = "v4.0.30319\0\0"
        appendUInt32LE(&meta, UInt32(ver.count))
        meta.append(contentsOf: ver.utf8)
        appendUInt16LE(&meta, 0); appendUInt16LE(&meta, 2)
        let hdrEnd = meta.count + 12 + 20
        appendUInt32LE(&meta, UInt32(hdrEnd)); appendUInt32LE(&meta, UInt32(tables.count))
        meta.append(contentsOf: [0x23, 0x7e, 0x00, 0x00])
        appendUInt32LE(&meta, UInt32(hdrEnd + tables.count)); appendUInt32LE(&meta, UInt32(strings.count))
        meta.append(contentsOf: "#Strings\0\0\0\0".utf8)
        meta.append(tables); meta.append(strings)

        let textRVA: UInt32 = 0x2000
        let textRaw: UInt32 = 0x200
        var textSec = Data()
        appendUInt32LE(&textSec, 72)
        appendUInt16LE(&textSec, 2); appendUInt16LE(&textSec, 5)
        appendUInt32LE(&textSec, textRVA + 72); appendUInt32LE(&textSec, UInt32(meta.count))
        appendUInt32LE(&textSec, 1); appendUInt32LE(&textSec, 0x06000001)
        textSec.append(Data(repeating: 0, count: 72 - textSec.count))
        textSec.append(meta)

        var pe = Data(repeating: 0, count: Int(textRaw))
        pe[0] = 0x4d; pe[1] = 0x5a
        writeUInt32LE(&pe, UInt32(0x80), at: 0x3c)
        pe[0x80] = 0x50; pe[0x81] = 0x45
        writeUInt16LE(&pe, 0x8664, at: 0x84); writeUInt16LE(&pe, 1, at: 0x86)
        writeUInt16LE(&pe, 0xF0, at: 0x94); writeUInt16LE(&pe, 0x2022, at: 0x96)
        let opt = 0x98
        writeUInt16LE(&pe, 0x020b, at: opt); writeUInt16LE(&pe, 3, at: opt + 68)
        writeUInt32LE(&pe, 16, at: opt + 108)
        writeUInt32LE(&pe, textRVA, at: opt + 112 + 14 * 8)
        writeUInt32LE(&pe, 72, at: opt + 112 + 14 * 8 + 4)
        let sec = opt + 0xF0
        for (i, b) in Array(".text\0\0\0".utf8).enumerated() { pe[sec + i] = b }
        writeUInt32LE(&pe, UInt32(textSec.count), at: sec + 8)
        writeUInt32LE(&pe, textRVA, at: sec + 12)
        writeUInt32LE(&pe, UInt32(textSec.count), at: sec + 16)
        writeUInt32LE(&pe, textRaw, at: sec + 20)
        writeUInt32LE(&pe, 0x60000020, at: sec + 36)
        pe.append(textSec)
        return pe
    }

    private func buildMinimalAXML(strings: [String]) -> Data {
        var offsets = Data()
        var pool = Data()
        for s in strings {
            appendUInt32LE(&offsets, UInt32(pool.count))
            let utf8 = Data(s.utf8)
            pool.append(UInt8(s.utf16.count))
            pool.append(UInt8(utf8.count))
            pool.append(utf8)
            pool.append(0)
        }
        while pool.count % 4 != 0 { pool.append(0) }
        let hdrSize: UInt16 = 28
        let strStart = UInt32(Int(hdrSize) + offsets.count)
        let chunkSize = UInt32(Int(strStart) + pool.count)
        var chunk = Data()
        appendUInt16LE(&chunk, 0x0001); appendUInt16LE(&chunk, hdrSize); appendUInt32LE(&chunk, chunkSize)
        appendUInt32LE(&chunk, UInt32(strings.count)); appendUInt32LE(&chunk, 0); appendUInt32LE(&chunk, 1 << 8)
        appendUInt32LE(&chunk, strStart); appendUInt32LE(&chunk, 0)
        chunk.append(offsets); chunk.append(pool)
        var xml = Data()
        appendUInt16LE(&xml, 0x0003); appendUInt16LE(&xml, 8); appendUInt32LE(&xml, UInt32(8 + chunk.count))
        xml.append(chunk)
        return xml
    }

    private func buildRichMinimalDEX() -> Data {
        // Strings: 0=MainBridgeActivity, 1=Object, 2=I, 3=III, 4=versionCode, 5=addValues
        let strings = [
            "Lcom/unbin/demo/MainBridgeActivity;",
            "Ljava/lang/Object;",
            "I",
            "III",
            "versionCode",
            "addValues"
        ]
        let typeStrIndices = [0, 1, 2] // 0=MainBridgeActivity, 1=Object, 2=I
        let headerSize = 112
        let stringIdsOff = headerSize
        let typeIdsOff = stringIdsOff + strings.count * 4
        let protoIdsOff = typeIdsOff + typeStrIndices.count * 4
        let fieldIdsOff = protoIdsOff + 12
        let methodIdsOff = fieldIdsOff + 8
        let classDefsOff = methodIdsOff + 8
        let typeListOff = classDefsOff + 32 // (I, I)
        let stringDataStart = typeListOff + 8

        var strData = Data()
        var strOffsets: [Int] = []
        for s in strings {
            strOffsets.append(stringDataStart + strData.count)
            let utf8 = Data(s.utf8)
            strData.append(UInt8(s.utf16.count))
            strData.append(utf8)
            strData.append(0)
        }

        let totalSize = stringDataStart + strData.count
        var data = Data(repeating: 0, count: headerSize)
        data.replaceSubrange(0..<8, with: Data([0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00]))
        writeUInt32LE(&data, UInt32(totalSize), at: 32)
        writeUInt32LE(&data, 0x70, at: 36)
        writeUInt32LE(&data, 0x12345678, at: 40)
        writeUInt32LE(&data, UInt32(strings.count), at: 56); writeUInt32LE(&data, UInt32(stringIdsOff), at: 60)
        writeUInt32LE(&data, UInt32(typeStrIndices.count), at: 64); writeUInt32LE(&data, UInt32(typeIdsOff), at: 68)
        writeUInt32LE(&data, 1, at: 72); writeUInt32LE(&data, UInt32(protoIdsOff), at: 76)
        writeUInt32LE(&data, 1, at: 80); writeUInt32LE(&data, UInt32(fieldIdsOff), at: 84)
        writeUInt32LE(&data, 1, at: 88); writeUInt32LE(&data, UInt32(methodIdsOff), at: 92)
        writeUInt32LE(&data, 1, at: 96); writeUInt32LE(&data, UInt32(classDefsOff), at: 100)

        for off in strOffsets { appendUInt32LE(&data, UInt32(off)) }
        for idx in typeStrIndices { appendUInt32LE(&data, UInt32(idx)) }
        // proto_id[0]: shorty=3("III"), return_type=2("I"), parameters_off=typeListOff
        appendUInt32LE(&data, 3); appendUInt32LE(&data, 2); appendUInt32LE(&data, UInt32(typeListOff))
        // field_id[0]: class_idx=0, type_idx=2("I"), name_idx=4("versionCode")
        appendUInt16LE(&data, 0); appendUInt16LE(&data, 2); appendUInt32LE(&data, 4)
        // method_id[0]: class_idx=0, proto_idx=0, name_idx=5("addValues")
        appendUInt16LE(&data, 0); appendUInt16LE(&data, 0); appendUInt32LE(&data, 5)
        // class_def[0]: class_idx=0, access=1(public), super=1(Object), rest=0
        appendUInt32LE(&data, 0); appendUInt32LE(&data, 1); appendUInt32LE(&data, 1)
        data.append(Data(repeating: 0, count: 20))
        // type_list at typeListOff: size=2, items=[2("I"), 2("I")]
        appendUInt32LE(&data, 2); appendUInt16LE(&data, 2); appendUInt16LE(&data, 2)
        data.append(strData)
        return data
    }

    private func appendUInt16LE(_ data: inout Data, _ v: UInt16) {
        data.append(UInt8(v & 0xFF)); data.append(UInt8((v >> 8) & 0xFF))
    }

    private func appendUInt32LE(_ data: inout Data, _ v: UInt32) {
        data.append(UInt8(v & 0xFF)); data.append(UInt8((v >> 8) & 0xFF))
        data.append(UInt8((v >> 16) & 0xFF)); data.append(UInt8((v >> 24) & 0xFF))
    }

    private func appendUInt64LE(_ data: inout Data, _ v: UInt64) {
        appendUInt32LE(&data, UInt32(v & 0xFFFFFFFF))
        appendUInt32LE(&data, UInt32((v >> 32) & 0xFFFFFFFF))
    }

    private func writeUInt16LE(_ data: inout Data, _ v: UInt16, at off: Int) {
        data[off] = UInt8(v & 0xFF); data[off + 1] = UInt8((v >> 8) & 0xFF)
    }

    private func writeUInt32LE(_ data: inout Data, _ v: UInt32, at off: Int) {
        data[off] = UInt8(v & 0xFF); data[off + 1] = UInt8((v >> 8) & 0xFF)
        data[off + 2] = UInt8((v >> 16) & 0xFF); data[off + 3] = UInt8((v >> 24) & 0xFF)
    }
}
