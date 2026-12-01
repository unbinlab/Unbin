import CryptoKit
import Foundation
import XCTest
@testable import RevoReverse

final class M8bExportAndGhidraDotPathTests: XCTestCase {
    private var tempRoot: URL!

    override func setUpWithError() throws {
        tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-m8b-p5-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempRoot {
            try? FileManager.default.removeItem(at: tempRoot)
        }
    }

    private func compileOwnedSwiftCLIFixture(in directory: URL) throws -> URL {
        let srcURL = directory.appendingPathComponent("OwnedSwiftCLI.swift")
        let source = """
        import Foundation

        protocol ChecksumEngine {
            func step(_ acc: UInt32, byte: UInt32) -> UInt32
        }

        struct SwiftPacketHeader {
            var magic: UInt32
            var version: UInt16
        }

        final class SimpleChecksum: ChecksumEngine {
            var seed: UInt32 = 0x13572468
            func step(_ acc: UInt32, byte: UInt32) -> UInt32 {
                (acc &* 33) ^ byte ^ seed
            }
        }

        @main
        struct OwnedSwiftCLI {
            static func main() {
                let engine = SimpleChecksum()
                let hdr = SwiftPacketHeader(magic: 0x554E424E, version: 1)
                print(engine.step(hdr.magic, byte: UInt32(hdr.version)))
            }
        }
        """
        try source.write(to: srcURL, atomically: true, encoding: .utf8)

        let binURL = directory.appendingPathComponent("OwnedSwiftCLI")
        let result = try ProcessRunner.run(
            "/usr/bin/xcrun",
            ["swiftc", "-O", "-parse-as-library", "-target", "arm64-apple-macos14.0", "-o", binURL.path, srcURL.path],
            timeout: 60
        )
        XCTAssertEqual(result.status, 0, "Swift CLI compilation failed: \(result.stderr)")
        return binURL
    }

    private func compileOwnedCMachOFixture(in directory: URL) throws -> URL {
        let srcURL = directory.appendingPathComponent("dot_path_probe.c")
        let source = """
        #include <stdint.h>
        __attribute__((noinline))
        uint32_t dot_probe_mix(uint32_t a, uint32_t b) {
            return (a * 0x9e3779b1u) ^ (b + 0x7f4a7c15u);
        }
        int main(void) {
            return (int)(dot_probe_mix(7u, 11u) & 0xffu);
        }
        """
        try source.write(to: srcURL, atomically: true, encoding: .utf8)

        let binURL = directory.appendingPathComponent("dot_path_probe")
        let result = try ProcessRunner.run(
            "/usr/bin/clang",
            ["-arch", "arm64", "-O1", "-o", binURL.path, srcURL.path],
            timeout: 30
        )
        XCTAssertEqual(result.status, 0, "C fixture compilation failed: \(result.stderr)")
        return binURL
    }

    @MainActor
    func testResearchCoordinatorPersistsSwiftMetadataJSONForOwnedSwiftCLI() async throws {
        let swiftBin = try compileOwnedSwiftCLIFixture(in: tempRoot)
        XCTAssertTrue(SwiftMetadataAnalyzer.hasSwiftMetadata(at: swiftBin))

        let storeRoot = tempRoot.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }
        let coordinator = ResearchCoordinator(store: store)

        let projectID = try XCTUnwrap(
            coordinator.importAndStartAnalysis(
                swiftBin,
                displayName: "OwnedSwiftCLI",
                originalName: swiftBin.lastPathComponent,
                depth: .quick,
                reconstructionMode: .machineOnly
            )
        )

        while coordinator.worker != nil {
            try await Task.sleep(for: .milliseconds(50))
        }

        let project = try XCTUnwrap(coordinator.projects.first { $0.id == projectID })
        XCTAssertEqual(project.state, .completed)

        let projectDir = URL(fileURLWithPath: project.sourcePath).deletingLastPathComponent()
        let metadataURL = projectDir.appendingPathComponent("Analysis/Swift/swift_metadata.json")
        XCTAssertTrue(FileManager.default.fileExists(atPath: metadataURL.path), "Expected Analysis/Swift/swift_metadata.json")

        let data = try Data(contentsOf: metadataURL)
        let decoded = try JSONDecoder().decode(SwiftMetadataReport.self, from: data)
        XCTAssertEqual(decoded.schemaVersion, SwiftMetadataAnalyzer.schemaVersion)
        XCTAssertTrue(decoded.types.contains { $0.name == "SimpleChecksum" || $0.name == "SwiftPacketHeader" })

        let swiftEvidence = try XCTUnwrap(project.evidence.first { $0.title == "Swift 元数据恢复完成" })
        let enTitle = UnbinL10n.displayEvidenceTitle(swiftEvidence.title, language: .en)
        let enDetail = UnbinL10n.displayEvidenceDetail(swiftEvidence.detail, language: .en)
        let enSource = UnbinL10n.displayEvidenceSource(swiftEvidence.source, language: .en)
        XCTAssertNil(enTitle.range(of: "\\p{Han}", options: .regularExpression), enTitle)
        XCTAssertNil(enDetail.range(of: "\\p{Han}", options: .regularExpression), enDetail)
        XCTAssertNil(enSource.range(of: "\\p{Han}", options: .regularExpression), enSource)
        XCTAssertTrue(enDetail.contains("Analysis/Swift/swift_metadata.json"), enDetail)
    }

    func testProjectAgentActionAPIAndCLIExportSourceZipAndManifest() async throws {
        let swiftBin = try compileOwnedSwiftCLIFixture(in: tempRoot)
        let workspace = tempRoot.appendingPathComponent("agent-workspace", isDirectory: true)
        try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true)

        let binData = try Data(contentsOf: swiftBin)
        let sha256 = SHA256.hash(data: binData).map { String(format: "%02x", $0) }.joined()
        let binding = AgentSessionBinding(
            projectID: "proj-export-zip",
            targetID: swiftBin.lastPathComponent,
            targetSHA256: sha256,
            selectedFunctionAddress: nil,
            workspaceRoot: workspace.path
        )
        let context = ProjectAgentActionContext(
            sessionID: "sess-export-01",
            binding: binding,
            binaryURL: swiftBin,
            workspaceRootURL: workspace,
            ghidraResult: nil,
            unknownLedgerURL: nil
        )

        let grantStore = AgentPermissionGrantStore()
        let executor = ProjectAgentActionExecutor(grantStore: grantStore)

        // 1. Fail closed without .workspaceWrite grant.
        let denied = executor.execute(
            .exportSourceZip(relativeOutputPath: "exports/sourcecode.zip", runNonExecutingChecks: false),
            context: context
        )
        XCTAssertFalse(denied.succeeded)
        XCTAssertEqual(denied.errorCode, "permission_denied")

        // 2. Reject path traversal even with grant.
        grantStore.issueGrant(sideEffectClass: .workspaceWrite, scope: .sessionOnly, targetSHA256: sha256)
        let traversal = executor.execute(
            .exportSourceZip(relativeOutputPath: "../escape.zip", runNonExecutingChecks: false),
            context: context
        )
        XCTAssertFalse(traversal.succeeded)
        XCTAssertEqual(traversal.errorCode, "execution_failed")

        // 3. Succeed with valid grant and verify both sourcecode.zip & delivery-manifest.json.
        let allowed = executor.execute(
            .exportSourceZip(relativeOutputPath: "exports/sourcecode.zip", runNonExecutingChecks: false),
            context: context
        )
        XCTAssertTrue(allowed.succeeded, allowed.summary)

        let apiZipURL = workspace.appendingPathComponent("exports/sourcecode.zip")
        let apiManifestURL = workspace.appendingPathComponent("exports/delivery-manifest.json")
        XCTAssertTrue(FileManager.default.fileExists(atPath: apiZipURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: apiManifestURL.path))

        let apiManifest = try JSONDecoder().decode(
            SourceDeliveryManifest.self,
            from: try Data(contentsOf: apiManifestURL)
        )
        XCTAssertFalse(apiManifest.originalBinaryIncluded)
        XCTAssertEqual(apiManifest.primaryLanguage, "Swift")

        // 4. Verify CLI `export-source-zip` entrypoint.
        XCTAssertTrue(WorkbenchMCPCLI.supportedSubcommands.contains("export-source-zip"))
        XCTAssertTrue(WorkbenchMCPCLI.shouldHandle(arguments: ["RevoReverse", "cli", "export-source-zip"]))

        let cliOutDir = tempRoot.appendingPathComponent("cli-export-out", isDirectory: true)
        let exitCode = await WorkbenchMCPCLI.run(arguments: [
            "RevoReverse", "cli", "export-source-zip",
            "--binary", swiftBin.path,
            "--output-dir", cliOutDir.path,
            "--skip-checks",
        ])
        XCTAssertEqual(exitCode, 0)

        let cliZipURL = cliOutDir.appendingPathComponent("sourcecode.zip")
        let cliManifestURL = cliOutDir.appendingPathComponent("delivery-manifest.json")
        XCTAssertTrue(FileManager.default.fileExists(atPath: cliZipURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: cliManifestURL.path))

        let cliManifest = try JSONDecoder().decode(
            SourceDeliveryManifest.self,
            from: try Data(contentsOf: cliManifestURL)
        )
        XCTAssertFalse(cliManifest.originalBinaryIncluded)
        XCTAssertTrue(cliManifest.files.contains { $0.path == "DELIVERY_README.md" })
        XCTAssertTrue(cliManifest.files.contains { $0.path.hasSuffix(".swift") })
    }

    func testGhidraAdapterSucceedsWithDotPrefixedAncestorDirectory() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run live Ghidra dot-path staging test.")
        }
        guard GhidraAdapter.configuration() != nil else {
            throw XCTSkip("Ghidra 12.2 not configured on host.")
        }

        let dotAncestorDir = tempRoot
            .appendingPathComponent(".dot_parent_dir", isDirectory: true)
            .appendingPathComponent(".agents_nested", isDirectory: true)
        let binaryDir = dotAncestorDir.appendingPathComponent("bin", isDirectory: true)
        let outputDir = dotAncestorDir.appendingPathComponent("ghidra_out", isDirectory: true)
        try FileManager.default.createDirectory(at: binaryDir, withIntermediateDirectories: true)

        XCTAssertTrue(GhidraMultiFormatSupport.containsDotPrefixedComponent(outputDir))
        let binURL = try compileOwnedCMachOFixture(in: binaryDir)
        XCTAssertTrue(GhidraMultiFormatSupport.containsDotPrefixedComponent(binURL))

        let result = try GhidraAdapter.analyze(binURL, outputDirectory: outputDir, functionLimit: 300)
        XCTAssertFalse(result.functions.isEmpty)
        XCTAssertTrue(result.functions.contains { $0.name.contains("dot_probe_mix") })

        let functionsJSON = outputDir.appendingPathComponent("functions.json")
        let sourceLikeDir = outputDir.appendingPathComponent("source-like", isDirectory: true)
        XCTAssertTrue(FileManager.default.fileExists(atPath: functionsJSON.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: sourceLikeDir.path))
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: outputDir.appendingPathComponent("ghidra-project").path),
            "Ghidra .rep project workspace must be staged and cleaned outside dot-prefixed outputDirectory."
        )
    }

    func testSwiftExportSourceZipExcludesBuildCacheAndMatchesManifestParity() async throws {
        let swiftBin = try compileOwnedSwiftCLIFixture(in: tempRoot)
        let outDir = tempRoot.appendingPathComponent("swift-zip-parity", isDirectory: true)
        let exitCode = await WorkbenchMCPCLI.run(arguments: [
            "RevoReverse", "cli", "export-source-zip",
            "--binary", swiftBin.path,
            "--output-dir", outDir.path
        ])
        XCTAssertEqual(exitCode, 0)

        let zipURL = outDir.appendingPathComponent("sourcecode.zip")
        let manifestURL = outDir.appendingPathComponent("delivery-manifest.json")
        let manifest = try JSONDecoder().decode(
            SourceDeliveryManifest.self,
            from: try Data(contentsOf: manifestURL)
        )
        XCTAssertEqual(manifest.buildEnvironment.buildCheckVerdict, "swift_build_passed")

        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", zipURL.path], timeout: 15)
        XCTAssertEqual(listing.status, 0, listing.stderr)
        let fileEntries = listing.stdout
            .split(whereSeparator: \.isNewline)
            .map(String.init)
            .filter { !$0.hasSuffix("/") }

        let buildEntries = fileEntries.filter { $0.hasPrefix(".build/") || $0.contains("/.build/") }
        XCTAssertEqual(buildEntries, [], "sourcecode.zip must not contain SwiftPM .build artifacts")
        XCTAssertEqual(fileEntries.count, manifest.files.count)
        XCTAssertEqual(Set(fileEntries), Set(manifest.files.map(\.path)))

        // Also verify a SwiftUI binary reproduces Challenger's exact TinyBin scenario with 0 .build/ files.
        let tinySrc = tempRoot.appendingPathComponent("TinySwiftUI.swift")
        try """
        import SwiftUI
        struct TinyContentView: View { var body: some View { Text("Hi") } }
        @main struct TinyApp: App { var body: some Scene { WindowGroup { TinyContentView() } } }
        """.write(to: tinySrc, atomically: true, encoding: .utf8)
        let tinyBin = tempRoot.appendingPathComponent("TinySwiftUI")
        let compileTiny = try ProcessRunner.run(
            "/usr/bin/xcrun",
            ["swiftc", "-parse-as-library", "-target", "arm64-apple-macosx14.0", "-o", tinyBin.path, tinySrc.path],
            timeout: 60
        )
        XCTAssertEqual(compileTiny.status, 0, compileTiny.stderr)

        let tinyOutDir = tempRoot.appendingPathComponent("swiftui-zip-parity", isDirectory: true)
        let tinyExit = await WorkbenchMCPCLI.run(arguments: [
            "RevoReverse", "cli", "export-source-zip",
            "--binary", tinyBin.path,
            "--output-dir", tinyOutDir.path
        ])
        XCTAssertEqual(tinyExit, 0)
        let tinyManifest = try JSONDecoder().decode(
            SourceDeliveryManifest.self,
            from: try Data(contentsOf: tinyOutDir.appendingPathComponent("delivery-manifest.json"))
        )
        XCTAssertEqual(tinyManifest.buildEnvironment.buildCheckVerdict, "swift_build_passed")
        let tinyListing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", tinyOutDir.appendingPathComponent("sourcecode.zip").path], timeout: 15)
        XCTAssertEqual(tinyListing.status, 0, tinyListing.stderr)
        let tinyEntries = tinyListing.stdout.split(whereSeparator: \.isNewline).map(String.init).filter { !$0.hasSuffix("/") }
        XCTAssertEqual(tinyEntries.filter { $0.hasPrefix(".build/") || $0.contains("/.build/") }, [])
        XCTAssertEqual(tinyEntries.count, tinyManifest.files.count)
        XCTAssertEqual(Set(tinyEntries), Set(tinyManifest.files.map(\.path)))
    }

    func testExportSourceZipRejectsDotDotTraversalAndCorruptClassBeforeFallback() async throws {
        let swiftBin = try compileOwnedSwiftCLIFixture(in: tempRoot)
        let subDir = tempRoot.appendingPathComponent("sub", isDirectory: true)
        try FileManager.default.createDirectory(at: subDir, withIntermediateDirectories: true)
        let traversalZip = subDir.appendingPathComponent("../escape.zip")
        let resolvedEscapeZip = traversalZip.standardizedFileURL

        XCTAssertThrowsError(
            try MultiLanguageSourceZipPackager.package(
                targetURL: swiftBin,
                outputZipURL: traversalZip,
                runNonExecutingChecks: false
            )
        ) { error in
            guard case MultiLanguageSourceZipError.unsafeOutputPath = error else {
                return XCTFail("Expected unsafeOutputPath, got \(error)")
            }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: resolvedEscapeZip.path))

        let cliTraversalCode = await WorkbenchMCPCLI.run(arguments: [
            "RevoReverse", "cli", "export-source-zip",
            "--binary", swiftBin.path,
            "--output", traversalZip.path,
            "--skip-checks"
        ])
        XCTAssertEqual(cliTraversalCode, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: resolvedEscapeZip.path))

        // Valid filename containing ".." in stem must still succeed.
        let benignZip = tempRoot.appendingPathComponent("safe..archive.zip")
        let benignResult = try MultiLanguageSourceZipPackager.package(
            targetURL: swiftBin,
            outputZipURL: benignZip,
            runNonExecutingChecks: false
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: benignResult.archivePath))

        // Corrupt .class without 0xCAFEBABE must fail cleanly instead of unknown/static_investigation_only.
        let corruptClass = tempRoot.appendingPathComponent("corrupt.class")
        try Data("CORRUPT_STUB_class".utf8).write(to: corruptClass)
        XCTAssertEqual(UnifiedTargetIdentifier.identify(url: corruptClass).format, .javaJAR)
        XCTAssertThrowsError(
            try MultiLanguageSourceZipPackager.package(
                targetURL: corruptClass,
                outputZipURL: tempRoot.appendingPathComponent("corrupt-class.zip"),
                runNonExecutingChecks: false
            )
        )
        let corruptCLICode = await WorkbenchMCPCLI.run(arguments: [
            "RevoReverse", "cli", "export-source-zip",
            "--binary", corruptClass.path,
            "--output-dir", tempRoot.appendingPathComponent("corrupt-class-out", isDirectory: true).path
        ])
        XCTAssertEqual(corruptCLICode, 1)
    }

    func testSwiftEnumTypedStoredFieldBuildsCleanly() throws {
        let srcURL = tempRoot.appendingPathComponent("EnumFieldFixture.swift")
        let source = """
        import Foundation

        enum BuildMode: Int {
            case fast
            case thorough
        }

        enum NamespaceOnly {
            static func tag() -> String { "v1" }
        }

        struct JobConfig {
            var mode: BuildMode = .fast
            var count: Int = 1
        }

        @main
        struct EnumFieldApp {
            static func main() {
                let cfg = JobConfig()
                print(NamespaceOnly.tag(), cfg.mode.rawValue, cfg.count)
            }
        }
        """
        try source.write(to: srcURL, atomically: true, encoding: .utf8)
        let binURL = tempRoot.appendingPathComponent("EnumFieldFixture")
        let compile = try ProcessRunner.run(
            "/usr/bin/xcrun",
            ["swiftc", "-O", "-parse-as-library", "-target", "arm64-apple-macos14.0", "-o", binURL.path, srcURL.path],
            timeout: 60
        )
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let report = SwiftMetadataReport(
            schemaVersion: SwiftMetadataAnalyzer.schemaVersion,
            binaryName: "EnumFieldFixture",
            binarySHA256: "deadbeef",
            architecture: "arm64",
            swift5SectionsPresent: ["__swift5_types", "__swift5_fieldmd"],
            types: [
                SwiftTypeMetadataRecord(
                    moduleName: "EnumFieldFixture",
                    name: "BuildMode",
                    fullName: "EnumFieldFixture.BuildMode",
                    kind: "enum",
                    isGeneric: false,
                    descriptorFileOffset: 0,
                    fields: [
                        SwiftFieldMetadata(name: "fast", rawMangledType: "", demangledType: "", isMutable: false, isPropertyWrapperBacking: false),
                        SwiftFieldMetadata(name: "thorough", rawMangledType: "", demangledType: "", isMutable: false, isPropertyWrapperBacking: false)
                    ],
                    conformances: [],
                    methods: [],
                    objcSelectors: []
                ),
                SwiftTypeMetadataRecord(
                    moduleName: "EnumFieldFixture",
                    name: "NamespaceOnly",
                    fullName: "EnumFieldFixture.NamespaceOnly",
                    kind: "enum",
                    isGeneric: false,
                    descriptorFileOffset: 16,
                    fields: [],
                    conformances: [],
                    methods: ["NamespaceOnly.tag()"],
                    objcSelectors: []
                ),
                SwiftTypeMetadataRecord(
                    moduleName: "EnumFieldFixture",
                    name: "JobConfig",
                    fullName: "EnumFieldFixture.JobConfig",
                    kind: "struct",
                    isGeneric: false,
                    descriptorFileOffset: 32,
                    fields: [
                        SwiftFieldMetadata(name: "mode", rawMangledType: "", demangledType: "EnumFieldFixture.BuildMode", isMutable: true, isPropertyWrapperBacking: false),
                        SwiftFieldMetadata(name: "ns", rawMangledType: "", demangledType: "EnumFieldFixture.NamespaceOnly?", isMutable: true, isPropertyWrapperBacking: false),
                        SwiftFieldMetadata(name: "count", rawMangledType: "Si", demangledType: "Swift.Int", isMutable: true, isPropertyWrapperBacking: false)
                    ],
                    conformances: [],
                    methods: [],
                    objcSelectors: []
                )
            ],
            protocols: [],
            conformances: [],
            entryPointOffsets: ["0x0"],
            captureDescriptorCount: 0,
            linkedFrameworks: ["Foundation"],
            objcBridgedClasses: [],
            bundleIdentifier: nil,
            uiResourceSummary: [],
            warnings: []
        )

        let outDir = tempRoot.appendingPathComponent("EnumFieldCandidate", isDirectory: true)
        let candidate = try SwiftCandidateProjectGenerator.generate(
            projectName: "EnumFieldFixture",
            targetURL: binURL,
            outputDirectory: outDir,
            swiftReport: report,
            runBuildCheck: true
        )
        XCTAssertTrue(candidate.buildPassed, "Candidate with enum-typed fields failed:\n\(candidate.buildOutput)")
        let models = try String(contentsOf: outDir.appendingPathComponent("Sources/EnumFieldFixture/RecoveredModels.swift"), encoding: .utf8)
        XCTAssertFalse(models.contains("var mode: BuildMode = OpaqueRecoveredValue()"))
    }

    func testObjCDeclaratorReplacementJavaDEXDeduplicationAndElectronAppResolution() throws {
        // 1. ObjC declarator-only replacement preserves matching substrings in parameter names.
        let sig = "int main(int domain, const char *main_arg)"
        XCTAssertEqual(
            ObjCCandidateProjectGenerator.replaceFunctionDeclaratorName(in: sig, from: "main", to: "unbin_c_main"),
            "int unbin_c_main(int domain, const char *main_arg)"
        )
        XCTAssertEqual(
            ObjCCandidateProjectGenerator.replaceFunctionDeclaratorName(in: "void helper(int main)", from: "main", to: "unbin_c_main"),
            "void helper(int main)"
        )

        // 2. Java JAR sanitized filename collision deduplication + isolated javac check.
        if FileManager.default.isExecutableFile(atPath: "/usr/bin/javac"),
           FileManager.default.isExecutableFile(atPath: "/usr/bin/jar") {
            let javaSrcDir = tempRoot.appendingPathComponent("java-dup-src/com/dup", isDirectory: true)
            let classesDir = tempRoot.appendingPathComponent("java-dup-classes", isDirectory: true)
            try FileManager.default.createDirectory(at: javaSrcDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: classesDir, withIntermediateDirectories: true)

            let f1 = javaSrcDir.appendingPathComponent("Alpha_1.java")
            let f2 = javaSrcDir.appendingPathComponent("Alpha$1.java")
            try "package com.dup;\npublic class Alpha_1 { public int a() { return 1; } }\n".write(to: f1, atomically: true, encoding: .utf8)
            try "package com.dup;\npublic class Alpha$1 { public int b() { return 2; } }\n".write(to: f2, atomically: true, encoding: .utf8)
            let jc = try ProcessRunner.run("/usr/bin/javac", ["-d", classesDir.path, f1.path, f2.path], timeout: 30)
            XCTAssertEqual(jc.status, 0, jc.stderr)

            let jarURL = tempRoot.appendingPathComponent("dup.jar")
            let jr = try ProcessRunner.run("/usr/bin/jar", ["cf", jarURL.path, "-C", classesDir.path, "."], timeout: 30)
            XCTAssertEqual(jr.status, 0, jr.stderr)

            let javaOutDir = tempRoot.appendingPathComponent("java-dup-export", isDirectory: true)
            let javaReport = try JavaDescriptorAndStubRenderer.exportJavaCandidate(
                from: jarURL,
                to: javaOutDir,
                allowExternalTools: true,
                runIsolatedCompileCheck: true
            )
            XCTAssertEqual(javaReport.exportedJavaFiles.count, 2)
            XCTAssertEqual(Set(javaReport.exportedJavaFiles).count, 2)
            XCTAssertTrue(javaReport.compileCheckPassed, javaReport.compileCheckDiagnostics ?? "")
        }

        // 3. Android DEX sanitized filename collision deduplication.
        let dexURL = tempRoot.appendingPathComponent("dup-classes.dex")
        try buildTwoClassCollisionDEX(
            classA: "Lcom/dup/Beta-1;",
            classB: "Lcom/dup/Beta_1;"
        ).write(to: dexURL)
        let dexOutDir = tempRoot.appendingPathComponent("dex-dup-export", isDirectory: true)
        let dexReport = try AndroidDEXCandidateExporter.exportCandidate(from: dexURL, to: dexOutDir)
        XCTAssertEqual(dexReport.exportedJavaFiles.count, 2)
        XCTAssertEqual(Set(dexReport.exportedJavaFiles).count, 2)

        // 4. ImportPreflight.resolveAnalysisTarget routes Electron .app to app.asar while keeping regular .app on Mach-O.
        let regularApp = tempRoot.appendingPathComponent("RegularApp.app", isDirectory: true)
        let regularMacOS = regularApp.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: regularMacOS, withIntermediateDirectories: true)
        let regularBin = regularMacOS.appendingPathComponent("RegularApp")
        try Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01]).write(to: regularBin)
        XCTAssertEqual(ImportPreflight.resolveAnalysisTarget(for: regularApp).lastPathComponent, "RegularApp")

        let electronApp = tempRoot.appendingPathComponent("ElectronProbe.app", isDirectory: true)
        let electronMacOS = electronApp.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let electronRes = electronApp.appendingPathComponent("Contents/Resources", isDirectory: true)
        try FileManager.default.createDirectory(at: electronMacOS, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: electronRes, withIntermediateDirectories: true)
        try Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01]).write(to: electronMacOS.appendingPathComponent("ElectronProbe"))
        try Data("asar-placeholder".utf8).write(to: electronRes.appendingPathComponent("app.asar"))
        XCTAssertEqual(ImportPreflight.resolveAnalysisTarget(for: electronApp).lastPathComponent, "app.asar")
    }

    private func buildTwoClassCollisionDEX(classA: String, classB: String) -> Data {
        let strings = [classA, classB]
        let headerSize = 112
        let stringIdsOff = headerSize
        let typeIdsOff = stringIdsOff + strings.count * 4
        let classDefsOff = typeIdsOff + strings.count * 4
        let stringDataStart = classDefsOff + strings.count * 32

        var stringData = Data()
        var offsets: [Int] = []
        for s in strings {
            offsets.append(stringDataStart + stringData.count)
            let utf8 = Data(s.utf8)
            stringData.append(UInt8(s.utf16.count))
            stringData.append(utf8)
            stringData.append(0)
        }
        let totalSize = stringDataStart + stringData.count
        var data = Data(repeating: 0, count: headerSize)
        data.replaceSubrange(0..<8, with: Data([0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00]))
        func writeLE32(_ val: UInt32, at off: Int) {
            data[off] = UInt8(val & 0xFF)
            data[off + 1] = UInt8((val >> 8) & 0xFF)
            data[off + 2] = UInt8((val >> 16) & 0xFF)
            data[off + 3] = UInt8((val >> 24) & 0xFF)
        }
        func appendLE32(_ val: UInt32) {
            data.append(UInt8(val & 0xFF))
            data.append(UInt8((val >> 8) & 0xFF))
            data.append(UInt8((val >> 16) & 0xFF))
            data.append(UInt8((val >> 24) & 0xFF))
        }
        writeLE32(UInt32(totalSize), at: 32)
        writeLE32(0x70, at: 36)
        writeLE32(0x1234_5678, at: 40)
        writeLE32(UInt32(strings.count), at: 56)
        writeLE32(UInt32(stringIdsOff), at: 60)
        writeLE32(UInt32(strings.count), at: 64)
        writeLE32(UInt32(typeIdsOff), at: 68)
        writeLE32(UInt32(strings.count), at: 96)
        writeLE32(UInt32(classDefsOff), at: 100)
        for off in offsets { appendLE32(UInt32(off)) }
        for idx in 0..<strings.count { appendLE32(UInt32(idx)) }
        for idx in 0..<strings.count {
            appendLE32(UInt32(idx))
            data.append(Data(repeating: 0, count: 28))
        }
        data.append(stringData)
        return data
    }
}
