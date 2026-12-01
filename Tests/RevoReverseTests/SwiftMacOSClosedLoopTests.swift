import CryptoKit
import Foundation
import XCTest
@testable import RevoReverse

final class SwiftMacOSClosedLoopTests: XCTestCase {
    private func makeTempDir(_ prefix: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func syntheticSwiftUISource() -> String {
        let letters = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        var markers: [String] = []
        var chain = "Text(title)"
        for i in 0..<120 {
            let suffix = String(repeating: letters[i % letters.count], count: 12)
            let name = String(format: "StageLayer_%03d_%@", i, suffix)
            markers.append("struct \(name)<C: View>: View { let c: C; var body: some View { c } }")
            chain = "\(name)(c: \(chain))"
        }
        return """
        import Foundation
        import SwiftUI
        import Combine

        @objcMembers
        final class LegacyObjCBridge: NSObject {
            var bridgeTag: String = "ready"
            func ping(_ value: Int) -> Int { value + 1 }
        }

        final class SyntheticViewModel: ObservableObject {
            @Published var counter: Int = 0
            @Published var label: String = "idle"
            private var bag = Set<AnyCancellable>()
        }

        \(markers.joined(separator: "\n"))

        @inline(never)
        func touchDeepGeneric<V: View>(_ v: V) -> Int {
            String(describing: type(of: v)).count
        }

        struct SyntheticRootView: View {
            @StateObject private var vm = SyntheticViewModel()
            var title: String

            var body: some View {
                let v = \(chain)
                let n = touchDeepGeneric(v)
                return VStack {
                    Text("\\(n)")
                    v
                }
            }
        }

        @main
        struct SyntheticSwiftUIApp: App {
            var body: some Scene {
                WindowGroup {
                    SyntheticRootView(title: "SyntheticFixture")
                }
            }
        }
        """
    }

    private func buildSyntheticSwiftUIAppBundle(in scratch: URL) throws -> (appURL: URL, executableURL: URL) {
        let srcURL = scratch.appendingPathComponent("SyntheticSwiftUIApp.swift")
        try syntheticSwiftUISource().write(to: srcURL, atomically: true, encoding: .utf8)

        let appURL = scratch.appendingPathComponent("SyntheticSwiftUI.app", isDirectory: true)
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)

        let infoPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
        <key>CFBundleName</key><string>SyntheticSwiftUI</string>
        <key>CFBundleIdentifier</key><string>com.unbin.test.SyntheticSwiftUI</string>
        <key>CFBundleExecutable</key><string>SyntheticSwiftUI</string>
        <key>CFBundlePackageType</key><string>APPL</string>
        <key>CFBundleShortVersionString</key><string>1.0</string>
        </dict></plist>
        """
        try infoPlist.write(
            to: appURL.appendingPathComponent("Contents/Info.plist"),
            atomically: true,
            encoding: .utf8
        )

        let execURL = macOSDir.appendingPathComponent("SyntheticSwiftUI")
        let compile = try ProcessRunner.run(
            "/usr/bin/xcrun",
            ["swiftc", "-O", "-parse-as-library", "-target", "arm64-apple-macos14.0", "-o", execURL.path, srcURL.path],
            timeout: 60
        )
        XCTAssertEqual(compile.status, 0, "Synthetic swiftc failed: \(compile.stderr)")
        return (appURL, execURL)
    }

    func testBatchedSwiftDemangle15kSymbolsAndMergedSymbols() throws {
        var inputs: [String] = []
        inputs.reserveCapacity(15_002)
        for i in 0..<15_000 {
            let symName = "Item_\(i)"
            inputs.append("_$s4Main\(symName.count)\(symName)V5valueSivg")
        }
        inputs.append("_$s4Main3fooyyFTm")
        var deepNested = "Si"
        for i in 0..<95 {
            let tag = String(format: "Node_%03d_ABCDEFGHIJK", i)
            deepNested = "4Main\(tag.count)\(tag)Vy\(deepNested)G"
        }
        let deepGeneric = "_$s\(deepNested)D"
        XCTAssertGreaterThan(deepGeneric.count, 2_000)
        inputs.append(deepGeneric)

        let start = Date()
        let result = try SwiftDemanglerSupport.demangleBatch(inputs)
        let elapsed = Date().timeIntervalSince(start)

        XCTAssertLessThan(elapsed, 0.5, "15,000-symbol batched swift-demangle took \(elapsed)s")
        XCTAssertEqual(result.count, inputs.count)
        XCTAssertEqual(result["_$s4Main3fooyyFTm"], "merged Main.foo() -> ()")
        XCTAssertEqual(result["_$s4Main6Item_0V5valueSivg"], "Main.Item_0.value.getter : Swift.Int")
        let demangledDeep = try XCTUnwrap(result[deepGeneric])
        XCTAssertFalse(demangledDeep.contains("\n"))
        XCTAssertTrue(demangledDeep.contains("Swift.Int"))
    }

    func testSyntheticSwiftUIMacOSAppSymtabMetadataAndSwiftPMClosedLoop() throws {
        let scratch = try makeTempDir("UnbinSwiftClosedLoop")
        defer { try? FileManager.default.removeItem(at: scratch) }

        let (appURL, execURL) = try buildSyntheticSwiftUIAppBundle(in: scratch)

        // 1. Verify LC_SYMTAB recovers >2000-char SwiftUI deep generic symbol(s)
        let symtab = try SwiftDemanglerSupport.parseMachOSymbolTable(at: execURL)
        let over2000 = symtab.values.filter { $0.count > 2_000 }
        XCTAssertFalse(over2000.isEmpty, "Expected >2000-char SwiftUI nested generic symbol in LC_SYMTAB")

        // 2. Verify StaticAnalyzer & SwiftMetadataAnalyzer extract full Swift metadata
        let facts = try StaticAnalyzer.inspect(appURL)
        XCTAssertGreaterThan(facts.swiftTypes.count, 0)
        XCTAssertTrue(facts.objectiveCClasses.contains { $0.contains("LegacyObjCBridge") })

        let report = try SwiftMetadataAnalyzer.inspect(targetURL: appURL, facts: facts)
        XCTAssertFalse(report.swift5SectionsPresent.isEmpty)
        XCTAssertTrue(report.types.contains { $0.name == "SyntheticRootView" })
        XCTAssertTrue(report.types.contains { $0.name == "SyntheticViewModel" })
        XCTAssertTrue(report.types.contains { $0.name == "LegacyObjCBridge" })
        XCTAssertTrue(report.conformances.contains { $0.typeName.contains("SyntheticRootView") && $0.protocolName == "SwiftUI.View" })
        XCTAssertTrue(report.conformances.contains { $0.typeName.contains("SyntheticViewModel") && $0.protocolName == "Combine.ObservableObject" })

        let persistedMetadata = try SwiftMetadataAnalyzer.persist(report, projectDirectory: scratch)
        XCTAssertTrue(FileManager.default.fileExists(atPath: persistedMetadata.path))

        // 3. Verify SwiftCandidateProjectGenerator emits a buildable non-executing SwiftPM project
        let candidateDir = scratch.appendingPathComponent("RecoveredSwiftCandidate", isDirectory: true)
        let candidate = try SwiftCandidateProjectGenerator.generate(
            projectName: "SyntheticSwiftUI",
            targetURL: appURL,
            outputDirectory: candidateDir,
            facts: facts,
            swiftReport: report,
            runBuildCheck: true
        )
        XCTAssertTrue(candidate.buildPassed, "Candidate swift build failed:\n\(candidate.buildOutput)")
        XCTAssertEqual(candidate.buildVerdict, "swift_build_passed")

        let boundaries = try String(contentsOf: candidate.boundariesURL, encoding: .utf8)
        XCTAssertTrue(boundaries.contains("Observed Facts"))
        XCTAssertTrue(boundaries.contains("Derived Artifacts"))
        XCTAssertTrue(boundaries.contains("Compiler-Erased"))
        XCTAssertTrue(candidate.manifest.generatedFiles.contains("RECOVERY_BOUNDARIES.md"))
        XCTAssertTrue(candidate.manifest.generatedFiles.contains("swift_reconstruction.json"))
        let manifestData = try Data(contentsOf: candidate.manifestURL)
        let decodedManifest = try JSONDecoder().decode(SwiftReconstructionManifest.self, from: manifestData)
        XCTAssertEqual(decodedManifest.generatedFiles, candidate.generatedSourceFiles)

        let viewsSwift = try String(
            contentsOf: candidateDir.appendingPathComponent("Sources/SyntheticSwiftUI/RecoveredViews.swift"),
            encoding: .utf8
        )
        XCTAssertTrue(viewsSwift.contains("Derived stub: compiler erased ViewBuilder tree"))

        // 4. Verify MultiLanguageSourceZipPackager handles .macOSAppBundle cleanly
        let zipURL = scratch.appendingPathComponent("SyntheticSwiftUI-sourcecode.zip")
        let packaged = try MultiLanguageSourceZipPackager.package(
            targetURL: appURL,
            outputZipURL: zipURL,
            runNonExecutingChecks: false
        )
        XCTAssertEqual(packaged.manifest.targetFormat, TargetBinaryFormat.macOSAppBundle.rawValue)
        XCTAssertEqual(packaged.manifest.primaryLanguage, "Swift")
        XCTAssertEqual(packaged.manifest.deliveryStatus, .partialRecovery)
        XCTAssertFalse(packaged.manifest.originalBinaryIncluded)
        XCTAssertTrue(packaged.manifest.files.contains { $0.path == "RECOVERY_BOUNDARIES.md" })
    }

    func testGhidraCacheTruncatedLimitUpgradeAndCancellation() throws {
        XCTAssertEqual(GhidraLargeBinarySupport.functionLimit(for: .quick), 3_000)
        XCTAssertEqual(GhidraLargeBinarySupport.functionLimit(for: .standard), 8_000)
        XCTAssertEqual(GhidraLargeBinarySupport.functionLimit(for: .deep), 20_000)

        let fn = GhidraFunction(
            name: "foo",
            entryAddress: "100001000",
            imageRelativeOffset: "0x1000",
            signature: "void foo(void)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "void foo(void) { return; }"
        )
        let truncated3k = GhidraResult(
            schemaVersion: 1,
            program: "app",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: true,
            functions: [fn],
            sha256: "abc",
            analysisArchitecture: "arm64",
            analysisSliceSHA256: "abc",
            swiftDemangleApplied: true,
            requestedFunctionLimit: 3_000
        )
        XCTAssertTrue(GhidraAdapter.isReusable(
            truncated3k, expectedHash: "abc", architecture: "arm64", sliceSHA256: "abc", functionLimit: 3_000
        ))
        XCTAssertFalse(GhidraAdapter.isReusable(
            truncated3k, expectedHash: "abc", architecture: "arm64", sliceSHA256: "abc", functionLimit: 20_000
        ), "Truncated 3k export must NOT be reused for 20k deep mode.")

        var nonTruncated = truncated3k
        nonTruncated.truncated = false
        XCTAssertTrue(GhidraAdapter.isReusable(
            nonTruncated, expectedHash: "abc", architecture: "arm64", sliceSHA256: "abc", functionLimit: 20_000
        ))

        let token = ProcessCancellationToken()
        token.cancel()
        XCTAssertThrowsError(try FunctionPrioritizer.rankCancellable([fn], cancellationToken: token)) { err in
            XCTAssertEqual(err as? ProcessRunnerError, .cancelled)
        }
        XCTAssertThrowsError(try SwiftDemanglerSupport.demangleBatch(["_$s4Main3fooyyF"], cancellationToken: token)) { err in
            XCTAssertEqual(err as? ProcessRunnerError, .cancelled)
        }
        let scratch = try makeTempDir("UnbinSourceLikeManifest")
        defer { try? FileManager.default.removeItem(at: scratch) }
        try GhidraLargeBinarySupport.writeSourceLikeFiles(nonTruncated, in: scratch)
        try GhidraLargeBinarySupport.restoreSourceLikeFiles(nonTruncated, in: scratch)
        XCTAssertTrue(FileManager.default.fileExists(
            atPath: scratch.appendingPathComponent(GhidraLargeBinarySupport.manifestFileName).path
        ))
    }

    func testGhidraHeadlessSyntheticSwiftUIMacOSClosedLoop() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra headless SwiftUI closed-loop E2E test.")
        }
        let scratch = try makeTempDir("UnbinSwiftUIGhidraE2E")
        defer { try? FileManager.default.removeItem(at: scratch) }

        let (appURL, execURL) = try buildSyntheticSwiftUIAppBundle(in: scratch)
        let ghidraDir = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)

        let start = Date()
        let ghidraResult = try GhidraAdapter.analyze(execURL, outputDirectory: ghidraDir, functionLimit: 8_000)
        let elapsed = Date().timeIntervalSince(start)

        XCTAssertEqual(ghidraResult.swiftDemangleApplied, true)
        XCTAssertEqual(ghidraResult.requestedFunctionLimit, 8_000)
        XCTAssertLessThan(elapsed, 120.0, "Ghidra headless with DisableSwiftDemangler took \(elapsed)s")

        let logText = try String(contentsOf: ghidraDir.appendingPathComponent("ghidra.log"), encoding: .utf8)
        XCTAssertFalse(logText.contains("SwiftNativeDemangler"), "Ghidra Demangler Swift must remain disabled")
        XCTAssertFalse(logText.contains("Failed to create namespace"), "DemangledObject namespace errors must not occur")

        let recoveredOver2000 = ghidraResult.functions.filter { ($0.rawMangledName?.count ?? 0) > 2_000 }
        XCTAssertFalse(recoveredOver2000.isEmpty, "LC_SYMTAB join must recover >2000-char SwiftUI symbols in functions.json")
        for fn in recoveredOver2000 {
            XCTAssertNotNil(fn.demangledName)
            XCTAssertFalse(fn.name.hasPrefix("FUN_"), "Display name should be demangled, not FUN_: \(fn.name)")
        }

        let report = try SwiftMetadataAnalyzer.inspect(targetURL: appURL)
        let candidateDir = scratch.appendingPathComponent("Analysis/RecoveredSwiftProject", isDirectory: true)
        let candidate = try SwiftCandidateProjectGenerator.generate(
            projectName: "SyntheticSwiftUI",
            targetURL: appURL,
            outputDirectory: candidateDir,
            swiftReport: report,
            ghidraResult: ghidraResult,
            runBuildCheck: true
        )
        XCTAssertTrue(candidate.buildPassed, candidate.buildOutput)
        XCTAssertGreaterThan(candidate.manifest.decompiledReferenceCount, 0)
    }

    func testGenericSwiftMetadataTypeRefObjCBridgeCollisionAndConstructs() throws {
        let scratch = try makeTempDir("UnbinSwiftRichMetadata")
        defer { try? FileManager.default.removeItem(at: scratch) }

        let srcURL = scratch.appendingPathComponent("RichProbe.swift")
        let swiftSource = """
        import Foundation
        import SwiftUI
        import Combine

        @objcMembers
        final class SafeBridgeModel: NSObject {
            var signal: Int = 1
            var _error: String = "ok"
            func ping() -> Int { 42 }
        }

        actor CounterActor {
            var count: Int = 0
            func bump() { count += 1 }
        }

        struct DiamondShape: Shape {
            var inset: Double = 2.0
            func path(in rect: CGRect) -> Path { Path() }
        }

        enum AppNamespace {
            static func version() -> Int { 1 }
        }

        final class RichViewModel: ObservableObject {
            @Published var id: UUID = UUID()
            @Published var createdAt: Date = Date()
            @Published var tags: [String] = []
            @Published var flag: Bool? = nil
            var code: Int32 = 0
            var mask: UInt64 = 0
            var actorRef: CounterActor? = nil
        }

        struct AboutView: View {
            var body: some View { EmptyView() }
        }

        struct ContentView: View {
            @State private var active: Bool = false
            @ObservedObject var model: RichViewModel
            var body: some View {
                VStack {
                    DiamondShape(inset: active ? 4.0 : 2.0)
                    AboutView()
                }
            }
        }

        @main
        struct RichProbeApp: App {
            var body: some Scene {
                WindowGroup {
                    let _ = AppNamespace.version()
                    let _ = SafeBridgeModel().ping()
                    ContentView(model: RichViewModel())
                }
            }
        }
        """
        try swiftSource.write(to: srcURL, atomically: true, encoding: .utf8)

        let appURL = scratch.appendingPathComponent("RichProbe.app", isDirectory: true)
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        let infoPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
        <key>CFBundleName</key><string>RichProbe</string>
        <key>CFBundleIdentifier</key><string>com.unbin.test.RichProbe</string>
        <key>CFBundleExecutable</key><string>RichProbe</string>
        <key>CFBundlePackageType</key><string>APPL</string>
        </dict></plist>
        """
        try infoPlist.write(
            to: appURL.appendingPathComponent("Contents/Info.plist"),
            atomically: true,
            encoding: .utf8
        )
        let execURL = macOSDir.appendingPathComponent("RichProbe")
        let compile = try ProcessRunner.run(
            "/usr/bin/xcrun",
            ["swiftc", "-O", "-parse-as-library", "-target", "arm64-apple-macos14.0", "-o", execURL.path, srcURL.path],
            timeout: 60
        )
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(appURL)
        XCTAssertFalse(facts.objectiveCClasses.contains("signal"), "ObjC ivar/property 'signal' must not leak into objectiveCClasses")
        XCTAssertFalse(facts.objectiveCClasses.contains("_error"), "ObjC ivar/property '_error' must not leak into objectiveCClasses")

        let report = try SwiftMetadataAnalyzer.inspect(targetURL: appURL, facts: facts)
        XCTAssertFalse(report.objcBridgedClasses.contains("signal"))
        XCTAssertFalse(report.objcBridgedClasses.contains("_error"))

        let candidateDir = scratch.appendingPathComponent("RichCandidate", isDirectory: true)
        let candidate = try SwiftCandidateProjectGenerator.generate(
            projectName: "RichProbe",
            targetURL: appURL,
            outputDirectory: candidateDir,
            facts: facts,
            swiftReport: report,
            runBuildCheck: true
        )
        XCTAssertTrue(candidate.buildPassed, "Rich Swift candidate swift build failed:\n\(candidate.buildOutput)")

        let bridgeHURL = candidateDir.appendingPathComponent("Sources/RichProbeObjCBridge/include/ObjCBridge.h")
        if FileManager.default.fileExists(atPath: bridgeHURL.path) {
            let bridgeH = try String(contentsOf: bridgeHURL, encoding: .utf8)
            XCTAssertFalse(bridgeH.contains("@interface signal"))
            XCTAssertFalse(bridgeH.contains("@interface _error"))
        }

        let modelsSwift = try String(
            contentsOf: candidateDir.appendingPathComponent("Sources/RichProbe/RecoveredModels.swift"),
            encoding: .utf8
        )
        XCTAssertTrue(modelsSwift.contains("actor CounterActor"), "Expected actor CounterActor in:\n\(modelsSwift)")
        XCTAssertFalse(modelsSwift.contains("_defaultActor"), "Must not leak $defaultActor field")
        XCTAssertTrue(modelsSwift.contains("@Published var id: UUID"), "Expected UUID in:\n\(modelsSwift)")
        XCTAssertTrue(modelsSwift.contains("@Published var createdAt: Date"), "Expected Date in:\n\(modelsSwift)")
        XCTAssertTrue(modelsSwift.contains("@Published var tags: [String]"), "Expected [String] in:\n\(modelsSwift)")
        XCTAssertTrue(modelsSwift.contains("@Published var flag: Bool?"), "Expected Bool? in:\n\(modelsSwift)")
        XCTAssertTrue(modelsSwift.contains("var code: Int32"), "Expected Int32 in:\n\(modelsSwift)")
        XCTAssertTrue(modelsSwift.contains("var mask: UInt64"), "Expected UInt64 in:\n\(modelsSwift)")
        XCTAssertTrue(modelsSwift.contains("var actorRef: CounterActor?"), "Expected CounterActor? in:\n\(modelsSwift)")
        XCTAssertTrue(modelsSwift.contains("enum AppNamespace"), "Expected caseless enum AppNamespace in:\n\(modelsSwift)")

        let viewsSwift = try String(
            contentsOf: candidateDir.appendingPathComponent("Sources/RichProbe/RecoveredViews.swift"),
            encoding: .utf8
        )
        XCTAssertTrue(viewsSwift.contains("struct DiamondShape: Shape"), "Expected Shape conformance in:\n\(viewsSwift)")
        XCTAssertTrue(viewsSwift.contains("func path(in rect: CGRect) -> Path"), "Expected Shape path(in:) in:\n\(viewsSwift)")
        XCTAssertTrue(viewsSwift.contains("@State var active: Bool"), "Expected @State active in:\n\(viewsSwift)")
        XCTAssertTrue(viewsSwift.contains("@ObservedObject var model: RichViewModel"), "Expected @ObservedObject in:\n\(viewsSwift)")

        let appEntrySwift = try String(
            contentsOf: candidateDir.appendingPathComponent("Sources/RichProbe/AppEntry.swift"),
            encoding: .utf8
        )
        XCTAssertTrue(appEntrySwift.contains("ContentView()"), "Expected ContentView() preferred over AboutView() in:\n\(appEntrySwift)")
    }
}
