import XCTest
import CryptoKit
@testable import RevoReverse

final class StaticAnalyzerTests: XCTestCase {
    func testUniversalMachOListsArm64AsPrimaryArchitecture() {
        XCTAssertEqual(StaticAnalyzer.prioritizedArchitectures(["armv7", "arm64"]), ["arm64", "armv7"])
        XCTAssertEqual(StaticAnalyzer.prioritizedArchitectures(["x86_64", "arm64", "armv7"]),
            ["arm64", "x86_64", "armv7"])
        XCTAssertEqual(StaticAnalyzer.prioritizedArchitectures(["armv7"]), ["armv7"])
    }

    func testInspectsRunningMachOWithoutExecutingIt() throws {
        let executable = URL(fileURLWithPath: CommandLine.arguments[0])
        let facts = try StaticAnalyzer.inspect(executable)
        XCTAssertEqual(facts.format, "Mach-O")
        XCTAssertFalse(facts.architectures.isEmpty)
        XCTAssertGreaterThan(facts.bytes, 0)
        XCTAssertTrue(facts.dependencies.contains { $0.contains("libSystem") || $0.contains("libswift") })
    }

    func testRejectsUnimplementedExecutableFormats() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("sample.exe")
        try Data([0x4d, 0x5a]).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        XCTAssertThrowsError(try StaticAnalyzer.inspect(file))
    }

    func testRejectsCorruptIPAWithUsefulFailure() throws {
        let fixture = try makeArchive(entries: ["Payload/Test.app/Info.plist": Data("bad plist".utf8)])
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        XCTAssertThrowsError(try StaticAnalyzer.inspect(fixture.archive)) { error in
            XCTAssertTrue(error.localizedDescription.contains("Info.plist"), error.localizedDescription)
        }
    }

    func testRejectsValidArchiveWithoutApplicationInfo() throws {
        let fixture = try makeArchive(entries: ["Readme.txt": Data("not an app".utf8)])
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        XCTAssertThrowsError(try StaticAnalyzer.inspect(fixture.archive)) { error in
            XCTAssertTrue(error.localizedDescription.contains("Payload/"))
        }
    }

    func testAcceptsOneMainAppWithNestedWatchKitApp() throws {
        let executable = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[0]))
        let fixture = try makeArchive(entries: [
            "Payload/Evernote.app/Info.plist": try infoPlist(executable: "Evernote"),
            "Payload/Evernote.app/Evernote": executable,
            "Payload/Evernote.app/PlugIns/WatchKit Extension.appex/WatchKit App.app/Info.plist":
                try infoPlist(executable: "WatchKit App"),
            "Payload/Evernote.app/PlugIns/WatchKit Extension.appex/WatchKit App.app/WatchKit App":
                Data("watch only".utf8)
        ])
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        let facts = try StaticAnalyzer.inspect(fixture.archive)
        XCTAssertEqual(facts.format, "iOS 应用归档")
        XCTAssertEqual(facts.executableSHA256,
            SHA256.hash(data: executable).map { String(format: "%02x", $0) }.joined())
        XCTAssertTrue(facts.resources.contains {
            $0 == "PlugIns/WatchKit Extension.appex/WatchKit App.app/Info.plist"
        })
    }

    func testRejectsUnsafeTraversingNestedAppInfoPath() throws {
        let executable = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[0]))
        let fixture = try makeArchive(entries: [
            "Payload/Main.app/Info.plist": try infoPlist(executable: "Main"),
            "Payload/Main.app/Main": executable
        ])
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        // A filesystem round-trip normalizes "..", so insert a raw ZIP member to
        // test path traversal in the central directory instead.
        let script = """
        import zipfile,sys
        with zipfile.ZipFile(sys.argv[1], 'a') as z:
            z.writestr('Payload/Main.app/PlugIns/../Evil.app/Info.plist', b'unsafe')
        """
        let edit = try ProcessRunner.run("/usr/bin/python3",
            ["-c", script, fixture.archive.path], timeout: 15)
        XCTAssertEqual(edit.status, 0, edit.stderr)
        XCTAssertThrowsError(try StaticAnalyzer.inspect(fixture.archive)) { error in
            XCTAssertTrue(error.localizedDescription.contains("不安全"), error.localizedDescription)
        }
    }

    func testEvernoteRealIPAWithWatchKitExtensionIsRecognized() throws {
        guard let path = ProcessInfo.processInfo.environment["REVO_TEST_EVERNOTE_IPA"] else {
            throw XCTSkip("Pass REVO_TEST_EVERNOTE_IPA to run with the user's imported IPA.")
        }
        let facts = try StaticAnalyzer.inspect(URL(fileURLWithPath: path))
        XCTAssertEqual(facts.format, "iOS 应用归档")
        XCTAssertEqual(facts.bundleIdentifier, "com.evernote.iPhone.Evernote")
        XCTAssertNotNil(facts.executableSHA256)
        XCTAssertGreaterThan(facts.bytes, 100_000_000)
        // The resource summary intentionally retains only 500 entries, whereas
        // this real IPA contains over 2,000. Check the complete original ZIP listing.
        let listing = try ProcessRunner.run("/usr/bin/unzip",
            ["-Z1", path], timeout: 30)
        XCTAssertEqual(listing.status, 0)
        XCTAssertTrue(listing.stdout.contains(
            "Payload/Evernote.app/PlugIns/WatchKit Extension.appex/WatchKit App.app/Info.plist"))
    }

    func testRejectsAmbiguousApplicationInfoEntries() throws {
        let plist = try infoPlist(executable: "App")
        let fixture = try makeArchive(entries: [
            "Payload/One.app/Info.plist": plist,
            "Payload/Two.app/Info.plist": plist
        ])
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        XCTAssertThrowsError(try StaticAnalyzer.inspect(fixture.archive)) { error in
            XCTAssertTrue(error.localizedDescription.contains("只能包含一个"))
        }
    }

    func testRejectsExecutablePathTraversalBeforeReadingArchiveMember() throws {
        let fixture = try makeArchive(entries: [
            "Payload/Test.app/Info.plist": try infoPlist(executable: "../../outside")
        ])
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        XCTAssertThrowsError(try StaticAnalyzer.inspect(fixture.archive)) { error in
            XCTAssertTrue(error.localizedDescription.contains("不安全路径"))
        }
    }

    func testRejectsIPAWithoutDeclaredExecutableEntry() throws {
        let fixture = try makeArchive(entries: [
            "Payload/Test.app/Info.plist": try infoPlist(executable: "Test")
        ])
        defer { try? FileManager.default.removeItem(at: fixture.directory) }
        XCTAssertThrowsError(try StaticAnalyzer.inspect(fixture.archive)) { error in
            XCTAssertTrue(error.localizedDescription.contains("主程序条目"))
        }
    }

    func testIPAIntakeCapturesMainExecutableHashSeparatelyFromContainerHash() throws {
        let executable = URL(fileURLWithPath: CommandLine.arguments[0])
        let executableData = try Data(contentsOf: executable)
        let fixture = try makeArchive(entries: [
            "Payload/Test.app/Info.plist": try infoPlist(executable: "Test"),
            "Payload/Test.app/Test": executableData
        ])
        defer { try? FileManager.default.removeItem(at: fixture.directory) }

        let facts = try StaticAnalyzer.inspect(fixture.archive)
        let expectedImageHash = SHA256.hash(data: executableData).map { String(format: "%02x", $0) }.joined()
        XCTAssertNotEqual(facts.sha256, expectedImageHash, "Container and image identities must remain distinct.")
        XCTAssertEqual(facts.executableSHA256, expectedImageHash)
    }

    func testInspectsExplicitlySelectedIPA() throws {
        guard let path = ProcessInfo.processInfo.environment["REVO_TEST_IPA"] else {
            throw XCTSkip("Set REVO_TEST_IPA to a locally authorized IPA fixture.")
        }
        let facts = try StaticAnalyzer.inspect(URL(fileURLWithPath: path))
        XCTAssertEqual(facts.format, "iOS 应用归档")
        XCTAssertTrue(facts.architectures.contains("arm64"))
        XCTAssertGreaterThanOrEqual(facts.dependencies.count, 1)
        XCTAssertEqual(facts.bundleIdentifier, "MattiRaty.Ropes")
        XCTAssertEqual(facts.sha256, "6f8e07a371c929db0f5382528178a8b5f342080ef2508ff3434d92a2994d490d")
        XCTAssertTrue(facts.dependencies.contains { $0.contains("SpriteKit.framework/SpriteKit") })
        XCTAssertEqual(facts.objectiveCClasses, ["MRAppDelegate", "MRMyScene", "MRRope", "MRViewController"])
        XCTAssertTrue(facts.objectiveCSelectors.contains("touchesBegan:withEvent:"))
        XCTAssertTrue(facts.objectiveCSelectors.contains("viewDidLoad"))
        XCTAssertNotNil(facts.entryFileOffset)
        XCTAssertGreaterThanOrEqual(facts.objectiveCSelectors.count, 90)
        XCTAssertTrue(facts.resources.contains("Ball.png"))
        XCTAssertNotNil(facts.imageUUID)
        XCTAssertNotNil(facts.executableSHA256)
    }

    func testAssociatesObjectiveCMethodWithClassAndAddress() throws {
        let fixture = Bundle.module.url(forResource: "UnbinFixture", withExtension: "m", subdirectory: "Fixtures")!
        let binary = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-fixture-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: binary) }
        let compiled = try ProcessRunner.run("/usr/bin/clang", ["-fobjc-arc", "-g", "-o", binary.path, fixture.path, "-framework", "Foundation"], timeout: 30)
        XCTAssertEqual(compiled.status, 0, compiled.stderr)

        let facts = try StaticAnalyzer.inspect(binary)
        XCTAssertEqual(facts.objectiveCClasses, ["UnbinFixture"])
        let method = try XCTUnwrap(facts.objectiveCMethods.first { $0.className == "UnbinFixture" && $0.selector == "transformedValue:" })
        XCTAssertTrue(method.preferredAddress.hasPrefix("0x"))
        XCTAssertNotNil(method.imageRelativeOffset)
        let preferred = try XCTUnwrap(UInt64(method.preferredAddress.dropFirst(2), radix: 16))
        let relative = try XCTUnwrap(UInt64(method.imageRelativeOffset!.dropFirst(2), radix: 16))
        XCTAssertEqual(preferred - relative, 0x100000000)
        XCTAssertTrue(facts.objectiveCSelectors.contains("transformedValue:"))
    }

    func testDecodesProjectsSavedBeforeSelectorAndAddressFields() throws {
        let legacy = """
        {"name":"old","format":"Mach-O","platform":"iOS","architectures":["arm64"],"bytes":10,"encrypted":false,"dependencies":[],"symbols":[],"objectiveCClasses":[],"warnings":[]}
        """
        let facts = try JSONDecoder.revo.decode(FileFacts.self, from: Data(legacy.utf8))
        XCTAssertTrue(facts.objectiveCSelectors.isEmpty)
        XCTAssertTrue(facts.objectiveCMethods.isEmpty)
        XCTAssertNil(facts.entryFileOffset)
        XCTAssertNil(facts.executableSHA256)
    }

    func testInspectsMacOSAppBundleWithResourcesAndBundleID() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("MacOSAppTest-\(UUID().uuidString)", isDirectory: true)
        let appURL = tempDir.appendingPathComponent("SampleCalc.app", isDirectory: true)
        let macosDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let resourcesDir = appURL.appendingPathComponent("Contents/Resources", isDirectory: true)
        let lprojDir = resourcesDir.appendingPathComponent("en.lproj", isDirectory: true)
        try FileManager.default.createDirectory(at: macosDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resourcesDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: lprojDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let runningExec = URL(fileURLWithPath: CommandLine.arguments[0])
        let calcExec = macosDir.appendingPathComponent("calc_bin")
        let execData = try Data(contentsOf: runningExec)
        try execData.write(to: calcExec)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: calcExec.path)

        let infoPlistURL = appURL.appendingPathComponent("Contents/Info.plist")
        let plistData = try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleExecutable": "calc_bin",
            "CFBundleIdentifier": "com.example.samplecalc"
        ], format: .xml, options: 0)
        try plistData.write(to: infoPlistURL)

        try Data("CAR".utf8).write(to: resourcesDir.appendingPathComponent("Assets.car"))
        try Data("PNG".utf8).write(to: resourcesDir.appendingPathComponent("icon.png"))
        try Data("STRINGS".utf8).write(to: lprojDir.appendingPathComponent("Localizable.strings"))

        let facts = try StaticAnalyzer.inspect(appURL)
        XCTAssertEqual(facts.format, "Mach-O")
        XCTAssertEqual(facts.name, "SampleCalc.app")
        XCTAssertEqual(facts.bundleIdentifier, "com.example.samplecalc")
        XCTAssertTrue(facts.resources.contains("Assets.car"))
        XCTAssertTrue(facts.resources.contains("icon.png"))
        XCTAssertTrue(facts.resources.contains("en.lproj/Localizable.strings"))

        // Resource discovery skill check
        let inventory = try ResourceDiscoverySkill.inspect(facts)
        XCTAssertEqual(inventory.sourceCount, 3)
        XCTAssertTrue(inventory.categories.contains { $0.name == "Asset catalogs" })
        XCTAssertTrue(inventory.categories.contains { $0.name == "Images and documents" })
        XCTAssertTrue(inventory.categories.contains { $0.name == "Localization" })

        // Inspecting direct Mach-O inside .app discovers enclosing bundle
        let factsFromDirectExec = try StaticAnalyzer.inspect(calcExec)
        XCTAssertEqual(factsFromDirectExec.format, "Mach-O")
        XCTAssertEqual(factsFromDirectExec.name, "SampleCalc.app")
        XCTAssertEqual(factsFromDirectExec.bundleIdentifier, "com.example.samplecalc")
        XCTAssertEqual(factsFromDirectExec.resources.count, 3)
    }

    func testRejectsBrokenAppBundleWithNoMachO() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("BrokenAppTest-\(UUID().uuidString)", isDirectory: true)
        let appURL = tempDir.appendingPathComponent("Empty.app", isDirectory: true)
        try FileManager.default.createDirectory(at: appURL, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        XCTAssertThrowsError(try StaticAnalyzer.inspect(appURL)) { error in
            XCTAssertTrue(error.localizedDescription.contains(".app") || error.localizedDescription.contains("Mach-O"))
        }
    }

    func testTruncatedMachOEmitsExplicitTruncationWarning() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("TruncatedMachOTest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let binURL = tempDir.appendingPathComponent("truncated_macho.bin")
        var bytes = Data()
        let words: [UInt32] = [0xFEEDFACF, 0x0100000C, 0, 2, 1, 72, 0, 0]
        for word in words {
            var le = word.littleEndian
            bytes.append(Data(bytes: &le, count: 4))
        }
        try bytes.write(to: binURL)

        let facts = try StaticAnalyzer.inspect(binURL)
        XCTAssertEqual(facts.format, "Mach-O")
        XCTAssertTrue(facts.warnings.contains { $0.contains("truncated or corrupt") }, "Expected truncation warning, got: \(facts.warnings)")
    }

    private func infoPlist(executable: String) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleExecutable": executable,
            "CFBundleIdentifier": "org.example.fixture"
        ], format: .xml, options: 0)
    }

    private func makeArchive(entries: [String: Data]) throws -> (directory: URL, archive: URL) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-ipa-fixture-\(UUID().uuidString)")
        let payload = root.appendingPathComponent("Payload", isDirectory: true)
        try FileManager.default.createDirectory(at: payload, withIntermediateDirectories: true)
        for (path, data) in entries {
            let destination = root.appendingPathComponent(path)
            try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: destination)
        }
        let archive = root.appendingPathComponent("fixture.ipa")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/zip")
        process.arguments = ["-q", "-r", archive.path, "Payload"]
        process.currentDirectoryURL = root
        let errors = Pipe()
        process.standardError = errors
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let message = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            throw NSError(domain: "StaticAnalyzerTests", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "zip fixture creation failed: \(message)"])
        }
        return (root, archive)
    }
}
