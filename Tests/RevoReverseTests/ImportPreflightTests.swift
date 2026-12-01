import XCTest
@testable import RevoReverse

final class ImportPreflightTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
        try super.tearDownWithError()
    }

    func testAcceptsRawMachOBinary() throws {
        let binaryURL = tempDir.appendingPathComponent("my_tool")
        var magic: UInt32 = UInt32(0xFEEDFACF).bigEndian
        let data = Data(bytes: &magic, count: MemoryLayout<UInt32>.size)
        try data.write(to: binaryURL)

        XCTAssertTrue(ImportPreflight.isMachO(at: binaryURL))
        XCTAssertNil(ImportPreflight.rejectionReason(for: binaryURL))
    }

    func testResolvesAppBundleViaInfoPlistCFBundleExecutable() throws {
        let appURL = tempDir.appendingPathComponent("Demo.app", isDirectory: true)
        let macosDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macosDir, withIntermediateDirectories: true)

        let binaryURL = macosDir.appendingPathComponent("DemoBinary")
        var magic: UInt32 = UInt32(0xFEEDFACF).bigEndian
        let binaryData = Data(bytes: &magic, count: MemoryLayout<UInt32>.size)
        try binaryData.write(to: binaryURL)

        let infoPlistURL = appURL.appendingPathComponent("Contents/Info.plist")
        let plist: [String: Any] = ["CFBundleExecutable": "DemoBinary", "CFBundleIdentifier": "com.demo.app"]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: infoPlistURL)

        let resolved = ImportPreflight.resolveExecutable(in: appURL)
        XCTAssertEqual(resolved?.lastPathComponent, "DemoBinary")
        XCTAssertNil(ImportPreflight.rejectionReason(for: appURL))
    }

    func testResolvesAppBundleViaContentsMacOSDirectoryFallback() throws {
        let appURL = tempDir.appendingPathComponent("Fallback.app", isDirectory: true)
        let macosDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macosDir, withIntermediateDirectories: true)

        let binaryURL = macosDir.appendingPathComponent("runner")
        var magic: UInt32 = UInt32(0xFEEDFACF).bigEndian
        let binaryData = Data(bytes: &magic, count: MemoryLayout<UInt32>.size)
        try binaryData.write(to: binaryURL)

        let resolved = ImportPreflight.resolveExecutable(in: appURL)
        XCTAssertEqual(resolved?.lastPathComponent, "runner")
        XCTAssertNil(ImportPreflight.rejectionReason(for: appURL))
    }

    func testRejectsAppBundleWithNoMachOExecutable() throws {
        let appURL = tempDir.appendingPathComponent("Broken.app", isDirectory: true)
        let macosDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macosDir, withIntermediateDirectories: true)

        let textFile = macosDir.appendingPathComponent("notes.txt")
        try "not a binary".write(to: textFile, atomically: true, encoding: .utf8)

        XCTAssertNil(ImportPreflight.resolveExecutable(in: appURL))
        XCTAssertEqual(ImportPreflight.rejectionReason(for: appURL), UnbinL10n.t("No Mach-O executable in .app.", "应用包内未找到有效的 Mach-O。"))
    }

    func testRejectsUnsupportedExtensionsAndNonMachOFiles() throws {
        let apkURL = tempDir.appendingPathComponent("app.apk")
        try "dummy".write(to: apkURL, atomically: true, encoding: .utf8)
        XCTAssertEqual(ImportPreflight.rejectionReason(for: apkURL), ImportPreflight.unsupportedFormat)

        let elfURL = tempDir.appendingPathComponent("binary.elf")
        try "dummy".write(to: elfURL, atomically: true, encoding: .utf8)
        XCTAssertEqual(ImportPreflight.rejectionReason(for: elfURL), ImportPreflight.unsupportedFormat)

        let exeURL = tempDir.appendingPathComponent("prog.exe")
        try "dummy".write(to: exeURL, atomically: true, encoding: .utf8)
        XCTAssertEqual(ImportPreflight.rejectionReason(for: exeURL), ImportPreflight.unsupportedFormat)

        let txtURL = tempDir.appendingPathComponent("test.txt")
        try "plain text".write(to: txtURL, atomically: true, encoding: .utf8)
        XCTAssertEqual(ImportPreflight.rejectionReason(for: txtURL), ImportPreflight.unsupportedFormat)
    }

    func testRejectsAppBundleExecutablePathTraversal() throws {
        let appURL = tempDir.appendingPathComponent("EvilTraversal.app", isDirectory: true)
        let macosDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macosDir, withIntermediateDirectories: true)

        // Place a valid Mach-O outside Contents/MacOS and reference it via ../
        let outsideBinary = tempDir.appendingPathComponent("outside_macho")
        var magic: UInt32 = UInt32(0xFEEDFACF).bigEndian
        try Data(bytes: &magic, count: MemoryLayout<UInt32>.size).write(to: outsideBinary)

        let infoPlistURL = appURL.appendingPathComponent("Contents/Info.plist")
        let plist: [String: Any] = ["CFBundleExecutable": "../../../outside_macho"]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: infoPlistURL)

        XCTAssertNil(ImportPreflight.resolveExecutable(in: appURL))
        XCTAssertNotNil(ImportPreflight.rejectionReason(for: appURL))
    }

    func testRejectsAppBundleSymlinkEscape() throws {
        let appURL = tempDir.appendingPathComponent("EvilSymlink.app", isDirectory: true)
        let macosDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macosDir, withIntermediateDirectories: true)

        let outsideBinary = tempDir.appendingPathComponent("outside_target")
        var magic: UInt32 = UInt32(0xFEEDFACF).bigEndian
        try Data(bytes: &magic, count: MemoryLayout<UInt32>.size).write(to: outsideBinary)

        let symlinkURL = macosDir.appendingPathComponent("EscapeLink")
        try FileManager.default.createSymbolicLink(at: symlinkURL, withDestinationURL: outsideBinary)

        XCTAssertNil(ImportPreflight.resolveExecutable(in: appURL))
        XCTAssertNotNil(ImportPreflight.rejectionReason(for: appURL))
    }

    func testDistinguishesFatMachOFromJavaClassFile() throws {
        let javaClass = tempDir.appendingPathComponent("Hello.class")
        // 0xCAFEBABE + minor=0 + major=61 (Java 17)
        let javaBytes: [UInt8] = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D]
        try Data(javaBytes).write(to: javaClass)
        XCTAssertFalse(ImportPreflight.isMachO(at: javaClass))
        XCTAssertNotNil(ImportPreflight.rejectionReason(for: javaClass))

        let fatMachO = tempDir.appendingPathComponent("universal_bin")
        // 0xCAFEBABE + nfat_arch=2 (big-endian)
        let fatBytes: [UInt8] = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02]
        try Data(fatBytes).write(to: fatMachO)
        XCTAssertTrue(ImportPreflight.isMachO(at: fatMachO))
        XCTAssertNil(ImportPreflight.rejectionReason(for: fatMachO))
    }

    func testRejectsCorruptNonZipIPAAndAcceptsZipHeaderIPA() throws {
        let corruptIPA = tempDir.appendingPathComponent("corrupt.ipa")
        try "not a zip archive".write(to: corruptIPA, atomically: true, encoding: .utf8)
        XCTAssertEqual(ImportPreflight.rejectionReason(for: corruptIPA), UnbinL10n.t("Corrupt IPA or invalid ZIP.", "IPA 已损坏或非有效 ZIP。"))

        let validHeaderIPA = tempDir.appendingPathComponent("valid.ipa")
        try Data([0x50, 0x4B, 0x03, 0x04, 0x14, 0x00]).write(to: validHeaderIPA)
        XCTAssertNil(ImportPreflight.rejectionReason(for: validHeaderIPA))
    }

    func testRejectsUnreadableFilesAtPermissionBoundary() throws {
        guard geteuid() != 0 else {
            throw XCTSkip("Permission boundary test requires non-root execution.")
        }
        let unreadableMachO = tempDir.appendingPathComponent("locked_bin")
        var magic: UInt32 = UInt32(0xFEEDFACF).bigEndian
        try Data(bytes: &magic, count: MemoryLayout<UInt32>.size).write(to: unreadableMachO)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: unreadableMachO.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: unreadableMachO.path) }

        XCTAssertEqual(ImportPreflight.rejectionReason(for: unreadableMachO), UnbinL10n.t("No read permission.", "无读取权限。"))
        XCTAssertThrowsError(try StaticAnalyzer.inspect(unreadableMachO)) { error in
            XCTAssertTrue(error.localizedDescription.contains("权限"))
        }
    }
}
