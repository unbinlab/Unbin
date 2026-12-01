import Foundation
import XCTest
@testable import RevoReverse

final class AppleArtifactsAnalyzerTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-apple-artifacts-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    func testInspectValidIPSCrashReportResolvesFaultingThreadFrames() throws {
        let ipsContent = """
        {"app_name":"SampleApp","app_version":"2.4.1","bug_type":"309","incident_id":"11111111-2222-3333-4444-555555555555","os_version":"macOS 15.2 (24C101)"}
        {
          "procName": "SampleApp",
          "cpuType": "ARM-64",
          "exception": {
            "type": "EXC_BAD_ACCESS",
            "subtype": "KERN_INVALID_ADDRESS at 0x0000000000000010",
            "signal": "SIGSEGV"
          },
          "termination": {
            "namespace": "SIGNAL",
            "indicator": "Segmentation fault: 11"
          },
          "faultingThread": 0,
          "threads": [
            {
              "triggered": true,
              "frames": [
                {"imageIndex": 0, "imageOffset": 16400, "symbol": "parse_header", "symbolLocation": 32},
                {"imageIndex": 1, "imageOffset": 8192, "symbol": "start", "symbolLocation": 2360}
              ]
            }
          ],
          "usedImages": [
            {"name": "SampleApp", "path": "/Applications/SampleApp.app/Contents/MacOS/SampleApp", "uuid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", "base": 4294967296, "size": 65536, "arch": "arm64"},
            {"name": "dyld", "path": "/usr/lib/dyld", "uuid": "99999999-8888-7777-6666-555555555555", "base": 6442450944, "size": 524288, "arch": "arm64e"}
          ]
        }
        """
        let ipsURL = tempDir.appendingPathComponent("SampleApp-2026-11-28.ips")
        try ipsContent.write(to: ipsURL, atomically: true, encoding: .utf8)

        let report = try AppleArtifactsAnalyzer.inspectIPSCrash(at: ipsURL)
        XCTAssertTrue(report.nonExecutionGuarantee)
        XCTAssertEqual(report.appName, "SampleApp")
        XCTAssertEqual(report.bugType, "309")
        XCTAssertEqual(report.exceptionType, "EXC_BAD_ACCESS")
        XCTAssertEqual(report.exceptionSignal, "SIGSEGV")
        XCTAssertEqual(report.faultingThreadIndex, 0)
        XCTAssertEqual(report.faultingThreadFrames.count, 2)
        XCTAssertEqual(report.faultingThreadFrames[0].imageName, "SampleApp")
        XCTAssertEqual(report.faultingThreadFrames[0].imageUUID, "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
        XCTAssertEqual(report.faultingThreadFrames[0].symbol, "parse_header")
        XCTAssertEqual(report.usedImages[0].baseAddress, "0x100000000")
    }

    func testInspectMalformedIPSCrashReportFailsClosed() throws {
        let badURL = tempDir.appendingPathComponent("broken.ips")
        try "not-a-valid-ips-file".write(to: badURL, atomically: true, encoding: .utf8)

        XCTAssertThrowsError(try AppleArtifactsAnalyzer.inspectIPSCrash(at: badURL)) { err in
            guard case AppleArtifactAnalyzerError.invalidIPSFormat = err else {
                XCTFail("Expected invalidIPSFormat, got \(err)")
                return
            }
        }
    }

    func testInspectNSKeyedArchiverPlistSafelyDecodesClassesAndStrings() throws {
        let payload: NSDictionary = [
            "endpoint": "https://example.invalid/api",
            "retryLimit": 3,
            "features": ["static_only", "read_only"]
        ]
        let archivedData = try NSKeyedArchiver.archivedData(withRootObject: payload, requiringSecureCoding: false)
        let archiveURL = tempDir.appendingPathComponent("sample.archive")
        try archivedData.write(to: archiveURL)

        let report = try AppleArtifactsAnalyzer.inspectKeyedArchive(at: archiveURL)
        XCTAssertTrue(report.nonExecutionGuarantee)
        XCTAssertEqual(report.archiver, "NSKeyedArchiver")
        XCTAssertTrue(report.archivedClasses.contains("NSDictionary"))
        XCTAssertTrue(report.topLevelKeys.contains("root"))
        XCTAssertTrue(report.extractedStrings.contains("https://example.invalid/api"))
        XCTAssertFalse(report.cycleDetected)
        XCTAssertNotNil(report.resolvedRootSummary["root"])
    }

    func testInspectKeyedArchiveCycleGuardAndNonKeyedReject() throws {
        // Construct a cyclic NSKeyedArchiver XML plist manually (CF$UID dict form)
        let cyclicPlist: [String: Any] = [
            "$archiver": "NSKeyedArchiver",
            "$version": 100000,
            "$top": ["root": ["CF$UID": 1]],
            "$objects": [
                "$null",
                ["selfRef": ["CF$UID": 1], "$class": ["CF$UID": 2]],
                ["$classname": "CyclicNode", "$classes": ["CyclicNode", "NSObject"]]
            ]
        ]
        let cyclicData = try PropertyListSerialization.data(fromPropertyList: cyclicPlist, format: .xml, options: 0)
        let cyclicURL = tempDir.appendingPathComponent("cyclic.plist")
        try cyclicData.write(to: cyclicURL)

        let report = try AppleArtifactsAnalyzer.inspectKeyedArchive(at: cyclicURL)
        XCTAssertTrue(report.cycleDetected)
        XCTAssertTrue(report.archivedClasses.contains("CyclicNode"))

        // Plain plist without $archiver must fail closed
        let plainPlist: [String: Any] = ["CFBundleIdentifier": "com.example.plain"]
        let plainData = try PropertyListSerialization.data(fromPropertyList: plainPlist, format: .xml, options: 0)
        let plainURL = tempDir.appendingPathComponent("Info.plist")
        try plainData.write(to: plainURL)

        XCTAssertThrowsError(try AppleArtifactsAnalyzer.inspectKeyedArchive(at: plainURL)) { err in
            guard case AppleArtifactAnalyzerError.invalidKeyedArchive = err else {
                XCTFail("Expected invalidKeyedArchive, got \(err)")
                return
            }
        }
    }

    func testTraceMachODylibResolutionWithRealCompiledRpathBinary() throws {
        let frameworksDir = tempDir.appendingPathComponent("Frameworks", isDirectory: true)
        let macOSDir = tempDir.appendingPathComponent("MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: frameworksDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)

        let libSrc = tempDir.appendingPathComponent("helper.c")
        try "int helper_add(int a, int b) { return a + b; }\n".write(to: libSrc, atomically: true, encoding: .utf8)
        let dylibURL = frameworksDir.appendingPathComponent("libhelper.dylib")

        let mainSrc = tempDir.appendingPathComponent("main.c")
        try "extern int helper_add(int, int);\nint main(void) { return helper_add(1, 2); }\n".write(to: mainSrc, atomically: true, encoding: .utf8)
        let binURL = macOSDir.appendingPathComponent("demo_rpath")

        // Compile real ARM64 dylib and executable (never executed!)
        let buildLib = Process()
        buildLib.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        buildLib.arguments = ["-arch", "arm64", "-dynamiclib", "-install_name", "@rpath/libhelper.dylib", libSrc.path, "-o", dylibURL.path]
        try buildLib.run()
        buildLib.waitUntilExit()
        XCTAssertEqual(buildLib.terminationStatus, 0)

        let buildBin = Process()
        buildBin.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        buildBin.arguments = [
            "-arch", "arm64", mainSrc.path, dylibURL.path,
            "-Wl,-rpath,@loader_path/../Frameworks",
            "-o", binURL.path
        ]
        try buildBin.run()
        buildBin.waitUntilExit()
        XCTAssertEqual(buildBin.terminationStatus, 0)

        let report = try AppleArtifactsAnalyzer.traceDylibResolution(at: binURL)
        XCTAssertTrue(report.nonExecutionGuarantee)
        XCTAssertTrue(report.rpaths.contains("@loader_path/../Frameworks"))
        XCTAssertGreaterThanOrEqual(report.resolvedCount, 1)
        XCTAssertGreaterThanOrEqual(report.systemCacheCount, 1)
        let helperEntry = report.entries.first(where: { $0.installName == "@rpath/libhelper.dylib" })
        XCTAssertEqual(helperEntry?.status, .resolvedOnDisk)
        XCTAssertEqual(helperEntry?.resolvedPath, dylibURL.standardized.path)
    }

    func testMCPInspectAppleArtifactsAndSecurityGuards() async throws {
        let ipsContent = """
        {"app_name":"MCPApp","bug_type":"309"}
        {"procName":"MCPApp","faultingThread":0,"threads":[{"frames":[{"imageIndex":0,"imageOffset":4096}]}],"usedImages":[{"name":"MCPApp","base":4294967296}]}
        """
        let ipsURL = tempDir.appendingPathComponent("mcp.ips")
        try ipsContent.write(to: ipsURL, atomically: true, encoding: .utf8)

        let target = WorkbenchMCPTarget(
            id: "ips-target",
            name: "mcp.ips",
            binaryURL: ipsURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "artifact"
        )
        let server = WorkbenchMCPServer(targets: [target])

        let okLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_apple_artifacts","arguments":{"target_id":"ips-target","artifact_kind":"auto"}}}"#
        )
        XCTAssertNotNil(okLine)
        XCTAssertTrue(okLine!.contains("\"isError\":false"))
        XCTAssertTrue(okLine!.contains("ips_crash"))
        XCTAssertTrue(okLine!.contains("MCPApp"))

        // Target isolation: path traversal rejected
        let traversalLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"unbin_inspect_apple_artifacts","arguments":{"target_id":"../etc/passwd"}}}"#
        )
        XCTAssertTrue(traversalLine?.contains("TARGET_ISOLATION_VIOLATION") == true)

        // Least privilege: allow_execute rejected
        let execLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"unbin_inspect_apple_artifacts","arguments":{"target_id":"ips-target","allow_execute":true}}}"#
        )
        XCTAssertTrue(execLine?.contains("PERMISSION_DENIED_READ_ONLY") == true)
    }
}
