import Foundation
import XCTest
@testable import RevoReverse

final class ObjCClosedLoopTests: XCTestCase {
    private func makeTempDir(_ prefix: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func ownedFoundationObjCSource() -> String {
        """
        #import <Foundation/Foundation.h>

        @protocol Computable <NSObject>
        - (NSInteger)computeValue:(NSInteger)x;
        @end

        @interface MathBox : NSObject <Computable>
        - (NSInteger)add:(NSInteger)a to:(NSInteger)b;
        - (NSString *)formatTag:(NSInteger)value;
        @end

        @implementation MathBox
        - (NSInteger)computeValue:(NSInteger)x {
            return x * 3 + 7;
        }
        - (NSInteger)add:(NSInteger)a to:(NSInteger)b {
            return a + b;
        }
        - (NSString *)formatTag:(NSInteger)value {
            return [NSString stringWithFormat:@"tag-%ld", (long)value];
        }
        @end

        @interface NSString (UnbinExtra)
        - (NSString *)unbinTagged;
        @end

        @implementation NSString (UnbinExtra)
        - (NSString *)unbinTagged {
            return [self stringByAppendingString:@"-ok"];
        }
        @end

        int main(int argc, const char * argv[]) {
            (void)argc;
            (void)argv;
            @autoreleasepool {
                MathBox *box = [[MathBox alloc] init];
                NSInteger sum = [box add:10 to:20];
                NSInteger comp = [box computeValue:sum];
                NSString *tag = [[box formatTag:comp] unbinTagged];
                printf("%s\\n", [tag UTF8String]);
            }
            return 0;
        }
        """
    }

    private func compileObjCFixture(in scratch: URL) throws -> (unstripped: URL, stripped: URL) {
        let srcURL = scratch.appendingPathComponent("objc_fixture.m")
        try ownedFoundationObjCSource().write(to: srcURL, atomically: true, encoding: .utf8)

        let unstripped = scratch.appendingPathComponent("objc_fixture")
        let compile = try ProcessRunner.run(
            "/usr/bin/clang",
            ["-arch", "arm64", "-fobjc-arc", "-framework", "Foundation", "-O1", srcURL.path, "-o", unstripped.path],
            timeout: 30
        )
        XCTAssertEqual(compile.status, 0, "clang ObjC fixture compile failed: \(compile.stderr)")

        let stripped = scratch.appendingPathComponent("objc_fixture_stripped")
        try FileManager.default.copyItem(at: unstripped, to: stripped)
        let stripRes = try ProcessRunner.run("/usr/bin/strip", [stripped.path], timeout: 15)
        XCTAssertEqual(stripRes.status, 0, "strip failed: \(stripRes.stderr)")
        return (unstripped, stripped)
    }

    func testObjCFoundationCLIClosedLoopUnstrippedAndStripped() throws {
        let scratch = try makeTempDir("UnbinObjCClosedLoop")
        defer { try? FileManager.default.removeItem(at: scratch) }

        let (unstripped, stripped) = try compileObjCFixture(in: scratch)

        for (label, binaryURL) in [("unstripped", unstripped), ("stripped", stripped)] {
            let facts = try StaticAnalyzer.inspect(binaryURL)
            XCTAssertTrue(facts.objectiveCClasses.contains("MathBox"), "\(label): missing MathBox class")
            XCTAssertTrue(facts.objectiveCProtocols.contains("Computable"), "\(label): missing Computable protocol")
            XCTAssertTrue(facts.objectiveCCategories.contains("NSString(UnbinExtra)"), "\(label): missing category")
            XCTAssertTrue(ObjCCandidateProjectGenerator.isPureObjCTarget(url: binaryURL, facts: facts))

            let outDir = scratch.appendingPathComponent("ObjCOut_\(label)", isDirectory: true)
            let result = try ObjCCandidateProjectGenerator.generate(
                projectName: "ObjCFixture_\(label)",
                targetURL: binaryURL,
                outputDirectory: outDir,
                facts: facts,
                runBuildCheck: true,
                executionAuthorized: true,
                behaviorTestSpecs: [BehaviorTestSpec(arguments: [])]
            )
            XCTAssertTrue(result.buildPassed, "\(label) ObjC build failed:\n\(result.buildOutput)")
            XCTAssertEqual(result.buildVerdict, "clang_objc_arc_passed")
            XCTAssertEqual(result.linkedFrameworks, ["Foundation"])
            XCTAssertEqual(result.behaviorCases.count, 1)
            XCTAssertEqual(result.behaviorCases[0].rebuiltExitCode, 0)

            let header = try String(contentsOf: result.headerURL, encoding: .utf8)
            XCTAssertTrue(header.contains("@protocol Computable"))
            XCTAssertTrue(header.contains("@interface MathBox : NSObject"))
            XCTAssertTrue(header.contains("@interface NSString (UnbinExtra)"))
            XCTAssertTrue(header.contains("- (id)add:(id)arg0 to:(id)arg1;"))

            let impl = try String(contentsOf: result.implementationURL, encoding: .utf8)
            XCTAssertTrue(impl.contains("@implementation MathBox"))
            XCTAssertTrue(impl.contains("@implementation NSString (UnbinExtra)"))

            let makefile = try String(contentsOf: result.makefileURL, encoding: .utf8)
            XCTAssertTrue(makefile.contains("-fobjc-arc"))
            XCTAssertTrue(makefile.contains("-framework Foundation"))
            XCTAssertFalse(makefile.contains("-framework AppKit"))

            let zipURL = scratch.appendingPathComponent("objc-\(label)-sourcecode.zip")
            let packaged = try MultiLanguageSourceZipPackager.package(
                targetURL: binaryURL,
                outputZipURL: zipURL,
                runNonExecutingChecks: true
            )
            XCTAssertEqual(packaged.manifest.primaryLanguage, "Objective-C")
            XCTAssertEqual(packaged.manifest.buildEnvironment.buildCheckVerdict, "clang_objc_arc_passed")
            XCTAssertFalse(packaged.manifest.originalBinaryIncluded)
            XCTAssertTrue(packaged.manifest.files.contains { $0.path == "src/objc_recovered.m" })
            XCTAssertTrue(packaged.manifest.files.contains { $0.path == "Makefile" })
        }
    }

    func testObjCGhidraCorrelatedClosedLoopUnstrippedAndStripped() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run Ghidra ObjC correlation closed-loop tests.")
        }
        let scratch = try makeTempDir("UnbinObjCGhidra")
        defer { try? FileManager.default.removeItem(at: scratch) }

        let (unstripped, stripped) = try compileObjCFixture(in: scratch)

        for (label, binaryURL) in [("unstripped", unstripped), ("stripped", stripped)] {
            let facts = try StaticAnalyzer.inspect(binaryURL)
            let ghidraDir = scratch.appendingPathComponent("ghidra_\(label)", isDirectory: true)
            let ghidra = try GhidraAdapter.analyze(binaryURL, outputDirectory: ghidraDir, functionLimit: 500)

            let outDir = scratch.appendingPathComponent("ObjCGhidraProject_\(label)", isDirectory: true)
            let result = try ObjCCandidateProjectGenerator.generate(
                projectName: "ObjCGhidra_\(label)",
                targetURL: binaryURL,
                outputDirectory: outDir,
                facts: facts,
                ghidraResult: ghidra,
                runBuildCheck: true
            )
            XCTAssertTrue(result.buildPassed, "\(label) Ghidra ObjC build failed:\n\(result.buildOutput)")
            XCTAssertGreaterThan(result.correlatedLinksCount, 0, "\(label) expected correlated ObjC IMP links")
            XCTAssertGreaterThan(result.manifest.correlatedIMPsCount, 0, "\(label) expected correlated IMPs in manifest")

            let impl = try String(contentsOf: result.implementationURL, encoding: .utf8)
            XCTAssertTrue(impl.contains("Correlated Ghidra IMP:"), "\(label) missing Ghidra provenance in objc_recovered.m")
            XCTAssertTrue(impl.contains("@ 0x"), "\(label) missing address provenance")
        }
    }

    func testPureObjCMacOSAppBundleRoutesToObjCNotSwift() throws {
        let scratch = try makeTempDir("UnbinPureObjCApp")
        defer { try? FileManager.default.removeItem(at: scratch) }

        let appURL = scratch.appendingPathComponent("PureObjCApp.app", isDirectory: true)
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)

        let infoPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
        <key>CFBundleName</key><string>PureObjCApp</string>
        <key>CFBundleIdentifier</key><string>com.unbin.test.PureObjCApp</string>
        <key>CFBundleExecutable</key><string>PureObjCApp</string>
        <key>CFBundlePackageType</key><string>APPL</string>
        <key>CFBundleShortVersionString</key><string>1.0</string>
        </dict></plist>
        """
        try infoPlist.write(
            to: appURL.appendingPathComponent("Contents/Info.plist"),
            atomically: true,
            encoding: .utf8
        )

        let srcURL = scratch.appendingPathComponent("PureObjCApp.m")
        try ownedFoundationObjCSource().write(to: srcURL, atomically: true, encoding: .utf8)
        let execURL = macOSDir.appendingPathComponent("PureObjCApp")
        let compile = try ProcessRunner.run(
            "/usr/bin/clang",
            ["-arch", "arm64", "-fobjc-arc", "-framework", "Foundation", "-O1", srcURL.path, "-o", execURL.path],
            timeout: 30
        )
        XCTAssertEqual(compile.status, 0, compile.stderr)
        XCTAssertFalse(SwiftMetadataAnalyzer.hasSwiftMetadata(at: appURL))

        let zipURL = scratch.appendingPathComponent("PureObjCApp-sourcecode.zip")
        let packaged = try MultiLanguageSourceZipPackager.package(
            targetURL: appURL,
            outputZipURL: zipURL,
            runNonExecutingChecks: true
        )
        XCTAssertEqual(packaged.manifest.targetFormat, TargetBinaryFormat.macOSAppBundle.rawValue)
        XCTAssertEqual(packaged.manifest.primaryLanguage, "Objective-C")
        XCTAssertEqual(packaged.manifest.buildEnvironment.buildCheckVerdict, "clang_objc_arc_passed")
        XCTAssertTrue(packaged.manifest.files.contains { $0.path == "src/objc_recovered.m" })
        XCTAssertTrue(packaged.manifest.files.contains { $0.path == "Makefile" })
        XCTAssertFalse(packaged.manifest.files.contains { $0.path.hasSuffix("AppEntry.swift") })
        XCTAssertFalse(packaged.manifest.files.contains { $0.path == "Package.swift" })
    }

    func testObjCAppKitLinkingAndDerivedStubHonesty() throws {
        let scratch = try makeTempDir("UnbinObjCAppKit")
        defer { try? FileManager.default.removeItem(at: scratch) }

        let dummyBinary = scratch.appendingPathComponent("dummy_appkit_bin")
        try Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: dummyBinary)

        let facts = FileFacts(
            name: "AppKitSample",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: "com.unbin.test.appkit",
            architectures: ["arm64"],
            bytes: 4096,
            sha256: "deadbeef",
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: [
                "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation",
                "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"
            ],
            resources: [],
            symbols: [],
            objectiveCClasses: ["PanelCoordinator"],
            objectiveCSelectors: ["showPanel:"],
            objectiveCMethods: [
                ObjectiveCMethod(
                    className: "PanelCoordinator",
                    selector: "showPanel:",
                    preferredAddress: "0x100004000",
                    imageRelativeOffset: "0x4000"
                ),
                ObjectiveCMethod(
                    className: "NSWindowControllerCustom",
                    selector: "windowDidLoad",
                    preferredAddress: "0x100004040",
                    imageRelativeOffset: "0x4040"
                )
            ],
            objectiveCCategories: [],
            objectiveCProtocols: [],
            swiftTypes: [],
            loadCommands: [],
            entitlements: [:],
            infoPlistSummary: [:],
            warnings: []
        )

        let outDir = scratch.appendingPathComponent("AppKitProject", isDirectory: true)
        let result = try ObjCCandidateProjectGenerator.generate(
            projectName: "AppKitSample",
            targetURL: dummyBinary,
            outputDirectory: outDir,
            facts: facts,
            ghidraResult: nil,
            runBuildCheck: true
        )
        XCTAssertTrue(result.buildPassed, result.buildOutput)
        XCTAssertEqual(result.linkedFrameworks, ["Foundation", "AppKit"])
        XCTAssertEqual(result.derivedStubMethodCount, 2)

        let makefile = try String(contentsOf: result.makefileURL, encoding: .utf8)
        XCTAssertTrue(makefile.contains("-framework AppKit"))
        let impl = try String(contentsOf: result.implementationURL, encoding: .utf8)
        XCTAssertTrue(impl.contains("Derived stub @ 0x100004000"))
        XCTAssertTrue(impl.contains("AppKit/UIKit IMP stub"))
    }
}
