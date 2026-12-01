import XCTest
@testable import RevoReverse

final class MacOSMachOEvidenceChainTests: XCTestCase {
    private func compileSignedObjCBinary(in dir: URL) throws -> URL {
        let sourceURL = dir.appendingPathComponent("audit_sample.m")
        let binaryURL = dir.appendingPathComponent("audit_sample")
        let entURL = dir.appendingPathComponent("entitlements.plist")

        let objcSource = """
        #import <Foundation/Foundation.h>

        @protocol AuditVerifiable <NSObject>
        - (NSInteger)evaluateToken:(NSInteger)token;
        @end

        @interface AuditEngine : NSObject <AuditVerifiable>
        - (NSInteger)evaluateToken:(NSInteger)token;
        @end

        @implementation AuditEngine
        - (NSInteger)evaluateToken:(NSInteger)token {
            const char *entKey = "com.example.unbin.test-entitlement";
            return (NSInteger)strlen(entKey) + token;
        }
        @end

        @interface NSString (Diagnostics)
        - (NSInteger)diagnosticMarker;
        @end

        @implementation NSString (Diagnostics)
        - (NSInteger)diagnosticMarker {
            return 42;
        }
        @end

        int main(int argc, const char * argv[]) {
            @autoreleasepool {
                AuditEngine *engine = [[AuditEngine alloc] init];
                return (int)([engine evaluateToken:argc] + [@"ok" diagnosticMarker]);
            }
        }
        """
        try objcSource.write(to: sourceURL, atomically: true, encoding: .utf8)

        let entitlementsPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>com.example.unbin.test-entitlement</key>
            <true/>
            <key>com.apple.security.app-sandbox</key>
            <false/>
        </dict>
        </plist>
        """
        try entitlementsPlist.write(to: entURL, atomically: true, encoding: .utf8)

        let compile = try ProcessRunner.run(
            "/usr/bin/clang",
            ["-arch", "arm64", "-fobjc-arc", "-framework", "Foundation", sourceURL.path, "-o", binaryURL.path],
            timeout: 30
        )
        XCTAssertEqual(compile.status, 0, "clang failed: \(compile.stderr)")

        let sign = try ProcessRunner.run(
            "/usr/bin/codesign",
            ["--force", "--sign", "-", "--entitlements", entURL.path, binaryURL.path],
            timeout: 15
        )
        XCTAssertEqual(sign.status, 0, "codesign failed: \(sign.stderr)")
        return binaryURL
    }

    func testExtractsObjCClassesCategoriesProtocolsLoadCommandsAndEntitlements() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-macho-chain-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let binaryURL = try compileSignedObjCBinary(in: dir)
        let facts = try StaticAnalyzer.inspect(binaryURL)

        XCTAssertTrue(facts.architectures.contains("arm64"))
        XCTAssertTrue(facts.objectiveCClasses.contains("AuditEngine"), "classes=\(facts.objectiveCClasses)")
        XCTAssertTrue(facts.objectiveCProtocols.contains("AuditVerifiable"), "protocols=\(facts.objectiveCProtocols)")
        XCTAssertTrue(
            facts.objectiveCCategories.contains { $0.contains("Diagnostics") },
            "categories=\(facts.objectiveCCategories)"
        )
        XCTAssertTrue(facts.objectiveCSelectors.contains("evaluateToken:"), "selectors=\(facts.objectiveCSelectors)")
        XCTAssertTrue(
            facts.objectiveCMethods.contains { $0.selector == "evaluateToken:" },
            "methods=\(facts.objectiveCMethods)"
        )
        XCTAssertTrue(
            facts.loadCommands.contains { $0.hasPrefix("LC_SEGMENT_64") },
            "loadCommands=\(facts.loadCommands)"
        )
        XCTAssertTrue(
            facts.loadCommands.contains { $0.hasPrefix("LC_CODE_SIGNATURE") },
            "loadCommands=\(facts.loadCommands)"
        )
        XCTAssertEqual(facts.entitlements["com.example.unbin.test-entitlement"], "true")
        XCTAssertEqual(facts.entitlements["com.apple.security.app-sandbox"], "false")
    }

    func testStrippedMachOStillRecoversObjCMetadataAndCorrelatesToGhidraFunctions() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("unbin-macho-stripped-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let signedURL = try compileSignedObjCBinary(in: dir)
        let strippedURL = dir.appendingPathComponent("audit_sample_stripped")
        try FileManager.default.copyItem(at: signedURL, to: strippedURL)

        let strip = try ProcessRunner.run("/usr/bin/strip", [strippedURL.path], timeout: 15)
        XCTAssertEqual(strip.status, 0, "strip failed: \(strip.stderr)")

        // Re-sign stripped binary with entitlements so codesign metadata remains valid
        let entURL = dir.appendingPathComponent("entitlements.plist")
        let sign = try ProcessRunner.run(
            "/usr/bin/codesign",
            ["--force", "--sign", "-", "--entitlements", entURL.path, strippedURL.path],
            timeout: 15
        )
        XCTAssertEqual(sign.status, 0, "codesign stripped failed: \(sign.stderr)")

        let facts = try StaticAnalyzer.inspect(strippedURL)
        XCTAssertTrue(facts.objectiveCClasses.contains("AuditEngine"), "stripped classes=\(facts.objectiveCClasses)")
        XCTAssertTrue(facts.objectiveCProtocols.contains("AuditVerifiable"), "stripped protocols=\(facts.objectiveCProtocols)")
        let evalMethod = try XCTUnwrap(facts.objectiveCMethods.first { $0.selector == "evaluateToken:" })

        // Build a matching GhidraResult using the real extracted entry address & relative offset
        let ghidraFn = GhidraFunction(
            name: "FUN_\(evalMethod.preferredAddress.replacingOccurrences(of: "0x", with: ""))",
            entryAddress: evalMethod.preferredAddress,
            imageRelativeOffset: evalMethod.imageRelativeOffset ?? "",
            signature: "long FUN(void)",
            bodyBytes: 64,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "long FUN(void) { return strlen(\"com.example.unbin.test-entitlement\"); }"
        )
        let ghidraString = GhidraStringReference(
            address: "0x100003f00",
            imageRelativeOffset: "0x3F00",
            value: "com.example.unbin.test-entitlement",
            referencingFunctions: [evalMethod.preferredAddress]
        )
        let analysis = GhidraResult(
            schemaVersion: 2,
            program: strippedURL.lastPathComponent,
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [ghidraFn],
            sha256: facts.sha256,
            strings: [ghidraString]
        )

        let report = WorkbenchQueryService.correlateMachOEvidence(facts: facts, analysis: analysis)
        XCTAssertEqual(report.evidenceLevel, EvidenceKind.derived)
        let targetAddr = evalMethod.preferredAddress
        let hasObjCLink = report.links.contains { (link: WorkbenchMachOEvidenceLink) -> Bool in
            link.kind == "objc_method" && link.label.contains("evaluateToken:") && link.matchedFunctionAddress == targetAddr
        }
        XCTAssertTrue(hasObjCLink, "links=\(report.links)")
        let hasEntitlementLink = report.links.contains { (link: WorkbenchMachOEvidenceLink) -> Bool in
            link.kind == "entitlement" && link.label == "com.example.unbin.test-entitlement" && link.matchedFunctionAddress == targetAddr
        }
        XCTAssertTrue(hasEntitlementLink, "links=\(report.links)")
    }
}
