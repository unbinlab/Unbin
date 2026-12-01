import Foundation
import XCTest
@testable import RevoReverse

final class PluginManifestValidatorTests: XCTestCase {

    func testSemanticVersionParsingAndConstraintMatching() {
        XCTAssertEqual(PluginSemanticVersion(parsing: "1.2.3"), PluginSemanticVersion(1, 2, 3))
        XCTAssertEqual(PluginSemanticVersion(parsing: "0.1.0"), PluginSemanticVersion(0, 1, 0))
        XCTAssertNil(PluginSemanticVersion(parsing: "v1.0.0"))
        XCTAssertNil(PluginSemanticVersion(parsing: "1.0"))
        XCTAssertNil(PluginSemanticVersion(parsing: "01.2.3"))
        XCTAssertNil(PluginSemanticVersion(parsing: "1.2.3-beta"))

        let caretOne = PluginVersionConstraint(parsing: "^1.2.0")!
        XCTAssertTrue(caretOne.matches(PluginSemanticVersion(1, 2, 0)))
        XCTAssertTrue(caretOne.matches(PluginSemanticVersion(1, 9, 4)))
        XCTAssertFalse(caretOne.matches(PluginSemanticVersion(1, 1, 9)))
        XCTAssertFalse(caretOne.matches(PluginSemanticVersion(2, 0, 0)))

        let caretZero = PluginVersionConstraint(parsing: "^0.2.1")!
        XCTAssertTrue(caretZero.matches(PluginSemanticVersion(0, 2, 5)))
        XCTAssertFalse(caretZero.matches(PluginSemanticVersion(0, 3, 0)))

        let tilde = PluginVersionConstraint(parsing: "~1.2.3")!
        XCTAssertTrue(tilde.matches(PluginSemanticVersion(1, 2, 9)))
        XCTAssertFalse(tilde.matches(PluginSemanticVersion(1, 3, 0)))

        let range = PluginVersionConstraint(parsing: ">=1.0.0, <2.0.0")!
        XCTAssertTrue(range.matches(PluginSemanticVersion(1, 0, 0)))
        XCTAssertFalse(range.matches(PluginSemanticVersion(2, 0, 0)))

        // All built-in plugins & bundled skills must parse as strict SemVer
        for descriptor in BackendPluginRegistry.shared.descriptors() {
            XCTAssertNotNil(PluginSemanticVersion(parsing: descriptor.version), "Invalid version on \(descriptor.id)")
        }
    }

    func testSampleReadOnlyManifestAndFaultIsolatedLoader() throws {
        let manifestURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("docs/examples/sample_readonly_plugin.manifest.json")
        let manifestData = try Data(contentsOf: manifestURL)
        let emptyArtifact = Data() // SHA-256 matches e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

        let report = ExternalPluginLoader.loadSafely(
            manifestData: manifestData,
            artifactData: emptyArtifact,
            policy: .defaultPublicReadOnly
        )
        XCTAssertTrue(report.accepted, "Expected sample manifest to pass, errors=\(report.errors)")
        XCTAssertEqual(report.parsedVersion, PluginSemanticVersion(1, 0, 0))
        XCTAssertNil(report.isolatedFault)
        XCTAssertFalse(report.warnings.isEmpty)

        // Tampered artifact bytes fail SHA-256 verification cleanly inside isolated boundary
        let tamperedReport = ExternalPluginLoader.loadSafely(
            manifestData: manifestData,
            artifactData: Data("tampered".utf8),
            policy: .defaultPublicReadOnly
        )
        XCTAssertFalse(tamperedReport.accepted)
        XCTAssertEqual(tamperedReport.isolatedFault, "isolated_plugin_validation_failure")
        XCTAssertTrue(tamperedReport.errors.first?.contains("SHA-256 mismatch") == true)

        // Malformed JSON never throws/crashes the loader
        let badJSON = ExternalPluginLoader.loadSafely(manifestData: Data("{not json".utf8))
        XCTAssertFalse(badJSON.accepted)
        XCTAssertEqual(badJSON.isolatedFault, "isolated_plugin_decode_failure")
    }

    func testFailClosedPermissionsCompatibilityAndSignedProvenancePolicy() throws {
        let baseArtifact = Data("plugin-payload".utf8)
        let digest = PluginProvenanceVerifier.sha256Hex(baseArtifact)

        func makeManifest(
            sdkRange: String = "^1.0.0",
            permissions: [PluginCapabilityPermission] = [.readOnlyBinaryInspect],
            readOnly: Bool = true,
            allowedTools: [String] = [],
            silentEscalation: Bool = false,
            entrypoint: String = "plugins/demo.json",
            sigAlg: String? = "unsigned",
            sigHex: String? = nil
        ) -> ExternalPluginManifest {
            ExternalPluginManifest(
                schemaVersion: ExternalPluginManifest.currentSchema,
                id: "com.example.test-plugin",
                displayName: "Test Plugin",
                version: "1.0.0",
                compatibleUnbinSDKVersionRange: sdkRange,
                minUnbinAppVersion: "0.1.0",
                supportedFormats: [.elf],
                supportedArchitectures: [.x86_64],
                permissions: PluginPermissionManifest(
                    declaredPermissions: permissions,
                    readOnly: readOnly,
                    allowedHostTools: allowedTools,
                    allowsSilentEscalation: silentEscalation
                ),
                provenance: PluginProvenanceMetadata(
                    publisher: "ExampleOrg",
                    sourceURL: "https://example.invalid/plugin",
                    license: "Apache-2.0",
                    artifactRelativePath: "plugins/demo.json",
                    expectedSHA256: digest,
                    signatureAlgorithm: sigAlg,
                    signatureHex: sigHex,
                    trustTier: sigHex == nil ? "unsigned_local" : "verified_publisher"
                ),
                entrypoint: entrypoint
            )
        }

        // 1. Privileged permissions rejected under defaultPublicReadOnly
        for priv in [PluginCapabilityPermission.shellExecution, .networkAccess, .sensitiveProjectAccess] {
            let m = makeManifest(permissions: [.readOnlyBinaryInspect, priv], readOnly: false)
            XCTAssertThrowsError(try PluginProvenanceVerifier.validate(m, artifactData: baseArtifact))
        }

        // 2. readOnly=true contradicting privileged permission rejected
        XCTAssertThrowsError(
            try PluginProvenanceVerifier.validate(
                makeManifest(permissions: [.shellExecution], readOnly: true),
                artifactData: baseArtifact,
                policy: PluginTrustPolicy(
                    currentSDKVersion: PluginSemanticVersion(1, 0, 0),
                    currentAppVersion: PluginSemanticVersion(0, 1, 0),
                    requireSignedProvenance: false,
                    grantedPrivilegedPermissions: [.shellExecution],
                    trustedPublishers: []
                )
            )
        )

        // 3. Silent escalation and path traversal rejected
        XCTAssertThrowsError(try PluginProvenanceVerifier.validate(makeManifest(silentEscalation: true)))
        XCTAssertThrowsError(try PluginProvenanceVerifier.validate(makeManifest(entrypoint: "../escape.sh")))

        // 4. Incompatible SDK version rejected
        XCTAssertThrowsError(try PluginProvenanceVerifier.validate(makeManifest(sdkRange: "^2.0.0")))

        // 5. Strict signed provenance policy rejects unsigned, malformed hex, empty trustedPublishers, and untrusted publisher
        let strictPolicy = PluginTrustPolicy(
            currentSDKVersion: PluginSemanticVersion(1, 0, 0),
            currentAppVersion: PluginSemanticVersion(0, 1, 0),
            requireSignedProvenance: true,
            grantedPrivilegedPermissions: [],
            trustedPublishers: ["ExampleOrg"]
        )
        XCTAssertThrowsError(try PluginProvenanceVerifier.validate(makeManifest(), artifactData: baseArtifact, policy: strictPolicy))
        let oddHex = makeManifest(sigAlg: "ed25519", sigHex: "abc")
        XCTAssertThrowsError(try PluginProvenanceVerifier.validate(oddHex, artifactData: baseArtifact, policy: strictPolicy))
        let badHex = makeManifest(sigAlg: "ed25519", sigHex: "zzzz")
        XCTAssertThrowsError(try PluginProvenanceVerifier.validate(badHex, artifactData: baseArtifact, policy: strictPolicy))

        let emptyAllowlistPolicy = PluginTrustPolicy(
            currentSDKVersion: PluginSemanticVersion(1, 0, 0),
            currentAppVersion: PluginSemanticVersion(0, 1, 0),
            requireSignedProvenance: true,
            grantedPrivilegedPermissions: [],
            trustedPublishers: []
        )
        let signed = makeManifest(sigAlg: "ed25519", sigHex: "deadbeef01020304")
        XCTAssertThrowsError(try PluginProvenanceVerifier.validate(signed, artifactData: baseArtifact, policy: emptyAllowlistPolicy)) { error in
            XCTAssertEqual(error as? PluginValidationError, .untrustedPublisher("ExampleOrg"))
        }
        XCTAssertEqual(
            try PluginProvenanceVerifier.validate(signed, artifactData: baseArtifact, policy: strictPolicy),
            PluginSemanticVersion(1, 0, 0)
        )
    }
}
