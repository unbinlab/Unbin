import CryptoKit
import Foundation

// MARK: - Plugin SemVer, Permissions, Provenance & Fault-Isolated Loader (M11 §8.4)

struct PluginSemanticVersion: Comparable, Codable, Equatable, Hashable, CustomStringConvertible, Sendable {
    let major: Int
    let minor: Int
    let patch: Int

    init(_ major: Int, _ minor: Int, _ patch: Int) {
        self.major = max(0, major)
        self.minor = max(0, minor)
        self.patch = max(0, patch)
    }

    init?(parsing raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        var nums: [Int] = []
        nums.reserveCapacity(3)
        for part in parts {
            guard !part.isEmpty, part.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
            if part.count > 1 && part.first == "0" { return nil }
            guard let val = Int(part), val >= 0 else { return nil }
            nums.append(val)
        }
        self.major = nums[0]
        self.minor = nums[1]
        self.patch = nums[2]
    }

    var description: String { "\(major).\(minor).\(patch)" }

    static func < (lhs: PluginSemanticVersion, rhs: PluginSemanticVersion) -> Bool {
        if lhs.major != rhs.major { return lhs.major < rhs.major }
        if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
        return lhs.patch < rhs.patch
    }
}

struct PluginVersionConstraint: Equatable, Sendable {
    enum Operator: Equatable, Sendable {
        case equal(PluginSemanticVersion)
        case greaterThan(PluginSemanticVersion)
        case greaterThanOrEqual(PluginSemanticVersion)
        case lessThan(PluginSemanticVersion)
        case lessThanOrEqual(PluginSemanticVersion)
    }

    let clauses: [Operator]
    let rawExpression: String

    init?(parsing raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        self.rawExpression = trimmed

        if trimmed.hasPrefix("^") {
            guard let base = PluginSemanticVersion(parsing: String(trimmed.dropFirst())) else { return nil }
            let upper: PluginSemanticVersion
            if base.major > 0 {
                upper = PluginSemanticVersion(base.major + 1, 0, 0)
            } else if base.minor > 0 {
                upper = PluginSemanticVersion(0, base.minor + 1, 0)
            } else {
                upper = PluginSemanticVersion(0, 0, base.patch + 1)
            }
            self.clauses = [.greaterThanOrEqual(base), .lessThan(upper)]
            return
        }

        if trimmed.hasPrefix("~") {
            guard let base = PluginSemanticVersion(parsing: String(trimmed.dropFirst())) else { return nil }
            let upper = PluginSemanticVersion(base.major, base.minor + 1, 0)
            self.clauses = [.greaterThanOrEqual(base), .lessThan(upper)]
            return
        }

        let tokens = trimmed
            .replacingOccurrences(of: ",", with: " ")
            .split(whereSeparator: { $0.isWhitespace })
            .map(String.init)
        guard !tokens.isEmpty else { return nil }

        var parsedClauses: [Operator] = []
        for token in tokens {
            if token.hasPrefix(">="), let v = PluginSemanticVersion(parsing: String(token.dropFirst(2))) {
                parsedClauses.append(.greaterThanOrEqual(v))
            } else if token.hasPrefix("<="), let v = PluginSemanticVersion(parsing: String(token.dropFirst(2))) {
                parsedClauses.append(.lessThanOrEqual(v))
            } else if token.hasPrefix(">"), let v = PluginSemanticVersion(parsing: String(token.dropFirst(1))) {
                parsedClauses.append(.greaterThan(v))
            } else if token.hasPrefix("<"), let v = PluginSemanticVersion(parsing: String(token.dropFirst(1))) {
                parsedClauses.append(.lessThan(v))
            } else if token.hasPrefix("="), let v = PluginSemanticVersion(parsing: String(token.dropFirst(1))) {
                parsedClauses.append(.equal(v))
            } else if let v = PluginSemanticVersion(parsing: token) {
                parsedClauses.append(.equal(v))
            } else {
                return nil
            }
        }
        self.clauses = parsedClauses
    }

    func matches(_ version: PluginSemanticVersion) -> Bool {
        clauses.allSatisfy { op in
            switch op {
            case .equal(let target): return version == target
            case .greaterThan(let target): return version > target
            case .greaterThanOrEqual(let target): return version >= target
            case .lessThan(let target): return version < target
            case .lessThanOrEqual(let target): return version <= target
            }
        }
    }
}

enum PluginCapabilityPermission: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case readOnlyBinaryInspect = "read_only_binary_inspect"
    case readOnlyMetadataEmit = "read_only_metadata_emit"
    case shellExecution = "shell_execution"
    case networkAccess = "network_access"
    case sensitiveProjectAccess = "sensitive_project_access"

    var isPrivileged: Bool {
        switch self {
        case .readOnlyBinaryInspect, .readOnlyMetadataEmit:
            return false
        case .shellExecution, .networkAccess, .sensitiveProjectAccess:
            return true
        }
    }
}

struct PluginPermissionManifest: Codable, Equatable, Sendable {
    var declaredPermissions: [PluginCapabilityPermission]
    var readOnly: Bool
    var allowedHostTools: [String]
    var allowsSilentEscalation: Bool

    enum CodingKeys: String, CodingKey {
        case declaredPermissions = "declared_permissions"
        case readOnly = "read_only"
        case allowedHostTools = "allowed_host_tools"
        case allowsSilentEscalation = "allows_silent_escalation"
    }
}

struct PluginProvenanceMetadata: Codable, Equatable, Sendable {
    var publisher: String
    var sourceURL: String
    var license: String
    var artifactRelativePath: String?
    var expectedSHA256: String
    var signatureAlgorithm: String?
    var signatureHex: String?
    var trustTier: String

    enum CodingKeys: String, CodingKey {
        case publisher
        case sourceURL = "source_url"
        case license
        case artifactRelativePath = "artifact_relative_path"
        case expectedSHA256 = "expected_sha256"
        case signatureAlgorithm = "signature_algorithm"
        case signatureHex = "signature_hex"
        case trustTier = "trust_tier"
    }
}

struct ExternalPluginManifest: Codable, Equatable, Sendable {
    static let currentSchema = "unbin.plugin-manifest.v1"

    var schemaVersion: String
    var id: String
    var displayName: String
    var version: String
    var compatibleUnbinSDKVersionRange: String
    var minUnbinAppVersion: String
    var supportedFormats: [TargetBinaryFormat]
    var supportedArchitectures: [TargetArchitecture]
    var permissions: PluginPermissionManifest
    var provenance: PluginProvenanceMetadata
    var entrypoint: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case id
        case displayName = "display_name"
        case version
        case compatibleUnbinSDKVersionRange = "compatible_unbin_sdk_version_range"
        case minUnbinAppVersion = "min_unbin_app_version"
        case supportedFormats = "supported_formats"
        case supportedArchitectures = "supported_architectures"
        case permissions
        case provenance
        case entrypoint
    }
}

struct PluginTrustPolicy: Equatable, Sendable {
    var currentSDKVersion: PluginSemanticVersion
    var currentAppVersion: PluginSemanticVersion
    /// In v0.1, requires non-empty even-length hex `signature_hex` (with `signature_algorithm` != "unsigned")
    /// and a non-empty `trustedPublishers` allowlist; full asymmetric cryptographic verification over artifact
    /// digests is deferred post-v0.1 pending public-key distribution.
    var requireSignedProvenance: Bool
    var grantedPrivilegedPermissions: Set<PluginCapabilityPermission>
    var trustedPublishers: Set<String>

    static let defaultPublicReadOnly = PluginTrustPolicy(
        currentSDKVersion: PluginSemanticVersion(1, 0, 0),
        currentAppVersion: PluginSemanticVersion(0, 1, 0),
        requireSignedProvenance: false,
        grantedPrivilegedPermissions: [],
        trustedPublishers: []
    )
}

enum PluginValidationError: LocalizedError, Equatable, Sendable {
    case unsupportedSchema(String)
    case invalidManifestField(String)
    case invalidSemanticVersion(field: String, value: String)
    case incompatibleSDKVersion(required: String, current: String)
    case incompatibleAppVersion(minimum: String, current: String)
    case silentEscalationForbidden
    case readOnlyContradictsPrivilegedPermission(PluginCapabilityPermission)
    case unauthorizedPrivilegedPermission(PluginCapabilityPermission)
    case unsafeRelativePath(String)
    case invalidSHA256Format(String)
    case sha256Mismatch(expected: String, actual: String)
    case signatureRequired
    case untrustedPublisher(String)

    var errorDescription: String? {
        switch self {
        case .unsupportedSchema(let s): return "Unsupported plugin manifest schema: \(s)"
        case .invalidManifestField(let f): return "Invalid or missing plugin manifest field: \(f)"
        case .invalidSemanticVersion(let f, let v): return "Invalid semantic version for \(f): '\(v)'"
        case .incompatibleSDKVersion(let r, let c): return "Plugin requires SDK \(r), current SDK is \(c)."
        case .incompatibleAppVersion(let m, let c): return "Plugin requires Unbin >= \(m), current app is \(c)."
        case .silentEscalationForbidden: return "Plugin manifests cannot enable allows_silent_escalation."
        case .readOnlyContradictsPrivilegedPermission(let p): return "read_only plugin cannot request privileged permission '\(p.rawValue)'."
        case .unauthorizedPrivilegedPermission(let p): return "Privileged permission '\(p.rawValue)' is denied by default trust policy."
        case .unsafeRelativePath(let p): return "Unsafe relative path in plugin manifest: '\(p)'"
        case .invalidSHA256Format(let h): return "Invalid SHA-256 digest format: '\(h)'"
        case .sha256Mismatch(let e, let a): return "Plugin artifact SHA-256 mismatch (expected \(e), got \(a))."
        case .signatureRequired: return "Signed plugin provenance is required by active trust policy."
        case .untrustedPublisher(let p): return "Plugin publisher '\(p)' is not in trusted publishers."
        }
    }
}

struct PluginValidationReport: Equatable, Sendable {
    var accepted: Bool
    var manifest: ExternalPluginManifest?
    var parsedVersion: PluginSemanticVersion?
    var errors: [String]
    var warnings: [String]
    var isolatedFault: String?
}

enum PluginProvenanceVerifier {
    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func isValidSHA256Hex(_ value: String) -> Bool {
        let lower = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lower.count == 64 && lower.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
    }

    static func isSafeRelativePath(_ path: String) -> Bool {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("/"), !trimmed.contains("\\"), !trimmed.contains("\0") else {
            return false
        }
        let components = trimmed.split(separator: "/").map(String.init)
        return !components.contains("..") && !components.contains(".")
    }

    static func validate(
        _ manifest: ExternalPluginManifest,
        artifactData: Data? = nil,
        policy: PluginTrustPolicy = .defaultPublicReadOnly
    ) throws -> PluginSemanticVersion {
        guard manifest.schemaVersion == ExternalPluginManifest.currentSchema else {
            throw PluginValidationError.unsupportedSchema(manifest.schemaVersion)
        }
        guard !manifest.id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PluginValidationError.invalidManifestField("id")
        }
        guard !manifest.displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PluginValidationError.invalidManifestField("display_name")
        }
        guard !manifest.provenance.license.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PluginValidationError.invalidManifestField("provenance.license")
        }
        guard !manifest.provenance.publisher.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PluginValidationError.invalidManifestField("provenance.publisher")
        }
        guard isSafeRelativePath(manifest.entrypoint) else {
            throw PluginValidationError.unsafeRelativePath(manifest.entrypoint)
        }
        if let rel = manifest.provenance.artifactRelativePath, !isSafeRelativePath(rel) {
            throw PluginValidationError.unsafeRelativePath(rel)
        }

        guard let version = PluginSemanticVersion(parsing: manifest.version) else {
            throw PluginValidationError.invalidSemanticVersion(field: "version", value: manifest.version)
        }
        guard let sdkConstraint = PluginVersionConstraint(parsing: manifest.compatibleUnbinSDKVersionRange) else {
            throw PluginValidationError.invalidSemanticVersion(
                field: "compatible_unbin_sdk_version_range",
                value: manifest.compatibleUnbinSDKVersionRange
            )
        }
        guard sdkConstraint.matches(policy.currentSDKVersion) else {
            throw PluginValidationError.incompatibleSDKVersion(
                required: manifest.compatibleUnbinSDKVersionRange,
                current: policy.currentSDKVersion.description
            )
        }
        guard let minApp = PluginSemanticVersion(parsing: manifest.minUnbinAppVersion) else {
            throw PluginValidationError.invalidSemanticVersion(
                field: "min_unbin_app_version",
                value: manifest.minUnbinAppVersion
            )
        }
        guard policy.currentAppVersion >= minApp else {
            throw PluginValidationError.incompatibleAppVersion(
                minimum: minApp.description,
                current: policy.currentAppVersion.description
            )
        }

        // Fail-closed permission checks
        guard !manifest.permissions.allowsSilentEscalation else {
            throw PluginValidationError.silentEscalationForbidden
        }
        guard !manifest.permissions.declaredPermissions.isEmpty else {
            throw PluginValidationError.invalidManifestField("permissions.declared_permissions")
        }
        for perm in manifest.permissions.declaredPermissions where perm.isPrivileged {
            if manifest.permissions.readOnly {
                throw PluginValidationError.readOnlyContradictsPrivilegedPermission(perm)
            }
            if !policy.grantedPrivilegedPermissions.contains(perm) {
                throw PluginValidationError.unauthorizedPrivilegedPermission(perm)
            }
        }
        if manifest.permissions.readOnly && !manifest.permissions.allowedHostTools.isEmpty {
            throw PluginValidationError.unauthorizedPrivilegedPermission(.shellExecution)
        }

        // Provenance SHA-256 & signature policy checks
        let expectedSHA = manifest.provenance.expectedSHA256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isValidSHA256Hex(expectedSHA) else {
            throw PluginValidationError.invalidSHA256Format(manifest.provenance.expectedSHA256)
        }
        if let artifactData {
            let actualSHA = sha256Hex(artifactData)
            guard actualSHA == expectedSHA else {
                throw PluginValidationError.sha256Mismatch(expected: expectedSHA, actual: actualSHA)
            }
        }

        if policy.requireSignedProvenance {
            let sig = manifest.provenance.signatureHex?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let alg = manifest.provenance.signatureAlgorithm?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            guard !sig.isEmpty, alg != "unsigned", !alg.isEmpty,
                  sig.count.isMultiple(of: 2),
                  sig.allSatisfy({ ("0"..."9").contains($0) || ("a"..."f").contains($0) || ("A"..."F").contains($0) }) else {
                throw PluginValidationError.signatureRequired
            }
            guard !policy.trustedPublishers.isEmpty,
                  policy.trustedPublishers.contains(manifest.provenance.publisher) else {
                throw PluginValidationError.untrustedPublisher(manifest.provenance.publisher)
            }
        }
        return version
    }
}

enum ExternalPluginLoader {
    /// Decodes and validates an external plugin manifest inside an isolated error boundary
    /// so malformed JSON, incompatible SemVer, permission escalation, or tampered artifacts
    /// fail closed without crashing the host workbench.
    static func loadSafely(
        manifestData: Data,
        artifactData: Data? = nil,
        policy: PluginTrustPolicy = .defaultPublicReadOnly
    ) -> PluginValidationReport {
        do {
            let manifest = try JSONDecoder().decode(ExternalPluginManifest.self, from: manifestData)
            let version = try PluginProvenanceVerifier.validate(
                manifest,
                artifactData: artifactData,
                policy: policy
            )
            var warnings: [String] = []
            if (manifest.provenance.signatureAlgorithm ?? "unsigned").lowercased() == "unsigned" {
                warnings.append("Plugin provenance is SHA-256 verified but unsigned (trust_tier=\(manifest.provenance.trustTier)).")
            }
            return PluginValidationReport(
                accepted: true,
                manifest: manifest,
                parsedVersion: version,
                errors: [],
                warnings: warnings,
                isolatedFault: nil
            )
        } catch let validationError as PluginValidationError {
            return PluginValidationReport(
                accepted: false,
                manifest: nil,
                parsedVersion: nil,
                errors: [validationError.localizedDescription],
                warnings: [],
                isolatedFault: "isolated_plugin_validation_failure"
            )
        } catch {
            return PluginValidationReport(
                accepted: false,
                manifest: nil,
                parsedVersion: nil,
                errors: ["Malformed plugin manifest: \(error.localizedDescription)"],
                warnings: [],
                isolatedFault: "isolated_plugin_decode_failure"
            )
        }
    }
}
