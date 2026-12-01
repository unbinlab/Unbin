import Foundation
import CryptoKit

extension SourceProjectGenerator {
    static func exportStandaloneZIP(projectDirectory: URL, outputZIP: URL) throws -> (sha256: String, bytes: Int64) {
        let fm = FileManager.default
        let staging = fm.temporaryDirectory.appendingPathComponent("UnbinRecoveredZIP-\(UUID().uuidString)", isDirectory: true)
        let stagedProject = staging.appendingPathComponent("RecoveredProject", isDirectory: true)
        defer { try? fm.removeItem(at: staging) }
        try fm.createDirectory(at: staging, withIntermediateDirectories: true)
        try fm.copyItem(at: projectDirectory, to: stagedProject)
        // Never ship compiled build artifacts inside the source ZIP; recipient rebuilds from source!
        let buildDir = stagedProject.appendingPathComponent("build", isDirectory: true)
        if fm.fileExists(atPath: buildDir.path) {
            try fm.removeItem(at: buildDir)
        }

        let stagedZIP = staging.appendingPathComponent("RecoveredProject.zip")
        let packed = try ProcessRunner.run("/usr/bin/ditto",
            ["-c", "-k", "--norsrc", "--noextattr", "--noqtn", "--noacl", "--keepParent", stagedProject.path, stagedZIP.path],
            timeout: 60)
        guard packed.status == 0 else {
            throw NSError(domain: "unbin.SourceProjectGenerator", code: Int(packed.status),
                          userInfo: [NSLocalizedDescriptionKey: "Failed to package standalone source ZIP: \(packed.stderr)"])
        }
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", stagedZIP.path], timeout: 30)
        guard integrity.status == 0 else {
            throw NSError(domain: "unbin.SourceProjectGenerator", code: Int(integrity.status),
                          userInfo: [NSLocalizedDescriptionKey: "Standalone source ZIP failed unzip -t integrity check"])
        }
        try fm.createDirectory(at: outputZIP.deletingLastPathComponent(), withIntermediateDirectories: true)
        if fm.fileExists(atPath: outputZIP.path) {
            _ = try fm.replaceItemAt(outputZIP, withItemAt: stagedZIP)
        } else {
            try fm.moveItem(at: stagedZIP, to: outputZIP)
        }
        let data = try Data(contentsOf: outputZIP, options: [.mappedIfSafe])
        let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        return (sha256: hash, bytes: Int64(data.count))
    }

    /// Computes a deterministic SHA-256 manifest of all standalone source/build/test files
    /// under `rootDirectory`, excluding compiled `build/` artifacts and `reconstruction.json`.
    static func computeSourceFileDigests(in rootDirectory: URL) -> [String: String] {
        let fm = FileManager.default
        let resolvedRoot = rootDirectory.resolvingSymlinksInPath()
        let rootPrefix = resolvedRoot.path.hasSuffix("/") ? resolvedRoot.path : resolvedRoot.path + "/"
        guard let enumerator = fm.enumerator(
            at: resolvedRoot,
            includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return [:]
        }
        var digests: [String: String] = [:]
        for case let fileURL as URL in enumerator {
            let resolvedPath = fileURL.resolvingSymlinksInPath().path
            guard resolvedPath.hasPrefix(rootPrefix) else { continue }
            let relPath = String(resolvedPath.dropFirst(rootPrefix.count))
            if relPath == "build" || relPath.hasPrefix("build/") {
                enumerator.skipDescendants()
                continue
            }
            if relPath == "reconstruction.json" {
                continue
            }
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: resolvedPath, isDirectory: &isDir), !isDir.boolValue else {
                continue
            }
            if let data = try? Data(contentsOf: fileURL, options: [.mappedIfSafe]) {
                digests[relPath] = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            }
        }
        return digests
    }

    /// Computes a canonical SHA-256 over the bounded behavioral comparison cases.
    static func computeBehaviorCasesDigest(_ cases: [BehaviorComparisonCase]) -> String? {
        guard !cases.isEmpty else { return nil }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(cases) else { return nil }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// End-to-end cryptographic provenance verifier linking:
    /// Ghidra `functions.json` -> standalone source files -> behavior cases ->
    /// `reconstruction.json` -> `Evidence` -> exported standalone ZIP SHA-256.
    static func verifyProvenanceChain(projectDirectory: URL,
                                      report: ReconstructionBuildReport,
                                      receipt: RecoveredProjectProvenanceReceipt,
                                      evidence: Evidence?,
                                      zipURL: URL,
                                      ghidraAnalysisURL: URL? = nil,
                                      allProjectEvidence: [Evidence]? = nil) -> ProvenanceVerificationResult {
        var checked: [String] = []
        var failures: [String] = []

        // 1. Binary SHA-256 consistency
        if !report.sourceBinarySHA256.isEmpty && report.sourceBinarySHA256 == receipt.sourceBinarySHA256 {
            checked.append("binary_sha256")
        } else {
            failures.append("Binary SHA-256 mismatch or empty between report and provenance receipt.")
        }

        // 2. Ghidra source artifact digest
        if let ghidraURL = ghidraAnalysisURL {
            if let ghidraData = try? Data(contentsOf: ghidraURL, options: [.mappedIfSafe]) {
                let actualGhidraSHA = SHA256.hash(data: ghidraData).map { String(format: "%02x", $0) }.joined()
                if report.ghidraAnalysisSHA256 == actualGhidraSHA && receipt.ghidraAnalysisSHA256 == actualGhidraSHA {
                    checked.append("ghidra_analysis_sha256")
                } else {
                    failures.append("Ghidra functions.json SHA-256 mismatch (actual: \(actualGhidraSHA)).")
                }
            } else {
                failures.append("Unable to read Ghidra functions.json at \(ghidraURL.path).")
            }
        } else if report.ghidraAnalysisSHA256 == receipt.ghidraAnalysisSHA256 {
            checked.append("ghidra_analysis_sha256_metadata")
        } else {
            failures.append("Ghidra analysis SHA-256 mismatch between report and provenance receipt.")
        }

        // 3. Standalone source files manifest
        let actualSourceDigests = computeSourceFileDigests(in: projectDirectory)
        if !report.sourceFileDigests.isEmpty
            && actualSourceDigests == report.sourceFileDigests
            && receipt.sourceFileDigests == report.sourceFileDigests {
            checked.append("source_file_digests(\(actualSourceDigests.count))")
        } else {
            failures.append("Standalone source file digests do not match report/receipt manifest.")
        }

        // 4. Behavior cases canonical digest
        let actualBehaviorDigest = computeBehaviorCasesDigest(report.behaviorCases)
        if actualBehaviorDigest == report.behaviorCasesDigest && receipt.behaviorCasesDigest == report.behaviorCasesDigest {
            checked.append("behavior_cases_digest")
        } else {
            failures.append("Behavior cases digest mismatch.")
        }

        // 5. Persisted reconstruction.json digest
        let reportFileURL = projectDirectory.appendingPathComponent("reconstruction.json")
        if let reportData = try? Data(contentsOf: reportFileURL, options: [.mappedIfSafe]) {
            let actualReportSHA = SHA256.hash(data: reportData).map { String(format: "%02x", $0) }.joined()
            if actualReportSHA == receipt.reportSHA256 {
                checked.append("report_sha256")
            } else {
                failures.append("reconstruction.json SHA-256 mismatch (actual: \(actualReportSHA), receipt: \(receipt.reportSHA256)).")
            }
        } else {
            failures.append("Missing reconstruction.json at \(reportFileURL.path).")
        }

        // 6. Exported standalone ZIP SHA-256, byte count, and embedded reconstruction.json digest
        if let zipData = try? Data(contentsOf: zipURL, options: [.mappedIfSafe]) {
            let actualZIPSHA = SHA256.hash(data: zipData).map { String(format: "%02x", $0) }.joined()
            if actualZIPSHA == receipt.zipSHA256 && Int64(zipData.count) == receipt.zipBytes {
                checked.append("zip_sha256")
            } else {
                failures.append("Standalone ZIP SHA-256/size mismatch (actual: \(actualZIPSHA), \(zipData.count) bytes).")
            }
            if let extracted = try? ProcessRunner.run("/usr/bin/unzip", ["-p", zipURL.path, "RecoveredProject/reconstruction.json"], timeout: 15),
               extracted.status == 0 {
                let embeddedSHA = SHA256.hash(data: Data(extracted.stdout.utf8)).map { String(format: "%02x", $0) }.joined()
                if embeddedSHA == receipt.reportSHA256 {
                    checked.append("zip_embedded_report_sha256")
                } else {
                    failures.append("ZIP-embedded reconstruction.json SHA-256 mismatch.")
                }
            } else {
                failures.append("Failed to extract RecoveredProject/reconstruction.json from standalone ZIP.")
            }
        } else {
            failures.append("Missing standalone ZIP at \(zipURL.path).")
        }

        // 7. SQLite Evidence record binding
        if let ev = evidence {
            var evOK = true
            if ev.id != receipt.evidenceID {
                failures.append("Evidence ID mismatch (\(ev.id) != \(receipt.evidenceID)).")
                evOK = false
            }
            if ev.provenance?.binarySHA256 != report.sourceBinarySHA256 {
                failures.append("Evidence binarySHA256 mismatch.")
                evOK = false
            }
            if ev.provenance?.analysisSliceSHA256 != receipt.ghidraAnalysisSHA256 {
                failures.append("Evidence analysisSliceSHA256 mismatch.")
                evOK = false
            }
            let actualRelated = ev.provenance?.relatedEvidenceIDs ?? []
            if !Set(receipt.ghidraEvidenceIDs).isSubset(of: Set(actualRelated)) {
                failures.append("Evidence relatedEvidenceIDs missing Ghidra provenance links.")
                evOK = false
            }
            if ev.kind == .verified {
                let observedIDs = actualRelated.filter { $0.hasPrefix("recovered-project-observed-") }
                if observedIDs.isEmpty || report.status != .behaviorVerifiedBounded || report.behaviorCases.isEmpty || !report.behaviorCases.allSatisfy(\.matched) {
                    failures.append("Verified evidence requires linked Observed bounded differential execution evidence.")
                    evOK = false
                } else if let allProjectEvidence {
                    let validObserved = observedIDs.allSatisfy { obsID in
                        guard let obs = allProjectEvidence.first(where: { $0.id == obsID }) else { return false }
                        return obs.kind == .observed
                            && obs.provenance?.projectID == ev.provenance?.projectID
                            && obs.provenance?.binarySHA256 == report.sourceBinarySHA256
                    }
                    if !validObserved {
                        failures.append("Verified evidence references missing, downgraded, or mismatched Observed execution evidence.")
                        evOK = false
                    }
                }
            }
            if !ev.detail.contains(receipt.zipSHA256) || !ev.detail.contains(receipt.reportSHA256) {
                failures.append("Evidence detail does not bind both reportSHA256 and zipSHA256.")
                evOK = false
            }
            if evOK {
                checked.append("evidence_binding")
            }
        } else {
            failures.append("Missing primary SQLite Evidence record for receipt evidenceID \(receipt.evidenceID).")
        }

        return ProvenanceVerificationResult(
            verified: failures.isEmpty,
            checkedLinks: checked,
            failures: failures
        )
    }

    /// Formats an Objective-C selector into a syntactically valid method declaration.
    /// - No colons: `description` -> `- (id)description;`
    /// - Single colon: `startSync:` -> `- (id)startSync:(id)arg0;`
    /// - Multi-colon: `setObject:forKey:` -> `- (id)setObject:(id)arg0 forKey:(id)arg1;`
}
