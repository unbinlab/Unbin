import Foundation
import CryptoKit

extension SourceProjectGenerator {
    static func buildAndVerify(project: GeneratedSourceProject,
                               projectName: String,
                               facts: FileFacts,
                               originalBinaryURL: URL? = nil,
                               behaviorTestArguments: [[String]] = [],
                               behaviorTestSpecs: [BehaviorTestSpec] = [],
                               executionAuthorized: Bool = false,
                               maxRepairIterations: Int = 3,
                               ghidraAnalysisSHA256: String? = nil,
                               ghidraEvidenceIDs: [String] = []) throws -> ReconstructionBuildReport {
        var attempts: [CompilerRepairAttempt] = []
        var buildSucceeded = false
        var repairNotes: [String] = []
        let buildCommand = "/usr/bin/make -C \(project.rootDirectory.path)"
        let maxAttempts = max(1, min(maxRepairIterations, 10))

        let trackedURLs = [project.headerURL] + project.allImplementationURLs
        func captureSourceSnapshot() -> [URL: String] {
            var snap: [URL: String] = [:]
            for url in trackedURLs {
                snap[url] = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
            }
            return snap
        }
        func restoreSourceSnapshot(_ snap: [URL: String]) throws {
            for (url, content) in snap {
                try content.write(to: url, atomically: true, encoding: .utf8)
            }
        }
        let initialSnapshot = captureSourceSnapshot()
        var visitedDigests: Set<String> = [sourceStateDigest(files: initialSnapshot)]
        var blockedDeclarations = Set<String>()
        var pendingRepairSnapshot: [URL: String]? = nil
        var previousErrorCount: Int? = nil
        var previousWasLinkOnly = false

        let useKeepGoing = !project.moduleURLs.isEmpty
        for iteration in 1...maxAttempts {
            var makeArgs: [String] = []
            if useKeepGoing {
                makeArgs.append("-k")
            }
            if iteration > 1 {
                makeArgs.append("-B")
            }
            makeArgs.append(contentsOf: ["-C", project.rootDirectory.path])
            let result = try ProcessRunner.run("/usr/bin/make", makeArgs, timeout: 60)
            let diagnostics = (result.stdout + "\n" + result.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
            if result.status == 0 {
                attempts.append(CompilerRepairAttempt(
                    iteration: iteration,
                    exitCode: result.status,
                    diagnostics: diagnostics,
                    appliedRepairs: [],
                    errorCount: 0,
                    rolledBack: false,
                    stopReason: "build_succeeded"
                ))
                buildSucceeded = true
                break
            }

            let errCount = countDiagnosticErrors(in: diagnostics)
            let hasCompileError = diagnostics.components(separatedBy: .newlines).contains { line in
                (line.contains(": error:") || line.contains(": fatal error:"))
                    && !line.contains("linker command failed")
            }
            let currentIsLinkOnly = diagnostics.contains("Undefined symbols for architecture") && !hasCompileError
            let advancedToLinkStage = !previousWasLinkOnly && currentIsLinkOnly

            // Regression rollback: if the previous repair increased error count without advancing
            // from compile failure to link-only failure, restore pre-repair snapshot and stop.
            if let prevErr = previousErrorCount, !advancedToLinkStage, errCount > prevErr, let rollbackSnap = pendingRepairSnapshot {
                try restoreSourceSnapshot(rollbackSnap)
                try? FileManager.default.removeItem(at: project.rootDirectory.appendingPathComponent("build", isDirectory: true))
                attempts.append(CompilerRepairAttempt(
                    iteration: iteration,
                    exitCode: result.status,
                    diagnostics: diagnostics,
                    appliedRepairs: [],
                    errorCount: errCount,
                    rolledBack: true,
                    stopReason: "repair_regression_rolled_back"
                ))
                repairNotes.append("Compiler auto-repair regressed error count (\(prevErr) -> \(errCount)) on iteration \(iteration); rolled back to prior snapshot.")
                break
            }

            // Upper bound guard: never leave unverified edits on disk after the final allowed build attempt.
            if iteration == maxAttempts {
                attempts.append(CompilerRepairAttempt(
                    iteration: iteration,
                    exitCode: result.status,
                    diagnostics: diagnostics,
                    appliedRepairs: [],
                    errorCount: errCount,
                    rolledBack: false,
                    stopReason: "max_iterations_reached"
                ))
                repairNotes.append("Build failed after reaching max repair iterations (\(maxAttempts)) with \(errCount) error(s).")
                break
            }

            let preSnapshot = captureSourceSnapshot()

            // Record any conflicting-type symbols so Repair 7 cannot oscillate across iterations.
            for sym in extractConflictingTypeSymbols(from: diagnostics) {
                blockedDeclarations.insert(sym)
            }

            // Bounded deterministic compiler error auto-repair
            let repairs = try applyCompilerRepairs(
                diagnostics: diagnostics,
                project: project,
                blockedDeclarations: blockedDeclarations
            )
            if repairs.isEmpty {
                attempts.append(CompilerRepairAttempt(
                    iteration: iteration,
                    exitCode: result.status,
                    diagnostics: diagnostics,
                    appliedRepairs: [],
                    errorCount: errCount,
                    rolledBack: false,
                    stopReason: "no_applicable_repairs"
                ))
                repairNotes.append("Build failed on iteration \(iteration) with \(errCount) error(s); no deterministic repair applicable.")
                break
            }

            let postSnapshot = captureSourceSnapshot()
            let postDigest = sourceStateDigest(files: postSnapshot)
            if visitedDigests.contains(postDigest) {
                // Oscillation / no-op rollback
                try restoreSourceSnapshot(preSnapshot)
                try? FileManager.default.removeItem(at: project.rootDirectory.appendingPathComponent("build", isDirectory: true))
                attempts.append(CompilerRepairAttempt(
                    iteration: iteration,
                    exitCode: result.status,
                    diagnostics: diagnostics,
                    appliedRepairs: repairs,
                    errorCount: errCount,
                    rolledBack: true,
                    stopReason: "repair_cycle_rolled_back"
                ))
                repairNotes.append("Detected repair cycle or no-op on iteration \(iteration); rolled back to prior snapshot.")
                break
            }

            visitedDigests.insert(postDigest)
            pendingRepairSnapshot = preSnapshot
            previousErrorCount = errCount
            previousWasLinkOnly = currentIsLinkOnly
            attempts.append(CompilerRepairAttempt(
                iteration: iteration,
                exitCode: result.status,
                diagnostics: diagnostics,
                appliedRepairs: repairs,
                errorCount: errCount,
                rolledBack: false,
                stopReason: nil
            ))
        }

        // Stage F: Bounded Behavioral Verification (only when build succeeded, authorized, and test cases provided)
        let effectiveSpecs: [BehaviorTestSpec] = !behaviorTestSpecs.isEmpty
            ? behaviorTestSpecs
            : behaviorTestArguments.map { BehaviorTestSpec(arguments: $0) }
        var behaviorCases: [BehaviorComparisonCase] = []
        var notes: [String] = repairNotes
        if !buildSucceeded, let lastDiag = attempts.last?.diagnostics {
            let summary = summarizeUnresolvedDiagnostics(lastDiag)
            if !summary.isEmpty {
                notes.append("Unresolved compiler/linker errors: " + summary.joined(separator: " | "))
            }
        }

        let isEncrypted = (facts.encrypted == true) || (project.coverageSummary?.encryptedTarget == true)

        if isEncrypted {
            notes.append("Encrypted Mach-O target (cryptid=1): behavioral execution and Build Verified status are suppressed; artifact is marked Research Only (static_investigation_only).")
        } else if buildSucceeded, executionAuthorized, let originalURL = originalBinaryURL, !effectiveSpecs.isEmpty {
            let buildDir = project.rootDirectory.appendingPathComponent("build", isDirectory: true)
            let builtExecutables = (try? FileManager.default.contentsOfDirectory(at: buildDir, includingPropertiesForKeys: nil)) ?? []
            if let rebuiltBinary = builtExecutables.first(where: { FileManager.default.isExecutableFile(atPath: $0.path) }) {
                behaviorCases = try runBoundedBehavioralVerification(
                    effectiveSpecs: effectiveSpecs,
                    originalURL: originalURL,
                    rebuiltBinary: rebuiltBinary,
                    notes: &notes
                )
            } else {
                notes.append("Build succeeded but no executable found in build/ directory.")
            }
        } else if !buildSucceeded {
            notes.append("Automatic build failed after \(attempts.count) attempt(s); inspect repairAttempts diagnostics.")
        } else if !executionAuthorized && !effectiveSpecs.isEmpty {
            notes.append("Behavioral verification skipped: explicit execution authorization not granted.")
        }

        let nonStubSkippedCount = project.coverageSummary?.nonStubSkippedCount ?? 0
        let finalStatus: ReconstructionVerificationStatus
        let finalCompleteness: RecoveryArtifactCompleteness
        if isEncrypted {
            finalStatus = .researchOnly
            finalCompleteness = .staticInvestigationOnly
        } else if project.recoveredFunctions.isEmpty {
            finalStatus = .researchOnly
            finalCompleteness = .staticInvestigationOnly
            if buildSucceeded {
                notes.append("Zero user functions recovered (0 recovered); Build Verified is suppressed and downgraded to Research Only.")
            }
        } else if !buildSucceeded {
            finalStatus = .partiallyReconstructed
            finalCompleteness = .partialRecovery
        } else if nonStubSkippedCount > 0 {
            finalStatus = .partiallyReconstructed
            finalCompleteness = .partialRecovery
            let userTotal = project.coverageSummary?.userFunctionTotal ?? (project.recoveredFunctions.count + nonStubSkippedCount)
            let pct = Int(((project.coverageSummary?.userFunctionCoverage ?? 0.0) * 100).rounded())
            notes.append("Partial recovery coverage (\(project.recoveredFunctions.count)/\(userTotal) user functions, \(pct)%; \(nonStubSkippedCount) non-stub function(s) skipped due to decompilation failure or fatal warnings): Build Verified is downgraded to Partially Reconstructed.")
        } else if !behaviorCases.isEmpty && behaviorCases.allSatisfy(\.matched) {
            finalStatus = .behaviorVerifiedBounded
            finalCompleteness = .fullProject
        } else {
            finalStatus = .buildVerified
            finalCompleteness = .fullProject
        }

        var updatedCoverage = project.coverageSummary
        updatedCoverage?.artifactCompleteness = finalCompleteness
        updatedCoverage?.encryptedTarget = isEncrypted

        // Round 5: Emit standalone tests/verify_behavior.sh when bounded behavioral verification passed
        // Emit BEFORE computing sourceFileDigests and writing reconstruction.json so the script is
        // included in the cryptographic source manifest.
        if buildSucceeded && !behaviorCases.isEmpty && behaviorCases.allSatisfy(\.matched) {
            let testsDir = project.rootDirectory.appendingPathComponent("tests", isDirectory: true)
            try FileManager.default.createDirectory(at: testsDir, withIntermediateDirectories: true)
            let safeTargetName = projectName
                .components(separatedBy: CharacterSet.alphanumerics.inverted)
                .filter { !$0.isEmpty }
                .joined(separator: "_")
            let rawBinaryName = safeTargetName.isEmpty ? "recovered_app" : safeTargetName
            let binaryName = rawBinaryName.first?.isNumber == true ? "unbin_\(rawBinaryName)" : rawBinaryName
            var scriptLines = [
                "#!/bin/bash",
                "set -euo pipefail",
                "BIN=\"$(cd \"$(dirname \"$0\")/..\" && pwd)/build/\(binaryName)\"",
                "if [ ! -x \"$BIN\" ]; then echo \"Build first with: make\"; exit 1; fi",
                "TMP_OUT=$(mktemp)",
                "TMP_ERR=$(mktemp)",
                "TMP_IN=$(mktemp)",
                "WORK_ROOT=$(mktemp -d)",
                "trap 'rm -rf \"$TMP_OUT\" \"$TMP_ERR\" \"$TMP_IN\" \"$WORK_ROOT\"' EXIT"
            ]
            var hasFileChecks = false
            for (idx, pair) in zip(effectiveSpecs, behaviorCases).enumerated() {
                let (spec, c) = pair
                let caseWorkDir = "\"$WORK_ROOT/case_\(idx + 1)\""
                scriptLines.append("WORK_DIR=\(caseWorkDir); mkdir -p \"$WORK_DIR\"")
                for (relPath, payload) in spec.inputFiles.sorted(by: { $0.key < $1.key }) {
                    guard let safeRel = sanitizeRelativeWorkPath(relPath) else { continue }
                    let escapedRel = safeRel
                        .replacingOccurrences(of: "\\", with: "\\\\")
                        .replacingOccurrences(of: "\"", with: "\\\"")
                        .replacingOccurrences(of: "$", with: "\\$")
                        .replacingOccurrences(of: "`", with: "\\`")
                    let b64 = payload.base64EncodedString()
                    scriptLines.append("mkdir -p \"$(dirname \"$WORK_DIR/\(escapedRel)\")\"")
                    scriptLines.append("printf '%s' '\(b64)' | base64 -d > \"$WORK_DIR/\(escapedRel)\"")
                }
                let escapedArgs = c.arguments.map { arg -> String in
                    let escaped = arg
                        .replacingOccurrences(of: "\\", with: "\\\\")
                        .replacingOccurrences(of: "\"", with: "\\\"")
                        .replacingOccurrences(of: "$", with: "\\$")
                        .replacingOccurrences(of: "`", with: "\\`")
                        .replacingOccurrences(of: "{{WORK_DIR}}", with: "$WORK_DIR")
                    return "\"\(escaped)\""
                }.joined(separator: " ")
                let envPrefix: String
                if c.environment.isEmpty {
                    envPrefix = ""
                } else {
                    let envArgs = c.environment.keys.sorted().map { key -> String in
                        let escapedKey = key
                            .replacingOccurrences(of: "\\", with: "\\\\")
                            .replacingOccurrences(of: "\"", with: "\\\"")
                            .replacingOccurrences(of: "$", with: "\\$")
                            .replacingOccurrences(of: "`", with: "\\`")
                        let rawVal = c.environment[key] ?? ""
                        let escapedVal = rawVal
                            .replacingOccurrences(of: "\\", with: "\\\\")
                            .replacingOccurrences(of: "\"", with: "\\\"")
                            .replacingOccurrences(of: "$", with: "\\$")
                            .replacingOccurrences(of: "`", with: "\\`")
                            .replacingOccurrences(of: "{{WORK_DIR}}", with: "$WORK_DIR")
                        return "\"\(escapedKey)=\(escapedVal)\""
                    }.joined(separator: " ")
                    envPrefix = "env \(envArgs) "
                }
                let expectedStdoutB64 = Data(c.rebuiltStdout.utf8).base64EncodedString()
                let expectedStderrB64 = Data(c.rebuiltStderr.utf8).base64EncodedString()
                if c.stdin.isEmpty {
                    scriptLines.append("set +e; (cd \"$WORK_DIR\" && \(envPrefix)\"$BIN\" \(escapedArgs)) < /dev/null > \"$TMP_OUT\" 2> \"$TMP_ERR\"; RC=$?; set -e")
                } else {
                    let stdinB64 = Data(c.stdin.utf8).base64EncodedString()
                    scriptLines.append("printf '%s' '\(stdinB64)' | base64 -d > \"$TMP_IN\"")
                    scriptLines.append("set +e; (cd \"$WORK_DIR\" && \(envPrefix)\"$BIN\" \(escapedArgs)) < \"$TMP_IN\" > \"$TMP_OUT\" 2> \"$TMP_ERR\"; RC=$?; set -e")
                }
                scriptLines.append("if [ \"$RC\" -ne \(c.rebuiltExitCode) ]; then echo \"Case \(idx + 1) exit mismatch: got $RC expected \(c.rebuiltExitCode)\"; exit 1; fi")
                scriptLines.append("ACTUAL_OUT_B64=$(base64 < \"$TMP_OUT\" | tr -d '\\r\\n')")
                scriptLines.append("if [ \"$ACTUAL_OUT_B64\" != \"\(expectedStdoutB64)\" ]; then echo \"Case \(idx + 1) stdout mismatch\"; exit 1; fi")
                scriptLines.append("ACTUAL_ERR_B64=$(base64 < \"$TMP_ERR\" | tr -d '\\r\\n')")
                scriptLines.append("if [ \"$ACTUAL_ERR_B64\" != \"\(expectedStderrB64)\" ]; then echo \"Case \(idx + 1) stderr mismatch\"; exit 1; fi")
                for fc in c.fileComparisons {
                    hasFileChecks = true
                    let escapedRel = fc.relativePath
                        .replacingOccurrences(of: "\\", with: "\\\\")
                        .replacingOccurrences(of: "\"", with: "\\\"")
                        .replacingOccurrences(of: "$", with: "\\$")
                        .replacingOccurrences(of: "`", with: "\\`")
                    if fc.rebuiltExists, let expectedSHA = fc.rebuiltSHA256 {
                        scriptLines.append("if [ ! -f \"$WORK_DIR/\(escapedRel)\" ]; then echo \"Case \(idx + 1) missing output file \(escapedRel)\"; exit 1; fi")
                        scriptLines.append("ACTUAL_FILE_SHA=$(shasum -a 256 \"$WORK_DIR/\(escapedRel)\" | awk '{print $1}')")
                        scriptLines.append("if [ \"$ACTUAL_FILE_SHA\" != \"\(expectedSHA)\" ]; then echo \"Case \(idx + 1) file hash mismatch for \(escapedRel)\"; exit 1; fi")
                    } else {
                        scriptLines.append("if [ -e \"$WORK_DIR/\(escapedRel)\" ]; then echo \"Case \(idx + 1) unexpected output file \(escapedRel)\"; exit 1; fi")
                    }
                }
            }
            let filesTag = hasFileChecks ? " [files verified]" : ""
            scriptLines.append("echo \"All \(behaviorCases.count) bounded behavioral test cases passed (exit code + exact stdout). [stderr verified]\(filesTag)\"")
            let scriptURL = testsDir.appendingPathComponent("verify_behavior.sh")
            try (scriptLines.joined(separator: "\n") + "\n").write(to: scriptURL, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptURL.path)
        }

        let sourceFileDigests = computeSourceFileDigests(in: project.rootDirectory)
        let behaviorCasesDigest = computeBehaviorCasesDigest(behaviorCases)

        let report = ReconstructionBuildReport(
            projectName: projectName,
            sourceBinarySHA256: facts.sha256,
            status: finalStatus,
            buildSucceeded: buildSucceeded,
            buildCommand: buildCommand,
            repairAttempts: attempts,
            recoveredFunctionCount: project.recoveredFunctions.count,
            skippedFunctionCount: project.skippedFunctions.count,
            behaviorCases: behaviorCases,
            generatedAt: .now,
            notes: notes,
            ghidraAnalysisSHA256: ghidraAnalysisSHA256,
            ghidraEvidenceIDs: ghidraEvidenceIDs,
            sourceFileDigests: sourceFileDigests,
            behaviorCasesDigest: behaviorCasesDigest,
            skippedFunctionRecords: project.skippedFunctionRecords,
            coverageSummary: updatedCoverage,
            encryptedTarget: isEncrypted,
            artifactCompleteness: finalCompleteness
        )

        let reportData = try JSONEncoder.revo.encode(report)
        try reportData.write(to: project.reportURL, options: .atomic)

        return report
    }

    /// Validates a relative path inside `{{WORK_DIR}}` and rejects absolute, traversal,
    /// backslash, or control-character paths.

    /// Executes bounded behavioral test specifications against both the original and rebuilt binaries
    /// in isolated per-case working directories and compares exit codes, stdio, and output files.
    private static func runBoundedBehavioralVerification(
        effectiveSpecs: [BehaviorTestSpec],
        originalURL: URL,
        rebuiltBinary: URL,
        notes: inout [String]
    ) throws -> [BehaviorComparisonCase] {
        var behaviorCases: [BehaviorComparisonCase] = []
                for spec in effectiveSpecs {
                    let usesWorkDir = !spec.comparedOutputFiles.isEmpty
                        || !spec.inputFiles.isEmpty
                        || spec.arguments.contains(where: { $0.contains("{{WORK_DIR}}") })
                        || spec.environment.values.contains(where: { $0.contains("{{WORK_DIR}}") })
                    let origWorkDir: URL?
                    let rebuiltWorkDir: URL?
                    if usesWorkDir {
                        let base = FileManager.default.temporaryDirectory
                            .appendingPathComponent("UnbinBehavior-\(UUID().uuidString)", isDirectory: true)
                        let oDir = base.appendingPathComponent("orig", isDirectory: true)
                        let rDir = base.appendingPathComponent("rebuilt", isDirectory: true)
                        try FileManager.default.createDirectory(at: oDir, withIntermediateDirectories: true)
                        try FileManager.default.createDirectory(at: rDir, withIntermediateDirectories: true)
                        origWorkDir = oDir
                        rebuiltWorkDir = rDir
                    } else {
                        origWorkDir = nil
                        rebuiltWorkDir = nil
                    }
                    defer {
                        if let base = origWorkDir?.deletingLastPathComponent() {
                            try? FileManager.default.removeItem(at: base)
                        }
                    }

                    var seededPaths: [String] = []
                    if let oDir = origWorkDir, let rDir = rebuiltWorkDir, !spec.inputFiles.isEmpty {
                        for (relPath, payload) in spec.inputFiles.sorted(by: { $0.key < $1.key }) {
                            guard let safeRel = sanitizeRelativeWorkPath(relPath) else {
                                notes.append("Rejected unsafe inputFiles path: \(relPath)")
                                continue
                            }
                            for dir in [oDir, rDir] {
                                let dest = dir.appendingPathComponent(safeRel)
                                try FileManager.default.createDirectory(
                                    at: dest.deletingLastPathComponent(),
                                    withIntermediateDirectories: true
                                )
                                try payload.write(to: dest, options: .atomic)
                            }
                            seededPaths.append(safeRel)
                        }
                    }

                    let origArgs = origWorkDir.map { dir in
                        spec.arguments.map { $0.replacingOccurrences(of: "{{WORK_DIR}}", with: dir.path) }
                    } ?? spec.arguments
                    let rebuiltArgs = rebuiltWorkDir.map { dir in
                        spec.arguments.map { $0.replacingOccurrences(of: "{{WORK_DIR}}", with: dir.path) }
                    } ?? spec.arguments
                    let origEnv: [String: String]? = spec.environment.isEmpty ? nil : spec.environment.mapValues { value in
                        origWorkDir.map { value.replacingOccurrences(of: "{{WORK_DIR}}", with: $0.path) } ?? value
                    }
                    let rebuiltEnv: [String: String]? = spec.environment.isEmpty ? nil : spec.environment.mapValues { value in
                        rebuiltWorkDir.map { value.replacingOccurrences(of: "{{WORK_DIR}}", with: $0.path) } ?? value
                    }
                    let stdinPayload = Data(spec.stdin.utf8)

                    let origRun = try ProcessRunner.run(
                        originalURL.path,
                        origArgs,
                        timeout: 15,
                        environment: origEnv,
                        stdinData: stdinPayload,
                        workingDirectory: origWorkDir?.path
                    )
                    let rebuiltRun = try ProcessRunner.run(
                        rebuiltBinary.path,
                        rebuiltArgs,
                        timeout: 15,
                        environment: rebuiltEnv,
                        stdinData: stdinPayload,
                        workingDirectory: rebuiltWorkDir?.path
                    )

                    var fileComparisons: [BehaviorFileComparison] = []
                    if let oDir = origWorkDir, let rDir = rebuiltWorkDir {
                        for relPath in spec.comparedOutputFiles {
                            guard let safeRel = sanitizeRelativeWorkPath(relPath) else {
                                notes.append("Rejected unsafe comparedOutputFiles path: \(relPath)")
                                fileComparisons.append(BehaviorFileComparison(
                                    relativePath: relPath,
                                    originalExists: false,
                                    rebuiltExists: false,
                                    originalSHA256: nil,
                                    rebuiltSHA256: nil,
                                    originalBytes: 0,
                                    rebuiltBytes: 0,
                                    matched: false
                                ))
                                continue
                            }
                            let oURL = oDir.appendingPathComponent(safeRel)
                            let rURL = rDir.appendingPathComponent(safeRel)
                            var oIsDir: ObjCBool = false
                            var rIsDir: ObjCBool = false
                            let oRawExists = FileManager.default.fileExists(atPath: oURL.path, isDirectory: &oIsDir)
                            let rRawExists = FileManager.default.fileExists(atPath: rURL.path, isDirectory: &rIsDir)
                            let oSafe = !oRawExists || isPathContained(oURL, within: oDir)
                            let rSafe = !rRawExists || isPathContained(rURL, within: rDir)
                            if !oSafe || !rSafe {
                                notes.append("Rejected symlink escape in comparedOutputFiles path: \(safeRel)")
                                fileComparisons.append(BehaviorFileComparison(
                                    relativePath: safeRel,
                                    originalExists: false,
                                    rebuiltExists: false,
                                    originalSHA256: nil,
                                    rebuiltSHA256: nil,
                                    originalBytes: 0,
                                    rebuiltBytes: 0,
                                    matched: false
                                ))
                                continue
                            }
                            let oExists = oRawExists && !oIsDir.boolValue
                            let rExists = rRawExists && !rIsDir.boolValue
                            let oData = oExists ? (try? Data(contentsOf: oURL)) : nil
                            let rData = rExists ? (try? Data(contentsOf: rURL)) : nil
                            let oHash = oData.map { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() }
                            let rHash = rData.map { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() }
                            let fileMatched = (oRawExists == rRawExists)
                                && (oIsDir.boolValue == rIsDir.boolValue)
                                && (oHash == rHash)
                            fileComparisons.append(BehaviorFileComparison(
                                relativePath: safeRel,
                                originalExists: oExists,
                                rebuiltExists: rExists,
                                originalSHA256: oHash,
                                rebuiltSHA256: rHash,
                                originalBytes: oData?.count ?? 0,
                                rebuiltBytes: rData?.count ?? 0,
                                matched: fileMatched
                            ))
                        }
                    }

                    let matched = (origRun.status == rebuiltRun.status)
                        && (origRun.stdout == rebuiltRun.stdout)
                        && (origRun.stderr == rebuiltRun.stderr)
                        && fileComparisons.allSatisfy(\.matched)
                    behaviorCases.append(BehaviorComparisonCase(
                        arguments: spec.arguments,
                        stdin: spec.stdin,
                        environment: spec.environment,
                        seededInputFiles: seededPaths,
                        originalExitCode: origRun.status,
                        rebuiltExitCode: rebuiltRun.status,
                        originalStdout: origRun.stdout,
                        rebuiltStdout: rebuiltRun.stdout,
                        originalStderr: origRun.stderr,
                        rebuiltStderr: rebuiltRun.stderr,
                        fileComparisons: fileComparisons,
                        matched: matched
                    ))
                }
        return behaviorCases
    }

    static func sanitizeRelativeWorkPath(_ relativePath: String) -> String? {
        guard !relativePath.contains("\0"),
              !relativePath.contains("\r"),
              !relativePath.contains("\n"),
              !relativePath.contains("\\") else {
            return nil
        }
        let trimmed = relativePath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("/") else { return nil }
        let components = trimmed.split(separator: "/").map(String.init)
        guard !components.isEmpty, !components.contains(".."), !components.contains(".") else { return nil }
        return components.joined(separator: "/")
    }

    /// Returns true when `candidate` (after resolving symlinks) stays inside `root`.
    private static func isPathContained(_ candidate: URL, within root: URL) -> Bool {
        let rootPath = root.resolvingSymlinksInPath().standardizedFileURL.path
        let candidatePath = candidate.resolvingSymlinksInPath().standardizedFileURL.path
        let prefix = rootPath.hasSuffix("/") ? rootPath : rootPath + "/"
        return candidatePath == rootPath || candidatePath.hasPrefix(prefix)
    }

}
