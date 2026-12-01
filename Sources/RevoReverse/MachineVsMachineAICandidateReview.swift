import Foundation

// MARK: - Machine vs Machine+AI Candidate Review & Effectiveness Evaluation (Task 227)

enum MachineAIEffectivenessVerdict: String, Codable, Equatable, Sendable {
    case improvedVerified = "improved_verified"
    case noImprovement = "no_improvement"
    case regressedAndReverted = "regressed_and_reverted"
    case localOnlyRemoteBlocked = "local_only_remote_blocked"
    case mockOnlyNotRealEffectiveness = "mock_only_not_real_effectiveness"
}

enum MachineAIRemoteAuthStatus: String, Codable, Equatable, Sendable {
    case notRequiredLocal = "not_required_local"
    case authorizedAndGatePassed = "authorized_and_gate_passed"
    case blockedMissingUserAuthorization = "blocked_missing_user_authorization"
    case blockedGateNotPassed = "blocked_gate_not_passed"
}

struct MachineAIReviewPolicy: Codable, Equatable, Sendable {
    var executionAuthorized: Bool
    var remoteAuthorizationApproved: Bool
    var remoteGatePassed: Bool
    var maxRepairRounds: Int
    var inputBoundarySummary: String

    init(
        executionAuthorized: Bool,
        remoteAuthorizationApproved: Bool = false,
        remoteGatePassed: Bool = false,
        maxRepairRounds: Int = 3,
        inputBoundarySummary: String = "Finite owned-fixture test suite"
    ) {
        self.executionAuthorized = executionAuthorized
        self.remoteAuthorizationApproved = remoteAuthorizationApproved
        self.remoteGatePassed = remoteGatePassed
        self.maxRepairRounds = max(1, min(maxRepairRounds, 8))
        self.inputBoundarySummary = inputBoundarySummary
    }
}

struct CandidateTrackMetrics: Codable, Equatable, Sendable {
    var trackName: String
    var buildSucceeded: Bool
    var differentialPassed: Bool
    var verdict: WorkbenchDifferentialVerdict
    var totalCases: Int
    var passedCases: Int
    var counterexampleCount: Int
    var elapsedMs: Double
}

struct MachineVsMachineAIDelta: Codable, Equatable, Sendable {
    var passedCasesDelta: Int
    var counterexampleDelta: Int
    var buildImproved: Bool
    var convergedWithAI: Bool
}

struct MachineVsMachineAIEvaluationReport: Codable, Equatable, Sendable {
    var projectName: String
    var targetBinarySHA256: String
    var machineBaseline: CandidateTrackMetrics
    var machineAIResult: CandidateTrackMetrics
    var delta: MachineVsMachineAIDelta
    var effectivenessVerdict: MachineAIEffectivenessVerdict
    var provenance: AIExecutionProvenance
    var providerID: String
    var modelID: String
    var remoteAuthStatus: MachineAIRemoteAuthStatus
    var remoteBlockReason: String?
    var acceptedPatchCount: Int
    var revertedAttemptCount: Int
    var repairAttempts: [WorkbenchCounterexampleRepairAttempt]
    var nonEquivalenceDisclaimer: String
    var evaluatedAt: Date

    func formatMarkdownSummary() -> String {
        var lines: [String] = [
            "# Machine vs Machine+AI Candidate Review Report",
            "",
            "- **Project**: `\(projectName)`",
            "- **Target SHA-256**: `\(targetBinarySHA256)`",
            "- **Provider / Model**: `\(providerID)` / `\(modelID)`",
            "- **Provenance**: `\(provenance.rawValue)`",
            "- **Remote Auth Status**: `\(remoteAuthStatus.rawValue)`",
            "- **Effectiveness Verdict**: `\(effectivenessVerdict.rawValue)`",
        ]
        if let remoteBlockReason, !remoteBlockReason.isEmpty {
            lines.append("- **Remote Block Reason**: \(remoteBlockReason)")
        }
        lines.append("")
        lines.append("| Track | Build | Verdict | Passed / Total | Counterexamples | Elapsed (ms) |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        lines.append(
            "| Machine | \(machineBaseline.buildSucceeded ? "PASS" : "FAIL") | `\(machineBaseline.verdict.rawValue)` | \(machineBaseline.passedCases)/\(machineBaseline.totalCases) | \(machineBaseline.counterexampleCount) | \(String(format: "%.1f", machineBaseline.elapsedMs)) |"
        )
        lines.append(
            "| Machine+AI | \(machineAIResult.buildSucceeded ? "PASS" : "FAIL") | `\(machineAIResult.verdict.rawValue)` | \(machineAIResult.passedCases)/\(machineAIResult.totalCases) | \(machineAIResult.counterexampleCount) | \(String(format: "%.1f", machineAIResult.elapsedMs)) |"
        )
        lines.append("")
        lines.append("- **Accepted AI Patches**: \(acceptedPatchCount)")
        lines.append("- **Reverted AI Attempts**: \(revertedAttemptCount)")
        lines.append("- **Disclaimer**: \(nonEquivalenceDisclaimer)")
        return lines.joined(separator: "\n")
    }
}

/// Structured JSON payload expected from a `UnifiedAIProvider` when proposing a candidate source patch.
struct AICandidatePatchProposalPayload: Codable, Equatable, Sendable {
    var relativeFilePath: String
    var targetSubstring: String
    var replacement: String
    var rationale: String
}

enum MachineVsMachineAICandidateReviewService {
    /// Evaluates a machine-generated candidate against a Machine+AI counterexample-driven repair track.
    /// - The original `project` directory is never mutated; the Machine+AI track runs on an isolated clone.
    /// - If the provider is `.remoteAPI` and either user authorization or the self-check gate is not passed,
    ///   no remote call is made (`localOnlyRemoteBlocked`).
    /// - If the provider provenance is `.testMock`, the verdict is explicitly marked `mockOnlyNotRealEffectiveness`
    ///   so mock runs are never confused with real-model effectiveness.
    static func evaluate(
        project: GeneratedSourceProject,
        projectName: String,
        facts: FileFacts,
        originalBinaryURL: URL,
        testSpecs: [BehaviorTestSpec],
        policy: MachineAIReviewPolicy,
        provider: any UnifiedAIProvider,
        configuration: SemanticProviderConfiguration,
        authPolicy: AIProviderAuthPolicy = AIProviderAuthPolicy(),
        ghidraAnalysisSHA256: String? = nil,
        ghidraEvidenceIDs: [String] = []
    ) async throws -> MachineVsMachineAIEvaluationReport {
        // 1. Run Machine baseline (no AI edits)
        let machineStart = Date()
        let machineVerification = try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
            project: project,
            projectName: projectName,
            facts: facts,
            originalBinaryURL: originalBinaryURL,
            testSpecs: testSpecs,
            executionAuthorized: policy.executionAuthorized,
            inputBoundarySummary: policy.inputBoundarySummary,
            ghidraAnalysisSHA256: ghidraAnalysisSHA256,
            ghidraEvidenceIDs: ghidraEvidenceIDs
        )
        let machineElapsedMs = Date().timeIntervalSince(machineStart) * 1000.0
        let machineMetrics = CandidateTrackMetrics(
            trackName: "Machine",
            buildSucceeded: machineVerification.buildSucceeded,
            differentialPassed: machineVerification.differentialPassed,
            verdict: machineVerification.verdict,
            totalCases: machineVerification.coverage.totalCases,
            passedCases: machineVerification.coverage.passedCases,
            counterexampleCount: machineVerification.counterexamples.count,
            elapsedMs: machineElapsedMs
        )

        // 2. Enforce remote authorization & gate boundary before any provider invocation
        let caps = provider.capabilities(for: configuration)
        let requiresRemote = caps.deploymentScope == .remoteAPI || caps.requiresRemoteAuthorization
        let remoteAuthStatus: MachineAIRemoteAuthStatus
        var remoteBlockReason: String?

        if !requiresRemote {
            remoteAuthStatus = .notRequiredLocal
        } else if !policy.remoteAuthorizationApproved {
            remoteAuthStatus = .blockedMissingUserAuthorization
            remoteBlockReason = "未获得用户远端模型授权（remoteAuthorizationApproved == false），仅保留本地 Machine 基线结果。"
        } else if !policy.remoteGatePassed {
            remoteAuthStatus = .blockedGateNotPassed
            remoteBlockReason = "remote-model-inference 门禁未通过（remoteGatePassed == false），按 AGENTS.md 禁止发起远端调用，仅保留本地结果。"
        } else {
            remoteAuthStatus = .authorizedAndGatePassed
        }

        if let blockReason = remoteBlockReason {
            return MachineVsMachineAIEvaluationReport(
                projectName: projectName,
                targetBinarySHA256: facts.executableSHA256 ?? facts.sha256,
                machineBaseline: machineMetrics,
                machineAIResult: CandidateTrackMetrics(
                    trackName: "Machine+AI (Skipped - Remote Blocked)",
                    buildSucceeded: machineMetrics.buildSucceeded,
                    differentialPassed: machineMetrics.differentialPassed,
                    verdict: machineMetrics.verdict,
                    totalCases: machineMetrics.totalCases,
                    passedCases: machineMetrics.passedCases,
                    counterexampleCount: machineMetrics.counterexampleCount,
                    elapsedMs: 0
                ),
                delta: MachineVsMachineAIDelta(
                    passedCasesDelta: 0,
                    counterexampleDelta: 0,
                    buildImproved: false,
                    convergedWithAI: false
                ),
                effectivenessVerdict: .localOnlyRemoteBlocked,
                provenance: caps.deploymentScope == .remoteAPI ? .realRemoteAPI : .realLocalLoopback,
                providerID: caps.providerID,
                modelID: configuration.model,
                remoteAuthStatus: remoteAuthStatus,
                remoteBlockReason: blockReason,
                acceptedPatchCount: 0,
                revertedAttemptCount: 0,
                repairAttempts: [],
                nonEquivalenceDisclaimer: WorkbenchRecoveryVerificationService.nonEquivalenceNotice,
                evaluatedAt: Date()
            )
        }

        // 3. Clone project directory so Machine+AI edits/rollbacks never mutate the Machine baseline
        let aiCloneProject = try cloneProjectForIsolatedAIRepair(project)
        defer {
            try? FileManager.default.removeItem(at: aiCloneProject.rootDirectory)
        }

        let aiStart = Date()
        var currentVerification = machineVerification
        var attempts: [WorkbenchCounterexampleRepairAttempt] = []
        var acceptedPatches: [WorkbenchCandidatePatchRecord] = []
        var observedProvenance: AIExecutionProvenance = caps.deploymentScope == .localLoopback
            ? .realLocalLoopback
            : (caps.deploymentScope == .localCLI ? .realExternalCLI : .realRemoteAPI)

        if !currentVerification.differentialPassed && !currentVerification.counterexamples.isEmpty {
            for round in 1...policy.maxRepairRounds {
                guard !currentVerification.differentialPassed, !currentVerification.counterexamples.isEmpty else {
                    break
                }
                guard let (proposedPatch, responseProvenance) = try await requestAIPatchProposal(
                    provider: provider,
                    configuration: configuration,
                    authPolicy: authPolicy,
                    project: aiCloneProject,
                    currentVerification: currentVerification,
                    round: round
                ) else {
                    break
                }
                if responseProvenance == .testMock {
                    observedProvenance = .testMock
                } else if observedProvenance != .testMock {
                    observedProvenance = responseProvenance
                }

                var patchRecord: WorkbenchCandidatePatchRecord
                do {
                    patchRecord = try WorkbenchRecoveryVerificationService.applyCandidatePatch(
                        in: aiCloneProject,
                        relativeFilePath: proposedPatch.relativeFilePath,
                        targetSubstring: proposedPatch.targetSubstring,
                        replacement: proposedPatch.replacement,
                        origin: .aiProposal,
                        rationale: proposedPatch.rationale
                    )
                } catch {
                    let noopRecord = WorkbenchCandidatePatchRecord(
                        id: "ai-invalid-round-\(round)",
                        relativeFilePath: proposedPatch.relativeFilePath,
                        origin: .aiProposal,
                        rationale: proposedPatch.rationale,
                        originalContent: "",
                        patchedContent: "",
                        originalSHA256: "",
                        patchedSHA256: "",
                        diffLines: [],
                        appliedAt: Date(),
                        revertedAt: Date()
                    )
                    attempts.append(
                        WorkbenchCounterexampleRepairAttempt(
                            id: "ai-repair-round-\(round)",
                            iteration: round,
                            beforeCounterexampleCount: currentVerification.counterexamples.count,
                            afterCounterexampleCount: currentVerification.counterexamples.count,
                            buildSucceeded: currentVerification.buildSucceeded,
                            revertedDueToRegression: true,
                            patchRecord: noopRecord,
                            notes: "AI 补丁无法应用（\(error.localizedDescription)），已跳过。"
                        )
                    )
                    continue
                }

                let nextVerification = try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
                    project: aiCloneProject,
                    projectName: projectName,
                    facts: facts,
                    originalBinaryURL: originalBinaryURL,
                    testSpecs: testSpecs,
                    executionAuthorized: policy.executionAuthorized,
                    inputBoundarySummary: policy.inputBoundarySummary,
                    ghidraAnalysisSHA256: ghidraAnalysisSHA256,
                    ghidraEvidenceIDs: ghidraEvidenceIDs,
                    appliedPatches: acceptedPatches + [patchRecord],
                    maxRepairIterations: 0
                )

                let regressed = !nextVerification.buildSucceeded
                    || nextVerification.counterexamples.count > currentVerification.counterexamples.count

                if regressed {
                    try WorkbenchRecoveryVerificationService.revertCandidatePatch(in: aiCloneProject, record: &patchRecord)
                    attempts.append(
                        WorkbenchCounterexampleRepairAttempt(
                            id: "ai-repair-round-\(round)",
                            iteration: round,
                            beforeCounterexampleCount: currentVerification.counterexamples.count,
                            afterCounterexampleCount: nextVerification.counterexamples.count,
                            buildSucceeded: nextVerification.buildSucceeded,
                            revertedDueToRegression: true,
                            patchRecord: patchRecord,
                            notes: !nextVerification.buildSucceeded
                                ? "AI 补丁导致编译失败，已自动回滚到前一状态。"
                                : "AI 补丁导致反例数从 \(currentVerification.counterexamples.count) 增至 \(nextVerification.counterexamples.count)，已自动回滚。"
                        )
                    )
                } else {
                    acceptedPatches.append(patchRecord)
                    attempts.append(
                        WorkbenchCounterexampleRepairAttempt(
                            id: "ai-repair-round-\(round)",
                            iteration: round,
                            beforeCounterexampleCount: currentVerification.counterexamples.count,
                            afterCounterexampleCount: nextVerification.counterexamples.count,
                            buildSucceeded: nextVerification.buildSucceeded,
                            revertedDueToRegression: false,
                            patchRecord: patchRecord,
                            notes: nextVerification.differentialPassed
                                ? "AI 补丁编译通过且有限域差分全部通过（0 反例）。"
                                : "AI 补丁编译通过，反例数由 \(currentVerification.counterexamples.count) 降至 \(nextVerification.counterexamples.count)。"
                        )
                    )
                    currentVerification = nextVerification
                }
            }
        }

        let aiElapsedMs = Date().timeIntervalSince(aiStart) * 1000.0
        let aiMetrics = CandidateTrackMetrics(
            trackName: "Machine+AI",
            buildSucceeded: currentVerification.buildSucceeded,
            differentialPassed: currentVerification.differentialPassed,
            verdict: currentVerification.verdict,
            totalCases: currentVerification.coverage.totalCases,
            passedCases: currentVerification.coverage.passedCases,
            counterexampleCount: currentVerification.counterexamples.count,
            elapsedMs: aiElapsedMs
        )

        let delta = MachineVsMachineAIDelta(
            passedCasesDelta: aiMetrics.passedCases - machineMetrics.passedCases,
            counterexampleDelta: aiMetrics.counterexampleCount - machineMetrics.counterexampleCount,
            buildImproved: !machineMetrics.buildSucceeded && aiMetrics.buildSucceeded,
            convergedWithAI: !machineMetrics.differentialPassed && aiMetrics.differentialPassed
        )

        let revertedCount = attempts.filter(\.revertedDueToRegression).count
        let effectivenessVerdict: MachineAIEffectivenessVerdict
        if observedProvenance == .testMock {
            effectivenessVerdict = .mockOnlyNotRealEffectiveness
        } else if delta.convergedWithAI || delta.counterexampleDelta < 0 || delta.buildImproved {
            effectivenessVerdict = .improvedVerified
        } else if revertedCount > 0 && acceptedPatches.isEmpty {
            effectivenessVerdict = .regressedAndReverted
        } else {
            effectivenessVerdict = .noImprovement
        }

        return MachineVsMachineAIEvaluationReport(
            projectName: projectName,
            targetBinarySHA256: facts.executableSHA256 ?? facts.sha256,
            machineBaseline: machineMetrics,
            machineAIResult: aiMetrics,
            delta: delta,
            effectivenessVerdict: effectivenessVerdict,
            provenance: observedProvenance,
            providerID: caps.providerID,
            modelID: configuration.model,
            remoteAuthStatus: remoteAuthStatus,
            remoteBlockReason: nil,
            acceptedPatchCount: acceptedPatches.count,
            revertedAttemptCount: revertedCount,
            repairAttempts: attempts,
            nonEquivalenceDisclaimer: WorkbenchRecoveryVerificationService.nonEquivalenceNotice,
            evaluatedAt: Date()
        )
    }

    private static func remapURL(_ url: URL, from oldRoot: URL, to newRoot: URL) -> URL {
        let prefix = oldRoot.path.hasSuffix("/") ? oldRoot.path : oldRoot.path + "/"
        if url.path.hasPrefix(prefix) {
            let rel = String(url.path.dropFirst(prefix.count))
            return newRoot.appendingPathComponent(rel)
        }
        return newRoot.appendingPathComponent(url.lastPathComponent)
    }

    private static func cloneProjectForIsolatedAIRepair(_ project: GeneratedSourceProject) throws -> GeneratedSourceProject {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("unbin-ai-review-\(UUID().uuidString)", isDirectory: true)
        try fm.copyItem(at: project.rootDirectory, to: tempRoot)
        return GeneratedSourceProject(
            rootDirectory: tempRoot,
            makefileURL: remapURL(project.makefileURL, from: project.rootDirectory, to: tempRoot),
            cmakeURL: remapURL(project.cmakeURL, from: project.rootDirectory, to: tempRoot),
            headerURL: remapURL(project.headerURL, from: project.rootDirectory, to: tempRoot),
            implementationURL: remapURL(project.implementationURL, from: project.rootDirectory, to: tempRoot),
            globalsURL: project.globalsURL.map { remapURL($0, from: project.rootDirectory, to: tempRoot) },
            moduleURLs: project.moduleURLs.map { remapURL($0, from: project.rootDirectory, to: tempRoot) },
            mainURL: remapURL(project.mainURL, from: project.rootDirectory, to: tempRoot),
            objcHeaderURL: project.objcHeaderURL.map { remapURL($0, from: project.rootDirectory, to: tempRoot) },
            reportURL: remapURL(project.reportURL, from: project.rootDirectory, to: tempRoot),
            recoveredFunctions: project.recoveredFunctions,
            skippedFunctions: project.skippedFunctions,
            skippedFunctionRecords: project.skippedFunctionRecords,
            coverageSummary: project.coverageSummary
        )
    }

    private static func requestAIPatchProposal(
        provider: any UnifiedAIProvider,
        configuration: SemanticProviderConfiguration,
        authPolicy: AIProviderAuthPolicy,
        project: GeneratedSourceProject,
        currentVerification: WorkbenchRecoveryVerificationResult,
        round: Int
    ) async throws -> (WorkbenchProposedPatch, AIExecutionProvenance)? {
        let firstCounterexample = currentVerification.counterexamples.first
        let candidateFiles = [project.mainURL] + project.allImplementationURLs
        let sourceSnippets = candidateFiles.prefix(3).compactMap { url -> String? in
            guard let text = try? String(contentsOf: url, encoding: .utf8) else { return nil }
            let prefix = project.rootDirectory.path.hasSuffix("/") ? project.rootDirectory.path : project.rootDirectory.path + "/"
            let rel = url.path.hasPrefix(prefix) ? String(url.path.dropFirst(prefix.count)) : url.lastPathComponent
            return "FILE: \(rel)\n\(text.prefix(4000))"
        }.joined(separator: "\n---\n")

        let untrustedPayload = """
        Round: \(round)
        Counterexamples: \(currentVerification.counterexamples.count)
        First Counterexample:
        - args: \(firstCounterexample?.arguments.joined(separator: " ") ?? "")
        - originalExitCode: \(firstCounterexample?.originalExitCode ?? 0), rebuiltExitCode: \(firstCounterexample?.rebuiltExitCode ?? 0)
        - originalStdout: \(firstCounterexample?.originalStdout ?? "")
        - rebuiltStdout: \(firstCounterexample?.rebuiltStdout ?? "")
        - mismatchReasons: \(firstCounterexample?.mismatchReasons.joined(separator: "; ") ?? "")

        Candidate Sources:
        \(sourceSnippets)
        """
        let fenced = WorkbenchPromptSanitizer.wrapUntrustedData(untrustedPayload)

        let request = AIUnifiedRequest(
            configuration: configuration,
            systemPrompt: "You are a reverse-engineering candidate code reviewer. Return ONLY a JSON object with keys: relativeFilePath, targetSubstring, replacement, rationale. Do not execute anything.",
            userPrompt: "Propose one minimal C source patch to fix the differential counterexample.\n\n\(fenced)",
            requiredJSONKeys: ["relativeFilePath", "targetSubstring", "replacement", "rationale"],
            temperature: 0.0,
            maxOutputTokens: 1024
        )

        let response = try await provider.complete(request, authPolicy: authPolicy)
        guard let canonicalJSON = try? AIStructuredOutputValidator.validateJSONObject(
            response.validatedJSONText ?? response.rawText,
            requiredKeys: ["relativeFilePath", "targetSubstring", "replacement", "rationale"]
        ),
              let data = canonicalJSON.data(using: .utf8),
              let payload = try? JSONDecoder().decode(AICandidatePatchProposalPayload.self, from: data)
        else {
            return nil
        }

        let patch = WorkbenchProposedPatch(
            relativeFilePath: payload.relativeFilePath,
            targetSubstring: payload.targetSubstring,
            replacement: payload.replacement,
            origin: .aiProposal,
            rationale: payload.rationale
        )
        return (patch, response.provenance)
    }
}
