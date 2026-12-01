import Foundation

struct CoordinatorCandidateVerificationBundle: Sendable {
    var evaluation: MachineVsMachineAIEvaluationReport
    var baselineVerification: WorkbenchRecoveryVerificationResult
    var provenanceComparisons: [WorkbenchProvenanceComparison]
    var specificationDraft: WorkbenchProgramSpecificationDraft
}

@MainActor
extension ResearchCoordinator {
    func createAIReviewProposalsIfNeeded(
        from result: SemanticAnalysisResult,
        request: SemanticAnalysisRequest,
        polishedPseudocode: String? = nil
    ) {
        guard let answer = result.answer,
              let project = projects.first(where: { $0.id == request.projectID }) else { return }
        let sourceURL = URL(fileURLWithPath: project.sourcePath).standardizedFileURL
        let analysisURL = sourceURL.deletingLastPathComponent()
            .appendingPathComponent("Analysis/Ghidra/functions.json")
        guard let data = try? Data(contentsOf: analysisURL),
              let analysis = try? JSONDecoder.revo.decode(GhidraResult.self, from: data) else { return }

        let targetNorm = SemanticContextBuilder.normalizeHex(request.function.entryAddress)
        let existing = ((try? store.proposals(forProjectID: project.id)) ?? []).filter {
            SemanticContextBuilder.normalizeHex($0.targetAddress) == targetNorm
        }
        let citedAddresses = groundedFunctionAddresses(answer: answer, request: request, analysis: analysis)
        let citedEvidence = groundedEvidenceIDs(answer: answer, result: result, request: request, project: project)

        let suggestedName = answer.suggestedName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !suggestedName.isEmpty,
           suggestedName != request.function.name,
           !hasExistingAIProposal(kind: .renameFunction, modelName: result.returnedModel, fallbackModel: request.provider.model, in: existing),
           !existing.contains(where: { $0.kind == .renameFunction && $0.proposedValue == suggestedName }) {
            _ = try? WorkbenchReviewService.createProposal(
                project: project,
                ghidraResult: analysis,
                targetAddress: request.function.entryAddress,
                kind: .renameFunction,
                proposedValue: suggestedName,
                rationale: answer.rationale,
                origin: .aiSuggested,
                modelName: result.returnedModel,
                citedFunctionAddresses: citedAddresses,
                citedEvidenceIDs: citedEvidence,
                store: store
            )
        }

        let commentText = formattedProposalComment(from: answer)
        if !commentText.isEmpty,
           !hasExistingAIProposal(kind: .addComment, modelName: result.returnedModel, fallbackModel: request.provider.model, in: existing),
           !existing.contains(where: { $0.kind == .addComment && $0.proposedValue == commentText }) {
            _ = try? WorkbenchReviewService.createProposal(
                project: project,
                ghidraResult: analysis,
                targetAddress: request.function.entryAddress,
                kind: .addComment,
                proposedValue: commentText,
                rationale: answer.rationale,
                origin: .aiSuggested,
                modelName: result.returnedModel,
                citedFunctionAddresses: citedAddresses,
                citedEvidenceIDs: citedEvidence,
                store: store
            )
        }

        let candidatePolish = (polishedPseudocode ?? answer.polishedPseudocode)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !candidatePolish.isEmpty,
           candidatePolish != request.function.pseudocode,
           !hasExistingAIProposal(kind: .polishPseudocode, modelName: result.returnedModel, fallbackModel: request.provider.model, in: existing),
           !existing.contains(where: { $0.kind == .polishPseudocode && $0.proposedValue == candidatePolish }) {
            _ = try? WorkbenchReviewService.createProposal(
                project: project,
                ghidraResult: analysis,
                targetAddress: request.function.entryAddress,
                kind: .polishPseudocode,
                proposedValue: candidatePolish,
                rationale: answer.rationale,
                origin: .aiSuggested,
                modelName: result.returnedModel,
                citedFunctionAddresses: citedAddresses,
                citedEvidenceIDs: citedEvidence,
                store: store
            )
        }
    }

    func reconcileAIReviewProposalsIfNeeded(
        from recoveredResult: SemanticAnalysisResult?,
        evidence: Evidence,
        request: SemanticAnalysisRequest
    ) {
        if let recoveredResult {
            createAIReviewProposalsIfNeeded(from: recoveredResult, request: request)
            return
        }
        guard let answer = parseAnswerFromEvidenceDetail(evidence.detail, title: evidence.title) else { return }
        let synthesized = SemanticAnalysisResult(
            evidence: evidence,
            returnedModel: evidence.provenance?.toolVersion ?? request.provider.model,
            promptSHA256: evidence.provenance?.promptSHA256 ?? "",
            requestSHA256: evidence.provenance?.requestSHA256 ?? "",
            providerClass: "recovered",
            tokenUsage: evidence.provenance?.modelTokenUsage,
            answer: answer
        )
        createAIReviewProposalsIfNeeded(from: synthesized, request: request)
    }

    func verifyCandidateWithMachineVsAI(
        projectID: String,
        testSpecs: [BehaviorTestSpec],
        policy: MachineAIReviewPolicy,
        provider: any UnifiedAIProvider,
        configuration: SemanticProviderConfiguration,
        authPolicy: AIProviderAuthPolicy = AIProviderAuthPolicy(),
        outputDirectory: URL? = nil
    ) async throws -> CoordinatorCandidateVerificationBundle {
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[index].facts else {
            throw engineDispatchError(UnbinL10n.t("Project has not completed file inspection.", "研究项目尚未完成文件识别。"))
        }
        let project = projects[index]
        let sourceURL = URL(fileURLWithPath: project.sourcePath).standardizedFileURL
        let projectDir = sourceURL.deletingLastPathComponent()
        let analysisURL = projectDir.appendingPathComponent("Analysis/Ghidra/functions.json")
        guard let data = try? Data(contentsOf: analysisURL),
              let analysis = try? JSONDecoder.revo.decode(GhidraResult.self, from: data) else {
            throw engineDispatchError(UnbinL10n.t("Missing Ghidra analysis result.", "缺少可验证的 Ghidra 分析结果。"))
        }

        let proposals = (try? store.proposals(forProjectID: projectID)) ?? []
        let annotationList = (try? store.annotations(forProjectID: projectID)) ?? []
        let annotations = Dictionary(annotationList.map { ($0.targetAddress, $0) }, uniquingKeysWith: { first, _ in first })
        let reviewDir = outputDirectory ?? projectDir.appendingPathComponent("Analysis/RecoveredCandidateReview", isDirectory: true)
        if FileManager.default.fileExists(atPath: reviewDir.path) {
            try? FileManager.default.removeItem(at: reviewDir)
        }
        let generated = try SourceProjectGenerator.generate(
            projectName: project.name,
            facts: facts,
            analysis: analysis,
            outputDirectory: reviewDir,
            evidence: project.evidence,
            sourceBinaryURL: sourceURL,
            proposals: proposals,
            annotations: annotations
        )
        let ghidraEvidenceIDs = project.evidence
            .filter { $0.kind == .observed || $0.kind == .derived }
            .map(\.id)

        let evaluation = try await MachineVsMachineAICandidateReviewService.evaluate(
            project: generated,
            projectName: project.name,
            facts: facts,
            originalBinaryURL: sourceURL,
            testSpecs: testSpecs,
            policy: policy,
            provider: provider,
            configuration: configuration,
            authPolicy: authPolicy,
            ghidraAnalysisSHA256: analysis.sha256,
            ghidraEvidenceIDs: ghidraEvidenceIDs
        )
        let baselineVerification = try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
            project: generated,
            projectName: project.name,
            facts: facts,
            originalBinaryURL: sourceURL,
            testSpecs: testSpecs,
            executionAuthorized: policy.executionAuthorized,
            inputBoundarySummary: policy.inputBoundarySummary,
            ghidraAnalysisSHA256: analysis.sha256,
            ghidraEvidenceIDs: ghidraEvidenceIDs
        )

        let coreContent = (try? String(contentsOf: generated.implementationURL, encoding: .utf8)) ?? ""
        let comparisons = analysis.functions
            .filter { !$0.thunk && !$0.pseudocode.isEmpty }
            .prefix(8)
            .map { fn in
                WorkbenchRecoveryVerificationService.buildProvenanceComparison(
                    function: fn,
                    candidateRelativePath: "src/core.c",
                    candidateContent: coreContent,
                    proposals: proposals
                )
            }
        let specDraft = WorkbenchRecoveryVerificationService.buildProgramSpecificationDraft(
            projectName: project.name,
            facts: facts,
            analysis: analysis,
            verificationResult: baselineVerification
        )
        try persistVerificationEvidence(
            projectID: projectID,
            facts: facts,
            analysis: analysis,
            policy: policy,
            evaluation: evaluation,
            existingDerivedIDs: ghidraEvidenceIDs
        )
        return CoordinatorCandidateVerificationBundle(
            evaluation: evaluation,
            baselineVerification: baselineVerification,
            provenanceComparisons: comparisons,
            specificationDraft: specDraft
        )
    }

    private func persistVerificationEvidence(
        projectID: String,
        facts: FileFacts,
        analysis: GhidraResult,
        policy: MachineAIReviewPolicy,
        evaluation: MachineVsMachineAIEvaluationReport,
        existingDerivedIDs: [String]
    ) throws {
        let machineID = "machine-baseline-\(UUID().uuidString.prefix(8))"
        let machineEv = Evidence(
            id: machineID,
            kind: .derived,
            title: UnbinL10n.t("Machine Candidate Verification", "机器候选验证"),
            detail: "Machine baseline: build=\(evaluation.machineBaseline.buildSucceeded), passed=\(evaluation.machineBaseline.passedCases)/\(evaluation.machineBaseline.totalCases), verdict=\(evaluation.machineBaseline.verdict.rawValue)",
            source: "ResearchCoordinator / machine-vs-ai-review",
            provenance: EvidenceProvenance(
                projectID: projectID,
                binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID,
                architecture: facts.architectures.first,
                tool: "WorkbenchRecoveryVerificationService",
                toolVersion: "1.0",
                relatedEvidenceIDs: existingDerivedIDs,
                analysisSliceSHA256: analysis.analysisSliceSHA256
            )
        )
        let aiEv = Evidence(
            kind: .inferred,
            title: UnbinL10n.t("AI Candidate Review (\(evaluation.effectivenessVerdict.rawValue))", "AI 候选评审（\(evaluation.effectivenessVerdict.rawValue)）"),
            detail: "Provenance=\(evaluation.provenance.rawValue), accepted=\(evaluation.acceptedPatchCount), reverted=\(evaluation.revertedAttemptCount), passed=\(evaluation.machineAIResult.passedCases)/\(evaluation.machineAIResult.totalCases)",
            source: "ResearchCoordinator / machine-vs-ai-review",
            provenance: EvidenceProvenance(
                projectID: projectID,
                binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID,
                architecture: facts.architectures.first,
                tool: evaluation.providerID,
                toolVersion: evaluation.modelID,
                relatedEvidenceIDs: [machineID],
                analysisSliceSHA256: analysis.analysisSliceSHA256
            )
        )
        var additions = [machineEv, aiEv]
        if evaluation.provenance != .testMock && evaluation.machineAIResult.differentialPassed {
            let verifiedEv = Evidence(
                kind: .verified,
                title: UnbinL10n.t("Bounded Differential Passed", "有限域差分验证通过"),
                detail: "Verified \(evaluation.machineAIResult.passedCases)/\(evaluation.machineAIResult.totalCases) bounded cases under \(policy.inputBoundarySummary).",
                source: "ResearchCoordinator / machine-vs-ai-review",
                provenance: EvidenceProvenance(
                    projectID: projectID,
                    binarySHA256: facts.sha256,
                    imageUUID: facts.imageUUID,
                    architecture: facts.architectures.first,
                    tool: "WorkbenchRecoveryVerificationService",
                    toolVersion: "1.0",
                    relatedEvidenceIDs: [machineID] + existingDerivedIDs,
                    verificationScope: policy.inputBoundarySummary,
                    analysisSliceSHA256: analysis.analysisSliceSHA256
                )
            )
            additions.append(verifiedEv)
        }
        _ = try manageEvidence(projectID: projectID, additions: additions)
    }

    private func hasExistingAIProposal(
        kind: WorkbenchProposalKind,
        modelName: String,
        fallbackModel: String,
        in existing: [WorkbenchReviewProposal]
    ) -> Bool {
        let trimmedModel = modelName.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedFallback = fallbackModel.trimmingCharacters(in: .whitespacesAndNewlines)
        return existing.contains { proposal in
            guard proposal.kind == kind, proposal.origin == .aiSuggested else { return false }
            let existingModel = (proposal.modelName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return existingModel == trimmedModel || (!trimmedFallback.isEmpty && existingModel == trimmedFallback)
        }
    }

    private func groundedFunctionAddresses(
        answer: SemanticModelAnswer,
        request: SemanticAnalysisRequest,
        analysis: GhidraResult
    ) -> [String] {
        let validByNormalized = Dictionary(
            analysis.functions.map { (SemanticContextBuilder.normalizeHex($0.entryAddress), $0.entryAddress) },
            uniquingKeysWith: { first, _ in first }
        )
        var out: [String] = [request.function.entryAddress]
        var seen = Set([SemanticContextBuilder.normalizeHex(request.function.entryAddress)])
        for raw in answer.citedFunctionAddresses ?? [] {
            let norm = SemanticContextBuilder.normalizeHex(raw)
            if let canonical = validByNormalized[norm], seen.insert(norm).inserted {
                out.append(canonical)
            }
        }
        return out
    }

    private func groundedEvidenceIDs(
        answer: SemanticModelAnswer,
        result: SemanticAnalysisResult,
        request: SemanticAnalysisRequest,
        project: StudyProject
    ) -> [String] {
        let validIDs = Set(project.evidence.map(\.id))
        var out: [String] = []
        var seen = Set<String>()
        for candidate in request.supportingEvidence.map(\.id) + [result.evidence.id] + (answer.citedEvidenceIDs ?? []) {
            let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
            if validIDs.contains(trimmed), seen.insert(trimmed).inserted {
                out.append(trimmed)
            }
        }
        return out
    }

    private func formattedProposalComment(from answer: SemanticModelAnswer) -> String {
        var commentParts: [String] = []
        let purpose = answer.purpose.trimmingCharacters(in: .whitespacesAndNewlines)
        if !purpose.isEmpty {
            commentParts.append(UnbinL10n.t("Purpose: \(purpose)", "用途推测：\(purpose)"))
        }
        let rationale = answer.rationale.trimmingCharacters(in: .whitespacesAndNewlines)
        if !rationale.isEmpty {
            commentParts.append(UnbinL10n.t("Rationale: \(rationale)", "依据：\(rationale)"))
        }
        if !answer.openQuestions.isEmpty {
            let joined = answer.openQuestions.joined(separator: UnbinL10n.t("; ", "；"))
            commentParts.append(UnbinL10n.t("Open: \(joined)", "待核实：\(joined)"))
        }
        return commentParts.joined(separator: "\n")
    }

    private func parseAnswerFromEvidenceDetail(_ detail: String, title: String) -> SemanticModelAnswer? {
        var suggestedName = ""
        if title.hasPrefix("AI 函数语义推测：") {
            suggestedName = String(title.dropFirst("AI 函数语义推测：".count))
        }
        enum Section { case none, purpose, rationale }
        var section: Section = .none
        var purposeLines: [String] = []
        var rationaleLines: [String] = []
        let stopPrefixes = [
            "模型不确定性", "未解决问题：", "模型报告用量", "模型未返回", "此内容为模型推断"
        ]
        for line in detail.components(separatedBy: "\n") {
            if line.hasPrefix("AI 候选名称：") {
                if suggestedName.isEmpty {
                    suggestedName = String(line.dropFirst("AI 候选名称：".count))
                }
                section = .none
            } else if line.hasPrefix("用途推测：") {
                purposeLines.append(String(line.dropFirst("用途推测：".count)))
                section = .purpose
            } else if line.hasPrefix("推理依据：") {
                rationaleLines.append(String(line.dropFirst("推理依据：".count)))
                section = .rationale
            } else if stopPrefixes.contains(where: { line.hasPrefix($0) }) {
                section = .none
            } else if section == .purpose {
                purposeLines.append(line)
            } else if section == .rationale {
                rationaleLines.append(line)
            }
        }
        let purpose = purposeLines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        let rationale = rationaleLines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !suggestedName.isEmpty, !purpose.isEmpty, !rationale.isEmpty else { return nil }
        return SemanticModelAnswer(
            suggestedName: suggestedName,
            purpose: purpose,
            rationale: rationale,
            uncertainty: 0.5,
            openQuestions: []
        )
    }
}
