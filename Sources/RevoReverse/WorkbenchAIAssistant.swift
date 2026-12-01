import Foundation

/// Read-only tool names exposed to the controlled AI investigation agent.
enum WorkbenchToolName: String, Codable, CaseIterable, Sendable {
    case getTargetOverview = "get_target_overview"
    case searchFunctions = "search_functions"
    case getFunctionDetail = "get_function_detail"
    case queryCallGraph = "query_call_graph"
    case searchStrings = "search_strings"
    case searchEvidence = "search_evidence"
}

struct WorkbenchToolCall: Codable, Equatable, Sendable {
    var tool: WorkbenchToolName
    var query: String?
    var filter: WorkbenchFunctionFilter?
    var entryAddress: String?
    var direction: WorkbenchCallGraphDirection?
    var depth: Int?
    var evidenceLevel: EvidenceKind?
    var offset: Int?
    var limit: Int?
}

struct WorkbenchToolTraceEntry: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var iteration: Int
    var call: WorkbenchToolCall
    var outputJSON: String
    var outputBytes: Int
    var truncated: Bool
    var error: String?
}

struct WorkbenchClaim: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var statement: String
    /// Classification of the claim itself; AI synthesis is `.inferred` while cited facts link to `.observed`/`.derived`.
    var evidenceLevel: EvidenceKind
    var citedFunctionAddresses: [String]
    var citedEvidenceIDs: [String]

    init(
        id: String = UUID().uuidString,
        statement: String,
        evidenceLevel: EvidenceKind = .inferred,
        citedFunctionAddresses: [String] = [],
        citedEvidenceIDs: [String] = []
    ) {
        self.id = id
        self.statement = statement
        self.evidenceLevel = evidenceLevel
        self.citedFunctionAddresses = citedFunctionAddresses
        self.citedEvidenceIDs = citedEvidenceIDs
    }
}

enum WorkbenchGroundingStatus: String, Codable, Equatable, Sendable {
    case grounded
    case insufficientEvidence
    case rejectedFabricatedCitation
}

struct WorkbenchInvestigationBudget: Codable, Equatable, Sendable {
    var maxIterations: Int
    var maxToolOutputBytes: Int
    var maxTotalToolOutputBytes: Int
    var maxTokenBudget: Int?

    static let `default` = WorkbenchInvestigationBudget(
        maxIterations: 6,
        maxToolOutputBytes: 16_384,
        maxTotalToolOutputBytes: 48_000,
        maxTokenBudget: nil
    )
}

struct WorkbenchInvestigationRequest: Sendable {
    var project: StudyProject
    var ghidraResult: GhidraResult
    var annotations: [String: WorkbenchAnnotation]
    var question: String
    var focusFunctionAddress: String?
    var provider: SemanticProviderConfiguration?
    var remoteDataAuthorized: Bool
    var budget: WorkbenchInvestigationBudget
    var cancellationToken: ProcessCancellationToken?

    init(
        project: StudyProject,
        ghidraResult: GhidraResult,
        annotations: [String: WorkbenchAnnotation] = [:],
        question: String,
        focusFunctionAddress: String? = nil,
        provider: SemanticProviderConfiguration? = nil,
        remoteDataAuthorized: Bool = false,
        budget: WorkbenchInvestigationBudget = .default,
        cancellationToken: ProcessCancellationToken? = nil
    ) {
        self.project = project
        self.ghidraResult = ghidraResult
        self.annotations = annotations
        self.question = question
        self.focusFunctionAddress = focusFunctionAddress
        self.provider = provider
        self.remoteDataAuthorized = remoteDataAuthorized
        self.budget = budget
        self.cancellationToken = cancellationToken
    }
}

enum WorkbenchModelStep: Codable, Equatable, Sendable {
    case toolCall(WorkbenchToolCall)
    case finalAnswer(WorkbenchModelFinalAnswer)
}

struct WorkbenchModelFinalAnswer: Codable, Equatable, Sendable {
    var summary: String
    var insufficientEvidence: Bool
    var claims: [WorkbenchClaim]
    var suggestedNextSteps: [String]
}

struct WorkbenchModelTurnResult: Sendable {
    var step: WorkbenchModelStep
    var returnedModel: String
    var estimatedTokens: Int
    var reportedTokens: Int?
}

struct WorkbenchInvestigationResult: Codable, Equatable, Sendable {
    var targetSHA256: String
    var question: String
    var focusFunctionAddress: String?
    var summary: String
    var groundingStatus: WorkbenchGroundingStatus
    var insufficientEvidence: Bool
    var claims: [WorkbenchClaim]
    var fabricatedCitations: [String]
    var suggestedNextSteps: [String]
    var toolTrace: [WorkbenchToolTraceEntry]
    var iterationsUsed: Int
    var totalToolOutputBytes: Int
    var estimatedTokensUsed: Int
    var reportedTokensUsed: Int?
    var modelName: String
}

enum WorkbenchAssistantError: LocalizedError, Equatable, Sendable {
    case providerNotConfigured
    case remoteAuthorizationRequired
    case emptyQuestion
    case cancelled
    case iterationLimitExceeded(Int)
    case tokenBudgetExceeded(used: Int, limit: Int)
    case outputBudgetExceeded(used: Int, limit: Int)
    case modelFailure(String)

    var errorDescription: String? {
        switch self {
        case .providerNotConfigured:
            return "未配置 AI 模型提供方；可继续使用原生静态逆向工具进行手工分析。"
        case .remoteAuthorizationRequired:
            return "向远端或非本机回环模型发送分析数据前，必须获得明确的用户授权。"
        case .emptyQuestion:
            return "请输入具体的逆向调查问题。"
        case .cancelled:
            return "AI 调查任务已取消。"
        case .iterationLimitExceeded(let limit):
            return "已达到最大调查轮次上限（\(limit) 轮），已安全停止。"
        case .tokenBudgetExceeded(let used, let limit):
            return "已超出本次调查 token 预算（已用 \(used) / 上限 \(limit)），已安全停止。"
        case .outputBudgetExceeded(let used, let limit):
            return "已超出工具输出总字节上限（已用 \(used) / 上限 \(limit)），已安全停止。"
        case .modelFailure(let detail):
            return "模型调用失败：\(detail)"
        }
    }
}

/// Pluggable driver for one controlled investigation turn.
protocol WorkbenchModelDriver: Sendable {
    func nextStep(
        question: String,
        focusFunctionAddress: String?,
        targetSHA256: String,
        toolTrace: [WorkbenchToolTraceEntry],
        provider: SemanticProviderConfiguration,
        cancellationToken: ProcessCancellationToken?
    ) async throws -> WorkbenchModelTurnResult
}

/// Strict read-only tool dispatcher backed exclusively by `WorkbenchQueryService`.
/// Never mutates `GhidraResult`, `StudyProject`, or `ProjectStore`.
enum WorkbenchToolDispatcher {
    static func dispatch(
        call: WorkbenchToolCall,
        project: StudyProject,
        ghidraResult: GhidraResult,
        annotations: [String: WorkbenchAnnotation],
        iteration: Int,
        maxOutputBytes: Int,
        cancellationToken: ProcessCancellationToken?
    ) -> WorkbenchToolTraceEntry {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]

        let rawJSON: String
        let errorString: String?

        switch call.tool {
        case .getTargetOverview:
            let res = WorkbenchQueryService.getTargetOverview(project: project, ghidraResult: ghidraResult)
            rawJSON = (try? String(data: encoder.encode(res), encoding: .utf8)) ?? "{}"
            errorString = res.error

        case .searchFunctions:
            let res = WorkbenchQueryService.searchFunctions(
                in: ghidraResult,
                query: call.query ?? "",
                filter: call.filter ?? .all,
                offset: call.offset ?? 0,
                limit: call.limit ?? 25,
                annotations: annotations,
                cancellationToken: cancellationToken
            )
            rawJSON = (try? String(data: encoder.encode(res), encoding: .utf8)) ?? "{}"
            errorString = res.error

        case .getFunctionDetail:
            let addr = call.entryAddress ?? ""
            let res = WorkbenchQueryService.getFunctionDetail(
                in: ghidraResult,
                entryAddress: addr,
                annotations: annotations
            )
            rawJSON = (try? String(data: encoder.encode(res), encoding: .utf8)) ?? "{}"
            errorString = res.error

        case .queryCallGraph:
            let addr = call.entryAddress ?? ""
            let res = WorkbenchQueryService.queryCallGraph(
                in: ghidraResult,
                entryAddress: addr,
                direction: call.direction ?? .both,
                depth: call.depth ?? 2,
                annotations: annotations,
                cancellationToken: cancellationToken
            )
            rawJSON = (try? String(data: encoder.encode(res), encoding: .utf8)) ?? "{}"
            errorString = res.error

        case .searchStrings:
            let res = WorkbenchQueryService.searchStrings(
                in: ghidraResult,
                query: call.query ?? "",
                offset: call.offset ?? 0,
                limit: call.limit ?? 25,
                cancellationToken: cancellationToken
            )
            rawJSON = (try? String(data: encoder.encode(res), encoding: .utf8)) ?? "{}"
            errorString = res.error

        case .searchEvidence:
            let res = WorkbenchQueryService.searchEvidence(
                in: project,
                level: call.evidenceLevel,
                query: call.query ?? "",
                offset: call.offset ?? 0,
                limit: call.limit ?? 25
            )
            rawJSON = (try? String(data: encoder.encode(res), encoding: .utf8)) ?? "{}"
            errorString = res.error
        }

        let boundedMax = max(256, maxOutputBytes)
        let utf8Count = rawJSON.utf8.count
        let truncated: Bool
        let finalJSON: String
        if utf8Count > boundedMax {
            truncated = true
            let prefixData = Data(rawJSON.utf8.prefix(boundedMax))
            finalJSON = (String(data: prefixData, encoding: .utf8) ?? String(rawJSON.prefix(boundedMax))) + "...[TRUNCATED]"
        } else {
            truncated = false
            finalJSON = rawJSON
        }

        return WorkbenchToolTraceEntry(
            id: "iter-\(iteration)-\(call.tool.rawValue)",
            iteration: iteration,
            call: call,
            outputJSON: finalJSON,
            outputBytes: finalJSON.utf8.count,
            truncated: truncated,
            error: errorString
        )
    }
}

/// Verifies that every cited function address and evidence ID in AI claims actually exists
/// in the analyzed target, rejecting fabricated addresses or evidence IDs fail-closed.
enum WorkbenchClaimValidator {
    struct ValidationOutcome: Equatable, Sendable {
        var groundingStatus: WorkbenchGroundingStatus
        var fabricatedCitations: [String]
    }

    static func validate(
        answer: WorkbenchModelFinalAnswer,
        project: StudyProject,
        ghidraResult: GhidraResult
    ) -> ValidationOutcome {
        let validAddresses = Set(ghidraResult.functions.map { $0.entryAddress.lowercased() })
        let validEvidenceIDs = Set(project.evidence.map(\.id))

        var fabricated: [String] = []
        for claim in answer.claims {
            for addr in claim.citedFunctionAddresses {
                let normalized = addr.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if normalized.isEmpty || !validAddresses.contains(normalized) {
                    fabricated.append(addr)
                }
            }
            for evID in claim.citedEvidenceIDs {
                let trimmed = evID.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty || !validEvidenceIDs.contains(trimmed) {
                    fabricated.append("evidence:\(evID)")
                }
            }
        }

        if !fabricated.isEmpty {
            return ValidationOutcome(
                groundingStatus: .rejectedFabricatedCitation,
                fabricatedCitations: Array(Set(fabricated)).sorted()
            )
        }
        if answer.insufficientEvidence {
            return ValidationOutcome(
                groundingStatus: .insufficientEvidence,
                fabricatedCitations: []
            )
        }
        return ValidationOutcome(
            groundingStatus: .grounded,
            fabricatedCitations: []
        )
    }
}

/// Controlled, evidence-backed AI investigation orchestrator.
enum WorkbenchAIAssistant {
    /// Checks whether sending data to `provider` requires explicit user remote-data authorization.
    static func requiresRemoteAuthorization(provider: SemanticProviderConfiguration) -> Bool {
        switch provider.transport {
        case .codexCLI, .geminiCLI, .antigravityCLI:
            return true
        case .openAIChat, .openAIResponses, .anthropicMessages, .geminiGenerateContent:
            guard let host = provider.endpoint.host?.lowercased() else { return true }
            return !(host == "127.0.0.1" || host == "localhost" || host == "::1")
        }
    }

    static func investigate(
        request: WorkbenchInvestigationRequest,
        driver: any WorkbenchModelDriver
    ) async throws -> WorkbenchInvestigationResult {
        let trimmedQuestion = request.question.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedQuestion.isEmpty else {
            throw WorkbenchAssistantError.emptyQuestion
        }
        guard let provider = request.provider else {
            throw WorkbenchAssistantError.providerNotConfigured
        }
        if requiresRemoteAuthorization(provider: provider) && !request.remoteDataAuthorized {
            throw WorkbenchAssistantError.remoteAuthorizationRequired
        }
        if request.cancellationToken?.isCancelled == true {
            throw WorkbenchAssistantError.cancelled
        }

        let maxIterations = max(1, min(request.budget.maxIterations, 16))
        var trace: [WorkbenchToolTraceEntry] = []
        var totalOutputBytes = 0
        var estimatedTokens = 0
        var reportedTokens: Int? = nil
        var lastModel = provider.model

        for iteration in 1...maxIterations {
            if request.cancellationToken?.isCancelled == true {
                throw WorkbenchAssistantError.cancelled
            }

            let turn = try await driver.nextStep(
                question: trimmedQuestion,
                focusFunctionAddress: request.focusFunctionAddress,
                targetSHA256: request.ghidraResult.sha256,
                toolTrace: trace,
                provider: provider,
                cancellationToken: request.cancellationToken
            )
            lastModel = turn.returnedModel
            estimatedTokens += max(0, turn.estimatedTokens)
            if let rep = turn.reportedTokens {
                reportedTokens = (reportedTokens ?? 0) + max(0, rep)
            }

            if let tokenLimit = request.budget.maxTokenBudget {
                let accounted = reportedTokens ?? estimatedTokens
                if accounted > tokenLimit {
                    throw WorkbenchAssistantError.tokenBudgetExceeded(used: accounted, limit: tokenLimit)
                }
            }

            switch turn.step {
            case .toolCall(let call):
                let entry = WorkbenchToolDispatcher.dispatch(
                    call: call,
                    project: request.project,
                    ghidraResult: request.ghidraResult,
                    annotations: request.annotations,
                    iteration: iteration,
                    maxOutputBytes: request.budget.maxToolOutputBytes,
                    cancellationToken: request.cancellationToken
                )
                totalOutputBytes += entry.outputBytes
                trace.append(entry)
                if totalOutputBytes > request.budget.maxTotalToolOutputBytes {
                    throw WorkbenchAssistantError.outputBudgetExceeded(
                        used: totalOutputBytes,
                        limit: request.budget.maxTotalToolOutputBytes
                    )
                }

            case .finalAnswer(let answer):
                let validation = WorkbenchClaimValidator.validate(
                    answer: answer,
                    project: request.project,
                    ghidraResult: request.ghidraResult
                )
                let safeSummary: String
                if validation.groundingStatus == .rejectedFabricatedCitation {
                    safeSummary = "已拒绝包含未核实/伪造引用的模型结论（不存在的引用：\(validation.fabricatedCitations.joined(separator: ", "))）。请基于实际 Ghidra 函数列表与证据继续手工核查。"
                } else {
                    safeSummary = answer.summary
                }
                return WorkbenchInvestigationResult(
                    targetSHA256: request.ghidraResult.sha256,
                    question: trimmedQuestion,
                    focusFunctionAddress: request.focusFunctionAddress,
                    summary: safeSummary,
                    groundingStatus: validation.groundingStatus,
                    insufficientEvidence: answer.insufficientEvidence,
                    claims: validation.groundingStatus == .rejectedFabricatedCitation ? [] : answer.claims,
                    fabricatedCitations: validation.fabricatedCitations,
                    suggestedNextSteps: answer.suggestedNextSteps,
                    toolTrace: trace,
                    iterationsUsed: iteration,
                    totalToolOutputBytes: totalOutputBytes,
                    estimatedTokensUsed: estimatedTokens,
                    reportedTokensUsed: reportedTokens,
                    modelName: lastModel
                )
            }
        }

        throw WorkbenchAssistantError.iterationLimitExceeded(maxIterations)
    }
}
