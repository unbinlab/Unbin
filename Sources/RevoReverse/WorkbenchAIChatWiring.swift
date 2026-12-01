import CryptoKit
import Foundation
import SwiftUI

enum PendingAIChatConsentAction: Equatable, Sendable {
    case prompt(String)
    case resume(additionalUserInput: String?)
}

enum WorkbenchAIChatWiringError: LocalizedError, Equatable {
    case unsupportedSyntaxCheckExtension(String)
    case syntaxCheckFailed(String)
    case missingRecoveryInputs
    case differentialIneligible(String)

    var errorDescription: String? {
        switch self {
        case .unsupportedSyntaxCheckExtension(let ext):
            return UnbinL10n.t("Unsupported source extension '.\(ext)' for syntax check.", "不支持对 .\(ext) 文件执行受控语法检查。")
        case .syntaxCheckFailed(let detail):
            return UnbinL10n.t("Syntax check failed: \(detail)", "受控语法检查失败：\(detail)")
        case .missingRecoveryInputs:
            return UnbinL10n.t("RecoveredProject and Ghidra analysis are missing.", "缺少 RecoveredProject 与 Ghidra 分析结果。")
        case .differentialIneligible(let reason):
            return reason
        }
    }
}

private final class RemoteReviewResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<String, Error>?
    func set(_ value: Result<String, Error>) { lock.lock(); result = value; lock.unlock() }
    func get() -> Result<String, Error>? { lock.lock(); defer { lock.unlock() }; return result }
}

/// Pure, headless-testable wiring builders for the right-pane AI workspace.
enum WorkbenchAIChatWiring {
    static func resolveActiveProviderConfiguration(defaults: UserDefaults = .standard) -> SemanticProviderConfiguration? {
        SemanticProviderPreferences.configuration(defaults: defaults)
    }

    static func providerDisplayInfo(for config: SemanticProviderConfiguration?) -> (providerID: String, modelLabel: String) {
        guard let config else {
            return ("offline", UnbinL10n.t("Offline (no model)", "未配置模型（离线）"))
        }
        let providerID = AIProviderRegistry.shared.provider(for: config.transport)?.providerID ?? config.transport.rawValue
        return (providerID, config.model)
    }

    static func requiresRemoteConsent(for config: SemanticProviderConfiguration) -> Bool {
        AIProviderAuthValidator.deploymentScope(for: config) != .localLoopback
    }

    static func checkpointURL(for workspaceRoot: URL) -> URL {
        workspaceRoot.appendingPathComponent("Analysis/AgentSessions/active-session.json")
    }

    static func unknownLedgerURL(for project: StudyProject, workspaceRoot: URL, ghidraResult: GhidraResult?) -> URL {
        let ledgerURL = workspaceRoot.appendingPathComponent("Analysis/unknown-ledger.json")
        guard !FileManager.default.fileExists(atPath: ledgerURL.path), project.facts != nil || ghidraResult != nil else {
            return ledgerURL
        }
        let targetName = project.facts?.name ?? project.name
        let sha = ghidraResult?.sha256 ?? project.facts?.sha256 ?? ""
        let derived = ReconstructionCoverageEvaluator.deriveImplicitUnknowns(targetName: targetName, facts: project.facts, ghidraResult: ghidraResult)
        try? UnknownLedgerStore(targetName: targetName, targetSHA256: sha, entries: derived).save(to: ledgerURL)
        return ledgerURL
    }

    static func resolveRawFunction(entryAddress: String, in analysis: GhidraResult?, selectedFunction: GhidraFunction?) -> GhidraFunction? {
        let trimmed = entryAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return selectedFunction }
        let normTarget = SemanticContextBuilder.normalizeHex(trimmed)
        return analysis?.functions.first(where: { fn in
            SemanticContextBuilder.normalizeHex(fn.entryAddress) == normTarget
                || fn.entryAddress.caseInsensitiveCompare(trimmed) == .orderedSame
                || fn.name.caseInsensitiveCompare(trimmed) == .orderedSame
        })
    }

    static func makeActionContext(
        project: StudyProject, binding: WorkbenchAIChatContextBinding, ghidraResult: GhidraResult?,
        grantStore: AgentPermissionGrantStore, providerConfig: SemanticProviderConfiguration?, providerOverride: (any UnifiedAIProvider)? = nil
    ) -> ProjectAgentActionContext {
        let targetURL = URL(fileURLWithPath: project.sourcePath)
        let workspaceRoot = targetURL.deletingLastPathComponent()
        let sessionBinding = AgentSessionBinding(
            projectID: project.id, targetID: binding.targetID, targetSHA256: binding.targetSHA256,
            selectedFunctionAddress: binding.selectedFunctionAddress, workspaceRoot: workspaceRoot.path
        )
        return ProjectAgentActionContext(
            sessionID: "chat-\(project.id)", binding: sessionBinding, binaryURL: targetURL,
            workspaceRootURL: workspaceRoot, ghidraResult: ghidraResult,
            unknownLedgerURL: unknownLedgerURL(for: project, workspaceRoot: workspaceRoot, ghidraResult: ghidraResult),
            controlledBuildHandler: makeControlledBuildHandler(workspaceRoot: workspaceRoot),
            boundedDifferentialHandler: makeBoundedDifferentialHandler(project: project, workspaceRoot: workspaceRoot, targetURL: targetURL, ghidraResult: ghidraResult),
            remoteReviewHandler: makeRemoteReviewHandler(binding: sessionBinding, grantStore: grantStore, providerConfig: providerConfig, providerOverride: providerOverride)
        )
    }

    static func makeRuntime(
        routingPolicy: AIModelRoutingPolicy,
        grantStore: AgentPermissionGrantStore,
        targetSHA256: String,
        configuration: AgentLoopConfiguration = AgentLoopConfiguration(),
        providerResolver: @escaping AgentLoopRuntime.ProviderResolver = { config in
            guard let provider = AIProviderRegistry.shared.provider(for: config.transport) else {
                throw AIProviderError.unsupportedTransport(config.transport)
            }
            return provider
        }
    ) -> AgentLoopRuntime {
        let authPolicy = AIProviderAuthPolicy(
            remoteDataAuthorized: false,
            allowLoopbackWithoutKey: true,
            credentialLookup: SemanticCredentialStore.read
        )
        return AgentLoopRuntime(
            routingPolicy: routingPolicy,
            configuration: configuration,
            authPolicy: authPolicy,
            providerResolver: providerResolver,
            remoteAuthorizer: { _ in
                if let grant = grantStore.activeGrants(targetSHA256: targetSHA256)
                    .first(where: { $0.sideEffectClass == .remoteModelCall }) {
                    return .approved(grantID: grant.grantID)
                }
                return .denied(reason: UnbinL10n.t(
                    "Remote AI call requires explicit authorization.",
                    "远端或外部 CLI 模型调用需先授权。"
                ))
            }
        )
    }

    private static func makeControlledBuildHandler(workspaceRoot: URL) -> (URL) throws -> String {
        { sourceURL in
            let rootReal = workspaceRoot.resolvingSymlinksInPath().standardizedFileURL
            let sourceReal = sourceURL.resolvingSymlinksInPath().standardizedFileURL
            guard sourceReal.path == rootReal.path || sourceReal.path.hasPrefix(rootReal.path + "/") else {
                throw ProjectAgentActionError.unsafeRelativePath(sourceURL.path)
            }
            let ext = sourceReal.pathExtension.lowercased()
            guard ["c", "h", "cpp", "cc", "m"].contains(ext) else {
                throw WorkbenchAIChatWiringError.unsupportedSyntaxCheckExtension(ext)
            }
            var args: [String] = []
            for candidate in [
                rootReal.appendingPathComponent("Analysis/RecoveredProject/include", isDirectory: true),
                rootReal.appendingPathComponent("RecoveredProject/include", isDirectory: true),
                sourceReal.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("include", isDirectory: true)
            ] where FileManager.default.fileExists(atPath: candidate.path) {
                args.append(contentsOf: ["-I", candidate.path])
            }
            args.append(contentsOf: ["-fsyntax-only", sourceReal.path])
            let result = try ProcessRunner.run("/usr/bin/clang", args, timeout: 30)
            let combined = AgentEventSanitizer.sanitizeSummary(
                [result.stdout, result.stderr].filter { !$0.isEmpty }.joined(separator: "\n"),
                maxLength: 512
            )
            guard result.status == 0 else {
                throw WorkbenchAIChatWiringError.syntaxCheckFailed(combined.isEmpty ? "exit \(result.status)" : combined)
            }
            return combined.isEmpty ? "syntax_ok:\(sourceReal.lastPathComponent)" : combined
        }
    }

    private static func makeBoundedDifferentialHandler(
        project: StudyProject,
        workspaceRoot: URL,
        targetURL: URL,
        ghidraResult: GhidraResult?
    ) -> (String, URL) throws -> String {
        { caseLabel, _ in
            let eligibility = RecoveredBehaviorVerificationGate.evaluate(project: project)
            guard eligibility.isEligible, let facts = project.facts else {
                throw WorkbenchAIChatWiringError.differentialIneligible(
                    eligibility.ineligibilityReason ?? UnbinL10n.t("Target ineligible for differential check.", "目标不符合有界差分验证条件。")
                )
            }
            let recoveredDir = workspaceRoot.appendingPathComponent("Analysis/RecoveredProject", isDirectory: true)
            let generated = try resolveOrGenerateProject(
                recoveredDir: recoveredDir, project: project, facts: facts, targetURL: targetURL, ghidraResult: ghidraResult
            )
            let result = try WorkbenchRecoveryVerificationService.runControlledDifferentialVerification(
                project: generated, projectName: project.name, facts: facts, originalBinaryURL: targetURL,
                testSpecs: parseBehaviorSpecs(from: caseLabel), executionAuthorized: true,
                inputBoundarySummary: "Agent bounded differential: \(caseLabel)", ghidraAnalysisSHA256: ghidraResult?.sha256
            )
            let payload: [String: String] = [
                "verdict": result.verdict.rawValue,
                "passed_cases": "\(result.coverage.passedCases)",
                "total_cases": "\(result.coverage.totalCases)",
                "counterexamples": "\(result.counterexamples.count)"
            ]
            return String(decoding: try JSONEncoder().encode(payload), as: UTF8.self)
        }
    }

    private static func resolveOrGenerateProject(
        recoveredDir: URL, project: StudyProject, facts: FileFacts, targetURL: URL, ghidraResult: GhidraResult?
    ) throws -> GeneratedSourceProject {
        let coreURL = recoveredDir.appendingPathComponent("src/core.c")
        if FileManager.default.fileExists(atPath: coreURL.path) {
            let globalsURL = recoveredDir.appendingPathComponent("src/globals.c")
            let objcHeaderURL = recoveredDir.appendingPathComponent("include/objc_types.h")
            return GeneratedSourceProject(
                rootDirectory: recoveredDir,
                makefileURL: recoveredDir.appendingPathComponent("Makefile"),
                cmakeURL: recoveredDir.appendingPathComponent("CMakeLists.txt"),
                headerURL: recoveredDir.appendingPathComponent("include/recovered.h"),
                implementationURL: coreURL,
                globalsURL: FileManager.default.fileExists(atPath: globalsURL.path) ? globalsURL : nil,
                mainURL: recoveredDir.appendingPathComponent("src/main.c"),
                objcHeaderURL: FileManager.default.fileExists(atPath: objcHeaderURL.path) ? objcHeaderURL : nil,
                reportURL: recoveredDir.appendingPathComponent("reconstruction.json"),
                recoveredFunctions: [], skippedFunctions: []
            )
        }
        guard let ghidraResult else { throw WorkbenchAIChatWiringError.missingRecoveryInputs }
        return try SourceProjectGenerator.generate(
            projectName: project.name, facts: facts, analysis: ghidraResult, outputDirectory: recoveredDir,
            evidence: project.evidence, sourceBinaryURL: targetURL, proposals: [], annotations: [:]
        )
    }

    private static func parseBehaviorSpecs(from caseLabel: String) -> [BehaviorTestSpec] {
        let rawLines = caseLabel
            .components(separatedBy: CharacterSet.newlines.union(CharacterSet(charactersIn: ";")))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .prefix(RecoveredBehaviorVerificationGate.maxFiniteCases)
        guard !rawLines.isEmpty else { return [BehaviorTestSpec(arguments: [])] }
        return rawLines.map { line in
            (line == "[]" || line == "\"\"") ? BehaviorTestSpec(arguments: []) : BehaviorTestSpec(arguments: line.split(whereSeparator: \.isWhitespace).map(String.init))
        }
    }

    private static func makeRemoteReviewHandler(
        binding: AgentSessionBinding,
        grantStore: AgentPermissionGrantStore,
        providerConfig: SemanticProviderConfiguration?,
        providerOverride: (any UnifiedAIProvider)?
    ) -> (String) throws -> String {
        { promptSummary in
            guard let config = providerConfig else {
                throw AIProviderError.providerUnavailable(UnbinL10n.t("No AI model configured.", "尚未配置 AI 模型。"))
            }
            guard !Thread.isMainThread else {
                throw AIProviderError.providerUnavailable(UnbinL10n.t("Remote review cannot block main thread.", "远端模型审阅禁止在主线程同步阻塞调用。"))
            }
            let hasGrant = grantStore.activeGrants(targetSHA256: binding.targetSHA256)
                .contains { $0.sideEffectClass == .remoteModelCall }
            guard hasGrant else {
                throw AIProviderError.remoteAuthorizationRequired(endpoint: config.endpoint.absoluteString)
            }
            let provider: any UnifiedAIProvider
            if let providerOverride {
                provider = providerOverride
            } else if let registered = AIProviderRegistry.shared.provider(for: config.transport) {
                provider = registered
            } else {
                throw AIProviderError.unsupportedTransport(config.transport)
            }
            let req = AIUnifiedRequest(
                configuration: config,
                systemPrompt: "Provide a concise, evidence-grounded review.",
                userPrompt: AgentEventSanitizer.sanitizeSummary(promptSummary, maxLength: 2048)
            )
            let policy = AIProviderAuthPolicy(
                remoteDataAuthorized: true, allowLoopbackWithoutKey: true, credentialLookup: SemanticCredentialStore.read
            )
            let box = RemoteReviewResultBox()
            let sem = DispatchSemaphore(value: 0)
            Task.detached(priority: .userInitiated) {
                do {
                    let resp = try await provider.complete(req, authPolicy: policy)
                    box.set(.success(AgentEventSanitizer.sanitizeSummary(resp.rawText, maxLength: 2048)))
                } catch { box.set(.failure(error)) }
                sem.signal()
            }
            let deadline = DispatchTime.now() + .seconds(max(5, config.timeoutSeconds + 5))
            guard sem.wait(timeout: deadline) == .success, let outcome = box.get() else {
                throw AIProviderError.timeout(seconds: config.timeoutSeconds)
            }
            return try outcome.get()
        }
    }
}

extension IDEWorkspaceView {
    var currentAIChatContextBinding: WorkbenchAIChatContextBinding {
        WorkbenchAIChatContextBinding(
            projectID: project.id,
            projectName: project.name,
            targetID: project.facts?.name ?? project.name,
            targetSHA256: browserData?.analysis.sha256 ?? project.facts?.sha256 ?? "",
            selectedFunctionID: selectedFunctionID,
            selectedFunctionName: selectedFunction?.function.name,
            selectedFunctionAddress: selectedFunction?.function.entryAddress,
            boundEvidenceCount: project.evidence.count,
            boundEvidenceIDs: project.evidence.prefix(20).map(\.id)
        )
    }

    @ViewBuilder
    var aiChatRightPane: some View {
        if let controller = aiChatController {
            WorkbenchAIChatPanel(
                controller: controller,
                analysis: browserData?.analysis,
                browserData: browserData,
                onSendPrompt: { triggerAIChatPrompt(on: controller) },
                onPerformJump: { performEvidenceJump($0) },
                onApproveAndResume: { _ in
                    if controller.lastCheckpointPath != nil, controller.canResumeSession {
                        triggerAIChatResume(on: controller)
                    }
                },
                onResumeSession: { triggerAIChatResume(on: controller) }
            )
        } else {
            Color.clear.onAppear { resetAndRestoreAIChatController() }
        }
    }

    func resetAndRestoreAIChatController() {
        aiChatController?.cancelActiveRun()
        pendingAIChatConsentAction = nil
        let binding = currentAIChatContextBinding
        let ctrl = WorkbenchAIChatController(context: binding)
        ctrl.syncProviderDisplay()
        let workspaceDir = URL(fileURLWithPath: project.sourcePath).deletingLastPathComponent()
        _ = ctrl.restoreCheckpointIfAvailable(
            from: WorkbenchAIChatWiring.checkpointURL(for: workspaceDir),
            expectedProjectID: project.id,
            expectedTargetSHA256: binding.targetSHA256
        )
        aiChatController = ctrl
    }

    func triggerAIChatPrompt(on controller: WorkbenchAIChatController, explicitPrompt: String? = nil) {
        let binding = currentAIChatContextBinding
        controller.updateContext(binding)
        controller.syncProviderDisplay()
        let promptText = (explicitPrompt ?? controller.draftPrompt).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !promptText.isEmpty, !controller.isRunning,
              let config = prepareAIChatProviderConfig(on: controller, binding: binding, pendingAction: .prompt(promptText)) else { return }
        if explicitPrompt != nil, controller.draftPrompt.trimmingCharacters(in: .whitespacesAndNewlines) == promptText {
            controller.draftPrompt = ""
        }
        let (actionContext, runtime, checkpoint) = buildChatExecutionBundle(on: controller, binding: binding, config: config)
        controller.registerActiveTask(Task {
            await controller.sendPrompt(explicitPrompt, runtime: runtime, actionContext: actionContext, checkpointURL: checkpoint)
        })
    }

    func triggerAIChatResume(on controller: WorkbenchAIChatController, additionalUserInput: String? = nil) {
        let binding = currentAIChatContextBinding
        controller.updateContext(binding)
        controller.syncProviderDisplay()
        guard !controller.isRunning,
              let config = prepareAIChatProviderConfig(on: controller, binding: binding, pendingAction: .resume(additionalUserInput: additionalUserInput)) else { return }
        let (actionContext, runtime, checkpoint) = buildChatExecutionBundle(on: controller, binding: binding, config: config)
        controller.registerActiveTask(Task {
            await controller.resumeCheckpoint(runtime: runtime, actionContext: actionContext, checkpointURL: checkpoint, additionalUserInput: additionalUserInput)
        })
    }

    private func buildChatExecutionBundle(
        on controller: WorkbenchAIChatController, binding: WorkbenchAIChatContextBinding, config: SemanticProviderConfiguration
    ) -> (ProjectAgentActionContext, AgentLoopRuntime, URL) {
        let actionContext = WorkbenchAIChatWiring.makeActionContext(
            project: project, binding: binding, ghidraResult: browserData?.analysis,
            grantStore: controller.grantStore, providerConfig: config
        )
        let runtime = WorkbenchAIChatWiring.makeRuntime(
            routingPolicy: AIModelRoutingPolicy(preferLocalFirst: true, defaultCandidates: [config]),
            grantStore: controller.grantStore, targetSHA256: binding.targetSHA256
        )
        return (actionContext, runtime, WorkbenchAIChatWiring.checkpointURL(for: actionContext.workspaceRootURL))
    }

    private func prepareAIChatProviderConfig(
        on controller: WorkbenchAIChatController,
        binding: WorkbenchAIChatContextBinding,
        pendingAction: PendingAIChatConsentAction
    ) -> SemanticProviderConfiguration? {
        guard let config = WorkbenchAIChatWiring.resolveActiveProviderConfiguration() else {
            controller.sessionState = .failed
            controller.hasOfflineFallback = true
            controller.failureReason = UnbinL10n.t(
                "No AI model configured. Add one in Settings to enable remote/local inference.",
                "尚未配置 AI 模型；请先在「设置」中配置模型，当前保持纯离线只读模式。"
            )
            return nil
        }
        if WorkbenchAIChatWiring.requiresRemoteConsent(for: config) {
            let targetSHA = binding.targetSHA256.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !targetSHA.isEmpty else {
                controller.sessionState = .failed
                controller.hasOfflineFallback = true
                controller.failureReason = UnbinL10n.t(
                    "Target SHA-256 unavailable; wait for static inspection before authorizing remote AI.",
                    "目标 SHA-256 尚未就绪，请等待静态检查完成后再授权远端 AI。"
                )
                return nil
            }
            if controller.grantStore.activeGrants(targetSHA256: targetSHA)
                .first(where: { $0.sideEffectClass == .remoteModelCall }) == nil {
                pendingAIChatConsentAction = pendingAction
                showAIRemoteConsentSheet = true
                return nil
            }
        }
        return config
    }

    func authorizePendingAIChatRemoteConsent() {
        let action = pendingAIChatConsentAction
        pendingAIChatConsentAction = nil
        showAIRemoteConsentSheet = false
        guard let controller = aiChatController else { return }
        let targetSHA = currentAIChatContextBinding.targetSHA256.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !targetSHA.isEmpty else {
            WorkbenchAIChatWiring.applyRemoteConsentDeclined(to: controller)
            return
        }
        controller.grantStore.issueGrant(
            sideEffectClass: .remoteModelCall,
            scope: .sessionOnly,
            targetSHA256: targetSHA,
            ttlSeconds: 3600
        )
        switch action {
        case .prompt(let prompt): triggerAIChatPrompt(on: controller, explicitPrompt: prompt)
        case .resume(let extra): triggerAIChatResume(on: controller, additionalUserInput: extra)
        case .none: break
        }
    }

    func declinePendingAIChatRemoteConsent() {
        pendingAIChatConsentAction = nil
        showAIRemoteConsentSheet = false
        WorkbenchAIChatWiring.applyRemoteConsentDeclined(to: aiChatController)
    }
}

extension WorkbenchAIChatWiring {
    @MainActor
    static func applyRemoteConsentDeclined(to controller: WorkbenchAIChatController?) {
        guard let controller else { return }
        controller.sessionState = (controller.completedTurns > 0 || controller.lastCheckpointPath != nil) ? .paused : .failed
        controller.hasOfflineFallback = true
        controller.failureReason = UnbinL10n.t(
            "Remote AI declined; offline read-only preserved.",
            "已拒绝远端 AI 授权，保持纯离线只读模式。"
        )
    }
}
