import Foundation
import CryptoKit

@MainActor
extension ResearchCoordinator {
    /// Solves a user-selected branch condition from the project's own Ghidra output. This is
    /// static predicate recovery and candidate generation; it does not execute the target.
    @discardableResult
    func dispatchConstraintSolving(projectID: String, functionOffset: String, branchIndex: Int,
                                   direction: BranchDirection, domains: [String: ClosedRange<UInt64>],
                                   maximumAssignments: Int = 65_536, bitWidth: Int = 64) throws -> Evidence {
        try dispatchConstraintSolving(projectID: projectID, functionOffset: functionOffset,
            branchIndex: branchIndex, direction: direction, unsignedDomains: domains,
            signedDomains: nil, bitWidth: bitWidth, maximumAssignments: maximumAssignments)
    }

    @discardableResult
    func dispatchSignedConstraintSolving(projectID: String, functionOffset: String, branchIndex: Int,
                                         direction: BranchDirection, domains: [String: ClosedRange<Int64>],
                                         bitWidth: Int) throws -> Evidence {
        try dispatchConstraintSolving(projectID: projectID, functionOffset: functionOffset,
            branchIndex: branchIndex, direction: direction, unsignedDomains: nil,
            signedDomains: domains, bitWidth: bitWidth, maximumAssignments: 0)
    }

    @discardableResult
    func dispatchConstraintSolving(projectID: String, functionOffset: String, branchIndex: Int,
                                           direction: BranchDirection,
                                           unsignedDomains: [String: ClosedRange<UInt64>]?,
                                           signedDomains: [String: ClosedRange<Int64>]?,
                                           bitWidth: Int?, maximumAssignments: Int,
                                           precomputedExecutionData: Data? = nil) throws -> Evidence {
        guard (unsignedDomains != nil) != (signedDomains != nil),
              signedDomains == nil || bitWidth != nil else {
            throw engineDispatchError("约束求解输入域必须且只能选择一种有符号或无符号位向量类型。")
        }
        let domains = unsignedDomains ?? [:]
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[initialIndex].facts else {
            throw engineDispatchError("研究项目尚未完成文件识别。")
        }
        if let reason = GhidraQualityAssessment.encryptedImageBlockReason(facts) {
            throw engineDispatchError(reason)
        }
        let source = URL(fileURLWithPath: projects[initialIndex].sourcePath)
        let analysisURL = source.deletingLastPathComponent().appendingPathComponent("Analysis/Ghidra/functions.json")
        let expectedImageSHA256 = facts.format == "iOS 应用归档" ? facts.executableSHA256 : facts.sha256
        guard let data = try? Data(contentsOf: analysisURL),
              let analysis = try? JSONDecoder.revo.decode(GhidraResult.self, from: data),
              expectedImageSHA256 == analysis.sha256,
              let function = analysis.functions.first(where: { $0.imageRelativeOffset == functionOffset }),
              GhidraQualityAssessment.isSuitableForSemanticInference(function) else {
            throw engineDispatchError("所选函数不属于当前二进制的有效 Ghidra 反编译结果。")
        }
        guard let ghidraEvidence = projects[initialIndex].evidence.first(where: {
            $0.title == "Ghidra 函数恢复完成" && $0.kind == .derived &&
            $0.provenance?.binarySHA256 == analysis.sha256
        }) else {
            throw engineDispatchError("缺少与当前二进制对应的 Ghidra 分析证据。")
        }

        struct RequestIdentity: Codable {
            var projectID: String
            var binarySHA256: String
            var functionOffset: String
            var branchIndex: Int
            var direction: BranchDirection
            var domains: [String: ClosedRange<UInt64>]
            var signedDomains: [String: ClosedRange<Int64>]?
            var bitWidth: Int?
            var maximumAssignments: Int
        }
        struct ImageRequestIdentity: Codable {
            var projectID: String
            var binarySHA256: String
            var imageSHA256: String
            var functionOffset: String
            var branchIndex: Int
            var direction: BranchDirection
            var domains: [String: ClosedRange<UInt64>]
            var signedDomains: [String: ClosedRange<Int64>]?
            var bitWidth: Int?
            var maximumAssignments: Int
        }
        let identity = RequestIdentity(projectID: projectID, binarySHA256: facts.sha256,
            functionOffset: functionOffset, branchIndex: branchIndex, direction: direction,
            domains: domains, signedDomains: signedDomains,
            bitWidth: (signedDomains != nil || bitWidth != 64) ? bitWidth : nil,
            maximumAssignments: maximumAssignments)
        let imageSHA256 = analysis.sha256 == facts.sha256 ? nil : analysis.sha256
        let identityData: Data
        if let imageSHA256 {
            identityData = try JSONEncoder.revo.encode(ImageRequestIdentity(projectID: projectID,
                binarySHA256: facts.sha256, imageSHA256: imageSHA256, functionOffset: functionOffset,
                branchIndex: branchIndex, direction: direction, domains: domains,
                signedDomains: signedDomains,
                bitWidth: (signedDomains != nil || bitWidth != 64) ? bitWidth : nil,
                maximumAssignments: maximumAssignments))
        } else {
            identityData = try JSONEncoder.revo.encode(identity)
        }
        let digest = Self.sha256(identityData.base64EncodedString())
        let evidenceID = "constraint-solve-\(digest.prefix(28))"
        let signalID = "\(evidenceID)-request"
        let projectDirectory = source.deletingLastPathComponent()
        let artifactRelativePath = "Analysis/ConstraintSolving/\(digest).json"
        let artifactDirectory = projectDirectory.appendingPathComponent("Analysis/ConstraintSolving", isDirectory: true)
        let artifactURL = projectDirectory.appendingPathComponent(artifactRelativePath)
        try rejectProjectSymlinkPath(from: projectDirectory,
            to: projectDirectory.appendingPathComponent("Analysis", isDirectory: true))
        try rejectProjectSymlinkPath(from: projectDirectory, to: artifactDirectory)
        try rejectProjectSymlinkPath(from: projectDirectory, to: artifactURL)

        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        guard let manifest = registry.route(signalTrigger: "constraint.solve.requested")
            .first(where: { $0.id == ResearchSkillID.constraintSolving.manifestID }) else {
            throw engineDispatchError("当前安装资源中缺少 bounded-constraint-solving Skill。")
        }
        let invocation: SkillInvocation
        if let signedDomains, let bitWidth {
            invocation = .ghidraSignedBitVectorConstraint(function: function, branchIndex: branchIndex,
                direction: direction, domains: signedDomains, bitWidth: bitWidth)
        } else {
            invocation = .ghidraBranchConstraint(function: function, branchIndex: branchIndex,
                direction: direction, domains: domains, maximumAssignments: maximumAssignments,
                bitWidth: bitWidth ?? 64)
        }
        func computeArtifact() throws -> ConstraintSolvingArtifact {
            let execution: GhidraConstraintExecution
            if let precomputedExecutionData {
                let decoded = try JSONDecoder.revo.decode(GhidraConstraintExecution.self,
                                                           from: precomputedExecutionData)
                let expected = try GhidraConstraintExtractor.extract(from: function,
                    branchIndex: branchIndex, direction: direction)
                guard decoded.extracted == expected,
                      decoded.solverMetadata?.bitWidth == bitWidth,
                      decoded.solverMetadata?.signedness == (signedDomains == nil
                        ? Z3IntegerSemantics.unsignedBitVector.rawValue
                        : Z3IntegerSemantics.signedBitVector.rawValue),
                      decoded.solverMetadata?.querySHA256.count == 64 else {
                    throw engineDispatchError("后台约束求解结果与当前函数、分支或整数语义不匹配。")
                }
                execution = decoded
            } else {
                guard case .ghidraConstraint(let computed) = try SkillExecutor.execute(invocation) else {
                    throw SkillExecutionError.invalidInputForSkill("bounded-constraint-solving-output")
                }
                execution = computed
            }
            return ConstraintSolvingArtifact(schemaVersion: 1, evidenceID: evidenceID, projectID: projectID,
                binarySHA256: facts.sha256, imageSHA256: imageSHA256,
                sourceGhidraEvidenceID: ghidraEvidence.id,
                function: function, branchIndex: branchIndex, direction: direction,
                domains: domains, signedDomains: signedDomains,
                bitWidth: (signedDomains != nil || bitWidth != 64) ? bitWidth : nil,
                maximumAssignments: maximumAssignments, execution: execution)
        }

        if let existing = projects[initialIndex].evidence.first(where: { $0.id == evidenceID }) {
            let artifact = try computeArtifact()
            guard let savedData = try? readBoundedProjectArtifact(artifactRelativePath,
                      projectDirectory: projectDirectory, maximumBytes: 16 * 1_024 * 1_024),
                  let saved = try? JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: savedData),
                  saved.isEquivalentTo(artifact),
                  existing.kind == .derived,
                  existing.title == "Ghidra 分支约束候选已生成",
                  existing.provenance?.projectID == projectID,
                  existing.provenance?.binarySHA256 == facts.sha256,
                  existing.provenance?.tool == manifest.id,
                  existing.provenance?.imageRelativeOffset == functionOffset,
                  existing.provenance?.relatedEvidenceIDs == [ghidraEvidence.id],
                  !existing.detail.contains("工件 SHA-256：")
                    || existing.detail.contains("工件 SHA-256：\(Self.sha256(savedData))") else {
                throw engineDispatchError("相同稳定请求 ID 下的约束结果或来源已变化；拒绝覆盖既有证据。")
            }
            try reconcilePersistedResult(projectID: projectID, signalID: signalID,
                skill: .constraintSolving, summary: "已验证持久化约束候选并恢复调度完成状态。")
            try queueAutomaticCEGISFollowup(projectID: projectID, facts: facts, function: function,
                constraintEvidenceID: evidenceID, signedDomains: signedDomains, bitWidth: bitWidth)
            return existing
        }

        var orchestrator = try ResearchOrchestrator(restoring: projects[initialIndex].orchestrationState
            ?? ResearchOrchestrator().state)
        orchestrator.resume()
        orchestrator.retryBlockedAction(evidenceID: signalID, skill: .constraintSolving)
        if orchestrator.state.pendingActions.contains(where: {
            $0.skill == .constraintSolving && $0.evidenceID != signalID
        }) {
            throw engineDispatchError("另一个约束求解请求仍在队列中；请先完成或恢复该操作。")
        }
        orchestrator.route([ResearchSignal(id: signalID, kind: .constraintRequested,
            evidenceKind: .derived, detail: "用户选择函数 \(function.name) @ \(functionOffset) 的第 \(branchIndex + 1) 个 if 条件，目标分支：\(direction.rawValue)。")])
        guard let action = orchestrator.nextAction(availableSkills: [.constraintSolving],
                skillFilter: [.constraintSolving],
                availableSkillRoutes: registry.availableResearchSkillRoutes), action.evidenceID == signalID else {
            projects[initialIndex].orchestrationState = orchestrator.state
            persist(&projects[initialIndex])
            throw engineDispatchError("当前调度预算或队列状态不允许执行约束求解。")
        }
        projects[initialIndex].orchestrationState = orchestrator.state
        persist(&projects[initialIndex])
        try requirePersistence(projectID)

        do {
            // Persist the routed running action before invoking the bounded solver.
            let artifact = try computeArtifact()
            let expectedArtifactData = try JSONEncoder.revo.encode(artifact)
            let artifactData: Data
            if FileManager.default.fileExists(atPath: artifactURL.path) {
                let orphanData = try readBoundedProjectArtifact(artifactRelativePath,
                    projectDirectory: projectDirectory, maximumBytes: 16 * 1_024 * 1_024)
                guard let orphan = try? JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: orphanData),
                      orphan.isEquivalentTo(artifact) else {
                    throw engineDispatchError("孤立约束工件与当前二进制、请求或重算结果不匹配；拒绝覆盖。")
                }
                artifactData = orphanData
            } else {
                try writeProjectArtifactWithoutOverwriting(expectedArtifactData,
                    relativePath: artifactRelativePath, projectDirectory: projectDirectory)
                artifactData = expectedArtifactData
            }
            #if DEBUG
            constraintArtifactWrittenHook?()
            #endif
            let candidateText = formatConstraintCandidate(artifact.execution.solution, signed: signedDomains != nil,
                bitWidth: bitWidth ?? 64) ?? "当前有限域内没有找到解"
            let evidence = Evidence(id: evidenceID, kind: .derived, title: "Ghidra 分支约束候选已生成",
                detail: "函数 \(function.name) @ \(functionOffset)，条件：\(artifact.execution.extracted.sourceCondition)，分支：\(direction.rawValue)。候选：\(candidateText)。\(artifact.execution.verificationScope) 尚未执行目标进行行为验证。工件 SHA-256：\(Self.sha256(artifactData))。",
                source: "SkillExecutor / \(manifest.id) v\(manifest.version)；Analysis/ConstraintSolving/\(digest).json",
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                    imageUUID: facts.imageUUID, architecture: facts.architectures.first,
                    tool: manifest.id, toolVersion: manifest.version,
                    imageRelativeOffset: functionOffset, relatedEvidenceIDs: [ghidraEvidence.id],
                    verificationScope: artifact.execution.verificationScope))
            _ = try manageEvidence(projectID: projectID, additions: [evidence])
            guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                  var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state) else { throw engineDispatchError("研究项目在约束求解期间已关闭。") }
            let durableProject = projects[latest]
            try completed.finishCurrentAction(.derived(summary: "从 Ghidra 条件生成有限域候选：\(candidateText)。目标执行验证仍未完成。"))
            projects[latest].orchestrationState = completed.state
            try persistCompletionOrRestore(projectID, to: durableProject)
            try queueAutomaticCEGISFollowup(projectID: projectID, facts: facts, function: function,
                constraintEvidenceID: evidenceID, signedDomains: signedDomains, bitWidth: bitWidth)
            return evidence
        } catch {
            if !completionRollbackProjectIDs.contains(projectID),
               let latest = projects.firstIndex(where: { $0.id == projectID }),
               var failed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state),
               failed.state.actions.contains(where: { $0.id == action.id && $0.status == .running }) {
                try? failed.finishCurrentAction(.failed(summary: error.localizedDescription))
                projects[latest].orchestrationState = failed.state
                persist(&projects[latest])
            }
            throw error
        }
    }

    /// Converts an eligible solved signed-byte branch into a persisted CEGIS follow-up.
    /// The action remains queued and authorization-gated; this method never executes the Mach-O.
    func queueAutomaticCEGISFollowup(projectID: String, facts: FileFacts,
        function: GhidraFunction, constraintEvidenceID: String,
        signedDomains: [String: ClosedRange<Int64>]?, bitWidth: Int?) throws {
        guard let signedDomains, let bitWidth, (1...8).contains(bitWidth), signedDomains.count == 1,
              facts.format == "Mach-O", facts.platform == "macOS", facts.architectures.contains("arm64"),
              facts.encrypted != true,
              let (parameterName, domain) = signedDomains.first else { return }
        let lower = -(Int64(1) << (bitWidth - 1))
        let upper = (Int64(1) << (bitWidth - 1)) - 1
        let recoveredParameters = function.parameters ?? CDeclarationParser.parseParameters(from: function.signature, platform: facts.platform, architecture: "arm64")
        guard domain.lowerBound == lower, domain.upperBound == upper,
              let parameter = recoveredParameters?.first(where: { $0.name == parameterName }),
              parameter.kind == .signedInteger, parameter.bitWidth == bitWidth,
              recoveredParameters?.filter({ $0.kind == .signedInteger }).count == 1,
              let index = projects.firstIndex(where: { $0.id == projectID }),
              let constraintEvidence = projects[index].evidence.first(where: { $0.id == constraintEvidenceID }),
              constraintEvidence.kind == .derived else { return }

        let source = URL(fileURLWithPath: projects[index].sourcePath).standardizedFileURL
        let projectDirectory = source.deletingLastPathComponent()
        let resolvedSource = source.resolvingSymlinksInPath().standardizedFileURL
        let resolvedProjectDirectory = projectDirectory.resolvingSymlinksInPath().standardizedFileURL
        let isSymbolicLink = (try? source.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true
        guard !isSymbolicLink, resolvedSource.deletingLastPathComponent() == resolvedProjectDirectory,
              FileManager.default.isExecutableFile(atPath: source.path),
              let data = try? Data(contentsOf: source, options: [.mappedIfSafe]),
              Self.sha256(data) == facts.sha256 else { return }

        let plan = CEGISFollowupPlan(constraintEvidenceID: constraintEvidenceID,
            functionOffset: function.imageRelativeOffset, argumentPrefix: [],
            domain: domain, maximumNodes: 5)
        guard plan.isValid,
              let seed = try? loadCEGISConstraintSeed(project: projects[index], facts: facts,
                  projectDirectory: projectDirectory, function: function, evidenceID: constraintEvidenceID),
              domain.contains(seed.input) else { return }
        let requestPrefix = try CEGISRequestIdentity.requestPrefix(projectID: projectID,
            binarySHA256: facts.sha256, plan: plan)
        let signalID = "\(requestPrefix)planned"
        guard let latest = projects.firstIndex(where: { $0.id == projectID }) else { return }
        var orchestrator = try ResearchOrchestrator(restoring: projects[latest].orchestrationState
            ?? ResearchOrchestrator().state)
        guard !orchestrator.state.isPaused, !orchestrator.state.isBudgetExhausted,
              !orchestrator.state.actions.contains(where: {
                  $0.skill == .cegisValidation && $0.cegisFollowupPlan?.functionOffset == function.imageRelativeOffset
              }) else { return }
        let oldState = orchestrator.state
        try orchestrator.routeCEGISFollowup(signalID: signalID,
            detail: "Z3 已为 \(function.name) @ \(function.imageRelativeOffset) 找到位于完整 Int\(bitWidth) 域内的输入 \(seed.input)。已排入有限域 CEGIS；运行前仍需确认该命令行参考程序映射到此函数并单独授权。",
            plan: plan)
        orchestrator.updateAutonomousPlan(with: [constraintEvidence])
        guard orchestrator.state != oldState else { return }
        projects[latest].orchestrationState = orchestrator.state
        persist(&projects[latest])
        try requirePersistence(projectID)
    }

    /// Executes a persisted CEGIS follow-up only after a fresh authorization decision.
    /// The plan itself is inert and recovered from the selected queued scheduler action.
    @discardableResult
    func dispatchCEGISFollowup(projectID: String, actionID: String,
                               runtimeExecutionAuthorized: Bool,
                               cancellationToken: ProcessCancellationToken? = nil) async throws -> Evidence {
        guard let project = projects.first(where: { $0.id == projectID }),
              let action = project.orchestrationState?.actions.first(where: { $0.id == actionID }),
              action.skill == .cegisValidation,
              action.requiresRuntimeAuthorization,
              action.status == .queued || action.status == .completed,
              let plan = action.cegisFollowupPlan, plan.isValid else {
            throw engineDispatchError("找不到有效的待授权 CEGIS 后续计划。")
        }
        return try await dispatchCEGISValidation(projectID: projectID,
            functionOffset: plan.functionOffset, argumentPrefix: plan.argumentPrefix,
            domain: plan.domain, maximumNodes: plan.maximumNodes,
            runtimeExecutionAuthorized: runtimeExecutionAuthorized,
            cancellationToken: cancellationToken,
            constraintEvidenceID: plan.constraintEvidenceID)
    }

    /// Runs an explicitly authorized, bounded command-line reference program for one recovered
    /// unary integer function. Only a project-local macOS ARM64 Mach-O can be executed here.
    /// The finite-domain result is never presented as global semantic equivalence.
    @discardableResult
    func dispatchCEGISValidation(projectID: String, functionOffset: String,
                                 argumentPrefix: [String] = [], domain: ClosedRange<Int64>,
                                 maximumNodes: Int = 7,
                                 runtimeExecutionAuthorized: Bool,
                                 cancellationToken: ProcessCancellationToken? = nil,
                                 constraintEvidenceID: String? = nil) async throws -> Evidence {
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[initialIndex].facts else {
            throw engineDispatchError("研究项目尚未完成文件识别。")
        }
        let source = URL(fileURLWithPath: projects[initialIndex].sourcePath).standardizedFileURL
        let projectDirectory = source.deletingLastPathComponent()
        let resolvedSource = source.resolvingSymlinksInPath().standardizedFileURL
        let resolvedProjectDirectory = projectDirectory.resolvingSymlinksInPath().standardizedFileURL
        let isSymbolicLink = (try? source.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true
        guard facts.encrypted != true, facts.format == "Mach-O", facts.platform == "macOS", facts.architectures.contains("arm64"),
              !isSymbolicLink, resolvedSource.deletingLastPathComponent() == resolvedProjectDirectory,
              FileManager.default.isExecutableFile(atPath: source.path),
              let fileData = try? Data(contentsOf: source, options: [.mappedIfSafe]),
              Self.sha256(fileData) == facts.sha256 else {
            throw engineDispatchError("CEGIS 仅接受与项目识别哈希一致、未报告加密且可执行的 macOS ARM64 Mach-O；不会运行 IPA 或 iOS 程序。")
        }
        guard maximumNodes > 0, maximumNodes <= 7, argumentPrefix.count <= 32,
              argumentPrefix.allSatisfy({ $0.utf8.count <= 4_096 && !$0.utf8.contains(0) }) else {
            throw engineDispatchError("CEGIS 参数超出限制（表达式节点最多 7；固定参数最多 32 项，每项最多 4 KiB）。")
        }
        let span = domain.upperBound.subtractingReportingOverflow(domain.lowerBound)
        guard !span.overflow, span.partialValue >= 0, span.partialValue < 256 else {
            throw engineDispatchError("CEGIS 有限输入域最多允许 256 个整数。")
        }
        let scope = "仅覆盖命令行参考适配器的整数域 \(domain.lowerBound)...\(domain.upperBound)，共 \(Int(span.partialValue) + 1) 个输入；不表示全域等价，也不证明命令行入口与 Ghidra 函数地址之间的映射。"
        let analysisURL = projectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
        try rejectProjectSymlinkPath(from: projectDirectory, to: analysisURL)
        guard let analysisData = try? Data(contentsOf: analysisURL),
              let analysis = try? JSONDecoder.revo.decode(GhidraResult.self, from: analysisData),
              analysis.sha256 == facts.sha256,
              let function = analysis.functions.first(where: { $0.imageRelativeOffset == functionOffset }),
              function.decompilationStatus == "decompiled",
              let ghidraEvidence = projects[initialIndex].evidence.first(where: {
                  $0.title == "Ghidra 函数恢复完成" && $0.kind == .derived &&
                  $0.provenance?.binarySHA256 == facts.sha256
              }) else {
            throw engineDispatchError("所选函数必须来自当前 macOS Mach-O 的 Ghidra 反编译结果。")
        }
        let constraintSeed: (input: Int64, evidence: Evidence, artifactSHA256: String)?
        if let constraintEvidenceID {
            let seed = try loadCEGISConstraintSeed(project: projects[initialIndex], facts: facts,
                projectDirectory: projectDirectory, function: function, evidenceID: constraintEvidenceID)
            guard domain.contains(seed.input) else {
                throw engineDispatchError("CEGIS 输入域不包含约束求解得到的初始样本。")
            }
            constraintSeed = seed
        } else {
            constraintSeed = nil
        }

        let followupPlan = CEGISFollowupPlan(constraintEvidenceID: constraintEvidenceID,
            functionOffset: functionOffset, argumentPrefix: argumentPrefix,
            domain: domain, maximumNodes: maximumNodes)
        let digest = try CEGISRequestIdentity.digest(projectID: projectID,
            binarySHA256: facts.sha256, plan: followupPlan)
        let evidenceID = "cegis-\(digest.prefix(28))"
        let requestPrefix = "\(evidenceID)-request-"
        let artifactRelativePath = "Analysis/CEGIS/\(digest).json"
        let artifactDirectory = projectDirectory.appendingPathComponent("Analysis/CEGIS", isDirectory: true)
        let artifactURL = projectDirectory.appendingPathComponent(artifactRelativePath)
        let quarantineDirectory = projectDirectory.appendingPathComponent("Analysis/CEGISQuarantine", isDirectory: true)
        try rejectProjectSymlinkPath(from: projectDirectory, to: projectDirectory.appendingPathComponent("Analysis", isDirectory: true))
        try rejectProjectSymlinkPath(from: projectDirectory, to: artifactDirectory)
        try rejectProjectSymlinkPath(from: projectDirectory, to: artifactURL)

        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        guard let manifest = registry.route(signalTrigger: "candidate.needs.validation")
            .first(where: { $0.id == ResearchSkillID.cegisValidation.manifestID }) else {
            throw engineDispatchError("当前安装资源中缺少 bounded-cegis Skill。")
        }
        if let existing = projects[initialIndex].evidence.first(where: { $0.id == evidenceID }) {
            func historyMarkerMatches(_ detail: String, schemaVersion: Int) -> Bool {
                if schemaVersion == 1 {
                    return !detail.contains("CEGIS 历史格式：2") && !detail.contains("CEGIS 历史格式：3")
                }
                return detail.contains("CEGIS 历史格式：\(schemaVersion)")
            }
            guard let data = try? readBoundedProjectArtifact(artifactRelativePath,
                      projectDirectory: projectDirectory, maximumBytes: 32 * 1_024 * 1_024),
                  let saved = try? JSONDecoder.revo.decode(CEGISArtifact.self, from: data),
                  saved.constraintEvidenceID == constraintSeed?.evidence.id,
                  saved.constraintArtifactSHA256 == constraintSeed?.artifactSHA256,
                  (saved.seedInputs ?? []) == (constraintSeed.map { [$0.input] } ?? []),
                  saved.hasValidVersionedHistory, saved.evidenceID == evidenceID,
                  saved.signalID.hasPrefix(requestPrefix),
                  saved.projectID == projectID, saved.binarySHA256 == facts.sha256,
                  saved.sourceGhidraEvidenceID == ghidraEvidence.id,
                  saved.function == function, saved.argumentPrefix == argumentPrefix,
                  saved.domain == domain, saved.maximumNodes == maximumNodes,
                  saved.result.domain == domain,
                  saved.result.exhaustivelyVerifiedInputCount == Int(span.partialValue) + 1,
                  saved.result.referenceOutputs.map(\.input) == Array(domain.lowerBound...domain.upperBound),
                  saved.result.referenceOutputs.allSatisfy({ saved.result.expression.evaluate($0.input) == $0.output }),
                  historyMarkerMatches(existing.detail, schemaVersion: saved.schemaVersion),
                  existing.kind == .verified,
                  existing.title == "CEGIS 有限域候选已验证",
                  existing.provenance?.projectID == projectID,
                  existing.provenance?.binarySHA256 == facts.sha256,
                  existing.provenance?.imageRelativeOffset == function.imageRelativeOffset,
                  existing.provenance?.relatedEvidenceIDs.contains(ghidraEvidence.id) == true,
                  existing.provenance?.verificationScope?.contains("\(domain.lowerBound)...\(domain.upperBound)") == true,
                  existing.detail.contains("工件 SHA-256：\(Self.sha256(data))") else {
                throw engineDispatchError("相同 CEGIS 请求 ID 下的工件或来源已变化；拒绝覆盖既有证据。")
            }
            try reconcilePersistedResult(projectID: projectID, signalID: saved.signalID,
                skill: .cegisValidation, summary: "已验证并恢复已保存的有限域 CEGIS 工件；未重新运行参考程序。",
                verificationScope: scope)
            return existing
        }

        var orchestrator = try ResearchOrchestrator(restoring: projects[initialIndex].orchestrationState
            ?? ResearchOrchestrator().state)
        orchestrator.resume()
        let signalID = orchestrator.state.pendingActions.first(where: {
            $0.skill == .cegisValidation && $0.cegisFollowupPlan == followupPlan
        })?.evidenceID ?? orchestrator.state.pendingActions.first(where: {
            $0.skill == .cegisValidation && $0.evidenceID.hasPrefix(requestPrefix)
        })?.evidenceID ?? "\(requestPrefix)\(UUID().uuidString)"
        if orchestrator.state.pendingActions.contains(where: {
            $0.skill == .cegisValidation && !$0.evidenceID.hasPrefix(requestPrefix)
        }) {
            throw engineDispatchError("另一个 CEGIS 操作仍在队列中；请先完成或恢复该操作。")
        }
        try orchestrator.routeCEGISFollowup(signalID: signalID,
            detail: "对函数 \(function.name) @ \(functionOffset) 的命令行参考行为执行 \(domain.count) 个有界整数输入的反例引导验证。\(constraintSeed.map { "以约束证据 \($0.evidence.id) 的输入 \($0.input) 作为初始样本。" } ?? "")",
            plan: followupPlan)
        guard let action = orchestrator.nextAction(availableSkills: [.cegisValidation],
                runtimeAuthorized: runtimeExecutionAuthorized, skillFilter: [.cegisValidation],
                availableSkillRoutes: registry.availableResearchSkillRoutes),
              action.evidenceID == signalID, action.skill == .cegisValidation else {
            projects[initialIndex].orchestrationState = orchestrator.state
            persist(&projects[initialIndex])
            try requirePersistence(projectID)
            if !runtimeExecutionAuthorized { throw SkillExecutionError.executionAuthorizationRequired }
            throw engineDispatchError("当前调度预算或队列状态不允许执行 CEGIS。")
        }
        projects[initialIndex].orchestrationState = orchestrator.state
        persist(&projects[initialIndex])
        try requirePersistence(projectID)

        do {
            if FileManager.default.fileExists(atPath: artifactURL.path) {
                try rejectProjectSymlinkPath(from: projectDirectory, to: artifactURL)
                guard !projects[initialIndex].evidence.contains(where: { $0.id == evidenceID }),
                      let values = try? artifactURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
                      values.isRegularFile == true, let size = values.fileSize,
                      size >= 0, size <= 32 * 1_024 * 1_024 else {
                    throw engineDispatchError("CEGIS 孤立工件不是受支持的普通文件或超过 32 MiB；拒绝执行和覆盖。")
                }
                try rejectProjectSymlinkPath(from: projectDirectory, to: quarantineDirectory)
                try FileManager.default.createDirectory(at: quarantineDirectory, withIntermediateDirectories: true)
                let quarantineValues = try quarantineDirectory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                guard quarantineValues.isDirectory == true, quarantineValues.isSymbolicLink != true else {
                    throw engineDispatchError("CEGIS 隔离目录无效；拒绝覆盖孤立工件。")
                }
                let quarantinedFiles = try FileManager.default.contentsOfDirectory(at: quarantineDirectory,
                    includingPropertiesForKeys: [.isRegularFileKey], options: [.skipsHiddenFiles])
                guard quarantinedFiles.count < 16 else {
                    throw engineDispatchError("CEGIS 隔离记录已达 16 项上限；请先检查并归档旧记录。")
                }
                let quarantineURL = quarantineDirectory.appendingPathComponent(
                    "\(digest)-\(UUID().uuidString).orphan")
                try rejectProjectSymlinkPath(from: projectDirectory, to: quarantineURL)
                try FileManager.default.moveItem(at: artifactURL, to: quarantineURL)
            }
            let resultData = try await Task.detached(priority: .utility) {
                let invocation = SkillInvocation.boundedCEGIS(binary: source, argumentPrefix: argumentPrefix,
                    domain: domain, maximumNodes: maximumNodes,
                    initialInputs: constraintSeed.map { [$0.input] } ?? [],
                    executionAuthorized: runtimeExecutionAuthorized)
                guard case .boundedCEGIS(let result) = try SkillExecutor.execute(invocation,
                    cancellationToken: cancellationToken) else {
                    throw SkillExecutionError.invalidInputForSkill("bounded-cegis-output")
                }
                return try JSONEncoder.revo.encode(result)
            }.value
            let result = try JSONDecoder.revo.decode(CEGISResult.self, from: resultData)
            let artifact = CEGISArtifact(schemaVersion: constraintSeed == nil ? 2 : 3,
                evidenceID: evidenceID, signalID: signalID,
                projectID: projectID,
                binarySHA256: facts.sha256, sourceGhidraEvidenceID: ghidraEvidence.id, function: function,
                argumentPrefix: argumentPrefix, domain: domain, maximumNodes: maximumNodes, result: result,
                constraintEvidenceID: constraintSeed?.evidence.id,
                constraintArtifactSHA256: constraintSeed?.artifactSHA256,
                seedInputs: constraintSeed.map { [$0.input] })
            try FileManager.default.createDirectory(at: artifactURL.deletingLastPathComponent(),
                withIntermediateDirectories: true)
            let artifactData = try JSONEncoder.revo.encode(artifact)
            try rejectProjectSymlinkPath(from: projectDirectory, to: artifactURL)
            guard !FileManager.default.fileExists(atPath: artifactURL.path) else {
                throw engineDispatchError("CEGIS 工件路径在验证期间已出现文件；拒绝覆盖。")
            }
            try artifactData.write(to: artifactURL, options: .atomic)
            #if DEBUG
            cegisArtifactWrittenHook?()
            #endif
            let observations = result.referenceOutputs.map { "\($0.input)→\($0.output)" }.joined(separator: ", ")
            let relatedEvidence = [ghidraEvidence.id] + (constraintSeed.map { [$0.evidence.id] } ?? [])
            let seedDetail = constraintSeed.map {
                "初始样本 \($0.input) 来自分支约束证据 \($0.evidence.id)（工件 SHA-256：\($0.artifactSHA256)）；该输入已交由参考程序实际执行。"
            } ?? ""
            let evidence = Evidence(id: evidenceID, kind: .verified, title: "CEGIS 有限域候选已验证",
                detail: "函数 \(function.name) @ \(functionOffset)。候选：\(result.sourceLikeFunction)；记录 \(result.counterexamples.count) 个反例、\(result.iterations.count) 轮迭代。CEGIS 历史格式：\(artifact.schemaVersion)。参考程序观测：\(observations)。\(seedDetail)\(scope) 工件 SHA-256：\(Self.sha256(artifactData))。",
                source: "SkillExecutor / \(manifest.id) v\(manifest.version)；Analysis/CEGIS/\(digest).json",
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                    imageUUID: facts.imageUUID, architecture: facts.architectures.first,
                    tool: manifest.id, toolVersion: manifest.version,
                    imageRelativeOffset: functionOffset, relatedEvidenceIDs: relatedEvidence,
                    verificationScope: scope))
            _ = try manageEvidence(projectID: projectID, additions: [evidence])
            guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                  var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state) else { throw engineDispatchError("研究项目在 CEGIS 期间已关闭。") }
            let durableProject = projects[latest]
            try completed.finishCurrentAction(.verified(summary: "有限域内 \(result.exhaustivelyVerifiedInputCount) 个输入与参考程序一致。",
                scope: scope))
            projects[latest].orchestrationState = completed.state
            try persistCompletionOrRestore(projectID, to: durableProject)
            return evidence
        } catch {
            if !completionRollbackProjectIDs.contains(projectID),
               let latest = projects.firstIndex(where: { $0.id == projectID }),
               var failed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state),
               failed.state.actions.contains(where: { $0.id == action.id && $0.status == .running }) {
                try? failed.finishCurrentAction(.failed(summary: error.localizedDescription))
                projects[latest].orchestrationState = failed.state
                persist(&projects[latest])
            }
            throw error
        }
    }

    /// Learns from a project-local, explicitly authorized macOS command-line oracle.
    /// Each process starts from its initial state and receives the query as a JSON argument.
    @discardableResult
    func runActiveAutomataExperiment(projectID: String, experimentID: String, alphabet: [String],
                                     argumentPrefix: [String] = [], maximumQueries: Int = 200,
                                     equivalenceDepth: Int = 3, perQueryTimeout: TimeInterval = 5,
                                     runtimeExecutionAuthorized: Bool,
                                     cancellationToken: ProcessCancellationToken? = nil) async throws -> Evidence {
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[index].facts else { throw engineDispatchError("研究项目尚未完成文件识别。") }
        guard activeAutomataTokens[projectID] == nil else {
            throw engineDispatchError("该项目已有正在运行的状态实验。")
        }
        guard !experimentID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              experimentID.utf8.count <= 128, argumentPrefix.count <= 32,
              argumentPrefix.allSatisfy({ $0.utf8.count <= 4_096 && !$0.utf8.contains(0) }),
              perQueryTimeout.isFinite, perQueryTimeout > 0, perQueryTimeout <= 30 else {
            throw engineDispatchError("状态实验参数超出限制。")
        }
        let source = URL(fileURLWithPath: projects[index].sourcePath).standardizedFileURL
        let projectDirectory = source.deletingLastPathComponent()
        guard facts.encrypted != true,
              facts.format == "Mach-O", facts.platform == "macOS", facts.architectures.contains("arm64"),
              facts.bytes > 0, facts.bytes <= 512 * 1_024 * 1_024,
              (try? source.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true,
              source.resolvingSymlinksInPath().deletingLastPathComponent() == projectDirectory.resolvingSymlinksInPath(),
              FileManager.default.isExecutableFile(atPath: source.path),
              let contents = try? Data(contentsOf: source, options: [.mappedIfSafe]),
              Self.sha256(contents) == facts.sha256 else {
            throw engineDispatchError("状态实验仅接受项目内哈希匹配的 macOS ARM64 可执行文件；此路径不提供沙盒。")
        }
        let digest = Self.sha256(experimentID)
        let artifactURL = projectDirectory.appendingPathComponent("Analysis/ActiveAutomata/\(digest).json")
        guard artifactURL.deletingLastPathComponent().resolvingSymlinksInPath().path.hasPrefix(projectDirectory.resolvingSymlinksInPath().path + "/") else {
            throw engineDispatchError("状态实验目录越出项目工作区。")
        }
        guard (try? artifactURL.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true else {
            throw engineDispatchError("状态实验工件不能是符号链接。")
        }
        let signalID = "automata-request-\(digest)"
        if let existing = projects[index].evidence.first(where: { $0.id == "automata-model-\(digest)" }) {
            guard let data = try? Data(contentsOf: artifactURL),
                  let saved = try? JSONDecoder.revo.decode(ActiveAutomataArtifact.self, from: data),
                  saved.projectID == projectID, saved.binarySHA256 == facts.sha256,
                  saved.experimentID == experimentID, saved.alphabet == alphabet,
                  saved.argumentPrefix == argumentPrefix, saved.perQueryTimeout == perQueryTimeout,
                  saved.maximumQueries == maximumQueries, saved.equivalenceDepth == equivalenceDepth,
                  existing.kind == .derived,
                  let observed = projects[index].evidence.first(where: { $0.id == saved.observedEvidenceID }),
                  observed.kind == .observed,
                  observed.provenance?.projectID == projectID, observed.provenance?.binarySHA256 == facts.sha256,
                  observed.provenance?.experimentID == experimentID,
                  observed.source == "active-automata-observations-sha256:\(try saved.observationDigest())",
                  existing.provenance?.projectID == projectID, existing.provenance?.binarySHA256 == facts.sha256,
                  existing.provenance?.experimentID == experimentID,
                  existing.provenance?.relatedEvidenceIDs.contains(observed.id) == true,
                  existing.detail.contains("工件 SHA-256：\(Self.sha256(data))") else {
                throw engineDispatchError("状态实验 ID 已绑定不同或不完整的证据。")
            }
            try saved.validateByReplay()
            try reconcilePersistedResult(projectID: projectID, signalID: signalID, skill: .activeAutomataLearning,
                summary: "已离线重算状态模型并恢复调度记录。")
            return existing
        }
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        let manifest = registry.route(signalTrigger: "ui.state.unexplored").first { $0.id == ResearchSkillID.activeAutomataLearning.manifestID }
        var orchestrator = try ResearchOrchestrator(restoring: projects[index].orchestrationState ?? ResearchOrchestrator().state)
        struct ActiveRequestIdentity: Encodable {
            var schemaVersion = 1
            var projectID: String
            var binarySHA256: String
            var experimentID: String
            var alphabet: [String]
            var argumentPrefix: [String]
            var maximumQueries: Int
            var maximumStates = 256
            var maximumCounterexamples = 32
            var equivalenceDepth: Int
            var perQueryTimeout: TimeInterval
        }
        let identity = ActiveRequestIdentity(projectID: projectID, binarySHA256: facts.sha256,
            experimentID: experimentID, alphabet: alphabet, argumentPrefix: argumentPrefix,
            maximumQueries: maximumQueries, equivalenceDepth: equivalenceDepth, perQueryTimeout: perQueryTimeout)
        let requestHash = Self.sha256(try JSONEncoder.revo.encode(identity))
        if let savedSignal = orchestrator.state.observations.first(where: { $0.id == signalID }) {
            guard savedSignal.kind == .unexploredUIState, savedSignal.requestSHA256 == requestHash else {
                throw engineDispatchError("状态实验 ID 已绑定不同请求，或旧请求缺少身份记录；请使用新的实验 ID。")
            }
        } else if orchestrator.state.actions.contains(where: { $0.evidenceID == signalID }) {
            throw engineDispatchError("状态实验缺少持久化请求身份；请使用新的实验 ID。")
        }
        orchestrator.resume()
        let hasOrphan = FileManager.default.fileExists(atPath: artifactURL.path)
        let cancelledAttempt = orchestrator.state.actions.contains {
            $0.evidenceID == signalID && $0.skill == .activeAutomataLearning && $0.status == .blocked &&
            $0.resultSummary == ProcessRunnerError.cancelled.localizedDescription
        }
        if runtimeExecutionAuthorized && (hasOrphan || cancelledAttempt) {
            orchestrator.retryBlockedAction(evidenceID: signalID, skill: .activeAutomataLearning)
        }
        guard !orchestrator.state.pendingActions.contains(where: {
            $0.skill == .activeAutomataLearning && $0.evidenceID != signalID
        }) else { throw engineDispatchError("另一个状态实验仍在队列中。") }
        orchestrator.route([ResearchSignal(id: signalID, kind: .unexploredUIState, evidenceKind: .derived,
            detail: "对实验 \(experimentID) 查询可重置命令行 Oracle。", requestSHA256: requestHash)])
        let action = orchestrator.nextAction(availableSkills: manifest == nil ? [] : [.activeAutomataLearning],
            runtimeAuthorized: runtimeExecutionAuthorized, skillFilter: [.activeAutomataLearning],
            availableSkillRoutes: registry.availableResearchSkillRoutes)
        projects[index].orchestrationState = orchestrator.state
        persist(&projects[index])
        try requirePersistence(projectID)
        guard let action, action.evidenceID == signalID else {
            if !runtimeExecutionAuthorized { throw SkillExecutionError.executionAuthorizationRequired }
            throw engineDispatchError("状态实验 Skill 不可用或调度队列被占用。")
        }
        let runToken = cancellationToken ?? ProcessCancellationToken()
        activeAutomataTokens[projectID] = runToken
        defer { activeAutomataTokens.removeValue(forKey: projectID) }
        do {
            if hasOrphan {
                guard !projects[index].evidence.contains(where: { $0.id == "automata-observed-\(digest)" }),
                      let values = try? artifactURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
                      values.isRegularFile == true, let size = values.fileSize, size <= 64 * 1_024 * 1_024,
                      let oldData = try? Data(contentsOf: artifactURL),
                      let old = try? JSONDecoder.revo.decode(ActiveAutomataArtifact.self, from: oldData),
                      old.projectID == projectID, old.binarySHA256 == facts.sha256, old.experimentID == experimentID,
                      old.alphabet == alphabet, old.argumentPrefix == argumentPrefix,
                      old.perQueryTimeout == perQueryTimeout, old.maximumQueries == maximumQueries,
                      old.equivalenceDepth == equivalenceDepth else {
                    throw engineDispatchError("孤立状态工件与请求不匹配或存在部分证据；拒绝覆盖。")
                }
                try old.validateByReplay()
                let quarantine = projectDirectory.appendingPathComponent("Analysis/ActiveAutomataQuarantine", isDirectory: true)
                guard quarantine.resolvingSymlinksInPath().path.hasPrefix(projectDirectory.resolvingSymlinksInPath().path + "/"),
                      (try? quarantine.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true else {
                    throw engineDispatchError("隔离目录越出项目工作区。")
                }
                try FileManager.default.createDirectory(at: quarantine, withIntermediateDirectories: true)
                try FileManager.default.moveItem(at: artifactURL,
                    to: quarantine.appendingPathComponent("\(digest)-\(UUID().uuidString).orphan"))
            }
            let data = try await Task.detached(priority: .utility) {
                let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
                let oracle = ProcessMealyOracle(executable: source, arguments: argumentPrefix,
                    timeout: perQueryTimeout, executionAuthorized: runtimeExecutionAuthorized)
                let result = try SkillExecutor.executeActiveAutomataLearning(alphabet: alphabet,
                    maximumQueries: maximumQueries, equivalenceDepth: equivalenceDepth,
                    runtimeAuthorized: runtimeExecutionAuthorized, registry: registry) {
                        try oracle.query($0, cancellationToken: runToken)
                    }
                return try JSONEncoder.revo.encode(result)
            }.value
            if runToken.isCancelled { throw ProcessRunnerError.cancelled }
            let result = try JSONDecoder.revo.decode(ActiveAutomataSkillResult.self, from: data)
            let artifact = ActiveAutomataArtifact(projectID: projectID, binarySHA256: facts.sha256,
                experimentID: experimentID, alphabet: alphabet, maximumQueries: maximumQueries,
                maximumStates: 256, maximumCounterexamples: 32, equivalenceDepth: equivalenceDepth,
                argumentPrefix: argumentPrefix, perQueryTimeout: perQueryTimeout, result: result)
            try artifact.validateByReplay()
            try FileManager.default.createDirectory(at: artifactURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            let artifactData = try JSONEncoder.revo.encode(artifact)
            try artifactData.write(to: artifactURL, options: .atomic)
            #if DEBUG
            activeArtifactWrittenHook?()
            #endif
            let provenance = EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: "arm64", tool: "active-automata-learning",
                toolVersion: manifest?.version, experimentID: experimentID)
            let observed = Evidence(id: artifact.observedEvidenceID, kind: .observed, title: "状态实验观察",
                detail: "记录 \(result.observations.count) 次可重置进程查询；输入与输出保存在工件中。",
                source: "active-automata-observations-sha256:\(try artifact.observationDigest())", provenance: provenance)
            var derivedProvenance = provenance
            derivedProvenance.relatedEvidenceIDs = [observed.id]
            derivedProvenance.verificationScope = result.verificationScope
            let derived = Evidence(id: artifact.derivedEvidenceID, kind: .derived, title: "状态模型已恢复",
                detail: "恢复 \(result.model.stateCount) 个状态和 \(result.model.transitions.count) 条转移。\(result.verificationScope) 工件 SHA-256：\(Self.sha256(artifactData))",
                source: "SkillExecutor / active-automata-learning", provenance: derivedProvenance)
            _ = try manageEvidence(projectID: projectID, additions: [observed, derived])
            guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                  var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState ?? orchestrator.state) else {
                throw engineDispatchError("研究项目在状态实验期间已关闭。")
            }
            let durableProject = projects[latest]
            completed.updateAutonomousPlan(with: [observed, derived])
            try completed.finishCurrentAction(.derived(summary: "已恢复 \(result.model.stateCount) 个有界状态。"))
            projects[latest].orchestrationState = completed.state
            try persistCompletionOrRestore(projectID, to: durableProject)
            return derived
        } catch {
            if !completionRollbackProjectIDs.contains(projectID),
               let latest = projects.firstIndex(where: { $0.id == projectID }),
               var failed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState ?? orchestrator.state),
               failed.state.actions.contains(where: { $0.id == action.id && $0.status == .running }) {
                try? failed.finishCurrentAction(.failed(summary: error.localizedDescription))
                projects[latest].orchestrationState = failed.state
                persist(&projects[latest])
            }
            throw error
        }
    }


    func previewCEGISConstraintSeed(projectID: String, functionOffset: String,
                                    evidenceID: String) throws -> Int64 {
        guard let project = projects.first(where: { $0.id == projectID }), let facts = project.facts else {
            throw engineDispatchError("研究项目尚未完成文件识别。")
        }
        let projectDirectory = URL(fileURLWithPath: project.sourcePath).standardizedFileURL
            .deletingLastPathComponent()
        let analysisURL = projectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
        try rejectProjectSymlinkPath(from: projectDirectory, to: analysisURL)
        guard let data = try? Data(contentsOf: analysisURL),
              let analysis = try? JSONDecoder.revo.decode(GhidraResult.self, from: data),
              analysis.sha256 == facts.sha256,
              let function = analysis.functions.first(where: { $0.imageRelativeOffset == functionOffset }),
              GhidraQualityAssessment.isSuitableForSemanticInference(function) else {
            throw engineDispatchError("约束候选无法关联到当前函数的有效 Ghidra 结果。")
        }
        return try loadCEGISConstraintSeed(project: project, facts: facts,
            projectDirectory: projectDirectory, function: function, evidenceID: evidenceID).input
    }

    private func loadCEGISConstraintSeed(project: StudyProject, facts: FileFacts, projectDirectory: URL,
                                        function: GhidraFunction, evidenceID: String)
        throws -> (input: Int64, evidence: Evidence, artifactSHA256: String) {
        guard let evidence = project.evidence.first(where: { $0.id == evidenceID }),
              evidence.kind == .derived, evidence.title == "Ghidra 分支约束候选已生成",
              evidence.provenance?.projectID == project.id,
              evidence.provenance?.binarySHA256 == facts.sha256,
              evidence.provenance?.imageRelativeOffset == function.imageRelativeOffset,
              let sourceGhidraID = evidence.provenance?.relatedEvidenceIDs.first,
              let sourceGhidraEvidence = project.evidence.first(where: { $0.id == sourceGhidraID }),
              sourceGhidraEvidence.kind == .derived,
              sourceGhidraEvidence.title == "Ghidra 函数恢复完成",
              sourceGhidraEvidence.provenance?.projectID == project.id,
              sourceGhidraEvidence.provenance?.binarySHA256 == facts.sha256 else {
            throw engineDispatchError("CEGIS 只能使用同一项目、同一函数的 Derived 分支约束证据。")
        }

        let root = projectDirectory.appendingPathComponent("Analysis/ConstraintSolving", isDirectory: true)
        try rejectProjectSymlinkPath(from: projectDirectory, to: root)
        guard FileManager.default.fileExists(atPath: root.path),
              let enumerator = FileManager.default.enumerator(at: root,
                includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey]) else {
            throw engineDispatchError("约束证据缺少可验证的持久化求解工件。")
        }
        var matches: [(ConstraintSolvingArtifact, Data, String)] = []
        for case let file as URL in enumerator where file.pathExtension.lowercased() == "json" {
            try rejectProjectSymlinkPath(from: projectDirectory, to: file)
            guard let values = try? file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
                  values.isRegularFile == true, let size = values.fileSize,
                  size > 0, size <= 16 * 1_024 * 1_024 else { continue }
            let relativePath = String(file.standardizedFileURL.path.dropFirst(
                projectDirectory.standardizedFileURL.path.count + 1))
            let data = try readBoundedProjectArtifact(relativePath, projectDirectory: projectDirectory,
                maximumBytes: 16 * 1_024 * 1_024)
            guard let artifact = try? JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: data),
                  artifact.evidenceID == evidenceID else { continue }
            matches.append((artifact, data, relativePath))
        }
        guard matches.count == 1, let (artifact, artifactData, relativePath) = matches.first,
              artifact.schemaVersion == 1, artifact.projectID == project.id,
              artifact.binarySHA256 == facts.sha256, artifact.function == function,
              artifact.sourceGhidraEvidenceID == sourceGhidraEvidence.id,
              evidence.provenance?.tool == "bounded-constraint-solving",
              evidence.provenance?.relatedEvidenceIDs == [sourceGhidraEvidence.id],
              evidence.provenance?.verificationScope == artifact.execution.verificationScope,
              evidence.source.contains(relativePath),
              evidence.detail.contains("工件 SHA-256：\(Self.sha256(artifactData))") else {
            throw engineDispatchError("约束工件与来源证据不唯一或绑定信息不匹配。")
        }

        let invocation: SkillInvocation
        if let signedDomains = artifact.signedDomains, let bitWidth = artifact.bitWidth,
           artifact.domains.isEmpty {
            invocation = .ghidraSignedBitVectorConstraint(function: artifact.function,
                branchIndex: artifact.branchIndex, direction: artifact.direction,
                domains: signedDomains, bitWidth: bitWidth)
        } else if artifact.signedDomains == nil {
            invocation = .ghidraBranchConstraint(function: artifact.function,
                branchIndex: artifact.branchIndex, direction: artifact.direction,
                domains: artifact.domains, maximumAssignments: artifact.maximumAssignments,
                bitWidth: artifact.bitWidth ?? 64)
        } else {
            throw engineDispatchError("约束工件的有符号/无符号输入域标记不一致。")
        }
        guard case .ghidraConstraint(let recomputed) = try SkillExecutor.execute(invocation),
              recomputed.isEquivalentTo(artifact.execution),
              let solution = artifact.execution.solution, solution.inputs.count == 1,
              let raw = solution.inputs.values.first else {
            throw engineDispatchError("约束候选无法重算，或不包含恰好一个可映射到 CEGIS 整数输入的值。")
        }
        let value: Int64
        if artifact.signedDomains != nil {
            let width = artifact.bitWidth ?? 64
            guard (1...64).contains(width) else {
                throw engineDispatchError("约束候选的有符号位宽无法映射到 CEGIS 输入。")
            }
            if width == 64 {
                value = Int64(bitPattern: raw)
            } else {
                let mask = (UInt64(1) << width) - 1
                let narrowed = raw & mask
                let sign = UInt64(1) << (width - 1)
                value = Int64(bitPattern: narrowed & sign == 0 ? narrowed : narrowed | ~mask)
            }
        } else {
            guard raw <= UInt64(Int64.max) else {
                throw engineDispatchError("无符号约束候选超出 CEGIS 有符号整数输入范围；拒绝改变其语义。")
            }
            value = Int64(raw)
        }
        return (value, evidence, Self.sha256(artifactData))
    }

    private func formatConstraintCandidate(_ solution: ConstraintSolution?, signed: Bool, bitWidth: Int) -> String? {
        guard let solution else { return nil }
        return solution.inputs.keys.sorted().compactMap { name -> String? in
            guard let raw = solution.inputs[name] else { return nil }
            guard signed else { return "\(name)=\(raw)" }
            let value: Int64
            if bitWidth >= 64 {
                value = Int64(bitPattern: raw)
            } else {
                let mask = (UInt64(1) << bitWidth) - 1
                let narrowed = raw & mask
                let sign = UInt64(1) << (bitWidth - 1)
                value = Int64(bitPattern: narrowed & sign == 0 ? narrowed : narrowed | ~mask)
            }
            return "\(name)=\(value)"
        }.joined(separator: ", ")
    }

}
