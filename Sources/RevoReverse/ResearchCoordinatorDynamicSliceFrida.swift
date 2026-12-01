import Foundation
import CryptoKit

@MainActor
extension ResearchCoordinator {
    /// Executes the manifested slicer on a caller-supplied concrete trace that is linked to an
    /// Observed experiment record. The output remains Derived; slicing does not verify semantics.
    @discardableResult
    func dispatchDynamicSlice(projectID: String, experimentID: String, sourceEvidenceID: String,
                              events: [DynamicTraceEvent], edges: [DynamicDependencyEdge],
                              criterionEventID: String, variable: String? = nil,
                              runtimeTrace: GhidraDynamicTrace? = nil,
                              nativeTrace: FridaNativeTrace? = nil) throws -> Evidence {
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[initialIndex].facts else {
            throw engineDispatchError("研究项目尚未完成文件识别。")
        }
        guard !experimentID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw engineDispatchError("动态切片必须关联一个稳定的实验 ID。")
        }
        guard let sourceEvidence = projects[initialIndex].evidence.first(where: { $0.id == sourceEvidenceID }),
              sourceEvidence.kind == .observed,
              sourceEvidence.provenance?.projectID == projectID,
              sourceEvidence.provenance?.binarySHA256 == facts.sha256,
              sourceEvidence.provenance?.experimentID == experimentID else {
            throw engineDispatchError("来源必须是同一项目、同一二进制和同一实验的 Observed 证据。")
        }

        let nativeTraceSHA256: String?
        if let nativeTrace {
            let graph = try nativeTrace.graph()
            let encoded = try JSONEncoder.revo.encode(nativeTrace)
            let runDigest = Self.sha256(nativeTrace.runID)
            let relativePath = "Analysis/NativeInstructionTraces/\(Self.sha256(experimentID))/\(runDigest).json"
            let stored = try readBoundedProjectArtifact(relativePath,
                projectDirectory: URL(fileURLWithPath: projects[initialIndex].sourcePath)
                    .deletingLastPathComponent(), maximumBytes: 16 * 1_024 * 1_024)
            let decodedNativeTrace = try? JSONDecoder.revo.decode(FridaNativeTrace.self, from: stored)
            guard nativeTrace.experimentID == experimentID, nativeTrace.binarySHA256 == facts.sha256,
                  nativeTrace.runID == sourceEvidence.provenance?.executionRunID,
                  sourceEvidence.provenance?.tool == "frida-native-instruction-trace",
                  sourceEvidence.provenance?.imageRelativeOffset == nativeTrace.functionOffset,
                  decodedNativeTrace.map({ $0 == nativeTrace }) == true,
                  Self.sha256(stored) == Self.sha256(encoded),
                  sourceEvidence.detail.contains(Self.sha256(stored)),
                  graph.events == events, graph.edges == edges,
                  graph.criterionEventID == criterionEventID,
                  graph.criterionVariable == variable else {
                throw engineDispatchError("Frida 原生轨迹、Observed 来源或动态依赖图不匹配；拒绝生成切片。")
            }
            nativeTraceSHA256 = Self.sha256(encoded)
        } else {
            nativeTraceSHA256 = nil
        }

        let experimentDigest = Self.sha256(experimentID)
        let criterionDigest = Self.sha256(criterionEventID)
        let requestSHA256 = try DynamicSliceArtifact.requestSHA256(projectID: projectID,
            binarySHA256: facts.sha256, experimentID: experimentID, sourceEvidenceID: sourceEvidenceID,
            inputEvents: events, inputEdges: edges, criterionEventID: criterionEventID,
            criterionVariable: variable, runtimeTrace: runtimeTrace, nativeTraceSHA256: nativeTraceSHA256)
        let projectDirectory = URL(fileURLWithPath: projects[initialIndex].sourcePath).deletingLastPathComponent()
        let legacyEvidenceID = "dynamic-slice-\(experimentDigest.prefix(20))-\(criterionDigest.prefix(20))"
        let legacyArtifactPath = "Analysis/DynamicSlicing/\(experimentDigest)/\(criterionDigest).json"
        let legacyArtifactURL = projectDirectory.appendingPathComponent(legacyArtifactPath)
        try rejectProjectSymlinkPath(from: projectDirectory, to: legacyArtifactURL)
        let legacyEvidence = projects[initialIndex].evidence.first { $0.id == legacyEvidenceID }
        var usesRequestIdentity = false

        if legacyEvidence != nil || FileManager.default.fileExists(atPath: legacyArtifactURL.path) {
            guard FileManager.default.fileExists(atPath: legacyArtifactURL.path) else {
                throw engineDispatchError("旧版动态切片证据缺少对应工件；拒绝覆盖或重新解释。")
            }
            let oldData = try readBoundedProjectArtifact(legacyArtifactPath,
                projectDirectory: projectDirectory, maximumBytes: 64 * 1_024 * 1_024)
            guard let old = try? JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: oldData),
                  old.schemaVersion == 1, old.projectID == projectID,
                  old.binarySHA256 == facts.sha256, old.experimentID == experimentID,
                  old.expectedEvidenceID == legacyEvidenceID,
                  old.storageRelativePath == legacyArtifactPath, old.hasValidRequestIdentity() else {
                throw engineDispatchError("旧版动态切片工件身份或哈希无效；拒绝覆盖。")
            }
            if let legacyEvidence {
                guard legacyEvidence.kind == .derived, legacyEvidence.title == "动态切片已生成",
                      legacyEvidence.provenance?.projectID == projectID,
                      legacyEvidence.provenance?.binarySHA256 == facts.sha256,
                      legacyEvidence.provenance?.experimentID == experimentID,
                      legacyEvidence.provenance?.relatedEvidenceIDs == [old.sourceEvidenceID],
                      (!legacyEvidence.detail.contains("工件 SHA-256：") ||
                       legacyEvidence.detail.contains("工件 SHA-256：\(Self.sha256(oldData))")) else {
                    throw engineDispatchError("已占用的旧版切片证据与工件不匹配；拒绝继续或覆盖。")
                }
            }
            let isSameRequest = old.sourceEvidenceID == sourceEvidenceID && old.inputEvents == events
                && old.inputEdges == edges && old.criterionEventID == criterionEventID
                && old.criterionVariable == variable && old.runtimeTrace == runtimeTrace
                && old.nativeTrace == nativeTrace && old.nativeTraceSHA256 == nativeTraceSHA256
                && (old.requestSHA256 == nil || old.requestSHA256 == requestSHA256)
            if isSameRequest {
                if let existing = legacyEvidence {
                    guard existing.kind == .derived, existing.title == "动态切片已生成",
                          existing.provenance?.projectID == projectID,
                          existing.provenance?.binarySHA256 == facts.sha256,
                          existing.provenance?.experimentID == experimentID,
                          existing.provenance?.relatedEvidenceIDs == [sourceEvidenceID],
                          (!existing.detail.contains("工件 SHA-256：") ||
                           existing.detail.contains("工件 SHA-256：\(Self.sha256(oldData))")),
                          case .dynamicSlice(let recalculated) = try SkillExecutor.execute(.dynamicSlice(
                            events: events, edges: edges, criterionEventID: criterionEventID, variable: variable)),
                          recalculated == old.result else {
                        throw engineDispatchError("旧版动态切片证据或其重算结果不匹配；拒绝恢复。")
                    }
                    try reconcilePersistedResult(projectID: projectID,
                        signalID: "\(legacyEvidenceID)-request", skill: .dynamicSlicing,
                        summary: "已重算并验证持久化动态切片结果，恢复调度完成状态。")
                    return existing
                }
                // Recover the first write after a crash between artifact publication and SQLite.
                usesRequestIdentity = false
            } else {
                // The legacy key is already owned by another concrete input. Preserve it and
                // give this and subsequent inputs a content-derived identity.
                usesRequestIdentity = true
            }
        }

        let identitySuffix = usesRequestIdentity ? requestSHA256 : String(criterionDigest.prefix(20))
        let evidenceID = "dynamic-slice-\(experimentDigest.prefix(20))-\(identitySuffix)"
        let signalID = "\(evidenceID)-request"
        let artifactRelativePath = usesRequestIdentity
            ? "Analysis/DynamicSlicing/\(experimentDigest)/\(requestSHA256).json"
            : legacyArtifactPath
        let artifactURL = projectDirectory.appendingPathComponent(artifactRelativePath)
        try rejectProjectSymlinkPath(from: projectDirectory, to: artifactURL)
        if let existing = projects[initialIndex].evidence.first(where: { $0.id == evidenceID }) {
            let data = try readBoundedProjectArtifact(artifactRelativePath,
                projectDirectory: projectDirectory, maximumBytes: 64 * 1_024 * 1_024)
            guard let saved = try? JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: data),
                  saved.schemaVersion == 1, saved.projectID == projectID,
                  saved.binarySHA256 == facts.sha256, saved.experimentID == experimentID,
                  saved.expectedEvidenceID == evidenceID,
                  saved.storageRelativePath == artifactRelativePath,
                  saved.requestSHA256 == requestSHA256,
                  saved.usesRequestIdentity == usesRequestIdentity,
                  saved.hasValidRequestIdentity(),
                  saved.sourceEvidenceID == sourceEvidenceID, saved.inputEvents == events,
                  saved.inputEdges == edges, saved.criterionEventID == criterionEventID,
                  saved.criterionVariable == variable, saved.runtimeTrace == runtimeTrace,
                  saved.nativeTrace == nativeTrace, saved.nativeTraceSHA256 == nativeTraceSHA256,
                  existing.kind == .derived, existing.title == "动态切片已生成",
                  existing.provenance?.projectID == projectID,
                  existing.provenance?.binarySHA256 == facts.sha256,
                  existing.provenance?.experimentID == experimentID,
                  existing.provenance?.relatedEvidenceIDs == [sourceEvidenceID],
                  (!existing.detail.contains("工件 SHA-256：") ||
                   existing.detail.contains("工件 SHA-256：\(Self.sha256(data))")) else {
                throw engineDispatchError("相同切片请求身份已绑定不同内容；拒绝覆盖。")
            }
            guard case .dynamicSlice(let recalculated) = try SkillExecutor.execute(.dynamicSlice(
                events: events, edges: edges, criterionEventID: criterionEventID, variable: variable)),
                  recalculated == saved.result else {
                throw engineDispatchError("已保存切片工件无法由当前输入重现；拒绝恢复其调度状态。")
            }
            try reconcilePersistedResult(projectID: projectID, signalID: signalID,
                skill: .dynamicSlicing, summary: "已重算并验证持久化动态切片结果，恢复调度完成状态。")
            return existing
        }

        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        let manifest = registry.route(signalTrigger: "causal.slice.requested")
            .first(where: { $0.id == ResearchSkillID.dynamicSlicing.manifestID })
        var orchestrator = try ResearchOrchestrator(restoring: projects[initialIndex].orchestrationState
            ?? ResearchOrchestrator().state)
        orchestrator.resume()
        orchestrator.retryBlockedAction(evidenceID: signalID, skill: .dynamicSlicing)
        if orchestrator.state.pendingActions.contains(where: {
            $0.skill == .dynamicSlicing && $0.evidenceID != signalID
        }) {
            throw engineDispatchError("另一个动态切片操作仍在队列中；请先完成或恢复该操作。")
        }
        orchestrator.route([ResearchSignal(id: signalID, kind: .causalOutputObserved,
            evidenceKind: .observed, detail: "实验 \(experimentID) 中的事件 \(criterionEventID) 请求因果切片。")])
        guard let action = orchestrator.nextAction(availableSkills: manifest == nil ? [] : [.dynamicSlicing],
            skillFilter: [.dynamicSlicing],
            availableSkillRoutes: registry.availableResearchSkillRoutes), action.evidenceID == signalID,
            action.skill == .dynamicSlicing else {
            projects[initialIndex].orchestrationState = orchestrator.state
            persist(&projects[initialIndex])
            throw engineDispatchError(manifest == nil
                ? "当前安装资源中缺少 dynamic-slicing Skill。"
                : "当前调度预算或队列状态不允许执行动态切片。")
        }
        projects[initialIndex].orchestrationState = orchestrator.state
        persist(&projects[initialIndex])
        try requirePersistence(projectID)

        do {
            guard case .dynamicSlice(let result) = try SkillExecutor.execute(.dynamicSlice(
                events: events, edges: edges, criterionEventID: criterionEventID, variable: variable)) else {
                throw SkillExecutionError.invalidInputForSkill("dynamic-slicing-output")
            }
            let artifact = DynamicSliceArtifact(schemaVersion: 1, projectID: projectID,
                binarySHA256: facts.sha256, experimentID: experimentID, sourceEvidenceID: sourceEvidenceID,
                inputEvents: events, inputEdges: edges, criterionEventID: criterionEventID,
                criterionVariable: variable, result: result, runtimeTrace: runtimeTrace,
                nativeTrace: nativeTrace, nativeTraceSHA256: nativeTraceSHA256,
                requestSHA256: requestSHA256, usesRequestIdentity: usesRequestIdentity)
            let expectedData = try JSONEncoder.revo.encode(artifact)
            let artifactData: Data
            if FileManager.default.fileExists(atPath: artifactURL.path) {
                let orphanData = try readBoundedProjectArtifact(artifactRelativePath,
                    projectDirectory: projectDirectory, maximumBytes: 64 * 1_024 * 1_024)
                guard let orphan = try? JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: orphanData),
                      orphan.schemaVersion == 1, orphan.projectID == projectID,
                      orphan.binarySHA256 == facts.sha256, orphan.experimentID == experimentID,
                      orphan.expectedEvidenceID == evidenceID,
                      orphan.storageRelativePath == artifactRelativePath,
                      orphan.requestSHA256 == requestSHA256,
                      orphan.usesRequestIdentity == usesRequestIdentity,
                      orphan.hasValidRequestIdentity(),
                      orphan.sourceEvidenceID == sourceEvidenceID,
                      orphan.inputEvents == events, orphan.inputEdges == edges,
                      orphan.criterionEventID == criterionEventID, orphan.criterionVariable == variable,
                      orphan.result == result, orphan.runtimeTrace == runtimeTrace,
                      orphan.nativeTrace == nativeTrace, orphan.nativeTraceSHA256 == nativeTraceSHA256 else {
                    throw engineDispatchError("孤立动态切片工件损坏或与当前请求不匹配；拒绝覆盖。")
                }
                artifactData = orphanData
            } else {
                let artifactDirectory = artifactURL.deletingLastPathComponent()
                try rejectProjectSymlinkPath(from: projectDirectory, to: artifactDirectory)
                try FileManager.default.createDirectory(at: artifactDirectory, withIntermediateDirectories: true)
                try rejectProjectSymlinkPath(from: projectDirectory, to: artifactURL)
                guard !FileManager.default.fileExists(atPath: artifactURL.path) else {
                    throw engineDispatchError("动态切片工件路径在验证期间已出现文件；拒绝覆盖。")
                }
                try writeProjectArtifactWithoutOverwriting(expectedData, relativePath: artifactRelativePath,
                    projectDirectory: projectDirectory)
                artifactData = expectedData
            }

            #if DEBUG
            dynamicSliceArtifactWrittenHook?()
            #endif

            let outputEvidence = Evidence(id: evidenceID, kind: .derived, title: "动态切片已生成",
                detail: "\(nativeTrace == nil ? (runtimeTrace == nil ? "外部轨迹" : "Ghidra P-code 具体模拟轨迹") : "Frida 原生 ARM64 实测轨迹")：从事件 \(criterionEventID) 的变量 \(variable ?? "<全部写入>") 沿读写依赖反向追踪，纳入 \(result.includedEvents.count) 个事件（数据依赖 \(result.dataDependencyCount)，控制依赖 \(result.controlDependencyCount)）。本结果仅覆盖该次有界执行路径，不代表全程序因果完备或语义等价。工件 SHA-256：\(Self.sha256(artifactData))。",
                source: "SkillExecutor / dynamic-slicing v\(manifest?.version ?? "unknown")；\(artifactRelativePath)",
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                    imageUUID: facts.imageUUID, architecture: facts.architectures.first,
                    tool: "dynamic-slicing", toolVersion: manifest?.version, experimentID: experimentID,
                    imageRelativeOffset: result.includedEvents.first(where: { $0.id == criterionEventID })?.imageRelativeOffset,
                    relatedEvidenceIDs: [sourceEvidenceID]))
            _ = try manageEvidence(projectID: projectID, additions: [outputEvidence])
            guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                  var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state) else { throw engineDispatchError("研究项目在切片期间已关闭。") }
            let durableProject = projects[latest]
            try completed.finishCurrentAction(.derived(summary: "从 \(events.count) 个轨迹事件中保留 \(result.includedEvents.count) 个切片事件。"))
            projects[latest].orchestrationState = completed.state
            try persistCompletionOrRestore(projectID, to: durableProject)
            return outputEvidence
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

    /// Runs a bounded selected function in Ghidra's AArch64 P-code emulator, records the actual
    /// input/return and register dependency events as Observed evidence, then dispatches the real
    /// trace into the persisted dynamic-slicing workflow. It is not native OS execution or a sandbox.
    @discardableResult
    func runEmulatedDynamicSlice(projectID: String, experimentID: String, functionName: String,
                                 inputX0: UInt64, runtimeExecutionAuthorized: Bool,
                                 maximumInstructions: Int = 2_000,
                                 cancellationToken: ProcessCancellationToken? = nil) async throws -> Evidence {
        guard runtimeExecutionAuthorized else { throw TraceCollectionError.executionNotAuthorized }
        guard !experimentID.isEmpty, experimentID.utf8.count <= 128,
              !functionName.isEmpty, functionName.utf8.count <= 128,
              functionName.unicodeScalars.allSatisfy({ CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.$-").contains($0) }),
              inputX0 <= UInt64(Int64.max), (1...2_000).contains(maximumInstructions) else {
            throw engineDispatchError("P-code 动态实验参数无效：函数名最多 128 个安全字符，输入不超过 Int64.max，指令上限为 1–2,000。")
        }
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[index].facts else { throw engineDispatchError("研究项目尚未完成文件识别。") }
        let binary = URL(fileURLWithPath: projects[index].sourcePath).standardizedFileURL
        let projectDirectory = binary.deletingLastPathComponent()
        let resolvedBinary = binary.resolvingSymlinksInPath().standardizedFileURL
        let resolvedProject = projectDirectory.resolvingSymlinksInPath().standardizedFileURL
        guard facts.encrypted != true,
              facts.format == "Mach-O", facts.platform == "macOS", facts.architectures.contains("arm64"),
              facts.bytes > 0, facts.bytes <= 512 * 1_024 * 1_024,
              (try? binary.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true,
              resolvedBinary.deletingLastPathComponent() == resolvedProject,
              FileManager.default.isExecutableFile(atPath: binary.path),
              let contents = try? Data(contentsOf: binary, options: [.mappedIfSafe]),
              Self.sha256(contents) == facts.sha256 else {
            throw engineDispatchError("P-code 动态切片仅允许项目目录内、哈希匹配的 macOS ARM64 可执行 Mach-O。当前模拟器不运行 IPA 的 iOS 系统调用或 UIKit 行为。")
        }
        if cancellationToken?.isCancelled == true { throw ProcessRunnerError.cancelled }
        let requestedRunID = "pcode-\(Self.sha256("\(functionName):\(inputX0)").prefix(32))"
        let experimentDigest = Self.sha256(experimentID)
        let runDigest = Self.sha256(requestedRunID)
        let runDirectory = projectDirectory.appendingPathComponent("Analysis/PcodeRuns/\(experimentDigest)/\(runDigest)", isDirectory: true)
        guard runDirectory.standardizedFileURL.path.hasPrefix(projectDirectory.standardizedFileURL.path + "/"),
              runDirectory.resolvingSymlinksInPath().standardizedFileURL.path.hasPrefix(resolvedProject.path + "/") else {
            throw engineDispatchError("P-code 轨迹目录越出项目工作区；拒绝写入。")
        }
        if let recovered = try completedPcodeDynamicSlice(projectID: projectID,
            experimentID: experimentID, functionName: functionName, inputX0: inputX0,
            maximumInstructions: maximumInstructions, facts: facts) {
            _ = try dispatchAvailableFridaPcodeCorrelations(projectID: projectID, experimentID: experimentID)
            return recovered
        }
        let trace: GhidraDynamicTrace = try await Task.detached(priority: .utility) {
            try GhidraAdapter.traceDynamicSlice(binary, functionName: functionName, inputX0: inputX0,
                outputDirectory: runDirectory,
                maximumInstructions: maximumInstructions, cancellationToken: cancellationToken)
        }.value
        guard trace.events.count <= 40_000, trace.edges.count <= 100_000,
              trace.inputX0 == String(inputX0), trace.returnX0.count <= 32,
              trace.events == trace.events.sorted(by: { $0.sequence < $1.sequence }) else {
            throw engineDispatchError("P-code 运行轨迹缺少必要边界或顺序信息。")
        }
        let runID = "pcode-\(Self.sha256("\(trace.function):\(inputX0)").prefix(32))"
        let observedID = "pcode-run-\(experimentDigest.prefix(20))-\(Self.sha256(runID).prefix(20))"
        let observed = Evidence(id: observedID, kind: .observed,
            title: "P-code 运行观察 · \(functionName)",
            detail: "Ghidra AArch64 P-code Emulator 使用 x0=\(trace.inputX0) 执行 \(trace.instructionCount) 条指令，返回 x0=\(trace.returnX0)；记录 \(trace.events.count) 个 P-code 事件与 \(trace.edges.count) 条数据/控制依赖。此证据来自函数级模拟执行，不代表目标在 macOS/iOS 上原生运行。",
            source: "Ghidra 12.2 P-code Emulator；已授权的函数级具体输入；原始轨迹随动态切片工件导出",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: "arm64", tool: "ghidra-pcode-emulator",
                toolVersion: "12.2", experimentID: experimentID, executionRunID: runID,
                imageRelativeOffset: trace.functionOffset,
                verificationScope: "函数 \(functionName)，输入 x0=\(trace.inputX0)，最多 \(maximumInstructions) 条指令、最大调用深度 8；仅读取有界栈或镜像内已映射内存，STORE 限于有界栈或镜像内可写区域；外部/未解析调用、无法解析的 LOAD 或越界内存访问明确失败。"))
        if let existing = projects[index].evidence.first(where: { $0.id == observedID }) {
            guard existing.kind == .observed, existing.provenance?.binarySHA256 == facts.sha256,
                  existing.provenance?.experimentID == experimentID,
                  existing.provenance?.executionRunID == runID,
                  existing.detail.contains("返回 x0=\(trace.returnX0)") else {
                throw engineDispatchError("相同 P-code 运行 ID 已绑定不同结果或项目证据。")
            }
        } else {
            _ = try manageEvidence(projectID: projectID, additions: [observed])
        }
        try requirePersistence(projectID)
        let slice = try dispatchDynamicSlice(projectID: projectID, experimentID: experimentID,
            sourceEvidenceID: observedID, events: trace.events, edges: trace.edges,
            criterionEventID: trace.criterionEventID, variable: trace.criterionVariable,
            runtimeTrace: trace)
        _ = try dispatchAvailableFridaPcodeCorrelations(projectID: projectID, experimentID: experimentID)
        return slice
    }

    /// Reuses a completed P-code experiment only when its Observed source and the exact
    /// hash-linked dynamic-slice artifact are still persisted. This avoids rerunning Ghidra
    /// on a repeated request while keeping edited or incomplete artifacts fail-closed.
    private func completedPcodeDynamicSlice(projectID: String, experimentID: String,
                                            functionName: String, inputX0: UInt64,
                                            maximumInstructions: Int, facts: FileFacts) throws -> Evidence? {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return nil }
        let observedCandidates = projects[index].evidence.filter { evidence in
            evidence.id.hasPrefix("pcode-run-") && evidence.kind == .observed
                && evidence.title == "P-code 运行观察 · \(functionName)"
                && evidence.detail.contains("使用 x0=\(inputX0) ")
                && evidence.provenance?.projectID == projectID
                && evidence.provenance?.binarySHA256 == facts.sha256
                && evidence.provenance?.tool == "ghidra-pcode-emulator"
                && evidence.provenance?.toolVersion == "12.2"
                && evidence.provenance?.experimentID == experimentID
        }
        guard !observedCandidates.isEmpty else { return nil }
        guard observedCandidates.count == 1, let observed = observedCandidates.first else {
            throw engineDispatchError("同一 P-code 请求存在多条 Observed 记录；拒绝选择不确定的历史结果。")
        }

        let criterionEventID = "return-value"
        let linkedSlices = projects[index].evidence.filter {
            $0.kind == .derived && $0.title == "动态切片已生成"
                && $0.provenance?.projectID == projectID
                && $0.provenance?.binarySHA256 == facts.sha256
                && $0.provenance?.experimentID == experimentID
                && $0.provenance?.relatedEvidenceIDs == [observedCandidates[0].id]
                && $0.provenance?.tool == "dynamic-slicing"
        }
        guard linkedSlices.count <= 1 else {
            throw engineDispatchError("同一 P-code 运行关联了多份切片；拒绝选择不确定的历史结果。")
        }
        guard let sliceEvidence = linkedSlices.first else {
            // An Observed P-code run may have been saved before the slice completed. In that
            // case the normal path reruns the bounded emulator and finishes the interrupted work.
            return nil
        }
        let expectedScope = "函数 \(functionName)，输入 x0=\(inputX0)，最多 \(maximumInstructions) 条指令、最大调用深度 8；仅读取有界栈或镜像内已映射内存，STORE 限于有界栈或镜像内可写区域；外部/未解析调用、无法解析的 LOAD 或越界内存访问明确失败。"
        guard let traceRunID = observed.provenance?.executionRunID,
              observed.provenance?.verificationScope == expectedScope,
              observed.detail.contains("返回 x0=") else {
            throw engineDispatchError("已保存的 P-code Observed 证据与当前请求范围不匹配。")
        }

        let projectDirectory = URL(fileURLWithPath: projects[index].sourcePath).deletingLastPathComponent()
        guard let storedSlice = try findDynamicSliceArtifact(projectDirectory: projectDirectory,
                  projectID: projectID, binarySHA256: facts.sha256, experimentID: experimentID,
                  sourceEvidenceID: observed.id, criterionEventID: criterionEventID,
                  expectedEvidenceID: sliceEvidence.id) else {
            throw engineDispatchError("已保存的 P-code 切片工件缺失或身份不匹配；拒绝复用。")
        }
        let data = storedSlice.data
        guard sliceEvidence.kind == .derived,
              sliceEvidence.title == "动态切片已生成",
              sliceEvidence.provenance?.projectID == projectID,
              sliceEvidence.provenance?.binarySHA256 == facts.sha256,
              sliceEvidence.provenance?.experimentID == experimentID,
              sliceEvidence.provenance?.relatedEvidenceIDs == [observed.id],
              sliceEvidence.detail.contains("工件 SHA-256：\(Self.sha256(data))"),
              let artifact = try? JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: data),
              artifact.storageRelativePath == storedSlice.relativePath,
              artifact.hasValidRequestIdentity(),
              artifact.schemaVersion == 1, artifact.projectID == projectID,
              artifact.binarySHA256 == facts.sha256, artifact.experimentID == experimentID,
              artifact.sourceEvidenceID == observed.id,
              artifact.criterionEventID == criterionEventID,
              artifact.criterionVariable == "return.value",
              let trace = artifact.runtimeTrace,
              trace.schemaVersion == 1, trace.method == "Ghidra P-code emulator",
              trace.function == functionName || trace.function == "_\(functionName)",
              trace.inputX0 == String(inputX0), trace.instructionCount > 0,
              trace.instructionCount <= maximumInstructions,
              trace.events.count <= maximumInstructions * 32,
              trace.edges.count <= 100_000,
              trace.executedImageRelativeOffsets.count == trace.instructionCount,
              trace.executedImageRelativeOffsets.first == trace.functionOffset,
              trace.events.contains(where: { $0.id == trace.criterionEventID }),
              traceRunID == "pcode-\(Self.sha256("\(trace.function):\(inputX0)").prefix(32))",
              observed.provenance?.imageRelativeOffset == trace.functionOffset,
              observed.detail.contains("返回 x0=\(trace.returnX0)") else {
            throw engineDispatchError("已完成的 P-code 切片缺失、被修改或与当前请求不匹配；拒绝复用。")
        }
        return try dispatchDynamicSlice(projectID: projectID, experimentID: experimentID,
            sourceEvidenceID: observed.id, events: trace.events, edges: trace.edges,
            criterionEventID: trace.criterionEventID, variable: trace.criterionVariable,
            runtimeTrace: trace)
    }

    /// Captures one explicitly authorized native ARM64 straight-line execution, persists the
    /// Observed register/memory trace, and routes the concrete data-dependency slice through the
    /// normal Skill scheduler. Unsupported control flow or memory forms fail closed in the worker.
    @discardableResult
    func runNativeDynamicSlice(projectID: String, experimentID: String,
                               functionName: String, functionOffset: String, functionBytes: Int,
                               arguments: [String], python: URL,
                               runtimeExecutionAuthorized: Bool,
                               cancellationToken: ProcessCancellationToken? = nil) async throws -> Evidence {
        guard runtimeExecutionAuthorized else { throw NativeTraceError.executionNotAuthorized }
        guard let initialIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[initialIndex].facts else {
            throw engineDispatchError("研究项目尚未完成文件识别。")
        }
        let binary = URL(fileURLWithPath: projects[initialIndex].sourcePath).standardizedFileURL
        let projectDirectory = binary.deletingLastPathComponent()
        let resolvedBinary = binary.resolvingSymlinksInPath().standardizedFileURL
        let resolvedProjectDirectory = projectDirectory.resolvingSymlinksInPath().standardizedFileURL
        guard facts.encrypted != true,
              facts.format == "Mach-O", facts.platform == "macOS",
              facts.architectures.contains("arm64"), facts.bytes > 0, facts.bytes <= 512 * 1_024 * 1_024,
              (try? binary.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true,
              resolvedBinary.deletingLastPathComponent() == resolvedProjectDirectory,
              FileManager.default.isExecutableFile(atPath: binary.path),
              let bytes = try? Data(contentsOf: binary, options: [.mappedIfSafe]),
              Self.sha256(bytes) == facts.sha256,
              !experimentID.isEmpty, experimentID.utf8.count <= 128,
              !functionName.isEmpty, functionName.utf8.count <= 512,
              functionOffset.hasPrefix("0x"), UInt64(functionOffset.dropFirst(2), radix: 16) != nil,
              (4...4096).contains(functionBytes), functionBytes.isMultiple(of: 4) else {
            throw engineDispatchError("原生因果采集只允许项目目录内、哈希一致的 macOS ARM64 Mach-O；函数须可定位且不超过 4 KiB。该执行方式不提供系统级沙盒。")
        }

        let argumentsData = try JSONEncoder().encode(arguments)
        let identity = [projectID, experimentID, functionName, functionOffset.lowercased(),
                        String(functionBytes), Self.sha256(argumentsData)].joined(separator: "\u{1f}")
        let runID = "native-\(Self.sha256(identity).prefix(32))"
        let requestSHA256 = Self.sha256([facts.sha256, identity].joined(separator: "\u{1f}"))
        let captureSignalID = "native-trace-capture-\(requestSHA256.prefix(32))"
        let experimentDigest = Self.sha256(experimentID)
        let runDigest = Self.sha256(runID)
        let relativePath = "Analysis/NativeInstructionTraces/\(experimentDigest)/\(runDigest).json"
        let observedID = "native-trace-\(experimentDigest.prefix(20))-\(runDigest.prefix(20))"
        let traceURL = projectDirectory.appendingPathComponent(relativePath)
        let analysisRoot = projectDirectory.appendingPathComponent("Analysis", isDirectory: true)
        try rejectProjectSymlinkPath(from: projectDirectory, to: analysisRoot)
        try rejectProjectSymlinkPath(from: projectDirectory, to: traceURL)
        var existingTrace: FridaNativeTrace?
        if let existing = projects[initialIndex].evidence.first(where: { $0.id == observedID }) {
            let data = try readBoundedProjectArtifact(relativePath, projectDirectory: projectDirectory,
                maximumBytes: 16 * 1_024 * 1_024)
            guard existing.kind == .observed,
                  existing.provenance?.projectID == projectID,
                  existing.provenance?.binarySHA256 == facts.sha256,
                  existing.provenance?.experimentID == experimentID,
                  existing.provenance?.executionRunID == runID,
                  existing.provenance?.tool == "frida-native-instruction-trace",
                  existing.detail.contains(Self.sha256(data)),
                  let trace = try? JSONDecoder.revo.decode(FridaNativeTrace.self, from: data),
                  trace.runID == runID, trace.experimentID == experimentID,
                  trace.binarySHA256 == facts.sha256,
                  trace.functionName == functionName,
                  trace.functionOffset.lowercased() == functionOffset.lowercased(),
                  trace.functionBytes == functionBytes,
                  trace.imageUUID == facts.imageUUID,
                  (try? trace.graph()) != nil else {
                throw engineDispatchError("稳定的原生运行 ID 已绑定不同轨迹或证据；拒绝重跑覆盖。")
            }
            existingTrace = trace
        } else {
            let evidenceForRun = projects[initialIndex].evidence.contains {
                $0.provenance?.executionRunID == runID
            }
            guard !evidenceForRun else {
                throw engineDispatchError("稳定的原生运行 ID 已有不完整或冲突证据；拒绝再次执行。")
            }
        }

        if existingTrace != nil {
            try reconcilePersistedResult(projectID: projectID, signalID: captureSignalID,
                skill: .dynamicSlicing, summary: "已验证持久化 Frida 原生轨迹并恢复采集动作。")
        } else {
            let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
            guard registry.manifest(for: ResearchSkillID.dynamicSlicing.manifestID) != nil else {
                throw SkillRegistryError.missingManifest(ResearchSkillID.dynamicSlicing.manifestID)
            }
            var orchestrator = try ResearchOrchestrator(restoring: projects[initialIndex].orchestrationState
                ?? ResearchOrchestrator().state)
            orchestrator.resume()
            if orchestrator.state.actions.contains(where: {
                $0.evidenceID == captureSignalID && $0.skill == .dynamicSlicing && $0.status == .blocked
            }) {
                orchestrator.retryBlockedAction(evidenceID: captureSignalID, skill: .dynamicSlicing)
            }
            if let prior = orchestrator.state.actions.first(where: {
                $0.evidenceID == captureSignalID && $0.skill == .dynamicSlicing
            }) {
                guard prior.requestSHA256 == requestSHA256 else {
                    throw engineDispatchError("原生轨迹调度 ID 已绑定不同的二进制或输入；拒绝复用。")
                }
                guard prior.status != .completed && prior.status != .stalled else {
                    throw engineDispatchError("原生轨迹调度已完成但 Observed 证据缺失；拒绝重复执行。")
                }
            }
            if orchestrator.state.pendingActions.contains(where: {
                $0.skill == .dynamicSlicing && $0.evidenceID != captureSignalID
            }) {
                throw engineDispatchError("另一个动态切片动作仍在队列；请先完成或恢复该操作。")
            }
            orchestrator.route([ResearchSignal(id: captureSignalID, kind: .nativeTraceRequested,
                evidenceKind: .derived,
                detail: "需逐次授权的 Frida Stalker ARM64 原生轨迹采集；输入请求 SHA-256：\(requestSHA256).",
                requestSHA256: requestSHA256)])
            guard let action = orchestrator.nextAction(availableSkills: [.dynamicSlicing],
                    runtimeAuthorized: runtimeExecutionAuthorized, skillFilter: [.dynamicSlicing],
                    availableSkillRoutes: registry.availableResearchSkillRoutes),
                  action.evidenceID == captureSignalID, action.skill == .dynamicSlicing,
                  action.requiresRuntimeAuthorization else {
                projects[initialIndex].orchestrationState = orchestrator.state
                persist(&projects[initialIndex])
                try requirePersistence(projectID)
                throw engineDispatchError("动态切片调度未能取得此 Frida 运行的逐次授权。")
            }
            projects[initialIndex].orchestrationState = orchestrator.state
            projects[initialIndex].stage = "正在采集原生轨迹"
            projects[initialIndex].stageDetail = "已保存运行请求并获得本次明确授权；Frida 将仅运行项目内哈希匹配的 macOS ARM64 Mach-O，且不提供系统级沙盒。"
            persist(&projects[initialIndex])
            try requirePersistence(projectID)

            do {
                if FileManager.default.fileExists(atPath: traceURL.path) {
                    let orphanData = try readBoundedProjectArtifact(relativePath,
                        projectDirectory: projectDirectory, maximumBytes: 16 * 1_024 * 1_024)
                    guard let orphan = try? JSONDecoder.revo.decode(FridaNativeTrace.self, from: orphanData),
                          orphan.schemaVersion == 1,
                          orphan.runID == runID,
                          orphan.experimentID == experimentID,
                          orphan.binarySHA256 == facts.sha256,
                          orphan.imageUUID == facts.imageUUID,
                          orphan.functionName == functionName,
                          orphan.functionOffset.lowercased() == functionOffset.lowercased(),
                          orphan.functionBytes == functionBytes,
                          (try? orphan.graph()) != nil else {
                        throw engineDispatchError("孤立原生轨迹损坏或与请求不匹配；拒绝执行并覆盖。")
                    }
                    let quarantine = projectDirectory.appendingPathComponent(
                        "Analysis/NativeInstructionTraceQuarantine", isDirectory: true)
                    try rejectProjectSymlinkPath(from: projectDirectory, to: quarantine)
                    try FileManager.default.createDirectory(at: quarantine, withIntermediateDirectories: true)
                    let quarantineValues = try quarantine.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                    guard quarantineValues.isDirectory == true, quarantineValues.isSymbolicLink != true else {
                        throw engineDispatchError("原生轨迹隔离目录无效；拒绝覆盖孤立文件。")
                    }
                    let quarantinedFiles = try FileManager.default.contentsOfDirectory(at: quarantine,
                        includingPropertiesForKeys: [.isRegularFileKey], options: [.skipsHiddenFiles])
                    guard quarantinedFiles.count < 16 else {
                        throw engineDispatchError("原生轨迹隔离记录已达 16 项上限；请先检查并归档旧记录。")
                    }
                    let quarantineURL = quarantine.appendingPathComponent(
                        "\(experimentDigest)-\(runDigest)-\(UUID().uuidString).orphan")
                    try rejectProjectSymlinkPath(from: projectDirectory, to: quarantineURL)
                    try FileManager.default.moveItem(at: traceURL, to: quarantineURL)
                }
                let trace = try await Task.detached(priority: .utility) {
                    try FridaNativeTraceCollector.collect(binary: binary, arguments: arguments,
                        functionName: functionName, functionOffset: functionOffset,
                        functionBytes: functionBytes, experimentID: experimentID, runID: runID,
                        binarySHA256: facts.sha256, imageUUID: facts.imageUUID, python: python,
                        authorizedToExecute: runtimeExecutionAuthorized,
                        cancellationToken: cancellationToken)
                }.value
                let data = try JSONEncoder.revo.encode(trace)
                try rejectProjectSymlinkPath(from: projectDirectory, to: traceURL)
                try FileManager.default.createDirectory(at: traceURL.deletingLastPathComponent(),
                    withIntermediateDirectories: true)
                guard !FileManager.default.fileExists(atPath: traceURL.path) else {
                    throw engineDispatchError("原生轨迹路径在采集期间已出现文件；拒绝覆盖。")
                }
                try data.write(to: traceURL, options: .atomic)
                #if DEBUG
                nativeTraceArtifactWrittenHook?()
                #endif
                let digest = Self.sha256(data)
                let scope = "macOS ARM64 \(functionName) @ \(trace.functionOffset)，一次实际 Frida Stalker 执行，\(trace.eventCount) 条连续指令；限无分支/无调用、整数寄存器、栈或镜像内 1/2/4/8 字节内存。控制依赖、堆外内存、其他输入和全域等价未验证。"
                let observed = Evidence(id: observedID, kind: .observed,
                    title: "原生寄存器与内存轨迹 · \(functionName)",
                    detail: "Frida 观察到入口 x0=\(trace.rawArgumentX0)、返回 x0=\(trace.rawReturnX0)，\(trace.eventCount) 条指令；轨迹 SHA-256：\(digest)。目标程序已在本地运行，采集不是沙盒。",
                    source: "Frida Stalker / CModule / Capstone；\(relativePath)",
                    provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                        imageUUID: trace.imageUUID, architecture: "arm64",
                        tool: "frida-native-instruction-trace", toolVersion: trace.toolVersion,
                        experimentID: experimentID, executionRunID: runID,
                        imageRelativeOffset: trace.functionOffset, verificationScope: scope))
                _ = try manageEvidence(projectID: projectID, additions: [observed])
                try requirePersistence(projectID)
                existingTrace = trace
                guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                      var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                        ?? orchestrator.state) else {
                    throw engineDispatchError("研究项目在原生轨迹保存期间已关闭。")
                }
                let durableProject = projects[latest]
                try completed.finishCurrentAction(.derived(summary: "已采集并保存 \(trace.eventCount) 条 Frida 原生指令观察。"))
                projects[latest].orchestrationState = completed.state
                try persistCompletionOrRestore(projectID, to: durableProject)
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

        guard let trace = existingTrace else { throw NativeTraceError.invalidWorkerOutput }
        let graph = try trace.graph()
        return try dispatchDynamicSlice(projectID: projectID, experimentID: experimentID,
            sourceEvidenceID: observedID, events: graph.events, edges: graph.edges,
            criterionEventID: graph.criterionEventID, variable: graph.criterionVariable,
            nativeTrace: trace)
    }

    /// Correlates a saved Frida observation with the P-code trace retained by a completed slice.
    /// It analyzes existing evidence only and never launches or instruments the target.
    @discardableResult
    func dispatchFridaPcodeCorrelation(projectID: String, fridaEvidenceID: String,
                                       pcodeSliceEvidenceID: String) throws -> Evidence {
        guard let projectIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[projectIndex].facts else {
            throw engineDispatchError("研究项目尚未完成文件识别。")
        }
        guard let fridaEvidence = projects[projectIndex].evidence.first(where: { $0.id == fridaEvidenceID }),
              fridaEvidence.kind == .observed,
              let fridaProvenance = fridaEvidence.provenance,
              fridaProvenance.projectID == projectID,
              fridaProvenance.binarySHA256 == facts.sha256,
              fridaProvenance.architecture == "arm64",
              fridaProvenance.tool == "execution-trace",
              fridaProvenance.toolVersion?.contains("Frida") == true,
              let experimentID = fridaProvenance.experimentID,
              let fridaRunID = fridaProvenance.executionRunID,
              !experimentID.isEmpty, !fridaRunID.isEmpty else {
            throw engineDispatchError("来源必须是当前 ARM64 二进制和项目中的 Frida Observed 运行证据。")
        }
        guard let sliceEvidence = projects[projectIndex].evidence.first(where: { $0.id == pcodeSliceEvidenceID }),
              sliceEvidence.kind == .derived,
              sliceEvidence.provenance?.projectID == projectID,
              sliceEvidence.provenance?.binarySHA256 == facts.sha256,
              sliceEvidence.provenance?.experimentID == experimentID,
              sliceEvidence.provenance?.tool == "dynamic-slicing" else {
            throw engineDispatchError("P-code 来源必须是同一二进制和实验的动态切片 Derived 证据。")
        }

        let projectDirectory = URL(fileURLWithPath: projects[projectIndex].sourcePath)
            .standardizedFileURL.deletingLastPathComponent()
        let experimentDigest = Self.sha256(experimentID)
        let runDigest = Self.sha256(fridaRunID)
        let fridaTracePath = "Analysis/ExecutionTraces/\(experimentDigest)/\(runDigest).json"
        let fridaTraceData = try readBoundedProjectArtifact(fridaTracePath,
            projectDirectory: projectDirectory, maximumBytes: 16 * 1_024 * 1_024)
        guard let fridaTrace = try? JSONDecoder.revo.decode(ExecutionTrace.self, from: fridaTraceData),
              fridaTrace.runID == fridaRunID, fridaTrace.experimentID == experimentID,
              fridaTrace.binarySHA256 == facts.sha256, fridaTrace.architecture == "arm64",
              fridaTrace.imageUUID == facts.imageUUID,
              fridaProvenance.imageUUID == facts.imageUUID,
              fridaProvenance.toolVersion == fridaTrace.toolVersion,
              fridaEvidence.detail.contains(fridaTrace.runID) else {
            throw engineDispatchError("Frida 运行文件与 Observed 证据不匹配或无法读取。")
        }

        let criterionID = "return-value"
        guard let relatedPcodeID = sliceEvidence.provenance?.relatedEvidenceIDs,
              relatedPcodeID.count == 1,
              let storedSlice = try findDynamicSliceArtifact(projectDirectory: projectDirectory,
                projectID: projectID, binarySHA256: facts.sha256, experimentID: experimentID,
                sourceEvidenceID: relatedPcodeID[0], criterionEventID: criterionID,
                expectedEvidenceID: pcodeSliceEvidenceID) else {
            throw engineDispatchError("动态切片没有唯一、可重算的 P-code 来源工件；拒绝进行关联。")
        }
        let pcodeSliceData = storedSlice.data
        guard let sliceArtifact = try? JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: pcodeSliceData),
              sliceArtifact.schemaVersion == 1, sliceArtifact.projectID == projectID,
              sliceArtifact.binarySHA256 == facts.sha256, sliceArtifact.experimentID == experimentID,
              sliceArtifact.storageRelativePath == storedSlice.relativePath,
              sliceArtifact.hasValidRequestIdentity(),
              sliceArtifact.criterionEventID == criterionID,
              let pcodeTrace = sliceArtifact.runtimeTrace,
              sliceArtifact.inputEvents == pcodeTrace.events, sliceArtifact.inputEdges == pcodeTrace.edges,
              sliceArtifact.criterionVariable == pcodeTrace.criterionVariable,
              (try? DynamicSlicing.backward(events: sliceArtifact.inputEvents, edges: sliceArtifact.inputEdges,
                  criterionEventID: sliceArtifact.criterionEventID, variable: sliceArtifact.criterionVariable)) == sliceArtifact.result else {
            throw engineDispatchError("P-code 动态切片工件与当前实验不匹配或无法重算。")
        }
        let pcodeEvidenceID = sliceArtifact.sourceEvidenceID
        guard let pcodeEvidence = projects[projectIndex].evidence.first(where: { $0.id == pcodeEvidenceID }),
              pcodeEvidence.kind == .observed,
              pcodeEvidence.provenance?.projectID == projectID,
              pcodeEvidence.provenance?.binarySHA256 == facts.sha256,
              pcodeEvidence.provenance?.experimentID == experimentID,
              pcodeEvidence.provenance?.tool == "ghidra-pcode-emulator",
              pcodeEvidence.provenance?.imageRelativeOffset == pcodeTrace.functionOffset,
              sliceEvidence.provenance?.relatedEvidenceIDs.contains(pcodeEvidenceID) == true else {
            throw engineDispatchError("P-code 动态切片、运行观察和证据关联不完整或无法重算。")
        }
        guard let pcodeRunID = pcodeEvidence.provenance?.executionRunID,
              pcodeRunID == "pcode-\(Self.sha256("\(pcodeTrace.function):\(pcodeTrace.inputX0)").prefix(32))" else {
            throw engineDispatchError("P-code 运行身份与其输入或函数不一致。")
        }

        let pcodePath = PcodePathObservation(pcodeTrace)
        let artifactID = FridaPcodeCorrelation.artifactID(projectID: projectID,
            experimentID: experimentID, fridaEvidenceID: fridaEvidenceID,
            pcodeEvidenceID: pcodeSliceEvidenceID)
        let signalID = "\(artifactID)-request"
        let correlationPath = "Analysis/TraceCorrelations/\(experimentDigest)/\(artifactID).json"
        let correlationURL = projectDirectory.appendingPathComponent(correlationPath)
        try rejectProjectSymlinkPath(from: projectDirectory, to: correlationURL)

        if let existing = projects[projectIndex].evidence.first(where: { $0.id == artifactID }) {
            let savedData = try readBoundedProjectArtifact(correlationPath,
                projectDirectory: projectDirectory, maximumBytes: 32 * 1_024 * 1_024)
            guard existing.kind == .verified,
                  existing.title == "Frida 与 P-code 在具体输入下匹配",
                  existing.provenance?.projectID == projectID,
                  existing.provenance?.binarySHA256 == facts.sha256,
                  existing.provenance?.experimentID == experimentID,
                  existing.provenance?.relatedEvidenceIDs == [fridaEvidenceID, pcodeEvidenceID, pcodeSliceEvidenceID],
                  (!existing.detail.contains("工件 SHA-256：") ||
                   existing.detail.contains("工件 SHA-256：\(Self.sha256(savedData))")),
                  let saved = try? JSONDecoder.revo.decode(FridaPcodeCorrelationArtifact.self, from: savedData),
                  saved.id == artifactID, saved.projectID == projectID, saved.binarySHA256 == facts.sha256,
                  saved.experimentID == experimentID, saved.fridaEvidenceID == fridaEvidenceID,
                  saved.pcodeObservedEvidenceID == pcodeEvidenceID,
                  saved.pcodeSliceEvidenceID == pcodeSliceEvidenceID,
                  saved.fridaTraceSHA256 == Self.sha256(fridaTraceData),
                  saved.pcodeSliceArtifactSHA256 == Self.sha256(pcodeSliceData),
                  saved.fridaTrace == fridaTrace, saved.pcodePath == pcodePath,
                  case .fridaPcodeCorrelation(let recalculated) = try SkillExecutor.execute(
                    .fridaPcodeCorrelation(frida: fridaTrace, pcode: pcodePath)),
                  saved.result == recalculated,
                  existing.provenance?.verificationScope == recalculated.verificationScope,
                  existing.detail.contains(recalculated.verificationScope) else {
                throw engineDispatchError("已保存的 Frida/P-code 关联工件与来源轨迹不一致，拒绝恢复。")
            }
            try reconcilePersistedResult(projectID: projectID, signalID: signalID,
                skill: .fridaPcodeCorrelation, summary: "已重算并验证持久化 Frida/P-code 关联。",
                verificationScope: saved.result.verificationScope)
            return existing
        }

        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        guard let manifest = registry.route(signalTrigger: "trace.correlation.requested")
            .first(where: { $0.id == ResearchSkillID.fridaPcodeCorrelation.manifestID }) else {
            throw SkillRegistryError.missingManifest(ResearchSkillID.fridaPcodeCorrelation.manifestID)
        }
        var orchestrator = try ResearchOrchestrator(restoring: projects[projectIndex].orchestrationState
            ?? ResearchOrchestrator().state)
        orchestrator.resume()
        if orchestrator.state.actions.contains(where: {
            $0.evidenceID == signalID && $0.skill == .fridaPcodeCorrelation && $0.status == .blocked
        }) {
            orchestrator.retryBlockedAction(evidenceID: signalID, skill: .fridaPcodeCorrelation)
        }
        if orchestrator.state.actions.contains(where: {
            $0.evidenceID == signalID && $0.skill == .fridaPcodeCorrelation && $0.status == .completed
        }) {
            throw engineDispatchError("调度记录已完成但 Verified 关联证据缺失；拒绝静默重算。")
        }
        orchestrator.route([ResearchSignal(id: signalID, kind: .fridaPcodeCorrelationAvailable,
            evidenceKind: .observed,
            detail: "关联同一实验中的 Frida 原始 x0/块入口与 Ghidra P-code 路径；不推导原生依赖边。")])
        guard let action = orchestrator.nextAction(availableSkills: [.fridaPcodeCorrelation],
                skillFilter: [.fridaPcodeCorrelation],
                availableSkillRoutes: registry.availableResearchSkillRoutes), action.skill == .fridaPcodeCorrelation,
              action.evidenceID == signalID else {
            projects[projectIndex].orchestrationState = orchestrator.state
            persist(&projects[projectIndex])
            try requirePersistence(projectID)
            throw engineDispatchError("当前调度预算或队列状态不允许执行 Frida/P-code 关联。")
        }
        projects[projectIndex].orchestrationState = orchestrator.state
        persist(&projects[projectIndex])
        try requirePersistence(projectID)

        do {
            guard case .fridaPcodeCorrelation(let result) = try SkillExecutor.execute(
                .fridaPcodeCorrelation(frida: fridaTrace, pcode: pcodePath)) else {
                throw SkillExecutionError.invalidInputForSkill("frida-pcode-correlation-output")
            }
            let artifact = FridaPcodeCorrelationArtifact(schemaVersion: 1, id: artifactID,
                projectID: projectID, binarySHA256: facts.sha256, experimentID: experimentID,
                fridaEvidenceID: fridaEvidenceID, pcodeObservedEvidenceID: pcodeEvidenceID,
                pcodeSliceEvidenceID: pcodeSliceEvidenceID,
                fridaTraceSHA256: Self.sha256(fridaTraceData),
                pcodeSliceArtifactSHA256: Self.sha256(pcodeSliceData),
                fridaTrace: fridaTrace, pcodePath: pcodePath, result: result)
            let expectedData = try JSONEncoder.revo.encode(artifact)
            let artifactDirectory = projectDirectory.appendingPathComponent(
                "Analysis/TraceCorrelations/\(experimentDigest)", isDirectory: true)
            let artifactData: Data
            if FileManager.default.fileExists(atPath: correlationURL.path) {
                let orphanData = try readBoundedProjectArtifact(correlationPath,
                    projectDirectory: projectDirectory, maximumBytes: 32 * 1_024 * 1_024)
                guard let orphan = try? JSONDecoder.revo.decode(FridaPcodeCorrelationArtifact.self, from: orphanData),
                      orphan.schemaVersion == 1, orphan.id == artifactID,
                      orphan.projectID == projectID, orphan.binarySHA256 == facts.sha256,
                      orphan.experimentID == experimentID,
                      orphan.fridaEvidenceID == fridaEvidenceID,
                      orphan.pcodeObservedEvidenceID == pcodeEvidenceID,
                      orphan.pcodeSliceEvidenceID == pcodeSliceEvidenceID,
                      orphan.fridaTraceSHA256 == Self.sha256(fridaTraceData),
                      orphan.pcodeSliceArtifactSHA256 == Self.sha256(pcodeSliceData),
                      orphan.fridaTrace == fridaTrace, orphan.pcodePath == pcodePath,
                      orphan.result == result else {
                    throw engineDispatchError("孤立 Frida/P-code 关联工件损坏或与当前请求不匹配；拒绝覆盖。")
                }
                artifactData = orphanData
            } else {
                try rejectProjectSymlinkPath(from: projectDirectory, to: artifactDirectory)
                try FileManager.default.createDirectory(at: artifactDirectory, withIntermediateDirectories: true)
                try rejectProjectSymlinkPath(from: projectDirectory, to: correlationURL)
                guard !FileManager.default.fileExists(atPath: correlationURL.path) else {
                    throw engineDispatchError("Frida/P-code 关联工件路径在验证期间已出现文件；拒绝覆盖。")
                }
                try writeProjectArtifactWithoutOverwriting(expectedData, relativePath: correlationPath,
                    projectDirectory: projectDirectory)
                artifactData = expectedData
            }
            #if DEBUG
            fridaPcodeCorrelationArtifactWrittenHook?()
            #endif
            let verified = Evidence(id: artifactID, kind: .verified,
                title: "Frida 与 P-code 在具体输入下匹配",
                detail: "\(result.verificationScope) 工件 SHA-256：\(Self.sha256(artifactData))",
                source: "SkillExecutor / \(manifest.id) v\(manifest.version)；\(correlationPath)",
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                    imageUUID: facts.imageUUID, architecture: "arm64", tool: manifest.id,
                    toolVersion: manifest.version, experimentID: experimentID,
                    executionRunID: fridaRunID, imageRelativeOffset: result.functionOffset,
                    relatedEvidenceIDs: [fridaEvidenceID, pcodeEvidenceID, pcodeSliceEvidenceID],
                    verificationScope: result.verificationScope))
            _ = try manageEvidence(projectID: projectID, additions: [verified])
            guard let latest = projects.firstIndex(where: { $0.id == projectID }),
                  var completed = try? ResearchOrchestrator(restoring: projects[latest].orchestrationState
                    ?? orchestrator.state) else {
                throw engineDispatchError("研究项目在 Frida/P-code 关联期间已关闭。")
            }
            let durableProject = projects[latest]
            try completed.finishCurrentAction(.verified(summary: "同一输入下函数入口、原始返回和 \(result.nativeBlockEntryOffsets.count) 个基本块入口匹配。",
                scope: result.verificationScope))
            projects[latest].orchestrationState = completed.state
            try persistCompletionOrRestore(projectID, to: durableProject)
            return verified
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

    /// Automatically cross-checks already-persisted Frida and P-code observations for one
    /// experiment. It never launches a target. Only pairs with the same concrete x0 and image
    /// relative function entry are candidates; mismatches become Unresolved evidence.
    @discardableResult
    func dispatchAvailableFridaPcodeCorrelations(projectID: String, experimentID: String) throws -> [Evidence] {
        guard !experimentID.isEmpty, experimentID.utf8.count <= 128,
              let projectIndex = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[projectIndex].facts else {
            throw engineDispatchError("Frida/P-code 自动关联缺少有效项目或实验身份。")
        }
        let projectDirectory = URL(fileURLWithPath: projects[projectIndex].sourcePath)
            .standardizedFileURL.deletingLastPathComponent()
        let experimentDigest = Self.sha256(experimentID)
        let evidenceSnapshot = projects[projectIndex].evidence
        let pcodeObserved = evidenceSnapshot.filter {
            $0.kind == .observed && $0.provenance?.projectID == projectID
                && $0.provenance?.binarySHA256 == facts.sha256
                && $0.provenance?.experimentID == experimentID
                && $0.provenance?.tool == "ghidra-pcode-emulator"
        }
        let pcodeObservedIDs = Set(pcodeObserved.map(\.id))
        let slices = evidenceSnapshot.filter { evidence in
            evidence.kind == .derived && evidence.provenance?.projectID == projectID
                && evidence.provenance?.binarySHA256 == facts.sha256
                && evidence.provenance?.experimentID == experimentID
                && evidence.provenance?.tool == "dynamic-slicing"
                && !(Set(evidence.provenance?.relatedEvidenceIDs ?? []).intersection(pcodeObservedIDs).isEmpty)
        }
        guard slices.count <= 64 else {
            throw engineDispatchError("同一实验的 P-code 切片超过自动关联上限 64。")
        }

        let fridaEvidence = evidenceSnapshot.filter { evidence in
            evidence.kind == .observed && evidence.provenance?.projectID == projectID
                && evidence.provenance?.binarySHA256 == facts.sha256
                && evidence.provenance?.architecture == "arm64"
                && evidence.provenance?.tool == "execution-trace"
                && evidence.provenance?.toolVersion?.contains("Frida") == true
                && evidence.provenance?.experimentID == experimentID
        }.sorted { $0.id < $1.id }
        guard fridaEvidence.count <= 64 else {
            throw engineDispatchError("同一实验的 Frida 轨迹数量超过自动关联上限 64。")
        }

        var results: [Evidence] = []
        for slice in slices.sorted(by: { $0.id < $1.id }) {
            let relatedPcodeIDs = Set(slice.provenance?.relatedEvidenceIDs ?? []).intersection(pcodeObservedIDs)
            guard relatedPcodeIDs.count == 1,
                  let pcodeEvidenceID = relatedPcodeIDs.first,
                  let pcodeEvidence = pcodeObserved.first(where: { $0.id == pcodeEvidenceID }) else {
                throw engineDispatchError("P-code 切片必须只关联一条同实验的运行观察；自动关联拒绝猜测。")
            }

            guard let storedSlice = try findDynamicSliceArtifact(projectDirectory: projectDirectory,
                      projectID: projectID, binarySHA256: facts.sha256, experimentID: experimentID,
                      sourceEvidenceID: pcodeEvidenceID, criterionEventID: "return-value",
                      expectedEvidenceID: slice.id) else {
                throw engineDispatchError("P-code 切片缺少与来源证据对应的工件；自动关联已停止。")
            }
            let sliceData = storedSlice.data
            guard slice.detail.contains("工件 SHA-256：\(Self.sha256(sliceData))"),
                  let artifact = try? JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: sliceData),
                  artifact.schemaVersion == 1, artifact.projectID == projectID,
                  artifact.binarySHA256 == facts.sha256, artifact.experimentID == experimentID,
                  artifact.storageRelativePath == storedSlice.relativePath,
                  artifact.hasValidRequestIdentity(),
                  artifact.criterionEventID == "return-value", artifact.sourceEvidenceID == pcodeEvidenceID,
                  let pcodeTrace = artifact.runtimeTrace,
                  pcodeTrace.method == "Ghidra P-code emulator",
                  artifact.inputEvents == pcodeTrace.events, artifact.inputEdges == pcodeTrace.edges,
                  artifact.criterionVariable == pcodeTrace.criterionVariable,
                  (try? DynamicSlicing.backward(events: artifact.inputEvents, edges: artifact.inputEdges,
                      criterionEventID: artifact.criterionEventID,
                      variable: artifact.criterionVariable)) == artifact.result,
                  pcodeEvidence.provenance?.imageRelativeOffset == pcodeTrace.functionOffset,
                  slice.provenance?.relatedEvidenceIDs.contains(pcodeEvidenceID) == true else {
                throw engineDispatchError("P-code 切片工件与持久化证据不匹配或无法重算；自动关联已停止。")
            }
            let pcodePath = PcodePathObservation(pcodeTrace)

            for fridaRecord in fridaEvidence {
                guard let provenance = fridaRecord.provenance,
                      let runID = provenance.executionRunID, !runID.isEmpty else { continue }
                let runDigest = Self.sha256(runID)
                let tracePath = "Analysis/ExecutionTraces/\(experimentDigest)/\(runDigest).json"
                let traceData = try readBoundedProjectArtifact(tracePath,
                    projectDirectory: projectDirectory, maximumBytes: 16 * 1_024 * 1_024)
                guard let trace = try? JSONDecoder.revo.decode(ExecutionTrace.self, from: traceData),
                      trace.runID == runID, trace.experimentID == experimentID,
                      trace.binarySHA256 == facts.sha256, trace.architecture == "arm64",
                      trace.imageUUID == facts.imageUUID, provenance.imageUUID == facts.imageUUID,
                      provenance.toolVersion == trace.toolVersion,
                      fridaRecord.detail.contains(runID),
                      fridaRecord.detail.contains("轨迹 SHA-256：\(Self.sha256(traceData))") else {
                    throw engineDispatchError("Frida 轨迹工件与其 Observed 证据不匹配；自动关联已停止。")
                }

                let arguments = trace.events.filter { $0.identifier.hasPrefix("raw-x0-argument:") }
                let entries = trace.events.filter { $0.kind == .function }
                guard arguments.count == 1, let rawInput = arguments.first?.value,
                      let inputBits = FridaPcodeCorrelation.rawX0(rawInput),
                      let pcodeInputBits = FridaPcodeCorrelation.rawX0(pcodePath.inputX0),
                      inputBits == pcodeInputBits,
                      entries.count == 1,
                      FridaPcodeCorrelation.imageOffset(entries[0].identifier)
                        == FridaPcodeCorrelation.imageOffset(pcodePath.functionOffset) else {
                    continue
                }

                do {
                    _ = try FridaPcodeCorrelation.correlate(frida: trace, pcode: pcodePath)
                } catch {
                    let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
                    guard let manifest = registry.manifest(for: ResearchSkillID.fridaPcodeCorrelation.manifestID) else {
                        throw SkillRegistryError.missingManifest(ResearchSkillID.fridaPcodeCorrelation.manifestID)
                    }
                    let relatedIDs = [fridaRecord.id, pcodeEvidenceID, slice.id]
                    let identity = [projectID, experimentID] + relatedIDs
                    let unresolvedID = "frida-pcode-unresolved-\(Self.sha256(identity.joined(separator: "\u{1f}")).prefix(32))"
                    let unresolved = Evidence(id: unresolvedID, kind: .unresolved,
                        title: "Frida 与 P-code 关联未通过",
                        detail: "已匹配函数入口与具体 x0=\(inputBits)，但运行轨迹与 P-code 路径未通过交叉检查：\(error.localizedDescription)",
                        source: "SkillExecutor / \(manifest.id) v\(manifest.version)；已有轨迹分析，不运行目标",
                        provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                            imageUUID: facts.imageUUID, architecture: "arm64",
                            tool: manifest.id, toolVersion: manifest.version,
                            experimentID: experimentID, executionRunID: runID,
                            imageRelativeOffset: pcodePath.functionOffset,
                            relatedEvidenceIDs: relatedIDs,
                            verificationScope: "仅配对了同一函数入口和一个具体原始 x0；不代表行为等价，关联失败原因见详情。"))
                    if let existing = projects.first(where: { $0.id == projectID })?.evidence
                        .first(where: { $0.id == unresolvedID }) {
                        guard existing.kind == .unresolved, existing.title == unresolved.title,
                              existing.provenance?.relatedEvidenceIDs == relatedIDs else {
                            throw engineDispatchError("现有 Frida/P-code 未解决证据与当前来源冲突；拒绝覆盖。")
                        }
                    } else {
                        _ = try manageEvidence(projectID: projectID, additions: [unresolved])
                    }
                    results.append(unresolved)
                    continue
                }

                results.append(try dispatchFridaPcodeCorrelation(projectID: projectID,
                    fridaEvidenceID: fridaRecord.id, pcodeSliceEvidenceID: slice.id))
            }
        }
        return results
    }

    /// Stores one caller-supplied run as Observed evidence. The default path does not
    /// launch the target; the authorized runtime coordinator uses the private overload.
    @discardableResult
    func recordExecutionTrace(projectID: String, trace: ExecutionTrace) throws -> Evidence {
        try recordExecutionTrace(projectID: projectID, trace: trace, captureOrigin: .externalProvider)
    }

    @discardableResult
    func recordExecutionTrace(projectID: String, trace: ExecutionTrace,
                                      captureOrigin: ExecutionTraceCaptureOrigin) throws -> Evidence {
        guard let index = projects.firstIndex(where: { $0.id == projectID }),
              let facts = projects[index].facts else {
            throw engineDispatchError("研究项目尚未完成文件识别。")
        }
        guard !trace.experimentID.isEmpty, !trace.runID.isEmpty, !trace.conditionID.isEmpty,
              trace.binarySHA256 == facts.sha256, facts.architectures.contains(trace.architecture),
              facts.imageUUID == nil || trace.imageUUID == facts.imageUUID else {
            throw engineDispatchError("运行轨迹身份或目标元数据与当前项目不匹配。")
        }
        if case .externalProvider = captureOrigin, trace.parentProposalID != nil {
            throw engineDispatchError("外部导入的轨迹不能自称由本应用的后续实验提案生成。")
        }
        try ExecutionTraceArtifactIntegrity.validateEnvelope(trace)
        let experimentDigest = Self.sha256(trace.experimentID)
        let runDigest = Self.sha256(trace.runID)
        let evidenceID = "execution-run-\(experimentDigest.prefix(20))-\(runDigest.prefix(20))"
        let projectDirectory = URL(fileURLWithPath: projects[index].sourcePath).deletingLastPathComponent()
        let traceRelativePath = ExecutionTraceArtifactIntegrity.relativePath(
            experimentID: trace.experimentID, runID: trace.runID)
        let traceURL = projectDirectory.appendingPathComponent(traceRelativePath)
        try rejectProjectSymlinkPath(from: projectDirectory, to: traceURL)
        if let existing = projects[index].evidence.first(where: { $0.id == evidenceID }) {
            guard existing.kind == .observed,
                  let savedTraceData = try? ExecutionTraceArtifactIntegrity.verifyPersisted(
                    trace: trace, evidence: existing, projectID: projectID, facts: facts,
                    projectDirectory: projectDirectory) else {
                throw engineDispatchError("此实验运行 ID 已绑定不同轨迹数据。")
            }
            if case .authorizedLocalExecution = captureOrigin {
                let correction = existing.detail.contains("此操作只记录轨迹，不启动目标程序。")
                    ? " 历史标注更正：旧版把这条实时轨迹误写为外部输入；已完成的逐次授权调度记录确认目标由本机采集器实际启动。轨迹数据未改变。"
                    : nil
                let refreshed = traceEvidence(trace, projectID: projectID, facts: facts,
                    traceRelativePath: traceRelativePath, traceSHA256: Self.sha256(savedTraceData),
                    captureOrigin: captureOrigin, timestamp: existing.timestamp,
                    correctionNote: correction)
                if refreshed.detail != existing.detail || refreshed.source != existing.source {
                    guard let evidenceIndex = projects[index].evidence.firstIndex(where: { $0.id == evidenceID }) else {
                        throw engineDispatchError("实时轨迹证据在更正期间已被移除。")
                    }
                    let durableProject = projects[index]
                    projects[index].evidence[evidenceIndex] = refreshed
                    try persistCompletionOrRestore(projectID, to: durableProject)
                }
                return refreshed
            }
            return existing
        }
        let expectedData = try JSONEncoder.revo.encode(trace)
        guard expectedData.count <= ExecutionTraceArtifactIntegrity.maximumArtifactBytes else {
            throw engineDispatchError("运行轨迹编码后超过 16 MiB 上限；未保存证据或工件。")
        }
        let traceData: Data
        if FileManager.default.fileExists(atPath: traceURL.path) {
            let orphanData = try readBoundedProjectArtifact(traceRelativePath,
                projectDirectory: projectDirectory, maximumBytes: 16 * 1_024 * 1_024)
            guard let saved = try? JSONDecoder.revo.decode(ExecutionTrace.self, from: orphanData),
                  DifferentialExecution.sameRunContents(saved, trace) else {
                throw engineDispatchError("孤立运行轨迹损坏或与当前运行 ID 不匹配；拒绝覆盖。")
            }
            traceData = orphanData
        } else {
            try writeProjectArtifactWithoutOverwriting(expectedData, relativePath: traceRelativePath,
                projectDirectory: projectDirectory)
            traceData = expectedData
        }
        #if DEBUG
        executionTraceArtifactWrittenHook?()
        #endif
        let evidence = traceEvidence(trace, projectID: projectID, facts: facts,
            traceRelativePath: traceRelativePath, traceSHA256: Self.sha256(traceData),
            captureOrigin: captureOrigin)
        _ = try ExecutionTraceArtifactIntegrity.verifyPersisted(trace: trace, evidence: evidence,
            projectID: projectID, facts: facts, projectDirectory: projectDirectory)
        _ = try manageEvidence(projectID: projectID, additions: [evidence])
        return evidence
    }

    func traceEvidence(_ trace: ExecutionTrace, projectID: String, facts: FileFacts,
                               traceRelativePath: String, traceSHA256: String,
                               captureOrigin: ExecutionTraceCaptureOrigin,
                               timestamp: Date = .now, correctionNote: String? = nil) -> Evidence {
        let detail: String
        let source: String
        switch captureOrigin {
        case .externalProvider:
            detail = "已保存外部收集的运行 \(trace.runID)：\(trace.events.count) 个事件、\(trace.inputSequence.count) 个输入步骤。此操作只记录轨迹，不启动目标程序。轨迹 SHA-256：\(traceSHA256)。"
            source = "外部轨迹提供者 · \(trace.toolVersion)；\(traceRelativePath)"
        case .authorizedLocalExecution:
            let parent = trace.parentProposalID.map { "后续实验提案：\($0)。来源差分证据：\(trace.parentDifferentialEvidenceID ?? "未知")。" } ?? ""
            detail = "已保存经本应用逐次授权的本机运行 \(trace.runID)：\(trace.events.count) 个事件、\(trace.inputSequence.count) 个输入步骤。Revo Reverse 通过 \(trace.toolVersion) 启动并观察项目中的目标程序；该运行方式不提供系统级沙盒。\(parent)轨迹 SHA-256：\(traceSHA256)。\(correctionNote ?? "")"
            source = "Revo Reverse / 已授权本机采集 · \(trace.toolVersion)；\(traceRelativePath)"
        }
        return Evidence(id: "execution-run-\(Self.sha256(trace.experimentID).prefix(20))-\(Self.sha256(trace.runID).prefix(20))",
            kind: .observed, title: "运行轨迹已记录 · \(trace.conditionID)", detail: detail,
            source: source, timestamp: timestamp,
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: trace.architecture,
                tool: "execution-trace", toolVersion: trace.toolVersion,
                experimentID: trace.experimentID, executionRunID: trace.runID,
                relatedEvidenceIDs: trace.parentDifferentialEvidenceID.map { [$0] } ?? []))
    }

}
