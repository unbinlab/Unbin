import Foundation
import CryptoKit

extension ZipPackagingSkill {
    static func packageActiveAutomata(project: StudyProject, facts: FileFacts,
                                              projectDirectory: URL, exportRoot: URL) throws -> [ActiveAutomataArtifact] {
        let root = projectDirectory.appendingPathComponent("Analysis/ActiveAutomata", isDirectory: true)
        try rejectSymlinkComponents(from: projectDirectory, to: root)
        guard FileManager.default.fileExists(atPath: root.path) else { return [] }
        try rejectSymlinksInTree(root)
        guard let enumerator = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey]) else {
            throw ZipPackagingError.invalidArchive("无法遍历状态模型工件")
        }
        var seen = Set<String>()
        var artifacts: [ActiveAutomataArtifact] = []
        for case let file as URL in enumerator where file.pathExtension.lowercased() == "json" {
            let values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true, let size = values.fileSize, size <= 64 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("状态模型工件过大或不是普通文件")
            }
            let artifactData = try Data(contentsOf: file, options: [.mappedIfSafe])
            guard artifactData.count <= 64 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("状态模型文件读取期间超过 64 MiB 上限")
            }
            let artifact = try JSONDecoder.revo.decode(ActiveAutomataArtifact.self, from: artifactData)
            guard artifact.projectID == project.id, artifact.binarySHA256 == facts.sha256,
                  seen.insert(artifact.experimentDigest).inserted,
                  let observed = project.evidence.first(where: { $0.id == artifact.observedEvidenceID }),
                  observed.kind == .observed, observed.provenance?.projectID == project.id,
                  observed.provenance?.binarySHA256 == facts.sha256,
                  observed.provenance?.experimentID == artifact.experimentID,
                  observed.source == "active-automata-observations-sha256:\(try artifact.observationDigest())",
                  let derived = project.evidence.first(where: { $0.id == artifact.derivedEvidenceID }),
                  derived.kind == .derived, derived.provenance?.projectID == project.id,
                  derived.provenance?.binarySHA256 == facts.sha256,
                  derived.provenance?.experimentID == artifact.experimentID,
                  derived.detail.contains("工件 SHA-256：\(sha256(artifactData))"),
                  derived.provenance?.relatedEvidenceIDs.contains(observed.id) == true else {
                throw ZipPackagingError.invalidArchive("状态模型与项目或观察证据不匹配")
            }
            try artifact.validateByReplay()
            try write(JSONEncoder.revo.encode(artifact), to: exportRoot.appendingPathComponent(
                "dynamic-analysis/state-models/\(artifact.experimentDigest).json"))
            artifacts.append(artifact)
        }
        return artifacts
    }

    static func packageDynamicSlices(project: StudyProject, facts: FileFacts,
                                             projectDirectory: URL, exportRoot: URL) throws -> [DynamicSliceArtifact] {
        let inputRoot = projectDirectory.appendingPathComponent("Analysis/DynamicSlicing", isDirectory: true)
        try rejectSymlinkComponents(from: projectDirectory, to: inputRoot)
        guard FileManager.default.fileExists(atPath: inputRoot.path) else { return [] }
        guard let enumerator = FileManager.default.enumerator(at: inputRoot,
            includingPropertiesForKeys: [.isRegularFileKey]) else {
            throw ZipPackagingError.invalidArchive("无法遍历动态切片结果")
        }
        let evidenceByID = Dictionary(project.evidence.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var artifacts: [DynamicSliceArtifact] = []
        for case let file as URL in enumerator where file.pathExtension.lowercased() == "json" {
            try rejectSymbolicLink(at: file)
            let values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true,
                  let fileSize = values.fileSize, fileSize <= 64 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("动态切片文件不是普通文件或超过 64 MiB 上限")
            }
            let artifactData = try Data(contentsOf: file)
            let artifact = try JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: artifactData)
            let projectPrefix = projectDirectory.standardizedFileURL.path.hasSuffix("/")
                ? projectDirectory.standardizedFileURL.path
                : projectDirectory.standardizedFileURL.path + "/"
            guard file.standardizedFileURL.path.hasPrefix(projectPrefix) else {
                throw ZipPackagingError.invalidArchive("动态切片工件路径越出项目目录")
            }
            let artifactRelativePath = String(file.standardizedFileURL.path.dropFirst(projectPrefix.count))
            let expectedEvidenceID = artifact.expectedEvidenceID
            guard artifact.schemaVersion == 1, artifact.projectID == project.id,
                  artifact.binarySHA256 == facts.sha256,
                  artifact.storageRelativePath == artifactRelativePath,
                  artifact.hasValidRequestIdentity(),
                  let source = evidenceByID[artifact.sourceEvidenceID], source.kind == .observed,
                  source.provenance?.projectID == project.id,
                  source.provenance?.binarySHA256 == facts.sha256,
                  source.provenance?.experimentID == artifact.experimentID,
                  let derived = evidenceByID[expectedEvidenceID], derived.kind == .derived,
                  derived.title == "动态切片已生成",
                  derived.provenance?.projectID == project.id,
                  derived.provenance?.binarySHA256 == facts.sha256,
                  derived.provenance?.experimentID == artifact.experimentID,
                  derived.provenance?.tool == "dynamic-slicing",
                  derived.provenance?.relatedEvidenceIDs == [artifact.sourceEvidenceID],
                  derived.detail.contains("工件 SHA-256：\(sha256(artifactData))") else {
                throw ZipPackagingError.invalidArchive("动态切片工件、来源 Observed 与匹配的 Derived 证据不一致")
            }
            if let trace = artifact.runtimeTrace {
                let expectedRunID = "pcode-\(sha256("\(trace.function):\(trace.inputX0)").prefix(32))"
                let traceValid = trace.schemaVersion == 1 && trace.method == "Ghidra P-code emulator"
                    && trace.events == artifact.inputEvents && trace.edges == artifact.inputEdges
                    && trace.instructionCount == trace.executedImageRelativeOffsets.count
                    && trace.executedImageRelativeOffsets.first == trace.functionOffset
                    && trace.criterionEventID == artifact.criterionEventID
                    && trace.criterionVariable == artifact.criterionVariable
                    && source.provenance?.tool == "ghidra-pcode-emulator"
                    && source.provenance?.imageRelativeOffset == trace.functionOffset
                    && source.provenance?.executionRunID == expectedRunID
                    && source.detail.contains("x0=\(trace.inputX0)")
                    && source.detail.contains("返回 x0=\(trace.returnX0)")
                    && trace.instructionCount > 0 && trace.instructionCount <= 2_000
                    && trace.events.count <= 40_000 && trace.edges.count <= 100_000
                    && trace.events.allSatisfy({ trace.executedImageRelativeOffsets.contains($0.imageRelativeOffset) })
                guard traceValid else {
                    throw ZipPackagingError.invalidArchive("P-code 运行轨迹与切片输入或 Observed 来源不匹配")
                }
            }
            if let nativeTrace = artifact.nativeTrace {
                let experimentDigest = sha256(artifact.experimentID)
                let runDigest = sha256(nativeTrace.runID)
                let relativePath = "Analysis/NativeInstructionTraces/\(experimentDigest)/\(runDigest).json"
                let traceURL = projectDirectory.appendingPathComponent(relativePath)
                try rejectSymlinkComponents(from: projectDirectory, to: traceURL)
                try rejectSymbolicLink(at: traceURL)
                let fileValues = try traceURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                guard artifact.runtimeTrace == nil,
                      let expectedDigest = artifact.nativeTraceSHA256,
                      fileValues.isRegularFile == true,
                      let fileSize = fileValues.fileSize, fileSize <= 16 * 1_024 * 1_024 else {
                    throw ZipPackagingError.invalidArchive("Frida 原生轨迹缺少独立、有限大小的来源文件或与 P-code 混合")
                }
                let traceData = try Data(contentsOf: traceURL)
                let encodedNativeTrace = try JSONEncoder.revo.encode(nativeTrace)
                let traceReplayValid = (try? nativeTrace.validateByReplay(events: artifact.inputEvents,
                    edges: artifact.inputEdges, criterionEventID: artifact.criterionEventID,
                    variable: artifact.criterionVariable)) != nil
                let traceValid = sha256(traceData) == expectedDigest
                    && sha256(encodedNativeTrace) == expectedDigest
                    && (try? JSONDecoder.revo.decode(FridaNativeTrace.self, from: traceData)) == nativeTrace
                    && nativeTrace.schemaVersion == 1
                    && nativeTrace.binarySHA256 == facts.sha256
                    && nativeTrace.experimentID == artifact.experimentID
                    && nativeTrace.imageUUID == source.provenance?.imageUUID
                    && nativeTrace.architecture == "arm64"
                    && nativeTrace.runID == source.provenance?.executionRunID
                    && nativeTrace.functionOffset == source.provenance?.imageRelativeOffset
                    && source.provenance?.tool == "frida-native-instruction-trace"
                    && source.provenance?.toolVersion == nativeTrace.toolVersion
                    && source.detail.contains(expectedDigest)
                    && source.source.contains(relativePath)
                    && traceReplayValid
                guard traceValid else {
                    throw ZipPackagingError.invalidArchive("Frida 原生寄存器/内存轨迹与 Observed 来源或动态切片不一致")
                }
            } else if artifact.nativeTraceSHA256 != nil {
                throw ZipPackagingError.invalidArchive("动态切片包含没有对应轨迹的原生轨迹哈希")
            }
            let recomputed = try DynamicSlicing.backward(events: artifact.inputEvents,
                edges: artifact.inputEdges, criterionEventID: artifact.criterionEventID,
                variable: artifact.criterionVariable)
            guard recomputed == artifact.result else {
                throw ZipPackagingError.invalidArchive("动态切片工件无法由其输入轨迹复现")
            }
            artifacts.append(artifact)
        }
        for artifact in artifacts {
            let prefix = "Analysis/DynamicSlicing/"
            guard artifact.storageRelativePath.hasPrefix(prefix) else {
                throw ZipPackagingError.invalidArchive("动态切片导出路径格式无效")
            }
            let destination = exportRoot.appendingPathComponent(
                "causal-analysis/dynamic-slices/" + String(artifact.storageRelativePath.dropFirst(prefix.count)))
            try write(JSONEncoder.revo.encode(artifact), to: destination)
            if let nativeTrace = artifact.nativeTrace {
                let experimentKey = sha256(artifact.experimentID)
                let runKey = sha256(nativeTrace.runID)
                try write(JSONEncoder.revo.encode(nativeTrace), to: exportRoot.appendingPathComponent(
                    "dynamic-analysis/native-instruction-traces/\(experimentKey)/\(runKey).json"))
            }
        }
        return artifacts
    }

    static func packageFridaPcodeCorrelations(project: StudyProject, facts: FileFacts,
                                                       projectDirectory: URL, exportRoot: URL) throws -> Int {
        let inputRoot = projectDirectory.appendingPathComponent("Analysis/TraceCorrelations", isDirectory: true)
        try rejectSymlinkComponents(from: projectDirectory, to: inputRoot)
        guard FileManager.default.fileExists(atPath: inputRoot.path) else { return 0 }
        try rejectSymlinksInTree(inputRoot)
        guard let enumerator = FileManager.default.enumerator(at: inputRoot,
            includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey]) else {
            throw ZipPackagingError.invalidArchive("无法遍历 Frida/P-code 关联结果")
        }
        let evidenceByID = Dictionary(project.evidence.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var seen = Set<String>()
        var artifacts: [FridaPcodeCorrelationArtifact] = []
        for case let file as URL in enumerator where file.pathExtension.lowercased() == "json" {
            try rejectSymbolicLink(at: file)
            let fileValues = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard fileValues.isRegularFile == true, let fileSize = fileValues.fileSize,
                  fileSize <= 32 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("Frida/P-code 关联文件不是普通文件或超过大小限制")
            }
            let data = try Data(contentsOf: file)
            let artifact = try JSONDecoder.revo.decode(FridaPcodeCorrelationArtifact.self, from: data)
            let expectedID = FridaPcodeCorrelation.artifactID(projectID: project.id,
                experimentID: artifact.experimentID, fridaEvidenceID: artifact.fridaEvidenceID,
                pcodeEvidenceID: artifact.pcodeSliceEvidenceID)
            guard artifact.schemaVersion == 1, artifact.id == expectedID,
                  seen.insert(artifact.id).inserted,
                  artifact.projectID == project.id, artifact.binarySHA256 == facts.sha256,
                  artifact.experimentID == artifact.fridaTrace.experimentID,
                  file.lastPathComponent == "\(artifact.id).json",
                  let fridaEvidence = evidenceByID[artifact.fridaEvidenceID], fridaEvidence.kind == .observed,
                  fridaEvidence.provenance?.projectID == project.id,
                  fridaEvidence.provenance?.binarySHA256 == facts.sha256,
                  fridaEvidence.provenance?.experimentID == artifact.experimentID,
                  fridaEvidence.provenance?.tool == "execution-trace",
                  fridaEvidence.provenance?.toolVersion == artifact.fridaTrace.toolVersion,
                  fridaEvidence.provenance?.executionRunID == artifact.fridaTrace.runID,
                  let pcodeObserved = evidenceByID[artifact.pcodeObservedEvidenceID], pcodeObserved.kind == .observed,
                  pcodeObserved.provenance?.projectID == project.id,
                  pcodeObserved.provenance?.binarySHA256 == facts.sha256,
                  pcodeObserved.provenance?.experimentID == artifact.experimentID,
                  pcodeObserved.provenance?.tool == "ghidra-pcode-emulator",
                  let pcodeSliceEvidence = evidenceByID[artifact.pcodeSliceEvidenceID],
                  pcodeSliceEvidence.kind == .derived,
                  pcodeSliceEvidence.provenance?.projectID == project.id,
                  pcodeSliceEvidence.provenance?.binarySHA256 == facts.sha256,
                  pcodeSliceEvidence.provenance?.experimentID == artifact.experimentID,
                  pcodeSliceEvidence.provenance?.relatedEvidenceIDs.contains(artifact.pcodeObservedEvidenceID) == true,
                  let verified = evidenceByID[artifact.id], verified.kind == .verified,
                  verified.provenance?.projectID == project.id,
                  verified.provenance?.binarySHA256 == facts.sha256,
                  verified.provenance?.experimentID == artifact.experimentID,
                  verified.provenance?.relatedEvidenceIDs == [artifact.fridaEvidenceID,
                      artifact.pcodeObservedEvidenceID, artifact.pcodeSliceEvidenceID],
                  verified.provenance?.verificationScope == artifact.result.verificationScope else {
                throw ZipPackagingError.invalidArchive("Frida/P-code 关联证据与项目、二进制或验证范围不匹配")
            }

            let experimentKey = sha256(artifact.experimentID)
            let fridaRunKey = sha256(artifact.fridaTrace.runID)
            let fridaSourceURL = projectDirectory.appendingPathComponent(
                "Analysis/ExecutionTraces/\(experimentKey)/\(fridaRunKey).json")
            try rejectSymlinkComponents(from: projectDirectory, to: fridaSourceURL)
            try rejectSymbolicLink(at: fridaSourceURL)
            let fridaSource = try Data(contentsOf: fridaSourceURL)
            guard fridaSource.count <= 16 * 1_024 * 1_024,
                  sha256(fridaSource) == artifact.fridaTraceSHA256,
                  try JSONDecoder.revo.decode(ExecutionTrace.self, from: fridaSource) == artifact.fridaTrace,
                  fridaEvidence.detail.contains(artifact.fridaTrace.runID) else {
                throw ZipPackagingError.invalidArchive("Frida 关联源轨迹与保存的 Observed 文件不一致")
            }

            guard artifact.pcodePath.criterionEventID == "return-value" else {
                throw ZipPackagingError.invalidArchive("Frida/P-code 关联仅支持有明确返回值准则的 P-code 切片")
            }
            let pcodeSlice = try findDynamicSliceArtifact(projectDirectory: projectDirectory,
                experimentID: artifact.experimentID,
                sourceEvidenceID: artifact.pcodeObservedEvidenceID,
                criterionEventID: artifact.pcodePath.criterionEventID,
                expectedSHA256: artifact.pcodeSliceArtifactSHA256)
            let pcodeSliceData = pcodeSlice.data
            guard pcodeSliceData.count <= 64 * 1_024 * 1_024,
                  sha256(pcodeSliceData) == artifact.pcodeSliceArtifactSHA256,
                  let slice = try? JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: pcodeSliceData),
                  slice.projectID == project.id, slice.binarySHA256 == facts.sha256,
                  slice.experimentID == artifact.experimentID,
                  slice.storageRelativePath == pcodeSlice.relativePath,
                  slice.hasValidRequestIdentity(),
                  slice.sourceEvidenceID == artifact.pcodeObservedEvidenceID,
                  slice.criterionEventID == artifact.pcodePath.criterionEventID,
                  let runtimeTrace = slice.runtimeTrace,
                  PcodePathObservation(runtimeTrace) == artifact.pcodePath,
                  slice.inputEvents == runtimeTrace.events, slice.inputEdges == runtimeTrace.edges,
                  (try? DynamicSlicing.backward(events: slice.inputEvents, edges: slice.inputEdges,
                      criterionEventID: slice.criterionEventID, variable: slice.criterionVariable)) == slice.result,
                  verified.detail.contains("工件 SHA-256：\(sha256(data))"),
                  case .fridaPcodeCorrelation(let recomputed) = try SkillExecutor.execute(
                    .fridaPcodeCorrelation(frida: artifact.fridaTrace, pcode: artifact.pcodePath)),
                  recomputed == artifact.result else {
                throw ZipPackagingError.invalidArchive("Frida/P-code 关联或其 P-code 动态切片无法重算")
            }
            artifacts.append(artifact)
        }
        for artifact in artifacts {
            try write(JSONEncoder.revo.encode(artifact), to: exportRoot.appendingPathComponent(
                "causal-analysis/runtime-correlations/\(artifact.id).json"))
        }
        return artifacts.count
    }

    static func findDynamicSliceArtifact(projectDirectory: URL, experimentID: String,
                                                  sourceEvidenceID: String, criterionEventID: String,
                                                  expectedSHA256: String)
        throws -> (url: URL, data: Data, relativePath: String) {
        let experimentKey = sha256(experimentID)
        let relativeDirectory = "Analysis/DynamicSlicing/\(experimentKey)"
        let directory = projectDirectory.appendingPathComponent(relativeDirectory, isDirectory: true)
        try rejectSymlinkComponents(from: projectDirectory, to: directory)
        guard let files = try? FileManager.default.contentsOfDirectory(at: directory,
                includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey])
                .filter({ $0.pathExtension.lowercased() == "json" }),
              files.count <= 256 else {
            throw ZipPackagingError.invalidArchive("无法安全枚举 P-code 动态切片工件")
        }
        var matches: [(URL, Data, String)] = []
        for file in files {
            try rejectSymlinkComponents(from: projectDirectory, to: file)
            try rejectSymbolicLink(at: file)
            let values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true, let size = values.fileSize,
                  size <= 64 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("P-code 动态切片工件不是普通文件或超过 64 MiB 上限")
            }
            let data = try Data(contentsOf: file)
            guard sha256(data) == expectedSHA256 else { continue }
            let prefix = projectDirectory.standardizedFileURL.path.hasSuffix("/")
                ? projectDirectory.standardizedFileURL.path
                : projectDirectory.standardizedFileURL.path + "/"
            guard file.standardizedFileURL.path.hasPrefix(prefix) else {
                throw ZipPackagingError.invalidArchive("P-code 动态切片路径越出项目目录")
            }
            let relativePath = String(file.standardizedFileURL.path.dropFirst(prefix.count))
            guard let artifact = try? JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: data),
                  artifact.experimentID == experimentID, artifact.sourceEvidenceID == sourceEvidenceID,
                  artifact.criterionEventID == criterionEventID,
                  artifact.storageRelativePath == relativePath, artifact.hasValidRequestIdentity() else {
                throw ZipPackagingError.invalidArchive("P-code 动态切片哈希匹配但身份或请求校验失败")
            }
            matches.append((file, data, relativePath))
        }
        guard matches.count == 1, let match = matches.first else {
            throw ZipPackagingError.invalidArchive("P-code 动态切片工件缺失或不唯一")
        }
        return (match.0, match.1, match.2)
    }


    static func packageDifferentialExecutions(project: StudyProject, facts: FileFacts,
                                                      ghidra: GhidraResult?,
                                                      projectDirectory: URL, exportRoot: URL) throws -> DifferentialArchiveIndex {
        let inputRoot = projectDirectory.appendingPathComponent("Analysis/DifferentialExecution", isDirectory: true)
        try rejectSymlinkComponents(from: projectDirectory, to: inputRoot)
        guard FileManager.default.fileExists(atPath: inputRoot.path) else {
            guard project.orchestrationState?.differentialProposalIntents?.isEmpty != false else {
                throw ZipPackagingError.invalidArchive("调度状态引用了不存在的差分提案工件")
            }
            return DifferentialArchiveIndex(count: 0, artifactsByEvidenceID: [:])
        }
        guard let enumerator = FileManager.default.enumerator(at: inputRoot,
            includingPropertiesForKeys: [.isRegularFileKey]) else {
            throw ZipPackagingError.invalidArchive("无法遍历差分分析工件")
        }
        let evidenceByID = Dictionary(project.evidence.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var artifacts: [DifferentialExecutionArtifact] = []
        for case let file as URL in enumerator where file.pathExtension.lowercased() == "json" {
            try rejectSymbolicLink(at: file)
            let values = try file.resourceValues(forKeys: [.isRegularFileKey])
            guard values.isRegularFile == true else { continue }
            let artifactValues = try file.resourceValues(forKeys: [.fileSizeKey])
            guard let artifactBytes = artifactValues.fileSize, artifactBytes > 0,
                  artifactBytes <= 64 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("差分工件缺失或超过 64 MiB 上限")
            }
            let artifactData = try Data(contentsOf: file, options: [.mappedIfSafe])
            guard artifactData.count <= 64 * 1_024 * 1_024 else {
                throw ZipPackagingError.invalidArchive("差分工件读取期间超过 64 MiB 上限")
            }
            let artifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: artifactData)
            let traces = artifact.baseline + artifact.variant
            guard (1...4).contains(artifact.schemaVersion), artifact.projectID == project.id,
                  artifact.binarySHA256 == facts.sha256,
                  artifact.result.binarySHA256 == facts.sha256,
                  artifact.result.experimentID == artifact.experimentID,
                  (artifact.schemaVersion == 4) == (artifact.proposalAssessment != nil),
                  Set(artifact.sourceEvidenceIDsByRunID.keys) == Set(traces.map(\.runID)),
                  Set(artifact.sourceEvidenceIDsByRunID.values).count == traces.count else {
                throw ZipPackagingError.invalidArchive("差分工件与当前项目、二进制或轨迹身份不匹配")
            }
            let experimentDigest = sha256(artifact.experimentID)
            let conditionKey = "\(artifact.result.baselineConditionID)\u{1f}\(artifact.result.variantConditionID)"
            let comparisonDigest = sha256(conditionKey)
            let resultEvidenceID = "execution-diff-\(experimentDigest.prefix(20))-\(comparisonDigest.prefix(20))"
            guard let resultEvidence = evidenceByID[resultEvidenceID],
                  resultEvidence.kind == .derived,
                  resultEvidence.provenance?.projectID == project.id,
                  resultEvidence.provenance?.binarySHA256 == facts.sha256,
                  resultEvidence.provenance?.experimentID == artifact.experimentID,
                  resultEvidence.provenance?.tool == "execution-differential",
                  Set(resultEvidence.provenance?.relatedEvidenceIDs ?? [])
                    == Set(artifact.sourceEvidenceIDsByRunID.values),
                  resultEvidence.detail.contains("工件 SHA-256：\(sha256(artifactData))") else {
                throw ZipPackagingError.invalidArchive("差分工件缺少相匹配的 Derived 证据或工件哈希")
            }
            for trace in traces {
                guard let evidenceID = artifact.sourceEvidenceIDsByRunID[trace.runID],
                      let source = evidenceByID[evidenceID], source.kind == .observed,
                      source.provenance?.projectID == project.id,
                      source.provenance?.binarySHA256 == facts.sha256,
                      source.provenance?.experimentID == trace.experimentID,
                      source.provenance?.executionRunID == trace.runID else {
                    throw ZipPackagingError.invalidArchive("差分工件引用了不匹配的运行观察证据")
                }
                do {
                    _ = try ExecutionTraceArtifactIntegrity.verifyPersisted(trace: trace, evidence: source,
                        projectID: project.id, facts: facts, projectDirectory: projectDirectory)
                } catch {
                    throw ZipPackagingError.invalidArchive(
                        "差分输入轨迹与对应 Observed 工件不一致：\(error.localizedDescription)")
                }
            }
            let recomputed = try DifferentialExecution.compare(baseline: artifact.baseline, variant: artifact.variant)
            guard recomputed == artifact.result else {
                throw ZipPackagingError.invalidArchive("差分工件无法由其输入轨迹复现")
            }
            try validateDifferentialSemanticTargets(project: project, facts: facts, analysis: ghidra,
                differentialEvidenceID: resultEvidenceID, result: recomputed,
                baseline: artifact.baseline, variant: artifact.variant)
            if artifact.schemaVersion == 1 {
                guard artifact.experimentPlan == nil, artifact.collectionContext == nil else {
                    throw ZipPackagingError.invalidArchive("旧版差分工件包含未验证的实验计划")
                }
            } else {
                guard artifact.schemaVersion != 2 || artifact.collectionContext == nil,
                      artifact.collectionContext.map(\.isValid) ?? true else {
                    throw ZipPackagingError.invalidArchive("差分采集上下文版本或字段无效")
                }
                let expectedPlan = ExperimentPlanner.plan(projectID: project.id, binarySHA256: facts.sha256,
                    baseline: artifact.baseline, variant: artifact.variant, result: recomputed,
                    sourceEvidenceIDsByRunID: artifact.sourceEvidenceIDsByRunID,
                    collectionContext: artifact.collectionContext)
                guard artifact.experimentPlan == expectedPlan,
                      resultEvidence.detail.contains("已提出 \(expectedPlan.proposals.count) 条后续实验草案") else {
                    throw ZipPackagingError.invalidArchive("差分实验计划无法由其已验证的输入轨迹重算")
                }
            }
            artifacts.append(artifact)
        }
        let artifactsByEvidenceID = Dictionary(artifacts.map { artifact -> (String, DifferentialExecutionArtifact) in
            let experimentDigest = sha256(artifact.experimentID)
            let conditionKey = "\(artifact.result.baselineConditionID)\u{1f}\(artifact.result.variantConditionID)"
            return ("execution-diff-\(experimentDigest.prefix(20))-\(sha256(conditionKey).prefix(20))", artifact)
        }, uniquingKeysWith: { first, _ in first })
        for child in artifacts {
            let traces = child.baseline + child.variant
            let carriesLineage = traces.contains {
                $0.parentProposalID != nil || $0.parentDifferentialEvidenceID != nil
            }
            guard child.schemaVersion != 4 || carriesLineage else {
                throw ZipPackagingError.invalidArchive("差分提案工件版本与父提案证据链不匹配")
            }
            guard carriesLineage else { continue }
            guard let parentID = traces.first?.parentDifferentialEvidenceID,
                  let proposalID = traces.first?.parentProposalID,
                  traces.allSatisfy({ $0.parentDifferentialEvidenceID == parentID
                      && $0.parentProposalID == proposalID }),
                  let parentEvidence = evidenceByID[parentID], parentEvidence.kind == .derived,
                  parentEvidence.provenance?.tool == "execution-differential",
                  let parent = artifactsByEvidenceID[parentID],
                  let proposal = parent.experimentPlan?.proposals.first(where: { $0.id == proposalID }),
                  proposal.sourceDifferentialEvidenceID == parentID,
                  proposal.experimentID == child.experimentID,
                  proposal.requiresRuntimeAuthorization,
                  proposal.repeatCount == child.baseline.count,
                  proposal.repeatCount == child.variant.count,
                  child.collectionContext == parent.collectionContext,
                  child.baseline.allSatisfy({ $0.conditionID == proposal.baseline.id
                      && $0.parentProposalID == proposalID
                      && $0.parentDifferentialEvidenceID == parentID
                      && $0.inputSequence == proposal.baseline.inputSequence }),
                  child.variant.allSatisfy({ $0.conditionID == proposal.variant.id
                      && $0.parentProposalID == proposalID
                      && $0.parentDifferentialEvidenceID == parentID
                      && $0.inputSequence == proposal.variant.inputSequence }) else {
                throw ZipPackagingError.invalidArchive("后续差分运行缺少可重算的父提案证据链")
            }
            if child.schemaVersion == 4 {
                let childConditionKey = "\(child.result.baselineConditionID)\u{1f}\(child.result.variantConditionID)"
                let childDifferentialEvidenceID = "execution-diff-\(sha256(child.experimentID).prefix(20))-\(sha256(childConditionKey).prefix(20))"
                let assessmentEvidenceID = DifferentialProposalAssessment.evidenceID(
                    childDifferentialEvidenceID: childDifferentialEvidenceID, proposalID: proposalID)
                guard let assessment = try? DifferentialProposalAssessment.evaluate(
                        projectID: project.id, binarySHA256: facts.sha256,
                        sourceDifferentialEvidenceID: parentID, parent: parent, proposal: proposal,
                        childExperimentID: child.experimentID, childBaseline: child.baseline,
                        childVariant: child.variant, childResult: child.result,
                        collectionContext: child.collectionContext),
                      child.proposalAssessment == assessment,
                      let assessmentEvidence = evidenceByID[assessmentEvidenceID],
                      assessment.matchesEvidenceRecord(assessmentEvidence,
                        childDifferentialEvidenceID: childDifferentialEvidenceID) else {
                    throw ZipPackagingError.invalidArchive("ZIP 中的父提案评估与运行轨迹重算或 Derived 证据不一致")
                }
            }
        }
        for intent in project.orchestrationState?.differentialProposalIntents ?? [] {
            guard let parent = artifactsByEvidenceID[intent.sourceDifferentialEvidenceID],
                  let proposal = parent.experimentPlan?.proposals.first(where: { $0.id == intent.proposalID }),
                  proposal.sourceDifferentialEvidenceID == intent.sourceDifferentialEvidenceID,
                  proposal.experimentID == intent.experimentID,
                  proposal.expectedUncertaintyReduction == intent.expectedUncertaintyReduction,
                  proposal.requiresRuntimeAuthorization else {
                throw ZipPackagingError.invalidArchive("持久化提案意图无法关联到原始差分计划")
            }
            switch intent.status {
            case .awaitingAuthorization, .collecting:
                guard intent.childDifferentialEvidenceID == nil else {
                    throw ZipPackagingError.invalidArchive("尚未完成的提案意图不能引用子结果")
                }
            case .completed:
                guard let childID = intent.childDifferentialEvidenceID,
                      let child = artifactsByEvidenceID[childID],
                      child.experimentID == proposal.experimentID,
                      (child.baseline + child.variant).allSatisfy({
                          $0.parentDifferentialEvidenceID == intent.sourceDifferentialEvidenceID
                              && $0.parentProposalID == intent.proposalID
                      }) else {
                    throw ZipPackagingError.invalidArchive("已完成提案意图与子差分轨迹来源不匹配")
                }
                if child.schemaVersion == 4 {
                    guard child.proposalAssessment?.sourceDifferentialEvidenceID
                            == intent.sourceDifferentialEvidenceID,
                          child.proposalAssessment?.proposalID == intent.proposalID else {
                        throw ZipPackagingError.invalidArchive("已完成提案意图与子工件的评估来源不匹配")
                    }
                } else if child.schemaVersion != 3 {
                    throw ZipPackagingError.invalidArchive("已完成提案意图引用了不支持提案 lineage 的旧版工件")
                }
            }
        }
        for artifact in artifacts {
            let experimentKey = sha256(artifact.experimentID)
            let conditionKey = sha256("\(artifact.result.baselineConditionID)\u{1f}\(artifact.result.variantConditionID)")
            let destination = exportRoot.appendingPathComponent(
                "dynamic-analysis/experiments/\(experimentKey)/\(conditionKey).json")
            try write(JSONEncoder.revo.encode(artifact), to: destination)
            if let plan = artifact.experimentPlan {
                try write(JSONEncoder.revo.encode(plan), to: exportRoot.appendingPathComponent(
                    "dynamic-analysis/experiments/\(experimentKey)/\(conditionKey)-proposed-next-experiments.json"))
            }
        }
        return DifferentialArchiveIndex(count: artifacts.count, artifactsByEvidenceID: artifactsByEvidenceID)
    }

    static func validateDifferentialSemanticTargets(project: StudyProject, facts: FileFacts,
                                                            analysis: GhidraResult?, differentialEvidenceID: String,
                                                            result: DifferentialResult, baseline: [ExecutionTrace],
                                                            variant: [ExecutionTrace]) throws {
        let state = project.orchestrationState
        let linkedEvidence = project.evidence.filter {
            $0.kind == .derived && $0.title == "差分目标函数已路由"
                && $0.provenance?.tool == "differential-semantic-target-router"
                && $0.provenance?.relatedEvidenceIDs.contains(differentialEvidenceID) == true
        }
        let matchingGhidra = analysis.flatMap {
            DifferentialSemanticTargetPlanner.matchingGhidraEvidence(projectID: project.id,
                facts: facts, analysis: $0, evidence: project.evidence)
        }
        guard let analysis, let ghidraEvidence = matchingGhidra else {
            guard linkedEvidence.isEmpty else {
                throw ZipPackagingError.invalidArchive("差分语义目标缺少与当前项目匹配的 Ghidra 函数证据")
            }
            return
        }

        let targets = DifferentialSemanticTargetPlanner.plan(result: result, baseline: baseline,
            variant: variant, analysis: analysis)
        let expectedByEvidenceID = Dictionary(targets.map { target in
            let evidence = DifferentialSemanticTargetPlanner.evidence(for: target, projectID: project.id,
                facts: facts, analysis: analysis, differentialEvidenceID: differentialEvidenceID,
                ghidraEvidenceID: ghidraEvidence.id, experimentID: result.experimentID)
            return (evidence.id, (target, evidence))
        }, uniquingKeysWith: { first, _ in first })
        guard linkedEvidence.count == Set(linkedEvidence.map(\.id)).count,
              linkedEvidence.allSatisfy({ record in
                  guard let expected = expectedByEvidenceID[record.id]?.1 else { return false }
                  return DifferentialSemanticTargetPlanner.matches(record, expected: expected)
              }) else {
            throw ZipPackagingError.invalidArchive("差分语义目标证据无法由差分轨迹与 Ghidra 函数重算")
        }

        let trigger = ResearchSignalKind.functionsNeedSemantics.manifestTrigger
        let routeKey = ResearchSkillID.routeKey(skill: .aiSemanticAnalysis, trigger: trigger)
        let routeAvailable = (try? SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory))?
            .availableResearchSkillRoutes.contains(routeKey) == true
        for (evidenceID, pair) in expectedByEvidenceID {
            let (target, expectedEvidence) = pair
            let signal = DifferentialSemanticTargetPlanner.signal(for: target,
                binarySHA256: facts.sha256, differentialEvidenceID: differentialEvidenceID)
            let targetRecords = project.evidence.filter { $0.id == evidenceID }
            guard targetRecords.count <= 1 else {
                throw ZipPackagingError.invalidArchive("差分语义目标证据 ID 重复")
            }
            let targetRecord = targetRecords.first
            if let targetRecord,
               !DifferentialSemanticTargetPlanner.matches(targetRecord, expected: expectedEvidence) {
                throw ZipPackagingError.invalidArchive("差分语义目标证据内容或来源不匹配")
            }

            let matchingActions = (state?.actions ?? []).filter {
                $0.evidenceID == signal.id && $0.skill == .aiSemanticAnalysis
                    && $0.manifestTrigger == trigger && $0.reason == signal.detail
                    && $0.expectedUncertaintyReduction == signal.kind.expectedUncertaintyReduction
                    && !$0.requiresRuntimeAuthorization
            }
            let otherActions = (state?.actions ?? []).filter { $0.evidenceID == signal.id }
            let observations = (state?.observations ?? []).filter { $0.id == signal.id }
            let routed = state?.routedSignalKeys.contains("\(signal.id)|\(ResearchSkillID.aiSemanticAnalysis.rawValue)") == true
            let exactObservation = observations.count == 1 && observations[0] == signal
            let exactAction = matchingActions.count == 1 && otherActions.count == 1
            let routeFootprint = targetRecord != nil || (routed && exactObservation)
                || matchingActions.contains { matching in matching.reason == signal.detail }

            if routeFootprint {
                guard targetRecord != nil, exactAction, exactObservation, routed else {
                    throw ZipPackagingError.invalidArchive("差分语义目标、调度动作、信号观察与路由键不一致")
                }
            }

            let alreadyInferred = project.evidence.contains {
                $0.kind == .inferred && $0.provenance?.binarySHA256 == facts.sha256
                    && $0.provenance?.imageRelativeOffset == target.function.imageRelativeOffset
            }
            if targetRecord == nil, !alreadyInferred, routeAvailable, let state,
               !state.isPaused, !state.isBudgetExhausted, state.actions.count < state.maximumActions {
                var simulated = try ResearchOrchestrator(restoring: state)
                let hadRouteKey = simulated.state.routedSignalKeys.contains(
                    "\(signal.id)|\(ResearchSkillID.aiSemanticAnalysis.rawValue)")
                let hadAction = simulated.state.actions.contains {
                    $0.evidenceID == signal.id && $0.skill == .aiSemanticAnalysis
                }
                simulated.route([signal])
                let newlyAdmitted = !hadRouteKey && !hadAction
                    && simulated.state.actions.contains {
                        $0.evidenceID == signal.id && $0.skill == .aiSemanticAnalysis
                            && $0.manifestTrigger == trigger && $0.reason == signal.detail
                    }
                if newlyAdmitted {
                    throw ZipPackagingError.invalidArchive("可路由的差分语义目标缺少持久化证据或调度动作")
                }
            }
        }
    }

    static func packageExecutionTraces(project: StudyProject, facts: FileFacts,
                                               projectDirectory: URL, exportRoot: URL,
                                               differentialArtifactsByEvidenceID: [String: DifferentialExecutionArtifact]) throws -> Int {
        let inputRoot = projectDirectory.appendingPathComponent("Analysis/ExecutionTraces", isDirectory: true)
        try rejectSymlinkComponents(from: projectDirectory, to: inputRoot)
        guard FileManager.default.fileExists(atPath: inputRoot.path) else { return 0 }
        guard let enumerator = FileManager.default.enumerator(at: inputRoot,
            includingPropertiesForKeys: [.isRegularFileKey]) else {
            throw ZipPackagingError.invalidArchive("无法遍历运行轨迹")
        }
        let evidenceByID = Dictionary(project.evidence.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var traces: [ExecutionTrace] = []
        for case let file as URL in enumerator where file.pathExtension.lowercased() == "json" {
            try rejectSymbolicLink(at: file)
            let values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values.isRegularFile == true, let bytes = values.fileSize,
                  bytes > 0, bytes <= ExecutionTraceArtifactIntegrity.maximumArtifactBytes else {
                throw ZipPackagingError.invalidArchive("运行轨迹工件缺失或超过 16 MiB 上限")
            }
            let data = try Data(contentsOf: file, options: [.mappedIfSafe])
            guard data.count <= ExecutionTraceArtifactIntegrity.maximumArtifactBytes else {
                throw ZipPackagingError.invalidArchive("运行轨迹读取期间超过 16 MiB 上限")
            }
            let trace = try JSONDecoder.revo.decode(ExecutionTrace.self, from: data)
            let experimentDigest = sha256(trace.experimentID)
            let runDigest = sha256(trace.runID)
            let evidenceID = "execution-run-\(experimentDigest.prefix(20))-\(runDigest.prefix(20))"
            guard let traceEvidence = evidenceByID[evidenceID] else {
                throw ZipPackagingError.invalidArchive("运行轨迹缺少对应的 Observed 证据")
            }
            do {
                _ = try ExecutionTraceArtifactIntegrity.verifyPersisted(trace: trace, evidence: traceEvidence,
                    projectID: project.id, facts: facts, projectDirectory: projectDirectory)
            } catch {
                throw ZipPackagingError.invalidArchive(
                    "运行轨迹与对应 Observed 证据不一致：\(error.localizedDescription)")
            }
            if trace.parentProposalID != nil || trace.parentDifferentialEvidenceID != nil {
                guard let parentID = trace.parentDifferentialEvidenceID,
                      let proposalID = trace.parentProposalID,
                      let parent = differentialArtifactsByEvidenceID[parentID],
                      let plan = parent.experimentPlan,
                      let proposal = plan.proposals.first(where: { $0.id == proposalID }),
                      proposal.sourceDifferentialEvidenceID == parentID,
                      proposal.experimentID == trace.experimentID,
                      proposal.requiresRuntimeAuthorization,
                      parent.collectionContext?.supportsFollowUp == true,
                      ((trace.conditionID == proposal.baseline.id
                          && trace.inputSequence == proposal.baseline.inputSequence)
                        || (trace.conditionID == proposal.variant.id
                          && trace.inputSequence == proposal.variant.inputSequence)) else {
                    throw ZipPackagingError.invalidArchive("运行轨迹的父实验提案无法从已验证差分证据重算")
                }
            }
            traces.append(trace)
        }
        for trace in traces {
            let experimentKey = sha256(trace.experimentID)
            let runKey = sha256(trace.runID)
            let destination = exportRoot.appendingPathComponent("dynamic-analysis/traces/\(experimentKey)/\(runKey).json")
            try write(JSONEncoder.revo.encode(trace), to: destination)
        }
        return traces.count
    }

}
