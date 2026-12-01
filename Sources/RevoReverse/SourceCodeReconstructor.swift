import Foundation

enum CodeViewMode: String, CaseIterable, Identifiable, Sendable {
    case pseudocode = "Ghidra 伪代码"
    case reconstructed = "候选与证据档案"
    case semantic = "语义分析"

    var id: String { rawValue }

    var language: String {
        switch self {
        case .pseudocode, .reconstructed: return "c"
        case .semantic: return "text"
        }
    }
}

/// Generates an evidence-classified function analysis dossier and structured technical summary
/// from Ghidra decompiler output and analytical engine artifacts (Engines 1-5).
///
/// Strict provenance invariants:
/// - Never upgrades `Observed`, `Derived`, or `Inferred` evidence to `Verified`.
/// - Artifacts without a matching persisted `Evidence` record are labeled `Unknown` / `Unresolved`.
/// - Artifacts whose `binarySHA256` does not match the project binary are rejected as `Unresolved`.
/// - Raw Ghidra pseudocode is always kept separate and unmodified from candidate formulas or model constraints.
/// - Encrypted Mach-O images or functions with fatal Ghidra decompiler warnings are blocked from candidate synthesis presentation.
enum SourceCodeReconstructor {

    private static func matchesProjectBinary(_ artifactSHA256: String, project: StudyProject) -> Bool {
        guard let facts = project.facts else { return false }
        if facts.format == "iOS 应用归档", let execSHA = facts.executableSHA256 {
            return artifactSHA256 == execSHA
        }
        return artifactSHA256 == facts.sha256
    }

    private static func resolvedEvidenceKind(evidenceID: String, in project: StudyProject) -> String {
        guard let record = project.evidence.first(where: { $0.id == evidenceID }) else {
            return "Unknown"
        }
        return record.kind.rawValue
    }

    private static func resolvedDifferentialEvidenceKind(experimentID: String, in project: StudyProject) -> String {
        if let record = project.evidence.first(where: { $0.provenance?.experimentID == experimentID }) {
            return record.kind.rawValue
        }
        return "Unknown"
    }

    private static func resolvedSliceEvidenceKind(_ slice: DynamicSliceArtifact, in project: StudyProject) -> String {
        if let record = project.evidence.first(where: { $0.id == slice.expectedEvidenceID }) {
            return record.kind.rawValue
        }
        if let record = project.evidence.first(where: { $0.provenance?.experimentID == slice.experimentID }) {
            return record.kind.rawValue
        }
        return "Unknown"
    }

    /// Builds a clearly separated analysis dossier combining provenance metadata, persisted
    /// analytical artifacts (classified by their real `Evidence.kind`), Ghidra's reported signature,
    /// and unmodified Ghidra pseudocode. Output is explicitly NOT original source code.
    static func reconstruct(function: GhidraFunction,
                            project: StudyProject,
                            artifacts: AnalysisArtifacts?) -> String {
        var lines: [String] = []
        let isEncrypted = project.facts?.encrypted == true
        let hasFatalWarning = GhidraQualityAssessment.hasFatalDecompilerWarning(function.pseudocode)
        let qualityBlocked = isEncrypted || hasFatalWarning

        // 1. Provenance & Scope Header
        lines.append("/**")
        lines.append(" * ============================================================================")
        lines.append(" * UNBIN FUNCTION ANALYSIS DOSSIER (PROGRAM ANALYSIS OUTPUT — NOT ORIGINAL SOURCE)")
        lines.append(" * ============================================================================")
        lines.append(" * Target Binary  : \(project.facts?.name ?? "unknown")")
        lines.append(" * Architecture   : \(project.facts?.architectures.joined(separator: ", ") ?? "unknown") (\(project.facts?.platform ?? "unknown"))")
        lines.append(" * Binary SHA-256 : \(project.facts?.sha256 ?? "unknown")")
        if let uuid = project.facts?.imageUUID {
            lines.append(" * Image UUID     : \(uuid)")
        }
        lines.append(" * Function Name  : \(function.name)")
        lines.append(" * Relative Offset: \(function.imageRelativeOffset) (Entry: \(function.entryAddress))")
        lines.append(" * Size & Thunk   : \(function.bodyBytes) bytes · \(function.thunk ? "Thunk (转发桩)" : "Standard Function")")
        lines.append(" * Decompilation  : \(function.decompilationStatus)")
        if !function.calledAddresses.isEmpty {
            lines.append(" * Static Calls   : \(function.calledAddresses.count) static target(s) (\(function.calledAddresses.prefix(4).joined(separator: ", "))\(function.calledAddresses.count > 4 ? "..." : ""))")
        }

        if isEncrypted {
            lines.append(" * Quality Gate   : [Unresolved] Mach-O cryptid=1 detected. Encrypted code bytes cannot be reliably decompiled or synthesized.")
        }
        if hasFatalWarning {
            lines.append(" * Quality Gate   : [Unresolved] Fatal Ghidra decompiler warning detected in this function; candidate synthesis/constraints suppressed.")
        }

        // Persisted Analytical Artifacts (strictly classified by real EvidenceKind)
        var matchedArtifactCount = 0
        var rejectedMismatchCount = 0
        var validCEGIS: [CEGISArtifact] = []
        var validConstraints: [ConstraintSolvingArtifact] = []
        var validDiffs: [DifferentialExecutionArtifact] = []
        var validSlices: [DynamicSliceArtifact] = []

        if let artifacts, !qualityBlocked {
            for cegis in artifacts.cegis(for: function) {
                if matchesProjectBinary(cegis.binarySHA256, project: project) {
                    validCEGIS.append(cegis)
                } else {
                    rejectedMismatchCount += 1
                }
            }
            for c in artifacts.constraints(for: function) {
                if matchesProjectBinary(c.binarySHA256, project: project) {
                    validConstraints.append(c)
                } else {
                    rejectedMismatchCount += 1
                }
            }
            for diff in artifacts.differentials(for: function) {
                if matchesProjectBinary(diff.binarySHA256, project: project) {
                    validDiffs.append(diff)
                } else {
                    rejectedMismatchCount += 1
                }
            }
            for s in artifacts.dynamicSlices(for: function) {
                if matchesProjectBinary(s.binarySHA256, project: project) {
                    validSlices.append(s)
                } else {
                    rejectedMismatchCount += 1
                }
            }

            if !validCEGIS.isEmpty || !validConstraints.isEmpty || !validDiffs.isEmpty || !validSlices.isEmpty {
                lines.append(" *")
                lines.append(" * Persisted Analytical Artifacts (by actual EvidenceKind):")
                for cegis in validCEGIS {
                    matchedArtifactCount += 1
                    let kind = resolvedEvidenceKind(evidenceID: cegis.evidenceID, in: project)
                    lines.append(" *   [\(kind)] [Engine 5 CEGIS Candidate] \(cegis.result.expression.description) (Nodes: \(cegis.result.expression.nodeCount), Finite Domain: [\(cegis.domain.lowerBound)..\(cegis.domain.upperBound)], Exhaustively Checked: \(cegis.result.exhaustivelyVerifiedInputCount), Counterexamples: \(cegis.result.counterexamples.count))")
                }
                for c in validConstraints {
                    matchedArtifactCount += 1
                    let kind = resolvedEvidenceKind(evidenceID: c.evidenceID, in: project)
                    let modelSummary = c.execution.dossierModelSummary
                    lines.append(" *   [\(kind)] [Engine 4 Z3 SMT Model] Branch \(c.branchIndex + 1) (\(c.direction.rawValue)): \(modelSummary) | Ghidra Predicate: \(c.execution.extracted.sourceCondition)")
                }
                for diff in validDiffs {
                    matchedArtifactCount += 1
                    let kind = resolvedDifferentialEvidenceKind(experimentID: diff.experimentID, in: project)
                    let adapter = diff.collectionContext?.adapter.rawValue ?? "unknown"
                    lines.append(" *   [\(kind)] [Engine 2 Differential Coverage] Adapter=\(adapter), Repeats=\(diff.result.repeatCount), Block Delta: +\(diff.result.addedBasicBlocks.count) / -\(diff.result.removedBasicBlocks.count)")
                }
                for s in validSlices {
                    matchedArtifactCount += 1
                    let kind = resolvedSliceEvidenceKind(s, in: project)
                    let criterion = s.criterionVariable ?? s.criterionEventID
                    lines.append(" *   [\(kind)] [Engine 3 Dynamic Slice] Events=\(s.result.includedEvents.count), Criterion=\(criterion)")
                }
            }
        }
        if rejectedMismatchCount > 0 {
            lines.append(" * Rejected       : \(rejectedMismatchCount) artifact(s) rejected due to binary SHA-256 mismatch [Unresolved].")
        }
        lines.append(" * Artifact Count : \(matchedArtifactCount) matching analytical artifact(s)")
        lines.append(" * Scope Notice   : Research dossier separating raw Ghidra pseudocode from bounded candidates/models. NOT original source or global equivalence proof.")
        lines.append(" * ============================================================================")
        lines.append(" */")
        lines.append("")

        if qualityBlocked {
            lines.append("/* === QUALITY GATE BLOCKED === */")
            lines.append("/* Candidate synthesis and SMT model annotations are suppressed because this binary is encrypted or Ghidra reported fatal disassembly/decompilation warnings. */")
            lines.append("")
        } else {
            // 2. Bounded CEGIS Candidate (Engine 5) — clearly separated as a finite-domain candidate
            if let cegis = validCEGIS.first {
                let kind = resolvedEvidenceKind(evidenceID: cegis.evidenceID, in: project)
                lines.append("/* === SECTION 1A: ENGINE 5 CEGIS CANDIDATE [EvidenceKind: \(kind)] === */")
                lines.append("/* Pure-function candidate ONLY. Checked over finite integer domain [\(cegis.domain.lowerBound), \(cegis.domain.upperBound)] (\(cegis.result.exhaustivelyVerifiedInputCount) inputs, \(cegis.result.counterexamples.count) counterexample(s)). */")
                lines.append("/* Does NOT prove global equivalence, ABI match, or absence of side effects. */")
                lines.append(cegis.result.sourceLikeFunction)
                lines.append("")
            }

            // 3. Z3 SMT Predicate Model Solutions (Engine 4) — clearly labeled as Ghidra-pseudocode model solutions
            if !validConstraints.isEmpty {
                lines.append("/* === SECTION 1B: ENGINE 4 Z3 SMT PREDICATE MODELS === */")
                lines.append("/* Model solutions extracted from Ghidra pseudocode predicates. Does NOT prove native reachability or ABI parameter injection. */")
                for c in validConstraints {
                    let kind = resolvedEvidenceKind(evidenceID: c.evidenceID, in: project)
                    if let sol = c.execution.solution {
                        let assigns = sol.inputs.sorted(by: { $0.key < $1.key }).map { "\($0.key) == \($0.value)" }.joined(separator: " && ")
                        let display = assigns.isEmpty ? "SAT (no free variables)" : "(\(assigns))"
                        lines.append("/* [\(kind)] Model Assignment: \(display) -> satisfies Branch \(c.branchIndex + 1) (\(c.direction.rawValue)) predicate */")
                        lines.append("/* Ghidra Predicate: \(c.execution.extracted.sourceCondition) */")
                    } else {
                        lines.append("/* [\(kind)] Finite-Domain UNSAT: no assignment in bounded domain satisfies Branch \(c.branchIndex + 1) (\(c.direction.rawValue)) predicate */")
                        lines.append("/* Ghidra Predicate: \(c.execution.extracted.sourceCondition) */")
                    }
                }
                lines.append("")
            }
        }

        // 4. Ghidra Reported Signature & Parameters (no naive space-splitting)
        lines.append("/* === SECTION 2: GHIDRA REPORTED SIGNATURE (STATIC DECOMPILER OUTPUT) === */")
        lines.append("/* Ghidra Signature: \(function.signature) */")
        if let params = function.parameters, !params.isEmpty {
            let paramDesc = params.map { "\($0.name): \($0.dataType) (\($0.bitWidth)-bit, \($0.kind.rawValue))" }.joined(separator: "; ")
            lines.append("/* Parsed Parameters: \(paramDesc) */")
        }
        lines.append("")

        // 5. Raw Unmodified Ghidra Decompiler Pseudocode
        lines.append("/* === SECTION 3: RAW GHIDRA PSEUDOCODE (UNMODIFIED) === */")
        if !function.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            lines.append(function.pseudocode)
        } else {
            lines.append("/* No decompiled pseudocode available for this function (status: \(function.decompilationStatus)) */")
        }

        return lines.joined(separator: "\n")
    }

    /// Generates a structured markdown technical analysis summary of the function.
    /// Evidence classifications strictly mirror persisted `Evidence.kind` records.
    static func semanticSummary(function: GhidraFunction,
                                project: StudyProject,
                                artifacts: AnalysisArtifacts?) -> String {
        var lines: [String] = []
        let isEncrypted = project.facts?.encrypted == true
        let hasFatalWarning = GhidraQualityAssessment.hasFatalDecompilerWarning(function.pseudocode)

        lines.append("# 函数分析报告：`\(function.name)`\n")
        lines.append("> **范围声明**：本报告汇总静态反编译特征与各分析引擎的持久化工件。反编译伪代码不是原始源码；每项结论均按其真实持久化 `EvidenceKind` 标注。\n")

        if isEncrypted || hasFatalWarning {
            lines.append("> **[Unresolved / 质量门禁触发]**：检测到加密镜像 (`cryptid=1`) 或 Ghidra 严重反编译警告，已抑制不可靠的候选公式与约束推断。\n")
        }

        lines.append("## 1. 静态边界与特征")
        lines.append("- **函数符号**：`\(function.name)`")
        lines.append("- **相对偏移**：`\(function.imageRelativeOffset)`（入口地址：`\(function.entryAddress)`）")
        lines.append("- **代码体积**：\(function.bodyBytes) 字节（\(function.thunk ? "Thunk 转发桩" : "常规函数")）")
        lines.append("- **Ghidra 状态**：\(function.decompilationStatus)")
        lines.append("- **Ghidra 报告签名**：`\(function.signature)`")
        if let params = function.parameters, !params.isEmpty {
            lines.append("- **解析参数**（\(params.count) 个）：")
            for p in params {
                lines.append("  - `\(p.name)`: `\(p.dataType)` (\(p.bitWidth) 位, \(p.kind.rawValue))")
            }
        }
        if !function.calledAddresses.isEmpty {
            lines.append("- **下游静态调用**（\(function.calledAddresses.count) 处）：\(function.calledAddresses.prefix(8).joined(separator: ", "))\(function.calledAddresses.count > 8 ? "..." : "")")
        }

        // 2. Analytical Engines Findings (strictly from persisted EvidenceKind)
        lines.append("\n## 2. 分析引擎工件与证据等级")
        if isEncrypted || hasFatalWarning {
            lines.append("> 因触发静态质量门禁，当前函数的引擎候选与约束结论已标记为 `Unresolved`。")
        } else if let artifacts {
            let cegisList = artifacts.cegis(for: function).filter { matchesProjectBinary($0.binarySHA256, project: project) }
            let constraintList = artifacts.constraints(for: function).filter { matchesProjectBinary($0.binarySHA256, project: project) }
            let diffList = artifacts.differentials(for: function).filter { matchesProjectBinary($0.binarySHA256, project: project) }
            let sliceList = artifacts.dynamicSlices(for: function).filter { matchesProjectBinary($0.binarySHA256, project: project) }

            if cegisList.isEmpty && constraintList.isEmpty && diffList.isEmpty && sliceList.isEmpty {
                lines.append("> 暂无匹配当前二进制哈希的分析引擎工件。")
            } else {
                if let cegis = cegisList.first {
                    let kind = resolvedEvidenceKind(evidenceID: cegis.evidenceID, in: project)
                    lines.append("### Engine 5: Bounded CEGIS 候选合成 [\(kind)]")
                    lines.append("- **证据 ID**：`\(cegis.evidenceID)`（持久化等级：`\(kind)`）")
                    lines.append("- **候选公式**：`\(cegis.result.expression.description)`（纯函数假设，AST 节点：\(cegis.result.expression.nodeCount)）")
                    lines.append("- **候选代码表示**：`\(cegis.result.sourceLikeFunction)`")
                    lines.append("- **声明有限域**：`[\(cegis.domain.lowerBound), \(cegis.domain.upperBound)]`（穷举检查 \(cegis.result.exhaustivelyVerifiedInputCount) 个输入，反例迭代 \(cegis.result.counterexamples.count) 次）")
                    lines.append("- **边界说明**：仅在域 `\(cegis.domain.lowerBound)...\(cegis.domain.upperBound)` 内候选等价，不代表全域等价或恢复原始源码。")
                }

                if !constraintList.isEmpty {
                    lines.append("### Engine 4: Z3 SMT 谓词模型求解")
                    for c in constraintList {
                        let kind = resolvedEvidenceKind(evidenceID: c.evidenceID, in: project)
                        if let sol = c.execution.solution {
                            let assigns = sol.inputs.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }.joined(separator: ", ")
                            let satVal = assigns.isEmpty ? "SAT（无自由变量）" : assigns
                            lines.append("- **分支 \(c.branchIndex + 1)**（\(c.direction.rawValue)）[\(kind)]：模型解 `\(satVal)`（证据 ID：`\(c.evidenceID)`）")
                            lines.append("  - Ghidra 提取谓词：`\(c.execution.extracted.sourceCondition)`")
                            lines.append("  - 边界说明：基于 Ghidra 伪代码提取的模型解，不证明原生可执行路径可达性。")
                        } else {
                            lines.append("- **分支 \(c.branchIndex + 1)**（\(c.direction.rawValue)）[\(kind)]：求解结果 `有限域 UNSAT（在给定有界域内无解）`（证据 ID：`\(c.evidenceID)`）")
                            lines.append("  - Ghidra 提取谓词：`\(c.execution.extracted.sourceCondition)`")
                            lines.append("  - 边界说明：基于 Ghidra 伪代码提取并在给定有界域内判定无解，不证明原生可执行路径不可达。")
                        }
                    }
                }

                if let diff = diffList.first {
                    let kind = resolvedDifferentialEvidenceKind(experimentID: diff.experimentID, in: project)
                    let adapterName = diff.collectionContext?.adapter.rawValue ?? "unknown"
                    lines.append("### Engine 2: 差分执行覆盖分流 [\(kind)]")
                    lines.append("- **实验 ID**：`\(diff.experimentID)`（持久化等级：`\(kind)`）")
                    lines.append("- **基本块覆盖差异**：新增 +\(diff.result.addedBasicBlocks.count) / 减少 -\(diff.result.removedBasicBlocks.count)")
                    lines.append("- **采集配置**：适配器 `\(adapterName)`，重复采样 \(diff.result.repeatCount) 次")
                    lines.append("- **边界说明**：仅表示路径覆盖差异，不代表语义等价。")
                }

                if let slice = sliceList.first {
                    let kind = resolvedSliceEvidenceKind(slice, in: project)
                    let criterion = slice.criterionVariable ?? slice.criterionEventID
                    lines.append("### Engine 3: 动态反向切片 [\(kind)]")
                    lines.append("- **实验 ID**：`\(slice.experimentID)`（持久化等级：`\(kind)`）")
                    lines.append("- **切片准则**：`\(criterion)`")
                    lines.append("- **包含事件数**：\(slice.result.includedEvents.count) 条")
                    lines.append("- **边界说明**：仅反映该次记录执行中的事件依赖，不代表全程序数据流。")
                }
            }
        } else {
            lines.append("> 分析工件缓存不可用。")
        }

        // 3. AI Hypotheses & Uncertainty
        lines.append("\n## 3. 关联科学研究假设 (Engine 6)")
        let relevantHypotheses = (project.orchestrationState?.autonomousPlan?.hypotheses ?? []).filter { h in
            h.targetSymbol == function.name || h.targetOffset == function.imageRelativeOffset
        }
        if relevantHypotheses.isEmpty {
            lines.append("- 该函数当前未绑定专属科学假设；属于全局控制流分析范围。")
        } else {
            for h in relevantHypotheses {
                lines.append("- [\(h.status.title) · \(Int(h.confidence * 100))%] **\(h.category.title)**：\(h.statement)")
                lines.append("  - 消除不确定性目标：\(h.uncertaintyStatement)")
            }
        }

        return lines.joined(separator: "\n")
    }
}
