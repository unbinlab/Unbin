import Foundation

extension ZipPackagingSkill {
    static func startHere(project: StudyProject, facts: FileFacts, functionCount: Int?,
                                  dynamicSliceCount: Int, differentialCount: Int,
                                  executionTraceCount: Int, cegisCount: Int, activeModelCount: Int,
                                  reconstructedCount: Int = 0) -> String {
        let functions = functionCount.map { "\($0) 个函数记录" } ?? "未运行 Ghidra"
        let evidenceItems = project.evidence.map {
            "<li><b>\(html($0.kind.rawValue))</b> — \(html($0.title))<br><span>\(html($0.detail))</span></li>"
        }.joined()
        let dependencies = facts.dependencies.prefix(60).map { "<li><code>\(html($0))</code></li>" }.joined()
        let pseudoNote = functionCount == nil ? "未生成反编译伪代码。" : "Ghidra 伪代码是工具重建结果，不是原始源码。"
        let dynamicFacts = [
            executionTraceCount > 0 ? "保存了 \(executionTraceCount) 条与 Observed 证据关联的外部运行轨迹" : nil,
            differentialCount > 0 ? "已比较 \(differentialCount) 组外部提供且逐运行关联观察证据的重复轨迹（见 reports/differential-executions.md）" : nil,
            dynamicSliceCount > 0 ? "已分析 \(dynamicSliceCount) 份与 Observed 证据关联的动态切片（见 reports/dynamic-slices.md）" : nil,
            activeModelCount > 0 ? "已保存 \(activeModelCount) 份基于 Oracle 查询的有限深度状态模型（见 reports/state-models.md）" : nil
        ].compactMap { $0 }.joined(separator: "；")
        let executionNote = cegisCount > 0
            ? "CEGIS 在明确授权后运行了参考程序，ZIP 导出不会重跑。"
            : (activeModelCount > 0 ? "状态模型记录了对 Oracle 的查询；ZIP 导出不会重新运行目标。" : "未在操作系统中原生启动导入的应用；如有 P-code 结果，它来自 Ghidra 函数级模拟执行。")
        let dynamicNote = dynamicFacts.isEmpty
            ? "未提供运行时轨迹；\(executionNote)"
            : "\(dynamicFacts)。\(executionNote) 未采集导入应用覆盖；差分与切片结果不构成全程序行为证明。"
        let cegisNote = cegisCount > 0 ? "已导出 \(cegisCount) 个 CEGIS 候选（见 reports/synthesized-functions.md）；仅覆盖各自记录的有限整数域。" : ""
        let reconstructedNote = reconstructedCount > 0 ? "已导出 \(reconstructedCount) 份按真实证据等级分类的函数分析档案与技术报告（见 analysis-dossiers/functions/ 与 reports/functions/）；分析档案不是原始源码。" : ""
        let reconstructedSection: String
        if reconstructedCount > 0 {
            reconstructedSection = """
            <h2>函数分析档案与报告（程序分析输出，非原始源码）</h2>
            <ul>
              <li><a href="analysis-dossiers/README.md">分析档案说明与验证边界 (analysis-dossiers/README.md)</a></li>
              <li><a href="analysis-dossiers/functions/">函数分析档案目录 (\(reconstructedCount) 份)</a> — 严格拆分原始 Ghidra 伪代码、有限域 CEGIS 候选、Z3 谓词模型解与真实 EvidenceKind 标签。</li>
              <li><a href="reports/functions/">函数技术报告 (\(reconstructedCount) 份)</a> — 结合静态特征、持久化证据等级与 Engine 6 研究假设的结构化 Markdown 报告。</li>
              <li><a href="source-like/functions/">Ghidra 原始反编译伪代码 (source-like/functions/)</a></li>
            </ul>
            """
        } else {
            reconstructedSection = ""
        }
        let planHtml: String
        if let plan = project.orchestrationState?.autonomousPlan {
            let hypothesesList = plan.hypotheses.prefix(12).map { h in
                "<li><b>[\(html(h.status.title))]</b> <code>\(html(h.category.title))</code> — \(html(h.statement))</li>"
            }.joined()
            planHtml = "<h2>自主研究计划与假设</h2><p><b>目标：</b>\(html(plan.goal.title)) · 进度：\(plan.completedStepsCount)/\(plan.steps.count) 步（详情见 <a href=\"reports/autonomous-research-plan.md\">reports/autonomous-research-plan.md</a>）</p><ul>\(hypothesesList)</ul>"
        } else {
            planHtml = ""
        }
        let followup = cegisCount > 0
            ? "CEGIS 仅验证所声明的有限输入域；全程序运行覆盖与语义等价仍未完成。ZIP 不包含原始应用二进制。所有结论与来源见 evidence.json 和 evidence/provenance.json。"
            : "动态切片基于所提供单次轨迹；运行覆盖与行为等价验证尚未完成。ZIP 不包含原始应用二进制。所有结论与来源见 evidence.json 和 evidence/provenance.json。"
        return """
        <!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>\(html(project.name)) · unbin</title><style>body{margin:0;background:#f8f8f6;color:#191919;font:16px -apple-system,BlinkMacSystemFont,sans-serif;line-height:1.65}main{max-width:820px;margin:72px auto;padding:0 28px}h1{font-size:34px;font-weight:600;letter-spacing:-.03em}h2{font-size:18px;margin-top:36px}p,li{color:#555}code{font:13px ui-monospace,monospace}li{margin:10px 0}header{border-bottom:1px solid #e8e8e5;padding-bottom:28px}.status{color:#176b64;font-size:13px;letter-spacing:.08em;text-transform:uppercase}</style><main><header><div class="status">UNBIN · \(html(project.state.rawValue))</div><h1>\(html(project.name))</h1><p>源码式研究成果 · 版本 1</p></header><h2>研究范围</h2><p>\(html(facts.format)) · \(html(facts.platform)) · \(html(facts.architectures.joined(separator: ", ")))</p><p>\(html(functions))。\(html(pseudoNote))\(html(dynamicNote)) \(html(cegisNote))\(html(reconstructedNote))</p><h2>依赖（\(facts.dependencies.count)）</h2><ul>\(dependencies)</ul><h2>证据与状态</h2><ul>\(evidenceItems)</ul>\(reconstructedSection)\(planHtml)<h2>后续限制</h2><p>\(html(followup))</p></main></html>
        """
    }

    static func summary(project: StudyProject, facts: FileFacts, ghidra: GhidraResult?, reconstructedCount: Int = 0) -> String {
        var text = """
        # \(project.name) — 研究摘要

        - 状态：\(project.state.rawValue)
        - 深度：\(project.depth.rawValue)
        - 已完成阶段：\(project.completedStages.joined(separator: "、"))
        - 架构：\(facts.architectures.joined(separator: ", "))
        - 依赖 / 符号 / Objective-C 类：\(facts.dependencies.count) / \(facts.symbols.count) / \(facts.objectiveCClasses.count)
        - Ghidra 函数：\(ghidra?.functions.count.description ?? "未运行")
        - 证据：Observed \(count(.observed, project.evidence)) / Derived \(count(.derived, project.evidence)) / Inferred \(count(.inferred, project.evidence)) / Verified \(count(.verified, project.evidence)) / Unresolved \(count(.unresolved, project.evidence))
        """
        if reconstructedCount > 0 {
            text += "\n- 函数分析档案与技术报告：\(reconstructedCount) 份（见 analysis-dossiers/functions/ 与 reports/functions/；程序分析输出，非原始源码）"
        }
        text += """


        本成果包含本地静态分析、明确记录的证据，以及可能经过授权的有限域参考程序验证。伪代码与 AI 解释均不等同于原始源码。
        """
        if let plan = project.orchestrationState?.autonomousPlan {
            text += "\n\n" + AutonomousResearchPlanner.formatPlanningContext(plan: plan, facts: facts)
        }
        return text
    }

    static func architecture(project: StudyProject, facts: FileFacts, dynamicSliceCount: Int = 0, differentialCount: Int = 0, constraintCandidateCount: Int = 0, cegisCount: Int, activeModelCount: Int, reconstructedCount: Int = 0) -> String {
        var lines = [
            "# Binary architecture",
            "",
            "- File: `\(facts.name)`",
            "- Format: \(facts.format)",
            "- Platform: \(facts.platform)",
            "- Architectures: \(facts.architectures.joined(separator: ", "))",
            "- Bundle ID: \(facts.bundleIdentifier ?? "not present")",
            "- Image UUID: \(facts.imageUUID ?? "not present")",
            "- Entry file offset: \(facts.entryFileOffset.map { String(format: "0x%llX", $0) } ?? "not present")",
            "- Dependencies: \(facts.dependencies.count)",
            "- Objective-C classes / selectors: \(facts.objectiveCClasses.count) / \(facts.objectiveCSelectors.count)"
        ]
        if dynamicSliceCount > 0 {
            lines.append("- Dynamic Slices: \(dynamicSliceCount) dynamic backward trace slice(s) recorded in causal-analysis/dynamic-slices/ (details in reports/dynamic-slices.md).")
        }
        if differentialCount > 0 {
            lines.append("- Differential Executions: \(differentialCount) differential execution experiment(s) recorded in differential-analysis/ (details in reports/differential-executions.md).")
        }
        if constraintCandidateCount > 0 {
            lines.append("- Path Constraints: \(constraintCandidateCount) bounded path constraint candidate(s) solved via Z3 SMT-LIB and recorded in causal-analysis/path-constraints/ (details in reports/path-constraints.md).")
        }
        if cegisCount > 0 {
            lines.append("- Synthesized Functions: \(cegisCount) inductively synthesized function(s) via CEGIS and recorded in causal-analysis/synthesized-functions/ (details in reports/synthesized-functions.md).")
        }
        if reconstructedCount > 0 {
            lines.append("- Analysis Dossiers: \(reconstructedCount) evidence-classified function dossier(s) in analysis-dossiers/functions/ and \(reconstructedCount) technical report(s) in reports/functions/ (details in analysis-dossiers/README.md; NOT original source).")
        }
        if let plan = project.orchestrationState?.autonomousPlan {
            lines.append("- Autonomous Research Plan: \(plan.steps.count) plan step(s) with \(plan.hypotheses.count) hypothesis/hypotheses (details in reports/autonomous-research-plan.md).")
        }
        lines.append("")
        let executionNote = cegisCount > 0
            ? "CEGIS 已在明确授权后将此 macOS Mach-O 用作命令行参考程序；未采集动态覆盖，CLI 到所选函数地址的映射仍未验证。"
            : (activeModelCount > 0
                ? "状态学习保存了 Oracle 查询记录与状态模型；具体执行条件见证据与 reports/state-models.md。"
                : "unbin did not launch the imported target.")
        lines.append("\(executionNote) File SHA-256: `\(facts.sha256)`.\n")
        return lines.joined(separator: "\n")
    }

    static func limitations(project: StudyProject, facts: FileFacts, ghidra: GhidraResult?,
                                    dynamicSliceCount: Int, differentialCount: Int,
                                    executionTraceCount: Int, constraintCandidateCount: Int,
                                    cegisCount: Int, activeModelCount: Int,
                                    reconstructedCount: Int = 0) -> String {
        var lines = ["# Limitations", "", "- The original application binary is not included."]
        if facts.encrypted == true {
            let warningCount = ghidra.map(GhidraQualityAssessment.fatalWarningFunctionCount) ?? 0
            lines.append("- Intake detected Mach-O `cryptid=1`. Code bytes inside encrypted ranges may not represent original instructions. The app did not decrypt the image. Ghidra output contains severe instruction/control-flow warnings in \(warningCount) function(s); existing AI `Inferred` records remain unverified and may reflect unreliable pseudocode. Semantic AI requests and Ghidra-derived branch constraints are blocked for this project.")
        }
        if cegisCount > 0 {
            lines.append("- CEGIS ran the inspected macOS command-line reference after per-run authorization. It checked only the declared finite domain; it did not collect dynamic coverage or establish that the CLI adapter called the selected Ghidra function. ZIP export does not run it again.")
        } else if activeModelCount == 0 {
            lines.append("- unbin did not natively launch the imported application. Runtime findings may analyze externally supplied traces or bounded Ghidra P-code emulation; inspect provenance for each result.")
        }
        if activeModelCount > 0 { lines.append("- \(activeModelCount) state model(s) record Oracle queries and bounded-depth equivalence only. Consult evidence for execution conditions; export does not rerun the Oracle.") }
        if dynamicSliceCount == 0 { lines.append("- No runtime dependency trace was available for dynamic slicing.") }
        if differentialCount == 0 { lines.append("- No repeated execution trace pair was available for differential analysis.") }
        if executionTraceCount == 0 { lines.append("- No externally collected execution trace was provided.") }
        if constraintCandidateCount > 0 { lines.append("- \(constraintCandidateCount) bounded path constraint candidate(s) were derived from Ghidra pseudocode. The exported candidates are not target-execution Verified and are limited to their recorded UInt64 domains.") }
        if cegisCount > 0 { lines.append("- \(cegisCount) CEGIS candidate(s) were compared with a command-line reference over a finite integer domain. This does not establish global equivalence or prove that the CLI adapter maps to the recovered function address.") }
        if reconstructedCount > 0 {
            lines.append("- Analysis dossiers in analysis-dossiers/functions/ strictly separate raw Ghidra pseudocode from Engine 5 CEGIS finite-domain candidates and Engine 4 Z3 SMT predicate models, labeled by persisted EvidenceKind. They are program analysis research records, not original source or global equivalence proofs.")
        }
        if ghidra != nil { lines.append("- Ghidra pseudocode is generated reconstruction output, not original source or a behavior-equivalence proof.") }
        else { lines.append("- Ghidra was not run; no decompilation is included.") }
        if project.evidence.contains(where: { $0.kind == .inferred }) {
            lines.append("- Inferred evidence has not been upgraded to Verified; inspect its provenance and supporting records.")
        }
        if !project.evidence.contains(where: { $0.kind == .verified }) {
            lines.append("- No Verified findings were recorded.")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func statusReport(project: StudyProject, ghidra: GhidraResult?,
                                     dynamicSliceCount: Int, differentialCount: Int,
                                     executionTraceCount: Int, constraintCandidateCount: Int,
                                     cegisCount: Int, activeModelCount: Int) throws -> Data {
        let externalTraceCount = dynamicSliceCount + differentialCount + executionTraceCount
        let value = AnalysisStatusReport(
            staticAnalysis: AnalysisStatusEntry(
                status: ghidra == nil ? "NOT_RUN" : "COMPLETED",
                detail: ghidra == nil ? "Ghidra output was not present in this project." : "Ghidra analysis output is included."),
            dynamicAnalysis: AnalysisStatusEntry(
                status: externalTraceCount > 0 ? "TRACE_ANALYZED" : (activeModelCount > 0 ? "STATE_MODEL_RECORDED" : "NOT_RUN"),
                detail: externalTraceCount > 0
                                    ? "Stored \(executionTraceCount) externally supplied run trace(s), analyzed \(differentialCount) differential experiment(s), and \(dynamicSliceCount) evidence-linked trace slice(s), including bounded P-code emulation where provenance says so. Any CEGIS execution is reported separately."
                                    : (activeModelCount > 0 ? "Recorded bounded Oracle-based state learning; no runtime coverage trace was collected." : "No runtime trace was supplied and no dynamic coverage was collected. Any CEGIS execution is reported separately.")),
            stateLearning: AnalysisStatusEntry(status: activeModelCount > 0 ? "BOUNDED_MODEL_RECORDED" : "NOT_RUN",
                detail: activeModelCount > 0 ? "Exported \(activeModelCount) evidence-linked state model(s); each is limited to its recorded bounded equivalence depth. Export did not rerun the Oracle." : "No active-learning state model was recorded."),
            coverage: AnalysisStatusEntry(status: "NOT_RUN", detail: "No imported-app runtime coverage was collected."),
            constraintSolving: AnalysisStatusEntry(
                status: constraintCandidateCount > 0 ? "BOUNDED_CANDIDATES_UNVERIFIED" : "NOT_RUN",
                detail: constraintCandidateCount > 0
                    ? "Exported \(constraintCandidateCount) Ghidra-derived bounded candidate(s); target behavior remains unverified in this project."
                    : "No Ghidra-derived bounded path constraint candidate was generated."),
            cegis: AnalysisStatusEntry(
                status: cegisCount > 0 ? "FINITE_DOMAIN_VERIFIED" : "NOT_RUN",
                detail: cegisCount > 0
                    ? "Exported \(cegisCount) CEGIS candidate(s) with persisted reference outputs; verification is limited to each declared finite domain. The reference executable was not re-run during export."
                    : "No CEGIS finite-domain candidate was generated."),
            semanticAnalysis: AnalysisStatusEntry(
                status: project.evidence.contains(where: { $0.kind == .inferred }) ? "INFERRED_PRESENT" : "NOT_RUN",
                detail: "AI-produced claims, if present, remain Inferred evidence."))
        return try JSONEncoder.revo.encode(value)
    }

    static func stateModelsReport(artifacts: [ActiveAutomataArtifact]) -> String {
        var text = """
        # 状态模型与主动自动机学习报告

        本报告由主动自动机学习引擎（Engine 1: Active Automata Learning）生成，基于有界深度 Oracle 交互与反例引导优化重建。

        > **证据与可信边界说明**：
        > - 状态模型根据 Oracle 交互与有界等价性验证重建，记录于 `Derived` 证据中。
        > - 状态转移在已声明的有限字母表内有效，不代表目标程序在任意输入下的完整行为。
        > - ZIP 导出成果包含已有模型工件，未在打包期间重新调用目标或 Oracle。

        ## 状态模型概要
        - 模型总数：\(artifacts.count)

        """

        for (index, artifact) in artifacts.enumerated() {
            let model = artifact.result.model
            text += """
            ### 模型 \(index + 1) — 实验 \(artifact.experimentID)

            - **实验摘要**：`\(artifact.experimentDigest)`
            - **字母表**：`\(artifact.alphabet.joined(separator: ", "))`
            - **状态数**：\(model.stateCount)
            - **初始状态**：`\(model.initialState)`
            - **转移数**：\(model.transitions.count)
            - **查询统计**：会员查询 \(model.membershipQueries) 次，反例迭代 \(model.counterexamples) 次，有界等价深度 \(model.boundedEquivalentThroughDepth)
            - **关联证据**：
              - 观察依据 (Observed)：`\(artifact.observedEvidenceID)`
              - 推导模型 (Derived)：`\(artifact.derivedEvidenceID)`

            #### Mermaid 状态图
            ```mermaid
            \(model.toMermaid())
            ```

            #### 状态转移明细
            | 起始状态 | 输入符号 | 输出符号 | 目标状态 |
            | :--- | :--- | :--- | :--- |
            """
            for transition in model.transitions {
                text += "\n| `\(transition.fromState)` | `\(transition.input)` | `\(transition.output)` | `\(transition.toState)` |"
            }
            text += "\n\n"
        }
        return text
    }

    static func dynamicSlicesReport(artifacts: [DynamicSliceArtifact]) -> String {
        var text = """
        # 动态切片与因果依赖分析报告

        本报告由动态切片引擎（Engine 3: Dynamic Slicing）生成，基于具体执行记录（Ghidra P-code 模拟轨迹或 Frida 原生指令轨迹）进行确定性后向切片，精确定位与切片准则（Criterion）直接相关的数据与控制因果链。

        > **证据与可信边界说明**：
        > - 动态切片工件记录于 `Derived` 证据中，仅忠实反映该次具体执行中观察到的事件与依赖。
        > - 切片仅包含导致准则事件发生的必要前序依赖子图，不代表其他未触发分支或目标程序全貌。
        > - ZIP 导出工件完整保存在 `causal-analysis/dynamic-slices/` 中，导出过程不会重新执行目标。

        ## 动态切片概要
        - 切片总数：\(artifacts.count)

        | 编号 | 实验 ID | 切片准则事件 | 准则变量 | 纳入事件数 | 原始事件数 (精简率) | 数据依赖边 | 控制依赖边 | 轨迹类型 |
        | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |

        """

        for (index, artifact) in artifacts.enumerated() {
            let traceType: String
            if artifact.nativeTrace != nil {
                traceType = "Frida 原生指令轨迹"
            } else if artifact.runtimeTrace != nil {
                traceType = "Ghidra P-code 轨迹"
            } else {
                traceType = "具体执行轨迹"
            }
            let critVar = artifact.criterionVariable ?? "(全变量)"
            let reduction = artifact.inputEvents.isEmpty
                ? "0.0%"
                : String(format: "%.1f%%", Double(artifact.result.includedEvents.count) / Double(artifact.inputEvents.count) * 100)
            text += "| \(index + 1) | `\(artifact.experimentID.prefix(16))` | `\(artifact.criterionEventID)` | `\(critVar)` | \(artifact.result.includedEvents.count) | \(artifact.inputEvents.count) (\(reduction)) | \(artifact.result.dataDependencyCount) | \(artifact.result.controlDependencyCount) | \(traceType) |\n"
        }

        for (index, artifact) in artifacts.enumerated() {
            let traceType: String
            if artifact.nativeTrace != nil {
                traceType = "Frida 原生指令轨迹"
            } else if artifact.runtimeTrace != nil {
                traceType = "Ghidra P-code 模拟轨迹"
            } else {
                traceType = "具体执行轨迹"
            }
            let critVar = artifact.criterionVariable ?? "(未限定变量)"
            text += """

            ### 切片 \(index + 1) — 实验 \(artifact.experimentID)

            - **轨迹类型**：\(traceType)
            - **来源证据**：`\(artifact.sourceEvidenceID)`
            - **期望证据 ID**：`\(artifact.expectedEvidenceID)`
            - **切片准则事件**：`\(artifact.criterionEventID)`
            - **切片准则变量**：`\(critVar)`
            - **事件精简**：从 \(artifact.inputEvents.count) 个原始事件中精简至 \(artifact.result.includedEvents.count) 个因果关联事件
            - **依赖统计**：数据依赖 \(artifact.result.dataDependencyCount) 条，控制依赖 \(artifact.result.controlDependencyCount) 条

            #### Mermaid 因果依赖流图
            ```mermaid
            \(artifact.result.toMermaid())
            ```

            #### 纳入事件明细
            | 序号 | 轨迹时序 | 镜像偏移 | 函数 | 读取变量 | 写入变量 | 准则 |
            | :--- | :--- | :--- | :--- | :--- | :--- | :--- |

            """
            for (eIdx, event) in artifact.result.includedEvents.enumerated() {
                let isCrit = event.id == artifact.criterionEventID ? "🎯 准则" : "-"
                let reads = event.reads.isEmpty ? "-" : "`" + event.reads.joined(separator: ", ") + "`"
                let writes = event.writes.isEmpty ? "-" : "`" + event.writes.joined(separator: ", ") + "`"
                let fn = event.functionID.isEmpty ? "-" : "`\(event.functionID)`"
                let offset = event.imageRelativeOffset.isEmpty ? "-" : "`\(event.imageRelativeOffset)`"
                text += "| \(eIdx + 1) | #\(event.sequence) | \(offset) | \(fn) | \(reads) | \(writes) | \(isCrit) |\n"
            }
        }

        return text + "\n"
    }

    static func differentialExecutionsReport(artifacts: [DifferentialExecutionArtifact]) -> String {
        var text = """
        # 差分执行与控制流分流分析报告

        本报告由差分执行引擎（Engine 2: Differential Execution）生成，基于基线条件与变体条件下的多次重复执行轨迹进行严格的交集对齐（Intersection）分析，自动过滤运行间的不稳定抖动与非确定性噪声，精确提取与输入条件变化直接因果相关的函数调用和控制流基本块差异。

        > **证据与可信边界说明**：
        > - 差分分析结果记录于 `Derived` 证据中，仅包含在多次重复运行中均稳定出现的事件集合。
        > - 非确定性事件（系统时钟、随机数生成器、线程调度抖动）已被严格排除。
        > - 差分分析仅证明在已测试的输入对比下控制流发生分支分流，不构成任意输入下的全局等价证明。
        > - 导出成果完整保存在 `dynamic-analysis/experiments/` 与 `differential-analysis/` 中，ZIP 打包过程不重新执行目标。

        ## 差分实验概要
        - 实验总数：\(artifacts.count)

        | 编号 | 实验 ID | 基线条件 | 变体条件 | 重复次数 | 新增函数数 | 新增基本块数 | 减少基本块数 | 排除噪声数 | 采集适配器 |
        | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |

        """

        let sortedArtifacts = artifacts.sorted { $0.experimentID < $1.experimentID }

        for (index, artifact) in sortedArtifacts.enumerated() {
            let res = artifact.result
            let noiseCount = res.unstableEventKeys.count + res.ignoredNondeterministicEventKeys.count
            let adapter = artifact.collectionContext?.adapter.rawValue ?? "外部提供"
            text += "| \(index + 1) | `\(artifact.experimentID.prefix(16))` | `\(res.baselineConditionID)` | `\(res.variantConditionID)` | \(res.repeatCount) | \(res.addedFunctions.count) | \(res.addedBasicBlocks.count) | \(res.removedBasicBlocks.count) | \(noiseCount) | `\(adapter)` |\n"
        }

        for (index, artifact) in sortedArtifacts.enumerated() {
            let res = artifact.result
            let baseInputs = artifact.baseline.first?.inputSequence.joined(separator: ", ") ?? "(无参数)"
            let varInputs = artifact.variant.first?.inputSequence.joined(separator: ", ") ?? "(无参数)"
            let adapterText = artifact.collectionContext.map { ctx in
                "\(ctx.adapter.rawValue)\(ctx.symbol.map { " (目标: \($0))" } ?? "")"
            } ?? "外部提供轨迹"

            text += """

            ### 差分实验 \(index + 1) — 实验 \(artifact.experimentID)

            - **采集适配器**：\(adapterText)
            - **基线条件**：`\(res.baselineConditionID)`（输入参数：`[\(baseInputs)]`，重复 \(res.baselineRunIDs.count) 次）
            - **变体条件**：`\(res.variantConditionID)`（输入参数：`[\(varInputs)]`，重复 \(res.variantRunIDs.count) 次）
            - **稳定事件对比**：基线稳定事件 \(res.baselineStableEvents.count) 个，变体稳定事件 \(res.variantStableEvents.count) 个
            - **控制流分流差异**：
              - ➕ 新增函数：\(res.addedFunctions.count) 个
              - ➕ 新增基本块：\(res.addedBasicBlocks.count) 个
              - ➖ 减少函数：\(res.removedFunctions.count) 个
              - ➖ 减少基本块：\(res.removedBasicBlocks.count) 个
            - **噪声过滤**：排除不稳定抖动事件 \(res.unstableEventKeys.count) 个，忽略非确定性事件 \(res.ignoredNondeterministicEventKeys.count) 个

            #### Mermaid 分支分流流图
            ```mermaid
            \(res.toMermaid())
            ```

            """

            if !res.addedFunctions.isEmpty || !res.addedBasicBlocks.isEmpty {
                text += """
                #### 变体新增执行分支明细
                | 类型 | 标识符 / 镜像偏移 |
                | :--- | :--- |

                """
                for fn in res.addedFunctions {
                    text += "| ➕ 函数 | `\(fn)` |\n"
                }
                for bb in res.addedBasicBlocks {
                    text += "| ➕ 基本块 | `\(bb)` |\n"
                }
                text += "\n"
            }

            if !res.removedFunctions.isEmpty || !res.removedBasicBlocks.isEmpty {
                text += """
                #### 变体未触及（基线特有）分支明细
                | 类型 | 标识符 / 镜像偏移 |
                | :--- | :--- |

                """
                for fn in res.removedFunctions {
                    text += "| ➖ 函数 | `\(fn)` |\n"
                }
                for bb in res.removedBasicBlocks {
                    text += "| ➖ 基本块 | `\(bb)` |\n"
                }
                text += "\n"
            }

            if let assessment = artifact.proposalAssessment {
                text += """
                #### 提案假说验证评估 (Proposal Assessment)
                - **提案 ID**：`\(assessment.proposalID)`
                - **假说类型**：`\(assessment.kind.rawValue)`
                - **预期不确定性降低**：\(assessment.expectedUncertaintyReduction)
                - **验证结论**：`\(assessment.outcome.rawValue)`
                - **评估摘要**：\(assessment.summary)

                """
            }
        }

        return text + "\n"
    }

    static func pathConstraintsReport(artifacts: [ConstraintSolvingArtifact]) -> String {
        var text = """
        # 符号执行与分支路径约束求解报告

        本报告由约束求解引擎（Engine 4: Constraint Solving）生成，基于 Ghidra 反编译伪代码条件提取 QF_BV 形式的位向量（Bit-Vector）约束，并通过 Z3 SMT 求解器在有界整型域内求解满足该分支走向的输入赋值。

        > **证据与可信边界说明**：
        > - 路径约束由 Ghidra 伪代码提取并经 Z3 求解，记录于 `Derived` 证据中。
        > - 求解模型给出了在声明的有限位宽（8/16/32/64-bit）与整型域内满足分支条件的具体解。
        > - 约束求解属于静态符号推导，不代表目标程序在真实运行环境下的完整行为，候选赋值仍需经由动态验证或 CEGIS 进一步印证。
        > - ZIP 导出工件保存在 `causal-analysis/path-constraints/` 中。

        ## 路径约束概要
        - 候选总数：\(artifacts.count)

        | 编号 | 函数名 | 镜像偏移 | 分支序号 | 目标走向 | 约束条件 | 求解结果 | 满足赋值 | 求解器方法 |
        | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |

        """

        let sorted = artifacts.sorted {
            if $0.function.imageRelativeOffset != $1.function.imageRelativeOffset {
                return $0.function.imageRelativeOffset < $1.function.imageRelativeOffset
            }
            return $0.branchIndex < $1.branchIndex
        }

        for (index, artifact) in sorted.enumerated() {
            let fn = artifact.function.name
            let offset = artifact.function.imageRelativeOffset
            let branch = artifact.branchIndex
            let dir = artifact.direction == .conditionTrue ? "True" : "False"
            let cond = artifact.execution.extracted.sourceCondition.replacingOccurrences(of: "\"", with: "'")
            let sat = artifact.execution.solution != nil ? "✔ SAT" : "❌ UNSAT"
            let assignment: String
            if let sol = artifact.execution.solution {
                assignment = sol.inputs.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: ", ")
            } else {
                assignment = "-"
            }
            let method = artifact.execution.solverMetadata?.method ?? "z3-smtlib2"
            text += "| \(index + 1) | `\(fn)` | `\(offset)` | #\(branch) | \(dir) | `\(cond)` | \(sat) | `\(assignment)` | `\(method)` |\n"
        }

        for (index, artifact) in sorted.enumerated() {
            let fn = artifact.function.name
            let offset = artifact.function.imageRelativeOffset
            let branch = artifact.branchIndex
            let dir = artifact.direction == .conditionTrue ? "True 分支" : "False 分支"
            let cond = artifact.execution.extracted.sourceCondition
            let bitWidth = artifact.bitWidth ?? 64
            let signedness = artifact.signedDomains != nil ? "Signed (有符号)" : "Unsigned (无符号)"

            text += """

            ### 约束候选 \(index + 1) — \(fn) @ \(offset) (分支 #\(branch))

            - **函数名称**：`\(fn)`
            - **镜像偏移**：`\(offset)`
            - **分支目标**：走向 \(dir)
            - **原始条件**：`\(cond)`
            - **数值语义**：\(bitWidth)-bit \(signedness)
            - **验证范围**：\(artifact.execution.verificationScope)

            #### Mermaid 约束求解流图
            ```mermaid
            \(artifact.toMermaid())
            ```

            #### 求解模型细节
            """

            if let sol = artifact.execution.solution {
                text += "\n- **可满足状态**：✔ 可满足 (Satisfiable)\n- **搜索样本数**：\(sol.assignmentsExamined) 次\n- **满足输入赋值**：\n"
                for (varName, val) in sol.inputs.sorted(by: { $0.key < $1.key }) {
                    text += "  - `\(varName)` = `\(val)` (0x\(String(val, radix: 16)))\n"
                }
            } else {
                text += "\n- **可满足状态**：❌ 不可满足 (Unsatisfiable) — 在声明的有界范围内无可行输入使条件成立。\n"
            }
        }

        return text + "\n"
    }

    static func synthesizedFunctionsReport(artifacts: [CEGISArtifact]) -> String {
        var text = """
        # CEGIS 反例引导归纳程序合成报告

        本报告由归纳合成引擎（Engine 5: Counterexample-Guided Inductive Synthesis）生成，基于对可信参考程序的有限整数域 Oracle 观测，通过反例引导的语法约束枚举，归纳合成了在声明的有限整数域内与参考程序输出一致的纯函数 C99 候选代码（不构成全局等价证明）。

        > **证据与可信边界说明**：
        > - 归纳合成成果记录于 `Verified` 证据中，在声明的有限整型域内与参考程序具有 100% 穷举等价性。
        > - 本结论严格受限于已验证的有限整数区间，不代表超出该区间的未定义输入行为或全程序功能。
        > - 导出的 C 语言函数保存在 `source-like/functions/` 中，JSON 完整历史保存在 `causal-analysis/synthesized-functions/` 中。

        ## 合成函数概要
        - 合成总数：\(artifacts.count)

        | 编号 | 目标函数 | 镜像偏移 | 归纳表达式 | 验证输入域 | 迭代次数 | 反例数 | 穷举验证点数 |
        | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |

        """

        let sorted = artifacts.sorted { $0.function.imageRelativeOffset < $1.function.imageRelativeOffset }

        for (index, artifact) in sorted.enumerated() {
            let fn = artifact.function.name
            let offset = artifact.function.imageRelativeOffset
            let expr = artifact.result.expression.description.replacingOccurrences(of: "\"", with: "'")
            let domain = "[\(artifact.domain.lowerBound), \(artifact.domain.upperBound)]"
            let iters = artifact.result.iterations.count
            let ces = artifact.result.counterexamples.count
            let verified = artifact.result.exhaustivelyVerifiedInputCount
            text += "| \(index + 1) | `\(fn)` | `\(offset)` | `\(expr)` | `\(domain)` | \(iters) | \(ces) | \(verified) |\n"
        }

        for (index, artifact) in sorted.enumerated() {
            let fn = artifact.function.name
            let offset = artifact.function.imageRelativeOffset
            let expr = artifact.result.expression.description
            let domain = "[\(artifact.domain.lowerBound), \(artifact.domain.upperBound)]"
            let iters = artifact.result.iterations
            let ces = artifact.result.counterexamples

            text += """

            ### 合成函数 \(index + 1) — \(fn) @ \(offset)

            - **函数名称**：`\(fn)`
            - **镜像偏移**：`\(offset)`
            - **归纳表达式**：`\(expr)`
            - **完备验证域**：`\(domain)`（共 \(artifact.result.exhaustivelyVerifiedInputCount) 个整型输入点 100% 等价）
            - **迭代优化**：经历 \(iters.count) 次语法生成与 \(ces.count) 个反例证伪约束

            #### 重建的 C99 纯函数
            ```c
            \(artifact.result.sourceLikeFunction)
            ```

            #### Mermaid 反例引导归纳流程图
            ```mermaid
            \(artifact.toMermaid())
            ```

            #### 迭代历史与反例证伪明细
            | 迭代轮次 | 提议候选表达式 | 初始/扩充采样点 | 验证反例 (Counterexample) |
            | :--- | :--- | :--- | :--- |

            """

            for (iIdx, iter) in iters.enumerated() {
                let ceText = iter.counterexample.map { "⚡ `x = \($0)`" } ?? "✔ 无反例（所声明有限域通过）"
                let samples = iter.sampledInputs.map(String.init).joined(separator: ", ")
                text += "| \(iIdx + 1) | `\(iter.candidate)` | `[\(samples)]` | \(ceText) |\n"
            }
        }

        return text + "\n"
    }

}
