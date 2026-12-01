import CryptoKit
import Foundation

enum HypothesisCategory: String, Codable, CaseIterable, Sendable {
    case entryPointAndControlFlow = "control_flow"
    case dataStructureAndState = "data_structure"
    case securityCheckOrConstraint = "security_constraint"
    case dynamicBehavior = "dynamic_behavior"
    case highLevelIntent = "high_level_intent"

    var title: String {
        switch self {
        case .entryPointAndControlFlow: "入口与控制流"
        case .dataStructureAndState: "数据结构与状态"
        case .securityCheckOrConstraint: "安全校验与分支约束"
        case .dynamicBehavior: "动态执行行为"
        case .highLevelIntent: "高层业务意图"
        }
    }
}

enum HypothesisStatus: String, Codable, CaseIterable, Sendable {
    case formulated = "formulated"
    case testing = "testing"
    case supported = "supported"
    case refuted = "refuted"
    case unresolved = "unresolved"

    var title: String {
        switch self {
        case .formulated: "已建立假设"
        case .testing: "检验中"
        case .supported: "已有证据支持"
        case .refuted: "已被反例驳回"
        case .unresolved: "尚无确定结论"
        }
    }
}

/// A scientific reverse engineering hypothesis formulated by Engine 6.
/// Confidence and status are strictly bounded: an hypothesis CANNOT claim `supported`
/// purely from Inferred evidence; it requires Derived or Verified evidence.
struct AutonomousResearchHypothesis: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var category: HypothesisCategory
    var statement: String
    var targetSymbol: String?
    var targetOffset: String?
    var confidence: Double // 0.0 ... 1.0
    var status: HypothesisStatus
    var supportingEvidenceIDs: [String]
    var refutingEvidenceIDs: [String]
    var uncertaintyStatement: String

    var isValid: Bool {
        !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && id.utf8.count <= 128
            && !statement.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && statement.utf8.count <= 1_024
            && (confidence >= 0.0 && confidence <= 1.0)
            && supportingEvidenceIDs.count <= 64
            && refutingEvidenceIDs.count <= 64
            && uncertaintyStatement.utf8.count <= 1_024
    }

    init(id: String = UUID().uuidString,
         category: HypothesisCategory,
         statement: String,
         targetSymbol: String? = nil,
         targetOffset: String? = nil,
         confidence: Double = 0.5,
         status: HypothesisStatus = .formulated,
         supportingEvidenceIDs: [String] = [],
         refutingEvidenceIDs: [String] = [],
         uncertaintyStatement: String) {
        self.id = id
        self.category = category
        self.statement = statement
        self.targetSymbol = targetSymbol
        self.targetOffset = targetOffset
        self.confidence = max(0.0, min(1.0, confidence))
        self.status = status
        self.supportingEvidenceIDs = supportingEvidenceIDs
        self.refutingEvidenceIDs = refutingEvidenceIDs
        self.uncertaintyStatement = uncertaintyStatement
    }
}

enum AutonomousPlanStepStatus: String, Codable, CaseIterable, Sendable {
    case pending = "pending"
    case running = "running"
    case completed = "completed"
    case skipped = "skipped"
    case failed = "failed"
}

/// A discrete, accountable action step in an autonomous multi-step research plan.
/// Every step MUST explicitly answer: "这次操作预计能减少什么不确定性？"
struct AutonomousResearchPlanStep: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var phaseIndex: Int
    var title: String
    var skill: ResearchSkillID
    var targetSymbol: String?
    var targetOffset: String?
    var rationale: String
    var expectedUncertaintyReduction: String
    var requiredEvidenceKinds: [EvidenceKind]
    var status: AutonomousPlanStepStatus
    var resultSummary: String?
    var producedEvidenceIDs: [String]

    var isValid: Bool {
        !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && id.utf8.count <= 128
            && phaseIndex >= 0
            && !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && title.utf8.count <= 256
            && !rationale.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && rationale.utf8.count <= 1_024
            && !expectedUncertaintyReduction.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && expectedUncertaintyReduction.utf8.count <= 1_024
            && producedEvidenceIDs.count <= 128
    }

    init(id: String = UUID().uuidString,
         phaseIndex: Int,
         title: String,
         skill: ResearchSkillID,
         targetSymbol: String? = nil,
         targetOffset: String? = nil,
         rationale: String,
         expectedUncertaintyReduction: String,
         requiredEvidenceKinds: [EvidenceKind] = [],
         status: AutonomousPlanStepStatus = .pending,
         resultSummary: String? = nil,
         producedEvidenceIDs: [String] = []) {
        self.id = id
        self.phaseIndex = phaseIndex
        self.title = title
        self.skill = skill
        self.targetSymbol = targetSymbol
        self.targetOffset = targetOffset
        self.rationale = rationale
        self.expectedUncertaintyReduction = expectedUncertaintyReduction
        self.requiredEvidenceKinds = requiredEvidenceKinds
        self.status = status
        self.resultSummary = resultSummary
        self.producedEvidenceIDs = producedEvidenceIDs
    }
}

struct AutonomousResearchGoal: Codable, Equatable, Sendable {
    var id: String
    var title: String
    var description: String
    var targetDepth: StudyDepth
    var scope: String

    var isValid: Bool {
        !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && title.utf8.count <= 256
            && description.utf8.count <= 2_048
            && scope.utf8.count <= 1_024
    }
}

/// Structured multi-step research plan managed by Engine 6.
/// Survives SQLite reload and ZIP packaging.
struct AutonomousResearchPlan: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var projectID: String
    var binarySHA256: String
    var goal: AutonomousResearchGoal
    var hypotheses: [AutonomousResearchHypothesis]
    var steps: [AutonomousResearchPlanStep]
    var activeStepIndex: Int?
    var replanCount: Int
    var stagnationReason: String?
    var isCompleted: Bool
    var createdAt: Date
    var updatedAt: Date

    var isValid: Bool {
        !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !projectID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !binarySHA256.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && binarySHA256.utf8.count <= 128
            && goal.isValid
            && hypotheses.count <= 64
            && hypotheses.allSatisfy(\.isValid)
            && steps.count <= 128
            && steps.allSatisfy(\.isValid)
            && replanCount >= 0
            && replanCount <= 32
            && activeStepIndex.map { (0..<steps.count).contains($0) } ?? true
    }

    enum CodingKeys: String, CodingKey {
        case id, projectID, binarySHA256, goal, hypotheses, steps, activeStepIndex
        case replanCount, stagnationReason, isCompleted, createdAt, updatedAt
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        projectID = try container.decode(String.self, forKey: .projectID)
        binarySHA256 = try container.decode(String.self, forKey: .binarySHA256)
        goal = try container.decode(AutonomousResearchGoal.self, forKey: .goal)
        hypotheses = try container.decode([AutonomousResearchHypothesis].self, forKey: .hypotheses)
        steps = try container.decode([AutonomousResearchPlanStep].self, forKey: .steps)
        activeStepIndex = try container.decodeIfPresent(Int.self, forKey: .activeStepIndex)
        replanCount = try container.decode(Int.self, forKey: .replanCount)
        stagnationReason = try container.decodeIfPresent(String.self, forKey: .stagnationReason)
        isCompleted = try container.decode(Bool.self, forKey: .isCompleted)
        if let str = try? container.decode(String.self, forKey: .createdAt) {
            createdAt = ISO8601DateFormatter().date(from: str) ?? .now
        } else if let num = try? container.decode(Double.self, forKey: .createdAt) {
            createdAt = Date(timeIntervalSinceReferenceDate: num)
        } else {
            createdAt = .now
        }
        if let str = try? container.decode(String.self, forKey: .updatedAt) {
            updatedAt = ISO8601DateFormatter().date(from: str) ?? .now
        } else if let num = try? container.decode(Double.self, forKey: .updatedAt) {
            updatedAt = Date(timeIntervalSinceReferenceDate: num)
        } else {
            updatedAt = .now
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(projectID, forKey: .projectID)
        try container.encode(binarySHA256, forKey: .binarySHA256)
        try container.encode(goal, forKey: .goal)
        try container.encode(hypotheses, forKey: .hypotheses)
        try container.encode(steps, forKey: .steps)
        try container.encodeIfPresent(activeStepIndex, forKey: .activeStepIndex)
        try container.encode(replanCount, forKey: .replanCount)
        try container.encodeIfPresent(stagnationReason, forKey: .stagnationReason)
        try container.encode(isCompleted, forKey: .isCompleted)
        let formatter = ISO8601DateFormatter()
        try container.encode(formatter.string(from: createdAt), forKey: .createdAt)
        try container.encode(formatter.string(from: updatedAt), forKey: .updatedAt)
    }

    var activeStep: AutonomousResearchPlanStep? {
        guard let index = activeStepIndex, steps.indices.contains(index) else { return nil }
        return steps[index]
    }

    var completedStepsCount: Int {
        steps.filter { $0.status == .completed }.count
    }

    var progressFraction: Double {
        guard !steps.isEmpty else { return 0.0 }
        return Double(completedStepsCount) / Double(steps.count)
    }

    init(id: String = UUID().uuidString,
         projectID: String,
         binarySHA256: String,
         goal: AutonomousResearchGoal,
         hypotheses: [AutonomousResearchHypothesis] = [],
         steps: [AutonomousResearchPlanStep] = [],
         activeStepIndex: Int? = nil,
         replanCount: Int = 0,
         stagnationReason: String? = nil,
         isCompleted: Bool = false,
         createdAt: Date = .now,
         updatedAt: Date = .now) {
        self.id = id
        self.projectID = projectID
        self.binarySHA256 = binarySHA256
        self.goal = goal
        self.hypotheses = hypotheses
        self.steps = steps
        self.activeStepIndex = activeStepIndex
        self.replanCount = replanCount
        self.stagnationReason = stagnationReason
        self.isCompleted = isCompleted
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

/// Offline and model-assisted multi-step planning engine for Engine 6.
enum AutonomousResearchPlanner {
    static let maximumReplans = 16

    /// Generates a structured multi-step research plan based on binary facts, study depth, and available Ghidra analysis.
    static func generateInitialPlan(projectID: String,
                                    facts: FileFacts,
                                    depth: StudyDepth,
                                    ghidra: GhidraResult? = nil) -> AutonomousResearchPlan {
        let arch = facts.architectures.first ?? "arm64"
        let isUniversal = facts.architectures.count > 1
        let goalTitle: String
        let goalDescription: String

        switch depth {
        case .quick:
            goalTitle = "快速静态特征提取与函数识别"
            goalDescription = "完成架构与符号分析，识别已知入口与前 10 个关键函数，构建快速静态概要。"
        case .standard:
            goalTitle = "标准逆向重构与函数语义提取"
            goalDescription = "执行 Ghidra 反编译、静态调用图构建、函数优先级排序与代码语义解释，建立结构化认知。"
        case .deep:
            goalTitle = "深度全流程六引擎逆向与反例验证"
            goalDescription = "在静态分析基础上，提取分支约束，求解可满足性，生成 CEGIS 反例验证候选，并在具备条件时进行差分与动态切片。"
        }

        let goal = AutonomousResearchGoal(
            id: "goal-\(projectID.prefix(8))",
            title: goalTitle,
            description: goalDescription,
            targetDepth: depth,
            scope: "\(facts.platform) / \(arch)\(isUniversal ? " (通用二进制)" : "")"
        )

        var hypotheses: [AutonomousResearchHypothesis] = []
        var steps: [AutonomousResearchPlanStep] = []
        var stepIndex = 0

        // 1. Intake & Architecture hypothesis
        hypotheses.append(AutonomousResearchHypothesis(
            category: .entryPointAndControlFlow,
            statement: "该二进制文件的主要执行流通过 \(facts.entryFileOffset.map { "入口偏移 0x\(String($0, radix: 16))" } ?? "标准运行时入口") 启动，并依赖 \(facts.dependencies.prefix(3).joined(separator: ", ")) 等系统库。",
            targetOffset: facts.entryFileOffset.map { String(format: "0x%llX", $0) },
            uncertaintyStatement: "确认可执行文件的加载基址、符号表状态与动态链接器依赖关系。"
        ))

        // Step 1: Binary intake inspection & Dependency Analysis
        steps.append(AutonomousResearchPlanStep(
            phaseIndex: 0,
            title: "文件结构、加密标志与依赖分析",
            skill: .dependencyAnalysis,
            rationale: "识别 Mach-O 头、FairPlay 加密状态、动态库依赖与可见符号，为静态反编译提供准确的架构上下文。",
            expectedUncertaintyReduction: "消除目标文件格式、指令集架构、私有框架及主入口偏移的不确定性。",
            requiredEvidenceKinds: [.derived],
            status: .completed,
            resultSummary: "\(facts.architectures.joined(separator: ", ")) 架构，\(facts.dependencies.count) 个依赖，\(facts.symbols.count) 个符号。"
        ))
        stepIndex += 1

        // Step 2: Ghidra Decompilation
        steps.append(AutonomousResearchPlanStep(
            phaseIndex: 1,
            title: "Ghidra 函数边界恢复与伪代码反编译",
            skill: .ghidraDecompilation,
            rationale: "从原始机器码恢复函数入口、基本块控制流图及 C 伪代码表示。",
            expectedUncertaintyReduction: "恢复二进制内可验证的控制流边界与高层结构伪代码。",
            requiredEvidenceKinds: [.derived],
            status: ghidra != nil ? .completed : .pending,
            resultSummary: ghidra.map { "已恢复 \($0.functions.count) 个函数及伪代码" }
        ))
        stepIndex += 1

        // Step 3: Function prioritization
        steps.append(AutonomousResearchPlanStep(
            phaseIndex: 2,
            title: "核心与敏感函数优先级排序",
            skill: .functionPrioritization,
            rationale: "依据静态特征、系统调用引用及分支复杂度筛选出最具逆向价值的关键函数。",
            expectedUncertaintyReduction: "确定大量恢复函数中后续应当优先投入计算与推理的焦点目标。",
            requiredEvidenceKinds: [.derived]
        ))
        stepIndex += 1

        // Step 4: Static Call Graph
        steps.append(AutonomousResearchPlanStep(
            phaseIndex: 3,
            title: "全程序静态调用关系图构建",
            skill: .callGraphAnalysis,
            rationale: "从 Ghidra CALL 指令与引用关系构建有向调用图，支撑模块切片与依赖追溯。",
            expectedUncertaintyReduction: "建立函数调用上下游网络，排除虚假与孤立调用路径。",
            requiredEvidenceKinds: [.derived]
        ))
        stepIndex += 1

        if depth == .standard || depth == .deep {
            // Hypothesis about semantic behavior
            hypotheses.append(AutonomousResearchHypothesis(
                category: .highLevelIntent,
                statement: "优先级最高的函数群主导了应用程序的核心业务逻辑或数据校验路径。",
                uncertaintyStatement: "检验关键函数的参数输入、逻辑分支判定与返回结果语义。"
            ))

            steps.append(AutonomousResearchPlanStep(
                phaseIndex: 4,
                title: "高优先级函数伪代码语义提取与解释",
                skill: .aiSemanticAnalysis,
                rationale: "对排名前列的关键函数执行结构化语义分析，推断其用途、参数约定及未解决疑问。",
                expectedUncertaintyReduction: "建立函数高层意图推断，收窄未解逻辑范围；推断结论标记为 Inferred。",
                requiredEvidenceKinds: [.derived]
            ))
            stepIndex += 1
        }

        if depth == .deep {
            // Hypothesis about branch constraints
            hypotheses.append(AutonomousResearchHypothesis(
                category: .securityCheckOrConstraint,
                statement: "关键校验分支存在确定性输入谓词，可通过符号约束求解求得正反两向可行解。",
                uncertaintyStatement: "探索是否存在由于复杂条件判定导致静态不可达或隐蔽的代码路径。"
            ))

            // Step 5: Constraint solving (Engine 4)
            steps.append(AutonomousResearchPlanStep(
                phaseIndex: 5,
                title: "核心分支谓词提取与 Z3 约束求解",
                skill: .constraintSolving,
                rationale: "从反编译伪代码提取单变量整数分支条件，调用 local Z3 求解分支可满足性。",
                expectedUncertaintyReduction: "求出满足分支条件的严格有界输入解，并将可满足性作为 Derived 证据记录。",
                requiredEvidenceKinds: [.derived]
            ))
            stepIndex += 1

            // Hypothesis about synthesis & equivalence
            hypotheses.append(AutonomousResearchHypothesis(
                category: .dataStructureAndState,
                statement: "经约束求解确认的关键函数可通过有界 CEGIS 归纳合成出等价的源码级实现并给出反例证明。",
                uncertaintyStatement: "验证纯逻辑函数在有限整数域内是否存在偏离预期的输出反例。"
            ))

            // Step 6: CEGIS Validation (Engine 5)
            steps.append(AutonomousResearchPlanStep(
                phaseIndex: 6,
                title: "反例引导归纳合成与有限域验证 (CEGIS)",
                skill: .cegisValidation,
                rationale: "在用户显式授权前提下，对目标函数在有限整数域内执行反例引导程序合成与一致性验证。",
                expectedUncertaintyReduction: "在严格有界范围内验证候选源码实现的一致性，产出 Verified 证据或反例。",
                requiredEvidenceKinds: [.derived]
            ))
            stepIndex += 1
        }

        let firstPendingIndex = steps.firstIndex(where: { $0.status == .pending })

        return AutonomousResearchPlan(
            projectID: projectID,
            binarySHA256: facts.sha256,
            goal: goal,
            hypotheses: hypotheses,
            steps: steps,
            activeStepIndex: firstPendingIndex,
            replanCount: 0,
            isCompleted: false
        )
    }

    /// Evaluates newly acquired evidence against current hypotheses and steps, advancing the plan.
    static func updatePlanWithEvidence(plan: AutonomousResearchPlan,
                                       newEvidence: [Evidence],
                                       observations: [ResearchSignal]) -> AutonomousResearchPlan {
        var updated = plan
        updated.updatedAt = .now

        // 1. Advance steps based on evidence produced
        for index in updated.steps.indices {
            let step = updated.steps[index]
            if step.status == .running || step.status == .pending {
                let relevant = newEvidence.filter { evidence in
                    if let tool = evidence.provenance?.tool, tool == step.skill.manifestID {
                        return true
                    }
                    if evidence.source.contains(step.skill.manifestID) {
                        return true
                    }
                    return false
                }
                if !relevant.isEmpty {
                    updated.steps[index].status = .completed
                    updated.steps[index].producedEvidenceIDs.append(contentsOf: relevant.map(\.id))
                    updated.steps[index].resultSummary = relevant.map(\.title).joined(separator: "；")
                    if updated.steps[index].targetOffset == nil,
                       let firstOffset = relevant.compactMap({ $0.provenance?.imageRelativeOffset }).first {
                        updated.steps[index].targetOffset = firstOffset
                    }
                }
            }
        }

        // 2. Evaluate existing hypotheses
        // Rule: Inferred CANNOT support a hypothesis to .supported! Only Derived or Verified can.
        for hIndex in updated.hypotheses.indices {
            var hypothesis = updated.hypotheses[hIndex]
            for ev in newEvidence {
                let (evSymbol, evOffset) = extractTarget(from: ev)
                let matchesSymbol = hypothesis.targetSymbol.map { sym in
                    ev.title.contains(sym) || ev.detail.contains(sym) || (evSymbol != nil && evSymbol == sym)
                } ?? true
                let matchesOffset = hypothesis.targetOffset.map { off in
                    ev.title.contains(off) || ev.detail.contains(off) ||
                    ev.provenance?.imageRelativeOffset?.lowercased() == off.lowercased() ||
                    (evOffset != nil && evOffset?.lowercased() == off.lowercased())
                } ?? true

                if matchesSymbol && matchesOffset {
                    let isAlreadyTargeted = hypothesis.targetSymbol != nil || hypothesis.targetOffset != nil
                    if isAlreadyTargeted {
                        if hypothesis.targetSymbol == nil, let evSymbol {
                            hypothesis.targetSymbol = evSymbol
                        }
                        if hypothesis.targetOffset == nil, let evOffset {
                            hypothesis.targetOffset = evOffset
                        }
                    }

                    switch ev.kind {
                    case .verified:
                        if !hypothesis.supportingEvidenceIDs.contains(ev.id) {
                            if hypothesis.supportingEvidenceIDs.count < 64 {
                                hypothesis.supportingEvidenceIDs.append(ev.id)
                            }
                            hypothesis.status = .supported
                            hypothesis.confidence = min(1.0, hypothesis.confidence + 0.3)
                        }
                    case .derived:
                        if !hypothesis.supportingEvidenceIDs.contains(ev.id) {
                            if hypothesis.supportingEvidenceIDs.count < 64 {
                                hypothesis.supportingEvidenceIDs.append(ev.id)
                            }
                            if hypothesis.status != .supported {
                                hypothesis.status = .testing
                                hypothesis.confidence = min(0.85, hypothesis.confidence + 0.15)
                            }
                        }
                    case .unresolved:
                        if !hypothesis.refutingEvidenceIDs.contains(ev.id) {
                            if hypothesis.refutingEvidenceIDs.count < 64 {
                                hypothesis.refutingEvidenceIDs.append(ev.id)
                            }
                            if ev.detail.localizedCaseInsensitiveContains("counterexample") ||
                                ev.detail.localizedCaseInsensitiveContains("反例") ||
                                ev.detail.localizedCaseInsensitiveContains("mismatch") {
                                hypothesis.status = .refuted
                                hypothesis.confidence = max(0.0, hypothesis.confidence - 0.4)
                            }
                        }
                    case .inferred:
                        // Inferred notes are recorded, but DO NOT grant .supported status
                        if !hypothesis.supportingEvidenceIDs.contains(ev.id) {
                            if hypothesis.supportingEvidenceIDs.count < 64 {
                                hypothesis.supportingEvidenceIDs.append(ev.id)
                            }
                            if hypothesis.status == .formulated {
                                hypothesis.status = .testing
                            }
                        }
                    case .observed:
                        if !hypothesis.supportingEvidenceIDs.contains(ev.id) && hypothesis.supportingEvidenceIDs.count < 64 {
                            hypothesis.supportingEvidenceIDs.append(ev.id)
                        }
                    }
                }
            }
            updated.hypotheses[hIndex] = hypothesis
        }

        // 3. Dynamically formulate function-targeted hypotheses from new evidence
        for ev in newEvidence {
            guard updated.hypotheses.count < 64 else { break }
            let (symbol, offset) = extractTarget(from: ev)
            guard symbol != nil || offset != nil else { continue }

            let category = categorizeTargetEvidence(ev)
            let targetName = symbol ?? offset ?? "目标函数"

            let alreadyCovered = updated.hypotheses.contains { h in
                guard h.category == category else { return false }
                // Global hypotheses do NOT cover specific function targets
                guard h.targetSymbol != nil || h.targetOffset != nil else { return false }

                if let off = offset, let hOff = h.targetOffset, off.lowercased() == hOff.lowercased() {
                    return true
                }
                if let sym = symbol, let hSym = h.targetSymbol, sym == hSym {
                    return true
                }
                return false
            }

            if !alreadyCovered {
                let (statement, uncertainty) = hypothesisStatements(for: category, targetName: targetName, evidence: ev)
                let initialStatus: HypothesisStatus
                let initialConfidence: Double
                var supportingIDs: [String] = []
                var refutingIDs: [String] = []

                switch ev.kind {
                case .verified:
                    initialStatus = .supported
                    initialConfidence = 0.85
                    supportingIDs = [ev.id]
                case .derived:
                    initialStatus = .testing
                    initialConfidence = 0.70
                    supportingIDs = [ev.id]
                case .inferred:
                    // Inferred CANNOT grant supported!
                    initialStatus = .formulated
                    initialConfidence = 0.50
                    supportingIDs = [ev.id]
                case .observed:
                    initialStatus = .formulated
                    initialConfidence = 0.50
                    supportingIDs = [ev.id]
                case .unresolved:
                    let isRefuted = ev.detail.localizedCaseInsensitiveContains("counterexample") ||
                                    ev.detail.localizedCaseInsensitiveContains("反例") ||
                                    ev.detail.localizedCaseInsensitiveContains("mismatch")
                    initialStatus = isRefuted ? .refuted : .unresolved
                    initialConfidence = isRefuted ? 0.20 : 0.40
                    refutingIDs = [ev.id]
                }

                let fallbackTarget = String(UUID().uuidString.prefix(8))
                let targetClean = (symbol ?? offset ?? fallbackTarget)
                    .components(separatedBy: CharacterSet.alphanumerics.inverted)
                    .joined(separator: "_")
                let rawID = "hyp-\(category.rawValue)-\(targetClean)"
                let hypID = String(rawID.prefix(128))

                let newHyp = AutonomousResearchHypothesis(
                    id: hypID,
                    category: category,
                    statement: statement,
                    targetSymbol: symbol,
                    targetOffset: offset,
                    confidence: initialConfidence,
                    status: initialStatus,
                    supportingEvidenceIDs: supportingIDs,
                    refutingEvidenceIDs: refutingIDs,
                    uncertaintyStatement: uncertainty
                )

                if newHyp.isValid {
                    updated.hypotheses.append(newHyp)
                }
            }
        }

        // 4. Move activeStepIndex to the next pending step
        if let currentActive = updated.activeStepIndex, updated.steps.indices.contains(currentActive) {
            if updated.steps[currentActive].status == .completed {
                updated.activeStepIndex = updated.steps.firstIndex(where: { $0.status == .pending })
            }
        } else {
            updated.activeStepIndex = updated.steps.firstIndex(where: { $0.status == .pending })
        }

        if updated.activeStepIndex == nil {
            updated.isCompleted = true
        }

        return updated
    }

    /// Extracts function symbol and image relative offset from evidence provenance, title, or detail.
    static func extractTarget(from evidence: Evidence) -> (symbol: String?, offset: String?) {
        var symbol: String?
        var offset: String? = evidence.provenance?.imageRelativeOffset

        // 1. Try pattern "函数 <symbol> @ <offset>"
        if let match = evidence.detail.range(of: #"函数\s+([A-Za-z0-9_$.]+)\s+@\s+(0x[0-9A-Fa-f]+)"#, options: .regularExpression) {
            let matchedString = String(evidence.detail[match])
            let parts = matchedString.replacingOccurrences(of: "函数", with: "")
                .split(separator: "@")
                .map { $0.trimmingCharacters(in: .whitespaces) }
            if parts.count == 2 {
                symbol = parts[0]
                if offset == nil {
                    offset = parts[1]
                }
            }
        } else if let match = evidence.detail.range(of: #"^([A-Za-z0-9_$.]+)\s+@\s+(0x[0-9A-Fa-f]+)"#, options: .regularExpression) {
            let matchedString = String(evidence.detail[match])
            let parts = matchedString.split(separator: "@").map { $0.trimmingCharacters(in: .whitespaces) }
            if parts.count == 2 {
                symbol = parts[0]
                if offset == nil {
                    offset = parts[1]
                }
            }
        }

        // 2. Try pattern "<symbol> · score <num>" (Function prioritization)
        if symbol == nil, let match = evidence.detail.range(of: #"^([A-Za-z0-9_$.]+)\s*·\s*score"#, options: .regularExpression) {
            let matchedString = String(evidence.detail[match])
            let sym = matchedString.split(separator: "·").first?.trimmingCharacters(in: .whitespaces)
            if let s = sym, !s.isEmpty {
                symbol = s
            }
        }

        // 3. Try AI semantic inference title: "AI 函数语义推测：<symbol>"
        if symbol == nil && evidence.title.hasPrefix("AI 函数语义推测：") {
            let name = evidence.title.replacingOccurrences(of: "AI 函数语义推测：", with: "").trimmingCharacters(in: .whitespaces)
            if !name.isEmpty {
                symbol = name
            }
        }

        // 4. Try title pattern "函数 <symbol> ..."
        if symbol == nil, let match = evidence.title.range(of: #"函数\s+([A-Za-z0-9_$.]+)"#, options: .regularExpression) {
            let matchedString = String(evidence.title[match])
            let sym = matchedString.replacingOccurrences(of: "函数", with: "").trimmingCharacters(in: .whitespaces)
            if !sym.isEmpty && sym != "恢复完成" && sym != "边界恢复" {
                symbol = sym
            }
        }

        return (symbol, offset)
    }

    private static func categorizeTargetEvidence(_ ev: Evidence) -> HypothesisCategory {
        let tool = ev.provenance?.tool ?? ""
        let source = ev.source
        let title = ev.title

        if tool.contains("bounded-constraint-solving") || source.contains("bounded-constraint-solving") || title.contains("分支约束") {
            return .securityCheckOrConstraint
        }
        if tool.contains("bounded-cegis") || source.contains("bounded-cegis") || title.contains("CEGIS") {
            return .dataStructureAndState
        }
        if tool.contains("execution-differential") || tool.contains("frida") || source.contains("differential") || source.contains("frida") || title.contains("差分") || title.contains("Frida") {
            return .dynamicBehavior
        }
        if source.contains("ai-semantic-analysis") || title.contains("AI 函数语义推测") {
            return .highLevelIntent
        }
        return .entryPointAndControlFlow
    }

    private static func hypothesisStatements(for category: HypothesisCategory,
                                             targetName: String,
                                             evidence: Evidence) -> (statement: String, uncertainty: String) {
        switch category {
        case .securityCheckOrConstraint:
            return (
                "函数 \(targetName) 的关键控制流分支存在确定性谓词解，可通过符号约束求解求得正反可行解。",
                "检验 \(targetName) 在边界条件下的可达性与分支可行解。"
            )
        case .dataStructureAndState:
            return (
                "函数 \(targetName) 在有限整数域内具有确定性行为，可通过有界 CEGIS 归纳出等价源码实现。",
                "验证 \(targetName) 是否存在导致行为偏离的反例输入。"
            )
        case .dynamicBehavior:
            return (
                "函数 \(targetName) 在动态执行或差分对比下呈现确定性的基本块覆盖与状态差异。",
                "确认 \(targetName) 在不同输入下的执行轨迹差异与基本块覆盖。"
            )
        case .highLevelIntent:
            return (
                "函数 \(targetName) 承担了核心业务语义或数据转换逻辑。",
                "核实 \(targetName) 的推断语义与实际二进制行为是否吻合。"
            )
        case .entryPointAndControlFlow:
            return (
                "函数 \(targetName) 具备高分支复杂度或系统调用引用，是程序控制流的关键节点。",
                "确认 \(targetName) 的直接调用者、被调用者及控制流图边界。"
            )
        }
    }

    /// Triggers an autonomous replanning cycle when stagnation occurs (no new evidence or blocked route).
    static func replanAfterStagnation(plan: AutonomousResearchPlan,
                                      reason: String,
                                      facts: FileFacts?,
                                      ghidra: GhidraResult? = nil) -> AutonomousResearchPlan {
        guard plan.replanCount < maximumReplans else {
            // Budget exhausted, stop cleanly without adding more steps
            return plan
        }

        var updated = plan
        updated.updatedAt = .now
        updated.replanCount += 1
        updated.stagnationReason = reason

        // Find current stalled or pending step
        if let active = updated.activeStepIndex, updated.steps.indices.contains(active) {
            if updated.steps[active].status == .running || updated.steps[active].status == .pending {
                updated.steps[active].status = .skipped
                updated.steps[active].resultSummary = "因停滞重新规划而跳过：\(reason)"
            }
        }

        // Generate alternative exploratory step
        let nextPhase = (updated.steps.map(\.phaseIndex).max() ?? 0) + 1
        let alternativeStep: AutonomousResearchPlanStep

        if updated.goal.targetDepth == .deep && !updated.steps.contains(where: { $0.skill == .constraintSolving && $0.status == .completed }) {
            // Attempt constraint solving on alternative candidate
            alternativeStep = AutonomousResearchPlanStep(
                phaseIndex: nextPhase,
                title: "备选探索：基于反编译控制流的备用分支求解",
                skill: .constraintSolving,
                rationale: "由于前序分析停滞（\(reason)），转向独立的可满足性约束探索以期获得新证据。",
                expectedUncertaintyReduction: "尝试突破已有阻塞，通过对独立分支的求解减少路径未知性。",
                requiredEvidenceKinds: [.derived]
            )
        } else if updated.goal.targetDepth == .deep && !updated.steps.contains(where: { $0.skill == .activeAutomataLearning && $0.status == .completed }) {
            // Propose active automata learning when deep analysis has explored static branches
            alternativeStep = AutonomousResearchPlanStep(
                phaseIndex: nextPhase,
                title: "备选探索：目标状态机主动推断与转换学习",
                skill: .activeAutomataLearning,
                rationale: "静态与约束分析停滞（\(reason)），尝试通过 Oracle 序列探索应用状态空间与转换图。",
                expectedUncertaintyReduction: "推断目标可观察状态集与状态转移函数，减少动态行为不确定性。",
                requiredEvidenceKinds: [.derived]
            )
        } else if updated.goal.targetDepth == .deep && !updated.steps.contains(where: { $0.skill == .differentialExecution && $0.status == .completed }) {
            // Propose differential execution comparison
            alternativeStep = AutonomousResearchPlanStep(
                phaseIndex: nextPhase,
                title: "备选探索：基于差异输入的执行行为对比",
                skill: .differentialExecution,
                rationale: "前序分析遭遇停滞（\(reason)），尝试对比不同运行条件下的基本块覆盖与分支差异。",
                expectedUncertaintyReduction: "定位输入扰动引起的控制流分歧，提供新的局部证据。",
                requiredEvidenceKinds: [.derived]
            )
        } else if updated.goal.targetDepth == .deep && !updated.steps.contains(where: { $0.skill == .dynamicSlicing && $0.status == .completed }) {
            // Propose dynamic backward slicing
            alternativeStep = AutonomousResearchPlanStep(
                phaseIndex: nextPhase,
                title: "备选探索：关键输出反向因果数据依赖切片",
                skill: .dynamicSlicing,
                rationale: "前序分析遭遇停滞（\(reason)），尝试沿已观察输出执行反向因果数据与控制依赖切片。",
                expectedUncertaintyReduction: "从关键结果逆向收窄相关的计算指令子集。",
                requiredEvidenceKinds: [.derived]
            )
        } else {
            // Fallback to static call graph or function prioritizer re-evaluation
            alternativeStep = AutonomousResearchPlanStep(
                phaseIndex: nextPhase,
                title: "备选探索：重新审视调用关系与孤立节点",
                skill: .callGraphAnalysis,
                rationale: "在前序路径遭遇停滞时（\(reason)），重新核查外围调用链与跨模块引用。",
                expectedUncertaintyReduction: "检验是否存在未被主分析线索纳入的独立调用子图。",
                requiredEvidenceKinds: [.derived]
            )
        }

        updated.steps.append(alternativeStep)
        updated.activeStepIndex = updated.steps.count - 1
        return updated
    }

    /// Formats a clean, bounded markdown summary of the current research plan and hypotheses
    /// suitable for embedding in an LLM prompt or UI Inspector.
    static func formatPlanningContext(plan: AutonomousResearchPlan,
                                       facts: FileFacts?,
                                       maxCharacters: Int = 4_000) -> String {
        var output = "### Autonomous Research Plan: \(plan.goal.title)\n"
        output += "深度：\(plan.goal.targetDepth.rawValue) | 进度：\(plan.completedStepsCount)/\(plan.steps.count) (\(Int(plan.progressFraction * 100))%)\n"
        if let reason = plan.stagnationReason {
            output += "> 注意：曾触发重新规划 (\(plan.replanCount) 次)：\(reason)\n\n"
        } else {
            output += "\n"
        }

        output += "#### 科学研究假设 (\(plan.hypotheses.count))\n"
        for h in plan.hypotheses {
            let confPercent = Int(h.confidence * 100)
            output += "- [\(h.status.title) - \(confPercent)%] **\(h.category.title)**: \(h.statement)\n"
            output += "  - 目标减少的不确定性: \(h.uncertaintyStatement)\n"
            if !h.supportingEvidenceIDs.isEmpty {
                output += "  - 支撑证据数: \(h.supportingEvidenceIDs.count)\n"
            }
            if !h.refutingEvidenceIDs.isEmpty {
                output += "  - 驳回证据数: \(h.refutingEvidenceIDs.count)\n"
            }
        }

        output += "\n#### 计划执行步骤 (\(plan.steps.count))\n"
        for (i, step) in plan.steps.enumerated() {
            let marker: String
            switch step.status {
            case .completed: marker = "[✓]"
            case .running: marker = "[▶]"
            case .pending: marker = "[ ]"
            case .skipped: marker = "[-]"
            case .failed: marker = "[×]"
            }
            output += "\(i + 1). \(marker) **\(step.title)** (\(step.skill.rawValue))\n"
            output += "   - 预计减少不确定性: \(step.expectedUncertaintyReduction)\n"
            if let summary = step.resultSummary {
                output += "   - 结果: \(summary)\n"
            }
        }

        if output.count > maxCharacters {
            let truncated = String(output.prefix(max(0, maxCharacters - 20)))
            return truncated + "\n...(上下文已截断)\n"
        }
        return output
    }
}

// MARK: - Visualization & Reporting (Engine 6)

extension AutonomousResearchPlan {
    /// Generates an auditable, syntax-safe Mermaid flowchart (flowchart TD) of the research plan.
    /// Conforms to DeepMind agent guidelines: standard flowchart TD, quoted node labels, no HTML tags.
    public func toMermaid() -> String {
        var lines: [String] = ["flowchart TD"]

        // 1. Goal Node
        let safeGoalTitle = goal.title
            .replacingOccurrences(of: "\"", with: "'")
            .replacingOccurrences(of: "\n", with: " ")
        let safeScope = goal.scope
            .replacingOccurrences(of: "\"", with: "'")
            .replacingOccurrences(of: "\n", with: " ")
        lines.append("    subgraph GoalSection [\"🎯 研究总目标\"]")
        lines.append("        GoalNode[\"\(safeGoalTitle) · 范围: \(safeScope) · 深度: \(goal.targetDepth.rawValue)\"]")
        lines.append("        style GoalNode stroke:#0284c7,stroke-width:2px,fill:#f0f9ff")
        lines.append("    end")

        // 2. Steps Subgraph
        lines.append("    subgraph PlanSteps [\"📋 执行规划步骤 (\(completedStepsCount)/\(steps.count))\"]")
        for (i, step) in steps.enumerated() {
            let stepNum = i + 1
            let safeTitle = step.title
                .replacingOccurrences(of: "\"", with: "'")
                .replacingOccurrences(of: "\n", with: " ")
            let marker: String
            let strokeColor: String
            let fillColor: String
            switch step.status {
            case .completed:
                marker = "✓"
                strokeColor = "#16a34a"
                fillColor = "#f0fdf4"
            case .running:
                marker = "▶"
                strokeColor = "#0284c7"
                fillColor = "#f0f9ff"
            case .pending:
                marker = "○"
                strokeColor = "#6b7280"
                fillColor = "#f9fafb"
            case .skipped:
                marker = "—"
                strokeColor = "#9ca3af"
                fillColor = "#f3f4f6"
            case .failed:
                marker = "✕"
                strokeColor = "#dc2626"
                fillColor = "#fef2f2"
            }
            let stepNodeId = "Step_\(stepNum)"
            lines.append("        \(stepNodeId)[\"[\(marker)] \(stepNum). \(safeTitle) (\(step.skill.rawValue))\"]")
            lines.append("        style \(stepNodeId) stroke:\(strokeColor),stroke-width:1.5px,fill:\(fillColor)")
        }

        // Sequential links between steps
        for i in 0..<steps.count {
            let stepNum = i + 1
            if i == 0 {
                lines.append("        GoalNode --> Step_1")
            } else {
                lines.append("        Step_\(i) --> Step_\(stepNum)")
            }
        }
        lines.append("    end")

        // 3. Hypotheses Subgraph
        if !hypotheses.isEmpty {
            lines.append("    subgraph HypothesesGroup [\"💡 科学研究假设 (\(hypotheses.count))\"]")
            for (j, h) in hypotheses.enumerated() {
                let hypNum = j + 1
                let safeStatement = h.statement
                    .replacingOccurrences(of: "\"", with: "'")
                    .replacingOccurrences(of: "\n", with: " ")
                let safeCat = h.category.title
                    .replacingOccurrences(of: "\"", with: "'")
                    .replacingOccurrences(of: "\n", with: " ")
                let conf = Int(h.confidence * 100)
                let hypNodeId = "Hyp_\(hypNum)"
                let hStrokeColor: String
                let hFillColor: String
                switch h.status {
                case .supported:
                    hStrokeColor = "#16a34a"
                    hFillColor = "#f0fdf4"
                case .testing:
                    hStrokeColor = "#d97706"
                    hFillColor = "#fffbeb"
                case .refuted:
                    hStrokeColor = "#dc2626"
                    hFillColor = "#fef2f2"
                case .formulated:
                    hStrokeColor = "#2563eb"
                    hFillColor = "#eff6ff"
                case .unresolved:
                    hStrokeColor = "#6b7280"
                    hFillColor = "#f9fafb"
                }
                lines.append("        \(hypNodeId)[\"[\(h.status.title) · \(conf)%] \(safeCat): \(safeStatement)\"]")
                lines.append("        style \(hypNodeId) stroke:\(hStrokeColor),stroke-width:1.5px,fill:\(hFillColor)")
            }
            lines.append("    end")

            // Link steps to hypotheses where there is relationship or association
            for (j, h) in hypotheses.enumerated() {
                let hypNum = j + 1
                let hypNodeId = "Hyp_\(hypNum)"
                var linked = false
                for (i, step) in steps.enumerated() {
                    let stepNum = i + 1
                    let stepNodeId = "Step_\(stepNum)"
                    let hasEvidenceMatch = step.producedEvidenceIDs.contains { id in
                        h.supportingEvidenceIDs.contains(id) || h.refutingEvidenceIDs.contains(id)
                    }
                    let hasTargetMatch = (step.targetSymbol != nil && step.targetSymbol == h.targetSymbol) ||
                                         (step.targetOffset != nil && step.targetOffset == h.targetOffset)

                    if hasEvidenceMatch || hasTargetMatch {
                        let linkLabel = h.status == .refuted ? "反例证伪" : (h.status == .supported ? "证据支撑" : "关联检验")
                        lines.append("    \(stepNodeId) -. \"\(linkLabel)\" .-> \(hypNodeId)")
                        linked = true
                    }
                }
                if !linked {
                    // If no explicit step link, connect from first or active step
                    let sourceStep = steps.firstIndex(where: { $0.status == .running }) ?? 0
                    lines.append("    Step_\(sourceStep + 1) -. \"推断检验\" .-> \(hypNodeId)")
                }
            }
        }

        return lines.joined(separator: "\n")
    }

    /// Formats a complete, dedicated Markdown report for Engine 6 research plan and hypotheses.
    public func toMarkdownReport(facts: FileFacts? = nil) -> String {
        var lines: [String] = []
        lines.append("# Autonomous Research Plan & Hypotheses Report\n")
        lines.append("## 1. Research Goal & Scope")
        lines.append("- **Goal**: \(goal.title)")
        lines.append("- **Description**: \(goal.description)")
        lines.append("- **Target Depth**: \(goal.targetDepth.rawValue)")
        lines.append("- **Scope**: \(goal.scope)")
        if let facts = facts {
            lines.append("- **Platform / Format**: \(facts.platform) / \(facts.format)")
            lines.append("- **SHA-256**: `\(facts.sha256)`")
            lines.append("- **Architectures**: \(facts.architectures.joined(separator: ", "))")
            lines.append("- **Dependencies**: \(facts.dependencies.count)")
            lines.append("- **Symbols**: \(facts.symbols.count)")
        }
        lines.append("- **Progress**: \(completedStepsCount)/\(steps.count) (\(Int(progressFraction * 100))%)")
        lines.append("- **Replanning Count**: \(replanCount)")
        if let stagnation = stagnationReason {
            lines.append("- **Stagnation Note**: \(stagnation)")
        }
        lines.append("")

        lines.append("## 2. Scientific Hypotheses (\(hypotheses.count))")
        lines.append("All hypotheses are evaluated under the strict 5-tier evidence hierarchy (`Observed`, `Derived`, `Inferred`, `Verified`, `Unresolved`). Inferred evidence cannot promote an hypothesis to `Supported`.\n")
        lines.append("| # | 状态 | 置信度 | 类别 | 假设陈述 | 目标减少的不确定性 | 支撑证据数 | 驳回证据数 |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for (i, h) in hypotheses.enumerated() {
            let conf = "\(Int(h.confidence * 100))%"
            let stmt = h.statement
                .replacingOccurrences(of: "|", with: "\\|")
                .replacingOccurrences(of: "\n", with: " ")
            let uncert = h.uncertaintyStatement
                .replacingOccurrences(of: "|", with: "\\|")
                .replacingOccurrences(of: "\n", with: " ")
            lines.append("| \(i + 1) | \(h.status.title) | \(conf) | \(h.category.title) | \(stmt) | \(uncert) | \(h.supportingEvidenceIDs.count) | \(h.refutingEvidenceIDs.count) |")
        }
        lines.append("")

        lines.append("## 3. Autonomous Execution Steps (\(steps.count))\n")
        lines.append("| # | 状态 | 阶段 | 技能 | 步骤名称 | 预计减少的不确定性 | 产出证据数 | 结果概要 |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for (i, s) in steps.enumerated() {
            let marker: String
            switch s.status {
            case .completed: marker = "[✓] 已完成"
            case .running: marker = "[▶] 执行中"
            case .pending: marker = "[○] 待执行"
            case .skipped: marker = "[—] 已跳过"
            case .failed: marker = "[✕] 失败"
            }
            let title = s.title
                .replacingOccurrences(of: "|", with: "\\|")
                .replacingOccurrences(of: "\n", with: " ")
            let uncert = s.expectedUncertaintyReduction
                .replacingOccurrences(of: "|", with: "\\|")
                .replacingOccurrences(of: "\n", with: " ")
            let summary = (s.resultSummary ?? "-")
                .replacingOccurrences(of: "|", with: "\\|")
                .replacingOccurrences(of: "\n", with: " ")
            lines.append("| \(i + 1) | \(marker) | Phase \(s.phaseIndex) | `\(s.skill.rawValue)` | \(title) | \(uncert) | \(s.producedEvidenceIDs.count) | \(summary) |")
        }
        lines.append("")

        lines.append("## 4. Plan & Hypothesis Flowchart")
        lines.append("```mermaid")
        lines.append(toMermaid())
        lines.append("```\n")

        return lines.joined(separator: "\n")
    }
}

