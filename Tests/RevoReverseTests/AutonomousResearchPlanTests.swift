import CryptoKit
import XCTest
@testable import RevoReverse

final class AutonomousResearchPlanTests: XCTestCase {

    private func makeFacts() -> FileFacts {
        FileFacts(
            name: "TestTarget",
            format: "Mach-O 64-bit executable",
            platform: "macOS",
            bundleIdentifier: "com.revo.test",
            architectures: ["arm64"],
            bytes: 102400,
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            executableSHA256: nil,
            imageUUID: "12345678-1234-1234-1234-123456789abc",
            entryFileOffset: 0x4000,
            encrypted: false,
            dependencies: ["/usr/lib/libSystem.B.dylib"],
            resources: [],
            symbols: ["_main", "_auth_check", "_decrypt_token"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
    }

    func testInitialPlanGenerationForDifferentDepths() throws {
        let facts = makeFacts()

        // Quick depth
        let quickPlan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-quick-01",
            facts: facts,
            depth: .quick
        )
        XCTAssertTrue(quickPlan.isValid)
        XCTAssertEqual(quickPlan.goal.targetDepth, .quick)
        XCTAssertEqual(quickPlan.steps.count, 4)
        XCTAssertEqual(quickPlan.steps[0].skill, .dependencyAnalysis)
        XCTAssertEqual(quickPlan.steps[1].skill, .ghidraDecompilation)
        XCTAssertEqual(quickPlan.steps[2].skill, .functionPrioritization)
        XCTAssertEqual(quickPlan.steps[3].skill, .callGraphAnalysis)
        XCTAssertFalse(quickPlan.steps.contains(where: { $0.skill == .constraintSolving }))

        // Standard depth
        let stdPlan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-std-01",
            facts: facts,
            depth: .standard
        )
        XCTAssertTrue(stdPlan.isValid)
        XCTAssertEqual(stdPlan.goal.targetDepth, .standard)
        XCTAssertEqual(stdPlan.steps.count, 5)
        XCTAssertTrue(stdPlan.steps.contains(where: { $0.skill == .aiSemanticAnalysis }))

        // Deep depth
        let deepPlan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-deep-01",
            facts: facts,
            depth: .deep
        )
        XCTAssertTrue(deepPlan.isValid)
        XCTAssertEqual(deepPlan.goal.targetDepth, .deep)
        XCTAssertEqual(deepPlan.steps.count, 7)
        XCTAssertTrue(deepPlan.steps.contains(where: { $0.skill == .constraintSolving }))
        XCTAssertTrue(deepPlan.steps.contains(where: { $0.skill == .cegisValidation }))

        // All steps must have expectedUncertaintyReduction
        for step in deepPlan.steps {
            XCTAssertFalse(step.expectedUncertaintyReduction.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    func testStepAdvancementAndEvidenceLinkage() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-adv-01",
            facts: facts,
            depth: .standard
        )

        XCTAssertEqual(plan.completedStepsCount, 1) // step 0 is completed by default facts
        XCTAssertEqual(plan.activeStepIndex, 1)

        // Simulate Ghidra evidence produced
        let ghidraEvidence = Evidence(
            id: "ev-ghidra-01",
            kind: .derived,
            title: "Ghidra 函数恢复完成",
            detail: "恢复了 12 个函数",
            source: "ghidra-function-recovery",
            provenance: EvidenceProvenance(projectID: plan.projectID, binarySHA256: facts.sha256, tool: "ghidra-function-recovery")
        )

        plan = AutonomousResearchPlanner.updatePlanWithEvidence(
            plan: plan,
            newEvidence: [ghidraEvidence],
            observations: []
        )

        XCTAssertEqual(plan.steps[1].status, .completed)
        XCTAssertTrue(plan.steps[1].producedEvidenceIDs.contains("ev-ghidra-01"))
        XCTAssertEqual(plan.activeStepIndex, 2)
        XCTAssertGreaterThan(plan.progressFraction, 0.2)
    }

    func testHypothesisEvaluationRulesPreserveEvidenceTiers() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-hyp-01",
            facts: facts,
            depth: .deep
        )

        // Rule: Inferred evidence CANNOT grant .supported status
        let inferredEvidence = Evidence(
            id: "ev-inf-01",
            kind: .inferred,
            title: "AI 推断关键函数用途",
            detail: "推断函数为验证逻辑",
            source: "ai-semantic-analysis"
        )

        plan = AutonomousResearchPlanner.updatePlanWithEvidence(
            plan: plan,
            newEvidence: [inferredEvidence],
            observations: []
        )

        for h in plan.hypotheses {
            XCTAssertNotEqual(h.status, .supported, "AI 推断证据不得将假设标记为已支持 (Supported)")
        }

        // Verified evidence DOES grant .supported status
        let verifiedEvidence = Evidence(
            id: "ev-ver-01",
            kind: .verified,
            title: "CEGIS 有界验证通过",
            detail: "在 [0, 255] 域内一致",
            source: "bounded-cegis"
        )

        plan = AutonomousResearchPlanner.updatePlanWithEvidence(
            plan: plan,
            newEvidence: [verifiedEvidence],
            observations: []
        )

        let supportedCount = plan.hypotheses.filter { $0.status == .supported }.count
        XCTAssertGreaterThan(supportedCount, 0, "经 Verified 证据验证后应有假设被标记为已支持")

        // Counterexample refutes hypothesis
        let counterexampleEvidence = Evidence(
            id: "ev-ref-01",
            kind: .unresolved,
            title: "发现反例",
            detail: "输入 x=42 产生 counterexample mismatch",
            source: "bounded-cegis"
        )

        plan = AutonomousResearchPlanner.updatePlanWithEvidence(
            plan: plan,
            newEvidence: [counterexampleEvidence],
            observations: []
        )

        let refutedCount = plan.hypotheses.filter { $0.status == .refuted }.count
        XCTAssertGreaterThan(refutedCount, 0, "反例应导致假设被驳回 (Refuted)")
    }

    func testStagnationAndReplanning() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-stag-01",
            facts: facts,
            depth: .deep
        )

        let initialStepCount = plan.steps.count
        XCTAssertEqual(plan.replanCount, 0)

        // Trigger replan due to stagnation
        plan = AutonomousResearchPlanner.replanAfterStagnation(
            plan: plan,
            reason: "分析停滞：连续 3 次未发现新状态",
            facts: facts
        )

        XCTAssertEqual(plan.replanCount, 1)
        XCTAssertEqual(plan.steps.count, initialStepCount + 1)
        XCTAssertEqual(plan.steps.last?.status, .pending)
        XCTAssertTrue(plan.steps.last?.title.contains("备选探索") ?? false)
        XCTAssertEqual(plan.stagnationReason, "分析停滞：连续 3 次未发现新状态")

        // Max replan budget enforcement
        for i in 2...AutonomousResearchPlanner.maximumReplans + 2 {
            plan = AutonomousResearchPlanner.replanAfterStagnation(
                plan: plan,
                reason: "停滞迭代 \(i)",
                facts: facts
            )
        }
        XCTAssertLessThanOrEqual(plan.replanCount, AutonomousResearchPlanner.maximumReplans)
    }

    func testSerializationAndPersistenceInOrchestratorState() throws {
        let facts = makeFacts()
        let plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-persist-01",
            facts: facts,
            depth: .standard
        )

        var orchestrator = try ResearchOrchestrator(maximumActions: 32)
        orchestrator.setAutonomousPlan(plan)

        XCTAssertNotNil(orchestrator.state.autonomousPlan)
        XCTAssertEqual(orchestrator.state.autonomousPlan?.id, plan.id)

        // JSON encoding / decoding
        let encoder = JSONEncoder.revo
        let data = try encoder.encode(orchestrator.state)
        let decoder = JSONDecoder.revo
        let decodedState = try decoder.decode(ResearchOrchestratorState.self, from: data)

        XCTAssertNotNil(decodedState.autonomousPlan)
        XCTAssertEqual(decodedState.autonomousPlan?.id, plan.id)
        XCTAssertEqual(decodedState.autonomousPlan?.steps.count, plan.steps.count)

        // Restoring orchestrator validates the autonomous plan
        let restored = try ResearchOrchestrator(restoring: decodedState)
        XCTAssertEqual(restored.state.autonomousPlan?.projectID, plan.projectID)
    }

    func testRejectsInvalidAutonomousPlanInOrchestratorRestoration() throws {
        var state = ResearchOrchestratorState(maximumActions: 16)
        // Corrupt plan: invalid confidence > 1.0
        var invalidHypothesis = AutonomousResearchHypothesis(
            category: .entryPointAndControlFlow,
            statement: "Invalid",
            confidence: 2.5, // invalid
            uncertaintyStatement: "None"
        )
        invalidHypothesis.confidence = 2.5 // bypass init clamp

        let invalidPlan = AutonomousResearchPlan(
            projectID: "proj-inv-01",
            binarySHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            goal: AutonomousResearchGoal(id: "g", title: "t", description: "d", targetDepth: .quick, scope: "s"),
            hypotheses: [invalidHypothesis]
        )

        state.autonomousPlan = invalidPlan
        XCTAssertThrowsError(try ResearchOrchestrator(restoring: state)) { error in
            guard case ResearchOrchestratorError.invalidPersistedState(let msg) = error else {
                XCTFail("Expected invalidPersistedState error, got \(error)")
                return
            }
            XCTAssertTrue(msg.contains("自主研究计划结构无效"))
        }
    }

    func testPlanningContextFormattingBoundedLength() throws {
        let facts = makeFacts()
        let plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-fmt-01",
            facts: facts,
            depth: .deep
        )

        let context = AutonomousResearchPlanner.formatPlanningContext(plan: plan, facts: facts, maxCharacters: 1_000)
        XCTAssertLessThanOrEqual(context.count, 1_000)
        XCTAssertTrue(context.contains("Autonomous Research Plan"))
        XCTAssertTrue(context.contains("科学研究假设"))
        XCTAssertTrue(context.contains("计划执行步骤"))
    }

    func testEndToEndAutonomousPlanAdvancementWithVerifiedEvidence() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-e2e-01",
            facts: facts,
            depth: .deep
        )

        XCTAssertEqual(plan.completedStepsCount, 1)

        // 1. Ghidra Decompilation Evidence
        let ghidraEv = Evidence(
            id: "ev-ghidra",
            kind: .derived,
            title: "Ghidra 函数恢复完成",
            detail: "恢复了 50 个函数",
            source: "SkillExecutor / ghidra-function-recovery v12.2",
            provenance: EvidenceProvenance(projectID: plan.projectID, binarySHA256: facts.sha256, tool: "ghidra-function-recovery")
        )
        plan = AutonomousResearchPlanner.updatePlanWithEvidence(plan: plan, newEvidence: [ghidraEv], observations: [])
        XCTAssertEqual(plan.steps[1].status, .completed)

        // 2. Function Prioritization Evidence
        let priorityEv = Evidence(
            id: "ev-priority",
            kind: .derived,
            title: "函数复核优先级",
            detail: "_auth_check · score 85",
            source: "SkillExecutor / function-prioritization v1.0",
            provenance: EvidenceProvenance(projectID: plan.projectID, binarySHA256: facts.sha256, tool: "function-prioritization")
        )
        plan = AutonomousResearchPlanner.updatePlanWithEvidence(plan: plan, newEvidence: [priorityEv], observations: [])
        XCTAssertEqual(plan.steps[2].status, .completed)

        // 3. Static Call Graph Evidence
        let callGraphEv = Evidence(
            id: "ev-callgraph",
            kind: .derived,
            title: "静态调用图构建完成",
            detail: "已分析 12 个调用边",
            source: "SkillExecutor / call-graph-analysis v1.0",
            provenance: EvidenceProvenance(projectID: plan.projectID, binarySHA256: facts.sha256, tool: "call-graph-analysis")
        )
        plan = AutonomousResearchPlanner.updatePlanWithEvidence(plan: plan, newEvidence: [callGraphEv], observations: [])
        XCTAssertEqual(plan.steps[3].status, .completed)

        // 4. Constraint Solving Evidence
        let constraintEv = Evidence(
            id: "ev-constraint",
            kind: .derived,
            title: "核心分支谓词提取与求解完成",
            detail: "Z3 已求出输入 x=7 满足分支条件",
            source: "SkillExecutor / bounded-constraint-solving v1.0",
            provenance: EvidenceProvenance(projectID: plan.projectID, binarySHA256: facts.sha256, tool: "bounded-constraint-solving")
        )
        plan = AutonomousResearchPlanner.updatePlanWithEvidence(plan: plan, newEvidence: [constraintEv], observations: [])
        XCTAssertEqual(plan.steps[5].status, .completed)

        // 5. CEGIS Validation Evidence (Verified)
        let cegisEv = Evidence(
            id: "ev-cegis",
            kind: .verified,
            title: "CEGIS 有限域候选已验证",
            detail: "有限域内 256 个输入与参考程序一致",
            source: "SkillExecutor / bounded-cegis v1.0",
            provenance: EvidenceProvenance(projectID: plan.projectID, binarySHA256: facts.sha256, tool: "bounded-cegis", verificationScope: "signed 8-bit [0, 255]")
        )
        plan = AutonomousResearchPlanner.updatePlanWithEvidence(plan: plan, newEvidence: [cegisEv], observations: [])
        XCTAssertEqual(plan.steps[6].status, .completed)

        // Hypotheses must reflect supported state from Verified evidence
        let supportedHypotheses = plan.hypotheses.filter { $0.status == .supported }
        XCTAssertFalse(supportedHypotheses.isEmpty, "Verified 证据必须支持对应的科学研究假设")
    }

    func testActiveAutomataLearningUpdatesStepsAndHypotheses() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-automata-01",
            facts: facts,
            depth: .deep
        )

        // Add a step for activeAutomataLearning
        let automataStep = AutonomousResearchPlanStep(
            phaseIndex: 7,
            title: "状态机学习实验",
            skill: .activeAutomataLearning,
            rationale: "测试状态转移",
            expectedUncertaintyReduction: "恢复状态图",
            requiredEvidenceKinds: [.derived]
        )
        plan.steps.append(automataStep)

        let automataEv = Evidence(
            id: "ev-automata-01",
            kind: .derived,
            title: "状态模型已恢复",
            detail: "恢复 2 个状态和 4 条转移。工件 SHA-256：abcd",
            source: "SkillExecutor / active-automata-learning",
            provenance: EvidenceProvenance(projectID: plan.projectID, binarySHA256: facts.sha256, tool: "active-automata-learning")
        )

        plan = AutonomousResearchPlanner.updatePlanWithEvidence(
            plan: plan,
            newEvidence: [automataEv],
            observations: []
        )

        let completedAutomataStep = try XCTUnwrap(plan.steps.first { $0.skill == .activeAutomataLearning })
        XCTAssertEqual(completedAutomataStep.status, .completed)
        XCTAssertTrue(completedAutomataStep.producedEvidenceIDs.contains("ev-automata-01"))
    }

    func testDeepReplanningProposesActiveAutomataWhenConstraintsAreCompleted() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-replan-02",
            facts: facts,
            depth: .deep
        )

        // Mark constraintSolving step as completed
        if let idx = plan.steps.firstIndex(where: { $0.skill == .constraintSolving }) {
            plan.steps[idx].status = .completed
        }

        let replanned = AutonomousResearchPlanner.replanAfterStagnation(
            plan: plan,
            reason: "动态符号执行不可达",
            facts: facts
        )

        XCTAssertEqual(replanned.replanCount, 1)
        let lastStep = try XCTUnwrap(replanned.steps.last)
        XCTAssertEqual(lastStep.skill, .activeAutomataLearning)
        XCTAssertTrue(lastStep.title.contains("状态机主动推断"))
    }

    func testDeepReplanningProposesDifferentialWhenAutomataCompleted() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-replan-03",
            facts: facts,
            depth: .deep
        )

        // Mark constraintSolving and activeAutomataLearning as completed
        if let idx = plan.steps.firstIndex(where: { $0.skill == .constraintSolving }) {
            plan.steps[idx].status = .completed
        }
        plan.steps.append(AutonomousResearchPlanStep(
            phaseIndex: 7,
            title: "状态机学习实验",
            skill: .activeAutomataLearning,
            rationale: "测试",
            expectedUncertaintyReduction: "减少未知状态",
            status: .completed
        ))

        let replanned = AutonomousResearchPlanner.replanAfterStagnation(
            plan: plan,
            reason: "状态机已收敛但关键逻辑分支仍未解析",
            facts: facts
        )

        XCTAssertEqual(replanned.replanCount, 1)
        let lastStep = try XCTUnwrap(replanned.steps.last)
        XCTAssertEqual(lastStep.skill, .differentialExecution)
        XCTAssertTrue(lastStep.title.contains("执行行为对比"))
    }

    func testDeepReplanningProposesDynamicSlicingWhenDifferentialCompleted() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-replan-04",
            facts: facts,
            depth: .deep
        )

        if let idx = plan.steps.firstIndex(where: { $0.skill == .constraintSolving }) {
            plan.steps[idx].status = .completed
        }
        plan.steps.append(AutonomousResearchPlanStep(
            phaseIndex: 7,
            title: "状态机学习实验",
            skill: .activeAutomataLearning,
            rationale: "测试",
            expectedUncertaintyReduction: "减少未知状态",
            status: .completed
        ))
        plan.steps.append(AutonomousResearchPlanStep(
            phaseIndex: 8,
            title: "差分执行对比",
            skill: .differentialExecution,
            rationale: "测试",
            expectedUncertaintyReduction: "减少行为分歧",
            status: .completed
        ))

        let replanned = AutonomousResearchPlanner.replanAfterStagnation(
            plan: plan,
            reason: "差分对比发现稳定执行差异，需定向切片追溯",
            facts: facts
        )

        XCTAssertEqual(replanned.replanCount, 1)
        let lastStep = try XCTUnwrap(replanned.steps.last)
        XCTAssertEqual(lastStep.skill, .dynamicSlicing)
        XCTAssertTrue(lastStep.title.contains("反向因果数据依赖切片"))
    }

    func testDynamicHypothesisFormulationFromConstraintEvidence() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-dyn-01",
            facts: facts,
            depth: .deep
        )
        let initialHypothesesCount = plan.hypotheses.count

        let constraintEv = Evidence(
            id: "ev-constraint-dyn",
            kind: .derived,
            title: "Ghidra 分支约束候选已生成",
            detail: "函数 _auth_check @ 0x100003f40，条件：(param_1 & 1) == 0，分支：true。候选：x=0。有限域 [0, 255] 尚未执行目标进行行为验证。",
            source: "SkillExecutor / bounded-constraint-solving v1.0",
            provenance: EvidenceProvenance(
                projectID: plan.projectID,
                binarySHA256: facts.sha256,
                tool: "bounded-constraint-solving",
                imageRelativeOffset: "0x100003f40"
            )
        )

        plan = AutonomousResearchPlanner.updatePlanWithEvidence(
            plan: plan,
            newEvidence: [constraintEv],
            observations: []
        )

        XCTAssertEqual(plan.hypotheses.count, initialHypothesesCount + 1)
        let targetHyp = try XCTUnwrap(plan.hypotheses.first {
            $0.targetSymbol == "_auth_check" && $0.category == .securityCheckOrConstraint
        })
        XCTAssertEqual(targetHyp.targetOffset, "0x100003f40")
        XCTAssertEqual(targetHyp.status, .testing)
        XCTAssertEqual(targetHyp.confidence, 0.70)
        XCTAssertTrue(targetHyp.supportingEvidenceIDs.contains("ev-constraint-dyn"))
        XCTAssertTrue(targetHyp.isValid)

        // Deduplication: re-evaluating with same evidence must not add duplicates
        plan = AutonomousResearchPlanner.updatePlanWithEvidence(
            plan: plan,
            newEvidence: [constraintEv],
            observations: []
        )
        XCTAssertEqual(plan.hypotheses.count, initialHypothesesCount + 1)
    }

    func testDynamicHypothesisFormulationFromCEGISVerifiedEvidence() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-dyn-02",
            facts: facts,
            depth: .deep
        )

        let cegisEv = Evidence(
            id: "ev-cegis-dyn",
            kind: .verified,
            title: "CEGIS 有限域候选已验证",
            detail: "函数 _decrypt_token @ 0x100004000。候选：sub_token_decrypt；记录 0 个反例、1 轮迭代。有限域内 256 个输入与参考程序一致。",
            source: "SkillExecutor / bounded-cegis v1.0",
            provenance: EvidenceProvenance(
                projectID: plan.projectID,
                binarySHA256: facts.sha256,
                tool: "bounded-cegis",
                imageRelativeOffset: "0x100004000"
            )
        )

        plan = AutonomousResearchPlanner.updatePlanWithEvidence(
            plan: plan,
            newEvidence: [cegisEv],
            observations: []
        )

        let targetHyp = try XCTUnwrap(plan.hypotheses.first {
            $0.targetSymbol == "_decrypt_token" && $0.category == .dataStructureAndState
        })
        XCTAssertEqual(targetHyp.targetOffset, "0x100004000")
        XCTAssertEqual(targetHyp.status, .supported, "Verified 证据应将动态生成的假设标记为 supported")
        XCTAssertEqual(targetHyp.confidence, 0.85)
        XCTAssertTrue(targetHyp.supportingEvidenceIDs.contains("ev-cegis-dyn"))
        XCTAssertTrue(targetHyp.isValid)
    }

    func testDynamicHypothesisFormulationFromInferredEvidenceStrictTierSeparation() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-dyn-03",
            facts: facts,
            depth: .standard
        )

        let aiEv = Evidence(
            id: "ev-ai-dyn",
            kind: .inferred,
            title: "AI 函数语义推测：token_validator",
            detail: "此内容为模型推断，未经行为验证；推测函数用于解析与校验令牌格式。",
            source: "ai-semantic-analysis",
            provenance: EvidenceProvenance(
                projectID: plan.projectID,
                binarySHA256: facts.sha256,
                imageRelativeOffset: "0x100005000"
            )
        )

        plan = AutonomousResearchPlanner.updatePlanWithEvidence(
            plan: plan,
            newEvidence: [aiEv],
            observations: []
        )

        let targetHyp = try XCTUnwrap(plan.hypotheses.first {
            $0.targetSymbol == "token_validator" && $0.category == .highLevelIntent
        })
        XCTAssertEqual(targetHyp.targetOffset, "0x100005000")
        XCTAssertNotEqual(targetHyp.status, .supported, "Inferred 证据严禁将假设标记为 supported")
        XCTAssertEqual(targetHyp.status, .formulated)
        XCTAssertEqual(targetHyp.confidence, 0.50)
        XCTAssertTrue(targetHyp.supportingEvidenceIDs.contains("ev-ai-dyn"))
        XCTAssertTrue(targetHyp.isValid)
    }

    func testHypothesisBudgetEnforcementAt64() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-dyn-04",
            facts: facts,
            depth: .deep
        )

        // Fill hypotheses up to exactly 64
        while plan.hypotheses.count < 64 {
            let idx = plan.hypotheses.count
            plan.hypotheses.append(AutonomousResearchHypothesis(
                id: "filler-\(idx)",
                category: .entryPointAndControlFlow,
                statement: "Filler statement \(idx)",
                targetOffset: "0x\(String(idx * 0x1000, radix: 16))",
                confidence: 0.5,
                uncertaintyStatement: "Filler uncertainty \(idx)"
            ))
        }
        XCTAssertEqual(plan.hypotheses.count, 64)
        XCTAssertTrue(plan.isValid)

        // Attempt to add new hypotheses via evidence
        let newEv = Evidence(
            id: "ev-overflow",
            kind: .derived,
            title: "Ghidra 分支约束候选已生成",
            detail: "函数 _overflow_func @ 0x100009999，条件：x == 0。",
            source: "SkillExecutor / bounded-constraint-solving",
            provenance: EvidenceProvenance(projectID: plan.projectID, binarySHA256: facts.sha256, tool: "bounded-constraint-solving", imageRelativeOffset: "0x100009999")
        )

        plan = AutonomousResearchPlanner.updatePlanWithEvidence(
            plan: plan,
            newEvidence: [newEv],
            observations: []
        )

        XCTAssertEqual(plan.hypotheses.count, 64, "假设数量不得超过 64 的硬性预算上限")
        XCTAssertTrue(plan.isValid, "包含 64 个假设的计划必须始终有效")
    }

    func testExtractTargetUtility() throws {
        // 1. Standard "函数 <name> @ <offset>" format
        let ev1 = Evidence(
            kind: .derived,
            title: "Ghidra 分支约束候选已生成",
            detail: "函数 _auth_check @ 0x100003f40，条件：(param_1 & 1) == 0",
            source: "test"
        )
        let t1 = AutonomousResearchPlanner.extractTarget(from: ev1)
        XCTAssertEqual(t1.symbol, "_auth_check")
        XCTAssertEqual(t1.offset, "0x100003f40")

        // 2. Score format from prioritization
        let ev2 = Evidence(
            kind: .derived,
            title: "函数复核优先级",
            detail: "_decrypt_core · score 92",
            source: "test"
        )
        let t2 = AutonomousResearchPlanner.extractTarget(from: ev2)
        XCTAssertEqual(t2.symbol, "_decrypt_core")

        // 3. AI title inference format
        let ev3 = Evidence(
            kind: .inferred,
            title: "AI 函数语义推测：session_authenticator",
            detail: "推测用于会话校验",
            source: "test"
        )
        let t3 = AutonomousResearchPlanner.extractTarget(from: ev3)
        XCTAssertEqual(t3.symbol, "session_authenticator")

        // 4. Provenance imageRelativeOffset fallback
        let ev4 = Evidence(
            kind: .derived,
            title: "通用切片",
            detail: "切片已生成",
            source: "test",
            provenance: EvidenceProvenance(imageRelativeOffset: "0x100008888")
        )
        let t4 = AutonomousResearchPlanner.extractTarget(from: ev4)
        XCTAssertNil(t4.symbol)
        XCTAssertEqual(t4.offset, "0x100008888")
    }

    func testPlanToMermaidGeneratesValidSyntax() throws {
        let facts = makeFacts()
        var plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-mermaid-01",
            facts: facts,
            depth: .deep
        )

        let initialMermaid = plan.toMermaid()
        XCTAssertTrue(initialMermaid.hasPrefix("flowchart TD"))
        XCTAssertTrue(initialMermaid.contains("subgraph GoalSection [\"🎯 研究总目标\"]"))
        XCTAssertTrue(initialMermaid.contains("GoalNode[\"深度全流程六引擎逆向与反例验证 · 范围: macOS / arm64 · 深度: Deep\"]"))
        XCTAssertTrue(initialMermaid.contains("subgraph PlanSteps"))
        XCTAssertTrue(initialMermaid.contains("subgraph HypothesesGroup"))
        XCTAssertTrue(initialMermaid.contains("GoalNode --> Step_1"))
        XCTAssertTrue(initialMermaid.contains("Step_1 --> Step_2"))
        XCTAssertFalse(initialMermaid.contains("<br/>"), "Mermaid diagram must avoid HTML tags")
        XCTAssertFalse(initialMermaid.contains("<b>"), "Mermaid diagram must avoid HTML tags")

        // Advance a step and verify updated marker
        plan.steps[0].status = .completed
        plan.hypotheses[0].status = .supported
        plan.hypotheses[0].confidence = 0.95

        let updatedMermaid = plan.toMermaid()
        XCTAssertTrue(updatedMermaid.contains("[✓] 1."))
        XCTAssertTrue(updatedMermaid.contains("[已有证据支持 · 95%]"))
    }

    func testPlanToMarkdownReportFormatting() throws {
        let facts = makeFacts()
        let plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-report-01",
            facts: facts,
            depth: .standard
        )

        let report = plan.toMarkdownReport(facts: facts)
        XCTAssertTrue(report.contains("# Autonomous Research Plan & Hypotheses Report"))
        XCTAssertTrue(report.contains("## 1. Research Goal & Scope"))
        XCTAssertTrue(report.contains("- **Goal**: 标准逆向重构与函数语义提取"))
        XCTAssertTrue(report.contains("- **SHA-256**: `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`"))
        XCTAssertTrue(report.contains("## 2. Scientific Hypotheses (2)"))
        XCTAssertTrue(report.contains("| # | 状态 | 置信度 | 类别 | 假设陈述 | 目标减少的不确定性 | 支撑证据数 | 驳回证据数 |"))
        XCTAssertTrue(report.contains("## 3. Autonomous Execution Steps (5)"))
        XCTAssertTrue(report.contains("| # | 状态 | 阶段 | 技能 | 步骤名称 | 预计减少的不确定性 | 产出证据数 | 结果概要 |"))
        XCTAssertTrue(report.contains("## 4. Plan & Hypothesis Flowchart"))
        XCTAssertTrue(report.contains("```mermaid\nflowchart TD"))
    }

    func testZipPackagingIncludesAutonomousResearchPlanReport() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("AutonomousPlanZIP-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let source = directory.appendingPathComponent("fixture.macho")
        try Data("owned fixture bytes".utf8).write(to: source)

        let facts = makeFacts()
        let plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-zip-test",
            facts: facts,
            depth: .deep
        )

        var orchestration = ResearchOrchestratorState(maximumActions: 10)
        orchestration.autonomousPlan = plan

        var project = StudyProject(
            id: "proj-zip-test",
            name: "AutonomousPlanTest",
            originalName: "fixture.macho",
            sourcePath: source.path,
            createdAt: .now,
            updatedAt: .now,
            state: .completed,
            depth: .deep,
            stage: "完成",
            stageDetail: "分析完成",
            completedStages: ["Ghidra 反编译", "函数优先级"],
            facts: facts,
            evidence: [],
            error: nil,
            exportPath: nil
        )
        project.orchestrationState = orchestration

        let archive = directory.appendingPathComponent("result.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: archive))

        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-l", archive.path])
        XCTAssertEqual(listing.status, 0)
        XCTAssertTrue(listing.stdout.contains("export/reports/autonomous-research-plan.md"),
                      "ZIP archive must contain reports/autonomous-research-plan.md when autonomousPlan is present")

        let planFile = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/reports/autonomous-research-plan.md"])
        XCTAssertEqual(planFile.status, 0)
        XCTAssertTrue(planFile.stdout.contains("# Autonomous Research Plan & Hypotheses Report"))
        XCTAssertTrue(planFile.stdout.contains("flowchart TD"))

        let startHere = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/START_HERE.html"])
        XCTAssertEqual(startHere.status, 0)
        XCTAssertTrue(startHere.stdout.contains("reports/autonomous-research-plan.md"))

        let arch = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/reports/architecture.md"])
        XCTAssertEqual(arch.status, 0)
        XCTAssertTrue(arch.stdout.contains("reports/autonomous-research-plan.md"))
    }

    @MainActor
    func testCoordinatorReplanAutonomousResearchPersistsToSQLite() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoordinatorReplanTest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let storeRoot = directory.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }

        let source = directory.appendingPathComponent("target.macho")
        try Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: source)

        let facts = makeFacts()
        let plan = AutonomousResearchPlanner.generateInitialPlan(
            projectID: "proj-replan-coord",
            facts: facts,
            depth: .deep
        )

        var orchestration = ResearchOrchestratorState(maximumActions: 10)
        orchestration.autonomousPlan = plan

        var project = StudyProject(
            id: "proj-replan-coord",
            name: "ReplanCoordTest",
            originalName: "target.macho",
            sourcePath: source.path,
            createdAt: .now,
            updatedAt: .now,
            state: .queued,
            depth: .deep,
            stage: "准备中",
            stageDetail: "就绪",
            completedStages: ["文件结构检查"],
            facts: facts,
            evidence: [],
            error: nil,
            exportPath: nil
        )
        project.orchestrationState = orchestration
        try store.save(project)

        let coordinator = ResearchCoordinator(store: store)
        let success = try coordinator.replanAutonomousResearch(
            projectID: "proj-replan-coord",
            reason: "动态探索遭遇未知控制流"
        )
        XCTAssertTrue(success)

        let inMemoryProject = try XCTUnwrap(coordinator.projects.first { $0.id == "proj-replan-coord" })
        let inMemoryPlan = try XCTUnwrap(inMemoryProject.orchestrationState?.autonomousPlan)
        XCTAssertEqual(inMemoryPlan.replanCount, 1)
        XCTAssertEqual(inMemoryPlan.stagnationReason, "动态探索遭遇未知控制流")

        // Reload from SQLite to verify durability across restart
        let reloadedStore = ProjectStore(root: storeRoot)
        defer { try? reloadedStore.close() }
        let reloadedCoordinator = ResearchCoordinator(store: reloadedStore)
        let persistedProject = try XCTUnwrap(reloadedCoordinator.projects.first { $0.id == "proj-replan-coord" })
        let persistedPlan = try XCTUnwrap(persistedProject.orchestrationState?.autonomousPlan)
        XCTAssertEqual(persistedPlan.replanCount, 1)
        XCTAssertEqual(persistedPlan.stagnationReason, "动态探索遭遇未知控制流")
        XCTAssertEqual(persistedPlan.steps.count, inMemoryPlan.steps.count)
    }

    @MainActor
    func testCoordinatorExecuteAutonomousPlanStepsAdvancesStopsOnAuthAndIsIdempotentAcrossRestart() async throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("AutonomousExecE2E-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: scratch) }
        let storeRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectDir = storeRoot.appendingPathComponent("proj-exec-e2e", isDirectory: true)
        let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let source = projectDir.appendingPathComponent("fixture.macho")
        let sourceData = Data("owned fixture bytes".utf8)
        try sourceData.write(to: source)
        let actualSHA256 = SHA256.hash(data: sourceData).map { String(format: "%02x", $0) }.joined()

        var facts = makeFacts()
        facts.format = "Mach-O"
        facts.sha256 = actualSHA256
        facts.bytes = Int64(sourceData.count)

        let fn = GhidraFunction(
            name: "_entry_fn",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _entry_fn(int x)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: ["0x100002000"],
            pseudocode: "int _entry_fn(int x) { return x + 1; }"
        )
        let ghidra = GhidraResult(
            schemaVersion: 1,
            program: "fixture.macho",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [fn],
            sha256: facts.sha256
        )
        try JSONEncoder.revo.encode(ghidra).write(to: ghidraDir.appendingPathComponent("functions.json"))

        let ghidraEvidence = Evidence(
            id: "ghidra-ev-exec",
            kind: .derived,
            title: "Ghidra 函数恢复完成",
            detail: "Owned fixture Ghidra output.",
            source: "Ghidra Headless",
            provenance: EvidenceProvenance(
                projectID: "proj-exec-e2e",
                binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID,
                architecture: facts.architectures.first,
                tool: "Ghidra Headless",
                toolVersion: "12.2"
            )
        )

        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }
        let project = StudyProject(
            id: "proj-exec-e2e",
            name: "AutonomousExecE2E",
            originalName: "fixture.macho",
            sourcePath: source.path,
            createdAt: .now,
            updatedAt: .now,
            state: .completed,
            depth: .deep,
            stage: "静态检查完成",
            stageDetail: "Ghidra 完成",
            completedStages: ["Ghidra 反编译"],
            facts: facts,
            evidence: [ghidraEvidence],
            error: nil,
            exportPath: nil
        )
        try store.save(project)

        // 1. Run bounded autonomous plan execution
        let coordinator = ResearchCoordinator(store: store)
        let firstRun = try await coordinator.executeAutonomousPlanSteps(projectID: "proj-exec-e2e", maxSteps: 5)

        // Must have executed callGraphAnalysis and stopped cleanly before unauthorized AI/runtime step
        XCTAssertTrue(firstRun.executedSkills.contains(.callGraphAnalysis), "Expected callGraphAnalysis to execute; got \(firstRun.executedSkills)")
        XCTAssertTrue(firstRun.requiresUserAuthorization, "Must pause for user authorization before AI or runtime execution; stoppedReason=\(firstRun.stoppedReason)")

        let afterFirst = try XCTUnwrap(coordinator.projects.first { $0.id == "proj-exec-e2e" })
        XCTAssertEqual(afterFirst.evidence.filter { $0.title == "静态调用图已建立" }.count, 1)
        XCTAssertEqual(afterFirst.orchestrationState?.stopReason, .waitingForRemoteDataAuthorization)

        // 2. Simulate app restart by reloading from SQLite
        let restartedStore = ProjectStore(root: storeRoot)
        defer { try? restartedStore.close() }
        let restartedCoordinator = ResearchCoordinator(store: restartedStore)
        let secondRun = try await restartedCoordinator.executeAutonomousPlanSteps(projectID: "proj-exec-e2e", maxSteps: 5)

        // Must NOT re-run callGraphAnalysis; must immediately pause at the same authorization gate
        XCTAssertTrue(secondRun.executedSkills.isEmpty, "Restarted run must not repeat completed steps; got \(secondRun.executedSkills)")
        XCTAssertTrue(secondRun.requiresUserAuthorization)

        let afterRestart = try XCTUnwrap(restartedCoordinator.projects.first { $0.id == "proj-exec-e2e" })
        XCTAssertEqual(afterRestart.evidence.filter { $0.title == "静态调用图已建立" }.count, 1)

        // 3. Export offline ZIP and verify integrity + callgraph + dossier + autonomous plan report
        let archive = projectDir.appendingPathComponent("e2e-result.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: afterRestart, projectDirectory: projectDir, outputURL: archive))
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path]).status, 0)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertTrue(listing.stdout.contains("export/static-analysis/callgraph.json"))
        XCTAssertTrue(listing.stdout.contains("export/analysis-dossiers/functions/00000-1000.c"))
        XCTAssertTrue(listing.stdout.contains("export/reports/autonomous-research-plan.md"))
    }

    @MainActor
    func testRealCompiledARM64FixtureGhidraToAutonomousPlanRestartAndZIPHashRecomputation() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run real Ghidra 12.2 ARM64 autonomous E2E.")
        }
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RealARM64AutonomousE2E-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: scratch) }
        let storeRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectDir = storeRoot.appendingPathComponent("proj-real-arm64-e2e", isDirectory: true)
        let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        // 1. Compile an owned ARM64 Mach-O fixture from source
        let cSource = projectDir.appendingPathComponent("owned_e2e_fixture.c")
        let binary = projectDir.appendingPathComponent("owned_e2e_fixture")
        let code = """
        #include <stdint.h>
        int64_t helper_scale(int64_t x) {
            return (x * 3) + 1;
        }
        int main(int argc, char **argv) {
            return (int)(helper_scale((int64_t)argc) & 0x7f);
        }
        """
        try code.write(to: cSource, atomically: true, encoding: .utf8)
        let compiled = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", cSource.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compiled.status, 0, compiled.stderr)

        // 2. Real static inspection + real Ghidra 12.2 headless decompilation
        let facts = try StaticAnalyzer.inspect(binary)
        let ghidraResult = try GhidraAdapter.analyze(binary, outputDirectory: ghidraDir)
        XCTAssertFalse(ghidraResult.functions.isEmpty, "Real Ghidra must recover functions from compiled ARM64 fixture")

        let ghidraEvidence = Evidence(
            id: "ghidra-real-e2e",
            kind: .derived,
            title: "Ghidra 函数恢复完成",
            detail: "Real Ghidra 12.2 on owned compiled ARM64 fixture.",
            source: "Ghidra Headless",
            provenance: EvidenceProvenance(
                projectID: "proj-real-arm64-e2e",
                binarySHA256: ghidraResult.sha256,
                imageUUID: facts.imageUUID,
                architecture: ghidraResult.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless",
                toolVersion: "12.2",
                analysisSliceSHA256: ghidraResult.analysisSliceSHA256
            )
        )

        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }
        let project = StudyProject(
            id: "proj-real-arm64-e2e",
            name: "RealARM64AutonomousE2E",
            originalName: binary.lastPathComponent,
            sourcePath: binary.path,
            createdAt: .now,
            updatedAt: .now,
            state: .completed,
            depth: .deep,
            stage: "静态检查完成",
            stageDetail: "Ghidra 反编译完成",
            completedStages: ["Ghidra 反编译"],
            facts: facts,
            evidence: [ghidraEvidence],
            error: nil,
            exportPath: nil
        )
        try store.save(project)

        // 3. Coordinator executes bounded autonomous plan steps -> invokes real callGraphAnalysis -> pauses before AI/runtime
        let coordinator = ResearchCoordinator(store: store)
        let run1 = try await coordinator.executeAutonomousPlanSteps(projectID: "proj-real-arm64-e2e", maxSteps: 5)
        XCTAssertTrue(run1.executedSkills.contains(.callGraphAnalysis))
        XCTAssertTrue(run1.requiresUserAuthorization)

        // 4. Restart from SQLite -> must NOT repeat callGraphAnalysis
        let restartedStore = ProjectStore(root: storeRoot)
        defer { try? restartedStore.close() }
        let restarted = ResearchCoordinator(store: restartedStore)
        let run2 = try await restarted.executeAutonomousPlanSteps(projectID: "proj-real-arm64-e2e", maxSteps: 5)
        XCTAssertTrue(run2.executedSkills.isEmpty)
        XCTAssertTrue(run2.requiresUserAuthorization)

        let finalProject = try XCTUnwrap(restarted.projects.first { $0.id == "proj-real-arm64-e2e" })
        XCTAssertEqual(finalProject.evidence.filter { $0.title == "静态调用图已建立" }.count, 1)

        // 5. Export ZIP and independently recompute manifest SHA-256 hashes from extracted bytes
        let archive = projectDir.appendingPathComponent("real-arm64-e2e.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: finalProject, projectDirectory: projectDir, outputURL: archive))
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path]).status, 0)

        let manifestOut = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/manifest.json"])
        XCTAssertEqual(manifestOut.status, 0)
        let manifestJSON = try XCTUnwrap(try JSONSerialization.jsonObject(with: manifestOut.stdoutData) as? [String: Any])
        let manifestFiles = try XCTUnwrap(manifestJSON["files"] as? [[String: Any]])
        XCTAssertTrue(manifestFiles.contains { ($0["path"] as? String) == "static-analysis/callgraph.json" })
        XCTAssertTrue(manifestFiles.contains { ($0["path"] as? String) == "reports/autonomous-research-plan.md" })
        XCTAssertTrue(manifestFiles.contains { ($0["path"] as? String)?.hasPrefix("analysis-dossiers/functions/") == true })

        // Independently recompute SHA-256 for representative entries from the unzipped bytes
        for keyPath in ["static-analysis/callgraph.json", "reports/autonomous-research-plan.md", "analysis-dossiers/README.md"] {
            let entry = try XCTUnwrap(manifestFiles.first { ($0["path"] as? String) == keyPath })
            let expectedHash = try XCTUnwrap(entry["sha256"] as? String)
            let extracted = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/\(keyPath)"])
            XCTAssertEqual(extracted.status, 0)
            let actualHash = SHA256.hash(data: extracted.stdoutData).map { String(format: "%02x", $0) }.joined()
            XCTAssertEqual(actualHash, expectedHash, "Manifest SHA-256 mismatch for \(keyPath)")
        }
    }
}
