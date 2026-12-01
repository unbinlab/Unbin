import XCTest
import CryptoKit
import Darwin
@testable import RevoReverse

extension WorkflowTests {
    func testCoordinatorCapturesAuthorizedRuntimeInputsAndExportsRealDifferentialCoverage() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoRuntimeDifferential-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "runtime-diff-project"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixture = Bundle.module.url(forResource: "DifferentialFixture", withExtension: "c", subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("DifferentialFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-fprofile-instr-generate",
            "-fcoverage-mapping", "-o", binary.path, fixture.path], timeout: 60)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        XCTAssertEqual(facts.platform, "macOS")
        XCTAssertTrue(facts.architectures.contains("arm64"))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Runtime differential fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        let baseline = RuntimeExecutionCondition(id: "idle", inputSequence: [])
        let variant = RuntimeExecutionCondition(id: "tap", inputSequence: ["tap"])

        do {
            _ = try await coordinator.runDifferentialExperiment(projectID: projectID,
                experimentID: "owned-tap-study", baseline: baseline, variant: variant,
                runtimeExecutionAuthorized: false)
            XCTFail("The coordinator must refuse runtime execution without per-experiment authorization")
        } catch {
            XCTAssertEqual(error as? TraceCollectionError, .executionNotAuthorized)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectDirectory.appendingPathComponent("Analysis/ExecutionProfiles").path))

        let cancelled = ProcessCancellationToken()
        cancelled.cancel()
        do {
            _ = try await coordinator.runDifferentialExperiment(projectID: projectID,
                experimentID: "cancelled-owned-study", baseline: baseline, variant: variant,
                runtimeExecutionAuthorized: true, cancellationToken: cancelled)
            XCTFail("A cancelled experiment must stop before launching a run")
        } catch {
            XCTAssertEqual(error as? ProcessRunnerError, .cancelled)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectDirectory.appendingPathComponent("Analysis/ExecutionProfiles").path))

        let resultEvidence = try await coordinator.runDifferentialExperiment(projectID: projectID,
            experimentID: "owned-tap-study", baseline: baseline, variant: variant,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(resultEvidence.kind, .derived)
        XCTAssertTrue(resultEvidence.detail.contains("稳定新增函数 1 个"), resultEvidence.detail)
        XCTAssertTrue(resultEvidence.detail.contains("稳定移除函数 1 个"), resultEvidence.detail)
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let observed = saved.evidence.filter { $0.kind == .observed && $0.title.hasPrefix("运行轨迹已记录") }
        XCTAssertEqual(observed.count, 4)
        XCTAssertTrue(observed.allSatisfy { $0.detail.contains("Revo Reverse 通过") },
            "Real coordinator executions must be identified as target launches, not imported traces.")
        XCTAssertTrue(observed.allSatisfy { !$0.detail.contains("此操作只记录轨迹，不启动目标程序") })
        XCTAssertTrue(saved.evidence.contains { $0.id == resultEvidence.id && $0.kind == .derived })
        XCTAssertTrue(saved.orchestrationState?.actions.contains {
            $0.skill == .differentialExecution && $0.status == .completed
        } == true)

        let tracesRoot = projectDirectory.appendingPathComponent("Analysis/ExecutionTraces")
        let traceURLs = try XCTUnwrap(FileManager.default.enumerator(at: tracesRoot,
            includingPropertiesForKeys: [.isRegularFileKey])?.allObjects.compactMap { $0 as? URL }
            .filter { $0.pathExtension == "json" })
        XCTAssertEqual(traceURLs.count, 4)
        let traces = try traceURLs.map { try JSONDecoder.revo.decode(ExecutionTrace.self, from: Data(contentsOf: $0)) }
        XCTAssertEqual(Set(traces.map(\.experimentID)), ["owned-tap-study"])
        XCTAssertEqual(Set(traces.map(\.binarySHA256)), [facts.sha256])
        XCTAssertEqual(Set(traces.map(\.inputSequence)), [[], ["tap"]])
        XCTAssertTrue(traces.filter { $0.conditionID == "idle" }.allSatisfy {
            $0.events.contains { $0.kind == .function && $0.identifier.contains("idle_action") }
        })
        XCTAssertTrue(traces.filter { $0.conditionID == "tap" }.allSatisfy {
            $0.events.contains { $0.kind == .function && $0.identifier.contains("tap_action") }
                && $0.events.contains { $0.kind == .coverageRegion }
        })

        let duplicate = try await coordinator.runDifferentialExperiment(projectID: projectID,
            experimentID: "owned-tap-study", baseline: baseline, variant: variant,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(duplicate.id, resultEvidence.id)
        let afterRetry = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(afterRetry.evidence.filter { $0.kind == .observed && $0.title.hasPrefix("运行轨迹已记录") }.count, 4)
        let changedVariant = RuntimeExecutionCondition(id: "tap", inputSequence: ["other"])
        do {
            _ = try await coordinator.runDifferentialExperiment(projectID: projectID,
                experimentID: "owned-tap-study", baseline: baseline, variant: changedVariant,
                runtimeExecutionAuthorized: true)
            XCTFail("A stable run ID must reject changed inputs instead of silently replacing evidence")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("已记录的动态运行 ID"), error.localizedDescription)
        }

        let archiveURL = projectDirectory.appendingPathComponent("runtime-differential.zip")
        guard case .zipArchive = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: afterRetry, projectDirectory: projectDirectory, outputURL: archiveURL))) else {
            return XCTFail("ZIP Skill returned an unexpected result type")
        }
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archiveURL.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/dynamic-analysis/traces/"))
        XCTAssertTrue(listing.stdout.contains("export/dynamic-analysis/experiments/"))
        XCTAssertFalse(listing.stdout.contains("DifferentialFixture"), "The private target binary must not enter the archive.")
        let status = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/analysis-status.json"])
        XCTAssertTrue(status.stdout.contains("TRACE_ANALYZED"))
    }

    func testLLVMDifferentialAutomaticallyRoutesChangedGhidraFunctionsToSemanticQueue() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real Ghidra, LLVM and Z3 routing workflow.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoLLVMGhidraConstraintRoute-\(UUID().uuidString)", isDirectory: true)
        let projectDirectory = scratch.appendingPathComponent("Projects/llvm-semantic-route", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        var stores: [ProjectStore] = []
        defer {
            for store in stores { try? store.close() }
            try? FileManager.default.removeItem(at: scratch)
        }

        let fixture = Bundle.module.url(forResource: "DifferentialConstraintFixture", withExtension: "c",
                                         subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("DifferentialConstraintFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", "-g",
            "-fno-inline", "-fprofile-instr-generate", "-fcoverage-mapping", "-o", binary.path, fixture.path], timeout: 60)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(binary)
        XCTAssertEqual(facts.platform, "macOS")
        XCTAssertTrue(facts.architectures.contains("arm64"))
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let analysis = try GhidraAdapter.analyze(binary, outputDirectory: analysisDirectory)
        XCTAssertEqual(analysis.sha256, facts.sha256)
        let changedFunction = try XCTUnwrap(analysis.functions.first {
            $0.name.trimmingCharacters(in: CharacterSet(charactersIn: "_")).lowercased() == "handle_action"
                && $0.decompilationStatus == "decompiled"
                && !$0.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }, "Ghidra must recover the real changed function from the self-compiled fixture.")

        let projectID = "llvm-ghidra-semantic-route"
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "LLVM to Ghidra to Z3 route"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.depth = .deep
        let ghidraEvidence = Evidence(kind: .derived, title: "Ghidra 函数恢复完成",
            detail: "真实 Ghidra Headless 分析；\(analysis.functions.count) 个函数；SHA-256 \(analysis.sha256)。",
            source: "GhidraAdapter.analyze / self-compiled ARM64 fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: analysis.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        stores.append(store)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        let differential = try await coordinator.runDifferentialExperiment(projectID: projectID,
            experimentID: "llvm-semantic-route", baseline: .init(id: "idle", inputSequence: []),
            variant: .init(id: "tap", inputSequence: ["13"]), runtimeExecutionAuthorized: true)
        XCTAssertEqual(differential.kind, .derived)

        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let differentialEvidence = try XCTUnwrap(saved.evidence.first { $0.id == differential.id })
        XCTAssertEqual(differentialEvidence.provenance?.tool, "execution-differential")
        XCTAssertEqual(differentialEvidence.provenance?.binarySHA256, facts.sha256)
        let differentialArtifacts = projectDirectory.appendingPathComponent("Analysis/DifferentialExecution", isDirectory: true)
        let artifactURLs = (FileManager.default.enumerator(at: differentialArtifacts,
            includingPropertiesForKeys: [.isRegularFileKey])?.allObjects.compactMap { $0 as? URL } ?? [])
            .filter { $0.pathExtension == "json" }
        let differentialArtifactURL = try XCTUnwrap(artifactURLs.first { url in
            guard let data = try? Data(contentsOf: url),
                  let artifact = try? JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: data) else {
                return false
            }
            return artifact.result.experimentID == "llvm-semantic-route"
        })
        let differentialArtifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self,
            from: Data(contentsOf: differentialArtifactURL))
        XCTAssertEqual(differentialArtifact.result.addedFunctions, ["DifferentialConstraintFixture.c:handle_action"])
        XCTAssertEqual(differentialArtifact.result.removedFunctions, ["DifferentialConstraintFixture.c:idle_action"])
        let routedTarget = try XCTUnwrap(saved.evidence.first {
            $0.title == "差分目标函数已路由"
                && $0.detail.contains("\(changedFunction.name) @ \(changedFunction.imageRelativeOffset)")
        }, "The stable LLVM function change must route back to its exact Ghidra function.")
        XCTAssertEqual(routedTarget.kind, .derived)
        XCTAssertEqual(routedTarget.provenance?.imageRelativeOffset, changedFunction.imageRelativeOffset)
        XCTAssertEqual(Set(routedTarget.provenance?.relatedEvidenceIDs ?? []),
            Set([differentialEvidence.id, ghidraEvidence.id]))

        let signalID = "semantic-\(facts.sha256)-\(changedFunction.imageRelativeOffset)"
        let semanticAction = try XCTUnwrap(saved.orchestrationState?.actions.first {
            $0.evidenceID == signalID && $0.skill == .aiSemanticAnalysis
                && $0.manifestTrigger == "function.needs.semantic.explanation"
        })
        XCTAssertEqual(semanticAction.status, .queued)
        XCTAssertFalse(semanticAction.requiresRuntimeAuthorization)
        XCTAssertEqual(saved.orchestrationState?.observations.filter { $0.id == signalID }.count, 1)
        XCTAssertFalse(saved.evidence.contains {
            $0.kind == .inferred && $0.provenance?.imageRelativeOffset == changedFunction.imageRelativeOffset
        }, "Routing a semantic action must not claim or fabricate model inference.")
        XCTAssertEqual(saved.evidence.filter { $0.kind == .observed
            && $0.provenance?.tool == "execution-trace"
            && $0.provenance?.experimentID == "llvm-semantic-route" }.count, 4)

        let constraintEvidence = saved.evidence.filter {
            $0.title == "Ghidra 分支约束候选已生成"
                && $0.provenance?.imageRelativeOffset == changedFunction.imageRelativeOffset
        }
        XCTAssertEqual(constraintEvidence.count, 2,
            "Deep differential follow-up should solve both directions of the changed function's one branch.")
        XCTAssertTrue(constraintEvidence.allSatisfy {
            $0.kind == .derived && $0.provenance?.relatedEvidenceIDs == [ghidraEvidence.id]
                && $0.detail.contains("尚未执行目标")
        })
        let linkedConstraints = saved.evidence.filter { $0.title == "差分目标分支已路由至约束求解" }
        XCTAssertEqual(linkedConstraints.count, constraintEvidence.count)
        for evidence in linkedConstraints {
            let related = try XCTUnwrap(evidence.provenance?.relatedEvidenceIDs)
            XCTAssertEqual(related.count, 3)
            XCTAssertTrue(related.contains(differentialEvidence.id))
            XCTAssertTrue(related.contains(ghidraEvidence.id))
            XCTAssertEqual(related.filter { id in constraintEvidence.contains(where: { $0.id == id }) }.count, 1)
            XCTAssertTrue(evidence.detail.contains("目标程序未在本步骤中执行"))
        }
        XCTAssertEqual(saved.orchestrationState?.actions.filter {
            $0.skill == .constraintSolving && $0.status == .completed
        }.count, constraintEvidence.count)

        let reopenedStore = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        stores.append(reopenedStore)
        let reopened = ResearchCoordinator(store: reopenedStore)
        var restored = try XCTUnwrap(reopened.selected)
        XCTAssertEqual(restored.orchestrationState?.actions.filter { $0.evidenceID == signalID }, [semanticAction])
        XCTAssertTrue(DifferentialSemanticTargetPlanner.matches(
            try XCTUnwrap(restored.evidence.first { $0.id == routedTarget.id }), expected: routedTarget))
        let restoredLinks = restored.evidence.filter { $0.title == "差分目标分支已路由至约束求解" }
        XCTAssertEqual(Set(restoredLinks.map(\.id)), Set(linkedConstraints.map(\.id)))
        for expected in linkedConstraints {
            XCTAssertTrue(DifferentialConstraintRouter.matches(
                try XCTUnwrap(restoredLinks.first { $0.id == expected.id }), expected: expected))
        }

        let replayed = try await reopened.runDifferentialExperiment(projectID: projectID,
            experimentID: "llvm-semantic-route", baseline: .init(id: "idle", inputSequence: []),
            variant: .init(id: "tap", inputSequence: ["13"]), runtimeExecutionAuthorized: true)
        XCTAssertEqual(replayed.id, differential.id)
        restored = try XCTUnwrap(try reopenedStore.all().first { $0.id == projectID })
        let replayedLinks = restored.evidence.filter { $0.title == "差分目标分支已路由至约束求解" }
        XCTAssertEqual(Set(replayedLinks.map(\.id)), Set(linkedConstraints.map(\.id)),
            "SQLite replay must not duplicate routed constraints or evidence.")
        for expected in linkedConstraints {
            XCTAssertTrue(DifferentialConstraintRouter.matches(
                try XCTUnwrap(replayedLinks.first { $0.id == expected.id }), expected: expected))
        }
        XCTAssertEqual(restored.evidence.filter { $0.kind == .observed
            && $0.provenance?.tool == "execution-trace"
            && $0.provenance?.experimentID == "llvm-semantic-route" }.count, 4,
            "Replaying saved differential evidence must not run the fixture again.")

        let archive = projectDirectory.appendingPathComponent("llvm-ghidra-semantic-route.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: restored,
            projectDirectory: projectDirectory, outputURL: archive))
        let archiveCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(archiveCheck.status, 0, archiveCheck.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        let paths = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
        XCTAssertFalse(paths.contains { $0.hasSuffix("/DifferentialConstraintFixture") })
        let evidencePath = try XCTUnwrap(paths.first { $0.hasSuffix("/evidence.json") })
        let exportedEvidenceData = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, evidencePath])
        XCTAssertEqual(exportedEvidenceData.status, 0, exportedEvidenceData.stderr)
        let exportedEvidence = try JSONDecoder.revo.decode([Evidence].self, from: exportedEvidenceData.stdoutData)
        XCTAssertTrue(DifferentialSemanticTargetPlanner.matches(
            try XCTUnwrap(exportedEvidence.first { $0.id == routedTarget.id }), expected: routedTarget))
        let exportedLinks = exportedEvidence.filter { $0.title == "差分目标分支已路由至约束求解" }
        XCTAssertEqual(Set(exportedLinks.map(\.id)), Set(linkedConstraints.map(\.id)))
        for expected in linkedConstraints {
            XCTAssertTrue(DifferentialConstraintRouter.matches(
                try XCTUnwrap(exportedLinks.first { $0.id == expected.id }), expected: expected))
        }
        let constraintPaths = paths.filter {
            $0.contains("causal-analysis/path-constraints/") && $0.hasSuffix(".json")
        }
        XCTAssertEqual(constraintPaths.count, constraintEvidence.count)
        for path in constraintPaths {
            let output = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, path])
            XCTAssertEqual(output.status, 0, output.stderr)
            let artifact = try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: output.stdoutData)
            XCTAssertTrue(constraintEvidence.contains(where: { $0.id == artifact.evidenceID }))
        }
        let orchestrationPath = try XCTUnwrap(paths.first { $0.hasSuffix("/orchestration.json") })
        let exportedOrchestrationData = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, orchestrationPath])
        XCTAssertEqual(exportedOrchestrationData.status, 0, exportedOrchestrationData.stderr)
        let exportedOrchestration = try XCTUnwrap(JSONDecoder().decode(
            WorkflowOrchestrationEnvelope.self, from: exportedOrchestrationData.stdoutData).state)
        XCTAssertEqual(exportedOrchestration.actions.filter { $0.evidenceID == signalID }, [semanticAction])
    }

    func testRealNumericDifferentialProposesUnexecutedMidpointAndExportsIt() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoNumericExperimentPlan-\(UUID().uuidString)", isDirectory: true)
        let directory = scratch.appendingPathComponent("Projects/numeric", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let fixture = Bundle.module.url(forResource: "NumericDifferentialFixture", withExtension: "c",
                                         subdirectory: "Fixtures")!
        let binary = directory.appendingPathComponent("NumericDifferentialFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-fprofile-instr-generate",
            "-fcoverage-mapping", "-o", binary.path, fixture.path], timeout: 60)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        XCTAssertEqual(facts.platform, "macOS")
        XCTAssertTrue(facts.architectures.contains("arm64"))

        var project = recoveryProject(state: .completed)
        project.id = "numeric-differential-plan"
        project.name = "Owned numeric differential fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        let store = ProjectStore(root: directory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        // This explicitly authorized run executes only the self-compiled fixture at 0 and 8.
        // The planner may propose 4, but this test verifies that proposal is not executed.
        let evidence = try await coordinator.runDifferentialExperiment(projectID: project.id,
            experimentID: "numeric-midpoint-source", baseline: .init(id: "input-0", inputSequence: ["0"]),
            variant: .init(id: "input-8", inputSequence: ["8"]), repeatCount: 2,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(evidence.kind, .derived)
        XCTAssertTrue(evidence.detail.contains("已提出 1 条后续实验草案"), evidence.detail)

        let saved = try XCTUnwrap(try store.all().first { $0.id == project.id })
        let observed = saved.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == "numeric-midpoint-source"
        }
        XCTAssertEqual(observed.count, 4)
        XCTAssertEqual(Set(observed.compactMap(\.provenance?.executionRunID)).count, 4)
        let tracesRoot = directory.appendingPathComponent("Analysis/ExecutionTraces")
        let traceURLs = try XCTUnwrap(FileManager.default.enumerator(at: tracesRoot,
            includingPropertiesForKeys: [.isRegularFileKey])?.allObjects.compactMap { $0 as? URL }
            .filter { $0.pathExtension == "json" })
        let traces = try traceURLs.map { try JSONDecoder.revo.decode(ExecutionTrace.self, from: Data(contentsOf: $0)) }
        XCTAssertEqual(traces.count, 4)
        XCTAssertEqual(Set(traces.map(\.inputSequence)), [["0"], ["8"]])
        XCTAssertFalse(traces.contains { $0.inputSequence == ["4"] },
            "An experiment proposal must not execute the target without a new explicit authorization.")

        let experimentDigest = SHA256.hash(data: Data("numeric-midpoint-source".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let conditionDigest = SHA256.hash(data: Data("input-0\u{1f}input-8".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let artifactURL = directory.appendingPathComponent(
            "Analysis/DifferentialExecution/\(experimentDigest)/\(conditionDigest).json")
        let artifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self,
            from: Data(contentsOf: artifactURL))
        XCTAssertEqual(artifact.schemaVersion, 3)
        XCTAssertEqual(artifact.collectionContext,
            DifferentialCollectionContext(adapter: .llvmProfile, symbol: nil))
        let plan = try XCTUnwrap(artifact.experimentPlan)
        let proposal = try XCTUnwrap(plan.proposals.first)
        XCTAssertEqual(proposal.kind, .numericMidpoint)
        XCTAssertEqual(proposal.baseline.inputSequence, ["0"])
        XCTAssertEqual(proposal.variant.inputSequence, ["4"])
        XCTAssertEqual(proposal.repeatCount, 2)
        XCTAssertTrue(proposal.requiresRuntimeAuthorization)
        XCTAssertEqual(Set(proposal.sourceRunIDs), Set(traces.map(\.runID)))
        XCTAssertEqual(proposal.sourceEvidenceIDsByRunID, Dictionary(uniqueKeysWithValues:
            observed.compactMap { item in item.provenance?.executionRunID.map { ($0, item.id) } }))

        let restarted = ResearchCoordinator(store: ProjectStore(root: directory.deletingLastPathComponent()))
        XCTAssertEqual(restarted.selected?.evidence.first { $0.id == evidence.id }?.detail, evidence.detail,
            "The planner result and provenance must survive SQLite reload unchanged.")
        let archive = directory.appendingPathComponent("numeric-experiment-plan.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: try XCTUnwrap(restarted.selected),
            projectDirectory: directory, outputURL: archive))
        let check = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(check.status, 0, check.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        let planPath = try XCTUnwrap(listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
            .first { $0.hasSuffix("-proposed-next-experiments.json") })
        let exportedPlan = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, planPath])
        XCTAssertEqual(exportedPlan.status, 0, exportedPlan.stderr)
        XCTAssertEqual(try JSONDecoder.revo.decode(DifferentialExperimentPlan.self,
            from: exportedPlan.stdoutData), plan)
        let exportedArtifactPath = try XCTUnwrap(listing.stdout.split(whereSeparator: \.isNewline)
            .map(String.init).first {
                $0.contains("dynamic-analysis/experiments/") && $0.hasSuffix(".json")
                    && !$0.hasSuffix("-proposed-next-experiments.json")
            })
        let exportedArtifactData = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, exportedArtifactPath])
        XCTAssertEqual(exportedArtifactData.status, 0, exportedArtifactData.stderr)
        let exportedArtifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self,
            from: exportedArtifactData.stdoutData)
        let recomputed = try DifferentialExecution.compare(baseline: exportedArtifact.baseline,
            variant: exportedArtifact.variant)
        XCTAssertEqual(recomputed, exportedArtifact.result)
        XCTAssertEqual(ExperimentPlanner.plan(projectID: project.id, binarySHA256: facts.sha256,
            baseline: exportedArtifact.baseline, variant: exportedArtifact.variant, result: recomputed,
            sourceEvidenceIDsByRunID: exportedArtifact.sourceEvidenceIDsByRunID,
            collectionContext: exportedArtifact.collectionContext), plan,
            "The exported next-experiment plan must independently recompute from its source traces.")
        XCTAssertFalse(listing.stdout.contains(binary.lastPathComponent),
            "The controlled target executable must not be packaged.")

        let (reloadedProposal, reloadedContext) = try restarted.loadDifferentialExperimentProposal(
            projectID: project.id, evidenceID: evidence.id, proposalID: proposal.id)
        XCTAssertEqual(reloadedProposal, proposal)
        XCTAssertEqual(reloadedContext, artifact.collectionContext)
        let followUp = try await restarted.runDifferentialExperiment(projectID: project.id,
            experimentID: proposal.experimentID, baseline: proposal.baseline, variant: proposal.variant,
            repeatCount: proposal.repeatCount, runtimeExecutionAuthorized: true,
            sourceDifferentialEvidenceID: evidence.id, sourceProposalID: proposal.id)
        XCTAssertEqual(followUp.kind, .derived)
        let completed = try XCTUnwrap(try store.all().first { $0.id == project.id })
        let followUpTraces = tracesRoot.appendingPathComponent(
            SHA256.hash(data: Data(proposal.experimentID.utf8)).map { String(format: "%02x", $0) }.joined(),
            isDirectory: true)
        let childURLs = try XCTUnwrap(FileManager.default.enumerator(at: followUpTraces,
            includingPropertiesForKeys: [.isRegularFileKey])?.allObjects.compactMap { $0 as? URL }
            .filter { $0.pathExtension == "json" })
        let childTraces = try childURLs.map { try JSONDecoder.revo.decode(ExecutionTrace.self,
            from: Data(contentsOf: $0)) }
        XCTAssertEqual(childTraces.count, 4)
        XCTAssertTrue(childTraces.allSatisfy { $0.parentProposalID == proposal.id
            && $0.parentDifferentialEvidenceID == evidence.id })
        let childObserved = completed.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == proposal.experimentID
        }
        XCTAssertEqual(childObserved.count, 4)
        XCTAssertTrue(childObserved.allSatisfy { $0.provenance?.relatedEvidenceIDs == [evidence.id] })

        let chainedArchive = directory.appendingPathComponent("numeric-experiment-chain.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: completed,
            projectDirectory: directory, outputURL: chainedArchive))
        let chainedCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", chainedArchive.path])
        XCTAssertEqual(chainedCheck.status, 0, chainedCheck.stderr)
        let childTraceURL = try XCTUnwrap(childURLs.first)
        let originalChildBytes = try Data(contentsOf: childTraceURL)
        var forgedChild = try JSONDecoder.revo.decode(ExecutionTrace.self, from: originalChildBytes)
        forgedChild.parentProposalID = "forged-proposal"
        try JSONEncoder.revo.encode(forgedChild).write(to: childTraceURL, options: .atomic)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: completed,
            projectDirectory: directory, outputURL: directory.appendingPathComponent("tampered-chain.zip"))),
            "ZIP export must reject a detached parent-proposal trace.")
        try originalChildBytes.write(to: childTraceURL, options: .atomic)
    }

    func testDifferentialProposalResumeRequiresFreshAuthorizationAndPreservesLineage() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoProposalResume-\(UUID().uuidString)", isDirectory: true)
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let directory = root.appendingPathComponent("proposal-resume", isDirectory: true)
        let ledgerURL = scratch.appendingPathComponent("target-invocations.txt")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let escapedLedgerPath = ledgerURL.path
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let sourceURL = scratch.appendingPathComponent("proposal-resume-fixture.c")
        let source = """
        #include <stdio.h>
        #include <stdlib.h>
        __attribute__((noinline, used)) static int low_path(void) { volatile int marker = 11; return marker; }
        __attribute__((noinline, used)) static int high_path(void) { volatile int marker = 23; return marker; }
        int main(int argc, char **argv) {
          if (argc < 2) return 2;
          int value = atoi(argv[1]);
          FILE *ledger = fopen("\(escapedLedgerPath)", "a");
          if (ledger == NULL) return 3;
          fprintf(ledger, "%d\\n", value);
          fclose(ledger);
          if (value > 5) return high_path() == 23 ? 0 : 1;
          return low_path() == 11 ? 0 : 1;
        }
        """
        try source.write(to: sourceURL, atomically: true, encoding: .utf8)
        let binary = directory.appendingPathComponent("proposal-resume-fixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0",
            "-fprofile-instr-generate", "-fcoverage-mapping", "-o", binary.path, sourceURL.path], timeout: 60)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        XCTAssertEqual(facts.platform, "macOS")
        XCTAssertTrue(facts.architectures.contains("arm64"))

        var project = recoveryProject(state: .completed)
        project.id = "proposal-resume"
        project.name = "Owned proposal resume fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        let store = ProjectStore(root: root)
        try store.save(project)
        let initialCoordinator = ResearchCoordinator(store: store)
        let sourceEvidence = try await initialCoordinator.runDifferentialExperiment(projectID: project.id,
            experimentID: "proposal-resume-source",
            baseline: .init(id: "input-0", inputSequence: ["0"]),
            variant: .init(id: "input-8", inputSequence: ["8"]),
            repeatCount: 2, runtimeExecutionAuthorized: true)
        XCTAssertEqual(try String(contentsOf: ledgerURL, encoding: .utf8)
            .split(whereSeparator: \.isNewline).map(String.init), ["0", "0", "8", "8"])

        let sourceArtifact = try initialCoordinator.loadDifferentialExecutionArtifact(
            projectID: project.id, evidenceID: sourceEvidence.id)
        let proposal = try XCTUnwrap(sourceArtifact.experimentPlan?.proposals.first)
        let persistedSource = try XCTUnwrap(try store.all().first { $0.id == project.id })
        let sourceIntent = try XCTUnwrap(persistedSource.orchestrationState?.differentialProposalIntents?.first {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })
        XCTAssertEqual(sourceIntent.status, .awaitingAuthorization)
        XCTAssertNil(sourceIntent.childDifferentialEvidenceID)
        XCTAssertEqual(persistedSource.orchestrationState?.stopReason, .waitingForRuntimeAuthorization)
        XCTAssertEqual(proposal.kind, .numericMidpoint)
        XCTAssertEqual(proposal.baseline.inputSequence, ["0"])
        XCTAssertEqual(proposal.variant.inputSequence, ["4"])
        XCTAssertTrue(proposal.requiresRuntimeAuthorization)
        let (reloadedProposal, context) = try ResearchCoordinator(store: ProjectStore(root: root))
            .loadDifferentialExperimentProposal(projectID: project.id,
                evidenceID: sourceEvidence.id, proposalID: proposal.id)
        XCTAssertEqual(reloadedProposal, proposal)
        XCTAssertEqual(context, sourceArtifact.collectionContext)
        func childTraceArtifactURL(_ runID: String) -> URL {
            let experimentDigest = SHA256.hash(data: Data(proposal.experimentID.utf8))
                .map { String(format: "%02x", $0) }.joined()
            let runDigest = SHA256.hash(data: Data(runID.utf8))
                .map { String(format: "%02x", $0) }.joined()
            return directory.appendingPathComponent("Analysis/ExecutionTraces/\(experimentDigest)/\(runDigest).json")
        }
        func captureActionEvidenceID(_ runID: String) -> String {
            let experimentDigest = SHA256.hash(data: Data(proposal.experimentID.utf8))
                .map { String(format: "%02x", $0) }.joined()
            let runDigest = SHA256.hash(data: Data(runID.utf8))
                .map { String(format: "%02x", $0) }.joined()
            return "execution-run-\(experimentDigest.prefix(20))-\(runDigest.prefix(20))-capture"
        }

        let firstResume = ResearchCoordinator(store: ProjectStore(root: root))
        let cancellation = ProcessCancellationToken()
        do {
            _ = try await firstResume.runDifferentialExperiment(projectID: project.id,
                experimentID: proposal.experimentID, baseline: proposal.baseline,
                variant: proposal.variant, repeatCount: proposal.repeatCount,
                runtimeExecutionAuthorized: true, cancellationToken: cancellation,
                sourceDifferentialEvidenceID: sourceEvidence.id, sourceProposalID: proposal.id,
                onRunCompleted: { _, completed, _ in
                    if completed == 1 { cancellation.cancel() }
                })
            XCTFail("The child experiment should stop after its first committed sample.")
        } catch {
            XCTAssertEqual(error as? ProcessRunnerError, .cancelled)
        }
        let afterCancellation = try XCTUnwrap(try store.all().first { $0.id == project.id })
        let cancelledIntent = try XCTUnwrap(afterCancellation.orchestrationState?.differentialProposalIntents?.first {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })
        XCTAssertEqual(cancelledIntent.status, .awaitingAuthorization,
            "Cancellation must return the plan to a fresh-authorization boundary.")
        let childObservedAfterCancellation = afterCancellation.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == proposal.experimentID
        }
        XCTAssertEqual(childObservedAfterCancellation.count, 1)
        XCTAssertEqual(try String(contentsOf: ledgerURL, encoding: .utf8)
            .split(whereSeparator: \.isNewline).map(String.init), ["0", "0", "8", "8", "0"])
        let firstChildTrace = try XCTUnwrap(childObservedAfterCancellation.first?.provenance?.executionRunID)
        let firstChildTraceURL = childTraceArtifactURL(firstChildTrace)
        let firstChildTraceRecord = try JSONDecoder.revo.decode(ExecutionTrace.self,
            from: Data(contentsOf: firstChildTraceURL))
        XCTAssertEqual(firstChildTraceRecord.parentProposalID, proposal.id)
        XCTAssertEqual(firstChildTraceRecord.parentDifferentialEvidenceID, sourceEvidence.id)

        let consentGateCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        do {
            _ = try await consentGateCoordinator.runDifferentialExperiment(projectID: project.id,
                experimentID: proposal.experimentID, baseline: proposal.baseline,
                variant: proposal.variant, repeatCount: proposal.repeatCount,
                runtimeExecutionAuthorized: false,
                sourceDifferentialEvidenceID: sourceEvidence.id, sourceProposalID: proposal.id)
            XCTFail("A restarted follow-up must require fresh authorization before its next target launch.")
        } catch {
            XCTAssertEqual(error as? TraceCollectionError, .executionNotAuthorized)
        }
        let consentBlocked = try XCTUnwrap(try store.all().first { $0.id == project.id })
        let deniedIntent = try XCTUnwrap(consentBlocked.orchestrationState?.differentialProposalIntents?.first {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })
        XCTAssertEqual(deniedIntent.status, .awaitingAuthorization)
        let expectedChildCaptureIDs = Set((0..<2).map { repeatIndex in
            captureActionEvidenceID(DifferentialCaptureIdentity.runID(
                conditionID: proposal.baseline.id, repeatIndex: repeatIndex, context: context))
        })
        let childActionsAfterDenial = consentBlocked.orchestrationState?.actions.filter {
            $0.requiresRuntimeAuthorization && expectedChildCaptureIDs.contains($0.evidenceID)
        } ?? []
        XCTAssertEqual(childActionsAfterDenial.first?.status, .completed)
        XCTAssertEqual(childActionsAfterDenial.count, 1,
            "A denied request must not mutate the scheduler by creating the missing capture action.")
        XCTAssertEqual(try String(contentsOf: ledgerURL, encoding: .utf8)
            .split(whereSeparator: \.isNewline).map(String.init), ["0", "0", "8", "8", "0"],
            "Denied continuation must not launch a missing follow-up sample.")

        let resumedCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        let childEvidence = try await resumedCoordinator.runDifferentialExperiment(projectID: project.id,
            experimentID: proposal.experimentID, baseline: proposal.baseline,
            variant: proposal.variant, repeatCount: proposal.repeatCount,
            runtimeExecutionAuthorized: true,
            sourceDifferentialEvidenceID: sourceEvidence.id, sourceProposalID: proposal.id)
        XCTAssertEqual(childEvidence.kind, .derived)

        let completed = try XCTUnwrap(try store.all().first { $0.id == project.id })
        let completedIntent = try XCTUnwrap(completed.orchestrationState?.differentialProposalIntents?.first {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })
        XCTAssertEqual(completedIntent.status, .completed)
        XCTAssertEqual(completedIntent.childDifferentialEvidenceID, childEvidence.id)
        let reloadedChild = try ResearchCoordinator(store: ProjectStore(root: root))
            .loadDifferentialExecutionArtifact(projectID: project.id, evidenceID: childEvidence.id)
        XCTAssertEqual(reloadedChild.schemaVersion, 4)
        let assessment = try XCTUnwrap(reloadedChild.proposalAssessment)
        XCTAssertEqual(assessment.outcome, .testedInputMatchesParentBaseline)
        XCTAssertTrue(assessment.summary.contains("不证明行为单调"))
        let assessmentEvidenceID = DifferentialProposalAssessment.evidenceID(
            childDifferentialEvidenceID: childEvidence.id, proposalID: proposal.id)
        let assessmentEvidence = try XCTUnwrap(completed.evidence.first { $0.id == assessmentEvidenceID })
        XCTAssertEqual(assessmentEvidence.kind, .derived)
        XCTAssertEqual(Set(assessmentEvidence.provenance?.relatedEvidenceIDs ?? []),
            Set([sourceEvidence.id, childEvidence.id]))
        XCTAssertTrue(assessment.matchesEvidenceRecord(assessmentEvidence,
            childDifferentialEvidenceID: childEvidence.id))

        let childObserved = completed.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == proposal.experimentID
        }
        XCTAssertEqual(childObserved.count, 4)
        XCTAssertTrue(childObserved.allSatisfy { $0.provenance?.relatedEvidenceIDs == [sourceEvidence.id] })
        XCTAssertEqual(Set(childObserved.compactMap(\.provenance?.executionRunID)).count, 4)
        XCTAssertEqual(try String(contentsOf: ledgerURL, encoding: .utf8)
            .split(whereSeparator: \.isNewline).map(String.init), ["0", "0", "8", "8", "0", "0", "4", "4"],
            "Resume must reuse the first committed trace and execute only the three missing samples.")

        for evidence in childObserved {
            let runID = try XCTUnwrap(evidence.provenance?.executionRunID)
            let traceURL = childTraceArtifactURL(runID)
            let trace = try JSONDecoder.revo.decode(ExecutionTrace.self, from: Data(contentsOf: traceURL))
            XCTAssertEqual(trace.parentProposalID, proposal.id)
            XCTAssertEqual(trace.parentDifferentialEvidenceID, sourceEvidence.id)
        }
        let archiveURL = directory.appendingPathComponent("proposal-resume.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: completed,
            projectDirectory: directory, outputURL: archiveURL))
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archiveURL.path])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archiveURL.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        let orchestrationJSON = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path,
            "export/orchestration.json"])
        XCTAssertEqual(orchestrationJSON.status, 0, orchestrationJSON.stderr)
        let exportedState = try XCTUnwrap(JSONDecoder.revo.decode(WorkflowOrchestrationEnvelope.self,
            from: orchestrationJSON.stdoutData).state)
        let exportedIntent = try XCTUnwrap(exportedState.differentialProposalIntents?.first {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })
        XCTAssertEqual(exportedIntent, completedIntent,
            "The offline ZIP must preserve the exact completed proposal state.")

        var tamperedIntentProject = completed
        var tamperedState = try XCTUnwrap(tamperedIntentProject.orchestrationState)
        let tamperedIntentIndex = try XCTUnwrap(tamperedState.differentialProposalIntents?.firstIndex {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })
        tamperedState.differentialProposalIntents?[tamperedIntentIndex].childDifferentialEvidenceID = "missing-child"
        tamperedIntentProject.orchestrationState = tamperedState
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(
            project: tamperedIntentProject, projectDirectory: directory,
            outputURL: directory.appendingPathComponent("proposal-intent-tampered.zip"))),
            "ZIP must reject an intent detached from its child artifact.")
        let childDigest = SHA256.hash(data: Data(proposal.experimentID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let childArtifactPath = try XCTUnwrap(listing.stdout.split(whereSeparator: \.isNewline)
            .map(String.init).first {
                $0.contains("dynamic-analysis/experiments/\(childDigest)/") && $0.hasSuffix(".json")
                    && !$0.hasSuffix("-proposed-next-experiments.json")
            })
        let childArtifactData = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, childArtifactPath])
        XCTAssertEqual(childArtifactData.status, 0, childArtifactData.stderr)
        let exportedChildArtifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self,
            from: childArtifactData.stdoutData)
        XCTAssertEqual(exportedChildArtifact.schemaVersion, 4)
        XCTAssertEqual(exportedChildArtifact.proposalAssessment, assessment)
        XCTAssertEqual(exportedChildArtifact.baseline.count, 2)
        XCTAssertEqual(exportedChildArtifact.variant.count, 2)
        XCTAssertTrue((exportedChildArtifact.baseline + exportedChildArtifact.variant).allSatisfy {
            $0.parentProposalID == proposal.id && $0.parentDifferentialEvidenceID == sourceEvidence.id
        })
        XCTAssertEqual(try DifferentialExecution.compare(baseline: exportedChildArtifact.baseline,
            variant: exportedChildArtifact.variant), exportedChildArtifact.result)
        let provenanceData = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path,
            "export/evidence/provenance.json"])
        XCTAssertEqual(provenanceData.status, 0, provenanceData.stderr)
        let provenanceRecords = try XCTUnwrap(JSONSerialization.jsonObject(with: provenanceData.stdoutData)
            as? [[String: Any]])
        XCTAssertTrue(provenanceRecords.contains { $0["id"] as? String == assessmentEvidenceID })

        let childRelativePath = try XCTUnwrap(childEvidence.source.components(separatedBy: "；").last)
        let savedChildArtifactURL = directory.appendingPathComponent(childRelativePath)
        let originalChildArtifactData = try Data(contentsOf: savedChildArtifactURL)
        var tamperedArtifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self,
            from: originalChildArtifactData)
        tamperedArtifact.proposalAssessment?.outcome = .testedInputShowsNovelBehavior
        let tamperedArtifactData = try JSONEncoder.revo.encode(tamperedArtifact)
        try tamperedArtifactData.write(to: savedChildArtifactURL, options: .atomic)
        var tamperedProject = completed
        guard let childResultEvidenceIndex = tamperedProject.evidence.firstIndex(where: { $0.id == childEvidence.id }) else {
            return XCTFail("The child differential evidence must remain in the project.")
        }
        let originalHash = SHA256.hash(data: originalChildArtifactData)
            .map { String(format: "%02x", $0) }.joined()
        let tamperedHash = SHA256.hash(data: tamperedArtifactData)
            .map { String(format: "%02x", $0) }.joined()
        tamperedProject.evidence[childResultEvidenceIndex].detail = tamperedProject.evidence[childResultEvidenceIndex]
            .detail.replacingOccurrences(of: "工件 SHA-256：\(originalHash)",
                with: "工件 SHA-256：\(tamperedHash)")
        let tamperedArchiveURL = directory.appendingPathComponent("proposal-resume-tampered.zip")
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: tamperedProject,
            projectDirectory: directory, outputURL: tamperedArchiveURL)))

        var legacyArtifact = exportedChildArtifact
        legacyArtifact.schemaVersion = 3
        legacyArtifact.proposalAssessment = nil
        let legacyArtifactData = try JSONEncoder.revo.encode(legacyArtifact)
        try legacyArtifactData.write(to: savedChildArtifactURL, options: .atomic)
        let legacyHash = SHA256.hash(data: legacyArtifactData)
            .map { String(format: "%02x", $0) }.joined()
        var legacyProject = completed
        legacyProject.orchestrationState?.differentialProposalIntents = nil
        legacyProject.evidence.removeAll { $0.id == assessmentEvidenceID }
        guard let legacyResultEvidenceIndex = legacyProject.evidence.firstIndex(where: { $0.id == childEvidence.id }) else {
            return XCTFail("The legacy child differential record must remain in the project.")
        }
        legacyProject.evidence[legacyResultEvidenceIndex].detail = legacyProject.evidence[legacyResultEvidenceIndex]
            .detail.replacingOccurrences(of: "工件 SHA-256：\(originalHash)",
                with: "工件 SHA-256：\(legacyHash)")
        try store.save(legacyProject)
        let legacyCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        let loadedLegacy = try legacyCoordinator.loadDifferentialExecutionArtifact(
            projectID: project.id, evidenceID: childEvidence.id)
        XCTAssertEqual(loadedLegacy.schemaVersion, 3)
        XCTAssertNil(loadedLegacy.proposalAssessment)
        let replayedLegacy = try legacyCoordinator.dispatchDifferentialExecution(projectID: project.id,
            sourceEvidenceIDsByRunID: legacyArtifact.sourceEvidenceIDsByRunID,
            baseline: legacyArtifact.baseline, variant: legacyArtifact.variant,
            collectionContext: legacyArtifact.collectionContext)
        XCTAssertEqual(replayedLegacy.id, childEvidence.id)
        let legacySaved = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertFalse(legacySaved.evidence.contains { $0.id == assessmentEvidenceID },
            "Legacy schema 3 results must not be silently upgraded or relabeled.")
        let legacyArchiveURL = directory.appendingPathComponent("proposal-resume-legacy.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: legacySaved,
            projectDirectory: directory, outputURL: legacyArchiveURL))
        let legacyZipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", legacyArchiveURL.path])
        XCTAssertEqual(legacyZipCheck.status, 0, legacyZipCheck.stderr)
        let legacyExportedChild = try ProcessRunner.run("/usr/bin/unzip", ["-p", legacyArchiveURL.path,
            childArtifactPath])
        XCTAssertEqual(legacyExportedChild.status, 0, legacyExportedChild.stderr)
        let exportedLegacyArtifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self,
            from: legacyExportedChild.stdoutData)
        XCTAssertEqual(exportedLegacyArtifact.schemaVersion, 3)
        XCTAssertNil(exportedLegacyArtifact.proposalAssessment)
        XCTAssertFalse(listing.stdout.contains(binary.lastPathComponent),
            "ZIP must preserve the reproducible experiment while excluding the executable.")
    }

    func testDifferentialProposalLineageSIGKILLRecoveryRequiresFreshAuthorization() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoProposalCrash-\(UUID().uuidString)", isDirectory: true)
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let directory = root.appendingPathComponent("proposal-crash", isDirectory: true)
        let ledgerURL = scratch.appendingPathComponent("target-invocations.txt")
        let readyURL = scratch.appendingPathComponent("first-child-trace-committed")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let escapedLedgerPath = ledgerURL.path
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let sourceURL = scratch.appendingPathComponent("proposal-crash-fixture.c")
        let source = """
        #include <stdio.h>
        #include <stdlib.h>
        __attribute__((noinline, used)) static int low_path(void) { volatile int marker = 11; return marker; }
        __attribute__((noinline, used)) static int high_path(void) { volatile int marker = 23; return marker; }
        int main(int argc, char **argv) {
          if (argc < 2) return 2;
          int value = atoi(argv[1]);
          FILE *ledger = fopen("\(escapedLedgerPath)", "a");
          if (ledger == NULL) return 3;
          fprintf(ledger, "%d\\n", value);
          fclose(ledger);
          if (value > 5) return high_path() == 23 ? 0 : 1;
          return low_path() == 11 ? 0 : 1;
        }
        """
        try source.write(to: sourceURL, atomically: true, encoding: .utf8)
        let binary = directory.appendingPathComponent("proposal-crash-fixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0",
            "-fprofile-instr-generate", "-fcoverage-mapping", "-o", binary.path, sourceURL.path], timeout: 60)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        XCTAssertEqual(facts.platform, "macOS")
        XCTAssertTrue(facts.architectures.contains("arm64"))

        var project = recoveryProject(state: .completed)
        project.id = "proposal-crash"
        project.name = "Owned differential proposal crash fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        let store = ProjectStore(root: root)
        try store.save(project)

        let sourceCoordinator = ResearchCoordinator(store: store)
        let sourceEvidence = try await sourceCoordinator.runDifferentialExperiment(projectID: project.id,
            experimentID: "proposal-crash-source",
            baseline: .init(id: "input-0", inputSequence: ["0"]),
            variant: .init(id: "input-8", inputSequence: ["8"]),
            repeatCount: 2, runtimeExecutionAuthorized: true)
        let sourceArtifact = try sourceCoordinator.loadDifferentialExecutionArtifact(
            projectID: project.id, evidenceID: sourceEvidence.id)
        let proposal = try XCTUnwrap(sourceArtifact.experimentPlan?.proposals.first)
        XCTAssertEqual(proposal.baseline.inputSequence, ["0"])
        XCTAssertEqual(proposal.variant.inputSequence, ["4"])
        XCTAssertEqual(try String(contentsOf: ledgerURL, encoding: .utf8)
            .split(whereSeparator: \.isNewline).map(String.init), ["0", "0", "8", "8"])

        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testDifferentialProposalCrashFixtureChild",
                           Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_PROPOSAL_CRASH_ROOT"] = root.path
        environment["REVO_PROPOSAL_CRASH_PROJECT_ID"] = project.id
        environment["REVO_PROPOSAL_CRASH_SOURCE_EVIDENCE_ID"] = sourceEvidence.id
        environment["REVO_PROPOSAL_CRASH_ID"] = proposal.id
        environment["REVO_PROPOSAL_CRASH_READY"] = readyURL.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }

        let deadline = Date().addingTimeInterval(45)
        while child.isRunning && !FileManager.default.fileExists(atPath: readyURL.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: readyURL.path),
            "The child must reach the boundary after its first authorized follow-up trace is durable.")
        let expectedLedger = ["0", "0", "8", "8", "0"]
        XCTAssertEqual(try String(contentsOf: ledgerURL, encoding: .utf8)
            .split(whereSeparator: \.isNewline).map(String.init), expectedLedger)
        let beforeKill = try XCTUnwrap(try store.all().first { $0.id == project.id })
        let collectingIntent = try XCTUnwrap(beforeKill.orchestrationState?.differentialProposalIntents?.first {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })
        XCTAssertEqual(collectingIntent.status, .collecting,
            "The authorization-bound follow-up state must be durable before target collection starts.")
        let firstChildObserved = beforeKill.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == proposal.experimentID
        }
        XCTAssertEqual(firstChildObserved.count, 1)
        let firstRunID = try XCTUnwrap(firstChildObserved.first?.provenance?.executionRunID)
        let experimentDigest = SHA256.hash(data: Data(proposal.experimentID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let runDigest = SHA256.hash(data: Data(firstRunID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let traceURL = directory.appendingPathComponent(
            "Analysis/ExecutionTraces/\(experimentDigest)/\(runDigest).json")
        let firstTraceBytes = try Data(contentsOf: traceURL)
        let firstTrace = try JSONDecoder.revo.decode(ExecutionTrace.self, from: firstTraceBytes)
        XCTAssertEqual(firstTrace.parentProposalID, proposal.id)
        XCTAssertEqual(firstTrace.parentDifferentialEvidenceID, sourceEvidence.id)
        let captureActionID = "execution-run-\(experimentDigest.prefix(20))-\(runDigest.prefix(20))-capture"
        let completedCapture = try XCTUnwrap(beforeKill.orchestrationState?.actions.first {
            $0.evidenceID == captureActionID
        })
        XCTAssertEqual(completedCapture.status, .completed)

        XCTAssertEqual(Darwin.kill(child.processIdentifier, SIGKILL), 0)
        child.waitUntilExit()
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let recovered = ResearchCoordinator(store: ProjectStore(root: root))
        let reloaded = try XCTUnwrap(recovered.selected)
        XCTAssertEqual(reloaded.id, project.id)
        let recoveredIntent = try XCTUnwrap(reloaded.orchestrationState?.differentialProposalIntents?.first {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })
        XCTAssertEqual(recoveredIntent.status, .awaitingAuthorization,
            "A SIGKILL must not preserve the prior run's authorization.")
        XCTAssertEqual(reloaded.orchestrationState?.stopReason, .waitingForRuntimeAuthorization)
        XCTAssertEqual(reloaded.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == proposal.experimentID
        }.count, 1)
        XCTAssertEqual(try Data(contentsOf: traceURL), firstTraceBytes,
            "A fresh coordinator must retain and validate the exact first child trace.")
        let baseline = proposal.baseline
        let variant = proposal.variant
        do {
            _ = try await recovered.runDifferentialExperiment(projectID: project.id,
                experimentID: proposal.experimentID, baseline: baseline, variant: variant,
                repeatCount: proposal.repeatCount, runtimeExecutionAuthorized: false,
                sourceDifferentialEvidenceID: sourceEvidence.id, sourceProposalID: proposal.id)
            XCTFail("A process-recovered proposal must require fresh authorization for missing samples.")
        } catch {
            XCTAssertEqual(error as? TraceCollectionError, .executionNotAuthorized)
        }
        XCTAssertEqual(try String(contentsOf: ledgerURL, encoding: .utf8)
            .split(whereSeparator: \.isNewline).map(String.init), expectedLedger,
            "The unauthorized retry must not launch another target sample.")
        let blocked = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(blocked.orchestrationState?.differentialProposalIntents?.first(where: {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })?.status, .awaitingAuthorization)
        XCTAssertEqual(blocked.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == proposal.experimentID
        }.count, 1)
        XCTAssertEqual(try Data(contentsOf: traceURL), firstTraceBytes)

        let resumed = ResearchCoordinator(store: ProjectStore(root: root))
        let result = try await resumed.runDifferentialExperiment(projectID: project.id,
            experimentID: proposal.experimentID, baseline: baseline, variant: variant,
            repeatCount: proposal.repeatCount, runtimeExecutionAuthorized: true,
            sourceDifferentialEvidenceID: sourceEvidence.id, sourceProposalID: proposal.id)
        XCTAssertEqual(result.kind, .derived)
        XCTAssertEqual(try String(contentsOf: ledgerURL, encoding: .utf8)
            .split(whereSeparator: \.isNewline).map(String.init),
            ["0", "0", "8", "8", "0", "0", "4", "4"],
            "Recovery must reuse the durable first child trace and launch only three missing samples.")

        let completed = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertEqual(completed.orchestrationState?.differentialProposalIntents?.first(where: {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })?.childDifferentialEvidenceID, result.id)
        let childObserved = completed.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == proposal.experimentID
        }
        XCTAssertEqual(childObserved.count, 4)
        for evidence in childObserved {
            let runID = try XCTUnwrap(evidence.provenance?.executionRunID)
            let digest = SHA256.hash(data: Data(runID.utf8)).map { String(format: "%02x", $0) }.joined()
            let url = directory.appendingPathComponent(
                "Analysis/ExecutionTraces/\(experimentDigest)/\(digest).json")
            let trace = try JSONDecoder.revo.decode(ExecutionTrace.self, from: Data(contentsOf: url))
            XCTAssertEqual(trace.parentProposalID, proposal.id)
            XCTAssertEqual(trace.parentDifferentialEvidenceID, sourceEvidence.id)
            XCTAssertEqual(evidence.provenance?.relatedEvidenceIDs, [sourceEvidence.id])
        }

        let archive = directory.appendingPathComponent("proposal-crash-recovered.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: completed,
            projectDirectory: directory, outputURL: archive))
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let orchestrationJSON = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path,
            "export/orchestration.json"])
        XCTAssertEqual(orchestrationJSON.status, 0, orchestrationJSON.stderr)
        let exportedState = try XCTUnwrap(JSONDecoder.revo.decode(WorkflowOrchestrationEnvelope.self,
            from: orchestrationJSON.stdoutData).state)
        XCTAssertEqual(exportedState.differentialProposalIntents?.first(where: {
            $0.sourceDifferentialEvidenceID == sourceEvidence.id && $0.proposalID == proposal.id
        })?.childDifferentialEvidenceID, result.id)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertFalse(listing.stdout.contains(binary.lastPathComponent))
        let childArtifactPath = try XCTUnwrap(listing.stdout.split(whereSeparator: \.isNewline)
            .map(String.init).first {
                $0.contains("dynamic-analysis/experiments/\(experimentDigest)/")
                    && $0.hasSuffix(".json") && !$0.hasSuffix("-proposed-next-experiments.json")
            })
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, childArtifactPath])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        let artifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: exported.stdoutData)
        XCTAssertEqual(artifact.baseline.count, 2)
        XCTAssertEqual(artifact.variant.count, 2)
        XCTAssertTrue((artifact.baseline + artifact.variant).allSatisfy {
            $0.parentProposalID == proposal.id && $0.parentDifferentialEvidenceID == sourceEvidence.id
        })
        XCTAssertEqual(try DifferentialExecution.compare(baseline: artifact.baseline,
            variant: artifact.variant), artifact.result)
    }

    func testDifferentialProposalCrashFixtureChild() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let root = environment["REVO_PROPOSAL_CRASH_ROOT"],
              let projectID = environment["REVO_PROPOSAL_CRASH_PROJECT_ID"],
              let evidenceID = environment["REVO_PROPOSAL_CRASH_SOURCE_EVIDENCE_ID"],
              let proposalID = environment["REVO_PROPOSAL_CRASH_ID"],
              let readyPath = environment["REVO_PROPOSAL_CRASH_READY"] else {
            throw XCTSkip("Child-only differential proposal SIGKILL fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        let (proposal, _) = try coordinator.loadDifferentialExperimentProposal(projectID: projectID,
            evidenceID: evidenceID, proposalID: proposalID)
        _ = try await coordinator.runDifferentialExperiment(projectID: projectID,
            experimentID: proposal.experimentID, baseline: proposal.baseline, variant: proposal.variant,
            repeatCount: proposal.repeatCount, runtimeExecutionAuthorized: true,
            sourceDifferentialEvidenceID: evidenceID, sourceProposalID: proposalID,
            onRunCompleted: { _, completed, _ in
                guard completed == 1 else { return }
                try? Data("first proposal trace committed".utf8)
                    .write(to: URL(fileURLWithPath: readyPath), options: .atomic)
                while true { Thread.sleep(forTimeInterval: 0.05) }
            })
        XCTFail("The parent must SIGKILL after one proposal trace is durably committed.")
    }

    func testFridaCoordinatorPersistsAndExportsRealBlockDifferentialAndRoutesActualGhidraFunction() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to execute the controlled Frida fixture.")
        }
        let python = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
        guard FileManager.default.isExecutableFile(atPath: python.path) else { throw XCTSkip("Frida is unavailable") }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinFridaWorkflow-\(UUID().uuidString)")
        let directory = root.appendingPathComponent("Projects/frida")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var cleanupStore: ProjectStore?
        var preserveFixtureForDiagnosis = false
        defer {
            if let cleanupStore {
                do { try cleanupStore.close() }
                catch { XCTFail("Could not close isolated SQLite store before fixture cleanup: \(error)") }
            }
            if preserveFixtureForDiagnosis {
                print("PRESERVED_FRIDA_FIXTURE_PROJECT: \(directory.path)")
            } else {
                try? FileManager.default.removeItem(at: root)
            }
        }
        let fixture = Bundle.module.url(forResource: "FridaBlockFixture", withExtension: "c", subdirectory: "Fixtures")!
        let binary = directory.appendingPathComponent("fixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", fixture.path, "-o", binary.path], timeout: 60)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let entitlements = directory.appendingPathComponent("frida-fixture.entitlements")
        try Data("""
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
          <key>com.apple.security.get-task-allow</key><true/>
        </dict></plist>
        """.utf8).write(to: entitlements)
        let sign = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", "--entitlements",
            entitlements.path, binary.path], timeout: 30)
        XCTAssertEqual(sign.status, 0, sign.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        let ghidraDirectory = directory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let ghidra = try GhidraAdapter.analyze(binary, outputDirectory: ghidraDirectory)
        let targetFunction = try XCTUnwrap(ghidra.functions.first {
            $0.name.trimmingCharacters(in: CharacterSet(charactersIn: "_")).lowercased() == "study_target"
                && $0.decompilationStatus == "decompiled"
                && !$0.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }, "Actual Ghidra did not decompile the exported Frida fixture function.")
        XCTAssertEqual(ghidra.sha256, facts.sha256)
        XCTAssertEqual(ghidra.analysisArchitecture?.lowercased(), "arm64")
        var project = recoveryProject(state: .completed)
        project.id = "frida"; project.name = "Frida fixture"; project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path; project.facts = facts
        let ghidraEvidence = Evidence(kind: .derived, title: "Ghidra 函数恢复完成",
            detail: "真实 Ghidra 12.2 Headless 分析；\(ghidra.functions.count) 个函数；SHA-256 \(ghidra.sha256)。",
            source: "GhidraAdapter.analyze / controlled self-compiled fixture",
            provenance: EvidenceProvenance(projectID: project.id, binarySHA256: ghidra.sha256,
                imageUUID: facts.imageUUID, architecture: ghidra.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: ghidra.analysisSliceSHA256))
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: directory.deletingLastPathComponent())
        cleanupStore = store
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        let configuration = FridaTraceConfiguration(python: python, symbol: "study_target")
        let baseline = RuntimeExecutionCondition(id: "zero", inputSequence: ["0"])
        let variant = RuntimeExecutionCondition(id: "seven", inputSequence: ["7"])
        do {
            _ = try await coordinator.runDifferentialExperiment(projectID: project.id, experimentID: "frida-study",
                baseline: baseline, variant: variant, runtimeExecutionAuthorized: false, frida: configuration)
            XCTFail("Unauthorized execution must fail")
        } catch { XCTAssertEqual(error as? TraceCollectionError, .executionNotAuthorized) }
        let queuedCapture = try XCTUnwrap(try store.all().first { $0.id == project.id }?
            .orchestrationState?.actions.first { $0.requiresRuntimeAuthorization })
        XCTAssertEqual(queuedCapture.status, .queued,
            "The exact differential sample must be durably queued before runtime authorization.")
        XCTAssertNotNil(queuedCapture.requestSHA256)
        XCTAssertEqual(try store.all().first { $0.id == project.id }?.orchestrationState?.stopReason,
            .waitingForRuntimeAuthorization)
        var progress: [(String, Int, Int)] = []
        let result: Evidence
        do {
            result = try await coordinator.runDifferentialExperiment(projectID: project.id, experimentID: "frida-study",
                baseline: baseline, variant: variant, runtimeExecutionAuthorized: true, frida: configuration,
                onRunCompleted: { conditionID, completed, total in
                    progress.append((conditionID, completed, total))
                })
        } catch {
            preserveFixtureForDiagnosis = true
            print("FRIDA_COMPLETED_RUNS_BEFORE_FAILURE: \(progress.count)/4")
            throw error
        }
        XCTAssertEqual(progress.map(\.0), ["zero", "zero", "seven", "seven"])
        XCTAssertEqual(progress.map(\.1), [1, 2, 3, 4])
        XCTAssertTrue(progress.allSatisfy { $0.2 == 4 })
        XCTAssertEqual(result.kind, .derived)
        let reloaded = try XCTUnwrap(try store.all().first { $0.id == project.id })
        let differentialEvidence = try XCTUnwrap(reloaded.evidence.first {
            $0.title == "差分执行分析已生成" && $0.provenance?.experimentID == "frida-study"
        })
        let routedTargets = reloaded.evidence.filter { $0.title == "差分目标函数已路由" }
        XCTAssertEqual(routedTargets.count, 1,
            "Actual Frida and Ghidra evidence should admit one exact semantic target.")
        let routedTarget = try XCTUnwrap(routedTargets.first)
        XCTAssertTrue(routedTarget.detail.contains("\(targetFunction.name) @ \(targetFunction.imageRelativeOffset)"),
            routedTarget.detail)
        XCTAssertTrue(routedTarget.provenance?.relatedEvidenceIDs.contains(differentialEvidence.id) == true)
        XCTAssertTrue(routedTarget.provenance?.relatedEvidenceIDs.contains(ghidraEvidence.id) == true)
        let semanticSignalID = "semantic-\(ghidra.sha256)-\(targetFunction.imageRelativeOffset)"
        let semanticAction = try XCTUnwrap(reloaded.orchestrationState?.actions.first {
            $0.evidenceID == semanticSignalID && $0.skill == .aiSemanticAnalysis
                && $0.manifestTrigger == "function.needs.semantic.explanation"
        })
        XCTAssertEqual(semanticAction.status, .queued)
        XCTAssertFalse(semanticAction.requiresRuntimeAuthorization,
            "A queued semantic-analysis action never grants runtime authorization.")
        XCTAssertEqual(reloaded.orchestrationState?.observations.filter { $0.id == semanticSignalID }.count, 1)
        let observedRuns = reloaded.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == "frida-study"
        }
        XCTAssertEqual(observedRuns.count, 4)
        XCTAssertTrue(observedRuns.allSatisfy { $0.detail.contains("Revo Reverse 通过") })
        XCTAssertTrue(observedRuns.allSatisfy { !$0.detail.contains("此操作只记录轨迹，不启动目标程序") })
        let runActions = reloaded.orchestrationState?.actions.filter {
            $0.requiresRuntimeAuthorization && $0.skill == .differentialExecution
        } ?? []
        XCTAssertEqual(runActions.count, 4)
        XCTAssertTrue(runActions.allSatisfy { $0.status == .completed && $0.requestSHA256 != nil })

        // Model the bad description emitted by the previous writer, preserving the trace bytes.
        // Restoration should repair it from the completed, request-hash-bound authorization records.
        var legacyProject = reloaded
        let experimentDigest = SHA256.hash(data: Data("frida-study".utf8))
            .map { String(format: "%02x", $0) }.joined()
        for index in legacyProject.evidence.indices where legacyProject.evidence[index].kind == .observed
            && legacyProject.evidence[index].provenance?.experimentID == "frida-study" {
            let runID = try XCTUnwrap(legacyProject.evidence[index].provenance?.executionRunID)
            let runDigest = SHA256.hash(data: Data(runID.utf8)).map { String(format: "%02x", $0) }.joined()
            let relativePath = "Analysis/ExecutionTraces/\(experimentDigest)/\(runDigest).json"
            let traceData = try Data(contentsOf: directory.appendingPathComponent(relativePath))
            let trace = try JSONDecoder.revo.decode(ExecutionTrace.self, from: traceData)
            let traceDigest = SHA256.hash(data: traceData).map { String(format: "%02x", $0) }.joined()
            legacyProject.evidence[index].detail = "已保存外部收集的运行 \(runID)：\(trace.events.count) 个事件、\(trace.inputSequence.count) 个输入步骤。此操作只记录轨迹，不启动目标程序。轨迹 SHA-256：\(traceDigest)。"
            legacyProject.evidence[index].source = "外部轨迹提供者 · \(trace.toolVersion)；legacy-label-fixture"
        }
        try store.save(legacyProject)
        let restarted = ResearchCoordinator(store: store)
        let repeated = try await restarted.runDifferentialExperiment(projectID: project.id, experimentID: "frida-study",
            baseline: baseline, variant: variant, runtimeExecutionAuthorized: true, frida: configuration)
        XCTAssertEqual(repeated.id, result.id)
        XCTAssertEqual(restarted.selected?.evidence.filter { $0.title == "差分目标函数已路由" }.map(\.id),
            routedTargets.map(\.id), "A newly loaded coordinator must preserve the exact routed target evidence.")
        XCTAssertEqual(restarted.selected?.orchestrationState?.actions.filter { $0.evidenceID == semanticSignalID },
            [semanticAction], "SQLite reload must preserve the queued semantic action without dispatching a model.")
        let archive = directory.appendingPathComponent("frida.zip")
        let corrected = try XCTUnwrap(try store.all().first { $0.id == project.id })
        let correctedRuns = corrected.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == "frida-study"
        }
        XCTAssertEqual(correctedRuns.count, 4)
        XCTAssertTrue(correctedRuns.allSatisfy { $0.detail.contains("历史标注更正") })
        XCTAssertTrue(correctedRuns.allSatisfy { $0.detail.contains("Revo Reverse 通过") })
        XCTAssertTrue(correctedRuns.allSatisfy { !$0.detail.contains("此操作只记录轨迹，不启动目标程序") })
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: corrected, projectDirectory: directory, outputURL: archive))
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        let paths = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
        let artifactPath = try XCTUnwrap(paths.first { $0.contains("dynamic-analysis/experiments/") && $0.hasSuffix(".json") })
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, artifactPath])
        let artifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: exported.stdoutData)
        XCTAssertEqual(try DifferentialExecution.compare(baseline: artifact.baseline, variant: artifact.variant), artifact.result)
        XCTAssertFalse(artifact.result.addedBasicBlocks.isEmpty)
        XCTAssertFalse(artifact.result.removedBasicBlocks.isEmpty)
        XCTAssertEqual(artifact.baseline.first?.events.first { $0.identifier == "raw-x0-return:study_target" }?.value,
                       "0xffffffff", "ZIP must preserve the observed raw x0 return value")
        XCTAssertTrue(artifact.baseline.allSatisfy { $0.toolVersion.contains("CModule inline block coverage + raw x0 argument/return") })
        XCTAssertTrue(artifact.result.changedStateKeys.contains("raw-x0-return:study_target"))
        XCTAssertFalse(paths.contains { $0.hasSuffix("/fixture") })
        let evidencePath = try XCTUnwrap(paths.first { $0.hasSuffix("/evidence.json") })
        let exportedEvidenceResult = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, evidencePath])
        XCTAssertEqual(exportedEvidenceResult.status, 0, exportedEvidenceResult.stderr)
        let exportedEvidence = try JSONDecoder.revo.decode([Evidence].self, from: exportedEvidenceResult.stdoutData)
        let exportedTarget = try XCTUnwrap(exportedEvidence.first { $0.id == routedTarget.id })
        XCTAssertTrue(DifferentialSemanticTargetPlanner.matches(exportedTarget, expected: routedTarget))
        let orchestrationPath = try XCTUnwrap(paths.first { $0.hasSuffix("/orchestration.json") })
        let exportedOrchestrationResult = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, orchestrationPath])
        let exportedOrchestration = try XCTUnwrap(JSONDecoder().decode(WorkflowOrchestrationEnvelope.self,
            from: exportedOrchestrationResult.stdoutData).state)
        XCTAssertEqual(exportedOrchestration.actions.filter { $0.evidenceID == semanticSignalID }, [semanticAction])
    }

    func testDifferentialSampleCompletionPersistenceFailureReconcilesObservedTrace() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to execute the self-compiled ARM64 fixture.")
        }
        let python = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
        guard FileManager.default.isExecutableFile(atPath: python.path) else {
            throw XCTSkip("Frida 17.26.2 isolated Python environment is unavailable.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinDifferentialCompletionRecovery-\(UUID().uuidString)", isDirectory: true)
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "differential-completion-recovery"
        let directory = root.appendingPathComponent(projectID, isDirectory: true)
        let sourceURL = scratch.appendingPathComponent("owned-target.c")
        let binary = directory.appendingPathComponent("owned-target")
        let executionsURL = scratch.appendingPathComponent("target-executions")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let source = """
        #include <stdlib.h>
        #include <stdio.h>

        __attribute__((noinline, used)) int study_target(int value) {
          if (value == 7) return value + 10;
          return value - 1;
        }

        int main(int argc, char **argv) {
          if (argc != 3) return 2;
          FILE *log = fopen(argv[2], "a");
          if (log == NULL) return 3;
          fprintf(log, "%s\\n", argv[1]);
          fclose(log);
          int value = atoi(argv[1]);
          int result = study_target(value);
          return result == (value == 7 ? 17 : -1) ? 0 : 4;
        }
        """
        try source.write(to: sourceURL, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0",
            sourceURL.path, "-o", binary.path], timeout: 45)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let sign = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(sign.status, 0, sign.stderr)

        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Differential completion recovery fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = try StaticAnalyzer.inspect(binary)
        let store = ProjectStore(root: root)
        try store.save(project)
        let database = root.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let triggerSQL = "CREATE TRIGGER fail_first_sample_completion BEFORE UPDATE ON projects "
            + "WHEN instr(CAST(NEW.payload AS TEXT), '运行轨迹已记录 · zero') > 0 "
            + "AND instr(CAST(NEW.payload AS TEXT), '已采集并保存运行轨迹 runtime-') > 0 "
            + "BEGIN SELECT RAISE(ABORT, 'fixture sample completion persistence failure'); END"
        let install = try ProcessRunner.run("/usr/bin/python3", ["-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(sys.argv[2]); c.commit(); c.close()",
            database.path, triggerSQL])
        XCTAssertEqual(install.status, 0, install.stderr)

        let baseline = RuntimeExecutionCondition(id: "zero", inputSequence: ["0", executionsURL.path])
        let variant = RuntimeExecutionCondition(id: "seven", inputSequence: ["7", executionsURL.path])
        let configuration = FridaTraceConfiguration(python: python, symbol: "study_target")
        let firstCoordinator = ResearchCoordinator(store: store)
        do {
            _ = try await firstCoordinator.runDifferentialExperiment(projectID: projectID,
                experimentID: "completion-write-failure", baseline: baseline, variant: variant,
                repeatCount: 2, runtimeExecutionAuthorized: true, frida: configuration)
            XCTFail("The injected SQLite action-completion failure must stop the experiment.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture sample completion persistence failure"),
                error.localizedDescription)
        }

        let durableAfterFailure = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(firstCoordinator.selected?.state, .completed,
            "The live coordinator must restore the durable project snapshot after a completion-write failure.")
        let firstObserved = try XCTUnwrap(durableAfterFailure.evidence.first {
            $0.kind == .observed && $0.title == "运行轨迹已记录 · zero"
        })
        let firstCapture = try XCTUnwrap(durableAfterFailure.orchestrationState?.actions.first {
            $0.requiresRuntimeAuthorization && $0.evidenceID.hasSuffix("-capture")
        })
        XCTAssertEqual(firstCoordinator.selected?.orchestrationState?.actions.first(where: { $0.id == firstCapture.id })?.status,
            .running)
        XCTAssertEqual(firstCapture.status, .running,
            "SQLite must retain the pre-completion action state after the completion write rolls back.")
        XCTAssertEqual(durableAfterFailure.evidence.filter { $0.kind == .observed }.count, 1)
        XCTAssertEqual(try String(contentsOf: executionsURL, encoding: .utf8).split(whereSeparator: \.isNewline).count, 1,
            "Exactly one owned target run should exist before restart.")

        let experimentDigest = SHA256.hash(data: Data("completion-write-failure".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let runID = "runtime-" + SHA256.hash(data: Data("frida:study_target:zero:0".utf8))
            .map { String(format: "%02x", $0) }.joined().prefix(32)
        let runDigest = SHA256.hash(data: Data(String(runID).utf8))
            .map { String(format: "%02x", $0) }.joined()
        let traceURL = directory.appendingPathComponent(
            "Analysis/ExecutionTraces/\(experimentDigest)/\(runDigest).json")
        let originalTraceBytes = try Data(contentsOf: traceURL)
        let originalTraceHash = SHA256.hash(data: originalTraceBytes).map { String(format: "%02x", $0) }.joined()
        XCTAssertTrue(firstObserved.detail.contains(originalTraceHash),
            "The Observed row must commit the exact saved trace digest before action completion.")

        let drop = try ProcessRunner.run("/usr/bin/python3", ["-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_first_sample_completion'); c.commit(); c.close()",
            database.path])
        XCTAssertEqual(drop.status, 0, drop.stderr)

        let restarted = ResearchCoordinator(store: ProjectStore(root: root))
        let reloadedAction = try XCTUnwrap(restarted.selected?.orchestrationState?.actions.first {
            $0.id == firstCapture.id
        })
        XCTAssertEqual(reloadedAction.status, .queued,
            "An interrupted capture action should be queued when the project is reloaded.")
        XCTAssertEqual(reloadedAction.requestSHA256, firstCapture.requestSHA256)

        let result = try await restarted.runDifferentialExperiment(projectID: projectID,
            experimentID: "completion-write-failure", baseline: baseline, variant: variant,
            repeatCount: 2, runtimeExecutionAuthorized: true, frida: configuration)
        XCTAssertEqual(result.kind, .derived)
        XCTAssertEqual(try Data(contentsOf: traceURL), originalTraceBytes,
            "Recovery must reuse the already committed trace byte-for-byte.")
        let invocationValues = try String(contentsOf: executionsURL, encoding: .utf8)
            .split(whereSeparator: \.isNewline).map(String.init)
        XCTAssertEqual(invocationValues, ["0", "0", "7", "7"],
            "The recovered first sample must not execute again; only three missing samples may run.")

        let finalProject = try XCTUnwrap(restarted.selected)
        let observed = finalProject.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == "completion-write-failure"
        }
        XCTAssertEqual(observed.count, 4)
        let captureActions = try XCTUnwrap(finalProject.orchestrationState?.actions.filter {
            $0.skill == .differentialExecution && $0.requiresRuntimeAuthorization
        })
        XCTAssertEqual(captureActions.count, 4)
        XCTAssertTrue(captureActions.allSatisfy { $0.status == .completed })
        XCTAssertEqual(finalProject.orchestrationState?.actions.filter {
            $0.skill == .differentialExecution && !$0.requiresRuntimeAuthorization
        }.filter { $0.status == .completed }.count, 1,
            "The derived comparison remains a separate completed action.")

        let archive = directory.appendingPathComponent("completion-recovery.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: finalProject,
            projectDirectory: directory, outputURL: archive))
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/dynamic-analysis/traces/"))
        XCTAssertTrue(listing.stdout.contains("export/dynamic-analysis/experiments/"))
        XCTAssertFalse(listing.stdout.contains("owned-target"), "The controlled target binary must not enter the ZIP.")
        let archivePaths = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
        let artifactPath = try XCTUnwrap(archivePaths.first {
            $0.contains("dynamic-analysis/experiments/") && $0.hasSuffix(".json")
        })
        let exportedArtifact = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, artifactPath])
        XCTAssertEqual(exportedArtifact.status, 0, exportedArtifact.stderr)
        let artifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self,
            from: exportedArtifact.stdoutData)
        XCTAssertEqual(try DifferentialExecution.compare(baseline: artifact.baseline,
            variant: artifact.variant), artifact.result,
            "The exported comparison must independently recompute from its persisted traces.")
        XCTAssertEqual(artifact.result.baselineRunIDs.count, 2)
        XCTAssertEqual(artifact.result.variantRunIDs.count, 2)
    }

    func testDifferentialEvidenceCompletionPersistenceFailureReconcilesOnRestart() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinDifferentialEvidenceCompletionRecovery-\(UUID().uuidString)",
                isDirectory: true)
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "differential-evidence-completion-recovery"
        let directory = root.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let binary = directory.appendingPathComponent("fixture.macho")
        try Data("owned differential evidence fixture".utf8).write(to: binary)

        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Differential evidence completion recovery fixture"
        project.sourcePath = binary.path
        let store = ProjectStore(root: root)
        try store.save(project)

        func trace(_ runID: String, condition: String, function: String, state: String) -> ExecutionTrace {
            ExecutionTrace(runID: runID, experimentID: "evidence-completion-failure",
                conditionID: condition, binarySHA256: project.facts!.sha256, imageUUID: nil,
                architecture: "arm64", toolVersion: "synthetic-saved-trace/1", inputSequence: [],
                events: [.init(kind: .function, identifier: "0x100"),
                         .init(kind: .function, identifier: function),
                         .init(kind: .state, identifier: "scene", value: state),
                         .init(kind: .random, identifier: "noise", value: runID)],
                timestamp: .distantPast)
        }
        let baseline = [trace("base-1", condition: "idle", function: "0x200", state: "home"),
                        trace("base-2", condition: "idle", function: "0x200", state: "home")]
        let variant = [trace("variant-1", condition: "tap", function: "0x300", state: "changed"),
                       trace("variant-2", condition: "tap", function: "0x300", state: "changed")]
        let recorder = ResearchCoordinator(store: store)
        var evidenceIDs: [String: String] = [:]
        for item in baseline + variant {
            evidenceIDs[item.runID] = try recorder.recordExecutionTrace(projectID: projectID, trace: item).id
        }

        let database = root.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let triggerSQL = "CREATE TRIGGER fail_differential_result_completion BEFORE UPDATE ON projects "
            + "WHEN instr(CAST(NEW.payload AS TEXT), '差分执行分析已生成') > 0 "
            + "AND instr(CAST(NEW.payload AS TEXT), '比较了 4 条重复轨迹并保留稳定差异。') > 0 "
            + "BEGIN SELECT RAISE(ABORT, 'fixture differential result completion failure'); END"
        let install = try ProcessRunner.run("/usr/bin/python3", ["-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(sys.argv[2]); c.commit(); c.close()",
            database.path, triggerSQL])
        XCTAssertEqual(install.status, 0, install.stderr)

        do {
            _ = try recorder.dispatchDifferentialExecution(projectID: projectID,
                sourceEvidenceIDsByRunID: evidenceIDs, baseline: baseline, variant: variant)
            XCTFail("The injected SQLite scheduler-completion failure must be observable.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture differential result completion failure"),
                error.localizedDescription)
        }

        let durableAfterFailure = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(recorder.selected?.state, .completed,
            "The live coordinator must restore the durable project snapshot after a completion-write failure.")
        let savedResult = try XCTUnwrap(durableAfterFailure.evidence.first {
            $0.id.hasPrefix("execution-diff-") && $0.kind == .derived
        })
        XCTAssertEqual(savedResult.title, "差分执行分析已生成")
        let failedAction = try XCTUnwrap(durableAfterFailure.orchestrationState?.actions.first {
            $0.evidenceID == savedResult.id + "-request"
        })
        XCTAssertEqual(failedAction.status, .running,
            "The failed completion write must leave the last committed scheduler state unchanged.")
        XCTAssertEqual(durableAfterFailure.evidence.filter { $0.title == "差分执行分析已生成" }.count, 1)

        let experimentDigest = SHA256.hash(data: Data("evidence-completion-failure".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let conditionDigest = SHA256.hash(data: Data("idle\u{1f}tap".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let artifactURL = directory.appendingPathComponent(
            "Analysis/DifferentialExecution/\(experimentDigest)/\(conditionDigest).json")
        let orphanBytes = try Data(contentsOf: artifactURL)
        let drop = try ProcessRunner.run("/usr/bin/python3", ["-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_differential_result_completion'); c.commit(); c.close()",
            database.path])
        XCTAssertEqual(drop.status, 0, drop.stderr)

        let restarted = ResearchCoordinator(store: ProjectStore(root: root))
        let recoveredAction = try XCTUnwrap(restarted.selected?.orchestrationState?.actions.first {
            $0.evidenceID == savedResult.id + "-request"
        })
        XCTAssertEqual(recoveredAction.status, .queued,
            "Reload must requeue the action from SQLite's last committed running state.")
        let recovered = try restarted.dispatchDifferentialExecution(projectID: projectID,
            sourceEvidenceIDsByRunID: evidenceIDs, baseline: baseline, variant: variant)
        XCTAssertEqual(recovered.id, savedResult.id)
        XCTAssertEqual(try Data(contentsOf: artifactURL), orphanBytes,
            "Retry must validate and reuse the exact deterministic artifact bytes.")
        let finalProject = try XCTUnwrap(restarted.selected)
        XCTAssertEqual(finalProject.evidence.filter { $0.title == "差分执行分析已生成" }.count, 1)
        let finalAction = try XCTUnwrap(finalProject.orchestrationState?.actions.first {
            $0.evidenceID == savedResult.id + "-request"
        })
        XCTAssertEqual(finalAction.status, .completed)

        let archive = directory.appendingPathComponent("evidence-completion-recovery.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: finalProject,
            projectDirectory: directory, outputURL: archive))
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertFalse(listing.stdout.contains("fixture.macho"))
        let artifactPath = try XCTUnwrap(listing.stdout.split(whereSeparator: \.isNewline)
            .map(String.init).first { $0.contains("dynamic-analysis/experiments/") && $0.hasSuffix(".json") })
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, artifactPath])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        let decoded = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: exported.stdoutData)
        XCTAssertEqual(try DifferentialExecution.compare(baseline: decoded.baseline,
            variant: decoded.variant), decoded.result)
    }

    #if DEBUG
    func testSIGKILLDuringDifferentialRunRequeuesHashBoundCaptureAndResumes() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to execute the self-compiled ARM64 fixture.")
        }
        let python = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
        guard FileManager.default.isExecutableFile(atPath: python.path) else {
            throw XCTSkip("Frida 17.26.2 isolated Python environment is unavailable.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinDifferentialRunCrash-\(UUID().uuidString)", isDirectory: true)
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "differential-run-crash"
        let projectDirectory = root.appendingPathComponent(projectID, isDirectory: true)
        let pidFile = scratch.appendingPathComponent("target-pids")
        let releaseDirectory = scratch.appendingPathComponent("release", isDirectory: true)
        let sourceURL = scratch.appendingPathComponent("owned-differential-target.c")
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: releaseDirectory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let source = """
        #include <stdlib.h>
        #include <stdio.h>
        #include <unistd.h>
        #include <fcntl.h>
        #include <limits.h>
        __attribute__((noinline, used)) int study_target(int value) {
          if (value == 7) return value + 10;
          return value - 1;
        }
        int main(int argc, char **argv) {
          if (argc != 4) return 2;
          int value = atoi(argv[1]);
          FILE *pids = fopen(argv[2], "a");
          if (pids == NULL) return 3;
          fprintf(pids, "%d\\n", getpid());
          fclose(pids);
          char release[PATH_MAX];
          if (snprintf(release, sizeof(release), "%s/%d", argv[3], getpid()) >= (int)sizeof(release)) return 4;
          for (int attempt = 0; attempt < 1500 && access(release, F_OK) != 0; attempt++) usleep(10000);
          if (access(release, F_OK) != 0) return 5;
          int result = study_target(value);
          return result == (value == 7 ? 17 : -1) ? 0 : 6;
        }
        """
        try source.write(to: sourceURL, atomically: true, encoding: .utf8)
        let binary = projectDirectory.appendingPathComponent("owned-differential-target")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0",
            sourceURL.path, "-o", binary.path], timeout: 45)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let sign = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(sign.status, 0, sign.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Differential run crash fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        let store = ProjectStore(root: root)
        try store.save(project)

        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testDifferentialRunCrashFixtureChild",
                           Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["UNBIN_DIFFERENTIAL_RUN_CRASH_ROOT"] = root.path
        environment["UNBIN_DIFFERENTIAL_RUN_CRASH_PROJECT_ID"] = projectID
        environment["UNBIN_DIFFERENTIAL_RUN_CRASH_PID_FILE"] = pidFile.path
        environment["UNBIN_DIFFERENTIAL_RUN_CRASH_RELEASE_DIRECTORY"] = releaseDirectory.path
        environment["UNBIN_DIFFERENTIAL_RUN_CRASH_PYTHON"] = python.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        var firstTargetPID: Int32?
        var workerPID: Int32?
        defer {
            if child.isRunning { terminateCrashFixtureProcess(child) }
            if let firstTargetPID, processIsLive(firstTargetPID, commandPart: binary.lastPathComponent) {
                _ = Darwin.kill(firstTargetPID, SIGKILL)
            }
            if let workerPID, processIsLive(workerPID, commandPart: "collect_blocks.py") {
                _ = Darwin.kill(workerPID, SIGKILL)
            }
        }

        let targetDeadline = Date().addingTimeInterval(30)
        var firstPIDList: [Int32] = []
        while child.isRunning && Date() < targetDeadline {
            if let contents = try? String(contentsOf: pidFile, encoding: .utf8) {
                firstPIDList = contents.split(whereSeparator: \.isNewline).compactMap { Int32($0) }
            }
            if let first = firstPIDList.first {
                firstTargetPID = first
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        let targetPID = try XCTUnwrap(firstTargetPID, "Frida did not launch the controlled target.")
        workerPID = try processPID(parent: child.processIdentifier, commandPart: "collect_blocks.py")

        let durableBeforeKill = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let capture = try XCTUnwrap(durableBeforeKill.orchestrationState?.actions.first {
            $0.requiresRuntimeAuthorization && $0.skill == .differentialExecution
        }, "The capture request must be persisted before the target starts.")
        XCTAssertEqual(capture.status, .running)
        XCTAssertNotNil(capture.requestSHA256)
        XCTAssertFalse(durableBeforeKill.evidence.contains {
            $0.kind == .observed && $0.provenance?.experimentID == "differential-run-crash"
        })
        XCTAssertTrue(processIsLive(targetPID, commandPart: binary.lastPathComponent))
        XCTAssertNotNil(workerPID)

        XCTAssertEqual(Darwin.kill(child.processIdentifier, SIGKILL), 0)
        child.waitUntilExit()
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)
        let cleanupDeadline = Date().addingTimeInterval(8)
        while Date() < cleanupDeadline,
              (processIsLive(targetPID, commandPart: binary.lastPathComponent)
                || workerPID.map({ processIsLive($0, commandPart: "collect_blocks.py") }) == true) {
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertFalse(processIsLive(targetPID, commandPart: binary.lastPathComponent),
            "The owner watchdog must reap the differential target.")
        if let workerPID {
            XCTAssertFalse(processIsLive(workerPID, commandPart: "collect_blocks.py"),
                "The owner watchdog must reap the Frida worker.")
        }

        let resumed = ResearchCoordinator(store: ProjectStore(root: root))
        let reloaded = try XCTUnwrap(resumed.selected)
        let queued = try XCTUnwrap(reloaded.orchestrationState?.actions.first { $0.id == capture.id })
        XCTAssertEqual(queued.status, .queued)
        XCTAssertEqual(queued.requestSHA256, capture.requestSHA256)
        XCTAssertFalse(reloaded.evidence.contains {
            $0.kind == .observed && $0.provenance?.experimentID == "differential-run-crash"
        })

        let token = ProcessCancellationToken()
        defer { token.cancel() }
        let retry = Task {
            try await resumed.runDifferentialExperiment(projectID: projectID,
                experimentID: "differential-run-crash",
                baseline: RuntimeExecutionCondition(id: "zero", inputSequence: ["0", pidFile.path, releaseDirectory.path]),
                variant: RuntimeExecutionCondition(id: "seven", inputSequence: ["7", pidFile.path, releaseDirectory.path]),
                repeatCount: 2, runtimeExecutionAuthorized: true, cancellationToken: token,
                frida: FridaTraceConfiguration(python: python, symbol: "study_target"))
        }
        let expectedProcessCount = 5
        let resumeDeadline = Date().addingTimeInterval(45)
        var observedPIDs: [Int32] = []
        var releasedPIDs = Set<Int32>()
        while Date() < resumeDeadline {
            if let contents = try? String(contentsOf: pidFile, encoding: .utf8) {
                observedPIDs = contents.split(whereSeparator: \.isNewline).compactMap { Int32($0) }
            }
            for pid in observedPIDs.dropFirst() where releasedPIDs.insert(pid).inserted {
                let releaseURL = releaseDirectory.appendingPathComponent(String(pid))
                try Data("release authorized differential sample".utf8).write(to: releaseURL, options: .atomic)
            }
            if observedPIDs.count >= expectedProcessCount { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        guard observedPIDs.count == expectedProcessCount else {
            token.cancel()
            _ = try? await retry.value
            XCTFail("Restart must perform exactly four additional authorized samples after the interrupted one; got \(observedPIDs.count) total.")
            return
        }
        let differentialEvidence = try await retry.value
        XCTAssertEqual(differentialEvidence.kind, .derived)
        XCTAssertEqual(Set(observedPIDs).count, 5)

        let finalProject = try XCTUnwrap(resumed.selected)
        let observed = finalProject.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == "differential-run-crash"
        }
        XCTAssertEqual(observed.count, 4)
        let actions = finalProject.orchestrationState?.actions.filter {
            $0.skill == .differentialExecution
        } ?? []
        let captureActions = actions.filter(\.requiresRuntimeAuthorization)
        XCTAssertEqual(captureActions.count, 4)
        XCTAssertTrue(captureActions.allSatisfy { $0.status == .completed && $0.requestSHA256 != nil })
        XCTAssertEqual(actions.filter { !$0.requiresRuntimeAuthorization }.count, 1,
            "The derived comparison is a separate non-executing action.")
        XCTAssertTrue(actions.allSatisfy { $0.status == .completed })

        let archive = projectDirectory.appendingPathComponent("differential-run-recovered.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: finalProject,
            projectDirectory: projectDirectory, outputURL: archive))
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/dynamic-analysis/traces/"))
        XCTAssertTrue(listing.stdout.contains("export/dynamic-analysis/experiments/"))
        XCTAssertFalse(listing.stdout.contains("owned-differential-target"))
    }

    func testDifferentialRunCrashFixtureChild() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let root = environment["UNBIN_DIFFERENTIAL_RUN_CRASH_ROOT"],
              let projectID = environment["UNBIN_DIFFERENTIAL_RUN_CRASH_PROJECT_ID"],
              let pidFile = environment["UNBIN_DIFFERENTIAL_RUN_CRASH_PID_FILE"],
              let releaseDirectory = environment["UNBIN_DIFFERENTIAL_RUN_CRASH_RELEASE_DIRECTORY"],
              let python = environment["UNBIN_DIFFERENTIAL_RUN_CRASH_PYTHON"] else {
            throw XCTSkip("Child-only differential run SIGKILL fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        _ = try await coordinator.runDifferentialExperiment(projectID: projectID,
            experimentID: "differential-run-crash",
            baseline: RuntimeExecutionCondition(id: "zero", inputSequence: ["0", pidFile, releaseDirectory]),
            variant: RuntimeExecutionCondition(id: "seven", inputSequence: ["7", pidFile, releaseDirectory]),
            repeatCount: 2, runtimeExecutionAuthorized: true,
            frida: FridaTraceConfiguration(python: URL(fileURLWithPath: python), symbol: "study_target"))
        XCTFail("The parent must SIGKILL while the first authorized differential sample is running.")
    }
    #endif

}
