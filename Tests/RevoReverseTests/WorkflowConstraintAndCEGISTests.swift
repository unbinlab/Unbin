import XCTest
import CryptoKit
import Darwin
@testable import RevoReverse

extension WorkflowTests {
    func testConstraintRequestPersistsEvidenceAndExportsRecomputedArtifact() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra constraint workflow fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoConstraintDispatch-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "constraint-project"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixture = Bundle.module.url(forResource: "ConstraintFixture", withExtension: "c", subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("ConstraintFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-g", "-o", binary.path, fixture.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let analysis = try GhidraAdapter.analyze(binary, outputDirectory: analysisDirectory)
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "target" })
        let ghidraEvidence = Evidence(id: "constraint-ghidra-evidence", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned fixture analysis.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Constraint fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        let result = try coordinator.dispatchConstraintSolving(projectID: projectID,
            functionOffset: function.imageRelativeOffset, branchIndex: 0, direction: .conditionFalse,
            domains: ["value": 0...63])
        XCTAssertEqual(result.kind, .derived)
        XCTAssertEqual(result.provenance?.imageRelativeOffset, function.imageRelativeOffset)
        XCTAssertEqual(result.provenance?.relatedEvidenceIDs, [ghidraEvidence.id])
        XCTAssertTrue(result.detail.contains("尚未执行目标进行行为验证"))
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.evidence.last?.id, result.id)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.skill, .constraintSolving)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        let duplicate = try coordinator.dispatchConstraintSolving(projectID: projectID,
            functionOffset: function.imageRelativeOffset, branchIndex: 0, direction: .conditionFalse,
            domains: ["value": 0...63])
        XCTAssertEqual(duplicate.id, result.id)

        let archiveURL = projectDirectory.appendingPathComponent("constraint-fixture.zip")
        guard case .zipArchive = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: saved, projectDirectory: projectDirectory, outputURL: archiveURL))) else {
            return XCTFail("ZIP Skill returned an unexpected result type")
        }
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archiveURL.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/causal-analysis/path-constraints/"))
        let status = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/analysis-status.json"])
        XCTAssertTrue(status.stdout.contains("BOUNDED_CANDIDATES_UNVERIFIED"))

        let artifactDirectory = projectDirectory.appendingPathComponent("Analysis/ConstraintSolving")
        let artifactURL = try XCTUnwrap(FileManager.default.enumerator(at: artifactDirectory,
            includingPropertiesForKeys: [.isRegularFileKey])?.allObjects.compactMap { $0 as? URL }.first)
        let currentArtifact = try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: Data(contentsOf: artifactURL))
        var legacyArtifact = currentArtifact
        legacyArtifact.execution.solverMetadata = nil
        XCTAssertTrue(currentArtifact.isEquivalentTo(legacyArtifact),
            "Older 64-bit unsigned artifacts can be recomputed after adding top-level solver-run metadata")
        // A legacy-compatible artifact still needs its exact bytes bound to Derived evidence.
        // Rebind the test evidence hash instead of relaxing the production ZIP guard.
        func fixtureProject(boundTo data: Data) -> StudyProject {
            var copy = saved
            let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            if let index = copy.evidence.firstIndex(where: { $0.id == result.id }) {
                copy.evidence[index].detail = copy.evidence[index].detail.replacingOccurrences(
                    of: "工件 SHA-256：[0-9a-fA-F]{64}",
                    with: "工件 SHA-256：\(digest)", options: .regularExpression)
            }
            return copy
        }
        let legacyBytes = try JSONEncoder.revo.encode(legacyArtifact)
        try legacyBytes.write(to: artifactURL, options: .atomic)
        let legacyProject = fixtureProject(boundTo: legacyBytes)
        let legacyArchiveURL = projectDirectory.appendingPathComponent("legacy-constraint-fixture.zip")
        guard case .zipArchive = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: legacyProject, projectDirectory: projectDirectory, outputURL: legacyArchiveURL))) else {
            return XCTFail("Legacy unsigned constraint artifact did not recompute during ZIP export")
        }

        var tampered = legacyArtifact
        tampered.execution.solution = ConstraintSolution(inputs: ["value": 0], assignmentsExamined: 1, domainSize: 64)
        let tamperedBytes = try JSONEncoder.revo.encode(tampered)
        try tamperedBytes.write(to: artifactURL, options: .atomic)
        // Even if the attacker adjusts the evidence hash, recomputation must reject the forged solution.
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(
            project: fixtureProject(boundTo: tamperedBytes), projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("tampered-constraint.zip"))))
    }

    func testAutomaticSignedByteConstraintQueuesCEGISUntilAuthorizedThenReplaysThroughZIP() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real Ghidra/Z3/CEGIS orchestration fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoAutomaticCEGISFollowup-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "automatic-cegis-followup"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixture = Bundle.module.url(forResource: "AutomaticCEGISFixture", withExtension: "c",
            subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("AutomaticCEGISFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", "-g",
            "-fno-inline", "-fprofile-instr-generate", "-fcoverage-mapping",
            "-o", binary.path, fixture.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(binary)
        XCTAssertEqual(facts.format, "Mach-O")
        XCTAssertEqual(facts.platform, "macOS")
        XCTAssertTrue(facts.architectures.contains("arm64"))
        let analysis = try GhidraAdapter.analyze(binary,
            outputDirectory: projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true))
        XCTAssertEqual(analysis.sha256, facts.sha256)
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "target" })
        XCTAssertEqual(function.parameters?.first?.kind, .signedInteger)
        XCTAssertEqual(function.parameters?.first?.bitWidth, 8)
        do {
            _ = try GhidraConstraintExtractor.extract(from: function, branchIndex: 0,
                direction: .conditionTrue)
        } catch {
            XCTFail("Ghidra signed-byte branch could not be parsed: \(function.signature) {\n\(function.pseudocode)\n}: \(error)")
        }

        let ghidraEvidence = Evidence(id: "automatic-cegis-ghidra", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Real Ghidra 12.2 on the owned signed-byte ARM64 fixture.",
            source: "Ghidra fixture", provenance: EvidenceProvenance(projectID: projectID,
                binarySHA256: facts.sha256, imageUUID: facts.imageUUID,
                architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Automatic constraint to CEGIS fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.depth = .deep
        project.evidence = [ghidraEvidence]
        let projectRoot = projectDirectory.deletingLastPathComponent()
        var store = ProjectStore(root: projectRoot)
        defer { try? store.close() }
        try store.save(project)

        var coordinator = ResearchCoordinator(store: store)
        let differential = try await coordinator.runDifferentialExperiment(projectID: projectID,
            experimentID: "automatic-cegis-differential",
            baseline: .init(id: "inactive", inputSequence: []),
            variant: .init(id: "negative", inputSequence: ["-1"]),
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(differential.kind, .derived)

        var saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let observedRuns = saved.evidence.filter {
            $0.kind == .observed && $0.provenance?.experimentID == "automatic-cegis-differential"
                && $0.provenance?.tool == "execution-trace"
        }
        XCTAssertEqual(observedRuns.count, 4)
        let differentialTarget = try XCTUnwrap(saved.evidence.first {
            $0.title == "差分目标函数已路由" && $0.provenance?.imageRelativeOffset == function.imageRelativeOffset
        })
        XCTAssertTrue(differentialTarget.provenance?.relatedEvidenceIDs.contains(differential.id) == true)

        let constraints = saved.evidence.filter {
            $0.title == "Ghidra 分支约束候选已生成"
                && $0.provenance?.imageRelativeOffset == function.imageRelativeOffset
        }
        XCTAssertGreaterThan(constraints.count, 0,
            "Stable LLVM coverage must automatically route the exact Ghidra target through Z3.")
        let plannedAction = try XCTUnwrap(saved.orchestrationState?.actions.last {
            $0.skill == .cegisValidation && $0.cegisFollowupPlan?.functionOffset == function.imageRelativeOffset
        }, "The solved signed-byte branch should create one authorization-gated CEGIS action.")
        let plan = try XCTUnwrap(plannedAction.cegisFollowupPlan)
        let constraintID = try XCTUnwrap(plan.constraintEvidenceID)
        let constraintDirectory = projectDirectory.appendingPathComponent("Analysis/ConstraintSolving")
        let constraintArtifacts = try FileManager.default.contentsOfDirectory(at: constraintDirectory,
            includingPropertiesForKeys: nil).filter { $0.pathExtension == "json" }.compactMap {
                url -> (URL, ConstraintSolvingArtifact)? in
                guard let data = try? Data(contentsOf: url),
                      let artifact = try? JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: data) else {
                    return nil
                }
                return (url, artifact)
            }
        let (_, constraintArtifact) = try XCTUnwrap(constraintArtifacts.first {
            $0.1.function.imageRelativeOffset == function.imageRelativeOffset
                && $0.1.evidenceID == constraintID && $0.1.execution.solution != nil
        })
        let constraint = try XCTUnwrap(constraints.first { $0.id == constraintID })
        XCTAssertEqual(constraint.kind, .derived)
        XCTAssertTrue(constraint.detail.contains("尚未执行目标进行行为验证"))

        let rawSeed = try XCTUnwrap(constraintArtifact.execution.solution?.inputs["value"])
        let seed = Int8(bitPattern: UInt8(truncatingIfNeeded: rawSeed))
        let seedInput = Int64(seed)

        let pcodeRoute = try XCTUnwrap(saved.evidence.first {
            $0.title == "差分约束输入已完成 P-code 因果切片"
        }, "The solved first-argument branch should produce one bounded Ghidra P-code slice.")
        XCTAssertEqual(pcodeRoute.kind, .derived,
            "A modeled P-code result must not be promoted to Verified native behavior.")
        XCTAssertTrue(pcodeRoute.detail.contains("不代表原生目标已到达该分支"))
        let pcodeRouteIDs = try XCTUnwrap(pcodeRoute.provenance?.relatedEvidenceIDs)
        XCTAssertEqual(pcodeRouteIDs.count, 6)
        XCTAssertEqual(pcodeRouteIDs[0], differential.id)
        XCTAssertEqual(pcodeRouteIDs[1], ghidraEvidence.id)
        XCTAssertTrue(constraints.contains { $0.id == pcodeRouteIDs[2] })
        let pcodeObserved = try XCTUnwrap(saved.evidence.first { $0.id == pcodeRouteIDs[4] })
        let pcodeSlice = try XCTUnwrap(saved.evidence.first { $0.id == pcodeRouteIDs[5] })
        XCTAssertEqual(pcodeObserved.kind, .observed)
        XCTAssertEqual(pcodeObserved.provenance?.tool, "ghidra-pcode-emulator")
        XCTAssertEqual(pcodeSlice.kind, .derived)
        XCTAssertEqual(pcodeSlice.provenance?.tool, "dynamic-slicing")
        XCTAssertEqual(pcodeSlice.provenance?.relatedEvidenceIDs, [pcodeObserved.id])
        let experimentDigest = SHA256.hash(data: Data("automatic-cegis-differential".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let sliceDirectory = projectDirectory.appendingPathComponent(
            "Analysis/DynamicSlicing/\(experimentDigest)", isDirectory: true)
        let sliceArtifacts = try FileManager.default.contentsOfDirectory(at: sliceDirectory,
            includingPropertiesForKeys: nil).filter { $0.pathExtension == "json" }.compactMap {
                url -> DynamicSliceArtifact? in
                guard let data = try? Data(contentsOf: url),
                      let artifact = try? JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: data),
                      artifact.expectedEvidenceID == pcodeSlice.id else { return nil }
                return artifact
            }
        let pcodeSliceArtifact = try XCTUnwrap(sliceArtifacts.first)
        let pcodeConstraintArtifact = try XCTUnwrap(constraintArtifacts.first { $0.1.evidenceID == pcodeRouteIDs[2] })
        let pcodeRawInput = try XCTUnwrap(pcodeConstraintArtifact.1.execution.solution?.inputs["value"])
        let pcodeTrace = try XCTUnwrap(pcodeSliceArtifact.runtimeTrace)
        XCTAssertEqual(pcodeTrace.functionOffset, function.imageRelativeOffset)
        XCTAssertEqual(pcodeTrace.function, function.name)
        XCTAssertEqual(pcodeTrace.inputX0, String(pcodeRawInput))
        XCTAssertEqual(pcodeSliceArtifact.sourceEvidenceID, pcodeObserved.id)
        let criterionOffset = try XCTUnwrap(pcodeTrace.events.first {
            $0.id == pcodeTrace.criterionEventID
        }?.imageRelativeOffset)
        XCTAssertEqual(pcodeSlice.provenance?.imageRelativeOffset, criterionOffset,
            "The slice provenance offset identifies its criterion instruction; function identity comes from its linked trace.")
        XCTAssertEqual(pcodeRoute.provenance?.imageRelativeOffset, function.imageRelativeOffset)
        XCTAssertEqual(pcodeSliceArtifact.runtimeTrace?.inputX0, String(pcodeRawInput))
        let pcodeSignedInput = Int8(bitPattern: UInt8(truncatingIfNeeded: pcodeRawInput))
        XCTAssertTrue(pcodeRoute.detail.contains("value=\(pcodeSignedInput) (Int8;"))
        XCTAssertTrue(pcodeObserved.detail.contains("使用 x0=\(pcodeRawInput) "))
        XCTAssertGreaterThan(pcodeSliceArtifact.result.dataDependencyCount
            + pcodeSliceArtifact.result.controlDependencyCount, 0)
        XCTAssertEqual(pcodeRoute.provenance?.relatedEvidenceIDs.suffix(2).map { $0 },
            [pcodeObserved.id, pcodeSlice.id])

        XCTAssertEqual(plan.domain, -128...127)
        XCTAssertEqual(plan.maximumNodes, 5)
        XCTAssertEqual(plannedAction.status, .queued)
        XCTAssertTrue(plannedAction.requiresRuntimeAuthorization)
        XCTAssertFalse(FileManager.default.fileExists(atPath:
            projectDirectory.appendingPathComponent("Analysis/CEGIS").path),
            "Planning a CEGIS follow-up must not execute the reference binary.")

        // The plan must survive a real database close/reopen before asking for execution consent.
        try store.close()
        store = ProjectStore(root: projectRoot)
        coordinator = ResearchCoordinator(store: store)
        saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let resumedPlanAction = try XCTUnwrap(saved.orchestrationState?.actions.first { $0.id == plannedAction.id })
        XCTAssertEqual(resumedPlanAction.status, .queued)
        XCTAssertEqual(resumedPlanAction.cegisFollowupPlan, plan)

        do {
            _ = try await coordinator.dispatchCEGISFollowup(projectID: projectID,
                actionID: plannedAction.id, runtimeExecutionAuthorized: false)
            XCTFail("A queued CEGIS plan must wait for fresh runtime authorization.")
        } catch let error as SkillExecutionError {
            XCTAssertEqual(error, .executionAuthorizationRequired)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath:
            projectDirectory.appendingPathComponent("Analysis/CEGIS").path),
            "Authorization denial must not start CEGIS or create an artifact.")

        // This is a self-compiled test executable. Authorization is scoped to this exact fixture run.
        let verified = try await coordinator.dispatchCEGISFollowup(projectID: projectID,
            actionID: plannedAction.id, runtimeExecutionAuthorized: true)
        XCTAssertEqual(verified.kind, .verified)
        XCTAssertTrue(verified.provenance?.relatedEvidenceIDs.contains(constraint.id) == true)
        XCTAssertTrue(verified.detail.contains("仅覆盖命令行参考适配器的整数域 -128...127"))
        XCTAssertTrue(verified.detail.contains("初始样本 \(seedInput) 来自分支约束证据"))

        let cegisDirectory = projectDirectory.appendingPathComponent("Analysis/CEGIS")
        let cegisURL = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: cegisDirectory,
            includingPropertiesForKeys: [.isRegularFileKey]).first { $0.pathExtension == "json" })
        let artifactBytes = try Data(contentsOf: cegisURL)
        let artifact = try JSONDecoder.revo.decode(CEGISArtifact.self, from: artifactBytes)
        XCTAssertEqual(artifact.constraintEvidenceID, constraint.id)
        XCTAssertEqual(artifact.seedInputs, [seedInput])
        XCTAssertEqual(artifact.result.exhaustivelyVerifiedInputCount, 256)
        XCTAssertTrue(artifact.hasValidVersionedHistory)

        try store.close()
        let reloadedStore = ProjectStore(root: projectRoot)
        defer { try? reloadedStore.close() }
        let reloadedCoordinator = ResearchCoordinator(store: reloadedStore)
        saved = try XCTUnwrap(try reloadedStore.all().first { $0.id == projectID })
        let reloadedAction = try XCTUnwrap(saved.orchestrationState?.actions.first {
            $0.id == plannedAction.id
        })
        XCTAssertEqual(reloadedAction.status, .completed)
        XCTAssertEqual(reloadedAction.cegisFollowupPlan, plan)

        let replayed = try await reloadedCoordinator.dispatchCEGISFollowup(projectID: projectID,
            actionID: plannedAction.id, runtimeExecutionAuthorized: false)
        XCTAssertEqual(replayed.id, verified.id,
            "SQLite replay must validate the saved CEGIS evidence without rerunning the executable.")
        XCTAssertEqual(try Data(contentsOf: cegisURL), artifactBytes)

        let archive = projectDirectory.appendingPathComponent("automatic-constraint-cegis.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory, outputURL: archive))
        let check = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(check.status, 0, check.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/causal-analysis/path-constraints/"))
        XCTAssertTrue(listing.stdout.contains("export/causal-analysis/dynamic-slices/"),
            "The P-code data/control slice must be included in the portable research ZIP.")
        XCTAssertTrue(listing.stdout.contains("export/causal-analysis/synthesized-functions/"))
        XCTAssertTrue(listing.stdout.contains("export/reports/path-constraints.md"))
        let constraintReport = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/reports/path-constraints.md"])
        XCTAssertTrue(constraintReport.stdout.contains("符号执行与分支路径约束求解报告"))
        XCTAssertTrue(constraintReport.stdout.contains("flowchart TD"))
        XCTAssertTrue(listing.stdout.contains("export/reports/synthesized-functions.md"))
        let cegisReport = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/reports/synthesized-functions.md"])
        XCTAssertTrue(cegisReport.stdout.contains("CEGIS 反例引导归纳程序合成报告"))
        XCTAssertTrue(cegisReport.stdout.contains("flowchart TD"))
        XCTAssertFalse(listing.stdout.contains("/AutomaticCEGISFixture"),
            "The owned executable must remain excluded from the ZIP.")
        let orchestrationPath = try XCTUnwrap(listing.stdout.split(whereSeparator: \.isNewline)
            .map(String.init).first { $0.hasSuffix("/orchestration.json") })
        let exportedOrchestration = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path,
            orchestrationPath])
        XCTAssertEqual(exportedOrchestration.status, 0, exportedOrchestration.stderr)
        let envelope = try JSONDecoder().decode(WorkflowOrchestrationEnvelope.self,
            from: exportedOrchestration.stdoutData)
        XCTAssertEqual(envelope.state?.actions.first { $0.id == plannedAction.id }?.cegisFollowupPlan, plan)
        let evidencePath = try XCTUnwrap(listing.stdout.split(whereSeparator: \.isNewline)
            .map(String.init).first { $0.hasSuffix("/evidence.json") })
        let exportedEvidence = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, evidencePath])
        XCTAssertEqual(exportedEvidence.status, 0, exportedEvidence.stderr)
        let evidence = try JSONDecoder.revo.decode([Evidence].self, from: exportedEvidence.stdoutData)
        XCTAssertTrue(evidence.contains { $0.id == constraint.id && $0.kind == .derived })
        XCTAssertTrue(evidence.contains { $0.id == differential.id && $0.kind == .derived })
        XCTAssertTrue(evidence.contains { $0.id == pcodeRoute.id && $0.kind == .derived
            && $0.provenance?.relatedEvidenceIDs == pcodeRoute.provenance?.relatedEvidenceIDs })
        XCTAssertTrue(evidence.contains { $0.id == pcodeObserved.id && $0.kind == .observed })
        XCTAssertTrue(evidence.contains { $0.id == pcodeSlice.id && $0.kind == .derived })
        XCTAssertTrue(evidence.contains { $0.id == verified.id && $0.kind == .verified })
    }

    func testConstraintCandidateSeedsAuthorizedCEGISAndReplaysThroughZIP() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra/Z3/CEGIS cross-engine fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoConstraintCEGISBridge-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "constraint-cegis-bridge"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixture = Bundle.module.url(forResource: "ConstraintCEGISFixture", withExtension: "c",
            subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("ConstraintCEGISFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-g", "-o", binary.path, fixture.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        let analysis = try GhidraAdapter.analyze(binary,
            outputDirectory: projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true))
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "target" })
        let ghidraEvidence = Evidence(id: "constraint-cegis-ghidra", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned cross-engine fixture.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Constraint to CEGIS fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.evidence = [ghidraEvidence]
        let root = projectDirectory.deletingLastPathComponent()
        let store = ProjectStore(root: root)
        try store.save(project)

        let coordinator = ResearchCoordinator(store: store)
        let constraint = try coordinator.dispatchConstraintSolving(projectID: projectID,
            functionOffset: function.imageRelativeOffset, branchIndex: 0, direction: .conditionTrue,
            domains: ["value": 0...31])
        XCTAssertEqual(constraint.kind, .derived)
        let constraintDirectory = projectDirectory.appendingPathComponent("Analysis/ConstraintSolving")
        let constraintURL = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: constraintDirectory,
            includingPropertiesForKeys: [.isRegularFileKey]).first { $0.pathExtension == "json" })
        let constraintArtifact = try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self,
            from: Data(contentsOf: constraintURL))
        let seedRaw = try XCTUnwrap(constraintArtifact.execution.solution?.inputs["value"])
        let seedInput = try XCTUnwrap(Int64(exactly: seedRaw))
        XCTAssertEqual(try coordinator.previewCEGISConstraintSeed(projectID: projectID,
            functionOffset: function.imageRelativeOffset, evidenceID: constraint.id), seedInput)
        XCTAssertTrue(constraint.detail.contains("value=\(seedInput)"), constraint.detail)

        // This is a self-compiled macOS ARM64 fixture. Execution authorization is explicit,
        // scoped to this owned test binary, and is not reused for any imported application.
        let cegis = try await coordinator.dispatchCEGISValidation(projectID: projectID,
            functionOffset: function.imageRelativeOffset, domain: -8...31, maximumNodes: 5,
            runtimeExecutionAuthorized: true, constraintEvidenceID: constraint.id)
        XCTAssertEqual(cegis.kind, .verified)
        XCTAssertTrue(cegis.provenance?.relatedEvidenceIDs.contains(constraint.id) == true)
        XCTAssertTrue(cegis.detail.contains("初始样本 \(seedInput) 来自分支约束证据"), cegis.detail)
        XCTAssertTrue(cegis.detail.contains("\(seedInput)→\(seedInput * seedInput + 3)"), cegis.detail)

        let restartedCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        let replayed = try await restartedCoordinator.dispatchCEGISValidation(projectID: projectID,
            functionOffset: function.imageRelativeOffset, domain: -8...31, maximumNodes: 5,
            runtimeExecutionAuthorized: false, constraintEvidenceID: constraint.id)
        XCTAssertEqual(replayed.id, cegis.id,
            "A coordinator restart should revalidate and reuse the exact seeded CEGIS result without executing again.")
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let cegisDirectory = projectDirectory.appendingPathComponent("Analysis/CEGIS")
        let cegisURL = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: cegisDirectory,
            includingPropertiesForKeys: [.isRegularFileKey]).first { $0.pathExtension == "json" })
        let artifact = try JSONDecoder.revo.decode(CEGISArtifact.self, from: Data(contentsOf: cegisURL))
        XCTAssertEqual(artifact.schemaVersion, 3)
        XCTAssertEqual(artifact.constraintEvidenceID, constraint.id)
        XCTAssertEqual(artifact.seedInputs, [seedInput])
        XCTAssertTrue(artifact.result.iterations.first?.sampledInputs.contains(seedInput) == true)
        XCTAssertTrue(artifact.hasValidVersionedHistory)
        XCTAssertEqual(saved.evidence.filter { $0.id == constraint.id }.count, 1)
        XCTAssertEqual(saved.evidence.filter { $0.id == cegis.id }.count, 1)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.skill, .cegisValidation)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)

        let archiveURL = projectDirectory.appendingPathComponent("constraint-cegis-bridge.zip")
        guard case .zipArchive = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: saved, projectDirectory: projectDirectory, outputURL: archiveURL))) else {
            return XCTFail("Cross-engine artifacts did not export as a ZIP")
        }
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archiveURL.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/causal-analysis/path-constraints/"))
        XCTAssertTrue(listing.stdout.contains("export/causal-analysis/synthesized-functions/"))
        let cegisDigest = SHA256.hash(data: Data(artifact.evidenceID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let packagedCEGIS = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path,
            "export/causal-analysis/synthesized-functions/\(cegisDigest).json"])
        let exportedArtifact = try JSONDecoder.revo.decode(CEGISArtifact.self, from: packagedCEGIS.stdoutData)
        XCTAssertEqual(exportedArtifact.constraintEvidenceID, constraint.id)
        XCTAssertEqual(exportedArtifact.constraintArtifactSHA256,
            artifact.constraintArtifactSHA256)

        let originalConstraintBytes = try Data(contentsOf: constraintURL)
        try Data("tampered constraint source".utf8).write(to: constraintURL, options: .atomic)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("tampered-constraint-cegis.zip"))))
        try originalConstraintBytes.write(to: constraintURL, options: .atomic)

        let reloaded = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(reloaded.evidence.filter { $0.kind == .verified && $0.id == cegis.id }.count, 1)
    }

    func testConstraintZIPRejectsDetachedDerivedEvidenceHash() throws {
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

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("ConstraintZIPEvidence-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "constraint-zip-evidence"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.macho")
        let sourceBytes = Data("owned non-executable constraint ZIP fixture".utf8)
        try sourceBytes.write(to: sourceURL)
        let binarySHA256 = SHA256.hash(data: sourceBytes).map { String(format: "%02x", $0) }.joined()

        let function = GhidraFunction(name: "target", entryAddress: "0x10000100",
            imageRelativeOffset: "0x100", signature: "int target(int value)", bodyBytes: 64,
            thunk: false, decompilationStatus: "decompiled", calledAddresses: [],
            pseudocode: "int target(int value) { if (value < 8) return 0; return 42; }")
        let analysis = GhidraResult(schemaVersion: 1, program: "owned-constraint-zip-fixture",
            languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: false,
            functions: [function], sha256: binarySHA256)
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: analysisDirectory, withIntermediateDirectories: true)
        try JSONEncoder.revo.encode(analysis).write(to: analysisDirectory.appendingPathComponent("functions.json"))
        let sourceEvidence = Evidence(id: "constraint-zip-ghidra", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned synthetic Ghidra fixture. Binary SHA-256: \(binarySHA256)",
            source: "Synthetic test fixture", provenance: EvidenceProvenance(projectID: projectID,
                binarySHA256: binarySHA256, imageUUID: nil, architecture: "arm64",
                tool: "Ghidra Headless", toolVersion: "12.2"))

        let domains: [String: ClosedRange<UInt64>] = ["value": 0...63]
        let maximumAssignments = 65_536
        guard case .ghidraConstraint(let execution) = try SkillExecutor.execute(.ghidraBranchConstraint(
            function: function, branchIndex: 0, direction: .conditionFalse, domains: domains,
            maximumAssignments: maximumAssignments, bitWidth: 64)) else {
            return XCTFail("Constraint Skill returned an unexpected output type")
        }
        let identity = RequestIdentity(projectID: projectID, binarySHA256: binarySHA256,
            functionOffset: function.imageRelativeOffset, branchIndex: 0, direction: .conditionFalse,
            domains: domains, signedDomains: nil, bitWidth: nil, maximumAssignments: maximumAssignments)
        let identityBytes = try JSONEncoder.revo.encode(identity)
        let digest = SHA256.hash(data: Data(identityBytes.base64EncodedString().utf8))
            .map { String(format: "%02x", $0) }.joined()
        let evidenceID = "constraint-solve-\(digest.prefix(28))"
        let artifact = ConstraintSolvingArtifact(schemaVersion: 1, evidenceID: evidenceID,
            projectID: projectID, binarySHA256: binarySHA256, sourceGhidraEvidenceID: sourceEvidence.id,
            function: function, branchIndex: 0, direction: .conditionFalse, domains: domains,
            signedDomains: nil, bitWidth: nil, maximumAssignments: maximumAssignments, execution: execution)
        let artifactData = try JSONEncoder.revo.encode(artifact)
        let artifactSHA256 = SHA256.hash(data: artifactData).map { String(format: "%02x", $0) }.joined()
        let relativeArtifactPath = "Analysis/ConstraintSolving/\(digest).json"
        let artifactURL = projectDirectory.appendingPathComponent(relativeArtifactPath)
        try FileManager.default.createDirectory(at: artifactURL.deletingLastPathComponent(),
            withIntermediateDirectories: true)
        try artifactData.write(to: artifactURL)

        let candidateEvidence = Evidence(id: evidenceID, kind: .derived,
            title: "Ghidra 分支约束候选已生成",
            detail: "候选已按有限域求解。工件 SHA-256：\(artifactSHA256)",
            source: "SkillExecutor / bounded-constraint-solving v1；\(relativeArtifactPath)",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: binarySHA256,
                architecture: "arm64", tool: "bounded-constraint-solving", toolVersion: "1",
                imageRelativeOffset: function.imageRelativeOffset,
                relatedEvidenceIDs: [sourceEvidence.id], verificationScope: execution.verificationScope))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Constraint ZIP evidence fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        var facts = try XCTUnwrap(project.facts)
        facts.bytes = Int64(sourceBytes.count)
        facts.sha256 = binarySHA256
        project.facts = facts
        project.evidence = [sourceEvidence, candidateEvidence]

        let validArchive = projectDirectory.appendingPathComponent("constraint-valid.zip")
        XCTAssertNoThrow(try ZipPackagingSkill.package(ZipPackagingRequest(project: project,
            projectDirectory: projectDirectory, outputURL: validArchive)))
        XCTAssertTrue(FileManager.default.fileExists(atPath: validArchive.path))
        let archiveCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", validArchive.path])
        XCTAssertEqual(archiveCheck.status, 0, archiveCheck.stderr)
        let artifactEntry = "export/causal-analysis/path-constraints/" +
            SHA256.hash(data: Data(evidenceID.utf8)).map { String(format: "%02x", $0) }.joined() + ".json"
        let exportedArtifact = try ProcessRunner.run("/usr/bin/unzip", ["-p", validArchive.path, artifactEntry])
        XCTAssertEqual(exportedArtifact.status, 0, exportedArtifact.stderr)
        XCTAssertEqual(try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: exportedArtifact.stdoutData), artifact)

        var detached = project
        let candidateIndex = try XCTUnwrap(detached.evidence.firstIndex { $0.id == evidenceID })
        detached.evidence[candidateIndex].detail = "候选已按有限域求解。工件 SHA-256：\(String(repeating: "0", count: 64))"
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: detached,
            projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("constraint-detached.zip"))),
            "ZIP must require the exact constraint artifact hash in its matching Derived evidence.")
    }

    func testConstraintArtifactSQLiteFailureRejectsMismatchAndReusesMatchingOrphan() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra/Z3 constraint persistence recovery fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoConstraintRecovery-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "constraint-persistence-recovery"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixture = Bundle.module.url(forResource: "ConstraintFixture", withExtension: "c", subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("ConstraintFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-g", "-o", binary.path, fixture.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        let analysis = try GhidraAdapter.analyze(binary,
            outputDirectory: projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true))
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "target" })
        let ghidraEvidence = Evidence(id: "constraint-recovery-ghidra", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned fixture analysis.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Constraint persistence recovery fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.evidence = [ghidraEvidence]
        let root = projectDirectory.deletingLastPathComponent()
        let store = ProjectStore(root: root)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        let database = root.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_constraint_evidence BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), 'Ghidra 分支约束候选已生成')>0 BEGIN SELECT RAISE(ABORT, 'fixture constraint evidence persistence failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        func solve(_ target: ResearchCoordinator) throws -> Evidence {
            try target.dispatchConstraintSolving(projectID: projectID,
                functionOffset: function.imageRelativeOffset, branchIndex: 0, direction: .conditionFalse,
                domains: ["value": 0...63])
        }
        XCTAssertThrowsError(try solve(coordinator)) { error in
            XCTAssertTrue(error.localizedDescription.contains("fixture constraint evidence persistence failure"),
                error.localizedDescription)
        }
        XCTAssertFalse(try store.all().first { $0.id == projectID }?.evidence.contains {
            $0.title == "Ghidra 分支约束候选已生成"
        } == true, "A failed SQLite update must not report a saved constraint candidate.")
        let artifactDirectory = projectDirectory.appendingPathComponent("Analysis/ConstraintSolving", isDirectory: true)
        let artifactURLs = try FileManager.default.contentsOfDirectory(at: artifactDirectory,
            includingPropertiesForKeys: [.isRegularFileKey]).filter { $0.pathExtension == "json" }
        let artifactURL = try XCTUnwrap(artifactURLs.first)
        let originalBytes = try Data(contentsOf: artifactURL)

        let dropTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_constraint_evidence'); c.commit(); c.close()"
        let dropped = try ProcessRunner.run("/usr/bin/python3", ["-c", dropTrigger, database.path])
        XCTAssertEqual(dropped.status, 0, dropped.stderr)
        let resumed = ResearchCoordinator(store: ProjectStore(root: root))
        var mismatched = try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: originalBytes)
        mismatched.binarySHA256 = "different-binary"
        let mismatchedBytes = try JSONEncoder.revo.encode(mismatched)
        try mismatchedBytes.write(to: artifactURL, options: .atomic)
        XCTAssertThrowsError(try solve(resumed)) { error in
            XCTAssertTrue(error.localizedDescription.contains("拒绝覆盖"), error.localizedDescription)
        }
        XCTAssertEqual(try Data(contentsOf: artifactURL), mismatchedBytes,
            "A mismatched deterministic orphan must be left intact for investigation.")

        try originalBytes.write(to: artifactURL, options: .atomic)
        let recovered = try solve(resumed)
        XCTAssertEqual(recovered.kind, .derived)
        XCTAssertTrue(recovered.detail.contains("工件 SHA-256："))
        XCTAssertEqual(try Data(contentsOf: artifactURL), originalBytes,
            "Recovery must reuse matching orphan bytes without rewriting them.")
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.evidence.filter { $0.id == recovered.id }.count, 1)
        let actions = try XCTUnwrap(saved.orchestrationState?.actions.filter {
            $0.skill == .constraintSolving && $0.evidenceID == "\(recovered.id)-request"
        })
        XCTAssertEqual(actions.count, 1)
        XCTAssertEqual(actions[0].status, .completed)

        let archive = projectDirectory.appendingPathComponent("constraint-recovered.zip")
        guard case .zipArchive = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: saved, projectDirectory: projectDirectory, outputURL: archive))) else {
            return XCTFail("Recovered constraint candidate was not exported as a ZIP")
        }
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/causal-analysis/path-constraints/"))
    }

    #if DEBUG
    func testSIGKILLAfterConstraintArtifactBeforeSQLiteRecoversAndExports() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra/Z3 constraint crash fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoConstraintCrash-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "constraint-artifact-crash"
        let projectDirectory = root.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixture = Bundle.module.url(forResource: "ConstraintFixture", withExtension: "c", subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("ConstraintFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-g", "-o", binary.path, fixture.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let analysis = try GhidraAdapter.analyze(binary, outputDirectory: analysisDirectory)
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "signedMinusOneTarget" })
        let ghidraEvidence = Evidence(id: "constraint-crash-ghidra-evidence", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned signed fixture analysis.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Constraint artifact crash fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: root)
        try store.save(project)

        let ready = scratch.appendingPathComponent("constraint-artifact-durable")
        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testConstraintArtifactCrashFixtureChild",
                          Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_CONSTRAINT_CRASH_ROOT"] = root.path
        environment["REVO_CONSTRAINT_CRASH_PROJECT_ID"] = projectID
        environment["REVO_CONSTRAINT_CRASH_READY"] = ready.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }

        let deadline = Date().addingTimeInterval(60)
        while child.isRunning && !FileManager.default.fileExists(atPath: ready.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path),
                      "The child did not reach the constraint artifact / pre-SQLite boundary.")
        let artifactDirectory = projectDirectory.appendingPathComponent("Analysis/ConstraintSolving", isDirectory: true)
        let artifacts = try FileManager.default.contentsOfDirectory(at: artifactDirectory,
            includingPropertiesForKeys: [.isRegularFileKey]).filter { $0.pathExtension == "json" }
        let artifactURL = try XCTUnwrap(artifacts.first)
        let artifactBytes = try Data(contentsOf: artifactURL)
        let artifact = try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: artifactBytes)
        XCTAssertEqual(artifact.signedDomains, ["value": -1...(-1)])
        XCTAssertEqual(artifact.bitWidth, 32)
        XCTAssertEqual(artifact.execution.solution?.inputs["value"], UInt64(UInt32.max))
        XCTAssertEqual(artifact.execution.solution?.signedness, Z3IntegerSemantics.signedBitVector.rawValue)
        let durable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let action = try XCTUnwrap(durable.orchestrationState?.actions.first { $0.skill == .constraintSolving })
        XCTAssertEqual(action.status, .running)
        XCTAssertFalse(durable.evidence.contains { $0.title == "Ghidra 分支约束候选已生成" },
                       "SQLite must still be before the constraint evidence commit.")

        terminateCrashFixtureProcess(child)
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let recovered = ResearchCoordinator(store: ProjectStore(root: root))
        let evidence = try recovered.dispatchSignedConstraintSolving(projectID: projectID,
            functionOffset: function.imageRelativeOffset, branchIndex: 0, direction: .conditionTrue,
            domains: ["value": -1...(-1)], bitWidth: 32)
        XCTAssertEqual(evidence.kind, .derived)
        XCTAssertTrue(evidence.detail.contains("value=-1"), evidence.detail)
        XCTAssertTrue(evidence.detail.contains("32-bit signed bit-vector semantics"), evidence.detail)
        XCTAssertEqual(try Data(contentsOf: artifactURL), artifactBytes,
                       "Recovery must revalidate and reuse the exact persisted constraint artifact.")
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.evidence.filter { $0.id == evidence.id }.count, 1)
        XCTAssertEqual(saved.orchestrationState?.actions.first { $0.id == action.id }?.status, .completed)

        await recovered.exportSelected(projectID: projectID)
        let exported = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let archive = try XCTUnwrap(exported.exportPath)
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/causal-analysis/path-constraints/"))
        XCTAssertFalse(listing.stdout.contains("ConstraintFixture"), "ZIP must not include the owned executable.")
    }

    func testConstraintArtifactCrashFixtureChild() async throws {
        guard let root = ProcessInfo.processInfo.environment["REVO_CONSTRAINT_CRASH_ROOT"],
              let projectID = ProcessInfo.processInfo.environment["REVO_CONSTRAINT_CRASH_PROJECT_ID"],
              let readyPath = ProcessInfo.processInfo.environment["REVO_CONSTRAINT_CRASH_READY"] else {
            throw XCTSkip("Child-only constraint artifact crash fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        coordinator.constraintArtifactWrittenHook = {
            try? Data("constraint artifact is durable".utf8)
                .write(to: URL(fileURLWithPath: readyPath), options: .atomic)
            while true { Thread.sleep(forTimeInterval: 0.05) }
        }
        let project = try XCTUnwrap(coordinator.projects.first { $0.id == projectID })
        let analysisURL = URL(fileURLWithPath: project.sourcePath).deletingLastPathComponent()
            .appendingPathComponent("Analysis/Ghidra/functions.json")
        let analysis = try JSONDecoder.revo.decode(GhidraResult.self, from: Data(contentsOf: analysisURL))
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "signedMinusOneTarget" })
        _ = try coordinator.dispatchSignedConstraintSolving(projectID: projectID,
            functionOffset: function.imageRelativeOffset, branchIndex: 0, direction: .conditionTrue,
            domains: ["value": -1...(-1)], bitWidth: 32)
        XCTFail("The child should remain stopped at the artifact/SQLite boundary until killed.")
    }
    #endif

    func testSignedConstraintRequestPersistsProvenanceAndExportsRecomputedArtifact() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the signed Ghidra/Z3 coordinator workflow fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoSignedConstraintDispatch-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "signed-constraint-project"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixture = Bundle.module.url(forResource: "ConstraintFixture", withExtension: "c", subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("ConstraintFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-g", "-o", binary.path, fixture.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let analysis = try GhidraAdapter.analyze(binary, outputDirectory: analysisDirectory)
        let signedFunction = try XCTUnwrap(analysis.functions.first { $0.name == "signedMinusOneTarget" })
        let unsignedFunction = try XCTUnwrap(analysis.functions.first { $0.name == "unsignedAllOnesTarget" })
        XCTAssertNoThrow(try GhidraConstraintExtractor.extract(from: signedFunction, branchIndex: 0, direction: .conditionTrue),
            "Signed decompilation: \(signedFunction.pseudocode)")
        XCTAssertNoThrow(try GhidraConstraintExtractor.extract(from: unsignedFunction, branchIndex: 0, direction: .conditionTrue),
            "Unsigned decompilation: \(unsignedFunction.pseudocode)")
        let nativeBitSemantics = try ProcessRunner.run(binary.path, ["bits"], timeout: 5)
        XCTAssertEqual(nativeBitSemantics.status, 0, "Owned native fixture must accept the signed -1 and reject unsigned all-ones < 0")
        let ghidraEvidence = Evidence(id: "signed-constraint-ghidra-evidence", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned signed fixture analysis.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Signed constraint fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        let database = projectDirectory.deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("projects.sqlite")
        let installCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_signed_constraint_completion BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '从 Ghidra 条件生成有限域候选')>0 BEGIN SELECT RAISE(ABORT, 'fixture signed constraint completion failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installCompletionTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        do {
            _ = try coordinator.dispatchSignedConstraintSolving(projectID: projectID,
                functionOffset: signedFunction.imageRelativeOffset, branchIndex: 0, direction: .conditionTrue,
                domains: ["value": -1...(-1)], bitWidth: 32)
            XCTFail("The fixture must reject scheduler completion after the signed result evidence is durable.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture signed constraint completion failure"),
                error.localizedDescription)
        }
        let liveAfterFailure = try XCTUnwrap(coordinator.selected)
        XCTAssertEqual(liveAfterFailure.state, .completed,
            "The live project must restore its last committed state after completion persistence fails.")
        let liveSignedAction = try XCTUnwrap(liveAfterFailure.orchestrationState?.actions.last)
        XCTAssertEqual(liveSignedAction.skill, .constraintSolving)
        XCTAssertEqual(liveSignedAction.status, .running)
        let durableAfterFailure = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(durableAfterFailure.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(durableAfterFailure.evidence.filter { $0.title == "Ghidra 分支约束候选已生成" }.count, 1)

        let removeCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_signed_constraint_completion'); c.commit(); c.close()"
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeCompletionTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        let restored = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        let result = try restored.dispatchSignedConstraintSolving(projectID: projectID,
            functionOffset: signedFunction.imageRelativeOffset, branchIndex: 0, direction: .conditionTrue,
            domains: ["value": -1...(-1)], bitWidth: 32)
        XCTAssertEqual(result.kind, .derived)
        XCTAssertEqual(result.provenance?.imageRelativeOffset, signedFunction.imageRelativeOffset)
        XCTAssertTrue(result.detail.contains("value=-1"), result.detail)
        XCTAssertTrue(result.detail.contains("32-bit signed bit-vector semantics"), result.detail)
        XCTAssertTrue(result.detail.contains("尚未执行目标进行行为验证"), result.detail)

        let unsignedResult = try restored.dispatchConstraintSolving(projectID: projectID,
            functionOffset: unsignedFunction.imageRelativeOffset, branchIndex: 0, direction: .conditionTrue,
            domains: ["value": UInt64(UInt32.max)...UInt64(UInt32.max), "zero": 0...0], bitWidth: 32)
        XCTAssertEqual(unsignedResult.kind, .derived)
        XCTAssertTrue(unsignedResult.detail.contains("当前有限域内没有找到解"), unsignedResult.detail)
        XCTAssertTrue(unsignedResult.detail.contains("32-bit unsigned bit-vector semantics"), unsignedResult.detail)

        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.evidence.last?.id, unsignedResult.id)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.skill, .constraintSolving)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)

        let verifiedReload = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        let restoredSigned = try verifiedReload.dispatchSignedConstraintSolving(projectID: projectID,
            functionOffset: signedFunction.imageRelativeOffset, branchIndex: 0, direction: .conditionTrue,
            domains: ["value": -1...(-1)], bitWidth: 32)
        let restoredUnsigned = try verifiedReload.dispatchConstraintSolving(projectID: projectID,
            functionOffset: unsignedFunction.imageRelativeOffset, branchIndex: 0, direction: .conditionTrue,
            domains: ["value": UInt64(UInt32.max)...UInt64(UInt32.max), "zero": 0...0], bitWidth: 32)
        XCTAssertEqual(restoredSigned.id, result.id)
        XCTAssertEqual(restoredUnsigned.id, unsignedResult.id)
        let restoredProject = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let restoredConstraintActions = restoredProject.orchestrationState?.actions.filter { $0.skill == .constraintSolving } ?? []
        XCTAssertEqual(restoredConstraintActions.count, 2)
        XCTAssertTrue(restoredConstraintActions.allSatisfy { $0.status == .completed })

        let artifactDirectory = projectDirectory.appendingPathComponent("Analysis/ConstraintSolving")
        let artifactURLs = try XCTUnwrap(FileManager.default.enumerator(at: artifactDirectory,
            includingPropertiesForKeys: [.isRegularFileKey])?.allObjects.compactMap { $0 as? URL })
        XCTAssertEqual(artifactURLs.count, 2)
        let artifacts = try artifactURLs.map {
            try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: Data(contentsOf: $0))
        }
        let signedArtifact = try XCTUnwrap(artifacts.first { $0.signedDomains != nil })
        let unsignedArtifact = try XCTUnwrap(artifacts.first { $0.signedDomains == nil })
        XCTAssertEqual(signedArtifact.domains, [:])
        XCTAssertEqual(signedArtifact.signedDomains, ["value": -1...(-1)])
        XCTAssertEqual(signedArtifact.bitWidth, 32)
        XCTAssertEqual(signedArtifact.execution.solution?.inputs["value"], 0xFFFF_FFFF)
        XCTAssertEqual(signedArtifact.execution.solution?.signedness, Z3IntegerSemantics.signedBitVector.rawValue)
        XCTAssertEqual(signedArtifact.execution.solverMetadata?.bitWidth, 32)
        XCTAssertEqual(signedArtifact.execution.solverMetadata?.signedness, Z3IntegerSemantics.signedBitVector.rawValue)
        XCTAssertEqual(signedArtifact.execution.solverMetadata?.querySHA256.count, 64)
        XCTAssertEqual(unsignedArtifact.domains, ["value": UInt64(UInt32.max)...UInt64(UInt32.max), "zero": 0...0])
        XCTAssertNil(unsignedArtifact.execution.solution,
            "0xFFFFFFFF compared with an explicit zero input must be unsatisfiable under unsigned ordering")
        XCTAssertEqual(unsignedArtifact.bitWidth, 32)
        XCTAssertEqual(unsignedArtifact.execution.solverMetadata?.method, "Z3 SMT-LIB QF_BV")
        XCTAssertEqual(unsignedArtifact.execution.solverMetadata?.version, "5.3.3")
        XCTAssertEqual(unsignedArtifact.execution.solverMetadata?.bitWidth, 32)
        XCTAssertEqual(unsignedArtifact.execution.solverMetadata?.signedness, Z3IntegerSemantics.unsignedBitVector.rawValue)
        XCTAssertEqual(unsignedArtifact.execution.solverMetadata?.querySHA256.count, 64)

        let archiveURL = projectDirectory.appendingPathComponent("signed-constraint-fixture.zip")
        guard case .zipArchive = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: saved, projectDirectory: projectDirectory, outputURL: archiveURL))) else {
            return XCTFail("ZIP Skill returned an unexpected result type")
        }
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archiveURL.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        let entries = listing.stdout.split(whereSeparator: \.isNewline).filter {
            $0.hasPrefix("export/causal-analysis/path-constraints/") && $0.hasSuffix(".json")
        }
        XCTAssertEqual(entries.count, 2)
        let exportedArtifacts = try entries.map { entry -> ConstraintSolvingArtifact in
            let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, String(entry)])
            XCTAssertEqual(exported.status, 0, "zip entry \(entry): \(exported.stderr)")
            XCTAssertFalse(exported.stdout.isEmpty, "zip entry \(entry); stderr: \(exported.stderr)")
            return try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: Data(exported.stdout.utf8))
        }
        let exportedSigned = try XCTUnwrap(exportedArtifacts.first { $0.signedDomains != nil })
        let exportedUnsigned = try XCTUnwrap(exportedArtifacts.first { $0.signedDomains == nil })
        XCTAssertEqual(exportedSigned, signedArtifact)
        XCTAssertEqual(exportedUnsigned, unsignedArtifact)

        var tampered = signedArtifact
        tampered.execution.solution?.querySHA256 = String(repeating: "0", count: 64)
        let signedArtifactIndex = try XCTUnwrap(artifacts.firstIndex { $0.signedDomains != nil })
        let signedArtifactURL = artifactURLs[signedArtifactIndex]
        try JSONEncoder.revo.encode(tampered).write(to: signedArtifactURL, options: .atomic)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory, outputURL: projectDirectory.appendingPathComponent("tampered-signed.zip"))))
    }

    func testDeepModeAutomaticallyPersistsConstraintCandidatesAndRecomputesZIP() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the owned Deep Ghidra/Z3 automation fixture.")
        }
        guard Z3ConstraintSolver.isAvailable() else {
            throw XCTSkip("The owned Deep automation fixture requires the local Z3 CLI.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoDeepConstraintAutomation-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = UUID().uuidString
        let fixture = Bundle.module.url(forResource: "ConstraintFixture", withExtension: "c",
            subdirectory: "Fixtures")!
        let staging = scratch.appendingPathComponent("ipa-staging", isDirectory: true)
        let appDirectory = staging.appendingPathComponent("Payload/ConstraintFixture.app", isDirectory: true)
        try FileManager.default.createDirectory(at: appDirectory, withIntermediateDirectories: true)
        let binary = appDirectory.appendingPathComponent("ConstraintFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", "-g",
            "-o", binary.path, fixture.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let plist = try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleExecutable": "ConstraintFixture",
            "CFBundleIdentifier": "com.unbin.deep-constraint-fixture",
            "CFBundleName": "ConstraintFixture"
        ], format: .xml, options: 0)
        try plist.write(to: appDirectory.appendingPathComponent("Info.plist"), options: .atomic)
        let archive = scratch.appendingPathComponent("ConstraintFixture.ipa")
        let zip = Process()
        zip.executableURL = URL(fileURLWithPath: "/usr/bin/zip")
        zip.arguments = ["-qr", archive.path, "Payload"]
        zip.currentDirectoryURL = staging
        try zip.run()
        zip.waitUntilExit()
        XCTAssertEqual(zip.terminationStatus, 0)

        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceIPA = projectDirectory.appendingPathComponent("ConstraintFixture.ipa")
        try FileManager.default.copyItem(at: archive, to: sourceIPA)
        let facts = try StaticAnalyzer.inspect(sourceIPA)
        XCTAssertEqual(facts.format, "iOS 应用归档")
        XCTAssertNotEqual(facts.sha256, facts.executableSHA256)
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let analysis = try GhidraAdapter.analyze(sourceIPA, outputDirectory: analysisDirectory)
        XCTAssertEqual(analysis.sha256, facts.executableSHA256)
        XCTAssertGreaterThan(analysis.functions.filter(GhidraQualityAssessment.isSuitableForSemanticInference).count, 0)

        let ghidraEvidence = Evidence(id: "deep-automation-ghidra-\(projectID)", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned fixture; actual Ghidra output.", source: "Ghidra 12.2",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: analysis.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .queued)
        project.id = projectID
        project.name = "Deep constraint automation fixture"
        project.originalName = sourceIPA.lastPathComponent
        project.sourcePath = sourceIPA.path
        project.depth = .deep
        project.facts = facts
        project.completedStages = ["执行环境评估", "Ghidra 反编译"]
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        try store.save(project)

        let suiteName = "RevoDeepConstraintAutomation-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defaults.removePersistentDomain(forName: suiteName)
        defer { defaults.removePersistentDomain(forName: suiteName) }
        XCTAssertNil(SemanticProviderPreferences.configuration(defaults: defaults),
            "The automation fixture must not make a model request.")
        let coordinator = ResearchCoordinator(store: store, semanticDefaults: defaults)
        coordinator.resume(projectID: projectID)

        let deadline = Date().addingTimeInterval(90)
        while Date() < deadline {
            guard let current = coordinator.projects.first(where: { $0.id == projectID }) else { break }
            if current.state == .completed || current.state == .failed { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let completed = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(completed.state, .completed, completed.error ?? completed.stageDetail)
        XCTAssertTrue(completed.completedStages.contains("Deep 分支约束候选"))
        let constraints = completed.evidence.filter { $0.title == "Ghidra 分支约束候选已生成" }
        let scanSummary = completed.evidence.first { $0.title == "Deep 分支候选扫描受限" }
        let branchDescriptions = analysis.functions.compactMap { function -> String? in
            guard function.pseudocode.contains("if") else { return nil }
            let branches = (try? GhidraConstraintExtractor.branchConditions(in: function.pseudocode)) ?? []
            return "\(function.signature) params=\(function.parameters ?? []) branches=\(branches.prefix(2).joined(separator: " | "))"
        }
        XCTAssertGreaterThan(constraints.count, 0,
            "Deep mode should route actual Ghidra branches to Z3 automatically. "
                + "Scan: \(scanSummary?.detail ?? "missing scan summary"). "
                + "Priority records: \(completed.evidence.filter { $0.title == "函数复核优先级" }.count). "
                + "Ghidra branches: \(branchDescriptions.prefix(8).joined(separator: "\n"))")
        XCTAssertTrue(constraints.allSatisfy { $0.kind == .derived && $0.detail.contains("尚未执行目标进行行为验证") })
        let actions = completed.orchestrationState?.actions.filter { $0.skill == .constraintSolving } ?? []
        XCTAssertEqual(actions.count, constraints.count)
        XCTAssertTrue(actions.allSatisfy { $0.status == .completed })

        await coordinator.exportSelected(projectID: projectID)
        try store.close()
        let reopenedStore = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        defer { try? reopenedStore.close() }
        let exported = try XCTUnwrap(try reopenedStore.all().first { $0.id == projectID })
        XCTAssertEqual(exported.evidence.filter { $0.title == "Ghidra 分支约束候选已生成" }.count, constraints.count)
        XCTAssertEqual(exported.orchestrationState?.actions.filter { $0.skill == .constraintSolving }
            .allSatisfy { $0.status == .completed }, true)
        let exportedArchiveURL = projectDirectory.appendingPathComponent("Deep-recomputed-after-reload.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: exported,
            projectDirectory: projectDirectory, outputURL: exportedArchiveURL))
        let exportedArchivePath = exportedArchiveURL.path
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", exportedArchivePath])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", exportedArchivePath])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        let artifactEntries = listing.stdout.split(whereSeparator: { $0.isNewline }).filter {
            $0.hasPrefix("export/causal-analysis/path-constraints/") && $0.hasSuffix(".json")
        }
        XCTAssertEqual(artifactEntries.count, constraints.count)
        XCTAssertFalse(listing.stdout.contains("/ConstraintFixture"), "The owned executable must not enter the ZIP.")
        for entry in artifactEntries {
            let extracted = try ProcessRunner.run("/usr/bin/unzip", ["-p", exportedArchivePath, String(entry)])
            XCTAssertEqual(extracted.status, 0, extracted.stderr)
            let artifact = try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self,
                from: Data(extracted.stdout.utf8))
            XCTAssertTrue(constraints.contains { $0.id == artifact.evidenceID })
            XCTAssertEqual(artifact.binarySHA256, facts.sha256)
            XCTAssertEqual(artifact.imageSHA256, facts.executableSHA256)
            XCTAssertEqual(artifact.execution.solverMetadata?.method, "Z3 SMT-LIB QF_BV")
        }
    }

    func testCEGISHistoryTamperingRejectedByCoordinatorAndZIP() async throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("CEGISHistory-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects")
        let directory = root.appendingPathComponent("fixture")
        let ghidraDirectory = directory.appendingPathComponent("Analysis/Ghidra")
        let artifactDirectory = directory.appendingPathComponent("Analysis/CEGIS")
        try FileManager.default.createDirectory(at: ghidraDirectory, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: artifactDirectory, withIntermediateDirectories: true)
        let binary = directory.appendingPathComponent("fixture")
        let source = directory.appendingPathComponent("fixture.c")
        try "int main(void) { return 0; }\n".write(to: source, atomically: true, encoding: .utf8)
        let compiled = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", source.path, "-o", binary.path])
        XCTAssertEqual(compiled.status, 0, compiled.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        let function = GhidraFunction(name: "fixture", entryAddress: "0x100000000", imageRelativeOffset: "0x0", signature: "int fixture(int)", bodyBytes: 16, thunk: false, decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return x*x;")
        let analysis = GhidraResult(schemaVersion: 1, program: "fixture", languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: false, functions: [function], sha256: facts.sha256)
        try JSONEncoder.revo.encode(analysis).write(to: ghidraDirectory.appendingPathComponent("functions.json"))
        struct Identity: Codable { var projectID: String; var binarySHA256: String; var functionOffset: String; var argumentPrefix: [String]; var domain: ClosedRange<Int64>; var maximumNodes: Int }
        let domain: ClosedRange<Int64> = -4...4
        let identity = Identity(projectID: "fixture", binarySHA256: facts.sha256, functionOffset: "0x0", argumentPrefix: [], domain: domain, maximumNodes: 3)
        let digest = SHA256.hash(data: Data(try JSONEncoder.revo.encode(identity).base64EncodedString().utf8)).map { String(format: "%02x", $0) }.joined()
        let evidenceID = "cegis-\(digest.prefix(28))"
        let result = try BoundedCEGIS(maximumNodes: 3, maximumDomainSize: 9).synthesize(domain: domain) { $0 * $0 }
        XCTAssertFalse(result.counterexamples.isEmpty)
        var artifact = CEGISArtifact(schemaVersion: 2, evidenceID: evidenceID, signalID: "\(evidenceID)-request-fixture", projectID: "fixture", binarySHA256: facts.sha256, sourceGhidraEvidenceID: "ghidra-fixture", function: function, argumentPrefix: [], domain: domain, maximumNodes: 3, result: result)
        let artifactURL = artifactDirectory.appendingPathComponent("\(digest).json")
        var artifactBytes = try JSONEncoder.revo.encode(artifact)
        try artifactBytes.write(to: artifactURL)
        func hash(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
        let sourceEvidence = Evidence(id: "ghidra-fixture", kind: .derived, title: "Ghidra 函数恢复完成", detail: "fixture", source: "test", provenance: EvidenceProvenance(projectID: "fixture", binarySHA256: facts.sha256, imageUUID: facts.imageUUID, architecture: facts.architectures.first, tool: "Ghidra Headless", toolVersion: "12.2"))
        var evidence = Evidence(id: evidenceID, kind: .verified, title: "CEGIS 有限域候选已验证", detail: "CEGIS 历史格式：2。工件 SHA-256：\(hash(artifactBytes))", source: "test", provenance: EvidenceProvenance(projectID: "fixture", binarySHA256: facts.sha256, imageRelativeOffset: "0x0", relatedEvidenceIDs: [sourceEvidence.id], verificationScope: "-4...4"))
        var project = recoveryProject(state: .completed)
        project.id = "fixture"; project.sourcePath = binary.path; project.facts = facts; project.evidence = [sourceEvidence, evidence]
        let store = ProjectStore(root: root)
        try store.save(project)
        let baseline = ResearchCoordinator(store: store)
        _ = try await baseline.dispatchCEGISValidation(projectID: project.id, functionOffset: "0x0", domain: domain, maximumNodes: 3, runtimeExecutionAuthorized: false)
        let validZIP = directory.appendingPathComponent("valid.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: validZIP))
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/unzip", ["-t", validZIP.path]).status, 0)
        artifact.result.counterexamples.removeAll()
        artifactBytes = try JSONEncoder.revo.encode(artifact)
        try artifactBytes.write(to: artifactURL)
        evidence.detail = "CEGIS 历史格式：2。工件 SHA-256：\(hash(artifactBytes))"
        project.evidence = [sourceEvidence, evidence]
        try store.save(project)
        let recovered = ResearchCoordinator(store: ProjectStore(root: root))
        do {
            _ = try await recovered.dispatchCEGISValidation(projectID: project.id, functionOffset: "0x0", domain: domain, maximumNodes: 3, runtimeExecutionAuthorized: false)
            XCTFail("Coordinator must reject inconsistent history even when its evidence hash matches.")
        } catch { XCTAssertTrue(error.localizedDescription.contains("拒绝覆盖"), error.localizedDescription) }
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: directory.appendingPathComponent("invalid.zip"))))
        artifact.result = result
        artifact.result.iterations[0].candidateExpression = nil
        artifactBytes = try JSONEncoder.revo.encode(artifact)
        try artifactBytes.write(to: artifactURL)
        evidence.detail = "CEGIS 历史格式：2。工件 SHA-256：\(hash(artifactBytes))"
        project.evidence = [sourceEvidence, evidence]
        try store.save(project)
        let stripped = ResearchCoordinator(store: ProjectStore(root: root))
        do {
            _ = try await stripped.dispatchCEGISValidation(projectID: project.id, functionOffset: "0x0", domain: domain, maximumNodes: 3, runtimeExecutionAuthorized: false)
            XCTFail("Version 2 must reject a stripped candidate expression.")
        } catch { XCTAssertTrue(error.localizedDescription.contains("拒绝覆盖"), error.localizedDescription) }
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: directory.appendingPathComponent("stripped.zip"))))
        artifact.schemaVersion = 1
        for index in artifact.result.iterations.indices { artifact.result.iterations[index].candidateExpression = nil }
        artifactBytes = try JSONEncoder.revo.encode(artifact)
        try artifactBytes.write(to: artifactURL)
        evidence.detail = "CEGIS 历史格式：2。工件 SHA-256：\(hash(artifactBytes))"
        project.evidence = [sourceEvidence, evidence]
        try store.save(project)
        let downgraded = ResearchCoordinator(store: ProjectStore(root: root))
        do {
            _ = try await downgraded.dispatchCEGISValidation(projectID: project.id, functionOffset: "0x0", domain: domain, maximumNodes: 3, runtimeExecutionAuthorized: false)
            XCTFail("Version marker must reject a mismatched legacy artifact.")
        } catch { XCTAssertTrue(error.localizedDescription.contains("拒绝覆盖"), error.localizedDescription) }
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: directory.appendingPathComponent("downgraded.zip"))))
        evidence.detail = "工件 SHA-256：\(hash(artifactBytes))"
        project.evidence = [sourceEvidence, evidence]
        try store.save(project)
        let legacy = ResearchCoordinator(store: ProjectStore(root: root))
        _ = try await legacy.dispatchCEGISValidation(projectID: project.id, functionOffset: "0x0", domain: domain, maximumNodes: 3, runtimeExecutionAuthorized: false)
        let legacyZIP = directory.appendingPathComponent("legacy.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: project, projectDirectory: directory, outputURL: legacyZIP))
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", legacyZIP.path])
        let sourceEntry = try XCTUnwrap(listing.stdout.split(separator: "\n").first { $0.contains("source-like/functions/cegis-") })
        let legacySource = try ProcessRunner.run("/usr/bin/unzip", ["-p", legacyZIP.path, String(sourceEntry)])
        XCTAssertTrue(legacySource.stdout.contains("Legacy iteration history: structural checks only."))
        artifact.schemaVersion = 2
        artifact.result = result
        let orphanBytes = try JSONEncoder.revo.encode(artifact)
        try orphanBytes.write(to: artifactURL)
        project.evidence = [sourceEvidence]
        try store.save(project)
        let orphanRecovery = ResearchCoordinator(store: ProjectStore(root: root))
        do {
            _ = try await orphanRecovery.dispatchCEGISValidation(projectID: project.id, functionOffset: "0x0", domain: domain, maximumNodes: 3, runtimeExecutionAuthorized: false)
            XCTFail("An orphaned version 2 artifact must not bypass fresh runtime authorization.")
        } catch { XCTAssertEqual(error as? SkillExecutionError, .executionAuthorizationRequired) }
        XCTAssertEqual(try Data(contentsOf: artifactURL), orphanBytes)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("Analysis/CEGISQuarantine").path))
        let orphanProject = try XCTUnwrap(try store.all().first { $0.id == project.id })
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: orphanProject, projectDirectory: directory, outputURL: directory.appendingPathComponent("orphan.zip"))))
    }

    func testCEGISRequiresPerRunAuthorizationPersistsVerifiedFiniteDomainAndExportsWithoutRerun() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra-backed CEGIS workflow fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoCEGISDispatch-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "cegis-project"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixture = Bundle.module.url(forResource: "CEGISFixture", withExtension: "c", subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("CEGISFixture")
        let invocationLog = projectDirectory.appendingPathComponent("cegis-reference-runs.txt")
        let originalFixtureSource = try String(contentsOf: fixture, encoding: .utf8)
        let outputLine = "    printf(\"%lld\\n\", reference_function(strtoll(argv[1], NULL, 10)));"
        let escapedLogPath = invocationLog.path
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let countedOutputLine = "    FILE *runLog = fopen(\"\(escapedLogPath)\", \"a\");\n" +
            "    if (runLog) { fputs(argv[1], runLog); fputc('|', runLog); fclose(runLog); }\n" + outputLine
        let countedFixtureSource = originalFixtureSource.replacingOccurrences(of: outputLine, with: countedOutputLine)
        XCTAssertNotEqual(countedFixtureSource, originalFixtureSource,
            "The owned CEGIS fixture must record actual reference-program invocations.")
        let countedFixture = projectDirectory.appendingPathComponent("CEGISFixture-counted.c")
        try countedFixtureSource.write(to: countedFixture, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-g", "-o", binary.path, countedFixture.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        XCTAssertEqual(facts.platform, "macOS")
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let analysis = try GhidraAdapter.analyze(binary, outputDirectory: analysisDirectory)
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "reference_function" })
        let ghidraEvidence = Evidence(id: "cegis-ghidra-evidence", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned CEGIS fixture analysis.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "CEGIS fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        do {
            _ = try await coordinator.dispatchCEGISValidation(projectID: projectID,
                functionOffset: function.imageRelativeOffset, domain: -8...8,
                maximumNodes: 5, runtimeExecutionAuthorized: false)
            XCTFail("CEGIS must require per-run runtime authorization")
        } catch {
            XCTAssertEqual(error as? SkillExecutionError, .executionAuthorizationRequired)
        }
        var saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.orchestrationState?.stopReason, .waitingForRuntimeAuthorization)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .queued)
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectDirectory.appendingPathComponent("Analysis/CEGIS").path))

        let cancellation = ProcessCancellationToken()
        cancellation.cancel()
        do {
            _ = try await coordinator.dispatchCEGISValidation(projectID: projectID,
                functionOffset: function.imageRelativeOffset, domain: -8...8,
                maximumNodes: 5, runtimeExecutionAuthorized: true, cancellationToken: cancellation)
            XCTFail("A cancelled CEGIS run must stop before invoking the fixture.")
        } catch {
            XCTAssertEqual(error as? CEGISError, .cancelled)
        }
        saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .blocked)
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectDirectory.appendingPathComponent("Analysis/CEGIS").path))

        let database = projectDirectory.deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("projects.sqlite")
        let installCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_cegis_completion BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '有限域内 17 个输入与参考程序一致')>0 BEGIN SELECT RAISE(ABORT, 'fixture CEGIS completion write failure'); END\"); c.commit(); c.close()"
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installCompletionTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)
        do {
            _ = try await coordinator.dispatchCEGISValidation(projectID: projectID,
                functionOffset: function.imageRelativeOffset, domain: -8...8,
                maximumNodes: 5, runtimeExecutionAuthorized: true)
            XCTFail("The fixture must reject scheduler completion after Verified evidence is durable.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture CEGIS completion write failure"),
                error.localizedDescription)
        }
        let initialInvocations = try String(contentsOf: invocationLog, encoding: .utf8)
        XCTAssertEqual(initialInvocations.split(separator: "|").count, 17,
            "The finite-domain CEGIS run should execute each of its 17 reference inputs once.")
        let liveAfterFailure = try XCTUnwrap(coordinator.selected)
        XCTAssertEqual(liveAfterFailure.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(liveAfterFailure.evidence.filter { $0.kind == .verified }.count, 1)
        let durableAfterFailure = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(durableAfterFailure.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(durableAfterFailure.evidence.filter { $0.kind == .verified }.count, 1)

        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_cegis_completion'); c.commit(); c.close()",
            database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        let recoveredCoordinator = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        let output = try await recoveredCoordinator.dispatchCEGISValidation(projectID: projectID,
            functionOffset: function.imageRelativeOffset, domain: -8...8,
            maximumNodes: 5, runtimeExecutionAuthorized: false)
        XCTAssertEqual(try String(contentsOf: invocationLog, encoding: .utf8), initialInvocations,
            "Restart reconciliation must not execute the reference program again.")
        XCTAssertEqual(output.kind, .verified)
        XCTAssertEqual(output.provenance?.verificationScope?.contains("17 个输入"), true)
        XCTAssertEqual(output.provenance?.relatedEvidenceIDs, [ghidraEvidence.id])
        XCTAssertTrue(output.detail.contains("不表示全域等价"))
        saved = try XCTUnwrap(recoveredCoordinator.selected)
        XCTAssertEqual(saved.evidence.last?.id, output.id)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.skill, .cegisValidation)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        XCTAssertTrue(saved.orchestrationState?.actions.last?.verificationScope?.contains("整数域") == true)
        let artifactDirectory = projectDirectory.appendingPathComponent("Analysis/CEGIS")
        let artifactURL = try XCTUnwrap(FileManager.default.enumerator(at: artifactDirectory,
            includingPropertiesForKeys: [.isRegularFileKey])?.allObjects.compactMap { $0 as? URL }.first)
        let artifact = try JSONDecoder.revo.decode(CEGISArtifact.self, from: Data(contentsOf: artifactURL))
        XCTAssertEqual(artifact.result.exhaustivelyVerifiedInputCount, 17)
        XCTAssertEqual(artifact.result.referenceOutputs.count, 17)
        XCTAssertFalse(artifact.result.counterexamples.isEmpty)

        let duplicate = try await recoveredCoordinator.dispatchCEGISValidation(projectID: projectID,
            functionOffset: function.imageRelativeOffset, domain: -8...8,
            maximumNodes: 5, runtimeExecutionAuthorized: false)
        XCTAssertEqual(duplicate.id, output.id)
        let originalArtifactData = try Data(contentsOf: artifactURL)
        var coordinatorTamper = artifact
        coordinatorTamper.result.referenceOutputs[0].output += 1
        try JSONEncoder.revo.encode(coordinatorTamper).write(to: artifactURL, options: .atomic)
        do {
            _ = try await recoveredCoordinator.dispatchCEGISValidation(projectID: projectID,
                functionOffset: function.imageRelativeOffset, domain: -8...8,
                maximumNodes: 5, runtimeExecutionAuthorized: false)
            XCTFail("A retry must reject a modified persisted CEGIS artifact.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("工件或来源已变化"))
        }
        try originalArtifactData.write(to: artifactURL, options: .atomic)

        let archiveURL = projectDirectory.appendingPathComponent("cegis-fixture.zip")
        let originalPermissions = try XCTUnwrap((try FileManager.default.attributesOfItem(atPath: binary.path)[.posixPermissions] as? NSNumber)?.intValue)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: binary.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: originalPermissions], ofItemAtPath: binary.path) }
        guard case .zipArchive = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: saved, projectDirectory: projectDirectory, outputURL: archiveURL))) else {
            return XCTFail("ZIP Skill returned an unexpected result type")
        }
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archiveURL.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/causal-analysis/synthesized-functions/"))
        XCTAssertTrue(listing.stdout.contains("export/source-like/functions/cegis-"))
        let status = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/analysis-status.json"])
        XCTAssertTrue(status.stdout.contains("FINITE_DOMAIN_VERIFIED"))
        let statusJSON = try XCTUnwrap(JSONSerialization.jsonObject(with: status.stdoutData) as? [String: Any])
        let coverage = try XCTUnwrap(statusJSON["coverage"] as? [String: String])
        XCTAssertEqual(coverage["status"], "NOT_RUN")
        XCTAssertTrue(try XCTUnwrap(coverage["detail"]).contains("No imported-app runtime coverage was collected"))
        let startHere = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/START_HERE.html"])
        XCTAssertTrue(startHere.stdout.contains("CEGIS 在明确授权后运行了参考程序"))
        XCTAssertTrue(startHere.stdout.contains("CEGIS 仅验证所声明的有限输入域"))
        let limitations = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/reports/limitations.md"])
        XCTAssertTrue(limitations.stdout.contains("ZIP export does not run it again"))

        var tampered = artifact
        tampered.result.referenceOutputs[0].output += 1
        try JSONEncoder.revo.encode(tampered).write(to: artifactURL, options: .atomic)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("tampered-cegis.zip"))))
    }

    func testCEGISSQLiteFailureQuarantinesOrphanBeforeAuthorizedRetry() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra-backed CEGIS recovery fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoCEGISPersistenceRecovery-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "cegis-persistence-recovery"
        let projectDirectory = root.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixture = Bundle.module.url(forResource: "CEGISFixture", withExtension: "c", subdirectory: "Fixtures")!
        let binary = projectDirectory.appendingPathComponent("CEGISFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-g", "-o", binary.path, fixture.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        let analysis = try GhidraAdapter.analyze(binary,
            outputDirectory: projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true))
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "reference_function" })
        let ghidraEvidence = Evidence(id: "cegis-recovery-ghidra", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned CEGIS recovery fixture.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "CEGIS persistence recovery fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: root)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        let database = root.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = """
        import sqlite3,sys
        c=sqlite3.connect(sys.argv[1])
        c.execute("CREATE TRIGGER fail_cegis_verified BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), 'CEGIS 有限域候选已验证')>0 BEGIN SELECT RAISE(ABORT, 'fixture CEGIS evidence persistence failure'); END")
        c.commit(); c.close()
        """
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        do {
            _ = try await coordinator.dispatchCEGISValidation(projectID: projectID,
                functionOffset: function.imageRelativeOffset, domain: -8...8,
                maximumNodes: 5, runtimeExecutionAuthorized: true)
            XCTFail("CEGIS must fail when Verified evidence cannot be persisted.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture CEGIS evidence persistence failure"),
                error.localizedDescription)
        }

        let artifactDirectory = projectDirectory.appendingPathComponent("Analysis/CEGIS", isDirectory: true)
        let artifacts = try FileManager.default.contentsOfDirectory(at: artifactDirectory,
            includingPropertiesForKeys: [.isRegularFileKey])
        let artifactURL = try XCTUnwrap(artifacts.first { $0.pathExtension == "json" })
        let orphanBytes = try Data(contentsOf: artifactURL)
        let failedProject = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertFalse(failedProject.evidence.contains { $0.title == "CEGIS 有限域候选已验证" })
        XCTAssertEqual(failedProject.orchestrationState?.actions.last?.status, .blocked)

        let restarted = ResearchCoordinator(store: ProjectStore(root: root))
        do {
            _ = try await restarted.dispatchCEGISValidation(projectID: projectID,
                functionOffset: function.imageRelativeOffset, domain: -8...8,
                maximumNodes: 5, runtimeExecutionAuthorized: false)
            XCTFail("An orphan CEGIS artifact must not bypass fresh runtime authorization.")
        } catch {
            XCTAssertEqual(error as? SkillExecutionError, .executionAuthorizationRequired)
        }
        XCTAssertEqual(try Data(contentsOf: artifactURL), orphanBytes,
            "An unauthorized retry must preserve the orphan without running or moving it.")
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectDirectory
            .appendingPathComponent("Analysis/CEGISQuarantine").path))

        let removeTrigger = """
        import sqlite3,sys
        c=sqlite3.connect(sys.argv[1])
        c.execute("DROP TRIGGER fail_cegis_verified")
        c.commit(); c.close()
        """
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)
        let recovered = try await restarted.dispatchCEGISValidation(projectID: projectID,
            functionOffset: function.imageRelativeOffset, domain: -8...8,
            maximumNodes: 5, runtimeExecutionAuthorized: true)
        XCTAssertEqual(recovered.kind, .verified)

        let quarantine = projectDirectory.appendingPathComponent("Analysis/CEGISQuarantine", isDirectory: true)
        let quarantined = try FileManager.default.contentsOfDirectory(at: quarantine,
            includingPropertiesForKeys: [.isRegularFileKey]).filter { $0.pathExtension == "orphan" }
        XCTAssertEqual(quarantined.count, 1)
        XCTAssertEqual(try Data(contentsOf: XCTUnwrap(quarantined.first)), orphanBytes,
            "The failed attempt's CEGIS artifact must be preserved byte-for-byte.")
        let saved = try XCTUnwrap(restarted.selected)
        XCTAssertTrue(saved.evidence.contains { $0.id == recovered.id && $0.kind == .verified })
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        let archive = projectDirectory.appendingPathComponent("cegis-recovered.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory, outputURL: archive))
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("causal-analysis/synthesized-functions/"))
        XCTAssertFalse(listing.stdout.contains("CEGISQuarantine"))
        XCTAssertFalse(listing.stdout.contains(".orphan"))
    }

    #if DEBUG
    func testSIGKILLAfterCEGISArtifactRequiresFreshAuthorizationBeforeRetry() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra-backed CEGIS crash-recovery fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoCEGISCrashRecovery-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "cegis-artifact-sigkill"
        let projectDirectory = root.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let source = scratch.appendingPathComponent("CEGISCrashFixture.c")
        let runLog = projectDirectory.appendingPathComponent("reference-runs.txt")
        let code = """
        #include <stdio.h>
        #include <stdlib.h>
        __attribute__((noinline)) long long reference_function(long long x) { return x * x + 3; }
        int main(int argc, char **argv) {
          if (argc != 3) return 2;
          FILE *log = fopen(argv[1], "a");
          if (!log) return 3;
          fputs("run\\n", log); fclose(log);
          printf("%lld\\n", reference_function(strtoll(argv[2], NULL, 10)));
          return 0;
        }
        """
        try code.write(to: source, atomically: true, encoding: .utf8)
        let binary = projectDirectory.appendingPathComponent("CEGISCrashFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O0", "-g", "-o", binary.path, source.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let facts = try StaticAnalyzer.inspect(binary)
        let analysis = try GhidraAdapter.analyze(binary,
            outputDirectory: projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true))
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "reference_function" })
        let ghidraEvidence = Evidence(id: "cegis-sigkill-ghidra", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Owned CEGIS SIGKILL fixture.", source: "Ghidra fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "CEGIS artifact SIGKILL fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        project.evidence = [ghidraEvidence]
        let store = ProjectStore(root: root)
        try store.save(project)

        let ready = scratch.appendingPathComponent("cegis-artifact-ready")
        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testCEGISArtifactCrashFixtureChild",
                           Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_CEGIS_CRASH_ROOT"] = root.path
        environment["REVO_CEGIS_CRASH_PROJECT_ID"] = projectID
        environment["REVO_CEGIS_CRASH_RUN_LOG"] = runLog.path
        environment["REVO_CEGIS_CRASH_READY"] = ready.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }

        let deadline = Date().addingTimeInterval(90)
        while child.isRunning && !FileManager.default.fileExists(atPath: ready.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path),
                      "The child did not reach the CEGIS artifact / pre-evidence boundary.")
        let artifactDirectory = projectDirectory.appendingPathComponent("Analysis/CEGIS", isDirectory: true)
        let artifacts = try FileManager.default.contentsOfDirectory(at: artifactDirectory,
            includingPropertiesForKeys: [.isRegularFileKey])
        let artifactURL = try XCTUnwrap(artifacts.first { $0.pathExtension == "json" })
        let orphanBytes = try Data(contentsOf: artifactURL)
        let artifact = try JSONDecoder.revo.decode(CEGISArtifact.self, from: orphanBytes)
        XCTAssertEqual(artifact.projectID, projectID)
        XCTAssertEqual(artifact.binarySHA256, facts.sha256)
        XCTAssertEqual(artifact.result.exhaustivelyVerifiedInputCount, 17)
        let initialRuns = try String(contentsOf: runLog, encoding: .utf8)
            .split(whereSeparator: \.isNewline).count
        XCTAssertEqual(initialRuns, artifact.result.referenceOutputs.count,
                       "The artifact must correspond to observed executions of the owned fixture.")
        let durable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertFalse(durable.evidence.contains { $0.kind == .verified && $0.id == artifact.evidenceID })
        XCTAssertEqual(durable.orchestrationState?.actions.last?.status, .running)

        XCTAssertEqual(Darwin.kill(child.processIdentifier, SIGKILL), 0)
        child.waitUntilExit()
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let restarted = ResearchCoordinator(store: ProjectStore(root: root))
        XCTAssertEqual(restarted.selected?.orchestrationState?.actions.last?.status, .queued)
        do {
            _ = try await restarted.dispatchCEGISValidation(projectID: projectID,
                functionOffset: function.imageRelativeOffset, argumentPrefix: [runLog.path],
                domain: -8...8, maximumNodes: 5, runtimeExecutionAuthorized: false)
            XCTFail("An orphan CEGIS result must not bypass fresh execution authorization.")
        } catch {
            XCTAssertEqual(error as? SkillExecutionError, .executionAuthorizationRequired)
        }
        XCTAssertEqual(try Data(contentsOf: artifactURL), orphanBytes,
                       "Unauthorized recovery must preserve the orphan without running or moving it.")
        XCTAssertEqual(try String(contentsOf: runLog, encoding: .utf8)
            .split(whereSeparator: \.isNewline).count, initialRuns)
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectDirectory
            .appendingPathComponent("Analysis/CEGISQuarantine").path))

        let recovered = try await restarted.dispatchCEGISValidation(projectID: projectID,
            functionOffset: function.imageRelativeOffset, argumentPrefix: [runLog.path],
            domain: -8...8, maximumNodes: 5, runtimeExecutionAuthorized: true)
        XCTAssertEqual(recovered.kind, .verified)
        let finalRuns = try String(contentsOf: runLog, encoding: .utf8)
            .split(whereSeparator: \.isNewline).count
        XCTAssertEqual(finalRuns, initialRuns + 17,
                       "Fresh authorization must perform the bounded reference run after orphan quarantine.")
        let quarantineDirectory = projectDirectory.appendingPathComponent("Analysis/CEGISQuarantine",
            isDirectory: true)
        let quarantined = try FileManager.default.contentsOfDirectory(at: quarantineDirectory,
            includingPropertiesForKeys: [.isRegularFileKey]).filter { $0.pathExtension == "orphan" }
        XCTAssertEqual(quarantined.count, 1)
        XCTAssertEqual(try Data(contentsOf: XCTUnwrap(quarantined.first)), orphanBytes)
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertTrue(saved.evidence.contains { $0.id == recovered.id && $0.kind == .verified })
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)
        let archive = projectDirectory.appendingPathComponent("cegis-sigkill-recovered.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory, outputURL: archive))
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertFalse(listing.stdout.contains(binary.lastPathComponent))
        XCTAssertFalse(listing.stdout.contains("CEGISQuarantine"))
        XCTAssertFalse(listing.stdout.contains(".orphan"))
    }

    func testCEGISArtifactCrashFixtureChild() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let root = environment["REVO_CEGIS_CRASH_ROOT"],
              let projectID = environment["REVO_CEGIS_CRASH_PROJECT_ID"],
              let runLog = environment["REVO_CEGIS_CRASH_RUN_LOG"],
              let readyPath = environment["REVO_CEGIS_CRASH_READY"] else {
            throw XCTSkip("Child-only CEGIS artifact crash fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        coordinator.cegisArtifactWrittenHook = {
            try? Data("CEGIS artifact is durable; waiting before Verified evidence write".utf8)
                .write(to: URL(fileURLWithPath: readyPath), options: .atomic)
            while true { Thread.sleep(forTimeInterval: 0.05) }
        }
        let project = try XCTUnwrap(coordinator.projects.first { $0.id == projectID })
        let data = try Data(contentsOf: URL(fileURLWithPath: project.sourcePath)
            .deletingLastPathComponent().appendingPathComponent("Analysis/Ghidra/functions.json"))
        let analysis = try JSONDecoder.revo.decode(GhidraResult.self, from: data)
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "reference_function" })
        _ = try await coordinator.dispatchCEGISValidation(projectID: projectID,
            functionOffset: function.imageRelativeOffset, argumentPrefix: [runLog], domain: -8...8,
            maximumNodes: 5, runtimeExecutionAuthorized: true)
        XCTFail("The child should stop after the CEGIS artifact is written and before evidence persistence.")
    }
    #endif

}
