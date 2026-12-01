import XCTest
@testable import RevoReverse

final class RealLocalModelIntegrationTests: XCTestCase {
    @MainActor
    func testGhidraFunctionFlowsThroughLocalModelSQLiteAndZIP() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_LOCAL_MODEL"] == "1" else {
            throw XCTSkip("Set REVO_TEST_LOCAL_MODEL=1 only when a local model is intentionally loaded.")
        }
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real Ghidra stage.")
        }

        let endpoint = URL(string: ProcessInfo.processInfo.environment["REVO_TEST_LOCAL_MODEL_ENDPOINT"]
            ?? "http://127.0.0.1:1234/v1/chat/completions")!
        XCTAssertTrue(SemanticAnalysisSkill.isLoopbackEndpoint(endpoint),
            "This test must not transmit fixture pseudocode to a remote service.")
        let model = ProcessInfo.processInfo.environment["REVO_TEST_LOCAL_MODEL_NAME"] ?? "flux3-prompt"
        let provider = SemanticProviderConfiguration(endpoint: endpoint, model: model,
            credentialAccount: "local-no-credential", timeoutSeconds: 180,
            responseFormat: .lmStudioJSONSchema)

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoLocalModelStudy-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = UUID().uuidString
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: analysisDirectory, withIntermediateDirectories: true)

        let fixture = try XCTUnwrap(Bundle.module.url(forResource: "FridaBlockFixture", withExtension: "c",
            subdirectory: "Fixtures"))
        let binary = projectDirectory.appendingPathComponent("StudyFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", "-g",
            fixture.path, "-o", binary.path], timeout: 60)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let signature = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(signature.status, 0, signature.stderr)

        let facts = try StaticAnalyzer.inspect(binary)
        XCTAssertNotEqual(facts.encrypted, true)
        let analysis = try GhidraAdapter.analyze(binary, outputDirectory: analysisDirectory)
        let ranked = FunctionPrioritizer.rankAnalyzable(analysis.functions, targetTerms: ["study_target"])
        let selected = try XCTUnwrap(ranked.first(where: { $0.function.name.contains("study_target") })?.function,
            "Ghidra/prioritizer must expose the owned branch function.")
        XCTAssertTrue(GhidraQualityAssessment.isSuitableForSemanticInference(selected))
        XCTAssertFalse(selected.pseudocode.isEmpty)

        let ghidraEvidence = Evidence(kind: .derived, title: "Ghidra 函数恢复完成",
            detail: "Ghidra 从自编译 ARM64 测试程序恢复了 \(analysis.functions.count) 个函数。",
            source: "Ghidra Headless",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: analysis.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        let project = StudyProject(id: projectID, name: "Local model fixture", originalName: binary.lastPathComponent,
            sourcePath: binary.path, createdAt: .now, updatedAt: .now, state: .completed, depth: .standard,
            stage: "Static analysis complete", stageDetail: "Owned local-model integration fixture",
            completedStages: ["Ghidra 反编译"], facts: facts, evidence: [ghidraEvidence], error: nil, exportPath: nil)
        let store = ProjectStore(root: projectsRoot)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        let inferred = try await coordinator.dispatchSemanticAnalysis(projectID: projectID, provider: provider,
            targetTerms: ["study_target"], remoteDataAuthorized: false, maximumActions: 1,
            functionOffsets: [selected.imageRelativeOffset])
        let result = try XCTUnwrap(inferred.first, "Local dispatch returned no Inferred result. Project state: \(String(describing: coordinator.projects.first { $0.id == projectID }?.evidence.filter { $0.kind == .unresolved }.map(\.detail)))")
        XCTAssertEqual(result.kind, .inferred)
        XCTAssertEqual(result.provenance?.binarySHA256, analysis.sha256)
        XCTAssertEqual(result.provenance?.analysisSliceSHA256, analysis.analysisSliceSHA256)
        XCTAssertEqual(result.provenance?.imageRelativeOffset, selected.imageRelativeOffset)
        XCTAssertEqual(result.provenance?.promptSHA256?.count, 64)
        XCTAssertEqual(result.provenance?.requestSHA256?.count, 64)
        XCTAssertTrue(result.detail.contains("未经行为验证"))

        let reloaded = ResearchCoordinator(store: ProjectStore(root: projectsRoot))
        let persisted = try XCTUnwrap(reloaded.projects.first { $0.id == projectID })
        XCTAssertEqual(persisted.evidence.first { $0.id == result.id }?.kind, .inferred)
        XCTAssertEqual(persisted.evidence.first { $0.id == result.id }?.provenance?.requestSHA256,
            result.provenance?.requestSHA256)
        XCTAssertEqual(persisted.orchestrationState?.actions.first { $0.skill == .aiSemanticAnalysis }?.status,
            .completed)

        let archive = projectDirectory.appendingPathComponent("local-model-study.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: persisted,
            projectDirectory: projectDirectory, outputURL: archive))
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(integrity.status, 0, integrity.stdout + integrity.stderr)
        let archived = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path,
            "export/evidence/inferred.json"])
        XCTAssertEqual(archived.status, 0, archived.stderr)
        let zipped = try JSONDecoder.revo.decode([Evidence].self, from: Data(archived.stdout.utf8))
        XCTAssertEqual(zipped.count, 1)
        XCTAssertEqual(zipped.first?.id, result.id)
        XCTAssertEqual(zipped.first?.provenance?.requestSHA256, result.provenance?.requestSHA256)
        XCTAssertEqual(zipped.first?.kind, .inferred)
    }

    @MainActor
    func testGhidraFunctionFlowsThroughAntigravityCLISQLiteAndZIP() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_ANTIGRAVITY_CLI"] == "1" else {
            throw XCTSkip("Set REVO_TEST_ANTIGRAVITY_CLI=1 only when Antigravity CLI remote inference is explicitly authorized.")
        }
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real Ghidra stage.")
        }

        let endpoint = URL(string: "revo-cli://antigravity")!
        let model = ProcessInfo.processInfo.environment["REVO_TEST_ANTIGRAVITY_MODEL"] ?? "default"
        let provider = SemanticProviderConfiguration(
            endpoint: endpoint,
            model: model,
            credentialAccount: "antigravity-cli-session",
            timeoutSeconds: 180,
            transport: .antigravityCLI
        )

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoAntigravityCLIStudy-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = UUID().uuidString
        let projectDirectory = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        let analysisDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: analysisDirectory, withIntermediateDirectories: true)

        let fixture = try XCTUnwrap(Bundle.module.url(forResource: "FridaBlockFixture", withExtension: "c",
            subdirectory: "Fixtures"))
        let binary = projectDirectory.appendingPathComponent("StudyFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", "-g",
            fixture.path, "-o", binary.path], timeout: 60)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let signature = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(signature.status, 0, signature.stderr)

        let facts = try StaticAnalyzer.inspect(binary)
        XCTAssertNotEqual(facts.encrypted, true)
        let analysis = try GhidraAdapter.analyze(binary, outputDirectory: analysisDirectory)
        let ranked = FunctionPrioritizer.rankAnalyzable(analysis.functions, targetTerms: ["study_target"])
        let selected = try XCTUnwrap(ranked.first(where: { $0.function.name.contains("study_target") })?.function,
            "Ghidra/prioritizer must expose the owned branch function.")
        XCTAssertTrue(GhidraQualityAssessment.isSuitableForSemanticInference(selected))
        XCTAssertFalse(selected.pseudocode.isEmpty)

        let ghidraEvidence = Evidence(kind: .derived, title: "Ghidra 函数恢复完成",
            detail: "Ghidra 从自编译 ARM64 测试程序恢复了 \(analysis.functions.count) 个函数。",
            source: "Ghidra Headless",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: analysis.sha256,
                imageUUID: facts.imageUUID, architecture: analysis.analysisArchitecture,
                tool: "Ghidra Headless", toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256))
        let project = StudyProject(id: projectID, name: "Antigravity CLI fixture", originalName: binary.lastPathComponent,
            sourcePath: binary.path, createdAt: .now, updatedAt: .now, state: .completed, depth: .standard,
            stage: "Static analysis complete", stageDetail: "Owned Antigravity CLI remote integration fixture",
            completedStages: ["Ghidra 反编译"], facts: facts, evidence: [ghidraEvidence], error: nil, exportPath: nil)
        let store = ProjectStore(root: projectsRoot)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        let inferred = try await coordinator.dispatchSemanticAnalysis(projectID: projectID, provider: provider,
            targetTerms: ["study_target"], remoteDataAuthorized: true, maximumActions: 1,
            functionOffsets: [selected.imageRelativeOffset])
        let result = try XCTUnwrap(inferred.first, "Antigravity CLI dispatch returned no Inferred result. Project state: \(String(describing: coordinator.projects.first { $0.id == projectID }?.evidence.filter { $0.kind == .unresolved }.map(\.detail)))")
        XCTAssertEqual(result.kind, .inferred)
        XCTAssertEqual(result.provenance?.binarySHA256, analysis.sha256)
        XCTAssertEqual(result.provenance?.analysisSliceSHA256, analysis.analysisSliceSHA256)
        XCTAssertEqual(result.provenance?.imageRelativeOffset, selected.imageRelativeOffset)
        XCTAssertEqual(result.provenance?.promptSHA256?.count, 64)
        XCTAssertEqual(result.provenance?.requestSHA256?.count, 64)
        XCTAssertTrue(result.detail.contains("未经行为验证"))

        let reloaded = ResearchCoordinator(store: ProjectStore(root: projectsRoot))
        let persisted = try XCTUnwrap(reloaded.projects.first { $0.id == projectID })
        XCTAssertEqual(persisted.evidence.first { $0.id == result.id }?.kind, .inferred)
        XCTAssertEqual(persisted.evidence.first { $0.id == result.id }?.provenance?.requestSHA256,
            result.provenance?.requestSHA256)
        XCTAssertEqual(persisted.orchestrationState?.actions.first { $0.skill == .aiSemanticAnalysis }?.status,
            .completed)

        let archive = projectDirectory.appendingPathComponent("antigravity-cli-study.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: persisted,
            projectDirectory: projectDirectory, outputURL: archive))
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(integrity.status, 0, integrity.stdout + integrity.stderr)
        let archived = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path,
            "export/evidence/inferred.json"])
        XCTAssertEqual(archived.status, 0, archived.stderr)
        let zipped = try JSONDecoder.revo.decode([Evidence].self, from: Data(archived.stdout.utf8))
        XCTAssertEqual(zipped.count, 1)
        XCTAssertEqual(zipped.first?.id, result.id)
        XCTAssertEqual(zipped.first?.provenance?.requestSHA256, result.provenance?.requestSHA256)
        XCTAssertEqual(zipped.first?.kind, .inferred)
    }
}
