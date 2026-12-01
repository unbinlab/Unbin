import CryptoKit
import Foundation
import Testing
@testable import RevoReverse

@Suite("Machine + AI Source Reconstruction Pipeline Tests")
struct SourceReconstructionPipelineTests {
    @MainActor
    private func makeFixtureProject(in tempDir: URL) throws -> (store: ProjectStore, project: StudyProject, analysis: GhidraResult) {
        let store = ProjectStore(root: tempDir.appendingPathComponent("Projects", isDirectory: true))

        let projectDir = tempDir.appendingPathComponent("Proj-\(UUID().uuidString)", isDirectory: true)
        let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let binaryURL = projectDir.appendingPathComponent("sample_bin")
        let dummyBytes = Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01])
        try dummyBytes.write(to: binaryURL)
        let sha = SHA256.hash(data: dummyBytes).map { String(format: "%02x", $0) }.joined()

        let fn1 = GhidraFunction(
            name: "_codec_mix",
            entryAddress: "100003e00",
            imageRelativeOffset: "0x3e00",
            signature: "int _codec_mix(int param_1)",
            bodyBytes: 64,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "int _codec_mix(int param_1) {\n  return (param_1 * 3) + 7;\n}"
        )
        let fn2 = GhidraFunction(
            name: "_codec_check",
            entryAddress: "100003e40",
            imageRelativeOffset: "0x3e40",
            signature: "int _codec_check(int param_1)",
            bodyBytes: 48,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: ["100003e00"],
            pseudocode: "int _codec_check(int param_1) {\n  return _codec_mix(param_1) ^ 5;\n}"
        )
        let fnMain = GhidraFunction(
            name: "_main",
            entryAddress: "100003e80",
            imageRelativeOffset: "0x3e80",
            signature: "int _main(int param_1, char **param_2)",
            bodyBytes: 56,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: ["100003e40"],
            pseudocode: "int _main(int param_1, char **param_2) {\n  return _codec_check(param_1);\n}"
        )

        let analysis = GhidraResult(
            schemaVersion: 2,
            program: "sample_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [fn1, fn2, fnMain],
            sha256: sha,
            strings: []
        )
        let encoded = try JSONEncoder.revo.encode(analysis)
        try encoded.write(to: ghidraDir.appendingPathComponent("functions.json"))

        let facts = FileFacts(
            name: "sample_bin",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: Int64(dummyBytes.count),
            sha256: sha,
            executableSHA256: nil,
            imageUUID: "11111111-2222-3333-4444-555555555555",
            entryFileOffset: 0x3e80,
            encrypted: false,
            dependencies: ["/usr/lib/libSystem.B.dylib"],
            resources: [],
            symbols: ["_codec_mix", "_codec_check", "_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: []
        )
        let project = StudyProject(
            id: "proj-pipeline-\(UUID().uuidString)",
            name: "sample_bin",
            originalName: "sample_bin",
            sourcePath: binaryURL.path,
            createdAt: Date(),
            updatedAt: Date(),
            state: .completed,
            depth: .standard,
            stage: "静态检查完成",
            stageDetail: "completed",
            completedStages: ["Skill：mach-o-metadata", "执行环境评估", "Ghidra 反编译", "函数优先级", "静态调用图"],
            facts: facts,
            evidence: []
        )
        try store.save(project)
        return (store, project, analysis)
    }

    @Test("Declining remote AI authorization records fallback and still builds Machine-mode candidate project")
    @MainActor
    func declinedRemoteAuthorizationFallsBackToMachineMode() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("revo-pipeline-decline-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let (store, project, _) = try makeFixtureProject(in: tempDir)
        let coordinator = ResearchCoordinator(store: store)
        let remoteProvider = SemanticProviderConfiguration(
            endpoint: URL(string: "revo-cli://codex")!,
            model: "default",
            credentialAccount: "default",
            timeoutSeconds: 30,
            transport: .codexCLI
        )

        let result = try await coordinator.runSourceReconstructionPipeline(
            projectID: project.id,
            mode: .machineWithAI,
            provider: remoteProvider,
            remoteDataAuthorized: false
        )

        if case .declinedFallback = result.aiOutcome {
            // Expected
        } else {
            Issue.record("Expected declinedFallback, got \(result.aiOutcome)")
        }
        #expect(result.report.buildSucceeded)
        #expect(result.report.status == .buildVerified)
        #expect(FileManager.default.fileExists(atPath: result.zipURL.path))

        let updated = try #require(coordinator.projects.first(where: { $0.id == project.id }))
        #expect(updated.completedStages.contains("AI 语义跳过（未授权）"))
        #expect(updated.completedStages.contains("候选源码工程"))
        let progress = ProjectTerminalLog.phaseProgress(updated)
        #expect(progress.total == 7)
        #expect(progress.completed == 7)
    }

    @Test("Cloud AI provider failure records fallback and still builds Machine-mode candidate project")
    @MainActor
    func cloudFailureFallsBackToMachineMode() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("revo-pipeline-fail-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let (store, project, _) = try makeFixtureProject(in: tempDir)
        let coordinator = ResearchCoordinator(store: store)
        // Remote provider without credential triggers immediate failure before network send
        let failingProvider = SemanticProviderConfiguration(
            endpoint: URL(string: "https://api.example.invalid/v1/chat/completions")!,
            model: "gpt-4o-mini",
            credentialAccount: "nonexistent-test-key-\(UUID().uuidString)",
            timeoutSeconds: 5,
            transport: .openAIChat
        )

        let result = try await coordinator.runSourceReconstructionPipeline(
            projectID: project.id,
            mode: .machineWithAI,
            provider: failingProvider,
            remoteDataAuthorized: true,
            credentialLookup: { _ in nil }
        )

        if case .failedFallback(let reason) = result.aiOutcome {
            #expect(!reason.isEmpty)
        } else {
            Issue.record("Expected failedFallback, got \(result.aiOutcome)")
        }
        #expect(result.report.buildSucceeded)
        #expect(result.report.status == .buildVerified)
        #expect(FileManager.default.fileExists(atPath: result.zipURL.path))

        let updated = try #require(coordinator.projects.first(where: { $0.id == project.id }))
        #expect(updated.completedStages.contains("AI 语义回退（机器模式）"))
        #expect(updated.completedStages.contains("候选源码工程"))
        #expect(updated.evidence.contains(where: { $0.kind == .unresolved && $0.title.contains("已回退机器模式") }))
    }

    @Test("SourceProjectGenerator preserves machine baseline and writes AI_MODIFICATIONS.md for Inferred proposals")
    @MainActor
    func sourceProjectGeneratorWritesAIModificationsManifest() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("revo-pipeline-manifest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let (store, mutProject, analysis) = try makeFixtureProject(in: tempDir)
        var project = mutProject
        let inferredEv = Evidence(
            id: "ev-ai-codec-mix",
            kind: .inferred,
            title: "AI 函数语义推测：mix_packet_checksum",
            detail: "用途推测：混合校验和",
            source: "codex-cli",
            provenance: EvidenceProvenance(
                projectID: project.id,
                binarySHA256: project.facts?.sha256,
                imageRelativeOffset: "0x3e00"
            )
        )
        project.evidence.append(inferredEv)
        try store.save(project)

        let proposal = try WorkbenchReviewService.createProposal(
            project: project,
            ghidraResult: analysis,
            targetAddress: "100003e00",
            kind: .renameFunction,
            proposedValue: "mix_packet_checksum",
            rationale: "对参数执行乘 3 加 7 的线性混合运算",
            origin: .aiSuggested,
            modelName: "codex-cli-active-model",
            citedFunctionAddresses: ["100003e00"],
            citedEvidenceIDs: [inferredEv.id],
            store: store
        )

        let outDir = tempDir.appendingPathComponent("RecoveredOut", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: project.name,
            facts: try #require(project.facts),
            analysis: analysis,
            outputDirectory: outDir,
            evidence: project.evidence,
            proposals: [proposal]
        )

        let aiMD = try String(contentsOf: outDir.appendingPathComponent("AI_MODIFICATIONS.md"), encoding: .utf8)
        #expect(aiMD.contains("mix_packet_checksum"))
        #expect(aiMD.contains("Inferred"))
        #expect(aiMD.contains("- _codec_mix"))
        #expect(aiMD.contains("+ mix_packet_checksum"))
        #expect(FileManager.default.fileExists(atPath: outDir.appendingPathComponent("ai_modifications.json").path))

        // Multi-module split should create src/codec.c and keep it compilable
        #expect(generated.moduleURLs.contains(where: { $0.lastPathComponent == "codec.c" }))
        let codecSrc = try String(contentsOf: outDir.appendingPathComponent("src/codec.c"), encoding: .utf8)
        #expect(codecSrc.contains("[AI Inferred — pending_review]"))
        #expect(codecSrc.contains("mix_packet_checksum"))
    }
}
