import CryptoKit
import XCTest
@testable import RevoReverse

final class DifferentialExecutionTests: XCTestCase {
    func testFindsRepeatableCoverageAndStateChangesWhileSeparatingNoise() throws {
        let baseline = [
            trace(run: "b1", condition: "untouched", events: [
                .init(kind: .function, identifier: "0x1000"),
                .init(kind: .function, identifier: "0x2000"),
                .init(kind: .basicBlock, identifier: "0x1010"),
                .init(kind: .state, identifier: "screen", value: "home"),
                .init(kind: .state, identifier: "transient", value: "left"),
                .init(kind: .random, identifier: "rng", value: "15"),
                .init(kind: .clock, identifier: "monotonic", value: "100"),
                .init(kind: .threadScheduling, identifier: "thread-2", value: "first")
            ]),
            trace(run: "b2", condition: "untouched", events: [
                .init(kind: .function, identifier: "0x1000"),
                .init(kind: .function, identifier: "0x2000"),
                .init(kind: .basicBlock, identifier: "0x1010"),
                .init(kind: .state, identifier: "screen", value: "home"),
                .init(kind: .state, identifier: "transient", value: "right"),
                .init(kind: .random, identifier: "rng", value: "91"),
                .init(kind: .clock, identifier: "monotonic", value: "180"),
                .init(kind: .threadScheduling, identifier: "thread-2", value: "last")
            ])
        ]
        let variant = ["v1", "v2"].map { run in
            trace(run: run, condition: "tap-button", inputs: ["tap:button"], events: [
                .init(kind: .function, identifier: "0x1000"),
                .init(kind: .function, identifier: "0x3000"),
                .init(kind: .basicBlock, identifier: "0x1010"),
                .init(kind: .basicBlock, identifier: "0x3010"),
                .init(kind: .state, identifier: "screen", value: "menu"),
                .init(kind: .random, identifier: "rng", value: run),
                .init(kind: .clock, identifier: "monotonic", value: run),
                .init(kind: .threadScheduling, identifier: "thread-3", value: run)
            ])
        }

        let result = try DifferentialExecution.compare(baseline: baseline, variant: variant)
        XCTAssertEqual(result.experimentID, "experiment-17")
        XCTAssertEqual(result.addedFunctions, ["0x3000"])
        XCTAssertEqual(result.removedFunctions, ["0x2000"])
        XCTAssertEqual(result.addedBasicBlocks, ["0x3010"])
        XCTAssertEqual(result.changedStateKeys, ["screen"])
        XCTAssertTrue(result.unstableEventKeys.contains { $0.contains("transient") })
        XCTAssertTrue(result.ignoredNondeterministicEventKeys.contains { $0.contains("clock") })
        XCTAssertTrue(result.ignoredNondeterministicEventKeys.contains { $0.contains("random") })
        XCTAssertTrue(result.ignoredNondeterministicEventKeys.contains { $0.contains("threadScheduling") })
        XCTAssertEqual(result.repeatCount, 2)
    }

    func testRequiresRepeatedRunsAndMatchingTargetIdentity() throws {
        let base = trace(run: "a", condition: "base", events: [])
        let repeatRun = trace(run: "b", condition: "base", events: [])
        XCTAssertThrowsError(try DifferentialExecution.compare(baseline: [base], variant: [repeatRun])) {
            XCTAssertEqual($0 as? DifferentialExecutionError, .tooFewRepeats)
        }

        let variant = trace(run: "c", condition: "variant", events: [], hash: "different")
        let variantRepeat = trace(run: "d", condition: "variant", events: [], hash: "different")
        XCTAssertThrowsError(try DifferentialExecution.compare(baseline: [base, repeatRun], variant: [variant, variantRepeat])) {
            XCTAssertEqual($0 as? DifferentialExecutionError, .mismatchedBinary)
        }
    }

    func testDifferentialResultToMermaidAndDelegation() throws {
        let baseline = [
            trace(run: "b1", condition: "untouched", events: [
                .init(kind: .function, identifier: "0x1000"),
                .init(kind: .function, identifier: "0x2000"),
                .init(kind: .clock, identifier: "clk", value: "1")
            ]),
            trace(run: "b2", condition: "untouched", events: [
                .init(kind: .function, identifier: "0x1000"),
                .init(kind: .function, identifier: "0x2000"),
                .init(kind: .clock, identifier: "clk", value: "2")
            ])
        ]
        let variant = [
            trace(run: "v1", condition: "tap-btn", inputs: ["tap"], events: [
                .init(kind: .function, identifier: "0x1000"),
                .init(kind: .function, identifier: "0x3000"),
                .init(kind: .basicBlock, identifier: "0x3010")
            ]),
            trace(run: "v2", condition: "tap-btn", inputs: ["tap"], events: [
                .init(kind: .function, identifier: "0x1000"),
                .init(kind: .function, identifier: "0x3000"),
                .init(kind: .basicBlock, identifier: "0x3010")
            ])
        ]

        let result = try DifferentialExecution.compare(baseline: baseline, variant: variant)
        let mermaid = result.toMermaid()

        XCTAssertTrue(mermaid.hasPrefix("flowchart TD"))
        XCTAssertTrue(mermaid.contains("subgraph Conditions"))
        XCTAssertTrue(mermaid.contains("基线条件: untouched · 重复 2 次"))
        XCTAssertTrue(mermaid.contains("变体条件: tap-btn · 重复 2 次"))
        XCTAssertTrue(mermaid.contains("subgraph Traces"))
        XCTAssertTrue(mermaid.contains("subgraph Divergence"))
        XCTAssertTrue(mermaid.contains("➕ 新增函数 (1): 0x3000"))
        XCTAssertTrue(mermaid.contains("➕ 新增基本块 (1): 0x3010"))
        XCTAssertTrue(mermaid.contains("➖ 减少函数 (1): 0x2000"))
        XCTAssertTrue(mermaid.contains("subgraph NoiseFilter"))
        XCTAssertTrue(mermaid.contains("忽略非确定性事件"))

        let artifact = DifferentialExecutionArtifact(
            schemaVersion: 1, projectID: "p1", binarySHA256: "sha", experimentID: "exp",
            sourceEvidenceIDsByRunID: [:], baseline: baseline, variant: variant, result: result
        )
        XCTAssertEqual(artifact.toMermaid(), mermaid)

        // Identical flow test
        let identical = try DifferentialExecution.compare(baseline: baseline, variant: [
            trace(run: "b3", condition: "alt", events: [.init(kind: .function, identifier: "0x1000"), .init(kind: .function, identifier: "0x2000")]),
            trace(run: "b4", condition: "alt", events: [.init(kind: .function, identifier: "0x1000"), .init(kind: .function, identifier: "0x2000")])
        ])
        let identicalMermaid = identical.toMermaid()
        XCTAssertTrue(identicalMermaid.contains("基线与变体控制流无差异"))
    }

    func testRuntimeArgumentListDecodingAndValidation() throws {
        // Valid JSON decoding
        let valid = try RuntimeArgumentList.decode("[\"0\", \"test\", \"--flag\"]")
        XCTAssertEqual(valid, ["0", "test", "--flag"])

        let empty = try RuntimeArgumentList.decode("[]")
        XCTAssertEqual(empty, [])

        // Invalid JSON syntax
        XCTAssertThrowsError(try RuntimeArgumentList.decode("invalid-json")) { error in
            XCTAssertEqual(error as? RuntimeArgumentListError, .invalidJSON)
        }
        XCTAssertThrowsError(try RuntimeArgumentList.decode("[1, 2, 3]")) { error in
            XCTAssertEqual(error as? RuntimeArgumentListError, .invalidJSON)
        }

        // More than 32 arguments
        let tooManyArgs = (0...32).map { "\"\($0)\"" }.joined(separator: ", ")
        XCTAssertThrowsError(try RuntimeArgumentList.decode("[\(tooManyArgs)]")) { error in
            XCTAssertEqual(error as? RuntimeArgumentListError, .tooManyArguments)
        }

        // Argument containing NUL byte
        XCTAssertThrowsError(try RuntimeArgumentList.decode("[\"abc\\u0000def\"]")) { error in
            XCTAssertEqual(error as? RuntimeArgumentListError, .invalidArgument)
        }

        // Argument exceeding 4096 bytes
        let hugeArg = String(repeating: "x", count: 4097)
        let hugeJSON = "[\"\(hugeArg)\"]"
        XCTAssertThrowsError(try RuntimeArgumentList.decode(hugeJSON)) { error in
            XCTAssertEqual(error as? RuntimeArgumentListError, .invalidArgument)
        }
    }

    func testDifferentialCollectionContextValidation() {
        let validLLVM = DifferentialCollectionContext(adapter: .llvmProfile, symbol: nil)
        XCTAssertTrue(validLLVM.isValid)

        let invalidLLVMWithSymbol = DifferentialCollectionContext(adapter: .llvmProfile, symbol: "main")
        XCTAssertFalse(invalidLLVMWithSymbol.isValid)

        let validFrida = DifferentialCollectionContext(adapter: .fridaStalker, symbol: "study_target")
        XCTAssertTrue(validFrida.isValid)

        let invalidFridaNilSymbol = DifferentialCollectionContext(adapter: .fridaStalker, symbol: nil)
        XCTAssertFalse(invalidFridaNilSymbol.isValid)

        let invalidFridaEmptySymbol = DifferentialCollectionContext(adapter: .fridaStalker, symbol: "")
        XCTAssertFalse(invalidFridaEmptySymbol.isValid)

        let invalidFridaLongSymbol = DifferentialCollectionContext(adapter: .fridaStalker, symbol: String(repeating: "s", count: 513))
        XCTAssertFalse(invalidFridaLongSymbol.isValid)
    }

    func testDifferentialExperimentDraftSerializationAndMatching() throws {
        let draft = DifferentialExperimentDraft(
            projectID: "proj-1",
            binarySHA256: "sha256-abc",
            experimentID: "exp-1",
            symbol: "target_func",
            baselineArguments: ["0"],
            variantArguments: ["1"],
            repeatCount: 3,
            pythonPath: "/usr/bin/python3"
        )

        // Matching test
        XCTAssertTrue(draft.matches(
            projectID: "proj-1",
            binarySHA256: "sha256-abc",
            symbol: "target_func",
            baselineArguments: ["0"],
            variantArguments: ["1"],
            repeatCount: 3,
            pythonPath: "/usr/bin/python3"
        ))

        // Mismatches
        XCTAssertFalse(draft.matches(
            projectID: "proj-2",
            binarySHA256: "sha256-abc",
            symbol: "target_func",
            baselineArguments: ["0"],
            variantArguments: ["1"],
            repeatCount: 3,
            pythonPath: "/usr/bin/python3"
        ))

        XCTAssertFalse(draft.matches(
            projectID: "proj-1",
            binarySHA256: "sha256-abc",
            symbol: "other_func",
            baselineArguments: ["0"],
            variantArguments: ["1"],
            repeatCount: 3,
            pythonPath: "/usr/bin/python3"
        ))

        // Codable round-trip
        let encoded = try JSONEncoder().encode(draft)
        let decoded = try JSONDecoder().decode(DifferentialExperimentDraft.self, from: encoded)
        XCTAssertEqual(decoded, draft)
    }

    @MainActor
    func testDynamicSliceFridaAndDifferentialFailClosedAuthorizationAndEncryptedTargetBoundaries() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("revo-item108-auth-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let projectDir = root.appendingPathComponent("proj", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDir, withIntermediateDirectories: true)
        let dummyBinary = projectDir.appendingPathComponent("dummy_arm64")
        let dummyBytes = Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01])
        try dummyBytes.write(to: dummyBinary, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dummyBinary.path)

        // 1. Direct Frida collectors must fail closed when authorizedToExecute == false.
        XCTAssertThrowsError(try FridaBlockTraceCollector.collect(
            binary: dummyBinary, inputSequence: ["0"], symbol: "main",
            experimentID: "exp-unauth", conditionID: "baseline", runID: "run-1",
            python: URL(fileURLWithPath: "/usr/bin/python3"),
            authorizedToExecute: false
        )) { error in
            XCTAssertEqual(error as? TraceCollectionError, .executionNotAuthorized)
        }

        XCTAssertThrowsError(try FridaNativeTraceCollector.collect(
            binary: dummyBinary, arguments: ["0"], functionName: "main",
            functionOffset: "0x1000", functionBytes: 16,
            experimentID: "exp-unauth", runID: "run-1",
            binarySHA256: String(repeating: "a", count: 64),
            imageUUID: nil,
            python: URL(fileURLWithPath: "/usr/bin/python3"),
            authorizedToExecute: false
        )) { error in
            XCTAssertEqual(error as? NativeTraceError, .executionNotAuthorized)
        }

        // 2. Coordinator entry points must reject unauthorized requests and encrypted Mach-O targets.
        let store = ProjectStore(root: root)
        let realSHA = SHA256.hash(data: dummyBytes).map { String(format: "%02x", $0) }.joined()

        let encryptedFacts = FileFacts(
            name: "dummy_arm64",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: Int64(dummyBytes.count),
            sha256: realSHA,
            executableSHA256: nil,
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: true,
            dependencies: [],
            resources: [],
            symbols: [],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let project = StudyProject(
            id: "proj-encrypted",
            name: "Encrypted Test",
            originalName: "dummy_arm64",
            sourcePath: dummyBinary.path,
            createdAt: .now,
            updatedAt: .now,
            state: .completed,
            depth: .standard,
            stage: "完成",
            stageDetail: "",
            completedStages: ["intake"],
            facts: encryptedFacts,
            evidence: [],
            error: nil,
            exportPath: nil
        )
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        // Unauthorized emulated dynamic slice -> executionNotAuthorized
        do {
            _ = try await coordinator.runEmulatedDynamicSlice(
                projectID: project.id, experimentID: "exp-1", functionName: "main",
                inputX0: 0, runtimeExecutionAuthorized: false
            )
            XCTFail("Expected unauthorized emulated dynamic slice to fail closed")
        } catch let error as TraceCollectionError {
            XCTAssertEqual(error, .executionNotAuthorized)
        }

        // Unauthorized native dynamic slice -> executionNotAuthorized
        do {
            _ = try await coordinator.runNativeDynamicSlice(
                projectID: project.id, experimentID: "exp-1",
                functionName: "main", functionOffset: "0x1000", functionBytes: 16,
                arguments: [], python: URL(fileURLWithPath: "/usr/bin/python3"),
                runtimeExecutionAuthorized: false
            )
            XCTFail("Expected unauthorized native dynamic slice to fail closed")
        } catch let error as NativeTraceError {
            XCTAssertEqual(error, .executionNotAuthorized)
        }

        // Encrypted target must be rejected even when runtimeExecutionAuthorized == true
        do {
            _ = try await coordinator.runEmulatedDynamicSlice(
                projectID: project.id, experimentID: "exp-enc-1", functionName: "main",
                inputX0: 0, runtimeExecutionAuthorized: true
            )
            XCTFail("Expected encrypted target to be rejected by runEmulatedDynamicSlice")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("Mach-O"))
        }

        do {
            _ = try await coordinator.runNativeDynamicSlice(
                projectID: project.id, experimentID: "exp-enc-2",
                functionName: "main", functionOffset: "0x1000", functionBytes: 16,
                arguments: [], python: URL(fileURLWithPath: "/usr/bin/python3"),
                runtimeExecutionAuthorized: true
            )
            XCTFail("Expected encrypted target to be rejected by runNativeDynamicSlice")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("Mach-O"))
        }

        do {
            _ = try await coordinator.runDifferentialExperiment(
                projectID: project.id, experimentID: "exp-enc-3",
                baseline: RuntimeExecutionCondition(id: "baseline", inputSequence: ["0"]),
                variant: RuntimeExecutionCondition(id: "variant", inputSequence: ["1"]),
                repeatCount: 2,
                runtimeExecutionAuthorized: true
            )
            XCTFail("Expected encrypted target to be rejected by runDifferentialExperiment")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("Mach-O"))
        }
    }

    private func trace(run: String, condition: String, inputs: [String] = [], events: [TraceEvent], hash: String = "sha-test") -> ExecutionTrace {
        ExecutionTrace(runID: run, experimentID: "experiment-17", conditionID: condition,
                       binarySHA256: hash, imageUUID: "IMAGE-UUID", architecture: "arm64",
                       toolVersion: "controlled-oracle/1", inputSequence: inputs, events: events, timestamp: .now)
    }
}
