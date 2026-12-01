import XCTest
import CryptoKit
import Darwin
@testable import RevoReverse

extension WorkflowTests {
    func testFridaBlockEntriesAndRawReturnsMatchGhidraPcodeForOwnedFixture() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1",
              ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Explicit owned-fixture authorization and Ghidra availability are required.")
        }
        let python = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
        guard FileManager.default.isExecutableFile(atPath: python.path) else { throw XCTSkip("Frida environment missing") }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinFridaPcode-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = Bundle.module.url(forResource: "FridaBlockFixture", withExtension: "c", subdirectory: "Fixtures")!
        let binary = root.appendingPathComponent("fixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", source.path, "-o", binary.path], timeout: 45)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let sign = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(sign.status, 0, sign.stderr)

        let analysis = try GhidraAdapter.analyze(binary, outputDirectory: root.appendingPathComponent("Ghidra"))
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "study_target" || $0.name == "_study_target" })
        let projectID = "frida-pcode-crosscheck"
        let projectStoreRoot = root.appendingPathComponent("Projects", isDirectory: true)
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Frida and P-code owned fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = try StaticAnalyzer.inspect(binary)
        project.evidence = []
        let store = ProjectStore(root: projectStoreRoot)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        var activeCoordinator = coordinator
        var lastFridaEvidenceID: String?
        var lastPcodeSliceEvidenceID: String?
        var lastCorrelationEvidenceID: String?
        var recoveredCorrelationArtifact: (url: URL, bytes: Data)?

        for (argument, inputX0) in [("0", UInt64(0)), ("7", UInt64(7))] {
            let experimentID = "frida-pcode-crosscheck-\(argument)"
            let native = try FridaBlockTraceCollector.collect(binary: binary, inputSequence: [argument],
                symbol: "study_target", experimentID: experimentID, conditionID: argument,
                runID: "native-\(argument)", python: python, authorizedToExecute: true,
                imageUUID: project.facts?.imageUUID)
            let pcode = try GhidraAdapter.traceDynamicSlice(binary, functionName: function.name,
                inputX0: inputX0, outputDirectory: root.appendingPathComponent("Pcode-\(argument)"))

            XCTAssertEqual(pcode.functionOffset, function.imageRelativeOffset)
            let nativeArgument = try XCTUnwrap(native.events.first { $0.identifier == "raw-x0-argument:study_target" }?.value)
            XCTAssertEqual(FridaPcodeCorrelation.rawX0(nativeArgument), inputX0,
                           "The actual ARM64 function-entry register must identify the concrete P-code input")
            let nativeReturn = try XCTUnwrap(native.events.first { $0.identifier == "raw-x0-return:study_target" }?.value)
            let nativeBits = try XCTUnwrap(UInt64(nativeReturn.dropFirst(2), radix: 16))
            XCTAssertEqual(nativeBits, try XCTUnwrap(UInt64(pcode.returnX0)), "Native and P-code raw x0 differ for x0=\(inputX0)")

            XCTAssertTrue(native.events.contains { $0.kind == .function && $0.identifier == function.imageRelativeOffset },
                          "Frida Interceptor activation must map to the Ghidra function entrypoint")
            let nativeBlockEntries = Set(native.events.filter { $0.kind == .basicBlock }.map(\.identifier))
            let pcodeInstructionPath = Set(pcode.executedImageRelativeOffsets)
            XCTAssertFalse(nativeBlockEntries.isEmpty)
            XCTAssertFalse(nativeBlockEntries.isDisjoint(with: pcodeInstructionPath))
            XCTAssertTrue(nativeBlockEntries.isSubset(of: pcodeInstructionPath),
                          "Every native block entry should occur on the corresponding P-code instruction path")

            let fridaEvidence = try activeCoordinator.recordExecutionTrace(projectID: projectID, trace: native)
            let pcodeIdentity = "\(pcode.function):\(inputX0)"
            let pcodeIdentityDigest = SHA256.hash(data: Data(pcodeIdentity.utf8))
                .map { String(format: "%02x", $0) }.joined()
            let pcodeRunID = "pcode-\(pcodeIdentityDigest.prefix(32))"
            let experimentDigest = SHA256.hash(data: Data(experimentID.utf8))
                .map { String(format: "%02x", $0) }.joined()
            let pcodeRunDigest = SHA256.hash(data: Data(pcodeRunID.utf8))
                .map { String(format: "%02x", $0) }.joined()
            let pcodeEvidenceID = "pcode-run-\(experimentDigest.prefix(20))-\(pcodeRunDigest.prefix(20))"
            let pcodeEvidence = Evidence(id: pcodeEvidenceID, kind: .observed,
                title: "P-code 运行观察 · \(function.name)",
                detail: "Ghidra P-code 使用 x0=\(pcode.inputX0) 执行 \(pcode.instructionCount) 条指令，返回 x0=\(pcode.returnX0)。",
                source: "Ghidra 12.2 P-code Emulator controlled fixture",
                provenance: EvidenceProvenance(projectID: projectID, binarySHA256: project.facts?.sha256,
                    imageUUID: project.facts?.imageUUID, architecture: "arm64", tool: "ghidra-pcode-emulator",
                    toolVersion: "12.2", experimentID: experimentID, executionRunID: pcodeRunID,
                    imageRelativeOffset: pcode.functionOffset,
                    verificationScope: "单个受控函数，x0=\(pcode.inputX0)，函数级 P-code 模拟。"))
            _ = try activeCoordinator.manageEvidence(projectID: projectID, additions: [pcodeEvidence])
            let sliceEvidence = try activeCoordinator.dispatchDynamicSlice(projectID: projectID,
                experimentID: experimentID, sourceEvidenceID: pcodeEvidenceID,
                events: pcode.events, edges: pcode.edges,
                criterionEventID: pcode.criterionEventID, variable: pcode.criterionVariable,
                runtimeTrace: pcode)
            if argument == "0" {
                let database = projectStoreRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
                let script = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_correlation_evidence BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), 'Frida 与 P-code 在具体输入下匹配')>0 BEGIN SELECT RAISE(ABORT, 'fixture correlation persistence failure'); END\"); c.commit(); c.close()"
                let trigger = try ProcessRunner.run("/usr/bin/python3", ["-c", script, database.path])
                XCTAssertEqual(trigger.status, 0, trigger.stderr)

                XCTAssertThrowsError(try activeCoordinator.dispatchFridaPcodeCorrelation(projectID: projectID,
                    fridaEvidenceID: fridaEvidence.id, pcodeSliceEvidenceID: sliceEvidence.id)) { error in
                    XCTAssertTrue(error.localizedDescription.contains("fixture correlation persistence failure"),
                                  error.localizedDescription)
                }
                let correlationID = FridaPcodeCorrelation.artifactID(projectID: projectID,
                    experimentID: experimentID, fridaEvidenceID: fridaEvidence.id,
                    pcodeEvidenceID: sliceEvidence.id)
                let correlationURL = root.appendingPathComponent(
                    "Analysis/TraceCorrelations/\(experimentDigest)/\(correlationID).json")
                XCTAssertTrue(FileManager.default.fileExists(atPath: correlationURL.path))
                let originalData = try Data(contentsOf: correlationURL)
                recoveredCorrelationArtifact = (correlationURL, originalData)
                XCTAssertFalse(try XCTUnwrap(try store.all().first { $0.id == projectID }).evidence
                    .contains(where: { $0.id == correlationID }))

                let dropTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_correlation_evidence'); c.commit(); c.close()"
                let dropped = try ProcessRunner.run("/usr/bin/python3", ["-c", dropTrigger, database.path])
                XCTAssertEqual(dropped.status, 0, dropped.stderr)
                activeCoordinator = ResearchCoordinator(store: ProjectStore(root: projectStoreRoot))

                var mismatched = try JSONDecoder.revo.decode(FridaPcodeCorrelationArtifact.self, from: originalData)
                mismatched.binarySHA256 = "different-binary"
                let mismatchedData = try JSONEncoder.revo.encode(mismatched)
                try mismatchedData.write(to: correlationURL, options: .atomic)
                XCTAssertThrowsError(try activeCoordinator.dispatchFridaPcodeCorrelation(projectID: projectID,
                    fridaEvidenceID: fridaEvidence.id, pcodeSliceEvidenceID: sliceEvidence.id)) { error in
                    XCTAssertTrue(error.localizedDescription.contains("孤立"), error.localizedDescription)
                }
                XCTAssertEqual(try Data(contentsOf: correlationURL), mismatchedData,
                    "A mismatched correlation orphan must not be overwritten.")
                try originalData.write(to: correlationURL, options: .atomic)
            } else if argument == "7" {
                let database = projectStoreRoot.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
                let installCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_correlation_completion BEFORE UPDATE ON projects WHEN json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].skill')='fridaPcodeCorrelation' AND json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].status')='completed' AND json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].verificationScope') IS NOT NULL BEGIN SELECT RAISE(ABORT, 'fixture correlation completion failure'); END\"); c.commit(); c.close()"
                let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installCompletionTrigger, database.path])
                XCTAssertEqual(installed.status, 0, installed.stderr)
                XCTAssertThrowsError(try activeCoordinator.dispatchFridaPcodeCorrelation(projectID: projectID,
                    fridaEvidenceID: fridaEvidence.id, pcodeSliceEvidenceID: sliceEvidence.id)) { error in
                    XCTAssertTrue(error.localizedDescription.contains("fixture correlation completion failure"),
                        error.localizedDescription)
                }
                let correlationID = FridaPcodeCorrelation.artifactID(projectID: projectID,
                    experimentID: experimentID, fridaEvidenceID: fridaEvidence.id,
                    pcodeEvidenceID: sliceEvidence.id)
                let correlationURL = root.appendingPathComponent(
                    "Analysis/TraceCorrelations/\(experimentDigest)/\(correlationID).json")
                let savedArtifactBytes = try Data(contentsOf: correlationURL)
                let savedArtifact = try JSONDecoder.revo.decode(FridaPcodeCorrelationArtifact.self,
                    from: savedArtifactBytes)
                let liveAfterFailure = try XCTUnwrap(activeCoordinator.selected)
                XCTAssertEqual(liveAfterFailure.orchestrationState?.actions.last?.status, .running)
                XCTAssertEqual(liveAfterFailure.evidence.filter { $0.id == correlationID && $0.kind == .verified }.count, 1)
                XCTAssertNil(liveAfterFailure.orchestrationState?.actions.last?.verificationScope,
                    "The durable running action must not claim completion-only verification scope.")
                let durableAfterFailure = try XCTUnwrap(try store.all().first { $0.id == projectID })
                XCTAssertEqual(durableAfterFailure.orchestrationState?.actions.last?.status, .running)
                XCTAssertNil(durableAfterFailure.orchestrationState?.actions.last?.verificationScope,
                    "SQLite must retain the last durable running action before completion.")
                XCTAssertEqual(durableAfterFailure.evidence.filter { $0.id == correlationID && $0.kind == .verified }.count, 1)

                let dropTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_correlation_completion'); c.commit(); c.close()"
                let dropped = try ProcessRunner.run("/usr/bin/python3", ["-c", dropTrigger, database.path])
                XCTAssertEqual(dropped.status, 0, dropped.stderr)
                activeCoordinator = ResearchCoordinator(store: ProjectStore(root: projectStoreRoot))
                XCTAssertEqual(activeCoordinator.selected?.orchestrationState?.actions.last?.status, .queued)
                let recovered = try activeCoordinator.dispatchFridaPcodeCorrelation(projectID: projectID,
                    fridaEvidenceID: fridaEvidence.id, pcodeSliceEvidenceID: sliceEvidence.id)
                XCTAssertEqual(recovered.id, correlationID)
                let recoveredProject = try XCTUnwrap(activeCoordinator.selected)
                XCTAssertEqual(recoveredProject.orchestrationState?.actions.last?.status, .completed)
                XCTAssertEqual(recoveredProject.orchestrationState?.actions.last?.verificationScope,
                    savedArtifact.result.verificationScope)
                XCTAssertEqual(recoveredProject.evidence.filter { $0.id == correlationID && $0.kind == .verified }.count, 1)
                XCTAssertEqual(try Data(contentsOf: correlationURL), savedArtifactBytes,
                    "Completion recovery must reuse the validated correlation artifact bytes.")
            }

            let correlation = try activeCoordinator.dispatchFridaPcodeCorrelation(projectID: projectID,
                fridaEvidenceID: fridaEvidence.id, pcodeSliceEvidenceID: sliceEvidence.id)
            if argument == "0" {
                let correlationID = FridaPcodeCorrelation.artifactID(projectID: projectID,
                    experimentID: experimentID, fridaEvidenceID: fridaEvidence.id,
                    pcodeEvidenceID: sliceEvidence.id)
                XCTAssertTrue(correlation.detail.contains("工件 SHA-256："))
                let orphan = try XCTUnwrap(recoveredCorrelationArtifact)
                XCTAssertEqual(try Data(contentsOf: orphan.url), orphan.bytes,
                    "A matching orphan correlation must be reused byte-for-byte after restart.")
                XCTAssertEqual(try XCTUnwrap(try store.all().first { $0.id == projectID }).evidence
                    .filter { $0.id == correlationID }.count, 1)
            }
            XCTAssertEqual(correlation.kind, .verified)
            XCTAssertTrue(correlation.provenance?.verificationScope?.contains("具体原始输入 x0=\(inputX0)") == true)
            XCTAssertEqual(correlation.provenance?.relatedEvidenceIDs,
                           [fridaEvidence.id, pcodeEvidenceID, sliceEvidence.id])
            lastFridaEvidenceID = fridaEvidence.id
            lastPcodeSliceEvidenceID = sliceEvidence.id
            lastCorrelationEvidenceID = correlation.id
        }

        let fridaID = try XCTUnwrap(lastFridaEvidenceID)
        let sliceID = try XCTUnwrap(lastPcodeSliceEvidenceID)
        let correlationID = try XCTUnwrap(lastCorrelationEvidenceID)
        let restarted = ResearchCoordinator(store: ProjectStore(root: projectStoreRoot))
        XCTAssertEqual(try restarted.dispatchFridaPcodeCorrelation(projectID: projectID,
            fridaEvidenceID: fridaID, pcodeSliceEvidenceID: sliceID).id, correlationID,
            "Restart must reload and recompute the same Verified correlation")

        let persistedProject = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let archive = root.appendingPathComponent("Frida-Pcode-Correlation.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: persistedProject,
            projectDirectory: root, outputURL: archive))
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path,
            "export/causal-analysis/runtime-correlations/\(correlationID).json"])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        let artifact = try JSONDecoder.revo.decode(FridaPcodeCorrelationArtifact.self, from: exported.stdoutData)
        XCTAssertEqual(artifact.id, correlationID)
        XCTAssertEqual(artifact.result.inputX0, "7")
        XCTAssertEqual(artifact.result.rawReturnX0, "0x11")
        let entries = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertFalse(entries.stdout.contains("/fixture"), "The owned executable must remain outside the research ZIP.")

        let tamperedArchive = root.appendingPathComponent("Frida-Pcode-Correlation-Tampered.zip")
        let tamperedExperimentDigest = SHA256.hash(data: Data("frida-pcode-crosscheck-7".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let sourceArtifact = URL(fileURLWithPath: binary.path).deletingLastPathComponent()
            .appendingPathComponent("Analysis/TraceCorrelations/\(tamperedExperimentDigest)/\(correlationID).json")
        var tampered = try JSONDecoder.revo.decode(FridaPcodeCorrelationArtifact.self,
            from: Data(contentsOf: sourceArtifact))
        tampered.result.rawReturnX0 = "0x10"
        try JSONEncoder.revo.encode(tampered).write(to: sourceArtifact, options: .atomic)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: persistedProject,
            projectDirectory: root, outputURL: tamperedArchive))) {
            XCTAssertTrue(($0 as? ZipPackagingError)?.errorDescription?.contains("Frida/P-code") == true)
        }
    }

    #if DEBUG
    func testSIGKILLAfterFridaPcodeCorrelationArtifactBeforeSQLiteRecoversAndExports() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("FridaPcodeCorrelationCrash-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "frida-pcode-correlation-sigkill"
        let projectDirectory = root.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.macho")
        try Data("owned non-executable marker".utf8).write(to: sourceURL)

        let experimentID = "correlation-sigkill-experiment"
        let experimentDigest = SHA256.hash(data: Data(experimentID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let imageUUID = "OWNED-CORRELATION-FIXTURE-UUID"
        let binarySHA256 = "owned-correlation-fixture-hash"
        let function = "study_target"
        let functionOffset = "0x1000"
        let inputX0 = "7"
        let returnX0 = "17"
        let criterionID = "return-value"
        let fridaRunID = "frida-correlation-run"
        let fridaRunDigest = SHA256.hash(data: Data(fridaRunID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let fridaEvidenceID = "execution-run-\(experimentDigest.prefix(20))-\(fridaRunDigest.prefix(20))"
        let pcodeIdentity = "\(function):\(inputX0)"
        let pcodeIdentityDigest = SHA256.hash(data: Data(pcodeIdentity.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let pcodeRunID = "pcode-\(pcodeIdentityDigest.prefix(32))"
        let pcodeRunDigest = SHA256.hash(data: Data(pcodeRunID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let pcodeEvidenceID = "pcode-run-\(experimentDigest.prefix(20))-\(pcodeRunDigest.prefix(20))"
        let criterionDigest = SHA256.hash(data: Data(criterionID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let sliceEvidenceID = "dynamic-slice-\(experimentDigest.prefix(20))-\(criterionDigest.prefix(20))"
        let traceEvents = [DynamicTraceEvent(id: criterionID, sequence: 1,
            imageRelativeOffset: "0x1008", functionID: function, reads: [], writes: ["return-value"])]
        let pcodeTrace = GhidraDynamicTrace(schemaVersion: 1, method: "Ghidra P-code emulator",
            function: function, functionOffset: functionOffset, inputX0: inputX0,
            returnX0: returnX0, instructionCount: 3,
            executedImageRelativeOffsets: [functionOffset, "0x1004", "0x1008"],
            criterionEventID: criterionID, criterionVariable: "return-value",
            events: traceEvents, edges: [])
        let pcodeResult = try DynamicSlicing.backward(events: traceEvents, edges: [],
            criterionEventID: criterionID, variable: "return-value")
        let pcodeArtifact = DynamicSliceArtifact(schemaVersion: 1, projectID: projectID,
            binarySHA256: binarySHA256, experimentID: experimentID, sourceEvidenceID: pcodeEvidenceID,
            inputEvents: traceEvents, inputEdges: [], criterionEventID: criterionID,
            criterionVariable: "return-value", result: pcodeResult, runtimeTrace: pcodeTrace)
        let pcodeArtifactData = try JSONEncoder.revo.encode(pcodeArtifact)
        let pcodeArtifactSHA256 = SHA256.hash(data: pcodeArtifactData)
            .map { String(format: "%02x", $0) }.joined()

        let fridaTrace = ExecutionTrace(runID: fridaRunID, experimentID: experimentID,
            conditionID: "owned-synthetic-input", binarySHA256: binarySHA256, imageUUID: imageUUID,
            architecture: "arm64", toolVersion: "Frida 17.26.2 synthetic correlation fixture",
            inputSequence: [inputX0], events: [
                TraceEvent(kind: .function, identifier: functionOffset, value: nil),
                TraceEvent(kind: .basicBlock, identifier: "0x1004", value: nil),
                TraceEvent(kind: .state, identifier: "raw-x0-argument:\(function)", value: "0x7"),
                TraceEvent(kind: .state, identifier: "raw-x0-return:\(function)", value: "0x11")
            ], timestamp: Date(timeIntervalSince1970: 1_700_000_000))
        let fridaTraceData = try JSONEncoder.revo.encode(fridaTrace)
        let fridaTraceSHA256 = SHA256.hash(data: fridaTraceData)
            .map { String(format: "%02x", $0) }.joined()
        let fridaTraceRelativePath = ExecutionTraceArtifactIntegrity.relativePath(
            experimentID: experimentID, runID: fridaRunID)
        let fridaEvidence = Evidence(id: fridaEvidenceID, kind: .observed,
            title: "运行轨迹已记录 · \(fridaTrace.conditionID)",
            detail: "已保存外部收集的运行 \(fridaRunID)：\(fridaTrace.events.count) 个事件、\(fridaTrace.inputSequence.count) 个输入步骤。此操作只记录轨迹，不启动目标程序。轨迹 SHA-256：\(fridaTraceSHA256)。",
            source: "外部轨迹提供者 · \(fridaTrace.toolVersion)；\(fridaTraceRelativePath)",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: binarySHA256,
                imageUUID: imageUUID, architecture: "arm64", tool: "execution-trace",
                toolVersion: fridaTrace.toolVersion, experimentID: experimentID,
                executionRunID: fridaRunID))
        let pcodeEvidence = Evidence(id: pcodeEvidenceID, kind: .observed,
            title: "P-code 运行观察", detail: "Ghidra P-code 使用 x0=\(inputX0) 执行 3 条指令，返回 x0=\(returnX0)。",
            source: "Synthetic P-code fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: binarySHA256,
                imageUUID: imageUUID, architecture: "arm64", tool: "ghidra-pcode-emulator",
                toolVersion: "12.2", experimentID: experimentID, executionRunID: pcodeRunID,
                imageRelativeOffset: functionOffset))
        let sliceEvidence = Evidence(id: sliceEvidenceID, kind: .derived,
            title: "动态切片已生成", detail: "合成测试切片。工件 SHA-256：\(pcodeArtifactSHA256)",
            source: "Synthetic DynamicSlice fixture",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: binarySHA256,
                imageUUID: imageUUID, architecture: "arm64", tool: "dynamic-slicing",
                toolVersion: "1", experimentID: experimentID, imageRelativeOffset: functionOffset,
                relatedEvidenceIDs: [pcodeEvidenceID]))
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Frida P-code correlation SIGKILL fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        var facts = try XCTUnwrap(project.facts)
        facts.sha256 = binarySHA256
        facts.imageUUID = imageUUID
        project.facts = facts
        project.evidence = [fridaEvidence, pcodeEvidence, sliceEvidence]
        let store = ProjectStore(root: root)
        try store.save(project)

        let fridaTraceURL = projectDirectory.appendingPathComponent(
            "Analysis/ExecutionTraces/\(experimentDigest)/\(fridaRunDigest).json")
        let pcodeSliceURL = projectDirectory.appendingPathComponent(
            "Analysis/DynamicSlicing/\(experimentDigest)/\(criterionDigest).json")
        try FileManager.default.createDirectory(at: fridaTraceURL.deletingLastPathComponent(),
            withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: pcodeSliceURL.deletingLastPathComponent(),
            withIntermediateDirectories: true)
        try fridaTraceData.write(to: fridaTraceURL, options: .atomic)
        try pcodeArtifactData.write(to: pcodeSliceURL, options: .atomic)

        let correlationID = FridaPcodeCorrelation.artifactID(projectID: projectID,
            experimentID: experimentID, fridaEvidenceID: fridaEvidenceID,
            pcodeEvidenceID: sliceEvidenceID)
        let correlationURL = projectDirectory.appendingPathComponent(
            "Analysis/TraceCorrelations/\(experimentDigest)/\(correlationID).json")
        let ready = scratch.appendingPathComponent("correlation-artifact-ready")
        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testFridaPcodeCorrelationArtifactCrashFixtureChild",
                           Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_CORRELATION_CRASH_ROOT"] = root.path
        environment["REVO_CORRELATION_CRASH_PROJECT_ID"] = projectID
        environment["REVO_CORRELATION_CRASH_FRIDA_EVIDENCE_ID"] = fridaEvidenceID
        environment["REVO_CORRELATION_CRASH_SLICE_EVIDENCE_ID"] = sliceEvidenceID
        environment["REVO_CORRELATION_CRASH_READY"] = ready.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }

        let deadline = Date().addingTimeInterval(30)
        while child.isRunning && !FileManager.default.fileExists(atPath: ready.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path),
            "The child did not stop after correlation artifact publication and before SQLite Verified evidence.")
        let orphanBytes = try Data(contentsOf: correlationURL)
        let orphan = try JSONDecoder.revo.decode(FridaPcodeCorrelationArtifact.self, from: orphanBytes)
        XCTAssertEqual(orphan.id, correlationID)
        XCTAssertEqual(orphan.result.inputX0, "7")
        XCTAssertEqual(orphan.result.rawReturnX0, "0x11")
        let durable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertFalse(durable.evidence.contains { $0.id == correlationID })
        XCTAssertEqual(durable.orchestrationState?.actions.last?.status, .running)

        XCTAssertEqual(Darwin.kill(child.processIdentifier, SIGKILL), 0)
        child.waitUntilExit()
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let recoveredCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        XCTAssertEqual(recoveredCoordinator.selected?.orchestrationState?.actions.last?.status, .queued)
        let recovered = try recoveredCoordinator.dispatchFridaPcodeCorrelation(projectID: projectID,
            fridaEvidenceID: fridaEvidenceID, pcodeSliceEvidenceID: sliceEvidenceID)
        XCTAssertEqual(recovered.kind, .verified)
        XCTAssertEqual(try Data(contentsOf: correlationURL), orphanBytes,
            "Recovery must reuse the exact hash-bound correlation artifact bytes.")
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.evidence.filter { $0.id == correlationID }.count, 1)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)

        let archive = projectDirectory.appendingPathComponent("correlation-sigkill.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory, outputURL: archive))
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let exportedPath = "export/causal-analysis/runtime-correlations/\(correlationID).json"
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, exportedPath])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        XCTAssertEqual(try JSONDecoder.revo.decode(FridaPcodeCorrelationArtifact.self,
            from: exported.stdoutData), orphan)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertFalse(listing.stdout.contains("fixture.macho"), "The non-executable marker must stay out of ZIP.")
    }

    func testFridaPcodeCorrelationArtifactCrashFixtureChild() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let root = environment["REVO_CORRELATION_CRASH_ROOT"],
              let projectID = environment["REVO_CORRELATION_CRASH_PROJECT_ID"],
              let fridaEvidenceID = environment["REVO_CORRELATION_CRASH_FRIDA_EVIDENCE_ID"],
              let sliceEvidenceID = environment["REVO_CORRELATION_CRASH_SLICE_EVIDENCE_ID"],
              let readyPath = environment["REVO_CORRELATION_CRASH_READY"] else {
            throw XCTSkip("Child-only Frida/P-code correlation artifact SIGKILL fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        coordinator.fridaPcodeCorrelationArtifactWrittenHook = {
            try? Data("correlation artifact is durable; waiting before SQLite Verified evidence".utf8)
                .write(to: URL(fileURLWithPath: readyPath), options: .atomic)
            while true { Thread.sleep(forTimeInterval: 0.05) }
        }
        _ = try coordinator.dispatchFridaPcodeCorrelation(projectID: projectID,
            fridaEvidenceID: fridaEvidenceID, pcodeSliceEvidenceID: sliceEvidenceID)
        XCTFail("The child should stop after correlation artifact publication and before Verified evidence persistence.")
    }
    #endif

    func testAutomaticFridaPcodeMismatchIsPersistedAsUnresolvedNotVerified() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinFridaPcodeMismatch-\(UUID().uuidString)", isDirectory: true)
        let projectDirectory = root.appendingPathComponent("Projects/mismatch-project", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let binary = projectDirectory.appendingPathComponent("fixture")
        let binaryBytes = Data("owned metadata fixture".utf8)
        try binaryBytes.write(to: binary)
        let binaryHash = SHA256.hash(data: binaryBytes).map { String(format: "%02x", $0) }.joined()
        let projectID = "mismatch-project"
        let experimentID = "concrete-return-mismatch"
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Correlation mismatch fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = FileFacts(name: binary.lastPathComponent, format: "Mach-O", platform: "macOS",
            bundleIdentifier: nil, architectures: ["arm64"], bytes: Int64(binaryBytes.count), sha256: binaryHash,
            imageUUID: nil, entryFileOffset: nil, encrypted: false, dependencies: [], resources: [], symbols: [],
            objectiveCClasses: [], objectiveCSelectors: [], warnings: [])
        project.evidence = []
        let storeRoot = root.appendingPathComponent("Projects", isDirectory: true)
        let store = ProjectStore(root: storeRoot)
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        let event = DynamicTraceEvent(id: "return-value", sequence: 1, imageRelativeOffset: "0x1000",
            functionID: "study_target", reads: ["x0"], writes: ["return.value"])
        let pcodeTrace = GhidraDynamicTrace(schemaVersion: 1, method: "Ghidra P-code emulator",
            function: "study_target", functionOffset: "0x1000", inputX0: "7", returnX0: "17",
            instructionCount: 1, executedImageRelativeOffsets: ["0x1000"],
            criterionEventID: "return-value", criterionVariable: "return.value", events: [event], edges: [])
        let pcodeEvidence = Evidence(id: "pcode-mismatch-source", kind: .observed,
            title: "P-code 运行观察 · study_target", detail: "输入 x0=7，返回 x0=17。",
            source: "Test fixture P-code observation",
            provenance: EvidenceProvenance(projectID: projectID, binarySHA256: binaryHash,
                architecture: "arm64", tool: "ghidra-pcode-emulator", toolVersion: "12.2",
                experimentID: experimentID, executionRunID: "pcode-mismatch-run",
                imageRelativeOffset: "0x1000"))
        _ = try coordinator.manageEvidence(projectID: projectID, additions: [pcodeEvidence])
        let slice = try coordinator.dispatchDynamicSlice(projectID: projectID, experimentID: experimentID,
            sourceEvidenceID: pcodeEvidence.id, events: [event], edges: [],
            criterionEventID: "return-value", variable: "return.value", runtimeTrace: pcodeTrace)

        let observedFridaTrace = ExecutionTrace(runID: "frida-mismatch-run", experimentID: experimentID,
            conditionID: "x0-seven", binarySHA256: binaryHash, imageUUID: nil, architecture: "arm64",
            toolVersion: "Frida 17.26.2 controlled mismatch fixture", inputSequence: ["7"],
            events: [
                TraceEvent(kind: .function, identifier: "0x1000"),
                TraceEvent(kind: .basicBlock, identifier: "0x1000"),
                TraceEvent(kind: .state, identifier: "raw-x0-argument:study_target", value: "0x7"),
                TraceEvent(kind: .state, identifier: "raw-x0-return:study_target", value: "0x12")
            ], timestamp: .now)
        let fridaEvidence = try coordinator.recordExecutionTrace(projectID: projectID, trace: observedFridaTrace)
        XCTAssertTrue(fridaEvidence.detail.contains("此操作只记录轨迹，不启动目标程序。"),
            "The public trace-import API must remain explicit that it does not launch targets.")

        let results = try coordinator.dispatchAvailableFridaPcodeCorrelations(projectID: projectID,
            experimentID: experimentID)
        let unresolved = try XCTUnwrap(results.first)
        XCTAssertEqual(results.count, 1)
        XCTAssertEqual(unresolved.kind, .unresolved)
        XCTAssertTrue(unresolved.detail.contains("返回 x0"))
        XCTAssertEqual(unresolved.provenance?.relatedEvidenceIDs, [fridaEvidence.id, pcodeEvidence.id, slice.id])
        XCTAssertFalse(coordinator.selected?.evidence.contains {
            $0.kind == .verified && $0.provenance?.tool == "frida-pcode-correlation"
        } == true)

        let restarted = ResearchCoordinator(store: ProjectStore(root: storeRoot))
        let replayed = try restarted.dispatchAvailableFridaPcodeCorrelations(projectID: projectID,
            experimentID: experimentID)
        XCTAssertEqual(replayed.map(\.id), [unresolved.id])
        let durable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(durable.evidence.filter { $0.id == unresolved.id && $0.kind == .unresolved }.count, 1)
        XCTAssertFalse(durable.evidence.contains {
            $0.kind == .verified && $0.provenance?.tool == "frida-pcode-correlation"
        })
    }

    func testCoordinatorsAutomaticallyRouteAvailableFridaPcodeCorrelations() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1",
              ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Explicit owned-fixture authorization and Ghidra availability are required.")
        }
        let python = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
        guard FileManager.default.isExecutableFile(atPath: python.path) else {
            throw XCTSkip("Frida environment missing")
        }

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinAutoFridaPcode-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = Bundle.module.url(forResource: "FridaBlockFixture", withExtension: "c",
            subdirectory: "Fixtures")!
        let binary = root.appendingPathComponent("fixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0",
            source.path, "-o", binary.path], timeout: 45)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let sign = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(sign.status, 0, sign.stderr)

        let projectID = "auto-frida-pcode-routing"
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Owned Frida and P-code fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = try StaticAnalyzer.inspect(binary)
        project.evidence = []
        let store = ProjectStore(root: root.appendingPathComponent("Projects", isDirectory: true))
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        let firstExperiment = "frida-before-pcode"
        let firstTrace = try FridaBlockTraceCollector.collect(binary: binary, inputSequence: ["7"],
            symbol: "study_target", experimentID: firstExperiment, conditionID: "direct",
            runID: "owned-frida-first", python: python, authorizedToExecute: true,
            imageUUID: project.facts?.imageUUID)
        let firstFridaEvidence = try coordinator.recordExecutionTrace(projectID: projectID, trace: firstTrace)
        let firstVariantTrace = try FridaBlockTraceCollector.collect(binary: binary, inputSequence: ["8"],
            symbol: "study_target", experimentID: firstExperiment, conditionID: "variant",
            runID: "owned-frida-variant", python: python, authorizedToExecute: true,
            imageUUID: project.facts?.imageUUID)
        let firstVariantFridaEvidence = try coordinator.recordExecutionTrace(projectID: projectID,
            trace: firstVariantTrace)
        let firstSlice = try await coordinator.runEmulatedDynamicSlice(projectID: projectID,
            experimentID: firstExperiment, functionName: "study_target", inputX0: 7,
            runtimeExecutionAuthorized: true)
        let firstVariantSlice = try await coordinator.runEmulatedDynamicSlice(projectID: projectID,
            experimentID: firstExperiment, functionName: "study_target", inputX0: 8,
            runtimeExecutionAuthorized: true)

        var saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let firstVerified = try XCTUnwrap(saved.evidence.first {
            $0.kind == .verified && $0.provenance?.tool == "frida-pcode-correlation"
                && $0.provenance?.experimentID == firstExperiment
        })
        XCTAssertEqual(firstVerified.provenance?.relatedEvidenceIDs.first, firstFridaEvidence.id)
        XCTAssertEqual(firstVerified.provenance?.relatedEvidenceIDs.last, firstSlice.id)
        XCTAssertTrue(firstVerified.provenance?.verificationScope?.contains("具体原始输入 x0=7") == true)
        let firstExperimentCorrelations = saved.evidence.filter {
            $0.kind == .verified && $0.provenance?.tool == "frida-pcode-correlation"
                && $0.provenance?.experimentID == firstExperiment
        }
        XCTAssertEqual(firstExperimentCorrelations.count, 2,
            "One experiment can hold independently identified P-code slices for two concrete inputs.")
        XCTAssertEqual(Set(firstExperimentCorrelations.compactMap { $0.provenance?.relatedEvidenceIDs.first }),
            Set([firstFridaEvidence.id, firstVariantFridaEvidence.id]))
        XCTAssertEqual(Set(firstExperimentCorrelations.compactMap { $0.provenance?.relatedEvidenceIDs.last }),
            Set([firstSlice.id, firstVariantSlice.id]))

        let secondExperiment = "pcode-before-frida"
        let secondSlice = try await coordinator.runEmulatedDynamicSlice(projectID: projectID,
            experimentID: secondExperiment, functionName: "study_target", inputX0: 7,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(secondSlice.kind, .derived)
        let comparison = try await coordinator.runDifferentialExperiment(projectID: projectID,
            experimentID: secondExperiment,
            baseline: RuntimeExecutionCondition(id: "baseline", inputSequence: ["7"]),
            variant: RuntimeExecutionCondition(id: "variant", inputSequence: ["7"]),
            repeatCount: 2, runtimeExecutionAuthorized: true,
            frida: FridaTraceConfiguration(python: python, symbol: "study_target"))
        XCTAssertEqual(comparison.kind, .derived)

        saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let secondVerified = saved.evidence.filter {
            $0.kind == .verified && $0.provenance?.tool == "frida-pcode-correlation"
                && $0.provenance?.experimentID == secondExperiment
        }
        XCTAssertEqual(secondVerified.count, 4,
            "When Engine 2 completes after P-code slicing, each matching persisted Frida run must be routed once.")
        XCTAssertEqual(Set(secondVerified.compactMap { $0.provenance?.executionRunID }).count, 4)
        XCTAssertTrue(secondVerified.allSatisfy {
            $0.provenance?.verificationScope?.contains("具体原始输入 x0=7") == true
        })

        let archive = root.appendingPathComponent("automatic-correlation.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: root, outputURL: archive))
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        let correlationEntries = listing.stdout.split(separator: "\n").filter {
            $0.hasPrefix("export/causal-analysis/runtime-correlations/") && $0.hasSuffix(".json")
        }
        XCTAssertEqual(correlationEntries.count, 6)
        let sliceEntries = listing.stdout.split(separator: "\n").filter {
            $0.hasPrefix("export/causal-analysis/dynamic-slices/") && $0.hasSuffix(".json")
        }
        XCTAssertEqual(sliceEntries.count, 3)
        XCTAssertFalse(listing.stdout.contains("/fixture"), "The owned executable must not be packaged.")
    }

    func testCoordinatorPersistsGhidraPcodeDependencyTraceAndExportsRecomputableSlice() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra P-code dynamic dependency integration test.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoPcodeWorkflow-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "pcode-workflow-project"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let fixtures = Bundle.module.url(forResource: "DynamicSliceFixture", withExtension: "c", subdirectory: "Fixtures")!.deletingLastPathComponent()
        let binary = projectDirectory.appendingPathComponent("DynamicSliceFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-fno-stack-protector",
            fixtures.appendingPathComponent("DynamicSliceFixture.c").path,
            fixtures.appendingPathComponent("DynamicSliceFixture.s").path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        XCTAssertEqual(try ProcessRunner.run(binary.path, [], timeout: 5).status, 0,
                       "The native owned fixture must independently verify both function branches.")
        guard case .fileFacts(let facts) = try SkillExecutor.execute(.machOMetadata(binary)) else {
            return XCTFail("Mach-O intake returned no file facts")
        }
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "P-code dependency fixture"
        project.originalName = binary.lastPathComponent
        project.sourcePath = binary.path
        project.facts = facts
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        do {
            _ = try await coordinator.runEmulatedDynamicSlice(projectID: projectID,
                experimentID: "pcode-denied", functionName: "slice_target", inputX0: 13,
                runtimeExecutionAuthorized: false)
            XCTFail("Emulated instruction execution must require explicit per-run authorization")
        } catch {
            XCTAssertEqual(error as? TraceCollectionError, .executionNotAuthorized)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectDirectory.appendingPathComponent("Analysis/PcodeRuns").path))

        let output = try await coordinator.runEmulatedDynamicSlice(projectID: projectID,
            experimentID: "pcode-nonzero", functionName: "slice_target", inputX0: 13,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(output.kind, .derived)
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let observed = try XCTUnwrap(saved.evidence.first { $0.kind == .observed && $0.provenance?.tool == "ghidra-pcode-emulator" })
        XCTAssertTrue(observed.detail.contains("x0=13"))
        XCTAssertTrue(observed.detail.contains("返回 x0=18"))
        XCTAssertEqual(output.provenance?.relatedEvidenceIDs, [observed.id])
        XCTAssertTrue(output.detail.contains("数据依赖"))
        XCTAssertTrue(output.detail.contains("控制依赖"))

        let pcodeExperimentDigest = SHA256.hash(data: Data("pcode-nonzero".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let requestedRunDigest = SHA256.hash(data: Data("slice_target:13".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let requestedRunID = "pcode-\(requestedRunDigest.prefix(32))"
        let pcodeRunDigest = SHA256.hash(data: Data(requestedRunID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let pcodeRunDirectory = projectDirectory.appendingPathComponent(
            "Analysis/PcodeRuns/\(pcodeExperimentDigest)/\(pcodeRunDigest)", isDirectory: true)
        func pcodeTraceCount() throws -> Int {
            try FileManager.default.contentsOfDirectory(at: pcodeRunDirectory, includingPropertiesForKeys: nil)
                .filter { $0.lastPathComponent.hasPrefix("dynamic-trace-") && $0.pathExtension == "json" }.count
        }
        XCTAssertEqual(try pcodeTraceCount(), 1)
        let restarted = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        let duplicate = try await restarted.runEmulatedDynamicSlice(projectID: projectID,
            experimentID: "pcode-nonzero", functionName: "slice_target", inputX0: 13,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(duplicate.id, output.id)
        XCTAssertEqual(try pcodeTraceCount(), 1,
            "A completed, hash-linked P-code result should resume without launching another Ghidra run.")

        let criterionDigest = SHA256.hash(data: Data("return-value".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let sliceArtifactURL = projectDirectory.appendingPathComponent(
            "Analysis/DynamicSlicing/\(pcodeExperimentDigest)/\(criterionDigest).json")
        let originalSliceBytes = try Data(contentsOf: sliceArtifactURL)
        var editedSlice = try JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: originalSliceBytes)
        editedSlice.runtimeTrace?.returnX0 = "999"
        let editedSliceBytes = try JSONEncoder.revo.encode(editedSlice)
        try editedSliceBytes.write(to: sliceArtifactURL, options: .atomic)
        do {
            _ = try await restarted.runEmulatedDynamicSlice(projectID: projectID,
                experimentID: "pcode-nonzero", functionName: "slice_target", inputX0: 13,
                runtimeExecutionAuthorized: true)
            XCTFail("A modified completed P-code slice must not be reused or silently overwritten.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("拒绝复用"), error.localizedDescription)
        }
        XCTAssertEqual(try Data(contentsOf: sliceArtifactURL), editedSliceBytes,
            "Replay rejection must preserve the mismatched artifact for investigation.")
        XCTAssertEqual(try pcodeTraceCount(), 1,
            "A mismatched completed artifact must fail closed before another emulator run.")
        try originalSliceBytes.write(to: sliceArtifactURL, options: .atomic)
        let restoredDuplicate = try await restarted.runEmulatedDynamicSlice(projectID: projectID,
            experimentID: "pcode-nonzero", functionName: "slice_target", inputX0: 13,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(restoredDuplicate.id, output.id)
        XCTAssertEqual(try pcodeTraceCount(), 1)

        let zeroOutput = try await restarted.runEmulatedDynamicSlice(projectID: projectID,
            experimentID: "pcode-zero", functionName: "slice_target", inputX0: 0,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(zeroOutput.kind, .derived)
        let zeroObservation = try XCTUnwrap(try store.all().first { $0.id == projectID }?.evidence
            .first { $0.kind == .observed && $0.provenance?.experimentID == "pcode-zero" })
        XCTAssertTrue(zeroObservation.detail.contains("返回 x0=7"))
        let stackOutput = try await restarted.runEmulatedDynamicSlice(projectID: projectID,
            experimentID: "pcode-stack", functionName: "stack_slice_target", inputX0: 13,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(stackOutput.kind, .derived)
        let stackReloaded = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let stackObservation = try XCTUnwrap(stackReloaded.evidence.first {
            $0.kind == .observed && $0.provenance?.experimentID == "pcode-stack"
        })
        XCTAssertTrue(stackObservation.detail.contains("返回 x0=18"))
        let callOutput = try await restarted.runEmulatedDynamicSlice(projectID: projectID,
            experimentID: "pcode-call", functionName: "call_slice_target", inputX0: 13,
            runtimeExecutionAuthorized: true, maximumInstructions: 64)
        XCTAssertEqual(callOutput.kind, .derived)
        let restored = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let archive = projectDirectory.appendingPathComponent("pcode-dynamic-slice.zip")
        guard case .zipArchive = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: restored, projectDirectory: projectDirectory, outputURL: archive))) else {
            return XCTFail("P-code dynamic slice did not export as a ZIP")
        }
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        let slicePaths = listing.stdout.split(whereSeparator: \.isNewline).map(String.init)
            .filter { $0.contains("causal-analysis/dynamic-slices/") && $0.hasSuffix(".json") }
        XCTAssertEqual(slicePaths.count, 4)
        var archivedTraces: [[String: Any]] = []
        for slicePath in slicePaths {
            let artifact = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, slicePath])
            XCTAssertEqual(artifact.status, 0, artifact.stderr)
            XCTAssertFalse(artifact.stdoutData.isEmpty, "ZIP entry was empty: \(slicePath)")
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: artifact.stdoutData) as? [String: Any])
            archivedTraces.append(try XCTUnwrap(json["runtimeTrace"] as? [String: Any]))
        }
        XCTAssertEqual(Set(archivedTraces.compactMap { $0["method"] as? String }), ["Ghidra P-code emulator"])
        XCTAssertEqual(Set(archivedTraces.compactMap { $0["inputX0"] as? String }), ["0", "13"])
        XCTAssertEqual(Set(archivedTraces.compactMap { $0["returnX0"] as? String }), ["7", "18", "19"])
        let archivedStackTrace = try XCTUnwrap(archivedTraces.first { $0["function"] as? String == "_stack_slice_target" })
        let archivedEvents = try XCTUnwrap(archivedStackTrace["events"] as? [[String: Any]])
        let archivedEdges = try XCTUnwrap(archivedStackTrace["edges"] as? [[String: Any]])
        let archivedStore = try XCTUnwrap(archivedEvents.first { event in
            (event["writes"] as? [String])?.contains(where: { $0.hasPrefix("mem:") }) == true
        })
        let archivedLoad = try XCTUnwrap(archivedEvents.first { event in
            (event["reads"] as? [String])?.contains(where: { $0.hasPrefix("mem:") }) == true
        })
        let archivedStoreID = try XCTUnwrap(archivedStore["id"] as? String)
        let archivedLoadID = try XCTUnwrap(archivedLoad["id"] as? String)
        XCTAssertTrue(archivedEdges.contains { edge in
            edge["kind"] as? String == "data" && edge["sourceEventID"] as? String == archivedStoreID
                && edge["targetEventID"] as? String == archivedLoadID
        })
        let archivedCallTrace = try XCTUnwrap(archivedTraces.first { $0["function"] as? String == "_call_slice_target" })
        let archivedCallEvents = try XCTUnwrap(archivedCallTrace["events"] as? [[String: Any]])
        let archivedCallEdges = try XCTUnwrap(archivedCallTrace["edges"] as? [[String: Any]])
        XCTAssertTrue(archivedCallEvents.contains { ($0["functionID"] as? String)?.contains("call_helper") == true })
        XCTAssertTrue(archivedCallEdges.contains { $0["kind"] as? String == "control" })
        XCTAssertFalse(listing.stdout.contains("DynamicSliceFixture"), "The owned target binary must not be included in the research ZIP.")

        let sliceRoot = projectDirectory.appendingPathComponent("Analysis/DynamicSlicing", isDirectory: true)
        let sliceFiles = try XCTUnwrap(FileManager.default.enumerator(at: sliceRoot,
            includingPropertiesForKeys: [.isRegularFileKey])?.allObjects.compactMap { $0 as? URL }
            .filter { $0.pathExtension == "json" })
        var tampered = try JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: Data(contentsOf: sliceFiles[0]))
        var alteredTrace = try XCTUnwrap(tampered.runtimeTrace)
        alteredTrace.returnX0 = "999"
        tampered.runtimeTrace = alteredTrace
        try JSONEncoder.revo.encode(tampered).write(to: sliceFiles[0], options: .atomic)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: restored,
            projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("tampered-pcode.zip"))))
    }

    func testDifferentialTracesRouteWithPerRunEvidenceAndExportReproducibly() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoDiffDispatch-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let projectID = "diff-project"
        let projectDirectory = scratch.appendingPathComponent("Projects/\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.macho")
        try Data("owned differential fixture marker".utf8).write(to: sourceURL)
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Differential fixture"
        project.sourcePath = sourceURL.path
        let recoveredFunctions = [
            GhidraFunction(name: "removed_action", entryAddress: "0x200", imageRelativeOffset: "0x200",
                signature: "void removed_action()", bodyBytes: 24, thunk: false,
                decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return;"),
            GhidraFunction(name: "changed_action", entryAddress: "0x300", imageRelativeOffset: "0x300",
                signature: "void changed_action()", bodyBytes: 32, thunk: false,
                decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return;"),
        ]
        let ghidra = GhidraResult(schemaVersion: 1, program: "owned-differential-fixture",
            languageID: "AARCH64:LE:64:v8A", compilerSpecID: "default", truncated: false,
            functions: recoveredFunctions, sha256: "fixture-sha256", analysisArchitecture: "arm64")
        let ghidraDirectory = projectDirectory.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDirectory, withIntermediateDirectories: true)
        try JSONEncoder.revo.encode(ghidra).write(to: ghidraDirectory.appendingPathComponent("functions.json"))
        project.evidence = [Evidence(id: "owned-differential-ghidra", kind: .derived,
            title: "Ghidra 函数恢复完成", detail: "Authored hash-bound fixture; not a real target analysis.",
            source: "Ghidra test fixture", provenance: EvidenceProvenance(projectID: projectID,
                binarySHA256: ghidra.sha256, architecture: "arm64", tool: "Ghidra Headless",
                toolVersion: "12.2"))]

        func trace(_ runID: String, _ condition: String, _ inputs: [String], _ function: String, _ state: String) -> ExecutionTrace {
            ExecutionTrace(runID: runID, experimentID: "experiment-diff-1", conditionID: condition,
                binarySHA256: "fixture-sha256", imageUUID: nil, architecture: "arm64",
                toolVersion: "owned-fixture-tracer/1", inputSequence: inputs,
                events: [.init(kind: .function, identifier: "0x100"),
                         .init(kind: .function, identifier: function),
                         .init(kind: .state, identifier: "scene", value: state),
                         .init(kind: .random, identifier: "rng", value: runID)], timestamp: .distantPast)
        }
        let baseline = [trace("b1", "idle", [], "0x200", "home"), trace("b2", "idle", [], "0x200", "home")]
        let variant = [trace("v1", "tap-rope", ["tap:rope"], "0x300", "broken"),
                       trace("v2", "tap-rope", ["tap:rope"], "0x300", "broken")]
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        var activeCoordinator = coordinator
        var evidenceIDs: [String: String] = [:]
        for current in baseline + variant {
            if current.runID == "b1" {
                let database = projectDirectory.deletingLastPathComponent()
                    .deletingLastPathComponent().appendingPathComponent("projects.sqlite")
                let triggerSQL = "CREATE TRIGGER fail_trace_evidence BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '运行轨迹已记录')>0 BEGIN SELECT RAISE(ABORT, 'fixture trace persistence failure'); END"
                let install = try ProcessRunner.run("/usr/bin/python3", ["-c",
                    "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(sys.argv[2]); c.commit(); c.close()",
                    database.path, triggerSQL])
                XCTAssertEqual(install.status, 0, install.stderr)
                XCTAssertThrowsError(try activeCoordinator.recordExecutionTrace(projectID: projectID, trace: current)) {
                    XCTAssertTrue($0.localizedDescription.contains("fixture trace persistence failure"), $0.localizedDescription)
                }

                let experimentDigest = SHA256.hash(data: Data(current.experimentID.utf8))
                    .map { String(format: "%02x", $0) }.joined()
                let runDigest = SHA256.hash(data: Data(current.runID.utf8))
                    .map { String(format: "%02x", $0) }.joined()
                let traceURL = projectDirectory.appendingPathComponent(
                    "Analysis/ExecutionTraces/\(experimentDigest)/\(runDigest).json")
                let orphanBytes = try Data(contentsOf: traceURL)

                let drop = try ProcessRunner.run("/usr/bin/python3", ["-c",
                    "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_trace_evidence'); c.commit(); c.close()",
                    database.path])
                XCTAssertEqual(drop.status, 0, drop.stderr)
                activeCoordinator = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))

                var mismatched = try JSONDecoder.revo.decode(ExecutionTrace.self, from: orphanBytes)
                mismatched.events.append(.init(kind: .function, identifier: "0xBAD"))
                let mismatchedBytes = try JSONEncoder.revo.encode(mismatched)
                try mismatchedBytes.write(to: traceURL, options: .atomic)
                XCTAssertThrowsError(try activeCoordinator.recordExecutionTrace(projectID: projectID, trace: current)) {
                    XCTAssertTrue($0.localizedDescription.contains("孤立运行轨迹"), $0.localizedDescription)
                }
                XCTAssertEqual(try Data(contentsOf: traceURL), mismatchedBytes,
                    "A mismatched orphan trace must be preserved rather than replaced.")
                try orphanBytes.write(to: traceURL, options: .atomic)
                let recovered = try activeCoordinator.recordExecutionTrace(projectID: projectID, trace: current)
                XCTAssertTrue(recovered.detail.contains("轨迹 SHA-256："))
                XCTAssertEqual(try Data(contentsOf: traceURL), orphanBytes,
                    "The matching trace artifact must be reused byte-for-byte after retry.")
                XCTAssertEqual(try XCTUnwrap(try store.all().first { $0.id == projectID }).evidence
                    .filter { $0.id == recovered.id }.count, 1)
                evidenceIDs[current.runID] = recovered.id
            } else {
                evidenceIDs[current.runID] = try activeCoordinator.recordExecutionTrace(projectID: projectID, trace: current).id
            }
        }
        let database = projectDirectory.deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let trigger = try ProcessRunner.run("/usr/bin/python3", ["-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_diff_evidence BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '差分执行分析已生成')>0 BEGIN SELECT RAISE(ABORT, 'fixture differential persistence failure'); END\"); c.commit(); c.close()",
            database.path])
        XCTAssertEqual(trigger.status, 0, trigger.stderr)
        XCTAssertThrowsError(try activeCoordinator.dispatchDifferentialExecution(projectID: projectID,
            sourceEvidenceIDsByRunID: evidenceIDs, baseline: baseline, variant: variant)) {
            XCTAssertTrue($0.localizedDescription.contains("fixture differential persistence failure"), $0.localizedDescription)
        }
        let experimentDigest = SHA256.hash(data: Data("experiment-diff-1".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let comparisonDigest = SHA256.hash(data: Data("idle\u{1f}tap-rope".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let artifactURL = projectDirectory.appendingPathComponent(
            "Analysis/DifferentialExecution/\(experimentDigest)/\(comparisonDigest).json")
        let orphanBytes = try Data(contentsOf: artifactURL)
        XCTAssertFalse(try XCTUnwrap(try store.all().first { $0.id == projectID }).evidence
            .contains(where: { $0.title == "差分执行分析已生成" }))

        let dropped = try ProcessRunner.run("/usr/bin/python3", ["-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_diff_evidence'); c.commit(); c.close()",
            database.path])
        XCTAssertEqual(dropped.status, 0, dropped.stderr)
        activeCoordinator = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        var mismatched = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: orphanBytes)
        mismatched.binarySHA256 = "different-binary"
        let mismatchedBytes = try JSONEncoder.revo.encode(mismatched)
        try mismatchedBytes.write(to: artifactURL, options: .atomic)
        XCTAssertThrowsError(try activeCoordinator.dispatchDifferentialExecution(projectID: projectID,
            sourceEvidenceIDsByRunID: evidenceIDs, baseline: baseline, variant: variant)) {
            XCTAssertTrue($0.localizedDescription.contains("孤立差分工件"), $0.localizedDescription)
        }
        XCTAssertEqual(try Data(contentsOf: artifactURL), mismatchedBytes,
            "A mismatched differential orphan must remain untouched.")
        try orphanBytes.write(to: artifactURL, options: .atomic)

        let output = try activeCoordinator.dispatchDifferentialExecution(projectID: projectID,
            sourceEvidenceIDsByRunID: evidenceIDs, baseline: baseline, variant: variant)
        XCTAssertEqual(try Data(contentsOf: artifactURL), orphanBytes,
            "Recovery must reuse the original matching differential artifact bytes.")
        XCTAssertEqual(output.kind, .derived)
        XCTAssertEqual(output.provenance?.experimentID, "experiment-diff-1")
        XCTAssertEqual(Set(output.provenance?.relatedEvidenceIDs ?? []), Set(evidenceIDs.values))
        XCTAssertTrue(output.detail.contains("稳定新增函数 1 个"))
        let duplicate = try activeCoordinator.dispatchDifferentialExecution(projectID: projectID,
            sourceEvidenceIDsByRunID: evidenceIDs, baseline: baseline, variant: variant)
        XCTAssertEqual(duplicate.id, output.id)
        var changedVariant = variant
        changedVariant[0].events.append(.init(kind: .function, identifier: "0xBAD"))
        do {
            _ = try activeCoordinator.dispatchDifferentialExecution(projectID: projectID,
                sourceEvidenceIDsByRunID: evidenceIDs, baseline: baseline, variant: changedVariant)
            XCTFail("Reusing the experiment ID for changed traces must be rejected")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("Observed 轨迹工件不一致"), error.localizedDescription)
        }

        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertTrue(saved.orchestrationState?.actions.contains {
            $0.skill == .differentialExecution && $0.status == .completed
        } == true)
        let routedTargets = saved.evidence.filter { $0.title == "差分目标函数已路由" }
        XCTAssertEqual(routedTargets.count, 2)
        XCTAssertTrue(routedTargets.contains { $0.detail.contains("changed_action @ 0x300") })
        XCTAssertTrue(routedTargets.contains { $0.detail.contains("removed_action @ 0x200") })
        XCTAssertTrue(routedTargets.allSatisfy {
            $0.detail.contains("稳定差异事件") && !$0.detail.contains("(eventSummary)")
                && $0.provenance?.relatedEvidenceIDs.contains(output.id) == true
        })
        let semanticActions = saved.orchestrationState?.actions.filter {
            $0.skill == .aiSemanticAnalysis && $0.manifestTrigger == "function.needs.semantic.explanation"
        } ?? []
        XCTAssertEqual(semanticActions.count, 2)
        XCTAssertTrue(semanticActions.allSatisfy { $0.status == .queued && !$0.requiresRuntimeAuthorization })
        let reloadedCoordinator = ResearchCoordinator(store: ProjectStore(root: projectDirectory.deletingLastPathComponent()))
        let reloaded = try XCTUnwrap(reloadedCoordinator.selected)
        XCTAssertEqual(reloaded.evidence.filter { $0.title == "差分目标函数已路由" }.map(\.id), routedTargets.map(\.id))
        XCTAssertEqual(reloaded.orchestrationState?.actions.filter { $0.skill == .aiSemanticAnalysis }, semanticActions)
        let archiveURL = projectDirectory.appendingPathComponent("differential.zip")
        guard case .zipArchive(let archive) = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: reloaded, projectDirectory: projectDirectory, outputURL: archiveURL))) else {
            return XCTFail("ZIP Skill returned an unexpected result type")
        }
        XCTAssertGreaterThan(archive.entryCount, 0)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archiveURL.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("export/dynamic-analysis/experiments/"))
        XCTAssertTrue(listing.stdout.contains("export/reports/differential-executions.md"))
        let differentialReport = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/reports/differential-executions.md"])
        XCTAssertTrue(differentialReport.stdout.contains("差分执行与控制流分流分析报告"))
        XCTAssertTrue(differentialReport.stdout.contains("flowchart TD"))
        XCTAssertFalse(listing.stdout.contains("fixture.macho"))
        let archivedEvidenceBytes = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/evidence.json"])
        XCTAssertEqual(archivedEvidenceBytes.status, 0, archivedEvidenceBytes.stderr)
        let archivedEvidence = try JSONDecoder.revo.decode([Evidence].self, from: archivedEvidenceBytes.stdoutData)
        XCTAssertEqual(archivedEvidence.filter { $0.title == "差分目标函数已路由" }.map(\.id), routedTargets.map(\.id))
        let archivedOrchestrationBytes = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path,
            "export/orchestration.json"])
        XCTAssertEqual(archivedOrchestrationBytes.status, 0, archivedOrchestrationBytes.stderr)
        let archivedState = try XCTUnwrap(JSONDecoder().decode(WorkflowOrchestrationEnvelope.self,
            from: archivedOrchestrationBytes.stdoutData).state)
        XCTAssertEqual(archivedState.actions.filter { $0.skill == .aiSemanticAnalysis }, semanticActions)
        let status = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, "export/analysis-status.json"])
        XCTAssertTrue(status.stdout.contains("TRACE_ANALYZED"))

        var missingTargetEvidence = reloaded
        missingTargetEvidence.evidence.removeAll { $0.title == "差分目标函数已路由" }
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: missingTargetEvidence,
            projectDirectory: projectDirectory, outputURL: projectDirectory.appendingPathComponent("missing-route-evidence.zip"))))
        var mismatchedTargetAction = reloaded
        let actionIndex = try XCTUnwrap(mismatchedTargetAction.orchestrationState?.actions.firstIndex {
            $0.skill == .aiSemanticAnalysis
        })
        mismatchedTargetAction.orchestrationState?.actions[actionIndex].reason = "unrelated request"
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: mismatchedTargetAction,
            projectDirectory: projectDirectory, outputURL: projectDirectory.appendingPathComponent("mismatched-route-action.zip"))))

        let root = projectDirectory.appendingPathComponent("Analysis/DifferentialExecution", isDirectory: true)
        let experimentFolders = try FileManager.default.contentsOfDirectory(at: root,
            includingPropertiesForKeys: [.isDirectoryKey])
        let artifactFiles = try FileManager.default.contentsOfDirectory(at: experimentFolders[0],
            includingPropertiesForKeys: nil)
        XCTAssertEqual(artifactFiles.count, 1)
        var tampered = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: Data(contentsOf: artifactURL))
        tampered.result.addedFunctions.removeAll()
        try JSONEncoder.revo.encode(tampered).write(to: artifactURL, options: .atomic)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: reloaded,
            projectDirectory: projectDirectory,
            outputURL: projectDirectory.appendingPathComponent("tampered-differential.zip"))))
    }

    #if DEBUG
    func testSIGKILLAfterDifferentialArtifactBeforeSQLiteRecoversAndExports() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("DifferentialArtifactCrash-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "differential-artifact-sigkill"
        let projectDirectory = root.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.macho")
        try Data("owned non-executable differential marker".utf8).write(to: sourceURL)
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Differential SIGKILL fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        let store = ProjectStore(root: root)
        try store.save(project)

        let (baseline, variant) = differentialSIGKILLFixtureTraces()
        let initialCoordinator = ResearchCoordinator(store: store)
        var evidenceIDsByRunID: [String: String] = [:]
        for trace in baseline + variant {
            evidenceIDsByRunID[trace.runID] = try initialCoordinator.recordExecutionTrace(
                projectID: projectID, trace: trace).id
        }

        let ready = scratch.appendingPathComponent("differential-artifact-ready")
        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testDifferentialArtifactCrashFixtureChild",
                           Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_DIFFERENTIAL_CRASH_ROOT"] = root.path
        environment["REVO_DIFFERENTIAL_CRASH_PROJECT_ID"] = projectID
        environment["REVO_DIFFERENTIAL_CRASH_READY"] = ready.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }

        let deadline = Date().addingTimeInterval(30)
        while child.isRunning && !FileManager.default.fileExists(atPath: ready.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path),
            "The child did not stop after the differential artifact write and before SQLite evidence.")
        let experimentID = baseline[0].experimentID
        let experimentDigest = SHA256.hash(data: Data(experimentID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let comparisonDigest = SHA256.hash(data: Data("idle\u{1f}tap-rope".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let artifactURL = projectDirectory.appendingPathComponent(
            "Analysis/DifferentialExecution/\(experimentDigest)/\(comparisonDigest).json")
        let orphanBytes = try Data(contentsOf: artifactURL)
        let orphan = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self, from: orphanBytes)
        XCTAssertEqual(orphan.projectID, projectID)
        XCTAssertEqual(orphan.sourceEvidenceIDsByRunID, evidenceIDsByRunID)
        XCTAssertFalse(orphan.result.addedFunctions.isEmpty)
        let evidenceID = "execution-diff-\(experimentDigest.prefix(20))-\(comparisonDigest.prefix(20))"
        let durable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertFalse(durable.evidence.contains { $0.id == evidenceID })
        XCTAssertEqual(durable.orchestrationState?.actions.last?.status, .running)

        XCTAssertEqual(Darwin.kill(child.processIdentifier, SIGKILL), 0)
        child.waitUntilExit()
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let recoveredCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        XCTAssertEqual(recoveredCoordinator.selected?.orchestrationState?.actions.last?.status, .queued)
        let recovered = try recoveredCoordinator.dispatchDifferentialExecution(projectID: projectID,
            sourceEvidenceIDsByRunID: evidenceIDsByRunID, baseline: baseline, variant: variant)
        XCTAssertEqual(recovered.kind, .derived)
        XCTAssertEqual(try Data(contentsOf: artifactURL), orphanBytes,
            "Restart must reuse the exact deterministic differential artifact bytes.")
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.evidence.filter { $0.id == evidenceID }.count, 1)
        XCTAssertEqual(saved.orchestrationState?.actions.last?.status, .completed)

        let archive = projectDirectory.appendingPathComponent("differential-sigkill.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory, outputURL: archive))
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let exportedPath = "export/dynamic-analysis/experiments/\(experimentDigest)/\(comparisonDigest).json"
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, exportedPath])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        let exportedArtifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self,
            from: exported.stdoutData)
        XCTAssertEqual(exportedArtifact, orphan)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertFalse(listing.stdout.contains("fixture.macho"), "The non-executable marker must stay out of ZIP.")
    }

    func testDifferentialArtifactCrashFixtureChild() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let root = environment["REVO_DIFFERENTIAL_CRASH_ROOT"],
              let projectID = environment["REVO_DIFFERENTIAL_CRASH_PROJECT_ID"],
              let readyPath = environment["REVO_DIFFERENTIAL_CRASH_READY"] else {
            throw XCTSkip("Child-only differential artifact SIGKILL fixture.")
        }
        let store = ProjectStore(root: URL(fileURLWithPath: root))
        let project = try XCTUnwrap(try store.all().first { $0.id == projectID })
        var evidenceIDsByRunID: [String: String] = [:]
        for evidence in project.evidence {
            if let runID = evidence.provenance?.executionRunID {
                evidenceIDsByRunID[runID] = evidence.id
            }
        }
        let (baseline, variant) = differentialSIGKILLFixtureTraces()
        let coordinator = ResearchCoordinator(store: store)
        coordinator.differentialArtifactWrittenHook = {
            try? Data("differential artifact is durable; waiting before SQLite evidence".utf8)
                .write(to: URL(fileURLWithPath: readyPath), options: .atomic)
            while true { Thread.sleep(forTimeInterval: 0.05) }
        }
        _ = try coordinator.dispatchDifferentialExecution(projectID: projectID,
            sourceEvidenceIDsByRunID: evidenceIDsByRunID, baseline: baseline, variant: variant)
        XCTFail("The child should stop after differential artifact publication and before evidence persistence.")
    }

    func differentialSIGKILLFixtureTraces() -> ([ExecutionTrace], [ExecutionTrace]) {
        func trace(_ runID: String, condition: String, input: [String], function: String,
                   state: String) -> ExecutionTrace {
            ExecutionTrace(runID: runID, experimentID: "differential-sigkill-experiment",
                conditionID: condition, binarySHA256: "fixture-sha256", imageUUID: nil,
                architecture: "arm64", toolVersion: "synthetic-differential-tracer/1",
                inputSequence: input,
                events: [TraceEvent(kind: .function, identifier: "0x100", value: nil),
                    TraceEvent(kind: .function, identifier: function, value: nil),
                    TraceEvent(kind: .state, identifier: "scene", value: state),
                    TraceEvent(kind: .random, identifier: "rng", value: runID)],
                timestamp: Date(timeIntervalSince1970: 1_700_000_000))
        }
        return (
            [trace("baseline-1", condition: "idle", input: [], function: "0x200", state: "home"),
             trace("baseline-2", condition: "idle", input: [], function: "0x200", state: "home")],
            [trace("variant-1", condition: "tap-rope", input: ["tap:rope"], function: "0x300", state: "broken"),
             trace("variant-2", condition: "tap-rope", input: ["tap:rope"], function: "0x300", state: "broken")]
        )
    }

    func testSIGKILLAfterExecutionTraceArtifactBeforeSQLiteRecoversAndExports() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("ExecutionTraceArtifactCrash-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "execution-trace-artifact-sigkill"
        let projectDirectory = root.appendingPathComponent(projectID, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let sourceURL = projectDirectory.appendingPathComponent("fixture.macho")
        try Data("owned non-executable trace marker".utf8).write(to: sourceURL)
        var project = recoveryProject(state: .completed)
        project.id = projectID
        project.name = "Execution trace SIGKILL fixture"
        project.originalName = sourceURL.lastPathComponent
        project.sourcePath = sourceURL.path
        let store = ProjectStore(root: root)
        try store.save(project)

        let trace = executionTraceSIGKILLFixture()
        let ready = scratch.appendingPathComponent("execution-trace-artifact-ready")
        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "WorkflowTests/testExecutionTraceArtifactCrashFixtureChild",
                           Bundle(for: WorkflowTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["REVO_TRACE_CRASH_ROOT"] = root.path
        environment["REVO_TRACE_CRASH_PROJECT_ID"] = projectID
        environment["REVO_TRACE_CRASH_READY"] = ready.path
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer { terminateCrashFixtureProcess(child) }

        let deadline = Date().addingTimeInterval(30)
        while child.isRunning && !FileManager.default.fileExists(atPath: ready.path) && Date() < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: ready.path),
            "The child did not stop after the execution trace artifact write and before SQLite Observed evidence.")
        let experimentDigest = SHA256.hash(data: Data(trace.experimentID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let runDigest = SHA256.hash(data: Data(trace.runID.utf8))
            .map { String(format: "%02x", $0) }.joined()
        let traceURL = projectDirectory.appendingPathComponent(
            "Analysis/ExecutionTraces/\(experimentDigest)/\(runDigest).json")
        let orphanBytes = try Data(contentsOf: traceURL)
        let orphan = try JSONDecoder.revo.decode(ExecutionTrace.self, from: orphanBytes)
        XCTAssertTrue(DifferentialExecution.sameRunContents(orphan, trace))
        let durable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertFalse(durable.evidence.contains { $0.id == "execution-run-\(experimentDigest.prefix(20))-\(runDigest.prefix(20))" })

        XCTAssertEqual(Darwin.kill(child.processIdentifier, SIGKILL), 0)
        child.waitUntilExit()
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let recoveredCoordinator = ResearchCoordinator(store: ProjectStore(root: root))
        let recovered = try recoveredCoordinator.recordExecutionTrace(projectID: projectID, trace: trace)
        XCTAssertEqual(recovered.kind, .observed)
        XCTAssertTrue(recovered.detail.contains("轨迹 SHA-256："))
        XCTAssertEqual(try Data(contentsOf: traceURL), orphanBytes,
            "Restart must reuse the exact original execution trace artifact bytes.")
        let saved = try XCTUnwrap(try store.all().first { $0.id == projectID })
        XCTAssertEqual(saved.evidence.filter { $0.id == recovered.id }.count, 1)

        let archive = projectDirectory.appendingPathComponent("execution-trace-sigkill.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: saved,
            projectDirectory: projectDirectory, outputURL: archive))
        let zipCheck = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(zipCheck.status, 0, zipCheck.stderr)
        let exportedPath = "export/dynamic-analysis/traces/\(experimentDigest)/\(runDigest).json"
        let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, exportedPath])
        XCTAssertEqual(exported.status, 0, exported.stderr)
        let exportedTrace = try JSONDecoder.revo.decode(ExecutionTrace.self, from: exported.stdoutData)
        XCTAssertTrue(DifferentialExecution.sameRunContents(exportedTrace, trace))
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertFalse(listing.stdout.contains("fixture.macho"), "The non-executable marker must stay out of ZIP.")
    }

    func testExecutionTraceArtifactCrashFixtureChild() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let root = environment["REVO_TRACE_CRASH_ROOT"],
              let projectID = environment["REVO_TRACE_CRASH_PROJECT_ID"],
              let readyPath = environment["REVO_TRACE_CRASH_READY"] else {
            throw XCTSkip("Child-only execution trace artifact SIGKILL fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        coordinator.executionTraceArtifactWrittenHook = {
            try? Data("execution trace artifact is durable; waiting before SQLite Observed evidence".utf8)
                .write(to: URL(fileURLWithPath: readyPath), options: .atomic)
            while true { Thread.sleep(forTimeInterval: 0.05) }
        }
        _ = try coordinator.recordExecutionTrace(projectID: projectID, trace: executionTraceSIGKILLFixture())
        XCTFail("The child should stop after execution trace publication and before Observed evidence persistence.")
    }

    func executionTraceSIGKILLFixture() -> ExecutionTrace {
        ExecutionTrace(runID: "execution-trace-sigkill-run", experimentID: "execution-trace-sigkill-experiment",
            conditionID: "controlled-input", binarySHA256: "fixture-sha256", imageUUID: nil,
            architecture: "arm64", toolVersion: "synthetic-external-trace/1",
            inputSequence: ["controlled-input"], events: [
                TraceEvent(kind: .function, identifier: "0x100", value: nil),
                TraceEvent(kind: .state, identifier: "result", value: "observed")
            ], timestamp: Date(timeIntervalSince1970: 1_700_000_000))
    }
    #endif

    func testDifferentialDispatchRejectsEvidenceWithoutMatchingRunID() throws {
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoDiffGate-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        var project = recoveryProject(state: .completed)
        project.id = "diff-gate"
        project.sourcePath = scratch.appendingPathComponent("fixture.macho").path
        project.evidence = [Evidence(id: "run-evidence", kind: .observed, title: "Wrong run", detail: "", source: "fixture",
            provenance: EvidenceProvenance(projectID: project.id, binarySHA256: "fixture-sha256",
                experimentID: "experiment-17", executionRunID: "other-run"))]
        let store = ProjectStore(root: scratch.appendingPathComponent("Projects"))
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)
        func trace(_ run: String, _ condition: String) -> ExecutionTrace {
            ExecutionTrace(runID: run, experimentID: "experiment-17", conditionID: condition,
                binarySHA256: "fixture-sha256", imageUUID: nil, architecture: "arm64", toolVersion: "fixture/1",
                inputSequence: [], events: [], timestamp: .distantPast)
        }
        let baseline = [trace("b1", "base"), trace("b2", "base")]
        let variant = [trace("v1", "variant"), trace("v2", "variant")]
        XCTAssertThrowsError(try coordinator.dispatchDifferentialExecution(projectID: project.id,
            sourceEvidenceIDsByRunID: ["b1": "run-evidence", "b2": "run-evidence", "v1": "run-evidence", "v2": "run-evidence"],
            baseline: baseline, variant: variant))
        XCTAssertTrue(coordinator.selected?.orchestrationState?.actions.isEmpty != false)
    }

    func testDifferentialAndZIPRequireExactObservedTraceArtifacts() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(
            "RevoDifferentialTraceBinding-\(UUID().uuidString)", isDirectory: true)
        let projectDirectory = root.appendingPathComponent("Projects/trace-binding", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let binary = projectDirectory.appendingPathComponent("fixture.macho")
        try Data("owned trace binding fixture".utf8).write(to: binary)
        var project = recoveryProject(state: .completed)
        project.id = "trace-binding"
        project.sourcePath = binary.path
        let store = ProjectStore(root: projectDirectory.deletingLastPathComponent())
        try store.save(project)
        let coordinator = ResearchCoordinator(store: store)

        func trace(_ runID: String, condition: String, function: String, state: String) -> ExecutionTrace {
            ExecutionTrace(runID: runID, experimentID: "trace-binding-experiment", conditionID: condition,
                binarySHA256: project.facts!.sha256, imageUUID: nil, architecture: "arm64",
                toolVersion: "owned-trace-fixture/1", inputSequence: condition == "variant" ? ["tap"] : [],
                events: [.init(kind: .function, identifier: function),
                         .init(kind: .state, identifier: "scene", value: state)], timestamp: .distantPast)
        }
        let baseline = [trace("base-1", condition: "baseline", function: "0x100", state: "home"),
                        trace("base-2", condition: "baseline", function: "0x100", state: "home")]
        let variant = [trace("variant-1", condition: "variant", function: "0x200", state: "changed"),
                       trace("variant-2", condition: "variant", function: "0x200", state: "changed")]
        var evidenceIDs: [String: String] = [:]
        for item in baseline + variant {
            evidenceIDs[item.runID] = try coordinator.recordExecutionTrace(projectID: project.id, trace: item).id
        }

        var altered = variant
        altered[0].events.append(.init(kind: .function, identifier: "0xBAD"))
        XCTAssertThrowsError(try coordinator.dispatchDifferentialExecution(projectID: project.id,
            sourceEvidenceIDsByRunID: evidenceIDs, baseline: baseline, variant: altered)) { error in
            XCTAssertTrue(error.localizedDescription.contains("Observed 轨迹工件不一致"), error.localizedDescription)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath:
            projectDirectory.appendingPathComponent("Analysis/DifferentialExecution").path))
        XCTAssertTrue(coordinator.selected?.orchestrationState?.actions.isEmpty != false,
            "A trace mismatch must fail before it reaches the Agent scheduler.")

        let resultEvidence = try coordinator.dispatchDifferentialExecution(projectID: project.id,
            sourceEvidenceIDsByRunID: evidenceIDs, baseline: baseline, variant: variant)
        XCTAssertEqual(resultEvidence.kind, .derived)
        let experimentDigest = SHA256.hash(data: Data("trace-binding-experiment".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let conditionDigest = SHA256.hash(data: Data("baseline\u{1f}variant".utf8))
            .map { String(format: "%02x", $0) }.joined()
        let differentialPath = projectDirectory.appendingPathComponent(
            "Analysis/DifferentialExecution/\(experimentDigest)/\(conditionDigest).json")
        var artifact = try JSONDecoder.revo.decode(DifferentialExecutionArtifact.self,
            from: Data(contentsOf: differentialPath))
        artifact.variant[0].events.append(.init(kind: .function, identifier: "0xZIP-TAMPER"))
        artifact.result = try DifferentialExecution.compare(baseline: artifact.baseline, variant: artifact.variant)
        let tamperedBytes = try JSONEncoder.revo.encode(artifact)
        try tamperedBytes.write(to: differentialPath, options: .atomic)

        var savedProject = try XCTUnwrap(try store.all().first { $0.id == project.id })
        let oldDigest = SHA256.hash(data: try Data(contentsOf: differentialPath))
            .map { String(format: "%02x", $0) }.joined()
        let previousDigest = resultEvidence.detail.components(separatedBy: "工件 SHA-256：").last?
            .trimmingCharacters(in: CharacterSet(charactersIn: "。"))
        XCTAssertNotEqual(previousDigest, oldDigest)
        guard let resultIndex = savedProject.evidence.firstIndex(where: { $0.id == resultEvidence.id }) else {
            return XCTFail("The Derived comparison evidence must be persisted.")
        }
        savedProject.evidence[resultIndex].detail = resultEvidence.detail.replacingOccurrences(
            of: "工件 SHA-256：\(previousDigest ?? "")", with: "工件 SHA-256：\(oldDigest)")
        try store.save(savedProject)

        let archive = projectDirectory.appendingPathComponent("trace-binding.zip")
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(
            project: savedProject, projectDirectory: projectDirectory, outputURL: archive))) { error in
            XCTAssertTrue(error.localizedDescription.contains("差分输入轨迹与对应 Observed 工件不一致"),
                error.localizedDescription)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: archive.path))
    }

}
