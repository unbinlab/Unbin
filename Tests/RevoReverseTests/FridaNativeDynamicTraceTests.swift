import CryptoKit
import Darwin
import XCTest
@testable import RevoReverse

final class FridaNativeDynamicTraceTests: XCTestCase {
    func testOwnedNativeTraceRejectsStaleOverwrittenRegisterEdge() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to run the self-compiled ARM64 fixture.")
        }
        let python = fridaPython
        guard FileManager.default.isExecutableFile(atPath: python.path) else { throw XCTSkip("Frida environment unavailable.") }
        let binary = try compile(assembly: "FridaNativeOverwriteTarget")
        let (offset, _) = try functionLocation(binary)
        let trace = try FridaNativeTraceCollector.collect(binary: binary, arguments: [],
            functionName: "study_target", functionOffset: offset, functionBytes: 24,
            experimentID: "native-overwrite-fixture", runID: "native-overwrite-run",
            binarySHA256: try sha256(binary), imageUUID: nil, python: python, authorizedToExecute: true)
        let graph = try trace.graph()
        let writers = graph.events.filter { $0.sequence > 0 && $0.writes.contains("reg:x9") }.sorted { $0.sequence < $1.sequence }
        XCTAssertEqual(writers.count, 2)
        let target = try XCTUnwrap(graph.events.first { $0.sequence > writers[1].sequence && $0.reads.contains("reg:x9") })
        XCTAssertTrue(graph.edges.contains { $0.sourceEventID == writers[1].id && $0.targetEventID == target.id && $0.variable == "reg:x9" })
        var tampered = graph.edges.filter { !($0.targetEventID == target.id && $0.variable == "reg:x9") }
        tampered.append(DynamicDependencyEdge(sourceEventID: writers[0].id, targetEventID: target.id, kind: .data, variable: "reg:x9"))
        XCTAssertThrowsError(try DynamicSlicing.backward(events: graph.events, edges: tampered, criterionEventID: graph.criterionEventID, variable: graph.criterionVariable)) {
            XCTAssertEqual($0 as? DynamicSliceError, .invalidDataDependency("reg:x9"))
        }
    }
    func testAuthorizationIsRequiredBeforeOpeningTarget() {
        let missing = URL(fileURLWithPath: "/nonexistent/native-slice-fixture")
        XCTAssertThrowsError(try FridaNativeTraceCollector.collect(binary: missing, arguments: [],
            functionName: "study_target", functionOffset: "0x0", functionBytes: 20,
            experimentID: "authorization", runID: "run", binarySHA256: String(repeating: "0", count: 64),
            imageUUID: nil, python: missing, authorizedToExecute: false)) {
            XCTAssertEqual($0 as? NativeTraceError, .executionNotAuthorized)
        }
    }

    func testOwnedARM64FixtureProducesReplayableRegisterMemorySlice() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to run the self-compiled ARM64 fixture.")
        }
        let python = fridaPython
        guard FileManager.default.isExecutableFile(atPath: python.path) else {
            throw XCTSkip("Frida 17.26.2 isolated Python environment is unavailable.")
        }
        let binary = try compile(assembly: "FridaNativeSliceTarget")
        let (offset, _) = try functionLocation(binary)
        let digest = try sha256(binary)
        let trace = try FridaNativeTraceCollector.collect(binary: binary, arguments: [],
            functionName: "study_target", functionOffset: offset, functionBytes: 20,
            experimentID: "native-slice-fixture", runID: "native-slice-run",
            binarySHA256: digest, imageUUID: nil, python: python, authorizedToExecute: true)

        XCTAssertEqual(trace.method, "Frida Stalker CModule / Capstone register-memory pre/post snapshots")
        XCTAssertEqual(trace.toolVersion, "Frida 17.26.2 / Stalker CModule + Capstone")
        XCTAssertEqual(trace.rawArgumentX0, "0xd")
        XCTAssertEqual(trace.rawReturnX0, "0x1f")
        XCTAssertEqual(trace.eventCount, 5)
        XCTAssertEqual(trace.translatedInstructionCount, 5)
        XCTAssertEqual(trace.entryRegisters["reg:x0"], "0xd")
        XCTAssertEqual(trace.entryRegisters["reg:x1"], "stack:+16")

        let graph = try trace.graph()
        let result = try DynamicSlicing.backward(events: graph.events, edges: graph.edges,
            criterionEventID: graph.criterionEventID, variable: graph.criterionVariable)
        // The slice contains the synthetic entry definition and the four causal instructions.
        XCTAssertEqual(result.includedEvents.count, 5)
        XCTAssertEqual(result.dataDependencyCount, 7)
        XCTAssertEqual(result.controlDependencyCount, 0)
        let includedOffsets = Set(result.includedEvents.map(\.imageRelativeOffset))
        XCTAssertTrue(includedOffsets.contains(offset))
        XCTAssertTrue(trace.observations.contains { $0.mnemonic == "str"
            && $0.writes["memory:stack:+16:8"] == "0x12" })
        XCTAssertTrue(trace.observations.contains { $0.mnemonic == "ldr"
            && $0.reads["memory:stack:+16:8"] == "0x12" })
        XCTAssertTrue(graph.edges.contains { $0.variable == "reg:x9" })
        XCTAssertTrue(graph.edges.contains { $0.variable == "memory:stack:+16:8" })
        XCTAssertTrue(graph.edges.contains { $0.variable == "reg:x10" })
        try trace.validateByReplay(events: graph.events, edges: graph.edges,
            criterionEventID: graph.criterionEventID, variable: graph.criterionVariable)

        let encoded = try JSONEncoder.revo.encode(trace)
        let decoded = try JSONDecoder.revo.decode(FridaNativeTrace.self, from: encoded)
        let reloadedGraph = try decoded.graph()
        XCTAssertEqual(reloadedGraph, graph)
        var tampered = decoded
        tampered.observations[2].reads["memory:stack:+16:8"] = "0x13"
        tampered.observations[2].memoryReads[0].value = "0x13"
        XCTAssertThrowsError(try tampered.graph())
    }

    func testBranchingTargetFailsClosedBeforeTraceCanClaimASlice() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to run the self-compiled ARM64 fixture.")
        }
        let python = fridaPython
        guard FileManager.default.isExecutableFile(atPath: python.path) else {
            throw XCTSkip("Frida 17.26.2 isolated Python environment is unavailable.")
        }
        let binary = try compile(assembly: "FridaNativeBranchTarget")
        let (offset, _) = try functionLocation(binary)
        let digest = try sha256(binary)
        XCTAssertThrowsError(try FridaNativeTraceCollector.collect(binary: binary, arguments: [],
            functionName: "study_target", functionOffset: offset, functionBytes: 20,
            experimentID: "native-branch-fixture", runID: "native-branch-run",
            binarySHA256: digest, imageUUID: nil, python: python, authorizedToExecute: true)) { error in
            XCTAssertTrue(error.localizedDescription.contains("control flow is outside native slice v1")
                || error.localizedDescription.contains("worker failed"), error.localizedDescription)
        }
    }

    @MainActor
    func testCoordinatorPersistsReloadsAndExportsNativeSliceWithTamperRejection() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to run the self-compiled ARM64 fixture.")
        }
        let python = fridaPython
        guard FileManager.default.isExecutableFile(atPath: python.path) else {
            throw XCTSkip("Frida 17.26.2 isolated Python environment is unavailable.")
        }
        let binary = try compile(assembly: "FridaNativeSliceTarget")
        let (functionOffset, _) = try functionLocation(binary)
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinNativeSliceProject-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let store = ProjectStore(root: scratch.appendingPathComponent("Projects", isDirectory: true))
        let coordinator = ResearchCoordinator(store: store)
        coordinator.importFile(binary)
        for _ in 0..<200 where coordinator.selected?.facts == nil {
            try await Task.sleep(for: .milliseconds(50))
        }
        let imported = try XCTUnwrap(coordinator.selected)
        let facts = try XCTUnwrap(imported.facts)
        XCTAssertEqual(facts.format, "Mach-O")
        XCTAssertEqual(facts.platform, "macOS")
        XCTAssertTrue(facts.architectures.contains("arm64"))

        let experimentID = "native-slice-persisted"
        let invocationLedger = scratch.appendingPathComponent("native-target-invocations.txt")
        let database = store.root.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_native_capture_completion BEFORE UPDATE ON projects WHEN json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].skill')='dynamicSlicing' AND json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].status')='completed' AND json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].requiresRuntimeAuthorization')=1 BEGIN SELECT RAISE(ABORT, 'fixture native capture completion failure'); END\"); c.commit(); c.close()"
        let triggerInstalled = try ProcessRunner.run("/usr/bin/python3", ["-c", installCompletionTrigger, database.path])
        XCTAssertEqual(triggerInstalled.status, 0, triggerInstalled.stderr)
        do {
            _ = try await coordinator.runNativeDynamicSlice(projectID: imported.id,
                experimentID: experimentID, functionName: "study_target",
                functionOffset: functionOffset, functionBytes: 20, arguments: [invocationLedger.path], python: python,
                runtimeExecutionAuthorized: true)
            XCTFail("A capture-action completion write failure must not report a finished native trace.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture native capture completion failure"),
                error.localizedDescription)
        }
        let failedLive = try XCTUnwrap(coordinator.selected)
        let liveCapture = try XCTUnwrap(failedLive.orchestrationState?.actions.last)
        XCTAssertEqual(liveCapture.skill, .dynamicSlicing)
        XCTAssertTrue(liveCapture.requiresRuntimeAuthorization)
        XCTAssertEqual(liveCapture.status, .running)
        let observedID = try XCTUnwrap(failedLive.evidence.first {
            $0.kind == .observed && $0.provenance?.tool == "frida-native-instruction-trace"
        }?.id)
        XCTAssertEqual(failedLive.evidence.filter { $0.id == observedID }.count, 1)
        XCTAssertEqual(try String(contentsOf: invocationLedger, encoding: .utf8), "run\n",
            "The authorized self-compiled target should have executed exactly once before the injected failure.")
        let failedDurable = try XCTUnwrap(try store.all().first { $0.id == imported.id })
        XCTAssertEqual(failedDurable.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(failedDurable.evidence.filter { $0.id == observedID }.count, 1)

        let removeCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_native_capture_completion'); c.commit(); c.close()"
        let triggerRemoved = try ProcessRunner.run("/usr/bin/python3", ["-c", removeCompletionTrigger, database.path])
        XCTAssertEqual(triggerRemoved.status, 0, triggerRemoved.stderr)
        let restarted = ResearchCoordinator(store: ProjectStore(root: store.root))
        XCTAssertEqual(restarted.selected?.orchestrationState?.actions.last?.status, .queued)
        let sliceEvidence = try await restarted.runNativeDynamicSlice(projectID: imported.id,
            experimentID: experimentID, functionName: "study_target",
            functionOffset: functionOffset, functionBytes: 20, arguments: [invocationLedger.path], python: python,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(sliceEvidence.kind, .derived)
        XCTAssertEqual(sliceEvidence.provenance?.tool, "dynamic-slicing")
        XCTAssertEqual(try String(contentsOf: invocationLedger, encoding: .utf8), "run\n",
            "Restart must reconcile the persisted Observed trace without executing the target a second time.")
        let projectDirectory = URL(fileURLWithPath: imported.sourcePath).deletingLastPathComponent()
        let sliceDirectory = projectDirectory.appendingPathComponent(
            "Analysis/DynamicSlicing/\(hash(experimentID))", isDirectory: true)
        let artifacts = try FileManager.default.contentsOfDirectory(at: sliceDirectory,
            includingPropertiesForKeys: [.isRegularFileKey])
        let artifactURL = try XCTUnwrap(artifacts.first(where: { $0.pathExtension == "json" }))
        let artifactBytes = try Data(contentsOf: artifactURL)
        let artifact = try JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: artifactBytes)
        let nativeTrace = try XCTUnwrap(artifact.nativeTrace)
        XCTAssertEqual(artifact.nativeTraceSHA256, hash(try JSONEncoder.revo.encode(nativeTrace)))
        XCTAssertEqual(artifact.result.includedEvents.count, 5)
        XCTAssertEqual(artifact.result.dataDependencyCount, 7)

        let reloadedEvidence = try await restarted.runNativeDynamicSlice(projectID: imported.id,
            experimentID: experimentID, functionName: "study_target",
            functionOffset: functionOffset, functionBytes: 20, arguments: [invocationLedger.path], python: python,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(reloadedEvidence.id, sliceEvidence.id)
        let initialRecoveryProject = try XCTUnwrap(restarted.selected)
        XCTAssertEqual(initialRecoveryProject.evidence.filter { $0.id == observedID }.count, 1)
        XCTAssertEqual(initialRecoveryProject.orchestrationState?.actions.filter {
            $0.skill == .dynamicSlicing
        }.filter { $0.status == .completed }.count, 2,
            "The authorized capture and derived-slice actions should both complete after restart.")
        let observed = try XCTUnwrap(initialRecoveryProject.evidence.first {
            $0.id == artifact.sourceEvidenceID
        })
        XCTAssertEqual(observed.kind, .observed)
        XCTAssertEqual(observed.provenance?.executionRunID, nativeTrace.runID)

        var interruptedSliceProject = try XCTUnwrap(try store.all().first { $0.id == imported.id })
        var interruptedSliceState = try XCTUnwrap(interruptedSliceProject.orchestrationState)
        let sliceActionIndex = try XCTUnwrap(interruptedSliceState.actions.lastIndex {
            $0.skill == .dynamicSlicing && !$0.requiresRuntimeAuthorization
        })
        interruptedSliceState.actions[sliceActionIndex].status = .running
        interruptedSliceState.actions[sliceActionIndex].resultSummary = nil
        interruptedSliceProject.orchestrationState = interruptedSliceState
        interruptedSliceProject.evidence.removeAll { $0.id == sliceEvidence.id }
        try store.save(interruptedSliceProject)

        let installSliceCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"CREATE TRIGGER fail_native_slice_completion BEFORE UPDATE ON projects WHEN json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].skill')='dynamicSlicing' AND json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].status')='completed' AND json_extract(CAST(NEW.payload AS TEXT), '$.orchestrationState.actions[#-1].requiresRuntimeAuthorization')=0 BEGIN SELECT RAISE(ABORT, 'fixture native slice completion failure'); END\"); c.commit(); c.close()"
        let sliceTriggerInstalled = try ProcessRunner.run("/usr/bin/python3", ["-c", installSliceCompletionTrigger, database.path])
        XCTAssertEqual(sliceTriggerInstalled.status, 0, sliceTriggerInstalled.stderr)
        let sliceCompletionFailureCoordinator = ResearchCoordinator(store: ProjectStore(root: store.root))
        XCTAssertEqual(sliceCompletionFailureCoordinator.selected?.orchestrationState?.actions.last?.status, .queued)
        do {
            _ = try await sliceCompletionFailureCoordinator.runNativeDynamicSlice(projectID: imported.id,
                experimentID: experimentID, functionName: "study_target",
                functionOffset: functionOffset, functionBytes: 20, arguments: [invocationLedger.path], python: python,
                runtimeExecutionAuthorized: true)
            XCTFail("A derived native-slice scheduler completion failure must be surfaced.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture native slice completion failure"),
                error.localizedDescription)
        }
        let sliceCompletionFailureLive = try XCTUnwrap(sliceCompletionFailureCoordinator.selected)
        XCTAssertEqual(sliceCompletionFailureLive.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(sliceCompletionFailureLive.evidence.filter { $0.id == sliceEvidence.id }.count, 1)
        XCTAssertEqual(sliceCompletionFailureLive.evidence.filter { $0.id == observedID }.count, 1)
        let sliceCompletionFailureDurable = try XCTUnwrap(try store.all().first { $0.id == imported.id })
        XCTAssertEqual(sliceCompletionFailureDurable.orchestrationState?.actions.last?.status, .running)
        XCTAssertEqual(sliceCompletionFailureDurable.evidence.filter { $0.id == sliceEvidence.id }.count, 1)
        XCTAssertEqual(try Data(contentsOf: artifactURL), artifactBytes)
        XCTAssertEqual(try String(contentsOf: invocationLedger, encoding: .utf8), "run\n",
            "Derived-result persistence recovery must not rerun the native target.")

        let removeSliceCompletionTrigger = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_native_slice_completion'); c.commit(); c.close()"
        let sliceTriggerRemoved = try ProcessRunner.run("/usr/bin/python3", ["-c", removeSliceCompletionTrigger, database.path])
        XCTAssertEqual(sliceTriggerRemoved.status, 0, sliceTriggerRemoved.stderr)
        let sliceRestarted = ResearchCoordinator(store: ProjectStore(root: store.root))
        XCTAssertEqual(sliceRestarted.selected?.orchestrationState?.actions.last?.status, .queued)
        let recoveredSliceEvidence = try await sliceRestarted.runNativeDynamicSlice(projectID: imported.id,
            experimentID: experimentID, functionName: "study_target",
            functionOffset: functionOffset, functionBytes: 20, arguments: [invocationLedger.path], python: python,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(recoveredSliceEvidence.id, sliceEvidence.id)
        XCTAssertEqual(try Data(contentsOf: artifactURL), artifactBytes,
            "Restart must reuse the validated deterministic DynamicSlice artifact.")
        XCTAssertEqual(try String(contentsOf: invocationLedger, encoding: .utf8), "run\n",
            "Restart must recompute from the saved native trace without executing the target again.")
        let reloadedProject = try XCTUnwrap(sliceRestarted.selected)
        XCTAssertEqual(reloadedProject.evidence.filter { $0.id == sliceEvidence.id }.count, 1)
        XCTAssertEqual(reloadedProject.evidence.filter { $0.id == observedID }.count, 1)
        XCTAssertEqual(reloadedProject.orchestrationState?.actions.filter {
            $0.skill == .dynamicSlicing && $0.status == .completed
        }.count, 2)

        let archive = projectDirectory.appendingPathComponent("native-slice.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: reloadedProject,
            projectDirectory: projectDirectory, outputURL: archive))
        let exportedPath = "export/causal-analysis/dynamic-slices/\(hash(experimentID))/\(hash(artifact.criterionEventID)).json"
        let packaged = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, exportedPath], timeout: 10)
        XCTAssertEqual(packaged.status, 0, packaged.stderr)
        let packagedArtifact = try JSONDecoder.revo.decode(DynamicSliceArtifact.self, from: packaged.stdoutData)
        XCTAssertEqual(try JSONEncoder.revo.encode(packagedArtifact), try JSONEncoder.revo.encode(artifact))
        let traceExportPath = "export/dynamic-analysis/native-instruction-traces/\(hash(experimentID))/\(hash(nativeTrace.runID)).json"
        let packagedTrace = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, traceExportPath], timeout: 10)
        XCTAssertEqual(packagedTrace.status, 0, packagedTrace.stderr)
        XCTAssertEqual(try JSONDecoder.revo.decode(FridaNativeTrace.self, from: packagedTrace.stdoutData), nativeTrace)

        let nativeTraceURL = projectDirectory.appendingPathComponent(
            "Analysis/NativeInstructionTraces/\(hash(experimentID))/\(hash(nativeTrace.runID)).json")
        var tampered = nativeTrace
        tampered.observations[2].memoryReads[0].value = "0x13"
        try JSONEncoder.revo.encode(tampered).write(to: nativeTraceURL, options: .atomic)
        XCTAssertThrowsError(try ZipPackagingSkill.package(ZipPackagingRequest(project: reloadedProject,
            projectDirectory: projectDirectory, outputURL: projectDirectory.appendingPathComponent("tampered.zip"))))
    }

    @MainActor
    func testSIGKILLDuringAuthorizedNativeCollectionReapsWorkerAndResumesFromSQLite() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to execute the self-compiled ARM64 fixture.")
        }
        let python = fridaPython
        guard FileManager.default.isExecutableFile(atPath: python.path) else {
            throw XCTSkip("Frida 17.26.2 isolated Python environment is unavailable.")
        }
        let binary = try compileWaitingFixture()
        let (functionOffset, _) = try functionLocation(binary)
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinNativeTraceCoordinatorCrash-\(UUID().uuidString)", isDirectory: true)
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let readyURL = scratch.appendingPathComponent("project-ready")
        let pidURL = scratch.appendingPathComponent("target-pids")
        let releaseURL = scratch.appendingPathComponent("release-target")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "FridaNativeDynamicTraceTests/testNativeCollectionCoordinatorCrashFixtureChild",
                          Bundle(for: FridaNativeDynamicTraceTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["UNBIN_NATIVE_CRASH_ROOT"] = root.path
        environment["UNBIN_NATIVE_CRASH_BINARY"] = binary.path
        environment["UNBIN_NATIVE_CRASH_READY"] = readyURL.path
        environment["UNBIN_NATIVE_CRASH_PID_FILE"] = pidURL.path
        environment["UNBIN_NATIVE_CRASH_RELEASE_FILE"] = releaseURL.path
        environment["UNBIN_NATIVE_CRASH_PYTHON"] = python.path
        environment["UNBIN_NATIVE_CRASH_FUNCTION_OFFSET"] = functionOffset
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        var targetPID: pid_t?
        var workerPID: pid_t?
        defer {
            if child.isRunning {
                _ = Darwin.kill(child.processIdentifier, SIGKILL)
                child.waitUntilExit()
            }
            if let targetPID, isLiveProcess(targetPID, expectedCommandPart: binary.lastPathComponent) {
                _ = Darwin.kill(targetPID, SIGKILL)
            }
            if let workerPID, isLiveProcess(workerPID, expectedCommandPart: "collect_native_dependencies.py") {
                _ = Darwin.kill(workerPID, SIGKILL)
            }
        }

        let startDeadline = Date().addingTimeInterval(30)
        var startedTargetPIDs: [Int32] = []
        while child.isRunning && startedTargetPIDs.isEmpty && Date() < startDeadline {
            startedTargetPIDs = processIDs(in: pidURL)
            if !startedTargetPIDs.isEmpty { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: readyURL.path),
            "The coordinator did not persist its project before native collection.")
        XCTAssertFalse(startedTargetPIDs.isEmpty,
            "The Frida-spawned target did not write a complete PID before the deadline.")
        let projectID = try String(contentsOf: readyURL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let firstTargetPID = try XCTUnwrap(startedTargetPIDs.first)
        targetPID = firstTargetPID
        XCTAssertTrue(isLiveProcess(firstTargetPID, expectedCommandPart: binary.lastPathComponent),
            "The controlled target should still be waiting inside its bounded fixture harness.")
        workerPID = try fridaWorkerPID(parent: child.processIdentifier,
            workerName: "collect_native_dependencies.py")
        let durableStore = ProjectStore(root: root)
        let durableProject = try XCTUnwrap(try durableStore.all().first { $0.id == projectID })
        let captureAction = try XCTUnwrap(durableProject.orchestrationState?.actions.first {
            $0.requiresRuntimeAuthorization && $0.skill == .dynamicSlicing
        }, "The coordinator must persist the authorized native trace action before launching Frida.")
        XCTAssertEqual(captureAction.status, .running)
        XCTAssertNotNil(captureAction.requestSHA256)
        XCTAssertFalse(durableProject.evidence.contains {
            $0.provenance?.tool == "frida-native-instruction-trace"
        })
        let projectDirectory = URL(fileURLWithPath: durableProject.sourcePath).deletingLastPathComponent()
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectDirectory
            .appendingPathComponent("Analysis/NativeInstructionTraces").path),
            "An unfinished collector must not publish a partial trace artifact.")

        XCTAssertEqual(Darwin.kill(child.processIdentifier, SIGKILL), 0)
        child.waitUntilExit()
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let cleanupDeadline = Date().addingTimeInterval(8)
        while Date() < cleanupDeadline,
              (isLiveProcess(firstTargetPID, expectedCommandPart: binary.lastPathComponent)
                || workerPID.map({ isLiveProcess($0, expectedCommandPart: "collect_native_dependencies.py") }) == true) {
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertFalse(isLiveProcess(firstTargetPID, expectedCommandPart: binary.lastPathComponent),
            "The Frida target survived coordinator SIGKILL.")
        if let workerPID {
            XCTAssertFalse(isLiveProcess(workerPID, expectedCommandPart: "collect_native_dependencies.py"),
                "The Frida Python worker survived coordinator SIGKILL.")
        }

        let resumed = ResearchCoordinator(store: ProjectStore(root: root))
        let recoveredProject = try XCTUnwrap(resumed.selected)
        XCTAssertEqual(recoveredProject.id, projectID)
        let queuedCapture = try XCTUnwrap(recoveredProject.orchestrationState?.actions.first {
            $0.id == captureAction.id
        })
        XCTAssertEqual(queuedCapture.status, .queued,
            "A forced coordinator exit must recover the persisted action without claiming a trace.")
        try Data("continue the second controlled run".utf8).write(to: releaseURL, options: .atomic)
        let evidence = try await resumed.runNativeDynamicSlice(projectID: projectID,
            experimentID: "native-coordinator-crash", functionName: "study_target",
            functionOffset: functionOffset, functionBytes: 20,
            arguments: [pidURL.path, releaseURL.path], python: python, runtimeExecutionAuthorized: true)
        XCTAssertEqual(evidence.kind, .derived)
        let finalProject = try XCTUnwrap(resumed.selected)
        XCTAssertFalse(finalProject.orchestrationState?.actions.contains { $0.status == .running } == true)
        let sliceActions = finalProject.orchestrationState?.actions.filter { $0.skill == .dynamicSlicing } ?? []
        XCTAssertEqual(sliceActions.count, 2, "Capture and slicing should be distinct persisted scheduler actions.")
        XCTAssertTrue(sliceActions.allSatisfy { $0.status == .completed })
        XCTAssertTrue(finalProject.evidence.contains {
            $0.kind == .observed && $0.provenance?.tool == "frida-native-instruction-trace"
        })
        let targetPIDs = try String(contentsOf: pidURL, encoding: .utf8)
            .split(whereSeparator: \.isNewline).compactMap { Int32($0) }
        XCTAssertEqual(targetPIDs.count, 2, "Restart should perform one fresh, authorized fixture run.")
        XCTAssertEqual(targetPIDs.first, firstTargetPID)

        let archive = projectDirectory.appendingPathComponent("native-coordinator-recovery.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: finalProject,
            projectDirectory: projectDirectory, outputURL: archive))
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertTrue(listing.stdout.contains("native-instruction-traces/"))
        XCTAssertTrue(listing.stdout.contains("dynamic-slices/"))
    }

    @MainActor
    func testNativeCollectionCoordinatorCrashFixtureChild() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let root = environment["UNBIN_NATIVE_CRASH_ROOT"],
              let binary = environment["UNBIN_NATIVE_CRASH_BINARY"],
              let ready = environment["UNBIN_NATIVE_CRASH_READY"],
              let pidPath = environment["UNBIN_NATIVE_CRASH_PID_FILE"],
              let releasePath = environment["UNBIN_NATIVE_CRASH_RELEASE_FILE"],
              let python = environment["UNBIN_NATIVE_CRASH_PYTHON"] else {
            throw XCTSkip("Child-only native Frida coordinator SIGKILL fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        coordinator.importFile(URL(fileURLWithPath: binary))
        for _ in 0..<400 where coordinator.selected?.facts == nil {
            try await Task.sleep(for: .milliseconds(25))
        }
        let imported = coordinator.selected
        let project = try XCTUnwrap(imported)
        XCTAssertNotNil(project.facts)
        try project.id.write(toFile: ready, atomically: true, encoding: .utf8)
        _ = try await coordinator.runNativeDynamicSlice(projectID: project.id,
            experimentID: "native-coordinator-crash", functionName: "study_target",
            functionOffset: try XCTUnwrap(environment["UNBIN_NATIVE_CRASH_FUNCTION_OFFSET"]),
            functionBytes: 20, arguments: [pidPath, releasePath],
            python: URL(fileURLWithPath: python), runtimeExecutionAuthorized: true)
        XCTFail("The parent must SIGKILL this coordinator while the controlled target is waiting.")
    }

    #if DEBUG
    @MainActor
    func testSIGKILLAfterRealNativeTraceArtifactBeforeSQLiteRequiresAuthorizedRetry() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to execute the self-compiled ARM64 fixture.")
        }
        let python = fridaPython
        guard FileManager.default.isExecutableFile(atPath: python.path) else {
            throw XCTSkip("Frida 17.26.2 isolated Python environment is unavailable.")
        }
        let binary = try compileWaitingFixture()
        let (functionOffset, _) = try functionLocation(binary)
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinNativeTraceArtifactCrash-\(UUID().uuidString)", isDirectory: true)
        let root = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectReady = scratch.appendingPathComponent("project-ready")
        let artifactReady = scratch.appendingPathComponent("artifact-ready")
        let pidURL = scratch.appendingPathComponent("target-pids")
        let releaseURL = scratch.appendingPathComponent("release-target")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        child.arguments = ["-XCTest", "FridaNativeDynamicTraceTests/testNativeTraceArtifactCrashFixtureChild",
                          Bundle(for: FridaNativeDynamicTraceTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["UNBIN_NATIVE_ARTIFACT_CRASH_ROOT"] = root.path
        environment["UNBIN_NATIVE_ARTIFACT_CRASH_BINARY"] = binary.path
        environment["UNBIN_NATIVE_ARTIFACT_CRASH_PROJECT_READY"] = projectReady.path
        environment["UNBIN_NATIVE_ARTIFACT_CRASH_READY"] = artifactReady.path
        environment["UNBIN_NATIVE_ARTIFACT_CRASH_PID_FILE"] = pidURL.path
        environment["UNBIN_NATIVE_ARTIFACT_CRASH_RELEASE_FILE"] = releaseURL.path
        environment["UNBIN_NATIVE_ARTIFACT_CRASH_PYTHON"] = python.path
        environment["UNBIN_NATIVE_ARTIFACT_CRASH_FUNCTION_OFFSET"] = functionOffset
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer {
            if child.isRunning {
                _ = Darwin.kill(child.processIdentifier, SIGKILL)
                child.waitUntilExit()
            }
        }

        let projectDeadline = Date().addingTimeInterval(30)
        while child.isRunning && !FileManager.default.fileExists(atPath: projectReady.path)
            && Date() < projectDeadline {
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: projectReady.path),
            "The child did not create the project before starting Frida.")
        let projectID = try String(contentsOf: projectReady, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)

        let targetDeadline = Date().addingTimeInterval(20)
        var initialPIDs: [Int32] = []
        while child.isRunning && initialPIDs.isEmpty && Date() < targetDeadline {
            initialPIDs = processIDs(in: pidURL)
            if !initialPIDs.isEmpty { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertFalse(initialPIDs.isEmpty,
            "The controlled target did not write a complete PID before its wait-point deadline.")
        try Data("release first authorized run".utf8).write(to: releaseURL, options: .atomic)

        let artifactDeadline = Date().addingTimeInterval(30)
        while child.isRunning && !FileManager.default.fileExists(atPath: artifactReady.path)
            && Date() < artifactDeadline {
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: artifactReady.path),
            "The child did not reach the durable trace artifact / pre-SQLite boundary.")

        let store = ProjectStore(root: root)
        let durable = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let runningCapture = try XCTUnwrap(durable.orchestrationState?.actions.first {
            $0.requiresRuntimeAuthorization && $0.skill == .dynamicSlicing
        })
        XCTAssertEqual(runningCapture.status, .running)
        XCTAssertNotNil(runningCapture.requestSHA256)
        XCTAssertFalse(durable.evidence.contains {
            $0.provenance?.tool == "frida-native-instruction-trace"
        }, "The crash point must precede SQLite Observed evidence persistence.")

        let projectDirectory = URL(fileURLWithPath: durable.sourcePath).deletingLastPathComponent()
        let traceRoot = projectDirectory.appendingPathComponent("Analysis/NativeInstructionTraces", isDirectory: true)
        let traceEnumerator = try XCTUnwrap(FileManager.default.enumerator(at: traceRoot,
            includingPropertiesForKeys: [.isRegularFileKey]))
        let traces = traceEnumerator.allObjects.compactMap { $0 as? URL }.filter { $0.pathExtension == "json" }
        let traceURL = try XCTUnwrap(traces.first)
        XCTAssertEqual(traces.count, 1)
        let originalArtifact = try Data(contentsOf: traceURL)
        let originalTrace = try JSONDecoder.revo.decode(FridaNativeTrace.self, from: originalArtifact)
        XCTAssertEqual(originalTrace.binarySHA256, durable.facts?.sha256)
        XCTAssertEqual(originalTrace.functionOffset.lowercased(), functionOffset.lowercased())
        XCTAssertEqual(originalTrace.rawArgumentX0, "0xd")
        XCTAssertEqual(originalTrace.rawReturnX0, "0x1f")

        XCTAssertEqual(Darwin.kill(child.processIdentifier, SIGKILL), 0)
        child.waitUntilExit()
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGKILL)

        let restarted = ResearchCoordinator(store: ProjectStore(root: root))
        let restoredProject = try XCTUnwrap(restarted.selected)
        XCTAssertEqual(restoredProject.id, projectID)
        let queuedCapture = try XCTUnwrap(restoredProject.orchestrationState?.actions.first {
            $0.id == runningCapture.id
        })
        XCTAssertEqual(queuedCapture.status, .queued)
        XCTAssertFalse(restoredProject.evidence.contains {
            $0.provenance?.tool == "frida-native-instruction-trace"
        })

        try FileManager.default.removeItem(at: releaseURL)
        let retryToken = ProcessCancellationToken()
        defer { retryToken.cancel() }
        let retry = Task {
            try await restarted.runNativeDynamicSlice(projectID: projectID,
                experimentID: "native-artifact-sigkill", functionName: "study_target",
                functionOffset: functionOffset, functionBytes: 20,
                arguments: [pidURL.path, releaseURL.path], python: python,
                runtimeExecutionAuthorized: true, cancellationToken: retryToken)
        }
        let retryDeadline = Date().addingTimeInterval(30)
        var targetPIDs: [Int32] = []
        while Date() < retryDeadline {
            if let contents = try? String(contentsOf: pidURL, encoding: .utf8) {
                targetPIDs = contents.split(whereSeparator: \.isNewline).compactMap { Int32($0) }
            }
            if targetPIDs.count >= 2 { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertEqual(targetPIDs.count, 2,
            "The matching orphan must not be treated as Observed; a fresh authorized target run is required.")
        try Data("release authorized retry".utf8).write(to: releaseURL, options: .atomic)
        let sliceEvidence = try await retry.value
        XCTAssertEqual(sliceEvidence.kind, .derived)
        XCTAssertNotEqual(targetPIDs[0], targetPIDs[1])

        let finalProject = try XCTUnwrap(restarted.selected)
        let observed = finalProject.evidence.filter {
            $0.kind == .observed && $0.provenance?.tool == "frida-native-instruction-trace"
        }
        XCTAssertEqual(observed.count, 1)
        XCTAssertTrue(finalProject.evidence.contains { $0.id == sliceEvidence.id })
        let slicingActions = finalProject.orchestrationState?.actions.filter { $0.skill == .dynamicSlicing } ?? []
        XCTAssertEqual(slicingActions.count, 2, "Capture and slice remain separate persisted actions.")
        XCTAssertTrue(slicingActions.allSatisfy { $0.status == .completed })

        let quarantine = projectDirectory.appendingPathComponent(
            "Analysis/NativeInstructionTraceQuarantine", isDirectory: true)
        let preserved = try FileManager.default.contentsOfDirectory(at: quarantine,
            includingPropertiesForKeys: [.isRegularFileKey]).filter { $0.pathExtension == "orphan" }
        XCTAssertEqual(preserved.count, 1)
        XCTAssertEqual(try Data(contentsOf: XCTUnwrap(preserved.first)), originalArtifact,
            "The pre-retry trace must remain available byte-for-byte for audit.")

        let archive = projectDirectory.appendingPathComponent("native-trace-artifact-crash-recovered.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: finalProject,
            projectDirectory: projectDirectory, outputURL: archive))
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        XCTAssertTrue(listing.stdout.contains("dynamic-analysis/native-instruction-traces/"))
        XCTAssertTrue(listing.stdout.contains("causal-analysis/dynamic-slices/"))
        XCTAssertFalse(listing.stdout.contains("NativeInstructionTraceQuarantine"))
    }

    @MainActor
    func testNativeTraceArtifactCrashFixtureChild() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let root = environment["UNBIN_NATIVE_ARTIFACT_CRASH_ROOT"],
              let binary = environment["UNBIN_NATIVE_ARTIFACT_CRASH_BINARY"],
              let projectReady = environment["UNBIN_NATIVE_ARTIFACT_CRASH_PROJECT_READY"],
              let artifactReady = environment["UNBIN_NATIVE_ARTIFACT_CRASH_READY"],
              let pidPath = environment["UNBIN_NATIVE_ARTIFACT_CRASH_PID_FILE"],
              let releasePath = environment["UNBIN_NATIVE_ARTIFACT_CRASH_RELEASE_FILE"],
              let python = environment["UNBIN_NATIVE_ARTIFACT_CRASH_PYTHON"],
              let functionOffset = environment["UNBIN_NATIVE_ARTIFACT_CRASH_FUNCTION_OFFSET"] else {
            throw XCTSkip("Child-only native trace artifact SIGKILL fixture.")
        }
        let coordinator = ResearchCoordinator(store: ProjectStore(root: URL(fileURLWithPath: root)))
        coordinator.importFile(URL(fileURLWithPath: binary))
        for _ in 0..<400 where coordinator.selected?.facts == nil {
            try await Task.sleep(for: .milliseconds(25))
        }
        let project = try XCTUnwrap(coordinator.selected)
        XCTAssertNotNil(project.facts)
        try project.id.write(toFile: projectReady, atomically: true, encoding: .utf8)
        coordinator.nativeTraceArtifactWrittenHook = {
            try? Data("real Frida trace artifact is durable before SQLite Observed evidence".utf8)
                .write(to: URL(fileURLWithPath: artifactReady), options: .atomic)
            while true { Thread.sleep(forTimeInterval: 0.05) }
        }
        _ = try await coordinator.runNativeDynamicSlice(projectID: project.id,
            experimentID: "native-artifact-sigkill", functionName: "study_target",
            functionOffset: functionOffset, functionBytes: 20,
            arguments: [pidPath, releasePath], python: URL(fileURLWithPath: python),
            runtimeExecutionAuthorized: true)
        XCTFail("The parent must SIGKILL after the real Frida trace file is durable.")
    }
    #endif

    @MainActor
    func testSQLiteFailureQuarantinesNativeTraceBeforeAuthorizedRetry() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to run the self-compiled ARM64 fixture.")
        }
        let python = fridaPython
        guard FileManager.default.isExecutableFile(atPath: python.path) else {
            throw XCTSkip("Frida 17.26.2 isolated Python environment is unavailable.")
        }
        let binary = try compile(assembly: "FridaNativeSliceTarget")
        let (functionOffset, _) = try functionLocation(binary)
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinNativeSlicePersistence-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let store = ProjectStore(root: scratch.appendingPathComponent("Projects", isDirectory: true))
        let coordinator = ResearchCoordinator(store: store)
        coordinator.importFile(binary)
        for _ in 0..<200 where coordinator.selected?.facts == nil {
            try await Task.sleep(for: .milliseconds(50))
        }
        let imported = try XCTUnwrap(coordinator.selected)
        XCTAssertNotNil(imported.facts)
        let experimentID = "native-slice-persist-failure"
        let projectDirectory = URL(fileURLWithPath: imported.sourcePath).deletingLastPathComponent()
        let database = store.root.deletingLastPathComponent().appendingPathComponent("projects.sqlite")
        let installTrigger = """
        import sqlite3,sys
        connection=sqlite3.connect(sys.argv[1])
        connection.execute("CREATE TRIGGER fail_native_observation BEFORE UPDATE ON projects WHEN instr(CAST(NEW.payload AS TEXT), '原生寄存器与内存轨迹')>0 BEGIN SELECT RAISE(ABORT, 'fixture native observation persistence failure'); END")
        connection.commit()
        connection.close()
        """
        let installed = try ProcessRunner.run("/usr/bin/python3", ["-c", installTrigger, database.path])
        XCTAssertEqual(installed.status, 0, installed.stderr)

        do {
            _ = try await coordinator.runNativeDynamicSlice(projectID: imported.id,
                experimentID: experimentID, functionName: "study_target",
                functionOffset: functionOffset, functionBytes: 20, arguments: [], python: python,
                runtimeExecutionAuthorized: true)
            XCTFail("A SQLite evidence failure must stop the tool workflow.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("fixture native observation persistence failure"),
                error.localizedDescription)
        }

        let traceRoot = projectDirectory.appendingPathComponent("Analysis/NativeInstructionTraces", isDirectory: true)
        let traceEnumerator = try XCTUnwrap(FileManager.default.enumerator(at: traceRoot,
            includingPropertiesForKeys: [.isRegularFileKey]))
        var traceFiles: [URL] = []
        while let file = traceEnumerator.nextObject() as? URL {
            if file.pathExtension == "json" { traceFiles.append(file) }
        }
        let traceURL = try XCTUnwrap(traceFiles.first)
        let orphanBytes = try Data(contentsOf: traceURL)
        let orphanTrace = try JSONDecoder.revo.decode(FridaNativeTrace.self, from: orphanBytes)
        XCTAssertFalse(coordinator.selected?.evidence.contains {
            $0.provenance?.executionRunID == orphanTrace.runID
        } == true, "A trace whose SQLite observation failed must not remain as in-memory evidence.")

        let removeTrigger = """
        import sqlite3,sys
        connection=sqlite3.connect(sys.argv[1])
        connection.execute("DROP TRIGGER fail_native_observation")
        connection.commit()
        connection.close()
        """
        let removed = try ProcessRunner.run("/usr/bin/python3", ["-c", removeTrigger, database.path])
        XCTAssertEqual(removed.status, 0, removed.stderr)

        let restarted = ResearchCoordinator(store: ProjectStore(root: store.root))
        let reloaded = try XCTUnwrap(restarted.selected)
        XCTAssertFalse(reloaded.evidence.contains { $0.provenance?.executionRunID == orphanTrace.runID })

        var mismatchedTrace = orphanTrace
        mismatchedTrace.runID += "-mismatched"
        let mismatchedBytes = try JSONEncoder.revo.encode(mismatchedTrace)
        try mismatchedBytes.write(to: traceURL, options: .atomic)
        do {
            _ = try await restarted.runNativeDynamicSlice(projectID: imported.id,
                experimentID: experimentID, functionName: "study_target",
                functionOffset: functionOffset, functionBytes: 20, arguments: [], python: python,
                runtimeExecutionAuthorized: true)
            XCTFail("A mismatched orphan must be rejected before another target execution.")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("孤立原生轨迹损坏或与请求不匹配"), error.localizedDescription)
        }
        XCTAssertEqual(try Data(contentsOf: traceURL), mismatchedBytes,
            "A mismatched orphan must remain untouched for investigation.")
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectDirectory
            .appendingPathComponent("Analysis/NativeInstructionTraceQuarantine").path))
        try orphanBytes.write(to: traceURL, options: .atomic)

        let recoveredEvidence = try await restarted.runNativeDynamicSlice(projectID: imported.id,
            experimentID: experimentID, functionName: "study_target",
            functionOffset: functionOffset, functionBytes: 20, arguments: [], python: python,
            runtimeExecutionAuthorized: true)
        XCTAssertEqual(recoveredEvidence.kind, .derived)
        let recoveredProject = try XCTUnwrap(restarted.selected)
        XCTAssertTrue(recoveredProject.evidence.contains {
            $0.kind == .observed && $0.provenance?.executionRunID == orphanTrace.runID
        })

        let quarantine = projectDirectory.appendingPathComponent(
            "Analysis/NativeInstructionTraceQuarantine", isDirectory: true)
        let preserved = try FileManager.default.contentsOfDirectory(at: quarantine,
            includingPropertiesForKeys: [.isRegularFileKey]).filter { $0.pathExtension == "orphan" }
        XCTAssertEqual(preserved.count, 1)
        XCTAssertEqual(try Data(contentsOf: XCTUnwrap(preserved.first)), orphanBytes,
            "The pre-recovery observation must be retained byte-for-byte outside exported results.")

        let archive = projectDirectory.appendingPathComponent("native-slice-recovered.zip")
        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: recoveredProject,
            projectDirectory: projectDirectory, outputURL: archive))
        let entries = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archive.path])
        XCTAssertEqual(entries.status, 0, entries.stderr)
        XCTAssertFalse(entries.stdout.contains("NativeInstructionTraceQuarantine"),
            "Quarantined artifacts must remain local and must not be included in ZIP research results.")
        XCTAssertTrue(entries.stdout.contains("dynamic-analysis/native-instruction-traces/"))
    }

    private var fridaPython: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
    }

    private func compile(assembly: String) throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinNativeSlice-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let main = Bundle.module.url(forResource: "FridaNativeSliceMain", withExtension: "c", subdirectory: "Fixtures")!
        let target = Bundle.module.url(forResource: assembly, withExtension: "s", subdirectory: "Fixtures")!
        let binary = directory.appendingPathComponent("fixture")
        let result = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0",
            main.path, target.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(result.status, 0, result.stderr)
        let signed = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(signed.status, 0, signed.stderr)
        return binary
    }

    private func compileWaitingFixture() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinNativeTraceCrashFixture-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let main = directory.appendingPathComponent("main.c")
        let source = """
        #include <stdint.h>
        #include <stdio.h>
        #include <unistd.h>
        #include <fcntl.h>
        extern uint64_t study_target(uint64_t value, uint64_t *stored);
        int main(int argc, char **argv) {
          if (argc != 3) return 2;
          FILE *marker = fopen(argv[1], "a");
          if (marker == NULL) return 3;
          fprintf(marker, "%d\\n", getpid());
          fclose(marker);
          uint64_t stored = 0;
          volatile uint64_t result = study_target(13, &stored);
          while (access(argv[2], F_OK) != 0) usleep(20000);
          return result == 0x1f && stored == 18 ? 0 : 4;
        }
        """
        try source.write(to: main, atomically: true, encoding: .utf8)
        let assembly = Bundle.module.url(forResource: "FridaNativeSliceTarget", withExtension: "s",
            subdirectory: "Fixtures")!
        let binary = directory.appendingPathComponent("owned-native-trace-target")
        let compiled = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0",
            main.path, assembly.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compiled.status, 0, compiled.stderr)
        let signed = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(signed.status, 0, signed.stderr)
        return binary
    }

    private func processIDs(in url: URL) -> [Int32] {
        guard let contents = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        return contents.split(whereSeparator: \.isNewline).compactMap { Int32($0) }
    }

    private func fridaWorkerPID(parent: pid_t, workerName: String) throws -> pid_t? {
        let listing = try ProcessRunner.run("/bin/ps", ["-axo", "pid=,ppid=,stat=,command="], timeout: 5)
        XCTAssertEqual(listing.status, 0, listing.stderr)
        for line in listing.stdout.split(whereSeparator: \.isNewline) {
            let columns = line.split(maxSplits: 3, whereSeparator: \.isWhitespace)
            guard columns.count == 4, Int32(columns[1]) == parent,
                  columns[3].contains(workerName), let pid = Int32(columns[0]) else { continue }
            return pid
        }
        return nil
    }

    private func isLiveProcess(_ pid: pid_t, expectedCommandPart: String) -> Bool {
        guard let result = try? ProcessRunner.run("/bin/ps", ["-p", String(pid), "-o", "stat=,command="], timeout: 5),
              result.status == 0 else { return false }
        let columns = result.stdout.split(maxSplits: 1, whereSeparator: \.isWhitespace)
        guard columns.count == 2, !columns[0].hasPrefix("Z") else { return false }
        return columns[1].contains(expectedCommandPart)
    }

    private func functionLocation(_ binary: URL) throws -> (String, UInt64) {
        let symbols = try ProcessRunner.run("/usr/bin/xcrun", ["nm", "-nm", binary.path], timeout: 10)
        XCTAssertEqual(symbols.status, 0, symbols.stderr)
        guard let line = symbols.stdout.split(whereSeparator: \.isNewline).first(where: { $0.hasSuffix("_study_target") }),
              let symbolAddress = UInt64(line.split(whereSeparator: \.isWhitespace).first ?? "", radix: 16) else {
            throw XCTSkip("Fixture symbol did not appear in the Mach-O symbol table.")
        }
        let loadCommands = try ProcessRunner.run("/usr/bin/xcrun", ["otool", "-l", binary.path], timeout: 10)
        XCTAssertEqual(loadCommands.status, 0, loadCommands.stderr)
        var inTextSegment = false
        var imageBase: UInt64?
        for line in loadCommands.stdout.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace)
            if fields.count == 2, fields[0] == "segname", fields[1] == "__TEXT" {
                inTextSegment = true
            } else if inTextSegment, fields.count == 2, fields[0] == "vmaddr" {
                let vmAddress = String(fields[1].dropFirst(2))
                imageBase = UInt64(vmAddress, radix: 16)
                break
            }
        }
        guard let imageBase, symbolAddress >= imageBase else {
            throw XCTSkip("Fixture has no supported __TEXT load address.")
        }
        let offset = symbolAddress - imageBase
        return (String(format: "0x%llx", offset), symbolAddress)
    }

    private func sha256(_ file: URL) throws -> String {
        SHA256.hash(data: try Data(contentsOf: file, options: [.mappedIfSafe]))
            .map { String(format: "%02x", $0) }.joined()
    }

    private func hash(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func hash(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
