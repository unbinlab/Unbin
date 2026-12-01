import XCTest
import CryptoKit
@testable import RevoReverse

final class GhidraAdapterTests: XCTestCase {
    func testUniversalMachOPrefersArm64ForAppleSiliconAnalysis() {
        XCTAssertEqual(GhidraAdapter.preferredAnalysisArchitecture(["armv7", "arm64"]), "arm64")
        XCTAssertEqual(GhidraAdapter.preferredAnalysisArchitecture(["x86_64", "arm64"]), "arm64")
        XCTAssertEqual(GhidraAdapter.preferredAnalysisArchitecture(["armv7"]), "armv7")
        XCTAssertEqual(GhidraAdapter.preferredAnalysisArchitecture(["x86_64"]), "x86_64")
        XCTAssertNil(GhidraAdapter.preferredAnalysisArchitecture([]))
    }

    func testBrowserDataExposesNavigableCallersAndCallees() throws {
        let caller = GhidraFunction(name: "dispatchAction", entryAddress: "0x1000", imageRelativeOffset: "0x0",
            signature: "void dispatchAction()", bodyBytes: 40, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: ["0x2000", "0x3000"], pseudocode: "handleAction();")
        let target = GhidraFunction(name: "handleAction", entryAddress: "0x2000", imageRelativeOffset: "0x1000",
            signature: "void handleAction()", bodyBytes: 48, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "return;")
        let analysis = GhidraResult(schemaVersion: 1, program: "browser-fixture", languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default", truncated: true, functions: [caller, target], sha256: "browser-fixture-sha")
        let graph = CallGraphAnalysisSkill.analyze(analysis)
        let browser = GhidraBrowserData(analysis: analysis,
            prioritizedFunctions: FunctionPrioritizer.rank(analysis.functions), callGraph: graph)

        XCTAssertEqual(browser.function(at: "0x1000")?.name, "handleAction")
        XCTAssertEqual(browser.callers(of: "0x1000").map(\.callerFunctionID), ["0x0"])
        XCTAssertEqual(browser.callees(of: "0x0").map(\.targetEntryAddress), ["0x2000", "0x3000"])
        XCTAssertEqual(browser.function(at: "0x3000"), nil, "A target omitted by function discovery remains navigationally unresolved.")
    }

    func testHeadlessExportsFunctionsAndPseudocodeFromOwnedMachOFixture() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the installed Ghidra headless integration test.")
        }
        let fixture = Bundle.module.url(forResource: "UnbinFixture", withExtension: "m", subdirectory: "Fixtures")!
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinGhidra-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let arm64Binary = scratch.appendingPathComponent("UnbinFixture-arm64")
        let x86Binary = scratch.appendingPathComponent("UnbinFixture-x86_64")
        let binary = scratch.appendingPathComponent("UnbinFixture")
        let compiledArm64 = try ProcessRunner.run("/usr/bin/clang", ["-arch", "arm64", "-fobjc-arc", "-g", "-o",
            arm64Binary.path, fixture.path, "-framework", "Foundation"], timeout: 30)
        XCTAssertEqual(compiledArm64.status, 0, compiledArm64.stderr)
        let compiledX86 = try ProcessRunner.run("/usr/bin/clang", ["-arch", "x86_64", "-fobjc-arc", "-g", "-o",
            x86Binary.path, fixture.path, "-framework", "Foundation"], timeout: 30)
        XCTAssertEqual(compiledX86.status, 0, compiledX86.stderr)
        let universal = try ProcessRunner.run("/usr/bin/lipo", ["-create", x86Binary.path, arm64Binary.path,
            "-output", binary.path])
        XCTAssertEqual(universal.status, 0, universal.stderr)
        let architectures = try ProcessRunner.run("/usr/bin/lipo", ["-archs", binary.path])
        XCTAssertEqual(architectures.status, 0, architectures.stderr)
        XCTAssertEqual(Set(architectures.stdout.split(whereSeparator: \.isWhitespace).map(String.init)), ["arm64", "x86_64"])

        let intakeFacts = try StaticAnalyzer.inspect(binary)
        XCTAssertEqual(intakeFacts.architectures.first, "arm64",
                       "New universal-image intake must report the Apple Silicon analysis slice first.")
        XCTAssertTrue(intakeFacts.architectures.contains("x86_64"))

        let analysisDirectory = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        guard case .ghidraFunctions(let result) = try SkillExecutor.execute(.ghidraFunctionRecovery(
            binary: binary, outputDirectory: analysisDirectory, functionLimit: 3_000)) else {
            return XCTFail("Ghidra Skill returned an unexpected output type")
        }
        XCTAssertEqual(result.schemaVersion, 1)
        XCTAssertEqual(result.languageID, "AARCH64:LE:64:AppleSilicon")
        let sourceDigest = SHA256.hash(data: try Data(contentsOf: binary))
            .map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(result.sha256, sourceDigest, "Result provenance remains bound to the original universal image bytes.")
        XCTAssertEqual(result.analysisArchitecture, "arm64")
        let thinArm64 = scratch.appendingPathComponent("UnbinFixture-verified-arm64")
        let thinResult = try ProcessRunner.run("/usr/bin/lipo", [binary.path, "-thin", "arm64", "-output", thinArm64.path])
        XCTAssertEqual(thinResult.status, 0, thinResult.stderr)
        let sliceDigest = SHA256.hash(data: try Data(contentsOf: thinArm64))
            .map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(result.analysisSliceSHA256, sliceDigest,
                       "The result separately records the exact thin image consumed by Ghidra.")
        let method = try XCTUnwrap(result.functions.first { $0.name.contains("transformedValue") })
        XCTAssertTrue(method.entryAddress.hasPrefix("100"))
        XCTAssertTrue(method.imageRelativeOffset.hasPrefix("0x"))
        XCTAssertFalse(method.imageRelativeOffset.hasPrefix("0x0x"))
        XCTAssertEqual(method.decompilationStatus, "decompiled")
        XCTAssertFalse(method.pseudocode.isEmpty)
        XCTAssertTrue(FileManager.default.fileExists(atPath: analysisDirectory.appendingPathComponent("source-like").path))
        let browserData = try GhidraBrowserData.load(projectDirectory: scratch)
        XCTAssertEqual(browserData.analysis.sha256, result.sha256)
        XCTAssertTrue(browserData.functions(matching: method.imageRelativeOffset).contains { $0.id == method.imageRelativeOffset })
        XCTAssertTrue(browserData.functions(matching: "transformedValue").contains { $0.function.name.contains("transformedValue") })
    }

    func testHashBoundCompletedAnalysisIsRecoveredAndMismatchPreserved() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra artifact-recovery fixture.")
        }
        let fixture = Bundle.module.url(forResource: "UnbinFixture", withExtension: "m", subdirectory: "Fixtures")!
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinGhidraRecovery-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let binary = scratch.appendingPathComponent("UnbinFixture")
        let compiled = try ProcessRunner.run("/usr/bin/clang", ["-fobjc-arc", "-g", "-o", binary.path,
            fixture.path, "-framework", "Foundation"], timeout: 30)
        XCTAssertEqual(compiled.status, 0, compiled.stderr)

        let analysisDirectory = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let first = try GhidraAdapter.analyze(binary, outputDirectory: analysisDirectory)
        let resultURL = analysisDirectory.appendingPathComponent("functions.json")
        let originalResult = try Data(contentsOf: resultURL)
        var wrongSliceIdentity = first
        wrongSliceIdentity.analysisArchitecture = "x86_64"
        wrongSliceIdentity.analysisSliceSHA256 = String(repeating: "0", count: 64)
        let wrongIdentityBytes = try JSONEncoder.revo.encode(wrongSliceIdentity)
        try wrongIdentityBytes.write(to: resultURL, options: .atomic)
        XCTAssertThrowsError(try GhidraAdapter.recoverCompletedAnalysis(binary, outputDirectory: analysisDirectory),
                             "A result for a different architecture/slice must not be reused.")
        XCTAssertEqual(try Data(contentsOf: resultURL), wrongIdentityBytes,
                       "A mismatched architecture result must remain byte-for-byte preserved.")
        try originalResult.write(to: resultURL, options: .atomic)
        let sourceDirectory = analysisDirectory.appendingPathComponent("source-like", isDirectory: true)
        try FileManager.default.removeItem(at: sourceDirectory)

        // If recovery falls through to a second Ghidra invocation, analyze cannot create this path.
        let projectPath = analysisDirectory.appendingPathComponent("ghidra-project", isDirectory: true)
        if FileManager.default.fileExists(atPath: projectPath.path) {
            try FileManager.default.removeItem(at: projectPath)
        }
        let projectMarker = Data("do not replace with a Ghidra project".utf8)
        try projectMarker.write(to: projectPath)

        guard case .ghidraFunctions(let recovered) = try SkillExecutor.execute(
            .ghidraFunctionRecovery(binary: binary, outputDirectory: analysisDirectory, functionLimit: 3_000)) else {
            return XCTFail("Ghidra Skill returned an unexpected output type")
        }
        XCTAssertEqual(recovered, first)
        XCTAssertEqual(try Data(contentsOf: resultURL), originalResult,
                       "Recovery must keep the hash-bound Ghidra artifact byte-for-byte.")
        XCTAssertEqual(try Data(contentsOf: projectPath), projectMarker,
                       "The result must be reused before a new headless project is created.")
        let restoredFiles = try FileManager.default.contentsOfDirectory(at: sourceDirectory,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        XCTAssertEqual(restoredFiles.count, first.functions.filter { $0.decompilationStatus == "decompiled" }.count)
        for (index, function) in first.functions.enumerated() where function.decompilationStatus == "decompiled" {
            let name = String(format: "%05d-%@.c", index, function.imageRelativeOffset.replacingOccurrences(of: "0x", with: ""))
            XCTAssertEqual(try String(contentsOf: sourceDirectory.appendingPathComponent(name), encoding: .utf8), function.pseudocode)
        }

        // Hash-bound artifacts from earlier releases have no slice fields. They remain
        // recoverable and are not rewritten as if the selected architecture were known.
        var legacyObject = try XCTUnwrap(JSONSerialization.jsonObject(with: originalResult) as? [String: Any])
        legacyObject.removeValue(forKey: "analysisArchitecture")
        legacyObject.removeValue(forKey: "analysisSliceSHA256")
        let legacyBytes = try JSONSerialization.data(withJSONObject: legacyObject, options: [.sortedKeys])
        try legacyBytes.write(to: resultURL, options: .atomic)
        let legacy = try XCTUnwrap(GhidraAdapter.recoverCompletedAnalysis(binary, outputDirectory: analysisDirectory))
        XCTAssertNil(legacy.analysisArchitecture)
        XCTAssertNil(legacy.analysisSliceSHA256)
        XCTAssertEqual(try Data(contentsOf: resultURL), legacyBytes)
        try originalResult.write(to: resultURL, options: .atomic)

        var changedBinary = try Data(contentsOf: binary)
        changedBinary.append(contentsOf: [0x00, 0x01, 0x02])
        try changedBinary.write(to: binary, options: .atomic)
        XCTAssertThrowsError(try GhidraAdapter.recoverCompletedAnalysis(binary, outputDirectory: analysisDirectory))
        XCTAssertEqual(try Data(contentsOf: resultURL), originalResult,
                       "A source-hash mismatch must preserve the prior result without reuse or overwrite.")
    }

    func testGhidraEmulatorCollectsConcreteRegisterDataAndControlDependencies() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra P-code dependency trace integration test.")
        }
        let directory = Bundle.module.resourceURL!.appendingPathComponent("Fixtures", isDirectory: true)
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoPcodeSlice-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let binary = scratch.appendingPathComponent("DynamicSliceFixture")
        let compiled = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-fno-stack-protector",
            directory.appendingPathComponent("DynamicSliceFixture.c").path,
            directory.appendingPathComponent("DynamicSliceFixture.s").path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compiled.status, 0, compiled.stderr)
        let targetResult = try ProcessRunner.run(binary.path, [], timeout: 5)
        XCTAssertEqual(targetResult.status, 0)

        let trace = try GhidraAdapter.traceDynamicSlice(binary, functionName: "slice_target", inputX0: 13,
            outputDirectory: scratch.appendingPathComponent("trace", isDirectory: true))
        XCTAssertEqual(trace.returnX0, "18")
        XCTAssertGreaterThan(trace.instructionCount, 0)
        XCTAssertEqual(trace.executedImageRelativeOffsets.count, trace.instructionCount)
        XCTAssertTrue(trace.events.contains { $0.id == "input-x0" && !$0.writes.isEmpty })
        XCTAssertTrue(trace.edges.contains { $0.kind == .data })
        XCTAssertTrue(trace.edges.contains { $0.kind == .control })
        let slice = try DynamicSlicing.backward(events: trace.events, edges: trace.edges,
            criterionEventID: trace.criterionEventID, variable: trace.criterionVariable)
        XCTAssertTrue(slice.includedEventIDs.contains("input-x0"))
        XCTAssertGreaterThan(slice.dataDependencyCount, 0)
        XCTAssertGreaterThan(slice.controlDependencyCount, 0)
        XCTAssertEqual(slice.includedEvents.last?.id, trace.criterionEventID)

        let zeroTrace = try GhidraAdapter.traceDynamicSlice(binary, functionName: "slice_target", inputX0: 0,
            outputDirectory: scratch.appendingPathComponent("trace-zero", isDirectory: true))
        XCTAssertEqual(zeroTrace.returnX0, "7")
        XCTAssertNotEqual(trace.executedImageRelativeOffsets, zeroTrace.executedImageRelativeOffsets,
                          "Different input values must drive distinct concrete emulated instruction paths.")

        let stackTrace = try GhidraAdapter.traceDynamicSlice(binary, functionName: "stack_slice_target", inputX0: 13,
            outputDirectory: scratch.appendingPathComponent("trace-stack", isDirectory: true))
        XCTAssertEqual(stackTrace.returnX0, "18")
        let stackStore = try XCTUnwrap(stackTrace.events.first { event in
            event.writes.contains { $0.hasPrefix("mem:") }
        })
        let stackLoad = try XCTUnwrap(stackTrace.events.first { event in
            event.reads.contains { $0.hasPrefix("mem:") }
        })
        XCTAssertTrue(stackStore.writes.contains { $0.hasPrefix("mem:") })
        XCTAssertTrue(stackLoad.reads.contains { $0.hasPrefix("mem:") })
        let storeID = stackStore.id
        let loadID = stackLoad.id
        let hasStackMemoryEdge = stackTrace.edges.contains { edge in
            edge.kind == .data && edge.sourceEventID == storeID && edge.targetEventID == loadID
        }
        XCTAssertTrue(hasStackMemoryEdge)
        let stackSlice = try DynamicSlicing.backward(events: stackTrace.events, edges: stackTrace.edges,
            criterionEventID: stackTrace.criterionEventID, variable: stackTrace.criterionVariable)
        XCTAssertTrue(stackSlice.includedEventIDs.contains("input-x0"))
        XCTAssertGreaterThan(stackSlice.dataDependencyCount, 0)

        let callTrace = try GhidraAdapter.traceDynamicSlice(binary, functionName: "call_slice_target", inputX0: 13,
            outputDirectory: scratch.appendingPathComponent("trace-call", isDirectory: true))
        XCTAssertEqual(callTrace.returnX0, "19")
        let helperEvents = callTrace.events.filter { $0.functionID.contains("call_helper") }
        XCTAssertFalse(helperEvents.isEmpty, "A dynamically entered helper must be represented in the trace.")
        let callControlEdges = callTrace.edges.filter { edge in
            guard edge.kind == .control,
                  let source = callTrace.events.first(where: { $0.id == edge.sourceEventID }),
                  let target = callTrace.events.first(where: { $0.id == edge.targetEventID }) else { return false }
            return source.functionID.contains("call_slice_target") && target.functionID.contains("call_helper")
        }
        XCTAssertFalse(callControlEdges.isEmpty, "The call site must control-depend on its dynamically entered callee.")
        let callSlice = try DynamicSlicing.backward(events: callTrace.events, edges: callTrace.edges,
            criterionEventID: callTrace.criterionEventID, variable: callTrace.criterionVariable)
        XCTAssertTrue(callSlice.includedEventIDs.contains("input-x0"))
        XCTAssertTrue(callSlice.includedEvents.contains { $0.functionID.contains("call_helper") })

        XCTAssertThrowsError(try GhidraAdapter.traceDynamicSlice(binary, functionName: "call_depth_target",
            inputX0: 1, outputDirectory: scratch.appendingPathComponent("trace-call-depth", isDirectory: true),
            maximumInstructions: 64)) { error in
            XCTAssertTrue(error.localizedDescription.contains("Call depth limit reached"), error.localizedDescription)
        }
    }

    func testExtractsSolvesAndExecutesGhidraRecoveredBranchCondition() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra-to-constraint integration test.")
        }
        let source = Bundle.module.url(forResource: "ConstraintFixture", withExtension: "c", subdirectory: "Fixtures")!
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinConstraintGhidra-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let binary = scratch.appendingPathComponent("ConstraintFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-g", "-o", binary.path, source.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let analysisDirectory = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let result = try GhidraAdapter.analyze(binary, outputDirectory: analysisDirectory)
        let function = try XCTUnwrap(result.functions.first { $0.name == "target" })
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        XCTAssertEqual(registry.route(signalTrigger: "constraint.solve.requested").first?.id, "bounded-constraint-solving")
        guard case .ghidraConstraint(let execution) = try SkillExecutor.execute(.ghidraBranchConstraint(
            function: function, branchIndex: 0, direction: .conditionFalse,
            domains: ["value": 0...63], maximumAssignments: 65_536)) else {
            return XCTFail("Constraint Skill returned an unexpected output type")
        }
        XCTAssertEqual(execution.extracted.functionName, "target")
        XCTAssertEqual(execution.extracted.functionOffset, function.imageRelativeOffset)
        XCTAssertTrue(execution.extracted.sourceCondition.contains("value"))
        XCTAssertTrue(execution.verificationScope.contains("finite input domain"))
        XCTAssertTrue(execution.verificationScope.contains("Z3 SMT-LIB QF_BV"))
        let solution = try XCTUnwrap(execution.solution)
        let input = try XCTUnwrap(solution.inputs["value"])
        let triggered = try ProcessRunner.run(binary.path, [String(input)], timeout: 5)
        XCTAssertEqual(triggered.status, 0, "Input \(input) extracted from Ghidra output must reach the selected target branch")
        let control = try ProcessRunner.run(binary.path, ["8"], timeout: 5)
        XCTAssertEqual(control.status, 1)
    }

    func testZ3SolvesSignedGhidraBranchAndExecutesOwnedTarget() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra/Z3 signed-bitvector integration test.")
        }
        XCTAssertTrue(Z3ConstraintSolver.isAvailable())
        let source = Bundle.module.url(forResource: "ConstraintFixture", withExtension: "c", subdirectory: "Fixtures")!
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("RevoZ3Signed-(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let binary = scratch.appendingPathComponent("ConstraintFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-g", "-o", binary.path, source.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let analysis = try GhidraAdapter.analyze(binary, outputDirectory: scratch.appendingPathComponent("Analysis/Ghidra"))
        let function = try XCTUnwrap(analysis.functions.first { $0.name == "signedTarget" })
        guard case .ghidraConstraint(let execution) = try SkillExecutor.execute(.ghidraSignedBitVectorConstraint(
            function: function, branchIndex: 0, direction: .conditionTrue,
            domains: ["value": -16...16], bitWidth: 32)) else {
            return XCTFail("Signed Ghidra constraint Skill returned an unexpected output type")
        }
        let solution = try XCTUnwrap(execution.solution)
        XCTAssertEqual(solution.solvingMethod, "Z3 SMT-LIB QF_BV")
        XCTAssertEqual(solution.signedness, Z3IntegerSemantics.signedBitVector.rawValue)
        XCTAssertEqual(solution.bitWidth, 32)
        XCTAssertEqual(solution.solverVersion, "5.3.3")
        XCTAssertEqual(solution.querySHA256?.count, 64)
        XCTAssertTrue(Z3ConstraintSolver.validate(solution,
            domains: ["value": .signed(lower: -16, upper: 16)], constraints: [execution.extracted.predicate],
            semantics: .signedBitVector, bitWidth: 32))
        let raw = try XCTUnwrap(solution.inputs["value"])
        let signedInput = Int32(bitPattern: UInt32(truncatingIfNeeded: raw))
        XCTAssertLessThan(signedInput, -3)
        XCTAssertGreaterThanOrEqual(signedInput, -8)
        let triggered = try ProcessRunner.run(binary.path, ["signed", String(signedInput)], timeout: 5)
        XCTAssertEqual(triggered.status, 0, "Z3's signed input must enter the recovered native branch")
        let control = try ProcessRunner.run(binary.path, ["signed", "0"], timeout: 5)
        XCTAssertEqual(control.status, 1)
    }

    func testCorruptedPersistedGhidraArtifactsAreRejectedAndPreserved() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinGhidraCorrupt-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let source = Bundle.module.url(forResource: "ConstraintFixture", withExtension: "c", subdirectory: "Fixtures")!
        let binary = scratch.appendingPathComponent("CorruptFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", "-o", binary.path, source.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let binaryHash = SHA256.hash(data: try Data(contentsOf: binary)).map { String(format: "%02x", $0) }.joined()

        let analysisDir = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: analysisDir, withIntermediateDirectories: true)
        let functionsURL = analysisDir.appendingPathComponent("functions.json")

        // 1. Truncated JSON
        let truncated = Data("{\"schemaVersion\":1,\"program\":\"CorruptFixture\"".utf8)
        try truncated.write(to: functionsURL, options: .atomic)
        XCTAssertThrowsError(try GhidraAdapter.recoverCompletedAnalysis(binary, outputDirectory: analysisDir))
        XCTAssertEqual(try Data(contentsOf: functionsURL), truncated, "Truncated functions.json must be preserved.")

        // 2. Empty file
        try Data().write(to: functionsURL, options: .atomic)
        XCTAssertThrowsError(try GhidraAdapter.recoverCompletedAnalysis(binary, outputDirectory: analysisDir))
        XCTAssertEqual(try Data(contentsOf: functionsURL), Data(), "Empty functions.json must be preserved.")

        // 3. Decompiled function with empty pseudocode
        let emptyPseudocode = GhidraResult(
            schemaVersion: 1, program: "CorruptFixture", languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default", truncated: false,
            functions: [
                GhidraFunction(name: "_main", entryAddress: "0x100000000", imageRelativeOffset: "0x0",
                               signature: "int main()", bodyBytes: 16, thunk: false,
                               decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "")
            ],
            sha256: binaryHash, analysisArchitecture: "arm64", analysisSliceSHA256: binaryHash
        )
        let emptyPseudoBytes = try JSONEncoder.revo.encode(emptyPseudocode)
        try emptyPseudoBytes.write(to: functionsURL, options: .atomic)
        XCTAssertThrowsError(try GhidraAdapter.recoverCompletedAnalysis(binary, outputDirectory: analysisDir))
        XCTAssertEqual(try Data(contentsOf: functionsURL), emptyPseudoBytes)

        // 4. Symlink functions.json must be rejected
        try FileManager.default.removeItem(at: functionsURL)
        let externalTarget = scratch.appendingPathComponent("outside.json")
        try emptyPseudoBytes.write(to: externalTarget, options: .atomic)
        try FileManager.default.createSymbolicLink(at: functionsURL, withDestinationURL: externalTarget)
        XCTAssertThrowsError(try GhidraAdapter.recoverCompletedAnalysis(binary, outputDirectory: analysisDir))
    }

    func testPreCancelledTokenAbortsBeforeLaunchingGhidraAndLeavesCleanDirectory() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinGhidraPreCancel-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let binary = scratch.appendingPathComponent("dummy")
        try Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: binary)
        let analysisDir = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let token = ProcessCancellationToken()
        token.cancel()

        XCTAssertThrowsError(try GhidraAdapter.analyze(binary, outputDirectory: analysisDir, cancellationToken: token)) { err in
            XCTAssertEqual(err as? ProcessRunnerError, .cancelled)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: analysisDir.appendingPathComponent("functions.json").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: analysisDir.appendingPathComponent("ghidra-project").path))
    }

    func testMidFlightGhidraCancellationCleansArtifactsAndAllowsSubsequentRun() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the mid-flight Ghidra cancellation test.")
        }
        let source = Bundle.module.url(forResource: "ConstraintFixture", withExtension: "c", subdirectory: "Fixtures")!
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinGhidraMidCancel-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let binary = scratch.appendingPathComponent("CancelFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", "-g", "-o", binary.path, source.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let analysisDir = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let token = ProcessCancellationToken()
        DispatchQueue.global().asyncAfter(deadline: .now() + 1.2) {
            token.cancel()
        }

        let cancelStart = Date()
        XCTAssertThrowsError(try GhidraAdapter.analyze(binary, outputDirectory: analysisDir, cancellationToken: token)) { err in
            XCTAssertEqual(err as? ProcessRunnerError, .cancelled)
        }
        let cancelElapsed = Date().timeIntervalSince(cancelStart)
        XCTAssertLessThan(cancelElapsed, 10.0, "Mid-flight Ghidra cancellation should terminate promptly.")
        XCTAssertFalse(FileManager.default.fileExists(atPath: analysisDir.appendingPathComponent("functions.json").path),
                       "Cancelled Ghidra run must not leave functions.json behind.")
        XCTAssertFalse(FileManager.default.fileExists(atPath: analysisDir.appendingPathComponent("ghidra-project").path),
                       "Cancelled Ghidra run must clean up ghidra-project.")
        let leftoverStaging = (try? FileManager.default.contentsOfDirectory(atPath: analysisDir.path))?
            .filter { $0.contains(".functions-staging-") } ?? []
        XCTAssertTrue(leftoverStaging.isEmpty, "Cancelled Ghidra run must clean up staging JSON files.")

        // Subsequent fresh run in the same directory must succeed cleanly.
        let runStart = Date()
        let result = try GhidraAdapter.analyze(binary, outputDirectory: analysisDir)
        let runElapsed = Date().timeIntervalSince(runStart)
        XCTAssertGreaterThan(result.functions.count, 0)
        XCTAssertEqual(result.analysisArchitecture, "arm64")
        XCTAssertFalse(FileManager.default.fileExists(atPath: analysisDir.appendingPathComponent("ghidra-project").path),
                       "Completed Ghidra run must clean up temporary ghidra-project directory.")
        XCTAssertLessThan(runElapsed, 60.0, "Fresh ARM64 fixture analysis should complete within 60s (actual: \(String(format: "%.2f", runElapsed))s).")
    }

    func testProcessRunnerTimeoutReapsSigtermIgnoringHungProcess() throws {
        let start = Date()
        XCTAssertThrowsError(
            try ProcessRunner.run("/bin/sh", ["-c", "trap '' TERM; /bin/sleep 30"], timeout: 0.4)
        ) { err in
            XCTAssertEqual(err as? ProcessRunnerError, .timedOut(executable: "/bin/sh"))
        }
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertLessThan(elapsed, 3.0, "SIGTERM-ignoring hung process must be force-killed promptly (actual: \(String(format: "%.2f", elapsed))s).")
    }

    func testGhidraMultiFunctionPerformanceAndCancelLatency() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the Ghidra multi-function performance & cancel latency test.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinGhidraPerf-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        var cSource = "#include <stdint.h>\n#include <stdio.h>\n"
        for i in 0..<40 {
            cSource += """
            __attribute__((noinline))
            uint32_t fn_\(i)(uint32_t x) {
                uint32_t v = x ^ \(0x12340000 + i * 37);
                for (int k = 0; k < 4; k++) { v = (v << 3) ^ (v >> 2) ^ (uint32_t)(k + \(i + 1)); }
                return v;
            }
            """
        }
        cSource += "int main(int argc, char **argv) { uint32_t acc = (uint32_t)argc;\n"
        for i in 0..<40 { cSource += "  acc ^= fn_\(i)(acc + \(i));\n" }
        cSource += "  printf(\"%u\\n\", acc); return 0; }\n"

        let srcURL = scratch.appendingPathComponent("perf_fixture.c")
        try Data(cSource.utf8).write(to: srcURL)
        let binary = scratch.appendingPathComponent("perf_fixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O2", "-o", binary.path, srcURL.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let analysisDir = scratch.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        let token = ProcessCancellationToken()
        let cancelScheduledAt = Date().addingTimeInterval(1.5)
        DispatchQueue.global().asyncAfter(deadline: .now() + 1.5) {
            token.cancel()
        }
        XCTAssertThrowsError(try GhidraAdapter.analyze(binary, outputDirectory: analysisDir, cancellationToken: token)) { err in
            XCTAssertEqual(err as? ProcessRunnerError, .cancelled)
        }
        let cancelLatency = max(0, Date().timeIntervalSince(cancelScheduledAt))
        XCTAssertLessThan(cancelLatency, 3.0, "Ghidra cancel latency must be < 3.0s (actual: \(String(format: "%.3f", cancelLatency))s).")
        XCTAssertFalse(FileManager.default.fileExists(atPath: analysisDir.appendingPathComponent("ghidra-project").path))

        let runStart = Date()
        let result = try GhidraAdapter.analyze(binary, outputDirectory: analysisDir)
        let runElapsed = Date().timeIntervalSince(runStart)
        let decompiledCount = result.functions.filter { $0.decompilationStatus == "decompiled" }.count
        XCTAssertGreaterThanOrEqual(decompiledCount, 40, "Expected at least 40 decompiled functions, got \(decompiledCount).")
        XCTAssertLessThan(runElapsed, 60.0, "40-function ARM64 -O2 Ghidra analysis must finish within 60s (actual: \(String(format: "%.2f", runElapsed))s).")
    }
}
