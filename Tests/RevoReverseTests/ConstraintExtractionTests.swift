import XCTest
@testable import RevoReverse

final class ConstraintExtractionTests: XCTestCase {
    func testExtractsElsePathFromBooleanAndModuloCondition() throws {
        let function = sampleFunction("""
        int target(int value) {
          if ((value < 8) || (value % 4 != 2)) { return 0; }
          return 42;
        }
        """)
        let extracted = try GhidraConstraintExtractor.extract(from: function, branchIndex: 0, direction: .conditionFalse)
        XCTAssertEqual(extracted.sourceCondition, "(value < 8) || (value % 4 != 2)")
        XCTAssertEqual(extracted.functionOffset, "0x100")

        let solver = try BoundedConstraintSolver()
        let solution = try XCTUnwrap(solver.solve(
            domains: ["value": 0...63], constraints: [extracted.predicate]))
        XCTAssertEqual(solution.inputs["value"], 10)
    }

    func testFailsClosedForUnsupportedDynamicModuloDivisor() throws {
        let function = sampleFunction("int target(int x, int y) { if (x % y == 1) return 1; return 0; }")
        XCTAssertThrowsError(try GhidraConstraintExtractor.extract(
            from: function, branchIndex: 0, direction: .conditionTrue)) {
                XCTAssertEqual($0 as? ConstraintExtractionError, .nonConstantModulo)
            }
    }

    func testExtractsNegativeLiteralAsSignedConstant() throws {
        let function = sampleFunction("int target(int value) { if (value < -3) return 1; return 0; }")
        let extracted = try GhidraConstraintExtractor.extract(from: function, branchIndex: 0, direction: .conditionTrue)
        XCTAssertEqual(extracted.predicate, .lessThan(.variable("value"), .signedConstant(-3)))
    }

    func testReportsMissingBranchInsteadOfInventingConstraint() throws {
        let function = sampleFunction("int target(int x) { return x; }")
        XCTAssertThrowsError(try GhidraConstraintExtractor.extract(
            from: function, branchIndex: 0, direction: .conditionTrue)) {
                XCTAssertEqual($0 as? ConstraintExtractionError, .branchNotFound(0))
            }
    }

    func testBranchPreviewAndVariableNamesMatchExtractedExpression() throws {
        let source = "int target(int value, int mode) { if (value % 4 == mode && value < 12) return 1; if (mode != 0) return 2; return 0; }"
        let branches = try GhidraConstraintExtractor.branchConditions(in: source)
        XCTAssertEqual(branches.count, 2)
        XCTAssertEqual(branches[0], "value % 4 == mode && value < 12")
        let function = sampleFunction(source)
        let extracted = try GhidraConstraintExtractor.extract(from: function,
            branchIndex: 0, direction: .conditionTrue)
        XCTAssertEqual(GhidraConstraintExtractor.variableNames(in: extracted), ["mode", "value"])
    }

    func testExtractsBitwiseAndExpressionWithHexMaskAndSolves() throws {
        let function = sampleFunction("""
        int target(int value) {
            if ((value & 0x0F) == 7) { return 1; }
            return 0;
        }
        """)
        let extracted = try GhidraConstraintExtractor.extract(from: function, branchIndex: 0, direction: .conditionTrue)
        XCTAssertEqual(extracted.sourceCondition, "(value & 0x0F) == 7")
        XCTAssertEqual(extracted.predicate, .equal(.bitAnd(.variable("value"), 15), .constant(7)))

        let solver = try BoundedConstraintSolver()
        let solution = try XCTUnwrap(solver.solve(domains: ["value": 0...255], constraints: [extracted.predicate]))
        let value = try XCTUnwrap(solution.inputs["value"])
        XCTAssertEqual(value & 0x0F, 7)

        if Z3ConstraintSolver.isAvailable() {
            let z3Solution = try XCTUnwrap(Z3ConstraintSolver.solve(
                domains: ["value": .unsigned(lower: 0, upper: 255)],
                constraints: [extracted.predicate],
                semantics: .unsignedBitVector,
                bitWidth: 32))
            XCTAssertEqual(z3Solution.inputs["value"]! & 0x0F, 7)
        }
    }

    func testExtractsArithmeticAdditionAndSolves() throws {
        let function = sampleFunction("""
        int target(int value) {
            if (value + 5 > 100) { return 1; }
            return 0;
        }
        """)
        let extracted = try GhidraConstraintExtractor.extract(from: function, branchIndex: 0, direction: .conditionTrue)
        XCTAssertEqual(extracted.sourceCondition, "value + 5 > 100")
        XCTAssertEqual(extracted.predicate, .greaterThan(.add(.variable("value"), .constant(5)), .constant(100)))

        let solver = try BoundedConstraintSolver()
        let solution = try XCTUnwrap(solver.solve(domains: ["value": 0...200], constraints: [extracted.predicate]))
        let value = try XCTUnwrap(solution.inputs["value"])
        XCTAssertGreaterThan(value + 5, 100)

        if Z3ConstraintSolver.isAvailable() {
            let z3Solution = try XCTUnwrap(Z3ConstraintSolver.solve(
                domains: ["value": .unsigned(lower: 0, upper: 200)],
                constraints: [extracted.predicate],
                semantics: .unsignedBitVector,
                bitWidth: 32))
            XCTAssertGreaterThan(z3Solution.inputs["value"]! + 5, 100)
        }
    }

    func testExtractsMultiplicationAndSubtractionWithParentheses() throws {
        let function = sampleFunction("""
        int target(int value) {
            if ((value - 2) * 3 <= 30) { return 1; }
            return 0;
        }
        """)
        let extracted = try GhidraConstraintExtractor.extract(from: function, branchIndex: 0, direction: .conditionTrue)
        XCTAssertEqual(extracted.sourceCondition, "(value - 2) * 3 <= 30")
        XCTAssertEqual(extracted.predicate, .lessThanOrEqual(
            .multiply(.subtract(.variable("value"), .constant(2)), .constant(3)),
            .constant(30)))

        let solver = try BoundedConstraintSolver()
        let solution = try XCTUnwrap(solver.solve(domains: ["value": 2...50], constraints: [extracted.predicate]))
        let value = try XCTUnwrap(solution.inputs["value"])
        XCTAssertLessThanOrEqual((value - 2) * 3, 30)
    }

    func testExtractsCompoundPredicateWithBitwiseParity() throws {
        let function = sampleFunction("""
        int target(int value) {
            if (value != 0 && (value & 1) == 0) { return 1; }
            return 0;
        }
        """)
        let extracted = try GhidraConstraintExtractor.extract(from: function, branchIndex: 0, direction: .conditionTrue)
        XCTAssertEqual(extracted.sourceCondition, "value != 0 && (value & 1) == 0")
        XCTAssertEqual(extracted.predicate, .all([
            .notEqual(.variable("value"), .constant(0)),
            .equal(.bitAnd(.variable("value"), 1), .constant(0))
        ]))

        let solver = try BoundedConstraintSolver()
        let solution = try XCTUnwrap(solver.solve(domains: ["value": 0...10], constraints: [extracted.predicate]))
        let value = try XCTUnwrap(solution.inputs["value"])
        XCTAssertNotEqual(value, 0)
        XCTAssertEqual(value & 1, 0)
    }

    func testGhidraConstraintExecutionToMermaidAndDelegation() throws {
        let function = sampleFunction("int target(int value) { if (value < 8) return 1; return 0; }")
        let extracted = try GhidraConstraintExtractor.extract(from: function, branchIndex: 0, direction: .conditionTrue)
        let solver = try BoundedConstraintSolver()
        let solution = try XCTUnwrap(solver.solve(domains: ["value": 0...15], constraints: [extracted.predicate]))
        let metadata = ConstraintSolverRunMetadata(method: "z3-smtlib2", version: "4.12.0",
                                                  querySHA256: "query-hash", bitWidth: 32, signedness: "signed")
        let execution = GhidraConstraintExecution(extracted: extracted, solution: solution,
                                                  verificationScope: "finite domain", solverMetadata: metadata)
        let mermaid = execution.toMermaid()
        XCTAssertTrue(mermaid.hasPrefix("flowchart TD"))
        XCTAssertTrue(mermaid.contains("subgraph Branch"))
        XCTAssertTrue(mermaid.contains("函数: target @ 0x100"))
        XCTAssertTrue(mermaid.contains("subgraph Solver"))
        XCTAssertTrue(mermaid.contains("Z3 符号约束求解"))
        XCTAssertTrue(mermaid.contains("✔ 可满足 (SAT)"))
        XCTAssertTrue(mermaid.contains("value ="))

        let artifact = ConstraintSolvingArtifact(
            schemaVersion: 1, evidenceID: "cs-1", projectID: "p1",
            binarySHA256: "sha", sourceGhidraEvidenceID: "gh-1",
            function: function, branchIndex: 0, direction: .conditionTrue,
            domains: ["value": 0...15], maximumAssignments: 100, execution: execution
        )
        XCTAssertEqual(artifact.toMermaid(), mermaid)

        // Test UNSAT path
        let unsatExec = GhidraConstraintExecution(extracted: extracted, solution: nil,
                                                 verificationScope: "finite domain", solverMetadata: metadata)
        XCTAssertTrue(unsatExec.toMermaid().contains("❌ 不可满足 (UNSAT)"))
    }

    func testExtractsBitwiseOrXorShiftsAndCompoundPredicatesAndSolvesBothBackends() throws {
        let function = sampleFunction("""
        int target(unsigned int a, unsigned int b) {
            if (((a ^ 0x5AU) | (b << 2U)) == 0x7EU && ((a >> 4U) & 0x0FU) == 0x02U && (a & b) != 0U) {
                return 1;
            }
            return 0;
        }
        """)
        let extracted = try GhidraConstraintExtractor.extract(from: function, branchIndex: 0, direction: .conditionTrue)
        XCTAssertEqual(GhidraConstraintExtractor.variableNames(in: extracted), ["a", "b"])

        let solver = try BoundedConstraintSolver()
        let bounded = try XCTUnwrap(solver.solve(
            domains: ["a": 0...63, "b": 0...31],
            constraints: [extracted.predicate]))
        let ba = try XCTUnwrap(bounded.inputs["a"])
        let bb = try XCTUnwrap(bounded.inputs["b"])
        XCTAssertEqual(((ba ^ 0x5A) | (bb << 2)), 0x7E)
        XCTAssertEqual(((ba >> 4) & 0x0F), 0x02)
        XCTAssertNotEqual(ba & bb, 0)

        if Z3ConstraintSolver.isAvailable() {
            let z3 = try XCTUnwrap(Z3ConstraintSolver.solve(
                domains: ["a": .unsigned(lower: 0, upper: 63), "b": .unsigned(lower: 0, upper: 31)],
                constraints: [extracted.predicate],
                semantics: .unsignedBitVector,
                bitWidth: 32))
            XCTAssertTrue(Z3ConstraintSolver.validate(
                z3,
                domains: ["a": .unsigned(lower: 0, upper: 63), "b": .unsigned(lower: 0, upper: 31)],
                constraints: [extracted.predicate],
                semantics: .unsignedBitVector,
                bitWidth: 32))
            let za = try XCTUnwrap(z3.inputs["a"])
            let zb = try XCTUnwrap(z3.inputs["b"])
            XCTAssertEqual(((za ^ 0x5A) | (zb << 2)), 0x7E)
            XCTAssertEqual(((za >> 4) & 0x0F), 0x02)
            XCTAssertNotEqual(za & zb, 0)
        }
    }

    func testOperatorPrecedenceForBitwiseAndShiftExpressions() throws {
        // In C: + binds tighter than << / >>, which binds tighter than &, which binds tighter than ^, which binds tighter than |.
        let function = sampleFunction("""
        int target(unsigned int x) {
            if ((x | x ^ 3 & x << 1 + 1) == 7) { return 1; }
            return 0;
        }
        """)
        let extracted = try GhidraConstraintExtractor.extract(from: function, branchIndex: 0, direction: .conditionTrue)
        let x = ConstraintValue.variable("x")
        let expected: ConstraintPredicate = .equal(
            .bitOr(x, .bitXor(x, .bitAnd(.shiftLeft(x, .add(.constant(1), .constant(1))), 3))),
            .constant(7))
        XCTAssertEqual(extracted.predicate, expected)
    }

    @MainActor
    func testRealARM64GhidraBitwiseShiftCompoundConstraintsSATUNSATAndZIPRecomputation() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run real Ghidra bitwise constraint solving acceptance.")
        }
        guard Z3ConstraintSolver.isAvailable() else {
            throw XCTSkip("Z3 is not installed.")
        }

        let workDir = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
            .appendingPathComponent("RevoReverse-BitwiseConstraints-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workDir) }

        let sourceURL = workDir.appendingPathComponent("bitwise_gate.c")
        let binaryURL = workDir.appendingPathComponent("bitwise_gate")
        let cSource = """
        #include <stdint.h>
        __attribute__((noinline))
        int check_bitwise_gate(uint32_t x) {
            if (((x ^ 0x5Au) | (x << 1u)) == 0x7Eu && ((x >> 2u) & 0x0Fu) == 0x09u) {
                return 1;
            }
            return 0;
        }
        int main(int argc, char **argv) {
            return check_bitwise_gate((uint32_t)argc);
        }
        """
        try Data(cSource.utf8).write(to: sourceURL)
        let compile = try ProcessRunner.run("/usr/bin/clang", [
            "-arch", "arm64", "-O0", "-fno-inline", sourceURL.path, "-o", binaryURL.path
        ], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let storeRoot = workDir.appendingPathComponent("Store", isDirectory: true)
        let store = ProjectStore(root: storeRoot)
        let coordinator = ResearchCoordinator(store: store)
        coordinator.importFile(binaryURL, depth: .standard)
        let projectID = try XCTUnwrap(coordinator.selectedID, "Expected imported project")

        func waitUntilIdle(timeoutSeconds: TimeInterval = 120) async throws {
            let deadline = Date().addingTimeInterval(timeoutSeconds)
            while coordinator.isImporting || coordinator.isRunningWorker(for: projectID) {
                if Date() > deadline {
                    XCTFail("Timed out waiting for ResearchCoordinator worker")
                    return
                }
                try await Task.sleep(nanoseconds: 100_000_000)
            }
        }

        try await waitUntilIdle()
        if let proj = coordinator.projects.first(where: { $0.id == projectID }), proj.state == .queued {
            coordinator.startSelected()
            try await waitUntilIdle()
        }
        let completed = try XCTUnwrap(coordinator.projects.first(where: { $0.id == projectID }))
        XCTAssertEqual(completed.state, .completed, completed.error ?? completed.stageDetail)

        let projectDirectory = storeRoot.appendingPathComponent(projectID, isDirectory: true)
        let ghidraURL = projectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
        let analysis = try JSONDecoder.revo.decode(GhidraResult.self, from: Data(contentsOf: ghidraURL))
        let targetFn = try XCTUnwrap(analysis.functions.first { $0.name.contains("check_bitwise_gate") })
        let extracted = try GhidraConstraintExtractor.extract(from: targetFn, branchIndex: 0, direction: .conditionTrue)
        let varNames = GhidraConstraintExtractor.variableNames(in: extracted)
        XCTAssertEqual(varNames.count, 1, "Expected single parameter in \(extracted.sourceCondition)")
        let paramName = varNames[0]

        // SAT domain: x = 0x24 (36) satisfies ((36 ^ 0x5A) | (36 << 1)) == (0x7E | 0x48) == 0x7E and ((36 >> 2) & 0xF) == 9.
        let satEvidence = try coordinator.dispatchConstraintSolving(
            projectID: projectID,
            functionOffset: targetFn.imageRelativeOffset,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: [paramName: 0...127],
            bitWidth: 32)
        XCTAssertEqual(satEvidence.kind, .derived)
        XCTAssertFalse(satEvidence.detail.contains("当前有限域内没有找到解"), satEvidence.detail)

        // UNSAT domain: 0...15 cannot satisfy ((x >> 2) & 0xF) == 9.
        let unsatEvidence = try coordinator.dispatchConstraintSolving(
            projectID: projectID,
            functionOffset: targetFn.imageRelativeOffset,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: [paramName: 0...15],
            bitWidth: 32)
        XCTAssertEqual(unsatEvidence.kind, .derived)
        XCTAssertTrue(unsatEvidence.detail.contains("当前有限域内没有找到解"), unsatEvidence.detail)

        let savedProject = try XCTUnwrap(try store.all().first { $0.id == projectID })
        let archiveURL = projectDirectory.appendingPathComponent("bitwise-constraints.zip")
        guard case .zipArchive = try SkillExecutor.execute(.zipPackaging(
            ZipPackagingRequest(project: savedProject, projectDirectory: projectDirectory, outputURL: archiveURL))) else {
            return XCTFail("ZIP Skill returned unexpected result")
        }
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", archiveURL.path])
        XCTAssertEqual(listing.status, 0, listing.stderr)
        let entries = listing.stdout.split(whereSeparator: \.isNewline).filter {
            $0.hasPrefix("export/causal-analysis/path-constraints/") && $0.hasSuffix(".json")
        }
        XCTAssertEqual(entries.count, 2)
        let exportedArtifacts = try entries.map { entry -> ConstraintSolvingArtifact in
            let exported = try ProcessRunner.run("/usr/bin/unzip", ["-p", archiveURL.path, String(entry)])
            XCTAssertEqual(exported.status, 0, exported.stderr)
            return try JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: Data(exported.stdout.utf8))
        }
        let satArtifact = try XCTUnwrap(exportedArtifacts.first { $0.execution.solution != nil })
        let unsatArtifact = try XCTUnwrap(exportedArtifacts.first { $0.execution.solution == nil })
        let solvedX = try XCTUnwrap(satArtifact.execution.solution?.inputs[paramName])
        XCTAssertEqual(((solvedX ^ 0x5A) | (solvedX << 1)), 0x7E)
        XCTAssertEqual(((solvedX >> 2) & 0x0F), 0x09)
        XCTAssertEqual(unsatArtifact.domains[paramName], 0...15)

        // Simulate app restart: reopen SQLite ProjectStore and ResearchCoordinator from disk.
        let restartedStore = ProjectStore(root: storeRoot)
        let restartedCoordinator = ResearchCoordinator(store: restartedStore)
        let reloadedProject = try XCTUnwrap(restartedCoordinator.projects.first { $0.id == projectID })
        let reloadedSAT = try XCTUnwrap(reloadedProject.evidence.first { $0.id == satEvidence.id })
        let reloadedUNSAT = try XCTUnwrap(reloadedProject.evidence.first { $0.id == unsatEvidence.id })
        XCTAssertEqual(reloadedSAT.detail, satEvidence.detail)
        XCTAssertEqual(reloadedSAT.source, satEvidence.source)
        XCTAssertEqual(reloadedSAT.provenance, satEvidence.provenance)
        XCTAssertEqual(reloadedUNSAT.detail, unsatEvidence.detail)
        XCTAssertEqual(reloadedUNSAT.source, unsatEvidence.source)
        XCTAssertEqual(reloadedUNSAT.provenance, unsatEvidence.provenance)

        // Verify idempotent re-dispatch after SQLite restart returns identical evidence without duplicating rows.
        let evidenceCountBeforeRedispatch = reloadedProject.evidence.count
        let replayedSAT = try restartedCoordinator.dispatchConstraintSolving(
            projectID: projectID,
            functionOffset: targetFn.imageRelativeOffset,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: [paramName: 0...127],
            bitWidth: 32)
        let replayedUNSAT = try restartedCoordinator.dispatchConstraintSolving(
            projectID: projectID,
            functionOffset: targetFn.imageRelativeOffset,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: [paramName: 0...15],
            bitWidth: 32)
        XCTAssertEqual(replayedSAT.id, satEvidence.id)
        XCTAssertEqual(replayedSAT.detail, satEvidence.detail)
        XCTAssertEqual(replayedUNSAT.id, unsatEvidence.id)
        XCTAssertEqual(replayedUNSAT.detail, unsatEvidence.detail)
        let afterRedispatch = try XCTUnwrap(restartedCoordinator.projects.first { $0.id == projectID })
        XCTAssertEqual(afterRedispatch.evidence.count, evidenceCountBeforeRedispatch)

        // Verify tampering with the persisted ConstraintSolvingArtifact on disk is rejected fail-closed.
        let constraintDir = projectDirectory.appendingPathComponent("Analysis/ConstraintSolving", isDirectory: true)
        let artifactFiles = try FileManager.default.contentsOfDirectory(at: constraintDir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "json" }
        XCTAssertEqual(artifactFiles.count, 2)
        let targetArtifactURL = try XCTUnwrap(artifactFiles.first { url in
            guard let data = try? Data(contentsOf: url),
                  let decoded = try? JSONDecoder.revo.decode(ConstraintSolvingArtifact.self, from: data) else { return false }
            return decoded.evidenceID == satEvidence.id
        })
        var tamperedData = try Data(contentsOf: targetArtifactURL)
        tamperedData.append(Data(" ".utf8))
        try tamperedData.write(to: targetArtifactURL, options: .atomic)
        XCTAssertThrowsError(try restartedCoordinator.dispatchConstraintSolving(
            projectID: projectID,
            functionOffset: targetFn.imageRelativeOffset,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: [paramName: 0...127],
            bitWidth: 32), "Tampered constraint artifact must be rejected fail-closed after SQLite restart")
    }

    /// Differential regression for SQLite cancel -> restart recovery -> resume -> Ghidra-Z3 solving.
    /// Note: this synthetic ARM64 fixture validates cancel/recovery and solver/extractor consistency only;
    /// it does NOT constitute arbitrary third-party IPA behavioral equivalence.
    @MainActor
    func testSQLiteCancelRecoveryAndResumedGhidraZ3SignedBoundarySolving() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run real Ghidra SQLite cancel/recovery regression.")
        }
        guard Z3ConstraintSolver.isAvailable() else {
            throw XCTSkip("Z3 is not installed.")
        }

        let workDir = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
            .appendingPathComponent("RevoReverse-SQLiteCancelRecovery-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workDir) }

        let sourceURL = workDir.appendingPathComponent("signed_wrap.c")
        let binaryURL = workDir.appendingPathComponent("signed_wrap")
        let cSource = """
        #include <stdint.h>
        __attribute__((noinline))
        int check_signed_boundary(int32_t x) {
            if ((x + 10) < 0 && (x % 3) == -1) {
                return 1;
            }
            return 0;
        }
        int main(int argc, char **argv) {
            return check_signed_boundary((int32_t)argc);
        }
        """
        try Data(cSource.utf8).write(to: sourceURL)
        let compile = try ProcessRunner.run("/usr/bin/clang", [
            "-arch", "arm64", "-O0", "-fno-inline", sourceURL.path, "-o", binaryURL.path
        ], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let storeRoot = workDir.appendingPathComponent("Store", isDirectory: true)
        let store1 = ProjectStore(root: storeRoot)
        let coordinator1 = ResearchCoordinator(store: store1)
        coordinator1.importFile(binaryURL, depth: .standard)
        let projectID = try XCTUnwrap(coordinator1.selectedID, "Expected imported project")

        // Cancel mid-flight and wait for worker to stop and persist `.cancelled` to SQLite.
        coordinator1.cancel(projectID: projectID)
        let cancelDeadline = Date().addingTimeInterval(60)
        while coordinator1.isImporting || coordinator1.isRunningWorker(for: projectID) {
            if Date() > cancelDeadline {
                XCTFail("Timed out waiting for cancelled worker to settle")
                return
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        let cancelledProject = try XCTUnwrap(coordinator1.projects.first { $0.id == projectID })
        XCTAssertTrue([.cancelled, .completed].contains(cancelledProject.state),
                      "Expected cancelled (or already completed) state, got \(cancelledProject.state)")

        // Reopen SQLite from disk (simulating app restart after cancel).
        let store2 = ProjectStore(root: storeRoot)
        let coordinator2 = ResearchCoordinator(store: store2)
        let recovered = try XCTUnwrap(coordinator2.projects.first { $0.id == projectID })
        XCTAssertEqual(recovered.state, cancelledProject.state)

        // Cancelled state is terminal: resume must fail-closed and leave SQLite state untouched.
        if recovered.state == .cancelled {
            coordinator2.selectedID = projectID
            coordinator2.startSelected()
            XCTAssertFalse(coordinator2.isRunningWorker(for: projectID))
            XCTAssertEqual(coordinator2.projects.first { $0.id == projectID }?.state, .cancelled)
        }

        // Re-import the same binary on the recovered coordinator to verify clean fresh analysis after cancel.
        coordinator2.importFile(binaryURL, depth: .standard)
        let freshProjectID = try XCTUnwrap(coordinator2.selectedID, "Expected fresh imported project")
        XCTAssertNotEqual(freshProjectID, projectID)
        let deadline = Date().addingTimeInterval(120)
        while coordinator2.isImporting || coordinator2.isRunningWorker(for: freshProjectID) {
            if Date() > deadline {
                XCTFail("Timed out waiting for fresh worker after cancel recovery")
                return
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        if let queued = coordinator2.projects.first(where: { $0.id == freshProjectID }), queued.state == .queued {
            coordinator2.startSelected()
            while coordinator2.isRunningWorker(for: freshProjectID) {
                if Date() > deadline {
                    XCTFail("Timed out waiting for started fresh worker")
                    return
                }
                try await Task.sleep(nanoseconds: 100_000_000)
            }
        }
        let completed = try XCTUnwrap(coordinator2.projects.first { $0.id == freshProjectID })
        XCTAssertEqual(completed.state, .completed, completed.error ?? completed.stageDetail)

        let projectDirectory = storeRoot.appendingPathComponent(freshProjectID, isDirectory: true)
        let ghidraURL = projectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
        let analysis = try JSONDecoder.revo.decode(GhidraResult.self, from: Data(contentsOf: ghidraURL))
        let targetFn = try XCTUnwrap(analysis.functions.first { $0.name.contains("check_signed_boundary") })
        let extracted = try GhidraConstraintExtractor.extract(from: targetFn, branchIndex: 0, direction: .conditionTrue)
        let varNames = GhidraConstraintExtractor.variableNames(in: extracted)
        XCTAssertEqual(varNames.count, 1)
        let paramName = varNames[0]

        let signedEvidence = try coordinator2.dispatchSignedConstraintSolving(
            projectID: freshProjectID,
            functionOffset: targetFn.imageRelativeOffset,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: [paramName: -50...50],
            bitWidth: 32)
        XCTAssertEqual(signedEvidence.kind, .derived)
        XCTAssertFalse(signedEvidence.detail.contains("当前有限域内没有找到解"), signedEvidence.detail)

        // Verify both cancelled project and fresh solved evidence survive another SQLite reopen.
        let store3 = ProjectStore(root: storeRoot)
        let allReloaded = try store3.all()
        XCTAssertEqual(allReloaded.first { $0.id == projectID }?.state, cancelledProject.state)
        let reloadedFresh = try XCTUnwrap(allReloaded.first { $0.id == freshProjectID })
        XCTAssertTrue(reloadedFresh.evidence.contains { $0.id == signedEvidence.id })
    }

    private func sampleFunction(_ pseudocode: String) -> GhidraFunction {
        GhidraFunction(name: "target", entryAddress: "10000100", imageRelativeOffset: "0x100",
            signature: "int target(int value)", bodyBytes: 64, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [], pseudocode: pseudocode)
    }
}
