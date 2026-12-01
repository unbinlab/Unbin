import Foundation
import XCTest
@testable import RevoReverse

final class AnalysisArtifactsTests: XCTestCase {

    private func makeTestFunction(name: String = "verify_token",
                                  entryAddress: String = "0x100003f40",
                                  offset: String = "0x3f40") -> GhidraFunction {
        GhidraFunction(
            name: name,
            entryAddress: entryAddress,
            imageRelativeOffset: offset,
            signature: "int \(name)(int x)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "int \(name)(int x) { if (x == 42) return 1; return 0; }"
        )
    }

    private func makeCEGISArtifact(function: GhidraFunction,
                                   projectID: String = "test-project",
                                   sha: String = "dummy-sha") -> CEGISArtifact {
        let expr = PureFunctionExpression.bitwiseAnd(.input, .constant(1))
        let iter = CEGISIteration(candidate: expr.description,
                                  sampledInputs: [0, 1],
                                  counterexample: nil,
                                  candidateExpression: expr)
        let result = CEGISResult(
            expression: expr,
            domain: -128...127,
            counterexamples: [],
            iterations: [iter],
            exhaustivelyVerifiedInputCount: 256,
            referenceOutputs: [
                CEGISOracleObservation(input: 0, output: 0),
                CEGISOracleObservation(input: 1, output: 1)
            ]
        )
        return CEGISArtifact(
            schemaVersion: 1,
            evidenceID: "cegis-test-1",
            signalID: "sig-cegis-1",
            projectID: projectID,
            binarySHA256: sha,
            sourceGhidraEvidenceID: "ghidra-ev-1",
            function: function,
            argumentPrefix: [],
            domain: -128...127,
            maximumNodes: 10,
            result: result
        )
    }

    private func makeConstraintArtifact(function: GhidraFunction,
                                        projectID: String = "test-project",
                                        sha: String = "dummy-sha") -> ConstraintSolvingArtifact {
        let pred = ConstraintPredicate.equal(.variable("param_1"), .constant(42))
        let extracted = ExtractedBranchConstraint(
            functionName: function.name,
            functionOffset: function.imageRelativeOffset,
            branchIndex: 0,
            direction: .conditionTrue,
            sourceCondition: "param_1 == 42",
            predicate: pred
        )
        let execution = GhidraConstraintExecution(
            extracted: extracted,
            solution: ConstraintSolution(inputs: ["param_1": 42], assignmentsExamined: 1, domainSize: 100),
            verificationScope: "scope-1"
        )
        return ConstraintSolvingArtifact(
            schemaVersion: 1,
            evidenceID: "constraint-test-1",
            projectID: projectID,
            binarySHA256: sha,
            sourceGhidraEvidenceID: "ghidra-ev-1",
            function: function,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: ["param_1": 0...100],
            maximumAssignments: 100,
            execution: execution
        )
    }

    private func makeDynamicSliceArtifact(function: GhidraFunction,
                                          projectID: String = "test-project",
                                          sha: String = "dummy-sha") -> DynamicSliceArtifact {
        let ev1 = DynamicTraceEvent(id: "ev_1", sequence: 1, imageRelativeOffset: function.imageRelativeOffset,
                                    functionID: function.name, reads: ["x0"], writes: ["w0"])
        let ev2 = DynamicTraceEvent(id: "ev_2", sequence: 2, imageRelativeOffset: "0x3f44",
                                    functionID: function.name, reads: ["w0"], writes: ["w1"])
        let edge = DynamicDependencyEdge(sourceEventID: "ev_1", targetEventID: "ev_2", kind: .data, variable: "w0")
        let result = DynamicSliceResult(
            criterionEventID: "ev_2",
            criterionVariable: "w1",
            includedEventIDs: ["ev_1", "ev_2"],
            includedEvents: [ev1, ev2],
            dependencyEdges: [edge],
            dataDependencyCount: 1,
            controlDependencyCount: 0
        )
        return DynamicSliceArtifact(
            schemaVersion: 1,
            projectID: projectID,
            binarySHA256: sha,
            experimentID: "exp-slice-1",
            sourceEvidenceID: "ev-source-1",
            inputEvents: [ev1, ev2],
            inputEdges: [edge],
            criterionEventID: "ev_2",
            criterionVariable: "w1",
            result: result
        )
    }

    private func makeDifferentialArtifact(function: GhidraFunction,
                                          projectID: String = "test-project",
                                          sha: String = "dummy-sha") -> DifferentialExecutionArtifact {
        let result = DifferentialResult(
            experimentID: "exp-diff-1",
            baselineConditionID: "cond_0",
            variantConditionID: "cond_1",
            binarySHA256: sha,
            architecture: "arm64",
            baselineRunIDs: ["run_1"],
            variantRunIDs: ["run_2"],
            baselineStableEvents: [],
            variantStableEvents: [],
            addedStableEvents: [],
            removedStableEvents: [],
            unstableEventKeys: [],
            ignoredNondeterministicEventKeys: [],
            addedFunctions: [function.name],
            removedFunctions: [],
            addedBasicBlocks: ["bb_1"],
            removedBasicBlocks: [],
            changedStateKeys: [],
            repeatCount: 1
        )
        return DifferentialExecutionArtifact(
            schemaVersion: 1,
            projectID: projectID,
            binarySHA256: sha,
            experimentID: "exp-diff-1",
            sourceEvidenceIDsByRunID: [:],
            baseline: [],
            variant: [],
            result: result,
            collectionContext: DifferentialCollectionContext(adapter: .fridaStalker, symbol: function.name)
        )
    }

    func testEmptyAnalysisArtifactsMetrics() {
        let empty = AnalysisArtifacts(
            automata: [],
            differentials: [],
            dynamicSlices: [],
            constraints: [],
            cegis: []
        )
        XCTAssertTrue(empty.isEmpty)
        XCTAssertEqual(empty.totalCount, 0)

        let fn = makeTestFunction()
        XCTAssertTrue(empty.cegis(for: fn).isEmpty)
        XCTAssertTrue(empty.constraints(for: fn).isEmpty)
        XCTAssertTrue(empty.dynamicSlices(for: fn).isEmpty)
        XCTAssertTrue(empty.differentials(for: fn).isEmpty)
        XCTAssertEqual(empty.count(for: fn), 0)
    }

    func testFunctionArtifactMatching() {
        let targetFn = makeTestFunction(name: "auth_check", entryAddress: "0x100005000", offset: "0x5000")
        let otherFn = makeTestFunction(name: "unrelated", entryAddress: "0x100008000", offset: "0x8000")

        let cegisArt = makeCEGISArtifact(function: targetFn)
        let constraintArt = makeConstraintArtifact(function: targetFn)
        let sliceArt = makeDynamicSliceArtifact(function: targetFn)
        let diffArt = makeDifferentialArtifact(function: targetFn)

        let artifacts = AnalysisArtifacts(
            automata: [],
            differentials: [diffArt],
            dynamicSlices: [sliceArt],
            constraints: [constraintArt],
            cegis: [cegisArt]
        )

        XCTAssertFalse(artifacts.isEmpty)
        XCTAssertEqual(artifacts.totalCount, 4)
        XCTAssertEqual(artifacts.count(for: targetFn), 4)
        XCTAssertEqual(artifacts.count(for: otherFn), 0)

        XCTAssertEqual(artifacts.cegis(for: targetFn).count, 1)
        XCTAssertEqual(artifacts.constraints(for: targetFn).count, 1)
        XCTAssertEqual(artifacts.dynamicSlices(for: targetFn).count, 1)
        XCTAssertEqual(artifacts.differentials(for: targetFn).count, 1)

        XCTAssertEqual(artifacts.cegis(for: targetFn).first?.evidenceID, "cegis-test-1")
        XCTAssertEqual(artifacts.constraints(for: targetFn).first?.evidenceID, "constraint-test-1")
    }

    func testFunctionEngineContextFormatting() {
        let targetFn = makeTestFunction(name: "auth_check", entryAddress: "0x100005000", offset: "0x5000")
        let cegisArt = makeCEGISArtifact(function: targetFn)
        let constraintArt = makeConstraintArtifact(function: targetFn)
        let sliceArt = makeDynamicSliceArtifact(function: targetFn)
        let diffArt = makeDifferentialArtifact(function: targetFn)

        let artifacts = AnalysisArtifacts(
            automata: [],
            differentials: [diffArt],
            dynamicSlices: [sliceArt],
            constraints: [constraintArt],
            cegis: [cegisArt]
        )

        // Verify CEGIS context strip data
        let cegis = artifacts.cegis(for: targetFn).first
        XCTAssertNotNil(cegis)
        XCTAssertEqual(cegis?.result.expression.description, "(x & 1)")
        XCTAssertTrue(cegis?.result.sourceLikeFunction.contains("return (x & 1);") == true)

        // Verify SMT constraint context strip data
        let constraint = artifacts.constraints(for: targetFn).first
        XCTAssertNotNil(constraint)
        let satSummary = constraint?.execution.solution?.inputs.first.map { "\($0.key)=\($0.value)" }
        XCTAssertEqual(satSummary, "param_1=42")
        XCTAssertEqual(constraint?.execution.extracted.sourceCondition, "param_1 == 42")

        // Verify Differential context strip data
        let diff = artifacts.differentials(for: targetFn).first
        XCTAssertNotNil(diff)
        XCTAssertEqual(diff?.result.addedBasicBlocks.count, 1)
        XCTAssertEqual(diff?.result.removedBasicBlocks.count, 0)

        // Verify Dynamic Slice context strip data
        let slice = artifacts.dynamicSlices(for: targetFn).first
        XCTAssertNotNil(slice)
        XCTAssertEqual(slice?.result.includedEvents.count, 2)
        XCTAssertEqual(slice?.result.criterionVariable, "w1")
    }

    func testDiskLoadingAndCacheInvalidation() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoAnalysisArtifactsTest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let fn = makeTestFunction(name: "crypto_verify")
        let cegisDir = tempDir.appendingPathComponent("Analysis/CEGIS", isDirectory: true)
        try FileManager.default.createDirectory(at: cegisDir, withIntermediateDirectories: true)

        let cegisArt = makeCEGISArtifact(function: fn)
        let cegisData = try JSONEncoder.revo.encode(cegisArt)
        try cegisData.write(to: cegisDir.appendingPathComponent("artifact-1.json"))

        let loaded = AnalysisArtifacts.load(projectDirectory: tempDir)
        XCTAssertEqual(loaded.cegis.count, 1)
        XCTAssertEqual(loaded.cegis.first?.function.name, "crypto_verify")
        XCTAssertEqual(loaded.constraints.count, 0)
        XCTAssertEqual(loaded.totalCount, 1)

        // Cache testing
        let cached = await AnalysisArtifactsCache.shared.load(projectDirectory: tempDir)
        XCTAssertEqual(cached.cegis.count, 1)
        await AnalysisArtifactsCache.shared.invalidate(projectDirectory: tempDir)
        let reloaded = await AnalysisArtifactsCache.shared.load(projectDirectory: tempDir)
        XCTAssertEqual(reloaded.cegis.count, 1)
        await AnalysisArtifactsCache.shared.clear()
    }

    func testCacheBoundedCapacityAndLRUEviction() async throws {
        let baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoAnalysisArtifactsLRUTest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let dir1 = baseDir.appendingPathComponent("p1", isDirectory: true)
        let dir2 = baseDir.appendingPathComponent("p2", isDirectory: true)
        let dir3 = baseDir.appendingPathComponent("p3", isDirectory: true)
        for dir in [dir1, dir2, dir3] {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }

        let cache = AnalysisArtifactsCache(maxEntries: 2)
        _ = await cache.load(projectDirectory: dir1)
        _ = await cache.load(projectDirectory: dir2)
        var count = await cache.cachedCount
        XCTAssertEqual(count, 2)

        // Touch dir1 so dir2 becomes the least recently used entry.
        _ = await cache.load(projectDirectory: dir1)

        // Loading dir3 must evict dir2 while retaining dir1 and dir3.
        _ = await cache.load(projectDirectory: dir3)
        count = await cache.cachedCount
        XCTAssertEqual(count, 2)

        let hasDir1 = await cache.contains(projectDirectory: dir1)
        let hasDir2 = await cache.contains(projectDirectory: dir2)
        let hasDir3 = await cache.contains(projectDirectory: dir3)
        XCTAssertTrue(hasDir1)
        XCTAssertFalse(hasDir2)
        XCTAssertTrue(hasDir3)

        await cache.invalidate(projectDirectory: dir1)
        count = await cache.cachedCount
        XCTAssertEqual(count, 1)
        await cache.clear()
        count = await cache.cachedCount
        XCTAssertEqual(count, 0)
    }

    func testRecentProjectsResponsiveRowLayoutThreshold() {
        // At 900x600 window width with sidebar open, detail pane is ~660-700pt -> compact row layout.
        XCTAssertTrue(RecentProjectsView.usesCompactRowLayout(availableWidth: 660))
        XCTAssertTrue(RecentProjectsView.usesCompactRowLayout(availableWidth: 720))
        XCTAssertFalse(RecentProjectsView.usesCompactRowLayout(availableWidth: 780))
        XCTAssertFalse(RecentProjectsView.usesCompactRowLayout(availableWidth: 1080))
    }

    func testCEGISAuthorizationRequestInitialization() {
        let fn = makeTestFunction(name: "check_auth_token", entryAddress: "0x100001000", offset: "0x1000")
        let req = CEGISAuthorizationRequest(
            function: fn,
            constraintEvidenceID: "constraint-solve-abcd1234",
            seedValue: 42,
            initialLowerBound: 26,
            initialUpperBound: 58,
            maximumNodes: 5
        )

        XCTAssertEqual(req.function.name, "check_auth_token")
        XCTAssertEqual(req.constraintEvidenceID, "constraint-solve-abcd1234")
        XCTAssertEqual(req.seedValue, 42)
        XCTAssertEqual(req.initialLowerBound, 26)
        XCTAssertEqual(req.initialUpperBound, 58)
        XCTAssertEqual(req.maximumNodes, 5)

        let domain = req.initialLowerBound...req.initialUpperBound
        XCTAssertTrue(domain.contains(req.seedValue!))
        XCTAssertLessThan(domain.count, 256)
    }

    func testCEGISCandidateDomainDerivationForSignedAndUnsigned() {
        let fn = makeTestFunction(name: "branch_func")

        // Signed domain within normal range
        let signedCand = AutomaticConstraintCandidate(
            function: fn,
            branchIndex: 0,
            direction: .conditionTrue,
            domain: .signed(name: "arg1", width: 32, lower: -10, upper: 20)
        )
        let (sLow, sHigh, sSeed): (Int64, Int64, Int64) = {
            switch signedCand.domain {
            case .signed(_, _, let low, let high):
                let span = high.subtractingReportingOverflow(low)
                if !span.overflow && span.partialValue < 256 {
                    return (low, high, (low + high) / 2)
                } else {
                    let clampedLow = max(low, -16)
                    let clampedHigh = min(high, 16)
                    return (clampedLow, clampedHigh, (clampedLow + clampedHigh) / 2)
                }
            case .unsigned:
                return (0, 0, 0)
            }
        }()
        XCTAssertEqual(sLow, -10)
        XCTAssertEqual(sHigh, 20)
        XCTAssertEqual(sSeed, 5)
        XCTAssertTrue((sLow...sHigh).contains(sSeed))
        XCTAssertLessThan((sLow...sHigh).count, 256)

        // Large unsigned domain that needs clamping
        let unsignedCand = AutomaticConstraintCandidate(
            function: fn,
            branchIndex: 1,
            direction: .conditionFalse,
            domain: .unsigned(name: "u_arg", width: 64, lower: 0, upper: 10000)
        )
        let (uLow, uHigh, uSeed): (Int64, Int64, Int64) = {
            switch unsignedCand.domain {
            case .unsigned(_, _, let low, let high):
                let lowI = Int64(min(low, UInt64(Int64.max)))
                let highI = Int64(min(high, UInt64(Int64.max)))
                let span = highI.subtractingReportingOverflow(lowI)
                if !span.overflow && span.partialValue < 256 {
                    return (lowI, highI, (lowI + highI) / 2)
                } else {
                    return (0, 32, 16)
                }
            case .signed:
                return (0, 0, 0)
            }
        }()
        XCTAssertEqual(uLow, 0)
        XCTAssertEqual(uHigh, 32)
        XCTAssertEqual(uSeed, 16)
        XCTAssertTrue((uLow...uHigh).contains(uSeed))
        XCTAssertLessThanOrEqual((uLow...uHigh).count, 33)
    }

    func testNestedSubdirectoryArtifactsLoad() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoNestedArtifactsTest-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let fn = makeTestFunction(name: "nested_target")
        let nestedDiffDir = tempDir
            .appendingPathComponent("Analysis/DifferentialExecution/exp-1/cmp-1", isDirectory: true)
        try FileManager.default.createDirectory(at: nestedDiffDir, withIntermediateDirectories: true)

        let diffArtifact = makeDifferentialArtifact(function: fn)
        let diffData = try JSONEncoder.revo.encode(diffArtifact)
        try diffData.write(to: nestedDiffDir.appendingPathComponent("differential.json"))

        let loaded = AnalysisArtifacts.load(projectDirectory: tempDir)
        XCTAssertEqual(loaded.differentials.count, 1)
        XCTAssertEqual(loaded.differentials(for: fn).count, 1)
    }

    func testCEGISRowRespectsBinarySHA256AndPersistedEvidenceProvenance() throws {
        let fn = makeTestFunction(name: "crypto_verify")
        let cegisArt = makeCEGISArtifact(function: fn)
        let artifacts = AnalysisArtifacts(
            automata: [],
            differentials: [],
            dynamicSlices: [],
            constraints: [],
            cegis: [cegisArt]
        )

        // 1. Mismatched binarySHA256 -> .unresolved (never .verified)
        let now = Date()
        var mismatchedProject = StudyProject(
            id: "proj-mismatch",
            name: "Mismatch",
            originalName: "mismatch",
            sourcePath: "/tmp/mismatch",
            createdAt: now,
            updatedAt: now,
            state: .completed,
            depth: .deep,
            stage: "done",
            stageDetail: "",
            completedStages: [],
            facts: FileFacts(
                name: "mismatch",
                format: "Mach-O",
                platform: "macOS",
                bundleIdentifier: nil,
                architectures: ["arm64"],
                bytes: 1024,
                sha256: "different-sha256",
                executableSHA256: "different-exec-sha256",
                imageUUID: nil,
                entryFileOffset: nil,
                encrypted: false,
                dependencies: [],
                resources: [],
                symbols: [],
                objectiveCClasses: [],
                objectiveCSelectors: [],
                warnings: []
            ),
            evidence: []
        )
        let mismatchRows = WorkbenchFunctionEvidenceBuilder.build(
            for: fn,
            project: mismatchedProject,
            browserData: nil,
            artifacts: artifacts,
            proposals: [],
            annotations: [:]
        )
        XCTAssertEqual(mismatchRows.first(where: { $0.id == "cegis-\(cegisArt.evidenceID)" })?.kind, .unresolved)

        // 2. Matching binarySHA256 without persisted .verified Evidence -> .derived
        var matchingProject = mismatchedProject
        matchingProject.facts?.executableSHA256 = cegisArt.binarySHA256
        let derivedRows = WorkbenchFunctionEvidenceBuilder.build(
            for: fn,
            project: matchingProject,
            browserData: nil,
            artifacts: artifacts,
            proposals: [],
            annotations: [:]
        )
        XCTAssertEqual(derivedRows.first(where: { $0.id == "cegis-\(cegisArt.evidenceID)" })?.kind, .derived)

        // 3. Matching binarySHA256 + persisted .verified Evidence -> .verified
        matchingProject.evidence = [
            Evidence(
                id: cegisArt.evidenceID,
                kind: .verified,
                title: "CEGIS",
                detail: "Verified",
                source: "CEGIS"
            )
        ]
        let verifiedRows = WorkbenchFunctionEvidenceBuilder.build(
            for: fn,
            project: matchingProject,
            browserData: nil,
            artifacts: artifacts,
            proposals: [],
            annotations: [:]
        )
        XCTAssertEqual(verifiedRows.first(where: { $0.id == "cegis-\(cegisArt.evidenceID)" })?.kind, .verified)
    }
}
