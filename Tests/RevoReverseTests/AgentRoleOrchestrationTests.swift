import XCTest
@testable import RevoReverse

final class AgentRoleOrchestrationTests: XCTestCase {
    private let targetSHA = String(repeating: "a", count: 64)

    func testLeastPrivilegeRolesBlockUnauthorizedToolCalls() throws {
        let writeGrant = AgentPermissionGrant(
            grantID: "grant-write",
            sideEffectClass: .workspaceWrite,
            scope: .sessionOnly,
            targetSHA256: targetSHA,
            grantedAtISO8601: "2026-11-28T00:00:00Z",
            revoked: false
        )
        let buildGrant = AgentPermissionGrant(
            grantID: "grant-build",
            sideEffectClass: .controlledBuild,
            scope: .sessionOnly,
            targetSHA256: targetSHA,
            grantedAtISO8601: "2026-11-28T00:00:00Z",
            revoked: false
        )
        let remoteGrant = AgentPermissionGrant(
            grantID: "grant-remote",
            sideEffectClass: .remoteModelCall,
            scope: .sessionOnly,
            targetSHA256: targetSHA,
            grantedAtISO8601: "2026-11-28T00:00:00Z",
            revoked: false
        )

        // Analyst & Reviewer: read-only allowed without grants, writes/builds/remote blocked even with grants
        XCTAssertNoThrow(try AgentRolePolicyEvaluator.authorize(
            role: .analyst,
            action: .inspectStaticFacts,
            targetSHA256: targetSHA,
            grants: []
        ))
        XCTAssertThrowsError(try AgentRolePolicyEvaluator.authorize(
            role: .analyst,
            action: .writeCandidateNote(relativePath: "notes.md", content: "hi"),
            targetSHA256: targetSHA,
            grants: [writeGrant]
        )) { error in
            XCTAssertEqual(
                error as? AgentRoleOrchestrationError,
                .toolNotPermittedForRole(role: .analyst, toolName: "source.write_candidate_note")
            )
        }
        XCTAssertThrowsError(try AgentRolePolicyEvaluator.authorize(
            role: .reviewer,
            action: .runControlledSyntaxCheck(relativeSourcePath: "src/main.c"),
            targetSHA256: targetSHA,
            grants: [buildGrant]
        )) { error in
            XCTAssertEqual(
                error as? AgentRoleOrchestrationError,
                .toolNotPermittedForRole(role: .reviewer, toolName: "build.run_controlled_syntax_check")
            )
        }

        // Reconstructor: write requires scoped grant; remote review is forbidden
        XCTAssertThrowsError(try AgentRolePolicyEvaluator.authorize(
            role: .reconstructor,
            action: .writeCandidateNote(relativePath: "src/core.c", content: "int f(void){return 1;}"),
            targetSHA256: targetSHA,
            grants: []
        )) { error in
            guard case .missingScopedGrant(.reconstructor, "source.write_candidate_note", _) = error as? AgentRoleOrchestrationError else {
                return XCTFail("Expected missingScopedGrant, got \(error)")
            }
        }
        XCTAssertNoThrow(try AgentRolePolicyEvaluator.authorize(
            role: .reconstructor,
            action: .writeCandidateNote(relativePath: "src/core.c", content: "int f(void){return 1;}"),
            targetSHA256: targetSHA,
            grants: [writeGrant]
        ))
        XCTAssertThrowsError(try AgentRolePolicyEvaluator.authorize(
            role: .reconstructor,
            action: .requestRemoteReview(promptSummary: "check"),
            targetSHA256: targetSHA,
            grants: [remoteGrant]
        ))

        // Verifier: controlled build requires grant, cannot write reconstructor candidate notes
        XCTAssertNoThrow(try AgentRolePolicyEvaluator.authorize(
            role: .verifier,
            action: .runControlledSyntaxCheck(relativeSourcePath: "src/core.c"),
            targetSHA256: targetSHA,
            grants: [buildGrant]
        ))
        XCTAssertThrowsError(try AgentRolePolicyEvaluator.authorize(
            role: .verifier,
            action: .writeCandidateNote(relativePath: "src/core.c", content: "mutate"),
            targetSHA256: targetSHA,
            grants: [writeGrant]
        ))
    }

    func testFileOwnershipAndIsolatedWorkspacesPreventParallelSameFileWrites() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-role-ownership-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let coordinator = AgentRoleWorkflowCoordinator(baseDirectory: tmp)
        try coordinator.workspaceManager.createWorkspace(workerID: "rec-1", role: .reconstructor)
        try coordinator.workspaceManager.createWorkspace(workerID: "rec-2", role: .reconstructor)

        // Read-only role cannot claim ownership
        XCTAssertThrowsError(try coordinator.ownershipRegistry.claimOwnership(
            relativePath: "src/core.c",
            role: .reviewer,
            workerID: "rev-1"
        )) { error in
            XCTAssertEqual(error as? AgentRoleOrchestrationError, .roleCannotWriteWorkspace(.reviewer))
        }

        // Path traversal is rejected
        XCTAssertThrowsError(try coordinator.ownershipRegistry.claimOwnership(
            relativePath: "../escape.c",
            role: .reconstructor,
            workerID: "rec-1"
        )) { error in
            XCTAssertEqual(error as? AgentRoleOrchestrationError, .invalidRelativePath("../escape.c"))
        }

        // rec-1 claims src/core.c; rec-2 attempting parallel claim or write fails closed
        _ = try coordinator.ownershipRegistry.claimOwnership(
            relativePath: "src/core.c",
            role: .reconstructor,
            workerID: "rec-1"
        )
        XCTAssertThrowsError(try coordinator.ownershipRegistry.claimOwnership(
            relativePath: "src/core.c",
            role: .reconstructor,
            workerID: "rec-2"
        )) { error in
            XCTAssertEqual(
                error as? AgentRoleOrchestrationError,
                .fileAlreadyOwned(relativePath: "src/core.c", currentOwnerWorkerID: "rec-1", currentOwnerRole: .reconstructor)
            )
        }
        XCTAssertThrowsError(try coordinator.workspaceManager.writeOwnedFile(
            workerID: "rec-2",
            role: .reconstructor,
            relativePath: "src/core.c",
            data: Data("conflict".utf8)
        ))

        // rec-1 writes inside its isolated workspace without touching destination root
        let digest = try coordinator.workspaceManager.writeOwnedFile(
            workerID: "rec-1",
            role: .reconstructor,
            relativePath: "src/core.c",
            data: Data("int recovered(void) { return 42; }\n".utf8)
        )
        XCTAssertEqual(digest.count, 64)
        XCTAssertFalse(FileManager.default.fileExists(atPath: tmp.appendingPathComponent("src/core.c").path))
    }

    func testHandoffReviewSpinAndDeadlockDetection() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-role-handoff-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let coordinator = AgentRoleWorkflowCoordinator(
            baseDirectory: tmp,
            maxReviewRoundsWithoutProgress: 2
        )

        // Invalid transition: analyst -> verifier directly is rejected
        XCTAssertThrowsError(try coordinator.recordHandoff(
            fromRole: .analyst,
            fromWorkerID: "an-1",
            toRole: .verifier,
            toWorkerID: "ver-1",
            artifactDigestSHA256: "digest-1",
            summary: "skip reconstructor"
        ))

        // Review spin: 2 reviews of identical digest allowed, 3rd blocked
        _ = try coordinator.recordHandoff(
            fromRole: .reconstructor,
            fromWorkerID: "rec-1",
            toRole: .reviewer,
            toWorkerID: "rev-1",
            artifactDigestSHA256: "digest-same",
            summary: "round 1"
        )
        _ = try coordinator.recordHandoff(
            fromRole: .reconstructor,
            fromWorkerID: "rec-1",
            toRole: .reviewer,
            toWorkerID: "rev-1",
            artifactDigestSHA256: "digest-same",
            summary: "round 2"
        )
        XCTAssertThrowsError(try coordinator.recordHandoff(
            fromRole: .reconstructor,
            fromWorkerID: "rec-1",
            toRole: .reviewer,
            toWorkerID: "rev-1",
            artifactDigestSHA256: "digest-same",
            summary: "round 3 spin"
        )) { error in
            XCTAssertEqual(
                error as? AgentRoleOrchestrationError,
                .reviewSpinDetected(artifactDigest: "digest-same", consecutiveRounds: 3)
            )
        }

        // Deadlock detection: A -> B -> C -> A cycle is rejected immediately
        try coordinator.registerWait(waitingWorkerID: "worker-A", blockingWorkerID: "worker-B")
        try coordinator.registerWait(waitingWorkerID: "worker-B", blockingWorkerID: "worker-C")
        XCTAssertThrowsError(try coordinator.registerWait(
            waitingWorkerID: "worker-C",
            blockingWorkerID: "worker-A"
        )) { error in
            guard case .deadlockDetected(let cycle) = error as? AgentRoleOrchestrationError else {
                return XCTFail("Expected deadlockDetected, got \(error)")
            }
            XCTAssertTrue(cycle.contains("worker-A"))
            XCTAssertTrue(cycle.contains("worker-B"))
            XCTAssertTrue(cycle.contains("worker-C"))
        }
    }

    func testDuplicateExecutionGuardAndConflictCheckedWorkspaceMerge() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-role-merge-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let destination = tmp.appendingPathComponent("MergedTarget", isDirectory: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)

        let coordinator = AgentRoleWorkflowCoordinator(baseDirectory: tmp)

        // Duplicate execution blocked for identical state, allowed when state digest advances
        let fp1 = try coordinator.guardUniqueExecution(
            role: .verifier,
            toolName: "diff.run_bounded_differential",
            argumentsSummary: "case=overflow",
            inputStateDigestSHA256: "state-v1"
        )
        XCTAssertThrowsError(try coordinator.guardUniqueExecution(
            role: .verifier,
            toolName: "diff.run_bounded_differential",
            argumentsSummary: "case=overflow",
            inputStateDigestSHA256: "state-v1"
        )) { error in
            XCTAssertEqual(error as? AgentRoleOrchestrationError, .duplicateExecutionBlocked(fingerprint: fp1))
        }
        XCTAssertNoThrow(try coordinator.guardUniqueExecution(
            role: .verifier,
            toolName: "diff.run_bounded_differential",
            argumentsSummary: "case=overflow",
            inputStateDigestSHA256: "state-v2"
        ))

        // Workspace merge requires approval, checks base digest conflict, then merges atomically & releases lease
        try coordinator.workspaceManager.createWorkspace(workerID: "rec-1", role: .reconstructor)
        _ = try coordinator.ownershipRegistry.claimOwnership(
            relativePath: "src/module.c",
            role: .reconstructor,
            workerID: "rec-1"
        )
        _ = try coordinator.workspaceManager.writeOwnedFile(
            workerID: "rec-1",
            role: .reconstructor,
            relativePath: "src/module.c",
            data: Data("int v2(void) { return 2; }\n".utf8)
        )

        XCTAssertThrowsError(try coordinator.mergeWorkspace(
            workerID: "rec-1",
            destinationRoot: destination,
            expectedBaseDigests: ["src/module.c": nil],
            requireApproval: true
        )) { error in
            XCTAssertEqual(error as? AgentRoleOrchestrationError, .verificationRequiredBeforeMerge(workerID: "rec-1"))
        }

        try coordinator.recordApproval(forWorkerID: "rec-1", byRole: .verifier)

        // Conflict when destination changed unexpectedly
        let existingURL = destination.appendingPathComponent("src/module.c")
        try FileManager.default.createDirectory(at: existingURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("unexpected".utf8).write(to: existingURL)
        XCTAssertThrowsError(try coordinator.mergeWorkspace(
            workerID: "rec-1",
            destinationRoot: destination,
            expectedBaseDigests: ["src/module.c": nil],
            requireApproval: true
        )) { error in
            guard case .mergeConflict("src/module.c", nil, .some(_)) = error as? AgentRoleOrchestrationError else {
                return XCTFail("Expected mergeConflict, got \(error)")
            }
        }

        // Remove unexpected file and merge cleanly
        try FileManager.default.removeItem(at: existingURL)
        let receipt = try coordinator.mergeWorkspace(
            workerID: "rec-1",
            destinationRoot: destination,
            expectedBaseDigests: ["src/module.c": nil],
            requireApproval: true
        )
        XCTAssertEqual(receipt.workerID, "rec-1")
        XCTAssertNotNil(receipt.mergedFiles["src/module.c"])
        XCTAssertTrue(coordinator.ownershipRegistry.activeLeases().isEmpty)
        XCTAssertEqual(try String(contentsOf: existingURL, encoding: .utf8), "int v2(void) { return 2; }\n")
    }
}
