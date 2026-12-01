import XCTest
@testable import RevoReverse

final class WorkbenchReviewProposalsTests: XCTestCase {
    private func makeFixture() -> (StudyProject, GhidraResult) {
        let sha = String(repeating: "c", count: 64)
        let originalCode = """
        int FUN_100003f00(int param_1) {
          if (param_1 > 10) {
            return param_1 * 2;
          }
          return param_1 + 1;
        }
        """
        let fn = GhidraFunction(
            name: "FUN_100003f00",
            entryAddress: "0x100003f00",
            imageRelativeOffset: "0x3f00",
            signature: "int FUN_100003f00(int param_1)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: originalCode
        )
        let ghidra = GhidraResult(
            schemaVersion: 2,
            program: "review_fixture",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [fn],
            sha256: sha,
            strings: []
        )
        let project = StudyProject(
            id: "proj-review-fixture",
            name: "review_fixture",
            originalName: "review_fixture",
            sourcePath: "/tmp/review_fixture",
            createdAt: Date(),
            updatedAt: Date(),
            state: .completed,
            depth: .standard,
            stage: "done",
            stageDetail: "completed",
            completedStages: ["static", "ghidra"],
            facts: nil,
            evidence: [
                Evidence(
                    id: "ev-ghidra-001",
                    kind: .derived,
                    title: "Ghidra Decompilation",
                    detail: "Exported FUN_100003f00",
                    source: "ghidra"
                )
            ]
        )
        return (project, ghidra)
    }

    @MainActor
    func testRenameCommentAndPolishDiffAcceptPersistAndUndoPreservingOriginal() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-review-proposals-\(UUID().uuidString)/Projects", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot.deletingLastPathComponent()) }

        let (project, ghidra) = makeFixture()
        let originalSnapshot = try JSONEncoder.revo.encode(ghidra)
        let store = ProjectStore(root: tempRoot)

        // 1. Propose AI rename, comment, and pseudocode polish
        let renameProposal = try WorkbenchReviewService.createProposal(
            project: project,
            ghidraResult: ghidra,
            targetAddress: "0x100003f00",
            kind: .renameFunction,
            proposedValue: "scale_above_threshold",
            rationale: "Doubles values > 10, otherwise increments by 1.",
            modelName: "test-model",
            citedFunctionAddresses: ["0x100003f00"],
            citedEvidenceIDs: ["ev-ghidra-001"],
            store: store
        )
        XCTAssertEqual(renameProposal.status, .pendingReview)
        XCTAssertEqual(renameProposal.evidenceLevel, .inferred)
        XCTAssertEqual(renameProposal.originalValue, "FUN_100003f00")
        XCTAssertTrue(renameProposal.diffLines.contains { $0.kind == .removed && $0.text == "FUN_100003f00" })
        XCTAssertTrue(renameProposal.diffLines.contains { $0.kind == .added && $0.text == "scale_above_threshold" })

        let commentProposal = try WorkbenchReviewService.createProposal(
            project: project,
            ghidraResult: ghidra,
            targetAddress: "0x100003f00",
            kind: .addComment,
            proposedValue: "Threshold check at 10 (observed in cmp w0, #0xa).",
            rationale: "Summarizes branch threshold.",
            modelName: "test-model",
            citedFunctionAddresses: ["0x100003f00"],
            store: store
        )

        let polishedCode = """
        int scale_above_threshold(int value) {
          if (value > 10) {
            return value * 2;
          }
          return value + 1;
        }
        """
        let polishProposal = try WorkbenchReviewService.createProposal(
            project: project,
            ghidraResult: ghidra,
            targetAddress: "0x100003f00",
            kind: .polishPseudocode,
            proposedValue: polishedCode,
            rationale: "Improves parameter readability without altering semantics.",
            modelName: "test-model",
            citedFunctionAddresses: ["0x100003f00"],
            store: store
        )
        XCTAssertTrue(polishProposal.diffLines.contains { $0.kind == .removed && $0.text.contains("param_1") })
        XCTAssertTrue(polishProposal.diffLines.contains { $0.kind == .added && $0.text.contains("value") })

        // 2. Accept rename and polish; reject comment
        let acceptedRename = try WorkbenchReviewService.accept(
            proposalID: renameProposal.id,
            projectID: project.id,
            ghidraResult: ghidra,
            store: store
        )
        XCTAssertEqual(acceptedRename.status, .accepted)

        let rejectedComment = try WorkbenchReviewService.reject(
            proposalID: commentProposal.id,
            projectID: project.id,
            store: store
        )
        XCTAssertEqual(rejectedComment.status, .rejected)

        let acceptedPolish = try WorkbenchReviewService.accept(
            proposalID: polishProposal.id,
            projectID: project.id,
            ghidraResult: ghidra,
            store: store
        )
        XCTAssertEqual(acceptedPolish.status, .accepted)

        // 3. Reopen SQLite store to verify persistence across restart
        let reopenedStore = ProjectStore(root: tempRoot)
        let persistedProposals = try reopenedStore.proposals(forProjectID: project.id, targetAddress: "0x100003f00")
        XCTAssertEqual(persistedProposals.count, 3)

        let persistedAnnotations = try reopenedStore.annotations(forProjectID: project.id)
        XCTAssertEqual(persistedAnnotations.count, 1)
        XCTAssertEqual(persistedAnnotations.first?.customName, "scale_above_threshold")
        XCTAssertEqual(persistedAnnotations.first?.originalName, "FUN_100003f00")
        XCTAssertNil(persistedAnnotations.first?.note) // rejected comment was not applied

        let effectiveAfterAccept = WorkbenchReviewService.effectivePseudocode(
            for: ghidra.functions[0],
            proposals: persistedProposals
        )
        XCTAssertTrue(effectiveAfterAccept.isPolished)
        XCTAssertEqual(effectiveAfterAccept.text, polishedCode)
        XCTAssertEqual(effectiveAfterAccept.originalPseudocode, ghidra.functions[0].pseudocode)

        // 4. Undo both rename and polish and verify original Ghidra state is fully restored
        let revertedRename = try WorkbenchReviewService.undo(
            proposalID: renameProposal.id,
            projectID: project.id,
            ghidraResult: ghidra,
            store: reopenedStore
        )
        XCTAssertEqual(revertedRename.status, .reverted)
        XCTAssertTrue(try reopenedStore.annotations(forProjectID: project.id).isEmpty)

        let revertedPolish = try WorkbenchReviewService.undo(
            proposalID: polishProposal.id,
            projectID: project.id,
            ghidraResult: ghidra,
            store: reopenedStore
        )
        XCTAssertEqual(revertedPolish.status, .reverted)

        let afterUndoProposals = try reopenedStore.proposals(forProjectID: project.id, targetAddress: "0x100003f00")
        let effectiveAfterUndo = WorkbenchReviewService.effectivePseudocode(
            for: ghidra.functions[0],
            proposals: afterUndoProposals
        )
        XCTAssertFalse(effectiveAfterUndo.isPolished)
        XCTAssertEqual(effectiveAfterUndo.text, ghidra.functions[0].pseudocode)

        // 5. Original GhidraResult was never mutated
        let finalSnapshot = try JSONEncoder.revo.encode(ghidra)
        XCTAssertEqual(originalSnapshot, finalSnapshot)
    }

    @MainActor
    func testFailClosedOnUnknownTargetAndFabricatedCitations() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-review-failclosed-\(UUID().uuidString)/Projects", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot.deletingLastPathComponent()) }

        let (project, ghidra) = makeFixture()
        let store = ProjectStore(root: tempRoot)

        XCTAssertThrowsError(try WorkbenchReviewService.createProposal(
            project: project,
            ghidraResult: ghidra,
            targetAddress: "0x1000dead",
            kind: .renameFunction,
            proposedValue: "fake_fn",
            rationale: "Unknown target",
            store: store
        )) { error in
            XCTAssertEqual(error as? WorkbenchReviewError, .unknownTargetAddress("0x1000dead"))
        }

        XCTAssertThrowsError(try WorkbenchReviewService.createProposal(
            project: project,
            ghidraResult: ghidra,
            targetAddress: "0x100003f00",
            kind: .renameFunction,
            proposedValue: "valid_fn",
            rationale: "Cites fabricated address and evidence",
            citedFunctionAddresses: ["0x1000dead"],
            citedEvidenceIDs: ["ev-nonexistent"],
            store: store
        )) { error in
            XCTAssertEqual(
                error as? WorkbenchReviewError,
                .fabricatedCitation(["0x1000dead", "evidence:ev-nonexistent"])
            )
        }

        XCTAssertTrue(try store.proposals(forProjectID: project.id).isEmpty)
    }
}
