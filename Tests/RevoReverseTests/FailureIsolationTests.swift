import XCTest
import CryptoKit
@testable import RevoReverse

final class FailureIsolationTests: XCTestCase {
    @MainActor
    func testCorruptedRecoveredReportAndTamperedZIPFailClosedWithActionableErrors() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinFailureIsolation-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = ProjectStore(root: root)
        let projectID = UUID().uuidString
        let projectDir = root.appendingPathComponent("Proj-\(projectID)", isDirectory: true)
        let analysisDir = projectDir.appendingPathComponent("Analysis", isDirectory: true)
        let recoveredDir = analysisDir.appendingPathComponent("RecoveredProject", isDirectory: true)
        try FileManager.default.createDirectory(at: recoveredDir, withIntermediateDirectories: true)

        let sourceURL = projectDir.appendingPathComponent("sample.bin")
        try Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: sourceURL)

        let now = Date()
        let project = StudyProject(
            id: projectID,
            name: "IsolationSample",
            originalName: "sample.bin",
            sourcePath: sourceURL.path,
            createdAt: now,
            updatedAt: now,
            state: .completed,
            depth: .quick,
            stage: "分析完成",
            stageDetail: "完成",
            completedStages: ["检查文件结构"],
            evidence: []
        )
        try store.save(project)

        let coordinator = ResearchCoordinator(store: store)

        // Case A: RecoveredProject directory exists without reconstruction.json -> actionable .failed
        if case .failed(let message) = coordinator.inspectRecoveredProjectReport(projectID: projectID) {
            XCTAssertTrue(message.contains("reconstruction.json"), "Expected actionable missing-report message, got: \(message)")
        } else {
            XCTFail("Expected .failed when RecoveredProject exists without reconstruction.json")
        }
        XCTAssertNil(coordinator.loadRecoveredProjectReport(projectID: projectID))

        // Case B: Corrupted reconstruction.json -> actionable .failed
        let reportURL = recoveredDir.appendingPathComponent("reconstruction.json")
        try Data("{corrupted json".utf8).write(to: reportURL)
        if case .failed(let message) = coordinator.inspectRecoveredProjectReport(projectID: projectID) {
            XCTAssertTrue(message.contains("已损坏"), "Expected corrupted-report message, got: \(message)")
        } else {
            XCTFail("Expected .failed for corrupted reconstruction.json")
        }

        // Case C: Valid reconstruction.json + valid provenance receipt + tampered ZIP -> zipURL blocked (nil) with warning
        let report = ReconstructionBuildReport(
            projectName: "IsolationSample",
            sourceBinarySHA256: String(repeating: "b", count: 64),
            status: .buildVerified,
            buildSucceeded: true,
            buildCommand: "make",
            repairAttempts: [],
            recoveredFunctionCount: 1,
            skippedFunctionCount: 0,
            behaviorCases: [],
            generatedAt: now,
            notes: []
        )
        let reportData = try JSONEncoder.revo.encode(report)
        try reportData.write(to: reportURL)
        let reportSHA = SHA256.hash(data: reportData).map { String(format: "%02x", $0) }.joined()

        let zipURL = projectDir.appendingPathComponent("IsolationSample-RecoveredSource.zip")
        try Data("tampered zip bytes".utf8).write(to: zipURL)

        let receipt = RecoveredProjectProvenanceReceipt(
            projectID: projectID,
            projectName: "IsolationSample",
            sourceBinarySHA256: String(repeating: "b", count: 64),
            ghidraAnalysisSHA256: "abc",
            ghidraEvidenceIDs: [],
            sourceFileDigests: [:],
            behaviorCasesDigest: nil,
            reportSHA256: reportSHA,
            evidenceID: "ev-1",
            zipFileName: zipURL.lastPathComponent,
            zipSHA256: String(repeating: "0", count: 64),
            zipBytes: 128,
            exportedAt: now
        )
        let receiptURL = analysisDir.appendingPathComponent("RecoveredProject-provenance.json")
        try JSONEncoder.revo.encode(receipt).write(to: receiptURL)

        if case .loaded(let loadedReport, let loadedZIP, let warning) = coordinator.inspectRecoveredProjectReport(projectID: projectID) {
            XCTAssertEqual(loadedReport.projectName, "IsolationSample")
            XCTAssertNil(loadedZIP, "Tampered ZIP must be blocked from export")
            XCTAssertNotNil(warning)
            XCTAssertTrue(warning?.contains("哈希与溯源凭证不符") == true, "Expected hash-mismatch warning, got: \(warning ?? "nil")")
        } else {
            XCTFail("Expected .loaded with integrity warning for tampered ZIP")
        }

        // Case D: Valid report, no receipt, missing ZIP -> actionable missing-ZIP warning
        try FileManager.default.removeItem(at: receiptURL)
        try FileManager.default.removeItem(at: zipURL)
        if case .loaded(_, let loadedZIP, let warning) = coordinator.inspectRecoveredProjectReport(projectID: projectID) {
            XCTAssertNil(loadedZIP)
            XCTAssertTrue(warning?.contains("ZIP 文件缺失") == true, "Expected missing-ZIP warning, got: \(warning ?? "nil")")
        } else {
            XCTFail("Expected .loaded with missing-ZIP warning")
        }
    }

    @MainActor
    func testExportSelectedWithMissingEvidenceOrCorruptedSourceReturnsNilWithoutFalseSuccess() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinExportIsolation-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = ProjectStore(root: root)
        let projectID = UUID().uuidString
        let projectDir = root.appendingPathComponent("Proj-\(projectID)", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDir, withIntermediateDirectories: true)

        let sourceURL = projectDir.appendingPathComponent("sample.ipa")
        try Data("not a valid ipa".utf8).write(to: sourceURL)

        let staleZIP = projectDir.appendingPathComponent("Stale-Research.zip")
        try Data("stale zip".utf8).write(to: staleZIP)

        let now = Date()
        // Case 1: Missing facts (missing base evidence) -> returns nil and sets actionable error
        let noFactsProject = StudyProject(
            id: projectID,
            name: "NoFacts",
            originalName: "sample.ipa",
            sourcePath: sourceURL.path,
            createdAt: now,
            updatedAt: now,
            state: .failed,
            depth: .quick,
            stage: "检查文件结构",
            stageDetail: "失败",
            completedStages: [],
            facts: nil,
            evidence: [],
            exportPath: staleZIP.path
        )
        try store.save(noFactsProject)

        let coordinator = ResearchCoordinator(store: store)
        let firstExport = await coordinator.exportSelected(projectID: projectID)
        XCTAssertNil(firstExport, "Export must return nil when facts/evidence are missing")
        XCTAssertTrue(coordinator.errorMessage?.contains("缺少基础事实证据") == true,
                      "Expected missing-evidence error, got: \(coordinator.errorMessage ?? "nil")")

        // Case 2: Facts present, stale exportPath present, but IPA hash mismatches -> returns nil (no false success)
        let projectID2 = UUID().uuidString
        let corruptedIPAProject = StudyProject(
            id: projectID2,
            name: "CorruptedIPA",
            originalName: "sample.ipa",
            sourcePath: sourceURL.path,
            createdAt: now,
            updatedAt: now,
            state: .completed,
            depth: .quick,
            stage: "分析完成",
            stageDetail: "完成",
            completedStages: ["检查文件结构"],
            facts: FileFacts(
                name: "sample.ipa",
                format: "iOS 应用归档",
                platform: "iOS",
                bundleIdentifier: "com.example.corrupt",
                architectures: ["arm64"],
                bytes: 9999,
                sha256: String(repeating: "a", count: 64),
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
            evidence: [],
            exportPath: staleZIP.path
        )
        try store.save(corruptedIPAProject)

        let coordinator2 = ResearchCoordinator(store: store)
        let secondExport = await coordinator2.exportSelected(projectID: projectID2)
        XCTAssertNil(secondExport, "Export must return nil on packaging failure instead of reusing stale exportPath")
        XCTAssertTrue(coordinator2.errorMessage?.hasPrefix("导出失败：") == true,
                      "Expected actionable export failure message, got: \(coordinator2.errorMessage ?? "nil")")
    }
}
