import XCTest
import CryptoKit
@testable import RevoReverse

final class GhidraQualityAssessmentTests: XCTestCase {
    func testEncryptedImageWarningIsIncludedInOfflineZIPLimitations() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("GhidraQualityZIP-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let source = scratch.appendingPathComponent("encrypted-fixture")
        let sourceData = Data("owned encrypted fixture".utf8)
        try sourceData.write(to: source)
        let facts = FileFacts(name: "encrypted-fixture", format: "Mach-O", platform: "iOS", bundleIdentifier: nil,
            architectures: ["arm64"], bytes: Int64(sourceData.count),
            sha256: SHA256.hash(data: sourceData).map { String(format: "%02x", $0) }.joined(),
            imageUUID: nil, entryFileOffset: nil, encrypted: true, dependencies: [], resources: [], symbols: [],
            objectiveCClasses: [], objectiveCSelectors: [], warnings: ["cryptid=1"])
        let project = StudyProject(id: "encrypted-zip-fixture", name: "Encrypted fixture",
            originalName: source.lastPathComponent, sourcePath: source.path, createdAt: .now, updatedAt: .now,
            state: .completed, depth: .standard, stage: "Static analysis complete", stageDetail: "fixture",
            completedStages: ["Intake"], facts: facts, evidence: [], error: nil, exportPath: nil)
        let archive = scratch.appendingPathComponent("encrypted-fixture.zip")

        _ = try ZipPackagingSkill.package(ZipPackagingRequest(project: project,
            projectDirectory: scratch, outputURL: archive))
        let limitations = try ProcessRunner.run("/usr/bin/unzip", ["-p", archive.path, "export/reports/limitations.md"])
        XCTAssertEqual(limitations.status, 0, limitations.stderr)
        XCTAssertTrue(limitations.stdout.contains("cryptid=1"))
        XCTAssertTrue(limitations.stdout.contains("did not decrypt"))
        XCTAssertTrue(limitations.stdout.contains("Semantic AI requests and Ghidra-derived branch constraints are blocked"))
        let integrity = try ProcessRunner.run("/usr/bin/unzip", ["-t", archive.path])
        XCTAssertEqual(integrity.status, 0, integrity.stderr)
    }
}
