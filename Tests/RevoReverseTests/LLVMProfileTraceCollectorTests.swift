import XCTest
@testable import RevoReverse

final class LLVMProfileTraceCollectorTests: XCTestCase {
    func testCollectsRealCompilerInstrumentedCoverageForControlledFixture() throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/xcrun") else {
            throw XCTSkip("Xcode command line tools are required for LLVM profile collection.")
        }
        let source = Bundle.module.url(forResource: "DifferentialFixture", withExtension: "c", subdirectory: "Fixtures")!
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinLLVMTrace-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let binary = scratch.appendingPathComponent("DifferentialFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-fprofile-instr-generate", "-fcoverage-mapping",
                                                                 "-o", binary.path, source.path], timeout: 60)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        XCTAssertThrowsError(try LLVMProfileTraceCollector.collect(
            binary: binary, inputSequence: [], experimentID: "touch-test", conditionID: "baseline",
            outputDirectory: scratch.appendingPathComponent("denied"), authorizedToExecute: false
        )) { XCTAssertEqual($0 as? TraceCollectionError, .executionNotAuthorized) }

        let baseline = try ["base-1", "base-2"].map { id in
            try LLVMProfileTraceCollector.collect(binary: binary, inputSequence: [], experimentID: "touch-test",
                conditionID: "idle", runID: id, outputDirectory: scratch.appendingPathComponent("profiles"),
                authorizedToExecute: true)
        }
        let variant = try ["tap-1", "tap-2"].map { id in
            try LLVMProfileTraceCollector.collect(binary: binary, inputSequence: ["tap"], experimentID: "touch-test",
                conditionID: "tap", runID: id, outputDirectory: scratch.appendingPathComponent("profiles"),
                authorizedToExecute: true)
        }

        XCTAssertEqual(Set((baseline + variant).map(\.binarySHA256)).count, 1)
        XCTAssertEqual(Set((baseline + variant).map(\.architecture)), ["arm64"])
        XCTAssertTrue(variant[0].events.contains { $0.kind == .function && $0.identifier.contains("tap_action") })
        XCTAssertTrue(variant[0].events.contains { $0.kind == .coverageRegion })
        let diff = try DifferentialExecution.compare(baseline: baseline, variant: variant)
        XCTAssertTrue(diff.addedFunctions.contains { $0.contains("tap_action") })
        XCTAssertTrue(diff.removedFunctions.contains { $0.contains("idle_action") })
        XCTAssertTrue(diff.addedStableEvents.contains { $0.kind == .coverageRegion })
        XCTAssertTrue(diff.removedStableEvents.contains { $0.kind == .coverageRegion })
    }
}
