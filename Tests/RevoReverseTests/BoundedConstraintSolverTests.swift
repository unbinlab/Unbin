import XCTest
@testable import RevoReverse

final class BoundedConstraintSolverTests: XCTestCase {
    func testSolvesBranchPredicateAndRunsTheInputAgainstOwnedTarget() throws {
        let x = ConstraintValue.variable("x")
        let solver = try BoundedConstraintSolver()
        let constraints: [ConstraintPredicate] = [
            .greaterThan(x, .constant(7)),
            .equal(.modulo(x, 4), .constant(2)),
            .lessThan(x, .constant(16))
        ]
        let solution = try XCTUnwrap(solver.solve(domains: ["x": 0...63], constraints: constraints))
        let input = try XCTUnwrap(solution.inputs["x"])
        XCTAssertGreaterThan(input, 7)
        XCTAssertEqual(input % 4, 2)
        XCTAssertLessThan(input, 16)
        XCTAssertLessThanOrEqual(solution.assignmentsExamined, solution.domainSize)

        let source = Bundle.module.url(forResource: "ConstraintFixture", withExtension: "c", subdirectory: "Fixtures")!
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinConstraint-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let binary = scratch.appendingPathComponent("ConstraintFixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-o", binary.path, source.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let triggered = try ProcessRunner.run(binary.path, [String(input)], timeout: 5)
        XCTAssertEqual(triggered.status, 0, "Solver result must trigger the target branch")
        let rejected = try ProcessRunner.run(binary.path, ["8"], timeout: 5)
        XCTAssertEqual(rejected.status, 1, "Control input should not trigger the target branch")
    }

    func testReturnsUnsatisfiableAndEnforcesFiniteDomainBudget() throws {
        let solver = try BoundedConstraintSolver(maximumAssignments: 32)
        let x = ConstraintValue.variable("x")
        XCTAssertNil(try solver.solve(domains: ["x": 0...15], constraints: [.greaterThan(x, .constant(15))]))
        XCTAssertThrowsError(try solver.solve(domains: ["x": 0...64], constraints: [])) {
            XCTAssertEqual($0 as? ConstraintSolverError, .domainTooLarge(32))
        }
        XCTAssertThrowsError(try solver.solve(domains: ["x": 0...UInt64.max], constraints: [])) {
            XCTAssertEqual($0 as? ConstraintSolverError, .domainTooLarge(32))
        }
    }
}
