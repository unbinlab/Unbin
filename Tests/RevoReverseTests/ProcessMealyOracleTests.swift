import XCTest
@testable import RevoReverse

final class ProcessMealyOracleTests: XCTestCase {
    func testAuthorizedProcessReplaysJSONInputsAndDeniesUnauthorizedExecution() throws {
        let echo = URL(fileURLWithPath: "/bin/echo")
        let denied = ProcessMealyOracle(executable: echo, arguments: [], timeout: 1, executionAuthorized: false)
        XCTAssertThrowsError(try denied.query(["read"])) {
            XCTAssertEqual($0 as? SkillExecutionError, .executionAuthorizationRequired)
        }
        let oracle = ProcessMealyOracle(executable: echo, arguments: [], timeout: 1, executionAuthorized: true)
        XCTAssertEqual(try oracle.query(["read", "toggle"]), ["read", "toggle"])
    }

    func testTimedOutOracleIsTerminated() throws {
        let oracle = ProcessMealyOracle(executable: URL(fileURLWithPath: "/bin/sh"),
            arguments: ["-c", "sleep 5", "owned-fixture"], timeout: 0.1, executionAuthorized: true)
        let start = ProcessInfo.processInfo.systemUptime
        XCTAssertThrowsError(try oracle.query(["read"])) {
            guard case .timedOut = $0 as? ProcessRunnerError else { return XCTFail("Unexpected error: \($0)") }
        }
        XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - start, 3)
    }

    func testLearnsTwoStateMachineFromResettableProcess() throws {
        let program = """
        import json, sys
        state = False
        outputs = []
        for item in json.loads(sys.argv[1]):
            if item == 'toggle': state = not state
            outputs.append('open' if state else 'closed')
        print(json.dumps(outputs))
        """
        let oracle = ProcessMealyOracle(executable: URL(fileURLWithPath: "/usr/bin/python3"),
            arguments: ["-c", program], timeout: 3, executionAuthorized: true)
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        let result = try SkillExecutor.executeActiveAutomataLearning(alphabet: ["read", "toggle"],
            maximumQueries: 200, equivalenceDepth: 3, runtimeAuthorized: true, registry: registry) {
                try oracle.query($0)
            }
        XCTAssertEqual(result.model.stateCount, 2)
        XCTAssertEqual(try result.model.replay(["toggle", "read", "toggle"]), ["open", "open", "closed"])
        XCTAssertGreaterThan(result.observations.count, 0)
    }
}
