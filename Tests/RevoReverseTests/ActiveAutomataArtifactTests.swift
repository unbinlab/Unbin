import XCTest
@testable import RevoReverse

final class ActiveAutomataArtifactTests: XCTestCase {
    func testReplayAndTamperRejectionWithoutExecutingOracleAgain() throws {
        var calls = 0
        let result = try ActiveAutomataLearningSkill.learn(alphabet: ["read", "toggle"],
            maximumQueries: 200, equivalenceDepth: 3, runtimeAuthorized: true) { inputs in
                calls += 1
                var open = false
                return inputs.map { input in
                    if input == "toggle" { open.toggle() }
                    return open ? "open" : "closed"
                }
            }
        let artifact = ActiveAutomataArtifact(projectID: "project", binarySHA256: String(repeating: "a", count: 64),
            experimentID: "experiment", alphabet: ["read", "toggle"], maximumQueries: 200,
            maximumStates: 256, maximumCounterexamples: 32, equivalenceDepth: 3, result: result)
        let encoded = try JSONEncoder().encode(artifact)
        let restored = try JSONDecoder().decode(ActiveAutomataArtifact.self, from: encoded)
        let originalCalls = calls
        XCTAssertNoThrow(try restored.validateByReplay())
        XCTAssertEqual(calls, originalCalls)

        var altered = restored
        altered.result.model.transitions[0].output = "tampered"
        XCTAssertThrowsError(try altered.validateByReplay())
        altered = restored
        altered.result.observations.removeFirst()
        XCTAssertThrowsError(try altered.validateByReplay())
        altered = restored
        altered.result.observations.append(altered.result.observations[0])
        XCTAssertThrowsError(try altered.validateByReplay())

        // Malformed model with duplicate transition is rejected
        var malformedModel = restored
        malformedModel.result.model.transitions.append(malformedModel.result.model.transitions[0])
        XCTAssertThrowsError(try malformedModel.validateByReplay()) { error in
            XCTAssertEqual(error as? ActiveAutomataArtifactError, .invalidArtifact)
        }

        // Malformed model with transition to unknown state is rejected
        var unknownTargetModel = restored
        unknownTargetModel.result.model.transitions[0].toState = "q_nonexistent"
        XCTAssertThrowsError(try unknownTargetModel.validateByReplay()) { error in
            XCTAssertEqual(error as? ActiveAutomataArtifactError, .invalidArtifact)
        }
    }
}
