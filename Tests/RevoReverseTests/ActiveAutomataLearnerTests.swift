import XCTest
@testable import RevoReverse

final class ActiveAutomataLearnerTests: XCTestCase {
    func testLearnsReplayableTwoStateMealyMachineFromResettableOracle() throws {
        let learner = try ActiveAutomataLearner(alphabet: ["toggle", "read"], equivalenceDepth: 4)
        let oracle: MealyMembershipOracle = { inputs in
            var isOpen = false
            return inputs.map { input in
                switch input {
                case "toggle":
                    isOpen.toggle()
                    return isOpen ? "open" : "closed"
                case "read": return isOpen ? "open" : "closed"
                default: return "invalid"
                }
            }
        }

        let model = try learner.learn(using: oracle)
        XCTAssertEqual(model.stateCount, 2)
        XCTAssertEqual(model.alphabet, ["read", "toggle"])
        XCTAssertEqual(model.boundedEquivalentThroughDepth, 4)
        XCTAssertGreaterThan(model.membershipQueries, 0)
        XCTAssertTrue(model.transitions.contains { $0.input == "toggle" && $0.output == "open" && $0.toState != $0.fromState })
        XCTAssertTrue(model.transitions.contains { $0.input == "toggle" && $0.output == "closed" && $0.toState != $0.fromState })
        XCTAssertTrue(model.transitions.contains { $0.input == "read" && $0.output == "closed" && $0.toState == $0.fromState })
        XCTAssertEqual(try model.replay(["read", "toggle", "read", "toggle", "read"]),
                       ["closed", "open", "open", "closed", "closed"])
    }

    func testEnforcesQueryBudgetAndOracleOutputShape() throws {
        let bounded = try ActiveAutomataLearner(alphabet: ["a", "b"], maximumQueries: 1, equivalenceDepth: 2)
        XCTAssertThrowsError(try bounded.learn { inputs in Array(repeating: "x", count: inputs.count) }) { error in
            XCTAssertEqual(error as? ActiveLearningError, .queryBudgetExceeded(1))
        }

        let learner = try ActiveAutomataLearner(alphabet: ["a"], equivalenceDepth: 1)
        XCTAssertThrowsError(try learner.learn { _ in [] }) { error in
            XCTAssertEqual(error as? ActiveLearningError, .invalidOracleOutput(expected: 1, actual: 0))
        }
    }

    func testModelValidationEnforcesDeterminismAndStateIntegrity() throws {
        let valid = ActiveMealyModel(
            alphabet: ["a", "b"],
            initialState: "q0",
            stateAccessSequences: ["q0": [], "q1": ["a"]],
            transitions: [
                MealyTransition(fromState: "q0", input: "a", output: "out_a", toState: "q1"),
                MealyTransition(fromState: "q0", input: "b", output: "out_b", toState: "q0"),
                MealyTransition(fromState: "q1", input: "a", output: "out_a", toState: "q1"),
                MealyTransition(fromState: "q1", input: "b", output: "out_b", toState: "q0")
            ],
            membershipQueries: 10,
            counterexamples: 0,
            boundedEquivalentThroughDepth: 2
        )
        XCTAssertTrue(valid.isValid)

        // Duplicate transition from q0 on input "a"
        var duplicateTransition = valid
        duplicateTransition.transitions.append(
            MealyTransition(fromState: "q0", input: "a", output: "other_out", toState: "q0")
        )
        XCTAssertFalse(duplicateTransition.isValid)

        // Transition to unknown state "q99"
        var unknownTarget = valid
        unknownTarget.transitions[0].toState = "q99"
        XCTAssertFalse(unknownTarget.isValid)

        // Transition from unknown state "q99"
        var unknownSource = valid
        unknownSource.transitions[0].fromState = "q99"
        XCTAssertFalse(unknownSource.isValid)

        // Transition with input not in alphabet
        var unknownInput = valid
        unknownInput.transitions[0].input = "x"
        XCTAssertFalse(unknownInput.isValid)

        // Missing initialState in stateAccessSequences
        var missingInitial = valid
        missingInitial.initialState = "q_missing"
        XCTAssertFalse(missingInitial.isValid)
    }

    func testModelExportsMermaidAndDotDiagrams() throws {
        let model = ActiveMealyModel(
            alphabet: ["read", "toggle"],
            initialState: "q0",
            stateAccessSequences: ["q0": [], "q1": ["toggle"]],
            transitions: [
                MealyTransition(fromState: "q0", input: "read", output: "closed", toState: "q0"),
                MealyTransition(fromState: "q0", input: "toggle", output: "open", toState: "q1"),
                MealyTransition(fromState: "q1", input: "read", output: "open", toState: "q1"),
                MealyTransition(fromState: "q1", input: "toggle", output: "closed", toState: "q0")
            ],
            membershipQueries: 8,
            counterexamples: 1,
            boundedEquivalentThroughDepth: 3
        )
        XCTAssertTrue(model.isValid)

        let mermaid = model.toMermaid()
        XCTAssertTrue(mermaid.hasPrefix("stateDiagram-v2"))
        XCTAssertTrue(mermaid.contains("[*] --> q0"))
        XCTAssertTrue(mermaid.contains("q0 --> q1: toggle / open"))
        XCTAssertTrue(mermaid.contains("q1 --> q0: toggle / closed"))

        let dot = model.toDot()
        XCTAssertTrue(dot.hasPrefix("digraph MealyMachine {"))
        XCTAssertTrue(dot.contains("__start -> q0;"))
        XCTAssertTrue(dot.contains("q0 -> q1 [label = \"toggle / open\"];"))
        XCTAssertTrue(dot.hasSuffix("}"))
    }

    func testActiveAutomataAlphabetParsingAndValidation() {
        let validRaw = " read , write,  reset , read "
        let items = validRaw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let unique = Array(NSOrderedSet(array: items)) as? [String] ?? []
        XCTAssertEqual(unique, ["read", "write", "reset"])
        XCTAssertTrue((1...4).contains(unique.count))
        XCTAssertTrue(unique.allSatisfy({ $0.utf8.count <= 64 && !$0.utf8.contains(0) }))

        // Excessive alphabet > 4
        let tooManyRaw = "a, b, c, d, e"
        let tooManyItems = tooManyRaw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let tooManyUnique = Array(NSOrderedSet(array: tooManyItems)) as? [String] ?? []
        XCTAssertFalse((1...4).contains(tooManyUnique.count))

        // Empty raw input
        let emptyRaw = " , , "
        let emptyItems = emptyRaw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        XCTAssertTrue(emptyItems.isEmpty)
    }
}
