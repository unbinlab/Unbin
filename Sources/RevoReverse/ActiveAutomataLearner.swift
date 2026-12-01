import Foundation

typealias MealyMembershipOracle = (_ inputSequence: [String]) throws -> [String]

struct ActiveAutomataObservation: Codable, Equatable, Sendable {
    var inputSequence: [String]
    var outputSequence: [String]
}

struct ActiveAutomataSkillResult: Codable, Equatable, Sendable {
    var model: ActiveMealyModel
    var observations: [ActiveAutomataObservation]
    var verificationScope: String

    var isValid: Bool {
        model.isValid && !verificationScope.isEmpty && verificationScope.utf8.count <= 1_024
    }
}

enum ActiveAutomataLearningSkill {
    static func learn(alphabet: [String], maximumQueries: Int = 20_000, maximumStates: Int = 256,
                      maximumCounterexamples: Int = 32, equivalenceDepth: Int = 6,
                      maximumExecutionTime: TimeInterval = 600, runtimeAuthorized: Bool,
                      oracle: @escaping MealyMembershipOracle) throws -> ActiveAutomataSkillResult {
        guard runtimeAuthorized else { throw SkillExecutionError.executionAuthorizationRequired }
        guard alphabet.allSatisfy({ $0.utf8.count <= 4_096 }),
              maximumQueries > 0, maximumQueries <= 20_000, maximumStates > 0, maximumStates <= 256,
              maximumCounterexamples > 0, maximumCounterexamples <= 32,
              (1...6).contains(equivalenceDepth), maximumExecutionTime.isFinite,
              maximumExecutionTime > 0, maximumExecutionTime <= 600 else {
            throw ActiveLearningError.invalidBounds
        }
        let deadline = ProcessInfo.processInfo.systemUptime + maximumExecutionTime
        var observations: [ActiveAutomataObservation] = []
        var observedBytes = 0
        let learner = try ActiveAutomataLearner(alphabet: alphabet, maximumQueries: maximumQueries,
            maximumStates: maximumStates, maximumCounterexamples: maximumCounterexamples,
            equivalenceDepth: equivalenceDepth)
        let model = try learner.learn { inputs in
            guard ProcessInfo.processInfo.systemUptime < deadline else {
                throw ActiveLearningError.executionTimeBudgetExceeded
            }
            let outputs = try oracle(inputs)
            guard ProcessInfo.processInfo.systemUptime < deadline else {
                throw ActiveLearningError.executionTimeBudgetExceeded
            }
            let queryBytes = inputs.reduce(0, { $0 + $1.utf8.count }) + outputs.reduce(0, { $0 + $1.utf8.count })
            guard outputs.count == inputs.count,
                  outputs.allSatisfy({ $0.utf8.count <= 4_096 }),
                  queryBytes <= 16 * 1_024 * 1_024 - observedBytes else {
                throw ActiveLearningError.observationLimitExceeded
            }
            observedBytes += queryBytes
            observations.append(ActiveAutomataObservation(inputSequence: inputs, outputSequence: outputs))
            return outputs
        }
        return ActiveAutomataSkillResult(model: model, observations: observations,
            verificationScope: "该模型仅与提供的可重置 Oracle 在长度 ≤ \(equivalenceDepth) 的输入序列上完成有界等价检查。")
    }
}

struct MealyTransition: Codable, Equatable, Hashable, Sendable {
    var fromState: String
    var input: String
    var output: String
    var toState: String
}

struct ActiveMealyModel: Codable, Equatable, Sendable {
    var alphabet: [String]
    var initialState: String
    var stateAccessSequences: [String: [String]]
    var transitions: [MealyTransition]
    var membershipQueries: Int
    var counterexamples: Int
    var boundedEquivalentThroughDepth: Int

    var stateCount: Int { stateAccessSequences.count }

    var isValid: Bool {
        guard !alphabet.isEmpty && alphabet.count <= 64,
              Set(alphabet).count == alphabet.count,
              alphabet.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 4_096 }),
              !stateAccessSequences.isEmpty && stateAccessSequences.count <= 256,
              stateAccessSequences.keys.contains(initialState),
              membershipQueries >= 0, counterexamples >= 0,
              boundedEquivalentThroughDepth >= 0 else {
            return false
        }
        let states = Set(stateAccessSequences.keys)
        let alpha = Set(alphabet)
        var seenTransitions = Set<String>()
        for t in transitions {
            guard states.contains(t.fromState),
                  states.contains(t.toState),
                  alpha.contains(t.input),
                  !t.output.isEmpty && t.output.utf8.count <= 4_096 else {
                return false
            }
            let key = "\(t.fromState)\u{0}\(t.input)"
            guard seenTransitions.insert(key).inserted else {
                return false
            }
        }
        return true
    }

    func toMermaid() -> String {
        var lines: [String] = ["stateDiagram-v2"]
        lines.append("    [*] --> \(initialState)")
        for t in transitions {
            let sanitizedInput = t.input.replacingOccurrences(of: "\"", with: "'")
            let sanitizedOutput = t.output.replacingOccurrences(of: "\"", with: "'")
            lines.append("    \(t.fromState) --> \(t.toState): \(sanitizedInput) / \(sanitizedOutput)")
        }
        return lines.joined(separator: "\n")
    }

    func toDot() -> String {
        var lines: [String] = [
            "digraph MealyMachine {",
            "    rankdir=LR;",
            "    node [shape = circle];",
            "    __start [shape = none, label = \"\"];",
            "    __start -> \(initialState);"
        ]
        for t in transitions {
            let label = "\(t.input) / \(t.output)".replacingOccurrences(of: "\"", with: "\\\"")
            lines.append("    \(t.fromState) -> \(t.toState) [label = \"\(label)\"];")
        }
        lines.append("}")
        return lines.joined(separator: "\n")
    }

    func replay(_ inputSequence: [String]) throws -> [String] {
        var state = initialState
        var outputs: [String] = []
        for input in inputSequence {
            guard let transition = transitions.first(where: { $0.fromState == state && $0.input == input }) else {
                throw ActiveLearningError.missingTransition(state: state, input: input)
            }
            outputs.append(transition.output)
            state = transition.toState
        }
        return outputs
    }
}

enum ActiveLearningError: LocalizedError, Equatable {
    case emptyAlphabet
    case duplicateOrEmptyInput
    case invalidBounds
    case queryBudgetExceeded(Int)
    case stateBudgetExceeded(Int)
    case counterexampleBudgetExceeded(Int)
    case executionTimeBudgetExceeded
    case observationLimitExceeded
    case invalidOracleOutput(expected: Int, actual: Int)
    case missingTransition(state: String, input: String)

    var errorDescription: String? {
        switch self {
        case .emptyAlphabet: "主动学习至少需要一个输入符号。"
        case .duplicateOrEmptyInput: "输入字母表不得包含空字符串或重复符号。"
        case .invalidBounds: "查询、状态、反例和等价检查深度上限必须为正数。"
        case .queryBudgetExceeded(let limit): "达到成员查询上限（\(limit)）。"
        case .stateBudgetExceeded(let limit): "达到状态上限（\(limit)）。"
        case .counterexampleBudgetExceeded(let limit): "达到反例上限（\(limit)）。"
        case .executionTimeBudgetExceeded: "主动状态学习达到全局时间预算；本次运行未生成完整模型。"
        case .observationLimitExceeded: "Oracle 输出长度不匹配或观察数据超过大小限制。"
        case .invalidOracleOutput(let expected, let actual): "Oracle 输出长度错误：预期 \(expected)，实际 \(actual)。"
        case .missingTransition(let state, let input): "模型缺少状态 \(state) 对输入 \(input) 的转移。"
        }
    }
}

/// A bounded observation-table learner for deterministic, resettable Mealy oracles.
/// The returned equivalence claim is exhaustive only for all input strings up to the configured depth.
struct ActiveAutomataLearner {
    let alphabet: [String]
    let maximumQueries: Int
    let maximumStates: Int
    let maximumCounterexamples: Int
    let equivalenceDepth: Int

    init(alphabet: [String], maximumQueries: Int = 20_000, maximumStates: Int = 256,
         maximumCounterexamples: Int = 32, equivalenceDepth: Int = 6) throws {
        guard !alphabet.isEmpty else { throw ActiveLearningError.emptyAlphabet }
        guard alphabet.allSatisfy({ !$0.isEmpty }), Set(alphabet).count == alphabet.count else {
            throw ActiveLearningError.duplicateOrEmptyInput
        }
        guard maximumQueries > 0, maximumStates > 0, maximumCounterexamples > 0,
              equivalenceDepth > 0, equivalenceDepth <= 32, alphabet.count <= 64 else {
            throw ActiveLearningError.invalidBounds
        }
        self.alphabet = alphabet.sorted()
        self.maximumQueries = maximumQueries
        self.maximumStates = maximumStates
        self.maximumCounterexamples = maximumCounterexamples
        self.equivalenceDepth = equivalenceDepth
    }

    func learn(using oracle: @escaping MealyMembershipOracle) throws -> ActiveMealyModel {
        var accessSequences: [[String]] = [[]]
        var suffixes = alphabet.map { [$0] }
        var cache: [[String]: [String]] = [:]
        var queryCount = 0
        var counterexampleCount = 0

        func query(_ inputs: [String]) throws -> [String] {
            if let cached = cache[inputs] { return cached }
            guard queryCount < maximumQueries else { throw ActiveLearningError.queryBudgetExceeded(maximumQueries) }
            let outputs = try oracle(inputs)
            guard outputs.count == inputs.count else {
                throw ActiveLearningError.invalidOracleOutput(expected: inputs.count, actual: outputs.count)
            }
            queryCount += 1
            cache[inputs] = outputs
            return outputs
        }

        func observation(_ prefix: [String], _ suffix: [String]) throws -> [String] {
            let outputs = try query(prefix + suffix)
            return Array(outputs.dropFirst(prefix.count))
        }

        func row(_ prefix: [String], _ currentSuffixes: [[String]]) throws -> [[String]] {
            try currentSuffixes.map { try observation(prefix, $0) }
        }

        while true {
            var tableChanged = true
            while tableChanged {
                tableChanged = false
                var closedRows = Set<[[String]]>()
                for prefix in accessSequences { closedRows.insert(try row(prefix, suffixes)) }
                closure: for prefix in accessSequences {
                    for input in alphabet {
                        let successor = prefix + [input]
                        if !closedRows.contains(try row(successor, suffixes)) {
                            guard accessSequences.count < maximumStates else {
                                throw ActiveLearningError.stateBudgetExceeded(maximumStates)
                            }
                            accessSequences.append(successor)
                            tableChanged = true
                            break closure
                        }
                    }
                }
            }

            var addedDistinguishingSuffix = false
            consistency: for leftIndex in accessSequences.indices {
                for rightIndex in accessSequences.indices where rightIndex > leftIndex {
                    let left = accessSequences[leftIndex]
                    let right = accessSequences[rightIndex]
                    guard try row(left, suffixes) == row(right, suffixes) else { continue }
                    for input in alphabet {
                        for suffix in suffixes {
                            let distinguishingSuffix = [input] + suffix
                            let leftOutput = try observation(left, distinguishingSuffix)
                            let rightOutput = try observation(right, distinguishingSuffix)
                            if leftOutput != rightOutput {
                                if !suffixes.contains(distinguishingSuffix) {
                                    suffixes.append(distinguishingSuffix)
                                    suffixes.sort(by: shortlex)
                                }
                                addedDistinguishingSuffix = true
                                break consistency
                            }
                        }
                    }
                }
            }
            if addedDistinguishingSuffix { continue }

            let model = try buildModel(accessSequences: accessSequences, suffixes: suffixes,
                                       query: query, queryCount: queryCount,
                                       counterexamples: counterexampleCount)
            if let counterexample = try findCounterexample(model, query: query) {
                guard counterexampleCount < maximumCounterexamples else {
                    throw ActiveLearningError.counterexampleBudgetExceeded(maximumCounterexamples)
                }
                counterexampleCount += 1
                var changed = false
                for length in 1...counterexample.count {
                    let prefix = Array(counterexample.prefix(length))
                    if !accessSequences.contains(prefix) {
                        guard accessSequences.count < maximumStates else {
                            throw ActiveLearningError.stateBudgetExceeded(maximumStates)
                        }
                        accessSequences.append(prefix)
                        changed = true
                    }
                }
                if !changed {
                    for start in 0..<counterexample.count {
                        let suffix = Array(counterexample.dropFirst(start))
                        if !suffixes.contains(suffix) { suffixes.append(suffix); changed = true }
                    }
                    suffixes.sort(by: shortlex)
                }
                if !changed { throw ActiveLearningError.counterexampleBudgetExceeded(maximumCounterexamples) }
                continue
            }
            var completed = model
            completed.membershipQueries = queryCount
            completed.counterexamples = counterexampleCount
            completed.boundedEquivalentThroughDepth = equivalenceDepth
            return completed
        }
    }

    private func buildModel(accessSequences: [[String]], suffixes: [[String]],
                            query: ([String]) throws -> [String], queryCount: Int,
                            counterexamples: Int) throws -> ActiveMealyModel {
        let sortedAccess = accessSequences.sorted(by: shortlex)
        var rowToState: [[[String]]: String] = [:]
        var accessByState: [String: [String]] = [:]
        for sequence in sortedAccess {
            let signature = try suffixes.map { suffix -> [String] in
                let output = try query(sequence + suffix)
                return Array(output.dropFirst(sequence.count))
            }
            if rowToState[signature] == nil {
                let state = "q\(rowToState.count)"
                rowToState[signature] = state
                accessByState[state] = sequence
            }
        }
        guard let initialState = rowToState[try suffixes.map({ suffix in
            Array(try query(suffix).dropFirst(0))
        })] else {
            // Empty access is always sorted first; this branch only protects malformed tables.
            throw ActiveLearningError.invalidBounds
        }

        var transitions: [MealyTransition] = []
        var emitted = Set<String>()
        for sequence in sortedAccess {
            let signature = try suffixes.map { suffix in
                Array(try query(sequence + suffix).dropFirst(sequence.count))
            }
            guard let source = rowToState[signature] else { continue }
            for input in alphabet {
                let extended = sequence + [input]
                let outputs = try query(extended)
                guard let output = outputs.last else { throw ActiveLearningError.invalidOracleOutput(expected: 1, actual: 0) }
                let targetSignature = try suffixes.map { suffix in
                    Array(try query(extended + suffix).dropFirst(extended.count))
                }
                guard let target = rowToState[targetSignature] else { throw ActiveLearningError.stateBudgetExceeded(maximumStates) }
                let key = "\(source)\u{0}\(input)"
                if emitted.insert(key).inserted {
                    transitions.append(MealyTransition(fromState: source, input: input, output: output, toState: target))
                }
            }
        }
        transitions.sort { ($0.fromState, $0.input) < ($1.fromState, $1.input) }
        return ActiveMealyModel(alphabet: alphabet, initialState: initialState, stateAccessSequences: accessByState,
                                transitions: transitions, membershipQueries: queryCount, counterexamples: counterexamples,
                                boundedEquivalentThroughDepth: 0)
    }

    private func findCounterexample(_ model: ActiveMealyModel,
                                    query: ([String]) throws -> [String]) throws -> [String]? {
        var pending = alphabet.reversed().map { [$0] }
        while let sequence = pending.popLast() {
            if try model.replay(sequence) != query(sequence) { return sequence }
            if sequence.count < equivalenceDepth {
                for input in alphabet.reversed() { pending.append(sequence + [input]) }
            }
        }
        return nil
    }

    private func shortlex(_ left: [String], _ right: [String]) -> Bool {
        left.count == right.count ? left.lexicographicallyPrecedes(right) : left.count < right.count
    }
}
