import Foundation

indirect enum PureFunctionExpression: Codable, Hashable, CustomStringConvertible, Sendable {
    case input
    case constant(Int64)
    case negate(PureFunctionExpression)
    case add(PureFunctionExpression, PureFunctionExpression)
    case subtract(PureFunctionExpression, PureFunctionExpression)
    case multiply(PureFunctionExpression, PureFunctionExpression)
    case bitwiseAnd(PureFunctionExpression, PureFunctionExpression)
    case bitwiseXor(PureFunctionExpression, PureFunctionExpression)

    var nodeCount: Int {
        switch self {
        case .input, .constant: 1
        case .negate(let value): 1 + value.nodeCount
        case .add(let left, let right), .subtract(let left, let right), .multiply(let left, let right),
             .bitwiseAnd(let left, let right), .bitwiseXor(let left, let right):
            1 + left.nodeCount + right.nodeCount
        }
    }

    var description: String {
        switch self {
        case .input: "x"
        case .constant(let value): String(value)
        case .negate(let value): "(-\(value))"
        case .add(let left, let right): "(\(left) + \(right))"
        case .subtract(let left, let right): "(\(left) - \(right))"
        case .multiply(let left, let right): "(\(left) * \(right))"
        case .bitwiseAnd(let left, let right): "(\(left) & \(right))"
        case .bitwiseXor(let left, let right): "(\(left) ^ \(right))"
        }
    }

    func evaluate(_ input: Int64) -> Int64? {
        switch self {
        case .input: return input
        case .constant(let value): return value
        case .negate(let value):
            guard let value = value.evaluate(input) else { return nil }
            let (result, overflow) = Int64.zero.subtractingReportingOverflow(value)
            return overflow ? nil : result
        case .add(let left, let right):
            guard let a = left.evaluate(input), let b = right.evaluate(input) else { return nil }
            let (result, overflow) = a.addingReportingOverflow(b)
            return overflow ? nil : result
        case .subtract(let left, let right):
            guard let a = left.evaluate(input), let b = right.evaluate(input) else { return nil }
            let (result, overflow) = a.subtractingReportingOverflow(b)
            return overflow ? nil : result
        case .multiply(let left, let right):
            guard let a = left.evaluate(input), let b = right.evaluate(input) else { return nil }
            let (result, overflow) = a.multipliedReportingOverflow(by: b)
            return overflow ? nil : result
        case .bitwiseAnd(let left, let right):
            guard let a = left.evaluate(input), let b = right.evaluate(input) else { return nil }
            return a & b
        case .bitwiseXor(let left, let right):
            guard let a = left.evaluate(input), let b = right.evaluate(input) else { return nil }
            return a ^ b
        }
    }
}

struct CEGISIteration: Codable, Equatable, Sendable {
    var candidate: String
    var sampledInputs: [Int64]
    var counterexample: Int64?
    var candidateExpression: PureFunctionExpression? = nil
}

struct CEGISResult: Codable, Equatable, Sendable {
    var expression: PureFunctionExpression
    var domain: ClosedRange<Int64>
    var counterexamples: [Int64]
    var iterations: [CEGISIteration]
    var exhaustivelyVerifiedInputCount: Int
    var referenceOutputs: [CEGISOracleObservation]

    var sourceLikeFunction: String { "long long reconstructed(long long x) { return \(expression); }" }

    var hasConsistentHistory: Bool {
        guard let first = iterations.first, let last = iterations.last,
              !first.sampledInputs.isEmpty, last.counterexample == nil,
              last.candidate == expression.description,
              iterations.compactMap(\.counterexample) == counterexamples else { return false }
        var expected = first.sampledInputs
        guard expected == Array(Set(expected)).sorted(), expected.allSatisfy(domain.contains) else { return false }
        for (index, iteration) in iterations.enumerated() {
            guard iteration.sampledInputs == expected else { return false }
            if let candidate = iteration.candidateExpression {
                guard candidate.description == iteration.candidate,
                      iteration.sampledInputs.allSatisfy({ input in
                          guard let observed = referenceOutputs.first(where: { $0.input == input }) else { return false }
                          return candidate.evaluate(input) == observed.output
                      }) else { return false }
                if let input = iteration.counterexample {
                    guard let observed = referenceOutputs.first(where: { $0.input == input }),
                          candidate.evaluate(input) != observed.output else { return false }
                }
            }
            if index == iterations.count - 1 { return iteration.counterexample == nil }
            guard let counterexample = iteration.counterexample, domain.contains(counterexample),
                  !expected.contains(counterexample) else { return false }
            expected.append(counterexample)
            expected.sort()
        }
        return false
    }
}

struct CEGISOracleObservation: Codable, Equatable, Identifiable, Sendable {
    var input: Int64
    var output: Int64
    var id: Int64 { input }
}

struct CEGISArtifact: Codable, Equatable, Sendable {
    var schemaVersion: Int
    var evidenceID: String
    var signalID: String
    var projectID: String
    var binarySHA256: String
    var sourceGhidraEvidenceID: String
    var function: GhidraFunction
    var argumentPrefix: [String]
    var domain: ClosedRange<Int64>
    var maximumNodes: Int
    var result: CEGISResult
    var constraintEvidenceID: String? = nil
    var constraintArtifactSHA256: String? = nil
    var seedInputs: [Int64]? = nil

    var hasValidVersionedHistory: Bool {
        let resolvedSeeds = seedInputs ?? []
        guard result.hasConsistentHistory, let first = result.iterations.first,
              resolvedSeeds == Array(Set(resolvedSeeds)).sorted(),
              resolvedSeeds.allSatisfy(domain.contains), resolvedSeeds.allSatisfy(first.sampledInputs.contains) else {
            return false
        }
        let hasConstraintReference = constraintEvidenceID != nil || constraintArtifactSHA256 != nil
        switch schemaVersion {
        case 1:
            return !hasConstraintReference && resolvedSeeds.isEmpty
        case 2:
            return !hasConstraintReference && resolvedSeeds.isEmpty && result.iterations.allSatisfy { $0.candidateExpression != nil }
        case 3:
            guard let constraintEvidenceID, constraintEvidenceID.hasPrefix("constraint-solve-"),
                  let constraintArtifactSHA256, constraintArtifactSHA256.count == 64,
                  constraintArtifactSHA256.allSatisfy({ $0.isHexDigit }), resolvedSeeds.count == 1 else {
                return false
            }
            return result.iterations.allSatisfy { $0.candidateExpression != nil }
        default: return false
        }
    }
}

enum CEGISError: LocalizedError, Equatable {
    case invalidBounds
    case invalidInitialInputs
    case cancelled
    case domainTooLarge(Int)
    case candidateBudgetExceeded(Int)
    case noCandidateFound
    case counterexampleBudgetExceeded(Int)
    case executionTimeBudgetExceeded

    var errorDescription: String? {
        switch self {
        case .invalidBounds: "CEGIS 节点、候选、迭代、域和执行时间预算必须为正数。"
        case .invalidInitialInputs: "CEGIS 初始样本必须唯一且全部位于声明的有限输入域内。"
        case .cancelled: "CEGIS 已由用户取消；未保存候选结果。"
        case .domainTooLarge(let limit): "CEGIS 验证域超过上限（\(limit) 个输入）。"
        case .candidateBudgetExceeded(let limit): "达到每个表达式规模的候选上限（\(limit)）。"
        case .noCandidateFound: "在当前表达式语法和节点上限内没有找到候选实现。"
        case .counterexampleBudgetExceeded(let limit): "达到反例上限（\(limit)）。"
        case .executionTimeBudgetExceeded: "CEGIS 达到本次执行时间预算，已停止候选搜索或参考程序调用。"
        }
    }
}

/// Enumerative CEGIS over a small arithmetic grammar and a finite input domain.
/// Search and reference calls are bounded by the configured wall-clock budget.
/// The result is an exhaustive equivalence claim only on that declared domain.
struct BoundedCEGIS {
    let maximumNodes: Int
    let maximumCandidatesPerSize: Int
    let maximumIterations: Int
    let maximumDomainSize: Int
    let maximumExecutionTime: TimeInterval
    let includeBitwise: Bool

    init(maximumNodes: Int = 7, maximumCandidatesPerSize: Int = 50_000,
         maximumIterations: Int = 32, maximumDomainSize: Int = 256,
         maximumExecutionTime: TimeInterval = 600,
         includeBitwise: Bool = true) throws {
        guard maximumNodes > 0, maximumCandidatesPerSize > 0, maximumIterations > 0, maximumDomainSize > 0,
              maximumExecutionTime.isFinite, maximumExecutionTime > 0 else {
            throw CEGISError.invalidBounds
        }
        self.maximumNodes = maximumNodes
        self.maximumCandidatesPerSize = maximumCandidatesPerSize
        self.maximumIterations = maximumIterations
        self.maximumDomainSize = maximumDomainSize
        self.maximumExecutionTime = maximumExecutionTime
        self.includeBitwise = includeBitwise
    }

    func synthesize(domain: ClosedRange<Int64>, initialInputs: [Int64] = [],
                    cancellationToken: ProcessCancellationToken? = nil,
                    reference: (Int64) throws -> Int64) throws -> CEGISResult {
        let (span, overflow) = domain.upperBound.subtractingReportingOverflow(domain.lowerBound)
        guard !overflow, span >= 0, span < Int64(maximumDomainSize) else {
            throw CEGISError.domainTooLarge(maximumDomainSize)
        }
        guard initialInputs.allSatisfy(domain.contains), Set(initialInputs).count == initialInputs.count,
              initialInputs.count <= maximumDomainSize else {
            throw CEGISError.invalidInitialInputs
        }
        let domainCount = Int(span) + 1
        let startedAt = ProcessInfo.processInfo.systemUptime
        func checkTimeBudget() throws {
            guard cancellationToken?.isCancelled != true else { throw CEGISError.cancelled }
            guard ProcessInfo.processInfo.systemUptime - startedAt < maximumExecutionTime else {
                throw CEGISError.executionTimeBudgetExceeded
            }
        }
        var sampleSet = Set(initialInputs)
        sampleSet.insert(domain.contains(0) ? 0 : domain.lowerBound)
        var samples = sampleSet.sorted()
        var oracleCache: [Int64: Int64] = [:]
        func expected(_ input: Int64) throws -> Int64 {
            try checkTimeBudget()
            if let cached = oracleCache[input] { return cached }
            let result = try reference(input)
            try checkTimeBudget()
            oracleCache[input] = result
            return result
        }

        var iterations: [CEGISIteration] = []
        var counterexamples: [Int64] = []
        var grammar = ExpressionGrammar(maximumCandidates: maximumCandidatesPerSize, includeBitwise: includeBitwise)
        for _ in 0..<maximumIterations {
            var candidate: PureFunctionExpression?
            for size in 1...maximumNodes {
                try checkTimeBudget()
                for expression in try grammar.expressions(ofSize: size, checkBudget: checkTimeBudget) {
                    try checkTimeBudget()
                    var matches = true
                    for input in samples {
                        guard let value = expression.evaluate(input), value == (try expected(input)) else {
                            matches = false
                            break
                        }
                    }
                    if matches { candidate = expression; break }
                }
                if candidate != nil { break }
            }
            guard let candidate else { throw CEGISError.noCandidateFound }

            var counterexample: Int64?
            var input = domain.lowerBound
            while true {
                try checkTimeBudget()
                let actual = try expected(input)
                if candidate.evaluate(input) != actual { counterexample = input; break }
                if input == domain.upperBound { break }
                input += 1
            }
            iterations.append(CEGISIteration(candidate: candidate.description, sampledInputs: samples,
                                             counterexample: counterexample, candidateExpression: candidate))
            guard let counterexample else {
                return CEGISResult(expression: candidate, domain: domain, counterexamples: counterexamples,
                                   iterations: iterations, exhaustivelyVerifiedInputCount: domainCount,
                                   referenceOutputs: oracleCache.keys.sorted().compactMap { input in
                                       oracleCache[input].map { CEGISOracleObservation(input: input, output: $0) }
                                   })
            }
            guard counterexamples.count < maximumIterations else {
                throw CEGISError.counterexampleBudgetExceeded(maximumIterations)
            }
            if !sampleSet.contains(counterexample) {
                sampleSet.insert(counterexample)
                samples = sampleSet.sorted()
            }
            counterexamples.append(counterexample)
        }
        throw CEGISError.counterexampleBudgetExceeded(maximumIterations)
    }
}

struct ExpressionGrammar {
    let maximumCandidates: Int
    let includeBitwise: Bool
    private var cache: [Int: [PureFunctionExpression]] = [:]

    init(maximumCandidates: Int, includeBitwise: Bool = true) {
        self.maximumCandidates = maximumCandidates
        self.includeBitwise = includeBitwise
    }

    mutating func expressions(ofSize size: Int, checkBudget: () throws -> Void = {}) throws -> [PureFunctionExpression] {
        try checkBudget()
        if let cached = cache[size] { return cached }
        var results = Set<PureFunctionExpression>()
        if size == 1 {
            results.insert(.input)
            for constant in -3...3 { results.insert(.constant(Int64(constant))) }
        } else {
            for child in try expressions(ofSize: size - 1, checkBudget: checkBudget) {
                try checkBudget()
                results.insert(.negate(child))
            }
            if size >= 3 {
                for leftSize in 1..<(size - 1) {
                    let rightSize = size - 1 - leftSize
                    let leftExpressions = try expressions(ofSize: leftSize, checkBudget: checkBudget)
                    let rightExpressions = try expressions(ofSize: rightSize, checkBudget: checkBudget)
                    for left in leftExpressions {
                        for right in rightExpressions {
                            try checkBudget()
                            results.insert(.subtract(left, right))
                            if leftSize != rightSize || left.description <= right.description {
                                results.insert(.add(left, right))
                                results.insert(.multiply(left, right))
                                if includeBitwise {
                                    results.insert(.bitwiseAnd(left, right))
                                    results.insert(.bitwiseXor(left, right))
                                }
                            }
                            if results.count > maximumCandidates { throw CEGISError.candidateBudgetExceeded(maximumCandidates) }
                        }
                    }
                }
            }
        }
        let ordered = results.sorted { $0.description < $1.description }
        guard ordered.count <= maximumCandidates else { throw CEGISError.candidateBudgetExceeded(maximumCandidates) }
        cache[size] = ordered
        return ordered
    }
}

extension CEGISResult {
    /// Generates a Mermaid flowchart TD visualizing the counterexample-guided inductive synthesis loop.
    public func toMermaid() -> String {
        var lines: [String] = ["flowchart TD"]

        lines.append("    subgraph CEGISLoop [\"反例引导归纳合成过程\"]")
        for (idx, iter) in iterations.enumerated() {
            let iterNum = idx + 1
            let safeCandidate = iter.candidate.replacingOccurrences(of: "\"", with: "'")
            let sampleList = iter.sampledInputs.prefix(6).map(String.init).joined(separator: ", ")
            let moreSamples = iter.sampledInputs.count > 6 ? "..." : ""
            lines.append("        cand_\(iterNum)[\"迭代 \(iterNum): 候选 `\(safeCandidate)` · 采样点: [\(sampleList)\(moreSamples)]\"]")

            if let ce = iter.counterexample {
                lines.append("        ce_\(iterNum)[\"⚡ 反例输入: x = \(ce)\"]")
                lines.append("        cand_\(iterNum) -->|\"反例证伪\"| ce_\(iterNum)")
                if iterNum < iterations.count {
                    lines.append("        ce_\(iterNum) -->|\"反例约束加入下一轮采样\"| cand_\(iterNum + 1)")
                }
            }
        }
        lines.append("    end")

        let safeExpr = expression.description.replacingOccurrences(of: "\"", with: "'")
        lines.append("    subgraph Synthesized [\"归纳合成结果\"]")
        lines.append("        result_node[\"✔ 满足有限域: `\(safeExpr)` · 完备验证点数: \(exhaustivelyVerifiedInputCount) 个\"]")
        lines.append("        style result_node stroke:#16a34a,stroke-width:2px,fill:#f0fdf4")
        lines.append("    end")

        if let lastIterNum = iterations.indices.last.map({ $0 + 1 }) {
            lines.append("    cand_\(lastIterNum) -->|\"有限域验证通过\"| result_node")
        }

        return lines.joined(separator: "\n")
    }
}

extension CEGISArtifact {
    public func toMermaid() -> String {
        result.toMermaid()
    }
}
