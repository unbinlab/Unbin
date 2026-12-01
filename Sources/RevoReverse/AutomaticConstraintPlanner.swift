import Foundation

struct AutomaticConstraintCandidate: Equatable, Sendable {
    enum InputDomain: Equatable, Sendable {
        case signed(name: String, width: Int, lower: Int64, upper: Int64)
        case unsigned(name: String, width: Int, lower: UInt64, upper: UInt64)
    }

    var function: GhidraFunction
    var branchIndex: Int
    var direction: BranchDirection
    var domain: InputDomain

    var bitWidth: Int {
        switch domain {
        case .signed(_, let width, _, _), .unsigned(_, let width, _, _): width
        }
    }
}

struct AutomaticConstraintPlan: Equatable {
    var candidates: [AutomaticConstraintCandidate]
    var inspectedBranchCount: Int
    var eligibleBranchCount: Int
    var skippedReasons: [String]
}

/// Chooses a small, deterministic set of integer branches from functions already ranked by the
/// Function Prioritization Skill. It only builds domains for explicit scalar C integer parameters;
/// locals, pointers, ambiguous aliases and multi-variable predicates fail closed.
enum AutomaticConstraintPlanner {
    private enum IntegerType {
        case signed(Int)
        case unsigned(Int)
    }

    static func plan(functions: [GhidraFunction], platform: String, architecture: String?,
                     maximumCandidates: Int = 4) -> AutomaticConstraintPlan {
        guard maximumCandidates > 0 else {
            return AutomaticConstraintPlan(candidates: [], inspectedBranchCount: 0,
                                           eligibleBranchCount: 0, skippedReasons: [])
        }

        var candidates: [AutomaticConstraintCandidate] = []
        var inspected = 0
        var eligible = 0
        var reasons: [String] = []

        for function in functions where GhidraQualityAssessment.isSuitableForSemanticInference(function) {
            guard let parameterTypes = parameterTypes(for: function, platform: platform,
                                                      architecture: architecture) else {
                if reasons.count < 8 { reasons.append("\(function.name): 参数类型或签名不明确") }
                continue
            }
            guard let branches = try? GhidraConstraintExtractor.branchConditions(in: function.pseudocode) else {
                continue
            }
            for (branchIndex, _) in branches.enumerated() {
                inspected += 1
                guard let extracted = try? GhidraConstraintExtractor.extract(from: function,
                    branchIndex: branchIndex, direction: .conditionTrue) else {
                    if reasons.count < 8 { reasons.append("\(function.name): 第 \(branchIndex + 1) 个条件语法不受支持") }
                    continue
                }
                let variables = GhidraConstraintExtractor.variableNames(in: extracted)
                guard variables.count == 1, let name = variables.first,
                      let type = parameterTypes[name] else {
                    if reasons.count < 8 {
                        reasons.append("\(function.name): 第 \(branchIndex + 1) 个条件不是单一、已知类型的输入参数")
                    }
                    continue
                }
                eligible += 1
                for direction in [BranchDirection.conditionTrue, .conditionFalse] {
                    guard candidates.count < maximumCandidates else { break }
                    candidates.append(AutomaticConstraintCandidate(function: function,
                        branchIndex: branchIndex, direction: direction,
                        domain: fullDomain(type, name: name)))
                }
                if candidates.count >= maximumCandidates { break }
            }
            if candidates.count >= maximumCandidates { break }
        }

        return AutomaticConstraintPlan(candidates: candidates, inspectedBranchCount: inspected,
            eligibleBranchCount: eligible, skippedReasons: reasons)
    }

    private static func parameterTypes(for function: GhidraFunction, platform: String,
                                       architecture: String?) -> [String: IntegerType]? {
        let params: [GhidraFunctionParameter]
        if let recovered = function.parameters {
            params = recovered
        } else if let parsed = CDeclarationParser.parseParameters(from: function.signature, platform: platform, architecture: architecture) {
            params = parsed
        } else {
            return nil
        }
        var result: [String: IntegerType] = [:]
        for (index, parameter) in params.enumerated() {
            guard [8, 16, 32, 64].contains(parameter.bitWidth) else { continue }
            let intType: IntegerType
            switch parameter.kind {
            case .signedInteger:
                intType = .signed(parameter.bitWidth)
            case .unsignedInteger:
                intType = .unsigned(parameter.bitWidth)
            case .other:
                continue
            }
            if isIdentifier(parameter.name), result[parameter.name] == nil {
                result[parameter.name] = intType
            }
            let positionalAlias = "param_\(index + 1)"
            if result[positionalAlias] == nil {
                result[positionalAlias] = intType
            }
        }
        return result
    }

    private static func fullDomain(_ type: IntegerType, name: String) -> AutomaticConstraintCandidate.InputDomain {
        switch type {
        case .signed(let width):
            let lower = width == 64 ? Int64.min : -(Int64(1) << (width - 1))
            let upper = width == 64 ? Int64.max : (Int64(1) << (width - 1)) - 1
            return .signed(name: name, width: width, lower: lower, upper: upper)
        case .unsigned(let width):
            let upper = width == 64 ? UInt64.max : (UInt64(1) << width) - 1
            return .unsigned(name: name, width: width, lower: 0, upper: upper)
        }
    }

    private static func isIdentifier(_ value: String) -> Bool {
        CDeclarationParser.isIdentifier(value)
    }
}

enum AutomaticConstraintSolver {
    static func solve(_ candidate: AutomaticConstraintCandidate,
                      cancellationToken: ProcessCancellationToken?) throws -> Data {
        let output: SkillOutput
        switch candidate.domain {
        case .signed(let name, let width, let lower, let upper):
            output = try SkillExecutor.execute(.ghidraSignedBitVectorConstraint(
                function: candidate.function, branchIndex: candidate.branchIndex,
                direction: candidate.direction, domains: [name: lower...upper], bitWidth: width),
                cancellationToken: cancellationToken)
        case .unsigned(let name, let width, let lower, let upper):
            output = try SkillExecutor.execute(.ghidraBranchConstraint(
                function: candidate.function, branchIndex: candidate.branchIndex,
                direction: candidate.direction, domains: [name: lower...upper],
                maximumAssignments: 65_536, bitWidth: width), cancellationToken: cancellationToken)
        }
        guard case .ghidraConstraint(let execution) = output else {
            throw SkillExecutionError.invalidInputForSkill("bounded-constraint-solving-output")
        }
        return try JSONEncoder.revo.encode(execution)
    }
}
