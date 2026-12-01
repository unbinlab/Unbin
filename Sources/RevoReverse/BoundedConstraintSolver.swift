import Foundation

indirect enum ConstraintValue: Codable, Equatable, Sendable {
    case variable(String)
    case constant(UInt64)
    case signedConstant(Int64)
    case add(ConstraintValue, ConstraintValue)
    case subtract(ConstraintValue, ConstraintValue)
    case multiply(ConstraintValue, ConstraintValue)
    case modulo(ConstraintValue, UInt64)
    case signedModulo(ConstraintValue, Int64)
    case bitAnd(ConstraintValue, UInt64)
    case bitAndExpr(ConstraintValue, ConstraintValue)
    case bitOr(ConstraintValue, ConstraintValue)
    case bitXor(ConstraintValue, ConstraintValue)
    case shiftLeft(ConstraintValue, ConstraintValue)
    case shiftRight(ConstraintValue, ConstraintValue)
}

indirect enum ConstraintPredicate: Codable, Equatable, Sendable {
    case equal(ConstraintValue, ConstraintValue)
    case notEqual(ConstraintValue, ConstraintValue)
    case greaterThan(ConstraintValue, ConstraintValue)
    case greaterThanOrEqual(ConstraintValue, ConstraintValue)
    case lessThan(ConstraintValue, ConstraintValue)
    case lessThanOrEqual(ConstraintValue, ConstraintValue)
    case all([ConstraintPredicate])
    case any([ConstraintPredicate])
    case not(ConstraintPredicate)
}

struct ConstraintSolution: Codable, Equatable, Sendable {
    var inputs: [String: UInt64]
    var assignmentsExamined: Int
    var domainSize: Int
    var solvingMethod: String?
    var solverVersion: String?
    var querySHA256: String?
    var bitWidth: Int?
    var signedness: String?

    init(inputs: [String: UInt64], assignmentsExamined: Int, domainSize: Int,
         solvingMethod: String? = nil, solverVersion: String? = nil, querySHA256: String? = nil,
         bitWidth: Int? = nil, signedness: String? = nil) {
        self.inputs = inputs
        self.assignmentsExamined = assignmentsExamined
        self.domainSize = domainSize
        self.solvingMethod = solvingMethod
        self.solverVersion = solverVersion
        self.querySHA256 = querySHA256
        self.bitWidth = bitWidth
        self.signedness = signedness
    }
}

enum ConstraintSolverError: LocalizedError, Equatable {
    case emptyDomain
    case domainTooLarge(Int)
    case missingVariableDomain(String)
    case unknownVariable(String)
    case invalidModulo

    var errorDescription: String? {
        switch self {
        case .emptyDomain: "约束求解需要至少一个输入变量。"
        case .domainTooLarge(let limit): "有限输入域超过搜索上限（\(limit) 个赋值）。"
        case .missingVariableDomain(let name): "变量 \(name) 没有输入域。"
        case .unknownVariable(let name): "表达式引用了未声明变量 \(name)。"
        case .invalidModulo: "取模运算的除数必须大于 0。"
        }
    }
}

/// A deterministic finite-domain solver for small integer predicates. This is not a replacement for Z3
/// or a symbolic execution engine; the explicit assignment cap bounds both time and memory.
struct BoundedConstraintSolver {
    let maximumAssignments: Int

    init(maximumAssignments: Int = 65_536) throws {
        guard maximumAssignments > 0 else { throw ConstraintSolverError.domainTooLarge(0) }
        self.maximumAssignments = maximumAssignments
    }

    func solve(domains: [String: ClosedRange<UInt64>], constraints: [ConstraintPredicate]) throws -> ConstraintSolution? {
        guard !domains.isEmpty else { throw ConstraintSolverError.emptyDomain }
        let variables = domains.keys.sorted()
        var domainSize = 1
        for variable in variables {
            guard let range = domains[variable] else { throw ConstraintSolverError.missingVariableDomain(variable) }
            let (difference, differenceOverflow) = range.upperBound.subtractingReportingOverflow(range.lowerBound)
            let (span, spanOverflow) = difference.addingReportingOverflow(1)
            guard !differenceOverflow, !spanOverflow, span <= UInt64(maximumAssignments),
                  domainSize <= maximumAssignments / Int(span) else {
                throw ConstraintSolverError.domainTooLarge(maximumAssignments)
            }
            domainSize *= Int(span)
        }
        let referenced = Set(constraints.flatMap(variables(in:)))
        for name in referenced where domains[name] == nil { throw ConstraintSolverError.unknownVariable(name) }
        for predicate in constraints {
            if containsZeroModulo(predicate) { throw ConstraintSolverError.invalidModulo }
        }

        var assignment: [String: UInt64] = [:]
        var examined = 0
        func search(_ position: Int) throws -> [String: UInt64]? {
            if position == variables.count {
                examined += 1
                for constraint in constraints where try !evaluate(constraint, assignment: assignment) { return nil }
                return assignment
            }
            let name = variables[position]
            let range = domains[name]!
            var value = range.lowerBound
            while true {
                assignment[name] = value
                if let result = try search(position + 1) { return result }
                if value == range.upperBound { break }
                value += 1
            }
            return nil
        }

        guard let inputs = try search(0) else { return nil }
        return ConstraintSolution(inputs: inputs, assignmentsExamined: examined, domainSize: domainSize)
    }

    private func evaluate(_ predicate: ConstraintPredicate, assignment: [String: UInt64]) throws -> Bool {
        switch predicate {
        case .equal(let a, let b): return try value(a, assignment) == value(b, assignment)
        case .notEqual(let a, let b): return try value(a, assignment) != value(b, assignment)
        case .greaterThan(let a, let b): return try value(a, assignment) > value(b, assignment)
        case .greaterThanOrEqual(let a, let b): return try value(a, assignment) >= value(b, assignment)
        case .lessThan(let a, let b): return try value(a, assignment) < value(b, assignment)
        case .lessThanOrEqual(let a, let b): return try value(a, assignment) <= value(b, assignment)
        case .all(let predicates):
            for predicate in predicates where try !evaluate(predicate, assignment: assignment) { return false }
            return true
        case .any(let predicates):
            for predicate in predicates where try evaluate(predicate, assignment: assignment) { return true }
            return false
        case .not(let predicate): return try !evaluate(predicate, assignment: assignment)
        }
    }

    private func value(_ expression: ConstraintValue, _ assignment: [String: UInt64]) throws -> UInt64 {
        switch expression {
        case .variable(let name):
            guard let value = assignment[name] else { throw ConstraintSolverError.unknownVariable(name) }
            return value
        case .constant(let value): return value
        case .signedConstant(let value): return UInt64(bitPattern: value)
        case .add(let a, let b): return try value(a, assignment) &+ value(b, assignment)
        case .subtract(let a, let b): return try value(a, assignment) &- value(b, assignment)
        case .multiply(let a, let b): return try value(a, assignment) &* value(b, assignment)
        case .modulo(let value, let divisor): return try self.value(value, assignment) % divisor
        case .signedModulo(let expression, let divisor):
            guard divisor != 0 else { throw ConstraintSolverError.invalidModulo }
            let value = Int64(bitPattern: try self.value(expression, assignment))
            guard !(value == .min && divisor == -1) else { throw ConstraintSolverError.invalidModulo }
            return UInt64(bitPattern: value % divisor)
        case .bitAnd(let value, let mask): return try self.value(value, assignment) & mask
        case .bitAndExpr(let a, let b): return try value(a, assignment) & value(b, assignment)
        case .bitOr(let a, let b): return try value(a, assignment) | value(b, assignment)
        case .bitXor(let a, let b): return try value(a, assignment) ^ value(b, assignment)
        case .shiftLeft(let a, let b):
            let lhs = try value(a, assignment)
            let shift = try value(b, assignment)
            return shift >= 64 ? 0 : (lhs << shift)
        case .shiftRight(let a, let b):
            let lhs = try value(a, assignment)
            let shift = try value(b, assignment)
            return shift >= 64 ? 0 : (lhs >> shift)
        }
    }

    private func variables(in predicate: ConstraintPredicate) -> [String] {
        switch predicate {
        case .equal(let a, let b), .notEqual(let a, let b), .greaterThan(let a, let b),
             .greaterThanOrEqual(let a, let b), .lessThan(let a, let b), .lessThanOrEqual(let a, let b):
            variables(in: a) + variables(in: b)
        case .all(let predicates), .any(let predicates): predicates.flatMap(variables(in:))
        case .not(let predicate): variables(in: predicate)
        }
    }

    private func variables(in expression: ConstraintValue) -> [String] {
        switch expression {
        case .variable(let name): [name]
        case .constant, .signedConstant: []
        case .add(let a, let b), .subtract(let a, let b), .multiply(let a, let b),
             .bitAndExpr(let a, let b), .bitOr(let a, let b), .bitXor(let a, let b),
             .shiftLeft(let a, let b), .shiftRight(let a, let b):
            variables(in: a) + variables(in: b)
        case .modulo(let value, _), .signedModulo(let value, _), .bitAnd(let value, _): variables(in: value)
        }
    }

    private func containsZeroModulo(_ predicate: ConstraintPredicate) -> Bool {
        switch predicate {
        case .equal(let a, let b), .notEqual(let a, let b), .greaterThan(let a, let b),
             .greaterThanOrEqual(let a, let b), .lessThan(let a, let b), .lessThanOrEqual(let a, let b):
            containsZeroModulo(a) || containsZeroModulo(b)
        case .all(let predicates), .any(let predicates): predicates.contains(where: containsZeroModulo)
        case .not(let predicate): containsZeroModulo(predicate)
        }
    }

    private func containsZeroModulo(_ value: ConstraintValue) -> Bool {
        switch value {
        case .variable, .constant, .signedConstant: false
        case .add(let a, let b), .subtract(let a, let b), .multiply(let a, let b),
             .bitAndExpr(let a, let b), .bitOr(let a, let b), .bitXor(let a, let b),
             .shiftLeft(let a, let b), .shiftRight(let a, let b):
            containsZeroModulo(a) || containsZeroModulo(b)
        case .modulo(let nested, let divisor): divisor == 0 || containsZeroModulo(nested)
        case .signedModulo(let nested, let divisor): divisor == 0 || containsZeroModulo(nested)
        case .bitAnd(let value, _): containsZeroModulo(value)
        }
    }
}
