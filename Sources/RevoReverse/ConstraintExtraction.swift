import Foundation

enum BranchDirection: String, Codable, Hashable, Sendable {
    case conditionTrue
    case conditionFalse
}

struct ExtractedBranchConstraint: Codable, Equatable, Sendable {
    var functionName: String
    var functionOffset: String
    var branchIndex: Int
    var direction: BranchDirection
    var sourceCondition: String
    var predicate: ConstraintPredicate
}

struct GhidraConstraintExecution: Codable, Equatable, Sendable {
    var extracted: ExtractedBranchConstraint
    var solution: ConstraintSolution?
    var verificationScope: String
    var solverMetadata: ConstraintSolverRunMetadata? = nil
}

struct ConstraintSolverRunMetadata: Codable, Equatable, Sendable {
    var method: String
    var version: String
    var querySHA256: String
    var bitWidth: Int
    var signedness: String
}

struct ConstraintSolveOutcome: Codable, Equatable, Sendable {
    var solution: ConstraintSolution?
    var solverMetadata: ConstraintSolverRunMetadata
}

struct ConstraintSolvingArtifact: Codable, Equatable, Sendable {
    var schemaVersion: Int
    var evidenceID: String
    var projectID: String
    /// Hash of the imported project input (the IPA container for archive projects).
    var binarySHA256: String
    /// Hash of the image analyzed by Ghidra when it differs from the imported input hash.
    /// Nil preserves the schema-1 identity of historical Mach-O constraint artifacts.
    var imageSHA256: String? = nil
    var sourceGhidraEvidenceID: String
    var function: GhidraFunction
    var branchIndex: Int
    var direction: BranchDirection
    var domains: [String: ClosedRange<UInt64>]
    var signedDomains: [String: ClosedRange<Int64>]? = nil
    var bitWidth: Int? = nil
    var maximumAssignments: Int
    var execution: GhidraConstraintExecution

    func isEquivalentTo(_ other: ConstraintSolvingArtifact) -> Bool {
        schemaVersion == other.schemaVersion && evidenceID == other.evidenceID && projectID == other.projectID &&
        binarySHA256 == other.binarySHA256 && imageSHA256 == other.imageSHA256 &&
        sourceGhidraEvidenceID == other.sourceGhidraEvidenceID &&
        function == other.function && branchIndex == other.branchIndex && direction == other.direction &&
        domains == other.domains && signedDomains == other.signedDomains &&
        normalizedWidth(bitWidth, signed: signedDomains != nil) == normalizedWidth(other.bitWidth, signed: other.signedDomains != nil) &&
        maximumAssignments == other.maximumAssignments && execution.isEquivalentTo(other.execution)
    }

    private func normalizedWidth(_ width: Int?, signed: Bool) -> Int? {
        width ?? (signed ? nil : 64)
    }
}

extension GhidraConstraintExecution {
    var isSatisfiable: Bool { solution != nil }

    /// Deterministic English summary for C-style dossier comments.
    var dossierModelSummary: String {
        guard let sol = solution else { return "UNSAT (finite domain)" }
        guard !sol.inputs.isEmpty else { return "SAT (no free variables)" }
        return sol.inputs.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }.joined(separator: ", ")
    }

    /// Compact badge label for IDE workspace context strips.
    var compactBadgeSummary: String {
        guard let sol = solution else { return "有限域 UNSAT" }
        guard let first = sol.inputs.sorted(by: { $0.key < $1.key }).first else { return "SAT" }
        return "\(first.key)=\(first.value)"
    }

    /// Help tooltip text for IDE workspace context strips.
    var badgeHelpText: String {
        if let sol = solution {
            let assigns = sol.inputs.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }.joined(separator: ", ")
            let label = assigns.isEmpty ? "SAT" : assigns
            return "分支谓词解：\(label) · 准则 \(extracted.sourceCondition)"
        }
        return "有限域无解 (UNSAT)：在给定有界域内无解 · 准则 \(extracted.sourceCondition)"
    }

    func isEquivalentTo(_ other: GhidraConstraintExecution) -> Bool {
        guard extracted == other.extracted, solution == other.solution else { return false }
        if solverMetadata == other.solverMetadata { return verificationScope == other.verificationScope }
        guard solverMetadata == nil || other.solverMetadata == nil else { return false }
        return Self.scopeWithoutSolverLabel(verificationScope) == Self.scopeWithoutSolverLabel(other.verificationScope)
    }

    private static func scopeWithoutSolverLabel(_ scope: String) -> String {
        guard let solverRange = scope.range(of: "; solver:"),
              let candidateRange = scope.range(of: "; candidate must be executed against the reference target.",
                  range: solverRange.upperBound..<scope.endIndex) else { return scope }
        return String(scope[..<solverRange.lowerBound]) + String(scope[candidateRange.lowerBound...])
    }

    /// Generates a Mermaid flowchart TD visualizing the branch constraint condition and solution.
    public func toMermaid() -> String {
        var lines: [String] = ["flowchart TD"]

        let safeFn = extracted.functionName.replacingOccurrences(of: "\"", with: "'")
        let safeCond = extracted.sourceCondition.replacingOccurrences(of: "\"", with: "'")
        let dirText = extracted.direction == .conditionTrue ? "True 分支" : "False 分支"

        lines.append("    subgraph Branch [\"提取的分支条件\"]")
        lines.append("        node_fn[\"函数: \(safeFn) @ \(extracted.functionOffset)\"]")
        lines.append("        node_cond[\"分支 #\(extracted.branchIndex): `\(safeCond)` · 目标: \(dirText)\"]")
        lines.append("        node_fn --> node_cond")
        lines.append("    end")

        lines.append("    subgraph Solver [\"Z3 符号约束求解 (SMT-LIB2 QF_BV)\"]")
        if let meta = solverMetadata {
            lines.append("        node_meta[\"求解器: \(meta.method) v\(meta.version) · \(meta.bitWidth)-bit \(meta.signedness)\"]")
        }
        if let sol = solution {
            let inputPairs = sol.inputs.sorted { $0.key < $1.key }.map { "\($0.key) = \($0.value)" }.joined(separator: ", ")
            lines.append("        node_sol[\"✔ 可满足 (SAT): [\(inputPairs.replacingOccurrences(of: "\"", with: "'"))] · 搜索: \(sol.assignmentsExamined) 样本\"]")
            lines.append("        style node_sol stroke:#16a34a,stroke-width:2px,fill:#f0fdf4")
        } else {
            lines.append("        node_sol[\"❌ 不可满足 (UNSAT): 在给定有界域内无解\"]")
            lines.append("        style node_sol stroke:#dc2626,stroke-width:2px,fill:#fef2f2")
        }
        lines.append("    end")

        lines.append("    node_cond -->|\"SMT 求解\"| Solver")

        return lines.joined(separator: "\n")
    }
}

extension ConstraintSolvingArtifact {
    public func toMermaid() -> String {
        execution.toMermaid()
    }
}

enum ConstraintExtractionError: LocalizedError, Equatable {
    case branchNotFound(Int)
    case unsupportedCondition(String)
    case unsupportedToken(String)
    case invalidExpression
    case nonConstantModulo

    var errorDescription: String? {
        switch self {
        case .branchNotFound(let index): "函數中找不到第 \(index) 个 if 条件。"
        case .unsupportedCondition(let condition): "尚不支持从此条件提取约束：\(condition)"
        case .unsupportedToken(let token): "约束条件包含不支持的记号：\(token)"
        case .invalidExpression: "无法完整解析 Ghidra 条件表达式。"
        case .nonConstantModulo: "有限约束求解目前要求取模除数为常量。"
        }
    }
}

/// Extracts a deliberately small, auditable subset of Ghidra C-like branch predicates.
/// This is syntax recovery, not instruction-level symbolic execution. Unsupported syntax fails closed.
enum GhidraConstraintExtractor {
    static func branchConditions(in pseudocode: String) throws -> [String] {
        try ifConditions(in: pseudocode)
    }

    static func variableNames(in extracted: ExtractedBranchConstraint) -> [String] {
        Array(Set(variables(in: extracted.predicate))).sorted()
    }

    static func extract(from function: GhidraFunction, branchIndex: Int,
                        direction: BranchDirection) throws -> ExtractedBranchConstraint {
        guard branchIndex >= 0 else { throw ConstraintExtractionError.branchNotFound(branchIndex) }
        let conditions = try ifConditions(in: function.pseudocode)
        guard conditions.indices.contains(branchIndex) else {
            throw ConstraintExtractionError.branchNotFound(branchIndex)
        }
        let source = conditions[branchIndex]
        do {
            var parser = try PredicateParser(source)
            let condition = try parser.parse()
            let predicate = direction == .conditionTrue ? condition : .not(condition)
            return ExtractedBranchConstraint(functionName: function.name,
                functionOffset: function.imageRelativeOffset, branchIndex: branchIndex,
                direction: direction, sourceCondition: source, predicate: predicate)
        } catch let error as ConstraintExtractionError {
            throw error
        } catch {
            throw ConstraintExtractionError.unsupportedCondition(source)
        }
    }

    private static func ifConditions(in source: String) throws -> [String] {
        let pattern = #"\bif\s*\("#
        let regex = try NSRegularExpression(pattern: pattern)
        let fullRange = NSRange(source.startIndex..<source.endIndex, in: source)
        let matches = regex.matches(in: source, range: fullRange)
        var conditions: [String] = []
        for match in matches {
            guard let openRange = Range(match.range, in: source),
                  let open = source[openRange].lastIndex(of: "(") else { continue }
            var cursor = source.index(after: open)
            var depth = 1
            let start = cursor
            while cursor < source.endIndex, depth > 0 {
                if source[cursor] == "(" { depth += 1 }
                if source[cursor] == ")" { depth -= 1 }
                if depth > 0 { cursor = source.index(after: cursor) }
            }
            guard depth == 0 else {
                throw ConstraintExtractionError.unsupportedCondition(String(source[start...]))
            }
            conditions.append(String(source[start..<cursor]).trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return conditions
    }

    private static func variables(in predicate: ConstraintPredicate) -> [String] {
        switch predicate {
        case .equal(let lhs, let rhs), .notEqual(let lhs, let rhs),
             .greaterThan(let lhs, let rhs), .greaterThanOrEqual(let lhs, let rhs),
             .lessThan(let lhs, let rhs), .lessThanOrEqual(let lhs, let rhs):
            variables(in: lhs) + variables(in: rhs)
        case .all(let predicates), .any(let predicates):
            predicates.flatMap(variables(in:))
        case .not(let nested):
            variables(in: nested)
        }
    }

    private static func variables(in value: ConstraintValue) -> [String] {
        switch value {
        case .variable(let name): [name]
        case .constant, .signedConstant: []
        case .add(let lhs, let rhs), .subtract(let lhs, let rhs), .multiply(let lhs, let rhs),
             .bitAndExpr(let lhs, let rhs), .bitOr(let lhs, let rhs), .bitXor(let lhs, let rhs),
             .shiftLeft(let lhs, let rhs), .shiftRight(let lhs, let rhs):
            variables(in: lhs) + variables(in: rhs)
        case .modulo(let nested, _), .signedModulo(let nested, _), .bitAnd(let nested, _):
            variables(in: nested)
        }
    }
}

private struct PredicateParser {
    private enum Token: Equatable {
        case identifier(String)
        case number(UInt64)
        case symbol(String)
        case end
    }

    private let tokens: [Token]
    private var cursor = 0

    init(_ source: String) throws {
        tokens = try Self.tokenize(source)
    }

    mutating func parse() throws -> ConstraintPredicate {
        let predicate = try parseOr()
        guard current == .end else { throw ConstraintExtractionError.invalidExpression }
        return predicate
    }

    private var current: Token { tokens[min(cursor, tokens.count - 1)] }

    private mutating func advance() -> Token {
        let token = current
        if cursor < tokens.count - 1 { cursor += 1 }
        return token
    }

    private mutating func consume(_ symbol: String) -> Bool {
        guard current == .symbol(symbol) else { return false }
        _ = advance()
        return true
    }

    private mutating func parseOr() throws -> ConstraintPredicate {
        var values = [try parseAnd()]
        while consume("||") { values.append(try parseAnd()) }
        return values.count == 1 ? values[0] : .any(values)
    }

    private mutating func parseAnd() throws -> ConstraintPredicate {
        var values = [try parseUnaryPredicate()]
        while consume("&&") { values.append(try parseUnaryPredicate()) }
        return values.count == 1 ? values[0] : .all(values)
    }

    private mutating func parseUnaryPredicate() throws -> ConstraintPredicate {
        if consume("!") { return .not(try parseUnaryPredicate()) }
        if current == .symbol("(") {
            let savedCursor = cursor
            cursor += 1
            if let nested = try? parseOr(), consume(")") {
                switch current {
                case .symbol("&&"), .symbol("||"), .symbol(")"), .end:
                    return nested
                default:
                    cursor = savedCursor
                }
            } else {
                cursor = savedCursor
            }
        }
        let lhs = try parseValue()
        guard case .symbol(let operation) = current,
              ["==", "!=", ">", ">=", "<", "<="].contains(operation) else {
            throw ConstraintExtractionError.invalidExpression
        }
        _ = advance()
        let rhs = try parseValue()
        return switch operation {
        case "==": ConstraintPredicate.equal(lhs, rhs)
        case "!=": ConstraintPredicate.notEqual(lhs, rhs)
        case ">": ConstraintPredicate.greaterThan(lhs, rhs)
        case ">=": ConstraintPredicate.greaterThanOrEqual(lhs, rhs)
        case "<": ConstraintPredicate.lessThan(lhs, rhs)
        default: ConstraintPredicate.lessThanOrEqual(lhs, rhs)
        }
    }

    private mutating func parseValue() throws -> ConstraintValue {
        try parseBitOr()
    }

    private mutating func parseBitOr() throws -> ConstraintValue {
        var value = try parseBitXor()
        while consume("|") {
            let rhs = try parseBitXor()
            value = .bitOr(value, rhs)
        }
        return value
    }

    private mutating func parseBitXor() throws -> ConstraintValue {
        var value = try parseBitAnd()
        while consume("^") {
            let rhs = try parseBitAnd()
            value = .bitXor(value, rhs)
        }
        return value
    }

    private mutating func parseBitAnd() throws -> ConstraintValue {
        var value = try parseShift()
        while consume("&") {
            let rhs = try parseShift()
            if case .constant(let mask) = rhs {
                value = .bitAnd(value, mask)
            } else if case .signedConstant(let signed) = rhs {
                value = .bitAnd(value, UInt64(bitPattern: signed))
            } else if case .constant(let mask) = value {
                value = .bitAnd(rhs, mask)
            } else if case .signedConstant(let signed) = value {
                value = .bitAnd(rhs, UInt64(bitPattern: signed))
            } else {
                value = .bitAndExpr(value, rhs)
            }
        }
        return value
    }

    private mutating func parseShift() throws -> ConstraintValue {
        var value = try parseAdditive()
        while true {
            if consume("<<") {
                let rhs = try parseAdditive()
                value = .shiftLeft(value, rhs)
            } else if consume(">>") {
                let rhs = try parseAdditive()
                value = .shiftRight(value, rhs)
            } else {
                break
            }
        }
        return value
    }

    private mutating func parseAdditive() throws -> ConstraintValue {
        var value = try parseMultiplicative()
        while true {
            if consume("+") {
                let rhs = try parseMultiplicative()
                value = .add(value, rhs)
            } else if consume("-") {
                let rhs = try parseMultiplicative()
                value = .subtract(value, rhs)
            } else {
                break
            }
        }
        return value
    }

    private mutating func parseMultiplicative() throws -> ConstraintValue {
        var value = try parseAtom()
        while true {
            if consume("*") {
                let rhs = try parseAtom()
                value = .multiply(value, rhs)
            } else if consume("%") {
                let divisor = try parseAtom()
                switch divisor {
                case .constant(let constant): value = .modulo(value, constant)
                case .signedConstant(let constant): value = .signedModulo(value, constant)
                default: throw ConstraintExtractionError.nonConstantModulo
                }
            } else {
                break
            }
        }
        return value
    }

    private mutating func parseAtom() throws -> ConstraintValue {
        switch advance() {
        case .identifier(let name): return .variable(name)
        case .number(let number): return .constant(number)
        case .symbol("("):
            let nested = try parseValue()
            guard consume(")") else { throw ConstraintExtractionError.invalidExpression }
            return nested
        case .symbol("-"):
            guard case .number(let magnitude) = advance(), magnitude <= (UInt64(1) << 63) else {
                throw ConstraintExtractionError.invalidExpression
            }
            let signed = magnitude == (UInt64(1) << 63) ? Int64.min : -Int64(magnitude)
            return .signedConstant(signed)
        case .symbol(let value): throw ConstraintExtractionError.unsupportedToken(value)
        case .end: throw ConstraintExtractionError.invalidExpression
        }
    }

    private static func tokenize(_ source: String) throws -> [Token] {
        let characters = Array(source)
        var result: [Token] = []
        var index = 0
        while index < characters.count {
            let character = characters[index]
            if character.isWhitespace { index += 1; continue }
            if character.isLetter || character == "_" || character == "$" {
                let start = index
                index += 1
                while index < characters.count,
                      characters[index].isLetter || characters[index].isNumber || characters[index] == "_" || characters[index] == "$" {
                    index += 1
                }
                result.append(.identifier(String(characters[start..<index])))
                continue
            }
            if character.isNumber {
                let start = index
                index += 1
                while index < characters.count,
                      characters[index].isLetter || characters[index].isNumber || characters[index] == "x" || characters[index] == "X" {
                    index += 1
                }
                let literal = String(characters[start..<index])
                let trimmedSuffix = literal.replacingOccurrences(of: #"[uUlL]+$"#, with: "", options: .regularExpression)
                let hexadecimal = trimmedSuffix.hasPrefix("0x") || trimmedSuffix.hasPrefix("0X")
                let digits = hexadecimal ? String(trimmedSuffix.dropFirst(2)) : trimmedSuffix
                guard !digits.isEmpty, let value = UInt64(digits, radix: hexadecimal ? 16 : 10) else {
                    throw ConstraintExtractionError.unsupportedToken(literal)
                }
                result.append(.number(value))
                continue
            }
            if index + 1 < characters.count {
                let pair = String(characters[index...index + 1])
                if ["&&", "||", "==", "!=", ">=", "<=", "<<", ">>"].contains(pair) {
                    result.append(.symbol(pair)); index += 2; continue
                }
            }
            if ["(", ")", "%", "!", ">", "<", "-", "+", "*", "&", "|", "^"].contains(String(character)) {
                result.append(.symbol(String(character))); index += 1; continue
            }
            throw ConstraintExtractionError.unsupportedToken(String(character))
        }
        result.append(.end)
        return result
    }
}
