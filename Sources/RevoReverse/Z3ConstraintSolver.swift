import Foundation
import CryptoKit

enum Z3IntegerSemantics: String, Codable, Equatable, Sendable {
    case unsignedBitVector
    case signedBitVector
}

enum Z3InputDomain: Codable, Equatable, Sendable {
    case unsigned(lower: UInt64, upper: UInt64)
    case signed(lower: Int64, upper: Int64)
}

enum Z3ConstraintSolverError: LocalizedError, Equatable {
    case unavailable
    case invalidBitWidth(Int)
    case invalidDomain(String)
    case unknownVariable(String)
    case malformedModel
    case unknown(String)
    case queryTooLarge

    var errorDescription: String? {
        switch self {
        case .unavailable: UnbinL10n.t("Z3 not found; install Z3 or use finite enumeration for small domains.", "没有找到 Z3；请安装 Z3，或对小输入域使用有限枚举后端。")
        case .invalidBitWidth(let width): UnbinL10n.t("Invalid bit-vector width \(width) (supported: 1...64).", "位向量宽度无效：\(width)（支持 1…64）。")
        case .invalidDomain(let name): UnbinL10n.t("Bit-vector domain for \(name) is empty or out of bounds.", "变量 \(name) 的位向量输入域越界或为空。")
        case .unknownVariable(let name): UnbinL10n.t("SMT constraint references undeclared variable \(name).", "SMT 约束引用了未声明变量：\(name)。")
        case .malformedModel: UnbinL10n.t("Z3 returned a malformed bit-vector model.", "Z3 返回了无法解析的位向量模型。")
        case .unknown(let reason): UnbinL10n.t("Z3 failed to solve constraint: \(reason)", "Z3 无法判定此约束：\(reason)")
        case .queryTooLarge: UnbinL10n.t("SMT query exceeds 1 MiB safety limit.", "SMT 查询超过 1 MiB 安全上限。")
        }
    }
}

/// Bounded SMT-LIB QF_BV adapter. It solves only the supplied predicate and explicit input ranges;
/// it does not model machine state, memory, APIs, or prove reachability in the native program.
enum Z3ConstraintSolver {
    private struct Tool {
        var path: String
        var version: String
    }

    static func isAvailable() -> Bool { (try? tool()) != nil }

    static func diagnosticIssue() -> String? {
        do {
            _ = try tool()
            return nil
        } catch {
            return UnbinL10n.t("Z3 not detected (brew install z3); Deep constraint solving unavailable.", "未检测到本机 Z3 求解器（z3），深度模式分支约束求解不可用。可通过 brew install z3 安装。")
        }
    }

    static func solve(domains: [String: Z3InputDomain], constraints: [ConstraintPredicate],
                      semantics: Z3IntegerSemantics, bitWidth: Int = 64,
                      timeout: TimeInterval = 20,
                      cancellationToken: ProcessCancellationToken? = nil) throws -> ConstraintSolution? {
        try solveWithMetadata(domains: domains, constraints: constraints, semantics: semantics,
            bitWidth: bitWidth, timeout: timeout, cancellationToken: cancellationToken).solution
    }

    static func solveWithMetadata(domains: [String: Z3InputDomain], constraints: [ConstraintPredicate],
                                  semantics: Z3IntegerSemantics, bitWidth: Int = 64,
                                  timeout: TimeInterval = 20,
                                  cancellationToken: ProcessCancellationToken? = nil) throws -> ConstraintSolveOutcome {
        guard (1...64).contains(bitWidth) else { throw Z3ConstraintSolverError.invalidBitWidth(bitWidth) }
        guard !domains.isEmpty else { throw ConstraintSolverError.emptyDomain }
        guard domains.count <= 128 else { throw Z3ConstraintSolverError.queryTooLarge }
        guard timeout.isFinite, timeout > 0 else { throw Z3ConstraintSolverError.unknown("solver timeout must be finite and positive") }
        let names = domains.keys.sorted()
        let symbols = Dictionary(uniqueKeysWithValues: names.enumerated().map { ($0.element, "v\($0.offset)") })
        let mask = bitWidth == 64 ? UInt64.max : (UInt64(1) << bitWidth) - 1
        for (name, domain) in domains {
            switch domain {
            case .unsigned(let lower, let upper):
                guard semantics == .unsignedBitVector, lower <= upper, upper <= mask else {
                    throw Z3ConstraintSolverError.invalidDomain(name)
                }
            case .signed(let lower, let upper):
                let minimum = bitWidth == 64 ? Int64.min : -(Int64(1) << (bitWidth - 1))
                let maximum = bitWidth == 64 ? Int64.max : (Int64(1) << (bitWidth - 1)) - 1
                guard semantics == .signedBitVector, lower <= upper, lower >= minimum, upper <= maximum else {
                    throw Z3ConstraintSolverError.invalidDomain(name)
                }
            }
        }
        for variable in Set(constraints.flatMap(variables(in:))) where domains[variable] == nil {
            throw Z3ConstraintSolverError.unknownVariable(variable)
        }
        guard !constraints.contains(where: { containsZeroModulo($0, width: bitWidth) }) else {
            throw ConstraintSolverError.invalidModulo
        }

        var lines = [
            "(set-logic QF_BV)",
            "(set-option :print-success false)",
            "(set-option :pp.bv-literals false)",
            "(set-option :timeout \(max(1, Int(timeout * 1000))) )"
        ]
        for name in names { lines.append("(declare-fun \(symbols[name]!) () (_ BitVec \(bitWidth)))") }
        for name in names {
            let symbol = symbols[name]!
            switch domains[name]! {
            case .unsigned(let lower, let upper):
                lines.append("(assert (bvuge \(symbol) \(literal(lower, width: bitWidth))))")
                lines.append("(assert (bvule \(symbol) \(literal(upper, width: bitWidth))))")
            case .signed(let lower, let upper):
                lines.append("(assert (bvsge \(symbol) \(literal(UInt64(bitPattern: lower), width: bitWidth))))")
                lines.append("(assert (bvsle \(symbol) \(literal(UInt64(bitPattern: upper), width: bitWidth))))")
            }
        }
        for constraint in constraints {
            lines.append("(assert \(try predicate(constraint, symbols: symbols, width: bitWidth, semantics: semantics)))")
        }
        lines.append("(check-sat)")
        lines.append("(get-value (\(names.map { symbols[$0]! }.joined(separator: " "))))")
        let query = lines.joined(separator: "\n") + "\n"
        guard query.utf8.count <= 1_048_576 else { throw Z3ConstraintSolverError.queryTooLarge }

        let selectedTool = try tool()
        let solverMetadata = ConstraintSolverRunMetadata(method: "Z3 SMT-LIB QF_BV",
            version: selectedTool.version,
            querySHA256: SHA256.hash(data: Data(query.utf8)).map { String(format: "%02x", $0) }.joined(),
            bitWidth: bitWidth, signedness: semantics.rawValue)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("RevoReverse-Z3-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("query.smt2")
        try Data(query.utf8).write(to: input, options: .atomic)
        let result = try ProcessRunner.run(selectedTool.path, ["-smt2", input.path], timeout: timeout,
                                           cancellationToken: cancellationToken)
        let outputLines = result.stdout.split(whereSeparator: \.isNewline).map(String.init)
        guard let status = outputLines.first(where: { ["sat", "unsat", "unknown"].contains($0.trimmingCharacters(in: .whitespaces)) })?
                .trimmingCharacters(in: .whitespaces) else {
            throw Z3ConstraintSolverError.unknown(String(result.stdout.suffix(1200)))
        }
        if status == "unsat" { return ConstraintSolveOutcome(solution: nil, solverMetadata: solverMetadata) }
        guard result.status == 0 else {
            throw Z3ConstraintSolverError.unknown(String((result.stderr + result.stdout).suffix(1200)))
        }
        guard status == "sat" else { throw Z3ConstraintSolverError.unknown(String(result.stdout.suffix(1200))) }

        var values: [String: UInt64] = [:]
        let modelPattern = try NSRegularExpression(pattern: #"\(v([0-9]+)\s+\(_ bv([0-9]+) ([0-9]+)\)\)"#)
        let output = result.stdout as NSString
        for match in modelPattern.matches(in: result.stdout, range: NSRange(location: 0, length: output.length)) {
            guard match.numberOfRanges == 4,
                  let index = Int(output.substring(with: match.range(at: 1)), radix: 10), names.indices.contains(index),
                  let value = UInt64(output.substring(with: match.range(at: 2)), radix: 10),
                  Int(output.substring(with: match.range(at: 3)), radix: 10) == bitWidth else { continue }
            values[names[index]] = value & mask
        }
        guard values.count == names.count else { throw Z3ConstraintSolverError.malformedModel }

        let solution = ConstraintSolution(inputs: values, assignmentsExamined: 0,
            domainSize: domainCardinality(domains), solvingMethod: "Z3 SMT-LIB QF_BV",
            solverVersion: selectedTool.version,
            querySHA256: solverMetadata.querySHA256,
            bitWidth: bitWidth, signedness: semantics.rawValue)
        guard validate(solution, domains: domains, constraints: constraints, semantics: semantics, bitWidth: bitWidth) else {
            throw Z3ConstraintSolverError.malformedModel
        }
        return ConstraintSolveOutcome(solution: solution, solverMetadata: solverMetadata)
    }

    static func validate(_ solution: ConstraintSolution, domains: [String: Z3InputDomain],
                         constraints: [ConstraintPredicate], semantics: Z3IntegerSemantics,
                         bitWidth: Int) -> Bool {
        guard solution.inputs.count == domains.count else { return false }
        let mask = bitWidth == 64 ? UInt64.max : (UInt64(1) << bitWidth) - 1
        guard solution.inputs.values.allSatisfy({ $0 <= mask }) else { return false }
        for (name, input) in solution.inputs {
            guard let domain = domains[name] else { return false }
            switch domain {
            case .unsigned(let lower, let upper):
                guard semantics == .unsignedBitVector, input >= lower, input <= upper else { return false }
            case .signed(let lower, let upper):
                let value = signedValue(input, width: bitWidth)
                guard semantics == .signedBitVector, value >= lower, value <= upper else { return false }
            }
        }
        return constraints.allSatisfy { evaluate($0, inputs: solution.inputs, width: bitWidth, semantics: semantics) == true }
    }

    private static func tool() throws -> Tool {
        let environment = ProcessInfo.processInfo.environment
        let candidates = [environment["REVO_Z3_PATH"], "/opt/homebrew/bin/z3", "/usr/local/bin/z3"].compactMap { $0 }
        guard let path = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            throw Z3ConstraintSolverError.unavailable
        }
        let result = try ProcessRunner.run(path, ["--version"], timeout: 5)
        guard result.status == 0,
              let version = result.stdout.split(whereSeparator: \.isWhitespace).dropFirst(2).first.map(String.init) else {
            throw Z3ConstraintSolverError.unavailable
        }
        return Tool(path: path, version: version)
    }

    private static func literal(_ value: UInt64, width: Int) -> String {
        let mask = width == 64 ? UInt64.max : (UInt64(1) << width) - 1
        return "(_ bv\(value & mask) \(width))"
    }

    private static func signedValue(_ value: UInt64, width: Int) -> Int64 {
        guard width < 64 else { return Int64(bitPattern: value) }
        let sign = UInt64(1) << (width - 1)
        let mask = (UInt64(1) << width) - 1
        let narrowed = value & mask
        return Int64(bitPattern: narrowed & sign == 0 ? narrowed : narrowed | ~mask)
    }

    private static func predicate(_ value: ConstraintPredicate, symbols: [String: String], width: Int,
                                  semantics: Z3IntegerSemantics) throws -> String {
        return switch value {
        case .equal(let a, let b): "(= \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .notEqual(let a, let b): "(not (= \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics))))"
        case .greaterThan(let a, let b): "(\(semantics == .signedBitVector ? "bvsgt" : "bvugt") \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .greaterThanOrEqual(let a, let b): "(\(semantics == .signedBitVector ? "bvsge" : "bvuge") \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .lessThan(let a, let b): "(\(semantics == .signedBitVector ? "bvslt" : "bvult") \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .lessThanOrEqual(let a, let b): "(\(semantics == .signedBitVector ? "bvsle" : "bvule") \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .all(let values):
            values.isEmpty ? "true" : (values.count == 1 ? try predicate(values[0], symbols: symbols, width: width, semantics: semantics) : "(and \(try values.map { try predicate($0, symbols: symbols, width: width, semantics: semantics) }.joined(separator: " ")))")
        case .any(let values):
            values.isEmpty ? "false" : (values.count == 1 ? try predicate(values[0], symbols: symbols, width: width, semantics: semantics) : "(or \(try values.map { try predicate($0, symbols: symbols, width: width, semantics: semantics) }.joined(separator: " ")))")
        case .not(let nested): "(not \(try predicate(nested, symbols: symbols, width: width, semantics: semantics)))"
        }
    }

    private static func expression(_ value: ConstraintValue, symbols: [String: String], width: Int,
                                   semantics: Z3IntegerSemantics) throws -> String {
        switch value {
        case .variable(let name):
            guard let symbol = symbols[name] else { throw Z3ConstraintSolverError.unknownVariable(name) }
            return symbol
        case .constant(let value): return literal(value, width: width)
        case .signedConstant(let value): return literal(UInt64(bitPattern: value), width: width)
        case .add(let a, let b): return "(bvadd \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .subtract(let a, let b): return "(bvsub \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .multiply(let a, let b): return "(bvmul \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .modulo(let value, let divisor):
            let op = semantics == .signedBitVector ? "bvsrem" : "bvurem"
            return "(\(op) \(try expression(value, symbols: symbols, width: width, semantics: semantics)) \(literal(divisor, width: width)))"
        case .signedModulo(let value, let divisor):
            return "(bvsrem \(try expression(value, symbols: symbols, width: width, semantics: semantics)) \(literal(UInt64(bitPattern: divisor), width: width)))"
        case .bitAnd(let value, let mask):
            return "(bvand \(try expression(value, symbols: symbols, width: width, semantics: semantics)) \(literal(mask, width: width)))"
        case .bitAndExpr(let a, let b):
            return "(bvand \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .bitOr(let a, let b):
            return "(bvor \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .bitXor(let a, let b):
            return "(bvxor \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .shiftLeft(let a, let b):
            return "(bvshl \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        case .shiftRight(let a, let b):
            let op = semantics == .signedBitVector ? "bvashr" : "bvlshr"
            return "(\(op) \(try expression(a, symbols: symbols, width: width, semantics: semantics)) \(try expression(b, symbols: symbols, width: width, semantics: semantics)))"
        }
    }

    private static func variables(in predicate: ConstraintPredicate) -> [String] {
        switch predicate {
        case .equal(let a, let b), .notEqual(let a, let b), .greaterThan(let a, let b),
             .greaterThanOrEqual(let a, let b), .lessThan(let a, let b), .lessThanOrEqual(let a, let b):
            variables(in: a) + variables(in: b)
        case .all(let values), .any(let values): values.flatMap(variables(in:))
        case .not(let value): variables(in: value)
        }
    }

    private static func variables(in value: ConstraintValue) -> [String] {
        switch value {
        case .variable(let name): [name]
        case .constant, .signedConstant: []
        case .add(let a, let b), .subtract(let a, let b), .multiply(let a, let b),
             .bitAndExpr(let a, let b), .bitOr(let a, let b), .bitXor(let a, let b),
             .shiftLeft(let a, let b), .shiftRight(let a, let b):
            variables(in: a) + variables(in: b)
        case .modulo(let value, _), .signedModulo(let value, _), .bitAnd(let value, _): variables(in: value)
        }
    }

    private static func containsZeroModulo(_ predicate: ConstraintPredicate, width: Int) -> Bool {
        switch predicate {
        case .equal(let a, let b), .notEqual(let a, let b), .greaterThan(let a, let b),
             .greaterThanOrEqual(let a, let b), .lessThan(let a, let b), .lessThanOrEqual(let a, let b):
            containsZeroModulo(a, width: width) || containsZeroModulo(b, width: width)
        case .all(let values), .any(let values): values.contains { containsZeroModulo($0, width: width) }
        case .not(let value): containsZeroModulo(value, width: width)
        }
    }

    private static func containsZeroModulo(_ value: ConstraintValue, width: Int) -> Bool {
        let mask = width == 64 ? UInt64.max : (UInt64(1) << width) - 1
        switch value {
        case .variable, .constant, .signedConstant: return false
        case .add(let a, let b), .subtract(let a, let b), .multiply(let a, let b),
             .bitAndExpr(let a, let b), .bitOr(let a, let b), .bitXor(let a, let b),
             .shiftLeft(let a, let b), .shiftRight(let a, let b):
            return containsZeroModulo(a, width: width) || containsZeroModulo(b, width: width)
        case .modulo(let nested, let divisor):
            return (divisor & mask) == 0 || containsZeroModulo(nested, width: width)
        case .signedModulo(let nested, let divisor):
            return (UInt64(bitPattern: divisor) & mask) == 0 || containsZeroModulo(nested, width: width)
        case .bitAnd(let nested, _):
            return containsZeroModulo(nested, width: width)
        }
    }

    private static func domainCardinality(_ domains: [String: Z3InputDomain]) -> Int {
        var total = 1
        for domain in domains.values {
            let count: UInt64
            switch domain {
            case .unsigned(let lower, let upper):
                let (span, overflow) = upper.subtractingReportingOverflow(lower)
                let (inclusive, addOverflow) = span.addingReportingOverflow(1)
                if overflow || addOverflow { return Int.max }
                count = inclusive
            case .signed(let lower, let upper):
                let (span, overflow) = upper.subtractingReportingOverflow(lower)
                let (inclusive, addOverflow) = span.addingReportingOverflow(1)
                if overflow || addOverflow { return Int.max }
                count = UInt64(inclusive)
            }
            guard count <= UInt64(Int.max), total <= Int.max / Int(count) else { return Int.max }
            total *= Int(count)
        }
        return total
    }

    private static func evaluate(_ predicate: ConstraintPredicate, inputs: [String: UInt64], width: Int,
                                 semantics: Z3IntegerSemantics) -> Bool? {
        func value(_ expression: ConstraintValue) -> UInt64? {
            let mask = width == 64 ? UInt64.max : (UInt64(1) << width) - 1
            switch expression {
            case .variable(let name): return inputs[name]
            case .constant(let constant): return constant & mask
            case .signedConstant(let constant): return UInt64(bitPattern: constant) & mask
            case .add(let a, let b): guard let x = value(a), let y = value(b) else { return nil }; return (x &+ y) & mask
            case .subtract(let a, let b): guard let x = value(a), let y = value(b) else { return nil }; return (x &- y) & mask
            case .multiply(let a, let b): guard let x = value(a), let y = value(b) else { return nil }; return (x &* y) & mask
            case .modulo(let v, let divisor):
                let maskedDivisor = divisor & mask
                guard maskedDivisor != 0, let x = value(v) else { return nil }
                if semantics == .signedBitVector {
                    let left = signedValue(x, width: width)
                    let right = signedValue(maskedDivisor, width: width)
                    guard right != 0 else { return nil }
                    if left == .min && right == -1 { return 0 }
                    return UInt64(bitPattern: left % right) & mask
                }
                return x % maskedDivisor
            case .signedModulo(let v, let divisor):
                let right = signedValue(UInt64(bitPattern: divisor), width: width)
                guard right != 0, let x = value(v) else { return nil }
                let left = signedValue(x, width: width)
                if left == .min && right == -1 { return 0 }
                return UInt64(bitPattern: left % right) & mask
            case .bitAnd(let v, let bitMask): guard let x = value(v) else { return nil }; return x & bitMask & mask
            case .bitAndExpr(let a, let b): guard let x = value(a), let y = value(b) else { return nil }; return (x & y) & mask
            case .bitOr(let a, let b): guard let x = value(a), let y = value(b) else { return nil }; return (x | y) & mask
            case .bitXor(let a, let b): guard let x = value(a), let y = value(b) else { return nil }; return (x ^ y) & mask
            case .shiftLeft(let a, let b):
                guard let x = value(a), let y = value(b) else { return nil }
                return y >= UInt64(width) ? 0 : ((x << y) & mask)
            case .shiftRight(let a, let b):
                guard let x = value(a), let y = value(b) else { return nil }
                if semantics == .signedBitVector {
                    let signedX = signedValue(x, width: width)
                    if y >= UInt64(width) { return signedX < 0 ? mask : 0 }
                    return UInt64(bitPattern: signedX >> Int64(y)) & mask
                }
                return y >= UInt64(width) ? 0 : ((x >> y) & mask)
            }
        }
        switch predicate {
        case .equal(let a, let b): guard let x = value(a), let y = value(b) else { return nil }; return x == y
        case .notEqual(let a, let b): guard let x = value(a), let y = value(b) else { return nil }; return x != y
        case .greaterThan(let a, let b), .greaterThanOrEqual(let a, let b), .lessThan(let a, let b), .lessThanOrEqual(let a, let b):
            guard let x = value(a), let y = value(b) else { return nil }
            let lhs = semantics == .signedBitVector ? signedValue(x, width: width) : 0
            let rhs = semantics == .signedBitVector ? signedValue(y, width: width) : 0
            switch predicate {
            case .greaterThan: return semantics == .signedBitVector ? lhs > rhs : x > y
            case .greaterThanOrEqual: return semantics == .signedBitVector ? lhs >= rhs : x >= y
            case .lessThan: return semantics == .signedBitVector ? lhs < rhs : x < y
            default: return semantics == .signedBitVector ? lhs <= rhs : x <= y
            }
        case .all(let values): return values.allSatisfy { evaluate($0, inputs: inputs, width: width, semantics: semantics) == true }
        case .any(let values): return values.contains { evaluate($0, inputs: inputs, width: width, semantics: semantics) == true }
        case .not(let value): return evaluate(value, inputs: inputs, width: width, semantics: semantics).map(!)
        }
    }
}
