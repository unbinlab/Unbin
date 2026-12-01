import Foundation
import CryptoKit

extension SourceProjectGenerator {
    static func locateCallParenSpan(in line: String, column: Int) -> (open: String.Index, close: String.Index)? {
        let chars = Array(line)
        guard !chars.isEmpty else { return nil }
        let clampedCol = max(0, min(column - 1, chars.count - 1))

        // First, try walking backward from `clampedCol` to find an enclosing unmatched `(`.
        // If clang's caret points directly at the call's closing `)` (e.g. `too few arguments`),
        // start one character earlier so that `)` is not mistaken for a nested pair.
        var openPos: Int?
        var depth = 0
        var scanStart = clampedCol
        if chars[clampedCol] == ")" && clampedCol > 0 {
            scanStart = clampedCol - 1
        } else if chars[clampedCol] == "(" && clampedCol > 0 {
            // If clang's caret points at a cast `(long)` or parenthesized excess argument
            // (preceded by `,` or another non-identifier token), step back to find the enclosing call `(`.
            var prev = clampedCol - 1
            while prev > 0 && (chars[prev] == " " || chars[prev] == "\t") { prev -= 1 }
            let prevCh = chars[prev]
            if !(prevCh.isLetter || prevCh.isNumber || prevCh == "_" || prevCh == ")") {
                scanStart = clampedCol - 1
            }
        }
        for i in stride(from: scanStart, through: 0, by: -1) {
            let ch = chars[i]
            if ch == ")" {
                depth += 1
            } else if ch == "(" {
                if depth == 0 {
                    openPos = i
                    break
                }
                depth -= 1
            }
        }

        // If the diagnostic points to the callee identifier right before `(`, scan forward from `clampedCol`.
        if openPos == nil {
            for i in clampedCol..<chars.count {
                if chars[i] == "(" {
                    openPos = i
                    break
                }
                if chars[i] == ";" {
                    break
                }
            }
        }

        guard let start = openPos else { return nil }

        // Walk forward from `start` to find the matching `)` while respecting string literals.
        var forwardDepth = 0
        var inString = false
        var escaped = false
        for i in start..<chars.count {
            let ch = chars[i]
            if escaped {
                escaped = false
                continue
            }
            if inString {
                if ch == "\\" { escaped = true }
                else if ch == "\"" { inString = false }
                continue
            }
            if ch == "\"" {
                inString = true
            } else if ch == "(" {
                forwardDepth += 1
            } else if ch == ")" {
                forwardDepth -= 1
                if forwardDepth == 0 {
                    let openIdx = line.index(line.startIndex, offsetBy: start)
                    let closeIdx = line.index(line.startIndex, offsetBy: i)
                    return (openIdx, closeIdx)
                }
            }
        }
        return nil
    }

    static func locateMultilineCallParenSpan(
        in fileLines: [String],
        lineIndex: Int,
        column: Int
    ) -> (startLine: Int, endLine: Int, openOffsetInWindow: Int, closeOffsetInWindow: Int, windowText: String)? {
        guard lineIndex >= 0, lineIndex < fileLines.count else { return nil }
        let startLine = max(0, lineIndex - 3)
        let endLine = min(fileLines.count - 1, lineIndex + 8)
        let windowLines = Array(fileLines[startLine...endLine])
        let windowText = windowLines.joined(separator: "\n")
        var lineOffset = 0
        for idx in startLine..<lineIndex {
            lineOffset += fileLines[idx].count + 1
        }
        let targetCol = lineOffset + max(1, column)
        guard let span = locateCallParenSpan(in: windowText, column: targetCol) else { return nil }
        let openOff = windowText.distance(from: windowText.startIndex, to: span.open)
        let closeOff = windowText.distance(from: windowText.startIndex, to: span.close)
        return (startLine, endLine, openOff, closeOff, windowText)
    }

    /// Computes a deterministic SHA-256 digest of the mutable source files (`recovered.h` + `core.c`).
    static func sourceStateDigest(header: String, impl: String) -> String {
        let combined = header + "\u{0}" + impl
        return SHA256.hash(data: Data(combined.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Computes a deterministic SHA-256 digest across all tracked mutable source files in a multi-module project.
    static func sourceStateDigest(files: [URL: String]) -> String {
        let combined = files.sorted { $0.key.path < $1.key.path }
            .map { "\($0.key.lastPathComponent)\u{1}\($0.value)" }
            .joined(separator: "\u{0}")
        return SHA256.hash(data: Data(combined.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Counts distinct compiler/linker error diagnostics in `make` output.
    static func countDiagnosticErrors(in diagnostics: String) -> Int {
        var count = 0
        for line in diagnostics.components(separatedBy: .newlines) {
            if line.contains(": error:") || line.contains(": fatal error:") {
                count += 1
            } else if line.contains(", referenced from:") {
                count += 1
            }
        }
        if count == 0 && !diagnostics.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return 1
        }
        return count
    }

    /// Extracts concise unresolved error lines for actionable failure reporting.
    static func summarizeUnresolvedDiagnostics(_ diagnostics: String, maxLines: Int = 5) -> [String] {
        var lines: [String] = []
        for raw in diagnostics.components(separatedBy: .newlines) {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.contains(": error:")
                || trimmed.contains(": fatal error:")
                || trimmed.contains("Undefined symbols for architecture")
                || trimmed.contains(", referenced from:") {
                lines.append(trimmed)
                if lines.count >= maxLines { break }
            }
        }
        return lines
    }

    /// Extracts symbol names reported with `error: conflicting types for '<sym>'`.
    static func extractConflictingTypeSymbols(from diagnostics: String) -> Set<String> {
        var names = Set<String>()
        let pattern = #"error: conflicting types for '([A-Za-z_][A-Za-z0-9_]*)'"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return names }
        let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
        for match in regex.matches(in: diagnostics, options: [], range: range) {
            guard match.numberOfRanges >= 2,
                  let nameRange = Range(match.range(at: 1), in: diagnostics) else { continue }
            names.insert(String(diagnostics[nameRange]))
        }
        return names
    }

    /// Idempotently inserts a typedef line near the top of `include/recovered.h` (right after `#define UNBIN_RECOVERED_H`
    /// or `#include` directives) so forward declarations in the header can reference the type.
    private static func insertTypedefNearHeaderTop(_ line: String, into header: inout String) -> Bool {
        if header.contains(line) {
            return false
        }
        let anchors = [
            "typedef uint8_t undefined;",
            "#include <stdint.h>",
            "#define UNBIN_RECOVERED_H",
        ]
        for anchor in anchors {
            if let range = header.range(of: anchor) {
                header.insert(contentsOf: "\n\(line)", at: range.upperBound)
                return true
            }
        }
        return insertBeforeHeaderGuard(line, into: &header)
    }

    /// Idempotently inserts a declaration line before `#endif /* UNBIN_RECOVERED_H */` (or appends if guard is absent).
    /// Returns `true` only when `header` was actually modified.
    private static func insertBeforeHeaderGuard(_ line: String, into header: inout String) -> Bool {
        if header.contains(line) {
            return false
        }
        let guardMarker = "#endif /* UNBIN_RECOVERED_H */"
        if header.contains(guardMarker) {
            header = header.replacingOccurrences(of: guardMarker, with: "\(line)\n\(guardMarker)")
        } else {
            if !header.hasSuffix("\n") { header.append("\n") }
            header.append("\(line)\n")
        }
        return true
    }

    /// Parses real clang diagnostics and applies targeted, deterministic, idempotent repairs to
    /// `include/recovered.h`, `src/globals.c`, `src/core.c`, and any partitioned `src/<module>.c` files.
    static func applyCompilerRepairs(
        diagnostics: String,
        project: GeneratedSourceProject,
        blockedDeclarations: Set<String> = []
    ) throws -> [String] {
        var applied: [String] = []
        let originalHeader = try String(contentsOf: project.headerURL, encoding: .utf8)
        var header = originalHeader

        var implURLByRelPath: [String: URL] = [:]
        var originalImpls: [String: String] = [:]
        var impls: [String: String] = [:]
        for url in project.allImplementationURLs {
            let relPath = "src/\(url.lastPathComponent)"
            implURLByRelPath[relPath] = url
            let content = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
            originalImpls[relPath] = content
            impls[relPath] = content
        }
        let globalsRelPath = project.globalsURL.map { "src/\($0.lastPathComponent)" }
        let sortedImplKeys = impls.keys.sorted()

        let conflictingInPass = extractConflictingTypeSymbols(from: diagnostics)
        let effectiveBlocked = blockedDeclarations.union(conflictingInPass)
        var mutatedImplLinesByFile: [String: Set<Int>] = [:]

        applyHeaderTypeAndMainRepairs(
            diagnostics: diagnostics,
            header: &header,
            impls: &impls,
            sortedImplKeys: sortedImplKeys,
            applied: &applied
        )
        applyCallsiteArityRepairs(
            diagnostics: diagnostics,
            header: &header,
            impls: &impls,
            mutatedImplLinesByFile: &mutatedImplLinesByFile,
            applied: &applied
        )
        applyUndeclaredSymbolAndLinkerRepairs(
            diagnostics: diagnostics,
            header: &header,
            impls: &impls,
            sortedImplKeys: sortedImplKeys,
            globalsRelPath: globalsRelPath,
            conflictingInPass: conflictingInPass,
            effectiveBlocked: effectiveBlocked,
            applied: &applied
        )
        applyTailCallAndVectorLaneRepairs(
            diagnostics: diagnostics,
            header: &header,
            impls: &impls,
            sortedImplKeys: sortedImplKeys,
            applied: &applied
        )

        let anyImplChanged = sortedImplKeys.contains { impls[$0] != originalImpls[$0] }
        guard header != originalHeader || anyImplChanged else {
            return []
        }
        if !applied.isEmpty {
            if header != originalHeader {
                try header.write(to: project.headerURL, atomically: true, encoding: .utf8)
            }
            for relPath in sortedImplKeys {
                if let updated = impls[relPath], updated != originalImpls[relPath], let url = implURLByRelPath[relPath] {
                    try updated.write(to: url, atomically: true, encoding: .utf8)
                }
            }
        }
        return applied
    }

    /// Returns true when an undeclared global identifier is passed to `setjmp`/`longjmp`
    /// so Repair 6 allocates a full `jmp_buf` instead of an 8-byte `int64_t` scalar.

    private static func applyHeaderTypeAndMainRepairs(
        diagnostics: String,
        header: inout String,
        impls: inout [String: String],
        sortedImplKeys: [String],
        applied: inout [String]
    ) {
        // Repair 1: Ghidra `code *` function pointer typedef (must be a function type, not `void`, so `(*fp)(...)` compiles)
        if diagnostics.contains("unknown type name 'code'") {
            if insertBeforeHeaderGuard("typedef int64_t code();", into: &header) {
                applied.append("Added typedef int64_t code(); to recovered.h")
            }
        } else if diagnostics.contains("called object type 'code'") && header.contains("typedef void code;") {
            header = header.replacingOccurrences(of: "typedef void code;", with: "typedef int64_t code();")
            applied.append("Upgraded typedef void code; to typedef int64_t code(); in recovered.h")
        }

        // Repair 2: Ghidra `ulong` / `uint` / `bool` or `undefined16`
        if diagnostics.contains("unknown type name 'undefined16'") {
            if insertBeforeHeaderGuard("typedef __uint128_t undefined16;", into: &header) {
                applied.append("Added typedef __uint128_t undefined16; to recovered.h")
            }
        }

        // Repair 2b: Generic unknown type names emitted by Ghidra (e.g. `uLong`, `uInt`, `Bytef`, library typedefs)
        let unknownTypePattern = #"error: unknown type name '([A-Za-z_][A-Za-z0-9_]*)'"#
        if let regex = try? NSRegularExpression(pattern: unknownTypePattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var handledTypes: Set<String> = ["code", "undefined16"]
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 2,
                      let typeRange = Range(match.range(at: 1), in: diagnostics) else { continue }
                let typeName = String(diagnostics[typeRange])
                guard !handledTypes.contains(typeName) else { continue }
                handledTypes.insert(typeName)
                let underlying = (typeName == "uLong") ? "unsigned long" : "uint64_t"
                let decl = "typedef \(underlying) \(typeName);"
                if insertTypedefNearHeaderTop(decl, into: &header) {
                    applied.append("Added `\(decl)` to recovered.h")
                }
            }
        }

        // Repair 3: Conflicting types for `main` (e.g. Ghidra emits `undefined8 main(...)` instead of `int main(...)`)
        if diagnostics.contains("'main' must return 'int'")
            || diagnostics.contains("return type of 'main' is not 'int'")
            || diagnostics.contains("conflicting types for 'main'") {
            for relPath in sortedImplKeys {
                guard let current = impls[relPath] else { continue }
                let fixed = current.replacingOccurrences(of: "undefined8 main(", with: "int main(")
                    .replacingOccurrences(of: "undefined4 main(", with: "int main(")
                    .replacingOccurrences(of: "ulong main(", with: "int main(")
                    .replacingOccurrences(of: "long main(", with: "int main(")
                if fixed != current {
                    impls[relPath] = fixed
                    applied.append("Normalized main() return type to int in \(relPath)")
                }
            }
        }

        // Repair 4: Remove duplicate `int main(...)` forward declaration if accidentally emitted
        if diagnostics.contains("redefinition of") && header.contains("main(") {
            let filtered = header.components(separatedBy: .newlines)
                .filter { !$0.contains(" main(") && !$0.hasPrefix("main(") }
                .joined(separator: "\n")
            if filtered != header {
                header = filtered
                applied.append("Removed conflicting main() forward declaration from recovered.h")
            }
        }

    }

    private static func applyCallsiteArityRepairs(
        diagnostics: String,
        header: inout String,
        impls: inout [String: String],
        mutatedImplLinesByFile: inout [String: Set<Int>],
        applied: inout [String]
    ) {
        // Repair 5: Trim extra dead/caller-save register arguments emitted by Ghidra at callsites
        // e.g. `src/core.c:74:35: error: too many arguments to function call, expected single argument 'param_1', have 2 arguments`
        // or   `src/core.c:57:16: error: too many arguments to function call, expected 0, have 1`
        let tooManyPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: too many arguments to function call, expected (single|\d+)"#
        if let regex = try? NSRegularExpression(pattern: tooManyPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            let matches = regex.matches(in: diagnostics, options: [], range: range)
            if !matches.isEmpty {
                let parsedMatches: [(relPath: String, lineNo: Int, colNo: Int, expectedArity: Int)] = matches.compactMap { match in
                    guard match.numberOfRanges >= 5,
                          let fileRange = Range(match.range(at: 1), in: diagnostics),
                          let lineRange = Range(match.range(at: 2), in: diagnostics),
                          let colRange = Range(match.range(at: 3), in: diagnostics),
                          let arityRange = Range(match.range(at: 4), in: diagnostics),
                          let lineNo = Int(diagnostics[lineRange]),
                          let colNo = Int(diagnostics[colRange]) else { return nil }
                    let rawRel = String(diagnostics[fileRange])
                    let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                    let expectedArity = diagnostics[arityRange] == "single" ? 1 : (Int(diagnostics[arityRange]) ?? 1)
                    return (relPath, lineNo, colNo, expectedArity)
                }.sorted { ($0.relPath, $0.lineNo, $0.colNo) > ($1.relPath, $1.lineNo, $1.colNo) }

                for item in parsedMatches {
                    guard let current = impls[item.relPath] else { continue }
                    var fileLines = current.components(separatedBy: .newlines)
                    guard item.lineNo >= 1, item.lineNo <= fileLines.count else { continue }
                    let line = fileLines[item.lineNo - 1]
                    if let span = locateCallParenSpan(in: line, column: item.colNo) {
                        let argsStr = String(line[line.index(after: span.open)..<span.close])
                        let args = splitTopLevelArguments(argsStr)
                        if args.count > item.expectedArity {
                            // On ARM64 Ghidra often prepends a dead register before the actual local variable argument;
                            // keeping the trailing `expectedArity` arguments preserves the loaded parameter variable.
                            let trimmedArgs = item.expectedArity == 0 ? "" : args.suffix(item.expectedArity).joined(separator: ", ")
                            let fixedLine = String(line[...span.open]) + trimmedArgs + String(line[span.close...])
                            if fixedLine != line {
                                fileLines[item.lineNo - 1] = fixedLine
                                impls[item.relPath] = fileLines.joined(separator: "\n")
                                mutatedImplLinesByFile[item.relPath, default: []].insert(item.lineNo)
                                applied.append("Trimmed extra Ghidra callsite argument(s) on \(item.relPath):\(item.lineNo) to arity \(item.expectedArity)")
                            }
                        }
                    } else if let ml = locateMultilineCallParenSpan(in: fileLines, lineIndex: item.lineNo - 1, column: item.colNo) {
                        let wt = ml.windowText
                        let openIdx = wt.index(wt.startIndex, offsetBy: ml.openOffsetInWindow)
                        let closeIdx = wt.index(wt.startIndex, offsetBy: ml.closeOffsetInWindow)
                        let argsStr = String(wt[wt.index(after: openIdx)..<closeIdx])
                        let args = splitTopLevelArguments(argsStr)
                        if args.count > item.expectedArity {
                            let trimmedArgs = item.expectedArity == 0 ? "" : args.suffix(item.expectedArity).joined(separator: ", ")
                            let fixedWindow = String(wt[...openIdx]) + trimmedArgs + String(wt[closeIdx...])
                            if fixedWindow != wt {
                                let replacementLines = fixedWindow.components(separatedBy: .newlines)
                                fileLines.replaceSubrange(ml.startLine...ml.endLine, with: replacementLines)
                                impls[item.relPath] = fileLines.joined(separator: "\n")
                                for ln in (ml.startLine + 1)...(ml.endLine + 1) {
                                    mutatedImplLinesByFile[item.relPath, default: []].insert(ln)
                                }
                                applied.append("Trimmed extra Ghidra multiline callsite argument(s) on \(item.relPath):\(item.lineNo) to arity \(item.expectedArity)")
                            }
                        }
                    }
                }
            }
        }

        // Repair 5b: Pad missing arguments when Ghidra omits a register argument at a callsite
        // e.g. `src/core.c:42:12: error: too few arguments to function call, expected 2, have 1`
        // or   `src/core.c:71:23: error: too few arguments to function call, single argument 'param_1' was not specified`
        let tooFewPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: too few arguments to function call, (?:expected )?(?:at least )?(single|\d+)"#
        if let regex = try? NSRegularExpression(pattern: tooFewPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            let matches = regex.matches(in: diagnostics, options: [], range: range)
            if !matches.isEmpty {
                let parsedMatches: [(relPath: String, lineNo: Int, colNo: Int, expectedArity: Int)] = matches.compactMap { match in
                    guard match.numberOfRanges >= 5,
                          let fileRange = Range(match.range(at: 1), in: diagnostics),
                          let lineRange = Range(match.range(at: 2), in: diagnostics),
                          let colRange = Range(match.range(at: 3), in: diagnostics),
                          let arityRange = Range(match.range(at: 4), in: diagnostics),
                          let lineNo = Int(diagnostics[lineRange]),
                          let colNo = Int(diagnostics[colRange]) else { return nil }
                    let rawRel = String(diagnostics[fileRange])
                    let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                    let expectedArity = diagnostics[arityRange] == "single" ? 1 : (Int(diagnostics[arityRange]) ?? 1)
                    return (relPath, lineNo, colNo, expectedArity)
                }.sorted { ($0.relPath, $0.lineNo, $0.colNo) > ($1.relPath, $1.lineNo, $1.colNo) }

                for item in parsedMatches {
                    // Conflict isolation: skip lines already mutated by Repair 5 in this pass so shifted columns never corrupt another callsite.
                    guard !(mutatedImplLinesByFile[item.relPath]?.contains(item.lineNo) ?? false),
                          let current = impls[item.relPath] else { continue }
                    var fileLines = current.components(separatedBy: .newlines)
                    guard item.lineNo >= 1, item.lineNo <= fileLines.count else { continue }
                    let line = fileLines[item.lineNo - 1]
                    if let span = locateCallParenSpan(in: line, column: item.colNo) {
                        let argsStr = String(line[line.index(after: span.open)..<span.close])
                        let args = splitTopLevelArguments(argsStr)
                        if args.count < item.expectedArity {
                            let missingCount = item.expectedArity - args.count
                            var padArgs = Array(repeating: "0", count: missingCount)
                            // If a single missing argument is likely an omitted stack-pointer argument
                            // (e.g. Ghidra omitted `x0 = &local_30` before a call, while an adjacent callsite
                            // within ±3 lines passes `&local_30`), reuse that `&<var>` instead of NULL `0`.
                            if missingCount == 1, args.isEmpty {
                                var inferredArg: String? = nil
                                // Strategy 1: If the same callee is called elsewhere in the enclosing function with a single identifier argument
                                // (e.g. `parse_factor(param_1)` while an earlier call was `parse_factor()`), reuse that argument.
                                let prefixBeforeOpen = String(line[..<span.open])
                                if let calleeRegex = try? NSRegularExpression(pattern: #"([A-Za-z_][A-Za-z0-9_]*)\s*$"#),
                                   let calleeMatch = calleeRegex.firstMatch(in: prefixBeforeOpen, range: NSRange(prefixBeforeOpen.startIndex..<prefixBeforeOpen.endIndex, in: prefixBeforeOpen)),
                                   let calleeRange = Range(calleeMatch.range(at: 1), in: prefixBeforeOpen) {
                                    let calleeName = String(prefixBeforeOpen[calleeRange])
                                    var fnStart = item.lineNo - 1
                                    while fnStart > 0 && fileLines[fnStart] != "}" {
                                        fnStart -= 1
                                    }
                                    var fnEnd = item.lineNo - 1
                                    while fnEnd + 1 < fileLines.count && fileLines[fnEnd] != "}" {
                                        fnEnd += 1
                                    }
                                    let enclosingScope = fileLines[fnStart...fnEnd].joined(separator: "\n")
                                    let sameCallPattern = #"\b"# + NSRegularExpression.escapedPattern(for: calleeName) + #"\s*\(\s*(&?[A-Za-z_][A-Za-z0-9_]*)\s*\)"#
                                    if let sameCallRegex = try? NSRegularExpression(pattern: sameCallPattern) {
                                        let scopeRange = NSRange(enclosingScope.startIndex..<enclosingScope.endIndex, in: enclosingScope)
                                        if let m = sameCallRegex.firstMatch(in: enclosingScope, options: [], range: scopeRange),
                                           m.numberOfRanges >= 2,
                                           let ar = Range(m.range(at: 1), in: enclosingScope) {
                                            inferredArg = String(enclosingScope[ar])
                                        }
                                    }
                                }
                                // Strategy 2: Reuse `&<localVar>` or stack array `a*Stack_<hex>` from an adjacent callsite within ±4 lines.
                                if inferredArg == nil {
                                    let windowStart = max(0, (item.lineNo - 1) - 4)
                                    let windowEnd = min(fileLines.count - 1, (item.lineNo - 1) + 4)
                                    if let addrRegex = try? NSRegularExpression(pattern: #"\(\s*(&[A-Za-z_][A-Za-z0-9_]*)\s*(?:,|\))"#) {
                                        for idx in windowStart...windowEnd where idx != (item.lineNo - 1) {
                                            let candidateLine = fileLines[idx]
                                            let cr = NSRange(candidateLine.startIndex..<candidateLine.endIndex, in: candidateLine)
                                            if let m = addrRegex.firstMatch(in: candidateLine, options: [], range: cr),
                                               m.numberOfRanges >= 2,
                                               let ar = Range(m.range(at: 1), in: candidateLine) {
                                                inferredArg = "(void *)\(candidateLine[ar])"
                                                break
                                            }
                                        }
                                    }
                                    if inferredArg == nil,
                                       let stackArrRegex = try? NSRegularExpression(pattern: #"\(\s*(a[a-zA-Z]Stack_[0-9a-fA-F]+)\s*(?:,|\))"#) {
                                        for idx in windowStart...windowEnd where idx != (item.lineNo - 1) {
                                            let candidateLine = fileLines[idx]
                                            let cr = NSRange(candidateLine.startIndex..<candidateLine.endIndex, in: candidateLine)
                                            if let m = stackArrRegex.firstMatch(in: candidateLine, options: [], range: cr),
                                               m.numberOfRanges >= 2,
                                               let ar = Range(m.range(at: 1), in: candidateLine) {
                                                inferredArg = "(void *)\(candidateLine[ar])"
                                                break
                                            }
                                        }
                                    }
                                }
                                // Strategy 2b: When the 1st argument (ARM64 x0) is omitted right after a call
                                // whose return value was stored in a local variable, forward that variable.
                                if inferredArg == nil && item.expectedArity == 1 && item.lineNo >= 2 {
                                    let assignCallRegex = try? NSRegularExpression(pattern: #"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\([^)]+\)\s*)?[A-Za-z_][A-Za-z0-9_]*\s*\("#)
                                    var prevIdx = item.lineNo - 2
                                    var checked = 0
                                    while prevIdx >= 0 && checked < 2 {
                                        let prevLine = fileLines[prevIdx].trimmingCharacters(in: .whitespaces)
                                        if !prevLine.isEmpty && !prevLine.hasPrefix("//") {
                                            checked += 1
                                            let pr = NSRange(prevLine.startIndex..<prevLine.endIndex, in: prevLine)
                                            if let m = assignCallRegex?.firstMatch(in: prevLine, options: [], range: pr),
                                               m.numberOfRanges >= 2,
                                               let vr = Range(m.range(at: 1), in: prevLine) {
                                                inferredArg = String(prevLine[vr])
                                                break
                                            }
                                            break
                                        }
                                        prevIdx -= 1
                                    }
                                }
                                // Strategy 2c: When the 1st argument (ARM64 x0) is omitted immediately inside
                                // an `if (... (expr != 0))` null-check guard (e.g. `if (... && (param_1[2] != 0)) { cJSON_Delete(); }`
                                // or `if (pcVar8 != (char *)0x0) { uVar5 = cJSON_Parse(); }`), forward the guarded expression `expr`.
                                if inferredArg == nil && item.expectedArity == 1 && item.lineNo >= 2 {
                                    let guardExprRegex = try? NSRegularExpression(pattern: #"\(([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]\s]+\])?)\s*!=\s*(?:\([^)]+\)\s*)?0(?:x0)?\)"#)
                                    var prevIdx = item.lineNo - 2
                                    var checked = 0
                                    while prevIdx >= 0 && checked < 2 {
                                        let prevLine = fileLines[prevIdx].trimmingCharacters(in: .whitespaces)
                                        if !prevLine.isEmpty && !prevLine.hasPrefix("//") {
                                            checked += 1
                                            if prevLine.hasPrefix("if ") || prevLine.hasPrefix("if(") {
                                                let pr = NSRange(prevLine.startIndex..<prevLine.endIndex, in: prevLine)
                                                let matches = guardExprRegex?.matches(in: prevLine, options: [], range: pr) ?? []
                                                if let lastMatch = matches.last,
                                                   lastMatch.numberOfRanges >= 2,
                                                   let er = Range(lastMatch.range(at: 1), in: prevLine) {
                                                    inferredArg = String(prevLine[er])
                                                }
                                            }
                                            break
                                        }
                                        prevIdx -= 1
                                    }
                                }
                                // Strategy 2c1: When a 1-arg call with 0 args is the direct body of an `else {`
                                // branch matching `if (<derefExpr> == 0) { ... } else { callee(); }`
                                // (e.g. `if (*(long *)(lVar1 + 0x10) == 0) { ... } else { xfree_arr(); }`),
                                // forward `<derefExpr>`.
                                if inferredArg == nil && item.expectedArity == 1 && item.lineNo >= 3 {
                                    var prevIdx = item.lineNo - 2
                                    while prevIdx >= 0 && fileLines[prevIdx].trimmingCharacters(in: .whitespaces).isEmpty {
                                        prevIdx -= 1
                                    }
                                    if prevIdx >= 0 && fileLines[prevIdx].trimmingCharacters(in: .whitespaces) == "else {" {
                                        var depth = 0
                                        var scan = prevIdx - 1
                                        while scan >= 0 {
                                            let t = fileLines[scan].trimmingCharacters(in: .whitespaces)
                                            if t.hasSuffix("}") || t == "}" { depth += 1 }
                                            if t.hasPrefix("if") && t.hasSuffix("{") {
                                                if depth == 1 {
                                                    if let eqRegex = try? NSRegularExpression(
                                                        pattern: #"^if\s*\(\s*(\*\([^)]+\)\([^)]+\)|\*[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*(?:\[(?:0x[0-9a-fA-F]+|\d+)\])+)\s*==\s*(?:\([^)]+\)\s*)?0(?:x0)?\s*\)\s*\{$"#
                                                    ),
                                                       let m = eqRegex.firstMatch(in: t, range: NSRange(t.startIndex..<t.endIndex, in: t)),
                                                       let er = Range(m.range(at: 1), in: t) {
                                                        inferredArg = String(t[er]).trimmingCharacters(in: .whitespaces)
                                                    }
                                                    break
                                                }
                                                depth -= 1
                                            } else if t.hasSuffix("{") {
                                                depth -= 1
                                            }
                                            scan -= 1
                                        }
                                    }
                                }
                                // Strategy 2c2: When a 1-arg call with 0 args appears inside an `else` branch
                                // of `if (var == 0)` (e.g. `if (lVar1 == 0) { ... } else { if (...) { optimize(); ... te_eval(lVar1); } }`),
                                // and `var` is used in a subsequent call within the next 8 lines, forward `var`.
                                if inferredArg == nil && item.expectedArity == 1 && item.lineNo >= 3 {
                                    let nullEqRegex = try? NSRegularExpression(pattern: #"^if\s*\(\s*\(?([A-Za-z_][A-Za-z0-9_]*)\s*==\s*(?:\([^)]+\)\s*)?0(?:x0)?\s*\)?(?:\s*\|\|.*)?\)\s*\{?$"#)
                                    var sawElse = false
                                    var candidateVar: String? = nil
                                    var back = item.lineNo - 2
                                    let backMin = max(0, item.lineNo - 16)
                                    while back >= backMin {
                                        let t = fileLines[back].trimmingCharacters(in: .whitespaces)
                                        if !sawElse {
                                            if t == "else" || t.hasPrefix("else ") || t.hasPrefix("else{") || t.hasPrefix("} else") {
                                                sawElse = true
                                            }
                                        } else {
                                            let tr = NSRange(t.startIndex..<t.endIndex, in: t)
                                            if let m = nullEqRegex?.firstMatch(in: t, options: [], range: tr),
                                               m.numberOfRanges >= 2,
                                               let vr = Range(m.range(at: 1), in: t) {
                                                candidateVar = String(t[vr])
                                                break
                                            }
                                        }
                                        back -= 1
                                    }
                                    if let cv = candidateVar {
                                        let useRegex = try? NSRegularExpression(pattern: #"(?:\(\s*|\breturn\s+)"# + NSRegularExpression.escapedPattern(for: cv) + #"\b"#)
                                        let fwdMax = min(fileLines.count - 1, item.lineNo + 8)
                                        for fwd in item.lineNo...fwdMax {
                                            let fl = fileLines[fwd]
                                            let fr = NSRange(fl.startIndex..<fl.endIndex, in: fl)
                                            if useRegex?.firstMatch(in: fl, options: [], range: fr) != nil {
                                                inferredArg = cv
                                                break
                                            }
                                        }
                                    }
                                }
                                if let inferredArg {
                                    padArgs = [inferredArg]
                                }
                            }
                            // Strategy 2d: When a single trailing argument is omitted immediately after
                            // a character-pointer NUL check (`if (*ptr != '\0')`, `if (*ptr == '\0') break; ptr = ptr + 1;`,
                            // or `if (*ptr == '\0') { return ...; }`), Ghidra often folds the loaded byte into
                            // the guard and drops the register arg.
                            if padArgs.count == 1 && padArgs[0] == "0" && item.lineNo >= 2 {
                                var prevNonEmpty: [String] = []
                                var backIdx = item.lineNo - 2
                                while backIdx >= 0 && prevNonEmpty.count < 3 {
                                    let trimmedPrev = fileLines[backIdx].trimmingCharacters(in: .whitespaces)
                                    if !trimmedPrev.isEmpty && !trimmedPrev.hasPrefix("//") {
                                        prevNonEmpty.append(trimmedPrev)
                                    }
                                    backIdx -= 1
                                }
                                if let prev1 = prevNonEmpty.first {
                                    let guardNonNullCharRegex = try? NSRegularExpression(
                                        pattern: #"^if\s*\(\s*\*([A-Za-z_][A-Za-z0-9_]*)\s*!=\s*(?:'\\0'|0)\s*\)\s*\{?$"#
                                    )
                                    let p1Range = NSRange(prev1.startIndex..<prev1.endIndex, in: prev1)
                                    if let m = guardNonNullCharRegex?.firstMatch(in: prev1, options: [], range: p1Range),
                                       m.numberOfRanges >= 2,
                                       let ptrRange = Range(m.range(at: 1), in: prev1) {
                                        padArgs[0] = "(int)*\(prev1[ptrRange])"
                                    } else if prev1 == "}", prevNonEmpty.count >= 3,
                                              prevNonEmpty[1].hasPrefix("return ") {
                                        let prev3 = prevNonEmpty[2]
                                        let guardNullReturnRegex = try? NSRegularExpression(
                                            pattern: #"^if\s*\(\s*\*([A-Za-z_][A-Za-z0-9_]*)\s*==\s*(?:'\\0'|0)\s*\)\s*\{?$"#
                                        )
                                        let p3Range = NSRange(prev3.startIndex..<prev3.endIndex, in: prev3)
                                        if let m = guardNullReturnRegex?.firstMatch(in: prev3, options: [], range: p3Range),
                                           m.numberOfRanges >= 2,
                                           let ptrRange = Range(m.range(at: 1), in: prev3) {
                                            padArgs[0] = "(int)*\(prev3[ptrRange])"
                                        }
                                    } else if prevNonEmpty.count >= 2 {
                                        let prev2 = prevNonEmpty[1]
                                        let ptrIncRegex = try? NSRegularExpression(
                                            pattern: #"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\1\s*\+\s*1\s*;$"#
                                        )
                                        if let m = ptrIncRegex?.firstMatch(in: prev1, options: [], range: p1Range),
                                           m.numberOfRanges >= 2,
                                           let ptrRange = Range(m.range(at: 1), in: prev1) {
                                            let ptrName = String(prev1[ptrRange])
                                            let guardNullBreakRegex = try? NSRegularExpression(
                                                pattern: #"^if\s*\(\s*\*"# + NSRegularExpression.escapedPattern(for: ptrName) + #"\s*==\s*(?:'\\0'|0)\s*\)\s*break\s*;$"#
                                            )
                                            let p2Range = NSRange(prev2.startIndex..<prev2.endIndex, in: prev2)
                                            if guardNullBreakRegex?.firstMatch(in: prev2, options: [], range: p2Range) != nil {
                                                padArgs[0] = "(int)\(ptrName)[-1]"
                                            }
                                        }
                                    }
                                }
                            }
                            // Strategy 2e: Out-parameter recovery when arguments are omitted:
                            // if a `local_<hex>` / `*Stack_<hex>` scalar is zero-initialized on the preceding
                            // 1-2 lines (`local_51 = '\0';`) or tested on the following 1-2 lines (`if (local_51 ...)`),
                            // pass `&local_51` at the callee's pointer parameter slot (or trailing slot).
                            if !padArgs.isEmpty && item.lineNo >= 2 && item.lineNo < fileLines.count {
                                let initRegex = try? NSRegularExpression(
                                    pattern: #"^((?:local|[a-z]*Stack)_[0-9A-Fa-f]+)\s*=\s*(?:'\\0'|0|false|0x0)\s*;$"#
                                )
                                var candidateVar: String? = nil
                                var bIdx = item.lineNo - 2
                                var bSeen = 0
                                while bIdx >= 0 && bSeen < 2 {
                                    let t = fileLines[bIdx].trimmingCharacters(in: .whitespaces)
                                    if !t.isEmpty && !t.hasPrefix("//") {
                                        bSeen += 1
                                        let tr = NSRange(t.startIndex..<t.endIndex, in: t)
                                        if let m = initRegex?.firstMatch(in: t, options: [], range: tr),
                                           m.numberOfRanges >= 2,
                                           let vr = Range(m.range(at: 1), in: t) {
                                            candidateVar = String(t[vr])
                                            break
                                        }
                                    }
                                    bIdx -= 1
                                }
                                let nextTestRegex = try? NSRegularExpression(
                                    pattern: #"\bif\s*\([^;\n]*\b((?:local|[a-z]*Stack)_[0-9A-Fa-f]+)\b"#
                                )
                                var confirmedVar: String? = nil
                                var fIdx = item.lineNo
                                var fSeen = 0
                                while fIdx < fileLines.count && fSeen < 2 {
                                    let t = fileLines[fIdx].trimmingCharacters(in: .whitespaces)
                                    if !t.isEmpty && !t.hasPrefix("//") {
                                        fSeen += 1
                                        let tr = NSRange(t.startIndex..<t.endIndex, in: t)
                                        if let iv = candidateVar {
                                            let exactTest = try? NSRegularExpression(
                                                pattern: #"\bif\s*\([^;\n]*\b"# + NSRegularExpression.escapedPattern(for: iv) + #"\b"#
                                            )
                                            if exactTest?.firstMatch(in: t, options: [], range: tr) != nil {
                                                confirmedVar = iv
                                                break
                                            }
                                        } else if let m = nextTestRegex?.firstMatch(in: t, options: [], range: tr),
                                                  m.numberOfRanges >= 2,
                                                  let vr = Range(m.range(at: 1), in: t) {
                                            confirmedVar = String(t[vr])
                                            break
                                        }
                                    }
                                    fIdx += 1
                                }
                                if let iv = confirmedVar, !args.contains(where: { $0.contains(iv) }) {
                                    // Find the first pointer parameter in callee's header prototype within the padded range.
                                    var targetPadIdx: Int? = nil
                                    let beforeOpenFor2e = String(line[..<span.open]).trimmingCharacters(in: .whitespaces)
                                    if let calleeIdent = beforeOpenFor2e.range(of: #"[A-Za-z_][A-Za-z0-9_]*$"#, options: .regularExpression).map({ String(beforeOpenFor2e[$0]) }) {
                                        let protoPat = #"\b"# + NSRegularExpression.escapedPattern(for: calleeIdent) + #"\s*\(([^);]+)\)\s*;"#
                                        if let pRegex = try? NSRegularExpression(pattern: protoPat),
                                           let pm = pRegex.firstMatch(in: header, options: [], range: NSRange(header.startIndex..<header.endIndex, in: header)),
                                           pm.numberOfRanges >= 2,
                                           let pr = Range(pm.range(at: 1), in: header) {
                                            let protoParams = String(header[pr]).split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                                            for pIdx in args.count..<min(protoParams.count, args.count + padArgs.count) {
                                                if protoParams[pIdx].contains("*") {
                                                    targetPadIdx = pIdx - args.count
                                                    break
                                                }
                                            }
                                        }
                                    }
                                    if let pSlot = targetPadIdx {
                                        if padArgs[padArgs.count - 1] == "0" && pSlot < padArgs.count - 1 {
                                            padArgs.insert("&\(iv)", at: pSlot)
                                            padArgs.removeLast()
                                        } else {
                                            padArgs[pSlot] = "&\(iv)"
                                        }
                                    } else if padArgs[padArgs.count - 1] == "0" {
                                        padArgs[padArgs.count - 1] = "&\(iv)"
                                    }
                                }
                            }
                            // Strategy 2e2: Dereferenced field null-guard recovery for multi-arg calls
                            // (e.g. `if (*(long *)(param_1 + 0x40) != 0) { btree_node_free(); }` ->
                            // `btree_node_free(param_1, *(long *)(param_1 + 0x40))`).
                            if !padArgs.isEmpty && padArgs[padArgs.count - 1] == "0" && item.lineNo >= 2 {
                                let fieldGuardRegex = try? NSRegularExpression(
                                    pattern: #"\((\*\([^)]+\)\s*\([^)]+\))\s*!=\s*(?:\([^)]+\)\s*)?0(?:x0)?\)"#
                                )
                                var pIdx = item.lineNo - 2
                                var seen = 0
                                while pIdx >= 0 && seen < 2 {
                                    let t = fileLines[pIdx].trimmingCharacters(in: .whitespaces)
                                    if !t.isEmpty && !t.hasPrefix("//") {
                                        seen += 1
                                        if t.hasPrefix("if ") || t.hasPrefix("if(") {
                                            let tr = NSRange(t.startIndex..<t.endIndex, in: t)
                                            if let m = fieldGuardRegex?.matches(in: t, options: [], range: tr).last,
                                               m.numberOfRanges >= 2,
                                               let er = Range(m.range(at: 1), in: t) {
                                                padArgs[padArgs.count - 1] = String(t[er])
                                            }
                                        }
                                        break
                                    }
                                    pIdx -= 1
                                }
                            }
                            // Strategy 2e3: Pointer-store-before-call argument recovery for omitted trailing argument
                            // (e.g. `*plVar16 = (long)(plVar16 + 3); json_parse_key(param_1);` ->
                            // `json_parse_key(param_1, plVar16 + 3)` or
                            // `*param_3 = lVar6; ...; json_parse_string(param_1);` ->
                            // `json_parse_string(param_1, lVar6)`).
                            if padArgs.count == 1 && padArgs[0] == "0" && !args.isEmpty && item.lineNo >= 2 {
                                let ptrStoreRegex = try? NSRegularExpression(
                                    pattern: #"^(?:\*[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*\[\d+\])\s*=\s*(?:\([^)]+\)\s*)?(.+);$"#
                                )
                                let firstArgIdent = args[0].trimmingCharacters(in: .whitespaces)
                                var pIdx = item.lineNo - 2
                                var seen = 0
                                while pIdx >= 0 && seen < 8 {
                                    let t = fileLines[pIdx].trimmingCharacters(in: .whitespaces)
                                    if !t.isEmpty && !t.hasPrefix("//") {
                                        seen += 1
                                        if t == "}" || t == "else {" {
                                            if seen <= 3 {
                                                pIdx -= 1
                                                continue
                                            }
                                            break
                                        }
                                        if t.hasSuffix(":") || t.hasPrefix("return") || (t.contains("(") && !t.hasPrefix("*") && !t.hasPrefix("if") && !t.hasPrefix("else")) {
                                            break
                                        }
                                        let tr = NSRange(t.startIndex..<t.endIndex, in: t)
                                        if let m = ptrStoreRegex?.firstMatch(in: t, options: [], range: tr),
                                           m.numberOfRanges >= 2,
                                           let er = Range(m.range(at: 1), in: t) {
                                            var rhs = String(t[er]).trimmingCharacters(in: .whitespaces)
                                            if rhs.hasPrefix("(") && rhs.hasSuffix(")") {
                                                rhs = String(rhs.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                                            }
                                            let isArenaBumpOnFirstArg = !firstArgIdent.isEmpty
                                                && t.hasPrefix("\(firstArgIdent)[")
                                                && rhs.range(of: #"^[A-Za-z_][A-Za-z0-9_]*\s*\+\s*(?:0x[0-9a-fA-F]+|[0-9]+)[uUlL]*$"#, options: .regularExpression) != nil
                                            let isZeroOrLiteral = rhs == "0" || rhs == "0x0" || rhs.range(of: #"^(?:0x[0-9a-fA-F]+|[0-9]+)[uUlL]*$"#, options: .regularExpression) != nil
                                            if !rhs.isEmpty && !isZeroOrLiteral && !isArenaBumpOnFirstArg {
                                                padArgs[0] = rhs
                                                break
                                            }
                                        }
                                    }
                                    pIdx -= 1
                                }
                            }
                            // Strategy 3: For any omitted trailing argument(s) at 1-based position K,
                            // forward the enclosing function's `param_<K>` when present (ARM64 x(K-1) pass-through).
                            var enclosingSigLine: String? = nil
                            var scanIdx = item.lineNo - 1
                            while scanIdx >= 0 {
                                let candidateLine = fileLines[scanIdx]
                                if !candidateLine.hasPrefix(" ") && !candidateLine.hasPrefix("\t")
                                    && candidateLine.contains("(") && candidateLine.contains("param_") {
                                    enclosingSigLine = candidateLine
                                    break
                                }
                                if candidateLine == "}" && scanIdx < item.lineNo - 1 {
                                    break
                                }
                                scanIdx -= 1
                            }
                            let beforeOpen = String(line[..<span.open]).trimmingCharacters(in: .whitespaces)
                            let calleeName: String? = beforeOpen.range(of: #"[A-Za-z_][A-Za-z0-9_]*$"#, options: .regularExpression).map { String(beforeOpen[$0]) }
                            // Strategy 2f: Same-callee multi-argument reuse within the enclosing function.
                            // When a call is missing trailing argument(s) (e.g. `qoi_read_32(param_1)`),
                            // and the same enclosing function has a full-arity peer call (e.g. `qoi_read_32(local_158, &local_17c)`),
                            // reuse the peer call's corresponding trailing argument(s) before falling back to `param_K`.
                            if let callee = calleeName,
                               padArgs.contains("0"),
                               let peerCallRegex = try? NSRegularExpression(
                                   pattern: #"\b"# + NSRegularExpression.escapedPattern(for: callee) + #"\s*\(([^;\n]+)\)"#
                               ) {
                                var fnStart = item.lineNo - 1
                                while fnStart > 0 && fileLines[fnStart] != "}" {
                                    fnStart -= 1
                                }
                                var fnEnd = item.lineNo - 1
                                while fnEnd + 1 < fileLines.count && fileLines[fnEnd] != "}" {
                                    fnEnd += 1
                                }
                                for peerIdx in fnStart...fnEnd where peerIdx != (item.lineNo - 1) {
                                    let peerLine = fileLines[peerIdx]
                                    guard peerLine.hasPrefix(" ") || peerLine.hasPrefix("\t") else { continue }
                                    let pr = NSRange(peerLine.startIndex..<peerLine.endIndex, in: peerLine)
                                    if let pm = peerCallRegex.firstMatch(in: peerLine, options: [], range: pr),
                                       pm.numberOfRanges >= 2,
                                       let ar = Range(pm.range(at: 1), in: peerLine) {
                                        let peerArgs = splitTopLevelArguments(String(peerLine[ar]))
                                        if peerArgs.count == item.expectedArity {
                                            for padIdx in 0..<padArgs.count where padArgs[padIdx] == "0" {
                                                let slot = args.count + padIdx
                                                if slot < peerArgs.count {
                                                    let cand = peerArgs[slot].trimmingCharacters(in: .whitespaces)
                                                    // Only reuse address-of local/stack arguments (`&local_...`) before
                                                    // Strategy 3 (`param_K` pass-through) so we don't steal a different
                                                    // scalar/parameter (e.g. `param_3` when `param_2` is the true arg).
                                                    if cand.hasPrefix("&") {
                                                        padArgs[padIdx] = cand
                                                    }
                                                }
                                            }
                                            if !padArgs.contains("0") {
                                                break
                                            }
                                        }
                                    }
                                }
                            }
                            let trailingExistingAreNulls = args.count >= 2
                                && args[args.count - 1].trimmingCharacters(in: .whitespaces) == "0"
                                && args[args.count - 2].trimmingCharacters(in: .whitespaces) == "0"
                            if let sigLine = enclosingSigLine, !trailingExistingAreNulls {
                                let isDirectSelfRecursion = args.isEmpty && padArgs.count == 1 && (calleeName.map { sigLine.range(of: #"\b"# + NSRegularExpression.escapedPattern(for: $0) + #"\s*\("#, options: .regularExpression) != nil } ?? false)
                                for padIdx in 0..<padArgs.count where padArgs[padIdx] == "0" {
                                    let argPos = args.count + padIdx + 1
                                    let targetParam = "param_\(argPos)"
                                    if isDirectSelfRecursion && targetParam == "param_1" {
                                        continue
                                    }
                                    if sigLine.range(of: #"\b"# + targetParam + #"\b"#, options: .regularExpression) != nil {
                                        padArgs[padIdx] = targetParam
                                    }
                                }
                            }
                            // Strategy 3b: Fallback same-callee non-`&` peer argument reuse ONLY for slots
                            // still `"0"` after Strategy 3 (`param_K` pass-through), preserving `tinf [O2_strip]`
                            // (`param_2`) while still recovering `tiny-regex-c [O3]` omitted trailing args.
                            if let callee = calleeName,
                               !trailingExistingAreNulls,
                               padArgs.contains("0"),
                               let peerCallRegex = try? NSRegularExpression(
                                   pattern: #"\b"# + NSRegularExpression.escapedPattern(for: callee) + #"\s*\(([^;\n]+)\)"#
                               ) {
                                var fnStart = item.lineNo - 1
                                while fnStart > 0 && fileLines[fnStart] != "}" {
                                    fnStart -= 1
                                }
                                var fnEnd = item.lineNo - 1
                                while fnEnd + 1 < fileLines.count && fileLines[fnEnd] != "}" {
                                    fnEnd += 1
                                }
                                for peerIdx in fnStart...fnEnd where peerIdx != (item.lineNo - 1) {
                                    let peerLine = fileLines[peerIdx]
                                    guard peerLine.hasPrefix(" ") || peerLine.hasPrefix("\t") else { continue }
                                    let pr = NSRange(peerLine.startIndex..<peerLine.endIndex, in: peerLine)
                                    if let pm = peerCallRegex.firstMatch(in: peerLine, options: [], range: pr),
                                       pm.numberOfRanges >= 2,
                                       let ar = Range(pm.range(at: 1), in: peerLine) {
                                        let peerArgs = splitTopLevelArguments(String(peerLine[ar]))
                                        if peerArgs.count == item.expectedArity {
                                            for padIdx in 0..<padArgs.count where padArgs[padIdx] == "0" {
                                                let slot = args.count + padIdx
                                                if slot < peerArgs.count {
                                                    let cand = peerArgs[slot].trimmingCharacters(in: .whitespaces)
                                                    if !cand.isEmpty && cand != "0" {
                                                        padArgs[padIdx] = cand
                                                    }
                                                }
                                            }
                                            break
                                        }
                                    }
                                }
                            }
                            let padded = args + padArgs
                            let fixedLine = String(line[...span.open]) + padded.joined(separator: ", ") + String(line[span.close...])
                            if fixedLine != line {
                                fileLines[item.lineNo - 1] = fixedLine
                                // If any padded `param_K` is now passed to a pointer parameter of `calleeName`
                                // while declared as a 32-bit integer in the enclosing signature, widen it to
                                // `uintptr_t` in both the implementation and `recovered.h` to prevent 64-bit
                                // ARM64 pointer truncation.
                                if let sigLine = enclosingSigLine,
                                   scanIdx >= 0,
                                   let callee = calleeName,
                                   let calleeProtoRegex = try? NSRegularExpression(
                                       pattern: #"(?m)^[^\(\n;]+?\b"# + NSRegularExpression.escapedPattern(for: callee) + #"\s*\(([^)\n]*)\)\s*;\s*$"#
                                   ) {
                                    let hr = NSRange(header.startIndex..<header.endIndex, in: header)
                                    if let cm = calleeProtoRegex.firstMatch(in: header, options: [], range: hr),
                                       let cpr = Range(cm.range(at: 1), in: header) {
                                        let calleeParams = splitTopLevelArguments(String(header[cpr]))
                                        var widenedAny = false
                                        var updatedSig = fileLines[scanIdx]
                                        for (pIdx, cParam) in calleeParams.enumerated() where cParam.contains("*") && pIdx < padded.count {
                                            let arg = padded[pIdx].trimmingCharacters(in: .whitespaces)
                                            guard arg.hasPrefix("param_") else { continue }
                                            if let narrowRegex = try? NSRegularExpression(
                                                pattern: #"\b(?:uint|int|undefined4|uint32_t|int32_t|dword)\s+"# + NSRegularExpression.escapedPattern(for: arg) + #"\b"#
                                            ) {
                                                let sr = NSRange(updatedSig.startIndex..<updatedSig.endIndex, in: updatedSig)
                                                if narrowRegex.firstMatch(in: updatedSig, options: [], range: sr) != nil {
                                                    updatedSig = narrowRegex.stringByReplacingMatches(in: updatedSig, options: [], range: sr, withTemplate: "uintptr_t \(arg)")
                                                    widenedAny = true
                                                    // Also update the enclosing function's prototype in `header`.
                                                    if let encNameRegex = try? NSRegularExpression(pattern: #"\b([A-Za-z_][A-Za-z0-9_]*)\s*\("#),
                                                       let em = encNameRegex.firstMatch(in: sigLine, options: [], range: NSRange(sigLine.startIndex..<sigLine.endIndex, in: sigLine)),
                                                       let enr = Range(em.range(at: 1), in: sigLine) {
                                                        let encName = String(sigLine[enr])
                                                        if let encProtoRegex = try? NSRegularExpression(
                                                            pattern: #"(?m)^([^\(\n;]+?\b"# + NSRegularExpression.escapedPattern(for: encName) + #"\s*\([^)\n]*\)\s*;\s*)$"#
                                                        ) {
                                                            let curHr = NSRange(header.startIndex..<header.endIndex, in: header)
                                                            if let epm = encProtoRegex.firstMatch(in: header, options: [], range: curHr),
                                                               let epr = Range(epm.range(at: 1), in: header) {
                                                                let oldProto = String(header[epr])
                                                                let opr = NSRange(oldProto.startIndex..<oldProto.endIndex, in: oldProto)
                                                                let newProto = narrowRegex.stringByReplacingMatches(in: oldProto, options: [], range: opr, withTemplate: "uintptr_t \(arg)")
                                                                if newProto != oldProto {
                                                                    header.replaceSubrange(epr, with: newProto)
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if widenedAny {
                                            fileLines[scanIdx] = updatedSig
                                        }
                                    }
                                }
                                impls[item.relPath] = fileLines.joined(separator: "\n")
                                mutatedImplLinesByFile[item.relPath, default: []].insert(item.lineNo)
                                applied.append("Padded missing Ghidra callsite argument(s) on \(item.relPath):\(item.lineNo) to arity \(item.expectedArity)")
                            }
                        }
                    }
                }
            }
        }

    }

    private static func applyUndeclaredSymbolAndLinkerRepairs(
        diagnostics: String,
        header: inout String,
        impls: inout [String: String],
        sortedImplKeys: [String],
        globalsRelPath: String?,
        conflictingInPass: Set<String>,
        effectiveBlocked: Set<String>,
        applied: inout [String]
    ) {
        // Repair 6: Auto-declare undeclared global variables (e.g. `.bss` globals or Ghidra `DAT_*` symbols).
        // In multi-module projects with `src/globals.c`, emit `extern` in `recovered.h` and storage in `src/globals.c`
        // so all `.c` translation units share the same global state.
        let combinedImplSource = sortedImplKeys.compactMap { impls[$0] }.joined(separator: "\n")
        let undeclaredPattern = #"error: use of undeclared identifier '([A-Za-z_][A-Za-z0-9_]*)'"#
        if let regex = try? NSRegularExpression(pattern: undeclaredPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            let matches = regex.matches(in: diagnostics, options: [], range: range)
            var declaredGlobals = Set<String>()
            for match in matches {
                guard match.numberOfRanges >= 2,
                      let nameRange = Range(match.range(at: 1), in: diagnostics) else { continue }
                let ident = String(diagnostics[nameRange])
                guard !declaredGlobals.contains(ident),
                      !header.contains(" \(ident) = 0;"),
                      !header.contains(" \(ident);"),
                      !header.contains(" *\(ident);"),
                      !header.contains(" *\(ident) = ") else { continue }
                declaredGlobals.insert(ident)
                let declLine: String
                var globalStorageLine: String? = nil
                if ident.hasPrefix("PTR____stderrp") || ident.hasPrefix("PTR___stderrp") {
                    declLine = "static FILE **\(ident) = &__stderrp;"
                } else if ident.hasPrefix("PTR____stdoutp") || ident.hasPrefix("PTR___stdoutp") {
                    declLine = "static FILE **\(ident) = &__stdoutp;"
                } else if ident.hasPrefix("PTR____stdinp") || ident.hasPrefix("PTR___stdinp") {
                    declLine = "static FILE **\(ident) = &__stdinp;"
                } else if ident == "___stderrp" {
                    declLine = "#define ___stderrp __stderrp"
                } else if ident == "___stdoutp" {
                    declLine = "#define ___stdoutp __stdoutp"
                } else if ident == "___stdinp" {
                    declLine = "#define ___stdinp __stdinp"
                } else if ident.hasPrefix("PTR____stack_chk_guard") || ident.hasPrefix("PTR___stack_chk_guard") {
                    declLine = "static long *\(ident) = &unbin_stack_chk_guard_slot;"
                } else if ident.hasPrefix("PTR___DefaultRuneLocale") || ident.hasPrefix("PTR____DefaultRuneLocale") {
                    declLine = "#ifdef __APPLE__\n#include <runetype.h>\nstatic void *\(ident) = (void *)&_DefaultRuneLocale;\n#else\nstatic long unbin_ptr_slot_\(ident) = 0;\nstatic long *\(ident) = &unbin_ptr_slot_\(ident);\n#endif"
                } else if ident.hasPrefix("PTR____chkstk_darwin") || ident.hasPrefix("PTR___chkstk_darwin") {
                    declLine = "static int64_t unbin_chkstk_noop_\(ident)(void) { return 0; }\nstatic int64_t (*\(ident))(void) = unbin_chkstk_noop_\(ident);"
                } else if ident.hasPrefix("PTR__malloc_") || ident.hasPrefix("PTR_malloc_") {
                    declLine = "static void *\(ident) = (void *)&malloc;"
                } else if ident.hasPrefix("PTR__free_") || ident.hasPrefix("PTR_free_") {
                    declLine = "static void *\(ident) = (void *)&free;"
                } else if ident.hasPrefix("PTR__realloc_") || ident.hasPrefix("PTR_realloc_") {
                    declLine = "static void *\(ident) = (void *)&realloc;"
                } else if ident.hasPrefix("PTR__calloc_") || ident.hasPrefix("PTR_calloc_") {
                    declLine = "static void *\(ident) = (void *)&calloc;"
                } else if ident.hasPrefix("PTR_"),
                          let matchedStdFn = [
                              "pow", "fmod", "sqrt", "sin", "cos", "tan",
                              "asin", "acos", "atan", "atan2", "sinh", "cosh", "tanh",
                              "exp", "log", "log10", "ceil", "floor", "fabs",
                              "strcmp", "strncmp", "strlen", "memcpy", "memmove", "memset",
                              "qsort", "bsearch"
                          ].first(where: { ident.hasPrefix("PTR__\($0)_") || ident.hasPrefix("PTR_\($0)_") }) {
                    declLine = "static void *\(ident) = (void *)&\(matchedStdFn);"
                } else if ident.hasPrefix("PTR_") {
                    if globalsRelPath != nil {
                        declLine = "extern long *\(ident);"
                        globalStorageLine = "static long unbin_ptr_slot_\(ident) = 0;\nlong *\(ident) = &unbin_ptr_slot_\(ident);"
                    } else {
                        declLine = "static long unbin_ptr_slot_\(ident) = 0;\nstatic long *\(ident) = &unbin_ptr_slot_\(ident);"
                    }
                } else if isSetjmpBufferIdentifier(ident, in: combinedImplSource) {
                    if globalsRelPath != nil {
                        declLine = "extern jmp_buf \(ident);"
                        globalStorageLine = "jmp_buf \(ident);"
                    } else {
                        declLine = "static jmp_buf \(ident);"
                    }
                } else {
                    if globalsRelPath != nil {
                        declLine = "extern int64_t \(ident);"
                        globalStorageLine = "int64_t \(ident) = 0;"
                    } else {
                        declLine = "static int64_t \(ident) = 0;"
                    }
                }
                if insertBeforeHeaderGuard(declLine, into: &header) {
                    if let gRel = globalsRelPath, let storageLine = globalStorageLine, var gContent = impls[gRel] {
                        if !gContent.contains(storageLine) {
                            if !gContent.hasSuffix("\n") { gContent.append("\n") }
                            gContent.append("\(storageLine)\n")
                            impls[gRel] = gContent
                        }
                    }
                    applied.append("Auto-declared global symbol `\(declLine)` in recovered.h")
                }
            }
        }

        // Repair 7: Auto-declare undeclared functions (e.g. internal or libc helpers missing a prototype)
        let undeclaredFnPattern = #"error: call to undeclared (?:library )?function '([A-Za-z_][A-Za-z0-9_]*)'"#
        if let regex = try? NSRegularExpression(pattern: undeclaredFnPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            let matches = regex.matches(in: diagnostics, options: [], range: range)
            var declaredFns = Set<String>()
            for match in matches {
                guard match.numberOfRanges >= 2,
                      let nameRange = Range(match.range(at: 1), in: diagnostics) else { continue }
                let fnName = String(diagnostics[nameRange])
                // Conflict isolation: never re-declare a symbol whose declaration is conflicting with a system header.
                guard !effectiveBlocked.contains(fnName) else { continue }
                let declLine = "extern int64_t \(fnName)();"
                guard !declaredFns.contains(fnName) else { continue }
                declaredFns.insert(fnName)
                if insertBeforeHeaderGuard(declLine, into: &header) {
                    applied.append("Auto-declared function `\(declLine)` in recovered.h")
                }
            }
        }

        // Repair 8: Remove conflicting forward declarations in recovered.h when they clash with system headers
        if !conflictingInPass.isEmpty {
            let headerLines = header.components(separatedBy: .newlines)
            let filtered = headerLines.filter { line in
                for name in conflictingInPass {
                    if line.contains(" \(name)(") || line.hasPrefix("\(name)(") {
                        return false
                    }
                }
                return true
            }
            if filtered.count != headerLines.count {
                header = filtered.joined(separator: "\n")
                applied.append("Removed conflicting forward declaration(s) for \(conflictingInPass.sorted().joined(separator: ", ")) from recovered.h")
            }
        }

        // Repair 9: Strip spurious Mach-O leading underscore from undefined external symbols reported by ld
        // e.g. `Undefined symbols for architecture arm64:\n  "__strtoul", referenced from:`
        // or `"____error"` (C symbol `__error`, Ghidra emitted `___error`).
        if diagnostics.contains("Undefined symbols for architecture") {
            let ldUndefPattern = #""__([A-Za-z_][A-Za-z0-9_]*)""#
            if let regex = try? NSRegularExpression(pattern: ldUndefPattern) {
                let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
                let matches = regex.matches(in: diagnostics, options: [], range: range)
                var repairedSyms = Set<String>()
                for match in matches {
                    guard match.numberOfRanges >= 2,
                          let symRange = Range(match.range(at: 1), in: diagnostics) else { continue }
                    let bareSym = String(diagnostics[symRange])
                    let prefixedSym = "_\(bareSym)"
                    guard !repairedSyms.contains(bareSym) else { continue }
                    let symPattern = "\\b\(NSRegularExpression.escapedPattern(for: prefixedSym))\\b"
                    if let symRegex = try? NSRegularExpression(pattern: symPattern) {
                        var anyUpdated = false
                        for relPath in sortedImplKeys {
                            guard let current = impls[relPath] else { continue }
                            let implRange = NSRange(current.startIndex..<current.endIndex, in: current)
                            let updatedImpl = symRegex.stringByReplacingMatches(in: current, options: [], range: implRange, withTemplate: bareSym)
                            if updatedImpl != current {
                                impls[relPath] = updatedImpl
                                anyUpdated = true
                            }
                        }
                        if anyUpdated {
                            repairedSyms.insert(bareSym)
                            applied.append("Stripped Mach-O leading underscore from undefined external symbol `\(prefixedSym)` -> `\(bareSym)`")
                        }
                    }
                }
            }

            // Repair 9b: Stub genuinely unresolved external library symbols (e.g. Homebrew dylib APIs)
            // in `src/globals.c` so standalone recovered C projects can link without external dylibs.
            if let gRel = globalsRelPath, var gContent = impls[gRel] {
                let anyUndefPattern = #""_([A-Za-z_][A-Za-z0-9_]*)""#
                if let undefRegex = try? NSRegularExpression(pattern: anyUndefPattern) {
                    let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
                    let matches = undefRegex.matches(in: diagnostics, options: [], range: range)
                    var stubbed = Set<String>()
                    let nonGlobalsSources = sortedImplKeys.filter { $0 != gRel }.compactMap { impls[$0] }.joined(separator: "\n")
                    for match in matches {
                        guard match.numberOfRanges >= 2,
                              let symRange = Range(match.range(at: 1), in: diagnostics) else { continue }
                        let sym = String(diagnostics[symRange])
                        guard sym != "main", !sym.hasPrefix("_"), !stubbed.contains(sym) else { continue }
                        // Skip if Repair 9 already rewrote this symbol in the current pass.
                        if applied.contains(where: { $0.contains("-> `\(sym)`") }) { continue }
                        let isCalled = nonGlobalsSources.range(
                            of: #"\b"# + NSRegularExpression.escapedPattern(for: sym) + #"\s*\("#,
                            options: .regularExpression
                        ) != nil
                        let stubLine = isCalled
                            ? "int64_t \(sym)() { return 0; } /* UNBIN_EXTERNAL_STUB */"
                            : "int64_t \(sym) = 0; /* UNBIN_EXTERNAL_STUB */"
                        if !gContent.contains(" \(sym)(") && !gContent.contains(" \(sym) =") {
                            if !gContent.hasSuffix("\n") { gContent.append("\n") }
                            gContent.append("\(stubLine)\n")
                            stubbed.insert(sym)
                            applied.append("Stubbed unresolved external symbol `\(sym)` in \(gRel) for standalone link")
                        }
                    }
                    if !stubbed.isEmpty {
                        impls[gRel] = gContent
                    }
                }
            }
        }

    }

    private static func applyTailCallAndVectorLaneRepairs(
        diagnostics: String,
        header: inout String,
        impls: inout [String: String],
        sortedImplKeys: [String],
        applied: inout [String]
    ) {
        // Repair 10: Promote Ghidra-misinferred `void` return type to `int64_t` when a caller assigns/initializes/casts/returns
        // from the call result (common on ARM64 -O2 tail-call indirect jumps `br xN`).
        let voidAssignPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: (?:(?:assigning to|initializing) .+ (?:from|with an expression of) incompatible type 'void'|operand of type 'void' where arithmetic or pointer type is required|returning 'void' from a function with incompatible result type)"#
        if let regex = try? NSRegularExpression(pattern: voidAssignPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            let matches = regex.matches(in: diagnostics, options: [], range: range)
            var promotedFns = Set<String>()
            for match in matches {
                guard match.numberOfRanges >= 4,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let callerRelPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                guard let callerContent = impls[callerRelPath] else { continue }
                let callerLines = callerContent.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= callerLines.count else { continue }
                var line = callerLines[lineNo - 1]
                if !line.contains("("), lineNo < callerLines.count {
                    line += " " + callerLines[lineNo]
                }
                // Find the callee identifier on the RHS of `=` (e.g. `res = apply_twice(...)`)
                let rhs: String
                if let eqIdx = line.firstIndex(of: "=") {
                    rhs = String(line[line.index(after: eqIdx)...])
                } else {
                    rhs = line
                }
                if let callRegex = try? NSRegularExpression(pattern: #"\b([A-Za-z_][A-Za-z0-9_]*)\s*\("#),
                   let callMatch = callRegex.firstMatch(in: rhs, options: [], range: NSRange(rhs.startIndex..<rhs.endIndex, in: rhs)),
                   callMatch.numberOfRanges >= 2,
                   let fnRange = Range(callMatch.range(at: 1), in: rhs) {
                    let fnName = String(rhs[fnRange])
                    guard !promotedFns.contains(fnName) else { continue }
                    let escapedFn = NSRegularExpression.escapedPattern(for: fnName)
                    let voidSigPattern = #"\bvoid\s+"# + escapedFn + #"(\s*\()"#
                    var changed = false
                    if let sigRegex = try? NSRegularExpression(pattern: voidSigPattern) {
                        let hRange = NSRange(header.startIndex..<header.endIndex, in: header)
                        if sigRegex.firstMatch(in: header, options: [], range: hRange) != nil {
                            header = sigRegex.stringByReplacingMatches(in: header, options: [], range: hRange, withTemplate: "int64_t \(fnName)$1")
                            changed = true
                        }
                        for relPath in sortedImplKeys {
                            guard let current = impls[relPath] else { continue }
                            let cRange = NSRange(current.startIndex..<current.endIndex, in: current)
                            guard sigRegex.firstMatch(in: current, options: [], range: cRange) != nil else { continue }
                            var updated = sigRegex.stringByReplacingMatches(in: current, options: [], range: cRange, withTemplate: "int64_t \(fnName)$1")
                            // If the last statement in the promoted function body is a bare tail-call, prepend `return `.
                            updated = promoteTrailingTailCallReturn(in: updated, functionName: fnName)
                            impls[relPath] = updated
                            changed = true
                        }
                    }
                    if changed {
                        promotedFns.insert(fnName)
                        applied.append("Promoted return type of `\(fnName)` from `void` to `int64_t` in recovered.h and module source")
                    }
                }
            }
        }

        // Repair 10b: Strip malformed empty C casts `()` (e.g. `OUTLINED_FUNCTION_53(()param_2 + ...)`)
        // and replace standalone empty expressions `()` (e.g. `OUTLINED_FUNCTION_4(());`) with `0`
        // when Clang reports `error: expected expression`.
        if diagnostics.contains("error: expected expression") {
            let emptyCastRegex = try? NSRegularExpression(pattern: #"(?<=[(,=\s])\(\)\s*(?=[A-Za-z0-9_(])"#)
            let emptyExprRegex = try? NSRegularExpression(pattern: #"(?<=[(,=\s])\(\)(?=\s*[,)\-+\*/])"#)
            for relPath in sortedImplKeys {
                guard var current = impls[relPath] else { continue }
                var modified = false
                if let r = emptyCastRegex {
                    let range = NSRange(current.startIndex..<current.endIndex, in: current)
                    if r.firstMatch(in: current, options: [], range: range) != nil {
                        current = r.stringByReplacingMatches(in: current, options: [], range: range, withTemplate: "")
                        modified = true
                    }
                }
                if let r = emptyExprRegex {
                    let range = NSRange(current.startIndex..<current.endIndex, in: current)
                    if r.firstMatch(in: current, options: [], range: range) != nil {
                        current = r.stringByReplacingMatches(in: current, options: [], range: range, withTemplate: "0")
                        modified = true
                    }
                }
                if modified {
                    impls[relPath] = current
                    applied.append("Repaired malformed empty casts/expressions `()` in \(relPath)")
                }
            }
        }

        // Repair 11: Extract scalar lane when passing `unbin_fvec16_t` / `unbin_vec16_t` to `double` / `float`
        let vecArgPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: passing '(unbin_f?vec16_t)' to parameter of incompatible type '(double|float)'"#
        if let regex = try? NSRegularExpression(pattern: vecArgPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            let matches = regex.matches(in: diagnostics, options: [], range: range).compactMap { match -> (String, Int, Int, String)? in
                guard match.numberOfRanges >= 6,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let colRange = Range(match.range(at: 3), in: diagnostics),
                      let targetTypeRange = Range(match.range(at: 5), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]),
                      let colNo = Int(diagnostics[colRange]) else { return nil }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                return (relPath, lineNo, colNo, String(diagnostics[targetTypeRange]))
            }.sorted { ($0.0, $0.1, $0.2) > ($1.0, $1.1, $1.2) }
            for (relPath, lineNo, colNo, targetType) in matches {
                guard let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let chars = Array(line)
                let startIdx = max(0, min(colNo - 1, chars.count))
                var endIdx = startIdx
                while endIdx < chars.count && (chars[endIdx].isLetter || chars[endIdx].isNumber || chars[endIdx] == "_") {
                    endIdx += 1
                }
                guard endIdx > startIdx else { continue }
                let ident = String(chars[startIdx..<endIdx])
                let laneAccessor = targetType == "double" ? ".f64[0]" : ".f32[0]"
                let fixedLine = String(chars[..<startIdx]) + ident + laneAccessor + String(chars[endIdx...])
                if fixedLine != line {
                    fileLines[lineNo - 1] = fixedLine
                    impls[relPath] = fileLines.joined(separator: "\n")
                    applied.append("Extracted \(targetType) lane `\(ident)\(laneAccessor)` on \(relPath):\(lineNo)")
                }
            }
        }

        // Repair 11a2: Pass address of `unbin_vec16_t` / `unbin_fvec16_t` when passed to a pointer or integer parameter
        // (e.g. `crypto_poly1305_update(auStack_a8, ...)` where `auStack_a8` was promoted from `undefined1[16]` to `unbin_vec16_t`).
        let vecPtrArgPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: passing '(unbin_f?vec16_t)' to parameter of incompatible type '([^']+)'"#
        if let regex = try? NSRegularExpression(pattern: vecPtrArgPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            let matches = regex.matches(in: diagnostics, options: [], range: range).compactMap { match -> (String, Int, Int, String)? in
                guard match.numberOfRanges >= 6,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let colRange = Range(match.range(at: 3), in: diagnostics),
                      let targetTypeRange = Range(match.range(at: 5), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]),
                      let colNo = Int(diagnostics[colRange]) else { return nil }
                let targetType = String(diagnostics[targetTypeRange])
                guard targetType != "double" && targetType != "float" else { return nil }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                return (relPath, lineNo, colNo, targetType)
            }.sorted { ($0.0, $0.1, $0.2) > ($1.0, $1.1, $1.2) }
            for (relPath, lineNo, colNo, targetType) in matches {
                guard let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let chars = Array(line)
                let startIdx = max(0, min(colNo - 1, chars.count))
                var endIdx = startIdx
                while endIdx < chars.count && (chars[endIdx].isLetter || chars[endIdx].isNumber || chars[endIdx] == "_") {
                    endIdx += 1
                }
                guard endIdx > startIdx else { continue }
                let ident = String(chars[startIdx..<endIdx])
                let castExpr = targetType.contains("*")
                    ? "((\(targetType))&\(ident))"
                    : "((\(targetType))(uintptr_t)&\(ident))"
                let fixedLine = String(chars[..<startIdx]) + castExpr + String(chars[endIdx...])
                if fixedLine != line {
                    fileLines[lineNo - 1] = fixedLine
                    impls[relPath] = fileLines.joined(separator: "\n")
                    applied.append("Passed address of `\(ident)` as `\(targetType)` on \(relPath):\(lineNo)")
                }
            }
        }

        // Repair 11b: Extract scalar lane when casting `unbin_fvec16_t` / `unbin_vec16_t` to scalar
        // (e.g. `(double)fp_energy(...)` -> `(double)fp_energy(...).f64[0]`).
        let vecCastPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: operand of type '(unbin_f?vec16_t)' where arithmetic or pointer type is required"#
        if let regex = try? NSRegularExpression(pattern: vecCastPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            let matches = regex.matches(in: diagnostics, options: [], range: range).compactMap { match -> (String, Int, Int)? in
                guard match.numberOfRanges >= 4,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let colRange = Range(match.range(at: 3), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]),
                      let colNo = Int(diagnostics[colRange]) else { return nil }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                return (relPath, lineNo, colNo)
            }.sorted { ($0.0, $0.1, $0.2) > ($1.0, $1.1, $1.2) }
            for (relPath, lineNo, colNo) in matches {
                guard let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let prefixBeforeCol = String(line.prefix(max(0, colNo - 1)))
                let trimmedPrefix = prefixBeforeCol.trimmingCharacters(in: CharacterSet.whitespaces.union(CharacterSet(charactersIn: "(")))
                let laneAccessor: String
                if trimmedPrefix.hasSuffix("(float)") {
                    laneAccessor = ".f32[0]"
                } else if trimmedPrefix.hasSuffix("(double)") {
                    laneAccessor = ".f64[0]"
                } else if trimmedPrefix.hasSuffix("(unsigned __int128)") || trimmedPrefix.hasSuffix("(__uint128_t)") || trimmedPrefix.hasSuffix("(__int128)") || trimmedPrefix.hasSuffix("(uint16)") || trimmedPrefix.hasSuffix("(unkuint16)") || trimmedPrefix.hasSuffix("(unkint16)") || trimmedPrefix.hasSuffix("(int16)") {
                    laneAccessor = ".u128"
                } else {
                    laneAccessor = ".u64[0]"
                }
                let fixedLine: String
                if let span = locateCallParenSpan(in: line, column: colNo) {
                    let afterClose = line.index(after: span.close)
                    fixedLine = String(line[..<afterClose]) + laneAccessor + String(line[afterClose...])
                } else {
                    let chars = Array(line)
                    let startIdx = max(0, min(colNo - 1, chars.count))
                    var endIdx = startIdx
                    while endIdx < chars.count && (chars[endIdx].isLetter || chars[endIdx].isNumber || chars[endIdx] == "_") {
                        endIdx += 1
                    }
                    guard endIdx > startIdx else { continue }
                    fixedLine = String(chars[..<endIdx]) + laneAccessor + String(chars[endIdx...])
                }
                if fixedLine != line {
                    fileLines[lineNo - 1] = fixedLine
                    impls[relPath] = fileLines.joined(separator: "\n")
                    applied.append("Extracted scalar lane `\(laneAccessor)` for vector cast on \(relPath):\(lineNo)")
                }
            }
        }

        // Repair 11c: Extract `.u128` when `unbin_vec16_t` / `unbin_fvec16_t` appears in a binary arithmetic expression
        // (e.g. `auVar3 * ZEXT816(...)` -> `auVar3.u128 * ZEXT816(...)`).
        let vecBinOpPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: invalid operands to binary expression \('(?:unbin_f?vec16_t)' and '[^']+'|error: invalid operands to binary expression \('[^']+' and '(?:unbin_f?vec16_t)'"#
        if let regex = try? NSRegularExpression(pattern: vecBinOpPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 3,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                if let vecIdentRegex = try? NSRegularExpression(pattern: #"\b(auVar\d+|auStack_[0-9a-fA-F]+|uStack_[0-9a-fA-F]+)\b(?!\.)"#) {
                    let lr = NSRange(line.startIndex..<line.endIndex, in: line)
                    let fixedLine = vecIdentRegex.stringByReplacingMatches(in: line, options: [], range: lr, withTemplate: "$1.u128")
                    if fixedLine != line {
                        fileLines[lineNo - 1] = fixedLine
                        impls[relPath] = fileLines.joined(separator: "\n")
                        patchedLines.insert(lineKey)
                        applied.append("Extracted `.u128` for 128-bit vector binary expression on \(relPath):\(lineNo)")
                    }
                }
            }
        }

        // Repair 11c2: Assign scalar expression to `unbin_vec16_t` / `unbin_fvec16_t` via `.u128`
        // (e.g. `auVar14 = _main_cold_2(...);` -> `auVar14.u128 = (unsigned __int128)(_main_cold_2(...));`).
        let vecAssignScalarPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: assigning to '(unbin_f?vec16_t)' from incompatible type '([^']+)'(?:\s*\([^)]+\))?"#
        if let regex = try? NSRegularExpression(pattern: vecAssignScalarPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 6,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let lhsTypeRange = Range(match.range(at: 4), in: diagnostics),
                      let rhsTypeRange = Range(match.range(at: 5), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let lhsType = String(diagnostics[lhsTypeRange])
                let rhsType = String(diagnostics[rhsTypeRange])
                guard rhsType != "void" else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let assignPattern = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.+);(\s*)$"#
                let inlineWhilePattern = #"^(\s*(?:while|if)\s*\(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)([^,;]+)(,\s*.+)$"#
                let multiLineAssignPattern = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.+)$"#
                if let assignRegex = try? NSRegularExpression(pattern: assignPattern),
                   let aMatch = assignRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                   aMatch.numberOfRanges >= 6,
                   let indentR = Range(aMatch.range(at: 1), in: line),
                   let varR = Range(aMatch.range(at: 2), in: line),
                   let eqR = Range(aMatch.range(at: 3), in: line),
                   let rhsR = Range(aMatch.range(at: 4), in: line),
                   let trailR = Range(aMatch.range(at: 5), in: line) {
                    let rhsText = String(line[rhsR]).trimmingCharacters(in: .whitespaces)
                    let fixedLine: String
                    if rhsText.range(of: #"^\*\((?:undefined1|uchar|uint8_t|byte)\s*\(\*\)\s*\[16\]\)"#, options: .regularExpression) != nil {
                        fixedLine = "\(line[indentR])memcpy(&\(line[varR]), (const void *)(\(rhsText)), 16);\(line[trailR])"
                    } else if rhsType == "unbin_fvec16_t" || rhsType == "unbin_vec16_t" {
                        let conv = lhsType == "unbin_fvec16_t" ? "UNBIN_TO_FVEC16" : "UNBIN_TO_VEC16"
                        fixedLine = "\(line[indentR])\(line[varR])\(line[eqR])\(conv)(\(rhsText));\(line[trailR])"
                    } else if rhsType == "double" {
                        fixedLine = "\(line[indentR])\(line[varR]).f64[0]\(line[eqR])(\(rhsText));\(line[trailR])"
                    } else if rhsType == "float" {
                        fixedLine = "\(line[indentR])\(line[varR]).f32[0]\(line[eqR])(\(rhsText));\(line[trailR])"
                    } else {
                        fixedLine = "\(line[indentR])\(line[varR]).u128\(line[eqR])(unsigned __int128)(\(line[rhsR]));\(line[trailR])"
                    }
                    if fixedLine != line {
                        fileLines[lineNo - 1] = fixedLine
                        impls[relPath] = fileLines.joined(separator: "\n")
                        patchedLines.insert(lineKey)
                        applied.append("Assigned scalar expression to `.u128` of `\(line[varR])` on \(relPath):\(lineNo)")
                    }
                } else if let inlineRegex = try? NSRegularExpression(pattern: inlineWhilePattern),
                          let iMatch = inlineRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                          iMatch.numberOfRanges >= 6,
                          let prefixR = Range(iMatch.range(at: 1), in: line),
                          let varR = Range(iMatch.range(at: 2), in: line),
                          let eqR = Range(iMatch.range(at: 3), in: line),
                          let rhsR = Range(iMatch.range(at: 4), in: line),
                          let restR = Range(iMatch.range(at: 5), in: line) {
                    let fixedLine = "\(line[prefixR])\(line[varR]).u128\(line[eqR])(unsigned __int128)(\(line[rhsR]))\(line[restR])"
                    if fixedLine != line {
                        fileLines[lineNo - 1] = fixedLine
                        impls[relPath] = fileLines.joined(separator: "\n")
                        patchedLines.insert(lineKey)
                        applied.append("Assigned inline scalar expression to `.u128` of `\(line[varR])` on \(relPath):\(lineNo)")
                    }
                } else if let mlRegex = try? NSRegularExpression(pattern: multiLineAssignPattern),
                          let mMatch = mlRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                          mMatch.numberOfRanges >= 5,
                          let indentR = Range(mMatch.range(at: 1), in: line),
                          let varR = Range(mMatch.range(at: 2), in: line),
                          let eqR = Range(mMatch.range(at: 3), in: line),
                          let rhsHeadR = Range(mMatch.range(at: 4), in: line) {
                    let maxEnd = min(fileLines.count, lineNo + 8)
                    if let endLineIdx = (lineNo..<maxEnd).first(where: { fileLines[$0].trimmingCharacters(in: .whitespaces).hasSuffix(";") }) {
                        fileLines[lineNo - 1] = "\(line[indentR])\(line[varR]).u128\(line[eqR])(unsigned __int128)(\(line[rhsHeadR])"
                        if let semiIdx = fileLines[endLineIdx].lastIndex(of: ";") {
                            fileLines[endLineIdx].replaceSubrange(semiIdx...semiIdx, with: ");")
                        }
                        impls[relPath] = fileLines.joined(separator: "\n")
                        patchedLines.insert(lineKey)
                        applied.append("Assigned multi-line scalar expression to `.u128` of `\(line[varR])` on \(relPath):\(lineNo)")
                    }
                }
            }
        }

        // Repair 11c3: Assign address of `unbin_vec16_t` / `unbin_fvec16_t` when assigning to a pointer type
        // (e.g. `puVar9 = auStack_88;` -> `puVar9 = (void *)&auStack_88;`).
        let ptrFromVecPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: assigning to '[^']+\*'[^\n]*from incompatible type 'unbin_f?vec16_t'"#
        if let regex = try? NSRegularExpression(pattern: ptrFromVecPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 3,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let assignPattern = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)([A-Za-z_][A-Za-z0-9_]*);(\s*)$"#
                if let assignRegex = try? NSRegularExpression(pattern: assignPattern),
                   let aMatch = assignRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                   aMatch.numberOfRanges >= 6,
                   let indentR = Range(aMatch.range(at: 1), in: line),
                   let lhsR = Range(aMatch.range(at: 2), in: line),
                   let eqR = Range(aMatch.range(at: 3), in: line),
                   let rhsR = Range(aMatch.range(at: 4), in: line),
                   let trailR = Range(aMatch.range(at: 5), in: line) {
                    let fixedLine = "\(line[indentR])\(line[lhsR])\(line[eqR])(void *)&\(line[rhsR]);\(line[trailR])"
                    if fixedLine != line {
                        fileLines[lineNo - 1] = fixedLine
                        impls[relPath] = fileLines.joined(separator: "\n")
                        patchedLines.insert(lineKey)
                        applied.append("Took address of vector `\(line[rhsR])` for pointer assignment on \(relPath):\(lineNo)")
                    }
                }
            }
        }

        // Repair 11c4: Extract scalar lane when assigning `unbin_fvec16_t` / `unbin_vec16_t` to a scalar integer or float
        // (e.g. `uVar4 = te_eval(param_1);` -> `uVar4 = (te_eval(param_1)).u64[0];`).
        let scalarFromVecPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: assigning to '([^'*]+)'[^\n]*from incompatible type 'unbin_f?vec16_t'"#
        if let regex = try? NSRegularExpression(pattern: scalarFromVecPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 5,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let targetTypeRange = Range(match.range(at: 4), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let targetType = String(diagnostics[targetTypeRange]).trimmingCharacters(in: .whitespaces)
                guard targetType != "unbin_vec16_t" && targetType != "unbin_fvec16_t" else { continue }
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let assignPattern = #"^(\s*)([^=;]+?)(\s*=\s*)([^;]+);(\s*)$"#
                if let assignRegex = try? NSRegularExpression(pattern: assignPattern),
                   let aMatch = assignRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                   aMatch.numberOfRanges >= 6,
                   let indentR = Range(aMatch.range(at: 1), in: line),
                   let lhsR = Range(aMatch.range(at: 2), in: line),
                   let eqR = Range(aMatch.range(at: 3), in: line),
                   let rhsR = Range(aMatch.range(at: 4), in: line),
                   let trailR = Range(aMatch.range(at: 5), in: line) {
                    let rhs = String(line[rhsR]).trimmingCharacters(in: .whitespaces)
                    let lane: String
                    if targetType.contains("double") {
                        lane = ".f64[0]"
                    } else if targetType.contains("float") {
                        lane = ".f32[0]"
                    } else {
                        lane = ".u64[0]"
                    }
                    let fixedLine = "\(line[indentR])\(line[lhsR])\(line[eqR])(\(rhs))\(lane);\(line[trailR])"
                    if fixedLine != line {
                        fileLines[lineNo - 1] = fixedLine
                        impls[relPath] = fileLines.joined(separator: "\n")
                        patchedLines.insert(lineKey)
                        applied.append("Extracted scalar lane `\(lane)` from vector assignment on \(relPath):\(lineNo)")
                    }
                }
            }
        }

        // Repair 11d: Rewrite Ghidra scalar sub-register member accesses (`var._<offset>_<size>_`)
        // e.g. `error: member reference base type 'undefined4' (aka 'unsigned int') is not a structure or union`
        let scalarSubRegPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: member reference base type '[^']+'(?: \([^)]+\))? is not a structure or union"#
        if let regex = try? NSRegularExpression(pattern: scalarSubRegPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 3,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                // Odd-size sub-register assignments (`var._off_3_ = rhs;`, sz in {3,5,6,7}) must NOT
                // store through `*(uint3 *)` because `sizeof(unsigned _BitInt(24)) == 4` on ARM64
                // and would clobber the adjacent byte (e.g. QOI alpha channel in `local_16c`).
                let oddSubRegAssignPattern = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]\n]+\])?)\._(\d+)_([3567])_\s*=\s*(.*)$"#
                if let assignRegex = try? NSRegularExpression(pattern: oddSubRegAssignPattern),
                   let m = assignRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                   let indentR = Range(m.range(at: 1), in: line),
                   let identR = Range(m.range(at: 2), in: line),
                   let offR = Range(m.range(at: 3), in: line),
                   let szR = Range(m.range(at: 4), in: line),
                   let rhsStartR = Range(m.range(at: 5), in: line) {
                    let indent = String(line[indentR])
                    let ident = String(line[identR])
                    let off = String(line[offR])
                    let sz = String(line[szR])
                    var endIdx = lineNo - 1
                    var rhsParts: [String] = [String(line[rhsStartR])]
                    while !rhsParts.last!.trimmingCharacters(in: .whitespaces).hasSuffix(";") && endIdx + 1 < fileLines.count && (endIdx - (lineNo - 1)) < 4 {
                        endIdx += 1
                        rhsParts.append(fileLines[endIdx].trimmingCharacters(in: .whitespaces))
                    }
                    let joinedRhs = rhsParts.joined(separator: " ").trimmingCharacters(in: .whitespaces)
                    if joinedRhs.hasSuffix(";") {
                        let expr = String(joinedRhs.dropLast()).trimmingCharacters(in: .whitespaces)
                        fileLines[lineNo - 1] = "\(indent)unbin_store_subreg(&(\(ident)), \(off), (uint64_t)(\(expr)), \(sz));"
                        if endIdx > lineNo - 1 {
                            for clearIdx in lineNo...endIdx {
                                fileLines[clearIdx] = ""
                            }
                        }
                        impls[relPath] = fileLines.joined(separator: "\n")
                        patchedLines.insert(lineKey)
                        applied.append("Rewrote odd-size scalar sub-register store `._\(off)_\(sz)_` via unbin_store_subreg on \(relPath):\(lineNo)")
                        continue
                    }
                }
                let fixedLine = rewriteScalarSubRegisterAccess(in: line)
                if fixedLine != line {
                    fileLines[lineNo - 1] = fixedLine
                    impls[relPath] = fileLines.joined(separator: "\n")
                    patchedLines.insert(lineKey)
                    applied.append("Rewrote scalar sub-register access `._<off>_<sz>_` on \(relPath):\(lineNo)")
                }
            }
        }

        // Repair 11e: Promote scalar global variable to `char *` when dereferenced (`*var`)
        // e.g. `error: indirection requires pointer operand ('uint32_t' invalid)`
        let indirectionPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: indirection requires pointer operand"#
        if let regex = try? NSRegularExpression(pattern: indirectionPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var promotedGlobals = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 4,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let colRange = Range(match.range(at: 3), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]),
                      let colNo = Int(diagnostics[colRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                guard let current = impls[relPath] else { continue }
                let fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let suffix = String(line.dropFirst(max(0, min(colNo - 1, line.count))))
                if let identRegex = try? NSRegularExpression(pattern: #"^\*\s*([A-Za-z_][A-Za-z0-9_]*)\b"#),
                   let iMatch = identRegex.firstMatch(in: suffix, options: [], range: NSRange(suffix.startIndex..<suffix.endIndex, in: suffix)),
                   iMatch.numberOfRanges >= 2,
                   let nameR = Range(iMatch.range(at: 1), in: suffix) {
                    let varName = String(suffix[nameR])
                    guard !promotedGlobals.contains(varName) else { continue }
                    let isFnPtrCall = line.contains("(*\(varName))(") || line.contains("(* \(varName))(")
                    let targetType = isFnPtrCall ? "code *" : "char *"
                    let escaped = NSRegularExpression.escapedPattern(for: varName)
                    let scalarTypes = #"(?:uint32_t|uint64_t|int32_t|int64_t|undefined4|undefined8|unsigned\s+int|unsigned\s+long|int|long)"#
                    let headerDeclPat = #"(?m)^(?:extern|static)\s+"# + scalarTypes + #"\s+"# + escaped + #"(?:\s*=\s*0[uUlL]*)?\s*;"#
                    let headerMacroPat = #"(?m)^(#define\s+"# + escaped + #"\s+\(\*\()"# + scalarTypes + #"(\s*\*\)\()"#
                    let globalDefPat = #"(?m)^(?:static\s+)?"# + scalarTypes + #"\s+"# + escaped + #"(?:\s*=\s*0[uUlL]*)?\s*;"#
                    var changed = false
                    if let hRegex = try? NSRegularExpression(pattern: headerDeclPat) {
                        let hr = NSRange(header.startIndex..<header.endIndex, in: header)
                        let newHeader = hRegex.stringByReplacingMatches(in: header, options: [], range: hr, withTemplate: "extern \(targetType)\(varName);")
                        if newHeader != header {
                            header = newHeader
                            changed = true
                        }
                    }
                    if let mRegex = try? NSRegularExpression(pattern: headerMacroPat) {
                        let hr = NSRange(header.startIndex..<header.endIndex, in: header)
                        let newHeader = mRegex.stringByReplacingMatches(in: header, options: [], range: hr, withTemplate: "$1\(targetType)$2")
                        if newHeader != header {
                            header = newHeader
                            changed = true
                        }
                    }
                    if let gSrc = impls["src/globals.c"],
                       let gRegex = try? NSRegularExpression(pattern: globalDefPat) {
                        let gr = NSRange(gSrc.startIndex..<gSrc.endIndex, in: gSrc)
                        let newGlobals = gRegex.stringByReplacingMatches(in: gSrc, options: [], range: gr, withTemplate: "\(targetType)\(varName) = 0;")
                        if newGlobals != gSrc {
                            impls["src/globals.c"] = newGlobals
                            changed = true
                        }
                    }
                    if changed {
                        promotedGlobals.insert(varName)
                        applied.append("Promoted dereferenced scalar global `\(varName)` to `\(targetType.trimmingCharacters(in: .whitespaces))`")
                    } else if isFnPtrCall {
                        var mutableLines = fileLines
                        let fixedLine = line
                            .replacingOccurrences(of: "(*\(varName))(", with: "(*(code *)(\(varName)))(")
                            .replacingOccurrences(of: "(* \(varName))(", with: "(*(code *)(\(varName)))(")
                        if fixedLine != line {
                            mutableLines[lineNo - 1] = fixedLine
                            impls[relPath] = mutableLines.joined(separator: "\n")
                            applied.append("Cast indirect scalar call `(*\(varName))` to `(*(code *)(\(varName)))` on \(relPath):\(lineNo)")
                        }
                    }
                }
            }
        }

        // Repair 11e2: Dereference of an integer sub-register field (e.g. `*auVar40._8_8_` -> `(*(uint64_t *)(uintptr_t)(auVar40._8_8_))`).
        let subregDerefPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: indirection requires pointer operand \('(?:int64_t|uint64_t|long|unsigned long)'"#
        if let regex = try? NSRegularExpression(pattern: subregDerefPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 3,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                if let derefRegex = try? NSRegularExpression(pattern: #"\*([A-Za-z_][A-Za-z0-9_]*\._\d+_\d+_)"#) {
                    let lr = NSRange(line.startIndex..<line.endIndex, in: line)
                    let fixedLine = derefRegex.stringByReplacingMatches(in: line, options: [], range: lr, withTemplate: "(*(uint64_t *)(uintptr_t)($1))")
                    if fixedLine != line {
                        fileLines[lineNo - 1] = fixedLine
                        impls[relPath] = fileLines.joined(separator: "\n")
                        patchedLines.insert(lineKey)
                        applied.append("Cast dereferenced sub-register integer to pointer on \(relPath):\(lineNo)")
                    }
                }
            }
        }

        // Repair 11f: Rewrite subscripting of `unbin_vec16_t` / `unbin_fvec16_t` (`auVar29[i]` -> `auVar29.b[i]`)
        // e.g. `src/core.c:106:14: error: subscripted value is not an array, pointer, or vector`
        let vecSubscriptPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: subscripted value is not an array, pointer, or vector"#
        if let regex = try? NSRegularExpression(pattern: vecSubscriptPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 3,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                if let subRegex = try? NSRegularExpression(pattern: #"\b(auVar\d+|auStack_[0-9a-fA-F]+|uStack_[0-9a-fA-F]+|afVar\d+|afStack_[0-9a-fA-F]+)\s*\["#) {
                    let lr = NSRange(line.startIndex..<line.endIndex, in: line)
                    let fixedLine = subRegex.stringByReplacingMatches(in: line, options: [], range: lr, withTemplate: "$1.u8[")
                    if fixedLine != line {
                        fileLines[lineNo - 1] = fixedLine
                        impls[relPath] = fileLines.joined(separator: "\n")
                        patchedLines.insert(lineKey)
                        applied.append("Rewrote vector subscript `var[i]` -> `var.u8[i]` on \(relPath):\(lineNo)")
                    }
                }
            }
        }

        // Repair 11g: Rewrite arbitrary `unbin_vec16_t._<off>_<sz>_` member accesses (e.g. `auVar6._0_12_ = *(undefined1 (*)[12])(ptr);`)
        let vecMemberPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: no member named '_(\d+)_(\d+)_' in 'unbin_f?vec16_t'"#
        if let regex = try? NSRegularExpression(pattern: vecMemberPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 3,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let memcpyAssignPat = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\._(\d+)_(\d+)_\s*=\s*\*\s*\(\s*(?:[A-Za-z0-9_\s]+\(\s*\*\s*\)\s*\[\d+\]|unkbyte\d+\s*\*)\s*\)\s*(.+);(\s*)$"#
                let derefPtrAssignPat = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\._(\d+)_(\d+)_\s*=\s*\*\s*([A-Za-z_][A-Za-z0-9_]*);(\s*)$"#
                let concatSubRegPat = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\._(\d+)_(\d+)_\s*=\s*CONCAT(\d)(\d+)\s*\((.+),\s*([A-Za-z_][A-Za-z0-9_]*)\._(\d+)_(\d+)_\s*\);(\s*)$"#
                let subRegCopyPat = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\._(\d+)_(\d+)_\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\._(\d+)_(\d+)_;(\s*)$"#
                let subRegVarAssignPat = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\._(\d+)_(\d+)_\s*=\s*([A-Za-z_][A-Za-z0-9_]*);(\s*)$"#
                var fixedLine = line
                if let mRegex = try? NSRegularExpression(pattern: memcpyAssignPat),
                   let mMatch = mRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                   mMatch.numberOfRanges >= 7,
                   let indentR = Range(mMatch.range(at: 1), in: line),
                   let varR = Range(mMatch.range(at: 2), in: line),
                   let offR = Range(mMatch.range(at: 3), in: line),
                   let szR = Range(mMatch.range(at: 4), in: line),
                   let rhsR = Range(mMatch.range(at: 5), in: line),
                   let trailR = Range(mMatch.range(at: 6), in: line) {
                    fixedLine = "\(line[indentR])memcpy(&\(line[varR]).u8[\(line[offR])], (const void *)(\(line[rhsR])), \(line[szR]));\(line[trailR])"
                } else if let dRegex = try? NSRegularExpression(pattern: derefPtrAssignPat),
                          let dMatch = dRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                          dMatch.numberOfRanges >= 7,
                          let indentR = Range(dMatch.range(at: 1), in: line),
                          let varR = Range(dMatch.range(at: 2), in: line),
                          let offR = Range(dMatch.range(at: 3), in: line),
                          let szR = Range(dMatch.range(at: 4), in: line),
                          let ptrR = Range(dMatch.range(at: 5), in: line),
                          let trailR = Range(dMatch.range(at: 6), in: line) {
                    fixedLine = "\(line[indentR])memcpy((uint8_t *)&(\(line[varR])) + \(line[offR]), (const void *)(\(line[ptrR])), \(line[szR]));\(line[trailR])"
                } else if let cRegex = try? NSRegularExpression(pattern: concatSubRegPat),
                          let cMatch = cRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                          cMatch.numberOfRanges >= 12,
                          let indentR = Range(cMatch.range(at: 1), in: line),
                          let dstVarR = Range(cMatch.range(at: 2), in: line),
                          let dstOffR = Range(cMatch.range(at: 3), in: line),
                          let hiSzR = Range(cMatch.range(at: 5), in: line),
                          let hiExprR = Range(cMatch.range(at: 7), in: line),
                          let srcVarR = Range(cMatch.range(at: 8), in: line),
                          let srcOffR = Range(cMatch.range(at: 9), in: line),
                          let srcSzR = Range(cMatch.range(at: 10), in: line),
                          let trailR = Range(cMatch.range(at: 11), in: line),
                          let hiSz = Int(line[hiSzR]), hiSz >= 1, hiSz <= 8 {
                    fixedLine = "\(line[indentR]){ memcpy((uint8_t *)&(\(line[dstVarR])) + \(line[dstOffR]), (const uint8_t *)&(\(line[srcVarR])) + \(line[srcOffR]), \(line[srcSzR])); uint64_t _unbin_hi = (uint64_t)(\(line[hiExprR])); memcpy((uint8_t *)&(\(line[dstVarR])) + \(line[dstOffR]) + \(line[srcSzR]), &_unbin_hi, \(hiSz)); }\(line[trailR])"
                } else if let sRegex = try? NSRegularExpression(pattern: subRegCopyPat),
                          let sMatch = sRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                          sMatch.numberOfRanges >= 9,
                          let indentR = Range(sMatch.range(at: 1), in: line),
                          let dstVarR = Range(sMatch.range(at: 2), in: line),
                          let dstOffR = Range(sMatch.range(at: 3), in: line),
                          let dstSzR = Range(sMatch.range(at: 4), in: line),
                          let srcVarR = Range(sMatch.range(at: 5), in: line),
                          let srcOffR = Range(sMatch.range(at: 6), in: line),
                          let trailR = Range(sMatch.range(at: 8), in: line) {
                    fixedLine = "\(line[indentR])memcpy((uint8_t *)&(\(line[dstVarR])) + \(line[dstOffR]), (const uint8_t *)&(\(line[srcVarR])) + \(line[srcOffR]), \(line[dstSzR]));\(line[trailR])"
                } else if let vRegex = try? NSRegularExpression(pattern: subRegVarAssignPat),
                          let vMatch = vRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                          vMatch.numberOfRanges >= 7,
                          let indentR = Range(vMatch.range(at: 1), in: line),
                          let dstVarR = Range(vMatch.range(at: 2), in: line),
                          let dstOffR = Range(vMatch.range(at: 3), in: line),
                          let dstSzR = Range(vMatch.range(at: 4), in: line),
                          let srcVarR = Range(vMatch.range(at: 5), in: line),
                          let trailR = Range(vMatch.range(at: 6), in: line) {
                    fixedLine = "\(line[indentR])memcpy((uint8_t *)&(\(line[dstVarR])) + \(line[dstOffR]), (const void *)&(\(line[srcVarR])), \(line[dstSzR]));\(line[trailR])"
                } else {
                    fixedLine = rewriteScalarSubRegisterAccess(in: line)
                }
                if fixedLine != line {
                    fileLines[lineNo - 1] = fixedLine
                    impls[relPath] = fileLines.joined(separator: "\n")
                    patchedLines.insert(lineKey)
                    applied.append("Rewrote vector sub-register member `._<off>_<sz>_` on \(relPath):\(lineNo)")
                }
            }
        }

        // Repair 11j: Rewrite subscripted 64-bit sub-register values used as pointers
        // (e.g. `auVar165._8_8_[1] = puVar116[1];` -> `((__typeof__(puVar116[1]) *)(uintptr_t)(auVar165._8_8_))[1] = puVar116[1];`).
        let subRegSubscriptPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: subscripted value is not an array, pointer, or vector"#
        if let regex = try? NSRegularExpression(pattern: subRegSubscriptPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 3,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                var fixedLine = line
                let lhsSubPat = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*\._\d+_8_)\s*\[([^\]]+)\]\s*=\s*(.+);(\s*)$"#
                if let lhsRegex = try? NSRegularExpression(pattern: lhsSubPat),
                   let lMatch = lhsRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                   lMatch.numberOfRanges >= 6,
                   let indentR = Range(lMatch.range(at: 1), in: line),
                   let baseR = Range(lMatch.range(at: 2), in: line),
                   let idxR = Range(lMatch.range(at: 3), in: line),
                   let rhsR = Range(lMatch.range(at: 4), in: line),
                   let trailR = Range(lMatch.range(at: 5), in: line) {
                    let rhs = String(line[rhsR])
                    fixedLine = "\(line[indentR])((__typeof__(\(rhs)) *)(uintptr_t)(\(line[baseR])))[\(line[idxR])] = \(rhs);\(line[trailR])"
                } else if let exprRegex = try? NSRegularExpression(pattern: #"\b([A-Za-z_][A-Za-z0-9_]*\._\d+_8_)\s*\[([^\]]+)\]"#) {
                    let lr = NSRange(line.startIndex..<line.endIndex, in: line)
                    fixedLine = exprRegex.stringByReplacingMatches(in: line, options: [], range: lr, withTemplate: "((uint32_t *)(uintptr_t)($1))[$2]")
                }
                if fixedLine != line {
                    fileLines[lineNo - 1] = fixedLine
                    impls[relPath] = fileLines.joined(separator: "\n")
                    patchedLines.insert(lineKey)
                    applied.append("Rewrote subscripted 64-bit sub-register pointer on \(relPath):\(lineNo)")
                }
            }
        }

        // Repair 11h: Convert incompatible return expressions into `unbin_vec16_t` / `unbin_fvec16_t`
        // (e.g. `return ZEXT816(0x7ff8000000000000);` -> `return UNBIN_TO_FVEC16(ZEXT816(0x7ff8000000000000));`).
        let vecReturnPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: returning '[^']+'(?: \([^)]+\))? from a function with incompatible result type '(unbin_f?vec16_t)'"#
        if let regex = try? NSRegularExpression(pattern: vecReturnPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 5,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let retTypeRange = Range(match.range(at: 4), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let retType = String(diagnostics[retTypeRange])
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let retStmtPat = #"^(\s*return\s+)(.+);(\s*)$"#
                if let rRegex = try? NSRegularExpression(pattern: retStmtPat),
                   let rMatch = rRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                   rMatch.numberOfRanges >= 4,
                   let prefixR = Range(rMatch.range(at: 1), in: line),
                   let exprR = Range(rMatch.range(at: 2), in: line),
                   let trailR = Range(rMatch.range(at: 3), in: line) {
                    let macro = (retType == "unbin_fvec16_t") ? "UNBIN_TO_FVEC16" : "UNBIN_TO_VEC16"
                    let expr = String(line[exprR]).trimmingCharacters(in: .whitespaces)
                    if !expr.hasPrefix(macro) {
                        fileLines[lineNo - 1] = "\(line[prefixR])\(macro)(\(expr));\(line[trailR])"
                        impls[relPath] = fileLines.joined(separator: "\n")
                        patchedLines.insert(lineKey)
                        applied.append("Wrapped return expression with `\(macro)` on \(relPath):\(lineNo)")
                    }
                }
            }
        }

        // Repair 11i: Promote non-assignable or member-accessed small byte-array locals (`undefined1 auVar7 [12];`)
        // to `unbin_vec16_t` (e.g. `auVar7 = _sdsIncrLen_cold_3();`, `auVar92.u8[8] = ...`, `auVar4._1_13_ = ...`).
        let arrayNotAssignablePattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: (?:array type 'undefined1\[(\d+)\]'[^\n]*is not assignable|member reference base type 'undefined1\[(\d+)\]'[^\n]*is not a structure or union)"#
        if let regex = try? NSRegularExpression(pattern: arrayNotAssignablePattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var promotedKeys = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 6,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]) else { continue }
                let sizeRange = Range(match.range(at: 4), in: diagnostics) ?? Range(match.range(at: 5), in: diagnostics)
                guard let sr = sizeRange, let arrSize = Int(diagnostics[sr]), arrSize <= 16 else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                guard let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let lhsPat = #"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\.)"#
                guard let lRegex = try? NSRegularExpression(pattern: lhsPat),
                      let lMatch = lRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                      lMatch.numberOfRanges >= 2,
                      let varR = Range(lMatch.range(at: 1), in: line) else { continue }
                let varName = String(line[varR])
                let key = "\(relPath):\(varName)"
                guard !promotedKeys.contains(key) else { continue }
                // Walk backwards to find the local declaration `undefined1 <varName> [<arrSize>];` in the same function.
                let declPat = #"^(\s*)undefined1\s+"# + NSRegularExpression.escapedPattern(for: varName) + #"\s*\[\s*"# + String(arrSize) + #"\s*\]\s*;(\s*)$"#
                if let dRegex = try? NSRegularExpression(pattern: declPat) {
                    var idx = lineNo - 2
                    while idx >= 0 {
                        let candidate = fileLines[idx]
                        if let dMatch = dRegex.firstMatch(in: candidate, options: [], range: NSRange(candidate.startIndex..<candidate.endIndex, in: candidate)),
                           dMatch.numberOfRanges >= 3,
                           let indentR = Range(dMatch.range(at: 1), in: candidate),
                           let trailR = Range(dMatch.range(at: 2), in: candidate) {
                            fileLines[idx] = "\(candidate[indentR])unbin_vec16_t \(varName);\(candidate[trailR])"
                            impls[relPath] = fileLines.joined(separator: "\n")
                            promotedKeys.insert(key)
                            applied.append("Promoted `undefined1 \(varName)[\(arrSize)]` to `unbin_vec16_t` on \(relPath):\(idx + 1)")
                            break
                        }
                        if candidate.hasPrefix("}") { break }
                        idx -= 1
                    }
                }
            }
        }

        // Repair 11k: Rewrite Ghidra array-cast assignment (`acStack_98 = (char [6])(expr);`)
        // into a `memcpy` from a temporary scalar (`error: used type 'char[N]' where arithmetic or pointer type is required`).
        let arrayCastPattern = #"(src/[A-Za-z0-9_]+\.c):(\d+):(\d+): error: used type '(?:char|undefined1|uchar|byte)\[(\d+)\]' where arithmetic or pointer type is required"#
        if let regex = try? NSRegularExpression(pattern: arrayCastPattern) {
            let range = NSRange(diagnostics.startIndex..<diagnostics.endIndex, in: diagnostics)
            var patchedLines = Set<String>()
            for match in regex.matches(in: diagnostics, options: [], range: range) {
                guard match.numberOfRanges >= 5,
                      let fileRange = Range(match.range(at: 1), in: diagnostics),
                      let lineRange = Range(match.range(at: 2), in: diagnostics),
                      let sizeRange = Range(match.range(at: 4), in: diagnostics),
                      let lineNo = Int(diagnostics[lineRange]),
                      let arrSize = Int(diagnostics[sizeRange]),
                      arrSize > 0, arrSize <= 8 else { continue }
                let rawRel = String(diagnostics[fileRange])
                let relPath = impls[rawRel] != nil ? rawRel : "src/core.c"
                let lineKey = "\(relPath):\(lineNo)"
                guard !patchedLines.contains(lineKey), let current = impls[relPath] else { continue }
                var fileLines = current.components(separatedBy: .newlines)
                guard lineNo >= 1, lineNo <= fileLines.count else { continue }
                let line = fileLines[lineNo - 1]
                let acPat = #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(\s*(?:char|undefined1|uchar|byte)\s*\[\s*\d+\s*\]\s*\)\s*(.+);(\s*)$"#
                if let acRegex = try? NSRegularExpression(pattern: acPat),
                   let acMatch = acRegex.firstMatch(in: line, options: [], range: NSRange(line.startIndex..<line.endIndex, in: line)),
                   acMatch.numberOfRanges >= 5,
                   let indentR = Range(acMatch.range(at: 1), in: line),
                   let lhsR = Range(acMatch.range(at: 2), in: line),
                   let rhsR = Range(acMatch.range(at: 3), in: line),
                   let trailR = Range(acMatch.range(at: 4), in: line) {
                    let fixedLine = "\(line[indentR])do { uint64_t _unbin_ac = (uint64_t)(\(line[rhsR])); memcpy((void *)(\(line[lhsR])), &_unbin_ac, \(arrSize)); } while (0);\(line[trailR])"
                    fileLines[lineNo - 1] = fixedLine
                    impls[relPath] = fileLines.joined(separator: "\n")
                    patchedLines.insert(lineKey)
                    applied.append("Rewrote array-cast assignment to `memcpy` on \(relPath):\(lineNo)")
                }
            }
        }
    }

    private static func rewriteScalarSubRegisterAccess(in line: String) -> String {
        let indent = String(line.prefix(while: { $0 == " " || $0 == "\t" }))
        let trimmed = line.trimmingCharacters(in: .whitespaces)

        // Handle LHS assignment: `var._<off>_<sz>_ = <rhs>;`
        let lhsPattern = #"^([A-Za-z_][A-Za-z0-9_]*)\._(\d+)_(\d+)_\s*=\s*(.+);$"#
        if let lhsRegex = try? NSRegularExpression(pattern: lhsPattern),
           let match = lhsRegex.firstMatch(in: trimmed, options: [], range: NSRange(trimmed.startIndex..<trimmed.endIndex, in: trimmed)),
           match.numberOfRanges >= 5,
           let varRange = Range(match.range(at: 1), in: trimmed),
           let offRange = Range(match.range(at: 2), in: trimmed),
           let szRange = Range(match.range(at: 3), in: trimmed),
           let rhsRange = Range(match.range(at: 4), in: trimmed),
           let off = Int(trimmed[offRange]),
           let sz = Int(trimmed[szRange]),
           off >= 0, sz >= 1, sz <= 16 {
            let ident = String(trimmed[varRange])
            let rhs = rewriteScalarSubRegisterRHS(in: String(trimmed[rhsRange]))
            if sz <= 8 {
                return "\(indent)do { uint64_t __unbin_sr = (uint64_t)(\(rhs)); memcpy((uint8_t *)&(\(ident)) + \(off), &__unbin_sr, \(sz)); } while (0);"
            } else {
                return "\(indent)do { __uint128_t __unbin_sr = (__uint128_t)(\(rhs)); memcpy((uint8_t *)&(\(ident)) + \(off), &__unbin_sr, \(sz)); } while (0);"
            }
        }

        return rewriteScalarSubRegisterRHS(in: line)
    }

    private static func rewriteScalarSubRegisterRHS(in text: String) -> String {
        let rhsPattern = #"\b([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?)\._(\d+)_(\d+)_\b"#
        guard let regex = try? NSRegularExpression(pattern: rhsPattern) else { return text }
        var result = text
        let matches = regex.matches(in: result, options: [], range: NSRange(result.startIndex..<result.endIndex, in: result))
        for match in matches.reversed() {
            guard match.numberOfRanges >= 4,
                  let fullRange = Range(match.range(at: 0), in: result),
                  let varRange = Range(match.range(at: 1), in: result),
                  let offRange = Range(match.range(at: 2), in: result),
                  let szRange = Range(match.range(at: 3), in: result),
                  let off = Int(result[offRange]),
                  let sz = Int(result[szRange]),
                  off >= 0, sz >= 1, sz <= 16 else { continue }
            let ident = String(result[varRange])
            let replacement: String
            switch sz {
            case 1:
                replacement = "(*((uint8_t *)&(\(ident)) + \(off)))"
            case 2:
                replacement = "(*((uint16_t *)((uint8_t *)&(\(ident)) + \(off))))"
            case 4:
                replacement = "(*((uint32_t *)((uint8_t *)&(\(ident)) + \(off))))"
            case 3, 5, 6, 7:
                replacement = "(*((uint\(sz) *)((uint8_t *)&(\(ident)) + \(off))))"
            case 8:
                replacement = "(*((uint64_t *)((uint8_t *)&(\(ident)) + \(off))))"
            case 9...15:
                replacement = "(*((unkuint\(sz) *)((uint8_t *)&(\(ident)) + \(off))))"
            case 16:
                replacement = "(*((__uint128_t *)((uint8_t *)&(\(ident)) + \(off))))"
            default:
                let shift = off * 8
                let maskHex = sz >= 8 ? "FFFFFFFFFFFFFFFF" : String((UInt64(1) << (sz * 8)) - 1, radix: 16, uppercase: true)
                replacement = "((((uint64_t)(\(ident))) >> \(shift)) & 0x\(maskHex)ULL)"
            }
            result.replaceSubrange(fullRange, with: replacement)
        }
        return result
    }

    private static func isSetjmpBufferIdentifier(_ ident: String, in source: String) -> Bool {
        let escaped = NSRegularExpression.escapedPattern(for: ident)
        let pattern = #"\b_?(?:sig)?(?:set|long)jmp\s*\([^;\n]*\b"# + escaped + #"\b"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return false }
        let range = NSRange(source.startIndex..<source.endIndex, in: source)
        return regex.firstMatch(in: source, options: [], range: range) != nil
    }

    /// When a `void` function is promoted to `int64_t` because ARM64 `-O2` emitted a tail call,
    /// rewrites a trailing bare call statement before the function's closing `}` into `return <call>;`.
    private static func promoteTrailingTailCallReturn(in source: String, functionName: String) -> String {
        let lines = source.components(separatedBy: .newlines)
        let sigPrefix = "int64_t \(functionName)("
        let sigExact = "int64_t \(functionName)"
        guard let startIdx = lines.indices.first(where: { idx in
            let line = lines[idx]
            if line.contains(sigPrefix) { return true }
            if line.trimmingCharacters(in: .whitespaces) == sigExact,
               idx + 1 < lines.count,
               lines[idx + 1].trimmingCharacters(in: .whitespaces).hasPrefix("(") {
                return true
            }
            return false
        }) else { return source }
        var braceDepth = 0
        var seenOpen = false
        var closeIdx: Int?
        for i in startIdx..<lines.count {
            for ch in lines[i] {
                if ch == "{" {
                    braceDepth += 1
                    seenOpen = true
                } else if ch == "}" {
                    braceDepth -= 1
                    if seenOpen && braceDepth == 0 {
                        closeIdx = i
                        break
                    }
                }
            }
            if closeIdx != nil { break }
        }
        guard let endIdx = closeIdx, endIdx > startIdx else { return source }
        var updated = lines
        var trailingReturnIdx: Int?
        for i in stride(from: endIdx - 1, through: startIdx, by: -1) {
            let trimmed = updated[i].trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("//") || trimmed.hasPrefix("/*") {
                continue
            }
            if trimmed == "return;" {
                trailingReturnIdx = i
                continue
            }
            if trimmed == ";", i > startIdx {
                let prevLine = updated[i - 1]
                let prevTrimmed = prevLine.trimmingCharacters(in: .whitespaces)
                let nonReturningPrefixes = [
                    "exit(", "_exit(", "_Exit(", "abort(", "err(", "errx(", "verr(", "verrx(",
                    "longjmp(", "siglongjmp(", "__assert_rtn(", "free(",
                    "___stack_chk_fail(", "__stack_chk_fail(",
                ]
                let prevStartsLikeCall = (prevTrimmed.first?.isLetter == true || prevTrimmed.first == "_" || prevTrimmed.hasPrefix("(*"))
                let prevIsNonReturning = nonReturningPrefixes.contains { prevTrimmed.hasPrefix($0) }
                if prevStartsLikeCall, !prevIsNonReturning, !prevTrimmed.hasPrefix("return "), !prevTrimmed.contains(" = "),
                   prevTrimmed.hasSuffix(")"), prevTrimmed.contains("(") {
                    let indent = prevLine.prefix(while: { $0 == " " || $0 == "\t" })
                    updated[i - 1] = "\(indent)return (int64_t)(\(prevTrimmed));"
                    updated[i] = ""
                    if let retIdx = trailingReturnIdx {
                        updated[retIdx] = ""
                    }
                    break
                }
            }
            let nonReturningPrefixes = [
                "exit(", "_exit(", "_Exit(", "abort(", "err(", "errx(", "verr(", "verrx(",
                "longjmp(", "siglongjmp(", "__assert_rtn(", "free(",
                "___stack_chk_fail(", "__stack_chk_fail(",
            ]
            if trimmed.hasSuffix(");"), trimmed.contains("(") || i > startIdx {
                // Walk backward to find the start line of a single-line or multi-line bare call statement.
                var parenBalance = 0
                var callStartIdx: Int?
                for j in stride(from: i, through: startIdx + 1, by: -1) {
                    let jt = updated[j].trimmingCharacters(in: .whitespaces)
                    if j < i && (jt.contains(";") || jt == "{" || jt == "}") {
                        break
                    }
                    for ch in jt.reversed() {
                        if ch == ")" {
                            parenBalance += 1
                        } else if ch == "(" {
                            parenBalance -= 1
                        }
                    }
                    if parenBalance == 0 {
                        callStartIdx = j
                        break
                    }
                }
                if let cStart = callStartIdx {
                    let cTrim = updated[cStart].trimmingCharacters(in: .whitespaces)
                    let beforeParen = cTrim.split(separator: "(", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
                    let isControlKeyword = ["if", "for", "while", "switch", "return"].contains {
                        beforeParen.trimmingCharacters(in: .whitespaces) == $0
                            || cTrim.hasPrefix("\($0) ") || cTrim.hasPrefix("\($0)(")
                    }
                    let startsLikeCall = !isControlKeyword
                        && (cTrim.first?.isLetter == true || cTrim.first == "_" || cTrim.hasPrefix("(*"))
                        && !beforeParen.contains("=")
                        && cTrim.contains("(")
                    if startsLikeCall {
                        let isNonReturning = nonReturningPrefixes.contains { cTrim.hasPrefix($0) }
                        if isNonReturning {
                            updated[i] = "\(updated[i]) return 0;"
                        } else {
                            let indent = updated[cStart].prefix(while: { $0 == " " || $0 == "\t" })
                            updated[cStart] = "\(indent)return \(cTrim)"
                        }
                        if let retIdx = trailingReturnIdx {
                            updated[retIdx] = ""
                        }
                        break
                    }
                }
            }
            if let retIdx = trailingReturnIdx {
                if trimmed.hasSuffix(";"),
                   let eqRange = trimmed.range(of: " = ") {
                    let lhs = String(trimmed[..<eqRange.lowerBound]).trimmingCharacters(in: .whitespaces)
                    if !lhs.isEmpty && !lhs.contains(" ") {
                        let indent = updated[retIdx].prefix(while: { $0 == " " || $0 == "\t" })
                        updated[retIdx] = "\(indent)return (int64_t)(\(lhs));"
                        break
                    }
                }
                // Check if the statement immediately preceding `return;` is a `stack_chk_guard` epilogue
                // whose `___stack_chk_fail(<expr>)` preserves the ARM64 `x0` return expression
                // (e.g. `if (...stack_chk_guard...) { ___stack_chk_fail(-(uint)(uVar2 != 0 || uVar1 != 0)); } return;`).
                if trimmed == "}" {
                    var stackChkExpr: String?
                    var stackChkIfIdx: Int?
                    for k in stride(from: i - 1, through: max(startIdx, i - 8), by: -1) {
                        let cand = updated[k].trimmingCharacters(in: .whitespaces)
                        if cand.contains("___stack_chk_fail(") || cand.contains("__stack_chk_fail(") {
                            if let openIdx = cand.firstIndex(of: "("),
                               let closeIdx = cand.lastIndex(of: ")"),
                               openIdx < closeIdx {
                                let inner = cand[cand.index(after: openIdx)..<closeIdx]
                                    .trimmingCharacters(in: .whitespaces)
                                if !inner.isEmpty {
                                    stackChkExpr = inner
                                }
                            }
                        }
                        if cand.contains("stack_chk_guard") {
                            stackChkIfIdx = k
                            break
                        }
                    }
                    if let expr = stackChkExpr {
                        let indent = updated[retIdx].prefix(while: { $0 == " " || $0 == "\t" })
                        updated[retIdx] = "\(indent)return (int64_t)(\(expr));"
                        break
                    }
                    // If `___stack_chk_fail()` had no argument, check for an optional stack-wipe epilogue
                    // (`local_XX = 0; ...`) preceded by a standalone function call whose return value
                    // Ghidra dropped (e.g. `mix_block(...); [local_88 = 0;] if (stack_chk_guard) ... return;`).
                    if let guardIdx = stackChkIfIdx {
                        let wipeRegex = try? NSRegularExpression(
                            pattern: #"^\s*(?:local_|uStack_|auStack_|lStack_)[A-Za-z0-9_]+\s*=\s*0\s*;$"#
                        )
                        var scanIdx = guardIdx - 1
                        while scanIdx > startIdx {
                            let sTrim = updated[scanIdx].trimmingCharacters(in: .whitespaces)
                            if sTrim.isEmpty || sTrim.hasPrefix("//") || sTrim.hasPrefix("/*") {
                                scanIdx -= 1
                                continue
                            }
                            let sr = NSRange(sTrim.startIndex..<sTrim.endIndex, in: sTrim)
                            if wipeRegex?.firstMatch(in: sTrim, options: [], range: sr) != nil {
                                scanIdx -= 1
                                continue
                            }
                            break
                        }
                        if scanIdx > startIdx {
                            let callTrim = updated[scanIdx].trimmingCharacters(in: .whitespaces)
                            let callStartsLikeCall = (callTrim.first?.isLetter == true || callTrim.first == "_")
                            let skipCallPrefixes = nonReturningPrefixes + ["memset(", "bzero(", "memcpy(", "memmove("]
                            let isSkippedCall = skipCallPrefixes.contains { callTrim.hasPrefix($0) }
                            if callStartsLikeCall, !isSkippedCall, !callTrim.hasPrefix("return "),
                               !callTrim.contains(" = "), callTrim.hasSuffix(");"), callTrim.contains("(") {
                                let callIndent = updated[scanIdx].prefix(while: { $0 == " " || $0 == "\t" })
                                let callExpr = String(callTrim.dropLast()) // strip trailing `;`
                                updated[scanIdx] = "\(callIndent)int64_t unbin_ret = (int64_t)(\(callExpr));"
                                let retIndent = updated[retIdx].prefix(while: { $0 == " " || $0 == "\t" })
                                updated[retIdx] = "\(retIndent)return unbin_ret;"
                                break
                            }
                        }
                    }
                }
                // Header-prefixed NUL-terminated buffer allocator pattern (e.g. `sdsnewlen` under `-O3`):
                // `*(undefined1 *)((long)pvVar2 + param_2 + lVar5) = 0; return;`
                // returns `(long)pvVar2 + lVar5` (payload pointer after header), not bare `pvVar2`.
                let hdrNulTermRegex1 = try? NSRegularExpression(
                    pattern: #"^\*\((?:undefined1|char|byte|uint8_t)\s*\*\)\(\((?:long|uintptr_t|char\s*\*)\)(p[a-z]?Var\d+)\s*\+\s*param_\d+\s*\+\s*([lu]Var\d+)\)\s*=\s*0\s*;$"#
                )
                let hdrNulTermRegex2 = try? NSRegularExpression(
                    pattern: #"^\*\((?:undefined1|char|byte|uint8_t)\s*\*\)\(\((?:long|uintptr_t|char\s*\*)\)(p[a-z]?Var\d+)\s*\+\s*([lu]Var\d+)\s*\+\s*param_\d+\)\s*=\s*0\s*;$"#
                )
                let trimRange = NSRange(trimmed.startIndex..<trimmed.endIndex, in: trimmed)
                if let m = hdrNulTermRegex1?.firstMatch(in: trimmed, options: [], range: trimRange)
                    ?? hdrNulTermRegex2?.firstMatch(in: trimmed, options: [], range: trimRange),
                   m.numberOfRanges >= 3,
                   let rPtr = Range(m.range(at: 1), in: trimmed),
                   let rHdr = Range(m.range(at: 2), in: trimmed) {
                    let indent = updated[retIdx].prefix(while: { $0 == " " || $0 == "\t" })
                    updated[retIdx] = "\(indent)return (int64_t)((long)\(trimmed[rPtr]) + \(trimmed[rHdr]));"
                    break
                }
                // Fallback: when a promoted void->int64_t function ends with `return;` after field
                // initialization (e.g. `*(char *)((long)pvVar3 + ...) = 0;` or a closing `}`),
                // first check if `}` closes a trailing `if (...) { ... tail_call(...); }` block;
                // otherwise scan backward for the most recently assigned pointer/result variable.
                if trimmed == "}" {
                    var innerIdx = i - 1
                    var promotedBlockTail = false
                    while innerIdx > startIdx {
                        let innerTrim = updated[innerIdx].trimmingCharacters(in: .whitespaces)
                        if innerTrim.isEmpty || innerTrim.hasPrefix("//") || innerTrim.hasPrefix("/*") {
                            innerIdx -= 1
                            continue
                        }
                        let innerNonRet = nonReturningPrefixes.contains { innerTrim.hasPrefix($0) }
                        if !innerNonRet,
                           !innerTrim.hasPrefix("return "),
                           !innerTrim.hasPrefix("if "),
                           !innerTrim.hasPrefix("if("),
                           !innerTrim.hasPrefix("while"),
                           !innerTrim.hasPrefix("for"),
                           !innerTrim.contains(" = "),
                           innerTrim.hasSuffix(");"),
                           innerTrim.contains("(") {
                            let innerIndent = updated[innerIdx].prefix(while: { $0 == " " || $0 == "\t" })
                            updated[innerIdx] = "\(innerIndent)return \(innerTrim)"
                            let retIndent = updated[retIdx].prefix(while: { $0 == " " || $0 == "\t" })
                            updated[retIdx] = "\(retIndent)return 0;"
                            promotedBlockTail = true
                        }
                        break
                    }
                    if promotedBlockTail {
                        break
                    }
                }
                // Prefer pointer vars (`p*Var*`), then 64-bit call results (`lVar*`/`uVar*`/`sVar*`),
                // then wider integer vars before falling back to byte vars (`bVar*`/`cVar*`).
                var inferredPtrVar: String?
                var inferredCallResultVar: String?
                var inferredWideVar: String?
                var inferredAnyVar: String?
                let ptrAssignRegex = try? NSRegularExpression(pattern: #"^\s*(p[a-z]?Var\d+)\s*="#)
                let callAssignRegex = try? NSRegularExpression(pattern: #"^\s*([lus]Var\d+)\s*=\s*(?:\([^)]+\)\s*)?[A-Za-z_][A-Za-z0-9_]*\s*\("#)
                let wideAssignRegex = try? NSRegularExpression(pattern: #"^\s*([lusi]Var\d+)\s*="#)
                let anyAssignRegex = try? NSRegularExpression(pattern: #"^\s*([a-z]{1,2}Var\d+)\s*="#)
                for j in stride(from: i, through: startIdx, by: -1) {
                    let candidate = updated[j]
                    let cr = NSRange(candidate.startIndex..<candidate.endIndex, in: candidate)
                    if inferredPtrVar == nil,
                       let m = ptrAssignRegex?.firstMatch(in: candidate, options: [], range: cr),
                       m.numberOfRanges >= 2,
                       let r = Range(m.range(at: 1), in: candidate) {
                        inferredPtrVar = String(candidate[r])
                        break
                    }
                    if inferredCallResultVar == nil,
                       let m = callAssignRegex?.firstMatch(in: candidate, options: [], range: cr),
                       m.numberOfRanges >= 2,
                       let r = Range(m.range(at: 1), in: candidate) {
                        inferredCallResultVar = String(candidate[r])
                    }
                    if inferredWideVar == nil,
                       let m = wideAssignRegex?.firstMatch(in: candidate, options: [], range: cr),
                       m.numberOfRanges >= 2,
                       let r = Range(m.range(at: 1), in: candidate) {
                        inferredWideVar = String(candidate[r])
                    }
                    if inferredAnyVar == nil,
                       let m = anyAssignRegex?.firstMatch(in: candidate, options: [], range: cr),
                       m.numberOfRanges >= 2,
                       let r = Range(m.range(at: 1), in: candidate) {
                        inferredAnyVar = String(candidate[r])
                    }
                }
                if let retVar = inferredPtrVar ?? inferredCallResultVar ?? inferredWideVar ?? inferredAnyVar {
                    let indent = updated[retIdx].prefix(while: { $0 == " " || $0 == "\t" })
                    updated[retIdx] = "\(indent)return (int64_t)(\(retVar));"
                }
            } else if trimmed == "}" {
                // When the function ends with a closing `}` of a trailing `if (...) { ... tail_call(...); }`
                // block (e.g. `json_parse_string`), promote the tail call inside that block to `return ...;`
                // and append `return 0;` for the fall-through path.
                var innerIdx = i - 1
                while innerIdx > startIdx {
                    let innerTrim = updated[innerIdx].trimmingCharacters(in: .whitespaces)
                    if innerTrim.isEmpty || innerTrim.hasPrefix("//") || innerTrim.hasPrefix("/*") {
                        innerIdx -= 1
                        continue
                    }
                    let innerNonRet = nonReturningPrefixes.contains { innerTrim.hasPrefix($0) }
                    if !innerNonRet,
                       !innerTrim.hasPrefix("return "),
                       !innerTrim.hasPrefix("if "),
                       !innerTrim.hasPrefix("if("),
                       !innerTrim.hasPrefix("while"),
                       !innerTrim.hasPrefix("for"),
                       !innerTrim.contains(" = "),
                       innerTrim.hasSuffix(");"),
                       innerTrim.contains("(") {
                        let innerIndent = updated[innerIdx].prefix(while: { $0 == " " || $0 == "\t" })
                        updated[innerIdx] = "\(innerIndent)return \(innerTrim)"
                        updated[i] = "\(updated[i])\n  return 0;"
                    }
                    break
                }
            }
            break
        }
        // Also fix any earlier bare `return;` statements in the promoted int64_t function:
        // if immediately preceded by a tail-call statement `foo(...);`, promote to `return foo(...);`;
        // otherwise, if not a NULL-check early return, infer the most recently assigned pointer var or `param_1`.
        let nonReturningPrefixesEarly = [
            "exit(", "_exit(", "_Exit(", "abort(", "err(", "errx(", "verr(", "verrx(",
            "longjmp(", "siglongjmp(", "__assert_rtn(", "free(",
            "___stack_chk_fail(", "__stack_chk_fail(",
        ]
        let earlyPtrAssignRegex = try? NSRegularExpression(pattern: #"^\s*(p[a-z]?Var\d+)\s*="#)
        let stackChkFailArgRegex = try? NSRegularExpression(pattern: #"___?stack_chk_fail\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)"#)
        let sigHasParam1 = updated[startIdx].contains("param_1")
        for idx in (startIdx + 1)..<endIdx {
            let trimmed = updated[idx].trimmingCharacters(in: .whitespaces)
            guard trimmed == "return;" else { continue }
            let indent = updated[idx].prefix(while: { $0 == " " || $0 == "\t" })
            var prevIdx = idx - 1
            while prevIdx > startIdx && updated[prevIdx].trimmingCharacters(in: .whitespaces).isEmpty {
                prevIdx -= 1
            }
            let prevTrimmed = prevIdx > startIdx ? updated[prevIdx].trimmingCharacters(in: .whitespaces) : ""
            if prevTrimmed.contains("stack_chk_guard") {
                var stackChkRetVar: String?
                var gotoLabel: String?
                let gotoRegex = try? NSRegularExpression(pattern: #"^\s*goto\s+(LAB_[0-9A-Fa-f]+)\s*;$"#)
                for k in (idx + 1)..<min(endIdx, idx + 8) {
                    let cand = updated[k]
                    let cr = NSRange(cand.startIndex..<cand.endIndex, in: cand)
                    if let m = stackChkFailArgRegex?.firstMatch(in: cand, options: [], range: cr),
                       m.numberOfRanges >= 2,
                       let r = Range(m.range(at: 1), in: cand) {
                        stackChkRetVar = String(cand[r])
                        break
                    }
                    if gotoLabel == nil,
                       let gm = gotoRegex?.firstMatch(in: cand, options: [], range: cr),
                       gm.numberOfRanges >= 2,
                       let lr = Range(gm.range(at: 1), in: cand) {
                        gotoLabel = String(cand[lr])
                    }
                }
                if stackChkRetVar == nil, let label = gotoLabel {
                    let labelMarker = "\(label):"
                    for lIdx in (startIdx + 1)..<endIdx {
                        if updated[lIdx].trimmingCharacters(in: .whitespaces) == labelMarker {
                            for k in (lIdx + 1)..<min(endIdx, lIdx + 8) {
                                let cand = updated[k]
                                let cr = NSRange(cand.startIndex..<cand.endIndex, in: cand)
                                if let m = stackChkFailArgRegex?.firstMatch(in: cand, options: [], range: cr),
                                   m.numberOfRanges >= 2,
                                   let r = Range(m.range(at: 1), in: cand) {
                                    stackChkRetVar = String(cand[r])
                                    break
                                }
                            }
                            break
                        }
                    }
                }
                if let retVar = stackChkRetVar {
                    updated[idx] = "\(indent)return (int64_t)(\(retVar));"
                    continue
                }
            }
            let prevIsNonReturning = nonReturningPrefixesEarly.contains { prevTrimmed.hasPrefix($0) }
            if prevTrimmed.hasPrefix("("),
               prevTrimmed.hasSuffix(");"),
               prevIdx - 1 > startIdx {
                let calleeTrim = updated[prevIdx - 1].trimmingCharacters(in: .whitespaces)
                let calleeIsIdent = calleeTrim.range(of: #"^[A-Za-z_][A-Za-z0-9_]*$"#, options: .regularExpression) != nil
                let calleeNonRet = nonReturningPrefixesEarly.contains { "\(calleeTrim)(".hasPrefix($0) }
                if calleeIsIdent && !calleeNonRet {
                    let calleeIndent = updated[prevIdx - 1].prefix(while: { $0 == " " || $0 == "\t" })
                    updated[prevIdx - 1] = "\(calleeIndent)return \(calleeTrim)"
                    updated[idx] = ""
                    continue
                }
            }
            if !prevIsNonReturning,
               !prevTrimmed.hasPrefix("("),
               !prevTrimmed.hasPrefix("return "),
               !prevTrimmed.hasPrefix("if "),
               !prevTrimmed.hasPrefix("if("),
               !prevTrimmed.hasPrefix("while"),
               !prevTrimmed.hasPrefix("for"),
               !prevTrimmed.contains(" = "),
               prevTrimmed.hasSuffix(");"),
               prevTrimmed.contains("(") {
                let prevIndent = updated[prevIdx].prefix(while: { $0 == " " || $0 == "\t" })
                updated[prevIdx] = "\(prevIndent)return \(prevTrimmed)"
                updated[idx] = ""
            } else if prevTrimmed.contains("== (void *)0x0") || prevTrimmed.contains("== 0)") || prevTrimmed.contains("== NULL)") {
                updated[idx] = "\(indent)return 0;"
            } else {
                let nulTermBaseRegex = try? NSRegularExpression(
                    pattern: #"^\*\((?:undefined1|char|byte|uint8_t)\s*\*\)\((?:\(long\))?([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*[A-Za-z0-9_]+\)\s*=\s*0;$"#
                )
                let prevRange = NSRange(prevTrimmed.startIndex..<prevTrimmed.endIndex, in: prevTrimmed)
                if let nm = nulTermBaseRegex?.firstMatch(in: prevTrimmed, options: [], range: prevRange),
                   nm.numberOfRanges >= 2,
                   let rBase = Range(nm.range(at: 1), in: prevTrimmed) {
                    updated[idx] = "\(indent)return (int64_t)(\(prevTrimmed[rBase]));"
                    continue
                }
                var inferredEarlyPtr: String?
                for j in stride(from: prevIdx, through: startIdx + 1, by: -1) {
                    let cand = updated[j]
                    let cr = NSRange(cand.startIndex..<cand.endIndex, in: cand)
                    if let m = earlyPtrAssignRegex?.firstMatch(in: cand, options: [], range: cr),
                       m.numberOfRanges >= 2,
                       let r = Range(m.range(at: 1), in: cand) {
                        inferredEarlyPtr = String(cand[r])
                        break
                    }
                }
                if let ptrVar = inferredEarlyPtr {
                    updated[idx] = "\(indent)return (int64_t)(\(ptrVar));"
                } else if sigHasParam1 {
                    updated[idx] = "\(indent)return (int64_t)(param_1);"
                } else {
                    updated[idx] = "\(indent)return 0;"
                }
            }
        }
        return updated.joined(separator: "\n")
    }

    /// Packages the standalone `RecoveredProject/` into a self-contained ZIP archive
    /// (excluding compiled binaries in `build/` so the recipient rebuilds cleanly from source).
}
