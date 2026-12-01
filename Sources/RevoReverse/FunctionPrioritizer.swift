import Foundation

struct FunctionPriority: Codable, Equatable, Identifiable, Sendable {
    var function: GhidraFunction
    var score: Int
    var reasons: [String]
    var inboundCallCount: Int
    var id: String { function.imageRelativeOffset }
}

/// Deterministic triage over real Ghidra output. Scores select review order; they do not
/// assert function meaning or behavioral importance.
enum FunctionPrioritizer {
    private static let lifecycleTerms = [
        "main", "application:didfinishlaunching", "touchesbegan", "touchesmoved",
        "touchesended", "handleevent", "draw", "update", "initialize", "initwith"
    ]
    private static let semanticTerms = [
        "network", "http", "request", "crypto", "encrypt", "decrypt", "auth",
        "login", "payment", "store", "save", "load", "parse", "decode", "encode",
        "file", "database", "sqlite", "keychain", "token", "password", "urlsession"
    ]
    private static let decompilationWarningMarkers = [
        "warning: control flow encountered bad instruction data",
        "warning: bad instruction",
        "halt_baddata",
        "undefined4 in_",
        "coprocessor_function",
        "coprocessor_movefromrt",
        // Ghidra's ARMv7 output for the current Evernote sample uses these markers even when
        // `decompilationStatus` is `decompiled`. Treat them as quality warnings, not valid
        // semantic structure: the body may be a trap, or control flow/register state was lost.
        "software_udf(",
        "software_interrupt(",
        "software_bkpt(",
        "could not recover jumptable",
        "too many branches",
        "treating indirect jump as call",
        "unaff_",
        "in_ng",
        "in_zr",
        "in_cy",
        "in_ov",
        "in_cr",
        "in_r",
        "in_lr",
        "ustack_",
        "in_stack_"
    ]

    static func rank(_ functions: [GhidraFunction], targetTerms: [String] = [], limit: Int? = nil,
                     cancellationToken: ProcessCancellationToken? = nil) -> [FunctionPriority] {
        (try? rankCancellable(functions, targetTerms: targetTerms, limit: limit,
                                cancellationToken: cancellationToken)) ?? []
    }

    static func rankCancellable(_ functions: [GhidraFunction], targetTerms: [String] = [], limit: Int? = nil,
                                cancellationToken: ProcessCancellationToken? = nil) throws -> [FunctionPriority] {
        let inbound = inboundCounts(functions)
        let requested = targetTerms.map(normalize).filter { !$0.isEmpty }
        var ranked: [FunctionPriority] = []
        ranked.reserveCapacity(functions.count)
        for (idx, function) in functions.enumerated() {
            if idx % 256 == 0, cancellationToken?.isCancelled == true || Task.isCancelled {
                throw ProcessRunnerError.cancelled
            }
            let searchable = requested.isEmpty
                ? ""
                : normalize([function.name, function.signature, function.pseudocode].joined(separator: "\n"))
            let name = normalize(function.name)
            let callerCount = inbound[function.entryAddress] ?? 0
            var score = 0
            var reasons: [String] = []

            if name.contains("main") || name.contains("uiapplicationmain") {
                score += 30
                reasons.append("入口或主调度函数名称")
            }
            let lifecycle = lifecycleTerms.filter { name.contains($0) }
            if !lifecycle.isEmpty {
                score += min(24, lifecycle.count * 12)
                reasons.append("生命周期或交互回调：\(lifecycle.joined(separator: ", "))")
            }
            if callerCount > 0 {
                let points = min(20, callerCount * 4)
                score += points
                reasons.append("被 \(callerCount) 个已分析函数调用（+\(points)）")
            }
            let matchedTerms = requested.filter { searchable.contains($0) }
            if !matchedTerms.isEmpty {
                score += matchedTerms.count * 15
                reasons.append("匹配研究关键词：\(matchedTerms.joined(separator: ", "))")
            }
            let semantic = semanticTerms.filter { name.contains($0) }
            if !semantic.isEmpty {
                score += min(12, semantic.count * 4)
                reasons.append("名称包含敏感或数据处理线索：\(semantic.joined(separator: ", "))")
            }
            if function.decompilationStatus == "decompiled", !function.pseudocode.isEmpty {
                score += 3
                reasons.append("已有可检查的 Ghidra 伪代码")
            }
            if function.bodyBytes >= 32 {
                let points = min(8, Int(function.bodyBytes / 128) + 1)
                score += points
                reasons.append("非平凡函数体（\(function.bodyBytes) bytes，+\(points)）")
            }
            if function.thunk {
                score -= 30
                reasons.append("Thunk 跳转桩通常缺少可恢复的函数逻辑（降低优先级）")
            }
            let loweredPseudocode = function.pseudocode.lowercased()
            let warningCount = decompilationWarningMarkers.filter {
                loweredPseudocode.contains($0)
            }.count
            if warningCount > 0 {
                let penalty = min(40, warningCount * 10)
                score -= penalty
                reasons.append("Ghidra 伪代码含 \(warningCount) 类反编译异常标记（-\(penalty)）")
            }
            if isTrivialVoidReturn(function.pseudocode) {
                score -= 6
                reasons.append("函数体仅直接返回，没有可恢复的行为线索（-6）")
            }
            if reasons.isEmpty { reasons.append("目前没有匹配的优先级线索") }
            ranked.append(FunctionPriority(function: function, score: score, reasons: reasons, inboundCallCount: callerCount))
        }
        ranked.sort {
            if $0.score != $1.score { return $0.score > $1.score }
            return $0.function.imageRelativeOffset.localizedStandardCompare($1.function.imageRelativeOffset) == .orderedAscending
        }
        guard let limit else { return ranked }
        return Array(ranked.prefix(max(0, limit)))
    }

    /// Prioritizes non-empty pseudocode without known fatal instruction/control-flow corruption.
    /// The general browser can still call `rank` to retain unavailable and damaged functions.
    static func rankAnalyzable(_ functions: [GhidraFunction], targetTerms: [String] = [],
                               limit: Int? = nil) -> [FunctionPriority] {
        let analyzable = functions.filter(GhidraQualityAssessment.isSuitableForSemanticInference)
        return rank(analyzable, targetTerms: targetTerms, limit: limit)
    }

    private static func inboundCounts(_ functions: [GhidraFunction]) -> [String: Int] {
        var counts: [String: Int] = [:]
        for function in functions {
            for address in Set(function.calledAddresses) { counts[address, default: 0] += 1 }
        }
        return counts
    }

    private static func normalize(_ value: String) -> String {
        value.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: Locale(identifier: "en_US_POSIX"))
            .replacingOccurrences(of: "[^a-z0-9_:+-]", with: "", options: .regularExpression)
    }

    private static func isTrivialVoidReturn(_ pseudocode: String) -> Bool {
        let pattern = try? NSRegularExpression(pattern: #"/\*.*?\*/|//[^\n]*"#,
            options: [.dotMatchesLineSeparators])
        let range = NSRange(pseudocode.startIndex..<pseudocode.endIndex, in: pseudocode)
        let withoutComments = pattern?.stringByReplacingMatches(in: pseudocode, range: range,
            withTemplate: "") ?? pseudocode
        let compact = withoutComments.lowercased().filter { !$0.isWhitespace }
        return compact.hasSuffix("{return;}")
    }
}
