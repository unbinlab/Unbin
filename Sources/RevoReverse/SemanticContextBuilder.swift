import CryptoKit
import Foundation

/// Deterministic, bounded, redacted per-function context attached to `SemanticAnalysisRequest`.
struct SemanticFunctionContext: Codable, Equatable, Sendable {
    var callers: [String]
    var callees: [String]
    var referencedStrings: [String]
    var imports: [String]
    var machOCorrelations: [String]
    var pseudocodeTruncated: Bool
    var originalPseudocodeBytes: Int
    var originalPseudocodeSHA256: String?

    var isEmpty: Bool {
        callers.isEmpty
            && callees.isEmpty
            && referencedStrings.isEmpty
            && imports.isEmpty
            && machOCorrelations.isEmpty
            && !pseudocodeTruncated
    }
}

/// Pure, deterministic builder for bounded, redacted, injection-fenced AI semantic context.
enum SemanticContextBuilder {
    static let maxPseudocodeBytes = 16_000
    static let maxCallGraphItems = 12
    static let maxStringItems = 16
    static let maxStringLength = 200
    static let maxImportItems = 16
    static let maxCorrelationItems = 12

    private static let homePathRegex = try? NSRegularExpression(
        pattern: #"/Users/[^/\s"'\\,;()\[\]{}<>]+"#
    )

    static func redactSensitiveText(_ text: String) -> String {
        guard !text.isEmpty else { return text }
        var redacted = AIProviderSecretRedactor.redact(text)
        if let regex = homePathRegex {
            let range = NSRange(redacted.startIndex..<redacted.endIndex, in: redacted)
            redacted = regex.stringByReplacingMatches(
                in: redacted,
                options: [],
                range: range,
                withTemplate: "/Users/[REDACTED_USER]"
            )
        }
        return redacted
    }

    static func boundedPseudocode(
        _ raw: String,
        maxBytes: Int = maxPseudocodeBytes
    ) -> (text: String, truncated: Bool, originalBytes: Int, originalSHA256: String?) {
        let originalBytes = raw.utf8.count
        guard originalBytes > maxBytes else {
            return (raw, false, originalBytes, nil)
        }
        let digest = SHA256.hash(data: Data(raw.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
        let marker = "\n/* [TRUNCATED_PSEUDOCODE: original_bytes=\(originalBytes), sha256=\(digest)] */\n"
        let budget = max(256, maxBytes - marker.utf8.count)
        let halfBudget = budget / 2
        let head = utf8Prefix(raw, maxBytes: halfBudget)
        let tail = utf8Suffix(raw, maxBytes: budget - head.utf8.count)
        return (head + marker + tail, true, originalBytes, digest)
    }

    static func sanitizeSupportingEvidence(
        _ evidence: [Evidence],
        binarySHA256: String,
        limit: Int = 12
    ) -> [Evidence] {
        evidence
            .filter { item in
                item.kind != .inferred
                    && !isSemanticAnalysisStatusEvidence(item)
                    && (item.provenance?.binarySHA256 == nil || item.provenance?.binarySHA256 == binarySHA256)
            }
            .prefix(limit)
            .map { item in
                var copy = item
                copy.title = redactSensitiveText(item.title)
                copy.detail = redactSensitiveText(item.detail)
                copy.source = redactSensitiveText(item.source)
                return copy
            }
    }

    static func buildFunctionContext(
        for function: GhidraFunction,
        in analysis: GhidraResult,
        facts: FileFacts,
        originalPseudocodeBytes: Int,
        pseudocodeTruncated: Bool,
        originalPseudocodeSHA256: String?
    ) -> SemanticFunctionContext {
        let byNormalizedAddr = Dictionary(
            analysis.functions.map { (normalizeHex($0.entryAddress), $0) },
            uniquingKeysWith: { first, _ in first }
        )
        let targetNorm = normalizeHex(function.entryAddress)
        let callerMap = WorkbenchQueryService.callerIndex(in: analysis)

        let rawCallerAddrs = callerMap[function.entryAddress]
            ?? callerMap.first(where: { normalizeHex($0.key) == targetNorm })?.value
            ?? []
        let callers = rawCallerAddrs
            .sorted()
            .prefix(maxCallGraphItems)
            .map { addr -> String in
                let name = byNormalizedAddr[normalizeHex(addr)]?.name ?? addr
                return redactSensitiveText("\(name) @ \(addr)")
            }

        let callees = function.calledAddresses
            .prefix(maxCallGraphItems)
            .map { addr -> String in
                let name = byNormalizedAddr[normalizeHex(addr)]?.name ?? addr
                return redactSensitiveText("\(name) @ \(addr)")
            }

        let strings = (analysis.strings ?? [])
            .filter { item in
                item.referencingFunctions.contains { normalizeHex($0) == targetNorm }
            }
            .sorted { $0.address < $1.address }
            .prefix(maxStringItems)
            .map { item -> String in
                let clean = redactSensitiveText(String(item.value.prefix(maxStringLength)))
                return "\(item.address): \(clean)"
            }

        let imports = facts.dependencies
            .prefix(maxImportItems)
            .map { redactSensitiveText(String($0.prefix(maxStringLength))) }

        let correlationReport = WorkbenchQueryService.correlateMachOEvidence(facts: facts, analysis: analysis)
        let correlations = correlationReport.links
            .filter { normalizeHex($0.matchedFunctionAddress) == targetNorm }
            .sorted { $0.id < $1.id }
            .prefix(maxCorrelationItems)
            .map { link -> String in
                redactSensitiveText("[\(link.kind)] \(link.label) (\(link.detail))")
            }

        return SemanticFunctionContext(
            callers: callers,
            callees: callees,
            referencedStrings: strings,
            imports: imports,
            machOCorrelations: correlations,
            pseudocodeTruncated: pseudocodeTruncated,
            originalPseudocodeBytes: originalPseudocodeBytes,
            originalPseudocodeSHA256: originalPseudocodeSHA256
        )
    }

    static func makeSemanticAnalysisRequest(
        project: StudyProject,
        function: GhidraFunction,
        analysis: GhidraResult,
        facts: FileFacts,
        targetTerms: [String],
        provider: SemanticProviderConfiguration,
        remoteDataAuthorized: Bool
    ) -> SemanticAnalysisRequest {
        let redactedRawPseudocode = redactSensitiveText(function.pseudocode)
        let sliced = boundedPseudocode(redactedRawPseudocode)

        var boundedFunction = function
        boundedFunction.name = redactSensitiveText(function.name)
        boundedFunction.signature = redactSensitiveText(function.signature)
        boundedFunction.pseudocode = sliced.text

        let functionContext = buildFunctionContext(
            for: function,
            in: analysis,
            facts: facts,
            originalPseudocodeBytes: sliced.originalBytes,
            pseudocodeTruncated: sliced.truncated,
            originalPseudocodeSHA256: sliced.originalSHA256
        )

        let supporting = sanitizeSupportingEvidence(
            project.evidence,
            binarySHA256: analysis.sha256,
            limit: 12
        )
        let redactedTerms = targetTerms.map { redactSensitiveText($0) }

        return SemanticAnalysisRequest(
            projectID: project.id,
            binarySHA256: analysis.sha256,
            imageUUID: facts.imageUUID,
            architecture: analysis.analysisArchitecture ?? facts.architectures.first ?? "unknown",
            function: boundedFunction,
            targetTerms: redactedTerms,
            supportingEvidence: supporting,
            provider: provider,
            remoteDataAuthorized: remoteDataAuthorized,
            analysisSliceSHA256: analysis.analysisSliceSHA256,
            functionContext: functionContext.isEmpty ? nil : functionContext
        )
    }

    private static func isSemanticAnalysisStatusEvidence(_ evidence: Evidence) -> Bool {
        evidence.source == "SkillExecutor / ai-semantic-analysis"
            || evidence.source == "ResearchCoordinator / ai-semantic-analysis"
    }

    static func extractJSONObjectCandidates(from rawText: String) -> [String] {
        var candidates: [String] = []
        var cursor = rawText.startIndex
        while cursor < rawText.endIndex {
            guard let start = rawText[cursor...].firstIndex(of: "{") else { break }
            var idx = start
            var depth = 0
            var inString = false
            var escaped = false
            var matchedEnd: String.Index?

            while idx < rawText.endIndex {
                let ch = rawText[idx]
                if inString {
                    if escaped {
                        escaped = false
                    } else if ch == "\\" {
                        escaped = true
                    } else if ch == "\"" {
                        inString = false
                    }
                } else if ch == "\"" {
                    inString = true
                } else if ch == "{" {
                    depth += 1
                } else if ch == "}" {
                    depth -= 1
                    if depth == 0 {
                        matchedEnd = idx
                        break
                    }
                }
                idx = rawText.index(after: idx)
            }

            if let end = matchedEnd {
                let slice = String(rawText[start...end])
                if let data = slice.data(using: .utf8),
                   (try? JSONSerialization.jsonObject(with: data)) is [String: Any] {
                    candidates.append(slice)
                    cursor = rawText.index(after: end)
                    continue
                }
            }
            cursor = rawText.index(after: start)
        }
        return candidates
    }

    static func normalizeHex(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let stripped = trimmed.hasPrefix("0x") ? String(trimmed.dropFirst(2)) : trimmed
        if let num = UInt64(stripped, radix: 16) {
            return String(format: "0x%llx", num)
        }
        return trimmed
    }

    private static func utf8Prefix(_ text: String, maxBytes: Int) -> String {
        guard text.utf8.count > maxBytes else { return text }
        var used = 0
        var end = text.startIndex
        for idx in text.indices {
            let charBytes = text[idx].utf8.count
            if used + charBytes > maxBytes { break }
            used += charBytes
            end = text.index(after: idx)
        }
        return String(text[..<end])
    }

    private static func utf8Suffix(_ text: String, maxBytes: Int) -> String {
        guard text.utf8.count > maxBytes else { return text }
        var used = 0
        var start = text.endIndex
        for idx in text.indices.reversed() {
            let charBytes = text[idx].utf8.count
            if used + charBytes > maxBytes { break }
            used += charBytes
            start = idx
        }
        return String(text[start...])
    }
}
