import Foundation

// MARK: - Binary Version Comparison & Function Matching (B03)

enum FunctionMatchKind: String, Codable, Equatable, Sendable {
    case exactNameUnchanged = "exact_name_unchanged"
    case exactNameAddressDrifted = "exact_name_address_drifted"
    case exactNameModified = "exact_name_modified"
    case renamedOrStrippedStructural = "renamed_or_stripped_structural"
    case optimizedStructural = "optimized_structural"
}

struct FunctionMatchEntry: Codable, Equatable, Sendable {
    var baselineName: String
    var baselineAddress: String
    var candidateName: String
    var candidateAddress: String
    var matchKind: FunctionMatchKind
    var confidence: Double
    var addressDrifted: Bool
    var codeSimilarity: Double
    var callGraphSimilarity: Double
    var stringReferenceSimilarity: Double
    var bodyByteDelta: Int64
    var addedCallees: [String]
    var removedCallees: [String]
    var addedStringReferences: [String]
    var removedStringReferences: [String]
    var rationale: String
}

struct UnmatchedFunctionEntry: Codable, Equatable, Sendable {
    var name: String
    var address: String
    var bodyBytes: Int64
    var signature: String
}

struct AmbiguousFunctionMatch: Codable, Equatable, Sendable {
    var baselineName: String
    var baselineAddress: String
    var topCandidateName: String
    var topConfidence: Double
    var runnerUpCandidateName: String
    var runnerUpConfidence: Double
}

struct CallGraphEdgeDelta: Codable, Equatable, Sendable {
    var callerName: String
    var calleeName: String
}

struct FunctionSetComparisonReport: Codable, Equatable, Sendable {
    var baselineLabel: String
    var candidateLabel: String
    var baselineFunctionCount: Int
    var candidateFunctionCount: Int
    var matchedCount: Int
    var unchangedCount: Int
    var modifiedCount: Int
    var renamedOrOptimizedCount: Int
    var addedFunctions: [UnmatchedFunctionEntry]
    var removedFunctions: [UnmatchedFunctionEntry]
    var matches: [FunctionMatchEntry]
    var ambiguousMatches: [AmbiguousFunctionMatch]
    var addedStrings: [String]
    var removedStrings: [String]
    var addedCallEdges: [CallGraphEdgeDelta]
    var removedCallEdges: [CallGraphEdgeDelta]
    var minimumMatchConfidence: Double
}

struct StringSetDelta: Codable, Equatable, Sendable {
    var added: [String]
    var removed: [String]
    var unchangedCount: Int
}

struct BinaryVersionComparisonReport: Codable, Equatable, Sendable {
    var provenance: String
    var baselineName: String
    var candidateName: String
    var baselineSHA256: String
    var candidateSHA256: String
    var identicalBytes: Bool
    var baselineFormat: String
    var candidateFormat: String
    var baselineArchitectures: [String]
    var candidateArchitectures: [String]
    var byteSizeDelta: Int64
    var symbolsDelta: StringSetDelta
    var dependenciesDelta: StringSetDelta
    var objectiveCClassesDelta: StringSetDelta
    var objectiveCSelectorsDelta: StringSetDelta
    var objectiveCCategoriesDelta: StringSetDelta
    var objectiveCProtocolsDelta: StringSetDelta
    var swiftTypesDelta: StringSetDelta
    var loadCommandsDelta: StringSetDelta
    var addedEntitlements: [String: String]
    var removedEntitlements: [String: String]
    var changedEntitlements: [String: String]
    var functionComparison: FunctionSetComparisonReport?
    var warnings: [String]
}

enum BinaryVersionComparator {
    static let provenanceTag = "unbin.builtin.binary-version-comparator/1.0"
    static let defaultMinimumConfidence: Double = 0.55

    // MARK: - Static Binary Artifact Comparison

    static func compareBinaries(
        baselineURL: URL,
        candidateURL: URL,
        baselineGhidra: GhidraResult? = nil,
        candidateGhidra: GhidraResult? = nil,
        minimumMatchConfidence: Double = defaultMinimumConfidence
    ) throws -> BinaryVersionComparisonReport {
        let baseFacts = try StaticAnalyzer.inspect(baselineURL)
        let candFacts = try StaticAnalyzer.inspect(candidateURL)
        return compareFacts(
            baseline: baseFacts,
            candidate: candFacts,
            baselineGhidra: baselineGhidra,
            candidateGhidra: candidateGhidra,
            minimumMatchConfidence: minimumMatchConfidence
        )
    }

    static func compareFacts(
        baseline: FileFacts,
        candidate: FileFacts,
        baselineGhidra: GhidraResult? = nil,
        candidateGhidra: GhidraResult? = nil,
        minimumMatchConfidence: Double = defaultMinimumConfidence
    ) -> BinaryVersionComparisonReport {
        var warnings: [String] = []
        if baseline.format != candidate.format {
            warnings.append("Format mismatch: baseline is '\(baseline.format)', candidate is '\(candidate.format)'.")
        }
        if baseline.architectures != candidate.architectures {
            warnings.append("Architecture difference: baseline \(baseline.architectures) vs candidate \(candidate.architectures).")
        }
        if baseline.encrypted == true || candidate.encrypted == true {
            warnings.append("One or both binaries are marked encrypted; symbol/code diffing may be incomplete.")
        }

        let (addedEnt, removedEnt, changedEnt) = diffDictionary(baseline.entitlements, candidate.entitlements)

        let fnReport: FunctionSetComparisonReport?
        if let bG = baselineGhidra, let cG = candidateGhidra {
            fnReport = compareGhidraResults(
                baseline: bG,
                candidate: cG,
                minimumMatchConfidence: minimumMatchConfidence
            )
        } else {
            fnReport = nil
        }

        return BinaryVersionComparisonReport(
            provenance: provenanceTag,
            baselineName: baseline.name,
            candidateName: candidate.name,
            baselineSHA256: baseline.sha256,
            candidateSHA256: candidate.sha256,
            identicalBytes: baseline.sha256 == candidate.sha256 && !baseline.sha256.isEmpty,
            baselineFormat: baseline.format,
            candidateFormat: candidate.format,
            baselineArchitectures: baseline.architectures,
            candidateArchitectures: candidate.architectures,
            byteSizeDelta: candidate.bytes - baseline.bytes,
            symbolsDelta: diffStringArrays(baseline.symbols, candidate.symbols),
            dependenciesDelta: diffStringArrays(baseline.dependencies, candidate.dependencies),
            objectiveCClassesDelta: diffStringArrays(baseline.objectiveCClasses, candidate.objectiveCClasses),
            objectiveCSelectorsDelta: diffStringArrays(baseline.objectiveCSelectors, candidate.objectiveCSelectors),
            objectiveCCategoriesDelta: diffStringArrays(baseline.objectiveCCategories, candidate.objectiveCCategories),
            objectiveCProtocolsDelta: diffStringArrays(baseline.objectiveCProtocols, candidate.objectiveCProtocols),
            swiftTypesDelta: diffStringArrays(baseline.swiftTypes, candidate.swiftTypes),
            loadCommandsDelta: diffStringArrays(baseline.loadCommands, candidate.loadCommands),
            addedEntitlements: addedEnt,
            removedEntitlements: removedEnt,
            changedEntitlements: changedEnt,
            functionComparison: fnReport,
            warnings: warnings
        )
    }

    // MARK: - Deep Function, String & Call-Graph Comparison

    static func compareGhidraResults(
        baseline: GhidraResult,
        candidate: GhidraResult,
        minimumMatchConfidence: Double = defaultMinimumConfidence
    ) -> FunctionSetComparisonReport {
        let baseCtx = buildAnalysisContext(from: baseline)
        let candCtx = buildAnalysisContext(from: candidate)

        var matches: [FunctionMatchEntry] = []
        var matchedBaseIndices = Set<Int>()
        var matchedCandIndices = Set<Int>()

        // Pass 1: Exact non-auto-generated symbol name match (handles address drift)
        var candByExactName: [String: [Int]] = [:]
        for (idx, fn) in candidate.functions.enumerated() where !isAutoGeneratedName(fn.name) {
            candByExactName[fn.name, default: []].append(idx)
        }

        for (bIdx, bFn) in baseline.functions.enumerated() where !isAutoGeneratedName(bFn.name) {
            guard let candidates = candByExactName[bFn.name], let cIdx = candidates.first(where: { !matchedCandIndices.contains($0) }) else {
                continue
            }
            matchedBaseIndices.insert(bIdx)
            matchedCandIndices.insert(cIdx)
            let cFn = candidate.functions[cIdx]
            let entry = buildExactNameMatch(bFn: bFn, cFn: cFn, baseCtx: baseCtx, candCtx: candCtx)
            matches.append(entry)
        }

        // Pass 2: Structural + callee + string-ref matching for renamed, stripped, or optimized functions
        let remainingBase = baseline.functions.indices.filter { !matchedBaseIndices.contains($0) }
        let remainingCand = candidate.functions.indices.filter { !matchedCandIndices.contains($0) }

        var candidatePairs: [(bIdx: Int, cIdx: Int, score: StructuralScore)] = []
        var bestTwoPerBase: [Int: [(cIdx: Int, conf: Double)]] = [:]

        for bIdx in remainingBase {
            var ranked: [(cIdx: Int, conf: Double)] = []
            for cIdx in remainingCand {
                let score = computeStructuralScore(
                    bFn: baseline.functions[bIdx],
                    cFn: candidate.functions[cIdx],
                    baseCtx: baseCtx,
                    candCtx: candCtx
                )
                if score.confidence >= minimumMatchConfidence {
                    candidatePairs.append((bIdx, cIdx, score))
                    ranked.append((cIdx, score.confidence))
                }
            }
            ranked.sort { $0.conf > $1.conf }
            if ranked.count >= 2 {
                bestTwoPerBase[bIdx] = Array(ranked.prefix(2))
            }
        }

        candidatePairs.sort { lhs, rhs in
            if abs(lhs.score.confidence - rhs.score.confidence) > 1e-9 {
                return lhs.score.confidence > rhs.score.confidence
            }
            return baseline.functions[lhs.bIdx].name < baseline.functions[rhs.bIdx].name
        }

        var ambiguousMatches: [AmbiguousFunctionMatch] = []
        for pair in candidatePairs {
            guard !matchedBaseIndices.contains(pair.bIdx), !matchedCandIndices.contains(pair.cIdx) else {
                continue
            }
            matchedBaseIndices.insert(pair.bIdx)
            matchedCandIndices.insert(pair.cIdx)

            let bFn = baseline.functions[pair.bIdx]
            let cFn = candidate.functions[pair.cIdx]
            let entry = buildStructuralMatch(bFn: bFn, cFn: cFn, score: pair.score, baseCtx: baseCtx, candCtx: candCtx)
            matches.append(entry)

            if let topTwo = bestTwoPerBase[pair.bIdx],
               topTwo.count >= 2,
               (topTwo[0].conf - topTwo[1].conf) <= 0.05 {
                let runnerUp = candidate.functions[topTwo[1].cIdx]
                ambiguousMatches.append(AmbiguousFunctionMatch(
                    baselineName: bFn.name,
                    baselineAddress: bFn.entryAddress,
                    topCandidateName: cFn.name,
                    topConfidence: round4(topTwo[0].conf),
                    runnerUpCandidateName: runnerUp.name,
                    runnerUpConfidence: round4(topTwo[1].conf)
                ))
            }
        }

        let removedFunctions = baseline.functions.indices
            .filter { !matchedBaseIndices.contains($0) }
            .map { fn -> UnmatchedFunctionEntry in
                let f = baseline.functions[fn]
                return UnmatchedFunctionEntry(name: f.name, address: f.entryAddress, bodyBytes: f.bodyBytes, signature: f.signature)
            }
        let addedFunctions = candidate.functions.indices
            .filter { !matchedCandIndices.contains($0) }
            .map { fn -> UnmatchedFunctionEntry in
                let f = candidate.functions[fn]
                return UnmatchedFunctionEntry(name: f.name, address: f.entryAddress, bodyBytes: f.bodyBytes, signature: f.signature)
            }

        let baseStrings = Set((baseline.strings ?? []).map(\.value))
        let candStrings = Set((candidate.strings ?? []).map(\.value))
        let addedStrings = candStrings.subtracting(baseStrings).sorted()
        let removedStrings = baseStrings.subtracting(candStrings).sorted()

        let (addedEdges, removedEdges) = diffCallEdges(baseCtx: baseCtx, candCtx: candCtx)

        let unchangedCount = matches.filter { $0.matchKind == .exactNameUnchanged || $0.matchKind == .exactNameAddressDrifted }.count
        let modifiedCount = matches.filter { $0.matchKind == .exactNameModified }.count
        let renamedOrOptCount = matches.filter { $0.matchKind == .renamedOrStrippedStructural || $0.matchKind == .optimizedStructural }.count

        return FunctionSetComparisonReport(
            baselineLabel: baseline.program,
            candidateLabel: candidate.program,
            baselineFunctionCount: baseline.functions.count,
            candidateFunctionCount: candidate.functions.count,
            matchedCount: matches.count,
            unchangedCount: unchangedCount,
            modifiedCount: modifiedCount,
            renamedOrOptimizedCount: renamedOrOptCount,
            addedFunctions: addedFunctions,
            removedFunctions: removedFunctions,
            matches: matches.sorted { $0.baselineAddress < $1.baselineAddress },
            ambiguousMatches: ambiguousMatches,
            addedStrings: addedStrings,
            removedStrings: removedStrings,
            addedCallEdges: addedEdges,
            removedCallEdges: removedEdges,
            minimumMatchConfidence: minimumMatchConfidence
        )
    }

    // MARK: - Internal Scoring & Context Helpers

    private struct AnalysisContext {
        var addressToName: [String: String]
        var functionCallees: [String: Set<String>]
        var functionStrings: [String: Set<String>]
    }

    private struct StructuralScore {
        var confidence: Double
        var codeSimilarity: Double
        var callGraphSimilarity: Double
        var stringSimilarity: Double
        var sizeSimilarity: Double
        var isOptimizedShift: Bool
    }

    private static func buildAnalysisContext(from result: GhidraResult) -> AnalysisContext {
        var addrToName: [String: String] = [:]
        for fn in result.functions {
            addrToName[fn.entryAddress.lowercased()] = fn.name
        }

        var fnCallees: [String: Set<String>] = [:]
        for fn in result.functions {
            let names = fn.calledAddresses.map { addr -> String in
                let key = addr.lowercased()
                return addrToName[key] ?? addr
            }
            fnCallees[fn.entryAddress.lowercased()] = Set(names)
        }

        var fnStrings: [String: Set<String>] = [:]
        for strRef in (result.strings ?? []) {
            for refAddr in strRef.referencingFunctions {
                fnStrings[refAddr.lowercased(), default: []].insert(strRef.value)
            }
        }

        return AnalysisContext(
            addressToName: addrToName,
            functionCallees: fnCallees,
            functionStrings: fnStrings
        )
    }

    private static func buildExactNameMatch(
        bFn: GhidraFunction,
        cFn: GhidraFunction,
        baseCtx: AnalysisContext,
        candCtx: AnalysisContext
    ) -> FunctionMatchEntry {
        let codeSim = normalizedTokenSimilarity(bFn.pseudocode, cFn.pseudocode)
        let bCallees = baseCtx.functionCallees[bFn.entryAddress.lowercased()] ?? []
        let cCallees = candCtx.functionCallees[cFn.entryAddress.lowercased()] ?? []
        let cgSim = jaccard(bCallees, cCallees, emptyEqualsOne: true)
        let bStrs = baseCtx.functionStrings[bFn.entryAddress.lowercased()] ?? []
        let cStrs = candCtx.functionStrings[cFn.entryAddress.lowercased()] ?? []
        let strSim = jaccard(bStrs, cStrs, emptyEqualsOne: true)
        let drifted = bFn.entryAddress.lowercased() != cFn.entryAddress.lowercased()

        let kind: FunctionMatchKind
        let rationale: String
        if codeSim >= 0.96 && bCallees == cCallees && bStrs == cStrs {
            kind = drifted ? .exactNameAddressDrifted : .exactNameUnchanged
            rationale = drifted
                ? "Exact symbol name match with unchanged body and address drift (\(bFn.entryAddress) -> \(cFn.entryAddress))."
                : "Exact symbol name match with unchanged body and call graph."
        } else {
            kind = .exactNameModified
            rationale = "Exact symbol name match with code/call-graph changes (codeSim=\(round4(codeSim)), cgSim=\(round4(cgSim)))."
        }

        let conf = min(1.0, 0.70 + 0.15 * codeSim + 0.10 * cgSim + 0.05 * strSim)
        return FunctionMatchEntry(
            baselineName: bFn.name,
            baselineAddress: bFn.entryAddress,
            candidateName: cFn.name,
            candidateAddress: cFn.entryAddress,
            matchKind: kind,
            confidence: round4(conf),
            addressDrifted: drifted,
            codeSimilarity: round4(codeSim),
            callGraphSimilarity: round4(cgSim),
            stringReferenceSimilarity: round4(strSim),
            bodyByteDelta: cFn.bodyBytes - bFn.bodyBytes,
            addedCallees: cCallees.subtracting(bCallees).sorted(),
            removedCallees: bCallees.subtracting(cCallees).sorted(),
            addedStringReferences: cStrs.subtracting(bStrs).sorted(),
            removedStringReferences: bStrs.subtracting(cStrs).sorted(),
            rationale: rationale
        )
    }

    private static func computeStructuralScore(
        bFn: GhidraFunction,
        cFn: GhidraFunction,
        baseCtx: AnalysisContext,
        candCtx: AnalysisContext
    ) -> StructuralScore {
        let codeSim = normalizedTokenSimilarity(bFn.pseudocode, cFn.pseudocode)
        let bCallees = baseCtx.functionCallees[bFn.entryAddress.lowercased()] ?? []
        let cCallees = candCtx.functionCallees[cFn.entryAddress.lowercased()] ?? []
        let hasCallees = !bCallees.isEmpty || !cCallees.isEmpty
        let cgSim = jaccard(bCallees, cCallees, emptyEqualsOne: false)

        let bStrs = baseCtx.functionStrings[bFn.entryAddress.lowercased()] ?? []
        let cStrs = candCtx.functionStrings[cFn.entryAddress.lowercased()] ?? []
        let hasStrings = !bStrs.isEmpty || !cStrs.isEmpty
        let strSim = jaccard(bStrs, cStrs, emptyEqualsOne: false)

        let maxBytes = max(bFn.bodyBytes, cFn.bodyBytes)
        let minBytes = min(bFn.bodyBytes, cFn.bodyBytes)
        let sizeSim: Double = maxBytes > 0 ? Double(minBytes) / Double(maxBytes) : 1.0

        // Dynamic weighting: only weight string/callee signals when present, so functions
        // without strings don't get artificially penalized or artificially boosted.
        var weightedSum = 0.50 * codeSim + 0.10 * sizeSim
        var totalWeight = 0.60
        if hasCallees {
            weightedSum += 0.25 * cgSim
            totalWeight += 0.25
        }
        if hasStrings {
            weightedSum += 0.25 * strSim
            totalWeight += 0.25
        }

        let confidence = totalWeight > 0 ? (weightedSum / totalWeight) : 0.0
        let isOptimized = sizeSim < 0.80 && (cgSim >= 0.50 || strSim >= 0.50 || codeSim >= 0.55)
        return StructuralScore(
            confidence: confidence,
            codeSimilarity: codeSim,
            callGraphSimilarity: hasCallees ? cgSim : 0.0,
            stringSimilarity: hasStrings ? strSim : 0.0,
            sizeSimilarity: sizeSim,
            isOptimizedShift: isOptimized
        )
    }

    private static func buildStructuralMatch(
        bFn: GhidraFunction,
        cFn: GhidraFunction,
        score: StructuralScore,
        baseCtx: AnalysisContext,
        candCtx: AnalysisContext
    ) -> FunctionMatchEntry {
        let bCallees = baseCtx.functionCallees[bFn.entryAddress.lowercased()] ?? []
        let cCallees = candCtx.functionCallees[cFn.entryAddress.lowercased()] ?? []
        let bStrs = baseCtx.functionStrings[bFn.entryAddress.lowercased()] ?? []
        let cStrs = candCtx.functionStrings[cFn.entryAddress.lowercased()] ?? []
        let kind: FunctionMatchKind = score.isOptimizedShift ? .optimizedStructural : .renamedOrStrippedStructural
        let rationale = kind == .optimizedStructural
            ? "Structural match across optimization/size shift (codeSim=\(round4(score.codeSimilarity)), cgSim=\(round4(score.callGraphSimilarity)), strSim=\(round4(score.stringSimilarity)))."
            : "Structural match across rename/address drift (codeSim=\(round4(score.codeSimilarity)), cgSim=\(round4(score.callGraphSimilarity)), strSim=\(round4(score.stringSimilarity)))."

        return FunctionMatchEntry(
            baselineName: bFn.name,
            baselineAddress: bFn.entryAddress,
            candidateName: cFn.name,
            candidateAddress: cFn.entryAddress,
            matchKind: kind,
            confidence: round4(score.confidence),
            addressDrifted: bFn.entryAddress.lowercased() != cFn.entryAddress.lowercased(),
            codeSimilarity: round4(score.codeSimilarity),
            callGraphSimilarity: round4(score.callGraphSimilarity),
            stringReferenceSimilarity: round4(score.stringSimilarity),
            bodyByteDelta: cFn.bodyBytes - bFn.bodyBytes,
            addedCallees: cCallees.subtracting(bCallees).sorted(),
            removedCallees: bCallees.subtracting(cCallees).sorted(),
            addedStringReferences: cStrs.subtracting(bStrs).sorted(),
            removedStringReferences: bStrs.subtracting(cStrs).sorted(),
            rationale: rationale
        )
    }

    private static func isAutoGeneratedName(_ name: String) -> Bool {
        let prefixes = ["FUN_", "sub_", "thunk_FUN_", "LAB_", "DAT_"]
        return prefixes.contains { name.hasPrefix($0) }
    }

    static func normalizePseudocodeTokens(_ code: String) -> [String] {
        // Strip hex addresses, auto-generated variable/function names, and punctuation noise
        let rawTokens = code
            .components(separatedBy: CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_")).inverted)
            .filter { !$0.isEmpty }
        return rawTokens.map { token in
            if token.hasPrefix("0x") || token.hasPrefix("0X") { return "<HEX>" }
            if token.hasPrefix("FUN_") || token.hasPrefix("sub_") { return "<FUNC>" }
            if token.hasPrefix("local_") || token.hasPrefix("uVar") || token.hasPrefix("iVar") || token.hasPrefix("lVar") || token.hasPrefix("param_") {
                return "<VAR>"
            }
            return token
        }
    }

    private static func normalizedTokenSimilarity(_ lhs: String, _ rhs: String) -> Double {
        let a = normalizePseudocodeTokens(lhs)
        let b = normalizePseudocodeTokens(rhs)
        if a.isEmpty && b.isEmpty { return 1.0 }
        if a.isEmpty || b.isEmpty { return 0.0 }
        let setSim = jaccard(Set(a), Set(b), emptyEqualsOne: false)
        let biA = Set(zip(a, a.dropFirst()).map { "\($0.0)|\($0.1)" })
        let biB = Set(zip(b, b.dropFirst()).map { "\($0.0)|\($0.1)" })
        let biSim = jaccard(biA, biB, emptyEqualsOne: true)
        return 0.5 * setSim + 0.5 * biSim
    }

    private static func jaccard<T: Hashable>(_ a: Set<T>, _ b: Set<T>, emptyEqualsOne: Bool) -> Double {
        if a.isEmpty && b.isEmpty { return emptyEqualsOne ? 1.0 : 0.0 }
        let unionCount = a.union(b).count
        guard unionCount > 0 else { return 0.0 }
        return Double(a.intersection(b).count) / Double(unionCount)
    }

    private static func diffStringArrays(_ base: [String], _ cand: [String]) -> StringSetDelta {
        let bSet = Set(base)
        let cSet = Set(cand)
        return StringSetDelta(
            added: cSet.subtracting(bSet).sorted(),
            removed: bSet.subtracting(cSet).sorted(),
            unchangedCount: bSet.intersection(cSet).count
        )
    }

    private static func diffDictionary(_ base: [String: String], _ cand: [String: String]) -> ([String: String], [String: String], [String: String]) {
        var added: [String: String] = [:]
        var removed: [String: String] = [:]
        var changed: [String: String] = [:]
        for (k, v) in cand {
            if let bv = base[k] {
                if bv != v { changed[k] = "\(bv) -> \(v)" }
            } else {
                added[k] = v
            }
        }
        for (k, v) in base where cand[k] == nil {
            removed[k] = v
        }
        return (added, removed, changed)
    }

    private static func diffCallEdges(baseCtx: AnalysisContext, candCtx: AnalysisContext) -> ([CallGraphEdgeDelta], [CallGraphEdgeDelta]) {
        var baseEdges = Set<String>()
        for (addr, callees) in baseCtx.functionCallees {
            let caller = baseCtx.addressToName[addr] ?? addr
            for callee in callees { baseEdges.insert("\(caller)->\(callee)") }
        }
        var candEdges = Set<String>()
        for (addr, callees) in candCtx.functionCallees {
            let caller = candCtx.addressToName[addr] ?? addr
            for callee in callees { candEdges.insert("\(caller)->\(callee)") }
        }
        let added = candEdges.subtracting(baseEdges).sorted().compactMap { parseEdge($0) }
        let removed = baseEdges.subtracting(candEdges).sorted().compactMap { parseEdge($0) }
        return (added, removed)
    }

    private static func parseEdge(_ encoded: String) -> CallGraphEdgeDelta? {
        let parts = encoded.components(separatedBy: "->")
        guard parts.count == 2 else { return nil }
        return CallGraphEdgeDelta(callerName: parts[0], calleeName: parts[1])
    }

    private static func round4(_ value: Double) -> Double {
        (value * 10_000.0).rounded() / 10_000.0
    }
}
