import Foundation

// MARK: - WebAssembly Interface Comparison Models

struct WasmExportChange: Codable, Equatable, Sendable {
    var name: String
    var baselineKind: String
    var candidateKind: String
    var baselineIndex: UInt32
    var candidateIndex: UInt32
    var isBreaking: Bool
    var reason: String
}

struct WasmImportChange: Codable, Equatable, Sendable {
    var module: String
    var name: String
    var baselineKind: String
    var candidateKind: String
    var baselineSignature: String?
    var candidateSignature: String?
    var isBreaking: Bool
    var reason: String
}

struct WasmInterfaceComparisonReport: Codable, Equatable, Sendable {
    var baselinePath: String
    var candidatePath: String
    var baselineSHA256: String
    var candidateSHA256: String
    var verdict: String
    var isIdenticalBinary: Bool
    var isABICompatible: Bool
    var addedExports: [WasmExportEntry]
    var removedExports: [WasmExportEntry]
    var changedExports: [WasmExportChange]
    var unchangedExportCount: Int
    var addedImports: [WasmImportEntry]
    var removedImports: [WasmImportEntry]
    var changedImports: [WasmImportChange]
    var unchangedImportCount: Int
    var addedWASIImports: [String]
    var removedWASIImports: [String]
    var addedCustomSections: [String]
    var removedCustomSections: [String]
    var byteCountDelta: Int64
    var definedFunctionCountDelta: Int
    var memoryCountDelta: Int
    var tableCountDelta: Int
    var globalCountDelta: Int
    var dataSegmentCountDelta: Int
    var startFunctionChanged: Bool
    var breakingChanges: [String]
    var nonBreakingChanges: [String]
    var provenance: String
    var supportBoundaries: [String]
}

// MARK: - Pure-Swift Read-Only WebAssembly Interface Comparator

enum WebAssemblyInterfaceComparator {
    static let provenanceTag = "unbin.builtin.wasm-interface-comparator/1.0"

    static func compare(
        baselineURL: URL,
        candidateURL: URL
    ) throws -> WasmInterfaceComparisonReport {
        let baseline = try WebAssemblyAnalyzer.inspectWasm(at: baselineURL)
        let candidate = try WebAssemblyAnalyzer.inspectWasm(at: candidateURL)
        return compare(baseline: baseline, candidate: candidate)
    }

    static func compare(
        baseline: WasmStaticReport,
        candidate: WasmStaticReport
    ) -> WasmInterfaceComparisonReport {
        let identical = baseline.sha256 == candidate.sha256

        let baseExports = Dictionary(
            baseline.exports.map { ($0.name, $0) },
            uniquingKeysWith: { first, _ in first }
        )
        let candExports = Dictionary(
            candidate.exports.map { ($0.name, $0) },
            uniquingKeysWith: { first, _ in first }
        )

        var addedExports: [WasmExportEntry] = []
        var removedExports: [WasmExportEntry] = []
        var changedExports: [WasmExportChange] = []
        var unchangedExportCount = 0

        for name in baseExports.keys.sorted() {
            let baseEntry = baseExports[name]!
            if let candEntry = candExports[name] {
                if baseEntry.kind != candEntry.kind {
                    changedExports.append(WasmExportChange(
                        name: name,
                        baselineKind: baseEntry.kind,
                        candidateKind: candEntry.kind,
                        baselineIndex: baseEntry.index,
                        candidateIndex: candEntry.index,
                        isBreaking: true,
                        reason: "Export kind changed from \(baseEntry.kind) to \(candEntry.kind)."
                    ))
                } else {
                    unchangedExportCount += 1
                }
            } else {
                removedExports.append(baseEntry)
            }
        }
        for name in candExports.keys.sorted() where baseExports[name] == nil {
            addedExports.append(candExports[name]!)
        }

        let baseImports = Dictionary(
            baseline.imports.map { ("\($0.module).\($0.name)", $0) },
            uniquingKeysWith: { first, _ in first }
        )
        let candImports = Dictionary(
            candidate.imports.map { ("\($0.module).\($0.name)", $0) },
            uniquingKeysWith: { first, _ in first }
        )

        var addedImports: [WasmImportEntry] = []
        var removedImports: [WasmImportEntry] = []
        var changedImports: [WasmImportChange] = []
        var unchangedImportCount = 0

        for key in baseImports.keys.sorted() {
            let baseEntry = baseImports[key]!
            if let candEntry = candImports[key] {
                let baseSig = resolveSignature(for: baseEntry, in: baseline)
                let candSig = resolveSignature(for: candEntry, in: candidate)
                if baseEntry.kind != candEntry.kind || baseSig != candSig {
                    let reason: String
                    if baseEntry.kind != candEntry.kind {
                        reason = "Import kind changed from \(baseEntry.kind) to \(candEntry.kind)."
                    } else {
                        reason = "Import signature changed from \(baseSig ?? "unknown") to \(candSig ?? "unknown")."
                    }
                    changedImports.append(WasmImportChange(
                        module: baseEntry.module,
                        name: baseEntry.name,
                        baselineKind: baseEntry.kind,
                        candidateKind: candEntry.kind,
                        baselineSignature: baseSig,
                        candidateSignature: candSig,
                        isBreaking: true,
                        reason: reason
                    ))
                } else {
                    unchangedImportCount += 1
                }
            } else {
                removedImports.append(baseEntry)
            }
        }
        for key in candImports.keys.sorted() where baseImports[key] == nil {
            addedImports.append(candImports[key]!)
        }

        let baseWASI = Set(baseline.wasiImports)
        let candWASI = Set(candidate.wasiImports)
        let addedWASIImports = candWASI.subtracting(baseWASI).sorted()
        let removedWASIImports = baseWASI.subtracting(candWASI).sorted()

        let baseCustom = Set(baseline.customSections)
        let candCustom = Set(candidate.customSections)
        let addedCustomSections = candCustom.subtracting(baseCustom).sorted()
        let removedCustomSections = baseCustom.subtracting(candCustom).sorted()

        var breakingChanges: [String] = []
        var nonBreakingChanges: [String] = []

        for exp in removedExports {
            breakingChanges.append("Removed export '\(exp.name)' (\(exp.kind)).")
        }
        for chg in changedExports where chg.isBreaking {
            breakingChanges.append("Export '\(chg.name)': \(chg.reason)")
        }
        for imp in addedImports {
            breakingChanges.append("Added required host import '\(imp.module).\(imp.name)' (\(imp.kind)).")
        }
        for chg in changedImports where chg.isBreaking {
            breakingChanges.append("Import '\(chg.module).\(chg.name)': \(chg.reason)")
        }

        for exp in addedExports {
            nonBreakingChanges.append("Added export '\(exp.name)' (\(exp.kind)).")
        }
        for imp in removedImports {
            nonBreakingChanges.append("Removed host import '\(imp.module).\(imp.name)' (\(imp.kind)).")
        }
        if !addedCustomSections.isEmpty {
            nonBreakingChanges.append("Added custom sections: \(addedCustomSections.joined(separator: ", ")).")
        }
        if !removedCustomSections.isEmpty {
            nonBreakingChanges.append("Removed custom sections: \(removedCustomSections.joined(separator: ", ")).")
        }

        let startFunctionChanged = baseline.startFunctionIndex != candidate.startFunctionIndex
        if startFunctionChanged {
            nonBreakingChanges.append(
                "Start function changed from \(baseline.startFunctionIndex.map(String.init) ?? "none") to \(candidate.startFunctionIndex.map(String.init) ?? "none")."
            )
        }

        let isABICompatible = breakingChanges.isEmpty
        let verdict: String
        if identical {
            verdict = "identical_binary"
        } else if !breakingChanges.isEmpty {
            verdict = "breaking_change"
        } else if !addedExports.isEmpty || !removedImports.isEmpty {
            verdict = "additive_change"
        } else {
            verdict = "abi_compatible"
        }

        return WasmInterfaceComparisonReport(
            baselinePath: baseline.path,
            candidatePath: candidate.path,
            baselineSHA256: baseline.sha256,
            candidateSHA256: candidate.sha256,
            verdict: verdict,
            isIdenticalBinary: identical,
            isABICompatible: isABICompatible,
            addedExports: addedExports,
            removedExports: removedExports,
            changedExports: changedExports,
            unchangedExportCount: unchangedExportCount,
            addedImports: addedImports,
            removedImports: removedImports,
            changedImports: changedImports,
            unchangedImportCount: unchangedImportCount,
            addedWASIImports: addedWASIImports,
            removedWASIImports: removedWASIImports,
            addedCustomSections: addedCustomSections,
            removedCustomSections: removedCustomSections,
            byteCountDelta: candidate.byteCount - baseline.byteCount,
            definedFunctionCountDelta: candidate.definedFunctionCount - baseline.definedFunctionCount,
            memoryCountDelta: candidate.memoryCount - baseline.memoryCount,
            tableCountDelta: candidate.tableCount - baseline.tableCount,
            globalCountDelta: candidate.globalCount - baseline.globalCount,
            dataSegmentCountDelta: candidate.dataSegmentCount - baseline.dataSegmentCount,
            startFunctionChanged: startFunctionChanged,
            breakingChanges: breakingChanges,
            nonBreakingChanges: nonBreakingChanges,
            provenance: provenanceTag,
            supportBoundaries: [
                "Pure-Swift read-only static interface comparison; target WebAssembly modules are never instantiated or executed.",
                "Compares export/import surfaces, WASI imports, custom sections, and structural counts; does not perform semantic bytecode equivalence proving."
            ]
        )
    }

    private static func resolveSignature(
        for entry: WasmImportEntry,
        in report: WasmStaticReport
    ) -> String? {
        guard let idx = entry.typeIndex.map(Int.init), idx >= 0, idx < report.types.count else {
            return nil
        }
        return report.types[idx].display
    }
}
