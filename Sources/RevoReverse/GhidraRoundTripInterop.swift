import Foundation

// MARK: - Ghidra Round-Trip Interchange Schema & Reconciliation (M11 §8.4)

enum GhidraInteropFidelity: String, Codable, Equatable, Sendable {
    case exact
    case lossy
    case unsupported
}

struct GhidraInteropFieldFidelity: Codable, Equatable, Sendable {
    var field: String
    var fidelity: GhidraInteropFidelity
    var note: String
}

enum GhidraInteropConflictPolicy: String, Codable, CaseIterable, Equatable, Sendable {
    case preferUnbin = "prefer_unbin"
    case preferGhidra = "prefer_ghidra"
    case preferNewer = "prefer_newer"
    case manualReview = "manual_review"
}

struct GhidraInteropConflict: Codable, Equatable, Sendable {
    var address: String
    var field: String
    var unbinValue: String
    var ghidraValue: String
    var resolution: String
    var note: String

    enum CodingKeys: String, CodingKey {
        case address
        case field
        case unbinValue = "unbin_value"
        case ghidraValue = "ghidra_value"
        case resolution
        case note
    }
}

struct GhidraInteropParameter: Codable, Equatable, Sendable {
    var name: String
    var dataType: String
    var bitWidth: Int
    var kind: String

    enum CodingKeys: String, CodingKey {
        case name
        case dataType = "data_type"
        case bitWidth = "bit_width"
        case kind
    }
}

struct GhidraInteropBookmark: Codable, Equatable, Sendable {
    var address: String
    var category: String
    var comment: String
    var source: String
}

struct GhidraInteropEvidenceLink: Codable, Equatable, Sendable {
    var evidenceID: String
    var kind: String
    var title: String
    var detail: String
    var source: String
    var targetAddress: String

    enum CodingKeys: String, CodingKey {
        case evidenceID = "evidence_id"
        case kind
        case title
        case detail
        case source
        case targetAddress = "target_address"
    }
}

struct GhidraInteropFunctionRecord: Codable, Equatable, Sendable {
    var entryAddress: String
    var imageRelativeOffset: String
    var originalName: String
    var renamedName: String?
    var returnType: String
    var signature: String
    var parameters: [GhidraInteropParameter]
    var comments: [String]
    var bookmarks: [GhidraInteropBookmark]
    var evidenceLinks: [GhidraInteropEvidenceLink]
    var updatedAt: Date?

    enum CodingKeys: String, CodingKey {
        case entryAddress = "entry_address"
        case imageRelativeOffset = "image_relative_offset"
        case originalName = "original_name"
        case renamedName = "renamed_name"
        case returnType = "return_type"
        case signature
        case parameters
        case comments
        case bookmarks
        case evidenceLinks = "evidence_links"
        case updatedAt = "updated_at"
    }
}

struct GhidraInteropExchangePackage: Codable, Equatable, Sendable {
    static let currentSchema = "unbin.ghidra-interop.v1"

    var schemaVersion: String
    var exportedAt: Date
    var program: String
    var targetSHA256: String
    var languageID: String
    var sourceSystem: String
    var functions: [GhidraInteropFunctionRecord]
    var unsupportedItems: [String]
    var fidelityReport: [GhidraInteropFieldFidelity]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case exportedAt = "exported_at"
        case program
        case targetSHA256 = "target_sha256"
        case languageID = "language_id"
        case sourceSystem = "source_system"
        case functions
        case unsupportedItems = "unsupported_items"
        case fidelityReport = "fidelity_report"
    }
}

struct GhidraInteropImportSummary: Codable, Equatable, Sendable {
    var schemaVersion: String
    var targetSHA256: String
    var importedAnnotations: [WorkbenchAnnotation]
    var importedProposals: [WorkbenchReviewProposal]
    var conflicts: [GhidraInteropConflict]
    var unsupportedItems: [String]
    var fidelityReport: [GhidraInteropFieldFidelity]
    var appliedCount: Int
    var conflictCount: Int

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case targetSHA256 = "target_sha256"
        case importedAnnotations = "imported_annotations"
        case importedProposals = "imported_proposals"
        case conflicts
        case unsupportedItems = "unsupported_items"
        case fidelityReport = "fidelity_report"
        case appliedCount = "applied_count"
        case conflictCount = "conflict_count"
    }
}

enum GhidraInteropError: LocalizedError, Equatable {
    case unsupportedSchema(String)
    case sha256Mismatch(expected: String, actual: String)
    case missingGhidraAnalysis

    var errorDescription: String? {
        switch self {
        case .unsupportedSchema(let schema):
            return "Unsupported Ghidra interop schema: \(schema)"
        case .sha256Mismatch(let expected, let actual):
            return "Ghidra interop target SHA-256 mismatch (expected \(expected), got \(actual))."
        case .missingGhidraAnalysis:
            return "Ghidra analysis JSON is required for round-trip interop."
        }
    }
}

enum GhidraRoundTripInterop {
    static func normalizeAddress(_ address: String) -> String {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let body = trimmed.hasPrefix("0x") ? String(trimmed.dropFirst(2)) : trimmed
        let stripped = String(body.drop(while: { $0 == "0" }))
        return "0x" + (stripped.isEmpty ? "0" : stripped)
    }

    static func parseReturnType(fromSignature signature: String, functionName: String) -> String {
        let trimmed = signature.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let parenIndex = trimmed.firstIndex(of: "(") else {
            return "unknown"
        }
        let prefix = String(trimmed[..<parenIndex]).trimmingCharacters(in: .whitespacesAndNewlines)
        if !functionName.isEmpty, prefix.hasSuffix(functionName) {
            let ret = String(prefix.dropLast(functionName.count)).trimmingCharacters(in: .whitespacesAndNewlines)
            return ret.isEmpty ? "unknown" : ret
        }
        let tokens = prefix.split(separator: " ")
        if tokens.count >= 2 {
            return tokens.dropLast().joined(separator: " ")
        }
        return "unknown"
    }

    static func exportExchange(
        project: StudyProject?,
        ghidraResult: GhidraResult,
        annotations: [WorkbenchAnnotation] = [],
        proposals: [WorkbenchReviewProposal] = [],
        exportedAt: Date = Date()
    ) -> GhidraInteropExchangePackage {
        var annByNormAddr: [String: WorkbenchAnnotation] = [:]
        for ann in annotations {
            annByNormAddr[normalizeAddress(ann.targetAddress)] = ann
        }

        var acceptedRenameByAddr: [String: WorkbenchReviewProposal] = [:]
        var acceptedCommentByAddr: [String: [WorkbenchReviewProposal]] = [:]
        var unsupportedItems: [String] = []

        for prop in proposals where prop.status == .accepted {
            let norm = normalizeAddress(prop.targetAddress)
            switch prop.kind {
            case .renameFunction:
                acceptedRenameByAddr[norm] = prop
            case .addComment:
                acceptedCommentByAddr[norm, default: []].append(prop)
            case .polishPseudocode:
                unsupportedItems.append(
                    "polished_pseudocode@\(norm): Ghidra regenerates pseudocode from P-code and cannot import edited C source directly."
                )
            }
        }

        let evidenceByAddr = indexEvidenceByAddress(project?.evidence ?? [])
        var hasStructuredParams = false
        var hasTagFlattening = false
        var hasEvidenceLinks = false

        let records: [GhidraInteropFunctionRecord] = ghidraResult.functions.map { fn in
            let norm = normalizeAddress(fn.entryAddress)
            let ann = annByNormAddr[norm]
            let acceptedRename = acceptedRenameByAddr[norm]?.proposedValue
            let renamed = ann?.customName ?? acceptedRename

            var comments: [String] = []
            if let note = ann?.note, !note.isEmpty {
                comments.append(note)
            }
            for cp in acceptedCommentByAddr[norm] ?? [] {
                if !cp.proposedValue.isEmpty && !comments.contains(cp.proposedValue) {
                    comments.append(cp.proposedValue)
                }
            }

            var bookmarks: [GhidraInteropBookmark] = []
            for tag in ann?.tags ?? [] {
                hasTagFlattening = true
                bookmarks.append(GhidraInteropBookmark(
                    address: norm,
                    category: "UnbinTag",
                    comment: tag,
                    source: ann?.source ?? "user"
                ))
            }
            if let note = ann?.note, !note.isEmpty {
                bookmarks.append(GhidraInteropBookmark(
                    address: norm,
                    category: "UnbinNote",
                    comment: String(note.prefix(120)),
                    source: ann?.source ?? "user"
                ))
            }

            let params: [GhidraInteropParameter] = (fn.parameters ?? []).map { p in
                hasStructuredParams = true
                return GhidraInteropParameter(
                    name: p.name, dataType: p.dataType, bitWidth: p.bitWidth, kind: p.kind.rawValue
                )
            }

            let matchedEvidence = evidenceByAddr[norm] ?? []
            let evLinks: [GhidraInteropEvidenceLink] = matchedEvidence.map { ev in
                hasEvidenceLinks = true
                return GhidraInteropEvidenceLink(
                    evidenceID: ev.id,
                    kind: ev.kind.rawValue,
                    title: ev.title,
                    detail: ev.detail,
                    source: ev.source,
                    targetAddress: norm
                )
            }

            return GhidraInteropFunctionRecord(
                entryAddress: norm,
                imageRelativeOffset: normalizeAddress(fn.imageRelativeOffset),
                originalName: fn.name,
                renamedName: renamed,
                returnType: parseReturnType(fromSignature: fn.signature, functionName: fn.name),
                signature: fn.signature,
                parameters: params,
                comments: comments,
                bookmarks: bookmarks,
                evidenceLinks: evLinks,
                updatedAt: ann?.updatedAt ?? acceptedRenameByAddr[norm]?.reviewedAt
            )
        }

        let fidelity = buildFidelityReport(
            hasStructuredParams: hasStructuredParams,
            hasTagFlattening: hasTagFlattening,
            hasEvidenceLinks: hasEvidenceLinks,
            hasUnsupportedItems: !unsupportedItems.isEmpty
        )

        return GhidraInteropExchangePackage(
            schemaVersion: GhidraInteropExchangePackage.currentSchema,
            exportedAt: exportedAt,
            program: ghidraResult.program,
            targetSHA256: ghidraResult.sha256,
            languageID: ghidraResult.languageID,
            sourceSystem: "unbin",
            functions: records,
            unsupportedItems: unsupportedItems,
            fidelityReport: fidelity
        )
    }

    static func importExchange(
        _ package: GhidraInteropExchangePackage,
        projectID: String,
        ghidraResult: GhidraResult,
        existingAnnotations: [WorkbenchAnnotation] = [],
        policy: GhidraInteropConflictPolicy = .preferNewer
    ) throws -> GhidraInteropImportSummary {
        guard package.schemaVersion == GhidraInteropExchangePackage.currentSchema else {
            throw GhidraInteropError.unsupportedSchema(package.schemaVersion)
        }
        let expectedSHA = ghidraResult.sha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let incomingSHA = package.targetSHA256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !expectedSHA.isEmpty && expectedSHA != incomingSHA {
            throw GhidraInteropError.sha256Mismatch(expected: expectedSHA, actual: incomingSHA)
        }

        var fnByNormAddr: [String: GhidraFunction] = [:]
        for fn in ghidraResult.functions {
            fnByNormAddr[normalizeAddress(fn.entryAddress)] = fn
        }
        var existingByNormAddr: [String: WorkbenchAnnotation] = [:]
        for ann in existingAnnotations {
            existingByNormAddr[normalizeAddress(ann.targetAddress)] = ann
        }

        var importedAnnotations: [WorkbenchAnnotation] = []
        var importedProposals: [WorkbenchReviewProposal] = []
        var conflicts: [GhidraInteropConflict] = []
        var unsupported = package.unsupportedItems
        var appliedCount = 0

        for record in package.functions {
            let norm = normalizeAddress(record.entryAddress)
            guard let targetFn = fnByNormAddr[norm] else {
                unsupported.append("missing_function@\(norm): Function address not found in target GhidraResult.")
                continue
            }

            let existing = existingByNormAddr[norm]
            let incomingName = record.renamedName?.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanIncomingName = (incomingName?.isEmpty == false && incomingName != targetFn.name) ? incomingName : nil
            let incomingNoteText = record.comments
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: "\n")
            let cleanIncomingNote = incomingNoteText.isEmpty ? nil : incomingNoteText
            let incomingTags = Array(Set(record.bookmarks.filter { $0.category == "UnbinTag" }.map(\.comment))).sorted()

            let resolvedName = resolveFieldConflict(
                address: norm,
                field: "function_rename",
                unbinValue: existing?.customName,
                ghidraValue: cleanIncomingName,
                unbinUpdated: existing?.updatedAt,
                ghidraUpdated: record.updatedAt ?? package.exportedAt,
                policy: policy,
                conflicts: &conflicts
            )
            let resolvedNote = resolveFieldConflict(
                address: norm,
                field: "comment",
                unbinValue: existing?.note,
                ghidraValue: cleanIncomingNote,
                unbinUpdated: existing?.updatedAt,
                ghidraUpdated: record.updatedAt ?? package.exportedAt,
                policy: policy,
                conflicts: &conflicts
            )

            let mergedTags = Array(Set((existing?.tags ?? []) + incomingTags)).sorted()
            if resolvedName != nil || resolvedNote != nil || !mergedTags.isEmpty {
                let merged = WorkbenchAnnotation(
                    projectID: projectID,
                    targetAddress: targetFn.entryAddress,
                    originalName: targetFn.name,
                    customName: resolvedName,
                    note: resolvedNote,
                    tags: mergedTags,
                    source: "ghidra_interop",
                    updatedAt: max(existing?.updatedAt ?? .distantPast, record.updatedAt ?? package.exportedAt)
                )
                importedAnnotations.append(merged)
                appliedCount += 1
            }

            if let resolvedName, resolvedName != existing?.customName {
                importedProposals.append(WorkbenchReviewProposal(
                    projectID: projectID,
                    targetAddress: targetFn.entryAddress,
                    kind: .renameFunction,
                    origin: .userManual,
                    evidenceLevel: .observed,
                    rationale: "Imported function name via \(GhidraInteropExchangePackage.currentSchema) (\(package.sourceSystem)).",
                    citedFunctionAddresses: [targetFn.entryAddress],
                    originalValue: targetFn.name,
                    proposedValue: resolvedName,
                    status: .accepted,
                    reviewedAt: package.exportedAt
                ))
            }
        }

        let fidelity = package.fidelityReport.isEmpty
            ? buildFidelityReport(
                hasStructuredParams: package.functions.contains { !$0.parameters.isEmpty },
                hasTagFlattening: package.functions.contains { !$0.bookmarks.isEmpty },
                hasEvidenceLinks: package.functions.contains { !$0.evidenceLinks.isEmpty },
                hasUnsupportedItems: !unsupported.isEmpty
            )
            : package.fidelityReport

        return GhidraInteropImportSummary(
            schemaVersion: GhidraInteropExchangePackage.currentSchema,
            targetSHA256: expectedSHA.isEmpty ? incomingSHA : expectedSHA,
            importedAnnotations: importedAnnotations,
            importedProposals: importedProposals,
            conflicts: conflicts,
            unsupportedItems: unsupported,
            fidelityReport: fidelity,
            appliedCount: appliedCount,
            conflictCount: conflicts.count
        )
    }

    static func encode(_ package: GhidraInteropExchangePackage) throws -> Data {
        try JSONEncoder.revo.encode(package)
    }

    static func decode(_ data: Data) throws -> GhidraInteropExchangePackage {
        let pkg = try JSONDecoder.revo.decode(GhidraInteropExchangePackage.self, from: data)
        guard pkg.schemaVersion == GhidraInteropExchangePackage.currentSchema else {
            throw GhidraInteropError.unsupportedSchema(pkg.schemaVersion)
        }
        return pkg
    }

    // MARK: - Helpers

    private static func resolveFieldConflict(
        address: String,
        field: String,
        unbinValue: String?,
        ghidraValue: String?,
        unbinUpdated: Date?,
        ghidraUpdated: Date?,
        policy: GhidraInteropConflictPolicy,
        conflicts: inout [GhidraInteropConflict]
    ) -> String? {
        let u = unbinValue?.trimmingCharacters(in: .whitespacesAndNewlines)
        let g = ghidraValue?.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasU = u.map { !$0.isEmpty } ?? false
        let hasG = g.map { !$0.isEmpty } ?? false

        if !hasU { return hasG ? g : nil }
        if !hasG { return u }
        if u == g { return u }

        let chosen: String?
        let resolution: String
        switch policy {
        case .preferUnbin:
            chosen = u
            resolution = "kept_unbin"
        case .preferGhidra:
            chosen = g
            resolution = "accepted_ghidra"
        case .preferNewer:
            if (ghidraUpdated ?? .distantPast) >= (unbinUpdated ?? .distantPast) {
                chosen = g
                resolution = "accepted_newer_ghidra"
            } else {
                chosen = u
                resolution = "kept_newer_unbin"
            }
        case .manualReview:
            chosen = u
            resolution = "deferred_manual_review"
        }

        conflicts.append(GhidraInteropConflict(
            address: address,
            field: field,
            unbinValue: u ?? "",
            ghidraValue: g ?? "",
            resolution: resolution,
            note: "Both Unbin and incoming Ghidra exchange supplied distinct values for \(field)."
        ))
        return chosen
    }

    private static func indexEvidenceByAddress(_ evidence: [Evidence]) -> [String: [Evidence]] {
        var map: [String: [Evidence]] = [:]
        let pattern = try? NSRegularExpression(pattern: "0x[0-9a-fA-F]+")
        for item in evidence {
            let haystack = "\(item.title) \(item.detail)"
            guard let pattern else { continue }
            let range = NSRange(haystack.startIndex..<haystack.endIndex, in: haystack)
            let matches = pattern.matches(in: haystack, range: range)
            for match in matches {
                if let swiftRange = Range(match.range, in: haystack) {
                    let norm = normalizeAddress(String(haystack[swiftRange]))
                    map[norm, default: []].append(item)
                }
            }
        }
        return map
    }

    private static func buildFidelityReport(
        hasStructuredParams: Bool,
        hasTagFlattening: Bool,
        hasEvidenceLinks: Bool,
        hasUnsupportedItems: Bool
    ) -> [GhidraInteropFieldFidelity] {
        [
            GhidraInteropFieldFidelity(
                field: "function_rename",
                fidelity: .exact,
                note: "1:1 round-trip mapping to Ghidra user-defined function Symbol."
            ),
            GhidraInteropFieldFidelity(
                field: "comments",
                fidelity: hasTagFlattening ? .lossy : .exact,
                note: hasTagFlattening
                    ? "Multiple notes/tags are flattened into Ghidra plate comments and UnbinTag bookmarks."
                    : "Maps directly to Ghidra function plate comments."
            ),
            GhidraInteropFieldFidelity(
                field: "parameter_types",
                fidelity: hasStructuredParams ? .exact : .lossy,
                note: hasStructuredParams
                    ? "Structured parameter names, C types, bit widths, and signedness preserved."
                    : "Signature-only fallback when decompiler HighFunction parameter list is absent."
            ),
            GhidraInteropFieldFidelity(
                field: "return_type",
                fidelity: .lossy,
                note: "Extracted as string from prototype signature without Ghidra DataTypeManager UUID."
            ),
            GhidraInteropFieldFidelity(
                field: "bookmarks",
                fidelity: .exact,
                note: "Category, comment, and address map directly to Ghidra BookmarkManager."
            ),
            GhidraInteropFieldFidelity(
                field: "evidence_links",
                fidelity: .lossy,
                note: hasEvidenceLinks
                    ? "Epistemic levels (Observed/Derived/Inferred/Verified) stored in exchange metadata/comments; Ghidra DB has no native epistemic enum."
                    : "No address-bound evidence items linked in this export."
            ),
            GhidraInteropFieldFidelity(
                field: "polished_pseudocode",
                fidelity: .unsupported,
                note: hasUnsupportedItems
                    ? "Edited C pseudocode cannot be imported back into Ghidra's P-code decompiler."
                    : "Ghidra pseudocode is derived from P-code; arbitrary C edits are unsupported for import."
            )
        ]
    }
}

enum GhidraRoundTripInteropCLI {
    static func runCLI(args: [String]) -> Int32 {
        var mode = "export"
        var ghidraPath: String?
        var exchangePath: String?
        var outputPath: String?
        var policyRaw = GhidraConflictPolicyParser.defaultPolicy
        var projectID = "cli-interop"
        var i = 0
        while i < args.count {
            let arg = args[i]
            if arg == "--mode", i + 1 < args.count { mode = args[i + 1]; i += 2 }
            else if arg == "--ghidra-json", i + 1 < args.count { ghidraPath = args[i + 1]; i += 2 }
            else if arg == "--exchange-json", i + 1 < args.count { exchangePath = args[i + 1]; i += 2 }
            else if arg == "--output-json", i + 1 < args.count { outputPath = args[i + 1]; i += 2 }
            else if arg == "--conflict-policy", i + 1 < args.count { policyRaw = args[i + 1]; i += 2 }
            else if arg == "--project-id", i + 1 < args.count { projectID = args[i + 1]; i += 2 }
            else { i += 1 }
        }
        guard let ghidraPath, !ghidraPath.isEmpty else {
            let msg = #"{"error":"Usage: RevoReverse cli ghidra-interop --mode <export|import> --ghidra-json <path> [--exchange-json <path>] [--output-json <path>] [--conflict-policy prefer_newer|prefer_unbin|prefer_ghidra|manual_review]"}"# + "\n"
            FileHandle.standardError.write(Data(msg.utf8))
            return 2
        }
        guard let policy = GhidraInteropConflictPolicy(rawValue: policyRaw) else {
            let valid = GhidraInteropConflictPolicy.allCases.map(\.rawValue).joined(separator: ", ")
            let errObj = ["error": "Invalid --conflict-policy '\(policyRaw)'. Expected one of: \(valid)."]
            if let data = try? JSONSerialization.data(withJSONObject: errObj) {
                FileHandle.standardError.write(data)
                FileHandle.standardError.write(Data("\n".utf8))
            }
            return 2
        }
        do {
            let ghidraData = try Data(contentsOf: URL(fileURLWithPath: ghidraPath))
            let ghidra = try JSONDecoder.revo.decode(GhidraResult.self, from: ghidraData)
            let outData: Data
            if mode == "import" {
                guard let exchangePath, !exchangePath.isEmpty else {
                    throw GhidraInteropError.unsupportedSchema("Missing --exchange-json for import mode")
                }
                let pkgData = try Data(contentsOf: URL(fileURLWithPath: exchangePath))
                let pkg = try GhidraRoundTripInterop.decode(pkgData)
                let summary = try GhidraRoundTripInterop.importExchange(
                    pkg, projectID: projectID, ghidraResult: ghidra, existingAnnotations: [], policy: policy
                )
                outData = try JSONEncoder.revo.encode(summary)
            } else {
                let pkg = GhidraRoundTripInterop.exportExchange(project: nil, ghidraResult: ghidra)
                outData = try GhidraRoundTripInterop.encode(pkg)
            }
            if let outputPath, !outputPath.isEmpty {
                let outURL = URL(fileURLWithPath: outputPath)
                try FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                try outData.write(to: outURL, options: .atomic)
            }
            FileHandle.standardOutput.write(outData)
            FileHandle.standardOutput.write(Data("\n".utf8))
            return 0
        } catch {
            let errObj = ["error": error.localizedDescription]
            if let data = try? JSONSerialization.data(withJSONObject: errObj) {
                FileHandle.standardError.write(data)
                FileHandle.standardError.write(Data("\n".utf8))
            }
            return 1
        }
    }

    private enum GhidraConflictPolicyParser {
        static let defaultPolicy = GhidraInteropConflictPolicy.preferNewer.rawValue
    }
}
