import Foundation

struct WorkbenchAnnotation: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var projectID: String
    var targetAddress: String
    var originalName: String
    var customName: String?
    var note: String?
    var tags: [String]
    var source: String
    var updatedAt: Date

    init(
        projectID: String,
        targetAddress: String,
        originalName: String,
        customName: String? = nil,
        note: String? = nil,
        tags: [String] = [],
        source: String = "user",
        updatedAt: Date = Date()
    ) {
        self.id = "\(projectID)::\(targetAddress)"
        self.projectID = projectID
        self.targetAddress = targetAddress
        self.originalName = originalName
        self.customName = customName?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        self.note = note?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        self.tags = tags
        self.source = source
        self.updatedAt = updatedAt
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}

struct WorkbenchTargetOverview: Codable, Equatable, Sendable {
    var projectID: String
    var targetSHA256: String
    var executableSHA256: String?
    var format: String
    var platform: String
    var architectures: [String]
    var encrypted: Bool
    var functionCount: Int
    var stringCount: Int?
    var truncated: Bool
    var ghidraAvailable: Bool
    var schemaVersion: Int
    var evidenceLevel: EvidenceKind
    var error: String?
}

struct WorkbenchPagedResult<Item: Codable & Equatable & Sendable>: Codable, Equatable, Sendable {
    var targetSHA256: String
    var schemaVersion: Int
    var evidenceLevel: EvidenceKind
    var total: Int
    var offset: Int
    var limit: Int
    var hasMore: Bool
    var items: [Item]
    var error: String?
}

enum WorkbenchFunctionFilter: String, Codable, CaseIterable, Sendable {
    case all
    case decompiled
    case thunk
    case nonThunk
}

struct WorkbenchFunctionSummary: Codable, Equatable, Identifiable, Sendable {
    var id: String { entryAddress }
    var name: String
    var displayName: String
    var entryAddress: String
    var imageRelativeOffset: String
    var signature: String
    var bodyBytes: Int64
    var thunk: Bool
    var decompilationStatus: String
    var calleeCount: Int
    var callerCount: Int
    var hasUserNote: Bool
}

struct WorkbenchFunctionDetail: Codable, Equatable, Sendable {
    var targetSHA256: String
    var schemaVersion: Int
    var evidenceLevel: EvidenceKind
    var name: String
    var displayName: String
    var entryAddress: String
    var imageRelativeOffset: String
    var signature: String
    var bodyBytes: Int64
    var thunk: Bool
    var decompilationStatus: String
    var pseudocode: String
    var pseudocodeTruncated: Bool
    var calledAddresses: [String]
    var callerAddresses: [String]
    var annotation: WorkbenchAnnotation?
    var error: String?
}

enum WorkbenchCallGraphDirection: String, Codable, CaseIterable, Sendable {
    case callers
    case callees
    case both
}

struct WorkbenchCallGraphNode: Codable, Equatable, Identifiable, Sendable {
    var id: String { entryAddress }
    var entryAddress: String
    var name: String
    var displayName: String
    var hop: Int
}

struct WorkbenchCallGraphEdge: Codable, Equatable, Sendable {
    var fromAddress: String
    var toAddress: String
    var hop: Int
    var evidenceLevel: EvidenceKind
}

struct WorkbenchCallGraphResult: Codable, Equatable, Sendable {
    var targetSHA256: String
    var schemaVersion: Int
    var evidenceLevel: EvidenceKind
    var rootAddress: String
    var direction: WorkbenchCallGraphDirection
    var depth: Int
    var nodes: [WorkbenchCallGraphNode]
    var edges: [WorkbenchCallGraphEdge]
    var truncated: Bool
    var error: String?
}

struct WorkbenchStringItem: Codable, Equatable, Identifiable, Sendable {
    var id: String { address }
    var address: String
    var imageRelativeOffset: String
    var value: String
    var referencingFunctions: [String]
    var referencingFunctionNames: [String]
}

struct WorkbenchEvidenceSummary: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var level: EvidenceKind
    var title: String
    var detail: String
    var source: String
}

/// Read-only, paginated query service shared by the native workbench UI and controlled AI investigation.
/// Never mutates `GhidraResult` or `StudyProject`.
enum WorkbenchQueryService {
    static let maxPageSize = 100
    static let maxEvidencePageSize = 50
    static let maxPseudocodeChars = 16_384

    static func getTargetOverview(
        project: StudyProject,
        ghidraResult: GhidraResult?,
        ghidraAvailable: Bool = GhidraAdapter.configuration() != nil
    ) -> WorkbenchTargetOverview {
        WorkbenchTargetOverview(
            projectID: project.id,
            targetSHA256: ghidraResult?.sha256 ?? project.facts?.sha256 ?? "",
            executableSHA256: project.facts?.executableSHA256,
            format: project.facts?.format ?? "未知",
            platform: project.facts?.platform ?? "未知",
            architectures: project.facts?.architectures ?? [],
            encrypted: project.facts?.encrypted ?? false,
            functionCount: ghidraResult?.functions.count ?? 0,
            stringCount: ghidraResult?.strings?.count,
            truncated: ghidraResult?.truncated ?? false,
            ghidraAvailable: ghidraAvailable,
            schemaVersion: ghidraResult?.schemaVersion ?? 1,
            evidenceLevel: ghidraResult == nil ? .observed : .derived,
            error: ghidraAvailable ? nil : "MISSING_DEPENDENCY: Ghidra 12.2 / JDK 25 not configured"
        )
    }

    static func callerIndex(in result: GhidraResult) -> [String: [String]] {
        var callersByCallee: [String: Set<String>] = [:]
        for fn in result.functions {
            for callee in fn.calledAddresses {
                callersByCallee[callee, default: []].insert(fn.entryAddress)
            }
        }
        return callersByCallee.mapValues { $0.sorted() }
    }

    static func searchFunctions(
        in result: GhidraResult,
        query: String = "",
        filter: WorkbenchFunctionFilter = .all,
        offset: Int = 0,
        limit: Int = 50,
        annotations: [String: WorkbenchAnnotation] = [:],
        cancellationToken: ProcessCancellationToken? = nil
    ) -> WorkbenchPagedResult<WorkbenchFunctionSummary> {
        let clampedLimit = max(1, min(limit, maxPageSize))
        let clampedOffset = max(0, offset)
        if cancellationToken?.isCancelled == true {
            return WorkbenchPagedResult(
                targetSHA256: result.sha256, schemaVersion: result.schemaVersion, evidenceLevel: .derived,
                total: 0, offset: clampedOffset, limit: clampedLimit, hasMore: false, items: [],
                error: "CANCELLED"
            )
        }
        let callers = callerIndex(in: result)
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = result.functions.filter { fn in
            switch filter {
            case .all: break
            case .decompiled: if fn.decompilationStatus != "decompiled" { return false }
            case .thunk: if !fn.thunk { return false }
            case .nonThunk: if fn.thunk { return false }
            }
            if needle.isEmpty { return true }
            let customName = annotations[fn.entryAddress]?.customName?.lowercased() ?? ""
            let note = annotations[fn.entryAddress]?.note?.lowercased() ?? ""
            return fn.name.lowercased().contains(needle)
                || fn.entryAddress.lowercased().contains(needle)
                || fn.imageRelativeOffset.lowercased().contains(needle)
                || fn.signature.lowercased().contains(needle)
                || customName.contains(needle)
                || note.contains(needle)
        }
        let total = filtered.count
        let pageSlice: ArraySlice<GhidraFunction>
        if clampedOffset >= total {
            pageSlice = []
        } else {
            let end = min(total, clampedOffset + clampedLimit)
            pageSlice = filtered[clampedOffset..<end]
        }
        let items = pageSlice.map { fn -> WorkbenchFunctionSummary in
            let annotation = annotations[fn.entryAddress]
            return WorkbenchFunctionSummary(
                name: fn.name,
                displayName: annotation?.customName ?? fn.name,
                entryAddress: fn.entryAddress,
                imageRelativeOffset: fn.imageRelativeOffset,
                signature: fn.signature,
                bodyBytes: fn.bodyBytes,
                thunk: fn.thunk,
                decompilationStatus: fn.decompilationStatus,
                calleeCount: fn.calledAddresses.count,
                callerCount: callers[fn.entryAddress]?.count ?? 0,
                hasUserNote: annotation?.note != nil
            )
        }
        return WorkbenchPagedResult(
            targetSHA256: result.sha256,
            schemaVersion: result.schemaVersion,
            evidenceLevel: .derived,
            total: total,
            offset: clampedOffset,
            limit: clampedLimit,
            hasMore: clampedOffset + items.count < total,
            items: items,
            error: nil
        )
    }

    static func getFunctionDetail(
        in result: GhidraResult,
        entryAddress: String,
        includePseudocode: Bool = true,
        maxChars: Int = maxPseudocodeChars,
        annotations: [String: WorkbenchAnnotation] = [:]
    ) -> WorkbenchFunctionDetail {
        guard let fn = result.functions.first(where: { $0.entryAddress == entryAddress }) else {
            return WorkbenchFunctionDetail(
                targetSHA256: result.sha256, schemaVersion: result.schemaVersion, evidenceLevel: .derived,
                name: "", displayName: "", entryAddress: entryAddress, imageRelativeOffset: "",
                signature: "", bodyBytes: 0, thunk: false, decompilationStatus: "unavailable",
                pseudocode: "", pseudocodeTruncated: false, calledAddresses: [], callerAddresses: [],
                annotation: nil, error: "FUNCTION_NOT_FOUND"
            )
        }
        let callers = callerIndex(in: result)[entryAddress] ?? []
        let annotation = annotations[entryAddress]
        let clampedChars = max(0, min(maxChars, maxPseudocodeChars))
        let pseudocode: String
        let truncated: Bool
        if includePseudocode {
            if fn.pseudocode.count > clampedChars {
                pseudocode = String(fn.pseudocode.prefix(clampedChars))
                truncated = true
            } else {
                pseudocode = fn.pseudocode
                truncated = false
            }
        } else {
            pseudocode = ""
            truncated = false
        }
        return WorkbenchFunctionDetail(
            targetSHA256: result.sha256,
            schemaVersion: result.schemaVersion,
            evidenceLevel: .derived,
            name: fn.name,
            displayName: annotation?.customName ?? fn.name,
            entryAddress: fn.entryAddress,
            imageRelativeOffset: fn.imageRelativeOffset,
            signature: fn.signature,
            bodyBytes: fn.bodyBytes,
            thunk: fn.thunk,
            decompilationStatus: fn.decompilationStatus,
            pseudocode: pseudocode,
            pseudocodeTruncated: truncated,
            calledAddresses: fn.calledAddresses,
            callerAddresses: callers,
            annotation: annotation,
            error: nil
        )
    }

    static func queryCallGraph(
        in result: GhidraResult,
        entryAddress: String,
        direction: WorkbenchCallGraphDirection = .both,
        depth: Int = 2,
        limit: Int = 100,
        annotations: [String: WorkbenchAnnotation] = [:],
        cancellationToken: ProcessCancellationToken? = nil
    ) -> WorkbenchCallGraphResult {
        let clampedDepth = max(1, min(depth, 2))
        let clampedLimit = max(1, min(limit, maxPageSize))
        if cancellationToken?.isCancelled == true {
            return WorkbenchCallGraphResult(
                targetSHA256: result.sha256, schemaVersion: result.schemaVersion, evidenceLevel: .derived,
                rootAddress: entryAddress, direction: direction, depth: clampedDepth,
                nodes: [], edges: [], truncated: false, error: "CANCELLED"
            )
        }
        let byAddress = Dictionary(uniqueKeysWithValues: result.functions.map { ($0.entryAddress, $0) })
        guard let rootFn = byAddress[entryAddress] else {
            return WorkbenchCallGraphResult(
                targetSHA256: result.sha256, schemaVersion: result.schemaVersion, evidenceLevel: .derived,
                rootAddress: entryAddress, direction: direction, depth: clampedDepth,
                nodes: [], edges: [], truncated: false, error: "FUNCTION_NOT_FOUND"
            )
        }
        let callers = callerIndex(in: result)
        var nodeHops: [String: Int] = [entryAddress: 0]
        var edges: [WorkbenchCallGraphEdge] = []
        var seenEdges: Set<String> = []
        var truncated = false

        var frontier: [(address: String, hop: Int)] = [(entryAddress, 0)]
        var index = 0
        while index < frontier.count {
            if cancellationToken?.isCancelled == true {
                return WorkbenchCallGraphResult(
                    targetSHA256: result.sha256, schemaVersion: result.schemaVersion, evidenceLevel: .derived,
                    rootAddress: entryAddress, direction: direction, depth: clampedDepth,
                    nodes: [], edges: [], truncated: false, error: "CANCELLED"
                )
            }
            let current = frontier[index]
            index += 1
            if current.hop >= clampedDepth { continue }
            let nextHop = current.hop + 1

            if direction == .callees || direction == .both, let fn = byAddress[current.address] {
                for callee in fn.calledAddresses {
                    let edgeKey = "\(current.address)->\(callee)"
                    if !seenEdges.contains(edgeKey) {
                        if edges.count >= clampedLimit {
                            truncated = true
                            break
                        }
                        seenEdges.insert(edgeKey)
                        edges.append(WorkbenchCallGraphEdge(
                            fromAddress: current.address, toAddress: callee, hop: nextHop, evidenceLevel: .derived
                        ))
                    }
                    if nodeHops[callee] == nil {
                        nodeHops[callee] = nextHop
                        frontier.append((callee, nextHop))
                    }
                }
            }

            if direction == .callers || direction == .both {
                for caller in callers[current.address] ?? [] {
                    let edgeKey = "\(caller)->\(current.address)"
                    if !seenEdges.contains(edgeKey) {
                        if edges.count >= clampedLimit {
                            truncated = true
                            break
                        }
                        seenEdges.insert(edgeKey)
                        edges.append(WorkbenchCallGraphEdge(
                            fromAddress: caller, toAddress: current.address, hop: nextHop, evidenceLevel: .derived
                        ))
                    }
                    if nodeHops[caller] == nil {
                        nodeHops[caller] = nextHop
                        frontier.append((caller, nextHop))
                    }
                }
            }
        }

        let nodes = nodeHops.map { addr, hop -> WorkbenchCallGraphNode in
            let fnName = byAddress[addr]?.name ?? (addr == entryAddress ? rootFn.name : addr)
            let display = annotations[addr]?.customName ?? fnName
            return WorkbenchCallGraphNode(entryAddress: addr, name: fnName, displayName: display, hop: hop)
        }.sorted { lhs, rhs in
            if lhs.hop != rhs.hop { return lhs.hop < rhs.hop }
            return lhs.entryAddress < rhs.entryAddress
        }

        return WorkbenchCallGraphResult(
            targetSHA256: result.sha256,
            schemaVersion: result.schemaVersion,
            evidenceLevel: .derived,
            rootAddress: entryAddress,
            direction: direction,
            depth: clampedDepth,
            nodes: nodes,
            edges: edges,
            truncated: truncated,
            error: nil
        )
    }

    static func searchStrings(
        in result: GhidraResult,
        query: String = "",
        offset: Int = 0,
        limit: Int = 50,
        annotations: [String: WorkbenchAnnotation] = [:],
        cancellationToken: ProcessCancellationToken? = nil
    ) -> WorkbenchPagedResult<WorkbenchStringItem> {
        let clampedLimit = max(1, min(limit, maxPageSize))
        let clampedOffset = max(0, offset)
        if cancellationToken?.isCancelled == true {
            return WorkbenchPagedResult(
                targetSHA256: result.sha256, schemaVersion: result.schemaVersion, evidenceLevel: .derived,
                total: 0, offset: clampedOffset, limit: clampedLimit, hasMore: false, items: [],
                error: "CANCELLED"
            )
        }
        guard let exportedStrings = result.strings else {
            return WorkbenchPagedResult(
                targetSHA256: result.sha256, schemaVersion: result.schemaVersion, evidenceLevel: .derived,
                total: 0, offset: clampedOffset, limit: clampedLimit, hasMore: false, items: [],
                error: "UNSUPPORTED_IN_SCHEMA_V1"
            )
        }
        let byAddress = Dictionary(uniqueKeysWithValues: result.functions.map { ($0.entryAddress, $0.name) })
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = exportedStrings.filter { item in
            if needle.isEmpty { return true }
            return item.value.lowercased().contains(needle)
                || item.address.lowercased().contains(needle)
                || item.imageRelativeOffset.lowercased().contains(needle)
        }
        let total = filtered.count
        let pageSlice: ArraySlice<GhidraStringReference>
        if clampedOffset >= total {
            pageSlice = []
        } else {
            let end = min(total, clampedOffset + clampedLimit)
            pageSlice = filtered[clampedOffset..<end]
        }
        let items = pageSlice.map { item -> WorkbenchStringItem in
            let names = item.referencingFunctions.map { addr in
                annotations[addr]?.customName ?? byAddress[addr] ?? addr
            }
            return WorkbenchStringItem(
                address: item.address,
                imageRelativeOffset: item.imageRelativeOffset,
                value: item.value,
                referencingFunctions: item.referencingFunctions,
                referencingFunctionNames: names
            )
        }
        return WorkbenchPagedResult(
            targetSHA256: result.sha256,
            schemaVersion: result.schemaVersion,
            evidenceLevel: .derived,
            total: total,
            offset: clampedOffset,
            limit: clampedLimit,
            hasMore: clampedOffset + items.count < total,
            items: items,
            error: nil
        )
    }

    static func searchEvidence(
        in project: StudyProject,
        level: EvidenceKind? = nil,
        query: String = "",
        offset: Int = 0,
        limit: Int = 50
    ) -> WorkbenchPagedResult<WorkbenchEvidenceSummary> {
        let clampedLimit = max(1, min(limit, maxEvidencePageSize))
        let clampedOffset = max(0, offset)
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = project.evidence.filter { ev in
            if let level, ev.kind != level { return false }
            if needle.isEmpty { return true }
            return ev.title.lowercased().contains(needle)
                || ev.detail.lowercased().contains(needle)
                || ev.source.lowercased().contains(needle)
        }
        let total = filtered.count
        let pageSlice: ArraySlice<Evidence>
        if clampedOffset >= total {
            pageSlice = []
        } else {
            let end = min(total, clampedOffset + clampedLimit)
            pageSlice = filtered[clampedOffset..<end]
        }
        let items = pageSlice.map {
            WorkbenchEvidenceSummary(id: $0.id, level: $0.kind, title: $0.title, detail: $0.detail, source: $0.source)
        }
        return WorkbenchPagedResult(
            targetSHA256: project.facts?.sha256 ?? "",
            schemaVersion: 1,
            evidenceLevel: .observed,
            total: total,
            offset: clampedOffset,
            limit: clampedLimit,
            hasMore: clampedOffset + items.count < total,
            items: items,
            error: nil
        )
    }

    static func correlateMachOEvidence(
        facts: FileFacts,
        analysis: GhidraResult,
        annotations: [String: WorkbenchAnnotation] = [:]
    ) -> WorkbenchMachOEvidenceReport {
        func normalizeHex(_ value: String) -> String {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let stripped = trimmed.hasPrefix("0x") ? String(trimmed.dropFirst(2)) : trimmed
            if let num = UInt64(stripped, radix: 16) {
                return String(format: "0x%llx", num)
            }
            return trimmed
        }

        var byEntry: [String: GhidraFunction] = [:]
        var byRelative: [String: GhidraFunction] = [:]
        for fn in analysis.functions {
            byEntry[normalizeHex(fn.entryAddress)] = fn
            if !fn.imageRelativeOffset.isEmpty {
                byRelative[normalizeHex(fn.imageRelativeOffset)] = fn
            }
        }

        var links: [WorkbenchMachOEvidenceLink] = []
        var seenLinkIDs = Set<String>()

        func appendLink(
            kind: String,
            label: String,
            detail: String,
            function: GhidraFunction,
            matchBasis: String
        ) {
            let id = "\(kind)::\(label)::\(function.entryAddress)"
            guard seenLinkIDs.insert(id).inserted else { return }
            let displayName = annotations[function.entryAddress]?.customName ?? function.name
            links.append(WorkbenchMachOEvidenceLink(
                id: id,
                kind: kind,
                label: label,
                detail: detail,
                matchedFunctionAddress: function.entryAddress,
                matchedFunctionName: displayName,
                matchBasis: matchBasis
            ))
        }

        // 1. Objective-C methods -> Ghidra functions (by exact entryAddress, relative offset, or selector/class name)
        for method in facts.objectiveCMethods {
            let label = "[\(method.className) \(method.selector)]"
            let normAddr = normalizeHex(method.preferredAddress)
            if let fn = byEntry[normAddr] {
                appendLink(kind: "objc_method", label: label, detail: method.preferredAddress, function: fn, matchBasis: "exact_entry_address")
                continue
            }
            if let rel = method.imageRelativeOffset, let fn = byRelative[normalizeHex(rel)] {
                appendLink(kind: "objc_method", label: label, detail: rel, function: fn, matchBasis: "image_relative_offset")
                continue
            }
            if let fn = analysis.functions.first(where: {
                $0.name.contains(method.className) && $0.name.contains(method.selector)
            }) {
                appendLink(kind: "objc_method", label: label, detail: method.preferredAddress, function: fn, matchBasis: "symbol_name")
            }
        }

        // 2. Swift types -> Ghidra functions
        for swiftType in facts.swiftTypes {
            let shortType = swiftType.split(separator: ".").last.map(String.init) ?? swiftType
            guard shortType.count >= 3 else { continue }
            if let fn = analysis.functions.first(where: { $0.name.contains(shortType) }) {
                appendLink(kind: "swift_type", label: swiftType, detail: "Swift metadata", function: fn, matchBasis: "symbol_name")
            }
        }

        // 3. Entitlements & Info.plist keys/values -> Ghidra strings -> referencing functions
        let strings = analysis.strings ?? []
        for (key, value) in facts.entitlements.sorted(by: { $0.key < $1.key }) {
            for str in strings where str.value.contains(key) {
                for fnAddr in str.referencingFunctions {
                    if let fn = byEntry[normalizeHex(fnAddr)] ?? analysis.functions.first(where: { $0.entryAddress == fnAddr }) {
                        appendLink(kind: "entitlement", label: key, detail: "value=\(value) · string@\(str.address)", function: fn, matchBasis: "string_xref")
                    }
                }
            }
        }

        for (key, value) in facts.infoPlistSummary.sorted(by: { $0.key < $1.key }) {
            guard value.count >= 4 else { continue }
            for str in strings where str.value.contains(value) {
                for fnAddr in str.referencingFunctions {
                    if let fn = byEntry[normalizeHex(fnAddr)] ?? analysis.functions.first(where: { $0.entryAddress == fnAddr }) {
                        appendLink(kind: "info_plist", label: "\(key)=\(value)", detail: "string@\(str.address)", function: fn, matchBasis: "string_xref")
                    }
                }
            }
        }

        return WorkbenchMachOEvidenceReport(
            targetSHA256: analysis.sha256.isEmpty ? facts.sha256 : analysis.sha256,
            loadCommands: facts.loadCommands,
            objectiveCClasses: facts.objectiveCClasses,
            objectiveCCategories: facts.objectiveCCategories,
            objectiveCProtocols: facts.objectiveCProtocols,
            swiftTypes: facts.swiftTypes,
            entitlements: facts.entitlements,
            infoPlistSummary: facts.infoPlistSummary,
            links: links,
            evidenceLevel: links.isEmpty ? .observed : .derived
        )
    }
}

struct WorkbenchMachOEvidenceLink: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var kind: String
    var label: String
    var detail: String
    var matchedFunctionAddress: String
    var matchedFunctionName: String
    var matchBasis: String
}

struct WorkbenchMachOEvidenceReport: Codable, Equatable, Sendable {
    var targetSHA256: String
    var loadCommands: [String]
    var objectiveCClasses: [String]
    var objectiveCCategories: [String]
    var objectiveCProtocols: [String]
    var swiftTypes: [String]
    var entitlements: [String: String]
    var infoPlistSummary: [String: String]
    var links: [WorkbenchMachOEvidenceLink]
    var evidenceLevel: EvidenceKind
}
