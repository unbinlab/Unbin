import Foundation

// MARK: - Target Listing, Overview & Ghidra Query Tool Handlers

extension WorkbenchMCPServer {
    func handleListTargets() -> [String: Any] {
        let summaries = orderedTargetIDs.compactMap { id -> WorkbenchMCPTargetSummary? in
            guard let t = targets[id] else { return nil }
            return WorkbenchMCPTargetSummary(
                targetID: t.id,
                name: t.name,
                sha256: t.sha256,
                sourceKind: t.sourceKind,
                hasGhidraAnalysis: t.ghidraResult != nil,
                hasStaticFacts: t.facts != nil,
                hasBinaryPath: t.binaryURL != nil,
                functionCount: t.ghidraResult?.functions.count ?? 0,
                stringCount: t.ghidraResult?.strings?.count ?? 0
            )
        }
        return mcpToolSuccessResult(["targets": summaries])
    }

    func handleGetTargetOverview(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            let overview = WorkbenchTargetOverview(
                projectID: target.id,
                targetSHA256: target.sha256,
                executableSHA256: target.facts?.executableSHA256,
                format: target.facts?.format ?? (target.ghidraResult != nil ? "GhidraExport" : "Unknown"),
                platform: target.facts?.platform ?? "macOS",
                architectures: target.facts?.architectures ?? [],
                encrypted: target.facts?.encrypted ?? false,
                functionCount: target.ghidraResult?.functions.count ?? 0,
                stringCount: target.ghidraResult?.strings?.count,
                truncated: target.ghidraResult?.truncated ?? false,
                ghidraAvailable: target.ghidraResult != nil,
                schemaVersion: target.ghidraResult?.schemaVersion ?? Self.schemaVersion,
                evidenceLevel: target.ghidraResult == nil ? .observed : .derived,
                error: target.ghidraResult == nil ? "UNAVAILABLE_BACKEND: No Ghidra export loaded for this target" : nil
            )
            return mcpToolSuccessResult(overview)
        }
    }

    func handleSearchFunctions(arguments: [String: Any], requestID: String?) -> [String: Any] {
        switch resolveGhidraTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let (target, ghidra)):
            let query = arguments["query"] as? String ?? ""
            let filterRaw = arguments["filter"] as? String ?? "all"
            guard let filter = WorkbenchFunctionFilter(rawValue: filterRaw) else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "Invalid filter '\(filterRaw)'. Expected one of: all, decompiled, thunk, nonThunk.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let offset = intArgument(arguments["offset"], default: 0)
            let limit = intArgument(arguments["limit"], default: 50)
            let token = ProcessCancellationToken()
            if isCancelled(id: requestID) { token.cancel() }
            let page = WorkbenchQueryService.searchFunctions(
                in: ghidra,
                query: query,
                filter: filter,
                offset: offset,
                limit: limit,
                annotations: target.annotations,
                cancellationToken: token
            )
            return mcpToolSuccessResult(page)
        }
    }

    func handleGetFunctionDetail(arguments: [String: Any]) -> [String: Any] {
        switch resolveGhidraTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let (target, ghidra)):
            guard let address = arguments["entry_address"] as? String,
                  !address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "Missing required parameter 'entry_address'.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let includePseudocode = (arguments["include_pseudocode"] as? Bool) ?? true
            let maxChars = intArgument(arguments["max_chars"], default: WorkbenchQueryService.maxPseudocodeChars)
            let detail = WorkbenchQueryService.getFunctionDetail(
                in: ghidra,
                entryAddress: address,
                includePseudocode: includePseudocode,
                maxChars: maxChars,
                annotations: target.annotations
            )
            if detail.error == "FUNCTION_NOT_FOUND" {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .functionNotFound,
                    message: "Function at address '\(address)' not found in target '\(target.id)'.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            return mcpToolSuccessResult(detail)
        }
    }

    func handleSearchStrings(arguments: [String: Any]) -> [String: Any] {
        switch resolveGhidraTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let (target, ghidra)):
            let query = arguments["query"] as? String ?? ""
            let offset = intArgument(arguments["offset"], default: 0)
            let limit = intArgument(arguments["limit"], default: 50)
            let page = WorkbenchQueryService.searchStrings(
                in: ghidra,
                query: query,
                offset: offset,
                limit: limit,
                annotations: target.annotations
            )
            return mcpToolSuccessResult(page)
        }
    }

    func handleGetCallGraph(arguments: [String: Any]) -> [String: Any] {
        switch resolveGhidraTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let (target, ghidra)):
            guard let address = arguments["entry_address"] as? String,
                  !address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "Missing required parameter 'entry_address'.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let directionRaw = arguments["direction"] as? String ?? "both"
            guard let direction = WorkbenchCallGraphDirection(rawValue: directionRaw) else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "Invalid direction '\(directionRaw)'. Expected one of: callers, callees, both.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let depth = intArgument(arguments["depth"], default: 2)
            let limit = intArgument(arguments["limit"], default: 60)
            let graph = WorkbenchQueryService.queryCallGraph(
                in: ghidra,
                entryAddress: address,
                direction: direction,
                depth: depth,
                limit: limit,
                annotations: target.annotations
            )
            if graph.error == "FUNCTION_NOT_FOUND" {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .functionNotFound,
                    message: "Function at address '\(address)' not found in target '\(target.id)'.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            return mcpToolSuccessResult(graph)
        }
    }

    func handleCorrelateMachOEvidence(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let ghidra = target.ghidraResult else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have a Ghidra export loaded.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let facts: FileFacts
            if let existing = target.facts {
                facts = existing
            } else if let binaryURL = target.binaryURL {
                do {
                    facts = try StaticAnalyzer.inspect(binaryURL)
                } catch {
                    return mcpToolErrorResult(WorkbenchMCPStructuredError(
                        errorCode: .internalError,
                        message: "Static inspection failed: \(error.localizedDescription)",
                        retryable: false,
                        targetID: target.id
                    ))
                }
            } else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' has neither precomputed FileFacts nor a registered binary path.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let report = WorkbenchQueryService.correlateMachOEvidence(
                facts: facts,
                analysis: ghidra,
                annotations: target.annotations
            )
            return mcpToolSuccessResult(report)
        }
    }
}
