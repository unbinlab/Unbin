import Foundation

// MARK: - Unbin Read-Only MCP Server & Local CLI (F02)

/// Structured error codes returned by both the Read-Only MCP server and local CLI.
enum WorkbenchMCPErrorCode: String, Codable, Sendable {
    case unknownTool = "UNKNOWN_TOOL"
    case invalidArguments = "INVALID_ARGUMENTS"
    case targetNotFound = "TARGET_NOT_FOUND"
    case targetIsolationViolation = "TARGET_ISOLATION_VIOLATION"
    case permissionDeniedReadOnly = "PERMISSION_DENIED_READ_ONLY"
    case functionNotFound = "FUNCTION_NOT_FOUND"
    case unavailableBackend = "UNAVAILABLE_BACKEND"
    case cancelled = "CANCELLED"
    case internalError = "INTERNAL_ERROR"
}

struct WorkbenchMCPStructuredError: Codable, Equatable, Error, Sendable {
    var errorCode: WorkbenchMCPErrorCode
    var message: String
    var retryable: Bool
    var targetID: String?

    enum CodingKeys: String, CodingKey {
        case errorCode = "error_code"
        case message
        case retryable
        case targetID = "target_id"
    }
}

/// Permission semantics enforced by the Unbin Read-Only MCP server & CLI.
struct WorkbenchMCPPermissions: Codable, Equatable, Sendable {
    var readOnly: Bool = true
    var allowTargetExecution: Bool = false
    var allowRemoteNetwork: Bool = false
    var targetIsolationEnforced: Bool = true

    enum CodingKeys: String, CodingKey {
        case readOnly = "read_only"
        case allowTargetExecution = "allow_target_execution"
        case allowRemoteNetwork = "allow_remote_network"
        case targetIsolationEnforced = "target_isolation_enforced"
    }
}

/// Registered, isolated read-only target loaded into the MCP/CLI session.
struct WorkbenchMCPTarget: Sendable {
    var id: String
    var name: String
    var binaryURL: URL?
    var facts: FileFacts?
    var ghidraResult: GhidraResult?
    var annotations: [String: WorkbenchAnnotation]
    var sourceKind: String // "ghidra_json", "binary", "project_store"
    var unknownLedger: UnknownLedgerDocument? = nil

    var sha256: String {
        if let sha = ghidraResult?.sha256, !sha.isEmpty { return sha }
        if let sha = facts?.sha256, !sha.isEmpty { return sha }
        return ""
    }
}

struct WorkbenchMCPTargetSummary: Codable, Equatable, Sendable {
    var targetID: String
    var name: String
    var sha256: String
    var sourceKind: String
    var hasGhidraAnalysis: Bool
    var hasStaticFacts: Bool
    var hasBinaryPath: Bool
    var functionCount: Int
    var stringCount: Int

    enum CodingKeys: String, CodingKey {
        case targetID = "target_id"
        case name
        case sha256
        case sourceKind = "source_kind"
        case hasGhidraAnalysis = "has_ghidra_analysis"
        case hasStaticFacts = "has_static_facts"
        case hasBinaryPath = "has_binary_path"
        case functionCount = "function_count"
        case stringCount = "string_count"
    }
}

struct WorkbenchMCPServerInfo: Codable, Equatable, Sendable {
    var serverName: String
    var serverVersion: String
    var schemaVersion: Int
    var supportedProtocolVersions: [String]
    var permissions: WorkbenchMCPPermissions
    var registeredTargetCount: Int
    var supportedFormats: [String]

    enum CodingKeys: String, CodingKey {
        case serverName = "server_name"
        case serverVersion = "server_version"
        case schemaVersion = "schema_version"
        case supportedProtocolVersions = "supported_protocol_versions"
        case permissions
        case registeredTargetCount = "registered_target_count"
        case supportedFormats = "supported_formats"
    }
}

/// Core read-only MCP & CLI engine. Thread-safe via actor isolation.
actor WorkbenchMCPServer {
    static let serverName = "unbin-readonly-mcp"
    static let serverVersion = "0.2.0"
    static let schemaVersion = 1
    static let supportedProtocolVersions = ["2024-11-05", "2025-03-26", "2025-06-18"]

    var targets: [String: WorkbenchMCPTarget] = [:]
    var orderedTargetIDs: [String] = []
    private var cancelledRequestIDs: Set<String> = []
    private var initialized: Bool = false
    private var negotiatedProtocolVersion: String = "2025-03-26"

    init(targets: [WorkbenchMCPTarget] = []) {
        for target in targets {
            self.targets[target.id] = target
            if !self.orderedTargetIDs.contains(target.id) {
                self.orderedTargetIDs.append(target.id)
            }
        }
    }

    func registerTarget(_ target: WorkbenchMCPTarget) {
        targets[target.id] = target
        if !orderedTargetIDs.contains(target.id) {
            orderedTargetIDs.append(target.id)
        }
    }

    func cancelRequest(id: String) {
        cancelledRequestIDs.insert(id)
    }

    func isCancelled(id: String?) -> Bool {
        guard let id else { return false }
        return cancelledRequestIDs.contains(id)
    }

    // MARK: - JSON-RPC 2.0 Message Handling

    /// Processes a single JSON-RPC 2.0 line and returns a JSON-encoded response line (or `nil` for notifications).
    func handleJSONRPCLine(_ line: String) async -> String? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard let data = trimmed.data(using: .utf8),
              let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return encodeJSONRPCError(id: NSNull(), code: -32700, message: "Parse error: invalid JSON")
        }

        let jsonrpc = raw["jsonrpc"] as? String
        guard jsonrpc == "2.0" else {
            return encodeJSONRPCError(id: raw["id"] ?? NSNull(), code: -32600, message: "Invalid Request: jsonrpc must be \"2.0\"")
        }

        guard let method = raw["method"] as? String else {
            return encodeJSONRPCError(id: raw["id"] ?? NSNull(), code: -32600, message: "Invalid Request: missing method")
        }

        let hasID = raw.keys.contains("id") && !(raw["id"] is NSNull)
        let idValue: Any = raw["id"] ?? NSNull()
        let idString: String? = hasID ? stringifyID(idValue) : nil
        let params = raw["params"] as? [String: Any] ?? [:]

        if !hasID {
            if method == "notifications/initialized" {
                initialized = true
            } else if method == "notifications/cancelled" {
                if let reqID = params["requestId"] {
                    cancelledRequestIDs.insert(stringifyID(reqID))
                }
            }
            return nil
        }

        switch method {
        case "initialize":
            let requestedVersion = params["protocolVersion"] as? String ?? Self.supportedProtocolVersions.last!
            negotiatedProtocolVersion = Self.supportedProtocolVersions.contains(requestedVersion)
                ? requestedVersion
                : Self.supportedProtocolVersions.last!
            initialized = true
            let result: [String: Any] = [
                "protocolVersion": negotiatedProtocolVersion,
                "capabilities": ["tools": ["listChanged": false]],
                "serverInfo": ["name": Self.serverName, "version": Self.serverVersion],
                "instructions": "Unbin Read-Only MCP Server. Strict read-only static investigation: never executes targets, never sends data over the network, and enforces target isolation to explicitly registered targets."
            ]
            return encodeJSONRPCResult(id: idValue, result: result)

        case "ping":
            return encodeJSONRPCResult(id: idValue, result: [:])

        case "tools/list":
            return encodeJSONRPCResult(id: idValue, result: ["tools": Self.toolDefinitions()])

        case "tools/call":
            guard let toolName = params["name"] as? String, !toolName.isEmpty else {
                return encodeJSONRPCError(id: idValue, code: -32602, message: "Invalid params: missing tool name")
            }
            let arguments = params["arguments"] as? [String: Any] ?? [:]
            if isCancelled(id: idString) {
                let err = WorkbenchMCPStructuredError(
                    errorCode: .cancelled,
                    message: "Request \(idString ?? "") was cancelled before execution.",
                    retryable: true,
                    targetID: arguments["target_id"] as? String
                )
                return encodeJSONRPCResult(id: idValue, result: mcpToolErrorResult(err))
            }
            let callResult = await callTool(name: toolName, arguments: arguments, requestID: idString)
            return encodeJSONRPCResult(id: idValue, result: callResult)

        default:
            return encodeJSONRPCError(id: idValue, code: -32601, message: "Method not found: \(method)")
        }
    }

    /// Sendable wrapper for CLI invocation from outside actor isolation.
    func callToolForCLI(name: String, argumentsJSON: Data) async -> (isError: Bool, text: String) {
        let args = (try? JSONSerialization.jsonObject(with: argumentsJSON) as? [String: Any]) ?? [:]
        let result = await callTool(name: name, arguments: args)
        let isError = (result["isError"] as? Bool) ?? false
        let text = ((result["content"] as? [[String: Any]])?.first?["text"] as? String) ?? "{}"
        return (isError, text)
    }

    // MARK: - Tool Dispatch & Security Guards

    func callTool(name: String, arguments: [String: Any], requestID: String? = nil) async -> [String: Any] {
        if let guardError = validateToolGuards(arguments: arguments, requestID: requestID) {
            return mcpToolErrorResult(guardError)
        }

        switch name {
        case "unbin_server_info":
            return handleServerInfo()
        case "unbin_protocol_contract":
            return handleProtocolContract()
        case "unbin_isolate_untrusted_excerpt":
            return handleIsolateUntrustedExcerpt(arguments: arguments)
        case "unbin_get_capability_matrix":
            return handleGetCapabilityMatrix()
        case "unbin_list_ai_provider_capabilities":
            return handleListAIProviderCapabilities()
        case "unbin_evaluate_cross_build_feasibility":
            return handleEvaluateCrossBuildFeasibility(arguments: arguments)
        case "unbin_assess_cross_platform_feasibility":
            return handleAssessCrossPlatformFeasibility()
        case "unbin_compare_binaries":
            return handleCompareBinaries(arguments: arguments)
        case "unbin_list_unknowns":
            return handleListUnknowns(arguments: arguments)
        case "unbin_evaluate_reconstruction_coverage":
            return handleEvaluateReconstructionCoverage(arguments: arguments)
        case "unbin_inspect_evidence_bundle":
            return handleInspectEvidenceBundle(arguments: arguments)
        case "unbin_list_targets":
            return handleListTargets()
        case "unbin_get_target_overview":
            return handleGetTargetOverview(arguments: arguments)
        case "unbin_search_functions":
            return handleSearchFunctions(arguments: arguments, requestID: requestID)
        case "unbin_get_function_detail":
            return handleGetFunctionDetail(arguments: arguments)
        case "unbin_search_strings":
            return handleSearchStrings(arguments: arguments)
        case "unbin_get_call_graph":
            return handleGetCallGraph(arguments: arguments)
        case "unbin_correlate_macho_evidence":
            return handleCorrelateMachOEvidence(arguments: arguments)
        case "unbin_inspect_static_facts":
            return handleInspectStaticFacts(arguments: arguments)
        case "unbin_inspect_package_format":
            return handleInspectPackageFormat(arguments: arguments)
        case "unbin_analyze_electron_modules":
            return handleAnalyzeElectronModules(arguments: arguments)
        case "unbin_inspect_source_delivery_plan":
            return handleInspectSourceDeliveryPlan(arguments: arguments)
        case "unbin_inspect_go_rust_binary":
            return handleInspectGoRustBinary(arguments: arguments)
        case "unbin_inspect_apple_artifacts":
            return handleInspectAppleArtifacts(arguments: arguments)
        case "unbin_inspect_sqlite_database":
            return handleInspectSQLiteDatabase(arguments: arguments)
        case "unbin_inspect_binary_bytes":
            return handleInspectBinaryBytes(arguments: arguments)
        case "unbin_inspect_packet_capture":
            return handleInspectPacketCapture(arguments: arguments)
        case "unbin_inspect_apple_ui_resources":
            return handleInspectAppleUIResources(arguments: arguments)
        case "unbin_inspect_kernel_module":
            return handleInspectKernelModule(arguments: arguments)
        case "unbin_inspect_pe_deep":
            return handleInspectPEDeep(arguments: arguments)
        case "unbin_inspect_erlang_beam":
            return handleInspectErlangBEAM(arguments: arguments)
        case "unbin_inspect_evm_interface":
            return handleInspectEVMInterface(arguments: arguments)
        case "unbin_inspect_model_artifact":
            return handleInspectModelArtifact(arguments: arguments)
        case "unbin_inspect_apk_signature":
            return handleInspectAPKSignature(arguments: arguments)
        case "unbin_compare_wasm_interfaces":
            return handleCompareWasmInterfaces(arguments: arguments)
        default:
            return mcpToolErrorResult(WorkbenchMCPStructuredError(
                errorCode: .unknownTool,
                message: "Unknown tool '\(name)'. Call tools/list to discover supported read-only tools.",
                retryable: false,
                targetID: arguments["target_id"] as? String
            ))
        }
    }

    private func validateToolGuards(arguments: [String: Any], requestID: String?) -> WorkbenchMCPStructuredError? {
        let forbiddenStringFlags = ["mode", "action"]
        let forbiddenVerbs: Set<String> = ["write", "execute", "run", "patch", "network", "upload", "install", "shell", "exec", "delete", "modify"]
        for key in forbiddenStringFlags {
            if let val = (arguments[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
               forbiddenVerbs.contains(val) {
                return WorkbenchMCPStructuredError(
                    errorCode: .permissionDeniedReadOnly,
                    message: "Read-only server: \(key) '\(val)' is prohibited. Target execution, filesystem mutation, and remote network I/O are disabled.",
                    retryable: false,
                    targetID: arguments["target_id"] as? String
                )
            }
        }

        let forbiddenBoolOrExecKeys = ["allow_execute", "allow_network", "write", "remote", "command", "shell", "exec"]
        for key in forbiddenBoolOrExecKeys {
            if let boolVal = arguments[key] as? Bool, boolVal == true {
                return WorkbenchMCPStructuredError(
                    errorCode: .permissionDeniedReadOnly,
                    message: "Read-only server: '\(key)=true' is prohibited under least-privilege policy.",
                    retryable: false,
                    targetID: arguments["target_id"] as? String
                )
            } else if let strVal = arguments[key] as? String, !strVal.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return WorkbenchMCPStructuredError(
                    errorCode: .permissionDeniedReadOnly,
                    message: "Read-only server: parameter '\(key)' is prohibited under least-privilege policy.",
                    retryable: false,
                    targetID: arguments["target_id"] as? String
                )
            }
        }

        for pathKey in ["path", "file_path", "output_dir", "working_dir"] {
            if let rawPath = arguments[pathKey] as? String, !rawPath.isEmpty {
                return WorkbenchMCPStructuredError(
                    errorCode: .targetIsolationViolation,
                    message: "Arbitrary filesystem path access via '\(pathKey)' ('\(rawPath)') is prohibited. Use a registered target_id from unbin_list_targets.",
                    retryable: false,
                    targetID: nil
                )
            }
        }

        if isCancelled(id: requestID) {
            return WorkbenchMCPStructuredError(
                errorCode: .cancelled,
                message: "Request was cancelled.",
                retryable: true,
                targetID: arguments["target_id"] as? String
            )
        }
        return nil
    }

    // MARK: - Target Resolution & Isolation

    func resolveTarget(from arguments: [String: Any]) -> Result<WorkbenchMCPTarget, WorkbenchMCPStructuredError> {
        if let requestedID = arguments["target_id"] as? String, !requestedID.isEmpty {
            if requestedID.contains("..") || requestedID.contains("/") || requestedID.contains("\\") {
                return .failure(WorkbenchMCPStructuredError(
                    errorCode: .targetIsolationViolation,
                    message: "Invalid target_id '\(requestedID)': path separators and traversal sequences are prohibited.",
                    retryable: false,
                    targetID: requestedID
                ))
            }
            guard let target = targets[requestedID] else {
                return .failure(WorkbenchMCPStructuredError(
                    errorCode: .targetNotFound,
                    message: "Target '\(requestedID)' is not registered in this session.",
                    retryable: false,
                    targetID: requestedID
                ))
            }
            return .success(target)
        }

        if orderedTargetIDs.count == 1, let onlyID = orderedTargetIDs.first, let onlyTarget = targets[onlyID] {
            return .success(onlyTarget)
        }

        if orderedTargetIDs.isEmpty {
            return .failure(WorkbenchMCPStructuredError(
                errorCode: .targetNotFound,
                message: "No targets registered in this session.",
                retryable: false,
                targetID: nil
            ))
        }

        return .failure(WorkbenchMCPStructuredError(
            errorCode: .invalidArguments,
            message: "Multiple targets are registered (\(orderedTargetIDs.joined(separator: ", "))). Specify 'target_id' explicitly.",
            retryable: false,
            targetID: nil
        ))
    }

    func resolveGhidraTarget(from arguments: [String: Any]) -> Result<(WorkbenchMCPTarget, GhidraResult), WorkbenchMCPStructuredError> {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return .failure(err)
        case .success(let target):
            guard let ghidra = target.ghidraResult else {
                return .failure(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have a Ghidra analysis export loaded.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            return .success((target, ghidra))
        }
    }

    // MARK: - Encoding Helpers

    func intArgument(_ value: Any?, default defaultValue: Int) -> Int {
        if let n = value as? Int { return n }
        if let n = value as? NSNumber { return n.intValue }
        if let s = value as? String, let n = Int(s) { return n }
        return defaultValue
    }

    private func stringifyID(_ id: Any) -> String {
        if let s = id as? String { return s }
        if let n = id as? NSNumber { return n.stringValue }
        return String(describing: id)
    }

    func mcpToolSuccessResult<T: Encodable>(_ payload: T) -> [String: Any] {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let text: String
        if let data = try? encoder.encode(payload), let s = String(data: data, encoding: .utf8) {
            text = s
        } else {
            text = "{}"
        }
        return [
            "content": [["type": "text", "text": text]],
            "isError": false
        ]
    }

    func mcpToolErrorResult(_ error: WorkbenchMCPStructuredError) -> [String: Any] {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let text: String
        if let data = try? encoder.encode(error), let s = String(data: data, encoding: .utf8) {
            text = s
        } else {
            text = "{\"error_code\":\"INTERNAL_ERROR\",\"message\":\"Failed to encode error\",\"retryable\":false}"
        }
        return [
            "content": [["type": "text", "text": text]],
            "isError": true
        ]
    }

    private func encodeJSONRPCResult(id: Any, result: [String: Any]) -> String {
        serializeJSONLine(["jsonrpc": "2.0", "id": id, "result": result])
    }

    private func encodeJSONRPCError(id: Any, code: Int, message: String) -> String {
        serializeJSONLine(["jsonrpc": "2.0", "id": id, "error": ["code": code, "message": message]])
    }

    private func serializeJSONLine(_ obj: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
              let line = String(data: data, encoding: .utf8) else {
            return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal serialization error\"}}"
        }
        return line
    }
}
