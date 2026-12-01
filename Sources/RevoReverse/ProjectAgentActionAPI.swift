import CryptoKit
import Foundation

// MARK: - Project-Level Typed Action API & Agent Tool Catalog (Task 275)

/// Strongly typed project-level actions exposed to Unbin's primary Agent Runtime.
enum ProjectAgentAction: Codable, Equatable, Sendable {
    // 1. Sample & Project Query (read-only)
    case projectOverview
    case listProjectArtifacts(subdirectory: String?)

    // 2. Static Analysis (read-only)
    case inspectStaticFacts
    case inspectTargetFormat

    // 3. Function / Call Graph / Evidence (read-only)
    case searchFunctions(query: String, limit: Int)
    case getFunctionDetail(addressOrName: String)
    case getCallGraph(addressOrName: String)
    case listUnknowns(statusFilter: String?)

    // 4. Source Candidate (read-only inspection + authorized workspace write)
    case inspectSourceDeliveryPlan
    case writeCandidateNote(relativePath: String, content: String)
    case exportSourceZip(relativeOutputPath: String, runNonExecutingChecks: Bool = true)

    // 5. Controlled Build & Bounded Differential (read-only feasibility + authorized build/diff)
    case evaluateCrossBuildFeasibility
    case runControlledSyntaxCheck(relativeSourcePath: String)
    case runBoundedDifferential(caseLabel: String)

    // 6. Evidence Export (authorized workspace write)
    case exportEvidenceBundle(relativeOutputPath: String)

    // 7. Remote Model Call (authorized remote call)
    case requestRemoteReview(promptSummary: String)

    var toolName: String {
        switch self {
        case .projectOverview: return "project.overview"
        case .listProjectArtifacts: return "project.list_artifacts"
        case .inspectStaticFacts: return "static.inspect_facts"
        case .inspectTargetFormat: return "static.inspect_format"
        case .searchFunctions: return "evidence.search_functions"
        case .getFunctionDetail: return "evidence.get_function_detail"
        case .getCallGraph: return "evidence.get_call_graph"
        case .listUnknowns: return "evidence.list_unknowns"
        case .inspectSourceDeliveryPlan: return "source.inspect_delivery_plan"
        case .writeCandidateNote: return "source.write_candidate_note"
        case .exportSourceZip: return "source.export_zip"
        case .evaluateCrossBuildFeasibility: return "build.evaluate_cross_feasibility"
        case .runControlledSyntaxCheck: return "build.run_controlled_syntax_check"
        case .runBoundedDifferential: return "diff.run_bounded_differential"
        case .exportEvidenceBundle: return "evidence.export_bundle"
        case .requestRemoteReview: return "ai.request_remote_review"
        }
    }
}

/// Canonical Agent Tool Catalog backed by `AgentToolContractDescriptor`.
enum AgentToolCatalog {
    static let canonicalDescriptors: [AgentToolContractDescriptor] = [
        AgentToolContractDescriptor(
            name: "project.overview",
            category: "project_query",
            description: "Return project metadata, target SHA-256, binary path, and workspace root.",
            sideEffectClass: .readOnly,
            idempotent: true,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{},"additionalProperties":false}"#,
            mcpToolAlias: "unbin_get_target_overview"
        ),
        AgentToolContractDescriptor(
            name: "project.list_artifacts",
            category: "project_query",
            description: "List analysis and recovery artifact files under the project workspace.",
            sideEffectClass: .readOnly,
            idempotent: true,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{"subdirectory":{"type":"string"}},"additionalProperties":false}"#
        ),
        AgentToolContractDescriptor(
            name: "static.inspect_facts",
            category: "static_analysis",
            description: "Run pure-Swift read-only static analysis on the bound project binary.",
            sideEffectClass: .readOnly,
            idempotent: true,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{},"additionalProperties":false}"#,
            mcpToolAlias: "unbin_inspect_static_facts"
        ),
        AgentToolContractDescriptor(
            name: "static.inspect_format",
            category: "static_analysis",
            description: "Identify binary format, architecture, and backend capability profile.",
            sideEffectClass: .readOnly,
            idempotent: true,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{},"additionalProperties":false}"#,
            mcpToolAlias: "unbin_inspect_package_format"
        ),
        AgentToolContractDescriptor(
            name: "evidence.search_functions",
            category: "function_evidence",
            description: "Search analyzed functions by name or address in the project Ghidra snapshot.",
            sideEffectClass: .readOnly,
            idempotent: true,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer"}},"required":["query"]}"#,
            mcpToolAlias: "unbin_search_functions"
        ),
        AgentToolContractDescriptor(
            name: "evidence.get_function_detail",
            category: "function_evidence",
            description: "Retrieve pseudocode, signature, and evidence references for a function.",
            sideEffectClass: .readOnly,
            idempotent: true,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{"address_or_name":{"type":"string"}},"required":["address_or_name"]}"#,
            mcpToolAlias: "unbin_get_function_detail"
        ),
        AgentToolContractDescriptor(
            name: "evidence.get_call_graph",
            category: "function_evidence",
            description: "Retrieve callers and callees for a target function.",
            sideEffectClass: .readOnly,
            idempotent: true,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{"address_or_name":{"type":"string"}},"required":["address_or_name"]}"#,
            mcpToolAlias: "unbin_get_call_graph"
        ),
        AgentToolContractDescriptor(
            name: "evidence.list_unknowns",
            category: "function_evidence",
            description: "List unresolved unknowns from the project Unknown Ledger.",
            sideEffectClass: .readOnly,
            idempotent: true,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{"status_filter":{"type":"string"}}}"#,
            mcpToolAlias: "unbin_list_unknowns"
        ),
        AgentToolContractDescriptor(
            name: "source.inspect_delivery_plan",
            category: "source_candidate",
            description: "Inspect multi-language sourcecode.zip delivery plan and recovery completeness.",
            sideEffectClass: .readOnly,
            idempotent: true,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{},"additionalProperties":false}"#,
            mcpToolAlias: "unbin_inspect_source_delivery_plan"
        ),
        AgentToolContractDescriptor(
            name: "source.write_candidate_note",
            category: "source_candidate",
            description: "Write a candidate source note or patch inside the isolated RecoveredCandidates/ workspace directory.",
            sideEffectClass: .workspaceWrite,
            idempotent: false,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{"relative_path":{"type":"string"},"content":{"type":"string"}},"required":["relative_path","content"]}"#
        ),
        AgentToolContractDescriptor(
            name: "source.export_zip",
            category: "source_candidate",
            description: "Export a multi-language candidate sourcecode.zip and delivery-manifest.json inside the project workspace without including the original binary.",
            sideEffectClass: .workspaceWrite,
            idempotent: false,
            expensiveAction: true,
            inputSchemaJSON: #"{"type":"object","properties":{"relative_output_path":{"type":"string"},"run_non_executing_checks":{"type":"boolean"}},"required":["relative_output_path"]}"#
        ),
        AgentToolContractDescriptor(
            name: "build.evaluate_cross_feasibility",
            category: "controlled_build_diff",
            description: "Evaluate cross-target native candidate build feasibility without executing targets.",
            sideEffectClass: .readOnly,
            idempotent: true,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{},"additionalProperties":false}"#,
            mcpToolAlias: "unbin_evaluate_cross_build_feasibility"
        ),
        AgentToolContractDescriptor(
            name: "build.run_controlled_syntax_check",
            category: "controlled_build_diff",
            description: "Run non-executing syntax/compile verification on a candidate C/C++ file inside the project workspace.",
            sideEffectClass: .controlledBuild,
            idempotent: true,
            expensiveAction: true,
            inputSchemaJSON: #"{"type":"object","properties":{"relative_source_path":{"type":"string"}},"required":["relative_source_path"]}"#
        ),
        AgentToolContractDescriptor(
            name: "diff.run_bounded_differential",
            category: "controlled_build_diff",
            description: "Run an authorized bounded differential verification harness against the bound target.",
            sideEffectClass: .targetExecution,
            idempotent: false,
            expensiveAction: true,
            inputSchemaJSON: #"{"type":"object","properties":{"case_label":{"type":"string"}},"required":["case_label"]}"#
        ),
        AgentToolContractDescriptor(
            name: "evidence.export_bundle",
            category: "evidence_export",
            description: "Export a signed/hashed portable evidence bundle (unbin.evidence-bundle.v1) inside the project workspace.",
            sideEffectClass: .workspaceWrite,
            idempotent: false,
            expensiveAction: false,
            inputSchemaJSON: #"{"type":"object","properties":{"relative_output_path":{"type":"string"}},"required":["relative_output_path"]}"#
        ),
        AgentToolContractDescriptor(
            name: "ai.request_remote_review",
            category: "remote_model",
            description: "Send a sanitized, user-authorized prompt summary to a configured remote model provider.",
            sideEffectClass: .remoteModelCall,
            idempotent: false,
            expensiveAction: true,
            inputSchemaJSON: #"{"type":"object","properties":{"prompt_summary":{"type":"string"}},"required":["prompt_summary"]}"#
        )
    ]

    static func descriptor(named name: String) -> AgentToolContractDescriptor? {
        canonicalDescriptors.first { $0.name == name }
    }

    static func descriptors(inCategory category: String) -> [AgentToolContractDescriptor] {
        canonicalDescriptors.filter { $0.category == category }
    }

    static var readOnlyDescriptors: [AgentToolContractDescriptor] {
        canonicalDescriptors.filter { $0.sideEffectClass == .readOnly }
    }

    static var privilegedDescriptors: [AgentToolContractDescriptor] {
        canonicalDescriptors.filter { $0.sideEffectClass != .readOnly }
    }
}

// MARK: - Scoped Revocable Grant Store

/// Manages scoped, target-bound, revocable permission grants for a project/session.
final class AgentPermissionGrantStore {
    private var grants: [AgentPermissionGrant] = []

    init(initialGrants: [AgentPermissionGrant] = []) {
        self.grants = initialGrants
    }

    @discardableResult
    func issueGrant(
        sideEffectClass: AgentToolSideEffectClass,
        scope: AgentPermissionScope,
        targetSHA256: String,
        ttlSeconds: TimeInterval? = nil,
        now: Date = Date()
    ) -> AgentPermissionGrant {
        let formatter = ISO8601DateFormatter()
        let expiresAt = ttlSeconds.map { formatter.string(from: now.addingTimeInterval($0)) }
        let grant = AgentPermissionGrant(
            grantID: "grant-\(UUID().uuidString.lowercased())",
            sideEffectClass: sideEffectClass,
            scope: scope,
            targetSHA256: targetSHA256,
            grantedAtISO8601: formatter.string(from: now),
            expiresAtISO8601: expiresAt,
            revoked: scope == .revoked
        )
        grants.append(grant)
        return grant
    }

    @discardableResult
    func revokeGrant(grantID: String) -> Bool {
        guard let idx = grants.firstIndex(where: { $0.grantID == grantID }) else { return false }
        grants[idx].revoked = true
        grants[idx].scope = .revoked
        return true
    }

    func revokeAll(for sideEffectClass: AgentToolSideEffectClass? = nil) {
        for idx in grants.indices {
            if sideEffectClass == nil || grants[idx].sideEffectClass == sideEffectClass {
                grants[idx].revoked = true
                grants[idx].scope = .revoked
            }
        }
    }

    func consumeIfSingleAction(grantID: String) {
        guard let idx = grants.firstIndex(where: { $0.grantID == grantID }),
              grants[idx].scope == .singleAction else { return }
        grants[idx].revoked = true
        grants[idx].scope = .revoked
    }

    var allGrants: [AgentPermissionGrant] {
        grants
    }

    func activeGrants(at now: Date = Date(), targetSHA256: String?) -> [AgentPermissionGrant] {
        grants.filter { $0.isActive(at: now, targetSHA256: targetSHA256) }
    }

    /// Rehydrates only unexpired, unrevoked `.projectScoped` grants across process restarts.
    func restoreProjectScopedGrants(_ persisted: [AgentPermissionGrant], targetSHA256: String?, now: Date = Date()) {
        let existingIDs = Set(grants.map(\.grantID))
        for grant in persisted where grant.scope == .projectScoped && grant.isActive(at: now, targetSHA256: targetSHA256) {
            if !existingIDs.contains(grant.grantID) {
                grants.append(grant)
            }
        }
    }
}

// MARK: - Project Action Execution Context & Result

struct ProjectAgentActionContext {
    var sessionID: String
    var binding: AgentSessionBinding
    var binaryURL: URL
    var workspaceRootURL: URL
    var ghidraResult: GhidraResult?
    var unknownLedgerURL: URL?
    var controlledBuildHandler: ((URL) throws -> String)?
    var boundedDifferentialHandler: ((String, URL) throws -> String)?
    var remoteReviewHandler: ((String) throws -> String)?
}

struct ProjectAgentActionResult: Codable, Equatable, Sendable {
    var actionName: String
    var sideEffectClass: AgentToolSideEffectClass
    var succeeded: Bool
    var permissionDecision: AgentPermissionDecision
    var summary: String
    var payloadJSON: String
    var evidenceRefs: [String]
    var errorCode: String?

    enum CodingKeys: String, CodingKey {
        case actionName = "action_name"
        case sideEffectClass = "side_effect_class"
        case succeeded
        case permissionDecision = "permission_decision"
        case summary
        case payloadJSON = "payload_json"
        case evidenceRefs = "evidence_refs"
        case errorCode = "error_code"
    }
}

enum ProjectAgentActionError: Error, LocalizedError, Equatable {
    case unknownTool(String)
    case unsafeRelativePath(String)
    case missingDelegate(String)
    case functionNotFound(String)

    var errorDescription: String? {
        switch self {
        case .unknownTool(let name): return "Unknown agent tool: \(name)"
        case .unsafeRelativePath(let path): return "Rejected unsafe path outside project workspace: \(path)"
        case .missingDelegate(let name): return "No authorized execution handler configured for \(name)"
        case .functionNotFound(let key): return "Function not found in Ghidra analysis: \(key)"
        }
    }
}

// MARK: - Project Agent Action Executor

final class ProjectAgentActionExecutor {
    let grantStore: AgentPermissionGrantStore
    private(set) var events: [AgentRuntimeEventEnvelope] = []
    private var nextSequence: Int = 1

    init(grantStore: AgentPermissionGrantStore = AgentPermissionGrantStore()) {
        self.grantStore = grantStore
    }

    func execute(
        _ action: ProjectAgentAction,
        context: ProjectAgentActionContext,
        turnIndex: Int = 1,
        now: Date = Date()
    ) -> ProjectAgentActionResult {
        guard let descriptor = AgentToolCatalog.descriptor(named: action.toolName) else {
            let denied = AgentPermissionDecision(
                allowed: false,
                matchedGrantID: nil,
                reason: "Denied (fail-closed): unregistered tool '\(action.toolName)'."
            )
            emit(
                sessionID: context.sessionID,
                turnIndex: turnIndex,
                kind: .toolCallFailed,
                summary: "Rejected unregistered tool \(action.toolName)",
                toolName: action.toolName,
                targetSHA256: context.binding.targetSHA256,
                errorCode: "unknown_tool"
            )
            return ProjectAgentActionResult(
                actionName: action.toolName,
                sideEffectClass: .targetExecution,
                succeeded: false,
                permissionDecision: denied,
                summary: denied.reason,
                payloadJSON: "{}",
                evidenceRefs: [],
                errorCode: "unknown_tool"
            )
        }

        let decision = AgentPermissionPolicyEvaluator.evaluate(
            tool: descriptor,
            targetSHA256: context.binding.targetSHA256,
            grants: grantStore.allGrants,
            now: now
        )

        guard decision.allowed else {
            emit(
                sessionID: context.sessionID,
                turnIndex: turnIndex,
                kind: .approvalRequested,
                summary: decision.reason,
                toolName: descriptor.name,
                targetSHA256: context.binding.targetSHA256,
                errorCode: "permission_denied"
            )
            return ProjectAgentActionResult(
                actionName: descriptor.name,
                sideEffectClass: descriptor.sideEffectClass,
                succeeded: false,
                permissionDecision: decision,
                summary: decision.reason,
                payloadJSON: "{}",
                evidenceRefs: [],
                errorCode: "permission_denied"
            )
        }

        emit(
            sessionID: context.sessionID,
            turnIndex: turnIndex,
            kind: .toolCallStarted,
            summary: "Executing \(descriptor.name) (\(descriptor.sideEffectClass.rawValue))",
            toolName: descriptor.name,
            targetSHA256: context.binding.targetSHA256
        )

        do {
            let (summary, payloadJSON, refs) = try dispatch(action, context: context)
            if let grantID = decision.matchedGrantID {
                grantStore.consumeIfSingleAction(grantID: grantID)
            }
            emit(
                sessionID: context.sessionID,
                turnIndex: turnIndex,
                kind: .toolCallCompleted,
                summary: summary,
                toolName: descriptor.name,
                targetSHA256: context.binding.targetSHA256,
                evidenceRefs: refs
            )
            return ProjectAgentActionResult(
                actionName: descriptor.name,
                sideEffectClass: descriptor.sideEffectClass,
                succeeded: true,
                permissionDecision: decision,
                summary: summary,
                payloadJSON: payloadJSON,
                evidenceRefs: refs,
                errorCode: nil
            )
        } catch {
            let errText = error.localizedDescription
            emit(
                sessionID: context.sessionID,
                turnIndex: turnIndex,
                kind: .toolCallFailed,
                summary: "Action \(descriptor.name) failed: \(errText)",
                toolName: descriptor.name,
                targetSHA256: context.binding.targetSHA256,
                errorCode: "execution_failed"
            )
            return ProjectAgentActionResult(
                actionName: descriptor.name,
                sideEffectClass: descriptor.sideEffectClass,
                succeeded: false,
                permissionDecision: decision,
                summary: errText,
                payloadJSON: "{}",
                evidenceRefs: [],
                errorCode: "execution_failed"
            )
        }
    }

    // MARK: - Dispatch

    private func dispatch(
        _ action: ProjectAgentAction,
        context: ProjectAgentActionContext
    ) throws -> (String, String, [String]) {
        switch action {
        case .projectOverview:
            let payload: [String: String] = [
                "project_id": context.binding.projectID,
                "target_id": context.binding.targetID,
                "target_sha256": context.binding.targetSHA256,
                "binary_name": context.binaryURL.lastPathComponent,
                "workspace_root": context.workspaceRootURL.path
            ]
            return ("Loaded project overview for \(context.binding.projectID)", try encodeJSON(payload), [context.binaryURL.lastPathComponent])

        case .listProjectArtifacts(let subdirectory):
            let baseDir: URL
            if let subdirectory, !subdirectory.isEmpty {
                baseDir = try resolveSafeWorkspacePath(subdirectory, under: context.workspaceRootURL)
            } else {
                baseDir = context.workspaceRootURL
            }
            let items = (try? FileManager.default.contentsOfDirectory(atPath: baseDir.path).sorted()) ?? []
            return ("Listed \(items.count) artifacts", try encodeJSON(["artifacts": items]), items)

        case .inspectStaticFacts:
            let facts = try StaticAnalyzer.inspect(context.binaryURL)
            let summary = "Static facts: \(facts.format), archs=\(facts.architectures.joined(separator: ",")), symbols=\(facts.symbols.count)"
            return (summary, try encodeJSON(facts), [context.binaryURL.lastPathComponent])

        case .inspectTargetFormat:
            let headerData = (try? Data(contentsOf: context.binaryURL, options: .mappedIfSafe).prefix(4096)) ?? Data()
            let identification = UnifiedTargetIdentifier.identify(url: context.binaryURL, headerBytes: Data(headerData))
            let archList = identification.architectures.map(\.rawValue).joined(separator: ",")
            let packageJSON = inspectPackageFormatJSON(at: context.binaryURL)
            let summary = "Identified format=\(identification.format.rawValue), archs=\(archList)"
            if let packageJSON {
                let idData = try JSONEncoder().encode(identification)
                let idStr = String(decoding: idData, as: UTF8.self)
                let combined = "{\"identification\":\(idStr),\"package_format\":\(packageJSON)}"
                return (summary, combined, [context.binaryURL.lastPathComponent])
            }
            return (summary, try encodeJSON(identification), [context.binaryURL.lastPathComponent])

        case .searchFunctions(let query, let limit):
            guard let ghidra = context.ghidraResult else {
                let payload = """
                {"functions":[],"ghidra_loaded":false,"hint":"No Ghidra analysis JSON loaded for this target. Use static.inspect_facts or static.inspect_format instead."}
                """
                return ("Ghidra not loaded (ghidra_loaded=false); 0 functions available for '\(query)'", payload, [])
            }
            let functions = ghidra.functions
            let lower = query.lowercased()
            let matches = functions
                .filter { lower.isEmpty || $0.name.lowercased().contains(lower) || $0.entryAddress.lowercased().contains(lower) }
                .prefix(max(1, min(limit, 100)))
                .map { ["name": $0.name, "address": $0.entryAddress, "signature": $0.signature] }
            let refs = matches.compactMap { $0["address"] }
            let payload: [String: AnyEncodableValue] = [
                "ghidra_loaded": .bool(true),
                "total_functions": .int(functions.count),
                "matches": .array(matches.map { item in
                    .object(item.mapValues { .string($0) })
                })
            ]
            return ("Found \(matches.count) functions matching '\(query)'", try encodeJSON(payload), refs)

        case .getFunctionDetail(let addressOrName):
            guard let fn = findFunction(addressOrName, in: context.ghidraResult) else {
                throw ProjectAgentActionError.functionNotFound(addressOrName)
            }
            let safePseudo = WorkbenchPromptSanitizer.wrapUntrustedData(fn.pseudocode)
            let payload: [String: String] = [
                "name": fn.name,
                "address": fn.entryAddress,
                "signature": fn.signature,
                "pseudocode": safePseudo
            ]
            return ("Loaded function \(fn.name) @ \(fn.entryAddress)", try encodeJSON(payload), [fn.entryAddress])

        case .getCallGraph(let addressOrName):
            guard let fn = findFunction(addressOrName, in: context.ghidraResult) else {
                throw ProjectAgentActionError.functionNotFound(addressOrName)
            }
            let callers = (context.ghidraResult?.functions ?? [])
                .filter { $0.calledAddresses.contains(fn.entryAddress) }
                .map(\.entryAddress)
            let payload: [String: AnyEncodableValue] = [
                "function": .string(fn.name),
                "address": .string(fn.entryAddress),
                "calls": .array(fn.calledAddresses.map { .string($0) }),
                "called_by": .array(callers.map { .string($0) })
            ]
            return ("Call graph for \(fn.name): \(fn.calledAddresses.count) callees, \(callers.count) callers", try encodeJSON(payload), [fn.entryAddress])

        case .listUnknowns(let statusFilter):
            let ledger: UnknownLedgerStore
            if let url = context.unknownLedgerURL, FileManager.default.fileExists(atPath: url.path) {
                ledger = try UnknownLedgerStore.load(from: url)
            } else {
                ledger = UnknownLedgerStore(targetName: context.binding.targetID, targetSHA256: context.binding.targetSHA256)
            }
            let entries = ledger.document.entries.filter { statusFilter == nil || $0.status.rawValue == statusFilter }
            return ("Listed \(entries.count) unknowns", try encodeJSON(entries), entries.map(\.id))

        case .inspectSourceDeliveryPlan:
            let manifest = try MultiLanguageSourceZipPackager.inspectDeliveryPlan(for: context.binaryURL)
            return ("Delivery plan status=\(manifest.deliveryStatus.rawValue), language=\(manifest.primaryLanguage)", try encodeJSON(manifest), [context.binaryURL.lastPathComponent])

        case .writeCandidateNote(let relativePath, let content):
            let candidatesRoot = try resolveSafeWorkspacePath("RecoveredCandidates", under: context.workspaceRootURL)
            try FileManager.default.createDirectory(at: candidatesRoot, withIntermediateDirectories: true)
            let destURL = try resolveSafeWorkspacePath(relativePath, under: candidatesRoot)
            try FileManager.default.createDirectory(at: destURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            try content.write(to: destURL, atomically: true, encoding: .utf8)
            return ("Wrote candidate artifact \(relativePath)", try encodeJSON(["written_path": destURL.path]), [relativePath])

        case .exportSourceZip(let relativeOutputPath, let runNonExecutingChecks):
            let destURL = try resolveSafeWorkspacePath(relativeOutputPath, under: context.workspaceRootURL)
            let packResult = try SourceZipExportSupport.packageWithManifestSidecar(
                targetURL: context.binaryURL,
                outputZipURL: destURL,
                runNonExecutingChecks: runNonExecutingChecks
            )
            let manifestURL = destURL.deletingLastPathComponent().appendingPathComponent("delivery-manifest.json").resolvingSymlinksInPath().standardizedFileURL
            let rootPrefix = context.workspaceRootURL.resolvingSymlinksInPath().standardizedFileURL.path + "/"
            let manifestRef = manifestURL.path.hasPrefix(rootPrefix)
                ? String(manifestURL.path.dropFirst(rootPrefix.count))
                : "delivery-manifest.json"
            return (
                "Exported source ZIP (\(packResult.manifest.primaryLanguage), \(packResult.manifest.deliveryStatus.rawValue)) to \(relativeOutputPath)",
                try encodeJSON(packResult),
                [relativeOutputPath, manifestRef]
            )

        case .evaluateCrossBuildFeasibility:
            let headerData = (try? Data(contentsOf: context.binaryURL, options: .mappedIfSafe).prefix(4096)) ?? Data()
            let identification = UnifiedTargetIdentifier.identify(url: context.binaryURL, headerBytes: Data(headerData))
            let primaryArch = identification.architectures.first ?? .unknown
            let report = CrossTargetBuildFeasibilityEvaluator.evaluate(
                format: identification.format,
                architecture: primaryArch
            )
            return ("Cross-build feasibility: \(report.isolatedCrossBuildSupport.rawValue)", try encodeJSON(report), [context.binaryURL.lastPathComponent])

        case .runControlledSyntaxCheck(let relativeSourcePath):
            let sourceURL = try resolveSafeWorkspacePath(relativeSourcePath, under: context.workspaceRootURL)
            guard let handler = context.controlledBuildHandler else {
                throw ProjectAgentActionError.missingDelegate("build.run_controlled_syntax_check")
            }
            let output = try handler(sourceURL)
            return ("Controlled syntax check completed for \(relativeSourcePath)", try encodeJSON(["output": output]), [relativeSourcePath])

        case .runBoundedDifferential(let caseLabel):
            guard let handler = context.boundedDifferentialHandler else {
                throw ProjectAgentActionError.missingDelegate("diff.run_bounded_differential")
            }
            let output = try handler(caseLabel, context.binaryURL)
            return ("Bounded differential completed for \(caseLabel)", try encodeJSON(["verdict": output]), [caseLabel])

        case .exportEvidenceBundle(let relativeOutputPath):
            let destURL = try resolveSafeWorkspacePath(relativeOutputPath, under: context.workspaceRootURL)
            let ledger: UnknownLedgerStore
            if let url = context.unknownLedgerURL, FileManager.default.fileExists(atPath: url.path) {
                ledger = try UnknownLedgerStore.load(from: url)
            } else {
                ledger = UnknownLedgerStore(targetName: context.binding.targetID, targetSHA256: context.binding.targetSHA256)
            }
            let manifest = try PortableEvidenceBundleService.exportBundle(
                to: destURL,
                targetName: context.binding.targetID,
                facts: try? StaticAnalyzer.inspect(context.binaryURL),
                ghidraResult: context.ghidraResult,
                unknownLedger: ledger.document
            )
            return ("Exported evidence bundle to \(relativeOutputPath)", try encodeJSON(manifest), [relativeOutputPath])

        case .requestRemoteReview(let promptSummary):
            guard let handler = context.remoteReviewHandler else {
                throw ProjectAgentActionError.missingDelegate("ai.request_remote_review")
            }
            let sanitized = AgentEventSanitizer.sanitizeSummary(promptSummary)
            let response = try handler(sanitized)
            return ("Remote review completed", try encodeJSON(["response": response]), [])
        }
    }

    // MARK: - Helpers

    private func findFunction(_ key: String, in analysis: GhidraResult?) -> GhidraFunction? {
        guard let functions = analysis?.functions else { return nil }
        let lower = key.lowercased()
        if let exact = functions.first(where: { $0.entryAddress.lowercased() == lower || $0.name.lowercased() == lower }) {
            return exact
        }
        let alt = lower.hasPrefix("_") ? String(lower.dropFirst()) : "_" + lower
        return functions.first { $0.name.lowercased() == alt }
    }

    private func inspectPackageFormatJSON(at url: URL) -> String? {
        let ext = url.pathExtension.lowercased()
        if ext == "asar", let report = try? ElectronASARAnalyzer.inspectASAR(at: url) {
            return try? encodeJSON(report)
        } else if ext == "apk", let report = try? AndroidAPKAnalyzer.inspectAPK(at: url) {
            return try? encodeJSON(report)
        } else if ext == "dex", let report = try? AndroidAPKAnalyzer.inspectDEX(at: url) {
            return try? encodeJSON(report)
        } else if ext == "jar", let report = try? JavaJARAnalyzer.inspectJAR(at: url) {
            return try? encodeJSON(report)
        } else if (ext == "class" || JavaJARAnalyzer.isValidJavaClassHeader(at: url)),
                  let report = try? JavaJARAnalyzer.inspectClassFile(at: url) {
            return try? encodeJSON(report)
        } else if ["exe", "dll", "sys"].contains(ext) || PECOFFAnalyzer.isValidPEHeader(at: url) {
            if DotNetCILAnalyzer.isDotNetAssembly(at: url),
               let report = try? DotNetCILAnalyzer.inspectAssembly(at: url) {
                return try? encodeJSON(report)
            }
            if let report = try? PECOFFAnalyzer.inspectPE(at: url) {
                return try? encodeJSON(report)
            }
        } else if ext == "snapshot" || FlutterDartAOTAnalyzer.isRawDartSnapshotHeader(at: url) {
            if let report = try? FlutterDartAOTAnalyzer.inspect(at: url) {
                return try? encodeJSON(report)
            }
        } else if (["elf", "so"].contains(ext) || ELFAnalyzer.isValidELFHeader(at: url)),
                  let report = try? ELFAnalyzer.inspectELF(at: url) {
            return try? encodeJSON(report)
        } else if (ext == "wasm" || WebAssemblyAnalyzer.isValidWasmHeader(at: url)),
                  let report = try? WebAssemblyAnalyzer.inspectWasm(at: url) {
            return try? encodeJSON(report)
        } else if (ext == "pyc" || PythonBytecodeAnalyzer.isValidPycHeader(at: url)),
                  let report = try? PythonBytecodeAnalyzer.inspectPyc(at: url) {
            return try? encodeJSON(report)
        } else if (url.lastPathComponent.lowercased() == "global-metadata.dat" || UnityIL2CPPAnalyzer.isValidIL2CPPMetadataHeader(at: url)),
                  let report = try? UnityIL2CPPAnalyzer.inspectMetadata(at: url) {
            return try? encodeJSON(report)
        } else if (["dtb", "fdt", "uimage", "squashfs"].contains(ext) || FirmwareImageAnalyzer.isValidFirmwareHeader(at: url)),
                  let report = try? FirmwareImageAnalyzer.inspectFirmware(at: url) {
            return try? encodeJSON(report)
        }
        return nil
    }

    private func isInsideCanonicalRoot(_ url: URL, rootReal: URL) -> Bool {
        let candidateReal = canonicalizeDeepestExistingAncestor(url)
        return candidateReal.path == rootReal.path || candidateReal.path.hasPrefix(rootReal.path + "/")
    }

    private func canonicalizeDeepestExistingAncestor(_ url: URL) -> URL {
        var probe = url.standardizedFileURL
        var trailingComponents: [String] = []
        var st = stat()
        while probe.path != "/" && lstat(probe.path, &st) != 0 {
            trailingComponents.append(probe.lastPathComponent)
            probe = probe.deletingLastPathComponent()
        }
        var resolved = probe.resolvingSymlinksInPath().standardizedFileURL
        for component in trailingComponents.reversed() {
            resolved = resolved.appendingPathComponent(component, isDirectory: false)
        }
        return resolved.standardizedFileURL
    }

    private func resolveAndVerifyInsideRoot(
        _ url: URL,
        rootReal: URL,
        originalPath: String,
        remainingHops: Int
    ) throws -> URL {
        guard remainingHops > 0 else {
            throw ProjectAgentActionError.unsafeRelativePath(originalPath)
        }
        var probe = url.standardizedFileURL
        var trailingComponents: [String] = []
        var st = stat()
        while probe.path != "/" && lstat(probe.path, &st) != 0 {
            trailingComponents.append(probe.lastPathComponent)
            probe = probe.deletingLastPathComponent()
        }
        if lstat(probe.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK,
           let target = try? FileManager.default.destinationOfSymbolicLink(atPath: probe.path) {
            let targetBase = target.hasPrefix("/")
                ? URL(fileURLWithPath: target)
                : probe.deletingLastPathComponent().appendingPathComponent(target)
            var nextURL = targetBase.standardizedFileURL
            for component in trailingComponents.reversed() {
                nextURL = nextURL.appendingPathComponent(component, isDirectory: false)
            }
            return try resolveAndVerifyInsideRoot(
                nextURL,
                rootReal: rootReal,
                originalPath: originalPath,
                remainingHops: remainingHops - 1
            )
        }

        let candidateReal = canonicalizeDeepestExistingAncestor(url)
        guard candidateReal.path == rootReal.path || candidateReal.path.hasPrefix(rootReal.path + "/") else {
            throw ProjectAgentActionError.unsafeRelativePath(originalPath)
        }
        return candidateReal
    }

    private func validateSymlinkChainIfPresent(at url: URL, rootReal: URL, originalPath: String) throws -> URL {
        var current = url
        for hop in 0..<16 {
            guard let target = try? FileManager.default.destinationOfSymbolicLink(atPath: current.path) else {
                return try resolveAndVerifyInsideRoot(
                    current,
                    rootReal: rootReal,
                    originalPath: originalPath,
                    remainingHops: 16 - hop
                )
            }
            let nextURL = target.hasPrefix("/")
                ? URL(fileURLWithPath: target)
                : current.deletingLastPathComponent().appendingPathComponent(target)
            let verified = try resolveAndVerifyInsideRoot(
                nextURL,
                rootReal: rootReal,
                originalPath: originalPath,
                remainingHops: 16 - hop
            )
            current = verified.standardizedFileURL
        }
        throw ProjectAgentActionError.unsafeRelativePath(originalPath)
    }

    private func resolveSafeWorkspacePath(_ relativePath: String, under root: URL) throws -> URL {
        let trimmed = relativePath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("/"), !trimmed.contains("\\"), !trimmed.contains("\0") else {
            throw ProjectAgentActionError.unsafeRelativePath(relativePath)
        }
        let components = trimmed.split(separator: "/").map(String.init)
        guard !components.contains("..") else {
            throw ProjectAgentActionError.unsafeRelativePath(relativePath)
        }
        let rootReal = root.resolvingSymlinksInPath().standardizedFileURL
        var cursor = rootReal
        for component in components {
            cursor = cursor.appendingPathComponent(component, isDirectory: false)
            cursor = try validateSymlinkChainIfPresent(at: cursor, rootReal: rootReal, originalPath: relativePath)
        }
        let candidateReal = rootReal.appendingPathComponent(trimmed).resolvingSymlinksInPath().standardizedFileURL
        guard isInsideCanonicalRoot(candidateReal, rootReal: rootReal) else {
            throw ProjectAgentActionError.unsafeRelativePath(relativePath)
        }
        return candidateReal
    }

    private func encodeJSON<T: Encodable>(_ value: T) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(value)
        return String(decoding: data, as: UTF8.self)
    }

    private func emit(
        sessionID: String,
        turnIndex: Int,
        kind: AgentRuntimeEventKind,
        summary: String,
        toolName: String,
        targetSHA256: String,
        evidenceRefs: [String] = [],
        errorCode: String? = nil
    ) {
        let envelope = AgentRuntimeEventEnvelope(
            sequenceNumber: nextSequence,
            sessionID: sessionID,
            turnIndex: turnIndex,
            kind: kind,
            actionSummary: summary,
            toolName: toolName,
            targetSHA256: targetSHA256,
            evidenceRefs: evidenceRefs,
            errorCode: errorCode
        )
        nextSequence += 1
        events.append(envelope)
    }
}

/// Minimal type-erased JSON value for typed action responses.
private enum AnyEncodableValue: Encodable {
    case string(String)
    case int(Int)
    case bool(Bool)
    case array([AnyEncodableValue])
    case object([String: AnyEncodableValue])

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let value): try container.encode(value)
        case .int(let value): try container.encode(value)
        case .bool(let value): try container.encode(value)
        case .array(let values): try container.encode(values)
        case .object(let values): try container.encode(values)
        }
    }
}
