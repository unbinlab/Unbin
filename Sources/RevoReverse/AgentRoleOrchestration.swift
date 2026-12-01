import CryptoKit
import Foundation

// MARK: - Multi-Role Least-Privilege Agent Orchestration (Task 278)

/// Canonical least-privilege roles in Unbin's multi-role Agent workflow.
enum WorkbenchAgentRole: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case analyst
    case reconstructor
    case reviewer
    case verifier
}

/// Static least-privilege policy defining what a role may invoke and whether it may write files.
struct AgentRolePolicy: Codable, Equatable, Sendable {
    var role: WorkbenchAgentRole
    var allowedSideEffects: [AgentToolSideEffectClass]
    var allowedToolNames: [String]
    var canWriteWorkspace: Bool
    var allowedHandoffTargets: [WorkbenchAgentRole]

    enum CodingKeys: String, CodingKey {
        case role
        case allowedSideEffects = "allowed_side_effects"
        case allowedToolNames = "allowed_tool_names"
        case canWriteWorkspace = "can_write_workspace"
        case allowedHandoffTargets = "allowed_handoff_targets"
    }

    static func policy(for role: WorkbenchAgentRole) -> AgentRolePolicy {
        let readOnlyTools = [
            "project.overview",
            "project.list_artifacts",
            "static.inspect_facts",
            "static.inspect_format",
            "evidence.search_functions",
            "evidence.get_function_detail",
            "evidence.get_call_graph",
            "evidence.list_unknowns",
            "source.inspect_delivery_plan",
            "build.evaluate_cross_feasibility"
        ]

        switch role {
        case .analyst:
            return AgentRolePolicy(
                role: .analyst,
                allowedSideEffects: [.readOnly],
                allowedToolNames: readOnlyTools,
                canWriteWorkspace: false,
                allowedHandoffTargets: [.reconstructor, .reviewer]
            )
        case .reconstructor:
            return AgentRolePolicy(
                role: .reconstructor,
                allowedSideEffects: [.readOnly, .workspaceWrite],
                allowedToolNames: readOnlyTools + ["source.write_candidate_note", "source.export_zip"],
                canWriteWorkspace: true,
                allowedHandoffTargets: [.reviewer, .verifier]
            )
        case .reviewer:
            return AgentRolePolicy(
                role: .reviewer,
                allowedSideEffects: [.readOnly],
                allowedToolNames: readOnlyTools,
                canWriteWorkspace: false,
                allowedHandoffTargets: [.reconstructor, .verifier]
            )
        case .verifier:
            return AgentRolePolicy(
                role: .verifier,
                allowedSideEffects: [.readOnly, .controlledBuild, .targetExecution, .workspaceWrite],
                allowedToolNames: readOnlyTools + [
                    "build.run_controlled_syntax_check",
                    "diff.run_bounded_differential",
                    "evidence.export_bundle"
                ],
                canWriteWorkspace: true,
                allowedHandoffTargets: [.reconstructor]
            )
        }
    }
}

/// Structured fail-closed errors for multi-role orchestration, ownership, handoff, and merge.
enum AgentRoleOrchestrationError: Error, LocalizedError, Equatable, Sendable {
    case toolNotPermittedForRole(role: WorkbenchAgentRole, toolName: String)
    case sideEffectNotPermittedForRole(role: WorkbenchAgentRole, sideEffect: AgentToolSideEffectClass)
    case missingScopedGrant(role: WorkbenchAgentRole, toolName: String, reason: String)
    case invalidRelativePath(String)
    case roleCannotWriteWorkspace(WorkbenchAgentRole)
    case fileAlreadyOwned(relativePath: String, currentOwnerWorkerID: String, currentOwnerRole: WorkbenchAgentRole)
    case ownershipRequired(relativePath: String, workerID: String)
    case invalidHandoffTransition(from: WorkbenchAgentRole, to: WorkbenchAgentRole)
    case reviewSpinDetected(artifactDigest: String, consecutiveRounds: Int)
    case deadlockDetected(cycle: [String])
    case duplicateExecutionBlocked(fingerprint: String)
    case mergeConflict(relativePath: String, expectedDigest: String?, actualDigest: String?)
    case verificationRequiredBeforeMerge(workerID: String)
    case workspaceNotFound(String)

    var errorDescription: String? {
        switch self {
        case .toolNotPermittedForRole(let role, let toolName):
            return "Role '\(role.rawValue)' is not permitted to invoke tool '\(toolName)'."
        case .sideEffectNotPermittedForRole(let role, let sideEffect):
            return "Role '\(role.rawValue)' is not permitted to perform side effect '\(sideEffect.rawValue)'."
        case .missingScopedGrant(let role, let toolName, let reason):
            return "Role '\(role.rawValue)' lacks scoped authorization for '\(toolName)': \(reason)"
        case .invalidRelativePath(let path):
            return "Invalid or unsafe relative path '\(path)'."
        case .roleCannotWriteWorkspace(let role):
            return "Role '\(role.rawValue)' is read-only and cannot claim or write workspace files."
        case .fileAlreadyOwned(let path, let owner, let role):
            return "Concurrent write blocked: '\(path)' is already owned by worker '\(owner)' (\(role.rawValue))."
        case .ownershipRequired(let path, let workerID):
            return "Worker '\(workerID)' does not own '\(path)'."
        case .invalidHandoffTransition(let from, let to):
            return "Invalid role handoff transition from '\(from.rawValue)' to '\(to.rawValue)'."
        case .reviewSpinDetected(let digest, let rounds):
            return "Review spin blocked: artifact '\(digest.prefix(12))' reviewed \(rounds) times without progress."
        case .deadlockDetected(let cycle):
            return "Deadlock detected in wait-for graph: \(cycle.joined(separator: " -> "))."
        case .duplicateExecutionBlocked(let fingerprint):
            return "Duplicate execution blocked for identical state fingerprint '\(fingerprint.prefix(16))'."
        case .mergeConflict(let path, let expected, let actual):
            return "Merge conflict on '\(path)' (expected=\(expected ?? "nil"), actual=\(actual ?? "nil"))."
        case .verificationRequiredBeforeMerge(let workerID):
            return "Worker '\(workerID)' requires reviewer or verifier approval before merging."
        case .workspaceNotFound(let workerID):
            return "Isolated workspace not found for worker '\(workerID)'."
        }
    }
}

// MARK: - Role Policy Evaluator

enum AgentRolePolicyEvaluator {
    /// Fail-closed check combining role allowlist, side-effect class, and scoped permission grants.
    static func authorize(
        role: WorkbenchAgentRole,
        action: ProjectAgentAction,
        targetSHA256: String,
        grants: [AgentPermissionGrant],
        now: Date = Date()
    ) throws {
        let policy = AgentRolePolicy.policy(for: role)
        let toolName = action.toolName

        guard policy.allowedToolNames.contains(toolName) else {
            throw AgentRoleOrchestrationError.toolNotPermittedForRole(role: role, toolName: toolName)
        }
        guard let descriptor = AgentToolCatalog.descriptor(named: toolName) else {
            throw AgentRoleOrchestrationError.toolNotPermittedForRole(role: role, toolName: toolName)
        }
        guard policy.allowedSideEffects.contains(descriptor.sideEffectClass) else {
            throw AgentRoleOrchestrationError.sideEffectNotPermittedForRole(
                role: role,
                sideEffect: descriptor.sideEffectClass
            )
        }

        let evaluation = AgentPermissionPolicyEvaluator.evaluate(
            tool: descriptor,
            targetSHA256: targetSHA256,
            grants: grants,
            now: now
        )
        guard evaluation.allowed else {
            throw AgentRoleOrchestrationError.missingScopedGrant(
                role: role,
                toolName: toolName,
                reason: evaluation.reason
            )
        }
    }
}

// MARK: - File Ownership Registry

struct AgentFileOwnershipLease: Codable, Equatable, Sendable {
    var relativePath: String
    var ownerRole: WorkbenchAgentRole
    var ownerWorkerID: String
    var acquiredAt: String
    var expiresAt: String?

    enum CodingKeys: String, CodingKey {
        case relativePath = "relative_path"
        case ownerRole = "owner_role"
        case ownerWorkerID = "owner_worker_id"
        case acquiredAt = "acquired_at"
        case expiresAt = "expires_at"
    }
}

/// Thread-safe single-writer file ownership registry preventing parallel writes to the same file.
final class AgentFileOwnershipRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var leases: [String: AgentFileOwnershipLease] = [:]

    static func normalizeRelativePath(_ rawPath: String) throws -> String {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.hasPrefix("/"),
              !trimmed.contains("\0"),
              !trimmed.contains("\\") else {
            throw AgentRoleOrchestrationError.invalidRelativePath(rawPath)
        }
        let components = trimmed.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard !components.contains(".."),
              !components.contains("."),
              !components.contains("") else {
            throw AgentRoleOrchestrationError.invalidRelativePath(rawPath)
        }
        return components.joined(separator: "/")
    }

    @discardableResult
    func claimOwnership(
        relativePath: String,
        role: WorkbenchAgentRole,
        workerID: String,
        leaseTTLSeconds: TimeInterval? = nil,
        now: Date = Date()
    ) throws -> AgentFileOwnershipLease {
        let policy = AgentRolePolicy.policy(for: role)
        guard policy.canWriteWorkspace else {
            throw AgentRoleOrchestrationError.roleCannotWriteWorkspace(role)
        }
        let normalized = try Self.normalizeRelativePath(relativePath)

        lock.lock()
        defer { lock.unlock() }

        purgeExpiredLocked(now: now)

        if let existing = leases[normalized], existing.ownerWorkerID != workerID {
            throw AgentRoleOrchestrationError.fileAlreadyOwned(
                relativePath: normalized,
                currentOwnerWorkerID: existing.ownerWorkerID,
                currentOwnerRole: existing.ownerRole
            )
        }

        let formatter = ISO8601DateFormatter()
        let lease = AgentFileOwnershipLease(
            relativePath: normalized,
            ownerRole: role,
            ownerWorkerID: workerID,
            acquiredAt: formatter.string(from: now),
            expiresAt: leaseTTLSeconds.map { formatter.string(from: now.addingTimeInterval($0)) }
        )
        leases[normalized] = lease
        return lease
    }

    func verifyWriteAccess(
        relativePath: String,
        role: WorkbenchAgentRole,
        workerID: String,
        now: Date = Date()
    ) throws {
        let policy = AgentRolePolicy.policy(for: role)
        guard policy.canWriteWorkspace else {
            throw AgentRoleOrchestrationError.roleCannotWriteWorkspace(role)
        }
        let normalized = try Self.normalizeRelativePath(relativePath)

        lock.lock()
        defer { lock.unlock() }

        purgeExpiredLocked(now: now)
        guard let existing = leases[normalized],
              existing.ownerWorkerID == workerID,
              existing.ownerRole == role else {
            throw AgentRoleOrchestrationError.ownershipRequired(relativePath: normalized, workerID: workerID)
        }
    }

    func transferOwnership(
        relativePath: String,
        fromWorkerID: String,
        toRole: WorkbenchAgentRole,
        toWorkerID: String,
        now: Date = Date()
    ) throws -> AgentFileOwnershipLease {
        let targetPolicy = AgentRolePolicy.policy(for: toRole)
        guard targetPolicy.canWriteWorkspace else {
            throw AgentRoleOrchestrationError.roleCannotWriteWorkspace(toRole)
        }
        let normalized = try Self.normalizeRelativePath(relativePath)

        lock.lock()
        defer { lock.unlock() }

        purgeExpiredLocked(now: now)
        guard let existing = leases[normalized], existing.ownerWorkerID == fromWorkerID else {
            throw AgentRoleOrchestrationError.ownershipRequired(relativePath: normalized, workerID: fromWorkerID)
        }

        let formatter = ISO8601DateFormatter()
        let updated = AgentFileOwnershipLease(
            relativePath: normalized,
            ownerRole: toRole,
            ownerWorkerID: toWorkerID,
            acquiredAt: formatter.string(from: now),
            expiresAt: existing.expiresAt
        )
        leases[normalized] = updated
        return updated
    }

    func releaseOwnership(relativePath: String, workerID: String) throws {
        let normalized = try Self.normalizeRelativePath(relativePath)
        lock.lock()
        defer { lock.unlock() }
        if let existing = leases[normalized], existing.ownerWorkerID == workerID {
            leases.removeValue(forKey: normalized)
        }
    }

    func releaseAll(forWorkerID workerID: String) {
        lock.lock()
        defer { lock.unlock() }
        leases = leases.filter { $0.value.ownerWorkerID != workerID }
    }

    func activeLeases(now: Date = Date()) -> [AgentFileOwnershipLease] {
        lock.lock()
        defer { lock.unlock() }
        purgeExpiredLocked(now: now)
        return leases.values.sorted { $0.relativePath < $1.relativePath }
    }

    private func purgeExpiredLocked(now: Date) {
        let formatter = ISO8601DateFormatter()
        leases = leases.filter { _, lease in
            guard let expiresAt = lease.expiresAt,
                  let expiryDate = formatter.date(from: expiresAt) else {
                return true
            }
            return expiryDate > now
        }
    }
}

// MARK: - Isolated Per-Worker Workspace Manager

struct AgentIsolatedWorkspace: Codable, Equatable, Sendable {
    var workerID: String
    var role: WorkbenchAgentRole
    var rootPath: String
    var createdAt: String
    var modifiedFiles: [String: String] // relativePath -> SHA-256

    enum CodingKeys: String, CodingKey {
        case workerID = "worker_id"
        case role
        case rootPath = "root_path"
        case createdAt = "created_at"
        case modifiedFiles = "modified_files"
    }
}

final class AgentIsolatedWorkspaceManager: @unchecked Sendable {
    private let baseDirectory: URL
    private let ownershipRegistry: AgentFileOwnershipRegistry
    private let lock = NSLock()
    private var workspaces: [String: AgentIsolatedWorkspace] = [:]

    init(baseDirectory: URL, ownershipRegistry: AgentFileOwnershipRegistry) {
        self.baseDirectory = baseDirectory
        self.ownershipRegistry = ownershipRegistry
    }

    @discardableResult
    func createWorkspace(workerID: String, role: WorkbenchAgentRole) throws -> AgentIsolatedWorkspace {
        let sanitizedWorker = workerID.replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "..", with: "_")
        let workspaceURL = baseDirectory
            .appendingPathComponent("AgentWorkspaces", isDirectory: true)
            .appendingPathComponent("\(role.rawValue)-\(sanitizedWorker)", isDirectory: true)
        try FileManager.default.createDirectory(at: workspaceURL, withIntermediateDirectories: true)

        let workspace = AgentIsolatedWorkspace(
            workerID: workerID,
            role: role,
            rootPath: workspaceURL.path,
            createdAt: ISO8601DateFormatter().string(from: Date()),
            modifiedFiles: [:]
        )
        lock.lock()
        workspaces[workerID] = workspace
        lock.unlock()
        return workspace
    }

    func workspace(for workerID: String) -> AgentIsolatedWorkspace? {
        lock.lock()
        defer { lock.unlock() }
        return workspaces[workerID]
    }

    @discardableResult
    func writeOwnedFile(
        workerID: String,
        role: WorkbenchAgentRole,
        relativePath: String,
        data: Data
    ) throws -> String {
        let normalized = try AgentFileOwnershipRegistry.normalizeRelativePath(relativePath)
        try ownershipRegistry.verifyWriteAccess(relativePath: normalized, role: role, workerID: workerID)

        lock.lock()
        guard var workspace = workspaces[workerID] else {
            lock.unlock()
            throw AgentRoleOrchestrationError.workspaceNotFound(workerID)
        }
        lock.unlock()

        let fileURL = URL(fileURLWithPath: workspace.rootPath, isDirectory: true)
            .appendingPathComponent(normalized)
        try FileManager.default.createDirectory(
            at: fileURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try data.write(to: fileURL, options: .atomic)

        let digest = Self.sha256Hex(data)
        lock.lock()
        workspace.modifiedFiles[normalized] = digest
        workspaces[workerID] = workspace
        lock.unlock()
        return digest
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Handoff, Anti-Spin, Anti-Deadlock, Anti-Duplicate & Merge Coordinator

struct AgentHandoffPacket: Codable, Equatable, Sendable {
    var handoffID: String
    var fromRole: WorkbenchAgentRole
    var fromWorkerID: String
    var toRole: WorkbenchAgentRole
    var toWorkerID: String
    var artifactDigestSHA256: String
    var ownedFilePaths: [String]
    var summary: String
    var evidenceRefs: [String]
    var createdAt: String

    enum CodingKeys: String, CodingKey {
        case handoffID = "handoff_id"
        case fromRole = "from_role"
        case fromWorkerID = "from_worker_id"
        case toRole = "to_role"
        case toWorkerID = "to_worker_id"
        case artifactDigestSHA256 = "artifact_digest_sha256"
        case ownedFilePaths = "owned_file_paths"
        case summary
        case evidenceRefs = "evidence_refs"
        case createdAt = "created_at"
    }
}

struct AgentMergeReceipt: Codable, Equatable, Sendable {
    var workerID: String
    var role: WorkbenchAgentRole
    var mergedFiles: [String: String] // relativePath -> SHA-256
    var mergedAt: String

    enum CodingKeys: String, CodingKey {
        case workerID = "worker_id"
        case role
        case mergedFiles = "merged_files"
        case mergedAt = "merged_at"
    }
}

/// Coordinates multi-role handoffs, review-spin detection, deadlock detection,
/// duplicate-execution prevention, and conflict-checked workspace merging.
final class AgentRoleWorkflowCoordinator: @unchecked Sendable {
    let ownershipRegistry: AgentFileOwnershipRegistry
    let workspaceManager: AgentIsolatedWorkspaceManager
    let maxReviewRoundsWithoutProgress: Int

    private let lock = NSLock()
    private var handoffs: [AgentHandoffPacket] = []
    private var reviewRoundCountsByDigest: [String: Int] = [:]
    private var waitForGraph: [String: Set<String>] = [:]
    private var executedActionFingerprints: Set<String> = []
    private var approvedWorkerIDs: Set<String> = []

    init(
        baseDirectory: URL,
        maxReviewRoundsWithoutProgress: Int = 2
    ) {
        let registry = AgentFileOwnershipRegistry()
        self.ownershipRegistry = registry
        self.workspaceManager = AgentIsolatedWorkspaceManager(
            baseDirectory: baseDirectory,
            ownershipRegistry: registry
        )
        self.maxReviewRoundsWithoutProgress = max(1, maxReviewRoundsWithoutProgress)
    }

    /// Registers a role-to-role handoff while enforcing valid transitions and anti-review-spin rules.
    @discardableResult
    func recordHandoff(
        fromRole: WorkbenchAgentRole,
        fromWorkerID: String,
        toRole: WorkbenchAgentRole,
        toWorkerID: String,
        artifactDigestSHA256: String,
        ownedFilePaths: [String] = [],
        summary: String,
        evidenceRefs: [String] = []
    ) throws -> AgentHandoffPacket {
        let policy = AgentRolePolicy.policy(for: fromRole)
        guard policy.allowedHandoffTargets.contains(toRole) else {
            throw AgentRoleOrchestrationError.invalidHandoffTransition(from: fromRole, to: toRole)
        }

        lock.lock()
        defer { lock.unlock() }

        if toRole == .reviewer {
            let nextCount = (reviewRoundCountsByDigest[artifactDigestSHA256] ?? 0) + 1
            if nextCount > maxReviewRoundsWithoutProgress {
                throw AgentRoleOrchestrationError.reviewSpinDetected(
                    artifactDigest: artifactDigestSHA256,
                    consecutiveRounds: nextCount
                )
            }
            reviewRoundCountsByDigest[artifactDigestSHA256] = nextCount
        }

        let packet = AgentHandoffPacket(
            handoffID: UUID().uuidString,
            fromRole: fromRole,
            fromWorkerID: fromWorkerID,
            toRole: toRole,
            toWorkerID: toWorkerID,
            artifactDigestSHA256: artifactDigestSHA256,
            ownedFilePaths: ownedFilePaths,
            summary: AgentEventSanitizer.sanitizeSummary(summary),
            evidenceRefs: evidenceRefs,
            createdAt: ISO8601DateFormatter().string(from: Date())
        )
        handoffs.append(packet)
        return packet
    }

    /// Records explicit reviewer or verifier approval for a worker's isolated artifacts.
    func recordApproval(forWorkerID workerID: String, byRole role: WorkbenchAgentRole) throws {
        guard role == .reviewer || role == .verifier else {
            throw AgentRoleOrchestrationError.invalidHandoffTransition(from: role, to: .verifier)
        }
        lock.lock()
        approvedWorkerIDs.insert(workerID)
        lock.unlock()
    }

    /// Registers a wait dependency and fails closed immediately if it would introduce a deadlock cycle.
    func registerWait(waitingWorkerID: String, blockingWorkerID: String) throws {
        lock.lock()
        defer { lock.unlock() }

        if waitingWorkerID == blockingWorkerID {
            throw AgentRoleOrchestrationError.deadlockDetected(cycle: [waitingWorkerID, blockingWorkerID])
        }

        var nextGraph = waitForGraph
        nextGraph[waitingWorkerID, default: []].insert(blockingWorkerID)

        if let cycle = Self.detectCycle(startingAt: waitingWorkerID, graph: nextGraph) {
            throw AgentRoleOrchestrationError.deadlockDetected(cycle: cycle)
        }
        waitForGraph = nextGraph
    }

    func clearWait(waitingWorkerID: String, blockingWorkerID: String? = nil) {
        lock.lock()
        defer { lock.unlock() }
        if let blocking = blockingWorkerID {
            waitForGraph[waitingWorkerID]?.remove(blocking)
            if waitForGraph[waitingWorkerID]?.isEmpty == true {
                waitForGraph.removeValue(forKey: waitingWorkerID)
            }
        } else {
            waitForGraph.removeValue(forKey: waitingWorkerID)
        }
    }

    /// Prevents duplicate execution of identical `(role, toolName, argsDigest, inputStateDigest)` calls.
    @discardableResult
    func guardUniqueExecution(
        role: WorkbenchAgentRole,
        toolName: String,
        argumentsSummary: String,
        inputStateDigestSHA256: String
    ) throws -> String {
        let raw = "\(role.rawValue)|\(toolName)|\(argumentsSummary)|\(inputStateDigestSHA256)"
        let fingerprint = AgentIsolatedWorkspaceManager.sha256Hex(Data(raw.utf8))

        lock.lock()
        defer { lock.unlock() }
        if executedActionFingerprints.contains(fingerprint) {
            throw AgentRoleOrchestrationError.duplicateExecutionBlocked(fingerprint: fingerprint)
        }
        executedActionFingerprints.insert(fingerprint)
        return fingerprint
    }

    /// Atomically merges owned files from an isolated worker workspace into `destinationRoot`.
    func mergeWorkspace(
        workerID: String,
        destinationRoot: URL,
        expectedBaseDigests: [String: String?] = [:],
        requireApproval: Bool = true
    ) throws -> AgentMergeReceipt {
        guard let workspace = workspaceManager.workspace(for: workerID) else {
            throw AgentRoleOrchestrationError.workspaceNotFound(workerID)
        }

        lock.lock()
        let isApproved = approvedWorkerIDs.contains(workerID)
        lock.unlock()

        if requireApproval && !isApproved {
            throw AgentRoleOrchestrationError.verificationRequiredBeforeMerge(workerID: workerID)
        }

        let sortedPaths = workspace.modifiedFiles.keys.sorted()
        for relativePath in sortedPaths {
            try ownershipRegistry.verifyWriteAccess(
                relativePath: relativePath,
                role: workspace.role,
                workerID: workerID
            )

            let targetURL = destinationRoot.appendingPathComponent(relativePath)
            let actualDigest: String?
            if FileManager.default.fileExists(atPath: targetURL.path),
               let existingData = try? Data(contentsOf: targetURL) {
                actualDigest = AgentIsolatedWorkspaceManager.sha256Hex(existingData)
            } else {
                actualDigest = nil
            }

            if let expectedEntry = expectedBaseDigests[relativePath], expectedEntry != actualDigest {
                throw AgentRoleOrchestrationError.mergeConflict(
                    relativePath: relativePath,
                    expectedDigest: expectedEntry,
                    actualDigest: actualDigest
                )
            }
        }

        var mergedDigests: [String: String] = [:]
        for relativePath in sortedPaths {
            let sourceURL = URL(fileURLWithPath: workspace.rootPath, isDirectory: true)
                .appendingPathComponent(relativePath)
            let targetURL = destinationRoot.appendingPathComponent(relativePath)
            let data = try Data(contentsOf: sourceURL)
            try FileManager.default.createDirectory(
                at: targetURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try data.write(to: targetURL, options: .atomic)
            mergedDigests[relativePath] = AgentIsolatedWorkspaceManager.sha256Hex(data)
        }

        ownershipRegistry.releaseAll(forWorkerID: workerID)
        return AgentMergeReceipt(
            workerID: workerID,
            role: workspace.role,
            mergedFiles: mergedDigests,
            mergedAt: ISO8601DateFormatter().string(from: Date())
        )
    }

    func recordedHandoffs() -> [AgentHandoffPacket] {
        lock.lock()
        defer { lock.unlock() }
        return handoffs
    }

    private static func detectCycle(startingAt start: String, graph: [String: Set<String>]) -> [String]? {
        var visited: Set<String> = []
        var stack: [String] = []
        var onStack: Set<String> = []

        func dfs(_ node: String) -> [String]? {
            visited.insert(node)
            stack.append(node)
            onStack.insert(node)

            for neighbor in (graph[node] ?? []).sorted() {
                if onStack.contains(neighbor), let idx = stack.firstIndex(of: neighbor) {
                    return Array(stack[idx...]) + [neighbor]
                }
                if !visited.contains(neighbor), let found = dfs(neighbor) {
                    return found
                }
            }

            stack.removeLast()
            onStack.remove(node)
            return nil
        }

        return dfs(start)
    }
}
