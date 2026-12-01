import CryptoKit
import Foundation

enum ExecutionTraceArtifactIntegrityError: LocalizedError, Equatable {
    case invalidTrace(String)
    case unsafePath
    case missingOrOversizedArtifact
    case corruptArtifact
    case sourceEvidenceMismatch

    var errorDescription: String? {
        switch self {
        case .invalidTrace(let reason): "运行轨迹无效：\(reason)"
        case .unsafePath: "运行轨迹工件包含符号链接或越出项目目录。"
        case .missingOrOversizedArtifact: "运行轨迹工件不存在、不是普通文件或超过 16 MiB。"
        case .corruptArtifact: "运行轨迹工件无法解码或与传入轨迹内容不一致。"
        case .sourceEvidenceMismatch: "Observed 证据与运行轨迹工件的来源或 SHA-256 不一致。"
        }
    }
}

/// Binds every downstream differential result to the exact trace bytes already recorded as
/// Observed evidence. Tool output is bounded before it can enter SQLite or a research ZIP.
enum ExecutionTraceArtifactIntegrity {
    static let maximumArtifactBytes = 16 * 1_024 * 1_024
    private static let maximumEvents = 50_000
    private static let maximumFieldBytes = 4_096
    private static let maximumInputCount = 32
    private static let maximumTotalTextBytes = 1_500_000

    static func validateEnvelope(_ trace: ExecutionTrace) throws {
        func validIdentifier(_ value: String, maximumBytes: Int) -> Bool {
            !value.isEmpty && value.utf8.count <= maximumBytes && !value.utf8.contains(0)
        }
        guard validIdentifier(trace.runID, maximumBytes: 128),
              validIdentifier(trace.experimentID, maximumBytes: 128),
              validIdentifier(trace.conditionID, maximumBytes: 128) else {
            throw ExecutionTraceArtifactIntegrityError.invalidTrace("实验、条件和运行 ID 必须为 1–128 字节且不含 NUL。")
        }
        guard validIdentifier(trace.binarySHA256, maximumBytes: 128),
              validIdentifier(trace.architecture, maximumBytes: 64),
              validIdentifier(trace.toolVersion, maximumBytes: 1_024),
              trace.imageUUID.map({ validIdentifier($0, maximumBytes: 256) }) ?? true,
              trace.parentProposalID.map({ validIdentifier($0, maximumBytes: 128) }) ?? true,
              trace.parentDifferentialEvidenceID.map({ validIdentifier($0, maximumBytes: 128) }) ?? true,
              (trace.parentProposalID == nil) == (trace.parentDifferentialEvidenceID == nil),
              trace.timestamp.timeIntervalSince1970.isFinite else {
            throw ExecutionTraceArtifactIntegrityError.invalidTrace("哈希、架构、工具版本、镜像 UUID 或时间戳格式无效。")
        }
        guard trace.inputSequence.count <= maximumInputCount,
              trace.inputSequence.allSatisfy({ $0.utf8.count <= maximumFieldBytes && !$0.utf8.contains(0) }),
              trace.events.count <= maximumEvents,
              trace.events.allSatisfy({
                  validIdentifier($0.identifier, maximumBytes: maximumFieldBytes)
                      && ($0.value.map { $0.utf8.count <= maximumFieldBytes && !$0.utf8.contains(0) } ?? true)
              }) else {
            throw ExecutionTraceArtifactIntegrityError.invalidTrace("输入、事件数量或文本字段超过轨迹上限。")
        }

        var textBytes = 0
        let strings = [trace.runID, trace.experimentID, trace.conditionID, trace.binarySHA256,
                       trace.imageUUID ?? "", trace.architecture, trace.toolVersion,
                       trace.parentProposalID ?? "", trace.parentDifferentialEvidenceID ?? ""]
            + trace.inputSequence
            + trace.events.flatMap { [$0.kind.rawValue, $0.identifier, $0.value ?? ""] }
        for string in strings {
            let (next, overflow) = textBytes.addingReportingOverflow(string.utf8.count)
            guard !overflow, next <= maximumTotalTextBytes else {
                throw ExecutionTraceArtifactIntegrityError.invalidTrace("轨迹文本总量超过 1.5 MiB。")
            }
            textBytes = next
        }
    }

    /// Returns the verified persisted bytes, so callers can hash or package the exact artifact.
    @discardableResult
    static func verifyPersisted(trace: ExecutionTrace, evidence: Evidence, projectID: String,
                                facts: FileFacts, projectDirectory: URL) throws -> Data {
        try validateEnvelope(trace)
        guard evidence.kind == .observed,
              let provenance = evidence.provenance,
              provenance.projectID == projectID,
              provenance.binarySHA256 == facts.sha256,
              provenance.architecture == trace.architecture,
              provenance.tool == "execution-trace",
              provenance.toolVersion == trace.toolVersion,
              provenance.experimentID == trace.experimentID,
              provenance.executionRunID == trace.runID,
              provenance.relatedEvidenceIDs == (trace.parentDifferentialEvidenceID.map { [$0] } ?? []),
              provenance.imageUUID == facts.imageUUID,
              trace.binarySHA256 == facts.sha256,
              facts.architectures.contains(trace.architecture),
              facts.imageUUID == nil || trace.imageUUID == facts.imageUUID else {
            throw ExecutionTraceArtifactIntegrityError.sourceEvidenceMismatch
        }

        let relativePath = Self.relativePath(experimentID: trace.experimentID, runID: trace.runID)
        let root = projectDirectory.standardizedFileURL.resolvingSymlinksInPath().standardizedFileURL
        var cursor = root
        let rootPrefix = root.path.hasSuffix("/") ? root.path : root.path + "/"
        for component in relativePath.split(separator: "/") {
            cursor.appendPathComponent(String(component))
            let resolved = cursor.resolvingSymlinksInPath().standardizedFileURL.path
            guard (try? cursor.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) != true,
                  resolved.hasPrefix(rootPrefix) else {
                throw ExecutionTraceArtifactIntegrityError.unsafePath
            }
        }
        guard let values = try? cursor.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
              values.isRegularFile == true,
              let fileSize = values.fileSize, fileSize > 0, fileSize <= maximumArtifactBytes,
              let data = try? Data(contentsOf: cursor, options: [.mappedIfSafe]),
              data.count <= maximumArtifactBytes else {
            throw ExecutionTraceArtifactIntegrityError.missingOrOversizedArtifact
        }
        guard let persisted = try? JSONDecoder.revo.decode(ExecutionTrace.self, from: data),
              DifferentialExecution.sameRunContents(persisted, trace) else {
            throw ExecutionTraceArtifactIntegrityError.corruptArtifact
        }
        let digest = sha256(data)
        guard evidence.detail.contains("轨迹 SHA-256：\(digest)") else {
            throw ExecutionTraceArtifactIntegrityError.sourceEvidenceMismatch
        }
        return data
    }

    static func relativePath(experimentID: String, runID: String) -> String {
        "Analysis/ExecutionTraces/\(sha256(Data(experimentID.utf8)))/\(sha256(Data(runID.utf8))).json"
    }

    static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
