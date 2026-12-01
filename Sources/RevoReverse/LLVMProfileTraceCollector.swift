import Foundation
import CryptoKit

enum TraceCollectionError: LocalizedError, Equatable {
    case executionNotAuthorized
    case toolUnavailable(String)
    case executionFailed(String)
    case profileMissing
    case profileTooLarge(Int64)
    case invalidCoverageOutput

    var errorDescription: String? {
        switch self {
        case .executionNotAuthorized: "运行二进制需要本次任务的明确执行授权。"
        case .toolUnavailable(let name): "Xcode 工具链中找不到 \(name)。"
        case .executionFailed(let detail): "受控运行失败：\(detail)"
        case .profileMissing: "目标进程未生成 LLVM profile 文件。"
        case .profileTooLarge(let bytes): "LLVM profile 文件超过 64 MiB 上限（当前 \(bytes) 字节）。"
        case .invalidCoverageOutput: "llvm-cov 未返回可识别的结构化覆盖数据。"
        }
    }
}

/// Runs only when the caller passes explicit authorization, then derives function and coverage-region events
/// from LLVM's compiler-inserted profile instrumentation. It does not sandbox arbitrary programs.
enum LLVMProfileTraceCollector {
    static func collect(binary: URL, inputSequence: [String], experimentID: String, conditionID: String,
                        runID: String = UUID().uuidString, outputDirectory: URL,
                        authorizedToExecute: Bool, imageUUID: String? = nil,
                        cancellationToken: ProcessCancellationToken? = nil) throws -> ExecutionTrace {
        guard authorizedToExecute else { throw TraceCollectionError.executionNotAuthorized }
        guard FileManager.default.isExecutableFile(atPath: binary.path) else {
            throw TraceCollectionError.executionFailed("输入文件不是可执行文件")
        }
        try FileManager.default.createDirectory(at: outputDirectory, withIntermediateDirectories: true)
        let profile = outputDirectory.appendingPathComponent("\(safe(runID)).profraw")
        let merged = outputDirectory.appendingPathComponent("\(safe(runID)).profdata")
        let profDataTool = try locate("llvm-profdata")
        let covTool = try locate("llvm-cov")
        let executable = try ProcessRunner.run(binary.path, inputSequence, timeout: 15,
                                               environment: ["LLVM_PROFILE_FILE": profile.path],
                                               cancellationToken: cancellationToken, monitorOwnerDeath: true)
        guard executable.status == 0 else {
            throw TraceCollectionError.executionFailed(String(executable.stderr.suffix(1000)))
        }
        guard FileManager.default.fileExists(atPath: profile.path) else { throw TraceCollectionError.profileMissing }
        try requireBoundedProfile(profile)
        let merge = try ProcessRunner.run(profDataTool.path,
                                         ["merge", "-sparse", "-o", merged.path, profile.path], timeout: 20,
                                         cancellationToken: cancellationToken)
        guard merge.status == 0 else { throw TraceCollectionError.executionFailed(String(merge.stderr.suffix(1000))) }
        try requireBoundedProfile(merged)
        let coverage = try ProcessRunner.run(covTool.path,
                                             ["export", binary.path, "-instr-profile=\(merged.path)", "-format=text"],
                                             timeout: 20, cancellationToken: cancellationToken)
        guard coverage.status == 0,
              let root = try JSONSerialization.jsonObject(with: coverage.stdoutData) as? [String: Any],
              let data = root["data"] as? [[String: Any]], let first = data.first,
              let functions = first["functions"] as? [[String: Any]] else {
            throw TraceCollectionError.invalidCoverageOutput
        }

        var events = Set<TraceEvent>()
        for function in functions {
            guard let name = function["name"] as? String else { continue }
            let count = integer(function["count"])
            guard count > 0 else { continue }
            events.insert(TraceEvent(kind: .function, identifier: name))
            let filenames = function["filenames"] as? [String] ?? []
            let regions = function["regions"] as? [[Any]] ?? []
            for region in regions where region.count >= 8 {
                guard let startLine = integerOrNil(region[0]), let startColumn = integerOrNil(region[1]),
                      let endLine = integerOrNil(region[2]), let endColumn = integerOrNil(region[3]),
                      let fileIndex = integerOrNil(region[5]),
                      fileIndex >= 0, fileIndex < filenames.count else { continue }
                let executions = integer(region[4])
                let kind = integer(region[7])
                guard executions > 0, kind == 0 else { continue }
                let identifier = "\(URL(fileURLWithPath: filenames[fileIndex]).lastPathComponent):\(startLine):\(startColumn)-\(endLine):\(endColumn)"
                events.insert(TraceEvent(kind: .coverageRegion, identifier: identifier, value: name))
            }
        }

        let targetData = try Data(contentsOf: binary, options: [.mappedIfSafe])
        let digest = SHA256.hash(data: targetData).map { String(format: "%02x", $0) }.joined()
        let architecture = try architectureOf(binary)
        let versionResult = try ProcessRunner.run(profDataTool.path, ["--version"], timeout: 10)
        let version = versionResult.stdout.split(whereSeparator: \.isNewline).first.map(String.init) ?? "llvm-profdata"
        return ExecutionTrace(runID: runID, experimentID: experimentID, conditionID: conditionID,
                              binarySHA256: digest, imageUUID: imageUUID, architecture: architecture,
                              toolVersion: version, inputSequence: inputSequence,
                              events: events.sorted { $0.stableKey < $1.stableKey }, timestamp: .now)
    }

    private static func locate(_ name: String) throws -> URL {
        let result = try ProcessRunner.run("/usr/bin/xcrun", ["--find", name], timeout: 10)
        let path = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard result.status == 0, !path.isEmpty, FileManager.default.isExecutableFile(atPath: path) else {
            throw TraceCollectionError.toolUnavailable(name)
        }
        return URL(fileURLWithPath: path)
    }

    private static func architectureOf(_ binary: URL) throws -> String {
        let result = try ProcessRunner.run("/usr/bin/lipo", ["-archs", binary.path], timeout: 10)
        guard result.status == 0 else { return "unknown" }
        return result.stdout.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? "unknown"
    }

    private static func safe(_ value: String) -> String {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
        let cleaned = value.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" }
        return String(cleaned.prefix(80))
    }

    private static func requireBoundedProfile(_ file: URL) throws {
        let values = try FileManager.default.attributesOfItem(atPath: file.path)
        let bytes = (values[.size] as? NSNumber)?.int64Value ?? 0
        guard bytes <= 64 * 1_024 * 1_024 else { throw TraceCollectionError.profileTooLarge(bytes) }
    }

    private static func integer(_ value: Any?) -> Int {
        integerOrNil(value) ?? 0
    }

    private static func integerOrNil(_ value: Any?) -> Int? {
        if let number = value as? NSNumber { return number.intValue }
        if let value = value as? Int { return value }
        return nil
    }
}
