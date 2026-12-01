import CryptoKit
import Darwin
import Foundation

struct FridaTraceConfiguration: Sendable {
    let python: URL
    let symbol: String
}

private final class FridaWorkerPhaseCapture: @unchecked Sendable {
    private let lock = NSLock()
    private var bytes = Data()

    func append(_ chunk: Data) {
        lock.lock()
        defer { lock.unlock() }
        bytes.append(chunk)
        if bytes.count > 32_768 { bytes = Data(bytes.suffix(32_768)) }
    }

    var summary: String {
        lock.lock()
        let snapshot = bytes
        lock.unlock()
        return String(decoding: snapshot, as: UTF8.self)
            .components(separatedBy: .newlines)
            .filter { $0.hasPrefix("REVO_FRIDA_PHASE ") }
            .suffix(12)
            .joined(separator: " → ")
    }
}

/// Local, explicitly authorized single-function observations. Not a sandbox or complete coverage.
enum FridaBlockTraceCollector {
    /// Frida's Darwin attach path may spend up to 10 seconds advancing a suspended
    /// spawn through dyld initialization. Keep a bounded outer allowance for Python,
    /// helper startup, instrumentation loading, and the target's 10-second trace wait.
    private static let workerTimeout: TimeInterval = 45

    private struct Request: Encodable {
        let binary: String
        let arguments: [String]
        let symbol: String
    }

    private struct Response: Decodable {
        let version: String
        let offsets: [String]
        let imageSize: UInt64
        let eventDelivery: String
        let overflow: Bool
        let untrackedBlocks: Int
        let rawArgumentX0: String
        let rawReturnX0: String
        let functionEntryOffset: String
    }

    static func collect(binary: URL, inputSequence: [String], symbol: String,
                        experimentID: String, conditionID: String, runID: String,
                        python: URL,
                        authorizedToExecute: Bool, imageUUID: String? = nil,
                        cancellationToken: ProcessCancellationToken? = nil) throws -> ExecutionTrace {
        guard authorizedToExecute else { throw TraceCollectionError.executionNotAuthorized }
        let worker = defaultWorker
        guard FileManager.default.isExecutableFile(atPath: python.path),
              FileManager.default.isReadableFile(atPath: worker.path),
              FileManager.default.isExecutableFile(atPath: binary.path),
              !symbol.isEmpty, symbol.utf8.count <= 512, !symbol.utf8.contains(0),
              inputSequence.count <= 32,
              inputSequence.allSatisfy({ $0.utf8.count <= 4096 && !$0.utf8.contains(0) }) else {
            throw TraceCollectionError.executionFailed("Frida 工具、可执行文件或采集参数无效。")
        }
        let before = try Data(contentsOf: binary, options: [.mappedIfSafe])
        let digest = SHA256.hash(data: before).map { String(format: "%02x", $0) }.joined()
        let architecture = try ProcessRunner.run("/usr/bin/lipo", ["-archs", binary.path], timeout: 10,
                                                 cancellationToken: cancellationToken)
        guard architecture.status == 0,
              architecture.stdout.split(whereSeparator: \.isWhitespace).contains("arm64") else {
            throw TraceCollectionError.executionFailed("Frida 采集目前仅支持 ARM64 Mach-O。")
        }
        let request = Request(binary: binary.standardizedFileURL.path, arguments: inputSequence, symbol: symbol)
        let requestJSON = String(decoding: try JSONEncoder().encode(request), as: UTF8.self)
        let fridaCacheRoot = try FridaCacheScope.create()
        defer { try? FileManager.default.removeItem(at: fridaCacheRoot) }
        let phaseCapture = FridaWorkerPhaseCapture()
        let result: ProcessResult
        do {
            result = try ProcessRunner.run(python.path, [worker.path, requestJSON], timeout: workerTimeout,
                environment: FridaCacheScope.workerEnvironment(ownerPID: getpid(), cacheRoot: fridaCacheRoot),
                cancellationToken: cancellationToken, outputLimitPerStream: 1_048_576,
                monitorOwnerDeath: true, outputObserver: { stream, data in
                    if stream == "stderr" { phaseCapture.append(data) }
                })
        } catch {
            let detail = phaseCapture.summary
            let reportedError: Error = detail.isEmpty ? error : TraceCollectionError.executionFailed(
                "Frida worker 未在 \(Int(workerTimeout)) 秒内完成或发生错误：\(error.localizedDescription)。最近阶段：\(detail)")
            try terminateScopedHelpersAfterWorkerExit(in: fridaCacheRoot, priorError: reportedError)
            throw reportedError
        }
        try terminateScopedHelpersAfterWorkerExit(in: fridaCacheRoot, priorError: nil)
        guard result.status == 0 else {
            throw TraceCollectionError.executionFailed(String(result.stderr.suffix(1000)))
        }
        let after = try Data(contentsOf: binary, options: [.mappedIfSafe])
        guard SHA256.hash(data: after) == SHA256.hash(data: before),
              let response = try? JSONDecoder().decode(Response.self, from: result.stdoutData),
              response.eventDelivery == "cmodule-inline-basic-block-coverage", !response.version.isEmpty,
              !response.overflow, response.untrackedBlocks == 0,
              response.rawArgumentX0.hasPrefix("0x"), UInt64(response.rawArgumentX0.dropFirst(2), radix: 16) != nil,
              response.rawReturnX0.hasPrefix("0x"), UInt64(response.rawReturnX0.dropFirst(2), radix: 16) != nil,
              response.functionEntryOffset.hasPrefix("0x"),
              let functionEntry = UInt64(response.functionEntryOffset.dropFirst(2), radix: 16),
              functionEntry < response.imageSize,
              !response.offsets.isEmpty, response.offsets.count <= 4096 else {
            throw TraceCollectionError.executionFailed("轨迹数据无效或二进制在采集期间发生改变。")
        }
        var events = Set<TraceEvent>()
        for offset in response.offsets {
            guard offset.hasPrefix("0x"), let number = UInt64(offset.dropFirst(2), radix: 16),
                  number < response.imageSize else {
                throw TraceCollectionError.executionFailed("轨迹包含无效的镜像相对地址。")
            }
            events.insert(TraceEvent(kind: .basicBlock, identifier: String(format: "0x%llx", number)))
        }
        events.insert(TraceEvent(kind: .state, identifier: "raw-x0-argument:\(symbol)", value: response.rawArgumentX0))
        events.insert(TraceEvent(kind: .state, identifier: "raw-x0-return:\(symbol)", value: response.rawReturnX0))
        events.insert(TraceEvent(kind: .function, identifier: String(format: "0x%llx", functionEntry)))
        return ExecutionTrace(runID: runID, experimentID: experimentID, conditionID: conditionID,
                              binarySHA256: digest, imageUUID: imageUUID, architecture: "arm64",
                              toolVersion: "Frida \(response.version) / Stalker CModule inline block coverage + raw x0 argument/return; symbol \(symbol); overflow false; untracked blocks 0",
                              inputSequence: inputSequence,
                              events: events.sorted { $0.stableKey < $1.stableKey }, timestamp: .now)
    }

    private static func terminateScopedHelpersAfterWorkerExit(in cacheRoot: URL,
                                                               priorError: Error?) throws {
        do {
            let remaining = try FridaCacheScope.terminateIsolatedHelpers(in: cacheRoot)
            guard remaining.isEmpty else {
                throw TraceCollectionError.executionFailed(
                    "Frida worker 退出后仍有隔离 helper 未结束：\(remaining)。")
            }
        } catch {
            if let priorError {
                throw TraceCollectionError.executionFailed(
                    "Frida worker 失败：\(priorError.localizedDescription)；隔离 helper 清理失败：\(error.localizedDescription)")
            }
            throw error
        }
    }

    static var defaultWorker: URL {
        RuntimeResourceLocator.resolveOrFallback(
            bundledRelativePath: "Frida/collect_blocks.py",
            sourceRelativePath: "adapters/frida/collect_blocks.py",
            requireReadable: true
        )
    }
}
