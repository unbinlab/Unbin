import CryptoKit
import Darwin
import Foundation

struct FridaNativeTraceMemoryValue: Codable, Equatable, Sendable {
    var variable: String
    var value: String
}

struct FridaNativeTraceInstruction: Codable, Equatable, Sendable {
    var sequence: Int
    var imageRelativeOffset: String
    var assembly: String
    var mnemonic: String
    var reads: [String: String]
    var writes: [String: String]
    var memoryReads: [FridaNativeTraceMemoryValue]
    var memoryWrites: [FridaNativeTraceMemoryValue]
}

struct FridaNativeTracePreflightInstruction: Codable, Equatable, Sendable {
    var mnemonic: String
    var offset: String
    var size: Int
    var text: String
}

struct FridaNativeTrace: Codable, Equatable, Sendable {
    var schemaVersion: Int
    var method: String
    var runID: String
    var experimentID: String
    var binarySHA256: String
    var imageUUID: String?
    var runtimeImageUUIDObserved: Bool? = nil
    var architecture: String
    var toolVersion: String
    var functionName: String
    var functionOffset: String
    var functionBytes: Int
    var imageSize: UInt64
    var rawArgumentX0: String
    var rawReturnX0: String
    var entryRegisters: [String: String]
    var preflight: [FridaNativeTracePreflightInstruction]
    var observations: [FridaNativeTraceInstruction]
    var translatedInstructionCount: Int
    var eventCount: Int

    var criterionEventID: String {
        observations.last(where: { $0.writes["reg:x0"] != nil }).map(eventID(for:)) ?? ""
    }

    func graph() throws -> NativeDynamicTraceGraph {
        try validateShape()
        let functionID = "native:\(functionOffset.lowercased())"

        // Seed only observed entry registers and first-read memory/register state.
        var initialValues = entryRegisters
        var latestWriter: [String: String] = [:]
        for observation in observations {
            for (variable, value) in observation.reads where latestWriter[variable] == nil {
                if let existing = initialValues[variable], existing != value,
                   variable.hasPrefix("memory:") {
                    throw NativeTraceError.memoryReadMismatch(variable)
                }
                initialValues[variable] = value
            }
            for variable in observation.writes.keys { latestWriter[variable] = eventID(for: observation) }
        }

        let entryID = "native-entry-\(Self.sha256(runID).prefix(20))"
        let entryEvent = DynamicTraceEvent(id: entryID, sequence: 0,
            imageRelativeOffset: functionOffset.lowercased(), functionID: functionID,
            reads: [], writes: initialValues.keys.sorted())
        var events = [entryEvent]
        events += observations.map { observation in
            DynamicTraceEvent(id: eventID(for: observation), sequence: observation.sequence,
                imageRelativeOffset: observation.imageRelativeOffset.lowercased(), functionID: functionID,
                reads: observation.reads.keys.sorted(), writes: observation.writes.keys.sorted())
        }

        var writer: [String: (id: String, value: String)] = [:]
        for (variable, value) in initialValues { writer[variable] = (entryID, value) }
        var edges: [DynamicDependencyEdge] = []
        for observation in observations {
            let targetID = eventID(for: observation)
            for (variable, readValue) in observation.reads {
                guard let source = writer[variable] else { continue }
                if variable.hasPrefix("memory:") && source.value != readValue {
                    throw NativeTraceError.memoryReadMismatch(variable)
                }
                edges.append(DynamicDependencyEdge(sourceEventID: source.id,
                    targetEventID: targetID, kind: .data, variable: variable))
            }
            for (variable, value) in observation.writes { writer[variable] = (targetID, value) }
        }
        let sequenceByID = Dictionary(uniqueKeysWithValues: events.map { ($0.id, $0.sequence) })
        edges.sort {
            let leftTarget = sequenceByID[$0.targetEventID] ?? 0
            let rightTarget = sequenceByID[$1.targetEventID] ?? 0
            if leftTarget != rightTarget { return leftTarget < rightTarget }
            let leftSource = sequenceByID[$0.sourceEventID] ?? 0
            let rightSource = sequenceByID[$1.sourceEventID] ?? 0
            if leftSource != rightSource { return leftSource < rightSource }
            if $0.kind != $1.kind { return $0.kind.rawValue < $1.kind.rawValue }
            return ($0.variable ?? "") < ($1.variable ?? "")
        }
        let criterion = criterionEventID
        guard !criterion.isEmpty else { throw NativeTraceError.missingReturnDefinition }
        _ = try DynamicSlicing.backward(events: events, edges: edges,
            criterionEventID: criterion, variable: "reg:x0")
        return NativeDynamicTraceGraph(events: events, edges: edges,
            criterionEventID: criterion, criterionVariable: "reg:x0")
    }

    func validateByReplay(events: [DynamicTraceEvent], edges: [DynamicDependencyEdge],
                          criterionEventID: String, variable: String?) throws {
        let rebuilt = try graph()
        guard rebuilt.events == events, rebuilt.edges == edges,
              rebuilt.criterionEventID == criterionEventID,
              rebuilt.criterionVariable == variable else {
            throw NativeTraceError.replayMismatch
        }
        _ = try DynamicSlicing.backward(events: events, edges: edges,
            criterionEventID: criterionEventID, variable: variable)
    }

    private func validateShape() throws {
        guard schemaVersion == 1,
              method == "Frida Stalker CModule / Capstone register-memory pre/post snapshots",
              architecture == "arm64", !runID.isEmpty, !experimentID.isEmpty,
              binarySHA256.count == 64, binarySHA256.allSatisfy(\.isHexDigit),
              !toolVersion.isEmpty,
              let functionOffsetValue = Self.offset(functionOffset), functionOffsetValue < imageSize,
              functionBytes >= 4, functionBytes <= 4096, functionBytes.isMultiple(of: 4),
              imageSize > 0,
              translatedInstructionCount == preflight.count,
              translatedInstructionCount == observations.count,
              eventCount == observations.count,
              (1...256).contains(observations.count),
              preflight.count <= 256,
              preflight.first?.offset.lowercased() == functionOffset.lowercased(),
              preflight.last?.mnemonic == "ret",
              observations.first?.imageRelativeOffset.lowercased() == functionOffset.lowercased(),
              observations.last?.mnemonic == "ret",
              Self.rawX0(rawArgumentX0) != nil, Self.rawX0(rawReturnX0) != nil,
              entryRegisters["reg:x0"] != nil else {
            throw NativeTraceError.invalidShape
        }
        var totalBytes = 0
        var previousOffset: UInt64?
        for (index, item) in preflight.enumerated() {
            guard item.size == 4, item.offset.lowercased() == observations[index].imageRelativeOffset.lowercased(),
                  item.text == observations[index].assembly,
                  item.mnemonic == observations[index].mnemonic,
                  !item.text.isEmpty,
                  (item.mnemonic == "ret" ? index == preflight.count - 1 : !Self.isControlFlow(item.mnemonic)),
                  let offset = Self.offset(item.offset), offset < imageSize,
                  previousOffset == nil || offset == previousOffset! + 4 else {
                throw NativeTraceError.invalidInstructionPath
            }
            totalBytes += item.size
            previousOffset = offset
            let observation = observations[index]
            guard observation.sequence == index + 1,
                  !observation.reads.keys.contains(where: { !Self.validVariable($0) }),
                  !observation.writes.keys.contains(where: { !Self.validVariable($0) }),
                  observation.reads.values.allSatisfy(Self.validValue),
                  observation.writes.values.allSatisfy(Self.validValue),
                  observation.memoryReads.allSatisfy({ observation.reads[$0.variable] == $0.value }),
                  observation.memoryWrites.allSatisfy({ observation.writes[$0.variable] == $0.value }) else {
                throw NativeTraceError.invalidObservation(index + 1)
            }
            if item.mnemonic == "ret", !observation.writes.isEmpty {
                throw NativeTraceError.invalidInstructionPath
            }
        }
        guard totalBytes == functionBytes,
              observations.last(where: { $0.writes["reg:x0"] != nil }) != nil else {
            throw NativeTraceError.missingReturnDefinition
        }
        for (variable, value) in entryRegisters {
            guard Self.validRegisterVariable(variable), Self.validValue(value) else {
                throw NativeTraceError.invalidEntryState
            }
        }
        for variable in observations.flatMap({ Array($0.reads.keys) + Array($0.writes.keys) })
            where variable.hasPrefix("memory:") {
            guard Self.memoryWidth(variable) != nil else { throw NativeTraceError.invalidMemoryLocation(variable) }
        }
    }

    private func eventID(for observation: FridaNativeTraceInstruction) -> String {
        "native-\(Self.sha256(runID).prefix(16))-\(observation.sequence)"
    }

    private static func isControlFlow(_ mnemonic: String) -> Bool {
        let value = mnemonic.lowercased()
        return value == "ret" || value == "br" || value == "blr" || value == "bl"
            || value.hasPrefix("b.") || value == "b" || value == "cbz" || value == "cbnz"
            || value == "tbz" || value == "tbnz" || value.hasPrefix("blraa") || value.hasPrefix("blrab")
    }

    private static func validVariable(_ value: String) -> Bool {
        validRegisterVariable(value) || (value.hasPrefix("memory:") && memoryWidth(value) != nil)
    }

    private static func validRegisterVariable(_ value: String) -> Bool {
        guard value.hasPrefix("reg:") else { return false }
        let register = String(value.dropFirst(4))
        if register == "sp" || register == "xzr" { return true }
        guard register.first == "x", let index = Int(register.dropFirst()) else { return false }
        return (0...30).contains(index)
    }

    private static func memoryWidth(_ variable: String) -> Int? {
        guard variable.hasPrefix("memory:"), let separator = variable.lastIndex(of: ":"),
              let width = Int(variable[variable.index(after: separator)...]), [1, 2, 4, 8].contains(width) else { return nil }
        let region = String(variable[variable.index("memory:".endIndex, offsetBy: 0)..<separator])
        if region.hasPrefix("stack:") {
            guard let value = Int(region.dropFirst("stack:".count)),
                  (-1_048_576...1_048_576).contains(value) else { return nil }
            return width
        }
        if region.hasPrefix("image:") {
            return offset(String(region.dropFirst("image:".count))) == nil ? nil : width
        }
        return nil
    }

    private static func validValue(_ value: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 128 else { return false }
        if value.hasPrefix("0x") { return UInt64(value.dropFirst(2), radix: 16) != nil }
        if value.hasPrefix("stack:") { return Int(value.dropFirst("stack:".count)) != nil }
        if value.hasPrefix("image:") { return offset(String(value.dropFirst("image:".count))) != nil }
        return false
    }

    private static func offset(_ value: String) -> UInt64? {
        guard value.hasPrefix("0x") else { return nil }
        return UInt64(value.dropFirst(2), radix: 16)
    }

    private static func rawX0(_ value: String) -> UInt64? {
        guard value.hasPrefix("0x") else { return nil }
        return UInt64(value.dropFirst(2), radix: 16)
    }

    private static func sha256(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

struct NativeDynamicTraceGraph: Equatable, Sendable {
    var events: [DynamicTraceEvent]
    var edges: [DynamicDependencyEdge]
    var criterionEventID: String
    var criterionVariable: String?
}

enum NativeTraceError: LocalizedError, Equatable {
    case executionNotAuthorized
    case invalidRequest
    case unsupportedBinary
    case invalidWorkerOutput
    case invalidShape
    case invalidInstructionPath
    case invalidObservation(Int)
    case invalidEntryState
    case invalidMemoryLocation(String)
    case memoryReadMismatch(String)
    case missingReturnDefinition
    case replayMismatch
    case binaryChanged
    case workerFailed(String)

    var errorDescription: String? {
        switch self {
        case .executionNotAuthorized: "运行目标前需要明确的逐次执行授权。"
        case .invalidRequest: "原生轨迹请求超出大小、输入或函数边界。"
        case .unsupportedBinary: "原生因果采集只支持 ARM64 macOS Mach-O，并要求可定位的目标函数与 main 入口。"
        case .invalidWorkerOutput: "Frida 原生轨迹输出缺失、越界或无法重放。"
        case .invalidShape: "原生轨迹缺少有效的运行身份、返回值或有界指令数据。"
        case .invalidInstructionPath: "原生轨迹不符合完整、连续且无分支的指令路径。"
        case .invalidObservation(let sequence): "原生轨迹第 \(sequence) 条指令的读写观察无效。"
        case .invalidEntryState: "原生轨迹入口寄存器快照包含不支持的数据。"
        case .invalidMemoryLocation(let variable): "原生轨迹包含无法归一化的内存位置：\(variable)"
        case .memoryReadMismatch(let variable): "实际内存读值与最近一次写入不一致：\(variable)"
        case .missingReturnDefinition: "原生轨迹没有记录返回值寄存器 x0 的实际定义。"
        case .replayMismatch: "原生依赖图无法从保存的寄存器和内存观察中重算。"
        case .binaryChanged: "Frida 采集期间目标二进制发生变化。"
        case .workerFailed(let message): message
        }
    }
}

enum FridaNativeTraceCollector {
    private struct Request: Encodable {
        var binary: String
        var arguments: [String]
        var function_offset: String
        var function_bytes: Int
    }

    private struct WorkerResponse: Decodable {
        var delivery: String
        var entryRegisters: [String: String]
        var eventCount: Int
        var flags: Int
        var functionBytes: Int
        var functionOffset: String
        var imageSize: UInt64
        var imageUUID: String?
        var observations: [FridaNativeTraceInstruction]
        var preflight: [FridaNativeTracePreflightInstruction]
        var rawArgumentX0: String
        var rawReturnX0: String
        var status: String
        var translatedInstructionCount: Int
        var fridaVersion: String
    }

    static func collect(binary: URL, arguments: [String], functionName: String,
                        functionOffset: String, functionBytes: Int,
                        experimentID: String, runID: String, binarySHA256: String,
                        imageUUID: String?, python: URL, authorizedToExecute: Bool,
                        cancellationToken: ProcessCancellationToken? = nil) throws -> FridaNativeTrace {
        guard authorizedToExecute else { throw NativeTraceError.executionNotAuthorized }
        let worker = defaultWorker
        guard !functionName.isEmpty, functionName.utf8.count <= 512,
              !experimentID.isEmpty, experimentID.utf8.count <= 128,
              !runID.isEmpty, runID.utf8.count <= 128,
              !arguments.contains(where: { $0.utf8.count > 4096 || $0.utf8.contains(0) }),
              arguments.count <= 32,
              functionOffset.hasPrefix("0x"), UInt64(functionOffset.dropFirst(2), radix: 16) != nil,
              (4...4096).contains(functionBytes), functionBytes.isMultiple(of: 4),
              binarySHA256.count == 64,
              FileManager.default.isExecutableFile(atPath: python.path),
              FileManager.default.isExecutableFile(atPath: binary.path),
              FileManager.default.isReadableFile(atPath: worker.path) else {
            throw NativeTraceError.invalidRequest
        }
        let before = try Data(contentsOf: binary, options: [.mappedIfSafe])
        let beforeHash = Self.sha256(before)
        guard beforeHash == binarySHA256 else { throw NativeTraceError.binaryChanged }
        let architecture = try ProcessRunner.run("/usr/bin/lipo", ["-archs", binary.path], timeout: 10,
            cancellationToken: cancellationToken)
        guard architecture.status == 0,
              architecture.stdout.split(whereSeparator: \.isWhitespace).contains("arm64") else {
            throw NativeTraceError.unsupportedBinary
        }
        let request = Request(binary: binary.standardizedFileURL.path, arguments: arguments,
            function_offset: functionOffset, function_bytes: functionBytes)
        let requestJSON = String(decoding: try JSONEncoder().encode(request), as: UTF8.self)
        let fridaCacheRoot = try FridaCacheScope.create()
        defer { try? FileManager.default.removeItem(at: fridaCacheRoot) }
        let result: ProcessResult
        do {
            result = try ProcessRunner.run(python.path, [worker.path, requestJSON], timeout: 30,
                environment: FridaCacheScope.workerEnvironment(ownerPID: getpid(), cacheRoot: fridaCacheRoot),
                cancellationToken: cancellationToken, outputLimitPerStream: 2 * 1024 * 1024,
                monitorOwnerDeath: true)
        } catch {
            try terminateScopedHelpersAfterWorkerExit(in: fridaCacheRoot, priorError: error)
            throw error
        }
        try terminateScopedHelpersAfterWorkerExit(in: fridaCacheRoot, priorError: nil)
        guard result.status == 0 else {
            throw NativeTraceError.workerFailed(String(result.stderr.suffix(1_500)))
        }
        let after = try Data(contentsOf: binary, options: [.mappedIfSafe])
        guard Self.sha256(after) == beforeHash else { throw NativeTraceError.binaryChanged }
        guard let response = try? JSONDecoder().decode(WorkerResponse.self, from: result.stdoutData) else {
            throw NativeTraceError.workerFailed("Frida JSON 输出无法解码。")
        }
        guard response.status == "ok", response.flags == 12,
              response.delivery == "frida-stalker-cmodule-capstone-register-memory-prepost",
              response.functionOffset.lowercased() == functionOffset.lowercased(),
              response.functionBytes <= functionBytes,
              response.imageUUID == nil || imageUUID == nil
                || Self.normalizedUUID(response.imageUUID) == Self.normalizedUUID(imageUUID),
              !response.fridaVersion.isEmpty else {
            throw NativeTraceError.workerFailed("Frida 轨迹字段与请求不一致：status=\(response.status), flags=\(response.flags), offset=\(response.functionOffset), bytes=\(response.functionBytes), imageUUID=\(response.imageUUID ?? "nil")。")
        }

        let trace = FridaNativeTrace(schemaVersion: 1,
            method: "Frida Stalker CModule / Capstone register-memory pre/post snapshots",
            runID: runID, experimentID: experimentID, binarySHA256: binarySHA256,
            imageUUID: response.imageUUID ?? imageUUID,
            runtimeImageUUIDObserved: response.imageUUID != nil,
            architecture: "arm64",
            toolVersion: "Frida \(response.fridaVersion) / Stalker CModule + Capstone",
            functionName: functionName, functionOffset: response.functionOffset,
            functionBytes: response.functionBytes, imageSize: response.imageSize,
            rawArgumentX0: response.rawArgumentX0, rawReturnX0: response.rawReturnX0,
            entryRegisters: response.entryRegisters, preflight: response.preflight,
            observations: response.observations,
            translatedInstructionCount: response.translatedInstructionCount,
            eventCount: response.eventCount)
        let graph = try trace.graph()
        try trace.validateByReplay(events: graph.events, edges: graph.edges,
            criterionEventID: graph.criterionEventID, variable: graph.criterionVariable)
        return trace
    }

    private static func terminateScopedHelpersAfterWorkerExit(in cacheRoot: URL,
                                                               priorError: Error?) throws {
        do {
            let remaining = try FridaCacheScope.terminateIsolatedHelpers(in: cacheRoot)
            guard remaining.isEmpty else {
                throw NativeTraceError.workerFailed("Frida worker 退出后仍有隔离 helper 未结束：\(remaining)。")
            }
        } catch {
            if let priorError {
                throw NativeTraceError.workerFailed(
                    "Frida worker 失败：\(priorError.localizedDescription)；隔离 helper 清理失败：\(error.localizedDescription)")
            }
            throw error
        }
    }

    static var defaultWorker: URL {
        RuntimeResourceLocator.resolveOrFallback(
            bundledRelativePath: "Frida/collect_native_dependencies.py",
            sourceRelativePath: "adapters/frida/collect_native_dependencies.py",
            requireReadable: true
        )
    }

    private static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func normalizedUUID(_ value: String?) -> String? {
        value?.replacingOccurrences(of: "-", with: "").lowercased()
    }
}
