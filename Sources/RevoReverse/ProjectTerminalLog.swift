import Foundation

/// Append-only operational telemetry, separate from SQLite evidence. Never generates
/// synthetic tool output or claims an uncompleted phase has finished.
enum ProjectTerminalLog {
    private static let lock = NSLock()
    private static let maximumBytes: UInt64 = 4 * 1_024 * 1_024

    static func url(for sourcePath: String) -> URL {
        URL(fileURLWithPath: sourcePath)
            .deletingLastPathComponent().appendingPathComponent("Analysis/terminal.log")
    }

    static func append(_ message: String, at destination: URL, timestamp: Date = .now) {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let prefix = formatter.string(from: timestamp)
        let clean = message.unicodeScalars.filter { scalar in
            !CharacterSet.controlCharacters.contains(scalar) || scalar == "\t"
        }.map(String.init).joined()
        guard !clean.isEmpty else { return }
        // Log a bounded physical line per record. Raw process chunks are split by
        // LiveProcessOutputSink before reaching this function.
        let line = "[\(prefix)] \(String(clean.prefix(3_000)))\n"
        lock.lock()
        defer { lock.unlock() }
        do {
            try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            let directory = destination.deletingLastPathComponent()
            let directoryValues = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            guard directoryValues.isDirectory == true, directoryValues.isSymbolicLink != true else { return }
            if !FileManager.default.fileExists(atPath: destination.path) {
                guard FileManager.default.createFile(atPath: destination.path, contents: nil,
                                                      attributes: [.posixPermissions: 0o600]) else { return }
            }
            let values = try destination.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true else { return }
            let file = try FileHandle(forWritingTo: destination)
            defer { try? file.close() }
            let size = try file.seekToEnd()
            if size > maximumBytes {
                // This file is non-authoritative telemetry; rotate it rather than exhaust disk.
                try file.truncate(atOffset: 0)
                try file.seek(toOffset: 0)
            }
            try file.write(contentsOf: Data(line.utf8))
        } catch {
            // Telemetry must never make a research operation fail.
        }
    }

    /// Bounded incremental display, refreshing independently of project SQLite writes.
    static func tail(_ destination: URL, maximumBytes: UInt64 = 65_536) -> String {
        guard let values = try? destination.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
              values.isRegularFile == true, values.isSymbolicLink != true,
              let file = try? FileHandle(forReadingFrom: destination) else { return "" }
        defer { try? file.close() }
        do {
            let end = try file.seekToEnd()
            let beginning = end > maximumBytes ? end - maximumBytes : 0
            try file.seek(toOffset: beginning)
            let bytes = try file.readToEnd() ?? Data()
            var text = String(decoding: bytes, as: UTF8.self)
            if beginning > 0, let index = text.firstIndex(of: "\n") {
                text.removeSubrange(...index)
            }
            return text
        } catch {
            return ""
        }
    }

    static func phaseProgress(_ project: StudyProject) -> (completed: Int, total: Int) {
        let done = project.completedStages
        var stages = [
            done.contains(where: { $0.hasPrefix("Skill：ipa") || $0.hasPrefix("Skill：file")
                || $0.hasPrefix("Skill：macho") || $0.hasPrefix("Skill：binary-intake") })
                || project.facts != nil,
            done.contains("执行环境评估"),
            done.contains("Ghidra 反编译"),
            done.contains("函数优先级"),
            done.contains("静态调用图")
        ]
        let aiCompleted = done.contains("AI 语义恢复")
            || done.contains("AI 语义回退（机器模式）")
            || done.contains("AI 语义跳过（未授权）")
        if aiCompleted || project.stage.contains("AI 语义") {
            stages.append(aiCompleted)
        }
        let sourceCompleted = done.contains("候选源码工程")
        if sourceCompleted || project.stage.contains("候选源码") {
            stages.append(sourceCompleted)
        }
        let behaviorCompleted = done.contains("有界行为校验")
        if behaviorCompleted || project.stage.contains("有界行为") {
            stages.append(behaviorCompleted)
        }
        return (stages.filter { $0 }.count, stages.count)
    }

    static func phaseName(_ name: String) -> String {
        switch name {
        case "检查文件结构": "Inspect archive"
        case "准备分析": "Ready"
        case "评估执行条件": "Check toolchain"
        case "正在恢复函数伪代码": "Ghidra decompilation"
        case "正在排序待检查函数": "Rank recovered functions"
        case "正在分析优先函数": "Model inference"
        case "等待远程分析授权": "Awaiting authorization"
        case "静态检查完成": "Static analysis completed"
        case "研究记录保存失败": "Database write failed"
        default: "Task stage updated"
        }
    }

    static func stateName(_ state: TaskState) -> String {
        switch state {
        case .queued: "QUEUED"
        case .running: "RUNNING"
        case .paused: "PAUSED"
        case .completed: "COMPLETED"
        case .failed: "FAILED"
        case .cancelled: "CANCELLED"
        }
    }
}

/// Converts actual stdout and stderr bytes from ProcessRunner into timestamped
/// English terminal lines. Does not synthesize tool activity.
final class LiveProcessOutputSink: @unchecked Sendable {
    private let destination: URL
    private let tool: String
    private let lock = NSLock()
    private var buffers: [String: String] = [:]

    init(destination: URL, tool: String) {
        self.destination = destination
        self.tool = tool
    }

    func ingest(stream: String, bytes: Data) {
        lock.lock()
        defer { lock.unlock() }
        var text = (buffers[stream] ?? "") + String(decoding: bytes, as: UTF8.self)
        while let end = text.firstIndex(of: "\n") {
            let line = String(text[..<end]).trimmingCharacters(in: .newlines)
            emit(stream: stream, line: line)
            text = String(text[text.index(after: end)...])
        }
        if text.utf8.count > 4_096 {
            emit(stream: stream, line: String(text.prefix(3_000)))
            text = ""
        }
        buffers[stream] = text
    }

    func finish() {
        lock.lock()
        defer { lock.unlock() }
        for (stream, text) in buffers where !text.isEmpty { emit(stream: stream, line: text) }
        buffers.removeAll()
    }

    private func emit(stream: String, line: String) {
        guard !line.isEmpty else { return }
        ProjectTerminalLog.append("\(tool) \(stream): \(line)", at: destination)
    }
}
