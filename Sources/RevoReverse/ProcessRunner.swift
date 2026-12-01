import Darwin
import Foundation

/// A cancellation flag that can safely be shared with a detached tool worker.
final class ProcessCancellationToken: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }
}

private final class DataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value = Data()
    private var exceeded = false
    private var stopped = false
    private var readError: Int32?
    func append(_ data: Data, limit: Int?) {
        lock.lock(); defer { lock.unlock() }
        if let limit {
            let remaining = max(0, limit - value.count)
            value.append(data.prefix(remaining))
            if data.count > remaining { exceeded = true }
        } else { value.append(data) }
    }
    func get() -> Data { lock.lock(); defer { lock.unlock() }; return value }
    var didExceed: Bool { lock.lock(); defer { lock.unlock() }; return exceeded }
    var shouldStop: Bool { lock.lock(); defer { lock.unlock() }; return stopped }
    var errorCode: Int32? { lock.lock(); defer { lock.unlock() }; return readError }
    func stop() { lock.lock(); stopped = true; lock.unlock() }
    func fail(_ code: Int32) { lock.lock(); readError = code; lock.unlock() }
}

struct ProcessResult {
    let status: Int32
    let stdoutData: Data
    let stderrData: Data
    var stdout: String { String(decoding: stdoutData, as: UTF8.self) }
    var stderr: String { String(decoding: stderrData, as: UTF8.self) }
}

enum ProcessRunnerError: LocalizedError, Equatable {
    case cancelled
    case timedOut(executable: String)
    case spawnFailed(executable: String, code: Int32)
    case outputLimitExceeded(executable: String)

    var errorDescription: String? {
        switch self {
        case .cancelled:
            return "工具任务已取消。"
        case .timedOut(let executable):
            return "工具超时：\(URL(fileURLWithPath: executable).lastPathComponent)"
        case .spawnFailed(let executable, let code):
            return "无法启动工具 \(URL(fileURLWithPath: executable).lastPathComponent)：\(String(cString: strerror(code)))"
        case .outputLimitExceeded(let executable):
            return "工具输出超过限制：\(URL(fileURLWithPath: executable).lastPathComponent)"
        }
    }
}

enum ProcessRunner {
    private static let pollInterval: TimeInterval = 0.05
    private static let terminationGrace: TimeInterval = 0.5
    private static let ownerWatchdogScript = """
    owner_pid=${UNBIN_PROCESS_OWNER_PID:?}
    group_id=$$
    target_pid=$$
    (
      trap '' TERM
      while /bin/kill -0 "$owner_pid" 2>/dev/null \
          && /bin/kill -0 "$target_pid" 2>/dev/null; do
        /bin/sleep 0.25
      done
      if /bin/kill -0 "$owner_pid" 2>/dev/null; then exit 0; fi
      /bin/kill -TERM -- "-$group_id" 2>/dev/null
      /bin/sleep 0.5
      /bin/kill -KILL -- "-$group_id" 2>/dev/null
    ) </dev/null >/dev/null 2>&1 &
    exec "$@"
    """

    /// Optionally starts an exec-based guardian that reaps this process group if the owner dies.
    /// Arguments are passed positionally to a fixed shell script; the target keeps the spawned PID.
    static func run(_ executable: String, _ arguments: [String], timeout: TimeInterval = 30,
                    environment: [String: String]? = nil,
                    stdinData: Data? = nil,
                    workingDirectory: String? = nil,
                    cancellationToken: ProcessCancellationToken? = nil,
                    outputLimitPerStream: Int? = nil,
                    monitorOwnerDeath: Bool = false,
                    outputObserver: (@Sendable (String, Data) -> Void)? = nil) throws -> ProcessResult {
        if cancellationToken?.isCancelled == true { throw ProcessRunnerError.cancelled }
        var stdoutPipe: [Int32] = [0, 0]
        var stderrPipe: [Int32] = [0, 0]
        var stdinPipe: [Int32] = [-1, -1]
        guard pipe(&stdoutPipe) == 0 else { throw posixError("创建 stdout 管道失败") }
        guard pipe(&stderrPipe) == 0 else {
            close(stdoutPipe[0]); close(stdoutPipe[1])
            throw posixError("创建 stderr 管道失败")
        }
        if stdinData != nil {
            guard pipe(&stdinPipe) == 0 else {
                close(stdoutPipe[0]); close(stdoutPipe[1])
                close(stderrPipe[0]); close(stderrPipe[1])
                throw posixError("创建 stdin 管道失败")
            }
        }
        defer {
            if stdoutPipe[0] >= 0 { close(stdoutPipe[0]) }
            if stdoutPipe[1] >= 0 { close(stdoutPipe[1]) }
            if stderrPipe[0] >= 0 { close(stderrPipe[0]) }
            if stderrPipe[1] >= 0 { close(stderrPipe[1]) }
            if stdinPipe[0] >= 0 { close(stdinPipe[0]) }
            if stdinPipe[1] >= 0 { close(stdinPipe[1]) }
        }
        for descriptor in [stdoutPipe[0], stderrPipe[0]] {
            let flags = fcntl(descriptor, F_GETFL)
            guard flags != -1, fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) != -1 else {
                throw posixError("配置非阻塞工具输出失败")
            }
        }

        var actions: posix_spawn_file_actions_t?
        let actionsInitStatus = posix_spawn_file_actions_init(&actions)
        guard actionsInitStatus == 0 else { throw posixError("初始化进程文件动作失败", code: actionsInitStatus) }
        defer { posix_spawn_file_actions_destroy(&actions) }
        var actionStatus = posix_spawn_file_actions_adddup2(&actions, stdoutPipe[1], STDOUT_FILENO)
        if actionStatus == 0 { actionStatus = posix_spawn_file_actions_adddup2(&actions, stderrPipe[1], STDERR_FILENO) }
        if actionStatus == 0 && stdinPipe[0] >= 0 {
            actionStatus = posix_spawn_file_actions_adddup2(&actions, stdinPipe[0], STDIN_FILENO)
        }
        if actionStatus == 0 { actionStatus = posix_spawn_file_actions_addclose(&actions, stdoutPipe[0]) }
        if actionStatus == 0 { actionStatus = posix_spawn_file_actions_addclose(&actions, stderrPipe[0]) }
        if actionStatus == 0 { actionStatus = posix_spawn_file_actions_addclose(&actions, stdoutPipe[1]) }
        if actionStatus == 0 { actionStatus = posix_spawn_file_actions_addclose(&actions, stderrPipe[1]) }
        if actionStatus == 0 && stdinPipe[0] >= 0 {
            actionStatus = posix_spawn_file_actions_addclose(&actions, stdinPipe[0])
        }
        if actionStatus == 0 && stdinPipe[1] >= 0 {
            actionStatus = posix_spawn_file_actions_addclose(&actions, stdinPipe[1])
        }
        if actionStatus == 0, let workingDirectory, !workingDirectory.isEmpty {
            actionStatus = workingDirectory.withCString { dirPtr in
                posix_spawn_file_actions_addchdir_np(&actions, dirPtr)
            }
        }
        guard actionStatus == 0 else { throw posixError("配置进程文件动作失败", code: actionStatus) }

        var attributes: posix_spawnattr_t?
        let attributesInitStatus = posix_spawnattr_init(&attributes)
        guard attributesInitStatus == 0 else { throw posixError("初始化进程属性失败", code: attributesInitStatus) }
        defer { posix_spawnattr_destroy(&attributes) }
        var attributeStatus = posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETPGROUP))
        if attributeStatus == 0 { attributeStatus = posix_spawnattr_setpgroup(&attributes, 0) }
        guard attributeStatus == 0 else { throw posixError("配置工具进程组失败", code: attributeStatus) }

        let spawnExecutable = monitorOwnerDeath ? "/bin/sh" : executable
        let spawnArguments = monitorOwnerDeath
            ? ["/bin/sh", "-c", ownerWatchdogScript, "unbin-process-runner", executable] + arguments
            : [executable] + arguments
        let argumentsStorage = try makeCStringArray(spawnArguments)
        defer { freeCStringArray(argumentsStorage) }
        var childEnvironment = ProcessInfo.processInfo.environment
        if let environment { childEnvironment.merge(environment) { _, new in new } }
        if monitorOwnerDeath { childEnvironment["UNBIN_PROCESS_OWNER_PID"] = String(getpid()) }
        let environmentStorage = try makeCStringArray(childEnvironment.keys.sorted().map { "\($0)=\(childEnvironment[$0] ?? "")" })
        defer { freeCStringArray(environmentStorage) }

        var processID: pid_t = 0
        let spawnStatus = spawnExecutable.withCString { executablePointer in
            argumentsStorage.withUnsafeBufferPointer { argumentBuffer in
                environmentStorage.withUnsafeBufferPointer { environmentBuffer in
                    posix_spawn(&processID, executablePointer, &actions, &attributes,
                                argumentBuffer.baseAddress, environmentBuffer.baseAddress)
                }
            }
        }
        guard spawnStatus == 0 else { throw ProcessRunnerError.spawnFailed(executable: executable, code: spawnStatus) }

        close(stdoutPipe[1]); stdoutPipe[1] = -1
        close(stderrPipe[1]); stderrPipe[1] = -1
        if stdinPipe[0] >= 0 {
            close(stdinPipe[0]); stdinPipe[0] = -1
        }
        if let stdinData, stdinPipe[1] >= 0 {
            let writeFD = stdinPipe[1]
            stdinPipe[1] = -1
            _ = fcntl(writeFD, F_SETNOSIGPIPE, 1)
            DispatchQueue.global(qos: .userInitiated).async {
                defer { close(writeFD) }
                stdinData.withUnsafeBytes { rawBuffer in
                    guard let base = rawBuffer.baseAddress else { return }
                    var offset = 0
                    while offset < rawBuffer.count {
                        let written = Darwin.write(writeFD, base.advanced(by: offset), rawBuffer.count - offset)
                        if written > 0 {
                            offset += written
                        } else if written == -1 && errno == EINTR {
                            continue
                        } else {
                            break
                        }
                    }
                }
            }
        }
        let stdoutFD = stdoutPipe[0]
        let stderrFD = stderrPipe[0]
        let stdoutDone = DispatchSemaphore(value: 0)
        let stderrDone = DispatchSemaphore(value: 0)
        let stdoutBox = DataBox()
        let stderrBox = DataBox()
        DispatchQueue.global(qos: .userInitiated).async {
            drain(stdoutFD, into: stdoutBox, limit: outputLimitPerStream, done: stdoutDone,
                  stream: "stdout", observer: outputObserver)
        }
        DispatchQueue.global(qos: .userInitiated).async {
            drain(stderrFD, into: stderrBox, limit: outputLimitPerStream, done: stderrDone,
                  stream: "stderr", observer: outputObserver)
        }

        let deadline = Date().addingTimeInterval(max(timeout, 0))
        var waitStatus: Int32 = 0
        var reaped = false
        while !reaped {
            if let code = stdoutBox.errorCode ?? stderrBox.errorCode {
                terminateProcessGroup(processID, waitStatus: &waitStatus, reaped: &reaped)
                stdoutBox.stop(); stderrBox.stop()
                stdoutDone.wait(); stderrDone.wait()
                throw posixError("读取工具输出失败", code: code)
            }
            if stdoutBox.didExceed || stderrBox.didExceed {
                terminateProcessGroup(processID, waitStatus: &waitStatus, reaped: &reaped)
                stdoutBox.stop(); stderrBox.stop()
                stdoutDone.wait(); stderrDone.wait()
                throw ProcessRunnerError.outputLimitExceeded(executable: executable)
            }
            if cancellationToken?.isCancelled == true {
                terminateProcessGroup(processID, waitStatus: &waitStatus, reaped: &reaped)
                stdoutBox.stop(); stderrBox.stop()
                stdoutDone.wait(); stderrDone.wait()
                throw ProcessRunnerError.cancelled
            }
            if Date() >= deadline {
                terminateProcessGroup(processID, waitStatus: &waitStatus, reaped: &reaped)
                stdoutBox.stop(); stderrBox.stop()
                stdoutDone.wait(); stderrDone.wait()
                throw ProcessRunnerError.timedOut(executable: executable)
            }
            let result = waitpid(processID, &waitStatus, WNOHANG)
            if result == processID {
                reaped = true
            } else if result == -1 && errno != EINTR {
                let code = errno
                terminateProcessGroup(processID, waitStatus: &waitStatus, reaped: &reaped)
                stdoutBox.stop(); stderrBox.stop()
                stdoutDone.wait(); stderrDone.wait()
                throw posixError("等待工具进程失败", code: code)
            } else {
                Thread.sleep(forTimeInterval: 0.01)
            }
        }

        var stdoutFinished = false
        var stderrFinished = false
        while !stdoutFinished || !stderrFinished {
            if !stdoutFinished { stdoutFinished = stdoutDone.wait(timeout: .now() + pollInterval) == .success }
            if !stderrFinished { stderrFinished = stderrDone.wait(timeout: .now() + pollInterval) == .success }
            let overflow = stdoutBox.didExceed || stderrBox.didExceed
            let cancelled = cancellationToken?.isCancelled == true
            let timedOut = Date() >= deadline
            if overflow || cancelled || timedOut {
                terminateProcessGroup(processID, waitStatus: &waitStatus, reaped: &reaped)
                stdoutBox.stop(); stderrBox.stop()
                if !stdoutFinished { stdoutDone.wait() }
                if !stderrFinished { stderrDone.wait() }
                if overflow { throw ProcessRunnerError.outputLimitExceeded(executable: executable) }
                if cancelled { throw ProcessRunnerError.cancelled }
                throw ProcessRunnerError.timedOut(executable: executable)
            }
        }
        if let error = stdoutBox.errorCode ?? stderrBox.errorCode {
            throw posixError("读取工具输出失败", code: error)
        }
        let exitStatus: Int32
        if (waitStatus & 0x7f) == 0 {
            exitStatus = (waitStatus >> 8) & 0xff
        } else {
            exitStatus = 128 + (waitStatus & 0x7f)
        }
        return ProcessResult(status: exitStatus, stdoutData: stdoutBox.get(), stderrData: stderrBox.get())
    }

    private static func drain(_ descriptor: Int32, into box: DataBox, limit: Int?, done: DispatchSemaphore,
                              stream: String, observer: (@Sendable (String, Data) -> Void)?) {
        defer { done.signal() }
        var buffer = [UInt8](repeating: 0, count: 65_536)
        while !box.shouldStop {
            let count = Darwin.read(descriptor, &buffer, buffer.count)
            if count > 0 {
                let chunk = Data(buffer.prefix(count))
                box.append(chunk, limit: limit)
                observer?(stream, chunk)
            }
            else if count == 0 { return }
            else if errno == EAGAIN || errno == EINTR { Thread.sleep(forTimeInterval: 0.005) }
            else { box.fail(errno); return }
        }
    }

    private static func terminateProcessGroup(_ processID: pid_t, waitStatus: inout Int32, reaped: inout Bool) {
        _ = kill(-processID, SIGTERM)
        let graceDeadline = Date().addingTimeInterval(terminationGrace)
        while Date() < graceDeadline {
            let result = waitpid(processID, &waitStatus, WNOHANG)
            if result == processID { reaped = true; break }
            if result == -1 && errno == ECHILD { reaped = true; break }
            Thread.sleep(forTimeInterval: pollInterval)
        }
        _ = kill(-processID, SIGKILL)
        if !reaped {
            while true {
                let result = waitpid(processID, &waitStatus, 0)
                if result == processID { reaped = true; break }
                if result == -1 && errno == EINTR { continue }
                if result == -1 && errno == ECHILD { reaped = true }
                break
            }
        }
    }

    private static func makeCStringArray(_ strings: [String]) throws -> [UnsafeMutablePointer<CChar>?] {
        var result: [UnsafeMutablePointer<CChar>?] = []
        result.reserveCapacity(strings.count + 1)
        for string in strings {
            guard let pointer = strdup(string) else {
                freeCStringArray(result)
                throw posixError("分配工具参数失败")
            }
            result.append(pointer)
        }
        result.append(nil)
        return result
    }

    private static func freeCStringArray(_ strings: [UnsafeMutablePointer<CChar>?]) {
        for pointer in strings { if let pointer { free(pointer) } }
    }

    private static func posixError(_ message: String, code: Int32 = errno) -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code),
                userInfo: [NSLocalizedDescriptionKey: "\(message)：\(String(cString: strerror(code)))"])
    }
}
