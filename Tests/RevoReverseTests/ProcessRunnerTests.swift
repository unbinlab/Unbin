import Darwin
import Foundation
import XCTest
@testable import RevoReverse

final class ProcessRunnerTests: XCTestCase {
    func testLargeBinaryOutputIsDrainedWithoutLoss() throws {
        let script = "import sys; sys.stdout.buffer.write(bytes(range(256))*1024); sys.stderr.buffer.write(b'z'*65536)"
        let result = try ProcessRunner.run("/usr/bin/python3", ["-c", script], timeout: 10)
        XCTAssertEqual(result.status, 0)
        XCTAssertEqual(result.stdoutData, Data((0..<262_144).map { UInt8($0 % 256) }))
        XCTAssertEqual(result.stderrData, Data(repeating: 122, count: 65_536))
    }
    func testTimeoutReturnsWhenEscapedDescendantKeepsPipeOpen() throws {
        let pidFile = FileManager.default.temporaryDirectory.appendingPathComponent("RevoEscaped-\(UUID().uuidString).pid")
        defer {
            if let text = try? String(contentsOf: pidFile, encoding: .utf8),
               let pid = Int32(text.trimmingCharacters(in: .whitespacesAndNewlines)) { _ = kill(pid, SIGKILL) }
            try? FileManager.default.removeItem(at: pidFile)
        }
        let script = """
        import os, sys, time
        pid = os.fork()
        if pid == 0:
            os.setsid()
            open(sys.argv[1], 'w').write(str(os.getpid()))
            time.sleep(3)
            os._exit(0)
        while not os.path.exists(sys.argv[1]): time.sleep(0.01)
        """
        let start = Date()
        XCTAssertThrowsError(try ProcessRunner.run("/usr/bin/python3", ["-c", script, pidFile.path], timeout: 0.3)) { error in
            XCTAssertEqual(error as? ProcessRunnerError, .timedOut(executable: "/usr/bin/python3"))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: pidFile.path))
        XCTAssertLessThan(Date().timeIntervalSince(start), 2)
    }
    func testOutputLimitsRejectFloodOnEitherStream() throws {
        for stream in ["stdout", "stderr"] {
            let script = "import sys; s=getattr(sys,sys.argv[1]); s.write('x'*131072); s.flush()"
            XCTAssertThrowsError(try ProcessRunner.run("/usr/bin/python3", ["-c", script, stream],
                timeout: 5, outputLimitPerStream: 4096)) { error in
                    XCTAssertEqual(error as? ProcessRunnerError, .outputLimitExceeded(executable: "/usr/bin/python3"))
                }
        }
        let valid = try ProcessRunner.run("/bin/echo", ["ok"], timeout: 5, outputLimitPerStream: 4096)
        XCTAssertEqual(valid.stdout.trimmingCharacters(in: .whitespacesAndNewlines), "ok")
    }

    func testOutputFloodFromDescendantAfterParentExitIsStopped() throws {
        let start = Date()
        XCTAssertThrowsError(try ProcessRunner.run("/bin/sh", ["-c", "/usr/bin/yes & exit 0"],
            timeout: 3, outputLimitPerStream: 4096)) { error in
                XCTAssertEqual(error as? ProcessRunnerError, .outputLimitExceeded(executable: "/bin/sh"))
            }
        XCTAssertLessThan(Date().timeIntervalSince(start), 2)
    }
    func testCancellationStopsRunningChildProcess() throws {
        let token = ProcessCancellationToken()
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.2) {
            token.cancel()
        }
        let startedAt = Date()

        XCTAssertThrowsError(try ProcessRunner.run("/bin/sleep", ["30"], timeout: 10,
                                                    cancellationToken: token)) { error in
            XCTAssertEqual(error as? ProcessRunnerError, .cancelled)
        }
        XCTAssertLessThan(Date().timeIntervalSince(startedAt), 3)
    }

    func testCancellationTerminatesSpawnedProcessGroup() throws {
        let token = ProcessCancellationToken()
        let pidFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoReverse-child-\(UUID().uuidString).pid")
        defer { try? FileManager.default.removeItem(at: pidFile) }

        DispatchQueue.global(qos: .utility).async {
            while !FileManager.default.fileExists(atPath: pidFile.path) && !token.isCancelled {
                Thread.sleep(forTimeInterval: 0.01)
            }
            guard FileManager.default.fileExists(atPath: pidFile.path) else { return }
            Thread.sleep(forTimeInterval: 0.1)
            token.cancel()
        }

        XCTAssertThrowsError(try ProcessRunner.run("/bin/sh",
            ["-c", "sleep 30 & echo $! > \(pidFile.path); wait"], timeout: 10,
            cancellationToken: token)) { error in
                XCTAssertEqual(error as? ProcessRunnerError, .cancelled)
            }

        let childPID = try XCTUnwrap(Int32(try String(contentsOf: pidFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)))
        let deadline = Date().addingTimeInterval(2)
        while Date() < deadline {
            if kill(childPID, 0) == -1 && errno == ESRCH { return }
            Thread.sleep(forTimeInterval: 0.02)
        }
        XCTFail("Child process \(childPID) survived process-group cancellation")
    }

    func testCoordinatorSIGKILLReapsMonitoredOwnedProcess() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_PROCESS_OWNER_CRASH"] == "1" else {
            throw XCTSkip("Set REVO_TEST_PROCESS_OWNER_CRASH=1 to run the self-compiled owner-death fixture.")
        }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoProcessOwnerCrash-\(UUID().uuidString)", isDirectory: true)
        let source = scratch.appendingPathComponent("fixture.c")
        let binary = scratch.appendingPathComponent("fixture")
        let readyURL = scratch.appendingPathComponent("coordinator-ready")
        let pidURL = scratch.appendingPathComponent("target.pid")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        try """
        #include <stdio.h>
        #include <unistd.h>
        int main(int argc, char **argv) {
          if (argc != 2) return 2;
          FILE *file = fopen(argv[1], "w");
          if (file == NULL) return 3;
          fprintf(file, "%d", getpid());
          fclose(file);
          sleep(30);
          return 0;
        }
        """.write(to: source, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0",
            source.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let coordinator = Process()
        coordinator.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        coordinator.arguments = ["-XCTest", "ProcessRunnerTests/testProcessOwnerCrashFixtureChild",
                                 Bundle(for: ProcessRunnerTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["UNBIN_PROCESS_OWNER_CRASH_BINARY"] = binary.path
        environment["UNBIN_PROCESS_OWNER_CRASH_READY"] = readyURL.path
        environment["UNBIN_PROCESS_OWNER_CRASH_PID"] = pidURL.path
        coordinator.environment = environment
        coordinator.standardOutput = FileHandle.nullDevice
        coordinator.standardError = FileHandle.nullDevice
        try coordinator.run()
        var targetPID: pid_t?
        defer {
            if coordinator.isRunning {
                _ = Darwin.kill(coordinator.processIdentifier, SIGKILL)
                coordinator.waitUntilExit()
            }
            if let targetPID, isLiveProcess(targetPID, commandContains: binary.path) {
                _ = Darwin.kill(targetPID, SIGKILL)
            }
        }

        let startupDeadline = Date().addingTimeInterval(30)
        while coordinator.isRunning && Date() < startupDeadline {
            if FileManager.default.fileExists(atPath: readyURL.path),
               FileManager.default.fileExists(atPath: pidURL.path),
               let targetText = try? String(contentsOf: pidURL, encoding: .utf8),
               let target = Int32(targetText),
               processGroupPIDs(target).count >= 2 {
                targetPID = try XCTUnwrap(Int32(String(contentsOf: pidURL, encoding: .utf8)))
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: readyURL.path),
            "The child coordinator did not reach the monitored process launch.")
        let target = try XCTUnwrap(targetPID, "The self-compiled target did not start.")
        XCTAssertTrue(isLiveProcess(target, commandContains: binary.path))
        let parent = try ProcessRunner.run("/bin/ps", ["-p", "\(target)", "-o", "ppid="], timeout: 5)
        XCTAssertEqual(Int32(parent.stdout.trimmingCharacters(in: .whitespacesAndNewlines)),
                       coordinator.processIdentifier,
                       "The exec-based guardian must preserve the target's direct coordinator parent.")
        XCTAssertGreaterThanOrEqual(processGroupPIDs(target).count, 2,
            "The monitored process group must include its owner watchdog.")

        XCTAssertEqual(Darwin.kill(coordinator.processIdentifier, SIGKILL), 0)
        coordinator.waitUntilExit()
        XCTAssertEqual(coordinator.terminationReason, .uncaughtSignal)
        XCTAssertEqual(coordinator.terminationStatus, SIGKILL)
        let cleanupDeadline = Date().addingTimeInterval(4)
        while Date() < cleanupDeadline, !processGroupPIDs(target).isEmpty {
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertFalse(isLiveProcess(target, commandContains: binary.path),
            "The monitored target survived owner SIGKILL.")
        XCTAssertTrue(processGroupPIDs(target).isEmpty,
            "The monitored process group retained a watchdog or target after owner SIGKILL.")
    }

    func testProcessOwnerCrashFixtureChild() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let binary = environment["UNBIN_PROCESS_OWNER_CRASH_BINARY"],
              let ready = environment["UNBIN_PROCESS_OWNER_CRASH_READY"],
              let pidPath = environment["UNBIN_PROCESS_OWNER_CRASH_PID"] else {
            throw XCTSkip("Child-only ProcessRunner owner-death fixture.")
        }
        try "ready".write(toFile: ready, atomically: true, encoding: .utf8)
        _ = try ProcessRunner.run(binary, [pidPath], timeout: 60, monitorOwnerDeath: true)
        XCTFail("The parent test must SIGKILL this coordinator while its target is running.")
    }

    private func processGroupPIDs(_ group: pid_t) -> [pid_t] {
        guard let result = try? ProcessRunner.run("/bin/ps", ["-A", "-o", "pid=", "-o", "pgid="], timeout: 5),
              result.status == 0 else { return [] }
        var pids: [pid_t] = []
        for line in result.stdout.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 2, Int32(fields[1]) == group,
                  let pid = Int32(fields[0]) else { continue }
            pids.append(pid)
        }
        return pids
    }

    private func isLiveProcess(_ pid: pid_t, commandContains expected: String) -> Bool {
        guard let result = try? ProcessRunner.run("/bin/ps", ["-p", "\(pid)", "-o", "command="], timeout: 2),
              result.status == 0 else { return false }
        return result.stdout.contains(expected)
    }
}
