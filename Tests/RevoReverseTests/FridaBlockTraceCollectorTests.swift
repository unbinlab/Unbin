import XCTest
import Darwin
@testable import RevoReverse

final class FridaBlockTraceCollectorTests: XCTestCase {
    func testAuthorizationIsCheckedBeforeToolOrTargetAccess() throws {
        let missing = URL(fileURLWithPath: "/nonexistent/unbin-target")
        XCTAssertThrowsError(try FridaBlockTraceCollector.collect(binary: missing, inputSequence: [],
            symbol: "study_target", experimentID: "e", conditionID: "c", runID: "r", python: missing,
            authorizedToExecute: false)) {
            XCTAssertEqual($0 as? TraceCollectionError, .executionNotAuthorized)
        }
    }

    func testRealAuthorizedFixtureBlockDifferences() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_FRIDA=1 only after explicit authorization for the owned fixture.")
        }
        let python = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
        guard FileManager.default.isExecutableFile(atPath: python.path) else { throw XCTSkip("Frida environment missing") }
        let sharedFridaCache = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".cache/frida", isDirectory: true)
        let sharedEntriesBefore = Set(((try? FileManager.default.contentsOfDirectory(atPath: sharedFridaCache.path)) ?? [])
            .filter { $0.hasPrefix("frida-") })
        defer {
            let sharedEntriesAfter = Set(((try? FileManager.default.contentsOfDirectory(atPath: sharedFridaCache.path)) ?? [])
                .filter { $0.hasPrefix("frida-") })
            XCTAssertEqual(sharedEntriesAfter, sharedEntriesBefore,
                "Revo's Frida worker must not accumulate assets in the user's global cache.")
        }
        let source = Bundle.module.url(forResource: "FridaBlockFixture", withExtension: "c", subdirectory: "Fixtures")!
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinFrida-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let binary = directory.appendingPathComponent("fixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", source.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let sign = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(sign.status, 0, sign.stderr)
        func run(_ value: String, _ condition: String, _ id: String) throws -> ExecutionTrace {
            try FridaBlockTraceCollector.collect(binary: binary, inputSequence: [value], symbol: "study_target",
                experimentID: "frida-fixture", conditionID: condition, runID: id, python: python,
                authorizedToExecute: true)
        }
        let base = try [run("0", "base", "b1"), run("0", "base", "b2")]
        let changed = try [run("7", "changed", "c1"), run("7", "changed", "c2")]
        let difference = try DifferentialExecution.compare(baseline: base, variant: changed)
        XCTAssertFalse(difference.addedBasicBlocks.isEmpty)
        XCTAssertFalse(difference.removedBasicBlocks.isEmpty)
        XCTAssertTrue(difference.unstableEventKeys.isEmpty)
        XCTAssertTrue(base[0].toolVersion.contains("CModule inline block coverage + raw x0 argument/return"))
        XCTAssertEqual(base[0].events.first { $0.identifier == "raw-x0-argument:study_target" }?.value, "0x0")
        XCTAssertEqual(changed[0].events.first { $0.identifier == "raw-x0-argument:study_target" }?.value, "0x7")
        let baseReturn = try XCTUnwrap(base[0].events.first { $0.identifier == "raw-x0-return:study_target" }?.value)
        let changedReturn = try XCTUnwrap(changed[0].events.first { $0.identifier == "raw-x0-return:study_target" }?.value)
        XCTAssertEqual(baseReturn, "0xffffffff", "An int return of -1 is recorded as raw ARM64 x0, without signed semantic coercion")
        XCTAssertEqual(changedReturn, "0x11")
        XCTAssertTrue(difference.changedStateKeys.contains("raw-x0-return:study_target"))
        let straightLine = try FridaBlockTraceCollector.collect(binary: binary, inputSequence: ["0"],
            symbol: "straight_target", experimentID: "frida-linear", conditionID: "linear", runID: "linear",
            python: python, authorizedToExecute: true)
        XCTAssertEqual(straightLine.events.filter { $0.kind == .basicBlock }.count, 1,
                       "A single straight-line basic block must produce one entry offset, not per-instruction offsets")
        XCTAssertThrowsError(try FridaBlockTraceCollector.collect(binary: binary, inputSequence: [],
            symbol: "missing_export", experimentID: "e", conditionID: "c", runID: "r", python: python,
            authorizedToExecute: true))
        let pidFile = directory.appendingPathComponent("running.pid")
        let token = ProcessCancellationToken()
        let pending = Task.detached {
            try FridaBlockTraceCollector.collect(binary: binary, inputSequence: ["99", pidFile.path],
                symbol: "study_target", experimentID: "e", conditionID: "c", runID: "cancel",
                python: python, authorizedToExecute: true, cancellationToken: token)
        }
        for _ in 0..<100 {
            if FileManager.default.fileExists(atPath: pidFile.path) { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        let text = try String(contentsOf: pidFile, encoding: .utf8)
        let pid = try XCTUnwrap(Int32(text))
        token.cancel()
        do { _ = try await pending.value; XCTFail("Cancelled collection succeeded") }
        catch { XCTAssertEqual(error as? ProcessRunnerError, .cancelled) }
        for _ in 0..<50 {
            if Darwin.kill(pid, 0) != 0 { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertNotEqual(Darwin.kill(pid, 0), 0, "Cancelled fixture process is still alive")
    }

    func testOwnedTargetExitsAfterFridaWorkerIsKilled() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to run the owned Frida fixture.")
        }
        let python = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
        guard FileManager.default.isExecutableFile(atPath: python.path) else { throw XCTSkip("Frida environment missing") }
        let source = Bundle.module.url(forResource: "FridaBlockFixture", withExtension: "c", subdirectory: "Fixtures")!
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinFridaKill-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let binary = directory.appendingPathComponent("fixture")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", source.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let sign = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(sign.status, 0, sign.stderr)
        let pidFile = directory.appendingPathComponent("running.pid")
        let request: [String: Any] = ["binary": binary.path, "arguments": ["99", pidFile.path], "symbol": "study_target"]
        let encoded = String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
        let worker = Process()
        worker.executableURL = python
        worker.arguments = [FridaBlockTraceCollector.defaultWorker.path, encoded]
        worker.standardOutput = FileHandle.nullDevice
        worker.standardError = FileHandle.nullDevice
        try worker.run()
        defer {
            if worker.isRunning { Darwin.kill(worker.processIdentifier, SIGKILL) }
            worker.waitUntilExit()
        }
        for _ in 0..<160 {
            if FileManager.default.fileExists(atPath: pidFile.path) { break }
            if !worker.isRunning { XCTFail("Worker exited before the fixture started"); return }
            try await Task.sleep(for: .milliseconds(50))
        }
        let pid = try XCTUnwrap(Int32(String(contentsOf: pidFile, encoding: .utf8)))
        defer {
            // Cleanup only a still-running process whose command names this test's private executable.
            if Darwin.kill(pid, 0) == 0,
               let info = try? ProcessRunner.run("/bin/ps", ["-p", "\(pid)", "-o", "command="], timeout: 2),
               info.stdout.hasPrefix(binary.path + " ") {
                Darwin.kill(pid, SIGKILL)
            }
        }
        XCTAssertEqual(Darwin.kill(worker.processIdentifier, SIGKILL), 0)
        worker.waitUntilExit()
        for _ in 0..<100 {
            if Darwin.kill(pid, 0) != 0 { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertNotEqual(Darwin.kill(pid, 0), 0, "Owned target survived worker SIGKILL")
    }

    func testSIGKILLDuringBlockCollectionReapsWorkerAndTarget() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to run the owned Frida fixture.")
        }
        let python = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
        guard FileManager.default.isExecutableFile(atPath: python.path) else {
            throw XCTSkip("Frida environment missing")
        }
        let source = Bundle.module.url(forResource: "FridaBlockFixture", withExtension: "c", subdirectory: "Fixtures")!
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinFridaCoordinatorCrash-\(UUID().uuidString)", isDirectory: true)
        let binary = scratch.appendingPathComponent("fixture")
        let readyURL = scratch.appendingPathComponent("coordinator-ready")
        let pidURL = scratch.appendingPathComponent("running.pid")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0",
            source.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let sign = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(sign.status, 0, sign.stderr)

        let xctest = try ProcessRunner.run("/usr/bin/xcrun", ["--find", "xctest"])
        XCTAssertEqual(xctest.status, 0, xctest.stderr)
        let coordinator = Process()
        coordinator.executableURL = URL(fileURLWithPath: xctest.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        coordinator.arguments = ["-XCTest", "FridaBlockTraceCollectorTests/testBlockCollectionCoordinatorCrashFixtureChild",
                                 Bundle(for: FridaBlockTraceCollectorTests.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment["UNBIN_BLOCK_CRASH_BINARY"] = binary.path
        environment["UNBIN_BLOCK_CRASH_READY"] = readyURL.path
        environment["UNBIN_BLOCK_CRASH_PID_FILE"] = pidURL.path
        coordinator.environment = environment
        coordinator.standardOutput = FileHandle.nullDevice
        coordinator.standardError = FileHandle.nullDevice
        try coordinator.run()
        var targetPID: pid_t?
        var workerPID: pid_t?
        defer {
            if coordinator.isRunning {
                _ = Darwin.kill(coordinator.processIdentifier, SIGKILL)
                coordinator.waitUntilExit()
            }
            if let targetPID, isLiveProcess(targetPID, commandContains: binary.path) {
                _ = Darwin.kill(targetPID, SIGKILL)
            }
            if let workerPID, isLiveProcess(workerPID, commandContains: "collect_blocks.py") {
                _ = Darwin.kill(workerPID, SIGKILL)
            }
        }

        let deadline = Date().addingTimeInterval(30)
        while coordinator.isRunning && Date() < deadline {
            if FileManager.default.fileExists(atPath: readyURL.path),
               FileManager.default.fileExists(atPath: pidURL.path),
               let worker = fridaWorkerPID(parent: coordinator.processIdentifier) {
                workerPID = worker
                targetPID = try XCTUnwrap(Int32(String(contentsOf: pidURL, encoding: .utf8)))
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: readyURL.path),
            "The child coordinator did not reach Frida collection.")
        let target = try XCTUnwrap(targetPID, "The Frida target did not start.")
        let worker = try XCTUnwrap(workerPID, "The coordinator's Frida worker was not found.")
        XCTAssertTrue(isLiveProcess(target, commandContains: binary.path))
        XCTAssertTrue(isLiveProcess(worker, commandContains: "collect_blocks.py"))

        XCTAssertEqual(Darwin.kill(coordinator.processIdentifier, SIGKILL), 0)
        coordinator.waitUntilExit()
        XCTAssertEqual(coordinator.terminationReason, .uncaughtSignal)
        XCTAssertEqual(coordinator.terminationStatus, SIGKILL)
        let cleanupDeadline = Date().addingTimeInterval(8)
        while Date() < cleanupDeadline,
              isLiveProcess(target, commandContains: binary.path)
                || isLiveProcess(worker, commandContains: "collect_blocks.py") {
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertFalse(isLiveProcess(target, commandContains: binary.path),
            "The Frida target survived coordinator SIGKILL.")
        XCTAssertFalse(isLiveProcess(worker, commandContains: "collect_blocks.py"),
            "The Frida block worker survived coordinator SIGKILL.")
    }

    @MainActor
    func testBlockCollectionCoordinatorCrashFixtureChild() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let binary = environment["UNBIN_BLOCK_CRASH_BINARY"],
              let ready = environment["UNBIN_BLOCK_CRASH_READY"],
              let pidPath = environment["UNBIN_BLOCK_CRASH_PID_FILE"] else {
            throw XCTSkip("Child-only Frida block coordinator SIGKILL fixture.")
        }
        try "ready".write(toFile: ready, atomically: true, encoding: .utf8)
        _ = try FridaBlockTraceCollector.collect(binary: URL(fileURLWithPath: binary),
            inputSequence: ["99", pidPath], symbol: "study_target", experimentID: "block-crash",
            conditionID: "waiting", runID: "block-crash", python: URL(fileURLWithPath:
                FileManager.default.homeDirectoryForCurrentUser
                    .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python").path),
            authorizedToExecute: true)
        XCTFail("The parent test must SIGKILL this coordinator while the target is waiting.")
    }

    func testUniqueBlockOverflowFailsClosed() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to execute the generated owned fixture.")
        }
        let python = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
        guard FileManager.default.isExecutableFile(atPath: python.path) else { throw XCTSkip("Frida environment missing") }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinFridaOverflow-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let source = directory.appendingPathComponent("overflow.c")
        let binary = directory.appendingPathComponent("overflow")
        let cases = (0...4_200).map { "case \($0): return \($0);" }.joined(separator: "\n")
        let text = """
        #include <unistd.h>
        __attribute__((noinline,used)) int dispatch(int x) { switch (x) { \(cases) default: return -1; } }
        __attribute__((noinline,used)) int study_target(int x) {
          int total = 0;
          for (int i = 0; i <= 4200; i++) total += dispatch(i);
          return total + x;
        }
        int main(int argc, char **argv) { int value = study_target(argc); sleep(1); return value == 0; }
        """
        try text.write(to: source, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", source.path, "-o", binary.path], timeout: 45)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let sign = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(sign.status, 0, sign.stderr)
        XCTAssertThrowsError(try FridaBlockTraceCollector.collect(binary: binary, inputSequence: [],
            symbol: "study_target", experimentID: "overflow", conditionID: "many-blocks", runID: "overflow",
            python: python, authorizedToExecute: true)) { error in
            XCTAssertTrue(error.localizedDescription.contains("overflowed"), error.localizedDescription)
        }
    }

    func testExclusiveMemoryBlockFailsClosed() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_FRIDA"] == "1" else {
            throw XCTSkip("Explicit authorization is required to execute the owned ARM64 fixture.")
        }
        let python = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/unbin/Toolchains/frida-17.26.2/bin/python")
        guard FileManager.default.isExecutableFile(atPath: python.path) else { throw XCTSkip("Frida environment missing") }
        let source = Bundle.module.url(forResource: "FridaExclusiveBlockFixture", withExtension: "c", subdirectory: "Fixtures")!
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("UnbinFridaExclusive-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let binary = directory.appendingPathComponent("exclusive")
        let compile = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-O0", source.path, "-o", binary.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)
        let sign = try ProcessRunner.run("/usr/bin/codesign", ["-s", "-", "-f", binary.path], timeout: 30)
        XCTAssertEqual(sign.status, 0, sign.stderr)
        let disassembly = try ProcessRunner.run("/usr/bin/xcrun", ["llvm-objdump", "-d", binary.path], timeout: 15)
        XCTAssertEqual(disassembly.status, 0, disassembly.stderr)
        XCTAssertTrue(disassembly.stdout.contains("ldaxr"), "Fixture must contain the exclusive load instruction")
        XCTAssertTrue(disassembly.stdout.contains("stlxr"), "Fixture must contain the exclusive store instruction")
        XCTAssertThrowsError(try FridaBlockTraceCollector.collect(binary: binary, inputSequence: [],
            symbol: "study_target", experimentID: "exclusive", conditionID: "atomic", runID: "exclusive",
            python: python, authorizedToExecute: true)) { error in
            XCTAssertTrue(error.localizedDescription.contains("untracked code blocks"), error.localizedDescription)
        }
    }

    private func fridaWorkerPID(parent: pid_t) -> pid_t? {
        guard let result = try? ProcessRunner.run("/bin/ps", ["-A", "-o", "pid=", "-o", "ppid=", "-o", "command="], timeout: 5),
              result.status == 0 else { return nil }
        for line in result.stdout.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 3, Int32(fields[1]) == parent,
                  line.contains("collect_blocks.py"),
                  let pid = Int32(fields[0]) else { continue }
            return pid
        }
        return nil
    }

    private func isLiveProcess(_ pid: pid_t, commandContains expected: String) -> Bool {
        guard let result = try? ProcessRunner.run("/bin/ps", ["-p", "\(pid)", "-o", "command="], timeout: 2),
              result.status == 0 else { return false }
        return result.stdout.contains(expected)
    }
}
