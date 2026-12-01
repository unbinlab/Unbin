import Darwin
import Foundation

/// Keeps Frida's extracted agent/helper assets out of the user's shared XDG cache.
/// The worker is short-lived, so its temporary cache can be removed when it exits.
enum FridaCacheScope {
    static func create() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-frida-cache-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700])
        let defaultFridaCache = root.appendingPathComponent(".cache/frida", isDirectory: true)
        try FileManager.default.createDirectory(at: defaultFridaCache, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        return root
    }

    static func workerEnvironment(ownerPID: Int32, cacheRoot: URL) -> [String: String] {
        ["UNBIN_FRIDA_OWNER_PID": String(ownerPID), "XDG_CACHE_HOME": cacheRoot.path,
         "HOME": cacheRoot.path]
    }

    /// Kills only Frida helpers whose executable path is inside this run's private cache.
    /// Frida may detach its helper from the worker's process group, so this is also used
    /// after worker cancellation or timeout before the scoped cache is deleted.
    static func terminateIsolatedHelpers(in cacheRoot: URL) throws -> [Int32] {
        let root = cacheRoot.standardizedFileURL.path
        let helperMarker = root + "/frida/"
        let initial = try helperProcesses(marker: helperMarker)
        for pid in initial {
            guard let state = try helperState(pid: pid, marker: helperMarker), !state.hasPrefix("Z") else {
                continue
            }
            _ = Darwin.kill(pid, SIGTERM)
            waitForHelperExit(pid: pid, marker: helperMarker, timeout: 0.75)
            if let remainingState = try helperState(pid: pid, marker: helperMarker),
               !remainingState.hasPrefix("Z") {
                _ = Darwin.kill(pid, SIGKILL)
                waitForHelperExit(pid: pid, marker: helperMarker, timeout: 0.75)
            }
        }
        return try helperProcesses(marker: helperMarker).filter { pid in
            guard let state = try helperState(pid: pid, marker: helperMarker) else { return false }
            return !state.hasPrefix("Z")
        }
    }

    private static func helperProcesses(marker: String) throws -> [Int32] {
        let result = try ProcessRunner.run("/bin/ps", ["-axo", "pid=,stat=,command="], timeout: 5,
                                           outputLimitPerStream: 8 * 1024 * 1024)
        guard result.status == 0 else {
            throw NSError(domain: "FridaCacheScope", code: Int(result.status),
                          userInfo: [NSLocalizedDescriptionKey: "无法检查隔离 Frida helper 进程。"])
        }
        return result.stdout.split(whereSeparator: \.isNewline).compactMap { line in
            let fields = line.split(maxSplits: 2, whereSeparator: \.isWhitespace)
            guard fields.count == 3, let pid = Int32(fields[0]),
                  fields[2].contains(marker), fields[2].contains("/frida-helper ") else { return nil }
            return pid
        }
    }

    private static func helperState(pid: Int32, marker: String) throws -> String? {
        let result = try ProcessRunner.run("/bin/ps", ["-p", String(pid), "-o", "stat=,command="], timeout: 3,
                                           outputLimitPerStream: 64 * 1024)
        guard result.status == 0 else { return nil }
        let fields = result.stdout.split(maxSplits: 1, whereSeparator: \.isWhitespace)
        guard fields.count == 2, fields[1].contains(marker), fields[1].contains("/frida-helper ") else {
            return nil
        }
        return String(fields[0])
    }

    private static func waitForHelperExit(pid: Int32, marker: String, timeout: TimeInterval) {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            guard let state = try? helperState(pid: pid, marker: marker),
                  !state.hasPrefix("Z") else { return }
            Thread.sleep(forTimeInterval: 0.025)
        }
    }
}
