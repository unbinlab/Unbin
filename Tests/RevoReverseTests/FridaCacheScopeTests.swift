import XCTest
@testable import RevoReverse

final class FridaCacheScopeTests: XCTestCase {
    func testFridaWorkersUsePrivateTemporaryHomeAndCacheRoots() throws {
        let first = try FridaCacheScope.create()
        let second = try FridaCacheScope.create()
        defer {
            try? FileManager.default.removeItem(at: first)
            try? FileManager.default.removeItem(at: second)
        }

        XCTAssertNotEqual(first, second)
        XCTAssertEqual(first.deletingLastPathComponent(), FileManager.default.temporaryDirectory)
        XCTAssertEqual(try first.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]).isDirectory, true)
        XCTAssertNotEqual(try first.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink, true)
        let fridaDefaultCache = first.appendingPathComponent(".cache/frida", isDirectory: true)
        XCTAssertEqual(try fridaDefaultCache.resourceValues(forKeys: [.isDirectoryKey]).isDirectory, true)
        let attributes = try FileManager.default.attributesOfItem(atPath: first.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o700)
        XCTAssertEqual(FridaCacheScope.workerEnvironment(ownerPID: 123, cacheRoot: first), [
            "UNBIN_FRIDA_OWNER_PID": "123", "XDG_CACHE_HOME": first.path,
            "HOME": first.path
        ])
    }

    func testCleanupTerminatesOnlyHelpersInTheRequestedPrivateCacheRoot() throws {
        let ownedRoot = try FridaCacheScope.create()
        let unrelatedRoot = try FridaCacheScope.create()
        var launchedHelpers: [Process] = []
        defer {
            for helper in launchedHelpers where helper.isRunning { helper.terminate() }
            for helper in launchedHelpers { helper.waitUntilExit() }
            try? FileManager.default.removeItem(at: ownedRoot)
            try? FileManager.default.removeItem(at: unrelatedRoot)
        }

        let owned = try launchHelper(in: ownedRoot)
        launchedHelpers.append(owned)
        let unrelated = try launchHelper(in: unrelatedRoot)
        launchedHelpers.append(unrelated)

        let remainingOwned = try FridaCacheScope.terminateIsolatedHelpers(in: ownedRoot)
        owned.waitUntilExit()
        XCTAssertEqual(remainingOwned, [])
        XCTAssertFalse(owned.isRunning)
        XCTAssertTrue(unrelated.isRunning, "cleanup must not terminate another run's Frida helper")

        let remainingUnrelated = try FridaCacheScope.terminateIsolatedHelpers(in: unrelatedRoot)
        unrelated.waitUntilExit()
        XCTAssertEqual(remainingUnrelated, [])
        XCTAssertFalse(unrelated.isRunning)
    }

    private func launchHelper(in cacheRoot: URL) throws -> Process {
        let helper = cacheRoot.appendingPathComponent("frida/test-hash/frida-helper")
        try FileManager.default.createDirectory(at: helper.deletingLastPathComponent(),
                                               withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: helper, withDestinationURL: URL(fileURLWithPath: "/bin/sleep"))
        let process = Process()
        process.executableURL = helper
        process.arguments = ["60"]
        try process.run()
        return process
    }
}
