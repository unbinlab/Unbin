import XCTest
@testable import RevoReverse

final class HomeFileImportTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-home-import-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
        try super.tearDownWithError()
    }

    // MARK: - Synthetic Fixture Builders (Zero External Binaries)

    private func compileOwnedArm64MachO(named name: String = "m5_fixture") throws -> URL {
        let sourceURL = tempDir.appendingPathComponent("\(name).c")
        let binaryURL = tempDir.appendingPathComponent(name)
        let code = """
        #include <stdint.h>
        int compute_checksum(const uint8_t *buf, int len) {
            int acc = 0x1357;
            for (int i = 0; i < len; ++i) {
                acc = (acc * 31) ^ buf[i];
            }
            return acc;
        }
        int main(int argc, char **argv) {
            uint8_t sample[4] = {1, 2, 3, (uint8_t)argc};
            return compute_checksum(sample, 4) & 0x7f;
        }
        """
        try code.write(to: sourceURL, atomically: true, encoding: .utf8)
        let result = try ProcessRunner.run(
            "/usr/bin/clang",
            ["-arch", "arm64", "-O2", sourceURL.path, "-o", binaryURL.path],
            timeout: 30
        )
        XCTAssertEqual(result.status, 0, "clang failed: \(result.stderr)")
        return binaryURL
    }

    private func buildOwnedAppBundle(named name: String = "M5Demo") throws -> URL {
        let machO = try compileOwnedArm64MachO(named: name)
        let appURL = tempDir.appendingPathComponent("\(name).app", isDirectory: true)
        let macosDir = appURL.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macosDir, withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: machO, to: macosDir.appendingPathComponent(name))
        let plist: [String: Any] = [
            "CFBundleExecutable": name,
            "CFBundleIdentifier": "com.unbin.m5demo",
            "CFBundleName": name,
            "CFBundleShortVersionString": "1.0"
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: appURL.appendingPathComponent("Contents/Info.plist"))
        return appURL
    }

    private func buildOwnedIPA(named name: String = "M5DemoApp") throws -> URL {
        let machO = try compileOwnedArm64MachO(named: name)
        let staging = tempDir.appendingPathComponent("ipa-stage-\(UUID().uuidString)", isDirectory: true)
        let appDir = staging.appendingPathComponent("Payload/\(name).app", isDirectory: true)
        try FileManager.default.createDirectory(at: appDir, withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: machO, to: appDir.appendingPathComponent(name))
        let plist: [String: Any] = [
            "CFBundleExecutable": name,
            "CFBundleIdentifier": "com.unbin.m5ipa",
            "CFBundleName": name,
            "MinimumOSVersion": "17.0"
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: appDir.appendingPathComponent("Info.plist"))
        try "{\"env\":\"test\"}".write(to: appDir.appendingPathComponent("config.json"), atomically: true, encoding: .utf8)

        let ipaURL = tempDir.appendingPathComponent("\(name).ipa")
        let zip = try ProcessRunner.run("/usr/bin/zip", ["-qr", ipaURL.path, "Payload"], timeout: 20, workingDirectory: staging.path)
        XCTAssertEqual(zip.status, 0, "zip failed: \(zip.stderr)")
        return ipaURL
    }

    private func writeMinimalELF64(named name: String = "sample.elf") throws -> URL {
        var elf = Data(repeating: 0, count: 64)
        elf[0] = 0x7f; elf[1] = 0x45; elf[2] = 0x4c; elf[3] = 0x46
        elf[4] = 2 // ELF64
        elf[5] = 1 // little endian
        elf[6] = 1 // EV_CURRENT
        elf[16] = 2; elf[17] = 0 // ET_EXEC
        elf[18] = 0x3e; elf[19] = 0 // EM_X86_64
        elf[20] = 1
        let url = tempDir.appendingPathComponent(name)
        try elf.write(to: url)
        return url
    }

    private func writeMinimalPE64(named name: String = "sample.exe") throws -> URL {
        var buf = Data(repeating: 0, count: 0x200)
        buf[0] = 0x4d; buf[1] = 0x5a // MZ
        buf[0x3c] = 0x80 // e_lfanew = 0x80
        let pe = 0x80
        buf[pe] = 0x50; buf[pe + 1] = 0x45 // PE\0\0
        let coff = pe + 4
        buf[coff] = 0x64; buf[coff + 1] = 0x86 // AMD64
        buf[coff + 16] = 0xF0 // optional header size
        buf[coff + 18] = 0x22 // executable
        let opt = coff + 20
        buf[opt] = 0x0b; buf[opt + 1] = 0x02 // PE32+
        let url = tempDir.appendingPathComponent(name)
        try buf.write(to: url)
        return url
    }

    // MARK: - Inspector Tests

    func testInspectorValidatesMachOAppAndIPAWithRealMetadata() async throws {
        let machO = try compileOwnedArm64MachO()
        let machOTarget = try await HomeImportInspector.inspect(url: machO)
        XCTAssertEqual(machOTarget.formatLabel, "Mach-O")
        XCTAssertEqual(machOTarget.targetFormat, .machO)
        XCTAssertEqual(machOTarget.architectures, ["arm64"])
        XCTAssertEqual(machOTarget.platform, "macOS")
        XCTAssertTrue(machOTarget.supportsDecompilation)
        XCTAssertGreaterThan(machOTarget.fileSizeBytes, 0)

        let appBundle = try buildOwnedAppBundle()
        let appTarget = try await HomeImportInspector.inspect(url: appBundle)
        XCTAssertEqual(appTarget.formatLabel, "macOS .app")
        XCTAssertEqual(appTarget.targetFormat, .macOSAppBundle)
        XCTAssertEqual(appTarget.bundleIdentifier, "com.unbin.m5demo")
        XCTAssertEqual(appTarget.analysisURL.lastPathComponent, "M5Demo")
        XCTAssertEqual(appTarget.architectures, ["arm64"])
        XCTAssertTrue(appTarget.supportsDecompilation)

        let ipa = try buildOwnedIPA()
        let ipaTarget = try await HomeImportInspector.inspect(url: ipa)
        XCTAssertEqual(ipaTarget.formatLabel, "iOS IPA")
        XCTAssertEqual(ipaTarget.targetFormat, .iOSIPA)
        XCTAssertEqual(ipaTarget.bundleIdentifier, "com.unbin.m5ipa")
        XCTAssertEqual(ipaTarget.architectures, ["arm64"])
        XCTAssertTrue(ipaTarget.supportsDecompilation)
    }

    func testInspectorValidatesPEAndELFDecompileCapabilityFromGhidraConfig() async throws {
        let ghidraConfigured = GhidraAdapter.configuration() != nil
        let expectedSummaryToken = ghidraConfigured
            ? UnbinL10n.t("Decompile ready", "可反编译")
            : UnbinL10n.t("Static only", "只读静态")

        let pe = try writeMinimalPE64()
        let peTarget = try await HomeImportInspector.inspect(url: pe)
        XCTAssertEqual(peTarget.formatLabel, "Windows PE32+")
        XCTAssertEqual(peTarget.targetFormat, .peCOFF)
        XCTAssertEqual(peTarget.platform, "Windows")
        XCTAssertEqual(peTarget.architectures, ["x86_64"])
        XCTAssertEqual(peTarget.supportsDecompilation, ghidraConfigured)
        XCTAssertTrue(peTarget.recognitionSummary.contains(expectedSummaryToken))

        let elf = try writeMinimalELF64()
        let elfTarget = try await HomeImportInspector.inspect(url: elf)
        XCTAssertEqual(elfTarget.formatLabel, "ELF64")
        XCTAssertEqual(elfTarget.targetFormat, .elf)
        XCTAssertEqual(elfTarget.platform, "Linux/Unix")
        XCTAssertEqual(elfTarget.architectures, ["x86_64"])
        XCTAssertEqual(elfTarget.supportsDecompilation, ghidraConfigured)
        XCTAssertTrue(elfTarget.recognitionSummary.contains(expectedSummaryToken))
    }

    func testInspectorRejectsUnsupportedAndMalformedIPAFiles() async throws {
        let apk = tempDir.appendingPathComponent("bad.apk")
        try "not-supported".write(to: apk, atomically: true, encoding: .utf8)
        do {
            _ = try await HomeImportInspector.inspect(url: apk)
            XCTFail("Expected APK to be rejected")
        } catch {
            XCTAssertEqual(error.localizedDescription, ImportPreflight.unsupportedFormat)
        }

        // Valid ZIP lacking Payload/*.app/Info.plist
        let staging = tempDir.appendingPathComponent("broken-ipa", isDirectory: true)
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        try "hello".write(to: staging.appendingPathComponent("readme.txt"), atomically: true, encoding: .utf8)
        let brokenIPA = tempDir.appendingPathComponent("broken_structure.ipa")
        let zip = try ProcessRunner.run("/usr/bin/zip", ["-qr", brokenIPA.path, "readme.txt"], timeout: 15, workingDirectory: staging.path)
        XCTAssertEqual(zip.status, 0)
        do {
            _ = try await HomeImportInspector.inspect(url: brokenIPA)
            XCTFail("Expected malformed IPA to fail validation")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("Payload/"))
        }

        // Truncated Mach-O magic-only file fails lipo structural validation
        let truncatedMachO = tempDir.appendingPathComponent("truncated_macho")
        var magic: UInt32 = UInt32(0xCFFAEDFE).bigEndian
        try Data(bytes: &magic, count: 4).write(to: truncatedMachO)
        do {
            _ = try await HomeImportInspector.inspect(url: truncatedMachO)
            XCTFail("Expected truncated Mach-O to fail structural validation")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("Mach-O") || error.localizedDescription.contains("架构"))
        }

        // Corrupt ASAR, JAR, and .class files are rejected cleanly
        let corruptASAR = tempDir.appendingPathComponent("broken.asar")
        try "not-asar".write(to: corruptASAR, atomically: true, encoding: .utf8)
        XCTAssertNotNil(ImportPreflight.rejectionReason(for: corruptASAR))

        let corruptJAR = tempDir.appendingPathComponent("broken.jar")
        try "not-zip".write(to: corruptJAR, atomically: true, encoding: .utf8)
        XCTAssertNotNil(ImportPreflight.rejectionReason(for: corruptJAR))

        let corruptClass = tempDir.appendingPathComponent("Broken.class")
        try Data([0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D]).write(to: corruptClass)
        XCTAssertNotNil(ImportPreflight.rejectionReason(for: corruptClass))
    }

    // MARK: - ViewModel State Machine Tests

    @MainActor
    func testViewModelStateMachineTransitionsAndDragPreservation() async throws {
        let vm = HomeFileImportViewModel()
        XCTAssertEqual(vm.state, .empty)
        XCTAssertFalse(vm.canStartAnalysis)

        // Hover on empty -> dragExited restores empty (after 80ms debounce)
        vm.dragEntered()
        XCTAssertEqual(vm.state, .dragging)
        vm.dragExited()
        try await Task.sleep(for: .milliseconds(120))
        XCTAssertEqual(vm.state, .empty)

        // Select valid Mach-O -> validating -> ready
        let machO = try compileOwnedArm64MachO()
        vm.selectFile(url: machO)
        if case .validating(let url, _) = vm.state {
            XCTAssertEqual(url, machO)
        } else {
            XCTFail("Expected .validating immediately after selectFile")
        }

        for _ in 0..<80 {
            if case .ready = vm.state { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        guard case .ready(let target) = vm.state else {
            return XCTFail("Expected .ready after validation, got \(vm.state)")
        }
        XCTAssertEqual(target.fileName, machO.lastPathComponent)
        XCTAssertTrue(vm.canStartAnalysis)

        // Drag enter/exit over READY preserves READY target
        vm.dragEntered()
        XCTAssertEqual(vm.state, .dragging)
        vm.dragExited()
        try await Task.sleep(for: .milliseconds(120))
        XCTAssertEqual(vm.state, .ready(target))

        // Unsupported drop -> ERROR
        let txt = tempDir.appendingPathComponent("notes.txt")
        try "hello".write(to: txt, atomically: true, encoding: .utf8)
        vm.handleDrop(url: txt)
        for _ in 0..<40 {
            if case .error = vm.state { break }
            try await Task.sleep(for: .milliseconds(40))
        }
        guard case .error(_, let failedURL) = vm.state else {
            return XCTFail("Expected .error for unsupported text file")
        }
        XCTAssertEqual(failedURL, txt)
        XCTAssertFalse(vm.canStartAnalysis)

        // Empty local path submit -> ERROR, then remove -> EMPTY
        vm.pathInput = "   "
        vm.submitLocalPath()
        guard case .error = vm.state else {
            return XCTFail("Expected .error for empty local path")
        }
        vm.removeFile()
        XCTAssertEqual(vm.state, .empty)
    }

    // MARK: - Store Isolation & Real Coordinator Wiring

    @MainActor
    func testProjectStoreRespectsAppSupportEnvironmentOverride() throws {
        let customSupport = tempDir.appendingPathComponent("isolated-support", isDirectory: true)
        setenv("UNBIN_APP_SUPPORT_DIR", customSupport.path, 1)
        defer { unsetenv("UNBIN_APP_SUPPORT_DIR") }

        let store = ProjectStore()
        defer { try? store.close() }
        XCTAssertEqual(store.root.standardizedFileURL,
                       customSupport.appendingPathComponent("Projects", isDirectory: true).standardizedFileURL)
        XCTAssertTrue(FileManager.default.fileExists(atPath: customSupport.appendingPathComponent("projects.sqlite").path))
    }

    @MainActor
    func testCoordinatorImportAndStartAnalysisRunsRealPipelineAndHonorsMachineOnlyMode() async throws {
        let storeRoot = tempDir.appendingPathComponent("coord-store/Projects", isDirectory: true)
        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }

        let defaultsSuite = "unbin.m5.test.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: defaultsSuite)!
        defaults.removePersistentDomain(forName: defaultsSuite)
        defer { defaults.removePersistentDomain(forName: defaultsSuite) }
        defaults.set("http://127.0.0.1:1234/v1/chat/completions", forKey: SemanticProviderPreferences.endpointKey)
        defaults.set("test-model", forKey: SemanticProviderPreferences.modelKey)
        defaults.set(true, forKey: SemanticProviderPreferences.automaticLocalAnalysisKey)

        let coordinator = ResearchCoordinator(store: store, semanticDefaults: defaults)
        let vm = HomeFileImportViewModel()

        let machO = try compileOwnedArm64MachO(named: "m5_coord_bin")
        vm.selectFile(url: machO)
        for _ in 0..<80 {
            if case .ready = vm.state { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        guard case .ready = vm.state else {
            return XCTFail("Expected .ready before startAnalysis")
        }

        let startedID = vm.startAnalysis(coordinator: coordinator, depth: .quick, reconstructionMode: .machineOnly)
        XCTAssertNotNil(startedID)
        if case .analyzing(let pid, _) = vm.state {
            XCTAssertEqual(pid, startedID)
        } else {
            XCTFail("Expected .analyzing immediately after startAnalysis")
        }

        while coordinator.worker != nil {
            try await Task.sleep(for: .milliseconds(50))
        }
        vm.syncWithCoordinator(projects: coordinator.projects)

        let project = try XCTUnwrap(coordinator.projects.first(where: { $0.id == startedID }))
        XCTAssertEqual(project.state, .completed)
        XCTAssertEqual(project.depth, .quick)
        XCTAssertEqual(project.reconstructionMode, .machineOnly)
        XCTAssertNotNil(project.facts)
        if project.completedStages.contains("Ghidra 反编译") {
            XCTAssertTrue(project.completedStages.contains("AI 语义跳过（机器模式）"))
        }
        XCTAssertFalse(project.evidence.contains(where: { $0.kind == .inferred }))
    }

    @MainActor
    func testCoordinatorImportAndStartAnalysisCompletesELFStaticOnlyAndHandlesMissingSourceError() async throws {
        let storeRoot = tempDir.appendingPathComponent("elf-store/Projects", isDirectory: true)
        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }
        let coordinator = ResearchCoordinator(store: store)
        let vm = HomeFileImportViewModel()

        let elf = try writeMinimalELF64(named: "m5_linux.elf")
        let elfTarget = try await HomeImportInspector.inspect(url: elf)
        let pe = try writeMinimalPE64(named: "m5_win.exe")
        let peTarget = try await HomeImportInspector.inspect(url: pe)
        let machO = try compileOwnedArm64MachO(named: "m7_summary_macho")
        let machOTarget = try await HomeImportInspector.inspect(url: machO)

        let ghidraConfigured = GhidraAdapter.configuration() != nil
        let elfSummaryEN = HomeImportSectionView.readySummaryText(for: elfTarget, depth: .standard, mode: .machineWithAI, language: .en)
        let peSummaryZH = HomeImportSectionView.readySummaryText(for: peTarget, depth: .deep, mode: .machineOnly, language: .zhHans)
        if ghidraConfigured {
            XCTAssertTrue(elfSummaryEN.contains("Standard"))
            XCTAssertTrue(elfSummaryEN.contains("Machine + AI"))
            XCTAssertFalse(elfSummaryEN.contains("Static only"))
            XCTAssertTrue(peSummaryZH.contains("深度"))
            XCTAssertFalse(peSummaryZH.contains("仅静态分析"))
        } else {
            XCTAssertTrue(elfSummaryEN.contains("Static only"))
            XCTAssertFalse(elfSummaryEN.contains("Standard"))
            XCTAssertFalse(elfSummaryEN.contains("Machine + AI"))
            XCTAssertTrue(peSummaryZH.contains("仅静态分析"))
            XCTAssertFalse(peSummaryZH.contains("深度"))
        }

        let machoSummaryEN = HomeImportSectionView.readySummaryText(for: machOTarget, depth: .deep, mode: .machineOnly, language: .en)
        XCTAssertTrue(machoSummaryEN.contains("Deep"))
        XCTAssertTrue(machoSummaryEN.contains("Machine Only"))
        XCTAssertFalse(machoSummaryEN.contains("Static only"))

        vm.selectFile(url: elf)
        for _ in 0..<60 {
            if case .ready = vm.state { break }
            try await Task.sleep(for: .milliseconds(40))
        }
        let elfID = vm.startAnalysis(coordinator: coordinator, depth: .standard, reconstructionMode: .machineWithAI)
        XCTAssertNotNil(elfID)
        while coordinator.worker != nil {
            try await Task.sleep(for: .milliseconds(40))
        }
        vm.syncWithCoordinator(projects: coordinator.projects)
        let elfProject = try XCTUnwrap(coordinator.projects.first(where: { $0.id == elfID }))
        XCTAssertEqual(elfProject.state, .completed)
        XCTAssertEqual(elfProject.facts?.format, "ELF64")

        // Scenario 10: Stage valid file to READY, remove file from disk, then Start Analysis -> ERROR
        let ephemeral = try compileOwnedArm64MachO(named: "ephemeral_target")
        vm.selectFile(url: ephemeral)
        for _ in 0..<80 {
            if case .ready = vm.state { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        guard case .ready = vm.state else {
            return XCTFail("Expected .ready before removing ephemeral file")
        }
        try FileManager.default.removeItem(at: ephemeral)
        let failedStart = vm.startAnalysis(coordinator: coordinator, depth: .quick, reconstructionMode: .machineOnly)
        XCTAssertNil(failedStart)
        if case .error(let msg, let failedURL) = vm.state {
            XCTAssertEqual(failedURL, ephemeral)
            XCTAssertTrue(msg.contains("not found") || msg.contains("找不到") || msg.contains("Unable") || msg.contains("无法"))
        } else {
            XCTFail("Expected .error when source disappears before startAnalysis, got \(vm.state)")
        }
    }
}
