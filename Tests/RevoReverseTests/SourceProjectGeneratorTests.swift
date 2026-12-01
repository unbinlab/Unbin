import CryptoKit
import XCTest
@testable import RevoReverse

final class SourceProjectGeneratorTests: XCTestCase {

    func testM1EndToEndRealARM64NonTrivialProgramRecoverBuildVerifyAndCleanRoomZIPRebuild() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real M1 Ghidra -> Source -> Build -> Verify -> Clean-Room ZIP E2E.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinM1E2E-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let originalDir = scratch.appendingPathComponent("Original", isDirectory: true)
        let ghidraDir = scratch.appendingPathComponent("Ghidra", isDirectory: true)
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        let cleanRoomDir = scratch.appendingPathComponent("CleanRoom", isDirectory: true)
        try FileManager.default.createDirectory(at: originalDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: cleanRoomDir, withIntermediateDirectories: true)

        // 1. Compile a non-trivial owned ARM64 C program (multiple functions, loop, branches, bitwise/arithmetic, CLI args)
        let cSource = originalDir.appendingPathComponent("m1_non_trivial.c")
        let originalBinary = originalDir.appendingPathComponent("m1_non_trivial")
        let programCode = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <stdint.h>

        int64_t compute_checksum(int64_t n) {
            int64_t acc = 0;
            for (int64_t i = 1; i <= n; i++) {
                if ((i & 1) == 0) {
                    acc = acc + (i * 3);
                } else {
                    acc = acc ^ (i + 7);
                }
            }
            return acc;
        }

        int classify_score(int64_t score) {
            if (score <= 0) {
                return 0;
            } else if (score < 50) {
                return 1;
            } else if (score < 200) {
                return 2;
            } else {
                return 3;
            }
        }

        int main(int argc, char **argv) {
            int64_t n = 10;
            if (argc > 1) {
                n = (int64_t)atoi(argv[1]);
            }
            int64_t sum = compute_checksum(n);
            int tier = classify_score(sum);
            printf("n=%lld sum=%lld tier=%d\\n", (long long)n, (long long)sum, tier);
            return tier;
        }
        """
        try programCode.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O0", cSource.path, "-o", originalBinary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        // 2. Real static inspection + real Ghidra 12.2 headless decompilation
        let facts = try StaticAnalyzer.inspect(originalBinary)
        let analysis = try GhidraAdapter.analyze(originalBinary, outputDirectory: ghidraDir)
        XCTAssertGreaterThanOrEqual(analysis.functions.count, 3)

        // 3. Stage D: Generate standalone C project from Ghidra output
        let generated = try SourceProjectGenerator.generate(
            projectName: "M1NonTrivialApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )
        XCTAssertGreaterThanOrEqual(generated.recoveredFunctions.count, 3)
        XCTAssertTrue(FileManager.default.fileExists(atPath: generated.makefileURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: generated.headerURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: generated.implementationURL.path))

        // 4. Stage E & F: Build with real clang (+ auto-repair if needed) and verify behavior vs original binary
        let testInputs: [[String]] = [["0"], ["5"], ["12"], ["42"], ["100"]]
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "M1NonTrivialApp",
            facts: facts,
            originalBinaryURL: originalBinary,
            behaviorTestArguments: testInputs,
            executionAuthorized: true,
            maxRepairIterations: 3
        )
        XCTAssertTrue(report.buildSucceeded, "Reconstructed C project failed to compile: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "Expected Behavior Verified (Bounded); cases: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, testInputs.count)
        for c in report.behaviorCases {
            XCTAssertTrue(c.matched, "Behavior mismatch for args \(c.arguments): orig=(\(c.originalExitCode), \(c.originalStdout)) vs rebuilt=(\(c.rebuiltExitCode), \(c.rebuiltStdout))")
        }

        // 5. Export standalone source ZIP (must NOT contain precompiled build/ binaries)
        let standaloneZIP = scratch.appendingPathComponent("M1NonTrivialApp-RecoveredSource.zip")
        let zipMeta = try SourceProjectGenerator.exportStandaloneZIP(projectDirectory: recoveredDir, outputZIP: standaloneZIP)
        XCTAssertGreaterThan(zipMeta.bytes, 0)
        let listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", standaloneZIP.path], timeout: 30)
        XCTAssertEqual(listing.status, 0)
        XCTAssertFalse(listing.stdout.contains("RecoveredProject/build/"), "Standalone source ZIP must not ship precompiled binaries")
        XCTAssertTrue(listing.stdout.contains("RecoveredProject/Makefile"))
        XCTAssertTrue(listing.stdout.contains("RecoveredProject/CMakeLists.txt"))
        XCTAssertTrue(listing.stdout.contains("RecoveredProject/src/core.c"))
        XCTAssertTrue(listing.stdout.contains("RecoveredProject/src/main.c"))
        XCTAssertTrue(listing.stdout.contains("RecoveredProject/include/recovered.h"))
        XCTAssertTrue(listing.stdout.contains("RecoveredProject/tests/verify_behavior.sh"))
        XCTAssertTrue(listing.stdout.contains("RecoveredProject/reconstruction.json"))

        // 6. Clean-room unzip -> rebuild from scratch with make -> run tests/verify_behavior.sh!
        let unzip = try ProcessRunner.run("/usr/bin/unzip", ["-q", standaloneZIP.path, "-d", cleanRoomDir.path], timeout: 30)
        XCTAssertEqual(unzip.status, 0, unzip.stderr)
        let cleanProject = cleanRoomDir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let cleanBuild = try ProcessRunner.run("/usr/bin/make", ["-C", cleanProject.path], timeout: 60)
        XCTAssertEqual(cleanBuild.status, 0, cleanBuild.stdout + cleanBuild.stderr)
        let verifyScript = cleanProject.appendingPathComponent("tests/verify_behavior.sh")
        let scriptRun = try ProcessRunner.run("/bin/bash", [verifyScript.path], timeout: 30)
        XCTAssertEqual(scriptRun.status, 0, scriptRun.stdout + scriptRun.stderr)
        XCTAssertTrue(scriptRun.stdout.contains("All 5 bounded behavioral test cases passed (exit code + exact stdout)."))

        let cleanBinary = cleanProject.appendingPathComponent("build/M1NonTrivialApp")
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: cleanBinary.path))
        for args in testInputs {
            let origRun = try ProcessRunner.run(originalBinary.path, args, timeout: 15)
            let cleanRun = try ProcessRunner.run(cleanBinary.path, args, timeout: 15)
            XCTAssertEqual(cleanRun.status, origRun.status, "Clean-room rebuilt exit code mismatch for \(args)")
            XCTAssertEqual(cleanRun.stdout, origRun.stdout, "Clean-room rebuilt stdout mismatch for \(args)")
        }
    }

    @MainActor
    func testM2CoordinatorEndToEndStructStringGlobalStateAndFileIO() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real M2 struct/string/global/file-IO Coordinator E2E.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinM2E2E-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let storeRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "proj-m2-struct-io"
        let projectDir = storeRoot.appendingPathComponent(projectID, isDirectory: true)
        let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        // 1. Compile a structurally different ARM64 C program: struct + string transform + global counter + file I/O
        let cSource = projectDir.appendingPathComponent("m2_struct_io.c")
        let binary = projectDir.appendingPathComponent("m2_struct_io")
        let programCode = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <stdint.h>

        typedef struct {
            int length;
            int vowels;
            int hash;
        } TextStats;

        static int g_runs = 0;

        void analyze_text(const char *s, TextStats *out) {
            int len = 0;
            int vowels = 0;
            int h = 17;
            while (s[len] != '\\0') {
                char c = s[len];
                if (c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' ||
                    c == 'A' || c == 'E' || c == 'I' || c == 'O' || c == 'U') {
                    vowels++;
                }
                h = (h * 31) + (int)(unsigned char)c;
                len++;
            }
            out->length = len;
            out->vowels = vowels;
            out->hash = h & 0x7fffffff;
            g_runs++;
        }

        int main(int argc, char **argv) {
            const char *input = (argc > 1) ? argv[1] : "unbin";
            TextStats *st = (TextStats *)malloc(sizeof(TextStats));
            analyze_text(input, st);
            printf("len=%d vowels=%d hash=%d runs=%d\\n", st->length, st->vowels, st->hash, g_runs);
            int ret = st->vowels;
            free(st);
            return ret;
        }
        """
        try programCode.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O0", cSource.path, "-o", binary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        // 2. Real static inspection + real Ghidra 12.2 + SQLite ProjectStore
        let facts = try StaticAnalyzer.inspect(binary)
        _ = try GhidraAdapter.analyze(binary, outputDirectory: ghidraDir)
        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }
        let project = StudyProject(
            id: projectID,
            name: "M2StructStringApp",
            originalName: binary.lastPathComponent,
            sourcePath: binary.path,
            createdAt: .now,
            updatedAt: .now,
            state: .completed,
            depth: .deep,
            stage: "静态检查完成",
            stageDetail: "Ghidra 完成",
            completedStages: ["Ghidra 反编译"],
            facts: facts,
            evidence: [],
            error: nil,
            exportPath: nil
        )
        try store.save(project)

        // 3. Run full Coordinator reconstruction -> build -> auto-repair -> 4-input behavioral verification -> ZIP
        let coordinator = ResearchCoordinator(store: store)
        let inputs: [[String]] = [["hello"], ["AEIOU"], ["rhythm"], ["Unbin2026"]]
        let (report, zipURL) = try await coordinator.generateAndBuildRecoveredProject(
            projectID: projectID,
            behaviorTestArguments: inputs,
            executionAuthorized: true
        )

        XCTAssertTrue(report.buildSucceeded, "M2 build failed: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "M2 behavior mismatch: \(report.behaviorCases)")
        XCTAssertTrue(FileManager.default.fileExists(atPath: zipURL.path))

        // Verify persisted Evidence in SQLite after restart
        let reloadedStore = ProjectStore(root: storeRoot)
        defer { try? reloadedStore.close() }
        let reloaded = try XCTUnwrap(try reloadedStore.all().first { $0.id == projectID })
        let reconEvidence = try XCTUnwrap(reloaded.evidence.first { $0.title.contains("独立可编译源码工程重建") })
        XCTAssertEqual(reconEvidence.kind, .verified)
        XCTAssertTrue(reconEvidence.detail.contains("4/4 项一致"))
    }

    @MainActor
    func testM2RealARM64FileIOProgramRecoverBuildVerify() async throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real M2 File I/O ARM64 E2E.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinM2FileIO-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let storeRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "proj-m2-file-io"
        let projectDir = storeRoot.appendingPathComponent(projectID, isDirectory: true)
        let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let cSource = projectDir.appendingPathComponent("m2_file_io.c")
        let binary = projectDir.appendingPathComponent("m2_file_io")
        let code = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>

        int write_and_count(const char *path, const char *payload) {
            FILE *wf = fopen(path, "w");
            if (!wf) return -1;
            fprintf(wf, "DATA:%s\\n", payload);
            fclose(wf);

            FILE *rf = fopen(path, "r");
            if (!rf) return -2;
            char buf[128];
            int count = 0;
            if (fgets(buf, sizeof(buf), rf) != NULL) {
                count = (int)strlen(buf);
            }
            fclose(rf);
            return count;
        }

        int main(int argc, char **argv) {
            if (argc < 3) return 99;
            int n = write_and_count(argv[1], argv[2]);
            printf("bytes=%d\\n", n);
            return n > 0 ? 0 : 1;
        }
        """
        try code.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O0", cSource.path, "-o", binary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(binary)
        let analysis = try GhidraAdapter.analyze(binary, outputDirectory: ghidraDir)
        let ghidraEvidence = Evidence(
            id: "ghidra-m2-file-io",
            kind: .derived,
            title: "Ghidra 函数恢复完成",
            detail: "Real Ghidra 12.2 on M2 File I/O ARM64 fixture.",
            source: "Ghidra Headless",
            provenance: EvidenceProvenance(
                projectID: projectID,
                binarySHA256: analysis.sha256,
                imageUUID: facts.imageUUID,
                architecture: analysis.analysisArchitecture ?? facts.architectures.first,
                tool: "Ghidra Headless",
                toolVersion: "12.2",
                analysisSliceSHA256: analysis.analysisSliceSHA256
            )
        )
        let store = ProjectStore(root: storeRoot)
        defer { try? store.close() }
        let project = StudyProject(
            id: projectID,
            name: "M2FileIOApp",
            originalName: binary.lastPathComponent,
            sourcePath: binary.path,
            createdAt: .now,
            updatedAt: .now,
            state: .completed,
            depth: .deep,
            stage: "静态检查完成",
            stageDetail: "Ghidra 完成",
            completedStages: ["Ghidra 反编译"],
            facts: facts,
            evidence: [ghidraEvidence],
            error: nil,
            exportPath: nil
        )
        try store.save(project)

        let tempOutFile = scratch.appendingPathComponent("io_probe.txt").path
        let coordinator = ResearchCoordinator(store: store)
        let (_, report, zipURL) = try await coordinator.runFullReconstructionPipeline(
            projectID: projectID,
            behaviorTestArguments: [
                [tempOutFile, "alpha"],
                [tempOutFile, "unbin_file_io_test"]
            ],
            executionAuthorized: true
        )

        XCTAssertTrue(report.buildSucceeded, "File I/O build failed: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "File I/O behavior mismatch: \(report.behaviorCases)")
        XCTAssertTrue(FileManager.default.fileExists(atPath: zipURL.path))

        // Independently verify exact byte-for-byte file contents written by original vs rebuilt binary
        let rebuiltBinary = projectDir.appendingPathComponent("Analysis/RecoveredProject/build/M2FileIOApp")
        let origFile = scratch.appendingPathComponent("orig_file_bytes.txt")
        let rebuiltFile = scratch.appendingPathComponent("rebuilt_file_bytes.txt")
        let origRun = try ProcessRunner.run(binary.path, [origFile.path, "exact_byte_payload_123"], timeout: 15)
        let rebuiltRun = try ProcessRunner.run(rebuiltBinary.path, [rebuiltFile.path, "exact_byte_payload_123"], timeout: 15)
        XCTAssertEqual(origRun.status, 0)
        XCTAssertEqual(rebuiltRun.status, 0)
        let origBytes = try Data(contentsOf: origFile)
        let rebuiltBytes = try Data(contentsOf: rebuiltFile)
        XCTAssertEqual(rebuiltBytes, origBytes, "Rebuilt binary wrote different file bytes than original binary")
        XCTAssertEqual(String(decoding: rebuiltBytes, as: UTF8.self), "DATA:exact_byte_payload_123\n")
    }

    func testObjectiveCHeaderGenerationAndPlatformAdapterRegistry() throws {
        // 1. Verify Objective-C class header generation
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinObjCHeader-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let facts = FileFacts(
            name: "SampleObjC",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: "com.unbin.objc",
            architectures: ["arm64"],
            bytes: 4096,
            sha256: String(repeating: "a", count: 64),
            executableSHA256: nil,
            imageUUID: "11111111-2222-3333-4444-555555555555",
            entryFileOffset: 0x1000,
            encrypted: false,
            dependencies: ["/System/Library/Frameworks/Foundation.framework/Foundation"],
            resources: [],
            symbols: ["_main"],
            objectiveCClasses: ["AppController"],
            objectiveCSelectors: ["startSync:"],
            objectiveCMethods: [
                ObjectiveCMethod(className: "AppController", selector: "startSync:", preferredAddress: "0x100001200", imageRelativeOffset: "0x1200")
            ],
            warnings: []
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "SampleObjC",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [],
            sha256: facts.sha256
        )
        let generated = try SourceProjectGenerator.generate(
            projectName: "SampleObjC",
            facts: facts,
            analysis: analysis,
            outputDirectory: scratch
        )
        let objcURL = try XCTUnwrap(generated.objcHeaderURL)
        let objcHeader = try String(contentsOf: objcURL, encoding: .utf8)
        XCTAssertTrue(objcHeader.contains("@interface AppController : NSObject"))
        XCTAssertTrue(objcHeader.contains("- (id)startSync:(id)arg0;"))

        // 2. Verify M4 PlatformAdapterRegistry honest capability matrix
        let macho = PlatformAdapterRegistry.identify(url: URL(fileURLWithPath: "/tmp/a.macho"), headerBytes: Data([0xcf, 0xfa, 0xed, 0xfe]))
        XCTAssertEqual(macho.platform, .macOS)
        XCTAssertEqual(macho.supportTier, .fullBuildAndVerify)

        let ipa = PlatformAdapterRegistry.identify(url: URL(fileURLWithPath: "/tmp/app.ipa"), headerBytes: Data([0x50, 0x4b, 0x03, 0x04]))
        XCTAssertEqual(ipa.platform, .iOS)
        XCTAssertEqual(ipa.supportTier, .staticAnalysisOnly)

        let elf = PlatformAdapterRegistry.identify(url: URL(fileURLWithPath: "/tmp/tool"), headerBytes: Data([0x7f, 0x45, 0x4c, 0x46]))
        XCTAssertEqual(elf.platform, .linux)
        XCTAssertEqual(elf.supportTier, .planned)

        let pe = PlatformAdapterRegistry.identify(url: URL(fileURLWithPath: "/tmp/tool.exe"), headerBytes: Data([0x4d, 0x5a, 0x90, 0x00]))
        XCTAssertEqual(pe.platform, .windows)
        XCTAssertEqual(pe.supportTier, .planned)

        let apk = PlatformAdapterRegistry.identify(url: URL(fileURLWithPath: "/tmp/app.apk"), headerBytes: Data([0x50, 0x4b, 0x03, 0x04]))
        XCTAssertEqual(apk.platform, .android)
        XCTAssertEqual(apk.supportTier, .planned)

        let wasm = PlatformAdapterRegistry.identify(url: URL(fileURLWithPath: "/tmp/mod.wasm"), headerBytes: Data([0x00, 0x61, 0x73, 0x6d]))
        XCTAssertEqual(wasm.platform, .webCrossPlatform)
        XCTAssertEqual(wasm.supportTier, .planned)
    }

    func testCEGISBodyReplacementAndAIInferredCommentInGeneratedCoreC() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinCEGISReplace-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let facts = FileFacts(
            name: "cegis_demo",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 2048,
            sha256: String(repeating: "b", count: 64),
            executableSHA256: nil,
            imageUUID: "22222222-2222-2222-2222-222222222222",
            entryFileOffset: 0x1000,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_double_val", "_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let fn = GhidraFunction(
            name: "_double_val",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "long long _double_val(long long param_1)",
            bodyBytes: 24,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "long long _double_val(long long param_1) {\n    return param_1 + param_1;\n}",
            parameters: [GhidraFunctionParameter(name: "param_1", dataType: "long long", bitWidth: 64, kind: .signedInteger)]
        )
        let mainFn = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001040",
            imageRelativeOffset: "0x1040",
            signature: "int _main(int argc, long argv)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "int _main(int argc, long argv) {\n    return (int)_double_val(argc);\n}"
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "cegis_demo",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [fn, mainFn],
            sha256: facts.sha256
        )

        let cegisResult = try BoundedCEGIS(maximumNodes: 3, maximumDomainSize: 5).synthesize(domain: 0...4) { $0 * 2 }
        let cegisArtifact = CEGISArtifact(
            schemaVersion: 2,
            evidenceID: "cegis-verified-01",
            signalID: "cegis-verified-01-request-1",
            projectID: "proj-cegis-replace",
            binarySHA256: facts.sha256,
            sourceGhidraEvidenceID: "ghidra-01",
            function: fn,
            argumentPrefix: [],
            domain: 0...4,
            maximumNodes: 3,
            result: cegisResult
        )
        let artifacts = AnalysisArtifacts(automata: [], differentials: [], dynamicSlices: [], constraints: [], cegis: [cegisArtifact])
        let evidence: [Evidence] = [
            Evidence(id: "cegis-verified-01", kind: .verified, title: "CEGIS verified", detail: "ok", source: "CEGIS"),
            Evidence(id: "ai-inferred-01", kind: .inferred, title: "Doubles input integer", detail: "inferred", source: "Antigravity CLI",
                     provenance: EvidenceProvenance(projectID: "proj-cegis-replace", binarySHA256: facts.sha256, imageRelativeOffset: "0x1000"))
        ]

        let generated = try SourceProjectGenerator.generate(
            projectName: "CEGISReplaceApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: scratch,
            artifacts: artifacts,
            evidence: evidence
        )
        let coreC = try String(contentsOf: generated.implementationURL, encoding: .utf8)
        XCTAssertTrue(coreC.contains("[AI Inferred — unverified]: Doubles input integer"))
        XCTAssertTrue(coreC.contains("Engine 5 CEGIS CLI-level observation over finite domain [0..4]"))
        XCTAssertTrue(coreC.contains("not injected into function body because CLI-to-function mapping and global equivalence are unverified"))
        XCTAssertFalse(coreC.contains("return (2 * param_1);"), "CLI-level CEGIS expression must not be silently injected into Ghidra function bodies")

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "CEGISReplaceApp",
            facts: facts
        )
        XCTAssertTrue(report.buildSucceeded, "CEGIS-replaced C project must compile cleanly: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .buildVerified)
    }

    func testZeroArgMainAndStderrBehaviorVerificationEndToEnd() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real ARM64 main(void) + stderr E2E.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinZeroArgStderr-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let originalDir = scratch.appendingPathComponent("Original", isDirectory: true)
        let ghidraDir = scratch.appendingPathComponent("Ghidra", isDirectory: true)
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        try FileManager.default.createDirectory(at: originalDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let cSource = originalDir.appendingPathComponent("zero_arg_stderr.c")
        let originalBinary = originalDir.appendingPathComponent("zero_arg_stderr")
        let programCode = """
        #include <stdio.h>

        int main(void) {
            printf("out:zero-arg\\n");
            fprintf(stderr, "err:zero-arg\\n");
            return 7;
        }
        """
        try programCode.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O0", cSource.path, "-o", originalBinary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(originalBinary)
        let analysis = try GhidraAdapter.analyze(originalBinary, outputDirectory: ghidraDir)
        let generated = try SourceProjectGenerator.generate(
            projectName: "ZeroArgStderrApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )

        let mainC = try String(contentsOf: generated.mainURL, encoding: .utf8)
        XCTAssertTrue(mainC.contains("unbin_recovered_main("), "main.c should invoke unbin_recovered_main")

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "ZeroArgStderrApp",
            facts: facts,
            originalBinaryURL: originalBinary,
            behaviorTestArguments: [[]],
            executionAuthorized: true,
            maxRepairIterations: 3
        )
        XCTAssertTrue(report.buildSucceeded, "Zero-arg main(void) project failed to compile: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "Expected behavior verified; cases: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, 1)
        let c = try XCTUnwrap(report.behaviorCases.first)
        XCTAssertTrue(c.matched)
        XCTAssertEqual(c.originalExitCode, 7)
        XCTAssertEqual(c.rebuiltExitCode, 7)
        XCTAssertEqual(c.originalStdout, "out:zero-arg\n")
        XCTAssertEqual(c.rebuiltStdout, "out:zero-arg\n")
        XCTAssertEqual(c.originalStderr, "err:zero-arg\n")
        XCTAssertEqual(c.rebuiltStderr, "err:zero-arg\n")

        let verifyScript = recoveredDir.appendingPathComponent("tests/verify_behavior.sh")
        let scriptRun = try ProcessRunner.run("/bin/bash", [verifyScript.path], timeout: 30)
        XCTAssertEqual(scriptRun.status, 0, scriptRun.stdout + scriptRun.stderr)
    }

    func testCompilerAutoRepairHandlesTooManyTooFewNestedCallsAndGhidraIntrinsics() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinAutoRepair-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let facts = FileFacts(
            name: "repair_demo",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 2048,
            sha256: String(repeating: "c", count: 64),
            executableSHA256: nil,
            imageUUID: "33333333-3333-3333-3333-333333333333",
            entryFileOffset: 0x1000,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_helper_one", "_helper_two", "_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let helperOne = GhidraFunction(
            name: "_helper_one",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _helper_one(int x)",
            bodyBytes: 16,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "int _helper_one(int x) {\n    uint32_t packed = CONCAT22((uint16_t)x, (uint16_t)1);\n    uint8_t lo = SUB81((uint64_t)packed, 0);\n    return (int)lo + (int)CARRY4(packed, 1U);\n}"
        )
        let helperTwo = GhidraFunction(
            name: "_helper_two",
            entryAddress: "0x100001020",
            imageRelativeOffset: "0x1020",
            signature: "int _helper_two(int a, int b)",
            bodyBytes: 16,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "int _helper_two(int a, int b) {\n    return a + b;\n}"
        )
        let mainFn = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001040",
            imageRelativeOffset: "0x1040",
            signature: "int _main(void)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "int _main(void) {\n    int r = 0;\n    if (_helper_one(3, 99) > 0) {\n        r = _helper_two(4);\n    }\n    return r;\n}"
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "repair_demo",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [helperOne, helperTwo, mainFn],
            sha256: facts.sha256
        )

        let generated = try SourceProjectGenerator.generate(
            projectName: "AutoRepairApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: scratch
        )
        let mainC = try String(contentsOf: generated.mainURL, encoding: .utf8)
        XCTAssertTrue(mainC.contains("unbin_recovered_main()"), "0-arg main should emit unbin_recovered_main()")

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "AutoRepairApp",
            facts: facts,
            maxRepairIterations: 4
        )
        XCTAssertTrue(report.buildSucceeded, "Auto-repair should fix nested too-many-args and too-few-args: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .buildVerified)
        XCTAssertGreaterThanOrEqual(report.repairAttempts.count, 1)

        let repairedCore = try String(contentsOf: generated.implementationURL, encoding: .utf8)
        XCTAssertTrue(repairedCore.contains("if (helper_one(99) > 0)"), "Nested call repair must preserve surrounding if (...) expression")
        XCTAssertTrue(repairedCore.contains("helper_two(4, 0)"), "Too-few-arguments repair should pad missing argument with 0")
    }

    func testBehaviorVerificationDetectsStderrMismatch() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinStderrMismatch-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let origDir = scratch.appendingPathComponent("Orig", isDirectory: true)
        let projDir = scratch.appendingPathComponent("Proj", isDirectory: true)
        try FileManager.default.createDirectory(at: origDir, withIntermediateDirectories: true)

        let origC = origDir.appendingPathComponent("orig.c")
        let origBin = origDir.appendingPathComponent("orig")
        try """
        #include <stdio.h>
        int main(void) {
            printf("same-out\\n");
            fprintf(stderr, "orig-err\\n");
            return 0;
        }
        """.write(to: origC, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O0", origC.path, "-o", origBin.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(origBin)
        let mainFn = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _main(void)",
            bodyBytes: 16,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "int _main(void) {\n    printf(\"same-out\\n\");\n    fprintf(stderr, \"different-err\\n\");\n    return 0;\n}"
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "orig",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [mainFn],
            sha256: facts.sha256
        )
        let generated = try SourceProjectGenerator.generate(
            projectName: "StderrMismatchApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: projDir
        )
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "StderrMismatchApp",
            facts: facts,
            originalBinaryURL: origBin,
            behaviorTestArguments: [[]],
            executionAuthorized: true
        )
        XCTAssertTrue(report.buildSucceeded)
        XCTAssertEqual(report.status, .buildVerified, "stderr mismatch must prevent behaviorVerifiedBounded status")
        XCTAssertEqual(report.behaviorCases.count, 1)
        let c = try XCTUnwrap(report.behaviorCases.first)
        XCTAssertFalse(c.matched)
        XCTAssertEqual(c.originalStdout, c.rebuiltStdout)
        XCTAssertEqual(c.originalStderr, "orig-err\n")
        XCTAssertEqual(c.rebuiltStderr, "different-err\n")
    }

    func testBehaviorVerificationSupportsStdinAndIsolatedFileOutputComparison() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinStdinFileVerify-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let origDir = scratch.appendingPathComponent("Orig", isDirectory: true)
        let matchProjDir = scratch.appendingPathComponent("MatchProj", isDirectory: true)
        let mismatchProjDir = scratch.appendingPathComponent("MismatchProj", isDirectory: true)
        try FileManager.default.createDirectory(at: origDir, withIntermediateDirectories: true)

        let origC = origDir.appendingPathComponent("filter_io.c")
        let origBin = origDir.appendingPathComponent("filter_io")
        let origSource = """
        #include <stdio.h>
        #include <string.h>

        int main(int argc, char **argv) {
            if (argc < 2) return 2;
            char buf[256];
            if (!fgets(buf, sizeof(buf), stdin)) return 3;
            FILE *f = fopen(argv[1], "w");
            if (!f) return 4;
            fprintf(f, "OUT:%s", buf);
            fclose(f);
            printf("WROTE:%zu\\n", strlen(buf));
            return 0;
        }
        """
        try origSource.write(to: origC, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O0", origC.path, "-o", origBin.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(origBin)
        let matchingMain = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _main(int argc, char **argv)",
            bodyBytes: 64,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int _main(int argc, char **argv) {
                if (argc < 2) return 2;
                char buf[256];
                if (!fgets(buf, sizeof(buf), stdin)) return 3;
                FILE *f = fopen(argv[1], "w");
                if (!f) return 4;
                fprintf(f, "OUT:%s", buf);
                fclose(f);
                printf("WROTE:%zu\\n", strlen(buf));
                return 0;
            }
            """
        )
        let matchingAnalysis = GhidraResult(
            schemaVersion: 1,
            program: "filter_io",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [matchingMain],
            sha256: facts.sha256
        )
        let matchProject = try SourceProjectGenerator.generate(
            projectName: "StdinFileMatchApp",
            facts: facts,
            analysis: matchingAnalysis,
            outputDirectory: matchProjDir
        )
        let specs = [
            BehaviorTestSpec(
                arguments: ["{{WORK_DIR}}/result.txt"],
                stdin: "hello-unbin\n",
                comparedOutputFiles: ["result.txt"]
            )
        ]
        let matchReport = try SourceProjectGenerator.buildAndVerify(
            project: matchProject,
            projectName: "StdinFileMatchApp",
            facts: facts,
            originalBinaryURL: origBin,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )
        XCTAssertTrue(matchReport.buildSucceeded, "Match project failed to build: \(matchReport.repairAttempts)")
        XCTAssertEqual(matchReport.status, .behaviorVerifiedBounded)
        let matchCase = try XCTUnwrap(matchReport.behaviorCases.first)
        XCTAssertTrue(matchCase.matched)
        XCTAssertEqual(matchCase.stdin, "hello-unbin\n")
        XCTAssertEqual(matchCase.fileComparisons.count, 1)
        let fc = try XCTUnwrap(matchCase.fileComparisons.first)
        XCTAssertTrue(fc.matched)
        XCTAssertTrue(fc.originalExists)
        XCTAssertTrue(fc.rebuiltExists)
        XCTAssertEqual(fc.originalSHA256, fc.rebuiltSHA256)
        XCTAssertEqual(fc.rebuiltBytes, "OUT:hello-unbin\n".utf8.count)

        // Verify generated standalone tests/verify_behavior.sh passes with stdin + file hash check
        let verifyScript = matchProjDir.appendingPathComponent("tests/verify_behavior.sh")
        let scriptRun = try ProcessRunner.run("/bin/bash", [verifyScript.path], timeout: 30)
        XCTAssertEqual(scriptRun.status, 0, scriptRun.stdout + scriptRun.stderr)
        XCTAssertTrue(scriptRun.stdout.contains("[files verified]"))

        // Now verify file-content mismatch is detected even when exitCode/stdout/stderr match
        let mismatchMain = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _main(int argc, char **argv)",
            bodyBytes: 64,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int _main(int argc, char **argv) {
                if (argc < 2) return 2;
                char buf[256];
                if (!fgets(buf, sizeof(buf), stdin)) return 3;
                FILE *f = fopen(argv[1], "w");
                if (!f) return 4;
                fprintf(f, "BAD:%s", buf);
                fclose(f);
                printf("WROTE:%zu\\n", strlen(buf));
                return 0;
            }
            """
        )
        let mismatchAnalysis = GhidraResult(
            schemaVersion: 1,
            program: "filter_io",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [mismatchMain],
            sha256: facts.sha256
        )
        let mismatchProject = try SourceProjectGenerator.generate(
            projectName: "StdinFileMismatchApp",
            facts: facts,
            analysis: mismatchAnalysis,
            outputDirectory: mismatchProjDir
        )
        let mismatchReport = try SourceProjectGenerator.buildAndVerify(
            project: mismatchProject,
            projectName: "StdinFileMismatchApp",
            facts: facts,
            originalBinaryURL: origBin,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )
        XCTAssertTrue(mismatchReport.buildSucceeded)
        XCTAssertEqual(mismatchReport.status, .buildVerified, "File output mismatch must prevent behaviorVerifiedBounded")
        let mismatchCase = try XCTUnwrap(mismatchReport.behaviorCases.first)
        XCTAssertFalse(mismatchCase.matched)
        XCTAssertEqual(mismatchCase.originalStdout, mismatchCase.rebuiltStdout)
        XCTAssertFalse(try XCTUnwrap(mismatchCase.fileComparisons.first).matched)
    }

    func testFortifiedLibcAndFloatShimsCompileCleanly() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinFortifiedShims-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let facts = FileFacts(
            name: "fortified_demo",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 2048,
            sha256: String(repeating: "d", count: 64),
            executableSHA256: nil,
            imageUUID: "44444444-4444-4444-4444-444444444444",
            entryFileOffset: 0x1000,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_cmp_int", "_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let cmpFn = GhidraFunction(
            name: "_cmp_int",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _cmp_int(const void *a, const void *b)",
            bodyBytes: 16,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "int _cmp_int(const void *a, const void *b) {\n    return (*(const int *)a) - (*(const int *)b);\n}"
        )
        let mainFn = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001040",
            imageRelativeOffset: "0x1040",
            signature: "int _main(void)",
            bodyBytes: 64,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int _main(void) {
                int vals[3] = {9, 2, 5};
                _qsort(vals, 3, sizeof(int), _cmp_int);
                char buf[64];
                ___memset_chk(buf, 0, sizeof(buf), sizeof(buf));
                float8 scaled = (float8)vals[0] * 1.5;
                ___snprintf_chk(buf, sizeof(buf), 0, sizeof(buf), "%d:%.1f", vals[0], scaled);
                _puts(buf);
                return 0;
            }
            """
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "fortified_demo",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [cmpFn, mainFn],
            sha256: facts.sha256
        )
        let generated = try SourceProjectGenerator.generate(
            projectName: "FortifiedShimsApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: scratch
        )
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "FortifiedShimsApp",
            facts: facts
        )
        XCTAssertTrue(report.buildSucceeded, "Fortified libc & float shims project failed to compile: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .buildVerified)

        let builtBin = scratch.appendingPathComponent("build/FortifiedShimsApp")
        let run = try ProcessRunner.run(builtBin.path, [], timeout: 15)
        XCTAssertEqual(run.status, 0)
        XCTAssertEqual(run.stdout, "2:3.0\n")
    }

    func testO2ComplexARM64SwitchQsortStructFormatRecoverBuildVerifyAndCleanRoomZIP() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real -O2 complex ARM64 Ghidra -> Source -> Build -> Verify -> Clean-Room ZIP E2E.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO2Complex-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let originalDir = scratch.appendingPathComponent("Original", isDirectory: true)
        let ghidraDir = scratch.appendingPathComponent("Ghidra", isDirectory: true)
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        let cleanRoomDir = scratch.appendingPathComponent("CleanRoom", isDirectory: true)
        try FileManager.default.createDirectory(at: originalDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: cleanRoomDir, withIntermediateDirectories: true)

        // Real -O2 ARM64 C program: switch dispatch + qsort comparator function pointer + struct array + snprintf formatting
        let cSource = originalDir.appendingPathComponent("o2_complex.c")
        let originalBinary = originalDir.appendingPathComponent("o2_complex")
        let programCode = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>

        typedef struct {
            int id;
            int weight;
        } Item;

        __attribute__((noinline))
        int compare_items(const void *a, const void *b) {
            const Item *ia = (const Item *)a;
            const Item *ib = (const Item *)b;
            if (ia->weight != ib->weight) {
                return ia->weight - ib->weight;
            }
            return ia->id - ib->id;
        }

        __attribute__((noinline))
        int transform_weight(int mode, int base) {
            switch (mode) {
                case 0: return base + 10;
                case 1: return base * 2 + 3;
                case 2: return (base ^ 0x15) + 7;
                case 3: return base * 3 - 5;
                case 4: return (base << 1) ^ 9;
                default: return base + 1;
            }
        }

        int main(int argc, char **argv) {
            int mode = (argc > 1) ? atoi(argv[1]) : 0;
            int seed = (argc > 2) ? atoi(argv[2]) : 5;
            Item *items = (Item *)malloc(5 * sizeof(Item));
            if (!items) return 1;
            for (int i = 0; i < 5; i++) {
                items[i].id = i + 1;
                items[i].weight = transform_weight((mode + i) % 6, seed + i * 3);
            }
            qsort(items, 5, sizeof(Item), compare_items);
            char summary[128];
            snprintf(summary, sizeof(summary), "min=%d:%d max=%d:%d sum=%d",
                     items[0].id, items[0].weight,
                     items[4].id, items[4].weight,
                     items[0].weight + items[1].weight + items[2].weight + items[3].weight + items[4].weight);
            printf("%s\\n", summary);
            free(items);
            return 0;
        }
        """
        try programCode.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O2", cSource.path, "-o", originalBinary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(originalBinary)
        let analysis = try GhidraAdapter.analyze(originalBinary, outputDirectory: ghidraDir)
        XCTAssertGreaterThanOrEqual(analysis.functions.count, 3)

        let generated = try SourceProjectGenerator.generate(
            projectName: "O2ComplexApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )
        let testInputs: [[String]] = [["0", "5"], ["1", "10"], ["2", "7"], ["4", "13"]]
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "O2ComplexApp",
            facts: facts,
            originalBinaryURL: originalBinary,
            behaviorTestArguments: testInputs,
            executionAuthorized: true,
            maxRepairIterations: 4
        )
        XCTAssertTrue(report.buildSucceeded, "-O2 complex ARM64 project failed to compile: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "-O2 behavior mismatch: \(report.behaviorCases)")
        for c in report.behaviorCases {
            XCTAssertTrue(c.matched, "Mismatch for \(c.arguments): orig=(\(c.originalExitCode), \(c.originalStdout)) vs rebuilt=(\(c.rebuiltExitCode), \(c.rebuiltStdout))")
        }

        // Export standalone ZIP & clean-room rebuild + verify_behavior.sh
        let standaloneZIP = scratch.appendingPathComponent("O2ComplexApp-RecoveredSource.zip")
        let zipMeta = try SourceProjectGenerator.exportStandaloneZIP(projectDirectory: recoveredDir, outputZIP: standaloneZIP)
        XCTAssertGreaterThan(zipMeta.bytes, 0)
        let unzip = try ProcessRunner.run("/usr/bin/unzip", ["-q", standaloneZIP.path, "-d", cleanRoomDir.path], timeout: 30)
        XCTAssertEqual(unzip.status, 0, unzip.stderr)
        let cleanProject = cleanRoomDir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let cleanBuild = try ProcessRunner.run("/usr/bin/make", ["-C", cleanProject.path], timeout: 60)
        XCTAssertEqual(cleanBuild.status, 0, cleanBuild.stdout + cleanBuild.stderr)
        let verifyScript = cleanProject.appendingPathComponent("tests/verify_behavior.sh")
        let scriptRun = try ProcessRunner.run("/bin/bash", [verifyScript.path], timeout: 30)
        XCTAssertEqual(scriptRun.status, 0, scriptRun.stdout + scriptRun.stderr)
    }

    func testPreSeededInputInPlaceMutationAndMultiFileSideEffectARM64() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run live Ghidra pre-seeded file-processor recovery.")
        }

        let fm = FileManager.default
        let scratch = fm.temporaryDirectory.appendingPathComponent("UnbinFileProcessor-\(UUID().uuidString)", isDirectory: true)
        let ghidraDir = scratch.appendingPathComponent("ghidra", isDirectory: true)
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        let cleanRoomDir = scratch.appendingPathComponent("CleanRoom", isDirectory: true)
        try fm.createDirectory(at: ghidraDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: cleanRoomDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: scratch) }

        let cSource = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>

        static unsigned int checksum_bytes(const unsigned char *buf, size_t n) {
            unsigned int h = 2166136261u;
            for (size_t i = 0; i < n; i++) {
                h ^= buf[i];
                h *= 16777619u;
            }
            return h;
        }

        int main(int argc, char **argv) {
            if (argc < 4) {
                fprintf(stderr, "usage: %s <input_mutate> <summary_out> <stale_remove>\\n", argv[0]);
                return 2;
            }
            FILE *inFile = fopen(argv[1], "rb");
            if (!inFile) {
                fprintf(stderr, "open_in_failed\\n");
                return 3;
            }
            unsigned char *buf = (unsigned char *)malloc(1024);
            if (!buf) {
                fclose(inFile);
                return 6;
            }
            size_t n = fread(buf, 1, 1023, inFile);
            fclose(inFile);
            buf[n] = '\\0';

            unsigned int sum = checksum_bytes(buf, n);
            int lines = 0;
            for (size_t i = 0; i < n; i++) {
                if (buf[i] == '\\n') lines++;
            }
            free(buf);

            FILE *mutFile = fopen(argv[1], "ab");
            if (!mutFile) {
                fprintf(stderr, "open_mut_failed\\n");
                return 4;
            }
            fprintf(mutFile, "CHECKSUM:%08x\\n", sum);
            fclose(mutFile);

            FILE *outFile = fopen(argv[2], "wb");
            if (!outFile) {
                fprintf(stderr, "open_out_failed\\n");
                return 5;
            }
            fprintf(outFile, "BYTES=%zu\\nLINES=%d\\nSUM=%08x\\n", n, lines, sum);
            fclose(outFile);

            remove(argv[3]);
            printf("PROCESSED:%zu:%d:%08x\\n", n, lines, sum);
            return 0;
        }
        """

        let sourceURL = scratch.appendingPathComponent("file_processor.c")
        let originalBinary = scratch.appendingPathComponent("file_processor")
        try cSource.write(to: sourceURL, atomically: true, encoding: .utf8)

        let compile = try ProcessRunner.run(
            "/usr/bin/clang",
            ["-arch", "arm64", "-O2", sourceURL.path, "-o", originalBinary.path],
            timeout: 30
        )
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(originalBinary)
        let ghidra = try GhidraAdapter.analyze(
            originalBinary,
            outputDirectory: ghidraDir,
            functionLimit: 20
        )

        let generated = try SourceProjectGenerator.generate(
            projectName: "FileProcessorApp",
            facts: facts,
            analysis: ghidra,
            outputDirectory: recoveredDir
        )

        let specs = [
            BehaviorTestSpec(
                arguments: [
                    "{{WORK_DIR}}/in/records.txt",
                    "{{WORK_DIR}}/summary.txt",
                    "{{WORK_DIR}}/in/stale.tmp"
                ],
                inputFiles: [
                    "in/records.txt": Data("alpha,10\nbeta,20\ngamma,30\n".utf8),
                    "in/stale.tmp": Data("remove-me".utf8)
                ],
                comparedOutputFiles: [
                    "in/records.txt",
                    "summary.txt",
                    "in/stale.tmp"
                ]
            ),
            BehaviorTestSpec(
                arguments: [
                    "{{WORK_DIR}}/missing.txt",
                    "{{WORK_DIR}}/summary.txt",
                    "{{WORK_DIR}}/in/stale.tmp"
                ],
                comparedOutputFiles: ["summary.txt"]
            )
        ]

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "FileProcessorApp",
            facts: facts,
            originalBinaryURL: originalBinary,
            behaviorTestSpecs: specs,
            executionAuthorized: true,
            maxRepairIterations: 4
        )
        XCTAssertTrue(report.buildSucceeded, "FileProcessorApp failed to compile: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "Behavior mismatch: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, 2)

        let firstCase = try XCTUnwrap(report.behaviorCases.first)
        XCTAssertTrue(firstCase.matched)
        XCTAssertEqual(firstCase.seededInputFiles, ["in/records.txt", "in/stale.tmp"])
        XCTAssertEqual(firstCase.fileComparisons.count, 3)

        let recordsCmp = try XCTUnwrap(firstCase.fileComparisons.first(where: { $0.relativePath == "in/records.txt" }))
        XCTAssertTrue(recordsCmp.matched)
        XCTAssertTrue(recordsCmp.originalExists && recordsCmp.rebuiltExists)
        XCTAssertGreaterThan(recordsCmp.rebuiltBytes, "alpha,10\nbeta,20\ngamma,30\n".utf8.count)

        let summaryCmp = try XCTUnwrap(firstCase.fileComparisons.first(where: { $0.relativePath == "summary.txt" }))
        XCTAssertTrue(summaryCmp.matched)
        XCTAssertTrue(summaryCmp.originalExists && summaryCmp.rebuiltExists)

        let staleCmp = try XCTUnwrap(firstCase.fileComparisons.first(where: { $0.relativePath == "in/stale.tmp" }))
        XCTAssertTrue(staleCmp.matched)
        XCTAssertFalse(staleCmp.originalExists)
        XCTAssertFalse(staleCmp.rebuiltExists)

        // Export standalone ZIP & clean-room rebuild + verify_behavior.sh (which must seed inputFiles itself)
        let standaloneZIP = scratch.appendingPathComponent("FileProcessorApp-RecoveredSource.zip")
        let zipMeta = try SourceProjectGenerator.exportStandaloneZIP(projectDirectory: recoveredDir, outputZIP: standaloneZIP)
        XCTAssertGreaterThan(zipMeta.bytes, 0)
        let unzip = try ProcessRunner.run("/usr/bin/unzip", ["-q", standaloneZIP.path, "-d", cleanRoomDir.path], timeout: 30)
        XCTAssertEqual(unzip.status, 0, unzip.stderr)
        let cleanProject = cleanRoomDir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let cleanBuild = try ProcessRunner.run("/usr/bin/make", ["-C", cleanProject.path], timeout: 60)
        XCTAssertEqual(cleanBuild.status, 0, cleanBuild.stdout + cleanBuild.stderr)
        let verifyScript = cleanProject.appendingPathComponent("tests/verify_behavior.sh")
        let scriptRun = try ProcessRunner.run("/bin/bash", [verifyScript.path], timeout: 30)
        XCTAssertEqual(scriptRun.status, 0, scriptRun.stdout + scriptRun.stderr)
        XCTAssertTrue(scriptRun.stdout.contains("[files verified]"))
    }

    @MainActor
    func testCoordinatorLoadRecoveredProjectReportAndBehaviorTestSpecs() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinCoordinatorRecovered-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)

        let projectDir = scratch.appendingPathComponent("DemoProject", isDirectory: true)
        let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let binURL = projectDir.appendingPathComponent("demo_bin")
        try Data("placeholder-binary".utf8).write(to: binURL)

        let facts = FileFacts(
            name: "demo_bin",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 18,
            sha256: String(repeating: "e", count: 64),
            executableSHA256: nil,
            imageUUID: "55555555-5555-5555-5555-555555555555",
            entryFileOffset: 0x1000,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let mainFn = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _main(void)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "int _main(void) {\n    puts(\"coordinator-ok\");\n    return 0;\n}"
        )
        let analysis = GhidraResult(
            schemaVersion: 2,
            program: "demo_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [mainFn],
            sha256: facts.sha256
        )
        try JSONEncoder.revo.encode(analysis).write(to: ghidraDir.appendingPathComponent("functions.json"))

        let store = ProjectStore(root: scratch)
        let coordinator = ResearchCoordinator(store: store)
        var project = StudyProject(
            id: UUID().uuidString,
            name: "DemoProject",
            originalName: "demo_bin",
            sourcePath: binURL.path,
            createdAt: .now,
            updatedAt: .now,
            state: .completed,
            depth: .standard,
            stage: "完成",
            stageDetail: "test",
            completedStages: ["Ghidra 反编译"],
            evidence: []
        )
        project.facts = facts
        coordinator.projects = [project]

        XCTAssertNil(coordinator.loadRecoveredProjectReport(projectID: project.id))

        let (report, zipURL) = try await coordinator.generateAndBuildRecoveredProject(
            projectID: project.id,
            behaviorTestSpecs: [BehaviorTestSpec(arguments: [], inputFiles: ["seed.txt": Data("hi".utf8)])],
            executionAuthorized: false
        )
        XCTAssertTrue(report.buildSucceeded)
        XCTAssertEqual(report.status, ReconstructionVerificationStatus.buildVerified)
        XCTAssertTrue(FileManager.default.fileExists(atPath: zipURL.path))

        let reloaded = try XCTUnwrap(coordinator.loadRecoveredProjectReport(projectID: project.id))
        XCTAssertEqual(reloaded.report.status, ReconstructionVerificationStatus.buildVerified)
        XCTAssertEqual(reloaded.report.recoveredFunctionCount, 1)
        XCTAssertEqual(reloaded.zipURL?.standardizedFileURL.path, zipURL.standardizedFileURL.path)
    }

    func testO2CrossFunctionRotationAndStateMachineRecoverBuildVerify() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real -O2 cross-function rotation & state-machine Ghidra recovery test.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO2CrossFn-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let originalDir = scratch.appendingPathComponent("Original", isDirectory: true)
        let ghidraDir = scratch.appendingPathComponent("Ghidra", isDirectory: true)
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        try FileManager.default.createDirectory(at: originalDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let cSource = originalDir.appendingPathComponent("o2_cross_fn.c")
        let originalBinary = originalDir.appendingPathComponent("o2_cross_fn")
        let programCode = """
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>

        static uint32_t mix_b(uint32_t v, int depth);

        __attribute__((noinline))
        static uint32_t rot32(uint32_t x, unsigned int r) {
            r &= 31U;
            return (x >> r) | (x << ((32U - r) & 31U));
        }

        __attribute__((noinline))
        static uint64_t rot64(uint64_t x, unsigned int r) {
            r &= 63U;
            return (x >> r) | (x << ((64U - r) & 63U));
        }

        __attribute__((noinline))
        static uint32_t mix_a(uint32_t v, int depth) {
            if (depth <= 0) {
                return v ^ 0x5a5a5a5aU;
            }
            uint32_t r = rot32(v + (uint32_t)depth * 17U, (unsigned int)(depth * 3 + 5));
            switch (r & 7U) {
                case 0: return mix_b(r ^ 0x11111111U, depth - 1);
                case 1: return mix_b(r + 0x22222222U, depth - 1);
                case 2: return mix_b(rot32(r, 7U), depth - 1);
                case 3: return mix_b(r * 3U + 1U, depth - 1);
                case 4: return mix_b((r >> 2) ^ (r << 5), depth - 1);
                case 5: return mix_b(r - 0x13579bdfU, depth - 1);
                case 6: return mix_b(rot32(r ^ 0xa5a5U, 13U), depth - 1);
                default: return mix_b(r + 0x9e3779b9U, depth - 1);
            }
        }

        __attribute__((noinline))
        static uint32_t mix_b(uint32_t v, int depth) {
            if (depth <= 0) {
                return rot32(v, 11U) + 7U;
            }
            uint32_t next = (v ^ 0x3c6ef372U) + rot32(v, 9U);
            return mix_a(next, depth - 1);
        }

        int main(int argc, char **argv) {
            uint32_t seed = (argc > 1) ? (uint32_t)strtoul(argv[1], NULL, 10) : 42U;
            int depth = (argc > 2) ? atoi(argv[2]) : 4;
            if (depth < 0) depth = 0;
            if (depth > 16) depth = 16;
            uint32_t out32 = mix_a(seed, depth);
            uint64_t wide = ((uint64_t)out32 << 32) | (uint64_t)(seed ^ 0xdeadbeefU);
            uint64_t out64 = rot64(wide, (unsigned int)(depth + 13));
            printf("out32=%08x out64=%016llx\\n", out32, (unsigned long long)out64);
            return (int)(out32 & 3U);
        }
        """
        try programCode.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O2", cSource.path, "-o", originalBinary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(originalBinary)
        let analysis = try GhidraAdapter.analyze(originalBinary, outputDirectory: ghidraDir)
        XCTAssertGreaterThanOrEqual(analysis.functions.count, 4)

        let generated = try SourceProjectGenerator.generate(
            projectName: "O2CrossFnApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )
        let testInputs: [[String]] = [["42", "4"], ["0", "0"], ["123456", "7"], ["999999", "12"]]
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "O2CrossFnApp",
            facts: facts,
            originalBinaryURL: originalBinary,
            behaviorTestArguments: testInputs,
            executionAuthorized: true,
            maxRepairIterations: 4
        )
        XCTAssertTrue(report.buildSucceeded, "-O2 cross-function project failed to compile: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "-O2 cross-function behavior mismatch: \(report.behaviorCases)")
        for c in report.behaviorCases {
            XCTAssertTrue(c.matched, "Mismatch for \(c.arguments): orig=(\(c.originalExitCode), \(c.originalStdout)) vs rebuilt=(\(c.rebuiltExitCode), \(c.rebuiltStdout))")
        }
    }

    func testLinkerMachOLeadingUnderscoreAutoRepairAndRotateShims() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinLdRepair-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)

        // Simulate Ghidra pseudocode calling an unmapped POSIX/libc symbol `_strtoumax` (not in commonLibc)
        // plus Ghidra ROR4/ROL4/ROR8/ROL8 intrinsics.
        let fn = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _main(int argc, char **argv)",
            bodyBytes: 128,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int _main(int param_1, long param_2) {
                uint32_t a = ROR4(0x12345678U, 8);
                uint32_t b = ROL4(a, 8);
                uint64_t c = ROR8(0x0123456789abcdefULL, 16);
                uint64_t d = ROL8(c, 16);
                long v = _labs(-42L);
                /* Unmapped Mach-O leading-underscore libc call repaired by Repair 9 */
                unsigned long m = _strtoul("123", (char **)0, 10);
                int eq = _bcmp("ab", "ab", 2);
                (void)param_1; (void)param_2;
                printf("%x %llx %ld %lu %d\\n", b, (unsigned long long)d, v, m, eq);
                return 0;
            }
            """
        )
        let facts = FileFacts(
            name: "ld_repair_bin",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 1024,
            sha256: String(repeating: "a", count: 64),
            executableSHA256: nil,
            imageUUID: "55555555-5555-5555-5555-555555555555",
            entryFileOffset: 0x1000,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "ld_repair_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [fn],
            sha256: facts.sha256,
            analysisArchitecture: "arm64",
            analysisSliceSHA256: facts.sha256
        )

        let generated = try SourceProjectGenerator.generate(
            projectName: "LdRepairApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "LdRepairApp",
            facts: facts,
            executionAuthorized: false,
            maxRepairIterations: 3
        )
        XCTAssertTrue(report.buildSucceeded, "Expected linker Mach-O underscore repair to succeed: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .buildVerified)
        let repaired = report.repairAttempts.flatMap(\.appliedRepairs)
        XCTAssertTrue(repaired.contains(where: { $0.contains("`_bcmp` -> `bcmp`") }), "Expected Repair 9 to strip `_bcmp`, got: \(repaired)")
    }

    func testIndirectCallCodeTypedefAndCrossModulePrototypeCompilation() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinIndirectCall-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)

        let fnAdd = GhidraFunction(
            name: "_op_add",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "long _op_add(long param_1, long param_2)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            long _op_add(long param_1, long param_2) {
                return param_1 + param_2;
            }
            """
        )
        let fnApply = GhidraFunction(
            name: "_apply_cb",
            entryAddress: "0x100001020",
            imageRelativeOffset: "0x1020",
            signature: "long _apply_cb(code *param_1, long param_2, long param_3)",
            bodyBytes: 48,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            long _apply_cb(code *param_1, long param_2, long param_3) {
                long r1;
                long r2;
                r1 = (*param_1)(param_2, param_3);
                r2 = (*(code *)param_1)(r1, 5);
                return r2;
            }
            """
        )
        let fnMain = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001060",
            imageRelativeOffset: "0x1060",
            signature: "int _main(int param_1, char **param_2)",
            bodyBytes: 64,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: ["0x100001020"],
            pseudocode: """
            int _main(int param_1, char **param_2) {
                long v;
                (void)param_1;
                (void)param_2;
                v = _apply_cb((code *)_op_add, 10, 20);
                _printf("res=%ld\\n", v);
                return (int)(v & 0x7f);
            }
            """
        )
        let facts = FileFacts(
            name: "indirect_call_bin",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 2048,
            sha256: String(repeating: "b", count: 64),
            executableSHA256: nil,
            imageUUID: "66666666-6666-6666-6666-666666666666",
            entryFileOffset: 0x1060,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_op_add", "_apply_cb", "_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "indirect_call_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [fnAdd, fnApply, fnMain],
            sha256: facts.sha256,
            analysisArchitecture: "arm64",
            analysisSliceSHA256: facts.sha256
        )

        let generated = try SourceProjectGenerator.generate(
            projectName: "IndirectCallApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )
        let header = try String(contentsOf: generated.headerURL, encoding: .utf8)
        XCTAssertTrue(header.contains("typedef int64_t code();"), "recovered.h must define `code` as a callable function type")
        XCTAssertTrue(header.contains("long op_add(long param_1, long param_2);"))
        XCTAssertTrue(header.contains("long apply_cb(code *param_1, long param_2, long param_3);"))
        XCTAssertTrue(header.contains("int unbin_recovered_main(int param_1, char **param_2);"))

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "IndirectCallApp",
            facts: facts,
            executionAuthorized: false,
            maxRepairIterations: 2
        )
        XCTAssertTrue(report.buildSucceeded, "Expected indirect-call project to compile cleanly: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .buildVerified)

        // Execute the freshly compiled owned binary to confirm the indirect calls return (10 + 20) + 5 = 35.
        let builtBin = recoveredDir.appendingPathComponent("build/IndirectCallApp")
        let run = try ProcessRunner.run(builtBin.path, [], timeout: 10)
        XCTAssertEqual(run.status, 35)
        XCTAssertEqual(run.stdout, "res=35\n")
    }

    func testO2FunctionPointerIndirectCallAndCallbackRecoverBuildVerify() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real ARM64 -O2 function-pointer indirect-call recovery test.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO2FnPtr-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let originalDir = scratch.appendingPathComponent("Original", isDirectory: true)
        let ghidraDir = scratch.appendingPathComponent("Ghidra", isDirectory: true)
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        try FileManager.default.createDirectory(at: originalDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let cSource = originalDir.appendingPathComponent("o2_fnptr.c")
        let originalBinary = originalDir.appendingPathComponent("o2_fnptr")
        let programCode = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <stdint.h>

        typedef int64_t (*binop_fn)(int64_t, int64_t);

        __attribute__((noinline))
        int64_t op_add(int64_t a, int64_t b) { return a + b; }

        __attribute__((noinline))
        int64_t op_sub(int64_t a, int64_t b) { return a - b; }

        __attribute__((noinline))
        int64_t op_mul(int64_t a, int64_t b) { return a * b; }

        __attribute__((noinline))
        int64_t op_xor(int64_t a, int64_t b) { return (a ^ b) + 17; }

        __attribute__((noinline))
        int64_t apply_twice(binop_fn fn, int64_t a, int64_t b) {
            int64_t first = fn(a, b);
            return fn(first, b + 1);
        }

        int main(int argc, char **argv) {
            int mode = (argc > 1) ? atoi(argv[1]) : 0;
            int64_t a = (argc > 2) ? strtoll(argv[2], NULL, 10) : 10;
            int64_t b = (argc > 3) ? strtoll(argv[3], NULL, 10) : 3;
            binop_fn fn = op_xor;
            if ((mode & 3) == 0) {
                fn = op_add;
            } else if ((mode & 3) == 1) {
                fn = op_sub;
            } else if ((mode & 3) == 2) {
                fn = op_mul;
            }
            int64_t res = apply_twice(fn, a, b);
            printf("mode=%d a=%lld b=%lld res=%lld\\n", mode & 3, (long long)a, (long long)b, (long long)res);
            return (int)(res & 0x3f);
        }
        """
        try programCode.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O2", cSource.path, "-o", originalBinary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(originalBinary)
        let analysis = try GhidraAdapter.analyze(originalBinary, outputDirectory: ghidraDir)
        XCTAssertGreaterThanOrEqual(analysis.functions.count, 6)

        let generated = try SourceProjectGenerator.generate(
            projectName: "O2FnPtrApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )
        let specs: [BehaviorTestSpec] = [
            BehaviorTestSpec(arguments: ["0", "10", "3"]),
            BehaviorTestSpec(arguments: ["1", "25", "7"]),
            BehaviorTestSpec(arguments: ["2", "4", "5"]),
            BehaviorTestSpec(arguments: ["3", "42", "9"])
        ]
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "O2FnPtrApp",
            facts: facts,
            originalBinaryURL: originalBinary,
            behaviorTestSpecs: specs,
            executionAuthorized: true,
            maxRepairIterations: 3
        )
        XCTAssertTrue(report.buildSucceeded, "O2 function-pointer fixture failed to build: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "Expected behaviorVerifiedBounded, got \(report.status); cases: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, specs.count)
        for c in report.behaviorCases {
            XCTAssertTrue(c.matched, "Mismatch for \(c.arguments): orig=(\(c.originalExitCode), \(c.originalStdout)) vs rebuilt=(\(c.rebuiltExitCode), \(c.rebuiltStdout))")
        }
    }

    func testO2StructNestedArrayAliasAndGlobalStateRecoverBuildVerify() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real ARM64 -O2 struct/nested-array/alias/global-state recovery test.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO2GlobalStruct-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let originalDir = scratch.appendingPathComponent("Original", isDirectory: true)
        let ghidraDir = scratch.appendingPathComponent("Ghidra", isDirectory: true)
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        try FileManager.default.createDirectory(at: originalDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let cSource = originalDir.appendingPathComponent("o2_global_struct.c")
        let originalBinary = originalDir.appendingPathComponent("o2_global_struct")
        let programCode = """
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>

        struct Slot {
            uint32_t tag;
            uint32_t values[4];
        };

        struct Registry {
            uint32_t ops;
            struct Slot slots[4];
        };

        static struct Registry g_registry;

        __attribute__((noinline))
        static void init_registry(uint32_t seed) {
            g_registry.ops = 0;
            for (uint32_t i = 0; i < 4; i++) {
                g_registry.slots[i].tag = (seed + i * 13U) ^ 0x55U;
                for (uint32_t j = 0; j < 4; j++) {
                    g_registry.slots[i].values[j] = seed * (i + 1U) + j * 7U + 3U;
                }
            }
        }

        __attribute__((noinline))
        static void mutate_aliased(struct Slot *slot, uint32_t *alias_elem, uint32_t delta) {
            slot->tag ^= (delta + 0x11U);
            *alias_elem += delta * 3U;
            slot->values[0] += *alias_elem;
            g_registry.ops += 1U;
        }

        __attribute__((noinline))
        static uint32_t fold_registry(void) {
            uint32_t acc = g_registry.ops * 31U;
            for (uint32_t i = 0; i < 4; i++) {
                acc = (acc * 131U) ^ g_registry.slots[i].tag;
                for (uint32_t j = 0; j < 4; j++) {
                    acc += g_registry.slots[i].values[j] * (j + 1U);
                }
            }
            return acc;
        }

        int main(int argc, char **argv) {
            uint32_t seed = (argc > 1) ? (uint32_t)strtoul(argv[1], NULL, 10) : 7U;
            uint32_t idx = (argc > 2) ? ((uint32_t)atoi(argv[2]) & 3U) : 1U;
            uint32_t delta = (argc > 3) ? (uint32_t)strtoul(argv[3], NULL, 10) : 5U;

            init_registry(seed);
            mutate_aliased(&g_registry.slots[idx], &g_registry.slots[idx].values[2], delta);
            mutate_aliased(&g_registry.slots[(idx + 1U) & 3U], &g_registry.slots[idx].values[0], delta + 2U);

            uint32_t folded = fold_registry();
            printf("ops=%u tag=%u v0=%u folded=%08x\\n",
                   g_registry.ops,
                   g_registry.slots[idx].tag,
                   g_registry.slots[idx].values[0],
                   folded);
            return (int)(folded & 0x3fU);
        }
        """
        try programCode.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O2", cSource.path, "-o", originalBinary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(originalBinary)
        let analysis = try GhidraAdapter.analyze(originalBinary, outputDirectory: ghidraDir)
        XCTAssertGreaterThanOrEqual(analysis.functions.count, 4)

        let generated = try SourceProjectGenerator.generate(
            projectName: "O2GlobalStructApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir,
            sourceBinaryURL: originalBinary
        )
        let specs: [BehaviorTestSpec] = [
            BehaviorTestSpec(arguments: ["7", "1", "5"]),
            BehaviorTestSpec(arguments: ["0", "0", "1"]),
            BehaviorTestSpec(arguments: ["42", "3", "19"]),
            BehaviorTestSpec(arguments: ["1234", "2", "77"])
        ]
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "O2GlobalStructApp",
            facts: facts,
            originalBinaryURL: originalBinary,
            behaviorTestSpecs: specs,
            executionAuthorized: true,
            maxRepairIterations: 4
        )
        XCTAssertTrue(report.buildSucceeded, "O2 global-struct fixture failed to build: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "Expected behaviorVerifiedBounded, got \(report.status); cases: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, specs.count)
        for c in report.behaviorCases {
            XCTAssertTrue(c.matched, "Mismatch for \(c.arguments): orig=(\(c.originalExitCode), \(c.originalStdout)) vs rebuilt=(\(c.rebuiltExitCode), \(c.rebuiltStdout))")
        }
    }

    func testAddressMappedContiguousGlobalMemoryAndOverlappingSymbols() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinContiguousGlobals-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)

        // Simulates Ghidra's overlapping 64-bit `_DAT_*` writes and 32-bit `DAT_*` reads + pointer-arithmetic indexing.
        let fnMain = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _main(void)",
            bodyBytes: 96,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int _main(void) {
                _DAT_100008004 = CONCAT44(200, 100);
                DAT_100008018 = 300;
                uint32_t *slot1 = &DAT_100008004 + 5;
                *slot1 = *slot1 + 50;
                _printf("a=%u b=%u c=%u\\n", DAT_100008004, DAT_100008008, (&DAT_100008004)[5]);
                return 0;
            }
            """
        )
        let facts = FileFacts(
            name: "contiguous_globals_bin",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 1024,
            sha256: String(repeating: "c", count: 64),
            executableSHA256: nil,
            imageUUID: "77777777-7777-7777-7777-777777777777",
            entryFileOffset: 0x1000,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "contiguous_globals_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [fnMain],
            sha256: facts.sha256,
            analysisArchitecture: "arm64",
            analysisSliceSHA256: facts.sha256
        )

        let generated = try SourceProjectGenerator.generate(
            projectName: "ContiguousGlobalsApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )
        let header = try String(contentsOf: generated.headerURL, encoding: .utf8)
        XCTAssertTrue(header.contains("extern uint8_t unbin_mem_100008000["), "Expected contiguous buffer declaration in recovered.h")
        XCTAssertTrue(header.contains("#define _DAT_100008004 (*(uint64_t *)(unbin_mem_100008000 + 0x4))"))
        XCTAssertTrue(header.contains("#define DAT_100008004 (*(uint32_t *)(unbin_mem_100008000 + 0x4))"))
        XCTAssertTrue(header.contains("#define DAT_100008008 (*(uint32_t *)(unbin_mem_100008000 + 0x8))"))

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "ContiguousGlobalsApp",
            facts: facts,
            executionAuthorized: false,
            maxRepairIterations: 2
        )
        XCTAssertTrue(report.buildSucceeded, "Expected contiguous-globals project to compile cleanly: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .buildVerified)

        let builtBin = recoveredDir.appendingPathComponent("build/ContiguousGlobalsApp")
        let run = try ProcessRunner.run(builtBin.path, [], timeout: 10)
        XCTAssertEqual(run.status, 0)
        XCTAssertEqual(run.stdout, "a=100 b=200 c=350\n")
    }

    func testO2ErrorBranchEarlyReturnAndExceptionBoundaryRecoverBuildVerify() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real -O2 error-branch / early-return / exception-boundary Ghidra recovery test.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO2ErrorBranch-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let originalDir = scratch.appendingPathComponent("Original", isDirectory: true)
        let ghidraDir = scratch.appendingPathComponent("Ghidra", isDirectory: true)
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        try FileManager.default.createDirectory(at: originalDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let cSource = originalDir.appendingPathComponent("o2_error_branch.c")
        let originalBinary = originalDir.appendingPathComponent("o2_error_branch")
        let programCode = """
        #include <errno.h>
        #include <limits.h>
        #include <setjmp.h>
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>

        static jmp_buf g_trap_env;

        __attribute__((noinline))
        static int parse_bounded_i32(const char *text, int *out_val) {
            if (!text || text[0] == '\\0') {
                return -1;
            }
            errno = 0;
            char *end = NULL;
            long v = strtol(text, &end, 10);
            if (errno == ERANGE || v < -100000L || v > 100000L) {
                return -2;
            }
            if (!end || *end != '\\0') {
                return -3;
            }
            *out_val = (int)v;
            return 0;
        }

        __attribute__((noinline))
        static int checked_divide_or_trap(int num, int den) {
            if (den == 0) {
                longjmp(g_trap_env, 17);
            }
            if (num < 0 && den < 0) {
                longjmp(g_trap_env, 19);
            }
            return (num * 10) / den;
        }

        int main(int argc, char **argv) {
            if (argc < 3) {
                fprintf(stderr, "err:usage\\n");
                return 2;
            }
            int a = 0;
            int b = 0;
            int rc = 0;
            int *buf = (int *)malloc(4 * sizeof(int));
            if (!buf) {
                fprintf(stderr, "err:oom\\n");
                return 9;
            }

            int pa = parse_bounded_i32(argv[1], &a);
            if (pa != 0) {
                fprintf(stderr, "err:arg1=%d\\n", pa);
                rc = 3;
                goto cleanup;
            }
            int pb = parse_bounded_i32(argv[2], &b);
            if (pb != 0) {
                fprintf(stderr, "err:arg2=%d\\n", pb);
                rc = 4;
                goto cleanup;
            }

            int trap_code = setjmp(g_trap_env);
            if (trap_code != 0) {
                fprintf(stderr, "err:trap=%d\\n", trap_code);
                rc = trap_code;
                goto cleanup;
            }

            buf[0] = checked_divide_or_trap(a, b);
            buf[1] = a + b;
            printf("ok:%d:%d\\n", buf[0], buf[1]);
            rc = 0;

        cleanup:
            free(buf);
            return rc;
        }
        """
        try programCode.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O2", cSource.path, "-o", originalBinary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(originalBinary)
        let analysis = try GhidraAdapter.analyze(originalBinary, outputDirectory: ghidraDir)
        XCTAssertGreaterThanOrEqual(analysis.functions.count, 3)

        let generated = try SourceProjectGenerator.generate(
            projectName: "O2ErrorBranchApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir,
            sourceBinaryURL: originalBinary
        )
        let testInputs: [[String]] = [
            ["42", "6"],                       // normal path -> exit 0
            ["42"],                            // usage early return -> exit 2 + stderr
            ["999999999999999999999", "5"],    // ERANGE overflow -> exit 3 + stderr
            ["12", "abc"],                     // syntax error -> exit 4 + stderr
            ["10", "0"],                       // longjmp trap 17 -> exit 17 + stderr
            ["-5", "-2"]                       // longjmp trap 19 -> exit 19 + stderr
        ]
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "O2ErrorBranchApp",
            facts: facts,
            originalBinaryURL: originalBinary,
            behaviorTestArguments: testInputs,
            executionAuthorized: true,
            maxRepairIterations: 4
        )
        XCTAssertTrue(report.buildSucceeded, "-O2 error-branch project failed to compile: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "-O2 error-branch behavior mismatch: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, testInputs.count)
        for c in report.behaviorCases {
            XCTAssertTrue(c.matched, "Mismatch for \(c.arguments): orig=(\(c.originalExitCode), out=\(c.originalStdout), err=\(c.originalStderr)) vs rebuilt=(\(c.rebuiltExitCode), out=\(c.rebuiltStdout), err=\(c.rebuiltStderr))")
        }
    }

    func testErrorBranchAutoRepairDoesNotMaskUnrecoverableFailure() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinNoMask-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)

        // Genuine unrecoverable syntax/semantic error must NOT be masked as buildVerified.
        let brokenMain = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _main(void)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int _main(void) {
                int x = ;
                return x;
            }
            """
        )
        let facts = FileFacts(
            name: "broken_bin",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 512,
            sha256: String(repeating: "d", count: 64),
            executableSHA256: nil,
            imageUUID: "88888888-8888-8888-8888-888888888888",
            entryFileOffset: 0x1000,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "broken_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [brokenMain],
            sha256: facts.sha256,
            analysisArchitecture: "arm64",
            analysisSliceSHA256: facts.sha256
        )
        let generated = try SourceProjectGenerator.generate(
            projectName: "BrokenApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "BrokenApp",
            facts: facts,
            executionAuthorized: false,
            maxRepairIterations: 3
        )
        XCTAssertFalse(report.buildSucceeded)
        XCTAssertEqual(report.status, .partiallyReconstructed)
        XCTAssertEqual(report.repairAttempts.count, 1, "Unrepairable error must stop immediately instead of looping or masking")
        XCTAssertTrue(report.repairAttempts[0].appliedRepairs.isEmpty)
        XCTAssertTrue(report.notes.contains(where: { $0.contains("Automatic build failed") }))
    }

    func testBehaviorComparisonEdgeCasesArgsStdinEnvExitCodesAndOutputSequences() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoBehaviorEdges-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let origC = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>

        int main(int argc, char **argv) {
            const char *mode = getenv("UNBIN_MODE");
            const char *prefix = getenv("UNBIN_PREFIX");
            if (!prefix) prefix = "";
            if (argc < 2) {
                fprintf(stderr, "usage: missing mode\\n");
                return 2;
            }
            if (strcmp(argv[1], "read") == 0) {
                char buf[128];
                int lines = 0;
                while (fgets(buf, sizeof(buf), stdin) != NULL) {
                    lines++;
                    fprintf(stdout, "%sL%d:%s", prefix, lines, buf);
                    fprintf(stderr, "err:%d\\n", lines);
                }
                if (lines == 0) {
                    fprintf(stderr, "eof-empty\\n");
                    return 7;
                }
                return (mode && strcmp(mode, "strict") == 0) ? 42 : 0;
            }
            printf("argc=%d arg1=%s arg2=%s mode=%s\\n",
                   argc, argv[1], argc > 2 ? argv[2] : "<none>", mode ? mode : "<unset>");
            return (mode && strcmp(mode, "empty-ok") == 0) ? 0 : 3;
        }
        """
        let origSrc = tempDir.appendingPathComponent("orig.c")
        let origBin = tempDir.appendingPathComponent("orig_bin")
        try origC.write(to: origSrc, atomically: true, encoding: .utf8)
        let compileOrig = try ProcessRunner.run("/usr/bin/clang", ["-O2", origSrc.path, "-o", origBin.path], timeout: 30)
        XCTAssertEqual(compileOrig.status, 0, compileOrig.stderr)

        let facts = try StaticAnalyzer.inspect(origBin)
        let origHash = facts.sha256

        let specs: [BehaviorTestSpec] = [
            BehaviorTestSpec(arguments: []),
            BehaviorTestSpec(arguments: ["read"], stdin: ""),
            BehaviorTestSpec(
                arguments: ["read"],
                stdin: "alpha\nbeta\n",
                environment: ["UNBIN_MODE": "strict", "UNBIN_PREFIX": "p: "]
            ),
            BehaviorTestSpec(
                arguments: ["--tag", "hello world $HOME"],
                environment: ["UNBIN_MODE": "empty-ok"]
            ),
            BehaviorTestSpec(
                arguments: ["--tag", "plain"],
                environment: ["UNBIN_MODE": ""]
            )
        ]

        // 1. Exact matching recovered binary -> behaviorVerifiedBounded + standalone verify_behavior.sh passes
        let matchFn = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _main(int argc, char **argv)",
            bodyBytes: 128,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: origC.replacingOccurrences(of: "int main(", with: "int _main(")
        )
        let matchAnalysis = GhidraResult(
            schemaVersion: 1,
            program: "orig_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [matchFn],
            sha256: origHash,
            analysisArchitecture: "arm64",
            analysisSliceSHA256: origHash
        )
        let matchDir = tempDir.appendingPathComponent("MatchProj", isDirectory: true)
        let matchProject = try SourceProjectGenerator.generate(
            projectName: "EdgeMatch",
            facts: facts,
            analysis: matchAnalysis,
            outputDirectory: matchDir
        )
        let matchReport = try SourceProjectGenerator.buildAndVerify(
            project: matchProject,
            projectName: "EdgeMatch",
            facts: facts,
            originalBinaryURL: origBin,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )
        XCTAssertTrue(matchReport.buildSucceeded)
        XCTAssertEqual(matchReport.status, .behaviorVerifiedBounded)
        XCTAssertEqual(matchReport.behaviorCases.count, specs.count)
        XCTAssertTrue(matchReport.behaviorCases.allSatisfy(\.matched))
        XCTAssertEqual(matchReport.behaviorCases.map(\.rebuiltExitCode), [2, 7, 42, 0, 3])
        XCTAssertEqual(matchReport.behaviorCases[2].environment["UNBIN_MODE"], "strict")
        XCTAssertEqual(matchReport.behaviorCases[2].rebuiltStdout, "p: L1:alpha\np: L2:beta\n")
        XCTAssertEqual(matchReport.behaviorCases[2].rebuiltStderr, "err:1\nerr:2\n")

        let verifyScript = matchDir.appendingPathComponent("tests/verify_behavior.sh")
        XCTAssertTrue(FileManager.default.fileExists(atPath: verifyScript.path))
        let scriptRun = try ProcessRunner.run("/bin/bash", [verifyScript.path], timeout: 15)
        XCTAssertEqual(scriptRun.status, 0, "verify_behavior.sh failed: \(scriptRun.stdout)\n\(scriptRun.stderr)")

        // 2. Subtly diverging recovered binary (ignores UNBIN_MODE=strict exit code) -> buildVerified, not behaviorVerifiedBounded
        let divergeC = origC.replacingOccurrences(of: "? 42 : 0;", with: "? 41 : 0;")
        let divergeFn = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int _main(int argc, char **argv)",
            bodyBytes: 128,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: divergeC.replacingOccurrences(of: "int main(", with: "int _main(")
        )
        let divergeAnalysis = GhidraResult(
            schemaVersion: 1,
            program: "orig_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [divergeFn],
            sha256: origHash,
            analysisArchitecture: "arm64",
            analysisSliceSHA256: origHash
        )
        let divergeDir = tempDir.appendingPathComponent("DivergeProj", isDirectory: true)
        let divergeProject = try SourceProjectGenerator.generate(
            projectName: "EdgeDiverge",
            facts: facts,
            analysis: divergeAnalysis,
            outputDirectory: divergeDir
        )
        let divergeReport = try SourceProjectGenerator.buildAndVerify(
            project: divergeProject,
            projectName: "EdgeDiverge",
            facts: facts,
            originalBinaryURL: origBin,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )
        XCTAssertTrue(divergeReport.buildSucceeded)
        XCTAssertEqual(divergeReport.status, .buildVerified)
        XCTAssertEqual(divergeReport.behaviorCases.map(\.matched), [true, true, false, true, true])
        XCTAssertEqual(divergeReport.behaviorCases[2].originalExitCode, 42)
        XCTAssertEqual(divergeReport.behaviorCases[2].rebuiltExitCode, 41)
        XCTAssertFalse(FileManager.default.fileExists(atPath: divergeDir.appendingPathComponent("tests/verify_behavior.sh").path))

        // 3. Backward-compatible JSON decoding for legacy BehaviorComparisonCase without "environment"
        let legacyJSON = """
        {
          "arguments": ["a"],
          "originalExitCode": 0,
          "rebuiltExitCode": 0,
          "originalStdout": "ok\\n",
          "rebuiltStdout": "ok\\n",
          "matched": true
        }
        """
        let decodedLegacy = try JSONDecoder().decode(BehaviorComparisonCase.self, from: Data(legacyJSON.utf8))
        XCTAssertEqual(decodedLegacy.environment, [:])
        XCTAssertEqual(decodedLegacy.stdin, "")
        XCTAssertTrue(decodedLegacy.matched)
    }

    func testO2ArgsStdinEnvironmentAndExitCodeSequenceRecoverBuildVerify() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run real Ghidra ARM64 -O2 env/stdin/exit-code verification")
        }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("RevoO2EnvStdin-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let cSource = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>

        int main(int argc, char **argv) {
            const char *env_mode = getenv("UNBIN_MODE");
            if (argc < 2) {
                fprintf(stderr, "err:noargs\\n");
                return 3;
            }
            if (strcmp(argv[1], "pipe") == 0) {
                char line[64];
                int count = 0;
                while (fgets(line, sizeof(line), stdin) != NULL) {
                    count++;
                    fprintf(stdout, "out:%d:%s", count, line);
                    fprintf(stderr, "seq:%d\\n", count);
                }
                if (count == 0) {
                    fprintf(stderr, "err:eof\\n");
                    return 5;
                }
                return (env_mode != NULL && strcmp(env_mode, "strict") == 0) ? 9 : 0;
            }
            fprintf(stdout, "arg=%s mode=%s\\n", argv[1], env_mode ? env_mode : "none");
            return 0;
        }
        """
        let srcURL = tempDir.appendingPathComponent("o2_env_stdin.c")
        let binURL = tempDir.appendingPathComponent("o2_env_stdin")
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/clang", ["-O2", srcURL.path, "-o", binURL.path], timeout: 30)
        XCTAssertEqual(compile.status, 0, "clang -O2 failed: \(compile.stderr)")

        let facts = try StaticAnalyzer.inspect(binURL)
        let projectDir = tempDir.appendingPathComponent("GhidraProject", isDirectory: true)
        let ghidra = try GhidraAdapter.analyze(binURL, outputDirectory: projectDir)

        let recoveredDir = tempDir.appendingPathComponent("RecoveredO2EnvStdin", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "O2EnvStdin",
            facts: facts,
            analysis: ghidra,
            outputDirectory: recoveredDir,
            sourceBinaryURL: binURL
        )

        let specs: [BehaviorTestSpec] = [
            BehaviorTestSpec(arguments: []),
            BehaviorTestSpec(arguments: ["pipe"], stdin: ""),
            BehaviorTestSpec(arguments: ["pipe"], stdin: "one\ntwo\n", environment: ["UNBIN_MODE": "strict"]),
            BehaviorTestSpec(arguments: ["pipe"], stdin: "solo\n"),
            BehaviorTestSpec(arguments: ["hello world"], environment: ["UNBIN_MODE": "custom"])
        ]
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "O2EnvStdin",
            facts: facts,
            originalBinaryURL: binURL,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )
        XCTAssertTrue(report.buildSucceeded, "Build failed: \(report.repairAttempts.map(\.diagnostics).joined(separator: "\n"))")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "Cases: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, specs.count)
        XCTAssertTrue(report.behaviorCases.allSatisfy(\.matched))
        XCTAssertEqual(report.behaviorCases.map(\.rebuiltExitCode), [3, 5, 9, 0, 0])

        let verifyScript = recoveredDir.appendingPathComponent("tests/verify_behavior.sh")
        XCTAssertTrue(FileManager.default.fileExists(atPath: verifyScript.path))
        let scriptRun = try ProcessRunner.run("/bin/bash", [verifyScript.path], timeout: 15)
        XCTAssertEqual(scriptRun.status, 0, "verify_behavior.sh failed: \(scriptRun.stdout)\n\(scriptRun.stderr)")
    }

    func testFileSideEffectPathSanitizationAndIsolationBoundaries() throws {
        // 1. Direct path sanitization boundary checks
        XCTAssertEqual(SourceProjectGenerator.sanitizeRelativeWorkPath("a/b/c.txt"), "a/b/c.txt")
        XCTAssertEqual(SourceProjectGenerator.sanitizeRelativeWorkPath("state.dat"), "state.dat")
        XCTAssertEqual(SourceProjectGenerator.sanitizeRelativeWorkPath("dir//sub/file.bin"), "dir/sub/file.bin")
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath(""))
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath("   "))
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath("/etc/passwd"))
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath("../escape.txt"))
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath("in/../../secret.txt"))
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath("./local.txt"))
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath("in/sub/./file.txt"))
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath("in\\windows.txt"))
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath("bad\0null.txt"))
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath("bad\nline.txt"))
        XCTAssertNil(SourceProjectGenerator.sanitizeRelativeWorkPath("bad\rcr.txt"))

        // 2. Build a tiny binary that creates a symlink escape when asked, and normal files otherwise
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinFileIsolation-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let cSource = #"""
        #include <stdio.h>
        #include <string.h>
        #include <unistd.h>

        int main(int argc, char **argv) {
            if (argc >= 3 && strcmp(argv[1], "symlink") == 0) {
                char linkpath[512];
                snprintf(linkpath, sizeof(linkpath), "%s/escape_link", argv[2]);
                symlink("/etc/hosts", linkpath);
                puts("linked");
                return 0;
            }
            puts("noop");
            return 0;
        }
        """#
        let srcURL = tempDir.appendingPathComponent("iso.c")
        let binURL = tempDir.appendingPathComponent("iso_bin")
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/clang", ["-O2", srcURL.path, "-o", binURL.path], timeout: 30)
        XCTAssertEqual(cc.status, 0, cc.stderr)

        let facts = try StaticAnalyzer.inspect(binURL)
        let pseudo = #"""
        int _main(int argc, char **argv) {
            if (argc >= 3 && strcmp(argv[1], "symlink") == 0) {
                char linkpath[512];
                snprintf(linkpath, sizeof(linkpath), "%s/escape_link", argv[2]);
                symlink("/etc/hosts", linkpath);
                puts("linked");
                return 0;
            }
            puts("noop");
            return 0;
        }
        """#
        let analysis = GhidraResult(
            schemaVersion: 2,
            program: "iso_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100000400",
                    imageRelativeOffset: "0x400",
                    signature: "int _main(int argc, char **argv)",
                    bodyBytes: 128,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: pseudo
                )
            ],
            sha256: facts.sha256
        )

        let projDir = tempDir.appendingPathComponent("UnsafeProj", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "IsoProj",
            facts: facts,
            analysis: analysis,
            outputDirectory: projDir
        )

        let beforeTmp = Set((try? FileManager.default.contentsOfDirectory(atPath: FileManager.default.temporaryDirectory.path)) ?? [])
        let unsafeSpecs: [BehaviorTestSpec] = [
            BehaviorTestSpec(
                arguments: ["noop"],
                inputFiles: ["../should_not_exist.txt": Data("nope".utf8)],
                comparedOutputFiles: ["../should_not_exist.txt", "/etc/hosts"]
            ),
            BehaviorTestSpec(
                arguments: ["symlink", "{{WORK_DIR}}"],
                comparedOutputFiles: ["escape_link"]
            )
        ]
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "IsoProj",
            facts: facts,
            originalBinaryURL: binURL,
            behaviorTestSpecs: unsafeSpecs,
            executionAuthorized: true
        )
        XCTAssertTrue(report.buildSucceeded)
        XCTAssertEqual(report.status, .buildVerified, "Unsafe paths or symlink escapes must never pass behavioral verification")
        XCTAssertEqual(report.behaviorCases.count, 2)
        XCTAssertFalse(report.behaviorCases[0].matched)
        XCTAssertTrue(report.behaviorCases[0].seededInputFiles.isEmpty)
        XCTAssertTrue(report.behaviorCases[0].fileComparisons.allSatisfy { !$0.matched && !$0.originalExists && !$0.rebuiltExists })
        XCTAssertFalse(report.behaviorCases[1].matched)
        XCTAssertTrue(report.behaviorCases[1].fileComparisons.allSatisfy { !$0.matched })
        XCTAssertTrue(report.notes.contains(where: { $0.contains("Rejected unsafe inputFiles path") }))
        XCTAssertTrue(report.notes.contains(where: { $0.contains("Rejected unsafe comparedOutputFiles path") }))
        XCTAssertTrue(report.notes.contains(where: { $0.contains("Rejected symlink escape") }))
        XCTAssertFalse(FileManager.default.fileExists(atPath: projDir.appendingPathComponent("tests/verify_behavior.sh").path))

        // Verify temporary UnbinBehavior-* work directories were cleaned up
        let afterTmp = Set((try? FileManager.default.contentsOfDirectory(atPath: FileManager.default.temporaryDirectory.path)) ?? [])
        let leaked = afterTmp.subtracting(beforeTmp).filter { $0.hasPrefix("UnbinBehavior-") }
        XCTAssertTrue(leaked.isEmpty, "Leaked temporary work directories: \(leaked)")
    }

    func testO2MultiPathFileMutationRenameAndCleanupRecoverBuildVerify() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real -O2 multi-path file mutation, rename, and cleanup Ghidra recovery test.")
        }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO2FileOps-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let cSource = #"""
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <sys/stat.h>

        static int mutate_in_place(const char *path) {
            FILE *fp = fopen(path, "r+b");
            if (!fp) return 1;
            unsigned char buf[64];
            size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
            for (size_t i = 0; i < n; i++) {
                if (buf[i] == '_') {
                    buf[i] = '-';
                } else if (buf[i] >= 'a' && buf[i] <= 'z') {
                    buf[i] = (unsigned char)(buf[i] - 'a' + 'A');
                }
            }
            if (fseek(fp, 0, SEEK_SET) != 0) {
                fclose(fp);
                return 2;
            }
            fwrite(buf, 1, n, fp);
            fputs("+DONE\n", fp);
            fclose(fp);
            return 0;
        }

        int main(int argc, char **argv) {
            if (argc < 2) {
                fprintf(stderr, "usage: %s <workdir>\n", argv[0]);
                return 2;
            }
            const char *root = argv[1];
            char inA[512], inB[512], tmpLock[512], outDir[512], outSub[512], outReport[512], movedB[512];
            snprintf(inA, sizeof(inA), "%s/in/a.txt", root);
            snprintf(inB, sizeof(inB), "%s/in/b.txt", root);
            snprintf(tmpLock, sizeof(tmpLock), "%s/in/cleanup.tmp", root);
            snprintf(outDir, sizeof(outDir), "%s/out", root);
            snprintf(outSub, sizeof(outSub), "%s/out/nested", root);
            snprintf(outReport, sizeof(outReport), "%s/out/nested/report.txt", root);
            snprintf(movedB, sizeof(movedB), "%s/out/nested/moved_b.txt", root);

            int mrc = mutate_in_place(inA);
            if (mrc != 0) {
                fprintf(stderr, "mutate failed:%d\n", mrc);
                return 3;
            }

            mkdir(outDir, 0755);
            mkdir(outSub, 0755);

            int rrc = rename(inB, movedB);
            int urc = remove(tmpLock);

            FILE *rep = fopen(outReport, "wb");
            if (!rep) {
                fprintf(stderr, "report open failed\n");
                return 4;
            }
            fprintf(rep, "mutate=%d rename=%d remove=%d\n", mrc, rrc == 0 ? 1 : 0, urc == 0 ? 1 : 0);
            fclose(rep);

            printf("ok:%d:%d\n", rrc == 0 ? 1 : 0, urc == 0 ? 1 : 0);
            return 0;
        }
        """#

        let srcURL = tempDir.appendingPathComponent("o2_file_ops.c")
        let binURL = tempDir.appendingPathComponent("o2_file_ops")
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)

        let cc = try ProcessRunner.run("/usr/bin/clang", ["-O2", "-arch", "arm64", srcURL.path, "-o", binURL.path], timeout: 30)
        XCTAssertEqual(cc.status, 0, "clang -O2 failed: \(cc.stderr)")

        let facts = try StaticAnalyzer.inspect(binURL)
        let projectDir = tempDir.appendingPathComponent("GhidraProject", isDirectory: true)
        let ghidra = try GhidraAdapter.analyze(binURL, outputDirectory: projectDir)

        let recoveredDir = tempDir.appendingPathComponent("RecoveredO2FileOps", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "O2FileOps",
            facts: facts,
            analysis: ghidra,
            outputDirectory: recoveredDir,
            sourceBinaryURL: binURL
        )

        let specs: [BehaviorTestSpec] = [
            BehaviorTestSpec(
                arguments: ["{{WORK_DIR}}"],
                inputFiles: [
                    "in/a.txt": Data("hello".utf8),
                    "in/b.txt": Data("payload-b\n".utf8),
                    "in/cleanup.tmp": Data("ephemeral".utf8)
                ],
                comparedOutputFiles: [
                    "in/a.txt",
                    "in/b.txt",
                    "in/cleanup.tmp",
                    "out/nested/report.txt",
                    "out/nested/moved_b.txt"
                ]
            ),
            BehaviorTestSpec(
                arguments: ["{{WORK_DIR}}"],
                inputFiles: [
                    "in/a.txt": Data("only_a".utf8)
                ],
                comparedOutputFiles: [
                    "in/a.txt",
                    "out/nested/report.txt",
                    "out/nested/moved_b.txt"
                ]
            ),
            BehaviorTestSpec(
                arguments: ["{{WORK_DIR}}"],
                comparedOutputFiles: [
                    "out/nested/report.txt"
                ]
            )
        ]

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "O2FileOps",
            facts: facts,
            originalBinaryURL: binURL,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )
        XCTAssertTrue(report.buildSucceeded, "Build failed: \(report.repairAttempts.map(\.diagnostics).joined(separator: "\n"))")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "Cases: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, 3)
        XCTAssertTrue(report.behaviorCases.allSatisfy(\.matched))
        XCTAssertEqual(report.behaviorCases.map(\.rebuiltExitCode), [0, 0, 3])

        // Case 1: in/a.txt mutated in place, in/b.txt moved to out/nested/moved_b.txt, in/cleanup.tmp removed
        let case1Files = Dictionary(uniqueKeysWithValues: report.behaviorCases[0].fileComparisons.map { ($0.relativePath, $0) })
        XCTAssertEqual(case1Files["in/a.txt"]?.rebuiltExists, true)
        XCTAssertEqual(case1Files["in/a.txt"]?.rebuiltBytes, "HELLO+DONE\n".utf8.count)
        XCTAssertEqual(case1Files["in/b.txt"]?.rebuiltExists, false)
        XCTAssertEqual(case1Files["in/cleanup.tmp"]?.rebuiltExists, false)
        XCTAssertEqual(case1Files["out/nested/report.txt"]?.rebuiltExists, true)
        XCTAssertEqual(case1Files["out/nested/moved_b.txt"]?.rebuiltExists, true)

        let verifyScript = recoveredDir.appendingPathComponent("tests/verify_behavior.sh")
        XCTAssertTrue(FileManager.default.fileExists(atPath: verifyScript.path))
        let scriptRun = try ProcessRunner.run("/bin/bash", [verifyScript.path], timeout: 15)
        XCTAssertEqual(scriptRun.status, 0, "verify_behavior.sh failed: \(scriptRun.stdout)\n\(scriptRun.stderr)")
        XCTAssertTrue(scriptRun.stdout.contains("[files verified]"))
    }

    func testNoMainLibraryCleanRoomMakefileCMakeAndZIPDelivery() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinNoMainLib-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        let zipURL = scratch.appendingPathComponent("2026-lib-math.zip")
        let unpackDir = scratch.appendingPathComponent("CleanRoom", isDirectory: true)
        try FileManager.default.createDirectory(at: unpackDir, withIntermediateDirectories: true)

        let facts = FileFacts(
            name: "libmath_sample.dylib",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 4096,
            sha256: String(repeating: "a", count: 64),
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_add_scaled", "_mul_acc"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: []
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "libmath_sample.dylib",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_add_scaled",
                    entryAddress: "0x100001000",
                    imageRelativeOffset: "0x1000",
                    signature: "long _add_scaled(long a, long b)",
                    bodyBytes: 32,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    long _add_scaled(long a, long b) {
                        return a * 3 + b;
                    }
                    """
                ),
                GhidraFunction(
                    name: "_mul_acc",
                    entryAddress: "0x100001040",
                    imageRelativeOffset: "0x1040",
                    signature: "long _mul_acc(long x, long y)",
                    bodyBytes: 32,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: ["0x100001000"],
                    pseudocode: """
                    long _mul_acc(long x, long y) {
                        return _add_scaled(x, y) * 2;
                    }
                    """
                )
            ],
            sha256: facts.sha256
        )

        let generated = try SourceProjectGenerator.generate(
            projectName: "2026-lib-math",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "2026-lib-math",
            facts: facts
        )
        XCTAssertTrue(report.buildSucceeded, "Library project build failed: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .buildVerified)
        XCTAssertTrue(FileManager.default.fileExists(atPath: recoveredDir.appendingPathComponent("build/core.o").path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: recoveredDir.appendingPathComponent("build/libunbin_2026_lib_math.a").path))

        // Export standalone clean-room ZIP (and verify build/ is excluded)
        let exported = try SourceProjectGenerator.exportStandaloneZIP(projectDirectory: recoveredDir, outputZIP: zipURL)
        XCTAssertGreaterThan(exported.bytes, 0)
        XCTAssertEqual(exported.sha256.count, 64)

        let unzip = try ProcessRunner.run("/usr/bin/unzip", ["-q", zipURL.path, "-d", unpackDir.path], timeout: 30)
        XCTAssertEqual(unzip.status, 0, unzip.stderr)
        let cleanProject = unpackDir.appendingPathComponent("RecoveredProject", isDirectory: true)
        XCTAssertFalse(FileManager.default.fileExists(atPath: cleanProject.appendingPathComponent("build").path))

        // Clean-room Makefile build
        let makeRun = try ProcessRunner.run("/usr/bin/make", ["-C", cleanProject.path], timeout: 60)
        XCTAssertEqual(makeRun.status, 0, "Clean-room library make failed: \(makeRun.stdout)\n\(makeRun.stderr)")
        let builtLib = cleanProject.appendingPathComponent("build/libunbin_2026_lib_math.a")
        XCTAssertTrue(FileManager.default.fileExists(atPath: builtLib.path))

        // Link an external C consumer against the recovered static library and execute it
        let harnessC = scratch.appendingPathComponent("consumer.c")
        let harnessBin = scratch.appendingPathComponent("consumer")
        let consumerSource = """
        #include "recovered.h"
        int main(void) {
            long v = mul_acc(5, 4);
            printf("v=%ld\\n", v);
            return (v == 38) ? 0 : 1;
        }
        """
        try consumerSource.write(to: harnessC, atomically: true, encoding: .utf8)
        let linkConsumer = try ProcessRunner.run(
            "/usr/bin/xcrun",
            ["clang", "-std=c11", "-I\(cleanProject.appendingPathComponent("include").path)", harnessC.path, builtLib.path, "-lm", "-o", harnessBin.path],
            timeout: 30
        )
        XCTAssertEqual(linkConsumer.status, 0, "Linking external consumer against recovered static lib failed: \(linkConsumer.stderr)")
        let runConsumer = try ProcessRunner.run(harnessBin.path, [], timeout: 15)
        XCTAssertEqual(runConsumer.status, 0, runConsumer.stderr)
        XCTAssertEqual(runConsumer.stdout, "v=38\n")

        // Clean-room CMake build (when cmake is installed)
        let cmakePath = "/opt/homebrew/bin/cmake"
        if FileManager.default.isExecutableFile(atPath: cmakePath) {
            let cmakeBuildDir = cleanProject.appendingPathComponent("cmake-build", isDirectory: true)
            let cfg = try ProcessRunner.run(cmakePath, ["-S", cleanProject.path, "-B", cmakeBuildDir.path], timeout: 60)
            XCTAssertEqual(cfg.status, 0, "CMake configure failed: \(cfg.stdout)\n\(cfg.stderr)")
            let bld = try ProcessRunner.run(cmakePath, ["--build", cmakeBuildDir.path], timeout: 60)
            XCTAssertEqual(bld.status, 0, "CMake build failed: \(bld.stdout)\n\(bld.stderr)")
            XCTAssertTrue(FileManager.default.fileExists(atPath: cmakeBuildDir.appendingPathComponent("libunbin_2026_lib_math.a").path))
        }
    }

    func testMultiModuleExecutableCleanRoomZIPMakefileAndCMakeBuild() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinCleanRoomExec-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        let zipURL = scratch.appendingPathComponent("2026_cli_tool.zip")
        let unpackDir = scratch.appendingPathComponent("CleanRoom", isDirectory: true)
        try FileManager.default.createDirectory(at: unpackDir, withIntermediateDirectories: true)

        let facts = FileFacts(
            name: "2026_cli_tool",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 4096,
            sha256: String(repeating: "b", count: 64),
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_compute", "_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: []
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "2026_cli_tool",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_compute",
                    entryAddress: "0x100001000",
                    imageRelativeOffset: "0x1000",
                    signature: "long _compute(long n)",
                    bodyBytes: 32,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    long _compute(long n) {
                        return n * n + 7;
                    }
                    """
                ),
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100001040",
                    imageRelativeOffset: "0x1040",
                    signature: "int _main(int argc, char **argv)",
                    bodyBytes: 48,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: ["0x100001000"],
                    pseudocode: """
                    int _main(int argc, char **argv) {
                        long v = _compute(argc > 1 ? _atoi(argv[1]) : 4);
                        _printf("res=%ld\\n", v);
                        return 0;
                    }
                    """
                )
            ],
            sha256: facts.sha256
        )

        let generated = try SourceProjectGenerator.generate(
            projectName: "2026_cli_tool",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "2026_cli_tool",
            facts: facts
        )
        XCTAssertTrue(report.buildSucceeded, "Multi-module build failed: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .buildVerified)

        // Export twice to verify atomic overwrite of an existing ZIP
        _ = try SourceProjectGenerator.exportStandaloneZIP(projectDirectory: recoveredDir, outputZIP: zipURL)
        let secondExport = try SourceProjectGenerator.exportStandaloneZIP(projectDirectory: recoveredDir, outputZIP: zipURL)
        XCTAssertGreaterThan(secondExport.bytes, 0)

        let unzip = try ProcessRunner.run("/usr/bin/unzip", ["-q", zipURL.path, "-d", unpackDir.path], timeout: 30)
        XCTAssertEqual(unzip.status, 0, unzip.stderr)
        let cleanProject = unpackDir.appendingPathComponent("RecoveredProject", isDirectory: true)

        // Separate-object Makefile build
        let makeRun = try ProcessRunner.run("/usr/bin/make", ["-C", cleanProject.path], timeout: 60)
        XCTAssertEqual(makeRun.status, 0, "Clean-room make failed: \(makeRun.stdout)\n\(makeRun.stderr)")
        XCTAssertTrue(FileManager.default.fileExists(atPath: cleanProject.appendingPathComponent("build/core.o").path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: cleanProject.appendingPathComponent("build/main.o").path))
        let makeBin = cleanProject.appendingPathComponent("build/unbin_2026_cli_tool")
        let execMake = try ProcessRunner.run(makeBin.path, ["6"], timeout: 15)
        XCTAssertEqual(execMake.status, 0)
        XCTAssertEqual(execMake.stdout, "res=43\n")

        // Clean-room CMake build
        let cmakePath = "/opt/homebrew/bin/cmake"
        if FileManager.default.isExecutableFile(atPath: cmakePath) {
            let cmakeBuildDir = cleanProject.appendingPathComponent("cmake-build", isDirectory: true)
            let cfg = try ProcessRunner.run(cmakePath, ["-S", cleanProject.path, "-B", cmakeBuildDir.path], timeout: 60)
            XCTAssertEqual(cfg.status, 0, "CMake configure failed: \(cfg.stdout)\n\(cfg.stderr)")
            let bld = try ProcessRunner.run(cmakePath, ["--build", cmakeBuildDir.path], timeout: 60)
            XCTAssertEqual(bld.status, 0, "CMake build failed: \(bld.stdout)\n\(bld.stderr)")
            let cmakeBin = cmakeBuildDir.appendingPathComponent("unbin_2026_cli_tool")
            let execCMake = try ProcessRunner.run(cmakeBin.path, ["6"], timeout: 15)
            XCTAssertEqual(execCMake.status, 0)
            XCTAssertEqual(execCMake.stdout, "res=43\n")
        }
    }

    func testCompilerRepairIdempotencyAndConflictIsolation() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinRepairIdempotency-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let facts = FileFacts(
            name: "repair_idempotency",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 1024,
            sha256: String(repeating: "7", count: 64),
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_helper"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: []
        )
        let ghidra = GhidraResult(
            schemaVersion: 1,
            program: "repair_idempotency",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_helper",
                    entryAddress: "0x100000400",
                    imageRelativeOffset: "0x400",
                    signature: "long _helper(long a)",
                    bodyBytes: 64,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    long _helper(long a) {
                        if (_setjmp(_g_env) != 0) {
                            return -1;
                        }
                        return a;
                    }
                    """
                )
            ],
            sha256: facts.sha256
        )
        let project = try SourceProjectGenerator.generate(
            projectName: "repair_idempotency",
            facts: facts,
            analysis: ghidra,
            outputDirectory: tempDir
        )

        // Inject a conflicting declaration for `my_conflict` in recovered.h
        var header = try String(contentsOf: project.headerURL, encoding: .utf8)
        header = header.replacingOccurrences(
            of: "#endif /* UNBIN_RECOVERED_H */",
            with: "void my_conflict(int x);\n#endif /* UNBIN_RECOVERED_H */"
        )
        try header.write(to: project.headerURL, atomically: true, encoding: .utf8)

        let syntheticDiag = """
        src/core.c:10:5: error: use of undeclared identifier '_g_env'
        src/core.c:11:5: error: use of undeclared identifier '___stderrp'
        src/core.c:12:5: error: unknown type name 'undefined16'
        src/core.c:13:5: error: conflicting types for 'my_conflict'
        src/core.c:14:5: error: call to undeclared function 'my_conflict'
        """

        // First pass applies repairs and isolates Repair 7 from Repair 8 on `my_conflict`
        let firstRepairs = try SourceProjectGenerator.applyCompilerRepairs(
            diagnostics: syntheticDiag,
            project: project
        )
        XCTAssertFalse(firstRepairs.isEmpty)
        let afterFirstHeader = try String(contentsOf: project.headerURL, encoding: .utf8)
        let afterFirstGlobals = try String(contentsOf: try XCTUnwrap(project.globalsURL), encoding: .utf8)
        XCTAssertTrue(afterFirstHeader.contains("extern jmp_buf _g_env;"))
        XCTAssertTrue(afterFirstGlobals.contains("jmp_buf _g_env;"))
        XCTAssertTrue(afterFirstHeader.contains("#define ___stderrp __stderrp"))
        XCTAssertTrue(afterFirstHeader.contains("typedef __uint128_t undefined16;"))
        XCTAssertFalse(afterFirstHeader.contains("void my_conflict(int x);"))
        XCTAssertFalse(
            afterFirstHeader.contains("extern int64_t my_conflict();"),
            "Conflict isolation must prevent Repair 7 from re-declaring a symbol removed by Repair 8"
        )

        // Second pass with identical diagnostics must be strictly idempotent (no-op, byte-identical)
        let secondRepairs = try SourceProjectGenerator.applyCompilerRepairs(
            diagnostics: syntheticDiag,
            project: project
        )
        XCTAssertTrue(secondRepairs.isEmpty, "Expected idempotent no-op on repeat repair pass, got: \(secondRepairs)")
        let afterSecondHeader = try String(contentsOf: project.headerURL, encoding: .utf8)
        XCTAssertEqual(afterSecondHeader, afterFirstHeader)
    }

    func testCompilerRepairUpperBoundRollbackAndActionableFailureReporting() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinRepairRollback-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let facts = FileFacts(
            name: "repair_rollback",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 1024,
            sha256: String(repeating: "8", count: 64),
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_bad_struct"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            warnings: []
        )
        // `ghost_ctx` is undeclared in core.c (1 error on iteration 1; make stops before main.c).
        // Repair 6 declares `static int64_t ghost_ctx = 0;`, allowing core.c to compile on iteration 2,
        // which then exposes 2 errors in main.c -> error count regresses (1 -> 2) -> regression rollback!
        let ghidra = GhidraResult(
            schemaVersion: 1,
            program: "repair_rollback",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100000500",
                    imageRelativeOffset: "0x500",
                    signature: "int _main(void)",
                    bodyBytes: 64,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    int _main(void) {
                        return (int)ghost_ctx;
                    }
                    """
                )
            ],
            sha256: facts.sha256
        )
        let project = try SourceProjectGenerator.generate(
            projectName: "repair_rollback",
            facts: facts,
            analysis: ghidra,
            outputDirectory: tempDir
        )
        // Inject 2 unrecoverable errors in src/main.c so iteration 2 regresses from 1 error to 2 errors
        let brokenMain = """
        #include "recovered.h"
        int main(void) {
            int a = ;
            int b = ;
            return a + b;
        }
        """
        try brokenMain.write(to: project.mainURL, atomically: true, encoding: .utf8)
        let baselineHeader = try String(contentsOf: project.headerURL, encoding: .utf8)
        let baselineImpl = try String(contentsOf: project.implementationURL, encoding: .utf8)

        // 1. Upper bound = 1: must NOT mutate files on disk and must report max_iterations_reached
        let boundedReport = try SourceProjectGenerator.buildAndVerify(
            project: project,
            projectName: "repair_rollback",
            facts: facts,
            maxRepairIterations: 1
        )
        XCTAssertFalse(boundedReport.buildSucceeded)
        XCTAssertEqual(boundedReport.status, .partiallyReconstructed)
        XCTAssertEqual(boundedReport.repairAttempts.count, 1)
        XCTAssertEqual(boundedReport.repairAttempts[0].stopReason, "max_iterations_reached")
        XCTAssertGreaterThan(boundedReport.repairAttempts[0].errorCount, 0)
        XCTAssertEqual(try String(contentsOf: project.headerURL, encoding: .utf8), baselineHeader)
        XCTAssertEqual(try String(contentsOf: project.implementationURL, encoding: .utf8), baselineImpl)
        XCTAssertTrue(boundedReport.notes.contains(where: { $0.contains("max repair iterations") }))
        XCTAssertTrue(boundedReport.notes.contains(where: { $0.contains("Unresolved compiler/linker errors:") }))

        // 2. Regression rollback with maxRepairIterations = 3:
        // Iteration 1 applies Repair 6 (1 error); Iteration 2 sees 3 errors -> rolls back to exact baseline!
        let rollbackReport = try SourceProjectGenerator.buildAndVerify(
            project: project,
            projectName: "repair_rollback",
            facts: facts,
            maxRepairIterations: 3
        )
        XCTAssertFalse(rollbackReport.buildSucceeded)
        XCTAssertEqual(rollbackReport.status, .partiallyReconstructed)
        XCTAssertEqual(rollbackReport.repairAttempts.count, 2)
        XCTAssertFalse(rollbackReport.repairAttempts[0].appliedRepairs.isEmpty)
        XCTAssertEqual(rollbackReport.repairAttempts[0].errorCount, 1)
        XCTAssertTrue(rollbackReport.repairAttempts[1].rolledBack)
        XCTAssertEqual(rollbackReport.repairAttempts[1].stopReason, "repair_regression_rolled_back")
        XCTAssertGreaterThan(rollbackReport.repairAttempts[1].errorCount, rollbackReport.repairAttempts[0].errorCount)
        XCTAssertEqual(try String(contentsOf: project.headerURL, encoding: .utf8), baselineHeader)
        XCTAssertEqual(try String(contentsOf: project.implementationURL, encoding: .utf8), baselineImpl)
        XCTAssertTrue(rollbackReport.notes.contains(where: { $0.contains("rolled back") }))

        // 3. Repeatability: running buildAndVerify again produces the exact same outcome
        let repeatReport = try SourceProjectGenerator.buildAndVerify(
            project: project,
            projectName: "repair_rollback",
            facts: facts,
            maxRepairIterations: 3
        )
        XCTAssertEqual(repeatReport.buildSucceeded, rollbackReport.buildSucceeded)
        XCTAssertEqual(repeatReport.repairAttempts.count, rollbackReport.repairAttempts.count)
        XCTAssertEqual(repeatReport.repairAttempts.last?.stopReason, "repair_regression_rolled_back")
        XCTAssertEqual(try String(contentsOf: project.headerURL, encoding: .utf8), baselineHeader)
    }

    // MARK: - Item 10: End-to-End Provenance Chain (Ghidra -> Source -> Behavior -> Evidence -> Report -> ZIP SHA-256)

    @MainActor
    func testEndToEndProvenanceChainGhidraToSourceBehaviorEvidenceReportAndZIPSHA256() async throws {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("UnbinProvenance-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempRoot) }

        // 1. Compile a real ARM64 binary so behavioral verification & FileFacts are 100% real
        let cSrc = """
        #include <stdio.h>
        #include <stdlib.h>

        int main(int argc, char **argv) {
            int n = (argc > 1) ? atoi(argv[1]) : 5;
            printf("val=%d\\n", n * 3 + 1);
            return (n < 0) ? 2 : 0;
        }
        """
        let srcURL = tempRoot.appendingPathComponent("prov_app.c")
        let binURL = tempRoot.appendingPathComponent("prov_app")
        try cSrc.write(to: srcURL, atomically: true, encoding: .utf8)
        let compiled = try ProcessRunner.run("/usr/bin/clang", ["-O2", "-o", binURL.path, srcURL.path], timeout: 30)
        XCTAssertEqual(compiled.status, 0, "clang failed: \(compiled.stderr)")

        // 2. Create a real ResearchCoordinator + SQLite ProjectStore and import the binary
        let storeRoot = tempRoot.appendingPathComponent("Store", isDirectory: true)
        let store = ProjectStore(root: storeRoot)
        let coordinator = ResearchCoordinator(store: store)
        coordinator.importFile(binURL)
        let projectIndex = try XCTUnwrap(coordinator.projects.indices.first)
        let inspectedFacts = try StaticAnalyzer.inspect(URL(fileURLWithPath: coordinator.projects[projectIndex].sourcePath))
        coordinator.projects[projectIndex].facts = inspectedFacts
        let project = coordinator.projects[projectIndex]
        let facts = inspectedFacts

        let projectDir = URL(fileURLWithPath: project.sourcePath).standardizedFileURL.deletingLastPathComponent()
        let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try fm.createDirectory(at: ghidraDir, withIntermediateDirectories: true)
        let ghidraURL = ghidraDir.appendingPathComponent("functions.json")

        let mainFn = GhidraFunction(
            name: "_main",
            entryAddress: "0x100000400",
            imageRelativeOffset: "0x400",
            signature: "int _main(int argc, char **argv)",
            bodyBytes: 48,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int _main(int argc, char **argv) {
                int n = (argc > 1) ? atoi(argv[1]) : 5;
                printf("val=%d\\n", n * 3 + 1);
                return (n < 0) ? 2 : 0;
            }
            """,
            parameters: []
        )

        // 3. Verify fail-closed rejection when Analysis/Ghidra/functions.json SHA-256 != binary SHA-256
        let mismatchedAnalysis = GhidraResult(
            schemaVersion: 1,
            program: "prov_app",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [mainFn],
            sha256: String(repeating: "0", count: 64)
        )
        try JSONEncoder.revo.encode(mismatchedAnalysis).write(to: ghidraURL, options: .atomic)
        do {
            _ = try await coordinator.generateAndBuildRecoveredProject(projectID: project.id)
            XCTFail("Expected mismatched Ghidra SHA-256 to fail closed")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("SHA-256"))
        }

        // 4. Write matching Ghidra functions.json and attach a Ghidra Evidence record
        let matchingAnalysis = GhidraResult(
            schemaVersion: 1,
            program: "prov_app",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [mainFn],
            sha256: facts.sha256
        )
        let ghidraData = try JSONEncoder.revo.encode(matchingAnalysis)
        try ghidraData.write(to: ghidraURL, options: .atomic)
        let ghidraEvidenceID = "ghidra-analysis-\(project.id)"
        if let idx = coordinator.projects.firstIndex(where: { $0.id == project.id }) {
            coordinator.projects[idx].evidence.append(Evidence(
                id: ghidraEvidenceID,
                kind: .observed,
                title: "Ghidra Headless 反编译",
                detail: "导出 1 个函数",
                source: "Ghidra 12.2",
                provenance: EvidenceProvenance(
                    projectID: project.id,
                    binarySHA256: facts.sha256,
                    tool: "ghidra-headless"
                )
            ))
        }

        // 5. Run full generate + build + bounded behavioral verify + ZIP export
        let (report, zipURL) = try await coordinator.generateAndBuildRecoveredProject(
            projectID: project.id,
            behaviorTestSpecs: [
                BehaviorTestSpec(arguments: ["7"]),
                BehaviorTestSpec(arguments: ["-3"])
            ],
            executionAuthorized: true
        )
        XCTAssertEqual(report.status, .behaviorVerifiedBounded)
        XCTAssertTrue(report.buildSucceeded)
        XCTAssertNotNil(report.ghidraAnalysisSHA256)
        XCTAssertEqual(report.ghidraEvidenceIDs, [ghidraEvidenceID])
        XCTAssertNotNil(report.behaviorCasesDigest)
        XCTAssertNotNil(report.sourceFileDigests["include/recovered.h"])
        XCTAssertNotNil(report.sourceFileDigests["src/core.c"])
        XCTAssertNotNil(report.sourceFileDigests["src/main.c"])
        XCTAssertNotNil(report.sourceFileDigests["Makefile"])
        XCTAssertNotNil(report.sourceFileDigests["CMakeLists.txt"])
        XCTAssertNotNil(report.sourceFileDigests["tests/verify_behavior.sh"])
        XCTAssertNil(report.sourceFileDigests["reconstruction.json"])

        // 6. Verify persisted receipt + SQLite Evidence + full cryptographic provenance chain
        let receipt = try XCTUnwrap(coordinator.loadRecoveredProjectProvenance(projectID: project.id))
        let updatedProject = try XCTUnwrap(coordinator.projects.first(where: { $0.id == project.id }))
        let evidence = try XCTUnwrap(updatedProject.evidence.first(where: { $0.id == receipt.evidenceID }))
        let recoveredDir = projectDir.appendingPathComponent("Analysis/RecoveredProject", isDirectory: true)

        let verification = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: report,
            receipt: receipt,
            evidence: evidence,
            zipURL: zipURL,
            ghidraAnalysisURL: ghidraURL
        )
        XCTAssertTrue(verification.verified, "Provenance verification failed: \(verification.failures)")
        XCTAssertTrue(verification.checkedLinks.contains("binary_sha256"))
        XCTAssertTrue(verification.checkedLinks.contains("ghidra_analysis_sha256"))
        XCTAssertTrue(verification.checkedLinks.contains("behavior_cases_digest"))
        XCTAssertTrue(verification.checkedLinks.contains("report_sha256"))
        XCTAssertTrue(verification.checkedLinks.contains("zip_sha256"))
        XCTAssertTrue(verification.checkedLinks.contains("zip_embedded_report_sha256"))
        XCTAssertTrue(verification.checkedLinks.contains("evidence_binding"))

        // 7. Tamper detection: modifying src/core.c must break provenance verification
        let coreURL = recoveredDir.appendingPathComponent("src/core.c")
        let originalCore = try String(contentsOf: coreURL, encoding: .utf8)
        try (originalCore + "\n/* tampered */\n").write(to: coreURL, atomically: true, encoding: .utf8)
        let tamperedSource = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: report,
            receipt: receipt,
            evidence: evidence,
            zipURL: zipURL,
            ghidraAnalysisURL: ghidraURL
        )
        XCTAssertFalse(tamperedSource.verified)
        XCTAssertTrue(tamperedSource.failures.contains(where: { $0.contains("source file digests") }))
        try originalCore.write(to: coreURL, atomically: true, encoding: .utf8)

        // 8. Tamper detection: modifying functions.json must break ghidra_analysis_sha256
        try (ghidraData + Data(" ".utf8)).write(to: ghidraURL, options: .atomic)
        let tamperedGhidra = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: report,
            receipt: receipt,
            evidence: evidence,
            zipURL: zipURL,
            ghidraAnalysisURL: ghidraURL
        )
        XCTAssertFalse(tamperedGhidra.verified)
        XCTAssertTrue(tamperedGhidra.failures.contains(where: { $0.contains("Ghidra functions.json SHA-256") }))
        try ghidraData.write(to: ghidraURL, options: .atomic)

        // 9. Tamper detection: modifying the exported ZIP must break zip_sha256
        let originalZIP = try Data(contentsOf: zipURL)
        try (originalZIP + Data([0x00])).write(to: zipURL, options: .atomic)
        let tamperedZIP = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: report,
            receipt: receipt,
            evidence: evidence,
            zipURL: zipURL,
            ghidraAnalysisURL: ghidraURL
        )
        XCTAssertFalse(tamperedZIP.verified)
        XCTAssertTrue(tamperedZIP.failures.contains(where: { $0.contains("Standalone ZIP SHA-256") }))
    }

    @MainActor
    func testSQLiteInterruptionRestartRecoveryIdempotencyAndSideEffectConsistency() async throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory
            .appendingPathComponent("UnbinSQLiteRestartRecovery-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: root) }
        try fm.createDirectory(at: root, withIntermediateDirectories: true)

        let projectsRoot = root.appendingPathComponent("Projects", isDirectory: true)
        let projectID = "sqlite-restart-recovery-fixture"
        let projectDir = projectsRoot.appendingPathComponent(projectID, isDirectory: true)
        let analysisDir = projectDir.appendingPathComponent("Analysis", isDirectory: true)
        let ghidraDir = analysisDir.appendingPathComponent("Ghidra", isDirectory: true)
        try fm.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        // 1. Compile a real ARM64 binary
        let srcURL = root.appendingPathComponent("restart_calc.c")
        let binaryURL = projectDir.appendingPathComponent("restart_calc")
        let cSource = """
        #include <stdio.h>
        #include <stdlib.h>
        int main(int argc, char **argv) {
            int n = (argc > 1) ? atoi(argv[1]) : 5;
            printf("%d\\n", n * 4 + 1);
            return 0;
        }
        """
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/clang", ["-O2", "-o", binaryURL.path, srcURL.path], timeout: 30)
        XCTAssertEqual(cc.status, 0, "clang failed: \(cc.stderr)")

        let facts = try StaticAnalyzer.inspect(binaryURL)
        let binarySHA = facts.sha256

        let ghidraURL = ghidraDir.appendingPathComponent("functions.json")
        let validGhidra = GhidraResult(
            schemaVersion: 1,
            program: "restart_calc",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "int _main(int argc, char **argv)",
                    bodyBytes: 48,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    int _main(int argc, char **argv) {
                        int n = (argc > 1) ? atoi(argv[1]) : 5;
                        printf("%d\\n", n * 4 + 1);
                        return 0;
                    }
                    """,
                    parameters: []
                )
            ],
            sha256: binarySHA
        )
        let validGhidraData = try JSONEncoder.revo.encode(validGhidra)
        try validGhidraData.write(to: ghidraURL, options: .atomic)

        // 2. Simulate an interrupted run persisted in SQLite (state == .running + orphaned staging dir)
        let orphanStaging = analysisDir.appendingPathComponent(".RecoveredProject-staging-crashed-run", isDirectory: true)
        try fm.createDirectory(at: orphanStaging, withIntermediateDirectories: true)
        try "partial-write".write(
            to: orphanStaging.appendingPathComponent("core.c"),
            atomically: true,
            encoding: .utf8
        )

        let ghidraEvidenceID = "ghidra-\(projectID)-01"
        let interruptedProject = StudyProject(
            id: projectID,
            name: "RestartCalc",
            originalName: "restart_calc",
            sourcePath: binaryURL.path,
            createdAt: .now,
            updatedAt: .now,
            state: .running,
            depth: .quick,
            stage: "源码重建中",
            stageDetail: "正在生成独立源码工程",
            completedStages: ["文件识别", "Ghidra 分析"],
            facts: facts,
            evidence: [
                Evidence(
                    id: ghidraEvidenceID,
                    kind: .derived,
                    title: "Ghidra 函数恢复完成",
                    detail: "1 function recovered",
                    source: "Ghidra 12.2",
                    provenance: EvidenceProvenance(
                        projectID: projectID,
                        binarySHA256: binarySHA,
                        tool: "Ghidra",
                        toolVersion: "12.2"
                    )
                )
            ],
            error: nil,
            exportPath: nil
        )
        do {
            let initialStore = ProjectStore(root: projectsRoot)
            defer { try? initialStore.close() }
            try initialStore.save(interruptedProject)
        }

        // 3. Restart: fresh ProjectStore + ResearchCoordinator must recover .running -> .paused
        //    and clean up the orphaned .RecoveredProject-staging-* directory.
        let store1 = ProjectStore(root: projectsRoot)
        defer { try? store1.close() }
        let coordinator1 = ResearchCoordinator(store: store1)

        let recoveredProject = try XCTUnwrap(coordinator1.projects.first(where: { $0.id == projectID }))
        XCTAssertEqual(recoveredProject.state, .paused, "Interrupted .running project must recover to .paused on restart")
        XCTAssertFalse(fm.fileExists(atPath: orphanStaging.path), "Orphaned .RecoveredProject-staging-* directory must be cleaned up on restart")

        // 4. Execute real source recovery + build + bounded behavior verification
        let specs = [
            BehaviorTestSpec(arguments: ["3"]),
            BehaviorTestSpec(arguments: ["10"])
        ]
        let run1 = try await coordinator1.generateAndBuildRecoveredProject(
            projectID: projectID,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )
        XCTAssertEqual(run1.report.status, .behaviorVerifiedBounded)
        XCTAssertTrue(run1.report.buildSucceeded)
        let receipt1 = try XCTUnwrap(coordinator1.loadRecoveredProjectProvenance(projectID: projectID))
        let zipData1 = try Data(contentsOf: run1.zipURL)
        try store1.close()

        // 5. Reopen SQLite (second restart) and re-run generateAndBuildRecoveredProject to verify idempotency
        let store2 = ProjectStore(root: projectsRoot)
        defer { try? store2.close() }
        let coordinator2 = ResearchCoordinator(store: store2)

        let loadedAfterRestart = try XCTUnwrap(coordinator2.loadRecoveredProjectReport(projectID: projectID))
        XCTAssertEqual(loadedAfterRestart.report.status, .behaviorVerifiedBounded)
        let receiptAfterRestart = try XCTUnwrap(coordinator2.loadRecoveredProjectProvenance(projectID: projectID))
        XCTAssertEqual(receiptAfterRestart.zipSHA256, receipt1.zipSHA256)

        let run2 = try await coordinator2.generateAndBuildRecoveredProject(
            projectID: projectID,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )
        XCTAssertEqual(run2.report.status, .behaviorVerifiedBounded)
        let receipt2 = try XCTUnwrap(coordinator2.loadRecoveredProjectProvenance(projectID: projectID))
        let zipData2 = try Data(contentsOf: run2.zipURL)

        let persisted2 = try XCTUnwrap(coordinator2.projects.first(where: { $0.id == projectID }))
        let evidenceIDs = persisted2.evidence.map(\.id)
        XCTAssertEqual(Set(evidenceIDs).count, evidenceIDs.count, "Idempotent rerun must never duplicate Evidence IDs in SQLite")

        let recoveredEvidence2 = try XCTUnwrap(persisted2.evidence.first(where: { $0.id == receipt2.evidenceID }))
        let recoveredDir = analysisDir.appendingPathComponent("RecoveredProject", isDirectory: true)
        let chain2 = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: run2.report,
            receipt: receipt2,
            evidence: recoveredEvidence2,
            zipURL: run2.zipURL,
            ghidraAnalysisURL: ghidraURL
        )
        XCTAssertTrue(chain2.verified, "Provenance chain must remain valid after restart + rerun: \(chain2.failures)")

        let remainingStaging = (try? fm.contentsOfDirectory(at: analysisDir, includingPropertiesForKeys: nil))?
            .filter { $0.lastPathComponent.hasPrefix(".RecoveredProject-staging-") } ?? []
        XCTAssertTrue(remainingStaging.isEmpty, "No staging directories should remain after recovery")

        // 6. Side-effect consistency on subsequent failed rebuild:
        //    A failed rebuild must preserve the prior working RecoveredProject/, ZIP, and provenance receipt!
        let brokenGhidra = GhidraResult(
            schemaVersion: 1,
            program: "restart_calc",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "int _main(void)",
                    bodyBytes: 16,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: "int _main(void) { @@@ SYNTAX_ERROR_UNRECOVERABLE @@@ ; }",
                    parameters: []
                )
            ],
            sha256: binarySHA
        )
        try JSONEncoder.revo.encode(brokenGhidra).write(to: ghidraURL, options: .atomic)

        let failedRun = try await coordinator2.generateAndBuildRecoveredProject(
            projectID: projectID,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )
        XCTAssertFalse(failedRun.report.buildSucceeded)
        XCTAssertEqual(failedRun.report.status, .partiallyReconstructed)

        // Prior working ZIP, provenance receipt, and RecoveredProject must remain untouched
        let preservedReceipt = try XCTUnwrap(coordinator2.loadRecoveredProjectProvenance(projectID: projectID))
        XCTAssertEqual(preservedReceipt.zipSHA256, receipt2.zipSHA256, "Failed rebuild must not overwrite prior working provenance receipt")
        XCTAssertEqual(preservedReceipt.reportSHA256, receipt2.reportSHA256)
        let preservedZIPData = try Data(contentsOf: run2.zipURL)
        XCTAssertEqual(preservedZIPData, zipData2, "Failed rebuild must not overwrite prior working standalone ZIP")
        XCTAssertFalse(zipData1.isEmpty)

        // Restore validGhidraData and verify preserved artifacts still pass full provenance chain check
        try validGhidraData.write(to: ghidraURL, options: .atomic)
        let preservedReport = try XCTUnwrap(coordinator2.loadRecoveredProjectReport(projectID: projectID)?.report)
        let chainPreserved = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: preservedReport,
            receipt: preservedReceipt,
            evidence: recoveredEvidence2,
            zipURL: run2.zipURL,
            ghidraAnalysisURL: ghidraURL
        )
        XCTAssertTrue(chainPreserved.verified, "Preserved working artifacts must still pass full provenance verification: \(chainPreserved.failures)")

        // Failed attempt evidence must be persisted as .unresolved and survive SQLite reopen
        try store2.close()
        let store3 = ProjectStore(root: projectsRoot)
        defer { try? store3.close() }
        let coordinator3 = ResearchCoordinator(store: store3)
        let persisted3 = try XCTUnwrap(coordinator3.projects.first(where: { $0.id == projectID }))
        XCTAssertTrue(
            persisted3.evidence.contains(where: { $0.id.hasPrefix("recovered-project-failed-\(projectID)-") && $0.kind == .unresolved }),
            "Failed rebuild attempt must persist an .unresolved Evidence record in SQLite"
        )
    }

    func testMachOSymtabMetadataExtractsNamedDataGlobalsAndExcludesCode() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinSymtabMeta-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)

        let cSource = scratch.appendingPathComponent("symtab_globals.c")
        let binary = scratch.appendingPathComponent("symtab_globals")
        let code = """
        #include <stdint.h>
        #include <stdio.h>

        typedef struct {
            uint32_t magic;
            uint32_t balance;
            uint32_t weights[4];
        } Ledger;

        Ledger g_ledger = { 0x13572468u, 1000u, { 3u, 7u, 11u, 19u } };
        const uint32_t k_sbox[8] = { 0x11u, 0x29u, 0x43u, 0x67u, 0x89u, 0xabu, 0xcdu, 0xefu };

        __attribute__((noinline))
        uint32_t compute_score(uint32_t idx) {
            return g_ledger.magic ^ g_ledger.balance ^ g_ledger.weights[idx & 3u] ^ k_sbox[idx & 7u];
        }

        int main(int argc, char **argv) {
            printf("%u\\n", compute_score((uint32_t)argc));
            return 0;
        }
        """
        try code.write(to: cSource, atomically: true, encoding: .utf8)
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O2", cSource.path, "-o", binary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let meta = try XCTUnwrap(SourceProjectGenerator.readMachOImageMetadata(from: binary))
        let names = Set(meta.dataSymbols.map(\.name))
        XCTAssertTrue(names.contains("_g_ledger"), "LC_SYMTAB must expose initialized __DATA global _g_ledger; got: \(names)")
        XCTAssertTrue(names.contains("_k_sbox"), "LC_SYMTAB must expose initialized __TEXT,__const global _k_sbox; got: \(names)")
        XCTAssertFalse(names.contains("_main"), "Executable code symbol _main must not be classified as a data global")
        XCTAssertFalse(names.contains("_compute_score"), "Executable code symbol _compute_score must not be classified as a data global")
    }

    func testO2UnstrippedNamedInitializedGlobalsRecoverBuildVerify() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run the real unstripped ARM64 -O2 named initialized globals recovery test.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO2NamedGlobals-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let originalDir = scratch.appendingPathComponent("Original", isDirectory: true)
        let ghidraDir = scratch.appendingPathComponent("Ghidra", isDirectory: true)
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        try FileManager.default.createDirectory(at: originalDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)

        let cSource = originalDir.appendingPathComponent("o2_named_globals.c")
        let originalBinary = originalDir.appendingPathComponent("o2_named_globals")
        let programCode = """
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>

        typedef struct {
            uint32_t magic;
            uint32_t balance;
            uint32_t weights[4];
        } Ledger;

        Ledger g_ledger = { 0x13572468u, 1000u, { 3u, 7u, 11u, 19u } };
        const uint32_t k_sbox[8] = { 0x11u, 0x29u, 0x43u, 0x67u, 0x89u, 0xabu, 0xcdu, 0xefu };
        uint32_t g_seed = 0x5a5au;

        __attribute__((noinline))
        uint32_t apply_step(uint32_t idx, uint32_t delta) {
            uint32_t w = g_ledger.weights[idx & 3u];
            uint32_t s = k_sbox[(idx + delta) & 7u];
            g_ledger.balance += delta * w + s;
            g_seed = (g_seed * 33u) ^ g_ledger.magic ^ g_ledger.balance;
            return g_seed;
        }

        int main(int argc, char **argv) {
            uint32_t steps = (argc > 1) ? (uint32_t)strtoul(argv[1], NULL, 10) : 3u;
            uint32_t delta = (argc > 2) ? (uint32_t)strtoul(argv[2], NULL, 10) : 5u;
            if (steps > 16u) steps = 16u;
            uint32_t acc = g_ledger.magic;
            for (uint32_t i = 0; i < steps; i++) {
                acc ^= apply_step(i, delta + i);
            }
            printf("bal=%u seed=%u acc=%u\\n", g_ledger.balance, g_seed, acc);
            return (int)(acc & 0x3fu);
        }
        """
        try programCode.write(to: cSource, atomically: true, encoding: .utf8)
        // Intentionally unstripped (-O2 without `strip`) so Ghidra emits named symbols `_g_ledger`, `_k_sbox`, `_g_seed`.
        let compile = try ProcessRunner.run("/usr/bin/xcrun",
            ["clang", "-arch", "arm64", "-O2", cSource.path, "-o", originalBinary.path],
            timeout: 30)
        XCTAssertEqual(compile.status, 0, compile.stderr)

        let facts = try StaticAnalyzer.inspect(originalBinary)
        let analysis = try GhidraAdapter.analyze(originalBinary, outputDirectory: ghidraDir)
        XCTAssertGreaterThanOrEqual(analysis.functions.count, 2)

        let generated = try SourceProjectGenerator.generate(
            projectName: "O2NamedGlobalsApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir,
            sourceBinaryURL: originalBinary
        )

        // Confirm recovered.h maps named Mach-O globals to non-zero initialized backing memory
        let headerText = try String(contentsOf: generated.headerURL, encoding: .utf8)
        XCTAssertTrue(headerText.contains("unbin_mem_"), "Expected address-mapped backing buffer in recovered.h")

        let specs: [BehaviorTestSpec] = [
            BehaviorTestSpec(arguments: ["1", "2"]),
            BehaviorTestSpec(arguments: ["4", "7"]),
            BehaviorTestSpec(arguments: ["8", "13"]),
            BehaviorTestSpec(arguments: ["0", "9"])
        ]
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "O2NamedGlobalsApp",
            facts: facts,
            originalBinaryURL: originalBinary,
            behaviorTestSpecs: specs,
            executionAuthorized: true
        )
        XCTAssertTrue(report.buildSucceeded, "Unstripped ARM64 -O2 named globals project must build cleanly: \(report.notes)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "Expected behaviorVerifiedBounded; cases: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, 4)
        XCTAssertTrue(report.behaviorCases.allSatisfy(\.matched), "All 4 differential cases must match: \(report.behaviorCases)")
    }

    func testMultiModulePartitioningGlobalsExternCleanRoomMakeCMakeAndProvenance() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinMultiModule-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        let zipURL = scratch.appendingPathComponent("MultiModuleApp-RecoveredSource.zip")
        let unpackDir = scratch.appendingPathComponent("CleanRoom", isDirectory: true)

        let fnMathAdd = GhidraFunction(
            name: "_math_add",
            entryAddress: "0x100001000",
            imageRelativeOffset: "0x1000",
            signature: "int64_t _math_add(int64_t a, int64_t b)",
            bodyBytes: 48,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int64_t _math_add(int64_t a, int64_t b) {
                g_shared_counter = g_shared_counter + 1;
                DAT_100008000 = DAT_100008000 + (uint32_t)(a + b);
                return a + b;
            }
            """
        )
        let fnMathMul = GhidraFunction(
            name: "_math_mul",
            entryAddress: "0x100001040",
            imageRelativeOffset: "0x1040",
            signature: "int64_t _math_mul(int64_t a, int64_t b)",
            bodyBytes: 48,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int64_t _math_mul(int64_t a, int64_t b) {
                g_shared_counter = g_shared_counter + 1;
                return a * b;
            }
            """
        )
        let fnIoFormat = GhidraFunction(
            name: "_io_format",
            entryAddress: "0x100001080",
            imageRelativeOffset: "0x1080",
            signature: "int64_t _io_format(int64_t val)",
            bodyBytes: 48,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int64_t _io_format(int64_t val) {
                return val + g_shared_counter;
            }
            """
        )
        let fnIoEmit = GhidraFunction(
            name: "_io_emit",
            entryAddress: "0x1000010c0",
            imageRelativeOffset: "0x10c0",
            signature: "void _io_emit(int64_t val)",
            bodyBytes: 48,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            void _io_emit(int64_t val) {
                _printf("val=%lld dat=%u cnt=%lld\\n", (long long)val, DAT_100008000, (long long)g_shared_counter);
            }
            """
        )
        let fnSingleton = GhidraFunction(
            name: "_helper_once",
            entryAddress: "0x100001100",
            imageRelativeOffset: "0x1100",
            signature: "int64_t _helper_once(int64_t x)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int64_t _helper_once(int64_t x) {
                return x + 1;
            }
            """
        )
        let fnMain = GhidraFunction(
            name: "_main",
            entryAddress: "0x100001140",
            imageRelativeOffset: "0x1140",
            signature: "int _main(void)",
            bodyBytes: 80,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: """
            int _main(void) {
                int64_t s = _math_add(3, 4);
                int64_t p = _math_mul(s, _helper_once(2));
                int64_t f = _io_format(p);
                _io_emit(f);
                return 0;
            }
            """
        )

        let facts = FileFacts(
            name: "multi_module_bin",
            format: "Mach-O",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 2048,
            sha256: String(repeating: "d", count: 64),
            executableSHA256: nil,
            imageUUID: "99999999-9999-9999-9999-999999999999",
            entryFileOffset: 0x1140,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_math_add", "_math_mul", "_io_format", "_io_emit", "_helper_once", "_main"],
            objectiveCClasses: [],
            objectiveCSelectors: [],
            objectiveCMethods: [],
            warnings: []
        )
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "multi_module_bin",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [fnMathAdd, fnMathMul, fnIoFormat, fnIoEmit, fnSingleton, fnMain],
            sha256: facts.sha256,
            analysisArchitecture: "arm64",
            analysisSliceSHA256: facts.sha256
        )

        let generated = try SourceProjectGenerator.generate(
            projectName: "MultiModuleApp",
            facts: facts,
            analysis: analysis,
            outputDirectory: recoveredDir
        )

        // Verify partitioning: src/globals.c, src/math.c, src/io.c, src/core.c, src/main.c
        let globalsURL = try XCTUnwrap(generated.globalsURL)
        XCTAssertEqual(globalsURL.lastPathComponent, "globals.c")
        XCTAssertEqual(generated.moduleURLs.map(\.lastPathComponent), ["io.c", "math.c"])

        let globalsSource = try String(contentsOf: globalsURL, encoding: .utf8)
        let coreSource = try String(contentsOf: generated.implementationURL, encoding: .utf8)
        let mathSource = try String(contentsOf: recoveredDir.appendingPathComponent("src/math.c"), encoding: .utf8)
        let ioSource = try String(contentsOf: recoveredDir.appendingPathComponent("src/io.c"), encoding: .utf8)
        XCTAssertTrue(globalsSource.contains("uint8_t unbin_mem_100008000["), "Backing buffer must live in src/globals.c")
        XCTAssertFalse(coreSource.contains("uint8_t unbin_mem_100008000["), "Backing buffer must not be duplicated in src/core.c")
        XCTAssertTrue(mathSource.contains("math_add(") && mathSource.contains("math_mul("))
        XCTAssertTrue(ioSource.contains("io_format(") && ioSource.contains("io_emit("))
        XCTAssertTrue(coreSource.contains("helper_once(") && coreSource.contains("unbin_recovered_main("))

        let makefileText = try String(contentsOf: generated.makefileURL, encoding: .utf8)
        let cmakeText = try String(contentsOf: generated.cmakeURL, encoding: .utf8)
        XCTAssertTrue(makefileText.contains("build/globals.o") && makefileText.contains("build/io.o") && makefileText.contains("build/math.o"))
        XCTAssertTrue(cmakeText.contains("src/globals.c") && cmakeText.contains("src/io.c") && cmakeText.contains("src/math.c"))

        // Build & auto-repair (Repair 6 must emit `extern int64_t g_shared_counter;` in recovered.h and storage in src/globals.c)
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "MultiModuleApp",
            facts: facts,
            executionAuthorized: false,
            maxRepairIterations: 3
        )
        XCTAssertTrue(report.buildSucceeded, "Multi-module project must build cleanly: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .buildVerified)

        let repairedHeader = try String(contentsOf: generated.headerURL, encoding: .utf8)
        let repairedGlobals = try String(contentsOf: globalsURL, encoding: .utf8)
        XCTAssertTrue(repairedHeader.contains("extern int64_t g_shared_counter;"))
        XCTAssertTrue(repairedGlobals.contains("int64_t g_shared_counter = 0;"))

        // Verify sourceFileDigests tracks every partitioned file
        for rel in ["include/recovered.h", "src/globals.c", "src/core.c", "src/io.c", "src/math.c", "src/main.c", "Makefile", "CMakeLists.txt"] {
            XCTAssertNotNil(report.sourceFileDigests[rel], "Missing SHA-256 digest for \(rel)")
        }

        // Export clean-room ZIP and verify provenance chain
        let zipMeta = try SourceProjectGenerator.exportStandaloneZIP(projectDirectory: recoveredDir, outputZIP: zipURL)
        let reportData = try Data(contentsOf: generated.reportURL)
        let reportSHA = SHA256.hash(data: reportData).map { String(format: "%02x", $0) }.joined()
        let receipt = RecoveredProjectProvenanceReceipt(
            projectID: "multi-module-test",
            projectName: "MultiModuleApp",
            sourceBinarySHA256: facts.sha256,
            ghidraAnalysisSHA256: nil,
            ghidraEvidenceIDs: [],
            sourceFileDigests: report.sourceFileDigests,
            behaviorCasesDigest: report.behaviorCasesDigest,
            reportSHA256: reportSHA,
            evidenceID: "ev-multi-module",
            zipFileName: zipURL.lastPathComponent,
            zipSHA256: zipMeta.sha256,
            zipBytes: zipMeta.bytes,
            exportedAt: .now
        )
        let multiModuleEvidence = Evidence(
            id: "ev-multi-module",
            kind: .derived,
            title: "Multi-module recovered project",
            detail: "reportSHA256=\(reportSHA) zipSHA256=\(zipMeta.sha256)",
            source: "SourceProjectGenerator",
            provenance: EvidenceProvenance(
                projectID: "multi-module-test",
                binarySHA256: facts.sha256,
                tool: "SourceProjectGenerator",
                relatedEvidenceIDs: [],
                analysisSliceSHA256: nil
            )
        )
        let provResult = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: report,
            receipt: receipt,
            evidence: multiModuleEvidence,
            zipURL: zipURL
        )
        XCTAssertTrue(provResult.verified, "Provenance chain must verify: \(provResult.failures)")

        // Unpack ZIP in clean-room directory and verify both `make` and `cmake` + runtime shared-global output
        try FileManager.default.createDirectory(at: unpackDir, withIntermediateDirectories: true)
        let unzip = try ProcessRunner.run("/usr/bin/unzip", ["-q", zipURL.path, "-d", unpackDir.path], timeout: 30)
        XCTAssertEqual(unzip.status, 0, unzip.stderr)
        let cleanRoot = unpackDir.appendingPathComponent("RecoveredProject", isDirectory: true)

        let makeRun = try ProcessRunner.run("/usr/bin/make", ["-C", cleanRoot.path], timeout: 60)
        XCTAssertEqual(makeRun.status, 0, makeRun.stderr)
        let execRun = try ProcessRunner.run(cleanRoot.appendingPathComponent("build/MultiModuleApp").path, [], timeout: 10)
        XCTAssertEqual(execRun.status, 0, execRun.stderr)
        // math_add(3,4)=7 (cnt=1, DAT=7); math_mul(7,3)=21 (cnt=2); io_format(21)=23; io_emit -> val=23 dat=7 cnt=2
        XCTAssertEqual(execRun.stdout, "val=23 dat=7 cnt=2\n", "Shared globals across src/math.c, src/io.c, and src/globals.c must match")

        if FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/cmake")
            || FileManager.default.isExecutableFile(atPath: "/usr/local/bin/cmake") {
            let cmakeBin = FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/cmake")
                ? "/opt/homebrew/bin/cmake"
                : "/usr/local/bin/cmake"
            let cmakeBuildDir = cleanRoot.appendingPathComponent("cmake_build", isDirectory: true)
            let cfg = try ProcessRunner.run(cmakeBin, ["-S", cleanRoot.path, "-B", cmakeBuildDir.path], timeout: 60)
            XCTAssertEqual(cfg.status, 0, cfg.stderr)
            let bld = try ProcessRunner.run(cmakeBin, ["--build", cmakeBuildDir.path], timeout: 60)
            XCTAssertEqual(bld.status, 0, bld.stderr)
            let cmakeExec = try ProcessRunner.run(cmakeBuildDir.appendingPathComponent("MultiModuleApp").path, [], timeout: 10)
            XCTAssertEqual(cmakeExec.status, 0, cmakeExec.stderr)
            XCTAssertEqual(cmakeExec.stdout, "val=23 dat=7 cnt=2\n")
        }

        // Tamper detection on partitioned module file
        try (mathSource + "\n/* tampered */\n").write(to: recoveredDir.appendingPathComponent("src/math.c"), atomically: true, encoding: .utf8)
        let tamperedProv = SourceProjectGenerator.verifyProvenanceChain(
            projectDirectory: recoveredDir,
            report: report,
            receipt: receipt,
            evidence: multiModuleEvidence,
            zipURL: zipURL
        )
        XCTAssertFalse(tamperedProv.verified, "Tampering with src/math.c must break provenance verification")
    }

    func testO3FloatBitfieldJumpTableAndSIMDVectorizedRecoverBuildVerify() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run live Ghidra ARM64 -O3 float/bitfield/jump-table/SIMD recovery test.")
        }

        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO3FloatBitfieldJumpSIMD-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        let cSource = """
        #include <math.h>
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>

        struct PacketHeader {
            unsigned int version : 3;
            unsigned int flags : 5;
            int delta : 12;
            unsigned int channel : 4;
            unsigned int tag : 8;
        };

        __attribute__((noinline))
        static int32_t dispatch_op(int op, int32_t x, int32_t y) {
            switch (op & 15) {
                case 0:  return (x + y) ^ 0x11;
                case 1:  return (x - y) + 7;
                case 2:  return (x * 3) - y;
                case 3:  return (x ^ y) + 19;
                case 4:  return (x & 0xff) + (y << 2);
                case 5:  return (x | 0x3c) - (y >> 1);
                case 6:  return (x + 5) * (y + 3);
                case 7:  return (x ^ 0x5a5a) + y;
                case 8:  return (y * 5) - (x * 2);
                case 9:  return ((x + y) >> 1) + 41;
                case 10: return (x - 13) ^ (y + 29);
                case 11: return (x * 7) ^ (y * 11);
                case 12: return (x + 101) - (y * 3);
                case 13: return (x ^ (y << 1)) + 3;
                case 14: return ((x & 0x7f) * 9) + y;
                default: return (x + y + 17) ^ 0x33;
            }
        }

        __attribute__((noinline))
        static int32_t simd_dot_and_mix(const int32_t * __restrict a, const int32_t * __restrict b, int n) {
            int32_t acc = 0;
            for (int i = 0; i < n; i++) {
                acc += (a[i] * b[i]) + (a[i] ^ b[i]);
            }
            return acc;
        }

        __attribute__((noinline))
        static double fp_energy(const float * __restrict vals, int n, double scale) {
            double sum = 0.0;
            for (int i = 0; i < n; i++) {
                double v = (double)vals[i] * scale;
                sum += fabs(v) + sqrt(v * v + 1.0);
            }
            return floor(sum * 100.0) / 100.0;
        }

        int main(int argc, char **argv) {
            if (argc < 4) {
                fprintf(stderr, "usage: <seed> <op> <scale_x100>\\n");
                return 2;
            }
            int32_t seed = (int32_t)strtol(argv[1], NULL, 10);
            int op = (int)strtol(argv[2], NULL, 10);
            double scale = (double)strtol(argv[3], NULL, 10) / 100.0;

            struct PacketHeader hdr;
            hdr.version = (unsigned int)(seed & 7);
            hdr.flags = (unsigned int)((seed >> 3) & 31);
            hdr.delta = (seed % 500) - 250;
            hdr.channel = (unsigned int)(op & 15);
            hdr.tag = (unsigned int)((seed * 13 + op) & 0xff);

            int32_t *a = (int32_t *)calloc(16, sizeof(int32_t));
            int32_t *b = (int32_t *)calloc(16, sizeof(int32_t));
            float *fvals = (float *)calloc(16, sizeof(float));
            if (!a || !b || !fvals) return 3;
            for (int i = 0; i < 16; i++) {
                a[i] = seed + i * 3 + hdr.delta;
                b[i] = (op + 1) * (i + 2) - (int32_t)hdr.flags;
                fvals[i] = (float)((a[i] - b[i]) % 37) * 0.25f;
            }

            int32_t j = dispatch_op(op, (int32_t)hdr.tag + hdr.delta, (int32_t)hdr.version * 10 + (int32_t)hdr.flags);
            int32_t s = simd_dot_and_mix(a, b, 16);
            double e = fp_energy(fvals, 16, scale);

            printf("hdr=%u:%u:%d:%u:%u j=%d s=%d e=%.2f\\n",
                   hdr.version, hdr.flags, hdr.delta, hdr.channel, hdr.tag,
                   j, s, e);
            free(a);
            free(b);
            free(fvals);
            return (j & 1) ? 0 : 1;
        }
        """

        let sourceURL = scratch.appendingPathComponent("o3_complex.c")
        let binaryURL = scratch.appendingPathComponent("o3_complex")
        try cSource.write(to: sourceURL, atomically: true, encoding: .utf8)

        let compile = try ProcessRunner.run("/usr/bin/clang", [
            "-O3", "-arch", "arm64", sourceURL.path, "-lm", "-o", binaryURL.path
        ], timeout: 30)
        XCTAssertEqual(compile.status, 0, "clang -O3 failed: \(compile.stderr)")

        let facts = try StaticAnalyzer.inspect(binaryURL)
        let ghidraDir = scratch.appendingPathComponent("ghidra_out", isDirectory: true)
        let ghidra = try GhidraAdapter.analyze(binaryURL, outputDirectory: ghidraDir)
        let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "O3ComplexApp",
            facts: facts,
            analysis: ghidra,
            outputDirectory: recoveredDir,
            sourceBinaryURL: binaryURL
        )

        let testInputs: [[String]] = [
            ["17", "0", "125"],
            ["-43", "6", "75"],
            ["319", "11", "250"],
            ["0", "15", "50"],
            ["12"] // error path -> exit 2 + stderr
        ]
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "O3ComplexApp",
            facts: facts,
            originalBinaryURL: binaryURL,
            behaviorTestArguments: testInputs,
            executionAuthorized: true,
            maxRepairIterations: 5
        )
        XCTAssertTrue(report.buildSucceeded, "-O3 complex project failed to compile: \(report.repairAttempts)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "-O3 complex behavior mismatch: \(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.count, testInputs.count)
        for c in report.behaviorCases {
            XCTAssertTrue(c.matched, "Mismatch for \(c.arguments): orig=(\(c.originalExitCode), out=\(c.originalStdout), err=\(c.originalStderr)) vs rebuilt=(\(c.rebuiltExitCode), out=\(c.rebuiltStdout), err=\(c.rebuiltStderr))")
        }
    }

    func testO2AndO3MultiModuleInitializedGlobalsCleanRoomMakeCMakeConsistency() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to run live Ghidra ARM64 -O2/-O3 multi-module clean-room Make/CMake test.")
        }

        let cSource = """
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>

        /* Non-zero initialized globals in __DATA and __TEXT/__const shared across modules */
        uint32_t g_ledger_weights[8] = { 13u, 29u, 47u, 71u, 103u, 137u, 179u, 223u };
        int32_t g_ledger_bias = 42;
        uint32_t g_codec_salt = 0x5A3Cu;

        __attribute__((noinline))
        int32_t ledger_apply(int32_t seed, int32_t step) {
            uint32_t idx = (uint32_t)(seed + step) & 7u;
            int32_t delta = (int32_t)g_ledger_weights[idx] + g_ledger_bias;
            g_ledger_bias = (g_ledger_bias + step * 3) & 0x3ff;
            return delta ^ (seed * 5);
        }

        __attribute__((noinline))
        uint32_t ledger_checksum(int32_t acc, int32_t rounds) {
            uint32_t h = (uint32_t)acc ^ g_codec_salt;
            for (int32_t i = 0; i < rounds; i++) {
                h = ((h << 3) | (h >> 29)) + g_ledger_weights[(uint32_t)i & 7u];
            }
            return h;
        }

        __attribute__((noinline))
        uint32_t codec_encode(uint32_t v, int32_t rounds) {
            uint32_t x = v ^ g_codec_salt;
            for (int32_t i = 0; i < rounds; i++) {
                x = (x * 33u) ^ (g_ledger_weights[(uint32_t)(i + 1) & 7u] + (uint32_t)i);
            }
            return x;
        }

        __attribute__((noinline))
        uint32_t codec_mix(uint32_t a, uint32_t b) {
            g_codec_salt = (g_codec_salt + 17u) ^ (a & 0xffu);
            return (a ^ (b << 5)) + g_codec_salt;
        }

        int main(int argc, char **argv) {
            if (argc < 3) {
                fprintf(stderr, "usage: <seed> <rounds>\\n");
                return 2;
            }
            int32_t seed = (int32_t)strtol(argv[1], NULL, 10);
            int32_t rounds = (int32_t)strtol(argv[2], NULL, 10);
            if (rounds < 1 || rounds > 16) {
                fprintf(stderr, "invalid rounds: %d\\n", rounds);
                return 3;
            }
            int32_t a = ledger_apply(seed, rounds);
            uint32_t chk = ledger_checksum(a, rounds);
            uint32_t enc = codec_encode(chk, rounds);
            uint32_t mixed = codec_mix(enc, (uint32_t)a);
            printf("a=%d chk=%u enc=%u mix=%u bias=%d salt=%u\\n",
                   a, chk, enc, mixed, g_ledger_bias, g_codec_salt);
            return (mixed & 1u) ? 0 : 1;
        }
        """

        let testInputs: [[String]] = [
            ["7", "4"],
            ["-19", "8"],
            ["105", "12"],
            ["0", "1"],
            ["5", "0"],   // error path -> exit 3 + stderr
            ["5"]         // usage path -> exit 2 + stderr
        ]

        let cmakeBin: String? = [
            "/opt/homebrew/bin/cmake",
            "/usr/local/bin/cmake"
        ].first { FileManager.default.isExecutableFile(atPath: $0) }

        for optFlag in ["-O2", "-O3"] {
            let tag = optFlag.replacingOccurrences(of: "-", with: "")
            let scratch = FileManager.default.temporaryDirectory
                .appendingPathComponent("UnbinMultiMod\(tag)-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: scratch) }

            let sourceURL = scratch.appendingPathComponent("multi_mod_\(tag).c")
            let binaryURL = scratch.appendingPathComponent("multi_mod_\(tag)")
            try cSource.write(to: sourceURL, atomically: true, encoding: .utf8)

            let compile = try ProcessRunner.run("/usr/bin/clang", [
                optFlag, "-arch", "arm64", sourceURL.path, "-o", binaryURL.path
            ], timeout: 30)
            XCTAssertEqual(compile.status, 0, "clang \(optFlag) failed: \(compile.stderr)")

            let facts = try StaticAnalyzer.inspect(binaryURL)
            let ghidraDir = scratch.appendingPathComponent("ghidra_out", isDirectory: true)
            let ghidra = try GhidraAdapter.analyze(binaryURL, outputDirectory: ghidraDir)

            let recoveredDir = scratch.appendingPathComponent("RecoveredProject", isDirectory: true)
            let projectName = "MultiMod\(tag)App"
            let generated = try SourceProjectGenerator.generate(
                projectName: projectName,
                facts: facts,
                analysis: ghidra,
                outputDirectory: recoveredDir,
                sourceBinaryURL: binaryURL
            )

            // Verify real Ghidra-decompiled functions were partitioned into multiple modules + globals.c
            let moduleNames = Set(generated.moduleURLs.map(\.lastPathComponent))
            XCTAssertTrue(moduleNames.contains("ledger.c"), "\(optFlag): expected src/ledger.c, got \(moduleNames)")
            XCTAssertTrue(moduleNames.contains("codec.c"), "\(optFlag): expected src/codec.c, got \(moduleNames)")
            let globalsURL = try XCTUnwrap(generated.globalsURL)
            let globalsSource = try String(contentsOf: globalsURL, encoding: .utf8)
            XCTAssertTrue(globalsSource.contains("_Alignas(16) uint8_t unbin_mem_"), "\(optFlag): expected 16-byte aligned Mach-O initialized global backing storage in src/globals.c")

            let report = try SourceProjectGenerator.buildAndVerify(
                project: generated,
                projectName: projectName,
                facts: facts,
                originalBinaryURL: binaryURL,
                behaviorTestArguments: testInputs,
                executionAuthorized: true,
                maxRepairIterations: 5
            )
            XCTAssertTrue(report.buildSucceeded, "\(optFlag) build failed: \(report.repairAttempts)")
            XCTAssertEqual(report.status, .behaviorVerifiedBounded, "\(optFlag) behavior mismatch: \(report.behaviorCases)")
            for c in report.behaviorCases {
                XCTAssertTrue(c.matched, "\(optFlag) mismatch for \(c.arguments): orig=(\(c.originalExitCode), out=\(c.originalStdout), err=\(c.originalStderr)) vs rebuilt=(\(c.rebuiltExitCode), out=\(c.rebuiltStdout), err=\(c.rebuiltStderr))")
            }

            // Export standalone ZIP and rebuild in a clean-room directory with minimal clean environment
            let zipURL = scratch.appendingPathComponent("\(projectName)-RecoveredSource.zip")
            _ = try SourceProjectGenerator.exportStandaloneZIP(projectDirectory: recoveredDir, outputZIP: zipURL)

            let unpackDir = scratch.appendingPathComponent("CleanRoom", isDirectory: true)
            try FileManager.default.createDirectory(at: unpackDir, withIntermediateDirectories: true)
            let unzip = try ProcessRunner.run("/usr/bin/unzip", ["-q", zipURL.path, "-d", unpackDir.path], timeout: 30)
            XCTAssertEqual(unzip.status, 0, "\(optFlag) unzip failed: \(unzip.stderr)")
            let cleanRoot = unpackDir.appendingPathComponent("RecoveredProject", isDirectory: true)

            let cleanEnv = ["PATH": "/opt/homebrew/bin:/usr/bin:/bin"]

            // 1) Clean-room Make build + runtime consistency check
            let makeRun = try ProcessRunner.run("/usr/bin/env", ["-i", "PATH=/opt/homebrew/bin:/usr/bin:/bin", "/usr/bin/make", "-C", cleanRoot.path], timeout: 60)
            XCTAssertEqual(makeRun.status, 0, "\(optFlag) clean-room make failed: \(makeRun.stderr)")
            let makeBinary = cleanRoot.appendingPathComponent("build/\(projectName)").path

            for c in report.behaviorCases {
                let run = try ProcessRunner.run(makeBinary, c.arguments, timeout: 10, environment: cleanEnv)
                XCTAssertEqual(run.status, c.originalExitCode, "\(optFlag) make exit mismatch for \(c.arguments)")
                XCTAssertEqual(run.stdout, c.originalStdout, "\(optFlag) make stdout mismatch for \(c.arguments)")
                XCTAssertEqual(run.stderr, c.originalStderr, "\(optFlag) make stderr mismatch for \(c.arguments)")
            }

            // 2) Clean-room CMake build + runtime consistency check
            if let cmakeBin {
                let cmakeBuildDir = cleanRoot.appendingPathComponent("cmake_build", isDirectory: true)
                let cfg = try ProcessRunner.run("/usr/bin/env", ["-i", "PATH=/opt/homebrew/bin:/usr/bin:/bin", cmakeBin, "-S", cleanRoot.path, "-B", cmakeBuildDir.path], timeout: 60)
                XCTAssertEqual(cfg.status, 0, "\(optFlag) clean-room cmake configure failed: \(cfg.stderr)")
                let bld = try ProcessRunner.run("/usr/bin/env", ["-i", "PATH=/opt/homebrew/bin:/usr/bin:/bin", cmakeBin, "--build", cmakeBuildDir.path], timeout: 60)
                XCTAssertEqual(bld.status, 0, "\(optFlag) clean-room cmake build failed: \(bld.stderr)")
                let cmakeBinary = cmakeBuildDir.appendingPathComponent(projectName).path

                for c in report.behaviorCases {
                    let run = try ProcessRunner.run(cmakeBinary, c.arguments, timeout: 10, environment: cleanEnv)
                    XCTAssertEqual(run.status, c.originalExitCode, "\(optFlag) cmake exit mismatch for \(c.arguments)")
                    XCTAssertEqual(run.stdout, c.originalStdout, "\(optFlag) cmake stdout mismatch for \(c.arguments)")
                    XCTAssertEqual(run.stderr, c.originalStderr, "\(optFlag) cmake stderr mismatch for \(c.arguments)")
                }
            }
        }
    }

    func testRelativeWorkingDirectoryFileSideEffectsLargeStdinNoSigpipeAndVerifyScript() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinWP3Item106-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        // Self-compiled ARM64 fixture that:
        // 1) Reads/writes RELATIVE file paths ("seed.txt" -> "result.txt") without {{WORK_DIR}} in argv
        // 2) Reads an environment variable ("UNBIN_TAG") and optional stdin
        // 3) Supports an early-exit mode ("early") that closes without reading large stdin (tests F_SETNOSIGPIPE)
        let cSource = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>

        int main(int argc, char **argv) {
            if (argc > 1 && strcmp(argv[1], "early") == 0) {
                puts("EARLY_EXIT");
                return 7;
            }
            const char *tag = getenv("UNBIN_TAG");
            if (!tag) tag = "none";

            FILE *fin = fopen("seed.txt", "rb");
            if (!fin) {
                fprintf(stderr, "missing seed.txt\\n");
                return 2;
            }
            char fbuf[128];
            size_t fn = fread(fbuf, 1, sizeof(fbuf) - 1, fin);
            fclose(fin);
            fbuf[fn] = '\\0';

            char inbuf[128];
            size_t sn = fread(inbuf, 1, sizeof(inbuf) - 1, stdin);
            inbuf[sn] = '\\0';

            FILE *fout = fopen("result.txt", "wb");
            if (!fout) {
                fprintf(stderr, "cannot write result.txt\\n");
                return 3;
            }
            fprintf(fout, "tag=%s;seed=%s;in=%s", tag, fbuf, inbuf);
            fclose(fout);

            printf("OK:%s:%zu\\n", tag, fn + sn);
            return 0;
        }
        """
        let srcURL = scratch.appendingPathComponent("rel_io.c")
        let binURL = scratch.appendingPathComponent("rel_io_orig")
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)

        let clang = try ProcessRunner.run("/usr/bin/clang", ["-O2", "-o", binURL.path, srcURL.path], timeout: 30)
        XCTAssertEqual(clang.status, 0, "clang failed: \(clang.stderr)")

        let facts = try StaticAnalyzer.inspect(binURL)
        let mainDecomp = """
        undefined8 _main(int argc, char **argv) {
            if (argc > 1 && strcmp(argv[1], "early") == 0) {
                puts("EARLY_EXIT");
                return 7;
            }
            const char *tag = getenv("UNBIN_TAG");
            if (!tag) tag = "none";

            FILE *fin = fopen("seed.txt", "rb");
            if (!fin) {
                fprintf(stderr, "missing seed.txt\\n");
                return 2;
            }
            char fbuf[128];
            size_t fn = fread(fbuf, 1, sizeof(fbuf) - 1, fin);
            fclose(fin);
            fbuf[fn] = '\\0';

            char inbuf[128];
            size_t sn = fread(inbuf, 1, sizeof(inbuf) - 1, stdin);
            inbuf[sn] = '\\0';

            FILE *fout = fopen("result.txt", "wb");
            if (!fout) {
                fprintf(stderr, "cannot write result.txt\\n");
                return 3;
            }
            fprintf(fout, "tag=%s;seed=%s;in=%s", tag, fbuf, inbuf);
            fclose(fout);

            printf("OK:%s:%zu\\n", tag, fn + sn);
            return 0;
        }
        """
        let analysis = GhidraResult(
            schemaVersion: 1,
            program: "rel_io_orig",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003e00",
                    imageRelativeOffset: "0x3e00",
                    signature: "undefined8 _main(int argc, char **argv)",
                    bodyBytes: 160,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: mainDecomp
                )
            ],
            sha256: facts.sha256
        )

        let projectDir = scratch.appendingPathComponent("RecoveredRelIO", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "rel_io",
            facts: facts,
            analysis: analysis,
            outputDirectory: projectDir
        )

        // Large stdin (256 KiB) for early-exiting child to verify F_SETNOSIGPIPE prevents SIGPIPE crash
        let largeStdin = String(repeating: "A", count: 256 * 1024)
        let specs: [BehaviorTestSpec] = [
            BehaviorTestSpec(
                arguments: [],
                stdin: "hello-stdin",
                environment: ["UNBIN_TAG": "wp3_rel"],
                inputFiles: ["seed.txt": Data("seed-data".utf8)],
                comparedOutputFiles: ["result.txt"]
            ),
            BehaviorTestSpec(
                arguments: ["early"],
                stdin: largeStdin,
                environment: ["UNBIN_TAG": "ignored"],
                inputFiles: [:],
                comparedOutputFiles: []
            )
        ]

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "rel_io",
            facts: facts,
            originalBinaryURL: binURL,
            behaviorTestSpecs: specs,
            executionAuthorized: true,
            maxRepairIterations: 3
        )

        XCTAssertTrue(report.buildSucceeded, "Expected auto-repair + build to succeed: \(report.notes)")
        XCTAssertEqual(report.status, .behaviorVerifiedBounded)
        XCTAssertEqual(report.behaviorCases.count, 2)
        guard report.behaviorCases.count == 2 else { return }
        XCTAssertTrue(report.behaviorCases[0].matched, "Relative cwd file side-effect case should match")
        XCTAssertEqual(report.behaviorCases[0].fileComparisons.count, 1)
        XCTAssertTrue(report.behaviorCases[0].fileComparisons[0].originalExists)
        XCTAssertTrue(report.behaviorCases[0].fileComparisons[0].rebuiltExists)
        XCTAssertTrue(report.behaviorCases[0].fileComparisons[0].matched)
        XCTAssertTrue(report.behaviorCases[1].matched, "Early-exit large stdin case should match without SIGPIPE")
        XCTAssertEqual(report.behaviorCases[1].rebuiltExitCode, 7)

        // Verify the generated standalone tests/verify_behavior.sh also passes from an unrelated cwd
        let verifyScript = projectDir.appendingPathComponent("tests/verify_behavior.sh")
        XCTAssertTrue(FileManager.default.fileExists(atPath: verifyScript.path))
        let scriptRun = try ProcessRunner.run("/bin/bash", [verifyScript.path], timeout: 20, workingDirectory: "/tmp")
        XCTAssertEqual(scriptRun.status, 0, "verify_behavior.sh failed: \(scriptRun.stdout)\n\(scriptRun.stderr)")
        XCTAssertTrue(scriptRun.stdout.contains("[files verified]"))
    }

    @MainActor
    func testIPACoordinatorSourceProjectReconstructionUsesExecutableSHA256AndExtractedMachO() async throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("revo-ipa-reconstruct-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }

        // 1. Compile a real ARM64 Mach-O fixture with an initialized global
        let cSource = """
        #include <stdio.h>
        int g_ipa_seed = 42;
        int helper_add(int x) { return x + g_ipa_seed; }
        int main(void) {
            printf("ipa=%d\\n", helper_add(8));
            return 0;
        }
        """
        let cURL = scratch.appendingPathComponent("ipa_fixture.c")
        let binURL = scratch.appendingPathComponent("SampleIPABin")
        try cSource.write(to: cURL, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/clang", ["-O1", "-arch", "arm64", cURL.path, "-o", binURL.path], timeout: 30)
        XCTAssertEqual(cc.status, 0, "clang failed: \(cc.stderr)")

        // 2. Package it into a real .ipa archive (Payload/SampleApp.app/{Info.plist, SampleIPABin})
        let payloadApp = scratch.appendingPathComponent("Payload/SampleApp.app", isDirectory: true)
        try FileManager.default.createDirectory(at: payloadApp, withIntermediateDirectories: true)
        let infoPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>CFBundleIdentifier</key>
            <string>com.revo.test.sampleipa</string>
            <key>CFBundleExecutable</key>
            <string>SampleIPABin</string>
            <key>CFBundleShortVersionString</key>
            <string>1.0</string>
        </dict>
        </plist>
        """
        try infoPlist.write(to: payloadApp.appendingPathComponent("Info.plist"), atomically: true, encoding: .utf8)
        try FileManager.default.copyItem(at: binURL, to: payloadApp.appendingPathComponent("SampleIPABin"))

        let ipaURL = scratch.appendingPathComponent("SampleApp.ipa")
        let zipRes = try ProcessRunner.run("/usr/bin/zip", ["-qr", ipaURL.path, "Payload"], timeout: 30, workingDirectory: scratch.path)
        XCTAssertEqual(zipRes.status, 0, "zip failed: \(zipRes.stderr)")

        // 3. Inspect IPA through real StaticAnalyzer to obtain container SHA-256 != executableSHA256
        let facts = try StaticAnalyzer.inspect(ipaURL)
        XCTAssertEqual(facts.format, "iOS 应用归档")
        let execSHA = try XCTUnwrap(facts.executableSHA256)
        XCTAssertNotEqual(facts.sha256, execSHA, "IPA container hash must differ from extracted Mach-O executable hash")

        // 4. Set up a ResearchCoordinator project with Ghidra output bound to executableSHA256
        let projectsRoot = scratch.appendingPathComponent("Projects", isDirectory: true)
        let projectDir = projectsRoot.appendingPathComponent("ipa-proj-1", isDirectory: true)
        let ghidraDir = projectDir.appendingPathComponent("Analysis/Ghidra", isDirectory: true)
        try FileManager.default.createDirectory(at: ghidraDir, withIntermediateDirectories: true)
        let storedIPA = projectDir.appendingPathComponent("SampleApp.ipa")
        try FileManager.default.copyItem(at: ipaURL, to: storedIPA)

        let ghidraResult = GhidraResult(
            schemaVersion: 1,
            program: "SampleIPABin",
            languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_helper_add",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "int _helper_add(int x)",
                    bodyBytes: 32,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: "int _helper_add(int x) {\n  return x + 42;\n}\n"
                ),
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f40",
                    imageRelativeOffset: "0x3f40",
                    signature: "int _main(void)",
                    bodyBytes: 48,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: ["0x100003f00"],
                    pseudocode: "int _main(void) {\n  int r = _helper_add(8);\n  return r - 50;\n}\n"
                )
            ],
            sha256: execSHA,
            analysisArchitecture: "arm64"
        )
        try JSONEncoder.revo.encode(ghidraResult).write(to: ghidraDir.appendingPathComponent("functions.json"), options: .atomic)

        let store = ProjectStore(root: projectsRoot)
        let ghidraEv = Evidence(
            id: "ghidra-ipa-ev-1",
            kind: .derived,
            title: "Ghidra 函数恢复完成",
            detail: "已恢复 2 个函数",
            source: "Ghidra Headless 12.2",
            provenance: EvidenceProvenance(
                binarySHA256: execSHA,
                tool: "Ghidra Headless",
                toolVersion: "12.2",
                imageRelativeOffset: nil
            )
        )
        let now = Date()
        let project = StudyProject(
            id: "ipa-proj-1",
            name: "SampleApp.ipa",
            originalName: "SampleApp.ipa",
            sourcePath: storedIPA.path,
            createdAt: now,
            updatedAt: now,
            state: .completed,
            depth: .standard,
            stage: "分析完成",
            stageDetail: "已完成基础静态分析",
            completedStages: ["文件识别", "Ghidra 函数恢复"],
            facts: facts,
            evidence: [ghidraEv]
        )
        try store.save(project)

        let coordinator = ResearchCoordinator(store: store)

        // 5. Reconstruct source project from IPA (executionAuthorized = false, static-only)
        let (report, zipURL) = try await coordinator.generateAndBuildRecoveredProject(projectID: project.id, executionAuthorized: false)
        XCTAssertTrue(report.buildSucceeded, "IPA source reconstruction should build cleanly: \(report.notes)")
        XCTAssertEqual(report.sourceBinarySHA256, facts.sha256)
        XCTAssertTrue(report.ghidraEvidenceIDs.contains("ghidra-ipa-ev-1"))
        XCTAssertTrue(FileManager.default.fileExists(atPath: zipURL.path))

        // Verify provenance chain audit passes
        let audit = try XCTUnwrap(coordinator.auditRecoveredProjectEvidence(projectID: project.id))
        XCTAssertEqual(audit.tamperStatus, .verifiedIntact, "IPA recovered project provenance audit should pass: \(audit.failures)")
        XCTAssertTrue(audit.failures.isEmpty, "Unexpected provenance failures: \(audit.failures)")

        // 6. Negative fail-closed check: if functions.json carries the IPA container hash instead of executableSHA256, reject!
        var mismatched = ghidraResult
        mismatched.sha256 = facts.sha256
        try JSONEncoder.revo.encode(mismatched).write(to: ghidraDir.appendingPathComponent("functions.json"), options: .atomic)
        do {
            _ = try await coordinator.generateAndBuildRecoveredProject(projectID: project.id, executionAuthorized: false)
            XCTFail("Expected fail-closed rejection when functions.json SHA-256 matches IPA container instead of extracted executable")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("不一致"))
        }
    }

    func testCoreNoticeObjCMethodSyntaxAndRepair6PTRSymbolIsolation() throws {
        // 1. Verify Objective-C method declaration formatting and real clang -x objective-c syntax check
        XCTAssertEqual(SourceProjectGenerator.formatObjectiveCMethodDeclaration(selector: "description"), "- (id)description;")
        XCTAssertEqual(SourceProjectGenerator.formatObjectiveCMethodDeclaration(selector: "startSync:"), "- (id)startSync:(id)arg0;")
        XCTAssertEqual(SourceProjectGenerator.formatObjectiveCMethodDeclaration(selector: "setObject:forKey:"), "- (id)setObject:(id)arg0 forKey:(id)arg1;")

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinItem138Syntax-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let facts = FileFacts(
            name: "SyncFixture",
            format: "Mach-O 可执行文件",
            platform: "macOS",
            bundleIdentifier: nil,
            architectures: ["arm64"],
            bytes: 1024,
            sha256: "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb",
            imageUUID: nil,
            entryFileOffset: nil,
            encrypted: false,
            dependencies: [],
            resources: [],
            symbols: ["_main"],
            objectiveCClasses: ["SyncManager"],
            objectiveCSelectors: ["description", "startSync:", "setObject:forKey:"],
            objectiveCMethods: [
                ObjectiveCMethod(className: "SyncManager", selector: "description", preferredAddress: "0x100001000"),
                ObjectiveCMethod(className: "SyncManager", selector: "startSync:", preferredAddress: "0x100001020"),
                ObjectiveCMethod(className: "SyncManager", selector: "setObject:forKey:", preferredAddress: "0x100001040")
            ],
            warnings: []
        )
        let analysis = GhidraResult(
            schemaVersion: 2,
            program: "SyncFixture",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "int _main(void)",
                    bodyBytes: 64,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    int _main(void) {
                        *PTR_foo_100004008 = 11;
                        *PTR_bar_100004010 = 22;
                        long guard = *PTR____stack_chk_guard_100004000;
                        return (*PTR_foo_100004008 == 11 && *PTR_bar_100004010 == 22 && guard == 0x5a5a5a5a5a5a5a5aLL) ? 0 : 1;
                    }
                    """
                )
            ],
            sha256: facts.sha256,
            analysisArchitecture: "arm64"
        )

        let generated = try SourceProjectGenerator.generate(
            projectName: "SyncFixture",
            facts: facts,
            analysis: analysis,
            outputDirectory: tempDir
        )

        // 2. Verify src/core.c removes unconditional "Equivalent reconstructed C source"
        let coreSource = try String(contentsOf: tempDir.appendingPathComponent("src/core.c"), encoding: .utf8)
        XCTAssertFalse(coreSource.contains("Equivalent reconstructed C source"))
        XCTAssertTrue(coreSource.contains("behavioral equivalence is not guaranteed"))

        // 3. Verify include/objc_classes.h is valid Objective-C syntax
        let objcHeaderURL = tempDir.appendingPathComponent("include/objc_classes.h")
        let objcHeader = try String(contentsOf: objcHeaderURL, encoding: .utf8)
        XCTAssertTrue(objcHeader.contains("- (id)description;"))
        XCTAssertTrue(objcHeader.contains("- (id)startSync:(id)arg0;"))
        XCTAssertTrue(objcHeader.contains("- (id)setObject:(id)arg0 forKey:(id)arg1;"))
        XCTAssertFalse(objcHeader.contains("startSync:;"))

        let syntaxCheck = try ProcessRunner.run(
            "/usr/bin/xcrun",
            ["clang", "-x", "objective-c", "-fsyntax-only", objcHeaderURL.path],
            timeout: 20
        )
        XCTAssertEqual(syntaxCheck.status, 0, "Generated objc_classes.h failed clang ObjC syntax check: \(syntaxCheck.stderr)")

        // 4. Verify Repair 6 isolates non-stack-guard PTR_* symbols from unbin_stack_chk_guard_slot and each other
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "SyncFixture",
            facts: facts,
            originalBinaryURL: nil,
            executionAuthorized: false
        )
        XCTAssertTrue(report.buildSucceeded, "Build with isolated PTR_* symbols failed: \(report.repairAttempts.map(\.diagnostics).joined(separator: "\n"))")
        let repairedHeader = try String(contentsOf: tempDir.appendingPathComponent("include/recovered.h"), encoding: .utf8)
        let repairedGlobals = try String(contentsOf: tempDir.appendingPathComponent("src/globals.c"), encoding: .utf8)
        XCTAssertTrue(repairedHeader.contains("static long *PTR____stack_chk_guard_100004000 = &unbin_stack_chk_guard_slot;"))
        XCTAssertTrue(repairedHeader.contains("extern long *PTR_foo_100004008;"))
        XCTAssertTrue(repairedHeader.contains("extern long *PTR_bar_100004010;"))
        XCTAssertTrue(repairedGlobals.contains("unbin_ptr_slot_PTR_foo_100004008"))
        XCTAssertTrue(repairedGlobals.contains("unbin_ptr_slot_PTR_bar_100004010"))

        // Run the rebuilt binary to confirm PTR_foo, PTR_bar, and stack_chk_guard do not alias at runtime
        let builtBinary = tempDir.appendingPathComponent("build/SyncFixture")
        let runResult = try ProcessRunner.run(builtBinary.path, [], timeout: 10)
        XCTAssertEqual(runResult.status, 0, "PTR_* symbols aliased at runtime!")
    }

    func testNormalizeSingleParamGlobalIndirectTailCallAndAllocatorSize() throws {
        let freeTailCode = """
        /* WARNING: Unknown calling convention -- yet parameter storage is locked */

        void _json_free_serialized_string(void *param_1)

        {
          (*(code *)_parson_free)();
          return;
        }
        """
        let normFreeTail = SourceProjectGenerator.normalizePseudocode(
            freeTailCode,
            symbolMap: ["_json_free_serialized_string": "json_free_serialized_string"]
        )
        XCTAssertTrue(
            normFreeTail.contains("(*(code *)_parson_free)(param_1);"),
            "Expected param_1 recovered on locked-storage indirect tail call:\n\(normFreeTail)"
        )

        let guardedCode = """
        void _json_set_float_serialization_format(void)

        {
          if (_parson_float_format != (void *)0x0) {
            (*(code *)_parson_free)();
            _parson_float_format = (void *)0x0;
          }
          return;
        }
        """
        let normGuarded = SourceProjectGenerator.normalizePseudocode(
            guardedCode,
            symbolMap: ["_json_set_float_serialization_format": "json_set_float_serialization_format"]
        )
        XCTAssertTrue(
            normGuarded.contains("(*(code *)_parson_free)(_parson_float_format);"),
            "Expected bare identifier guard arg recovered:\n\(normGuarded)"
        )

        let growCode = """
        int _json_object_grow_and_rehash(long *param_1)

        {
          ulong uVar7;
          long lVar3;
          ulong uVar9;

          uVar7 = param_1[8] * 2;
          if (uVar7 < 0x11) {
            uVar7 = 0x10;
          }
          lVar3 = (*(code *)_parson_malloc)();
          if (lVar3 == 0) {
            return 0;
          }
          uVar9 = 0;
          do {
            *(undefined8 *)(lVar3 + uVar9 * 8) = 0xffffffffffffffff;
            uVar9 = uVar9 + 1;
          } while (uVar9 < uVar7);
          return 1;
        }
        """
        let normGrow = SourceProjectGenerator.normalizePseudocode(
            growCode,
            symbolMap: ["_json_object_grow_and_rehash": "json_object_grow_and_rehash"]
        )
        XCTAssertTrue(
            normGrow.contains("(*(code *)_parson_malloc)((uVar7) * 8);"),
            "Expected omitted allocator byte size recovered from 8-byte strided loop:\n\(normGrow)"
        )

        // Compile and run the recovered functions in a tiny self-contained C harness
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinParsonFix-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let harness = """
        #include <stdint.h>
        #include <stdlib.h>
        #include <string.h>
        typedef uint64_t undefined8;
        typedef uint64_t ulong;
        typedef int64_t code();
        static void *(*_parson_malloc)(size_t) = malloc;
        static void (*_parson_free)(void *) = free;
        static char *_parson_float_format = NULL;
        \(normFreeTail)
        \(normGuarded)
        \(normGrow)
        int main(void) {
            char *s = strdup("ok");
            json_free_serialized_string(s);
            _parson_float_format = strdup("%.2f");
            json_set_float_serialization_format();
            long obj[10] = {0};
            obj[8] = 4;
            return json_object_grow_and_rehash(obj) == 1 ? 0 : 1;
        }
        """
        let cURL = tempDir.appendingPathComponent("test.c")
        let binURL = tempDir.appendingPathComponent("test_bin")
        try harness.write(to: cURL, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", cURL.path, "-o", binURL.path], timeout: 20)
        XCTAssertEqual(cc.status, 0, cc.stderr)
        let run = try ProcessRunner.run(binURL.path, [], timeout: 10)
        XCTAssertEqual(run.status, 0)
    }

    func testRecoverStackCanaryMultipleLiteralReturnEpilogues() throws {
        let code = """
        void _main(int param_1, long param_2)

        {
          long local_60;
          local_60 = *PTR____stack_chk_guard_100004000;
          if (param_1 < 4) {
            _puts("err=range");
            if (local_60 != *PTR____stack_chk_guard_100004000) {
              ___stack_chk_fail(1);
            }
            return;
          }
          _printf("ok=%d\\n", param_1);
          if (local_60 != *PTR____stack_chk_guard_100004000) {
            ___stack_chk_fail(0);
          }
          return;
        }
        """
        let normalized = SourceProjectGenerator.normalizePseudocode(
            code,
            symbolMap: ["_main": "unbin_recovered_main", "_puts": "puts", "_printf": "printf"]
        )
        XCTAssertTrue(normalized.contains("int64_t unbin_recovered_main("), normalized)
        XCTAssertTrue(normalized.contains("return 1;"), normalized)
        XCTAssertTrue(normalized.contains("return 0;"), normalized)
        XCTAssertFalse(normalized.contains("___stack_chk_fail(1)"), normalized)
        XCTAssertFalse(normalized.contains("___stack_chk_fail(0)"), normalized)
        let decl = try XCTUnwrap(SourceProjectGenerator.extractForwardDeclaration(from: normalized))
        let sig = SourceProjectGenerator.parseDeclarationSignature(decl)
        XCTAssertFalse(sig.returnsVoid)

        // Also test the otool -tV _main fallback when Ghidra drops returns into plain `return;`
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO3MainRet-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let origC = tempDir.appendingPathComponent("orig.c")
        let origBin = tempDir.appendingPathComponent("orig_bin")
        let origSrc = """
        #include <stdio.h>
        int main(int argc, char **argv) {
            (void)argv;
            if (argc < 2) {
                puts("err=range");
                return 1;
            }
            printf("ok=%d\\n", argc);
            return 0;
        }
        """
        try origSrc.write(to: origC, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O3", "-fstack-protector-strong", "-arch", "arm64", origC.path, "-o", origBin.path], timeout: 20)
        XCTAssertEqual(cc.status, 0, cc.stderr)

        let facts = try StaticAnalyzer.inspect(origBin)
        let analysis = GhidraResult(
            schemaVersion: 2,
            program: "O3MainRet",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "void _main(int param_1, long param_2)",
                    bodyBytes: 96,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    void _main(int param_1, long param_2) {
                        (void)param_2;
                        if (param_1 < 2) {
                            _puts("err=range");
                            return;
                        }
                        _printf("ok=%d\\n", param_1);
                        return;
                    }
                    """
                )
            ],
            sha256: facts.sha256,
            analysisArchitecture: "arm64"
        )
        let projDir = tempDir.appendingPathComponent("Recovered", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "O3MainRet",
            facts: facts,
            analysis: analysis,
            outputDirectory: projDir,
            sourceBinaryURL: origBin
        )
        let mainC = try String(contentsOf: projDir.appendingPathComponent("src/main.c"), encoding: .utf8)
        XCTAssertTrue(mainC.contains("return (int)unbin_recovered_main("), mainC)
        let buildReport = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "O3MainRet",
            facts: facts,
            originalBinaryURL: nil,
            executionAuthorized: false
        )
        XCTAssertTrue(buildReport.buildSucceeded, buildReport.notes.joined(separator: "\n"))
        let builtBin = projDir.appendingPathComponent("build/O3MainRet")
        let r1 = try ProcessRunner.run(builtBin.path, [], timeout: 10)
        XCTAssertEqual(r1.status, 1)
        let r0 = try ProcessRunner.run(builtBin.path, ["arg1"], timeout: 10)
        XCTAssertEqual(r0.status, 0)
    }

    func testO0PrintfStackAliasVariadicRecovery() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO0Printf-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let origC = tempDir.appendingPathComponent("o0_printf.c")
        let origBin = tempDir.appendingPathComponent("o0_printf")
        let src = """
        #include <stdio.h>
        #include <stddef.h>
        #include <string.h>
        int main(int argc, char **argv) {
            (void)argv;
            char enc[256];
            strcpy(enc, "Zm9v");
            size_t dlen = 3;
            int match = (argc > 0);
            printf("enc=%s dlen=%zu match=%d\\n", enc, dlen, match);
            return 0;
        }
        """
        try src.write(to: origC, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-arch", "arm64", origC.path, "-o", origBin.path], timeout: 20)
        XCTAssertEqual(cc.status, 0, cc.stderr)

        // Inspect otool -tV so simulated Ghidra stack variable offsets match the compiled -O0 binary
        let otoolRes = try ProcessRunner.run("/usr/bin/otool", ["-tV", origBin.path], timeout: 10)
        XCTAssertEqual(otoolRes.status, 0)
        let disasm = otoolRes.stdout
        XCTAssertTrue(disasm.contains("mov\tx") || disasm.contains("mov x"), disasm)

        // Extract frame allocation and the stack offsets for enc, dlen, match from otool -tV
        var frameAlloc = 0
        var encSpOff: Int?
        var dlenSpOff: Int?
        var matchSpOff: Int?
        var spSlotToAddr: [Int: Int] = [:]
        var regAddr: [String: Int] = [:]
        var regValOff: [String: Int] = [:]
        var aliasRegs = Set<String>()
        var printfOffsets: [Int: (isAddr: Bool, spOff: Int)] = [:]
        var inMain = false
        let subSpRx = try NSRegularExpression(pattern: #"\bsub\s+sp,\s*sp,\s*#(0x[0-9a-fA-F]+|\d+)"#)
        let addSpRx = try NSRegularExpression(pattern: #"\badd\s+x(\d+),\s*sp,\s*#(0x[0-9a-fA-F]+|\d+)"#)
        let movSpRx = try NSRegularExpression(pattern: #"\bmov\s+x(\d+),\s*sp\b"#)
        let ldrSpRx = try NSRegularExpression(pattern: #"\bldr\s+[wx](\d+),\s*\[sp(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]"#)
        let strRx = try NSRegularExpression(pattern: #"\bstr\s+[wx](\d+),\s*\[(sp|x\d+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]"#)
        func parseInt(_ s: String) -> Int? {
            s.hasPrefix("0x") || s.hasPrefix("0X") ? Int(s.dropFirst(2), radix: 16) : Int(s)
        }
        for line in disasm.components(separatedBy: "\n") {
            if line.hasPrefix("_main:") { inMain = true; continue }
            guard inMain else { continue }
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            if frameAlloc == 0, let m = subSpRx.firstMatch(in: line, range: r),
               let ir = Range(m.range(at: 1), in: line) {
                frameAlloc = parseInt(String(line[ir])) ?? 0
            } else if let m = addSpRx.firstMatch(in: line, range: r),
                      let dr = Range(m.range(at: 1), in: line),
                      let ir = Range(m.range(at: 2), in: line),
                      let off = parseInt(String(line[ir])) {
                regAddr[String(line[dr])] = off
            } else if let m = movSpRx.firstMatch(in: line, range: r),
                      let dr = Range(m.range(at: 1), in: line) {
                aliasRegs.insert("x\(line[dr])")
            } else if let m = ldrSpRx.firstMatch(in: line, range: r),
                      let dr = Range(m.range(at: 1), in: line) {
                let reg = String(line[dr])
                let off = Range(m.range(at: 2), in: line).flatMap { parseInt(String(line[$0])) } ?? 0
                if let a = spSlotToAddr[off] { regAddr[reg] = a } else { regValOff[reg] = off }
            } else if let m = strRx.firstMatch(in: line, range: r),
                      let rr = Range(m.range(at: 1), in: line),
                      let br = Range(m.range(at: 2), in: line) {
                let reg = String(line[rr])
                let base = String(line[br])
                let off = Range(m.range(at: 3), in: line).flatMap { parseInt(String(line[$0])) } ?? 0
                if base == "sp" {
                    if let a = regAddr[reg] { spSlotToAddr[off] = a }
                } else if aliasRegs.contains(base) {
                    if let a = regAddr[reg] { printfOffsets[off] = (true, a) }
                    else if let v = regValOff[reg] { printfOffsets[off] = (false, v) }
                }
            } else if line.contains("symbol stub for: _printf") {
                break
            }
        }
        encSpOff = printfOffsets[0]?.spOff
        dlenSpOff = printfOffsets[8]?.spOff
        matchSpOff = printfOffsets[16]?.spOff
        let encHex = String(frameAlloc - (try XCTUnwrap(encSpOff)), radix: 16)
        let dlenHex = String(frameAlloc - (try XCTUnwrap(dlenSpOff)), radix: 16)
        let matchHex = String(frameAlloc - (try XCTUnwrap(matchSpOff)), radix: 16)

        let facts = try StaticAnalyzer.inspect(origBin)
        let analysis = GhidraResult(
            schemaVersion: 2,
            program: "o0_printf",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "int _main(int param_1, long param_2)",
                    bodyBytes: 128,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    int _main(int param_1, long param_2)
                    {
                      char acStack_\(encHex) [256];
                      size_t local_\(dlenHex);
                      int local_\(matchHex);

                      (void)param_2;
                      strcpy(acStack_\(encHex), "Zm9v");
                      local_\(dlenHex) = 3;
                      local_\(matchHex) = (0 < param_1);
                      _printf("enc=%s dlen=%zu match=%d\\n");
                      return 0;
                    }
                    """
                )
            ],
            sha256: facts.sha256,
            analysisArchitecture: "arm64"
        )

        let projDir = tempDir.appendingPathComponent("Recovered", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "o0_printf",
            facts: facts,
            analysis: analysis,
            outputDirectory: projDir,
            sourceBinaryURL: origBin
        )
        let coreC = try String(contentsOf: projDir.appendingPathComponent("src/core.c"), encoding: .utf8)
        XCTAssertTrue(coreC.contains("acStack_\(encHex)"), coreC)
        XCTAssertTrue(coreC.contains("local_\(dlenHex)"), coreC)
        XCTAssertTrue(coreC.contains("local_\(matchHex)"), coreC)
        XCTAssertFalse(coreC.contains("printf(\"enc=%s dlen=%zu match=%d\\n\");"), coreC)

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "o0_printf",
            facts: facts,
            originalBinaryURL: nil,
            executionAuthorized: false
        )
        XCTAssertTrue(report.buildSucceeded, report.notes.joined(separator: "\n"))
        let builtBin = projDir.appendingPathComponent("build/o0_printf")
        let run = try ProcessRunner.run(builtBin.path, [], timeout: 10)
        XCTAssertEqual(run.status, 0)
        XCTAssertEqual(run.stdout, "enc=Zm9v dlen=3 match=1\n")
    }

    func testRecoverMainVoidReturnIgnoresPreCallW0AndPreservesPerBranchCalleeImms() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinM6MainRet-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // (a) Single-ret main calling helper(1) then returning 0 must NOT be promoted to int64_t
        let singleRetC = tempDir.appendingPathComponent("single_ret.c")
        let singleRetBin = tempDir.appendingPathComponent("single_ret")
        try """
        __attribute__((noinline)) void helper(int x) { (void)x; }
        int main(void) { helper(1); return 0; }
        """.write(to: singleRetC, atomically: true, encoding: .utf8)
        let cc1 = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O2", "-arch", "arm64", singleRetC.path, "-o", singleRetBin.path], timeout: 20)
        XCTAssertEqual(cc1.status, 0, cc1.stderr)

        let facts1 = try StaticAnalyzer.inspect(singleRetBin)
        let analysis1 = GhidraResult(
            schemaVersion: 2,
            program: "single_ret",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_helper",
                    entryAddress: "0x100003ea0",
                    imageRelativeOffset: "0x3ea0",
                    signature: "void _helper(int param_1)",
                    bodyBytes: 8,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: "void _helper(int param_1) { (void)param_1; return; }"
                ),
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003eb0",
                    imageRelativeOffset: "0x3eb0",
                    signature: "void _main(void)",
                    bodyBytes: 32,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: ["0x100003ea0"],
                    pseudocode: """
                    void _main(void) {
                        _helper(1);
                        return;
                    }
                    """
                )
            ],
            sha256: facts1.sha256,
            analysisArchitecture: "arm64"
        )
        let proj1Dir = tempDir.appendingPathComponent("Proj1", isDirectory: true)
        _ = try SourceProjectGenerator.generate(
            projectName: "single_ret",
            facts: facts1,
            analysis: analysis1,
            outputDirectory: proj1Dir,
            sourceBinaryURL: singleRetBin
        )
        let core1 = try String(contentsOf: proj1Dir.appendingPathComponent("src/core.c"), encoding: .utf8)
        XCTAssertTrue(core1.contains("void unbin_recovered_main("), core1)
        XCTAssertFalse(core1.contains("int64_t unbin_recovered_main("), core1)

        // (b) Two branches calling the same callee (printf) with different exit codes (1 vs 0)
        let twoBranchC = tempDir.appendingPathComponent("two_branch.c")
        let twoBranchBin = tempDir.appendingPathComponent("two_branch")
        try """
        #include <stdio.h>
        int main(int argc, char **argv) {
            (void)argv;
            if (argc < 2) {
                printf("a=%d\\n", argc);
                return 1;
            }
            printf("b=%d %d\\n", argc, argc + 1);
            return 0;
        }
        """.write(to: twoBranchC, atomically: true, encoding: .utf8)
        let cc2 = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O2", "-arch", "arm64", twoBranchC.path, "-o", twoBranchBin.path], timeout: 20)
        XCTAssertEqual(cc2.status, 0, cc2.stderr)

        let facts2 = try StaticAnalyzer.inspect(twoBranchBin)
        let analysis2 = GhidraResult(
            schemaVersion: 2,
            program: "two_branch",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "void _main(int param_1, long param_2)",
                    bodyBytes: 96,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    void _main(int param_1, long param_2) {
                        (void)param_2;
                        if (param_1 < 2) {
                            _printf("a=%d\\n", param_1);
                            return;
                        }
                        _printf("b=%d %d\\n", param_1, param_1 + 1);
                        return;
                    }
                    """
                )
            ],
            sha256: facts2.sha256,
            analysisArchitecture: "arm64"
        )
        let proj2Dir = tempDir.appendingPathComponent("Proj2", isDirectory: true)
        let gen2 = try SourceProjectGenerator.generate(
            projectName: "two_branch",
            facts: facts2,
            analysis: analysis2,
            outputDirectory: proj2Dir,
            sourceBinaryURL: twoBranchBin
        )
        let core2 = try String(contentsOf: proj2Dir.appendingPathComponent("src/core.c"), encoding: .utf8)
        XCTAssertTrue(core2.contains("int64_t unbin_recovered_main("), core2)
        XCTAssertTrue(core2.contains("return 1;"), core2)
        XCTAssertTrue(core2.contains("return 0;"), core2)
        let build2 = try SourceProjectGenerator.buildAndVerify(
            project: gen2,
            projectName: "two_branch",
            facts: facts2,
            originalBinaryURL: twoBranchBin,
            behaviorTestArguments: [[], ["arg1"]],
            executionAuthorized: true
        )
        XCTAssertTrue(build2.buildSucceeded, build2.notes.joined(separator: "\n"))
        XCTAssertEqual(build2.status, .behaviorVerifiedBounded, "\(build2.behaviorCases)")
    }

    func testRecoverStackCanaryMixedUnguardedAndGuardedReturnsCompiles() throws {
        let code = """
        void _foo(int param_1)
        {
          long local_20;
          local_20 = *PTR____stack_chk_guard_100004000;
          if (param_1 == 0) {
            return;
          }
          if (local_20 != *PTR____stack_chk_guard_100004000) {
            ___stack_chk_fail(1);
          }
          return;
        }
        """
        let normalized = SourceProjectGenerator.normalizePseudocode(code, symbolMap: ["_foo": "foo"])
        XCTAssertTrue(normalized.contains("int64_t foo("), normalized)
        XCTAssertTrue(normalized.contains("return 0;"), normalized)
        XCTAssertTrue(normalized.contains("return 1;"), normalized)
        XCTAssertNil(normalized.range(of: #"(?m)^\s*return\s*;$"#, options: .regularExpression), normalized)

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinCanaryMixed-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let cURL = tempDir.appendingPathComponent("mixed.c")
        try """
        #include <stdint.h>
        static long guard_slot = 42;
        static long *PTR____stack_chk_guard_100004000 = &guard_slot;
        void ___stack_chk_fail(void) {}
        \(normalized)
        """.write(to: cURL, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-fsyntax-only", "-Werror=return-mismatch", cURL.path], timeout: 15)
        XCTAssertEqual(cc.status, 0, cc.stderr)
    }

    func testRecoverOmittedIndirectAllocatorSizeForLoopAndCallocExclusion() {
        let forLoopCode = """
        int _grow(long param_1, ulong uVar7)
        {
          long lVar3;
          ulong uVar9;
          lVar3 = (*(code *)_parson_malloc)();
          if (lVar3 == 0) {
            return 0;
          }
          for (uVar9 = 0; uVar9 < uVar7; uVar9 = uVar9 + 1) {
            *(undefined8 *)(lVar3 + uVar9 * 8) = 0;
          }
          return 1;
        }
        """
        let normFor = SourceProjectGenerator.normalizePseudocode(forLoopCode, symbolMap: ["_grow": "grow"])
        XCTAssertTrue(normFor.contains("(*(code *)_parson_malloc)((uVar7) * 8);"), normFor)

        let callocAndNullCode = """
        /* NULL pointer guard */
        int _bad_allocs(long param_1)
        {
          long lVar1;
          long lVar2;
          ulong uVar9;
          lVar1 = (*(code *)_my_calloc)();
          lVar2 = (*(code *)_my_realloc)();
          uVar9 = 0;
          while (uVar9 < NULL) {
            *(undefined8 *)(lVar1 + uVar9 * 8) = 0;
            uVar9 = uVar9 + 1;
          }
          return 0;
        }
        """
        let normExcluded = SourceProjectGenerator.normalizePseudocode(callocAndNullCode, symbolMap: ["_bad_allocs": "bad_allocs"])
        XCTAssertTrue(normExcluded.contains("(*(code *)_my_calloc)();"), normExcluded)
        XCTAssertTrue(normExcluded.contains("(*(code *)_my_realloc)();"), normExcluded)
        XCTAssertFalse(normExcluded.contains("((NULL) * 8)"), normExcluded)
    }

    func testO0PrintfDynamicWidthAndCommentSiteAlignment() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinO0PrintfWidth-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let origC = tempDir.appendingPathComponent("o0_width.c")
        let origBin = tempDir.appendingPathComponent("o0_width")
        try """
        #include <stdio.h>
        int main(int argc, char **argv) {
            (void)argv;
            int w = argc + 3;
            int v = 42;
            printf("pct=%% w=%*d\\n", w, v);
            printf("val=%s\\n", "ok");
            return 0;
        }
        """.write(to: origC, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O0", "-arch", "arm64", origC.path, "-o", origBin.path], timeout: 20)
        XCTAssertEqual(cc.status, 0, cc.stderr)

        let otoolRes = try ProcessRunner.run("/usr/bin/otool", ["-tV", origBin.path], timeout: 10)
        XCTAssertEqual(otoolRes.status, 0)
        var frameAlloc = 0
        var fpOff = 0
        var regValOff: [String: Int] = [:]
        var aliasRegs = Set<String>()
        var printfOffsets: [Int: Int] = [:]
        var inMain = false
        let subSpRx = try NSRegularExpression(pattern: #"\bsub\s+sp,\s*sp,\s*#(0x[0-9a-fA-F]+|\d+)"#)
        let addFpRx = try NSRegularExpression(pattern: #"\badd\s+x29,\s*sp,\s*#(0x[0-9a-fA-F]+|\d+)"#)
        let movSpRx = try NSRegularExpression(pattern: #"\bmov\s+x(\d+),\s*sp\b"#)
        let movRegRx = try NSRegularExpression(pattern: #"\bmov\s+[wx](\d+),\s*[wx](\d+)\b"#)
        let ldrSpRx = try NSRegularExpression(pattern: #"\bldr\s+[wx](\d+),\s*\[sp(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]"#)
        let ldurFpRx = try NSRegularExpression(pattern: #"\bldur\s+[wx](\d+),\s*\[x29,\s*#-(0x[0-9a-fA-F]+|\d+)\]"#)
        let strRx = try NSRegularExpression(pattern: #"\bstr\s+[wx](\d+),\s*\[(x\d+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]"#)
        func parseInt(_ s: String) -> Int? {
            s.hasPrefix("0x") || s.hasPrefix("0X") ? Int(s.dropFirst(2), radix: 16) : Int(s)
        }
        for line in otoolRes.stdout.components(separatedBy: "\n") {
            if line.hasPrefix("_main:") { inMain = true; continue }
            guard inMain else { continue }
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            if frameAlloc == 0, let m = subSpRx.firstMatch(in: line, range: r),
               let ir = Range(m.range(at: 1), in: line) {
                frameAlloc = parseInt(String(line[ir])) ?? 0
            } else if fpOff == 0, let m = addFpRx.firstMatch(in: line, range: r),
                      let ir = Range(m.range(at: 1), in: line) {
                fpOff = parseInt(String(line[ir])) ?? 0
            } else if let m = movSpRx.firstMatch(in: line, range: r),
                      let dr = Range(m.range(at: 1), in: line) {
                aliasRegs.insert("x\(line[dr])")
            } else if let m = movRegRx.firstMatch(in: line, range: r),
                      let dr = Range(m.range(at: 1), in: line),
                      let sr = Range(m.range(at: 2), in: line) {
                regValOff[String(line[dr])] = regValOff[String(line[sr])]
            } else if let m = ldrSpRx.firstMatch(in: line, range: r),
                      let dr = Range(m.range(at: 1), in: line) {
                let off = Range(m.range(at: 2), in: line).flatMap { parseInt(String(line[$0])) } ?? 0
                regValOff[String(line[dr])] = off
            } else if let m = ldurFpRx.firstMatch(in: line, range: r),
                      let dr = Range(m.range(at: 1), in: line),
                      let ir = Range(m.range(at: 2), in: line),
                      let neg = parseInt(String(line[ir])) {
                regValOff[String(line[dr])] = fpOff - neg
            } else if let m = strRx.firstMatch(in: line, range: r),
                      let rr = Range(m.range(at: 1), in: line),
                      let br = Range(m.range(at: 2), in: line),
                      aliasRegs.contains(String(line[br])) {
                let off = Range(m.range(at: 3), in: line).flatMap { parseInt(String(line[$0])) } ?? 0
                if let v = regValOff[String(line[rr])] { printfOffsets[off] = v }
            } else if line.contains("symbol stub for: _printf") {
                break
            }
        }
        let wHex = String(frameAlloc - (try XCTUnwrap(printfOffsets[0])), radix: 16)
        let vHex = String(frameAlloc - (try XCTUnwrap(printfOffsets[8])), radix: 16)

        let facts = try StaticAnalyzer.inspect(origBin)
        let analysis = GhidraResult(
            schemaVersion: 2,
            program: "o0_width",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [
                GhidraFunction(
                    name: "_main",
                    entryAddress: "0x100003f00",
                    imageRelativeOffset: "0x3f00",
                    signature: "int _main(int param_1, long param_2)",
                    bodyBytes: 128,
                    thunk: false,
                    decompilationStatus: "decompiled",
                    calledAddresses: [],
                    pseudocode: """
                    int _main(int param_1, long param_2)
                    {
                      int local_\(wHex);
                      int local_\(vHex);

                      (void)param_2;
                      local_\(wHex) = param_1 + 3;
                      local_\(vHex) = 42;
                      // printf("comment %d\\n");
                      _printf("pct=%% w=%*d\\n");
                      _printf("val=%s\\n");
                      return 0;
                    }
                    """
                )
            ],
            sha256: facts.sha256,
            analysisArchitecture: "arm64"
        )
        let projDir = tempDir.appendingPathComponent("Recovered", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "o0_width",
            facts: facts,
            analysis: analysis,
            outputDirectory: projDir,
            sourceBinaryURL: origBin
        )
        let coreC = try String(contentsOf: projDir.appendingPathComponent("src/core.c"), encoding: .utf8)
        XCTAssertTrue(coreC.contains("// printf(\"comment %d\\n\");"), coreC)
        XCTAssertTrue(coreC.contains("(int)("), coreC)
        XCTAssertTrue(coreC.contains("\"ok\""), coreC)

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "o0_width",
            facts: facts,
            originalBinaryURL: origBin,
            behaviorTestArguments: [[]],
            executionAuthorized: true
        )
        XCTAssertTrue(report.buildSucceeded, report.notes.joined(separator: "\n"))
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "\(report.behaviorCases)")
        XCTAssertEqual(report.behaviorCases.first?.rebuiltStdout, "pct=% w=  42\nval=ok\n")
    }

    func testRecoverIndirectTailCallParam1SkipsCallbackWhenParam1Used() {
        let code = """
        /* WARNING: Unknown calling convention -- yet parameter storage is locked */
        void _foo(void *param_1)
        {
          use_ptr(param_1);
          (*(code *)on_done)();
          return;
        }
        """
        let normalized = SourceProjectGenerator.normalizePseudocode(code, symbolMap: ["_foo": "foo"])
        XCTAssertTrue(normalized.contains("(*(code *)on_done)();"), normalized)
        XCTAssertFalse(normalized.contains("(*(code *)on_done)(param_1);"), normalized)
    }

    func testMoutlineOutlinedHelpersInlinedIntoCallers() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to verify Ghidra -moutline helper inlining")
        }
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinMoutline-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let cSource = """
        #include <stdio.h>
        #include <string.h>
        #include <stdint.h>

        __attribute__((noinline))
        static int mix_block(const uint8_t *buf, int len, int seed, int mode) {
            int acc = seed ^ mode;
            for (int i = 0; i < len; ++i) {
                acc = ((acc * 33) + buf[i]) & 0x7fffffff;
            }
            return acc;
        }

        __attribute__((noinline))
        int run_case_a(int seed) {
            uint8_t buf[64];
            memset(buf, 0x11, sizeof(buf));
            buf[0] = (uint8_t)(seed & 0xff);
            return mix_block(buf, 64, seed, 7);
        }

        __attribute__((noinline))
        int run_case_b(int seed) {
            uint8_t buf[64];
            memset(buf, 0x11, sizeof(buf));
            buf[0] = (uint8_t)((seed + 3) & 0xff);
            return mix_block(buf, 64, seed + 1, 7);
        }

        __attribute__((noinline))
        int run_case_c(int seed) {
            uint8_t buf[64];
            memset(buf, 0x11, sizeof(buf));
            buf[0] = (uint8_t)((seed + 9) & 0xff);
            return mix_block(buf, 64, seed + 2, 7);
        }

        int main(int argc, char **argv) {
            (void)argv;
            int out = run_case_a(argc) ^ run_case_b(argc + 5) ^ run_case_c(argc + 11);
            printf("moutline=%d\\n", out);
            return 0;
        }
        """
        let srcURL = tempDir.appendingPathComponent("moutline_fixture.c")
        let binURL = tempDir.appendingPathComponent("moutline_fixture")
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-Oz", "-moutline", "-arch", "arm64", srcURL.path, "-o", binURL.path], timeout: 20)
        XCTAssertEqual(cc.status, 0, cc.stderr)

        let nm = try ProcessRunner.run("/usr/bin/nm", ["-n", binURL.path], timeout: 10)
        XCTAssertEqual(nm.status, 0)
        XCTAssertTrue(nm.stdout.contains("OUTLINED_FUNCTION_"), "Expected -Oz -moutline to emit OUTLINED_FUNCTION_ symbols:\n\(nm.stdout)")

        let facts = try StaticAnalyzer.inspect(binURL)
        let ghidraDir = tempDir.appendingPathComponent("GhidraOut", isDirectory: true)
        let ghidra = try GhidraAdapter.analyze(binURL, outputDirectory: ghidraDir)

        let recoveredDir = tempDir.appendingPathComponent("RecoveredMoutline", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "MoutlineFixture",
            facts: facts,
            analysis: ghidra,
            outputDirectory: recoveredDir,
            sourceBinaryURL: binURL
        )
        let coreC = try String(contentsOf: recoveredDir.appendingPathComponent("src/core.c"), encoding: .utf8)
        let mainC = try String(contentsOf: recoveredDir.appendingPathComponent("src/main.c"), encoding: .utf8)
        XCTAssertNil(coreC.range(of: #"OUTLINED_FUNCTION_\d+\s*\("#, options: .regularExpression), coreC)
        XCTAssertNil(mainC.range(of: #"OUTLINED_FUNCTION_\d+\s*\("#, options: .regularExpression), mainC)

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "MoutlineFixture",
            facts: facts,
            originalBinaryURL: binURL,
            behaviorTestArguments: [[], ["a"], ["a", "b"]],
            executionAuthorized: true
        )
        XCTAssertTrue(report.buildSucceeded, report.notes.joined(separator: "\n"))
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "\(report.behaviorCases)")
    }

    func testStrippedMoutlineAndTailBranchHelpersInlinedAndVerified() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to verify stripped -moutline and tail-branch helper inlining")
        }
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinStrippedMoutline-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let cSource = """
        #include <stdio.h>
        #include <string.h>
        #include <stdint.h>

        __attribute__((noinline))
        int sink_fold(int a, int b, int c, int d, int e, int f) {
            return (a * 7) ^ (b * 13) ^ (c + d * 3) ^ (e - f);
        }

        __attribute__((noinline))
        int caller_tail_a(int x, int y, int z, int w) {
            volatile int k1 = x + 11;
            volatile int k2 = y + 22;
            volatile int k3 = z + 33;
            volatile int k4 = w + 44;
            int t = (k1 ^ k2) + (k3 ^ k4);
            return sink_fold(t, k1, k2, k3, k4, x ^ y);
        }

        __attribute__((noinline))
        int caller_tail_b(int x, int y, int z, int w) {
            volatile int k1 = x + 11;
            volatile int k2 = y + 22;
            volatile int k3 = z + 33;
            volatile int k4 = w + 44;
            int t = (k1 ^ k2) + (k3 ^ k4);
            return sink_fold(t, k1, k2, k3, k4, (x + 1) ^ y);
        }

        __attribute__((noinline))
        int caller_tail_c(int x, int y, int z, int w) {
            volatile int k1 = x + 11;
            volatile int k2 = y + 22;
            volatile int k3 = z + 33;
            volatile int k4 = w + 44;
            int t = (k1 ^ k2) + (k3 ^ k4);
            return sink_fold(t, k1, k2, k3, k4, (x + 2) ^ y);
        }

        int main(int argc, char **argv) {
            (void)argv;
            int r = caller_tail_a(argc, argc + 2, argc + 4, argc + 6)
                  ^ caller_tail_b(argc + 1, argc + 3, argc + 5, argc + 7)
                  ^ caller_tail_c(argc + 8, argc + 9, argc + 10, argc + 11);
            printf("stripped_moutline=%d\\n", r);
            return 0;
        }
        """
        let srcURL = tempDir.appendingPathComponent("stripped_moutline.c")
        let binURL = tempDir.appendingPathComponent("stripped_moutline")
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-Oz", "-moutline", "-arch", "arm64", srcURL.path, "-o", binURL.path], timeout: 20)
        XCTAssertEqual(cc.status, 0, cc.stderr)
        let st = try ProcessRunner.run("/usr/bin/strip", ["-x", binURL.path], timeout: 10)
        XCTAssertEqual(st.status, 0, st.stderr)

        let facts = try StaticAnalyzer.inspect(binURL)
        let ghidraDir = tempDir.appendingPathComponent("GhidraOut", isDirectory: true)
        let ghidra = try GhidraAdapter.analyze(binURL, outputDirectory: ghidraDir)

        let recoveredDir = tempDir.appendingPathComponent("RecoveredStrippedMoutline", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "StrippedMoutline",
            facts: facts,
            analysis: ghidra,
            outputDirectory: recoveredDir,
            sourceBinaryURL: binURL
        )
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "StrippedMoutline",
            facts: facts,
            originalBinaryURL: binURL,
            behaviorTestArguments: [[], ["a"], ["a", "b"]],
            executionAuthorized: true
        )
        XCTAssertTrue(report.buildSucceeded, report.notes.joined(separator: "\n"))
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "\(report.behaviorCases)")
    }

    func testParsonStyleIndirectAllocatorAndFreeWrapperO2Verify() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to verify indirect allocator/free wrapper recovery")
        }
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinIndirectAlloc-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let cSource = """
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>

        typedef void *(*alloc_fn_t)(size_t);
        typedef void (*free_fn_t)(void *);

        static alloc_fn_t g_alloc = malloc;
        static free_fn_t g_free = free;

        typedef struct {
            char **keys;
            int *vals;
            size_t count;
            size_t cap;
        } kv_box_t;

        __attribute__((noinline))
        static void box_deinit(kv_box_t *box) {
            if (!box) return;
            for (size_t i = 0; i < box->count; ++i) {
                g_free(box->keys[i]);
            }
            g_free(box->keys);
            g_free(box->vals);
        }

        __attribute__((noinline))
        void box_free(kv_box_t *box) {
            box_deinit(box);
            g_free(box);
        }

        __attribute__((noinline))
        void box_free_str(char *s) {
            g_free(s);
        }

        __attribute__((noinline))
        kv_box_t *box_create(size_t cap) {
            kv_box_t *box = (kv_box_t *)g_alloc(sizeof(kv_box_t));
            if (!box) return NULL;
            box->keys = (char **)g_alloc(cap * sizeof(char *));
            box->vals = (int *)g_alloc(cap * sizeof(int));
            box->count = 0;
            box->cap = cap;
            for (size_t i = 0; i < cap; ++i) {
                box->keys[i] = NULL;
                box->vals[i] = 0;
            }
            return box;
        }

        int main(int argc, char **argv) {
            (void)argv;
            kv_box_t *box = box_create(4);
            if (!box) return 2;
            for (int i = 0; i < 3; ++i) {
                char *buf = (char *)g_alloc(32);
                snprintf(buf, 32, "k%d_%d", i, argc);
                box->keys[box->count] = buf;
                box->vals[box->count] = (i + 1) * argc;
                box->count++;
            }
            char *tmp = (char *)g_alloc(16);
            snprintf(tmp, 16, "tag=%zu", box->count);
            printf("%s:%s=%d\\n", tmp, box->keys[2], box->vals[2]);
            box_free_str(tmp);
            box_free(box);
            return 0;
        }
        """
        let srcURL = tempDir.appendingPathComponent("indirect_box.c")
        let binURL = tempDir.appendingPathComponent("indirect_box")
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O2", "-arch", "arm64", srcURL.path, "-o", binURL.path], timeout: 20)
        XCTAssertEqual(cc.status, 0, cc.stderr)

        let facts = try StaticAnalyzer.inspect(binURL)
        let ghidraDir = tempDir.appendingPathComponent("GhidraOut", isDirectory: true)
        let ghidra = try GhidraAdapter.analyze(binURL, outputDirectory: ghidraDir)

        let recoveredDir = tempDir.appendingPathComponent("RecoveredIndirectBox", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "IndirectBox",
            facts: facts,
            analysis: ghidra,
            outputDirectory: recoveredDir,
            sourceBinaryURL: binURL
        )
        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "IndirectBox",
            facts: facts,
            originalBinaryURL: binURL,
            behaviorTestArguments: [[], ["arg1"], ["arg1", "arg2"]],
            executionAuthorized: true
        )
        XCTAssertTrue(report.buildSucceeded, report.notes.joined(separator: "\n"))
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "\(report.behaviorCases)")
    }

    func testPackContiguousStackFrameVariablesHandlesOddWidthsWithTrailingComments() {
        let code = """
        void _odd_assign_comment(long param_1)
        {
          undefined3 local_20;
          undefined5 local_1d;

          local_20 = (undefined3)param_1; // trailing comment
          local_1d = 0x12345; /* block */
          use_buf(&local_20);
        }
        """
        let packed = SourceProjectGenerator.packContiguousStackFrameVariables(in: code)
        XCTAssertTrue(packed.contains("memcpy((void *)&(local_20), &_unbin_sv, 3); } // trailing comment"), packed)
        XCTAssertTrue(packed.contains("memcpy((void *)&(local_1d), &_unbin_sv, 5); } /* block */"), packed)
    }

    func testMultiLineStackCanaryDroppedReturnRecoversMainReturnValue() {
        let code = """
        void unbin_recovered_main(void)
        {
          bool ok;
          long canary;
          canary = ___stack_chk_guard;
          ok = check_digest();
          if (canary == ___stack_chk_guard) {
            if (!ok) {
              puts("FAIL");
            }
          }
          else {
            ___stack_chk_fail(((!ok ||
                                canary != 0)));
          }
          return;
        }
        """
        let recovered = SourceProjectGenerator.recoverStackCanaryDroppedReturn(in: code)
        XCTAssertTrue(recovered.contains("int64_t unbin_recovered_main(void)"), recovered)
        XCTAssertTrue(recovered.contains("___stack_chk_fail();"), recovered)
        XCTAssertTrue(recovered.contains("return ((!ok ||"), recovered)
    }

    func testStrippedByteTableSubscriptAndIfElseMainReturnAndTailWrapperO2Verify() throws {
        guard ProcessInfo.processInfo.environment["REVO_TEST_GHIDRA"] == "1" else {
            throw XCTSkip("Set REVO_TEST_GHIDRA=1 to verify stripped byte lookup table, shared main return, and tail-block wrapper")
        }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnbinByteTblM7-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let cSource = """
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>

        typedef struct {
            int tag;
            char text[24];
        } box_node_t;

        static const uint8_t kTable[32] = {
            3, 7, 11, 13, 17, 19, 23, 29,
            31, 37, 41, 43, 47, 53, 59, 61,
            2, 4, 6, 8, 10, 12, 14, 16,
            18, 20, 22, 24, 26, 28, 30, 32
        };

        __attribute__((noinline))
        static box_node_t *make_node(const char *s, size_t len) {
            box_node_t *n = (box_node_t *)malloc(sizeof(box_node_t));
            if (!n) return NULL;
            n->tag = (int)len;
            size_t copy = len < sizeof(n->text) - 1 ? len : sizeof(n->text) - 1;
            memcpy(n->text, s, copy);
            n->text[copy] = '\\0';
            return n;
        }

        __attribute__((noinline))
        static box_node_t *parse_node(const char *s, int mode) {
            if (!s || mode <= 0) return NULL;
            size_t len = strlen(s);
            if (len > 0 && kTable[len & 31] > 5) {
                char buf[32];
                memcpy(buf, s, len < 31 ? len : 31);
                buf[len < 31 ? len : 31] = '\\0';
                return make_node(buf, len);
            }
            return NULL;
        }

        int main(int argc, char **argv) {
            uint8_t acc = 0;
            for (int i = 0; i < 16; ++i) {
                acc ^= kTable[(i + argc) & 31];
            }
            const char *arg = argc > 1 ? argv[1] : "hello";
            box_node_t *node = parse_node(arg, argc);
            int pass = (acc != 0 && node != NULL && node->tag == (int)strlen(arg));
            if (node) free(node);
            if (pass) {
                puts("PASS");
                return 0;
            } else {
                puts("FAIL");
                return 1;
            }
        }
        """
        let srcURL = tempDir.appendingPathComponent("byte_tbl.c")
        let binURL = tempDir.appendingPathComponent("byte_tbl")
        try cSource.write(to: srcURL, atomically: true, encoding: .utf8)
        let cc = try ProcessRunner.run("/usr/bin/xcrun", ["clang", "-O2", "-fstack-protector-strong", "-arch", "arm64", srcURL.path, "-o", binURL.path], timeout: 20)
        XCTAssertEqual(cc.status, 0, cc.stderr)
        let strip = try ProcessRunner.run("/usr/bin/strip", ["-x", binURL.path], timeout: 10)
        XCTAssertEqual(strip.status, 0, strip.stderr)

        let facts = try StaticAnalyzer.inspect(binURL)
        let ghidraDir = tempDir.appendingPathComponent("GhidraOut", isDirectory: true)
        let ghidra = try GhidraAdapter.analyze(binURL, outputDirectory: ghidraDir)

        let recoveredDir = tempDir.appendingPathComponent("RecoveredByteTbl", isDirectory: true)
        let generated = try SourceProjectGenerator.generate(
            projectName: "ByteTbl",
            facts: facts,
            analysis: ghidra,
            outputDirectory: recoveredDir,
            sourceBinaryURL: binURL
        )
        let header = try String(contentsOf: recoveredDir.appendingPathComponent("include/recovered.h"), encoding: .utf8)
        XCTAssertFalse(header.isEmpty)

        let report = try SourceProjectGenerator.buildAndVerify(
            project: generated,
            projectName: "ByteTbl",
            facts: facts,
            originalBinaryURL: binURL,
            behaviorTestArguments: [[], ["world"], ["hi"]],
            executionAuthorized: true
        )
        XCTAssertTrue(report.buildSucceeded, report.notes.joined(separator: "\n"))
        XCTAssertEqual(report.status, .behaviorVerifiedBounded, "\(report.behaviorCases)")
    }
}
