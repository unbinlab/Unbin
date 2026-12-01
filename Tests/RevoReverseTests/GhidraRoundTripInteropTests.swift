import Foundation
import XCTest
@testable import RevoReverse

final class GhidraRoundTripInteropTests: XCTestCase {

    private func makeSampleGhidraResult(sha: String = String(repeating: "a", count: 64)) -> GhidraResult {
        let fn = GhidraFunction(
            name: "FUN_100004d98",
            entryAddress: "0x100004d98",
            imageRelativeOffset: "0x4d98",
            signature: "int FUN_100004d98(void *input_buffer, int depth)",
            bodyBytes: 128,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: ["0x100005100"],
            pseudocode: "int FUN_100004d98(void *input_buffer, int depth) { if (999 < depth) return 0; return 1; }",
            parameters: [
                GhidraFunctionParameter(name: "input_buffer", dataType: "void *", bitWidth: 64, kind: .other),
                GhidraFunctionParameter(name: "depth", dataType: "int", bitWidth: 32, kind: .signedInteger)
            ]
        )
        return GhidraResult(
            schemaVersion: 1,
            program: "libcjson_O0.dylib",
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: [fn],
            sha256: sha
        )
    }

    private func makeSampleProject(sha: String = String(repeating: "a", count: 64)) -> StudyProject {
        StudyProject(
            id: "proj-interop-1",
            name: "cJSON",
            originalName: "libcjson_O0.dylib",
            sourcePath: "/tmp/libcjson_O0.dylib",
            createdAt: Date(timeIntervalSince1970: 1_700_000_000),
            updatedAt: Date(timeIntervalSince1970: 1_700_000_100),
            state: .completed,
            depth: .standard,
            stage: "Done",
            stageDetail: "Ghidra exported",
            completedStages: ["ghidra"],
            facts: nil,
            evidence: [
                Evidence(
                    kind: .observed,
                    title: "Depth guard at 0x100004d98",
                    detail: "Rejects depth > 999 (max 1000)",
                    source: "GhidraAdapter"
                )
            ],
            error: nil,
            exportPath: nil
        )
    }

    func testRoundTripExportAndImportPreservesRenamesCommentsBookmarksParamsAndFidelity() throws {
        let sha = String(repeating: "a", count: 64)
        let ghidra = makeSampleGhidraResult(sha: sha)
        let project = makeSampleProject(sha: sha)

        let annotation = WorkbenchAnnotation(
            projectID: project.id,
            targetAddress: "0x100004d98",
            originalName: "FUN_100004d98",
            customName: "parse_array_checked",
            note: "Enforces maximum recursion depth 1000",
            tags: ["parser", "depth-guard"],
            source: "user",
            updatedAt: Date(timeIntervalSince1970: 1_700_000_200)
        )
        let polishProposal = WorkbenchReviewProposal(
            projectID: project.id,
            targetAddress: "0x100004d98",
            kind: .polishPseudocode,
            origin: .userManual,
            evidenceLevel: .inferred,
            rationale: "Clean C rewrite",
            originalValue: ghidra.functions[0].pseudocode,
            proposedValue: "int parse_array_checked(...) { return 1; }",
            status: .accepted,
            reviewedAt: Date(timeIntervalSince1970: 1_700_000_250)
        )

        let exported = GhidraRoundTripInterop.exportExchange(
            project: project,
            ghidraResult: ghidra,
            annotations: [annotation],
            proposals: [polishProposal],
            exportedAt: Date(timeIntervalSince1970: 1_700_000_300)
        )
        XCTAssertEqual(exported.schemaVersion, GhidraInteropExchangePackage.currentSchema)
        XCTAssertEqual(exported.functions.count, 1)
        let fnRec = try XCTUnwrap(exported.functions.first)
        XCTAssertEqual(fnRec.renamedName, "parse_array_checked")
        XCTAssertEqual(fnRec.returnType, "int")
        XCTAssertEqual(fnRec.parameters.count, 2)
        XCTAssertEqual(fnRec.comments, ["Enforces maximum recursion depth 1000"])
        XCTAssertGreaterThanOrEqual(fnRec.bookmarks.count, 3)
        XCTAssertEqual(fnRec.evidenceLinks.count, 1)
        XCTAssertEqual(exported.unsupportedItems.count, 1)

        let fidelityByField = Dictionary(uniqueKeysWithValues: exported.fidelityReport.map { ($0.field, $0.fidelity) })
        XCTAssertEqual(fidelityByField["function_rename"], .exact)
        XCTAssertEqual(fidelityByField["comments"], .lossy) // due to tag flattening
        XCTAssertEqual(fidelityByField["parameter_types"], .exact)
        XCTAssertEqual(fidelityByField["return_type"], .lossy)
        XCTAssertEqual(fidelityByField["bookmarks"], .exact)
        XCTAssertEqual(fidelityByField["evidence_links"], .lossy)
        XCTAssertEqual(fidelityByField["polished_pseudocode"], .unsupported)

        // Encode & decode round-trip
        let jsonData = try GhidraRoundTripInterop.encode(exported)
        let decoded = try GhidraRoundTripInterop.decode(jsonData)

        // Import back into clean project with no prior annotations -> zero conflicts
        let imported = try GhidraRoundTripInterop.importExchange(
            decoded,
            projectID: project.id,
            ghidraResult: ghidra,
            existingAnnotations: [],
            policy: .preferNewer
        )
        XCTAssertEqual(imported.conflictCount, 0)
        XCTAssertEqual(imported.appliedCount, 1)
        let importedAnn = try XCTUnwrap(imported.importedAnnotations.first)
        XCTAssertEqual(importedAnn.customName, "parse_array_checked")
        XCTAssertEqual(importedAnn.note, "Enforces maximum recursion depth 1000")
        XCTAssertEqual(Set(importedAnn.tags), Set(["depth-guard", "parser"]))
        XCTAssertEqual(imported.importedProposals.first?.kind, .renameFunction)
    }

    func testImportConflictResolutionPoliciesAndSHA256MismatchFailClosed() throws {
        let sha = String(repeating: "b", count: 64)
        let ghidra = makeSampleGhidraResult(sha: sha)

        let existingAnn = WorkbenchAnnotation(
            projectID: "p1",
            targetAddress: "0x100004d98",
            originalName: "FUN_100004d98",
            customName: "unbin_parse_array",
            note: "Unbin analyst note",
            tags: ["unbin"],
            source: "user",
            updatedAt: Date(timeIntervalSince1970: 1_700_000_500)
        )

        var incomingPkg = GhidraRoundTripInterop.exportExchange(
            project: nil,
            ghidraResult: ghidra,
            annotations: [
                WorkbenchAnnotation(
                    projectID: "p1",
                    targetAddress: "0x100004d98",
                    originalName: "FUN_100004d98",
                    customName: "ghidra_parse_arr",
                    note: "Ghidra plate comment",
                    tags: ["ghidra"],
                    source: "ghidra",
                    updatedAt: Date(timeIntervalSince1970: 1_700_000_400) // older than Unbin
                )
            ],
            exportedAt: Date(timeIntervalSince1970: 1_700_000_400)
        )
        incomingPkg.sourceSystem = "ghidra"

        // 1. preferNewer keeps Unbin (500 > 400) and reports 2 conflicts
        let newerSummary = try GhidraRoundTripInterop.importExchange(
            incomingPkg, projectID: "p1", ghidraResult: ghidra, existingAnnotations: [existingAnn], policy: .preferNewer
        )
        XCTAssertEqual(newerSummary.conflictCount, 2)
        XCTAssertEqual(newerSummary.importedAnnotations.first?.customName, "unbin_parse_array")
        XCTAssertEqual(newerSummary.importedAnnotations.first?.note, "Unbin analyst note")

        // 2. preferGhidra overrides with Ghidra values
        let ghidraSummary = try GhidraRoundTripInterop.importExchange(
            incomingPkg, projectID: "p1", ghidraResult: ghidra, existingAnnotations: [existingAnn], policy: .preferGhidra
        )
        XCTAssertEqual(ghidraSummary.conflictCount, 2)
        XCTAssertEqual(ghidraSummary.importedAnnotations.first?.customName, "ghidra_parse_arr")
        XCTAssertEqual(ghidraSummary.importedAnnotations.first?.note, "Ghidra plate comment")

        // 3. manualReview preserves Unbin while marking deferred_manual_review
        let manualSummary = try GhidraRoundTripInterop.importExchange(
            incomingPkg, projectID: "p1", ghidraResult: ghidra, existingAnnotations: [existingAnn], policy: .manualReview
        )
        XCTAssertEqual(manualSummary.conflicts.map(\.resolution), ["deferred_manual_review", "deferred_manual_review"])
        XCTAssertEqual(manualSummary.importedAnnotations.first?.customName, "unbin_parse_array")

        // 4. SHA-256 mismatch (wrong SHA and empty incoming SHA) both fail closed
        var wrongSHAPkg = incomingPkg
        wrongSHAPkg.targetSHA256 = String(repeating: "f", count: 64)
        XCTAssertThrowsError(
            try GhidraRoundTripInterop.importExchange(wrongSHAPkg, projectID: "p1", ghidraResult: ghidra)
        ) { error in
            guard case GhidraInteropError.sha256Mismatch = error else {
                return XCTFail("Expected sha256Mismatch, got \(error)")
            }
        }

        var emptySHAPkg = incomingPkg
        emptySHAPkg.targetSHA256 = ""
        XCTAssertThrowsError(
            try GhidraRoundTripInterop.importExchange(emptySHAPkg, projectID: "p1", ghidraResult: ghidra)
        ) { error in
            guard case GhidraInteropError.sha256Mismatch(let expected, let actual) = error else {
                return XCTFail("Expected sha256Mismatch on empty target_sha256, got \(error)")
            }
            XCTAssertEqual(expected, sha)
            XCTAssertEqual(actual, "")
        }

        // 5. CLI rejects invalid --conflict-policy with exit 2 and empty target_sha256 with exit 1
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-interop-cli-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let ghidraURL = tmpDir.appendingPathComponent("ghidra.json")
        let pkgURL = tmpDir.appendingPathComponent("pkg.json")
        let emptySHAPkgURL = tmpDir.appendingPathComponent("empty_sha.json")
        try JSONEncoder.revo.encode(ghidra).write(to: ghidraURL)
        try GhidraRoundTripInterop.encode(incomingPkg).write(to: pkgURL)
        try GhidraRoundTripInterop.encode(emptySHAPkg).write(to: emptySHAPkgURL)

        XCTAssertEqual(
            GhidraRoundTripInteropCLI.runCLI(args: [
                "--mode", "import",
                "--ghidra-json", ghidraURL.path,
                "--exchange-json", pkgURL.path,
                "--conflict-policy", "bogus_policy"
            ]),
            2
        )
        XCTAssertEqual(
            GhidraRoundTripInteropCLI.runCLI(args: [
                "--mode", "import",
                "--ghidra-json", ghidraURL.path,
                "--exchange-json", emptySHAPkgURL.path
            ]),
            1
        )
    }

    func testImportAnnotationsJavaParsesAllNestedCJsonFunctionsAndBookmarks() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let cjsonGhidraURL = repoRoot.appendingPathComponent("benchmarks/runs/blind-suite-ghidra/oss-cjson-1.7.18/arm64_O0_symbols.json")
        try XCTSkipUnless(FileManager.default.isReadableFile(atPath: cjsonGhidraURL.path), "cjson Ghidra JSON fixture not present")

        let ghidraHome = ProcessInfo.processInfo.environment["UNBIN_GHIDRA_HOME"] ?? "/opt/homebrew/opt/ghidra/libexec"
        let javaHome = ProcessInfo.processInfo.environment["UNBIN_JAVA_HOME"] ?? "/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home"
        let javacPath = "\(javaHome)/bin/javac"
        let javaPath = "\(javaHome)/bin/java"
        let baseJar = "\(ghidraHome)/Ghidra/Features/Base/lib/Base.jar"
        let modelingJar = "\(ghidraHome)/Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling.jar"
        try XCTSkipUnless(
            FileManager.default.isExecutableFile(atPath: javacPath)
                && FileManager.default.isExecutableFile(atPath: javaPath)
                && FileManager.default.fileExists(atPath: baseJar)
                && FileManager.default.fileExists(atPath: modelingJar),
            "Ghidra 12.2 / OpenJDK 25 not available for ImportAnnotations.java compilation test"
        )

        let ghidraData = try Data(contentsOf: cjsonGhidraURL)
        let ghidra = try JSONDecoder.revo.decode(GhidraResult.self, from: ghidraData)
        XCTAssertEqual(ghidra.functions.count, 168)

        let annotation = WorkbenchAnnotation(
            projectID: "cjson-test",
            targetAddress: "00004d98",
            originalName: "parse_array",
            customName: "parse_array_checked",
            note: "Enforces max depth 1000",
            tags: ["depth-guard", "parser"],
            source: "user"
        )
        let pkg = GhidraRoundTripInterop.exportExchange(
            project: makeSampleProject(sha: ghidra.sha256),
            ghidraResult: ghidra,
            annotations: [annotation]
        )
        let pkgData = try GhidraRoundTripInterop.encode(pkg)

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-java-interop-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let interopURL = tmpDir.appendingPathComponent("cjson.interop.json")
        try pkgData.write(to: interopURL)

        let javaSource = repoRoot.appendingPathComponent("adapters/ghidra/ImportAnnotations.java")
        var jarPaths = [baseJar]
        let frameworkDir = URL(fileURLWithPath: "\(ghidraHome)/Ghidra/Framework")
        if let subdirs = try? FileManager.default.contentsOfDirectory(at: frameworkDir, includingPropertiesForKeys: nil) {
            for dir in subdirs {
                let libDir = dir.appendingPathComponent("lib", isDirectory: true)
                if let files = try? FileManager.default.contentsOfDirectory(at: libDir, includingPropertiesForKeys: nil) {
                    jarPaths.append(contentsOf: files.filter { $0.pathExtension == "jar" }.map(\.path))
                }
            }
        }
        let classpath = jarPaths
            .filter { FileManager.default.fileExists(atPath: $0) }
            .joined(separator: ":")

        let compile = try ProcessRunner.run(
            javacPath,
            ["-cp", classpath, "-d", tmpDir.path, javaSource.path],
            timeout: 30
        )
        XCTAssertEqual(compile.status, 0, "javac failed: \(compile.stderr)")

        let runSummary = try ProcessRunner.run(
            javaPath,
            ["-cp", "\(tmpDir.path):\(classpath)", "ImportAnnotations", "--parse-summary", interopURL.path],
            timeout: 30
        )
        XCTAssertEqual(runSummary.status, 0, "java ImportAnnotations failed: \(runSummary.stderr)")

        let summaryData = Data(runSummary.stdout.utf8)
        let jsonObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: summaryData) as? [String: Any])
        XCTAssertEqual(jsonObj["schema_version"] as? String, GhidraInteropExchangePackage.currentSchema)
        XCTAssertEqual(jsonObj["function_count"] as? Int, 168)

        let fnList = try XCTUnwrap(jsonObj["functions"] as? [[String: Any]])
        XCTAssertEqual(fnList.count, 168)
        let parseArray = try XCTUnwrap(fnList.first { ($0["entry_address"] as? String) == "0x4d98" })
        XCTAssertEqual(parseArray["renamed_name"] as? String, "parse_array_checked")
        XCTAssertEqual(parseArray["comments_count"] as? Int, 1)
        XCTAssertGreaterThanOrEqual(parseArray["bookmarks_count"] as? Int ?? 0, 3)
        let categories = Set(parseArray["bookmark_categories"] as? [String] ?? [])
        XCTAssertTrue(categories.contains("UnbinTag"))
        XCTAssertTrue(categories.contains("UnbinNote"))
    }
}
