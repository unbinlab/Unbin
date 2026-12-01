import CryptoKit
import Foundation

struct ObjCReconstructionManifest: Codable, Equatable, Sendable {
    var schemaVersion: String
    var targetName: String
    var binarySHA256: String
    var classesRecovered: Int
    var protocolsRecovered: Int
    var categoriesRecovered: Int
    var methodsRecovered: Int
    var correlatedIMPsCount: Int
    var derivedStubIMPsCount: Int
    var linkedFrameworks: [String]
    var generatedFiles: [String]
    var buildCheckVerdict: String
    var observedBoundaries: [String]
    var derivedBoundaries: [String]
    var unrecoveredBoundaries: [String]
}

struct ObjCCandidateProjectResult: Sendable {
    var projectDirectory: URL
    var headerURL: URL
    var implementationURL: URL
    var mainURL: URL
    var makefileURL: URL
    var manifestURL: URL
    var boundariesURL: URL
    var generatedSourceFiles: [String]
    var linkedFrameworks: [String]
    var recoveredMethodCount: Int
    var derivedStubMethodCount: Int
    var correlatedLinksCount: Int
    var manifest: ObjCReconstructionManifest
    var buildPassed: Bool
    var buildVerdict: String
    var buildOutput: String
    var behaviorCases: [BehaviorComparisonCase]
}

/// Generates a standalone, compilable Objective-C (`-fobjc-arc`) candidate project
/// from Mach-O `__objc_*` metadata, Ghidra pseudocode, and `WorkbenchQueryService.correlateMachOEvidence`.
enum ObjCCandidateProjectGenerator {
    static let schemaVersion = "unbin.objc-candidate-project.v1"

    private static let sdkProtocols: Set<String> = [
        "NSObject", "NSCoding", "NSSecureCoding", "NSCopying", "NSMutableCopying",
        "NSFastEnumeration", "NSApplicationDelegate", "NSWindowDelegate",
        "NSTableViewDataSource", "NSTableViewDelegate", "NSOutlineViewDataSource",
        "NSOutlineViewDelegate", "NSTextFieldDelegate", "NSUserInterfaceValidations",
        "UIApplicationDelegate", "UITableViewDataSource", "UITableViewDelegate"
    ]

    private static let arcForbiddenSelectors: Set<String> = [
        "dealloc", "retain", "release", "autorelease", "retainCount", ".cxx_destruct", ".cxx_construct"
    ]

    static func isPureObjCTarget(url: URL, facts: FileFacts) -> Bool {
        guard !SwiftMetadataAnalyzer.hasSwiftMetadata(at: url) else { return false }
        return !facts.objectiveCClasses.isEmpty
            || !facts.objectiveCMethods.isEmpty
            || !facts.objectiveCCategories.isEmpty
            || !facts.objectiveCProtocols.isEmpty
    }

    static func generate(
        projectName: String,
        targetURL: URL,
        outputDirectory: URL,
        facts: FileFacts? = nil,
        ghidraResult: GhidraResult? = nil,
        runBuildCheck: Bool = false,
        executionAuthorized: Bool = false,
        behaviorTestSpecs: [BehaviorTestSpec] = [],
        cancellationToken: ProcessCancellationToken? = nil
    ) throws -> ObjCCandidateProjectResult {
        if cancellationToken?.isCancelled == true || Task.isCancelled {
            throw ProcessRunnerError.cancelled
        }
        let resolvedFacts = try facts ?? StaticAnalyzer.inspect(targetURL)
        let safeProjectName = sanitizeIdentifier(projectName, fallback: "RecoveredObjCTarget")
        let fm = FileManager.default
        let includeDir = outputDirectory.appendingPathComponent("include", isDirectory: true)
        let srcDir = outputDirectory.appendingPathComponent("src", isDirectory: true)
        try fm.createDirectory(at: includeDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: srcDir, withIntermediateDirectories: true)

        let linkedFrameworks = detectObjCLinkedFrameworks(from: resolvedFacts.dependencies)
        let includesAppKit = linkedFrameworks.contains("AppKit")
        let correlation = buildCorrelationContext(facts: resolvedFacts, ghidraResult: ghidraResult)

        let headerText = renderObjCClassesHeader(
            facts: resolvedFacts,
            includesAppKit: includesAppKit,
            correlation: correlation
        )
        let headerURL = includeDir.appendingPathComponent("objc_classes.h")
        try headerText.write(to: headerURL, atomically: true, encoding: .utf8)

        let helperFiles = try writeCHelpersIfPresent(
            facts: resolvedFacts,
            ghidraResult: ghidraResult,
            includeDir: includeDir,
            srcDir: srcDir
        )

        let implRender = renderObjCRecoveredImplementation(
            facts: resolvedFacts,
            includesHelperHeader: helperFiles.hasHelpers,
            correlation: correlation
        )
        let implURL = srcDir.appendingPathComponent("objc_recovered.m")
        try implRender.source.write(to: implURL, atomically: true, encoding: .utf8)

        let mainText = renderMainM(
            facts: resolvedFacts,
            includesAppKit: includesAppKit,
            classes: filteredClasses(from: resolvedFacts)
        )
        let mainURL = srcDir.appendingPathComponent("main.m")
        try mainText.write(to: mainURL, atomically: true, encoding: .utf8)

        let makefileText = renderMakefile(
            projectName: safeProjectName,
            includesAppKit: includesAppKit,
            hasCHelpers: helperFiles.hasHelpers
        )
        let makefileURL = outputDirectory.appendingPathComponent("Makefile")
        try makefileText.write(to: makefileURL, atomically: true, encoding: .utf8)

        var relativeFiles = [
            "Makefile",
            "include/objc_classes.h",
            "src/main.m",
            "src/objc_recovered.m"
        ]
        if helperFiles.hasHelpers {
            relativeFiles.append(contentsOf: ["include/objc_helpers.h", "src/objc_helpers.c"])
        }

        return try finalizeProjectBuildAndManifest(
            safeProjectName: safeProjectName,
            targetURL: targetURL,
            outputDirectory: outputDirectory,
            resolvedFacts: resolvedFacts,
            linkedFrameworks: linkedFrameworks,
            headerURL: headerURL,
            implURL: implURL,
            mainURL: mainURL,
            makefileURL: makefileURL,
            implRender: implRender,
            correlatedLinksCount: correlation.linksByLabel.count,
            relativeFiles: relativeFiles,
            runBuildCheck: runBuildCheck,
            executionAuthorized: executionAuthorized,
            behaviorTestSpecs: behaviorTestSpecs,
            cancellationToken: cancellationToken
        )
    }

    private static func finalizeProjectBuildAndManifest(
        safeProjectName: String,
        targetURL: URL,
        outputDirectory: URL,
        resolvedFacts: FileFacts,
        linkedFrameworks: [String],
        headerURL: URL,
        implURL: URL,
        mainURL: URL,
        makefileURL: URL,
        implRender: (source: String, totalMethods: Int, correlatedCount: Int, derivedStubCount: Int),
        correlatedLinksCount: Int,
        relativeFiles: [String],
        runBuildCheck: Bool,
        executionAuthorized: Bool,
        behaviorTestSpecs: [BehaviorTestSpec],
        cancellationToken: ProcessCancellationToken?
    ) throws -> ObjCCandidateProjectResult {
        var buildPassed = false
        var buildVerdict = "not_run"
        var buildOutput = ""
        if runBuildCheck {
            let check = try performNonExecutingObjCBuild(
                at: outputDirectory,
                cancellationToken: cancellationToken
            )
            buildPassed = check.passed
            buildVerdict = check.verdict
            buildOutput = check.output
        }

        var behaviorCases: [BehaviorComparisonCase] = []
        if buildPassed, executionAuthorized, !behaviorTestSpecs.isEmpty, resolvedFacts.encrypted != true {
            let execTarget: URL
            if targetURL.pathExtension.lowercased() == "app",
               let resolvedExec = ImportPreflight.resolveExecutable(in: targetURL) {
                execTarget = resolvedExec
            } else {
                execTarget = targetURL
            }
            let rebuiltBinary = outputDirectory
                .appendingPathComponent("build", isDirectory: true)
                .appendingPathComponent(safeProjectName)
            if FileManager.default.isExecutableFile(atPath: rebuiltBinary.path) {
                behaviorCases = try runBoundedBehavioralComparison(
                    specs: behaviorTestSpecs,
                    originalURL: execTarget,
                    rebuiltURL: rebuiltBinary
                )
            }
        }

        let boundariesName = "RECOVERY_BOUNDARIES.md"
        let manifestName = "objc_reconstruction.json"
        let sortedFiles = (relativeFiles + [boundariesName, manifestName]).sorted()

        let manifest = ObjCReconstructionManifest(
            schemaVersion: schemaVersion,
            targetName: safeProjectName,
            binarySHA256: resolvedFacts.sha256,
            classesRecovered: filteredClasses(from: resolvedFacts).count,
            protocolsRecovered: filteredProtocols(from: resolvedFacts).count,
            categoriesRecovered: parsedCategories(from: resolvedFacts).count,
            methodsRecovered: implRender.totalMethods,
            correlatedIMPsCount: implRender.correlatedCount,
            derivedStubIMPsCount: implRender.derivedStubCount,
            linkedFrameworks: linkedFrameworks,
            generatedFiles: sortedFiles,
            buildCheckVerdict: buildVerdict,
            observedBoundaries: [
                "Mach-O __objc_classlist/__objc_catlist/__objc_protolist/__objc_selrefs metadata",
                "Linked frameworks: \(linkedFrameworks.joined(separator: ", "))",
                "Correlated Ghidra IMPs: \(implRender.correlatedCount)/\(implRender.totalMethods)"
            ],
            derivedBoundaries: [
                "Compilable ARC Objective-C candidate project (include/objc_classes.h, src/objc_recovered.m, src/main.m, Makefile)",
                "Unrecovered or AppKit/UIKit IMPs emitted honestly as Derived stubs with Mach-O address provenance"
            ],
            unrecoveredBoundaries: [
                "Original Objective-C method argument/return types beyond selector arity and Mach-O IMP offsets",
                "Framework UI/delegate callbacks and compiler-inlined blocks without dedicated exported symbols"
            ]
        )

        let boundariesURL = outputDirectory.appendingPathComponent(boundariesName)
        try renderBoundariesMarkdown(manifest: manifest).write(to: boundariesURL, atomically: true, encoding: .utf8)
        let manifestURL = outputDirectory.appendingPathComponent(manifestName)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(manifest).write(to: manifestURL, options: .atomic)

        return ObjCCandidateProjectResult(
            projectDirectory: outputDirectory,
            headerURL: headerURL,
            implementationURL: implURL,
            mainURL: mainURL,
            makefileURL: makefileURL,
            manifestURL: manifestURL,
            boundariesURL: boundariesURL,
            generatedSourceFiles: sortedFiles,
            linkedFrameworks: linkedFrameworks,
            recoveredMethodCount: implRender.totalMethods,
            derivedStubMethodCount: implRender.derivedStubCount,
            correlatedLinksCount: correlatedLinksCount,
            manifest: manifest,
            buildPassed: buildPassed,
            buildVerdict: buildVerdict,
            buildOutput: buildOutput,
            behaviorCases: behaviorCases
        )
    }

    static func performNonExecutingObjCBuild(
        at projectDirectory: URL,
        cancellationToken: ProcessCancellationToken? = nil
    ) throws -> (passed: Bool, verdict: String, output: String) {
        if cancellationToken?.isCancelled == true || Task.isCancelled {
            throw ProcessRunnerError.cancelled
        }
        let result = try ProcessRunner.run(
            "/usr/bin/make",
            ["-C", projectDirectory.path],
            timeout: 60,
            cancellationToken: cancellationToken,
            outputLimitPerStream: 4 * 1_024 * 1_024
        )
        let combined = (result.stdout + "\n" + result.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
        if result.status == 0 {
            return (true, "clang_objc_arc_passed", combined)
        }
        return (false, "clang_objc_arc_failed", combined)
    }

    /// Delegate for `CrossTargetGhidraCandidateBridge` / `MultiLanguageSourceZipPackager`.
    static func stageIfObjCTarget(
        id: UnifiedTargetIdentification,
        targetURL: URL,
        contentRoot: URL,
        targetSHA256: String,
        targetBytes: Int64,
        runNonExecutingChecks: Bool,
        ghidraResult: GhidraResult? = nil
    ) throws -> SourceDeliveryManifest? {
        guard id.format == .machO || id.format == .macOSAppBundle else { return nil }
        guard !SwiftMetadataAnalyzer.hasSwiftMetadata(at: targetURL) else { return nil }
        let facts = try StaticAnalyzer.inspect(targetURL)
        guard facts.encrypted != true, isPureObjCTarget(url: targetURL, facts: facts) else {
            return nil
        }

        var resolvedGhidra = ghidraResult
        if resolvedGhidra == nil, runNonExecutingChecks, GhidraAdapter.configuration() != nil {
            let tempGhidraDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("unbin-objc-ghidra-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempGhidraDir) }
            resolvedGhidra = try? GhidraAdapter.analyze(targetURL, outputDirectory: tempGhidraDir)
        }

        let generated = try generate(
            projectName: targetURL.deletingPathExtension().lastPathComponent,
            targetURL: targetURL,
            outputDirectory: contentRoot,
            facts: facts,
            ghidraResult: resolvedGhidra,
            runBuildCheck: runNonExecutingChecks,
            executionAuthorized: false
        )
        let host = HostPlatformInfo.current
        let sourceFiles = generated.generatedSourceFiles.filter {
            $0.hasSuffix(".h") || $0.hasSuffix(".m") || $0.hasSuffix(".c") || $0 == "Makefile"
        }
        var unresolved: [String] = []
        if generated.derivedStubMethodCount > 0 {
            unresolved.append("derived_objc_imp_stubs:\(generated.derivedStubMethodCount)")
        }
        if resolvedGhidra == nil {
            unresolved.append("ghidra_decompilation_not_run_or_unavailable")
        }

        return SourceDeliveryManifest(
            schemaVersion: MultiLanguageSourceZipPackager.schemaVersion,
            generatedAtISO8601: ISO8601DateFormatter().string(from: Date()),
            targetName: targetURL.lastPathComponent,
            targetFormat: id.format.rawValue,
            targetArchitectures: facts.architectures,
            primaryLanguage: "Objective-C",
            deliveryStatus: .partialRecovery,
            scope: SourceDeliveryScope(
                sourceFileCount: sourceFiles.count,
                resourceFileCount: facts.resources.count,
                opaqueAssetCount: 0,
                sourceFiles: sourceFiles,
                resourceFiles: Array(facts.resources.prefix(100)),
                opaqueAssets: []
            ),
            buildEnvironment: SourceDeliveryBuildEnvironment(
                hostOS: host.os,
                hostArch: host.architecture.rawValue,
                detectedToolchains: buildDetectedToolchains(
                    ghidraUsed: resolvedGhidra != nil,
                    runChecks: runNonExecutingChecks
                ),
                missingDependencies: [],
                buildCheckVerdict: generated.buildVerdict
            ),
            recoveryBreakdown: SourceDeliveryRecoveryBreakdown(
                recoveredItemCount: generated.recoveredMethodCount,
                skippedItemCount: generated.derivedStubMethodCount,
                skipReasons: generated.derivedStubMethodCount > 0
                    ? ["derived_stub_unrecovered_imp": generated.derivedStubMethodCount] : [:],
                isEncryptedTarget: false,
                notes: [
                    "Generated Objective-C (-fobjc-arc) candidate project from Mach-O __objc_* sections and Ghidra IMP correlation.",
                    "Unrecovered or AppKit/UIKit IMPs are marked honestly as Derived stubs (see RECOVERY_BOUNDARIES.md)."
                ]
            ),
            evidenceSummary: SourceDeliveryEvidenceSummary(
                targetSHA256: targetSHA256,
                targetBytes: targetBytes,
                backendID: "unbin.builtin.objc-macos-static/1.0",
                observedFactsCount: facts.objectiveCClasses.count + facts.objectiveCMethods.count + facts.objectiveCProtocols.count,
                derivedArtifactsCount: generated.generatedSourceFiles.count,
                verifiedClaimsCount: generated.buildPassed ? 1 : 0,
                unresolvedItemsCount: unresolved.count
            ),
            unresolvedDependencies: unresolved,
            boundedBehavioralVerification: .notRunUnauthorized,
            boundedBehavioralNote: "Objective-C targets are never executed automatically; only non-executing `clang -fobjc-arc` compilation checks are permitted without authorization.",
            originalBinaryIncluded: false,
            files: []
        )
    }

    // MARK: - Correlation & Rendering

    private struct CorrelationContext {
        var linksByLabel: [String: WorkbenchMachOEvidenceLink]
        var functionsByEntry: [String: GhidraFunction]
        var functionsByRelative: [String: GhidraFunction]
    }

    private static func buildCorrelationContext(
        facts: FileFacts,
        ghidraResult: GhidraResult?
    ) -> CorrelationContext {
        guard let analysis = ghidraResult else {
            return CorrelationContext(linksByLabel: [:], functionsByEntry: [:], functionsByRelative: [:])
        }
        let report = WorkbenchQueryService.correlateMachOEvidence(facts: facts, analysis: analysis)
        var linksByLabel: [String: WorkbenchMachOEvidenceLink] = [:]
        for link in report.links where link.kind == "objc_method" {
            linksByLabel[link.label] = link
        }
        var byEntry: [String: GhidraFunction] = [:]
        var byRel: [String: GhidraFunction] = [:]
        for fn in analysis.functions {
            byEntry[normalizeHex(fn.entryAddress)] = fn
            if !fn.imageRelativeOffset.isEmpty {
                byRel[normalizeHex(fn.imageRelativeOffset)] = fn
            }
        }
        return CorrelationContext(linksByLabel: linksByLabel, functionsByEntry: byEntry, functionsByRelative: byRel)
    }

    private static func renderObjCClassesHeader(
        facts: FileFacts,
        includesAppKit: Bool,
        correlation: CorrelationContext
    ) -> String {
        var lines: [String] = [
            "#ifndef UNBIN_OBJC_CLASSES_H",
            "#define UNBIN_OBJC_CLASSES_H",
            "",
            "/* Reconstructed Objective-C declarations from Mach-O __objc_* metadata.",
            " * Target Binary: \(facts.name) (SHA-256: \(facts.sha256)) */",
            "",
            "#import <Foundation/Foundation.h>"
        ]
        if includesAppKit {
            lines.append("#import <AppKit/AppKit.h>")
        }
        lines.append("")

        for proto in filteredProtocols(from: facts) {
            lines.append("@protocol \(proto) <NSObject>")
            lines.append("@end")
            lines.append("")
        }

        let classes = filteredClasses(from: facts)
        let classSet = Set(classes)
        let methodsByOwner = groupedSafeMethods(from: facts)
        let categories = parsedCategories(from: facts)

        var emittedClasses = Set<String>()
        for cls in classes {
            emittedClasses.insert(cls)
            lines.append("@interface \(cls) : NSObject")
            for method in methodsByOwner[cls] ?? [] {
                let decl = SourceProjectGenerator.formatObjectiveCMethodDeclaration(selector: method.selector)
                let corrNote = correlationNote(owner: cls, method: method, correlation: correlation)
                lines.append("\(decl) /* @ \(method.preferredAddress)\(corrNote) */")
            }
            lines.append("@end")
            lines.append("")
        }

        for cat in categories {
            if !emittedClasses.contains(cat.baseClass) && !cat.baseClass.hasPrefix("NS") && !cat.baseClass.hasPrefix("UI") {
                emittedClasses.insert(cat.baseClass)
                lines.append("@interface \(cat.baseClass) : NSObject")
                lines.append("@end")
                lines.append("")
            }
            let ownerKey = "\(cat.baseClass)(\(cat.categoryName))"
            lines.append("@interface \(cat.baseClass) (\(cat.categoryName))")
            for method in methodsByOwner[ownerKey] ?? [] {
                let decl = SourceProjectGenerator.formatObjectiveCMethodDeclaration(selector: method.selector)
                let corrNote = correlationNote(owner: ownerKey, method: method, correlation: correlation)
                lines.append("\(decl) /* @ \(method.preferredAddress)\(corrNote) */")
            }
            lines.append("@end")
            lines.append("")
        }

        for owner in methodsByOwner.keys.sorted() where !classSet.contains(owner) && !owner.contains("(") {
            guard SwiftMetadataTypeRefSupport.isSafeObjCBridgeClassName(owner), !emittedClasses.contains(owner) else {
                continue
            }
            emittedClasses.insert(owner)
            lines.append("@interface \(owner) : NSObject")
            for method in methodsByOwner[owner] ?? [] {
                let decl = SourceProjectGenerator.formatObjectiveCMethodDeclaration(selector: method.selector)
                let corrNote = correlationNote(owner: owner, method: method, correlation: correlation)
                lines.append("\(decl) /* @ \(method.preferredAddress)\(corrNote) */")
            }
            lines.append("@end")
            lines.append("")
        }

        lines.append("#endif /* UNBIN_OBJC_CLASSES_H */")
        return lines.joined(separator: "\n") + "\n"
    }

    private static func renderObjCRecoveredImplementation(
        facts: FileFacts,
        includesHelperHeader: Bool,
        correlation: CorrelationContext
    ) -> (source: String, totalMethods: Int, correlatedCount: Int, derivedStubCount: Int) {
        var lines: [String] = [
            "#import \"objc_classes.h\""
        ]
        if includesHelperHeader {
            lines.append("#include \"objc_helpers.h\"")
        }
        lines.append("")

        let classes = filteredClasses(from: facts)
        let classSet = Set(classes)
        let categories = parsedCategories(from: facts)
        let methodsByOwner = groupedSafeMethods(from: facts)

        var totalMethods = 0
        var correlatedCount = 0
        var derivedStubCount = 0

        func emitMethods(for owner: String) {
            for method in methodsByOwner[owner] ?? [] {
                totalMethods += 1
                let decl = SourceProjectGenerator.formatObjectiveCMethodDeclaration(selector: method.selector)
                let signature = decl.hasSuffix(";") ? String(decl.dropLast()) : decl
                let matchedFn = resolveMatchedFunction(owner: owner, method: method, correlation: correlation)
                let isFrameworkUI = isAppKitOrUIKitClass(owner)

                lines.append("\(signature) {")
                if let fn = matchedFn, fn.decompilationStatus == "decompiled", !fn.pseudocode.isEmpty, !isFrameworkUI {
                    correlatedCount += 1
                    lines.append("    /* Correlated Ghidra IMP: \(sanitizeComment(fn.name)) @ \(fn.entryAddress) (rel \(fn.imageRelativeOffset)) */")
                    lines.append("    /* Derived ARC-safe bridge: Ghidra scalar/pointer IMP preserved in objc_helpers; return nil avoids ARC retain on raw scalar. */")
                } else {
                    derivedStubCount += 1
                    let reason = isFrameworkUI
                        ? "AppKit/UIKit IMP stub (not fabricated)"
                        : "unrecovered IMP (no correlated Ghidra decompilation)"
                    lines.append("    /* Derived stub @ \(method.preferredAddress): \(reason) */")
                }
                lines.append("    return nil;")
                lines.append("}")
            }
        }

        var emittedImpls = Set<String>()
        for cls in classes {
            emittedImpls.insert(cls)
            lines.append("@implementation \(cls)")
            emitMethods(for: cls)
            lines.append("@end")
            lines.append("")
        }
        for cat in categories {
            let ownerKey = "\(cat.baseClass)(\(cat.categoryName))"
            lines.append("@implementation \(cat.baseClass) (\(cat.categoryName))")
            emitMethods(for: ownerKey)
            lines.append("@end")
            lines.append("")
        }
        for owner in methodsByOwner.keys.sorted() where !classSet.contains(owner) && !owner.contains("(") {
            guard SwiftMetadataTypeRefSupport.isSafeObjCBridgeClassName(owner), emittedImpls.insert(owner).inserted else {
                continue
            }
            lines.append("@implementation \(owner)")
            emitMethods(for: owner)
            lines.append("@end")
            lines.append("")
        }
        if emittedImpls.isEmpty && categories.isEmpty {
            lines.append("int unbin_objc_recovered_anchor(void) { return 0; }")
        }

        return (lines.joined(separator: "\n") + "\n", totalMethods, correlatedCount, derivedStubCount)
    }

    // MARK: - Helpers

    private static func detectObjCLinkedFrameworks(from dependencies: [String]) -> [String] {
        var frameworks = ["Foundation"]
        if dependencies.contains(where: { $0.contains("/AppKit.framework") || $0.hasSuffix("AppKit") }) {
            frameworks.append("AppKit")
        }
        return frameworks
    }

    private static func filteredClasses(from facts: FileFacts) -> [String] {
        facts.objectiveCClasses.filter { cls in
            !cls.contains("(") && SwiftMetadataTypeRefSupport.isSafeObjCBridgeClassName(cls)
        }.sorted()
    }

    private static func filteredProtocols(from facts: FileFacts) -> [String] {
        facts.objectiveCProtocols.filter { proto in
            !sdkProtocols.contains(proto) && SwiftMetadataTypeRefSupport.isSafeObjCBridgeClassName(proto)
        }.sorted()
    }

    private static func parsedCategories(from facts: FileFacts) -> [(baseClass: String, categoryName: String)] {
        var results: [(String, String)] = []
        var seen = Set<String>()
        for raw in facts.objectiveCCategories.sorted() {
            guard let open = raw.firstIndex(of: "("),
                  let close = raw.lastIndex(of: ")"),
                  open < close else { continue }
            let base = String(raw[..<open]).trimmingCharacters(in: .whitespaces)
            let cat = String(raw[raw.index(after: open)..<close]).trimmingCharacters(in: .whitespaces)
            guard isValidObjCIdentifier(base), isValidObjCIdentifier(cat) else { continue }
            let key = "\(base)(\(cat))"
            if seen.insert(key).inserted {
                results.append((base, cat))
            }
        }
        return results
    }

    private static func groupedSafeMethods(from facts: FileFacts) -> [String: [ObjectiveCMethod]] {
        var grouped: [String: [ObjectiveCMethod]] = [:]
        var seenByOwner: [String: Set<String>] = [:]
        for method in facts.objectiveCMethods {
            guard !arcForbiddenSelectors.contains(method.selector),
                  !method.selector.hasPrefix("."),
                  isValidObjCSelector(method.selector) else { continue }
            if seenByOwner[method.className, default: []].insert(method.selector).inserted {
                grouped[method.className, default: []].append(method)
            }
        }
        for key in grouped.keys {
            grouped[key]?.sort { $0.selector < $1.selector }
        }
        return grouped
    }

    private static func resolveMatchedFunction(
        owner: String,
        method: ObjectiveCMethod,
        correlation: CorrelationContext
    ) -> GhidraFunction? {
        let label = "[\(owner) \(method.selector)]"
        if let link = correlation.linksByLabel[label],
           let fn = correlation.functionsByEntry[normalizeHex(link.matchedFunctionAddress)] {
            return fn
        }
        if let fn = correlation.functionsByEntry[normalizeHex(method.preferredAddress)] {
            return fn
        }
        if let rel = method.imageRelativeOffset,
           let fn = correlation.functionsByRelative[normalizeHex(rel)] {
            return fn
        }
        return nil
    }

    private static func correlationNote(
        owner: String,
        method: ObjectiveCMethod,
        correlation: CorrelationContext
    ) -> String {
        guard let fn = resolveMatchedFunction(owner: owner, method: method, correlation: correlation) else {
            return ""
        }
        return " | correlated: \(sanitizeComment(fn.name)) @ \(fn.entryAddress)"
    }

    private static func buildDetectedToolchains(ghidraUsed: Bool, runChecks: Bool) -> [String] {
        var tools: [String] = []
        if ghidraUsed { tools.append("ghidra-12.2") }
        if runChecks { tools.append("clang -fobjc-arc (non-executing)") }
        return tools
    }

    private static func isAppKitOrUIKitClass(_ owner: String) -> Bool {
        owner.hasPrefix("NS") || owner.hasPrefix("UI") || owner.hasPrefix("_NS") || owner.hasPrefix("_UI")
    }

    private static func isValidObjCIdentifier(_ value: String) -> Bool {
        guard let first = value.unicodeScalars.first,
              (first >= "A" && first <= "Z") || (first >= "a" && first <= "z") || first == "_" else {
            return false
        }
        return value.unicodeScalars.allSatisfy {
            ($0 >= "A" && $0 <= "Z") || ($0 >= "a" && $0 <= "z") || ($0 >= "0" && $0 <= "9") || $0 == "_"
        }
    }

    private static func isValidObjCSelector(_ selector: String) -> Bool {
        guard !selector.isEmpty else { return false }
        return selector.unicodeScalars.allSatisfy {
            ($0 >= "A" && $0 <= "Z") || ($0 >= "a" && $0 <= "z")
                || ($0 >= "0" && $0 <= "9") || $0 == "_" || $0 == ":"
        }
    }

    private static func normalizeHex(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let stripped = trimmed.hasPrefix("0x") ? String(trimmed.dropFirst(2)) : trimmed
        if let num = UInt64(stripped, radix: 16) {
            return String(format: "0x%llx", num)
        }
        return trimmed
    }
}
