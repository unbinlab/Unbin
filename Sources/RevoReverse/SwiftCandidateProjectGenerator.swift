import CryptoKit
import Foundation

struct SwiftReconstructionManifest: Codable, Equatable, Sendable {
    var schemaVersion: String
    var targetName: String
    var binarySHA256: String
    var swiftTypesRecovered: Int
    var swiftUIViewsRecovered: Int
    var observableObjectsRecovered: Int
    var objcBridgedClassesCount: Int
    var decompiledReferenceCount: Int
    var generatedFiles: [String]
    var buildCheckVerdict: String
    var observedBoundaries: [String]
    var derivedBoundaries: [String]
    var compilerErasedBoundaries: [String]
}

struct SwiftCandidateProjectResult: Sendable {
    var projectDirectory: URL
    var manifestURL: URL
    var boundariesURL: URL
    var generatedSourceFiles: [String]
    var manifest: SwiftReconstructionManifest
    var buildPassed: Bool
    var buildVerdict: String
    var buildOutput: String
}

/// Generates a standalone, non-executing SwiftPM macOS candidate project from pure-Swift
/// `__swift5_*` metadata, batched `swift-demangle`, and optional Ghidra C pseudocode.
enum SwiftCandidateProjectGenerator {
    static let schemaVersion = "unbin.swift-candidate-project.v1"

    static func generate(
        projectName: String,
        targetURL: URL,
        outputDirectory: URL,
        facts: FileFacts? = nil,
        swiftReport: SwiftMetadataReport? = nil,
        ghidraResult: GhidraResult? = nil,
        runBuildCheck: Bool = false,
        cancellationToken: ProcessCancellationToken? = nil
    ) throws -> SwiftCandidateProjectResult {
        if cancellationToken?.isCancelled == true || Task.isCancelled {
            throw ProcessRunnerError.cancelled
        }
        let report = try swiftReport ?? SwiftMetadataAnalyzer.inspect(
            targetURL: targetURL, facts: facts, cancellationToken: cancellationToken
        )
        let targetName = sanitizeSwiftIdentifier(projectName, fallback: "RecoveredTarget")
        let fm = FileManager.default
        let sourcesDir = outputDirectory.appendingPathComponent("Sources/\(targetName)", isDirectory: true)
        try fm.createDirectory(at: sourcesDir, withIntermediateDirectories: true)

        var relativeFiles: [String] = []
        let safeBridgeClasses = report.objcBridgedClasses.filter(SwiftMetadataTypeRefSupport.isSafeObjCBridgeClassName)
        let hasObjCBridge = !safeBridgeClasses.isEmpty
            || report.types.contains { !$0.objcSelectors.isEmpty }
        if hasObjCBridge {
            let bridgeRoot = outputDirectory.appendingPathComponent("Sources/\(targetName)ObjCBridge", isDirectory: true)
            let bridgeDir = bridgeRoot.appendingPathComponent("include", isDirectory: true)
            try fm.createDirectory(at: bridgeDir, withIntermediateDirectories: true)
            let bridgeH = renderObjCBridgeHeader(report: report, facts: facts)
            try bridgeH.write(to: bridgeDir.appendingPathComponent("ObjCBridge.h"), atomically: true, encoding: .utf8)
            let bridgeM = "#import \"include/ObjCBridge.h\"\nvoid __unbin_\(targetName)_objc_bridge_anchor(void) {}\n"
            try bridgeM.write(to: bridgeRoot.appendingPathComponent("ObjCBridge.m"), atomically: true, encoding: .utf8)
            let moduleMap = "module \(targetName)ObjCBridge {\n    header \"ObjCBridge.h\"\n    export *\n}\n"
            try moduleMap.write(to: bridgeDir.appendingPathComponent("module.modulemap"), atomically: true, encoding: .utf8)
            relativeFiles += [
                "Sources/\(targetName)ObjCBridge/ObjCBridge.m",
                "Sources/\(targetName)ObjCBridge/include/ObjCBridge.h",
                "Sources/\(targetName)ObjCBridge/include/module.modulemap"
            ]
        }

        let packageSwift = renderPackageSwift(targetName: targetName, hasObjCBridge: hasObjCBridge)
        try packageSwift.write(to: outputDirectory.appendingPathComponent("Package.swift"), atomically: true, encoding: .utf8)
        relativeFiles.append("Package.swift")

        let shapeTypes = report.types.filter { $0.conformances.contains("SwiftUI.Shape") }
        let viewTypes = report.types.filter {
            $0.conformances.contains("SwiftUI.View") && !$0.conformances.contains("SwiftUI.Shape")
        }
        let appTypes = report.types.filter { $0.conformances.contains("SwiftUI.App") }
        let modelTypes = report.types.filter {
            !$0.conformances.contains("SwiftUI.View")
                && !$0.conformances.contains("SwiftUI.Shape")
                && !$0.conformances.contains("SwiftUI.App")
        }

        let appEntryContent = renderAppEntry(targetName: targetName, report: report, appTypes: appTypes, viewTypes: viewTypes)
        try appEntryContent.write(to: sourcesDir.appendingPathComponent("AppEntry.swift"), atomically: true, encoding: .utf8)
        relativeFiles.append("Sources/\(targetName)/AppEntry.swift")

        let modelsContent = renderRecoveredModels(report: report, modelTypes: modelTypes)
        try modelsContent.write(to: sourcesDir.appendingPathComponent("RecoveredModels.swift"), atomically: true, encoding: .utf8)
        relativeFiles.append("Sources/\(targetName)/RecoveredModels.swift")

        let viewsContent = renderRecoveredViews(report: report, viewTypes: viewTypes, shapeTypes: shapeTypes)
        try viewsContent.write(to: sourcesDir.appendingPathComponent("RecoveredViews.swift"), atomically: true, encoding: .utf8)
        relativeFiles.append("Sources/\(targetName)/RecoveredViews.swift")

        let decompiledCount = try writeDecompiledCReferences(
            ghidraResult: ghidraResult,
            outputDirectory: outputDirectory,
            relativeFiles: &relativeFiles
        )

        var buildPassed = false
        var buildVerdict = "not_run"
        var buildOutput = ""
        if runBuildCheck {
            let check = try performNonExecutingSwiftBuild(at: outputDirectory, cancellationToken: cancellationToken)
            buildPassed = check.passed
            buildVerdict = check.verdict
            buildOutput = check.output
        }

        let observedBounds = [
            "Mach-O __TEXT,__swift5_* sections: \(report.swift5SectionsPresent.joined(separator: ", "))",
            "Mach-O LC_SYMTAB & dynamic libraries: \(report.linkedFrameworks.joined(separator: ", "))",
            "Nominal types (\(report.types.count)), conformances (\(report.conformances.count)), entry points (\(report.entryPointOffsets.count))"
        ]
        let derivedBounds = [
            "Batched swift-demangle --compact signatures & field type reconstructions",
            "Buildable SwiftPM macOS candidate skeleton (AppEntry.swift, RecoveredModels.swift, RecoveredViews.swift)",
            "Ghidra C pseudocode references (\(decompiledCount) functions) under DecompiledCReference/"
        ]
        let erasedBounds = [
            "SwiftUI View.body ViewBuilder DSL trees are compiler-erased into opaque tuple/modified-content types and emitted honestly as Derived stubs.",
            "Local variable names, inlined closures, and unexported @State/@Environment initializer expressions cannot be recovered verbatim."
        ]

        let boundariesName = "RECOVERY_BOUNDARIES.md"
        let manifestName = "swift_reconstruction.json"
        relativeFiles.append(contentsOf: [boundariesName, manifestName])
        let sortedFiles = relativeFiles.sorted()

        let manifest = SwiftReconstructionManifest(
            schemaVersion: schemaVersion,
            targetName: targetName,
            binarySHA256: report.binarySHA256,
            swiftTypesRecovered: report.types.count,
            swiftUIViewsRecovered: viewTypes.count + shapeTypes.count,
            observableObjectsRecovered: report.types.filter { $0.conformances.contains("Combine.ObservableObject") }.count,
            objcBridgedClassesCount: safeBridgeClasses.count,
            decompiledReferenceCount: decompiledCount,
            generatedFiles: sortedFiles,
            buildCheckVerdict: buildVerdict,
            observedBoundaries: observedBounds,
            derivedBoundaries: derivedBounds,
            compilerErasedBoundaries: erasedBounds
        )
        let boundariesURL = outputDirectory.appendingPathComponent(boundariesName)
        try renderBoundariesMarkdown(report: report, manifest: manifest).write(
            to: boundariesURL, atomically: true, encoding: .utf8
        )
        let manifestURL = outputDirectory.appendingPathComponent(manifestName)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(manifest).write(to: manifestURL, options: .atomic)

        return SwiftCandidateProjectResult(
            projectDirectory: outputDirectory,
            manifestURL: manifestURL,
            boundariesURL: boundariesURL,
            generatedSourceFiles: sortedFiles,
            manifest: manifest,
            buildPassed: buildPassed,
            buildVerdict: buildVerdict,
            buildOutput: buildOutput
        )
    }

    static func performNonExecutingSwiftBuild(
        at packageDirectory: URL,
        cancellationToken: ProcessCancellationToken? = nil
    ) throws -> (passed: Bool, verdict: String, output: String) {
        if cancellationToken?.isCancelled == true || Task.isCancelled {
            throw ProcessRunnerError.cancelled
        }
        let fm = FileManager.default
        let scratchDir = fm.temporaryDirectory
            .appendingPathComponent("unbin-swiftpm-scratch-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: scratchDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: scratchDir) }
        let result = try ProcessRunner.run(
            "/usr/bin/xcrun",
            ["swift", "build", "--package-path", packageDirectory.path, "--scratch-path", scratchDir.path],
            timeout: 120,
            cancellationToken: cancellationToken,
            outputLimitPerStream: 8 * 1_024 * 1_024
        )
        let combined = (result.stdout + "\n" + result.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
        if result.status == 0 {
            return (true, "swift_build_passed", combined)
        }
        return (false, "swift_build_failed", combined)
    }

    /// Delegate helper for `MultiLanguageSourceZipPackager` so `.macOSAppBundle` and Swift `.machO`
    /// targets produce an honest SwiftPM candidate project without bloating `MultiLanguageSourceZipPackager.swift`.
    static func stageIfSwiftTarget(
        id: UnifiedTargetIdentification,
        targetURL: URL,
        contentRoot: URL,
        targetSHA256: String,
        targetBytes: Int64,
        runNonExecutingChecks: Bool
    ) throws -> SourceDeliveryManifest? {
        guard (id.format == .macOSAppBundle || id.format == .machO),
              SwiftMetadataAnalyzer.hasSwiftMetadata(at: targetURL) else {
            return nil
        }
        let facts = try StaticAnalyzer.inspect(targetURL)
        guard facts.encrypted != true else { return nil }
        let report = try SwiftMetadataAnalyzer.inspect(targetURL: targetURL, facts: facts)
        guard !report.types.isEmpty || !report.swift5SectionsPresent.isEmpty else {
            return nil
        }
        let generated = try generate(
            projectName: targetURL.deletingPathExtension().lastPathComponent,
            targetURL: targetURL,
            outputDirectory: contentRoot,
            facts: facts,
            swiftReport: report,
            ghidraResult: nil,
            runBuildCheck: runNonExecutingChecks
        )
        let host = HostPlatformInfo.current
        let swiftFiles = generated.generatedSourceFiles.filter { $0.hasSuffix(".swift") || $0 == "Package.swift" || $0.hasSuffix(".h") }
        let unresolved = [
            "compiler_erased_swiftui_view_body",
            "ghidra_decompilation_required_for_function_bodies"
        ]
        return SourceDeliveryManifest(
            schemaVersion: MultiLanguageSourceZipPackager.schemaVersion,
            generatedAtISO8601: ISO8601DateFormatter().string(from: Date()),
            targetName: targetURL.lastPathComponent,
            targetFormat: id.format.rawValue,
            targetArchitectures: facts.architectures,
            primaryLanguage: report.types.isEmpty && !facts.objectiveCClasses.isEmpty ? "Objective-C/Swift" : "Swift",
            deliveryStatus: .partialRecovery,
            scope: SourceDeliveryScope(
                sourceFileCount: swiftFiles.count,
                resourceFileCount: facts.resources.count,
                opaqueAssetCount: 0,
                sourceFiles: swiftFiles,
                resourceFiles: Array(facts.resources.prefix(100)),
                opaqueAssets: []
            ),
            buildEnvironment: SourceDeliveryBuildEnvironment(
                hostOS: host.os,
                hostArch: host.architecture.rawValue,
                detectedToolchains: runNonExecutingChecks ? ["xcrun swift build (non-executing)"] : [],
                missingDependencies: [],
                buildCheckVerdict: generated.buildVerdict
            ),
            recoveryBreakdown: SourceDeliveryRecoveryBreakdown(
                recoveredItemCount: report.types.count,
                skippedItemCount: 0,
                skipReasons: [:],
                isEncryptedTarget: false,
                notes: [
                    "Generated SwiftPM macOS candidate skeleton from __swift5_* metadata and batched swift-demangle.",
                    "Compiler-erased SwiftUI View.body trees are emitted honestly as Derived stubs (see RECOVERY_BOUNDARIES.md)."
                ]
            ),
            evidenceSummary: SourceDeliveryEvidenceSummary(
                targetSHA256: targetSHA256,
                targetBytes: targetBytes,
                backendID: "unbin.builtin.swift-macos-static/1.0",
                observedFactsCount: report.types.count + report.conformances.count + facts.symbols.count,
                derivedArtifactsCount: generated.generatedSourceFiles.count,
                verifiedClaimsCount: generated.buildPassed ? 1 : 0,
                unresolvedItemsCount: unresolved.count
            ),
            unresolvedDependencies: unresolved,
            boundedBehavioralVerification: .notRunUnauthorized,
            boundedBehavioralNote: "Swift macOS targets are never executed automatically; only non-executing `swift build` compilation checks are permitted.",
            originalBinaryIncluded: false,
            files: []
        )
    }

    // MARK: - Source Rendering Helpers

    private static func renderPackageSwift(targetName: String, hasObjCBridge: Bool) -> String {
        let deps = hasObjCBridge ? ",\n            dependencies: [\"\(targetName)ObjCBridge\"]" : ""
        let bridgeTarget = hasObjCBridge
            ? """
                    .target(
                        name: "\(targetName)ObjCBridge",
                        publicHeadersPath: "include"
                    ),
            """
            : ""
        return """
        // swift-tools-version: 5.10
        import PackageDescription

        let package = Package(
            name: "\(targetName)",
            platforms: [.macOS(.v14)],
            products: [
                .executable(name: "\(targetName)", targets: ["\(targetName)"])
            ],
            targets: [
        \(bridgeTarget)
                .executableTarget(
                    name: "\(targetName)"\(deps)
                )
            ]
        )
        """
    }

    private static func renderAppEntry(
        targetName: String,
        report: SwiftMetadataReport,
        appTypes: [SwiftTypeMetadataRecord],
        viewTypes: [SwiftTypeMetadataRecord]
    ) -> String {
        let usesSwiftUI = report.linkedFrameworks.contains("SwiftUI")
            || !appTypes.isEmpty
            || !viewTypes.isEmpty
            || report.conformances.contains(where: { $0.protocolName.hasPrefix("SwiftUI.") })
        let imports = commonImports(for: report)
        let primaryApp = sanitizeSwiftIdentifier(appTypes.first?.name ?? "RecoveredApp", fallback: "RecoveredApp")
        let note = "// Derived entry skeleton from __swift5_entry (\(report.entryPointOffsets.count) entry offsets)"
        guard usesSwiftUI else {
            return """
            \(imports)

            \(note)
            @main
            struct \(primaryApp) {
                static func main() {
                    // Derived stub: compiler-erased CLI entry point
                }
            }
            """
        }
        let rootViewExpr: String
        if let chosen = SwiftMetadataTypeRefSupport.selectPreferredRootView(from: viewTypes) {
            let safeView = sanitizeSwiftIdentifier(chosen.name, fallback: "RecoveredRootView")
            rootViewExpr = chosen.isGeneric ? "\(safeView)<EmptyView>()" : "\(safeView)()"
        } else {
            rootViewExpr = "EmptyView()"
        }
        return """
        \(imports)

        \(note)
        @main
        struct \(primaryApp): App {
            var body: some Scene {
                WindowGroup {
                    \(rootViewExpr) // Derived stub: compiler-erased Scene tree
                }
            }
        }
        """
    }

    private static func renderRecoveredModels(
        report: SwiftMetadataReport,
        modelTypes: [SwiftTypeMetadataRecord]
    ) -> String {
        var lines: [String] = [
            commonImports(for: report),
            "",
            "/// Placeholder for compiler-erased or symbolic generic Swift field types.",
            "public struct OpaqueRecoveredValue: Hashable, @unchecked Sendable {",
            "    public init() {}",
            "}",
            ""
        ]
        let knownTypes = Dictionary(report.types.map { ($0.fullName, $0) }, uniquingKeysWith: { first, _ in first })
        let observableNames = Set(report.types.filter { $0.conformances.contains("Combine.ObservableObject") }.map(\.name))
        var emittedNames = Set<String>()
        for typeRecord in modelTypes {
            let safeName = uniqueSafeTypeName(typeRecord.name, used: &emittedNames)
            let isObservable = typeRecord.conformances.contains("Combine.ObservableObject")
            let isActor = typeRecord.conformances.contains("Swift.Actor")
                || typeRecord.conformances.contains("_Concurrency.Actor")
                || typeRecord.fields.contains(where: { $0.name == "$defaultActor" || $0.rawMangledType == "BD" })
            let isObjC = !isActor && (report.objcBridgedClasses.contains(typeRecord.name)
                || report.objcBridgedClasses.contains(typeRecord.fullName)
                || !typeRecord.objcSelectors.isEmpty)

            var protocols: [String] = []
            if isObjC && typeRecord.kind == "class" { protocols.append("NSObject") }
            if isObservable { protocols.append("ObservableObject") }
            if typeRecord.conformances.contains("Swift.Codable") { protocols.append("Codable") }
            let inheritance = protocols.isEmpty ? "" : ": \(protocols.joined(separator: ", "))"
            let genericSuffix = typeRecord.isGeneric ? "<T0>" : ""
            if isObjC && typeRecord.kind == "class" { lines.append("@objcMembers") }
            let keyword: String
            if isActor {
                keyword = "actor"
            } else if typeRecord.kind == "class" {
                keyword = "final class"
            } else {
                keyword = typeRecord.kind
            }
            lines.append("/// Observed \(keyword) `\(typeRecord.fullName)` (conformances: \(typeRecord.conformances.joined(separator: ", ")))")
            lines.append("\(keyword) \(safeName)\(genericSuffix)\(inheritance) {")
            emitFields(
                typeRecord.fields,
                isObservable: isObservable,
                isClassOrActor: typeRecord.kind == "class" || isActor,
                isEnum: typeRecord.kind == "enum",
                hasMethods: !typeRecord.methods.isEmpty,
                knownTypes: knownTypes,
                observableNames: observableNames,
                into: &lines
            )
            if isActor || typeRecord.kind == "class" {
                lines.append(isObjC ? "    override init() { super.init() }" : "    init() {}")
            }
            for method in typeRecord.methods.prefix(24) {
                lines.append("    // Observed symbol: \(method)")
            }
            lines.append("}")
            lines.append("")
        }
        return lines.joined(separator: "\n")
    }

    private static func renderRecoveredViews(
        report: SwiftMetadataReport,
        viewTypes: [SwiftTypeMetadataRecord],
        shapeTypes: [SwiftTypeMetadataRecord]
    ) -> String {
        let knownTypes = Dictionary(report.types.map { ($0.fullName, $0) }, uniquingKeysWith: { first, _ in first })
        let observableNames = Set(report.types.filter { $0.conformances.contains("Combine.ObservableObject") }.map(\.name))
        var lines: [String] = [commonImports(for: report), ""]
        var emittedNames = Set<String>()
        for shape in shapeTypes {
            let safeName = uniqueSafeTypeName(shape.name, used: &emittedNames)
            let genericSuffix = shape.isGeneric ? "<Content: Shape>" : ""
            lines.append("/// Observed SwiftUI.Shape `\(shape.fullName)`")
            lines.append("struct \(safeName)\(genericSuffix): Shape {")
            emitFields(
                shape.fields,
                isObservable: false,
                isClassOrActor: false,
                isEnum: false,
                hasMethods: !shape.methods.isEmpty,
                knownTypes: knownTypes,
                observableNames: observableNames,
                into: &lines
            )
            lines.append("    func path(in rect: CGRect) -> Path {")
            lines.append("        Path() // Derived stub: compiler erased Shape.path(in:); see DecompiledCReference/")
            lines.append("    }")
            lines.append("}")
            lines.append("")
        }
        for view in viewTypes {
            let safeName = uniqueSafeTypeName(view.name, used: &emittedNames)
            let genericSuffix = view.isGeneric ? "<Content: View>" : ""
            lines.append("/// Observed SwiftUI.View `\(view.fullName)`")
            lines.append("struct \(safeName)\(genericSuffix): View {")
            emitFields(
                view.fields,
                isObservable: false,
                isClassOrActor: false,
                isEnum: false,
                hasMethods: !view.methods.isEmpty,
                knownTypes: knownTypes,
                observableNames: observableNames,
                into: &lines
            )
            lines.append("    var body: some View {")
            lines.append("        EmptyView() // Derived stub: compiler erased ViewBuilder tree; see DecompiledCReference/")
            lines.append("    }")
            lines.append("}")
            lines.append("")
        }
        return lines.joined(separator: "\n")
    }

    private static func emitFields(
        _ fields: [SwiftFieldMetadata],
        isObservable: Bool,
        isClassOrActor: Bool,
        isEnum: Bool,
        hasMethods: Bool,
        knownTypes: [String: SwiftTypeMetadataRecord],
        observableNames: Set<String>,
        into lines: inout [String]
    ) {
        if isEnum {
            if fields.isEmpty {
                lines.append(hasMethods ? "    // Caseless static-namespace enum" : "    case recoveredPlaceholder")
            } else {
                for field in fields {
                    let caseName = sanitizeSwiftIdentifier(field.name, fallback: "recoveredCase")
                    lines.append("    case \(caseName) // type: \(field.demangledType)")
                }
            }
            return
        }
        var seenFields = Set<String>()
        for field in fields {
            let resolved = SwiftMetadataTypeRefSupport.analyzeField(
                field,
                knownTypes: knownTypes,
                observableTypeNames: observableNames
            )
            guard !resolved.shouldSkip else { continue }
            let propName = sanitizeSwiftIdentifier(resolved.propertyName, fallback: "field")
            guard seenFields.insert(propName).inserted else { continue }
            let mappedType = resolved.swiftType
            let defaultVal = resolved.defaultExpr
            let prefix: String
            if let wrapper = resolved.wrapperKind {
                if wrapper == .published && !isObservable && !isClassOrActor {
                    prefix = field.isMutable ? "var" : "let"
                } else {
                    prefix = "\(wrapper.rawValue) var"
                }
            } else if isObservable && field.isPropertyWrapperBacking {
                prefix = "@Published var"
            } else {
                prefix = field.isMutable ? "var" : "let"
            }
            lines.append("    \(prefix) \(propName): \(mappedType) = \(defaultVal) // raw: \(field.demangledType)")
        }
    }

    private static func writeDecompiledCReferences(
        ghidraResult: GhidraResult?,
        outputDirectory: URL,
        relativeFiles: inout [String]
    ) throws -> Int {
        guard let ghidraResult, !ghidraResult.functions.isEmpty else { return 0 }
        let refDir = outputDirectory.appendingPathComponent("DecompiledCReference", isDirectory: true)
        try FileManager.default.createDirectory(at: refDir, withIntermediateDirectories: true)
        var indexEntries: [[String: String]] = []
        var written = 0
        for (idx, fn) in ghidraResult.functions.enumerated() where fn.decompilationStatus == "decompiled" && !fn.pseudocode.isEmpty {
            let fileName = String(format: "%05d-%@.c", idx, fn.imageRelativeOffset.replacingOccurrences(of: "0x", with: ""))
            let header = "// Symbol: \(fn.demangledName ?? fn.name)\n// Raw: \(fn.rawMangledName ?? fn.name)\n// Address: \(fn.entryAddress)\n\n"
            try (header + fn.pseudocode).write(to: refDir.appendingPathComponent(fileName), atomically: true, encoding: .utf8)
            relativeFiles.append("DecompiledCReference/\(fileName)")
            indexEntries.append([
                "file": fileName,
                "name": fn.demangledName ?? fn.name,
                "rawMangledName": fn.rawMangledName ?? fn.name,
                "entryAddress": fn.entryAddress
            ])
            written += 1
        }
        let indexData = try JSONSerialization.data(withJSONObject: indexEntries, options: [.prettyPrinted, .sortedKeys])
        try indexData.write(to: refDir.appendingPathComponent("index.json"), options: .atomic)
        relativeFiles.append("DecompiledCReference/index.json")
        return written
    }

    private static func renderObjCBridgeHeader(report: SwiftMetadataReport, facts: FileFacts?) -> String {
        var lines = [
            "#ifndef UNBIN_OBJC_BRIDGE_H",
            "#define UNBIN_OBJC_BRIDGE_H",
            "#import <Foundation/Foundation.h>",
            ""
        ]
        var seen = Set<String>()
        for cls in report.objcBridgedClasses.sorted() where SwiftMetadataTypeRefSupport.isSafeObjCBridgeClassName(cls) {
            let safe = sanitizeSwiftIdentifier(cls, fallback: "ObjCClass")
            guard seen.insert(safe).inserted else { continue }
            lines.append("@interface \(safe) : NSObject")
            if let methods = facts?.objectiveCMethods.filter({ $0.className == cls }) {
                for m in methods.prefix(32) {
                    lines.append("// - \(m.selector) @ \(m.preferredAddress)")
                }
            }
            lines.append("@end")
            lines.append("")
        }
        lines.append("#endif")
        return lines.joined(separator: "\n")
    }

    private static func renderBoundariesMarkdown(
        report: SwiftMetadataReport,
        manifest: SwiftReconstructionManifest
    ) -> String {
        """
        # Swift macOS Recovery Boundaries (`\(manifest.targetName)`)

        - **Binary SHA-256**: `\(manifest.binarySHA256)`
        - **Build Check Verdict**: `\(manifest.buildCheckVerdict)`

        ## Observed Facts (Mach-O / __swift5_* / LC_SYMTAB)
        \(manifest.observedBoundaries.map { "- \($0)" }.joined(separator: "\n"))

        ## Derived Artifacts (Batched Demangling & Candidate Skeleton)
        \(manifest.derivedBoundaries.map { "- \($0)" }.joined(separator: "\n"))

        ## Compiler-Erased / Unrecovered Boundaries
        \(manifest.compilerErasedBoundaries.map { "- \($0)" }.joined(separator: "\n"))

        ## Summary Counts
        - Swift nominal types: \(report.types.count)
        - SwiftUI Views: \(manifest.swiftUIViewsRecovered)
        - Combine ObservableObjects: \(manifest.observableObjectsRecovered)
        - @objc bridged classes: \(manifest.objcBridgedClassesCount)
        - Ghidra C reference files: \(manifest.decompiledReferenceCount)
        """
    }

    private static func commonImports(for report: SwiftMetadataReport) -> String {
        var imports = ["import Foundation"]
        if report.linkedFrameworks.contains("SwiftUI") || report.conformances.contains(where: { $0.protocolName.hasPrefix("SwiftUI.") }) {
            imports.append("import SwiftUI")
        }
        if report.linkedFrameworks.contains("Combine") || report.conformances.contains(where: { $0.protocolName.hasPrefix("Combine.") }) {
            imports.append("import Combine")
        }
        if report.linkedFrameworks.contains("AppKit") { imports.append("import AppKit") }
        return imports.joined(separator: "\n")
    }

    private static func mapRecoveredSwiftType(_ raw: String) -> String {
        SwiftMetadataTypeRefSupport.mapDemangledSwiftType(raw, knownTypes: [:])
    }

    private static func defaultValueExpression(for swiftType: String) -> String {
        SwiftMetadataTypeRefSupport.defaultValueExpression(for: swiftType, knownTypes: [:])
    }

    private static func uniqueSafeTypeName(_ raw: String, used: inout Set<String>) -> String {
        var base = sanitizeSwiftIdentifier(raw, fallback: "RecoveredType")
        var candidate = base
        var idx = 2
        while !used.insert(candidate).inserted {
            candidate = "\(base)_\(idx)"
            idx += 1
        }
        base = candidate
        return base
    }

    private static func sanitizeSwiftIdentifier(_ raw: String, fallback: String) -> String {
        let cleaned = String(raw.unicodeScalars.map { scalar -> Character in
            let ok = (scalar >= "A" && scalar <= "Z")
                || (scalar >= "a" && scalar <= "z")
                || (scalar >= "0" && scalar <= "9")
                || scalar == "_"
            return ok ? Character(scalar) : "_"
        })
        guard !cleaned.isEmpty else { return fallback }
        if cleaned.first?.isNumber == true { return "_\(cleaned)" }
        let reserved: Set<String> = ["class", "struct", "enum", "protocol", "func", "var", "let", "import", "return", "Self", "self", "Type"]
        return reserved.contains(cleaned) ? "\(cleaned)_" : cleaned
    }
}
