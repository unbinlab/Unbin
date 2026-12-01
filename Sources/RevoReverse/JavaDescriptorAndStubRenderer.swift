import Foundation

// MARK: - JVM Descriptor Parser, Typed Java Stub Renderer & Packager Delegate (Packet M8b-3)

struct JavaMethodSignatureComponents: Equatable, Sendable {
    var parameterTypes: [String]
    var returnType: String
    var returnDescriptor: String
}

enum JavaDescriptorAndStubRenderer {
    static let jdkLicense = "GPL-2.0-with-classpath-exception (JDK)"

    private static let javaKeywords: Set<String> = [
        "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char",
        "class", "const", "continue", "default", "do", "double", "else", "enum",
        "extends", "final", "finally", "float", "for", "goto", "if", "implements",
        "import", "instanceof", "int", "interface", "long", "native", "new", "package",
        "private", "protected", "public", "return", "short", "static", "strictfp",
        "super", "switch", "synchronized", "this", "throw", "throws", "transient",
        "try", "void", "volatile", "while", "true", "false", "null", "var", "record",
        "sealed", "permits", "yield"
    ]

    // MARK: - JVM Descriptor Parsing

    static func parseFieldDescriptor(
        _ descriptor: String,
        knownClasses: Set<String> = []
    ) -> String {
        var idx = descriptor.startIndex
        return parseType(from: descriptor, index: &idx, knownClasses: knownClasses) ?? "Object"
    }

    static func parseMethodDescriptor(
        _ descriptor: String,
        knownClasses: Set<String> = []
    ) -> JavaMethodSignatureComponents {
        guard descriptor.first == "(" else {
            return JavaMethodSignatureComponents(parameterTypes: [], returnType: "void", returnDescriptor: "V")
        }
        var idx = descriptor.index(after: descriptor.startIndex)
        var params: [String] = []
        while idx < descriptor.endIndex, descriptor[idx] != ")" {
            if let paramType = parseType(from: descriptor, index: &idx, knownClasses: knownClasses) {
                params.append(paramType)
            } else {
                break
            }
        }
        if idx < descriptor.endIndex, descriptor[idx] == ")" {
            idx = descriptor.index(after: idx)
        }
        let returnDesc = idx < descriptor.endIndex ? String(descriptor[idx...]) : "V"
        var retIdx = returnDesc.startIndex
        let returnType = parseType(from: returnDesc, index: &retIdx, knownClasses: knownClasses) ?? "void"
        return JavaMethodSignatureComponents(
            parameterTypes: params,
            returnType: returnType,
            returnDescriptor: returnDesc
        )
    }

    static func defaultReturnStatement(forReturnDescriptor returnDesc: String) -> String? {
        guard let first = returnDesc.first else { return nil }
        switch first {
        case "V": return nil
        case "Z": return "return false;"
        case "J": return "return 0L;"
        case "F": return "return 0.0f;"
        case "D": return "return 0.0;"
        case "B", "S", "C", "I": return "return 0;"
        case "[", "L": return "return null;"
        default: return "return null;"
        }
    }

    static func defaultValueLiteral(forFieldDescriptor fieldDesc: String) -> String {
        guard let first = fieldDesc.first else { return "null" }
        switch first {
        case "Z": return "false"
        case "J": return "0L"
        case "F": return "0.0f"
        case "D": return "0.0"
        case "C": return "'\\0'"
        case "B", "S", "I": return "0"
        default: return "null"
        }
    }

    static func sanitizeIdentifier(_ raw: String, fallback: String = "member") -> String {
        let filtered = raw.unicodeScalars.map { scalar -> Character in
            let isAllowed = CharacterSet.alphanumerics.contains(scalar) || scalar == "_" || scalar == "$"
            return isAllowed ? Character(scalar) : "_"
        }
        var ident = String(filtered)
        if ident.isEmpty { ident = fallback }
        if let first = ident.first, first.isNumber {
            ident = "_\(ident)"
        }
        if javaKeywords.contains(ident) {
            ident += "_"
        }
        return ident
    }

    // MARK: - Candidate Export & Packaging

    static func exportJavaCandidate(
        from targetURL: URL,
        to outputDir: URL,
        allowExternalTools: Bool = false,
        runIsolatedCompileCheck: Bool = false
    ) throws -> JavaCandidateExportReport {
        let isStandaloneClass = targetURL.pathExtension.lowercased() == "class"
            || JavaJARAnalyzer.isValidJavaClassHeader(at: targetURL)
        let report = isStandaloneClass
            ? try JavaJARAnalyzer.inspectClassFile(at: targetURL, allowExternalTools: allowExternalTools)
            : try JavaJARAnalyzer.inspectJAR(at: targetURL, allowExternalTools: allowExternalTools)

        let fm = FileManager.default
        let srcDir = outputDir.appendingPathComponent("src", isDirectory: true)
        try fm.createDirectory(at: srcDir, withIntermediateDirectories: true)

        let knownClasses = Set(report.classes.map(\.className))
        let superclassConstructors = buildConstructorMap(classes: report.classes)

        var exportedFiles: [String] = []
        var seenRelativePaths = Set<String>()
        var usedJavap = false

        for cls in report.classes {
            guard !cls.accessFlags.contains("synthetic") else { continue }
            let parts = cls.className.split(separator: ".").map(String.init)
            let baseName = sanitizeIdentifier(parts.last ?? "RecoveredClass", fallback: "RecoveredClass")
            let packageParts = parts.dropLast().map { sanitizeIdentifier($0, fallback: "pkg") }
            let pkgDir = packageParts.reduce(srcDir) { $0.appendingPathComponent($1, isDirectory: true) }
            try fm.createDirectory(at: pkgDir, withIntermediateDirectories: true)
            let pkgRelPrefix = packageParts.isEmpty ? "" : packageParts.joined(separator: "/") + "/"
            var simpleName = baseName
            var suffix = 2
            while !seenRelativePaths.insert("\(pkgRelPrefix)\(simpleName).java".lowercased()).inserted {
                simpleName = "\(baseName)_\(suffix)"
                suffix += 1
            }
            let javaFile = pkgDir.appendingPathComponent("\(simpleName).java")

            var classUsedJavap = false
            let source = renderClassSource(
                cls: cls,
                simpleName: simpleName,
                packageParts: packageParts,
                report: report,
                targetURL: targetURL,
                knownClasses: knownClasses,
                superclassConstructors: superclassConstructors,
                allowExternalTools: allowExternalTools,
                javapUsed: &classUsedJavap
            )
            if classUsedJavap { usedJavap = true }
            try source.write(to: javaFile, atomically: true, encoding: .utf8)
            exportedFiles.append(javaFile.path)
        }

        let readme = """
        # Unbin Java Candidate Export

        - Target: `\(report.targetName)`
        - Format: `\(report.format)`
        - SHA-256: `\(report.sha256)`
        - Classes exported: \(exportedFiles.count)
        - Read-only `javap -p -c` disassembly included: \(usedJavap)
        - External JDK tools license: `\(jdkLicense)`
        - Execution policy: Target bytecode is **never** executed.
        """
        try readme.write(to: outputDir.appendingPathComponent("README.md"), atomically: true, encoding: .utf8)

        var compileAttempted = false
        var compilePassed = false
        var compileDiagnostics: String? = nil

        if runIsolatedCompileCheck, allowExternalTools, !exportedFiles.isEmpty {
            let javacPath = resolveJDKTool(named: "javac")
            if let javacPath {
                compileAttempted = true
                let buildOut = fm.temporaryDirectory
                    .appendingPathComponent("unbin-javac-\(UUID().uuidString)", isDirectory: true)
                try fm.createDirectory(at: buildOut, withIntermediateDirectories: true)
                defer { try? fm.removeItem(at: buildOut) }
                let res = try ProcessRunner.run(javacPath, ["-d", buildOut.path] + exportedFiles, timeout: 30)
                compilePassed = (res.status == 0)
                if !compilePassed {
                    compileDiagnostics = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                }
            } else {
                compileDiagnostics = "javac not installed on host"
            }
        }

        return JavaCandidateExportReport(
            targetName: report.targetName,
            outputDirectory: outputDir.path,
            exportedJavaFiles: exportedFiles.sorted(),
            javapDisassemblyIncluded: usedJavap,
            compileCheckAttempted: compileAttempted,
            compileCheckPassed: compilePassed,
            compileCheckDiagnostics: compileDiagnostics,
            supportBoundaries: report.supportBoundaries
        )
    }

    static func stageDelivery(
        id: UnifiedTargetIdentification,
        targetURL: URL,
        contentRoot: URL,
        targetSHA256: String,
        targetBytes: Int64,
        allowExternalTools: Bool
    ) throws -> SourceDeliveryManifest {
        let host = HostPlatformInfo.current
        let exportReport = try exportJavaCandidate(
            from: targetURL,
            to: contentRoot,
            allowExternalTools: allowExternalTools,
            runIsolatedCompileCheck: allowExternalTools
        )
        let basePath = contentRoot.standardizedFileURL.path
        let relativeJavaFiles = exportReport.exportedJavaFiles.map { fullPath -> String in
            let std = URL(fileURLWithPath: fullPath).standardizedFileURL.path
            if std.hasPrefix(basePath + "/") {
                return String(std.dropFirst(basePath.count + 1))
            }
            return URL(fileURLWithPath: fullPath).lastPathComponent
        }
        let status: SourceDeliveryStatus = relativeJavaFiles.isEmpty
            ? .staticInvestigationOnly
            : .partialRecovery

        let acceptedLicenses: Set<String> = allowExternalTools ? [jdkLicense] : []
        let inventory = JVMAndroidToolingAdapter.probeInventory(
            allowExternalTools: allowExternalTools,
            acceptedLicenses: acceptedLicenses
        )
        let missingDeps = JVMAndroidToolingAdapter.missingDependencies(from: inventory)
        var unresolved = missingDeps
        unresolved.append("bytecode_method_bodies_require_licensed_decompiler_jadx_or_vineflower")

        var detectedToolchains: [String] = []
        if exportReport.javapDisassemblyIncluded {
            detectedToolchains.append("javap -p -c (read-only; license: \(jdkLicense))")
        }
        if exportReport.compileCheckAttempted {
            detectedToolchains.append("javac (non-executing; license: \(jdkLicense))")
        }

        let notes: [String]
        if allowExternalTools {
            notes = [
                "Exported typed Java field/constructor/method stubs from pure-Swift JVM bytecode metadata.",
                "External JDK tools invoked with explicit non-executing policy under \(jdkLicense): javap=\(exportReport.javapDisassemblyIncluded), javac_attempted=\(exportReport.compileCheckAttempted), javac_passed=\(exportReport.compileCheckPassed)."
            ]
        } else {
            notes = [
                "Exported typed Java field/constructor/method stubs from pure-Swift JVM bytecode metadata.",
                "External JDK tools (javap/javac, license: \(jdkLicense)) were not invoked because allowExternalTools=false."
            ]
        }

        let verdict: String
        if exportReport.compileCheckPassed {
            verdict = "javac_typed_stubs_compiled"
        } else if exportReport.compileCheckAttempted {
            verdict = "javac_failed"
        } else {
            verdict = "not_run"
        }

        return SourceDeliveryManifest(
            schemaVersion: MultiLanguageSourceZipPackager.schemaVersion,
            generatedAtISO8601: ISO8601DateFormatter().string(from: Date()),
            targetName: targetURL.lastPathComponent,
            targetFormat: id.format.rawValue,
            targetArchitectures: ["jvm_bytecode"],
            primaryLanguage: "Java",
            deliveryStatus: status,
            scope: SourceDeliveryScope(
                sourceFileCount: relativeJavaFiles.count,
                resourceFileCount: 0,
                opaqueAssetCount: 0,
                sourceFiles: relativeJavaFiles,
                resourceFiles: [],
                opaqueAssets: []
            ),
            buildEnvironment: SourceDeliveryBuildEnvironment(
                hostOS: host.os,
                hostArch: host.architecture.rawValue,
                detectedToolchains: detectedToolchains,
                missingDependencies: missingDeps,
                buildCheckVerdict: verdict
            ),
            recoveryBreakdown: SourceDeliveryRecoveryBreakdown(
                recoveredItemCount: relativeJavaFiles.count,
                skippedItemCount: 0,
                skipReasons: [:],
                isEncryptedTarget: false,
                notes: notes
            ),
            evidenceSummary: SourceDeliveryEvidenceSummary(
                targetSHA256: targetSHA256,
                targetBytes: targetBytes,
                backendID: JavaJARAnalyzer.backendID,
                observedFactsCount: relativeJavaFiles.count,
                derivedArtifactsCount: relativeJavaFiles.count,
                verifiedClaimsCount: exportReport.compileCheckPassed ? 1 : 0,
                unresolvedItemsCount: unresolved.count
            ),
            unresolvedDependencies: unresolved,
            boundedBehavioralVerification: .notRunUnauthorized,
            boundedBehavioralNote: "Target JVM bytecode is never executed; only isolated javac syntax/type compilation and read-only javap disassembly are permitted.",
            originalBinaryIncluded: false,
            files: []
        )
    }

    // MARK: - Private Rendering & Helpers

    private static func parseType(
        from descriptor: String,
        index: inout String.Index,
        knownClasses: Set<String>
    ) -> String? {
        guard index < descriptor.endIndex else { return nil }
        let ch = descriptor[index]
        index = descriptor.index(after: index)
        switch ch {
        case "B": return "byte"
        case "C": return "char"
        case "D": return "double"
        case "F": return "float"
        case "I": return "int"
        case "J": return "long"
        case "S": return "short"
        case "Z": return "boolean"
        case "V": return "void"
        case "[":
            guard let elem = parseType(from: descriptor, index: &index, knownClasses: knownClasses) else {
                return "Object[]"
            }
            return "\(elem)[]"
        case "L":
            guard let semi = descriptor[index...].firstIndex(of: ";") else { return "Object" }
            let rawInternal = String(descriptor[index..<semi])
            index = descriptor.index(after: semi)
            return formatObjectType(rawInternal, knownClasses: knownClasses)
        default:
            return nil
        }
    }

    private static func formatObjectType(_ rawInternal: String, knownClasses: Set<String>) -> String {
        let dotted = rawInternal.replacingOccurrences(of: "/", with: ".")
        if dotted.hasPrefix("java.lang.") {
            let remainder = String(dotted.dropFirst("java.lang.".count))
            if !remainder.contains("."), !remainder.contains("$") {
                return remainder
            }
        }
        if knownClasses.isEmpty || isResolvableJavaType(dotted, knownClasses: knownClasses) {
            return dotted.replacingOccurrences(of: "$", with: ".")
        }
        return "Object"
    }

    private static func isResolvableJavaType(_ dotted: String, knownClasses: Set<String>) -> Bool {
        if dotted.hasPrefix("java.") || dotted.hasPrefix("javax.") {
            return true
        }
        return knownClasses.contains(dotted)
    }

    private static func renderClassSource(
        cls: JavaClassSummary,
        simpleName: String,
        packageParts: [String],
        report: JavaJARReport,
        targetURL: URL,
        knownClasses: Set<String>,
        superclassConstructors: [String: [[String]]],
        allowExternalTools: Bool,
        javapUsed: inout Bool
    ) -> String {
        var lines: [String] = []
        lines.append("// Recovered typed candidate from \(report.targetName) (SHA-256: \(report.sha256.prefix(16)))")
        lines.append("// Target Java release: \(cls.javaRelease); read-only static recovery — not executed.")
        if !packageParts.isEmpty {
            lines.append("package \(packageParts.joined(separator: "."));")
            lines.append("")
        }

        let isInterface = cls.accessFlags.contains("interface")
        let isEnum = cls.accessFlags.contains("enum")
        let isAnnotation = cls.accessFlags.contains("annotation")
        let kind: String
        if isAnnotation {
            kind = "@interface"
        } else if isInterface {
            kind = "interface"
        } else if isEnum {
            kind = "enum"
        } else {
            kind = "class"
        }

        var headerTokens: [String] = []
        if cls.accessFlags.contains("public") { headerTokens.append("public") }
        if !isInterface && !isEnum {
            if cls.accessFlags.contains("abstract") { headerTokens.append("abstract") }
            if cls.accessFlags.contains("final") { headerTokens.append("final") }
        }
        headerTokens.append(kind)
        headerTokens.append(simpleName)

        if !isInterface && !isEnum,
           let superName = cls.superClassName,
           superName != "java.lang.Object",
           isResolvableJavaType(superName, knownClasses: knownClasses) {
            headerTokens.append("extends \(superName.replacingOccurrences(of: "$", with: "."))")
        }

        let resolvableInterfaces = cls.interfaces
            .filter { $0 != "java.lang.annotation.Annotation" && isResolvableJavaType($0, knownClasses: knownClasses) }
            .map { $0.replacingOccurrences(of: "$", with: ".") }
        if !resolvableInterfaces.isEmpty && !isAnnotation {
            let clause = isInterface ? "extends" : "implements"
            headerTokens.append("\(clause) \(resolvableInterfaces.joined(separator: ", "))")
        }

        lines.append("\(headerTokens.joined(separator: " ")) {")
        if isEnum {
            lines.append("    ;")
        }

        let omittedInterfaces = cls.interfaces.filter { !isResolvableJavaType($0, knownClasses: knownClasses) }
        for iface in omittedInterfaces {
            lines.append("    // Omitted external interface: \(iface)")
        }

        renderFields(cls.fields, isInterface: isInterface, knownClasses: knownClasses, into: &lines)
        renderMethods(
            cls: cls,
            simpleName: simpleName,
            isInterface: isInterface,
            isEnum: isEnum,
            isAnnotation: isAnnotation,
            knownClasses: knownClasses,
            superclassConstructors: superclassConstructors,
            into: &lines
        )

        if allowExternalTools,
           let disasm = try? JVMAndroidToolingAdapter.disassembleClassWithJavap(
               jarOrClassURL: targetURL,
               className: cls.className,
               allowExternalTools: true
           ) {
            javapUsed = true
            lines.append("    /*")
            lines.append("     * Read-only javap -p -c bytecode disassembly (license: \(jdkLicense)):")
            for dLine in disasm.split(whereSeparator: \.isNewline).prefix(160) {
                lines.append("     * \(dLine.replacingOccurrences(of: "*/", with: "* /"))")
            }
            lines.append("     */")
        } else if !allowExternalTools {
            lines.append("    // javap disassembly omitted (allowExternalTools=false; license: \(jdkLicense)).")
        }

        lines.append("}")
        lines.append("")
        return lines.joined(separator: "\n")
    }

    private static func renderFields(
        _ fields: [JavaClassFieldSummary],
        isInterface: Bool,
        knownClasses: Set<String>,
        into lines: inout [String]
    ) {
        var seenFields = Set<String>()
        for field in fields {
            guard !field.accessFlags.contains("synthetic"),
                  !field.name.hasPrefix("$"),
                  !field.name.hasPrefix("this$") else { continue }
            let fieldName = sanitizeIdentifier(field.name, fallback: "field")
            guard seenFields.insert(fieldName).inserted else { continue }
            let fieldType = parseFieldDescriptor(field.descriptor, knownClasses: knownClasses)
            var mods = orderedMemberModifiers(field.accessFlags, isConstructor: false, isInterface: isInterface, isEnum: false)
            if isInterface {
                mods = ["public", "static", "final"]
            }
            let prefix = mods.isEmpty ? "" : mods.joined(separator: " ") + " "
            let initVal = defaultValueLiteral(forFieldDescriptor: field.descriptor)
            lines.append("    \(prefix)\(fieldType) \(fieldName) = \(initVal);")
        }
    }

    private static func renderMethods(
        cls: JavaClassSummary,
        simpleName: String,
        isInterface: Bool,
        isEnum: Bool,
        isAnnotation: Bool,
        knownClasses: Set<String>,
        superclassConstructors: [String: [[String]]],
        into lines: inout [String]
    ) {
        var seenSignatures = Set<String>()
        for method in cls.methods {
            if method.name == "<clinit>" {
                lines.append("    // static initializer <clinit>()V omitted")
                continue
            }
            if method.accessFlags.contains("synthetic")
                || method.name.hasPrefix("lambda$")
                || method.name.hasPrefix("access$") {
                continue
            }
            let sig = parseMethodDescriptor(method.descriptor, knownClasses: knownClasses)
            let sigKey = "\(method.name)(\(sig.parameterTypes.joined(separator: ",")))"
            guard seenSignatures.insert(sigKey).inserted else { continue }

            let params = sig.parameterTypes.enumerated().map { idx, t in "\(t) arg\(idx)" }.joined(separator: ", ")

            if method.name == "<init>" {
                guard !isInterface && !isAnnotation else { continue }
                let mods = orderedMemberModifiers(method.accessFlags, isConstructor: true, isInterface: false, isEnum: isEnum)
                let prefix = mods.isEmpty ? "" : mods.joined(separator: " ") + " "
                if let superCall = superCallStatement(for: cls, superclassConstructors: superclassConstructors) {
                    lines.append("    \(prefix)\(simpleName)(\(params)) {")
                    lines.append("        \(superCall)")
                    lines.append("    }")
                } else {
                    lines.append("    \(prefix)\(simpleName)(\(params)) {}")
                }
                continue
            }

            let methodName = sanitizeIdentifier(method.name, fallback: "method")
            if isAnnotation {
                lines.append("    \(sig.returnType) \(methodName)();")
                continue
            }
            if isInterface {
                if method.accessFlags.contains("static") {
                    let body = defaultReturnStatement(forReturnDescriptor: sig.returnDescriptor)
                    lines.append("    public static \(sig.returnType) \(methodName)(\(params)) { \(body ?? "") }")
                } else if method.accessFlags.contains("abstract") {
                    lines.append("    public \(sig.returnType) \(methodName)(\(params));")
                } else {
                    let body = defaultReturnStatement(forReturnDescriptor: sig.returnDescriptor)
                    lines.append("    default \(sig.returnType) \(methodName)(\(params)) { \(body ?? "") }")
                }
                continue
            }

            let mods = orderedMemberModifiers(method.accessFlags, isConstructor: false, isInterface: false, isEnum: isEnum)
            let prefix = mods.isEmpty ? "" : mods.joined(separator: " ") + " "
            if method.accessFlags.contains("abstract") || method.accessFlags.contains("native") {
                lines.append("    \(prefix)\(sig.returnType) \(methodName)(\(params));")
            } else if let retStmt = defaultReturnStatement(forReturnDescriptor: sig.returnDescriptor) {
                lines.append("    \(prefix)\(sig.returnType) \(methodName)(\(params)) { \(retStmt) }")
            } else {
                lines.append("    \(prefix)\(sig.returnType) \(methodName)(\(params)) {}")
            }
        }
    }

    private static func orderedMemberModifiers(
        _ flags: [String],
        isConstructor: Bool,
        isInterface: Bool,
        isEnum: Bool
    ) -> [String] {
        var out: [String] = []
        if isEnum && isConstructor {
            if flags.contains("private") { out.append("private") }
            return out
        }
        for vis in ["public", "protected", "private"] where flags.contains(vis) {
            out.append(vis)
            break
        }
        if !isConstructor {
            if flags.contains("abstract") && !isInterface { out.append("abstract") }
            if flags.contains("static") { out.append("static") }
            if flags.contains("final") && !isInterface { out.append("final") }
            if flags.contains("native") && !isInterface { out.append("native") }
        }
        return out
    }

    private static func buildConstructorMap(classes: [JavaClassSummary]) -> [String: [[String]]] {
        var map: [String: [[String]]] = [:]
        for cls in classes {
            let ctors = cls.methods
                .filter { $0.name == "<init>" && !$0.accessFlags.contains("private") }
                .map { parseMethodDescriptor($0.descriptor).parameterTypes }
            map[cls.className] = ctors
        }
        return map
    }

    private static func superCallStatement(
        for cls: JavaClassSummary,
        superclassConstructors: [String: [[String]]]
    ) -> String? {
        guard let superName = cls.superClassName,
              let ctors = superclassConstructors[superName],
              !ctors.isEmpty else {
            return nil
        }
        if ctors.contains(where: { $0.isEmpty }) {
            return nil
        }
        let chosen = ctors[0]
        let args = chosen.map { typeName -> String in
            switch typeName {
            case "boolean": return "false"
            case "long": return "0L"
            case "float": return "0.0f"
            case "double": return "0.0"
            case "char": return "'\\0'"
            case "byte", "short", "int": return "0"
            default: return "(\(typeName)) null"
            }
        }
        return "super(\(args.joined(separator: ", ")));"
    }

    private static func resolveJDKTool(named name: String) -> String? {
        let candidates = ["/usr/bin/\(name)", "/opt/homebrew/bin/\(name)", "/usr/local/bin/\(name)"]
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }
}
