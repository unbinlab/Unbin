import Foundation

// MARK: - Clean-Environment & Missing-Dependency Diagnostics (M11 §G04 / §I01 / §8.1)

struct EnvironmentToolDiagnostic: Codable, Equatable, Sendable {
    var toolID: String
    var displayName: String
    var requiredFor: String
    var requiredByDefault: Bool
    var available: Bool
    var resolvedPath: String?
    var overrideEnvVar: String?
    var remediation: String
    var license: String

    enum CodingKeys: String, CodingKey {
        case toolID = "tool_id"
        case displayName = "display_name"
        case requiredFor = "required_for"
        case requiredByDefault = "required_by_default"
        case available
        case resolvedPath = "resolved_path"
        case overrideEnvVar = "override_env_var"
        case remediation
        case license
    }
}

struct EnvironmentDiagnosticReport: Codable, Equatable, Sendable {
    static let currentSchema = "unbin.environment-diagnostics.v1"

    var schemaVersion: String
    var checkedAt: String
    var hostOS: String
    var hostArch: String
    var homeDir: String
    var appSupportDir: String
    var coreReady: Bool
    var decompileReady: Bool
    var z3Ready: Bool
    var missingRequired: [String]
    var missingOptional: [String]
    var tools: [EnvironmentToolDiagnostic]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case checkedAt = "checked_at"
        case hostOS = "host_os"
        case hostArch = "host_arch"
        case homeDir = "home_dir"
        case appSupportDir = "app_support_dir"
        case coreReady = "core_ready"
        case decompileReady = "decompile_ready"
        case z3Ready = "z3_ready"
        case missingRequired = "missing_required"
        case missingOptional = "missing_optional"
        case tools
    }
}

enum EnvironmentDiagnostics {
    static func inspect(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> EnvironmentDiagnosticReport {
        let fm = FileManager.default
        let homeDir = environment["HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
            ?? NSHomeDirectory()
        let appSupportDir = environment["UNBIN_APP_SUPPORT_DIR"]?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
            ?? URL(fileURLWithPath: homeDir, isDirectory: true)
                .appendingPathComponent("Library/Application Support/unbin", isDirectory: true).path

        let ghidraDiag = checkGhidra(environment: environment, fm: fm)
        let javaDiag = checkOpenJDK(environment: environment, fm: fm)
        let z3Diag = checkExecutable(
            toolID: "z3",
            displayName: "Z3 Theorem Prover",
            requiredFor: "Deep-mode bounded QF_BV branch constraint solving",
            requiredByDefault: false,
            overrideEnvVar: "REVO_Z3_PATH",
            defaultPaths: ["/opt/homebrew/bin/z3", "/usr/local/bin/z3"],
            remediation: "brew install z3 (or set REVO_Z3_PATH)",
            license: "MIT",
            environment: environment,
            fm: fm
        )
        let clangDiag = checkExecutable(
            toolID: "clang",
            displayName: "Apple Clang (Xcode CLT)",
            requiredFor: "Clean-room C candidate compilation & recover-build",
            requiredByDefault: true,
            overrideEnvVar: nil,
            defaultPaths: ["/usr/bin/clang"],
            remediation: "xcode-select --install",
            license: "Apple Toolchain Terms",
            environment: environment,
            fm: fm
        )
        let xcrunDiag = checkExecutable(
            toolID: "xcrun",
            displayName: "xcrun (Xcode CLT)",
            requiredFor: "Mach-O SDK & swift-demangle invocation",
            requiredByDefault: true,
            overrideEnvVar: nil,
            defaultPaths: ["/usr/bin/xcrun"],
            remediation: "xcode-select --install",
            license: "Apple Toolchain Terms",
            environment: environment,
            fm: fm
        )
        let cmakeDiag = checkExecutable(
            toolID: "cmake",
            displayName: "CMake",
            requiredFor: "Optional CMake build validation for recovered C projects",
            requiredByDefault: false,
            overrideEnvVar: nil,
            defaultPaths: ["/opt/homebrew/bin/cmake", "/usr/local/bin/cmake", "/usr/bin/cmake"],
            remediation: "brew install cmake",
            license: "BSD-3-Clause",
            environment: environment,
            fm: fm
        )
        let codesignDiag = checkExecutable(
            toolID: "codesign",
            displayName: "Apple codesign",
            requiredFor: "Mach-O/.app signature inspection & Ad Hoc verification",
            requiredByDefault: true,
            overrideEnvVar: nil,
            defaultPaths: ["/usr/bin/codesign"],
            remediation: "macOS system tool (/usr/bin/codesign); verify Xcode CLT",
            license: "Apple Platform Terms",
            environment: environment,
            fm: fm
        )
        let jadxDiag = checkExecutable(
            toolID: "jadx",
            displayName: "JADX (optional)",
            requiredFor: "Optional Android APK/DEX Java source decompilation",
            requiredByDefault: false,
            overrideEnvVar: nil,
            defaultPaths: ["/opt/homebrew/bin/jadx", "/usr/local/bin/jadx", "/usr/bin/jadx"],
            remediation: "Optional: brew install jadx (pure-Swift APK/DEX static parser remains available without it)",
            license: "Apache-2.0",
            environment: environment,
            fm: fm
        )
        let dotnetDiag = checkExecutable(
            toolID: "dotnet",
            displayName: ".NET SDK (optional)",
            requiredFor: "Optional isolated C# candidate build verification",
            requiredByDefault: false,
            overrideEnvVar: nil,
            defaultPaths: ["/usr/local/share/dotnet/dotnet", "/opt/homebrew/bin/dotnet", "/usr/local/bin/dotnet", "/usr/bin/dotnet"],
            remediation: "Optional: brew install --cask dotnet-sdk (pure-Swift ECMA-335 parser remains available without it)",
            license: "MIT",
            environment: environment,
            fm: fm
        )
        let wabtDiag = checkExecutable(
            toolID: "wabt",
            displayName: "WABT wasm-objdump (optional)",
            requiredFor: "Optional WebAssembly disassembly cross-check",
            requiredByDefault: false,
            overrideEnvVar: nil,
            defaultPaths: ["/opt/homebrew/bin/wasm-objdump", "/usr/local/bin/wasm-objdump", "/usr/bin/wasm-objdump"],
            remediation: "Optional: brew install wabt (pure-Swift Wasm section parser remains available without it)",
            license: "Apache-2.0",
            environment: environment,
            fm: fm
        )

        let tools = [
            ghidraDiag, javaDiag, z3Diag, clangDiag, xcrunDiag,
            cmakeDiag, codesignDiag, jadxDiag, dotnetDiag, wabtDiag
        ]
        let missingRequired = tools.filter { $0.requiredByDefault && !$0.available }.map(\.toolID)
        let missingOptional = tools.filter { !$0.requiredByDefault && !$0.available }.map(\.toolID)
        let host = HostPlatformInfo.current

        return EnvironmentDiagnosticReport(
            schemaVersion: EnvironmentDiagnosticReport.currentSchema,
            checkedAt: ISO8601DateFormatter().string(from: Date()),
            hostOS: host.os,
            hostArch: host.architecture.rawValue,
            homeDir: homeDir,
            appSupportDir: appSupportDir,
            coreReady: clangDiag.available && xcrunDiag.available && codesignDiag.available,
            decompileReady: ghidraDiag.available && javaDiag.available,
            z3Ready: z3Diag.available,
            missingRequired: missingRequired,
            missingOptional: missingOptional,
            tools: tools
        )
    }

    static func runCLI(args: [String]) -> Int32 {
        let strict = args.contains("--strict")
        let report = inspect()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(report) else {
            FileHandle.standardError.write(Data("{\"error\":\"Failed to encode diagnostics\"}\n".utf8))
            return 1
        }
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data("\n".utf8))
        if strict && (!report.coreReady || !report.decompileReady) {
            return 1
        }
        return 0
    }

    private static func checkGhidra(environment: [String: String], fm: FileManager) -> EnvironmentToolDiagnostic {
        let override = environment["UNBIN_GHIDRA_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        let homes: [String] = override.map { [$0] } ?? [
            "/opt/homebrew/opt/ghidra/libexec",
            "/Applications/Ghidra.app/Contents/MacOS"
        ]
        var headlessFound: String?
        for home in homes {
            for rel in ["support/analyzeHeadless", "Ghidra/support/analyzeHeadless"] {
                let candidate = URL(fileURLWithPath: home).appendingPathComponent(rel).path
                if fm.isExecutableFile(atPath: candidate) {
                    headlessFound = candidate
                    break
                }
            }
            if headlessFound != nil { break }
        }
        let scriptURL = RuntimeResourceLocator.resolve(
            bundledRelativePath: "GhidraScripts/ExportProgram.java",
            sourceRelativePath: "adapters/ghidra/ExportProgram.java"
        )
        let available = headlessFound != nil && scriptURL != nil
        let remediation: String
        if let override, headlessFound == nil {
            remediation = "UNBIN_GHIDRA_HOME=\(override) does not contain support/analyzeHeadless. Unset UNBIN_GHIDRA_HOME or install Ghidra 12.2 (brew install --cask ghidra)."
        } else if headlessFound == nil {
            remediation = "brew install --cask ghidra (or set UNBIN_GHIDRA_HOME to Ghidra libexec directory)"
        } else if scriptURL == nil {
            remediation = "Missing adapters/ghidra/ExportProgram.java in app bundle or working tree."
        } else {
            remediation = "OK"
        }

        return EnvironmentToolDiagnostic(
            toolID: "ghidra",
            displayName: "Ghidra Headless (analyzeHeadless)",
            requiredFor: "Native decompilation, call graphs, and recover-build",
            requiredByDefault: false,
            available: available,
            resolvedPath: available ? headlessFound : nil,
            overrideEnvVar: "UNBIN_GHIDRA_HOME",
            remediation: remediation,
            license: "Apache-2.0"
        )
    }

    private static func checkOpenJDK(environment: [String: String], fm: FileManager) -> EnvironmentToolDiagnostic {
        let override = environment["UNBIN_JAVA_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        let homes: [String] = override.map { [$0] } ?? [
            "/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home",
            "/Library/Java/JavaVirtualMachines/openjdk-25.jdk/Contents/Home"
        ]
        var javaFound: String?
        for home in homes {
            let candidate = URL(fileURLWithPath: home).appendingPathComponent("bin/java").path
            if fm.isExecutableFile(atPath: candidate) {
                javaFound = candidate
                break
            }
        }
        let remediation: String
        if let override, javaFound == nil {
            remediation = "UNBIN_JAVA_HOME=\(override) does not contain bin/java. Unset UNBIN_JAVA_HOME or install OpenJDK 25 (brew install openjdk@25)."
        } else if javaFound == nil {
            remediation = "brew install openjdk@25 (or set UNBIN_JAVA_HOME)"
        } else {
            remediation = "OK"
        }
        return EnvironmentToolDiagnostic(
            toolID: "openjdk",
            displayName: "OpenJDK 25",
            requiredFor: "Ghidra Headless JVM runtime",
            requiredByDefault: false,
            available: javaFound != nil,
            resolvedPath: javaFound,
            overrideEnvVar: "UNBIN_JAVA_HOME",
            remediation: remediation,
            license: "GPL-2.0-only WITH Classpath-exception-2.0"
        )
    }

    private static func checkExecutable(
        toolID: String,
        displayName: String,
        requiredFor: String,
        requiredByDefault: Bool,
        overrideEnvVar: String?,
        defaultPaths: [String],
        remediation: String,
        license: String,
        environment: [String: String],
        fm: FileManager
    ) -> EnvironmentToolDiagnostic {
        let override = overrideEnvVar.flatMap { environment[$0]?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty }
        let candidates = override.map { [$0] } ?? defaultPaths
        let found = candidates.first { fm.isExecutableFile(atPath: $0) }
        let message: String
        if let override, found == nil {
            message = "\(overrideEnvVar ?? "OVERRIDE")=\(override) is not executable. \(remediation)"
        } else if found == nil {
            message = remediation
        } else {
            message = "OK"
        }
        return EnvironmentToolDiagnostic(
            toolID: toolID,
            displayName: displayName,
            requiredFor: requiredFor,
            requiredByDefault: requiredByDefault,
            available: found != nil,
            resolvedPath: found,
            overrideEnvVar: overrideEnvVar,
            remediation: message,
            license: license
        )
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
