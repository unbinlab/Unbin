import CryptoKit
import Foundation

// MARK: - Cross-Target Native C/C++ Candidate & Isolated Cross-Build Feasibility (Task 219)

/// Language emitted for a native cross-target source candidate.
enum NativeCandidateLanguage: String, Codable, Equatable, Sendable {
    case c = "c"
    case cpp = "cpp"

    var sourceExtension: String {
        switch self {
        case .c: return "c"
        case .cpp: return "cpp"
        }
    }

    var compilerExecutable: String {
        switch self {
        case .c: return "/usr/bin/clang"
        case .cpp: return "/usr/bin/clang++"
        }
    }

    var standardFlag: String {
        switch self {
        case .c: return "-std=c11"
        case .cpp: return "-std=c++17"
        }
    }
}

/// Minimal function unit used to emit a portable cross-target C/C++ candidate project.
struct CrossTargetCandidateFunction: Codable, Equatable, Sendable {
    var name: String
    var address: String
    var signature: String
    var body: String
    var isCpp: Bool

    init(name: String, address: String, signature: String, body: String, isCpp: Bool = false) {
        self.name = name
        self.address = address
        self.signature = signature
        self.body = body
        self.isCpp = isCpp
    }
}

/// Host toolchain availability snapshot for honest cross-build feasibility reporting.
struct HostCrossToolchainInventory: Codable, Equatable, Sendable {
    var host: HostPlatformInfo
    var hasClang: Bool
    var hasClangPP: Bool
    var hasCMake: Bool
    var hasMacOSSDK: Bool
    var hasZig: Bool
    var hasLLD: Bool
    var hasLinuxX64GCC: Bool
    var hasLinuxARM64GCC: Bool
    var hasMinGWX64GCC: Bool
    var hasMinGWX86GCC: Bool

    static func probe() -> HostCrossToolchainInventory {
        let fm = FileManager.default
        func hasExecutable(_ candidates: [String]) -> Bool {
            candidates.contains { fm.isExecutableFile(atPath: $0) }
        }
        let sdkExists = fm.fileExists(atPath: "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk")
            || fm.fileExists(atPath: "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk")
        return HostCrossToolchainInventory(
            host: .current,
            hasClang: hasExecutable(["/usr/bin/clang"]),
            hasClangPP: hasExecutable(["/usr/bin/clang++"]),
            hasCMake: hasExecutable(["/opt/homebrew/bin/cmake", "/usr/local/bin/cmake", "/usr/bin/cmake"]),
            hasMacOSSDK: sdkExists,
            hasZig: hasExecutable(["/opt/homebrew/bin/zig", "/usr/local/bin/zig", "/usr/bin/zig"]),
            hasLLD: hasExecutable(["/opt/homebrew/bin/ld.lld", "/usr/local/bin/ld.lld", "/opt/homebrew/opt/llvm/bin/ld.lld"]),
            hasLinuxX64GCC: hasExecutable(["/opt/homebrew/bin/x86_64-linux-gnu-gcc", "/usr/local/bin/x86_64-linux-gnu-gcc"]),
            hasLinuxARM64GCC: hasExecutable(["/opt/homebrew/bin/aarch64-linux-gnu-gcc", "/usr/local/bin/aarch64-linux-gnu-gcc"]),
            hasMinGWX64GCC: hasExecutable(["/opt/homebrew/bin/x86_64-w64-mingw32-gcc", "/usr/local/bin/x86_64-w64-mingw32-gcc"]),
            hasMinGWX86GCC: hasExecutable(["/opt/homebrew/bin/i686-w64-mingw32-gcc", "/usr/local/bin/i686-w64-mingw32-gcc"])
        )
    }
}

/// Explicit per-dimension support breakdown for a (format, architecture) pair on the current host.
struct CrossTargetFeasibilityReport: Codable, Equatable, Sendable {
    var format: TargetBinaryFormat
    var architecture: TargetArchitecture
    var host: HostPlatformInfo
    var staticAnalysisSupport: CapabilitySupportLevel
    var sourceCandidateSupport: CapabilitySupportLevel
    var isolatedCrossBuildSupport: CapabilitySupportLevel
    var behavioralVerificationSupport: CapabilitySupportLevel
    var canCrossLinkOnHost: Bool
    var canSyntaxCheckOnHost: Bool
    var targetExecutionPermittedByDefault: Bool
    var missingToolchains: [String]
    var notes: [String]
}

/// Evaluates static, build, and behavioral support separately without executing any target binary.
enum CrossTargetBuildFeasibilityEvaluator {
    static func evaluate(
        format: TargetBinaryFormat,
        architecture: TargetArchitecture,
        inventory: HostCrossToolchainInventory = .probe()
    ) -> CrossTargetFeasibilityReport {
        var missing: [String] = []
        var notes: [String] = [
            "Unauthorized target execution is strictly disabled by default; cross-build checks never execute target binaries."
        ]

        let canSyntax = inventory.hasClang && inventory.hasClangPP

        switch format {
        case .machO:
            switch architecture {
            case .arm64, .arm64e:
                let canLink = inventory.hasClang && inventory.hasMacOSSDK
                if !canLink { missing.append("Xcode Command Line Tools (clang + MacOSX.sdk)") }
                notes.append("Native macOS arm64 build supported on macOS host; behavioral execution requires explicit user authorization.")
                return CrossTargetFeasibilityReport(
                    format: format,
                    architecture: architecture,
                    host: inventory.host,
                    staticAnalysisSupport: .verified,
                    sourceCandidateSupport: .verified,
                    isolatedCrossBuildSupport: canLink ? .verified : .unsupported,
                    behavioralVerificationSupport: .partial,
                    canCrossLinkOnHost: canLink,
                    canSyntaxCheckOnHost: canSyntax,
                    targetExecutionPermittedByDefault: false,
                    missingToolchains: missing,
                    notes: notes
                )
            case .x86_64:
                let canLink = inventory.hasClang && inventory.hasMacOSSDK
                if !canLink { missing.append("Xcode Command Line Tools (clang -arch x86_64 + MacOSX.sdk)") }
                notes.append("Isolated macOS x86_64 cross-compilation supported via Apple clang -arch x86_64 without executing the output binary.")
                return CrossTargetFeasibilityReport(
                    format: format,
                    architecture: architecture,
                    host: inventory.host,
                    staticAnalysisSupport: .verified,
                    sourceCandidateSupport: .verified,
                    isolatedCrossBuildSupport: canLink ? .verified : .unsupported,
                    behavioralVerificationSupport: .partial,
                    canCrossLinkOnHost: canLink,
                    canSyntaxCheckOnHost: canSyntax,
                    targetExecutionPermittedByDefault: false,
                    missingToolchains: missing,
                    notes: notes
                )
            case .armv7:
                missing.append("32-bit Darwin armv7 SDK (dropped in modern macOS/iOS SDKs)")
                notes.append("Static analysis and portable C/C++ candidate syntax check supported; 32-bit armv7 linking and host execution are unsupported.")
                return CrossTargetFeasibilityReport(
                    format: format,
                    architecture: architecture,
                    host: inventory.host,
                    staticAnalysisSupport: .verified,
                    sourceCandidateSupport: .verified,
                    isolatedCrossBuildSupport: canSyntax ? .partial : .unsupported,
                    behavioralVerificationSupport: .unsupported,
                    canCrossLinkOnHost: false,
                    canSyntaxCheckOnHost: canSyntax,
                    targetExecutionPermittedByDefault: false,
                    missingToolchains: missing,
                    notes: notes
                )
            default:
                missing.append("Mach-O toolchain for \(architecture.rawValue)")
                return CrossTargetFeasibilityReport(
                    format: format,
                    architecture: architecture,
                    host: inventory.host,
                    staticAnalysisSupport: .partial,
                    sourceCandidateSupport: .partial,
                    isolatedCrossBuildSupport: .unsupported,
                    behavioralVerificationSupport: .unsupported,
                    canCrossLinkOnHost: false,
                    canSyntaxCheckOnHost: canSyntax,
                    targetExecutionPermittedByDefault: false,
                    missingToolchains: missing,
                    notes: notes
                )
            }

        case .elf:
            let hasCrossLinker: Bool
            switch architecture {
            case .x86_64:
                hasCrossLinker = inventory.hasLinuxX64GCC || inventory.hasZig
                if !hasCrossLinker { missing.append("x86_64-linux-gnu-gcc or zig (Linux x86_64 sysroot)") }
            case .arm64:
                hasCrossLinker = inventory.hasLinuxARM64GCC || inventory.hasZig
                if !hasCrossLinker { missing.append("aarch64-linux-gnu-gcc or zig (Linux aarch64 sysroot)") }
            case .x86:
                hasCrossLinker = inventory.hasZig
                if !hasCrossLinker { missing.append("i686-linux-gnu-gcc or zig (Linux x86 sysroot)") }
            case .arm32, .armv7:
                hasCrossLinker = inventory.hasZig
                if !hasCrossLinker { missing.append("arm-linux-gnueabihf-gcc or zig (Linux ARM sysroot)") }
            default:
                hasCrossLinker = false
                missing.append("Linux ELF cross-toolchain for \(architecture.rawValue)")
            }
            notes.append("Portable C/C++ candidate emission and host-isolated syntax/object compilation are supported; native Linux ELF execution is unsupported on macOS.")
            return CrossTargetFeasibilityReport(
                format: format,
                architecture: architecture,
                host: inventory.host,
                staticAnalysisSupport: .verified,
                sourceCandidateSupport: .verified,
                isolatedCrossBuildSupport: hasCrossLinker ? .supported : (canSyntax ? .partial : .unsupported),
                behavioralVerificationSupport: .unsupported,
                canCrossLinkOnHost: hasCrossLinker,
                canSyntaxCheckOnHost: canSyntax,
                targetExecutionPermittedByDefault: false,
                missingToolchains: missing,
                notes: notes
            )

        case .peCOFF:
            let hasCrossLinker: Bool
            switch architecture {
            case .x86_64:
                hasCrossLinker = inventory.hasMinGWX64GCC || inventory.hasZig
                if !hasCrossLinker { missing.append("x86_64-w64-mingw32-gcc or zig (Windows x64 sysroot)") }
            case .x86:
                hasCrossLinker = inventory.hasMinGWX86GCC || inventory.hasZig
                if !hasCrossLinker { missing.append("i686-w64-mingw32-gcc or zig (Windows x86 sysroot)") }
            case .arm64:
                hasCrossLinker = inventory.hasZig
                if !hasCrossLinker { missing.append("llvm-mingw aarch64-w64-mingw32 or zig (Windows ARM64 sysroot)") }
            default:
                hasCrossLinker = false
                missing.append("Windows PE/COFF cross-toolchain for \(architecture.rawValue)")
            }
            notes.append("Portable C/C++ candidate emission (with calling-convention shims) and host-isolated syntax/object compilation are supported; native Windows execution is unsupported on macOS.")
            return CrossTargetFeasibilityReport(
                format: format,
                architecture: architecture,
                host: inventory.host,
                staticAnalysisSupport: .verified,
                sourceCandidateSupport: .verified,
                isolatedCrossBuildSupport: hasCrossLinker ? .supported : (canSyntax ? .partial : .unsupported),
                behavioralVerificationSupport: .unsupported,
                canCrossLinkOnHost: hasCrossLinker,
                canSyntaxCheckOnHost: canSyntax,
                targetExecutionPermittedByDefault: false,
                missingToolchains: missing,
                notes: notes
            )

        default:
            missing.append("Native C/C++ candidate generator only applies to Mach-O, ELF, and PE/COFF targets")
            return CrossTargetFeasibilityReport(
                format: format,
                architecture: architecture,
                host: inventory.host,
                staticAnalysisSupport: .unsupported,
                sourceCandidateSupport: .unsupported,
                isolatedCrossBuildSupport: .unsupported,
                behavioralVerificationSupport: .unsupported,
                canCrossLinkOnHost: false,
                canSyntaxCheckOnHost: false,
                targetExecutionPermittedByDefault: false,
                missingToolchains: missing,
                notes: notes
            )
        }
    }
}

/// Output manifest for a generated cross-target C/C++ candidate project.
struct CrossTargetCandidateProject: Codable, Equatable, Sendable {
    var projectName: String
    var format: TargetBinaryFormat
    var architecture: TargetArchitecture
    var language: NativeCandidateLanguage
    var rootDirectory: URL
    var headerURL: URL
    var implementationURL: URL
    var mainURL: URL
    var cmakeURL: URL
    var makefileURL: URL
    var manifestURL: URL
    var feasibility: CrossTargetFeasibilityReport
    var emittedFunctions: [String]
}

/// Outcome of an isolated cross-build check (never executes any target binary).
struct CrossTargetIsolatedBuildResult: Codable, Equatable, Sendable {
    var format: TargetBinaryFormat
    var architecture: TargetArchitecture
    var language: NativeCandidateLanguage
    var buildMode: String // "target_arch_linked", "host_syntax_and_object_only", "failed"
    var syntaxCheckSucceeded: Bool
    var objectCompileSucceeded: Bool
    var crossLinkSucceeded: Bool
    var outputBinaryPath: String?
    var outputBinaryArchitecture: TargetArchitecture?
    var executedTargetBinary: Bool // Always false
    var compilerCommand: String
    var diagnostics: String
    var missingToolchains: [String]
}

/// Generates portable, isolated C/C++ candidate projects for Mach-O, ELF, and PE/COFF targets
/// and runs non-executing isolated build checks.
enum CrossTargetNativeCandidateGenerator {

    static func generate(
        projectName: String,
        format: TargetBinaryFormat,
        architecture: TargetArchitecture,
        functions: [CrossTargetCandidateFunction],
        languageOverride: NativeCandidateLanguage? = nil,
        outputDirectory: URL,
        inventory: HostCrossToolchainInventory = .probe()
    ) throws -> CrossTargetCandidateProject {
        let fm = FileManager.default
        let safeName = projectName.replacingOccurrences(of: "[^A-Za-z0-9_\\-]", with: "_", options: .regularExpression)
        let language: NativeCandidateLanguage = languageOverride ?? (functions.contains(where: \.isCpp) ? .cpp : .c)
        let feasibility = CrossTargetBuildFeasibilityEvaluator.evaluate(
            format: format,
            architecture: architecture,
            inventory: inventory
        )

        let includeDir = outputDirectory.appendingPathComponent("include", isDirectory: true)
        let srcDir = outputDirectory.appendingPathComponent("src", isDirectory: true)
        try fm.createDirectory(at: includeDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: srcDir, withIntermediateDirectories: true)

        let headerURL = includeDir.appendingPathComponent("recovered.h")
        let implURL = srcDir.appendingPathComponent("recovered.\(language.sourceExtension)")
        let mainURL = srcDir.appendingPathComponent("main.\(language.sourceExtension)")
        let cmakeURL = outputDirectory.appendingPathComponent("CMakeLists.txt")
        let makefileURL = outputDirectory.appendingPathComponent("Makefile")
        let manifestURL = outputDirectory.appendingPathComponent("cross-build-manifest.json")

        // 1. Portable header with target-ABI shims
        var headerLines: [String] = [
            "#ifndef UNBIN_CROSS_TARGET_RECOVERED_H",
            "#define UNBIN_CROSS_TARGET_RECOVERED_H",
            "",
            "#include <stdint.h>",
            "#include <stdbool.h>",
            "#include <stddef.h>",
            "#include <stdio.h>",
            "#include <stdlib.h>",
            "",
            "/* Cross-target ABI portability shims (format: \(format.rawValue), arch: \(architecture.rawValue)) */",
            "#ifndef UNBIN_STDCALL",
            "#  if defined(_WIN32) && defined(_M_IX86)",
            "#    define UNBIN_STDCALL __stdcall",
            "#  else",
            "#    define UNBIN_STDCALL",
            "#  endif",
            "#endif",
            "#ifndef UNBIN_CDECL",
            "#  define UNBIN_CDECL",
            "#endif",
            "#ifndef UNBIN_FASTCALL",
            "#  define UNBIN_FASTCALL",
            "#endif",
            "#ifndef UNBIN_EXPORT",
            "#  if defined(_WIN32)",
            "#    define UNBIN_EXPORT __declspec(dllexport)",
            "#  else",
            "#    define UNBIN_EXPORT __attribute__((visibility(\"default\")))",
            "#  endif",
            "#endif",
            ""
        ]
        if language == .cpp {
            headerLines.append("#ifdef __cplusplus")
            headerLines.append("namespace unbin_recovered {")
            headerLines.append("#endif")
            headerLines.append("")
        }
        for fn in functions {
            headerLines.append("/* Source address: \(fn.address) */")
            headerLines.append("\(fn.signature);")
        }
        if language == .cpp {
            headerLines.append("")
            headerLines.append("#ifdef __cplusplus")
            headerLines.append("} /* namespace unbin_recovered */")
            headerLines.append("#endif")
        }
        headerLines.append("")
        headerLines.append("#endif /* UNBIN_CROSS_TARGET_RECOVERED_H */")
        try (headerLines.joined(separator: "\n") + "\n").write(to: headerURL, atomically: true, encoding: .utf8)

        // 2. Implementation translation unit
        var implLines: [String] = [
            "#include \"recovered.h\"",
            ""
        ]
        if language == .cpp {
            implLines.append("namespace unbin_recovered {")
            implLines.append("")
        }
        for fn in functions {
            implLines.append("/* Recovered candidate from \(format.displayName) (\(architecture.rawValue)) @ \(fn.address) */")
            implLines.append("\(fn.signature) {")
            implLines.append(fn.body)
            implLines.append("}")
            implLines.append("")
        }
        if language == .cpp {
            implLines.append("} /* namespace unbin_recovered */")
        }
        try (implLines.joined(separator: "\n") + "\n").write(to: implURL, atomically: true, encoding: .utf8)

        // 3. Non-executing harness main
        let mainSource = """
        #include "recovered.h"

        int main(int argc, char **argv) {
            (void)argc;
            (void)argv;
            /* Candidate build verification entry point (do not run unauthorized targets). */
            return 0;
        }
        """
        try (mainSource + "\n").write(to: mainURL, atomically: true, encoding: .utf8)

        // 4. CMakeLists.txt
        let cmakeLang = language == .cpp ? "CXX" : "C"
        let cmakeStd = language == .cpp ? "set(CMAKE_CXX_STANDARD 17)" : "set(CMAKE_C_STANDARD 11)"
        let cmakeContent = """
        cmake_minimum_required(VERSION 3.16)
        project(\(safeName) LANGUAGES \(cmakeLang))
        \(cmakeStd)
        add_executable(\(safeName)
            src/recovered.\(language.sourceExtension)
            src/main.\(language.sourceExtension)
        )
        target_include_directories(\(safeName) PRIVATE include)
        """
        try (cmakeContent + "\n").write(to: cmakeURL, atomically: true, encoding: .utf8)

        // 5. Makefile
        let ccVar = language == .cpp ? "CXX ?= clang++" : "CC ?= clang"
        let compileCmd = language == .cpp
            ? "$(CXX) -std=c++17 -Iinclude src/recovered.cpp src/main.cpp -o build/\(safeName)"
            : "$(CC) -std=c11 -Iinclude src/recovered.c src/main.c -o build/\(safeName)"
        let makefileContent = """
        \(ccVar)

        all:
        \tmkdir -p build
        \t\(compileCmd)

        clean:
        \trm -rf build
        """
        try (makefileContent + "\n").write(to: makefileURL, atomically: true, encoding: .utf8)

        let project = CrossTargetCandidateProject(
            projectName: safeName,
            format: format,
            architecture: architecture,
            language: language,
            rootDirectory: outputDirectory,
            headerURL: headerURL,
            implementationURL: implURL,
            mainURL: mainURL,
            cmakeURL: cmakeURL,
            makefileURL: makefileURL,
            manifestURL: manifestURL,
            feasibility: feasibility,
            emittedFunctions: functions.map(\.name)
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(project).write(to: manifestURL, options: .atomic)

        return project
    }

    /// Runs an isolated, non-executing build check for a generated cross-target candidate project.
    static func runIsolatedBuildCheck(
        project: CrossTargetCandidateProject
    ) throws -> CrossTargetIsolatedBuildResult {
        let fm = FileManager.default
        let buildDir = project.rootDirectory.appendingPathComponent("build-isolated", isDirectory: true)
        try fm.createDirectory(at: buildDir, withIntermediateDirectories: true)

        let compiler = project.language.compilerExecutable
        let includeDir = project.rootDirectory.appendingPathComponent("include").path

        // Case 1: macOS Mach-O arm64 / x86_64 — real isolated target-arch compile & link on macOS host.
        if project.format == .machO && (project.architecture == .arm64 || project.architecture == .x86_64) && project.feasibility.canCrossLinkOnHost {
            let archFlag = project.architecture == .x86_64 ? "x86_64" : "arm64"
            let outputBin = buildDir.appendingPathComponent("\(project.projectName)-\(archFlag)")
            let args = [
                project.language.standardFlag,
                "-arch", archFlag,
                "-I", includeDir,
                project.implementationURL.path,
                project.mainURL.path,
                "-o", outputBin.path
            ]
            let result = try ProcessRunner.run(compiler, args, timeout: 60)
            let ok = result.status == 0 && fm.fileExists(atPath: outputBin.path)
            let detectedArch: TargetArchitecture? = ok
                ? UnifiedTargetIdentifier.identify(url: outputBin).architectures.first
                : nil
            return CrossTargetIsolatedBuildResult(
                format: project.format,
                architecture: project.architecture,
                language: project.language,
                buildMode: ok ? "target_arch_linked" : "failed",
                syntaxCheckSucceeded: ok,
                objectCompileSucceeded: ok,
                crossLinkSucceeded: ok,
                outputBinaryPath: ok ? outputBin.path : nil,
                outputBinaryArchitecture: detectedArch,
                executedTargetBinary: false,
                compilerCommand: ([compiler] + args).joined(separator: " "),
                diagnostics: [result.stdout, result.stderr].joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines),
                missingToolchains: project.feasibility.missingToolchains
            )
        }

        // Case 2: Foreign OS (ELF, PE/COFF) or unsupported Darwin arch (armv7) without cross-sysroot:
        // Run isolated host syntax + object compile check (-c) and honestly report cross-link as not performed.
        let objOut = buildDir.appendingPathComponent("recovered.o")
        let args = [
            project.language.standardFlag,
            "-c",
            "-Wall",
            "-I", includeDir,
            project.implementationURL.path,
            "-o", objOut.path
        ]
        let result = try ProcessRunner.run(compiler, args, timeout: 60)
        let ok = result.status == 0 && fm.fileExists(atPath: objOut.path)
        return CrossTargetIsolatedBuildResult(
            format: project.format,
            architecture: project.architecture,
            language: project.language,
            buildMode: ok ? "host_syntax_and_object_only" : "failed",
            syntaxCheckSucceeded: ok,
            objectCompileSucceeded: ok,
            crossLinkSucceeded: false,
            outputBinaryPath: nil,
            outputBinaryArchitecture: nil,
            executedTargetBinary: false,
            compilerCommand: ([compiler] + args).joined(separator: " "),
            diagnostics: [result.stdout, result.stderr].joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines),
            missingToolchains: project.feasibility.missingToolchains
        )
    }
}
