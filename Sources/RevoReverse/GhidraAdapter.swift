import Foundation
import CryptoKit

struct GhidraFunction: Codable, Equatable, Sendable {
    var name: String
    var entryAddress: String
    var imageRelativeOffset: String
    var signature: String
    var bodyBytes: Int64
    var thunk: Bool
    var decompilationStatus: String
    var calledAddresses: [String]
    var pseudocode: String
    /// Parameters recovered by Ghidra's decompiler prototype. Older exports omit this field.
    var parameters: [GhidraFunctionParameter]? = nil
    /// Exact raw Mach-O/Ghidra mangled symbol name (preserved when `name` is demangled).
    var rawMangledName: String? = nil
    /// Full single-line `swift-demangle` output before display truncation.
    var demangledName: String? = nil
    /// Indicates `name` was compactly elided for display while `demangledName` retains the full string.
    var demangleTruncated: Bool? = nil
}

struct GhidraFunctionParameter: Codable, Equatable, Sendable {
    enum Kind: String, Codable, Sendable {
        case signedInteger
        case unsignedInteger
        case other
    }

    var name: String
    var dataType: String
    var bitWidth: Int
    var kind: Kind
}

struct GhidraStringReference: Codable, Equatable, Sendable {
    var address: String
    var imageRelativeOffset: String
    var value: String
    var referencingFunctions: [String]
}

struct GhidraResult: Codable, Equatable, Sendable {
    var schemaVersion: Int
    var program: String
    var languageID: String
    var compilerSpecID: String
    var truncated: Bool
    var functions: [GhidraFunction]
    var sha256: String
    /// Architecture selected from a universal source image. Nil for legacy exports.
    var analysisArchitecture: String? = nil
    /// SHA-256 of the exact thin slice imported into Ghidra. Nil for legacy exports.
    var analysisSliceSHA256: String? = nil
    /// Defined strings and their referencing function entry addresses. Nil for legacy exports.
    var strings: [GhidraStringReference]? = nil
    /// True once Unbin's single-pass batched `swift-demangle` pipeline has processed this export.
    var swiftDemangleApplied: Bool? = nil
    /// Requested `functionLimit` passed to Ghidra headless (`3000` / `8000` / `20000`). Nil for legacy exports.
    var requestedFunctionLimit: Int? = nil

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, program, languageID, compilerSpecID, truncated, functions, sha256
        case analysisArchitecture, analysisSliceSHA256, strings
        case swiftDemangleApplied, requestedFunctionLimit
    }
}

struct GhidraDynamicTrace: Codable, Equatable, Sendable {
    var schemaVersion: Int
    var method: String
    var function: String
    var functionOffset: String
    var inputX0: String
    var returnX0: String
    var instructionCount: Int
    var executedImageRelativeOffsets: [String]
    var criterionEventID: String
    var criterionVariable: String
    var events: [DynamicTraceEvent]
    var edges: [DynamicDependencyEdge]
}

enum GhidraAdapter {
    struct Configuration {
        var headless: URL
        var javaHome: URL
        var script: URL
        var disableSwiftDemanglerScript: URL?
    }

    static func configuration() -> Configuration? {
        let env = ProcessInfo.processInfo.environment
        let homeCandidates = [
            env["UNBIN_GHIDRA_HOME"].map(URL.init(fileURLWithPath:)),
            URL(fileURLWithPath: "/opt/homebrew/opt/ghidra/libexec"),
            URL(fileURLWithPath: "/Applications/Ghidra.app/Contents/MacOS")
        ].compactMap { $0 }
        let headlessCandidates = homeCandidates.flatMap { home in
            [home.appendingPathComponent("support/analyzeHeadless"), home.appendingPathComponent("Ghidra/support/analyzeHeadless")]
        }
        guard let headless = headlessCandidates.first(where: { FileManager.default.isExecutableFile(atPath: $0.path) }) else { return nil }
        let javaCandidates = [
            env["UNBIN_JAVA_HOME"].map(URL.init(fileURLWithPath:)),
            URL(fileURLWithPath: "/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home"),
            URL(fileURLWithPath: "/Library/Java/JavaVirtualMachines/openjdk-25.jdk/Contents/Home")
        ].compactMap { $0 }
        guard let javaHome = javaCandidates.first(where: { FileManager.default.isExecutableFile(atPath: $0.appendingPathComponent("bin/java").path) }) else { return nil }

        guard let script = RuntimeResourceLocator.resolve(
            bundledRelativePath: "GhidraScripts/ExportProgram.java",
            sourceRelativePath: "adapters/ghidra/ExportProgram.java"
        ) else { return nil }
        let disableSwiftDemanglerScript = RuntimeResourceLocator.resolve(
            bundledRelativePath: "GhidraScripts/DisableSwiftDemangler.java",
            sourceRelativePath: "adapters/ghidra/DisableSwiftDemangler.java"
        )
        return Configuration(
            headless: headless,
            javaHome: javaHome,
            script: script,
            disableSwiftDemanglerScript: disableSwiftDemanglerScript
        )
    }

    static func diagnosticIssue() -> String? {
        let env = ProcessInfo.processInfo.environment
        let homeCandidates = [
            env["UNBIN_GHIDRA_HOME"].map(URL.init(fileURLWithPath:)),
            URL(fileURLWithPath: "/opt/homebrew/opt/ghidra/libexec"),
            URL(fileURLWithPath: "/Applications/Ghidra.app/Contents/MacOS")
        ].compactMap { $0 }
        let headlessCandidates = homeCandidates.flatMap { home in
            [home.appendingPathComponent("support/analyzeHeadless"), home.appendingPathComponent("Ghidra/support/analyzeHeadless")]
        }
        guard headlessCandidates.contains(where: { FileManager.default.isExecutableFile(atPath: $0.path) }) else {
            return UnbinL10n.t("Ghidra analyzeHeadless not found (brew install --cask ghidra or set UNBIN_GHIDRA_HOME).", "未找到 Ghidra analyzeHeadless。请通过 brew install --cask ghidra 安装，或设置环境变量 UNBIN_GHIDRA_HOME。")
        }
        let javaCandidates = [
            env["UNBIN_JAVA_HOME"].map(URL.init(fileURLWithPath:)),
            URL(fileURLWithPath: "/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home"),
            URL(fileURLWithPath: "/Library/Java/JavaVirtualMachines/openjdk-25.jdk/Contents/Home")
        ].compactMap { $0 }
        guard javaCandidates.contains(where: { FileManager.default.isExecutableFile(atPath: $0.appendingPathComponent("bin/java").path) }) else {
            return UnbinL10n.t("OpenJDK 25 (bin/java) not found (brew install openjdk@25 or set UNBIN_JAVA_HOME).", "未找到 OpenJDK 25（bin/java）。请通过 brew install openjdk@25 安装，或设置 UNBIN_JAVA_HOME。")
        }
        guard RuntimeResourceLocator.resolve(
            bundledRelativePath: "GhidraScripts/ExportProgram.java",
            sourceRelativePath: "adapters/ghidra/ExportProgram.java"
        ) != nil else {
            return UnbinL10n.t("Missing GhidraScripts/ExportProgram.java; bundled resources incomplete.", "缺少反编译脚本 GhidraScripts/ExportProgram.java，应用内置资源不完整。")
        }
        return nil
    }

    static func analyze(_ source: URL, outputDirectory: URL, functionLimit: Int = 3000,
                        cancellationToken: ProcessCancellationToken? = nil) throws -> GhidraResult {
        guard (1...20_000).contains(functionLimit) else {
            throw error(UnbinL10n.t("Ghidra function limit must be between 1 and 20,000.", "Ghidra 函数上限必须在 1 到 20,000 之间"))
        }
        if cancellationToken?.isCancelled == true { throw ProcessRunnerError.cancelled }
        if let recovered = try recoverCompletedAnalysis(source, outputDirectory: outputDirectory,
                                                        functionLimit: functionLimit,
                                                        cancellationToken: cancellationToken) {
            return recovered
        }
        guard let configuration = configuration() else {
            let issue = diagnosticIssue() ?? UnbinL10n.t("Ghidra 12.2 and JDK 25 not found; install locally and retry.", "未找到 Ghidra 12.2 与 JDK 25；请在本机配置组件后重试。")
            throw error(issue)
        }
        try FileManager.default.createDirectory(at: outputDirectory, withIntermediateDirectories: true)
        let stagingRoot = try GhidraMultiFormatSupport.makeCleanGhidraStagingDirectory()
        defer { try? FileManager.default.removeItem(at: stagingRoot) }
        let inputDirectory = stagingRoot.appendingPathComponent("input", isDirectory: true)
        try FileManager.default.createDirectory(at: inputDirectory, withIntermediateDirectories: true)
        let rawPrepared = try GhidraMultiFormatSupport.prepareInput(source, in: inputDirectory, cancellationToken: cancellationToken)
        let prepared = try GhidraMultiFormatSupport.ensureNonDotInput(rawPrepared, in: inputDirectory)
        let output = outputDirectory.appendingPathComponent("functions.json")
        let stagingOutput = stagingRoot.appendingPathComponent("functions-staging-\(UUID().uuidString).json")
        let projectDirectory = stagingRoot.appendingPathComponent("ghidra-project", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)
        let scriptDirectory = try GhidraMultiFormatSupport.ensureNonDotScriptDirectory(
            configuration.script.deletingLastPathComponent(),
            stagingRoot: stagingRoot
        )
        let java = configuration.javaHome.appendingPathComponent("bin/java").deletingLastPathComponent().path
        var arguments = [projectDirectory.path, "unbin-\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))",
                         "-import", prepared.url.path, "-scriptPath", scriptDirectory.path]
        if prepared.isMachO, let preScript = configuration.disableSwiftDemanglerScript {
            arguments += ["-preScript", preScript.lastPathComponent]
        }
        arguments += ["-postScript", configuration.script.lastPathComponent, stagingOutput.path, String(functionLimit),
                      "-analysisTimeoutPerFile", "1200", "-max-cpu", "4", "-deleteProject"]
        let streamDestination = outputDirectory.deletingLastPathComponent()
            .appendingPathComponent("terminal.log")
        let liveOutput = LiveProcessOutputSink(destination: streamDestination, tool: "GHIDRA")
        ProjectTerminalLog.append("GHIDRA START: analyzeHeadless", at: streamDestination)
        let result: ProcessResult
        do {
            result = try ProcessRunner.run(configuration.headless.path, arguments, timeout: 1_800,
                environment: [
                    "JAVA_HOME": configuration.javaHome.path,
                    "PATH": "\(java):/usr/bin:/bin:/usr/sbin:/sbin",
                    "MAXMEM": "4G"
                ],
                cancellationToken: cancellationToken, outputLimitPerStream: 16 * 1_024 * 1_024,
                monitorOwnerDeath: true,
                outputObserver: { stream, bytes in liveOutput.ingest(stream: stream, bytes: bytes) })
            liveOutput.finish()
            ProjectTerminalLog.append("GHIDRA EXIT: status=\(result.status)", at: streamDestination)
        } catch {
            liveOutput.finish()
            ProjectTerminalLog.append("GHIDRA ERROR: \(String(describing: type(of: error)))", at: streamDestination)
            if error as? ProcessRunnerError == .cancelled {
                try? FileManager.default.removeItem(at: outputDirectory.appendingPathComponent("ghidra.log"))
                try? FileManager.default.removeItem(at: outputDirectory.appendingPathComponent("source-like", isDirectory: true))
            }
            throw error
        }
        guard result.status == 0, FileManager.default.fileExists(atPath: stagingOutput.path) else {
            let log = String((result.stderr + "\n" + result.stdout).suffix(5000))
            throw error(UnbinL10n.t(
                "Ghidra headless failed to produce output (exit code \(result.status)):\n\(log)",
                "Ghidra headless 未生成有效结果（退出码 \(result.status)）：\n\(log)"
            ))
        }
        let stagingValues = try stagingOutput.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard stagingValues.isRegularFile == true, stagingValues.isSymbolicLink != true,
              let stagingSize = stagingValues.fileSize, stagingSize > 0, stagingSize <= 128 * 1_024 * 1_024 else {
            throw error(UnbinL10n.t(
                "Ghidra headless output file is invalid or exceeds 128 MiB.",
                "Ghidra headless 输出文件无效或超过 128 MiB 上限。"
            ))
        }
        let data = try Data(contentsOf: stagingOutput, options: [.mappedIfSafe])
        var decoded = try JSONDecoder().decode(GhidraResult.self, from: data)
        decoded.sha256 = prepared.sourceImageSHA256
        decoded.analysisArchitecture = prepared.architecture
        decoded.analysisSliceSHA256 = prepared.sliceSHA256
        decoded.requestedFunctionLimit = functionLimit
        try GhidraMultiFormatSupport.enrichAndDemangleIfApplicable(
            &decoded,
            prepared: prepared,
            cancellationToken: cancellationToken
        )
        guard Self.isReusable(decoded, expectedHash: prepared.sourceImageSHA256, architecture: prepared.architecture,
                              sliceSHA256: prepared.sliceSHA256, functionLimit: functionLimit) else {
            throw error(UnbinL10n.t(
                "Ghidra headless output failed structure and integrity checks.",
                "Ghidra headless 输出未通过结构与完整性校验。"
            ))
        }
        try JSONEncoder.revo.encode(decoded).write(to: output, options: .atomic)
        try result.stdout.write(to: outputDirectory.appendingPathComponent("ghidra.log"), atomically: true, encoding: .utf8)
        try GhidraLargeBinarySupport.writeSourceLikeFiles(decoded, in: outputDirectory,
                                                          cancellationToken: cancellationToken)
        return decoded
    }

    /// Reuses a completed result only when its source hash and, for new-format exports,
    /// selected architecture/slice identity match the current input. Legacy hash-bound
    /// exports remain readable. An unverifiable existing file is preserved and rejected.
    static func recoverCompletedAnalysis(_ source: URL, outputDirectory: URL,
                                         functionLimit: Int = 3_000,
                                         cancellationToken: ProcessCancellationToken? = nil) throws -> GhidraResult? {
        guard (1...20_000).contains(functionLimit) else {
            throw error(UnbinL10n.t("Ghidra function limit must be between 1 and 20,000.", "Ghidra 函数上限必须在 1 到 20,000 之间"))
        }
        if cancellationToken?.isCancelled == true { throw ProcessRunnerError.cancelled }
        let output = outputDirectory.appendingPathComponent("functions.json")
        guard FileManager.default.fileExists(atPath: output.path) else { return nil }

        let directoryValues = try outputDirectory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard directoryValues.isDirectory == true, directoryValues.isSymbolicLink != true else {
            throw error(UnbinL10n.t(
                "Existing Ghidra output path is not a safe directory; existing output kept.",
                "已存在的 Ghidra 结果目录不是安全的普通目录；原结果已保留。"
            ))
        }
        let outputValues = try output.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard outputValues.isRegularFile == true, outputValues.isSymbolicLink != true,
              let fileSize = outputValues.fileSize, fileSize > 0, fileSize <= 128 * 1_024 * 1_024 else {
            throw error(UnbinL10n.t(
                "Existing Ghidra functions.json is invalid or exceeds size limit; existing output kept.",
                "已存在的 Ghidra functions.json 不是受限大小的普通文件；原结果已保留。"
            ))
        }

        let inputDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-ghidra-recovery-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: inputDirectory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: inputDirectory) }
        let prepared = try GhidraMultiFormatSupport.prepareInput(source, in: inputDirectory, cancellationToken: cancellationToken)
        let expectedHash = prepared.sourceImageSHA256
        let data = try Data(contentsOf: output, options: [.mappedIfSafe])
        guard data.count <= 128 * 1_024 * 1_024 else {
            throw error(UnbinL10n.t(
                "Saved Ghidra output exceeds 128 MiB; existing output kept.",
                "已保存的 Ghidra 结果超过 128 MiB 上限；原结果已保留。"
            ))
        }
        guard var result = try? JSONDecoder().decode(GhidraResult.self, from: data),
              Self.isReusable(result, expectedHash: expectedHash, architecture: prepared.architecture,
                              sliceSHA256: prepared.sliceSHA256, functionLimit: functionLimit) else {
            throw error(UnbinL10n.t(
                "Saved Ghidra output is incomplete, mismatched, or invalid; kept untouched.",
                "已保存的 Ghidra 结果不完整、来源/架构身份不匹配或结构无效；为保留证据，本次未覆盖它。"
            ))
        }
        if GhidraMultiFormatSupport.shouldRunSwiftDemangleRecovery(for: result, prepared: prepared) {
            try GhidraMultiFormatSupport.enrichAndDemangleIfApplicable(
                &result,
                prepared: prepared,
                cancellationToken: cancellationToken
            )
        }
        try GhidraLargeBinarySupport.restoreSourceLikeFiles(result, in: outputDirectory,
                                                            cancellationToken: cancellationToken)
        return result
    }

    /// Emulates one explicitly selected AArch64 function in Ghidra and returns concrete P-code
    /// register/stack dependencies. In-image calls are bounded; unsupported flows fail closed.
    static func traceDynamicSlice(_ binary: URL, functionName: String, inputX0: UInt64,
                                  outputDirectory: URL, maximumInstructions: Int = 2_000,
                                  cancellationToken: ProcessCancellationToken? = nil,
                                  rawMangledName: String? = nil,
                                  entryAddress: String? = nil) throws -> GhidraDynamicTrace {
        guard (1...2_000).contains(maximumInstructions) else {
            throw error(UnbinL10n.t(
                "P-code instruction limit must be between 1 and 2,000.",
                "P-code 指令上限必须在 1 到 2,000 之间"
            ))
        }
        guard inputX0 <= UInt64(Int64.max) else {
            throw error(UnbinL10n.t(
                "P-code input exceeds Int64.max.",
                "当前 P-code 输入上限为 Int64.max。"
            ))
        }
        guard let configuration = configuration() else {
            let issue = diagnosticIssue() ?? UnbinL10n.t("Ghidra 12.2 and JDK 25 not found.", "未找到 Ghidra 12.2 与 JDK 25")
            throw error(issue)
        }
        let script = configuration.script.deletingLastPathComponent().appendingPathComponent("TraceDynamicSlice.java")
        guard FileManager.default.isExecutableFile(atPath: configuration.headless.path),
              FileManager.default.fileExists(atPath: script.path) else {
            throw error(UnbinL10n.t(
                "Ghidra P-code dynamic trace script is not installed.",
                "Ghidra P-code 动态追踪脚本未安装。"
            ))
        }
        guard FileManager.default.isExecutableFile(atPath: binary.path) else {
            throw error(UnbinL10n.t(
                "Target is not an executable Mach-O file.",
                "目标不是可执行 Mach-O 文件。"
            ))
        }
        try FileManager.default.createDirectory(at: outputDirectory, withIntermediateDirectories: true)
        let stagingRoot = try GhidraMultiFormatSupport.makeCleanGhidraStagingDirectory()
        defer { try? FileManager.default.removeItem(at: stagingRoot) }
        let inputDirectory = stagingRoot.appendingPathComponent("input", isDirectory: true)
        try FileManager.default.createDirectory(at: inputDirectory, withIntermediateDirectories: true)
        let rawPrepared = try GhidraMultiFormatSupport.prepareInput(binary, in: inputDirectory, cancellationToken: cancellationToken)
        let prepared = try GhidraMultiFormatSupport.ensureNonDotInput(rawPrepared, in: inputDirectory)
        guard prepared.isMachO, prepared.architecture == "arm64" else {
            throw error(UnbinL10n.t(
                "Ghidra P-code dynamic trace currently supports ARM64 Mach-O only.",
                "Ghidra P-code 动态追踪当前仅支持 ARM64 Mach-O。"
            ))
        }
        let invocationID = UUID().uuidString
        let stagingOutput = stagingRoot.appendingPathComponent("dynamic-trace-\(invocationID).json")
        let output = outputDirectory.appendingPathComponent("dynamic-trace-\(invocationID).json")
        let project = stagingRoot.appendingPathComponent("ghidra-emu-\(invocationID)", isDirectory: true)
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let processLog = stagingRoot.appendingPathComponent("ghidra-process-\(invocationID).log")
        let scriptLog = stagingRoot.appendingPathComponent("ghidra-script-\(invocationID).log")
        let scriptDirectory = try GhidraMultiFormatSupport.ensureNonDotScriptDirectory(
            script.deletingLastPathComponent(),
            stagingRoot: stagingRoot
        )
        let java = configuration.javaHome.appendingPathComponent("bin/java").deletingLastPathComponent().path
        let lookupTarget = rawMangledName ?? entryAddress ?? functionName
        var args = [project.path, "revo-trace-\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))",
                    "-import", prepared.url.path, "-scriptPath", scriptDirectory.path,
                    "-log", processLog.path, "-scriptlog", scriptLog.path,
                    "-analysisTimeoutPerFile", "1200", "-max-cpu", "2", "-deleteProject"]
        if let preScript = configuration.disableSwiftDemanglerScript {
            args += ["-preScript", preScript.lastPathComponent]
        }
        args += ["-postScript", script.lastPathComponent, stagingOutput.path, lookupTarget,
                 String(inputX0), String(maximumInstructions)]
        let process = try ProcessRunner.run(configuration.headless.path, args, timeout: 180,
            environment: ["JAVA_HOME": configuration.javaHome.path,
                         "PATH": "\(java):/usr/bin:/bin:/usr/sbin:/sbin"],
            cancellationToken: cancellationToken, outputLimitPerStream: 16 * 1_024 * 1_024,
            monitorOwnerDeath: true)
        guard process.status == 0, let data = try? Data(contentsOf: stagingOutput) else {
            func logTail(_ url: URL) -> String {
                guard let data = try? Data(contentsOf: url), let value = String(data: data, encoding: .utf8) else {
                    return UnbinL10n.t("<not generated>", "<未生成>")
                }
                return String(value.suffix(4_000))
            }
            let outProcessLog = outputDirectory.appendingPathComponent("ghidra-process-\(invocationID).log")
            let outScriptLog = outputDirectory.appendingPathComponent("ghidra-script-\(invocationID).log")
            try? FileManager.default.copyItem(at: processLog, to: outProcessLog)
            try? FileManager.default.copyItem(at: scriptLog, to: outScriptLog)
            let processTail = logTail(processLog)
            let scriptTail = logTail(scriptLog)
            let streamsTail = String((process.stderr + "\n" + process.stdout).suffix(4_000))
            throw error(UnbinL10n.t(
                "Ghidra P-code trace did not finish (exit code \(process.status); trace=\(output.path); log=\(outProcessLog.path); scriptlog=\(outScriptLog.path)):\n[scriptlog]\n\(scriptTail)\n[process log]\n\(processTail)\n[stdout/stderr]\n\(streamsTail)",
                "Ghidra P-code 追踪未完成（退出码 \(process.status)；trace=\(output.path)；log=\(outProcessLog.path)；scriptlog=\(outScriptLog.path)）：\n[scriptlog]\n\(scriptTail)\n[process log]\n\(processTail)\n[stdout/stderr]\n\(streamsTail)"
            ))
        }
        let trace = try JSONDecoder.revo.decode(GhidraDynamicTrace.self, from: data)
        let functionMatched = trace.function == functionName
            || trace.function == "_\(functionName)"
            || trace.function == lookupTarget
            || (lookupTarget.lowercased().hasPrefix("0x") && !trace.function.isEmpty)
        guard trace.schemaVersion == 1, trace.method == "Ghidra P-code emulator",
              functionMatched,
              !trace.events.isEmpty, trace.events.count <= maximumInstructions * 32,
              trace.instructionCount > 0, trace.instructionCount <= maximumInstructions,
              trace.executedImageRelativeOffsets.count == trace.instructionCount,
              trace.executedImageRelativeOffsets.first == trace.functionOffset,
              trace.events.contains(where: { $0.id == trace.criterionEventID }) else {
            throw error(UnbinL10n.t(
                "Ghidra P-code dynamic trace output is incomplete or exceeds limits.",
                "Ghidra P-code 动态追踪输出不完整或超出上限。"
            ))
        }
        try data.write(to: output, options: .atomic)
        return trace
    }

    static func preferredAnalysisArchitecture(_ architectures: [String]) -> String? {
        if architectures.contains("arm64") { return "arm64" }
        return architectures.first
    }

    static func isReusable(_ result: GhidraResult, expectedHash: String, architecture: String,
                           sliceSHA256: String, functionLimit: Int) -> Bool {
        guard result.schemaVersion == 1, result.sha256 == expectedHash,
              !result.program.isEmpty, !result.languageID.isEmpty, !result.compilerSpecID.isEmpty,
              result.functions.count <= functionLimit else { return false }
        if result.truncated, (result.requestedFunctionLimit ?? result.functions.count) < functionLimit {
            return false
        }
        let hasArchitectureIdentity = result.analysisArchitecture != nil || result.analysisSliceSHA256 != nil
        guard !hasArchitectureIdentity || (result.analysisArchitecture == architecture
            && result.analysisSliceSHA256 == sliceSHA256) else { return false }
        var offsets = Set<String>()
        for function in result.functions {
            guard !function.name.isEmpty, !function.entryAddress.isEmpty,
                  function.imageRelativeOffset.range(of: #"^0x[0-9A-Fa-f]+$"#, options: .regularExpression) != nil,
                  function.bodyBytes >= 0,
                  function.decompilationStatus == "decompiled" || function.decompilationStatus == "unavailable",
                  function.decompilationStatus != "decompiled" || !function.pseudocode.isEmpty,
                  offsets.insert(function.imageRelativeOffset.uppercased()).inserted else { return false }
        }
        return true
    }

    private static func restoreSourceLikeFiles(_ result: GhidraResult, in outputDirectory: URL) throws {
        try GhidraLargeBinarySupport.restoreSourceLikeFiles(result, in: outputDirectory)
    }

    private static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func error(_ message: String) -> NSError {
        NSError(domain: "unbin.Ghidra", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
