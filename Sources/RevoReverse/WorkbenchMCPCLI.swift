import Foundation

// MARK: - CLI & Stdio Runner

enum WorkbenchMCPCLI {
    static let supportedSubcommands: [String] = [
        "capabilities",
        "protocol-contract",
        "capability-matrix",
        "ai-providers",
        "list-targets",
        "overview",
        "search-functions",
        "function-detail",
        "search-strings",
        "call-graph",
        "macho-evidence",
        "static-facts",
        "package-format",
        "electron-modules",
        "cross-build-feasibility",
        "recover-build",
        "export-source-zip",
        "export-ghidra",
        "ghidra-interop",
        "check-environment",
        "doctor"
    ]

    /// Checks whether the process was invoked in headless `mcp`, `cli`, or `agent` mode.
    static func shouldHandle(arguments: [String]) -> Bool {
        guard arguments.count >= 2 else { return false }
        let mode = arguments[1]
        return mode == "mcp" || mode == "--mcp"
            || mode == "cli" || mode == "--cli"
            || mode == "agent" || mode == "--agent"
    }

    /// Runs headless MCP, CLI, or Agent mode and returns the process exit code.
    static func run(arguments: [String]) async -> Int32 {
        guard arguments.count >= 2 else { return 2 }
        let mode = arguments[1]
        let rest = Array(arguments.dropFirst(2))

        if mode == "mcp" || mode == "--mcp" {
            return await runMCPServer(args: rest)
        } else if mode == "cli" || mode == "--cli" {
            return await runCLI(args: rest)
        } else if mode == "agent" || mode == "--agent" {
            return await AgentCLI.runAsync(args: rest)
        }
        return 2
    }

    static func loadTargets(from args: [String]) async throws -> [WorkbenchMCPTarget] {
        var targets: [WorkbenchMCPTarget] = []
        var ghidraPath: String?
        var binaryPath: String?
        var factsPath: String?
        var targetID = "default"
        var projectRootPath: String?

        var i = 0
        while i < args.count {
            let arg = args[i]
            if arg == "--ghidra-json", i + 1 < args.count {
                ghidraPath = args[i + 1]; i += 2
            } else if arg == "--binary", i + 1 < args.count {
                binaryPath = args[i + 1]; i += 2
            } else if arg == "--facts-json", i + 1 < args.count {
                factsPath = args[i + 1]; i += 2
            } else if arg == "--target-id", i + 1 < args.count {
                targetID = args[i + 1]; i += 2
            } else if arg == "--project-root", i + 1 < args.count {
                projectRootPath = args[i + 1]; i += 2
            } else {
                i += 1
            }
        }

        if let projectRootPath {
            let rootURL = URL(fileURLWithPath: projectRootPath, isDirectory: true)
            let loaded = try await MainActor.run { () -> [WorkbenchMCPTarget] in
                let store = ProjectStore(root: rootURL)
                defer { try? store.close() }
                let projects = try store.all()
                return try projects.map { project in
                    let annotations = try store.annotations(forProjectID: project.id)
                    let annDict = Dictionary(
                        annotations.map { ($0.targetAddress, $0) },
                        uniquingKeysWith: { first, _ in first }
                    )
                    let projectDir = URL(fileURLWithPath: project.sourcePath).deletingLastPathComponent()
                    let ghidraCandidates = [
                        projectDir.appendingPathComponent("Analysis/Ghidra/functions.json"),
                        rootURL.appendingPathComponent(project.id).appendingPathComponent("Analysis/Ghidra/functions.json"),
                        rootURL.appendingPathComponent(project.id).appendingPathComponent("ghidra_export.json")
                    ]
                    let ghidraURL = ghidraCandidates.first { FileManager.default.fileExists(atPath: $0.path) }
                    let ghidra: GhidraResult? = ghidraURL.flatMap { url in
                        (try? Data(contentsOf: url)).flatMap {
                            try? JSONDecoder.revo.decode(GhidraResult.self, from: $0)
                        }
                    }
                    return WorkbenchMCPTarget(
                        id: project.id,
                        name: project.name,
                        binaryURL: URL(fileURLWithPath: project.sourcePath),
                        facts: project.facts,
                        ghidraResult: ghidra,
                        annotations: annDict,
                        sourceKind: "project_store"
                    )
                }
            }
            targets.append(contentsOf: loaded)
        }

        if ghidraPath != nil || binaryPath != nil || factsPath != nil {
            var ghidraResult: GhidraResult?
            if let ghidraPath {
                let data = try Data(contentsOf: URL(fileURLWithPath: ghidraPath))
                ghidraResult = try JSONDecoder.revo.decode(GhidraResult.self, from: data)
            }
            var facts: FileFacts?
            if let factsPath {
                let data = try Data(contentsOf: URL(fileURLWithPath: factsPath))
                facts = try JSONDecoder.revo.decode(FileFacts.self, from: data)
            }
            let binaryURL = binaryPath.map { URL(fileURLWithPath: $0) }
            let name = binaryURL?.lastPathComponent
                ?? ghidraPath.map { URL(fileURLWithPath: $0).lastPathComponent }
                ?? targetID
            targets.append(WorkbenchMCPTarget(
                id: targetID,
                name: name,
                binaryURL: binaryURL,
                facts: facts,
                ghidraResult: ghidraResult,
                annotations: [:],
                sourceKind: ghidraResult != nil ? "ghidra_json" : "binary"
            ))
        }

        return targets
    }

    private static func runMCPServer(args: [String]) async -> Int32 {
        let targets: [WorkbenchMCPTarget]
        do {
            targets = try await loadTargets(from: args)
        } catch {
            let errLine = "{\"error\":\"Failed to load targets: \(error.localizedDescription)\"}\n"
            FileHandle.standardError.write(Data(errLine.utf8))
            return 1
        }

        let server = WorkbenchMCPServer(targets: targets)
        while let line = readLine(strippingNewline: true) {
            if let response = await server.handleJSONRPCLine(line) {
                FileHandle.standardOutput.write(Data((response + "\n").utf8))
            }
        }
        return 0
    }

    private static func runCLI(args: [String]) async -> Int32 {
        guard let subcommand = args.first else {
            let msg = "Usage: RevoReverse cli <\(supportedSubcommands.joined(separator: "|"))> [options]\n"
            FileHandle.standardError.write(Data(msg.utf8))
            return 2
        }

        let rest = Array(args.dropFirst())
        if subcommand == "recover-build" {
            return HeadlessRecoverBuildRunner.runCLI(args: rest)
        }
        if subcommand == "export-source-zip" {
            return await SourceZipExportCLI.runCLI(args: rest)
        }
        if subcommand == "export-ghidra" {
            return runExportGhidraCLI(args: rest)
        }
        if subcommand == "ghidra-interop" {
            return GhidraRoundTripInteropCLI.runCLI(args: rest)
        }
        if subcommand == "check-environment" || subcommand == "doctor" {
            return EnvironmentDiagnostics.runCLI(args: rest)
        }
        let targets: [WorkbenchMCPTarget]
        do {
            targets = try await loadTargets(from: rest)
        } catch {
            let err = WorkbenchMCPStructuredError(errorCode: .internalError, message: error.localizedDescription, retryable: false, targetID: nil)
            if let data = try? JSONEncoder().encode(err) {
                FileHandle.standardOutput.write(data)
                FileHandle.standardOutput.write(Data("\n".utf8))
            }
            return 1
        }

        let server = WorkbenchMCPServer(targets: targets)
        guard let toolName = toolName(forCLISubcommand: subcommand) else {
            let err = WorkbenchMCPStructuredError(errorCode: .unknownTool, message: "Unknown CLI subcommand '\(subcommand)'.", retryable: false, targetID: nil)
            if let data = try? JSONEncoder().encode(err) {
                FileHandle.standardOutput.write(data)
                FileHandle.standardOutput.write(Data("\n".utf8))
            }
            return 2
        }

        let toolArgs = parseCLIToolArguments(from: rest)
        let argsData = (try? JSONSerialization.data(withJSONObject: toolArgs)) ?? Data("{}".utf8)
        let (isError, text) = await server.callToolForCLI(name: toolName, argumentsJSON: argsData)
        FileHandle.standardOutput.write(Data((text + "\n").utf8))
        return isError ? 1 : 0
    }

    private static func toolName(forCLISubcommand subcommand: String) -> String? {
        switch subcommand {
        case "capabilities": return "unbin_server_info"
        case "protocol-contract": return "unbin_protocol_contract"
        case "capability-matrix": return "unbin_get_capability_matrix"
        case "ai-providers": return "unbin_list_ai_provider_capabilities"
        case "list-targets": return "unbin_list_targets"
        case "overview": return "unbin_get_target_overview"
        case "search-functions": return "unbin_search_functions"
        case "function-detail": return "unbin_get_function_detail"
        case "search-strings": return "unbin_search_strings"
        case "call-graph": return "unbin_get_call_graph"
        case "macho-evidence": return "unbin_correlate_macho_evidence"
        case "static-facts": return "unbin_inspect_static_facts"
        case "package-format": return "unbin_inspect_package_format"
        case "electron-modules": return "unbin_analyze_electron_modules"
        case "cross-build-feasibility": return "unbin_evaluate_cross_build_feasibility"
        case "delivery-plan": return "unbin_inspect_source_delivery_plan"
        case "cross-platform-feasibility": return "unbin_assess_cross_platform_feasibility"
        default: return nil
        }
    }

    private static func parseCLIToolArguments(from rest: [String]) -> [String: Any] {
        var toolArgs: [String: Any] = [:]
        var i = 0
        while i < rest.count {
            let flag = rest[i]
            let next: String? = (i + 1 < rest.count) ? rest[i + 1] : nil
            switch flag {
            case "--target":
                if let next { toolArgs["target_id"] = next; i += 2 } else { i += 1 }
            case "--query":
                if let next { toolArgs["query"] = next; i += 2 } else { i += 1 }
            case "--filter":
                if let next { toolArgs["filter"] = next; i += 2 } else { i += 1 }
            case "--offset":
                if let next, let n = Int(next) { toolArgs["offset"] = n; i += 2 } else { i += 1 }
            case "--limit":
                if let next, let n = Int(next) { toolArgs["limit"] = n; i += 2 } else { i += 1 }
            case "--address":
                if let next { toolArgs["entry_address"] = next; i += 2 } else { i += 1 }
            case "--max-chars":
                if let next, let n = Int(next) { toolArgs["max_chars"] = n; i += 2 } else { i += 1 }
            case "--direction":
                if let next { toolArgs["direction"] = next; i += 2 } else { i += 1 }
            case "--depth":
                if let next, let n = Int(next) { toolArgs["depth"] = n; i += 2 } else { i += 1 }
            case "--no-pseudocode":
                toolArgs["include_pseudocode"] = false; i += 1
            case "--ghidra-json", "--binary", "--facts-json", "--target-id", "--project-root":
                i += 2
            default:
                i += 1
            }
        }
        return toolArgs
    }

    private static func runExportGhidraCLI(args: [String]) -> Int32 {
        var binaryPath: String?
        var outputJSONPath: String?
        var functionLimit = 3000
        var i = 0
        while i < args.count {
            let arg = args[i]
            if arg == "--binary", i + 1 < args.count {
                binaryPath = args[i + 1]; i += 2
            } else if arg == "--output-json", i + 1 < args.count {
                outputJSONPath = args[i + 1]; i += 2
            } else if arg == "--function-limit", i + 1 < args.count, let lim = Int(args[i + 1]) {
                functionLimit = max(1, min(20_000, lim)); i += 2
            } else {
                i += 1
            }
        }
        guard let binaryPath, !binaryPath.isEmpty, let outputJSONPath, !outputJSONPath.isEmpty else {
            let msg = #"{"error":"Usage: RevoReverse cli export-ghidra --binary <path> --output-json <path> [--function-limit N]"}"# + "\n"
            FileHandle.standardError.write(Data(msg.utf8))
            return 2
        }
        let binaryURL = URL(fileURLWithPath: binaryPath).standardizedFileURL
        let outputJSONURL = URL(fileURLWithPath: outputJSONPath).standardizedFileURL
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-ghidra-export-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        do {
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
            let result = try GhidraAdapter.analyze(binaryURL, outputDirectory: tempDir, functionLimit: functionLimit)
            try FileManager.default.createDirectory(at: outputJSONURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            let data = try JSONEncoder.revo.encode(result)
            try data.write(to: outputJSONURL, options: .atomic)
            let summary: [String: Any] = [
                "output_json": outputJSONURL.path,
                "program": result.program,
                "sha256": result.sha256,
                "function_count": result.functions.count,
                "string_count": result.strings?.count ?? 0,
                "truncated": result.truncated
            ]
            let summaryData = try JSONSerialization.data(withJSONObject: summary, options: [.sortedKeys])
            FileHandle.standardOutput.write(summaryData)
            FileHandle.standardOutput.write(Data("\n".utf8))
            return 0
        } catch {
            let errObj = ["error": error.localizedDescription]
            if let data = try? JSONSerialization.data(withJSONObject: errObj) {
                FileHandle.standardError.write(data)
                FileHandle.standardError.write(Data("\n".utf8))
            }
            return 1
        }
    }
}
