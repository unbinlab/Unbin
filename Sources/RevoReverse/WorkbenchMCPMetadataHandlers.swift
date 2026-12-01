import Foundation

// MARK: - Protocol, Capability, AI Provider & Feasibility Tool Handlers

extension WorkbenchMCPServer {
    func handleServerInfo() -> [String: Any] {
        let info = WorkbenchMCPServerInfo(
            serverName: Self.serverName,
            serverVersion: Self.serverVersion,
            schemaVersion: Self.schemaVersion,
            supportedProtocolVersions: Self.supportedProtocolVersions,
            permissions: WorkbenchMCPPermissions(),
            registeredTargetCount: targets.count,
            supportedFormats: [
                "Mach-O (arm64/arm64e/x86_64/armv7/fat)",
                "ELF (x86/x86_64/arm32/arm64)",
                "PE/COFF (x86/x86_64/arm64)",
                "iOS IPA",
                "Electron ASAR",
                "Android APK/DEX",
                "Java JAR/class",
                ".NET/CIL & Unity Mono",
                "Ghidra JSON export"
            ]
        )
        return mcpToolSuccessResult(info)
    }

    func handleProtocolContract() -> [String: Any] {
        struct UntrustedDataIsolationContract: Codable {
            var fenceTag: String
            var promptInjectionDetectionEnabled: Bool
            var arbitraryFilesystemPathsBlocked: Bool
            var targetExecutionBlocked: Bool
            var remoteNetworkBlocked: Bool

            enum CodingKeys: String, CodingKey {
                case fenceTag = "fence_tag"
                case promptInjectionDetectionEnabled = "prompt_injection_detection_enabled"
                case arbitraryFilesystemPathsBlocked = "arbitrary_filesystem_paths_blocked"
                case targetExecutionBlocked = "target_execution_blocked"
                case remoteNetworkBlocked = "remote_network_blocked"
            }
        }
        struct ProtocolContractResponse: Codable {
            var serverName: String
            var serverVersion: String
            var mcpProtocolVersions: [String]
            var cliSchemaVersion: Int
            var sdkContractVersion: String
            var pluginContractVersion: Int
            var permissions: WorkbenchMCPPermissions
            var untrustedDataIsolation: UntrustedDataIsolationContract
            var toolCount: Int
            var cliSubcommands: [String]
            var registeredPlugins: [BackendPluginDescriptor]

            enum CodingKeys: String, CodingKey {
                case serverName = "server_name"
                case serverVersion = "server_version"
                case mcpProtocolVersions = "mcp_protocol_versions"
                case cliSchemaVersion = "cli_schema_version"
                case sdkContractVersion = "sdk_contract_version"
                case pluginContractVersion = "plugin_contract_version"
                case permissions
                case untrustedDataIsolation = "untrusted_data_isolation"
                case toolCount = "tool_count"
                case cliSubcommands = "cli_subcommands"
                case registeredPlugins = "registered_plugins"
            }
        }
        let contract = ProtocolContractResponse(
            serverName: Self.serverName,
            serverVersion: Self.serverVersion,
            mcpProtocolVersions: Self.supportedProtocolVersions,
            cliSchemaVersion: Self.schemaVersion,
            sdkContractVersion: "1.0.0",
            pluginContractVersion: UnifiedAnalysisArtifact.currentSchemaVersion,
            permissions: WorkbenchMCPPermissions(),
            untrustedDataIsolation: UntrustedDataIsolationContract(
                fenceTag: "UNTRUSTED_BINARY_DATA",
                promptInjectionDetectionEnabled: true,
                arbitraryFilesystemPathsBlocked: true,
                targetExecutionBlocked: true,
                remoteNetworkBlocked: true
            ),
            toolCount: Self.toolDefinitions().count,
            cliSubcommands: WorkbenchMCPCLI.supportedSubcommands,
            registeredPlugins: BackendPluginRegistry.shared.descriptors()
        )
        return mcpToolSuccessResult(contract)
    }

    func handleIsolateUntrustedExcerpt(arguments: [String: Any]) -> [String: Any] {
        let rawText = (arguments["text"] as? String) ?? ""
        let sourceLabel = (arguments["source"] as? String) ?? "binary_artifact"
        let hits = WorkbenchPromptSanitizer.detectInjectionWarnings(in: rawText)
        let fenced = WorkbenchPromptSanitizer.wrapUntrustedData(rawText)
        struct IsolatedExcerptResponse: Codable {
            var source: String
            var injectionPatternsDetected: [String]
            var isSuspicious: Bool
            var isolatedPayload: String

            enum CodingKeys: String, CodingKey {
                case source
                case injectionPatternsDetected = "injection_patterns_detected"
                case isSuspicious = "is_suspicious"
                case isolatedPayload = "isolated_payload"
            }
        }
        return mcpToolSuccessResult(IsolatedExcerptResponse(
            source: sourceLabel,
            injectionPatternsDetected: hits,
            isSuspicious: !hits.isEmpty,
            isolatedPayload: fenced
        ))
    }

    func handleGetCapabilityMatrix() -> [String: Any] {
        struct CapabilityMatrixResponse: Codable {
            var schemaVersion: Int
            var hostPlatform: HostPlatformInfo
            var registeredBackends: [BackendPluginDescriptor]
            var matrix: [CapabilityMatrixEntry]

            enum CodingKeys: String, CodingKey {
                case schemaVersion = "schema_version"
                case hostPlatform = "host_platform"
                case registeredBackends = "registered_backends"
                case matrix
            }
        }
        let payload = CapabilityMatrixResponse(
            schemaVersion: UnifiedAnalysisArtifact.currentSchemaVersion,
            hostPlatform: .current,
            registeredBackends: BackendPluginRegistry.shared.descriptors(),
            matrix: BackendPluginRegistry.capabilityMatrix()
        )
        return mcpToolSuccessResult(payload)
    }

    func handleListAIProviderCapabilities() -> [String: Any] {
        struct AIProviderCatalogResponse: Codable {
            var providers: [AIProviderCapabilities]
            var keychainRequiredForRemote: Bool
            var remoteAuthorizationRequiredByDefault: Bool

            enum CodingKeys: String, CodingKey {
                case providers
                case keychainRequiredForRemote = "keychain_required_for_remote"
                case remoteAuthorizationRequiredByDefault = "remote_authorization_required_by_default"
            }
        }
        let payload = AIProviderCatalogResponse(
            providers: AIProviderRegistry.shared.allCapabilitiesCatalog(),
            keychainRequiredForRemote: true,
            remoteAuthorizationRequiredByDefault: true
        )
        return mcpToolSuccessResult(payload)
    }

    func handleEvaluateCrossBuildFeasibility(arguments: [String: Any]) -> [String: Any] {
        let formatRaw = (arguments["format"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? "macho"
        let archRaw = (arguments["architecture"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? "arm64"
        guard let format = TargetBinaryFormat(rawValue: formatRaw) else {
            return mcpToolErrorResult(WorkbenchMCPStructuredError(
                errorCode: .invalidArguments,
                message: "Unsupported format '\(formatRaw)'. Expected one of: macho, elf, pe_coff.",
                retryable: false,
                targetID: nil
            ))
        }
        let arch = TargetArchitecture.parse(archRaw)
        let inventory = HostCrossToolchainInventory.probe()
        let report = CrossTargetBuildFeasibilityEvaluator.evaluate(
            format: format,
            architecture: arch,
            inventory: inventory
        )
        return mcpToolSuccessResult(report)
    }

    func handleAssessCrossPlatformFeasibility() -> [String: Any] {
        mcpToolSuccessResult(CrossPlatformCoreFeasibilityAnalyzer.assess())
    }
}
