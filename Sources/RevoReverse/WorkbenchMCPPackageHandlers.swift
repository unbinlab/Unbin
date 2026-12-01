import Foundation

// MARK: - Static Facts, Package Format, Electron Module & Source Delivery Handlers

extension WorkbenchMCPServer {
    func handleInspectStaticFacts(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            if let existing = target.facts {
                return mcpToolSuccessResult(existing)
            }
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' has no registered binary path or static facts.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            do {
                let facts = try StaticAnalyzer.inspect(binaryURL)
                return mcpToolSuccessResult(facts)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .internalError,
                    message: "Static inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectPackageFormat(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' has no registered binary path.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let ext = binaryURL.pathExtension.lowercased()
            do {
                if ext == "asar" {
                    let report = try ElectronASARAnalyzer.inspectASAR(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if ext == "apk" {
                    let report = try AndroidAPKAnalyzer.inspectAPK(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if ext == "dex" {
                    let report = try AndroidAPKAnalyzer.inspectDEX(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if ext == "jar" {
                    let report = try JavaJARAnalyzer.inspectJAR(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if ext == "class" || JavaJARAnalyzer.isValidJavaClassHeader(at: binaryURL) {
                    let report = try JavaJARAnalyzer.inspectClassFile(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if ["exe", "dll", "sys"].contains(ext) || PECOFFAnalyzer.isValidPEHeader(at: binaryURL) {
                    if DotNetCILAnalyzer.isDotNetAssembly(at: binaryURL) {
                        let report = try DotNetCILAnalyzer.inspectAssembly(at: binaryURL)
                        return mcpToolSuccessResult(report)
                    }
                    let report = try PECOFFAnalyzer.inspectPE(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if ext == "snapshot" || FlutterDartAOTAnalyzer.isRawDartSnapshotHeader(at: binaryURL) || ((binaryURL.lastPathComponent == "libapp.so" || binaryURL.lastPathComponent == "App") && FlutterDartAOTAnalyzer.containsFlutterDartAOTMarkers(at: binaryURL)) {
                    let report = try FlutterDartAOTAnalyzer.inspect(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if ["elf", "so"].contains(ext) || ELFAnalyzer.isValidELFHeader(at: binaryURL) {
                    let report = try ELFAnalyzer.inspectELF(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if ext == "wasm" || WebAssemblyAnalyzer.isValidWasmHeader(at: binaryURL) {
                    let report = try WebAssemblyAnalyzer.inspectWasm(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if ext == "pyc" || PythonBytecodeAnalyzer.isValidPycHeader(at: binaryURL) {
                    let report = try PythonBytecodeAnalyzer.inspectPyc(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if binaryURL.lastPathComponent.lowercased() == "global-metadata.dat" || UnityIL2CPPAnalyzer.isValidIL2CPPMetadataHeader(at: binaryURL) {
                    let report = try UnityIL2CPPAnalyzer.inspectMetadata(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else if ["dtb", "fdt", "uimage", "squashfs"].contains(ext) || FirmwareImageAnalyzer.isValidFirmwareHeader(at: binaryURL) {
                    let report = try FirmwareImageAnalyzer.inspectFirmware(at: binaryURL)
                    return mcpToolSuccessResult(report)
                } else {
                    return mcpToolErrorResult(WorkbenchMCPStructuredError(
                        errorCode: .invalidArguments,
                        message: "Unsupported package format '.\(ext)' for unbin_inspect_package_format. Supported: .asar, .apk, .dex, .jar, .class, .exe, .dll, .sys (PE/COFF/.NET), .elf, .so (ELF), .wasm (WebAssembly), .pyc (Python Bytecode), global-metadata.dat (Unity IL2CPP), .dtb/.fdt/.uimage/.squashfs (Firmware).",
                        retryable: false,
                        targetID: target.id
                    ))
                }
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .internalError,
                    message: "Package format inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleAnalyzeElectronModules(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' has no registered binary path.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            guard binaryURL.pathExtension.lowercased() == "asar" else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "Target '\(target.id)' is not an Electron .asar archive.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            do {
                let report = try ElectronModuleCandidateExporter.analyzeModules(at: binaryURL)
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .internalError,
                    message: "Electron module analysis failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectSourceDeliveryPlan(arguments: [String: Any]) -> [String: Any] {
        let target: WorkbenchMCPTarget
        switch resolveTarget(from: arguments) {
        case .success(let resolved):
            target = resolved
        case .failure(let err):
            return mcpToolErrorResult(err)
        }
        guard let binaryURL = target.binaryURL else {
            return mcpToolErrorResult(WorkbenchMCPStructuredError(
                errorCode: .unavailableBackend,
                message: "Target '\(target.id)' has no registered binary path for source delivery inspection.",
                retryable: false,
                targetID: target.id
            ))
        }
        do {
            let manifest = try MultiLanguageSourceZipPackager.inspectDeliveryPlan(for: binaryURL)
            return mcpToolSuccessResult(manifest)
        } catch {
            return mcpToolErrorResult(WorkbenchMCPStructuredError(
                errorCode: .internalError,
                message: error.localizedDescription,
                retryable: false,
                targetID: target.id
            ))
        }
    }

    func handleCompareBinaries(arguments: [String: Any]) -> [String: Any] {
        guard let baselineID = arguments["baseline_target_id"] as? String, !baselineID.isEmpty,
              let candidateID = arguments["candidate_target_id"] as? String, !candidateID.isEmpty else {
            return mcpToolErrorResult(WorkbenchMCPStructuredError(
                errorCode: .invalidArguments,
                message: "Both 'baseline_target_id' and 'candidate_target_id' are required.",
                retryable: false,
                targetID: nil
            ))
        }

        let baselineTarget: WorkbenchMCPTarget
        switch resolveTarget(from: ["target_id": baselineID]) {
        case .success(let resolved): baselineTarget = resolved
        case .failure(let err): return mcpToolErrorResult(err)
        }

        let candidateTarget: WorkbenchMCPTarget
        switch resolveTarget(from: ["target_id": candidateID]) {
        case .success(let resolved): candidateTarget = resolved
        case .failure(let err): return mcpToolErrorResult(err)
        }

        let minConf = (arguments["minimum_confidence"] as? Double) ?? BinaryVersionComparator.defaultMinimumConfidence

        do {
            let baseFacts: FileFacts
            if let f = baselineTarget.facts {
                baseFacts = f
            } else if let url = baselineTarget.binaryURL {
                baseFacts = try StaticAnalyzer.inspect(url)
            } else if let bG = baselineTarget.ghidraResult, let cG = candidateTarget.ghidraResult {
                let fnOnly = BinaryVersionComparator.compareGhidraResults(
                    baseline: bG,
                    candidate: cG,
                    minimumMatchConfidence: minConf
                )
                return mcpToolSuccessResult(fnOnly)
            } else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(baselineTarget.id)' has no registered binary path or static facts.",
                    retryable: false,
                    targetID: baselineTarget.id
                ))
            }

            let candFacts: FileFacts
            if let f = candidateTarget.facts {
                candFacts = f
            } else if let url = candidateTarget.binaryURL {
                candFacts = try StaticAnalyzer.inspect(url)
            } else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(candidateTarget.id)' has no registered binary path or static facts.",
                    retryable: false,
                    targetID: candidateTarget.id
                ))
            }

            let report = BinaryVersionComparator.compareFacts(
                baseline: baseFacts,
                candidate: candFacts,
                baselineGhidra: baselineTarget.ghidraResult,
                candidateGhidra: candidateTarget.ghidraResult,
                minimumMatchConfidence: minConf
            )
            return mcpToolSuccessResult(report)
        } catch {
            return mcpToolErrorResult(WorkbenchMCPStructuredError(
                errorCode: .internalError,
                message: "Binary comparison failed: \(error.localizedDescription)",
                retryable: false,
                targetID: baselineTarget.id
            ))
        }
    }

    func handleListUnknowns(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            let baseEntries = target.unknownLedger?.entries ?? ReconstructionCoverageEvaluator.deriveImplicitUnknowns(
                targetName: target.name,
                facts: target.facts,
                ghidraResult: target.ghidraResult
            )
            let statusFilter = (arguments["status"] as? String).flatMap(UnknownEntryStatus.init(rawValue:))
            let severityFilter = (arguments["severity"] as? String).flatMap(UnknownSeverity.init(rawValue:))
            let filtered = baseEntries.filter { entry in
                if let statusFilter, entry.status != statusFilter { return false }
                if let severityFilter, entry.severity != severityFilter { return false }
                return true
            }
            struct UnknownListPayload: Codable {
                var targetID: String
                var targetName: String
                var targetSHA256: String
                var totalCount: Int
                var entries: [UnknownEntry]
                enum CodingKeys: String, CodingKey {
                    case targetID = "target_id"
                    case targetName = "target_name"
                    case targetSHA256 = "target_sha256"
                    case totalCount = "total_count"
                    case entries
                }
            }
            return mcpToolSuccessResult(UnknownListPayload(
                targetID: target.id,
                targetName: target.name,
                targetSHA256: target.sha256,
                totalCount: filtered.count,
                entries: filtered
            ))
        }
    }

    func handleEvaluateReconstructionCoverage(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            let report = ReconstructionCoverageEvaluator.evaluate(
                targetName: target.name,
                facts: target.facts,
                ghidraResult: target.ghidraResult,
                unknownLedger: target.unknownLedger
            )
            return mcpToolSuccessResult(report)
        }
    }

    func handleInspectEvidenceBundle(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            let coverage = ReconstructionCoverageEvaluator.evaluate(
                targetName: target.name,
                facts: target.facts,
                ghidraResult: target.ghidraResult,
                unknownLedger: target.unknownLedger
            )
            struct EvidenceBundlePreview: Codable {
                var schema: String
                var targetID: String
                var targetName: String
                var targetSHA256: String
                var nonExecutionGuarantee: Bool
                var readinessTier: String
                var openUnknownCount: Int
                var criticalUnknownCount: Int
                var hasStaticFacts: Bool
                var hasGhidraAnalysis: Bool
                var hasAttachedUnknownLedger: Bool
                enum CodingKeys: String, CodingKey {
                    case schema
                    case targetID = "target_id"
                    case targetName = "target_name"
                    case targetSHA256 = "target_sha256"
                    case nonExecutionGuarantee = "non_execution_guarantee"
                    case readinessTier = "readiness_tier"
                    case openUnknownCount = "open_unknown_count"
                    case criticalUnknownCount = "critical_unknown_count"
                    case hasStaticFacts = "has_static_facts"
                    case hasGhidraAnalysis = "has_ghidra_analysis"
                    case hasAttachedUnknownLedger = "has_attached_unknown_ledger"
                }
            }
            return mcpToolSuccessResult(EvidenceBundlePreview(
                schema: PortableEvidenceBundleManifest.currentSchema,
                targetID: target.id,
                targetName: target.name,
                targetSHA256: coverage.targetSHA256,
                nonExecutionGuarantee: true,
                readinessTier: coverage.readinessTier,
                openUnknownCount: coverage.openUnknownCount,
                criticalUnknownCount: coverage.criticalUnknownCount,
                hasStaticFacts: target.facts != nil,
                hasGhidraAnalysis: target.ghidraResult != nil,
                hasAttachedUnknownLedger: target.unknownLedger != nil
            ))
        }
    }

    func handleInspectGoRustBinary(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached binary file for Go/Rust static inspection.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            do {
                let report = try GoRustBinaryAnalyzer.inspect(url: binaryURL)
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .internalError,
                    message: "Go/Rust static inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectAppleArtifacts(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached file for Apple artifact inspection.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let kind = (arguments["artifact_kind"] as? String) ?? "auto"
            do {
                let report = try AppleArtifactsAnalyzer.inspect(url: binaryURL, kind: kind)
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .internalError,
                    message: "Apple artifact inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectSQLiteDatabase(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached SQLite database file.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let maxTables = (arguments["max_tables"] as? Int) ?? 64
            let maxSampleRows = (arguments["max_sample_rows"] as? Int) ?? 0
            do {
                let report = try SQLiteArtifactAnalyzer.inspect(
                    url: binaryURL,
                    maxTables: maxTables,
                    maxSampleRows: maxSampleRows
                )
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .internalError,
                    message: "SQLite database static inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectPacketCapture(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached packet capture file.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let maxPackets = intArgument(arguments["max_packets"], default: 64)
            do {
                let report = try PacketCaptureAnalyzer.inspect(url: binaryURL, maxPackets: maxPackets)
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .internalError,
                    message: "Packet capture static inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectBinaryBytes(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached binary file for byte inspection.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let operation = ((arguments["operation"] as? String) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            let parsedVA = parseUInt64Argument(arguments["virtual_address"])
            do {
                switch operation {
                case "read_bytes":
                    let offset = arguments["offset"] != nil ? intArgument(arguments["offset"], default: 0) : nil
                    let length = intArgument(arguments["length"], default: 64)
                    let result = try BinaryByteInspector.readBytes(
                        url: binaryURL,
                        offset: offset,
                        virtualAddress: parsedVA,
                        length: length
                    )
                    return mcpToolSuccessResult(result)
                case "search_bytes":
                    let pattern = (arguments["pattern"] as? String) ?? ""
                    let maxHits = intArgument(arguments["max_hits"], default: 64)
                    let result = try BinaryByteInspector.searchBytes(
                        url: binaryURL,
                        hexPattern: pattern,
                        maxHits: maxHits
                    )
                    return mcpToolSuccessResult(result)
                case "entropy":
                    let windowSize = intArgument(arguments["window_size"], default: 4096)
                    let result = try BinaryByteInspector.inspectEntropy(
                        url: binaryURL,
                        windowSize: windowSize
                    )
                    return mcpToolSuccessResult(result)
                case "address_to_offset":
                    guard let va = parsedVA else {
                        return mcpToolErrorResult(WorkbenchMCPStructuredError(
                            errorCode: .invalidArguments,
                            message: "Missing or invalid 'virtual_address' for address_to_offset.",
                            retryable: false,
                            targetID: target.id
                        ))
                    }
                    let result = try BinaryByteInspector.translateAddressToOffset(url: binaryURL, virtualAddress: va)
                    return mcpToolSuccessResult(result)
                case "offset_to_address":
                    guard arguments["offset"] != nil else {
                        return mcpToolErrorResult(WorkbenchMCPStructuredError(
                            errorCode: .invalidArguments,
                            message: "Missing 'offset' for offset_to_address.",
                            retryable: false,
                            targetID: target.id
                        ))
                    }
                    let off = UInt64(max(0, intArgument(arguments["offset"], default: 0)))
                    let result = try BinaryByteInspector.translateOffsetToAddress(url: binaryURL, fileOffset: off)
                    return mcpToolSuccessResult(result)
                default:
                    throw BinaryByteInspectorError.invalidOperation(operation)
                }
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "Binary byte inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    private func parseUInt64Argument(_ value: Any?) -> UInt64? {
        if let n = value as? UInt64 { return n }
        if let n = value as? Int, n >= 0 { return UInt64(n) }
        if let n = value as? NSNumber, n.int64Value >= 0 { return UInt64(n.int64Value) }
        if let raw = value as? String {
            let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if s.hasPrefix("0x") || s.hasPrefix("0X") {
                return UInt64(s.dropFirst(2), radix: 16)
            }
            return UInt64(s, radix: 10)
        }
        return nil
    }

    func handleInspectAppleUIResources(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached file for Apple UI resource inspection.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let mode = (arguments["mode"] as? String) ?? "auto"
            let maxItems = intArgument(arguments["max_items"], default: 128)
            do {
                let report = try AppleUIResourceAnalyzer.inspect(
                    fileURL: binaryURL,
                    mode: mode,
                    maxItems: maxItems
                )
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "Apple UI resource inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectKernelModule(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached file for kernel module inspection.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let mode = (arguments["mode"] as? String) ?? "auto"
            let maxItems = intArgument(arguments["max_items"], default: 128)
            do {
                let report = try KernelModuleAnalyzer.inspect(
                    fileURL: binaryURL,
                    mode: mode,
                    maxItems: maxItems
                )
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "Kernel module inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectPEDeep(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached PE/COFF file for deep inspection.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let mode = (arguments["mode"] as? String) ?? "auto"
            let maxItems = intArgument(arguments["max_items"], default: 128)
            do {
                let report = try PECOFFDeepInspector.inspect(
                    fileURL: binaryURL,
                    mode: mode,
                    maxItems: maxItems
                )
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "PE deep inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectErlangBEAM(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached BEAM file for inspection.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let maxItems = intArgument(arguments["max_items"], default: 128)
            do {
                let report = try ErlangBEAMAnalyzer.inspect(fileURL: binaryURL, maxItems: maxItems)
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "Erlang BEAM inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectEVMInterface(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached EVM bytecode file for inspection.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let maxItems = intArgument(arguments["max_items"], default: 128)
            do {
                let report = try EVMBytecodeAnalyzer.inspect(fileURL: binaryURL, maxItems: maxItems)
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "EVM interface inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectModelArtifact(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached model artifact file for inspection.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            let maxItems = intArgument(arguments["max_items"], default: 128)
            do {
                let report = try ModelArtifactAnalyzer.inspect(at: binaryURL, maxItems: maxItems)
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "Model artifact inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleInspectAPKSignature(arguments: [String: Any]) -> [String: Any] {
        switch resolveTarget(from: arguments) {
        case .failure(let err):
            return mcpToolErrorResult(err)
        case .success(let target):
            guard let binaryURL = target.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Target '\(target.id)' does not have an attached APK file for signature inspection.",
                    retryable: false,
                    targetID: target.id
                ))
            }
            do {
                let report = try APKSignatureAnalyzer.inspect(at: binaryURL)
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "APK signature inspection failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: target.id
                ))
            }
        }
    }

    func handleCompareWasmInterfaces(arguments: [String: Any]) -> [String: Any] {
        guard let baselineID = arguments["baseline_target_id"] as? String,
              let candidateID = arguments["candidate_target_id"] as? String,
              !baselineID.isEmpty, !candidateID.isEmpty else {
            return mcpToolErrorResult(WorkbenchMCPStructuredError(
                errorCode: .invalidArguments,
                message: "Both 'baseline_target_id' and 'candidate_target_id' are required.",
                retryable: false,
                targetID: nil
            ))
        }
        let baseResult = resolveTarget(from: ["target_id": baselineID])
        let candResult = resolveTarget(from: ["target_id": candidateID])
        switch (baseResult, candResult) {
        case (.failure(let err), _):
            return mcpToolErrorResult(err)
        case (_, .failure(let err)):
            return mcpToolErrorResult(err)
        case (.success(let baseTarget), .success(let candTarget)):
            guard let baseURL = baseTarget.binaryURL, let candURL = candTarget.binaryURL else {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .unavailableBackend,
                    message: "Both targets must have attached .wasm files for WebAssembly interface comparison.",
                    retryable: false,
                    targetID: baselineID
                ))
            }
            do {
                let report = try WebAssemblyInterfaceComparator.compare(
                    baselineURL: baseURL,
                    candidateURL: candURL
                )
                return mcpToolSuccessResult(report)
            } catch {
                return mcpToolErrorResult(WorkbenchMCPStructuredError(
                    errorCode: .invalidArguments,
                    message: "WebAssembly interface comparison failed: \(error.localizedDescription)",
                    retryable: false,
                    targetID: baselineID
                ))
            }
        }
    }
}
