import Foundation

struct IntakeSkillResult {
    var facts: FileFacts
    var skillID: String
    var version: String
    var objectiveC: ObjectiveCMetadataResult?
    var objectiveCSkillID: String?
    var objectiveCSkillVersion: String?
    var resourceInventory: ResourceInventory?
    var resourceSkillID: String?
    var resourceSkillVersion: String?
    var architectureAssessment: BinaryArchitectureAssessment
    var architectureSkillID: String
    var architectureSkillVersion: String

    var completedStage: String { "Skill：\(skillID)" }

    func evidence(projectID: String) -> Evidence {
        Evidence(
            kind: .derived,
            title: "\(skillID) 文件检查完成",
            detail: "\(facts.architectures.joined(separator: ", "))；\(facts.dependencies.count) 个依赖；\(facts.symbols.count) 个符号；\(facts.objectiveCClasses.count) 个 Objective-C 类。\(facts.warnings.isEmpty ? "" : "解析器记录了 \(facts.warnings.count) 条警告。")",
            source: "SkillExecutor / \(skillID)",
            provenance: EvidenceProvenance(
                projectID: projectID,
                binarySHA256: facts.sha256,
                imageUUID: facts.imageUUID,
                architecture: facts.architectures.first,
                tool: skillID,
                toolVersion: version
            )
        )
    }

    func objectiveCEvidence(projectID: String, intakeEvidenceID: String) -> Evidence? {
        guard let objectiveC, let objectiveCSkillID, let objectiveCSkillVersion else { return nil }
        return Evidence(
            kind: .derived,
            title: "Objective-C 元数据恢复完成",
            detail: "从 intake 结果的可见元数据中恢复 \(objectiveC.classes.count) 个类、\(objectiveC.selectors.count) 个 selector、\(objectiveC.methods.count) 个方法符号。\(objectiveC.classes.isEmpty && objectiveC.selectors.isEmpty && objectiveC.methods.isEmpty ? "未检测到可见的 Objective-C 元数据；符号剥离或其他编译方式仍可能隐藏相关代码。" : "")\(objectiveC.warnings.isEmpty ? "" : "复用 intake 结果中的 \(objectiveC.warnings.count) 条解析警告。")",
            source: "SkillExecutor / \(objectiveCSkillID) v\(objectiveCSkillVersion)；复用 intake 结果，未重复解析二进制",
            provenance: EvidenceProvenance(
                projectID: projectID,
                binarySHA256: objectiveC.binarySHA256,
                imageUUID: objectiveC.imageUUID,
                architecture: objectiveC.architecture,
                tool: objectiveCSkillID,
                toolVersion: objectiveCSkillVersion,
                relatedEvidenceIDs: [intakeEvidenceID]
            )
        )
    }

    func resourceEvidence(projectID: String, intakeEvidenceID: String) -> Evidence? {
        guard let resourceInventory, let resourceSkillID, let resourceSkillVersion else { return nil }
        let categories = resourceInventory.categories.map { category in
            let examples = category.examples.isEmpty ? "" : "；示例：\(category.examples.joined(separator: "、"))"
            return "\(category.name)：\(category.count)\(examples)"
        }.joined(separator: "\n")
        let detail = "从 IPA Intake 的资源路径清单分类 \(resourceInventory.indexedCount)/\(resourceInventory.sourceCount) 项；忽略 \(resourceInventory.ignoredUnsafePathCount) 个不安全路径。\(categories.isEmpty ? "没有可分类资源。" : "\n\(categories)")\n清单 SHA-256：\(resourceInventory.inventorySHA256)"
        return Evidence(
            kind: .derived,
            title: "IPA 资源发现完成",
            detail: detail,
            source: "SkillExecutor / \(resourceSkillID) v\(resourceSkillVersion)；复用 Intake 清单，未读取资源内容",
            provenance: EvidenceProvenance(
                projectID: projectID,
                binarySHA256: resourceInventory.binarySHA256,
                tool: resourceSkillID,
                toolVersion: resourceSkillVersion,
                relatedEvidenceIDs: [intakeEvidenceID]
            )
        )
    }

    func architectureEvidence(projectID: String, intakeEvidenceID: String) -> Evidence {
        let architectures = architectureAssessment.architectures.joined(separator: ", ")
        let detail = "格式：\(architectureAssessment.format)；平台：\(architectureAssessment.platform)；架构：\(architectures)；主架构：\(architectureAssessment.primaryArchitecture ?? "未识别")；\(architectureAssessment.isUniversal ? "通用二进制" : "单一架构").\n静态路线：\(architectureAssessment.staticAnalysisRoute)。\n执行评估：\(architectureAssessment.executionAssessment)"
        return Evidence(
            kind: .derived,
            title: "二进制架构路线已识别",
            detail: detail,
            source: "SkillExecutor / \(architectureSkillID) v\(architectureSkillVersion)；复用只读 Intake 事实",
            provenance: EvidenceProvenance(
                projectID: projectID,
                binarySHA256: architectureAssessment.binarySHA256,
                architecture: architectureAssessment.primaryArchitecture,
                tool: architectureSkillID,
                toolVersion: architectureSkillVersion,
                relatedEvidenceIDs: [intakeEvidenceID]
            )
        )
    }
}

enum IntakeSkillRunner {
    static func inspect(_ file: URL) throws -> IntakeSkillResult {
        let ext = file.pathExtension.lowercased()
        let isASAR = ext == "asar" || UnifiedTargetIdentifier.identify(url: file).format == .electronASAR
        let isJava = ext == "jar" || ext == "class" || JavaJARAnalyzer.isValidJavaClassHeader(at: file)
        let isAPK = ext == "apk"
        let isDEX = ext == "dex" || AndroidDEXCandidateExporter.isValidDEXHeader(at: file)
        if isASAR || isJava || isAPK || isDEX {
            let facts = try StaticAnalyzer.inspect(file)
            let skillID: String
            if isASAR {
                skillID = "electron-asar-static"
            } else if isAPK {
                skillID = "android-apk-static"
            } else if isDEX {
                skillID = "android-dex-static"
            } else {
                skillID = ext == "jar" ? "java-jar-static" : "java-class-static"
            }
            let assessment = BinaryArchitectureAssessment(
                binarySHA256: facts.sha256,
                format: facts.format,
                platform: facts.platform,
                architectures: facts.architectures,
                primaryArchitecture: facts.architectures.first,
                isUniversal: false,
                staticAnalysisRoute: "只读静态结构与符号分析（当前格式未启用 Ghidra 反编译）",
                executionAssessment: "跨平台只读静态分析；不会执行目标二进制。",
                isMacOSAppleSiliconCompatible: false
            )
            return IntakeSkillResult(
                facts: facts,
                skillID: skillID,
                version: "1.0",
                objectiveC: nil,
                objectiveCSkillID: nil,
                objectiveCSkillVersion: nil,
                resourceInventory: nil,
                resourceSkillID: nil,
                resourceSkillVersion: nil,
                architectureAssessment: assessment,
                architectureSkillID: "binary-architecture-detection",
                architectureSkillVersion: "1.0"
            )
        }

        let isDotNet = DotNetCILAnalyzer.isDotNetAssembly(at: file)
        let isPE = !isDotNet && PECOFFAnalyzer.isValidPEHeader(at: file)
        let isELF = !isDotNet && !isPE && ELFAnalyzer.isValidELFHeader(at: file)
        if isDotNet || isPE || isELF {
            let facts = try StaticAnalyzer.inspect(file)
            let skillID = isDotNet ? "dotnet-cil-static" : (isPE ? "pe-coff-static" : "elf-static")
            let hasGhidra = GhidraAdapter.configuration() != nil
            let canDecompile = hasGhidra && !isDotNet
            let archLabel = facts.architectures.first ?? "unknown"
            let route = canDecompile
                ? "Ghidra \(archLabel) 静态分析"
                : "只读静态结构与符号分析（当前格式未启用 Ghidra 反编译）"
            let assessment = BinaryArchitectureAssessment(
                binarySHA256: facts.sha256,
                format: facts.format,
                platform: facts.platform,
                architectures: facts.architectures,
                primaryArchitecture: facts.architectures.first,
                isUniversal: facts.architectures.count > 1,
                staticAnalysisRoute: route,
                executionAssessment: "跨平台只读静态分析；不会执行目标二进制。",
                isMacOSAppleSiliconCompatible: false
            )
            return IntakeSkillResult(
                facts: facts,
                skillID: skillID,
                version: "1.0",
                objectiveC: nil,
                objectiveCSkillID: nil,
                objectiveCSkillVersion: nil,
                resourceInventory: nil,
                resourceSkillID: nil,
                resourceSkillVersion: nil,
                architectureAssessment: assessment,
                architectureSkillID: "binary-architecture-detection",
                architectureSkillVersion: "1.0"
            )
        }

        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        let isIPA = file.pathExtension.lowercased() == "ipa"
        let skillID = isIPA ? "ipa-intake" : "mach-o-metadata"
        let trigger = isIPA ? "ipa.archive.ready" : "macho.metadata.requested"
        guard let manifest = registry.route(signalTrigger: trigger).first(where: { $0.id == skillID }) else {
            throw SkillRegistryError.missingManifest(skillID)
        }
        let invocation: SkillInvocation = isIPA ? .ipaIntake(file) : .machOMetadata(file)
        guard case .fileFacts(let facts) = try SkillExecutor.execute(invocation) else {
            throw SkillExecutionError.invalidInputForSkill(skillID + "-output")
        }
        guard let objectiveCManifest = registry.route(signalTrigger: "objc.metadata.available")
            .first(where: { $0.id == "objc-metadata-recovery" }),
              case .objectiveCRecovery(let objectiveC) = try SkillExecutor.execute(.objectiveCMetadataFacts(facts)) else {
            throw SkillRegistryError.missingManifest("objc-metadata-recovery")
        }
        var resourceInventory: ResourceInventory?
        var resourceSkillID: String?
        var resourceSkillVersion: String?
        if isIPA {
            guard let resourceManifest = registry.route(signalTrigger: "resources.discovered")
                .first(where: { $0.id == "resource-discovery" }),
                  case .resourceInventory(let inventory) = try SkillExecutor.execute(.resourceDiscovery(facts)) else {
                throw SkillRegistryError.missingManifest("resource-discovery")
            }
            resourceInventory = inventory
            resourceSkillID = resourceManifest.id
            resourceSkillVersion = resourceManifest.version
        }
        guard let architectureManifest = registry.route(signalTrigger: "binary.architecture.detected")
            .first(where: { $0.id == "binary-architecture-detection" }),
              case .architectureAssessment(let architectureAssessment) = try SkillExecutor.execute(
                .binaryArchitectureDetection(facts)) else {
            throw SkillRegistryError.missingManifest("binary-architecture-detection")
        }
        return IntakeSkillResult(
            facts: facts,
            skillID: manifest.id,
            version: manifest.version,
            objectiveC: objectiveC,
            objectiveCSkillID: objectiveCManifest.id,
            objectiveCSkillVersion: objectiveCManifest.version,
            resourceInventory: resourceInventory,
            resourceSkillID: resourceSkillID,
            resourceSkillVersion: resourceSkillVersion,
            architectureAssessment: architectureAssessment,
            architectureSkillID: architectureManifest.id,
            architectureSkillVersion: architectureManifest.version
        )
    }
}

@MainActor
extension ResearchCoordinator {
    func shouldRunGhidraDecompilation(for project: StudyProject) -> Bool {
        guard !project.completedStages.contains("Ghidra 反编译") else { return false }
        if let facts = project.facts {
            let format = facts.format
            let isNativePE = format.hasPrefix("Windows PE") && facts.infoPlistSummary["pe.isDotNetManaged"] != "true"
            let isSupported = format == "Mach-O"
                || format == "iOS 应用归档"
                || format.hasPrefix("ELF")
                || isNativePE
            guard isSupported else { return false }
        }
        let functionsPath = URL(fileURLWithPath: project.sourcePath)
            .deletingLastPathComponent()
            .appendingPathComponent("Analysis/Ghidra/functions.json")
            .path
        return GhidraAdapter.configuration() != nil
            || FileManager.default.fileExists(atPath: functionsPath)
    }

    func shouldRunConfiguredSemanticAnalysis(projectID: String, defaults: UserDefaults) -> Bool {
        guard let index = projects.firstIndex(where: { $0.id == projectID }) else { return false }
        let storedMode = defaults.string(forKey: ReconstructionPipelineMode.storageKey)
            .flatMap(ReconstructionPipelineMode.init(rawValue:))
        let effectiveMode = projects[index].reconstructionMode ?? storedMode ?? .machineWithAI
        guard effectiveMode == .machineOnly else { return true }
        if !projects[index].completedStages.contains("AI 语义跳过（机器模式）") {
            projects[index].completedStages.append("AI 语义跳过（机器模式）")
            persist(&projects[index])
        }
        return false
    }

    @discardableResult
    func importAndStartAnalysis(
        _ source: URL,
        displayName: String? = nil,
        originalName: String? = nil,
        depth: StudyDepth = .standard,
        reconstructionMode: ReconstructionPipelineMode = .machineWithAI
    ) -> String? {
        guard !isImporting else { return nil }
        guard worker == nil, retryingStaticCallGraphProjectID == nil else {
            errorMessage = UnbinL10n.t("Another analysis is running. Pause or cancel it first.", "已有分析任务运行中，请先暂停或取消。")
            return nil
        }

        isImporting = true
        defer { isImporting = false }
        errorMessage = nil

        do {
            let access = source.startAccessingSecurityScopedResource()
            defer { if access { source.stopAccessingSecurityScopedResource() } }

            guard FileManager.default.fileExists(atPath: source.path) else {
                errorMessage = UnbinL10n.t("File not found: \(source.lastPathComponent).", "找不到文件（\(source.lastPathComponent)）。")
                return nil
            }
            guard FileManager.default.isReadableFile(atPath: source.path) else {
                errorMessage = UnbinL10n.t("No read permission: \(source.lastPathComponent).", "无读取权限（\(source.lastPathComponent)）。")
                return nil
            }

            let id = UUID().uuidString
            let copied = store.root
                .appendingPathComponent(id, isDirectory: true)
                .appendingPathComponent(source.lastPathComponent)
            try FileManager.default.createDirectory(at: copied.deletingLastPathComponent(), withIntermediateDirectories: true)
            try FileManager.default.copyItem(at: source, to: copied)

            let resolvedDisplayName = displayName?.trimmingCharacters(in: .whitespacesAndNewlines)
            let resolvedOriginalName = originalName?.trimmingCharacters(in: .whitespacesAndNewlines)
            var project = StudyProject(
                id: id,
                name: (resolvedDisplayName?.isEmpty == false ? resolvedDisplayName! : source.deletingPathExtension().lastPathComponent),
                originalName: (resolvedOriginalName?.isEmpty == false ? resolvedOriginalName! : source.lastPathComponent),
                sourcePath: copied.path,
                createdAt: .now,
                updatedAt: .now,
                state: .running,
                depth: depth,
                reconstructionMode: reconstructionMode,
                stage: "准备分析",
                stageDetail: "已导入独立研究工作区，正在启动静态检查与反编译；不会执行目标程序。",
                completedStages: [],
                facts: nil,
                evidence: [],
                error: nil,
                exportPath: nil
            )
            project.evidence.append(
                Evidence(
                    kind: .observed,
                    title: "文件已导入",
                    detail: "\(project.originalName) 已复制到独立研究工作区，准备执行分析。",
                    source: "用户选择的文件；未执行"
                )
            )
            do {
                try store.save(project)
            } catch {
                let saveError = error.localizedDescription
                do {
                    try FileManager.default.removeItem(at: copied.deletingLastPathComponent())
                    errorMessage = saveError
                } catch {
                    errorMessage = UnbinL10n.t("\(saveError); cleanup failed: \(error.localizedDescription)", "\(saveError)；清理副本失败：\(error.localizedDescription)")
                }
                return nil
            }

            pauseRequested = false
            cancelRequested = false
            isPausing = false
            isCancelling = false
            processCancellationToken = ProcessCancellationToken()
            projects.insert(project, at: 0)
            selectedID = id
            workerProjectID = id
            worker = Task { [weak self] in
                await self?.run(projectID: id)
            }
            return id
        } catch {
            errorMessage = UnbinL10n.t("Failed to import file: \(error.localizedDescription)", "无法导入文件：\(error.localizedDescription)")
            return nil
        }
    }
}
