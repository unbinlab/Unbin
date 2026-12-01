import AppKit
import SwiftUI

extension IDEWorkspaceView {
    // MARK: - Synchronized Navigation, History, Annotations & Data Loading

    func performEvidenceJump(_ action: WorkbenchEvidenceJumpAction) {
        switch action {
        case .highlightInCode(let term):
            let cleaned = term.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleaned.isEmpty else { return }
            if let targetNode = targetBinaryNode, !isTargetBinarySelected {
                selectedPath = targetNode.relativePath
            }
            showCodeSearch = true
            codeSearchTerm = cleaned
            codeSearchForward = true
            codeSearchRequest += 1

        case .jumpToFunction(let offset, let highlightCallTarget):
            if let highlightCallTarget {
                pendingCallSiteHighlight = highlightCallTarget
            }
            jumpToFunction(offset: offset, symbol: nil)

        case .openProjectFile(let suffix, let searchTerm):
            guard let tree else { return }
            let allFiles = tree.roots.flatMap { root in
                [root] + WorkspaceFileTree.allNodes(in: root.children ?? [])
            }.filter { !$0.isDirectory }
            if let match = allFiles.first(where: {
                $0.relativePath.localizedCaseInsensitiveContains(suffix)
                    || $0.name.localizedCaseInsensitiveCompare(suffix) == .orderedSame
            }) {
                pendingFileSearchTerm = searchTerm
                selectedPath = match.relativePath
            }

        case .openRawFunctionSource(let entryAddress, _):
            guard let fn = WorkbenchAIChatWiring.resolveRawFunction(
                entryAddress: entryAddress,
                in: browserData?.analysis,
                selectedFunction: selectedFunction?.function
            ) else {
                return
            }
            if selectedFunction?.function.entryAddress.caseInsensitiveCompare(fn.entryAddress) != .orderedSame {
                jumpToFunction(offset: fn.imageRelativeOffset, symbol: fn.name)
            }
            let projectDir = URL(fileURLWithPath: project.sourcePath).deletingLastPathComponent()
            let jsonURL = projectDir.appendingPathComponent("Analysis/Ghidra/functions.json")
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            let sliceString: String
            if let data = try? encoder.encode(fn), let str = String(data: data, encoding: .utf8) {
                sliceString = UnbinL10n.t(
                    "// File: \(jsonURL.path)\n// Target SHA-256: \(browserData?.analysis.sha256 ?? project.facts?.sha256 ?? "")\n\n\(str)\n",
                    "// 文件路径: \(jsonURL.path)\n// 目标 SHA-256: \(browserData?.analysis.sha256 ?? project.facts?.sha256 ?? "")\n\n\(str)\n"
                )
            } else {
                sliceString = fn.pseudocode
            }
            presentedRawFunctionSource = RawFunctionSourceItem(
                function: fn,
                jsonURL: jsonURL,
                rawJSONSlice: sliceString,
                sha256: browserData?.analysis.sha256 ?? project.facts?.sha256 ?? ""
            )

        case .openMermaid(let title, let content):
            presentedMermaid = MermaidDiagramItem(title: title, content: content)

        case .openConsole:
            showConsole = true

        case .switchToCallsTab:
            showInspector = true
            inspectorTab = .calls
        }
    }

    func revealEvidenceForCurrentContext() {
        showInspector = true
        inspectorTab = .evidence
        scrollToEvidenceRequest += 1
    }

    func recordFunctionHistory(_ id: String) {
        guard !isNavigatingHistory else { return }
        if functionHistoryIndex >= 0, functionHistory.indices.contains(functionHistoryIndex),
           functionHistory[functionHistoryIndex] == id {
            return
        }
        if functionHistoryIndex < functionHistory.count - 1 {
            functionHistory.removeSubrange((functionHistoryIndex + 1)...)
        }
        functionHistory.append(id)
        if functionHistory.count > 64 {
            functionHistory.removeFirst()
        }
        functionHistoryIndex = functionHistory.count - 1
    }

    func navigateHistory(delta: Int) {
        let targetIdx = functionHistoryIndex + delta
        guard functionHistory.indices.contains(targetIdx) else { return }
        isNavigatingHistory = true
        functionHistoryIndex = targetIdx
        selectedFunctionID = functionHistory[targetIdx]
        DispatchQueue.main.async {
            isNavigatingHistory = false
        }
    }

    func reloadAnnotations() {
        let list = (try? ProjectStore.shared.annotations(forProjectID: project.id)) ?? []
        annotationsByAddress = Dictionary(list.map { ($0.targetAddress, $0) }, uniquingKeysWith: { first, _ in first })
        let proposals = (try? ProjectStore.shared.proposals(forProjectID: project.id)) ?? []
        proposalsByAddress = Dictionary(grouping: proposals, by: \.targetAddress)
        syncAnnotationDrafts()
    }

    func syncAnnotationDrafts() {
        annotationStatusMessage = nil
        guard let fn = selectedFunction?.function else {
            draftCustomName = ""
            draftNote = ""
            return
        }
        let existing = annotationsByAddress[fn.entryAddress]
        draftCustomName = existing?.customName ?? ""
        draftNote = existing?.note ?? ""
    }

    func saveCurrentAnnotation(for fn: GhidraFunction) {
        let annotation = WorkbenchAnnotation(
            projectID: project.id,
            targetAddress: fn.entryAddress,
            originalName: fn.name,
            customName: draftCustomName,
            note: draftNote
        )
        do {
            try ProjectStore.shared.saveAnnotation(annotation)
            annotationsByAddress[fn.entryAddress] = annotation
            annotationStatusMessage = UnbinL10n.t("Saved", "已保存")
        } catch {
            annotationStatusMessage = UnbinL10n.t("Save failed", "保存失败")
        }
    }

    func revertCurrentAnnotation(for fn: GhidraFunction) {
        do {
            try ProjectStore.shared.deleteAnnotation(projectID: project.id, targetAddress: fn.entryAddress)
            annotationsByAddress.removeValue(forKey: fn.entryAddress)
            draftCustomName = ""
            draftNote = ""
            annotationStatusMessage = UnbinL10n.t("Reset", "已恢复原始")
        } catch {
            annotationStatusMessage = UnbinL10n.t("Reset failed", "恢复失败")
        }
    }

    func solveCandidate(_ candidate: AutomaticConstraintCandidate, function: GhidraFunction) {
        isSolvingBranch = true
        defer { isSolvingBranch = false }
        do {
            let offset = function.imageRelativeOffset
            switch candidate.domain {
            case .signed(let name, let width, let lower, let upper):
                try model.dispatchSignedConstraintSolving(
                    projectID: project.id,
                    functionOffset: offset,
                    branchIndex: candidate.branchIndex,
                    direction: candidate.direction,
                    domains: [name: lower...upper],
                    bitWidth: width
                )
            case .unsigned(let name, let width, let lower, let upper):
                try model.dispatchConstraintSolving(
                    projectID: project.id,
                    functionOffset: offset,
                    branchIndex: candidate.branchIndex,
                    direction: candidate.direction,
                    domains: [name: lower...upper],
                    bitWidth: width
                )
            }
            Task { await loadAnalysisArtifacts() }
        } catch {
            solvingCandidateError = error.localizedDescription
        }
    }

    func initiateCEGIS(from candidate: AutomaticConstraintCandidate, function: GhidraFunction) {
        let (lower, upper, seed): (Int64, Int64, Int64) = {
            switch candidate.domain {
            case .signed(_, _, let low, let high):
                let span = high.subtractingReportingOverflow(low)
                if !span.overflow && span.partialValue < 256 {
                    return (low, high, (low + high) / 2)
                } else {
                    let clampedLow = max(low, -16)
                    let clampedHigh = min(high, 16)
                    return (clampedLow, clampedHigh, (clampedLow + clampedHigh) / 2)
                }
            case .unsigned(_, _, let low, let high):
                let lowI = Int64(min(low, UInt64(Int64.max)))
                let highI = Int64(min(high, UInt64(Int64.max)))
                let span = highI.subtractingReportingOverflow(lowI)
                if !span.overflow && span.partialValue < 256 {
                    return (lowI, highI, (lowI + highI) / 2)
                } else {
                    return (0, 32, 16)
                }
            }
        }()
        presentedCEGISRequest = CEGISAuthorizationRequest(
            function: function,
            constraintEvidenceID: nil,
            seedValue: seed,
            initialLowerBound: lower,
            initialUpperBound: upper,
            maximumNodes: 7
        )
    }

    func initiateCEGIS(for function: GhidraFunction) {
        presentedCEGISRequest = CEGISAuthorizationRequest(
            function: function,
            constraintEvidenceID: nil,
            seedValue: 0,
            initialLowerBound: 0,
            initialUpperBound: 32,
            maximumNodes: 7
        )
    }

    func initiateCEGIS(from constraint: ConstraintSolvingArtifact) {
        var seed: Int64 = 0
        if let preview = try? model.previewCEGISConstraintSeed(
            projectID: project.id,
            functionOffset: constraint.function.imageRelativeOffset,
            evidenceID: constraint.evidenceID
        ) {
            seed = preview
        } else if let firstInput = constraint.execution.solution?.inputs.first?.value {
            seed = Int64(bitPattern: firstInput)
        }
        let lower = max(Int64.min + 64, seed - 16)
        let upper = min(Int64.max - 64, seed + 16)
        presentedCEGISRequest = CEGISAuthorizationRequest(
            function: constraint.function,
            constraintEvidenceID: constraint.evidenceID,
            seedValue: seed,
            initialLowerBound: lower,
            initialUpperBound: upper,
            maximumNodes: 7
        )
    }

    func loadAnalysisArtifacts() async {
        let projectDirectory = URL(fileURLWithPath: project.sourcePath).deletingLastPathComponent()
        let artifacts = await AnalysisArtifactsCache.shared.load(projectDirectory: projectDirectory)
        guard !Task.isCancelled else { return }
        self.analysisArtifacts = artifacts
    }

    func jumpToFunction(offset: String?, symbol: String?) {
        guard let targetNode = targetBinaryNode else { return }
        navigatorMode = "functions"
        let matchingID: String?
        if let offset {
            matchingID = browserData?.prioritizedFunctions.first(where: {
                $0.function.imageRelativeOffset.caseInsensitiveCompare(offset) == .orderedSame
                    || $0.id.caseInsensitiveCompare(offset) == .orderedSame
            })?.id ?? offset
        } else if let symbol {
            matchingID = browserData?.prioritizedFunctions.first(where: {
                $0.function.name == symbol || displayName(for: $0.function) == symbol
            })?.id
        } else {
            matchingID = nil
        }
        if let matchingID {
            UserDefaults.standard.set(matchingID, forKey: "\(workspaceKey).function")
            if isTargetBinarySelected {
                selectedFunctionID = matchingID
            } else {
                selectedPath = targetNode.relativePath
            }
        } else if !isTargetBinarySelected {
            selectedPath = targetNode.relativePath
        }
    }

    @ViewBuilder
    func planStepStatusView(_ status: AutonomousPlanStepStatus) -> some View {
        switch status {
        case .completed:
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 10))
                .foregroundStyle(Palette.success)
        case .running:
            Image(systemName: "play.circle.fill")
                .font(.system(size: 10))
                .foregroundStyle(Palette.accent)
        case .pending:
            Image(systemName: "circle")
                .font(.system(size: 10))
                .foregroundStyle(Palette.secondaryText)
        case .skipped:
            Image(systemName: "minus.circle")
                .font(.system(size: 10))
                .foregroundStyle(Palette.secondaryText)
        case .failed:
            Image(systemName: "xmark.circle.fill")
                .font(.system(size: 10))
                .foregroundStyle(Palette.error)
        }
    }

    func recoveredStatusColor(_ status: ReconstructionVerificationStatus) -> Color {
        switch status {
        case .behaviorVerifiedBounded: return Palette.success
        case .buildVerified: return Palette.accent
        case .partiallyReconstructed: return Palette.warning
        case .researchOnly, .unsupported: return Palette.secondaryText
        }
    }

    func exportRecoveredProjectZIP(_ source: URL) {
        let standardizedSource = source.standardizedFileURL
        guard FileManager.default.fileExists(atPath: standardizedSource.path) else {
            model.errorMessage = UnbinL10n.t("Source ZIP missing: \(standardizedSource.path)", "源码 ZIP 文件不存在或已被移除：\(standardizedSource.path)")
            return
        }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = standardizedSource.lastPathComponent
        panel.allowedContentTypes = [.zip]
        panel.begin { response in
            guard response == .OK, let destination = panel.url?.standardizedFileURL else { return }
            do {
                if standardizedSource != destination {
                    let fm = FileManager.default
                    let staged = destination.deletingLastPathComponent()
                        .appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).tmp")
                    defer { try? fm.removeItem(at: staged) }
                    try fm.copyItem(at: standardizedSource, to: staged)
                    if fm.fileExists(atPath: destination.path) {
                        _ = try fm.replaceItemAt(destination, withItemAt: staged)
                    } else {
                        try fm.moveItem(at: staged, to: destination)
                    }
                }
                NSWorkspace.shared.activateFileViewerSelecting([destination])
            } catch {
                DispatchQueue.main.async {
                    model.errorMessage = UnbinL10n.t("Export ZIP failed: \(error.localizedDescription)", "导出源码 ZIP 失败：\(error.localizedDescription)")
                }
            }
        }
    }

    func metadataRow(_ title: String, _ value: String, selectable: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(title)
                .font(RevoType.body(11))
                .foregroundStyle(Palette.secondaryText)
                .frame(width: 72, alignment: .leading)
            Group {
                if selectable {
                    Text(value).textSelection(.enabled)
                } else {
                    Text(value).textSelection(.disabled)
                }
            }
            .font(RevoType.body(11.5))
            .foregroundStyle(Palette.ink)
            .lineLimit(1)
            .truncationMode(.middle)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .help(value)
    }

    func appearanceChoice(_ title: String, value: String) -> some View {
        Button {
            appearance = value
        } label: {
            if appearance == value { Label(title, systemImage: "checkmark") }
            else { Text(title) }
        }
    }

    func loadTree() async {
        treeError = nil
        tree = nil
        restoredWorkspaceState = false
        recoveredProjectReport = nil
        recoveredProjectZIPURL = nil
        recoveredProjectError = nil
        recoveredProjectWarning = nil
        recoveredProjectAudit = nil
        let sourcePath = project.sourcePath
        let originalName = project.originalName
        let projectName = project.name
        let recoveredDir = URL(fileURLWithPath: sourcePath).standardizedFileURL
            .deletingLastPathComponent()
            .appendingPathComponent("Analysis/RecoveredProject", isDirectory: true)
        do {
            let loaded = try await Task.detached(priority: .background) {
                try WorkspaceFileTreeLoader.load(sourcePath: sourcePath,
                    originalName: originalName, projectName: projectName,
                    recoveredProjectDirectory: recoveredDir)
            }.value
            guard !Task.isCancelled else { return }
            tree = loaded
            restoreWorkspaceState(from: loaded)
            switch model.inspectRecoveredProjectReport(projectID: project.id) {
            case .notGenerated:
                break
            case .loaded(let report, let zipURL, let warning):
                recoveredProjectReport = report
                recoveredProjectZIPURL = zipURL
                recoveredProjectWarning = warning
                recoveredProjectAudit = model.auditRecoveredProjectEvidence(projectID: project.id)
            case .failed(let message):
                recoveredProjectError = message
                recoveredProjectAudit = model.auditRecoveredProjectEvidence(projectID: project.id)
            }
        } catch {
            guard !Task.isCancelled else { return }
            treeError = error.localizedDescription
        }
    }

    func restoreWorkspaceState(from tree: WorkspaceFileTree) {
        guard !restoredWorkspaceState else { return }
        restoredWorkspaceState = true
        let defaults = UserDefaults.standard
        let savedSelection = defaults.string(forKey: "\(workspaceKey).selection")
        let savedTabs = defaults.stringArray(forKey: "\(workspaceKey).pinnedPaths") ?? []
        if let savedNav = defaults.string(forKey: "\(workspaceKey).navigatorMode") {
            navigatorMode = savedNav
        } else {
            navigatorMode = "functions"
        }
        if let savedInsp = defaults.string(forKey: "\(workspaceKey).inspectorTab"),
           let tab = WorkbenchInspectorTab(rawValue: savedInsp) {
            inspectorTab = tab
        } else {
            inspectorTab = .evidence
        }
        pinnedPaths = savedTabs.filter { tree.node(at: $0)?.isDirectory == false }
        if let savedSelection, tree.node(at: savedSelection) != nil {
            selectedPath = savedSelection
        } else if let target = tree.targetBinary(matching: project.facts?.name) {
            selectedPath = target.relativePath
        } else {
            selectedPath = tree.roots.first?.relativePath
        }
        if let root = tree.roots.first {
            expandedPaths.insert(root.relativePath)
            // Shallow expansion (depth <= 2) avoids walking 15,000+ nodes on MainActor for large IPAs.
            for child in root.children ?? [] where child.isDirectory {
                if child.name == "Contents" || child.name == "MacOS" || child.name == "Payload" {
                    expandedPaths.insert(child.relativePath)
                }
                for grandChild in child.children ?? [] where grandChild.isDirectory {
                    if grandChild.name == "Contents" || grandChild.name == "MacOS" || grandChild.name == "Payload" {
                        expandedPaths.insert(grandChild.relativePath)
                    }
                }
            }
        }
    }

    func loadSelectedDocument() async {
        guard let tree, let node = tree.node(at: selectedPath) else {
            document = nil
            browserData = nil
            return
        }
        if node.isDirectory {
            document = .message(.folder, UnbinL10n.t("Select a file in this folder.", "选择此文件夹中的文件以查看内容。"))
            browserData = nil
            selectedFunctionID = nil
            documentIsLoading = false
            return
        }

        documentIsLoading = true
        defer { documentIsLoading = false }
        browserData = nil
        selectedFunctionID = nil

        if isTargetBinary(node), project.facts?.format != nil {
            let projectDirectory = URL(fileURLWithPath: project.sourcePath).deletingLastPathComponent()
            let resultURL = projectDirectory.appendingPathComponent("Analysis/Ghidra/functions.json")
            if FileManager.default.fileExists(atPath: resultURL.path) {
                do {
                    let loaded = try await GhidraBrowserDataCache.shared.load(projectDirectory: projectDirectory)
                    guard !Task.isCancelled else { return }
                    browserData = loaded
                    if UserDefaults.standard.string(forKey: "\(workspaceKey).navigatorMode") == nil {
                        navigatorMode = "functions"
                    }
                    let savedFunction = UserDefaults.standard.string(forKey: "\(workspaceKey).function")
                    let resolvedID = loaded.prioritizedFunctions.first(where: { $0.id == savedFunction })?.id
                        ?? loaded.prioritizedFunctions.first(where: {
                            $0.function.decompilationStatus == "decompiled" && !$0.function.pseudocode.isEmpty
                        })?.id
                    selectedFunctionID = resolvedID
                    if let resolvedID, functionHistory.isEmpty {
                        recordFunctionHistory(resolvedID)
                    }
                    syncAnnotationDrafts()
                    if selectedFunctionID == nil {
                        document = .message(.unsupported,
                            UnbinL10n.t("Ghidra finished with no functions. Check Evidence in the inspector.", "Ghidra 结果存在，但当前没有可显示的反编译函数。请在右侧“证据链”查看任务记录。"))
                        return
                    }
                    document = .message(.decompilation, "")
                    return
                } catch {
                    guard !Task.isCancelled else { return }
                    document = .message(.failure, UnbinL10n.t("Failed to read Ghidra output.\n\(error.localizedDescription)", "无法读取 Ghidra 结果。\n\(error.localizedDescription)"))
                    return
                }
            }
            if project.state == .running && isGhidraStage(project.stage) {
                document = .message(.pending, UnbinL10n.t("Ghidra decompiling… See Console for output.", "Ghidra 正在反编译，下方控制台显示实时输出。"))
                return
            }
        }

        let isArchive = tree.isArchive
        let sourceURL = tree.sourceURL
        let loaded = await Task.detached(priority: .utility) {
            WorkspaceFileContentReader.read(node, isArchive: isArchive, sourceURL: sourceURL)
        }.value
        guard !Task.isCancelled else { return }
        document = loaded
        if let term = pendingFileSearchTerm, !term.isEmpty {
            pendingFileSearchTerm = nil
            showCodeSearch = true
            codeSearchTerm = term
            codeSearchForward = true
            codeSearchRequest += 1
        }
    }

    func isTargetBinary(_ node: WorkspaceFileNode) -> Bool {
        guard let target = targetBinaryNode else {
            return node.fileURL == project.sourcePath && project.facts?.format == "Mach-O"
        }
        return node.relativePath == target.relativePath
    }

    func isGhidraStage(_ stage: String) -> Bool {
        stage.localizedCaseInsensitiveContains("Ghidra")
            || stage.localizedCaseInsensitiveContains("反编译")
    }

    func pinTab(_ node: WorkspaceFileNode) {
        guard !pinnedPaths.contains(node.relativePath) else { return }
        pinnedPaths.append(node.relativePath)
    }

    func closeTab(_ node: WorkspaceFileNode) {
        pinnedPaths.removeAll { $0 == node.relativePath }
        if selectedPath == node.relativePath {
            selectedPath = pinnedPaths.last ?? tree?.roots.first?.relativePath
        }
    }

    func statusForRoot() -> WorkspaceFileStatus {
        switch project.state {
        case .queued: project.facts == nil ? .running : .queued
        case .running: .running
        case .paused: .paused
        case .completed:
            project.completedStages.contains("Ghidra 分析阻断") ? .warning : .complete
        case .failed: .failed
        case .cancelled: .skipped
        }
    }

    func statusSymbol(_ status: WorkspaceFileStatus, size: CGFloat) -> some View {
        Image(systemName: status.symbol).font(.system(size: size, weight: .regular))
            .foregroundStyle(color(for: status))
            .contentTransition(.symbolEffect(.replace))
            .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: status)
            .accessibilityHidden(true)
    }

    func color(for status: WorkspaceFileStatus) -> Color {
        switch status {
        case .running: Palette.accent
        case .complete: Palette.success
        case .warning, .paused: Palette.warning
        case .failed: Palette.error
        case .queued, .skipped, .notAnalyzed, .partial: Palette.tertiary
        }
    }

    func fileSymbol(_ node: WorkspaceFileNode) -> String {
        if node.isDirectory { return "folder" }
        let ext = URL(fileURLWithPath: node.name).pathExtension.lowercased()
        return switch ext {
        case "png", "jpg", "jpeg", "gif", "heic", "heif", "tif", "tiff", "bmp", "webp", "svg": "photo"
        case "mp4", "m4v": "play.rectangle"
        case "app", "framework", "bundle", "car": "shippingbox"
        case "c", "h", "m", "mm", "cpp", "swift", "s", "asm": "curlybraces"
        case "plist", "json", "xml", "strings", "txt", "md": "doc.text"
        case "dylib", "so", "a": "binary"
        default: "doc"
        }
    }

    func typeLabel(for node: WorkspaceFileNode) -> String {
        if node.isDirectory { return UnbinL10n.t("Folder", "文件夹") }
        if isTargetBinary(node) { return UnbinL10n.displayFormat(project.facts?.format ?? "Mach-O") }
        let ext = URL(fileURLWithPath: node.name).pathExtension
        return ext.isEmpty ? UnbinL10n.t("File", "文件") : UnbinL10n.t("\(ext.uppercased()) File", "\(ext.uppercased()) 文件")
    }

}
