import SwiftUI
import UniformTypeIdentifiers

struct HomeImportSectionView: View {
    @Bindable var viewModel: HomeFileImportViewModel
    let projects: [StudyProject]
    @Binding var depth: StudyDepth
    @Binding var reconstructionModeRaw: String
    let isImporting: Bool
    let compact: Bool
    let onChooseFile: () -> Void
    let onStartAnalysis: () -> Void
    let onOpenProject: (String) -> Void
    let onOpenProjectIssues: (String) -> Void
    let onPauseTask: (String) -> Void
    let onResumeTask: (String) -> Void
    let onCancelTask: (String) -> Void
    let onOpenSettings: () -> Void

    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue
    @AppStorage(SemanticProviderPreferences.automaticLocalAnalysisKey) private var automaticLocalAnalysis = false
    @AppStorage(SemanticProviderPreferences.endpointKey) private var providerEndpoint = ""
    @AppStorage(SemanticProviderPreferences.modelKey) private var providerModel = ""
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @FocusState private var isPathFieldFocused: Bool

    private var language: AppLanguage {
        AppLanguage.parse(appLanguageRaw) ?? AppLanguage.current
    }

    private var reconstructionMode: ReconstructionPipelineMode {
        ReconstructionPipelineMode(rawValue: reconstructionModeRaw) ?? .machineWithAI
    }

    private var reconstructionBinding: Binding<ReconstructionPipelineMode> {
        Binding(
            get: { reconstructionMode },
            set: { reconstructionModeRaw = $0.rawValue }
        )
    }

    private var trackedProject: StudyProject? {
        guard let id = viewModel.trackedProjectID else { return nil }
        return projects.first(where: { $0.id == id })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            sectionHeader

            ZStack {
                switch viewModel.stableUnderlyingState {
                case .empty, .dragging:
                    emptyDropZone(isDragging: viewModel.isDragging)
                case .validating(let url, let sourceLabel):
                    validatingDropZone(url: url, sourceLabel: sourceLabel)
                case .ready(let target):
                    readySection(target: target)
                case .analyzing(let projectID, let target):
                    analyzingSection(projectID: projectID, target: target)
                case .error(let message, let failedURL):
                    errorDropZone(message: message, failedURL: failedURL)
                }
            }
            .overlay {
                if viewModel.isDragging, case .empty = viewModel.stableUnderlyingState {
                    EmptyView()
                } else if viewModel.isDragging {
                    draggingOverlayCard
                }
            }
            .onDrop(of: [.fileURL], isTargeted: Binding(
                get: { viewModel.isDragging },
                set: { targeted in
                    withAnimation(fastAnimation) {
                        if targeted {
                            viewModel.dragEntered()
                        } else {
                            viewModel.dragExited()
                        }
                    }
                }
            )) { providers in
                guard let provider = providers.first else {
                    withAnimation(fastAnimation) { viewModel.handleDrop(url: nil) }
                    return false
                }
                let callback = DropURLCallback { url in
                    withAnimation(fastAnimation) { viewModel.handleDrop(url: url) }
                }
                _ = provider.loadObject(ofClass: URL.self) { url, _ in
                    callback.fire(url)
                }
                return true
            }

            if viewModel.isPathInputExpanded && viewModel.readyTarget == nil {
                inlinePathInputBar
            }

            if let notice = viewModel.cancelledNotice, case .empty = viewModel.state {
                Text(notice)
                    .font(RevoType.caption(11))
                    .foregroundStyle(Palette.secondaryText)
            }

            if viewModel.readyTarget == nil && !isAnalyzingState {
                disabledStartBar
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var isAnalyzingState: Bool {
        if case .analyzing = viewModel.state { return true }
        return false
    }

    private var fastAnimation: Animation? {
        reduceMotion ? nil : .easeOut(duration: 0.14)
    }

    private var sectionHeader: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(UnbinL10n.t("Import & Analyze", "导入与分析"))
                .font(.system(size: compact ? 17 : 19, weight: .semibold))
                .tracking(-0.25)
                .foregroundStyle(Palette.ink)
            Spacer(minLength: 0)
        }
    }

    private var dropZoneHeight: CGFloat {
        compact ? 136 : 152
    }

    // MARK: - EMPTY / DRAGGING / VALIDATING / ERROR Drop Zones

    private func emptyDropZone(isDragging: Bool) -> some View {
        HStack(spacing: 16) {
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(isDragging ? Palette.accent.opacity(0.16) : Palette.raisedSurface)
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(isDragging ? Palette.accent.opacity(0.45) : Palette.subtleLine, lineWidth: 1)
                )
                .frame(width: 40, height: 40)
                .overlay {
                    Image(systemName: isDragging ? "arrow.down.doc.fill" : "arrow.down.doc")
                        .font(.system(size: 16, weight: .medium))
                        .foregroundStyle(isDragging ? Palette.accent : Palette.secondaryText)
                }
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 6) {
                Text(isDragging ? UnbinL10n.t("Release to import", "松开立即导入") : UnbinL10n.t("Drop file or click to choose", "拖放文件或点击选择"))
                    .font(RevoType.section(13.5))
                    .foregroundStyle(isDragging ? Palette.accent : Palette.ink)

                HStack(spacing: 6) {
                    Text(UnbinL10n.t("Formats:", "格式:"))
                        .font(RevoType.caption(11))
                        .foregroundStyle(Palette.secondaryText)
                    ForEach(["Mach-O", ".app", "IPA", "PE", "ELF"], id: \.self) { fmt in
                        formatBadge(fmt)
                    }
                }

                if !isDragging {
                    Button {
                        withAnimation(fastAnimation) {
                            viewModel.isPathInputExpanded.toggle()
                            if viewModel.isPathInputExpanded {
                                isPathFieldFocused = true
                            }
                        }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "terminal")
                                .font(.system(size: 10))
                            Text(viewModel.isPathInputExpanded ? UnbinL10n.t("Hide Path", "收起路径") : UnbinL10n.t("Enter Path…", "输入路径…"))
                                .font(RevoType.caption(11))
                        }
                        .foregroundStyle(Palette.secondaryText)
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("unbin.home.pathToggle")
                }
            }

            Spacer(minLength: 12)

            if !isDragging {
                Button {
                    onChooseFile()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "folder")
                            .font(.system(size: 11.5))
                        Text(UnbinL10n.t("Choose File…", "选择文件…"))
                            .font(RevoType.caption(12).weight(.semibold))
                    }
                }
                .buttonStyle(UnbinPillButtonStyle(.primary))
                .accessibilityIdentifier("unbin.home.chooseFileButton")
                .help(UnbinL10n.t("Choose Mach-O, .app, IPA, PE, or ELF", "选择 Mach-O、.app、IPA、PE 或 ELF"))
            }
        }
        .padding(.horizontal, 20)
        .frame(maxWidth: .infinity)
        .frame(height: dropZoneHeight)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(isDragging ? Palette.accentSubtle.opacity(0.65) : Palette.dropSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(
                    isDragging ? Palette.accent : Palette.line,
                    style: isDragging ? StrokeStyle(lineWidth: 1.75) : StrokeStyle(lineWidth: 1, dash: [6, 4])
                )
        )
        .contentShape(Rectangle())
        .onTapGesture {
            if !isDragging { onChooseFile() }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("unbin.home.dropzone")
        .accessibilityValue(isDragging ? "DRAGGING" : "EMPTY")
        .accessibilityLabel(UnbinL10n.t("File drop zone", "文件拖放区域"))
    }

    private var draggingOverlayCard: some View {
        HStack(spacing: 14) {
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Palette.accent.opacity(0.16))
                .frame(width: 40, height: 40)
                .overlay {
                    Image(systemName: "arrow.down.doc.fill")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(Palette.accent)
                }

            VStack(alignment: .leading, spacing: 4) {
                Text(UnbinL10n.t("Release to replace target", "松开替换当前目标"))
                    .font(RevoType.section(14))
                    .foregroundStyle(Palette.accent)
                Text("Mach-O / .app / IPA / PE / ELF")
                    .font(RevoType.caption(11.5))
                    .foregroundStyle(Palette.secondaryText)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 20)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Palette.accentSubtle.opacity(0.88))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Palette.accent, lineWidth: 1.75)
        )
    }

    private func validatingDropZone(url: URL, sourceLabel: String) -> some View {
        HStack(spacing: 14) {
            ProgressView()
                .controlSize(.small)
                .frame(width: 36, height: 36)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(UnbinL10n.t("Inspecting file…", "正在检查文件…"))
                        .font(RevoType.section(13.5))
                        .foregroundStyle(Palette.ink)
                    formatBadge(sourceLabel)
                }
                Text(url.lastPathComponent)
                    .font(RevoType.mono(11.5))
                    .foregroundStyle(Palette.secondaryText)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 20)
        .frame(maxWidth: .infinity)
        .frame(height: dropZoneHeight)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Palette.surface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Palette.accent.opacity(0.75), lineWidth: 1.25)
        )
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("unbin.home.dropzone")
        .accessibilityValue("VALIDATING")
    }

    private func errorDropZone(message: String, failedURL: URL?) -> some View {
        HStack(alignment: .center, spacing: 14) {
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Palette.error.opacity(0.12))
                .frame(width: 38, height: 38)
                .overlay {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 16))
                        .foregroundStyle(Palette.error)
                }
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(viewModel.lastErrorIsAnalysisFailure
                         ? UnbinL10n.t("Analysis Failed", "分析失败")
                         : UnbinL10n.t("Validation Failed", "校验失败"))
                        .font(RevoType.section(13.5))
                        .foregroundStyle(Palette.error)
                    if let failedURL {
                        Text(failedURL.lastPathComponent)
                            .font(RevoType.mono(11))
                            .foregroundStyle(Palette.secondaryText)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                Text(message)
                    .font(RevoType.body(12))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("unbin.home.errorMessage")
            }

            Spacer(minLength: 10)

            HStack(spacing: 8) {
                if let projectID = viewModel.trackedProjectID {
                    Button(UnbinL10n.t("Workbench", "工作台")) {
                        onOpenProjectIssues(projectID)
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                }

                Button(UnbinL10n.t("Clear", "清除")) {
                    withAnimation(fastAnimation) { viewModel.removeFile() }
                }
                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))

                Button(UnbinL10n.t("Choose File…", "重新选择…")) {
                    onChooseFile()
                }
                .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                .accessibilityIdentifier("unbin.home.chooseFileButton")
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 16)
        .frame(maxWidth: .infinity, minHeight: dropZoneHeight, maxHeight: 170)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Palette.error.opacity(0.05))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Palette.error.opacity(0.65), lineWidth: 1.25)
        )
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("unbin.home.dropzone")
        .accessibilityValue("ERROR")
    }

    private var inlinePathInputBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "folder.badge.questionmark")
                .font(.system(size: 11.5))
                .foregroundStyle(Palette.muted)
            TextField("/path/to/binary", text: $viewModel.pathInput)
                .textFieldStyle(.plain)
                .font(RevoType.mono(11.5))
                .foregroundStyle(Palette.ink)
                .focused($isPathFieldFocused)
                .onSubmit { viewModel.submitLocalPath() }
                .accessibilityIdentifier("unbin.home.pathInput")
            Button(UnbinL10n.t("Load", "载入")) {
                viewModel.submitLocalPath()
            }
            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
            .disabled(viewModel.pathInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
        .padding(.horizontal, 12)
        .frame(height: 34)
        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))
    }

    private var disabledStartBar: some View {
        HStack {
            Spacer(minLength: 10)
            Button {
                onStartAnalysis()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "play.fill")
                        .font(.system(size: 10.5))
                    Text(UnbinL10n.t("Start Analysis", "开始分析"))
                        .font(RevoType.caption(12).weight(.semibold))
                }
            }
            .buttonStyle(UnbinPillButtonStyle(.primary))
            .disabled(true)
            .accessibilityIdentifier("unbin.home.startAnalysisButton")
        }
    }

    // MARK: - READY State (File Summary + Analysis Config + Start Analysis)

    private func readySection(target: HomeValidatedTarget) -> some View {
        VStack(spacing: 10) {
            fileSummaryCard(target)
            analysisConfigCard(target)
            readyActionBar(target)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("unbin.home.dropzone")
        .accessibilityValue("READY")
    }

    private func fileSummaryCard(_ target: HomeValidatedTarget) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Image(systemName: target.targetFormat == .iOSIPA ? "shippingbox.fill" : "doc.fill")
                    .font(.system(size: 14))
                    .foregroundStyle(Palette.accent)

                Text(target.fileName)
                    .font(RevoType.section(14))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)

                formatBadge(target.formatLabel)

                if let bundleID = target.bundleIdentifier, !bundleID.isEmpty {
                    Text(bundleID)
                        .font(RevoType.mono(10.5))
                        .foregroundStyle(Palette.secondaryText)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                Button(UnbinL10n.t("Replace", "替换")) {
                    onChooseFile()
                }
                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                .accessibilityIdentifier("unbin.home.chooseFileButton")

                Button(UnbinL10n.t("Remove", "移除")) {
                    withAnimation(fastAnimation) { viewModel.removeFile() }
                }
                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                .accessibilityIdentifier("unbin.home.removeFileButton")
            }

            Hairline()

            HStack(alignment: .top, spacing: 18) {
                metadataCell(label: UnbinL10n.t("Format", "格式"), value: UnbinL10n.displayFormat(target.formatLabel))
                metadataCell(label: UnbinL10n.t("Size", "大小"), value: target.formattedSize)
                metadataCell(
                    label: UnbinL10n.t("Arch", "架构"),
                    value: target.architectures.isEmpty ? UnbinL10n.t("Unknown", "未知") : target.architectures.joined(separator: ", ")
                )
                metadataCell(label: UnbinL10n.t("Platform", "平台"), value: UnbinL10n.displayPlatform(target.platform))
                metadataCell(
                    label: UnbinL10n.t("Status", "识别"),
                    value: target.recognitionSummary,
                    tint: (target.isEncrypted || !target.supportsDecompilation) ? Palette.warning : Palette.success
                )
                Spacer(minLength: 0)
            }
        }
        .padding(14)
        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Palette.line, lineWidth: 1)
        )
    }

    private func metadataCell(label: String, value: String, tint: Color = Palette.ink) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(RevoType.caption(10))
                .foregroundStyle(Palette.muted)
            Text(value)
                .font(RevoType.mono(11.5).weight(.medium))
                .foregroundStyle(tint)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func analysisConfigCard(_ target: HomeValidatedTarget) -> some View {
        let staticOnly = !target.supportsDecompilation
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 14) {
                Text(UnbinL10n.t("Depth", "深度"))
                    .font(RevoType.caption(11.5).weight(.medium))
                    .foregroundStyle(Palette.secondaryText)
                    .frame(width: 56, alignment: .leading)

                UnbinSegmentedPill(items: StudyDepth.allCases, selection: $depth) { item in
                    UnbinL10n.displayDepth(item)
                }
                .disabled(staticOnly)
                .opacity(staticOnly ? 0.55 : 1)
                .accessibilityIdentifier("unbin.home.depthPicker")

                Text(staticOnly ? UnbinL10n.t("Static only (no Ghidra/AI)", "仅静态分析（无反编译/AI）") : depthSummary(depth))
                    .font(RevoType.caption(11))
                    .foregroundStyle(Palette.muted)
                    .lineLimit(1)

                Spacer(minLength: 0)
            }

            HStack(spacing: 14) {
                Text(UnbinL10n.t("Mode", "模式"))
                    .font(RevoType.caption(11.5).weight(.medium))
                    .foregroundStyle(Palette.secondaryText)
                    .frame(width: 56, alignment: .leading)

                UnbinSegmentedPill(items: ReconstructionPipelineMode.allCases, selection: reconstructionBinding) { mode in
                    strategyLabel(mode)
                }
                .disabled(staticOnly)
                .opacity(staticOnly ? 0.55 : 1)
                .accessibilityIdentifier("unbin.home.strategyPicker")

                let modeHint = staticOnly ? UnbinL10n.t("Static only (no Ghidra/AI)", "仅静态分析（无反编译/AI）") : strategyStatusHint
                if !modeHint.isEmpty {
                    Text(modeHint)
                        .font(RevoType.caption(11))
                        .foregroundStyle(Palette.muted)
                        .lineLimit(1)
                }

                Spacer(minLength: 0)
            }

            DisclosureGroup(isExpanded: $viewModel.isAdvancedExpanded) {
                VStack(alignment: .leading, spacing: 8) {
                    Toggle(UnbinL10n.t("Auto local AI (loopback)", "本机自动分析（仅回环）"), isOn: $automaticLocalAnalysis)
                        .toggleStyle(.checkbox)
                        .font(RevoType.caption(11.5))
                        .foregroundStyle(Palette.ink)

                    HStack(spacing: 8) {
                        TextField(UnbinL10n.t("Replace via path…", "输入替换路径…"), text: $viewModel.pathInput)
                            .textFieldStyle(.plain)
                            .font(RevoType.mono(11))
                            .padding(.horizontal, 8)
                            .frame(height: 26)
                            .background(Palette.dropSurface, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(Palette.subtleLine, lineWidth: 1))
                            .onSubmit { viewModel.submitLocalPath() }

                        Button(UnbinL10n.t("Load", "载入")) {
                            viewModel.submitLocalPath()
                        }
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                        .disabled(viewModel.pathInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                        Spacer(minLength: 4)

                        Button(UnbinL10n.t("Settings…", "设置…")) {
                            onOpenSettings()
                        }
                        .buttonStyle(.plain)
                        .font(RevoType.caption(11).weight(.medium))
                        .foregroundStyle(Palette.accent)
                    }
                }
                .padding(.top, 8)
            } label: {
                Text(UnbinL10n.t("Advanced", "高级"))
                    .font(RevoType.caption(11.5).weight(.medium))
                    .foregroundStyle(Palette.secondaryText)
            }
            .accessibilityIdentifier("unbin.home.advancedToggle")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Palette.line, lineWidth: 1)
        )
    }

    static func readySummaryText(
        for target: HomeValidatedTarget,
        depth: StudyDepth,
        mode: ReconstructionPipelineMode,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        let format = UnbinL10n.displayFormat(target.formatLabel, language: language)
        let archs = target.architectures.joined(separator: ", ")
        guard target.supportsDecompilation else {
            return "\(format) · \(archs) · \(UnbinL10n.t("Static only", "仅静态分析", language: language))"
        }
        return "\(format) · \(archs) · \(UnbinL10n.displayDepth(depth, language: language)) · \(UnbinL10n.displayReconstructionMode(mode, language: language))"
    }

    private func readyActionBar(_ target: HomeValidatedTarget) -> some View {
        HStack(spacing: 12) {
            Text(Self.readySummaryText(for: target, depth: depth, mode: reconstructionMode))
                .font(RevoType.mono(11))
                .foregroundStyle(Palette.secondaryText)
                .lineLimit(1)
                .truncationMode(.middle)

            Spacer(minLength: 10)

            Button {
                onStartAnalysis()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "play.fill")
                        .font(.system(size: 11))
                    Text(isImporting ? UnbinL10n.t("Starting…", "正在启动…") : UnbinL10n.t("Start Analysis", "开始分析"))
                        .font(RevoType.caption(12.5).weight(.semibold))
                }
                .padding(.horizontal, 8)
            }
            .buttonStyle(UnbinPillButtonStyle(.primary))
            .disabled(isImporting)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier("unbin.home.startAnalysisButton")
            .help(UnbinL10n.t("Start Analysis", "开始分析"))
        }
    }

    // MARK: - ANALYZING & COMPLETED State

    private func analyzingSection(projectID: String, target: HomeValidatedTarget?) -> some View {
        let project = trackedProject
        let isCompleted = project?.state == .completed
        let isPaused = project?.state == .paused
        let progress = project.map(ProjectTerminalLog.phaseProgress) ?? (completed: 0, total: 5)
        let ratio = Double(progress.completed) / Double(max(progress.total, 1))
        let displayName = project?.name ?? target?.fileName ?? UnbinL10n.t("Analysis", "分析任务")
        let stageTitle = UnbinL10n.displayStage(project?.stage ?? "准备分析")
        let stageDetail = UnbinL10n.displayStageDetail(project?.stageDetail ?? "正在读取目标结构并调度分析引擎…")

        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                if isCompleted {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 18))
                        .foregroundStyle(Palette.success)
                } else {
                    UnbinCircularProgressRing(
                        progress: ratio,
                        isRunning: !isPaused,
                        tint: isPaused ? Palette.warning : Color(red: 0.14, green: 0.47, blue: 0.96),
                        size: 20,
                        lineWidth: 2.5
                    )
                }

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text(displayName)
                            .font(RevoType.section(14))
                            .foregroundStyle(Palette.ink)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        if let fmt = target?.formatLabel ?? project?.facts?.format {
                            formatBadge(UnbinL10n.displayFormat(fmt))
                        }
                        if let arch = target?.architectures.first ?? project?.facts?.architectures.first {
                            formatBadge(arch)
                        }
                    }

                    Text(isCompleted ? UnbinL10n.t("Done", "分析完成") : stageTitle)
                        .font(RevoType.caption(12).weight(.medium))
                        .foregroundStyle(isCompleted ? Palette.success : Palette.accent)
                        .accessibilityIdentifier("unbin.home.statusBanner")
                }

                Spacer(minLength: 10)

                if isCompleted {
                    Button(UnbinL10n.t("New", "新文件")) {
                        withAnimation(fastAnimation) { viewModel.removeFile() }
                    }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))

                    Button(UnbinL10n.t("Open Workbench", "打开工作台")) {
                        onOpenProject(projectID)
                    }
                    .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                    .accessibilityIdentifier("unbin.home.openWorkbenchButton")
                } else {
                    Text(UnbinL10n.t("Stage \(progress.completed)/\(progress.total)", "阶段 \(progress.completed)/\(progress.total)"))
                        .font(RevoType.mono(11))
                        .monospacedDigit()
                        .foregroundStyle(Palette.secondaryText)

                    if isPaused {
                        Button(UnbinL10n.t("Resume", "继续")) { onResumeTask(projectID) }
                            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    } else {
                        Button(UnbinL10n.t("Pause", "暂停")) { onPauseTask(projectID) }
                            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    }

                    Button(UnbinL10n.t("Cancel", "取消")) { onCancelTask(projectID) }
                        .buttonStyle(UnbinPillButtonStyle(.destructive, compact: true))

                    Button(UnbinL10n.t("Open Workbench", "打开工作台")) {
                        onOpenProject(projectID)
                    }
                    .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                    .accessibilityIdentifier("unbin.home.openWorkbenchButton")
                }
            }

            if isCompleted {
                Capsule(style: .continuous)
                    .fill(Palette.success)
                    .frame(height: 3.5)
            } else {
                ProgressView(value: ratio)
                    .tint(isPaused ? Palette.warning : Color(red: 0.14, green: 0.47, blue: 0.96))
            }

            Text(stageDetail)
                .font(RevoType.caption(11.5))
                .foregroundStyle(Palette.secondaryText)
                .lineLimit(2)
        }
        .padding(16)
        .frame(maxWidth: .infinity, minHeight: dropZoneHeight)
        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(isCompleted ? Palette.success.opacity(0.6) : Palette.accent.opacity(0.6), lineWidth: 1.25)
        )
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("unbin.home.dropzone")
        .accessibilityValue(isCompleted ? "COMPLETED" : "ANALYZING")
    }

    // MARK: - Helpers

    private func formatBadge(_ label: String) -> some View {
        Text(label)
            .font(RevoType.mono(10).weight(.medium))
            .foregroundStyle(Palette.secondaryText)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Palette.raisedSurface, in: RoundedRectangle(cornerRadius: 4, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 4, style: .continuous).strokeBorder(Palette.subtleLine, lineWidth: 0.75))
    }

    private func depthSummary(_ depth: StudyDepth) -> String {
        switch depth {
        case .quick: UnbinL10n.t("Inspect & fast decompile", "快速结构与反编译")
        case .standard: UnbinL10n.t("Full decompile & call graph", "完整反编译与调用图")
        case .deep: UnbinL10n.t("Includes Z3 constraints", "含 Z3 分支约束")
        }
    }

    private func strategyLabel(_ mode: ReconstructionPipelineMode) -> String {
        UnbinL10n.displayReconstructionMode(mode)
    }

    private var strategyStatusHint: String {
        if reconstructionMode == .machineOnly {
            return UnbinL10n.t("Deterministic, offline", "纯本地离线")
        }
        let trimmedEndpoint = providerEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedEndpoint.isEmpty {
            return UnbinL10n.t("No AI configured (machine fallback)", "未配模型（回退机器）")
        }
        let modelTag = providerModel.trimmingCharacters(in: .whitespacesAndNewlines)
        return modelTag.isEmpty ? UnbinL10n.t("Model ready", "模型已就绪") : modelTag
    }
}

private struct DropURLCallback: @unchecked Sendable {
    private let handler: (URL?) -> Void

    init(_ handler: @escaping (URL?) -> Void) {
        self.handler = handler
    }

    func fire(_ url: URL?) {
        DispatchQueue.main.async {
            handler(url)
        }
    }
}
