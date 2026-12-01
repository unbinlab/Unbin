import SwiftUI
import AppKit
import Security

struct SemanticProviderSettingsView: View {
    @AppStorage("appearance") private var appearance = "dark"
    @AppStorage(AppLanguage.storageKey) private var appLanguageRaw = AppLanguage.en.rawValue
    @AppStorage(ReconstructionPipelineMode.storageKey) private var reconstructionModeRaw = ReconstructionPipelineMode.machineWithAI.rawValue
    @AppStorage(SemanticProviderPreferences.automaticLocalAnalysisKey) private var automaticLocalAnalysis = false
    @AppStorage(SemanticProviderPreferences.maximumSemanticTokensKey) private var maximumProjectTokens = ""
    @State private var profiles: [AIProviderProfile] = []
    @State private var selectedID = ""
    @State private var name = ""
    @State private var presetID = "custom"
    @State private var endpoint = ""
    @State private var model = ""
    @State private var transport = SemanticTransport.openAIChat
    @State private var credentialAccount = ""
    @State private var timeoutSeconds = 60
    @State private var credentialDraft = ""
    @State private var statusMessage: String?
    @State private var cliMessage: String?
    @State private var discoveredModels: [String] = []
    @State private var modelSearch = ""
    @State private var discoveringModels = false
    @State private var showModelDirectoryAuthorization = false
    @State private var codexSubscriptionReady: Bool?
    @State private var checkingCodexSubscription = false

    private enum Page: String, CaseIterable, Identifiable {
        case appearance
        case connection
        case profiles
        case budget
        case tools

        var id: Self { self }
        var title: String {
            switch self {
            case .appearance: UnbinL10n.t("Appearance", "外观")
            case .connection: UnbinL10n.t("Model", "模型")
            case .profiles: UnbinL10n.t("Profiles", "配置")
            case .budget: UnbinL10n.t("Budget", "预算")
            case .tools: UnbinL10n.t("CLI Tools", "CLI 工具")
            }
        }
        var icon: String {
            switch self {
            case .appearance: "circle.lefthalf.filled"
            case .connection: "sparkles"
            case .profiles: "slider.horizontal.3"
            case .budget: "gauge.with.dots.needle.bottom.50percent"
            case .tools: "terminal"
            }
        }
    }

    @State private var page: Page = .connection
    @State private var history: [Page] = [.connection]
    @State private var historyIndex = 0
    @State private var showTestConfirmation = false
    @State private var showDeleteKeyConfirmation = false
    @State private var testingConnection = false
    @State private var testSucceeded: Bool?
    @State private var testMessage: String?
    @State private var testTask: Task<Void, Never>?

    private var selected: AIProviderProfile? { profiles.first { $0.id == selectedID } }
    private var usesCLI: Bool { SemanticAnalysisSkill.cliTransports.contains(transport) }
    private var activePreset: AIProviderPreset? { AIProviderPreset.byID(presetID) }
    private var isLocal: Bool {
        guard let url = URL(string: endpoint) else { return false }
        return SemanticAnalysisSkill.isLoopbackEndpoint(url)
    }
    private var currentLanguage: AppLanguage {
        AppLanguage.parse(appLanguageRaw) ?? AppLanguage.current
    }

    private func navigate(to target: Page) {
        guard target != page else { return }
        page = target
        if historyIndex < history.count - 1 {
            history = Array(history.prefix(historyIndex + 1))
        }
        history.append(target)
        historyIndex = history.count - 1
    }

    private func goBack() {
        guard historyIndex > 0 else { return }
        historyIndex -= 1
        page = history[historyIndex]
    }

    private func goForward() {
        guard historyIndex < history.count - 1 else { return }
        historyIndex += 1
        page = history[historyIndex]
    }

    var body: some View {
        HStack(spacing: 0) {
            // Xcode-style Sidebar
            VStack(alignment: .leading, spacing: 4) {
                ForEach(Page.allCases) { item in
                    let isSelected = page == item
                    Button {
                        navigate(to: item)
                    } label: {
                        HStack(spacing: 9) {
                            Image(systemName: item.icon)
                                .font(.system(size: 13.5, weight: .medium))
                                .foregroundStyle(isSelected ? Palette.accent : Palette.secondaryText)
                                .frame(width: 20)
                            Text(item.title)
                                .font(.system(size: 13, weight: isSelected ? .semibold : .regular))
                                .foregroundStyle(isSelected ? Palette.ink : Palette.secondaryText)
                            Spacer(minLength: 0)
                        }
                        .padding(.horizontal, 10)
                        .frame(height: 30)
                        .background(
                            isSelected ? Palette.raisedSurface : Color.clear,
                            in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .strokeBorder(isSelected ? Palette.line : Color.clear, lineWidth: 0.75)
                        )
                        .contentShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 10)
            .padding(.top, 14)
            .frame(width: 186)
            .background(Palette.sidebar)
            .accessibilityLabel(UnbinL10n.t("Settings categories", "设置分类"))

            Hairline(axis: .vertical)

            // Xcode-style Detail Canvas
            VStack(spacing: 0) {
                // Top Liquid Glass < | > History Pill + Title
                HStack(spacing: 14) {
                    HStack(spacing: 0) {
                        Button(action: goBack) {
                            Image(systemName: "chevron.left")
                                .font(.system(size: 11.5, weight: .semibold))
                                .foregroundStyle(historyIndex > 0 ? Palette.ink : Palette.tertiary)
                                .frame(width: 28, height: 26)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(historyIndex == 0)

                        Rectangle()
                            .fill(Palette.line)
                            .frame(width: 1, height: 14)

                        Button(action: goForward) {
                            Image(systemName: "chevron.right")
                                .font(.system(size: 11.5, weight: .semibold))
                                .foregroundStyle(historyIndex < history.count - 1 ? Palette.ink : Palette.tertiary)
                                .frame(width: 28, height: 26)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(historyIndex >= history.count - 1)
                    }
                    .liquidGlassCapsule()

                    Text(page.title)
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(Palette.ink)

                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 24)
                .frame(height: 52)
                .background(Palette.canvas)

                Hairline()

                ScrollView {
                    VStack(alignment: .leading, spacing: 20) {
                        switch page {
                        case .appearance:
                            appearancePage
                        case .connection:
                            connectionPage
                        case .profiles:
                            profilesPage
                        case .budget:
                            budgetPage
                        case .tools:
                            toolsPage
                        }
                    }
                    .padding(.horizontal, 24)
                    .padding(.vertical, 18)
                    .frame(maxWidth: 640, alignment: .leading)
                    .frame(maxWidth: .infinity, alignment: .topLeading)
                }
                .background(Palette.canvas)
            }
        }
        .frame(minWidth: 720, idealWidth: 840, maxWidth: .infinity,
               minHeight: 500, idealHeight: 620, maxHeight: .infinity)
        .onAppear(perform: load)
        .task { await refreshCodexSubscription() }
        .onDisappear { testTask?.cancel() }
        .confirmationDialog(UnbinL10n.t("Test Connection", "测试连接"), isPresented: $showTestConfirmation,
                            titleVisibility: .visible) {
            Button(UnbinL10n.t("Send Test", "发送测试")) { startConnectionTest() }
            Button(UnbinL10n.t("Cancel", "取消"), role: .cancel) {}
        } message: {
            Text(UnbinL10n.t("Sends a built-in sample only. No project data uploaded.", "仅发送内置示例，不上传项目数据。"))
        }
        .confirmationDialog(UnbinL10n.t("Fetch Models", "读取模型列表"), isPresented: $showModelDirectoryAuthorization,
                            titleVisibility: .visible) {
            Button(UnbinL10n.t("Continue", "继续")) { Task { await discoverModels() } }
            Button(UnbinL10n.t("Cancel", "取消"), role: .cancel) {}
        } message: {
            Text(UnbinL10n.t("Query \(URL(string: endpoint)?.host ?? "remote") for model list.", "向 \(URL(string: endpoint)?.host ?? "远端") 请求模型列表。"))
        }
        .confirmationDialog(UnbinL10n.t("Delete Key", "删除密钥"), isPresented: $showDeleteKeyConfirmation,
                            titleVisibility: .visible) {
            Button(UnbinL10n.t("Delete", "删除"), role: .destructive) { deleteKey() }
            Button(UnbinL10n.t("Cancel", "取消"), role: .cancel) {}
        } message: {
            Text(UnbinL10n.t("Remove \"\(credentialAccount)\" from Keychain.", "从钥匙串移除「\(credentialAccount)」。"))
        }
    }

    // MARK: - Xcode Grouped Card Primitives

    private func settingsCard<Content: View>(
        _ title: String? = nil,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if let title {
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Palette.ink)
                    .padding(.leading, 4)
            }
            VStack(spacing: 0) {
                content()
            }
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Palette.subtleLine, lineWidth: 1)
            )
        }
    }

    private func settingsRow<Trailing: View>(
        _ label: String,
        subtitle: String? = nil,
        @ViewBuilder trailing: () -> Trailing
    ) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.system(size: 13))
                    .foregroundStyle(Palette.ink)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(RevoType.caption(11))
                        .foregroundStyle(Palette.muted)
                }
            }
            Spacer(minLength: 12)
            trailing()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
        .frame(minHeight: 48)
    }

    private func cardDivider() -> some View {
        Rectangle()
            .fill(Palette.subtleLine)
            .frame(height: 1)
            .padding(.leading, 14)
    }

    private var validationMessage: String? {
        if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return UnbinL10n.t("Name required", "填写名称") }
        if model.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return UnbinL10n.t("Model ID required", "填写模型 ID") }
        guard let url = URL(string: endpoint.trimmingCharacters(in: .whitespacesAndNewlines)), !endpoint.isEmpty else { return UnbinL10n.t("Endpoint required", "填写地址") }
        do {
            try SemanticAnalysisSkill.validateProvider(SemanticProviderConfiguration(
                endpoint: url, model: model, credentialAccount: credentialAccount,
                timeoutSeconds: timeoutSeconds, transport: transport))
            return nil
        } catch { return error.localizedDescription }
    }

    private var budgetValidationMessage: String? {
        do { _ = try SemanticProviderPreferences.maximumProjectTokenBudget(rawValue: maximumProjectTokens); return nil }
        catch { return error.localizedDescription }
    }

    // MARK: - Page 0: Appearance

    @ViewBuilder
    private var appearancePage: some View {
        settingsCard(UnbinL10n.t("Interface", "界面")) {
            settingsRow(UnbinL10n.t("Theme", "主题")) {
                Menu {
                    Button(UnbinL10n.t("System", "跟随系统")) { appearance = "system" }
                    Button(UnbinL10n.t("Light", "浅色")) { appearance = "light" }
                    Button(UnbinL10n.t("Dark", "深色")) { appearance = "dark" }
                } label: {
                    Text(appearance == "light" ? UnbinL10n.t("Light", "浅色") : (appearance == "dark" ? UnbinL10n.t("Dark", "深色") : UnbinL10n.t("System", "跟随系统")))
                        .font(RevoType.caption(12).weight(.medium))
                        .foregroundStyle(Palette.ink)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .padding(.horizontal, 11)
                .frame(height: 28)
                .background(Palette.raisedSurface, in: Capsule(style: .continuous))
                .overlay(Capsule(style: .continuous).strokeBorder(Palette.subtleLine, lineWidth: 1))
                .onChange(of: appearance) { _, mode in
                    switch mode {
                    case "light": NSApp?.appearance = NSAppearance(named: .aqua)
                    case "dark": NSApp?.appearance = NSAppearance(named: .darkAqua)
                    default: NSApp?.appearance = nil
                    }
                }
            }
            cardDivider()
            settingsRow(UnbinL10n.t("Language", "语言")) {
                UnbinSegmentedPill(
                    items: AppLanguage.allCases,
                    selection: Binding(
                        get: { currentLanguage },
                        set: { lang in
                            appLanguageRaw = lang.rawValue
                            UnbinL10n.setLanguage(lang)
                        }
                    ),
                    title: \.displayName
                )
                .accessibilityIdentifier("unbin.settings.languagePicker")
            }
            cardDivider()
            settingsRow(UnbinL10n.t("Default Mode", "默认模式")) {
                UnbinSegmentedPill(
                    items: ReconstructionPipelineMode.allCases,
                    selection: Binding(
                        get: { ReconstructionPipelineMode(rawValue: reconstructionModeRaw) ?? .machineWithAI },
                        set: { reconstructionModeRaw = $0.rawValue }
                    ),
                    title: { $0 == .machineOnly ? UnbinL10n.t("Machine", "纯机器") : "Machine + AI" }
                )
            }
        }
    }

    // MARK: - Page 1: Intelligence (Connection)

    @ViewBuilder
    private var connectionPage: some View {
        settingsCard(UnbinL10n.t("Model Provider", "模型服务")) {
            settingsRow(UnbinL10n.t("Active", "当前启用")) {
                Text(AIProviderProfileStore.current().map { UnbinL10n.displayProfileName($0) } ?? UnbinL10n.t("None", "未启用"))
                    .font(.system(size: 12.5))
                    .foregroundStyle(Palette.secondaryText)
            }
            cardDivider()
            settingsRow(UnbinL10n.t("Provider", "服务")) {
                Menu {
                    Section("CLI") {
                        ForEach(AIProviderPreset.all.filter { SemanticAnalysisSkill.cliTransports.contains($0.transport) }) { preset in
                            Button(UnbinL10n.displayPresetName(preset)) { quickSelect(preset.id) }
                        }
                    }
                    Section("API") {
                        ForEach(AIProviderPreset.all.filter { !SemanticAnalysisSkill.cliTransports.contains($0.transport) }) { preset in
                            Button(UnbinL10n.displayPresetName(preset)) { quickSelect(preset.id) }
                        }
                    }
                } label: {
                    Text(activePreset.map { UnbinL10n.displayPresetName($0) } ?? UnbinL10n.t("Custom", "自定义"))
                        .font(RevoType.caption(12).weight(.medium))
                        .foregroundStyle(Palette.ink)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .padding(.horizontal, 11)
                .frame(height: 28)
                .background(Palette.raisedSurface, in: Capsule(style: .continuous))
                .overlay(Capsule(style: .continuous).strokeBorder(Palette.subtleLine, lineWidth: 1))
                .accessibilityLabel(UnbinL10n.t("Select provider", "选择服务"))
            }

            if !usesCLI {
                cardDivider()
                settingsRow(UnbinL10n.t("Model ID", "模型 ID")) {
                    HStack(spacing: 6) {
                        TextField("model-id", text: $model)
                            .textFieldStyle(.plain)
                            .font(RevoType.mono(12))
                            .multilineTextAlignment(.trailing)
                            .frame(width: 220)
                            .accessibilityLabel(UnbinL10n.t("Model ID", "模型 ID"))
                            .onChange(of: model) { _, next in
                                if presetID == "gemini" && !next.isEmpty {
                                    endpoint = "https://generativelanguage.googleapis.com/v1beta/models/\(next):generateContent"
                                }
                            }
                        Button {
                            if isLocal { Task { await discoverModels() } }
                            else { showModelDirectoryAuthorization = true }
                        } label: {
                            if discoveringModels {
                                ProgressView().controlSize(.mini)
                            } else {
                                Image(systemName: "list.bullet.rectangle")
                                    .font(.system(size: 12))
                                    .foregroundStyle(Palette.secondaryText)
                            }
                        }
                        .buttonStyle(.plain)
                        .disabled(discoveringModels || endpoint.isEmpty)
                        .help(UnbinL10n.t("Fetch Models", "读取模型列表"))
                        .accessibilityLabel(UnbinL10n.t("Fetch Models", "读取模型列表"))
                    }
                }

                if !discoveredModels.isEmpty {
                    cardDivider()
                    settingsRow(UnbinL10n.t("Available Models", "可选模型")) {
                        Picker("", selection: $model) {
                            Text(UnbinL10n.t("Manual", "手动")).tag("")
                            ForEach(discoveredModels, id: \.self) { Text($0).tag($0) }
                        }
                        .labelsHidden()
                        .fixedSize()
                    }
                }

                if !isLocal {
                    cardDivider()
                    settingsRow("API Key") {
                        SecureField(UnbinL10n.t("Keychain", "钥匙串保存"), text: $credentialDraft)
                            .textFieldStyle(.plain)
                            .font(RevoType.mono(12))
                            .multilineTextAlignment(.trailing)
                            .frame(width: 220)
                            .accessibilityLabel(UnbinL10n.t("API Key (Keychain)", "API Key（钥匙串）"))
                    }
                }
            }
        }

        HStack(spacing: 10) {
            Button(UnbinL10n.t("Enable", "启用")) { _ = saveAndActivate() }
                .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                .controlSize(.regular)
                .disabled(validationMessage != nil)

            Button {
                showTestConfirmation = true
            } label: {
                if testingConnection { ProgressView().controlSize(.small) }
                else { Text(UnbinL10n.t("Test", "测试")) }
            }
            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
            .disabled(testingConnection || model.isEmpty || endpoint.isEmpty)

            if testingConnection {
                Button(UnbinL10n.t("Cancel", "取消")) { cancelConnectionTest() }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
            }

            Spacer()

            Button {
                navigate(to: .profiles)
            } label: {
                HStack(spacing: 4) {
                    Text(UnbinL10n.t("All Profiles", "全部配置"))
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                }
                .font(RevoType.caption(12))
                .foregroundStyle(Palette.accent)
            }
            .buttonStyle(.plain)
        }

        if let message = testMessage {
            Label(message, systemImage: testSucceeded == true ? "checkmark.circle.fill" : "exclamationmark.circle")
                .font(RevoType.caption(11.5))
                .foregroundStyle(testSucceeded == true ? Palette.success : Palette.warning)
        }
        if let statusMessage {
            Text(statusMessage)
                .font(RevoType.caption(11.5))
                .foregroundStyle(Palette.secondaryText)
        }
    }

    // MARK: - Page 2: Profiles & Keychain

    @ViewBuilder
    private var profilesPage: some View {
        settingsCard(UnbinL10n.t("Profile & Preset", "配置与模板")) {
            settingsRow(UnbinL10n.t("Profile", "当前配置")) {
                HStack(spacing: 8) {
                    Picker("", selection: $selectedID) {
                        if selectedID.isEmpty { Text(UnbinL10n.t("Unsaved", "未保存")).tag("") }
                        ForEach(profiles) { profile in
                            Text(UnbinL10n.displayProfileName(profile) + (profile.id == UserDefaults.standard.string(forKey: AIProviderProfileStore.activeIDKey) ? UnbinL10n.t(" · Active", " · 已启用") : ""))
                                .tag(profile.id)
                        }
                    }
                    .labelsHidden()
                    .fixedSize()
                    .onChange(of: selectedID) { _, next in
                        if let profile = profiles.first(where: { $0.id == next }) { show(profile) }
                    }
                    Button { add() } label: { Image(systemName: "plus") }
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                        .controlSize(.small)
                        .help(UnbinL10n.t("New Profile", "新建配置"))
                        .accessibilityLabel(UnbinL10n.t("Add Profile", "添加配置"))
                    Button(role: .destructive) { remove() } label: { Image(systemName: "trash") }
                        .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                        .controlSize(.small)
                        .disabled(selected == nil)
                        .help(UnbinL10n.t("Delete Profile", "删除配置"))
                        .accessibilityLabel(UnbinL10n.t("Delete Profile", "删除配置"))
                }
            }
            cardDivider()
            settingsRow(UnbinL10n.t("Preset", "配置模板")) {
                Picker("", selection: Binding(
                    get: { presetID },
                    set: { id in
                        guard let entry = AIProviderPreset.byID(id) else { return }
                        if id != presetID {
                            credentialAccount = "revo.provider.\(UUID().uuidString)"
                            credentialDraft = ""
                        }
                        presetID = id
                        transport = entry.transport
                        endpoint = entry.endpoint
                        model = entry.suggestedModel
                        name = UnbinL10n.displayPresetName(entry)
                        discoveredModels = []
                        modelSearch = ""
                    }
                )) {
                    ForEach(AIProviderPreset.all) { entry in Text(UnbinL10n.displayPresetName(entry)).tag(entry.id) }
                }
                .labelsHidden()
                .fixedSize()
            }
            cardDivider()
            settingsRow(UnbinL10n.t("Name", "名称")) {
                TextField(UnbinL10n.t("Name", "名称"), text: $name)
                    .textFieldStyle(.plain)
                    .multilineTextAlignment(.trailing)
                    .frame(width: 240)
            }
            cardDivider()
            settingsRow(UnbinL10n.t("Transport", "协议")) {
                Picker("", selection: $transport) {
                    ForEach(SemanticTransport.allCases) { kind in Text(kind.title).tag(kind) }
                }
                .labelsHidden()
                .fixedSize()
            }
            cardDivider()
            settingsRow(UnbinL10n.t("Model ID", "模型 ID")) {
                TextField("model-id", text: $model)
                    .textFieldStyle(.plain)
                    .font(RevoType.mono(12))
                    .multilineTextAlignment(.trailing)
                    .frame(width: 240)
            }
            cardDivider()
            settingsRow(usesCLI ? UnbinL10n.t("CLI URI", "CLI 地址") : UnbinL10n.t("Endpoint", "服务地址")) {
                HStack(spacing: 6) {
                    TextField("https://…", text: $endpoint)
                        .textFieldStyle(.plain)
                        .font(RevoType.mono(11.5))
                        .multilineTextAlignment(.trailing)
                        .frame(width: 250)
                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(endpoint, forType: .string)
                        statusMessage = UnbinL10n.t("Copied", "已复制")
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 11))
                            .foregroundStyle(Palette.secondaryText)
                    }
                    .buttonStyle(.plain)
                    .disabled(endpoint.isEmpty)
                    .help(UnbinL10n.t("Copy", "复制"))
                }
            }
            cardDivider()
            settingsRow(UnbinL10n.t("Timeout", "超时")) {
                Picker("", selection: $timeoutSeconds) {
                    ForEach(usesCLI ? [60, 180, 600, 1800] : [30, 60, 120, 180], id: \.self) {
                        Text("\($0)s").tag($0)
                    }
                }
                .labelsHidden()
                .fixedSize()
            }
            cardDivider()
            settingsRow(UnbinL10n.t("Auto Local AI", "本地自动分析"), subtitle: UnbinL10n.t("Loopback only", "仅本机回环")) {
                Toggle("", isOn: $automaticLocalAnalysis)
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .disabled(usesCLI || !isLocal || model.isEmpty)
            }
        }

        HStack(spacing: 10) {
            Button(UnbinL10n.t("Save & Enable", "保存并启用")) { _ = saveAndActivate() }
                .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                .disabled(validationMessage != nil)

            Button {
                showTestConfirmation = true
            } label: {
                if testingConnection { ProgressView().controlSize(.mini) }
                else { Text(UnbinL10n.t("Test", "测试")) }
            }
            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
            .disabled(testingConnection || model.isEmpty || endpoint.isEmpty)

            if let validationMessage {
                Text(validationMessage)
                    .font(RevoType.caption(11))
                    .foregroundStyle(Palette.warning)
            } else if let statusMessage {
                Text(statusMessage)
                    .font(RevoType.caption(11))
                    .foregroundStyle(Palette.secondaryText)
            }
        }

        if !usesCLI {
            settingsCard(UnbinL10n.t("Keychain", "钥匙串")) {
                settingsRow(UnbinL10n.t("Account", "账户")) {
                    TextField("account", text: $credentialAccount)
                        .textFieldStyle(.plain)
                        .font(RevoType.mono(11.5))
                        .multilineTextAlignment(.trailing)
                        .frame(width: 240)
                }
                cardDivider()
                settingsRow(UnbinL10n.t("New Key", "新密钥")) {
                    SecureField("••••••", text: $credentialDraft)
                        .textFieldStyle(.plain)
                        .font(RevoType.mono(12))
                        .multilineTextAlignment(.trailing)
                        .frame(width: 240)
                }
            }
            HStack(spacing: 8) {
                Button(UnbinL10n.t("Save Key", "保存密钥")) { saveKey() }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .disabled(credentialDraft.isEmpty || credentialAccount.isEmpty)
                Button(UnbinL10n.t("Delete Key", "删除密钥"), role: .destructive) { showDeleteKeyConfirmation = true }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .disabled(credentialAccount.isEmpty)
            }
        }
    }

    // MARK: - Page 3: Budget

    @ViewBuilder
    private var budgetPage: some View {
        settingsCard(UnbinL10n.t("Token Budget", "Token 预算")) {
            settingsRow(UnbinL10n.t("Per-Project Limit", "每项目上限"), subtitle: UnbinL10n.t("Blank = unlimited", "留空不限")) {
                TextField(UnbinL10n.t("Unlimited", "不限"), text: $maximumProjectTokens)
                    .textFieldStyle(.plain)
                    .font(RevoType.mono(12))
                    .multilineTextAlignment(.trailing)
                    .frame(width: 140)
                    .accessibilityLabel(UnbinL10n.t("Project token limit", "每项目 Token 上限"))
            }
        }
        if let budgetValidationMessage {
            Label(budgetValidationMessage, systemImage: "exclamationmark.circle")
                .font(RevoType.caption(11.5))
                .foregroundStyle(Palette.warning)
        }
    }

    // MARK: - Page 4: CLI Tools (Native SF Symbols Only — No AI-Generated App Icons)

    @ViewBuilder
    private var toolsPage: some View {
        settingsCard(UnbinL10n.t("CLI Tools", "命令行工具")) {
            cliToolRow(
                iconID: "codex-cli",
                symbol: "terminal",
                tint: Palette.accent,
                title: "Codex",
                vendor: "OpenAI",
                installed: SubscriptionTool.codex.findExecutable() != nil,
                readyOverride: codexSubscriptionReady,
                checking: checkingCodexSubscription,
                onSelect: { selectCLIPreset("codex-cli") },
                onRefresh: { Task { await refreshCodexSubscription() } },
                copyCmd: "codex login",
                copyMsg: UnbinL10n.t("Copied: codex login", "已复制 codex login"),
                docURL: "https://learn.chatgpt.com/docs/auth"
            )
            cardDivider()
            cliToolRow(
                iconID: "gemini-cli",
                symbol: "sparkles",
                tint: Color(red: 0.25, green: 0.56, blue: 0.96),
                title: "Gemini CLI",
                vendor: "Google",
                installed: SubscriptionTool.gemini.findExecutable() != nil,
                readyOverride: nil,
                checking: false,
                onSelect: { selectCLIPreset("gemini-cli") },
                onRefresh: nil,
                copyCmd: "gemini",
                copyMsg: UnbinL10n.t("Copied: gemini", "已复制 gemini"),
                docURL: "https://geminicli.com/docs/get-started/authentication/"
            )
            cardDivider()
            cliToolRow(
                iconID: "antigravity-cli",
                symbol: "cpu",
                tint: Color(red: 0.44, green: 0.46, blue: 0.96),
                title: "Antigravity",
                vendor: "Google",
                installed: SubscriptionTool.antigravity.findExecutable() != nil,
                readyOverride: nil,
                checking: false,
                onSelect: { selectCLIPreset("antigravity-cli") },
                onRefresh: nil,
                copyCmd: "agy models",
                copyMsg: UnbinL10n.t("Copied: agy models", "已复制 agy models"),
                docURL: "https://antigravity.google/docs/cli/headless/"
            )
            cardDivider()
            cliToolRow(
                iconID: "claude-plan-credits",
                symbol: "chevron.left.forwardslash.chevron.right",
                tint: Palette.warning,
                title: "Claude Code",
                vendor: "Anthropic",
                installed: SubscriptionTool.claude.findExecutable() != nil,
                readyOverride: nil,
                checking: false,
                onSelect: nil,
                onRefresh: nil,
                copyCmd: "claude",
                copyMsg: UnbinL10n.t("Copied: claude", "已复制 claude"),
                docURL: "https://code.claude.com/docs/en/setup"
            )
        }

        HStack(spacing: 10) {
            Button {
                NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/Utilities/Terminal.app"))
            } label: {
                Label(UnbinL10n.t("Terminal", "终端"), systemImage: "terminal")
            }
            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))

            Spacer()

            if let cliMessage {
                Text(cliMessage)
                    .font(RevoType.caption(11))
                    .foregroundStyle(Palette.secondaryText)
            }
        }
    }

    private func cliToolRow(
        iconID: String,
        symbol: String,
        tint: Color,
        title: String,
        vendor: String,
        installed: Bool,
        readyOverride: Bool?,
        checking: Bool,
        onSelect: (() -> Void)?,
        onRefresh: (() -> Void)?,
        copyCmd: String,
        copyMsg: String,
        docURL: String
    ) -> some View {
        let isCurrent = AIProviderProfileStore.current()?.presetID == iconID
        let ok = readyOverride ?? installed

        return HStack(spacing: 12) {
            Image(systemName: symbol)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(tint)
                .frame(width: 28, height: 28)
                .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 7, style: .continuous))

            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(Palette.ink)
                Text(vendor)
                    .font(RevoType.caption(11))
                    .foregroundStyle(Palette.muted)
            }

            Spacer()

            if checking {
                ProgressView().controlSize(.small)
            } else {
                Image(systemName: ok ? "checkmark.circle.fill" : "minus.circle")
                    .font(.system(size: 12))
                    .foregroundStyle(ok ? Palette.success : Palette.tertiary)
                    .help(installed ? (readyOverride == false ? UnbinL10n.t("Not logged in", "未登录") : UnbinL10n.t("Available", "可用")) : UnbinL10n.t("Not installed", "未安装"))
            }

            if let onSelect {
                Button(isCurrent ? UnbinL10n.t("Active", "当前") : UnbinL10n.t("Use", "选用"), action: onSelect)
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                    .controlSize(.small)
                    .disabled(!installed || isCurrent)
            }
            if let onRefresh {
                Button(action: onRefresh) {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11))
                }
                .buttonStyle(.plain)
                .foregroundStyle(Palette.secondaryText)
                .disabled(checking || !installed)
                .help(UnbinL10n.t("Refresh", "刷新"))
            }
            Button {
                copyCommand(copyCmd, message: copyMsg)
            } label: {
                Image(systemName: "doc.on.doc")
                    .font(.system(size: 11))
            }
            .buttonStyle(.plain)
            .foregroundStyle(Palette.secondaryText)
            .help(UnbinL10n.t("Copy: \(copyCmd)", "复制：\(copyCmd)"))

            Button {
                if let url = URL(string: docURL) { NSWorkspace.shared.open(url) }
            } label: {
                Image(systemName: "arrow.up.right.square")
                    .font(.system(size: 11))
            }
            .buttonStyle(.plain)
            .foregroundStyle(Palette.secondaryText)
            .help(UnbinL10n.t("Docs", "文档"))
        }
        .padding(.horizontal, 14)
        .frame(height: 50)
    }

    private func quickSelect(_ id: String) {
        guard let entry = AIProviderPreset.byID(id) else { return }
        testSucceeded = nil
        testMessage = nil
        if let existing = profiles.first(where: { $0.presetID == id }) {
            selectedID = existing.id
            show(existing)
            statusMessage = UnbinL10n.t("Loaded \(UnbinL10n.displayPresetName(entry)).", "已载入 \(UnbinL10n.displayPresetName(entry))。")
            return
        }
        let draft = AIProviderProfile.new(preset: entry)
        selectedID = ""
        show(draft)
        name = UnbinL10n.displayPresetName(entry)
        statusMessage = usesCLI
            ? UnbinL10n.t("Enable to activate CLI.", "启用后生效。")
            : UnbinL10n.t("Enter Model ID and Enable.", "填写模型 ID 后启用。")
    }

    private func cancelConnectionTest() {
        testTask?.cancel()
        testTask = nil
        testingConnection = false
        testSucceeded = nil
        testMessage = UnbinL10n.t("Cancelled.", "已取消。")
    }

    private func startConnectionTest() {
        guard saveAndActivate(),
              let provider = SemanticProviderPreferences.configuration() else { return }
        testingConnection = true
        testSucceeded = nil
        testMessage = nil
        let started = Date()
        testTask = Task { @MainActor in
            do {
                let result = try await ProviderConnectionProbe.run(provider: provider)
                guard !Task.isCancelled else { return }
                testSucceeded = true
                let seconds = Int(Date().timeIntervalSince(started))
                testMessage = UnbinL10n.t("OK (\(result.returnedModel), \(seconds)s).", "连接正常（\(result.returnedModel)，\(seconds)s）。")
            } catch is CancellationError {
                testSucceeded = nil
                testMessage = UnbinL10n.t("Cancelled.", "已取消。")
            } catch {
                guard !Task.isCancelled else { return }
                testSucceeded = false
                testMessage = UnbinL10n.t("Failed: \(error.localizedDescription)", "失败：\(error.localizedDescription)")
            }
            testingConnection = false
            testTask = nil
        }
    }

    private func load() {
        profiles = AIProviderProfileStore.load()
        if let current = AIProviderProfileStore.current() {
            selectedID = current.id
            show(current)
        } else {
            let first = AIProviderPreset.byID("openai-responses")!
            let draft = AIProviderProfile.new(preset: first)
            name = draft.name
            presetID = draft.presetID
            endpoint = draft.endpoint
            model = draft.model
            credentialAccount = draft.credentialAccount
            transport = draft.transport
            timeoutSeconds = draft.timeoutSeconds
        }
    }

    private func show(_ profile: AIProviderProfile) {
        name = profile.name
        presetID = profile.presetID
        endpoint = profile.endpoint
        model = profile.model
        credentialAccount = profile.credentialAccount
        transport = profile.transport
        timeoutSeconds = profile.timeoutSeconds
        credentialDraft = ""
        discoveredModels = []
        modelSearch = ""
        statusMessage = nil
    }

    private func add() {
        guard profiles.count < AIProviderProfileStore.maxProfiles else {
            statusMessage = UnbinL10n.t("Max 30 profiles.", "最多 30 个配置。"); return
        }
        let draft = AIProviderProfile.new(preset: AIProviderPreset.byID("openai-responses")!)
        profiles.append(draft)
        selectedID = draft.id
        show(draft)
        statusMessage = UnbinL10n.t("Draft created.", "已新建草稿。")
    }

    private func remove() {
        guard let selected else { return }
        profiles.removeAll { $0.id == selected.id }
        do {
            try AIProviderProfileStore.save(profiles)
            if UserDefaults.standard.string(forKey: AIProviderProfileStore.activeIDKey) == selected.id {
                if let next = profiles.first { AIProviderProfileStore.activate(next) }
                else {
                    UserDefaults.standard.removeObject(forKey: AIProviderProfileStore.activeIDKey)
                    for key in [SemanticProviderPreferences.endpointKey, SemanticProviderPreferences.modelKey,
                                SemanticProviderPreferences.credentialAccountKey, SemanticProviderPreferences.transportKey,
                                SemanticProviderPreferences.responseFormatKey] {
                        UserDefaults.standard.removeObject(forKey: key)
                    }
                }
            }
            selectedID = profiles.first?.id ?? ""
            if let next = profiles.first { show(next) }
            else { load() }
            statusMessage = UnbinL10n.t("Profile removed.", "已移除配置。")
        } catch { statusMessage = error.localizedDescription }
    }

    @discardableResult
    private func saveAndActivate() -> Bool {
        guard let url = URL(string: endpoint.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            statusMessage = UnbinL10n.t("Invalid URL.", "无效 URL。"); return false
        }
        guard ensureCredentialMatchesHost(url) else { return false }
        let account = credentialAccount.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidate = SemanticProviderConfiguration(endpoint: url,
            model: model.trimmingCharacters(in: .whitespacesAndNewlines),
            credentialAccount: account, timeoutSeconds: timeoutSeconds, transport: transport)
        do {
            try SemanticAnalysisSkill.validateProvider(candidate)
            let id = selectedID.isEmpty ? UUID().uuidString : selectedID
            if profiles.contains(where: { existing in
                existing.id != id && existing.credentialAccount == account
                    && URL(string: existing.endpoint)?.host != url.host
            }) {
                statusMessage = UnbinL10n.t("Keychain account belongs to another host.", "该钥匙串账户属于其他服务。");
                return false
            }
            // Verify cross-vendor isolation BEFORE touching the Keychain.
            if !usesCLI && !isLocal && !credentialDraft.isEmpty {
                let saveResult = SemanticCredentialStore.save(credentialDraft, account: account)
                guard saveResult == errSecSuccess else {
                    statusMessage = UnbinL10n.t("Keychain save failed (\(saveResult)).", "密钥保存失败（\(saveResult)）。")
                    return false
                }
                credentialDraft = ""
            }
            let result = AIProviderProfile(id: id,
                name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                presetID: presetID, endpoint: url.absoluteString, model: candidate.model,
                credentialAccount: account, transport: transport, timeoutSeconds: timeoutSeconds)
            if let i = profiles.firstIndex(where: { $0.id == id }) { profiles[i] = result }
            else { profiles.append(result) }
            try AIProviderProfileStore.save(profiles)
            AIProviderProfileStore.activate(result)
            selectedID = id
            statusMessage = UnbinL10n.t("Saved & enabled.", "已保存并启用。")
            return true
        } catch {
            statusMessage = error.localizedDescription
            return false
        }
    }

    @MainActor
    private func discoverModels() async {
        guard let url = URL(string: endpoint), !SemanticAnalysisSkill.cliTransports.contains(transport) else {
            statusMessage = UnbinL10n.t("No HTTP model directory.", "无 HTTP 模型目录。"); return
        }
        guard ensureCredentialMatchesHost(url) else { return }
        discoveringModels = true
        statusMessage = nil
        defer { discoveringModels = false }
        do {
            // The directory action is separately user-confirmed. Save an entered key
            // once so the caller does not need an extra "Save" step.
            if !isLocal && !credentialDraft.isEmpty {
                let account = credentialAccount.trimmingCharacters(in: .whitespacesAndNewlines)
                let saved = SemanticCredentialStore.save(credentialDraft, account: account)
                guard saved == errSecSuccess else {
                    statusMessage = UnbinL10n.t("Key save failed (\(saved)).", "密钥保存失败（\(saved)）。")
                    return
                }
                credentialDraft = ""
            }
            // Gemini's model ID is part of its request URL; a template is sufficient for
            // querying /models even before the user has selected a real model.
            let discoveryModel = model.isEmpty && transport == .geminiGenerateContent ? "MODEL" : model
            let provider = SemanticProviderConfiguration(endpoint: url, model: discoveryModel,
                credentialAccount: credentialAccount, timeoutSeconds: timeoutSeconds, transport: transport)
            let result = try await ProviderModelDiscovery.discover(provider)
            discoveredModels = result
            statusMessage = UnbinL10n.t("\(result.count) models loaded.", "已读取 \(result.count) 个模型。")
        } catch {
            discoveredModels = []
            statusMessage = error.localizedDescription
        }
    }

    /// A manually edited API hostname must never send an old vendor's saved Keychain secret.
    @discardableResult
    private func ensureCredentialMatchesHost(_ url: URL) -> Bool {
        guard AIProviderProfileStore.requiresCredentialRotation(previous: selected,
            endpoint: url, currentAccount: credentialAccount) else { return true }
        credentialAccount = "revo.provider.\(UUID().uuidString)"
        credentialDraft = ""
        statusMessage = UnbinL10n.t("Host changed: re-enter API Key.", "主机已变更，请重新输入密钥。")
        return false
    }

    @MainActor
    private func refreshCodexSubscription() async {
        guard SubscriptionTool.codex.findExecutable() != nil else {
            codexSubscriptionReady = false
            return
        }
        checkingCodexSubscription = true
        defer { checkingCodexSubscription = false }
        codexSubscriptionReady = await CodexSubscriptionRunner.isChatGPTSubscriptionReady()
    }

    private func selectCLIPreset(_ id: String) {
        guard let entry = AIProviderPreset.byID(id) else { return }
        if presetID != id {
            credentialAccount = "revo.provider.\(UUID().uuidString)"
            credentialDraft = ""
        }
        presetID = entry.id
        transport = entry.transport
        endpoint = entry.endpoint
        model = entry.suggestedModel
        name = UnbinL10n.displayPresetName(entry)
        discoveredModels = []
        modelSearch = ""
        page = .connection
        statusMessage = UnbinL10n.t("Selected \(UnbinL10n.displayPresetName(entry)). Click Enable.", "已选 \(UnbinL10n.displayPresetName(entry))，请点击启用。")
    }

    private func saveKey() {
        let code = SemanticCredentialStore.save(credentialDraft, account: credentialAccount)
        if code == errSecSuccess { credentialDraft = ""; statusMessage = UnbinL10n.t("Saved to Keychain.", "已保存至钥匙串。") }
        else { statusMessage = UnbinL10n.t("Save failed (\(code)).", "保存失败（\(code)）。") }
    }

    private func deleteKey() {
        let code = SemanticCredentialStore.delete(account: credentialAccount)
        statusMessage = code == errSecSuccess || code == errSecItemNotFound
            ? UnbinL10n.t("Key deleted.", "密钥已删除。") : UnbinL10n.t("Delete failed (\(code)).", "删除失败（\(code)）。")
    }

    private func copyCommand(_ command: String, message: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(command, forType: .string)
        cliMessage = message
    }
}

/// Only discovers official command-line tooling: never opens private auth files.
enum SubscriptionTool {
    case codex, claude, gemini, antigravity

    var name: String {
        switch self {
        case .codex: "codex"
        case .claude: "claude"
        case .gemini: "gemini"
        case .antigravity: "agy"
        }
    }

    func findExecutable() -> URL? {
        let home = FileManager.default.homeDirectoryForCurrentUser
        var paths = (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":").map(String.init)
        paths += ["/opt/homebrew/bin", "/usr/local/bin", home.appendingPathComponent(".local/bin").path,
                  home.appendingPathComponent(".npm-global/bin").path]
        for directory in paths {
            let url = URL(fileURLWithPath: directory).appendingPathComponent(name)
            if FileManager.default.isExecutableFile(atPath: url.path) { return url }
        }
        return nil
    }
}
