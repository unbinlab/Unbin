import Foundation

enum AppLanguage: String, CaseIterable, Identifiable, Sendable {
    case en = "en"
    case zhHans = "zh-Hans"

    static let storageKey = "appLanguage"
    static let envOverrideKey = "UNBIN_APP_LANGUAGE"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .en: "English"
        case .zhHans: "简体中文"
        }
    }

    var shortLabel: String {
        switch self {
        case .en: "EN"
        case .zhHans: "中文"
        }
    }

    var locale: Locale {
        switch self {
        case .en: Locale(identifier: "en_US")
        case .zhHans: Locale(identifier: "zh_Hans_CN")
        }
    }

    static func parse(_ raw: String?) -> AppLanguage? {
        guard let raw else { return nil }
        let normalized = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch normalized {
        case "en", "en-us", "en_us", "english":
            return .en
        case "zh", "zh-hans", "zh_hans", "zh-cn", "zh_cn", "zh-sg", "chinese":
            return .zhHans
        default:
            return nil
        }
    }

    static var current: AppLanguage {
        if let env = parse(ProcessInfo.processInfo.environment[envOverrideKey]) {
            return env
        }
        if let stored = parse(UserDefaults.standard.string(forKey: storageKey)) {
            return stored
        }
        return .en
    }
}

enum UnbinL10n {
    static func setLanguage(_ language: AppLanguage, defaults: UserDefaults = .standard) {
        defaults.set(language.rawValue, forKey: AppLanguage.storageKey)
    }

    static func t(
        _ en: String,
        _ zh: String,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch language {
        case .en: en
        case .zhHans: zh
        }
    }

    static func projectCount(
        _ count: Int,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        count == 1
            ? t("1 project", "1 个项目", language: language)
            : t("\(count) projects", "\(count) 个项目", language: language)
    }

    static func formatDateTime(_ date: Date, language: AppLanguage = AppLanguage.current) -> String {
        date.formatted(Date.FormatStyle(date: .abbreviated, time: .standard, locale: language.locale))
    }

    static func formatDateTimeShort(_ date: Date, language: AppLanguage = AppLanguage.current) -> String {
        date.formatted(Date.FormatStyle(date: .abbreviated, time: .shortened, locale: language.locale))
    }

    static func formatTimeShort(_ date: Date, language: AppLanguage = AppLanguage.current) -> String {
        date.formatted(Date.FormatStyle(date: .omitted, time: .shortened, locale: language.locale))
    }

    static func formatTimeStandard(_ date: Date, language: AppLanguage = AppLanguage.current) -> String {
        date.formatted(Date.FormatStyle(date: .omitted, time: .standard, locale: language.locale))
    }

    // MARK: - Canonical Persisted Key -> Display Mappers

    static func displayFormat(
        _ raw: String,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch raw {
        case "iOS 应用归档":
            return t("iOS IPA", "iOS 应用归档", language: language)
        case "macOS 应用包":
            return t("macOS .app", "macOS 应用包", language: language)
        case "Java Archive (JAR)":
            return t("Java Archive (JAR)", "Java 归档 (JAR)", language: language)
        case "Java Class (.class)":
            return t("Java Class (.class)", "Java 类 (.class)", language: language)
        case "Android APK":
            return t("Android APK", "Android APK", language: language)
        case "Android DEX":
            return t("Android DEX", "Android DEX", language: language)
        case ".NET Managed Assembly (CIL)":
            return t(".NET Assembly (CIL)", ".NET 托管程序集 (CIL)", language: language)
        case "Unity Mono .NET Assembly (CIL)":
            return t("Unity Mono (.NET CIL)", "Unity Mono (.NET CIL)", language: language)
        case ".NET / CIL Assembly":
            return t(".NET / CIL Assembly", ".NET / CIL 程序集", language: language)
        case "Electron ASAR", "Electron .app (ASAR)":
            return raw
        case "未知", "":
            return t("Unknown", "未知", language: language)
        default:
            return raw
        }
    }

    static func displayPlatform(
        _ raw: String,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch raw {
        case "未知", "":
            return t("Unknown", "未知", language: language)
        default:
            return raw
        }
    }

    static func displayStage(
        _ raw: String,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        if raw.hasPrefix("正在求解分支候选 ") {
            let suffix = String(raw.dropFirst("正在求解分支候选 ".count))
            return t("Solving \(suffix)", raw, language: language)
        }
        switch raw {
        case "准备分析", "准备中":
            return t("Preparing", "准备中", language: language)
        case "检查文件结构":
            return t("Inspecting", "检查文件", language: language)
        case "文件检查完成":
            return t("Validated", "检查完成", language: language)
        case "评估执行条件":
            return t("Checking Tools", "评估环境", language: language)
        case "正在恢复函数伪代码":
            return t("Decompiling", "反编译中", language: language)
        case "正在排序待检查函数":
            return t("Ranking", "函数排序", language: language)
        case "正在建立静态调用图":
            return t("Call Graph", "构建调用图", language: language)
        case "正在补全静态调用图":
            return t("Completing Call Graph", "正在补全静态调用图", language: language)
        case "正在分析优先函数":
            return t("AI Analysis", "AI 分析中", language: language)
        case "等待远程分析授权":
            return t("Awaiting Auth", "等待授权", language: language)
        case "静态检查完成", "完成":
            return t("Done", "已完成", language: language)
        case "研究记录保存失败":
            return t("Save Failed", "保存失败", language: language)
        case "已取消":
            return t("Cancelled", "已取消", language: language)
        case "已暂停":
            return t("Paused", "已暂停", language: language)
        case "正在生成分支候选":
            return t("Branch Solving", "分支求解", language: language)
        case "正在采集原生轨迹":
            return t("Tracing", "轨迹采集中", language: language)
        case "正在采集差分样本":
            return t("Diff Tracing", "差分采集中", language: language)
        case "执行环境评估":
            return t("Environment Check", "环境评估", language: language)
        case "Ghidra 反编译":
            return t("Ghidra Decompile", "Ghidra 反编译", language: language)
        case "Ghidra 分析阻断":
            return t("Ghidra Blocked", "Ghidra 阻断", language: language)
        case "函数优先级":
            return t("Function Ranking", "函数优先级", language: language)
        case "函数优先级阻断":
            return t("Ranking Skipped", "优先级跳过", language: language)
        case "静态调用图":
            return t("Call Graph", "静态调用图", language: language)
        case "AI 语义恢复":
            return t("AI Semantics", "AI 语义", language: language)
        case "AI 语义回退（机器模式）":
            return t("AI Fallback (Machine)", "AI 回退（机器）", language: language)
        case "AI 语义跳过（未授权）":
            return t("AI Skipped (Unauth)", "AI 跳过（未授权）", language: language)
        case "AI 语义跳过（机器模式）":
            return t("AI Skipped (Machine)", "AI 跳过（机器）", language: language)
        case "Deep 分支约束候选":
            return t("Z3 Constraints", "Z3 分支约束", language: language)
        case "候选源码工程":
            return t("Source Project", "候选源码工程", language: language)
        case "Swift 元数据":
            return t("Swift Metadata", "Swift 元数据", language: language)
        case "有界行为校验":
            return t("Behavior Check", "有界行为校验", language: language)
        default:
            return language == .en ? ensureNoHanInEnglish(raw, fallback: "Stage") : raw
        }
    }

    static func displayStageDetail(
        _ raw: String,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch raw {
        case "已导入独立研究工作区，正在启动静态检查与反编译；不会执行目标程序。":
            return t("Imported. Running static analysis.", "已导入，正在静态分析。", language: language)
        case "正在读取目标结构并调度分析引擎…":
            return t("Inspecting target structure…", "正在读取结构并调度…", language: language)
        case "已完成静态检查。":
            return t("Static analysis complete.", "静态分析完成。", language: language)
        case "完成":
            return t("Done", "完成", language: language)
        case "应用重启后已恢复任务记录；可继续尚未完成的静态检查。":
            return t("Task restored; ready to resume.", "任务已恢复，可继续静态检查。", language: language)
        case "文件已导入到独立研究目录。尚未执行目标程序。":
            return t("Imported to workspace.", "已导入工作区。", language: language)
        case "从已保存的 Ghidra 函数结果重建静态引用；不会启动目标程序或调用模型。":
            return t("Rebuilding call references from Ghidra output.", "正在重建 Ghidra 静态引用。", language: language)
        case "静态调用图未完成；其余研究结果已保留。可展开证据查看原因。":
            return t("Call graph incomplete; prior results kept.", "调用图未完成，已保留其余结果。", language: language)
        case "静态调用图未完成；其他研究结果已保留并继续处理。":
            return t("Call graph incomplete; continuing.", "调用图未完成，继续处理。", language: language)
        case "读取架构、依赖、符号与可见的 Objective-C 元数据。不会启动导入的程序。":
            return t("Reading architectures, libs, symbols, ObjC metadata.", "读取架构、依赖、符号与 ObjC 元数据。", language: language)
        case "检查本机可用的隔离执行与反编译组件。当前不会执行样本。":
            return t("Checking local Ghidra/Z3 toolchain.", "检查本机 Ghidra/Z3 工具链。", language: language)
        case "Ghidra 正在静态分析二进制并导出函数地址、调用引用与伪代码；不会执行目标程序。":
            return t("Ghidra analyzing & exporting pseudocode.", "Ghidra 正在反编译并导出伪代码。", language: language)
        case "函数优先级结果已作为 Derived 证据保存，可在证据记录中查看排序依据。":
            return t("Function ranking saved.", "函数优先级已保存。", language: language)
        case "静态调用图已作为 Derived 证据保存；它不代表运行覆盖或动态切片。":
            return t("Static call graph saved.", "静态调用图已保存。", language: language)
        case "正在映射 Ghidra 已记录的 CALL 引用；不会执行目标程序。":
            return t("Mapping Ghidra CALL references.", "正在映射 Ghidra CALL 引用。", language: language)
        case "根据真实 Ghidra 函数、调用关系、名称线索与伪代码完整度安排检查顺序。分数是启发式排序，不代表语义结论。":
            return t("Ranking functions by calls, names, and decompilation.", "按调用、名称与反编译完整度排序。", language: language)
        case "已保存运行请求并取得本次执行授权；轨迹采集只针对项目内、哈希匹配的 macOS ARM64 文件，且不提供系统级沙盒。":
            return t("Differential run authorized (ARM64, unsandboxed).", "已授权差分采集（ARM64，无沙盒）。", language: language)
        case "已保存运行请求并获得本次明确授权；Frida 将仅运行项目内哈希匹配的 macOS ARM64 Mach-O，且不提供系统级沙盒。":
            return t("Frida trace authorized (ARM64 Mach-O, unsandboxed).", "已授权 Frida 采集（ARM64，无沙盒）。", language: language)
        case "AI 语义分析已停止；已保存的推断保留，未完成函数仍在队列中。":
            return t("AI analysis stopped; remaining queued.", "AI 分析已停止，剩余已排队。", language: language)
        case "AI 请求已停止；恢复时会重新排队该函数，不保留未验证的部分响应。":
            return t("AI request stopped; will re-queue on resume.", "AI 请求已停止，恢复时重排。", language: language)
        case "AI 请求已停止；正在从队列恢复尚未完成的函数分析。":
            return t("AI request stopped; resuming queue.", "AI 请求已停止，正恢复队列。", language: language)
        case "已启用本地模型自动分析。正在对 Ghidra 伪代码生成可追溯的 Inferred 解释；不会上传目标二进制。":
            return t("Local AI running on pseudocode.", "本地 AI 正在分析伪代码。", language: language)
        case "已根据 Ghidra 结果准备 AI 语义分析任务。远程服务需要在函数浏览器中逐项授权后才会发送伪代码与关联证据。":
            return t("AI tasks queued; authorize per function.", "AI 任务已排队，需逐项授权。", language: language)
        case "从优先级靠前且类型明确的 Ghidra 条件中求解少量输入候选；不会执行目标程序。":
            return t("Solving typed Z3 branch candidates.", "正在求解 Z3 分支候选。", language: language)
        case "Ghidra 函数恢复已完成并已暂停。继续时会从下一阶段恢复。":
            return t("Ghidra done and paused; resume next stage.", "Ghidra 已完成并暂停。", language: language)
        case "Ghidra 已安全停止；恢复任务时会重新运行这一阶段。未完成的分析结果不会标记为完成。":
            return t("Ghidra stopped; resume re-runs stage.", "Ghidra 已停止，恢复时重跑。", language: language)
        case "缺少与当前二进制哈希一致的 Ghidra 函数结果或恢复证据；未调用求解器。":
            return t("Missing hash-matched Ghidra data; solver skipped.", "缺少匹配 Ghidra 结果，跳过求解。", language: language)
        case "本机没有可用的 Z3 CLI；自动 Deep 候选需要 SMT 位向量求解，未退化成全宽枚举。":
            return t("Z3 CLI unavailable; branch solving skipped.", "Z3 不可用，已跳过分支求解。", language: language)
        default:
            guard language == .en else { return raw }
            if let translated = translateDynamicStageDetailToEnglish(raw) {
                return ensureNoHanInEnglish(translated, fallback: "Check console or evidence log for details.")
            }
            if raw.range(of: "\\p{Han}", options: .regularExpression) != nil {
                let stage = displayStage(raw, language: .en)
                if stage != raw && stage != "Stage" {
                    return ensureNoHanInEnglish(stage, fallback: "Check console or evidence log for details.")
                }
                return "Check console or evidence log for details."
            }
            return raw
        }
    }

    private static func translateDynamicStageDetailToEnglish(_ raw: String) -> String? {
        if raw.hasPrefix("识别到 "), let dotRange = raw.range(of: "。确认后开始研究") {
            let rawArch = String(raw["识别到 ".endIndex..<dotRange.lowerBound])
            let arch = rawArch == "未知" ? "unknown" : ensureNoHanInEnglish(rawArch, fallback: "unknown")
            return "Detected \(arch). Ready to inspect (no execution)."
        }
        if raw.hasSuffix("已暂停。继续时会从当前阶段恢复。"),
           let suffixRange = raw.range(of: "已暂停。继续时会从当前阶段恢复。") {
            let stageName = String(raw[..<suffixRange.lowerBound])
            return "\(displayStage(stageName, language: .en)) paused. Resume continues from this stage."
        }
        if let branchMatch = firstCapture(
            in: raw,
            pattern: #"^(.+?) · 分支 (\d+) · ([A-Za-z0-9_.-]+)。候选只约束伪代码条件"#
        ) {
            return "\(branchMatch[0]) - Branch \(branchMatch[1]) (\(branchMatch[2])). Constrained on pseudocode; unverified at runtime."
        }
        if let noCandidateMatch = firstCapture(
            in: raw,
            pattern: #"^在 (\d+) 个分支条件中没有发现单一、类型明确的整数输入候选。"#
        ) {
            return "No single typed integer branch candidates found across \(noCandidateMatch[0]) condition(s)."
        }
        if let deepSummaryMatch = firstCapture(
            in: raw,
            pattern: #"^检查 (\d+) 个条件，其中 (\d+) 个可映射到单一整数参数；尝试 (\d+) 个 true/false 候选，成功 (\d+)，失败 (\d+)。"#
        ) {
            return "Checked \(deepSummaryMatch[0]) conditions (\(deepSummaryMatch[1]) eligible); solved \(deepSummaryMatch[3])/\(deepSummaryMatch[2]) candidates (\(deepSummaryMatch[4]) failed)."
        }
        if let completion = translateCompletionStageDetailToEnglish(raw) {
            return completion
        }
        if raw.hasPrefix("Ghidra 结果无法保存：") { return "Failed to save Ghidra results to SQLite." }
        if raw.hasPrefix("Ghidra 分析失败记录无法保存：") { return "Failed to save Ghidra failure record to SQLite." }
        if raw.hasPrefix("文件识别结果无法保存：") { return "Failed to save intake inspection results to SQLite." }
        if raw.hasPrefix("研究完成状态无法保存：") { return "Failed to save completion state to SQLite." }
        if raw.hasPrefix("暂停状态无法保存：") { return "Failed to save paused state to SQLite." }
        if raw.hasPrefix("取消状态无法保存：") { return "Failed to save cancelled state to SQLite." }
        if raw.hasPrefix("研究记录写入失败") || raw.hasPrefix("研究记录保存失败") {
            return "Failed to save project record to SQLite."
        }
        return nil
    }

    private static func translateCompletionStageDetailToEnglish(_ raw: String) -> String? {
        var baseEN: String?
        if raw.hasPrefix("静态结构与 Ghidra 伪代码已保存。动态执行与行为验证尚未接入。") {
            baseEN = "Static structure & Ghidra pseudocode saved (no execution)."
        } else if let staticMatch = firstCapture(
            in: raw,
            pattern: #"^已保存 (.+?) 只读静态结构与符号分析结果。当前格式暂未启用 Ghidra 反编译与动态执行。"#
        ) {
            let fmt = displayFormat(staticMatch[0], language: .en)
            baseEN = "Saved \(fmt) static structure & symbols (no Ghidra/execution)."
        } else if raw.hasPrefix("静态文件检查已保存。动态执行和 Ghidra 反编译未完成。") {
            baseEN = "Static inspection saved (Ghidra/execution incomplete)."
        }
        guard let baseEN else { return nil }
        var parts = [baseEN]
        if raw.contains("AI 语义分析尚未运行：本地模型已配置") {
            parts.append("AI analysis idle (manual start available).")
        } else if raw.contains("AI 语义分析尚未运行：未连接模型服务") {
            parts.append("AI analysis idle (no model configured).")
        }
        if let m = firstCapture(in: raw, pattern: #"有 (\d+) 项 AI 语义分析等待远程数据授权"#) {
            parts.append("\(m[0]) AI task(s) awaiting remote authorization.")
        }
        if let m = firstCapture(in: raw, pattern: #"有 (\d+) 项运行时实验等待明确授权"#) {
            parts.append("\(m[0]) runtime experiment(s) awaiting authorization.")
        }
        if let m = firstCapture(in: raw, pattern: #"有 (\d+) 项研究动作因缺少对应 Skill 未执行"#) {
            parts.append("\(m[0]) action(s) skipped (skill unavailable).")
        }
        if let m = firstCapture(in: raw, pattern: #"调度预算已用完，仍有 (\d+) 项动作留在队列"#) {
            parts.append("Scheduler budget reached (\(m[0]) queued).")
        }
        if let m = firstCapture(in: raw, pattern: #"模型 token 预算已达上限；未发送的语义请求仍留在队列（(\d+) 项）"#) {
            parts.append("Token budget reached (\(m[0]) queued).")
        }
        if raw.contains("模型用量无法安全计量；预算模式已停止后续请求。") {
            parts.append("Model usage unavailable; budget guard stopped requests.")
        }
        if let m = firstCapture(in: raw, pattern: #"有 (\d+) 项动作未产生新证据，调度已停止"#) {
            parts.append("\(m[0]) action(s) stalled without new evidence.")
        }
        if let m = firstCapture(in: raw, pattern: #"有 (\d+) 项研究动作未完成；可在调度记录中查看原因"#) {
            parts.append("\(m[0]) action(s) incomplete; see scheduler log.")
        }
        if let m = firstCapture(in: raw, pattern: #"仍有 (\d+) 项研究动作留在队列"#) {
            parts.append("\(m[0]) action(s) remaining in queue.")
        }
        return parts.joined(separator: " ")
    }

    private static func firstCapture(in text: String, pattern: String) -> [String]? {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        guard let match = regex.firstMatch(in: text, range: range), match.numberOfRanges > 1 else { return nil }
        return (1..<match.numberOfRanges).compactMap { idx in
            guard let r = Range(match.range(at: idx), in: text) else { return nil }
            return String(text[r])
        }
    }

    static func displayResourceCategory(
        _ raw: String,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch raw {
        case "Localization":
            return t("Localization", "本地化", language: language)
        case "Images and documents":
            return t("Images & Docs", "图片与文档", language: language)
        case "Audio":
            return t("Audio", "音频", language: language)
        case "Video":
            return t("Video", "视频", language: language)
        case "Interface":
            return t("Interface", "界面", language: language)
        case "Asset catalogs":
            return t("Asset Catalogs", "资源目录", language: language)
        case "Structured data":
            return t("Structured Data", "结构化数据", language: language)
        case "Native libraries":
            return t("Native Libraries", "原生库", language: language)
        case "Fonts":
            return t("Fonts", "字体", language: language)
        case "Other":
            return t("Other", "其他", language: language)
        default:
            return raw
        }
    }

    static func displayVerificationStatus(
        _ status: ReconstructionVerificationStatus,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch status {
        case .buildVerified:
            return t("Build Verified", "编译通过", language: language)
        case .behaviorVerifiedBounded:
            return t("Bounded Verified", "有界验证", language: language)
        case .partiallyReconstructed:
            return t("Partial", "部分恢复", language: language)
        case .researchOnly:
            return t("Research Only", "仅研究", language: language)
        case .unsupported:
            return t("Unsupported", "不支持", language: language)
        }
    }

    static func displayTransport(
        _ transport: SemanticTransport,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch transport {
        case .openAIChat:
            return t("OpenAI Chat", "OpenAI 兼容 Chat", language: language)
        case .openAIResponses:
            return t("OpenAI Responses", "OpenAI Responses", language: language)
        case .anthropicMessages:
            return t("Anthropic Messages", "Anthropic Messages", language: language)
        case .geminiGenerateContent:
            return t("Google Gemini", "Google Gemini", language: language)
        case .codexCLI:
            return t("Codex CLI", "Codex CLI · ChatGPT", language: language)
        case .geminiCLI:
            return t("Gemini CLI", "Gemini CLI · Google", language: language)
        case .antigravityCLI:
            return t("Antigravity CLI", "Antigravity CLI · Google", language: language)
        }
    }

    static func displayPresetName(
        _ preset: AIProviderPreset,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch preset.id {
        case "codex-cli":
            return t("Codex CLI (ChatGPT)", "Codex CLI · ChatGPT", language: language)
        case "gemini-cli":
            return t("Gemini CLI (Google)", "Gemini CLI · Google", language: language)
        case "antigravity-cli":
            return t("Antigravity CLI (Google)", "Antigravity CLI · Google", language: language)
        case "claude-plan-credits":
            return t("Claude API Credits", "Claude Max/Ultra API 额度", language: language)
        case "bigmodel":
            return t("Zhipu GLM API", "智谱 GLM API", language: language)
        case "bigmodel-coding":
            return t("Zhipu GLM Coding", "智谱 GLM Coding API", language: language)
        case "dashscope":
            return t("Alibaba Qwen", "阿里云百炼 Qwen", language: language)
        case "siliconflow":
            return t("SiliconFlow", "硅基流动", language: language)
        case "lmstudio":
            return t("LM Studio (Local)", "LM Studio（本机）", language: language)
        case "ollama":
            return t("Ollama (Local)", "Ollama（本机）", language: language)
        case "custom":
            return t("Custom OpenAI", "自定义 OpenAI 服务", language: language)
        default:
            return preset.name
        }
    }

    static func displayProfileName(
        _ profile: AIProviderProfile,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        if let matched = AIProviderPreset.all.first(where: { $0.name == profile.name }) {
            return displayPresetName(matched, language: language)
        }
        if profile.name == "旧版配置" || profile.name == "Legacy Profile" {
            return t("Legacy Profile", "旧版配置", language: language)
        }
        return profile.name
    }

    static func displayDepth(
        _ depth: StudyDepth,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch depth {
        case .quick: return t("Quick", "快速", language: language)
        case .standard: return t("Standard", "标准", language: language)
        case .deep: return t("Deep", "深度", language: language)
        }
    }

    static func displayReconstructionMode(
        _ mode: ReconstructionPipelineMode,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch mode {
        case .machineOnly: return t("Machine Only", "纯机器", language: language)
        case .machineWithAI: return t("Machine + AI", "机器 + AI", language: language)
        }
    }

    static func displayAgentSessionState(
        _ state: AgentSessionState,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch state {
        case .created: return t("Ready", "就绪", language: language)
        case .running: return t("Running", "运行中", language: language)
        case .awaitingApproval: return t("Approval Required", "待批准", language: language)
        case .paused: return t("Paused", "已暂停", language: language)
        case .completed: return t("Completed", "已完成", language: language)
        case .failed: return t("Failed", "失败", language: language)
        case .cancelled: return t("Cancelled", "已取消", language: language)
        case .budgetExhausted: return t("Budget Exhausted", "预算耗尽", language: language)
        }
    }

    static func displayAgentSideEffect(
        _ effect: AgentToolSideEffectClass,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        switch effect {
        case .readOnly: return t("Read-Only", "只读", language: language)
        case .workspaceWrite: return t("Workspace Write", "工作区写入", language: language)
        case .controlledBuild: return t("Local Build", "本地构建", language: language)
        case .targetExecution: return t("Target Execution", "目标执行", language: language)
        case .remoteModelCall: return t("Remote Model", "远端模型", language: language)
        }
    }
}
