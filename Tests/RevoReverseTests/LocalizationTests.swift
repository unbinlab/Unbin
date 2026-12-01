import XCTest
@testable import RevoReverse

final class LocalizationTests: XCTestCase {
    private func withStoredLanguage(_ language: AppLanguage?, body: () throws -> Void) rethrows {
        let defaults = UserDefaults.standard
        let previous = defaults.object(forKey: AppLanguage.storageKey)
        defer {
            if let previous {
                defaults.set(previous, forKey: AppLanguage.storageKey)
            } else {
                defaults.removeObject(forKey: AppLanguage.storageKey)
            }
        }
        if let language {
            UnbinL10n.setLanguage(language, defaults: defaults)
        } else {
            defaults.removeObject(forKey: AppLanguage.storageKey)
        }
        try body()
    }

    private func containsHan(_ text: String) -> Bool {
        text.range(of: "\\p{Han}", options: .regularExpression) != nil
    }

    func testLanguageParsingAndDefault() {
        XCTAssertEqual(AppLanguage.parse("en"), .en)
        XCTAssertEqual(AppLanguage.parse("en-US"), .en)
        XCTAssertEqual(AppLanguage.parse("zh"), .zhHans)
        XCTAssertEqual(AppLanguage.parse("zh-Hans"), .zhHans)
        XCTAssertEqual(AppLanguage.parse("zh_CN"), .zhHans)
        XCTAssertNil(AppLanguage.parse("fr"))
        XCTAssertNil(AppLanguage.parse(nil))

        let envOverride = AppLanguage.parse(ProcessInfo.processInfo.environment[AppLanguage.envOverrideKey])
        withStoredLanguage(nil) {
            if let envOverride {
                XCTAssertEqual(AppLanguage.current, envOverride)
            } else {
                XCTAssertEqual(AppLanguage.current, .en)
            }
        }
    }

    func testUserDefaultsLanguageSwitchingWhenNotOverriddenByEnv() {
        guard ProcessInfo.processInfo.environment[AppLanguage.envOverrideKey] == nil else {
            return
        }
        withStoredLanguage(nil) {
            XCTAssertEqual(AppLanguage.current, .en)
            XCTAssertEqual(UnbinL10n.t("Start", "开始"), "Start")

            UnbinL10n.setLanguage(.zhHans)
            XCTAssertEqual(AppLanguage.current, .zhHans)
            XCTAssertEqual(UnbinL10n.t("Start", "开始"), "开始")

            UnbinL10n.setLanguage(.en)
            XCTAssertEqual(AppLanguage.current, .en)
            XCTAssertEqual(UnbinL10n.t("Start", "开始"), "Start")
        }
    }

    func testDisplayMappersAreNonEmptyAndPureInEnglishAndChinese() {
        let formats = ["iOS 应用归档", "macOS 应用包", "未知", "", "Mach-O"]
        for raw in formats {
            let en = UnbinL10n.displayFormat(raw, language: .en)
            let zh = UnbinL10n.displayFormat(raw, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en), "English format mapper leaked Han for \(raw): \(en)")
        }
        XCTAssertEqual(UnbinL10n.displayFormat("iOS 应用归档", language: .en), "iOS IPA")
        XCTAssertEqual(UnbinL10n.displayFormat("macOS 应用包", language: .en), "macOS .app")

        for raw in ["未知", "", "macOS", "iOS"] {
            let en = UnbinL10n.displayPlatform(raw, language: .en)
            let zh = UnbinL10n.displayPlatform(raw, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en), "English platform mapper leaked Han for \(raw): \(en)")
        }

        let stages = [
            "准备分析", "准备中", "检查文件结构", "文件检查完成", "评估执行条件",
            "正在恢复函数伪代码", "正在排序待检查函数", "正在建立静态调用图", "正在补全静态调用图",
            "正在分析优先函数", "等待远程分析授权", "静态检查完成", "完成",
            "研究记录保存失败", "已取消", "已暂停", "正在生成分支候选",
            "正在求解分支候选 2/4", "正在采集原生轨迹", "正在采集差分样本",
            "执行环境评估", "Ghidra 反编译", "Ghidra 分析阻断", "函数优先级",
            "函数优先级阻断", "静态调用图", "AI 语义恢复", "AI 语义回退（机器模式）",
            "AI 语义跳过（未授权）", "AI 语义跳过（机器模式）", "Deep 分支约束候选",
            "候选源码工程", "Swift 元数据", "有界行为校验",
        ]
        for stage in stages {
            let en = UnbinL10n.displayStage(stage, language: .en)
            let zh = UnbinL10n.displayStage(stage, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en), "English stage mapper leaked Han for \(stage): \(en)")
        }

        let categories = [
            "Localization", "Images and documents", "Audio", "Video", "Interface",
            "Asset catalogs", "Structured data", "Native libraries", "Fonts", "Other",
        ]
        for cat in categories {
            let en = UnbinL10n.displayResourceCategory(cat, language: .en)
            let zh = UnbinL10n.displayResourceCategory(cat, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en), "English resource category leaked Han for \(cat): \(en)")
        }

        for status in [
            ReconstructionVerificationStatus.buildVerified,
            .behaviorVerifiedBounded,
            .partiallyReconstructed,
            .researchOnly,
            .unsupported,
        ] {
            let en = UnbinL10n.displayVerificationStatus(status, language: .en)
            let zh = UnbinL10n.displayVerificationStatus(status, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en))
        }

        for transport in SemanticTransport.allCases {
            let en = UnbinL10n.displayTransport(transport, language: .en)
            let zh = UnbinL10n.displayTransport(transport, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en))
        }

        for preset in AIProviderPreset.all {
            let en = UnbinL10n.displayPresetName(preset, language: .en)
            let zh = UnbinL10n.displayPresetName(preset, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en), "English preset mapper leaked Han for \(preset.id): \(en)")

            let profile = AIProviderProfile.new(preset: preset)
            let profEn = UnbinL10n.displayProfileName(profile, language: .en)
            XCTAssertFalse(containsHan(profEn), "English profile mapper leaked Han for \(preset.id): \(profEn)")
        }

        for depth in StudyDepth.allCases {
            let en = UnbinL10n.displayDepth(depth, language: .en)
            let zh = UnbinL10n.displayDepth(depth, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en))
        }

        for mode in ReconstructionPipelineMode.allCases {
            let en = UnbinL10n.displayReconstructionMode(mode, language: .en)
            let zh = UnbinL10n.displayReconstructionMode(mode, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en))
        }

        for state in [
            AgentSessionState.created, .running, .awaitingApproval, .paused, .completed, .failed, .cancelled, .budgetExhausted
        ] {
            let en = UnbinL10n.displayAgentSessionState(state, language: .en)
            let zh = UnbinL10n.displayAgentSessionState(state, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en))
        }

        for sideEffect in AgentToolSideEffectClass.allCases {
            let en = UnbinL10n.displayAgentSideEffect(sideEffect, language: .en)
            let zh = UnbinL10n.displayAgentSideEffect(sideEffect, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en))
        }

        let evidenceTitles = [
            "用户选择的文件", "本机组件检查", "文件检查完成", "文件已导入",
            "静态分析环境", "检测到 Ghidra 静态分析环境", "Ghidra 静态分析环境不可用",
            "架构路线已识别", "二进制架构路线已识别", "元数据恢复完成",
            "Objective-C 元数据恢复完成", "Swift 元数据恢复完成", "Swift 元数据检查未完成", "IPA 资源发现完成", "mach-o-metadata 文件检查完成",
            "Ghidra 函数恢复完成", "Ghidra 分析阻断", "Ghidra 分析未完成",
            "Ghidra 结果无法保存", "Ghidra 阻断记录无法保存", "文件检查结果无法保存",
            "研究调度状态无法恢复", "研究完成状态无法保存", "取消状态无法保存", "暂停状态无法保存",
            "函数检查顺序", "函数检查顺序已生成", "函数复核优先级", "函数优先级阻断",
            "函数优先级 Skill 不可用", "函数优先级 Skill 未完成",
            "静态调用图", "静态调用图已建立", "静态调用图未完成", "静态调用图 Skill 未完成",
            "AI 语义阶段未完成", "AI 语义 Skill 未完成", "AI 语义调度未完成",
            "AI 语义阶段已跳过（用户未授权远程发送）", "AI 语义阶段未产出有效建议，已回退机器模式",
            "AI 语义阶段失败，已回退机器模式", "AI 语义阶段跳过，已回退机器模式",
            "AI 函数语义推测：foo",
            "Ghidra 分支约束候选已生成", "Deep 分支候选未生成", "Deep 分支候选扫描完成", "Deep 分支候选扫描受限",
            "差分执行分析已生成", "差分目标函数已路由", "差分目标分支已路由至约束求解",
            "差分后续实验结果已评估", "差分约束输入已完成 P-code 因果切片", "P-code 因果切片未完成",
            "动态切片已生成", "P-code 运行观察 · _f", "原生寄存器与内存轨迹 · _f",
            "Frida 与 P-code 在具体输入下匹配", "Frida 与 P-code 关联未通过", "运行轨迹已记录 · cond-1",
            "CEGIS 有限域候选已验证", "状态实验观察", "状态模型已恢复",
            "独立可编译源码工程重建", "独立可编译源码工程重建：buildVerified",
            "独立恢复工程行为对照观察", "独立恢复工程行为对照观察（2/2）",
        ]
        for title in evidenceTitles {
            let en = UnbinL10n.displayEvidenceTitle(title, language: .en)
            let zh = UnbinL10n.displayEvidenceTitle(title, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en), "English evidence title mapper leaked Han for \(title): \(en)")
        }
    }

    func testUIEnumsPreserveCanonicalRawValuesAndLocalizeTitles() {
        XCTAssertEqual(WorkbenchInspectorTab.status.rawValue, "分析状态")
        XCTAssertEqual(WorkbenchInspectorTab.evidence.rawValue, "函数证据")
        XCTAssertEqual(WorkbenchInspectorTab.calls.rawValue, "调用关系")
        XCTAssertEqual(WorkbenchInspectorTab.target.rawValue, "目标信息")
        XCTAssertEqual(WorkbenchRightPaneMode.inspector.rawValue, "检查器")
        XCTAssertEqual(WorkbenchRightPaneMode.aiChat.rawValue, "AI 对话")

        withStoredLanguage(.en) {
            guard ProcessInfo.processInfo.environment[AppLanguage.envOverrideKey] == nil else { return }
            for tab in WorkbenchInspectorTab.allCases {
                XCTAssertFalse(containsHan(tab.title))
            }
            for sort in WorkbenchFunctionSort.allCases {
                XCTAssertFalse(containsHan(sort.title))
            }
            for scope in WorkbenchFunctionScope.allCases {
                XCTAssertFalse(containsHan(scope.title))
            }
            for kind in [WorkbenchProposalKind.renameFunction, .addComment, .polishPseudocode] {
                XCTAssertFalse(containsHan(kind.displayLabel))
            }
            for status in [WorkbenchProposalStatus.pendingReview, .accepted, .rejected, .reverted] {
                XCTAssertFalse(containsHan(status.displayLabel))
            }
        }
    }

    func testDisplayStageDetailTranslatesAllCoordinatorStages() {
        let stageDetails = [
            "已导入独立研究工作区，正在启动静态检查与反编译；不会执行目标程序。",
            "正在读取目标结构并调度分析引擎…",
            "已完成静态检查。",
            "完成",
            "应用重启后已恢复任务记录；可继续尚未完成的静态检查。",
            "文件已导入到独立研究目录。尚未执行目标程序。",
            "从已保存的 Ghidra 函数结果重建静态引用；不会启动目标程序或调用模型。",
            "静态调用图未完成；其余研究结果已保留。可展开证据查看原因。",
            "静态调用图未完成；其他研究结果已保留并继续处理。",
            "读取架构、依赖、符号与可见的 Objective-C 元数据。不会启动导入的程序。",
            "检查本机可用的隔离执行与反编译组件。当前不会执行样本。",
            "Ghidra 正在静态分析二进制并导出函数地址、调用引用与伪代码；不会执行目标程序。",
            "函数优先级结果已作为 Derived 证据保存，可在证据记录中查看排序依据。",
            "静态调用图已作为 Derived 证据保存；它不代表运行覆盖或动态切片。",
            "正在映射 Ghidra 已记录的 CALL 引用；不会执行目标程序。",
            "根据真实 Ghidra 函数、调用关系、名称线索与伪代码完整度安排检查顺序。分数是启发式排序，不代表语义结论。",
            "已保存运行请求并取得本次执行授权；轨迹采集只针对项目内、哈希匹配的 macOS ARM64 文件，且不提供系统级沙盒。",
            "已保存运行请求并获得本次明确授权；Frida 将仅运行项目内哈希匹配的 macOS ARM64 Mach-O，且不提供系统级沙盒。",
            "AI 语义分析已停止；已保存的推断保留，未完成函数仍在队列中。",
            "AI 请求已停止；恢复时会重新排队该函数，不保留未验证的部分响应。",
            "AI 请求已停止；正在从队列恢复尚未完成的函数分析。",
            "已启用本地模型自动分析。正在对 Ghidra 伪代码生成可追溯的 Inferred 解释；不会上传目标二进制。",
            "已根据 Ghidra 结果准备 AI 语义分析任务。远程服务需要在函数浏览器中逐项授权后才会发送伪代码与关联证据。",
            "从优先级靠前且类型明确的 Ghidra 条件中求解少量输入候选；不会执行目标程序。",
            "Ghidra 函数恢复已完成并已暂停。继续时会从下一阶段恢复。",
            "Ghidra 已安全停止；恢复任务时会重新运行这一阶段。未完成的分析结果不会标记为完成。",
            "缺少与当前二进制哈希一致的 Ghidra 函数结果或恢复证据；未调用求解器。",
            "本机没有可用的 Z3 CLI；自动 Deep 候选需要 SMT 位向量求解，未退化成全宽枚举。",
            "识别到 arm64。确认后开始研究；不会自动执行目标程序。",
            "正在恢复函数伪代码已暂停。继续时会从当前阶段恢复。",
            "_main · 分支 1 · conditionTrue。候选只约束伪代码条件，仍需目标运行验证。",
            "在 12 个分支条件中没有发现单一、类型明确的整数输入候选。skipped",
            "检查 10 个条件，其中 4 个可映射到单一整数参数；尝试 8 个 true/false 候选，成功 5，失败 3。未支持条件：none。",
            "静态结构与 Ghidra 伪代码已保存。动态执行与行为验证尚未接入。 AI 语义分析尚未运行：未连接模型服务；可在研究工具中配置本地或远程模型。 有 2 项 AI 语义分析等待远程数据授权；尚未发送函数伪代码。",
            "已保存 ELF64 只读静态结构与符号分析结果。当前格式暂未启用 Ghidra 反编译与动态执行。",
            "静态文件检查已保存。动态执行和 Ghidra 反编译未完成。 调度预算已用完，仍有 3 项动作留在队列。",
            "Ghidra 结果无法保存：SQLite busy",
            "研究记录保存失败。",
        ]
        for detail in stageDetails {
            let en = UnbinL10n.displayStageDetail(detail, language: .en)
            let zh = UnbinL10n.displayStageDetail(detail, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en), "English stageDetail leaked Han for \(detail): \(en)")
            XCTAssertNotEqual(en, "Check console or evidence log for details.", "Fell back to generic detail for: \(detail)")
        }
    }

    func testProjectCountPluralization() {
        XCTAssertEqual(UnbinL10n.projectCount(0, language: .en), "0 projects")
        XCTAssertEqual(UnbinL10n.projectCount(1, language: .en), "1 project")
        XCTAssertEqual(UnbinL10n.projectCount(2, language: .en), "2 projects")
        XCTAssertEqual(UnbinL10n.projectCount(0, language: .zhHans), "0 个项目")
        XCTAssertEqual(UnbinL10n.projectCount(1, language: .zhHans), "1 个项目")
        XCTAssertEqual(UnbinL10n.projectCount(2, language: .zhHans), "2 个项目")
    }

    @MainActor
    func testProjectStoreAndGhidraAdapterErrorLocalization() throws {
        let envOverride = AppLanguage.parse(ProcessInfo.processInfo.environment[AppLanguage.envOverrideKey])
        let expectedHan = (envOverride ?? .en) == .zhHans

        let storeError1 = ProjectStoreError.sqlite(operation: UnbinL10n.t("open", "打开"), code: 1, message: "disk full")
        let storeError2 = ProjectStoreError.unavailable(UnbinL10n.t("Project ID cannot be empty", "项目 ID 不能为空"))
        let storeError3 = ProjectStoreError.corruptProject(UnbinL10n.t("1 unreadable record(s): bad", "无法读取 1 条研究记录：bad"))
        for err in [storeError1, storeError2, storeError3] {
            let desc = err.localizedDescription
            XCTAssertFalse(desc.isEmpty)
            XCTAssertEqual(containsHan(desc), expectedHan, "Unexpected Han state for ProjectStoreError: \(desc)")
        }

        let dummyBinary = FileManager.default.temporaryDirectory.appendingPathComponent("nonexistent-\(UUID().uuidString)")
        let dummyOut = FileManager.default.temporaryDirectory.appendingPathComponent("nonexistent-out-\(UUID().uuidString)")
        XCTAssertThrowsError(try GhidraAdapter.analyze(dummyBinary, outputDirectory: dummyOut, functionLimit: 0)) { error in
            let desc = error.localizedDescription
            XCTAssertFalse(desc.isEmpty)
            XCTAssertEqual(containsHan(desc), expectedHan, "Unexpected Han state for GhidraAdapter error: \(desc)")
        }

        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("l10n-ghidra-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        // Corrupt functions.json recovery error
        let badJSONOut = tempRoot.appendingPathComponent("bad-json", isDirectory: true)
        try FileManager.default.createDirectory(at: badJSONOut, withIntermediateDirectories: true)
        try Data("{corrupt".utf8).write(to: badJSONOut.appendingPathComponent("functions.json"))
        let dummyFile = tempRoot.appendingPathComponent("dummy_bin")
        try Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: dummyFile)
        XCTAssertThrowsError(try GhidraAdapter.recoverCompletedAnalysis(dummyFile, outputDirectory: badJSONOut)) { error in
            let desc = error.localizedDescription
            XCTAssertFalse(desc.isEmpty)
            XCTAssertEqual(containsHan(desc), expectedHan, "Unexpected Han state for GhidraAdapter.recoverCompletedAnalysis: \(desc)")
        }

        // Dynamic slice bounds error
        XCTAssertThrowsError(try GhidraAdapter.traceDynamicSlice(dummyFile, functionName: "_main", inputX0: 0, outputDirectory: tempRoot, maximumInstructions: 0)) { error in
            let desc = error.localizedDescription
            XCTAssertFalse(desc.isEmpty)
            XCTAssertEqual(containsHan(desc), expectedHan, "Unexpected Han state for GhidraAdapter.traceDynamicSlice: \(desc)")
        }

        // Invalid Mach-O error in analyze
        let textFile = tempRoot.appendingPathComponent("not_macho.txt")
        try Data("plain text".utf8).write(to: textFile)
        XCTAssertThrowsError(try GhidraAdapter.analyze(textFile, outputDirectory: tempRoot.appendingPathComponent("out2", isDirectory: true))) { error in
            let desc = error.localizedDescription
            XCTAssertFalse(desc.isEmpty)
            XCTAssertEqual(containsHan(desc), expectedHan, "Unexpected Han state for GhidraAdapter.analyze invalid Mach-O: \(desc)")
        }
    }

    func testEvidenceDetailAndSourceLocalizationHaveNoHanInEnglish() {
        let samples: [(detail: String, expectedTokens: [String])] = [
            ("检测到 Ghidra Headless 与 JDK 25；本次仍只进行静态分析，不会启动目标程序。", ["Ghidra Headless", "JDK 25"]),
            ("未检测到 Ghidra Headless 与 JDK 25；将保留已有静态结果。", ["Ghidra Headless", "JDK 25"]),
            ("SampleApp.app 已复制到独立研究工作区，准备执行分析。", ["SampleApp.app"]),
            ("arm64；30 个依赖；15302 个符号；182 个 Objective-C 类。", ["arm64", "30", "15302", "182"]),
            ("从 intake 结果的可见元数据中恢复 182 个类、184 个 selector、5 个方法符号。", ["182", "184", "5"]),
            ("格式：Mach-O；平台：macOS；架构：arm64；主架构：arm64；单一架构.\n静态路线：Ghidra AARCH64 静态分析。\n执行评估：Mach-O 架构与 Apple Silicon 匹配；这不授予运行权限，也不证明已有隔离执行环境。", ["Mach-O", "macOS", "arm64", "Ghidra AArch64"]),
            ("从 IPA Intake 的资源路径清单分类 4/5 项；忽略 1 个不安全路径。\nLocalization：4；示例：en.lproj/Localizable.strings\n清单 SHA-256：abcdef123456", ["4/5", "1", "abcdef123456"]),
            ("Ghidra 12.2 导出：120 个函数，其中 95 个获得伪代码。Binary SHA-256: 0123456789abcdef0123456789abcdef。", ["95/120", "0123456789ab"]),
            ("Ghidra 12.2 导出：8000 个函数，其中 7900 个获得伪代码。Binary SHA-256: 0123456789abcdef0123456789abcdef。已达到 8000 个函数上限。", ["7900/8000", "0123456789ab", "(8000 limit)"]),
            ("校验并恢复已保存的分析结果：3000 个函数，其中 2950 个获得伪代码。Binary SHA-256: 0123456789abcdef0123456789abcdef。已达到 3,000 个函数上限。", ["cached", "2950/3000", "(3,000 limit)"]),
            ("Function Prioritization 从 120 个函数中，仅对 95 个具有可用伪代码的函数排序；仅为启发式复核顺序，不推断函数实际语义。\n_main @ 0x1000 · score 33 · 入口或主调度函数名称", ["95/120", "_main", "0x1000", "33"]),
            ("_main · score 33\n入口或主调度函数名称; 被 4 个已分析函数调用（+16）; 非平凡函数体（256 bytes，+3）", ["_main", "33", "4 callers", "256 B"]),
            ("从 Ghidra 静态 CALL 引用建立了 40 个函数节点和 85 条边；80 条解析到已发现函数，5 条目标未解析。范围：full", ["40", "85", "80", "5"]),
            ("检查 10 个条件，其中 4 个可映射到单一整数参数；尝试 8 个 true/false 候选，成功 5，失败 3。未支持条件：_foo: 参数类型或签名不明确；_bar: 第 1 个条件语法不受支持；_baz: 第 2 个条件不是单一、已知类型的输入参数。候选仅满足 Ghidra 伪代码谓词，不证明原生路径可达或运行行为等价。", ["10", "4", "5/8", "3", "ambiguous parameter type or signature", "condition 1 syntax unsupported", "condition 2 is not a single typed input parameter"]),
            ("在 12 个分支条件中没有发现单一、类型明确的整数输入候选。_foo: 参数类型或签名不明确；_bar: 第 1 个条件语法不受支持", ["12", "ambiguous parameter type or signature", "condition 1 syntax unsupported"]),
            ("函数 _check @ 0x1040，条件：x < 10，分支：trueBranch。候选：x0=5。bounded 尚未执行目标进行行为验证。工件 SHA-256：deadbeefcafebabe。", ["_check", "0x1040", "x0=5", "deadbeefcafe"]),
            ("_check @ 0x1040，第 1 个分支（trueBranch）：timeout。目标未执行。", ["_check", "0x1040", "timeout"]),
            ("_check @ 0x1040，输入 x0=5。原因：未找到分支。已有差分、Ghidra 与约束证据已保留。", ["_check", "0x1040", "x0=5", "failed"]),
            ("实验 exp1 使用 2 次基线和 2 次变体运行；稳定新增函数 1 个、稳定移除函数 0 个、新增基本块 3 个、移除基本块 1 个、变化状态键 2 个、不稳定事件键 0 个。已提出 1 条后续实验草案；每条都需要新的逐次运行授权。比较器与规划器只分析已记录轨迹，不运行目标。工件 SHA-256：1234567890abcdef。", ["exp1", "+1/-0", "+3/-1", "1234567890ab"]),
            ("Frida 原生 ARM64 实测轨迹：从事件 ev1 的变量 x0 沿读写依赖反向追踪，纳入 12 个事件（数据依赖 8，控制依赖 4）。本结果仅覆盖该次有界执行路径。工件 SHA-256：fedcba987654。", ["ev1", "x0", "12", "fedcba987654"]),
            ("Ghidra AArch64 P-code Emulator 使用 x0=0x7 执行 42 条指令，返回 x0=0x1；记录 20 个 P-code 事件与 9 条数据/控制依赖。此证据来自函数级模拟执行。", ["0x7", "0x1", "42", "20", "9"]),
            ("Frida 观察到入口 x0=0x7、返回 x0=0x1，42 条指令；轨迹 SHA-256：0011223344556677。目标程序已在本地运行，采集不是沙盒。", ["0x7", "0x1", "42", "001122334455"]),
            ("已匹配函数入口与具体 x0=0x7，但运行轨迹与 P-code 路径未通过交叉检查：block mismatch", ["0x7", "block mismatch"]),
            ("已匹配函数入口与具体 x0=0x7，但运行轨迹与 P-code 路径未通过交叉检查：轨迹步数不足", ["0x7", "cross-check failed"]),
            ("已匹配函数入口与具体 x0=0x7，但运行轨迹与 P-code 路径未通过交叉检查：Frida 观察到的基本块入口未全部出现在对应 P-code 路径：0x1040, 0x1080。", ["0x7", "0x1040, 0x1080"]),
            ("已保存外部收集的运行 run-1：15 个事件、2 个输入步骤。此操作只记录轨迹，不启动目标程序。轨迹 SHA-256：89abcdef0123。", ["run-1", "15", "2", "89abcdef0123"]),
            ("函数 _f @ 0x100。候选：int f(int x);；记录 1 个反例、2 轮迭代。CEGIS 历史格式：3。参考程序观测：1→2。scope 工件 SHA-256：aabbccddeeff。", ["_f", "0x100", "1", "2", "aabbccddeeff"]),
            ("记录 16 次可重置进程查询；输入与输出保存在工件中。", ["16"]),
            ("恢复 4 个状态和 9 条转移。scope 工件 SHA-256：112233445566", ["4", "9", "112233445566"]),
            ("AI 候选名称：parseHeader\n用途推测：Parse Mach-O header\n推理依据：Reads magic\n模型不确定性（自评）：0.20\n未解决问题：none\n\n模型未返回可核验的 token 用量。\n\n此内容为模型推断，未经行为验证；不能据此视为原始源码或语义等价结论。", ["parseHeader", "Parse Mach-O header", "0.20"]),
            ("AI 候选名称：parseConfig\n用途推测：解析配置结构\n推理依据：检查字段长度\n模型不确定性（自评）：0.35\n未解决问题：无\n\n模型报告用量（chat）：输入 120 · 输出 未知 · 总计 未知 tokens。\n\n此内容为模型推断，未经行为验证；不能据此视为原始源码或语义等价结论。", ["Suggested: parseConfig", "Purpose:", "Rationale:", "0.35", "Open: none", "Usage (chat): in 120 • out unknown • total unknown tokens.", "Inferred by model; unverified."]),
            ("未配置可用的 AI 模型服务。请在设置中配置模型；本次已按机器模式继续生成候选源码工程。", ["No AI provider configured", "Continued in machine mode."]),
            ("恢复 8/10 个用户函数（覆盖率 80%，桩/跳板 1、加密不可读 0、反编译失败 1、严重警告 0），产物状态 complete，源码清单 5 个文件，编译通过（尝试 1 轮），行为对照 2/2 项一致。Ghidra 摘要：abcdef123456，报告 SHA-256：998877665544，zip ok。", ["8/10", "80%", "5", "2/2", "998877665544"]),
            ("在明确执行授权下完成 3 组有限输入差分执行观察（3/3 项一致）。", ["3/3", "3"]),
            ("恢复 4 个类型、1 个协议、2 条一致性（5 个 __swift5_* 节）；已保存 Analysis/Swift/swift_metadata.json。", ["4 types", "1 protocols", "2 conformances", "5 __swift5_* sections", "Analysis/Swift/swift_metadata.json"]),
            ("Ghidra 结果无法保存：输出已通过二进制 SHA-256 校验，但 SQLite 未能同时提交恢复证据与完成阶段。disk full 重试时会复用项目目录内已保存且哈希匹配的分析文件。", ["SQLite", "disk full"]),
        ]
        for (detail, tokens) in samples {
            let en = UnbinL10n.displayEvidenceDetail(detail, language: .en)
            let zh = UnbinL10n.displayEvidenceDetail(detail, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en), "English evidence detail leaked Han: \(en)")
            for token in tokens {
                XCTAssertTrue(en.contains(token), "Missing token '\(token)' in EN detail: \(en)")
            }
        }
        XCTAssertTrue(
            UnbinL10n.displayEvidenceDetail(
                "Ghidra 12.2 导出：8000 个函数，其中 7900 个获得伪代码。Binary SHA-256: 0123456789abcdef0123456789abcdef。已达到 8000 个函数上限。",
                language: .zhHans
            ).contains("（上限 8000）")
        )
        for rawArbitraryZH in ["未知阶段名称", "未匹配中文来源：测试", "外部轨迹提供者 · 自定义：子项"] {
            XCTAssertFalse(containsHan(UnbinL10n.displayStage(rawArbitraryZH, language: .en)))
            XCTAssertFalse(containsHan(UnbinL10n.displayEvidenceTitle(rawArbitraryZH, language: .en)))
            XCTAssertFalse(containsHan(UnbinL10n.displayEvidenceDetail(rawArbitraryZH, language: .en)))
            XCTAssertFalse(containsHan(UnbinL10n.displayEvidenceSource(rawArbitraryZH, language: .en)))
            XCTAssertFalse(containsHan(UnbinL10n.displayReconstructionStage(rawArbitraryZH, language: .en)))
        }

        let sources = [
            "用户选择的文件；未执行",
            "本机组件检查；动态执行环境未启用",
            "SkillExecutor / objc-metadata-recovery v1.0；复用 intake 结果，未重复解析二进制",
            "SwiftMetadataAnalyzer / unbin.swift-metadata.v1；Analysis/Swift/swift_metadata.json",
            "SkillExecutor / resource-discovery v1.0；复用 Intake 清单，未读取资源内容",
            "SkillExecutor / binary-architecture-detection v1.0；复用只读 Intake 事实",
            "Skill Router / ghidra-decompile v1.0；恢复哈希匹配的 Ghidra 12.2 已保存结果；未执行样本",
            "SkillExecutor / ghidra-decompile v1.0；Ghidra 12.2 Headless；未执行样本",
            "Function Prioritization Skill；Ghidra functions.json",
            "AutomaticConstraintPlanner / bounded-constraint-solving；未执行目标程序",
            "call-graph-analysis；主研究流程保留已有结果并继续。",
            "ProjectStore / SQLite；未将未提交结果标记为完成",
            "Ghidra 12.2 P-code Emulator；已授权的函数级具体输入；原始轨迹随动态切片工件导出",
            "外部轨迹提供者 · lldb；Analysis/Traces/t.json",
            "Revo Reverse / 已授权本机采集 · frida；Analysis/Traces/t.json",
        ]
        for src in sources {
            let en = UnbinL10n.displayEvidenceSource(src, language: .en)
            let zh = UnbinL10n.displayEvidenceSource(src, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en), "English evidence source leaked Han for '\(src)': \(en)")
        }

        let stages = [
            "AI 语义已跳过（未授权），回退机器模式",
            "AI 阶段未产出建议，回退机器模式",
            "AI 语义失败，自动回退机器模式",
            "未配置 AI 模型，回退机器模式",
            "机器模式：跳过 AI，直接生成候选源码工程",
            "正在生成候选源码工程并执行 clang 编译校验…",
            "AI 语义恢复（最多 4 个优先函数 · gpt-5）",
            "AI 语义恢复 (1/4)：_main",
            "AI 语义恢复完成（3 函数 · 2 条建议）",
            "源码重建完成（buildVerified）",
        ]
        for stage in stages {
            let en = UnbinL10n.displayReconstructionStage(stage, language: .en)
            let zh = UnbinL10n.displayReconstructionStage(stage, language: .zhHans)
            XCTAssertFalse(en.isEmpty)
            XCTAssertFalse(zh.isEmpty)
            XCTAssertFalse(containsHan(en), "English reconstruction stage leaked Han for '\(stage)': \(en)")
        }
    }

    func testTimestampFormattersRespectAppLanguage() {
        let fixedDate = Date(timeIntervalSince1970: 1_795_963_242)
        for formatted in [
            UnbinL10n.formatDateTime(fixedDate, language: .en),
            UnbinL10n.formatDateTimeShort(fixedDate, language: .en),
            UnbinL10n.formatTimeShort(fixedDate, language: .en),
            UnbinL10n.formatTimeStandard(fixedDate, language: .en),
        ] {
            XCTAssertFalse(formatted.isEmpty)
            XCTAssertFalse(containsHan(formatted), "English timestamp leaked Han: \(formatted)")
        }
        for formatted in [
            UnbinL10n.formatDateTime(fixedDate, language: .zhHans),
            UnbinL10n.formatDateTimeShort(fixedDate, language: .zhHans),
            UnbinL10n.formatTimeShort(fixedDate, language: .zhHans),
            UnbinL10n.formatTimeStandard(fixedDate, language: .zhHans),
        ] {
            XCTAssertFalse(formatted.isEmpty)
        }
        let zhFull = UnbinL10n.formatDateTime(fixedDate, language: .zhHans)
        XCTAssertTrue(containsHan(zhFull), "Expected Chinese date formatting in zhHans: \(zhFull)")
    }
}
