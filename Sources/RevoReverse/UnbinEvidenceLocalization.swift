import Foundation

extension UnbinL10n {
    // MARK: - Evidence Titles

    static func displayEvidenceTitle(
        _ title: String,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        let resolved: String
        if let mapped = mapPrefixedEvidenceTitle(title, language: language) {
            resolved = mapped
        } else if let mapped = mapExactEvidenceTitle(title, language: language) {
            resolved = mapped
        } else {
            resolved = language == .en ? fallbackEvidenceTextToEnglish(title) : title
        }
        return language == .en ? ensureNoHanInEnglish(resolved) : resolved
    }

    private static func mapPrefixedEvidenceTitle(_ title: String, language: AppLanguage) -> String? {
        if title.hasSuffix(" 文件检查完成") {
            let prefix = String(title.dropLast(" 文件检查完成".count))
            return t("\(prefix) Inspect Done", "\(prefix) 检查完成", language: language)
        }
        if title.hasPrefix("P-code 运行观察 · ") {
            let fn = String(title.dropFirst("P-code 运行观察 · ".count))
            return t("P-code Run • \(fn)", "P-code 运行 · \(fn)", language: language)
        }
        if title.hasPrefix("原生寄存器与内存轨迹 · ") {
            let fn = String(title.dropFirst("原生寄存器与内存轨迹 · ".count))
            return t("Native Trace • \(fn)", "原生轨迹 · \(fn)", language: language)
        }
        if title.hasPrefix("运行轨迹已记录 · ") {
            let cond = String(title.dropFirst("运行轨迹已记录 · ".count))
            return t("Trace • \(cond)", "轨迹 · \(cond)", language: language)
        }
        if title.hasPrefix("AI 函数语义推测：") {
            let name = String(title.dropFirst("AI 函数语义推测：".count))
            return t("AI Semantic: \(name)", "AI 语义：\(name)", language: language)
        }
        if title.hasPrefix("独立可编译源码工程重建：") {
            let rawStatus = String(title.dropFirst("独立可编译源码工程重建：".count))
            let statusLabel = ReconstructionVerificationStatus(rawValue: rawStatus)
                .map { displayVerificationStatus($0, language: language) } ?? rawStatus
            return t("C Project: \(statusLabel)", "候选源码：\(statusLabel)", language: language)
        }
        if title.hasPrefix("独立恢复工程行为对照观察") {
            let suffix = String(title.dropFirst("独立恢复工程行为对照观察".count))
            let enSuffix = suffix.replacingOccurrences(of: "（", with: " (").replacingOccurrences(of: "）", with: ")")
            return t("Behavior Check\(enSuffix)", "行为对照\(suffix)", language: language)
        }
        return nil
    }

    private static func mapExactEvidenceTitle(_ title: String, language: AppLanguage) -> String? {
        switch title {
        case "用户选择的文件":
            return t("Selected File", "用户文件", language: language)
        case "本机组件检查":
            return t("Local Tool Check", "本机检查", language: language)
        case "文件检查完成":
            return t("Inspection Complete", "检查完成", language: language)
        case "文件已导入":
            return t("File Imported", "文件已导入", language: language)
        case "静态分析环境", "检测到 Ghidra 静态分析环境":
            return t("Ghidra Ready", "Ghidra 就绪", language: language)
        case "Ghidra 静态分析环境不可用":
            return t("Ghidra Unavailable", "Ghidra 不可用", language: language)
        case "Ghidra 函数恢复完成":
            return t("Ghidra Decompiled", "Ghidra 函数恢复", language: language)
        case "Ghidra 分析阻断":
            return t("Ghidra Blocked", "Ghidra 阻断", language: language)
        case "Ghidra 分析未完成":
            return t("Ghidra Incomplete", "Ghidra 未完成", language: language)
        case "Ghidra 结果无法保存":
            return t("Ghidra Save Failed", "Ghidra 保存失败", language: language)
        case "Ghidra 阻断记录无法保存":
            return t("Ghidra Block Save Failed", "Ghidra 阻断保存失败", language: language)
        case "文件检查结果无法保存":
            return t("Inspect Save Failed", "检查保存失败", language: language)
        case "研究调度状态无法恢复":
            return t("State Restore Failed", "调度恢复失败", language: language)
        case "研究完成状态无法保存":
            return t("Completion Save Failed", "完成状态保存失败", language: language)
        case "取消状态无法保存":
            return t("Cancel Save Failed", "取消状态保存失败", language: language)
        case "暂停状态无法保存":
            return t("Pause Save Failed", "暂停状态保存失败", language: language)
        case "架构路线已识别", "二进制架构路线已识别":
            return t("Architecture Detected", "架构已识别", language: language)
        case "元数据恢复完成":
            return t("Metadata Recovered", "元数据已恢复", language: language)
        case "Objective-C 元数据恢复完成":
            return t("ObjC Metadata", "ObjC 元数据", language: language)
        case "Swift 元数据恢复完成":
            return t("Swift Metadata", "Swift 元数据", language: language)
        case "Swift 元数据检查未完成":
            return t("Swift Metadata Incomplete", "Swift 元数据未完成", language: language)
        case "IPA 资源发现完成":
            return t("Resource Discovery", "资源发现", language: language)
        case "函数复核优先级", "函数检查顺序":
            return t("Function Priority", "函数优先级", language: language)
        case "函数检查顺序已生成":
            return t("Priority Order Ready", "函数排序完成", language: language)
        case "函数优先级阻断", "函数优先级 Skill 不可用":
            return t("Priority Ranking Skipped", "函数优先级跳过", language: language)
        case "函数优先级 Skill 未完成":
            return t("Ranking Incomplete", "函数排序未完成", language: language)
        case "静态调用图", "静态调用图已建立":
            return t("Call Graph Built", "静态调用图", language: language)
        case "静态调用图未完成", "静态调用图 Skill 未完成":
            return t("Call Graph Incomplete", "调用图未完成", language: language)
        case "AI 语义阶段未完成", "AI 语义 Skill 未完成", "AI 语义调度未完成":
            return t("AI Semantics Skipped", "AI 语义未完成", language: language)
        case "AI 语义阶段已跳过（用户未授权远程发送）":
            return t("AI Skipped (Unauth)", "AI 跳过（未授权）", language: language)
        case "AI 语义阶段未产出有效建议，已回退机器模式":
            return t("AI Fallback (Empty)", "AI 回退（无建议）", language: language)
        case "AI 语义阶段失败，已回退机器模式":
            return t("AI Fallback (Failed)", "AI 回退（失败）", language: language)
        case "AI 语义阶段跳过，已回退机器模式":
            return t("AI Fallback (Unconfigured)", "AI 回退（未配置）", language: language)
        case "Ghidra 分支约束候选已生成":
            return t("Z3 Branch Candidates", "Z3 分支约束候选", language: language)
        case "Deep 分支候选未生成":
            return t("Branch Solve Failed", "分支求解失败", language: language)
        case "Deep 分支候选扫描完成":
            return t("Branch Scan Done", "分支扫描完成", language: language)
        case "Deep 分支候选扫描受限":
            return t("Branch Scan Partial", "分支扫描受限", language: language)
        case "差分执行分析已生成":
            return t("Differential Analysis", "差分执行分析", language: language)
        case "差分目标函数已路由":
            return t("Diff Target Routed", "差分目标已路由", language: language)
        case "差分目标分支已路由至约束求解":
            return t("Diff Branch Routed", "差分分支已路由", language: language)
        case "差分后续实验结果已评估":
            return t("Diff Follow-up Assessed", "差分实验已评估", language: language)
        case "差分约束输入已完成 P-code 因果切片":
            return t("Diff P-code Slice", "差分 P-code 切片", language: language)
        case "P-code 因果切片未完成":
            return t("P-code Slice Incomplete", "P-code 切片未完成", language: language)
        case "动态切片已生成":
            return t("Dynamic Slice", "动态切片", language: language)
        case "Frida 与 P-code 在具体输入下匹配":
            return t("Frida-P-code Match", "Frida-P-code 匹配", language: language)
        case "Frida 与 P-code 关联未通过":
            return t("Frida-P-code Mismatch", "Frida-P-code 未匹配", language: language)
        case "CEGIS 有限域候选已验证":
            return t("CEGIS Verified", "CEGIS 已验证", language: language)
        case "状态实验观察":
            return t("Automata Observed", "状态观察", language: language)
        case "状态模型已恢复":
            return t("Automata Model", "状态模型", language: language)
        case "独立可编译源码工程重建":
            return t("Recovered C Project", "候选源码工程", language: language)
        default:
            return nil
        }
    }

    // MARK: - Evidence Details

    static func displayEvidenceDetail(
        _ detail: String,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        let resolved: String
        if let mapped = mapCoreEvidenceDetail(detail, language: language) {
            resolved = mapped
        } else if let mapped = mapDynamicConstraintEvidenceDetail(detail, language: language) {
            resolved = mapped
        } else if let mapped = mapSemanticAndSourceEvidenceDetail(detail, language: language) {
            resolved = mapped
        } else {
            resolved = language == .en ? fallbackEvidenceTextToEnglish(detail) : trimBoilerplateZH(detail)
        }
        return language == .en ? ensureNoHanInEnglish(resolved) : resolved
    }

    private static func mapCoreEvidenceDetail(_ detail: String, language: AppLanguage) -> String? {
        if detail == "检测到 Ghidra Headless 与 JDK 25；本次仍只进行静态分析，不会启动目标程序。" {
            return t("Ghidra Headless + JDK 25 ready (static only).", "Ghidra Headless 与 JDK 25 就绪（仅静态）。", language: language)
        }
        if detail == "未检测到 Ghidra Headless 与 JDK 25；将保留已有静态结果。" {
            return t("Ghidra Headless / JDK 25 missing; keeping static metadata.", "缺少 Ghidra Headless 或 JDK 25，保留静态元数据。", language: language)
        }
        if detail == "已保存 Ghidra 输出，但本次应用资源中未找到 function-prioritization Skill。" {
            return t("Ghidra saved, but function-prioritization skill is missing.", "已保存 Ghidra 输出，但缺少 function-prioritization 组件。", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^(.+?) 已复制到(?:独立)?研究工作区(?:，准备执行分析)?。$"#) {
            return t("\(m[0]) copied to workspace.", "\(m[0]) 已导入工作区。", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^([^；\n]+)；(\d+) 个依赖；(\d+) 个符号；(\d+) 个 Objective-C 类。(.*)$"#) {
            let arch = language == .en && m[0] == "未知" ? "unknown" : m[0]
            let warnCount = regexCaptures(in: m[4], pattern: #"解析器记录了 (\d+) 条警告"#)?[0]
            let warnEN = warnCount.map { " • \($0) warnings" } ?? ""
            let warnZH = warnCount.map { " · \($0) 警告" } ?? ""
            return t(
                "\(arch) • \(m[1]) libs • \(m[2]) symbols • \(m[3]) ObjC classes\(warnEN)",
                "\(m[0]) · \(m[1]) 依赖 · \(m[2]) 符号 · \(m[3]) ObjC 类\(warnZH)",
                language: language
            )
        }
        if let m = regexCaptures(in: detail, pattern: #"^从 intake 结果的可见元数据中恢复 (\d+) 个类、(\d+) 个 selector、(\d+) 个方法符号。(.*)$"#) {
            let none = m[3].contains("未检测到可见的") ? t(" (none visible)", "（无可见元数据）", language: language) : ""
            let warn = regexCaptures(in: m[3], pattern: #"复用 intake 结果中的 (\d+) 条解析警告"#)
                .map { t(" • \($0[0]) warnings", " · \($0[0]) 警告", language: language) } ?? ""
            return t("\(m[0]) classes • \(m[1]) selectors • \(m[2]) methods\(none)\(warn)",
                     "\(m[0]) 类 · \(m[1]) selector · \(m[2]) 方法\(none)\(warn)", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^恢复 (\d+) 个类型、(\d+) 个协议、(\d+) 条一致性（(\d+) 个 __swift5_\* 节）；已保存 Analysis/Swift/swift_metadata\.json。$"#) {
            return t("\(m[0]) types • \(m[1]) protocols • \(m[2]) conformances (\(m[3]) __swift5_* sections) • Analysis/Swift/swift_metadata.json",
                     "\(m[0]) 类型 · \(m[1]) 协议 · \(m[2]) 一致性（\(m[3]) 个 __swift5_* 节）· Analysis/Swift/swift_metadata.json", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^格式：(.+?)；平台：(.+?)；架构：(.+?)；主架构：(.+?)；(通用二进制|单一架构)\.\n静态路线：(.+?)。\n执行评估：(.+)$"#) {
            let fmt = displayFormat(m[0], language: language)
            let plat = displayPlatform(m[1], language: language)
            let arch = language == .en && m[2] == "未知" ? "unknown" : m[2]
            let route = conciseStaticRoute(m[5], language: language)
            return t("\(fmt) (\(plat) • \(arch)) • Route: \(route) • Not executed",
                     "\(m[0])（\(m[1]) · \(m[2])）· 路线：\(route) · 未执行", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^(校验并恢复已保存的分析结果|Ghidra 12\.2 导出)：(\d+) 个函数，其中 (\d+) 个获得伪代码。Binary SHA-256: ([0-9a-fA-F]+)。(.*)$"#) {
            let reused = m[0].hasPrefix("校验并恢复")
            let limit = regexCaptures(in: m[4], pattern: #"已达到 ([\d,]+) 个函数上限"#)?[0]
            let trunc = limit.map { t(" (\($0) limit)", "（上限 \($0)）", language: language) } ?? ""
            return t(
                "Ghidra 12.2\(reused ? " (cached)" : ""): \(m[2])/\(m[1]) decompiled • SHA-256 \(m[3].prefix(12))\(trunc)",
                "Ghidra 12.2\(reused ? "（复用）" : "")：\(m[2])/\(m[1]) 已反编译 · SHA-256 \(m[3].prefix(12))\(trunc)",
                language: language
            )
        }
        return mapCoreSecondaryDetail(detail, language: language)
    }

    private static func mapCoreSecondaryDetail(_ detail: String, language: AppLanguage) -> String? {
        if let m = regexCaptures(in: detail, pattern: #"^从 IPA Intake 的资源路径清单分类 (\d+)/(\d+) 项；忽略 (\d+) 个不安全路径。([\s\S]*)$"#) {
            var rest = m[3]
                .replacingOccurrences(of: "没有可分类资源。", with: t("No categorized resources.", "无分类资源。", language: language))
                .replacingOccurrences(of: "清单 SHA-256：", with: t("Manifest SHA-256: ", "清单 SHA-256：", language: language))
                .replacingOccurrences(of: "；示例：", with: t("; e.g. ", "；示例：", language: language))
            if language == .en {
                rest = fallbackEvidenceTextToEnglish(rest.replacingOccurrences(of: "：", with: ": ").replacingOccurrences(of: "、", with: ", "))
            }
            return t("\(m[0])/\(m[1]) categorized • \(m[2]) unsafe skipped\(rest)",
                     "\(m[0])/\(m[1]) 已分类 · 忽略 \(m[2]) 项不安全路径\(rest)", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^Function Prioritization 从 (\d+) 个函数中，仅对 (\d+) 个具有可用伪代码的函数排序；[^\n]*\n?([\s\S]*)$"#) {
            let tail = m[2].isEmpty ? "" : "\n\(translatePriorityReasons(m[2], language: language))"
            return t("Ranked \(m[1])/\(m[0]) decompiled functions (heuristic).\(tail)",
                     "已排序 \(m[1])/\(m[0]) 个伪代码函数（启发式）。\(tail)", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^([^\n]+ · score -?\d+)\n([^\n]+)$"#) {
            let header = language == .en ? m[0].replacingOccurrences(of: " · ", with: " • ") : m[0]
            return "\(header)\n\(translatePriorityReasons(m[1], language: language))"
        }
        if let m = regexCaptures(in: detail, pattern: #"^从 Ghidra 静态 CALL 引用建立了 (\d+) 个函数节点和 (\d+) 条边；(\d+) 条解析到已发现函数，(\d+) 条目标未解析。(.*)$"#) {
            let trunc = m[4].contains("上限") ? t(" (truncated)", "（已截断）", language: language) : ""
            return t("\(m[0]) nodes • \(m[1]) edges (\(m[2]) resolved, \(m[3]) unresolved)\(trunc)",
                     "\(m[0]) 节点 · \(m[1]) 边（已解析 \(m[2])，未解析 \(m[3])）\(trunc)", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^稳定差异事件 (.+?) 与 Ghidra 函数 (.+?) @ ([^（]+)精确匹配（([^）]+)）。"#) {
            let basis = language == .en ? fallbackEvidenceTextToEnglish(m[3]) : m[3]
            return t("Diff event \(m[0]) matched \(m[1]) @ \(m[2].trimmingCharacters(in: .whitespaces)) (\(basis)); semantic review queued.",
                     "差异事件 \(m[0]) 匹配 \(m[1]) @ \(m[2].trimmingCharacters(in: .whitespaces))（\(m[3])）；语义分析已入队。", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^([\s\S]+?)\n预期减少的不确定性：([\s\S]+?)\n评估仅比较"#) {
            let s = language == .en ? fallbackEvidenceTextToEnglish(m[0]) : m[0]
            let r = language == .en ? fallbackEvidenceTextToEnglish(m[1]) : m[1]
            return t("\(s)\nExpected uncertainty reduction: \(r)", "\(s)\n预期减少不确定性：\(r)", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^差分实验 ([^ ]+) 的稳定事件将 (.+?) @ ([^ ]+) 选为复核目标。Ghidra 第 (\d+) 个条件的 ([^ ]+) 分支已由 Z3 求解，输入域为 ([^。]+)。结果关联约束证据 ([^；]+)；"#) {
            return t("Exp \(m[0]): \(m[1]) @ \(m[2]) • branch \(m[3]) (\(m[4])) solved in \(m[5]) • \(m[6])",
                     "实验 \(m[0])：\(m[1]) @ \(m[2]) · 分支 \(m[3])（\(m[4])）Z3 已求解（\(m[5])）· \(m[6])", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^差分实验 ([^ ]+) 选中 (.+?) @ ([^。]+)。Z3 输入：([^。]+)。"#) {
            return t("Exp \(m[0]): \(m[1]) @ \(m[2]) • Z3 input \(m[3]) -> P-code slice.",
                     "实验 \(m[0])：\(m[1]) @ \(m[2]) · Z3 输入 \(m[3]) 已完成 P-code 切片。", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^(.+?) @ ([^，]+)，输入 ([^。]+)。原因：([^。]+)。已有差分"#) {
            let err = language == .en ? fallbackEvidenceTextToEnglish(m[3]) : m[3]
            return t("\(m[0]) @ \(m[1]) (input \(m[2])) failed: \(err).",
                     "\(m[0]) @ \(m[1])（输入 \(m[2])）未完成：\(m[3])。", language: language)
        }
        return nil
    }

    private static func mapDynamicConstraintEvidenceDetail(_ detail: String, language: AppLanguage) -> String? {
        if let m = regexCaptures(in: detail, pattern: #"^在 (\d+) 个分支条件中没有发现单一、类型明确的整数输入候选。([\s\S]*)$"#) {
            let rawDetails = m[1].trimmingCharacters(in: .whitespacesAndNewlines)
            let detailsEN = rawDetails.isEmpty
                ? ""
                : " Unsupported: \(translateConstraintPlannerReasons(rawDetails, language: .en))."
            let detailsZH = rawDetails.isEmpty ? "" : "未支持：\(rawDetails)"
            return t(
                "No single typed integer candidates across \(m[0]) condition(s).\(detailsEN)",
                "\(m[0]) 个条件中无单一整数候选。\(detailsZH)",
                language: language
            )
        }
        if let m = regexCaptures(in: detail, pattern: #"^检查 (\d+) 个条件，其中 (\d+) 个可映射到单一整数参数；尝试 (\d+) 个 true/false 候选，成功 (\d+)，失败 (\d+)。未支持条件：([^。]*)。([\s\S]*)$"#) {
            let rawUnsupported = m[5].trimmingCharacters(in: .whitespacesAndNewlines)
            let unsupportedEN = rawUnsupported.isEmpty
                ? ""
                : " Unsupported: \(translateConstraintPlannerReasons(rawUnsupported, language: .en))."
            let unsupportedZH = rawUnsupported.isEmpty ? "" : "未支持：\(rawUnsupported)。"
            return t(
                "Checked \(m[0]) conditions (\(m[1]) eligible); solved \(m[3])/\(m[2]) (\(m[4]) failed).\(unsupportedEN)",
                "检查 \(m[0]) 条件（\(m[1]) 可解）；成功 \(m[3])/\(m[2])（失败 \(m[4])）。\(unsupportedZH)",
                language: language
            )
        }
        if let m = regexCaptures(in: detail, pattern: #"^函数 (.+?) @ ([^，]+)，条件：(.+?)，分支：([^。]+)。候选：([^。]+)。.*?工件 SHA-256：([0-9a-fA-F]+)。$"#) {
            return t("\(m[0]) @ \(m[1]) • \(m[2]) (\(m[3])) -> \(m[4]) • Artifact \(m[5].prefix(12))",
                     "\(m[0]) @ \(m[1]) · \(m[2])（\(m[3])）-> \(m[4]) · 工件 \(m[5].prefix(12))", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^(.+?) @ ([^，]+)，第 (\d+) 个分支（([^）]+)）：(.+?)。目标未执行。$"#) {
            let err = language == .en ? fallbackEvidenceTextToEnglish(m[4]) : m[4]
            return t("\(m[0]) @ \(m[1]) branch \(m[2]) (\(m[3])): \(err).",
                     "\(m[0]) @ \(m[1]) 分支 \(m[2])（\(m[3])）：\(m[4])。", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^实验 ([^ ]+) 使用 (\d+) 次基线和 (\d+) 次变体运行；稳定新增函数 (\d+) 个、稳定移除函数 (\d+) 个、新增基本块 (\d+) 个、移除基本块 (\d+) 个、变化状态键 (\d+) 个、不稳定事件键 (\d+) 个。已提出 (\d+) 条后续实验草案.*?工件 SHA-256：([0-9a-fA-F]+)。$"#) {
            return t("Exp \(m[0]): \(m[1]) base / \(m[2]) variant • +\(m[3])/-\(m[4]) fns, +\(m[5])/-\(m[6]) blocks, \(m[7]) state, \(m[8]) unstable • \(m[9]) proposals • \(m[10].prefix(12))",
                     "实验 \(m[0])：基线 \(m[1]) / 变体 \(m[2]) · 函数 +\(m[3])/-\(m[4])、基本块 +\(m[5])/-\(m[6])、状态 \(m[7])、不稳定 \(m[8]) · \(m[9]) 草案 · \(m[10].prefix(12))", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^(外部轨迹|Ghidra P-code 具体模拟轨迹|Frida 原生 ARM64 实测轨迹)：从事件 ([^ ]+) 的变量 (.+?) 沿读写依赖反向追踪，纳入 (\d+) 个事件（数据依赖 (\d+)，控制依赖 (\d+)）。.*?工件 SHA-256：([0-9a-fA-F]+)。$"#) {
            let kind = switch m[0] {
            case "Frida 原生 ARM64 实测轨迹": t("Frida ARM64", "Frida 原生", language: language)
            case "Ghidra P-code 具体模拟轨迹": t("P-code", "P-code", language: language)
            default: t("External", "外部轨迹", language: language)
            }
            let variable = m[2] == "<全部写入>" ? t("<all writes>", "<全部写入>", language: language) : m[2]
            return t("\(kind) slice from \(m[1]) (\(variable)): \(m[3]) events (\(m[4]) data, \(m[5]) ctrl) • \(m[6].prefix(12))",
                     "\(kind)切片自 \(m[1])（\(variable)）：\(m[3]) 事件（数据 \(m[4])，控制 \(m[5])）· \(m[6].prefix(12))", language: language)
        }
        return mapRuntimeTraceEvidenceDetail(detail, language: language)
    }

    private static func mapRuntimeTraceEvidenceDetail(_ detail: String, language: AppLanguage) -> String? {
        if let m = regexCaptures(in: detail, pattern: #"^Ghidra AArch64 P-code Emulator 使用 x0=([^ ]+) 执行 (\d+) 条指令，返回 x0=([^；]+)；记录 (\d+) 个 P-code 事件与 (\d+) 条数据/控制依赖。"#) {
            return t("P-code x0=\(m[0]) -> x0=\(m[2]) • \(m[1]) insns, \(m[3]) events, \(m[4]) deps (emulated).",
                     "P-code x0=\(m[0]) -> x0=\(m[2]) · \(m[1]) 指令，\(m[3]) 事件，\(m[4]) 依赖（模拟）。", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^Frida 观察到入口 x0=([^、]+)、返回 x0=([^，]+)，(\d+) 条指令；轨迹 SHA-256：([0-9a-fA-F]+)。"#) {
            return t("Frida x0=\(m[0]) -> x0=\(m[1]) • \(m[2]) insns • SHA-256 \(m[3].prefix(12))",
                     "Frida x0=\(m[0]) -> x0=\(m[1]) · \(m[2]) 指令 · SHA-256 \(m[3].prefix(12))", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^记录 (\d+) 次可重置进程查询；"#) {
            return t("\(m[0]) resettable queries recorded.", "记录 \(m[0]) 次可重置查询。", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^恢复 (\d+) 个状态和 (\d+) 条转移。([^\n]*?) 工件 SHA-256：([0-9a-fA-F]+)$"#) {
            let scopePart = m[2].trimmingCharacters(in: .whitespaces)
            let scopeEN = scopePart.isEmpty ? "" : " • \(fallbackEvidenceTextToEnglish(scopePart))"
            let scopeZH = scopePart.isEmpty ? "" : " · \(scopePart)"
            return t("\(m[0]) states • \(m[1]) transitions\(scopeEN) • Artifact \(m[3].prefix(12))",
                     "\(m[0]) 状态 · \(m[1]) 转移\(scopeZH) · 工件 \(m[3].prefix(12))", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^(.+?) 工件 SHA-256：([0-9a-fA-F]+)$"#) {
            let scope = fallbackEvidenceTextToEnglish(m[0])
            return t("\(scope) • Artifact \(m[1].prefix(12))", "\(m[0]) · 工件 \(m[1].prefix(12))", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^已匹配函数入口与具体 x0=([^，]+)，但运行轨迹与 P-code 路径未通过交叉检查：(.+)$"#) {
            let reasonEN = translateCrossCheckReasonToEnglish(m[1])
            return t("Matched entry & x0=\(m[0]), cross-check failed: \(reasonEN)",
                     "已匹配入口与 x0=\(m[0])，交叉校验未通过：\(m[1])", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^已保存(外部收集的|经本应用逐次授权的本机)运行 ([^：]+)：(\d+) 个事件、(\d+) 个输入步骤。.*?轨迹 SHA-256：([0-9a-fA-F]+)。(.*)$"#) {
            let kind = m[0].contains("外部") ? t("External", "外部", language: language) : t("Authorized local", "已授权本机", language: language)
            let rawNote = m[5].trimmingCharacters(in: .whitespaces)
            let note = language == .en ? fallbackEvidenceTextToEnglish(rawNote) : rawNote
            let suffix = note.isEmpty ? "" : " (\(note))"
            return t("\(kind) run \(m[1]): \(m[2]) events, \(m[3]) inputs • \(m[4].prefix(12))\(suffix)",
                     "\(kind)运行 \(m[1])：\(m[2]) 事件，\(m[3]) 输入 · \(m[4].prefix(12))\(suffix)", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^函数 (.+?) @ ([^。]+)。候选：([^；]+)；记录 (\d+) 个反例、(\d+) 轮迭代。.*?工件 SHA-256：([0-9a-fA-F]+)。$"#) {
            return t("\(m[0]) @ \(m[1]) • \(m[2]) • \(m[3]) counterexamples, \(m[4]) iters • \(m[5].prefix(12))",
                     "\(m[0]) @ \(m[1]) · \(m[2]) · \(m[3]) 反例，\(m[4]) 轮 · \(m[5].prefix(12))", language: language)
        }
        return nil
    }

    private static func mapSemanticAndSourceEvidenceDetail(_ detail: String, language: AppLanguage) -> String? {
        if detail.hasPrefix("AI 候选名称：") {
            return translateAISemanticEvidenceDetail(detail, language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^在明确执行授权下完成 (\d+) 组有限输入差分执行观察（(\d+)/(\d+) 项一致"#) {
            return t("Authorized bounded differential check: \(m[1])/\(m[2]) matched (\(m[0]) cases).",
                     "已授权有界差分对照：\(m[1])/\(m[2]) 项一致（\(m[0]) 组）。", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^恢复 (\d+)/(\d+) 个用户函数（覆盖率 (\d+)%，[^）]+），产物状态 ([^，]+)，源码清单 (\d+) 个文件，编译(通过|失败)（尝试 (\d+) 轮），行为对照 (\d+)/(\d+) 项一致.*?Ghidra 摘要：([0-9a-fA-F]+)，报告 SHA-256：([0-9a-fA-F]+)"#) {
            let buildStatus = m[5] == "通过" ? t("passed", "通过", language: language) : t("failed", "失败", language: language)
            return t("Recovered \(m[0])/\(m[1]) fns (\(m[2])%) • \(m[4]) files • Build \(buildStatus) (\(m[6]) repairs) • Behavior \(m[7])/\(m[8]) • Report \(m[10].prefix(12))",
                     "恢复 \(m[0])/\(m[1]) 函数（\(m[2])%）· \(m[4]) 文件 · 编译\(buildStatus)（\(m[6]) 轮）· 行为 \(m[7])/\(m[8]) · 报告 \(m[10].prefix(12))", language: language)
        }
        if let m = regexCaptures(in: detail, pattern: #"^恢复 (\d+) 个函数（跳过 (\d+) 个函数），源码清单 (\d+) 个文件，编译(通过|失败)（尝试 (\d+) 轮），行为对照 (\d+)/(\d+) 项一致.*?报告 SHA-256：([0-9a-fA-F]+)"#) {
            let buildStatus = m[3] == "通过" ? t("passed", "通过", language: language) : t("failed", "失败", language: language)
            return t("Recovered \(m[0]) fns (skipped \(m[1])) • \(m[2]) files • Build \(buildStatus) (\(m[4]) repairs) • Behavior \(m[5])/\(m[6]) • Report \(m[7].prefix(12))",
                     "恢复 \(m[0]) 函数（跳过 \(m[1])）· \(m[2]) 文件 · 编译\(buildStatus)（\(m[4]) 轮）· 行为 \(m[5])/\(m[6]) · 报告 \(m[7].prefix(12))", language: language)
        }
        if detail.contains("继续生成候选源码工程。") {
            let reason = detail.components(separatedBy: "。").first ?? detail
            let enReason = fallbackEvidenceTextToEnglish(reason)
            return t("\(enReason). Continued in machine mode.", "\(reason)。已按机器模式继续。", language: language)
        }
        return nil
    }

    // MARK: - Evidence Sources & Reconstruction Stage

    static func displayEvidenceSource(
        _ source: String,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        let resolved: String
        switch source {
        case "用户选择的文件；未执行":
            resolved = t("User file", "用户文件", language: language)
        case "本机组件检查；动态执行环境未启用":
            resolved = t("Local check", "本机检查", language: language)
        case "Function Prioritization Skill；Ghidra functions.json":
            resolved = t("Function Prioritization • Ghidra", "Function Prioritization · Ghidra", language: language)
        case "AutomaticConstraintPlanner / bounded-constraint-solving；未执行目标程序":
            resolved = "AutomaticConstraintPlanner / Z3"
        case "call-graph-analysis；主研究流程保留已有结果并继续。":
            resolved = "call-graph-analysis"
        case "Ghidra 12.2 P-code Emulator；已授权的函数级具体输入；原始轨迹随动态切片工件导出":
            resolved = t("Ghidra 12.2 P-code Emulator", "Ghidra 12.2 P-code 模拟器", language: language)
        default:
            if source.hasPrefix("SwiftMetadataAnalyzer / ") {
                resolved = t("SwiftMetadataAnalyzer • Analysis/Swift/swift_metadata.json",
                             "SwiftMetadataAnalyzer · Analysis/Swift/swift_metadata.json", language: language)
            } else if source.hasPrefix("ProjectStore / SQLite") {
                resolved = "ProjectStore / SQLite"
            } else if let m = regexCaptures(in: source, pattern: #"^Skill Router / ([^；]+)；恢复哈希匹配的 Ghidra 12\.2 已保存结果；未执行样本$"#) {
                resolved = t("Skill Router / \(m[0]) (cached Ghidra 12.2)", "Skill Router / \(m[0])（复用 Ghidra 12.2）", language: language)
            } else if let m = regexCaptures(in: source, pattern: #"^SkillExecutor / ([^；]+)；Ghidra 12\.2 Headless；未执行样本$"#) {
                resolved = t("SkillExecutor / \(m[0]) • Ghidra 12.2", "SkillExecutor / \(m[0]) · Ghidra 12.2", language: language)
            } else if source.hasPrefix("外部轨迹提供者 · ") {
                let rest = String(source.dropFirst("外部轨迹提供者 · ".count))
                let enRest = fallbackEvidenceTextToEnglish(rest.replacingOccurrences(of: "；", with: "; "))
                resolved = t("External trace • \(enRest)", "外部轨迹 · \(rest)", language: language)
            } else if source.hasPrefix("Revo Reverse / 已授权本机采集 · ") {
                let rest = String(source.dropFirst("Revo Reverse / 已授权本机采集 · ".count))
                let enRest = fallbackEvidenceTextToEnglish(rest.replacingOccurrences(of: "；", with: "; "))
                resolved = t("Authorized local • \(enRest)", "已授权本机采集 · \(rest)", language: language)
            } else {
                let parts = source.components(separatedBy: "；").filter { part in
                    !part.contains("复用") && !part.contains("不运行目标") && !part.contains("未执行")
                        && !part.contains("已验证差分轨迹") && !part.contains("LLVM/Frida")
                }
                let sep = language == .en ? " • " : " · "
                let trimmed = parts.joined(separator: sep)
                resolved = language == .en ? fallbackEvidenceTextToEnglish(trimmed) : trimmed
            }
        }
        return language == .en ? ensureNoHanInEnglish(resolved) : resolved
    }

    static func displayReconstructionStage(
        _ raw: String,
        language: AppLanguage = AppLanguage.current
    ) -> String {
        let resolved: String
        switch raw {
        case "AI 语义已跳过（未授权），回退机器模式":
            resolved = t("AI skipped (unauth); machine mode", "AI 已跳过（未授权），回退机器模式", language: language)
        case "AI 阶段未产出建议，回退机器模式":
            resolved = t("AI empty; machine mode", "AI 无建议，回退机器模式", language: language)
        case "AI 语义失败，自动回退机器模式":
            resolved = t("AI failed; machine mode", "AI 失败，回退机器模式", language: language)
        case "未配置 AI 模型，回退机器模式":
            resolved = t("No AI model; machine mode", "未配置 AI 模型，回退机器模式", language: language)
        case "机器模式：跳过 AI，直接生成候选源码工程":
            resolved = t("Machine mode: generating source", "机器模式：生成候选源码", language: language)
        case "正在生成候选源码工程并执行 clang 编译校验…":
            resolved = t("Generating source & running clang…", "正在生成源码并编译校验…", language: language)
        default:
            if let m = regexCaptures(in: raw, pattern: #"^AI 语义恢复（最多 (\d+) 个优先函数 · (.+?)）$"#) {
                let model = language == .en ? fallbackEvidenceTextToEnglish(m[1]) : m[1]
                resolved = t("AI semantics (up to \(m[0]) fns • \(model))", "AI 语义（最多 \(m[0]) 函数 · \(m[1])）", language: language)
            } else if let m = regexCaptures(in: raw, pattern: #"^AI 语义恢复 \((\d+)/(\d+)\)：(.+)$"#) {
                resolved = t("AI semantics (\(m[0])/\(m[1])): \(displayEvidenceTitle(m[2], language: .en))",
                             "AI 语义 (\(m[0])/\(m[1]))：\(displayEvidenceTitle(m[2], language: .zhHans))", language: language)
            } else if let m = regexCaptures(in: raw, pattern: #"^AI 语义恢复完成（(\d+) 函数 · (\d+) 条建议）$"#) {
                resolved = t("AI done (\(m[0]) fns • \(m[1]) proposals)", "AI 完成（\(m[0]) 函数 · \(m[1]) 建议）", language: language)
            } else if let m = regexCaptures(in: raw, pattern: #"^源码重建完成（([^）]+)）$"#) {
                let status = ReconstructionVerificationStatus(rawValue: m[0])
                    .map { displayVerificationStatus($0, language: language) } ?? m[0]
                resolved = t("Reconstruction done (\(status))", "源码重建完成（\(status)）", language: language)
            } else {
                resolved = language == .en ? fallbackEvidenceTextToEnglish(raw) : raw
            }
        }
        return language == .en ? ensureNoHanInEnglish(resolved) : resolved
    }

    // MARK: - Private Clause & Regex Helpers

    private static func conciseStaticRoute(_ raw: String, language: AppLanguage) -> String {
        switch raw {
        case "Ghidra AARCH64 静态分析": return "Ghidra AArch64"
        case "Ghidra x86-64 静态分析": return "Ghidra x86-64"
        case "仅保留 Intake 元数据；当前未配置对应反编译语言":
            return t("Intake metadata only", "仅 Intake 元数据", language: language)
        case "只读静态结构与符号分析（当前格式未启用 Ghidra 反编译）":
            return t("Static structure & symbols", "只读结构与符号", language: language)
        default:
            if let m = regexCaptures(in: raw, pattern: #"^Ghidra (.+?) 静态分析$"#) {
                return "Ghidra \(m[0])"
            }
            return language == .en ? fallbackEvidenceTextToEnglish(raw) : raw
        }
    }

    private static func translatePriorityReasons(_ text: String, language: AppLanguage) -> String {
        guard language == .en else { return text }
        var out = text
            .replacingOccurrences(of: " · ", with: " • ")
            .replacingOccurrences(of: "入口或主调度函数名称", with: "entry/main symbol")
            .replacingOccurrences(of: "生命周期或交互回调：", with: "lifecycle/UI: ")
            .replacingOccurrences(of: "匹配研究关键词：", with: "keyword: ")
            .replacingOccurrences(of: "名称包含敏感或数据处理线索：", with: "data/sensitive: ")
            .replacingOccurrences(of: "已有可检查的 Ghidra 伪代码", with: "decompiled")
            .replacingOccurrences(of: "Thunk 跳转桩通常缺少可恢复的函数逻辑（降低优先级）", with: "thunk stub")
            .replacingOccurrences(of: "函数体仅直接返回，没有可恢复的行为线索（-6）", with: "trivial void return (-6)")
            .replacingOccurrences(of: "目前没有匹配的优先级线索", with: "no priority signals")
        out = regexReplace(in: out, pattern: #"被 (\d+) 个已分析函数调用（\+(\d+)）"#, template: "$1 callers (+$2)")
        out = regexReplace(in: out, pattern: #"非平凡函数体（(\d+) bytes，\+(\d+)）"#, template: "body $1 B (+$2)")
        out = regexReplace(in: out, pattern: #"Ghidra 伪代码含 (\d+) 类反编译异常标记（-(\d+)）"#, template: "$1 decompile warnings (-$2)")
        return out
    }

    private static func translateConstraintPlannerReasons(_ text: String, language: AppLanguage) -> String {
        guard language == .en else { return text }
        var out = text
            .replacingOccurrences(of: "；", with: "; ")
            .replacingOccurrences(of: ": 参数类型或签名不明确", with: ": ambiguous parameter type or signature")
        out = regexReplace(in: out, pattern: #"第 (\d+) 个条件语法不受支持"#, template: "condition $1 syntax unsupported")
        out = regexReplace(in: out, pattern: #"第 (\d+) 个条件不是单一、已知类型的输入参数"#, template: "condition $1 is not a single typed input parameter")
        return fallbackEvidenceTextToEnglish(out)
    }

    private static func translateCrossCheckReasonToEnglish(_ reason: String) -> String {
        var out = reason
            .replacingOccurrences(of: "Frida 与 P-code 关联目前仅支持 ARM64 轨迹。", with: "Frida/P-code correlation supports ARM64 traces only.")
            .replacingOccurrences(of: "Frida 的 x0 输入和返回观察不是来自同一函数。", with: "Frida x0 input and return observations come from different functions.")
            .replacingOccurrences(of: "Frida 入口 x0 与 Ghidra P-code 输入不同。", with: "Frida entry x0 differs from Ghidra P-code input.")
            .replacingOccurrences(of: "Frida 原始返回 x0 与 Ghidra P-code 返回不同。", with: "Frida return x0 differs from Ghidra P-code return.")
            .replacingOccurrences(of: "Frida 和 Ghidra P-code 的镜像相对函数入口不同。", with: "Frida and Ghidra P-code image-relative entry offsets differ.")
            .replacingOccurrences(of: "Ghidra P-code 路径缺少有效入口或指令数量不一致。", with: "Ghidra P-code path lacks a valid entry or instruction count.")
            .replacingOccurrences(of: "Frida 或 P-code 轨迹包含无效的镜像相对地址。", with: "Frida or P-code trace contains an invalid image-relative offset.")
            .replacingOccurrences(of: "Frida 轨迹没有观测到基本块入口。", with: "Frida trace observed no basic-block entries.")
            .replacingOccurrences(of: "入口 x0", with: "entry x0")
            .replacingOccurrences(of: "返回 x0", with: "return x0")
            .replacingOccurrences(of: "Frida entry x0", with: "Frida entry x0")
            .replacingOccurrences(of: "P-code 输入 x0", with: "P-code input x0")
            .replacingOccurrences(of: "P-code 返回 x0", with: "P-code return x0")
        out = regexReplace(in: out, pattern: #"Frida 轨迹必须恰有一个有效的 (.+?) 事件。"#, template: "Frida trace must contain exactly one valid $1 event.")
        out = regexReplace(in: out, pattern: #"无法将 (.+?) 解析为 64 位原始 x0 位模式。"#, template: "Could not parse $1 as 64-bit raw x0.")
        out = regexReplace(in: out, pattern: #"Frida 观察到的基本块入口未全部出现在对应 P-code 路径：(.+?)。?$"#, template: "Frida block entries missing from P-code path: $1.")
        return fallbackEvidenceTextToEnglish(out)
    }

    private static func translateAISemanticEvidenceDetail(_ detail: String, language: AppLanguage) -> String {
        var translated = detail
            .replacingOccurrences(of: "AI 候选名称：", with: t("Suggested: ", "候选名称：", language: language))
            .replacingOccurrences(of: "用途推测：", with: t("Purpose: ", "用途：", language: language))
            .replacingOccurrences(of: "推理依据：", with: t("Rationale: ", "依据：", language: language))
            .replacingOccurrences(of: "模型不确定性（自评）：", with: t("Uncertainty: ", "不确定性：", language: language))
            .replacingOccurrences(of: "未解决问题：", with: t("Open: ", "待核实：", language: language))
            .replacingOccurrences(of: "模型未返回可核验的 token 用量。", with: t("Token usage not reported.", "未返回 token 用量。", language: language))
            .replacingOccurrences(of: "此内容为模型推断，未经行为验证；不能据此视为原始源码或语义等价结论。",
                                  with: t("Inferred by model; unverified.", "模型推断，未验证。", language: language))
        if let m = regexCaptures(in: translated, pattern: #"模型报告用量（([^）]+)）：输入 ([^ ]+) · 输出 ([^ ]+) · 总计 ([^ ]+) tokens。"#) {
            let rep = t("Usage (\(m[0])): in \(m[1]) • out \(m[2]) • total \(m[3]) tokens.",
                        "用量（\(m[0])）：输入 \(m[1]) · 输出 \(m[2]) · 总计 \(m[3]) tokens。", language: language)
            translated = translated.replacingOccurrences(
                of: "模型报告用量（\(m[0])）：输入 \(m[1]) · 输出 \(m[2]) · 总计 \(m[3]) tokens。", with: rep)
        }
        guard language == .en else { return translated }
        let sanitizedLines = translated.components(separatedBy: "\n").map { line -> String in
            let normalized = line
                .replacingOccurrences(of: "Open: 无", with: "Open: none")
                .replacingOccurrences(of: "未知", with: "unknown")
            for prefix in ["Suggested: ", "Purpose: ", "Rationale: ", "Uncertainty: ", "Open: "] where normalized.hasPrefix(prefix) {
                let value = String(normalized.dropFirst(prefix.count))
                let cleanVal = value.range(of: "\\p{Han}", options: .regularExpression) != nil
                    ? ensureNoHanInEnglish(value, fallback: "see raw evidence")
                    : value
                return prefix + cleanVal
            }
            return ensureNoHanInEnglish(normalized)
        }
        return sanitizedLines.joined(separator: "\n")
    }

    private static func trimBoilerplateZH(_ detail: String) -> String {
        detail
            .replacingOccurrences(of: "；本次仍只进行静态分析，不会启动目标程序。", with: "。")
            .replacingOccurrences(of: "，准备执行分析。", with: "。")
    }

    static func ensureNoHanInEnglish(_ text: String, fallback: String = "See raw artifact or console log.") -> String {
        guard text.range(of: "\\p{Han}", options: .regularExpression) != nil else { return text }
        let translated = fallbackEvidenceTextToEnglish(text, fallback: fallback)
        guard translated.range(of: "\\p{Han}", options: .regularExpression) != nil else { return translated }
        let stripped = regexReplace(in: translated, pattern: #"[\p{Han}]+"#, template: "")
            .replacingOccurrences(of: #"\s{2,}"#, with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let semanticChars = stripped.trimmingCharacters(in: CharacterSet.whitespacesAndNewlines.union(.punctuationCharacters).union(.symbols))
        return semanticChars.isEmpty ? fallback : stripped
    }

    private static func fallbackEvidenceTextToEnglish(
        _ text: String,
        fallback: String = "See raw artifact or console log."
    ) -> String {
        guard text.range(of: "\\p{Han}", options: .regularExpression) != nil else { return text }
        let replacements: [(String, String)] = [
            ("Ghidra 结果无法保存：", "Failed to save Ghidra results: "),
            ("Ghidra 分析失败记录无法保存：", "Failed to save Ghidra failure record: "),
            ("文件识别结果无法保存：", "Failed to save intake inspection results: "),
            ("研究完成状态无法保存：", "Failed to save completion state: "),
            ("取消状态无法保存：", "Failed to save cancelled state: "),
            ("暂停状态无法保存：", "Failed to save paused state: "),
            ("研究记录保存失败。", "Failed to save project record."),
            ("用户未授权本次远程发送（模型：", "Remote send unauthorized (model: "),
            ("模型未返回可核验的 token 用量", "No verifiable token usage returned"),
            ("未配置可用的 AI 模型服务", "No AI provider configured"),
            ("模型调用失败或超时（", "Model call failed or timed out ("),
            ("已复制到独立研究工作区", "copied to workspace"),
            ("已复制到研究工作区", "copied to workspace"),
            ("未提取到符号；文件可能已剥离符号或格式不受支持。", "No symbols extracted (stripped or unsupported)."),
            ("检测到 Mach-O cryptid=1；加密代码区可能导致反汇编和伪代码不可靠。当前流程不会尝试解密。", "Encrypted Mach-O (cryptid=1); disassembly may be incomplete."),
            ("otool load command 读取失败：", "otool load command failed: "),
            ("工件 SHA-256：", "Artifact SHA-256: "),
            ("轨迹 SHA-256：", "Trace SHA-256: "),
            ("清单 SHA-256：", "Manifest SHA-256: "),
            ("报告 SHA-256：", "Report SHA-256: "),
            ("Ghidra 摘要：", "Ghidra digest: "),
            ("不会启动目标程序", "target not executed"),
            ("未执行目标程序", "target not executed"),
            ("不代表语义等价", "not semantic equivalence"),
            ("研究已停止；重试时会重新检查项目内的原始文件。", "Analysis stopped; retry re-inspects the local copy."),
            ("研究已停止，避免下游 Skill 使用未持久化的失败状态。", "Analysis stopped to prevent unpersisted state."),
            ("重试时会复用项目目录内已保存且哈希匹配的分析文件。", "Retry reuses hash-matched saved analysis."),
            ("输出已通过二进制 SHA-256 校验，但 SQLite 未能同时提交恢复证据与完成阶段。", "SHA-256 verified, but SQLite commit failed. "),
            ("SQLite 未能同时提交二进制事实、Intake 证据与完成阶段。", "SQLite commit failed. "),
            ("研究成果已写入，但 SQLite 未能提交终态。", "Artifacts written, but SQLite failed to commit completion. "),
            ("项目未标记为已取消，已保留为可重试状态。", "Project kept retryable after cancel commit failure. "),
            ("参数类型或签名不明确", "ambiguous parameter type or signature"),
            ("未知", "unknown"),
            (" · ", " • "), ("；", "; "), ("：", ": "), ("，", ", "), ("。", "."), ("（", " ("), ("）", ")"), ("、", ", "),
        ]
        var out = text
        for (zh, en) in replacements {
            out = out.replacingOccurrences(of: zh, with: en)
        }
        if out.range(of: "\\p{Han}", options: .regularExpression) != nil {
            out = regexReplace(in: out, pattern: #"[\p{Han}]+"#, template: "")
                .replacingOccurrences(of: #"\s{2,}"#, with: " ", options: .regularExpression)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let semanticChars = out.trimmingCharacters(in: CharacterSet.whitespacesAndNewlines.union(.punctuationCharacters).union(.symbols))
            if semanticChars.isEmpty { return fallback }
        }
        return out
    }

    private static func regexCaptures(in text: String, pattern: String) -> [String]? {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        guard let match = regex.firstMatch(in: text, range: range), match.numberOfRanges > 1 else { return nil }
        return (1..<match.numberOfRanges).compactMap { idx in
            guard let r = Range(match.range(at: idx), in: text) else { return nil }
            return String(text[r])
        }
    }

    private static func regexReplace(in text: String, pattern: String, template: String) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return text }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return regex.stringByReplacingMatches(in: text, range: range, withTemplate: template)
    }
}
