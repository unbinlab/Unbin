import AppKit
import SwiftUI

extension IDEWorkspaceView {
    // MARK: - Left Navigator (Functions / Strings / Files)

    func navigator(isCompact: Bool) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            if isTargetBinarySelected, browserData != nil {
                WorkbenchIconTabBar(
                    label: UnbinL10n.t("Navigator Mode", "导航模式"),
                    tabs: [
                        .init(id: "functions", symbol: "function", title: UnbinL10n.t("Functions", "函数")),
                        .init(id: "strings", symbol: "text.quote", title: UnbinL10n.t("Strings", "字符串")),
                        .init(id: "files", symbol: "folder", title: UnbinL10n.t("Files", "文件"))
                    ],
                    selection: $navigatorMode
                )
                .overlay(alignment: .bottom) { Hairline() }
            } else {
                HStack(spacing: 6) {
                    Image(systemName: "folder")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Palette.secondaryText)
                    Text(UnbinL10n.t("Files", "文件"))
                        .font(RevoType.section(12))
                        .foregroundStyle(Palette.ink)
                    Spacer()
                    if let tree {
                        Text("\(tree.fileCount)")
                            .font(RevoType.mono(10))
                            .monospacedDigit()
                            .foregroundStyle(Palette.muted)
                    }
                }
                .padding(.horizontal, 10)
                .frame(height: 40)
                .overlay(alignment: .bottom) { Hairline() }
            }

            if navigatorMode == "functions", isTargetBinarySelected, let browserData {
                functionsNavigatorBody(browserData, isCompact: isCompact)
            } else if navigatorMode == "strings", isTargetBinarySelected, let browserData {
                stringsNavigatorBody(browserData)
            } else {
                filesNavigatorBody
            }
        }
        .background(Palette.sidebar)
    }

    func functionsNavigatorBody(_ data: GhidraBrowserData, isCompact: Bool) -> some View {
        let choices = functionChoices
        let total = data.prioritizedFunctions.count
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 10.5))
                    .foregroundStyle(Palette.muted)
                TextField(UnbinL10n.t("Filter", "筛选"), text: $functionFilter)
                    .textFieldStyle(.plain)
                    .font(RevoType.body(11.5))
                    .accessibilityLabel(UnbinL10n.t("Filter functions", "筛选函数"))
                if !functionFilter.isEmpty {
                    Button { functionFilter = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Palette.muted)
                    .accessibilityLabel(UnbinL10n.t("Clear filter", "清除函数筛选"))
                }
            }
            .padding(.horizontal, 8)
            .frame(height: 26)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(Palette.subtleLine, lineWidth: 1))
            .padding(.horizontal, 8)
            .padding(.top, 6)
            .padding(.bottom, 5)

            HStack(spacing: 5) {
                Menu {
                    Picker(UnbinL10n.t("Sort", "排序"), selection: $functionSort) {
                        ForEach(WorkbenchFunctionSort.allCases) { item in
                            Text(item.title).tag(item)
                        }
                    }
                    Divider()
                    Button(UnbinL10n.t("Priority Heuristic…", "查看优先级排序依据…")) {
                        showPriorityPopover = true
                    }
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: "arrow.up.arrow.down")
                            .font(.system(size: 8.5))
                        Text(functionSort.title)
                            .font(RevoType.caption(10))
                    }
                    .foregroundStyle(Palette.secondaryText)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .accessibilityLabel(UnbinL10n.t("Sort functions", "函数排序方式"))

                if functionSort == .priority, !isCompact {
                    Button {
                        showPriorityPopover.toggle()
                    } label: {
                        Image(systemName: "info.circle")
                            .font(.system(size: 10.5))
                            .foregroundStyle(Palette.muted)
                    }
                    .buttonStyle(.plain)
                    .fixedSize()
                    .help(UnbinL10n.t("Sort info", "排序依据"))
                    .accessibilityLabel(UnbinL10n.t("Priority info", "优先级排序说明"))
                    .popover(isPresented: $showPriorityPopover, arrowEdge: .bottom) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text(UnbinL10n.t("Function Priority", "函数优先级"))
                                .font(RevoType.section(12))
                                .foregroundStyle(Palette.ink)
                            Text(UnbinL10n.t("\(total) functions ranked by inbound calls, size, and readability.", "共排序 \(total) 个函数（按调用入度、体量与可读性决定复核顺序）。"))
                                .font(RevoType.caption(10.5))
                                .foregroundStyle(Palette.secondaryText)
                                .fixedSize(horizontal: false, vertical: true)
                            if let selectedFunction {
                                Hairline()
                                HStack {
                                    Text(UnbinL10n.t("Selected: \(displayName(for: selectedFunction.function))", "当前：\(displayName(for: selectedFunction.function))"))
                                        .font(RevoType.mono(10.5).weight(.semibold))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Spacer()
                                    Text(UnbinL10n.t("Score \(selectedFunction.score)", "评分 \(selectedFunction.score)"))
                                        .font(RevoType.mono(10))
                                        .foregroundStyle(Palette.muted)
                                }
                                ForEach(selectedFunction.reasons, id: \.self) { reason in
                                    Text("• \(reason)")
                                        .font(RevoType.caption(10))
                                        .foregroundStyle(Palette.secondaryText)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }
                        .padding(12)
                        .frame(width: 300)
                    }
                }

                Menu {
                    Picker(UnbinL10n.t("Scope", "筛选"), selection: $functionScope) {
                        ForEach(WorkbenchFunctionScope.allCases) { scope in
                            Text(scope.title).tag(scope)
                        }
                    }
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: "line.3.horizontal.decrease.circle")
                            .font(.system(size: 8.5))
                        Text(functionScope.title)
                            .font(RevoType.caption(10))
                    }
                    .foregroundStyle(functionScope == .all ? Palette.secondaryText : Palette.accent)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .accessibilityLabel(UnbinL10n.t("Function scope", "函数范围筛选"))

                Spacer(minLength: 2)

                Text(choices.count == total ? "\(total)" : "\(choices.count)/\(total)")
                    .font(RevoType.mono(9.5))
                    .monospacedDigit()
                    .foregroundStyle(Palette.muted)
                    .lineLimit(1)
                    .fixedSize()
            }
            .padding(.horizontal, 10)
            .padding(.bottom, 5)

            Hairline()

            if choices.isEmpty {
                VStack(spacing: 6) {
                    Text(UnbinL10n.t("No matching functions", "没有匹配的函数"))
                        .font(RevoType.body(12))
                        .foregroundStyle(Palette.secondaryText)
                    if !functionFilter.isEmpty || functionScope != .all {
                        Button(UnbinL10n.t("Reset Filters", "重置筛选")) {
                            functionFilter = ""
                            functionScope = .all
                        }
                        .buttonStyle(.plain)
                        .font(RevoType.caption(11))
                        .foregroundStyle(Palette.accent)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(12)
            } else {
                List(choices, selection: $selectedFunctionID) { choice in
                    functionRow(choice, data: data)
                        .tag(choice.id)
                        .listRowInsets(EdgeInsets(top: 3, leading: 6, bottom: 3, trailing: 6))
                }
                .listStyle(.sidebar)
                .scrollContentBackground(.hidden)
            }
        }
    }

    func functionRow(_ choice: FunctionPriority, data: GhidraBrowserData) -> some View {
        let fn = choice.function
        let shownName = displayName(for: fn)
        let hasCustomName = annotationsByAddress[fn.entryAddress]?.customName != nil
        let hasNote = annotationsByAddress[fn.entryAddress]?.note != nil
        let hasWarning = fn.decompilationStatus != "decompiled" || fn.pseudocode.isEmpty
            || GhidraQualityAssessment.hasFatalDecompilerWarning(fn.pseudocode)
        let hasPendingProposal = (proposalsByAddress[fn.entryAddress] ?? []).contains { $0.status == .pendingReview }
        let favKey = "\(project.id)::\(fn.entryAddress)"
        let favSet = Set(favoriteFunctionsRaw.split(separator: "\n").map(String.init))
        let isFavorite = favSet.contains(favKey)
        let calleeCount = fn.calledAddresses.count
        let callerCount = choice.inboundCallCount

        return VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline, spacing: 5) {
                Button {
                    var updated = favSet
                    if isFavorite { updated.remove(favKey) } else { updated.insert(favKey) }
                    favoriteFunctionsRaw = updated.sorted().joined(separator: "\n")
                } label: {
                    Image(systemName: isFavorite ? "star.fill" : "star")
                        .font(.system(size: 9))
                        .foregroundStyle(isFavorite ? Palette.warning : Palette.tertiary.opacity(0.6))
                }
                .buttonStyle(.plain)
                .help(isFavorite ? UnbinL10n.t("Remove favorite", "取消收藏") : UnbinL10n.t("Favorite function", "收藏函数"))

                Text(shownName)
                    .font(RevoType.mono(11.5).weight(selectedFunctionID == choice.id ? .semibold : .medium))
                    .foregroundStyle(fn.thunk ? Palette.secondaryText : Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(maxWidth: .infinity, alignment: .leading)

                Text(fn.imageRelativeOffset)
                    .font(RevoType.mono(9.5))
                    .monospacedDigit()
                    .foregroundStyle(Palette.muted)
                    .fixedSize()
            }

            HStack(spacing: 5) {
                Text("\(fn.bodyBytes) B")
                    .font(RevoType.mono(9))
                    .monospacedDigit()
                    .foregroundStyle(Palette.muted)

                if callerCount > 0 || calleeCount > 0 {
                    Text(UnbinL10n.t("In \(callerCount) · Out \(calleeCount)", "入 \(callerCount) · 出 \(calleeCount)"))
                        .font(RevoType.mono(9))
                        .monospacedDigit()
                        .foregroundStyle(Palette.muted)
                }

                if fn.thunk {
                    Text(UnbinL10n.t("Thunk", "桩"))
                        .font(RevoType.caption(8.5))
                        .foregroundStyle(Palette.muted)
                        .padding(.horizontal, 3.5)
                        .padding(.vertical, 0.5)
                        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 2.5))
                }

                if hasCustomName || hasNote {
                    Text(UnbinL10n.t("Note", "已注"))
                        .font(RevoType.caption(8.5))
                        .foregroundStyle(Palette.secondaryText)
                        .padding(.horizontal, 3.5)
                        .padding(.vertical, 0.5)
                        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 2.5))
                }

                Spacer(minLength: 2)

                if hasWarning {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 9))
                        .foregroundStyle(Palette.warning)
                        .help(UnbinL10n.t("Decompilation warning or empty pseudocode", "Ghidra 反编译存在异常或无伪代码"))
                } else if hasPendingProposal {
                    Text(UnbinL10n.t("Review", "待审"))
                        .font(RevoType.caption(8.5).weight(.medium))
                        .foregroundStyle(Palette.warning)
                }
            }
        }
        .padding(.vertical, 2)
        .contentShape(Rectangle())
        .help(UnbinL10n.t("\(fn.name)\nSignature: \(fn.signature)\nOffset: \(fn.imageRelativeOffset) · Size: \(fn.bodyBytes) B", "\(fn.name)\n签名：\(fn.signature)\n偏移：\(fn.imageRelativeOffset) · 体积：\(fn.bodyBytes) B"))
    }

    func stringsNavigatorBody(_ data: GhidraBrowserData) -> some View {
        let page = WorkbenchQueryService.searchStrings(
            in: data.analysis,
            query: stringFilter,
            offset: 0,
            limit: 160,
            annotations: annotationsByAddress
        )
        let scopedItems: [WorkbenchStringItem] = {
            var list = page.items
            if stringScope == "referenced" {
                list = list.filter { !$0.referencingFunctions.isEmpty }
            } else if stringScope == "unreferenced" {
                list = list.filter { $0.referencingFunctions.isEmpty }
            }
            switch stringSort {
            case "length":
                list.sort { $0.value.count > $1.value.count }
            case "refs":
                list.sort { $0.referencingFunctions.count > $1.referencingFunctions.count }
            default:
                break
            }
            return list
        }()

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 10.5))
                    .foregroundStyle(Palette.muted)
                TextField(UnbinL10n.t("Search strings", "搜索字符串"), text: $stringFilter)
                    .textFieldStyle(.plain)
                    .font(RevoType.body(11.5))
                    .accessibilityLabel(UnbinL10n.t("Search exported strings", "搜索导出字符串"))
                if !stringFilter.isEmpty {
                    Button { stringFilter = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Palette.muted)
                    .accessibilityLabel(UnbinL10n.t("Clear string filter", "清除字符串筛选"))
                }
            }
            .padding(.horizontal, 8)
            .frame(height: 26)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(Palette.subtleLine, lineWidth: 1))
            .padding(.horizontal, 8)
            .padding(.top, 6)
            .padding(.bottom, 5)

            HStack(spacing: 6) {
                Menu {
                    Button(UnbinL10n.t("All", "全部")) { stringScope = "all" }
                    Button(UnbinL10n.t("Referenced", "仅有引用")) { stringScope = "referenced" }
                    Button(UnbinL10n.t("Unreferenced", "仅无引用")) { stringScope = "unreferenced" }
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: "line.3.horizontal.decrease.circle")
                            .font(.system(size: 8.5))
                        Text(stringScope == "referenced" ? UnbinL10n.t("Refs", "有引用") : (stringScope == "unreferenced" ? UnbinL10n.t("No Refs", "无引用") : UnbinL10n.t("All", "全部")))
                            .font(RevoType.caption(10))
                    }
                    .foregroundStyle(stringScope == "all" ? Palette.secondaryText : Palette.accent)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()

                Menu {
                    Button(UnbinL10n.t("Address", "按地址")) { stringSort = "address" }
                    Button(UnbinL10n.t("Length", "按长度")) { stringSort = "length" }
                    Button(UnbinL10n.t("Ref Count", "按引用数")) { stringSort = "refs" }
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: "arrow.up.arrow.down")
                            .font(.system(size: 8.5))
                        Text(stringSort == "length" ? UnbinL10n.t("Length", "长度") : (stringSort == "refs" ? UnbinL10n.t("Refs", "引用数") : UnbinL10n.t("Address", "地址")))
                            .font(RevoType.caption(10))
                    }
                    .foregroundStyle(Palette.secondaryText)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()

                Spacer()
                Text(scopedItems.count == page.total ? "\(page.total)" : "\(scopedItems.count)/\(page.total)")
                    .font(RevoType.mono(9.5))
                    .monospacedDigit()
                    .foregroundStyle(Palette.muted)
            }
            .padding(.horizontal, 10)
            .padding(.bottom, 5)

            Hairline()

            if let err = page.error {
                Text(err == "UNSUPPORTED_IN_SCHEMA_V1" ? UnbinL10n.t("Re-analyze to enable string search.", "重新分析后可检索字符串。") : err)
                    .font(RevoType.caption(11))
                    .foregroundStyle(Palette.secondaryText)
                    .padding(12)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            } else if scopedItems.isEmpty {
                Text(UnbinL10n.t("No matching strings", "没有匹配的字符串"))
                    .font(RevoType.body(12))
                    .foregroundStyle(Palette.secondaryText)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(scopedItems) { item in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.value)
                                    .font(RevoType.mono(11))
                                    .foregroundStyle(Palette.ink)
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                                    .textSelection(.enabled)
                                HStack(spacing: 6) {
                                    Text(item.imageRelativeOffset)
                                        .font(RevoType.mono(9.5))
                                        .foregroundStyle(Palette.secondaryText)
                                    Text("\(item.value.count)B")
                                        .font(RevoType.mono(9))
                                        .foregroundStyle(Palette.tertiary)
                                    Spacer(minLength: 4)
                                    if let firstEntry = item.referencingFunctions.first {
                                        Button {
                                            let matchOffset = data.analysis.functions.first(where: { $0.entryAddress == firstEntry })?.imageRelativeOffset ?? firstEntry
                                            selectedFunctionID = matchOffset
                                            centerAnalysisTab = "code"
                                            codeSearchTerm = String(item.value.prefix(32))
                                            codeSearchRequest += 1
                                        } label: {
                                            Text(UnbinL10n.t("Refs \(item.referencingFunctions.count)", "引用 \(item.referencingFunctions.count)"))
                                                .font(RevoType.caption(9.5).weight(.medium))
                                                .foregroundStyle(Palette.accent)
                                        }
                                        .buttonStyle(.plain)
                                        .accessibilityLabel(UnbinL10n.t("Jump to referencing function", "跳转到引用字符串的函数"))
                                    } else {
                                        Text("—")
                                            .font(RevoType.mono(9.5))
                                            .foregroundStyle(Palette.tertiary.opacity(0.55))
                                            .help(UnbinL10n.t("No direct function references", "无直接函数引用"))
                                    }
                                }
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            Hairline().opacity(0.6)
                        }
                    }
                }
            }
        }
    }

    var filesNavigatorBody: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 10.5))
                    .foregroundStyle(Palette.muted)
                TextField(UnbinL10n.t("Filter", "筛选"), text: $fileFilter)
                    .textFieldStyle(.plain)
                    .font(RevoType.body(11.5))
                    .accessibilityLabel(UnbinL10n.t("Filter files", "筛选文件名称"))
                if !fileFilter.isEmpty {
                    Button { fileFilter = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Palette.muted)
                    .accessibilityLabel(UnbinL10n.t("Clear file filter", "清除文件筛选"))
                }
            }
            .padding(.horizontal, 10)
            .frame(height: 26)
            .liquidGlassCapsule()
            .padding(.horizontal, 8)
            .padding(.vertical, 6)

            Hairline()

            if let treeError {
                ContentUnavailableView(UnbinL10n.t("Cannot Load Files", "无法显示文件目录"), systemImage: "folder.badge.questionmark",
                    description: Text(treeError))
                    .padding(12)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let tree {
                List(selection: $selectedPath) {
                    ForEach(tree.filtered(by: fileFilter)) { node in
                        WorkspaceTreeOutline(node: node, project: project,
                            targetBinaryPath: targetBinaryNode?.relativePath,
                            selection: $selectedPath, expandedPaths: $expandedPaths,
                            pinnedPaths: $pinnedPaths)
                    }
                }
                .listStyle(.sidebar)
                .scrollContentBackground(.hidden)
                .background(Palette.sidebar)
                .onMoveCommand { direction in
                    guard direction == .up || direction == .down else { return }
                    let visible = tree.visibleNodes(expandedPaths: expandedPaths, filter: fileFilter)
                    guard !visible.isEmpty else { return }
                    let current = visible.firstIndex(where: { $0.relativePath == selectedPath })
                    let next: Int
                    if direction == .down { next = min((current ?? -1) + 1, visible.count - 1) }
                    else { next = max((current ?? visible.count) - 1, 0) }
                    selectedPath = visible[next].relativePath
                }
            } else {
                ProgressView(UnbinL10n.t("Loading files…", "正在读取文件目录…"))
                    .font(RevoType.caption(11))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

}

enum WorkspaceFileStatus: Equatable {
    case notAnalyzed, queued, running, paused, complete, warning, failed, skipped, partial

    var label: String {
        switch self {
        case .notAnalyzed: UnbinL10n.t("Not analyzed", "尚未分析")
        case .queued: UnbinL10n.t("Queued", "等待处理")
        case .running: UnbinL10n.t("Running", "正在分析")
        case .paused: UnbinL10n.t("Paused", "已暂停")
        case .complete: UnbinL10n.t("Completed", "已完成")
        case .warning: UnbinL10n.t("Completed with warnings", "完成但有警告")
        case .failed: UnbinL10n.t("Failed", "分析失败")
        case .skipped: UnbinL10n.t("Cancelled", "已取消")
        case .partial: UnbinL10n.t("Partial", "部分完成")
        }
    }

    var symbol: String {
        switch self {
        case .notAnalyzed: "circle"
        case .queued: "clock"
        case .running: "arrow.triangle.2.circlepath"
        case .paused: "pause.circle"
        case .complete: "checkmark.circle.fill"
        case .warning: "exclamationmark.triangle.fill"
        case .failed: "xmark.circle.fill"
        case .skipped: "forward.end.circle"
        case .partial: "minus.circle.fill"
        }
    }
}

struct WorkspaceTreeOutline: View {
    let node: WorkspaceFileNode
    let project: StudyProject
    let targetBinaryPath: String?
    @Binding var selection: String?
    @Binding var expandedPaths: Set<String>
    @Binding var pinnedPaths: [String]

    var body: some View {
        if let children = node.children {
            DisclosureGroup(isExpanded: expansionBinding) {
                ForEach(children) { child in
                    AnyView(WorkspaceTreeOutline(node: child, project: project,
                        targetBinaryPath: targetBinaryPath, selection: $selection,
                        expandedPaths: $expandedPaths, pinnedPaths: $pinnedPaths))
                }
            } label: {
                rowLabel
            }
            .tag(node.relativePath)
            .contextMenu {
                if node.relativePath == selection {
                    Button(UnbinL10n.t("Select Folder", "选择文件夹")) { selection = node.relativePath }
                }
            }
            .accessibilityValue(fileStatus.label)
        } else {
            rowLabel
                .tag(node.relativePath)
                .contextMenu {
                    Button(pinnedPaths.contains(node.relativePath) ? UnbinL10n.t("Unpin Tab", "取消固定标签页") : UnbinL10n.t("Pin Tab", "固定标签页")) {
                        if pinnedPaths.contains(node.relativePath) {
                            pinnedPaths.removeAll { $0 == node.relativePath }
                        } else {
                            pinnedPaths.append(node.relativePath)
                        }
                    }
                }
                .accessibilityValue(fileStatus.label)
        }
    }

    private var expansionBinding: Binding<Bool> {
        Binding(get: { expandedPaths.contains(node.relativePath) }, set: { isExpanded in
            if isExpanded { expandedPaths.insert(node.relativePath) }
            else { expandedPaths.remove(node.relativePath) }
        })
    }

    private var fileStatus: WorkspaceFileStatus {
        if node.relativePath == targetBinaryPath {
            return targetStatus
        }
        if node.relativePath == node.name {
            switch project.state {
            case .queued: return project.facts == nil ? .running : .queued
            case .running: return .running
            case .paused: return .paused
            case .completed: return project.completedStages.contains("Ghidra 分析阻断") ? .warning : .complete
            case .failed: return .failed
            case .cancelled: return .skipped
            }
        }
        if node.children != nil, targetBinaryPath?.hasPrefix(node.relativePath + "/") == true {
            if targetStatus == .running || targetStatus == .queued || targetStatus == .paused || targetStatus == .failed {
                return targetStatus
            }
            return (node.children?.count ?? 0) > 1 ? .partial : targetStatus
        }
        return .notAnalyzed
    }

    private var targetStatus: WorkspaceFileStatus {
        if project.completedStages.contains("Ghidra 反编译") { return .complete }
        if project.completedStages.contains("Ghidra 分析阻断") { return .warning }
        switch project.state {
        case .queued: return .queued
        case .running: return .running
        case .paused: return .paused
        case .failed: return .failed
        case .cancelled: return .skipped
        case .completed: return .warning
        }
    }

    private var rowLabel: some View {
        HStack(spacing: 6) {
            Image(systemName: symbol).font(.system(size: 11.5)).foregroundStyle(Palette.secondaryText)
                .frame(width: 15)
            Text(node.name).font(RevoType.body(12)).foregroundStyle(Palette.ink).lineLimit(1)
            Spacer(minLength: 4)
            Image(systemName: fileStatus.symbol).font(.system(size: 10))
                .foregroundStyle(statusColor(fileStatus))
        }
        .frame(minHeight: 23).contentShape(Rectangle())
        .onTapGesture { selection = node.relativePath }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(node.name)
        .accessibilityValue(fileStatus.label)
    }

    private var symbol: String {
        if node.isDirectory { return "folder" }
        return switch URL(fileURLWithPath: node.name).pathExtension.lowercased() {
        case "c", "h", "m", "mm", "cpp", "swift", "s", "asm": "curlybraces"
        case "plist", "json", "xml", "strings", "txt", "md": "doc.text"
        case "dylib", "so", "a": "binary"
        case "framework", "bundle", "car": "shippingbox"
        default: "doc"
        }
    }

    private func statusColor(_ status: WorkspaceFileStatus) -> Color {
        switch status {
        case .running: Palette.accent
        case .complete: Palette.success
        case .warning, .paused: Palette.warning
        case .failed: Palette.error
        case .queued, .skipped, .notAnalyzed, .partial: Palette.tertiary
        }
    }
}
