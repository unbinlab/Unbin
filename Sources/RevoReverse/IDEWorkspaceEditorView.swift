import AppKit
import SwiftUI

extension IDEWorkspaceView {
    // MARK: - Center Primary Editor & Jump Bar

    func editor(isCompact: Bool) -> some View {
        VStack(spacing: 0) {
            if let exportedZIPURL {
                exportConfirmationBanner(exportedZIPURL)
            }
            if shouldShowTabStrip {
                tabStrip
                Hairline()
            }
            jumpBar(isCompact: isCompact)
            Hairline()
            if isTargetBinarySelected {
                centerAnalysisModeStrip
                Hairline()
            }
            if showCodeSearch && !isMediaDocument && centerAnalysisTab == "code" {
                codeSearchBar
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
            if isTargetBinarySelected && centerAnalysisTab == "overview" {
                targetOverviewPane
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if isTargetBinarySelected && centerAnalysisTab == "strings", let browserData {
                targetStringsTablePane(browserData)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if isTargetBinarySelected && centerAnalysisTab == "callgraph", let browserData {
                targetCallGraphPane(browserData)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                editorBody
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .animation(reduceMotion ? nil : .spring(response: 0.12, dampingFraction: 0.88), value: showCodeSearch)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .background(Palette.codeBackground)
        .onChange(of: selectedFunctionID) { _, newID in
            if let callHighlight = pendingCallSiteHighlight {
                pendingCallSiteHighlight = nil
                let stripped = callHighlight.trimmingCharacters(in: CharacterSet(charactersIn: "_"))
                codeSearchTerm = stripped.isEmpty ? callHighlight : stripped
                codeSearchForward = true
            }
            codeSearchRequest += 1
            syncAnnotationDrafts()
            if let newID {
                UserDefaults.standard.set(newID, forKey: "\(workspaceKey).function")
                recordFunctionHistory(newID)
            }
        }
    }

    // MARK: - Central Analysis Mode Strip & Real Backed Views (Overview / Code / Strings / Call Graph)

    var centerAnalysisModeStrip: some View {
        let codeLabel = browserData != nil ? UnbinL10n.t("Pseudocode", "函数伪代码") : UnbinL10n.t("Hex", "十六进制")
        return HStack(spacing: 16) {
            centerModeTab(id: "overview", title: UnbinL10n.t("Overview", "概览"))
            centerModeTab(id: "code", title: codeLabel)
            if let browserData, let strs = browserData.analysis.strings, !strs.isEmpty {
                centerModeTab(id: "strings", title: UnbinL10n.t("Strings (\(strs.count))", "字符串 (\(strs.count))"))
            }
            if let browserData, !browserData.analysis.functions.isEmpty {
                centerModeTab(id: "callgraph", title: UnbinL10n.t("Calls", "调用关系"))
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .frame(height: 28)
        .background(Palette.sidebar)
    }

    private func centerModeTab(id: String, title: String) -> some View {
        let active = centerAnalysisTab == id
        return Button {
            centerAnalysisTab = id
        } label: {
            Text(title)
                .font(RevoType.caption(11).weight(active ? .semibold : .regular))
                .foregroundStyle(active ? Palette.ink : Palette.secondaryText)
                .frame(height: 28)
                .overlay(alignment: .bottom) {
                    if active {
                        Rectangle()
                            .fill(Palette.accent)
                            .frame(height: 2)
                    }
                }
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var targetOverviewPane: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .firstTextBaseline) {
                    Text(project.name)
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(Palette.ink)
                    if let arch = project.facts?.architectures.joined(separator: " / "), !arch.isEmpty {
                        Text(arch)
                            .font(RevoType.mono(11))
                            .foregroundStyle(Palette.secondaryText)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 4))
                            .overlay(RoundedRectangle(cornerRadius: 4).strokeBorder(Palette.line, lineWidth: 1))
                    }
                    Spacer()
                }

                if let facts = project.facts {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(UnbinL10n.t("Target Metadata", "目标文件元数据"))
                            .font(RevoType.section(12.5))
                            .foregroundStyle(Palette.ink)

                        overviewRow(UnbinL10n.t("Format", "格式"), UnbinL10n.displayFormat(facts.format))
                        overviewRow(UnbinL10n.t("Platform", "平台"), UnbinL10n.displayPlatform(facts.platform))
                        overviewRow(UnbinL10n.t("Size", "文件大小"), ByteCountFormatter.string(fromByteCount: facts.bytes, countStyle: .file))
                        overviewRow(UnbinL10n.t("Encryption", "加密状态"), facts.encrypted == true ? UnbinL10n.t("Encrypted (cryptid=1)", "检测到加密段 (cryptid=1)") : UnbinL10n.t("Unencrypted", "未加密"))
                        overviewRow("SHA-256", facts.sha256, mono: true)
                        overviewRow(UnbinL10n.t("Symbols", "导出/符号数"), "\(facts.symbols.count)")
                        if let browserData {
                            let decomp = browserData.analysis.functions.filter { $0.decompilationStatus == "decompiled" && !$0.pseudocode.isEmpty }.count
                            overviewRow(UnbinL10n.t("Decompiled", "已反编译函数"), "\(decomp) / \(browserData.analysis.functions.count)")
                            overviewRow(UnbinL10n.t("Strings", "已提取字符串"), "\(browserData.analysis.strings?.count ?? 0)")
                        }
                    }
                    .padding(14)
                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))

                    if !facts.dependencies.isEmpty {
                        VStack(alignment: .leading, spacing: 8) {
                            Text(UnbinL10n.t("Linked Libraries (\(facts.dependencies.count))", "动态库依赖 (\(facts.dependencies.count))"))
                                .font(RevoType.section(12.5))
                                .foregroundStyle(Palette.ink)
                            ForEach(facts.dependencies.prefix(40), id: \.self) { dep in
                                Text(dep)
                                    .font(RevoType.mono(11))
                                    .foregroundStyle(Palette.secondaryText)
                                    .textSelection(.enabled)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Palette.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Palette.line, lineWidth: 1))
                    }
                } else {
                    Text(UnbinL10n.t("Target metadata not yet inspected.", "尚未完成目标文件元数据解析。"))
                        .font(RevoType.body(12))
                        .foregroundStyle(Palette.secondaryText)
                }
            }
            .padding(20)
            .frame(maxWidth: 880, alignment: .leading)
        }
        .background(Palette.codeBackground)
    }

    private func overviewRow(_ label: String, _ value: String, mono: Bool = false) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text(label)
                .font(RevoType.caption(11.5))
                .foregroundStyle(Palette.secondaryText)
                .frame(width: 110, alignment: .leading)
            Text(value)
                .font(mono ? RevoType.mono(11) : RevoType.body(12))
                .foregroundStyle(Palette.ink)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func targetStringsTablePane(_ data: GhidraBrowserData) -> some View {
        let allStrings = data.analysis.strings ?? []
        let query = centerStringFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        let items: [GhidraStringReference] = query.isEmpty
            ? Array(allStrings.prefix(400))
            : Array(allStrings.filter {
                $0.value.localizedCaseInsensitiveContains(query) || $0.address.localizedCaseInsensitiveContains(query)
            }.prefix(400))

        return VStack(spacing: 0) {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 11))
                    .foregroundStyle(Palette.muted)
                TextField(UnbinL10n.t("Search strings or addresses…", "搜索字符串内容或地址…"), text: $centerStringFilter)
                    .textFieldStyle(.plain)
                    .font(RevoType.body(12))
                Text("\(items.count) / \(allStrings.count)")
                    .font(RevoType.mono(10.5))
                    .foregroundStyle(Palette.secondaryText)
            }
            .padding(.horizontal, 12)
            .frame(height: 32)
            .background(Palette.sidebar)

            Hairline()

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(items, id: \.address) { str in
                        HStack(spacing: 12) {
                            Text(str.address)
                                .font(RevoType.mono(11))
                                .foregroundStyle(Palette.accent)
                                .frame(width: 110, alignment: .leading)
                            Text(str.value)
                                .font(RevoType.mono(11.5))
                                .foregroundStyle(Palette.ink)
                                .lineLimit(1)
                                .truncationMode(.tail)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            if let firstRef = str.referencingFunctions.first {
                                Button(UnbinL10n.t("Refs (\(str.referencingFunctions.count))", "跳转引用 (\(str.referencingFunctions.count))")) {
                                    centerAnalysisTab = "code"
                                    jumpToFunction(offset: firstRef, symbol: nil)
                                }
                                .buttonStyle(.plain)
                                .font(RevoType.caption(10.5))
                                .foregroundStyle(Palette.accent)
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        Hairline().opacity(0.5)
                    }
                }
            }
            .background(Palette.codeBackground)
        }
    }

    private func targetCallGraphPane(_ data: GhidraBrowserData) -> some View {
        let current = selectedFunction ?? data.prioritizedFunctions.first
        let fn = current?.function
        let fnByAddr = Dictionary(uniqueKeysWithValues: data.analysis.functions.map { ($0.entryAddress.lowercased(), $0) })
        let callees: [GhidraFunction] = Array((fn?.calledAddresses.compactMap { fnByAddr[$0.lowercased()] } ?? []).prefix(10))
        let callers: [GhidraFunction] = {
            guard let entry = fn?.entryAddress.lowercased() else { return [] }
            return Array(data.analysis.functions.filter { f in
                f.calledAddresses.contains { $0.lowercased() == entry }
            }.prefix(10))
        }()

        return VStack(spacing: 0) {
            // Graph toolbar: current function context + zoom/reset controls
            HStack(spacing: 10) {
                if let fn {
                    Text(displayName(for: fn))
                        .font(RevoType.mono(12).weight(.semibold))
                        .foregroundStyle(Palette.ink)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text(UnbinL10n.t("\(fn.imageRelativeOffset) · In \(callers.count) → Current → Out \(callees.count)", "\(fn.imageRelativeOffset) · 调用方 \(callers.count) → 当前 → 被调方 \(callees.count)"))
                        .font(RevoType.caption(10.5))
                        .foregroundStyle(Palette.secondaryText)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                HStack(spacing: 4) {
                    Button { callGraphZoom = max(0.6, callGraphZoom - 0.15) } label: {
                        Image(systemName: "minus.magnifyingglass").font(.system(size: 11))
                            .frame(width: 22, height: 22)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Palette.secondaryText)
                    .help(UnbinL10n.t("Zoom out", "缩小"))

                    Text("\(Int(callGraphZoom * 100))%")
                        .font(RevoType.mono(10))
                        .foregroundStyle(Palette.secondaryText)
                        .frame(width: 36)

                    Button { callGraphZoom = min(1.8, callGraphZoom + 0.15) } label: {
                        Image(systemName: "plus.magnifyingglass").font(.system(size: 11))
                            .frame(width: 22, height: 22)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Palette.secondaryText)
                    .help(UnbinL10n.t("Zoom in", "放大"))

                    Button {
                        callGraphZoom = 1.0
                        callGraphPan = .zero
                    } label: {
                        Image(systemName: "arrow.counterclockwise").font(.system(size: 10.5))
                            .frame(width: 22, height: 22)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Palette.secondaryText)
                    .help(UnbinL10n.t("Reset canvas", "重置画布视图"))
                }

                Button(UnbinL10n.t("View Code", "查看伪代码")) { centerAnalysisTab = "code" }
                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
            }
            .padding(.horizontal, 12)
            .frame(height: 34)
            .background(Palette.sidebar)

            Hairline()

            if let fn {
                GeometryReader { geo in
                    let center = CGPoint(x: geo.size.width / 2, y: geo.size.height / 2)
                    let nodeWidth: CGFloat = 176
                    let nodeHeight: CGFloat = 44
                    let colOffset: CGFloat = min(max(geo.size.width * 0.28, 210), 290)
                    let rowSpacing: CGFloat = 58

                    let callerPoints: [CGPoint] = callers.indices.map { idx in
                        let y = center.y + (CGFloat(idx) - CGFloat(callers.count - 1) / 2.0) * rowSpacing
                        return CGPoint(x: center.x - colOffset, y: y)
                    }
                    let calleePoints: [CGPoint] = callees.indices.map { idx in
                        let y = center.y + (CGFloat(idx) - CGFloat(callees.count - 1) / 2.0) * rowSpacing
                        return CGPoint(x: center.x + colOffset, y: y)
                    }

                    ZStack {
                        // Directed Bezier Call Edges
                        Canvas { ctx, _ in
                            for pt in callerPoints {
                                var path = Path()
                                let start = CGPoint(x: pt.x + nodeWidth / 2, y: pt.y)
                                let end = CGPoint(x: center.x - nodeWidth / 2, y: center.y)
                                let midX = (start.x + end.x) / 2
                                path.move(to: start)
                                path.addCurve(to: end, control1: CGPoint(x: midX, y: start.y), control2: CGPoint(x: midX, y: end.y))
                                ctx.stroke(path, with: .color(Palette.accent.opacity(0.55)), lineWidth: 1.4)
                            }
                            for pt in calleePoints {
                                var path = Path()
                                let start = CGPoint(x: center.x + nodeWidth / 2, y: center.y)
                                let end = CGPoint(x: pt.x - nodeWidth / 2, y: pt.y)
                                let midX = (start.x + end.x) / 2
                                path.move(to: start)
                                path.addCurve(to: end, control1: CGPoint(x: midX, y: start.y), control2: CGPoint(x: midX, y: end.y))
                                ctx.stroke(path, with: .color(Palette.success.opacity(0.55)), lineWidth: 1.4)
                            }
                        }

                        // Caller Nodes
                        ForEach(Array(callers.enumerated()), id: \.element.entryAddress) { idx, caller in
                            callGraphNodeView(fn: caller, role: UnbinL10n.t("Caller", "调用方"), isSelected: false, accent: Palette.accent) {
                                selectedFunctionID = caller.entryAddress
                            } onDoubleTap: {
                                selectedFunctionID = caller.entryAddress
                                centerAnalysisTab = "code"
                            }
                            .frame(width: nodeWidth, height: nodeHeight)
                            .position(callerPoints[idx])
                        }

                        // Center Focused Function Node
                        callGraphNodeView(fn: fn, role: UnbinL10n.t("Current", "当前函数"), isSelected: true, accent: Palette.accent) {
                        } onDoubleTap: {
                            centerAnalysisTab = "code"
                        }
                        .frame(width: nodeWidth, height: nodeHeight)
                        .position(center)

                        // Callee Nodes
                        ForEach(Array(callees.enumerated()), id: \.element.entryAddress) { idx, callee in
                            callGraphNodeView(fn: callee, role: UnbinL10n.t("Callee", "被调方"), isSelected: false, accent: Palette.success) {
                                selectedFunctionID = callee.entryAddress
                            } onDoubleTap: {
                                selectedFunctionID = callee.entryAddress
                                centerAnalysisTab = "code"
                            }
                            .frame(width: nodeWidth, height: nodeHeight)
                            .position(calleePoints[idx])
                        }
                    }
                    .scaleEffect(callGraphZoom)
                    .offset(callGraphPan)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .contentShape(Rectangle())
                    .gesture(
                        DragGesture()
                            .onChanged { value in
                                callGraphPan = CGSize(
                                    width: callGraphPan.width + value.translation.width * 0.12,
                                    height: callGraphPan.height + value.translation.height * 0.12
                                )
                            }
                    )
                    .overlay(alignment: .bottomLeading) {
                        Text(UnbinL10n.t("Click to focus · Double-click for code · Drag to pan", "单击切换焦点 · 双击查看代码 · 拖动平移"))
                            .font(RevoType.caption(10))
                            .foregroundStyle(Palette.muted)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                    }
                }
                .clipped()
                .background(Palette.codeBackground)
            } else {
                Text(UnbinL10n.t("Select a function to inspect call graph.", "请从左侧选择函数以查看调用图。"))
                    .font(RevoType.body(12))
                    .foregroundStyle(Palette.secondaryText)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Palette.codeBackground)
            }
        }
    }

    private func callGraphNodeView(
        fn: GhidraFunction,
        role: String,
        isSelected: Bool,
        accent: Color,
        onTap: @escaping () -> Void,
        onDoubleTap: @escaping () -> Void
    ) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 4) {
                Circle().fill(accent).frame(width: 5, height: 5)
                Text(displayName(for: fn))
                    .font(RevoType.mono(10.5).weight(isSelected ? .semibold : .medium))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            HStack(spacing: 6) {
                Text(fn.imageRelativeOffset)
                    .font(RevoType.mono(9.5))
                    .foregroundStyle(Palette.secondaryText)
                Spacer(minLength: 2)
                Text(role)
                    .font(RevoType.caption(9))
                    .foregroundStyle(Palette.muted)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .background(isSelected ? Palette.selectionFill : Palette.surface, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .strokeBorder(isSelected ? accent : Palette.line, lineWidth: isSelected ? 1.5 : 1)
        )
        .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        .onTapGesture(count: 2, perform: onDoubleTap)
        .onTapGesture(count: 1, perform: onTap)
    }

    func exportConfirmationBanner(_ url: URL) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 12))
                .foregroundStyle(Palette.success)
            Text(url.lastPathComponent)
                .font(RevoType.caption(11).weight(.medium))
                .foregroundStyle(Palette.ink)
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer(minLength: 6)
            Button {
                NSWorkspace.shared.activateFileViewerSelecting([url])
            } label: {
                Image(systemName: "folder")
                    .font(.system(size: 11))
                    .frame(width: 22, height: 22)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(Palette.accent)
            .help(UnbinL10n.t("Show in Finder", "在 Finder 中显示"))
            .accessibilityLabel(UnbinL10n.t("Show in Finder", "在 Finder 中显示"))
            Button {
                onDismissExportNotice()
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 9, weight: .semibold))
                    .frame(width: 22, height: 22)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(Palette.secondaryText)
            .accessibilityLabel(UnbinL10n.t("Dismiss export notice", "关闭导出提示"))
        }
        .padding(.horizontal, 12)
        .frame(height: 30)
        .background(Palette.accentSubtle)
        .overlay(alignment: .bottom) { Hairline() }
    }

    /// Single quiet 33pt Jump Bar focused on target/function navigation, without competing segmented controls.
    func jumpBar(isCompact: Bool) -> some View {
        HStack(spacing: isCompact ? 4 : 6) {
            if isTargetBinarySelected, browserData != nil {
                HStack(spacing: 1) {
                    Button { navigateHistory(delta: -1) } label: {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 10, weight: .semibold))
                            .frame(width: 20, height: 24)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(!canNavigateBack)
                    .foregroundStyle(canNavigateBack ? Palette.secondaryText : Palette.tertiary.opacity(0.5))
                    .help(UnbinL10n.t("Back (⌘[)", "返回上一个函数 (⌘[)"))
                    .accessibilityLabel(UnbinL10n.t("Previous function", "返回上一个函数"))

                    Button { navigateHistory(delta: 1) } label: {
                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .frame(width: 20, height: 24)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(!canNavigateForward)
                    .foregroundStyle(canNavigateForward ? Palette.secondaryText : Palette.tertiary.opacity(0.5))
                    .help(UnbinL10n.t("Forward (⌘])", "前进到下一个函数 (⌘])"))
                    .accessibilityLabel(UnbinL10n.t("Next function", "前进到下一个函数"))
                }

                functionPicker(isCompact: isCompact)

                if !showInspector, let selectedFunction {
                    let count = functionEvidenceRows(for: selectedFunction.function).count
                    Button {
                        revealEvidenceForCurrentContext()
                    } label: {
                        HStack(spacing: 3) {
                            Image(systemName: "doc.text.magnifyingglass")
                                .font(.system(size: 10))
                            Text("\(count)")
                                .font(RevoType.mono(10))
                                .monospacedDigit()
                        }
                        .foregroundStyle(Palette.secondaryText)
                    }
                    .buttonStyle(.plain)
                    .fixedSize()
                    .help(UnbinL10n.t("Evidence (\(count))", "展开证据 (\(count))"))
                    .accessibilityLabel(UnbinL10n.t("Inspect function evidence", "展开当前函数证据"))
                }
            } else {
                if let targetBinaryNode, !isTargetBinarySelected {
                    Button {
                        selectedPath = targetBinaryNode.relativePath
                    } label: {
                        HStack(spacing: 3) {
                            Image(systemName: "chevron.left")
                                .font(.system(size: 9.5, weight: .semibold))
                            Text(UnbinL10n.t("Function", "函数"))
                                .font(RevoType.caption(10.5).weight(.medium))
                        }
                        .foregroundStyle(Palette.accent)
                    }
                    .buttonStyle(.plain)
                    .padding(.trailing, 4)
                    .help(UnbinL10n.t("Back to function view", "返回函数视图"))
                    .accessibilityLabel(UnbinL10n.t("Back to function view", "返回二进制函数视图"))
                }

                Image(systemName: currentNode.map(fileSymbol) ?? "doc")
                    .font(.system(size: 11))
                    .foregroundStyle(Palette.secondaryText)
                Text(currentNode?.relativePath ?? project.name)
                    .font(RevoType.body(11.5).weight(.medium))
                    .foregroundStyle(Palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text("· \(contentKind.displayName)")
                    .font(RevoType.caption(10.5))
                    .foregroundStyle(Palette.secondaryText)
                    .lineLimit(1)
            }

            Spacer(minLength: 4)

            if !isMediaDocument {
                Button { wrapLines.toggle() } label: {
                    Image(systemName: "text.word.spacing")
                        .font(.system(size: 11))
                        .foregroundStyle(wrapLines ? Palette.accent : Palette.secondaryText)
                        .frame(width: 24, height: 22)
                        .background(wrapLines ? Palette.accentSubtle : Color.clear, in: RoundedRectangle(cornerRadius: 4))
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .fixedSize()
                .help(wrapLines ? UnbinL10n.t("Disable word wrap (⌥Z)", "关闭代码软换行 (⌥Z)") : UnbinL10n.t("Enable word wrap (⌥Z)", "开启代码软换行 (⌥Z)"))
                .accessibilityLabel(wrapLines ? UnbinL10n.t("Disable word wrap", "关闭软换行") : UnbinL10n.t("Enable word wrap", "开启软换行"))

                Button {
                    showCodeSearch.toggle()
                    if showCodeSearch {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { codeSearchFocused = true }
                    }
                } label: {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 11))
                        .foregroundStyle(showCodeSearch ? Palette.accent : Palette.secondaryText)
                        .frame(width: 24, height: 22)
                        .background(showCodeSearch ? Palette.accentSubtle : Color.clear, in: RoundedRectangle(cornerRadius: 4))
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .fixedSize()
                .help(UnbinL10n.t("Find in content (⌘F)", "在当前内容中搜索 (⌘F)"))
                .accessibilityLabel(UnbinL10n.t("Find in content", "在当前内容中搜索"))
            }

            if let currentNode, !currentNode.isDirectory, (tree?.fileCount ?? 0) > 1, !pinnedPaths.contains(currentNode.relativePath) {
                Button { pinTab(currentNode) } label: {
                    Image(systemName: "pin")
                        .font(RevoType.caption(10.5))
                        .foregroundStyle(Palette.secondaryText)
                        .padding(.horizontal, 5)
                        .frame(height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .fixedSize()
                .help(UnbinL10n.t("Pin tab", "固定此文件标签页"))
                .accessibilityLabel(UnbinL10n.t("Pin current tab", "固定当前文件标签页"))
            }

            let hasEditorRightTools = project.completedStages.contains("Ghidra 反编译")
                || project.facts != nil
                || project.state == .completed

            if hasEditorRightTools {
                Rectangle()
                    .fill(Palette.line)
                    .frame(width: 1, height: 13)
                    .padding(.horizontal, 2)

                HStack(spacing: 2) {
                    if project.completedStages.contains("Ghidra 反编译") {
                        Button {
                            initiateSourceReconstruction()
                        } label: {
                            Group {
                                if isReconstructingProject {
                                    ProgressView().controlSize(.mini)
                                } else {
                                    Image(systemName: "hammer")
                                        .font(.system(size: 11.5))
                                }
                            }
                            .foregroundStyle(Palette.secondaryText)
                            .frame(width: 24, height: 22)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(isReconstructingProject)
                        .help(UnbinL10n.t("Generate source (\(reconstructionMode.title))", "生成源码（\(reconstructionMode.title)）"))
                        .accessibilityLabel(UnbinL10n.t("Generate candidate source", "生成候选源码"))
                    }

                    if project.facts != nil {
                        Button { showResearchTools = true } label: {
                            Image(systemName: "wrench.and.screwdriver")
                                .font(.system(size: 11.5))
                                .foregroundStyle(Palette.secondaryText)
                                .frame(width: 24, height: 22)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help(UnbinL10n.t("Research browser", "研究面板"))
                        .accessibilityLabel(UnbinL10n.t("Research tools", "研究工具"))
                    }

                    if project.state == .completed {
                        Button(action: onExport) {
                            Image(systemName: "square.and.arrow.up")
                                .font(.system(size: 11.5))
                                .foregroundStyle(Palette.secondaryText)
                                .frame(width: 24, height: 22)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help(UnbinL10n.t("Export ZIP (⌘E)", "导出 ZIP (⌘E)"))
                        .accessibilityLabel(UnbinL10n.t("Export research ZIP", "导出研究报告 ZIP"))
                    }
                }
            }
        }
        .padding(.leading, isCompact ? 8 : 10)
        .padding(.trailing, 2)
        .frame(height: 33)
        .background(Palette.surface)
    }

    func functionPicker(isCompact: Bool) -> some View {
        Button {
            quickFunctionFilter = ""
            quickFunctionIndex = 0
            showFunctionPicker.toggle()
        } label: {
            HStack(spacing: 5) {
                Image(systemName: "function")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(Palette.accent)
                if let fn = selectedFunction?.function {
                    Text(displayName(for: fn))
                        .font(RevoType.mono(11).weight(.semibold))
                        .foregroundStyle(Palette.ink)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .frame(maxWidth: isCompact ? 180 : 280, alignment: .leading)
                    Text(fn.imageRelativeOffset)
                        .font(RevoType.mono(10))
                        .monospacedDigit()
                        .foregroundStyle(Palette.muted)
                        .fixedSize()
                } else {
                    Text(UnbinL10n.t("Select Function", "选择函数"))
                        .font(RevoType.body(11))
                        .foregroundStyle(Palette.secondaryText)
                }
                Image(systemName: "chevron.down")
                    .font(.system(size: 8.5, weight: .semibold))
                    .foregroundStyle(Palette.muted)
            }
            .padding(.horizontal, 7)
            .frame(height: 24)
            .background(Palette.sidebar, in: RoundedRectangle(cornerRadius: 4))
            .overlay(RoundedRectangle(cornerRadius: 4).strokeBorder(Palette.line, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .layoutPriority(1)
        .help(UnbinL10n.t("Jump to function (⌘J)", "快速搜索并跳转函数 (⌘J)"))
        .accessibilityLabel(UnbinL10n.t("Select function", "选择反编译函数"))
        .popover(isPresented: $showFunctionPicker, arrowEdge: .bottom) {
            VStack(spacing: 6) {
                TextField(UnbinL10n.t("Search name, signature, or offset…", "搜索函数名、签名或偏移…"), text: $quickFunctionFilter)
                    .textFieldStyle(.roundedBorder)
                    .font(RevoType.body(12))
                    .focused($quickFunctionFocused)
                    .onSubmit {
                        if quickFunctionChoices.indices.contains(quickFunctionIndex) {
                            selectedFunctionID = quickFunctionChoices[quickFunctionIndex].id
                            showFunctionPicker = false
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.top, 8)

                if quickFunctionChoices.isEmpty {
                    Text(UnbinL10n.t("No matching functions", "没有匹配的函数"))
                        .font(RevoType.body(11.5))
                        .foregroundStyle(Palette.secondaryText)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollViewReader { proxy in
                        ScrollView {
                            LazyVStack(spacing: 0) {
                                ForEach(Array(quickFunctionChoices.enumerated()), id: \.element.id) { index, choice in
                                    Button {
                                        selectedFunctionID = choice.id
                                        showFunctionPicker = false
                                    } label: {
                                        HStack(spacing: 8) {
                                            Text(displayName(for: choice.function))
                                                .font(RevoType.mono(11))
                                                .foregroundStyle(Palette.ink)
                                                .lineLimit(1)
                                                .truncationMode(.middle)
                                            Spacer(minLength: 6)
                                            Text("\(choice.function.bodyBytes)B")
                                                .font(RevoType.mono(9.5))
                                                .foregroundStyle(Palette.tertiary)
                                            Text(choice.function.imageRelativeOffset)
                                                .font(RevoType.mono(10))
                                                .foregroundStyle(Palette.secondaryText)
                                        }
                                        .padding(.horizontal, 10)
                                        .frame(height: 26)
                                        .background(index == quickFunctionIndex ? Palette.selectionFill : Color.clear)
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                    .id(choice.id)
                                }
                            }
                        }
                        .onChange(of: quickFunctionIndex) { _, index in
                            if quickFunctionChoices.indices.contains(index) {
                                proxy.scrollTo(quickFunctionChoices[index].id, anchor: .center)
                            }
                        }
                    }
                }
            }
            .frame(width: 340, height: 260)
            .onAppear { quickFunctionFocused = true }
            .onChange(of: quickFunctionFilter) { _, _ in quickFunctionIndex = 0 }
            .onMoveCommand { direction in
                guard !quickFunctionChoices.isEmpty else { return }
                if direction == .down { quickFunctionIndex = min(quickFunctionIndex + 1, quickFunctionChoices.count - 1) }
                if direction == .up { quickFunctionIndex = max(quickFunctionIndex - 1, 0) }
            }
            .onExitCommand { showFunctionPicker = false }
        }
    }

    var tabStrip: some View {
        ScrollView(.horizontal) {
            HStack(spacing: 0) {
                ForEach(visibleTabs) { node in
                    let isSelected = node.relativePath == selectedPath
                    HStack(spacing: 6) {
                        Image(systemName: fileSymbol(node)).font(.system(size: 10))
                        Text(node.name).font(RevoType.caption(10.5).weight(isSelected ? .medium : .regular))
                            .lineLimit(1).frame(maxWidth: 150)
                        if !pinnedPaths.contains(node.relativePath) {
                            Circle().fill(Palette.tertiary).frame(width: 4, height: 4)
                        }
                        Button { closeTab(node) } label: { Image(systemName: "xmark") }
                            .buttonStyle(.plain).font(.system(size: 8, weight: .semibold))
                            .frame(width: 18, height: 18).contentShape(Rectangle())
                            .accessibilityLabel(UnbinL10n.t("Close \(node.name) tab", "关闭 \(node.name) 标签页"))
                    }
                    .padding(.leading, 10).padding(.trailing, 5).frame(height: 28)
                    .foregroundStyle(isSelected ? Palette.ink : Palette.secondaryText)
                    .background(isSelected ? Palette.surface : Palette.sidebar)
                    .contentShape(Rectangle())
                    .onTapGesture { selectedPath = node.relativePath }
                    .contextMenu {
                        if pinnedPaths.contains(node.relativePath) {
                            Button(UnbinL10n.t("Unpin", "取消固定")) { pinnedPaths.removeAll { $0 == node.relativePath } }
                        } else {
                            Button(UnbinL10n.t("Pin Tab", "固定标签页")) { pinTab(node) }
                        }
                        Button(UnbinL10n.t("Close Tab", "关闭标签页")) { closeTab(node) }
                    }
                    Hairline(axis: .vertical).frame(height: 16)
                }
            }
        }
        .scrollIndicators(.hidden)
        .frame(height: 28)
        .background(Palette.sidebar)
    }

    var codeSearchBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass").foregroundStyle(Palette.muted)
            TextField(UnbinL10n.t("Find in code…", "在当前代码或文本中查找…"), text: $codeSearchTerm)
                .textFieldStyle(.plain).font(RevoType.body(12)).focused($codeSearchFocused)
                .onSubmit { codeSearchRequest += 1; codeSearchForward = true }
                .accessibilityLabel(UnbinL10n.t("Search code", "搜索代码"))
            Button { codeSearchForward = false; codeSearchRequest += 1 } label: {
                Image(systemName: "chevron.up")
            }
            .buttonStyle(.plain).help(UnbinL10n.t("Previous match", "上一个匹配"))
            .accessibilityLabel(UnbinL10n.t("Previous match", "上一个搜索结果"))
            Button { codeSearchForward = true; codeSearchRequest += 1 } label: {
                Image(systemName: "chevron.down")
            }
            .buttonStyle(.plain).help(UnbinL10n.t("Next match", "下一个匹配"))
            .accessibilityLabel(UnbinL10n.t("Next match", "下一个搜索结果"))
            Button {
                codeSearchTerm = ""
                showCodeSearch = false
            } label: { Image(systemName: "xmark") }
                .buttonStyle(.plain).help(UnbinL10n.t("Close search", "关闭搜索"))
                .accessibilityLabel(UnbinL10n.t("Close search", "关闭代码搜索"))
        }
        .font(RevoType.caption(11)).padding(.horizontal, 11).frame(height: 30)
        .background(Palette.sidebar)
        .overlay(alignment: .bottom) { Hairline() }
    }

    @ViewBuilder var editorBody: some View {
        if documentIsLoading {
            VStack(spacing: 10) {
                ProgressView()
                Text(UnbinL10n.t("Loading file…", "正在读取文件…")).font(RevoType.caption(11)).foregroundStyle(Palette.secondaryText)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if let document, document.kind == .folder {
            VStack(alignment: .leading, spacing: 10) {
                Label(currentNode?.name ?? project.name, systemImage: "folder")
                    .font(RevoType.section(14)).foregroundStyle(Palette.ink)
                Text(UnbinL10n.t("Select a file or binary in the navigator.", "从左侧目录选择文件或目标二进制。"))
                    .font(RevoType.body(12)).foregroundStyle(Palette.secondaryText)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
        } else if let document, document.kind == .pending || document.kind == .failure
                    || (document.kind == .unsupported && selectedFunction == nil) {
            VStack(spacing: 10) {
                Image(systemName: document.kind == .pending ? "hourglass" : "doc.questionmark")
                    .font(.system(size: 22)).foregroundStyle(Palette.secondaryText)
                Text(document.text).font(RevoType.body(12)).foregroundStyle(Palette.secondaryText)
                    .multilineTextAlignment(.center).textSelection(.enabled)
                    .frame(maxWidth: 480)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .padding(24)
        } else if let document, document.kind == .image, let url = document.previewURL {
            WorkspaceImagePreview(url: url, name: currentNode?.name ?? UnbinL10n.t("Image", "图片"),
                ownsTemporaryFile: document.ownsPreviewFile)
                .id(url)
        } else if let document, document.kind == .svg, let data = document.previewData {
            WorkspaceSVGPreview(data: data, name: currentNode?.name ?? "SVG")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if let document, document.kind == .video, let url = document.previewURL {
            WorkspaceVideoPreview(url: url, ownsTemporaryFile: document.ownsPreviewFile)
                .id(url)
        } else if let function = selectedFunction, isTargetBinarySelected, function.function.pseudocode.isEmpty {
            ContentUnavailableView(UnbinL10n.t("No Decompiled Output", "没有反编译输出"), systemImage: "doc.questionmark",
                description: Text(UnbinL10n.t("Ghidra status: \(function.function.decompilationStatus)", "Ghidra 状态：\(function.function.decompilationStatus)")))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if currentNode != nil {
            VStack(spacing: 0) {
                if isTargetBinarySelected, let selectedFunction {
                    functionContextBar(for: selectedFunction.function)
                } else if let note = document?.note {
                    HStack(spacing: 6) {
                        Text(note).foregroundStyle(Palette.muted).lineLimit(1)
                        Spacer()
                    }
                    .font(RevoType.caption(10)).padding(.horizontal, 12).frame(height: 24)
                    .background(Palette.codeBackground)
                    .overlay(alignment: .bottom) { Hairline() }
                }

                CodeEditorView(
                    documentID: "\(project.id)|\(selectedPath ?? "")|\(selectedFunctionID ?? "")",
                    source: codeText,
                    language: editorLanguage,
                    searchTerm: codeSearchTerm,
                    searchRequest: codeSearchRequest,
                    searchForward: codeSearchForward,
                    wrapLines: wrapLines
                )
                .background(Palette.codeBackground)
                .clipped()
                .accessibilityLabel(UnbinL10n.t("Read-only code viewer", "只读代码阅读器"))
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        } else {
            ContentUnavailableView(UnbinL10n.t("Select File", "选择文件"), systemImage: "doc.text.magnifyingglass",
                description: Text(UnbinL10n.t("Select a file from the project navigator.", "从左侧项目目录选取文件以查看内容。")))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    /// Quiet single-line provenance & secondary detail strip above the code editor:
    /// keeps one honest provenance note visible while tucking Notes, Hashes/UUIDs, and
    /// the full Dossier into on-demand popovers/sheets so Line 1 is always the function signature.
    func functionContextBar(for fn: GhidraFunction) -> some View {
        let existingAnnotation = annotationsByAddress[fn.entryAddress]
        let hasNote = (existingAnnotation?.note?.isEmpty == false) || (existingAnnotation?.customName?.isEmpty == false)
        let hasDecompWarn = GhidraQualityAssessment.hasFatalDecompilerWarning(fn.pseudocode)

        return HStack(spacing: 0) {
            // 46pt left gutter aligned cleanly with LineNumberRulerView
            Rectangle()
                .fill(Palette.rulerBackground)
                .frame(width: 46)
                .overlay(alignment: .trailing) {
                    Rectangle().fill(Palette.subtleLine).frame(width: 1)
                }

            HStack(spacing: 10) {
                Text(hasDecompWarn
                     ? UnbinL10n.t("Ghidra Decompiled (warnings present)", "Ghidra 反编译（含告警）")
                     : UnbinL10n.t("Ghidra Decompiled", "Ghidra 反编译伪代码"))
                    .font(RevoType.caption(10.5))
                    .foregroundStyle(hasDecompWarn ? Palette.warning : Palette.muted)
                    .lineLimit(1)

                Spacer(minLength: 6)

                // 1. Collapsible Note entry (no full-width blue banner!)
                Button {
                    syncAnnotationDrafts()
                    showNotePopover.toggle()
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: hasNote ? "note.text" : "square.and.pencil")
                            .font(.system(size: 9.5))
                        if let note = existingAnnotation?.note, !note.isEmpty {
                            Text(note)
                                .lineLimit(1)
                                .frame(maxWidth: 130, alignment: .leading)
                        } else {
                            Text(UnbinL10n.t("Note", "备注"))
                        }
                    }
                    .font(RevoType.caption(10.5))
                    .foregroundStyle(hasNote ? Palette.accent : Palette.secondaryText)
                }
                .buttonStyle(.plain)
                .fixedSize()
                .accessibilityLabel(hasNote ? UnbinL10n.t("Edit function note", "编辑当前函数备注") : UnbinL10n.t("Add function note", "添加函数备注"))
                .popover(isPresented: $showNotePopover, arrowEdge: .bottom) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(UnbinL10n.t("Annotation · \(fn.imageRelativeOffset)", "函数标注 · \(fn.imageRelativeOffset)"))
                            .font(RevoType.section(12))
                            .foregroundStyle(Palette.ink)
                        TextField(UnbinL10n.t("Custom name", "自定义函数名"), text: $draftCustomName)
                            .textFieldStyle(.roundedBorder)
                            .font(RevoType.body(11.5))
                            .accessibilityLabel(UnbinL10n.t("Custom function name", "自定义函数名"))
                        TextField(UnbinL10n.t("Research note", "研究备注"), text: $draftNote)
                            .textFieldStyle(.roundedBorder)
                            .font(RevoType.body(11.5))
                            .accessibilityLabel(UnbinL10n.t("Function research note", "函数研究备注"))
                        if existingAnnotation != nil {
                            Text(UnbinL10n.t("Reset clears custom name and note.", "恢复原始将删除自定义函数名与备注。"))
                                .font(RevoType.caption(9.5))
                                .foregroundStyle(Palette.muted)
                        }
                        HStack(spacing: 6) {
                            Button(UnbinL10n.t("Save", "保存")) {
                                saveCurrentAnnotation(for: fn)
                                showNotePopover = false
                            }
                            .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                            .tint(Palette.accent)
                            .controlSize(.small)

                            if existingAnnotation != nil {
                                Button(UnbinL10n.t("Reset", "恢复原始"), role: .destructive) {
                                    revertCurrentAnnotation(for: fn)
                                    showNotePopover = false
                                }
                                .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                                .controlSize(.small)
                            }
                            Spacer()
                        }
                    }
                    .padding(12)
                    .frame(width: 280)
                }

                Text("·").foregroundStyle(Palette.tertiary)

                // 2. Copyable Hashes, UUID & Address Details popover
                Button {
                    showHashPopover.toggle()
                } label: {
                    Text(UnbinL10n.t("Hashes & Info", "哈希与详情"))
                        .font(RevoType.caption(10.5))
                        .foregroundStyle(Palette.secondaryText)
                }
                .buttonStyle(.plain)
                .fixedSize()
                .accessibilityLabel(UnbinL10n.t("View function address, SHA-256, and UUID", "查看可复制的函数地址、SHA-256 与 UUID 详情"))
                .popover(isPresented: $showHashPopover, arrowEdge: .bottom) {
                    VStack(alignment: .leading, spacing: 7) {
                        Text(UnbinL10n.t("Function & Image Identifiers", "函数与镜像标识详情"))
                            .font(RevoType.section(12))
                            .foregroundStyle(Palette.ink)
                        copyableDetailRow(UnbinL10n.t("Original Symbol", "原始符号"), fn.name)
                        copyableDetailRow(UnbinL10n.t("Entry Address", "入口地址"), "0x\(fn.entryAddress)")
                        copyableDetailRow(UnbinL10n.t("Relative Offset", "相对偏移"), fn.imageRelativeOffset)
                        copyableDetailRow(UnbinL10n.t("Size", "函数体大小"), "\(fn.bodyBytes) B · \(fn.thunk ? UnbinL10n.t("Thunk", "桩函数") : UnbinL10n.t("Standard", "标准函数"))")
                        copyableDetailRow(UnbinL10n.t("Signature", "Ghidra 签名"), fn.signature)
                        if let sha = project.facts?.sha256, !sha.isEmpty {
                            copyableDetailRow("SHA-256", sha)
                        }
                        if let uuid = project.facts?.imageUUID, !uuid.isEmpty {
                            copyableDetailRow("Image UUID", uuid)
                        }
                    }
                    .padding(12)
                    .frame(width: 380)
                }

                Text("·").foregroundStyle(Palette.tertiary)

                // 3. Dedicated Full Dossier & Semantic Summary sheet
                Button {
                    showDossierSheet = true
                } label: {
                    Text(UnbinL10n.t("Dossier…", "完整档案…"))
                        .font(RevoType.caption(10.5))
                        .foregroundStyle(Palette.secondaryText)
                }
                .buttonStyle(.plain)
                .fixedSize()
                .accessibilityLabel(UnbinL10n.t("Open full function dossier", "打开完整候选与证据档案独立视图"))
            }
            .padding(.leading, 20)
            .padding(.trailing, 14)
        }
        .frame(height: 25)
        .background(Palette.codeBackground)
        .overlay(alignment: .bottom) { Hairline() }
    }

    func copyableDetailRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label)
                .font(RevoType.caption(10.5))
                .foregroundStyle(Palette.muted)
                .frame(width: 72, alignment: .leading)
            Text(value)
                .font(RevoType.mono(10))
                .foregroundStyle(Palette.ink)
                .lineLimit(2)
                .truncationMode(.middle)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button(UnbinL10n.t("Copy", "复制")) {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(value, forType: .string)
            }
            .buttonStyle(.plain)
            .font(RevoType.caption(10))
            .foregroundStyle(Palette.accent)
        }
    }

}
