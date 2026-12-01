import SwiftUI

struct WorkbenchInvestigationPanel: View {
    let projectID: String
    let analysis: GhidraResult
    var facts: FileFacts? = nil
    @Binding var selectedFunctionID: String?

    @State private var stringQuery: String = ""
    @State private var annotationsByAddress: [String: WorkbenchAnnotation] = [:]
    @State private var proposalsByAddress: [String: [WorkbenchReviewProposal]] = [:]
    @State private var draftCustomName: String = ""
    @State private var draftNote: String = ""
    @State private var statusMessage: String?

    private var selectedFunction: GhidraFunction? {
        guard let selectedFunctionID else { return nil }
        return analysis.functions.first { $0.entryAddress == selectedFunctionID }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let fn = selectedFunction {
                let graph = WorkbenchQueryService.queryCallGraph(
                    in: analysis,
                    entryAddress: fn.entryAddress,
                    direction: .both,
                    depth: 2,
                    limit: 40,
                    annotations: annotationsByAddress
                )
                let hop1Nodes = graph.nodes.filter { $0.hop == 1 }
                let hop2Nodes = graph.nodes.filter { $0.hop == 2 }
                if !hop1Nodes.isEmpty || !hop2Nodes.isEmpty {
                    Text(UnbinL10n.t("Call Graph (\(hop1Nodes.count) · \(hop2Nodes.count))", "两跳调用图（1跳 \(hop1Nodes.count) · 2跳 \(hop2Nodes.count)）"))
                        .font(RevoType.caption(10).weight(.semibold))
                        .foregroundStyle(Palette.secondaryText)
                    ForEach(hop1Nodes.prefix(8)) { node in
                        Button { selectedFunctionID = node.entryAddress } label: {
                            Label(UnbinL10n.t("Hop 1 · \(node.displayName)", "1跳 · \(node.displayName)"), systemImage: "arrow.triangle.branch")
                                .lineLimit(1)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(UnbinL10n.t("Jump to hop-1 function \(node.displayName)", "跳转到1跳函数 \(node.displayName)"))
                    }
                    ForEach(hop2Nodes.prefix(8)) { node in
                        Button { selectedFunctionID = node.entryAddress } label: {
                            Label(UnbinL10n.t("Hop 2 · \(node.displayName)", "2跳 · \(node.displayName)"), systemImage: "point.topleft.down.curvedto.point.bottomright.up")
                                .lineLimit(1)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(UnbinL10n.t("Jump to hop-2 function \(node.displayName)", "跳转到2跳函数 \(node.displayName)"))
                    }
                }

                Divider()
                Text(UnbinL10n.t("Notes", "研究标注"))
                    .font(RevoType.caption(10).weight(.semibold))
                    .foregroundStyle(Palette.secondaryText)
                TextField(UnbinL10n.t("Custom name", "自定义名称"), text: $draftCustomName)
                    .textFieldStyle(.roundedBorder)
                    .font(RevoType.body(11))
                    .accessibilityLabel(UnbinL10n.t("Custom function name", "自定义函数名"))
                TextField(UnbinL10n.t("Note", "备注"), text: $draftNote)
                    .textFieldStyle(.roundedBorder)
                    .font(RevoType.body(11))
                    .accessibilityLabel(UnbinL10n.t("Function research note", "函数研究备注"))
                HStack(spacing: 6) {
                    Button(UnbinL10n.t("Save", "保存")) { saveCurrentAnnotation(for: fn) }
                        .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                        .controlSize(.small)
                    if annotationsByAddress[fn.entryAddress] != nil {
                        Button(UnbinL10n.t("Reset", "恢复")) { revertCurrentAnnotation(for: fn) }
                            .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                            .controlSize(.small)
                    }
                }
                if let statusMessage {
                    Text(statusMessage)
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.secondaryText)
                }
            }

            Divider()
            Text(UnbinL10n.t("Strings", "字符串"))
                .font(RevoType.caption(10).weight(.semibold))
                .foregroundStyle(Palette.secondaryText)
            TextField(UnbinL10n.t("Search strings", "搜索字符串"), text: $stringQuery)
                .textFieldStyle(.roundedBorder)
                .font(RevoType.body(11))
                .accessibilityLabel(UnbinL10n.t("Search exported strings", "搜索导出字符串"))
            let stringPage = WorkbenchQueryService.searchStrings(
                in: analysis,
                query: stringQuery,
                offset: 0,
                limit: 12,
                annotations: annotationsByAddress
            )
            if let err = stringPage.error {
                Text(err == "UNSUPPORTED_IN_SCHEMA_V1" ? UnbinL10n.t("Re-analyze for strings.", "需重新分析以生成字符串表。") : err)
                    .font(RevoType.caption(10))
                    .foregroundStyle(Palette.secondaryText)
            } else if stringPage.items.isEmpty {
                Text(UnbinL10n.t("No matches", "无匹配"))
                    .font(RevoType.caption(10))
                    .foregroundStyle(Palette.secondaryText)
            } else {
                ForEach(stringPage.items) { item in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.value)
                            .font(RevoType.mono(10))
                            .lineLimit(1)
                        if let firstRef = item.referencingFunctions.first {
                            Button {
                                selectedFunctionID = firstRef
                            } label: {
                                Text(UnbinL10n.t("Ref: \(item.referencingFunctionNames.first ?? firstRef) (\(item.referencingFunctions.count))", "引用：\(item.referencingFunctionNames.first ?? firstRef) (\(item.referencingFunctions.count))"))
                                    .font(RevoType.caption(10))
                                    .foregroundStyle(Palette.accent)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(UnbinL10n.t("Jump to referencing function \(item.referencingFunctionNames.first ?? firstRef)", "跳转到引用字符串的函数 \(item.referencingFunctionNames.first ?? firstRef)"))
                        }
                    }
                }
            }

            if let facts {
                Divider()
                let report = WorkbenchQueryService.correlateMachOEvidence(
                    facts: facts,
                    analysis: analysis,
                    annotations: annotationsByAddress
                )
                Text(UnbinL10n.t("Metadata Links", "元数据关联"))
                    .font(RevoType.caption(10).weight(.semibold))
                    .foregroundStyle(Palette.secondaryText)
                Text(UnbinL10n.t(
                    "LoadCmd \(report.loadCommands.count) · ObjC \(report.objectiveCClasses.count)/\(report.objectiveCCategories.count)/\(report.objectiveCProtocols.count) · Swift \(report.swiftTypes.count) · Ent \(report.entitlements.count)",
                    "LoadCmd \(report.loadCommands.count) · ObjC \(report.objectiveCClasses.count)/\(report.objectiveCCategories.count)/\(report.objectiveCProtocols.count) · Swift \(report.swiftTypes.count) · 权限 \(report.entitlements.count)"
                ))
                    .font(RevoType.caption(10))
                    .foregroundStyle(Palette.secondaryText)
                if report.links.isEmpty {
                    Text(UnbinL10n.t("No links", "暂无关联"))
                        .font(RevoType.caption(10))
                        .foregroundStyle(Palette.secondaryText)
                } else {
                    ForEach(report.links.prefix(10)) { link in
                        Button {
                            selectedFunctionID = link.matchedFunctionAddress
                        } label: {
                            HStack(spacing: 4) {
                                Text("[\(link.kind)]")
                                    .font(RevoType.mono(9))
                                    .foregroundStyle(Palette.secondaryText)
                                Text("\(link.label) -> \(link.matchedFunctionName)")
                                    .lineLimit(1)
                                    .foregroundStyle(Palette.accent)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(UnbinL10n.t("Jump to linked function \(link.matchedFunctionName)", "跳转到关联函数 \(link.matchedFunctionName)"))
                    }
                }
            }

            Divider()

            aiAssistantStatusSection

            if let fn = selectedFunction {
                Divider()
                reviewProposalsSection(for: fn)
            }
        }
        .font(RevoType.body(11))
        .padding(.top, 4)
        .onAppear { reloadAnnotations() }
        .onChange(of: selectedFunctionID) { _, _ in syncDrafts() }
    }

    @ViewBuilder
    private func reviewProposalsSection(for fn: GhidraFunction) -> some View {
        let items = proposalsByAddress[fn.entryAddress] ?? []
        VStack(alignment: .leading, spacing: 6) {
            Text(UnbinL10n.t("AI Proposals", "AI 建议"))
                .font(RevoType.caption(10).weight(.semibold))
                .foregroundStyle(Palette.secondaryText)
            if items.isEmpty {
                Text(UnbinL10n.t("No proposals", "暂无待审阅建议"))
                    .font(RevoType.caption(10))
                    .foregroundStyle(Palette.secondaryText)
            } else {
                ForEach(items.prefix(5)) { proposal in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Text("\(proposal.kind.displayLabel) · \(proposal.status.displayLabel)")
                                .font(RevoType.caption(10).weight(.semibold))
                            Text(proposal.evidenceLevel.rawValue)
                                .font(RevoType.caption(9))
                                .foregroundStyle(Palette.secondaryText)
                        }
                        if !proposal.rationale.isEmpty {
                            Text(proposal.rationale)
                                .font(RevoType.caption(10))
                                .foregroundStyle(Palette.secondaryText)
                                .lineLimit(2)
                        }
                        ForEach(proposal.diffLines.filter { $0.kind != .unchanged }.prefix(4)) { line in
                            Text("\(line.prefix) \(line.text)")
                                .font(RevoType.mono(10))
                                .foregroundStyle(line.kind == .added ? Palette.accent : Palette.secondaryText)
                                .lineLimit(1)
                        }
                        HStack(spacing: 6) {
                            if proposal.status == .pendingReview || proposal.status == .reverted {
                                Button(UnbinL10n.t("Accept", "接受")) { acceptProposal(proposal) }
                                    .buttonStyle(UnbinPillButtonStyle(.primary, compact: true))
                                    .controlSize(.mini)
                            }
                            if proposal.status == .pendingReview {
                                Button(UnbinL10n.t("Reject", "拒绝")) { rejectProposal(proposal) }
                                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                                    .controlSize(.mini)
                            }
                            if proposal.status == .accepted {
                                Button(UnbinL10n.t("Undo", "撤销")) { undoProposal(proposal) }
                                    .buttonStyle(UnbinPillButtonStyle(.secondary, compact: true))
                                    .controlSize(.mini)
                            }
                        }
                    }
                    .padding(6)
                    .background(Color.secondary.opacity(0.08))
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                }
            }
        }
    }

    @ViewBuilder
    private var aiAssistantStatusSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(UnbinL10n.t("AI Assistant", "AI 助手"))
                .font(RevoType.body(10))
                .foregroundStyle(.secondary)
            if let provider = SemanticProviderPreferences.configuration() {
                let remoteRequired = WorkbenchAIAssistant.requiresRemoteAuthorization(provider: provider)
                Text(UnbinL10n.t("\(provider.model) · \(remoteRequired ? "Remote" : "Local") (Inferred)", "模型：\(provider.model) · \(remoteRequired ? "远端授权" : "本机")（Inferred）"))
                    .font(RevoType.body(10))
                    .foregroundStyle(.secondary)
            } else {
                Text(UnbinL10n.t("Offline (no AI configured)", "离线模式（未配置 AI）"))
                    .font(RevoType.body(10))
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func reloadAnnotations() {
        let list = (try? ProjectStore.shared.annotations(forProjectID: projectID)) ?? []
        annotationsByAddress = Dictionary(list.map { ($0.targetAddress, $0) }, uniquingKeysWith: { first, _ in first })
        let proposals = (try? ProjectStore.shared.proposals(forProjectID: projectID)) ?? []
        proposalsByAddress = Dictionary(grouping: proposals, by: \.targetAddress)
        syncDrafts()
    }

    private func acceptProposal(_ proposal: WorkbenchReviewProposal) {
        do {
            _ = try WorkbenchReviewService.accept(proposalID: proposal.id, projectID: projectID, ghidraResult: analysis)
            reloadAnnotations()
            statusMessage = UnbinL10n.t("Proposal accepted", "已接受建议")
        } catch {
            statusMessage = UnbinL10n.t("Accept failed: \(error.localizedDescription)", "接受失败：\(error.localizedDescription)")
        }
    }

    private func rejectProposal(_ proposal: WorkbenchReviewProposal) {
        do {
            _ = try WorkbenchReviewService.reject(proposalID: proposal.id, projectID: projectID)
            reloadAnnotations()
            statusMessage = UnbinL10n.t("Proposal rejected", "已拒绝建议")
        } catch {
            statusMessage = UnbinL10n.t("Reject failed: \(error.localizedDescription)", "拒绝失败：\(error.localizedDescription)")
        }
    }

    private func undoProposal(_ proposal: WorkbenchReviewProposal) {
        do {
            _ = try WorkbenchReviewService.undo(proposalID: proposal.id, projectID: projectID, ghidraResult: analysis)
            reloadAnnotations()
            statusMessage = UnbinL10n.t("Proposal reverted", "已撤销建议")
        } catch {
            statusMessage = UnbinL10n.t("Undo failed: \(error.localizedDescription)", "撤销失败：\(error.localizedDescription)")
        }
    }

    private func syncDrafts() {
        statusMessage = nil
        guard let fn = selectedFunction else {
            draftCustomName = ""
            draftNote = ""
            return
        }
        let existing = annotationsByAddress[fn.entryAddress]
        draftCustomName = existing?.customName ?? ""
        draftNote = existing?.note ?? ""
    }

    private func saveCurrentAnnotation(for fn: GhidraFunction) {
        let annotation = WorkbenchAnnotation(
            projectID: projectID,
            targetAddress: fn.entryAddress,
            originalName: fn.name,
            customName: draftCustomName,
            note: draftNote
        )
        do {
            try ProjectStore.shared.saveAnnotation(annotation)
            annotationsByAddress[fn.entryAddress] = annotation
            statusMessage = UnbinL10n.t("Saved to SQLite", "已保存至 SQLite")
        } catch {
            statusMessage = UnbinL10n.t("Save failed: \(error.localizedDescription)", "保存失败：\(error.localizedDescription)")
        }
    }

    private func revertCurrentAnnotation(for fn: GhidraFunction) {
        do {
            try ProjectStore.shared.deleteAnnotation(projectID: projectID, targetAddress: fn.entryAddress)
            annotationsByAddress.removeValue(forKey: fn.entryAddress)
            draftCustomName = ""
            draftNote = ""
            statusMessage = UnbinL10n.t("Restored original name", "已恢复原始名称")
        } catch {
            statusMessage = UnbinL10n.t("Restore failed: \(error.localizedDescription)", "恢复失败：\(error.localizedDescription)")
        }
    }
}
