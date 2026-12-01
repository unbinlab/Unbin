import Foundation

struct WorkspaceFileNode: Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let relativePath: String
    let children: [WorkspaceFileNode]?
    let archiveEntry: String?
    let fileURL: String?
    let byteCount: Int64?

    var isDirectory: Bool { children != nil }
}

struct WorkspaceFileTree: Sendable {
    let roots: [WorkspaceFileNode]
    let isArchive: Bool
    let sourceURL: URL
    let targetBinaryPath: String?
    let fileCount: Int

    func node(at path: String?) -> WorkspaceFileNode? {
        guard let path else { return nil }
        return Self.find(path, in: roots)
    }

    func recoveredSourceNode(preferredRelativePaths: [String] = [
        "RecoveredProject/src/core.c",
        "RecoveredProject/include/recovered.h",
        "RecoveredProject/src/main.c",
        "RecoveredProject/reconstruction.json"
    ]) -> WorkspaceFileNode? {
        for path in preferredRelativePaths {
            if let found = Self.find(path, in: roots), !found.isDirectory {
                return found
            }
        }
        if let recoveredRoot = roots.first(where: { $0.relativePath == "RecoveredProject" }) {
            return Self.allNodes(in: recoveredRoot.children ?? []).first { !$0.isDirectory }
        }
        return nil
    }

    func targetBinary(matching name: String?) -> WorkspaceFileNode? {
        if let targetBinaryPath, let exact = Self.find(targetBinaryPath, in: roots) { return exact }
        guard let name, !name.isEmpty else { return nil }
        let basename = URL(fileURLWithPath: name).lastPathComponent
        return Self.allNodes(in: roots).first {
            !$0.isDirectory && ($0.name == basename || $0.archiveEntry.map { URL(fileURLWithPath: $0).lastPathComponent == basename } == true)
        }
    }

    func filtered(by query: String) -> [WorkspaceFileNode] {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else { return roots }
        return roots.compactMap { Self.filtered($0, matching: term) }
    }

    func visibleNodes(expandedPaths: Set<String>, filter: String) -> [WorkspaceFileNode] {
        var result: [WorkspaceFileNode] = []
        func append(_ nodes: [WorkspaceFileNode]) {
            for node in nodes {
                result.append(node)
                if let children = node.children,
                   expandedPaths.contains(node.relativePath) || !filter.isEmpty {
                    append(children)
                }
            }
        }
        append(filtered(by: filter))
        return result
    }

    static func allNodes(in nodes: [WorkspaceFileNode]) -> [WorkspaceFileNode] {
        nodes.flatMap { [$0] + allNodes(in: $0.children ?? []) }
    }

    private static func find(_ path: String, in nodes: [WorkspaceFileNode]) -> WorkspaceFileNode? {
        for node in nodes {
            if node.relativePath == path { return node }
            if let found = find(path, in: node.children ?? []) { return found }
        }
        return nil
    }

    private static func filtered(_ node: WorkspaceFileNode, matching term: String) -> WorkspaceFileNode? {
        let matches = node.name.localizedCaseInsensitiveContains(term)
            || node.relativePath.localizedCaseInsensitiveContains(term)
        let filteredChildren = node.children?.compactMap { filtered($0, matching: term) }
        guard matches || !(filteredChildren ?? []).isEmpty else { return nil }
        return WorkspaceFileNode(id: node.id, name: node.name, relativePath: node.relativePath,
            children: node.children == nil ? nil : (matches ? node.children : filteredChildren),
            archiveEntry: node.archiveEntry, fileURL: node.fileURL, byteCount: node.byteCount)
    }
}

enum WorkspaceFileTreeError: LocalizedError {
    case archiveListing(String)
    case archiveTooLarge
    case noSafeEntries

    var errorDescription: String? {
        switch self {
        case .archiveListing(let detail): UnbinL10n.t("Cannot list IPA contents: \(detail)", "无法读取 IPA 文件目录：\(detail)")
        case .archiveTooLarge: UnbinL10n.t("IPA file tree exceeds safe limit.", "IPA 目录列表超过安全上限。")
        case .noSafeEntries: UnbinL10n.t("No displayable app entries in IPA.", "IPA 中没有可安全显示的应用路径。")
        }
    }
}

enum WorkspaceFileTreeLoader {
    private static let maximumArchiveListBytes = 16 * 1_024 * 1_024

    static func load(
        sourcePath: String,
        originalName: String,
        projectName: String,
        recoveredProjectDirectory: URL? = nil
    ) throws -> WorkspaceFileTree {
        let baseTree = try loadBaseTree(sourcePath: sourcePath, originalName: originalName, projectName: projectName)
        return attachingRecoveredProject(recoveredProjectDirectory, to: baseTree)
    }

    private static func attachingRecoveredProject(
        _ recoveredProjectDirectory: URL?,
        to baseTree: WorkspaceFileTree
    ) -> WorkspaceFileTree {
        guard let recoveredProjectDirectory else { return baseTree }
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: recoveredProjectDirectory.path, isDirectory: &isDir),
              isDir.boolValue,
              let recoveredTree = try? loadDirectory(sourceURL: recoveredProjectDirectory, rootName: "RecoveredProject"),
              recoveredTree.fileCount > 0 else {
            return baseTree
        }
        return WorkspaceFileTree(
            roots: baseTree.roots + recoveredTree.roots,
            isArchive: baseTree.isArchive,
            sourceURL: baseTree.sourceURL,
            targetBinaryPath: baseTree.targetBinaryPath,
            fileCount: baseTree.fileCount + recoveredTree.fileCount
        )
    }

    private static func loadBaseTree(sourcePath: String, originalName: String, projectName: String) throws -> WorkspaceFileTree {
        let sourceURL = URL(fileURLWithPath: sourcePath)
        guard sourceURL.pathExtension.lowercased() == "ipa" else {
            let attributes = try? FileManager.default.attributesOfItem(atPath: sourcePath)
            let isDirectory = (attributes?[.type] as? FileAttributeType) == .typeDirectory
            if isDirectory {
                return try loadDirectory(sourceURL: sourceURL, rootName: originalName)
            }
            let byteCount = (attributes?[.size] as? NSNumber)?.int64Value
            let node = WorkspaceFileNode(id: sourceURL.path, name: originalName,
                relativePath: originalName, children: nil, archiveEntry: nil,
                fileURL: sourceURL.path, byteCount: byteCount)
            return WorkspaceFileTree(roots: [node], isArchive: false, sourceURL: sourceURL,
                targetBinaryPath: sourceURL.path, fileCount: 1)
        }

        let listing: ProcessResult
        do {
            listing = try ProcessRunner.run("/usr/bin/unzip", ["-Z1", sourcePath], timeout: 45,
                outputLimitPerStream: maximumArchiveListBytes)
        } catch ProcessRunnerError.outputLimitExceeded {
            throw WorkspaceFileTreeError.archiveTooLarge
        } catch {
            throw WorkspaceFileTreeError.archiveListing(error.localizedDescription)
        }
        guard listing.status == 0 else {
            throw WorkspaceFileTreeError.archiveListing(listing.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }

        let safeEntries = listing.stdout
            .split(whereSeparator: \.isNewline)
            .map(String.init)
            .filter(isSafeArchivePath)
        guard !safeEntries.isEmpty else { throw WorkspaceFileTreeError.noSafeEntries }

        let appPrefix = safeEntries.compactMap(appBundlePrefix(from:)).first
        let rootName = appPrefix.map { URL(fileURLWithPath: $0).lastPathComponent }
            ?? (projectName.isEmpty ? originalName : projectName)
        let executablePath = appPrefix.flatMap { prefix in
            executableArchivePath(prefix: prefix, entries: safeEntries, sourcePath: sourcePath)
        }
        let entries = safeEntries.compactMap { path -> (relative: String, archive: String)? in
            guard let appPrefix else { return (path, path) }
            guard path == appPrefix || path.hasPrefix(appPrefix + "/") else { return nil }
            let relative = path == appPrefix ? "" : String(path.dropFirst(appPrefix.count + 1))
            return (relative, path)
        }

        let root = ArchiveTreeBuilder(name: rootName, path: rootName, directory: true)
        for entry in entries where !entry.relative.isEmpty {
            root.insert(relativePath: entry.relative, archivePath: entry.archive)
        }
        let targetPath = executablePath.map { "\(rootName)/\(URL(fileURLWithPath: $0).lastPathComponent)" }
        let rootNode = root.makeNode()
        return WorkspaceFileTree(roots: [rootNode], isArchive: true, sourceURL: sourceURL,
            targetBinaryPath: targetPath, fileCount: WorkspaceFileTree.allNodes(in: [rootNode]).filter { !$0.isDirectory }.count)
    }

    private static func loadDirectory(sourceURL: URL, rootName: String) throws -> WorkspaceFileTree {
        let resolvedRoot = sourceURL.resolvingSymlinksInPath().standardizedFileURL
        let rootPrefix = resolvedRoot.path.hasSuffix("/") ? resolvedRoot.path : resolvedRoot.path + "/"
        let root = ArchiveTreeBuilder(name: rootName, path: rootName, directory: true)
        guard let enumerator = FileManager.default.enumerator(at: resolvedRoot,
            includingPropertiesForKeys: [.isDirectoryKey, .fileSizeKey],
            options: [.skipsHiddenFiles, .skipsPackageDescendants]) else {
            throw WorkspaceFileTreeError.archiveListing(UnbinL10n.t("Cannot enumerate directory.", "无法枚举目录。"))
        }
        for case let item as URL in enumerator {
            let itemPath = item.resolvingSymlinksInPath().standardizedFileURL.path
            guard itemPath.hasPrefix(rootPrefix) else { continue }
            let relative = String(itemPath.dropFirst(rootPrefix.count))
            guard isSafeArchivePath(relative) else { continue }
            let values = try? item.resourceValues(forKeys: [.isDirectoryKey, .fileSizeKey])
            root.insert(relativePath: relative, archivePath: nil,
                isDirectory: values?.isDirectory == true, byteCount: values?.fileSize.map(Int64.init),
                fileURL: itemPath)
        }
        let rootNode = root.makeNode()
        return WorkspaceFileTree(roots: [rootNode], isArchive: false, sourceURL: sourceURL,
            targetBinaryPath: nil, fileCount: WorkspaceFileTree.allNodes(in: [rootNode]).filter { !$0.isDirectory }.count)
    }

    private static func executableArchivePath(prefix: String, entries: [String], sourcePath: String) -> String? {
        let infoPath = "\(prefix)/Info.plist"
        guard entries.contains(infoPath),
              let result = try? ProcessRunner.run("/usr/bin/unzip", ["-p", sourcePath, infoPath],
                timeout: 15, outputLimitPerStream: 1 * 1_024 * 1_024),
              result.status == 0,
              let plist = try? PropertyListSerialization.propertyList(from: result.stdoutData, options: [], format: nil) as? [String: Any],
              let executable = plist["CFBundleExecutable"] as? String,
              !executable.isEmpty, executable.count <= 255,
              executable != ".", executable != "..", !executable.contains("/"), !executable.contains("\\"),
              !executable.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else { return nil }
        let executablePath = "\(prefix)/\(executable)"
        return entries.contains(executablePath) ? executablePath : nil
    }

    private static func appBundlePrefix(from path: String) -> String? {
        let components = path.split(separator: "/")
        guard components.count >= 2, components[0] == "Payload", components[1].hasSuffix(".app") else { return nil }
        return "Payload/\(components[1])"
    }

    private static func isSafeArchivePath(_ path: String) -> Bool {
        guard !path.isEmpty, !path.hasPrefix("/"), !path.contains("\\") else { return false }
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            return path.hasSuffix("/") && parts.dropLast().allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
        }
        return !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
    }
}

private final class ArchiveTreeBuilder {
    private struct ChildKey: Hashable { let name: String }

    let name: String
    let path: String
    var directory: Bool
    var archivePath: String?
    var fileURL: String?
    var byteCount: Int64?
    private var children: [ChildKey: ArchiveTreeBuilder] = [:]

    init(name: String, path: String, directory: Bool, archivePath: String? = nil,
         fileURL: String? = nil, byteCount: Int64? = nil) {
        self.name = name
        self.path = path
        self.directory = directory
        self.archivePath = archivePath
        self.fileURL = fileURL
        self.byteCount = byteCount
    }

    func insert(relativePath: String, archivePath: String?, isDirectory: Bool = false,
                byteCount: Int64? = nil, fileURL: String? = nil) {
        let components = relativePath.split(separator: "/").map(String.init)
        guard !components.isEmpty else { return }
        var current = self
        for (index, component) in components.enumerated() {
            let childPath = "\(current.path)/\(component)"
            let isLeaf = index == components.count - 1
            let child = current.children[ChildKey(name: component)]
                ?? ArchiveTreeBuilder(name: component, path: childPath, directory: !isLeaf)
            if !isLeaf || isDirectory { child.directory = true }
            if isLeaf {
                child.archivePath = archivePath
                child.byteCount = byteCount
                child.fileURL = fileURL
            }
            current.children[ChildKey(name: component)] = child
            current = child
        }
    }

    func makeNode() -> WorkspaceFileNode {
        let sortedChildren = children.values.sorted {
            if $0.directory != $1.directory { return $0.directory }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }.map { $0.makeNode() }
        return WorkspaceFileNode(id: path, name: name, relativePath: path,
            children: directory ? sortedChildren : nil, archiveEntry: archivePath,
            fileURL: fileURL, byteCount: byteCount)
    }
}

enum EditorDocumentKind: String, Sendable {
    case folder
    case source
    case decompilation
    case rawText
    case binary
    case image
    case svg
    case video
    case pending
    case failure
    case unsupported

    var displayName: String {
        switch self {
        case .folder: UnbinL10n.t("Folder", "文件夹")
        case .source: UnbinL10n.t("Original Source", "原始源码")
        case .decompilation: UnbinL10n.t("Decompilation", "反编译伪代码")
        case .rawText: UnbinL10n.t("Raw File", "原始文本")
        case .binary: UnbinL10n.t("Hex Preview", "十六进制预览")
        case .image: UnbinL10n.t("Image Preview", "图片预览")
        case .svg: UnbinL10n.t("SVG Preview", "SVG 预览")
        case .video: UnbinL10n.t("Video Preview", "视频预览")
        case .pending: UnbinL10n.t("Analysis Pending", "等待分析")
        case .failure: UnbinL10n.t("Read Failed", "读取失败")
        case .unsupported: UnbinL10n.t("Unsupported", "不支持预览")
        }
    }
}

struct EditorDocument: Sendable {
    let kind: EditorDocumentKind
    let text: String
    let language: String
    let note: String?
    let byteCount: Int64?
    let previewURL: URL?
    let previewData: Data?
    let ownsPreviewFile: Bool

    init(kind: EditorDocumentKind, text: String, language: String, note: String?, byteCount: Int64?,
         previewURL: URL? = nil, previewData: Data? = nil, ownsPreviewFile: Bool = false) {
        self.kind = kind
        self.text = text
        self.language = language
        self.note = note
        self.byteCount = byteCount
        self.previewURL = previewURL
        self.previewData = previewData
        self.ownsPreviewFile = ownsPreviewFile
    }

    static func message(_ kind: EditorDocumentKind, _ text: String, note: String? = nil) -> EditorDocument {
        EditorDocument(kind: kind, text: text, language: "text", note: note, byteCount: nil)
    }
}

enum WorkspaceFileContentReader {
    private static let maximumPreviewBytes = 4 * 1_024 * 1_024
    private static let maximumImageBytes = 128 * 1_024 * 1_024
    private static let maximumVideoBytes = 128 * 1_024 * 1_024
    private static let imageExtensions: Set<String> = [
        "png", "jpg", "jpeg", "gif", "heic", "heif", "tif", "tiff", "bmp", "webp", "ico"
    ]
    private static let videoExtensions: Set<String> = ["mp4", "m4v"]
    private static let sourceExtensions: Set<String> = [
        "c", "h", "m", "mm", "cc", "cpp", "hpp", "swift", "rs", "go", "py", "js", "ts",
        "java", "kt", "scala", "rb", "sh", "zsh", "html", "css", "sql", "s", "asm"
    ]

    static func read(_ node: WorkspaceFileNode, isArchive: Bool, sourceURL: URL) -> EditorDocument {
        if node.isDirectory {
            return .message(.folder, UnbinL10n.t("Select a file in this folder.", "选择此文件夹中的文件以查看内容。"))
        }
        let extensionName = URL(fileURLWithPath: node.name).pathExtension.lowercased()
        if extensionName == "svg" {
            return readSVG(node, isArchive: isArchive, sourceURL: sourceURL)
        }
        if imageExtensions.contains(extensionName) {
            return readMedia(node, extensionName: extensionName, kind: .image,
                maximumBytes: maximumImageBytes, isArchive: isArchive, sourceURL: sourceURL)
        }
        if videoExtensions.contains(extensionName) {
            return readMedia(node, extensionName: extensionName, kind: .video,
                maximumBytes: maximumVideoBytes, isArchive: isArchive, sourceURL: sourceURL)
        }
        do {
            let data: Data
            let isTruncated: Bool
            if let archiveEntry = node.archiveEntry, isArchive {
                do {
                    let result = try ProcessRunner.run("/usr/bin/unzip", ["-p", sourceURL.path, archiveEntry],
                        timeout: 30, outputLimitPerStream: maximumPreviewBytes)
                    guard result.status == 0 else {
                        return .message(.failure, UnbinL10n.t("Cannot read archive entry.\n\(result.stderr.trimmingCharacters(in: .whitespacesAndNewlines))", "无法读取归档条目。\n\(result.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"))
                    }
                    data = result.stdoutData
                    isTruncated = false
                } catch ProcessRunnerError.outputLimitExceeded {
                    return .message(.unsupported, UnbinL10n.t("File exceeds 4 MiB preview limit.", "此文件超过 4 MiB 预览上限。"))
                }
            } else if let fileURL = node.fileURL {
                let url = URL(fileURLWithPath: fileURL)
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                data = try handle.read(upToCount: maximumPreviewBytes) ?? Data()
                let fullSize = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? data.count
                isTruncated = fullSize > data.count
            } else {
                return .message(.unsupported, UnbinL10n.t("Item has no readable content.", "此项目没有可读取的文件内容。"))
            }

            if extensionName == "plist",
               let propertyList = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
               let xml = try? PropertyListSerialization.data(fromPropertyList: propertyList, format: .xml, options: 0),
               let text = String(data: xml, encoding: .utf8) {
                return EditorDocument(kind: .rawText, text: text, language: "xml",
                    note: UnbinL10n.t("Converted from binary plist.", "由实际 plist 数据转换为 XML 显示。") + (isTruncated ? UnbinL10n.t(" First 4 MiB shown.", " 仅读取文件开头。") : ""), byteCount: Int64(data.count))
            }

            if let text = String(data: data, encoding: .utf8), isReadableText(text) {
                let kind: EditorDocumentKind = sourceExtensions.contains(extensionName) ? .source : .rawText
                return EditorDocument(kind: kind, text: text, language: extensionName,
                    note: isTruncated ? UnbinL10n.t("Showing first 4 MiB.", "显示文件开头的 4 MiB。") : nil, byteCount: Int64(data.count))
            }

            let preview = hexDump(data)
            return EditorDocument(kind: .binary, text: preview, language: "hex",
                note: isTruncated ? UnbinL10n.t("Showing first 4 MiB.", "只显示文件开头的 4 MiB。") : UnbinL10n.t("Hex bytes of file.", "以十六进制显示实际文件字节。"),
                byteCount: Int64(data.count))
        } catch {
            return .message(.failure, UnbinL10n.t("Cannot read file.\n\(error.localizedDescription)", "无法读取此文件。\n\(error.localizedDescription)"))
        }
    }

    private static func readSVG(_ node: WorkspaceFileNode, isArchive: Bool, sourceURL: URL) -> EditorDocument {
        do {
            let data = try readBytes(node, sourceURL: sourceURL, isArchive: isArchive,
                maximumBytes: maximumPreviewBytes)
            guard let text = String(data: data, encoding: .utf8),
                  text.range(of: #"<svg(?:\s|>)"#, options: .regularExpression.union(.caseInsensitive)) != nil else {
                return .message(.unsupported, UnbinL10n.t("Not a readable UTF-8 SVG.", "此文件不是可读取的 UTF-8 SVG。"))
            }
            return EditorDocument(kind: .svg, text: "", language: "svg", note: nil,
                byteCount: Int64(data.count), previewData: data)
        } catch {
            return .message(.unsupported, error.localizedDescription)
        }
    }

    private static func readMedia(_ node: WorkspaceFileNode, extensionName: String, kind: EditorDocumentKind,
                                  maximumBytes: Int, isArchive: Bool, sourceURL: URL) -> EditorDocument {
        do {
            let mediaURL: URL
            let ownsPreviewFile: Bool
            let size: Int64
            if let archiveEntry = node.archiveEntry, isArchive {
                guard isExactArchiveMember(archiveEntry),
                      let archiveSize = archiveEntrySize(archiveEntry, sourceURL: sourceURL) else {
                    return .message(.unsupported, UnbinL10n.t("Cannot safely read archived media.", "无法安全读取此归档媒体文件。"))
                }
                guard archiveSize >= 0, archiveSize <= Int64(maximumBytes) else {
                    return .message(.unsupported, UnbinL10n.t("Media exceeds 128 MiB limit.", "媒体文件超过 128 MiB 预览上限。"))
                }
                let result = try ProcessRunner.run("/usr/bin/unzip", ["-p", sourceURL.path, archiveEntry],
                    timeout: 45, outputLimitPerStream: maximumBytes)
                guard result.status == 0, Int64(result.stdoutData.count) == archiveSize else {
                    return .message(.failure, UnbinL10n.t("Incomplete archived media read.", "无法从 IPA 完整读取此媒体文件。"))
                }
                mediaURL = try writeTemporaryPreview(result.stdoutData, extensionName: extensionName)
                ownsPreviewFile = true
                size = Int64(result.stdoutData.count)
            } else if let filePath = node.fileURL {
                mediaURL = URL(fileURLWithPath: filePath)
                let values = try mediaURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                guard values.isRegularFile == true, let fileSize = values.fileSize, fileSize >= 0 else {
                    return .message(.unsupported, UnbinL10n.t("Not a regular media file.", "此项目不是普通媒体文件。"))
                }
                guard fileSize <= maximumBytes else {
                    return .message(.unsupported, UnbinL10n.t("Media exceeds 128 MiB limit.", "媒体文件超过 128 MiB 预览上限。"))
                }
                ownsPreviewFile = false
                size = Int64(fileSize)
            } else {
                return .message(.unsupported, UnbinL10n.t("No readable media file.", "此项目没有可读取的媒体文件。"))
            }
            return EditorDocument(kind: kind, text: "", language: extensionName, note: nil,
                byteCount: size, previewURL: mediaURL, ownsPreviewFile: ownsPreviewFile)
        } catch ProcessRunnerError.outputLimitExceeded {
            return .message(.unsupported, UnbinL10n.t("Media exceeds 128 MiB limit.", "媒体文件超过 128 MiB 预览上限。"))
        } catch {
            return .message(.failure, UnbinL10n.t("Cannot read media.\n\(error.localizedDescription)", "无法读取媒体文件。\n\(error.localizedDescription)"))
        }
    }

    private static func readBytes(_ node: WorkspaceFileNode, sourceURL: URL, isArchive: Bool,
                                  maximumBytes: Int) throws -> Data {
        if let archiveEntry = node.archiveEntry, isArchive {
            guard isExactArchiveMember(archiveEntry),
                  let size = archiveEntrySize(archiveEntry, sourceURL: sourceURL), size <= maximumBytes else {
                throw WorkspaceMediaReadError.tooLargeOrUnsafe
            }
            let result = try ProcessRunner.run("/usr/bin/unzip", ["-p", sourceURL.path, archiveEntry],
                timeout: 30, outputLimitPerStream: maximumBytes)
            guard result.status == 0, Int64(result.stdoutData.count) == size else {
                throw WorkspaceMediaReadError.incompleteArchiveEntry
            }
            return result.stdoutData
        }
        guard let filePath = node.fileURL else { throw WorkspaceMediaReadError.unavailable }
        let url = URL(fileURLWithPath: filePath)
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile == true else { throw WorkspaceMediaReadError.unavailable }
        guard let size = values.fileSize, size <= maximumBytes else { throw WorkspaceMediaReadError.tooLargeOrUnsafe }
        return try Data(contentsOf: url, options: [.mappedIfSafe])
    }

    private static func archiveEntrySize(_ entry: String, sourceURL: URL) -> Int64? {
        guard isExactArchiveMember(entry),
              let listing = try? ProcessRunner.run("/usr/bin/unzip", ["-l", sourceURL.path, entry],
                timeout: 20, outputLimitPerStream: 1 * 1_024 * 1_024), listing.status == 0 else { return nil }
        let expression = try? NSRegularExpression(
            pattern: #"^\s*(\d+)\s+\d{2}-\d{2}-\d{4}\s+\d{2}:\d{2}\s{2,}(.+?)\s*$"#)
        for line in String(decoding: listing.stdoutData, as: UTF8.self).split(whereSeparator: \.isNewline) {
            let text = String(line)
            let range = NSRange(text.startIndex..<text.endIndex, in: text)
            guard let match = expression?.firstMatch(in: text, range: range), match.numberOfRanges == 3,
                  let sizeRange = Range(match.range(at: 1), in: text),
                  let nameRange = Range(match.range(at: 2), in: text),
                  String(text[nameRange]) == entry else { continue }
            return Int64(text[sizeRange])
        }
        return nil
    }

    private static func isExactArchiveMember(_ path: String) -> Bool {
        !path.isEmpty && !path.hasPrefix("/") && !path.contains("\\")
            && !path.contains(where: { "*?[]".contains($0) })
            && !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
            && path.split(separator: "/", omittingEmptySubsequences: false)
                .allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }

    private static func writeTemporaryPreview(_ data: Data, extensionName: String) throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-media-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700])
        let url = directory.appendingPathComponent("preview.\(extensionName)")
        try data.write(to: url, options: .atomic)
        return url
    }

    private static func isReadableText(_ text: String) -> Bool {
        guard !text.unicodeScalars.contains(where: { $0.value == 0 }) else { return false }
        let controls = text.unicodeScalars.filter {
            CharacterSet.controlCharacters.contains($0) && $0 != "\n" && $0 != "\r" && $0 != "\t" && $0 != "\u{0C}"
        }.count
        return controls <= max(2, text.unicodeScalars.count / 200)
    }

    private static func hexDump(_ data: Data) -> String {
        data.enumerated().reduce(into: [String]()) { lines, item in
            let (offset, byte) = item
            if offset % 16 == 0 {
                lines.append(String(format: "%08X  ", offset))
            }
            guard !lines.isEmpty else { return }
            let byteText = String(format: "%02X ", byte)
            lines[lines.count - 1] += byteText
            if offset % 16 == 15 || offset == data.count - 1 {
                let start = offset - (offset % 16)
                let end = min(offset, data.count - 1)
                let ascii = data[start...end].map { value -> Character in
                    (32...126).contains(value) ? Character(UnicodeScalar(value)) : "."
                }
                lines[lines.count - 1] += String(repeating: "   ", count: 15 - (offset % 16))
                    + " |" + String(ascii) + "|"
            }
        }.joined(separator: "\n")
    }
}

private enum WorkspaceMediaReadError: LocalizedError {
    case unavailable
    case tooLargeOrUnsafe
    case incompleteArchiveEntry

    var errorDescription: String? {
        switch self {
        case .unavailable: UnbinL10n.t("File unreadable.", "此文件无法读取。")
        case .tooLargeOrUnsafe: UnbinL10n.t("File exceeds preview limit or unsafe archive path.", "文件超过预览上限或归档路径不安全。")
        case .incompleteArchiveEntry: UnbinL10n.t("Incomplete archived media read.", "归档中的媒体文件未能完整读取。")
        }
    }
}
