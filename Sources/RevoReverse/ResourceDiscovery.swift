import CryptoKit
import Foundation

struct ResourceCategory: Codable, Equatable, Identifiable {
    var id: String { name }
    var name: String
    var count: Int
    var examples: [String]
}

struct ResourceInventory: Codable, Equatable {
    var binarySHA256: String
    var sourceCount: Int
    var indexedCount: Int
    var ignoredUnsafePathCount: Int
    var inventorySHA256: String
    var categories: [ResourceCategory]
}

enum ResourceDiscoveryError: LocalizedError, Equatable {
    case unsupportedInput

    var errorDescription: String? {
        switch self {
        case .unsupportedInput: "Resource Discovery 需要应用归档或 App 包生成的资源清单。"
        }
    }
}

/// Classifies archive member paths already extracted by IPA Intake or macOS App intake. It never opens
/// resource contents and does not repeat archive traversal or execute target code.
enum ResourceDiscoverySkill {
    private static let examplesPerCategory = 5

    static func inspect(_ facts: FileFacts) throws -> ResourceInventory {
        guard facts.format == "iOS 应用归档" || facts.format == "macOS 应用包" || !facts.resources.isEmpty else {
            throw ResourceDiscoveryError.unsupportedInput
        }
        let paths = facts.resources
        let safePaths = paths.filter(isSafeRelativePath)
        let grouped = Dictionary(grouping: safePaths, by: category(for:))
        let categories = grouped.keys.sorted().map { name in
            let members = grouped[name, default: []].sorted()
            return ResourceCategory(name: name, count: members.count,
                                    examples: Array(members.prefix(examplesPerCategory)))
        }
        let canonicalList = paths.sorted().joined(separator: "\n") + (paths.isEmpty ? "" : "\n")
        let digest = SHA256.hash(data: Data(canonicalList.utf8)).map { String(format: "%02x", $0) }.joined()
        return ResourceInventory(binarySHA256: facts.sha256, sourceCount: paths.count,
            indexedCount: safePaths.count, ignoredUnsafePathCount: paths.count - safePaths.count,
            inventorySHA256: digest, categories: categories)
    }

    private static func isSafeRelativePath(_ path: String) -> Bool {
        guard !path.isEmpty, !path.hasPrefix("/"), !path.contains("\\"),
              !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else { return false }
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        return !components.isEmpty && components.allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }

    private static func category(for path: String) -> String {
        let lower = path.lowercased()
        let ext = URL(fileURLWithPath: lower).pathExtension
        if lower.contains(".lproj/") || ext == "strings" || ext == "stringsdict" { return "Localization" }
        return switch ext {
        case "png", "jpg", "jpeg", "heic", "webp", "gif", "tif", "tiff", "pdf": "Images and documents"
        case "mp3", "m4a", "wav", "caf", "aac", "aiff", "ogg": "Audio"
        case "mp4", "mov", "m4v": "Video"
        case "storyboardc", "nib": "Interface"
        case "car": "Asset catalogs"
        case "json", "plist", "xml", "sqlite", "db", "dat": "Structured data"
        case "dylib", "framework": "Native libraries"
        case "ttf", "otf", "woff", "woff2": "Fonts"
        default: "Other"
        }
    }
}
