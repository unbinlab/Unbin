import Foundation

struct BinaryArchitectureAssessment: Codable, Equatable {
    var binarySHA256: String
    var format: String
    var platform: String
    var architectures: [String]
    var primaryArchitecture: String?
    var isUniversal: Bool
    var staticAnalysisRoute: String
    var executionAssessment: String
    var isMacOSAppleSiliconCompatible: Bool
}

enum BinaryArchitectureDetectionError: LocalizedError, Equatable {
    case unsupportedFacts

    var errorDescription: String? {
        switch self {
        case .unsupportedFacts: "架构识别需要带有 Mach-O 架构与哈希信息的 Intake 结果。"
        }
    }
}

/// Produces an explicit, hash-bound route assessment from read-only Mach-O/IPA facts.
/// Architecture compatibility never grants execution authorization.
enum BinaryArchitectureDetectionSkill {
    static func assess(_ facts: FileFacts) throws -> BinaryArchitectureAssessment {
        guard facts.format == "Mach-O" || facts.format == "iOS 应用归档",
              !facts.sha256.isEmpty, !facts.architectures.isEmpty else {
            throw BinaryArchitectureDetectionError.unsupportedFacts
        }
        let architectures = Array(Set(facts.architectures)).sorted()
        let primary = architectures.contains("arm64") ? "arm64" : architectures.first
        let isMacOS = facts.format == "Mach-O" && facts.platform == "macOS"
        let appleSiliconCompatible = isMacOS && architectures.contains("arm64")
        let staticRoute: String
        if architectures.contains("arm64") { staticRoute = "Ghidra AARCH64 静态分析" }
        else if architectures.contains("x86_64") { staticRoute = "Ghidra x86-64 静态分析" }
        else { staticRoute = "仅保留 Intake 元数据；当前未配置对应反编译语言" }
        let executionAssessment: String
        if facts.format == "iOS 应用归档" {
            executionAssessment = "iOS 应用归档；不能因包含 arm64 就视作 macOS 可执行目标。未执行应用。"
        } else if isMacOS && appleSiliconCompatible {
            executionAssessment = "Mach-O 架构与 Apple Silicon 匹配；这不授予运行权限，也不证明已有隔离执行环境。"
        } else if isMacOS && architectures.contains("x86_64") {
            executionAssessment = "Intel macOS Mach-O；未检查 Rosetta 状态，也未执行目标。"
        } else {
            executionAssessment = "目标平台或执行环境尚未确认；未执行目标。"
        }
        return BinaryArchitectureAssessment(binarySHA256: facts.sha256, format: facts.format,
            platform: facts.platform, architectures: architectures, primaryArchitecture: primary,
            isUniversal: architectures.count > 1, staticAnalysisRoute: staticRoute,
            executionAssessment: executionAssessment,
            isMacOSAppleSiliconCompatible: appleSiliconCompatible)
    }
}
