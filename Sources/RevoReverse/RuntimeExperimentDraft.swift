import Foundation

enum RuntimeArgumentListError: LocalizedError, Equatable {
    case invalidJSON
    case tooManyArguments
    case invalidArgument

    var errorDescription: String? {
        switch self {
        case .invalidJSON: "请输入 JSON 字符串数组，例如 [\"0\"]。"
        case .tooManyArguments: "每组最多允许 32 个命令行参数。"
        case .invalidArgument: "参数不能包含 NUL，且单项 UTF-8 长度不能超过 4 KiB。"
        }
    }
}

enum RuntimeArgumentList {
    /// Parses argv as data. Values are passed directly to Process and are never shell-expanded.
    static func decode(_ json: String) throws -> [String] {
        guard let data = json.data(using: .utf8),
              let values = try? JSONDecoder().decode([String].self, from: data) else {
            throw RuntimeArgumentListError.invalidJSON
        }
        guard values.count <= 32 else { throw RuntimeArgumentListError.tooManyArguments }
        guard values.allSatisfy({ !$0.utf8.contains(0) && $0.utf8.count <= 4_096 }) else {
            throw RuntimeArgumentListError.invalidArgument
        }
        return values
    }
}

struct DifferentialExperimentDraft: Codable, Equatable {
    var projectID: String
    var binarySHA256: String
    var experimentID: String
    var symbol: String
    var baselineArguments: [String]
    var variantArguments: [String]
    var repeatCount: Int
    var pythonPath: String
    var sourceDifferentialEvidenceID: String? = nil
    var sourceProposalID: String? = nil

    func matches(projectID: String, binarySHA256: String, symbol: String,
                 baselineArguments: [String], variantArguments: [String],
                 repeatCount: Int, pythonPath: String,
                 sourceDifferentialEvidenceID: String? = nil,
                 sourceProposalID: String? = nil) -> Bool {
        self.projectID == projectID
            && self.binarySHA256 == binarySHA256
            && self.symbol == symbol
            && self.baselineArguments == baselineArguments
            && self.variantArguments == variantArguments
            && self.repeatCount == repeatCount
            && self.pythonPath == pythonPath
            && self.sourceDifferentialEvidenceID == sourceDifferentialEvidenceID
            && self.sourceProposalID == sourceProposalID
    }
}
