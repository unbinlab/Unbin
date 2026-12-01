import Foundation
import CryptoKit

struct DependencyAssessment: Codable, Equatable, Sendable {
    var binarySHA256: String
    var totalCount: Int
    var systemFrameworks: [String]
    var privateFrameworks: [String]
    var systemLibraries: [String]
    var embeddedFrameworks: [String]
    var otherDependencies: [String]
    var privateFrameworkNames: [String]
    var hasPrivateFrameworks: Bool { !privateFrameworks.isEmpty }
    var canonicalDigest: String

    var summary: String {
        "总依赖: \(totalCount) (系统框架: \(systemFrameworks.count), 私有框架: \(privateFrameworks.count), 系统库: \(systemLibraries.count), 内嵌框架: \(embeddedFrameworks.count), 其他: \(otherDependencies.count))"
    }
}

enum DependencyAnalysisSkill {
    static func analyze(from facts: FileFacts) throws -> DependencyAssessment {
        guard facts.format == "Mach-O" || facts.format == "iOS 应用归档" else {
            throw SkillExecutionError.invalidInputForSkill("dependency-analysis")
        }

        var systemFw: [String] = []
        var privateFw: [String] = []
        var systemLib: [String] = []
        var embeddedFw: [String] = []
        var other: [String] = []

        for dep in facts.dependencies {
            let cleaned = dep.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleaned.isEmpty else { continue }
            if cleaned.hasPrefix("/System/Library/PrivateFrameworks/") {
                privateFw.append(cleaned)
            } else if cleaned.hasPrefix("/System/Library/Frameworks/") {
                systemFw.append(cleaned)
            } else if cleaned.hasPrefix("/usr/lib/") {
                systemLib.append(cleaned)
            } else if cleaned.hasPrefix("@rpath/") || cleaned.hasPrefix("@executable_path/") || cleaned.hasPrefix("@loader_path/") {
                embeddedFw.append(cleaned)
            } else {
                other.append(cleaned)
            }
        }

        systemFw.sort()
        privateFw.sort()
        systemLib.sort()
        embeddedFw.sort()
        other.sort()

        let privateNames = privateFw.compactMap { path -> String? in
            guard let name = path.components(separatedBy: "/").last?.components(separatedBy: ".").first else { return nil }
            return name
        }.sorted()

        var digestData = Data(facts.sha256.utf8)
        let sortedAll = (systemFw + privateFw + systemLib + embeddedFw + other).sorted()
        for item in sortedAll {
            digestData.append(Data(item.utf8))
        }
        let digest = SHA256.hash(data: digestData).map { String(format: "%02x", $0) }.joined()

        return DependencyAssessment(
            binarySHA256: facts.sha256,
            totalCount: sortedAll.count,
            systemFrameworks: systemFw,
            privateFrameworks: privateFw,
            systemLibraries: systemLib,
            embeddedFrameworks: embeddedFw,
            otherDependencies: other,
            privateFrameworkNames: privateNames,
            canonicalDigest: digest
        )
    }
}
