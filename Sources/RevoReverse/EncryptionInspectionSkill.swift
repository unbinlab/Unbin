import Foundation
import CryptoKit

struct EncryptionAssessment: Codable, Equatable, Sendable {
    var binarySHA256: String
    var isEncrypted: Bool
    var cryptID: Int
    var platform: String
    var impactAssessment: String
    var warnings: [String]
    var canonicalDigest: String
}

enum EncryptionInspectionSkill {
    static func inspect(from facts: FileFacts) throws -> EncryptionAssessment {
        guard facts.format == "Mach-O" || facts.format == "iOS 应用归档" else {
            throw SkillExecutionError.invalidInputForSkill("encryption-inspection")
        }

        let isEncrypted = facts.encrypted == true
        let cryptID = isEncrypted ? 1 : 0
        let impact: String
        if isEncrypted {
            impact = "二进制包含 FairPlay DRM 加密代码段（cryptid=1）。静态反汇编与 P-code 恢复可能受阻；建议在已解密转储后执行全量语义恢复。"
        } else {
            impact = "二进制未加密（cryptid=0）。代码段（__TEXT）处于完全解密状态，Ghidra 静态分析与动态插桩可直接读取机器指令。"
        }

        let digestInput = "\(facts.sha256)|\(isEncrypted)|\(facts.platform)"
        let digest = SHA256.hash(data: Data(digestInput.utf8)).map { String(format: "%02x", $0) }.joined()

        return EncryptionAssessment(
            binarySHA256: facts.sha256,
            isEncrypted: isEncrypted,
            cryptID: cryptID,
            platform: facts.platform,
            impactAssessment: impact,
            warnings: facts.warnings.filter { $0.contains("cryptid") || $0.contains("加密") },
            canonicalDigest: digest
        )
    }
}
