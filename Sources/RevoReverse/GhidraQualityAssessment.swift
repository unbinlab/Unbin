import Foundation

/// Conservative gates for conclusions derived from reconstructed instructions.
/// These checks do not claim that warning-free pseudocode is correct; they only
/// keep known-corrupt decompilations out of semantic automation.
enum GhidraQualityAssessment {
    private static let fatalDecompilerMarkers = [
        "warning: control flow encountered bad instruction data",
        "warning: bad instruction",
        "halt_baddata(",
        "software_udf(",
        "software_interrupt(",
        "software_bkpt(",
        "warning: instruction at ",
        "could not follow disassembly flow into non-existing memory"
    ]

    static func isSuitableForSemanticInference(_ function: GhidraFunction) -> Bool {
        guard function.decompilationStatus == "decompiled",
              !function.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        return !hasFatalDecompilerWarning(function.pseudocode)
    }

    static func hasFatalDecompilerWarning(_ pseudocode: String) -> Bool {
        let normalized = pseudocode.lowercased()
        return fatalDecompilerMarkers.contains { normalized.contains($0) }
    }

    static func fatalWarningFunctionCount(in analysis: GhidraResult) -> Int {
        analysis.functions.filter { hasFatalDecompilerWarning($0.pseudocode) }.count
    }

    static func encryptedImageBlockReason(_ facts: FileFacts) -> String? {
        guard facts.encrypted == true else { return nil }
        return "Mach-O 检测到 cryptid=1。加密代码区无法由当前静态反编译结果可靠恢复；为避免把密文误当作程序逻辑，本次不会发送函数内容给模型或从其生成分支约束。请使用合法授权的未加密构建重新导入。"
    }
}
