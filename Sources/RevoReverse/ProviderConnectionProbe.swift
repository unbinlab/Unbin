import Foundation

/// Explicit user-triggered smoke test. Never references a real project, IPA,
/// pseudocode, source file or any user-provided evidence.
enum ProviderConnectionProbe {
    static let sampleCode = "int sum(int a, int b) { return a + b; }"
    static let sampleProjectID = "revo-built-in-connection-test"

    static func makeRequest(provider: SemanticProviderConfiguration) -> SemanticAnalysisRequest {
        let fixture = GhidraFunction(
            name: "builtin_add_fixture",
            entryAddress: "0x1000",
            imageRelativeOffset: "0x0",
            signature: "int sum(int a, int b)",
            bodyBytes: Int64(sampleCode.utf8.count),
            thunk: false,
            decompilationStatus: "synthetic-demo-not-real-ghidra",
            calledAddresses: [],
            pseudocode: sampleCode)
        return SemanticAnalysisRequest(
            projectID: sampleProjectID,
            binarySHA256: String(repeating: "0", count: 64),
            imageUUID: nil,
            architecture: "arm64",
            function: fixture,
            targetTerms: ["built-in connection test"],
            supportingEvidence: [],
            provider: provider,
            remoteDataAuthorized: true)
    }

    /// This proves model inference through the same pipeline, not merely an HTTP ping.
    /// The returned evidence is transient and must never be merged into any user project.
    static func run(provider: SemanticProviderConfiguration,
                    session: URLSession? = nil,
                    credentialLookup: SemanticAnalysisSkill.CredentialLookup? = nil) async throws -> SemanticAnalysisResult {
        try await SemanticAnalysisSkill.analyze(makeRequest(provider: provider),
            session: session, credentialLookup: credentialLookup)
    }
}
