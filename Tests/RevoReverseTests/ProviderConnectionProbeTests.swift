import Foundation
import XCTest
@testable import RevoReverse

private final class ProbeFixtureProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var capturedRequestBody: Data?

    static func clear() {
        lock.lock()
        defer { lock.unlock() }
        capturedRequestBody = nil
    }

    static func body() -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return capturedRequestBody
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        var captured = request.httpBody
        if captured == nil, let stream = request.httpBodyStream {
            stream.open()
            var collected = Data()
            var buffer = [UInt8](repeating: 0, count: 8_192)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                collected.append(contentsOf: buffer.prefix(count))
                if collected.count > 64_000 { break }
            }
            stream.close()
            captured = collected
        }
        Self.lock.lock()
        Self.capturedRequestBody = captured
        Self.lock.unlock()
        let fixture = """
        {"model":"fixture-local","choices":[{"message":{"content":
        "{\\"suggestedName\\":\\"sum\\",\\"purpose\\":\\"Adds two integers\\",\\"rationale\\":\\"Returns a + b\\",\\"uncertainty\\":0.1,\\"openQuestions\\":[]}"}}]}
        """
        let response = HTTPURLResponse(url: request.url!, statusCode: 200,
                                       httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(fixture.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class ProviderConnectionProbeTests: XCTestCase {
    func testTestConnectionUsesOnlySyntheticData() throws {
        let provider = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:1234/v1/chat/completions")!,
            model: "local-fixture", credentialAccount: "none", timeoutSeconds: 15)
        let request = ProviderConnectionProbe.makeRequest(provider: provider)
        XCTAssertEqual(request.projectID, ProviderConnectionProbe.sampleProjectID)
        XCTAssertEqual(request.function.pseudocode, ProviderConnectionProbe.sampleCode)
        XCTAssertEqual(request.binarySHA256, String(repeating: "0", count: 64))
        XCTAssertTrue(request.supportingEvidence.isEmpty)
        XCTAssertTrue(request.targetTerms.contains("built-in connection test"))
        XCTAssertNil(request.imageUUID)
        XCTAssertTrue(request.remoteDataAuthorized)
    }

    func testTestButtonExecutesRealInferencePipelineWithIsolatedFixture() async throws {
        ProbeFixtureProtocol.clear()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ProbeFixtureProtocol.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let provider = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:1234/v1/chat/completions")!,
            model: "local-fixture", credentialAccount: "none", timeoutSeconds: 15)
        let result = try await ProviderConnectionProbe.run(provider: provider, session: session)
        XCTAssertEqual(result.evidence.kind, .inferred)
        XCTAssertEqual(result.providerClass, "local")
        XCTAssertEqual(result.returnedModel, "fixture-local")
        XCTAssertEqual(result.evidence.provenance?.projectID,
                       ProviderConnectionProbe.sampleProjectID)
        XCTAssertEqual(result.evidence.provenance?.binarySHA256, String(repeating: "0", count: 64))
        let body = try XCTUnwrap(ProbeFixtureProtocol.body())
        let text = String(decoding: body, as: UTF8.self)
        XCTAssertTrue(text.contains("builtin_add_fixture"))
        XCTAssertTrue(text.contains(ProviderConnectionProbe.sampleCode))
        XCTAssertFalse(text.contains("/Users/88vip/"))
        XCTAssertFalse(text.contains("Ropes"))
        XCTAssertFalse(text.contains("com.hipsterwhale"))
    }

    func testQuickConnectCLIPresetsNeedNoAPIKeysOrManualEndpoint() throws {
        for id in ["codex-cli", "gemini-cli", "antigravity-cli"] {
            let preset = try XCTUnwrap(AIProviderPreset.byID(id))
            let profile = AIProviderProfile.new(preset: preset)
            XCTAssertEqual(profile.model, "default")
            XCTAssertTrue(profile.endpoint.hasPrefix("revo-cli://"))
            XCTAssertEqual(profile.timeoutSeconds, 180)
            XCTAssertNoThrow(try SemanticAnalysisSkill.validateProvider(
                SemanticProviderConfiguration(endpoint: URL(string: profile.endpoint)!,
                    model: profile.model, credentialAccount: profile.credentialAccount,
                    timeoutSeconds: profile.timeoutSeconds, transport: profile.transport)))
        }
    }

    func testOnlySavedLMStudioProfileEnablesItsStructuredOutputDialect() throws {
        let suite = "unbin.provider-profile-format.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        var lmStudio = AIProviderProfile.new(preset: try XCTUnwrap(AIProviderPreset.byID("lmstudio")))
        lmStudio.model = "owned-test-model"
        try AIProviderProfileStore.save([lmStudio], defaults: defaults)
        AIProviderProfileStore.activate(lmStudio, defaults: defaults)
        XCTAssertEqual(SemanticProviderPreferences.configuration(defaults: defaults)?.responseFormat,
            .lmStudioJSONSchema)

        var ollama = AIProviderProfile.new(preset: try XCTUnwrap(AIProviderPreset.byID("ollama")))
        ollama.model = "owned-test-model"
        try AIProviderProfileStore.save([ollama], defaults: defaults)
        AIProviderProfileStore.activate(ollama, defaults: defaults)
        XCTAssertNil(SemanticProviderPreferences.configuration(defaults: defaults)?.responseFormat,
            "A different loopback server must not inherit LM Studio's request dialect.")
    }
}
