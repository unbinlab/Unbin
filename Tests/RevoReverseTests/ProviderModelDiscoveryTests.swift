import XCTest
@testable import RevoReverse

private final class ModelCatalogProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var captured: URLRequest?
    nonisolated(unsafe) private static var payload = Data()
    nonisolated(unsafe) private static var status = 200

    static func configure(_ object: [String: Any], status: Int = 200) throws {
        let data = try JSONSerialization.data(withJSONObject: object)
        lock.lock()
        defer { lock.unlock() }
        captured = nil
        payload = data
        self.status = status
    }
    static func observed() -> URLRequest? {
        lock.lock()
        defer { lock.unlock() }
        return captured
    }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.lock()
        Self.captured = request
        let bytes = Self.payload
        let status = Self.status
        Self.lock.unlock()
        let response = HTTPURLResponse(url: request.url!, statusCode: status,
            httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: bytes)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class ProviderModelDiscoveryTests: XCTestCase {
    private func provider(_ transport: SemanticTransport, _ endpoint: String,
                          model: String = "test-model") -> SemanticProviderConfiguration {
        SemanticProviderConfiguration(endpoint: URL(string: endpoint)!,
            model: model, credentialAccount: "test-model-directory",
            timeoutSeconds: 15, transport: transport)
    }
    private func mockSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ModelCatalogProtocol.self]
        return URLSession(configuration: config)
    }

    func testCatalogURLUsesSameProviderOriginAndExpectedEndpoint() throws {
        let samples: [(SemanticTransport, String, String)] = [
            (.openAIChat, "https://openrouter.ai/api/v1/chat/completions",
             "https://openrouter.ai/api/v1/models"),
            (.openAIResponses, "https://api.openai.com/v1/responses",
             "https://api.openai.com/v1/models"),
            (.anthropicMessages, "https://api.anthropic.com/v1/messages",
             "https://api.anthropic.com/v1/models"),
            (.geminiGenerateContent,
             "https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent",
             "https://generativelanguage.googleapis.com/v1beta/models")
        ]
        for (kind, endpoint, expected) in samples {
            let selectedModel = kind == .geminiGenerateContent ? "gemini-test" : "test-model"
            let catalog = try ProviderModelDiscovery.catalogURL(for:
                provider(kind, endpoint, model: selectedModel))
            XCTAssertEqual(catalog.absoluteString, expected)
        }
    }

    func testModelListDeduplicatesAndNormalizesGeminiNames() throws {
        let gemini = try JSONSerialization.data(withJSONObject: [
            "models": [
                ["name": "models/gemini-test"],
                ["name": "models/gemini-test"],
                ["name": "models/gemini-second"]
            ]
        ])
        XCTAssertEqual(try ProviderModelDiscovery.parse(gemini, transport: .geminiGenerateContent),
                       ["gemini-second", "gemini-test"])
        let openAI = try JSONSerialization.data(withJSONObject: [
            "data": [["id": "gpt-test"], ["id": "gpt-next"]]
        ])
        XCTAssertEqual(try ProviderModelDiscovery.parse(openAI, transport: .openAIResponses),
                       ["gpt-next", "gpt-test"])
    }

    func testModelDirectoryOnlySendsKeyToSelectedProviderWithoutCode() async throws {
        try ModelCatalogProtocol.configure(["data": [["id": "claude-test"]]])
        let session = mockSession()
        let connection = provider(.anthropicMessages, "https://api.anthropic.com/v1/messages")
        let models = try await ProviderModelDiscovery.discover(connection, session: session,
            credentialLookup: { _ in "fixture-key" })
        XCTAssertEqual(models, ["claude-test"])
        let request = try XCTUnwrap(ModelCatalogProtocol.observed())
        XCTAssertEqual(request.url?.absoluteString, "https://api.anthropic.com/v1/models")
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertNil(request.httpBody)
        XCTAssertEqual(request.value(forHTTPHeaderField: "x-api-key"), "fixture-key")
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
        session.invalidateAndCancel()
    }

    func testMissingCredentialStopsBeforeAnyRequest() async throws {
        try ModelCatalogProtocol.configure(["data": [["id": "never-called"]]])
        let session = mockSession()
        do {
            _ = try await ProviderModelDiscovery.discover(
                provider(.openAIResponses, "https://api.openai.com/v1/responses"),
                session: session, credentialLookup: { _ in nil })
            XCTFail("Cloud model catalog should never query without a saved key")
        } catch let error as ProviderModelDiscovery.DiscoveryError {
            guard case .missingKey = error else {
                return XCTFail("Expected missing key, got \(error)")
            }
        }
        XCTAssertNil(ModelCatalogProtocol.observed())
        session.invalidateAndCancel()
    }
}
