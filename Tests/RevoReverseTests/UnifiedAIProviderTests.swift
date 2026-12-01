import XCTest
@testable import RevoReverse

final class UnifiedAIProviderTests: XCTestCase {

    func testCapabilitiesCatalogCoversLocalRemoteAndCLI() {
        let catalog = AIProviderRegistry.shared.allCapabilitiesCatalog()
        XCTAssertGreaterThanOrEqual(catalog.count, 7)

        let local = catalog.first { $0.deploymentScope == .localLoopback }
        XCTAssertNotNil(local)
        XCTAssertEqual(local?.requiresRemoteAuthorization, false)
        XCTAssertEqual(local?.requiresAPIKey, false)
        XCTAssertEqual(local?.supportsStructuredJSONSchema, true)

        let anthropic = catalog.first { $0.transport == .anthropicMessages }
        XCTAssertEqual(anthropic?.requiresRemoteAuthorization, true)
        XCTAssertEqual(anthropic?.requiresAPIKey, true)

        let gemini = catalog.first { $0.transport == .geminiGenerateContent }
        XCTAssertEqual(gemini?.requiresRemoteAuthorization, true)

        let agy = catalog.first { $0.transport == .antigravityCLI }
        XCTAssertEqual(agy?.deploymentScope, .localCLI)
        XCTAssertEqual(agy?.requiresRemoteAuthorization, true)
        XCTAssertEqual(agy?.requiresAPIKey, false)
    }

    func testRemoteAuthorizationAndHTTPSSecurityFailClosedBeforeNetwork() async throws {
        actor CallCounter {
            var count = 0
            func increment() { count += 1 }
        }
        let counter = CallCounter()
        let provider = OpenAICompatibleAIProvider { _ in
            await counter.increment()
            throw AIProviderError.providerUnavailable("should not be called")
        }

        let remoteConfig = SemanticProviderConfiguration(
            endpoint: URL(string: "https://api.openai.com/v1/chat/completions")!,
            model: "gpt-4o",
            credentialAccount: "revo.test.openai",
            timeoutSeconds: 30,
            transport: .openAIChat
        )
        let req = AIUnifiedRequest(
            configuration: remoteConfig,
            systemPrompt: "sys",
            userPrompt: "user"
        )

        // 1. Missing remoteDataAuthorized fails closed
        do {
            _ = try await provider.complete(req, authPolicy: AIProviderAuthPolicy(remoteDataAuthorized: false))
            XCTFail("Expected remoteAuthorizationRequired")
        } catch let err as AIProviderError {
            XCTAssertEqual(err.errorCode, "remote_authorization_required")
            XCTAssertFalse(err.isRetryable)
        }
        let callsAfter1 = await counter.count
        XCTAssertEqual(callsAfter1, 0)

        // 2. Insecure remote HTTP fails closed
        let insecureConfig = SemanticProviderConfiguration(
            endpoint: URL(string: "http://example.com/v1/chat/completions")!,
            model: "gpt-4o",
            credentialAccount: "revo.test.openai",
            timeoutSeconds: 30,
            transport: .openAIChat
        )
        do {
            _ = try await provider.complete(
                AIUnifiedRequest(configuration: insecureConfig, systemPrompt: "sys", userPrompt: "user"),
                authPolicy: AIProviderAuthPolicy(remoteDataAuthorized: true, credentialLookup: { _ in "sk-test1234567890" })
            )
            XCTFail("Expected insecureRemoteEndpoint")
        } catch let err as AIProviderError {
            XCTAssertEqual(err.errorCode, "insecure_remote_endpoint")
        }
        let callsAfter2 = await counter.count
        XCTAssertEqual(callsAfter2, 0)

        // 3. Missing Keychain secret fails closed
        do {
            _ = try await provider.complete(
                req,
                authPolicy: AIProviderAuthPolicy(remoteDataAuthorized: true, credentialLookup: { _ in nil })
            )
            XCTFail("Expected missingCredential")
        } catch let err as AIProviderError {
            XCTAssertEqual(err.errorCode, "missing_credential")
        }
        let callsAfter3 = await counter.count
        XCTAssertEqual(callsAfter3, 0)
    }

    func testSecretRedactorStripsTokensAndKnownSecrets() {
        let leaked = "Upstream error with Bearer eyJhbGciOiJIUzI1NiJ9.abcdef and sk-live-1234567890abcdef and mySecretValue99"
        let redacted = AIProviderSecretRedactor.redact(leaked, knownSecrets: ["mySecretValue99"])
        XCTAssertFalse(redacted.contains("eyJhbGciOiJIUzI1NiJ9"))
        XCTAssertFalse(redacted.contains("sk-live-1234567890abcdef"))
        XCTAssertFalse(redacted.contains("mySecretValue99"))
        XCTAssertTrue(redacted.contains("[REDACTED_SECRET]"))
    }

    func testLocalLoopbackStructuredOutputAndErrorSemantics() async throws {
        let localConfig = SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:11434/v1/chat/completions")!,
            model: "qwen2.5-coder:7b",
            credentialAccount: "local",
            timeoutSeconds: 30,
            transport: .openAIChat
        )

        // Valid structured JSON inside markdown fence
        let okProvider = OpenAICompatibleAIProvider { request in
            XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
            let body = """
            {"model":"qwen2.5-coder:7b","choices":[{"message":{"content":"```json\\n{\\"action\\":\\"final_answer\\",\\"summary\\":\\"ok\\"}\\n```"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}
            """
            let resp = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (Data(body.utf8), resp)
        }
        let response = try await okProvider.complete(
            AIUnifiedRequest(
                configuration: localConfig,
                systemPrompt: "sys",
                userPrompt: "hello",
                requiredJSONKeys: ["action", "summary"]
            ),
            authPolicy: AIProviderAuthPolicy(remoteDataAuthorized: false)
        )
        XCTAssertEqual(response.deploymentScope, .localLoopback)
        XCTAssertEqual(response.provenance, .realLocalLoopback)
        XCTAssertEqual(response.reportedUsage?.totalTokens, 15)
        XCTAssertNotNil(response.validatedJSONText)

        // 429 Rate Limited -> retryable
        let rateLimitedProvider = OpenAICompatibleAIProvider { request in
            let resp = HTTPURLResponse(
                url: request.url!,
                statusCode: 429,
                httpVersion: nil,
                headerFields: ["Retry-After": "12"]
            )!
            return (Data("rate limit exceeded".utf8), resp)
        }
        do {
            _ = try await rateLimitedProvider.complete(
                AIUnifiedRequest(configuration: localConfig, systemPrompt: "sys", userPrompt: "hello"),
                authPolicy: AIProviderAuthPolicy(remoteDataAuthorized: false)
            )
            XCTFail("Expected rateLimited")
        } catch let err as AIProviderError {
            XCTAssertEqual(err, .rateLimited(retryAfterSeconds: 12))
            XCTAssertTrue(err.isRetryable)
        }
    }

    func testAnthropicGeminiAndUnifiedWorkbenchDriverCompatibility() async throws {
        // Anthropic adapter
        let anthropicProvider = AnthropicMessagesAIProvider { request in
            XCTAssertEqual(request.value(forHTTPHeaderField: "x-api-key"), "sk-ant-test-secret-0001")
            XCTAssertEqual(request.value(forHTTPHeaderField: "anthropic-version"), "2023-06-01")
            let body = """
            {"model":"claude-sonnet-4","content":[{"type":"text","text":"{\\"action\\":\\"final_answer\\",\\"summary\\":\\"Verified via Anthropic\\",\\"insufficientEvidence\\":true,\\"claims\\":[],\\"suggestedNextSteps\\":[]}"}],"usage":{"input_tokens":20,"output_tokens":12}}
            """
            let resp = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (Data(body.utf8), resp)
        }

        // Gemini adapter
        let geminiProvider = GeminiHTTPProvider { request in
            XCTAssertEqual(request.value(forHTTPHeaderField: "x-goog-api-key"), "AIzaSyTestKey000000000000000")
            let body = """
            {"candidates":[{"content":{"parts":[{"text":"{\\"action\\":\\"final_answer\\",\\"summary\\":\\"Verified via Gemini\\",\\"insufficientEvidence\\":true,\\"claims\\":[],\\"suggestedNextSteps\\":[]}"}]}}],"usageMetadata":{"promptTokenCount":18,"candidatesTokenCount":9,"totalTokenCount":27}}
            """
            let resp = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (Data(body.utf8), resp)
        }

        let registry = AIProviderRegistry(providers: [
            OpenAICompatibleAIProvider(),
            anthropicProvider,
            geminiProvider,
            LocalCLIProviderAdapter()
        ])

        let driver = UnifiedWorkbenchModelDriver(
            registry: registry,
            authPolicy: AIProviderAuthPolicy(
                remoteDataAuthorized: true,
                credentialLookup: { account in
                    account == "anth" ? "sk-ant-test-secret-0001" : "AIzaSyTestKey000000000000000"
                }
            )
        )

        let anthConfig = SemanticProviderConfiguration(
            endpoint: URL(string: "https://api.anthropic.com/v1/messages")!,
            model: "claude-sonnet-4",
            credentialAccount: "anth",
            timeoutSeconds: 30,
            transport: .anthropicMessages
        )
        let anthTurn = try await driver.nextStep(
            question: "What does this binary do?",
            focusFunctionAddress: nil,
            targetSHA256: "abc",
            toolTrace: [],
            provider: anthConfig,
            cancellationToken: nil
        )
        XCTAssertEqual(anthTurn.reportedTokens, 32)
        if case .finalAnswer(let ans) = anthTurn.step {
            XCTAssertEqual(ans.summary, "Verified via Anthropic")
        } else {
            XCTFail("Expected finalAnswer")
        }

        let geminiConfig = SemanticProviderConfiguration(
            endpoint: URL(string: "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent")!,
            model: "gemini-2.5-pro",
            credentialAccount: "gem",
            timeoutSeconds: 30,
            transport: .geminiGenerateContent
        )
        let geminiTurn = try await driver.nextStep(
            question: "What does this binary do?",
            focusFunctionAddress: nil,
            targetSHA256: "abc",
            toolTrace: [],
            provider: geminiConfig,
            cancellationToken: nil
        )
        XCTAssertEqual(geminiTurn.reportedTokens, 27)
        if case .finalAnswer(let ans) = geminiTurn.step {
            XCTAssertEqual(ans.summary, "Verified via Gemini")
        } else {
            XCTFail("Expected finalAnswer")
        }
    }

    func testLocalCLIProviderCodexSupportsToolCallingAndForwardsJSONSchema() async throws {
        let codexConfig = SemanticProviderConfiguration(
            endpoint: URL(string: "revo-cli://codex")!,
            model: "gpt-5-codex",
            credentialAccount: "codex-cli",
            timeoutSeconds: 30,
            transport: .codexCLI
        )
        let token = ProcessCancellationToken()
        let adapter = LocalCLIProviderAdapter(
            codexRunner: { prompt, model, timeout, _, schema, passedToken in
                XCTAssertTrue(prompt.contains("find entry"))
                XCTAssertEqual(model, "gpt-5-codex")
                XCTAssertEqual(timeout, 30)
                XCTAssertEqual(schema, AgentLoopRuntime.agentTurnJSONSchema)
                XCTAssertTrue(passedToken === token)
                return #"{"decision":"final_answer","action_summary":"done","tool_name":null,"arguments":null,"final_answer":"_main","evidence_refs":["_main"],"plan_steps":null}"#
            }
        )
        let caps = adapter.capabilities(for: codexConfig)
        XCTAssertTrue(caps.supportsToolCalling)
        XCTAssertTrue(caps.supportsStructuredJSONSchema)

        let resp = try await adapter.complete(
            AIUnifiedRequest(
                configuration: codexConfig,
                systemPrompt: "sys",
                userPrompt: "find entry",
                jsonSchema: AgentLoopRuntime.agentTurnJSONSchema,
                requiredJSONKeys: ["decision"],
                cancellationToken: token
            ),
            authPolicy: AIProviderAuthPolicy(remoteDataAuthorized: true)
        )
        XCTAssertEqual(resp.provenance, .realExternalCLI)
        XCTAssertNotNil(resp.validatedJSONText)

        // Pre-cancelled token fails closed before calling runner
        token.cancel()
        do {
            _ = try await adapter.complete(
                AIUnifiedRequest(
                    configuration: codexConfig,
                    systemPrompt: "sys",
                    userPrompt: "find entry",
                    jsonSchema: AgentLoopRuntime.agentTurnJSONSchema,
                    cancellationToken: token
                ),
                authPolicy: AIProviderAuthPolicy(remoteDataAuthorized: true)
            )
            XCTFail("Expected AIProviderError.cancelled")
        } catch let err as AIProviderError {
            XCTAssertEqual(err, .cancelled)
        }
    }
}
