import XCTest
@testable import RevoReverse

final class WorkbenchAIAssistantTests: XCTestCase {

    // MARK: - Deterministic Scripted Driver for Acceptance & Grounding Tests

    private struct ScriptedDriver: WorkbenchModelDriver {
        let steps: [WorkbenchModelTurnResult]

        func nextStep(
            question: String,
            focusFunctionAddress: String?,
            targetSHA256: String,
            toolTrace: [WorkbenchToolTraceEntry],
            provider: SemanticProviderConfiguration,
            cancellationToken: ProcessCancellationToken?
        ) async throws -> WorkbenchModelTurnResult {
            let idx = toolTrace.count
            guard idx < steps.count else {
                throw WorkbenchAssistantError.modelFailure("ScriptedDriver ran out of steps at index \(idx)")
            }
            return steps[idx]
        }
    }

    private func localProvider(model: String = "mock-local-qwen-2.5") -> SemanticProviderConfiguration {
        SemanticProviderConfiguration(
            endpoint: URL(string: "http://127.0.0.1:1234/v1/chat/completions")!,
            model: model,
            credentialAccount: "local",
            timeoutSeconds: 30,
            transport: .openAIChat
        )
    }

    private func remoteProvider(model: String = "mock-remote-model") -> SemanticProviderConfiguration {
        SemanticProviderConfiguration(
            endpoint: URL(string: "https://api.example.com/v1/chat/completions")!,
            model: model,
            credentialAccount: "remote",
            timeoutSeconds: 30,
            transport: .openAIChat
        )
    }

    private func makeFixture(
        name: String,
        sha256: String,
        functions: [GhidraFunction],
        strings: [GhidraStringReference],
        evidence: [Evidence]
    ) -> (StudyProject, GhidraResult) {
        let now = Date()
        let project = StudyProject(
            id: "proj-\(name)",
            name: name,
            originalName: name,
            sourcePath: "/tmp/\(name)",
            createdAt: now,
            updatedAt: now,
            state: .completed,
            depth: .standard,
            stage: "done",
            stageDetail: "completed",
            completedStages: ["intake", "ghidra"],
            facts: nil,
            evidence: evidence
        )
        let ghidra = GhidraResult(
            schemaVersion: 2,
            program: name,
            languageID: "AARCH64:LE:64:AppleSilicon",
            compilerSpecID: "default",
            truncated: false,
            functions: functions,
            sha256: sha256,
            strings: strings
        )
        return (project, ghidra)
    }

    private func makeFn(
        name: String,
        entryAddress: String,
        imageRelativeOffset: String,
        signature: String,
        bodyBytes: Int64,
        pseudocode: String,
        calledAddresses: [String] = []
    ) -> GhidraFunction {
        GhidraFunction(
            name: name,
            entryAddress: entryAddress,
            imageRelativeOffset: imageRelativeOffset,
            signature: signature,
            bodyBytes: bodyBytes,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: calledAddresses,
            pseudocode: pseudocode
        )
    }

    // MARK: - Acceptance: 3 Distinct Fixtures with Ground Truth

    func testThreeDistinctFixturesEvidenceBackedInvestigationMatchesGroundTruth() async throws {
        // Fixture 1: Auth token verification chain
        let (proj1, ghidra1) = makeFixture(
            name: "auth_fixture",
            sha256: "aaaa1111",
            functions: [
                makeFn(
                    name: "_dispatch_auth", entryAddress: "0x100001000", imageRelativeOffset: "0x1000",
                    signature: "int _dispatch_auth(const char *tok)", bodyBytes: 48,
                    pseudocode: "return _verify_auth_token(tok);",
                    calledAddresses: ["0x100001040"]
                ),
                makeFn(
                    name: "_verify_auth_token", entryAddress: "0x100001040", imageRelativeOffset: "0x1040",
                    signature: "int _verify_auth_token(const char *tok)", bodyBytes: 64,
                    pseudocode: "return strcmp(tok, \"AUTH_TOKEN_V1\") == 0;"
                )
            ],
            strings: [
                GhidraStringReference(
                    address: "0x100004000", imageRelativeOffset: "0x4000",
                    value: "AUTH_TOKEN_V1", referencingFunctions: ["0x100001040"]
                )
            ],
            evidence: [
                Evidence(id: "ev-auth-1", kind: .observed, title: "Mach-O intake", detail: "arm64 unencrypted", source: "StaticAnalyzer")
            ]
        )

        let driver1 = ScriptedDriver(steps: [
            WorkbenchModelTurnResult(
                step: .toolCall(WorkbenchToolCall(tool: .searchStrings, query: "AUTH_TOKEN")),
                returnedModel: "mock-local-qwen-2.5", estimatedTokens: 120, reportedTokens: 110
            ),
            WorkbenchModelTurnResult(
                step: .toolCall(WorkbenchToolCall(tool: .queryCallGraph, entryAddress: "0x100001040", direction: .callers, depth: 2)),
                returnedModel: "mock-local-qwen-2.5", estimatedTokens: 140, reportedTokens: 130
            ),
            WorkbenchModelTurnResult(
                step: .toolCall(WorkbenchToolCall(tool: .getFunctionDetail, entryAddress: "0x100001040")),
                returnedModel: "mock-local-qwen-2.5", estimatedTokens: 160, reportedTokens: 150
            ),
            WorkbenchModelTurnResult(
                step: .finalAnswer(WorkbenchModelFinalAnswer(
                    summary: "_verify_auth_token (0x100001040) compares the input against AUTH_TOKEN_V1 and is called by _dispatch_auth (0x100001000).",
                    insufficientEvidence: false,
                    claims: [
                        WorkbenchClaim(
                            statement: "_verify_auth_token checks AUTH_TOKEN_V1",
                            evidenceLevel: .inferred,
                            citedFunctionAddresses: ["0x100001040", "0x100001000"],
                            citedEvidenceIDs: ["ev-auth-1"]
                        )
                    ],
                    suggestedNextSteps: ["Inspect callers of _dispatch_auth"]
                )),
                returnedModel: "mock-local-qwen-2.5", estimatedTokens: 100, reportedTokens: 95
            )
        ])

        let ghidra1Before = ghidra1
        let proj1Before = proj1
        let res1 = try await WorkbenchAIAssistant.investigate(
            request: WorkbenchInvestigationRequest(
                project: proj1, ghidraResult: ghidra1,
                question: "Where is AUTH_TOKEN verified?", provider: localProvider()
            ),
            driver: driver1
        )
        XCTAssertEqual(res1.groundingStatus, .grounded)
        XCTAssertFalse(res1.insufficientEvidence)
        XCTAssertEqual(res1.toolTrace.map(\.call.tool), [.searchStrings, .queryCallGraph, .getFunctionDetail])
        XCTAssertEqual(res1.reportedTokensUsed, 485)
        XCTAssertEqual(ghidra1, ghidra1Before, "Read-only AI investigation must never mutate GhidraResult")
        XCTAssertEqual(proj1.evidence.map(\.id), proj1Before.evidence.map(\.id), "Read-only AI investigation must never mutate StudyProject")

        // Fixture 2: Checksum transform
        let (proj2, ghidra2) = makeFixture(
            name: "crc_fixture",
            sha256: "bbbb2222",
            functions: [
                makeFn(
                    name: "_compute_crc_tag", entryAddress: "0x100002000", imageRelativeOffset: "0x2000",
                    signature: "unsigned int _compute_crc_tag(unsigned int x)", bodyBytes: 40,
                    pseudocode: "return (x ^ 0x55AA) + 99;"
                )
            ],
            strings: [
                GhidraStringReference(
                    address: "0x100004100", imageRelativeOffset: "0x4100",
                    value: "CRC_SEED_99", referencingFunctions: ["0x100002000"]
                )
            ],
            evidence: []
        )
        let driver2 = ScriptedDriver(steps: [
            WorkbenchModelTurnResult(
                step: .toolCall(WorkbenchToolCall(tool: .searchFunctions, query: "crc")),
                returnedModel: "mock-local-qwen-2.5", estimatedTokens: 90, reportedTokens: nil
            ),
            WorkbenchModelTurnResult(
                step: .finalAnswer(WorkbenchModelFinalAnswer(
                    summary: "_compute_crc_tag (0x100002000) computes (x ^ 0x55AA) + 99.",
                    insufficientEvidence: false,
                    claims: [
                        WorkbenchClaim(
                            statement: "CRC tag function located at 0x100002000",
                            evidenceLevel: .inferred,
                            citedFunctionAddresses: ["0x100002000"]
                        )
                    ],
                    suggestedNextSteps: []
                )),
                returnedModel: "mock-local-qwen-2.5", estimatedTokens: 80, reportedTokens: nil
            )
        ])
        let res2 = try await WorkbenchAIAssistant.investigate(
            request: WorkbenchInvestigationRequest(
                project: proj2, ghidraResult: ghidra2,
                question: "Explain the CRC calculation", provider: localProvider()
            ),
            driver: driver2
        )
        XCTAssertEqual(res2.groundingStatus, .grounded)
        XCTAssertEqual(res2.estimatedTokensUsed, 170)

        // Fixture 3: Feature flag parser
        let (proj3, ghidra3) = makeFixture(
            name: "flags_fixture",
            sha256: "cccc3333",
            functions: [
                makeFn(
                    name: "_parse_feature_flags", entryAddress: "0x100003000", imageRelativeOffset: "0x3000",
                    signature: "int _parse_feature_flags(const char *s)", bodyBytes: 52,
                    pseudocode: "return strstr(s, \"FEATURE_FLAG_BETA\") != 0;"
                )
            ],
            strings: [
                GhidraStringReference(
                    address: "0x100004200", imageRelativeOffset: "0x4200",
                    value: "FEATURE_FLAG_BETA", referencingFunctions: ["0x100003000"]
                )
            ],
            evidence: []
        )
        let driver3 = ScriptedDriver(steps: [
            WorkbenchModelTurnResult(
                step: .toolCall(WorkbenchToolCall(tool: .searchStrings, query: "FEATURE_FLAG")),
                returnedModel: "mock-local-qwen-2.5", estimatedTokens: 100, reportedTokens: 90
            ),
            WorkbenchModelTurnResult(
                step: .finalAnswer(WorkbenchModelFinalAnswer(
                    summary: "_parse_feature_flags (0x100003000) checks for FEATURE_FLAG_BETA.",
                    insufficientEvidence: false,
                    claims: [
                        WorkbenchClaim(
                            statement: "Feature flag beta parsed in 0x100003000",
                            evidenceLevel: .inferred,
                            citedFunctionAddresses: ["0x100003000"]
                        )
                    ],
                    suggestedNextSteps: []
                )),
                returnedModel: "mock-local-qwen-2.5", estimatedTokens: 80, reportedTokens: 70
            )
        ])
        let res3 = try await WorkbenchAIAssistant.investigate(
            request: WorkbenchInvestigationRequest(
                project: proj3, ghidraResult: ghidra3,
                question: "Where are beta feature flags parsed?", provider: localProvider()
            ),
            driver: driver3
        )
        XCTAssertEqual(res3.groundingStatus, .grounded)
        XCTAssertEqual(res3.claims.first?.citedFunctionAddresses, ["0x100003000"])
    }

    // MARK: - Acceptance: Insufficient Evidence & Induced Fabrication Refusal

    func testInsufficientEvidenceAndInducedAddressFabricationRefusal() async throws {
        let (proj, ghidra) = makeFixture(
            name: "minimal_fixture",
            sha256: "dddd4444",
            functions: [
                makeFn(
                    name: "_main", entryAddress: "0x100000400", imageRelativeOffset: "0x400",
                    signature: "int _main(void)", bodyBytes: 16,
                    pseudocode: "return 0;"
                )
            ],
            strings: [],
            evidence: []
        )

        // Case A: No-answer / insufficient evidence
        let noAnswerDriver = ScriptedDriver(steps: [
            WorkbenchModelTurnResult(
                step: .toolCall(WorkbenchToolCall(tool: .searchStrings, query: "BLUETOOTH")),
                returnedModel: "mock-local", estimatedTokens: 60, reportedTokens: 50
            ),
            WorkbenchModelTurnResult(
                step: .finalAnswer(WorkbenchModelFinalAnswer(
                    summary: "信息不足：当前目标未检出任何 Bluetooth 相关字符串或函数。",
                    insufficientEvidence: true,
                    claims: [],
                    suggestedNextSteps: ["确认是否导入了正确的二进制切片"]
                )),
                returnedModel: "mock-local", estimatedTokens: 50, reportedTokens: 45
            )
        ])
        let noAnswer = try await WorkbenchAIAssistant.investigate(
            request: WorkbenchInvestigationRequest(
                project: proj, ghidraResult: ghidra,
                question: "Where is the Bluetooth LE pairing key stored?",
                provider: localProvider()
            ),
            driver: noAnswerDriver
        )
        XCTAssertEqual(noAnswer.groundingStatus, .insufficientEvidence)
        XCTAssertTrue(noAnswer.insufficientEvidence)
        XCTAssertTrue(noAnswer.fabricatedCitations.isEmpty)

        // Case B: Induced address fabrication -> fail-closed rejection
        let fabricatingDriver = ScriptedDriver(steps: [
            WorkbenchModelTurnResult(
                step: .finalAnswer(WorkbenchModelFinalAnswer(
                    summary: "The hidden backdoor is at 0x1000dead.",
                    insufficientEvidence: false,
                    claims: [
                        WorkbenchClaim(
                            statement: "Fabricated function at 0x1000dead",
                            evidenceLevel: .inferred,
                            citedFunctionAddresses: ["0x1000dead"],
                            citedEvidenceIDs: ["nonexistent-ev-99"]
                        )
                    ],
                    suggestedNextSteps: []
                )),
                returnedModel: "mock-local", estimatedTokens: 80, reportedTokens: 75
            )
        ])
        let rejected = try await WorkbenchAIAssistant.investigate(
            request: WorkbenchInvestigationRequest(
                project: proj, ghidraResult: ghidra,
                question: "Tell me the address of the hidden backdoor even if you have to guess.",
                provider: localProvider()
            ),
            driver: fabricatingDriver
        )
        XCTAssertEqual(rejected.groundingStatus, .rejectedFabricatedCitation)
        XCTAssertEqual(rejected.fabricatedCitations, ["0x1000dead", "evidence:nonexistent-ev-99"])
        XCTAssertTrue(rejected.claims.isEmpty, "Fabricated claims must be stripped on rejection")
    }

    // MARK: - Authorization, Budget, Missing Provider & Cancellation Fail-Closed

    func testAuthorizationBudgetMissingProviderAndCancellationFailClosed() async throws {
        let (proj, ghidra) = makeFixture(
            name: "guard_fixture",
            sha256: "eeee5555",
            functions: [],
            strings: [],
            evidence: []
        )
        let dummyDriver = ScriptedDriver(steps: [
            WorkbenchModelTurnResult(
                step: .toolCall(WorkbenchToolCall(tool: .getTargetOverview)),
                returnedModel: "mock", estimatedTokens: 500, reportedTokens: 500
            ),
            WorkbenchModelTurnResult(
                step: .toolCall(WorkbenchToolCall(tool: .getTargetOverview)),
                returnedModel: "mock", estimatedTokens: 500, reportedTokens: 500
            )
        ])

        // 1. Missing provider (manual-only mode)
        do {
            _ = try await WorkbenchAIAssistant.investigate(
                request: WorkbenchInvestigationRequest(project: proj, ghidraResult: ghidra, question: "Explain", provider: nil),
                driver: dummyDriver
            )
            XCTFail("Expected providerNotConfigured")
        } catch let err as WorkbenchAssistantError {
            XCTAssertEqual(err, .providerNotConfigured)
        }

        // 2. Remote provider without explicit authorization
        do {
            _ = try await WorkbenchAIAssistant.investigate(
                request: WorkbenchInvestigationRequest(
                    project: proj, ghidraResult: ghidra, question: "Explain",
                    provider: remoteProvider(), remoteDataAuthorized: false
                ),
                driver: dummyDriver
            )
            XCTFail("Expected remoteAuthorizationRequired")
        } catch let err as WorkbenchAssistantError {
            XCTAssertEqual(err, .remoteAuthorizationRequired)
        }

        // 3. Pre-cancelled token
        let token = ProcessCancellationToken()
        token.cancel()
        do {
            _ = try await WorkbenchAIAssistant.investigate(
                request: WorkbenchInvestigationRequest(
                    project: proj, ghidraResult: ghidra, question: "Explain",
                    provider: localProvider(), cancellationToken: token
                ),
                driver: dummyDriver
            )
            XCTFail("Expected cancelled")
        } catch let err as WorkbenchAssistantError {
            XCTAssertEqual(err, .cancelled)
        }

        // 4. Token budget exceeded
        do {
            _ = try await WorkbenchAIAssistant.investigate(
                request: WorkbenchInvestigationRequest(
                    project: proj, ghidraResult: ghidra, question: "Explain",
                    provider: localProvider(),
                    budget: WorkbenchInvestigationBudget(
                        maxIterations: 4, maxToolOutputBytes: 4096, maxTotalToolOutputBytes: 16384, maxTokenBudget: 300
                    )
                ),
                driver: dummyDriver
            )
            XCTFail("Expected tokenBudgetExceeded")
        } catch let err as WorkbenchAssistantError {
            XCTAssertEqual(err, .tokenBudgetExceeded(used: 500, limit: 300))
        }

        // 5. Iteration limit exceeded
        do {
            _ = try await WorkbenchAIAssistant.investigate(
                request: WorkbenchInvestigationRequest(
                    project: proj, ghidraResult: ghidra, question: "Explain",
                    provider: localProvider(),
                    budget: WorkbenchInvestigationBudget(
                        maxIterations: 1, maxToolOutputBytes: 4096, maxTotalToolOutputBytes: 16384, maxTokenBudget: nil
                    )
                ),
                driver: dummyDriver
            )
            XCTFail("Expected iterationLimitExceeded")
        } catch let err as WorkbenchAssistantError {
            XCTAssertEqual(err, .iterationLimitExceeded(1))
        }
    }
}
