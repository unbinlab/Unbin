import XCTest
@testable import RevoReverse

final class SkillSystemTests: XCTestCase {
    func testLoadsOperationalSkillManifests() throws {
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        XCTAssertEqual(registry.manifests.count, 20)
        XCTAssertNotNil(registry.manifest(for: "function-prioritization"))
        XCTAssertNotNil(registry.manifest(for: "evidence-management"))
        XCTAssertNotNil(registry.manifest(for: "ai-semantic-analysis"))
        XCTAssertNotNil(registry.manifest(for: "zip-packaging"))
        XCTAssertNotNil(registry.manifest(for: "resource-discovery"))
        XCTAssertNotNil(registry.manifest(for: "binary-architecture-detection"))
        XCTAssertNotNil(registry.manifest(for: "call-graph-analysis"))
        XCTAssertNotNil(registry.manifest(for: "frida-pcode-correlation"))
        XCTAssertNotNil(registry.manifest(for: "active-automata-learning"))
        XCTAssertNotNil(registry.manifest(for: "dependency-analysis"))
        XCTAssertNotNil(registry.manifest(for: "encryption-inspection"))
        XCTAssertNotNil(registry.manifest(for: "differential-experiment-planning"))
        for manifest in registry.manifests {
            XCTAssertFalse(manifest.description.isEmpty)
            XCTAssertFalse(manifest.preconditions.isEmpty)
            XCTAssertFalse(manifest.requiredTools.isEmpty)
            XCTAssertFalse(manifest.inputSchema.isEmpty)
            XCTAssertFalse(manifest.outputSchema.isEmpty)
            XCTAssertFalse(manifest.executionStrategy.isEmpty)
            XCTAssertGreaterThan(manifest.timeoutSeconds, 0)
            XCTAssertFalse(manifest.errorHandling.isEmpty)
            XCTAssertFalse(manifest.validationRule.isEmpty)
            XCTAssertFalse(manifest.minimumTest.isEmpty)
            XCTAssertTrue(FileManager.default.fileExists(atPath: SkillRegistry.bundledOrSourceDirectory
                .appendingPathComponent(manifest.id).appendingPathComponent("SKILL.md").path))
        }
    }

    func testRoutesSignalsToFunctionalSkills() throws {
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        XCTAssertEqual(registry.route(signalTrigger: "branch.uncovered").map(\.id), ["bounded-constraint-solving"])
        XCTAssertEqual(registry.route(signalTrigger: "candidate.needs.validation").map(\.id), ["bounded-cegis"])
        XCTAssertEqual(registry.route(signalTrigger: "objc.metadata.available").map(\.id), ["objc-metadata-recovery"])
        XCTAssertEqual(registry.route(signalTrigger: "resources.discovered").map(\.id), ["resource-discovery"])
        XCTAssertEqual(registry.route(signalTrigger: "binary.architecture.detected").map(\.id), ["binary-architecture-detection"])
        XCTAssertEqual(registry.route(signalTrigger: "static.callgraph.required").map(\.id), ["call-graph-analysis"])
        XCTAssertEqual(registry.route(signalTrigger: "trace.correlation.requested").map(\.id), ["frida-pcode-correlation"])
        XCTAssertEqual(registry.route(signalTrigger: "ui.state.unexplored").map(\.id), ["active-automata-learning"])
        XCTAssertEqual(registry.route(signalTrigger: "dependencies.discovered").map(\.id), ["dependency-analysis"])
        XCTAssertEqual(registry.route(signalTrigger: "encryption.inspected").map(\.id), ["encryption-inspection"])
        XCTAssertEqual(registry.route(signalTrigger: "differential.planning.requested").map(\.id), ["differential-experiment-planning"])
        XCTAssertTrue(registry.route(signalTrigger: "unknown.signal").isEmpty)
    }

    func testActiveAutomataSkillUsesRoutedManifestAndCapturesAuthorizedOracleQueries() throws {
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        var oracleCalls = 0
        let oracle: MealyMembershipOracle = { inputs in
            oracleCalls += 1
            var isOpen = false
            return inputs.map { input in
                switch input {
                case "toggle":
                    isOpen.toggle()
                    return isOpen ? "open" : "closed"
                case "read": return isOpen ? "open" : "closed"
                default: return "invalid"
                }
            }
        }

        XCTAssertThrowsError(try SkillExecutor.executeActiveAutomataLearning(alphabet: ["toggle", "read"],
            equivalenceDepth: 4, runtimeAuthorized: false, registry: registry, oracle: oracle)) {
            XCTAssertEqual($0 as? SkillExecutionError, .executionAuthorizationRequired)
        }
        XCTAssertEqual(oracleCalls, 0, "Authorization is checked before the resettable oracle is called")

        let result = try SkillExecutor.executeActiveAutomataLearning(alphabet: ["toggle", "read"],
            equivalenceDepth: 4, runtimeAuthorized: true, registry: registry, oracle: oracle)
        XCTAssertEqual(result.model.stateCount, 2)
        XCTAssertEqual(result.model.boundedEquivalentThroughDepth, 4)
        XCTAssertEqual(result.observations.count, result.model.membershipQueries)
        XCTAssertEqual(result.observations.count, oracleCalls)
        XCTAssertTrue(result.verificationScope.contains("≤ 4"))
        XCTAssertEqual(try result.model.replay(["read", "toggle", "read"]), ["closed", "open", "open"])

        XCTAssertThrowsError(try SkillExecutor.executeActiveAutomataLearning(alphabet: ["toggle"],
            maximumQueries: 20_001, runtimeAuthorized: true, registry: registry, oracle: oracle)) {
            XCTAssertEqual($0 as? ActiveLearningError, .invalidBounds)
        }
        XCTAssertThrowsError(try SkillExecutor.executeActiveAutomataLearning(alphabet: ["read"],
            runtimeAuthorized: true, registry: registry) { inputs in
                inputs.map { _ in String(repeating: "x", count: 4_097) }
            }) {
                XCTAssertEqual($0 as? ActiveLearningError, .observationLimitExceeded)
            }
        XCTAssertThrowsError(try SkillExecutor.executeActiveAutomataLearning(alphabet: ["read"],
            maximumExecutionTime: 0.01, runtimeAuthorized: true, registry: registry) { _ in
                Thread.sleep(forTimeInterval: 0.02)
                return ["closed"]
            }) {
                XCTAssertEqual($0 as? ActiveLearningError, .executionTimeBudgetExceeded)
            }
    }

    func testCallGraphSkillPreservesBinaryBoundCallEvidenceAndTruncation() throws {
        let caller = GhidraFunction(name: "caller", entryAddress: "0x1000", imageRelativeOffset: "0x0",
            signature: "void caller()", bodyBytes: 32, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: ["0x2000", "0x3000", "0x2000"], pseudocode: "callee();")
        let callee = GhidraFunction(name: "callee", entryAddress: "0x2000", imageRelativeOffset: "0x1000",
            signature: "void callee()", bodyBytes: 24, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "return;")
        let analysis = GhidraResult(schemaVersion: 1, program: "owned-fixture", languageID: "AARCH64:LE:64:v8A",
            compilerSpecID: "default", truncated: true, functions: [callee, caller], sha256: "fixture-sha256")

        guard case .callGraph(let graph) = try SkillExecutor.execute(.callGraphAnalysis(analysis)) else {
            return XCTFail("Call graph skill returned an unexpected output type")
        }
        XCTAssertEqual(graph.binarySHA256, "fixture-sha256")
        XCTAssertEqual(graph.program, "owned-fixture")
        XCTAssertTrue(graph.analysisTruncated)
        XCTAssertEqual(graph.nodes.map(\.imageRelativeOffset), ["0x0", "0x1000"])
        XCTAssertEqual(graph.edges.count, 2)
        XCTAssertEqual(graph.edges.first(where: { $0.targetEntryAddress == "0x2000" })?.resolution, "resolved")
        XCTAssertEqual(graph.edges.first(where: { $0.targetEntryAddress == "0x2000" })?.targetFunctionID, "0x1000")
        XCTAssertEqual(graph.edges.first(where: { $0.targetEntryAddress == "0x3000" })?.resolution, "unresolved")
        XCTAssertEqual(graph.unresolvedTargetCount, 1)
        XCTAssertTrue(graph.referenceScope.contains("CALL references"))
        XCTAssertEqual(try JSONDecoder().decode(CallGraphResult.self, from: JSONEncoder.revo.encode(graph)), graph)
    }

    func testSkillExecutorCallsBoundedConstraintBackend() throws {
        let output = try SkillExecutor.execute(.boundedConstraint(
            domains: ["x": 0...31],
            constraints: [.all([
                .greaterThan(.variable("x"), .constant(7)),
                .equal(.modulo(.variable("x"), 4), .constant(2))
            ])],
            maximumAssignments: 64
        ))
        guard case .boundedConstraint(let solution) = output else {
            return XCTFail("Executor returned an unexpected output type")
        }
        let result = try XCTUnwrap(solution)
        let x = try XCTUnwrap(result.inputs["x"])
        XCTAssertGreaterThan(x, 7)
        XCTAssertEqual(x % 4, 2)
    }

    func testFileInspectionExecutorsUseTheRealMachOParser() throws {
        let binary = URL(fileURLWithPath: CommandLine.arguments[0])
        guard case .fileFacts(let facts) = try SkillExecutor.execute(.machOMetadata(binary)) else {
            return XCTFail("Mach-O skill returned an unexpected output type")
        }
        XCTAssertEqual(facts.format, "Mach-O")
        XCTAssertTrue(facts.architectures.contains("arm64"))

        guard case .objectiveCRecovery(let recovered) = try SkillExecutor.execute(.objectiveCMetadata(binary)) else {
            return XCTFail("Objective-C skill returned an unexpected output type")
        }
        XCTAssertEqual(recovered.binarySHA256, facts.sha256)
        XCTAssertEqual(recovered.classes, facts.objectiveCClasses)
        XCTAssertEqual(recovered.selectors, facts.objectiveCSelectors)
        XCTAssertEqual(recovered.methods, facts.objectiveCMethods)

        guard case .objectiveCRecovery(let reused) = try SkillExecutor.execute(.objectiveCMetadataFacts(facts)) else {
            return XCTFail("Objective-C Skill could not reuse validated intake facts")
        }
        XCTAssertEqual(reused, recovered)
        guard case .architectureAssessment(let architecture) = try SkillExecutor.execute(
            .binaryArchitectureDetection(facts)) else {
            return XCTFail("Architecture detection skill returned an unexpected output type")
        }
        XCTAssertEqual(architecture.binarySHA256, facts.sha256)
        XCTAssertEqual(architecture.primaryArchitecture, "arm64")
        XCTAssertTrue(architecture.isMacOSAppleSiliconCompatible)
    }

    func testBinaryArchitectureDetectionDoesNotTreatIPAArm64AsMacOSExecutable() throws {
        var facts = recoveryProjectFacts()
        facts.resources = ["Assets.car"]
        let ipa = try BinaryArchitectureDetectionSkill.assess(facts)
        XCTAssertEqual(ipa.primaryArchitecture, "arm64")
        XCTAssertFalse(ipa.isMacOSAppleSiliconCompatible)
        XCTAssertTrue(ipa.executionAssessment.contains("不能因包含 arm64 就视作 macOS 可执行目标"))

        facts.format = "Mach-O"
        facts.platform = "macOS"
        facts.architectures = ["x86_64", "arm64", "arm64"]
        let mac = try BinaryArchitectureDetectionSkill.assess(facts)
        XCTAssertTrue(mac.isUniversal)
        XCTAssertEqual(mac.architectures, ["arm64", "x86_64"])
        XCTAssertTrue(mac.isMacOSAppleSiliconCompatible)
        XCTAssertTrue(mac.executionAssessment.contains("不授予运行权限"))

        facts.sha256 = ""
        XCTAssertThrowsError(try BinaryArchitectureDetectionSkill.assess(facts)) {
            XCTAssertEqual($0 as? BinaryArchitectureDetectionError, .unsupportedFacts)
        }
    }

    func testDifferentialAndSliceExecutorsUseSuppliedEvidence() throws {
        func trace(_ id: String, _ condition: String, event: TraceEvent) -> ExecutionTrace {
            ExecutionTrace(runID: id, experimentID: "skill-test", conditionID: condition,
                           binarySHA256: "fixture-hash", imageUUID: nil, architecture: "arm64",
                           toolVersion: "fixture-1", inputSequence: [condition], events: [event], timestamp: .distantPast)
        }
        let baseline = [trace("b1", "base", event: TraceEvent(kind: .function, identifier: "idle", value: nil)),
                        trace("b2", "base", event: TraceEvent(kind: .function, identifier: "idle", value: nil))]
        let variant = [trace("v1", "touch", event: TraceEvent(kind: .function, identifier: "tap", value: nil)),
                       trace("v2", "touch", event: TraceEvent(kind: .function, identifier: "tap", value: nil))]
        guard case .differential(let diff) = try SkillExecutor.execute(.executionDifferential(baseline: baseline, variant: variant)) else {
            return XCTFail("Differential skill returned an unexpected output type")
        }
        XCTAssertEqual(diff.addedFunctions, ["tap"])

        let events = [
            DynamicTraceEvent(id: "input", sequence: 1, imageRelativeOffset: "0x1", functionID: "touch", reads: [], writes: ["touch" ]),
            DynamicTraceEvent(id: "effect", sequence: 2, imageRelativeOffset: "0x2", functionID: "update", reads: ["touch"], writes: ["visible"])
        ]
        let edge = DynamicDependencyEdge(sourceEventID: "input", targetEventID: "effect", kind: .data, variable: "touch")
        guard case .dynamicSlice(let slice) = try SkillExecutor.execute(.dynamicSlice(
            events: events, edges: [edge], criterionEventID: "effect", variable: "visible")) else {
            return XCTFail("Slicing skill returned an unexpected output type")
        }
        XCTAssertEqual(slice.includedEventIDs, ["input", "effect"])
    }

    func testFunctionPrioritizationUsesCallReferencesAndTargetTerms() throws {
        let root = GhidraFunction(name: "main", entryAddress: "0x1000", imageRelativeOffset: "0x0",
            signature: "int main()", bodyBytes: 240, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: ["0x2000", "0x3000"], pseudocode: "return ropeRing();")
        let callback = GhidraFunction(name: "-[Scene touchesBegan:withEvent:]", entryAddress: "0x2000", imageRelativeOffset: "0x100",
            signature: "void touchesBegan()", bodyBytes: 96, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: ["0x3000"], pseudocode: "breakRope();")
        let target = GhidraFunction(name: "breakRope", entryAddress: "0x3000", imageRelativeOffset: "0x200",
            signature: "void breakRope()", bodyBytes: 64, thunk: false, decompilationStatus: "decompiled",
            calledAddresses: [], pseudocode: "ropeRing.visible = false;")
        let thunk = GhidraFunction(name: "helper_thunk", entryAddress: "0x4000", imageRelativeOffset: "0x300",
            signature: "void helper()", bodyBytes: 8, thunk: true, decompilationStatus: "not-decompiled",
            calledAddresses: [], pseudocode: "")

        guard case .prioritizedFunctions(let results) = try SkillExecutor.execute(.functionPrioritization(
            functions: [thunk, target, callback, root], targetTerms: ["ropeRing"], limit: nil)) else {
            return XCTFail("Function prioritization skill returned an unexpected output type")
        }
        XCTAssertEqual(results.map(\.function.entryAddress), ["0x1000", "0x3000", "0x2000", "0x4000"])
        XCTAssertEqual(results[1].inboundCallCount, 2)
        XCTAssertTrue(results[1].reasons.contains { $0.localizedCaseInsensitiveContains("ropering") })
        XCTAssertTrue(results[3].reasons.contains { $0.contains("Thunk") })
        XCTAssertEqual(FunctionPrioritizer.rank([root, target, callback, thunk], targetTerms: ["ropeRing"]), results)
        XCTAssertEqual(FunctionPrioritizer.rank([root, target, callback, thunk], targetTerms: ["ropeRing"], limit: 2).count, 2)
    }

    func testFunctionPrioritizationDemotesLowQualityGhidraThunk() {
        let importStub = GhidraFunction(name: "_UIApplicationMain", entryAddress: "00bd8c08",
            imageRelativeOffset: "0xBD4C08", signature: "undefined _UIApplicationMain()", bodyBytes: 16,
            thunk: true, decompilationStatus: "decompiled", calledAddresses: ["00d53858"], pseudocode: """
            /* WARNING: Control flow encountered bad instruction data */
            void _UIApplicationMain(undefined4 param_1) {
              undefined1 in_ZR;
              undefined4 in_cr1;
              if ((bool)in_ZR) { param_1 = FUN_00d53858(); }
              coprocessor_function(0xf,7,7,in_cr1);
              halt_baddata();
            }
            """)
        let applicationCallback = GhidraFunction(name: "-[AppDelegate application:didFinishLaunchingWithOptions:]",
            entryAddress: "00a12000", imageRelativeOffset: "0xA06000",
            signature: "bool applicationDidFinishLaunching()", bodyBytes: 192, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [],
            pseudocode: "return configureApplication();")

        let ranked = FunctionPrioritizer.rank([importStub, applicationCallback])

        XCTAssertEqual(ranked.first?.function.imageRelativeOffset, "0xA06000")
        let stub = ranked.first { $0.function.imageRelativeOffset == "0xBD4C08" }
        XCTAssertTrue(stub?.reasons.contains { $0.contains("Thunk") } == true)
        XCTAssertTrue(stub?.reasons.contains { $0.contains("反编译异常标记") } == true)
    }

    func testFunctionPrioritizationDemotesObservedGhidraDecompilerArtifacts() {
        let clean = GhidraFunction(name: "readLevelValue", entryAddress: "0x1000", imageRelativeOffset: "0x1000",
            signature: "int readLevelValue(int value)", bodyBytes: 160, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [],
            pseudocode: "int readLevelValue(int value) { if (value > 4) return value * 2; return 0; }")
        let empty = GhidraFunction(name: "FUN_00002000", entryAddress: "0x2000", imageRelativeOffset: "0x2000",
            signature: "undefined FUN_00002000()", bodyBytes: 12, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "void FUN_00002000(void) { return; }")
        let trap = GhidraFunction(name: "FUN_00003000", entryAddress: "0x3000", imageRelativeOffset: "0x3000",
            signature: "undefined FUN_00003000()", bodyBytes: 6, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [],
            pseudocode: "void FUN_00003000(void) { pc = (code *)software_udf(0x89,0x3004); (*pc)(); }")
        let unresolvedJump = GhidraFunction(name: "FUN_00004000", entryAddress: "0x4000", imageRelativeOffset: "0x4000",
            signature: "undefined FUN_00004000()", bodyBytes: 18, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [], pseudocode: """
            void FUN_00004000(int param_1) {
              /* WARNING: Could not recover jumptable. Too many branches */
              /* WARNING: Treating indirect jump as call */
              (*(code *)(param_1 * 0x10000 - unaff_r10))();
            }
            """)

        let ranked = FunctionPrioritizer.rank([empty, unresolvedJump, trap, clean])

        XCTAssertEqual(ranked.first?.function.imageRelativeOffset, clean.imageRelativeOffset)
        XCTAssertTrue(ranked.firstIndex { $0.function.imageRelativeOffset == empty.imageRelativeOffset }
            .map { $0 > 0 } == true)
        let emptyPriority = ranked.first { $0.function.imageRelativeOffset == empty.imageRelativeOffset }
        XCTAssertTrue(emptyPriority?.reasons.contains { $0.contains("仅直接返回") } == true)
        let trapPriority = ranked.first { $0.function.imageRelativeOffset == trap.imageRelativeOffset }
        XCTAssertTrue(trapPriority?.reasons.contains { $0.contains("反编译异常标记") } == true)
        let jumpPriority = ranked.first { $0.function.imageRelativeOffset == unresolvedJump.imageRelativeOffset }
        XCTAssertTrue(jumpPriority?.reasons.contains { $0.contains("反编译异常标记") } == true)
    }

    func testSemanticRankingExcludesFatalInstructionRecoveryWarnings() {
        let damaged = GhidraFunction(name: "FUN_00001000", entryAddress: "0x1000", imageRelativeOffset: "0x1000",
            signature: "undefined FUN_00001000()", bodyBytes: 256, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [], pseudocode: """
            /* WARNING: Control flow encountered bad instruction data */
            void FUN_00001000(void) { halt_baddata(); }
            """)
        let clean = GhidraFunction(name: "readValue", entryAddress: "0x2000", imageRelativeOffset: "0x2000",
            signature: "int readValue(int value)", bodyBytes: 64, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return value + 1;")

        XCTAssertEqual(FunctionPrioritizer.rankAnalyzable([damaged, clean]).map(\.id), [clean.imageRelativeOffset])
        XCTAssertTrue(GhidraQualityAssessment.hasFatalDecompilerWarning(damaged.pseudocode))
        XCTAssertFalse(GhidraQualityAssessment.hasFatalDecompilerWarning(clean.pseudocode))
        XCTAssertNotNil(GhidraQualityAssessment.encryptedImageBlockReason(FileFacts(name: "encrypted", format: "Mach-O",
            platform: "iOS", bundleIdentifier: nil, architectures: ["arm64"], bytes: 1, sha256: "hash",
            imageUUID: nil, entryFileOffset: nil, encrypted: true, dependencies: [], resources: [], symbols: [],
            objectiveCClasses: [], objectiveCSelectors: [], warnings: [])))
    }

    func testAnalyzableFunctionRankingFiltersUnavailableFunctionsBeforeApplyingLimit() {
        let unavailable = GhidraFunction(name: "FUN_00001000", entryAddress: "0x1000", imageRelativeOffset: "0x1000",
            signature: "undefined FUN_00001000()", bodyBytes: 26_776, thunk: false,
            decompilationStatus: "unavailable", calledAddresses: ["0x2000"], pseudocode: "")
        let available = GhidraFunction(name: "readValue", entryAddress: "0x2000", imageRelativeOffset: "0x2000",
            signature: "int readValue(int value)", bodyBytes: 128, thunk: false,
            decompilationStatus: "decompiled", calledAddresses: [], pseudocode: "return value + 1;")
        let unavailableCaller = GhidraFunction(name: "FUN_00003000", entryAddress: "0x3000", imageRelativeOffset: "0x3000",
            signature: "undefined FUN_00003000()", bodyBytes: 16, thunk: false,
            decompilationStatus: "unavailable", calledAddresses: [unavailable.entryAddress], pseudocode: "")

        XCTAssertEqual(FunctionPrioritizer.rank([unavailable, available, unavailableCaller], limit: 1).first?.function.imageRelativeOffset,
            unavailable.imageRelativeOffset,
            "General ranking preserves non-decompiled functions for browsing and diagnosis.")
        let semanticCandidate = FunctionPrioritizer.rankAnalyzable([unavailable, available, unavailableCaller], limit: 1).first
        XCTAssertEqual(semanticCandidate?.function.imageRelativeOffset, available.imageRelativeOffset,
            "Semantic/review queues must filter for real pseudocode before truncating the ranked list.")
    }

    func testEvidenceSkillAppendsSearchableRecordsWithoutPromotingInference() throws {
        let inferred = Evidence(id: "hypothesis-1", kind: .inferred, title: "Possible rope-break path",
                               detail: "Candidate explanation only.", source: "assistant")
        let observed = Evidence(id: "trace-1", kind: .observed, title: "Observed branch output",
                                detail: "Owned fixture printed branch=1.", source: "experiment-17",
                                provenance: EvidenceProvenance(binarySHA256: "fixture-hash", experimentID: "experiment-17"))
        let verified = Evidence(id: "verified-1", kind: .verified, title: "Branch condition verified",
                                detail: "Input 10 enters the selected branch.", source: "owned fixture comparison",
                                provenance: EvidenceProvenance(binarySHA256: "fixture-hash", experimentID: "experiment-17",
                                    relatedEvidenceIDs: ["trace-1"], verificationScope: "UInt64 inputs 0...31 for fixture branch function"))
        let request = EvidenceManagementRequest(existing: [inferred, observed], additions: [verified],
                                                query: "branch", kinds: [.observed, .verified])
        guard case .evidenceRecords(let results) = try SkillExecutor.execute(.evidenceManagement(request)) else {
            return XCTFail("Evidence skill returned an unexpected output type")
        }
        XCTAssertEqual(results.map(\.id), ["trace-1", "verified-1"])
        let all = try EvidenceManagement.append(existing: [inferred, observed], additions: [verified])
        XCTAssertEqual(all.first(where: { $0.id == "hypothesis-1" })?.kind, .inferred)
        XCTAssertEqual(all.first(where: { $0.id == "verified-1" })?.provenance?.relatedEvidenceIDs, ["trace-1"])
    }

    func testEvidenceSkillRejectsUnscopedOrCrossBinaryVerification() throws {
        let observed = Evidence(id: "obs", kind: .observed, title: "Run", detail: "Output", source: "test",
                               provenance: EvidenceProvenance(binarySHA256: "hash-a"))
        let unscoped = Evidence(id: "claim", kind: .verified, title: "Claim", detail: "", source: "test",
                                provenance: EvidenceProvenance(binarySHA256: "hash-a", relatedEvidenceIDs: ["obs"]))
        XCTAssertThrowsError(try EvidenceManagement.append(existing: [observed], additions: [unscoped])) {
            XCTAssertEqual($0 as? EvidenceManagementError, .verifiedClaimMissingScope("claim"))
        }
        let crossBinary = Evidence(id: "claim-2", kind: .verified, title: "Claim", detail: "", source: "test",
            provenance: EvidenceProvenance(binarySHA256: "hash-b", relatedEvidenceIDs: ["obs"], verificationScope: "fixture input range"))
        XCTAssertThrowsError(try EvidenceManagement.append(existing: [observed], additions: [crossBinary])) {
            XCTAssertEqual($0 as? EvidenceManagementError, .crossBinaryReference(evidenceID: "claim-2", referenceID: "obs"))
        }
    }

    func testEvidenceModelDecodesRecordsWithoutNewProvenanceField() throws {
        let old = #"{"id":"old","kind":"Inferred","title":"Old","detail":"Legacy","source":"legacy","timestamp":"2026-01-01T00:00:00Z"}"#
        let decoded = try JSONDecoder.revo.decode(Evidence.self, from: Data(old.utf8))
        XCTAssertNil(decoded.provenance)
        XCTAssertEqual(decoded.kind, .inferred)
    }

    func testEvidenceProvenanceDecodesBeforeExecutionRunIDWasAdded() throws {
        let json = """
        {"projectID":"p","binarySHA256":"h","imageUUID":null,"architecture":"arm64",
         "tool":"fixture","toolVersion":"1","experimentID":"e","imageRelativeOffset":null,
         "relatedEvidenceIDs":[],"verificationScope":null}
        """
        let provenance = try JSONDecoder().decode(EvidenceProvenance.self, from: Data(json.utf8))
        XCTAssertEqual(provenance.experimentID, "e")
        XCTAssertNil(provenance.executionRunID)
    }

    func testIPAIntakeExecutorUsesExplicitAuthorizedFixture() throws {
        guard let path = ProcessInfo.processInfo.environment["REVO_TEST_IPA"] else {
            throw XCTSkip("Set REVO_TEST_IPA to a locally authorized IPA fixture.")
        }
        guard case .fileFacts(let facts) = try SkillExecutor.execute(.ipaIntake(URL(fileURLWithPath: path))) else {
            return XCTFail("IPA intake skill returned an unexpected output type")
        }
        XCTAssertEqual(facts.format, "iOS 应用归档")
        XCTAssertTrue(facts.architectures.contains("arm64"))
        let registry = try SkillRegistry(directory: SkillRegistry.bundledOrSourceDirectory)
        XCTAssertEqual(registry.route(signalTrigger: "resources.discovered").first?.id, "resource-discovery")
        guard case .resourceInventory(let inventory) = try SkillExecutor.execute(.resourceDiscovery(facts)) else {
            return XCTFail("Resource Discovery returned an unexpected result type")
        }
        XCTAssertEqual(inventory.binarySHA256, facts.sha256)
        XCTAssertEqual(inventory.sourceCount, facts.resources.count)
        XCTAssertEqual(inventory.indexedCount + inventory.ignoredUnsafePathCount, facts.resources.count)
        XCTAssertEqual(inventory, try ResourceDiscoverySkill.inspect(facts))
    }

    func testResourceDiscoveryClassifiesSafeRelativePathsDeterministically() throws {
        var facts = recoveryProjectFacts()
        facts.format = "iOS 应用归档"
        facts.resources = ["Assets.car", "Images/icon.png", "en.lproj/Localizable.strings",
                           "Audio/snap.caf", "../outside.secret", "/absolute.secret", "bad\\path.secret"]
        let result = try ResourceDiscoverySkill.inspect(facts)
        XCTAssertEqual(result.sourceCount, 7)
        XCTAssertEqual(result.indexedCount, 4)
        XCTAssertEqual(result.ignoredUnsafePathCount, 3)
        XCTAssertEqual(result.categories.map(\.name), ["Asset catalogs", "Audio", "Images and documents", "Localization"])
        XCTAssertEqual(result.categories.reduce(0) { $0 + $1.count }, 4)
        XCTAssertFalse(result.categories.flatMap(\.examples).contains { $0.contains("outside") || $0.hasPrefix("/") })

        facts.resources.reverse()
        XCTAssertEqual(try ResourceDiscoverySkill.inspect(facts), result,
                       "Resource classification and source digest must not depend on ZIP listing order.")
    }

    func testCEGISSkillRequiresPerInvocationExecutionAuthorization() {
        let input = SkillInvocation.boundedCEGIS(
            binary: URL(fileURLWithPath: "/usr/bin/true"), argumentPrefix: [], domain: 0...2,
            maximumNodes: 3, executionAuthorized: false
        )
        XCTAssertThrowsError(try SkillExecutor.execute(input)) { error in
            XCTAssertEqual(error as? SkillExecutionError, .executionAuthorizationRequired)
        }
    }

    func testDependencyAnalysisSkillCategorizesFrameworksAndLibraries() throws {
        var facts = recoveryProjectFacts()
        facts.dependencies = [
            "/System/Library/Frameworks/Foundation.framework/Foundation",
            "/System/Library/Frameworks/UIKit.framework/UIKit",
            "/System/Library/PrivateFrameworks/AppSupport.framework/AppSupport",
            "/usr/lib/libobjc.A.dylib",
            "/usr/lib/libc++.1.dylib",
            "@rpath/CustomModule.framework/CustomModule",
            "/opt/homebrew/lib/libunusual.dylib"
        ]
        guard case .dependencyAssessment(let assessment) = try SkillExecutor.execute(.dependencyAnalysis(facts)) else {
            return XCTFail("Unexpected output type for dependency-analysis")
        }
        XCTAssertEqual(assessment.totalCount, 7)
        XCTAssertEqual(assessment.systemFrameworks.count, 2)
        XCTAssertEqual(assessment.privateFrameworks.count, 1)
        XCTAssertEqual(assessment.systemLibraries.count, 2)
        XCTAssertEqual(assessment.embeddedFrameworks.count, 1)
        XCTAssertEqual(assessment.otherDependencies.count, 1)
        XCTAssertTrue(assessment.hasPrivateFrameworks)
        XCTAssertEqual(assessment.privateFrameworkNames, ["AppSupport"])
        XCTAssertFalse(assessment.canonicalDigest.isEmpty)
    }

    func testEncryptionInspectionSkillEvaluatesFairPlayDRMStatus() throws {
        var encryptedFacts = recoveryProjectFacts()
        encryptedFacts.encrypted = true
        encryptedFacts.warnings = ["检测到 Mach-O cryptid=1；加密代码区可能导致反汇编和伪代码不可靠。"]

        guard case .encryptionAssessment(let encryptedAssessment) = try SkillExecutor.execute(.encryptionInspection(encryptedFacts)) else {
            return XCTFail("Unexpected output type for encryption-inspection")
        }
        XCTAssertTrue(encryptedAssessment.isEncrypted)
        XCTAssertEqual(encryptedAssessment.cryptID, 1)
        XCTAssertTrue(encryptedAssessment.impactAssessment.contains("FairPlay DRM"))
        XCTAssertEqual(encryptedAssessment.warnings.count, 1)

        var unencryptedFacts = recoveryProjectFacts()
        unencryptedFacts.encrypted = false

        guard case .encryptionAssessment(let unencryptedAssessment) = try SkillExecutor.execute(.encryptionInspection(unencryptedFacts)) else {
            return XCTFail("Unexpected output type for encryption-inspection")
        }
        XCTAssertFalse(unencryptedAssessment.isEncrypted)
        XCTAssertEqual(unencryptedAssessment.cryptID, 0)
        XCTAssertTrue(unencryptedAssessment.impactAssessment.contains("未加密"))
    }

    func testDifferentialExperimentPlanningSkillProducesMidpointProposals() throws {
        let b1 = makeTrace("r1", "base", ["0"], [TraceEvent(kind: .function, identifier: "0x100")])
        let b2 = makeTrace("r2", "base", ["0"], [TraceEvent(kind: .function, identifier: "0x100")])
        let v1 = makeTrace("r3", "var", ["8"], [TraceEvent(kind: .function, identifier: "0x100"), TraceEvent(kind: .basicBlock, identifier: "0x180")])
        let v2 = makeTrace("r4", "var", ["8"], [TraceEvent(kind: .function, identifier: "0x100"), TraceEvent(kind: .basicBlock, identifier: "0x180")])
        let diff = try DifferentialExecution.compare(baseline: [b1, b2], variant: [v1, v2])
        let request = DifferentialExperimentPlanningRequest(
            projectID: "proj-1",
            binarySHA256: "hash-bin",
            baseline: [b1, b2],
            variant: [v1, v2],
            result: diff,
            sourceEvidenceIDsByRunID: ["r1": "e1", "r2": "e2", "r3": "e3", "r4": "e4"]
        )
        guard case .differentialExperimentPlan(let plan) = try SkillExecutor.execute(.differentialExperimentPlanning(request)) else {
            return XCTFail("Unexpected output type for differential-experiment-planning")
        }
        XCTAssertFalse(plan.proposals.isEmpty)
        XCTAssertTrue(plan.proposals.contains { $0.kind == .numericMidpoint && $0.variant.inputSequence == ["4"] })
    }

    func testGhidraUnsignedBranchConstraintFallbackFailsClosedForNon64BitWithoutZ3() throws {
        let fn = GhidraFunction(
            name: "check_u32",
            entryAddress: "0x1000",
            imageRelativeOffset: "0x1000",
            signature: "int check_u32(uint32_t param_1)",
            bodyBytes: 32,
            thunk: false,
            decompilationStatus: "decompiled",
            calledAddresses: [],
            pseudocode: "int check_u32(uint32_t param_1) { if ((param_1 + 1) == 0) { return 1; } return 0; }"
        )
        XCTAssertThrowsError(
            try SkillExecutor.executeGhidraUnsignedBranchConstraint(
                function: fn,
                branchIndex: 0,
                direction: .conditionTrue,
                domains: ["param_1": 0...10],
                maximumAssignments: 64,
                bitWidth: 32,
                z3AvailableOverride: false
            )
        ) { error in
            XCTAssertEqual(error as? Z3ConstraintSolverError, .unavailable)
        }

        let exec64 = try SkillExecutor.executeGhidraUnsignedBranchConstraint(
            function: fn,
            branchIndex: 0,
            direction: .conditionTrue,
            domains: ["param_1": 0...5],
            maximumAssignments: 64,
            bitWidth: 64,
            z3AvailableOverride: false
        )
        XCTAssertNil(exec64.solverMetadata)
        XCTAssertTrue(exec64.verificationScope.contains("64-bit unsigned bit-vector semantics"))
        XCTAssertTrue(exec64.verificationScope.contains("64-bit fallback"))
    }

    private func makeTrace(_ runID: String, _ conditionID: String, _ inputs: [String], _ events: [TraceEvent]) -> ExecutionTrace {
        ExecutionTrace(runID: runID, experimentID: "exp", conditionID: conditionID,
                       binarySHA256: "hash-bin", imageUUID: "uuid", architecture: "arm64",
                       toolVersion: "tracer/1", inputSequence: inputs,
                       events: events, timestamp: .distantPast)
    }

    private func recoveryProjectFacts() -> FileFacts {
        FileFacts(name: "fixture.ipa", format: "iOS 应用归档", platform: "iOS", bundleIdentifier: "test.fixture",
            architectures: ["arm64"], bytes: 1, sha256: "fixture-hash", imageUUID: nil,
            entryFileOffset: nil, encrypted: false, dependencies: [], resources: [], symbols: [],
            objectiveCClasses: [], objectiveCSelectors: [], warnings: [])
    }
}
