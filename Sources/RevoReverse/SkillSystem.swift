import Foundation

struct SkillManifest: Codable, Equatable, Identifiable {
    var id: String
    var version: String
    var description: String
    var signalTriggers: [String]
    var preconditions: [String]
    var requiredTools: [String]
    var inputSchema: [String: String]
    var outputSchema: [String: String]
    var executionStrategy: String
    var costEstimate: String
    var timeoutSeconds: Int
    var errorHandling: String
    var validationRule: String
    var minimumTest: String
    var requiresRuntimeAuthorization: Bool
}

enum SkillRegistryError: LocalizedError, Equatable {
    case missingManifest(String)
    case invalidManifest(String)
    case duplicateID(String)

    var errorDescription: String? {
        switch self {
        case .missingManifest(let id): "Skill \(id) 缺少 SKILL.md 或 manifest.json。"
        case .invalidManifest(let id): "Skill \(id) 的 Manifest 缺少必需的机器可读字段。"
        case .duplicateID(let id): "Skill ID 重复：\(id)"
        }
    }
}

struct SkillRegistry {
    let manifests: [SkillManifest]

    init(directory: URL) throws {
        let folders = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.isDirectoryKey])
            .filter { (try? $0.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        var loaded: [SkillManifest] = []
        for folder in folders {
            let manifestURL = folder.appendingPathComponent("manifest.json")
            let skillURL = folder.appendingPathComponent("SKILL.md")
            guard FileManager.default.fileExists(atPath: manifestURL.path), FileManager.default.fileExists(atPath: skillURL.path) else {
                throw SkillRegistryError.missingManifest(folder.lastPathComponent)
            }
            let manifest = try JSONDecoder().decode(SkillManifest.self, from: Data(contentsOf: manifestURL))
            guard Self.valid(manifest) else { throw SkillRegistryError.invalidManifest(manifest.id) }
            guard !loaded.contains(where: { $0.id == manifest.id }) else { throw SkillRegistryError.duplicateID(manifest.id) }
            loaded.append(manifest)
        }
        self.manifests = loaded
    }

    static var bundledOrSourceDirectory: URL {
        RuntimeResourceLocator.resolveOrFallback(
            bundledRelativePath: "Skills",
            sourceRelativePath: "skills"
        )
    }

    func manifest(for id: String) -> SkillManifest? { manifests.first { $0.id == id } }

    /// Pairs each manifested research Skill with the exact triggers declared by that Skill.
    /// The orchestrator uses these stable keys to avoid dispatching from an ID-only match.
    var availableResearchSkillRoutes: Set<String> {
        var routes = Set<String>()
        for skill in ResearchSkillID.allCases {
            guard let manifest = manifest(for: skill.manifestID) else { continue }
            routes.formUnion(manifest.signalTriggers.map { ResearchSkillID.routeKey(skill: skill, trigger: $0) })
        }
        return routes
    }

    func route(signalTrigger: String) -> [SkillManifest] {
        manifests.filter { $0.signalTriggers.contains(signalTrigger) }
    }

    private static func valid(_ manifest: SkillManifest) -> Bool {
        !manifest.id.isEmpty && !manifest.version.isEmpty && !manifest.description.isEmpty &&
        !manifest.signalTriggers.isEmpty && !manifest.preconditions.isEmpty && !manifest.requiredTools.isEmpty &&
        !manifest.inputSchema.isEmpty && !manifest.outputSchema.isEmpty && !manifest.executionStrategy.isEmpty &&
        !manifest.costEstimate.isEmpty && manifest.timeoutSeconds > 0 && !manifest.errorHandling.isEmpty &&
        !manifest.validationRule.isEmpty && !manifest.minimumTest.isEmpty
    }
}

enum SkillInvocation: Codable {
    case ipaIntake(URL)
    case resourceDiscovery(FileFacts)
    case binaryArchitectureDetection(FileFacts)
    case machOMetadata(URL)
    case objectiveCMetadata(URL)
    case objectiveCMetadataFacts(FileFacts)
    case ghidraFunctionRecovery(binary: URL, outputDirectory: URL, functionLimit: Int)
    case functionPrioritization(functions: [GhidraFunction], targetTerms: [String], limit: Int?)
    case callGraphAnalysis(GhidraResult)
    case evidenceManagement(EvidenceManagementRequest)
    case aiSemanticAnalysis(SemanticAnalysisRequest)
    case zipPackaging(ZipPackagingRequest)
    case executionDifferential(baseline: [ExecutionTrace], variant: [ExecutionTrace])
    case dynamicSlice(events: [DynamicTraceEvent], edges: [DynamicDependencyEdge], criterionEventID: String, variable: String?)
    case fridaPcodeCorrelation(frida: ExecutionTrace, pcode: PcodePathObservation)
    case boundedConstraint(domains: [String: ClosedRange<UInt64>], constraints: [ConstraintPredicate], maximumAssignments: Int)
    case ghidraBranchConstraint(function: GhidraFunction, branchIndex: Int, direction: BranchDirection,
                                domains: [String: ClosedRange<UInt64>], maximumAssignments: Int, bitWidth: Int = 64)
    case ghidraSignedBitVectorConstraint(function: GhidraFunction, branchIndex: Int, direction: BranchDirection,
                                         domains: [String: ClosedRange<Int64>], bitWidth: Int)
    case boundedCEGIS(binary: URL, argumentPrefix: [String], domain: ClosedRange<Int64>, maximumNodes: Int,
                       initialInputs: [Int64] = [], executionAuthorized: Bool)
    case dependencyAnalysis(FileFacts)
    case encryptionInspection(FileFacts)
    case differentialExperimentPlanning(DifferentialExperimentPlanningRequest)
}

enum SkillOutput: Codable {
    case fileFacts(FileFacts)
    case resourceInventory(ResourceInventory)
    case architectureAssessment(BinaryArchitectureAssessment)
    case objectiveCRecovery(ObjectiveCMetadataResult)
    case ghidraFunctions(GhidraResult)
    case prioritizedFunctions([FunctionPriority])
    case callGraph(CallGraphResult)
    case evidenceRecords([Evidence])
    case semanticAnalysis(SemanticAnalysisResult)
    case zipArchive(ZipPackagingResult)
    case differential(DifferentialResult)
    case dynamicSlice(DynamicSliceResult)
    case fridaPcodeCorrelation(FridaPcodeCorrelationResult)
    case boundedConstraint(ConstraintSolution?)
    case ghidraConstraint(GhidraConstraintExecution)
    case boundedCEGIS(CEGISResult)
    case dependencyAssessment(DependencyAssessment)
    case encryptionAssessment(EncryptionAssessment)
    case differentialExperimentPlan(DifferentialExperimentPlan)
}

struct DifferentialExperimentPlanningRequest: Codable, Equatable, Sendable {
    var projectID: String
    var binarySHA256: String
    var baseline: [ExecutionTrace]
    var variant: [ExecutionTrace]
    var result: DifferentialResult
    var sourceEvidenceIDsByRunID: [String: String]
    var collectionContext: DifferentialCollectionContext? = nil
}

struct ObjectiveCMetadataResult: Codable, Equatable {
    var binarySHA256: String
    var imageUUID: String?
    var architecture: String?
    var classes: [String]
    var selectors: [String]
    var methods: [ObjectiveCMethod]
    var warnings: [String]
}

enum ObjectiveCMetadataSkill {
    static func recover(from facts: FileFacts) throws -> ObjectiveCMetadataResult {
        guard facts.format == "Mach-O" || facts.format == "iOS 应用归档" else {
            throw SkillExecutionError.invalidInputForSkill("objc-metadata-recovery")
        }
        return ObjectiveCMetadataResult(binarySHA256: facts.sha256, imageUUID: facts.imageUUID,
            architecture: facts.architectures.first, classes: facts.objectiveCClasses,
            selectors: facts.objectiveCSelectors, methods: facts.objectiveCMethods,
            warnings: facts.warnings)
    }
}

enum SkillExecutionError: LocalizedError, Equatable {
    case executionAuthorizationRequired
    case asyncExecutorRequired(String)
    case invalidInputForSkill(String)

    var errorDescription: String? {
        switch self {
        case .executionAuthorizationRequired: "此 Skill 会运行参考程序，需要本次明确的执行授权。"
        case .asyncExecutorRequired(let id): "Skill \(id) 需要异步网络执行，请使用 executeAsync。"
        case .invalidInputForSkill(let id): "输入不符合 Skill \(id) 的前置条件。"
        }
    }
}

/// Typed, local executor bindings for manifested Skills. No shell command string is assembled.
enum SkillExecutor {
    static func executeActiveAutomataLearning(alphabet: [String], maximumQueries: Int = 20_000,
                                              maximumStates: Int = 256, maximumCounterexamples: Int = 32,
                                              equivalenceDepth: Int = 6, maximumExecutionTime: TimeInterval = 600,
                                              runtimeAuthorized: Bool,
                                              registry: SkillRegistry,
                                              oracle: @escaping MealyMembershipOracle) throws -> ActiveAutomataSkillResult {
        guard let manifest = registry.route(signalTrigger: "ui.state.unexplored")
            .first(where: { $0.id == "active-automata-learning" }),
              manifest.requiresRuntimeAuthorization else {
            throw SkillRegistryError.missingManifest("active-automata-learning")
        }
        return try ActiveAutomataLearningSkill.learn(alphabet: alphabet,
            maximumQueries: maximumQueries,
            maximumStates: maximumStates, maximumCounterexamples: maximumCounterexamples,
            equivalenceDepth: equivalenceDepth,
            maximumExecutionTime: min(maximumExecutionTime, TimeInterval(manifest.timeoutSeconds)),
            runtimeAuthorized: runtimeAuthorized, oracle: oracle)
    }

    static func execute(_ invocation: SkillInvocation,
                        cancellationToken: ProcessCancellationToken? = nil) throws -> SkillOutput {
        switch invocation {
        case .ipaIntake(let url):
            guard url.pathExtension.lowercased() == "ipa" else { throw SkillExecutionError.invalidInputForSkill("ipa-intake") }
            return .fileFacts(try StaticAnalyzer.inspect(url))
        case .resourceDiscovery(let facts):
            return .resourceInventory(try ResourceDiscoverySkill.inspect(facts))
        case .binaryArchitectureDetection(let facts):
            return .architectureAssessment(try BinaryArchitectureDetectionSkill.assess(facts))
        case .machOMetadata(let url):
            let facts = try StaticAnalyzer.inspect(url)
            guard facts.format == "Mach-O" else { throw SkillExecutionError.invalidInputForSkill("mach-o-metadata") }
            return .fileFacts(facts)
        case .objectiveCMetadata(let url):
            let facts = try StaticAnalyzer.inspect(url)
            return .objectiveCRecovery(try ObjectiveCMetadataSkill.recover(from: facts))
        case .objectiveCMetadataFacts(let facts):
            return .objectiveCRecovery(try ObjectiveCMetadataSkill.recover(from: facts))
        case .ghidraFunctionRecovery(let binary, let outputDirectory, let functionLimit):
            return .ghidraFunctions(try GhidraAdapter.analyze(binary, outputDirectory: outputDirectory,
                functionLimit: functionLimit, cancellationToken: cancellationToken))
        case .functionPrioritization(let functions, let targetTerms, let limit):
            return .prioritizedFunctions(try FunctionPrioritizer.rankCancellable(
                functions, targetTerms: targetTerms, limit: limit, cancellationToken: cancellationToken))
        case .callGraphAnalysis(let analysis):
            return .callGraph(try CallGraphAnalysisSkill.analyzeCancellable(
                analysis, cancellationToken: cancellationToken))
        case .evidenceManagement(let request):
            let combined = try EvidenceManagement.append(existing: request.existing, additions: request.additions)
            return .evidenceRecords(EvidenceManagement.search(combined, query: request.query, kinds: request.kinds))
        case .aiSemanticAnalysis:
            throw SkillExecutionError.asyncExecutorRequired("ai-semantic-analysis")
        case .zipPackaging(let request):
            return .zipArchive(try ZipPackagingSkill.package(request))
        case .executionDifferential(let baseline, let variant):
            return .differential(try DifferentialExecution.compare(baseline: baseline, variant: variant))
        case .dynamicSlice(let events, let edges, let criterionEventID, let variable):
            return .dynamicSlice(try DynamicSlicing.backward(events: events, edges: edges,
                                                              criterionEventID: criterionEventID, variable: variable))
        case .fridaPcodeCorrelation(let frida, let pcode):
            return .fridaPcodeCorrelation(try FridaPcodeCorrelation.correlate(frida: frida, pcode: pcode))
        case .boundedConstraint(let domains, let constraints, let maximumAssignments):
            return .boundedConstraint(try BoundedConstraintSolver(maximumAssignments: maximumAssignments)
                .solve(domains: domains, constraints: constraints))
        case .ghidraBranchConstraint(let function, let branchIndex, let direction, let domains, let maximumAssignments, let bitWidth):
            return .ghidraConstraint(try Self.executeGhidraUnsignedBranchConstraint(
                function: function,
                branchIndex: branchIndex,
                direction: direction,
                domains: domains,
                maximumAssignments: maximumAssignments,
                bitWidth: bitWidth,
                cancellationToken: cancellationToken
            ))
        case .ghidraSignedBitVectorConstraint(let function, let branchIndex, let direction, let domains, let bitWidth):
            let extracted = try GhidraConstraintExtractor.extract(from: function, branchIndex: branchIndex,
                                                                   direction: direction)
            let smtDomains = domains.mapValues { Z3InputDomain.signed(lower: $0.lowerBound, upper: $0.upperBound) }
            let outcome = try Z3ConstraintSolver.solveWithMetadata(domains: smtDomains, constraints: [extracted.predicate],
                semantics: .signedBitVector, bitWidth: bitWidth, cancellationToken: cancellationToken)
            let bound = domains.keys.sorted().compactMap { name -> String? in
                guard let range = domains[name] else { return nil }
                return "\(name)=\(range.lowerBound)...\(range.upperBound)"
            }.joined(separator: ", ")
            return .ghidraConstraint(GhidraConstraintExecution(extracted: extracted, solution: outcome.solution,
                verificationScope: "Ghidra decompiler condition; \(bitWidth)-bit signed bit-vector semantics; finite input domain {\(bound)}; solver: \(outcome.solverMetadata.method); candidate must be executed against the reference target.",
                solverMetadata: outcome.solverMetadata))
        case .boundedCEGIS(let binary, let argumentPrefix, let domain, let maximumNodes, let initialInputs, let executionAuthorized):
            guard executionAuthorized else { throw SkillExecutionError.executionAuthorizationRequired }
            let synthesizer = try BoundedCEGIS(maximumNodes: maximumNodes)
            let deadline = ProcessInfo.processInfo.systemUptime + synthesizer.maximumExecutionTime
            let result = try synthesizer.synthesize(domain: domain, initialInputs: initialInputs,
                cancellationToken: cancellationToken) { input in
                let remaining = deadline - ProcessInfo.processInfo.systemUptime
                guard remaining > 0 else { throw CEGISError.executionTimeBudgetExceeded }
                let execution = try ProcessRunner.run(binary.path, argumentPrefix + [String(input)],
                    timeout: min(10, remaining), environment: ["LLVM_PROFILE_FILE": "/dev/null"],
                    cancellationToken: cancellationToken,
                    monitorOwnerDeath: true)
                guard execution.status == 0,
                      let output = Int64(execution.stdout.trimmingCharacters(in: .whitespacesAndNewlines)) else {
                    throw SkillExecutionError.invalidInputForSkill("bounded-cegis-reference-executable")
                }
                return output
            }
            return .boundedCEGIS(result)
        case .dependencyAnalysis(let facts):
            return .dependencyAssessment(try DependencyAnalysisSkill.analyze(from: facts))
        case .encryptionInspection(let facts):
            return .encryptionAssessment(try EncryptionInspectionSkill.inspect(from: facts))
        case .differentialExperimentPlanning(let request):
            let plan = ExperimentPlanner.plan(
                projectID: request.projectID,
                binarySHA256: request.binarySHA256,
                baseline: request.baseline,
                variant: request.variant,
                result: request.result,
                sourceEvidenceIDsByRunID: request.sourceEvidenceIDsByRunID,
                collectionContext: request.collectionContext
            )
            return .differentialExperimentPlan(plan)
        }
    }

    static func executeAsync(_ invocation: SkillInvocation, session: URLSession? = nil,
                             credentialLookup: SemanticAnalysisSkill.CredentialLookup? = nil,
                             onCompleteSemanticResponse: (@MainActor (Data) throws -> Void)? = nil) async throws -> SkillOutput {
        if case .aiSemanticAnalysis(let request) = invocation {
            return .semanticAnalysis(try await SemanticAnalysisSkill.analyze(request, session: session,
                credentialLookup: credentialLookup, onCompleteResponseReceived: onCompleteSemanticResponse))
        }
        return try execute(invocation)
    }

    static func executeGhidraUnsignedBranchConstraint(
        function: GhidraFunction,
        branchIndex: Int,
        direction: BranchDirection,
        domains: [String: ClosedRange<UInt64>],
        maximumAssignments: Int,
        bitWidth: Int,
        cancellationToken: ProcessCancellationToken? = nil,
        z3AvailableOverride: Bool? = nil
    ) throws -> GhidraConstraintExecution {
        let extracted = try GhidraConstraintExtractor.extract(
            from: function,
            branchIndex: branchIndex,
            direction: direction
        )
        let smtDomains = domains.mapValues { Z3InputDomain.unsigned(lower: $0.lowerBound, upper: $0.upperBound) }
        let solution: ConstraintSolution?
        let solverMetadata: ConstraintSolverRunMetadata?
        let useZ3 = z3AvailableOverride ?? Z3ConstraintSolver.isAvailable()
        if useZ3 {
            let outcome = try Z3ConstraintSolver.solveWithMetadata(
                domains: smtDomains,
                constraints: [extracted.predicate],
                semantics: .unsignedBitVector,
                bitWidth: bitWidth,
                cancellationToken: cancellationToken
            )
            solution = outcome.solution
            solverMetadata = outcome.solverMetadata
        } else {
            guard bitWidth == 64 else {
                throw Z3ConstraintSolverError.unavailable
            }
            solution = try BoundedConstraintSolver(maximumAssignments: maximumAssignments)
                .solve(domains: domains, constraints: [extracted.predicate])
            solverMetadata = nil
        }
        let bound = domains.keys.sorted().compactMap { name -> String? in
            guard let range = domains[name] else { return nil }
            return "\(name)=\(range.lowerBound)...\(range.upperBound)"
        }.joined(separator: ", ")
        let solverLabel = solverMetadata?.method ?? "bounded enumeration (64-bit fallback, max \(maximumAssignments) assignments)"
        return GhidraConstraintExecution(
            extracted: extracted,
            solution: solution,
            verificationScope: "Ghidra decompiler condition; \(bitWidth)-bit unsigned bit-vector semantics; finite input domain {\(bound)}; solver: \(solverLabel); candidate must be executed against the reference target.",
            solverMetadata: solverMetadata
        )
    }
}
