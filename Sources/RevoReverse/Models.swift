import Foundation

enum StudyDepth: String, Codable, CaseIterable, Identifiable {
    case quick = "Quick"
    case standard = "Standard"
    case deep = "Deep"
    var id: String { rawValue }
}

enum TaskState: String, Codable {
    case queued, running, paused, completed, failed, cancelled
}

enum EvidenceKind: String, Codable {
    case observed = "Observed"
    case derived = "Derived"
    case inferred = "Inferred"
    case verified = "Verified"
    case unresolved = "Unresolved"
}

struct FileFacts: Codable, Equatable {
    var name: String
    var format: String
    var platform: String
    var bundleIdentifier: String?
    var architectures: [String]
    var bytes: Int64
    var sha256: String
    /// SHA-256 of an IPA's extracted main executable. `sha256` remains the container hash.
    var executableSHA256: String?
    var imageUUID: String?
    var entryFileOffset: UInt64?
    var encrypted: Bool?
    var dependencies: [String]
    var resources: [String]
    var symbols: [String]
    var objectiveCClasses: [String]
    var objectiveCSelectors: [String]
    var objectiveCMethods: [ObjectiveCMethod]
    var objectiveCCategories: [String]
    var objectiveCProtocols: [String]
    var swiftTypes: [String]
    var loadCommands: [String]
    var entitlements: [String: String]
    var infoPlistSummary: [String: String]
    var warnings: [String]

    init(name: String, format: String, platform: String, bundleIdentifier: String?, architectures: [String], bytes: Int64,
         sha256: String, executableSHA256: String? = nil, imageUUID: String?, entryFileOffset: UInt64?, encrypted: Bool?, dependencies: [String],
         resources: [String], symbols: [String], objectiveCClasses: [String], objectiveCSelectors: [String],
         objectiveCMethods: [ObjectiveCMethod] = [], objectiveCCategories: [String] = [],
         objectiveCProtocols: [String] = [], swiftTypes: [String] = [], loadCommands: [String] = [],
         entitlements: [String: String] = [:], infoPlistSummary: [String: String] = [:], warnings: [String]) {
        self.name = name
        self.format = format
        self.platform = platform
        self.bundleIdentifier = bundleIdentifier
        self.architectures = architectures
        self.bytes = bytes
        self.sha256 = sha256
        self.executableSHA256 = executableSHA256
        self.imageUUID = imageUUID
        self.entryFileOffset = entryFileOffset
        self.encrypted = encrypted
        self.dependencies = dependencies
        self.resources = resources
        self.symbols = symbols
        self.objectiveCClasses = objectiveCClasses
        self.objectiveCSelectors = objectiveCSelectors
        self.objectiveCMethods = objectiveCMethods
        self.objectiveCCategories = objectiveCCategories
        self.objectiveCProtocols = objectiveCProtocols
        self.swiftTypes = swiftTypes
        self.loadCommands = loadCommands
        self.entitlements = entitlements
        self.infoPlistSummary = infoPlistSummary
        self.warnings = warnings
    }

    private enum CodingKeys: String, CodingKey {
        case name, format, platform, bundleIdentifier, architectures, bytes, sha256, executableSHA256, imageUUID, entryFileOffset
        case encrypted, dependencies, resources, symbols, objectiveCClasses, objectiveCSelectors, objectiveCMethods
        case objectiveCCategories, objectiveCProtocols, swiftTypes, loadCommands, entitlements, infoPlistSummary, warnings
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        name = try values.decode(String.self, forKey: .name)
        format = try values.decode(String.self, forKey: .format)
        platform = try values.decode(String.self, forKey: .platform)
        bundleIdentifier = try values.decodeIfPresent(String.self, forKey: .bundleIdentifier)
        architectures = try values.decodeIfPresent([String].self, forKey: .architectures) ?? []
        bytes = try values.decodeIfPresent(Int64.self, forKey: .bytes) ?? 0
        sha256 = try values.decodeIfPresent(String.self, forKey: .sha256) ?? ""
        executableSHA256 = try values.decodeIfPresent(String.self, forKey: .executableSHA256)
        imageUUID = try values.decodeIfPresent(String.self, forKey: .imageUUID)
        entryFileOffset = try values.decodeIfPresent(UInt64.self, forKey: .entryFileOffset)
        encrypted = try values.decodeIfPresent(Bool.self, forKey: .encrypted)
        dependencies = try values.decodeIfPresent([String].self, forKey: .dependencies) ?? []
        resources = try values.decodeIfPresent([String].self, forKey: .resources) ?? []
        symbols = try values.decodeIfPresent([String].self, forKey: .symbols) ?? []
        objectiveCClasses = try values.decodeIfPresent([String].self, forKey: .objectiveCClasses) ?? []
        objectiveCSelectors = try values.decodeIfPresent([String].self, forKey: .objectiveCSelectors) ?? []
        objectiveCMethods = try values.decodeIfPresent([ObjectiveCMethod].self, forKey: .objectiveCMethods) ?? []
        objectiveCCategories = try values.decodeIfPresent([String].self, forKey: .objectiveCCategories) ?? []
        objectiveCProtocols = try values.decodeIfPresent([String].self, forKey: .objectiveCProtocols) ?? []
        swiftTypes = try values.decodeIfPresent([String].self, forKey: .swiftTypes) ?? []
        loadCommands = try values.decodeIfPresent([String].self, forKey: .loadCommands) ?? []
        entitlements = try values.decodeIfPresent([String: String].self, forKey: .entitlements) ?? [:]
        infoPlistSummary = try values.decodeIfPresent([String: String].self, forKey: .infoPlistSummary) ?? [:]
        warnings = try values.decodeIfPresent([String].self, forKey: .warnings) ?? []
    }

    func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(name, forKey: .name)
        try values.encode(format, forKey: .format)
        try values.encode(platform, forKey: .platform)
        try values.encodeIfPresent(bundleIdentifier, forKey: .bundleIdentifier)
        try values.encode(architectures, forKey: .architectures)
        try values.encode(bytes, forKey: .bytes)
        try values.encode(sha256, forKey: .sha256)
        try values.encodeIfPresent(executableSHA256, forKey: .executableSHA256)
        try values.encodeIfPresent(imageUUID, forKey: .imageUUID)
        try values.encodeIfPresent(entryFileOffset, forKey: .entryFileOffset)
        try values.encodeIfPresent(encrypted, forKey: .encrypted)
        try values.encode(dependencies, forKey: .dependencies)
        try values.encode(resources, forKey: .resources)
        try values.encode(symbols, forKey: .symbols)
        try values.encode(objectiveCClasses, forKey: .objectiveCClasses)
        try values.encode(objectiveCSelectors, forKey: .objectiveCSelectors)
        try values.encode(objectiveCMethods, forKey: .objectiveCMethods)
        try values.encode(objectiveCCategories, forKey: .objectiveCCategories)
        try values.encode(objectiveCProtocols, forKey: .objectiveCProtocols)
        try values.encode(swiftTypes, forKey: .swiftTypes)
        try values.encode(loadCommands, forKey: .loadCommands)
        try values.encode(entitlements, forKey: .entitlements)
        try values.encode(infoPlistSummary, forKey: .infoPlistSummary)
        try values.encode(warnings, forKey: .warnings)
    }
}

struct ObjectiveCMethod: Codable, Equatable, Identifiable {
    var className: String
    var selector: String
    var preferredAddress: String
    var imageRelativeOffset: String?
    var id: String { "\(className).\(selector).\(preferredAddress)" }
}

struct Evidence: Codable, Identifiable {
    var id: String = UUID().uuidString
    var kind: EvidenceKind
    var title: String
    var detail: String
    var source: String
    var timestamp: Date = .now
    var provenance: EvidenceProvenance?
}

struct EvidenceProvenance: Codable, Equatable {
    var projectID: String?
    var binarySHA256: String?
    var imageUUID: String?
    var architecture: String?
    var tool: String?
    var toolVersion: String?
    var experimentID: String?
    var executionRunID: String?
    var imageRelativeOffset: String?
    var relatedEvidenceIDs: [String]
    var verificationScope: String?
    var modelTokenUsage: SemanticTokenUsage?
    var promptSHA256: String?
    var requestSHA256: String?
    var analysisSliceSHA256: String?

    init(projectID: String? = nil, binarySHA256: String? = nil, imageUUID: String? = nil,
         architecture: String? = nil, tool: String? = nil, toolVersion: String? = nil,
         experimentID: String? = nil, executionRunID: String? = nil, imageRelativeOffset: String? = nil,
         relatedEvidenceIDs: [String] = [], verificationScope: String? = nil,
         modelTokenUsage: SemanticTokenUsage? = nil, promptSHA256: String? = nil,
         requestSHA256: String? = nil, analysisSliceSHA256: String? = nil) {
        self.projectID = projectID
        self.binarySHA256 = binarySHA256
        self.imageUUID = imageUUID
        self.architecture = architecture
        self.tool = tool
        self.toolVersion = toolVersion
        self.experimentID = experimentID
        self.executionRunID = executionRunID
        self.imageRelativeOffset = imageRelativeOffset
        self.relatedEvidenceIDs = relatedEvidenceIDs
        self.verificationScope = verificationScope
        self.modelTokenUsage = modelTokenUsage
        self.promptSHA256 = promptSHA256
        self.requestSHA256 = requestSHA256
        self.analysisSliceSHA256 = analysisSliceSHA256
    }
}

/// Token counts reported by a model provider. Missing counts stay nil; estimates are never
/// presented as billed or provider-confirmed usage.
struct SemanticTokenUsage: Codable, Equatable, Sendable {
    var inputTokens: Int?
    var outputTokens: Int?
    var totalTokens: Int?
    var cachedInputTokens: Int?
    var reportingProtocol: String

    init(inputTokens: Int? = nil, outputTokens: Int? = nil, totalTokens: Int? = nil,
         cachedInputTokens: Int? = nil, reportingProtocol: String) {
        self.inputTokens = inputTokens
        self.outputTokens = outputTokens
        self.totalTokens = totalTokens
        self.cachedInputTokens = cachedInputTokens
        self.reportingProtocol = reportingProtocol
    }

    var hasCounts: Bool {
        inputTokens != nil || outputTokens != nil || totalTokens != nil || cachedInputTokens != nil
    }
}

struct StudyProject: Codable, Identifiable {
    var id: String
    var name: String
    var originalName: String
    var sourcePath: String
    var createdAt: Date
    var updatedAt: Date
    var state: TaskState
    var depth: StudyDepth
    var reconstructionMode: ReconstructionPipelineMode? = nil
    var stage: String
    var stageDetail: String
    var completedStages: [String]
    var facts: FileFacts?
    var evidence: [Evidence]
    var error: String?
    var exportPath: String?
    var orchestrationState: ResearchOrchestratorState? = nil
}

struct ProjectSummary: Identifiable {
    let id: String
    let name: String
    let state: TaskState
    let updatedAt: Date
}
