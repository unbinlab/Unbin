import Foundation
import CryptoKit

/// A replayable record of one bounded learning experiment; no target is executed on replay.
struct ActiveAutomataArtifact: Codable, Equatable, Sendable {
    var schemaVersion: Int = 1
    var projectID: String
    var binarySHA256: String
    var experimentID: String
    var alphabet: [String]
    var maximumQueries: Int
    var maximumStates: Int
    var maximumCounterexamples: Int
    var equivalenceDepth: Int
    var argumentPrefix: [String] = []
    var perQueryTimeout: TimeInterval = 5
    var result: ActiveAutomataSkillResult

    var experimentDigest: String {
        SHA256.hash(data: Data(experimentID.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    var observedEvidenceID: String { "automata-observed-\(experimentDigest)" }
    var derivedEvidenceID: String { "automata-model-\(experimentDigest)" }
    func observationDigest() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return SHA256.hash(data: try encoder.encode(result.observations)).map { String(format: "%02x", $0) }.joined()
    }

    func validateByReplay() throws {
        guard schemaVersion == 1, !projectID.isEmpty, !experimentID.isEmpty,
              binarySHA256.count == 64,
              binarySHA256.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              result.observations.count <= maximumQueries, argumentPrefix.count <= 32,
              argumentPrefix.allSatisfy({ $0.utf8.count <= 4_096 && !$0.utf8.contains(0) }),
              perQueryTimeout.isFinite, perQueryTimeout > 0, perQueryTimeout <= 30,
              result.isValid else {
            throw ActiveAutomataArtifactError.invalidArtifact
        }
        var responses: [[String]: [String]] = [:]
        for observation in result.observations {
            guard responses.updateValue(observation.outputSequence, forKey: observation.inputSequence) == nil else {
                throw ActiveAutomataArtifactError.invalidArtifact
            }
        }
        let replayed = try ActiveAutomataLearningSkill.learn(alphabet: alphabet,
            maximumQueries: maximumQueries, maximumStates: maximumStates,
            maximumCounterexamples: maximumCounterexamples, equivalenceDepth: equivalenceDepth,
            runtimeAuthorized: true) { sequence in
                guard let output = responses[sequence] else { throw ActiveAutomataArtifactError.missingObservation }
                return output
            }
        guard replayed == result else { throw ActiveAutomataArtifactError.mismatchedResult }
    }
}

enum ActiveAutomataArtifactError: Error, Equatable {
    case invalidArtifact
    case missingObservation
    case mismatchedResult
}
