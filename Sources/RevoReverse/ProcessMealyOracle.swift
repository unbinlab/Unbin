import Foundation

/// Runs one resettable oracle process per query. The executable receives a JSON string array
/// as its last argument and must print a JSON string array. This adapter is not a sandbox.
struct ProcessMealyOracle {
    let executable: URL
    let arguments: [String]
    let timeout: TimeInterval
    let executionAuthorized: Bool

    func query(_ inputs: [String], cancellationToken: ProcessCancellationToken? = nil) throws -> [String] {
        guard executionAuthorized else { throw SkillExecutionError.executionAuthorizationRequired }
        guard timeout.isFinite, timeout > 0, timeout <= 30,
              inputs.count <= 4_096, inputs.allSatisfy({ $0.utf8.count <= 4_096 && !$0.utf8.contains(0) }) else {
            throw ActiveLearningError.invalidBounds
        }
        let encoded = try JSONEncoder().encode(inputs)
        guard encoded.count <= 1_048_576, let argument = String(data: encoded, encoding: .utf8) else {
            throw ActiveLearningError.observationLimitExceeded
        }
        let result = try ProcessRunner.run(executable.path, arguments + [argument], timeout: timeout,
                                           cancellationToken: cancellationToken, outputLimitPerStream: 1_048_576,
                                           monitorOwnerDeath: true)
        guard result.status == 0, result.stdoutData.count <= 1_048_576,
              let outputs = try? JSONDecoder().decode([String].self, from: result.stdoutData),
              outputs.count == inputs.count, outputs.allSatisfy({ $0.utf8.count <= 4_096 }) else {
            throw ActiveLearningError.observationLimitExceeded
        }
        return outputs
    }
}
