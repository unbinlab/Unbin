import Foundation

// MARK: - Model Turn JSON Parser & Strict Schema (Task 276 / M9b)

enum AgentLoopStepParser {
    private enum FlexibleArgumentValue: Decodable {
        case string(String)
        case null

        init(from decoder: Decoder) throws {
            let container = try decoder.singleValueContainer()
            if container.decodeNil() {
                self = .null
            } else if let str = try? container.decode(String.self) {
                self = .string(str)
            } else if let intVal = try? container.decode(Int.self) {
                self = .string(String(intVal))
            } else if let dblVal = try? container.decode(Double.self) {
                self = .string(String(dblVal))
            } else if let boolVal = try? container.decode(Bool.self) {
                self = .string(boolVal ? "true" : "false")
            } else {
                self = .null
            }
        }
    }

    private struct RawTurnPayload: Decodable {
        var decision: String
        var actionSummary: String?
        var toolName: String?
        var arguments: [String: FlexibleArgumentValue]?
        var finalAnswer: String?
        var abstained: Bool?
        var evidenceRefs: [String]?
        var planSteps: [String]?

        enum CodingKeys: String, CodingKey {
            case decision
            case actionSummary = "action_summary"
            case toolName = "tool_name"
            case arguments
            case finalAnswer = "final_answer"
            case abstained
            case evidenceRefs = "evidence_refs"
            case planSteps = "plan_steps"
        }

        var stringArguments: [String: String] {
            guard let arguments else { return [:] }
            var out: [String: String] = [:]
            for (key, value) in arguments {
                if case .string(let s) = value {
                    out[key] = s
                }
            }
            return out
        }
    }

    /// Strict OpenAI / Codex CLI compatible JSON Schema for single-turn Agent decisions.
    static let agentTurnJSONSchema: String = """
    {
      "type": "object",
      "properties": {
        "decision": {
          "type": "string",
          "enum": ["call_tool", "final_answer"]
        },
        "action_summary": {
          "type": ["string", "null"]
        },
        "tool_name": {
          "type": ["string", "null"]
        },
        "arguments": {
          "type": ["object", "null"],
          "properties": {
            "subdirectory": {"type": ["string", "null"]},
            "query": {"type": ["string", "null"]},
            "limit": {"type": ["string", "null"]},
            "address_or_name": {"type": ["string", "null"]},
            "status_filter": {"type": ["string", "null"]},
            "relative_path": {"type": ["string", "null"]},
            "content": {"type": ["string", "null"]},
            "relative_output_path": {"type": ["string", "null"]},
            "run_non_executing_checks": {"type": ["string", "null"]},
            "relative_source_path": {"type": ["string", "null"]},
            "case_label": {"type": ["string", "null"]},
            "prompt_summary": {"type": ["string", "null"]}
          },
          "required": [
            "subdirectory",
            "query",
            "limit",
            "address_or_name",
            "status_filter",
            "relative_path",
            "content",
            "relative_output_path",
            "run_non_executing_checks",
            "relative_source_path",
            "case_label",
            "prompt_summary"
          ],
          "additionalProperties": false
        },
        "final_answer": {
          "type": ["string", "null"]
        },
        "abstained": {
          "type": ["boolean", "null"]
        },
        "evidence_refs": {
          "type": ["array", "null"],
          "items": {"type": "string"}
        },
        "plan_steps": {
          "type": ["array", "null"],
          "items": {"type": "string"}
        }
      },
      "required": [
        "decision",
        "action_summary",
        "tool_name",
        "arguments",
        "final_answer",
        "abstained",
        "evidence_refs",
        "plan_steps"
      ],
      "additionalProperties": false
    }
    """

    static func parse(_ rawText: String, knownSecrets: [String] = []) throws -> AgentLoopModelDecision {
        try parseTurn(rawText, knownSecrets: knownSecrets).decision
    }

    static func parseTurn(
        _ rawText: String,
        knownSecrets: [String] = []
    ) throws -> (decision: AgentLoopModelDecision, explicitAbstained: Bool?) {
        let cleaned = extractJSONObject(from: rawText)
        guard let data = cleaned.data(using: .utf8) else {
            throw AIProviderError.invalidStructuredOutput("Agent turn response is not valid UTF-8 JSON.")
        }
        let payload: RawTurnPayload
        do {
            payload = try JSONDecoder().decode(RawTurnPayload.self, from: data)
        } catch {
            throw AIProviderError.invalidStructuredOutput("Failed to decode Agent turn JSON: \(error.localizedDescription)")
        }

        let summary = AgentEventSanitizer.sanitizeSummary(
            payload.actionSummary ?? payload.decision,
            knownSecrets: knownSecrets
        )

        switch payload.decision.lowercased() {
        case "call_tool":
            guard let toolName = payload.toolName, !toolName.isEmpty else {
                throw AIProviderError.invalidStructuredOutput("call_tool decision missing tool_name.")
            }
            let action = try mapAction(toolName: toolName, arguments: payload.stringArguments)
            return (.callTool(action: action, actionSummary: summary, planSteps: payload.planSteps), nil)
        case "final_answer":
            let answer = AgentEventSanitizer.sanitizeSummary(
                payload.finalAnswer ?? "",
                knownSecrets: knownSecrets,
                maxLength: 4096
            )
            guard !answer.isEmpty else {
                throw AIProviderError.invalidStructuredOutput("final_answer decision missing final_answer.")
            }
            return (.finalAnswer(answer: answer, actionSummary: summary, evidenceRefs: payload.evidenceRefs ?? []), payload.abstained)
        default:
            throw AIProviderError.invalidStructuredOutput("Unsupported Agent decision '\(payload.decision)'.")
        }
    }

    private static func mapAction(toolName: String, arguments: [String: String]) throws -> ProjectAgentAction {
        switch toolName {
        case "project.overview":
            return .projectOverview
        case "project.list_artifacts":
            return .listProjectArtifacts(subdirectory: arguments["subdirectory"])
        case "static.inspect_facts":
            return .inspectStaticFacts
        case "static.inspect_format":
            return .inspectTargetFormat
        case "evidence.search_functions":
            let limit = Int(arguments["limit"] ?? "20") ?? 20
            return .searchFunctions(query: arguments["query"] ?? "", limit: max(1, min(limit, 100)))
        case "evidence.get_function_detail":
            guard let target = arguments["address_or_name"], !target.isEmpty else {
                throw AIProviderError.invalidStructuredOutput("evidence.get_function_detail requires address_or_name.")
            }
            return .getFunctionDetail(addressOrName: target)
        case "evidence.get_call_graph":
            guard let target = arguments["address_or_name"], !target.isEmpty else {
                throw AIProviderError.invalidStructuredOutput("evidence.get_call_graph requires address_or_name.")
            }
            return .getCallGraph(addressOrName: target)
        case "evidence.list_unknowns":
            return .listUnknowns(statusFilter: arguments["status_filter"])
        case "source.inspect_delivery_plan":
            return .inspectSourceDeliveryPlan
        case "source.write_candidate_note":
            guard let path = arguments["relative_path"], let content = arguments["content"] else {
                throw AIProviderError.invalidStructuredOutput("source.write_candidate_note requires relative_path and content.")
            }
            return .writeCandidateNote(relativePath: path, content: content)
        case "source.export_zip":
            guard let path = arguments["relative_output_path"] else {
                throw AIProviderError.invalidStructuredOutput("source.export_zip requires relative_output_path.")
            }
            let runChecks = arguments["run_non_executing_checks"]?.lowercased() != "false"
            return .exportSourceZip(relativeOutputPath: path, runNonExecutingChecks: runChecks)
        case "build.evaluate_cross_feasibility":
            return .evaluateCrossBuildFeasibility
        case "build.run_controlled_syntax_check":
            guard let path = arguments["relative_source_path"] else {
                throw AIProviderError.invalidStructuredOutput("build.run_controlled_syntax_check requires relative_source_path.")
            }
            return .runControlledSyntaxCheck(relativeSourcePath: path)
        case "diff.run_bounded_differential":
            guard let label = arguments["case_label"] else {
                throw AIProviderError.invalidStructuredOutput("diff.run_bounded_differential requires case_label.")
            }
            return .runBoundedDifferential(caseLabel: label)
        case "evidence.export_bundle":
            guard let path = arguments["relative_output_path"] else {
                throw AIProviderError.invalidStructuredOutput("evidence.export_bundle requires relative_output_path.")
            }
            return .exportEvidenceBundle(relativeOutputPath: path)
        case "ai.request_remote_review":
            guard let prompt = arguments["prompt_summary"] else {
                throw AIProviderError.invalidStructuredOutput("ai.request_remote_review requires prompt_summary.")
            }
            return .requestRemoteReview(promptSummary: prompt)
        default:
            throw AIProviderError.invalidStructuredOutput("Unknown Agent tool '\(toolName)'.")
        }
    }

    private static func extractJSONObject(from text: String) -> String {
        let candidates = AIStructuredOutputValidator.extractJSONObjectCandidates(from: text)
        if let preferred = candidates.first(where: { candidate in
            guard let data = candidate.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return false }
            return obj["decision"] != nil
        }) {
            return preferred
        }
        if let first = candidates.first {
            return first
        }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

extension AgentLoopRuntime {
    static var agentTurnJSONSchema: String {
        AgentLoopStepParser.agentTurnJSONSchema
    }
}
