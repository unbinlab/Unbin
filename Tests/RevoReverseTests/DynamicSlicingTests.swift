import XCTest
@testable import RevoReverse

final class DynamicSlicingTests: XCTestCase {
    func testRejectsOverwrittenDataDependencyAndAcceptsLatestWrite() throws {
        let events = [event("old", 1, "0x100", reads: [], writes: ["x"]),
                      event("new", 2, "0x104", reads: [], writes: ["x"]),
                      event("read", 3, "0x108", reads: ["x"], writes: ["y"])]
        let stale = DynamicDependencyEdge(sourceEventID: "old", targetEventID: "read", kind: .data, variable: "x")
        XCTAssertThrowsError(try DynamicSlicing.backward(events: events, edges: [stale], criterionEventID: "read")) {
            XCTAssertEqual($0 as? DynamicSliceError, .invalidDataDependency("x"))
        }
        let current = DynamicDependencyEdge(sourceEventID: "new", targetEventID: "read", kind: .data, variable: "x")
        let result = try DynamicSlicing.backward(events: events, edges: [current], criterionEventID: "read")
        XCTAssertEqual(result.includedEventIDs, ["new", "read"])
    }
    func testBackwardSliceFollowsObservedDataAndControlDependenciesOnly() throws {
        let events = [
            event("e1", 1, "0x100", reads: ["touch.x"], writes: ["input.touch"]),
            event("e2", 2, "0x200", reads: ["input.touch"], writes: ["branch.touch"]),
            event("e3", 3, "0x300", reads: ["rope.attached"], writes: ["rope.broken"]),
            event("e4", 4, "0x400", reads: ["rope.broken"], writes: ["sprite.visible"]),
            event("e5", 5, "0x500", reads: ["audio.enabled"], writes: ["audio.played"])
        ]
        let edges = [
            DynamicDependencyEdge(sourceEventID: "e1", targetEventID: "e2", kind: .data, variable: "input.touch"),
            DynamicDependencyEdge(sourceEventID: "e2", targetEventID: "e3", kind: .control, variable: "branch.touch"),
            DynamicDependencyEdge(sourceEventID: "e3", targetEventID: "e4", kind: .data, variable: "rope.broken")
        ]

        let result = try DynamicSlicing.backward(events: events, edges: edges,
                                                  criterionEventID: "e4", variable: "sprite.visible")
        XCTAssertEqual(result.includedEventIDs, ["e1", "e2", "e3", "e4"])
        XCTAssertEqual(result.dataDependencyCount, 2)
        XCTAssertEqual(result.controlDependencyCount, 1)
        XCTAssertFalse(result.includedEventIDs.contains("e5"))
        XCTAssertEqual(result.dependencyEdges, edges)
    }

    func testRejectsMissingAndForwardInTimeDependencyEvidence() throws {
        let events = [event("before", 1, "0x100", reads: [], writes: ["x"]),
                      event("after", 2, "0x200", reads: ["x"], writes: ["y"])]
        let forward = DynamicDependencyEdge(sourceEventID: "after", targetEventID: "before", kind: .data, variable: "y")
        XCTAssertThrowsError(try DynamicSlicing.backward(events: events, edges: [forward], criterionEventID: "after")) {
            XCTAssertEqual($0 as? DynamicSliceError, .eventOrderInvalid("before"))
        }
        let missing = DynamicDependencyEdge(sourceEventID: "ghost", targetEventID: "after", kind: .data, variable: "x")
        XCTAssertThrowsError(try DynamicSlicing.backward(events: events, edges: [missing], criterionEventID: "after")) {
            XCTAssertEqual($0 as? DynamicSliceError, .missingEvent("ghost"))
        }
        let falseData = DynamicDependencyEdge(sourceEventID: "before", targetEventID: "after", kind: .data, variable: "unwritten")
        XCTAssertThrowsError(try DynamicSlicing.backward(events: events, edges: [falseData], criterionEventID: "after")) {
            XCTAssertEqual($0 as? DynamicSliceError, .invalidDataDependency("unwritten"))
        }
    }

    func testDynamicSliceResultToMermaidAndDot() throws {
        let events = [
            event("e1", 1, "0x100", reads: ["touch.x"], writes: ["input.touch"]),
            event("e2", 2, "0x200", reads: ["input.touch"], writes: ["branch.touch"]),
            event("e3", 3, "0x300", reads: ["rope.attached"], writes: ["rope.broken"]),
            event("e4", 4, "0x400", reads: ["rope.broken"], writes: ["sprite.visible"])
        ]
        let edges = [
            DynamicDependencyEdge(sourceEventID: "e1", targetEventID: "e2", kind: .data, variable: "input.touch"),
            DynamicDependencyEdge(sourceEventID: "e2", targetEventID: "e3", kind: .control, variable: "branch.touch"),
            DynamicDependencyEdge(sourceEventID: "e3", targetEventID: "e4", kind: .data, variable: "rope.broken")
        ]
        let result = try DynamicSlicing.backward(events: events, edges: edges,
                                                 criterionEventID: "e4", variable: "sprite.visible")

        let mermaid = result.toMermaid()
        XCTAssertTrue(mermaid.hasPrefix("flowchart TD"), "Must start with flowchart TD")
        XCTAssertTrue(mermaid.contains("🎯 CRITERION(sprite.visible) #4"), "Must mark criterion event with variable")
        XCTAssertTrue(mermaid.contains("style ev_4 stroke:#e11d48"), "Must style criterion event node")
        XCTAssertTrue(mermaid.contains("-->|\"data (input.touch)\"|"), "Must include data dependency edge label")
        XCTAssertTrue(mermaid.contains("-.->|\"ctrl (branch.touch)\"|"), "Must include control dependency edge label")
        XCTAssertTrue(mermaid.contains("-->|\"data (rope.broken)\"|"), "Must include data dependency edge label")

        let dot = result.toDot()
        XCTAssertTrue(dot.hasPrefix("digraph DynamicSlice {"))
        XCTAssertTrue(dot.contains("[CRITERION] #4"))
        XCTAssertTrue(dot.contains("color=\"#e11d48\""))
        XCTAssertTrue(dot.contains("[data: input.touch]"))
        XCTAssertTrue(dot.contains("style=dashed"))

        // Test empty slice
        let emptyResult = DynamicSliceResult(criterionEventID: "none", criterionVariable: nil,
                                             includedEventIDs: [], includedEvents: [],
                                             dependencyEdges: [], dataDependencyCount: 0,
                                             controlDependencyCount: 0)
        XCTAssertEqual(emptyResult.toMermaid(), "flowchart TD\n    empty[\"(无切片事件)\"]")
        XCTAssertEqual(emptyResult.toDot(), "digraph DynamicSlice {\n    empty [label=\"(empty)\"];\n}")
    }

    func testDynamicSliceResultToMermaidTruncation() throws {
        let events = [
            event("e1", 1, "0x100", reads: [], writes: ["x"]),
            event("e2", 2, "0x200", reads: ["x"], writes: ["y"]),
            event("e3", 3, "0x300", reads: ["y"], writes: ["z"])
        ]
        let edges = [
            DynamicDependencyEdge(sourceEventID: "e1", targetEventID: "e2", kind: .data, variable: "x"),
            DynamicDependencyEdge(sourceEventID: "e2", targetEventID: "e3", kind: .data, variable: "y")
        ]
        let result = try DynamicSlicing.backward(events: events, edges: edges, criterionEventID: "e3", variable: "z")

        // Truncate events to at most 2
        let mermaidEvents = result.toMermaid(maximumEvents: 2, maximumEdges: 10)
        XCTAssertTrue(mermaidEvents.contains("trunc[\"... 另有 1 个事件未在此图展开 ...\"]"))

        // Truncate edges to at most 1
        let mermaidEdges = result.toMermaid(maximumEvents: 10, maximumEdges: 1)
        XCTAssertTrue(mermaidEdges.contains("%% 省略其余 1 条依赖边"))
    }

    func testDynamicSliceArtifactDelegation() throws {
        let events = [
            event("e1", 1, "0x100", reads: [], writes: ["x"]),
            event("e2", 2, "0x200", reads: ["x"], writes: ["y"])
        ]
        let edges = [
            DynamicDependencyEdge(sourceEventID: "e1", targetEventID: "e2", kind: .data, variable: "x")
        ]
        let result = try DynamicSlicing.backward(events: events, edges: edges, criterionEventID: "e2", variable: "y")
        let artifact = DynamicSliceArtifact(schemaVersion: 1, projectID: "proj",
                                            binarySHA256: "sha", experimentID: "exp",
                                            sourceEvidenceID: "ev", inputEvents: events,
                                            inputEdges: edges, criterionEventID: "e2",
                                            criterionVariable: "y", result: result)
        XCTAssertEqual(artifact.toMermaid(), result.toMermaid())
        XCTAssertEqual(artifact.toDot(), result.toDot())
    }

    func testDynamicSliceFunctionEligibilityAndArgumentValidation() {
        func makeFn(name: String, offset: String, bodyBytes: Int64) -> GhidraFunction {
            GhidraFunction(
                name: name,
                entryAddress: offset,
                imageRelativeOffset: offset,
                signature: "int \(name)(int)",
                bodyBytes: bodyBytes,
                thunk: false,
                decompilationStatus: "Decompiled",
                calledAddresses: [],
                pseudocode: "return x * 2;"
            )
        }

        // Valid functions: 0x-prefixed hex offset, 4...4096 bytes, 4-byte aligned
        XCTAssertTrue(DynamicSliceAuthorizationSheet.isFunctionEligible(makeFn(name: "calculate_delta", offset: "0x1000", bodyBytes: 64)))
        XCTAssertTrue(DynamicSliceAuthorizationSheet.isFunctionEligible(makeFn(name: "min_valid", offset: "0x4", bodyBytes: 4)))
        XCTAssertTrue(DynamicSliceAuthorizationSheet.isFunctionEligible(makeFn(name: "max_valid", offset: "0x4000", bodyBytes: 4096)))

        // Invalid offsets: non-hex prefix or invalid hex digits
        XCTAssertFalse(DynamicSliceAuthorizationSheet.isFunctionEligible(makeFn(name: "bad_offset", offset: "loc_invalid", bodyBytes: 64)))
        XCTAssertFalse(DynamicSliceAuthorizationSheet.isFunctionEligible(makeFn(name: "bad_hex", offset: "0xZZZZ", bodyBytes: 64)))
        XCTAssertFalse(DynamicSliceAuthorizationSheet.isFunctionEligible(makeFn(name: "empty_hex", offset: "0x", bodyBytes: 64)))

        // Invalid bodyBytes: zero, unaligned, or exceeds 4096 bytes
        XCTAssertFalse(DynamicSliceAuthorizationSheet.isFunctionEligible(makeFn(name: "empty_fn", offset: "0x1000", bodyBytes: 0)))
        XCTAssertFalse(DynamicSliceAuthorizationSheet.isFunctionEligible(makeFn(name: "unaligned", offset: "0x2000", bodyBytes: 65)))
        XCTAssertFalse(DynamicSliceAuthorizationSheet.isFunctionEligible(makeFn(name: "huge", offset: "0x3000", bodyBytes: 4097)))

        // Production argument parsing
        XCTAssertEqual(DynamicSliceAuthorizationSheet.parseArguments(""), [])
        XCTAssertEqual(DynamicSliceAuthorizationSheet.parseArguments("   , ,  \n "), [])
        XCTAssertEqual(DynamicSliceAuthorizationSheet.parseArguments("  0,  arg2 ,--flag  "), ["0", "arg2", "--flag"])
    }

    private func event(_ id: String, _ sequence: Int, _ offset: String,
                      reads: [String], writes: [String]) -> DynamicTraceEvent {
        DynamicTraceEvent(id: id, sequence: sequence, imageRelativeOffset: offset,
                          functionID: "function@\(offset)", reads: reads, writes: writes)
    }
}
