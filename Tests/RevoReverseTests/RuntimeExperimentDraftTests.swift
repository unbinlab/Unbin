import XCTest
@testable import RevoReverse

final class RuntimeExperimentDraftTests: XCTestCase {
    func testArgumentJSONIsPassedAsLiteralArgv() throws {
        XCTAssertEqual(try RuntimeArgumentList.decode("[\"two words\",\"; touch /tmp/nope\",\"\"]"),
                       ["two words", "; touch /tmp/nope", ""])
        XCTAssertEqual(try RuntimeArgumentList.decode("[]"), [])
    }

    func testArgumentJSONRejectsMalformedOrOutOfBoundsValues() {
        XCTAssertThrowsError(try RuntimeArgumentList.decode("0")) {
            XCTAssertEqual($0 as? RuntimeArgumentListError, .invalidJSON)
        }
        let tooMany = "[" + Array(repeating: "\"x\"", count: 33).joined(separator: ",") + "]"
        XCTAssertThrowsError(try RuntimeArgumentList.decode(tooMany)) {
            XCTAssertEqual($0 as? RuntimeArgumentListError, .tooManyArguments)
        }
        XCTAssertThrowsError(try RuntimeArgumentList.decode("[\"\\u0000\"]")) {
            XCTAssertEqual($0 as? RuntimeArgumentListError, .invalidArgument)
        }
        let oversized = String(repeating: "x", count: 4_097)
        let encoded = String(decoding: try! JSONEncoder().encode([oversized]), as: UTF8.self)
        XCTAssertThrowsError(try RuntimeArgumentList.decode(encoded)) {
            XCTAssertEqual($0 as? RuntimeArgumentListError, .invalidArgument)
        }
    }

    func testDraftOnlyMatchesTheExactSavedRequestAndBinary() {
        let draft = DifferentialExperimentDraft(projectID: "project", binarySHA256: String(repeating: "a", count: 64),
            experimentID: "experiment", symbol: "study_target", baselineArguments: ["0"],
            variantArguments: ["7"], repeatCount: 2, pythonPath: "/toolchains/frida/python")
        XCTAssertTrue(draft.matches(projectID: "project", binarySHA256: String(repeating: "a", count: 64),
            symbol: "study_target", baselineArguments: ["0"], variantArguments: ["7"],
            repeatCount: 2, pythonPath: "/toolchains/frida/python"))
        XCTAssertFalse(draft.matches(projectID: "project", binarySHA256: String(repeating: "b", count: 64),
            symbol: "study_target", baselineArguments: ["0"], variantArguments: ["7"],
            repeatCount: 2, pythonPath: "/toolchains/frida/python"))
        XCTAssertFalse(draft.matches(projectID: "project", binarySHA256: String(repeating: "a", count: 64),
            symbol: "study_target", baselineArguments: ["0"], variantArguments: ["8"],
            repeatCount: 2, pythonPath: "/toolchains/frida/python"))
    }
}
