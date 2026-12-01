import Foundation
import XCTest
@testable import RevoReverse

final class EVMBytecodeAnalyzerTests: XCTestCase {
    private func makeSyntheticERC20ProxyBytecode() -> Data {
        var bytes: [UInt8] = []
        // PUSH4 balanceOf(address) 0x70a08231 + EQ + JUMPI
        bytes.append(contentsOf: [0x63, 0x70, 0xA0, 0x82, 0x31, 0x14, 0x57])
        // PUSH4 transfer(address,uint256) 0xa9059cbb + EQ + JUMPI
        bytes.append(contentsOf: [0x63, 0xA9, 0x05, 0x9C, 0xBB, 0x14, 0x57])
        // PUSH4 totalSupply() 0x18160ddd + EQ + JUMPI
        bytes.append(contentsOf: [0x63, 0x18, 0x16, 0x0D, 0xDD, 0x14, 0x57])
        // PUSH4 owner() 0x8da5cb5b + DUP1 + EQ + JUMPI
        bytes.append(contentsOf: [0x63, 0x8D, 0xA5, 0xCB, 0x5B, 0x80, 0x14, 0x57])
        // JUMPDEST + PUSH32 EIP-1967 impl slot + SLOAD + DELEGATECALL + SELFDESTRUCT + STOP
        bytes.append(0x5B)
        bytes.append(0x7F)
        bytes.append(contentsOf: [
            0x36, 0x08, 0x94, 0xA1, 0x3B, 0xA1, 0xA3, 0x21,
            0x06, 0x67, 0xC8, 0x28, 0x49, 0x2D, 0xB9, 0x8D,
            0xCA, 0x3E, 0x20, 0x76, 0xCC, 0x37, 0x35, 0xA9,
            0x20, 0xA3, 0xCA, 0x50, 0x5D, 0x38, 0x2B, 0xBC
        ])
        bytes.append(contentsOf: [0x54, 0xF4, 0xFF, 0x00])

        // Solidity CBOR metadata trailer: { "ipfs": <34 bytes>, "solc": 0.8.24 }
        var cbor: [UInt8] = [0xA2]
        cbor.append(contentsOf: [0x64, 0x69, 0x70, 0x66, 0x73]) // "ipfs"
        cbor.append(contentsOf: [0x58, 0x22]) // 34-byte bstr
        cbor.append(contentsOf: [0x12, 0x20])
        cbor.append(contentsOf: Array(repeating: 0xAB, count: 32))
        cbor.append(contentsOf: [0x64, 0x73, 0x6F, 0x6C, 0x63]) // "solc"
        cbor.append(contentsOf: [0x43, 0x00, 0x08, 0x18]) // 0.8.24

        let cborLen = UInt16(cbor.count)
        bytes.append(contentsOf: cbor)
        bytes.append(UInt8((cborLen >> 8) & 0xFF))
        bytes.append(UInt8(cborLen & 0xFF))
        return Data(bytes)
    }

    func testInspectRawBinaryEVMBytecodeExtractsSelectorsMetadataAndSecurityIndicators() throws {
        let data = makeSyntheticERC20ProxyBytecode()
        let report = try EVMBytecodeAnalyzer.inspect(data: data, filePath: "/tmp/token.bin")

        XCTAssertEqual(report.schema, "unbin.evm-interface.v1")
        XCTAssertEqual(report.inputEncoding, "raw_binary")
        XCTAssertEqual(report.byteLength, data.count)
        XCTAssertTrue(report.nonExecutionGuarantee)
        XCTAssertEqual(report.jumpdestCount, 1)

        let selMap = Dictionary(uniqueKeysWithValues: report.selectors.map { ($0.selector, $0.knownSignature) })
        XCTAssertEqual(selMap["0x70a08231"], "balanceOf(address)")
        XCTAssertEqual(selMap["0xa9059cbb"], "transfer(address,uint256)")
        XCTAssertEqual(selMap["0x18160ddd"], "totalSupply()")
        XCTAssertEqual(selMap["0x8da5cb5b"], "owner()")

        XCTAssertTrue(report.detectedInterfaces.contains("ERC-20"))
        XCTAssertTrue(report.detectedInterfaces.contains("Ownable"))
        XCTAssertTrue(report.detectedInterfaces.contains("EIP-1967-Proxy"))

        let meta = try XCTUnwrap(report.metadataTrailer)
        XCTAssertTrue(meta.detected)
        XCTAssertEqual(meta.compiler, "solc")
        XCTAssertEqual(meta.compilerVersion, "0.8.24")
        XCTAssertEqual(meta.hashType, "ipfs")
        XCTAssertEqual(meta.hashHex?.count, 68)

        let kinds = Set(report.securityIndicators.map(\.kind))
        XCTAssertTrue(kinds.contains("delegatecall"))
        XCTAssertTrue(kinds.contains("selfdestruct"))
        XCTAssertTrue(kinds.contains("eip1967_impl_slot"))
    }

    func testInspectHexPrefixedEVMBytecodeMatchesRawBinary() throws {
        let raw = makeSyntheticERC20ProxyBytecode()
        let hexString = "0x" + raw.map { String(format: "%02x", $0) }.joined() + "\n"
        let report = try EVMBytecodeAnalyzer.inspect(data: Data(hexString.utf8))

        XCTAssertEqual(report.inputEncoding, "hex_prefixed")
        XCTAssertEqual(report.byteLength, raw.count)
        XCTAssertEqual(report.selectors.count, 4)
        XCTAssertEqual(report.metadataTrailer?.compilerVersion, "0.8.24")
    }

    func testFailClosedOnEmptyOddLengthAndInvalidHexInputs() {
        XCTAssertThrowsError(try EVMBytecodeAnalyzer.inspect(data: Data())) { error in
            XCTAssertEqual(error as? EVMBytecodeAnalyzerError, .emptyInput)
        }
        XCTAssertThrowsError(try EVMBytecodeAnalyzer.inspect(data: Data("0x60806".utf8))) { error in
            guard case .invalidHexEncoding = error as? EVMBytecodeAnalyzerError else {
                return XCTFail("Expected invalidHexEncoding, got \(error)")
            }
        }
        XCTAssertThrowsError(try EVMBytecodeAnalyzer.inspect(data: Data("not_hex_at_all".utf8))) { error in
            guard case .invalidHexEncoding = error as? EVMBytecodeAnalyzerError else {
                return XCTFail("Expected invalidHexEncoding, got \(error)")
            }
        }
    }

    func testMCPInspectEVMInterfaceReadOnlyAndTargetIsolation() async throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("evm-mcp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let binURL = tmpDir.appendingPathComponent("contract.evm")
        try makeSyntheticERC20ProxyBytecode().write(to: binURL)

        let target = WorkbenchMCPTarget(
            id: "evm-sample",
            name: "contract.evm",
            binaryURL: binURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "evm"
        )
        let server = WorkbenchMCPServer(targets: [target])

        let tools = WorkbenchMCPServer.toolDefinitions()
        let toolDef = try XCTUnwrap(tools.first { ($0["name"] as? String) == "unbin_inspect_evm_interface" })
        let annotations = try XCTUnwrap(toolDef["annotations"] as? [String: Any])
        XCTAssertEqual(annotations["readOnlyHint"] as? Bool, true)

        // 1. Valid read-only call
        let okRes = await server.callToolForCLI(
            name: "unbin_inspect_evm_interface",
            argumentsJSON: Data(#"{"target_id":"evm-sample"}"#.utf8)
        )
        XCTAssertFalse(okRes.isError)
        let decoded = try JSONDecoder().decode(EVMBytecodeReport.self, from: Data(okRes.text.utf8))
        XCTAssertTrue(decoded.detectedInterfaces.contains("ERC-20"))
        XCTAssertEqual(decoded.metadataTrailer?.compilerVersion, "0.8.24")

        // 2. Reject arbitrary path argument (target isolation)
        let pathRes = await server.callToolForCLI(
            name: "unbin_inspect_evm_interface",
            argumentsJSON: Data(#"{"target_id":"evm-sample","path":"/etc/passwd"}"#.utf8)
        )
        XCTAssertTrue(pathRes.isError)

        // 3. Reject allow_execute=true (least privilege)
        let execRes = await server.callToolForCLI(
            name: "unbin_inspect_evm_interface",
            argumentsJSON: Data(#"{"target_id":"evm-sample","allow_execute":true}"#.utf8)
        )
        XCTAssertTrue(execRes.isError)
    }
}
