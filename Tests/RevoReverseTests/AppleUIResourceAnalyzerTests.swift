import Foundation
import XCTest
@testable import RevoReverse

final class AppleUIResourceAnalyzerTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-apple-ui-res-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    // MARK: - NIBArchive (.nib)

    func testInspectValidNIBArchiveExtractsClassesKeysStringsAndObjects() throws {
        let nibURL = tempDir.appendingPathComponent("MainMenu.nib")
        let nibData = buildSyntheticNIBArchive(
            classes: ["NSApplication", "MyCustomController", "NSButton"],
            keys: ["IBLabel", "UIRestorationIdentifier", "IBActionName", "tag", "enabled"],
            objects: [
                (classIndex: 1, values: [
                    (keyIndex: 0, value: .string("Decrypt Vault")),
                    (keyIndex: 1, value: .string("VaultMainVC")),
                    (keyIndex: 3, value: .int32(42)),
                    (keyIndex: 4, value: .boolTrue),
                ]),
                (classIndex: 2, values: [
                    (keyIndex: 2, value: .string("handleUnlockTapped:")),
                ]),
            ]
        )
        try nibData.write(to: nibURL)

        let report = try AppleUIResourceAnalyzer.inspect(fileURL: nibURL)
        XCTAssertEqual(report.schemaVersion, AppleUIResourceAnalyzer.schemaVersion)
        XCTAssertEqual(report.kind, .nibArchive)
        XCTAssertEqual(report.fileName, "MainMenu.nib")
        XCTAssertEqual(report.fileSize, nibData.count)
        XCTAssertEqual(report.sha256.count, 64)
        XCTAssertNil(report.assetCatalog)

        let nib = try XCTUnwrap(report.nibArchive)
        XCTAssertEqual(nib.version, 1)
        XCTAssertEqual(nib.codingVersion, 9)
        XCTAssertEqual(nib.classCount, 3)
        XCTAssertEqual(nib.classes, ["NSApplication", "MyCustomController", "NSButton"])
        XCTAssertEqual(nib.keyCount, 5)
        XCTAssertEqual(nib.objectCount, 2)
        XCTAssertEqual(nib.valueCount, 5)
        XCTAssertTrue(nib.extractedStrings.contains("Decrypt Vault"))
        XCTAssertTrue(nib.extractedStrings.contains("VaultMainVC"))
        XCTAssertTrue(nib.extractedStrings.contains("handleUnlockTapped:"))
        XCTAssertEqual(nib.objects.count, 2)
        XCTAssertEqual(nib.objects[0].className, "MyCustomController")
        XCTAssertEqual(nib.objects[0].stringProperties["IBLabel"], "Decrypt Vault")
        XCTAssertEqual(nib.objects[1].className, "NSButton")
        XCTAssertEqual(nib.objects[1].stringProperties["IBActionName"], "handleUnlockTapped:")
    }

    // MARK: - BOMStore (Assets.car)

    func testInspectValidBOMStoreAssetCatalogExtractsVariablesCarHeaderAndExtendedMetadata() throws {
        let carURL = tempDir.appendingPathComponent("Assets.car")
        let carData = buildSyntheticBOMStore()
        try carData.write(to: carURL)

        let report = try AppleUIResourceAnalyzer.inspect(fileURL: carURL)
        XCTAssertEqual(report.kind, .assetCatalog)
        XCTAssertNil(report.nibArchive)

        let car = try XCTUnwrap(report.assetCatalog)
        XCTAssertEqual(car.bomVersion, 1)
        XCTAssertEqual(car.variables.map(\.name), ["CARHEADER", "EXTENDED_METADATA", "FACETKEYS", "RENDITIONS"])

        let header = try XCTUnwrap(car.carHeader)
        XCTAssertEqual(header.coreuiVersion, 850)
        XCTAssertEqual(header.storageVersion, 17)
        XCTAssertEqual(header.renditionCount, 24)
        XCTAssertEqual(header.mainVersionString, "@(#)PROGRAM:CoreUI PROJECT:CoreUI-850")
        XCTAssertEqual(header.versionString, "UnbinSyntheticCatalog 1.0")
        XCTAssertEqual(header.uuid, "00112233-4455-6677-8899-AABBCCDDEEFF")
        XCTAssertEqual(header.schemaVersion, 2)

        let ext = try XCTUnwrap(car.extendedMetadata)
        XCTAssertEqual(ext.thinningArguments, "--target-device mac")
        XCTAssertEqual(ext.deploymentPlatformVersion, "14.0")
        XCTAssertEqual(ext.deploymentPlatform, "macosx")
        XCTAssertEqual(ext.authoringTool, "@(#)PROGRAM:actool PROJECT:AssetCatalog-220")
    }

    // MARK: - Fail-Closed Negative Cases

    func testFailClosedOnEmptyUnrecognizedAndTruncatedInputs() throws {
        let emptyURL = tempDir.appendingPathComponent("empty.nib")
        try Data().write(to: emptyURL)
        XCTAssertThrowsError(try AppleUIResourceAnalyzer.inspect(fileURL: emptyURL)) { err in
            XCTAssertEqual(err as? AppleUIResourceAnalyzerError, .emptyFile)
        }

        let randomURL = tempDir.appendingPathComponent("random.bin")
        try Data("NOT_A_NIB_OR_BOMSTORE_FILE_1234567890".utf8).write(to: randomURL)
        XCTAssertThrowsError(try AppleUIResourceAnalyzer.inspect(fileURL: randomURL)) { err in
            guard case .unsupportedFormat = (err as? AppleUIResourceAnalyzerError) else {
                return XCTFail("Expected unsupportedFormat, got \(err)")
            }
        }

        let truncatedNibURL = tempDir.appendingPathComponent("trunc.nib")
        try Data("NIBArchive\u{01}\u{00}\u{00}\u{00}".utf8).write(to: truncatedNibURL)
        XCTAssertThrowsError(try AppleUIResourceAnalyzer.inspect(fileURL: truncatedNibURL)) { err in
            guard case .invalidNIBArchive = (err as? AppleUIResourceAnalyzerError) else {
                return XCTFail("Expected invalidNIBArchive, got \(err)")
            }
        }

        let truncatedCarURL = tempDir.appendingPathComponent("trunc.car")
        try Data("BOMStore\u{00}\u{00}\u{00}\u{01}".utf8).write(to: truncatedCarURL)
        XCTAssertThrowsError(try AppleUIResourceAnalyzer.inspect(fileURL: truncatedCarURL)) { err in
            guard case .invalidBOMStore = (err as? AppleUIResourceAnalyzerError) else {
                return XCTFail("Expected invalidBOMStore, got \(err)")
            }
        }
    }

    // MARK: - MCP Contract & Security Guards

    func testMCPToolInspectAppleUIResourcesAndSecurityGuards() async throws {
        let nibURL = tempDir.appendingPathComponent("Inspector.nib")
        try buildSyntheticNIBArchive(
            classes: ["NSViewController"],
            keys: ["IBTitle"],
            objects: [(classIndex: 0, values: [(keyIndex: 0, value: .string("Inspector Panel"))])]
        ).write(to: nibURL)

        let target = WorkbenchMCPTarget(
            id: "nib-target",
            name: "Inspector.nib",
            binaryURL: nibURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "artifact"
        )
        let server = WorkbenchMCPServer(targets: [target])

        // Verify tool is listed as read-only
        let tools = WorkbenchMCPServer.toolDefinitions()
        let toolDef = try XCTUnwrap(tools.first { ($0["name"] as? String) == "unbin_inspect_apple_ui_resources" })
        let annotations = try XCTUnwrap(toolDef["annotations"] as? [String: Any])
        XCTAssertEqual(annotations["readOnlyHint"] as? Bool, true)

        // Valid registered target call
        let okRes = await server.callToolForCLI(
            name: "unbin_inspect_apple_ui_resources",
            argumentsJSON: Data(#"{"target_id":"nib-target","mode":"auto"}"#.utf8)
        )
        XCTAssertFalse(okRes.isError)
        XCTAssertTrue(okRes.text.contains("NSViewController"))
        XCTAssertTrue(okRes.text.contains("Inspector Panel"))

        // Target isolation: arbitrary path rejected
        let pathRes = await server.callToolForCLI(
            name: "unbin_inspect_apple_ui_resources",
            argumentsJSON: Data(#"{"target_id":"nib-target","path":"/etc/passwd"}"#.utf8)
        )
        XCTAssertTrue(pathRes.isError)

        // Least privilege: allow_execute rejected
        let execRes = await server.callToolForCLI(
            name: "unbin_inspect_apple_ui_resources",
            argumentsJSON: Data(#"{"target_id":"nib-target","allow_execute":true}"#.utf8)
        )
        XCTAssertTrue(execRes.isError)
    }

    // MARK: - Synthetic Fixture Builders

    private enum SyntheticNIBValue {
        case string(String)
        case int32(Int32)
        case boolTrue
    }

    private func encodeNIBVarint(_ value: Int) -> Data {
        var out = Data()
        var v = value
        while true {
            let chunk = UInt8(v & 0x7F)
            v >>= 7
            if v == 0 {
                out.append(chunk | 0x80)
                break
            } else {
                out.append(chunk)
            }
        }
        return out
    }

    private func appendUInt32LE(_ data: inout Data, _ value: UInt32) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 24) & 0xFF))
    }

    private func appendUInt32BE(_ data: inout Data, _ value: UInt32) {
        data.append(UInt8((value >> 24) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    private func buildSyntheticNIBArchive(
        classes: [String],
        keys: [String],
        objects: [(classIndex: Int, values: [(keyIndex: Int, value: SyntheticNIBValue)])]
    ) -> Data {
        var objectsData = Data()
        var valuesData = Data()
        var totalValues = 0

        for obj in objects {
            objectsData.append(encodeNIBVarint(obj.classIndex))
            objectsData.append(encodeNIBVarint(totalValues))
            objectsData.append(encodeNIBVarint(obj.values.count))
            for (kIdx, val) in obj.values {
                valuesData.append(encodeNIBVarint(kIdx))
                switch val {
                case .string(let s):
                    valuesData.append(0x08)
                    let bytes = Data(s.utf8)
                    valuesData.append(encodeNIBVarint(bytes.count))
                    valuesData.append(bytes)
                case .int32(let n):
                    valuesData.append(0x02)
                    appendUInt32LE(&valuesData, UInt32(bitPattern: n))
                case .boolTrue:
                    valuesData.append(0x05)
                }
                totalValues += 1
            }
        }

        var keysData = Data()
        for k in keys {
            let bytes = Data(k.utf8)
            keysData.append(encodeNIBVarint(bytes.count))
            keysData.append(bytes)
        }

        var classesData = Data()
        for c in classes {
            var bytes = Data(c.utf8)
            bytes.append(0x00)
            classesData.append(encodeNIBVarint(bytes.count))
            classesData.append(encodeNIBVarint(0)) // extraCount = 0
            classesData.append(bytes)
        }

        let headerSize = 50
        let objectsOffset = headerSize
        let keysOffset = objectsOffset + objectsData.count
        let valuesOffset = keysOffset + keysData.count
        let classesOffset = valuesOffset + valuesData.count

        var out = Data("NIBArchive".utf8)
        appendUInt32LE(&out, 1) // version
        appendUInt32LE(&out, 9) // codingVersion
        appendUInt32LE(&out, UInt32(objects.count))
        appendUInt32LE(&out, UInt32(objectsOffset))
        appendUInt32LE(&out, UInt32(keys.count))
        appendUInt32LE(&out, UInt32(keysOffset))
        appendUInt32LE(&out, UInt32(totalValues))
        appendUInt32LE(&out, UInt32(valuesOffset))
        appendUInt32LE(&out, UInt32(classes.count))
        appendUInt32LE(&out, UInt32(classesOffset))
        out.append(objectsData)
        out.append(keysData)
        out.append(valuesData)
        out.append(classesData)
        return out
    }

    private func paddedUTF8(_ text: String, length: Int) -> Data {
        var bytes = Data(text.utf8.prefix(length))
        if bytes.count < length {
            bytes.append(Data(repeating: 0, count: length - bytes.count))
        }
        return bytes
    }

    private func buildSyntheticBOMStore() -> Data {
        // Block 1: CARHEADER (436 bytes)
        var carHeader = Data("RATC".utf8)
        appendUInt32LE(&carHeader, 850) // coreuiVersion
        appendUInt32LE(&carHeader, 17) // storageVersion
        appendUInt32LE(&carHeader, 1_700_000_000) // storageTimestamp
        appendUInt32LE(&carHeader, 24) // renditionCount
        carHeader.append(paddedUTF8("@(#)PROGRAM:CoreUI PROJECT:CoreUI-850", length: 128))
        carHeader.append(paddedUTF8("UnbinSyntheticCatalog 1.0", length: 256))
        carHeader.append(Data([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]))
        appendUInt32LE(&carHeader, 0x12345678) // associatedChecksum
        appendUInt32LE(&carHeader, 2) // schemaVersion
        appendUInt32LE(&carHeader, 1) // colorSpaceID
        appendUInt32LE(&carHeader, 1) // keySemantics

        // Block 2: EXTENDED_METADATA (1028 bytes)
        var extMeta = Data("META".utf8)
        extMeta.append(paddedUTF8("--target-device mac", length: 256))
        extMeta.append(paddedUTF8("14.0", length: 256))
        extMeta.append(paddedUTF8("macosx", length: 256))
        extMeta.append(paddedUTF8("@(#)PROGRAM:actool PROJECT:AssetCatalog-220", length: 256))

        // Block 3 & 4: small placeholder blocks for FACETKEYS & RENDITIONS
        let facetBlock = Data(repeating: 0x01, count: 16)
        let renditionsBlock = Data(repeating: 0x02, count: 16)

        let block1Offset = 32
        let block2Offset = block1Offset + carHeader.count
        let block3Offset = block2Offset + extMeta.count
        let block4Offset = block3Offset + facetBlock.count
        let indexOffset = block4Offset + renditionsBlock.count

        // Index table: 5 blocks (index 0 is null block)
        var indexTable = Data()
        appendUInt32BE(&indexTable, 5)
        appendUInt32BE(&indexTable, 0); appendUInt32BE(&indexTable, 0)
        appendUInt32BE(&indexTable, UInt32(block1Offset)); appendUInt32BE(&indexTable, UInt32(carHeader.count))
        appendUInt32BE(&indexTable, UInt32(block2Offset)); appendUInt32BE(&indexTable, UInt32(extMeta.count))
        appendUInt32BE(&indexTable, UInt32(block3Offset)); appendUInt32BE(&indexTable, UInt32(facetBlock.count))
        appendUInt32BE(&indexTable, UInt32(block4Offset)); appendUInt32BE(&indexTable, UInt32(renditionsBlock.count))

        let varsOffset = indexOffset + indexTable.count
        var varsTable = Data()
        let namedVars: [(UInt32, String)] = [
            (1, "CARHEADER"),
            (2, "EXTENDED_METADATA"),
            (3, "FACETKEYS"),
            (4, "RENDITIONS"),
        ]
        appendUInt32BE(&varsTable, UInt32(namedVars.count))
        for (idx, name) in namedVars {
            appendUInt32BE(&varsTable, idx)
            let nameBytes = Data(name.utf8)
            varsTable.append(UInt8(nameBytes.count))
            varsTable.append(nameBytes)
        }

        var out = Data("BOMStore".utf8)
        appendUInt32BE(&out, 1) // bomVersion
        appendUInt32BE(&out, 4) // numberOfBlocks
        appendUInt32BE(&out, UInt32(indexOffset))
        appendUInt32BE(&out, UInt32(indexTable.count))
        appendUInt32BE(&out, UInt32(varsOffset))
        appendUInt32BE(&out, UInt32(varsTable.count))
        out.append(carHeader)
        out.append(extMeta)
        out.append(facetBlock)
        out.append(renditionsBlock)
        out.append(indexTable)
        out.append(varsTable)
        return out
    }
}
