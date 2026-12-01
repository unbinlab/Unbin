import XCTest
@testable import RevoReverse

final class DotNetCILAndUnityMonoTests: XCTestCase {

    // MARK: - Spec-Compliant ECMA-335 Synthetic Assembly Builder (Owned Test Fixture)

    private struct SyntheticTypeSpec {
        var namespaceName: String
        var typeName: String
        var flags: UInt32
        var fields: [(name: String, flags: UInt16)]
        var methods: [(name: String, rva: UInt32, flags: UInt16)]
    }

    private func buildECMA335Assembly(
        moduleName: String,
        assemblyName: String,
        assemblyVersion: (UInt16, UInt16, UInt16, UInt16),
        assemblyRefs: [(name: String, version: (UInt16, UInt16, UInt16, UInt16))],
        typeRefs: [(ns: String, name: String)],
        typeDefs: [SyntheticTypeSpec],
        userStrings: [String],
        corruptBSJB: Bool = false
    ) -> Data {
        // 1. Build #Strings heap
        var stringsHeap = Data([0])
        var stringOffsets: [String: UInt16] = ["": 0]
        func internString(_ s: String) -> UInt16 {
            if let existing = stringOffsets[s] { return existing }
            let off = UInt16(stringsHeap.count)
            stringsHeap.append(contentsOf: s.utf8)
            stringsHeap.append(0)
            stringOffsets[s] = off
            return off
        }

        // Pre-intern all strings
        let modNameIdx = internString(moduleName)
        let asmNameIdx = internString(assemblyName)
        let emptyIdx = internString("")
        let asmRefIndices = assemblyRefs.map { (internString($0.name), $0.version) }
        let typeRefIndices = typeRefs.map { (internString($0.ns), internString($0.name)) }

        var allFields: [(nameIdx: UInt16, flags: UInt16)] = []
        var allMethods: [(nameIdx: UInt16, rva: UInt32, flags: UInt16)] = []
        var rawTypeDefs: [(flags: UInt32, nameIdx: UInt16, nsIdx: UInt16, fieldList: UInt16, methodList: UInt16)] = []

        // Row 1: <Module>
        rawTypeDefs.append((0, internString("<Module>"), emptyIdx, 1, 1))
        for td in typeDefs {
            let fStart = UInt16(allFields.count + 1)
            let mStart = UInt16(allMethods.count + 1)
            for f in td.fields {
                allFields.append((internString(f.name), f.flags))
            }
            for m in td.methods {
                allMethods.append((internString(m.name), m.rva, m.flags))
            }
            rawTypeDefs.append((td.flags, internString(td.typeName), internString(td.namespaceName), fStart, mStart))
        }
        while stringsHeap.count % 4 != 0 { stringsHeap.append(0) }

        // 2. Build #US heap (UTF-16LE user strings)
        var usHeap = Data([0])
        for s in userStrings {
            let utf16 = s.data(using: .utf16LittleEndian) ?? Data()
            let blobLen = utf16.count + 1
            usHeap.append(UInt8(blobLen & 0x7F))
            usHeap.append(utf16)
            usHeap.append(0) // trailing flag byte
        }
        while usHeap.count % 4 != 0 { usHeap.append(0) }

        // 3. Build #~ (Compressed Metadata Tables)
        var tables = Data()
        appendUInt32LE(&tables, 0) // Reserved
        tables.append(2) // MajorVersion
        tables.append(0) // MinorVersion
        tables.append(0) // HeapSizes (2-byte indices)
        tables.append(1) // Reserved

        var validMask: UInt64 = 0
        validMask |= (1 << 0x00) // Module
        if !typeRefIndices.isEmpty { validMask |= (1 << 0x01) } // TypeRef
        validMask |= (1 << 0x02) // TypeDef
        if !allFields.isEmpty { validMask |= (1 << 0x04) } // Field
        if !allMethods.isEmpty { validMask |= (1 << 0x06) } // MethodDef
        validMask |= (1 << 0x20) // Assembly
        if !asmRefIndices.isEmpty { validMask |= (1 << 0x23) } // AssemblyRef
        appendUInt64LE(&tables, validMask)
        appendUInt64LE(&tables, 0) // Sorted

        // Row counts in table-ID order
        appendUInt32LE(&tables, 1) // Module
        if !typeRefIndices.isEmpty { appendUInt32LE(&tables, UInt32(typeRefIndices.count)) }
        appendUInt32LE(&tables, UInt32(rawTypeDefs.count)) // TypeDef
        if !allFields.isEmpty { appendUInt32LE(&tables, UInt32(allFields.count)) }
        if !allMethods.isEmpty { appendUInt32LE(&tables, UInt32(allMethods.count)) }
        appendUInt32LE(&tables, 1) // Assembly
        if !asmRefIndices.isEmpty { appendUInt32LE(&tables, UInt32(asmRefIndices.count)) }

        // Table 0x00: Module (2 + 2 + 2*3 = 10 bytes)
        appendUInt16LE(&tables, 0) // Generation
        appendUInt16LE(&tables, modNameIdx)
        appendUInt16LE(&tables, 1) // Mvid
        appendUInt16LE(&tables, 0) // EncId
        appendUInt16LE(&tables, 0) // EncBaseId

        // Table 0x01: TypeRef (2 + 2 + 2 = 6 bytes)
        for tr in typeRefIndices {
            appendUInt16LE(&tables, 0x0006) // ResolutionScope = AssemblyRef[1] coded
            appendUInt16LE(&tables, tr.1) // TypeName
            appendUInt16LE(&tables, tr.0) // TypeNamespace
        }

        // Table 0x02: TypeDef (4 + 2 + 2 + 2 + 2 + 2 = 14 bytes)
        for td in rawTypeDefs {
            appendUInt32LE(&tables, td.flags)
            appendUInt16LE(&tables, td.nameIdx)
            appendUInt16LE(&tables, td.nsIdx)
            appendUInt16LE(&tables, 0) // Extends
            appendUInt16LE(&tables, td.fieldList)
            appendUInt16LE(&tables, td.methodList)
        }

        // Table 0x04: Field (2 + 2 + 2 = 6 bytes)
        for f in allFields {
            appendUInt16LE(&tables, f.flags)
            appendUInt16LE(&tables, f.nameIdx)
            appendUInt16LE(&tables, 0) // Signature blob
        }

        // Table 0x06: MethodDef (4 + 2 + 2 + 2 + 2 + 2 = 14 bytes)
        for m in allMethods {
            appendUInt32LE(&tables, m.rva)
            appendUInt16LE(&tables, 0) // ImplFlags
            appendUInt16LE(&tables, m.flags)
            appendUInt16LE(&tables, m.nameIdx)
            appendUInt16LE(&tables, 0) // Signature blob
            appendUInt16LE(&tables, 1) // ParamList
        }

        // Table 0x20: Assembly (4 + 8 + 4 + 2 + 2 + 2 = 22 bytes)
        appendUInt32LE(&tables, 0x8004) // SHA1
        appendUInt16LE(&tables, assemblyVersion.0)
        appendUInt16LE(&tables, assemblyVersion.1)
        appendUInt16LE(&tables, assemblyVersion.2)
        appendUInt16LE(&tables, assemblyVersion.3)
        appendUInt32LE(&tables, 0) // Flags
        appendUInt16LE(&tables, 0) // PublicKey
        appendUInt16LE(&tables, asmNameIdx)
        appendUInt16LE(&tables, emptyIdx)

        // Table 0x23: AssemblyRef (8 + 4 + 2 + 2 + 2 + 2 = 20 bytes)
        for ar in asmRefIndices {
            appendUInt16LE(&tables, ar.1.0)
            appendUInt16LE(&tables, ar.1.1)
            appendUInt16LE(&tables, ar.1.2)
            appendUInt16LE(&tables, ar.1.3)
            appendUInt32LE(&tables, 0) // Flags
            appendUInt16LE(&tables, 0) // PublicKeyOrToken
            appendUInt16LE(&tables, ar.0)
            appendUInt16LE(&tables, emptyIdx)
            appendUInt16LE(&tables, 0) // HashValue
        }
        while tables.count % 4 != 0 { tables.append(0) }

        // 4. Build BSJB Metadata Root
        var meta = Data()
        appendUInt32LE(&meta, corruptBSJB ? 0xDEADBEEF : 0x424A5342) // "BSJB"
        appendUInt16LE(&meta, 1) // Major
        appendUInt16LE(&meta, 1) // Minor
        appendUInt32LE(&meta, 0) // Reserved
        let verStr = "v4.0.30319\0\0" // 12 bytes (4-byte aligned)
        appendUInt32LE(&meta, UInt32(verStr.count))
        meta.append(contentsOf: verStr.utf8)
        appendUInt16LE(&meta, 0) // Flags
        appendUInt16LE(&meta, 3) // 3 streams: #~, #Strings, #US

        // Stream headers (each 8 bytes + aligned NUL-terminated name)
        // "#~\0\0" (4), "#Strings\0\0\0\0" (12), "#US\0" (4)
        let headerSize = meta.count + (8 + 4) + (8 + 12) + (8 + 4)
        let tablesRelOff = UInt32(headerSize)
        let stringsRelOff = tablesRelOff + UInt32(tables.count)
        let usRelOff = stringsRelOff + UInt32(stringsHeap.count)

        appendUInt32LE(&meta, tablesRelOff)
        appendUInt32LE(&meta, UInt32(tables.count))
        meta.append(contentsOf: [0x23, 0x7e, 0x00, 0x00]) // "#~\0\0"

        appendUInt32LE(&meta, stringsRelOff)
        appendUInt32LE(&meta, UInt32(stringsHeap.count))
        meta.append(contentsOf: "#Strings".utf8)
        meta.append(contentsOf: [0, 0, 0, 0])

        appendUInt32LE(&meta, usRelOff)
        appendUInt32LE(&meta, UInt32(usHeap.count))
        meta.append(contentsOf: [0x23, 0x55, 0x53, 0x00]) // "#US\0"

        meta.append(tables)
        meta.append(stringsHeap)
        meta.append(usHeap)

        // 5. Build .text section: [IMAGE_COR20_HEADER (72 bytes)] + [Metadata]
        let textRVA: UInt32 = 0x2000
        let textRawOffset: UInt32 = 0x200
        let metaRVA = textRVA + 72

        var textSection = Data()
        appendUInt32LE(&textSection, 72) // cb
        appendUInt16LE(&textSection, 2)  // MajorRuntimeVersion
        appendUInt16LE(&textSection, 5)  // MinorRuntimeVersion
        appendUInt32LE(&textSection, metaRVA)
        appendUInt32LE(&textSection, UInt32(meta.count))
        appendUInt32LE(&textSection, 0x00000001) // COMIMAGE_FLAGS_ILONLY
        appendUInt32LE(&textSection, 0x06000001) // EntryPointToken
        textSection.append(Data(repeating: 0, count: 72 - textSection.count))
        textSection.append(meta)

        // 6. Build minimal PE32+ wrapper with DataDirectory[14] pointing to textRVA
        var pe = Data(repeating: 0, count: Int(textRawOffset))
        pe[0] = 0x4d; pe[1] = 0x5a // MZ
        writeUInt32LE(&pe, at: 0x3c, value: 0x80)
        // PE\0\0
        pe[0x80] = 0x50; pe[0x81] = 0x45; pe[0x82] = 0x00; pe[0x83] = 0x00
        // COFF Header (0x84..0x97)
        writeUInt16LE(&pe, at: 0x84, value: 0x8664) // x86_64
        writeUInt16LE(&pe, at: 0x86, value: 1)      // 1 section
        writeUInt16LE(&pe, at: 0x94, value: 0xF0)   // SizeOfOptionalHeader = 240
        writeUInt16LE(&pe, at: 0x96, value: 0x2022) // DLL + EXECUTABLE_IMAGE
        // Optional Header PE32+ (0x98..0x187)
        let opt = 0x98
        writeUInt16LE(&pe, at: opt, value: 0x020b) // PE32+
        writeUInt16LE(&pe, at: opt + 68, value: 3) // CUI
        writeUInt32LE(&pe, at: opt + 108, value: 16) // NumberOfRvaAndSizes
        // DataDirectory[14] (CLR Header) at opt + 112 + 14*8
        let clrDirOff = opt + 112 + 14 * 8
        writeUInt32LE(&pe, at: clrDirOff, value: textRVA)
        writeUInt32LE(&pe, at: clrDirOff + 4, value: 72)

        // Section Header .text at opt + 0xF0 = 0x188
        let sec = opt + 0xF0
        let secName = Array(".text\0\0\0".utf8)
        for i in 0..<8 { pe[sec + i] = secName[i] }
        writeUInt32LE(&pe, at: sec + 8, value: UInt32(textSection.count))
        writeUInt32LE(&pe, at: sec + 12, value: textRVA)
        writeUInt32LE(&pe, at: sec + 16, value: UInt32(textSection.count))
        writeUInt32LE(&pe, at: sec + 20, value: textRawOffset)
        writeUInt32LE(&pe, at: sec + 36, value: 0x60000020) // RX code

        pe.append(textSection)
        return pe
    }

    private func appendUInt16LE(_ data: inout Data, _ v: UInt16) {
        data.append(UInt8(v & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
    }

    private func appendUInt32LE(_ data: inout Data, _ v: UInt32) {
        data.append(UInt8(v & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
        data.append(UInt8((v >> 16) & 0xFF))
        data.append(UInt8((v >> 24) & 0xFF))
    }

    private func appendUInt64LE(_ data: inout Data, _ v: UInt64) {
        appendUInt32LE(&data, UInt32(v & 0xFFFFFFFF))
        appendUInt32LE(&data, UInt32((v >> 32) & 0xFFFFFFFF))
    }

    private func writeUInt16LE(_ data: inout Data, at off: Int, value: UInt16) {
        data[off] = UInt8(value & 0xFF)
        data[off + 1] = UInt8((value >> 8) & 0xFF)
    }

    private func writeUInt32LE(_ data: inout Data, at off: Int, value: UInt32) {
        data[off] = UInt8(value & 0xFF)
        data[off + 1] = UInt8((value >> 8) & 0xFF)
        data[off + 2] = UInt8((value >> 16) & 0xFF)
        data[off + 3] = UInt8((value >> 24) & 0xFF)
    }

    // MARK: - Tests

    func testDotNetAssemblyParsingCSharpCandidateExportAndMCPIntegration() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-dotnet-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let dllURL = tempDir.appendingPathComponent("SampleCalc.dll")
        let dllData = buildECMA335Assembly(
            moduleName: "SampleCalc.dll",
            assemblyName: "SampleCalc",
            assemblyVersion: (1, 2, 3, 0),
            assemblyRefs: [("System.Runtime", (8, 0, 0, 0))],
            typeRefs: [("System", "Object")],
            typeDefs: [
                SyntheticTypeSpec(
                    namespaceName: "SampleCalc",
                    typeName: "Calculator",
                    flags: 0x00000001, // public class
                    fields: [("_scale", 0x0001)], // private
                    methods: [
                        ("Add", 0x2050, 0x0006),      // public
                        ("Multiply", 0x2080, 0x0016)  // public static
                    ]
                )
            ],
            userStrings: ["UnbinDotNetHello", "ScaleFactor"]
        )
        try dllData.write(to: dllURL)

        XCTAssertTrue(DotNetCILAnalyzer.isDotNetAssembly(at: dllURL))
        let report = try DotNetCILAnalyzer.inspectAssembly(at: dllURL)

        XCTAssertEqual(report.format, "dotnet_cil")
        XCTAssertFalse(report.isUnityMono)
        XCTAssertEqual(report.clrRuntimeVersion, "2.5")
        XCTAssertEqual(report.metadataVersion, "v4.0.30319")
        XCTAssertEqual(report.assembly?.name, "SampleCalc")
        XCTAssertEqual(report.assembly?.version, "1.2.3.0")
        XCTAssertEqual(report.assemblyReferences.map(\.name), ["System.Runtime"])
        XCTAssertEqual(report.typeReferences.map(\.fullName), ["System.Object"])
        XCTAssertTrue(report.userStrings.contains("UnbinDotNetHello"))

        let calcType = try XCTUnwrap(report.typeDefinitions.first { $0.typeName == "Calculator" })
        XCTAssertEqual(calcType.namespaceName, "SampleCalc")
        XCTAssertEqual(calcType.fields.map(\.name), ["_scale"])
        XCTAssertEqual(calcType.methods.map(\.name), ["Add", "Multiply"])

        // Export C# SDK-style candidate project
        let candidateDir = tempDir.appendingPathComponent("csharp-candidate", isDirectory: true)
        let exported = try DotNetCSharpCandidateExporter.exportCandidate(
            report: report,
            to: candidateDir,
            allowDotNetBuildCheck: true
        )
        XCTAssertEqual(exported.targetFramework, "net8.0")
        XCTAssertEqual(exported.completeness, "partial_recovery")
        XCTAssertTrue(FileManager.default.fileExists(atPath: exported.projectFile))
        XCTAssertTrue(FileManager.default.fileExists(atPath: exported.manifestPath))
        XCTAssertTrue(FileManager.default.fileExists(atPath: exported.readmePath))
        XCTAssertEqual(exported.generatedSourceFiles.count, 1)
        let csText = try String(contentsOfFile: exported.generatedSourceFiles[0], encoding: .utf8)
        XCTAssertTrue(csText.contains("namespace SampleCalc"))
        XCTAssertTrue(csText.contains("public class Calculator"))
        XCTAssertTrue(csText.contains("void Add()"))
        XCTAssertTrue(csText.contains("void Multiply()"))
        // On host without dotnet SDK, must honestly report skipped_missing_toolchain
        if report.toolInventory.first(where: { $0.toolName == "dotnet" })?.installedPath == nil {
            XCTAssertEqual(exported.buildCheckStatus, "skipped_missing_toolchain")
        }

        // Verify BackendPluginRegistry & capability matrix
        let matrix = BackendPluginRegistry.capabilityMatrix()
        let dotNetEntry = try XCTUnwrap(matrix.first { $0.format == .dotNetCIL })
        XCTAssertEqual(dotNetEntry.backendID, "unbin.builtin.dotnet-cil-static")
        XCTAssertEqual(dotNetEntry.capabilities.staticAnalysis, .verified)
        XCTAssertEqual(dotNetEntry.capabilities.behavioralVerification, .unsupported)

        // Verify MCP unbin_inspect_package_format routes CLR DLL to DotNetCILAnalyzer
        let target = WorkbenchMCPTarget(
            id: "dotnet-sample",
            name: "SampleCalc.dll",
            binaryURL: dllURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "test"
        )
        let mcp = WorkbenchMCPServer(targets: [target])
        let respLine = await mcp.handleJSONRPCLine(#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unbin_inspect_package_format","arguments":{"target_id":"dotnet-sample"}}}"#)
        let raw = try XCTUnwrap(respLine)
        let respData = try XCTUnwrap(raw.data(using: .utf8))
        let respDict = try XCTUnwrap(JSONSerialization.jsonObject(with: respData) as? [String: Any])
        let result = try XCTUnwrap(respDict["result"] as? [String: Any])
        XCTAssertEqual(result["isError"] as? Bool, false)
        let content = try XCTUnwrap(result["content"] as? [[String: Any]])
        let firstItem = try XCTUnwrap(content.first)
        let text = try XCTUnwrap(firstItem["text"] as? String)
        XCTAssertTrue(text.contains("SampleCalc"))
        XCTAssertTrue(text.contains("UnbinDotNetHello"))
    }

    func testUnityMonoDirectoryDetectionAndCorruptedBSJBFailClosed() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-unity-mono-test-\(UUID().uuidString)", isDirectory: true)
        let managedDir = tempDir.appendingPathComponent("Managed", isDirectory: true)
        try FileManager.default.createDirectory(at: managedDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let unityDLL = managedDir.appendingPathComponent("Assembly-CSharp.dll")
        let unityData = buildECMA335Assembly(
            moduleName: "Assembly-CSharp.dll",
            assemblyName: "Assembly-CSharp",
            assemblyVersion: (0, 0, 0, 0),
            assemblyRefs: [("UnityEngine.CoreModule", (0, 0, 0, 0))],
            typeRefs: [("UnityEngine", "MonoBehaviour")],
            typeDefs: [
                SyntheticTypeSpec(
                    namespaceName: "Game",
                    typeName: "PlayerController",
                    flags: 0x00000001,
                    fields: [("health", 0x0006)],
                    methods: [("Start", 0x2060, 0x0001), ("Update", 0x2090, 0x0001)]
                )
            ],
            userStrings: ["PlayerReady"]
        )
        try unityData.write(to: unityDLL)

        let dirReport = try DotNetCILAnalyzer.inspectUnityManagedDirectory(at: managedDir)
        XCTAssertEqual(dirReport.detectedBackend, "unity_mono")
        XCTAssertTrue(dirReport.hasAssemblyCSharp)
        XCTAssertFalse(dirReport.hasGlobalMetadataDat)
        XCTAssertEqual(dirReport.primaryAssemblyReport?.isUnityMono, true)
        XCTAssertEqual(dirReport.primaryAssemblyReport?.format, "unity_mono_cil")

        // Unity Mono C# candidate targets netstandard2.1
        let primary = try XCTUnwrap(dirReport.primaryAssemblyReport)
        let outDir = tempDir.appendingPathComponent("unity-csharp", isDirectory: true)
        let candidate = try DotNetCSharpCandidateExporter.exportCandidate(report: primary, to: outDir)
        XCTAssertEqual(candidate.targetFramework, "netstandard2.1")

        // Negative: IL2CPP directory must NOT claim unity_mono
        let il2cppDir = tempDir.appendingPathComponent("il2cpp-data", isDirectory: true)
        try FileManager.default.createDirectory(at: il2cppDir, withIntermediateDirectories: true)
        try Data("IL2CPP".utf8).write(to: il2cppDir.appendingPathComponent("global-metadata.dat"))
        let il2cppReport = try DotNetCILAnalyzer.inspectUnityManagedDirectory(at: il2cppDir)
        XCTAssertEqual(il2cppReport.detectedBackend, "unity_il2cpp_detected")
        XCTAssertTrue(il2cppReport.hasGlobalMetadataDat)

        // Negative: corrupted BSJB metadata must fail closed
        let badDLL = tempDir.appendingPathComponent("Corrupt.dll")
        let badData = buildECMA335Assembly(
            moduleName: "Corrupt.dll",
            assemblyName: "Corrupt",
            assemblyVersion: (1, 0, 0, 0),
            assemblyRefs: [],
            typeRefs: [],
            typeDefs: [],
            userStrings: [],
            corruptBSJB: true
        )
        try badData.write(to: badDLL)
        XCTAssertThrowsError(try DotNetCILAnalyzer.inspectAssembly(at: badDLL)) { error in
            guard case DotNetCILError.invalidMetadataRoot = error else {
                return XCTFail("Expected DotNetCILError.invalidMetadataRoot, got \(error)")
            }
        }
    }
}
