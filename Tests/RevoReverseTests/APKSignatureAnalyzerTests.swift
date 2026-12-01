import CryptoKit
import Foundation
import XCTest
@testable import RevoReverse

final class APKSignatureAnalyzerTests: XCTestCase {
    private func appendUInt16LE(_ v: UInt16, to data: inout Data) {
        data.append(UInt8(v & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
    }

    private func appendUInt32LE(_ v: UInt32, to data: inout Data) {
        data.append(UInt8(v & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
        data.append(UInt8((v >> 16) & 0xFF))
        data.append(UInt8((v >> 24) & 0xFF))
    }

    private func appendUInt64LE(_ v: UInt64, to data: inout Data) {
        appendUInt32LE(UInt32(v & 0xFFFF_FFFF), to: &data)
        appendUInt32LE(UInt32((v >> 32) & 0xFFFF_FFFF), to: &data)
    }

    private func lengthPrefixed(_ payload: Data) -> Data {
        var out = Data()
        appendUInt32LE(UInt32(payload.count), to: &out)
        out.append(payload)
        return out
    }

    /// Builds a minimal valid ZIP with optional APK Signing Block inserted before Central Directory.
    private func buildSyntheticAPK(
        entries: [(String, Data)],
        signingBlockPairs: [(UInt32, Data)]? = nil,
        corruptTrailingSize: Bool = false
    ) -> Data {
        var out = Data()
        var cd = Data()
        var offsets: [UInt32] = []

        for (name, content) in entries {
            offsets.append(UInt32(out.count))
            let nameData = Data(name.utf8)
            // Local file header
            appendUInt32LE(0x0403_4B50, to: &out)
            appendUInt16LE(20, to: &out) // version
            appendUInt16LE(0, to: &out)  // flags
            appendUInt16LE(0, to: &out)  // store
            appendUInt16LE(0, to: &out)  // mod time
            appendUInt16LE(0, to: &out)  // mod date
            appendUInt32LE(0, to: &out)  // crc32
            appendUInt32LE(UInt32(content.count), to: &out)
            appendUInt32LE(UInt32(content.count), to: &out)
            appendUInt16LE(UInt16(nameData.count), to: &out)
            appendUInt16LE(0, to: &out)  // extra len
            out.append(nameData)
            out.append(content)
        }

        if let pairs = signingBlockPairs {
            var pairsData = Data()
            for (id, value) in pairs {
                appendUInt64LE(UInt64(4 + value.count), to: &pairsData)
                appendUInt32LE(id, to: &pairsData)
                pairsData.append(value)
            }
            let blockSize = UInt64(pairsData.count + 8 + 16)
            appendUInt64LE(blockSize, to: &out)
            out.append(pairsData)
            appendUInt64LE(corruptTrailingSize ? blockSize + 16 : blockSize, to: &out)
            out.append(Data("APK Sig Block 42".utf8))
        }

        let cdOffset = UInt32(out.count)
        for (idx, (name, content)) in entries.enumerated() {
            let nameData = Data(name.utf8)
            appendUInt32LE(0x0201_4B50, to: &cd)
            appendUInt16LE(20, to: &cd)
            appendUInt16LE(20, to: &cd)
            appendUInt16LE(0, to: &cd)
            appendUInt16LE(0, to: &cd)
            appendUInt16LE(0, to: &cd)
            appendUInt16LE(0, to: &cd)
            appendUInt32LE(0, to: &cd)
            appendUInt32LE(UInt32(content.count), to: &cd)
            appendUInt32LE(UInt32(content.count), to: &cd)
            appendUInt16LE(UInt16(nameData.count), to: &cd)
            appendUInt16LE(0, to: &cd)
            appendUInt16LE(0, to: &cd)
            appendUInt16LE(0, to: &cd)
            appendUInt16LE(0, to: &cd)
            appendUInt32LE(0, to: &cd)
            appendUInt32LE(offsets[idx], to: &cd)
            cd.append(nameData)
        }
        out.append(cd)

        // EOCD
        appendUInt32LE(0x0605_4B50, to: &out)
        appendUInt16LE(0, to: &out)
        appendUInt16LE(0, to: &out)
        appendUInt16LE(UInt16(entries.count), to: &out)
        appendUInt16LE(UInt16(entries.count), to: &out)
        appendUInt32LE(UInt32(cd.count), to: &out)
        appendUInt32LE(cdOffset, to: &out)
        appendUInt16LE(0, to: &out)
        return out
    }

    private func buildSignerPayload(
        algID: UInt32,
        certBytes: Data,
        v3SDKRange: (UInt32, UInt32)? = nil
    ) -> Data {
        var digestEntry = Data()
        appendUInt32LE(algID, to: &digestEntry)
        digestEntry.append(lengthPrefixed(Data([0xAA, 0xBB, 0xCC, 0xDD])))
        let digests = lengthPrefixed(lengthPrefixed(digestEntry))

        let certs = lengthPrefixed(lengthPrefixed(certBytes))

        var signedData = Data()
        signedData.append(digests)
        signedData.append(certs)
        if let (minSDK, maxSDK) = v3SDKRange {
            appendUInt32LE(minSDK, to: &signedData)
            appendUInt32LE(maxSDK, to: &signedData)
        }

        var sigEntry = Data()
        appendUInt32LE(algID, to: &sigEntry)
        sigEntry.append(lengthPrefixed(Data([0x11, 0x22])))
        let sigs = lengthPrefixed(lengthPrefixed(sigEntry))

        var signer = Data()
        signer.append(lengthPrefixed(signedData))
        if let (minSDK, maxSDK) = v3SDKRange {
            appendUInt32LE(minSDK, to: &signer)
            appendUInt32LE(maxSDK, to: &signer)
        }
        signer.append(sigs)

        return lengthPrefixed(lengthPrefixed(signer))
    }

    func testInspectsV1V2V3SignedAPK() throws {
        let certV2 = Data("FAKE-X509-CERT-V2-DATA".utf8)
        let certV3 = Data("FAKE-X509-CERT-V3-DATA".utf8)
        let expectedHashV2 = SHA256.hash(data: certV2).map { String(format: "%02x", $0) }.joined()
        let expectedHashV3 = SHA256.hash(data: certV3).map { String(format: "%02x", $0) }.joined()

        let v2Payload = buildSignerPayload(algID: 0x0103, certBytes: certV2)
        let v3Payload = buildSignerPayload(algID: 0x0201, certBytes: certV3, v3SDKRange: (28, 35))

        let apkData = buildSyntheticAPK(
            entries: [
                ("AndroidManifest.xml", Data([0x03, 0x00, 0x08, 0x00])),
                ("META-INF/MANIFEST.MF", Data("Manifest-Version: 1.0\n".utf8)),
                ("META-INF/CERT.SF", Data("Signature-Version: 1.0\n".utf8)),
                ("META-INF/CERT.RSA", Data([0x30, 0x82, 0x01, 0x02]))
            ],
            signingBlockPairs: [
                (0x7109_871A, v2Payload),
                (0xF053_68C0, v3Payload),
                (0x4272_6577, Data(repeating: 0, count: 16))
            ]
        )

        let report = try APKSignatureAnalyzer.inspect(data: apkData, filePath: "/tmp/signed.apk")
        XCTAssertTrue(report.hasAPKSigningBlock)
        XCTAssertEqual(report.zipEntryCount, 4)
        XCTAssertEqual(report.detectedSchemes, ["v1_jar", "v2", "v3"])
        XCTAssertTrue(report.v1Summary.present)
        XCTAssertEqual(report.v1Summary.signatureFiles, ["META-INF/CERT.SF"])
        XCTAssertEqual(report.v1Summary.signatureBlockFiles, ["META-INF/CERT.RSA"])
        XCTAssertEqual(report.signingBlockEntries.count, 3)

        let v2 = try XCTUnwrap(report.signingBlockEntries.first { $0.schemeName == "v2" })
        XCTAssertEqual(v2.signerCount, 1)
        XCTAssertEqual(v2.signatureAlgorithms, ["RSASSA-PKCS1-v1_5-SHA256"])
        XCTAssertEqual(v2.certificateSHA256s, [expectedHashV2])

        let v3 = try XCTUnwrap(report.signingBlockEntries.first { $0.schemeName == "v3" })
        XCTAssertEqual(v3.signerCount, 1)
        XCTAssertEqual(v3.signatureAlgorithms, ["ECDSA-SHA256"])
        XCTAssertEqual(v3.certificateSHA256s, [expectedHashV3])
        XCTAssertEqual(v3.minSDKVersion, 28)
        XCTAssertEqual(v3.maxSDKVersion, 35)
    }

    func testUnsignedAPKReportsWarning() throws {
        let apkData = buildSyntheticAPK(entries: [("AndroidManifest.xml", Data([0x01, 0x02]))])
        let report = try APKSignatureAnalyzer.inspect(data: apkData)
        XCTAssertFalse(report.hasAPKSigningBlock)
        XCTAssertFalse(report.v1Summary.present)
        XCTAssertTrue(report.detectedSchemes.isEmpty)
        XCTAssertTrue(report.warnings.contains { $0.contains("unsigned APK") })
    }

    func testFailClosedOnInvalidInputs() {
        XCTAssertThrowsError(try APKSignatureAnalyzer.inspect(data: Data())) { err in
            XCTAssertEqual(err as? APKSignatureAnalyzerError, .emptyFile)
        }
        XCTAssertThrowsError(try APKSignatureAnalyzer.inspect(data: Data("not a zip archive at all".utf8))) { err in
            XCTAssertEqual(err as? APKSignatureAnalyzerError, .notAZipArchive)
        }
        let corrupt = buildSyntheticAPK(
            entries: [("a.txt", Data([1]))],
            signingBlockPairs: [(0x4272_6577, Data([0, 0, 0, 0]))],
            corruptTrailingSize: true
        )
        XCTAssertThrowsError(try APKSignatureAnalyzer.inspect(data: corrupt)) { err in
            if case .corruptedSigningBlock = (err as? APKSignatureAnalyzerError) {
                // expected
            } else {
                XCTFail("Expected corruptedSigningBlock, got \(err)")
            }
        }
    }

    func testMCPToolContractAndTargetIsolation() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("apk-sig-mcp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let apkURL = tempDir.appendingPathComponent("demo.apk")
        let v2Payload = buildSignerPayload(algID: 0x0101, certBytes: Data("CERT".utf8))
        let apkData = buildSyntheticAPK(
            entries: [("classes.dex", Data("dex\n035\0".utf8))],
            signingBlockPairs: [(0x7109_871A, v2Payload)]
        )
        try apkData.write(to: apkURL)

        let target = WorkbenchMCPTarget(
            id: "apk-sig-target",
            name: "demo.apk",
            binaryURL: apkURL,
            facts: nil,
            ghidraResult: nil,
            annotations: [:],
            sourceKind: "apk"
        )
        let server = WorkbenchMCPServer(targets: [target])

        let okRes = await server.callToolForCLI(
            name: "unbin_inspect_apk_signature",
            argumentsJSON: Data(#"{"target_id":"apk-sig-target"}"#.utf8)
        )
        XCTAssertFalse(okRes.isError)
        let decoded = try JSONDecoder().decode(APKSignatureReport.self, from: Data(okRes.text.utf8))
        XCTAssertTrue(decoded.hasAPKSigningBlock)
        XCTAssertEqual(decoded.detectedSchemes, ["v2"])
        XCTAssertEqual(decoded.signingBlockEntries.first?.signatureAlgorithms, ["RSASSA-PSS-SHA256"])

        // Reject arbitrary path
        let pathRes = await server.callToolForCLI(
            name: "unbin_inspect_apk_signature",
            argumentsJSON: Data(#"{"target_id":"apk-sig-target","path":"/etc/passwd"}"#.utf8)
        )
        XCTAssertTrue(pathRes.isError)

        // Reject allow_execute
        let execRes = await server.callToolForCLI(
            name: "unbin_inspect_apk_signature",
            argumentsJSON: Data(#"{"target_id":"apk-sig-target","allow_execute":true}"#.utf8)
        )
        XCTAssertTrue(execRes.isError)
    }
}
