import Foundation
import XCTest
@testable import RevoReverse

final class PacketCaptureAnalyzerTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PacketCaptureAnalyzerTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    func testClassicPCAPExtractsDNSHTTPTLSSNIAndFlows() throws {
        let dnsFrame = buildEthernetIPv4UDPFrame(
            srcIP: [192, 168, 1, 10],
            dstIP: [8, 8, 8, 8],
            srcPort: 53124,
            dstPort: 53,
            payload: buildDNSQuery(domain: "api.example.com", qtype: 1)
        )
        let httpPayload = Data("GET /v1/check HTTP/1.1\r\nHost: telemetry.example.org\r\n\r\n".utf8)
        let httpFrame = buildEthernetIPv4TCPFrame(
            srcIP: [192, 168, 1, 10],
            dstIP: [93, 184, 216, 34],
            srcPort: 54001,
            dstPort: 80,
            flags: 0x18, // PSH+ACK
            payload: httpPayload
        )
        let tlsFrame = buildEthernetIPv4TCPFrame(
            srcIP: [192, 168, 1, 10],
            dstIP: [93, 184, 216, 34],
            srcPort: 54002,
            dstPort: 443,
            flags: 0x18,
            payload: buildTLSClientHello(sni: "secure.example.net")
        )

        let pcapData = buildClassicPCAP(linkType: 1, frames: [dnsFrame, httpFrame, tlsFrame])
        let pcapURL = tempDir.appendingPathComponent("sample.pcap")
        try pcapData.write(to: pcapURL)

        let report = try PacketCaptureAnalyzer.inspect(url: pcapURL)
        XCTAssertEqual(report.schemaVersion, "unbin.packet-capture.v1")
        XCTAssertEqual(report.captureFormat, "pcap")
        XCTAssertEqual(report.endianness, "little")
        XCTAssertEqual(report.timestampPrecision, "microseconds")
        XCTAssertEqual(report.linkTypes, ["ETHERNET"])
        XCTAssertEqual(report.totalPackets, 3)
        XCTAssertEqual(report.protocolCounts["udp"], 1)
        XCTAssertEqual(report.protocolCounts["tcp"], 2)
        XCTAssertEqual(report.flows.count, 3)

        XCTAssertEqual(report.dnsQueries.count, 1)
        XCTAssertEqual(report.dnsQueries[0].queryName, "api.example.com")
        XCTAssertEqual(report.dnsQueries[0].queryType, "A")

        XCTAssertEqual(report.httpObservations.count, 1)
        XCTAssertEqual(report.httpObservations[0].method, "GET")
        XCTAssertEqual(report.httpObservations[0].path, "/v1/check")
        XCTAssertEqual(report.httpObservations[0].host, "telemetry.example.org")

        XCTAssertEqual(report.tlsSNIs.count, 1)
        XCTAssertEqual(report.tlsSNIs[0].serverName, "secure.example.net")
        XCTAssertEqual(report.tlsSNIs[0].destinationPort, 443)
    }

    func testPCAPNGWithBSDLoopbackDecodesHTTPResponse() throws {
        var loopbackFrame = Data()
        appendUInt32LE(&loopbackFrame, 2) // AF_INET
        let httpResp = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        loopbackFrame.append(buildIPv4TCPPacket(
            srcIP: [127, 0, 0, 1],
            dstIP: [127, 0, 0, 1],
            srcPort: 8080,
            dstPort: 51234,
            flags: 0x18,
            payload: httpResp
        ))

        let pcapngData = buildPCAPNG(linkType: 0, frames: [loopbackFrame])
        let url = tempDir.appendingPathComponent("loopback.pcapng")
        try pcapngData.write(to: url)

        let report = try PacketCaptureAnalyzer.inspect(url: url)
        XCTAssertEqual(report.captureFormat, "pcapng")
        XCTAssertEqual(report.linkTypes, ["BSD_NULL"])
        XCTAssertEqual(report.totalPackets, 1)
        XCTAssertEqual(report.packets[0].sourceAddress, "127.0.0.1")
        XCTAssertEqual(report.packets[0].sourcePort, 8080)
        XCTAssertTrue(report.packets[0].tcpFlags.contains("PSH"))
        XCTAssertTrue(report.packets[0].tcpFlags.contains("ACK"))
        XCTAssertEqual(report.httpObservations.first?.statusLine, "HTTP/1.1 200 OK")
    }

    func testFailClosedOnEmptyTruncatedAndUnsupportedFiles() throws {
        let emptyURL = tempDir.appendingPathComponent("empty.pcap")
        try Data().write(to: emptyURL)
        XCTAssertThrowsError(try PacketCaptureAnalyzer.inspect(url: emptyURL)) { err in
            XCTAssertEqual(err as? PacketCaptureAnalyzerError, .emptyCapture)
        }

        let badURL = tempDir.appendingPathComponent("not-a-pcap.bin")
        try Data("NOT_A_PCAP_FILE_HEADER".utf8).write(to: badURL)
        XCTAssertThrowsError(try PacketCaptureAnalyzer.inspect(url: badURL)) { err in
            guard case .unsupportedFormat? = err as? PacketCaptureAnalyzerError else {
                XCTFail("Expected unsupportedFormat, got \(err)")
                return
            }
        }

        let truncURL = tempDir.appendingPathComponent("trunc.pcap")
        var trunc = Data()
        appendUInt32LE(&trunc, 0xA1B2C3D4)
        appendUInt16LE(&trunc, 2)
        appendUInt16LE(&trunc, 4)
        try trunc.write(to: truncURL)
        XCTAssertThrowsError(try PacketCaptureAnalyzer.inspect(url: truncURL)) { err in
            guard case .truncatedCapture? = err as? PacketCaptureAnalyzerError else {
                XCTFail("Expected truncatedCapture, got \(err)")
                return
            }
        }
    }

    func testMCPInspectPacketCaptureAndGuards() async throws {
        let frame = buildEthernetIPv4UDPFrame(
            srcIP: [10, 0, 0, 2],
            dstIP: [1, 1, 1, 1],
            srcPort: 40000,
            dstPort: 53,
            payload: buildDNSQuery(domain: "unbin.local", qtype: 28)
        )
        let pcapURL = tempDir.appendingPathComponent("mcp.pcap")
        try buildClassicPCAP(linkType: 1, frames: [frame]).write(to: pcapURL)

        let server = WorkbenchMCPServer(targets: [
            WorkbenchMCPTarget(
                id: "pcap-target",
                name: "mcp.pcap",
                binaryURL: pcapURL,
                facts: nil,
                ghidraResult: nil,
                annotations: [:],
                sourceKind: "packet_capture"
            )
        ])

        let listLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#
        )
        XCTAssertTrue(listLine?.contains("unbin_inspect_packet_capture") == true)

        let okLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"unbin_inspect_packet_capture","arguments":{"target_id":"pcap-target","max_packets":10}}}"#
        )
        let okText = try XCTUnwrap(okLine)
        XCTAssertTrue(okText.contains("\"isError\":false"))
        XCTAssertTrue(okText.contains("unbin.local"))
        XCTAssertTrue(okText.contains("AAAA"))

        let pathLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"unbin_inspect_packet_capture","arguments":{"target_id":"pcap-target","path":"/etc/passwd"}}}"#
        )
        XCTAssertTrue(pathLine?.contains("TARGET_ISOLATION_VIOLATION") == true)

        let execLine = await server.handleJSONRPCLine(
            #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"unbin_inspect_packet_capture","arguments":{"target_id":"pcap-target","allow_execute":true}}}"#
        )
        XCTAssertTrue(execLine?.contains("PERMISSION_DENIED_READ_ONLY") == true)
    }

    // MARK: - Synthetic Capture Builders

    private func buildClassicPCAP(linkType: UInt32, frames: [Data]) -> Data {
        var out = Data()
        appendUInt32LE(&out, 0xA1B2C3D4)
        appendUInt16LE(&out, 2)
        appendUInt16LE(&out, 4)
        appendUInt32LE(&out, 0)
        appendUInt32LE(&out, 0)
        appendUInt32LE(&out, 65535)
        appendUInt32LE(&out, linkType)
        for (idx, frame) in frames.enumerated() {
            appendUInt32LE(&out, UInt32(1_700_000_000 + idx))
            appendUInt32LE(&out, 123_456)
            appendUInt32LE(&out, UInt32(frame.count))
            appendUInt32LE(&out, UInt32(frame.count))
            out.append(frame)
        }
        return out
    }

    private func buildPCAPNG(linkType: UInt16, frames: [Data]) -> Data {
        var out = Data()
        // SHB (28 bytes)
        appendUInt32LE(&out, 0x0A0D0D0A)
        appendUInt32LE(&out, 28)
        appendUInt32LE(&out, 0x1A2B3C4D)
        appendUInt16LE(&out, 1)
        appendUInt16LE(&out, 0)
        appendUInt32LE(&out, 0xFFFFFFFF)
        appendUInt32LE(&out, 0xFFFFFFFF)
        appendUInt32LE(&out, 28)

        // IDB (20 bytes)
        appendUInt32LE(&out, 0x00000001)
        appendUInt32LE(&out, 20)
        appendUInt16LE(&out, linkType)
        appendUInt16LE(&out, 0)
        appendUInt32LE(&out, 65535)
        appendUInt32LE(&out, 20)

        for frame in frames {
            let paddedLen = (frame.count + 3) & ~3
            let blockLen = UInt32(32 + paddedLen)
            appendUInt32LE(&out, 0x00000006)
            appendUInt32LE(&out, blockLen)
            appendUInt32LE(&out, 0) // interface_id
            appendUInt32LE(&out, 0) // ts_high
            appendUInt32LE(&out, 1_000_000) // ts_low
            appendUInt32LE(&out, UInt32(frame.count))
            appendUInt32LE(&out, UInt32(frame.count))
            out.append(frame)
            if paddedLen > frame.count {
                out.append(Data(repeating: 0, count: paddedLen - frame.count))
            }
            appendUInt32LE(&out, blockLen)
        }
        return out
    }

    private func buildEthernetIPv4UDPFrame(srcIP: [UInt8], dstIP: [UInt8], srcPort: UInt16, dstPort: UInt16, payload: Data) -> Data {
        var eth = Data(repeating: 0, count: 12)
        appendUInt16BE(&eth, 0x0800)
        var ip = Data([0x45, 0x00])
        let totalLen = UInt16(20 + 8 + payload.count)
        appendUInt16BE(&ip, totalLen)
        appendUInt32BE(&ip, 0)
        ip.append(contentsOf: [64, 17, 0, 0])
        ip.append(contentsOf: srcIP)
        ip.append(contentsOf: dstIP)
        var udp = Data()
        appendUInt16BE(&udp, srcPort)
        appendUInt16BE(&udp, dstPort)
        appendUInt16BE(&udp, UInt16(8 + payload.count))
        appendUInt16BE(&udp, 0)
        return eth + ip + udp + payload
    }

    private func buildEthernetIPv4TCPFrame(srcIP: [UInt8], dstIP: [UInt8], srcPort: UInt16, dstPort: UInt16, flags: UInt8, payload: Data) -> Data {
        var eth = Data(repeating: 0, count: 12)
        appendUInt16BE(&eth, 0x0800)
        return eth + buildIPv4TCPPacket(srcIP: srcIP, dstIP: dstIP, srcPort: srcPort, dstPort: dstPort, flags: flags, payload: payload)
    }

    private func buildIPv4TCPPacket(srcIP: [UInt8], dstIP: [UInt8], srcPort: UInt16, dstPort: UInt16, flags: UInt8, payload: Data) -> Data {
        var ip = Data([0x45, 0x00])
        appendUInt16BE(&ip, UInt16(20 + 20 + payload.count))
        appendUInt32BE(&ip, 0)
        ip.append(contentsOf: [64, 6, 0, 0])
        ip.append(contentsOf: srcIP)
        ip.append(contentsOf: dstIP)
        var tcp = Data()
        appendUInt16BE(&tcp, srcPort)
        appendUInt16BE(&tcp, dstPort)
        appendUInt32BE(&tcp, 1)
        appendUInt32BE(&tcp, 1)
        tcp.append(contentsOf: [0x50, flags, 0x20, 0x00, 0, 0, 0, 0])
        return ip + tcp + payload
    }

    private func buildDNSQuery(domain: String, qtype: UInt16) -> Data {
        var out = Data()
        appendUInt16BE(&out, 0x1234) // ID
        appendUInt16BE(&out, 0x0100) // standard query
        appendUInt16BE(&out, 1) // QDCOUNT
        appendUInt16BE(&out, 0)
        appendUInt16BE(&out, 0)
        appendUInt16BE(&out, 0)
        for label in domain.split(separator: ".") {
            out.append(UInt8(label.utf8.count))
            out.append(contentsOf: label.utf8)
        }
        out.append(0)
        appendUInt16BE(&out, qtype)
        appendUInt16BE(&out, 1) // IN
        return out
    }

    private func buildTLSClientHello(sni: String) -> Data {
        let hostBytes = Data(sni.utf8)
        var sniExt = Data()
        appendUInt16BE(&sniExt, 0x0000) // server_name
        appendUInt16BE(&sniExt, UInt16(hostBytes.count + 5))
        appendUInt16BE(&sniExt, UInt16(hostBytes.count + 3))
        sniExt.append(0x00) // host_name
        appendUInt16BE(&sniExt, UInt16(hostBytes.count))
        sniExt.append(hostBytes)

        var body = Data()
        appendUInt16BE(&body, 0x0303) // TLS 1.2
        body.append(Data(repeating: 0xAA, count: 32)) // random
        body.append(0) // session id len
        appendUInt16BE(&body, 2) // cipher suites len
        appendUInt16BE(&body, 0x1301) // TLS_AES_128_GCM_SHA256
        body.append(1) // compression methods len
        body.append(0) // null
        appendUInt16BE(&body, UInt16(sniExt.count))
        body.append(sniExt)

        var handshake = Data([0x01]) // ClientHello
        handshake.append(UInt8((body.count >> 16) & 0xFF))
        handshake.append(UInt8((body.count >> 8) & 0xFF))
        handshake.append(UInt8(body.count & 0xFF))
        handshake.append(body)

        var record = Data([0x16, 0x03, 0x01])
        appendUInt16BE(&record, UInt16(handshake.count))
        record.append(handshake)
        return record
    }

    private func appendUInt16LE(_ data: inout Data, _ value: UInt16) {
        var v = value.littleEndian
        data.append(Data(bytes: &v, count: 2))
    }

    private func appendUInt32LE(_ data: inout Data, _ value: UInt32) {
        var v = value.littleEndian
        data.append(Data(bytes: &v, count: 4))
    }

    private func appendUInt16BE(_ data: inout Data, _ value: UInt16) {
        var v = value.bigEndian
        data.append(Data(bytes: &v, count: 2))
    }

    private func appendUInt32BE(_ data: inout Data, _ value: UInt32) {
        var v = value.bigEndian
        data.append(Data(bytes: &v, count: 4))
    }
}
