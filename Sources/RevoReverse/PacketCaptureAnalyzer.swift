import CryptoKit
import Foundation

public enum PacketCaptureAnalyzerError: Error, LocalizedError, Equatable {
    case fileNotFound(String)
    case emptyCapture
    case unsupportedFormat(String)
    case truncatedCapture(String)
    case corruptBlock(String)

    public var errorDescription: String? {
        switch self {
        case .fileNotFound(let path):
            return "Packet capture file not found: \(path)"
        case .emptyCapture:
            return "Packet capture file is empty."
        case .unsupportedFormat(let detail):
            return "Unsupported packet capture format: \(detail)"
        case .truncatedCapture(let detail):
            return "Truncated packet capture: \(detail)"
        case .corruptBlock(let detail):
            return "Corrupt packet capture block: \(detail)"
        }
    }
}

public struct PacketSummary: Codable, Equatable, Sendable {
    public let index: Int
    public let timestampSeconds: Double?
    public let capturedLength: Int
    public let originalLength: Int
    public let networkProtocol: String
    public let transportProtocol: String
    public let sourceAddress: String?
    public let destinationAddress: String?
    public let sourcePort: Int?
    public let destinationPort: Int?
    public let tcpFlags: [String]
    public let applicationHint: String?
}

public struct PacketFlowSummary: Codable, Equatable, Sendable {
    public let transportProtocol: String
    public let sourceAddress: String
    public let sourcePort: Int?
    public let destinationAddress: String
    public let destinationPort: Int?
    public let packetCount: Int
    public let totalBytes: Int
}

public struct PacketDNSQuery: Codable, Equatable, Sendable {
    public let packetIndex: Int
    public let queryName: String
    public let queryType: String
}

public struct PacketHTTPObservation: Codable, Equatable, Sendable {
    public let packetIndex: Int
    public let method: String?
    public let path: String?
    public let host: String?
    public let statusLine: String?
}

public struct PacketTLSSNIObservation: Codable, Equatable, Sendable {
    public let packetIndex: Int
    public let serverName: String
    public let destinationAddress: String?
    public let destinationPort: Int?
}

public struct PacketCaptureReport: Codable, Equatable, Sendable {
    public let schemaVersion: String
    public let fileName: String
    public let fileSize: Int
    public let fileSHA256: String
    public let captureFormat: String
    public let endianness: String
    public let timestampPrecision: String
    public let linkTypes: [String]
    public let totalPackets: Int
    public let totalCapturedBytes: Int
    public let protocolCounts: [String: Int]
    public let flows: [PacketFlowSummary]
    public let dnsQueries: [PacketDNSQuery]
    public let httpObservations: [PacketHTTPObservation]
    public let tlsSNIs: [PacketTLSSNIObservation]
    public let packets: [PacketSummary]
    public let truncatedPacketList: Bool
    public let warnings: [String]
}

public enum PacketCaptureAnalyzer {
    private static let maxPacketsHardCap = 512
    private static let maxFlowsHardCap = 128

    private struct RawPacketFrame {
        let timestampSeconds: Double?
        let linkType: UInt32
        let capturedLength: Int
        let originalLength: Int
        let payload: Data
    }

    private struct ParsedCaptureContainer {
        let format: String
        let endianness: String
        let timestampPrecision: String
        let linkTypes: [UInt32]
        let frames: [RawPacketFrame]
        let warnings: [String]
    }

    public static func inspect(url: URL, maxPackets: Int = 64) throws -> PacketCaptureReport {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw PacketCaptureAnalyzerError.fileNotFound(url.path)
        }
        let data = try Data(contentsOf: url)
        guard !data.isEmpty else {
            throw PacketCaptureAnalyzerError.emptyCapture
        }
        let sha = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let container = try parseContainer(data: data)
        return buildReport(
            fileName: url.lastPathComponent,
            fileSize: data.count,
            fileSHA256: sha,
            container: container,
            maxPackets: max(1, min(maxPackets, maxPacketsHardCap))
        )
    }

    private static func parseContainer(data: Data) throws -> ParsedCaptureContainer {
        guard data.count >= 4 else {
            throw PacketCaptureAnalyzerError.truncatedCapture("File shorter than 4-byte capture magic.")
        }
        let magicBE = readUInt32(data, offset: 0, bigEndian: true)
        switch magicBE {
        case 0xA1B2C3D4:
            return try parseClassicPCAP(data: data, bigEndian: true, nanosecond: false)
        case 0xD4C3B2A1:
            return try parseClassicPCAP(data: data, bigEndian: false, nanosecond: false)
        case 0xA1B23C4D:
            return try parseClassicPCAP(data: data, bigEndian: true, nanosecond: true)
        case 0x4D3CB2A1:
            return try parseClassicPCAP(data: data, bigEndian: false, nanosecond: true)
        case 0x0A0D0D0A:
            return try parsePCAPNG(data: data)
        default:
            throw PacketCaptureAnalyzerError.unsupportedFormat(String(format: "Unrecognized magic 0x%08X", magicBE))
        }
    }

    private static func parseClassicPCAP(data: Data, bigEndian: Bool, nanosecond: Bool) throws -> ParsedCaptureContainer {
        guard data.count >= 24 else {
            throw PacketCaptureAnalyzerError.truncatedCapture("Classic PCAP global header requires 24 bytes.")
        }
        let linkType = readUInt32(data, offset: 20, bigEndian: bigEndian)
        var frames: [RawPacketFrame] = []
        var offset = 24
        let warnings: [String] = []

        while offset < data.count {
            guard offset + 16 <= data.count else {
                throw PacketCaptureAnalyzerError.truncatedCapture("Truncated PCAP packet header at offset \(offset).")
            }
            let tsSec = readUInt32(data, offset: offset, bigEndian: bigEndian)
            let tsSub = readUInt32(data, offset: offset + 4, bigEndian: bigEndian)
            let inclLen = Int(readUInt32(data, offset: offset + 8, bigEndian: bigEndian))
            let origLen = Int(readUInt32(data, offset: offset + 12, bigEndian: bigEndian))
            offset += 16
            guard inclLen >= 0, offset + inclLen <= data.count else {
                throw PacketCaptureAnalyzerError.truncatedCapture("PCAP packet payload exceeds file length at offset \(offset).")
            }
            let subDivisor = nanosecond ? 1_000_000_000.0 : 1_000_000.0
            let ts = Double(tsSec) + Double(tsSub) / subDivisor
            let payload = data.subdata(in: offset..<(offset + inclLen))
            frames.append(RawPacketFrame(
                timestampSeconds: ts,
                linkType: linkType,
                capturedLength: inclLen,
                originalLength: origLen,
                payload: payload
            ))
            offset += inclLen
        }

        return ParsedCaptureContainer(
            format: "pcap",
            endianness: bigEndian ? "big" : "little",
            timestampPrecision: nanosecond ? "nanoseconds" : "microseconds",
            linkTypes: [linkType],
            frames: frames,
            warnings: warnings
        )
    }

    private static func parsePCAPNG(data: Data) throws -> ParsedCaptureContainer {
        guard data.count >= 28 else {
            throw PacketCaptureAnalyzerError.truncatedCapture("PCAPNG Section Header Block requires at least 28 bytes.")
        }
        let byteOrderMagicLE = readUInt32(data, offset: 8, bigEndian: false)
        let byteOrderMagicBE = readUInt32(data, offset: 8, bigEndian: true)
        let bigEndian: Bool
        if byteOrderMagicLE == 0x1A2B3C4D {
            bigEndian = false
        } else if byteOrderMagicBE == 0x1A2B3C4D {
            bigEndian = true
        } else {
            throw PacketCaptureAnalyzerError.corruptBlock("Invalid PCAPNG byte-order magic.")
        }

        var offset = 0
        var interfaces: [UInt32] = []
        var frames: [RawPacketFrame] = []
        let warnings: [String] = []

        while offset < data.count {
            guard offset + 12 <= data.count else {
                throw PacketCaptureAnalyzerError.truncatedCapture("Truncated PCAPNG block header at offset \(offset).")
            }
            let blockType = readUInt32(data, offset: offset, bigEndian: bigEndian)
            let blockLen = Int(readUInt32(data, offset: offset + 4, bigEndian: bigEndian))
            guard blockLen >= 12, blockLen % 4 == 0, offset + blockLen <= data.count else {
                throw PacketCaptureAnalyzerError.corruptBlock("Invalid PCAPNG block length \(blockLen) at offset \(offset).")
            }
            let trailingLen = Int(readUInt32(data, offset: offset + blockLen - 4, bigEndian: bigEndian))
            guard trailingLen == blockLen else {
                throw PacketCaptureAnalyzerError.corruptBlock("Mismatched PCAPNG trailing block length at offset \(offset).")
            }

            if blockType == 0x00000001 {
                guard blockLen >= 20 else {
                    throw PacketCaptureAnalyzerError.corruptBlock("IDB block too short at offset \(offset).")
                }
                let linkType = UInt32(readUInt16(data, offset: offset + 8, bigEndian: bigEndian))
                interfaces.append(linkType)
            } else if blockType == 0x00000006 {
                guard blockLen >= 32 else {
                    throw PacketCaptureAnalyzerError.corruptBlock("EPB block too short at offset \(offset).")
                }
                let ifaceID = Int(readUInt32(data, offset: offset + 8, bigEndian: bigEndian))
                let tsHigh = UInt64(readUInt32(data, offset: offset + 12, bigEndian: bigEndian))
                let tsLow = UInt64(readUInt32(data, offset: offset + 16, bigEndian: bigEndian))
                let capLen = Int(readUInt32(data, offset: offset + 20, bigEndian: bigEndian))
                let origLen = Int(readUInt32(data, offset: offset + 24, bigEndian: bigEndian))
                let payloadStart = offset + 28
                guard capLen >= 0, payloadStart + capLen <= offset + blockLen - 4 else {
                    throw PacketCaptureAnalyzerError.corruptBlock("EPB captured length exceeds block bounds at offset \(offset).")
                }
                let linkType = (ifaceID >= 0 && ifaceID < interfaces.count) ? interfaces[ifaceID] : 1
                let tsRaw = (tsHigh << 32) | tsLow
                let payload = data.subdata(in: payloadStart..<(payloadStart + capLen))
                frames.append(RawPacketFrame(
                    timestampSeconds: Double(tsRaw) / 1_000_000.0,
                    linkType: linkType,
                    capturedLength: capLen,
                    originalLength: origLen,
                    payload: payload
                ))
            } else if blockType == 0x00000003 {
                guard blockLen >= 16 else {
                    throw PacketCaptureAnalyzerError.corruptBlock("SPB block too short at offset \(offset).")
                }
                let origLen = Int(readUInt32(data, offset: offset + 8, bigEndian: bigEndian))
                let capLen = min(origLen, blockLen - 16)
                let payload = data.subdata(in: (offset + 12)..<(offset + 12 + max(0, capLen)))
                frames.append(RawPacketFrame(
                    timestampSeconds: nil,
                    linkType: interfaces.first ?? 1,
                    capturedLength: payload.count,
                    originalLength: origLen,
                    payload: payload
                ))
            }

            offset += blockLen
        }

        return ParsedCaptureContainer(
            format: "pcapng",
            endianness: bigEndian ? "big" : "little",
            timestampPrecision: "microseconds",
            linkTypes: interfaces.isEmpty ? [1] : interfaces,
            frames: frames,
            warnings: warnings
        )
    }

    private static func buildReport(
        fileName: String,
        fileSize: Int,
        fileSHA256: String,
        container: ParsedCaptureContainer,
        maxPackets: Int
    ) -> PacketCaptureReport {
        var protocolCounts: [String: Int] = [:]
        var flowMap: [String: (proto: String, src: String, sport: Int?, dst: String, dport: Int?, count: Int, bytes: Int)] = [:]
        var dnsQueries: [PacketDNSQuery] = []
        var httpObs: [PacketHTTPObservation] = []
        var tlsSNIs: [PacketTLSSNIObservation] = []
        var summaries: [PacketSummary] = []
        var totalBytes = 0

        for (idx, frame) in container.frames.enumerated() {
            totalBytes += frame.capturedLength
            let decoded = decodeFrame(frame: frame, index: idx)
            protocolCounts[decoded.summary.transportProtocol, default: 0] += 1
            if let dns = decoded.dns {
                dnsQueries.append(contentsOf: dns)
            }
            if let http = decoded.http {
                httpObs.append(http)
            }
            if let sni = decoded.tlsSNI {
                tlsSNIs.append(sni)
            }
            if let src = decoded.summary.sourceAddress, let dst = decoded.summary.destinationAddress {
                let key = "\(decoded.summary.transportProtocol)|\(src):\(decoded.summary.sourcePort ?? -1)->\(dst):\(decoded.summary.destinationPort ?? -1)"
                var entry = flowMap[key] ?? (decoded.summary.transportProtocol, src, decoded.summary.sourcePort, dst, decoded.summary.destinationPort, 0, 0)
                entry.count += 1
                entry.bytes += frame.capturedLength
                flowMap[key] = entry
            }
            if summaries.count < maxPackets {
                summaries.append(decoded.summary)
            }
        }

        let sortedFlows = flowMap.values
            .sorted { ($0.count, $0.bytes, $0.src) > ($1.count, $1.bytes, $1.src) }
            .prefix(maxFlowsHardCap)
            .map {
                PacketFlowSummary(
                    transportProtocol: $0.proto,
                    sourceAddress: $0.src,
                    sourcePort: $0.sport,
                    destinationAddress: $0.dst,
                    destinationPort: $0.dport,
                    packetCount: $0.count,
                    totalBytes: $0.bytes
                )
            }

        let linkNames = Array(Set(container.linkTypes)).sorted().map(linkTypeName)
        return PacketCaptureReport(
            schemaVersion: "unbin.packet-capture.v1",
            fileName: fileName,
            fileSize: fileSize,
            fileSHA256: fileSHA256,
            captureFormat: container.format,
            endianness: container.endianness,
            timestampPrecision: container.timestampPrecision,
            linkTypes: linkNames,
            totalPackets: container.frames.count,
            totalCapturedBytes: totalBytes,
            protocolCounts: protocolCounts,
            flows: sortedFlows,
            dnsQueries: dnsQueries,
            httpObservations: httpObs,
            tlsSNIs: tlsSNIs,
            packets: summaries,
            truncatedPacketList: container.frames.count > summaries.count,
            warnings: container.warnings
        )
    }

    private struct DecodedFrameResult {
        let summary: PacketSummary
        let dns: [PacketDNSQuery]?
        let http: PacketHTTPObservation?
        let tlsSNI: PacketTLSSNIObservation?
    }

    private static func decodeFrame(frame: RawPacketFrame, index: Int) -> DecodedFrameResult {
        let bytes = frame.payload
        guard let (ipOffset, ipVersion) = locateIPHeader(bytes: bytes, linkType: frame.linkType) else {
            return DecodedFrameResult(
                summary: PacketSummary(
                    index: index,
                    timestampSeconds: frame.timestampSeconds,
                    capturedLength: frame.capturedLength,
                    originalLength: frame.originalLength,
                    networkProtocol: "other",
                    transportProtocol: "unknown",
                    sourceAddress: nil,
                    destinationAddress: nil,
                    sourcePort: nil,
                    destinationPort: nil,
                    tcpFlags: [],
                    applicationHint: nil
                ),
                dns: nil,
                http: nil,
                tlsSNI: nil
            )
        }

        let netProto: String
        let srcAddr: String
        let dstAddr: String
        let l4ProtoNum: UInt8
        let l4Offset: Int

        if ipVersion == 4, ipOffset + 20 <= bytes.count {
            let ihl = Int(bytes[ipOffset] & 0x0F) * 4
            guard ihl >= 20, ipOffset + ihl <= bytes.count else {
                return fallbackSummary(frame: frame, index: index, netProto: "ipv4")
            }
            netProto = "ipv4"
            l4ProtoNum = bytes[ipOffset + 9]
            srcAddr = "\(bytes[ipOffset + 12]).\(bytes[ipOffset + 13]).\(bytes[ipOffset + 14]).\(bytes[ipOffset + 15])"
            dstAddr = "\(bytes[ipOffset + 16]).\(bytes[ipOffset + 17]).\(bytes[ipOffset + 18]).\(bytes[ipOffset + 19])"
            l4Offset = ipOffset + ihl
        } else if ipVersion == 6, ipOffset + 40 <= bytes.count {
            netProto = "ipv6"
            l4ProtoNum = bytes[ipOffset + 6]
            srcAddr = formatIPv6(bytes, offset: ipOffset + 8)
            dstAddr = formatIPv6(bytes, offset: ipOffset + 24)
            l4Offset = ipOffset + 40
        } else {
            return fallbackSummary(frame: frame, index: index, netProto: "unknown")
        }

        var transport = "ip-\(l4ProtoNum)"
        var sport: Int?
        var dport: Int?
        var tcpFlags: [String] = []
        var appOffset: Int?

        if l4ProtoNum == 6, l4Offset + 20 <= bytes.count {
            transport = "tcp"
            sport = Int(readUInt16(bytes, offset: l4Offset, bigEndian: true))
            dport = Int(readUInt16(bytes, offset: l4Offset + 2, bigEndian: true))
            let dataOffset = Int((bytes[l4Offset + 12] >> 4) & 0x0F) * 4
            let flagsByte = bytes[l4Offset + 13]
            tcpFlags = decodeTCPFlags(flagsByte)
            if dataOffset >= 20, l4Offset + dataOffset <= bytes.count {
                appOffset = l4Offset + dataOffset
            }
        } else if l4ProtoNum == 17, l4Offset + 8 <= bytes.count {
            transport = "udp"
            sport = Int(readUInt16(bytes, offset: l4Offset, bigEndian: true))
            dport = Int(readUInt16(bytes, offset: l4Offset + 2, bigEndian: true))
            appOffset = l4Offset + 8
        } else if l4ProtoNum == 1 {
            transport = "icmp"
        } else if l4ProtoNum == 58 {
            transport = "icmpv6"
        }

        var dns: [PacketDNSQuery]?
        var http: PacketHTTPObservation?
        var tlsSNI: PacketTLSSNIObservation?
        var appHint: String?

        if let payloadStart = appOffset, payloadStart < bytes.count {
            let appPayload = bytes.subdata(in: payloadStart..<bytes.count)
            if (sport == 53 || dport == 53), transport == "udp" {
                let parsedDNS = parseDNSQueries(payload: appPayload, packetIndex: index)
                if !parsedDNS.isEmpty {
                    dns = parsedDNS
                    appHint = "dns:\(parsedDNS[0].queryName)"
                }
            }
            if transport == "tcp", appHint == nil {
                if let sni = parseTLSClientHelloSNI(payload: appPayload) {
                    tlsSNI = PacketTLSSNIObservation(
                        packetIndex: index,
                        serverName: sni,
                        destinationAddress: dstAddr,
                        destinationPort: dport
                    )
                    appHint = "tls-sni:\(sni)"
                } else if let parsedHTTP = parseHTTP(payload: appPayload, packetIndex: index) {
                    http = parsedHTTP
                    if let method = parsedHTTP.method, let path = parsedHTTP.path {
                        appHint = "http:\(method) \(path)"
                    } else if let status = parsedHTTP.statusLine {
                        appHint = "http:\(status)"
                    }
                }
            }
        }

        let summary = PacketSummary(
            index: index,
            timestampSeconds: frame.timestampSeconds,
            capturedLength: frame.capturedLength,
            originalLength: frame.originalLength,
            networkProtocol: netProto,
            transportProtocol: transport,
            sourceAddress: srcAddr,
            destinationAddress: dstAddr,
            sourcePort: sport,
            destinationPort: dport,
            tcpFlags: tcpFlags,
            applicationHint: appHint
        )
        return DecodedFrameResult(summary: summary, dns: dns, http: http, tlsSNI: tlsSNI)
    }

    private static func fallbackSummary(frame: RawPacketFrame, index: Int, netProto: String) -> DecodedFrameResult {
        DecodedFrameResult(
            summary: PacketSummary(
                index: index,
                timestampSeconds: frame.timestampSeconds,
                capturedLength: frame.capturedLength,
                originalLength: frame.originalLength,
                networkProtocol: netProto,
                transportProtocol: "unknown",
                sourceAddress: nil,
                destinationAddress: nil,
                sourcePort: nil,
                destinationPort: nil,
                tcpFlags: [],
                applicationHint: nil
            ),
            dns: nil,
            http: nil,
            tlsSNI: nil
        )
    }

    private static func locateIPHeader(bytes: Data, linkType: UInt32) -> (Int, Int)? {
        switch linkType {
        case 1: // DLT_EN10MB (Ethernet)
            guard bytes.count >= 14 else { return nil }
            var etherType = readUInt16(bytes, offset: 12, bigEndian: true)
            var offset = 14
            if etherType == 0x8100, bytes.count >= 18 {
                etherType = readUInt16(bytes, offset: 16, bigEndian: true)
                offset = 18
            }
            if etherType == 0x0800 { return (offset, 4) }
            if etherType == 0x86DD { return (offset, 6) }
            return nil
        case 0, 108: // DLT_NULL / DLT_LOOP
            guard bytes.count >= 4 else { return nil }
            let familyLE = readUInt32(bytes, offset: 0, bigEndian: false)
            let familyBE = readUInt32(bytes, offset: 0, bigEndian: true)
            if familyLE == 2 || familyBE == 2 { return (4, 4) }
            if [10, 24, 28, 30].contains(familyLE) || [10, 24, 28, 30].contains(familyBE) { return (4, 6) }
            return nil
        case 101, 228, 229: // Raw IP
            guard !bytes.isEmpty else { return nil }
            let ver = Int((bytes[0] >> 4) & 0x0F)
            return (ver == 4 || ver == 6) ? (0, ver) : nil
        default:
            return nil
        }
    }

    private static func parseDNSQueries(payload: Data, packetIndex: Int) -> [PacketDNSQuery] {
        guard payload.count >= 12 else { return [] }
        let qdCount = Int(readUInt16(payload, offset: 4, bigEndian: true))
        guard qdCount > 0, qdCount <= 16 else { return [] }
        var offset = 12
        var results: [PacketDNSQuery] = []

        for _ in 0..<qdCount {
            guard let (name, nextOffset) = readDNSName(payload, startOffset: offset),
                  nextOffset + 4 <= payload.count else { break }
            let qtype = readUInt16(payload, offset: nextOffset, bigEndian: true)
            offset = nextOffset + 4
            if !name.isEmpty {
                results.append(PacketDNSQuery(
                    packetIndex: packetIndex,
                    queryName: name,
                    queryType: dnsTypeName(qtype)
                ))
            }
        }
        return results
    }

    private static func readDNSName(_ data: Data, startOffset: Int) -> (String, Int)? {
        var labels: [String] = []
        var offset = startOffset
        var jumped = false
        var returnOffset = startOffset
        var steps = 0

        while offset < data.count && steps < 64 {
            steps += 1
            let len = Int(data[offset])
            if len == 0 {
                if !jumped { returnOffset = offset + 1 }
                return (labels.joined(separator: "."), returnOffset)
            }
            if (len & 0xC0) == 0xC0 {
                guard offset + 1 < data.count else { return nil }
                let ptr = ((len & 0x3F) << 8) | Int(data[offset + 1])
                if !jumped {
                    returnOffset = offset + 2
                    jumped = true
                }
                offset = ptr
                continue
            }
            guard len <= 63, offset + 1 + len <= data.count else { return nil }
            let labelData = data.subdata(in: (offset + 1)..<(offset + 1 + len))
            let label = String(data: labelData, encoding: .utf8) ?? ""
            labels.append(label)
            offset += 1 + len
        }
        return nil
    }

    private static func parseHTTP(payload: Data, packetIndex: Int) -> PacketHTTPObservation? {
        let prefixLen = min(payload.count, 1024)
        guard let text = String(data: payload.prefix(prefixLen), encoding: .utf8) else { return nil }
        let lines = text.components(separatedBy: "\r\n")
        guard let firstLine = lines.first, !firstLine.isEmpty else { return nil }
        let methods = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH "]
        if methods.contains(where: { firstLine.hasPrefix($0) }) {
            let parts = firstLine.split(separator: " ")
            guard parts.count >= 2 else { return nil }
            var host: String?
            for line in lines.dropFirst() {
                if line.isEmpty { break }
                if line.lowercased().hasPrefix("host:") {
                    host = line.dropFirst(5).trimmingCharacters(in: .whitespaces)
                    break
                }
            }
            return PacketHTTPObservation(
                packetIndex: packetIndex,
                method: String(parts[0]),
                path: String(parts[1]),
                host: host,
                statusLine: nil
            )
        }
        if firstLine.hasPrefix("HTTP/1.") {
            return PacketHTTPObservation(
                packetIndex: packetIndex,
                method: nil,
                path: nil,
                host: nil,
                statusLine: firstLine
            )
        }
        return nil
    }

    private static func parseTLSClientHelloSNI(payload: Data) -> String? {
        guard payload.count >= 43, payload[0] == 0x16, payload[5] == 0x01 else { return nil }
        var offset = 43 // Record(5) + Handshake(4) + Version(2) + Random(32)
        guard offset < payload.count else { return nil }
        let sessionIDLen = Int(payload[offset])
        offset += 1 + sessionIDLen
        guard offset + 2 <= payload.count else { return nil }
        let cipherSuitesLen = Int(readUInt16(payload, offset: offset, bigEndian: true))
        offset += 2 + cipherSuitesLen
        guard offset < payload.count else { return nil }
        let compLen = Int(payload[offset])
        offset += 1 + compLen
        guard offset + 2 <= payload.count else { return nil }
        let extTotalLen = Int(readUInt16(payload, offset: offset, bigEndian: true))
        offset += 2
        let extEnd = min(payload.count, offset + extTotalLen)

        while offset + 4 <= extEnd {
            let extType = readUInt16(payload, offset: offset, bigEndian: true)
            let extLen = Int(readUInt16(payload, offset: offset + 2, bigEndian: true))
            offset += 4
            guard offset + extLen <= extEnd else { break }
            if extType == 0x0000, extLen >= 5 {
                let nameType = payload[offset + 2]
                let nameLen = Int(readUInt16(payload, offset: offset + 3, bigEndian: true))
                if nameType == 0, offset + 5 + nameLen <= offset + extLen {
                    let nameData = payload.subdata(in: (offset + 5)..<(offset + 5 + nameLen))
                    return String(data: nameData, encoding: .utf8)
                }
            }
            offset += extLen
        }
        return nil
    }

    private static func decodeTCPFlags(_ byte: UInt8) -> [String] {
        var flags: [String] = []
        if (byte & 0x01) != 0 { flags.append("FIN") }
        if (byte & 0x02) != 0 { flags.append("SYN") }
        if (byte & 0x04) != 0 { flags.append("RST") }
        if (byte & 0x08) != 0 { flags.append("PSH") }
        if (byte & 0x10) != 0 { flags.append("ACK") }
        if (byte & 0x20) != 0 { flags.append("URG") }
        return flags
    }

    private static func formatIPv6(_ data: Data, offset: Int) -> String {
        var groups: [String] = []
        for idx in 0..<8 {
            let value = readUInt16(data, offset: offset + idx * 2, bigEndian: true)
            groups.append(String(format: "%x", value))
        }
        return groups.joined(separator: ":")
    }

    private static func linkTypeName(_ linkType: UInt32) -> String {
        switch linkType {
        case 0: return "BSD_NULL"
        case 1: return "ETHERNET"
        case 101: return "RAW_IP"
        case 108: return "BSD_LOOP"
        case 228: return "IPV4"
        case 229: return "IPV6"
        default: return "DLT_\(linkType)"
        }
    }

    private static func dnsTypeName(_ qtype: UInt16) -> String {
        switch qtype {
        case 1: return "A"
        case 2: return "NS"
        case 5: return "CNAME"
        case 12: return "PTR"
        case 15: return "MX"
        case 16: return "TXT"
        case 28: return "AAAA"
        case 33: return "SRV"
        default: return "TYPE_\(qtype)"
        }
    }

    private static func readUInt16(_ data: Data, offset: Int, bigEndian: Bool) -> UInt16 {
        let b0 = UInt16(data[offset])
        let b1 = UInt16(data[offset + 1])
        return bigEndian ? ((b0 << 8) | b1) : ((b1 << 8) | b0)
    }

    private static func readUInt32(_ data: Data, offset: Int, bigEndian: Bool) -> UInt32 {
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1])
        let b2 = UInt32(data[offset + 2])
        let b3 = UInt32(data[offset + 3])
        return bigEndian
            ? ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
            : ((b3 << 24) | (b2 << 16) | (b1 << 8) | b0)
    }
}
