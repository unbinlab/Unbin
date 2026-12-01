import CryptoKit
import Foundation

enum BinaryByteInspectorError: LocalizedError, Equatable, Sendable {
    case fileNotFound(String)
    case emptyFile
    case offsetOutOfBounds(offset: Int, fileSize: Int)
    case unmappedVirtualAddress(UInt64)
    case invalidHexPattern(String)
    case invalidOperation(String)

    var errorDescription: String? {
        switch self {
        case .fileNotFound(let path):
            return "Binary file not found: \(path)"
        case .emptyFile:
            return "Binary file is empty."
        case .offsetOutOfBounds(let offset, let fileSize):
            return "File offset \(offset) is out of bounds for file size \(fileSize)."
        case .unmappedVirtualAddress(let va):
            return String(format: "Virtual address 0x%llx is not mapped to any file offset.", va)
        case .invalidHexPattern(let reason):
            return "Invalid hex byte pattern: \(reason)"
        case .invalidOperation(let op):
            return "Unsupported binary byte inspection operation: \(op)"
        }
    }
}

struct BinarySectionMapping: Codable, Equatable, Sendable {
    var segmentName: String
    var sectionName: String
    var virtualAddress: UInt64
    var fileOffset: UInt64
    var size: UInt64
    var permissions: String

    enum CodingKeys: String, CodingKey {
        case segmentName = "segment_name"
        case sectionName = "section_name"
        case virtualAddress = "virtual_address"
        case fileOffset = "file_offset"
        case size
        case permissions
    }
}

struct BinaryReadBytesResult: Codable, Equatable, Sendable {
    var operation: String
    var format: String
    var fileSize: Int
    var fileSHA256: String
    var fileOffset: Int
    var virtualAddress: UInt64?
    var length: Int
    var hex: String
    var asciiPreview: String
    var sliceSHA256: String
    var sectionName: String?

    enum CodingKeys: String, CodingKey {
        case operation
        case format
        case fileSize = "file_size"
        case fileSHA256 = "file_sha256"
        case fileOffset = "file_offset"
        case virtualAddress = "virtual_address"
        case length
        case hex
        case asciiPreview = "ascii_preview"
        case sliceSHA256 = "slice_sha256"
        case sectionName = "section_name"
    }
}

struct BinaryByteSearchHit: Codable, Equatable, Sendable {
    var fileOffset: Int
    var virtualAddress: UInt64?
    var sectionName: String?
    var matchedHex: String
    var contextHex: String

    enum CodingKeys: String, CodingKey {
        case fileOffset = "file_offset"
        case virtualAddress = "virtual_address"
        case sectionName = "section_name"
        case matchedHex = "matched_hex"
        case contextHex = "context_hex"
    }
}

struct BinarySearchBytesResult: Codable, Equatable, Sendable {
    var operation: String
    var format: String
    var fileSize: Int
    var pattern: String
    var totalHits: Int
    var truncated: Bool
    var hits: [BinaryByteSearchHit]

    enum CodingKeys: String, CodingKey {
        case operation
        case format
        case fileSize = "file_size"
        case pattern
        case totalHits = "total_hits"
        case truncated
        case hits
    }
}

struct BinaryEntropyWindow: Codable, Equatable, Sendable {
    var offset: Int
    var length: Int
    var entropy: Double
    var classification: String
}

struct BinarySectionEntropy: Codable, Equatable, Sendable {
    var segmentName: String
    var sectionName: String
    var fileOffset: UInt64
    var size: UInt64
    var entropy: Double

    enum CodingKeys: String, CodingKey {
        case segmentName = "segment_name"
        case sectionName = "section_name"
        case fileOffset = "file_offset"
        case size
        case entropy
    }
}

struct BinaryByteEntropyResult: Codable, Equatable, Sendable {
    var operation: String
    var format: String
    var fileSize: Int
    var fileSHA256: String
    var overallEntropy: Double
    var windowSize: Int
    var windowCount: Int
    var highEntropyWindowCount: Int
    var lowEntropyWindowCount: Int
    var suspectedPackedOrEncrypted: Bool
    var peakWindows: [BinaryEntropyWindow]
    var sectionEntropies: [BinarySectionEntropy]

    enum CodingKeys: String, CodingKey {
        case operation
        case format
        case fileSize = "file_size"
        case fileSHA256 = "file_sha256"
        case overallEntropy = "overall_entropy"
        case windowSize = "window_size"
        case windowCount = "window_count"
        case highEntropyWindowCount = "high_entropy_window_count"
        case lowEntropyWindowCount = "low_entropy_window_count"
        case suspectedPackedOrEncrypted = "suspected_packed_or_encrypted"
        case peakWindows = "peak_windows"
        case sectionEntropies = "section_entropies"
    }
}

struct BinaryAddressMappingResult: Codable, Equatable, Sendable {
    var operation: String
    var format: String
    var virtualAddress: UInt64?
    var fileOffset: UInt64?
    var segmentName: String?
    var sectionName: String?
    var permissions: String?
    var mapped: Bool

    enum CodingKeys: String, CodingKey {
        case operation
        case format
        case virtualAddress = "virtual_address"
        case fileOffset = "file_offset"
        case segmentName = "segment_name"
        case sectionName = "section_name"
        case permissions
        case mapped
    }
}

/// Pure-Swift, read-only low-level binary byte inspector:
/// bounded byte reads, wildcard hex pattern search, sliding-window & per-section Shannon entropy,
/// and virtual-address <-> file-offset translation for Mach-O, ELF, and PE/COFF.
enum BinaryByteInspector {
    static let maxReadLength = 4096
    static let maxSearchHits = 256

    static func readBytes(
        url: URL,
        offset: Int? = nil,
        virtualAddress: UInt64? = nil,
        length: Int = 64
    ) throws -> BinaryReadBytesResult {
        let data = try loadData(url: url)
        let (format, mappings) = extractMappings(from: data)
        let clampedLength = max(1, min(length, maxReadLength))

        let resolvedOffset: Int
        let resolvedVA: UInt64?
        let sectionName: String?

        if let va = virtualAddress {
            guard let mapping = findMapping(forVirtualAddress: va, in: mappings) else {
                throw BinaryByteInspectorError.unmappedVirtualAddress(va)
            }
            let delta = va - mapping.virtualAddress
            let rawOffset = mapping.fileOffset + delta
            guard rawOffset < UInt64(data.count) else {
                throw BinaryByteInspectorError.offsetOutOfBounds(offset: Int(clamping: rawOffset), fileSize: data.count)
            }
            resolvedOffset = Int(rawOffset)
            resolvedVA = va
            sectionName = mapping.sectionName.isEmpty ? mapping.segmentName : "\(mapping.segmentName),\(mapping.sectionName)"
        } else {
            let off = offset ?? 0
            guard off >= 0, off < data.count else {
                throw BinaryByteInspectorError.offsetOutOfBounds(offset: off, fileSize: data.count)
            }
            resolvedOffset = off
            if let mapping = findMapping(forFileOffset: UInt64(off), in: mappings) {
                resolvedVA = mapping.virtualAddress + (UInt64(off) - mapping.fileOffset)
                sectionName = mapping.sectionName.isEmpty ? mapping.segmentName : "\(mapping.segmentName),\(mapping.sectionName)"
            } else {
                resolvedVA = nil
                sectionName = nil
            }
        }

        let end = min(data.count, resolvedOffset + clampedLength)
        let slice = data.subdata(in: resolvedOffset..<end)
        return BinaryReadBytesResult(
            operation: "read_bytes",
            format: format,
            fileSize: data.count,
            fileSHA256: sha256Hex(data),
            fileOffset: resolvedOffset,
            virtualAddress: resolvedVA,
            length: slice.count,
            hex: hexString(slice),
            asciiPreview: asciiPreview(slice),
            sliceSHA256: sha256Hex(slice),
            sectionName: sectionName
        )
    }

    static func searchBytes(
        url: URL,
        hexPattern: String,
        maxHits: Int = 64
    ) throws -> BinarySearchBytesResult {
        let data = try loadData(url: url)
        let pattern = try parseWildcardHexPattern(hexPattern)
        let limit = max(1, min(maxHits, maxSearchHits))
        let (format, mappings) = extractMappings(from: data)

        var hits: [BinaryByteSearchHit] = []
        var totalHits = 0
        var truncated = false
        let bytes = [UInt8](data)
        let pLen = pattern.count

        if pLen <= bytes.count {
            let lastStart = bytes.count - pLen
            for i in 0...lastStart {
                var matched = true
                for j in 0..<pLen {
                    if let expected = pattern[j], bytes[i + j] != expected {
                        matched = false
                        break
                    }
                }
                if matched {
                    totalHits += 1
                    if hits.count < limit {
                        let ctxStart = max(0, i - 4)
                        let ctxEnd = min(bytes.count, i + pLen + 4)
                        let mapping = findMapping(forFileOffset: UInt64(i), in: mappings)
                        let va = mapping.map { $0.virtualAddress + (UInt64(i) - $0.fileOffset) }
                        let sec = mapping.map { $0.sectionName.isEmpty ? $0.segmentName : "\($0.segmentName),\($0.sectionName)" }
                        hits.append(BinaryByteSearchHit(
                            fileOffset: i,
                            virtualAddress: va,
                            sectionName: sec,
                            matchedHex: hexString(Data(bytes[i..<(i + pLen)])),
                            contextHex: hexString(Data(bytes[ctxStart..<ctxEnd]))
                        ))
                    } else {
                        truncated = true
                    }
                }
            }
        }

        return BinarySearchBytesResult(
            operation: "search_bytes",
            format: format,
            fileSize: data.count,
            pattern: hexPattern.trimmingCharacters(in: .whitespacesAndNewlines),
            totalHits: totalHits,
            truncated: truncated,
            hits: hits
        )
    }

    static func inspectEntropy(
        url: URL,
        windowSize: Int = 4096
    ) throws -> BinaryByteEntropyResult {
        let data = try loadData(url: url)
        let (format, mappings) = extractMappings(from: data)
        let clampedWindow = max(256, min(windowSize, 65536))
        let overall = shannonEntropy(data)

        var windows: [BinaryEntropyWindow] = []
        var highCount = 0
        var lowCount = 0
        var offset = 0
        while offset < data.count {
            let end = min(data.count, offset + clampedWindow)
            let chunk = data.subdata(in: offset..<end)
            let e = shannonEntropy(chunk)
            let classification: String
            if e >= 7.2 {
                classification = "high_compressed_or_encrypted"
                highCount += 1
            } else if e <= 1.0 {
                classification = "low_padding"
                lowCount += 1
            } else {
                classification = "normal_code_or_data"
            }
            windows.append(BinaryEntropyWindow(
                offset: offset,
                length: chunk.count,
                entropy: (e * 1000).rounded() / 1000,
                classification: classification
            ))
            offset = end
        }

        let peakWindows = Array(
            windows.sorted { lhs, rhs in
                if lhs.entropy != rhs.entropy { return lhs.entropy > rhs.entropy }
                return lhs.offset < rhs.offset
            }.prefix(8)
        )

        var sectionEntropies: [BinarySectionEntropy] = []
        for m in mappings where m.size > 0 && m.fileOffset < UInt64(data.count) {
            let start = Int(m.fileOffset)
            let end = min(data.count, start + Int(clamping: m.size))
            if end > start {
                let e = shannonEntropy(data.subdata(in: start..<end))
                sectionEntropies.append(BinarySectionEntropy(
                    segmentName: m.segmentName,
                    sectionName: m.sectionName,
                    fileOffset: m.fileOffset,
                    size: UInt64(end - start),
                    entropy: (e * 1000).rounded() / 1000
                ))
            }
        }

        let suspected = overall >= 7.2 || (!windows.isEmpty && Double(highCount) / Double(windows.count) >= 0.5)
        return BinaryByteEntropyResult(
            operation: "entropy",
            format: format,
            fileSize: data.count,
            fileSHA256: sha256Hex(data),
            overallEntropy: (overall * 1000).rounded() / 1000,
            windowSize: clampedWindow,
            windowCount: windows.count,
            highEntropyWindowCount: highCount,
            lowEntropyWindowCount: lowCount,
            suspectedPackedOrEncrypted: suspected,
            peakWindows: peakWindows,
            sectionEntropies: sectionEntropies
        )
    }

    static func translateAddressToOffset(url: URL, virtualAddress: UInt64) throws -> BinaryAddressMappingResult {
        let data = try loadData(url: url)
        let (format, mappings) = extractMappings(from: data)
        if let m = findMapping(forVirtualAddress: virtualAddress, in: mappings) {
            let fileOffset = m.fileOffset + (virtualAddress - m.virtualAddress)
            return BinaryAddressMappingResult(
                operation: "address_to_offset",
                format: format,
                virtualAddress: virtualAddress,
                fileOffset: fileOffset,
                segmentName: m.segmentName,
                sectionName: m.sectionName.isEmpty ? nil : m.sectionName,
                permissions: m.permissions,
                mapped: true
            )
        }
        return BinaryAddressMappingResult(
            operation: "address_to_offset",
            format: format,
            virtualAddress: virtualAddress,
            fileOffset: nil,
            segmentName: nil,
            sectionName: nil,
            permissions: nil,
            mapped: false
        )
    }

    static func translateOffsetToAddress(url: URL, fileOffset: UInt64) throws -> BinaryAddressMappingResult {
        let data = try loadData(url: url)
        guard fileOffset < UInt64(data.count) else {
            throw BinaryByteInspectorError.offsetOutOfBounds(offset: Int(clamping: fileOffset), fileSize: data.count)
        }
        let (format, mappings) = extractMappings(from: data)
        if let m = findMapping(forFileOffset: fileOffset, in: mappings) {
            let va = m.virtualAddress + (fileOffset - m.fileOffset)
            return BinaryAddressMappingResult(
                operation: "offset_to_address",
                format: format,
                virtualAddress: va,
                fileOffset: fileOffset,
                segmentName: m.segmentName,
                sectionName: m.sectionName.isEmpty ? nil : m.sectionName,
                permissions: m.permissions,
                mapped: true
            )
        }
        return BinaryAddressMappingResult(
            operation: "offset_to_address",
            format: format,
            virtualAddress: nil,
            fileOffset: fileOffset,
            segmentName: nil,
            sectionName: nil,
            permissions: nil,
            mapped: false
        )
    }

    // MARK: - Format Mapping Parsers

    static func extractMappings(from data: Data) -> (format: String, mappings: [BinarySectionMapping]) {
        guard data.count >= 4 else { return ("raw", []) }
        let magic = readUInt32LE(data, at: 0)
        if magic == 0xFEEDFACF {
            return ("macho", parseMachO64Mappings(data))
        }
        if magic == 0xFEEDFACE {
            return ("macho", parseMachO32Mappings(data))
        }
        if data[0] == 0x7F, data[1] == 0x45, data[2] == 0x4C, data[3] == 0x46 {
            return ("elf", parseELFMappings(data))
        }
        if data[0] == 0x4D, data[1] == 0x5A {
            let pe = parsePEMappings(data)
            if !pe.isEmpty { return ("pe", pe) }
        }
        return ("raw", [])
    }

    private static func parseMachO64Mappings(_ data: Data) -> [BinarySectionMapping] {
        guard data.count >= 32 else { return [] }
        let ncmds = Int(readUInt32LE(data, at: 16))
        var cursor = 32
        var result: [BinarySectionMapping] = []
        for _ in 0..<ncmds {
            guard cursor + 8 <= data.count else { break }
            let cmd = readUInt32LE(data, at: cursor)
            let cmdsize = Int(readUInt32LE(data, at: cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= data.count else { break }
            if cmd == 0x19, cmdsize >= 72 { // LC_SEGMENT_64
                let segname = readCString(data, at: cursor + 8, maxLen: 16)
                let vmaddr = readUInt64LE(data, at: cursor + 24)
                let fileoff = readUInt64LE(data, at: cursor + 40)
                let filesize = readUInt64LE(data, at: cursor + 48)
                let initprot = readUInt32LE(data, at: cursor + 60)
                let nsects = Int(readUInt32LE(data, at: cursor + 64))
                let perms = machOPermString(initprot)
                if nsects > 0 {
                    var secCursor = cursor + 72
                    for _ in 0..<nsects {
                        guard secCursor + 80 <= cursor + cmdsize else { break }
                        let sectname = readCString(data, at: secCursor, maxLen: 16)
                        let addr = readUInt64LE(data, at: secCursor + 32)
                        let size = readUInt64LE(data, at: secCursor + 40)
                        let off = UInt64(readUInt32LE(data, at: secCursor + 48))
                        if size > 0, off > 0 || (segname == "__TEXT" && off == 0) {
                            result.append(BinarySectionMapping(
                                segmentName: segname,
                                sectionName: sectname,
                                virtualAddress: addr,
                                fileOffset: off,
                                size: size,
                                permissions: perms
                            ))
                        }
                        secCursor += 80
                    }
                } else if filesize > 0 {
                    result.append(BinarySectionMapping(
                        segmentName: segname,
                        sectionName: "",
                        virtualAddress: vmaddr,
                        fileOffset: fileoff,
                        size: filesize,
                        permissions: perms
                    ))
                }
            }
            cursor += cmdsize
        }
        return result
    }

    private static func parseMachO32Mappings(_ data: Data) -> [BinarySectionMapping] {
        guard data.count >= 28 else { return [] }
        let ncmds = Int(readUInt32LE(data, at: 16))
        var cursor = 28
        var result: [BinarySectionMapping] = []
        for _ in 0..<ncmds {
            guard cursor + 8 <= data.count else { break }
            let cmd = readUInt32LE(data, at: cursor)
            let cmdsize = Int(readUInt32LE(data, at: cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= data.count else { break }
            if cmd == 0x1, cmdsize >= 56 { // LC_SEGMENT
                let segname = readCString(data, at: cursor + 8, maxLen: 16)
                let vmaddr = UInt64(readUInt32LE(data, at: cursor + 24))
                let fileoff = UInt64(readUInt32LE(data, at: cursor + 32))
                let filesize = UInt64(readUInt32LE(data, at: cursor + 36))
                let initprot = readUInt32LE(data, at: cursor + 44)
                let perms = machOPermString(initprot)
                if filesize > 0 {
                    result.append(BinarySectionMapping(
                        segmentName: segname,
                        sectionName: "",
                        virtualAddress: vmaddr,
                        fileOffset: fileoff,
                        size: filesize,
                        permissions: perms
                    ))
                }
            }
            cursor += cmdsize
        }
        return result
    }

    private static func parseELFMappings(_ data: Data) -> [BinarySectionMapping] {
        guard data.count >= 52 else { return [] }
        let is64 = data[4] == 2
        let isLE = data[5] == 1
        guard isLE else { return [] }
        var result: [BinarySectionMapping] = []
        if is64, data.count >= 64 {
            let phoff = Int(readUInt64LE(data, at: 32))
            let phentsize = Int(readUInt16LE(data, at: 54))
            let phnum = Int(readUInt16LE(data, at: 56))
            for idx in 0..<phnum {
                let off = phoff + idx * phentsize
                guard phentsize >= 56, off + 56 <= data.count else { break }
                let pType = readUInt32LE(data, at: off)
                if pType == 1 { // PT_LOAD
                    let pFlags = readUInt32LE(data, at: off + 4)
                    let pOffset = readUInt64LE(data, at: off + 8)
                    let pVaddr = readUInt64LE(data, at: off + 16)
                    let pFilesz = readUInt64LE(data, at: off + 32)
                    if pFilesz > 0 {
                        result.append(BinarySectionMapping(
                            segmentName: "PT_LOAD[\(idx)]",
                            sectionName: "",
                            virtualAddress: pVaddr,
                            fileOffset: pOffset,
                            size: pFilesz,
                            permissions: elfPermString(pFlags)
                        ))
                    }
                }
            }
        }
        return result
    }

    private static func parsePEMappings(_ data: Data) -> [BinarySectionMapping] {
        guard data.count >= 0x40 else { return [] }
        let peOff = Int(readUInt32LE(data, at: 0x3C))
        guard peOff >= 0, peOff + 24 <= data.count else { return [] }
        guard data[peOff] == 0x50, data[peOff + 1] == 0x45, data[peOff + 2] == 0, data[peOff + 3] == 0 else {
            return []
        }
        let numSections = Int(readUInt16LE(data, at: peOff + 6))
        let optSize = Int(readUInt16LE(data, at: peOff + 20))
        let optOff = peOff + 24
        guard optOff + optSize <= data.count, optSize >= 2 else { return [] }
        let optMagic = readUInt16LE(data, at: optOff)
        let imageBase: UInt64
        if optMagic == 0x20B, optSize >= 32 {
            imageBase = readUInt64LE(data, at: optOff + 24)
        } else if optMagic == 0x10B, optSize >= 32 {
            imageBase = UInt64(readUInt32LE(data, at: optOff + 28))
        } else {
            imageBase = 0
        }
        var result: [BinarySectionMapping] = []
        let secTableOff = optOff + optSize
        for i in 0..<numSections {
            let off = secTableOff + i * 40
            guard off + 40 <= data.count else { break }
            let name = readCString(data, at: off, maxLen: 8)
            let virtualAddress = imageBase + UInt64(readUInt32LE(data, at: off + 12))
            let rawSize = UInt64(readUInt32LE(data, at: off + 16))
            let rawPtr = UInt64(readUInt32LE(data, at: off + 20))
            let chars = readUInt32LE(data, at: off + 36)
            if rawSize > 0 {
                result.append(BinarySectionMapping(
                    segmentName: "PE",
                    sectionName: name,
                    virtualAddress: virtualAddress,
                    fileOffset: rawPtr,
                    size: rawSize,
                    permissions: pePermString(chars)
                ))
            }
        }
        return result
    }

    // MARK: - Helpers

    private static func loadData(url: URL) throws -> Data {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw BinaryByteInspectorError.fileNotFound(url.path)
        }
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        guard !data.isEmpty else {
            throw BinaryByteInspectorError.emptyFile
        }
        return data
    }

    private static func findMapping(forVirtualAddress va: UInt64, in mappings: [BinarySectionMapping]) -> BinarySectionMapping? {
        mappings.first { va >= $0.virtualAddress && va < $0.virtualAddress &+ $0.size }
    }

    private static func findMapping(forFileOffset offset: UInt64, in mappings: [BinarySectionMapping]) -> BinarySectionMapping? {
        mappings.first { offset >= $0.fileOffset && offset < $0.fileOffset &+ $0.size }
    }

    private static func parseWildcardHexPattern(_ raw: String) throws -> [UInt8?] {
        let cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            throw BinaryByteInspectorError.invalidHexPattern("Pattern is empty.")
        }
        let tokens: [String]
        if cleaned.contains(" ") || cleaned.contains("\t") {
            tokens = cleaned.split { $0.isWhitespace }.map(String.init)
        } else {
            let stripped = cleaned.hasPrefix("0x") || cleaned.hasPrefix("0X") ? String(cleaned.dropFirst(2)) : cleaned
            guard stripped.count % 2 == 0 else {
                throw BinaryByteInspectorError.invalidHexPattern("Compact hex pattern must have an even number of characters.")
            }
            var pairs: [String] = []
            var idx = stripped.startIndex
            while idx < stripped.endIndex {
                let next = stripped.index(idx, offsetBy: 2)
                pairs.append(String(stripped[idx..<next]))
                idx = next
            }
            tokens = pairs
        }
        guard !tokens.isEmpty, tokens.count <= 128 else {
            throw BinaryByteInspectorError.invalidHexPattern("Pattern length must be 1..128 bytes.")
        }
        var parsed: [UInt8?] = []
        for token in tokens {
            let t = token.hasPrefix("0x") || token.hasPrefix("0X") ? String(token.dropFirst(2)) : token
            if t == "??" || t == "?" {
                parsed.append(nil)
            } else if t.count == 2, let byte = UInt8(t, radix: 16) {
                parsed.append(byte)
            } else {
                throw BinaryByteInspectorError.invalidHexPattern("Invalid byte token '\(token)'.")
            }
        }
        return parsed
    }

    private static func shannonEntropy(_ data: Data) -> Double {
        guard !data.isEmpty else { return 0 }
        var counts = [Int](repeating: 0, count: 256)
        for byte in data {
            counts[Int(byte)] += 1
        }
        let total = Double(data.count)
        var entropy = 0.0
        for count in counts where count > 0 {
            let p = Double(count) / total
            entropy -= p * log2(p)
        }
        return entropy
    }

    private static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func hexString(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined(separator: " ")
    }

    private static func asciiPreview(_ data: Data) -> String {
        String(data.map { ($0 >= 0x20 && $0 <= 0x7E) ? Character(UnicodeScalar($0)) : "." })
    }

    private static func readUInt16LE(_ data: Data, at offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    private static func readUInt64LE(_ data: Data, at offset: Int) -> UInt64 {
        UInt64(readUInt32LE(data, at: offset)) | (UInt64(readUInt32LE(data, at: offset + 4)) << 32)
    }

    private static func readCString(_ data: Data, at offset: Int, maxLen: Int) -> String {
        let end = min(data.count, offset + maxLen)
        var bytes: [UInt8] = []
        for i in offset..<end {
            if data[i] == 0 { break }
            bytes.append(data[i])
        }
        return String(bytes: bytes, encoding: .utf8) ?? ""
    }

    private static func machOPermString(_ prot: UInt32) -> String {
        "\((prot & 1) != 0 ? "r" : "-")\((prot & 2) != 0 ? "w" : "-")\((prot & 4) != 0 ? "x" : "-")"
    }

    private static func elfPermString(_ flags: UInt32) -> String {
        "\((flags & 4) != 0 ? "r" : "-")\((flags & 2) != 0 ? "w" : "-")\((flags & 1) != 0 ? "x" : "-")"
    }

    private static func pePermString(_ chars: UInt32) -> String {
        "\((chars & 0x40000000) != 0 ? "r" : "-")\((chars & 0x80000000) != 0 ? "w" : "-")\((chars & 0x20000000) != 0 ? "x" : "-")"
    }
}
