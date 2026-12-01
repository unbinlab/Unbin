import CryptoKit
import Darwin
import Foundation

/// Single-pass Mach-O LC_SYMTAB parser and batched `swift-demangle` pipeline.
/// Keeps Ghidra's per-symbol Swift demangler disabled and resolves full-length
/// Swift symbols (>2,000 chars) + `_merge(...)` names safely outside Ghidra.
enum SwiftDemanglerSupport {
    private static let cachedToolPath: String? = resolveSwiftDemanglePath()

    private static func resolveSwiftDemanglePath() -> String? {
        for candidate in [
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swift-demangle",
            "/Library/Developer/CommandLineTools/usr/bin/swift-demangle"
        ] where FileManager.default.isExecutableFile(atPath: candidate) {
            return candidate
        }
        if let result = try? ProcessRunner.run("/usr/bin/xcrun", ["-f", "swift-demangle"], timeout: 10),
           result.status == 0 {
            let path = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if !path.isEmpty, FileManager.default.isExecutableFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    static func isSwiftMangledSymbol(_ symbol: String) -> Bool {
        symbol.hasPrefix("_$s") || symbol.hasPrefix("$s")
            || symbol.hasPrefix("_$S") || symbol.hasPrefix("$S")
            || symbol.hasPrefix("_T")
    }

    static func cleanDemangledTypeName(_ demangled: String) -> String {
        var cleaned = demangled.trimmingCharacters(in: .whitespacesAndNewlines)
        for prefix in [
            "type metadata for ",
            "nominal type descriptor for ",
            "type metadata accessor for ",
            "protocol descriptor for ",
            "protocol conformance descriptor for "
        ] {
            if cleaned.hasPrefix(prefix) {
                cleaned = String(cleaned.dropFirst(prefix.count))
                break
            }
        }
        return cleaned
    }

    static func elideDisplayName(_ name: String, maxLength: Int = 512) -> (display: String, truncated: Bool) {
        let singleLine = name
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard singleLine.count > maxLength, maxLength >= 32 else {
            return (singleLine, false)
        }
        let headCount = (maxLength * 55) / 100
        let tailCount = max(16, maxLength - headCount - 3)
        let head = String(singleLine.prefix(headCount))
        let tail = String(singleLine.suffix(tailCount))
        return ("\(head) … \(tail)", true)
    }

    /// Demangles a batch of Swift symbols in a single `stdin` pipe pass per chunk.
    static func demangleBatch(
        _ symbols: [String],
        cancellationToken: ProcessCancellationToken? = nil
    ) throws -> [String: String] {
        var unique: [String] = []
        var seen = Set<String>()
        unique.reserveCapacity(symbols.count)
        seen.reserveCapacity(symbols.count)
        for sym in symbols where !sym.isEmpty {
            if seen.insert(sym).inserted {
                unique.append(sym)
            }
        }
        guard !unique.isEmpty else { return [:] }

        var mapping: [String: String] = [:]
        mapping.reserveCapacity(unique.count)
        let chunkSize = 20_000
        var offset = 0
        while offset < unique.count {
            if cancellationToken?.isCancelled == true || Task.isCancelled {
                throw ProcessRunnerError.cancelled
            }
            let end = min(unique.count, offset + chunkSize)
            let chunk = unique[offset..<end]
            var payload = Data()
            payload.reserveCapacity(chunk.count * 36)
            for sym in chunk {
                var copy = sym
                copy.withUTF8 { buf in
                    guard let base = buf.baseAddress, buf.count > 0 else { return }
                    if memchr(base, 0x0A, buf.count) != nil || memchr(base, 0x0D, buf.count) != nil {
                        for idx in 0..<buf.count {
                            let byte = base[idx]
                            if byte != 0x0A && byte != 0x0D {
                                payload.append(byte)
                            }
                        }
                    } else {
                        payload.append(base, count: buf.count)
                    }
                }
                payload.append(0x0A)
            }
            let result: ProcessResult
            if let toolPath = cachedToolPath {
                result = try ProcessRunner.run(
                    toolPath,
                    ["--compact"],
                    timeout: 30,
                    stdinData: payload,
                    cancellationToken: cancellationToken,
                    outputLimitPerStream: 64 * 1_024 * 1_024
                )
            } else {
                result = try ProcessRunner.run(
                    "/usr/bin/xcrun",
                    ["swift-demangle", "--compact"],
                    timeout: 30,
                    stdinData: payload,
                    cancellationToken: cancellationToken,
                    outputLimitPerStream: 64 * 1_024 * 1_024
                )
            }
            if result.status == 0 {
                result.stdoutData.withUnsafeBytes { rawBuffer in
                    guard let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress else { return }
                    let total = rawBuffer.count
                    var spans: [(Int, Int)] = []
                    spans.reserveCapacity(chunk.count + 1)
                    var lineStart = 0
                    while lineStart <= total {
                        let remaining = total - lineStart
                        let found = remaining > 0 ? memchr(base.advanced(by: lineStart), 0x0A, remaining) : nil
                        if let found {
                            let nlOffset = base.distance(to: found.assumingMemoryBound(to: UInt8.self))
                            spans.append((lineStart, nlOffset))
                            lineStart = nlOffset + 1
                        } else {
                            spans.append((lineStart, total))
                            break
                        }
                    }
                    if spans.count == chunk.count + 1, let last = spans.last, last.0 == last.1 {
                        spans.removeLast()
                    }
                    if spans.count == chunk.count {
                        for (raw, span) in zip(chunk, spans) {
                            var end = span.1
                            while end > span.0 && (base[end - 1] == 0x0D || base[end - 1] == 0x0A) {
                                end -= 1
                            }
                            if end > span.0 {
                                let slice = UnsafeBufferPointer(start: base.advanced(by: span.0), count: end - span.0)
                                mapping[raw] = String(decoding: slice, as: UTF8.self)
                            }
                        }
                    }
                }
            }
            offset = end
        }
        return mapping
    }

    /// Parses Mach-O `LC_SYMTAB` from a thin (or fat arm64) Mach-O binary into `[vmaddr: rawSymbol]`
    /// with zero 2,000-character limit so dropped Ghidra symbols (`FUN_<hex>`) are fully recovered.
    static func parseMachOSymbolTable(
        at url: URL,
        cancellationToken: ProcessCancellationToken? = nil
    ) throws -> [UInt64: String] {
        if cancellationToken?.isCancelled == true || Task.isCancelled {
            throw ProcessRunnerError.cancelled
        }
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        guard let sliceRange = selectMachOSliceRange(in: data) else {
            return [:]
        }
        return try parseThinSymtab(in: data, sliceStart: sliceRange.lowerBound, sliceEnd: sliceRange.upperBound,
                                   cancellationToken: cancellationToken)
    }

    /// Joins `LC_SYMTAB` raw symbols onto `result.functions` (recovering `>2000`-char symbols)
    /// and applies a single batched `swift-demangle --compact` pass without modifying Ghidra DBs.
    static func enrichAndDemangle(
        _ result: inout GhidraResult,
        thinMachOURL: URL,
        cancellationToken: ProcessCancellationToken? = nil
    ) throws {
        if cancellationToken?.isCancelled == true || Task.isCancelled {
            throw ProcessRunnerError.cancelled
        }
        let symtab = (try? parseMachOSymbolTable(at: thinMachOURL, cancellationToken: cancellationToken)) ?? [:]

        var rawNames = [String]()
        rawNames.reserveCapacity(result.functions.count)
        var candidates = [String]()

        for function in result.functions {
            let existingRaw = function.rawMangledName ?? function.name
            let resolvedRaw: String
            if let addr = parseHexAddress(function.entryAddress),
               (existingRaw.hasPrefix("FUN_") || existingRaw.hasPrefix("thunk_FUN_")),
               let sym = symtab[addr], !sym.isEmpty {
                resolvedRaw = sym
            } else {
                resolvedRaw = existingRaw
            }
            rawNames.append(resolvedRaw)
            if isSwiftMangledSymbol(resolvedRaw) {
                candidates.append(resolvedRaw)
            }
        }

        let demangledMap = try demangleBatch(candidates, cancellationToken: cancellationToken)

        for idx in result.functions.indices {
            if idx % 2048 == 0, cancellationToken?.isCancelled == true || Task.isCancelled {
                throw ProcessRunnerError.cancelled
            }
            let raw = rawNames[idx]
            result.functions[idx].rawMangledName = raw
            if let demangled = demangledMap[raw], demangled != raw, !demangled.isEmpty {
                let singleLine = demangled
                    .replacingOccurrences(of: "\r\n", with: " ")
                    .replacingOccurrences(of: "\n", with: " ")
                    .replacingOccurrences(of: "\r", with: " ")
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                result.functions[idx].demangledName = singleLine
                let (display, truncated) = elideDisplayName(singleLine, maxLength: 512)
                result.functions[idx].name = display
                result.functions[idx].demangleTruncated = truncated
                if result.functions[idx].signature.contains("FUN_") || result.functions[idx].signature.contains(raw) {
                    result.functions[idx].signature = singleLine
                }
            } else if raw != result.functions[idx].name, isSwiftMangledSymbol(raw) {
                let (display, truncated) = elideDisplayName(raw, maxLength: 512)
                result.functions[idx].name = display
                result.functions[idx].demangleTruncated = truncated
            }
        }
        result.swiftDemangleApplied = true
    }

    static func cSymbolKey(for function: GhidraFunction) -> String {
        function.rawMangledName ?? function.name
    }

    static func cSafeIdentifier(for key: String) -> String {
        if key.hasPrefix("_") && !key.hasPrefix("__") {
            let stripped = String(key.dropFirst())
            if !stripped.isEmpty, isValidCIdentifier(stripped) {
                return stripped
            }
        }
        if isValidCIdentifier(key) {
            return key
        }
        var sanitized = String(key.unicodeScalars.map { scalar -> Character in
            let valid = (scalar >= "A" && scalar <= "Z")
                || (scalar >= "a" && scalar <= "z")
                || (scalar >= "0" && scalar <= "9")
                || scalar == "_"
            return valid ? Character(scalar) : "_"
        })
        if sanitized.isEmpty || sanitized.first?.isNumber == true {
            sanitized = "fn_\(sanitized)"
        }
        if sanitized.count > 96 {
            let digest = SHA256.hash(data: Data(key.utf8)).prefix(4).map { String(format: "%02x", $0) }.joined()
            sanitized = String(sanitized.prefix(80)) + "_" + digest
        }
        return sanitized
    }

    // MARK: - Mach-O Binary Readers

    static func parseHexAddress(_ raw: String) -> UInt64? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let hex = trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") ? String(trimmed.dropFirst(2)) : trimmed
        return UInt64(hex, radix: 16)
    }

    static func selectMachOSliceRange(in data: Data) -> Range<Int>? {
        guard data.count >= 8 else { return nil }
        let magicLE = readUInt32LE(data, at: 0)
        if magicLE == 0xfeedfacf || magicLE == 0xfeedface {
            return 0..<data.count
        }
        let magicBE = readUInt32BE(data, at: 0)
        guard magicBE == 0xcafebabe || magicBE == 0xcafebabf else { return nil }
        let isFat64 = (magicBE == 0xcafebabf)
        let nfat = Int(readUInt32BE(data, at: 4))
        guard nfat > 0, nfat <= 32 else { return nil }
        let entrySize = isFat64 ? 32 : 20
        var fallback: Range<Int>?
        for i in 0..<nfat {
            let off = 8 + i * entrySize
            guard off + entrySize <= data.count else { break }
            let cputype = readUInt32BE(data, at: off)
            let sliceOffset: Int
            let sliceSize: Int
            if isFat64 {
                sliceOffset = Int(readUInt64BE(data, at: off + 8))
                sliceSize = Int(readUInt64BE(data, at: off + 16))
            } else {
                sliceOffset = Int(readUInt32BE(data, at: off + 8))
                sliceSize = Int(readUInt32BE(data, at: off + 12))
            }
            guard sliceOffset >= 0, sliceSize > 0, sliceOffset + sliceSize <= data.count else { continue }
            let range = sliceOffset..<(sliceOffset + sliceSize)
            if cputype == 0x0100000c { return range }
            if fallback == nil { fallback = range }
        }
        return fallback
    }

    private static func parseThinSymtab(
        in data: Data,
        sliceStart: Int,
        sliceEnd: Int,
        cancellationToken: ProcessCancellationToken?
    ) throws -> [UInt64: String] {
        guard sliceStart + 28 <= sliceEnd else { return [:] }
        let magic = readUInt32LE(data, at: sliceStart)
        let is64: Bool
        let headerSize: Int
        if magic == 0xfeedfacf {
            is64 = true; headerSize = 32
        } else if magic == 0xfeedface {
            is64 = false; headerSize = 28
        } else {
            return [:]
        }
        guard sliceStart + headerSize <= sliceEnd else { return [:] }
        let ncmds = Int(readUInt32LE(data, at: sliceStart + 16))
        let sizeofcmds = Int(readUInt32LE(data, at: sliceStart + 20))
        var cursor = sliceStart + headerSize
        let cmdsLimit = min(sliceEnd, cursor + sizeofcmds)

        var symoff = 0
        var nsyms = 0
        var stroff = 0
        var strsize = 0
        for _ in 0..<ncmds {
            guard cursor + 8 <= cmdsLimit else { break }
            let cmd = readUInt32LE(data, at: cursor)
            let cmdsize = Int(readUInt32LE(data, at: cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= cmdsLimit else { break }
            if cmd == 0x02, cmdsize >= 24 { // LC_SYMTAB
                symoff = Int(readUInt32LE(data, at: cursor + 8))
                nsyms = Int(readUInt32LE(data, at: cursor + 12))
                stroff = Int(readUInt32LE(data, at: cursor + 16))
                strsize = Int(readUInt32LE(data, at: cursor + 20))
                break
            }
            cursor += cmdsize
        }
        guard nsyms > 0, strsize > 0,
              sliceStart + symoff + nsyms * (is64 ? 16 : 12) <= sliceEnd,
              sliceStart + stroff + strsize <= sliceEnd else {
            return [:]
        }

        let strBase = sliceStart + stroff
        let strLimit = strBase + strsize
        let stride = is64 ? 16 : 12
        var byAddress: [UInt64: String] = [:]
        byAddress.reserveCapacity(min(nsyms, 65_536))

        for idx in 0..<nsyms {
            if idx % 4096 == 0, cancellationToken?.isCancelled == true || Task.isCancelled {
                throw ProcessRunnerError.cancelled
            }
            let entryOff = sliceStart + symoff + idx * stride
            let nStrx = Int(readUInt32LE(data, at: entryOff))
            let nType = data[entryOff + 4]
            let nValue = is64
                ? readUInt64LE(data, at: entryOff + 8)
                : UInt64(readUInt32LE(data, at: entryOff + 8))
            guard (nType & 0xe0) == 0, (nType & 0x0e) == 0x0e, nValue != 0 else { continue }
            guard nStrx > 0, strBase + nStrx < strLimit else { continue }
            guard let name = readNullTerminatedUTF8(in: data, start: strBase + nStrx, limit: strLimit),
                  !name.isEmpty else { continue }
            if let existing = byAddress[nValue] {
                if !isSwiftMangledSymbol(existing) && isSwiftMangledSymbol(name) {
                    byAddress[nValue] = name
                } else if existing.hasPrefix("ltmp") || existing.hasPrefix("L_") {
                    byAddress[nValue] = name
                }
            } else {
                byAddress[nValue] = name
            }
        }
        return byAddress
    }

    private static func isValidCIdentifier(_ value: String) -> Bool {
        guard let first = value.unicodeScalars.first else { return false }
        let validFirst = (first >= "A" && first <= "Z") || (first >= "a" && first <= "z") || first == "_"
        guard validFirst else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            (scalar >= "A" && scalar <= "Z") || (scalar >= "a" && scalar <= "z")
                || (scalar >= "0" && scalar <= "9") || scalar == "_"
        }
    }

    static func readNullTerminatedUTF8(in data: Data, start: Int, limit: Int) -> String? {
        guard start >= 0, start < limit, limit <= data.count else { return nil }
        var end = start
        while end < limit, data[end] != 0 {
            end += 1
        }
        guard end > start else { return nil }
        return String(decoding: data[start..<end], as: UTF8.self)
    }

    static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    static func readUInt32BE(_ data: Data, at offset: Int) -> UInt32 {
        (UInt32(data[offset]) << 24)
            | (UInt32(data[offset + 1]) << 16)
            | (UInt32(data[offset + 2]) << 8)
            | UInt32(data[offset + 3])
    }

    static func readUInt64LE(_ data: Data, at offset: Int) -> UInt64 {
        UInt64(readUInt32LE(data, at: offset)) | (UInt64(readUInt32LE(data, at: offset + 4)) << 32)
    }

    static func readUInt64BE(_ data: Data, at offset: Int) -> UInt64 {
        (UInt64(readUInt32BE(data, at: offset)) << 32) | UInt64(readUInt32BE(data, at: offset + 4))
    }
}
