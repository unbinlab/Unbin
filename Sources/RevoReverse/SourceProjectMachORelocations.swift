import Foundation

extension SourceProjectGenerator {
    struct MachOChainedFixup: Sendable {
        enum Kind: Sendable {
            case bind(symbolName: String, addend: Int64)
            case rebase(targetAddress: UInt64)
        }
        let address: UInt64
        let kind: Kind
    }

    /// Parses `LC_DYLD_CHAINED_FIXUPS` (0x80000034) from a 64-bit Mach-O slice so that
    /// static `__DATA` / `__DATA_CONST` pointer slots copied into `unbin_mem_*` buffers can be
    /// relocated at startup instead of leaving raw chained-fixup ordinals/offsets in memory.
    static func parseMachOChainedFixups(
        data: Data,
        sliceOffset: Int,
        segments: [MachOSegmentMapping]
    ) -> [UInt64: MachOChainedFixup] {
        guard sliceOffset >= 0, sliceOffset + 32 <= data.count else { return [:] }

        func readU16LE(_ off: Int) -> UInt16 {
            data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: off, as: UInt16.self).littleEndian }
        }
        func readU32LE(_ off: Int) -> UInt32 {
            data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: off, as: UInt32.self).littleEndian }
        }
        func readU64LE(_ off: Int) -> UInt64 {
            data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: off, as: UInt64.self).littleEndian }
        }
        func readCString(_ off: Int, limit: Int) -> String {
            guard off >= 0, off < limit, limit <= data.count else { return "" }
            var bytes: [UInt8] = []
            var idx = off
            while idx < limit && bytes.count < 512 {
                let b = data[idx]
                if b == 0 { break }
                bytes.append(b)
                idx += 1
            }
            return String(decoding: bytes, as: UTF8.self)
        }

        let magicLE = readU32LE(sliceOffset)
        guard magicLE == 0xfeedfacf else { return [:] }
        let ncmds = Int(readU32LE(sliceOffset + 16))
        var cmdOffset = sliceOffset + 32
        var fixupsDataOff: Int?
        var fixupsDataSize: Int = 0
        var textVmAddr: UInt64 = 0x1_0000_0000

        for _ in 0..<ncmds {
            guard cmdOffset + 8 <= data.count else { break }
            let cmd = readU32LE(cmdOffset)
            let cmdsize = Int(readU32LE(cmdOffset + 4))
            guard cmdsize >= 8, cmdOffset + cmdsize <= data.count else { break }
            if cmd == 0x19 && cmdsize >= 72 { // LC_SEGMENT_64
                let segname = readCString(cmdOffset + 8, limit: cmdOffset + 24)
                if segname == "__TEXT" {
                    textVmAddr = readU64LE(cmdOffset + 24)
                }
            } else if cmd == 0x80000034 && cmdsize >= 16 { // LC_DYLD_CHAINED_FIXUPS
                fixupsDataOff = Int(readU32LE(cmdOffset + 8))
                fixupsDataSize = Int(readU32LE(cmdOffset + 12))
            }
            cmdOffset += cmdsize
        }

        guard let relDataOff = fixupsDataOff, fixupsDataSize >= 28 else { return [:] }
        let headerOff = sliceOffset + relDataOff
        let fixupsEnd = headerOff + fixupsDataSize
        guard headerOff >= 0, fixupsEnd <= data.count else { return [:] }

        let startsOffset = Int(readU32LE(headerOff + 4))
        let importsOffset = Int(readU32LE(headerOff + 8))
        let symbolsOffset = Int(readU32LE(headerOff + 12))
        let importsCount = Int(readU32LE(headerOff + 16))
        let importsFormat = readU32LE(headerOff + 20)
        let symbolsFormat = readU32LE(headerOff + 24)
        guard symbolsFormat == 0 else { return [:] }

        // Parse imports table.
        var imports: [(name: String, addend: Int64)] = []
        imports.reserveCapacity(min(importsCount, 65536))
        let impBase = headerOff + importsOffset
        let symBase = headerOff + symbolsOffset
        if importsCount > 0 && importsCount <= 65536 {
            for i in 0..<importsCount {
                switch importsFormat {
                case 1: // DYLD_CHAINED_IMPORT (4 bytes)
                    let off = impBase + i * 4
                    guard off + 4 <= fixupsEnd else { break }
                    let raw = readU32LE(off)
                    let nameOff = Int((raw >> 9) & 0x7fffff)
                    imports.append((readCString(symBase + nameOff, limit: fixupsEnd), 0))
                case 2: // DYLD_CHAINED_IMPORT_ADDEND (8 bytes)
                    let off = impBase + i * 8
                    guard off + 8 <= fixupsEnd else { break }
                    let raw = readU32LE(off)
                    let addend = Int64(Int32(bitPattern: readU32LE(off + 4)))
                    let nameOff = Int((raw >> 9) & 0x7fffff)
                    imports.append((readCString(symBase + nameOff, limit: fixupsEnd), addend))
                case 3: // DYLD_CHAINED_IMPORT_ADDEND64 (16 bytes)
                    let off = impBase + i * 16
                    guard off + 16 <= fixupsEnd else { break }
                    let raw = readU64LE(off)
                    let addend = Int64(bitPattern: readU64LE(off + 8))
                    let nameOff = Int((raw >> 32) & 0xffffffff)
                    imports.append((readCString(symBase + nameOff, limit: fixupsEnd), addend))
                default:
                    break
                }
            }
        }

        // Parse dyld_chained_starts_in_image.
        let startsInImageOff = headerOff + startsOffset
        guard startsInImageOff + 4 <= fixupsEnd else { return [:] }
        let segCount = Int(readU32LE(startsInImageOff))
        guard segCount > 0, segCount <= 64, startsInImageOff + 4 + segCount * 4 <= fixupsEnd else { return [:] }

        var result: [UInt64: MachOChainedFixup] = [:]

        for segIdx in 0..<segCount {
            let segInfoRel = Int(readU32LE(startsInImageOff + 4 + segIdx * 4))
            guard segInfoRel > 0 else { continue }
            let segInfoOff = startsInImageOff + segInfoRel
            guard segInfoOff + 22 <= fixupsEnd else { continue }

            let pageSize = Int(readU16LE(segInfoOff + 4))
            let pointerFormat = readU16LE(segInfoOff + 6)
            let segmentOffset = readU64LE(segInfoOff + 8)
            let pageCount = Int(readU16LE(segInfoOff + 20))
            guard pageSize > 0, pageCount > 0, segInfoOff + 22 + pageCount * 2 <= fixupsEnd else { continue }

            // Map segmentOffset (file offset from sliceOffset) to VM address via segments table.
            let segVmBase: UInt64
            if let seg = segments.first(where: { $0.fileoff == segmentOffset }) {
                segVmBase = seg.vmaddr
            } else {
                segVmBase = textVmAddr + segmentOffset
            }

            let stride: Int = (pointerFormat == 1 || pointerFormat == 7 || pointerFormat == 12) ? 8 : 4

            for pageIdx in 0..<pageCount {
                let pageStart = readU16LE(segInfoOff + 22 + pageIdx * 2)
                if pageStart == 0xFFFF { continue } // DYLD_CHAINED_PTR_START_NONE
                var cursorInSeg = UInt64(pageIdx) * UInt64(pageSize) + UInt64(pageStart)
                var steps = 0

                while steps < 4096 {
                    steps += 1
                    let filePos = sliceOffset + Int(segmentOffset + cursorInSeg)
                    guard filePos >= 0, filePos + 8 <= data.count else { break }
                    let raw = readU64LE(filePos)
                    let slotVA = segVmBase + cursorInSeg

                    let isBind = (raw >> 63) != 0
                    let nextField: UInt64
                    if pointerFormat == 2 || pointerFormat == 6 {
                        // DYLD_CHAINED_PTR_64 / DYLD_CHAINED_PTR_64_OFFSET
                        nextField = (raw >> 51) & 0xFFF
                        if isBind {
                            let ordinal = Int(raw & 0x00FF_FFFF)
                            let addendByte = Int8(bitPattern: UInt8((raw >> 24) & 0xFF))
                            if ordinal >= 0 && ordinal < imports.count {
                                let imp = imports[ordinal]
                                result[slotVA] = MachOChainedFixup(
                                    address: slotVA,
                                    kind: .bind(symbolName: imp.name, addend: imp.addend + Int64(addendByte))
                                )
                            }
                        } else {
                            let target = raw & 0x000F_FFFF_FFFF // 36 bits
                            let targetVA = (pointerFormat == 6) ? (textVmAddr + target) : target
                            result[slotVA] = MachOChainedFixup(
                                address: slotVA,
                                kind: .rebase(targetAddress: targetVA)
                            )
                        }
                    } else if pointerFormat == 12 {
                        // DYLD_CHAINED_PTR_ARM64E_USERLAND24
                        nextField = (raw >> 51) & 0x7FF
                        let isAuth = ((raw >> 62) & 1) != 0
                        if isBind {
                            let ordinal = Int(raw & 0x00FF_FFFF)
                            if ordinal >= 0 && ordinal < imports.count {
                                let imp = imports[ordinal]
                                result[slotVA] = MachOChainedFixup(
                                    address: slotVA,
                                    kind: .bind(symbolName: imp.name, addend: imp.addend)
                                )
                            }
                        } else {
                            let target = isAuth ? (raw & 0xFFFF_FFFF) : (raw & 0x0007_FFFF_FFFF)
                            result[slotVA] = MachOChainedFixup(
                                address: slotVA,
                                kind: .rebase(targetAddress: textVmAddr + target)
                            )
                        }
                    } else {
                        break
                    }

                    if nextField == 0 { break }
                    cursorInSeg += nextField * UInt64(stride)
                }
            }
        }

        return result
    }

    private static let safeStandardRelocSymbols: Set<String> = [
        "malloc", "free", "realloc", "calloc",
        "memcpy", "memmove", "memset", "memcmp",
        "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "strchr", "strrchr", "strstr",
        "printf", "fprintf", "sprintf", "snprintf", "puts", "putchar", "fwrite", "fread",
        "qsort", "bsearch", "exit", "abort"
    ]

    /// Emits auxiliary read-only buffers and a `__attribute__((constructor))` initializer in `src/globals.c`
    /// that patches Mach-O chained-fixup bind and rebase slots inside `unbin_mem_*` buffers.
    static func buildMachORelocationInitializer(
        clusters: [(baseAddr: UInt64, span: Int, bufName: String)],
        macho: MachOImageMetadata,
        functionAddressToName: [UInt64: String],
        validFunctionNames: Set<String>
    ) -> (auxBuffers: [String], initFunction: String) {
        guard !macho.chainedFixups.isEmpty, !clusters.isEmpty else {
            return ([], "")
        }

        var auxBuffers: [String] = []
        var emittedAuxTargets = Set<UInt64>()
        var patchLines: [String] = []

        for cluster in clusters {
            let start = cluster.baseAddr
            let end = cluster.baseAddr + UInt64(cluster.span)
            let slotFixups = macho.chainedFixups.values
                .filter { $0.address >= start && $0.address + 8 <= end }
                .sorted { $0.address < $1.address }

            for fixup in slotFixups {
                let offHex = String(fixup.address - start, radix: 16)
                switch fixup.kind {
                case .bind(let symbolName, let addend):
                    let cName = symbolName.hasPrefix("_") ? String(symbolName.dropFirst()) : symbolName
                    guard safeStandardRelocSymbols.contains(cName) || validFunctionNames.contains(cName) else {
                        continue
                    }
                    if addend == 0 {
                        patchLines.append("    *(void **)(\(cluster.bufName) + 0x\(offHex)) = (void *)&\(cName);")
                    } else {
                        patchLines.append("    *(void **)(\(cluster.bufName) + 0x\(offHex)) = (void *)((uintptr_t)&\(cName) + (uintptr_t)(\(addend)LL));")
                    }

                case .rebase(let targetVA):
                    if let fnName = functionAddressToName[targetVA] {
                        patchLines.append("    *(void **)(\(cluster.bufName) + 0x\(offHex)) = (void *)&\(fnName);")
                    } else if let targetCluster = clusters.first(where: { targetVA >= $0.baseAddr && targetVA < $0.baseAddr + UInt64($0.span) }) {
                        let targetOffHex = String(targetVA - targetCluster.baseAddr, radix: 16)
                        patchLines.append("    *(void **)(\(cluster.bufName) + 0x\(offHex)) = (void *)(\(targetCluster.bufName) + 0x\(targetOffHex));")
                    } else if let seg = macho.segments.first(where: { targetVA >= $0.vmaddr && targetVA < $0.vmaddr + $0.vmsize }) {
                        let segOff = targetVA - seg.vmaddr
                        guard segOff < seg.filesize else { continue }
                        let fileStart = macho.sliceOffset + Int(seg.fileoff + segOff)
                        let fileLimit = min(macho.sliceOffset + Int(seg.fileoff + seg.filesize), macho.data.count)
                        guard fileStart >= 0, fileStart < fileLimit else { continue }
                        let targetHex = String(targetVA, radix: 16)
                        let auxName = "unbin_reloc_data_\(targetHex)"
                        if emittedAuxTargets.insert(targetVA).inserted {
                            let maxCopy = min(256, fileLimit - fileStart)
                            var bytes: [UInt8] = []
                            bytes.reserveCapacity(maxCopy)
                            for i in 0..<maxCopy {
                                bytes.append(macho.data[fileStart + i])
                            }
                            let hexBytes = bytes.map { String(format: "0x%02x", $0) }.joined(separator: ", ")
                            auxBuffers.append("static _Alignas(8) uint8_t \(auxName)[\(bytes.count)] = { \(hexBytes) };")
                        }
                        patchLines.append("    *(void **)(\(cluster.bufName) + 0x\(offHex)) = (void *)\(auxName);")
                    }
                }
            }
        }

        guard !patchLines.isEmpty else { return ([], "") }
        let initFn = """
        __attribute__((constructor))
        static void unbin_init_macho_relocations(void) {
        \(patchLines.joined(separator: "\n"))
        }
        """
        return (auxBuffers, initFn)
    }
}
