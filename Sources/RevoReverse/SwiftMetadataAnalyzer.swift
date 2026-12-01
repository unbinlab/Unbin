import CryptoKit
import Foundation

struct SwiftFieldMetadata: Codable, Equatable, Sendable {
    var name: String
    var rawMangledType: String
    var demangledType: String
    var isMutable: Bool
    var isPropertyWrapperBacking: Bool
}

struct SwiftTypeMetadataRecord: Codable, Equatable, Sendable {
    var moduleName: String
    var name: String
    var fullName: String
    var kind: String // "struct", "class", "enum"
    var isGeneric: Bool
    var descriptorFileOffset: Int
    var fields: [SwiftFieldMetadata]
    var conformances: [String]
    var methods: [String]
    var objcSelectors: [String]
}

struct SwiftProtocolConformanceRecord: Codable, Equatable, Sendable {
    var typeName: String
    var protocolName: String
    var source: String // "swift5_proto" or "symtab_conformance"
}

struct SwiftMetadataReport: Codable, Equatable, Sendable {
    var schemaVersion: String
    var binaryName: String
    var binarySHA256: String
    var architecture: String
    var swift5SectionsPresent: [String]
    var types: [SwiftTypeMetadataRecord]
    var protocols: [String]
    var conformances: [SwiftProtocolConformanceRecord]
    var entryPointOffsets: [String]
    var captureDescriptorCount: Int
    var linkedFrameworks: [String]
    var objcBridgedClasses: [String]
    var bundleIdentifier: String?
    var uiResourceSummary: [String]
    var warnings: [String]
}

/// Pure-Swift, read-only Mach-O `__TEXT,__swift5_*` metadata & batched symbol analyzer.
/// Never executes any target binary or modifies source files.
enum SwiftMetadataAnalyzer {
    static let schemaVersion = "unbin.swift-metadata.v1"

    private struct SegmentMapping {
        let name: String
        let vmaddr: UInt64
        let vmsize: UInt64
        let fileoff: UInt64
        let filesize: UInt64
    }

    private struct SectionSlice {
        let sectName: String
        let segName: String
        let addr: UInt64
        let size: Int
        let fileOffset: Int
    }

    private struct ParsedBinaryContext {
        let data: Data
        let sliceStart: Int
        let sliceEnd: Int
        let is64: Bool
        let segments: [SegmentMapping]
        let swiftSegments: [SwiftMachOSegmentInfo]
        let sections: [String: SectionSlice]
        let linkedDylibs: [String]
        let fixups: SwiftMachOFixupTable
    }

    static func hasSwiftMetadata(at url: URL) -> Bool {
        let executable: URL
        if url.pathExtension.lowercased() == "app" {
            guard let resolved = ImportPreflight.resolveExecutable(in: url) else { return false }
            executable = resolved
        } else {
            executable = url
        }
        guard let data = try? Data(contentsOf: executable, options: [.mappedIfSafe]),
              let ctx = parseBinaryContext(data: data) else {
            return false
        }
        return ctx.sections.keys.contains { $0.hasPrefix("__swift5_") }
            || ctx.linkedDylibs.contains { $0.contains("libswiftCore") || $0.contains("SwiftUI") }
    }

    static func inspect(
        targetURL: URL,
        facts: FileFacts? = nil,
        cancellationToken: ProcessCancellationToken? = nil
    ) throws -> SwiftMetadataReport {
        if cancellationToken?.isCancelled == true || Task.isCancelled {
            throw ProcessRunnerError.cancelled
        }
        var bundleID = facts?.bundleIdentifier
        var uiSummary: [String] = []
        let executableURL: URL
        if targetURL.pathExtension.lowercased() == "app" {
            guard let resolved = ImportPreflight.resolveExecutable(in: targetURL) else {
                throw NSError(domain: "unbin.SwiftMetadata", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "Unable to resolve main executable inside .app bundle."
                ])
            }
            executableURL = resolved
            let bundleInfo = inspectAppBundleMetadata(bundleURL: targetURL)
            bundleID = bundleID ?? bundleInfo.bundleID
            uiSummary = bundleInfo.uiResources
        } else {
            executableURL = targetURL
        }

        let data = try Data(contentsOf: executableURL, options: [.mappedIfSafe])
        let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let arch = facts?.architectures.first ?? "arm64"
        guard let ctx = parseBinaryContext(data: data) else {
            return SwiftMetadataReport(
                schemaVersion: schemaVersion, binaryName: targetURL.lastPathComponent,
                binarySHA256: digest, architecture: arch, swift5SectionsPresent: [],
                types: [], protocols: [], conformances: [], entryPointOffsets: [],
                captureDescriptorCount: 0, linkedFrameworks: [], objcBridgedClasses: facts?.objectiveCClasses ?? [],
                bundleIdentifier: bundleID, uiResourceSummary: uiSummary,
                warnings: ["Target is not a recognized Mach-O executable."]
            )
        }

        let symtab = (try? SwiftDemanglerSupport.parseMachOSymbolTable(
            at: executableURL, cancellationToken: cancellationToken
        )) ?? [:]
        let swiftSymbols = symtab.values.filter(SwiftDemanglerSupport.isSwiftMangledSymbol)
        let demangledMap = try SwiftDemanglerSupport.demangleBatch(swiftSymbols, cancellationToken: cancellationToken)

        var parsedTypes = parseTypesSection(ctx: ctx)
        let parsedProtos = parseProtocolsSection(ctx: ctx)
        var conformances = parseProtocolConformancesSection(ctx: ctx)
        let entryOffsets = parseEntrySection(ctx: ctx)
        let captureCount = parseCaptureSectionCount(ctx: ctx)

        let symtabInsights = collectSymtabInsights(demangledValues: Array(demangledMap.values))
        parsedTypes = SwiftMetadataTypeRefSupport.discoverNamespaceEnumsAndDeduplicateCTypes(
            existingTypes: parsedTypes,
            demangledValues: Array(demangledMap.values),
            methodsByType: symtabInsights.methodsByType
        )
        for item in symtabInsights.conformances where !conformances.contains(where: {
            $0.typeName == item.typeName && $0.protocolName == item.protocolName
        }) {
            conformances.append(item)
        }

        try enrichTypesWithFieldDemanglingAndSymtab(
            &parsedTypes,
            conformances: conformances,
            symtabInsights: symtabInsights,
            cancellationToken: cancellationToken
        )

        let swiftSections = ctx.sections.keys.filter { $0.hasPrefix("__swift5_") }.sorted()
        let frameworks = extractFrameworkNames(from: ctx.linkedDylibs)
        let objcClasses = SwiftMetadataTypeRefSupport.extractStrictObjCClasses(
            symtab: symtab,
            factsClasses: facts?.objectiveCClasses ?? []
        )

        return SwiftMetadataReport(
            schemaVersion: schemaVersion,
            binaryName: targetURL.lastPathComponent,
            binarySHA256: digest,
            architecture: arch,
            swift5SectionsPresent: swiftSections,
            types: parsedTypes.sorted { $0.fullName < $1.fullName },
            protocols: Array(Set(parsedProtos + conformances.map(\.protocolName))).sorted(),
            conformances: conformances.sorted { ($0.typeName, $0.protocolName) < ($1.typeName, $1.protocolName) },
            entryPointOffsets: entryOffsets,
            captureDescriptorCount: captureCount,
            linkedFrameworks: frameworks,
            objcBridgedClasses: objcClasses,
            bundleIdentifier: bundleID,
            uiResourceSummary: uiSummary,
            warnings: swiftSections.isEmpty ? ["No __TEXT,__swift5_* metadata sections found."] : []
        )
    }

    static func persist(_ report: SwiftMetadataReport, projectDirectory: URL) throws -> URL {
        let dir = projectDirectory.appendingPathComponent("Analysis/Swift", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let out = dir.appendingPathComponent("swift_metadata.json")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(report).write(to: out, options: .atomic)
        return out
    }

    // MARK: - Section Parsers

    private static func parseTypesSection(ctx: ParsedBinaryContext) -> [SwiftTypeMetadataRecord] {
        guard let sec = ctx.sections["__swift5_types"] else { return [] }
        var records: [SwiftTypeMetadataRecord] = []
        var offset = sec.fileOffset
        let end = min(ctx.sliceEnd, sec.fileOffset + sec.size)
        while offset + 4 <= end {
            if let descOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: offset) {
                if let record = parseTypeDescriptor(ctx: ctx, descriptorOffset: descOff) {
                    records.append(record)
                }
            }
            offset += 4
        }
        return records
    }

    private static func parseTypeDescriptor(ctx: ParsedBinaryContext, descriptorOffset: Int) -> SwiftTypeMetadataRecord? {
        guard descriptorOffset >= ctx.sliceStart, descriptorOffset + 20 <= ctx.sliceEnd else { return nil }
        let flags = SwiftDemanglerSupport.readUInt32LE(ctx.data, at: descriptorOffset)
        let kindRaw = flags & 0x1F
        let kind: String
        switch kindRaw {
        case 16: kind = "class"
        case 17: kind = "struct"
        case 18: kind = "enum"
        default: return nil
        }
        let isGeneric = (flags & 0x80) != 0
        guard let nameOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: descriptorOffset + 8),
              let typeName = readCString(ctx: ctx, at: nameOff), !typeName.isEmpty else {
            return nil
        }
        let lineage = resolveParentChain(ctx: ctx, startOffset: descriptorOffset + 4)
        let moduleName = lineage.first ?? "UnknownModule"
        let fullName = (lineage + [typeName]).joined(separator: ".")
        let fields: [SwiftFieldMetadata]
        if let fieldDescOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: descriptorOffset + 16) {
            fields = parseFieldDescriptor(ctx: ctx, fieldDescriptorOffset: fieldDescOff)
        } else {
            fields = []
        }
        return SwiftTypeMetadataRecord(
            moduleName: moduleName,
            name: typeName,
            fullName: fullName,
            kind: kind,
            isGeneric: isGeneric,
            descriptorFileOffset: descriptorOffset - ctx.sliceStart,
            fields: fields,
            conformances: [],
            methods: [],
            objcSelectors: []
        )
    }

    private static func resolveParentChain(ctx: ParsedBinaryContext, startOffset: Int) -> [String] {
        var components: [String] = []
        var visited = Set<Int>()
        var currentPtrOffset = startOffset
        for _ in 0..<8 {
            guard let parentOff = resolveRelativeIndirectablePointer(ctx: ctx, pointerFileOffset: currentPtrOffset),
                  visited.insert(parentOff).inserted,
                  parentOff >= ctx.sliceStart, parentOff + 12 <= ctx.sliceEnd else {
                break
            }
            let pFlags = SwiftDemanglerSupport.readUInt32LE(ctx.data, at: parentOff)
            let pKind = pFlags & 0x1F
            if pKind == 0 || pKind == 16 || pKind == 17 || pKind == 18 || pKind == 3 {
                if let nameOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: parentOff + 8),
                   let name = readCString(ctx: ctx, at: nameOff), !name.isEmpty {
                    components.insert(name, at: 0)
                }
            }
            currentPtrOffset = parentOff + 4
        }
        return components
    }

    private static func parseFieldDescriptor(ctx: ParsedBinaryContext, fieldDescriptorOffset: Int) -> [SwiftFieldMetadata] {
        guard fieldDescriptorOffset >= ctx.sliceStart, fieldDescriptorOffset + 16 <= ctx.sliceEnd else { return [] }
        let recSize = Int(SwiftDemanglerSupport.readUInt16LE(ctx.data, at: fieldDescriptorOffset + 10))
        let numFields = Int(SwiftDemanglerSupport.readUInt32LE(ctx.data, at: fieldDescriptorOffset + 12))
        guard recSize >= 12, numFields > 0, numFields <= 2048 else { return [] }
        var fields: [SwiftFieldMetadata] = []
        for idx in 0..<numFields {
            let recOff = fieldDescriptorOffset + 16 + idx * recSize
            guard recOff + 12 <= ctx.sliceEnd else { break }
            let rFlags = SwiftDemanglerSupport.readUInt32LE(ctx.data, at: recOff)
            let isMutable = (rFlags & 0x2) != 0
            let rawType: String
            if let typeOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: recOff + 4) {
                rawType = readMangledTypeRef(ctx: ctx, at: typeOff)
            } else {
                rawType = ""
            }
            let fieldName: String
            if let nameOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: recOff + 8),
               let name = readCString(ctx: ctx, at: nameOff) {
                fieldName = name
            } else {
                fieldName = "field_\(idx)"
            }
            fields.append(SwiftFieldMetadata(
                name: fieldName,
                rawMangledType: rawType,
                demangledType: rawType,
                isMutable: isMutable,
                isPropertyWrapperBacking: fieldName.hasPrefix("_")
            ))
        }
        return fields
    }

    private static func parseProtocolsSection(ctx: ParsedBinaryContext) -> [String] {
        guard let sec = ctx.sections["__swift5_protos"] else { return [] }
        var protos: [String] = []
        var offset = sec.fileOffset
        let end = min(ctx.sliceEnd, sec.fileOffset + sec.size)
        while offset + 4 <= end {
            if let descOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: offset),
               descOff + 12 <= ctx.sliceEnd,
               let nameOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: descOff + 8),
               let name = readCString(ctx: ctx, at: nameOff), !name.isEmpty {
                let parents = resolveParentChain(ctx: ctx, startOffset: descOff + 4)
                protos.append((parents + [name]).joined(separator: "."))
            }
            offset += 4
        }
        return protos
    }

    private static func parseProtocolConformancesSection(ctx: ParsedBinaryContext) -> [SwiftProtocolConformanceRecord] {
        guard let sec = ctx.sections["__swift5_proto"] else { return [] }
        var out: [SwiftProtocolConformanceRecord] = []
        var offset = sec.fileOffset
        let end = min(ctx.sliceEnd, sec.fileOffset + sec.size)
        while offset + 4 <= end {
            if let confOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: offset),
               confOff + 16 <= ctx.sliceEnd {
                let cFlags = SwiftDemanglerSupport.readUInt32LE(ctx.data, at: confOff + 12)
                let typeRefKind = (cFlags >> 3) & 0x7
                var typeName: String?
                if typeRefKind == 0,
                   let typeDescOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: confOff + 4),
                   typeDescOff + 12 <= ctx.sliceEnd,
                   let nameOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: typeDescOff + 8),
                   let name = readCString(ctx: ctx, at: nameOff) {
                    let parents = resolveParentChain(ctx: ctx, startOffset: typeDescOff + 4)
                    typeName = (parents + [name]).joined(separator: ".")
                }
                let protoRaw = SwiftDemanglerSupport.readInt32LE(ctx.data, at: confOff)
                if (protoRaw & 1) == 0,
                   let protoOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: confOff),
                   protoOff + 12 <= ctx.sliceEnd,
                   let pNameOff = resolveRelativePointer(ctx: ctx, pointerFileOffset: protoOff + 8),
                   let pName = readCString(ctx: ctx, at: pNameOff),
                   let tName = typeName {
                    let pParents = resolveParentChain(ctx: ctx, startOffset: protoOff + 4)
                    out.append(SwiftProtocolConformanceRecord(
                        typeName: tName,
                        protocolName: (pParents + [pName]).joined(separator: "."),
                        source: "swift5_proto"
                    ))
                }
            }
            offset += 4
        }
        return out
    }

    private static func parseEntrySection(ctx: ParsedBinaryContext) -> [String] {
        guard let sec = ctx.sections["__swift5_entry"] else { return [] }
        var out: [String] = []
        var offset = sec.fileOffset
        let end = min(ctx.sliceEnd, sec.fileOffset + sec.size)
        while offset + 4 <= end {
            if let target = resolveRelativePointer(ctx: ctx, pointerFileOffset: offset) {
                out.append(String(format: "0x%llX", UInt64(target - ctx.sliceStart)))
            }
            offset += 4
        }
        return out
    }

    private static func parseCaptureSectionCount(ctx: ParsedBinaryContext) -> Int {
        guard let sec = ctx.sections["__swift5_capture"] else { return 0 }
        return sec.size / 12
    }

    // MARK: - Symtab & Field Type Enrichment

    private struct SymtabInsights {
        var conformances: [SwiftProtocolConformanceRecord] = []
        var methodsByType: [String: [String]] = [:]
        var propertyTypesByTypeAndField: [String: String] = [:]
        var objcMethodsByType: [String: [String]] = [:]
    }

    private static func collectSymtabInsights(demangledValues: [String]) -> SymtabInsights {
        var insights = SymtabInsights()
        let confPrefix = "protocol conformance descriptor for "
        for line in demangledValues {
            if line.hasPrefix(confPrefix) {
                let body = String(line.dropFirst(confPrefix.count))
                if let colon = body.range(of: " : ") {
                    let typePart = String(body[..<colon.lowerBound]).trimmingCharacters(in: .whitespaces)
                    var protoPart = String(body[colon.upperBound...])
                    if let inRange = protoPart.range(of: " in ", options: .backwards) {
                        protoPart = String(protoPart[..<inRange.lowerBound])
                    }
                    insights.conformances.append(SwiftProtocolConformanceRecord(
                        typeName: typePart,
                        protocolName: protoPart.trimmingCharacters(in: .whitespaces),
                        source: "symtab_conformance"
                    ))
                }
            } else if line.hasPrefix("@objc ") {
                let clean = String(line.dropFirst("@objc ".count))
                if !SwiftMetadataTypeRefSupport.isLikelyObjCMemberSymbol(clean),
                   let (typeName, member) = splitTypeAndMember(clean) {
                    insights.objcMethodsByType[typeName, default: []].append(member)
                }
            } else if line.contains(".getter : ") {
                if let range = line.range(of: ".getter : ") {
                    let prefix = String(line[..<range.lowerBound])
                    let fieldType = String(line[range.upperBound...]).trimmingCharacters(in: .whitespaces)
                    if let (typeName, propName) = splitTypeAndMember(prefix) {
                        insights.propertyTypesByTypeAndField["\(typeName).\(propName)"] = fieldType
                        insights.propertyTypesByTypeAndField["\(typeName)._\(propName)"] = fieldType
                        insights.propertyTypesByTypeAndField["\(typeName).$\(propName)"] = fieldType
                    }
                }
            } else if line.contains("("), line.contains(" -> "), !line.hasPrefix("protocol witness") {
                if let (typeName, _) = splitTypeAndMember(line) {
                    insights.methodsByType[typeName, default: []].append(line)
                }
            }
        }
        return insights
    }

    private static func enrichTypesWithFieldDemanglingAndSymtab(
        _ types: inout [SwiftTypeMetadataRecord],
        conformances: [SwiftProtocolConformanceRecord],
        symtabInsights: SymtabInsights,
        cancellationToken: ProcessCancellationToken?
    ) throws {
        var typeCandidates: [String] = []
        var mangledKeyByField: [String: String] = [:]
        for t in types {
            for f in t.fields where !f.rawMangledType.isEmpty && !f.rawMangledType.contains("<symbolic") {
                let candidate: String
                if f.rawMangledType.hasPrefix("_$s") || f.rawMangledType.hasPrefix("_$S") {
                    candidate = f.rawMangledType.hasSuffix("D") ? f.rawMangledType : "\(f.rawMangledType)D"
                } else if f.rawMangledType.hasPrefix("$s") || f.rawMangledType.hasPrefix("$S") {
                    let base = "_\(f.rawMangledType)"
                    candidate = base.hasSuffix("D") ? base : "\(base)D"
                } else {
                    candidate = "_$s\(f.rawMangledType)D"
                }
                typeCandidates.append(candidate)
                mangledKeyByField[f.rawMangledType] = candidate
            }
        }
        let demangledTypes = try SwiftDemanglerSupport.demangleBatch(
            typeCandidates, cancellationToken: cancellationToken
        )
        for i in types.indices {
            let full = types[i].fullName
            types[i].conformances = Array(Set(conformances.filter {
                $0.typeName == full || $0.typeName.hasPrefix("\(full)<")
            }.map(\.protocolName))).sorted()
            types[i].methods = Array(Set(symtabInsights.methodsByType[full] ?? [])).sorted()
            types[i].objcSelectors = Array(Set(symtabInsights.objcMethodsByType[full] ?? [])).sorted()
            for j in types[i].fields.indices {
                let raw = types[i].fields[j].rawMangledType
                if let candidate = mangledKeyByField[raw],
                   let d = demangledTypes[candidate], !d.isEmpty, d != candidate {
                    types[i].fields[j].demangledType = d
                } else {
                    let fieldName = types[i].fields[j].name
                    if let exact = symtabInsights.propertyTypesByTypeAndField["\(full).\(fieldName)"] {
                        types[i].fields[j].demangledType = exact
                    }
                }
            }
        }
    }

    // MARK: - Helpers & Mach-O Parsing

    private static func splitTypeAndMember(_ expr: String) -> (String, String)? {
        var normalized = expr.trimmingCharacters(in: .whitespacesAndNewlines)
        if normalized.hasPrefix("static ") {
            normalized = String(normalized.dropFirst("static ".count))
        }
        let base = normalized.split(separator: "(", maxSplits: 1).first.map(String.init) ?? normalized
        let parts = base.split(separator: ".").map(String.init)
        guard parts.count >= 3 else { return nil }
        let typeName = parts.dropLast().joined(separator: ".")
        let member = parts.last ?? ""
        return (typeName, member)
    }

    private static func inspectAppBundleMetadata(bundleURL: URL) -> (bundleID: String?, uiResources: [String]) {
        let infoURL = bundleURL.appendingPathComponent("Contents/Info.plist")
        var bundleID: String?
        if let data = try? Data(contentsOf: infoURL),
           let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
            bundleID = plist["CFBundleIdentifier"] as? String
        }
        var uiSummaries: [String] = []
        let carURL = bundleURL.appendingPathComponent("Contents/Resources/Assets.car")
        if FileManager.default.fileExists(atPath: carURL.path),
           let carReport = try? AppleUIResourceAnalyzer.inspect(fileURL: carURL) {
            let count = carReport.assetCatalog?.carHeader?.renditionCount ?? 0
            uiSummaries.append("Assets.car: \(count) renditions")
        }
        return (bundleID, uiSummaries)
    }

    private static func extractFrameworkNames(from dylibs: [String]) -> [String] {
        var names: [String] = []
        for path in dylibs {
            if let fwRange = path.range(of: ".framework/") {
                let prefix = path[..<fwRange.lowerBound]
                if let slash = prefix.lastIndex(of: "/") {
                    names.append(String(prefix[prefix.index(after: slash)...]))
                }
            }
        }
        return Array(Set(names)).sorted()
    }

    private static func parseBinaryContext(data: Data) -> ParsedBinaryContext? {
        guard let sliceRange = SwiftDemanglerSupport.selectMachOSliceRange(in: data) else { return nil }
        let sliceStart = sliceRange.lowerBound
        let sliceEnd = sliceRange.upperBound
        guard sliceStart + 28 <= sliceEnd else { return nil }
        let magic = SwiftDemanglerSupport.readUInt32LE(data, at: sliceStart)
        let is64: Bool
        let headerSize: Int
        if magic == 0xfeedfacf { is64 = true; headerSize = 32 }
        else if magic == 0xfeedface { is64 = false; headerSize = 28 }
        else { return nil }

        let ncmds = Int(SwiftDemanglerSupport.readUInt32LE(data, at: sliceStart + 16))
        let sizeofcmds = Int(SwiftDemanglerSupport.readUInt32LE(data, at: sliceStart + 20))
        var cursor = sliceStart + headerSize
        let cmdsLimit = min(sliceEnd, cursor + sizeofcmds)

        var segments: [SegmentMapping] = []
        var sections: [String: SectionSlice] = [:]
        var dylibs: [String] = []
        for _ in 0..<ncmds {
            guard cursor + 8 <= cmdsLimit else { break }
            let cmd = SwiftDemanglerSupport.readUInt32LE(data, at: cursor)
            let cmdsize = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= cmdsLimit else { break }
            if cmd == 0x19 && is64 && cmdsize >= 72 { // LC_SEGMENT_64
                let segName = readFixedName(data, at: cursor + 8, maxLen: 16)
                let vmaddr = SwiftDemanglerSupport.readUInt64LE(data, at: cursor + 24)
                let vmsize = SwiftDemanglerSupport.readUInt64LE(data, at: cursor + 32)
                let fileoff = SwiftDemanglerSupport.readUInt64LE(data, at: cursor + 40)
                let filesize = SwiftDemanglerSupport.readUInt64LE(data, at: cursor + 48)
                let nsects = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 64))
                segments.append(SegmentMapping(name: segName, vmaddr: vmaddr, vmsize: vmsize, fileoff: fileoff, filesize: filesize))
                var secOff = cursor + 72
                for _ in 0..<nsects {
                    guard secOff + 80 <= cursor + cmdsize else { break }
                    let sectName = readFixedName(data, at: secOff, maxLen: 16)
                    let sSegName = readFixedName(data, at: secOff + 16, maxLen: 16)
                    let addr = SwiftDemanglerSupport.readUInt64LE(data, at: secOff + 32)
                    let size = Int(SwiftDemanglerSupport.readUInt64LE(data, at: secOff + 40))
                    let off = Int(SwiftDemanglerSupport.readUInt32LE(data, at: secOff + 48))
                    sections[sectName] = SectionSlice(sectName: sectName, segName: sSegName, addr: addr, size: size, fileOffset: sliceStart + off)
                    secOff += 80
                }
            } else if (cmd == 0x0c || cmd == 0x18 || cmd == 0x80000018 || cmd == 0x8000001f) && cmdsize >= 24 {
                let nameOffset = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 8))
                if nameOffset >= 12, cursor + nameOffset < cursor + cmdsize,
                   let dylib = SwiftDemanglerSupport.readNullTerminatedUTF8(in: data, start: cursor + nameOffset, limit: cursor + cmdsize) {
                    dylibs.append(dylib)
                }
            }
            cursor += cmdsize
        }
        let swiftSegs = segments.map {
            SwiftMachOSegmentInfo(name: $0.name, vmaddr: $0.vmaddr, vmsize: $0.vmsize, fileoff: $0.fileoff, filesize: $0.filesize)
        }
        let swiftSects = sections.mapValues {
            SwiftMachOSectionInfo(sectName: $0.sectName, segName: $0.segName, addr: $0.addr, size: $0.size, fileOffset: $0.fileOffset)
        }
        let fixups = SwiftMetadataTypeRefSupport.buildFixupTable(
            data: data, sliceStart: sliceStart, sliceEnd: sliceEnd,
            segments: swiftSegs, sections: swiftSects
        )
        return ParsedBinaryContext(data: data, sliceStart: sliceStart, sliceEnd: sliceEnd,
                                   is64: is64, segments: segments, swiftSegments: swiftSegs,
                                   sections: sections, linkedDylibs: dylibs, fixups: fixups)
    }

    private static func resolveRelativePointer(ctx: ParsedBinaryContext, pointerFileOffset: Int) -> Int? {
        guard pointerFileOffset >= ctx.sliceStart, pointerFileOffset + 4 <= ctx.sliceEnd else { return nil }
        let rel = Int64(SwiftDemanglerSupport.readInt32LE(ctx.data, at: pointerFileOffset))
        guard rel != 0 else { return nil }
        return resolveVMRelative(ctx: ctx, baseFileOffset: pointerFileOffset, delta: rel)
    }

    private static func resolveRelativeIndirectablePointer(ctx: ParsedBinaryContext, pointerFileOffset: Int) -> Int? {
        guard pointerFileOffset >= ctx.sliceStart, pointerFileOffset + 4 <= ctx.sliceEnd else { return nil }
        let raw = SwiftDemanglerSupport.readInt32LE(ctx.data, at: pointerFileOffset)
        guard raw != 0 else { return nil }
        let isIndirect = (raw & 1) != 0
        let delta = Int64(raw & ~1)
        guard let target = resolveVMRelative(ctx: ctx, baseFileOffset: pointerFileOffset, delta: delta) else { return nil }
        return isIndirect ? nil : target
    }

    private static func resolveVMRelative(ctx: ParsedBinaryContext, baseFileOffset: Int, delta: Int64) -> Int? {
        let sliceLocalOff = UInt64(baseFileOffset - ctx.sliceStart)
        if let seg = ctx.segments.first(where: { sliceLocalOff >= $0.fileoff && sliceLocalOff < $0.fileoff + $0.filesize }) {
            let baseVM = seg.vmaddr + (sliceLocalOff - seg.fileoff)
            let targetVM = UInt64(bitPattern: Int64(bitPattern: baseVM) + delta)
            if let dstSeg = ctx.segments.first(where: { targetVM >= $0.vmaddr && targetVM < $0.vmaddr + $0.filesize }) {
                let dstOff = ctx.sliceStart + Int(dstSeg.fileoff + (targetVM - dstSeg.vmaddr))
                return (dstOff >= ctx.sliceStart && dstOff < ctx.sliceEnd) ? dstOff : nil
            }
        }
        let naive = Int64(baseFileOffset) + delta
        guard naive >= Int64(ctx.sliceStart), naive < Int64(ctx.sliceEnd) else { return nil }
        return Int(naive)
    }

    private static func readCString(ctx: ParsedBinaryContext, at offset: Int) -> String? {
        SwiftDemanglerSupport.readNullTerminatedUTF8(in: ctx.data, start: offset, limit: ctx.sliceEnd)
    }

    private static func readMangledTypeRef(ctx: ParsedBinaryContext, at offset: Int) -> String {
        SwiftMetadataTypeRefSupport.decodeMangledTypeRef(
            data: ctx.data,
            sliceStart: ctx.sliceStart,
            sliceEnd: ctx.sliceEnd,
            segments: ctx.swiftSegments,
            fixups: ctx.fixups,
            at: offset
        )
    }

    private static func readFixedName(_ data: Data, at offset: Int, maxLen: Int) -> String {
        var bytes: [UInt8] = []
        for i in 0..<maxLen {
            let b = data[offset + i]
            if b == 0 { break }
            bytes.append(b)
        }
        return String(decoding: bytes, as: UTF8.self)
    }
}

private extension SwiftDemanglerSupport {
    static func readUInt16LE(_ data: Data, at offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    static func readInt32LE(_ data: Data, at offset: Int) -> Int32 {
        Int32(bitPattern: readUInt32LE(data, at: offset))
    }
}
