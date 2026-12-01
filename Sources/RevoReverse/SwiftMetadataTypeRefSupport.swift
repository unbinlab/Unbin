import Foundation

enum SwiftPropertyWrapperKind: String, Sendable {
    case published = "@Published"
    case state = "@State"
    case observedObject = "@ObservedObject"
    case stateObject = "@StateObject"
    case binding = "@Binding"
}

struct SwiftResolvedFieldRendering: Equatable, Sendable {
    var propertyName: String
    var swiftType: String
    var wrapperKind: SwiftPropertyWrapperKind?
    var defaultExpr: String
    var shouldSkip: Bool
}

struct SwiftMachOSegmentInfo: Sendable {
    let name: String
    let vmaddr: UInt64
    let vmsize: UInt64
    let fileoff: UInt64
    let filesize: UInt64
}

struct SwiftMachOSectionInfo: Sendable {
    let sectName: String
    let segName: String
    let addr: UInt64
    let size: Int
    let fileOffset: Int
}

struct SwiftMachOFixupTable: Sendable {
    var bindsByVM: [UInt64: String]
    var rebasesByVM: [UInt64: UInt64]
}

/// Pure-Swift support for Mach-O `__swift5_typeref` byte-by-byte symbolic reference decoding,
/// strict ObjC class extraction, C/POSIX bridge collision filtering, caseless namespace enum
/// discovery, and concrete Swift type mapping.
enum SwiftMetadataTypeRefSupport {
    private static let cAndPosixReservedIdentifiers: Set<String> = [
        // C / C++ / Objective-C keywords & runtime types
        "auto", "break", "case", "char", "const", "continue", "default", "do", "double",
        "else", "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long",
        "register", "restrict", "return", "short", "signed", "sizeof", "static", "struct",
        "switch", "typedef", "union", "unsigned", "void", "volatile", "while",
        "bool", "true", "false", "NULL", "nil", "Nil", "YES", "NO", "self", "super",
        "id", "Class", "SEL", "IMP", "BOOL", "Protocol", "instancetype",
        // C stdlib & POSIX headers (sys/signal.h, mach/error.h, unistd.h, stdio.h, stdlib.h, etc.)
        "signal", "sigaction", "kill", "raise", "alarm", "pause", "sleep", "usleep",
        "fork", "vfork", "exec", "exit", "_exit", "abort", "atexit", "wait", "waitpid",
        "pipe", "dup", "dup2", "open", "close", "read", "write", "lseek",
        "stat", "fstat", "lstat", "access", "chmod", "chown", "link", "unlink",
        "symlink", "readlink", "rename", "remove", "mkdir", "rmdir", "chdir", "getcwd",
        "getenv", "setenv", "unsetenv", "putenv", "system", "popen", "pclose",
        "time", "clock", "difftime", "mktime", "strftime", "gmtime", "localtime",
        "errno", "error", "_error", "strerror", "perror", "stdin", "stdout", "stderr",
        "malloc", "calloc", "realloc", "free", "alloca", "memcpy", "memmove", "memset",
        "memcmp", "memchr", "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat",
        "strncat", "strchr", "strrchr", "strstr", "strdup", "printf", "fprintf", "sprintf",
        "snprintf", "vprintf", "vfprintf", "vsprintf", "vsnprintf", "scanf", "sscanf",
        "fscanf", "fopen", "fclose", "fread", "fwrite", "fseek", "ftell", "rewind",
        "fflush", "feof", "ferror", "clearerr", "fgets", "fputs", "fgetc", "fputc",
        "getchar", "putchar", "puts", "atoi", "atol", "atoll", "atof", "strtol",
        "strtoul", "strtod", "qsort", "bsearch", "abs", "labs", "div", "ldiv",
        "rand", "srand", "sin", "cos", "tan", "asin", "acos", "atan", "atan2",
        "sinh", "cosh", "tanh", "exp", "log", "log10", "pow", "sqrt", "ceil",
        "floor", "fabs", "fmod", "trunc", "round", "main", "index", "rindex",
        "bzero", "bcmp", "bcopy", "ffs", "strcasecmp", "strncasecmp", "select",
        "poll", "socket", "bind", "listen", "accept", "connect", "send", "recv",
        "shutdown", "getpid", "getppid", "getuid", "geteuid", "getgid", "getegid",
        "umask", "fcntl", "ioctl", "mmap", "munmap", "mprotect", "dlopen", "dlsym",
        "dlclose", "dlerror", "pthread_t"
    ]

    private static let appleSDKClassesAndRuntime: Set<String> = [
        "NSObject", "NSString", "NSMutableString", "NSArray", "NSMutableArray",
        "NSDictionary", "NSMutableDictionary", "NSSet", "NSMutableSet",
        "NSData", "NSMutableData", "NSDate", "NSURL", "NSNumber", "NSValue",
        "NSError", "NSException", "NSBundle", "NSFileManager", "NSProcessInfo",
        "NSUserDefaults", "NSNotification", "NSNotificationCenter", "NSRunLoop",
        "NSTimer", "NSThread", "NSOperation", "NSOperationQueue", "NSLock",
        "NSRecursiveLock", "NSCondition", "NSUUID", "NSIndexPath", "NSIndexSet",
        "NSAttributedString", "NSWindow", "NSView", "NSViewController",
        "NSWindowController", "NSApplication", "NSResponder", "NSMenu", "NSMenuItem",
        "NSImage", "NSColor", "NSFont", "NSBezierPath", "NSScreen", "NSEvent",
        "NSPasteboard", "NSWorkspace", "NSPanel", "NSAlert", "NSTextField",
        "NSButton", "NSTableView", "NSOutlineView", "NSScrollView", "NSStackView",
        "NSControl", "NSCell", "NSLayoutConstraint", "NSVisualEffectView",
        "NSStatusBar", "NSStatusItem", "NSPopover", "CALayer", "CAMetalLayer",
        "SwiftObject", "_SwiftObject", "_TtCs12_SwiftObject", "__SwiftValue"
    ]

    private static let standardSystemModules: Set<String> = [
        "Swift", "SwiftUI", "Combine", "Foundation", "AppKit", "UIKit",
        "CoreGraphics", "CoreFoundation", "Dispatch", "Darwin", "ObjectiveC",
        "Metal", "MetalKit", "QuartzCore", "Accelerate", "Security",
        "UniformTypeIdentifiers", "_Concurrency", "Observation", "__C",
        "__C_Synthesized", "os", "simd", "CoreText", "CoreImage", "CoreAudio"
    ]

    // MARK: - Mach-O Fixups & GOT Resolution

    static func buildFixupTable(
        data: Data,
        sliceStart: Int,
        sliceEnd: Int,
        segments: [SwiftMachOSegmentInfo],
        sections: [String: SwiftMachOSectionInfo]
    ) -> SwiftMachOFixupTable {
        let sgMappings = segments.map {
            SourceProjectGenerator.MachOSegmentMapping(
                vmaddr: $0.vmaddr, vmsize: $0.vmsize, fileoff: $0.fileoff, filesize: $0.filesize
            )
        }
        let chained = SourceProjectGenerator.parseMachOChainedFixups(
            data: data, sliceOffset: sliceStart, segments: sgMappings
        )
        var bindsByVM: [UInt64: String] = [:]
        var rebasesByVM: [UInt64: UInt64] = [:]
        for (vm, fixup) in chained {
            switch fixup.kind {
            case .bind(let symbolName, _):
                bindsByVM[vm] = symbolName
            case .rebase(let target):
                rebasesByVM[vm] = target
            }
        }
        if bindsByVM.isEmpty {
            parseIndirectGOTSymbols(
                data: data, sliceStart: sliceStart, sliceEnd: sliceEnd,
                sections: sections, bindsByVM: &bindsByVM
            )
        }
        return SwiftMachOFixupTable(bindsByVM: bindsByVM, rebasesByVM: rebasesByVM)
    }

    private static func parseIndirectGOTSymbols(
        data: Data,
        sliceStart: Int,
        sliceEnd: Int,
        sections: [String: SwiftMachOSectionInfo],
        bindsByVM: inout [UInt64: String]
    ) {
        guard sliceStart + 32 <= sliceEnd,
              SwiftDemanglerSupport.readUInt32LE(data, at: sliceStart) == 0xfeedfacf else { return }
        let ncmds = Int(SwiftDemanglerSupport.readUInt32LE(data, at: sliceStart + 16))
        let sizeofcmds = Int(SwiftDemanglerSupport.readUInt32LE(data, at: sliceStart + 20))
        var cursor = sliceStart + 32
        let cmdsLimit = min(sliceEnd, cursor + sizeofcmds)

        var symoff = 0, nsyms = 0, stroff = 0, strsize = 0
        var indirectsymoff = 0, nindirectsyms = 0
        var gotSections: [(addr: UInt64, size: Int, reserved1: Int)] = []

        for _ in 0..<ncmds {
            guard cursor + 8 <= cmdsLimit else { break }
            let cmd = SwiftDemanglerSupport.readUInt32LE(data, at: cursor)
            let cmdsize = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= cmdsLimit else { break }
            if cmd == 0x02, cmdsize >= 24 { // LC_SYMTAB
                symoff = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 8))
                nsyms = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 12))
                stroff = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 16))
                strsize = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 20))
            } else if cmd == 0x0b, cmdsize >= 80 { // LC_DYSYMTAB
                indirectsymoff = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 56))
                nindirectsyms = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 60))
            } else if cmd == 0x19, cmdsize >= 72 {
                let nsects = Int(SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 64))
                var secOff = cursor + 72
                for _ in 0..<nsects {
                    guard secOff + 80 <= cursor + cmdsize else { break }
                    let sType = SwiftDemanglerSupport.readUInt32LE(data, at: secOff + 64) & 0xFF
                    if sType == 0x06 { // S_NON_LAZY_SYMBOL_POINTERS
                        let addr = SwiftDemanglerSupport.readUInt64LE(data, at: secOff + 32)
                        let size = Int(SwiftDemanglerSupport.readUInt64LE(data, at: secOff + 40))
                        let reserved1 = Int(SwiftDemanglerSupport.readUInt32LE(data, at: secOff + 68))
                        gotSections.append((addr, size, reserved1))
                    }
                    secOff += 80
                }
            }
            cursor += cmdsize
        }
        guard nsyms > 0, strsize > 0, nindirectsyms > 0,
              sliceStart + symoff + nsyms * 16 <= sliceEnd,
              sliceStart + stroff + strsize <= sliceEnd,
              sliceStart + indirectsymoff + nindirectsyms * 4 <= sliceEnd else { return }

        let strBase = sliceStart + stroff
        let strLimit = strBase + strsize
        for got in gotSections {
            let entryCount = got.size / 8
            for idx in 0..<entryCount {
                let indIdx = got.reserved1 + idx
                guard indIdx >= 0, indIdx < nindirectsyms else { break }
                let symIdx = Int(SwiftDemanglerSupport.readUInt32LE(data, at: sliceStart + indirectsymoff + indIdx * 4))
                guard symIdx >= 0, symIdx < nsyms else { continue }
                let nStrx = Int(SwiftDemanglerSupport.readUInt32LE(data, at: sliceStart + symoff + symIdx * 16))
                guard nStrx > 0, strBase + nStrx < strLimit,
                      let name = SwiftDemanglerSupport.readNullTerminatedUTF8(in: data, start: strBase + nStrx, limit: strLimit) else { continue }
                bindsByVM[got.addr + UInt64(idx * 8)] = name
            }
        }
    }

    // MARK: - Byte-by-Byte __swift5_typeref Decoding

    static func decodeMangledTypeRef(
        data: Data,
        sliceStart: Int,
        sliceEnd: Int,
        segments: [SwiftMachOSegmentInfo],
        fixups: SwiftMachOFixupTable,
        at offset: Int
    ) -> String {
        guard offset >= sliceStart, offset < sliceEnd else { return "" }
        var outBytes: [UInt8] = []
        var cursor = offset
        var steps = 0

        while cursor < sliceEnd, steps < 512, outBytes.count < 4096 {
            steps += 1
            let byte = data[cursor]
            if byte == 0 { break }
            if byte < 0x20 {
                guard cursor + 5 <= sliceEnd else {
                    let fallback = "<symbolic_ref_0x\(String(byte, radix: 16))>"
                    outBytes.append(contentsOf: fallback.utf8)
                    break
                }
                let delta = Int64(Int32(bitPattern: SwiftDemanglerSupport.readUInt32LE(data, at: cursor + 1)))
                let resolved = resolveSymbolicReference(
                    kindByte: byte,
                    pointerFileOffset: cursor + 1,
                    delta: delta,
                    data: data,
                    sliceStart: sliceStart,
                    sliceEnd: sliceEnd,
                    segments: segments,
                    fixups: fixups
                )
                if let fragment = resolved, !fragment.isEmpty {
                    outBytes.append(contentsOf: fragment.utf8)
                } else {
                    let fallback = "<symbolic_ref_0x\(String(byte, radix: 16))>"
                    outBytes.append(contentsOf: fallback.utf8)
                }
                cursor += 5
                continue
            }
            outBytes.append(byte)
            cursor += 1
        }
        return String(decoding: outBytes, as: UTF8.self)
    }

    private static func resolveSymbolicReference(
        kindByte: UInt8,
        pointerFileOffset: Int,
        delta: Int64,
        data: Data,
        sliceStart: Int,
        sliceEnd: Int,
        segments: [SwiftMachOSegmentInfo],
        fixups: SwiftMachOFixupTable
    ) -> String? {
        guard let targetVM = resolveTargetVM(
            baseFileOffset: pointerFileOffset, delta: delta, sliceStart: sliceStart, segments: segments
        ) else { return nil }

        if kindByte == 0x02 || kindByte == 0x04 || kindByte == 0x06 {
            if let boundSym = fixups.bindsByVM[targetVM],
               let frag = mangledFragmentFromBoundSymbol(boundSym) {
                return frag
            }
            if let rebasedVM = fixups.rebasesByVM[targetVM],
               let descOff = fileOffset(forVM: rebasedVM, sliceStart: sliceStart, sliceEnd: sliceEnd, segments: segments) {
                return mangledFragmentFromLocalDescriptor(
                    data: data, sliceStart: sliceStart, sliceEnd: sliceEnd,
                    segments: segments, descriptorOffset: descOff
                )
            }
            if let gotOff = fileOffset(forVM: targetVM, sliceStart: sliceStart, sliceEnd: sliceEnd, segments: segments),
               gotOff + 8 <= sliceEnd {
                let rawPtr = SwiftDemanglerSupport.readUInt64LE(data, at: gotOff)
                if rawPtr != 0,
                   let descOff = fileOffset(forVM: rawPtr, sliceStart: sliceStart, sliceEnd: sliceEnd, segments: segments) {
                    return mangledFragmentFromLocalDescriptor(
                        data: data, sliceStart: sliceStart, sliceEnd: sliceEnd,
                        segments: segments, descriptorOffset: descOff
                    )
                }
            }
            return nil
        }

        guard let descOff = fileOffset(forVM: targetVM, sliceStart: sliceStart, sliceEnd: sliceEnd, segments: segments) else {
            return nil
        }
        return mangledFragmentFromLocalDescriptor(
            data: data, sliceStart: sliceStart, sliceEnd: sliceEnd,
            segments: segments, descriptorOffset: descOff
        )
    }

    static func mangledFragmentFromBoundSymbol(_ symbol: String) -> String? {
        var s = symbol.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("_OBJC_CLASS_$_") {
            let cls = String(s.dropFirst("_OBJC_CLASS_$_".count))
            return cls.isEmpty ? nil : "So\(cls.utf8.count)\(cls)C"
        }
        if s.hasPrefix("OBJC_CLASS_$_") {
            let cls = String(s.dropFirst("OBJC_CLASS_$_".count))
            return cls.isEmpty ? nil : "So\(cls.utf8.count)\(cls)C"
        }
        if s.hasPrefix("_$s") { s = String(s.dropFirst(3)) }
        else if s.hasPrefix("$s") { s = String(s.dropFirst(2)) }
        else if s.hasPrefix("_$S") { s = String(s.dropFirst(3)) }
        else if s.hasPrefix("$S") { s = String(s.dropFirst(2)) }
        else { return nil }

        for suffix in ["Mn", "Mp", "N", "Mc", "ML", "Ma"] {
            if s.hasSuffix(suffix) {
                s = String(s.dropLast(suffix.count))
                break
            }
        }
        return s.isEmpty ? nil : s
    }

    private static func mangledFragmentFromLocalDescriptor(
        data: Data,
        sliceStart: Int,
        sliceEnd: Int,
        segments: [SwiftMachOSegmentInfo],
        descriptorOffset: Int
    ) -> String? {
        guard descriptorOffset >= sliceStart, descriptorOffset + 12 <= sliceEnd else { return nil }
        let flags = SwiftDemanglerSupport.readUInt32LE(data, at: descriptorOffset)
        let kind = flags & 0x1F
        guard kind == 16 || kind == 17 || kind == 18 || kind == 3 else { return nil }
        guard let nameOff = resolveRelativePointer(
            data: data, sliceStart: sliceStart, sliceEnd: sliceEnd,
            segments: segments, pointerFileOffset: descriptorOffset + 8
        ), let name = SwiftDemanglerSupport.readNullTerminatedUTF8(in: data, start: nameOff, limit: sliceEnd),
              !name.isEmpty else {
            return nil
        }

        var chain: [(name: String, kind: UInt32)] = [(name, kind)]
        var visited = Set<Int>([descriptorOffset])
        var curPtrOff = descriptorOffset + 4
        for _ in 0..<8 {
            guard curPtrOff + 4 <= sliceEnd else { break }
            let raw = Int32(bitPattern: SwiftDemanglerSupport.readUInt32LE(data, at: curPtrOff))
            guard raw != 0, (raw & 1) == 0 else { break }
            guard let parentOff = resolveRelativePointer(
                data: data, sliceStart: sliceStart, sliceEnd: sliceEnd,
                segments: segments, pointerFileOffset: curPtrOff
            ), visited.insert(parentOff).inserted, parentOff + 12 <= sliceEnd else { break }
            let pKind = SwiftDemanglerSupport.readUInt32LE(data, at: parentOff) & 0x1F
            if pKind == 0 || pKind == 16 || pKind == 17 || pKind == 18 || pKind == 3 {
                if let pNameOff = resolveRelativePointer(
                    data: data, sliceStart: sliceStart, sliceEnd: sliceEnd,
                    segments: segments, pointerFileOffset: parentOff + 8
                ), let pName = SwiftDemanglerSupport.readNullTerminatedUTF8(in: data, start: pNameOff, limit: sliceEnd),
                   !pName.isEmpty {
                    chain.insert((pName, pKind), at: 0)
                }
            }
            curPtrOff = parentOff + 4
        }

        var mangled = ""
        for (idx, item) in chain.enumerated() {
            if idx == 0 && item.kind == 0 {
                if item.name == "Swift" { mangled += "s" }
                else if item.name == "__C" { mangled += "So" }
                else { mangled += "\(item.name.utf8.count)\(item.name)" }
            } else {
                let suffix: String
                switch item.kind {
                case 16: suffix = "C"
                case 17: suffix = "V"
                case 18: suffix = "O"
                case 3: suffix = "P"
                default: suffix = ""
                }
                mangled += "\(item.name.utf8.count)\(item.name)\(suffix)"
            }
        }
        return mangled.isEmpty ? nil : mangled
    }

    // MARK: - Strict ObjC Class Extraction & Collision Filtering

    static func extractStrictObjCClasses(symtab: [UInt64: String], factsClasses: [String]) -> [String] {
        var classes = Set<String>()
        for cls in factsClasses where isSafeObjCBridgeClassName(cls) {
            classes.insert(cls)
        }
        for sym in symtab.values {
            if sym.contains("OBJC_IVAR_$_") || sym.contains("OBJC_EHTYPE_$_") { continue }
            for prefix in ["_OBJC_CLASS_$_", "OBJC_CLASS_$_", "_OBJC_METACLASS_$_", "OBJC_METACLASS_$_"] {
                if sym.hasPrefix(prefix) {
                    let cls = String(sym.dropFirst(prefix.count))
                    if isSafeObjCBridgeClassName(cls) {
                        classes.insert(cls)
                    }
                }
            }
        }
        return classes.sorted()
    }

    static func isSafeObjCBridgeClassName(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains("."),
              !trimmed.contains("("),
              !trimmed.contains(" "),
              !cAndPosixReservedIdentifiers.contains(trimmed),
              !appleSDKClassesAndRuntime.contains(trimmed) else {
            return false
        }
        if trimmed.hasPrefix("_TtCs") || trimmed.hasPrefix("__Swift") || trimmed.hasPrefix("OS_") {
            return false
        }
        if trimmed.hasPrefix("_") && !trimmed.hasPrefix("_TtC") {
            return false
        }
        guard let first = trimmed.unicodeScalars.first,
              (first >= "A" && first <= "Z") || (first >= "a" && first <= "z") || first == "_" else {
            return false
        }
        return trimmed.unicodeScalars.allSatisfy {
            ($0 >= "A" && $0 <= "Z") || ($0 >= "a" && $0 <= "z") || ($0 >= "0" && $0 <= "9") || $0 == "_"
        }
    }

    static func isLikelyObjCMemberSymbol(_ expr: String) -> Bool {
        let trimmed = expr.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("variable initialization expression")
            || trimmed.hasPrefix("getter ")
            || trimmed.hasPrefix("setter ")
            || trimmed.hasPrefix("modify ") {
            return true
        }
        return trimmed.contains(".getter : ")
            || trimmed.contains(".setter : ")
            || trimmed.contains(".modify : ")
            || trimmed.contains(".storage")
    }

    // MARK: - Caseless Namespace Enum Discovery & __C Deduplication

    static func discoverNamespaceEnumsAndDeduplicateCTypes(
        existingTypes: [SwiftTypeMetadataRecord],
        demangledValues: [String],
        methodsByType: [String: [String]]
    ) -> [SwiftTypeMetadataRecord] {
        var byFullName: [String: SwiftTypeMetadataRecord] = [:]
        var seenCTypes = Set<String>()
        var targetModules = Set<String>()

        for record in existingTypes {
            if record.moduleName == "__C" || record.fullName.hasPrefix("__C.") {
                guard seenCTypes.insert(record.fullName).inserted else { continue }
            }
            if !standardSystemModules.contains(record.moduleName) {
                targetModules.insert(record.moduleName)
            }
            byFullName[record.fullName] = record
        }

        let prefixes = [
            "type metadata accessor for ",
            "nominal type descriptor for ",
            "type metadata for "
        ]
        var candidateFullNames = Set<String>()
        for line in demangledValues {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            for p in prefixes where trimmed.hasPrefix(p) {
                let rest = String(trimmed.dropFirst(p.count)).trimmingCharacters(in: .whitespaces)
                candidateFullNames.insert(rest)
            }
            if trimmed.hasPrefix("static "), trimmed.contains("("), trimmed.contains(" -> "),
               !trimmed.hasPrefix("static (extension in ") {
                let noStatic = String(trimmed.dropFirst("static ".count))
                if let paren = noStatic.firstIndex(of: "(") {
                    let base = String(noStatic[..<paren])
                    let parts = base.split(separator: ".").map(String.init)
                    if parts.count >= 3 {
                        candidateFullNames.insert(parts.dropLast().joined(separator: "."))
                    }
                }
            }
        }

        for fullName in candidateFullNames.sorted() {
            guard !fullName.isEmpty,
                  !fullName.contains("<"), !fullName.contains(">"),
                  !fullName.contains("("), !fullName.contains(" "),
                  !fullName.contains(":"),
                  byFullName[fullName] == nil else { continue }
            let parts = fullName.split(separator: ".").map(String.init)
            guard parts.count >= 2, let mod = parts.first, let shortName = parts.last,
                  !standardSystemModules.contains(mod),
                  targetModules.isEmpty || targetModules.contains(mod) else { continue }
            let hasStaticMethods = (methodsByType[fullName] ?? []).contains { $0.hasPrefix("static ") }
            let hasAccessor = demangledValues.contains("type metadata accessor for \(fullName)")
            guard hasStaticMethods || hasAccessor else { continue }
            byFullName[fullName] = SwiftTypeMetadataRecord(
                moduleName: mod,
                name: shortName,
                fullName: fullName,
                kind: "enum",
                isGeneric: false,
                descriptorFileOffset: -1,
                fields: [],
                conformances: [],
                methods: Array(Set(methodsByType[fullName] ?? [])).sorted(),
                objcSelectors: []
            )
        }
        return byFullName.values.sorted { $0.fullName < $1.fullName }
    }

    // MARK: - Swift Field & Type Mapping

    static func analyzeField(
        _ field: SwiftFieldMetadata,
        knownTypes: [String: SwiftTypeMetadataRecord],
        observableTypeNames: Set<String>
    ) -> SwiftResolvedFieldRendering {
        if field.name == "$defaultActor" || field.rawMangledType == "BD" {
            return SwiftResolvedFieldRendering(
                propertyName: "", swiftType: "", wrapperKind: nil, defaultExpr: "", shouldSkip: true
            )
        }
        let (unwrappedRaw, wrapperKind) = unwrapPropertyWrapper(field.demangledType)
        let propName: String
        if wrapperKind != nil {
            var stripped = field.name
            while stripped.hasPrefix("_") { stripped.removeFirst() }
            propName = stripped.isEmpty ? field.name : stripped
        } else {
            propName = field.name
        }

        let mappedType = mapDemangledSwiftType(unwrappedRaw, knownTypes: knownTypes)
        var effectiveWrapper = wrapperKind
        if (effectiveWrapper == .observedObject || effectiveWrapper == .stateObject),
           !observableTypeNames.contains(mappedType) {
            effectiveWrapper = nil
        }
        let defaultExpr = defaultValueExpression(for: mappedType, knownTypes: knownTypes)
        return SwiftResolvedFieldRendering(
            propertyName: propName,
            swiftType: mappedType,
            wrapperKind: effectiveWrapper,
            defaultExpr: defaultExpr,
            shouldSkip: false
        )
    }

    static func unwrapPropertyWrapper(_ raw: String) -> (innerType: String, kind: SwiftPropertyWrapperKind?) {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let prefixes: [(String, SwiftPropertyWrapperKind)] = [
            ("Combine.Published<", .published),
            ("SwiftUI.State<", .state),
            ("SwiftUI.LazyState<", .state),
            ("SwiftUI.ObservedObject<", .observedObject),
            ("SwiftUI.StateObject<", .stateObject),
            ("SwiftUI.Binding<", .binding)
        ]
        for (prefix, kind) in prefixes where t.hasPrefix(prefix) && t.hasSuffix(">") {
            let inner = String(t.dropFirst(prefix.count).dropLast())
            return (inner.trimmingCharacters(in: .whitespaces), kind)
        }
        return (t, nil)
    }

    static func mapDemangledSwiftType(
        _ raw: String,
        knownTypes: [String: SwiftTypeMetadataRecord]
    ) -> String {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty, !t.hasPrefix("<symbolic") else { return "OpaqueRecoveredValue" }

        if t.hasSuffix("?") {
            let inner = mapDemangledSwiftType(String(t.dropLast()), knownTypes: knownTypes)
            return "\(inner)?"
        }
        if t.hasPrefix("Swift.Optional<") && t.hasSuffix(">") {
            let inner = mapDemangledSwiftType(String(t.dropFirst("Swift.Optional<".count).dropLast()), knownTypes: knownTypes)
            return "\(inner)?"
        }
        if t.hasPrefix("[") && t.hasSuffix("]") {
            let innerRaw = String(t.dropFirst().dropLast())
            if let colonIdx = splitTopLevelColon(innerRaw) {
                let k = mapDemangledSwiftType(String(innerRaw[..<colonIdx]), knownTypes: knownTypes)
                let v = mapDemangledSwiftType(String(innerRaw[innerRaw.index(after: colonIdx)...]), knownTypes: knownTypes)
                return "[\(k): \(v)]"
            }
            let elem = mapDemangledSwiftType(innerRaw, knownTypes: knownTypes)
            return "[\(elem)]"
        }
        if t.hasPrefix("Swift.Array<") && t.hasSuffix(">") {
            let elem = mapDemangledSwiftType(String(t.dropFirst("Swift.Array<".count).dropLast()), knownTypes: knownTypes)
            return "[\(elem)]"
        }
        if t.hasPrefix("Swift.Set<") && t.hasSuffix(">") {
            let elem = mapDemangledSwiftType(String(t.dropFirst("Swift.Set<".count).dropLast()), knownTypes: knownTypes)
            return "Set<\(elem)>"
        }

        let scalarMap: [String: String] = [
            "Swift.Int": "Int", "Int": "Int", "Si": "Int",
            "Swift.UInt": "UInt", "UInt": "UInt", "Su": "UInt",
            "Swift.Int8": "Int8", "Swift.Int16": "Int16", "Swift.Int32": "Int32", "Swift.Int64": "Int64",
            "Swift.UInt8": "UInt8", "Swift.UInt16": "UInt16", "Swift.UInt32": "UInt32", "Swift.UInt64": "UInt64",
            "Swift.String": "String", "String": "String", "SS": "String",
            "Swift.Bool": "Bool", "Bool": "Bool", "Sb": "Bool",
            "Swift.Double": "Double", "Double": "Double", "Sd": "Double",
            "Swift.Float": "Float", "Float": "Float", "Sf": "Float",
            "Foundation.UUID": "UUID", "UUID": "UUID",
            "Foundation.Date": "Date", "Date": "Date",
            "Foundation.Data": "Data", "Data": "Data",
            "Foundation.URL": "URL", "URL": "URL",
            "__C.CGFloat": "CGFloat", "CoreGraphics.CGFloat": "CGFloat",
            "__C.CGRect": "CGRect", "CoreGraphics.CGRect": "CGRect",
            "__C.CGSize": "CGSize", "CoreGraphics.CGSize": "CGSize",
            "__C.CGPoint": "CGPoint", "CoreGraphics.CGPoint": "CGPoint"
        ]
        if let mapped = scalarMap[t] { return mapped }

        if let known = knownTypes[t], !known.isGeneric, known.kind != "enum" {
            return known.name
        }
        if let last = t.split(separator: ".").last.map(String.init),
           let known = knownTypes.values.first(where: { $0.name == last && !$0.isGeneric && $0.kind != "enum" }) {
            return known.name
        }
        return "OpaqueRecoveredValue"
    }

    static func defaultValueExpression(
        for swiftType: String,
        knownTypes: [String: SwiftTypeMetadataRecord]
    ) -> String {
        if swiftType.hasSuffix("?") { return "nil" }
        if swiftType.hasPrefix("[") && swiftType.hasSuffix("]") {
            let inner = String(swiftType.dropFirst().dropLast())
            return splitTopLevelColon(inner) != nil ? "[:]" : "[]"
        }
        if swiftType.hasPrefix("Set<") { return "[]" }
        switch swiftType {
        case "Int", "UInt", "Int8", "Int16", "Int32", "Int64", "UInt8", "UInt16", "UInt32", "UInt64": return "0"
        case "String": return "\"\""
        case "Bool": return "false"
        case "Double", "Float", "CGFloat": return "0.0"
        case "UUID": return "UUID()"
        case "Date": return "Date()"
        case "Data": return "Data()"
        case "URL": return "URL(fileURLWithPath: \"/\")"
        case "CGRect", "CGSize", "CGPoint": return ".zero"
        case "OpaqueRecoveredValue": return "OpaqueRecoveredValue()"
        default:
            if let rec = knownTypes.values.first(where: { $0.name == swiftType }),
               rec.kind != "enum", !rec.isGeneric {
                return "\(swiftType)()"
            }
            return "OpaqueRecoveredValue()"
        }
    }

    static func selectPreferredRootView(from viewTypes: [SwiftTypeMetadataRecord]) -> SwiftTypeMetadataRecord? {
        let nonGeneric = viewTypes.filter { !$0.isGeneric }
        let generic = viewTypes.filter { $0.isGeneric }
        if let exact = nonGeneric.first(where: { $0.name.caseInsensitiveCompare("ContentView") == .orderedSame }) {
            return exact
        }
        let preferredSuffixes = ["ContentView", "RootView", "MainView", "HomeView", "AppView"]
        if let named = nonGeneric.first(where: { v in preferredSuffixes.contains(where: { v.name.contains($0) }) }) {
            return named
        }
        if let firstNonGeneric = nonGeneric.first { return firstNonGeneric }
        if let namedGeneric = generic.first(where: { v in preferredSuffixes.contains(where: { v.name.contains($0) }) }) {
            return namedGeneric
        }
        return generic.first
    }

    // MARK: - Low-level Pointer Helpers

    private static func splitTopLevelColon(_ text: String) -> String.Index? {
        var depth = 0
        for idx in text.indices {
            let ch = text[idx]
            if ch == "<" || ch == "[" || ch == "(" { depth += 1 }
            else if ch == ">" || ch == "]" || ch == ")" { depth = max(0, depth - 1) }
            else if ch == ":" && depth == 0 { return idx }
        }
        return nil
    }

    private static func resolveRelativePointer(
        data: Data,
        sliceStart: Int,
        sliceEnd: Int,
        segments: [SwiftMachOSegmentInfo],
        pointerFileOffset: Int
    ) -> Int? {
        guard pointerFileOffset >= sliceStart, pointerFileOffset + 4 <= sliceEnd else { return nil }
        let delta = Int64(Int32(bitPattern: SwiftDemanglerSupport.readUInt32LE(data, at: pointerFileOffset)))
        guard delta != 0,
              let vm = resolveTargetVM(
                baseFileOffset: pointerFileOffset, delta: delta, sliceStart: sliceStart, segments: segments
              ) else { return nil }
        return fileOffset(forVM: vm, sliceStart: sliceStart, sliceEnd: sliceEnd, segments: segments)
    }

    private static func resolveTargetVM(
        baseFileOffset: Int,
        delta: Int64,
        sliceStart: Int,
        segments: [SwiftMachOSegmentInfo]
    ) -> UInt64? {
        let sliceLocalOff = UInt64(baseFileOffset - sliceStart)
        guard let seg = segments.first(where: { sliceLocalOff >= $0.fileoff && sliceLocalOff < $0.fileoff + $0.filesize }) else {
            return nil
        }
        let baseVM = seg.vmaddr + (sliceLocalOff - seg.fileoff)
        return UInt64(bitPattern: Int64(bitPattern: baseVM) + delta)
    }

    private static func fileOffset(
        forVM vm: UInt64,
        sliceStart: Int,
        sliceEnd: Int,
        segments: [SwiftMachOSegmentInfo]
    ) -> Int? {
        guard let dstSeg = segments.first(where: { vm >= $0.vmaddr && vm < $0.vmaddr + $0.filesize }) else {
            return nil
        }
        let dstOff = sliceStart + Int(dstSeg.fileoff + (vm - dstSeg.vmaddr))
        return (dstOff >= sliceStart && dstOff < sliceEnd) ? dstOff : nil
    }
}
