import Foundation

/// Parses C function parameter declarations and standard integer types from function signatures,
/// targeting Apple platforms (AArch64 / x86_64).
enum CDeclarationParser {
    enum IntegerType: Equatable, Sendable {
        case signed(Int)
        case unsigned(Int)

        var bitWidth: Int {
            switch self {
            case .signed(let bits), .unsigned(let bits): bits
            }
        }

        var isSigned: Bool {
            switch self {
            case .signed: true
            case .unsigned: false
            }
        }
    }

    static func isIdentifier(_ value: String) -> Bool {
        value.range(of: #"^[A-Za-z_][A-Za-z0-9_]*$"#, options: .regularExpression) != nil
    }

    /// Extracts recovered parameters from a C function signature.
    /// Non-scalar, pointer, and non-integer parameters are recorded with kind `.other`
    /// to preserve positional index ordering (e.g., parameter 0 is x0 on AArch64).
    static func parseParameters(from signature: String,
                                platform: String = "macOS",
                                architecture: String? = "arm64") -> [GhidraFunctionParameter]? {
        guard let open = signature.firstIndex(of: "("),
              let close = signature.lastIndex(of: ")"), open < close else { return nil }
        let prefix = signature[..<open].trimmingCharacters(in: .whitespacesAndNewlines)
        guard let functionToken = prefix.split(whereSeparator: \.isWhitespace).last,
              isIdentifier(String(functionToken)) else { return nil }

        let body = signature[signature.index(after: open)..<close]
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if body.isEmpty || body == "void" { return [] }

        var result: [GhidraFunctionParameter] = []
        for rawParameter in body.split(separator: ",", omittingEmptySubsequences: false) {
            let parameter = rawParameter.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !parameter.isEmpty,
                  !parameter.contains("*"), !parameter.contains("&"),
                  !parameter.contains("["), !parameter.contains("]"),
                  !parameter.contains("(") else {
                let words = parameter.split(whereSeparator: \.isWhitespace).map(String.init)
                let name = words.last?.trimmingCharacters(in: CharacterSet(charactersIn: "*&")) ?? ""
                let validName = isIdentifier(name) ? name : ""
                result.append(GhidraFunctionParameter(name: validName, dataType: parameter, bitWidth: 0, kind: .other))
                continue
            }
            let words = parameter.split(whereSeparator: \.isWhitespace).map(String.init)
            let (rawType, name): (String, String)
            if words.count >= 2, let candidateName = words.last, isIdentifier(candidateName),
               integerType(words.dropLast().joined(separator: " "), platform: platform, architecture: architecture) != nil {
                name = candidateName
                rawType = words.dropLast().filter {
                    !["const", "volatile", "restrict", "__restrict", "__restrict__"].contains($0)
                }.joined(separator: " ")
            } else if integerType(words.joined(separator: " "), platform: platform, architecture: architecture) != nil {
                name = "param_\(result.count + 1)"
                rawType = words.filter {
                    !["const", "volatile", "restrict", "__restrict", "__restrict__"].contains($0)
                }.joined(separator: " ")
            } else if words.count >= 2, let candidateName = words.last, isIdentifier(candidateName) {
                name = candidateName
                rawType = words.dropLast().filter {
                    !["const", "volatile", "restrict", "__restrict", "__restrict__"].contains($0)
                }.joined(separator: " ")
            } else {
                result.append(GhidraFunctionParameter(name: "", dataType: parameter, bitWidth: 0, kind: .other))
                continue
            }
            if let type = integerType(rawType, platform: platform, architecture: architecture) {
                switch type {
                case .signed(let width):
                    result.append(GhidraFunctionParameter(name: name, dataType: rawType, bitWidth: width, kind: .signedInteger))
                case .unsigned(let width):
                    result.append(GhidraFunctionParameter(name: name, dataType: rawType, bitWidth: width, kind: .unsignedInteger))
                }
            } else {
                result.append(GhidraFunctionParameter(name: name, dataType: rawType, bitWidth: 0, kind: .other))
            }
        }
        return result
    }

    static func integerType(_ source: String, platform: String = "macOS",
                            architecture: String? = "arm64") -> IntegerType? {
        let type = source.lowercased().split(whereSeparator: \.isWhitespace).joined(separator: " ")
        if let fixed = fixedWidthType(type, platform: platform, architecture: architecture) { return fixed }
        let words = type.split(separator: " ").map(String.init)
        let isUnsigned = words.contains("unsigned")
        let isSigned = words.contains("signed")
        let base = words.filter { $0 != "unsigned" && $0 != "signed" }

        switch base {
        case ["char"], ["uchar"]:
            guard isUnsigned || isSigned || base == ["uchar"] else { return nil }
            return (isUnsigned || base == ["uchar"]) ? .unsigned(8) : .signed(8)
        case ["short"], ["short", "int"], ["ushort"]:
            return (isUnsigned || base == ["ushort"]) ? .unsigned(16) : .signed(16)
        case ["int"], ["uint"]:
            return (isUnsigned || base == ["uint"]) ? .unsigned(32) : .signed(32)
        case ["long", "long"], ["long", "long", "int"], ["longlong"], ["ulonglong"]:
            return (isUnsigned || base == ["ulonglong"]) ? .unsigned(64) : .signed(64)
        case ["long"], ["long", "int"], ["ulong"]:
            guard platform.lowercased().contains("ios") || platform.lowercased().contains("macos"),
                  let width = appleLongWidth(architecture) else { return nil }
            return (isUnsigned || base == ["ulong"]) ? .unsigned(width) : .signed(width)
        default:
            return nil
        }
    }

    private static func fixedWidthType(_ type: String, platform: String, architecture: String?) -> IntegerType? {
        let compact = type.replacingOccurrences(of: " ", with: "")
        if compact == "size_t" || compact == "uintptr_t" {
            guard (platform.lowercased().contains("ios") || platform.lowercased().contains("macos")),
                  let width = appleLongWidth(architecture) else { return nil }
            return .unsigned(width)
        }
        if compact == "ssize_t" || compact == "intptr_t" || compact == "ptrdiff_t" {
            guard (platform.lowercased().contains("ios") || platform.lowercased().contains("macos")),
                  let width = appleLongWidth(architecture) else { return nil }
            return .signed(width)
        }
        let pattern = #"^(u?int)(8|16|32|64)_t$"#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: compact, range: NSRange(compact.startIndex..<compact.endIndex, in: compact)),
              let prefixRange = Range(match.range(at: 1), in: compact),
              let widthRange = Range(match.range(at: 2), in: compact),
              let width = Int(compact[widthRange]) else { return nil }
        return compact[prefixRange].hasPrefix("u") ? .unsigned(width) : .signed(width)
    }

    private static func appleLongWidth(_ architecture: String?) -> Int? {
        guard let architecture else { return nil }
        let value = architecture.lowercased()
        if value.contains("arm64") || value.contains("aarch64") || value.contains("x86_64")
            || value.contains(":64:") { return 64 }
        if value.contains("armv7") || value.contains("arm:le:32") || value.contains("i386")
            || value.contains(":32:") { return 32 }
        return nil
    }
}
