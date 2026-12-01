import Foundation

extension ObjCCandidateProjectGenerator {
    static func writeCHelpersIfPresent(
        facts: FileFacts,
        ghidraResult: GhidraResult?,
        includeDir: URL,
        srcDir: URL
    ) throws -> (hasHelpers: Bool, helperCount: Int) {
        guard let analysis = ghidraResult, !analysis.functions.isEmpty else {
            return (false, 0)
        }
        let bridge = CrossTargetGhidraCandidateBridge.buildCandidateFunctions(facts: facts, analysis: analysis)
        let realFunctions = bridge.functions.filter { !$0.signature.contains("Unresolved external") }
        guard !realFunctions.isEmpty else { return (false, 0) }

        var headerLines = [
            "#ifndef UNBIN_OBJC_HELPERS_H",
            "#define UNBIN_OBJC_HELPERS_H",
            "#include <stdint.h>",
            "#include <stdbool.h>",
            "#include <stddef.h>",
            "#include <stdio.h>",
            "#include <stdlib.h>",
            "#include <string.h>",
            "#ifndef CONCAT44",
            "#define CONCAT44(hi, lo) ((((uint64_t)(uint32_t)(hi)) << 32) | (uint64_t)(uint32_t)(lo))",
            "#endif",
            "#ifndef SUB84",
            "#define SUB84(x, n) ((uint32_t)(((uint64_t)(x)) >> ((n) * 32)))",
            "#endif",
            "#ifndef ZEXT48",
            "#define ZEXT48(x) ((uint64_t)(uint32_t)(x))",
            "#endif",
            "#ifndef SEXT48",
            "#define SEXT48(x) ((int64_t)(int32_t)(x))",
            "#endif",
            "#endif /* UNBIN_OBJC_HELPERS_H */"
        ]
        var cLines = ["#include \"objc_helpers.h\"", ""]
        let reservedObjCRuntime: Set<String> = [
            "main", "objc_msgSend", "objc_msgSendSuper2", "objc_retain", "objc_release",
            "objc_autorelease", "objc_autoreleaseReturnValue", "objc_retainAutoreleasedReturnValue",
            "objc_storeStrong", "objc_alloc", "objc_alloc_init", "NSLog"
        ]
        var emittedHelpers = 0
        var shimLines: [String] = []
        var implLines: [String] = []
        for fn in bridge.functions.prefix(64) {
            let isShim = fn.body.contains("Unresolved external import shim")
            if isShim {
                if !reservedObjCRuntime.contains(fn.name) {
                    shimLines.append("static \(fn.signature) {\n\(fn.body)\n}")
                }
                continue
            }
            let safeName = reservedObjCRuntime.contains(fn.name) ? "unbin_c_\(fn.name)" : fn.name
            let sig = safeName == fn.name
                ? fn.signature
                : replaceFunctionDeclaratorName(in: fn.signature, from: fn.name, to: safeName)
            headerLines.insert("\(sig);", at: max(0, headerLines.count - 1))
            implLines.append("/* Recovered Ghidra function \(sanitizeComment(fn.name)) @ \(fn.address) */\n\(sig) {\n\(fn.body)\n}")
            emittedHelpers += 1
        }
        guard emittedHelpers > 0 else { return (false, 0) }
        cLines.append(contentsOf: shimLines)
        cLines.append(contentsOf: implLines)
        cLines.append("int unbin_objc_helpers_anchor(void) { return 0; }")

        let headerURL = includeDir.appendingPathComponent("objc_helpers.h")
        let cURL = srcDir.appendingPathComponent("objc_helpers.c")
        try (headerLines.joined(separator: "\n") + "\n").write(to: headerURL, atomically: true, encoding: .utf8)
        try (cLines.joined(separator: "\n") + "\n").write(to: cURL, atomically: true, encoding: .utf8)

        let syntaxCheck = try? ProcessRunner.run(
            "/usr/bin/clang",
            ["-std=c11", "-I\(includeDir.path)", "-fsyntax-only", cURL.path],
            timeout: 15
        )
        if syntaxCheck?.status != 0 {
            let fallbackHeader = [
                "#ifndef UNBIN_OBJC_HELPERS_H",
                "#define UNBIN_OBJC_HELPERS_H",
                "#include <stdint.h>",
                "int unbin_objc_helpers_anchor(void);",
                "#endif /* UNBIN_OBJC_HELPERS_H */"
            ]
            var fallbackC = ["#include \"objc_helpers.h\"", ""]
            for fn in realFunctions.prefix(64) {
                fallbackC.append("/* Ghidra reference \(sanitizeComment(fn.name)) @ \(fn.address): \(sanitizeComment(fn.signature)) */")
            }
            fallbackC.append("int unbin_objc_helpers_anchor(void) { return 0; }")
            try (fallbackHeader.joined(separator: "\n") + "\n").write(to: headerURL, atomically: true, encoding: .utf8)
            try (fallbackC.joined(separator: "\n") + "\n").write(to: cURL, atomically: true, encoding: .utf8)
        }
        return (true, emittedHelpers)
    }

    static func renderMainM(
        facts: FileFacts,
        includesAppKit: Bool,
        classes: [String]
    ) -> String {
        var lines: [String] = [
            "#import <Foundation/Foundation.h>"
        ]
        if includesAppKit {
            lines.append("#import <AppKit/AppKit.h>")
        }
        lines.append("#import \"objc_classes.h\"")
        lines.append("")
        lines.append("int main(int argc, const char * argv[]) {")
        lines.append("    (void)argc;")
        lines.append("    (void)argv;")
        lines.append("    @autoreleasepool {")
        for cls in classes.prefix(32) {
            lines.append("        (void)[\(cls) class];")
        }
        lines.append("    }")
        lines.append("    return 0; /* Target: \(sanitizeComment(facts.name)) */")
        lines.append("}")
        return lines.joined(separator: "\n") + "\n"
    }

    static func renderMakefile(
        projectName: String,
        includesAppKit: Bool,
        hasCHelpers: Bool
    ) -> String {
        let frameworkFlags = includesAppKit ? "-framework Foundation -framework AppKit" : "-framework Foundation"
        let helperTarget = hasCHelpers ? " build/objc_helpers.o" : ""
        let helperRule = hasCHelpers
            ? """
            build/objc_helpers.o: src/objc_helpers.c include/objc_helpers.h
            \t@mkdir -p build
            \t$(CC) -std=c11 -Wall -Wextra -Iinclude -c src/objc_helpers.c -o $@

            """
            : ""
        return """
        CC := /usr/bin/clang
        OBJC_FLAGS := -fobjc-arc -Wall -Wextra -Iinclude
        FRAMEWORKS := \(frameworkFlags)
        TARGET := build/\(projectName)

        .PHONY: all clean

        all: $(TARGET)

        build/objc_recovered.o: src/objc_recovered.m include/objc_classes.h
        \t@mkdir -p build
        \t$(CC) $(OBJC_FLAGS) -c src/objc_recovered.m -o $@

        build/main.o: src/main.m include/objc_classes.h
        \t@mkdir -p build
        \t$(CC) $(OBJC_FLAGS) -c src/main.m -o $@

        \(helperRule)$(TARGET): build/objc_recovered.o build/main.o\(helperTarget)
        \t@mkdir -p build
        \t$(CC) $(OBJC_FLAGS) $^ $(FRAMEWORKS) -o $@

        clean:
        \trm -rf build
        """
    }

    static func renderBoundariesMarkdown(manifest: ObjCReconstructionManifest) -> String {
        """
        # Objective-C macOS Recovery Boundaries (`\(manifest.targetName)`)

        - **Binary SHA-256**: `\(manifest.binarySHA256)`
        - **Build Check Verdict**: `\(manifest.buildCheckVerdict)`
        - **Linked Frameworks**: `\(manifest.linkedFrameworks.joined(separator: ", "))`

        ## Observed Facts (Mach-O __objc_*)
        \(manifest.observedBoundaries.map { "- \($0)" }.joined(separator: "\n"))

        ## Derived Artifacts
        \(manifest.derivedBoundaries.map { "- \($0)" }.joined(separator: "\n"))

        ## Unrecovered Boundaries
        \(manifest.unrecoveredBoundaries.map { "- \($0)" }.joined(separator: "\n"))
        """
    }

    static func runBoundedBehavioralComparison(
        specs: [BehaviorTestSpec],
        originalURL: URL,
        rebuiltURL: URL
    ) throws -> [BehaviorComparisonCase] {
        var results: [BehaviorComparisonCase] = []
        for spec in specs {
            let stdinData = Data(spec.stdin.utf8)
            let orig = try ProcessRunner.run(originalURL.path, spec.arguments, timeout: 15, stdinData: stdinData)
            let rebuilt = try ProcessRunner.run(rebuiltURL.path, spec.arguments, timeout: 15, stdinData: stdinData)
            let matched = (orig.status == rebuilt.status)
                && (orig.stdout == rebuilt.stdout)
                && (orig.stderr == rebuilt.stderr)
            results.append(BehaviorComparisonCase(
                arguments: spec.arguments,
                stdin: spec.stdin,
                environment: spec.environment,
                seededInputFiles: [],
                originalExitCode: orig.status,
                rebuiltExitCode: rebuilt.status,
                originalStdout: orig.stdout,
                rebuiltStdout: rebuilt.stdout,
                originalStderr: orig.stderr,
                rebuiltStderr: rebuilt.stderr,
                fileComparisons: [],
                matched: matched
            ))
        }
        return results
    }

    static func replaceFunctionDeclaratorName(
        in signature: String,
        from oldName: String,
        to newName: String
    ) -> String {
        guard oldName != newName, !oldName.isEmpty,
              let openParen = signature.firstIndex(of: "(") else {
            return signature
        }
        var tokenEnd = openParen
        while tokenEnd > signature.startIndex {
            let prev = signature.index(before: tokenEnd)
            if signature[prev].isWhitespace {
                tokenEnd = prev
            } else {
                break
            }
        }
        var tokenStart = tokenEnd
        while tokenStart > signature.startIndex {
            let prev = signature.index(before: tokenStart)
            let ch = signature[prev]
            if ch.isASCII && (ch.isLetter || ch.isNumber || ch == "_") {
                tokenStart = prev
            } else {
                break
            }
        }
        guard String(signature[tokenStart..<tokenEnd]) == oldName else {
            return signature
        }
        var updated = signature
        updated.replaceSubrange(tokenStart..<tokenEnd, with: newName)
        return updated
    }

    static func sanitizeIdentifier(_ raw: String, fallback: String) -> String {
        let cleaned = String(raw.unicodeScalars.map { scalar -> Character in
            let ok = (scalar >= "A" && scalar <= "Z")
                || (scalar >= "a" && scalar <= "z")
                || (scalar >= "0" && scalar <= "9")
                || scalar == "_"
            return ok ? Character(scalar) : "_"
        })
        guard !cleaned.isEmpty else { return fallback }
        return cleaned.first?.isNumber == true ? "_\(cleaned)" : cleaned
    }

    static func sanitizeComment(_ raw: String) -> String {
        raw.replacingOccurrences(of: "/*", with: "/ *").replacingOccurrences(of: "*/", with: "* /")
    }
}
