import Foundation

enum PlatformSupportTier: String, Codable, Equatable, Sendable {
    case fullBuildAndVerify = "Full Rebuild & Verify (Bounded)"
    case staticAnalysisOnly = "Static Analysis Only"
    case planned = "Planned (Not Yet Implemented)"
}

enum TargetSoftwarePlatform: String, Codable, CaseIterable, Equatable, Sendable {
    case macOS = "macOS"
    case iOS = "iOS"
    case linux = "Linux"
    case windows = "Windows"
    case android = "Android"
    case webCrossPlatform = "Web / Cross-Platform"
    case unknown = "Unknown"
}

struct PlatformAdapterDescriptor: Codable, Equatable, Sendable {
    var platform: TargetSoftwarePlatform
    var formatName: String
    var supportTier: PlatformSupportTier
    var targetProjectFormat: String
    var limitations: String
}

/// Stage A & M4 Cross-Platform Format Identification & Honest Capability Registry.
/// Identifies common software packages and binaries by magic bytes and container extension,
/// strictly reporting actual supported capabilities without faking cross-platform compatibility.
enum PlatformAdapterRegistry {

    static func identify(url: URL, headerBytes: Data) -> PlatformAdapterDescriptor {
        let ext = url.pathExtension.lowercased()
        let magic4: UInt32 = headerBytes.count >= 4
            ? headerBytes.prefix(4).withUnsafeBytes { $0.load(as: UInt32.self) }
            : 0

        // 1. Mach-O magic (ARM64/x86_64/Universal)
        let machoMagics: Set<UInt32> = [0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca]
        if machoMagics.contains(magic4) || ext == "app" {
            return PlatformAdapterDescriptor(
                platform: .macOS,
                formatName: ext == "app" ? "macOS Application Bundle (.app)" : "Mach-O Executable",
                supportTier: .fullBuildAndVerify,
                targetProjectFormat: "Standalone C / Makefile + CMake",
                limitations: "Full source rebuild & bounded behavioral verification supported on macOS ARM64; encrypted images (cryptid=1) are blocked."
            )
        }

        // 2. iOS IPA
        if ext == "ipa" {
            return PlatformAdapterDescriptor(
                platform: .iOS,
                formatName: "iOS Application Archive (.ipa)",
                supportTier: .staticAnalysisOnly,
                targetProjectFormat: "Objective-C Headers + C Analysis Dossiers",
                limitations: "Static analysis, Ghidra decompilation, ObjC metadata & Z3 supported; native macOS execution and FairPlay decryption are unsupported."
            )
        }

        // 3. Linux ELF (\x7fELF = 0x464c457f little-endian)
        if magic4 == 0x464c457f || ext == "elf" || ext == "so" || ext == "deb" || ext == "rpm" || ext == "appimage" {
            return PlatformAdapterDescriptor(
                platform: .linux,
                formatName: "Linux ELF / Package",
                supportTier: .planned,
                targetProjectFormat: "C/C++ CMake Project (Planned)",
                limitations: "Format identified; Linux ELF source rebuild & native execution toolchain not yet integrated on macOS host."
            )
        }

        // 4. Windows PE ("MZ" = 0x5a4d)
        if (headerBytes.count >= 2 && headerBytes[0] == 0x4d && headerBytes[1] == 0x5a) || ext == "exe" || ext == "dll" || ext == "msi" {
            return PlatformAdapterDescriptor(
                platform: .windows,
                formatName: "Windows PE / Installer (.exe/.dll/.msi)",
                supportTier: .planned,
                targetProjectFormat: "C/C++ CMake / .NET Project (Planned)",
                limitations: "Format identified; Windows PE source rebuild & execution toolchain not yet integrated on macOS host."
            )
        }

        // 5. Android APK / AAB / DEX ("dex\n" = 0x0a786564)
        if magic4 == 0x0a786564 || ext == "apk" || ext == "aab" || ext == "dex" {
            return PlatformAdapterDescriptor(
                platform: .android,
                formatName: "Android Package / DEX (.apk/.aab/.dex)",
                supportTier: .planned,
                targetProjectFormat: "Gradle / Java-Kotlin Project (Planned)",
                limitations: "Format identified; DEX/APK decompilation & Gradle rebuild pipeline not yet integrated."
            )
        }

        // 6. WebAssembly ("\0asm" = 0x6d736100) / JS / Electron
        if magic4 == 0x6d736100 || ext == "wasm" || ext == "js" || ext == "asar" {
            return PlatformAdapterDescriptor(
                platform: .webCrossPlatform,
                formatName: "Web / WASM / Electron Bundle",
                supportTier: .planned,
                targetProjectFormat: "JS / TypeScript / WASM Project (Planned)",
                limitations: "Format identified; Web/WASM/Electron reconstruction pipeline not yet integrated."
            )
        }

        return PlatformAdapterDescriptor(
            platform: .unknown,
            formatName: "Unrecognized Binary or Archive",
            supportTier: .planned,
            targetProjectFormat: "Unsupported",
            limitations: "Unrecognized file format; cannot safely reconstruct source."
        )
    }
}
