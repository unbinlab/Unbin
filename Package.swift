// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "RevoReverse",
    platforms: [.macOS(.v14)],
    products: [.executable(name: "RevoReverse", targets: ["RevoReverse"])],
    targets: [
        .systemLibrary(name: "CSQLite"),
        .executableTarget(name: "RevoReverse", dependencies: ["CSQLite"], path: "Sources/RevoReverse"),
        .testTarget(name: "RevoReverseTests", dependencies: ["RevoReverse"], path: "Tests/RevoReverseTests", resources: [.copy("Fixtures")])
    ]
)
