import AVFoundation
import ImageIO
import XCTest
@testable import RevoReverse

final class WorkspaceFileTreeTests: XCTestCase {
    func testIPAUsesItsRealBundleTreeAndInfoPlistExecutable() throws {
        let plist = try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleExecutable": "Demo",
            "CFBundleIdentifier": "org.example.demo"
        ], format: .xml, options: 0)
        let config = "{\"enabled\": true}\n"
        let fixture = try makeArchive(entries: [
            "Payload/Demo.app/Info.plist": plist,
            "Payload/Demo.app/Demo": Data([0xCF, 0xFA, 0xED, 0xFE, 0x01, 0x02]),
            "Payload/Demo.app/Contents/Resources/Config.json": Data(config.utf8)
        ])
        defer { try? FileManager.default.removeItem(at: fixture.directory) }

        let tree = try WorkspaceFileTreeLoader.load(sourcePath: fixture.archive.path,
            originalName: "Demo.ipa", projectName: "Demo")

        XCTAssertTrue(tree.isArchive)
        XCTAssertEqual(tree.fileCount, 3)
        XCTAssertEqual(tree.roots.first?.name, "Demo.app")
        XCTAssertEqual(tree.targetBinaryPath, "Demo.app/Demo")

        let executable = try XCTUnwrap(tree.targetBinary(matching: "Demo.ipa"))
        XCTAssertEqual(executable.archiveEntry, "Payload/Demo.app/Demo")
        XCTAssertFalse(executable.isDirectory)

        let configNode = try XCTUnwrap(tree.node(at: "Demo.app/Contents/Resources/Config.json"))
        let document = WorkspaceFileContentReader.read(configNode, isArchive: tree.isArchive,
            sourceURL: tree.sourceURL)
        XCTAssertEqual(document.kind, .rawText)
        XCTAssertEqual(document.text, config)
    }

    func testMediaFilesInIPAOpenAsCentralPreviewDocuments() async throws {
        let svg = Data("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 10 10\"><circle cx=\"5\" cy=\"5\" r=\"4\"/></svg>".utf8)
        let png = try XCTUnwrap(Data(base64Encoded: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/aXcAAAAASUVORK5CYII="))
        let videoFixtureURL = try XCTUnwrap(Bundle.module.url(forResource: "MediaPreviewFixture",
            withExtension: "mp4", subdirectory: "Fixtures"))
        let video = try Data(contentsOf: videoFixtureURL)
        let fixture = try makeArchive(entries: [
            "Payload/Demo.app/Assets/mark.svg": svg,
            "Payload/Demo.app/Assets/pixel.png": png,
            "Payload/Demo.app/Assets/clip.mp4": video
        ])
        defer { try? FileManager.default.removeItem(at: fixture.directory) }

        let tree = try WorkspaceFileTreeLoader.load(sourcePath: fixture.archive.path,
            originalName: "Demo.ipa", projectName: "Demo")
        let svgNode = try XCTUnwrap(tree.node(at: "Demo.app/Assets/mark.svg"))
        let imageNode = try XCTUnwrap(tree.node(at: "Demo.app/Assets/pixel.png"))
        let videoNode = try XCTUnwrap(tree.node(at: "Demo.app/Assets/clip.mp4"))

        let svgDocument = WorkspaceFileContentReader.read(svgNode, isArchive: tree.isArchive, sourceURL: tree.sourceURL)
        XCTAssertEqual(svgDocument.kind, .svg)
        XCTAssertEqual(svgDocument.previewData, svg)

        let imageDocument = WorkspaceFileContentReader.read(imageNode, isArchive: tree.isArchive, sourceURL: tree.sourceURL)
        XCTAssertEqual(imageDocument.kind, .image)
        XCTAssertTrue(imageDocument.ownsPreviewFile)
        let imageURL = try XCTUnwrap(imageDocument.previewURL)
        XCTAssertEqual(try Data(contentsOf: imageURL), png)
        let imageSource = try XCTUnwrap(CGImageSourceCreateWithURL(imageURL as CFURL, nil))
        XCTAssertNotNil(CGImageSourceCreateImageAtIndex(imageSource, 0, nil))
        try? FileManager.default.removeItem(at: imageURL.deletingLastPathComponent())

        let videoDocument = WorkspaceFileContentReader.read(videoNode, isArchive: tree.isArchive, sourceURL: tree.sourceURL)
        XCTAssertEqual(videoDocument.kind, .video)
        XCTAssertTrue(videoDocument.ownsPreviewFile)
        let videoURL = try XCTUnwrap(videoDocument.previewURL)
        XCTAssertEqual(try Data(contentsOf: videoURL), video)
        let asset = AVURLAsset(url: videoURL)
        let tracks = try await asset.loadTracks(withMediaType: .video)
        XCTAssertFalse(tracks.isEmpty)
        try? FileManager.default.removeItem(at: videoURL.deletingLastPathComponent())
    }

    func testSVGWithOversizedOrNonSVGContentDoesNotBecomePreview() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("revo-svg-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let svgURL = directory.appendingPathComponent("fake.svg")
        try Data("<html>not svg</html>".utf8).write(to: svgURL)
        let node = WorkspaceFileNode(id: svgURL.path, name: "fake.svg", relativePath: "fake.svg",
            children: nil, archiveEntry: nil, fileURL: svgURL.path, byteCount: 20)

        let document = WorkspaceFileContentReader.read(node, isArchive: false, sourceURL: svgURL)
        XCTAssertEqual(document.kind, .unsupported)
        XCTAssertNil(document.previewData)
    }

    func testWorkspaceFileTreeAttachesRecoveredProjectAndResolvesSourceNode() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("revo-recovered-tree-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)

        let binaryURL = root.appendingPathComponent("sample_tool")
        try Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: binaryURL)

        let recoveredDir = root.appendingPathComponent("Analysis/RecoveredProject", isDirectory: true)
        let srcDir = recoveredDir.appendingPathComponent("src", isDirectory: true)
        let includeDir = recoveredDir.appendingPathComponent("include", isDirectory: true)
        try FileManager.default.createDirectory(at: srcDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: includeDir, withIntermediateDirectories: true)
        try "int recovered_fn(void) { return 42; }\n".write(
            to: srcDir.appendingPathComponent("core.c"), atomically: true, encoding: .utf8
        )
        try "#pragma once\nint recovered_fn(void);\n".write(
            to: includeDir.appendingPathComponent("recovered.h"), atomically: true, encoding: .utf8
        )

        let tree = try WorkspaceFileTreeLoader.load(
            sourcePath: binaryURL.path,
            originalName: "sample_tool",
            projectName: "SampleTool",
            recoveredProjectDirectory: recoveredDir
        )
        XCTAssertEqual(tree.roots.count, 2)
        XCTAssertEqual(tree.roots[1].relativePath, "RecoveredProject")
        XCTAssertEqual(tree.fileCount, 3)

        let coreNode = try XCTUnwrap(tree.recoveredSourceNode())
        XCTAssertEqual(coreNode.relativePath, "RecoveredProject/src/core.c")
        XCTAssertNotNil(tree.node(at: "RecoveredProject/include/recovered.h"))

        let doc = WorkspaceFileContentReader.read(coreNode, isArchive: false, sourceURL: binaryURL)
        XCTAssertNotEqual(doc.kind, .unsupported)
        XCTAssertTrue(doc.text.contains("return 42;"))

        // When recovered directory does not exist, base tree loads cleanly without RecoveredProject.
        let missingDir = root.appendingPathComponent("Analysis/DoesNotExist", isDirectory: true)
        let baseOnly = try WorkspaceFileTreeLoader.load(
            sourcePath: binaryURL.path,
            originalName: "sample_tool",
            projectName: "SampleTool",
            recoveredProjectDirectory: missingDir
        )
        XCTAssertEqual(baseOnly.roots.count, 1)
        XCTAssertNil(baseOnly.recoveredSourceNode())
    }

    private func makeArchive(entries: [String: Data]) throws -> (directory: URL, archive: URL) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("revo-file-tree-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        for (path, data) in entries {
            let destination = root.appendingPathComponent(path)
            try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: destination)
        }
        let archive = root.appendingPathComponent("Demo.ipa")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/zip")
        process.arguments = ["-q", "-r", archive.path, "Payload"]
        process.currentDirectoryURL = root
        let errors = Pipe()
        process.standardError = errors
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let message = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            throw NSError(domain: "WorkspaceFileTreeTests", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "IPA fixture creation failed: \(message)"])
        }
        return (root, archive)
    }
}
