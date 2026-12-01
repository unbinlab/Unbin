import XCTest
import Foundation
@testable import RevoReverse

final class JavaJARAndAndroidBackendTests: XCTestCase {

    func testRealCompiledJavaJARAndClassStaticAnalysisAndCandidateExport() throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/javac"),
              FileManager.default.isExecutableFile(atPath: "/usr/bin/jar") else {
            throw XCTSkip("Host JDK javac/jar not installed")
        }

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-java-jar-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let srcDir = tmpDir.appendingPathComponent("src/com/unbin/sample", isDirectory: true)
        let classesDir = tmpDir.appendingPathComponent("classes", isDirectory: true)
        try FileManager.default.createDirectory(at: srcDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: classesDir, withIntermediateDirectories: true)

        let javaSource = """
        package com.unbin.sample;

        public final class InvoiceCalculator {
            public static final String VERSION_TAG = "unbin-java-sample-1.0";
            private final int taxRateBasisPoints;

            public InvoiceCalculator(int taxRateBasisPoints) {
                this.taxRateBasisPoints = taxRateBasisPoints;
            }

            public int computeTotal(int subtotalCents) {
                return subtotalCents + (subtotalCents * taxRateBasisPoints) / 10000;
            }

            public static void main(String[] args) {
                InvoiceCalculator calc = new InvoiceCalculator(825);
                System.out.println(VERSION_TAG + ":" + calc.computeTotal(10000));
            }
        }
        """
        let javaFile = srcDir.appendingPathComponent("InvoiceCalculator.java")
        try javaSource.write(to: javaFile, atomically: true, encoding: .utf8)

        let compileRes = try ProcessRunner.run("/usr/bin/javac", ["-d", classesDir.path, javaFile.path], timeout: 30)
        XCTAssertEqual(compileRes.status, 0, "javac failed: \(compileRes.stderr)")

        let manifestFile = tmpDir.appendingPathComponent("MANIFEST.MF")
        try "Manifest-Version: 1.0\nMain-Class: com.unbin.sample.InvoiceCalculator\nImplementation-Version: 1.0.0\n".write(
            to: manifestFile, atomically: true, encoding: .utf8
        )

        let jarURL = tmpDir.appendingPathComponent("invoice-sample.jar")
        let jarRes = try ProcessRunner.run("/usr/bin/jar", ["cfm", jarURL.path, manifestFile.path, "-C", classesDir.path, "."], timeout: 30)
        XCTAssertEqual(jarRes.status, 0, "jar packaging failed: \(jarRes.stderr)")

        // 1. Pure-Swift JAR static analysis (no external tools authorized)
        let report = try JavaJARAnalyzer.inspectJAR(at: jarURL, allowExternalTools: false)
        XCTAssertEqual(report.manifest?.mainClass, "com.unbin.sample.InvoiceCalculator")
        XCTAssertEqual(report.manifest?.implementationVersion, "1.0.0")
        XCTAssertEqual(report.classes.count, 1)
        let cls = try XCTUnwrap(report.classes.first)
        XCTAssertEqual(cls.className, "com.unbin.sample.InvoiceCalculator")
        XCTAssertEqual(cls.superClassName, "java.lang.Object")
        XCTAssertTrue(cls.accessFlags.contains("public"))
        XCTAssertTrue(cls.accessFlags.contains("final"))
        XCTAssertTrue(cls.methods.contains(where: { $0.name == "computeTotal" && $0.descriptor == "(I)I" }))
        XCTAssertTrue(cls.fields.contains(where: { $0.name == "taxRateBasisPoints" && $0.descriptor == "I" }))
        XCTAssertTrue(cls.sampleStrings.contains("unbin-java-sample-1.0"))

        // 2. License/authorization gate: javap must be blocked when allowExternalTools == false
        XCTAssertThrowsError(
            try JVMAndroidToolingAdapter.disassembleClassWithJavap(
                jarOrClassURL: jarURL,
                className: "com.unbin.sample.InvoiceCalculator",
                allowExternalTools: false
            )
        )
        // And allowed when explicitly authorized with accepted license
        let disasm = try JVMAndroidToolingAdapter.disassembleClassWithJavap(
            jarOrClassURL: jarURL,
            className: "com.unbin.sample.InvoiceCalculator",
            allowExternalTools: true
        )
        XCTAssertTrue(disasm.contains("computeTotal"))

        // 3. Unified backend plugin + StaticAnalyzer integration
        let artifact = try BackendPluginRegistry.shared.analyze(url: jarURL)
        XCTAssertEqual(artifact.format, .javaJAR)
        XCTAssertEqual(artifact.architectures, [.jvmBytecode])
        XCTAssertEqual(artifact.backendID, "unbin.builtin.java-jar-static")

        let facts = try StaticAnalyzer.inspect(jarURL)
        XCTAssertEqual(facts.platform, "JVM")
        XCTAssertEqual(facts.infoPlistSummary["java.mainClass"], "com.unbin.sample.InvoiceCalculator")

        // 4. Standalone .class magic identification (must not collide with Mach-O Fat)
        let classURL = classesDir.appendingPathComponent("com/unbin/sample/InvoiceCalculator.class")
        let classID = UnifiedTargetIdentifier.identify(url: classURL)
        XCTAssertEqual(classID.format, .javaJAR)
        XCTAssertEqual(classID.architectures, [.jvmBytecode])
        XCTAssertTrue(JavaJARAnalyzer.isValidJavaClassHeader(at: classURL))

        // 5. Candidate Java export + isolated non-executing javac compile check
        let exportDir = tmpDir.appendingPathComponent("exported-candidate", isDirectory: true)
        let exportReport = try JavaAndroidCandidateExporter.exportFromJAR(
            jarURL: jarURL,
            to: exportDir,
            allowExternalTools: true,
            runIsolatedCompileCheck: true
        )
        XCTAssertEqual(exportReport.exportedJavaFiles.count, 1)
        XCTAssertTrue(exportReport.javapDisassemblyIncluded)
        XCTAssertTrue(exportReport.compileCheckAttempted)
        XCTAssertTrue(exportReport.compileCheckPassed, "Candidate compile check failed: \(exportReport.compileCheckDiagnostics ?? "")")
    }

    func testToolingInventoryHonestMissingDependenciesAndCorruptClassFailClosed() throws {
        let inventory = JVMAndroidToolingAdapter.probeInventory(allowExternalTools: false)
        XCTAssertTrue(inventory.contains(where: { $0.toolName == "jadx" && $0.license == "Apache-2.0" }))
        XCTAssertTrue(inventory.contains(where: { $0.toolName == "apktool" && $0.license == "Apache-2.0" }))
        // When allowExternalTools == false, installed tools must be marked available_unauthorized (never auto-authorized)
        for item in inventory where item.installedPath != nil {
            XCTAssertEqual(item.status, "available_unauthorized")
        }

        // Corrupt .class must fail closed
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("unbin-java-corrupt-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let badClass = tmpDir.appendingPathComponent("Broken.class")
        try Data([0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D, 0x00, 0x05]).write(to: badClass)
        XCTAssertThrowsError(try JavaJARAnalyzer.inspectClassFile(at: badClass))

        // Capability matrix must honestly list java_jar and android_apk
        let matrix = BackendPluginRegistry.capabilityMatrix()
        let jarEntry = try XCTUnwrap(matrix.first(where: { $0.format == .javaJAR }))
        XCTAssertEqual(jarEntry.capabilities.staticAnalysis, .verified)
        XCTAssertEqual(jarEntry.capabilities.behavioralVerification, .unsupported)
    }
}
