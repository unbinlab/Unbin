# ZIP Packaging

Build a portable, offline research package from a persisted project. The Skill uses the actual intake facts, evidence, Ghidra output if present, and pseudocode files. It never copies the imported IPA or main executable.

## Preconditions

- The project has `FileFacts` and belongs to an isolated workspace.
- The project directory is the parent of its imported file, and the output ZIP stays in that directory.

## Execution

Call `SkillExecutor.execute(.zipPackaging(request))`, or use the app's Export action, which calls the same Skill. The Skill writes an offline `START_HERE.html`, project metadata, binary metadata, evidence and provenance JSON, persisted orchestration actions (or an explicit `NOT_RUN` state), summary/architecture/limitations/coverage reports, optional Ghidra function JSON and source-like pseudocode, and a manifest of file hashes.

It stages the package, invokes macOS `ditto`, inspects required and forbidden entries, runs `unzip -t`, and only then replaces the destination archive. The returned result includes the ZIP hash, bytes, entry count, and staged-file hashes.

## Cost and timeout

Low to medium; proportional to actual report/pseudocode size. Timeout: 300 seconds.

## Errors and validation

Missing intake, workspace mismatch, malformed Ghidra output, missing required results, forbidden target content, or an invalid ZIP returns an error. The prior destination remains until the new archive is validated. Pseudocode is labeled reconstructed output; unrun analyses have explicit statuses, not empty fake logs.

## Minimum test

The fixture-enabled Ropes workflow exports through the UI coordinator and checks the ZIP contents, pseudocode, HTML, provenance, hashes, and absence of the IPA and extracted executable.
