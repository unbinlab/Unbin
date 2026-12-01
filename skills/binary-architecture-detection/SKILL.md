# Binary Architecture Detection

Produce a hash-bound static analysis route and a cautious execution compatibility note from the read-only facts already produced by IPA/Mach-O Intake.

## Preconditions

- Input `FileFacts` comes from a supported IPA or Mach-O intake.
- The intake facts include a nonempty binary SHA-256 and at least one architecture.

## Execution

Sort and de-duplicate architecture names, choose ARM64 when present as the Apple Silicon review preference, classify universal binaries, and select a Ghidra static route when its architecture is known. iOS ARM64 does not mean that an IPA can run as a macOS process. Architecture compatibility never grants execution permission.

## Cost and timeout

Bounded classification over the intake architecture list. Timeout: 10 seconds.

## Errors and validation

Unsupported or incomplete facts fail closed. The result retains the intake binary hash and distinguishes platform from CPU architecture.

## Minimum test

Exercise actual macOS ARM64 Mach-O and IPA facts; verify separate platform routes and the non-authorizing iOS execution statement.
