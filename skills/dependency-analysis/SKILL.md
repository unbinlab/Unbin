# Dependency Analysis

Categorize and inspect Mach-O dynamic library dependencies without executing code.

## Preconditions

- Input is `FileFacts` from `mach-o-metadata` or `ipa-intake`.
- Contains binary SHA-256 and non-empty dependencies list.

## Execution

Categorizes dependencies into:
- System Frameworks (`/System/Library/Frameworks/...`)
- Private Frameworks (`/System/Library/PrivateFrameworks/...`)
- System Dynamic Libraries (`/usr/lib/...`)
- Embedded Frameworks (`@rpath/`, `@executable_path/`, `@loader_path/`)
- Other / Third-Party Dependencies

Emits a typed `DependencyAssessment` containing category breakdowns, private framework identifiers, and a canonical SHA-256 digest bound to the binary.

## Cost and timeout

Linear in the number of dependency entries (typically 10-100). Timeout: 10 seconds.

## Errors and validation

Non-Mach-O inputs fail closed. The sum of all categorized libraries must equal the total count, and the inventory digest must be deterministic.

## Minimum test

Route an authored `FileFacts` fixture with mixed dependencies through `SkillRegistry` and `SkillExecutor`; assert exact counts and private framework detection.
