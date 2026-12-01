# Function Prioritization

Build a review queue from actual Ghidra function output. The scorer uses only supplied function names, signatures, pseudocode, call references, body sizes, thunk flags, and optional user research terms. It does not execute the target or ask an AI model to guess what matters.

## Preconditions

- Functions came from one Ghidra analysis of the same binary image.
- Call-reference addresses use that result's entry-address convention.

## Execution

Call `SkillExecutor.execute(.functionPrioritization(functions:targetTerms:limit:))`. Results include each original function, a deterministic score, inbound caller count, and the specific scoring reasons. Higher scores are review suggestions only; they do not mean a function's behavior has been verified.

## Cost and timeout

Low cost, linear in function/call-reference input plus keyword scans. Timeout: 15 seconds.

## Errors and validation

Empty input returns no results. Missing pseudocode or call references simply omit those signals. No synthetic callers, labels, or semantics are produced. Ties sort by image-relative offset.

## Minimum test

Tests use concrete `GhidraFunction` values and verify callback, call fan-in, keyword, thunk, and deterministic ordering behavior.
