# Ghidra Function Recovery

Run Ghidra headless analysis on one supported binary and export function records, references, pseudocode, and call relationships.

## Preconditions
- Ghidra 12.2 and a compatible Java runtime are installed.
- Input is a supported Mach-O binary.

## Execution

Invoke the Ghidra headless launcher with separate process arguments; do not execute the imported program.

## Cost and timeout

High; runtime scales with binary size and function count. Timeout: 3600 seconds.

## Errors and validation

Preserve stdout/stderr, report tool absence or timeout, and keep partial outputs clearly marked.

The result must include Ghidra provenance, actual exported function count, and output files that parse successfully.

## Minimum test

Analyze the ARM64 test fixture using installed Ghidra and validate the exported JSON.
