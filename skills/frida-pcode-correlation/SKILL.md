# Frida ↔ Ghidra P-code Correlation

Compare one already-recorded native Frida trace with one concrete Ghidra P-code emulator path.

## Preconditions

- The caller verifies that the Frida and P-code observations belong to the same project, binary SHA-256, ARM64 image, and experiment.
- Frida recorded exactly one selected function entry, raw `x0` input, raw `x0` return, and one or more image-relative basic-block entries.
- The P-code path contains the same function entry, concrete input and raw return, plus its executed image-relative instruction offsets.
- This Skill only processes saved evidence. It does not run the target.

## Execution

1. Compare raw `x0` input bit patterns.
2. Compare normalized image-relative function entries.
3. Compare raw `x0` return bit patterns.
4. Require every observed Frida block-entry offset to occur in the matching P-code instruction path.
5. Return a narrow verification scope for that function and input.

The Skill does not infer native register or memory dependencies from block overlap. The dependency edges in a P-code slice remain emulator-derived.

## Cost, errors, and validation

Execution is local and linear in the bounded path size, with a 30 second timeout. Any identity mismatch, missing register observation, malformed offset, unmatched block, or return mismatch rejects the correlation without Verified evidence.

## Minimum test

The owned ARM64 fixture checks inputs 0 and 7 against Ghidra P-code and includes negative cases for changed input, return, entry, and path.
