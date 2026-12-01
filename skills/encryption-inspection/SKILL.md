# Encryption Inspection

Inspect Mach-O encryption status and FairPlay DRM protection flags without attempting decryption or executing target code.

## Preconditions

- Input is `FileFacts` from `mach-o-metadata` or `ipa-intake`.
- Target binary SHA-256 and platform details must be present.

## Execution

Evaluates `facts.encrypted` (derived from `LC_ENCRYPTION_INFO` and `LC_ENCRYPTION_INFO_64`). Formulates an `EncryptionAssessment` stating whether code segments are protected by DRM, the associated `cryptid`, and explicit impact warnings for downstream Ghidra decompilation and dynamic instrumentation.

## Cost and timeout

Instantaneous evaluation of static metadata. Timeout: 10 seconds.

## Errors and validation

Non-Mach-O formats fail closed. The assessment digest is bound to the binary SHA-256 and encrypted boolean.

## Minimum test

Pass an encrypted fixture (`encrypted: true`) and an unencrypted fixture (`encrypted: false`); assert correct `cryptID` (1 vs 0) and impact assessment message.
