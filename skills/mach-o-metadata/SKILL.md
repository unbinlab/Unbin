# Mach-O Metadata

Read architecture slices, load commands, platform, dependencies, symbols, UUID, encryption indicators, Objective-C metadata, and file hash from a Mach-O input.

## Preconditions
- Input is a readable Mach-O file.
- No target execution is required.

## Execution

Use bounded native metadata tools and parse their output; no shell interpolation.

## Cost and timeout

Low to medium; depends on binary size and host tool response. Timeout: 150 seconds.

## Errors and validation

Return explicit parser warnings and preserve partial metadata when a subcommand fails.

Architecture and SHA-256 must match the selected file; unavailable fields remain absent or warned.

## Minimum test

Inspect the compiled ARM64 test fixture and assert format, architecture and stable digest.
