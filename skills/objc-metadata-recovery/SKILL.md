# Objective-C Metadata Recovery

Recover Objective-C class names, selectors, method symbols, preferred addresses, and image-relative offsets when present in a Mach-O or IPA.

## Preconditions
- Input is a readable Mach-O/IPA or `FileFacts` from its successful intake Skill.
- Only metadata visible to host parsers can be recovered.

## Execution

Reuse the intake parser when given a binary path. When intake facts are supplied, project the Objective-C metadata from those facts without running `otool` or `nm` again. Expose only extracted runtime metadata; do not claim source-level type recovery.

## Cost and timeout

Low to medium; bounded by binary metadata size. Timeout: 150 seconds.

## Errors and validation

If symbols are stripped or metadata is absent, return empty collections with warnings rather than invented classes.

Every class, selector, and method must originate from parser output; offsets are explicitly image-relative when available.

## Minimum test

Run metadata recovery on a test Mach-O and assert metadata fields are internally consistent.
