# Resource Discovery

Classify the bounded resource paths already emitted by IPA Intake. The skill does not repeat archive traversal, read member contents, or execute the application.

## Preconditions

- Input is `FileFacts` from `ipa-intake` for an iOS application archive.
- The inventory is associated with the same archive SHA-256.

## Execution

Validate each path as a safe relative archive member, classify it by directory and extension, keep up to five examples for each category, and hash the sorted source listing. Unsafe paths are counted and omitted without echoing their contents.

## Cost and timeout

Linear over the intake-capped 500 resource paths. Timeout: 10 seconds.

## Errors and validation

Non-IPA input fails closed. The category totals must equal the safe indexed count, and the source inventory digest must be deterministic.

## Minimum test

Route an authored IPA `FileFacts` fixture through `SkillRegistry` and `SkillExecutor`; check category counts, safe examples, unsafe path exclusion, and digest stability.
