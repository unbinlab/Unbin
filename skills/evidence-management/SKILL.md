# Evidence Management

Store and search research findings with their evidence class and provenance. This Skill is append-only: it does not rewrite earlier records and does not promote an AI inference into a verified result.

## Preconditions

- Records have stable IDs and explicit evidence kinds.
- A `Verified` addition includes a verification scope and references Observed or Derived records from the same binary when hashes are present.

## Execution

Call `SkillExecutor.execute(.evidenceManagement(request))`. Supply the project's existing records, new records, and optional query/kind filters. The Skill validates links, appends records, and returns records matching the requested filter.

Provenance can include project ID, binary SHA-256, image UUID, architecture, tool/version, experiment ID, image-relative offset, related evidence IDs, and verification scope. Missing provenance on an older stored record remains valid and is not fabricated.

## Cost and timeout

Low cost, linear in record count plus links. Timeout: 10 seconds.

## Errors and validation

Duplicate IDs, dangling evidence links, cross-binary links, and Verified records without a scope and Observed/Derived support are rejected. These structural checks do not independently prove the referenced experiment; the cited evidence remains available for human review.

## Minimum test

The test suite covers mixed-kind append/search, inference preservation, invalid Verified records, and backward-compatible decoding without provenance.
