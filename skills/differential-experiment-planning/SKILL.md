# Differential Experiment Planning

Deterministically propose follow-up differential experiments from verified execution traces without executing the target program.

## Preconditions

- Input contains valid baseline and variant execution traces for the same binary SHA-256.
- A validated `DifferentialResult` matching baseline and variant run IDs is present.

## Execution

Evaluates trace inputs and observed divergence:
- Proposes numeric midpoints when single integer arguments differ.
- Proposes argument isolation when multiple arguments differ.
- Proposes stability repeat counts when sample counts are below the confidence threshold.

Emits a `DifferentialExperimentPlan` containing up to 16 bounded, hash-bound experiment proposals.

## Cost and timeout

Purely computational trace comparison. Timeout: 15 seconds.

## Errors and validation

Mismatched trace arrays fail closed. Proposals never grant execution authorization or claim unexecuted targets as evidence.

## Minimum test

Provide baseline [0] and variant [8] traces; verify that input 4 is proposed with midpoint rationale and linked source evidence.
