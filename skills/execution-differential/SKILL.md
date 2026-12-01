# Execution Differential

Compare caller-supplied repeated traces across baseline and variant experiments, identify stable additions and noise-sensitive events, and propose a small set of evidence-driven follow-up inputs.

## Preconditions
- Traces were collected by a separately authorized experiment.
- Each trace carries an experiment identity and comparable event stream.

## Execution

Compare supplied observations and deterministically construct up to 16 proposals. It may isolate one changed argv position, test an integer midpoint between two observed inputs without assuming monotonic behavior, or request bounded extra repeats when structural events remain unstable. Each proposal stores exact argv arrays, source run/evidence IDs, a stable experiment ID, its uncertainty question, and a fresh-runtime-authorization requirement.

This skill never executes a proposal or any target. Execution must be initiated separately through the runtime coordinator with per-run authorization.

## Cost and timeout

Low for comparison; potentially high for trace collection. Timeout: 60 seconds.

## Errors and validation

Reject incomparable or insufficient repetitions; classify instability as noise instead of stable behavior.

A difference is stable only when observed consistently across the supplied repeated runs. A proposal is a research plan, not an observed result; its inputs and rationale must replay exactly from the source traces.

## Minimum test

Compare controlled fixture traces with deliberate input-dependent and nondeterministic events; verify deterministic one-factor and numeric-midpoint proposals and archive them without launching the target.
