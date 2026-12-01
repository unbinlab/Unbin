---
name: active-automata-learning
description: Bounded active learning for resettable, deterministic Mealy-style software oracles.
---

# Active Automata Learning

Use only when a concrete resettable membership oracle and a finite input alphabet are available. The oracle receives a complete input sequence from its initial state and returns one observable output per input. Do not infer a UI or game state from labels alone; the adapter must define and capture its observable output.

The typed implementation is `SkillExecutor.executeActiveAutomataLearning`. It uses the local observation-table learner, enforces the caller's per-run execution authorization, applies configured query/state/counterexample budgets, and records each actual membership query and output.

The result is a bounded Mealy model. `boundedEquivalentThroughDepth` describes only the configured finite search depth. It is not a proof of equivalence over arbitrarily long sequences or an assertion about unobserved target behavior.

The deadline is checked before and after each synchronous oracle call; it cannot interrupt a call that hangs. An external oracle adapter must enforce its own per-call timeout and process cleanup. Recorded input and output text is limited to 16 MiB per run, with each output symbol limited to 4 KiB.

## Required inputs

- Unique, non-empty input alphabet (maximum 64 symbols).
- Resettable membership oracle with deterministic, same-length outputs.
- Explicit runtime authorization for this individual run.
- Finite query, state, counterexample, and equivalence-depth limits.

## Failure behavior

Authorization denial, invalid alphabet/output, unavailable oracle, or a budget limit must end the run without a model success claim. Preserve captured observations only when the caller explicitly persists them as observed evidence.

## Minimum validation

Use an owned two-state fixture, replay every learned transition, confirm the bounded depth in the result, and check that a denied call never invokes the oracle.
