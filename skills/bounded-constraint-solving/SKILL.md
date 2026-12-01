# Bounded Constraint Solving

Extract a deliberately supported C-like branch predicate from an actual, same-binary-hash Ghidra function record. Prefer the local Z3 CLI through SMT-LIB `QF_BV`; retain solver version, query SHA-256, bit width, signedness, explicit domains, branch direction, and the source condition. When Z3 is unavailable, the existing bounded UInt64 enumerator remains available for small domains.

## Preconditions
- The selected Ghidra function has decompiled pseudocode containing the requested zero-based `if` condition.
- The parser currently supports identifiers, decimal/hex constants (including negative decimal literals), `%` by a constant, comparisons, `!`, `&&`, `||`, and grouping parentheses.
- Every referenced input has an explicit signed or unsigned bounded domain. Widths 1–64 are supported by Z3.
- Calls, pointer or memory expressions, variable divisors, and unsupported syntax fail closed. This is predicate solving; it does not extract arbitrary machine-level path constraints.
- Z3 is an optional local dependency. No binary or query is sent to a remote service.

## Execution

Parse the selected Ghidra condition and invert it for a selected false branch. If Z3 is available, assert the explicit ranges and predicate as a bitvector query, enforce a process timeout and a 1 MiB query limit, then parse and independently evaluate the returned model. If Z3 is unavailable, use deterministic finite UInt64 enumeration with the configured assignment cap. Zero modulo, undeclared variables, invalid widths or domains, oversized requests, cancellation, timeouts, and malformed models are rejected.

An `unsat` result means only that this predicate has no solution in the supplied bit width and input domains. It is not a proof about arbitrary program behavior. Neither solving nor Ghidra decompilation alone establishes that a native program takes the branch.

## Cost and timeout

Z3 is bounded by the configured process timeout; the fallback is bounded by its assignment cap. Keep domains narrow and tied to evidence. Do not invent precise total completion estimates.

## Errors and validation

Every returned model is checked against the declared domains and predicate. Z3 solutions record method, version, query hash, bit width, and signedness. Runtime verification remains a separate step: run the candidate and a control against an authorized reference fixture, and record exactly what was tested. Never promote an inferred candidate to Verified before that comparison succeeds.

## Minimum test

Ghidra-decompile the owned ARM64 fixture and compare a 32-bit `0xFFFFFFFF` branch as signed `-1` (`< 0` is satisfiable) and unsigned `4294967295` (`< 0` is unsatisfiable). Run both native behavior checks, persist signed and unsigned coordinator requests, reload the coordinator from SQLite, export both SAT and UNSAT artifacts, recompute them during ZIP packaging, and reject a modified query digest. Standalone tests cover zero, signed/unsigned min/max values at widths 8/16/32/64, zero-modulo rejection, request limits, and solver provenance including UNSAT.
