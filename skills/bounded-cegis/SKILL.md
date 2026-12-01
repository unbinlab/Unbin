# Bounded CEGIS

Synthesize a small pure integer expression against a reference executable and search the declared finite input domain for counterexamples.

## Preconditions
- The target is a deterministic pure integer reference function.
- The inspected project file is a macOS ARM64 Mach-O and the caller confirms the command-line adapter invokes the selected recovered function.
- Execution of the reference binary is explicitly authorized for this invocation.
- The candidate grammar has at most 7 nodes and the signed input domain contains at most 256 values.

## Execution

Enumerate bounded expressions and call the project-local reference executable with argument arrays; no shell command string. Execution requires per-invocation authorization. The coordinator persists the observed oracle outputs and provenance.

## Cost and timeout

Bounded by grammar nodes, candidates per size, iteration/domain caps, and a monotonic 600-second global execution deadline. Each reference process is limited to 10 seconds or the remaining global budget, whichever is shorter. The UI can cancel between synthesis steps or interrupt the active reference process.

## Errors and validation

Require authorization before execution; stop on the global budget or per-call timeout; surface nonzero exits; state finite-domain scope and unresolved cases. Candidate generation checks the deadline while enumerating expressions.

Candidate comparisons use actual reference outputs. The result is marked Verified only over the declared finite domain; global equivalence and the CLI-to-function mapping remain unresolved. ZIP export validates the persisted finite-domain observations and does not re-run the executable.

## Minimum test

Require consent before running a project-local compiled macOS fixture, recover a small pure function, verify every point in its declared domain, persist oracle outputs and provenance, and export a ZIP without re-running the executable.
