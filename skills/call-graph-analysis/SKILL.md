# Call Graph Analysis

Build a static directed graph from the CALL references exported by Ghidra. Each node is a discovered function identified by its image-relative offset. Each edge retains the caller, target address, and whether the target resolved to a function in this analysis.

## Scope

The Ghidra adapter records instruction references only when Ghidra marks the reference type as a call. The graph covers internal calls that resolve to discovered functions. External and indirect calls are outside this result. If function discovery was truncated, a call to a function omitted from the result is retained as an unresolved edge. This is static reference evidence, not a dynamic slice, runtime trace, or proof that the call executes.

## Execution

Call `SkillExecutor.execute(.callGraphAnalysis(ghidraResult))`. The result preserves the analyzed binary SHA-256, Ghidra program and language, function-discovery truncation state, and a machine-readable reference-scope description. ZIP packaging runs this skill over the saved Ghidra output and writes `static-analysis/callgraph.json`.

## Validation

Nodes must come from input Ghidra functions. Edges must come from their exported `calledAddresses`; a resolved edge targets an input node, while a target outside the discovered set remains unresolved. No semantic labels or behavioral claims are added.

## Minimum test

Provide two discovered functions where one calls the other and a third target omitted from a truncated function list. Confirm the resolved and unresolved edges, stable order, and original binary hash.
