# Dynamic Slicing

Compute a backward slice from a concrete observed event using explicit data-dependency and control-dependency edges.

## Preconditions
- Events and dependency edges come from an actual recorded execution.
- Each edge references existing trace events and a dependency kind.

## Execution

Traverse the supplied dependence graph backward; do not synthesize dependencies from a call graph.

## Cost and timeout

Low to medium; proportional to supplied events and edges. Timeout: 120 seconds.

## Errors and validation

Reject dangling edges and missing criteria; return provenance gaps when trace collection is incomplete.

Every result event must be reachable from the criterion through supplied data or control edges.

## Minimum test

Verify the slice on a small authored trace containing both data and control dependencies.
