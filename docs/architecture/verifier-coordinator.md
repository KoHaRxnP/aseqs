# Verifier Coordinator

**Status:** Sequential plan execution implemented; durable plan-run history is not yet implemented.

## Purpose

The coordinator executes a declared set of verifier invocations against one captured revision. It preserves the plan's order and gives every invocation an explicit result state. It does not decide whether a revision may be merged or released; that remains a separate authorization decision.

## Deterministic plan contract

A plan contains:

- a UUIDv7 `vpl_` identifier;
- an ordered, non-empty list of invocations with unique UUIDv7 `vin_` identifiers;
- a verifier specification for each invocation;
- one `act_` activity and one or more unique `req_`, `cst_`, or `asm_` obligation identifiers;
- an explicit `stop_on_non_pass` policy.

The canonical plan digest is computed before execution. Invocation order is semantically significant and is preserved in the report. Every completed invocation is executed through the revision workflow, which reconstructs its source from the immutable CAS materialization and persists its execution and Evidence atomically.

## Resource ceilings

Before starting any process, validation enforces these hard per-plan ceilings:

| Resource | Maximum |
| --- | ---: |
| Invocation count | 64 |
| Sum of declared verifier timeouts | 30 minutes |
| Sum of retained stdout and stderr limits | 64 MiB |

The timeout ceiling is the sum of declared per-process timeout allowances; it is not a strict wall-clock deadline for the entire plan. Process startup, source reconstruction, storage, and cleanup add overhead. The output ceiling bounds retained output that can be written to CAS, not the total bytes emitted by child processes: each stream is drained while only its declared prefix is retained.

These limits are deliberately conservative defaults, not user-configurable policy yet. A future policy layer may allow tighter project-specific budgets, but must never silently weaken a configured ceiling.

## Execution and failure semantics

The v1 coordinator runs sequentially in declaration order.

- `completed`: the verifier workflow ran and its execution/Evidence were persisted. The execution outcome may be passed, failed, timed out, or spawn error.
- `workflow_error`: the workflow could not produce a persisted verifier result.
- `not_run`: the invocation was skipped because fail-fast stopped the plan.

With `stop_on_non_pass: true`, the first non-passing execution or workflow error marks all remaining invocations `not_run`. With it disabled, later invocations are attempted. Earlier successful persistence is never rolled back because a later invocation fails. `all_passed` is true only if every invocation completed with a passed execution.

The report includes the plan identifier, canonical plan digest, target project and revision, and one ordered state for every declared invocation.

## Trust boundaries and limitations

A plan is not a sandbox. Verifier processes retain the host user's filesystem and network permissions; the reconstructed source tree is writable. Do not run untrusted verifier executables. The coordinator is not a transaction across all invocations, and a crash can leave a prefix of invocation Evidence persisted without a durable plan-run record.

The current report is returned to the caller but a separate append-only plan ledger, durable start/finalization events, and plan/invocation-to-execution binding are not yet implemented. Parallel execution is intentionally deferred until cancellation, global wall-clock deadlines, aggregate process-tree management, and deterministic scheduling semantics are specified.
