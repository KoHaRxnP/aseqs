# Verifier Coordinator

**Status:** Sequential plan execution, aggregate resource ceilings, append-only plan-run history, and atomic persistence of completed invocation records are implemented.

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

The report includes a unique `vpr_` run identifier, plan identifier, canonical plan digest, target project and revision, and one ordered state for every declared invocation. The `verifier history` CLI validates the ledger before printing it and wraps the stored run with a derived diagnostic summary: `finalized`, `recovered_incomplete`, or `incomplete`; terminal-event counts by type, completed execution-outcome counts (`passed`, `failed`, `timed_out`, `spawn_error`); and any durably started invocation that has no terminal event. This summary never infers that an unstarted invocation is safe to replay. Recovery's `next_invocation_started` remains `null` for legacy runs where the distinction is unavailable.

## Durable run ledger

Migrations 12–14 add append-only plan-run, event, and interruption-recovery records with digest/binding safeguards:

- `verifier_plan_runs` stores a canonical, redacted audit summary, the digest of the complete original plan, plan identity, target project/revision, and immutable materialization digest. A separate digest verifies the stored summary.
- `verifier_plan_run_events` stores the run-level `started` event, one terminal result event per invocation, and a `finalized` event containing the final report and its digest.
- `verifier_plan_invocation_starts` is a separate append-only ledger that records each invocation before workflow setup or process launch. Its durable record distinguishes an invocation that was never entered from one whose result was not committed before interruption. A start without a terminal event means the outcome is unknown; it must never be replayed automatically. Recovery reports expose `next_invocation_started`: `true` means the invocation has a durable start but no terminal result, `false` means it was not started, and `null` means the run predates start tracking and the distinction cannot be reconstructed. Migration 16 marks newly created runs as start-tracked; legacy runs remain readable without inventing historical start state.

Each invocation event is committed immediately after its result is known. A completed event references the already-persisted verifier execution and Evidence; the database validates that both belong to the same project, revision, and materialization as the run. Workflow errors and `not_run` outcomes are ledger-only events. Event payloads are canonical JSON with SHA-256 digests. Loading a run revalidates the full event sequence: exactly one first-position `started` event, contiguous invocation ordinals matching the declared invocation IDs, valid event-type/binding combinations, and at most one final `finalized` event after every invocation has a terminal result. Completed payload execution and Evidence identities must agree with their relational bindings; execution outcomes must use the declared outcome vocabulary, and workflow-error/not-run payloads must carry their matching state discriminator and non-empty message/reason. Recovery loading additionally checks that the canonical payload fields agree with the immutable recovery columns and current event ledger. The stored plan summary omits argument values, environment values, supersession reason text, full executable paths, verifier scope text, and limitations because these caller-controlled fields may contain credentials or other sensitive data. It retains verifier IDs/versions, executable basename, argument count, environment variable names, resource limits, activity/obligation IDs, and supersession identity. The full original plan digest still commits to all omitted fields, but the redacted summary cannot reconstruct or replay the original plan. The ledger rejects duplicate ordinals, out-of-order invocation events, events for a different declared invocation, and finalization before every invocation has a result. For start-tracked plans with `stop_on_non_pass`, the first non-passing completed execution or workflow error is the fail-fast boundary: every later invocation must be explicitly `not_run`. A later completed or workflow-error event, or a `not_run` before that boundary, makes the history invalid.

A run is finalized only when every invocation has an event, including explicit `not_run` entries. A run without a finalization event is an interrupted/incomplete run; its existing events remain available for inspection. The ledger does not automatically resume or replay an interrupted run. An operator can explicitly record an interruption checkpoint through `recover_interrupted_verifier_plan_run`. This operation is idempotent and appends a separate immutable recovery record containing the next ordinal, next declared invocation ID (if any), number of completed invocations, and a caller-supplied reason. Loading the run verifies the recovery payload digest and cross-checks the checkpoint against the invocation ledger. Recovery does not mark the run finalized, does not convert missing invocations into `not_run`, and does not claim that the next invocation was never started: a process may have terminated while an invocation was running, before any result could be committed. It also does not resume execution. The stored plan is intentionally redacted, so replay-critical arguments, environment values, and executable paths are unavailable. A future resumable-plan format must introduce a protected, access-controlled replay input store and explicit at-least-once/idempotency semantics before automatic continuation is safe.

Completed invocations now commit verifier execution, Evidence, output artifact links, and the matching `completed` plan event in one SQLite transaction. The transaction validates the run's project/revision/materialization binding, declared invocation ID and ordinal, and non-finalized state before inserting the event. A failure in any of these operations rolls back all database records together. When loading history, each completed event is also cross-checked against the immutable verifier execution and Evidence records: the full execution payload, execution ID, Evidence ID, execution digest, and run target binding must agree. Recomputing an event digest after changing its payload does not make a mismatched event valid. Workflow errors and `not_run` outcomes remain ledger-only events because they have no persisted verifier execution or Evidence. Finalization remains a separate transaction after all invocation events have been recorded.

## Trust boundaries and limitations

A plan is not a sandbox. Verifier processes retain the host user's filesystem and network permissions; the reconstructed source tree is writable. Do not run untrusted verifier executables. The ledger records orchestration history but does not make the whole plan an atomic transaction. Parallel execution is intentionally deferred until cancellation, global wall-clock deadlines, aggregate process-tree management, and deterministic scheduling semantics are specified.
