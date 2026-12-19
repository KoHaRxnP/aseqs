# Verifier Invocation Binding

**Status:** Implemented in deterministic verifier contract v2.

## Purpose

A verifier result is meaningful only when its invocation scope is preserved with
the execution record. An activity identifier and obligation list supplied only
when creating Evidence would allow the same process result to be relabeled after
execution.

Contract v2 therefore includes `activity_id` and `obligation_ids` directly
in the canonical `VerifierExecution` payload. They are covered by the execution
payload digest persisted with the verifier execution.

## Workflow invariant

`execute_verifier_for_revision` receives the activity and obligation scope,
executes against the registered immutable CAS materialization, then binds that
scope to the returned execution before persistence. The Evidence record is
constructed from the execution's bound fields, not independently from the
original caller arguments.

This establishes the normal workflow invariant:

- Evidence activity ID equals execution activity ID.
- Evidence obligation IDs equal execution obligation IDs, preserving order.
- The persisted verifier execution payload digest covers both values.
- A timeout or spawn error remains inconclusive and cannot be represented as a
  successful verification.

## Contract evolution

The deterministic verifier contract version is now 2. The new fields have deserialization defaults and are omitted during
serialization when empty. This preserves the canonical JSON representation and
digest of pre-v2 payloads that did not contain these fields. Old payloads remain
contract v1 and do not acquire an invocation binding retroactively; they remain
readable, but contract v1 executions cannot be appended as new verifier Evidence.
New workflow executions populate the activity field and the declared obligation
scope under contract v2.

## Remaining boundary

The execution record is append-only and its payload digest is checked when
loaded. The current workflow constructs Evidence from that record. Direct
low-level storage callers must still be treated as trusted application code;
future storage hardening should enforce the activity/obligation equality at the
persistence boundary as well, rather than relying solely on workflow
construction.

This binding is provenance, not authorization. It does not sandbox the verifier
or prove that the verifier meaningfully tested every declared obligation.
