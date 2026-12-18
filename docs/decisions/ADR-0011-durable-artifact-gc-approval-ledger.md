# ADR-0011: Durable Artifact GC Approval Ledger

- Status: Accepted
- Date: 2026-12-18
- Related: ADR-0010

## Context

The artifact retirement journal records candidate, authorization, completion, and failure transitions. The caller-approved GC executor accepts a list of digests, but the approval itself previously lived outside ASEQS. Consequently, ASEQS could not preserve who approved an operation, why it was approved, or which exact dry-run inventory had been reviewed.

A durable approval record must not become a reusable blanket permission. It should be bound to the exact plan and candidate snapshot, support an explicit expiry, and be revocable without rewriting history.

## Decision

Add migration 5 with an append-only `artifact_gc_approval_events` table.

An approval event records:

- `apr_` approval identifier and `aev_` event identifier;
- artifact digest;
- action (`approved` or `revoked`);
- canonical digest of the complete GC plan;
- canonical digest of the individual candidate;
- explicit cutoff and recorded timestamps;
- caller-supplied actor label and rationale;
- optional approval expiry.

A revocation is a new event with the same approval identifier and immutable snapshot fields. The original approval is never updated or deleted. An approval can be revoked at most once.

`approve_artifact_gc_candidate` recomputes the plan and requires its canonical digest to match the supplied plan before recording approval. It also verifies that the requested digest remains a candidate.

`revoke_artifact_gc_approval` appends a revocation event. `load_artifact_gc_approval_events` validates the complete ordered history, including identifiers, action ordering, immutable fields, timestamps, and expiry semantics.

The approval ledger is a persistence and audit primitive only. The current physical GC execution API does not yet consume these approval records. A subsequent implementation must integrate the ledger into GC execution, reject unknown/revoked/expired/stale approvals, and recheck the active approval at the unlink boundary before claiming ledger-backed authorization.

## Consequences

### Positive

- Approval rationale and actor labels are preserved in append-only history.
- Revocation does not erase the original approval.
- Approval is tied to a canonical plan and candidate snapshot.
- Expiry is explicit and does not depend on hidden wall-clock reads.
- Tests can verify immutable records and revocation history.

### Limitations

- Actor labels are supplied by the caller and are not authenticated.
- The ledger is not a digital signature or non-repudiation system.
- The ledger is not yet wired into physical GC execution.
- Role-based authorization, external identity integration, and operator-facing approval UI remain future work.
- The full plan digest intentionally makes approval conservative: unrelated inventory changes can invalidate an approval and require a fresh review.
- SQLite triggers protect against ordinary application writes, not privileged direct modification of the database file.

## Validation

Tests cover approval creation, plan snapshot binding, invalid expiry, append-only update/delete rejection, revocation, duplicate revocation rejection, and approval-history loading.
