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

An expiry timestamp is an exclusive upper bound: an approval is expired when `now_unix_seconds >= expires_at_unix_seconds`. The same boundary is enforced by read-only preflight and again inside the execution transaction immediately before durable deletion authorization.

`approve_artifact_gc_candidate` recomputes the plan and requires its canonical digest to match the supplied plan before recording approval. It also verifies that the requested digest remains a candidate.

`revoke_artifact_gc_approval` appends a revocation event. `load_artifact_gc_approval_events` validates the complete ordered history, including identifiers, action ordering, immutable fields, timestamps, and expiry semantics.

`SqliteStore::execute_artifact_gc_approval` consumes one approval ID under one CAS exclusive lifecycle lock. Its first SQLite IMMEDIATE transaction rejects unknown, revoked, expired, stale-plan, and stale-candidate approvals; recomputes the plan; verifies zero evidence references and the retirement journal transition; and records candidate/deletion intent. It commits `deletion_authorized` before unlink. The durable authorization event is the execution linearization point: a revocation committed before that event prevents execution, while a revocation committed afterward does not cancel an already-authorized in-flight retirement. A second SQLite IMMEDIATE transaction records completion or failure. If the process exits or the completion transaction fails after unlink, the already-committed authorization remains available to startup recovery.

## Consequences

### Positive

- Approval rationale and actor labels are preserved in append-only history.
- Revocation does not erase the original approval.
- Approval is tied to a canonical plan and candidate snapshot.
- Expiry is explicit and does not depend on hidden wall-clock reads.
- Tests can verify immutable records and revocation history.

### Limitations

- Actor labels are supplied by the caller and are not authenticated; the ledger is not a digital signature or non-repudiation system.
- Role-based authorization, external identity integration, and operator-facing approval UI remain future work.
- The full plan digest intentionally makes approval conservative: unrelated inventory changes can invalidate an approval and require a fresh review.
- SQLite triggers protect against ordinary application writes, not privileged direct modification of the database file.

## Validation

Tests cover approval creation, plan snapshot binding, invalid expiry, append-only update/delete rejection, revocation, duplicate revocation rejection, approval-history loading, successful ledger-backed deletion, and rejection of revoked and expired approvals. Execution-boundary tests verify that an approval is rejected at the exact expiry timestamp and after revocation, and that neither case modifies the CAS object or retirement journal. The unlink protocol is deliberately ordered so the durable authorization commit precedes the filesystem mutation. Tests now inject a completion-transaction failure and run a child process that aborts after unlink; both verify that the durable authorization survives and startup recovery appends completion. A separate authorization-transaction failure test verifies that an uncommitted deletion intent leaves the CAS object untouched and creates no retirement events. A private removal-injection seam exercises the unlink-error outcome path: when an unlink is rejected and the namespace entry remains, the executor appends `deletion_failed`; namespace presence is checked independently of file validity.
