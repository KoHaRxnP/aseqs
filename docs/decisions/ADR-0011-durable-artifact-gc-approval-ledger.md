# ADR-0011: Durable Artifact GC Approval Ledger

- Status: Accepted
- Date: 2026-12-18
- Related: ADR-0010

## Context

The artifact retirement journal records candidate, authorization, completion, and failure transitions. The caller-approved GC executor previously accepted a list of digests, but the approval itself lived outside ASEQS. Consequently, the database could prove that deletion was authorized by the API call sequence, but could not preserve who approved the operation, why it was approved, or which exact dry-run inventory had been reviewed.

A durable approval record must not become a reusable blanket permission. It must be bound to the exact plan and candidate snapshot, expire when requested, be revocable without rewriting history, and be checked again at the destructive boundary.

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

`execute_ledger_approved_artifact_gc` accepts approval identifiers, not raw digests. It rejects unknown, revoked, expired, and stale approvals. It checks the plan and candidate digests again before retirement. At the physical unlink boundary, the collector holds the exclusive artifact lifecycle lock and an IMMEDIATE SQLite transaction, then rechecks the latest approval event, expiry, digest binding, object content digest, size, and reference count. A concurrent revocation writer cannot commit between this final check and the unlink/retirement completion transaction.

The older digest-list executor remains available as a lower-level primitive for callers that manage authorization externally. Applications that require durable approval provenance must use the ledger-backed API.

## Consequences

### Positive

- Approval rationale and actor labels are preserved in append-only history.
- Revocation does not erase the original approval.
- Approval is tied to a canonical plan and candidate snapshot.
- Expired, revoked, or stale approvals cannot pass the ledger-backed execution path.
- The active approval is rechecked while the destructive SQLite transaction is held.

### Limitations

- Actor labels are supplied by the caller and are not authenticated.
- The ledger is not a digital signature or non-repudiation system.
- Role-based authorization, external identity integration, and operator-facing approval UI remain future work.
- The full plan digest intentionally makes approval conservative: unrelated inventory changes can invalidate an approval and require a fresh review.
- SQLite triggers protect against ordinary application writes, not privileged direct modification of the database file.

## Validation

Tests cover approval creation, plan snapshot binding, invalid expiry, append-only update/delete rejection, revocation, duplicate revocation rejection, successful ledger-backed collection, and refusal of revoked, expired, and stale approvals.
