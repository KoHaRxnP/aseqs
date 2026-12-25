# ADR-0020: Chained Integrity Checkpoints for Notification Ledgers

- Status: Proposed
- Date: 2026-12-25

## Context

The notification audit currently verifies each persisted event against its
canonical JSON payload and SHA-256 payload digest. It also compares duplicated
SQL columns with the canonical payload. These checks detect mutation of a
record that remains present, but they do not establish that every previously
committed record is still present.

The four notification ledgers use table-local
`inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT` values:

- `notification_delivery_starts`
- `notification_delivery_attempts`
- `notification_requeue_events`
- `notification_review_events`

The sequence is table-global, while several read APIs are scoped to one
intent. Sequence gaps must not be treated as proof of deletion: failed inserts
can consume AUTOINCREMENT values, and the audit must not assume gapless IDs.
A per-intent chain would also fail to cover records belonging to other intents
when a project-wide audit is performed.

## Decision

Introduce a table-global integrity chain for each of the four ledgers and
validate it during the project-wide notification audit.

Each ledger has one checkpoint containing:

- ledger identifier;
- number of events included in the chain;
- last observed `inserted_sequence` (zero for an empty ledger);
- chain-head SHA-256 digest.

For each existing row, ordered by `inserted_sequence`, calculate the next
chain digest from a versioned, domain-separated canonical envelope containing
the previous chain digest, ledger identifier, inserted sequence, stable event
identifier, and the row's already-validated canonical payload digest.

The initial chain uses a fixed, documented genesis value. The chain must bind
the sequence value and event identity, but must not require sequence values to
be contiguous.

## Migration and compatibility

Migration v24 creates the checkpoint table and initializes one checkpoint for
each ledger from the rows present at migration time. Existing payload and
duplicated-column validation remains mandatory during initialization.

This initialization establishes a baseline from the database's current
contents; it cannot prove that no records were deleted before v24 was
installed. The audit output must state this limitation rather than claiming
historical completeness.

All four append paths must update their corresponding checkpoint in the same
SQLite transaction as the event insert. A failed append must roll back both
the event and checkpoint update. Existing event payload formats and public
notification APIs remain unchanged.

## Verification

The audit recomputes each complete table-global chain and compares its event
count, last sequence, and digest with the stored checkpoint. It reports
integrity failures separately for:

- chain mismatch (missing, reordered, or altered ledger membership/content);
- checkpoint mismatch;
- malformed or invalid ledger rows.

The audit must validate all rows in each ledger, not only rows associated with
the current project, because the sequence and chain are table-global. Project
scope remains explicit in the user-facing summary; global ledger verification
is an integrity prerequisite, not a claim that all ledger events belong to
that project.

Tests must cover deletion of an interior row, deletion of the latest row,
mutation of an event while preserving its payload digest, checkpoint
tampering, empty ledgers, and normal append/rollback behavior. Tests must not
expect contiguous AUTOINCREMENT values.

## Trust boundary and limitations

The checkpoint is stored in the same SQLite database as the ledgers. This
detects accidental loss and ordinary row-level tampering when the checkpoint
is preserved, but it is not a cryptographic guarantee against an actor able to
rewrite both ledger contents and checkpoints.

A stronger tamper-evidence claim requires exporting or signing checkpoint
heads outside the database (for example, to a separately controlled
append-only store). That external anchoring is explicitly outside migration
v24 and must be designed as a separate capability.

## Consequences

- Deletion of rows after checkpoint creation becomes detectable even when
  AUTOINCREMENT values are not contiguous.
- Project-wide audits perform a full scan of the four global notification
  ledgers, increasing audit time as the database grows.
- Existing per-intent history APIs retain their current behavior; the
  project-wide audit owns complete chain verification.
- The system gains post-migration deletion detection without overstating
  protection against pre-migration loss or whole-database rewriting.
