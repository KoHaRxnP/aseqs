# ADR-0006: Transactional Append-Only SQLite Persistence

**Status:** Accepted

## Context

The assurance core now validates evidence supersession in memory and computes canonical input/output digests. The next requirement is durable persistence that cannot silently rewrite evidence history or accept an assessment whose inputs differ from the stored records.

## Decision

- Use rusqlite 0.32.1 with the bundled SQLite library for the first local persistence adapter.
- Apply ordered SQL migrations whose exact SQL text is checksummed with SHA-256.
- Enable foreign keys, WAL mode, FULL synchronous durability, and a bounded busy timeout on every connection.
- Persist project/revision identities, policy versions, evidence, assessments, and assessment-evidence links.
- Treat all persisted domain records and their links as append-only, enforced by SQLite triggers.
- Enforce one direct superseding record per evidence predecessor with a partial unique index.
- Validate the complete evidence history inside an IMMEDIATE transaction before inserting a new evidence record.
- Store canonical JSON payloads with SHA-256 digests and verify them on read.
- Persist assessment policy, normalized-input, and output digests; verify all three scopes when loading an assessment.

## Consequences

- The initial storage layer is local-first and does not require a database server.
- SQLite transactions and foreign keys provide atomicity for evidence and assessment writes.
- Policy versions are immutable and content-addressed by policy ID plus canonical digest.
- The database records evidence provenance links used by an assessment, so the input digest can be independently recomputed.
- Migration checksum mismatch or unsupported migration history prevents startup rather than attempting an automatic repair.
- WAL does not make a local SQLite file suitable for multi-host shared storage.
- Append-only triggers do not prevent a privileged local actor from editing the database file directly; SHA-256 is not a signature.
- Artifact file storage, export/backup, retention, garbage collection, and CLI orchestration remain separate follow-up work.

## Validation

- In-memory and file-backed database initialization.
- Migration version and checksum verification.
- Append-only trigger behavior.
- Transactional evidence supersession and rejection of branching history.
- Reopen persistence and evidence digest verification.
- Assessment persistence round-trip with policy, input, and output digest verification.
- Rejection of unpersisted or modified evidence as assessment input.