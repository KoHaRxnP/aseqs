# ADR-0008: Evidence-to-Artifact Reference Lifecycle

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decision owners:** ASEQS maintainers

## Context

Artifact bytes live in the filesystem CAS while evidence and assessment metadata live in SQLite. These resources cannot participate in one ordinary atomic transaction. The system must avoid committing a durable evidence reference to bytes that were never successfully published.

## Decision

1. Publish and verify the immutable CAS object before beginning the SQLite reference transaction.
2. In one SQLite transaction, insert immutable artifact metadata and the evidence-to-artifact link.
3. Require the referenced evidence record to exist before linking an artifact.
4. Make artifact metadata and links append-only.
5. Treat a failed SQLite reference transaction as a possible orphan-object condition, not as a reason to delete the CAS object.
6. Defer garbage collection until a concurrency-safe reference snapshot and recovery protocol exists.

## Consequences

- The database cannot point to an artifact that failed to publish through the supported API.
- A failed metadata transaction can leave an unreferenced CAS object; this is safe but consumes disk.
- Cross-resource atomicity is not claimed.
- The CAS digest is verified before reference insertion; consumers must still verify on read.
- Garbage collection must account for concurrent attachment and assessment operations before it is enabled.
