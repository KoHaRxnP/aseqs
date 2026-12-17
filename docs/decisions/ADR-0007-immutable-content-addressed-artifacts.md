# ADR-0007: Immutable Content-addressed Artifact Files

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decision owners:** ASEQS maintainers

## Context

Verification produces potentially large logs, reports, traces, and other binary artifacts. Storing these as SQLite blobs would couple database size and backup behavior to artifact volume. Artifacts need stable identity and integrity checks independent of filenames.

## Decision

1. Store artifact bytes in a local filesystem content-addressed store using SHA-256.
2. Use `sha256:<lowercase hex>` as the address and a two-level shard layout.
3. Publish immutable objects by staging, syncing, and no-clobber hard-link creation.
4. Verify content when reading or accepting an already-existing object.
5. Keep SQLite responsible for metadata and references; do not put large artifact bytes in SQLite.
6. Defer garbage collection until references, concurrent writers, and interrupted operations can be handled safely.

## Consequences

- Identical bytes deduplicate naturally.
- Artifact identity is independent of filenames and paths supplied by adapters.
- The initial implementation requires staging and object paths on the same filesystem with hard-link support.
- A crash may leave an orphan staging file; automatic cleanup is deferred.
- A crash after publication but before a future SQLite reference transaction may leave an unreferenced object. This is safe but consumes disk space.
- SHA-256 provides integrity checking, not authenticity or protection against an actor who can alter both data and trusted metadata.
