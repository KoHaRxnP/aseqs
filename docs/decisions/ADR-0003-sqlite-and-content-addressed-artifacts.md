# ADR-0003: SQLite Metadata Store and Content-Addressed Artifacts

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decision owners:** ASEQS maintainers

## Context

ASEQS needs durable local records, transactional updates, schema migrations, traceability queries, and retention of potentially large verification artifacts. The first release should work offline and should not require a database server.

## Decision

1. Use SQLite for structured metadata and transactional state.
2. Store large raw artifacts in a local content-addressed filesystem store keyed by SHA-256.
3. Store artifact metadata and references in SQLite.
4. Use explicit schema migrations and enable foreign-key enforcement on every connection.
5. Treat evidence as append-only at the application/domain level; corrections create superseding records rather than overwriting history.
6. Do not support multi-host shared SQLite storage in the initial release.

## Alternatives considered

- **JSON files only:** easy to inspect, but relational traceability, concurrent reads, transactional multi-entity updates, and migrations become fragile.
- **Embedded key-value database:** viable, but relational queries and referential constraints are central to the initial domain.
- **PostgreSQL:** powerful for teams and remote deployments, but adds service operation and network requirements before they are justified.
- **Store all artifacts as database blobs:** simplifies atomicity but can make backups, exports, and large artifact handling less convenient.

## Consequences

- Local-first offline operation is straightforward.
- Database migrations and artifact/database consistency need careful implementation.
- Garbage collection must account for references and interrupted writes.
- SQLite is not a substitute for a future multi-user server database; a storage port will preserve that option.
