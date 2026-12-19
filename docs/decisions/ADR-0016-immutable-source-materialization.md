# ADR-0016: Immutable Source Materialization

- **Status:** Accepted for implementation
- **Date:** 2026-12-19
- **Related:** ADR-0012, ADR-0014, ADR-0015

## Context

The current source-capture contract computes a deterministic workspace digest by reading the live Git worktree twice. The two-observation check detects many concurrent modifications, but it is not an atomic filesystem snapshot. More importantly, the current revision record identifies the bytes observed during capture without retaining a path-to-content mapping that a later verifier can consume. A verifier that reopens the original worktree may therefore read different bytes from those identified by the assessment.

ASEQS needs an immutable, content-addressed representation of the exact source bytes captured for verification. This is a separate guarantee from proving that the live worktree was an atomic point-in-time snapshot.

## Decision

Implement source materialization as part of the source-capture traversal, not as a later independent filesystem walk.

### Capture and materialization

- The capture traversal must produce both the existing SourceSnapshot and a canonical materialization manifest from the same file reads.
- The first observation remains a stability observation. The second observation produces the materialized manifest and publishes each included regular-file byte sequence to the existing SHA-256 CAS.
- Every materialized regular-file record contains a normalized relative path, entry kind, content digest, byte length, and executable representation covered by the current source contract.
- Symlinks are represented as symlink records whose target text is stored as a CAS object. Never follow symlink targets.
- Git LFS pointer files retain the unresolved pointer classification from ADR-0015. The exact pointer bytes are stored; the referenced LFS payload is not fetched.
- Submodule entries are recursively materialized. The manifest records the pinned commit and child manifest digest. Paths are namespaced relative to the top-level repository and globally sorted.
- The manifest includes the source workspace digest and its own schema version. It is serialized using RFC 8785 and stored in CAS. Its digest is the immutable materialization identity.
- Materialization must be validated by reading back or otherwise verifying every referenced CAS object before it is exposed as complete.
- If capture fails after publishing some CAS objects, those objects remain unreferenced and are handled by the existing auditable GC lifecycle. Capture must not attempt ad hoc deletion or bypass GC approvals.

### Trust and consistency

- The manifest is the verifier's input contract. A verifier must read content by digest from CAS and must not silently fall back to the original worktree.
- The manifest digest and source workspace digest are distinct identifiers with distinct meanings. Do not redefine historical workspace digest contracts.
- The existing two-observation check remains. Materialization binds the actual bytes copied into CAS, but it does not make the live-worktree observation atomic and does not defeat coordinated change-and-restore races.
- A completed materialization proves which bytes ASEQS retained. It does not prove that ignored/generated files, external dependencies, environment variables, toolchains, or hydrated LFS payloads were included.
- A later build-input provenance layer must identify the exact materialization manifest supplied to each verification activity.

### Persistence and compatibility

- Materialization manifests are immutable CAS objects. SQLite stores the association between project/revision and the materialization digest through an append-only relation.
- A revision may have at most one completed materialization. Repeated registration with the same digest is idempotent; a different digest for the same revision is a conflict.
- Existing revisions without materialization remain readable, but cannot be used by new source-isolated verification execution.
- Existing v1/v2/v3 workspace digests and source payloads remain immutable and readable. Materialization adds a new contract; it does not rewrite historical records.

## Required acceptance tests

1. Every regular file is stored by its exact SHA-256 content digest and can be reconstructed from CAS.
2. Symlink target text is stored without following the target.
3. Executable metadata is preserved according to the existing platform contract.
4. Canonical LFS pointers are retained as unresolved pointer bytes and are never hydrated.
5. Nested submodule files are represented with unambiguous top-level paths and pinned commit records.
6. Manifest serialization is canonical and its digest is stable across repeated materialization of unchanged input.
7. Missing, corrupt, or wrong-sized referenced CAS objects prevent materialization from being accepted.
8. A verifier can reconstruct the complete captured input tree using only the manifest and CAS, without reading the original worktree.
9. Rebinding a revision to a different materialization digest is rejected.
10. Capture failures may leave unreferenced CAS objects but never create a completed SQLite binding.

## Consequences

- ASEQS can provide verifiers an immutable input tree instead of a mutable worktree path.
- Capture writes more data to CAS and requires manifest persistence and integrity checks.
- CAS objects published by failed captures are safe but may temporarily consume storage; existing audit and approval-backed GC remain responsible for reclamation.
- The guarantee is exact retained bytes, not atomic observation of a concurrently mutating worktree.
