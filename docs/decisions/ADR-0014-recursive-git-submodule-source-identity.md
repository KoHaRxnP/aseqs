# ADR-0014: Recursive Git Submodule Source Identity

- **Status:** Accepted
- **Date:** 2026-12-19
- **Supersedes:** The submodule-rejection portion of ADR-0012 when the recursive capture implementation is available; until then, runtime behavior remains fail-closed rejection.

## Context

A superproject's Git tree records a submodule as a gitlink containing the expected submodule commit. Hashing only the gitlink does not identify the checked-out submodule worktree. Conversely, hashing the submodule directory as an ordinary directory would omit its nested Git state, dirty tracked files, and non-ignored untracked files.

A source-bound assessment must not claim to cover a submodule when it is uninitialized, checked out at a different commit, dirty in an unobserved way, or contains nested submodules that were silently skipped.

## Decision

Extend source capture with recursive, fail-closed submodule observations. The implementation must not be considered complete until all invariants below are tested.

### Gitlink discovery and identity

- Discover gitlinks from the index using NUL-delimited staged index records; do not infer them from directory names or the submodule configuration file alone.
- Parse the index mode and object ID. A gitlink is mode 160000; its object ID is the expected pinned commit.
- Validate each gitlink path with the same relative-path rules as ordinary entries. Reject duplicate, overlapping, escaping, or otherwise ambiguous paths.
- Require the submodule worktree to be initialized and accessible. A missing directory, missing Git administrative link, or unavailable HEAD is an error, never an omitted entry.
- Resolve the submodule's actual HEAD and require exact equality with the gitlink object ID. A mismatch fails capture rather than being normalized to either value.
- Resolve the submodule root and ensure it is exactly the expected directory under its parent. Reject a submodule that redirects outside the parent worktree through an unexpected worktree arrangement.
- Record the pinned commit and recursively captured workspace digest in the parent manifest.

### Recursive worktree coverage

- Recursively apply the same source-capture rules inside each initialized submodule.
- Include tracked files, non-ignored untracked files, symlink target text, and the platform-specific executable representation.
- Include dirty tracked and untracked nested state in the recursive digest and dirty summary.
- Recurse into nested gitlinks. Detect recursion cycles and reject excessive depth using an explicit implementation limit; never silently truncate.
- Preserve Git ignore semantics within each repository. The top-level .aseqs exclusion applies only to the ASEQS state directory at the top-level project root; it must not accidentally exclude a nested project's ordinary .aseqs path unless that is an explicitly documented policy.
- Reject special files, unsupported path encodings, and entries whose type changes during observation.

### Canonical manifest version

- Bump the workspace manifest domain separator from ASEQS-WORKSPACE-SNAPSHOT-v1 to ASEQS-WORKSPACE-SNAPSHOT-v2.
- A submodule record must be unambiguous and length-prefixed, with a distinct record kind and fields for normalized path, expected gitlink commit, observed submodule HEAD, and recursive child workspace digest.
- Include ordinary files and submodule records in one globally sorted path order. Do not hash absolute paths.
- The source payload schema remains versioned independently from the manifest domain separator. Existing persisted v1 source payloads remain immutable and readable; new captures use v2.
- Because the workspace digest changes contract, never reinterpret or recompute historical v1 digests as v2.

### Stability and race handling

- Preserve the current two-observation stability check, but run it over the entire recursive repository graph.
- Compare each observation's complete recursive snapshot, including gitlink index state, expected commit, actual HEAD, dirty state, entry membership, and content digests.
- Reject when a submodule is added, removed, deinitialized, moved, re-pinned, checked out at another commit, or modified between observations.
- The two-pass method is still not an atomic filesystem snapshot and cannot prevent a coordinated change-and-restore race. Document this limitation; do not describe it as race-free.

### Errors and trust boundaries

- Errors must identify the submodule-relative path and the failed invariant without exposing secrets from remote URLs or configuration.
- Do not fetch submodules or contact remotes during capture. Capture is local and must not mutate repository state.
- Do not trust submodule URLs as proof of source identity; the gitlink object ID and local captured content are authoritative.
- Git LFS pointers continue to be hashed as pointer bytes. Recursive submodule support does not imply that LFS objects are fetched or verified.
- A recursive source digest describes captured filesystem inputs, not build-environment completeness or dependency availability.

## Required acceptance tests

1. Initialized, clean submodule is captured deterministically and changes the parent workspace digest.
2. A tracked file modification inside a submodule changes the parent digest and marks the source dirty.
3. A non-ignored untracked file inside a submodule changes the parent digest and marks the source dirty.
4. A nested initialized submodule is recursively represented.
5. An uninitialized submodule fails closed.
6. A submodule whose checked-out HEAD differs from the parent gitlink fails closed.
7. A submodule whose gitlink changes during the two observations fails with the unstable-capture error.
8. A nested dirty state is not hidden by the parent's status configuration.
9. A symlink or path that escapes the expected submodule location is rejected.
10. Existing repositories without submodules retain deterministic v2 captures, and persisted v1 source records remain loadable without reinterpretation.

## Consequences

- Source-bound assessments can eventually cover initialized submodule worktrees rather than rejecting all gitlinks.
- Capture becomes more expensive because it traverses the repository graph and performs repeated observations.
- The implementation must maintain strict recursion, path, and object-ID validation.
- Until implementation and CI acceptance tests are complete, submodules remain unsupported and capture must continue to fail closed.
