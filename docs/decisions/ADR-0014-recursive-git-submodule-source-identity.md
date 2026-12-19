# ADR-0014: Recursive Git Submodule Source Identity

- **Status:** Accepted and implemented
- **Date:** 2026-12-19
- **Supersedes:** The submodule-rejection portion of ADR-0012.

## Context

A superproject's Git tree records a submodule as a gitlink containing the expected submodule commit. Hashing only the gitlink does not identify the checked-out submodule worktree. Hashing the submodule directory as an ordinary directory would omit nested Git state, dirty tracked files, and non-ignored untracked files.

A source-bound assessment must not claim to cover a submodule when it is uninitialized, checked out at a different commit, dirty in an unobserved way, or contains nested submodules that were silently skipped.

## Decision

ASEQS captures initialized Git submodules recursively and fails closed whenever it cannot establish the pinned worktree identity and included content.

### Gitlink discovery and identity

- Discover gitlinks from NUL-delimited index records returned by `git ls-files --stage -z`; a gitlink has mode `160000`.
- Treat the index object ID as the expected pinned commit and validate its hexadecimal length.
- Require a stage-0 index entry. Unmerged or malformed index state fails capture.
- Require the submodule worktree to exist at its expected path and canonicalize to exactly that path. A missing, inaccessible, or redirected worktree fails capture.
- Resolve the child repository's actual `HEAD` and require exact equality with the gitlink object ID.
- Do not fetch, initialize, update, or contact a remote during capture.

### Recursive worktree coverage

- Apply the same capture rules inside each initialized submodule.
- Include tracked files and non-ignored untracked files, symlink target text, and the platform-specific executable representation.
- Include nested dirty state through each child's status and recursive workspace digest.
- Recurse into nested gitlinks. The maximum supported nesting depth is 16; exceeding it fails closed.
- Preserve each repository's Git ignore semantics. The top-level `.aseqs` exclusion applies only to the top-level project; nested repositories retain their own `.aseqs` paths.
- Reject special files, non-UTF-8 paths or symlink targets, and unsupported entry types.
- Gitlinks and ordinary files share one path-sorted manifest namespace.

### Canonical manifest version

The implementation uses the domain separator `ASEQS-WORKSPACE-SNAPSHOT-v3`. Each record is length-prefixed and typed. A submodule record includes its normalized path, expected gitlink commit, observed child HEAD, and recursive child workspace digest. Absolute paths are not included in the workspace digest.

Manifest versions are immutable contracts. Historical v1/v2 digests are never reinterpreted as v3. The source payload schema is versioned independently from the manifest domain separator.

### Stability and race handling

Capture performs two complete observations over the recursive repository graph and rejects the result if the resulting `SourceSnapshot` values differ. This catches many concurrent changes to HEAD, dirty state, submodule identity, and included content.

This is explicitly not an atomic filesystem snapshot. A coordinated change-and-restore between observations can evade detection. Callers must keep the worktree stable. Stronger guarantees require a separately materialized immutable input snapshot or filesystem-level snapshot facility; this ADR does not claim to provide either.

### Errors and trust boundaries

- Submodule failures identify the relative submodule path and failed invariant.
- Submodule URLs are not used as source identity and are never fetched during capture.
- A recursive source digest describes the locally captured filesystem inputs, not build-environment completeness or dependency availability.
- Git LFS pointers are handled under ADR-0015. Recursive submodule capture does not hydrate or verify LFS objects.

## Implemented acceptance coverage

The source-capture integration tests cover:

1. A clean initialized submodule is captured and nested tracked/untracked changes alter the parent digest and dirty state.
2. An uninitialized submodule fails closed.
3. A checked-out submodule HEAD that differs from the pinned gitlink fails closed.
4. Nested initialized submodules are captured recursively, and nested modifications affect the parent digest.
5. A submodule worktree symlink that resolves outside its expected path is rejected on Unix.

The full CI workflow also runs formatting, Clippy with warnings denied, and all test targets. The two-pass race limitation remains a documented contract limitation, not a tested atomicity guarantee.

## Consequences

- Source-bound assessments can cover initialized submodule worktrees and their nested dependencies.
- Capture cost grows with the number and depth of included repositories and files.
- Uninitialized, mismatched, inaccessible, escaping, or excessively nested submodules prevent capture rather than being omitted.
- The implementation remains non-atomic with respect to concurrent filesystem mutation; the source digest must not be interpreted as proof of a point-in-time immutable checkout.
