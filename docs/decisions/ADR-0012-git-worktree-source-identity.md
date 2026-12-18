# ADR-0012: Git Worktree Source Identity

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

An opaque revision ID is not evidence of which source was evaluated. A Git commit identifies a committed tree but omits staged, unstaged, and untracked workspace state. ASEQS needs an immutable source identity that can be attached to each revision and referenced by later evidence.

The first implementation should be deterministic, local-first, conservative about unsupported filesystem entries, and independent of a hosting provider.

## Decision

Introduce a versioned Git worktree capture contract and persist its result in SQLite.

- Resolve the Git worktree root and full `HEAD` object ID.
- Record whether non-ignored staged, unstaged, or untracked changes exist, excluding ASEQS's own `.aseqs` state directory.
- Enumerate tracked and non-ignored untracked paths with Git, then hash their current worktree representation in sorted path order.
- Include file bytes, entry kind, symlink target text, and the Unix executable bit.
- Honor standard Git ignore rules; tracked files remain included.
- Exclude `.git` metadata and `.aseqs`.
- Reject submodule worktrees, special files, and non-UTF-8 paths/targets rather than silently omitting ambiguous inputs.
- Use a domain-separated, length-prefixed SHA-256 manifest with an explicit `v1` contract marker.
- Persist the canonical source payload and its digest in append-only `revision_sources`.
- Create a source-bound revision and its source record in one SQLite transaction.
- A different source state always receives a new revision ID.

The CLI command is `aseqs revision capture` and must run at the initialized Git worktree root. Existing `revision add` remains available for explicitly opaque logical revisions.

## Consequences

### Positive

- Dirty workspace content is represented rather than incorrectly equating it with `HEAD`.
- The revision record is immutable and can be integrity-checked when loaded.
- Snapshot identity is deterministic for the same HEAD and included worktree entries under the same platform-specific mode rules.
- Unsupported cases fail closed instead of producing a misleading partial identity.

### Trade-offs and limitations

- The first contract is not an atomic filesystem snapshot. Concurrent file mutation during capture can produce a mixed observation; callers must keep the worktree stable. Stability checks or filesystem snapshot support are future work.
- Submodules are rejected until recursive capture of pinned commits and nested dirty state is designed.
- Git LFS pointer files are captured as pointer bytes, not resolved LFS objects.
- Non-UTF-8 paths and symlink targets are rejected to keep the representation portable.
- Unix executable mode is captured as a boolean; ACLs, ownership, timestamps, extended attributes, hard-link topology, and other permission bits are excluded.
- Ignored build inputs are not included unless tracked or explicitly added; a future build-input manifest may extend the capture contract.
- The absolute worktree root is stored as locator metadata but excluded from the workspace digest.
- A source digest does not attest to build environment, toolchain, dependency resolution, or reproducibility.

## Rejected alternatives

### Git commit only

Rejected because it misses all uncommitted workspace state.

### Hash every filesystem entry

Rejected for v1 because it would include `.git`, ASEQS's mutable state, caches, generated files, and potentially large irrelevant trees. Git's tracked/untracked/ignore semantics provide a useful explicit baseline.

### Silently skip unsupported entries

Rejected because an apparently complete digest that omitted submodules, special files, or unrepresentable paths would overstate what was captured.

### Store source identity only in `project.json`

Rejected because revision identities and source records belong in the transactional, append-only store. A sidecar file would introduce cross-resource consistency problems.
