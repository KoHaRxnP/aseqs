# Source Revision Identity

## Purpose

An ASEQS revision must identify the exact source state evaluated, not merely an opaque identifier or a Git commit. A commit hash describes a committed tree; it does not describe staged, unstaged, or untracked workspace changes.

The first local implementation captures both the Git `HEAD` object ID and a deterministic digest of the current worktree. Capture now repeats the complete observation and fails closed when the two snapshots disagree.

## Capture contract v3

```text
aseqs revision capture
```

The command must run from the Git worktree root of an initialized ASEQS project. It creates a new `RevisionId` and stores its source identity in the same SQLite transaction as the revision row.

The captured record contains:

- `git_root`: canonical absolute worktree root, retained as a locator only;
- `head_commit`: full Git object ID resolved from `HEAD`;
- `dirty`: whether Git reports staged, unstaged, or non-ignored untracked changes outside the top-level `.aseqs` state directory;
- `entry_count`: number of included regular files, symlinks, and recursive submodule records/entries;
- `unresolved_lfs_pointer_count`: number of canonical Git LFS v1 pointers captured without resolving their payloads;
- `workspace_digest`: SHA-256 over the versioned deterministic workspace manifest.

The workspace digest uses a domain separator (`ASEQS-WORKSPACE-SNAPSHOT-v3`), the HEAD object ID, and length-prefixed records. Canonical Git LFS v1 pointer files are classified as `lfs-pointer-unresolved` records; their exact bytes are hashed and `unresolved_lfs_pointer_count` reports how many were observed. This does not verify or fetch the referenced payload. Ordinary file entries include their normalized relative path, entry kind, and content or symlink target. Submodule records include the normalized path, expected gitlink commit, observed child HEAD, and child workspace digest. On Unix, the executable bit is included. On non-Unix platforms, executable mode is currently normalized to regular-file mode. Historical v1/v2 source records remain immutable and are not reinterpreted as v3.

## Inclusion and exclusion

- Tracked files and non-ignored untracked files are included.
- Git's standard ignore rules are honored. Tracked files remain included even if a later ignore rule matches them.
- Deleted tracked files are absent from the workspace manifest.
- `.git` metadata and the top-level `.aseqs` state directory are excluded.
- Symlinks are represented by their link target text; their targets are not followed.
- File paths and symlink targets must be UTF-8.
- Initialized Git submodules are discovered from index gitlinks (mode `160000`), must have a worktree at the expected path, and must have `HEAD` equal to the pinned gitlink object ID. Their recursive workspace digests are included as distinct manifest records.
- Nested submodules are captured recursively, with a maximum nesting depth of 16. Uninitialized, mismatched, inaccessible, or escaping submodules fail closed.
- Directories encountered as ordinary tracked entries, special files, and non-UTF-8 paths are rejected.

## Persistence and immutability

Migration 6 adds `revision_sources`, keyed by project and revision. The source payload is stored as RFC 8785 canonical JSON with a SHA-256 digest. Update and delete triggers make the record append-only through the normal SQLite connection.

A revision can have at most one source identity. `register_captured_revision` creates the revision and source record atomically. The lower-level `register_revision_source` API is idempotent for an identical payload and rejects a different payload for the same revision. A changed source state requires a new revision ID.

Loading a source identity recomputes its canonical payload digest. The digest detects accidental or uncoordinated payload changes only while the stored digest remains trusted; SQLite triggers are not a defense against a privileged actor replacing or editing the database file.

## Known limitations

- Capture performs two complete observations and rejects the capture if the resulting source snapshots differ. This detects many concurrent-write races, including changes to HEAD, status, file membership, file contents, and represented metadata between observations. It is still not an atomic filesystem snapshot: a writer that changes and restores data between observations, or coordinates changes to evade both observations, can escape detection. Callers should keep the worktree stable; stronger guarantees require filesystem snapshots or an OS-level immutable checkout.
- Recursive submodule capture performs the same two-observation process across the repository graph. The parent Git status uses `--ignore-submodules=none`; each child contributes its pinned commit, observed HEAD, and recursive workspace digest. A change in a child between observations causes capture to fail. The two-pass process remains non-atomic and cannot prevent coordinated change-and-restore races.\n- Submodule URLs are not fetched or trusted as identity. Capture is local and does not initialize or update submodules. Git LFS pointer files are identified using a conservative canonical v1 parser and hashed as unresolved pointer records; LFS objects are not fetched or verified.
- Git LFS pointer files are hashed as ordinary file bytes; the referenced LFS object is not fetched or verified.
- Non-UTF-8 paths and symlink targets are rejected for cross-platform canonical representation.
- Unix executable permission is captured as a boolean; other permission bits, ownership, timestamps, ACLs, extended attributes, and hard-link relationships are not included.
- Standard Git-ignored files are excluded, so generated or ignored inputs that affect a build must be explicitly added to Git or a future policy-defined input manifest.
- The absolute `git_root` is environment-specific metadata and is not part of `workspace_digest`.
- The initial `init` revision and `revision add` remain opaque logical revisions. Use `revision capture` when a source-bound revision is required.

## Trust interpretation

A source snapshot proves only which inputs ASEQS captured under this contract. It does not prove that those inputs are safe, complete for a particular build, or sufficient to reproduce the build. Build environments, toolchains, environment variables, external dependencies, generated inputs, and submodule contents need separate provenance records.


## Assessment-to-source binding

The CLI does not assess an opaque logical revision. It requires a previously captured and integrity-checked source identity. Migration 7 adds the append-only `assessment_revision_sources` relation, binding each source-aware assessment to the exact `revision_sources.payload_digest` used. The source digest is included in the `aseqs-assessment-input/v2` digest contract. Loading a report verifies the association and revalidates the source payload digest. Older library-level assessments created without a source binding remain readable under the v1 input-digest contract for compatibility; the CLI does not create new unbound assessments.
