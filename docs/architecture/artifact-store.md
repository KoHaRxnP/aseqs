# Content-addressed Artifact Store

## Contract

The filesystem artifact store is the immutable byte layer paired with SQLite metadata. Objects are addressed by `sha256:<lowercase hex>` and stored at:

`<root>/sha256/<first-two-hex>/<remaining-hex>`

The store API provides `open`, `put`, `get`, `verify`, `size`, `inventory`, and `object_path`. `inventory` enumerates canonical object paths, verifies object digests, and reports staging entry names without modifying anything. Identical writes are idempotent. Reads and reuse of an existing object verify its content address.

## Write protocol

1. Compute SHA-256 over the complete input byte sequence.
2. Create the digest shard directory.
3. Write bytes to a unique file under `.staging/`.
4. Flush and sync the staged file.
5. Publish using a same-filesystem hard link, which does not replace an existing object.
6. If another writer won the race, verify the winner's object before succeeding.
7. Remove the staging name.

The staging and object directories must reside on the same filesystem because publication relies on hard-link semantics. Filesystems that do not support hard links are not supported by this initial implementation.

CAS publication, filesystem inventory, and artifact attachment use a persistent store-scoped advisory lock file named `.aseqs-lifecycle.lock`. Writers and attachments acquire shared access; attachment holds the lock from object verification through the SQLite metadata/link transaction. Inventory holds shared access while enumerating files. Audit holds shared access across the filesystem inventory and SQLite reference snapshot, preventing overlap with a future exclusive collector. Because shared access intentionally coexists with writers and attachments, the audit remains a diagnostic, non-atomic observation relative to those operations. The lock file is intentionally never removed: the operating system releases the advisory lock when the owning handle closes or its process exits. This is cooperative coordination only; direct filesystem edits and older/non-cooperating processes are outside the guarantee. Exclusive maintenance locking and cross-process crash-recovery behavior are not yet exposed.

## Integrity and security limits

Every read verifies the digest. This detects accidental corruption and content substitution unless an attacker can also replace the expected digest in trusted metadata. SHA-256 is not a signature, access-control mechanism, or defense against a privileged actor modifying both metadata and object files.

SQLite migration 3 stores immutable object metadata and append-only links from evidence records to artifact digests. `SqliteStore::attach_artifact` verifies the CAS object before recording its size and link in one SQLite transaction. The object is written before the metadata transaction; if that transaction fails, an unreferenced object may remain. This ordering favors safety (no dangling DB reference to an object that was never published) over atomicity across two independent storage systems.

`SqliteStore::audit_artifacts` compares the filesystem inventory with immutable SQLite metadata and evidence links. It reports referenced, unreferenced, missing, corrupt, size-mismatched, invalid-path, unreadable, and invalid-metadata entries, plus staging filenames. The audit is strictly read-only: it does not infer that a staging file is stale and never deletes data. It is not an atomic snapshot across SQLite and the filesystem. A concurrent artifact attachment may briefly appear as an unreferenced filesystem object between CAS publication and SQLite commit; consumers must treat findings as diagnostic observations, not deletion authorization.

The store does not yet implement garbage collection, automatic orphan cleanup, exclusive maintenance locking, cross-resource crash recovery, quotas, or backup/restore. Do not delete unreferenced objects manually while writers or assessments may be active. Garbage collection will be added only with a conservative reference-snapshot and concurrency protocol.

## API

- `ArtifactStore::open(root)`
- `ArtifactStore::put(bytes)`
- `ArtifactStore::get(digest)`
- `ArtifactStore::verify(digest)`
- `ArtifactStore::size(digest)`
- `ArtifactStore::inventory()`
- `SqliteStore::audit_artifacts(&artifact_store)`
- `ArtifactStore::object_path(digest)`
