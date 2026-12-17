# Content-addressed Artifact Store

## Contract

The filesystem artifact store is the immutable byte layer paired with SQLite metadata. Objects are addressed by `sha256:<lowercase hex>` and stored at:

`<root>/sha256/<first-two-hex>/<remaining-hex>`

The store API currently provides `open`, `put`, `get`, `verify`, and `object_path`. Identical writes are idempotent. Reads and reuse of an existing object verify its content address.

## Write protocol

1. Compute SHA-256 over the complete input byte sequence.
2. Create the digest shard directory.
3. Write bytes to a unique file under `.staging/`.
4. Flush and sync the staged file.
5. Publish using a same-filesystem hard link, which does not replace an existing object.
6. If another writer won the race, verify the winner's object before succeeding.
7. Remove the staging name.

The staging and object directories must reside on the same filesystem because publication relies on hard-link semantics. Filesystems that do not support hard links are not supported by this initial implementation.

## Integrity and security limits

Every read verifies the digest. This detects accidental corruption and content substitution unless an attacker can also replace the expected digest in trusted metadata. SHA-256 is not a signature, access-control mechanism, or defense against a privileged actor modifying both metadata and object files.

SQLite migration 3 stores immutable object metadata and append-only links from evidence records to artifact digests. `SqliteStore::attach_artifact` verifies the CAS object before recording its size and link in one SQLite transaction. The object is written before the metadata transaction; if that transaction fails, an unreferenced object may remain. This ordering favors safety (no dangling DB reference to an object that was never published) over atomicity across two independent storage systems.\n\nThe store does not yet implement garbage collection, automatic orphan cleanup, cross-resource crash recovery, quotas, or backup/restore. Do not delete unreferenced objects manually while writers or assessments may be active. Garbage collection will be added only with a conservative reference-snapshot and concurrency protocol.

## API

- `ArtifactStore::open(root)`
- `ArtifactStore::put(bytes)`
- `ArtifactStore::get(digest)`
- `ArtifactStore::verify(digest)`
- `ArtifactStore::object_path(digest)`
