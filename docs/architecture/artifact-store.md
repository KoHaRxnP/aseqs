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

CAS publication, reads, filesystem inventory, and artifact attachment use a persistent store-scoped advisory lock file named `.aseqs-lifecycle.lock`. Normal operations acquire shared access; attachment holds the lock from object verification through the SQLite metadata/link transaction. Inventory holds shared access while enumerating files. Audit holds shared access across the filesystem inventory and SQLite reference snapshot. Maintenance planning acquires exclusive access, which blocks cooperating shared operations while the snapshot is assembled. Shared audit access intentionally coexists with writers and attachments, so audit remains a diagnostic, non-atomic observation relative to those operations. The lock file is intentionally never removed: the operating system releases the advisory lock when the owning handle closes or its process exits. This is cooperative coordination only; direct filesystem edits and older/non-cooperating processes are outside the guarantee. Exclusive maintenance locking and cross-process crash-recovery behavior are not yet exposed.

## Integrity and security limits

Every read verifies the digest. This detects accidental corruption and content substitution unless an attacker can also replace the expected digest in trusted metadata. SHA-256 is not a signature, access-control mechanism, or defense against a privileged actor modifying both metadata and object files.

SQLite migration 3 stores immutable object metadata and append-only links from evidence records to artifact digests. `SqliteStore::attach_artifact` verifies the CAS object before recording its size and link in one SQLite transaction. The object is written before the metadata transaction; if that transaction fails, an unreferenced object may remain. This ordering favors safety (no dangling DB reference to an object that was never published) over atomicity across two independent storage systems.

`SqliteStore::audit_artifacts` compares the filesystem inventory with immutable SQLite metadata and evidence links. It reports referenced, unreferenced, missing, corrupt, size-mismatched, invalid-path, unreadable, and invalid-metadata entries, plus staging filenames. The audit is strictly read-only: it does not infer that a staging file is stale and never deletes data. It is not an atomic snapshot across SQLite and the filesystem. A concurrent artifact attachment may briefly appear as an unreferenced filesystem object between CAS publication and SQLite commit; consumers must treat findings as diagnostic observations, not deletion authorization.

The store now exposes a read-only dry-run GC planner. It requires an explicit Unix-time cutoff and takes an exclusive lifecycle lock while collecting the CAS inventory and SQLite reference counts. Only valid, zero-reference objects old enough for the cutoff and with consistent metadata sizes become candidates. Other objects are reported as blocked; staging entries are reported but never scheduled. The plan can become stale after the lock is released and is not deletion authorization. The store implements explicit, approval-backed physical collection, a durable retirement journal, and explicit recovery. Staging recovery is conservative and separate from object collection. Quotas and backup/restore remain future work. Do not delete unreferenced objects manually while writers or assessments may be active.

## API

- `ArtifactStore::open(root)`
- `ArtifactStore::put(bytes)`
- `ArtifactStore::get(digest)`
- `ArtifactStore::verify(digest)`
- `ArtifactStore::size(digest)`
- `ArtifactStore::inventory()`
- `SqliteStore::audit_artifacts(&artifact_store)`
- `ArtifactStore::object_path(digest)`


## Artifact retirement journal

SQLite migration 4 adds the append-only `artifact_retirement_events` journal. A candidate event records the digest, UUIDv7 event ID, explicit recorded-at timestamp, eligibility cutoff, observed size, and non-empty reason. The journal has database-level UPDATE/DELETE rejection and a validated state machine: candidate recorded, deletion authorized, deletion completed, and deletion failed.

`SqliteStore::record_artifact_retirement_candidate` acquires exclusive lifecycle access and rechecks the object's digest, size, modification time, and evidence reference count before appending a candidate event. It registers immutable object metadata for previously unregistered filesystem orphans. `SqliteStore::authorize_artifact_retirement` then performs a second exclusive-lock check and appends deletion intent. Both operations require caller-supplied cutoffs and recorded-at times; neither reads the wall clock. Once any retirement event exists, `attach_artifact` rejects new evidence links for that digest. Authorization does not perform deletion.

`SqliteStore::collect_authorized_artifact` performs physical removal only after durable deletion authorization and a fresh exclusive-lock validation. It retains SQLite artifact metadata and evidence history. If the object is absent while authorization remains the latest event, it records completion, covering the unlink-before-SQLite-commit crash window. Repeated calls after completion return the same completion event. A failed unlink that leaves the object present is recorded as `deletion_failed`. If a namespace entry remains but fails CAS-object validation (for example, the path is now a directory), that validation failure is likewise journaled as `deletion_failed` instead of escaping before the failure can be recorded.

On Unix, the parent directory is synced after unlink. Other targets currently rely on filesystem unlink durability semantics; power-loss durability is therefore platform-dependent.

`SqliteStore::recover_authorized_artifact_retirements` is the explicit startup reconciliation hook. It scans for digests whose latest event is `deletion_authorized`, reconciles each independently, and returns completed events plus per-digest failures. It does not run implicitly in `SqliteStore::open`, because opening SQLite alone does not identify the matching artifact-store root or the caller's timestamp/reason policy.

`ArtifactStore::recover_staging_before(cutoff_unix_seconds)` takes exclusive lifecycle access and removes only regular files named with the canonical UUIDv7 `.tmp` convention emitted by `put`, and only when their filesystem modification time is at or before the explicit cutoff. Recent files, unknown names, non-regular entries, and entries without a trustworthy timestamp are retained and reported. It never follows symlinks or removes directories.

A real child-process abort test now exercises the unlink-before-completion-event crash window and then invokes the startup recovery hook. Staging cleanup is implemented conservatively, but broad automatic GC orchestration and fault injection across every transition remain open. See ADR-0010.


### Explicitly approved GC execution

`SqliteStore::execute_approved_artifact_gc` is a legacy caller-authorized orchestration API. The stronger `SqliteStore::execute_artifact_gc_approval` consumes a durable approval ID under one exclusive CAS lifecycle lock. It commits candidate recording and deletion authorization in a first SQLite IMMEDIATE transaction before touching the CAS object, then records the physical outcome in a second transaction.

The orchestrator can resume an existing `candidate_recorded` or `deletion_authorized` state, starts a fresh candidate cycle after `deletion_failed`, and refuses to silently collect a digest whose latest state is `deletion_completed` but whose object has unexpectedly reappeared. Per-digest outcomes and newly appended journal events are returned in `ArtifactGcExecutionReport`.

The digest-list API is an execution primitive, not an approval system. For ledger-backed authorization, callers should use `execute_artifact_gc_approval`. Audit reports and dry-run plans are advisory evidence, never deletion authorization.

### Approval ledger

Migration 5 adds the append-only `artifact_gc_approval_events` ledger. An approval is a durable event with an `apr_` identifier and an `aev_` event identifier. It records the digest, caller-supplied actor label, rationale, explicit recorded timestamp, optional expiry, cutoff, the canonical digest of the complete GC plan, and the canonical digest of the individual candidate.

`SqliteStore::approve_artifact_gc_candidate` accepts a dry-run plan and refuses to record approval unless a freshly recomputed plan has the same canonical digest and still contains the requested candidate. This makes the recorded approval specific to the reviewed inventory snapshot.

`SqliteStore::revoke_artifact_gc_approval` appends a revocation event. It never edits or deletes the original approval. Approval history is loaded in insertion order and validated for identifier format, action ordering, immutable snapshot fields, and timestamp consistency.

`SqliteStore::execute_artifact_gc_approval` rejects unknown, revoked, expired, and stale approvals. It recomputes the exact plan while holding the exclusive lifecycle lock and a SQLite IMMEDIATE transaction, validates the candidate and zero-reference invariant, and appends candidate plus deletion-authorization events. It commits this durable intent before unlink. The authorization commit is the linearization point: revocation committed before it prevents execution; revocation committed after it cannot cancel an already-authorized in-flight retirement. A second SQLite IMMEDIATE transaction records the outcome. The exclusive lifecycle lock remains held across both transactions and the filesystem mutation.

If unlink succeeds but the filesystem directory sync reports an error, or the process exits after unlink but before the completion transaction commits, the durable `deletion_authorized` event remains and startup recovery reconciles the missing object. If unlink fails while the object remains, a `deletion_failed` event is appended in the outcome transaction. A failure to commit that outcome transaction also leaves the durable authorization for recovery. The journal collector and approval-ledger executor both distinguish namespace presence from regular-file integrity so invalid entries remaining at an authorized object path can be recorded as failed outcomes. The actor field is caller-supplied audit metadata, not authenticated identity. The ledger does not provide cryptographic signatures, user authentication, role-based access control, or an external approval workflow. A trusted application boundary must authenticate the actor and control who may call approval and revocation APIs.

### Physical collection API

- `SqliteStore::collect_authorized_artifact(&artifact_store, digest, recorded_at_unix_seconds, reason)`

This API requires the latest journal event to be `deletion_authorized`, rechecks object integrity, size, and reference count under exclusive lifecycle access, and records the terminal completion event. It is idempotent once completed. It never removes SQLite metadata or staging entries.

- `SqliteStore::recover_authorized_artifact_retirements(&artifact_store, recorded_at_unix_seconds, reason)`
- `ArtifactStore::recover_staging_before(cutoff_unix_seconds)`

The recovery scan is explicit rather than an implicit side effect of opening the database. Staging cleanup only removes stale regular UUIDv7 temporary files created under the store's naming contract.
