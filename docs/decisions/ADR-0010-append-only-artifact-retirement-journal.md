# ADR-0010: Append-Only Artifact Retirement Journal

- Status: Accepted
- Date: 2026-12-17
- Decision owners: ASEQS maintainers

## Context

The dry-run artifact GC planner can identify old, digest-valid objects with no evidence references. A plan is only an observation: it may become stale as soon as the exclusive lifecycle lock is released. Physical deletion must not be driven directly from a saved plan.

Artifact metadata and evidence links are append-only. Retirement therefore needs its own durable history. The journal must preserve why an object became eligible, which cutoff was used, what size was observed, and which lifecycle transition was reached. It must also make interrupted deletion detectable without rewriting historical rows.

## Decision

### 1. Separate retirement events from object and evidence history

Migration 4 adds `artifact_retirement_events`. Each row records:

- a UUIDv7 `ret_` event identifier;
- the content digest;
- a lifecycle state;
- an explicit Unix timestamp supplied by the caller;
- the explicit eligibility cutoff;
- the observed object size;
- a non-empty reason;
- an append-only insertion sequence.

The table references `artifact_objects`, not `evidence_artifacts`. Recording a candidate registers immutable object metadata if it does not yet exist. This allows a filesystem orphan to enter the journal without inventing an evidence link.

UPDATE and DELETE triggers make the journal append-only. Corrections and retries are represented by additional events.

### 2. Lifecycle state machine

The event states are:

1. `candidate_recorded`: an object was verified, old enough, and had no evidence references at the time of recording.
2. `deletion_authorized`: a later operation performed a fresh eligibility check under exclusive lifecycle access.
3. `deletion_completed`: physical removal was observed and completion was durably recorded.
4. `deletion_failed`: an authorized removal attempt failed or requires reconciliation.

Allowed transitions:

- no prior event -> candidate_recorded;
- deletion_failed -> candidate_recorded (new candidate cycle);
- candidate_recorded -> deletion_authorized;
- deletion_failed -> deletion_authorized (recovery retry after a fresh check);
- deletion_authorized -> deletion_completed;
- deletion_authorized -> deletion_failed.

All other transitions are rejected. A completed digest is terminal. Each transition is a new immutable event; the previous event is never updated.

The journal's state is the latest event by insertion sequence for that digest. Timestamps are explicit audit metadata and do not define event ordering.

### 3. Candidate recording is not deletion authorization

`record_artifact_retirement_candidate` acquires the exclusive CAS lifecycle lock and holds it through an IMMEDIATE SQLite transaction. It:

- verifies the object against its content digest;
- reads its size and modification time while holding the lock;
- requires the modification time to be no later than the caller's explicit cutoff;
- registers or validates immutable SQLite object metadata;
- confirms that the evidence reference count is zero;
- checks that the previous journal state permits a new candidate cycle;
- appends a candidate event using the caller's explicit recorded-at timestamp and reason.

This operation never deletes the object. A candidate event is not sufficient authorization for deletion. A later authorization operation must re-evaluate current eligibility under exclusive lifecycle access.

### 4. Crash recovery contract for future deletion

The intended deletion protocol is:

1. Acquire exclusive lifecycle access.
2. Recompute eligibility from current filesystem and SQLite state; never trust a saved dry-run plan.
3. Append `deletion_authorized` and commit it before unlinking.
4. Remove the CAS object.
5. Append `deletion_completed` and commit it.

If the process crashes after authorization but before unlinking, recovery sees an authorized event and an existing object; it can revalidate and retry. If it crashes after unlinking but before completion is recorded, recovery sees an authorized event and a missing object; it can verify that no references exist and append completion. If removal fails while the object remains, recovery can append `deletion_failed` with the failure reason.

### 4. Physical collection and recovery implementation

`SqliteStore::collect_authorized_artifact` is the only physical collection entry point. It acquires the exclusive lifecycle lock before opening an IMMEDIATE SQLite transaction. It then verifies:

- the latest journal state is `deletion_authorized` (or returns the already-completed event idempotently);
- the immutable `artifact_objects` size matches the authorized size;
- the evidence reference count remains zero;
- if the CAS object exists, it is a regular file, its digest verifies, and its size is unchanged.

If the object exists, it is unlinked and the containing directory is synced on Unix before a completion event is appended and committed. If the object is already absent while the latest event is `deletion_authorized`, the method treats this as the crash window after unlink and before journal completion, and appends `deletion_completed` without attempting another unlink.

If unlink fails while the object remains present, a `deletion_failed` event is appended and committed. If the namespace entry remains but is no longer a valid regular CAS object (for example, it was replaced with a directory), the validation failure is also recorded as `deletion_failed` rather than escaping before the journal can capture the failed state. If unlink succeeded but directory syncing reports an error, the authorization remains the latest durable journal state; a subsequent recovery call observes the absent object and records completion.

The operation retains `artifact_objects` and all evidence history. A completed digest is terminal and cannot be retired again or reattached. The method is idempotent after completion.

On non-Unix targets, the standard-library implementation does not flush the containing directory; it relies on the target filesystem's unlink durability semantics. The journal still detects the ordinary process-crash window, but power-loss durability is platform-dependent.

## Consequences

### Positive

- Retirement intent and observed eligibility are durable and auditable.
- Historical evidence and artifact metadata remain append-only.
- A stale dry-run plan cannot directly authorize deletion.
- Explicit timestamps and cutoffs make decisions reproducible.
- The journal gives future recovery logic a durable crash-window marker.

### Trade-offs

- The journal grows monotonically and requires retention/export policy.
- The filesystem and SQLite still cannot participate in one atomic transaction.
- Correct recovery depends on all cooperating processes honoring the lifecycle lock.
- The journal does not protect against privileged direct edits to the database file.

## Implementation status

Implemented:

- migration 4 and append-only journal table;
- typed retirement states and immutable event records;
- state-transition validation;
- candidate recording with exclusive locking and fresh integrity, age, size, and reference checks;
- deletion-intent authorization with a second fresh check and append-only state transition;
- rejection of new evidence attachments once retirement history exists;
- journal loading with identifier, state-transition, and size-consistency validation;
- locked physical removal with immutable metadata retention;
- idempotent completion and recovery when the object is absent but authorization remains;
- explicit startup scan for every digest whose latest event remains deletion-authorized, with independent per-digest outcomes;
- conservative staging recovery that removes only old regular UUIDv7 temporary files under exclusive lifecycle access;
- child-process abort test for the unlink-before-completion-event crash window;
- caller-approved GC execution that recomputes eligibility, resumes valid journal states, and revalidates every destructive transition;
- stale-plan rejection test where an object becomes referenced after the original dry-run plan;
- tests for immutability, authorization, reattachment prevention, rejection of recent or referenced objects, and the unlink/SQLite-commit crash window;
- non-regular namespace-entry failure coverage for both the journal collector and approval-ledger executor.

Not implemented:

- automatic startup scheduling/invocation of the explicit recovery hook;
- durable approval-decision records and operator-facing GC workflow/reporting;
- process-kill fault-injection tests across every state transition and failure mode;
- power-loss durability guarantees on non-Unix platforms.

Only explicitly authorized CAS objects can be deleted through `collect_authorized_artifact`. Staging recovery is a separate explicit operation: it removes only old regular files matching the store's canonical UUIDv7 temporary-file naming convention, under exclusive lifecycle access. Unknown or ambiguous entries are retained.
