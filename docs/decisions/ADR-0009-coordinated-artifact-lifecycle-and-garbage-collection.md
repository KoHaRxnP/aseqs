# ADR-0009: Coordinated Artifact Lifecycle and Conservative Garbage Collection

- Status: Accepted
- Date: 2026-12-17
- Decision owners: ASEQS maintainers

## Context

ASEQS stores immutable content-addressed objects on the filesystem and append-only metadata and evidence links in SQLite. Publishing an object and committing its evidence link cannot be one atomic transaction across these two storage systems.

The current ordering is intentionally safe against dangling database references: publish and verify the CAS object first, then commit the SQLite metadata and evidence link. A failed SQLite transaction can leave an unreferenced object. A process crash can also leave a staging file. The read-only audit can identify these conditions, but its cross-resource observation is not an authorization to delete anything.

A collector that simply deletes objects reported as unreferenced is unsafe. In particular, an attachment may be between filesystem publication and SQLite commit when an audit observes it. A writer may also be creating a staged object while a cleanup process is inspecting the staging directory.

## Decision

### 1. One store-scoped OS advisory lock

All operations that can change or rely on CAS object lifecycle state will coordinate through a persistent lock file inside the store root (for example, .aseqs-lifecycle.lock).

- CAS publication (put) acquires a shared lock for the complete staging-and-publication operation.
- Artifact attachment acquires a shared lock before verifying the object and holds it through the SQLite transaction that commits the metadata and evidence link.
- Inventory acquires shared access while enumerating the filesystem. Audit holds shared access across both filesystem inventory and the SQLite reference snapshot, preventing a future exclusive collector from overlapping the audit. Shared locks intentionally coexist with writers and attachments, so the audit remains diagnostic rather than an atomic snapshot relative to those operations; only exclusive access blocks them.
- Garbage collection and staging recovery acquire an exclusive lock before taking their reference snapshot, planning, rechecking, or mutating files.

The lock is an OS advisory lock, not a create-new sentinel. The lock file itself is persistent and is never unlinked as part of normal operation. The operating system releases a process's lock when its handle closes or the process exits, including abnormal termination. This avoids stale-lock ownership inferred from a leftover file.

The lock is cooperative: every process that writes to or collects from the same store must use the protocol. Direct filesystem edits and older binaries that do not honor the lock are outside the guarantee. Network filesystems and platforms with unsuitable advisory-lock semantics must be explicitly tested or declared unsupported.

### 2. Lock ordering

The required order is lifecycle lock, then SQLite transaction. No operation may acquire the lifecycle lock while already holding a SQLite write transaction. This prevents a lock-order cycle between a collector and an attachment.

The attachment critical section includes CAS verification and the complete SQLite transaction. The collector's exclusive critical section includes the database reference snapshot and all filesystem decisions. SQLite's IMMEDIATE transaction remains responsible for serializing database writers; it does not replace the cross-resource lock.

### 3. Append-only metadata is retained

Existing artifact_objects and evidence_artifacts rows are historical records and remain append-only. Garbage collection must not delete or rewrite those rows merely to make the audit appear clean.

Physical object retirement therefore requires a separate append-only lifecycle event model and an explicit crash-recoverable state machine. The model must distinguish at least:

- candidate / scheduled for retirement;
- retirement authorized with its policy, cutoff, and reason;
- physical deletion completed;
- deletion failed or requires recovery.

The exact schema and transition rules will be specified before destructive deletion is implemented. A digest with historical evidence references is never collectible. A digest that has only an object-metadata row and no evidence links may be eligible only after the configured grace period and a fresh reference check under the exclusive lifecycle lock.

A retired digest must not silently become attachable again. Any future re-publication or restoration behavior must be an explicit lifecycle transition that preserves the audit trail.

### 4. Staging recovery is conservative

A staging entry is not stale merely because it exists or because its name resembles a temporary file. Recovery may remove an entry only when all of the following hold:

- the process holds the exclusive lifecycle lock;
- the entry is a regular file directly under the store's staging directory;
- its age is older than an explicit caller-supplied cutoff / grace period;
- the recovery plan records the exact entry and observed metadata;
- the operation rechecks the entry immediately before removal.

Unknown names, directories, symlinks, unreadable entries, and entries newer than the cutoff are retained and reported. The collector never follows symlinks outside the store.

### 5. Dry-run precedes destructive collection

The first GC implementation is a dry-run planner only. It returns a deterministic plan with candidate digest, observed metadata, reference count, eligibility reason, and blockers. The planner requires an explicit cutoff / grace period; it does not read the wall clock implicitly.

A plan is diagnostic and may become stale. A later apply operation must reacquire the exclusive lock and recompute eligibility from current SQLite state and filesystem state. It must not trust a previously saved plan as deletion authorization.

### 6. Crash recovery is an explicit operation

Recovery must be idempotent. Every destructive transition must be recoverable if the process stops between recording intent and unlinking the object, or between unlinking and recording completion. The lifecycle event state machine and reconciliation rules must be defined before enabling deletion.

The current implementation establishes shared/exclusive advisory locking and a dry-run planner. The planner uses an explicit Unix-time cutoff, considers only digest-valid objects with zero evidence references and matching metadata sizes, and reports invalid, corrupt, unreadable, referenced, too-recent, or timestamp-unavailable entries as blocked. Staging entries are reported but never scheduled. The plan is diagnostic and must be recomputed under exclusive access before any future deletion. No CAS objects, staging files, or historical SQLite rows are deleted.

## Consequences

### Positive

- A collector cannot race a cooperating put or attach_artifact operation.
- A process crash releases the advisory lock without requiring stale lock-file cleanup.
- SQLite history remains append-only and auditable.
- GC decisions become reproducible inputs rather than implicit wall-clock behavior.
- Dry-run plans can be inspected without risking evidence loss.

### Trade-offs

- Every CAS writer and attachment pays the cost of lock acquisition.
- The protocol is cooperative and cannot protect against direct filesystem mutation or non-cooperating older processes.
- Exclusive collection can temporarily block artifact publication and attachment.
- Cross-platform and filesystem behavior must be validated before claiming support.
- Destructive GC requires additional schema, state-machine, recovery, and adversarial tests.

## Implementation sequence

1. Add a cross-platform advisory-lock abstraction and coordinate put, attach_artifact, inventory, and audit.
2. Test same-process and multi-process exclusion, lock release after child-process termination, and lock ordering.
3. Add a deterministic dry-run GC planner with explicit cutoff and no mutation.
4. Specify and implement append-only retirement events and an idempotent deletion/recovery state machine.
5. Enable deletion only after crash-window, concurrency, and recovery tests pass.
