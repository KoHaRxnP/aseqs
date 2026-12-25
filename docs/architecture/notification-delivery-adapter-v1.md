# Notification Delivery Adapter Protocol v1

**Status:** Protocol contract, bounded subprocess host, and outbox-backed single-item dispatcher implemented; provider integrations and a production credential store are not implemented.

## 1. Boundary

A notification adapter performs one provider delivery for one durable outbox claim.
It is not allowed to plan alerts, modify assessments, or make merge/release
decisions. ASEQS owns intent identity, leases, retry scheduling, and durable
attempt history. The adapter owns provider-specific request formatting and
transport.

The protocol is a subprocess interoperability boundary, not a sandbox. A future
host runner must enforce process isolation, timeout, output bounds, a cleared
environment, and explicit executable/argument configuration. Adapter code may
otherwise inherit the host user's filesystem and network permissions.

## 2. Transport and framing

- One process per delivery attempt.
- UTF-8 JSON Lines over stdin/stdout.
- Exactly one request line and exactly one response line in v1.
- stdout is protocol data only; any extra line or trailing non-whitespace output
  is a protocol error.
- stderr is diagnostic-only and is never parsed or persisted as delivery status.
- The host rejects non-zero exit, timeout, missing/extra response, malformed
  JSON, oversized output, or mismatched response metadata.
- The host must not put secrets in argv or environment variables.

## 3. Request

The request includes protocol/version, correlation ID, configured adapter ID,
stable intent ID, attempt number, channel, destination ID, opaque endpoint
reference, immutable envelope and its digest.

The idempotency_key is exactly the stable intent digest. Provider adapters must
use it when the provider supports idempotency. Re-delivery after an uncertain
network result is possible; delivery is at-least-once, not exactly-once.

Credential material is runtime-only. The host resolves endpoint_ref through
an explicitly injected credential resolver and sends resolved values only in
the private stdin request. The resolver receives a
NotificationCredentialRequest containing endpoint_ref, channel,
destination_id, and configured adapter_id. Implementations must authorize the
complete context rather than treating endpoint_ref as sufficient authority.
Credential values must not enter outbox payloads, CAS, command-line arguments,
environment variables, diagnostics, traces, or durable attempt records. The
adapter receives only the credentials needed for its configured destination.
No provider-specific production credential-store integration is included.
The library includes a configured resolver that joins exact-scope bindings to
a `NotificationCredentialBackend`, plus an owned
`ProcessConfiguredNotificationCredentialResolver` factory on
`NotificationRuntimeConfig`. The factory joins exact-scope bindings to the
runtime-configured registry of trusted process specifications and checks
authorization before starting the selected backend process. Tests verify that
unauthorized requests are rejected before backend invocation.

## 4. Response

The response must echo protocol/version, message_type=result, correlation ID,
configured adapter ID/version, intent ID, idempotency key, and channel.

The result is one of:

- delivered: optional bounded provider receipt.
- retryable_failure: a lowercase machine-readable error code and a retry
  delay hint from 1 to 86,400 seconds.
- permanent_failure: a lowercase machine-readable error code.

Free-form provider error messages are intentionally excluded. They commonly
contain request fragments, addresses, tokens, or other sensitive material.
ASEQS stores only validated machine codes for adapter failures. A retry delay
is a hint; the host remains responsible for applying its retry policy and
computing the absolute retry timestamp.

## 5. Validation

The protocol contract implementation validates:

- protocol name/version and response message type;
- exact correlation, intent, idempotency-key, and channel binding;
- configured adapter identity and version;
- machine-code syntax and bounded retry hints;
- bounded, restricted provider receipt syntax.

The process host must additionally validate exit status, framing, UTF-8,
JSON parsing, stdout/stderr byte limits, timeout, and process cleanup.

## 6. Authority and security

- Adapter output is untrusted input.
- An adapter cannot change the target intent or destination.
- A response is only a candidate delivery result until validated and committed
  through complete_notification_delivery.
- Credentials are never persisted by this protocol.
- A subprocess is not a security sandbox; OS-level restrictions are required
  before running untrusted adapters.
- Notification success/failure never changes Assessment, Gate, merge, or
  release authorization.

## 7. Current implementation boundary

Implemented: typed request/response contract, strict response validation,
safe machine-code outcome mapping, bounded subprocess host, injected
credential-resolver interface, outbox-backed single-item dispatcher, and unit
tests.

Not implemented: provider-specific production credential-store integration, OS sandboxing,
network provider adapters, and CLI dispatch commands. A bounded library worker
pool is implemented; it does not yet include a service manager, durable worker
supervision across process restarts, or a production credential resolver.

## 8. Subprocess host implementation

The library provides `NotificationAdapterProcessSpec`,
`NotificationCredentialRequest`, `NotificationCredentialResolver`, and
`run_notification_adapter`. The resolver request binds the opaque endpoint
reference to the channel, destination ID, and configured adapter ID so a
backend can enforce destination and adapter scoping. Runtime configuration
offers exact-scope credential bindings to opaque backend references; the
mapping layer does not implement a backend or provide workload identity. The host requires an
absolute executable and working-directory path, clears the inherited
environment, applies only explicitly configured non-secret variables, sends
one bounded JSONL request on stdin, and accepts one bounded JSONL response
on stdout. stderr is drained and counted but its contents are discarded.
Credential resolution is injected through a trait and bounded before use.
Runtime configuration can map the exact four-part scope
(`endpoint_ref`, `channel`, `destination_id`, `adapter_id`) to an opaque
backend reference. Duplicate scopes, unknown channel adapters, and
destination/adapter mismatches are rejected; there is no wildcard or
endpoint-only fallback. The `ConfiguredNotificationCredentialResolver` and
owned `ProcessConfiguredNotificationCredentialResolver` both perform this
exact-scope lookup before calling a `NotificationCredentialBackend`; an
unmatched scope never reaches the backend process. The backend process receives both the opaque backend reference and original
request and remains responsible for workload identity, backend-side
authorization, retrieval policy, and safe failure behavior. The runtime
configuration validates every binding against a preconfigured backend process
entry; older configurations without backend entries remain valid only when
they have no credential bindings. The
resolver error type distinguishes permanent missing/denied/invalid responses
from explicitly retryable backend unavailability and timeout. Only the latter
are translated to retryable delivery outcomes; provider error text is never
persisted. This mapping does not itself authenticate to a secret manager.
The response is validated before a typed delivery outcome is returned; callers
must still commit that outcome through the outbox API while the lease is valid.

On Unix, the host creates and terminates a dedicated process group. On
Windows, the host creates a Job Object with
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, assigns the direct child, and closes or
terminates the job on completion, timeout, or error. This also terminates
descendants that remain in the job and keep inherited output pipes open.

The standard library does not expose a suspended primary thread handle for
`Command`, so assignment occurs immediately after process creation. A child
could theoretically create a descendant in the brief interval before job
assignment. Job Objects improve process-tree cleanup but do not provide a
race-free sandbox or OS-level restriction of filesystem and network access.
This host is not suitable for untrusted adapters without additional isolation.


## 9. Outbox dispatcher

The library exposes `dispatch_one_notification`, which claims at most one due
outbox item, selects a configured process specification by channel, invokes
one adapter process, and commits the validated result through
`complete_notification_delivery`. The caller supplies the worker ID and
current Unix timestamp; the dispatcher does not read the system clock.

Before claiming work, the dispatcher validates every configured adapter
specification and requires the lease budget to exceed its timeout by a small
completion margin. The dispatcher applies a bounded retry policy. Adapter-provided retry hints are
used only after protocol validation; process-level transient failures use a
deterministic exponential delay capped at one hour. Configuration and protocol
failures become permanent failures. Once the configured maximum attempt count
is reached, a retryable failure is converted to a permanent failure. All
persisted error messages are fixed machine-readable codes, not provider text.

The outbox claim records an immutable delivery-start event before returning.
Completed attempts are separately appended and linked to the exact start
record. A process crash therefore leaves a visible start without a completion;
the lease can expire and a later worker receives a new attempt number.

This API dispatches only one item per call. It does not run a background loop,
provide a CLI, configure a production secret manager, or install provider
adapters. Callers must supply an explicit channel-to-process registry and a
credential resolver. Notifications remain at-least-once, and the stable intent
ID remains the provider idempotency key.

### Ambiguous delivery and provider idempotency

A process exit, timeout, host crash, or storage failure after the provider has
accepted a request can leave ASEQS without a durable completion even though the
external side effect occurred. The next attempt is therefore allowed to invoke
the adapter again. ASEQS cannot atomically commit a local SQLite transaction
together with an unrelated provider's remote operation, so it cannot promise
exactly-once external delivery.

The adapter receives the same `idempotency_key` on every attempt for one
intent; it must not replace that value with an attempt ID, correlation ID, or
new random key. When the provider supports idempotency, the adapter must pass
this stable key through the provider's documented idempotency mechanism and
handle a repeated request by returning the original logical result/receipt
rather than creating a second side effect. If the provider has no suitable
idempotency facility, duplicate external effects remain possible and must be
treated as an explicit integration limitation.

The integration test
`retry_after_external_acceptance_reuses_stable_idempotency_key` simulates the
ambiguous boundary: the first adapter invocation records a provider-side effect
and exits before returning a response; the retry receives the same intent key,
recognizes the prior effect, and returns success without applying it again.
This validates ASEQS's stable-key contract and the adapter behavior required
for deduplication; it does not establish that any real provider supports or
honors idempotency.


## 10. Outbox inspection

The CLI exposes `aseqs notification outbox [--limit N]`. It lists the current
project's oldest outbox entries first, with a bounded limit (1–1,000). The
summary deliberately omits `endpoint_ref`, lease tokens, lease owners,
credentials, and provider diagnostics. Before returning each row, storage
re-parses the canonical intent and verifies its content digest and identity.
This is an inspection command only; it does not claim, retry, or dispatch work.


## 11. Unified delivery history

The storage API `list_notification_delivery_history(intent_id)` joins the
append-only delivery-start ledger with the append-only completion ledger in
attempt-number order. Each history entry contains the original start record
and an optional completion record.

A missing completion is represented as `completion: null`. It means only
that ASEQS has no durable completion for that claimed attempt: the adapter may
not have started, may have been interrupted, or may have delivered remotely
without the host persisting the result. It must therefore be treated as an
unknown outcome, never inferred to be a delivery failure or success. A later
lease reclaim creates a new attempt number and does not rewrite the earlier
entry.

The join verifies both ledgers' canonical payload digests and checks that each
completion binds to exactly one start with matching intent, attempt number,
and start timestamp. Orphan completions and mismatched bindings are rejected.
The API does not expose credentials, endpoint references, lease tokens, or
provider diagnostics.


The CLI exposes `aseqs notification history --intent <intent-id>` for this
joined history. The output preserves missing completions as null rather than
collapsing them into a failure classification.

## 12. Audited dead-letter requeue

A dead-lettered intent can be requeued only through an explicit operator action.
`requeue_dead_letter_notification` requires a stable event ID, actor label,
non-empty reason, and caller-supplied Unix timestamp. The actor label is an
operator assertion, not an authenticated identity. In one SQLite transaction,
ASEQS verifies the canonical outbox intent and digest, requires
`status = dead_letter`, appends an immutable requeue event containing the prior
attempt count, and returns the outbox projection to `pending` at the supplied
time. Existing delivery starts and completions remain untouched; the next claim
continues with the next attempt number. Requeue never infers or repairs an
unknown attempt outcome.

Reusing the same event ID with identical intent, actor, reason, and timestamp is
idempotent, including after the outbox has been requeued. Conflicting reuse is
rejected. A different event ID cannot requeue an intent that is not currently
dead-lettered. The append-only audit is available through
`list_notification_requeue_events` and
`aseqs notification requeue-history --intent <intent-id>`.

The CLI action is explicit:
`aseqs notification requeue --intent <intent-id> --event <nre_uuid> --actor <label> --reason <text> --at <unix-seconds>`.
No wall clock is read by the storage operation. The caller must retain the event
ID to safely retry an interrupted command.


## 13. Bounded background worker pool

The library exposes `run_notification_workers` with a validated concurrency
bound (1–32), a bounded idle polling interval, a shared shutdown signal, and an
injectable clock. Every worker opens and owns a separate SQLite connection to
the same database; workers coordinate only through the transactional outbox
claim operation and its leases. This avoids sharing a connection across
threads and preserves the existing claim/start-ledger transaction boundary.

Shutdown is observed between dispatch iterations and wakes idle workers
immediately. A worker that has already passed its shutdown check may still
enter the claim path; shutdown is therefore cooperative, not a strict
cross-thread barrier against a claim racing with the signal. The pool waits for
in-flight dispatches to complete or reach their adapter timeout before joining
workers. If a worker fails or panics, the pool signals shutdown, prevents
subsequent iterations, and joins the remaining workers before returning an
error. The report contains aggregate worker, completed-delivery, and empty-poll
counts.

Tests cover immediate wake-up of idle workers, an already-requested shutdown
that performs no clock reads or dispatch polls, and worker clock failure
propagation with pool-wide shutdown. These tests exercise lifecycle behavior;
they do not replace an integration test with real provider adapters.

The system clock is injected through `NotificationWorkerClock`; tests use a
fixed clock. The production `SystemNotificationWorkerClock` is an explicit
adapter at the worker boundary. Dispatch and storage continue to receive
timestamps as arguments. Each worker retains the dispatcher lease-budget
validation, and SQLite connections use the configured busy timeout and WAL
mode.

This is an in-process worker pool, not a daemon or service manager. It has no
automatic restart after process termination, cross-process leader election,
lease renewal, or CLI startup command. A process crash leaves its immutable
start record and lets the lease expire; a later worker can reclaim the item.
Delivery remains at-least-once, and an in-flight external send may have
succeeded even if the local completion was not committed.


## 14. Notification runtime configuration

The CLI exposes a validation-only command:

`aseqs notification validate-config --config <notification-runtime.json>`

The version-1 JSON document uses `schema_version: 1` and contains:

- `worker_id_prefix`: stable operator-selected prefix for per-worker IDs;
- `concurrency`: bounded worker count (1–32; default 2);
- `idle_poll_interval_ms`: bounded idle poll interval (10–60,000; default 1,000);
- `lease_seconds`: delivery lease duration (1–86,400; default 305);
- `max_attempts`: retry ceiling (1–12; default 12);
- `adapters_by_channel`: channel-keyed `NotificationAdapterProcessSpec` objects.

Unknown JSON fields are rejected at both the runtime-config and nested adapter-spec levels. Adapter executable and working-directory paths must be absolute, process limits are bounded, channel identifiers are validated, and the lease must exceed each configured adapter timeout by the dispatcher completion margin. The validation output contains only worker settings and channel names; it never echoes adapter arguments or environment values.

This command does not launch workers, resolve credentials, claim outbox records, or contact providers. Environment entries in adapter specifications are explicitly non-secret configuration. Credentials remain the responsibility of a `NotificationCredentialResolver`. The runtime config can now construct an owned process-isolated resolver, but it still does not provide a concrete production secret-store backend or workload identity. It is therefore not a complete deployable notification service configuration.


## Operator review ledger

ASEQS records operator review decisions separately from delivery attempts and
dead-letter requeue events. Each review event is bound to one immutable
notification delivery start by `intent_id`, `start_id`, and
`attempt_number`. The store verifies that all three values identify the same
persisted start before accepting the event.

The supported decisions are:

- `investigating`
- `deferred`
- `retry_approved`
- `resolved`

Review events are append-only, use canonical JSON and a SHA-256 payload digest,
and are listed in insertion order. Reusing an event ID with identical content
is idempotent; conflicting content is rejected.

A review decision is an audit annotation, not a delivery state transition.
In particular, `retry_approved` does not change the outbox, clear a lease,
schedule a retry, authorize credential access, or initiate an adapter. An
operator must use the separate, explicit delivery/requeue operation when an
actual state transition is intended. Review history must not be interpreted
as evidence that a provider accepted or rejected a notification.

## Project-wide notification audit

The CLI command `aseqs notification audit` scans every outbox intent belonging
to the configured project, without applying the interactive outbox/recovery
view limit. For each intent it validates the immutable delivery starts and
completions, review-event payloads and exact review targets, and requeue-event
payloads. It also verifies the canonical outbox intent payloads and digests.

The output reports counts for outbox statuses, delivery starts and
completions, incomplete delivery starts, review events and decisions, and
requeue events. The `integrity.status` value is `verified` only if the
entire scan succeeds. Any malformed payload, digest mismatch, broken delivery
history, or review event targeting a nonexistent start fails the command;
there is no partial-success integrity result.

This is a local database audit, not a claim about external provider state. It
does not infer whether a provider performed a side effect, does not change
delivery or review records, and does not authorize or initiate retries. The
scan is intentionally unbounded to avoid presenting a limit-truncated result
as project-wide; very large projects may therefore require more time and
memory.

## Recovery view correlation

The CLI notification recovery view correlates each unresolved delivery start
with review events matching the exact `intent_id`, `start_id`, and
`attempt_number`. Each recovery entry exposes:

- `recovery`: the existing recovery classification and outbox projection;
- `reviews`: all matching operator review events in append order;
- `latest_review`: the last matching review event, or `null` when none exist.

The top-level `attention` list uses the same enriched entry shape as
`entries`. Review annotations do not change the recovery classification or
attention calculation. In particular, a `resolved` annotation does not erase
an incomplete delivery start, and a `retry_approved` annotation does not make
a retry due. Operators must continue to rely on the immutable delivery history
and current outbox projection for operational state.


## Recovery triage and deterministic operator ordering

Each recovery entry now includes its age (measured from the immutable delivery
start) and a deterministic `triage` projection. Priority is classified as:

- `critical`: the current outbox projection conflicts with the incomplete
  immutable delivery history;
- `action_required`: an expired lease, due retry, or superseded unknown
  outcome has reached the configured stale-age threshold;
- `waiting`: an active lease, scheduled retry, or an item below the threshold.

The `attention` collection remains limited to stale, reviewable delivery
states. It is ordered by priority (critical first), then age (oldest first),
then immutable start ID as a stable tie-breaker. This ordering does not change
the recovery state or mutate delivery records.

The triage projection carries the latest exact-target review decision as
advisory metadata. A `retry_approved` review does not suppress an actionable
retry; `deferred` does not snooze or hide an item. A `resolved` review on an
incomplete delivery start is explicitly flagged as
`resolved_review_on_incomplete_delivery` so operators can reconcile the
annotation with the still-incomplete delivery history. Even a projection
conflict remains critical regardless of its review annotation. None of these
labels establishes whether an external provider performed the side effect.

The recovery command also emits a summary over the returned, limit-bounded
incomplete entries. It counts total entries, attention items, each triage
priority, entries without an exact-target review, latest review decisions by
category, and resolved annotations that still point to an incomplete
delivery. These are counts of recovery entries, not counts of distinct intents
or all historical attempts.

The `review_history_integrity` field reports
`verified_for_loaded_intents` only after the command has successfully loaded
and validated review history for every unique intent referenced by the
returned recovery entries. Its scope is limited to those loaded intents; it
is not a project-wide audit of review events for intents outside the current
recovery result or beyond its configured limit. Storage validation checks
canonical payload encoding, event identity, and the stored SHA-256 digest. A
validation error fails the command rather than producing a misleading partial
integrity status.

### Outbox projection consistency audit

The project-wide audit also compares each mutable outbox projection with its
immutable delivery history. It checks that the projected attempt count matches
the number of persisted starts; incomplete starts are classifiable against the
current status and lease/retry fields; terminal statuses agree with the latest
completion outcome; delivery timestamps agree with successful completion
timestamps; retry timestamps agree with retryable completions; and a
dead-letter requeue is reflected by its matching requeue event.

The audit reports `integrity.outbox_projection = consistent` when no
projection conflicts are found, or `conflicts_found` with
`integrity.status = issues_found` and a `projection_conflict_count` when
the records are individually readable but their current projection disagrees
with the history. The count is the number of affected intents, not the number
of individual mismatched fields; one intent contributes at most one conflict
even when multiple projection checks fail. Corrupt or unverifiable ledger
records still fail the command rather than being downgraded to semantic issues.

This comparison is a local consistency check, not proof of provider-side
acceptance or rejection. In particular, an incomplete delivery start remains
an unknown external outcome even when its outbox projection is internally
consistent. The audit is read-only and never repairs a projection, clears a
lease, or triggers a retry.

### Notification ledger integrity chains

The project-wide audit also verifies four table-global integrity chains:
delivery starts, delivery completions, dead-letter requeue events, and
operator review events. Each chain binds the prior digest, ledger identifier,
table-local `inserted_sequence`, stable event identifier, and the event's
validated canonical payload digest. A checkpoint stores the event count, last
observed sequence, and chain head. Sequence values are not required to be
contiguous.

Every append updates its event row and checkpoint in the same SQLite
transaction. The audit recomputes each complete ledger chain and compares it
with its checkpoint; it validates all rows in these ledgers, including rows
outside the current project, because each chain is table-global. The output
includes `integrity.ledger_chains`,
`integrity.ledger_chain_scope`,
`integrity.ledger_chain_baseline`,
`integrity.ledger_chain_historical_completeness`, and
`integrity.ledger_chain_event_count`.

Migration v24 initializes the checkpoints from the rows present at migration
time after validating their payloads and duplicated SQL columns. Therefore,
the baseline detects subsequent row-level deletion or alteration when the
checkpoint is preserved, but it cannot establish whether records were deleted
before v24 was installed. The checkpoint resides in the same SQLite database:
an actor able to rewrite both ledger rows and checkpoints can rewrite the
chain. External checkpoint anchoring is not implemented.

A successful chain verification is evidence of consistency relative to the
v24 baseline and the stored checkpoints. It is not proof of historical
completeness before that baseline, resistance to whole-database rewriting, or
the outcome of an external provider operation.
