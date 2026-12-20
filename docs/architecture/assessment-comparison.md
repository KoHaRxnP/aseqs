# Assessment comparison

ASEQS compares two integrity-checked, persisted assessment snapshots. The comparison
is deterministic and reports the dimensions that changed; it does not infer a
single causal explanation when multiple input dimensions changed together.

## Inputs

The comparison loader:

1. Loads each assessment through the normal integrity path.
2. Verifies the assessment output digest and evaluator contract.
3. Recomputes the assessment from its persisted policy and exactly the Evidence
   records linked through `assessment_evidence`.
4. Verifies policy, input, and Evidence digests and source/materialization bindings.
5. Returns the assessment, its exact policy version, and its exact linked Evidence set.

It deliberately does not use all Evidence currently stored for a project. An
assessment is compared using the immutable inputs that actually produced it.

## Reported dimensions

- Project and revision identity changes.
- Policy digest changes.
- Evidence-set additions and removals.
- Explicit supersession when a newly added Evidence record supersedes a record
  present in the earlier assessment.
- Source and materialization binding changes.
- Evaluator contract changes.
- Gate state changes.
- Obligation result changes, gate placement, accepted Evidence IDs, and whether
  reason-code/supporting-Evidence basis changed.

The Evidence delta is set-based. Evidence IDs are immutable; a correction is a
new Evidence record linked with `supersedes`, not an in-place mutation.

## Conservative classification

Gate classification only treats `pass -> non-pass` as a regression and
`non-pass -> pass` as an improvement. Transitions among non-pass gate states
are `incomparable`.

Obligation classification only treats `satisfied -> non-satisfied` as a
regression and `non-satisfied -> satisfied` as an improvement. Transitions
among `failed`, `inconclusive`, `blocked`, and `exempted` are
`incomparable`. Added and removed gates/obligations are reported as
`added` or `removed`, not silently ranked.

This avoids inventing an ordering between materially different forms of
uncertainty, blockage, failure, or exemption.

## Causality and limitations

A policy change can alter an assessment without any Evidence change. An Evidence
change can alter an assessment under an unchanged policy. If both changed, the
report exposes both flags and the per-gate/per-obligation decision deltas, but
does not claim which change caused a particular result. The report is an
explanation trace, not a causal experiment.

A change in evaluator contract is reported separately. Comparison does not
replay an older evaluator implementation; assessments whose contract cannot be
loaded by the current implementation are rejected by the normal load path.

## CLI

Compare two assessment IDs stored in the current project's `.aseqs/state.sqlite`:

```sh
aseqs compare <before-assessment-id> <after-assessment-id>
```

The command emits the structured comparison as JSON. Both IDs must refer to
persisted assessments available in the same database.

## Quality Change Explanation

The `compare` command emits a structured Quality Change Explanation. In addition
to the raw comparison, it contains:

- An overall direction (`improved`, `regressed`, `mixed`, `unchanged`, or
  `incomparable`) and counts of changed gates and obligations.
- Per-gate explanations listing the affected obligations.
- Per-obligation before/after reason codes with stable human-readable meanings.
- The exact Evidence records relevant to each obligation, including outcome,
  activity, independence, revision, accepted/rejected/superseded disposition,
  and correction metadata.
- Field-level policy differences for each changed obligation: gate placement,
  allowed activities, minimum independence, and current-revision requirement.
- Stable change-factor identifiers for policy, Evidence, source, materialization,
  evaluator contract, project, and revision changes.

The overall direction is intentionally conservative. Added or removed gates and
obligations are structural changes and are classified as incomparable rather
than silently treated as quality improvements or regressions. A report may show
unchanged decisions alongside changed Evidence inputs; in that case the decision
direction remains unchanged while the input change is still visible.

Evidence dispositions are derived from the persisted assessment's accepted
Evidence IDs and reason references. They explain how the evaluator treated the
record; they do not prove that an external verifier was correct or trustworthy.


## Quality trend analysis

The `trend` command analyzes an explicit sequence of at least two persisted
assessment IDs:

```sh
aseqs trend <assessment-id> <assessment-id> [<assessment-id>...]
aseqs trend --history [--limit 20]
```

In history mode, ASEQS selects the latest assessments for the current project
from the append-only SQLite assessment insertion sequence. The default limit is
20; valid limits are 2 through 1000. The selected subset is then returned in
insertion order, oldest to newest, so transitions remain chronological within
that database. This sequence is a local database ordering, not a wall-clock
timestamp and not comparable across database copies. If fewer than two
assessments exist, the command reports that there is insufficient history.

The caller supplies the order in explicit-ID mode. ASEQS does not sort by
UUID, revision ID, or assumed timestamps. Every snapshot is loaded through the
same integrity-checked comparison-snapshot path used by `compare`; all snapshots
must belong to the same project. The sequence may span revisions and policy
versions.

The report contains:

- Per-assessment counts of satisfied, failed, inconclusive, blocked, and
  exempted obligations. These are separate counts, not a weighted quality score.
- Per-assessment counts of accepted Evidence by recorded independence level.
  Each accepted Evidence record is counted once per assessment even when it
  supports multiple obligations.
- Pairwise transition direction and independent flags for policy, Evidence,
  revision, source, materialization, and evaluator-contract changes.
- A conservative pattern classification. Two consecutive clear improvements
  or regressions are labeled sustained; a single clear directional transition
  is labeled transient. Mixed or incomparable transitions remain mixed/volatile.
- Recurring obligation failures, including the number of failed observations,
  number of observations in which the obligation existed, latest result, and
  trailing consecutive failure count.

Only explicit `failed` results count toward recurring-failure detection.
Inconclusive, blocked, and exempted outcomes remain distinct and are not
reclassified as failures. Obligations absent from an assessment are treated as
unobserved for that assessment, not as passing or failing.

The analysis is descriptive. A sustained improvement means that the evaluator
reported clear improvement across consecutive supplied snapshots; it does not
establish that the underlying software improved because of a particular code
change. Policy, Evidence, source, revision, and evaluator changes are reported
separately but may be correlated. Independence counts reflect stored metadata,
not proof of actual independence or verifier correctness. No historical
evaluator implementation is replayed.


## Deterministic quality alerts

The public Rust API exposes `evaluate_quality_alerts`, which evaluates explicit
thresholds over a previously integrity-checked `QualityTrend`. The default
policy emits a warning after two failed observations for an obligation, raises
that alert to critical after three trailing consecutive failures, emits a
critical alert for a sustained regression pattern, and warns when three or more
policy changes occur across the analyzed transitions.

Thresholds must be non-zero. Alert output is deterministically ordered by
severity and stable alert key. Callers may disable the sustained-regression
rule or provide different thresholds. Alerts are advisory observations only:
they do not alter Assessment results, gate decisions, merge authorization, or
release authorization. They do not establish why a regression occurred.


## Quality incident lifecycle model

The `incident` module defines a deterministic projection over an ordered,
append-only incident event stream. Supported transitions are Opened,
Acknowledged, Resolved, and Reopened. Invalid transitions, duplicate event IDs,
identity changes, and empty actor/rationale fields are rejected.

An alert fingerprint identifies the stable alert class rather than its
observation counts or severity. For example, policy-churn alerts with different
counts map to the same fingerprint, allowing recurring observations to refer
to one incident. The fingerprint is not a proof that two observations share a
root cause.

Incident events are persisted in SQLite through an append-only event ledger.
Each event and its alert snapshot are canonicalized and digest-checked when
loaded. Per-incident sequence numbers are contiguous, state transitions are
validated transactionally, and the database rejects a second active incident
for the same project and alert fingerprint. The CLI exposes incident history
and lifecycle actions; alert-to-incident synchronization is available through
the incident sync command. Actor labels are caller-provided and are not
authenticated. Incident status is operational metadata and never changes
Assessment, Gate, merge, or release decisions.

### Alert observation history

Each alert synchronization records an immutable observation containing the
stable alert fingerprint, full alert snapshot, exact assessment IDs used for
the trend, the alert-policy snapshot and a digest binding those IDs and policy, observation time,
and the linked incident ID. SQLite enforces append-only storage and a unique
idempotency key of project + alert fingerprint + trend digest. Re-running sync
with the same assessment window and policy returns the existing observation;
a new assessment window or policy creates a new observation. Observation
timestamps are operational metadata and do not participate in deterministic
assessment or alert evaluation.

The CLI command `aseqs incident observations --limit 50` lists the latest
observations in chronological order. Loading verifies canonical JSON, payload
digest, row identity, assessment ownership, alert fingerprint, and linked
incident identity. The observation ledger records detections; it does not send
notifications or prove that an operator received an alert.


## Notification planning and delivery

The notification module converts an immutable alert observation plus an explicit
notification policy into deterministic, provider-neutral delivery intents.
Severity filtering and destination ordering are deterministic. Intent identity
is derived from the observation ID and stable destination ID. A destination
configuration change cannot silently create a second logical notification;
if the same intent ID is presented with different persisted content, enqueueing
rejects the conflict.

A destination contains only an opaque `endpoint_ref`; credentials and provider
secrets must remain in an external secret/configuration system and must never
be copied into ASEQS evidence or logs. Channel identifiers are provider-neutral
strings such as `webhook`, `email`, or `slack`.

The SQLite outbox and append-only delivery-attempt ledger are implemented in
migration 20. Enqueueing is idempotent, claims use bounded leases, and retryable
failures require an explicit retry timestamp. Permanent failures enter a
dead-letter state. Each completed attempt is persisted atomically with its
outbox state transition and verified on read.

Delivery is at-least-once, not exactly-once. A worker may lose its lease after
a provider accepts a request but before ASEQS records success. Provider
adapters should use the stable intent digest as an idempotency key whenever
supported. The current implementation provides persistence and worker
coordination APIs only; it does not make network requests, resolve secrets, or
authorize external delivery. Notification outcomes cannot affect Assessment,
Gate, merge, or release decisions.

## Durable notification outbox and delivery attempts

Migration 20 adds a durable SQLite outbox and append-only delivery-attempt
ledger. Enqueueing is idempotent by deterministic intent digest and verifies
the referenced immutable alert observation and versioned envelope. A delivery
worker claims one due item under an immediate transaction with a bounded lease.
Expired leases can be reclaimed; completion requires the current lease token
and expected attempt ordinal, preventing stale workers from overwriting a
newer claim.

Each completed attempt is appended with a canonical payload and digest in the
same transaction that updates the outbox projection. Retryable failures return
to pending with an explicit caller-supplied retry timestamp; permanent failures
enter a dead-letter state; successful deliveries become delivered. Delivery
attempts cannot be updated or deleted by SQLite triggers.

This is an at-least-once delivery protocol, not exactly-once delivery. A worker
can lose its lease after a provider accepts a request but before ASEQS records
success. Provider adapters should therefore pass the stable intent digest as
an idempotency key whenever supported. The outbox stores only opaque endpoint
references and does not perform network requests, resolve secrets, or authorize
external delivery. Delivery remains operational metadata and cannot affect
quality assessments or gate decisions.
