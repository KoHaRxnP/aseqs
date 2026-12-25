# ASEQS

**Autonomous Software Engineering Quality System**

ASEQS is a quality and governance foundation for autonomous software engineering. It works alongside coding agents rather than replacing them. Its purpose is to make engineering outcomes independently assessable through explicit requirements, traceable decisions, reproducible verification, and evidence-backed quality gates.

> An agent's claim that work is correct is not evidence that the work is correct.

## Project status

ASEQS is under active development. The deterministic assurance core, append-only SQLite persistence, immutable content-addressed artifact storage, and a first local CLI workflow are implemented.

Implemented capabilities include:

- Validated project, revision, requirement, constraint, assumption, policy, and evidence domain types.
- Deterministic evidence eligibility and quality-gate evaluation, including explicit handling of missing, failed, inconclusive, blocked, and not-run evidence.
- Evidence supersession with scope validation and append-only history.
- RFC 8785 canonical JSON and SHA-256 input/output digests.
- SQLite persistence with checksummed migrations, append-only records, integrity validation, and assessment snapshots.
- Immutable SHA-256 content-addressed artifact storage.
- Read-only SQLite/CAS integrity audits and deterministic dry-run garbage-collection plans.
- Append-only artifact-retirement and GC approval/revocation ledgers.
- Durable deletion authorization committed before filesystem unlink, plus recovery for interrupted retirement.
- CLI commands for project initialization, opaque revision registration, Git-backed source revision capture, CAS-only source reconstruction, bounded verifier execution against reconstructed revisions, assessment, and report retrieval.
- Deterministic verifier execution records bound to activity and obligation scope, with stdout/stderr CAS artifacts and append-only Evidence persistence.
- Sequential verifier plans with canonical plan digests, fail-fast or continue-on-error behavior, explicit `not_run` entries, and per-invocation Evidence persistence.
- Immutable source materialization manifests bound to captured revisions, with recursive CAS verification for submodules, file bytes, symlink targets, executable representation, and unresolved LFS pointers.
- CI checks for formatting, Clippy, unit tests, and CLI integration tests.

The CLI is an initial local vertical slice, not yet a complete operator-facing product. The initial `init` revision and `revision add` are opaque logical IDs; `revision capture` now binds a new revision to a Git HEAD and deterministic worktree digest. The capture contract's limitations (including submodules, ignored inputs, LFS objects, and non-atomic filesystem observation) are documented. Evidence and policy inputs use the current Rust domain JSON representation; the external versioned interchange envelopes and adapter protocol are not yet wired into CLI import. Adapter execution, authenticated approval authority, automatic maintenance scheduling, and controlled merge/release integrations remain future work.

## Quick start

Build and initialize a project from the root of a Git repository:

```sh
cargo build --release
./target/release/aseqs init
./target/release/aseqs revision capture
```

Initialization creates `.aseqs/project.json`, `.aseqs/state.sqlite`, and `.aseqs/artifacts/`. The capture command creates a new source-bound revision containing the Git HEAD and a deterministic worktree digest. **Use this captured revision for assessment.** The initial revision created by `init` and revisions created by `revision add` are intentionally opaque and cannot be assessed by the CLI because they do not identify source content.

To reconstruct the exact captured source tree without consulting the original worktree, use the revision ID printed by `revision capture`:

```sh
./target/release/aseqs revision materialize \
  --revision <revision-id> \
  --destination ./aseqs-verified-source
```

The destination must not already exist. Reconstruction reads only the revision-bound manifest and CAS objects. Unresolved Git LFS pointers remain pointer files; they are never hydrated. The command emits the manifest digest and reconstruction counts as JSON.


### Incident lifecycle

List incidents and inspect their validated event history:

```sh
./target/release/aseqs incident list
./target/release/aseqs incident observations --limit 50
./target/release/aseqs incident history --incident <incident-id>
./target/release/aseqs incident acknowledge --incident <incident-id> --actor <label> --note "investigating"
./target/release/aseqs incident resolve --incident <incident-id> --actor <label> --resolution "verified fix"
./target/release/aseqs incident reopen --incident <incident-id> --actor <label> --reason "alert recurred"
```

Synchronize deterministic quality alerts from the latest persisted assessment
history. The default alert policy can be overridden with a JSON policy file:

```sh
./target/release/aseqs incident sync --history --limit 20
./target/release/aseqs incident sync --history --policy alert-policy.json
```

Synchronization opens new incidents and reopens resolved incidents when their
stable alert fingerprints recur. Existing active incidents are reported without
adding duplicate lifecycle events. Every synchronization also records an
immutable alert observation containing the exact assessment-history window,
the alert-policy snapshot, and its digest. Repeating the same synchronization inputs is idempotent;
a changed history or policy produces a new observation. Use
`incident observations` to inspect this history. Actor labels are audit
metadata supplied by the caller, not authenticated identities.

The Rust library also exposes deterministic notification planning and a
durable SQLite outbox API. Applications can enqueue intents, claim due work
with bounded leases, record delivered/retryable/permanent outcomes, and inspect
the immutable delivery-attempt history. This API does not send network
requests or resolve destination secrets; provider adapters remain an explicit
integration boundary. Delivery is at-least-once, so adapters should use the
intent digest as a provider idempotency key when supported.

Inspect the current project's delivery state and unresolved attempts with:

```sh
./target/release/aseqs notification outbox --limit 100
./target/release/aseqs notification recovery --at <unix-seconds>
./target/release/aseqs notification audit
```

The recovery command requires an explicit evaluation timestamp. It correlates
incomplete delivery starts with exact-target operator review events and
classifies them against the current outbox projection; review annotations do
not authorize or trigger retries. The project-wide audit validates every
outbox intent for the configured project, its delivery/requeue/review history,
and the consistency of the mutable outbox projection.

The audit also verifies four table-global notification ledger integrity
chains (delivery starts, delivery completions, requeues, and reviews). These
chains cover all rows in those ledgers, including rows outside the current
project, because their sequence numbers and checkpoints are table-global.
Migration v24 establishes the initial checkpoint baseline from the rows
present at migration time. It detects subsequent row-level loss or mutation
when the checkpoint is preserved, but does not prove completeness before v24
or protect against an actor rewriting both ledger rows and checkpoints in the
same SQLite database. External checkpoint anchoring is not implemented.

Notification audit is read-only and does not contact providers, infer
provider-side outcomes, repair records, or initiate retries. Delivery remains
at-least-once; an incomplete attempt can represent an unknown external
outcome even when the local ledger and outbox projection are internally
consistent. Provider adapters should forward the stable idempotency key when
the provider supports it.

### Run a verifier against a captured revision

Create a verifier specification JSON file. The executable must be an absolute path;
arguments are passed directly (not interpreted by a shell), and only explicitly
listed environment variables are provided to the child process:

```json
{
  "id": "project.unit-tests",
  "version": "1.0.0",
  "executable": "/absolute/path/to/test-runner",
  "arguments": ["--all"],
  "environment": {},
  "timeout_ms": 120000,
  "max_stdout_bytes": 1048576,
  "max_stderr_bytes": 1048576,
  "scope": "Run the project's unit test suite",
  "limitations": ["Does not establish production runtime behavior"]
}
```

Invoke it with the captured revision and explicit traceability scope:

```sh
./target/release/aseqs verifier run \
  --revision <revision-id> \
  --spec verifier.json \
  --activity <activity-id> \
  --obligation <requirement-or-constraint-or-assumption-id>
```

Repeat `--obligation` to bind one execution to multiple obligations. Optional
`--supersedes` and `--supersession-reason` must be supplied together when
correcting an earlier Evidence record. The command reconstructs the source from
the immutable CAS materialization into a temporary workspace; it does not execute
against the caller's current worktree. The resulting execution and Evidence are
persisted together, and the JSON result includes their identifiers and digests.

This process runner is bounded but is **not an OS sandbox**: the verifier retains
the host user's filesystem and network permissions, and the reconstructed source
tree is writable during execution. Use only trusted verifier executables until
platform-specific isolation is implemented. A timeout or process launch failure
is recorded as inconclusive, never as a pass.

### Coordinate multiple verifiers

A plan JSON file contains an ordered list of invocations. Each invocation has its
own verifier specification, activity ID, and obligation IDs:

```json
{
  "id": "vpl_<uuid-v7>",
  "stop_on_non_pass": true,
  "invocations": [
    {
      "id": "vin_<uuid-v7>",
      "spec": {
        "id": "project.unit-tests",
        "version": "1.0.0",
        "executable": "/absolute/path/to/test-runner",
        "arguments": ["--all"],
        "environment": {},
        "timeout_ms": 120000,
        "max_stdout_bytes": 1048576,
        "max_stderr_bytes": 1048576,
        "scope": "Run unit tests",
        "limitations": ["Does not establish production runtime behavior"]
      },
      "activity_id": "act_<uuid-v7>",
      "obligation_ids": ["req_<uuid-v7>"],
      "supersedes": null,
      "supersession_reason": null
    }
  ]
}
```

Execute the plan with:

```sh
./target/release/aseqs verifier plan \
  --revision <revision-id> \
  --plan verifier-plan.json
```

The command returns a unique `run_id`. Inspect the durable event history with:

```sh
./target/release/aseqs verifier history --run <plan-run-id>
```

The v1 coordinator executes invocations sequentially in declared order. With
`stop_on_non_pass: true`, it stops after the first workflow error or non-passing
execution and marks remaining invocations as `not_run`. Otherwise it continues
and records each workflow error without discarding prior results. Each completed
invocation persists its own immutable Evidence; a later failure does not roll
back earlier Evidence. The report includes the canonical plan digest and an
explicit result for every invocation.

Before any process starts, the coordinator enforces hard per-plan ceilings:
64 invocations, 30 minutes summed declared verifier timeouts, and 64 MiB summed
retained stdout/stderr limits. The timeout sum is not a strict plan wall-clock
deadline; setup and persistence add overhead. Output limits bound retained CAS
bytes while child streams are drained. These conservative limits are currently
fixed defaults.

Each plan execution receives a unique `vpr_` run identifier. Migrations 12–16
persist a redacted plan audit summary, the full original plan digest, target
materialization, a run start event, a separate append-only start record before
each invocation, each terminal invocation result, and a final report event.
A start record without a terminal result identifies an invocation whose outcome
is unknown after interruption; ASEQS never automatically replays it. Recovery
reports distinguish `next_invocation_started: true` (started, result unknown),
`false` (not started), and `null` (legacy run without start tracking). Argument values and
environment values are not copied into the plan summary. Completed invocation
events bind to their persisted VerifierExecution and Evidence. An unfinished
run remains inspectable after a crash and is not automatically replayed. A narrow crash window remains between
the atomic verifier Evidence commit and the subsequent plan-event append.
Parallel execution remains deferred until cancellation, global deadlines,
aggregate process-tree management, and deterministic scheduling have explicit
contracts. See [the verifier coordinator contract](docs/architecture/verifier-coordinator.md).

Prepare a policy JSON document using the current Rust `Policy` representation:

```json
{
  "id": "pol_<uuid-v7>",
  "gates": [
    {
      "id": "gat_<uuid-v7>",
      "obligations": [
        {
          "id": "req_<uuid-v7>",
          "allowed_activity_ids": ["act_<uuid-v7>"],
          "minimum_independence": "self_check",
          "require_current_revision": true
        }
      ]
    }
  ]
}
```

Prepare an evidence JSON file as an array of current `Evidence` records. An empty array is valid but leaves required obligations without evidence, so the result will not be a pass. Then run:

```sh
./target/release/aseqs assess \
  --revision <revision-id> \
  --policy policy.json \
  --evidence evidence.json \
  --out assessment.json
```

The command requires both an integrity-checked source identity and a verified immutable source materialization for the selected revision. It validates the manifest and every referenced CAS object before accepting evidence. It then validates the complete incoming evidence batch against the project's existing evidence history before appending it, and evaluates and stores an immutable assessment snapshot. The assessment input digest includes the captured source digest, and an append-only database link records the exact source identity used. Retrieve and re-verify a stored report with:

```sh
./target/release/aseqs report <assessment-id>
```

Compare two persisted assessments with:

```sh
./target/release/aseqs compare <before-assessment-id> <after-assessment-id>
```

Analyze an explicitly ordered history of at least two persisted assessments:

```sh
./target/release/aseqs trend <assessment-id> <assessment-id> [<assessment-id>...]
./target/release/aseqs trend --history
./target/release/aseqs trend --history --limit 50
```

History mode automatically selects the latest project assessments from the
SQLite append-only insertion sequence (default 20, valid range 2–1000), then
analyzes them oldest to newest. This is local database ordering, not a wall-clock
timestamp; explicit IDs remain available when a caller needs a chosen sequence.

The trend report summarizes obligation states without collapsing them into a
single score, tracks accepted Evidence independence classifications and policy
or Evidence changes, identifies recurring failed obligations, and distinguishes
single-step directional changes from consecutive sustained patterns. Assessment
order is supplied explicitly; IDs are never treated as timestamps.

The comparison loads each assessment's exact persisted policy and Evidence set,
then emits a Quality Change Explanation with gate and obligation transitions,
reason-code meanings, per-obligation Evidence dispositions, field-level policy
changes, and explicit supersession links. It classifies only clear
pass/satisfaction transitions as improvements or regressions; structural or
incomparable changes prevent an overconfident aggregate direction. If policy
and Evidence both changed, the report exposes both dimensions without claiming
a causal attribution. See [the assessment comparison contract](docs/architecture/assessment-comparison.md).

Run `aseqs help` for the command summary. Opaque revisions remain available for registration and bookkeeping, but the CLI refuses to assess them until a source identity has been captured and bound.

## Design principles

1. **Evidence over assertion** — gate outcomes cite inspectable evidence.
2. **Independent verification** — verification must not merely repeat the implementation agent's reasoning.
3. **Explicit uncertainty** — unknown, unverified, and not-applicable are distinct from pass.
4. **Traceability** — requirements, decisions, changes, tests, findings, and releases are linked.
5. **Deterministic core** — policy evaluation is reproducible and isolated from network/model inference.
6. **Agent and tool neutrality** — integrations support multiple agents, languages, build systems, and providers.
7. **Human-governable autonomy** — authority, approval, and risk limits are explicit policy.
8. **Incremental adoption** — useful verification does not require adopting every methodology or subsystem.
9. **No ceremonial engineering** — architecture and process exist to improve outcomes, not to generate documents for their own sake.

## Documentation

- [Vision and scope](docs/vision.md)
- [Requirements](docs/requirements.md)
- [Architecture overview](docs/architecture/overview.md)
- [Technology stack](docs/architecture/technology-stack.md)
- [Core domain model](docs/architecture/domain-model.md)
- [Deterministic policy evaluation](docs/architecture/policy-evaluation.md)
- [Assessment comparison](docs/architecture/assessment-comparison.md)
- [Canonical digest contract](docs/architecture/canonical-digests.md)
- [SQLite storage contract](docs/architecture/sqlite-storage.md)
- [Artifact store](docs/architecture/artifact-store.md)
- [Adapter protocol v1](docs/architecture/adapter-protocol-v1.md)
- [Quality model and gates](docs/quality/quality-model.md)
- [Interchange schemas](docs/schemas/)
- [Roadmap](docs/roadmap.md)
- [Architecture decision records](docs/decisions/)

## Initial technical baseline

- Rust stable, native CLI, modular monolith.
- SQLite via rusqlite (bundled) for structured metadata, checksummed migrations, and append-only records.
- SHA-256 content-addressed storage for large artifacts.
- Versioned JSON documents and JSON Schema Draft 2020-12.
- RFC 8785 canonical JSON for deterministic input digests.
- JSON Lines over subprocess stdio for adapter protocol v1.

See the ADRs for rationale, constraints, and trade-offs.

## Non-goals

- Replacing coding agents or IDEs.
- Claiming that a single score represents software quality.
- Treating generated tests, self-reviews, or model confidence as independent proof.
- Requiring one development methodology, programming language, or architecture style.
- Automatically merging or releasing changes without an explicitly configured authority policy.

## Development

Build with `cargo build`, run checks with `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features`. See [CONTRIBUTING.md](CONTRIBUTING.md) for engineering expectations and [the roadmap](docs/roadmap.md) for the next implementation milestone.

## License

ASEQS is licensed under the MIT License. See [LICENSE](LICENSE).
