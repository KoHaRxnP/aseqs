# Roadmap

This roadmap is outcome-driven. A checkbox means the artifact or behavior exists and has been inspected; it does not imply that a later runtime capability is complete.

## Phase 0 — Foundation and technical contract

- [x] Establish mission, scope, and non-goals.
- [x] Define initial product requirements and acceptance scenarios.
- [x] Define logical architecture and trust boundaries.
- [x] Define core domain concepts and gate semantics.
- [x] Select the Rust native CLI baseline.
- [x] Select SQLite metadata persistence and content-addressed artifact storage.
- [x] Define versioned JSON interchange, UUIDv7 identifiers, timestamps, and digest conventions.
- [x] Define subprocess/JSONL adapter direction and its security limitations.
- [x] Specify deterministic policy evaluation and gate aggregation.
- [ ] Review the complete baseline against implementation-level edge cases.
- [x] Add schema fixtures and automated schema compatibility validation.

## Phase 1 — Deterministic assurance core

- [x] Establish Cargo project, stable Rust toolchain, formatting/lint policy, and CI workflow.
- [x] Implement UUIDv7-validated project/revision value objects, including validated deserialization.
- [x] Implement requirement, constraint, assumption, and requirement-to-verification traceability types with UUIDv7 prefix enforcement and dangling/duplicate-link validation.
- [x] Implement verification evidence and independence-level domain types.
- [x] Implement policy types and initial semantic validation.
- [x] Implement pure deterministic obligation and gate evaluator.
- [x] Implement assessment and stable reason-code output.
- [x] Implement RFC 8785 canonical JSON serialization, validated SHA-256 digest values, deterministic assessment-output digests, and versioned normalized-input digests.
- [x] Add unit, property, and adversarial policy tests for core precedence and evidence eligibility.
- [ ] Demonstrate all initial acceptance scenarios from FR-001 through FR-041.
- [x] Validate all interchange schemas against Draft 2020-12 in automated tests (meta-schema and offline compilation).

**Current vertical slice:** the domain layer models requirements, acceptance criteria, constraints, assumptions, and explicit requirement-to-verification links. Traceability validation enforces canonical lowercase UUIDv7 identifiers with `req_`, `cst_`, and `asm_` prefixes, and rejects duplicate identifiers/links and dangling requirement or obligation references. Policy validation enforces `pol_` and `gat_` identifiers, schema-compatible requirement/constraint/assumption obligation IDs, and `act_` activity IDs. In-memory policy evaluation rejects missing, wrong-project, stale-revision, disallowed-activity, and insufficient-independence evidence. A qualifying failure cannot be cancelled by an unrelated pass. Only an explicitly validated superseding record with a reason can replace its predecessor as active evidence; the assessment retains an `EVIDENCE_SUPERSEDED` reason for the historical record. Missing evidence remains inconclusive. Evidence-set validation checks canonical IDs, duplicate records and obligation references, revision-knowledge consistency, and explicit, scope-preserving, non-branching supersession chains. RFC 8785 canonical JSON serialization and SHA-256 digests are implemented with known-answer and key-order-independence tests. Both assessment-output and versioned normalized-input digests are available. Evidence is sorted by ID before hashing and evaluation, making results independent of evidence arrival order. The normalized-input digest covers the project/revision, full normalized policy, and evidence records, but does not yet include external artifact bytes or the evaluator binary. The three published interchange schemas are checked against the Draft 2020-12 meta-schema and compiled offline with format validation enabled. CI is configured to run formatting, Clippy, and tests; the workflow must complete successfully before the slice is considered CI-verified.

**Exit:** the evaluator produces reproducible, explainable assessments from in-memory normalized inputs without network access or persistence.

## Phase 2 — Local persistence and CLI

- [x] Implement SQLite schema and checksummed migrations.
- [x] Implement in-memory append-only evidence-set validation, including unique IDs, explicit supersession reasons, predecessor existence, scope compatibility, single-successor history, and cycle rejection.
- [x] Persist evidence append-only in SQLite with transactional uniqueness and supersession constraints.
- [x] Implement content-addressed artifact writes, reads, deduplication, and digest verification.
- [x] Add caller-approved GC execution with fresh-plan recomputation, per-stage revalidation, and per-digest outcomes.
- [x] Persist append-only GC approval and revocation events bound to exact plan/candidate snapshots.
- [x] Consume approval-ledger records in GC execution and establish a durable deletion-authorization commit before unlink.
- [ ] Integrate audit evidence, operator reporting, and automatic maintenance scheduling into a complete GC workflow.
- [x] Implement read-only CAS/SQLite integrity audit with explicit orphan, missing, corrupt, invalid-path, and staging findings.
- [x] Persist immutable artifact metadata and evidence-to-artifact references in SQLite.
- [x] Add store-scoped advisory shared locking for CAS publication, reads, inventory/audit snapshots, and artifact attachment through SQLite commit.
- [x] Add exclusive maintenance locking and deterministic dry-run GC planning with explicit cutoff and no mutation.
- [x] Add append-only artifact retirement journal and verified candidate recording.
- [x] Add deletion-intent authorization with a fresh exclusive-lock eligibility check and prevent reattachment after retirement begins.
- [x] Add authorized physical CAS collection, append-only failure/completion events, and idempotent recovery for the unlink-before-journal-commit crash window.
- [x] Add explicit startup reconciliation for authorized-but-unfinished artifact retirements.
- [x] Add conservative staging recovery for old canonical UUIDv7 temporary files.
- [x] Add child-process abort coverage for the unlink-before-completion-event crash window in both the journal collector and approval-ledger executor.
- [x] Inject completion-transaction failure and verify ledger-backed startup recovery from the durable deletion-authorization event.
- [x] Add approved GC orchestration and stale-plan rejection tests.
- [ ] Add process-kill fault injection across every retirement transition and failure mode, plus automatic startup scheduling.
- [x] Specify the coordinated artifact lifecycle, advisory-lock protocol, conservative staging recovery rules, and staged GC implementation sequence (ADR-0009).
- [x] Specify the append-only retirement journal and crash-recovery state machine (ADR-0010).
- [x] Implement local project initialization and logical revision registration.
- [x] Implement Git HEAD and deterministic worktree source capture, append-only SQLite binding, and `revision capture` CLI command.
- [x] Add two-pass capture stability checks that reject inconsistent observations (not an atomic filesystem snapshot).
- [x] Implement recursive Git submodule identity with fail-closed validation, recursive dirty/untracked capture, pinned-HEAD checks, and v3 path-sorted manifest records with unresolved LFS pointer classification (ADR-0014, ADR-0015).
- [x] Specify recursive submodule identity, nested-worktree coverage, v3 manifest semantics, race limitations, and implemented acceptance coverage (ADR-0014).
- [x] Identify canonical Git LFS v1 pointer files as unresolved inputs in workspace manifest v3, without hydration or network access (ADR-0015).
- [x] Import normalized domain-JSON evidence batches after validating them against the complete stored evidence history.
- [ ] Support versioned external evidence interchange-envelope import and export.
- [x] Materialize captured source files and symlink targets into CAS from the same capture traversal; persist an immutable manifest and bind it to the revision (ADR-0016).
- [x] Verify immutable materialization manifests and all recursively referenced CAS objects without consulting the original worktree.
- [x] Reconstruct a source tree from the revision-bound manifest and CAS only, preserving file bytes, symlink targets, executable representation, unresolved LFS pointers, and recursively captured submodule content.
- [x] Add a CLI command to reconstruct a captured revision into a new destination and require a verified materialization before CLI assessment.
- [x] Implement initial assess and report CLI commands with persisted, integrity-checked report retrieval.
- [x] Require a captured source identity for CLI assessments and bind its digest into the versioned assessment input digest and append-only assessment-source link.
- [ ] Define stable machine-readable CLI exit codes and structured diagnostics.
- [x] Add file-backed SQLite reopen, append-only, migration-integrity, and assessment round-trip tests.
- [x] Add a CLI integration test covering initialization, revision registration, Git-backed source capture, assessment, report retrieval, and duplicate initialization rejection.
- [x] Implement bounded deterministic verifier execution with explicit environment, timeout, output retention, CAS artifacts, and source-materialization binding.
- [x] Implement sequential verifier plans with traceability scope, fail-fast/not-run reporting, partial Evidence persistence, canonical plan digests, and aggregate resource ceilings.
- [x] Persist append-only verifier plan-run manifests and ordered start/invocation/finalization events, binding completed events to verifier executions and Evidence.

**Current persistence and CLI slice:** SQLite stores project/revision identities, immutable policy versions, canonical evidence payloads, assessments, and assessment-to-evidence links. Checksummed migrations fail closed on unknown, missing, or modified migration history. Evidence writes validate the full stored supersession history inside an IMMEDIATE transaction; unique indexes, foreign keys, and append-only triggers enforce storage invariants. Evidence payload digests are checked on load. Assessment persistence binds policy, normalized-input, and output digests, and recomputes all three integrity scopes on load. File-backed reopen and adversarial immutability tests pass. The filesystem artifact store writes immutable SHA-256-addressed objects using staged writes and no-clobber publication; reads verify bytes against the requested digest. Read-only artifact inventory and SQLite/CAS integrity audit report referenced, unreferenced, missing, corrupt, size-mismatched, invalid-path, unreadable, and invalid-metadata findings, along with staging entry names. The audit never deletes data. The initial CLI now creates a local project database and CAS directory, registers opaque logical revision IDs or captures Git-backed source revisions, accepts normalized Rust-domain policy/evidence JSON, validates an evidence batch against the existing project history, persists an assessment, and reloads it with integrity checks. The `revision capture` command now records the Git HEAD, dirty state, and deterministic SHA-256 worktree manifest in an append-only `revision_sources` table using migration 6. The v3 manifest covers tracked and non-ignored untracked regular files and symlinks plus recursively pinned Git submodules, and explicitly classifies canonical Git LFS pointer files as unresolved inputs. Gitlinks are discovered from the index, initialized worktrees must match the pinned commit, and nested submodules are captured recursively. The top-level `.aseqs` directory and Git metadata are excluded; nested repositories retain their own `.aseqs` paths. Special files, non-UTF-8 paths, uninitialized submodules, and mismatched gitlink HEADs fail closed. Source identity is bound atomically to a newly registered revision; the same revision cannot be rebound to different source content. Capture performs two complete observations and rejects mismatches, detecting many concurrent-write races; it is still not an atomic filesystem snapshot and cannot detect every change-and-restore race. Resolved Git LFS objects, non-UTF-8 paths, and ignored build inputs remain outside the source-capture contract. Recursive capture remains a two-pass observation rather than an atomic filesystem snapshot. Migrations 7 and 8 add an append-only assessment-to-source binding and a required-binding marker. CLI assessments now require a captured source identity; their `aseqs-assessment-input/v2` digest includes the source digest, and report loading revalidates the binding against the stored revision source. Legacy library-level unbound assessments remain readable with the v1 input-digest contract, but the CLI does not create new ones. The CLI still does not consume the published interchange envelopes, execute adapters, or provide stable machine-readable exit codes. Integration of audit evidence into assessments, automatic startup/maintenance scheduling, comprehensive process-kill fault injection across all transition windows, import/export, and a complete operator-facing maintenance workflow remain open. Durable GC approvals are consumed by `execute_artifact_gc_approval`. It holds the exclusive CAS lifecycle lock across validation, a committed deletion-intent transaction, physical unlink, and a separate outcome transaction; the durable intent survives a crash or outcome-commit failure. The older digest-list executor remains a caller-authorized compatibility path. The append-only retirement journal records candidates, deletion intent, completion, and failure without deleting historical SQLite metadata. The dry-run planner requires an explicit Unix-time cutoff, takes exclusive lifecycle access, and never deletes objects or staging entries. The database triggers are not protection against a privileged local actor editing the database file directly; SHA-256 is not a signature.

**Exit:** a developer can assess a local project end-to-end and reproduce the result from exported inputs.

## Phase 3 — Verification adapters

- [ ] Implement adapter manifest and capability validation.
- [ ] Implement subprocess lifecycle, timeout, cancellation, and output bounds.
- [ ] Implement JSONL protocol v1 request/response validation.
- [ ] Implement one reference test-runner adapter.
- [ ] Add adapter contract and hostile-output tests.
- [ ] Add static-analysis and build adapters.

**Exit:** adapter failures and malformed outputs cannot become passing evidence.

## Phase 4 — Specification and architecture intelligence

- [ ] Add requirement ambiguity and contradiction analysis.
- [ ] Add acceptance-criteria quality checks.
- [ ] Add requirement-to-verification gap analysis.
- [ ] Add architecture boundary and dependency conformance.
- [ ] Separate advisory model findings from deterministic facts.
- [ ] Evaluate precision, recall, false-positive cost, and usefulness.

**Exit:** analysis is useful and measurable; model outputs remain proposals until validated.

## Phase 5 — Independent verification

- [ ] Add test adequacy analysis.
- [ ] Integrate mutation testing.
- [ ] Integrate property-based and contract testing.
- [ ] Add differential and metamorphic checks where appropriate.
- [ ] Define independent review protocol and conflict-of-interest metadata.

**Exit:** ASEQS characterizes verification strength and limitations rather than merely counting checks.

## Phase 6 — Agent and CI integrations

- [ ] Define agent-neutral submission protocol.
- [ ] Add CI provider integrations.
- [x] Add append-only artifact GC approval and revocation records bound to exact plan/candidate snapshots.
- [x] Add ledger-backed GC execution with expiry, revocation, stale-snapshot, and unlink-boundary checks.
- [ ] Implement authenticated approval actors, role/authority policies, and durable approval workflow integration.
- [ ] Add controlled merge/release action adapters.

**Exit:** agents can complete bounded workflows while quality evaluation and action authorization remain separate.

## Phase 7 — Operational maturity

- [ ] Add multi-project support where justified.
- [ ] Define evidence retention and export policies.
- [ ] Improve performance based on measured bottlenecks.
- [ ] Complete threat modeling, security review, and hardening.
- [ ] Define compatibility and upgrade guarantees.

**Exit:** documented and tested release suitable for adoption by external projects.

## Continuous validation

ASEQS must use itself in CI as soon as the core exists. Dogfooding is a feedback mechanism, not proof of universal quality. Every phase must include tests, documentation, and a review of whether the system is solving an actual engineering problem rather than accumulating abstractions.
