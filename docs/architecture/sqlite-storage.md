# SQLite Storage Contract

## Scope

The first persistence vertical slice is implemented by the Rust storage module. SQLite is the local transactional source of truth for project and revision identities, immutable policy versions, verification evidence, assessments, and assessment-to-evidence links.

Requirements, constraints, assumptions, findings, retention, export, and CLI workflows are not yet fully persisted. Artifact bytes are stored by the filesystem CAS; SQLite stores immutable artifact metadata and evidence-to-artifact links. Their presence in the broader domain model must not be interpreted as a completed storage implementation.

## Connection configuration

- Foreign-key enforcement is enabled on every opened connection.
- File databases use WAL journal mode and FULL synchronous durability.
- A five-second SQLite busy timeout is configured.
- SQLite remains a single-host local database. Network filesystems and multi-host shared access are out of scope.

## Migrations

Schema migrations are ordered and stored in schema_migrations with a SHA-256 checksum of the exact migration SQL. Startup verifies that applied versions are a contiguous prefix of the supported migration list and that every checksum matches. Unknown versions, gaps, or checksum mismatches fail closed; the store does not silently repair or rewrite migration history.

Each migration and its schema_migrations row are committed in one SQLite transaction.

## Append-only records

Project IDs, revision IDs, policy versions, evidence records, assessments, and assessment-evidence links are immutable after insertion. SQLite triggers reject UPDATE and DELETE operations on these records. A policy version is identified by its policy ID plus the SHA-256 digest of its canonical JSON representation, allowing a changed policy to be stored as a distinct version.

Evidence payloads are serialized using RFC 8785 canonical JSON. Their SHA-256 digest is stored separately and checked whenever evidence is loaded or used to construct an assessment. A correction is a new evidence record with an explicit predecessor and reason; a partial unique index prevents more than one direct successor.

Evidence insertion runs in an IMMEDIATE transaction. The store loads and digest-verifies the current history, validates the candidate against the full history, and inserts the new row. Foreign keys enforce project/revision/predecessor existence, while domain validation enforces scope compatibility, revision knowledge, non-branching history, and cycle rejection. Any failure rolls back the transaction.

## Assessment snapshots

An assessment can be stored only when every evidence record in its input set already exists in the database and exactly matches the supplied payload. The write transaction stores:

- the canonical policy document and policy digest;
- the assessment payload and output digest;
- the versioned normalized-input digest;
- explicit links to every evidence record in the input set;
- for materialization-bound assessments, an immutable link to the exact revision materialization digest.

On load, ASEQS re-parses the policy, evidence, and assessment; verifies the policy and evidence payload digests; recomputes the normalized-input digest from the linked evidence set; and recomputes the assessment-output digest. A mismatch is an integrity error, not a warning.

## Ordering and time

SQLite insertion sequence is storage metadata used for local ordering only. It is not a wall-clock timestamp and must not be presented as the time an external verification ran. Domain timestamps belong in versioned evidence and assessment envelopes when those models are integrated.

## Security boundary and limitations

Append-only triggers protect against accidental mutation through the normal database connection; they are not a security boundary against a local actor who can replace or edit the database file. SHA-256 detects payload changes when the recorded digest remains trusted, but is not a digital signature or a tamper-proof ledger. Stronger tamper evidence requires external anchoring, signatures, or protected storage.

Large logs and reports are not stored as SQLite blobs. Artifact bytes are written and verified by the filesystem CAS before an immutable SQLite reference is committed. A failed reference transaction can leave an unreferenced object, which is safe but consumes space. Cross-resource atomicity is deliberately not claimed; conservative garbage collection, crash recovery, backup/restore, and portable export remain future work.

## Public API

- SqliteStore::open(path) and SqliteStore::open_in_memory() initialize and verify the database.
- create_project(...) and register_revision(...) establish immutable identities.
- append_evidence(...) validates and appends immutable evidence.
- load_evidence(...) loads and verifies a project's evidence records.
- assess_and_store(...) evaluates and persists an assessment snapshot.
- load_assessment(...) verifies and reconstructs the persisted assessment.\n- attach_artifact(...) verifies an existing CAS object and appends its metadata and evidence link transactionally.\n- load_artifact_links(...) lists immutable artifact references for evidence.


## Materialization-bound assessments (migration 10)

New CLI assessments require both an integrity-checked captured source identity and an immutable source materialization. The assessment row marks this requirement, and `assessment_revision_materializations` records the exact manifest digest evaluated. An insert trigger checks the assessment project/revision and digest against `revision_materializations`; update and delete are rejected.

The binding is written in the same SQLite transaction as the assessment and its evidence links. Loading an assessment checks that the requirement marker agrees with the relation row, that the digest still matches the revision's immutable materialization binding, and that the normalized-input digest recomputes correctly. Materialization-bound inputs use digest contract v3, which commits to the source payload digest and materialization manifest digest in addition to the policy and evidence.

Legacy library APIs remain available for unbound and source-only assessments. They are explicitly distinguishable in the returned `StoredAssessment` through optional `source_digest` and `materialization_digest` fields. The CLI uses only the materialization-bound path.


## Evaluator contract identity (migration 17)

Every persisted assessment records an explicit evaluator contract identifier (`aseqs-evaluator/v1`). This identifier names the deterministic semantics used to produce the assessment; it is separate from the policy digest and from the normalized-input digest. Existing rows are assigned the v1 identifier by the migration because all earlier stored assessments were produced by the original evaluator implementation.

Loading an assessment is permitted only when its evaluator contract is supported by the running implementation. Unknown identifiers fail closed with `UnsupportedEvaluatorContract`; ASEQS does not silently reinterpret an old assessment using whatever evaluator happens to be current. When evaluator semantics change, introduce a new contract identifier and an explicit implementation/compatibility path before accepting assessments under it. A version label alone is not historical replay: retaining old evaluator implementations or an independently verifiable evaluator artifact remains necessary for long-term reproduction.

## Verified assessment loading

`SqliteStore::load_assessment(...)` verifies the SQLite assessment, policy, evidence payloads, deterministic evaluation result, and source/materialization bindings. It does not access the filesystem CAS. Call `load_verified_assessment(&artifact_store, ...)` when the caller needs artifact-backed assurance: for materialization-bound assessments, this recursively verifies the immutable manifest and all content objects, then checks that the manifest HEAD and workspace digest match the captured source identity. It also verifies every artifact link attached to every Evidence record against the CAS bytes and recorded size. If an Evidence record has a deterministic verifier execution, the verified load additionally checks the execution payload, outcome/scope binding, stdout/stderr digests and sizes, and exact verifier artifact-link set. Missing or corrupt CAS objects, source/materialization disagreement, and mismatched link metadata are returned as errors; they are never treated as successful verification.
