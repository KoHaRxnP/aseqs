use std::{collections::BTreeMap, path::Path, time::Duration};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    artifact_store::{
        ArtifactInventoryIntegrity, ArtifactLifecycleGuard, ArtifactStore, ArtifactStoreError,
    },
    canonical::{CanonicalizationError, ContentDigest, canonical_digest, canonical_json},
    domain::{
        Evidence, EvidenceOutcome, EvidenceSetError, IdentifierError, IndependenceLevel, ProjectId,
        RevisionId, validate_evidence_set, validate_prefixed_uuid,
    },
    evaluator::{
        Assessment, EvaluationError, assessment_digest, assessment_input_digest,
        assessment_input_digest_with_materialization, assessment_input_digest_with_source,
        evaluate,
    },
    policy::{Policy, PolicyError},
    source::SourceSnapshot,
    source_materialization::{SourceMaterializationManifest, load_verified_materialization},
    verifier::{DETERMINISTIC_VERIFIER_CONTRACT_VERSION, VerifierExecution, VerifierOutcome},
};

const MIGRATIONS: &[(i64, &str)] = &[
    (
        1,
        r#"
CREATE TABLE projects (
    id TEXT NOT NULL UNIQUE,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT
);
CREATE TABLE revisions (
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(project_id, id),
    FOREIGN KEY(project_id) REFERENCES projects(id)
);
CREATE TABLE policies (
    policy_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(policy_id, digest)
);
CREATE TABLE evidence (
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    revision_id TEXT,
    activity_id TEXT NOT NULL,
    supersedes TEXT,
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(project_id) REFERENCES projects(id),
    FOREIGN KEY(project_id, revision_id) REFERENCES revisions(project_id, id),
    FOREIGN KEY(supersedes) REFERENCES evidence(id)
);
CREATE UNIQUE INDEX evidence_single_successor ON evidence(supersedes) WHERE supersedes IS NOT NULL;
CREATE TABLE assessments (
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    input_digest TEXT NOT NULL,
    output_digest TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(project_id, revision_id) REFERENCES revisions(project_id, id),
    FOREIGN KEY(policy_id, policy_digest) REFERENCES policies(policy_id, digest)
);
CREATE TABLE assessment_evidence (
    assessment_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    PRIMARY KEY(assessment_id, evidence_id),
    FOREIGN KEY(assessment_id) REFERENCES assessments(id),
    FOREIGN KEY(evidence_id) REFERENCES evidence(id)
);
"#,
    ),
    (
        2,
        r#"
CREATE TRIGGER projects_no_update BEFORE UPDATE ON projects
BEGIN SELECT RAISE(ABORT, 'append-only project identity'); END;
CREATE TRIGGER projects_no_delete BEFORE DELETE ON projects
BEGIN SELECT RAISE(ABORT, 'append-only project identity'); END;
CREATE TRIGGER revisions_no_update BEFORE UPDATE ON revisions
BEGIN SELECT RAISE(ABORT, 'append-only revision identity'); END;
CREATE TRIGGER revisions_no_delete BEFORE DELETE ON revisions
BEGIN SELECT RAISE(ABORT, 'append-only revision identity'); END;
CREATE TRIGGER policies_no_update BEFORE UPDATE ON policies
BEGIN SELECT RAISE(ABORT, 'append-only policy versions'); END;
CREATE TRIGGER policies_no_delete BEFORE DELETE ON policies
BEGIN SELECT RAISE(ABORT, 'append-only policy versions'); END;
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
BEGIN SELECT RAISE(ABORT, 'append-only evidence'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence
BEGIN SELECT RAISE(ABORT, 'append-only evidence'); END;
CREATE TRIGGER assessments_no_update BEFORE UPDATE ON assessments
BEGIN SELECT RAISE(ABORT, 'append-only assessments'); END;
CREATE TRIGGER assessments_no_delete BEFORE DELETE ON assessments
BEGIN SELECT RAISE(ABORT, 'append-only assessments'); END;
CREATE TRIGGER assessment_evidence_no_update BEFORE UPDATE ON assessment_evidence
BEGIN SELECT RAISE(ABORT, 'append-only assessment evidence links'); END;
CREATE TRIGGER assessment_evidence_no_delete BEFORE DELETE ON assessment_evidence
BEGIN SELECT RAISE(ABORT, 'append-only assessment evidence links'); END;
"#,
    ),
    (
        3,
        r#"
CREATE TABLE artifact_objects (
    digest TEXT NOT NULL UNIQUE,
    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT
);
CREATE TABLE evidence_artifacts (
    evidence_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    role TEXT NOT NULL CHECK(length(trim(role)) > 0),
    PRIMARY KEY(evidence_id, digest, role),
    FOREIGN KEY(evidence_id) REFERENCES evidence(id),
    FOREIGN KEY(digest) REFERENCES artifact_objects(digest)
);
CREATE TRIGGER artifact_objects_no_update BEFORE UPDATE ON artifact_objects
BEGIN SELECT RAISE(ABORT, 'append-only artifact metadata'); END;
CREATE TRIGGER artifact_objects_no_delete BEFORE DELETE ON artifact_objects
BEGIN SELECT RAISE(ABORT, 'append-only artifact metadata'); END;
CREATE TRIGGER evidence_artifacts_no_update BEFORE UPDATE ON evidence_artifacts
BEGIN SELECT RAISE(ABORT, 'append-only evidence artifact links'); END;
CREATE TRIGGER evidence_artifacts_no_delete BEFORE DELETE ON evidence_artifacts
BEGIN SELECT RAISE(ABORT, 'append-only evidence artifact links'); END;
"#,
    ),
    (
        4,
        r#"
CREATE TABLE artifact_retirement_events (
    event_id TEXT NOT NULL UNIQUE,
    digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN (
        'candidate_recorded',
        'deletion_authorized',
        'deletion_completed',
        'deletion_failed'
    )),
    recorded_at_unix_seconds INTEGER NOT NULL CHECK(recorded_at_unix_seconds >= 0),
    cutoff_unix_seconds INTEGER NOT NULL CHECK(cutoff_unix_seconds >= 0),
    observed_size_bytes INTEGER NOT NULL CHECK(observed_size_bytes >= 0),
    reason TEXT NOT NULL CHECK(length(trim(reason)) > 0),
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(digest) REFERENCES artifact_objects(digest)
);
CREATE INDEX artifact_retirement_events_digest_sequence
    ON artifact_retirement_events(digest, inserted_sequence);
CREATE TRIGGER artifact_retirement_events_no_update
BEFORE UPDATE ON artifact_retirement_events
BEGIN SELECT RAISE(ABORT, 'append-only artifact retirement journal'); END;
CREATE TRIGGER artifact_retirement_events_no_delete
BEFORE DELETE ON artifact_retirement_events
BEGIN SELECT RAISE(ABORT, 'append-only artifact retirement journal'); END;
"#,
    ),
    (
        5,
        r#"
CREATE TABLE artifact_gc_approval_events (
    event_id TEXT NOT NULL UNIQUE,
    approval_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('approved', 'revoked')),
    plan_digest TEXT NOT NULL,
    candidate_digest TEXT NOT NULL,
    cutoff_unix_seconds INTEGER NOT NULL CHECK(cutoff_unix_seconds >= 0),
    actor TEXT NOT NULL CHECK(length(trim(actor)) > 0),
    rationale TEXT NOT NULL CHECK(length(trim(rationale)) > 0),
    recorded_at_unix_seconds INTEGER NOT NULL CHECK(recorded_at_unix_seconds >= 0),
    expires_at_unix_seconds INTEGER CHECK(
        expires_at_unix_seconds IS NULL OR expires_at_unix_seconds >= recorded_at_unix_seconds
    ),
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(approval_id, action)
);
CREATE INDEX artifact_gc_approval_events_approval_sequence
    ON artifact_gc_approval_events(approval_id, inserted_sequence);
CREATE INDEX artifact_gc_approval_events_digest_sequence
    ON artifact_gc_approval_events(digest, inserted_sequence);
CREATE TRIGGER artifact_gc_approval_events_no_update
BEFORE UPDATE ON artifact_gc_approval_events
BEGIN SELECT RAISE(ABORT, 'append-only artifact GC approval ledger'); END;
CREATE TRIGGER artifact_gc_approval_events_no_delete
BEFORE DELETE ON artifact_gc_approval_events
BEGIN SELECT RAISE(ABORT, 'append-only artifact GC approval ledger'); END;
"#,
    ),
    (
        6,
        r#"
CREATE TABLE revision_sources (
    project_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(project_id, revision_id),
    FOREIGN KEY(project_id, revision_id) REFERENCES revisions(project_id, id)
);
CREATE TRIGGER revision_sources_no_update BEFORE UPDATE ON revision_sources
BEGIN SELECT RAISE(ABORT, 'append-only revision source identity'); END;
CREATE TRIGGER revision_sources_no_delete BEFORE DELETE ON revision_sources
BEGIN SELECT RAISE(ABORT, 'append-only revision source identity'); END;
"#,
    ),
    (
        7,
        r#"
CREATE TABLE assessment_revision_sources (
    assessment_id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    source_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(assessment_id) REFERENCES assessments(id),
    FOREIGN KEY(project_id, revision_id) REFERENCES revision_sources(project_id, revision_id)
);
CREATE TRIGGER assessment_revision_sources_validate_insert
BEFORE INSERT ON assessment_revision_sources
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1
        FROM assessments a
        JOIN revision_sources rs
          ON rs.project_id = NEW.project_id
         AND rs.revision_id = NEW.revision_id
        WHERE a.id = NEW.assessment_id
          AND a.project_id = NEW.project_id
          AND a.revision_id = NEW.revision_id
          AND rs.payload_digest = NEW.source_digest
    ) THEN RAISE(ABORT, 'assessment source binding mismatch') END;
END;
CREATE TRIGGER assessment_revision_sources_no_update
BEFORE UPDATE ON assessment_revision_sources
BEGIN SELECT RAISE(ABORT, 'append-only assessment source bindings'); END;
CREATE TRIGGER assessment_revision_sources_no_delete
BEFORE DELETE ON assessment_revision_sources
BEGIN SELECT RAISE(ABORT, 'append-only assessment source bindings'); END;
"#,
    ),
    (
        8,
        r#"
ALTER TABLE assessments
ADD COLUMN source_binding_required INTEGER NOT NULL DEFAULT 0
CHECK(source_binding_required IN (0, 1));
"#,
    ),
    (
        9,
        r#"
CREATE TABLE revision_materializations (
    project_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    manifest_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(project_id, revision_id),
    FOREIGN KEY(project_id, revision_id) REFERENCES revisions(project_id, id)
);
CREATE TRIGGER revision_materializations_no_update BEFORE UPDATE ON revision_materializations
BEGIN SELECT RAISE(ABORT, 'append-only revision materialization binding'); END;
CREATE TRIGGER revision_materializations_no_delete BEFORE DELETE ON revision_materializations
BEGIN SELECT RAISE(ABORT, 'append-only revision materialization binding'); END;
"#,
    ),
    (
        10,
        r#"
ALTER TABLE assessments
ADD COLUMN materialization_binding_required INTEGER NOT NULL DEFAULT 0
CHECK(materialization_binding_required IN (0, 1));
CREATE TABLE assessment_revision_materializations (
    assessment_id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    manifest_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(assessment_id) REFERENCES assessments(id),
    FOREIGN KEY(project_id, revision_id)
        REFERENCES revision_materializations(project_id, revision_id)
);
CREATE TRIGGER assessment_revision_materializations_validate_insert
BEFORE INSERT ON assessment_revision_materializations
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1
        FROM assessments a
        JOIN revision_materializations rm
          ON rm.project_id = NEW.project_id
         AND rm.revision_id = NEW.revision_id
        WHERE a.id = NEW.assessment_id
          AND a.project_id = NEW.project_id
          AND a.revision_id = NEW.revision_id
          AND rm.manifest_digest = NEW.manifest_digest
          AND a.materialization_binding_required = 1
    ) THEN RAISE(ABORT, 'assessment materialization binding mismatch') END;
END;
CREATE TRIGGER assessment_revision_materializations_no_update
BEFORE UPDATE ON assessment_revision_materializations
BEGIN SELECT RAISE(ABORT, 'append-only assessment materialization bindings'); END;
CREATE TRIGGER assessment_revision_materializations_no_delete
BEFORE DELETE ON assessment_revision_materializations
BEGIN SELECT RAISE(ABORT, 'append-only assessment materialization bindings'); END;
"#,
    ),
    (
        11,
        r#"
CREATE TABLE verifier_executions (
    id TEXT NOT NULL UNIQUE,
    evidence_id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    materialization_digest TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(evidence_id) REFERENCES evidence(id),
    FOREIGN KEY(project_id, revision_id)
        REFERENCES revision_materializations(project_id, revision_id)
);
CREATE TRIGGER verifier_executions_validate_insert
BEFORE INSERT ON verifier_executions
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1
        FROM evidence e
        JOIN revision_materializations rm
          ON rm.project_id = NEW.project_id
         AND rm.revision_id = NEW.revision_id
        WHERE e.id = NEW.evidence_id
          AND e.project_id = NEW.project_id
          AND e.revision_id = NEW.revision_id
          AND rm.manifest_digest = NEW.materialization_digest
    ) THEN RAISE(ABORT, 'verifier execution source binding mismatch') END;
END;
CREATE TRIGGER verifier_executions_no_update BEFORE UPDATE ON verifier_executions
BEGIN SELECT RAISE(ABORT, 'append-only verifier executions'); END;
CREATE TRIGGER verifier_executions_no_delete BEFORE DELETE ON verifier_executions
BEGIN SELECT RAISE(ABORT, 'append-only verifier executions'); END;
"#,
    ),
    (
        12,
        r#"
CREATE TABLE verifier_plan_runs (
    run_id TEXT NOT NULL UNIQUE,
    plan_id TEXT NOT NULL,
    plan_digest TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    project_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    materialization_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(project_id, revision_id)
        REFERENCES revision_materializations(project_id, revision_id)
);
CREATE TABLE verifier_plan_run_events (
    event_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    ordinal INTEGER,
    invocation_id TEXT,
    event_type TEXT NOT NULL CHECK(event_type IN (
        'started', 'completed', 'workflow_error', 'not_run', 'finalized'
    )),
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    execution_id TEXT,
    evidence_id TEXT,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(run_id) REFERENCES verifier_plan_runs(run_id),
    FOREIGN KEY(execution_id) REFERENCES verifier_executions(id),
    FOREIGN KEY(evidence_id) REFERENCES evidence(id),
    CHECK (
        (event_type IN ('completed', 'workflow_error', 'not_run')
            AND ordinal IS NOT NULL AND invocation_id IS NOT NULL)
        OR
        (event_type IN ('started', 'finalized')
            AND ordinal IS NULL AND invocation_id IS NULL)
    ),
    CHECK (
        (event_type = 'completed' AND execution_id IS NOT NULL AND evidence_id IS NOT NULL)
        OR
        (event_type <> 'completed' AND execution_id IS NULL AND evidence_id IS NULL)
    )
);
CREATE UNIQUE INDEX verifier_plan_run_event_ordinal
    ON verifier_plan_run_events(run_id, ordinal)
    WHERE ordinal IS NOT NULL;
CREATE INDEX verifier_plan_run_event_sequence
    ON verifier_plan_run_events(run_id, inserted_sequence);
CREATE TRIGGER verifier_plan_runs_no_update BEFORE UPDATE ON verifier_plan_runs
BEGIN SELECT RAISE(ABORT, 'append-only verifier plan runs'); END;
CREATE TRIGGER verifier_plan_runs_no_delete BEFORE DELETE ON verifier_plan_runs
BEGIN SELECT RAISE(ABORT, 'append-only verifier plan runs'); END;
CREATE TRIGGER verifier_plan_run_events_no_update BEFORE UPDATE ON verifier_plan_run_events
BEGIN SELECT RAISE(ABORT, 'append-only verifier plan run events'); END;
CREATE TRIGGER verifier_plan_run_events_no_delete BEFORE DELETE ON verifier_plan_run_events
BEGIN SELECT RAISE(ABORT, 'append-only verifier plan run events'); END;
CREATE TRIGGER verifier_plan_run_events_validate_insert
BEFORE INSERT ON verifier_plan_run_events
BEGIN
    SELECT CASE WHEN NEW.event_type = 'started' AND EXISTS (
        SELECT 1 FROM verifier_plan_run_events WHERE run_id = NEW.run_id
    ) THEN RAISE(ABORT, 'verifier plan run already started') END;
    SELECT CASE WHEN NEW.event_type <> 'started' AND NOT EXISTS (
        SELECT 1 FROM verifier_plan_run_events
        WHERE run_id = NEW.run_id AND event_type = 'started'
    ) THEN RAISE(ABORT, 'verifier plan run has not started') END;
    SELECT CASE WHEN NEW.event_type <> 'started' AND EXISTS (
        SELECT 1 FROM verifier_plan_run_events
        WHERE run_id = NEW.run_id AND event_type = 'finalized'
    ) THEN RAISE(ABORT, 'verifier plan run is already finalized') END;
END;
"#,
    ),
    (
        13,
        r#"
ALTER TABLE verifier_plan_runs
ADD COLUMN plan_payload_digest TEXT NOT NULL DEFAULT '';
DROP TRIGGER verifier_plan_runs_no_update;
UPDATE verifier_plan_runs SET plan_payload_digest = plan_digest
WHERE plan_payload_digest = '';
CREATE TRIGGER verifier_plan_runs_no_update BEFORE UPDATE ON verifier_plan_runs
BEGIN SELECT RAISE(ABORT, 'append-only verifier plan runs'); END;
CREATE TRIGGER verifier_plan_run_events_validate_execution
BEFORE INSERT ON verifier_plan_run_events
WHEN NEW.event_type = 'completed'
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1
        FROM verifier_executions v
        JOIN verifier_plan_runs r ON r.run_id = NEW.run_id
        WHERE v.id = NEW.execution_id
          AND v.evidence_id = NEW.evidence_id
          AND v.project_id = r.project_id
          AND v.revision_id = r.revision_id
          AND v.materialization_digest = r.materialization_digest
    ) THEN RAISE(ABORT, 'plan event execution binding mismatch') END;
END;
"#,
    ),
    (
        14,
        r#"
CREATE TABLE verifier_plan_run_recoveries (
    recovery_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL UNIQUE,
    next_ordinal INTEGER NOT NULL CHECK(next_ordinal >= 0),
    next_invocation_id TEXT,
    completed_invocation_count INTEGER NOT NULL CHECK(completed_invocation_count >= 0),
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(run_id) REFERENCES verifier_plan_runs(run_id)
);
CREATE TRIGGER verifier_plan_run_recoveries_no_update
BEFORE UPDATE ON verifier_plan_run_recoveries
BEGIN SELECT RAISE(ABORT, 'append-only verifier plan run recovery records'); END;
CREATE TRIGGER verifier_plan_run_recoveries_no_delete
BEFORE DELETE ON verifier_plan_run_recoveries
BEGIN SELECT RAISE(ABORT, 'append-only verifier plan run recovery records'); END;
CREATE TRIGGER verifier_plan_events_no_insert_after_recovery
BEFORE INSERT ON verifier_plan_run_events
WHEN EXISTS (
    SELECT 1 FROM verifier_plan_run_recoveries
    WHERE run_id = NEW.run_id
)
BEGIN SELECT RAISE(ABORT, 'verifier plan run has an interruption checkpoint'); END;
CREATE TRIGGER verifier_plan_recovery_reject_finalized
BEFORE INSERT ON verifier_plan_run_recoveries
WHEN EXISTS (
    SELECT 1 FROM verifier_plan_run_events
    WHERE run_id = NEW.run_id AND event_type = 'finalized'
)
BEGIN SELECT RAISE(ABORT, 'finalized verifier plan run cannot be recovered'); END;
"#,
    ),
    (
        15,
        r#"
CREATE TABLE verifier_plan_invocation_starts (
    start_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    invocation_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(run_id, ordinal),
    FOREIGN KEY(run_id) REFERENCES verifier_plan_runs(run_id)
);
CREATE TRIGGER verifier_plan_invocation_starts_no_update
BEFORE UPDATE ON verifier_plan_invocation_starts
BEGIN SELECT RAISE(ABORT, 'append-only verifier invocation start ledger'); END;
CREATE TRIGGER verifier_plan_invocation_starts_no_delete
BEFORE DELETE ON verifier_plan_invocation_starts
BEGIN SELECT RAISE(ABORT, 'append-only verifier invocation start ledger'); END;
CREATE TRIGGER verifier_plan_invocation_starts_no_insert_after_recovery
BEFORE INSERT ON verifier_plan_invocation_starts
WHEN EXISTS (
    SELECT 1 FROM verifier_plan_run_recoveries WHERE run_id = NEW.run_id
)
BEGIN SELECT RAISE(ABORT, 'verifier plan run has an interruption checkpoint'); END;
CREATE TRIGGER verifier_plan_invocation_starts_no_insert_after_finalization
BEFORE INSERT ON verifier_plan_invocation_starts
WHEN EXISTS (
    SELECT 1 FROM verifier_plan_run_events
    WHERE run_id = NEW.run_id AND event_type = 'finalized'
)
BEGIN SELECT RAISE(ABORT, 'verifier plan run is already finalized'); END;
CREATE TRIGGER verifier_plan_completed_requires_invocation_start
BEFORE INSERT ON verifier_plan_run_events
WHEN NEW.event_type = 'completed' AND NOT EXISTS (
    SELECT 1 FROM verifier_plan_invocation_starts s
    WHERE s.run_id = NEW.run_id
      AND s.ordinal = NEW.ordinal
      AND s.invocation_id = NEW.invocation_id
)
BEGIN SELECT RAISE(ABORT, 'completed invocation has no durable start record'); END;
"#,
    ),
    (
        16,
        r#"
ALTER TABLE verifier_plan_runs
ADD COLUMN invocation_start_tracking INTEGER NOT NULL DEFAULT 0
CHECK(invocation_start_tracking IN (0, 1));
"#,
    ),
    (
        17,
        r#"
ALTER TABLE assessments
ADD COLUMN evaluator_contract TEXT NOT NULL DEFAULT 'aseqs-evaluator/v1'
CHECK(length(trim(evaluator_contract)) > 0);
"#,
    ),
    (
        18,
        r#"
CREATE TABLE incident_events (
    event_id TEXT NOT NULL UNIQUE,
    incident_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    alert_fingerprint TEXT NOT NULL,
    sequence INTEGER NOT NULL CHECK(sequence >= 0),
    event_json TEXT NOT NULL,
    event_digest TEXT NOT NULL,
    alert_json TEXT NOT NULL,
    alert_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(incident_id, sequence),
    FOREIGN KEY(project_id) REFERENCES projects(id)
);
CREATE INDEX incident_events_project_fingerprint
    ON incident_events(project_id, alert_fingerprint, incident_id);
CREATE TRIGGER incident_events_sequence_validate
BEFORE INSERT ON incident_events
BEGIN
    SELECT CASE WHEN NEW.sequence != COALESCE((
        SELECT MAX(sequence) + 1 FROM incident_events
        WHERE incident_id = NEW.incident_id
    ), 0) THEN RAISE(ABORT, 'incident event sequence is not contiguous') END;
END;
CREATE TRIGGER incident_events_no_update BEFORE UPDATE ON incident_events
BEGIN SELECT RAISE(ABORT, 'append-only incident event ledger'); END;
CREATE TRIGGER incident_events_no_delete BEFORE DELETE ON incident_events
BEGIN SELECT RAISE(ABORT, 'append-only incident event ledger'); END;
"#,
    ),
    (
        19,
        r#"
CREATE TABLE quality_alert_observations (
    observation_id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    alert_fingerprint TEXT NOT NULL,
    trend_digest TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(project_id, alert_fingerprint, trend_digest),
    FOREIGN KEY(project_id) REFERENCES projects(id)
);
CREATE INDEX quality_alert_observations_project_sequence
    ON quality_alert_observations(project_id, inserted_sequence);
CREATE INDEX quality_alert_observations_fingerprint_sequence
    ON quality_alert_observations(project_id, alert_fingerprint, inserted_sequence);
CREATE TRIGGER quality_alert_observations_no_update
BEFORE UPDATE ON quality_alert_observations
BEGIN SELECT RAISE(ABORT, 'append-only quality alert observations'); END;
CREATE TRIGGER quality_alert_observations_no_delete
BEFORE DELETE ON quality_alert_observations
BEGIN SELECT RAISE(ABORT, 'append-only quality alert observations'); END;
"#,
    ),
    (
        20,
        r#"
CREATE TABLE notification_outbox (
    intent_id TEXT NOT NULL UNIQUE,
    observation_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending', 'leased', 'delivered', 'dead_letter')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK(attempt_count >= 0),
    next_attempt_at INTEGER NOT NULL CHECK(next_attempt_at >= 0),
    lease_token TEXT,
    lease_owner TEXT,
    lease_until INTEGER,
    delivered_at INTEGER,
    last_error TEXT,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(observation_id) REFERENCES quality_alert_observations(observation_id),
    FOREIGN KEY(project_id) REFERENCES projects(id),
    CHECK (
        (status = 'leased' AND lease_token IS NOT NULL AND lease_owner IS NOT NULL AND lease_until IS NOT NULL)
        OR
        (status <> 'leased' AND lease_token IS NULL AND lease_owner IS NULL AND lease_until IS NULL)
    )
);
CREATE INDEX notification_outbox_due
    ON notification_outbox(status, next_attempt_at, lease_until, inserted_sequence);
CREATE TABLE notification_delivery_attempts (
    attempt_id TEXT NOT NULL UNIQUE,
    intent_id TEXT NOT NULL,
    attempt_number INTEGER NOT NULL CHECK(attempt_number > 0),
    started_at INTEGER NOT NULL CHECK(started_at >= 0),
    completed_at INTEGER NOT NULL CHECK(completed_at >= started_at),
    outcome TEXT NOT NULL CHECK(outcome IN ('delivered', 'retryable_failure', 'permanent_failure')),
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(intent_id, attempt_number),
    FOREIGN KEY(intent_id) REFERENCES notification_outbox(intent_id)
);
CREATE INDEX notification_delivery_attempts_intent
    ON notification_delivery_attempts(intent_id, attempt_number);
CREATE TRIGGER notification_delivery_attempts_no_update
BEFORE UPDATE ON notification_delivery_attempts
BEGIN SELECT RAISE(ABORT, 'append-only notification delivery attempts'); END;
CREATE TRIGGER notification_delivery_attempts_no_delete
BEFORE DELETE ON notification_delivery_attempts
BEGIN SELECT RAISE(ABORT, 'append-only notification delivery attempts'); END;
"#,
    ),
    (
        21,
        r#"
CREATE TABLE notification_delivery_starts (
    start_id TEXT NOT NULL UNIQUE,
    intent_id TEXT NOT NULL,
    attempt_number INTEGER NOT NULL CHECK(attempt_number > 0),
    started_at INTEGER NOT NULL CHECK(started_at >= 0),
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(intent_id, attempt_number),
    FOREIGN KEY(intent_id) REFERENCES notification_outbox(intent_id)
);
CREATE INDEX notification_delivery_starts_intent
    ON notification_delivery_starts(intent_id, attempt_number);
CREATE TRIGGER notification_delivery_starts_no_update
BEFORE UPDATE ON notification_delivery_starts
BEGIN SELECT RAISE(ABORT, 'append-only notification delivery starts'); END;
CREATE TRIGGER notification_delivery_starts_no_delete
BEFORE DELETE ON notification_delivery_starts
BEGIN SELECT RAISE(ABORT, 'append-only notification delivery starts'); END;
"#,
    ),
    (
        22,
        r#"
CREATE TABLE notification_requeue_events (
    event_id TEXT NOT NULL UNIQUE,
    intent_id TEXT NOT NULL,
    prior_attempt_count INTEGER NOT NULL CHECK(prior_attempt_count > 0),
    actor TEXT NOT NULL CHECK(length(trim(actor)) > 0),
    reason TEXT NOT NULL CHECK(length(trim(reason)) > 0),
    recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(intent_id) REFERENCES notification_outbox(intent_id)
);
CREATE INDEX notification_requeue_events_intent ON notification_requeue_events(intent_id, inserted_sequence);
CREATE TRIGGER notification_requeue_events_no_update BEFORE UPDATE ON notification_requeue_events
BEGIN SELECT RAISE(ABORT, 'append-only notification requeue audit'); END;
CREATE TRIGGER notification_requeue_events_no_delete BEFORE DELETE ON notification_requeue_events
BEGIN SELECT RAISE(ABORT, 'append-only notification requeue audit'); END;
"#,
    ),
    (
        23,
        r#"
CREATE TABLE notification_review_events (
    event_id TEXT NOT NULL UNIQUE,
    intent_id TEXT NOT NULL,
    start_id TEXT NOT NULL,
    attempt_number INTEGER NOT NULL CHECK(attempt_number > 0),
    decision TEXT NOT NULL CHECK(decision IN (
        'investigating', 'deferred', 'retry_approved', 'resolved'
    )),
    actor TEXT NOT NULL CHECK(length(trim(actor)) > 0),
    reason TEXT NOT NULL CHECK(length(trim(reason)) > 0),
    recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
    payload_json TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    inserted_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    FOREIGN KEY(intent_id) REFERENCES notification_outbox(intent_id),
    FOREIGN KEY(start_id) REFERENCES notification_delivery_starts(start_id)
);
CREATE INDEX notification_review_events_intent_sequence
    ON notification_review_events(intent_id, inserted_sequence);
CREATE INDEX notification_review_events_start_sequence
    ON notification_review_events(start_id, inserted_sequence);
CREATE TRIGGER notification_review_events_validate_insert
BEFORE INSERT ON notification_review_events
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM notification_delivery_starts s
        WHERE s.start_id = NEW.start_id
          AND s.intent_id = NEW.intent_id
          AND s.attempt_number = NEW.attempt_number
    ) THEN RAISE(ABORT, 'notification review target mismatch') END;
END;
CREATE TRIGGER notification_review_events_no_update
BEFORE UPDATE ON notification_review_events
BEGIN SELECT RAISE(ABORT, 'append-only notification review ledger'); END;
CREATE TRIGGER notification_review_events_no_delete
BEFORE DELETE ON notification_review_events
BEGIN SELECT RAISE(ABORT, 'append-only notification review ledger'); END;
"#,
    ),
    (
        24,
        r#"
CREATE TABLE notification_ledger_checkpoints (
    ledger_name TEXT PRIMARY KEY NOT NULL CHECK(ledger_name IN (
        'notification_delivery_starts',
        'notification_delivery_attempts',
        'notification_requeue_events',
        'notification_review_events'
    )),
    event_count INTEGER NOT NULL CHECK(event_count >= 0),
    last_sequence INTEGER NOT NULL CHECK(last_sequence >= 0),
    chain_head TEXT NOT NULL
);
"#,
    ),
];

fn notification_ledger_payload_matches_columns(
    ledger: &str,
    payload: &serde_json::Value,
    columns: &serde_json::Value,
) -> bool {
    let Some(columns) = columns.as_object() else {
        return false;
    };
    for (key, value) in columns {
        if key == "outcome" && ledger == "notification_delivery_attempts" {
            let variant = payload
                .get("outcome")
                .and_then(serde_json::Value::as_object)
                .and_then(|outcome| outcome.keys().next())
                .map(|variant| match variant.as_str() {
                    "Delivered" => "delivered",
                    "RetryableFailure" => "retryable_failure",
                    "PermanentFailure" => "permanent_failure",
                    _ => "",
                });
            if variant != value.as_str() {
                return false;
            }
        } else if payload.get(key) != Some(value) {
            return false;
        }
    }
    true
}

fn notification_ledger_select_sql(ledger: &str) -> Option<&'static str> {
    match ledger {
        "notification_delivery_starts" => Some(
            "SELECT inserted_sequence, start_id, payload_json, payload_digest,
                    json_object(
                        'intent_id', intent_id,
                        'attempt_number', attempt_number,
                        'started_at_unix_seconds', started_at
                    )
             FROM notification_delivery_starts ORDER BY inserted_sequence ASC",
        ),
        "notification_delivery_attempts" => Some(
            "SELECT inserted_sequence, attempt_id, payload_json, payload_digest,
                    json_object(
                        'intent_id', intent_id,
                        'attempt_number', attempt_number,
                        'started_at_unix_seconds', started_at,
                        'completed_at_unix_seconds', completed_at,
                        'outcome', outcome
                    )
             FROM notification_delivery_attempts ORDER BY inserted_sequence ASC",
        ),
        "notification_requeue_events" => Some(
            "SELECT inserted_sequence, event_id, payload_json, payload_digest,
                    json_object(
                        'intent_id', intent_id,
                        'prior_attempt_count', prior_attempt_count,
                        'actor', actor,
                        'reason', reason,
                        'recorded_at_unix_seconds', recorded_at
                    )
             FROM notification_requeue_events ORDER BY inserted_sequence ASC",
        ),
        "notification_review_events" => Some(
            "SELECT inserted_sequence, event_id, payload_json, payload_digest,
                    json_object(
                        'intent_id', intent_id,
                        'start_id', start_id,
                        'attempt_number', attempt_number,
                        'decision', decision,
                        'actor', actor,
                        'reason', reason,
                        'recorded_at_unix_seconds', recorded_at
                    )
             FROM notification_review_events ORDER BY inserted_sequence ASC",
        ),
        _ => None,
    }
}

/// Create the v24 baseline inside the migration transaction. This is run
/// exactly once; opening an already-migrated database never rebuilds a chain.
fn initialize_notification_ledger_checkpoints(
    connection: &rusqlite::Connection,
) -> Result<(), StoreError> {
    const LEDGERS: &[&str] = &[
        "notification_delivery_starts",
        "notification_delivery_attempts",
        "notification_requeue_events",
        "notification_review_events",
    ];

    for ledger in LEDGERS {
        let mut head = notification_ledger_genesis_digest(ledger)?;
        let mut count = 0_i64;
        let mut last_sequence = 0_i64;
        let sql = notification_ledger_select_sql(ledger)
            .ok_or(StoreError::InvalidInput("unknown notification ledger"))?;
        let mut statement = connection.prepare(sql)?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;
        for row in rows {
            let (sequence, event_id, payload_json, payload_digest, columns_json) = row?;
            let payload: serde_json::Value = serde_json::from_str(&payload_json)?;
            let columns: serde_json::Value = serde_json::from_str(&columns_json)?;
            if sequence <= last_sequence
                || String::from_utf8(canonical_json(&payload)?).ok().as_deref()
                    != Some(payload_json.as_str())
                || canonical_digest(&payload)?.as_str() != payload_digest
                || !notification_ledger_payload_matches_columns(ledger, &payload, &columns)
            {
                return Err(StoreError::InvalidInput(
                    "notification ledger baseline payload integrity check failed",
                ));
            }
            let payload_id = if *ledger == "notification_delivery_starts" {
                payload.get("start_id")
            } else if *ledger == "notification_delivery_attempts" {
                payload.get("attempt_id")
            } else {
                payload.get("event_id")
            }
            .and_then(serde_json::Value::as_str);
            if payload_id != Some(event_id.as_str()) {
                return Err(StoreError::InvalidInput(
                    "notification ledger baseline identity mismatch",
                ));
            }
            head = notification_ledger_next_digest(
                ledger,
                &head,
                sequence,
                &event_id,
                &payload_digest,
            )?;
            count += 1;
            last_sequence = sequence;
        }
        connection.execute(
            "INSERT INTO notification_ledger_checkpoints
             (ledger_name, event_count, last_sequence, chain_head)
             VALUES (?1, ?2, ?3, ?4)",
            params![ledger, count, last_sequence, head],
        )?;
    }
    Ok(())
}

/// Advance one ledger checkpoint in the same transaction as its event insert.
fn append_notification_ledger_checkpoint(
    connection: &rusqlite::Connection,
    ledger: &str,
    inserted_sequence: i64,
    event_id: &str,
    payload_digest: &str,
) -> Result<(), StoreError> {
    let checkpoint: Option<(i64, i64, String)> = connection
        .query_row(
            "SELECT event_count, last_sequence, chain_head
             FROM notification_ledger_checkpoints WHERE ledger_name = ?1",
            params![ledger],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((event_count, last_sequence, previous_head)) = checkpoint else {
        return Err(StoreError::InvalidInput(
            "notification ledger checkpoint is missing",
        ));
    };
    if inserted_sequence <= last_sequence || event_count < 0 {
        return Err(StoreError::InvalidInput(
            "notification ledger checkpoint sequence is inconsistent",
        ));
    }
    let next_head = notification_ledger_next_digest(
        ledger,
        &previous_head,
        inserted_sequence,
        event_id,
        payload_digest,
    )?;
    let changed = connection.execute(
        "UPDATE notification_ledger_checkpoints
         SET event_count = ?1, last_sequence = ?2, chain_head = ?3
         WHERE ledger_name = ?4 AND event_count = ?5 AND last_sequence = ?6",
        params![
            event_count + 1,
            inserted_sequence,
            next_head,
            ledger,
            event_count,
            last_sequence
        ],
    )?;
    if changed != 1 {
        return Err(StoreError::InvalidInput(
            "notification ledger checkpoint update failed",
        ));
    }
    Ok(())
}

/// Versioned, domain-separated hash-chain primitives for notification ledgers.
/// Sequence values are bound into the chain but are intentionally not required
/// to be contiguous: SQLite AUTOINCREMENT does not promise gapless identifiers.
const NOTIFICATION_LEDGER_CHAIN_VERSION: &str = "aseqs-notification-ledger-chain/v1";

fn notification_ledger_genesis_digest(ledger: &str) -> Result<String, StoreError> {
    Ok(canonical_digest(&serde_json::json!({
        "contract": NOTIFICATION_LEDGER_CHAIN_VERSION,
        "kind": "genesis",
        "ledger": ledger,
    }))?
    .to_string())
}

fn notification_ledger_next_digest(
    ledger: &str,
    previous_digest: &str,
    inserted_sequence: i64,
    event_id: &str,
    payload_digest: &str,
) -> Result<String, StoreError> {
    if inserted_sequence <= 0
        || ledger.trim().is_empty()
        || event_id.trim().is_empty()
        || previous_digest.trim().is_empty()
        || payload_digest.trim().is_empty()
    {
        return Err(StoreError::InvalidInput(
            "notification ledger chain input is invalid",
        ));
    }

    Ok(canonical_digest(&serde_json::json!({
        "contract": NOTIFICATION_LEDGER_CHAIN_VERSION,
        "kind": "event",
        "ledger": ledger,
        "previous_digest": previous_digest,
        "inserted_sequence": inserted_sequence,
        "event_id": event_id,
        "payload_digest": payload_digest,
    }))?
    .to_string())
}

#[cfg(test)]
mod notification_ledger_chain_tests {
    use super::*;

    #[test]
    fn notification_ledger_chain_binds_identity_content_and_sequence() {
        let genesis = notification_ledger_genesis_digest("notification_review_events").unwrap();
        let first = notification_ledger_next_digest(
            "notification_review_events",
            &genesis,
            2,
            "nrv_first",
            "sha256:payload",
        )
        .unwrap();

        assert_ne!(
            first,
            notification_ledger_next_digest(
                "notification_review_events",
                &genesis,
                3,
                "nrv_first",
                "sha256:payload",
            )
            .unwrap()
        );
        assert_ne!(
            first,
            notification_ledger_next_digest(
                "notification_requeue_events",
                &genesis,
                2,
                "nrv_first",
                "sha256:payload",
            )
            .unwrap()
        );
        assert_ne!(
            first,
            notification_ledger_next_digest(
                "notification_review_events",
                &genesis,
                2,
                "nrv_other",
                "sha256:payload",
            )
            .unwrap()
        );
        assert_ne!(
            first,
            notification_ledger_next_digest(
                "notification_review_events",
                &genesis,
                2,
                "nrv_first",
                "sha256:other",
            )
            .unwrap()
        );
    }

    #[test]
    fn notification_ledger_chain_accepts_non_contiguous_sequences() {
        let genesis = notification_ledger_genesis_digest("notification_delivery_starts").unwrap();
        let first = notification_ledger_next_digest(
            "notification_delivery_starts",
            &genesis,
            4,
            "nst_first",
            "sha256:first",
        )
        .unwrap();
        let second = notification_ledger_next_digest(
            "notification_delivery_starts",
            &first,
            9,
            "nst_second",
            "sha256:second",
        )
        .unwrap();

        assert_ne!(first, second);
    }

    #[test]
    fn notification_ledger_chain_rejects_invalid_inputs() {
        let genesis = notification_ledger_genesis_digest("notification_review_events").unwrap();
        assert!(
            notification_ledger_next_digest(
                "notification_review_events",
                &genesis,
                0,
                "nrv_first",
                "sha256:payload",
            )
            .is_err()
        );
        assert!(
            notification_ledger_next_digest("", &genesis, 1, "nrv_first", "sha256:payload",)
                .is_err()
        );
    }
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Canonicalization(#[from] CanonicalizationError),
    #[error(transparent)]
    Identifier(#[from] IdentifierError),
    #[error(transparent)]
    Evidence(#[from] EvidenceSetError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Evaluation(#[from] EvaluationError),
    #[error(transparent)]
    Artifact(#[from] ArtifactStoreError),
    #[error(transparent)]
    Materialization(#[from] crate::source_materialization::SourceMaterializationError),
    #[error(transparent)]
    Incident(#[from] crate::incident::IncidentError),
    #[error("stored incident event ledger is corrupt: {0}")]
    IncidentIntegrity(String),
    #[error("stored quality alert observation is corrupt: {0}")]
    AlertObservationIntegrity(String),
    #[error("quality alert observation conflicts with an existing idempotency key")]
    AlertObservationConflict,
    #[error("migration {0} checksum differs from the applied migration")]
    MigrationChecksumMismatch(i64),
    #[error("database contains unsupported migration version {0}")]
    UnsupportedMigration(i64),
    #[error("evidence has not been persisted: {0}")]
    EvidenceNotPersisted(String),
    #[error("persisted evidence differs from supplied evidence: {0}")]
    EvidencePayloadMismatch(String),
    #[error("stored assessment digest does not match its payload: {0}")]
    AssessmentDigestMismatch(String),
    #[error("stored assessment does not match deterministic evaluation of its inputs: {0}")]
    AssessmentEvaluationMismatch(String),
    #[error("stored evidence digest does not match its payload: {0}")]
    EvidenceDigestMismatch(String),
    #[error("stored verifier execution digest does not match its payload: {0}")]
    VerifierExecutionDigestMismatch(String),
    #[error("stored policy digest does not match its payload: {0}")]
    PolicyDigestMismatch(String),
    #[error("stored policy identity does not match its row: {0}")]
    PolicyIdentityMismatch(String),
    #[error("stored assessment identity does not match its row: {0}")]
    AssessmentIdentityMismatch(String),
    #[error("stored assessment input digest does not match its inputs: {0}")]
    InputDigestMismatch(String),
    #[error("assessment requires unsupported evaluator contract: {0}")]
    UnsupportedEvaluatorContract(String),
    #[error("verifier execution does not match its evidence: {0}")]
    VerifierEvidenceMismatch(String),
    #[error("artifact link for evidence {evidence_id} has no metadata row for {digest}")]
    ArtifactLinkMetadataMissing { evidence_id: String, digest: String },
    #[error("artifact link for evidence {evidence_id} does not match CAS object {digest}")]
    ArtifactLinkIntegrityMismatch { evidence_id: String, digest: String },
    #[error("invalid storage input: {0}")]
    InvalidInput(&'static str),
    #[error("revision already has a different captured source identity: {0}")]
    RevisionSourceConflict(String),
    #[error("revision already has a different source materialization: {0}")]
    RevisionMaterializationConflict(String),
    #[error("invalid storage input: {0}")]
    InvalidInputOwned(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactLink {
    pub evidence_id: String,
    pub digest: ContentDigest,
    pub size_bytes: u64,
    pub role: String,
}

/// Classification produced by the read-only artifact integrity audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactAuditStatus {
    Referenced,
    Unreferenced,
    Missing,
    Corrupt,
    SizeMismatch,
    InvalidPath,
    Unreadable,
    InvalidMetadata,
}

/// One finding from an artifact audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactAuditFinding {
    /// Content digest, or the relative path when no valid digest can be derived.
    pub identifier: String,
    pub status: ArtifactAuditStatus,
    pub database_size_bytes: Option<u64>,
    pub filesystem_size_bytes: Option<u64>,
    pub reference_count: u64,
    pub path: Option<String>,
}

/// Read-only comparison of SQLite artifact metadata and the filesystem CAS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactAuditReport {
    pub findings: Vec<ArtifactAuditFinding>,
    /// Names under the staging directory; age and deletion safety are not inferred.
    pub staging_entries: Vec<String>,
}

/// A digest that is old enough and has no persisted evidence references.
///
/// This is a dry-run candidate only. It does not authorize deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGcCandidate {
    pub digest: ContentDigest,
    pub path: String,
    pub size_bytes: u64,
    pub modified_unix_seconds: u64,
    pub reference_count: u64,
    pub database_metadata_present: bool,
}

/// Why a filesystem entry was excluded from a dry-run GC candidate set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactGcBlocker {
    InvalidPath,
    Corrupt,
    Unreadable,
    Referenced,
    SizeMismatch,
    TimestampUnavailable,
    TooRecent,
}

/// A filesystem entry that must not be considered for collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGcBlockedEntry {
    pub identifier: String,
    pub blocker: ArtifactGcBlocker,
    pub path: Option<String>,
}

/// Deterministic, non-destructive garbage-collection plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGcPlan {
    /// Explicit cutoff supplied by the caller; no wall clock is read.
    pub cutoff_unix_seconds: u64,
    pub candidates: Vec<ArtifactGcCandidate>,
    pub blocked: Vec<ArtifactGcBlockedEntry>,
    /// Staging names are reported but not aged or scheduled for removal.
    pub staging_entries: Vec<String>,
}

/// Outcome for one explicitly approved digest in a GC execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactGcExecutionStatus {
    Completed,
    NotEligible,
    CandidateRecordingFailed,
    AuthorizationFailed,
    CollectionFailed,
    TerminalHistoryConflict,
}

/// Auditable result for one digest requested by the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGcExecutionEntry {
    pub digest: ContentDigest,
    pub status: ArtifactGcExecutionStatus,
    pub events: Vec<ArtifactRetirementEvent>,
    pub detail: Option<String>,
}

/// Result of executing a caller-approved set against a freshly recomputed GC plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGcExecutionReport {
    pub cutoff_unix_seconds: u64,
    pub approved_count: usize,
    pub fresh_candidate_count: usize,
    pub blocked: Vec<ArtifactGcBlockedEntry>,
    pub staging_entries: Vec<String>,
    pub entries: Vec<ArtifactGcExecutionEntry>,
}

/// Immutable action recorded in the artifact GC approval ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactGcApprovalAction {
    Approved,
    Revoked,
}

impl ArtifactGcApprovalAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Revoked => "revoked",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "approved" => Ok(Self::Approved),
            "revoked" => Ok(Self::Revoked),
            _ => Err(StoreError::InvalidInput(
                "unknown artifact GC approval action",
            )),
        }
    }
}

/// Append-only approval or revocation event bound to an exact GC plan snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGcApprovalEvent {
    pub event_id: String,
    pub approval_id: String,
    pub digest: ContentDigest,
    pub action: ArtifactGcApprovalAction,
    pub plan_digest: ContentDigest,
    pub candidate_digest: ContentDigest,
    pub cutoff_unix_seconds: u64,
    pub actor: String,
    pub rationale: String,
    pub recorded_at_unix_seconds: u64,
    pub expires_at_unix_seconds: Option<u64>,
}

/// Durable states in the append-only artifact retirement journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactRetirementState {
    CandidateRecorded,
    DeletionAuthorized,
    DeletionCompleted,
    DeletionFailed,
}

impl ArtifactRetirementState {
    fn as_str(self) -> &'static str {
        match self {
            Self::CandidateRecorded => "candidate_recorded",
            Self::DeletionAuthorized => "deletion_authorized",
            Self::DeletionCompleted => "deletion_completed",
            Self::DeletionFailed => "deletion_failed",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "candidate_recorded" => Ok(Self::CandidateRecorded),
            "deletion_authorized" => Ok(Self::DeletionAuthorized),
            "deletion_completed" => Ok(Self::DeletionCompleted),
            "deletion_failed" => Ok(Self::DeletionFailed),
            _ => Err(StoreError::InvalidInput(
                "unknown artifact retirement state",
            )),
        }
    }
}

/// Immutable event in the artifact retirement journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRetirementEvent {
    pub event_id: String,
    pub digest: ContentDigest,
    pub state: ArtifactRetirementState,
    pub recorded_at_unix_seconds: u64,
    pub cutoff_unix_seconds: u64,
    pub observed_size_bytes: u64,
    pub reason: String,
}

/// One artifact that startup recovery could not safely complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRetirementRecoveryFailure {
    pub digest: ContentDigest,
    pub error: String,
}

/// Summary of an explicit startup scan for authorized but unfinished retirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRetirementRecoveryReport {
    pub attempted: usize,
    pub completed: Vec<ArtifactRetirementEvent>,
    pub failures: Vec<ArtifactRetirementRecoveryFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRevisionSource {
    pub project_id: ProjectId,
    pub revision_id: RevisionId,
    pub source: SourceSnapshot,
    pub payload_digest: ContentDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAssessment {
    pub id: String,
    pub source_digest: Option<ContentDigest>,
    #[serde(default)]
    pub materialization_digest: Option<ContentDigest>,
    pub policy_digest: ContentDigest,
    pub input_digest: ContentDigest,
    pub output_digest: ContentDigest,
    pub evaluator_contract: String,
    pub assessment: Assessment,
}

/// Immutable verifier execution record loaded from SQLite after digest verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredVerifierExecution {
    pub execution: VerifierExecution,
    pub evidence_id: String,
    pub payload_digest: ContentDigest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifierPlanRunEventType {
    Started,
    Completed,
    WorkflowError,
    NotRun,
    Finalized,
}

impl VerifierPlanRunEventType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Completed => "completed",
            Self::WorkflowError => "workflow_error",
            Self::NotRun => "not_run",
            Self::Finalized => "finalized",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "started" => Ok(Self::Started),
            "completed" => Ok(Self::Completed),
            "workflow_error" => Ok(Self::WorkflowError),
            "not_run" => Ok(Self::NotRun),
            "finalized" => Ok(Self::Finalized),
            _ => Err(StoreError::InvalidInput(
                "unknown verifier plan run event type",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredVerifierPlanRunEvent {
    pub event_id: String,
    pub ordinal: Option<u64>,
    pub invocation_id: Option<String>,
    pub event_type: VerifierPlanRunEventType,
    pub payload: serde_json::Value,
    pub payload_digest: ContentDigest,
    pub execution_id: Option<String>,
    pub evidence_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierPlanInvocationBinding {
    pub run_id: String,
    pub ordinal: u64,
    pub invocation_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierPlanRunInvocationEvent {
    pub ordinal: u64,
    pub invocation_id: String,
    pub event_type: VerifierPlanRunEventType,
    pub payload: serde_json::Value,
    pub execution_id: Option<String>,
    pub evidence_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredVerifierPlanInvocationStart {
    pub start_id: String,
    pub ordinal: u64,
    pub invocation_id: String,
    pub payload: serde_json::Value,
    pub payload_digest: ContentDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredVerifierPlanRunRecovery {
    pub recovery_id: String,
    pub next_ordinal: u64,
    pub next_invocation_id: Option<String>,
    /// Some(true/false) when this run was created with invocation-start tracking;
    /// None for legacy runs where the distinction cannot be reconstructed.
    pub next_invocation_started: Option<bool>,
    pub completed_invocation_count: u64,
    pub payload: serde_json::Value,
    pub payload_digest: ContentDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredVerifierPlanRun {
    pub run_id: String,
    pub plan_id: String,
    pub plan_digest: ContentDigest,
    pub plan: serde_json::Value,
    pub project_id: ProjectId,
    pub revision_id: RevisionId,
    pub materialization_digest: ContentDigest,
    pub events: Vec<StoredVerifierPlanRunEvent>,
    pub invocation_starts: Vec<StoredVerifierPlanInvocationStart>,
    pub finalized: bool,
    pub recovery: Option<StoredVerifierPlanRunRecovery>,
}

/// Local transactional persistence. Domain records are append-only; corrections
/// are represented by new evidence rows linked through supersedes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationOutboxSummary {
    pub intent_id: ContentDigest,
    pub channel: String,
    pub destination_id: String,
    pub status: String,
    pub attempt_count: u32,
    pub next_attempt_at_unix_seconds: u64,
    pub delivered_at_unix_seconds: Option<u64>,
    pub lease_until_unix_seconds: Option<u64>,
}

pub struct SqliteStore {
    connection: Connection,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::from_connection(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(connection: Connection) -> Result<Self, StoreError> {
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;",
        )?;
        let mut store = Self { connection };
        store.apply_migrations()?;
        Ok(store)
    }

    pub fn create_project(&mut self, project_id: &ProjectId) -> Result<(), StoreError> {
        self.connection.execute(
            "INSERT INTO projects(id) VALUES (?1)",
            params![project_id.as_str()],
        )?;
        Ok(())
    }

    pub fn register_revision(
        &mut self,
        project_id: &ProjectId,
        revision_id: &RevisionId,
    ) -> Result<(), StoreError> {
        self.connection.execute(
            "INSERT INTO revisions(id, project_id) VALUES (?1, ?2)",
            params![revision_id.as_str(), project_id.as_str()],
        )?;
        Ok(())
    }

    /// List the newest persisted assessment IDs for a project in insertion order.
    ///
    /// SQLite's append-only insertion sequence is used as the local assessment
    /// chronology. This is not a wall-clock timestamp and is not comparable
    /// across separate database files.
    pub fn list_assessment_ids(
        &self,
        project_id: &ProjectId,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        if !(1..=1000).contains(&limit) {
            return Err(StoreError::InvalidInput(
                "assessment history limit must be between 1 and 1000",
            ));
        }
        let limit = i64::try_from(limit)
            .map_err(|_| StoreError::InvalidInput("assessment history limit is out of range"))?;
        let mut statement = self.connection.prepare(
            "SELECT id FROM (
                SELECT id, inserted_sequence
                FROM assessments
                WHERE project_id = ?1
                ORDER BY inserted_sequence DESC
                LIMIT ?2
             )
             ORDER BY inserted_sequence ASC",
        )?;
        let rows = statement.query_map(params![project_id.as_str(), limit], |row| row.get(0))?;
        rows.collect::<Result<Vec<String>, _>>()
            .map_err(StoreError::from)
    }

    /// Check whether a logical revision is registered for the given project.
    pub fn has_revision(
        &self,
        project_id: &ProjectId,
        revision_id: &RevisionId,
    ) -> Result<bool, StoreError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM revisions WHERE project_id = ?1 AND id = ?2
             )",
            params![project_id.as_str(), revision_id.as_str()],
            |row| row.get(0),
        )?)
    }

    /// Atomically register a new revision and bind its first source snapshot.
    pub fn register_captured_revision(
        &mut self,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        source: &SourceSnapshot,
    ) -> Result<StoredRevisionSource, StoreError> {
        let payload_json = String::from_utf8(canonical_json(source)?)
            .map_err(|_| StoreError::InvalidInput("canonical source JSON is not UTF-8"))?;
        let payload_digest = canonical_digest(source)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO revisions(id, project_id) VALUES (?1, ?2)",
            params![revision_id.as_str(), project_id.as_str()],
        )?;
        tx.execute(
            "INSERT INTO revision_sources(project_id, revision_id, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                project_id.as_str(),
                revision_id.as_str(),
                payload_json,
                payload_digest.as_str()
            ],
        )?;
        tx.commit()?;
        Ok(StoredRevisionSource {
            project_id: project_id.clone(),
            revision_id: revision_id.clone(),
            source: source.clone(),
            payload_digest,
        })
    }

    /// Atomically register a captured source and its verified immutable
    /// materialization. No revision/source binding is committed unless all
    /// three records can be inserted in one SQLite transaction.
    pub fn register_captured_revision_materialized(
        &mut self,
        artifacts: &ArtifactStore,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        source: &SourceSnapshot,
        manifest_digest: &ContentDigest,
    ) -> Result<StoredRevisionSource, StoreError> {
        let manifest = load_verified_materialization(artifacts, manifest_digest)
            .map_err(|error| StoreError::InvalidInputOwned(error.to_string()))?;
        if source.head_commit != manifest.head_commit
            || source.workspace_digest != manifest.workspace_digest
        {
            return Err(StoreError::InvalidInput(
                "materialization identity does not match the captured source",
            ));
        }

        let payload_json = String::from_utf8(canonical_json(source)?)
            .map_err(|_| StoreError::InvalidInput("canonical source JSON is not UTF-8"))?;
        let payload_digest = canonical_digest(source)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO revisions(id, project_id) VALUES (?1, ?2)",
            params![revision_id.as_str(), project_id.as_str()],
        )?;
        tx.execute(
            "INSERT INTO revision_sources(project_id, revision_id, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                project_id.as_str(),
                revision_id.as_str(),
                payload_json,
                payload_digest.as_str()
            ],
        )?;
        tx.execute(
            "INSERT INTO revision_materializations(project_id, revision_id, manifest_digest)
             VALUES (?1, ?2, ?3)",
            params![
                project_id.as_str(),
                revision_id.as_str(),
                manifest_digest.as_str()
            ],
        )?;
        tx.commit()?;
        Ok(StoredRevisionSource {
            project_id: project_id.clone(),
            revision_id: revision_id.clone(),
            source: source.clone(),
            payload_digest,
        })
    }

    /// Bind an immutable Git/worktree snapshot to a registered revision.
    /// Repeating the exact same capture is idempotent; a different capture
    /// requires a new revision identity.
    pub fn register_revision_source(
        &mut self,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        source: &SourceSnapshot,
    ) -> Result<StoredRevisionSource, StoreError> {
        let payload_json = String::from_utf8(canonical_json(source)?)
            .map_err(|_| StoreError::InvalidInput("canonical source JSON is not UTF-8"))?;
        let payload_digest = canonical_digest(source)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let revision_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM revisions WHERE project_id = ?1 AND id = ?2)",
            params![project_id.as_str(), revision_id.as_str()],
            |row| row.get(0),
        )?;
        if !revision_exists {
            return Err(StoreError::InvalidInput(
                "source capture references an unknown revision",
            ));
        }
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT payload_json, payload_digest FROM revision_sources
                 WHERE project_id = ?1 AND revision_id = ?2",
                params![project_id.as_str(), revision_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((stored_json, stored_digest)) = existing {
            if stored_json != payload_json || stored_digest != payload_digest.as_str() {
                return Err(StoreError::RevisionSourceConflict(
                    revision_id.as_str().to_owned(),
                ));
            }
        } else {
            tx.execute(
                "INSERT INTO revision_sources(project_id, revision_id, payload_json, payload_digest)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    project_id.as_str(),
                    revision_id.as_str(),
                    payload_json,
                    payload_digest.as_str()
                ],
            )?;
        }
        tx.commit()?;
        Ok(StoredRevisionSource {
            project_id: project_id.clone(),
            revision_id: revision_id.clone(),
            source: source.clone(),
            payload_digest,
        })
    }

    /// Bind a fully verified CAS materialization to a registered revision.
    /// A revision may be bound once; repeating the same digest is idempotent.
    pub fn bind_revision_materialization(
        &mut self,
        artifacts: &ArtifactStore,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        manifest_digest: &ContentDigest,
    ) -> Result<SourceMaterializationManifest, StoreError> {
        let manifest = load_verified_materialization(artifacts, manifest_digest)
            .map_err(|error| StoreError::InvalidInputOwned(error.to_string()))?;
        let source =
            self.load_revision_source(project_id, revision_id)?
                .ok_or(StoreError::InvalidInput(
                    "materialization requires a captured revision source",
                ))?;
        if source.source.head_commit != manifest.head_commit
            || source.source.workspace_digest != manifest.workspace_digest
        {
            return Err(StoreError::InvalidInput(
                "materialization identity does not match the captured revision source",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT manifest_digest FROM revision_materializations
                 WHERE project_id = ?1 AND revision_id = ?2",
                params![project_id.as_str(), revision_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(existing) = existing {
            if existing != manifest_digest.as_str() {
                return Err(StoreError::RevisionMaterializationConflict(
                    revision_id.as_str().to_owned(),
                ));
            }
        } else {
            tx.execute(
                "INSERT INTO revision_materializations(project_id, revision_id, manifest_digest)
                 VALUES (?1, ?2, ?3)",
                params![
                    project_id.as_str(),
                    revision_id.as_str(),
                    manifest_digest.as_str()
                ],
            )?;
        }
        tx.commit()?;
        Ok(manifest)
    }

    /// Retrieve a revision's immutable materialization digest, if present.
    pub fn load_revision_materialization_digest(
        &self,
        project_id: &ProjectId,
        revision_id: &RevisionId,
    ) -> Result<Option<ContentDigest>, StoreError> {
        let value: Option<String> = self
            .connection
            .query_row(
                "SELECT manifest_digest FROM revision_materializations
                 WHERE project_id = ?1 AND revision_id = ?2",
                params![project_id.as_str(), revision_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        value
            .map(ContentDigest::parse)
            .transpose()
            .map_err(|_| StoreError::InvalidInput("stored materialization digest is invalid"))
    }

    /// Load and integrity-check the immutable source identity for a revision.
    pub fn load_revision_source(
        &self,
        project_id: &ProjectId,
        revision_id: &RevisionId,
    ) -> Result<Option<StoredRevisionSource>, StoreError> {
        let row: Option<(String, String)> = self
            .connection
            .query_row(
                "SELECT payload_json, payload_digest FROM revision_sources
                 WHERE project_id = ?1 AND revision_id = ?2",
                params![project_id.as_str(), revision_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((payload_json, stored_digest)) = row else {
            return Ok(None);
        };
        let source: SourceSnapshot = serde_json::from_str(&payload_json)?;
        let actual_digest = canonical_digest(&source)?;
        if actual_digest.as_str() != stored_digest {
            return Err(StoreError::InvalidInput(
                "revision source payload digest mismatch",
            ));
        }
        Ok(Some(StoredRevisionSource {
            project_id: project_id.clone(),
            revision_id: revision_id.clone(),
            source,
            payload_digest: ContentDigest::parse(stored_digest)
                .map_err(|_| StoreError::InvalidInput("invalid stored revision source digest"))?,
        }))
    }

    /// Register a verified immutable artifact and link it to persisted evidence.
    ///
    /// The object must already exist in the filesystem store. If the SQLite
    /// transaction fails, the object remains an unreferenced immutable object;
    /// this is safe and can be reclaimed by a future conservative collector.
    pub fn attach_artifact(
        &mut self,
        artifacts: &ArtifactStore,
        evidence_id: &str,
        digest: &ContentDigest,
        role: &str,
    ) -> Result<ArtifactLink, StoreError> {
        validate_prefixed_uuid(evidence_id, "evd")?;
        if role.trim().is_empty() {
            return Err(StoreError::InvalidInput("artifact role must not be empty"));
        }
        // Lock ordering is lifecycle lock first, then SQLite transaction.
        // Hold it across verification and the complete metadata/link commit so
        // a cooperating collector cannot observe a false orphan.
        let lifecycle = artifacts.lock_shared()?;
        artifacts.verify_with_lock(&lifecycle, digest)?;
        let size_bytes = artifacts.size_with_lock(&lifecycle, digest)?;
        let size_i64 = i64::try_from(size_bytes)
            .map_err(|_| StoreError::InvalidInput("artifact is too large for SQLite metadata"))?;

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let evidence_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM evidence WHERE id = ?1)",
            params![evidence_id],
            |row| row.get(0),
        )?;
        if !evidence_exists {
            return Err(StoreError::EvidenceNotPersisted(evidence_id.to_owned()));
        }
        let retirement_started: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM artifact_retirement_events WHERE digest = ?1
             )",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if retirement_started {
            return Err(StoreError::InvalidInput(
                "artifact with retirement history cannot be attached again",
            ));
        }
        tx.execute(
            "INSERT OR IGNORE INTO artifact_objects(digest, size_bytes) VALUES (?1, ?2)",
            params![digest.as_str(), size_i64],
        )?;
        let stored_size: i64 = tx.query_row(
            "SELECT size_bytes FROM artifact_objects WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if stored_size != size_i64 {
            return Err(StoreError::InvalidInput(
                "artifact metadata size conflicts with object",
            ));
        }
        tx.execute(
            "INSERT INTO evidence_artifacts(evidence_id, digest, role) VALUES (?1, ?2, ?3)",
            params![evidence_id, digest.as_str(), role],
        )?;
        tx.commit()?;
        Ok(ArtifactLink {
            evidence_id: evidence_id.to_owned(),
            digest: digest.clone(),
            size_bytes,
            role: role.to_owned(),
        })
    }

    /// Compare SQLite artifact metadata with a verified filesystem inventory.
    ///
    /// This operation is read-only. It never removes objects or staging files.
    pub fn audit_artifacts(
        &self,
        artifacts: &ArtifactStore,
    ) -> Result<ArtifactAuditReport, StoreError> {
        // Keep shared lifecycle access until both the filesystem inventory and
        // SQLite reference snapshot have been collected. This excludes a
        // future exclusive collector, while remaining diagnostic relative to
        // concurrent shared writers and attachments.
        let lifecycle = artifacts.lock_shared()?;
        let inventory = artifacts.inventory_with_lock(&lifecycle)?;
        let mut database = BTreeMap::<String, (u64, u64)>::new();
        {
            let mut statement = self.connection.prepare(
                "SELECT ao.digest, ao.size_bytes, COUNT(ea.digest)
                 FROM artifact_objects ao
                 LEFT JOIN evidence_artifacts ea ON ea.digest = ao.digest
                 GROUP BY ao.digest, ao.size_bytes ORDER BY ao.digest",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (digest, size, references) = row?;
                let size = u64::try_from(size)
                    .map_err(|_| StoreError::InvalidInput("stored artifact size is negative"))?;
                let references = u64::try_from(references).map_err(|_| {
                    StoreError::InvalidInput("stored artifact reference count is negative")
                })?;
                database.insert(digest, (size, references));
            }
        }

        let mut findings = Vec::new();
        let mut seen_database = std::collections::BTreeSet::new();
        for object in inventory.objects {
            let Some(digest) = object.digest else {
                findings.push(ArtifactAuditFinding {
                    identifier: object.relative_path.clone(),
                    status: ArtifactAuditStatus::InvalidPath,
                    database_size_bytes: None,
                    filesystem_size_bytes: object.size_bytes,
                    reference_count: 0,
                    path: Some(object.relative_path),
                });
                continue;
            };
            let key = digest.as_str().to_owned();
            let metadata = database.get(&key).copied();
            if metadata.is_some() {
                seen_database.insert(key.clone());
            }
            let (database_size_bytes, reference_count) = metadata
                .map(|(size, references)| (Some(size), references))
                .unwrap_or((None, 0));
            let status = match object.integrity {
                ArtifactInventoryIntegrity::InvalidAddress => ArtifactAuditStatus::InvalidPath,
                ArtifactInventoryIntegrity::Corrupt => ArtifactAuditStatus::Corrupt,
                ArtifactInventoryIntegrity::Unreadable => ArtifactAuditStatus::Unreadable,
                ArtifactInventoryIntegrity::Valid => match metadata {
                    Some((database_size, _)) if Some(database_size) != object.size_bytes => {
                        ArtifactAuditStatus::SizeMismatch
                    }
                    Some((_, references)) if references > 0 => ArtifactAuditStatus::Referenced,
                    _ => ArtifactAuditStatus::Unreferenced,
                },
            };
            findings.push(ArtifactAuditFinding {
                identifier: key,
                status,
                database_size_bytes,
                filesystem_size_bytes: object.size_bytes,
                reference_count,
                path: Some(object.relative_path),
            });
        }
        for (digest, (database_size, references)) in database {
            if seen_database.contains(&digest) {
                continue;
            }
            let status = if ContentDigest::parse(digest.clone()).is_ok() {
                ArtifactAuditStatus::Missing
            } else {
                ArtifactAuditStatus::InvalidMetadata
            };
            findings.push(ArtifactAuditFinding {
                identifier: digest,
                status,
                database_size_bytes: Some(database_size),
                filesystem_size_bytes: None,
                reference_count: references,
                path: None,
            });
        }
        findings.sort_by(|left, right| left.identifier.cmp(&right.identifier));
        Ok(ArtifactAuditReport {
            findings,
            staging_entries: inventory.staging_entries,
        })
    }
    /// Build a deterministic, read-only GC plan using an explicit cutoff.
    ///
    /// The exclusive lifecycle lock prevents cooperating writers and
    /// attachments from changing the CAS while the candidate snapshot is
    /// assembled. The returned plan is diagnostic only and must be
    /// recomputed under exclusive access before any future deletion.
    pub fn plan_artifact_gc(
        &self,
        artifacts: &ArtifactStore,
        cutoff_unix_seconds: u64,
    ) -> Result<ArtifactGcPlan, StoreError> {
        let lifecycle = artifacts.lock_exclusive()?;
        let inventory = artifacts.inventory_with_lock(&lifecycle)?;

        let mut database = BTreeMap::<String, (u64, u64)>::new();
        {
            let mut statement = self.connection.prepare(
                "SELECT ao.digest, ao.size_bytes, COUNT(ea.digest)
                 FROM artifact_objects ao
                 LEFT JOIN evidence_artifacts ea ON ea.digest = ao.digest
                 GROUP BY ao.digest, ao.size_bytes ORDER BY ao.digest",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (digest, size, references) = row?;
                let size = u64::try_from(size)
                    .map_err(|_| StoreError::InvalidInput("stored artifact size is negative"))?;
                let references = u64::try_from(references).map_err(|_| {
                    StoreError::InvalidInput("stored artifact reference count is negative")
                })?;
                database.insert(digest, (size, references));
            }
        }

        let mut candidates = Vec::new();
        let mut blocked = Vec::new();
        for object in inventory.objects {
            let Some(digest) = object.digest else {
                blocked.push(ArtifactGcBlockedEntry {
                    identifier: object.relative_path.clone(),
                    blocker: ArtifactGcBlocker::InvalidPath,
                    path: Some(object.relative_path),
                });
                continue;
            };
            let identifier = digest.as_str().to_owned();
            let metadata = database.get(&identifier).copied();

            let blocker = match object.integrity {
                ArtifactInventoryIntegrity::InvalidAddress => Some(ArtifactGcBlocker::InvalidPath),
                ArtifactInventoryIntegrity::Corrupt => Some(ArtifactGcBlocker::Corrupt),
                ArtifactInventoryIntegrity::Unreadable => Some(ArtifactGcBlocker::Unreadable),
                ArtifactInventoryIntegrity::Valid => match metadata {
                    Some((_db_size, references)) if references > 0 => {
                        Some(ArtifactGcBlocker::Referenced)
                    }
                    Some((db_size, _)) if Some(db_size) != object.size_bytes => {
                        Some(ArtifactGcBlocker::SizeMismatch)
                    }
                    _ if object.modified_unix_seconds.is_none() => {
                        Some(ArtifactGcBlocker::TimestampUnavailable)
                    }
                    _ if object.modified_unix_seconds.unwrap_or(u64::MAX) > cutoff_unix_seconds => {
                        Some(ArtifactGcBlocker::TooRecent)
                    }
                    _ => None,
                },
            };

            if let Some(blocker) = blocker {
                blocked.push(ArtifactGcBlockedEntry {
                    identifier,
                    blocker,
                    path: Some(object.relative_path),
                });
                continue;
            }

            // A valid object with no metadata row is a filesystem orphan.
            // It can only be listed after the caller's explicit age cutoff;
            // this planner never performs deletion.
            candidates.push(ArtifactGcCandidate {
                digest,
                path: object.relative_path,
                size_bytes: object.size_bytes.unwrap_or_default(),
                modified_unix_seconds: object.modified_unix_seconds.unwrap_or_default(),
                reference_count: metadata.map(|(_, references)| references).unwrap_or(0),
                database_metadata_present: metadata.is_some(),
            });
        }

        candidates.sort_by(|left, right| left.digest.as_str().cmp(right.digest.as_str()));
        blocked.sort_by(|left, right| left.identifier.cmp(&right.identifier));
        Ok(ArtifactGcPlan {
            cutoff_unix_seconds,
            candidates,
            blocked,
            staging_entries: inventory.staging_entries,
        })
    }

    /// Execute an explicitly approved digest set against a fresh GC plan.
    ///
    /// The caller must provide the digests that have received its required
    /// human or policy approval. This method never treats a dry-run plan as
    /// authorization: it recomputes eligibility, then each journal transition
    /// independently reacquires exclusive lifecycle access and rechecks the
    /// relevant invariants. Existing candidate/authorized states are resumed;
    /// failed attempts start a new candidate cycle; completed history is
    /// terminal and unexpected object reappearance is not silently collected.
    pub fn execute_approved_artifact_gc(
        &mut self,
        artifacts: &ArtifactStore,
        approved_digests: &[ContentDigest],
        cutoff_unix_seconds: u64,
        recorded_at_unix_seconds: u64,
        reason: &str,
    ) -> Result<ArtifactGcExecutionReport, StoreError> {
        if reason.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "garbage collection reason must not be empty",
            ));
        }
        let mut requested = std::collections::BTreeSet::new();
        for digest in approved_digests {
            if !requested.insert(digest.as_str().to_owned()) {
                return Err(StoreError::InvalidInput(
                    "approved garbage collection digests must be unique",
                ));
            }
        }

        let plan = self.plan_artifact_gc(artifacts, cutoff_unix_seconds)?;
        let eligible: std::collections::BTreeSet<String> = plan
            .candidates
            .iter()
            .map(|candidate| candidate.digest.as_str().to_owned())
            .collect();
        let mut report = ArtifactGcExecutionReport {
            cutoff_unix_seconds,
            approved_count: approved_digests.len(),
            fresh_candidate_count: plan.candidates.len(),
            blocked: plan.blocked,
            staging_entries: plan.staging_entries,
            entries: Vec::new(),
        };

        for digest in approved_digests {
            let key = digest.as_str().to_owned();
            let mut entry = ArtifactGcExecutionEntry {
                digest: digest.clone(),
                status: ArtifactGcExecutionStatus::NotEligible,
                events: Vec::new(),
                detail: None,
            };
            if !eligible.contains(&key) {
                entry.detail =
                    Some("digest is not a candidate in the freshly recomputed GC plan".to_owned());
                report.entries.push(entry);
                continue;
            }

            let history = self.load_artifact_retirement_events(digest)?;
            let mut latest = history.last().map(|event| event.state);
            if latest == Some(ArtifactRetirementState::DeletionCompleted) {
                entry.status = ArtifactGcExecutionStatus::TerminalHistoryConflict;
                entry.detail = Some(
                    "completed retirement history is terminal; unexpected object reappearance requires manual reconciliation"
                        .to_owned(),
                );
                report.entries.push(entry);
                continue;
            }

            if latest != Some(ArtifactRetirementState::CandidateRecorded)
                && latest != Some(ArtifactRetirementState::DeletionAuthorized)
            {
                match self.record_artifact_retirement_candidate(
                    artifacts,
                    digest,
                    cutoff_unix_seconds,
                    recorded_at_unix_seconds,
                    reason,
                ) {
                    Ok(event) => {
                        latest = Some(event.state);
                        entry.events.push(event);
                    }
                    Err(error) => {
                        entry.status = ArtifactGcExecutionStatus::CandidateRecordingFailed;
                        entry.detail = Some(error.to_string());
                        report.entries.push(entry);
                        continue;
                    }
                }
            }

            if latest != Some(ArtifactRetirementState::DeletionAuthorized) {
                match self.authorize_artifact_retirement(
                    artifacts,
                    digest,
                    cutoff_unix_seconds,
                    recorded_at_unix_seconds,
                    reason,
                ) {
                    Ok(event) => entry.events.push(event),
                    Err(error) => {
                        entry.status = ArtifactGcExecutionStatus::AuthorizationFailed;
                        entry.detail = Some(error.to_string());
                        report.entries.push(entry);
                        continue;
                    }
                }
            }

            match self.collect_authorized_artifact(
                artifacts,
                digest,
                recorded_at_unix_seconds,
                reason,
            ) {
                Ok(event) => {
                    entry.status = ArtifactGcExecutionStatus::Completed;
                    if entry.events.last().map(|event| event.event_id.as_str())
                        != Some(event.event_id.as_str())
                    {
                        entry.events.push(event);
                    }
                }
                Err(error) => {
                    entry.status = ArtifactGcExecutionStatus::CollectionFailed;
                    entry.detail = Some(error.to_string());
                }
            }
            report.entries.push(entry);
        }
        Ok(report)
    }

    /// Record an approval for one candidate in an exact, freshly revalidated plan.
    ///
    /// The supplied dry-run plan must match the current plan byte-for-byte after
    /// canonical JSON normalization. The approval is bound to both the complete
    /// plan digest and the individual candidate digest; execution must revalidate
    /// these values again before any destructive operation.
    #[allow(clippy::too_many_arguments)]
    pub fn approve_artifact_gc_candidate(
        &mut self,
        artifacts: &ArtifactStore,
        supplied_plan: &ArtifactGcPlan,
        digest: &ContentDigest,
        actor: &str,
        rationale: &str,
        recorded_at_unix_seconds: u64,
        expires_at_unix_seconds: Option<u64>,
    ) -> Result<ArtifactGcApprovalEvent, StoreError> {
        if actor.trim().is_empty() || rationale.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "approval actor and rationale must not be empty",
            ));
        }
        if expires_at_unix_seconds.is_some_and(|expiry| expiry < recorded_at_unix_seconds) {
            return Err(StoreError::InvalidInput(
                "approval expiry must not precede its recorded timestamp",
            ));
        }
        let fresh_plan = self.plan_artifact_gc(artifacts, supplied_plan.cutoff_unix_seconds)?;
        let supplied_digest = canonical_digest(supplied_plan)?;
        let fresh_digest = canonical_digest(&fresh_plan)?;
        if supplied_digest != fresh_digest {
            return Err(StoreError::InvalidInput(
                "GC plan changed; refresh the plan before recording approval",
            ));
        }
        let candidate = fresh_plan
            .candidates
            .iter()
            .find(|candidate| candidate.digest == *digest)
            .ok_or(StoreError::InvalidInput(
                "approved digest is not a candidate in the fresh GC plan",
            ))?;
        let plan_digest = fresh_digest;
        let candidate_digest = canonical_digest(candidate)?;
        let event = ArtifactGcApprovalEvent {
            event_id: format!("aev_{}", uuid::Uuid::now_v7()),
            approval_id: format!("apr_{}", uuid::Uuid::now_v7()),
            digest: digest.clone(),
            action: ArtifactGcApprovalAction::Approved,
            plan_digest,
            candidate_digest,
            cutoff_unix_seconds: fresh_plan.cutoff_unix_seconds,
            actor: actor.trim().to_owned(),
            rationale: rationale.trim().to_owned(),
            recorded_at_unix_seconds,
            expires_at_unix_seconds,
        };
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        append_gc_approval_event_tx(&tx, &event)?;
        tx.commit()?;
        Ok(event)
    }

    /// Revoke an existing approval without modifying or deleting its history.
    pub fn revoke_artifact_gc_approval(
        &mut self,
        approval_id: &str,
        actor: &str,
        rationale: &str,
        recorded_at_unix_seconds: u64,
    ) -> Result<ArtifactGcApprovalEvent, StoreError> {
        validate_prefixed_uuid(approval_id, "apr")?;
        if actor.trim().is_empty() || rationale.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "revocation actor and rationale must not be empty",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let history = load_gc_approval_events_tx(&tx, approval_id)?;
        let Some(original) = history.first() else {
            return Err(StoreError::InvalidInput("approval does not exist"));
        };
        if original.action != ArtifactGcApprovalAction::Approved
            || history.last().map(|event| event.action) != Some(ArtifactGcApprovalAction::Approved)
        {
            return Err(StoreError::InvalidInput(
                "approval is already revoked or has invalid history",
            ));
        }
        if recorded_at_unix_seconds < original.recorded_at_unix_seconds {
            return Err(StoreError::InvalidInput(
                "revocation timestamp precedes approval timestamp",
            ));
        }
        let event = ArtifactGcApprovalEvent {
            event_id: format!("aev_{}", uuid::Uuid::now_v7()),
            approval_id: approval_id.to_owned(),
            digest: original.digest.clone(),
            action: ArtifactGcApprovalAction::Revoked,
            plan_digest: original.plan_digest.clone(),
            candidate_digest: original.candidate_digest.clone(),
            cutoff_unix_seconds: original.cutoff_unix_seconds,
            actor: actor.trim().to_owned(),
            rationale: rationale.trim().to_owned(),
            recorded_at_unix_seconds,
            // The original expiry remains in the approval event. A revocation
            // event has no expiry of its own and may be recorded after expiry.
            expires_at_unix_seconds: None,
        };
        append_gc_approval_event_tx(&tx, &event)?;
        tx.commit()?;
        Ok(event)
    }

    /// Execute one durable GC approval while holding the CAS lifecycle lock.
    ///
    /// The deletion-authorization event is committed before unlink, so recovery
    /// intent survives process termination and completion-transaction failure.
    /// That durable event is the execution linearization point: a revocation
    /// committed afterward does not cancel an already-authorized retirement.
    /// The explicit timestamp keeps expiry evaluation deterministic.
    pub fn execute_artifact_gc_approval(
        &mut self,
        artifacts: &ArtifactStore,
        approval_id: &str,
        now_unix_seconds: u64,
        recorded_at_unix_seconds: u64,
        reason: &str,
    ) -> Result<ArtifactRetirementEvent, StoreError> {
        self.execute_artifact_gc_approval_with_removal(
            artifacts,
            approval_id,
            now_unix_seconds,
            recorded_at_unix_seconds,
            reason,
            |store, lifecycle, digest| store.remove_with_lock(lifecycle, digest),
        )
    }

    fn execute_artifact_gc_approval_with_removal<F>(
        &mut self,
        artifacts: &ArtifactStore,
        approval_id: &str,
        now_unix_seconds: u64,
        recorded_at_unix_seconds: u64,
        reason: &str,
        remove: F,
    ) -> Result<ArtifactRetirementEvent, StoreError>
    where
        F: FnOnce(
            &ArtifactStore,
            &ArtifactLifecycleGuard,
            &ContentDigest,
        ) -> Result<bool, ArtifactStoreError>,
    {
        validate_prefixed_uuid(approval_id, "apr")?;
        if reason.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "garbage collection reason must not be empty",
            ));
        }

        // Lock order is lifecycle lock, then SQLite write transaction everywhere.
        let lifecycle = artifacts.lock_exclusive()?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let approval_history = load_gc_approval_events_tx(&tx, approval_id)?;
        let Some(approval) = approval_history.first() else {
            return Err(StoreError::InvalidInput("approval does not exist"));
        };
        if approval.action != ArtifactGcApprovalAction::Approved
            || approval_history.last().map(|event| event.action)
                != Some(ArtifactGcApprovalAction::Approved)
        {
            return Err(StoreError::InvalidInput("approval is revoked or invalid"));
        }
        if approval
            .expires_at_unix_seconds
            .is_some_and(|expiry| now_unix_seconds >= expiry)
        {
            return Err(StoreError::InvalidInput("approval has expired"));
        }

        // Rebuild the exact plan under both locks. This deliberately mirrors the
        // public planner rather than calling it (which would reacquire the lock).
        let inventory = artifacts.inventory_with_lock(&lifecycle)?;
        let mut database = BTreeMap::<String, (u64, u64)>::new();
        {
            let mut statement = tx.prepare(
                "SELECT ao.digest, ao.size_bytes, COUNT(ea.digest)
                 FROM artifact_objects ao
                 LEFT JOIN evidence_artifacts ea ON ea.digest = ao.digest
                 GROUP BY ao.digest, ao.size_bytes ORDER BY ao.digest",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (digest, size, references) = row?;
                database.insert(
                    digest,
                    (
                        u64::try_from(size).map_err(|_| {
                            StoreError::InvalidInput("stored artifact size is negative")
                        })?,
                        u64::try_from(references).map_err(|_| {
                            StoreError::InvalidInput("stored artifact reference count is negative")
                        })?,
                    ),
                );
            }
        }

        let mut candidates = Vec::new();
        let mut blocked = Vec::new();
        for object in inventory.objects {
            let Some(digest) = object.digest else {
                blocked.push(ArtifactGcBlockedEntry {
                    identifier: object.relative_path.clone(),
                    blocker: ArtifactGcBlocker::InvalidPath,
                    path: Some(object.relative_path),
                });
                continue;
            };
            let identifier = digest.as_str().to_owned();
            let metadata = database.get(&identifier).copied();
            let blocker = match object.integrity {
                ArtifactInventoryIntegrity::InvalidAddress => Some(ArtifactGcBlocker::InvalidPath),
                ArtifactInventoryIntegrity::Corrupt => Some(ArtifactGcBlocker::Corrupt),
                ArtifactInventoryIntegrity::Unreadable => Some(ArtifactGcBlocker::Unreadable),
                ArtifactInventoryIntegrity::Valid => match metadata {
                    Some((_, references)) if references > 0 => Some(ArtifactGcBlocker::Referenced),
                    Some((db_size, _)) if Some(db_size) != object.size_bytes => {
                        Some(ArtifactGcBlocker::SizeMismatch)
                    }
                    _ if object.modified_unix_seconds.is_none() => {
                        Some(ArtifactGcBlocker::TimestampUnavailable)
                    }
                    _ if object.modified_unix_seconds.unwrap_or(u64::MAX)
                        > approval.cutoff_unix_seconds =>
                    {
                        Some(ArtifactGcBlocker::TooRecent)
                    }
                    _ => None,
                },
            };
            if let Some(blocker) = blocker {
                blocked.push(ArtifactGcBlockedEntry {
                    identifier,
                    blocker,
                    path: Some(object.relative_path),
                });
            } else {
                candidates.push(ArtifactGcCandidate {
                    digest,
                    path: object.relative_path,
                    size_bytes: object.size_bytes.unwrap_or_default(),
                    modified_unix_seconds: object.modified_unix_seconds.unwrap_or_default(),
                    reference_count: metadata.map(|(_, refs)| refs).unwrap_or(0),
                    database_metadata_present: metadata.is_some(),
                });
            }
        }
        candidates.sort_by(|left, right| left.digest.as_str().cmp(right.digest.as_str()));
        blocked.sort_by(|left, right| left.identifier.cmp(&right.identifier));
        let fresh_plan = ArtifactGcPlan {
            cutoff_unix_seconds: approval.cutoff_unix_seconds,
            candidates,
            blocked,
            staging_entries: inventory.staging_entries,
        };
        if canonical_digest(&fresh_plan)? != approval.plan_digest {
            return Err(StoreError::InvalidInput(
                "approval is stale because the GC plan has changed",
            ));
        }
        let candidate = fresh_plan
            .candidates
            .iter()
            .find(|candidate| candidate.digest == approval.digest)
            .ok_or(StoreError::InvalidInput(
                "approved artifact is no longer a GC candidate",
            ))?;
        if canonical_digest(candidate)? != approval.candidate_digest {
            return Err(StoreError::InvalidInput(
                "approval is stale because the GC candidate has changed",
            ));
        }

        let digest = &approval.digest;
        let size_bytes = candidate.size_bytes;
        let size_i64 = i64::try_from(size_bytes)
            .map_err(|_| StoreError::InvalidInput("artifact is too large for SQLite metadata"))?;
        artifacts.verify_with_lock(&lifecycle, digest)?;
        let modified = artifacts.modified_unix_seconds_with_lock(&lifecycle, digest)?;
        if modified > approval.cutoff_unix_seconds {
            return Err(StoreError::InvalidInput(
                "artifact is newer than the approved retirement cutoff",
            ));
        }

        // Preserve the metadata row required by the append-only retirement FK.
        tx.execute(
            "INSERT OR IGNORE INTO artifact_objects(digest, size_bytes) VALUES (?1, ?2)",
            params![digest.as_str(), size_i64],
        )?;
        let stored_size: i64 = tx.query_row(
            "SELECT size_bytes FROM artifact_objects WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if stored_size != size_i64 {
            return Err(StoreError::InvalidInput(
                "artifact metadata size conflicts with object",
            ));
        }
        let references: i64 = tx.query_row(
            "SELECT COUNT(*) FROM evidence_artifacts WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if references != 0 {
            return Err(StoreError::InvalidInput(
                "referenced artifacts cannot be physically retired",
            ));
        }

        let previous: Option<(String, i64)> = tx
            .query_row(
                "SELECT state, observed_size_bytes FROM artifact_retirement_events
                 WHERE digest = ?1 ORDER BY inserted_sequence DESC LIMIT 1",
                params![digest.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let previous_state = previous
            .as_ref()
            .map(|(state, _)| ArtifactRetirementState::parse(state))
            .transpose()?;
        if previous_state == Some(ArtifactRetirementState::DeletionCompleted) {
            return Err(StoreError::InvalidInput(
                "completed retirement history is terminal",
            ));
        }
        if let Some((_, previous_size)) = previous.as_ref() {
            if u64::try_from(*previous_size).ok() != Some(size_bytes) {
                return Err(StoreError::InvalidInput(
                    "artifact size changed since retirement candidate recording",
                ));
            }
        }

        if previous_state != Some(ArtifactRetirementState::CandidateRecorded)
            && previous_state != Some(ArtifactRetirementState::DeletionAuthorized)
        {
            let candidate_event = ArtifactRetirementEvent {
                event_id: format!("ret_{}", uuid::Uuid::now_v7()),
                digest: digest.clone(),
                state: ArtifactRetirementState::CandidateRecorded,
                recorded_at_unix_seconds,
                cutoff_unix_seconds: approval.cutoff_unix_seconds,
                observed_size_bytes: size_bytes,
                reason: reason.trim().to_owned(),
            };
            append_retirement_event_tx(&tx, &candidate_event)?;
        }
        if previous_state != Some(ArtifactRetirementState::DeletionAuthorized) {
            let authorized = ArtifactRetirementEvent {
                event_id: format!("ret_{}", uuid::Uuid::now_v7()),
                digest: digest.clone(),
                state: ArtifactRetirementState::DeletionAuthorized,
                recorded_at_unix_seconds,
                cutoff_unix_seconds: approval.cutoff_unix_seconds,
                observed_size_bytes: size_bytes,
                reason: reason.trim().to_owned(),
            };
            append_retirement_event_tx(&tx, &authorized)?;
        }

        // Re-read the complete ledger immediately before unlink, within the
        // same write transaction that excludes concurrent revocation commits.
        let final_history = load_gc_approval_events_tx(&tx, approval_id)?;
        if final_history.len() != 1
            || final_history[0].action != ArtifactGcApprovalAction::Approved
            || final_history[0].digest != *digest
            || final_history[0].plan_digest != approval.plan_digest
            || final_history[0].candidate_digest != approval.candidate_digest
            || final_history[0]
                .expires_at_unix_seconds
                .is_some_and(|expiry| now_unix_seconds >= expiry)
        {
            return Err(StoreError::InvalidInput(
                "approval is no longer active at the deletion boundary",
            ));
        }
        artifacts.verify_with_lock(&lifecycle, digest)?;
        if artifacts.size_with_lock(&lifecycle, digest)? != size_bytes
            || artifacts.modified_unix_seconds_with_lock(&lifecycle, digest)?
                > approval.cutoff_unix_seconds
        {
            return Err(StoreError::InvalidInput(
                "artifact changed after approval validation",
            ));
        }
        let references: i64 = tx.query_row(
            "SELECT COUNT(*) FROM evidence_artifacts WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if references != 0 {
            return Err(StoreError::InvalidInput(
                "artifact acquired evidence references before deletion",
            ));
        }

        // The durable DeletionAuthorized event is the linearization point for
        // destructive execution. Commit it before unlink so a process crash or
        // a later SQLite commit failure can never erase the recovery intent.
        // A revocation committed after this point does not cancel this already
        // authorized in-flight retirement.
        tx.commit()?;

        // Keep the exclusive CAS lifecycle lock for the entire operation. A
        // separate transaction records the outcome; the authorization above
        // remains durable if this transaction cannot commit.
        let completion_tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Err(removal_error) = remove(artifacts, &lifecycle, digest) {
            // remove_with_lock may report a directory-sync failure after unlink.
            // If the object remains, record failure. If it is absent, leave the
            // durable authorization as the recovery marker.
            if artifacts.entry_exists_with_lock(&lifecycle, digest)? {
                let failed = ArtifactRetirementEvent {
                    event_id: format!("ret_{}", uuid::Uuid::now_v7()),
                    digest: digest.clone(),
                    state: ArtifactRetirementState::DeletionFailed,
                    recorded_at_unix_seconds,
                    cutoff_unix_seconds: approval.cutoff_unix_seconds,
                    observed_size_bytes: size_bytes,
                    reason: format!("{}: {}", reason.trim(), removal_error),
                };
                append_retirement_event_tx(&completion_tx, &failed)?;
                completion_tx.commit()?;
            } else {
                completion_tx.commit()?;
            }
            return Err(removal_error.into());
        }

        let completed = ArtifactRetirementEvent {
            event_id: format!("ret_{}", uuid::Uuid::now_v7()),
            digest: digest.clone(),
            state: ArtifactRetirementState::DeletionCompleted,
            recorded_at_unix_seconds,
            cutoff_unix_seconds: approval.cutoff_unix_seconds,
            observed_size_bytes: size_bytes,
            reason: reason.trim().to_owned(),
        };
        append_retirement_event_tx(&completion_tx, &completed)?;
        completion_tx.commit()?;
        Ok(completed)
    }

    /// Validate that an approval is active and still matches the current GC snapshot.
    ///
    /// This is a read-only preflight check. Destructive execution must repeat the
    /// same checks while holding the exclusive artifact lifecycle lock and the
    /// SQLite IMMEDIATE transaction through the unlink boundary.
    pub fn validate_artifact_gc_approval(
        &self,
        artifacts: &ArtifactStore,
        approval_id: &str,
        now_unix_seconds: u64,
    ) -> Result<ArtifactGcApprovalEvent, StoreError> {
        validate_prefixed_uuid(approval_id, "apr")?;
        let history = load_gc_approval_events(&self.connection, approval_id)?;
        let Some(approval) = history.first() else {
            return Err(StoreError::InvalidInput("approval does not exist"));
        };
        if approval.action != ArtifactGcApprovalAction::Approved
            || history.last().map(|event| event.action) != Some(ArtifactGcApprovalAction::Approved)
        {
            return Err(StoreError::InvalidInput("approval is revoked or invalid"));
        }
        if approval
            .expires_at_unix_seconds
            .is_some_and(|expiry| now_unix_seconds >= expiry)
        {
            return Err(StoreError::InvalidInput("approval has expired"));
        }

        let fresh_plan = self.plan_artifact_gc(artifacts, approval.cutoff_unix_seconds)?;
        if canonical_digest(&fresh_plan)? != approval.plan_digest {
            return Err(StoreError::InvalidInput(
                "approval is stale because the GC plan has changed",
            ));
        }
        let candidate = fresh_plan
            .candidates
            .iter()
            .find(|candidate| candidate.digest == approval.digest)
            .ok_or(StoreError::InvalidInput(
                "approved artifact is no longer a GC candidate",
            ))?;
        if canonical_digest(candidate)? != approval.candidate_digest {
            return Err(StoreError::InvalidInput(
                "approval is stale because the GC candidate has changed",
            ));
        }
        Ok(approval.clone())
    }

    /// Load and validate the complete append-only history for one approval.
    pub fn load_artifact_gc_approval_events(
        &self,
        approval_id: &str,
    ) -> Result<Vec<ArtifactGcApprovalEvent>, StoreError> {
        validate_prefixed_uuid(approval_id, "apr")?;
        load_gc_approval_events(&self.connection, approval_id)
    }

    /// Record a verified, aged, unreferenced object as a retirement candidate.
    ///
    /// This is an append-only journal operation, not deletion authorization.
    /// The explicit timestamps make the decision reproducible; no wall clock
    /// is consulted. The exclusive lifecycle lock is held through the SQLite
    /// transaction so a cooperating attachment cannot race this check.
    pub fn record_artifact_retirement_candidate(
        &mut self,
        artifacts: &ArtifactStore,
        digest: &ContentDigest,
        cutoff_unix_seconds: u64,
        recorded_at_unix_seconds: u64,
        reason: &str,
    ) -> Result<ArtifactRetirementEvent, StoreError> {
        if reason.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "retirement reason must not be empty",
            ));
        }
        let lifecycle = artifacts.lock_exclusive()?;
        artifacts.verify_with_lock(&lifecycle, digest)?;
        let size_bytes = artifacts.size_with_lock(&lifecycle, digest)?;
        let size_i64 = i64::try_from(size_bytes)
            .map_err(|_| StoreError::InvalidInput("artifact is too large for SQLite metadata"))?;
        let modified = artifacts.modified_unix_seconds_with_lock(&lifecycle, digest)?;
        if modified > cutoff_unix_seconds {
            return Err(StoreError::InvalidInput(
                "artifact is newer than the retirement cutoff",
            ));
        }

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO artifact_objects(digest, size_bytes) VALUES (?1, ?2)",
            params![digest.as_str(), size_i64],
        )?;
        let stored_size: i64 = tx.query_row(
            "SELECT size_bytes FROM artifact_objects WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if stored_size != size_i64 {
            return Err(StoreError::InvalidInput(
                "artifact metadata size conflicts with object",
            ));
        }
        let references: i64 = tx.query_row(
            "SELECT COUNT(*) FROM evidence_artifacts WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if references != 0 {
            return Err(StoreError::InvalidInput(
                "referenced artifacts cannot be retired",
            ));
        }

        let previous_state: Option<String> = tx
            .query_row(
                "SELECT state FROM artifact_retirement_events
                 WHERE digest = ?1 ORDER BY inserted_sequence DESC LIMIT 1",
                params![digest.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(previous_state) = previous_state {
            let previous = ArtifactRetirementState::parse(&previous_state)?;
            if previous != ArtifactRetirementState::DeletionFailed {
                return Err(StoreError::InvalidInput(
                    "retirement candidate already has a non-retryable journal state",
                ));
            }
        }

        let event = ArtifactRetirementEvent {
            event_id: format!("ret_{}", uuid::Uuid::now_v7()),
            digest: digest.clone(),
            state: ArtifactRetirementState::CandidateRecorded,
            recorded_at_unix_seconds,
            cutoff_unix_seconds,
            observed_size_bytes: size_bytes,
            reason: reason.to_owned(),
        };
        append_retirement_event_tx(&tx, &event)?;
        tx.commit()?;
        Ok(event)
    }

    /// Authorize a previously recorded retirement candidate after a fresh check.
    ///
    /// This appends intent only. It does not unlink the object. The object,
    /// size, age, SQLite metadata, and reference count are revalidated while
    /// exclusive lifecycle access is held.
    pub fn authorize_artifact_retirement(
        &mut self,
        artifacts: &ArtifactStore,
        digest: &ContentDigest,
        cutoff_unix_seconds: u64,
        recorded_at_unix_seconds: u64,
        reason: &str,
    ) -> Result<ArtifactRetirementEvent, StoreError> {
        if reason.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "retirement reason must not be empty",
            ));
        }
        let lifecycle = artifacts.lock_exclusive()?;
        artifacts.verify_with_lock(&lifecycle, digest)?;
        let size_bytes = artifacts.size_with_lock(&lifecycle, digest)?;
        let size_i64 = i64::try_from(size_bytes)
            .map_err(|_| StoreError::InvalidInput("artifact is too large for SQLite metadata"))?;
        let modified = artifacts.modified_unix_seconds_with_lock(&lifecycle, digest)?;
        if modified > cutoff_unix_seconds {
            return Err(StoreError::InvalidInput(
                "artifact is newer than the authorization cutoff",
            ));
        }

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Option<(String, i64)> = tx
            .query_row(
                "SELECT state, observed_size_bytes
                 FROM artifact_retirement_events
                 WHERE digest = ?1 ORDER BY inserted_sequence DESC LIMIT 1",
                params![digest.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((previous_state, previous_size)) = previous else {
            return Err(StoreError::InvalidInput(
                "artifact has no recorded retirement candidate",
            ));
        };
        let previous_state = ArtifactRetirementState::parse(&previous_state)?;
        if !valid_retirement_transition(
            Some(previous_state),
            ArtifactRetirementState::DeletionAuthorized,
        ) {
            return Err(StoreError::InvalidInput(
                "artifact retirement is not eligible for authorization",
            ));
        }
        if u64::try_from(previous_size).ok() != Some(size_bytes) {
            return Err(StoreError::InvalidInput(
                "artifact size changed since retirement candidate recording",
            ));
        }
        let stored_size: i64 = tx.query_row(
            "SELECT size_bytes FROM artifact_objects WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if stored_size != size_i64 {
            return Err(StoreError::InvalidInput(
                "artifact metadata size conflicts with object",
            ));
        }
        let references: i64 = tx.query_row(
            "SELECT COUNT(*) FROM evidence_artifacts WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if references != 0 {
            return Err(StoreError::InvalidInput(
                "referenced artifacts cannot be authorized for retirement",
            ));
        }

        let event = ArtifactRetirementEvent {
            event_id: format!("ret_{}", uuid::Uuid::now_v7()),
            digest: digest.clone(),
            state: ArtifactRetirementState::DeletionAuthorized,
            recorded_at_unix_seconds,
            cutoff_unix_seconds,
            observed_size_bytes: size_bytes,
            reason: reason.to_owned(),
        };
        append_retirement_event_tx(&tx, &event)?;
        tx.commit()?;
        Ok(event)
    }

    /// Execute an authorized retirement, or reconcile an interrupted unlink.
    ///
    /// The exclusive lifecycle lock is acquired before the SQLite IMMEDIATE
    /// transaction. The authorization event is already durable from the
    /// preceding API call. If the object is absent, this is treated as the
    /// crash window after unlink and before completion-event commit.
    pub fn collect_authorized_artifact(
        &mut self,
        artifacts: &ArtifactStore,
        digest: &ContentDigest,
        recorded_at_unix_seconds: u64,
        reason: &str,
    ) -> Result<ArtifactRetirementEvent, StoreError> {
        if reason.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "retirement reason must not be empty",
            ));
        }
        let lifecycle = artifacts.lock_exclusive()?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Option<(String, i64, i64, String, String, i64)> = tx
            .query_row(
                "SELECT state, observed_size_bytes, cutoff_unix_seconds, reason, event_id,
                        recorded_at_unix_seconds
                 FROM artifact_retirement_events
                 WHERE digest = ?1 ORDER BY inserted_sequence DESC LIMIT 1",
                params![digest.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            state_value,
            observed_size,
            cutoff,
            previous_reason,
            previous_id,
            previous_recorded_at,
        )) = previous
        else {
            return Err(StoreError::InvalidInput(
                "artifact has no retirement journal history",
            ));
        };
        let state = ArtifactRetirementState::parse(&state_value)?;
        let observed_size_bytes = u64::try_from(observed_size)
            .map_err(|_| StoreError::InvalidInput("negative retirement object size"))?;
        let cutoff_unix_seconds = u64::try_from(cutoff)
            .map_err(|_| StoreError::InvalidInput("negative retirement cutoff"))?;
        if state == ArtifactRetirementState::DeletionCompleted {
            tx.commit()?;
            return Ok(ArtifactRetirementEvent {
                event_id: previous_id,
                digest: digest.clone(),
                state,
                recorded_at_unix_seconds: u64::try_from(previous_recorded_at)
                    .map_err(|_| StoreError::InvalidInput("negative retirement timestamp"))?,
                cutoff_unix_seconds,
                observed_size_bytes,
                reason: previous_reason,
            });
        }
        if state != ArtifactRetirementState::DeletionAuthorized {
            return Err(StoreError::InvalidInput(
                "artifact retirement does not have deletion authorization",
            ));
        }

        let stored_size: i64 = tx.query_row(
            "SELECT size_bytes FROM artifact_objects WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if u64::try_from(stored_size).ok() != Some(observed_size_bytes) {
            return Err(StoreError::InvalidInput(
                "artifact metadata size conflicts with retirement authorization",
            ));
        }
        let references: i64 = tx.query_row(
            "SELECT COUNT(*) FROM evidence_artifacts WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if references != 0 {
            return Err(StoreError::InvalidInput(
                "referenced artifacts cannot be physically retired",
            ));
        }

        if artifacts.entry_exists_with_lock(&lifecycle, digest)? {
            let current_size = match artifacts.size_if_present_with_lock(&lifecycle, digest) {
                Ok(Some(size)) => Some(size),
                Ok(None) => None,
                Err(validation_error) => {
                    // A namespace entry can remain after authorization while no
                    // longer being a valid regular CAS object. Preserve that
                    // failed state instead of losing it to an early validation
                    // return (for example, when an object path is a directory).
                    let failed = ArtifactRetirementEvent {
                        event_id: format!("ret_{}", uuid::Uuid::now_v7()),
                        digest: digest.clone(),
                        state: ArtifactRetirementState::DeletionFailed,
                        recorded_at_unix_seconds,
                        cutoff_unix_seconds,
                        observed_size_bytes,
                        reason: format!("{}: {}", reason, validation_error),
                    };
                    append_retirement_event_tx(&tx, &failed)?;
                    tx.commit()?;
                    return Err(validation_error.into());
                }
            };
            if let Some(current_size) = current_size {
                if current_size != observed_size_bytes {
                    return Err(StoreError::InvalidInput(
                        "artifact size changed after deletion authorization",
                    ));
                }
                if let Err(removal_error) = artifacts.remove_with_lock(&lifecycle, digest) {
                    if artifacts.entry_exists_with_lock(&lifecycle, digest)? {
                        let failed = ArtifactRetirementEvent {
                            event_id: format!("ret_{}", uuid::Uuid::now_v7()),
                            digest: digest.clone(),
                            state: ArtifactRetirementState::DeletionFailed,
                            recorded_at_unix_seconds,
                            cutoff_unix_seconds,
                            observed_size_bytes,
                            reason: format!("{}: {}", reason, removal_error),
                        };
                        append_retirement_event_tx(&tx, &failed)?;
                        tx.commit()?;
                    }
                    return Err(removal_error.into());
                }
            }
        }

        let completed = ArtifactRetirementEvent {
            event_id: format!("ret_{}", uuid::Uuid::now_v7()),
            digest: digest.clone(),
            state: ArtifactRetirementState::DeletionCompleted,
            recorded_at_unix_seconds,
            cutoff_unix_seconds,
            observed_size_bytes,
            reason: reason.to_owned(),
        };
        append_retirement_event_tx(&tx, &completed)?;
        tx.commit()?;
        Ok(completed)
    }

    /// Recover every digest whose latest journal event is deletion_authorized.
    ///
    /// Call this explicitly during application startup after opening both the
    /// SQLite store and the corresponding ArtifactStore. Each digest is
    /// reconciled independently; an integrity or filesystem failure for one
    /// object is reported without preventing recovery of the others.
    pub fn recover_authorized_artifact_retirements(
        &mut self,
        artifacts: &ArtifactStore,
        recorded_at_unix_seconds: u64,
        reason: &str,
    ) -> Result<ArtifactRetirementRecoveryReport, StoreError> {
        if reason.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "retirement recovery reason must not be empty",
            ));
        }
        let mut statement = self.connection.prepare(
            "SELECT event.digest
             FROM artifact_retirement_events AS event
             WHERE event.state = 'deletion_authorized'
               AND event.inserted_sequence = (
                   SELECT MAX(latest.inserted_sequence)
                   FROM artifact_retirement_events AS latest
                   WHERE latest.digest = event.digest
               )
             ORDER BY event.digest",
        )?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut pending = Vec::new();
        for row in rows {
            let value = row?;
            pending
                .push(ContentDigest::parse(value).map_err(|_| {
                    StoreError::InvalidInput("stored retirement digest is invalid")
                })?);
        }
        drop(statement);

        let attempted = pending.len();
        let mut report = ArtifactRetirementRecoveryReport {
            attempted,
            completed: Vec::new(),
            failures: Vec::new(),
        };
        for digest in pending {
            match self.collect_authorized_artifact(
                artifacts,
                &digest,
                recorded_at_unix_seconds,
                reason,
            ) {
                Ok(event) => report.completed.push(event),
                Err(error) => report.failures.push(ArtifactRetirementRecoveryFailure {
                    digest,
                    error: error.to_string(),
                }),
            }
        }
        Ok(report)
    }

    /// Load the append-only retirement history for one digest.
    pub fn load_artifact_retirement_events(
        &self,
        digest: &ContentDigest,
    ) -> Result<Vec<ArtifactRetirementEvent>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT event_id, digest, state, recorded_at_unix_seconds,
                    cutoff_unix_seconds, observed_size_bytes, reason
             FROM artifact_retirement_events
             WHERE digest = ?1 ORDER BY inserted_sequence",
        )?;
        let rows = statement.query_map(params![digest.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;
        let mut events = Vec::new();
        let mut previous_state = None;
        let mut previous_size = None;
        for row in rows {
            let (event_id, digest_value, state_value, recorded_at, cutoff, size, reason) = row?;
            validate_prefixed_uuid(&event_id, "ret")?;
            if reason.trim().is_empty() {
                return Err(StoreError::InvalidInput(
                    "stored retirement event has an empty reason",
                ));
            }
            let digest = ContentDigest::parse(digest_value)
                .map_err(|_| StoreError::InvalidInput("stored retirement digest is invalid"))?;
            let state = ArtifactRetirementState::parse(&state_value)?;
            if !valid_retirement_transition(previous_state, state) {
                return Err(StoreError::InvalidInput(
                    "stored retirement journal has an invalid state transition",
                ));
            }
            let observed_size_bytes = u64::try_from(size)
                .map_err(|_| StoreError::InvalidInput("negative retirement object size"))?;
            if previous_size.is_some_and(|previous| previous != observed_size_bytes) {
                return Err(StoreError::InvalidInput(
                    "stored retirement journal has inconsistent object sizes",
                ));
            }
            let event = ArtifactRetirementEvent {
                event_id,
                digest,
                state,
                recorded_at_unix_seconds: u64::try_from(recorded_at)
                    .map_err(|_| StoreError::InvalidInput("negative retirement timestamp"))?,
                cutoff_unix_seconds: u64::try_from(cutoff)
                    .map_err(|_| StoreError::InvalidInput("negative retirement cutoff"))?,
                observed_size_bytes,
                reason,
            };
            previous_state = Some(state);
            previous_size = Some(observed_size_bytes);
            events.push(event);
        }
        Ok(events)
    }

    /// List immutable artifact links for an evidence record.
    pub fn load_artifact_links(&self, evidence_id: &str) -> Result<Vec<ArtifactLink>, StoreError> {
        validate_prefixed_uuid(evidence_id, "evd")?;
        let mut statement = self.connection.prepare(
            "SELECT ea.evidence_id, ea.digest, ao.size_bytes, ea.role
             FROM evidence_artifacts ea
             LEFT JOIN artifact_objects ao ON ao.digest = ea.digest
             WHERE ea.evidence_id = ?1 ORDER BY ea.digest, ea.role",
        )?;
        let rows = statement.query_map(params![evidence_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut links = Vec::new();
        for row in rows {
            let (evidence_id, digest, size, role) = row?;
            let size = size.ok_or(StoreError::ArtifactLinkMetadataMissing {
                evidence_id: evidence_id.clone(),
                digest: digest.clone(),
            })?;
            let size_bytes = u64::try_from(size)
                .map_err(|_| StoreError::InvalidInput("stored artifact size is negative"))?;
            links.push(ArtifactLink {
                evidence_id,
                digest: ContentDigest::parse(digest)
                    .map_err(|_| StoreError::InvalidInput("stored artifact digest is invalid"))?,
                size_bytes,
                role,
            });
        }
        Ok(links)
    }

    /// Validate the complete stored history plus the candidate, then append atomically.
    pub fn append_evidence(&mut self, evidence: &Evidence) -> Result<ContentDigest, StoreError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut history = load_all_evidence_tx(&tx)?;
        history.push(evidence.clone());
        validate_evidence_set(&history)?;

        let payload = String::from_utf8(canonical_json(evidence)?)
            .map_err(|_| StoreError::InvalidInput("canonical JSON must be UTF-8"))?;
        let digest = canonical_digest(evidence)?;
        tx.execute(
            "INSERT INTO evidence
             (id, project_id, revision_id, activity_id, supersedes, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                evidence.id,
                evidence.project_id.as_str(),
                evidence.revision_id.as_ref().map(RevisionId::as_str),
                evidence.activity_id,
                evidence.supersedes,
                payload,
                digest.as_str(),
            ],
        )?;
        tx.commit()?;
        Ok(digest)
    }

    pub fn load_evidence(&self, project_id: &ProjectId) -> Result<Vec<Evidence>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT payload_json, payload_digest FROM evidence WHERE project_id = ?1 ORDER BY id ASC",
        )?;
        let rows = statement.query_map(params![project_id.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut evidence = Vec::new();
        for row in rows {
            let (payload, digest) = row?;
            evidence.push(decode_verified_evidence(&payload, &digest)?);
        }
        validate_evidence_set(&evidence)?;
        Ok(evidence)
    }

    /// Start an immutable plan run and append its first ledger event.
    pub fn start_verifier_plan_run(
        &mut self,
        run_id: &str,
        plan_json: &str,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        materialization_digest: &ContentDigest,
        plan_digest: &ContentDigest,
    ) -> Result<(), StoreError> {
        validate_prefixed_uuid(run_id, "vpr")?;
        let plan: serde_json::Value = serde_json::from_str(plan_json)?;
        let canonical = canonical_json(&plan)?;
        if canonical.as_slice() != plan_json.as_bytes() {
            return Err(StoreError::InvalidInput(
                "verifier plan summary JSON must be canonical",
            ));
        }
        let plan_payload_digest = canonical_digest(&plan)?;
        let plan_id = plan
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or(StoreError::InvalidInput("verifier plan has no identifier"))?;
        validate_prefixed_uuid(plan_id, "vpl")?;
        let invocations = plan
            .get("invocations")
            .and_then(serde_json::Value::as_array)
            .filter(|items| !items.is_empty())
            .ok_or(StoreError::InvalidInput("verifier plan has no invocations"))?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored_materialization: Option<String> = tx
            .query_row(
                "SELECT manifest_digest FROM revision_materializations
                 WHERE project_id = ?1 AND revision_id = ?2",
                params![project_id.as_str(), revision_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if stored_materialization.as_deref() != Some(materialization_digest.as_str()) {
            return Err(StoreError::InvalidInput(
                "plan run materialization does not match the revision binding",
            ));
        }
        tx.execute(
            "INSERT INTO verifier_plan_runs
             (run_id, plan_id, plan_digest, plan_json, project_id, revision_id,
              materialization_digest, plan_payload_digest, invocation_start_tracking)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
            params![
                run_id,
                plan_id,
                plan_digest.as_str(),
                plan_json,
                project_id.as_str(),
                revision_id.as_str(),
                materialization_digest.as_str(),
                plan_payload_digest.as_str()
            ],
        )?;
        let payload = serde_json::json!({
            "plan_id": plan_id,
            "plan_digest": plan_digest.as_str(),
            "invocation_count": invocations.len()
        });
        let payload_json = String::from_utf8(canonical_json(&payload)?)
            .map_err(|_| StoreError::InvalidInput("plan event JSON must be UTF-8"))?;
        let payload_digest = canonical_digest(&payload)?;
        tx.execute(
            "INSERT INTO verifier_plan_run_events
             (event_id, run_id, event_type, payload_json, payload_digest)
             VALUES (?1, ?2, 'started', ?3, ?4)",
            params![
                format!("pev_{}", uuid::Uuid::now_v7()),
                run_id,
                payload_json,
                payload_digest.as_str()
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Durably record that the coordinator has begun processing an invocation.
    /// This is committed before workflow setup or process launch, so an
    /// unfinished start is conservatively treated as having an unknown outcome.
    pub fn start_verifier_plan_run_invocation(
        &mut self,
        run_id: &str,
        ordinal: u64,
        invocation_id: &str,
    ) -> Result<StoredVerifierPlanInvocationStart, StoreError> {
        validate_prefixed_uuid(run_id, "vpr")?;
        validate_prefixed_uuid(invocation_id, "vin")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let plan_json: String = tx
            .query_row(
                "SELECT plan_json FROM verifier_plan_runs WHERE run_id = ?1",
                params![run_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(StoreError::InvalidInput("unknown verifier plan run"))?;
        let plan: serde_json::Value = serde_json::from_str(&plan_json)?;
        let invocations = plan
            .get("invocations")
            .and_then(serde_json::Value::as_array)
            .ok_or(StoreError::InvalidInput("stored verifier plan is invalid"))?;
        let index = usize::try_from(ordinal)
            .map_err(|_| StoreError::InvalidInput("invocation ordinal exceeds platform range"))?;
        if invocations
            .get(index)
            .and_then(|item| item.get("id"))
            .and_then(serde_json::Value::as_str)
            != Some(invocation_id)
        {
            return Err(StoreError::InvalidInput(
                "invocation start does not match declared plan order",
            ));
        }
        let terminal_count: u64 = tx.query_row(
            "SELECT COUNT(*) FROM verifier_plan_run_events
             WHERE run_id = ?1 AND ordinal IS NOT NULL",
            params![run_id],
            |row| row.get(0),
        )?;
        let start_count: u64 = tx.query_row(
            "SELECT COUNT(*) FROM verifier_plan_invocation_starts WHERE run_id = ?1",
            params![run_id],
            |row| row.get(0),
        )?;
        let finalized: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM verifier_plan_run_events
             WHERE run_id = ?1 AND event_type = 'finalized')",
            params![run_id],
            |row| row.get(0),
        )?;
        if finalized || ordinal != terminal_count || start_count != terminal_count {
            return Err(StoreError::InvalidInput(
                "invocation start is out of order or another invocation is unresolved",
            ));
        }
        let payload = serde_json::json!({
            "status": "invocation_started",
            "ordinal": ordinal,
            "invocation_id": invocation_id
        });
        let payload_json = String::from_utf8(canonical_json(&payload)?)
            .map_err(|_| StoreError::InvalidInput("invocation start JSON must be UTF-8"))?;
        let payload_digest = canonical_digest(&payload)?;
        let start_id = format!("pvs_{}", uuid::Uuid::now_v7());
        tx.execute(
            "INSERT INTO verifier_plan_invocation_starts
             (start_id, run_id, ordinal, invocation_id, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                start_id,
                run_id,
                i64::try_from(ordinal).map_err(|_| StoreError::InvalidInput(
                    "invocation ordinal exceeds SQLite range"
                ))?,
                invocation_id,
                payload_json,
                payload_digest.as_str()
            ],
        )?;
        tx.commit()?;
        Ok(StoredVerifierPlanInvocationStart {
            start_id,
            ordinal,
            invocation_id: invocation_id.to_owned(),
            payload,
            payload_digest,
        })
    }

    /// Append one ordered invocation result. Completed events must bind an
    /// already-persisted verifier execution and its Evidence.
    pub fn append_verifier_plan_run_invocation(
        &mut self,
        run_id: &str,
        event: &VerifierPlanRunInvocationEvent,
    ) -> Result<StoredVerifierPlanRunEvent, StoreError> {
        let ordinal = event.ordinal;
        let invocation_id = event.invocation_id.as_str();
        let event_type = event.event_type;
        let payload = &event.payload;
        let execution_id = event.execution_id.as_deref();
        let evidence_id = event.evidence_id.as_deref();
        validate_prefixed_uuid(run_id, "vpr")?;
        validate_prefixed_uuid(invocation_id, "vin")?;
        if !matches!(
            event_type,
            VerifierPlanRunEventType::Completed
                | VerifierPlanRunEventType::WorkflowError
                | VerifierPlanRunEventType::NotRun
        ) {
            return Err(StoreError::InvalidInput("invalid invocation event type"));
        }
        match (event_type, execution_id, evidence_id) {
            (VerifierPlanRunEventType::Completed, Some(execution), Some(evidence)) => {
                validate_prefixed_uuid(execution, "vex")?;
                validate_prefixed_uuid(evidence, "evd")?;
            }
            (VerifierPlanRunEventType::Completed, _, _) | (_, Some(_), _) | (_, _, Some(_)) => {
                return Err(StoreError::InvalidInput(
                    "only completed events may reference an execution and Evidence",
                ));
            }
            _ => {}
        }
        let payload_json = String::from_utf8(canonical_json(payload)?)
            .map_err(|_| StoreError::InvalidInput("plan event JSON must be UTF-8"))?;
        let payload_digest = canonical_digest(payload)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let run: Option<String> = tx
            .query_row(
                "SELECT plan_json FROM verifier_plan_runs WHERE run_id = ?1",
                params![run_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(plan_json) = run else {
            return Err(StoreError::InvalidInput("unknown verifier plan run"));
        };
        let plan: serde_json::Value = serde_json::from_str(&plan_json)?;
        let invocations = plan
            .get("invocations")
            .and_then(serde_json::Value::as_array)
            .ok_or(StoreError::InvalidInput("stored verifier plan is invalid"))?;
        let ordinal_index = usize::try_from(ordinal)
            .map_err(|_| StoreError::InvalidInput("invocation ordinal exceeds platform range"))?;
        if invocations
            .get(ordinal_index)
            .and_then(|item| item.get("id"))
            .and_then(serde_json::Value::as_str)
            != Some(invocation_id)
        {
            return Err(StoreError::InvalidInput(
                "invocation event does not match the declared plan order",
            ));
        }
        let existing_count: u64 = tx.query_row(
            "SELECT COUNT(*) FROM verifier_plan_run_events
             WHERE run_id = ?1 AND ordinal IS NOT NULL",
            params![run_id],
            |row| row.get(0),
        )?;
        if ordinal != existing_count {
            return Err(StoreError::InvalidInput(
                "invocation events must be appended in declared order",
            ));
        }
        let started: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM verifier_plan_invocation_starts
             WHERE run_id = ?1 AND ordinal = ?2 AND invocation_id = ?3)",
            params![
                run_id,
                i64::try_from(ordinal).map_err(|_| StoreError::InvalidInput(
                    "invocation ordinal exceeds SQLite range"
                ))?,
                invocation_id
            ],
            |row| row.get(0),
        )?;
        if matches!(
            event_type,
            VerifierPlanRunEventType::Completed | VerifierPlanRunEventType::WorkflowError
        ) && !started
        {
            return Err(StoreError::InvalidInput(
                "invocation result has no durable start record",
            ));
        }
        if event_type == VerifierPlanRunEventType::NotRun && started {
            return Err(StoreError::InvalidInput(
                "not-run invocation unexpectedly has a start record",
            ));
        }
        let finalized: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM verifier_plan_run_events
             WHERE run_id = ?1 AND event_type = 'finalized')",
            params![run_id],
            |row| row.get(0),
        )?;
        if finalized {
            return Err(StoreError::InvalidInput("verifier plan run is finalized"));
        }
        if let (Some(execution), Some(evidence)) = (execution_id, evidence_id) {
            let matching: bool = tx.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM verifier_executions v
                    JOIN verifier_plan_runs r ON r.run_id = ?1
                    WHERE v.id = ?2 AND v.evidence_id = ?3
                      AND v.project_id = r.project_id AND v.revision_id = r.revision_id
                      AND v.materialization_digest = r.materialization_digest
                )",
                params![run_id, execution, evidence],
                |row| row.get(0),
            )?;
            if !matching {
                return Err(StoreError::InvalidInput(
                    "execution and Evidence do not belong to this plan run revision",
                ));
            }
        }
        let event_id = format!("pev_{}", uuid::Uuid::now_v7());
        tx.execute(
            "INSERT INTO verifier_plan_run_events
             (event_id, run_id, ordinal, invocation_id, event_type, payload_json,
              payload_digest, execution_id, evidence_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                event_id,
                run_id,
                i64::try_from(ordinal).map_err(|_| StoreError::InvalidInput(
                    "invocation ordinal exceeds SQLite range"
                ))?,
                invocation_id,
                event_type.as_str(),
                payload_json,
                payload_digest.as_str(),
                execution_id,
                evidence_id
            ],
        )?;
        tx.commit()?;
        Ok(StoredVerifierPlanRunEvent {
            event_id,
            ordinal: Some(ordinal),
            invocation_id: Some(invocation_id.to_owned()),
            event_type,
            payload: payload.clone(),
            payload_digest,
            execution_id: execution_id.map(str::to_owned),
            evidence_id: evidence_id.map(str::to_owned),
        })
    }

    /// Append the final report only after every declared invocation has an event.
    pub fn finalize_verifier_plan_run(
        &mut self,
        run_id: &str,
        report: &serde_json::Value,
    ) -> Result<StoredVerifierPlanRunEvent, StoreError> {
        validate_prefixed_uuid(run_id, "vpr")?;
        let payload_json = String::from_utf8(canonical_json(report)?)
            .map_err(|_| StoreError::InvalidInput("plan report JSON must be UTF-8"))?;
        let payload_digest = canonical_digest(report)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let plan_json: String = tx.query_row(
            "SELECT plan_json FROM verifier_plan_runs WHERE run_id = ?1",
            params![run_id],
            |row| row.get(0),
        )?;
        let plan: serde_json::Value = serde_json::from_str(&plan_json)?;
        let expected = plan
            .get("invocations")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len)
            .ok_or(StoreError::InvalidInput("stored verifier plan is invalid"))?;
        let actual: usize = tx.query_row(
            "SELECT COUNT(*) FROM verifier_plan_run_events
             WHERE run_id = ?1 AND ordinal IS NOT NULL",
            params![run_id],
            |row| row.get(0),
        )?;
        let finalized: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM verifier_plan_run_events
             WHERE run_id = ?1 AND event_type = 'finalized')",
            params![run_id],
            |row| row.get(0),
        )?;
        if actual != expected || finalized {
            return Err(StoreError::InvalidInput(
                "plan run cannot be finalized before all invocation results are recorded",
            ));
        }
        let event_id = format!("pev_{}", uuid::Uuid::now_v7());
        tx.execute(
            "INSERT INTO verifier_plan_run_events
             (event_id, run_id, event_type, payload_json, payload_digest)
             VALUES (?1, ?2, 'finalized', ?3, ?4)",
            params![event_id, run_id, payload_json, payload_digest.as_str()],
        )?;
        tx.commit()?;
        Ok(StoredVerifierPlanRunEvent {
            event_id,
            ordinal: None,
            invocation_id: None,
            event_type: VerifierPlanRunEventType::Finalized,
            payload: report.clone(),
            payload_digest,
            execution_id: None,
            evidence_id: None,
        })
    }

    /// Record an idempotent interruption checkpoint without replaying or finalizing the run.
    /// The redacted plan summary is insufficient to reconstruct the original invocation arguments,
    /// environment values, executable paths, or other omitted fields; recovery is inspection-only.
    pub fn record_verifier_plan_run_interruption(
        &mut self,
        run_id: &str,
        reason: &str,
    ) -> Result<StoredVerifierPlanRunRecovery, StoreError> {
        validate_prefixed_uuid(run_id, "vpr")?;
        if reason.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "interruption reason must not be empty",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let plan_json: String = tx
            .query_row(
                "SELECT plan_json FROM verifier_plan_runs WHERE run_id = ?1",
                params![run_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(StoreError::InvalidInput("unknown verifier plan run"))?;
        let existing: Option<(String, i64, Option<String>, i64, String, String)> = tx
            .query_row(
                "SELECT recovery_id, next_ordinal, next_invocation_id, completed_invocation_count,
                    payload_json, payload_digest
             FROM verifier_plan_run_recoveries WHERE run_id = ?1",
                params![run_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;
        if let Some((recovery_id, ordinal, next_id, completed, payload_json, digest)) = existing {
            validate_prefixed_uuid(&recovery_id, "vrc")?;
            let payload: serde_json::Value = serde_json::from_str(&payload_json)?;
            let payload_digest = canonical_digest(&payload)?;
            if payload_digest.as_str() != digest {
                return Err(StoreError::InvalidInput(
                    "stored recovery payload digest mismatch",
                ));
            }
            let plan: serde_json::Value = serde_json::from_str(&plan_json)?;
            let invocations = plan
                .get("invocations")
                .and_then(serde_json::Value::as_array)
                .ok_or(StoreError::InvalidInput("stored verifier plan is invalid"))?;
            let next_ordinal = u64::try_from(ordinal)
                .map_err(|_| StoreError::InvalidInput("stored recovery ordinal is invalid"))?;
            let completed_invocation_count = u64::try_from(completed)
                .map_err(|_| StoreError::InvalidInput("stored recovery count is invalid"))?;
            let expected_ordinal: u64 = tx.query_row(
                "SELECT COUNT(*) FROM verifier_plan_run_events
                 WHERE run_id = ?1 AND ordinal IS NOT NULL",
                params![run_id],
                |row| row.get(0),
            )?;
            let expected_completed: u64 = tx.query_row(
                "SELECT COUNT(*) FROM verifier_plan_run_events
                 WHERE run_id = ?1 AND event_type = 'completed'",
                params![run_id],
                |row| row.get(0),
            )?;
            let expected_next_id = usize::try_from(next_ordinal)
                .ok()
                .and_then(|index| invocations.get(index))
                .and_then(|item| item.get("id"))
                .and_then(serde_json::Value::as_str);
            let start_tracking: i64 = tx.query_row(
                "SELECT invocation_start_tracking FROM verifier_plan_runs WHERE run_id = ?1",
                params![run_id],
                |row| row.get(0),
            )?;
            let expected_next_started = match start_tracking {
                0 => None,
                1 => Some(tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM verifier_plan_invocation_starts
                     WHERE run_id = ?1 AND ordinal = ?2)",
                    params![
                        run_id,
                        i64::try_from(next_ordinal).map_err(|_| {
                            StoreError::InvalidInput("recovery ordinal exceeds SQLite range")
                        })?
                    ],
                    |row| row.get(0),
                )?),
                _ => {
                    return Err(StoreError::InvalidInput(
                        "stored invocation start tracking flag is invalid",
                    ));
                }
            };
            let payload_next_id = payload.get("next_invocation_id").and_then(|value| {
                if value.is_null() {
                    None
                } else {
                    value.as_str()
                }
            });
            let payload_next_started = payload
                .get("next_invocation_started")
                .and_then(serde_json::Value::as_bool);
            if payload.get("status").and_then(serde_json::Value::as_str)
                != Some("interrupted_incomplete")
                || payload
                    .get("automatic_resume")
                    .and_then(serde_json::Value::as_bool)
                    != Some(false)
                || payload
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .is_none_or(|value| value.trim().is_empty())
                || next_ordinal != expected_ordinal
                || next_id.as_deref() != expected_next_id
                || completed_invocation_count != expected_completed
                || payload
                    .get("next_ordinal")
                    .and_then(serde_json::Value::as_u64)
                    != Some(next_ordinal)
                || payload_next_id != expected_next_id
                || payload
                    .get("completed_invocation_count")
                    .and_then(serde_json::Value::as_u64)
                    != Some(completed_invocation_count)
                || payload_next_started != expected_next_started
            {
                return Err(StoreError::InvalidInput(
                    "stored recovery checkpoint does not match the plan ledger",
                ));
            }
            tx.commit()?;
            return Ok(StoredVerifierPlanRunRecovery {
                recovery_id,
                next_ordinal,
                next_invocation_id: next_id,
                next_invocation_started: expected_next_started,
                completed_invocation_count,
                payload,
                payload_digest,
            });
        }
        let finalized: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM verifier_plan_run_events
             WHERE run_id = ?1 AND event_type = 'finalized')",
            params![run_id],
            |row| row.get(0),
        )?;
        if finalized {
            return Err(StoreError::InvalidInput(
                "finalized verifier plan run cannot be recovered",
            ));
        }
        let plan: serde_json::Value = serde_json::from_str(&plan_json)?;
        let invocations = plan
            .get("invocations")
            .and_then(serde_json::Value::as_array)
            .ok_or(StoreError::InvalidInput("stored verifier plan is invalid"))?;
        let next_ordinal: u64 = tx.query_row(
            "SELECT COUNT(*) FROM verifier_plan_run_events
             WHERE run_id = ?1 AND ordinal IS NOT NULL",
            params![run_id],
            |row| row.get(0),
        )?;
        let next_index = usize::try_from(next_ordinal)
            .map_err(|_| StoreError::InvalidInput("recovery ordinal exceeds platform range"))?;
        let next_invocation_id = invocations
            .get(next_index)
            .and_then(|item| item.get("id"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let start_tracking: bool = tx.query_row(
            "SELECT invocation_start_tracking FROM verifier_plan_runs WHERE run_id = ?1",
            params![run_id],
            |row| row.get::<_, i64>(0).map(|value| value != 0),
        )?;
        let next_invocation_started = if start_tracking {
            Some(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM verifier_plan_invocation_starts
                 WHERE run_id = ?1 AND ordinal = ?2)",
                params![
                    run_id,
                    i64::try_from(next_ordinal).map_err(|_| {
                        StoreError::InvalidInput("recovery ordinal exceeds SQLite range")
                    })?
                ],
                |row| row.get(0),
            )?)
        } else {
            None
        };
        let completed_invocation_count: u64 = tx.query_row(
            "SELECT COUNT(*) FROM verifier_plan_run_events
             WHERE run_id = ?1 AND event_type = 'completed'",
            params![run_id],
            |row| row.get(0),
        )?;
        let payload = serde_json::json!({
            "status": "interrupted_incomplete",
            "reason": reason,
            "next_ordinal": next_ordinal,
            "next_invocation_id": next_invocation_id.clone(),
            "next_invocation_started": next_invocation_started,
            "completed_invocation_count": completed_invocation_count,
            "automatic_resume": false
        });
        let payload_json = String::from_utf8(canonical_json(&payload)?)
            .map_err(|_| StoreError::InvalidInput("recovery payload JSON must be UTF-8"))?;
        let payload_digest = canonical_digest(&payload)?;
        let recovery_id = format!("vrc_{}", uuid::Uuid::now_v7());
        tx.execute(
            "INSERT INTO verifier_plan_run_recoveries
             (recovery_id, run_id, next_ordinal, next_invocation_id,
              completed_invocation_count, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                recovery_id,
                run_id,
                i64::try_from(next_ordinal).map_err(|_| StoreError::InvalidInput(
                    "recovery ordinal exceeds SQLite range"
                ))?,
                next_invocation_id,
                i64::try_from(completed_invocation_count)
                    .map_err(|_| StoreError::InvalidInput("recovery count exceeds SQLite range"))?,
                payload_json,
                payload_digest.as_str()
            ],
        )?;
        tx.commit()?;
        Ok(StoredVerifierPlanRunRecovery {
            recovery_id,
            next_ordinal,
            next_invocation_id,
            next_invocation_started,
            completed_invocation_count,
            payload,
            payload_digest,
        })
    }

    /// Load a plan run and verify every immutable payload digest and event order.
    pub fn load_verifier_plan_run(
        &self,
        run_id: &str,
    ) -> Result<Option<StoredVerifierPlanRun>, StoreError> {
        validate_prefixed_uuid(run_id, "vpr")?;
        let row: Option<(String, String, String, String, String, String, String)> = self
            .connection
            .query_row(
                "SELECT plan_id, plan_digest, plan_json, project_id, revision_id,
                        materialization_digest, plan_payload_digest
                 FROM verifier_plan_runs WHERE run_id = ?1",
                params![run_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((plan_id, digest, plan_json, project, revision, materialization, payload_digest)) =
            row
        else {
            return Ok(None);
        };
        let start_tracking_value: i64 = self.connection.query_row(
            "SELECT invocation_start_tracking FROM verifier_plan_runs WHERE run_id = ?1",
            params![run_id],
            |row| row.get(0),
        )?;
        let invocation_start_tracking = match start_tracking_value {
            0 => false,
            1 => true,
            _ => {
                return Err(StoreError::InvalidInput(
                    "stored invocation start tracking flag is invalid",
                ));
            }
        };
        let plan: serde_json::Value = serde_json::from_str(&plan_json)?;
        let actual_payload_digest = canonical_digest(&plan)?;
        if actual_payload_digest.as_str() != payload_digest
            || plan.get("id").and_then(serde_json::Value::as_str) != Some(plan_id.as_str())
        {
            return Err(StoreError::InvalidInput(
                "stored verifier plan summary digest or identity mismatch",
            ));
        }
        let plan_digest = ContentDigest::parse(digest)
            .map_err(|_| StoreError::InvalidInput("stored full plan digest is invalid"))?;
        let mut statement = self.connection.prepare(
            "SELECT event_id, ordinal, invocation_id, event_type, payload_json,
                    payload_digest, execution_id, evidence_id
             FROM verifier_plan_run_events WHERE run_id = ?1 ORDER BY inserted_sequence",
        )?;
        let rows = statement.query_map(params![run_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
            ))
        })?;
        let mut events = Vec::new();
        let mut expected_ordinal = 0_u64;
        for row in rows {
            let (
                event_id,
                ordinal,
                invocation_id,
                event_type,
                payload_json,
                stored_payload_digest,
                execution_id,
                evidence_id,
            ) = row?;
            validate_prefixed_uuid(&event_id, "pev")?;
            let payload: serde_json::Value = serde_json::from_str(&payload_json)?;
            let payload_digest = canonical_digest(&payload)?;
            if payload_digest.as_str() != stored_payload_digest {
                return Err(StoreError::InvalidInput(
                    "stored plan event digest mismatch",
                ));
            }
            let event_type = VerifierPlanRunEventType::parse(&event_type)?;
            let ordinal = ordinal
                .map(u64::try_from)
                .transpose()
                .map_err(|_| StoreError::InvalidInput("stored plan ordinal is invalid"))?;
            if let Some(value) = ordinal {
                if value != expected_ordinal {
                    return Err(StoreError::InvalidInput(
                        "stored plan event order is invalid",
                    ));
                }
                let expected_invocation_id = plan
                    .get("invocations")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|items| {
                        usize::try_from(value)
                            .ok()
                            .and_then(|index| items.get(index))
                    })
                    .and_then(|item| item.get("id"))
                    .and_then(serde_json::Value::as_str);
                if invocation_id.as_deref() != expected_invocation_id {
                    return Err(StoreError::InvalidInput(
                        "stored invocation event does not match the declared plan",
                    ));
                }
                if !matches!(
                    event_type,
                    VerifierPlanRunEventType::Completed
                        | VerifierPlanRunEventType::WorkflowError
                        | VerifierPlanRunEventType::NotRun
                ) {
                    return Err(StoreError::InvalidInput(
                        "stored invocation event has an invalid event type",
                    ));
                }
                match event_type {
                    VerifierPlanRunEventType::Completed => {
                        if execution_id.is_none()
                            || evidence_id.is_none()
                            || payload.get("state").and_then(serde_json::Value::as_str)
                                != Some("completed")
                            || payload
                                .get("workflow")
                                .and_then(|workflow| workflow.get("execution"))
                                .is_none()
                            || payload
                                .get("workflow")
                                .and_then(|workflow| workflow.get("evidence_id"))
                                .and_then(serde_json::Value::as_str)
                                != evidence_id.as_deref()
                            || payload
                                .get("workflow")
                                .and_then(|workflow| workflow.get("execution"))
                                .and_then(|execution| execution.get("execution_id"))
                                .and_then(serde_json::Value::as_str)
                                != execution_id.as_deref()
                            || !matches!(
                                payload
                                    .get("workflow")
                                    .and_then(|workflow| workflow.get("execution"))
                                    .and_then(|execution| execution.get("outcome"))
                                    .and_then(serde_json::Value::as_str),
                                Some("passed" | "failed" | "timed_out" | "spawn_error")
                            )
                        {
                            return Err(StoreError::InvalidInput(
                                "stored completed event payload does not match its bindings",
                            ));
                        }
                    }
                    VerifierPlanRunEventType::WorkflowError => {
                        if execution_id.is_some()
                            || evidence_id.is_some()
                            || payload.get("state").and_then(serde_json::Value::as_str)
                                != Some("workflow_error")
                            || payload
                                .get("message")
                                .and_then(serde_json::Value::as_str)
                                .is_none_or(str::is_empty)
                        {
                            return Err(StoreError::InvalidInput(
                                "stored workflow-error event payload is invalid",
                            ));
                        }
                    }
                    VerifierPlanRunEventType::NotRun => {
                        if execution_id.is_some()
                            || evidence_id.is_some()
                            || payload.get("state").and_then(serde_json::Value::as_str)
                                != Some("not_run")
                            || payload
                                .get("reason")
                                .and_then(serde_json::Value::as_str)
                                .is_none_or(str::is_empty)
                        {
                            return Err(StoreError::InvalidInput(
                                "stored not-run event payload is invalid",
                            ));
                        }
                    }
                    _ => unreachable!(),
                }
                expected_ordinal += 1;
            } else if event_type == VerifierPlanRunEventType::Started {
                if !events.is_empty()
                    || invocation_id.is_some()
                    || execution_id.is_some()
                    || evidence_id.is_some()
                {
                    return Err(StoreError::InvalidInput(
                        "stored start event is not the first event or has invocation bindings",
                    ));
                }
            } else if event_type == VerifierPlanRunEventType::Finalized {
                if invocation_id.is_some() || execution_id.is_some() || evidence_id.is_some() {
                    return Err(StoreError::InvalidInput(
                        "stored finalization event has invocation bindings",
                    ));
                }
            } else {
                return Err(StoreError::InvalidInput(
                    "stored invocation event is missing its ordinal",
                ));
            }
            events.push(StoredVerifierPlanRunEvent {
                event_id,
                ordinal,
                invocation_id,
                event_type,
                payload,
                payload_digest,
                execution_id,
                evidence_id,
            });
        }
        if events.first().map(|event| event.event_type) != Some(VerifierPlanRunEventType::Started) {
            return Err(StoreError::InvalidInput(
                "verifier plan run has no start event",
            ));
        }
        for event in events
            .iter()
            .filter(|event| event.event_type == VerifierPlanRunEventType::Completed)
        {
            let evidence_id = event
                .evidence_id
                .as_deref()
                .ok_or(StoreError::InvalidInput(
                    "completed plan event has no Evidence binding",
                ))?;
            let stored =
                self.load_verifier_execution(evidence_id)?
                    .ok_or(StoreError::InvalidInput(
                        "completed plan event references a missing verifier execution",
                    ))?;
            let workflow = event
                .payload
                .get("workflow")
                .ok_or(StoreError::InvalidInput(
                    "completed plan event has no workflow payload",
                ))?;
            let event_execution = workflow.get("execution").ok_or(StoreError::InvalidInput(
                "completed plan event has no execution payload",
            ))?;
            let event_execution_digest = workflow
                .get("evidence_payload_digest")
                .and_then(serde_json::Value::as_str);
            if stored.evidence_id != evidence_id
                || event.execution_id.as_deref() != Some(stored.execution.execution_id.as_str())
                || stored.execution.project_id.as_str() != project
                || stored.execution.revision_id.as_str() != revision
                || stored.execution.materialization_digest.as_str() != materialization
                || event_execution != &serde_json::to_value(&stored.execution)?
                || event_execution_digest != Some(stored.payload_digest.as_str())
            {
                return Err(StoreError::InvalidInput(
                    "completed plan event does not match its persisted verifier execution",
                ));
            }
        }
        let invocation_count = plan
            .get("invocations")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len)
            .ok_or(StoreError::InvalidInput("stored verifier plan is invalid"))?;
        let started_count = events
            .iter()
            .filter(|event| event.event_type == VerifierPlanRunEventType::Started)
            .count();
        let finalized_count = events
            .iter()
            .filter(|event| event.event_type == VerifierPlanRunEventType::Finalized)
            .count();
        if started_count != 1
            || events.first().map(|event| event.event_type)
                != Some(VerifierPlanRunEventType::Started)
            || finalized_count > 1
            || (finalized_count == 1
                && (events.last().map(|event| event.event_type)
                    != Some(VerifierPlanRunEventType::Finalized)
                    || expected_ordinal != invocation_count as u64))
        {
            return Err(StoreError::InvalidInput(
                "stored verifier plan event state sequence is invalid",
            ));
        }
        let finalized = finalized_count == 1;
        let mut invocation_starts = Vec::new();
        {
            let mut statement = self.connection.prepare(
                "SELECT start_id, ordinal, invocation_id, payload_json, payload_digest
                 FROM verifier_plan_invocation_starts WHERE run_id = ?1 ORDER BY ordinal",
            )?;
            let rows = statement.query_map(params![run_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?;
            let terminal_events = events
                .iter()
                .filter(|event| event.ordinal.is_some())
                .map(|event| {
                    (
                        event.ordinal.unwrap(),
                        event.invocation_id.as_deref(),
                        event.event_type,
                    )
                })
                .collect::<Vec<_>>();
            for (expected_start_index, row) in rows.enumerate() {
                let expected_start_ordinal = u64::try_from(expected_start_index).map_err(|_| {
                    StoreError::InvalidInput("invocation start count exceeds platform range")
                })?;
                let (start_id, ordinal, invocation_id, payload_json, digest) = row?;
                validate_prefixed_uuid(&start_id, "pvs")?;
                let ordinal = u64::try_from(ordinal).map_err(|_| {
                    StoreError::InvalidInput("stored invocation start ordinal is invalid")
                })?;
                if ordinal != expected_start_ordinal {
                    return Err(StoreError::InvalidInput(
                        "stored invocation start order is invalid",
                    ));
                }
                let expected_id = plan
                    .get("invocations")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|items| usize::try_from(ordinal).ok().and_then(|i| items.get(i)))
                    .and_then(|item| item.get("id"))
                    .and_then(serde_json::Value::as_str);
                if expected_id != Some(invocation_id.as_str()) {
                    return Err(StoreError::InvalidInput(
                        "stored invocation start does not match the declared plan",
                    ));
                }
                let payload: serde_json::Value = serde_json::from_str(&payload_json)?;
                let payload_digest = canonical_digest(&payload)?;
                if payload_digest.as_str() != digest
                    || payload.get("status").and_then(serde_json::Value::as_str)
                        != Some("invocation_started")
                    || payload.get("ordinal").and_then(serde_json::Value::as_u64) != Some(ordinal)
                    || payload
                        .get("invocation_id")
                        .and_then(serde_json::Value::as_str)
                        != Some(invocation_id.as_str())
                {
                    return Err(StoreError::InvalidInput(
                        "stored invocation start payload is invalid",
                    ));
                }
                if let Some((_, terminal_id, terminal_type)) =
                    terminal_events.iter().find(|(o, _, _)| *o == ordinal)
                {
                    if *terminal_id != Some(invocation_id.as_str())
                        || *terminal_type == VerifierPlanRunEventType::NotRun
                    {
                        return Err(StoreError::InvalidInput(
                            "stored invocation start conflicts with its terminal event",
                        ));
                    }
                } else if ordinal != expected_ordinal {
                    return Err(StoreError::InvalidInput(
                        "stored invocation start has no terminal event at the next ordinal",
                    ));
                }
                invocation_starts.push(StoredVerifierPlanInvocationStart {
                    start_id,
                    ordinal,
                    invocation_id,
                    payload,
                    payload_digest,
                });
            }
        }
        let has_start_ledger = !invocation_starts.is_empty();
        if invocation_start_tracking || has_start_ledger {
            for event in events.iter().filter(|event| event.ordinal.is_some()) {
                let started = invocation_starts
                    .iter()
                    .any(|start| Some(start.ordinal) == event.ordinal);
                if matches!(
                    event.event_type,
                    VerifierPlanRunEventType::Completed | VerifierPlanRunEventType::WorkflowError
                ) && !started
                {
                    return Err(StoreError::InvalidInput(
                        "terminal invocation event has no durable start record",
                    ));
                }
                if event.event_type == VerifierPlanRunEventType::NotRun && started {
                    return Err(StoreError::InvalidInput(
                        "not-run invocation has a durable start record",
                    ));
                }
            }
        }
        if invocation_start_tracking {
            let stop_on_non_pass = plan
                .get("stop_on_non_pass")
                .and_then(serde_json::Value::as_bool)
                .ok_or(StoreError::InvalidInput(
                    "stored verifier plan stop policy is invalid",
                ))?;
            let mut fail_fast_triggered = false;
            let mut not_run_seen = false;
            for event in events.iter().filter(|event| event.ordinal.is_some()) {
                match event.event_type {
                    VerifierPlanRunEventType::Completed => {
                        if not_run_seen || fail_fast_triggered {
                            return Err(StoreError::InvalidInput(
                                "completed invocation follows a fail-fast or not-run invocation",
                            ));
                        }
                        let outcome = event
                            .payload
                            .get("workflow")
                            .and_then(|workflow| workflow.get("execution"))
                            .and_then(|execution| execution.get("outcome"))
                            .and_then(serde_json::Value::as_str)
                            .ok_or(StoreError::InvalidInput(
                                "completed invocation has no execution outcome",
                            ))?;
                        if stop_on_non_pass && outcome != "passed" {
                            fail_fast_triggered = true;
                        }
                    }
                    VerifierPlanRunEventType::WorkflowError => {
                        if not_run_seen || fail_fast_triggered {
                            return Err(StoreError::InvalidInput(
                                "workflow error follows a fail-fast or not-run invocation",
                            ));
                        }
                        if stop_on_non_pass {
                            fail_fast_triggered = true;
                        }
                    }
                    VerifierPlanRunEventType::NotRun => {
                        if !stop_on_non_pass || !fail_fast_triggered {
                            return Err(StoreError::InvalidInput(
                                "not-run invocation has no preceding fail-fast condition",
                            ));
                        }
                        not_run_seen = true;
                    }
                    _ => unreachable!(),
                }
            }
        }
        let recovery_row: Option<(String, i64, Option<String>, i64, String, String)> = self
            .connection
            .query_row(
                "SELECT recovery_id, next_ordinal, next_invocation_id, completed_invocation_count,
                        payload_json, payload_digest
                 FROM verifier_plan_run_recoveries WHERE run_id = ?1",
                params![run_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;
        let recovery = recovery_row
            .map(
                |(recovery_id, ordinal, next_id, completed, payload_json, digest)| {
                    validate_prefixed_uuid(&recovery_id, "vrc")?;
                    let payload: serde_json::Value = serde_json::from_str(&payload_json)?;
                    let payload_digest = canonical_digest(&payload)?;
                    if payload_digest.as_str() != digest {
                        return Err(StoreError::InvalidInput(
                            "stored recovery payload digest mismatch",
                        ));
                    }
                    let next_ordinal = u64::try_from(ordinal).map_err(|_| {
                        StoreError::InvalidInput("stored recovery ordinal is invalid")
                    })?;
                    let completed_invocation_count = u64::try_from(completed).map_err(|_| {
                        StoreError::InvalidInput("stored recovery count is invalid")
                    })?;
                    let payload_next_ordinal = payload
                        .get("next_ordinal")
                        .and_then(serde_json::Value::as_u64);
                    let payload_next_id = payload.get("next_invocation_id").and_then(|value| {
                        if value.is_null() {
                            None
                        } else {
                            value.as_str()
                        }
                    });
                    let payload_completed = payload
                        .get("completed_invocation_count")
                        .and_then(serde_json::Value::as_u64);
                    let expected_next_started = if invocation_start_tracking {
                        Some(self.connection.query_row(
                            "SELECT EXISTS(SELECT 1 FROM verifier_plan_invocation_starts
                             WHERE run_id = ?1 AND ordinal = ?2)",
                            params![
                                run_id,
                                i64::try_from(next_ordinal).map_err(|_| {
                                    StoreError::InvalidInput(
                                        "recovery ordinal exceeds SQLite range",
                                    )
                                })?
                            ],
                            |row| row.get(0),
                        )?)
                    } else {
                        None
                    };
                    let payload_next_started = payload
                        .get("next_invocation_started")
                        .and_then(serde_json::Value::as_bool);
                    if payload.get("status").and_then(serde_json::Value::as_str)
                        != Some("interrupted_incomplete")
                        || payload
                            .get("automatic_resume")
                            .and_then(serde_json::Value::as_bool)
                            != Some(false)
                        || payload
                            .get("reason")
                            .and_then(serde_json::Value::as_str)
                            .is_none_or(|reason| reason.trim().is_empty())
                        || payload_next_ordinal != Some(next_ordinal)
                        || payload_next_id != next_id.as_deref()
                        || payload_completed != Some(completed_invocation_count)
                        || payload_next_started != expected_next_started
                    {
                        return Err(StoreError::InvalidInput(
                            "stored recovery payload does not match its record columns",
                        ));
                    }
                    Ok(StoredVerifierPlanRunRecovery {
                        recovery_id,
                        next_ordinal,
                        next_invocation_id: next_id,
                        next_invocation_started: expected_next_started,
                        completed_invocation_count,
                        payload,
                        payload_digest,
                    })
                },
            )
            .transpose()?;
        if finalized && recovery.is_some() {
            return Err(StoreError::InvalidInput(
                "finalized plan run has an interruption recovery record",
            ));
        }
        if let Some(checkpoint) = recovery.as_ref() {
            let expected_next_id = plan
                .get("invocations")
                .and_then(serde_json::Value::as_array)
                .and_then(|items| {
                    usize::try_from(checkpoint.next_ordinal)
                        .ok()
                        .and_then(|i| items.get(i))
                })
                .and_then(|item| item.get("id"))
                .and_then(serde_json::Value::as_str);
            let actual_completed: u64 = events
                .iter()
                .filter(|event| event.event_type == VerifierPlanRunEventType::Completed)
                .count() as u64;
            if checkpoint.next_ordinal != expected_ordinal
                || checkpoint.next_invocation_id.as_deref() != expected_next_id
                || checkpoint.completed_invocation_count != actual_completed
            {
                return Err(StoreError::InvalidInput(
                    "stored interruption checkpoint does not match the plan ledger",
                ));
            }
        }
        Ok(Some(StoredVerifierPlanRun {
            run_id: run_id.to_owned(),
            plan_id,
            plan_digest,
            plan,
            project_id: ProjectId::parse(project)?,
            revision_id: RevisionId::parse(revision)?,
            materialization_digest: ContentDigest::parse(materialization).map_err(|_| {
                StoreError::InvalidInput("stored plan materialization digest is invalid")
            })?,
            events,
            invocation_starts,
            finalized,
            recovery,
        }))
    }

    /// Atomically persist a source-bound verifier execution, its Evidence, and output links.
    ///
    /// The CAS lifecycle lock is acquired before SQLite and held through commit,
    /// preventing a cooperating collector from retiring output objects mid-transaction.
    pub fn append_verifier_execution_evidence(
        &mut self,
        artifacts: &ArtifactStore,
        execution: &VerifierExecution,
        evidence: &Evidence,
    ) -> Result<ContentDigest, StoreError> {
        self.append_verifier_execution_evidence_inner(artifacts, execution, evidence, None)
    }

    pub fn append_verifier_execution_evidence_for_plan(
        &mut self,
        artifacts: &ArtifactStore,
        execution: &VerifierExecution,
        evidence: &Evidence,
        binding: &VerifierPlanInvocationBinding,
        workflow_payload: &serde_json::Value,
    ) -> Result<ContentDigest, StoreError> {
        self.append_verifier_execution_evidence_inner(
            artifacts,
            execution,
            evidence,
            Some((binding, workflow_payload)),
        )
    }

    fn append_verifier_execution_evidence_inner(
        &mut self,
        artifacts: &ArtifactStore,
        execution: &VerifierExecution,
        evidence: &Evidence,
        plan_event: Option<(&VerifierPlanInvocationBinding, &serde_json::Value)>,
    ) -> Result<ContentDigest, StoreError> {
        validate_verifier_execution(execution)?;
        if execution.contract_version != DETERMINISTIC_VERIFIER_CONTRACT_VERSION {
            return Err(StoreError::VerifierEvidenceMismatch(
                "new verifier evidence requires the current execution contract".to_owned(),
            ));
        }
        validate_prefixed_uuid(&evidence.id, "evd")?;
        if evidence.project_id != execution.project_id
            || evidence.revision_id.as_ref() != Some(&execution.revision_id)
            || !evidence.revision_is_known
            || evidence.independence != IndependenceLevel::ExternalTool
        {
            return Err(StoreError::VerifierEvidenceMismatch(
                "evidence must identify the same revision and an external tool".to_owned(),
            ));
        }
        let expected_outcome = match execution.outcome {
            VerifierOutcome::Passed => EvidenceOutcome::Passed,
            VerifierOutcome::Failed => EvidenceOutcome::Failed,
            VerifierOutcome::TimedOut | VerifierOutcome::SpawnError => {
                EvidenceOutcome::Inconclusive
            }
        };
        if evidence.outcome != expected_outcome {
            return Err(StoreError::VerifierEvidenceMismatch(
                "evidence outcome is inconsistent with verifier outcome".to_owned(),
            ));
        }
        if evidence.activity_id != execution.activity_id
            || evidence.obligation_ids != execution.obligation_ids
        {
            return Err(StoreError::VerifierEvidenceMismatch(
                "evidence activity and obligation scope must match the verifier execution"
                    .to_owned(),
            ));
        }
        let lifecycle = artifacts.lock_shared()?;
        let mut output_objects = Vec::new();
        for (role, digest, output) in [
            (
                "verifier_stdout",
                execution.stdout_artifact.as_ref(),
                execution.stdout.as_ref(),
            ),
            (
                "verifier_stderr",
                execution.stderr_artifact.as_ref(),
                execution.stderr.as_ref(),
            ),
        ] {
            match (digest, output) {
                (Some(digest), Some(output)) => {
                    artifacts.verify_with_lock(&lifecycle, digest)?;
                    let size = artifacts.size_with_lock(&lifecycle, digest)?;
                    if size != output.retained_bytes as u64
                        || digest != &output.digest
                        || output.size_bytes < output.retained_bytes as u64
                        || output.truncated != (output.size_bytes > output.retained_bytes as u64)
                    {
                        return Err(StoreError::VerifierEvidenceMismatch(
                            "captured output metadata does not match its retained CAS bytes"
                                .to_owned(),
                        ));
                    }
                    output_objects.push((role, digest.clone(), size));
                }
                (None, None) => {}
                _ => {
                    return Err(StoreError::VerifierEvidenceMismatch(
                        "output metadata and artifact reference must appear together".to_owned(),
                    ));
                }
            }
        }
        let payload = String::from_utf8(canonical_json(execution)?)
            .map_err(|_| StoreError::InvalidInput("canonical JSON must be UTF-8"))?;
        let execution_digest = canonical_digest(execution)?;
        let evidence_payload = String::from_utf8(canonical_json(evidence)?)
            .map_err(|_| StoreError::InvalidInput("canonical JSON must be UTF-8"))?;
        let evidence_digest = canonical_digest(evidence)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored_materialization: Option<String> = tx
            .query_row(
                "SELECT manifest_digest FROM revision_materializations
                 WHERE project_id = ?1 AND revision_id = ?2",
                params![
                    execution.project_id.as_str(),
                    execution.revision_id.as_str()
                ],
                |row| row.get(0),
            )
            .optional()?;
        if stored_materialization.as_deref() != Some(execution.materialization_digest.as_str()) {
            return Err(StoreError::VerifierEvidenceMismatch(
                "execution materialization does not match the immutable revision binding"
                    .to_owned(),
            ));
        }
        let mut history = load_all_evidence_tx(&tx)?;
        history.push(evidence.clone());
        validate_evidence_set(&history)?;
        tx.execute(
            "INSERT INTO evidence
             (id, project_id, revision_id, activity_id, supersedes, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                evidence.id,
                evidence.project_id.as_str(),
                evidence.revision_id.as_ref().map(RevisionId::as_str),
                evidence.activity_id,
                evidence.supersedes,
                evidence_payload,
                evidence_digest.as_str()
            ],
        )?;
        tx.execute(
            "INSERT INTO verifier_executions
             (id, evidence_id, project_id, revision_id, materialization_digest, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                execution.execution_id, evidence.id, execution.project_id.as_str(),
                execution.revision_id.as_str(), execution.materialization_digest.as_str(),
                payload, execution_digest.as_str()
            ],
        )?;
        for (role, digest, size) in output_objects {
            let size_i64 = i64::try_from(size).map_err(|_| {
                StoreError::InvalidInput("artifact is too large for SQLite metadata")
            })?;
            let retiring: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM artifact_retirement_events WHERE digest = ?1)",
                params![digest.as_str()],
                |row| row.get(0),
            )?;
            if retiring {
                return Err(StoreError::InvalidInput(
                    "verifier output artifact has retirement history",
                ));
            }
            tx.execute(
                "INSERT OR IGNORE INTO artifact_objects(digest, size_bytes) VALUES (?1, ?2)",
                params![digest.as_str(), size_i64],
            )?;
            let stored_size: i64 = tx.query_row(
                "SELECT size_bytes FROM artifact_objects WHERE digest = ?1",
                params![digest.as_str()],
                |row| row.get(0),
            )?;
            if stored_size != size_i64 {
                return Err(StoreError::InvalidInput(
                    "artifact metadata size conflicts with object",
                ));
            }
            tx.execute(
                "INSERT INTO evidence_artifacts(evidence_id, digest, role) VALUES (?1, ?2, ?3)",
                params![evidence.id, digest.as_str(), role],
            )?;
        }
        if let Some((binding, workflow_payload)) = plan_event {
            validate_prefixed_uuid(&binding.run_id, "vpr")?;
            validate_prefixed_uuid(&binding.invocation_id, "vin")?;
            let workflow = workflow_payload
                .get("workflow")
                .ok_or(StoreError::InvalidInput(
                    "completed plan event payload is invalid",
                ))?;
            let payload_execution = workflow.get("execution").ok_or(StoreError::InvalidInput(
                "completed plan event has no execution",
            ))?;
            let payload_execution_value = serde_json::to_value(execution)?;
            let payload_evidence_id = workflow
                .get("evidence_id")
                .and_then(serde_json::Value::as_str);
            let payload_execution_digest = workflow
                .get("evidence_payload_digest")
                .and_then(serde_json::Value::as_str);
            if workflow_payload
                .get("state")
                .and_then(serde_json::Value::as_str)
                != Some("completed")
                || payload_execution != &payload_execution_value
                || payload_evidence_id != Some(evidence.id.as_str())
                || payload_execution_digest != Some(execution_digest.as_str())
            {
                return Err(StoreError::InvalidInput(
                    "completed plan event payload does not match persisted execution and Evidence",
                ));
            }
            let (plan_json, run_project, run_revision, run_materialization): (
                String,
                String,
                String,
                String,
            ) = tx
                .query_row(
                    "SELECT plan_json, project_id, revision_id, materialization_digest
                     FROM verifier_plan_runs WHERE run_id = ?1",
                    params![binding.run_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?
                .ok_or(StoreError::InvalidInput("unknown verifier plan run"))?;
            if run_project != execution.project_id.as_str()
                || run_revision != execution.revision_id.as_str()
                || run_materialization != execution.materialization_digest.as_str()
            {
                return Err(StoreError::InvalidInput(
                    "plan run does not target this verifier execution revision",
                ));
            }
            let plan: serde_json::Value = serde_json::from_str(&plan_json)?;
            let invocations = plan
                .get("invocations")
                .and_then(serde_json::Value::as_array)
                .ok_or(StoreError::InvalidInput("stored verifier plan is invalid"))?;
            let index = usize::try_from(binding.ordinal).map_err(|_| {
                StoreError::InvalidInput("invocation ordinal exceeds platform range")
            })?;
            if invocations
                .get(index)
                .and_then(|item| item.get("id"))
                .and_then(serde_json::Value::as_str)
                != Some(binding.invocation_id.as_str())
            {
                return Err(StoreError::InvalidInput(
                    "invocation event does not match declared plan order",
                ));
            }
            let existing_count: u64 = tx.query_row(
                "SELECT COUNT(*) FROM verifier_plan_run_events
                 WHERE run_id = ?1 AND ordinal IS NOT NULL",
                params![binding.run_id],
                |row| row.get(0),
            )?;
            let finalized: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM verifier_plan_run_events
                 WHERE run_id = ?1 AND event_type = 'finalized')",
                params![binding.run_id],
                |row| row.get(0),
            )?;
            if binding.ordinal != existing_count || finalized {
                return Err(StoreError::InvalidInput(
                    "plan invocation is out of order or run is finalized",
                ));
            }
            let payload_json = String::from_utf8(canonical_json(workflow_payload)?)
                .map_err(|_| StoreError::InvalidInput("plan event JSON must be UTF-8"))?;
            let payload_digest = canonical_digest(workflow_payload)?;
            tx.execute(
                "INSERT INTO verifier_plan_run_events
                 (event_id, run_id, ordinal, invocation_id, event_type, payload_json,
                  payload_digest, execution_id, evidence_id)
                 VALUES (?1, ?2, ?3, ?4, 'completed', ?5, ?6, ?7, ?8)",
                params![
                    format!("pev_{}", uuid::Uuid::now_v7()),
                    binding.run_id,
                    i64::try_from(binding.ordinal).map_err(|_| {
                        StoreError::InvalidInput("invocation ordinal exceeds SQLite range")
                    })?,
                    binding.invocation_id,
                    payload_json,
                    payload_digest.as_str(),
                    execution.execution_id,
                    evidence.id
                ],
            )?;
        }
        tx.commit()?;
        drop(lifecycle);
        Ok(execution_digest)
    }

    /// Load and verify the immutable verifier execution associated with Evidence.
    pub fn load_verifier_execution(
        &self,
        evidence_id: &str,
    ) -> Result<Option<StoredVerifierExecution>, StoreError> {
        validate_prefixed_uuid(evidence_id, "evd")?;
        let row: Option<(String, String, String, String, String, String)> = self.connection.query_row(
            "SELECT payload_json, payload_digest, id, project_id, revision_id, materialization_digest
             FROM verifier_executions WHERE evidence_id = ?1",
            params![evidence_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
        )
        .optional()?;
        let Some((
            payload,
            digest_text,
            row_id,
            project_column,
            revision_column,
            materialization_column,
        )) = row
        else {
            return Ok(None);
        };
        let execution: VerifierExecution = serde_json::from_str(&payload)?;
        validate_verifier_execution(&execution)?;
        let canonical = String::from_utf8(canonical_json(&execution)?)
            .map_err(|_| StoreError::InvalidInput("canonical JSON must be UTF-8"))?;
        let digest = canonical_digest(&execution)?;
        if canonical != payload || digest.as_str() != digest_text {
            return Err(StoreError::VerifierExecutionDigestMismatch(row_id));
        }
        if execution.execution_id != row_id {
            return Err(StoreError::VerifierEvidenceMismatch(
                "stored execution identifier does not match its row".to_owned(),
            ));
        }
        let evidence: Evidence = {
            let mut statement = self
                .connection
                .prepare("SELECT payload_json, payload_digest FROM evidence WHERE id = ?1")?;
            let (json, digest): (String, String) =
                statement.query_row(params![evidence_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
            decode_verified_evidence(&json, &digest)?
        };
        let expected_outcome = match execution.outcome {
            VerifierOutcome::Passed => EvidenceOutcome::Passed,
            VerifierOutcome::Failed => EvidenceOutcome::Failed,
            VerifierOutcome::TimedOut | VerifierOutcome::SpawnError => {
                EvidenceOutcome::Inconclusive
            }
        };
        let scope_mismatch = execution.contract_version >= DETERMINISTIC_VERIFIER_CONTRACT_VERSION
            && (evidence.activity_id != execution.activity_id
                || evidence.obligation_ids != execution.obligation_ids);
        if evidence.project_id != execution.project_id
            || evidence.revision_id.as_ref() != Some(&execution.revision_id)
            || !evidence.revision_is_known
            || evidence.independence != IndependenceLevel::ExternalTool
            || evidence.outcome != expected_outcome
            || scope_mismatch
            || project_column != execution.project_id.as_str()
            || revision_column != execution.revision_id.as_str()
            || materialization_column != execution.materialization_digest.as_str()
        {
            return Err(StoreError::VerifierEvidenceMismatch(
                "stored execution, database binding, and evidence identities differ".to_owned(),
            ));
        }
        let stored_materialization: Option<String> = self
            .connection
            .query_row(
                "SELECT manifest_digest FROM revision_materializations
                 WHERE project_id = ?1 AND revision_id = ?2",
                params![
                    execution.project_id.as_str(),
                    execution.revision_id.as_str()
                ],
                |row| row.get(0),
            )
            .optional()?;
        if stored_materialization.as_deref() != Some(execution.materialization_digest.as_str()) {
            return Err(StoreError::VerifierEvidenceMismatch(
                "stored execution no longer matches the revision materialization binding"
                    .to_owned(),
            ));
        }
        Ok(Some(StoredVerifierExecution {
            execution,
            evidence_id: evidence_id.to_owned(),
            payload_digest: digest,
        }))
    }

    /// Load a verifier execution and verify its CAS output objects and Evidence links.
    pub fn load_verified_verifier_execution(
        &self,
        artifacts: &ArtifactStore,
        evidence_id: &str,
    ) -> Result<Option<StoredVerifierExecution>, StoreError> {
        let Some(stored) = self.load_verifier_execution(evidence_id)? else {
            return Ok(None);
        };
        let lifecycle = artifacts.lock_shared()?;
        let links = self.load_artifact_links(evidence_id)?;
        let mut expected = BTreeMap::new();
        for (role, digest, output) in [
            (
                "verifier_stdout",
                stored.execution.stdout_artifact.as_ref(),
                stored.execution.stdout.as_ref(),
            ),
            (
                "verifier_stderr",
                stored.execution.stderr_artifact.as_ref(),
                stored.execution.stderr.as_ref(),
            ),
        ] {
            match (digest, output) {
                (Some(digest), Some(output)) => {
                    artifacts.verify_with_lock(&lifecycle, digest)?;
                    let size = artifacts.size_with_lock(&lifecycle, digest)?;
                    if size != output.retained_bytes as u64 || digest != &output.digest {
                        return Err(StoreError::VerifierEvidenceMismatch(
                            "verifier output CAS bytes do not match execution metadata".to_owned(),
                        ));
                    }
                    expected.insert(role.to_owned(), (digest.clone(), size));
                }
                (None, None) => {}
                _ => {
                    return Err(StoreError::VerifierEvidenceMismatch(
                        "verifier output metadata and artifact reference differ".to_owned(),
                    ));
                }
            }
        }
        let mut actual = BTreeMap::new();
        for link in links {
            if link.role.starts_with("verifier_") {
                actual.insert(link.role, (link.digest, link.size_bytes));
            }
        }
        if actual != expected {
            return Err(StoreError::VerifierEvidenceMismatch(
                "verifier output links do not match the execution record".to_owned(),
            ));
        }
        drop(lifecycle);
        Ok(Some(stored))
    }

    /// Persist an assessment only when every input evidence record already exists unchanged.
    /// Legacy compatibility path for assessments without a captured source identity.
    /// New CLI and integration workflows should use assess_and_store_materialized.
    pub fn assess_and_store(
        &mut self,
        assessment_id: &str,
        policy: &Policy,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        evidence: &[Evidence],
    ) -> Result<StoredAssessment, StoreError> {
        self.assess_and_store_inner(
            assessment_id,
            policy,
            project_id,
            revision_id,
            evidence,
            None,
            None,
        )
    }

    /// Legacy source-bound assessment path; new workflows should bind a materialization too.
    pub fn assess_and_store_bound(
        &mut self,
        assessment_id: &str,
        policy: &Policy,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        evidence: &[Evidence],
    ) -> Result<StoredAssessment, StoreError> {
        let source =
            self.load_revision_source(project_id, revision_id)?
                .ok_or(StoreError::InvalidInput(
                    "assessment revision has no captured source identity",
                ))?;
        self.assess_and_store_inner(
            assessment_id,
            policy,
            project_id,
            revision_id,
            evidence,
            Some(source.payload_digest),
            None,
        )
    }

    /// Persist an assessment bound to the revision's immutable source materialization.
    /// The supplied digest must match the append-only revision binding in SQLite.
    pub fn assess_and_store_materialized(
        &mut self,
        assessment_id: &str,
        policy: &Policy,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        materialization_digest: &ContentDigest,
        evidence: &[Evidence],
    ) -> Result<StoredAssessment, StoreError> {
        let source =
            self.load_revision_source(project_id, revision_id)?
                .ok_or(StoreError::InvalidInput(
                    "assessment revision has no captured source identity",
                ))?;
        let stored_materialization = self
            .load_revision_materialization_digest(project_id, revision_id)?
            .ok_or(StoreError::InvalidInput(
                "assessment revision has no immutable source materialization",
            ))?;
        if &stored_materialization != materialization_digest {
            return Err(StoreError::InvalidInput(
                "assessment materialization digest does not match the revision binding",
            ));
        }
        self.assess_and_store_inner(
            assessment_id,
            policy,
            project_id,
            revision_id,
            evidence,
            Some(source.payload_digest),
            Some(stored_materialization),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn assess_and_store_inner(
        &mut self,
        assessment_id: &str,
        policy: &Policy,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        evidence: &[Evidence],
        source_digest: Option<ContentDigest>,
        materialization_digest: Option<ContentDigest>,
    ) -> Result<StoredAssessment, StoreError> {
        validate_prefixed_uuid(assessment_id, "ast")?;
        policy.validate()?;
        let assessment = evaluate(policy, project_id, revision_id, evidence)?;
        let policy_digest = canonical_digest(policy)?;
        if materialization_digest.is_some() && source_digest.is_none() {
            return Err(StoreError::InvalidInput(
                "materialization-bound assessment requires a source identity",
            ));
        }
        let input_digest = match (&source_digest, &materialization_digest) {
            (Some(source), Some(materialization)) => assessment_input_digest_with_materialization(
                policy,
                project_id,
                revision_id,
                source,
                materialization,
                evidence,
            )?,
            (Some(source), None) => assessment_input_digest_with_source(
                policy,
                project_id,
                revision_id,
                source,
                evidence,
            )?,
            (None, None) => assessment_input_digest(policy, project_id, revision_id, evidence)?,
            (None, Some(_)) => unreachable!("validated above"),
        };
        let output_digest = assessment_digest(&assessment)?;
        let policy_json = String::from_utf8(canonical_json(policy)?)
            .map_err(|_| StoreError::InvalidInput("canonical JSON must be UTF-8"))?;
        let assessment_json = String::from_utf8(canonical_json(&assessment)?)
            .map_err(|_| StoreError::InvalidInput("canonical JSON must be UTF-8"))?;

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for item in evidence {
            let stored: Option<(String, String)> = tx
                .query_row(
                    "SELECT payload_json, payload_digest FROM evidence WHERE id = ?1",
                    params![item.id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((stored_payload, stored_digest)) = stored else {
                return Err(StoreError::EvidenceNotPersisted(item.id.clone()));
            };
            let stored_evidence = decode_verified_evidence(&stored_payload, &stored_digest)?;
            if stored_evidence != *item {
                return Err(StoreError::EvidencePayloadMismatch(item.id.clone()));
            }
        }

        tx.execute(
            "INSERT OR IGNORE INTO policies(policy_id, digest, payload_json)
             VALUES (?1, ?2, ?3)",
            params![policy.id, policy_digest.as_str(), policy_json],
        )?;
        let persisted_policy_json: String = tx.query_row(
            "SELECT payload_json FROM policies WHERE policy_id = ?1 AND digest = ?2",
            params![policy.id, policy_digest.as_str()],
            |row| row.get(0),
        )?;
        let persisted_policy: Policy = serde_json::from_str(&persisted_policy_json)?;
        if persisted_policy != *policy
            || canonical_digest(&persisted_policy)?.as_str() != policy_digest.as_str()
        {
            return Err(StoreError::PolicyDigestMismatch(policy.id.clone()));
        }
        tx.execute(
            "INSERT INTO assessments
             (id, project_id, revision_id, policy_id, policy_digest, input_digest, output_digest, payload_json, source_binding_required, materialization_binding_required, evaluator_contract)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                assessment_id, project_id.as_str(), revision_id.as_str(), policy.id,
                policy_digest.as_str(), input_digest.as_str(), output_digest.as_str(), assessment_json,
                if source_digest.is_some() { 1_i64 } else { 0_i64 },
                if materialization_digest.is_some() { 1_i64 } else { 0_i64 },
                crate::evaluator::EVALUATOR_CONTRACT_VERSION,
            ],
        )?;
        for item in evidence {
            tx.execute(
                "INSERT INTO assessment_evidence(assessment_id, evidence_id) VALUES (?1, ?2)",
                params![assessment_id, item.id],
            )?;
        }
        if let Some(source_digest) = &source_digest {
            let persisted_source_digest: String = tx.query_row(
                "SELECT payload_digest FROM revision_sources
                 WHERE project_id = ?1 AND revision_id = ?2",
                params![project_id.as_str(), revision_id.as_str()],
                |row| row.get(0),
            )?;
            if persisted_source_digest != source_digest.as_str() {
                return Err(StoreError::InvalidInput(
                    "revision source identity changed during assessment",
                ));
            }
            tx.execute(
                "INSERT INTO assessment_revision_sources
                 (assessment_id, project_id, revision_id, source_digest)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    assessment_id,
                    project_id.as_str(),
                    revision_id.as_str(),
                    source_digest.as_str()
                ],
            )?;
        }
        if let Some(materialization_digest) = &materialization_digest {
            let persisted_manifest_digest: String = tx.query_row(
                "SELECT manifest_digest FROM revision_materializations
                 WHERE project_id = ?1 AND revision_id = ?2",
                params![project_id.as_str(), revision_id.as_str()],
                |row| row.get(0),
            )?;
            if persisted_manifest_digest != materialization_digest.as_str() {
                return Err(StoreError::InvalidInput(
                    "revision materialization changed during assessment",
                ));
            }
            tx.execute(
                "INSERT INTO assessment_revision_materializations
                 (assessment_id, project_id, revision_id, manifest_digest)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    assessment_id,
                    project_id.as_str(),
                    revision_id.as_str(),
                    materialization_digest.as_str()
                ],
            )?;
        }
        tx.commit()?;

        Ok(StoredAssessment {
            id: assessment_id.to_owned(),
            source_digest,
            materialization_digest,
            policy_digest,
            input_digest,
            output_digest,
            evaluator_contract: crate::evaluator::EVALUATOR_CONTRACT_VERSION.to_owned(),
            assessment,
        })
    }

    pub fn load_assessment(&self, assessment_id: &str) -> Result<StoredAssessment, StoreError> {
        let row = self
            .connection
            .query_row(
                "SELECT a.policy_id, a.policy_digest, a.input_digest, a.output_digest,
                    a.payload_json, p.payload_json, a.project_id, a.revision_id,
                    ars.source_digest, a.source_binding_required,
                    arm.manifest_digest, a.materialization_binding_required,
                    a.evaluator_contract
             FROM assessments a
             JOIN policies p ON p.policy_id = a.policy_id AND p.digest = a.policy_digest
             LEFT JOIN assessment_revision_sources ars ON ars.assessment_id = a.id
             LEFT JOIN assessment_revision_materializations arm ON arm.assessment_id = a.id
             WHERE a.id = ?1",
                params![assessment_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, bool>(9)?,
                        row.get::<_, Option<String>>(10)?,
                        row.get::<_, bool>(11)?,
                        row.get::<_, String>(12)?,
                    ))
                },
            )
            .optional()?
            .ok_or(StoreError::InvalidInput("assessment does not exist"))?;

        let assessment: Assessment = serde_json::from_str(&row.4)?;
        let policy: Policy = serde_json::from_str(&row.5)?;
        if row.12 != crate::evaluator::EVALUATOR_CONTRACT_VERSION {
            return Err(StoreError::UnsupportedEvaluatorContract(row.12.clone()));
        }
        if policy.id != row.0 {
            return Err(StoreError::PolicyIdentityMismatch(assessment_id.to_owned()));
        }
        if assessment.project_id.as_str() != row.6 || assessment.revision_id.as_str() != row.7 {
            return Err(StoreError::AssessmentIdentityMismatch(
                assessment_id.to_owned(),
            ));
        }
        if row.9 != row.8.is_some() {
            return Err(StoreError::InvalidInput(
                "assessment source-binding requirement and binding record disagree",
            ));
        }
        if row.11 != row.10.is_some() {
            return Err(StoreError::InvalidInput(
                "assessment materialization-binding requirement and binding record disagree",
            ));
        }
        if row.11 && row.8.is_none() {
            return Err(StoreError::InvalidInput(
                "materialization-bound assessment is missing its source binding",
            ));
        }
        if let Some(materialization_digest) = &row.10 {
            let stored_materialization = self
                .load_revision_materialization_digest(&assessment.project_id, &assessment.revision_id)?
                .ok_or(StoreError::InvalidInput(
                    "assessment materialization binding references a missing revision materialization",
                ))?;
            if stored_materialization.as_str() != materialization_digest {
                return Err(StoreError::InvalidInput(
                    "assessment materialization binding digest mismatch",
                ));
            }
        }
        if let Some(source_digest) = &row.8 {
            let stored_source = self
                .load_revision_source(&assessment.project_id, &assessment.revision_id)?
                .ok_or(StoreError::InvalidInput(
                    "assessment source binding references a missing source identity",
                ))?;
            if stored_source.payload_digest.as_str() != source_digest {
                return Err(StoreError::InvalidInput(
                    "assessment source binding digest mismatch",
                ));
            }
        }
        let actual_policy_digest = canonical_digest(&policy)?;
        if actual_policy_digest.as_str() != row.1 {
            return Err(StoreError::PolicyDigestMismatch(assessment_id.to_owned()));
        }

        let mut statement = self.connection.prepare(
            "SELECT e.payload_json, e.payload_digest
             FROM evidence e
             JOIN assessment_evidence ae ON ae.evidence_id = e.id
             WHERE ae.assessment_id = ?1
             ORDER BY e.id ASC",
        )?;
        let rows = statement.query_map(params![assessment_id], |item| {
            Ok((item.get::<_, String>(0)?, item.get::<_, String>(1)?))
        })?;
        let mut evidence = Vec::new();
        for item in rows {
            let (payload, digest) = item?;
            evidence.push(decode_verified_evidence(&payload, &digest)?);
        }
        validate_evidence_set(&evidence)?;
        let recomputed_assessment = evaluate(
            &policy,
            &assessment.project_id,
            &assessment.revision_id,
            &evidence,
        )?;
        if recomputed_assessment != assessment {
            return Err(StoreError::AssessmentEvaluationMismatch(
                assessment_id.to_owned(),
            ));
        }
        let parsed_source_digest = row
            .8
            .as_ref()
            .map(|value| {
                ContentDigest::parse(value.clone()).map_err(|_| {
                    StoreError::InvalidInput("stored assessment source digest is invalid")
                })
            })
            .transpose()?;
        let parsed_materialization_digest = row
            .10
            .as_ref()
            .map(|value| {
                ContentDigest::parse(value.clone()).map_err(|_| {
                    StoreError::InvalidInput("stored assessment materialization digest is invalid")
                })
            })
            .transpose()?;
        let actual_input_digest = match (&parsed_source_digest, &parsed_materialization_digest) {
            (Some(source), Some(materialization)) => assessment_input_digest_with_materialization(
                &policy,
                &assessment.project_id,
                &assessment.revision_id,
                source,
                materialization,
                &evidence,
            )?,
            (Some(source), None) => assessment_input_digest_with_source(
                &policy,
                &assessment.project_id,
                &assessment.revision_id,
                source,
                &evidence,
            )?,
            (None, None) => assessment_input_digest(
                &policy,
                &assessment.project_id,
                &assessment.revision_id,
                &evidence,
            )?,
            (None, Some(_)) => {
                return Err(StoreError::InvalidInput(
                    "assessment materialization binding has no source binding",
                ));
            }
        };
        if actual_input_digest.as_str() != row.2 {
            return Err(StoreError::InputDigestMismatch(assessment_id.to_owned()));
        }

        let actual_output_digest = assessment_digest(&assessment)?;
        if actual_output_digest.as_str() != row.3 {
            return Err(StoreError::AssessmentDigestMismatch(
                assessment_id.to_owned(),
            ));
        }
        Ok(StoredAssessment {
            id: assessment_id.to_owned(),
            source_digest: parsed_source_digest,
            materialization_digest: parsed_materialization_digest,
            policy_digest: ContentDigest::parse(row.1)
                .map_err(|_| StoreError::InvalidInput("stored policy digest is invalid"))?,
            input_digest: ContentDigest::parse(row.2)
                .map_err(|_| StoreError::InvalidInput("stored input digest is invalid"))?,
            output_digest: ContentDigest::parse(row.3)
                .map_err(|_| StoreError::InvalidInput("stored output digest is invalid"))?,
            evaluator_contract: row.12,
            assessment,
        })
    }

    /// Load the exact policy and evidence set used by a persisted assessment.
    /// load_assessment performs digest, binding, and evaluator-recomputation checks first.
    pub fn load_assessment_comparison_snapshot(
        &self,
        assessment_id: &str,
    ) -> Result<crate::comparison::AssessmentComparisonSnapshot, StoreError> {
        let stored = self.load_assessment(assessment_id)?;
        let policy_json: String = self.connection.query_row(
            "SELECT payload_json FROM policies WHERE policy_id = ?1 AND digest = ?2",
            params![stored.assessment.policy_id, stored.policy_digest.as_str()],
            |row| row.get(0),
        )?;
        let policy: Policy = serde_json::from_str(&policy_json)?;
        if canonical_digest(&policy)? != stored.policy_digest {
            return Err(StoreError::PolicyDigestMismatch(assessment_id.to_owned()));
        }

        let mut statement = self.connection.prepare(
            "SELECT e.payload_json, e.payload_digest
             FROM evidence e
             JOIN assessment_evidence ae ON ae.evidence_id = e.id
             WHERE ae.assessment_id = ?1
             ORDER BY e.id ASC",
        )?;
        let rows = statement.query_map(params![assessment_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut evidence = Vec::new();
        for row in rows {
            let (payload, digest) = row?;
            evidence.push(decode_verified_evidence(&payload, &digest)?);
        }
        validate_evidence_set(&evidence)?;

        Ok(crate::comparison::AssessmentComparisonSnapshot {
            stored,
            policy,
            evidence,
        })
    }

    /// Load an assessment only after verifying every linked CAS artifact and
    /// every deterministic verifier execution referenced by its input evidence.
    pub fn load_verified_assessment(
        &self,
        artifacts: &ArtifactStore,
        assessment_id: &str,
    ) -> Result<StoredAssessment, StoreError> {
        let stored = self.load_assessment(assessment_id)?;
        if let Some(materialization_digest) = &stored.materialization_digest {
            let manifest = crate::source_materialization::load_verified_materialization(
                artifacts,
                materialization_digest,
            )?;
            let source = self
                .load_revision_source(
                    &stored.assessment.project_id,
                    &stored.assessment.revision_id,
                )?
                .ok_or(StoreError::InvalidInput(
                    "materialization-bound assessment has no captured source identity",
                ))?;
            if manifest.head_commit != source.source.head_commit
                || manifest.workspace_digest != source.source.workspace_digest
            {
                return Err(StoreError::InvalidInput(
                    "verified materialization does not match captured source identity",
                ));
            }
        }
        let evidence_ids = {
            let mut statement = self.connection.prepare(
                "SELECT evidence_id FROM assessment_evidence
                 WHERE assessment_id = ?1 ORDER BY evidence_id ASC",
            )?;
            let rows =
                statement.query_map(params![assessment_id], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        {
            let lifecycle = artifacts.lock_shared()?;
            for evidence_id in &evidence_ids {
                for link in self.load_artifact_links(evidence_id)? {
                    let actual_size = artifacts.size_with_lock(&lifecycle, &link.digest)?;
                    if actual_size != link.size_bytes {
                        return Err(StoreError::ArtifactLinkIntegrityMismatch {
                            evidence_id: evidence_id.clone(),
                            digest: link.digest.as_str().to_owned(),
                        });
                    }
                }
            }
        }

        for evidence_id in evidence_ids {
            if self.load_verifier_execution(&evidence_id)?.is_some()
                && self
                    .load_verified_verifier_execution(artifacts, &evidence_id)?
                    .is_none()
            {
                return Err(StoreError::VerifierEvidenceMismatch(
                    "assessment evidence references a missing verifier execution".to_owned(),
                ));
            }
        }

        Ok(stored)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn replace_verifier_plan_event_payload_for_test(
        &self,
        event_id: &str,
        payload: &serde_json::Value,
    ) -> Result<(), StoreError> {
        let payload_json = String::from_utf8(canonical_json(payload)?)
            .map_err(|_| StoreError::InvalidInput("plan event JSON must be UTF-8"))?;
        let payload_digest = canonical_digest(payload)?;
        self.connection
            .execute_batch("DROP TRIGGER verifier_plan_run_events_no_update;")?;
        self.connection.execute(
            "UPDATE verifier_plan_run_events
             SET payload_json = ?1, payload_digest = ?2
             WHERE event_id = ?3",
            params![payload_json, payload_digest.as_str(), event_id],
        )?;
        Ok(())
    }

    /// Append one immutable incident lifecycle event and return its projection.
    ///
    /// Event insertion, sequence assignment, state validation, and the active
    /// fingerprint check are serialized by an IMMEDIATE SQLite transaction.
    /// The alert snapshot is stored with each event; the latest snapshot is
    /// used when projecting the current incident.
    pub fn append_incident_event(
        &mut self,
        event: &crate::incident::IncidentEvent,
        alert: &crate::alerts::QualityAlert,
    ) -> Result<crate::incident::IncidentProjection, StoreError> {
        use crate::incident::{
            IncidentEventAction, IncidentStatus, alert_fingerprint, project_incident,
        };

        let fingerprint = alert_fingerprint(alert)?;
        if fingerprint != event.alert_fingerprint {
            return Err(StoreError::InvalidInput(
                "incident event fingerprint does not match its alert",
            ));
        }
        let event_json = String::from_utf8(canonical_json(event)?)
            .map_err(|_| StoreError::InvalidInput("canonical incident event JSON is not UTF-8"))?;
        let event_digest = canonical_digest(event)?;
        let alert_json = String::from_utf8(canonical_json(alert)?)
            .map_err(|_| StoreError::InvalidInput("canonical incident alert JSON is not UTF-8"))?;
        let alert_digest = canonical_digest(alert)?;

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing = load_incident_projection(&tx, &event.incident_id)?;
        let sequence = if let Some(current) = &existing {
            if current.project_id != event.project_id
                || current.alert_fingerprint != event.alert_fingerprint
            {
                return Err(StoreError::InvalidInput(
                    "incident event identity does not match the existing incident",
                ));
            }
            if current.status != IncidentStatus::Resolved
                && matches!(&event.action, IncidentEventAction::Opened)
            {
                return Err(StoreError::InvalidInput(
                    "an existing active incident cannot be opened again",
                ));
            }
            i64::try_from(current.event_count)
                .map_err(|_| StoreError::InvalidInput("incident event sequence overflow"))?
        } else {
            if event.action != IncidentEventAction::Opened {
                return Err(StoreError::InvalidInput(
                    "the first incident event must open the incident",
                ));
            }
            let mut statement = tx.prepare(
                "SELECT DISTINCT incident_id FROM incident_events
                 WHERE project_id = ?1 AND alert_fingerprint = ?2",
            )?;
            let rows = statement.query_map(
                params![event.project_id.as_str(), fingerprint.as_str()],
                |row| row.get::<_, String>(0),
            )?;
            let incident_ids = rows.collect::<Result<Vec<_>, _>>()?;
            drop(statement);
            for incident_id in incident_ids {
                if let Some(projection) = load_incident_projection(&tx, &incident_id)? {
                    if projection.status != IncidentStatus::Resolved {
                        return Err(StoreError::InvalidInput(
                            "an active incident already exists for this alert fingerprint",
                        ));
                    }
                }
            }
            0
        };

        let mut events = load_incident_events(&tx, &event.incident_id)?;
        events.push(event.clone());
        let projection = project_incident(&events, alert.clone())?;

        tx.execute(
            "INSERT INTO incident_events
             (event_id, incident_id, project_id, alert_fingerprint, sequence,
              event_json, event_digest, alert_json, alert_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                event.event_id,
                event.incident_id,
                event.project_id.as_str(),
                event.alert_fingerprint.as_str(),
                sequence,
                event_json,
                event_digest.as_str(),
                alert_json,
                alert_digest.as_str()
            ],
        )?;
        tx.commit()?;
        Ok(projection)
    }

    /// Load and verify an incident's complete append-only event stream.
    pub fn load_incident(
        &self,
        incident_id: &str,
    ) -> Result<Option<crate::incident::IncidentProjection>, StoreError> {
        validate_prefixed_uuid(incident_id, "inc")?;
        load_incident_projection(&self.connection, incident_id)
    }

    /// Load the complete validated event stream for an incident.
    pub fn load_incident_events(
        &self,
        incident_id: &str,
    ) -> Result<Vec<crate::incident::IncidentEvent>, StoreError> {
        validate_prefixed_uuid(incident_id, "inc")?;
        load_incident_events(&self.connection, incident_id)
    }

    /// List incident projections for a project in first-event insertion order.
    pub fn list_incidents(
        &self,
        project_id: &ProjectId,
    ) -> Result<Vec<crate::incident::IncidentProjection>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT incident_id FROM incident_events
             WHERE project_id = ?1 AND sequence = 0
             ORDER BY inserted_sequence",
        )?;
        let rows =
            statement.query_map(params![project_id.as_str()], |row| row.get::<_, String>(0))?;
        let ids = rows.collect::<Result<Vec<_>, _>>()?;
        drop(statement);

        let mut incidents = Vec::with_capacity(ids.len());
        for id in ids {
            let projection = load_incident_projection(&self.connection, &id)?.ok_or_else(|| {
                StoreError::IncidentIntegrity(
                    "first event disappeared while listing incidents".to_owned(),
                )
            })?;
            if &projection.project_id != project_id {
                return Err(StoreError::IncidentIntegrity(
                    "incident project differs from its query scope".to_owned(),
                ));
            }
            incidents.push(projection);
        }
        Ok(incidents)
    }

    /// Persist a quality alert observation. The unique key binds a project,
    /// stable alert fingerprint, and digest of the exact trend inputs/policy.
    /// Repeating the same observation returns the original record with
    /// `created = false`.
    pub fn record_alert_observation(
        &mut self,
        observation: &crate::alert_observation::QualityAlertObservation,
    ) -> Result<(crate::alert_observation::QualityAlertObservation, bool), StoreError> {
        use crate::incident::alert_fingerprint;

        validate_prefixed_uuid(&observation.observation_id, "aob")?;
        if observation.observed_at_unix_seconds > i64::MAX as u64 {
            return Err(StoreError::InvalidInput(
                "alert observation timestamp exceeds SQLite range",
            ));
        }
        if alert_fingerprint(&observation.alert)? != observation.alert_fingerprint {
            return Err(StoreError::InvalidInput(
                "alert observation fingerprint does not match its alert",
            ));
        }
        let expected_trend_digest = canonical_digest(&serde_json::json!({
            "assessment_ids": observation.assessment_ids,
            "alert_policy": observation.alert_policy
        }))?;
        if expected_trend_digest != observation.trend_digest {
            return Err(StoreError::InvalidInput(
                "alert observation trend digest does not match its assessment history and policy",
            ));
        }
        let mut seen_assessments = std::collections::BTreeSet::new();
        for assessment_id in &observation.assessment_ids {
            validate_prefixed_uuid(assessment_id, "ast")?;
            if !seen_assessments.insert(assessment_id.as_str()) {
                return Err(StoreError::InvalidInput(
                    "alert observation contains duplicate assessment IDs",
                ));
            }
            let belongs_to_project: bool = self.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM assessments WHERE id = ?1 AND project_id = ?2)",
                params![assessment_id, observation.project_id.as_str()],
                |row| row.get(0),
            )?;
            if !belongs_to_project {
                return Err(StoreError::InvalidInput(
                    "alert observation references a missing or foreign assessment",
                ));
            }
        }
        if let Some(incident_id) = &observation.incident_id {
            let projection = load_incident_projection(&self.connection, incident_id)?.ok_or(
                StoreError::InvalidInput("alert observation references a missing incident"),
            )?;
            if projection.project_id != observation.project_id
                || projection.alert_fingerprint != observation.alert_fingerprint
            {
                return Err(StoreError::InvalidInput(
                    "alert observation incident link has a different project or fingerprint",
                ));
            }
        }

        let payload_json = String::from_utf8(canonical_json(observation)?)
            .map_err(|_| StoreError::InvalidInput("alert observation JSON must be UTF-8"))?;
        let payload_digest = canonical_digest(observation)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_id: Option<String> = tx
            .query_row(
                "SELECT observation_id FROM quality_alert_observations
                 WHERE project_id = ?1 AND alert_fingerprint = ?2 AND trend_digest = ?3",
                params![
                    observation.project_id.as_str(),
                    observation.alert_fingerprint.as_str(),
                    observation.trend_digest.as_str()
                ],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(existing_id) = existing_id {
            let existing = load_alert_observation(&tx, &existing_id)?.ok_or_else(|| {
                StoreError::AlertObservationIntegrity(
                    "idempotency index references a missing observation".to_owned(),
                )
            })?;
            if existing.project_id != observation.project_id
                || existing.alert_fingerprint != observation.alert_fingerprint
                || existing.trend_digest != observation.trend_digest
                || existing.assessment_ids != observation.assessment_ids
                || existing.alert_policy != observation.alert_policy
                || existing.alert != observation.alert
                || existing.incident_id != observation.incident_id
            {
                return Err(StoreError::AlertObservationConflict);
            }
            tx.commit()?;
            return Ok((existing, false));
        }

        tx.execute(
            "INSERT INTO quality_alert_observations
             (observation_id, project_id, alert_fingerprint, trend_digest,
              payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                observation.observation_id,
                observation.project_id.as_str(),
                observation.alert_fingerprint.as_str(),
                observation.trend_digest.as_str(),
                payload_json,
                payload_digest.as_str()
            ],
        )?;
        tx.commit()?;
        Ok((observation.clone(), true))
    }

    /// Return the newest alert observations for a project in chronological
    /// order, validating each immutable payload and its relational identity.
    pub fn list_alert_observations(
        &self,
        project_id: &ProjectId,
        limit: usize,
    ) -> Result<Vec<crate::alert_observation::QualityAlertObservation>, StoreError> {
        if !(1..=1000).contains(&limit) {
            return Err(StoreError::InvalidInput(
                "alert observation history limit must be between 1 and 1000",
            ));
        }
        let limit = i64::try_from(limit)
            .map_err(|_| StoreError::InvalidInput("alert observation limit is out of range"))?;
        let ids = {
            let mut statement = self.connection.prepare(
                "SELECT observation_id FROM (
                    SELECT observation_id, inserted_sequence
                    FROM quality_alert_observations
                    WHERE project_id = ?1
                    ORDER BY inserted_sequence DESC
                    LIMIT ?2
                 )
                 ORDER BY inserted_sequence ASC",
            )?;
            let rows =
                statement.query_map(params![project_id.as_str(), limit], |row| row.get(0))?;
            rows.collect::<Result<Vec<String>, _>>()?
        };
        ids.iter()
            .map(|id| {
                let observation =
                    load_alert_observation(&self.connection, id)?.ok_or_else(|| {
                        StoreError::AlertObservationIntegrity(
                            "observation disappeared while listing history".to_owned(),
                        )
                    })?;
                if &observation.project_id != project_id {
                    return Err(StoreError::AlertObservationIntegrity(
                        "observation project differs from query scope".to_owned(),
                    ));
                }
                Ok(observation)
            })
            .collect()
    }

    /// Idempotently enqueue deterministic notification intents. No network I/O
    /// occurs here; the durable outbox is the only handoff to delivery workers.
    pub fn enqueue_notification_intents(
        &mut self,
        intents: &[crate::notification::NotificationIntent],
        now_unix_seconds: u64,
    ) -> Result<usize, StoreError> {
        if now_unix_seconds > i64::MAX as u64 {
            return Err(StoreError::InvalidInput(
                "notification timestamp exceeds SQLite range",
            ));
        }

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut inserted = 0;

        for intent in intents {
            let observation = load_alert_observation(&tx, &intent.observation_id)?.ok_or(
                StoreError::InvalidInput("notification intent references a missing observation"),
            )?;
            if observation.alert_fingerprint != intent.alert_fingerprint
                || observation.alert != intent.envelope.alert
                || intent.envelope.observation_id != intent.observation_id
                || intent.envelope.alert_fingerprint != intent.alert_fingerprint
                || intent.envelope.schema_version
                    != crate::notification::NOTIFICATION_ENVELOPE_VERSION
                || canonical_digest(&intent.envelope)? != intent.envelope_digest
            {
                return Err(StoreError::InvalidInput(
                    "notification intent envelope is inconsistent",
                ));
            }

            let identity = serde_json::json!({
                "contract": "aseqs-notification-intent/v1",
                "observation_id": intent.observation_id,
                "destination_id": intent.destination_id,
            });
            if canonical_digest(&identity)? != intent.intent_id
                || intent.destination_id.trim().is_empty()
                || intent.endpoint_ref.trim().is_empty()
                || intent.channel.is_empty()
                || !intent
                    .channel
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            {
                return Err(StoreError::InvalidInput(
                    "notification intent identity or destination is invalid",
                ));
            }

            let payload_json = String::from_utf8(canonical_json(intent)?)
                .map_err(|_| StoreError::InvalidInput("notification intent JSON must be UTF-8"))?;
            let payload_digest = canonical_digest(intent)?;
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT payload_json, payload_digest
                     FROM notification_outbox WHERE intent_id = ?1",
                    params![intent.intent_id.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;

            if let Some((existing_json, existing_digest)) = existing {
                if existing_json != payload_json || existing_digest != payload_digest.as_str() {
                    return Err(StoreError::InvalidInput(
                        "notification intent ID conflicts with persisted content",
                    ));
                }
                continue;
            }

            tx.execute(
                "INSERT INTO notification_outbox
                 (intent_id, observation_id, project_id, payload_json, payload_digest,
                  status, attempt_count, next_attempt_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'pending', 0, ?6)",
                params![
                    intent.intent_id.as_str(),
                    intent.observation_id,
                    observation.project_id.as_str(),
                    payload_json,
                    payload_digest.as_str(),
                    now_unix_seconds as i64
                ],
            )?;
            inserted += 1;
        }

        tx.commit()?;
        Ok(inserted)
    }

    /// Claim the oldest due item. Expired leases can be reclaimed; delivery is
    /// at-least-once, so adapters should use intent_id as provider idempotency key.
    pub fn claim_notification_delivery(
        &mut self,
        worker_id: &str,
        now_unix_seconds: u64,
        lease_seconds: u64,
    ) -> Result<Option<crate::notification::NotificationDeliveryClaim>, StoreError> {
        if worker_id.trim().is_empty()
            || worker_id.len() > 200
            || now_unix_seconds > i64::MAX as u64
            || lease_seconds == 0
            || lease_seconds > 86_400
            || now_unix_seconds.saturating_add(lease_seconds) > i64::MAX as u64
        {
            return Err(StoreError::InvalidInput(
                "notification worker or lease parameters are invalid",
            ));
        }

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String, String, String, i64)> = tx
            .query_row(
                "SELECT intent_id, observation_id, project_id, payload_json, payload_digest, attempt_count
                 FROM notification_outbox
                 WHERE (status = 'pending' AND next_attempt_at <= ?1)
                    OR (status = 'leased' AND lease_until <= ?1)
                 ORDER BY inserted_sequence ASC LIMIT 1",
                params![now_unix_seconds as i64],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            intent_id,
            observation_id,
            project_id,
            payload_json,
            expected_digest,
            attempt_count,
        )) = row
        else {
            tx.commit()?;
            return Ok(None);
        };

        let intent: crate::notification::NotificationIntent = serde_json::from_str(&payload_json)?;
        if String::from_utf8(canonical_json(&intent)?).ok().as_deref()
            != Some(payload_json.as_str())
            || canonical_digest(&intent)?.as_str() != expected_digest
            || intent.intent_id.as_str() != intent_id
            || intent.observation_id != observation_id
        {
            return Err(StoreError::InvalidInput(
                "notification outbox payload integrity check failed",
            ));
        }
        let observation = load_alert_observation(&tx, &observation_id)?.ok_or(
            StoreError::InvalidInput("notification outbox observation is missing"),
        )?;
        if observation.project_id.as_str() != project_id
            || observation.alert_fingerprint != intent.alert_fingerprint
            || intent.envelope.alert != observation.alert
        {
            return Err(StoreError::InvalidInput(
                "notification outbox payload integrity check failed",
            ));
        }

        let lease_token = format!("nls_{}", uuid::Uuid::now_v7());
        let lease_until = now_unix_seconds + lease_seconds;
        let attempt_number = u32::try_from(attempt_count + 1)
            .map_err(|_| StoreError::InvalidInput("notification attempt count overflow"))?;
        let start = crate::notification::NotificationDeliveryStart {
            start_id: format!("nst_{}", uuid::Uuid::now_v7()),
            intent_id: intent.intent_id.clone(),
            attempt_number,
            started_at_unix_seconds: now_unix_seconds,
            lease_owner: worker_id.to_owned(),
            lease_until_unix_seconds: lease_until,
        };
        let start_payload = String::from_utf8(canonical_json(&start)?)
            .map_err(|_| StoreError::InvalidInput("notification start JSON must be UTF-8"))?;
        let start_digest = canonical_digest(&start)?;
        tx.execute(
            "INSERT INTO notification_delivery_starts
             (start_id, intent_id, attempt_number, started_at, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                start.start_id,
                start.intent_id.as_str(),
                start.attempt_number,
                start.started_at_unix_seconds as i64,
                start_payload,
                start_digest.as_str()
            ],
        )?;
        append_notification_ledger_checkpoint(
            &tx,
            "notification_delivery_starts",
            tx.last_insert_rowid(),
            &start.start_id,
            start_digest.as_str(),
        )?;
        tx.execute(
            "UPDATE notification_outbox
             SET status = 'leased', attempt_count = ?1,
                 lease_token = ?2, lease_owner = ?3, lease_until = ?4
             WHERE intent_id = ?5",
            params![
                attempt_number,
                lease_token,
                worker_id,
                lease_until as i64,
                intent_id
            ],
        )?;
        tx.commit()?;

        Ok(Some(crate::notification::NotificationDeliveryClaim {
            claimed_at_unix_seconds: now_unix_seconds,
            intent,
            lease_token,
            lease_owner: worker_id.to_owned(),
            lease_until_unix_seconds: lease_until,
            attempt_number,
        }))
    }

    /// Append a completed attempt and update its delivery projection atomically.
    /// Stale lease tokens cannot overwrite a newer worker's claim.
    pub fn complete_notification_delivery(
        &mut self,
        claim: &crate::notification::NotificationDeliveryClaim,
        outcome: crate::notification::NotificationDeliveryOutcome,
        completed_at_unix_seconds: u64,
        retry_at_unix_seconds: Option<u64>,
    ) -> Result<crate::notification::NotificationDeliveryAttempt, StoreError> {
        if completed_at_unix_seconds < claim.claimed_at_unix_seconds
            || completed_at_unix_seconds > claim.lease_until_unix_seconds
            || completed_at_unix_seconds > i64::MAX as u64
            || retry_at_unix_seconds.is_some_and(|value| value > i64::MAX as u64)
        {
            return Err(StoreError::InvalidInput(
                "notification attempt timestamps are invalid",
            ));
        }

        let (outcome_name, next_status, retry_at, error) = match &outcome {
            crate::notification::NotificationDeliveryOutcome::Delivered { .. } => {
                if retry_at_unix_seconds.is_some() {
                    return Err(StoreError::InvalidInput(
                        "delivered notification cannot have a retry time",
                    ));
                }
                ("delivered", "delivered", None, None)
            }
            crate::notification::NotificationDeliveryOutcome::RetryableFailure { message } => {
                if message.trim().is_empty()
                    || retry_at_unix_seconds.is_none_or(|value| value < completed_at_unix_seconds)
                {
                    return Err(StoreError::InvalidInput(
                        "retryable notification failure requires a message and retry time",
                    ));
                }
                (
                    "retryable_failure",
                    "pending",
                    retry_at_unix_seconds,
                    Some(message.clone()),
                )
            }
            crate::notification::NotificationDeliveryOutcome::PermanentFailure { message } => {
                if message.trim().is_empty() || retry_at_unix_seconds.is_some() {
                    return Err(StoreError::InvalidInput(
                        "permanent notification failure requires a message and no retry time",
                    ));
                }
                (
                    "permanent_failure",
                    "dead_letter",
                    None,
                    Some(message.clone()),
                )
            }
        };

        let attempt = crate::notification::NotificationDeliveryAttempt {
            attempt_id: format!("nat_{}", uuid::Uuid::now_v7()),
            intent_id: claim.intent.intent_id.clone(),
            attempt_number: claim.attempt_number,
            started_at_unix_seconds: claim.claimed_at_unix_seconds,
            completed_at_unix_seconds,
            outcome,
            retry_at_unix_seconds,
        };
        let payload_json = String::from_utf8(canonical_json(&attempt)?)
            .map_err(|_| StoreError::InvalidInput("notification attempt JSON must be UTF-8"))?;
        let payload_digest = canonical_digest(&attempt)?;

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<(String, i64)> = tx
            .query_row(
                "SELECT lease_token, attempt_count FROM notification_outbox
                 WHERE intent_id = ?1 AND status = 'leased'",
                params![claim.intent.intent_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((lease_token, attempt_count)) = current else {
            return Err(StoreError::InvalidInput(
                "notification lease is no longer active",
            ));
        };
        if lease_token != claim.lease_token
            || u32::try_from(attempt_count).ok() != Some(claim.attempt_number)
        {
            return Err(StoreError::InvalidInput(
                "notification lease token or attempt number is stale",
            ));
        }
        let start_row: Option<(String, String)> = tx
            .query_row(
                "SELECT payload_json, payload_digest FROM notification_delivery_starts
                 WHERE intent_id = ?1 AND attempt_number = ?2",
                params![claim.intent.intent_id.as_str(), claim.attempt_number],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((start_json, start_digest)) = start_row else {
            return Err(StoreError::InvalidInput(
                "notification delivery start record is missing",
            ));
        };
        let start: crate::notification::NotificationDeliveryStart =
            serde_json::from_str(&start_json)?;
        if String::from_utf8(canonical_json(&start)?).ok().as_deref() != Some(start_json.as_str())
            || canonical_digest(&start)?.as_str() != start_digest
            || start.intent_id != claim.intent.intent_id
            || start.attempt_number != claim.attempt_number
            || start.started_at_unix_seconds != claim.claimed_at_unix_seconds
            || start.lease_owner != claim.lease_owner
            || start.lease_until_unix_seconds != claim.lease_until_unix_seconds
        {
            return Err(StoreError::InvalidInput(
                "notification delivery start record integrity check failed",
            ));
        }

        tx.execute(
            "INSERT INTO notification_delivery_attempts
             (attempt_id, intent_id, attempt_number, started_at, completed_at,
              outcome, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                attempt.attempt_id,
                claim.intent.intent_id.as_str(),
                claim.attempt_number,
                attempt.started_at_unix_seconds as i64,
                attempt.completed_at_unix_seconds as i64,
                outcome_name,
                payload_json,
                payload_digest.as_str()
            ],
        )?;
        append_notification_ledger_checkpoint(
            &tx,
            "notification_delivery_attempts",
            tx.last_insert_rowid(),
            &attempt.attempt_id,
            payload_digest.as_str(),
        )?;
        tx.execute(
            "UPDATE notification_outbox
             SET status = ?1, attempt_count = ?2, next_attempt_at = ?3,
                 lease_token = NULL, lease_owner = NULL, lease_until = NULL,
                 delivered_at = ?4, last_error = ?5
             WHERE intent_id = ?6",
            params![
                next_status,
                claim.attempt_number,
                retry_at.unwrap_or(completed_at_unix_seconds) as i64,
                if next_status == "delivered" {
                    Some(completed_at_unix_seconds as i64)
                } else {
                    None
                },
                error,
                claim.intent.intent_id.as_str()
            ],
        )?;
        tx.commit()?;
        Ok(attempt)
    }

    /// List secret-free outbox summaries for one project, oldest first.
    pub fn list_notification_outbox(
        &self,
        project_id: &ProjectId,
        limit: usize,
    ) -> Result<Vec<NotificationOutboxSummary>, StoreError> {
        if !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput(
                "notification outbox limit must be between 1 and 1000",
            ));
        }
        let mut statement = self.connection.prepare(
            "SELECT intent_id, payload_json, payload_digest, status, attempt_count,
                    next_attempt_at, delivered_at, lease_until
             FROM notification_outbox
             WHERE project_id = ?1
             ORDER BY inserted_sequence ASC
             LIMIT ?2",
        )?;
        let rows = statement.query_map(params![project_id.as_str(), limit as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, Option<i64>>(7)?,
            ))
        })?;
        let mut summaries = Vec::new();
        for row in rows {
            let (
                intent_id,
                payload_json,
                payload_digest,
                status,
                attempts,
                next_attempt,
                delivered_at,
                lease_until,
            ) = row?;
            let intent: crate::notification::NotificationIntent =
                serde_json::from_str(&payload_json)?;
            if String::from_utf8(canonical_json(&intent)?).ok().as_deref()
                != Some(payload_json.as_str())
                || canonical_digest(&intent)?.as_str() != payload_digest
                || intent.intent_id.as_str() != intent_id
            {
                return Err(StoreError::InvalidInput(
                    "notification outbox payload integrity check failed",
                ));
            }
            summaries.push(NotificationOutboxSummary {
                intent_id: intent.intent_id,
                channel: intent.channel,
                destination_id: intent.destination_id,
                status,
                attempt_count: u32::try_from(attempts).map_err(|_| {
                    StoreError::InvalidInput("notification attempt count is invalid")
                })?,
                next_attempt_at_unix_seconds: u64::try_from(next_attempt).map_err(|_| {
                    StoreError::InvalidInput("notification retry timestamp is invalid")
                })?,
                delivered_at_unix_seconds: delivered_at.map(u64::try_from).transpose().map_err(
                    |_| StoreError::InvalidInput("notification delivery timestamp is invalid"),
                )?,
                lease_until_unix_seconds: lease_until.map(u64::try_from).transpose().map_err(
                    |_| StoreError::InvalidInput("notification lease timestamp is invalid"),
                )?,
            });
        }
        Ok(summaries)
    }

    /// Recompute every table-global notification ledger chain and compare it
    /// with its durable checkpoint. This intentionally scans rows across all
    /// projects because each checkpoint covers an entire SQLite ledger table.
    pub fn verify_notification_ledger_chains(&self) -> Result<usize, StoreError> {
        const LEDGERS: &[&str] = &[
            "notification_delivery_starts",
            "notification_delivery_attempts",
            "notification_requeue_events",
            "notification_review_events",
        ];
        let mut verified_count = 0usize;

        for ledger in LEDGERS {
            let mut head = notification_ledger_genesis_digest(ledger)?;
            let mut count = 0_i64;
            let mut last_sequence = 0_i64;
            let sql = notification_ledger_select_sql(ledger)
                .ok_or(StoreError::InvalidInput("unknown notification ledger"))?;
            {
                let mut statement = self.connection.prepare(sql)?;
                let rows = statement.query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })?;
                for row in rows {
                    let (sequence, event_id, payload_json, payload_digest, columns_json) = row?;
                    let payload: serde_json::Value = serde_json::from_str(&payload_json)?;
                    let columns: serde_json::Value = serde_json::from_str(&columns_json)?;
                    let payload_id = if *ledger == "notification_delivery_starts" {
                        payload.get("start_id")
                    } else if *ledger == "notification_delivery_attempts" {
                        payload.get("attempt_id")
                    } else {
                        payload.get("event_id")
                    }
                    .and_then(serde_json::Value::as_str);
                    if sequence <= last_sequence
                        || payload_id != Some(event_id.as_str())
                        || String::from_utf8(canonical_json(&payload)?).ok().as_deref()
                            != Some(payload_json.as_str())
                        || canonical_digest(&payload)?.as_str() != payload_digest
                        || !notification_ledger_payload_matches_columns(ledger, &payload, &columns)
                    {
                        let message = match *ledger {
                            "notification_delivery_starts" => {
                                "notification delivery start integrity check failed"
                            }
                            "notification_delivery_attempts" => {
                                "notification delivery attempt integrity check failed"
                            }
                            "notification_requeue_events" => {
                                "notification requeue integrity check failed"
                            }
                            "notification_review_events" => {
                                "notification review integrity check failed"
                            }
                            _ => "notification ledger chain event integrity check failed",
                        };
                        return Err(StoreError::InvalidInput(message));
                    }
                    head = notification_ledger_next_digest(
                        ledger,
                        &head,
                        sequence,
                        &event_id,
                        &payload_digest,
                    )?;
                    count += 1;
                    last_sequence = sequence;
                }
            }

            let checkpoint: Option<(i64, i64, String)> = self
                .connection
                .query_row(
                    "SELECT event_count, last_sequence, chain_head
                     FROM notification_ledger_checkpoints WHERE ledger_name = ?1",
                    params![ledger],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if checkpoint != Some((count, last_sequence, head)) {
                return Err(StoreError::InvalidInput(
                    "notification ledger checkpoint integrity check failed",
                ));
            }
            verified_count += usize::try_from(count)
                .map_err(|_| StoreError::InvalidInput("notification ledger count is invalid"))?;
        }
        Ok(verified_count)
    }

    /// Load every outbox intent for a project in insertion order and verify
    /// each immutable intent payload. Unlike the operator-facing outbox view,
    /// this is intentionally unbounded so integrity audits cannot silently
    /// report a partial project.
    pub fn list_notification_outbox_all(
        &self,
        project_id: &ProjectId,
    ) -> Result<Vec<NotificationOutboxSummary>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT intent_id, payload_json, payload_digest, status, attempt_count,
                    next_attempt_at, delivered_at, lease_until
             FROM notification_outbox
             WHERE project_id = ?1
             ORDER BY inserted_sequence ASC",
        )?;
        let rows = statement.query_map(params![project_id.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, Option<i64>>(7)?,
            ))
        })?;
        let mut summaries = Vec::new();
        for row in rows {
            let (
                intent_id,
                payload_json,
                payload_digest,
                status,
                attempts,
                next_attempt,
                delivered_at,
                lease_until,
            ) = row?;
            let intent: crate::notification::NotificationIntent =
                serde_json::from_str(&payload_json)?;
            if String::from_utf8(canonical_json(&intent)?).ok().as_deref()
                != Some(payload_json.as_str())
                || canonical_digest(&intent)?.as_str() != payload_digest
                || intent.intent_id.as_str() != intent_id
            {
                return Err(StoreError::InvalidInput(
                    "notification outbox payload integrity check failed",
                ));
            }
            summaries.push(NotificationOutboxSummary {
                intent_id: intent.intent_id,
                channel: intent.channel,
                destination_id: intent.destination_id,
                status,
                attempt_count: u32::try_from(attempts).map_err(|_| {
                    StoreError::InvalidInput("notification attempt count is invalid")
                })?,
                next_attempt_at_unix_seconds: u64::try_from(next_attempt).map_err(|_| {
                    StoreError::InvalidInput("notification retry timestamp is invalid")
                })?,
                delivered_at_unix_seconds: delivered_at.map(u64::try_from).transpose().map_err(
                    |_| StoreError::InvalidInput("notification delivery timestamp is invalid"),
                )?,
                lease_until_unix_seconds: lease_until.map(u64::try_from).transpose().map_err(
                    |_| StoreError::InvalidInput("notification lease timestamp is invalid"),
                )?,
            });
        }
        Ok(summaries)
    }

    /// List unresolved delivery starts for one project and classify them against
    /// the current outbox projection. `now_unix_seconds` is explicit so this
    /// query remains deterministic and does not read the system clock. The
    /// result limit applies after scanning the project's outbox in insertion order.
    pub fn list_notification_delivery_recovery(
        &self,
        project_id: &ProjectId,
        now_unix_seconds: u64,
        limit: usize,
    ) -> Result<Vec<crate::notification::NotificationDeliveryRecoveryItem>, StoreError> {
        if now_unix_seconds > i64::MAX as u64 || !(1..=1_000).contains(&limit) {
            return Err(StoreError::InvalidInput(
                "notification recovery timestamp or limit is invalid",
            ));
        }

        let mut statement = self.connection.prepare(
            "SELECT intent_id, payload_json, payload_digest, status, attempt_count,
                    next_attempt_at, delivered_at, lease_until
             FROM notification_outbox
             WHERE project_id = ?1
             ORDER BY inserted_sequence ASC",
        )?;
        let rows = statement.query_map(params![project_id.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, Option<i64>>(7)?,
            ))
        })?;

        let mut items = Vec::new();
        for row in rows {
            let (
                intent_id,
                payload_json,
                payload_digest,
                status,
                attempts,
                next_attempt,
                delivered_at,
                lease_until,
            ) = row?;
            let intent: crate::notification::NotificationIntent =
                serde_json::from_str(&payload_json)?;
            if String::from_utf8(canonical_json(&intent)?).ok().as_deref()
                != Some(payload_json.as_str())
                || canonical_digest(&intent)?.as_str() != payload_digest
                || intent.intent_id.as_str() != intent_id
            {
                return Err(StoreError::InvalidInput(
                    "notification outbox payload integrity check failed",
                ));
            }
            let summary = NotificationOutboxSummary {
                intent_id: intent.intent_id,
                channel: intent.channel,
                destination_id: intent.destination_id,
                status,
                attempt_count: u32::try_from(attempts).map_err(|_| {
                    StoreError::InvalidInput("notification attempt count is invalid")
                })?,
                next_attempt_at_unix_seconds: u64::try_from(next_attempt).map_err(|_| {
                    StoreError::InvalidInput("notification retry timestamp is invalid")
                })?,
                delivered_at_unix_seconds: delivered_at.map(u64::try_from).transpose().map_err(
                    |_| StoreError::InvalidInput("notification delivery timestamp is invalid"),
                )?,
                lease_until_unix_seconds: lease_until.map(u64::try_from).transpose().map_err(
                    |_| StoreError::InvalidInput("notification lease timestamp is invalid"),
                )?,
            };

            let history = self.list_notification_delivery_history(&summary.intent_id)?;
            let projection = crate::notification::NotificationDeliveryProjection {
                status: &summary.status,
                attempt_count: summary.attempt_count,
                next_attempt_at_unix_seconds: summary.next_attempt_at_unix_seconds,
                lease_until_unix_seconds: summary.lease_until_unix_seconds,
            };
            for entry in history {
                if entry.completion.is_some() {
                    continue;
                }
                let state = crate::notification::classify_notification_delivery_history(
                    &entry,
                    projection,
                    now_unix_seconds,
                );
                items.push(crate::notification::NotificationDeliveryRecoveryItem {
                    history: entry,
                    state,
                    outbox_status: summary.status.clone(),
                    current_attempt_count: summary.attempt_count,
                    next_attempt_at_unix_seconds: summary.next_attempt_at_unix_seconds,
                    lease_until_unix_seconds: summary.lease_until_unix_seconds,
                });
            }
        }
        items.sort_by(|left, right| {
            left.history
                .start
                .intent_id
                .as_str()
                .cmp(right.history.start.intent_id.as_str())
                .then_with(|| {
                    left.history
                        .start
                        .attempt_number
                        .cmp(&right.history.start.attempt_number)
                })
        });
        items.truncate(limit);
        Ok(items)
    }

    /// Load immutable attempt history, verifying canonical payloads and digests.
    pub fn list_notification_delivery_attempts(
        &self,
        intent_id: &ContentDigest,
    ) -> Result<Vec<crate::notification::NotificationDeliveryAttempt>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT attempt_id, attempt_number, outcome, payload_json, payload_digest
             FROM notification_delivery_attempts WHERE intent_id = ?1
             ORDER BY attempt_number ASC",
        )?;
        let rows = statement.query_map(params![intent_id.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;
        let mut attempts = Vec::new();
        for row in rows {
            let (attempt_id, ordinal, outcome_name, payload_json, payload_digest) = row?;
            let attempt: crate::notification::NotificationDeliveryAttempt =
                serde_json::from_str(&payload_json)?;
            if attempt.attempt_number as i64 != ordinal
                || String::from_utf8(canonical_json(&attempt)?).ok().as_deref()
                    != Some(payload_json.as_str())
                || canonical_digest(&attempt)?.as_str() != payload_digest
                || attempt.intent_id != *intent_id
                || attempt.attempt_id != attempt_id
                || match &attempt.outcome {
                    crate::notification::NotificationDeliveryOutcome::Delivered { .. } => {
                        outcome_name != "delivered"
                    }
                    crate::notification::NotificationDeliveryOutcome::RetryableFailure {
                        ..
                    } => outcome_name != "retryable_failure",
                    crate::notification::NotificationDeliveryOutcome::PermanentFailure {
                        ..
                    } => outcome_name != "permanent_failure",
                }
            {
                return Err(StoreError::InvalidInput(
                    "notification delivery attempt integrity check failed",
                ));
            }
            attempts.push(attempt);
        }
        Ok(attempts)
    }

    /// Load the append-only record of every claimed delivery attempt, including
    /// attempts whose workers exited before recording a completion.
    pub fn list_notification_delivery_starts(
        &self,
        intent_id: &ContentDigest,
    ) -> Result<Vec<crate::notification::NotificationDeliveryStart>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT start_id, attempt_number, payload_json, payload_digest
             FROM notification_delivery_starts WHERE intent_id = ?1
             ORDER BY attempt_number ASC",
        )?;
        let rows = statement.query_map(params![intent_id.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut starts = Vec::new();
        for row in rows {
            let (start_id, ordinal, payload_json, payload_digest) = row?;
            let start: crate::notification::NotificationDeliveryStart =
                serde_json::from_str(&payload_json)?;
            if start.attempt_number as i64 != ordinal
                || String::from_utf8(canonical_json(&start)?).ok().as_deref()
                    != Some(payload_json.as_str())
                || canonical_digest(&start)?.as_str() != payload_digest
                || start.intent_id != *intent_id
                || start.start_id != start_id
            {
                return Err(StoreError::InvalidInput(
                    "notification delivery start integrity check failed",
                ));
            }
            starts.push(start);
        }
        Ok(starts)
    }

    /// Join immutable claim and completion ledgers in attempt order.
    /// A start without a completion remains visible with completion = None.
    /// Integrity failures and completions without matching starts are rejected.
    pub fn list_notification_delivery_history(
        &self,
        intent_id: &ContentDigest,
    ) -> Result<Vec<crate::notification::NotificationDeliveryHistoryEntry>, StoreError> {
        let starts = self.list_notification_delivery_starts(intent_id)?;
        let attempts = self.list_notification_delivery_attempts(intent_id)?;
        let mut completions = attempts
            .into_iter()
            .map(|attempt| (attempt.attempt_number, attempt))
            .collect::<BTreeMap<_, _>>();
        if completions.len() > starts.len() {
            return Err(StoreError::InvalidInput(
                "notification completion has no matching delivery start",
            ));
        }

        let mut history = Vec::with_capacity(starts.len());
        for start in starts {
            let completion = completions.remove(&start.attempt_number);
            if let Some(attempt) = &completion {
                if attempt.intent_id != start.intent_id
                    || attempt.attempt_number != start.attempt_number
                    || attempt.started_at_unix_seconds != start.started_at_unix_seconds
                    || attempt.completed_at_unix_seconds < start.started_at_unix_seconds
                {
                    return Err(StoreError::InvalidInput(
                        "notification delivery history binding mismatch",
                    ));
                }
            }
            history
                .push(crate::notification::NotificationDeliveryHistoryEntry { start, completion });
        }
        if !completions.is_empty() {
            return Err(StoreError::InvalidInput(
                "notification completion has no matching delivery start",
            ));
        }
        Ok(history)
    }

    /// Explicitly requeue a dead-lettered intent and append an immutable audit event.
    /// Repeating the same event ID and request is idempotent; conflicting reuse is rejected.
    pub fn requeue_dead_letter_notification(
        &mut self,
        intent_id: &ContentDigest,
        event_id: &str,
        actor: &str,
        reason: &str,
        recorded_at_unix_seconds: u64,
    ) -> Result<crate::notification::NotificationRequeueEvent, StoreError> {
        validate_prefixed_uuid(event_id, "nre")?;
        if actor.trim().is_empty() || actor.len() > 200 {
            return Err(StoreError::InvalidInput(
                "notification requeue actor must be 1 to 200 bytes",
            ));
        }
        if reason.trim().is_empty() || reason.len() > 2_000 {
            return Err(StoreError::InvalidInput(
                "notification requeue reason must be 1 to 2000 bytes",
            ));
        }
        if recorded_at_unix_seconds > i64::MAX as u64 {
            return Err(StoreError::InvalidInput(
                "notification requeue timestamp is invalid",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, String)> = tx.query_row(
            "SELECT payload_json, payload_digest FROM notification_requeue_events WHERE event_id = ?1",
            params![event_id], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        if let Some((payload_json, payload_digest)) = existing {
            let event: crate::notification::NotificationRequeueEvent =
                serde_json::from_str(&payload_json)?;
            if String::from_utf8(canonical_json(&event)?).ok().as_deref()
                != Some(payload_json.as_str())
                || canonical_digest(&event)?.as_str() != payload_digest
                || event.event_id != event_id
                || event.intent_id != *intent_id
                || event.actor != actor
                || event.reason != reason
                || event.recorded_at_unix_seconds != recorded_at_unix_seconds
            {
                return Err(StoreError::InvalidInput(
                    "notification requeue event ID conflicts with existing content",
                ));
            }
            tx.commit()?;
            return Ok(event);
        }
        let row: Option<(String, String, String, i64)> = tx.query_row(
            "SELECT payload_json, payload_digest, status, attempt_count FROM notification_outbox WHERE intent_id = ?1",
            params![intent_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).optional()?;
        let Some((payload_json, payload_digest, status, attempt_count)) = row else {
            return Err(StoreError::InvalidInput(
                "notification intent does not exist",
            ));
        };
        let intent: crate::notification::NotificationIntent = serde_json::from_str(&payload_json)?;
        if String::from_utf8(canonical_json(&intent)?).ok().as_deref()
            != Some(payload_json.as_str())
            || canonical_digest(&intent)?.as_str() != payload_digest
            || intent.intent_id != *intent_id
        {
            return Err(StoreError::InvalidInput(
                "notification outbox payload integrity check failed",
            ));
        }
        if status != "dead_letter" {
            return Err(StoreError::InvalidInput(
                "only dead-lettered notifications may be requeued",
            ));
        }
        let prior_attempt_count = u32::try_from(attempt_count)
            .ok()
            .filter(|count| *count > 0)
            .ok_or(StoreError::InvalidInput(
                "dead-lettered notification has an invalid attempt count",
            ))?;
        let event = crate::notification::NotificationRequeueEvent {
            event_id: event_id.to_owned(),
            intent_id: intent_id.clone(),
            prior_attempt_count,
            actor: actor.to_owned(),
            reason: reason.to_owned(),
            recorded_at_unix_seconds,
        };
        let event_json = String::from_utf8(canonical_json(&event)?)
            .map_err(|_| StoreError::InvalidInput("notification requeue JSON must be UTF-8"))?;
        let event_digest = canonical_digest(&event)?;
        tx.execute(
            "INSERT INTO notification_requeue_events
             (event_id, intent_id, prior_attempt_count, actor, reason, recorded_at, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![event.event_id, event.intent_id.as_str(), event.prior_attempt_count, event.actor,
                event.reason, event.recorded_at_unix_seconds as i64, event_json, event_digest.as_str()],
        )?;
        append_notification_ledger_checkpoint(
            &tx,
            "notification_requeue_events",
            tx.last_insert_rowid(),
            &event.event_id,
            event_digest.as_str(),
        )?;
        tx.execute(
            "UPDATE notification_outbox SET status = 'pending', next_attempt_at = ?1,
             lease_token = NULL, lease_owner = NULL, lease_until = NULL,
             delivered_at = NULL, last_error = NULL
             WHERE intent_id = ?2 AND status = 'dead_letter'",
            params![recorded_at_unix_seconds as i64, intent_id.as_str()],
        )?;
        tx.commit()?;
        Ok(event)
    }

    /// List and verify the append-only operator requeue audit for one intent.
    pub fn list_notification_requeue_events(
        &self,
        intent_id: &ContentDigest,
    ) -> Result<Vec<crate::notification::NotificationRequeueEvent>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT event_id, prior_attempt_count, actor, reason, recorded_at,
                    payload_json, payload_digest
             FROM notification_requeue_events
             WHERE intent_id = ?1 ORDER BY inserted_sequence ASC",
        )?;
        let rows = statement.query_map(params![intent_id.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;
        let mut events = Vec::new();
        for row in rows {
            let (
                event_id,
                prior_attempt_count,
                actor,
                reason,
                recorded_at,
                payload_json,
                payload_digest,
            ) = row?;
            let event: crate::notification::NotificationRequeueEvent =
                serde_json::from_str(&payload_json)?;
            if event.event_id != event_id
                || event.intent_id != *intent_id
                || u32::try_from(prior_attempt_count).ok() != Some(event.prior_attempt_count)
                || event.actor != actor
                || event.reason != reason
                || u64::try_from(recorded_at).ok() != Some(event.recorded_at_unix_seconds)
                || String::from_utf8(canonical_json(&event)?).ok().as_deref()
                    != Some(payload_json.as_str())
                || canonical_digest(&event)?.as_str() != payload_digest
            {
                return Err(StoreError::InvalidInput(
                    "notification requeue audit integrity check failed",
                ));
            }
            events.push(event);
        }
        Ok(events)
    }

    /// Append an advisory operator decision for one immutable delivery start.
    /// This method never changes notification_outbox or initiates a delivery.
    pub fn record_notification_review_event(
        &mut self,
        request: crate::notification::NotificationReviewRequest,
    ) -> Result<crate::notification::NotificationReviewEvent, StoreError> {
        let crate::notification::NotificationReviewRequest {
            intent_id,
            start_id,
            attempt_number,
            event_id,
            decision,
            actor,
            reason,
            recorded_at_unix_seconds,
        } = request;
        validate_prefixed_uuid(&event_id, "nrv")?;
        validate_prefixed_uuid(&start_id, "nst")?;
        if attempt_number == 0 {
            return Err(StoreError::InvalidInput(
                "notification review attempt number must be positive",
            ));
        }
        if actor.trim().is_empty() || actor.len() > 200 {
            return Err(StoreError::InvalidInput(
                "notification review actor must be 1 to 200 bytes",
            ));
        }
        if reason.trim().is_empty() || reason.len() > 2_000 {
            return Err(StoreError::InvalidInput(
                "notification review reason must be 1 to 2000 bytes",
            ));
        }
        if recorded_at_unix_seconds > i64::MAX as u64 {
            return Err(StoreError::InvalidInput(
                "notification review timestamp is invalid",
            ));
        }
        let event = crate::notification::NotificationReviewEvent {
            event_id: event_id.clone(),
            intent_id: intent_id.clone(),
            start_id: start_id.clone(),
            attempt_number,
            decision,
            actor: actor.to_owned(),
            reason: reason.to_owned(),
            recorded_at_unix_seconds,
        };
        let event_json = String::from_utf8(canonical_json(&event)?)
            .map_err(|_| StoreError::InvalidInput("notification review JSON must be UTF-8"))?;
        let event_digest = canonical_digest(&event)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, String)> = tx.query_row(
            "SELECT payload_json, payload_digest FROM notification_review_events WHERE event_id = ?1",
            params![event_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        if let Some((payload_json, payload_digest)) = existing {
            if payload_json != event_json || payload_digest != event_digest.as_str() {
                return Err(StoreError::InvalidInput(
                    "notification review event ID conflicts with existing content",
                ));
            }
            tx.commit()?;
            return Ok(event);
        }
        let target_exists: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM notification_delivery_starts
                WHERE start_id = ?1 AND intent_id = ?2 AND attempt_number = ?3
            )",
            params![start_id, intent_id.as_str(), attempt_number],
            |row| row.get(0),
        )?;
        if !target_exists {
            return Err(StoreError::InvalidInput(
                "notification review target does not match a persisted delivery start",
            ));
        }
        let decision_text = match decision {
            crate::notification::NotificationReviewDecision::Investigating => "investigating",
            crate::notification::NotificationReviewDecision::Deferred => "deferred",
            crate::notification::NotificationReviewDecision::RetryApproved => "retry_approved",
            crate::notification::NotificationReviewDecision::Resolved => "resolved",
        };
        tx.execute(
            "INSERT INTO notification_review_events
             (event_id, intent_id, start_id, attempt_number, decision, actor, reason,
              recorded_at, payload_json, payload_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                event.event_id,
                event.intent_id.as_str(),
                event.start_id,
                event.attempt_number,
                decision_text,
                event.actor,
                event.reason,
                event.recorded_at_unix_seconds as i64,
                event_json,
                event_digest.as_str()
            ],
        )?;
        append_notification_ledger_checkpoint(
            &tx,
            "notification_review_events",
            tx.last_insert_rowid(),
            &event.event_id,
            event_digest.as_str(),
        )?;
        tx.commit()?;
        Ok(event)
    }

    /// List and verify operator review events in append order for one intent.
    pub fn list_notification_review_events(
        &self,
        intent_id: &ContentDigest,
    ) -> Result<Vec<crate::notification::NotificationReviewEvent>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT event_id, start_id, attempt_number, decision, actor, reason,
                    recorded_at, payload_json, payload_digest
             FROM notification_review_events
             WHERE intent_id = ?1 ORDER BY inserted_sequence ASC",
        )?;
        let rows = statement.query_map(params![intent_id.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
            ))
        })?;
        let mut events = Vec::new();
        for row in rows {
            let (
                event_id,
                start_id,
                attempt_number,
                decision,
                actor,
                reason,
                recorded_at,
                payload_json,
                payload_digest,
            ) = row?;
            let event: crate::notification::NotificationReviewEvent =
                serde_json::from_str(&payload_json)?;
            if event.event_id != event_id
                || event.intent_id != *intent_id
                || event.start_id != start_id
                || u32::try_from(attempt_number).ok() != Some(event.attempt_number)
                || serde_json::to_value(event.decision)?.as_str() != Some(decision.as_str())
                || event.actor != actor
                || event.reason != reason
                || u64::try_from(recorded_at).ok() != Some(event.recorded_at_unix_seconds)
                || String::from_utf8(canonical_json(&event)?).ok().as_deref()
                    != Some(payload_json.as_str())
                || canonical_digest(&event)?.as_str() != payload_digest
            {
                return Err(StoreError::InvalidInput(
                    "notification review audit integrity check failed",
                ));
            }
            events.push(event);
        }
        Ok(events)
    }

    pub fn schema_version(&self) -> Result<i64, StoreError> {
        Ok(self.connection.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?)
    }

    fn apply_migrations(&mut self) -> Result<(), StoreError> {
        self.connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY NOT NULL,
                checksum TEXT NOT NULL
            );",
        )?;
        let applied: Vec<(i64, String)> = {
            let mut statement = self
                .connection
                .prepare("SELECT version, checksum FROM schema_migrations ORDER BY version")?;
            let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect::<Result<_, _>>()?
        };

        for (index, (version, checksum)) in applied.iter().enumerate() {
            let Some((expected_version, sql)) = MIGRATIONS.get(index) else {
                return Err(StoreError::UnsupportedMigration(*version));
            };
            if expected_version != version {
                return Err(StoreError::UnsupportedMigration(*version));
            }
            if migration_checksum(sql) != *checksum {
                return Err(StoreError::MigrationChecksumMismatch(*version));
            }
        }

        for (version, sql) in MIGRATIONS {
            if applied
                .iter()
                .any(|(applied_version, _)| applied_version == version)
            {
                continue;
            }
            let checksum = migration_checksum(sql);
            let tx = self.connection.transaction()?;
            tx.execute_batch(sql)?;
            if *version == 24 {
                initialize_notification_ledger_checkpoints(&tx)?;
            }
            tx.execute(
                "INSERT INTO schema_migrations(version, checksum) VALUES (?1, ?2)",
                params![version, checksum],
            )?;
            tx.commit()?;
        }
        Ok(())
    }
}

fn valid_retirement_transition(
    previous: Option<ArtifactRetirementState>,
    next: ArtifactRetirementState,
) -> bool {
    matches!(
        (previous, next),
        (None, ArtifactRetirementState::CandidateRecorded)
            | (
                Some(ArtifactRetirementState::DeletionFailed),
                ArtifactRetirementState::CandidateRecorded
            )
            | (
                Some(ArtifactRetirementState::CandidateRecorded),
                ArtifactRetirementState::DeletionAuthorized
            )
            | (
                Some(ArtifactRetirementState::DeletionFailed),
                ArtifactRetirementState::DeletionAuthorized
            )
            | (
                Some(ArtifactRetirementState::DeletionAuthorized),
                ArtifactRetirementState::DeletionCompleted
            )
            | (
                Some(ArtifactRetirementState::DeletionAuthorized),
                ArtifactRetirementState::DeletionFailed
            )
    )
}

fn load_alert_observation(
    connection: &rusqlite::Connection,
    observation_id: &str,
) -> Result<Option<crate::alert_observation::QualityAlertObservation>, StoreError> {
    let row = connection
        .query_row(
            "SELECT project_id, alert_fingerprint, trend_digest, payload_json, payload_digest
             FROM quality_alert_observations WHERE observation_id = ?1",
            params![observation_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((project_id, fingerprint, trend_digest, payload_json, payload_digest)) = row else {
        return Ok(None);
    };
    let observation: crate::alert_observation::QualityAlertObservation =
        serde_json::from_str(&payload_json)?;
    if String::from_utf8(canonical_json(&observation)?)
        .ok()
        .as_deref()
        != Some(payload_json.as_str())
        || canonical_digest(&observation)?.as_str() != payload_digest
        || observation.observation_id != observation_id
        || observation.project_id.as_str() != project_id
        || observation.alert_fingerprint.as_str() != fingerprint
        || observation.trend_digest.as_str() != trend_digest
        || crate::incident::alert_fingerprint(&observation.alert)? != observation.alert_fingerprint
        || canonical_digest(&serde_json::json!({
            "assessment_ids": observation.assessment_ids,
            "alert_policy": observation.alert_policy
        }))? != observation.trend_digest
    {
        return Err(StoreError::AlertObservationIntegrity(
            "observation payload does not match its row or digest".to_owned(),
        ));
    }
    validate_prefixed_uuid(&observation.observation_id, "aob")?;
    for assessment_id in &observation.assessment_ids {
        validate_prefixed_uuid(assessment_id, "ast")?;
        let belongs_to_project: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM assessments WHERE id = ?1 AND project_id = ?2)",
            params![assessment_id, observation.project_id.as_str()],
            |row| row.get(0),
        )?;
        if !belongs_to_project {
            return Err(StoreError::AlertObservationIntegrity(
                "observation references a missing or foreign assessment".to_owned(),
            ));
        }
    }
    if let Some(incident_id) = &observation.incident_id {
        let projection = load_incident_projection(connection, incident_id)?.ok_or_else(|| {
            StoreError::AlertObservationIntegrity(
                "observation references a missing incident".to_owned(),
            )
        })?;
        if projection.project_id != observation.project_id
            || projection.alert_fingerprint != observation.alert_fingerprint
        {
            return Err(StoreError::AlertObservationIntegrity(
                "observation incident link does not match its identity".to_owned(),
            ));
        }
    }
    Ok(Some(observation))
}

fn load_incident_events(
    connection: &rusqlite::Connection,
    incident_id: &str,
) -> Result<Vec<crate::incident::IncidentEvent>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT sequence, event_id, project_id, alert_fingerprint,
                event_json, event_digest, alert_json, alert_digest
         FROM incident_events WHERE incident_id = ?1 ORDER BY sequence",
    )?;
    let rows = statement.query_map(params![incident_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, String>(7)?,
        ))
    })?;

    let mut events = Vec::new();
    for row in rows {
        let (
            sequence,
            event_id,
            project_id,
            fingerprint,
            event_json,
            event_digest,
            alert_json,
            alert_digest,
        ) = row?;
        let expected_sequence = i64::try_from(events.len())
            .map_err(|_| StoreError::IncidentIntegrity("event sequence overflow".to_owned()))?;
        if sequence != expected_sequence {
            return Err(StoreError::IncidentIntegrity(
                "incident event sequence is not contiguous".to_owned(),
            ));
        }

        let event: crate::incident::IncidentEvent = serde_json::from_str(&event_json)?;
        if String::from_utf8(canonical_json(&event)?).ok().as_deref() != Some(event_json.as_str())
            || canonical_digest(&event)?.as_str() != event_digest
            || event.event_id != event_id
            || event.incident_id != incident_id
            || event.project_id.as_str() != project_id
            || event.alert_fingerprint.as_str() != fingerprint
        {
            return Err(StoreError::IncidentIntegrity(
                "incident event payload does not match its row or digest".to_owned(),
            ));
        }

        let alert: crate::alerts::QualityAlert = serde_json::from_str(&alert_json)?;
        if String::from_utf8(canonical_json(&alert)?).ok().as_deref() != Some(alert_json.as_str())
            || canonical_digest(&alert)?.as_str() != alert_digest
            || crate::incident::alert_fingerprint(&alert)? != event.alert_fingerprint
        {
            return Err(StoreError::IncidentIntegrity(
                "incident alert snapshot does not match its row or digest".to_owned(),
            ));
        }
        events.push(event);
    }
    Ok(events)
}

fn load_incident_projection(
    connection: &rusqlite::Connection,
    incident_id: &str,
) -> Result<Option<crate::incident::IncidentProjection>, StoreError> {
    validate_prefixed_uuid(incident_id, "inc")?;
    let events = load_incident_events(connection, incident_id)?;
    let Some(_) = events.first() else {
        return Ok(None);
    };

    let alert_json: String = connection.query_row(
        "SELECT alert_json FROM incident_events
         WHERE incident_id = ?1 ORDER BY sequence DESC LIMIT 1",
        params![incident_id],
        |row| row.get(0),
    )?;
    let alert: crate::alerts::QualityAlert = serde_json::from_str(&alert_json)?;
    let projection = crate::incident::project_incident(&events, alert)?;
    Ok(Some(projection))
}

fn append_retirement_event_tx(
    tx: &Transaction<'_>,
    event: &ArtifactRetirementEvent,
) -> Result<(), StoreError> {
    validate_prefixed_uuid(&event.event_id, "ret")?;
    if event.reason.trim().is_empty() {
        return Err(StoreError::InvalidInput(
            "retirement reason must not be empty",
        ));
    }
    let previous_state: Option<String> = tx
        .query_row(
            "SELECT state FROM artifact_retirement_events
             WHERE digest = ?1 ORDER BY inserted_sequence DESC LIMIT 1",
            params![event.digest.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    let previous_state = previous_state
        .as_deref()
        .map(ArtifactRetirementState::parse)
        .transpose()?;
    if !valid_retirement_transition(previous_state, event.state) {
        return Err(StoreError::InvalidInput(
            "invalid artifact retirement state transition",
        ));
    }
    let recorded_at = i64::try_from(event.recorded_at_unix_seconds)
        .map_err(|_| StoreError::InvalidInput("retirement timestamp exceeds SQLite range"))?;
    let cutoff = i64::try_from(event.cutoff_unix_seconds)
        .map_err(|_| StoreError::InvalidInput("retirement cutoff exceeds SQLite range"))?;
    let size = i64::try_from(event.observed_size_bytes)
        .map_err(|_| StoreError::InvalidInput("artifact size exceeds SQLite range"))?;
    tx.execute(
        "INSERT INTO artifact_retirement_events
         (event_id, digest, state, recorded_at_unix_seconds, cutoff_unix_seconds,
          observed_size_bytes, reason)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            event.event_id,
            event.digest.as_str(),
            event.state.as_str(),
            recorded_at,
            cutoff,
            size,
            event.reason
        ],
    )?;
    Ok(())
}

fn append_gc_approval_event_tx(
    tx: &Transaction<'_>,
    event: &ArtifactGcApprovalEvent,
) -> Result<(), StoreError> {
    validate_prefixed_uuid(&event.event_id, "aev")?;
    validate_prefixed_uuid(&event.approval_id, "apr")?;
    if event.actor.trim().is_empty() || event.rationale.trim().is_empty() {
        return Err(StoreError::InvalidInput(
            "approval actor and rationale must not be empty",
        ));
    }
    let recorded_at = i64::try_from(event.recorded_at_unix_seconds)
        .map_err(|_| StoreError::InvalidInput("approval timestamp exceeds SQLite range"))?;
    let cutoff = i64::try_from(event.cutoff_unix_seconds)
        .map_err(|_| StoreError::InvalidInput("approval cutoff exceeds SQLite range"))?;
    let expires_at = event
        .expires_at_unix_seconds
        .map(i64::try_from)
        .transpose()
        .map_err(|_| StoreError::InvalidInput("approval expiry exceeds SQLite range"))?;
    if event.action == ArtifactGcApprovalAction::Approved
        && expires_at.is_some_and(|expiry| expiry < recorded_at)
    {
        return Err(StoreError::InvalidInput(
            "approval expiry must not precede its recorded timestamp",
        ));
    }

    match event.action {
        ArtifactGcApprovalAction::Approved => {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM artifact_gc_approval_events WHERE approval_id = ?1
                 )",
                params![event.approval_id],
                |row| row.get(0),
            )?;
            if exists {
                return Err(StoreError::InvalidInput(
                    "approval identifier already has ledger history",
                ));
            }
        }
        ArtifactGcApprovalAction::Revoked => {
            let original: Option<(String, String, String, i64, i64)> = tx
                .query_row(
                    "SELECT digest, plan_digest, candidate_digest, cutoff_unix_seconds,
                            recorded_at_unix_seconds
                     FROM artifact_gc_approval_events
                     WHERE approval_id = ?1 AND action = 'approved'",
                    params![event.approval_id],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()?;
            let Some((digest, plan_digest, candidate_digest, cutoff, approved_at)) = original
            else {
                return Err(StoreError::InvalidInput(
                    "revocation must reference an existing approval",
                ));
            };
            let latest_action: String = tx.query_row(
                "SELECT action FROM artifact_gc_approval_events
                 WHERE approval_id = ?1 ORDER BY inserted_sequence DESC LIMIT 1",
                params![event.approval_id],
                |row| row.get(0),
            )?;
            if latest_action != "approved"
                || digest != event.digest.as_str()
                || plan_digest != event.plan_digest.as_str()
                || candidate_digest != event.candidate_digest.as_str()
                || u64::try_from(cutoff).ok() != Some(event.cutoff_unix_seconds)
                || u64::try_from(approved_at)
                    .map_or(true, |value| event.recorded_at_unix_seconds < value)
            {
                return Err(StoreError::InvalidInput(
                    "revocation does not match the active approval",
                ));
            }
        }
    }

    tx.execute(
        "INSERT INTO artifact_gc_approval_events
         (event_id, approval_id, digest, action, plan_digest, candidate_digest,
          cutoff_unix_seconds, actor, rationale, recorded_at_unix_seconds,
          expires_at_unix_seconds)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            event.event_id,
            event.approval_id,
            event.digest.as_str(),
            event.action.as_str(),
            event.plan_digest.as_str(),
            event.candidate_digest.as_str(),
            cutoff,
            event.actor,
            event.rationale,
            recorded_at,
            expires_at
        ],
    )?;
    Ok(())
}

fn load_gc_approval_events_tx(
    tx: &Transaction<'_>,
    approval_id: &str,
) -> Result<Vec<ArtifactGcApprovalEvent>, StoreError> {
    let mut statement = tx.prepare(
        "SELECT event_id, approval_id, digest, action, plan_digest, candidate_digest,
                cutoff_unix_seconds, actor, rationale, recorded_at_unix_seconds,
                expires_at_unix_seconds
         FROM artifact_gc_approval_events
         WHERE approval_id = ?1 ORDER BY inserted_sequence",
    )?;
    let rows = statement.query_map(params![approval_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, i64>(6)?,
            row.get::<_, String>(7)?,
            row.get::<_, String>(8)?,
            row.get::<_, i64>(9)?,
            row.get::<_, Option<i64>>(10)?,
        ))
    })?;
    let rows = rows.collect::<Result<Vec<_>, _>>()?;
    let mut events: Vec<ArtifactGcApprovalEvent> = Vec::new();
    for (
        event_id,
        stored_approval_id,
        digest,
        action,
        plan_digest,
        candidate_digest,
        cutoff,
        actor,
        rationale,
        recorded_at,
        expires_at,
    ) in rows
    {
        validate_prefixed_uuid(&event_id, "aev")?;
        validate_prefixed_uuid(&stored_approval_id, "apr")?;
        let event = ArtifactGcApprovalEvent {
            event_id,
            approval_id: stored_approval_id,
            digest: ContentDigest::parse(digest)
                .map_err(|_| StoreError::InvalidInput("stored approval digest is invalid"))?,
            action: ArtifactGcApprovalAction::parse(&action)?,
            plan_digest: ContentDigest::parse(plan_digest)
                .map_err(|_| StoreError::InvalidInput("stored approval plan digest is invalid"))?,
            candidate_digest: ContentDigest::parse(candidate_digest).map_err(|_| {
                StoreError::InvalidInput("stored approval candidate digest is invalid")
            })?,
            cutoff_unix_seconds: u64::try_from(cutoff)
                .map_err(|_| StoreError::InvalidInput("negative approval cutoff"))?,
            actor,
            rationale,
            recorded_at_unix_seconds: u64::try_from(recorded_at)
                .map_err(|_| StoreError::InvalidInput("negative approval timestamp"))?,
            expires_at_unix_seconds: expires_at
                .map(u64::try_from)
                .transpose()
                .map_err(|_| StoreError::InvalidInput("negative approval expiry"))?,
        };
        if event.action == ArtifactGcApprovalAction::Approved
            && event
                .expires_at_unix_seconds
                .is_some_and(|expiry| expiry < event.recorded_at_unix_seconds)
        {
            return Err(StoreError::InvalidInput(
                "stored approval expiry precedes its recorded timestamp",
            ));
        }
        if event.action == ArtifactGcApprovalAction::Revoked
            && event.expires_at_unix_seconds.is_some()
        {
            return Err(StoreError::InvalidInput(
                "stored revocation event defines an expiry",
            ));
        }
        if events.is_empty() && event.action != ArtifactGcApprovalAction::Approved {
            return Err(StoreError::InvalidInput(
                "approval history must begin with approval",
            ));
        }
        if !events.is_empty() {
            let previous = events.last().expect("nonempty approval history");
            if previous.action != ArtifactGcApprovalAction::Approved
                || event.action != ArtifactGcApprovalAction::Revoked
                || previous.approval_id != event.approval_id
                || previous.digest != event.digest
                || previous.plan_digest != event.plan_digest
                || previous.candidate_digest != event.candidate_digest
                || previous.cutoff_unix_seconds != event.cutoff_unix_seconds
                || event.expires_at_unix_seconds.is_some()
                || event.recorded_at_unix_seconds < previous.recorded_at_unix_seconds
            {
                return Err(StoreError::InvalidInput(
                    "stored artifact GC approval history is inconsistent",
                ));
            }
        }
        if event.actor.trim().is_empty() || event.rationale.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "stored artifact GC approval actor or rationale is empty",
            ));
        }
        events.push(event);
    }
    Ok(events)
}

fn load_gc_approval_events(
    connection: &Connection,
    approval_id: &str,
) -> Result<Vec<ArtifactGcApprovalEvent>, StoreError> {
    let tx = connection.unchecked_transaction()?;
    let result = load_gc_approval_events_tx(&tx, approval_id)?;
    tx.commit()?;
    Ok(result)
}

fn migration_checksum(sql: &str) -> String {
    let digest = Sha256::digest(sql.as_bytes());
    format!("sha256:{digest:x}")
}

fn validate_verifier_execution(execution: &VerifierExecution) -> Result<(), StoreError> {
    validate_prefixed_uuid(&execution.execution_id, "vex")?;
    if !matches!(
        execution.contract_version,
        1 | DETERMINISTIC_VERIFIER_CONTRACT_VERSION
    ) || execution.verifier_id.trim().is_empty()
        || execution.verifier_version.trim().is_empty()
        || execution.scope.trim().is_empty()
    {
        return Err(StoreError::VerifierEvidenceMismatch(
            "verifier execution has invalid contract or identity metadata".to_owned(),
        ));
    }
    if execution.contract_version == 1 {
        // Contract v1 predates invocation-scope fields. Preserve read access to
        // immutable historical records without inventing retroactive bindings.
        if !execution.activity_id.is_empty() || !execution.obligation_ids.is_empty() {
            return Err(StoreError::VerifierEvidenceMismatch(
                "legacy verifier execution contains unexpected invocation scope".to_owned(),
            ));
        }
    } else {
        if validate_prefixed_uuid(&execution.activity_id, "act").is_err() {
            return Err(StoreError::VerifierEvidenceMismatch(
                "verifier execution has an invalid activity identifier".to_owned(),
            ));
        }
        let mut obligation_ids = std::collections::BTreeSet::new();
        for obligation_id in &execution.obligation_ids {
            if !["req", "cst", "asm"]
                .iter()
                .any(|prefix| validate_prefixed_uuid(obligation_id, prefix).is_ok())
                || !obligation_ids.insert(obligation_id)
            {
                return Err(StoreError::VerifierEvidenceMismatch(
                    "verifier execution has an invalid or duplicate obligation identifier"
                        .to_owned(),
                ));
            }
        }
    }
    match execution.outcome {
        VerifierOutcome::Passed
            if execution.exit_code == Some(0)
                && !execution.timed_out
                && execution.error.is_none() => {}
        VerifierOutcome::Failed
            if execution.exit_code != Some(0)
                && !execution.timed_out
                && execution.error.is_none() => {}
        VerifierOutcome::TimedOut if execution.timed_out && execution.error.is_none() => {}
        VerifierOutcome::SpawnError
            if !execution.timed_out
                && execution.exit_code.is_none()
                && execution
                    .error
                    .as_ref()
                    .is_some_and(|error| !error.trim().is_empty())
                && execution.stdout.is_none()
                && execution.stderr.is_none()
                && execution.stdout_artifact.is_none()
                && execution.stderr_artifact.is_none() => {}
        _ => {
            return Err(StoreError::VerifierEvidenceMismatch(
                "verifier outcome conflicts with process status metadata".to_owned(),
            ));
        }
    }
    for (output, artifact) in [
        (&execution.stdout, &execution.stdout_artifact),
        (&execution.stderr, &execution.stderr_artifact),
    ] {
        match (output, artifact) {
            (Some(output), Some(digest))
                if output.digest == *digest
                    && output.size_bytes >= output.retained_bytes as u64
                    && output.truncated == (output.size_bytes > output.retained_bytes as u64) => {}
            (None, None) => {}
            _ => {
                return Err(StoreError::VerifierEvidenceMismatch(
                    "verifier output metadata and artifact identity are inconsistent".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn decode_verified_evidence(payload: &str, expected_digest: &str) -> Result<Evidence, StoreError> {
    let evidence: Evidence = serde_json::from_str(payload)?;
    let actual_digest = canonical_digest(&evidence)?;
    if actual_digest.as_str() != expected_digest {
        return Err(StoreError::EvidenceDigestMismatch(evidence.id));
    }
    Ok(evidence)
}

fn load_all_evidence_tx(tx: &Transaction<'_>) -> Result<Vec<Evidence>, StoreError> {
    let mut statement =
        tx.prepare("SELECT payload_json, payload_digest FROM evidence ORDER BY id ASC")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut evidence = Vec::new();
    for row in rows {
        let (payload, digest) = row?;
        evidence.push(decode_verified_evidence(&payload, &digest)?);
    }
    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{EvidenceOutcome, IndependenceLevel},
        evaluator::GateState,
        policy::{GatePolicy, ObligationPolicy},
        source_materialization::SOURCE_MATERIALIZATION_SCHEMA_VERSION,
    };

    fn setup(store: &mut SqliteStore) -> (ProjectId, RevisionId) {
        let project = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
        let revision = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
        store.create_project(&project).unwrap();
        store.register_revision(&project, &revision).unwrap();
        (project, revision)
    }

    fn policy() -> Policy {
        Policy {
            id: format!("pol_{}", uuid::Uuid::now_v7()),
            gates: vec![GatePolicy {
                id: format!("gat_{}", uuid::Uuid::now_v7()),
                obligations: vec![ObligationPolicy {
                    id: format!("req_{}", uuid::Uuid::now_v7()),
                    allowed_activity_ids: vec![format!("act_{}", uuid::Uuid::now_v7())],
                    minimum_independence: IndependenceLevel::IndependentAgent,
                    require_current_revision: true,
                }],
            }],
        }
    }

    fn evidence(
        project: &ProjectId,
        revision: &RevisionId,
        policy: &Policy,
        outcome: EvidenceOutcome,
    ) -> Evidence {
        Evidence {
            id: format!("evd_{}", uuid::Uuid::now_v7()),
            project_id: project.clone(),
            revision_id: Some(revision.clone()),
            activity_id: policy.gates[0].obligations[0].allowed_activity_ids[0].clone(),
            outcome,
            independence: IndependenceLevel::IndependentAgent,
            obligation_ids: vec![policy.gates[0].obligations[0].id.clone()],
            revision_is_known: true,
            supersedes: None,
            supersession_reason: None,
        }
    }

    fn register_materialized_test_revision(
        store: &mut SqliteStore,
        artifacts: &ArtifactStore,
    ) -> (ProjectId, RevisionId, ContentDigest) {
        let project = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
        let revision = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
        store.create_project(&project).unwrap();
        let source = SourceSnapshot {
            git_root: "/test/repository".to_owned(),
            head_commit: "b".repeat(40),
            dirty: false,
            entry_count: 0,
            unresolved_lfs_pointer_count: 0,
            workspace_digest: canonical_digest(&serde_json::json!({"workspace": "test"})).unwrap(),
        };
        let manifest = SourceMaterializationManifest {
            schema_version: SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            head_commit: source.head_commit.clone(),
            workspace_digest: source.workspace_digest.clone(),
            entries: Vec::new(),
        };
        let manifest_digest = artifacts.put(&manifest.canonical_bytes().unwrap()).unwrap();
        store
            .register_captured_revision_materialized(
                artifacts,
                &project,
                &revision,
                &source,
                &manifest_digest,
            )
            .unwrap();
        (project, revision, manifest_digest)
    }

    fn verifier_execution(
        artifacts: &ArtifactStore,
        project: &ProjectId,
        revision: &RevisionId,
        materialization: &ContentDigest,
        outcome: VerifierOutcome,
    ) -> VerifierExecution {
        let stdout_bytes = b"verifier stdout";
        let stderr_bytes = b"verifier stderr";
        let stdout_artifact = artifacts.put(stdout_bytes).unwrap();
        let stderr_artifact = artifacts.put(stderr_bytes).unwrap();
        VerifierExecution {
            execution_id: format!("vex_{}", uuid::Uuid::now_v7()),
            contract_version: DETERMINISTIC_VERIFIER_CONTRACT_VERSION,
            verifier_id: "test.verifier".to_owned(),
            verifier_version: "1.0.0".to_owned(),
            specification_digest: canonical_digest(&serde_json::json!({"spec": 1})).unwrap(),
            project_id: project.clone(),
            revision_id: revision.clone(),
            materialization_digest: materialization.clone(),
            activity_id: format!("act_{}", uuid::Uuid::now_v7()),
            obligation_ids: vec![format!("req_{}", uuid::Uuid::now_v7())],
            environment: crate::verifier::VerifierEnvironment {
                operating_system: std::env::consts::OS.to_owned(),
                architecture: std::env::consts::ARCH.to_owned(),
                executable: "test-verifier".to_owned(),
                working_directory: "/test/materialized".to_owned(),
                environment_keys: Vec::new(),
            },
            scope: "test obligation".to_owned(),
            limitations: vec!["synthetic test execution".to_owned()],
            outcome,
            exit_code: match outcome {
                VerifierOutcome::Passed => Some(0),
                VerifierOutcome::Failed => Some(1),
                VerifierOutcome::TimedOut | VerifierOutcome::SpawnError => None,
            },
            timed_out: outcome == VerifierOutcome::TimedOut,
            duration_ms: 1,
            stdout: Some(crate::verifier::CapturedOutput {
                digest: stdout_artifact.clone(),
                size_bytes: stdout_bytes.len() as u64,
                retained_bytes: stdout_bytes.len(),
                truncated: false,
            }),
            stderr: Some(crate::verifier::CapturedOutput {
                digest: stderr_artifact.clone(),
                size_bytes: stderr_bytes.len() as u64,
                retained_bytes: stderr_bytes.len(),
                truncated: false,
            }),
            stdout_artifact: Some(stdout_artifact),
            stderr_artifact: Some(stderr_artifact),
            error: None,
        }
    }

    fn verifier_evidence(
        project: &ProjectId,
        revision: &RevisionId,
        outcome: EvidenceOutcome,
        execution: &VerifierExecution,
    ) -> Evidence {
        Evidence {
            id: format!("evd_{}", uuid::Uuid::now_v7()),
            project_id: project.clone(),
            revision_id: Some(revision.clone()),
            activity_id: execution.activity_id.clone(),
            outcome,
            independence: IndependenceLevel::ExternalTool,
            obligation_ids: execution.obligation_ids.clone(),
            revision_is_known: true,
            supersedes: None,
            supersession_reason: None,
        }
    }

    #[test]
    fn verifier_execution_and_evidence_persist_atomically_and_round_trip() {
        let root =
            std::env::temp_dir().join(format!("aseqs-verifier-store-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision, materialization) =
            register_materialized_test_revision(&mut store, &artifacts);
        let execution = verifier_execution(
            &artifacts,
            &project,
            &revision,
            &materialization,
            VerifierOutcome::Passed,
        );
        let evidence = verifier_evidence(&project, &revision, EvidenceOutcome::Passed, &execution);
        let digest = store
            .append_verifier_execution_evidence(&artifacts, &execution, &evidence)
            .unwrap();
        let loaded = store
            .load_verified_verifier_execution(&artifacts, &evidence.id)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.execution, execution);
        assert_eq!(loaded.evidence_id, evidence.id);
        assert_eq!(loaded.payload_digest, digest);
        let links = store.load_artifact_links(&evidence.id).unwrap();
        assert_eq!(links.len(), 2);
        assert!(links.iter().any(|link| link.role == "verifier_stdout"));
        assert!(links.iter().any(|link| link.role == "verifier_stderr"));
        drop(store);
        drop(artifacts);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verifier_execution_load_rejects_digest_consistent_evidence_scope_tampering() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-verifier-scope-tamper-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision, materialization) =
            register_materialized_test_revision(&mut store, &artifacts);
        let execution = verifier_execution(
            &artifacts,
            &project,
            &revision,
            &materialization,
            VerifierOutcome::Passed,
        );
        let evidence = verifier_evidence(&project, &revision, EvidenceOutcome::Passed, &execution);
        store
            .append_verifier_execution_evidence(&artifacts, &execution, &evidence)
            .unwrap();

        let mut tampered = evidence.clone();
        tampered.activity_id = format!("act_{}", uuid::Uuid::now_v7());
        let payload = String::from_utf8(canonical_json(&tampered).unwrap()).unwrap();
        let digest = canonical_digest(&tampered).unwrap();
        store
            .connection
            .execute_batch("DROP TRIGGER evidence_no_update;")
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE evidence SET payload_json = ?1, payload_digest = ?2 WHERE id = ?3",
                params![payload, digest.as_str(), evidence.id],
            )
            .unwrap();

        assert!(matches!(
            store.load_verifier_execution(&evidence.id),
            Err(StoreError::VerifierEvidenceMismatch(_))
        ));
        drop(store);
        drop(artifacts);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verifier_execution_rejects_materialization_and_outcome_mismatch() {
        let root =
            std::env::temp_dir().join(format!("aseqs-verifier-mismatch-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision, materialization) =
            register_materialized_test_revision(&mut store, &artifacts);
        let mut execution = verifier_execution(
            &artifacts,
            &project,
            &revision,
            &materialization,
            VerifierOutcome::Passed,
        );
        let evidence = verifier_evidence(&project, &revision, EvidenceOutcome::Passed, &execution);
        execution.materialization_digest =
            canonical_digest(&serde_json::json!({"wrong": "materialization"})).unwrap();
        assert!(
            store
                .append_verifier_execution_evidence(&artifacts, &execution, &evidence)
                .is_err()
        );
        execution.materialization_digest = materialization;
        let mut mismatched_evidence = evidence;
        mismatched_evidence.outcome = EvidenceOutcome::Failed;
        assert!(
            store
                .append_verifier_execution_evidence(&artifacts, &execution, &mismatched_evidence)
                .is_err()
        );
        let count: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM evidence", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        drop(store);
        drop(artifacts);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verifier_execution_unique_constraint_rolls_back_evidence_insert() {
        let root =
            std::env::temp_dir().join(format!("aseqs-verifier-rollback-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision, materialization) =
            register_materialized_test_revision(&mut store, &artifacts);
        let execution = verifier_execution(
            &artifacts,
            &project,
            &revision,
            &materialization,
            VerifierOutcome::Passed,
        );
        let first = verifier_evidence(&project, &revision, EvidenceOutcome::Passed, &execution);
        store
            .append_verifier_execution_evidence(&artifacts, &execution, &first)
            .unwrap();
        let second = verifier_evidence(&project, &revision, EvidenceOutcome::Passed, &execution);
        assert!(
            store
                .append_verifier_execution_evidence(&artifacts, &execution, &second)
                .is_err()
        );
        let evidence_count: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM evidence", [], |row| row.get(0))
            .unwrap();
        let execution_count: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM verifier_executions", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(evidence_count, 1);
        assert_eq!(execution_count, 1);
        drop(store);
        drop(artifacts);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn migrations_are_applied_and_checksummed() {
        let store = SqliteStore::open_in_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), 24);
    }

    #[test]
    fn revision_materialization_binding_is_immutable_and_idempotent() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-revision-materialization-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let project = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
        let revision = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
        store.create_project(&project).unwrap();

        let source = SourceSnapshot {
            git_root: "/repo".to_owned(),
            head_commit: "a".repeat(40),
            dirty: false,
            entry_count: 0,
            unresolved_lfs_pointer_count: 0,
            workspace_digest: canonical_digest(&serde_json::json!({"workspace": 1})).unwrap(),
        };
        store
            .register_captured_revision(&project, &revision, &source)
            .unwrap();

        let manifest = SourceMaterializationManifest {
            schema_version: SOURCE_MATERIALIZATION_SCHEMA_VERSION,
            head_commit: source.head_commit.clone(),
            workspace_digest: source.workspace_digest.clone(),
            entries: Vec::new(),
        };
        let manifest_bytes = manifest.canonical_bytes().unwrap();
        let manifest_digest = artifacts.put(&manifest_bytes).unwrap();

        store
            .bind_revision_materialization(&artifacts, &project, &revision, &manifest_digest)
            .unwrap();
        store
            .bind_revision_materialization(&artifacts, &project, &revision, &manifest_digest)
            .unwrap();
        assert_eq!(
            store
                .load_revision_materialization_digest(&project, &revision)
                .unwrap(),
            Some(manifest_digest.clone())
        );

        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&item).unwrap();
        let assessment_id = format!("ast_{}", uuid::Uuid::now_v7());
        let saved = store
            .assess_and_store_materialized(
                &assessment_id,
                &policy,
                &project,
                &revision,
                &manifest_digest,
                &[item],
            )
            .unwrap();
        assert_eq!(saved.materialization_digest, Some(manifest_digest.clone()));
        assert_eq!(store.load_assessment(&assessment_id).unwrap(), saved);

        let different = artifacts.put(b"not a canonical manifest").unwrap();
        assert!(
            store
                .connection
                .execute(
                    "UPDATE assessment_revision_materializations
                     SET manifest_digest = ?1 WHERE assessment_id = ?2",
                    params![different.as_str(), assessment_id],
                )
                .is_err()
        );
        assert!(
            store
                .connection
                .execute(
                    "DELETE FROM assessment_revision_materializations WHERE assessment_id = ?1",
                    params![assessment_id],
                )
                .is_err()
        );
        assert_eq!(store.load_assessment(&assessment_id).unwrap(), saved);
        assert!(
            store
                .bind_revision_materialization(&artifacts, &project, &revision, &different)
                .is_err()
        );
        let mismatched_assessment_id = format!("ast_{}", uuid::Uuid::now_v7());
        assert!(
            store
                .assess_and_store_materialized(
                    &mismatched_assessment_id,
                    &policy,
                    &project,
                    &revision,
                    &different,
                    &[],
                )
                .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn evidence_is_append_only_and_supersession_is_transactional() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let previous = evidence(&project, &revision, &policy, EvidenceOutcome::Failed);
        store.append_evidence(&previous).unwrap();
        let mut corrected = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        corrected.supersedes = Some(previous.id.clone());
        corrected.supersession_reason = Some("Corrected source report".into());
        store.append_evidence(&corrected).unwrap();

        assert_eq!(store.load_evidence(&project).unwrap().len(), 2);
        let mut branch = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        branch.supersedes = Some(previous.id.clone());
        branch.supersession_reason = Some("Second correction".into());
        assert!(matches!(
            store.append_evidence(&branch),
            Err(StoreError::Evidence(
                EvidenceSetError::MultipleSupersedingRecords(_)
            ))
        ));
        assert_eq!(store.load_evidence(&project).unwrap().len(), 2);
    }

    #[test]
    fn assessment_persists_and_round_trips_with_digests() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let evidence = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&evidence).unwrap();
        let id = format!("ast_{}", uuid::Uuid::now_v7());
        let saved = store
            .assess_and_store(&id, &policy, &project, &revision, &[evidence])
            .unwrap();
        assert_eq!(saved.assessment.gates[0].state, GateState::Pass);
        assert_eq!(store.load_assessment(&id).unwrap(), saved);
    }

    #[test]
    fn assessment_history_returns_latest_ids_in_insertion_order() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&item).unwrap();

        let mut ids = Vec::new();
        for _ in 0..3 {
            let id = format!("ast_{}", uuid::Uuid::now_v7());
            store
                .assess_and_store(
                    &id,
                    &policy,
                    &project,
                    &revision,
                    std::slice::from_ref(&item),
                )
                .unwrap();
            ids.push(id);
        }

        assert_eq!(store.list_assessment_ids(&project, 2).unwrap(), ids[1..]);
        assert_eq!(store.list_assessment_ids(&project, 10).unwrap(), ids);
        assert!(matches!(
            store.list_assessment_ids(&project, 0),
            Err(StoreError::InvalidInput(_))
        ));
    }

    #[test]
    fn verified_assessment_checks_linked_artifact_bytes_and_sizes() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-verified-assessment-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision, materialization) =
            register_materialized_test_revision(&mut store, &artifacts);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&item).unwrap();
        let artifact = artifacts.put(b"assessment evidence artifact").unwrap();
        store
            .attach_artifact(&artifacts, &item.id, &artifact, "verification-report")
            .unwrap();
        let assessment_id = format!("ast_{}", uuid::Uuid::now_v7());
        store
            .assess_and_store_materialized(
                &assessment_id,
                &policy,
                &project,
                &revision,
                &materialization,
                std::slice::from_ref(&item),
            )
            .unwrap();

        assert!(
            store
                .load_verified_assessment(&artifacts, &assessment_id)
                .is_ok()
        );

        std::fs::write(
            artifacts.object_path(&artifact).unwrap(),
            b"tampered artifact",
        )
        .unwrap();
        assert!(matches!(
            store.load_verified_assessment(&artifacts, &assessment_id),
            Err(StoreError::Artifact(_))
        ));
        std::fs::write(
            artifacts.object_path(&artifact).unwrap(),
            b"assessment evidence artifact",
        )
        .unwrap();
        std::fs::write(
            artifacts.object_path(&materialization).unwrap(),
            b"tampered materialization manifest",
        )
        .unwrap();
        assert!(matches!(
            store.load_verified_assessment(&artifacts, &assessment_id),
            Err(StoreError::Materialization(_))
        ));

        drop(store);
        drop(artifacts);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn assessment_load_rejects_unknown_evaluator_contract() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&item).unwrap();
        let id = format!("ast_{}", uuid::Uuid::now_v7());
        store
            .assess_and_store(
                &id,
                &policy,
                &project,
                &revision,
                std::slice::from_ref(&item),
            )
            .unwrap();

        store
            .connection
            .execute_batch("DROP TRIGGER assessments_no_update;")
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE assessments SET evaluator_contract = 'aseqs-evaluator/v999' WHERE id = ?1",
                params![id],
            )
            .unwrap();

        assert!(matches!(
            store.load_assessment(&id),
            Err(StoreError::UnsupportedEvaluatorContract(version))
                if version == "aseqs-evaluator/v999"
        ));
    }

    #[test]
    fn assessment_load_rejects_digest_consistent_but_semantically_tampered_result() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&item).unwrap();
        let id = format!("ast_{}", uuid::Uuid::now_v7());
        store
            .assess_and_store(
                &id,
                &policy,
                &project,
                &revision,
                std::slice::from_ref(&item),
            )
            .unwrap();

        let mut tampered = store.load_assessment(&id).unwrap().assessment;
        tampered.gates[0].state = GateState::Fail;
        let payload = String::from_utf8(canonical_json(&tampered).unwrap()).unwrap();
        let digest = assessment_digest(&tampered).unwrap();
        store
            .connection
            .execute_batch("DROP TRIGGER assessments_no_update;")
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE assessments SET payload_json = ?1, output_digest = ?2 WHERE id = ?3",
                params![payload, digest.as_str(), id],
            )
            .unwrap();

        assert!(matches!(
            store.load_assessment(&id),
            Err(StoreError::AssessmentEvaluationMismatch(_))
        ));
    }

    #[test]
    fn immutable_records_reject_updates_and_deletes() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&item).unwrap();

        assert!(
            store
                .connection
                .execute(
                    "UPDATE evidence SET payload_json = '{}' WHERE id = ?1",
                    params![item.id],
                )
                .is_err()
        );
        assert!(
            store
                .connection
                .execute("DELETE FROM evidence WHERE id = ?1", params![item.id],)
                .is_err()
        );
        assert_eq!(store.load_evidence(&project).unwrap(), vec![item]);
    }

    #[test]
    fn applied_migration_checksum_is_verified_on_reopen() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        store
            .connection
            .execute(
                "UPDATE schema_migrations SET checksum = 'sha256:tampered' WHERE version = 1",
                [],
            )
            .unwrap();
        assert!(matches!(
            store.apply_migrations(),
            Err(StoreError::MigrationChecksumMismatch(1))
        ));
    }

    #[test]
    fn file_database_survives_reopen_and_revalidates_assessment_inputs() {
        let path = std::env::temp_dir().join(format!("aseqs-{}.sqlite", uuid::Uuid::now_v7()));
        let (project_id, expected_evidence, assessment_id, expected_assessment) = {
            let mut store = SqliteStore::open(&path).unwrap();
            let (project, revision) = setup(&mut store);
            let policy = policy();
            let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
            store.append_evidence(&item).unwrap();
            let assessment_id = format!("ast_{}", uuid::Uuid::now_v7());
            let saved = store
                .assess_and_store(
                    &assessment_id,
                    &policy,
                    &project,
                    &revision,
                    std::slice::from_ref(&item),
                )
                .unwrap();
            (project, item, assessment_id, saved)
        };

        {
            let store = SqliteStore::open(&path).unwrap();
            assert_eq!(store.schema_version().unwrap(), 24);
            assert_eq!(
                store.load_evidence(&project_id).unwrap(),
                vec![expected_evidence.clone()]
            );
            assert_eq!(
                store.load_assessment(&assessment_id).unwrap(),
                expected_assessment
            );
            let snapshot = store
                .load_assessment_comparison_snapshot(&assessment_id)
                .unwrap();
            assert_eq!(snapshot.stored, expected_assessment);
            assert_eq!(snapshot.evidence, vec![expected_evidence]);
            assert_eq!(snapshot.policy.id, snapshot.stored.assessment.policy_id);
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn artifact_reference_requires_persisted_evidence_and_verified_object() {
        let root = std::env::temp_dir().join(format!("aseqs-cas-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        let digest = artifacts.put(b"test execution log").unwrap();

        assert!(matches!(
            store.attach_artifact(&artifacts, &item.id, &digest, "test-log"),
            Err(StoreError::EvidenceNotPersisted(_))
        ));
        store.append_evidence(&item).unwrap();
        let link = store
            .attach_artifact(&artifacts, &item.id, &digest, "test-log")
            .unwrap();
        assert_eq!(link.evidence_id, item.id);
        assert_eq!(link.digest, digest);
        assert_eq!(link.size_bytes, b"test execution log".len() as u64);
        assert_eq!(
            store.load_artifact_links(&item.id).unwrap(),
            vec![link.clone()]
        );
        assert!(
            store
                .attach_artifact(&artifacts, &item.id, &digest, "test-log")
                .is_err()
        );

        assert!(
            store
                .connection
                .execute(
                    "UPDATE artifact_objects SET size_bytes = 0 WHERE digest = ?1",
                    params![digest.as_str()]
                )
                .is_err()
        );
        assert!(
            store
                .connection
                .execute(
                    "DELETE FROM evidence_artifacts WHERE evidence_id = ?1",
                    params![item.id]
                )
                .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn artifact_audit_reports_reference_orphan_corruption_missing_and_staging() {
        let root = std::env::temp_dir().join(format!("aseqs-audit-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&item).unwrap();

        let referenced = artifacts.put(b"referenced bytes").unwrap();
        store
            .attach_artifact(&artifacts, &item.id, &referenced, "report")
            .unwrap();
        let missing = artifacts.put(b"missing bytes").unwrap();
        store
            .attach_artifact(&artifacts, &item.id, &missing, "trace")
            .unwrap();
        let corrupt = artifacts.put(b"corrupt bytes").unwrap();
        store
            .attach_artifact(&artifacts, &item.id, &corrupt, "log")
            .unwrap();
        let orphan = artifacts.put(b"unreferenced bytes").unwrap();

        std::fs::remove_file(artifacts.object_path(&missing).unwrap()).unwrap();
        std::fs::write(artifacts.object_path(&corrupt).unwrap(), b"tampered").unwrap();
        std::fs::write(root.join(".staging/interrupted.tmp"), b"partial").unwrap();
        std::fs::create_dir_all(root.join("sha256/not-a-shard")).unwrap();
        std::fs::write(root.join("sha256/not-a-shard/object"), b"unknown").unwrap();

        let report = store.audit_artifacts(&artifacts).unwrap();
        let status_for = |digest: &ContentDigest| {
            report
                .findings
                .iter()
                .find(|finding| finding.identifier == digest.as_str())
                .map(|finding| finding.status)
                .unwrap()
        };
        assert_eq!(status_for(&referenced), ArtifactAuditStatus::Referenced);
        assert_eq!(status_for(&missing), ArtifactAuditStatus::Missing);
        assert_eq!(status_for(&corrupt), ArtifactAuditStatus::Corrupt);
        assert_eq!(status_for(&orphan), ArtifactAuditStatus::Unreferenced);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.status == ArtifactAuditStatus::InvalidPath)
        );
        assert_eq!(report.staging_entries, vec!["interrupted.tmp"]);
        assert!(
            artifacts.object_path(&orphan).unwrap().exists(),
            "audit must not delete objects"
        );
        assert!(
            root.join(".staging/interrupted.tmp").exists(),
            "audit must not delete staging entries"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn gc_approval_is_snapshot_bound_append_only_and_revocable() {
        let root = std::env::temp_dir().join(format!("aseqs-gc-approval-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"approval ledger candidate").unwrap();
        let plan = store.plan_artifact_gc(&artifacts, 2_000_000_000).unwrap();
        let approval = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &digest,
                "operator@example.invalid",
                "Approved after reviewing the orphan inventory",
                1_800_000_000,
                Some(1_800_003_600),
            )
            .unwrap();

        assert_eq!(approval.action, ArtifactGcApprovalAction::Approved);
        assert_eq!(approval.digest, digest);
        assert_eq!(
            store
                .load_artifact_gc_approval_events(&approval.approval_id)
                .unwrap(),
            vec![approval.clone()]
        );
        assert!(
            store
                .connection
                .execute(
                    "UPDATE artifact_gc_approval_events SET rationale = 'rewritten' WHERE event_id = ?1",
                    params![approval.event_id],
                )
                .is_err()
        );
        assert!(
            store
                .connection
                .execute(
                    "DELETE FROM artifact_gc_approval_events WHERE event_id = ?1",
                    params![approval.event_id],
                )
                .is_err()
        );

        let revoked = store
            .revoke_artifact_gc_approval(
                &approval.approval_id,
                "operator@example.invalid",
                "Maintenance window cancelled after the approval expired",
                1_800_003_700,
            )
            .unwrap();
        assert_eq!(revoked.action, ArtifactGcApprovalAction::Revoked);
        assert_eq!(
            store
                .load_artifact_gc_approval_events(&approval.approval_id)
                .unwrap(),
            vec![approval.clone(), revoked]
        );
        assert!(
            store
                .revoke_artifact_gc_approval(
                    &approval.approval_id,
                    "operator@example.invalid",
                    "Duplicate revocation",
                    1_800_000_200,
                )
                .is_err()
        );
        assert!(artifacts.object_path(&digest).unwrap().exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn gc_approval_validation_rejects_expiry_and_revocation() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-gc-approval-validation-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"approval validation").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        let plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
        let approval = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &digest,
                "operator",
                "approved maintenance",
                1_800_000_000,
                Some(1_800_000_100),
            )
            .unwrap();

        assert_eq!(
            store
                .validate_artifact_gc_approval(&artifacts, &approval.approval_id, 1_800_000_050)
                .unwrap(),
            approval
        );
        assert!(
            store
                .validate_artifact_gc_approval(&artifacts, &approval.approval_id, 1_800_000_100)
                .is_err()
        );
        store
            .revoke_artifact_gc_approval(
                &approval.approval_id,
                "operator",
                "maintenance cancelled",
                1_800_000_060,
            )
            .unwrap();
        assert!(
            store
                .validate_artifact_gc_approval(&artifacts, &approval.approval_id, 1_800_000_070)
                .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ledger_backed_gc_execution_atomically_deletes_approved_object() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-gc-ledger-execution-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"ledger-backed collection").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        let plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
        let approval = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &digest,
                "operator",
                "approved exact maintenance snapshot",
                1_800_000_000,
                Some(1_800_000_100),
            )
            .unwrap();

        let completed = store
            .execute_artifact_gc_approval(
                &artifacts,
                &approval.approval_id,
                1_800_000_050,
                1_800_000_051,
                "execute approved collection",
            )
            .unwrap();

        assert_eq!(completed.state, ArtifactRetirementState::DeletionCompleted);
        assert!(!artifacts.object_path(&digest).unwrap().exists());
        let history = store.load_artifact_retirement_events(&digest).unwrap();
        assert_eq!(
            history.iter().map(|event| event.state).collect::<Vec<_>>(),
            vec![
                ArtifactRetirementState::CandidateRecorded,
                ArtifactRetirementState::DeletionAuthorized,
                ArtifactRetirementState::DeletionCompleted,
            ]
        );
        assert_eq!(
            store
                .load_artifact_gc_approval_events(&approval.approval_id)
                .unwrap(),
            vec![approval]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn journal_collector_records_failure_for_non_regular_cas_entry() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-journal-non-regular-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts
            .put(b"journal collector non-regular entry")
            .unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        store
            .record_artifact_retirement_candidate(
                &artifacts,
                &digest,
                cutoff,
                1_800_000_000,
                "test candidate",
            )
            .unwrap();
        store
            .authorize_artifact_retirement(
                &artifacts,
                &digest,
                cutoff,
                1_800_000_001,
                "test authorization",
            )
            .unwrap();
        let object = artifacts.object_path(&digest).unwrap();
        std::fs::remove_file(&object).unwrap();
        std::fs::create_dir(&object).unwrap();

        let result = store.collect_authorized_artifact(
            &artifacts,
            &digest,
            1_800_000_002,
            "test collection",
        );
        assert!(matches!(result, Err(StoreError::Artifact(_))));
        assert!(object.is_dir());
        let history = store.load_artifact_retirement_events(&digest).unwrap();
        assert_eq!(
            history.last().unwrap().state,
            ArtifactRetirementState::DeletionFailed
        );
        assert!(history.last().unwrap().reason.contains("test collection"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ledger_backed_gc_records_failure_when_unlink_is_rejected() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-gc-ledger-unlink-failure-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"ledger-backed unlink failure").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        let plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
        let approval = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &digest,
                "operator",
                "approve unlink failure test",
                1_800_000_000,
                None,
            )
            .unwrap();

        let result = store.execute_artifact_gc_approval_with_removal(
            &artifacts,
            &approval.approval_id,
            1_800_000_001,
            1_800_000_002,
            "injected unlink rejection",
            |store, _lifecycle, digest| {
                // Simulate an unexpected namespace replacement after durable
                // authorization: unlink rejects the non-regular entry.
                let object = store.object_path(digest).unwrap();
                std::fs::remove_file(&object).unwrap();
                std::fs::create_dir(&object).unwrap();
                Err(ArtifactStoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected unlink rejection",
                )))
            },
        );

        assert!(matches!(
            result,
            Err(StoreError::Artifact(ArtifactStoreError::Io(ref error)))
                if error.kind() == std::io::ErrorKind::PermissionDenied
        ));
        assert!(artifacts.object_path(&digest).unwrap().is_dir());
        let history = store.load_artifact_retirement_events(&digest).unwrap();
        assert_eq!(
            history.iter().map(|event| event.state).collect::<Vec<_>>(),
            vec![
                ArtifactRetirementState::CandidateRecorded,
                ArtifactRetirementState::DeletionAuthorized,
                ArtifactRetirementState::DeletionFailed,
            ]
        );
        assert!(history[2].reason.contains("injected unlink rejection"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ledger_gc_crash_worker() {
        let Ok(root) = std::env::var("ASEQS_LEDGER_GC_CRASH_ROOT") else {
            return;
        };
        let database_path = std::env::var("ASEQS_LEDGER_GC_CRASH_DATABASE").unwrap();
        let approval_id = std::env::var("ASEQS_LEDGER_GC_CRASH_APPROVAL").unwrap();
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open(&database_path).unwrap();
        assert!(
            store
                .execute_artifact_gc_approval(
                    &artifacts,
                    &approval_id,
                    1_800_000_001,
                    1_800_000_002,
                    "child-process crash injection",
                )
                .is_err()
        );
        // The completion trigger forces an error after unlink. Abort the child
        // to exercise recovery from a real process termination boundary.
        std::process::abort();
    }

    #[test]
    fn ledger_backed_gc_recovers_after_child_process_abort() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-ledger-gc-process-crash-{}",
            uuid::Uuid::now_v7()
        ));
        let database_path = root.join("metadata.sqlite");
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open(&database_path).unwrap();
        let digest = artifacts.put(b"ledger-backed process crash").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        let plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
        let approval = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &digest,
                "operator",
                "approve process crash recovery test",
                1_800_000_000,
                None,
            )
            .unwrap();
        store
            .connection
            .execute_batch(
                "CREATE TRIGGER reject_gc_completion
                 BEFORE INSERT ON artifact_retirement_events
                 WHEN NEW.state = 'deletion_completed'
                 BEGIN SELECT RAISE(ABORT, 'injected completion failure'); END;",
            )
            .unwrap();
        drop(store);

        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("storage::tests::ledger_gc_crash_worker")
            .arg("--nocapture")
            .env("ASEQS_LEDGER_GC_CRASH_ROOT", &root)
            .env("ASEQS_LEDGER_GC_CRASH_DATABASE", &database_path)
            .env("ASEQS_LEDGER_GC_CRASH_APPROVAL", &approval.approval_id)
            .status()
            .unwrap();
        assert!(!status.success(), "child process should abort after unlink");
        assert!(!artifacts.object_path(&digest).unwrap().exists());

        let mut store = SqliteStore::open(&database_path).unwrap();
        assert_eq!(
            store
                .load_artifact_retirement_events(&digest)
                .unwrap()
                .last()
                .unwrap()
                .state,
            ArtifactRetirementState::DeletionAuthorized
        );
        store
            .connection
            .execute_batch("DROP TRIGGER reject_gc_completion;")
            .unwrap();
        let recovery = store
            .recover_authorized_artifact_retirements(
                &artifacts,
                1_800_000_003,
                "recover ledger-backed child process crash",
            )
            .unwrap();
        assert_eq!(recovery.attempted, 1);
        assert_eq!(recovery.failures.len(), 0);
        assert_eq!(recovery.completed.len(), 1);
        assert_eq!(
            recovery.completed[0].state,
            ArtifactRetirementState::DeletionCompleted
        );
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ledger_backed_gc_does_not_unlink_when_authorization_commit_fails() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-gc-ledger-authorization-failure-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"authorization transaction failure").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        let plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
        let approval = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &digest,
                "operator",
                "exercise authorization transaction failure",
                1_800_000_000,
                None,
            )
            .unwrap();

        store
            .connection
            .execute_batch(
                "CREATE TRIGGER reject_gc_authorization
                 BEFORE INSERT ON artifact_retirement_events
                 WHEN NEW.state = 'deletion_authorized'
                 BEGIN SELECT RAISE(ABORT, 'injected authorization failure'); END;",
            )
            .unwrap();

        assert!(
            store
                .execute_artifact_gc_approval(
                    &artifacts,
                    &approval.approval_id,
                    1_800_000_001,
                    1_800_000_002,
                    "execution must stop before unlink",
                )
                .is_err()
        );
        assert!(artifacts.object_path(&digest).unwrap().is_file());
        assert!(
            store
                .load_artifact_retirement_events(&digest)
                .unwrap()
                .is_empty(),
            "the failed authorization transaction must leave no retirement intent"
        );
        assert_eq!(
            store
                .load_artifact_gc_approval_events(&approval.approval_id)
                .unwrap()
                .len(),
            1,
            "the original approval remains intact"
        );

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ledger_backed_gc_recovers_when_completion_transaction_fails() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-gc-ledger-completion-failure-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"completion transaction failure").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        let plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
        let approval = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &digest,
                "operator",
                "exercise completion transaction failure",
                1_800_000_000,
                None,
            )
            .unwrap();

        store
            .connection
            .execute_batch(
                "CREATE TRIGGER reject_gc_completion
                 BEFORE INSERT ON artifact_retirement_events
                 WHEN NEW.state = 'deletion_completed'
                 BEGIN SELECT RAISE(ABORT, 'injected completion failure'); END;",
            )
            .unwrap();

        assert!(
            store
                .execute_artifact_gc_approval(
                    &artifacts,
                    &approval.approval_id,
                    1_800_000_001,
                    1_800_000_002,
                    "execute with injected completion failure",
                )
                .is_err()
        );
        assert!(!artifacts.object_path(&digest).unwrap().exists());
        assert_eq!(
            store
                .load_artifact_retirement_events(&digest)
                .unwrap()
                .iter()
                .map(|event| event.state)
                .collect::<Vec<_>>(),
            vec![
                ArtifactRetirementState::CandidateRecorded,
                ArtifactRetirementState::DeletionAuthorized,
            ]
        );

        store
            .connection
            .execute_batch("DROP TRIGGER reject_gc_completion;")
            .unwrap();
        let recovery = store
            .recover_authorized_artifact_retirements(
                &artifacts,
                1_800_000_003,
                "recover after completion transaction failure",
            )
            .unwrap();
        assert_eq!(recovery.attempted, 1);
        assert_eq!(recovery.failures.len(), 0);
        assert_eq!(recovery.completed.len(), 1);
        assert_eq!(
            recovery.completed[0].state,
            ArtifactRetirementState::DeletionCompleted
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ledger_backed_gc_execution_rejects_revoked_and_expired_approvals() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-gc-ledger-rejections-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();

        let revoked_digest = artifacts.put(b"revoked approval object").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &revoked_digest)
            .unwrap();
        drop(lifecycle);
        let plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
        let revoked = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &revoked_digest,
                "operator",
                "test revocation",
                1_800_000_000,
                None,
            )
            .unwrap();
        store
            .revoke_artifact_gc_approval(
                &revoked.approval_id,
                "operator",
                "revoke before execution",
                1_800_000_001,
            )
            .unwrap();
        assert!(
            store
                .execute_artifact_gc_approval(
                    &artifacts,
                    &revoked.approval_id,
                    1_800_000_002,
                    1_800_000_003,
                    "must reject",
                )
                .is_err()
        );
        assert!(artifacts.object_path(&revoked_digest).unwrap().exists());

        let expired_digest = artifacts.put(b"expired approval object").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &expired_digest)
            .unwrap();
        drop(lifecycle);
        let plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
        let expired = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &expired_digest,
                "operator",
                "test expiry",
                1_800_000_010,
                Some(1_800_000_020),
            )
            .unwrap();
        assert!(
            store
                .execute_artifact_gc_approval(
                    &artifacts,
                    &expired.approval_id,
                    1_800_000_020,
                    1_800_000_021,
                    "must reject",
                )
                .is_err()
        );
        assert!(artifacts.object_path(&expired_digest).unwrap().exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn gc_approval_validation_rejects_changed_plan() {
        let root =
            std::env::temp_dir().join(format!("aseqs-gc-approval-stale-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"approval snapshot").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        let plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
        let approval = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &digest,
                "operator",
                "approved snapshot",
                1_800_000_000,
                None,
            )
            .unwrap();
        artifacts.put(b"changes the plan inventory").unwrap();

        assert!(
            store
                .validate_artifact_gc_approval(&artifacts, &approval.approval_id, 1_800_000_001)
                .is_err()
        );
        assert!(artifacts.object_path(&digest).unwrap().is_file());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn gc_approval_rejects_stale_plan_and_invalid_expiry() {
        let root =
            std::env::temp_dir().join(format!("aseqs-gc-stale-approval-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"first candidate").unwrap();
        let stale_plan = store.plan_artifact_gc(&artifacts, 2_000_000_000).unwrap();
        let _new_object = artifacts.put(b"changes inventory after plan").unwrap();

        assert!(
            store
                .approve_artifact_gc_candidate(
                    &artifacts,
                    &stale_plan,
                    &digest,
                    "operator",
                    "Stale plan should be rejected",
                    100,
                    None,
                )
                .is_err()
        );
        let fresh_plan = store.plan_artifact_gc(&artifacts, 2_000_000_000).unwrap();
        assert!(
            store
                .approve_artifact_gc_candidate(
                    &artifacts,
                    &fresh_plan,
                    &digest,
                    "operator",
                    "Expiry before record time should be rejected",
                    100,
                    Some(99),
                )
                .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn artifact_gc_plan_is_explicit_cutoff_dry_run_and_never_deletes() {
        let root = std::env::temp_dir().join(format!("aseqs-gc-plan-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&item).unwrap();

        let referenced = artifacts.put(b"referenced gc bytes").unwrap();
        store
            .attach_artifact(&artifacts, &item.id, &referenced, "report")
            .unwrap();
        let orphan = artifacts.put(b"orphan gc bytes").unwrap();
        std::fs::write(root.join(".staging/interrupted.tmp"), b"partial").unwrap();

        let recent_plan = store.plan_artifact_gc(&artifacts, 0).unwrap();
        assert_eq!(recent_plan.cutoff_unix_seconds, 0);
        assert!(recent_plan.candidates.is_empty());
        assert!(recent_plan.blocked.iter().any(|entry| {
            entry.identifier == orphan.as_str() && entry.blocker == ArtifactGcBlocker::TooRecent
        }));

        let eligible_plan = store.plan_artifact_gc(&artifacts, 2_000_000_000).unwrap();
        assert_eq!(eligible_plan.candidates.len(), 1);
        assert_eq!(eligible_plan.candidates[0].digest, orphan);
        assert!(!eligible_plan.candidates[0].database_metadata_present);
        assert!(eligible_plan.blocked.iter().any(|entry| {
            entry.identifier == referenced.as_str()
                && entry.blocker == ArtifactGcBlocker::Referenced
        }));
        assert_eq!(
            eligible_plan.staging_entries,
            vec!["interrupted.tmp".to_owned()]
        );

        assert!(artifacts.object_path(&orphan).unwrap().exists());
        assert!(artifacts.object_path(&referenced).unwrap().exists());
        assert!(root.join(".staging/interrupted.tmp").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retirement_candidate_is_revalidated_and_journaled_without_deletion() {
        let root = std::env::temp_dir().join(format!("aseqs-retirement-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"retirement candidate").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let modified = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);

        let event = store
            .record_artifact_retirement_candidate(
                &artifacts,
                &digest,
                modified,
                1_800_000_000,
                "Unreferenced object beyond retention period",
            )
            .unwrap();
        assert_eq!(event.state, ArtifactRetirementState::CandidateRecorded);
        assert_eq!(event.digest, digest);
        assert_eq!(
            store.load_artifact_retirement_events(&digest).unwrap(),
            vec![event.clone()]
        );
        assert!(artifacts.object_path(&digest).unwrap().exists());

        assert!(
            store
                .connection
                .execute(
                    "UPDATE artifact_retirement_events SET reason = 'rewritten' WHERE event_id = ?1",
                    params![event.event_id],
                )
                .is_err()
        );
        assert!(
            store
                .connection
                .execute(
                    "DELETE FROM artifact_retirement_events WHERE event_id = ?1",
                    params![event.event_id],
                )
                .is_err()
        );
        assert!(
            store
                .record_artifact_retirement_candidate(
                    &artifacts,
                    &digest,
                    modified,
                    1_800_000_001,
                    "Duplicate candidate must be rejected",
                )
                .is_err()
        );
        assert!(artifacts.object_path(&digest).unwrap().exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn authorized_collection_removes_object_and_keeps_metadata_history() {
        let root =
            std::env::temp_dir().join(format!("aseqs-retirement-collect-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts
            .put(b"delete only after durable authorization")
            .unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let modified = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        store
            .record_artifact_retirement_candidate(
                &artifacts,
                &digest,
                modified,
                1_800_000_000,
                "Candidate is old and unreferenced",
            )
            .unwrap();
        store
            .authorize_artifact_retirement(
                &artifacts,
                &digest,
                modified,
                1_800_000_001,
                "Fresh eligibility check",
            )
            .unwrap();

        let completed = store
            .collect_authorized_artifact(&artifacts, &digest, 1_800_000_002, "Physical collection")
            .unwrap();
        assert_eq!(completed.state, ArtifactRetirementState::DeletionCompleted);
        assert!(!artifacts.object_path(&digest).unwrap().exists());
        assert_eq!(
            store
                .load_artifact_retirement_events(&digest)
                .unwrap()
                .len(),
            3
        );
        let metadata_count: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM artifact_objects WHERE digest = ?1",
                params![digest.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(metadata_count, 1);

        let repeated = store
            .collect_authorized_artifact(
                &artifacts,
                &digest,
                1_800_000_003,
                "Idempotent repeated collection",
            )
            .unwrap();
        assert_eq!(repeated, completed);
        assert_eq!(
            store
                .load_artifact_retirement_events(&digest)
                .unwrap()
                .len(),
            3
        );
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn approved_gc_orchestrator_runs_candidate_authorization_and_collection() {
        let root =
            std::env::temp_dir().join(format!("aseqs-gc-orchestrator-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"approved GC orchestration").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);

        let report = store
            .execute_approved_artifact_gc(
                &artifacts,
                std::slice::from_ref(&digest),
                cutoff,
                1_800_000_000,
                "Explicitly approved maintenance window",
            )
            .unwrap();
        assert_eq!(report.approved_count, 1);
        assert_eq!(report.fresh_candidate_count, 1);
        assert!(report.blocked.is_empty());
        assert_eq!(report.entries.len(), 1);
        assert_eq!(
            report.entries[0].status,
            ArtifactGcExecutionStatus::Completed
        );
        assert_eq!(report.entries[0].events.len(), 3);
        assert!(!artifacts.object_path(&digest).unwrap().exists());
        assert_eq!(
            store
                .load_artifact_retirement_events(&digest)
                .unwrap()
                .len(),
            3
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn approved_gc_orchestrator_recomputes_plan_and_rejects_stale_candidate() {
        let root =
            std::env::temp_dir().join(format!("aseqs-gc-stale-plan-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        let digest = artifacts.put(b"candidate becomes referenced").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let cutoff = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);

        let stale_plan = store.plan_artifact_gc(&artifacts, cutoff).unwrap();
        assert_eq!(stale_plan.candidates.len(), 1);
        assert_eq!(stale_plan.candidates[0].digest, digest);

        store.append_evidence(&item).unwrap();
        store
            .attach_artifact(&artifacts, &item.id, &digest, "verification-log")
            .unwrap();
        let report = store
            .execute_approved_artifact_gc(
                &artifacts,
                std::slice::from_ref(&digest),
                cutoff,
                1_800_000_000,
                "Approval was based on an earlier dry-run plan",
            )
            .unwrap();
        assert_eq!(report.fresh_candidate_count, 0);
        assert_eq!(
            report.entries[0].status,
            ArtifactGcExecutionStatus::NotEligible
        );
        assert!(artifacts.object_path(&digest).unwrap().is_file());
        assert!(
            store
                .load_artifact_retirement_events(&digest)
                .unwrap()
                .is_empty()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retirement_collection_crash_worker() {
        let Ok(root) = std::env::var("ASEQS_RETIREMENT_CRASH_ROOT") else {
            return;
        };
        let artifacts = ArtifactStore::open(&root).unwrap();
        let digest =
            ContentDigest::parse(std::env::var("ASEQS_RETIREMENT_CRASH_DIGEST").unwrap()).unwrap();
        let lifecycle = artifacts.lock_exclusive().unwrap();
        assert!(artifacts.remove_with_lock(&lifecycle, &digest).unwrap());
        // Simulate abrupt process death after unlink and before the completion
        // event can be committed by the parent operation.
        std::process::abort();
    }

    #[test]
    fn startup_recovery_handles_real_child_process_abort_after_unlink() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-retirement-process-crash-{}",
            uuid::Uuid::now_v7()
        ));
        let database_path = root.join("metadata.sqlite");
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open(&database_path).unwrap();
        let digest = artifacts.put(b"real process abort recovery").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let modified = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        store
            .record_artifact_retirement_candidate(
                &artifacts,
                &digest,
                modified,
                1_800_000_000,
                "Verified old orphan",
            )
            .unwrap();
        store
            .authorize_artifact_retirement(
                &artifacts,
                &digest,
                modified,
                1_800_000_001,
                "Startup recovery test authorization",
            )
            .unwrap();
        drop(store);

        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("storage::tests::retirement_collection_crash_worker")
            .arg("--nocapture")
            .env("ASEQS_RETIREMENT_CRASH_ROOT", &root)
            .env("ASEQS_RETIREMENT_CRASH_DIGEST", digest.as_str())
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "crash worker should abort the child process"
        );
        assert!(!artifacts.object_path(&digest).unwrap().exists());

        let mut store = SqliteStore::open(&database_path).unwrap();
        let report = store
            .recover_authorized_artifact_retirements(
                &artifacts,
                1_800_000_002,
                "Startup reconciliation after child process abort",
            )
            .unwrap();
        assert_eq!(report.attempted, 1);
        assert_eq!(report.completed.len(), 1);
        assert!(report.failures.is_empty());
        assert_eq!(
            report.completed[0].state,
            ArtifactRetirementState::DeletionCompleted
        );
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn collection_recovers_crash_after_unlink_before_completion_event() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-retirement-recovery-{}",
            uuid::Uuid::now_v7()
        ));
        let database_path = root.join("metadata.sqlite");
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open(&database_path).unwrap();
        let digest = artifacts.put(b"simulate crash after unlink").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let modified = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        store
            .record_artifact_retirement_candidate(
                &artifacts,
                &digest,
                modified,
                1_800_000_000,
                "Verified candidate",
            )
            .unwrap();
        store
            .authorize_artifact_retirement(
                &artifacts,
                &digest,
                modified,
                1_800_000_001,
                "Durable deletion intent",
            )
            .unwrap();

        // Simulate a process crash in the unlink/SQLite-commit window:
        // the filesystem operation happened, but no completion event exists.
        let lifecycle = artifacts.lock_exclusive().unwrap();
        assert!(artifacts.remove_with_lock(&lifecycle, &digest).unwrap());
        drop(lifecycle);
        assert_eq!(
            store
                .load_artifact_retirement_events(&digest)
                .unwrap()
                .last()
                .unwrap()
                .state,
            ArtifactRetirementState::DeletionAuthorized
        );

        // Reopen the durable SQLite database as a new process would.
        drop(store);
        let mut store = SqliteStore::open(&database_path).unwrap();
        let recovered = store
            .collect_authorized_artifact(
                &artifacts,
                &digest,
                1_800_000_002,
                "Recovery observed object already absent",
            )
            .unwrap();
        assert_eq!(recovered.state, ArtifactRetirementState::DeletionCompleted);
        assert_eq!(
            store
                .load_artifact_retirement_events(&digest)
                .unwrap()
                .len(),
            3
        );
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retirement_candidate_blocks_new_evidence_attachments() {
        let root =
            std::env::temp_dir().join(format!("aseqs-retirement-attach-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&item).unwrap();

        let digest = artifacts.put(b"candidate cannot be reattached").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let modified = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        store
            .record_artifact_retirement_candidate(
                &artifacts,
                &digest,
                modified,
                1_800_000_000,
                "Retirement requested",
            )
            .unwrap();

        assert!(
            store
                .attach_artifact(&artifacts, &item.id, &digest, "report")
                .is_err()
        );
        assert!(store.load_artifact_links(&item.id).unwrap().is_empty());
        assert!(artifacts.object_path(&digest).unwrap().exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retirement_authorization_rechecks_and_appends_intent_only() {
        let root = std::env::temp_dir().join(format!(
            "aseqs-retirement-authorize-{}",
            uuid::Uuid::now_v7()
        ));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"authorized but not yet deleted").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let modified = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        store
            .record_artifact_retirement_candidate(
                &artifacts,
                &digest,
                modified,
                1_800_000_000,
                "Candidate from conservative GC",
            )
            .unwrap();

        let authorized = store
            .authorize_artifact_retirement(
                &artifacts,
                &digest,
                modified,
                1_800_000_001,
                "Fresh exclusive-lock eligibility check",
            )
            .unwrap();
        assert_eq!(
            authorized.state,
            ArtifactRetirementState::DeletionAuthorized
        );
        let history = store.load_artifact_retirement_events(&digest).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].state, ArtifactRetirementState::CandidateRecorded);
        assert_eq!(history[1], authorized);
        assert!(artifacts.object_path(&digest).unwrap().exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retirement_candidate_rejects_recent_and_referenced_objects() {
        let root =
            std::env::temp_dir().join(format!("aseqs-retirement-guard-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        store.append_evidence(&item).unwrap();

        let recent = artifacts.put(b"recent object").unwrap();
        assert!(
            store
                .record_artifact_retirement_candidate(
                    &artifacts,
                    &recent,
                    0,
                    1_800_000_000,
                    "Too recent",
                )
                .is_err()
        );

        let referenced = artifacts.put(b"referenced object").unwrap();
        store
            .attach_artifact(&artifacts, &item.id, &referenced, "report")
            .unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let modified = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &referenced)
            .unwrap();
        drop(lifecycle);
        assert!(
            store
                .record_artifact_retirement_candidate(
                    &artifacts,
                    &referenced,
                    modified,
                    1_800_000_000,
                    "Must not retire evidence-linked data",
                )
                .is_err()
        );
        assert!(
            store
                .load_artifact_retirement_events(&referenced)
                .unwrap()
                .is_empty()
        );
        assert!(artifacts.object_path(&recent).unwrap().exists());
        assert!(artifacts.object_path(&referenced).unwrap().exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retirement_journal_enforces_state_transitions() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let root =
            std::env::temp_dir().join(format!("aseqs-retirement-state-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let digest = artifacts.put(b"state transition object").unwrap();
        let lifecycle = artifacts.lock_shared().unwrap();
        let size = artifacts.size_with_lock(&lifecycle, &digest).unwrap();
        let modified = artifacts
            .modified_unix_seconds_with_lock(&lifecycle, &digest)
            .unwrap();
        drop(lifecycle);
        store
            .record_artifact_retirement_candidate(
                &artifacts,
                &digest,
                modified,
                1_800_000_000,
                "Initial candidate",
            )
            .unwrap();

        let tx = store.connection.transaction().unwrap();
        let event = ArtifactRetirementEvent {
            event_id: format!("ret_{}", uuid::Uuid::now_v7()),
            digest: digest.clone(),
            state: ArtifactRetirementState::DeletionAuthorized,
            recorded_at_unix_seconds: 1_800_000_001,
            cutoff_unix_seconds: modified,
            observed_size_bytes: size,
            reason: "Fresh eligibility check approved".into(),
        };
        append_retirement_event_tx(&tx, &event).unwrap();
        let invalid = ArtifactRetirementEvent {
            event_id: format!("ret_{}", uuid::Uuid::now_v7()),
            digest: digest.clone(),
            state: ArtifactRetirementState::CandidateRecorded,
            recorded_at_unix_seconds: 1_800_000_002,
            cutoff_unix_seconds: modified,
            observed_size_bytes: size,
            reason: "Invalid transition".into(),
        };
        assert!(append_retirement_event_tx(&tx, &invalid).is_err());
        tx.commit().unwrap();

        let history = store.load_artifact_retirement_events(&digest).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(
            history[1].state,
            ArtifactRetirementState::DeletionAuthorized
        );
        assert!(artifacts.object_path(&digest).unwrap().exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn foreign_keys_reject_evidence_for_unregistered_revision() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let project = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
        let revision = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
        store.create_project(&project).unwrap();
        let policy = policy();
        let item = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);

        assert!(matches!(
            store.append_evidence(&item),
            Err(StoreError::Sqlite(rusqlite::Error::SqliteFailure(_, _)))
        ));
        assert!(store.load_evidence(&project).unwrap().is_empty());
    }

    #[test]
    fn assessment_rejects_unpersisted_or_modified_evidence() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, revision) = setup(&mut store);
        let policy = policy();
        let evidence = evidence(&project, &revision, &policy, EvidenceOutcome::Passed);
        let id = format!("ast_{}", uuid::Uuid::now_v7());
        assert!(matches!(
            store.assess_and_store(
                &id,
                &policy,
                &project,
                &revision,
                std::slice::from_ref(&evidence)
            ),
            Err(StoreError::EvidenceNotPersisted(_))
        ));
        store.append_evidence(&evidence).unwrap();
        let mut modified = evidence;
        modified.outcome = EvidenceOutcome::Failed;
        assert!(matches!(
            store.assess_and_store(&id, &policy, &project, &revision, &[modified]),
            Err(StoreError::EvidencePayloadMismatch(_))
        ));
    }

    #[test]
    fn tracked_plan_history_rejects_terminal_events_without_valid_start_state() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::open(directory.path().join("cas")).unwrap();
        let (project, revision, materialization) =
            register_materialized_test_revision(&mut store, &artifacts);

        for event_type in ["workflow_error", "not_run"] {
            let run_id = format!("vpr_{}", uuid::Uuid::now_v7());
            let plan_id = format!("vpl_{}", uuid::Uuid::now_v7());
            let invocation_id = format!("vin_{}", uuid::Uuid::now_v7());
            let plan = serde_json::json!({
                "id": plan_id,
                "stop_on_non_pass": true,
                "invocations": [{"id": invocation_id}]
            });
            let plan_json = String::from_utf8(canonical_json(&plan).unwrap()).unwrap();
            let plan_digest = canonical_digest(&plan).unwrap();
            store
                .start_verifier_plan_run(
                    &run_id,
                    &plan_json,
                    &project,
                    &revision,
                    &materialization,
                    &plan_digest,
                )
                .unwrap();

            let payload = if event_type == "workflow_error" {
                serde_json::json!({"state": "workflow_error", "message": "synthetic"})
            } else {
                serde_json::json!({"state": "not_run", "reason": "synthetic"})
            };
            let payload_json = String::from_utf8(canonical_json(&payload).unwrap()).unwrap();
            let payload_digest = canonical_digest(&payload).unwrap();
            store
                .connection
                .execute(
                    "INSERT INTO verifier_plan_run_events
                     (event_id, run_id, ordinal, invocation_id, event_type,
                      payload_json, payload_digest)
                     VALUES (?1, ?2, 0, ?3, ?4, ?5, ?6)",
                    params![
                        format!("pev_{}", uuid::Uuid::now_v7()),
                        run_id,
                        invocation_id,
                        event_type,
                        payload_json,
                        payload_digest.as_str()
                    ],
                )
                .unwrap();

            assert!(
                store.load_verifier_plan_run(&run_id).is_err(),
                "tracked history with {event_type} and no start/fail-fast predecessor must be rejected"
            );
        }
    }

    #[test]
    fn tracked_fail_fast_history_rejects_results_after_first_non_pass() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::open(directory.path().join("cas")).unwrap();
        let (run_id, invocation_ids) =
            create_tracked_plan_run_for_recovery_test(&mut store, &artifacts, 2);

        for (ordinal, invocation_id) in invocation_ids.iter().enumerate() {
            store
                .start_verifier_plan_run_invocation(&run_id, ordinal as u64, invocation_id)
                .unwrap();
            store
                .append_verifier_plan_run_invocation(
                    &run_id,
                    &VerifierPlanRunInvocationEvent {
                        ordinal: ordinal as u64,
                        invocation_id: invocation_id.clone(),
                        event_type: VerifierPlanRunEventType::WorkflowError,
                        payload: serde_json::json!({
                            "state": "workflow_error",
                            "message": "synthetic"
                        }),
                        execution_id: None,
                        evidence_id: None,
                    },
                )
                .unwrap();
        }

        assert!(
            store.load_verifier_plan_run(&run_id).is_err(),
            "a fail-fast run must not record a second executed result after its first non-pass"
        );
    }

    #[test]
    fn tracked_history_rejects_malformed_workflow_error_payload() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::open(directory.path().join("cas")).unwrap();
        let (run_id, invocation_ids) =
            create_tracked_plan_run_for_recovery_test(&mut store, &artifacts, 2);

        store
            .start_verifier_plan_run_invocation(&run_id, 0, &invocation_ids[0])
            .unwrap();
        store
            .append_verifier_plan_run_invocation(
                &run_id,
                &VerifierPlanRunInvocationEvent {
                    ordinal: 0,
                    invocation_id: invocation_ids[0].clone(),
                    event_type: VerifierPlanRunEventType::WorkflowError,
                    payload: serde_json::json!({
                        "state": "workflow_error",
                        "message": "synthetic"
                    }),
                    execution_id: None,
                    evidence_id: None,
                },
            )
            .unwrap();
        store
            .append_verifier_plan_run_invocation(
                &run_id,
                &VerifierPlanRunInvocationEvent {
                    ordinal: 1,
                    invocation_id: invocation_ids[1].clone(),
                    event_type: VerifierPlanRunEventType::NotRun,
                    payload: serde_json::json!({
                        "state": "not_run",
                        "reason": "stopped after workflow error"
                    }),
                    execution_id: None,
                    evidence_id: None,
                },
            )
            .unwrap();

        let malformed = serde_json::json!({
            "state": "completed",
            "message": "synthetic"
        });
        let payload_json = String::from_utf8(canonical_json(&malformed).unwrap()).unwrap();
        let payload_digest = canonical_digest(&malformed).unwrap();
        store
            .connection
            .execute_batch("DROP TRIGGER verifier_plan_run_events_no_update;")
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE verifier_plan_run_events
                 SET payload_json = ?1, payload_digest = ?2
                 WHERE run_id = ?3 AND ordinal = 0",
                params![payload_json, payload_digest.as_str(), run_id],
            )
            .unwrap();

        assert!(
            store.load_verifier_plan_run(&run_id).is_err(),
            "a digest-consistent but semantically malformed workflow-error payload must be rejected"
        );
    }

    fn create_tracked_plan_run_for_recovery_test(
        store: &mut SqliteStore,
        artifacts: &ArtifactStore,
        invocation_count: usize,
    ) -> (String, Vec<String>) {
        let (project, revision, materialization) =
            register_materialized_test_revision(store, artifacts);
        let run_id = format!("vpr_{}", uuid::Uuid::now_v7());
        let plan_id = format!("vpl_{}", uuid::Uuid::now_v7());
        let invocation_ids = (0..invocation_count)
            .map(|_| format!("vin_{}", uuid::Uuid::now_v7()))
            .collect::<Vec<_>>();
        let plan = serde_json::json!({
            "id": plan_id,
            "stop_on_non_pass": true,
            "invocations": invocation_ids.iter().map(|id| serde_json::json!({"id": id})).collect::<Vec<_>>()
        });
        let plan_json = String::from_utf8(canonical_json(&plan).unwrap()).unwrap();
        let plan_digest = canonical_digest(&plan).unwrap();
        store
            .start_verifier_plan_run(
                &run_id,
                &plan_json,
                &project,
                &revision,
                &materialization,
                &plan_digest,
            )
            .unwrap();
        (run_id, invocation_ids)
    }

    #[test]
    fn recovery_checkpoint_blocks_later_invocation_start_records() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::open(directory.path().join("cas")).unwrap();
        let (run_id, invocation_ids) =
            create_tracked_plan_run_for_recovery_test(&mut store, &artifacts, 1);

        let recovery = store
            .record_verifier_plan_run_interruption(&run_id, "operator inspection")
            .unwrap();
        assert_eq!(recovery.next_ordinal, 0);
        assert_eq!(recovery.next_invocation_started, Some(false));

        assert!(
            store
                .start_verifier_plan_run_invocation(&run_id, 0, &invocation_ids[0])
                .is_err(),
            "a recovery checkpoint must prevent any later invocation start"
        );
        let start_count: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM verifier_plan_invocation_starts WHERE run_id = ?1",
                params![run_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(start_count, 0);
        let loaded = store.load_verifier_plan_run(&run_id).unwrap().unwrap();
        assert_eq!(
            loaded.recovery.unwrap().next_invocation_started,
            Some(false)
        );
    }

    #[test]
    fn recovery_load_rejects_start_ledger_mutation_after_checkpoint() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::open(directory.path().join("cas")).unwrap();
        let (run_id, invocation_ids) =
            create_tracked_plan_run_for_recovery_test(&mut store, &artifacts, 1);

        store
            .start_verifier_plan_run_invocation(&run_id, 0, &invocation_ids[0])
            .unwrap();
        let recovery = store
            .record_verifier_plan_run_interruption(&run_id, "process outcome is unknown")
            .unwrap();
        assert_eq!(recovery.next_invocation_started, Some(true));
        assert!(store.load_verifier_plan_run(&run_id).unwrap().is_some());

        // Simulate out-of-band database damage that bypasses the append-only guard.
        store
            .connection
            .execute_batch("DROP TRIGGER verifier_plan_invocation_starts_no_delete;")
            .unwrap();
        store
            .connection
            .execute(
                "DELETE FROM verifier_plan_invocation_starts
                 WHERE run_id = ?1 AND ordinal = 0",
                params![run_id],
            )
            .unwrap();

        assert!(
            store.load_verifier_plan_run(&run_id).is_err(),
            "recovery must reject a start ledger that no longer agrees with its checkpoint"
        );
    }

    #[test]
    fn recovery_load_rejects_payload_that_disagrees_with_start_ledger() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::open(directory.path().join("cas")).unwrap();
        let (run_id, invocation_ids) =
            create_tracked_plan_run_for_recovery_test(&mut store, &artifacts, 1);

        store
            .start_verifier_plan_run_invocation(&run_id, 0, &invocation_ids[0])
            .unwrap();
        let recovery = store
            .record_verifier_plan_run_interruption(&run_id, "process outcome is unknown")
            .unwrap();
        assert_eq!(recovery.next_invocation_started, Some(true));

        // Simulate a self-consistent but semantically forged recovery payload.
        let mut forged = recovery.payload.clone();
        forged["next_invocation_started"] = serde_json::Value::Bool(false);
        let forged_json = String::from_utf8(canonical_json(&forged).unwrap()).unwrap();
        let forged_digest = canonical_digest(&forged).unwrap();
        store
            .connection
            .execute_batch("DROP TRIGGER verifier_plan_run_recoveries_no_update;")
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE verifier_plan_run_recoveries
                 SET payload_json = ?1, payload_digest = ?2
                 WHERE run_id = ?3",
                params![forged_json, forged_digest.as_str(), run_id],
            )
            .unwrap();

        assert!(
            store.load_verifier_plan_run(&run_id).is_err(),
            "recovery payload must agree with the durable invocation start ledger"
        );
        assert!(
            store
                .record_verifier_plan_run_interruption(&run_id, "repeat inspection")
                .is_err(),
            "idempotent recovery must not return a forged checkpoint"
        );
    }
    #[test]
    fn finalized_plan_run_cannot_be_recovered() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::open(directory.path().join("cas")).unwrap();
        let (run_id, invocation_ids) =
            create_tracked_plan_run_for_recovery_test(&mut store, &artifacts, 1);
        let invocation_id = &invocation_ids[0];

        store
            .start_verifier_plan_run_invocation(&run_id, 0, invocation_id)
            .unwrap();
        store
            .append_verifier_plan_run_invocation(
                &run_id,
                &VerifierPlanRunInvocationEvent {
                    ordinal: 0,
                    invocation_id: invocation_id.clone(),
                    event_type: VerifierPlanRunEventType::WorkflowError,
                    payload: serde_json::json!({
                        "state": "workflow_error",
                        "message": "synthetic"
                    }),
                    execution_id: None,
                    evidence_id: None,
                },
            )
            .unwrap();
        store
            .finalize_verifier_plan_run(&run_id, &serde_json::json!({"status": "complete"}))
            .unwrap();
        assert!(
            store
                .record_verifier_plan_run_interruption(&run_id, "must not recover finalized run")
                .is_err(),
            "a finalized run must reject an interruption checkpoint"
        );

        // Simulate a database writer bypassing both application and trigger guards.
        store
            .connection
            .execute_batch("DROP TRIGGER verifier_plan_recovery_reject_finalized;")
            .unwrap();
        let recovery_payload = serde_json::json!({
            "status": "interrupted_incomplete",
            "reason": "tampered checkpoint",
            "next_ordinal": 1,
            "next_invocation_id": null,
            "next_invocation_started": false,
            "completed_invocation_count": 0,
            "automatic_resume": false
        });
        let payload_json = String::from_utf8(canonical_json(&recovery_payload).unwrap()).unwrap();
        let payload_digest = canonical_digest(&recovery_payload).unwrap();
        store
            .connection
            .execute(
                "INSERT INTO verifier_plan_run_recoveries
                 (recovery_id, run_id, next_ordinal, next_invocation_id,
                  completed_invocation_count, payload_json, payload_digest)
                 VALUES (?1, ?2, 1, NULL, 0, ?3, ?4)",
                params![
                    format!("vrc_{}", uuid::Uuid::now_v7()),
                    run_id,
                    payload_json,
                    payload_digest.as_str()
                ],
            )
            .unwrap();
        assert!(
            store.load_verifier_plan_run(&run_id).is_err(),
            "loading must reject a run containing both finalization and recovery"
        );
    }

    #[test]
    fn recovered_plan_run_cannot_be_finalized() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::open(directory.path().join("cas")).unwrap();
        let (run_id, invocation_ids) =
            create_tracked_plan_run_for_recovery_test(&mut store, &artifacts, 1);
        let invocation_id = &invocation_ids[0];

        store
            .start_verifier_plan_run_invocation(&run_id, 0, invocation_id)
            .unwrap();
        store
            .append_verifier_plan_run_invocation(
                &run_id,
                &VerifierPlanRunInvocationEvent {
                    ordinal: 0,
                    invocation_id: invocation_id.clone(),
                    event_type: VerifierPlanRunEventType::WorkflowError,
                    payload: serde_json::json!({
                        "state": "workflow_error",
                        "message": "synthetic"
                    }),
                    execution_id: None,
                    evidence_id: None,
                },
            )
            .unwrap();
        store
            .record_verifier_plan_run_interruption(&run_id, "operator inspection")
            .unwrap();
        assert!(
            store
                .finalize_verifier_plan_run(&run_id, &serde_json::json!({"status": "complete"}))
                .is_err(),
            "a recovery checkpoint must reject later finalization"
        );

        // Simulate a database writer bypassing both application and trigger guards.
        store
            .connection
            .execute_batch("DROP TRIGGER verifier_plan_events_no_insert_after_recovery;")
            .unwrap();
        let final_payload = serde_json::json!({"status": "tampered"});
        let payload_json = String::from_utf8(canonical_json(&final_payload).unwrap()).unwrap();
        let payload_digest = canonical_digest(&final_payload).unwrap();
        store
            .connection
            .execute(
                "INSERT INTO verifier_plan_run_events
                 (event_id, run_id, ordinal, invocation_id, event_type,
                  payload_json, payload_digest, execution_id, evidence_id)
                 VALUES (?1, ?2, NULL, NULL, 'finalized', ?3, ?4, NULL, NULL)",
                params![
                    format!("pev_{}", uuid::Uuid::now_v7()),
                    run_id,
                    payload_json,
                    payload_digest.as_str()
                ],
            )
            .unwrap();
        assert!(
            store.load_verifier_plan_run(&run_id).is_err(),
            "loading must reject a run containing both recovery and finalization"
        );
    }

    fn incident_alert() -> crate::alerts::QualityAlert {
        crate::alerts::QualityAlert {
            severity: crate::alerts::QualityAlertSeverity::Warning,
            kind: crate::alerts::QualityAlertKind::PolicyChurn {
                policy_change_count: 3,
            },
        }
    }

    fn incident_event(
        project_id: &ProjectId,
        incident_id: &str,
        alert: &crate::alerts::QualityAlert,
        action: crate::incident::IncidentEventAction,
    ) -> crate::incident::IncidentEvent {
        crate::incident::IncidentEvent {
            event_id: format!("iev_{}", uuid::Uuid::now_v7()),
            incident_id: incident_id.to_owned(),
            project_id: project_id.clone(),
            alert_fingerprint: crate::incident::alert_fingerprint(alert).unwrap(),
            action,
        }
    }

    #[test]
    fn persists_and_projects_incident_lifecycle() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, _) = setup(&mut store);
        let alert = incident_alert();
        let incident_id = format!("inc_{}", uuid::Uuid::now_v7());

        let opened = incident_event(
            &project,
            &incident_id,
            &alert,
            crate::incident::IncidentEventAction::Opened,
        );
        let projection = store.append_incident_event(&opened, &alert).unwrap();
        assert_eq!(projection.status, crate::incident::IncidentStatus::Open);

        let acknowledged = incident_event(
            &project,
            &incident_id,
            &alert,
            crate::incident::IncidentEventAction::Acknowledged {
                actor: "operator".to_owned(),
                note: "investigating".to_owned(),
            },
        );
        store.append_incident_event(&acknowledged, &alert).unwrap();

        let resolved = incident_event(
            &project,
            &incident_id,
            &alert,
            crate::incident::IncidentEventAction::Resolved {
                actor: "operator".to_owned(),
                resolution: "policy stabilized".to_owned(),
            },
        );
        store.append_incident_event(&resolved, &alert).unwrap();

        let reopened = incident_event(
            &project,
            &incident_id,
            &alert,
            crate::incident::IncidentEventAction::Reopened {
                actor: "monitor".to_owned(),
                reason: "alert recurred".to_owned(),
            },
        );
        let projection = store.append_incident_event(&reopened, &alert).unwrap();
        assert_eq!(projection.status, crate::incident::IncidentStatus::Open);
        assert_eq!(projection.reopen_count, 1);
        assert_eq!(projection.event_count, 4);

        let loaded = store.load_incident(&incident_id).unwrap().unwrap();
        assert_eq!(loaded, projection);
        assert_eq!(store.list_incidents(&project).unwrap(), vec![projection]);
    }

    #[test]
    fn rejects_a_second_active_incident_for_the_same_alert() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, _) = setup(&mut store);
        let alert = incident_alert();
        let first_id = format!("inc_{}", uuid::Uuid::now_v7());
        let first = incident_event(
            &project,
            &first_id,
            &alert,
            crate::incident::IncidentEventAction::Opened,
        );
        store.append_incident_event(&first, &alert).unwrap();

        let second = incident_event(
            &project,
            &format!("inc_{}", uuid::Uuid::now_v7()),
            &alert,
            crate::incident::IncidentEventAction::Opened,
        );
        assert!(store.append_incident_event(&second, &alert).is_err());
    }

    #[test]
    fn incident_event_ledger_is_append_only_and_load_detects_tampering() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, _) = setup(&mut store);
        let alert = incident_alert();
        let incident_id = format!("inc_{}", uuid::Uuid::now_v7());
        let event = incident_event(
            &project,
            &incident_id,
            &alert,
            crate::incident::IncidentEventAction::Opened,
        );
        store.append_incident_event(&event, &alert).unwrap();

        assert!(
            store
                .connection
                .execute(
                    "UPDATE incident_events SET event_json = '{}' WHERE event_id = ?1",
                    params![event.event_id],
                )
                .is_err()
        );

        store
            .connection
            .execute_batch("DROP TRIGGER incident_events_no_update;")
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE incident_events SET event_json = '{}' WHERE event_id = ?1",
                params![event.event_id],
            )
            .unwrap();
        assert!(store.load_incident(&incident_id).is_err());
    }

    #[test]
    fn alert_observations_are_idempotent_append_only_and_integrity_checked() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, _) = setup(&mut store);
        let alert = incident_alert();
        let fingerprint = crate::incident::alert_fingerprint(&alert).unwrap();
        let alert_policy = crate::alerts::QualityAlertPolicy::default();
        let trend_digest = canonical_digest(&serde_json::json!({
            "assessment_ids": [],
            "alert_policy": alert_policy
        }))
        .unwrap();
        let observation = crate::alert_observation::QualityAlertObservation {
            observation_id: format!("aob_{}", uuid::Uuid::now_v7()),
            project_id: project.clone(),
            alert_fingerprint: fingerprint,
            trend_digest,
            assessment_ids: Vec::new(),
            alert_policy,
            observed_at_unix_seconds: 1_800_000_000,
            alert: alert.clone(),
            incident_id: None,
        };

        let (stored, created) = store.record_alert_observation(&observation).unwrap();
        assert!(created);
        assert_eq!(stored, observation);

        let mut retry = observation.clone();
        retry.observation_id = format!("aob_{}", uuid::Uuid::now_v7());
        retry.observed_at_unix_seconds += 30;
        let (existing, created) = store.record_alert_observation(&retry).unwrap();
        assert!(!created);
        assert_eq!(existing, observation);
        assert_eq!(
            store.list_alert_observations(&project, 10).unwrap(),
            vec![observation.clone()]
        );

        assert!(
            store
                .connection
                .execute(
                    "UPDATE quality_alert_observations SET payload_json = '{}' WHERE observation_id = ?1",
                    params![observation.observation_id],
                )
                .is_err()
        );

        store
            .connection
            .execute_batch("DROP TRIGGER quality_alert_observations_no_update;")
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE quality_alert_observations SET payload_json = '{}' WHERE observation_id = ?1",
                params![observation.observation_id],
            )
            .unwrap();
        assert!(store.list_alert_observations(&project, 10).is_err());
    }

    fn enqueue_ledger_test_notification(
        store: &mut SqliteStore,
    ) -> (ProjectId, crate::notification::NotificationIntent) {
        let (project, _) = setup(store);
        let alert = incident_alert();
        let alert_policy = crate::alerts::QualityAlertPolicy::default();
        let trend_digest = canonical_digest(&serde_json::json!({
            "assessment_ids": [],
            "alert_policy": alert_policy
        }))
        .unwrap();
        let observation = crate::alert_observation::QualityAlertObservation {
            observation_id: format!("aob_{}", uuid::Uuid::now_v7()),
            project_id: project.clone(),
            alert_fingerprint: crate::incident::alert_fingerprint(&alert).unwrap(),
            trend_digest,
            assessment_ids: Vec::new(),
            alert_policy,
            observed_at_unix_seconds: 10,
            alert,
            incident_id: None,
        };
        store.record_alert_observation(&observation).unwrap();
        let policy = crate::notification::NotificationPolicy {
            enabled: true,
            minimum_severity: crate::alerts::QualityAlertSeverity::Warning,
            destinations: vec![crate::notification::NotificationDestination {
                id: "dst_ledger_test".to_owned(),
                channel: "webhook".to_owned(),
                endpoint_ref: "secret://delivery/ledger-test".to_owned(),
                enabled: true,
            }],
        };
        let intents =
            crate::notification::plan_notification_intents(&observation, &policy).unwrap();
        assert_eq!(intents.len(), 1);
        store.enqueue_notification_intents(&intents, 10).unwrap();
        (project, intents.into_iter().next().unwrap())
    }

    #[test]
    fn notification_ledger_chains_detect_deletion_of_latest_row() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (_, intent) = enqueue_ledger_test_notification(&mut store);
        let claim = store
            .claim_notification_delivery("latest-delete-worker", 10, 30)
            .unwrap()
            .unwrap();
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 1);
        let start_id: String = store
            .connection
            .query_row(
                "SELECT start_id FROM notification_delivery_starts
                 WHERE intent_id = ?1 AND attempt_number = ?2",
                params![claim.intent.intent_id.as_str(), claim.attempt_number],
                |row| row.get(0),
            )
            .unwrap();

        store
            .connection
            .execute_batch("DROP TRIGGER notification_delivery_starts_no_delete;")
            .unwrap();
        store
            .connection
            .execute(
                "DELETE FROM notification_delivery_starts WHERE start_id = ?1",
                params![start_id],
            )
            .unwrap();

        assert!(
            store.verify_notification_ledger_chains().is_err(),
            "deleting the latest ledger row must disagree with the preserved checkpoint"
        );
        assert_eq!(intent.intent_id.as_str(), claim.intent.intent_id.as_str());
    }

    #[test]
    fn notification_ledger_chain_verification_covers_rows_from_other_projects() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (current_project, current_project_intent) =
            enqueue_ledger_test_notification(&mut store);
        let (other_project, other_project_intent) =
            enqueue_ledger_test_notification(&mut store);
        assert_ne!(current_project, other_project);
        assert_ne!(
            current_project_intent.intent_id,
            other_project_intent.intent_id
        );

        let current_claim = store
            .claim_notification_delivery("current-project-worker", 10, 30)
            .unwrap()
            .unwrap();
        assert_eq!(
            current_claim.intent.intent_id,
            current_project_intent.intent_id
        );
        let other_claim = store
            .claim_notification_delivery("other-project-worker", 10, 30)
            .unwrap()
            .unwrap();
        assert_eq!(
            other_claim.intent.intent_id,
            other_project_intent.intent_id
        );
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 2);

        // The current project has no relationship to this second project's
        // delivery start. The table-global chain must nevertheless cover it.
        store
            .connection
            .execute_batch("DROP TRIGGER notification_delivery_starts_no_delete;")
            .unwrap();
        store
            .connection
            .execute(
                "DELETE FROM notification_delivery_starts
                 WHERE intent_id = ?1 AND attempt_number = ?2",
                params![
                    other_project_intent.intent_id.as_str(),
                    other_claim.attempt_number
                ],
            )
            .unwrap();

        assert!(
            store.verify_notification_ledger_chains().is_err(),
            "a row belonging to another project must still be covered by the global ledger chain"
        );
    }

    #[test]
    fn notification_ledger_v23_to_v24_migration_builds_baseline_from_existing_rows() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (_, intent) = enqueue_ledger_test_notification(&mut store);
        let claim = store
            .claim_notification_delivery("migration-worker", 10, 30)
            .unwrap()
            .unwrap();
        store
            .complete_notification_delivery(
                &claim,
                crate::notification::NotificationDeliveryOutcome::Delivered {
                    provider_receipt: Some("migration-receipt".to_owned()),
                },
                11,
                None,
            )
            .unwrap();
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 2);

        // Recreate the exact migration boundary: v1-v23 remain applied and
        // notification ledgers contain data, while v24 has not been applied.
        store
            .connection
            .execute_batch(
                "DROP TABLE notification_ledger_checkpoints;
                 DELETE FROM schema_migrations WHERE version = 24;",
            )
            .unwrap();
        let connection = store.connection;
        let migrated = SqliteStore::from_connection(connection).unwrap();
        assert_eq!(migrated.schema_version().unwrap(), 24);
        assert_eq!(migrated.verify_notification_ledger_chains().unwrap(), 2);
        assert_eq!(
            migrated
                .list_notification_delivery_history(&intent.intent_id)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn notification_ledger_v24_migration_failure_rolls_back_schema_changes() {
        let path = std::env::temp_dir().join(format!(
            "aseqs-notification-ledger-migration-rollback-{}.sqlite",
            uuid::Uuid::now_v7()
        ));
        let mut store = SqliteStore::open(&path).unwrap();
        let (_, intent) = enqueue_ledger_test_notification(&mut store);
        store
            .claim_notification_delivery("migration-rollback-worker", 10, 30)
            .unwrap()
            .unwrap();

        // Recreate a v23 database with existing ledger data, then inject an
        // invalid canonical payload so v24 baseline initialization fails.
        store
            .connection
            .execute_batch(
                "DROP TABLE notification_ledger_checkpoints;
                 DELETE FROM schema_migrations WHERE version = 24;
                 DROP TRIGGER notification_delivery_starts_no_update;",
            )
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE notification_delivery_starts
                 SET payload_json = '{}'
                 WHERE intent_id = ?1",
                params![intent.intent_id.as_str()],
            )
            .unwrap();
        drop(store);

        let connection = Connection::open(&path).unwrap();
        assert!(
            SqliteStore::from_connection(connection).is_err(),
            "v24 baseline initialization must reject a corrupted existing ledger payload"
        );

        let verification = Connection::open(&path).unwrap();
        let checkpoint_table_count: i64 = verification
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'notification_ledger_checkpoints'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let schema_version: i64 = verification
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(checkpoint_table_count, 0);
        assert_eq!(schema_version, 23);
        drop(verification);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn notification_delivery_checkpoint_failure_rolls_back_event_and_outbox_claim() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, intent) = enqueue_ledger_test_notification(&mut store);
        store
            .connection
            .execute_batch(
                "CREATE TRIGGER reject_delivery_checkpoint_update
                 BEFORE UPDATE ON notification_ledger_checkpoints
                 WHEN OLD.ledger_name = 'notification_delivery_starts'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected checkpoint failure');
                 END;",
            )
            .unwrap();

        assert!(
            store
                .claim_notification_delivery("rollback-worker", 10, 30)
                .is_err()
        );
        assert!(
            store
                .list_notification_delivery_starts(&intent.intent_id)
                .unwrap()
                .is_empty()
        );
        let outbox = store.list_notification_outbox(&project, 10).unwrap();
        assert_eq!(outbox[0].attempt_count, 0);
        assert_eq!(outbox[0].status, "pending");
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 0);

        store
            .connection
            .execute_batch("DROP TRIGGER reject_delivery_checkpoint_update;")
            .unwrap();
        assert!(
            store
                .claim_notification_delivery("rollback-worker", 10, 30)
                .unwrap()
                .is_some()
        );
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 1);
    }

    #[test]
    fn notification_attempt_checkpoint_failure_rolls_back_attempt_and_outbox_completion() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, intent) = enqueue_ledger_test_notification(&mut store);
        let claim = store
            .claim_notification_delivery("attempt-rollback-worker", 10, 30)
            .unwrap()
            .unwrap();
        store
            .connection
            .execute_batch(
                "CREATE TRIGGER reject_attempt_checkpoint_update
                 BEFORE UPDATE ON notification_ledger_checkpoints
                 WHEN OLD.ledger_name = 'notification_delivery_attempts'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected checkpoint failure');
                 END;",
            )
            .unwrap();

        assert!(
            store
                .complete_notification_delivery(
                    &claim,
                    crate::notification::NotificationDeliveryOutcome::Delivered {
                        provider_receipt: Some("rollback-receipt".to_owned()),
                    },
                    11,
                    None,
                )
                .is_err()
        );
        let history = store
            .list_notification_delivery_history(&intent.intent_id)
            .unwrap();
        assert_eq!(history.len(), 1);
        assert!(history[0].completion.is_none());
        let outbox = store.list_notification_outbox(&project, 10).unwrap();
        assert_eq!(outbox[0].status, "leased");
        assert_eq!(outbox[0].attempt_count, 1);
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 1);

        store
            .connection
            .execute_batch("DROP TRIGGER reject_attempt_checkpoint_update;")
            .unwrap();
        store
            .complete_notification_delivery(
                &claim,
                crate::notification::NotificationDeliveryOutcome::Delivered {
                    provider_receipt: Some("rollback-receipt".to_owned()),
                },
                11,
                None,
            )
            .unwrap();
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 2);
    }

    #[test]
    fn notification_requeue_checkpoint_failure_rolls_back_event_and_outbox_projection() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, intent) = enqueue_ledger_test_notification(&mut store);
        let claim = store
            .claim_notification_delivery("requeue-rollback-worker", 10, 30)
            .unwrap()
            .unwrap();
        store
            .complete_notification_delivery(
                &claim,
                crate::notification::NotificationDeliveryOutcome::PermanentFailure {
                    message: "adapter_permanent:rejected".to_owned(),
                },
                11,
                None,
            )
            .unwrap();
        store
            .connection
            .execute_batch(
                "CREATE TRIGGER reject_requeue_checkpoint_update
                 BEFORE UPDATE ON notification_ledger_checkpoints
                 WHEN OLD.ledger_name = 'notification_requeue_events'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected checkpoint failure');
                 END;",
            )
            .unwrap();

        assert!(
            store
                .requeue_dead_letter_notification(
                    &intent.intent_id,
                    &format!("nre_{}", uuid::Uuid::now_v7()),
                    "operator",
                    "Test checkpoint rollback",
                    20,
                )
                .is_err()
        );
        assert!(
            store
                .list_notification_requeue_events(&intent.intent_id)
                .unwrap()
                .is_empty()
        );
        let outbox = store.list_notification_outbox(&project, 10).unwrap();
        assert_eq!(outbox[0].status, "dead_letter");
        assert_eq!(outbox[0].attempt_count, 1);
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 2);

        store
            .connection
            .execute_batch("DROP TRIGGER reject_requeue_checkpoint_update;")
            .unwrap();
        store
            .requeue_dead_letter_notification(
                &intent.intent_id,
                &format!("nre_{}", uuid::Uuid::now_v7()),
                "operator",
                "Test checkpoint rollback",
                20,
            )
            .unwrap();
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 3);
    }

    #[test]
    fn notification_review_checkpoint_failure_rolls_back_event_without_outbox_mutation() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, intent) = enqueue_ledger_test_notification(&mut store);
        let claim = store
            .claim_notification_delivery("review-rollback-worker", 10, 30)
            .unwrap()
            .unwrap();
        let start = store
            .list_notification_delivery_history(&intent.intent_id)
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .start;
        store
            .connection
            .execute_batch(
                "CREATE TRIGGER reject_review_checkpoint_update
                 BEFORE UPDATE ON notification_ledger_checkpoints
                 WHEN OLD.ledger_name = 'notification_review_events'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected checkpoint failure');
                 END;",
            )
            .unwrap();

        let request = crate::notification::NotificationReviewRequest {
            intent_id: intent.intent_id.clone(),
            start_id: start.start_id.clone(),
            attempt_number: claim.attempt_number,
            event_id: format!("nrv_{}", uuid::Uuid::now_v7()),
            decision: crate::notification::NotificationReviewDecision::Investigating,
            actor: "operator".to_owned(),
            reason: "Test checkpoint rollback".to_owned(),
            recorded_at_unix_seconds: 11,
        };
        assert!(store.record_notification_review_event(request).is_err());
        assert!(
            store
                .list_notification_review_events(&intent.intent_id)
                .unwrap()
                .is_empty()
        );
        let outbox = store.list_notification_outbox(&project, 10).unwrap();
        assert_eq!(outbox[0].status, "leased");
        assert_eq!(outbox[0].attempt_count, 1);
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 1);

        store
            .connection
            .execute_batch("DROP TRIGGER reject_review_checkpoint_update;")
            .unwrap();
        store
            .record_notification_review_event(crate::notification::NotificationReviewRequest {
                intent_id: intent.intent_id.clone(),
                start_id: start.start_id,
                attempt_number: claim.attempt_number,
                event_id: format!("nrv_{}", uuid::Uuid::now_v7()),
                decision: crate::notification::NotificationReviewDecision::Investigating,
                actor: "operator".to_owned(),
                reason: "Test checkpoint rollback".to_owned(),
                recorded_at_unix_seconds: 11,
            })
            .unwrap();
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 2);
    }

    #[test]
    fn notification_ledger_chains_initialize_empty_and_detect_checkpoint_tampering() {
        let store = SqliteStore::open_in_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), 24);
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 0);

        store
            .connection
            .execute(
                "UPDATE notification_ledger_checkpoints
                 SET event_count = 1
                 WHERE ledger_name = 'notification_review_events'",
                [],
            )
            .unwrap();
        assert!(
            store.verify_notification_ledger_chains().is_err(),
            "checkpoint tampering must be detected even for an empty ledger"
        );
    }

    #[test]
    fn notification_outbox_is_idempotent_leased_and_retriable() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, _) = setup(&mut store);
        let alert = incident_alert();
        let alert_policy = crate::alerts::QualityAlertPolicy::default();
        let trend_digest = canonical_digest(&serde_json::json!({
            "assessment_ids": [],
            "alert_policy": alert_policy
        }))
        .unwrap();
        let observation = crate::alert_observation::QualityAlertObservation {
            observation_id: format!("aob_{}", uuid::Uuid::now_v7()),
            project_id: project.clone(),
            alert_fingerprint: crate::incident::alert_fingerprint(&alert).unwrap(),
            trend_digest,
            assessment_ids: Vec::new(),
            alert_policy,
            observed_at_unix_seconds: 10,
            alert: alert.clone(),
            incident_id: None,
        };
        store.record_alert_observation(&observation).unwrap();

        let policy = crate::notification::NotificationPolicy {
            enabled: true,
            minimum_severity: crate::alerts::QualityAlertSeverity::Warning,
            destinations: vec![crate::notification::NotificationDestination {
                id: "dst_primary".to_owned(),
                channel: "webhook".to_owned(),
                endpoint_ref: "secret://delivery/primary".to_owned(),
                enabled: true,
            }],
        };
        let intents =
            crate::notification::plan_notification_intents(&observation, &policy).unwrap();
        assert_eq!(intents.len(), 1);
        assert_eq!(store.enqueue_notification_intents(&intents, 10).unwrap(), 1);
        assert_eq!(store.enqueue_notification_intents(&intents, 11).unwrap(), 0);

        let first = store
            .claim_notification_delivery("worker-a", 10, 5)
            .unwrap()
            .unwrap();
        assert_eq!(first.attempt_number, 1);
        assert!(
            store
                .claim_notification_delivery("worker-b", 10, 5)
                .unwrap()
                .is_none()
        );
        let reclaimed = store
            .claim_notification_delivery("worker-b", 15, 5)
            .unwrap()
            .unwrap();
        assert_eq!(reclaimed.attempt_number, 2);
        assert!(
            store
                .complete_notification_delivery(
                    &first,
                    crate::notification::NotificationDeliveryOutcome::Delivered {
                        provider_receipt: None,
                    },
                    16,
                    None,
                )
                .is_err(),
            "an expired lease cannot complete after another worker reclaimed it"
        );
        store
            .complete_notification_delivery(
                &reclaimed,
                crate::notification::NotificationDeliveryOutcome::RetryableFailure {
                    message: "temporary provider failure".to_owned(),
                },
                16,
                Some(20),
            )
            .unwrap();
        assert!(
            store
                .claim_notification_delivery("worker-b", 19, 5)
                .unwrap()
                .is_none()
        );

        let second = store
            .claim_notification_delivery("worker-b", 20, 5)
            .unwrap()
            .unwrap();
        assert_eq!(second.attempt_number, 3);
        store
            .complete_notification_delivery(
                &second,
                crate::notification::NotificationDeliveryOutcome::Delivered {
                    provider_receipt: Some("receipt-2".to_owned()),
                },
                21,
                None,
            )
            .unwrap();

        let completed_attempts = store
            .list_notification_delivery_attempts(&intents[0].intent_id)
            .unwrap();
        assert_eq!(completed_attempts.len(), 2);
        assert_eq!(completed_attempts[0].attempt_number, 2);
        assert_eq!(completed_attempts[1].attempt_number, 3);
        let starts = store
            .list_notification_delivery_starts(&intents[0].intent_id)
            .unwrap();
        assert_eq!(starts.len(), 3);
        assert_eq!(
            starts
                .iter()
                .map(|start| start.attempt_number)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        let delivery_history = store
            .list_notification_delivery_history(&intents[0].intent_id)
            .unwrap();
        assert_eq!(delivery_history.len(), 3);
        assert_eq!(delivery_history[0].start.attempt_number, 1);
        assert!(delivery_history[0].completion.is_none());
        assert_eq!(
            delivery_history[1]
                .completion
                .as_ref()
                .unwrap()
                .attempt_number,
            2
        );
        assert_eq!(
            delivery_history[2]
                .completion
                .as_ref()
                .unwrap()
                .attempt_number,
            3
        );
        assert!(matches!(
            &completed_attempts[0].outcome,
            crate::notification::NotificationDeliveryOutcome::RetryableFailure { .. }
        ));
        assert!(matches!(
            &completed_attempts[1].outcome,
            crate::notification::NotificationDeliveryOutcome::Delivered { .. }
        ));

        let status: String = store
            .connection
            .query_row(
                "SELECT status FROM notification_outbox WHERE intent_id = ?1",
                params![intents[0].intent_id.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(status, "delivered");

        let all_outbox = store.list_notification_outbox_all(&project).unwrap();
        assert_eq!(all_outbox.len(), 1);
        assert_eq!(
            all_outbox,
            store.list_notification_outbox(&project, 10).unwrap()
        );
        let audited_intent = &all_outbox[0];
        let audit_history = store
            .list_notification_delivery_history(&audited_intent.intent_id)
            .unwrap();
        let audit_requeues = store
            .list_notification_requeue_events(&audited_intent.intent_id)
            .unwrap();
        assert!(
            !crate::notification::notification_outbox_projection_has_conflicts(
                &audited_intent.status,
                audited_intent.attempt_count,
                audited_intent.next_attempt_at_unix_seconds,
                audited_intent.delivered_at_unix_seconds,
                audited_intent.lease_until_unix_seconds,
                &audit_history,
                &audit_requeues,
            ),
            "the delivered outbox projection must agree with its immutable history"
        );

        assert!(
            store
                .connection
                .execute(
                    "UPDATE notification_delivery_attempts
                     SET outcome = 'delivered' WHERE intent_id = ?1",
                    params![intents[0].intent_id.as_str()],
                )
                .is_err()
        );
        assert!(
            store
                .connection
                .execute(
                    "DELETE FROM notification_delivery_starts WHERE intent_id = ?1",
                    params![intents[0].intent_id.as_str()],
                )
                .is_err()
        );
        assert_eq!(store.verify_notification_ledger_chains().unwrap(), 5);

        store
            .connection
            .execute_batch("DROP TRIGGER notification_delivery_starts_no_delete;")
            .unwrap();
        store
            .connection
            .execute(
                "DELETE FROM notification_delivery_starts
                 WHERE intent_id = ?1 AND attempt_number = 1",
                params![intents[0].intent_id.as_str()],
            )
            .unwrap();
        assert!(
            store.verify_notification_ledger_chains().is_err(),
            "a deleted interior ledger row must disagree with its checkpoint"
        );
    }

    #[test]
    fn notification_recovery_listing_classifies_project_history() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, _) = setup(&mut store);
        let alert = incident_alert();
        let alert_policy = crate::alerts::QualityAlertPolicy::default();
        let trend_digest = canonical_digest(&serde_json::json!({
            "assessment_ids": [],
            "alert_policy": alert_policy
        }))
        .unwrap();
        let observation = crate::alert_observation::QualityAlertObservation {
            observation_id: format!("aob_{}", uuid::Uuid::now_v7()),
            project_id: project.clone(),
            alert_fingerprint: crate::incident::alert_fingerprint(&alert).unwrap(),
            trend_digest,
            assessment_ids: Vec::new(),
            alert_policy,
            observed_at_unix_seconds: 10,
            alert,
            incident_id: None,
        };
        store.record_alert_observation(&observation).unwrap();
        let policy = crate::notification::NotificationPolicy {
            enabled: true,
            minimum_severity: crate::alerts::QualityAlertSeverity::Warning,
            destinations: vec![crate::notification::NotificationDestination {
                id: "dst_recovery".to_owned(),
                channel: "webhook".to_owned(),
                endpoint_ref: "secret://delivery/recovery".to_owned(),
                enabled: true,
            }],
        };
        let intents =
            crate::notification::plan_notification_intents(&observation, &policy).unwrap();
        store.enqueue_notification_intents(&intents, 10).unwrap();

        store
            .claim_notification_delivery("worker-a", 10, 5)
            .unwrap()
            .unwrap();
        let active = store
            .list_notification_delivery_recovery(&project, 14, 10)
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(
            active[0].state,
            crate::notification::NotificationDeliveryRecoveryState::ActiveLease
        );
        assert_eq!(active[0].lease_until_unix_seconds, Some(15));

        let expired = store
            .list_notification_delivery_recovery(&project, 15, 10)
            .unwrap();
        assert_eq!(
            expired[0].state,
            crate::notification::NotificationDeliveryRecoveryState::ExpiredLease
        );

        store
            .claim_notification_delivery("worker-b", 15, 5)
            .unwrap()
            .unwrap();
        let reclaimed = store
            .list_notification_delivery_recovery(&project, 15, 10)
            .unwrap();
        assert_eq!(reclaimed.len(), 2);
        assert_eq!(
            reclaimed[0].state,
            crate::notification::NotificationDeliveryRecoveryState::SupersededUnknown
        );
        assert_eq!(reclaimed[0].history.start.attempt_number, 1);
        assert_eq!(
            reclaimed[1].state,
            crate::notification::NotificationDeliveryRecoveryState::ActiveLease
        );
        assert_eq!(reclaimed[1].history.start.attempt_number, 2);

        let limited = store
            .list_notification_delivery_recovery(&project, 15, 1)
            .unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].history.start.attempt_number, 1);
        assert!(
            store
                .list_notification_delivery_recovery(&project, u64::MAX, 10)
                .is_err()
        );
        assert!(
            store
                .list_notification_delivery_recovery(&project, 15, 0)
                .is_err()
        );
    }

    #[test]
    fn notification_outbox_listing_is_secret_free_and_detects_tampering() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, _) = setup(&mut store);
        let alert = incident_alert();
        let alert_policy = crate::alerts::QualityAlertPolicy::default();
        let trend_digest = canonical_digest(&serde_json::json!({
            "assessment_ids": [],
            "alert_policy": alert_policy
        }))
        .unwrap();
        let observation = crate::alert_observation::QualityAlertObservation {
            observation_id: format!("aob_{}", uuid::Uuid::now_v7()),
            project_id: project.clone(),
            alert_fingerprint: crate::incident::alert_fingerprint(&alert).unwrap(),
            trend_digest,
            assessment_ids: Vec::new(),
            alert_policy,
            observed_at_unix_seconds: 10,
            alert,
            incident_id: None,
        };
        store.record_alert_observation(&observation).unwrap();

        let policy = crate::notification::NotificationPolicy {
            enabled: true,
            minimum_severity: crate::alerts::QualityAlertSeverity::Warning,
            destinations: vec![crate::notification::NotificationDestination {
                id: "dst_private".to_owned(),
                channel: "webhook".to_owned(),
                endpoint_ref: "secret://delivery/private".to_owned(),
                enabled: true,
            }],
        };
        let intents =
            crate::notification::plan_notification_intents(&observation, &policy).unwrap();
        assert_eq!(store.enqueue_notification_intents(&intents, 10).unwrap(), 1);

        let summaries = store.list_notification_outbox(&project, 10).unwrap();
        assert_eq!(summaries.len(), 1);
        let audit_intents = store.list_notification_outbox_all(&project).unwrap();
        assert_eq!(audit_intents, summaries);
        let summary = &summaries[0];
        assert_eq!(summary.intent_id, intents[0].intent_id);
        assert_eq!(summary.channel, "webhook");
        assert_eq!(summary.destination_id, "dst_private");
        assert_eq!(summary.status, "pending");
        assert_eq!(summary.attempt_count, 0);
        assert_eq!(summary.next_attempt_at_unix_seconds, 10);
        assert_eq!(summary.delivered_at_unix_seconds, None);

        store
            .connection
            .execute(
                "UPDATE notification_outbox SET payload_json = '{}' WHERE intent_id = ?1",
                params![intents[0].intent_id.as_str()],
            )
            .unwrap();
        assert!(
            store.list_notification_outbox(&project, 10).is_err(),
            "outbox listing must reject payloads that no longer match their digest"
        );
    }

    #[test]
    fn notification_dead_letter_requeue_is_audited_idempotent_and_preserves_history() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (project, _) = setup(&mut store);
        let alert = incident_alert();
        let alert_policy = crate::alerts::QualityAlertPolicy::default();
        let trend_digest = canonical_digest(&serde_json::json!({
            "assessment_ids": [], "alert_policy": alert_policy
        }))
        .unwrap();
        let observation = crate::alert_observation::QualityAlertObservation {
            observation_id: format!("aob_{}", uuid::Uuid::now_v7()),
            project_id: project,
            alert_fingerprint: crate::incident::alert_fingerprint(&alert).unwrap(),
            trend_digest,
            assessment_ids: Vec::new(),
            alert_policy,
            observed_at_unix_seconds: 10,
            alert,
            incident_id: None,
        };
        store.record_alert_observation(&observation).unwrap();
        let policy = crate::notification::NotificationPolicy {
            enabled: true,
            minimum_severity: crate::alerts::QualityAlertSeverity::Warning,
            destinations: vec![crate::notification::NotificationDestination {
                id: "dst_requeue".to_owned(),
                channel: "webhook".to_owned(),
                endpoint_ref: "secret://delivery/requeue".to_owned(),
                enabled: true,
            }],
        };
        let intents =
            crate::notification::plan_notification_intents(&observation, &policy).unwrap();
        store.enqueue_notification_intents(&intents, 10).unwrap();
        let claim = store
            .claim_notification_delivery("worker-a", 10, 30)
            .unwrap()
            .unwrap();
        store
            .complete_notification_delivery(
                &claim,
                crate::notification::NotificationDeliveryOutcome::PermanentFailure {
                    message: "adapter_permanent:rejected".to_owned(),
                },
                11,
                None,
            )
            .unwrap();

        let event_id = format!("nre_{}", uuid::Uuid::now_v7());
        let event = store
            .requeue_dead_letter_notification(
                &intents[0].intent_id,
                &event_id,
                "operator",
                "Provider configuration was corrected",
                20,
            )
            .unwrap();
        assert_eq!(event.prior_attempt_count, 1);
        assert_eq!(
            store
                .requeue_dead_letter_notification(
                    &intents[0].intent_id,
                    &event_id,
                    "operator",
                    "Provider configuration was corrected",
                    20
                )
                .unwrap(),
            event
        );
        assert!(
            store
                .requeue_dead_letter_notification(
                    &intents[0].intent_id,
                    &event_id,
                    "operator",
                    "different reason",
                    20
                )
                .is_err()
        );
        assert_eq!(
            store
                .list_notification_requeue_events(&intents[0].intent_id)
                .unwrap(),
            vec![event]
        );
        let summary = store
            .list_notification_outbox(&observation.project_id, 10)
            .unwrap();
        assert_eq!(summary[0].status, "pending");
        assert_eq!(summary[0].attempt_count, 1);
        assert_eq!(summary[0].next_attempt_at_unix_seconds, 20);
        let history = store
            .list_notification_delivery_history(&intents[0].intent_id)
            .unwrap();
        assert_eq!(history.len(), 1);
        assert!(matches!(
            &history[0].completion.as_ref().unwrap().outcome,
            crate::notification::NotificationDeliveryOutcome::PermanentFailure { .. }
        ));
        let next_claim = store
            .claim_notification_delivery("worker-b", 20, 30)
            .unwrap()
            .unwrap();
        assert_eq!(next_claim.attempt_number, 2);
        let review_target = store
            .list_notification_delivery_history(&intents[0].intent_id)
            .unwrap()
            .into_iter()
            .find(|entry| entry.start.attempt_number == 2)
            .unwrap()
            .start;
        let review_id = format!("nrv_{}", uuid::Uuid::now_v7());
        let review = store
            .record_notification_review_event(crate::notification::NotificationReviewRequest {
                intent_id: intents[0].intent_id.clone(),
                start_id: review_target.start_id.clone(),
                attempt_number: 2,
                event_id: review_id.clone(),
                decision: crate::notification::NotificationReviewDecision::RetryApproved,
                actor: "operator".to_owned(),
                reason: "Provider configuration was corrected and retry is approved".to_owned(),
                recorded_at_unix_seconds: 21,
            })
            .unwrap();
        assert_eq!(
            store
                .record_notification_review_event(crate::notification::NotificationReviewRequest {
                    intent_id: intents[0].intent_id.clone(),
                    start_id: review_target.start_id.clone(),
                    attempt_number: 2,
                    event_id: review_id.clone(),
                    decision: crate::notification::NotificationReviewDecision::RetryApproved,
                    actor: "operator".to_owned(),
                    reason: "Provider configuration was corrected and retry is approved".to_owned(),
                    recorded_at_unix_seconds: 21,
                })
                .unwrap(),
            review
        );
        assert!(
            store
                .record_notification_review_event(crate::notification::NotificationReviewRequest {
                    intent_id: intents[0].intent_id.clone(),
                    start_id: review_target.start_id.clone(),
                    attempt_number: 2,
                    event_id: review_id.clone(),
                    decision: crate::notification::NotificationReviewDecision::Resolved,
                    actor: "operator".to_owned(),
                    reason: "conflicting reuse".to_owned(),
                    recorded_at_unix_seconds: 21,
                })
                .is_err()
        );
        assert!(
            store
                .record_notification_review_event(crate::notification::NotificationReviewRequest {
                    intent_id: intents[0].intent_id.clone(),
                    start_id: "nst_018f1f2a-7b3c-7abc-8def-0123456789ab".to_owned(),
                    attempt_number: 99,
                    event_id: format!("nrv_{}", uuid::Uuid::now_v7()),
                    decision: crate::notification::NotificationReviewDecision::Investigating,
                    actor: "operator".to_owned(),
                    reason: "invalid target".to_owned(),
                    recorded_at_unix_seconds: 21,
                })
                .is_err()
        );
        assert_eq!(
            store
                .list_notification_review_events(&intents[0].intent_id)
                .unwrap(),
            vec![review]
        );
        let reviewed_outbox = store
            .list_notification_outbox(&observation.project_id, 10)
            .unwrap();
        assert_eq!(reviewed_outbox[0].status, "leased");
        assert_eq!(reviewed_outbox[0].attempt_count, 2);
        assert!(
            store
                .connection
                .execute(
                    "UPDATE notification_review_events SET reason = 'tampered' WHERE event_id = ?1",
                    params![review_id],
                )
                .is_err()
        );
        assert!(
            store
                .connection
                .execute(
                    "DELETE FROM notification_review_events WHERE event_id = ?1",
                    params![review_id],
                )
                .is_err()
        );
        assert!(
            store
                .connection
                .execute(
                    "DELETE FROM notification_requeue_events WHERE event_id = ?1",
                    params![event_id],
                )
                .is_err()
        );
    }
}
