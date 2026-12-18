use std::{collections::BTreeMap, path::Path, time::Duration};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    artifact_store::{ArtifactInventoryIntegrity, ArtifactStore, ArtifactStoreError},
    canonical::{CanonicalizationError, ContentDigest, canonical_digest, canonical_json},
    domain::{
        Evidence, EvidenceSetError, IdentifierError, ProjectId, RevisionId, validate_evidence_set,
        validate_prefixed_uuid,
    },
    evaluator::{
        Assessment, EvaluationError, assessment_digest, assessment_input_digest, evaluate,
    },
    policy::{Policy, PolicyError},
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
];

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
    #[error("stored evidence digest does not match its payload: {0}")]
    EvidenceDigestMismatch(String),
    #[error("stored policy digest does not match its payload: {0}")]
    PolicyDigestMismatch(String),
    #[error("stored policy identity does not match its row: {0}")]
    PolicyIdentityMismatch(String),
    #[error("stored assessment identity does not match its row: {0}")]
    AssessmentIdentityMismatch(String),
    #[error("stored assessment input digest does not match its inputs: {0}")]
    InputDigestMismatch(String),
    #[error("invalid storage input: {0}")]
    InvalidInput(&'static str),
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

/// Result of executing one approval-ledger entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactGcApprovalExecutionStatus {
    UnknownApproval,
    Completed,
    Revoked,
    Expired,
    NotEligible,
    CandidateRecordingFailed,
    AuthorizationFailed,
    CollectionFailed,
}

/// Execution outcome linked back to its durable approval identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGcApprovalExecutionEntry {
    pub approval_id: String,
    pub digest: Option<ContentDigest>,
    pub status: ArtifactGcApprovalExecutionStatus,
    pub detail: Option<String>,
    pub execution: Option<ArtifactGcExecutionEntry>,
}

/// Batch result for ledger-authorized artifact collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGcApprovalExecutionReport {
    pub requested_approvals: usize,
    pub entries: Vec<ArtifactGcApprovalExecutionEntry>,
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
pub struct StoredAssessment {
    pub id: String,
    pub policy_digest: ContentDigest,
    pub input_digest: ContentDigest,
    pub output_digest: ContentDigest,
    pub assessment: Assessment,
}

/// Local transactional persistence. Domain records are append-only; corrections
/// are represented by new evidence rows linked through supersedes.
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
                let candidate_recording = if let Some((
                    approval_id,
                    plan_digest,
                    candidate_digest,
                )) = approval_context
                {
                    self.record_artifact_retirement_candidate_with_approval(
                        artifacts,
                        digest,
                        cutoff_unix_seconds,
                        recorded_at_unix_seconds,
                        reason,
                        approval_id,
                        plan_digest,
                        candidate_digest,
                    )
                } else {
                    self.record_artifact_retirement_candidate(
                        artifacts,
                        digest,
                        cutoff_unix_seconds,
                        recorded_at_unix_seconds,
                        reason,
                    )
                };
                match candidate_recording {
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

            let collection = if let Some((approval_id, plan_digest, candidate_digest)) =
                approval_context
            {
                self.collect_authorized_artifact_with_approval(
                    artifacts,
                    digest,
                    recorded_at_unix_seconds,
                    reason,
                    approval_id,
                    plan_digest,
                    candidate_digest,
                )
            } else {
                self.collect_authorized_artifact(
                    artifacts,
                    digest,
                    recorded_at_unix_seconds,
                    reason,
                )
            };
            match collection {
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

    /// Execute only active, unexpired approvals from the durable approval ledger.
    ///
    /// The exact plan and candidate snapshots are checked again inside the
    /// collection path. A changed inventory, newly attached reference, revoked
    /// approval, or expired approval cannot authorize deletion.
    pub fn execute_ledger_approved_artifact_gc(
        &mut self,
        artifacts: &ArtifactStore,
        approval_ids: &[String],
        recorded_at_unix_seconds: u64,
        reason: &str,
    ) -> Result<ArtifactGcApprovalExecutionReport, StoreError> {
        if reason.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "garbage collection reason must not be empty",
            ));
        }
        let mut unique = std::collections::BTreeSet::new();
        if approval_ids.iter().any(|id| !unique.insert(id.clone())) {
            return Err(StoreError::InvalidInput(
                "approval identifiers must be unique",
            ));
        }
        let mut report = ArtifactGcApprovalExecutionReport {
            requested_approvals: approval_ids.len(),
            entries: Vec::new(),
        };
        for approval_id in approval_ids {
            validate_prefixed_uuid(approval_id, "apr")?;
            let history = self.load_artifact_gc_approval_events(approval_id)?;
            let Some(approval) = history.first() else {
                report.entries.push(ArtifactGcApprovalExecutionEntry {
                    approval_id: approval_id.clone(),
                    digest: None,
                    status: ArtifactGcApprovalExecutionStatus::UnknownApproval,
                    detail: Some("approval does not exist".to_owned()),
                    execution: None,
                });
                continue;
            };
            let latest = history.last().expect("nonempty approval history");
            let status = if latest.action == ArtifactGcApprovalAction::Revoked {
                Some(ArtifactGcApprovalExecutionStatus::Revoked)
            } else if approval.expires_at_unix_seconds
                .is_some_and(|expiry| recorded_at_unix_seconds > expiry)
            {
                Some(ArtifactGcApprovalExecutionStatus::Expired)
            } else {
                None
            };
            if let Some(status) = status {
                report.entries.push(ArtifactGcApprovalExecutionEntry {
                    approval_id: approval_id.clone(),
                    digest: Some(approval.digest.clone()),
                    status,
                    detail: None,
                    execution: None,
                });
                continue;
            }

            let execution_report = self.execute_approved_artifact_gc_with_snapshot(
                artifacts,
                std::slice::from_ref(&approval.digest),
                approval.cutoff_unix_seconds,
                recorded_at_unix_seconds,
                reason,
                Some(&approval.plan_digest),
                Some(&approval.candidate_digest),
                Some((
                    approval_id.as_str(),
                    &approval.plan_digest,
                    &approval.candidate_digest,
                )),
            )?;
            let execution = execution_report.entries.into_iter().next();
            let status = match execution.as_ref().map(|entry| entry.status) {
                Some(ArtifactGcExecutionStatus::Completed) => {
                    ArtifactGcApprovalExecutionStatus::Completed
                }
                Some(ArtifactGcExecutionStatus::CandidateRecordingFailed) => {
                    ArtifactGcApprovalExecutionStatus::CandidateRecordingFailed
                }
                Some(ArtifactGcExecutionStatus::AuthorizationFailed) => {
                    ArtifactGcApprovalExecutionStatus::AuthorizationFailed
                }
                Some(ArtifactGcExecutionStatus::CollectionFailed) => {
                    ArtifactGcApprovalExecutionStatus::CollectionFailed
                }
                _ => ArtifactGcApprovalExecutionStatus::NotEligible,
            };
            let detail = execution.as_ref().and_then(|entry| entry.detail.clone());
            report.entries.push(ArtifactGcApprovalExecutionEntry {
                approval_id: approval_id.clone(),
                digest: Some(approval.digest.clone()),
                status,
                detail,
                execution,
            });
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
            || history.last().map(|event| event.action)
                != Some(ArtifactGcApprovalAction::Approved)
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
        let latest_retirement_state: Option<String> = tx
            .query_row(
                "SELECT state FROM artifact_retirement_events
                 WHERE digest = ?1 ORDER BY inserted_sequence DESC LIMIT 1",
                params![original.digest.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if latest_retirement_state.as_deref().is_some_and(|state| {
            matches!(
                state,
                "candidate_recorded" | "deletion_authorized" | "deletion_completed"
            )
        }) {
            return Err(StoreError::InvalidInput(
                "approval cannot be revoked while artifact retirement is active or completed",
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
        self.record_artifact_retirement_candidate_inner(
            artifacts,
            digest,
            cutoff_unix_seconds,
            recorded_at_unix_seconds,
            reason,
            None,
        )
    }

    fn record_artifact_retirement_candidate_with_approval(
        &mut self,
        artifacts: &ArtifactStore,
        digest: &ContentDigest,
        cutoff_unix_seconds: u64,
        recorded_at_unix_seconds: u64,
        reason: &str,
        approval_id: &str,
        plan_digest: &ContentDigest,
        candidate_digest: &ContentDigest,
    ) -> Result<ArtifactRetirementEvent, StoreError> {
        self.record_artifact_retirement_candidate_inner(
            artifacts,
            digest,
            cutoff_unix_seconds,
            recorded_at_unix_seconds,
            reason,
            Some((approval_id, plan_digest, candidate_digest)),
        )
    }

    fn record_artifact_retirement_candidate_inner(
        &mut self,
        artifacts: &ArtifactStore,
        digest: &ContentDigest,
        cutoff_unix_seconds: u64,
        recorded_at_unix_seconds: u64,
        reason: &str,
        approval_context: Option<(&str, &ContentDigest, &ContentDigest)>,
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
        let metadata_present: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM artifact_objects WHERE digest = ?1)",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        let references_before_insert: i64 = tx.query_row(
            "SELECT COUNT(*) FROM evidence_artifacts WHERE digest = ?1",
            params![digest.as_str()],
            |row| row.get(0),
        )?;
        if let Some((approval_id, expected_plan_digest, expected_candidate_digest)) =
            approval_context
        {
            validate_prefixed_uuid(approval_id, "apr")?;
            let latest: Option<(String, String, String, i64, Option<i64>)> = tx
                .query_row(
                    "SELECT action, digest, plan_digest, cutoff_unix_seconds,
                            expires_at_unix_seconds
                     FROM artifact_gc_approval_events
                     WHERE approval_id = ?1 ORDER BY inserted_sequence DESC LIMIT 1",
                    params![approval_id],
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
            let Some((action, approved_digest, plan_value, approved_cutoff, expiry)) = latest
            else {
                return Err(StoreError::InvalidInput(
                    "approval disappeared before retirement candidate recording",
                ));
            };
            let expiry = expiry
                .map(u64::try_from)
                .transpose()
                .map_err(|_| StoreError::InvalidInput("negative approval expiry"))?;
            let raw_digest = digest
                .as_str()
                .strip_prefix("sha256:")
                .ok_or(StoreError::InvalidInput("invalid artifact digest"))?;
            let candidate = ArtifactGcCandidate {
                digest: digest.clone(),
                path: format!("sha256/{}/{}", &raw_digest[..2], &raw_digest[2..]),
                size_bytes,
                modified_unix_seconds: modified,
                reference_count: u64::try_from(references_before_insert)
                    .map_err(|_| StoreError::InvalidInput("negative artifact reference count"))?,
                database_metadata_present: metadata_present,
            };
            if action != "approved"
                || approved_digest != digest.as_str()
                || plan_value != expected_plan_digest.as_str()
                || u64::try_from(approved_cutoff).ok() != Some(cutoff_unix_seconds)
                || expiry.is_some_and(|value| recorded_at_unix_seconds > value)
                || canonical_digest(&candidate)? != *expected_candidate_digest
            {
                return Err(StoreError::InvalidInput(
                    "approval is revoked, expired, or candidate changed before retirement",
                ));
            }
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
        self.collect_authorized_artifact_inner(
            artifacts,
            digest,
            recorded_at_unix_seconds,
            reason,
            None,
        )
    }

    fn collect_authorized_artifact_with_approval(
        &mut self,
        artifacts: &ArtifactStore,
        digest: &ContentDigest,
        recorded_at_unix_seconds: u64,
        reason: &str,
        approval_id: &str,
        plan_digest: &ContentDigest,
        candidate_digest: &ContentDigest,
    ) -> Result<ArtifactRetirementEvent, StoreError> {
        self.collect_authorized_artifact_inner(
            artifacts,
            digest,
            recorded_at_unix_seconds,
            reason,
            Some((approval_id, plan_digest, candidate_digest)),
        )
    }

    fn collect_authorized_artifact_inner(
        &mut self,
        artifacts: &ArtifactStore,
        digest: &ContentDigest,
        recorded_at_unix_seconds: u64,
        reason: &str,
        approval_context: Option<(&str, &ContentDigest, &ContentDigest)>,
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

        if let Some((approval_id, expected_plan_digest, expected_candidate_digest)) =
            approval_context
        {
            validate_prefixed_uuid(approval_id, "apr")?;
            let latest: Option<(String, String, String, String, i64, Option<i64>)> = tx
                .query_row(
                    "SELECT action, digest, plan_digest, candidate_digest, cutoff_unix_seconds,
                            expires_at_unix_seconds
                     FROM artifact_gc_approval_events
                     WHERE approval_id = ?1
                     ORDER BY inserted_sequence DESC LIMIT 1",
                    params![approval_id],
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
            let Some((action, approved_digest, plan_value, candidate_value, approved_cutoff, expiry)) =
                latest
            else {
                return Err(StoreError::InvalidInput(
                    "approval disappeared before physical collection",
                ));
            };
            let expiry = expiry
                .map(u64::try_from)
                .transpose()
                .map_err(|_| StoreError::InvalidInput("negative approval expiry"))?;
            if action != "approved"
                || approved_digest != digest.as_str()
                || plan_value != expected_plan_digest.as_str()
                || candidate_value != expected_candidate_digest.as_str()
                || u64::try_from(approved_cutoff).ok() != Some(cutoff_unix_seconds)
                || expiry.is_some_and(|value| recorded_at_unix_seconds > value)
            {
                return Err(StoreError::InvalidInput(
                    "approval is revoked, expired, or does not match the authorized artifact",
                ));
            }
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

        let current_size = artifacts.size_if_present_with_lock(&lifecycle, digest)?;
        if let Some((_, _, expected_candidate_digest)) = approval_context {
            let current_size = current_size.ok_or(StoreError::InvalidInput(
                "approved artifact disappeared before ledger-authorized collection",
            ))?;
            artifacts.verify_with_lock(&lifecycle, digest)?;
            let modified_unix_seconds =
                artifacts.modified_unix_seconds_with_lock(&lifecycle, digest)?;
            let reference_count = u64::try_from(references)
                .map_err(|_| StoreError::InvalidInput("negative artifact reference count"))?;
            let raw_digest = digest
                .as_str()
                .strip_prefix("sha256:")
                .ok_or(StoreError::InvalidInput("invalid artifact digest"))?;
            let candidate = ArtifactGcCandidate {
                digest: digest.clone(),
                path: format!("sha256/{}/{}", &raw_digest[..2], &raw_digest[2..]),
                size_bytes: current_size,
                modified_unix_seconds,
                reference_count,
                database_metadata_present: true,
            };
            if canonical_digest(&candidate)? != *expected_candidate_digest {
                return Err(StoreError::InvalidInput(
                    "artifact candidate changed after approval",
                ));
            }
        }
        if let Some(current_size) = current_size {
            artifacts.verify_with_lock(&lifecycle, digest)?;
            if current_size != observed_size_bytes {
                return Err(StoreError::InvalidInput(
                    "artifact size changed after deletion authorization",
                ));
            }
            if let Err(removal_error) = artifacts.remove_with_lock(&lifecycle, digest) {
                if artifacts
                    .size_if_present_with_lock(&lifecycle, digest)?
                    .is_some()
                {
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
             JOIN artifact_objects ao ON ao.digest = ea.digest
             WHERE ea.evidence_id = ?1 ORDER BY ea.digest, ea.role",
        )?;
        let rows = statement.query_map(params![evidence_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut links = Vec::new();
        for row in rows {
            let (evidence_id, digest, size, role) = row?;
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

    /// Persist an assessment only when every input evidence record already exists unchanged.
    pub fn assess_and_store(
        &mut self,
        assessment_id: &str,
        policy: &Policy,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        evidence: &[Evidence],
    ) -> Result<StoredAssessment, StoreError> {
        validate_prefixed_uuid(assessment_id, "ast")?;
        policy.validate()?;
        let assessment = evaluate(policy, project_id, revision_id, evidence)?;
        let policy_digest = canonical_digest(policy)?;
        let input_digest = assessment_input_digest(policy, project_id, revision_id, evidence)?;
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
             (id, project_id, revision_id, policy_id, policy_digest, input_digest, output_digest, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                assessment_id, project_id.as_str(), revision_id.as_str(), policy.id,
                policy_digest.as_str(), input_digest.as_str(), output_digest.as_str(), assessment_json,
            ],
        )?;
        for item in evidence {
            tx.execute(
                "INSERT INTO assessment_evidence(assessment_id, evidence_id) VALUES (?1, ?2)",
                params![assessment_id, item.id],
            )?;
        }
        tx.commit()?;

        Ok(StoredAssessment {
            id: assessment_id.to_owned(),
            policy_digest,
            input_digest,
            output_digest,
            assessment,
        })
    }

    pub fn load_assessment(&self, assessment_id: &str) -> Result<StoredAssessment, StoreError> {
        let row = self
            .connection
            .query_row(
                "SELECT a.policy_id, a.policy_digest, a.input_digest, a.output_digest,
                    a.payload_json, p.payload_json, a.project_id, a.revision_id
             FROM assessments a
             JOIN policies p ON p.policy_id = a.policy_id AND p.digest = a.policy_digest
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
                    ))
                },
            )
            .optional()?
            .ok_or(StoreError::InvalidInput("assessment does not exist"))?;

        let assessment: Assessment = serde_json::from_str(&row.4)?;
        let policy: Policy = serde_json::from_str(&row.5)?;
        if policy.id != row.0 {
            return Err(StoreError::PolicyIdentityMismatch(assessment_id.to_owned()));
        }
        if assessment.project_id.as_str() != row.6 || assessment.revision_id.as_str() != row.7 {
            return Err(StoreError::AssessmentIdentityMismatch(
                assessment_id.to_owned(),
            ));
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
        let actual_input_digest = assessment_input_digest(
            &policy,
            &assessment.project_id,
            &assessment.revision_id,
            &evidence,
        )?;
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
            policy_digest: ContentDigest::parse(row.1)
                .map_err(|_| StoreError::InvalidInput("stored policy digest is invalid"))?,
            input_digest: ContentDigest::parse(row.2)
                .map_err(|_| StoreError::InvalidInput("stored input digest is invalid"))?,
            output_digest: ContentDigest::parse(row.3)
                .map_err(|_| StoreError::InvalidInput("stored output digest is invalid"))?,
            assessment,
        })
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
            if event.expires_at_unix_seconds.is_some() {
                return Err(StoreError::InvalidInput(
                    "revocation events must not define a new expiry",
                ));
            }
            let original: Option<(String, String, String, i64, i64)> = tx
                .query_row(
                    "SELECT digest, plan_digest, candidate_digest, cutoff_unix_seconds,
                            recorded_at_unix_seconds
                     FROM artifact_gc_approval_events
                     WHERE approval_id = ?1 AND action = 'approved'",
                    params![event.approval_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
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
    let mut events = Vec::new();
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

    #[test]
    fn migrations_are_applied_and_checksummed() {
        let store = SqliteStore::open_in_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), 5);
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
            assert_eq!(store.schema_version().unwrap(), 5);
            assert_eq!(
                store.load_evidence(&project_id).unwrap(),
                vec![expected_evidence]
            );
            assert_eq!(
                store.load_assessment(&assessment_id).unwrap(),
                expected_assessment
            );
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
    fn ledger_approved_gc_executes_only_active_snapshot_bound_approval() {
        let root =
            std::env::temp_dir().join(format!("aseqs-ledger-gc-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"ledger-authorized collection").unwrap();
        let plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
        let approval = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &plan,
                &digest,
                "operator",
                "Reviewed candidate and approved removal",
                1_800_000_000,
                Some(1_800_003_600),
            )
            .unwrap();

        let report = store
            .execute_ledger_approved_artifact_gc(
                &artifacts,
                std::slice::from_ref(&approval.approval_id),
                1_800_000_100,
                "Approved retention cleanup",
            )
            .unwrap();
        assert_eq!(report.requested_approvals, 1);
        assert_eq!(
            report.entries[0].status,
            ArtifactGcApprovalExecutionStatus::Completed
        );
        assert_eq!(report.entries[0].digest, Some(digest.clone()));
        assert!(!artifacts.object_path(&digest).unwrap().exists());
        assert_eq!(
            store.load_artifact_retirement_events(&digest).unwrap().len(),
            3
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ledger_gc_rejects_revoked_expired_and_stale_approvals() {
        let root =
            std::env::temp_dir().join(format!("aseqs-ledger-gc-reject-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();

        let revoked_digest = artifacts.put(b"revoked candidate").unwrap();
        let revoked_plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
        let revoked = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &revoked_plan,
                &revoked_digest,
                "operator",
                "Approve then revoke",
                100,
                None,
            )
            .unwrap();
        store
            .revoke_artifact_gc_approval(
                &revoked.approval_id,
                "operator",
                "Cancel deletion",
                101,
            )
            .unwrap();

        let expired_digest = artifacts.put(b"expired candidate").unwrap();
        let expired_plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
        let expired = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &expired_plan,
                &expired_digest,
                "operator",
                "Short-lived approval",
                100,
                Some(110),
            )
            .unwrap();

        let stale_digest = artifacts.put(b"stale candidate").unwrap();
        let stale_plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
        let stale = store
            .approve_artifact_gc_candidate(
                &artifacts,
                &stale_plan,
                &stale_digest,
                "operator",
                "Approval becomes stale when inventory changes",
                100,
                None,
            )
            .unwrap();
        let _new_object = artifacts.put(b"inventory changed after approval").unwrap();

        let report = store
            .execute_ledger_approved_artifact_gc(
                &artifacts,
                &[
                    revoked.approval_id.clone(),
                    expired.approval_id.clone(),
                    stale.approval_id.clone(),
                ],
                120,
                "Attempt to execute old approvals",
            )
            .unwrap();
        assert_eq!(
            report.entries[0].status,
            ArtifactGcApprovalExecutionStatus::Revoked
        );
        assert_eq!(
            report.entries[1].status,
            ArtifactGcApprovalExecutionStatus::Expired
        );
        assert_eq!(
            report.entries[2].status,
            ArtifactGcApprovalExecutionStatus::NotEligible
        );
        assert!(artifacts.object_path(&revoked_digest).unwrap().exists());
        assert!(artifacts.object_path(&expired_digest).unwrap().exists());
        assert!(artifacts.object_path(&stale_digest).unwrap().exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn gc_approval_is_snapshot_bound_append_only_and_revocable() {
        let root =
            std::env::temp_dir().join(format!("aseqs-gc-approval-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"approval ledger candidate").unwrap();
        let plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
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
                "Maintenance window cancelled",
                1_800_000_100,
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
    fn gc_approval_rejects_stale_plan_and_invalid_expiry() {
        let root =
            std::env::temp_dir().join(format!("aseqs-gc-stale-approval-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"first candidate").unwrap();
        let stale_plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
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
        let fresh_plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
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

        let eligible_plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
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
}    pub fn execute_approved_artifact_gc(
        &mut self,
        artifacts: &ArtifactStore,
        approved_digests: &[ContentDigest],
        cutoff_unix_seconds: u64,
        recorded_at_unix_seconds: u64,
        reason: &str,
    ) -> Result<ArtifactGcExecutionReport, StoreError> {
        self.execute_approved_artifact_gc_with_snapshot(
            artifacts,
            approved_digests,
            cutoff_unix_seconds,
            recorded_at_unix_seconds,
            reason,
            None,
            None,
            None,
        )
    }

    fn execute_approved_artifact_gc_with_snapshot(
        &mut self,
        artifacts: &ArtifactStore,
        approved_digests: &[ContentDigest],
        cutoff_unix_seconds: u64,
        recorded_at_unix_seconds: u64,
        reason: &str,
        expected_plan_digest: Option<&ContentDigest>,
        expected_candidate_digest: Option<&ContentDigest>,
        approval_context: Option<(&str, &ContentDigest, &ContentDigest)>,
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
        let current_plan_digest = canonical_digest(&plan)?;
        let plan_matches = expected_plan_digest
            .is_none_or(|expected| expected == &current_plan_digest);
        let eligible: std::collections::BTreeSet<String> = plan
            .candidates
            .iter()
            .filter(|candidate| {
                plan_matches
                    && (expected_candidate_digest.is_none()
                        || expected_candidate_digest
                            == canonical_digest(candidate).ok().as_ref())
            })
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

            let collection = if let Some((approval_id, plan_digest, candidate_digest)) =
                approval_context
            {
                self.collect_authorized_artifact_with_approval(
                    artifacts,
                    digest,
                    recorded_at_unix_seconds,
                    reason,
                    approval_id,
                    plan_digest,
                    candidate_digest,
                )
            } else {
                self.collect_authorized_artifact(
                    artifacts,
                    digest,
                    recorded_at_unix_seconds,
                    reason,
                )
            };
            match collection {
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

, inserted_sequence);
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
];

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
    #[error("stored evidence digest does not match its payload: {0}")]
    EvidenceDigestMismatch(String),
    #[error("stored policy digest does not match its payload: {0}")]
    PolicyDigestMismatch(String),
    #[error("stored policy identity does not match its row: {0}")]
    PolicyIdentityMismatch(String),
    #[error("stored assessment identity does not match its row: {0}")]
    AssessmentIdentityMismatch(String),
    #[error("stored assessment input digest does not match its inputs: {0}")]
    InputDigestMismatch(String),
    #[error("invalid storage input: {0}")]
    InvalidInput(&'static str),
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

/// Result of executing one approval-ledger entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactGcApprovalExecutionStatus {
    Completed,
    Revoked,
    Expired,
    NotEligible,
    CandidateRecordingFailed,
    AuthorizationFailed,
    CollectionFailed,
}

/// Execution outcome linked back to its durable approval identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGcApprovalExecutionEntry {
    pub approval_id: String,
    pub digest: ContentDigest,
    pub status: ArtifactGcApprovalExecutionStatus,
    pub detail: Option<String>,
    pub execution: Option<ArtifactGcExecutionEntry>,
}

/// Batch result for ledger-authorized artifact collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGcApprovalExecutionReport {
    pub requested_approvals: usize,
    pub entries: Vec<ArtifactGcApprovalExecutionEntry>,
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
pub struct StoredAssessment {
    pub id: String,
    pub policy_digest: ContentDigest,
    pub input_digest: ContentDigest,
    pub output_digest: ContentDigest,
    pub assessment: Assessment,
}

/// Local transactional persistence. Domain records are append-only; corrections
/// are represented by new evidence rows linked through supersedes.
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

    /// Execute only active, unexpired approvals from the durable approval ledger.
    ///
    /// The exact plan and candidate snapshots are checked again inside the
    /// collection path. A changed inventory, newly attached reference, revoked
    /// approval, or expired approval cannot authorize deletion.
    pub fn execute_ledger_approved_artifact_gc(
        &mut self,
        artifacts: &ArtifactStore,
        approval_ids: &[String],
        recorded_at_unix_seconds: u64,
        reason: &str,
    ) -> Result<ArtifactGcApprovalExecutionReport, StoreError> {
        if reason.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "garbage collection reason must not be empty",
            ));
        }
        let mut unique = std::collections::BTreeSet::new();
        if approval_ids.iter().any(|id| !unique.insert(id.clone())) {
            return Err(StoreError::InvalidInput(
                "approval identifiers must be unique",
            ));
        }
        let mut report = ArtifactGcApprovalExecutionReport {
            requested_approvals: approval_ids.len(),
            entries: Vec::new(),
        };
        for approval_id in approval_ids {
            validate_prefixed_uuid(approval_id, "apr")?;
            let history = self.load_artifact_gc_approval_events(approval_id)?;
            let Some(approval) = history.first() else {
                report.entries.push(ArtifactGcApprovalExecutionEntry {
                    approval_id: approval_id.clone(),
                    digest: ContentDigest::parse(format!("sha256:{}", "0".repeat(64)))
                        .expect("constant digest is valid"),
                    status: ArtifactGcApprovalExecutionStatus::NotEligible,
                    detail: Some("approval does not exist".to_owned()),
                    execution: None,
                });
                continue;
            };
            let latest = history.last().expect("nonempty approval history");
            let status = if latest.action == ArtifactGcApprovalAction::Revoked {
                Some(ArtifactGcApprovalExecutionStatus::Revoked)
            } else if approval.expires_at_unix_seconds
                .is_some_and(|expiry| recorded_at_unix_seconds > expiry)
            {
                Some(ArtifactGcApprovalExecutionStatus::Expired)
            } else {
                None
            };
            if let Some(status) = status {
                report.entries.push(ArtifactGcApprovalExecutionEntry {
                    approval_id: approval_id.clone(),
                    digest: approval.digest.clone(),
                    status,
                    detail: None,
                    execution: None,
                });
                continue;
            }

            let execution_report = self.execute_approved_artifact_gc_with_snapshot(
                artifacts,
                std::slice::from_ref(&approval.digest),
                approval.cutoff_unix_seconds,
                recorded_at_unix_seconds,
                reason,
                Some(&approval.plan_digest),
                Some(&approval.candidate_digest),
            )?;
            let execution = execution_report.entries.into_iter().next();
            let status = match execution.as_ref().map(|entry| entry.status) {
                Some(ArtifactGcExecutionStatus::Completed) => {
                    ArtifactGcApprovalExecutionStatus::Completed
                }
                Some(ArtifactGcExecutionStatus::CandidateRecordingFailed) => {
                    ArtifactGcApprovalExecutionStatus::CandidateRecordingFailed
                }
                Some(ArtifactGcExecutionStatus::AuthorizationFailed) => {
                    ArtifactGcApprovalExecutionStatus::AuthorizationFailed
                }
                Some(ArtifactGcExecutionStatus::CollectionFailed) => {
                    ArtifactGcApprovalExecutionStatus::CollectionFailed
                }
                _ => ArtifactGcApprovalExecutionStatus::NotEligible,
            };
            let detail = execution.as_ref().and_then(|entry| entry.detail.clone());
            report.entries.push(ArtifactGcApprovalExecutionEntry {
                approval_id: approval_id.clone(),
                digest: approval.digest.clone(),
                status,
                detail,
                execution,
            });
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
            || history.last().map(|event| event.action)
                != Some(ArtifactGcApprovalAction::Approved)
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

        if let Some(current_size) = artifacts.size_if_present_with_lock(&lifecycle, digest)? {
            if current_size != observed_size_bytes {
                return Err(StoreError::InvalidInput(
                    "artifact size changed after deletion authorization",
                ));
            }
            if let Err(removal_error) = artifacts.remove_with_lock(&lifecycle, digest) {
                if artifacts
                    .size_if_present_with_lock(&lifecycle, digest)?
                    .is_some()
                {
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
             JOIN artifact_objects ao ON ao.digest = ea.digest
             WHERE ea.evidence_id = ?1 ORDER BY ea.digest, ea.role",
        )?;
        let rows = statement.query_map(params![evidence_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut links = Vec::new();
        for row in rows {
            let (evidence_id, digest, size, role) = row?;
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

    /// Persist an assessment only when every input evidence record already exists unchanged.
    pub fn assess_and_store(
        &mut self,
        assessment_id: &str,
        policy: &Policy,
        project_id: &ProjectId,
        revision_id: &RevisionId,
        evidence: &[Evidence],
    ) -> Result<StoredAssessment, StoreError> {
        validate_prefixed_uuid(assessment_id, "ast")?;
        policy.validate()?;
        let assessment = evaluate(policy, project_id, revision_id, evidence)?;
        let policy_digest = canonical_digest(policy)?;
        let input_digest = assessment_input_digest(policy, project_id, revision_id, evidence)?;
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
             (id, project_id, revision_id, policy_id, policy_digest, input_digest, output_digest, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                assessment_id, project_id.as_str(), revision_id.as_str(), policy.id,
                policy_digest.as_str(), input_digest.as_str(), output_digest.as_str(), assessment_json,
            ],
        )?;
        for item in evidence {
            tx.execute(
                "INSERT INTO assessment_evidence(assessment_id, evidence_id) VALUES (?1, ?2)",
                params![assessment_id, item.id],
            )?;
        }
        tx.commit()?;

        Ok(StoredAssessment {
            id: assessment_id.to_owned(),
            policy_digest,
            input_digest,
            output_digest,
            assessment,
        })
    }

    pub fn load_assessment(&self, assessment_id: &str) -> Result<StoredAssessment, StoreError> {
        let row = self
            .connection
            .query_row(
                "SELECT a.policy_id, a.policy_digest, a.input_digest, a.output_digest,
                    a.payload_json, p.payload_json, a.project_id, a.revision_id
             FROM assessments a
             JOIN policies p ON p.policy_id = a.policy_id AND p.digest = a.policy_digest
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
                    ))
                },
            )
            .optional()?
            .ok_or(StoreError::InvalidInput("assessment does not exist"))?;

        let assessment: Assessment = serde_json::from_str(&row.4)?;
        let policy: Policy = serde_json::from_str(&row.5)?;
        if policy.id != row.0 {
            return Err(StoreError::PolicyIdentityMismatch(assessment_id.to_owned()));
        }
        if assessment.project_id.as_str() != row.6 || assessment.revision_id.as_str() != row.7 {
            return Err(StoreError::AssessmentIdentityMismatch(
                assessment_id.to_owned(),
            ));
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
        let actual_input_digest = assessment_input_digest(
            &policy,
            &assessment.project_id,
            &assessment.revision_id,
            &evidence,
        )?;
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
            policy_digest: ContentDigest::parse(row.1)
                .map_err(|_| StoreError::InvalidInput("stored policy digest is invalid"))?,
            input_digest: ContentDigest::parse(row.2)
                .map_err(|_| StoreError::InvalidInput("stored input digest is invalid"))?,
            output_digest: ContentDigest::parse(row.3)
                .map_err(|_| StoreError::InvalidInput("stored output digest is invalid"))?,
            assessment,
        })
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
            if event.expires_at_unix_seconds.is_some() {
                return Err(StoreError::InvalidInput(
                    "revocation events must not define a new expiry",
                ));
            }
            let original: Option<(String, String, String, i64, i64)> = tx
                .query_row(
                    "SELECT digest, plan_digest, candidate_digest, cutoff_unix_seconds,
                            recorded_at_unix_seconds
                     FROM artifact_gc_approval_events
                     WHERE approval_id = ?1 AND action = 'approved'",
                    params![event.approval_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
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
    let mut events = Vec::new();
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

    #[test]
    fn migrations_are_applied_and_checksummed() {
        let store = SqliteStore::open_in_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), 5);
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
            assert_eq!(store.schema_version().unwrap(), 5);
            assert_eq!(
                store.load_evidence(&project_id).unwrap(),
                vec![expected_evidence]
            );
            assert_eq!(
                store.load_assessment(&assessment_id).unwrap(),
                expected_assessment
            );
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
        let root =
            std::env::temp_dir().join(format!("aseqs-gc-approval-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"approval ledger candidate").unwrap();
        let plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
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
                "Maintenance window cancelled",
                1_800_000_100,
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
    fn gc_approval_rejects_stale_plan_and_invalid_expiry() {
        let root =
            std::env::temp_dir().join(format!("aseqs-gc-stale-approval-{}", uuid::Uuid::now_v7()));
        let artifacts = ArtifactStore::open(&root).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let digest = artifacts.put(b"first candidate").unwrap();
        let stale_plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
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
        let fresh_plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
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

        let eligible_plan = store.plan_artifact_gc(&artifacts, u64::MAX).unwrap();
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
}
