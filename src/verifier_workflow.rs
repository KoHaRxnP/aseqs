//! End-to-end verifier workflow bound to an immutable CAS materialization.
//!
//! This workflow reconstructs the requested revision into a private temporary
//! directory and invokes the verifier there. It does not provide OS sandboxing:
//! verifier processes retain the host user's filesystem and network permissions.

use std::{collections::BTreeSet, fs, path::PathBuf};

use serde::Serialize;
use thiserror::Error;

use crate::{
    artifact_store::ArtifactStore,
    canonical::ContentDigest,
    domain::{
        Evidence, EvidenceOutcome, IndependenceLevel, ProjectId, RevisionId, validate_prefixed_uuid,
    },
    materialization_reader::{
        MaterializationReconstructionError, reconstruct_source_materialization,
    },
    source_materialization::{SourceMaterializationError, load_verified_materialization},
    storage::{SqliteStore, StoreError, VerifierPlanInvocationBinding},
    verifier::{VerifierError, VerifierExecution, VerifierOutcome, VerifierSpec, execute_verifier},
};

#[derive(Debug, Error)]
pub enum VerifierWorkflowError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Reconstruction(#[from] MaterializationReconstructionError),
    #[error(transparent)]
    Verifier(#[from] VerifierError),
    #[error("revision has no verified captured source identity")]
    MissingSourceIdentity,
    #[error("revision has no immutable source materialization")]
    MissingMaterialization,
    #[error("immutable source materialization does not match the captured source identity")]
    SourceMaterializationMismatch,
    #[error(transparent)]
    SourceMaterialization(#[from] SourceMaterializationError),
    #[error("verifier executable must be an absolute path to an existing file")]
    InvalidExecutable,
    #[error("verifier invocation activity, obligation, or supersession scope is invalid")]
    InvalidInvocationScope,
    #[error("temporary verifier workspace could not be created: {0}")]
    Io(#[from] std::io::Error),
}

/// Result of a materialization-bound verifier invocation and its persisted Evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifierWorkflowResult {
    pub execution: VerifierExecution,
    pub evidence_id: String,
    pub evidence_payload_digest: ContentDigest,
}

/// Owns a private temporary parent directory and removes it on drop.
struct TemporaryVerifierWorkspace {
    root: PathBuf,
}

impl TemporaryVerifierWorkspace {
    fn create() -> Result<Self, std::io::Error> {
        let root = std::env::temp_dir().join(format!("aseqs-verifier-{}", uuid::Uuid::now_v7()));
        fs::create_dir(&root)?;
        #[cfg(unix)]
        if let Err(error) = {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        } {
            let _ = fs::remove_dir_all(&root);
            return Err(error);
        }
        Ok(Self { root })
    }

    fn source_path(&self) -> PathBuf {
        self.root.join("source")
    }
}

impl Drop for TemporaryVerifierWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Reconstruct and execute a verifier against the exact immutable revision
/// materialization registered in SQLite, then atomically persist its Evidence.
///
/// The executable must be an absolute path. Relative executable lookup is
/// rejected so it cannot accidentally resolve inside the source tree. This
/// binds the process working directory to a fresh CAS-only reconstruction, but
/// does not sandbox the verifier process.
#[allow(clippy::too_many_arguments)]
pub fn execute_verifier_for_revision(
    store: &mut SqliteStore,
    artifacts: &ArtifactStore,
    spec: &VerifierSpec,
    project_id: &ProjectId,
    revision_id: &RevisionId,
    activity_id: impl Into<String>,
    obligation_ids: Vec<String>,
    supersedes: Option<String>,
    supersession_reason: Option<String>,
) -> Result<VerifierWorkflowResult, VerifierWorkflowError> {
    execute_verifier_for_revision_inner(
        store,
        artifacts,
        spec,
        project_id,
        revision_id,
        activity_id,
        obligation_ids,
        supersedes,
        supersession_reason,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_verifier_for_plan_invocation(
    store: &mut SqliteStore,
    artifacts: &ArtifactStore,
    spec: &VerifierSpec,
    project_id: &ProjectId,
    revision_id: &RevisionId,
    activity_id: impl Into<String>,
    obligation_ids: Vec<String>,
    supersedes: Option<String>,
    supersession_reason: Option<String>,
    binding: VerifierPlanInvocationBinding,
) -> Result<VerifierWorkflowResult, VerifierWorkflowError> {
    execute_verifier_for_revision_inner(
        store,
        artifacts,
        spec,
        project_id,
        revision_id,
        activity_id,
        obligation_ids,
        supersedes,
        supersession_reason,
        Some(binding),
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_verifier_for_revision_inner(
    store: &mut SqliteStore,
    artifacts: &ArtifactStore,
    spec: &VerifierSpec,
    project_id: &ProjectId,
    revision_id: &RevisionId,
    activity_id: impl Into<String>,
    obligation_ids: Vec<String>,
    supersedes: Option<String>,
    supersession_reason: Option<String>,
    plan_binding: Option<VerifierPlanInvocationBinding>,
) -> Result<VerifierWorkflowResult, VerifierWorkflowError> {
    spec.validate()?;
    let activity_id = activity_id.into();
    if validate_prefixed_uuid(&activity_id, "act").is_err() {
        return Err(VerifierWorkflowError::InvalidInvocationScope);
    }
    let mut unique_obligations = BTreeSet::new();
    for obligation_id in &obligation_ids {
        if !["req", "cst", "asm"]
            .iter()
            .any(|prefix| validate_prefixed_uuid(obligation_id, prefix).is_ok())
            || !unique_obligations.insert(obligation_id)
        {
            return Err(VerifierWorkflowError::InvalidInvocationScope);
        }
    }
    match (&supersedes, &supersession_reason) {
        (None, None) => {}
        (Some(previous), Some(reason))
            if validate_prefixed_uuid(previous, "evd").is_ok() && !reason.trim().is_empty() => {}
        _ => return Err(VerifierWorkflowError::InvalidInvocationScope),
    }
    if !spec.executable.is_absolute() {
        return Err(VerifierWorkflowError::InvalidExecutable);
    }
    let executable = spec
        .executable
        .canonicalize()
        .map_err(|_| VerifierWorkflowError::InvalidExecutable)?;
    if !executable.is_file() {
        return Err(VerifierWorkflowError::InvalidExecutable);
    }

    let captured_source = store
        .load_revision_source(project_id, revision_id)?
        .ok_or(VerifierWorkflowError::MissingSourceIdentity)?;
    let materialization_digest = store
        .load_revision_materialization_digest(project_id, revision_id)?
        .ok_or(VerifierWorkflowError::MissingMaterialization)?;
    let manifest = load_verified_materialization(artifacts, &materialization_digest)?;
    if manifest.head_commit != captured_source.source.head_commit
        || manifest.workspace_digest != captured_source.source.workspace_digest
    {
        return Err(VerifierWorkflowError::SourceMaterializationMismatch);
    }

    let workspace = TemporaryVerifierWorkspace::create()?;
    let source_path = workspace.source_path();
    reconstruct_source_materialization(artifacts, &materialization_digest, &source_path)?;

    let mut resolved_spec = spec.clone();
    resolved_spec.executable = executable;
    resolved_spec.limitations.push(
        "verifier process is not sandboxed and retains host-user filesystem and network permissions"
            .to_owned(),
    );
    resolved_spec
        .limitations
        .push("reconstructed source tree is writable during verifier execution".to_owned());
    let mut execution = execute_verifier(
        artifacts,
        &resolved_spec,
        &source_path,
        project_id,
        revision_id,
        &materialization_digest,
    )?;
    // Bind the exact activity and obligation scope into the canonical execution
    // payload before it is persisted and hashed. Evidence is derived from these
    // fields below, so the normal workflow cannot silently relabel an execution.
    execution.activity_id = activity_id;
    execution.obligation_ids = obligation_ids.clone();

    // The source tree is no longer needed after the child exits.
    drop(workspace);

    let outcome = match execution.outcome {
        VerifierOutcome::Passed => EvidenceOutcome::Passed,
        VerifierOutcome::Failed => EvidenceOutcome::Failed,
        VerifierOutcome::TimedOut | VerifierOutcome::SpawnError => EvidenceOutcome::Inconclusive,
    };
    let evidence = Evidence {
        id: format!("evd_{}", uuid::Uuid::now_v7()),
        project_id: project_id.clone(),
        revision_id: Some(revision_id.clone()),
        activity_id: execution.activity_id.clone(),
        outcome,
        independence: IndependenceLevel::ExternalTool,
        obligation_ids: execution.obligation_ids.clone(),
        revision_is_known: true,
        supersedes,
        supersession_reason,
    };
    let result = if let Some(binding) = plan_binding {
        let workflow_payload = serde_json::json!({
            "state": "completed",
            "workflow": {
                "execution": execution,
                "evidence_id": evidence.id,
                "evidence_payload_digest": crate::canonical::canonical_digest(&execution)
                    .map_err(StoreError::from)?
            }
        });
        let digest = store.append_verifier_execution_evidence_for_plan(
            artifacts,
            &execution,
            &evidence,
            &binding,
            &workflow_payload,
        )?;
        VerifierWorkflowResult {
            execution,
            evidence_id: evidence.id,
            evidence_payload_digest: digest,
        }
    } else {
        let digest = store.append_verifier_execution_evidence(artifacts, &execution, &evidence)?;
        VerifierWorkflowResult {
            execution,
            evidence_id: evidence.id,
            evidence_payload_digest: digest,
        }
    };
    Ok(result)
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeMap;

    use crate::{
        canonical::canonical_digest,
        source::SourceSnapshot,
        source_materialization::{
            SOURCE_MATERIALIZATION_SCHEMA_VERSION, SourceMaterializationManifest,
        },
        storage::SqliteStore,
    };

    use super::*;

    #[test]
    fn workflow_executes_against_registered_cas_materialization_and_persists_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::open(directory.path().join("cas")).unwrap();
        let mut store = SqliteStore::open_in_memory().unwrap();
        let project = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
        let revision = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
        store.create_project(&project).unwrap();

        let source = SourceSnapshot {
            git_root: directory.path().display().to_string(),
            head_commit: "c".repeat(40),
            dirty: false,
            entry_count: 0,
            unresolved_lfs_pointer_count: 0,
            workspace_digest: canonical_digest(&serde_json::json!({"source": "workflow-test"}))
                .unwrap(),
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
                &artifacts,
                &project,
                &revision,
                &source,
                &manifest_digest,
            )
            .unwrap();

        let spec = VerifierSpec {
            id: "test.materialized".to_owned(),
            version: "1.0.0".to_owned(),
            executable: PathBuf::from("/bin/sh"),
            arguments: vec!["-c".to_owned(), "test -d .".to_owned()],
            environment: BTreeMap::new(),
            timeout_ms: 5_000,
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
            scope: "verify reconstructed source directory".to_owned(),
            limitations: vec!["workflow integration test".to_owned()],
        };
        let result = execute_verifier_for_revision(
            &mut store,
            &artifacts,
            &spec,
            &project,
            &revision,
            format!("act_{}", uuid::Uuid::now_v7()),
            vec![format!("req_{}", uuid::Uuid::now_v7())],
            None,
            None,
        )
        .unwrap();

        assert_eq!(result.execution.outcome, VerifierOutcome::Passed);
        assert!(!result.execution.activity_id.is_empty());
        assert_eq!(result.execution.obligation_ids.len(), 1);
        let loaded = store
            .load_verified_verifier_execution(&artifacts, &result.evidence_id)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.execution, result.execution);
        assert_eq!(loaded.payload_digest, result.evidence_payload_digest);
        let persisted_evidence = store.load_evidence(&project).unwrap();
        let persisted_evidence = persisted_evidence
            .iter()
            .find(|item| item.id == result.evidence_id)
            .unwrap();
        assert_eq!(persisted_evidence.activity_id, loaded.execution.activity_id);
        assert_eq!(
            persisted_evidence.obligation_ids,
            loaded.execution.obligation_ids
        );
        let mut relabeled_activity = (*persisted_evidence).clone();
        relabeled_activity.id = format!("evd_{}", uuid::Uuid::now_v7());
        relabeled_activity.activity_id = format!("act_{}", uuid::Uuid::now_v7());
        assert!(matches!(
            store.append_verifier_execution_evidence(
                &artifacts,
                &loaded.execution,
                &relabeled_activity
            ),
            Err(StoreError::VerifierEvidenceMismatch(_))
        ));
        let mut relabeled_obligations = (*persisted_evidence).clone();
        relabeled_obligations.id = format!("evd_{}", uuid::Uuid::now_v7());
        relabeled_obligations.obligation_ids = vec![format!("req_{}", uuid::Uuid::now_v7())];
        assert!(matches!(
            store.append_verifier_execution_evidence(
                &artifacts,
                &loaded.execution,
                &relabeled_obligations
            ),
            Err(StoreError::VerifierEvidenceMismatch(_))
        ));
    }
}
