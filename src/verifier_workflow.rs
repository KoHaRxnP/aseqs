//! End-to-end verifier workflow bound to an immutable CAS materialization.
//!
//! This workflow reconstructs the requested revision into a private temporary
//! directory and invokes the verifier there. It does not provide OS sandboxing:
//! verifier processes retain the host user's filesystem and network permissions.

use std::{
    fs,
    path::PathBuf,
};

use thiserror::Error;

use crate::{
    artifact_store::{ArtifactStore, ArtifactStoreError},
    domain::{Evidence, EvidenceOutcome, IndependenceLevel, ProjectId, RevisionId},
    materialization_reader::{MaterializationReconstructionError, reconstruct_source_materialization},
    storage::{SqliteStore, StoreError},
    verifier::{VerifierError, VerifierExecution, VerifierOutcome, VerifierSpec, execute_verifier},
};

#[derive(Debug, Error)]
pub enum VerifierWorkflowError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Artifact(#[from] ArtifactStoreError),
    #[error(transparent)]
    Reconstruction(#[from] MaterializationReconstructionError),
    #[error(transparent)]
    Verifier(#[from] VerifierError),
    #[error("revision has no immutable source materialization")]
    MissingMaterialization,
    #[error("verifier executable must be an absolute path to an existing file")]
    InvalidExecutable,
    #[error("temporary verifier workspace could not be created: {0}")]
    Io(#[from] std::io::Error),
}

/// Owns a private temporary parent directory and removes it on drop.
struct TemporaryVerifierWorkspace {
    root: PathBuf,
}

impl TemporaryVerifierWorkspace {
    fn create() -> Result<Self, std::io::Error> {
        let root = std::env::temp_dir().join(format!(
            "aseqs-verifier-{}",
            uuid::Uuid::now_v7()
        ));
        fs::create_dir(&root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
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
) -> Result<VerifierExecution, VerifierWorkflowError> {
    spec.validate()?;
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

    let materialization_digest = store
        .load_revision_materialization_digest(project_id, revision_id)?
        .ok_or(VerifierWorkflowError::MissingMaterialization)?;

    let workspace = TemporaryVerifierWorkspace::create()?;
    let source_path = workspace.source_path();
    reconstruct_source_materialization(artifacts, &materialization_digest, &source_path)?;

    let mut resolved_spec = spec.clone();
    resolved_spec.executable = executable;
    let execution = execute_verifier(
        artifacts,
        &resolved_spec,
        &source_path,
        project_id,
        revision_id,
        &materialization_digest,
    )?;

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
        activity_id: activity_id.into(),
        outcome,
        independence: IndependenceLevel::ExternalTool,
        obligation_ids,
        revision_is_known: true,
        supersedes,
        supersession_reason,
    };
    store.append_verifier_execution_evidence(artifacts, &execution, &evidence)?;
    Ok(execution)
}
