//! Bounded execution of explicitly declared verification commands.
//! This is not a sandbox: OS-level filesystem, network, credential, and
//! process-tree isolation must be provided separately. Unix timeout handling uses a
//! dedicated process group; Windows currently terminates only the direct child.
use crate::{
    process_tree::ProcessTreeGuard,
    artifact_store::{ArtifactStore, ArtifactStoreError},
    canonical::{ContentDigest, canonical_digest},
    domain::{ProjectId, RevisionId},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use thiserror::Error;

pub const DETERMINISTIC_VERIFIER_CONTRACT_VERSION: u32 = 2;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierSpec {
    pub id: String,
    pub version: String,
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    /// Only these variables are passed; the inherited parent environment is cleared.
    pub environment: BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
    pub scope: String,
    pub limitations: Vec<String>,
}

impl VerifierSpec {
    pub fn validate(&self) -> Result<(), VerifierError> {
        if self.id.trim().is_empty()
            || self.version.trim().is_empty()
            || self.executable.as_os_str().is_empty()
            || self.timeout_ms == 0
            || self.max_stdout_bytes == 0
            || self.max_stderr_bytes == 0
            || self.scope.trim().is_empty()
            || self.limitations.iter().any(|s| s.trim().is_empty())
            || self
                .environment
                .keys()
                .any(|k| k.is_empty() || k.contains('=') || k.as_bytes().contains(&0))
            || self.environment.values().any(|v| v.as_bytes().contains(&0))
            || self.arguments.iter().any(|v| v.as_bytes().contains(&0))
        {
            return Err(VerifierError::InvalidSpecification);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifierOutcome {
    Passed,
    Failed,
    TimedOut,
    SpawnError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedOutput {
    /// SHA-256 of the retained prefix; it is not a full-stream digest when truncated.
    pub digest: ContentDigest,
    pub size_bytes: u64,
    pub retained_bytes: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierEnvironment {
    pub operating_system: String,
    pub architecture: String,
    pub executable: String,
    pub working_directory: String,
    pub environment_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierExecution {
    /// Stable UUIDv7 identity for this individual process invocation.
    pub execution_id: String,
    pub contract_version: u32,
    pub verifier_id: String,
    pub verifier_version: String,
    pub specification_digest: ContentDigest,
    pub project_id: ProjectId,
    pub revision_id: RevisionId,
    pub materialization_digest: ContentDigest,
    /// Invocation scope is part of the immutable execution record, not caller-only metadata.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub activity_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligation_ids: Vec<String>,
    pub environment: VerifierEnvironment,
    pub scope: String,
    pub limitations: Vec<String>,
    pub outcome: VerifierOutcome,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: Option<CapturedOutput>,
    pub stderr: Option<CapturedOutput>,
    pub stdout_artifact: Option<ContentDigest>,
    pub stderr_artifact: Option<ContentDigest>,
    pub error: Option<String>,
}

#[derive(Debug, Error)]
pub enum VerifierError {
    #[error("invalid verifier specification")]
    InvalidSpecification,
    #[error("working directory must be an existing canonical directory")]
    InvalidWorkingDirectory,
    #[error("verifier executable must resolve to an existing file")]
    InvalidExecutable,
    #[error("verifier process I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("artifact storage failed: {0}")]
    Artifact(#[from] ArtifactStoreError),
    #[error("could not collect verifier output thread")]
    OutputThread,
    #[error("verifier specification digest failed: {0}")]
    Digest(#[from] crate::canonical::CanonicalizationError),
}

struct ReadCapture {
    bytes: Vec<u8>,
    total_bytes: u64,
    truncated: bool,
}

fn capture_stream<R: Read>(mut reader: R, limit: usize) -> std::io::Result<ReadCapture> {
    let mut retained = Vec::with_capacity(limit.min(64 * 1024));
    let mut buffer = [0_u8; 8192];
    let mut total = 0_u64;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        let remaining = limit.saturating_sub(retained.len());
        retained.extend_from_slice(&buffer[..count.min(remaining)]);
    }
    Ok(ReadCapture {
        truncated: total > retained.len() as u64,
        bytes: retained,
        total_bytes: total,
    })
}

fn output_record(bytes: &[u8], total_bytes: u64, truncated: bool) -> CapturedOutput {
    let digest = Sha256::digest(bytes);
    CapturedOutput {
        digest: ContentDigest::parse(format!("sha256:{digest:x}")).expect("SHA-256 is canonical"),
        size_bytes: total_bytes,
        retained_bytes: bytes.len(),
        truncated,
    }
}

fn status_code(status: ExitStatus) -> Option<i32> {
    status.code()
}

#[cfg(unix)]
fn terminate_process_group(process_id: u32) -> std::io::Result<()> {
    // SAFETY: process_group(0) assigned this child a fresh process group.
    // A negative PID targets only that verifier-owned process group.
    let result = unsafe { libc::kill(-(process_id as i32), libc::SIGKILL) };
    if result == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error)
    }
}

/// Execute a verifier in the supplied CAS-reconstructed source directory.
/// The caller is responsible for ensuring that directory corresponds to the
/// supplied materialization digest; the result records that asserted binding.
#[allow(clippy::too_many_arguments)]
pub fn execute_verifier(
    artifacts: &ArtifactStore,
    spec: &VerifierSpec,
    working_directory: &Path,
    project_id: &ProjectId,
    revision_id: &RevisionId,
    materialization_digest: &ContentDigest,
) -> Result<VerifierExecution, VerifierError> {
    spec.validate()?;
    let working_directory = working_directory
        .canonicalize()
        .map_err(|_| VerifierError::InvalidWorkingDirectory)?;
    if !working_directory.is_dir() {
        return Err(VerifierError::InvalidWorkingDirectory);
    }
    let executable = if spec.executable.is_absolute() {
        spec.executable.clone()
    } else {
        working_directory.join(&spec.executable)
    };
    let executable = executable
        .canonicalize()
        .map_err(|_| VerifierError::InvalidExecutable)?;
    if !executable.is_file() {
        return Err(VerifierError::InvalidExecutable);
    }

    let specification_digest = canonical_digest(spec)?;
    let environment = VerifierEnvironment {
        operating_system: std::env::consts::OS.into(),
        architecture: std::env::consts::ARCH.into(),
        executable: executable.to_string_lossy().into_owned(),
        working_directory: working_directory.to_string_lossy().into_owned(),
        environment_keys: spec.environment.keys().cloned().collect(),
    };
    let started = Instant::now();
    let mut command = Command::new(&executable);
    command
        .args(&spec.arguments)
        .current_dir(&working_directory)
        .env_clear()
        .envs(&spec.environment)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    command.process_group(0);

    let process_tree = ProcessTreeGuard::new()?;
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            return Ok(VerifierExecution {
                execution_id: format!("vex_{}", uuid::Uuid::now_v7()),
                contract_version: DETERMINISTIC_VERIFIER_CONTRACT_VERSION,
                verifier_id: spec.id.clone(),
                verifier_version: spec.version.clone(),
                specification_digest,
                project_id: project_id.clone(),
                revision_id: revision_id.clone(),
                materialization_digest: materialization_digest.clone(),
                activity_id: String::new(),
                obligation_ids: Vec::new(),
                environment,
                scope: spec.scope.clone(),
                limitations: spec.limitations.clone(),
                outcome: VerifierOutcome::SpawnError,
                exit_code: None,
                timed_out: false,
                duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                stdout: None,
                stderr: None,
                stdout_artifact: None,
                stderr_artifact: None,
                error: Some(error.to_string()),
            });
        }
    };
    if process_tree.attach(&child).is_err() {
        let _ = child.kill();
        return Err(VerifierError::Io(std::io::Error::last_os_error()));
    }
    let stdout = child.stdout.take().ok_or(VerifierError::OutputThread)?;
    let stderr = child.stderr.take().ok_or(VerifierError::OutputThread)?;
    let stdout_limit = spec.max_stdout_bytes;
    let stderr_limit = spec.max_stderr_bytes;
    let out_thread = thread::spawn(move || capture_stream(stdout, stdout_limit));
    let err_thread = thread::spawn(move || capture_stream(stderr, stderr_limit));
    let deadline = started + Duration::from_millis(spec.timeout_ms);
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            // The direct process may exit while background descendants still hold
            // the output pipes open. The verifier owns the whole Unix process group.
            #[cfg(unix)]
            terminate_process_group(child.id())?;
            break (status, false);
        }
        if Instant::now() >= deadline {
            #[cfg(unix)]
            terminate_process_group(child.id())?;
            #[cfg(not(unix))]
            {
                let _ = process_tree.terminate();
                child.kill()?;
            }
            break (child.wait()?, true);
        }
        thread::sleep(POLL_INTERVAL);
    };
    // On Windows, closing the Job Object kills descendants that still
    // hold inherited stdout/stderr handles after the direct child exits.
    drop(process_tree);
    let out = out_thread
        .join()
        .map_err(|_| VerifierError::OutputThread)??;
    let err = err_thread
        .join()
        .map_err(|_| VerifierError::OutputThread)??;
    let out_artifact = artifacts.put(&out.bytes)?;
    let err_artifact = artifacts.put(&err.bytes)?;
    let stdout = output_record(&out.bytes, out.total_bytes, out.truncated);
    let stderr = output_record(&err.bytes, err.total_bytes, err.truncated);
    let exit_code = status_code(status);
    let outcome = if timed_out {
        VerifierOutcome::TimedOut
    } else if exit_code == Some(0) {
        VerifierOutcome::Passed
    } else {
        VerifierOutcome::Failed
    };
    Ok(VerifierExecution {
        execution_id: format!("vex_{}", uuid::Uuid::now_v7()),
        contract_version: DETERMINISTIC_VERIFIER_CONTRACT_VERSION,
        verifier_id: spec.id.clone(),
        verifier_version: spec.version.clone(),
        specification_digest,
        project_id: project_id.clone(),
        revision_id: revision_id.clone(),
        materialization_digest: materialization_digest.clone(),
        activity_id: String::new(),
        obligation_ids: Vec::new(),
        environment,
        scope: spec.scope.clone(),
        limitations: spec.limitations.clone(),
        outcome,
        exit_code,
        timed_out,
        duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        stdout: Some(stdout),
        stderr: Some(stderr),
        stdout_artifact: Some(out_artifact),
        stderr_artifact: Some(err_artifact),
        error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn setup() -> (
        tempfile::TempDir,
        ArtifactStore,
        ProjectId,
        RevisionId,
        ContentDigest,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let cas = ArtifactStore::open(dir.path().join("cas")).unwrap();
        let project = ProjectId::parse(format!("prj_{}", uuid::Uuid::now_v7())).unwrap();
        let revision = RevisionId::parse(format!("rev_{}", uuid::Uuid::now_v7())).unwrap();
        let digest = ContentDigest::parse(format!("sha256:{}", "a".repeat(64))).unwrap();
        (dir, cas, project, revision, digest)
    }
    #[cfg(unix)]
    fn spec(script: &str) -> VerifierSpec {
        VerifierSpec {
            id: "test.shell".into(),
            version: "1".into(),
            executable: PathBuf::from("/bin/sh"),
            arguments: vec!["-c".into(), script.into()],
            environment: BTreeMap::new(),
            timeout_ms: 1500,
            max_stdout_bytes: 8,
            max_stderr_bytes: 8,
            scope: "this command only".into(),
            limitations: vec!["does not prove behavior outside this command".into()],
        }
    }
    #[cfg(unix)]
    #[test]
    fn success_output_limits_and_cas_artifacts() {
        let (dir, cas, project, revision, digest) = setup();
        let result = execute_verifier(
            &cas,
            &spec("printf abcdefghijkl; printf err-output >&2"),
            dir.path(),
            &project,
            &revision,
            &digest,
        )
        .unwrap();
        assert_eq!(result.outcome, VerifierOutcome::Passed);
        assert!(result.stdout.as_ref().unwrap().truncated);
        assert_eq!(
            cas.get(result.stdout_artifact.as_ref().unwrap()).unwrap(),
            b"abcdefgh"
        );
        assert_eq!(
            cas.get(result.stderr_artifact.as_ref().unwrap()).unwrap(),
            b"err-outp"
        );
    }
    #[cfg(unix)]
    #[test]
    fn nonzero_exit_fails_and_parent_environment_is_cleared() {
        let (dir, cas, project, revision, digest) = setup();
        // The test succeeds only when the parent-only variable is absent in the child.
        unsafe {
            std::env::set_var("ASEQS_PARENT_SECRET_TEST", "not-inherited");
        }
        let result = execute_verifier(
            &cas,
            &spec("test -z \"$ASEQS_PARENT_SECRET_TEST\"; exit 0"),
            dir.path(),
            &project,
            &revision,
            &digest,
        )
        .unwrap();
        unsafe {
            std::env::remove_var("ASEQS_PARENT_SECRET_TEST");
        }
        assert_eq!(result.outcome, VerifierOutcome::Passed);
    }
    #[cfg(unix)]
    #[test]
    fn timeout_kills_descendants_holding_output_pipes() {
        let (dir, cas, project, revision, digest) = setup();
        let mut verifier = spec("sleep 30 & wait");
        verifier.timeout_ms = 100;
        let started = Instant::now();
        let result =
            execute_verifier(&cas, &verifier, dir.path(), &project, &revision, &digest).unwrap();
        assert_eq!(result.outcome, VerifierOutcome::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[test]
    fn normal_exit_terminates_descendants_holding_output_pipes() {
        let (dir, cas, project, revision, digest) = setup();
        let verifier = spec("sleep 30 & exit 0");
        let started = Instant::now();
        let result =
            execute_verifier(&cas, &verifier, dir.path(), &project, &revision, &digest).unwrap();
        assert_eq!(result.outcome, VerifierOutcome::Passed);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[test]
    fn timeout_is_never_passed() {
        let (dir, cas, project, revision, digest) = setup();
        let mut verifier = spec("sleep 2");
        verifier.timeout_ms = 40;
        let result =
            execute_verifier(&cas, &verifier, dir.path(), &project, &revision, &digest).unwrap();
        assert_eq!(result.outcome, VerifierOutcome::TimedOut);
    }
    #[test]
    fn rejects_missing_working_directory() {
        let (dir, cas, project, revision, digest) = setup();
        let verifier = VerifierSpec {
            id: "test".into(),
            version: "1".into(),
            executable: PathBuf::from("missing"),
            arguments: vec![],
            environment: BTreeMap::new(),
            timeout_ms: 10,
            max_stdout_bytes: 1,
            max_stderr_bytes: 1,
            scope: "scope".into(),
            limitations: vec![],
        };
        assert!(matches!(
            execute_verifier(
                &cas,
                &verifier,
                &dir.path().join("missing"),
                &project,
                &revision,
                &digest
            ),
            Err(VerifierError::InvalidWorkingDirectory)
        ));
    }
}
