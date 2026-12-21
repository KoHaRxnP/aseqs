//! Bounded subprocess host for notification delivery adapters.
//! This is an interoperability boundary, not a sandbox. Do not run untrusted binaries.

use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::PathBuf,
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use thiserror::Error;

use crate::{
    notification::{NotificationDeliveryClaim, NotificationDeliveryOutcome},
    notification_adapter::{
        NotificationAdapterError, NotificationAdapterRequest, NotificationAdapterResponse,
        notification_adapter_outcome,
    },
    process_tree::ProcessTreeGuard,
};

pub const MAX_NOTIFICATION_ADAPTER_TIMEOUT_MS: u64 = 300_000;
pub const MAX_NOTIFICATION_ADAPTER_STDOUT_BYTES: usize = 65_536;
pub const MAX_NOTIFICATION_ADAPTER_STDERR_BYTES: usize = 65_536;
pub const MAX_NOTIFICATION_ADAPTER_REQUEST_BYTES: usize = 262_144;
pub const MAX_NOTIFICATION_CREDENTIALS: usize = 32;
pub const MAX_NOTIFICATION_CREDENTIAL_BYTES: usize = 16_384;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationAdapterProcessSpec {
    pub adapter_id: String,
    pub adapter_version: String,
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub working_directory: PathBuf,
    pub timeout_ms: u64,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl NotificationAdapterProcessSpec {
    pub fn validate(&self) -> Result<(), NotificationAdapterHostError> {
        if !valid_identifier(&self.adapter_id)
            || self.adapter_version.trim().is_empty()
            || self.adapter_version.len() > 128
            || self.executable.as_os_str().is_empty()
            || !self.executable.is_absolute()
            || !self.working_directory.is_absolute()
            || self.timeout_ms == 0
            || self.timeout_ms > MAX_NOTIFICATION_ADAPTER_TIMEOUT_MS
            || self.max_stdout_bytes == 0
            || self.max_stdout_bytes > MAX_NOTIFICATION_ADAPTER_STDOUT_BYTES
            || self.max_stderr_bytes > MAX_NOTIFICATION_ADAPTER_STDERR_BYTES
            || self
                .arguments
                .iter()
                .any(|v| v.as_bytes().contains(&0) || v.len() > 16_384)
            || self.environment.iter().any(|(k, v)| {
                k.is_empty()
                    || k.contains('=')
                    || k.as_bytes().contains(&0)
                    || v.as_bytes().contains(&0)
                    || k.len() > 256
                    || v.len() > 16_384
            })
        {
            return Err(NotificationAdapterHostError::InvalidSpecification);
        }
        Ok(())
    }
}

/// Non-secret context used to scope a credential lookup to one delivery target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationCredentialRequest {
    pub endpoint_ref: String,
    pub channel: String,
    pub destination_id: String,
    pub adapter_id: String,
}

/// Inject an OS credential-store or explicitly authorized secret-manager lookup.
/// Implementations must authorize the complete request context, not endpoint_ref alone.
pub trait NotificationCredentialResolver {
    fn resolve(
        &self,
        request: &NotificationCredentialRequest,
    ) -> Result<BTreeMap<String, String>, NotificationCredentialError>;
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum NotificationCredentialError {
    #[error("notification credential reference is not configured")]
    NotConfigured,
    #[error("notification credential access was denied")]
    AccessDenied,
    #[error("notification credential backend is temporarily unavailable")]
    BackendUnavailable,
    #[error("notification credential backend timed out")]
    BackendTimedOut,
    #[error("notification credential backend returned an invalid response")]
    InvalidBackendResponse,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NotificationAdapterHostError {
    #[error("notification adapter process specification is invalid")]
    InvalidSpecification,
    #[error("notification credential resolution failed")]
    CredentialResolution,
    #[error("notification credential backend is temporarily unavailable")]
    CredentialBackendUnavailable,
    #[error("notification credential backend timed out")]
    CredentialBackendTimedOut,
    #[error("notification adapter executable or working directory is invalid")]
    InvalidExecutableOrWorkingDirectory,
    #[error("notification adapter process could not be started")]
    ProcessSpawn,
    #[error("notification adapter process I/O failed")]
    ProcessIo,
    #[error("notification adapter process exceeded its time limit")]
    TimedOut,
    #[error("notification adapter output exceeded its configured limit")]
    OutputLimit,
    #[error("notification adapter process returned a non-zero exit status")]
    NonZeroExit,
    #[error("notification adapter returned invalid JSON Lines framing")]
    InvalidFraming,
    #[error("notification adapter response is not valid UTF-8")]
    InvalidUtf8,
    #[error("notification adapter response JSON is invalid")]
    InvalidJson,
    #[error("notification adapter response failed protocol validation")]
    Protocol(#[from] NotificationAdapterError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationAdapterProcessResult {
    pub response: NotificationAdapterResponse,
    pub outcome: NotificationDeliveryOutcome,
    pub retry_after_seconds: Option<u64>,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
}

struct StreamCapture {
    bytes: Vec<u8>,
    total_bytes: u64,
    truncated: bool,
}

/// Resolve credentials, execute one bounded process, and validate its response.
/// Raw stderr and resolved credentials are never returned or included in errors.
pub fn run_notification_adapter(
    spec: &NotificationAdapterProcessSpec,
    claim: &NotificationDeliveryClaim,
    correlation_id: &str,
    resolver: &dyn NotificationCredentialResolver,
) -> Result<NotificationAdapterProcessResult, NotificationAdapterHostError> {
    spec.validate()?;
    if correlation_id.trim().is_empty() || correlation_id.len() > 128 {
        return Err(NotificationAdapterHostError::InvalidSpecification);
    }
    let executable = spec
        .executable
        .canonicalize()
        .map_err(|_| NotificationAdapterHostError::InvalidExecutableOrWorkingDirectory)?;
    let working_directory = spec
        .working_directory
        .canonicalize()
        .map_err(|_| NotificationAdapterHostError::InvalidExecutableOrWorkingDirectory)?;
    if !executable.is_file() || !working_directory.is_dir() {
        return Err(NotificationAdapterHostError::InvalidExecutableOrWorkingDirectory);
    }

    let credential_request = NotificationCredentialRequest {
        endpoint_ref: claim.intent.endpoint_ref.clone(),
        channel: claim.intent.channel.clone(),
        destination_id: claim.intent.destination_id.clone(),
        adapter_id: spec.adapter_id.clone(),
    };
    let credentials = resolver
        .resolve(&credential_request)
        .map_err(|error| match error {
            NotificationCredentialError::BackendUnavailable => {
                NotificationAdapterHostError::CredentialBackendUnavailable
            }
            NotificationCredentialError::BackendTimedOut => {
                NotificationAdapterHostError::CredentialBackendTimedOut
            }
            NotificationCredentialError::NotConfigured
            | NotificationCredentialError::AccessDenied
            | NotificationCredentialError::InvalidBackendResponse => {
                NotificationAdapterHostError::CredentialResolution
            }
        })?;
    validate_credentials(&credentials)?;
    let request = NotificationAdapterRequest::new(
        correlation_id.to_owned(),
        spec.adapter_id.clone(),
        claim,
        credentials,
    );
    let mut request_bytes =
        serde_json::to_vec(&request).map_err(|_| NotificationAdapterHostError::InvalidJson)?;
    request_bytes.push(b'\n');
    if request_bytes.len() > MAX_NOTIFICATION_ADAPTER_REQUEST_BYTES {
        return Err(NotificationAdapterHostError::OutputLimit);
    }

    let mut command = Command::new(executable);
    command
        .args(&spec.arguments)
        .current_dir(working_directory)
        .env_clear()
        .envs(&spec.environment)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    command.process_group(0);

    let process_tree =
        ProcessTreeGuard::new().map_err(|_| NotificationAdapterHostError::ProcessSpawn)?;
    let started = Instant::now();
    let mut child = command
        .spawn()
        .map_err(|_| NotificationAdapterHostError::ProcessSpawn)?;
    if process_tree.attach(&child).is_err() {
        terminate_child(&mut child);
        return Err(NotificationAdapterHostError::ProcessSpawn);
    }
    let stdin = child
        .stdin
        .take()
        .ok_or(NotificationAdapterHostError::ProcessIo)?;
    let stdout = child
        .stdout
        .take()
        .ok_or(NotificationAdapterHostError::ProcessIo)?;
    let stderr = child
        .stderr
        .take()
        .ok_or(NotificationAdapterHostError::ProcessIo)?;
    let writer = thread::spawn(move || {
        let mut stdin = stdin;
        stdin.write_all(&request_bytes)
    });
    let stdout_limit = spec.max_stdout_bytes;
    let stderr_limit = spec.max_stderr_bytes;
    let stdout_reader = thread::spawn(move || capture_stream(stdout, stdout_limit));
    let stderr_reader = thread::spawn(move || capture_stream(stderr, stderr_limit));

    let deadline = started + Duration::from_millis(spec.timeout_ms);
    let (status, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                #[cfg(unix)]
                terminate_adapter_process_group(child.id());
                break (status, false);
            }
            Ok(None) => {}
            Err(_) => {
                terminate_child(&mut child);
                return Err(NotificationAdapterHostError::ProcessIo);
            }
        }
        if Instant::now() >= deadline {
            let _ = process_tree.terminate();
            terminate_child(&mut child);
            break (
                child
                    .wait()
                    .map_err(|_| NotificationAdapterHostError::ProcessIo)?,
                true,
            );
        }
        thread::sleep(POLL_INTERVAL);
    };

    // Closing a Windows Job Object with KILL_ON_JOB_CLOSE also terminates
    // descendants that outlived the direct adapter process.
    process_tree.finish();
    let _ = writer.join();
    let stdout = stdout_reader
        .join()
        .map_err(|_| NotificationAdapterHostError::ProcessIo)?
        .map_err(|_| NotificationAdapterHostError::ProcessIo)?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| NotificationAdapterHostError::ProcessIo)?
        .map_err(|_| NotificationAdapterHostError::ProcessIo)?;
    if timed_out {
        return Err(NotificationAdapterHostError::TimedOut);
    }
    if stdout.truncated || stderr.truncated {
        return Err(NotificationAdapterHostError::OutputLimit);
    }
    if !status.success() {
        return Err(NotificationAdapterHostError::NonZeroExit);
    }

    let line = parse_single_json_line(&stdout.bytes)?;
    let response: NotificationAdapterResponse =
        serde_json::from_slice(line).map_err(|_| NotificationAdapterHostError::InvalidJson)?;
    let (outcome, retry_after_seconds) = notification_adapter_outcome(
        &response,
        &spec.adapter_id,
        &spec.adapter_version,
        correlation_id,
        &claim.intent,
    )?;
    Ok(NotificationAdapterProcessResult {
        response,
        outcome,
        retry_after_seconds,
        exit_code: status_code(status),
        duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        stdout_bytes: stdout.total_bytes,
        stderr_bytes: stderr.total_bytes,
    })
}

fn validate_credentials(
    values: &BTreeMap<String, String>,
) -> Result<(), NotificationAdapterHostError> {
    if values.len() > MAX_NOTIFICATION_CREDENTIALS
        || values.iter().any(|(key, value)| {
            key.is_empty()
                || key.contains('=')
                || key.as_bytes().contains(&0)
                || value.as_bytes().contains(&0)
                || key.len() > 256
                || value.len() > MAX_NOTIFICATION_CREDENTIAL_BYTES
        })
        || values
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum::<usize>()
            > MAX_NOTIFICATION_CREDENTIAL_BYTES
    {
        return Err(NotificationAdapterHostError::CredentialResolution);
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn capture_stream<R: Read>(mut reader: R, limit: usize) -> std::io::Result<StreamCapture> {
    let mut bytes = Vec::with_capacity(limit.min(4096));
    let mut total_bytes = 0_u64;
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(count as u64);
        let retained = limit.saturating_sub(bytes.len()).min(count);
        bytes.extend_from_slice(&buffer[..retained]);
    }
    Ok(StreamCapture {
        truncated: total_bytes > bytes.len() as u64,
        bytes,
        total_bytes,
    })
}

fn parse_single_json_line(bytes: &[u8]) -> Result<&[u8], NotificationAdapterHostError> {
    if !bytes.ends_with(b"\n") {
        return Err(NotificationAdapterHostError::InvalidFraming);
    }
    let mut line = &bytes[..bytes.len() - 1];
    if line.ends_with(b"\r") {
        line = &line[..line.len() - 1];
    }
    if line.is_empty() || line.contains(&b'\n') || line.contains(&b'\r') {
        return Err(NotificationAdapterHostError::InvalidFraming);
    }
    std::str::from_utf8(line).map_err(|_| NotificationAdapterHostError::InvalidUtf8)?;
    Ok(line)
}

fn status_code(status: ExitStatus) -> Option<i32> {
    status.code()
}

#[cfg(unix)]
fn terminate_child(child: &mut std::process::Child) {
    terminate_adapter_process_group(child.id());
    let _ = child.kill();
}
#[cfg(not(unix))]
fn terminate_child(child: &mut std::process::Child) {
    let _ = child.kill();
}

#[cfg(unix)]
fn terminate_adapter_process_group(process_id: u32) {
    // SAFETY: this targets only the process group created for this adapter.
    let _ = unsafe { libc::kill(-(process_id as i32), libc::SIGKILL) };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::{
        alerts::{QualityAlert, QualityAlertKind, QualityAlertSeverity},
        canonical::ContentDigest,
        notification::{NotificationEnvelope, NotificationIntent},
        notification_adapter::{
            NOTIFICATION_ADAPTER_PROTOCOL, NOTIFICATION_ADAPTER_PROTOCOL_VERSION,
        },
    };
    use std::path::Path;

    #[cfg(unix)]
    struct EmptyResolver;
    #[cfg(unix)]
    impl NotificationCredentialResolver for EmptyResolver {
        fn resolve(
            &self,
            request: &NotificationCredentialRequest,
        ) -> Result<BTreeMap<String, String>, NotificationCredentialError> {
            assert_eq!(request.endpoint_ref, "secret://notifications/ops");
            assert_eq!(request.channel, "webhook");
            assert_eq!(request.destination_id, "dst_ops");
            assert_eq!(request.adapter_id, "example.webhook");
            Ok(BTreeMap::new())
        }
    }

    #[cfg(unix)]
    fn digest() -> ContentDigest {
        ContentDigest::parse(format!("sha256:{}", "b".repeat(64))).unwrap()
    }
    #[cfg(unix)]
    fn claim() -> NotificationDeliveryClaim {
        let digest = digest();
        let intent = NotificationIntent {
            intent_id: digest.clone(),
            observation_id: "aob_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            destination_id: "dst_ops".into(),
            channel: "webhook".into(),
            endpoint_ref: "secret://notifications/ops".into(),
            alert_fingerprint: digest.clone(),
            envelope: NotificationEnvelope {
                schema_version: 1,
                observation_id: "aob_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
                alert_fingerprint: digest.clone(),
                alert: QualityAlert {
                    severity: QualityAlertSeverity::Critical,
                    kind: QualityAlertKind::SustainedRegression,
                },
            },
            envelope_digest: digest,
        };
        NotificationDeliveryClaim {
            claimed_at_unix_seconds: 100,
            intent,
            lease_token: "nls_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            lease_owner: "test-worker".into(),
            lease_until_unix_seconds: 130,
            attempt_number: 1,
        }
    }
    #[cfg(unix)]
    fn response_json() -> String {
        serde_json::json!({
            "protocol": NOTIFICATION_ADAPTER_PROTOCOL,
            "protocol_version": NOTIFICATION_ADAPTER_PROTOCOL_VERSION,
            "message_type": "result", "correlation_id": "corr_test",
            "adapter_id": "example.webhook", "adapter_version": "1.0.0",
            "intent_id": claim().intent.intent_id,
            "idempotency_key": claim().intent.intent_id.to_string(),
            "channel": "webhook", "outcome": "delivered",
            "provider_receipt": "receipt_01"
        })
        .to_string()
    }
    fn spec(directory: &Path, script: &str) -> NotificationAdapterProcessSpec {
        NotificationAdapterProcessSpec {
            adapter_id: "example.webhook".into(),
            adapter_version: "1.0.0".into(),
            executable: PathBuf::from("/bin/sh"),
            arguments: vec!["-c".into(), script.into()],
            environment: BTreeMap::new(),
            working_directory: directory.to_path_buf(),
            timeout_ms: 2_000,
            max_stdout_bytes: 4096,
            max_stderr_bytes: 4096,
        }
    }

    #[test]
    fn validates_process_limits_and_environment() {
        let directory = tempfile::tempdir().unwrap();
        let mut spec = spec(directory.path(), "exit 0");
        spec.timeout_ms = MAX_NOTIFICATION_ADAPTER_TIMEOUT_MS + 1;
        assert_eq!(
            spec.validate(),
            Err(NotificationAdapterHostError::InvalidSpecification)
        );
        spec.timeout_ms = 1000;
        spec.environment.insert("BAD=KEY".into(), "value".into());
        assert_eq!(
            spec.validate(),
            Err(NotificationAdapterHostError::InvalidSpecification)
        );
    }

    #[cfg(unix)]
    #[test]
    fn executes_adapter_and_validates_response() {
        let directory = tempfile::tempdir().unwrap();
        let json = response_json().replace('\'', "'\\''");
        let script = format!("printf '%s\\n' '{json}'");
        let spec = spec(directory.path(), &script);
        let result =
            run_notification_adapter(&spec, &claim(), "corr_test", &EmptyResolver).unwrap();
        assert_eq!(
            result.outcome,
            NotificationDeliveryOutcome::Delivered {
                provider_receipt: Some("receipt_01".into())
            }
        );
        assert_eq!(result.retry_after_seconds, None);
        assert!(result.stdout_bytes > 0);
    }

    #[cfg(unix)]
    #[test]
    fn terminates_adapter_after_timeout() {
        let directory = tempfile::tempdir().unwrap();
        let mut spec = spec(directory.path(), "sleep 2");
        spec.timeout_ms = 25;
        assert_eq!(
            run_notification_adapter(&spec, &claim(), "corr_test", &EmptyResolver),
            Err(NotificationAdapterHostError::TimedOut)
        );
    }

    #[test]
    fn rejects_invalid_json_line_framing() {
        assert_eq!(
            parse_single_json_line(b"{}\n{}\n"),
            Err(NotificationAdapterHostError::InvalidFraming)
        );
        assert_eq!(
            parse_single_json_line(b"{}"),
            Err(NotificationAdapterHostError::InvalidFraming)
        );
    }
}
