//! Supervised subprocess protocol for notification credential backends.
//!
//! This is a process-lifecycle boundary, not a sandbox. Configure only trusted
//! backend executables and apply OS-level isolation in production deployments.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Deserializer, Serialize, de::MapAccess, de::Visitor};
use thiserror::Error;

use crate::{
    NotificationCredentialError, NotificationCredentialRequest,
    notification_config::NotificationCredentialBackend, process_tree::ProcessTreeGuard,
};

pub const NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL: &str = "aseqs.credential-backend";
pub const NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL_VERSION: u32 = 1;
pub const MAX_CREDENTIAL_BACKEND_TIMEOUT_MS: u64 = 30_000;
pub const MAX_CREDENTIAL_BACKEND_STDOUT_BYTES: usize = 131_072;
pub const MAX_CREDENTIAL_BACKEND_STDERR_BYTES: usize = 16_384;
pub const MAX_CREDENTIAL_BACKEND_REQUEST_BYTES: usize = 8_192;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialBackendProcessSpec {
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub working_directory: PathBuf,
    pub timeout_ms: u64,
}

impl CredentialBackendProcessSpec {
    pub fn validate(&self) -> Result<(), CredentialBackendHostError> {
        if self.executable.as_os_str().is_empty()
            || !self.executable.is_absolute()
            || !self.working_directory.is_absolute()
            || self.timeout_ms == 0
            || self.timeout_ms > MAX_CREDENTIAL_BACKEND_TIMEOUT_MS
            || self
                .arguments
                .iter()
                .any(|value| value.len() > 16_384 || value.as_bytes().contains(&0))
            || self.environment.iter().any(|(key, value)| {
                key.is_empty()
                    || key.contains('=')
                    || key.len() > 256
                    || value.len() > 16_384
                    || key.as_bytes().contains(&0)
                    || value.as_bytes().contains(&0)
            })
        {
            return Err(CredentialBackendHostError::InvalidSpecification);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialBackendRequest {
    pub protocol: String,
    pub protocol_version: u32,
    pub message_type: String,
    pub correlation_id: String,
    pub backend_ref: String,
    pub endpoint_ref: String,
    pub channel: String,
    pub destination_id: String,
    pub adapter_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialBackendResponse {
    pub protocol: String,
    pub protocol_version: u32,
    pub message_type: String,
    pub correlation_id: String,
    pub status: String,
    #[serde(default, deserialize_with = "deserialize_unique_credentials")]
    pub credentials: BTreeMap<String, String>,
    #[serde(default)]
    pub error_code: Option<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CredentialBackendHostError {
    #[error("credential backend process specification is invalid")]
    InvalidSpecification,
    #[error("credential backend executable or working directory is invalid")]
    InvalidExecutableOrWorkingDirectory,
    #[error("credential backend process could not be started")]
    ProcessSpawn,
    #[error("credential backend process I/O failed")]
    ProcessIo,
    #[error("credential backend process exceeded its time limit")]
    TimedOut,
    #[error("credential backend output exceeded its configured limit")]
    OutputLimit,
    #[error("credential backend process returned a non-zero exit status")]
    NonZeroExit,
    #[error("credential backend denied access")]
    AccessDenied,
    #[error("credential backend reference was not found")]
    NotFound,
    #[error("credential backend is temporarily unavailable")]
    TemporarilyUnavailable,
    #[error("credential backend returned invalid JSON Lines framing")]
    InvalidFraming,
    #[error("credential backend response JSON is invalid")]
    InvalidJson,
    #[error("credential backend response failed protocol validation")]
    InvalidResponse,
}

fn deserialize_unique_credentials<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct CredentialsVisitor;

    impl<'de> Visitor<'de> for CredentialsVisitor {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a credential object with unique string keys")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut credentials = BTreeMap::new();
            while let Some((key, value)) = access.next_entry::<String, String>()? {
                if credentials.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("duplicate credential key"));
                }
            }
            Ok(credentials)
        }
    }

    deserializer.deserialize_map(CredentialsVisitor)
}

struct Capture {
    bytes: Vec<u8>,
    exceeded: bool,
}

/// Execute one credential lookup. stderr is drained and discarded; neither
/// credentials nor backend-provided diagnostics are included in errors.
pub fn run_credential_backend(
    spec: &CredentialBackendProcessSpec,
    backend_ref: &str,
    request: &NotificationCredentialRequest,
    correlation_id: &str,
) -> Result<BTreeMap<String, String>, CredentialBackendHostError> {
    spec.validate()?;
    if backend_ref.trim().is_empty()
        || backend_ref.len() > 256
        || correlation_id.trim().is_empty()
        || correlation_id.len() > 128
    {
        return Err(CredentialBackendHostError::InvalidSpecification);
    }
    let executable = spec
        .executable
        .canonicalize()
        .map_err(|_| CredentialBackendHostError::InvalidExecutableOrWorkingDirectory)?;
    let working_directory = spec
        .working_directory
        .canonicalize()
        .map_err(|_| CredentialBackendHostError::InvalidExecutableOrWorkingDirectory)?;
    if !executable.is_file() || !working_directory.is_dir() {
        return Err(CredentialBackendHostError::InvalidExecutableOrWorkingDirectory);
    }

    let message = CredentialBackendRequest {
        protocol: NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL.into(),
        protocol_version: NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL_VERSION,
        message_type: "resolve".into(),
        correlation_id: correlation_id.into(),
        backend_ref: backend_ref.into(),
        endpoint_ref: request.endpoint_ref.clone(),
        channel: request.channel.clone(),
        destination_id: request.destination_id.clone(),
        adapter_id: request.adapter_id.clone(),
    };
    let mut input =
        serde_json::to_vec(&message).map_err(|_| CredentialBackendHostError::InvalidJson)?;
    input.push(b'\n');
    if input.len() > MAX_CREDENTIAL_BACKEND_REQUEST_BYTES {
        return Err(CredentialBackendHostError::OutputLimit);
    }

    let mut command = Command::new(executable);
    command
        .args(&spec.arguments)
        .current_dir(working_directory)
        .env_clear()
        .envs(&spec.environment);
    // Windows child processes require SystemRoot for reliable runtime and
    // system-library resolution. Preserve only this OS-provided variable;
    // all other inherited environment remains cleared.
    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", system_root);
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let tree = ProcessTreeGuard::new().map_err(|_| CredentialBackendHostError::ProcessSpawn)?;
    let started = Instant::now();
    let mut child = command
        .spawn()
        .map_err(|_| CredentialBackendHostError::ProcessSpawn)?;
    if tree.attach(&child).is_err() {
        terminate_child(&mut child);
        return Err(CredentialBackendHostError::ProcessSpawn);
    }
    let stdin = child
        .stdin
        .take()
        .ok_or(CredentialBackendHostError::ProcessIo)?;
    let stdout = child
        .stdout
        .take()
        .ok_or(CredentialBackendHostError::ProcessIo)?;
    let stderr = child
        .stderr
        .take()
        .ok_or(CredentialBackendHostError::ProcessIo)?;
    let writer = thread::spawn(move || {
        let mut stdin = stdin;
        stdin.write_all(&input)
    });
    let stdout_reader = thread::spawn(move || capture(stdout, MAX_CREDENTIAL_BACKEND_STDOUT_BYTES));
    let stderr_reader = thread::spawn(move || capture(stderr, MAX_CREDENTIAL_BACKEND_STDERR_BYTES));

    let deadline = started + Duration::from_millis(spec.timeout_ms);
    let (status, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                #[cfg(unix)]
                terminate_process_group(child.id());
                break (status, false);
            }
            Ok(None) => {}
            Err(_) => {
                let _ = tree.terminate();
                terminate_child(&mut child);
                return Err(CredentialBackendHostError::ProcessIo);
            }
        }
        if Instant::now() >= deadline {
            let _ = tree.terminate();
            terminate_child(&mut child);
            let status = child
                .wait()
                .map_err(|_| CredentialBackendHostError::ProcessIo)?;
            break (status, true);
        }
        thread::sleep(POLL_INTERVAL);
    };
    tree.finish();
    writer
        .join()
        .map_err(|_| CredentialBackendHostError::ProcessIo)?
        .map_err(|_| CredentialBackendHostError::ProcessIo)?;
    let stdout = stdout_reader
        .join()
        .map_err(|_| CredentialBackendHostError::ProcessIo)?
        .map_err(|_| CredentialBackendHostError::ProcessIo)?;
    let _stderr = stderr_reader
        .join()
        .map_err(|_| CredentialBackendHostError::ProcessIo)?
        .map_err(|_| CredentialBackendHostError::ProcessIo)?;
    if timed_out {
        return Err(CredentialBackendHostError::TimedOut);
    }
    if stdout.exceeded || !status.success() {
        return Err(if stdout.exceeded {
            CredentialBackendHostError::OutputLimit
        } else {
            CredentialBackendHostError::NonZeroExit
        });
    }

    let line = parse_line(&stdout.bytes)?;
    let response: CredentialBackendResponse =
        serde_json::from_slice(line).map_err(|_| CredentialBackendHostError::InvalidJson)?;
    validate_response(&response, correlation_id)?;
    match response.status.as_str() {
        "success" if response.error_code.is_none() => {
            validate_credentials(&response.credentials)?;
            Ok(response.credentials)
        }
        "failure" if response.credentials.is_empty() => match response.error_code.as_deref() {
            Some("access_denied") => Err(CredentialBackendHostError::AccessDenied),
            Some("not_found") => Err(CredentialBackendHostError::NotFound),
            Some("temporarily_unavailable") => {
                Err(CredentialBackendHostError::TemporarilyUnavailable)
            }
            Some("invalid_request") | None => Err(CredentialBackendHostError::InvalidResponse),
            _ => Err(CredentialBackendHostError::InvalidResponse),
        },
        _ => Err(CredentialBackendHostError::InvalidResponse),
    }
}

fn validate_response(
    response: &CredentialBackendResponse,
    correlation_id: &str,
) -> Result<(), CredentialBackendHostError> {
    if response.protocol != NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL
        || response.protocol_version != NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL_VERSION
        || response.message_type != "result"
        || response.correlation_id != correlation_id
    {
        return Err(CredentialBackendHostError::InvalidResponse);
    }
    Ok(())
}

fn validate_credentials(
    credentials: &BTreeMap<String, String>,
) -> Result<(), CredentialBackendHostError> {
    if credentials.len() > crate::MAX_NOTIFICATION_CREDENTIALS
        || credentials.iter().any(|(key, value)| {
            key.is_empty()
                || key.contains('=')
                || key.len() > 256
                || value.len() > crate::MAX_NOTIFICATION_CREDENTIAL_BYTES
                || key.as_bytes().contains(&0)
                || value.as_bytes().contains(&0)
        })
        || credentials
            .iter()
            .map(|(key, value)| key.len().saturating_add(value.len()))
            .sum::<usize>()
            > crate::MAX_NOTIFICATION_CREDENTIAL_BYTES
    {
        return Err(CredentialBackendHostError::OutputLimit);
    }
    Ok(())
}

fn capture<R: Read>(mut reader: R, limit: usize) -> std::io::Result<Capture> {
    let mut bytes = Vec::with_capacity(limit.min(4096));
    let mut total = 0usize;
    let mut buffer = [0u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count);
        let retain = limit.saturating_sub(bytes.len()).min(count);
        bytes.extend_from_slice(&buffer[..retain]);
    }
    Ok(Capture {
        bytes,
        exceeded: total > limit,
    })
}

fn parse_line(bytes: &[u8]) -> Result<&[u8], CredentialBackendHostError> {
    if !bytes.ends_with(b"\n") {
        return Err(CredentialBackendHostError::InvalidFraming);
    }
    let line = &bytes[..bytes.len() - 1];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() || line.contains(&b'\n') || line.contains(&b'\r') {
        return Err(CredentialBackendHostError::InvalidFraming);
    }
    std::str::from_utf8(line).map_err(|_| CredentialBackendHostError::InvalidJson)?;
    Ok(line)
}

#[cfg(unix)]
fn terminate_child(child: &mut std::process::Child) {
    terminate_process_group(child.id());
    let _ = child.kill();
}
#[cfg(not(unix))]
fn terminate_child(child: &mut std::process::Child) {
    let _ = child.kill();
}
#[cfg(unix)]
fn terminate_process_group(pid: u32) {
    // SAFETY: this targets the process group created for this child.
    let _ = unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
}

/// Production backend implementation. backend_ref selects only a preconfigured
/// process spec; it is never interpreted as an executable path or shell input.
pub struct ProcessNotificationCredentialBackend {
    processes: BTreeMap<String, CredentialBackendProcessSpec>,
}

impl ProcessNotificationCredentialBackend {
    pub fn new(
        processes: BTreeMap<String, CredentialBackendProcessSpec>,
    ) -> Result<Self, CredentialBackendHostError> {
        if processes.iter().any(|(key, spec)| {
            key.trim().is_empty()
                || key.len() > 256
                || key.bytes().any(|byte| byte.is_ascii_control())
                || spec.validate().is_err()
        }) {
            return Err(CredentialBackendHostError::InvalidSpecification);
        }
        Ok(Self { processes })
    }
}

impl NotificationCredentialBackend for ProcessNotificationCredentialBackend {
    fn resolve(
        &self,
        backend_ref: &str,
        request: &NotificationCredentialRequest,
    ) -> Result<BTreeMap<String, String>, NotificationCredentialError> {
        let spec = self
            .processes
            .get(backend_ref)
            .ok_or(NotificationCredentialError::NotConfigured)?;
        let correlation_id = uuid::Uuid::now_v7().to_string();
        match run_credential_backend(spec, backend_ref, request, &correlation_id) {
            Ok(credentials) => Ok(credentials),
            Err(CredentialBackendHostError::TimedOut) => {
                Err(NotificationCredentialError::BackendTimedOut)
            }
            Err(
                CredentialBackendHostError::ProcessIo
                | CredentialBackendHostError::TemporarilyUnavailable,
            ) => Err(NotificationCredentialError::BackendUnavailable),
            Err(CredentialBackendHostError::AccessDenied) => {
                Err(NotificationCredentialError::AccessDenied)
            }
            Err(CredentialBackendHostError::NotFound) => {
                Err(NotificationCredentialError::NotConfigured)
            }
            Err(
                CredentialBackendHostError::InvalidExecutableOrWorkingDirectory
                | CredentialBackendHostError::ProcessSpawn,
            ) => Err(NotificationCredentialError::BackendUnavailable),
            Err(
                CredentialBackendHostError::InvalidSpecification
                | CredentialBackendHostError::OutputLimit
                | CredentialBackendHostError::NonZeroExit
                | CredentialBackendHostError::InvalidFraming
                | CredentialBackendHostError::InvalidJson
                | CredentialBackendHostError::InvalidResponse,
            ) => Err(NotificationCredentialError::InvalidBackendResponse),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_serialization_contains_only_non_secret_scope() {
        let request = CredentialBackendRequest {
            protocol: NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL.into(),
            protocol_version: 1,
            message_type: "resolve".into(),
            correlation_id: "corr_1".into(),
            backend_ref: "vault-item".into(),
            endpoint_ref: "secret://endpoint".into(),
            channel: "webhook".into(),
            destination_id: "ops".into(),
            adapter_id: "example.webhook".into(),
        };
        let value = serde_json::to_value(request).unwrap();
        assert_eq!(value["backend_ref"], "vault-item");
        assert!(value.get("credentials").is_none());
    }

    #[test]
    fn response_rejects_unknown_fields_and_mismatched_protocol() {
        let unknown = r#"{"protocol":"aseqs.credential-backend","protocol_version":1,"message_type":"result","correlation_id":"c","status":"success","credentials":{},"unexpected":true}"#;
        assert!(serde_json::from_str::<CredentialBackendResponse>(unknown).is_err());
        let duplicate = r#"{"protocol":"aseqs.credential-backend","protocol_version":1,"message_type":"result","correlation_id":"c","status":"success","credentials":{"token":"first","token":"second"}}"#;
        assert!(serde_json::from_str::<CredentialBackendResponse>(duplicate).is_err());
        let invalid = CredentialBackendResponse {
            protocol: "other".into(),
            protocol_version: 1,
            message_type: "result".into(),
            correlation_id: "c".into(),
            status: "success".into(),
            credentials: BTreeMap::new(),
            error_code: None,
        };
        assert_eq!(
            validate_response(&invalid, "c"),
            Err(CredentialBackendHostError::InvalidResponse)
        );
    }

    #[test]
    fn rejects_oversized_credentials_and_multiple_jsonl_records() {
        let values = BTreeMap::from([(
            "token".into(),
            "x".repeat(MAX_CREDENTIAL_BACKEND_STDOUT_BYTES),
        )]);
        assert_eq!(
            validate_credentials(&values),
            Err(CredentialBackendHostError::OutputLimit)
        );
        assert_eq!(
            parse_line(b"{}\n{}\n"),
            Err(CredentialBackendHostError::InvalidFraming)
        );
    }

    #[cfg(unix)]
    fn process_spec(directory: &std::path::Path, script: &str) -> CredentialBackendProcessSpec {
        CredentialBackendProcessSpec {
            executable: PathBuf::from("/bin/sh"),
            arguments: vec!["-c".into(), script.into()],
            environment: BTreeMap::new(),
            working_directory: directory.to_path_buf(),
            timeout_ms: 2_000,
        }
    }

    #[cfg(unix)]
    fn credential_request() -> NotificationCredentialRequest {
        NotificationCredentialRequest {
            endpoint_ref: "secret://ops".into(),
            channel: "webhook".into(),
            destination_id: "ops".into(),
            adapter_id: "example.webhook".into(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn subprocess_backend_returns_validated_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let response = serde_json::json!({
            "protocol": NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL,
            "protocol_version": 1,
            "message_type": "result",
            "correlation_id": "corr_test",
            "status": "success",
            "credentials": {"token": "test-secret"}
        })
        .to_string();
        let script = format!(
            "cat >/dev/null; printf '%s\\n' '{}'",
            response.replace('\'', "'\\''")
        );
        let result = run_credential_backend(
            &process_spec(directory.path(), &script),
            "vault-item",
            &credential_request(),
            "corr_test",
        )
        .unwrap();
        assert_eq!(result.get("token").map(String::as_str), Some("test-secret"));
    }

    #[cfg(unix)]
    #[test]
    fn subprocess_backend_enforces_timeout_and_maps_backend_errors() {
        let directory = tempfile::tempdir().unwrap();
        let mut spec = process_spec(directory.path(), "sleep 2");
        spec.timeout_ms = 25;
        assert_eq!(
            run_credential_backend(&spec, "vault-item", &credential_request(), "corr_test"),
            Err(CredentialBackendHostError::TimedOut)
        );

        let response = serde_json::json!({
            "protocol": NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL,
            "protocol_version": 1,
            "message_type": "result",
            "correlation_id": "corr_test",
            "status": "failure",
            "error_code": "access_denied"
        })
        .to_string();
        let script = format!(
            "cat >/dev/null; printf '%s\\n' '{}'",
            response.replace('\'', "'\\''")
        );
        assert_eq!(
            run_credential_backend(
                &process_spec(directory.path(), &script),
                "vault-item",
                &credential_request(),
                "corr_test",
            ),
            Err(CredentialBackendHostError::AccessDenied)
        );
    }

    #[cfg(windows)]
    fn windows_process_spec(
        directory: &std::path::Path,
        script: &str,
    ) -> CredentialBackendProcessSpec {
        let script_path = directory.join("credential-backend-test.ps1");
        let mut script_bytes = b"\xef\xbb\xbf".to_vec();
        script_bytes.extend_from_slice(script.as_bytes());
        std::fs::write(&script_path, script_bytes).unwrap();

        CredentialBackendProcessSpec {
            executable: PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            arguments: vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-File".into(),
                script_path.to_string_lossy().into_owned(),
            ],
            environment: BTreeMap::new(),
            working_directory: directory.to_path_buf(),
            timeout_ms: 2_000,
        }
    }

    #[cfg(windows)]
    fn windows_credential_request() -> NotificationCredentialRequest {
        NotificationCredentialRequest {
            endpoint_ref: "secret://ops".into(),
            channel: "webhook".into(),
            destination_id: "ops".into(),
            adapter_id: "example.webhook".into(),
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_subprocess_backend_returns_validated_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let response = serde_json::json!({
            "protocol": NOTIFICATION_CREDENTIAL_BACKEND_PROTOCOL,
            "protocol_version": 1,
            "message_type": "result",
            "correlation_id": "corr_windows",
            "status": "success",
            "credentials": {"token": "test-secret"}
        })
        .to_string();
        let script = format!(
            "[Console]::Out.WriteLine('{}')",
            response.replace('\'', "''")
        );
        let mut spec = windows_process_spec(directory.path(), &script);
        // PowerShell startup can exceed the short default on hosted Windows runners.
        spec.timeout_ms = 10_000;
        let result = run_credential_backend(
            &spec,
            "vault-item",
            &windows_credential_request(),
            "corr_windows",
        )
        .unwrap();
        assert_eq!(result.get("token").map(String::as_str), Some("test-secret"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_subprocess_backend_enforces_timeout() {
        let directory = tempfile::tempdir().unwrap();
        let mut spec = windows_process_spec(directory.path(), "Start-Sleep -Seconds 10");
        spec.timeout_ms = 1_000;
        assert_eq!(
            run_credential_backend(
                &spec,
                "vault-item",
                &windows_credential_request(),
                "corr_windows",
            ),
            Err(CredentialBackendHostError::TimedOut)
        );
    }

    #[test]
    fn backend_ref_can_only_select_a_preconfigured_process() {
        let backend = ProcessNotificationCredentialBackend::new(BTreeMap::from([(
            "vault-item".into(),
            CredentialBackendProcessSpec {
                executable: if cfg!(windows) {
                    PathBuf::from(r"C:\aseqs\backend.exe")
                } else {
                    PathBuf::from("/opt/aseqs/backend")
                },
                arguments: vec![],
                environment: BTreeMap::new(),
                working_directory: if cfg!(windows) {
                    PathBuf::from(r"C:\aseqs")
                } else {
                    PathBuf::from("/opt/aseqs")
                },
                timeout_ms: 1000,
            },
        )]))
        .unwrap();
        assert!(backend.processes.contains_key("vault-item"));
        assert!(!backend.processes.contains_key("/bin/sh"));
    }
}
