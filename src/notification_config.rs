//! Strict, secret-conscious configuration for the notification worker runtime.
//!
//! This file describes process locations and non-secret adapter settings only.
//! Credential material must remain in an external credential store.

use std::{collections::BTreeMap, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{
    CredentialBackendProcessSpec, NotificationAdapterProcessSpec, NotificationCredentialRequest,
    NotificationDispatchPolicy, NotificationWorkerOptions, ProcessNotificationCredentialBackend,
    notification_worker::NotificationWorkerError,
};

pub const NOTIFICATION_RUNTIME_CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationRuntimeConfig {
    pub schema_version: u32,
    pub worker_id_prefix: String,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default = "default_idle_poll_interval_ms")]
    pub idle_poll_interval_ms: u64,
    #[serde(default = "default_lease_seconds")]
    pub lease_seconds: u64,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    pub adapters_by_channel: BTreeMap<String, NotificationAdapterProcessSpec>,
    /// Trusted process definitions selected only through opaque backend_ref values.
    #[serde(default)]
    pub credential_backends: BTreeMap<String, CredentialBackendProcessSpec>,
    #[serde(default)]
    pub credential_bindings: Vec<NotificationCredentialBinding>,
}

/// An exact authorization mapping from a notification destination to an opaque
/// reference understood by the selected credential backend. This is not secret
/// material and is never included in runtime summaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationCredentialBinding {
    pub endpoint_ref: String,
    pub channel: String,
    pub destination_id: String,
    pub adapter_id: String,
    pub backend_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationCredentialBindingError {
    InvalidBinding,
    DuplicateBinding,
    MissingBinding,
    AmbiguousBinding,
}

impl std::fmt::Display for NotificationCredentialBindingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::InvalidBinding => "notification credential binding is invalid",
            Self::DuplicateBinding => "notification credential binding is duplicated",
            Self::MissingBinding => "notification credential binding is not configured",
            Self::AmbiguousBinding => "notification credential binding is ambiguous",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for NotificationCredentialBindingError {}

impl NotificationCredentialBinding {
    fn validate(&self) -> Result<(), NotificationCredentialBindingError> {
        let valid_opaque_ref = |value: &str| {
            !value.trim().is_empty()
                && value.len() <= 256
                && !value.bytes().any(|byte| byte.is_ascii_control())
        };
        if !valid_opaque_ref(&self.endpoint_ref)
            || !valid_opaque_ref(&self.backend_ref)
            || !valid_identifier(&self.channel)
            || self.destination_id.trim().is_empty()
            || self.destination_id.len() > 256
            || self
                .destination_id
                .bytes()
                .any(|byte| byte.is_ascii_control())
            || !valid_identifier(&self.adapter_id)
        {
            return Err(NotificationCredentialBindingError::InvalidBinding);
        }
        Ok(())
    }
}

/// Resolve only an exact four-part destination/adapter scope. No wildcard,
/// endpoint-only fallback, or implicit backend selection is supported.
pub fn resolve_notification_credential_backend_ref<'a>(
    bindings: &'a [NotificationCredentialBinding],
    request: &NotificationCredentialRequest,
) -> Result<&'a str, NotificationCredentialBindingError> {
    let mut matches = bindings.iter().filter(|binding| {
        binding.endpoint_ref == request.endpoint_ref
            && binding.channel == request.channel
            && binding.destination_id == request.destination_id
            && binding.adapter_id == request.adapter_id
    });
    let Some(binding) = matches.next() else {
        return Err(NotificationCredentialBindingError::MissingBinding);
    };
    if matches.next().is_some() {
        return Err(NotificationCredentialBindingError::AmbiguousBinding);
    }
    Ok(&binding.backend_ref)
}

/// Backend interface for retrieving credentials from an explicitly selected
/// store. Implementations must authenticate the ASEQS workload and enforce
/// their own authorization policy; backend_ref is an opaque lookup key only.
pub trait NotificationCredentialBackend: Send + Sync {
    fn resolve(
        &self,
        backend_ref: &str,
        request: &NotificationCredentialRequest,
    ) -> Result<BTreeMap<String, String>, crate::NotificationCredentialError>;
}

/// Resolver that first authorizes an exact runtime-config binding and only
/// then delegates retrieval to the configured backend.
pub struct ConfiguredNotificationCredentialResolver<'a, B> {
    config: &'a NotificationRuntimeConfig,
    backend: &'a B,
}

impl<'a, B> ConfiguredNotificationCredentialResolver<'a, B> {
    pub fn new(config: &'a NotificationRuntimeConfig, backend: &'a B) -> Result<Self, String> {
        config.validate()?;
        Ok(Self { config, backend })
    }
}

impl<B: NotificationCredentialBackend> crate::NotificationCredentialResolver
    for ConfiguredNotificationCredentialResolver<'_, B>
{
    fn resolve(
        &self,
        request: &NotificationCredentialRequest,
    ) -> Result<BTreeMap<String, String>, crate::NotificationCredentialError> {
        let backend_ref =
            resolve_notification_credential_backend_ref(&self.config.credential_bindings, request)
                .map_err(|_| crate::NotificationCredentialError::NotConfigured)?;
        self.backend.resolve(backend_ref, request)
    }
}

/// Owned production resolver assembled from a validated runtime configuration.
/// Exact destination authorization is checked before the selected backend process
/// is started. The backend registry contains trusted process specifications only.
pub struct ProcessConfiguredNotificationCredentialResolver {
    bindings: Vec<NotificationCredentialBinding>,
    backend: ProcessNotificationCredentialBackend,
}

impl crate::NotificationCredentialResolver for ProcessConfiguredNotificationCredentialResolver {
    fn resolve(
        &self,
        request: &NotificationCredentialRequest,
    ) -> Result<BTreeMap<String, String>, crate::NotificationCredentialError> {
        let backend_ref = resolve_notification_credential_backend_ref(&self.bindings, request)
            .map_err(|_| crate::NotificationCredentialError::NotConfigured)?;
        self.backend.resolve(backend_ref, request)
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || byte == b'_'
                || byte == b'.'
                || byte == b'-'
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotificationRuntimeConfigSummary {
    pub schema_version: u32,
    pub worker_id_prefix: String,
    pub concurrency: usize,
    pub idle_poll_interval_ms: u64,
    pub lease_seconds: u64,
    pub max_attempts: u32,
    pub configured_channels: Vec<String>,
    pub adapter_count: usize,
    pub credential_backend_count: usize,
    pub credential_binding_count: usize,
}

fn default_concurrency() -> usize {
    2
}
fn default_idle_poll_interval_ms() -> u64 {
    1_000
}
fn default_lease_seconds() -> u64 {
    305
}
fn default_max_attempts() -> u32 {
    12
}

impl NotificationRuntimeConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != NOTIFICATION_RUNTIME_CONFIG_VERSION {
            return Err("unsupported notification runtime config schema_version".into());
        }
        if self.worker_id_prefix.trim().is_empty()
            || self.worker_id_prefix.len() > 160
            || self
                .worker_id_prefix
                .bytes()
                .any(|byte| byte.is_ascii_control())
        {
            return Err("worker_id_prefix must be non-empty, at most 160 bytes, and contain no control characters".into());
        }
        let options = self.worker_options();
        options
            .validate()
            .map_err(|error: NotificationWorkerError| error.to_string())?;
        for (backend_ref, spec) in &self.credential_backends {
            if backend_ref.trim().is_empty()
                || backend_ref.len() > 256
                || backend_ref.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err("invalid credential backend reference".into());
            }
            spec.validate().map_err(|_| {
                format!("invalid credential backend specification for {backend_ref}")
            })?;
        }
        let mut binding_scopes = std::collections::BTreeSet::new();
        for binding in &self.credential_bindings {
            binding.validate().map_err(|error| error.to_string())?;
            if !self.credential_backends.contains_key(&binding.backend_ref) {
                return Err("credential binding references an unconfigured backend".into());
            }
            if !self
                .adapters_by_channel
                .get(&binding.channel)
                .is_some_and(|spec| spec.adapter_id == binding.adapter_id)
            {
                return Err(
                    "credential binding does not match a configured channel adapter".into(),
                );
            }
            let scope = (
                binding.endpoint_ref.as_str(),
                binding.channel.as_str(),
                binding.destination_id.as_str(),
                binding.adapter_id.as_str(),
            );
            if !binding_scopes.insert(scope) {
                return Err(NotificationCredentialBindingError::DuplicateBinding.to_string());
            }
        }
        for (channel, spec) in &self.adapters_by_channel {
            if channel.is_empty()
                || channel.len() > 64
                || !channel
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            {
                return Err(format!("invalid notification adapter channel: {channel}"));
            }
            spec.validate()
                .map_err(|_| format!("invalid adapter specification for channel {channel}"))?;
            if self.lease_seconds < spec.timeout_ms.div_ceil(1_000).saturating_add(5) {
                return Err(format!(
                    "lease_seconds is too short for adapter channel {channel}"
                ));
            }
        }
        Ok(())
    }

    /// Build the process-isolated backend from this validated runtime configuration.
    /// The returned value owns only non-secret process specifications.
    pub fn process_credential_backend(
        &self,
    ) -> Result<ProcessNotificationCredentialBackend, String> {
        self.validate()?;
        ProcessNotificationCredentialBackend::new(self.credential_backends.clone())
            .map_err(|_| "invalid credential backend configuration".into())
    }

    /// Build an owned resolver that enforces exact credential-binding scope
    /// before invoking a configured process-isolated credential backend.
    pub fn process_credential_resolver(
        &self,
    ) -> Result<ProcessConfiguredNotificationCredentialResolver, String> {
        self.validate()?;
        let backend = self.process_credential_backend()?;
        Ok(ProcessConfiguredNotificationCredentialResolver {
            bindings: self.credential_bindings.clone(),
            backend,
        })
    }

    pub fn worker_options(&self) -> NotificationWorkerOptions {
        NotificationWorkerOptions {
            concurrency: self.concurrency,
            idle_poll_interval: Duration::from_millis(self.idle_poll_interval_ms),
            dispatch_policy: NotificationDispatchPolicy {
                lease_seconds: self.lease_seconds,
                max_attempts: self.max_attempts,
            },
        }
    }

    pub fn summary(&self) -> NotificationRuntimeConfigSummary {
        NotificationRuntimeConfigSummary {
            schema_version: self.schema_version,
            worker_id_prefix: self.worker_id_prefix.clone(),
            concurrency: self.concurrency,
            idle_poll_interval_ms: self.idle_poll_interval_ms,
            lease_seconds: self.lease_seconds,
            max_attempts: self.max_attempts,
            configured_channels: self.adapters_by_channel.keys().cloned().collect(),
            adapter_count: self.adapters_by_channel.len(),
            credential_backend_count: self.credential_backends.len(),
            credential_binding_count: self.credential_bindings.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_backend_spec() -> CredentialBackendProcessSpec {
        CredentialBackendProcessSpec {
            executable: if cfg!(windows) {
                PathBuf::from(r"C:\aseqs\backend.exe")
            } else {
                PathBuf::from("/opt/aseqs/backend")
            },
            arguments: Vec::new(),
            environment: BTreeMap::new(),
            working_directory: if cfg!(windows) {
                PathBuf::from(r"C:\aseqs")
            } else {
                PathBuf::from("/opt/aseqs")
            },
            timeout_ms: 1_000,
        }
    }

    fn config() -> NotificationRuntimeConfig {
        NotificationRuntimeConfig {
            schema_version: 1,
            worker_id_prefix: "aseqs-notify".into(),
            concurrency: 2,
            idle_poll_interval_ms: 1_000,
            lease_seconds: 305,
            max_attempts: 12,
            credential_backends: BTreeMap::new(),
            adapters_by_channel: BTreeMap::from([(
                "webhook".into(),
                NotificationAdapterProcessSpec {
                    adapter_id: "example.webhook".into(),
                    adapter_version: "1.0.0".into(),
                    executable: if cfg!(windows) {
                        PathBuf::from(r"C:\aseqs\adapters\webhook.exe")
                    } else {
                        PathBuf::from("/opt/aseqs/adapters/webhook")
                    },
                    arguments: Vec::new(),
                    environment: BTreeMap::new(),
                    working_directory: if cfg!(windows) {
                        PathBuf::from(r"C:\aseqs")
                    } else {
                        PathBuf::from("/opt/aseqs")
                    },
                    timeout_ms: 10_000,
                    max_stdout_bytes: 65_536,
                    max_stderr_bytes: 65_536,
                },
            )]),
            credential_bindings: Vec::new(),
        }
    }

    #[test]
    fn legacy_runtime_config_defaults_to_no_credential_backends() {
        let mut value = serde_json::to_value(config()).unwrap();
        value.as_object_mut().unwrap().remove("credential_backends");
        let parsed: NotificationRuntimeConfig = serde_json::from_value(value).unwrap();
        assert!(parsed.credential_backends.is_empty());
        parsed.validate().unwrap();
        assert!(parsed.process_credential_backend().is_ok());
    }

    #[test]
    fn runtime_config_resolver_is_accepted_by_notification_worker_pool() {
        use std::sync::Arc;

        let mut value = config();
        value.credential_backends =
            BTreeMap::from([("vault-item-a".into(), test_backend_spec())]);
        value.credential_bindings = vec![NotificationCredentialBinding {
            endpoint_ref: "provider-account".into(),
            channel: "webhook".into(),
            destination_id: "team_a".into(),
            adapter_id: "example.webhook".into(),
            backend_ref: "vault-item-a".into(),
        }];

        let resolver: Arc<dyn crate::NotificationCredentialResolver + Send + Sync> =
            Arc::new(value.process_credential_resolver().unwrap());

        let denied = NotificationCredentialRequest {
            endpoint_ref: "provider-account".into(),
            channel: "webhook".into(),
            destination_id: "team_b".into(),
            adapter_id: "example.webhook".into(),
        };
        assert_eq!(
            crate::NotificationCredentialResolver::resolve(resolver.as_ref(), &denied),
            Err(crate::NotificationCredentialError::NotConfigured)
        );

        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("runtime-resolver.sqlite");
        let shutdown = crate::notification_worker::NotificationWorkerShutdown::new();
        shutdown.request_shutdown();

        let report = crate::run_notification_workers(
            database,
            &value.worker_id_prefix,
            value.worker_options(),
            Arc::new(value.adapters_by_channel.clone()),
            resolver,
            Arc::new(crate::notification_worker::SystemNotificationWorkerClock),
            shutdown,
        )
        .unwrap();

        assert_eq!(report.workers_started, value.concurrency);
        assert_eq!(report.completed_deliveries, 0);
        assert_eq!(report.empty_polls, 0);
    }

    #[test]
    fn rejects_binding_to_unconfigured_credential_backend() {
        let mut value = config();
        value
            .credential_bindings
            .push(NotificationCredentialBinding {
                endpoint_ref: "account".into(),
                channel: "webhook".into(),
                destination_id: "team".into(),
                adapter_id: "example.webhook".into(),
                backend_ref: "missing-backend".into(),
            });
        assert!(value.validate().is_err());
    }

    #[test]
    fn validates_and_summarizes_without_exposing_environment_values() {
        let mut value = config();
        value
            .adapters_by_channel
            .get_mut("webhook")
            .unwrap()
            .environment
            .insert("MODE".into(), "non-secret".into());
        value.validate().unwrap();
        let summary = value.summary();
        let json = serde_json::to_string(&summary).unwrap();
        assert!(json.contains("webhook"));
        assert!(!json.contains("non-secret"));
    }

    #[test]
    fn credential_binding_requires_exact_destination_and_adapter_scope() {
        let bindings = vec![
            NotificationCredentialBinding {
                endpoint_ref: "provider-account".into(),
                channel: "webhook".into(),
                destination_id: "team_a".into(),
                adapter_id: "example.webhook".into(),
                backend_ref: "vault-item-a".into(),
            },
            NotificationCredentialBinding {
                endpoint_ref: "provider-account".into(),
                channel: "webhook".into(),
                destination_id: "team_b".into(),
                adapter_id: "example.webhook".into(),
                backend_ref: "vault-item-b".into(),
            },
        ];
        let request = |destination_id: &str| NotificationCredentialRequest {
            endpoint_ref: "provider-account".into(),
            channel: "webhook".into(),
            destination_id: destination_id.into(),
            adapter_id: "example.webhook".into(),
        };
        assert_eq!(
            resolve_notification_credential_backend_ref(&bindings, &request("team_a")).unwrap(),
            "vault-item-a"
        );
        assert_eq!(
            resolve_notification_credential_backend_ref(&bindings, &request("team_b")).unwrap(),
            "vault-item-b"
        );
        assert_eq!(
            resolve_notification_credential_backend_ref(&bindings, &request("team_c")),
            Err(NotificationCredentialBindingError::MissingBinding)
        );
        let wrong_adapter = NotificationCredentialRequest {
            adapter_id: "other.adapter".into(),
            ..request("team_a")
        };
        assert_eq!(
            resolve_notification_credential_backend_ref(&bindings, &wrong_adapter),
            Err(NotificationCredentialBindingError::MissingBinding)
        );
    }

    #[test]
    fn rejects_duplicate_credential_binding_scopes() {
        let mut value = config();
        let binding = NotificationCredentialBinding {
            endpoint_ref: "account".into(),
            channel: "webhook".into(),
            destination_id: "team".into(),
            adapter_id: "example.webhook".into(),
            backend_ref: "secret-a".into(),
        };
        value.credential_backends = BTreeMap::from([("secret-a".into(), test_backend_spec())]);
        value.credential_bindings = vec![binding.clone(), binding];
        assert_eq!(
            value.validate().unwrap_err(),
            NotificationCredentialBindingError::DuplicateBinding.to_string()
        );
    }

    #[test]
    fn process_resolver_denies_unauthorized_scope_before_spawning_backend() {
        let mut value = config();
        value.credential_backends = BTreeMap::from([("vault-item-a".into(), test_backend_spec())]);
        value.credential_bindings = vec![NotificationCredentialBinding {
            endpoint_ref: "provider-account".into(),
            channel: "webhook".into(),
            destination_id: "team_a".into(),
            adapter_id: "example.webhook".into(),
            backend_ref: "vault-item-a".into(),
        }];
        let resolver = value.process_credential_resolver().unwrap();
        let denied = NotificationCredentialRequest {
            endpoint_ref: "provider-account".into(),
            channel: "webhook".into(),
            destination_id: "team_b".into(),
            adapter_id: "example.webhook".into(),
        };

        assert_eq!(
            crate::NotificationCredentialResolver::resolve(&resolver, &denied),
            Err(crate::NotificationCredentialError::NotConfigured)
        );
    }

    #[test]
    fn rejects_binding_to_unconfigured_adapter() {
        let mut value = config();
        value.credential_backends = BTreeMap::from([("secret-a".into(), test_backend_spec())]);
        value
            .credential_bindings
            .push(NotificationCredentialBinding {
                endpoint_ref: "account".into(),
                channel: "webhook".into(),
                destination_id: "team".into(),
                adapter_id: "other.adapter".into(),
                backend_ref: "secret-a".into(),
            });
        assert!(value.validate().is_err());
    }

    struct RecordingBackend {
        expected_backend_ref: String,
    }

    impl NotificationCredentialBackend for RecordingBackend {
        fn resolve(
            &self,
            backend_ref: &str,
            request: &NotificationCredentialRequest,
        ) -> Result<BTreeMap<String, String>, crate::NotificationCredentialError> {
            assert_eq!(backend_ref, self.expected_backend_ref);
            assert_eq!(request.destination_id, "team_a");
            assert_eq!(request.adapter_id, "example.webhook");
            Ok(BTreeMap::from([("token".into(), "test-secret".into())]))
        }
    }

    #[test]
    fn configured_resolver_checks_scope_before_calling_backend() {
        let mut config = config();
        config.credential_backends = BTreeMap::from([("vault-item-a".into(), test_backend_spec())]);
        config.credential_bindings = vec![NotificationCredentialBinding {
            endpoint_ref: "provider-account".into(),
            channel: "webhook".into(),
            destination_id: "team_a".into(),
            adapter_id: "example.webhook".into(),
            backend_ref: "vault-item-a".into(),
        }];
        let backend = RecordingBackend {
            expected_backend_ref: "vault-item-a".into(),
        };
        let resolver = ConfiguredNotificationCredentialResolver::new(&config, &backend).unwrap();
        let allowed = NotificationCredentialRequest {
            endpoint_ref: "provider-account".into(),
            channel: "webhook".into(),
            destination_id: "team_a".into(),
            adapter_id: "example.webhook".into(),
        };
        let credentials =
            crate::NotificationCredentialResolver::resolve(&resolver, &allowed).unwrap();
        assert_eq!(
            credentials.get("token").map(String::as_str),
            Some("test-secret")
        );

        let denied = NotificationCredentialRequest {
            destination_id: "team_b".into(),
            ..allowed
        };
        assert!(crate::NotificationCredentialResolver::resolve(&resolver, &denied).is_err());
    }

    struct NeverCalledBackend;

    impl NotificationCredentialBackend for NeverCalledBackend {
        fn resolve(
            &self,
            _backend_ref: &str,
            _request: &NotificationCredentialRequest,
        ) -> Result<BTreeMap<String, String>, crate::NotificationCredentialError> {
            panic!("backend must not be called for an unauthorized scope");
        }
    }

    #[test]
    fn unauthorized_scope_never_reaches_credential_backend() {
        let mut config = config();
        config.credential_backends = BTreeMap::from([("vault-item-a".into(), test_backend_spec())]);
        config.credential_bindings = vec![NotificationCredentialBinding {
            endpoint_ref: "provider-account".into(),
            channel: "webhook".into(),
            destination_id: "team_a".into(),
            adapter_id: "example.webhook".into(),
            backend_ref: "vault-item-a".into(),
        }];
        let resolver =
            ConfiguredNotificationCredentialResolver::new(&config, &NeverCalledBackend).unwrap();
        let denied = NotificationCredentialRequest {
            endpoint_ref: "provider-account".into(),
            channel: "webhook".into(),
            destination_id: "team_b".into(),
            adapter_id: "example.webhook".into(),
        };
        assert!(crate::NotificationCredentialResolver::resolve(&resolver, &denied).is_err());
    }

    #[test]
    fn configured_resolver_rejects_invalid_runtime_configuration() {
        let mut config = config();
        let binding = NotificationCredentialBinding {
            endpoint_ref: "account".into(),
            channel: "webhook".into(),
            destination_id: "team".into(),
            adapter_id: "example.webhook".into(),
            backend_ref: "backend-item".into(),
        };
        config.credential_bindings = vec![binding.clone(), binding];
        let backend = NeverCalledBackend;
        assert!(ConfiguredNotificationCredentialResolver::new(&config, &backend).is_err());
    }

    #[test]
    fn rejects_unknown_schema_and_too_short_lease() {
        let mut value = config();
        value.schema_version = 2;
        assert!(value.validate().is_err());
        value.schema_version = 1;
        value.lease_seconds = 14;
        assert!(value.validate().is_err());
    }

    #[test]
    fn rejects_unknown_nested_adapter_fields() {
        let json = r#"{
            "schema_version": 1,
            "worker_id_prefix": "worker",
            "adapters_by_channel": {
                "webhook": {
                    "adapter_id": "example.webhook",
                    "adapter_version": "1.0.0",
                    "executable": "/opt/aseqs/webhook",
                    "arguments": [],
                    "environment": {},
                    "working_directory": "/opt/aseqs",
                    "timeout_ms": 10000,
                    "max_stdout_bytes": 65536,
                    "max_stderr_bytes": 65536,
                    "unexpected": true
                }
            }
        }"#;
        assert!(serde_json::from_str::<NotificationRuntimeConfig>(json).is_err());
    }

    #[test]
    fn rejects_unknown_json_fields() {
        let json = r#"{"schema_version":1,"worker_id_prefix":"worker","adapters_by_channel":{},"unexpected":true}"#;
        assert!(serde_json::from_str::<NotificationRuntimeConfig>(json).is_err());
    }
}
