//! Strict, secret-conscious configuration for the notification worker runtime.
//!
//! This file describes process locations and non-secret adapter settings only.
//! Credential material must remain in an external credential store.

use std::{collections::BTreeMap, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{
    NotificationAdapterProcessSpec, NotificationDispatchPolicy, NotificationWorkerOptions,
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn config() -> NotificationRuntimeConfig {
        NotificationRuntimeConfig {
            schema_version: 1,
            worker_id_prefix: "aseqs-notify".into(),
            concurrency: 2,
            idle_poll_interval_ms: 1_000,
            lease_seconds: 305,
            max_attempts: 12,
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
        }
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
    fn rejects_unknown_schema_and_too_short_lease() {
        let mut value = config();
        value.schema_version = 2;
        assert!(value.validate().is_err());
        value.schema_version = 1;
        value.lease_seconds = 14;
        assert!(value.validate().is_err());
    }

    #[test]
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

fn rejects_unknown_json_fields() {
        let json = r#"{"schema_version":1,"worker_id_prefix":"worker","adapters_by_channel":{},"unexpected":true}"#;
        assert!(serde_json::from_str::<NotificationRuntimeConfig>(json).is_err());
    }
}
